package service

import (
	"context"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/lib/pq"
	"github.com/stretchr/testify/require"
)

func TestBerthZoneService_FR138ClientZoneResolution(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryZoneStore(true)
	svc := NewBerthZoneServiceWithStore(store)

	now := time.Now()
	freshObs := now.Add(-2 * time.Hour)
	staleObs := now.Add(-48 * time.Hour)

	// 1. Admin pinned zone overrides everything.
	res, err := svc.ResolveClientZone(ctx, ZoneResolutionInput{
		PinnedZoneSlug:    "cn_mainland",
		PreferredZoneSlug: "overseas",
		PeerCountryCode:   "US",
		Now:               now,
	})
	require.NoError(t, err)
	require.Equal(t, ZoneResolutionResolved, res.Status)
	require.Equal(t, "cn_mainland", res.Zone.Slug)
	require.Equal(t, "pinned", res.Source)

	// 1b. Stale admin pin fails closed!
	res, err = svc.ResolveClientZone(ctx, ZoneResolutionInput{
		PinnedZoneSlug: "nonexistent_zone",
		Now:            now,
	})
	require.ErrorIs(t, err, ErrEdgeZoneUnresolved)
	require.Equal(t, ZoneResolutionUnresolvedStrict, res.Status)

	// 2. Explicit client preference works for non-centre zones, ignores centre_isvoro.
	res, err = svc.ResolveClientZone(ctx, ZoneResolutionInput{
		PreferredZoneSlug: "home_direct",
		PeerCountryCode:   "CN",
		Now:               now,
	})
	require.NoError(t, err)
	require.Equal(t, "home_direct", res.Zone.Slug)
	require.Equal(t, "explicit_preference", res.Source)

	res, err = svc.ResolveClientZone(ctx, ZoneResolutionInput{
		PreferredZoneSlug: "centre_isvoro",
		PeerCountryCode:   "CN",
		Now:               now,
	})
	require.NoError(t, err)
	require.Equal(t, "cn_mainland", res.Zone.Slug)
	require.Equal(t, "bhe1_geoip", res.Source)

	// 3. Fresh physical probe overrides VPN-masked peer IP.
	res, err = svc.ResolveClientZone(ctx, ZoneResolutionInput{
		PhysicalCountryCode: "CN",
		PhysicalObservedAt:  &freshObs,
		PeerCountryCode:     "US",
		DefaultRouteVPN:     true,
		Now:                 now,
	})
	require.NoError(t, err)
	require.Equal(t, "cn_mainland", res.Zone.Slug)
	require.Equal(t, "auto_physical", res.Source)

	// 4. When VPN is active and physical probe is stale, hold last_clean_zone_slug.
	res, err = svc.ResolveClientZone(ctx, ZoneResolutionInput{
		PhysicalCountryCode: "CN",
		PhysicalObservedAt:  &staleObs,
		PeerCountryCode:     "US",
		DefaultRouteVPN:     true,
		LastCleanZoneSlug:   "cn_mainland",
		Now:                 now,
	})
	require.NoError(t, err)
	require.Equal(t, "cn_mainland", res.Zone.Slug)
	require.Equal(t, "auto_vpn_held", res.Source)

	// 5. Fallback to overseas when no match.
	res, err = svc.ResolveClientZone(ctx, ZoneResolutionInput{
		PeerCountryCode: "JP",
		Now:             now,
	})
	require.NoError(t, err)
	require.Equal(t, "overseas", res.Zone.Slug)
	require.Equal(t, "fallback", res.Source)
}

// 1. Verify logical 2-hop intent & reverse-tunnel withdrawal (ZERO physical Dijkstra / intermediate transit hops!).
func TestBerthZoneService_LogicalRouteIntentAndReverseTunnelLiveness(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryZoneStore(true)
	svc := NewBerthZoneServiceWithStore(store)

	zones, err := svc.ListZones(ctx)
	require.NoError(t, err)
	zoneID := map[string]int64{}
	for _, z := range zones {
		zoneID[z.Slug] = z.ID
	}

	hb := time.Now()
	sh, err := svc.CreateNode(ctx, EdgeNode{Name: "tencent-sh", ZoneID: zoneID["cn_mainland"], Roles: []string{EdgeRoleIngressRelay}, PublicAddr: "http://43.143.86.156:19443", TunnelAddr: "10.0.0.1:9443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &hb})
	require.NoError(t, err)
	iplc, err := svc.CreateNode(ctx, EdgeNode{Name: "sh-jp-iplc", ZoneID: zoneID["cn_mainland"], Roles: []string{EdgeRoleTransit}, TunnelAddr: "10.0.0.2:9443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &hb})
	require.NoError(t, err)
	jpDirect, err := svc.CreateNode(ctx, EdgeNode{Name: "hyonix-tokyo", ZoneID: zoneID["overseas"], Roles: []string{EdgeRoleLanding}, TunnelAddr: "10.0.0.4:9443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &hb})
	require.NoError(t, err)
	tokyoHome, err := svc.CreateNode(ctx, EdgeNode{Name: "tokyo-home", ZoneID: zoneID["home_direct"], Roles: []string{EdgeRoleLanding}, ConnectMode: ConnectModeReverseTunnel, Status: EdgeNodeStatusActive, LastHeartbeatAt: &hb})
	require.NoError(t, err)

	// Even when legacy static multi-hop transit links exist, Berth NEVER synthesizes intermediate
	// transit hops — HarborFabric owns multi-hop physical convergence and redlines!
	_, err = svc.CreateLink(ctx, ServerLink{SrcNodeID: sh.ID, DstNodeID: iplc.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassIPLC, Weight: 10, RTTMs: 10, Enabled: true})
	require.NoError(t, err)
	_, err = svc.CreateLink(ctx, ServerLink{SrcNodeID: iplc.ID, DstNodeID: jpDirect.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassIPLC, Weight: 10, RTTMs: 10, Enabled: true})
	require.NoError(t, err)

	// Direct landing yields a 2-hop logical intent [tencent-sh, hyonix-tokyo] (ZERO transit hops).
	hops, _, err := svc.ResolveLogicalRoute(ctx, sh.ID, jpDirect.ID, nil)
	require.NoError(t, err)
	require.Len(t, hops, 2)
	require.Equal(t, []string{"tencent-sh", "hyonix-tokyo"}, []string{hops[0].NodeName, hops[1].NodeName})
	require.Equal(t, EdgeRoleIngressRelay, hops[0].Role)
	require.Equal(t, EdgeRoleLanding, hops[1].Role)
	require.Equal(t, LinkClassDirect, hops[1].LinkClass)

	// Same-node self-landing yields a 1-hop route with 0 cost.
	selfHops, selfCost, err := svc.ResolveLogicalRoute(ctx, jpDirect.ID, jpDirect.ID, nil)
	require.NoError(t, err)
	require.Len(t, selfHops, 1)
	require.Equal(t, 0, selfCost)

	// Live reverse-tunnel landing requires a known hosting hub in measured telemetry.
	_, _, err = svc.ResolveLogicalRoute(ctx, sh.ID, tokyoHome.ID, map[int64]bool{tokyoHome.ID: true})
	require.ErrorIs(t, err, ErrNoRouteAvailable)
	now := time.Now()
	_, err = svc.RecordHeartbeat(ctx, sh.ID, EdgeHeartbeatUpdate{
		Status:             EdgeNodeStatusActive,
		LiveReverseTunnels: []int64{tokyoHome.ID},
		MeasuredLinks: []MeasuredPeerLink{
			{TargetNodeID: tokyoHome.ID, Reachable: true, RTTMs: 12, LinkClass: LinkClassReverseTunnel, MeasuredAtUnix: now.Unix()},
		},
	}, now)
	require.NoError(t, err)
	revHops, _, err := svc.ResolveLogicalRoute(ctx, sh.ID, tokyoHome.ID, map[int64]bool{tokyoHome.ID: true})
	require.NoError(t, err)
	require.Len(t, revHops, 2)
	require.Equal(t, []string{"tencent-sh", "tokyo-home"}, []string{revHops[0].NodeName, revHops[1].NodeName})
	require.Equal(t, LinkClassReverseTunnel, revHops[1].LinkClass)

	// When reverse tunnel disappears, route to tokyo-home MUST be withdrawn fail-closed!
	_, _, err = svc.ResolveLogicalRoute(ctx, sh.ID, tokyoHome.ID, map[int64]bool{})
	require.ErrorIs(t, err, ErrNoRouteAvailable)

	// Offline landing node is rejected immediately.
	_, err = svc.RecordHeartbeat(ctx, jpDirect.ID, EdgeHeartbeatUpdate{Status: EdgeNodeStatusOffline}, time.Now())
	require.NoError(t, err)
	_, _, err = svc.ResolveLogicalRoute(ctx, sh.ID, jpDirect.ID, nil)
	require.ErrorIs(t, err, ErrNoRouteAvailable)
}

func TestBerthZoneService_SQLMockListZones(t *testing.T) {
	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	defer func() { _ = db.Close() }()

	now := time.Now()
	rows := sqlmock.NewRows([]string{
		"id", "slug", "display_name", "is_centre", "default_mgmt_policy",
		"dns_hint_domains", "geo_country_codes", "created_at", "updated_at",
	}).AddRow(1, "cn_mainland", "China Mainland", false, "entry_required", pq.Array([]string{}), pq.Array([]string{"CN"}), now, now)

	mock.ExpectQuery(`SELECT id, slug, display_name`).WillReturnRows(rows)

	svc := NewBerthZoneService(db)
	zones, err := svc.ListZones(context.Background())
	require.NoError(t, err)
	require.Len(t, zones, 1)
	require.Equal(t, "cn_mainland", zones[0].Slug)
	require.Equal(t, []string{"CN"}, zones[0].GeoCountryCodes)
	require.NoError(t, mock.ExpectationsWereMet())
}


func TestBerthZoneService_PublicAddrEntryAndEndToEndRTTRouting(t *testing.T) {
	ctx := context.Background()
	svc := NewBerthZoneServiceWithStore(NewMemoryZoneStore(true))
	zones, err := svc.ListZones(ctx)
	require.NoError(t, err)
	cnZoneID := zones[1].ID
	overseasZoneID := zones[2].ID

	// Two CN zone public nodes identified as client entries purely by public_addr (no separate
	// ingress_relay role flag required — preserving berth_zones.go isZoneClientEntry contract!).
	hb := time.Now()
	gz, err := svc.CreateNode(ctx, EdgeNode{
		Name:            "gz",
		ZoneID:          cnZoneID,
		Roles:           []string{},
		PublicAddr:      "http://1.1.1.1:19443",
		Status:          EdgeNodeStatusActive,
		LastHeartbeatAt: &hb,
	})
	require.NoError(t, err)
	sh, err := svc.CreateNode(ctx, EdgeNode{
		Name:            "sh",
		ZoneID:          cnZoneID,
		Roles:           []string{},
		PublicAddr:      "http://2.2.2.2:19443",
		Status:          EdgeNodeStatusActive,
		LastHeartbeatAt: &hb,
	})
	require.NoError(t, err)
	// Internal-only node (empty public_addr -> NEVER picked as direct client entry).
	internalOnly, err := svc.CreateNode(ctx, EdgeNode{
		Name:            "internal-only",
		ZoneID:          cnZoneID,
		Roles:           []string{EdgeRoleTransit},
		TunnelAddr:      "10.0.0.1:19443",
		Status:          EdgeNodeStatusActive,
		LastHeartbeatAt: &hb,
	})
	require.NoError(t, err)
	landing, err := svc.CreateNode(ctx, EdgeNode{
		Name:            "la-land",
		ZoneID:          overseasZoneID,
		Roles:           []string{EdgeRoleLanding},
		TunnelAddr:      "127.0.0.1:19443",
		ConnectMode:     ConnectModeDirect,
		Status:          EdgeNodeStatusActive,
		LastHeartbeatAt: &hb,
	})
	require.NoError(t, err)

	// Legacy static berth_server_links MUST be ignored by routing (HarborFabric owns physical paths).
	_, err = svc.CreateLink(ctx, ServerLink{SrcNodeID: gz.ID, DstNodeID: landing.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassDirect, Weight: 500, RTTMs: 999, Enabled: true})
	require.NoError(t, err)
	_, err = svc.CreateLink(ctx, ServerLink{SrcNodeID: sh.ID, DstNodeID: landing.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassDirect, Weight: 1, RTTMs: 1, Enabled: true})
	require.NoError(t, err)
	_ = internalOnly

	// Without client RTT, static server_links weights/RTT are ignored (deterministic lowest ID gz wins,
	// and internal-only is never picked as client entry).
	entry, hops, cost, err := svc.SelectBestIngressAndRouteWithRTT(ctx, cnZoneID, landing.ID, nil, nil)
	require.NoError(t, err)
	require.Equal(t, gz.ID, entry.ID)
	require.Equal(t, defaultFabricLogicalCostMs, cost)
	require.Len(t, hops, 2)
	require.Equal(t, gz.ID, hops[0].NodeID)
	require.Equal(t, landing.ID, hops[1].NodeID)

	// With client RTT (Shanghai client: 45ms to gz, 8ms to sh), sh wins purely by client RTT!
	entry2, hops2, cost2, err := svc.SelectBestIngressAndRouteWithRTT(ctx, cnZoneID, landing.ID, nil, map[int64]int{
		gz.ID: 45,
		sh.ID: 8,
	})
	require.NoError(t, err)
	require.Equal(t, sh.ID, entry2.ID)
	require.Equal(t, defaultFabricLogicalCostMs+8, cost2)
	require.Len(t, hops2, 2)
	require.Equal(t, sh.ID, hops2[0].NodeID)
}

func TestBerthZoneService_FR125ReverseTunnelHubAttributionAndSnapshotSafety(t *testing.T) {
	ctx := context.Background()
	svc := NewBerthZoneServiceWithStore(NewMemoryZoneStore(true))
	zones, err := svc.ListZones(ctx)
	require.NoError(t, err)
	cnZoneID := zones[1].ID
	overseasZoneID := zones[2].ID

	hb := time.Now()
	gz, err := svc.CreateNode(ctx, EdgeNode{Name: "po0-gz", ZoneID: cnZoneID, Roles: []string{EdgeRoleIngressRelay}, PublicAddr: "http://81.71.126.162:19443", TunnelAddr: "172.31.8.41:19443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &hb})
	require.NoError(t, err)
	hyLA, err := svc.CreateNode(ctx, EdgeNode{Name: "hyonix-la", ZoneID: overseasZoneID, Roles: []string{EdgeRoleIngressRelay, EdgeRoleLanding}, PublicAddr: "http://5.6.7.8:19443", TunnelAddr: "5.6.7.8:19443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &hb})
	require.NoError(t, err)
	houston, err := svc.CreateNode(ctx, EdgeNode{Name: "houston-vm100", ZoneID: overseasZoneID, Roles: []string{EdgeRoleLanding}, ConnectMode: ConnectModeReverseTunnel, Status: EdgeNodeStatusActive, LastHeartbeatAt: &hb})
	require.NoError(t, err)

	now := time.Now()
	// 1. ProbeTargetsForNode always returns empty (HarborFabric owns inter-node health probing).
	targets, err := svc.ProbeTargetsForNode(ctx, gz.ID)
	require.NoError(t, err)
	require.Empty(t, targets)

	// 2. hyonix-la reports houston-vm100 connected on its ReverseTunnelHub (18ms).
	_, err = svc.RecordHeartbeat(ctx, hyLA.ID, EdgeHeartbeatUpdate{
		Status:             EdgeNodeStatusActive,
		MeasuredLinks:      []MeasuredPeerLink{{TargetNodeID: houston.ID, Reachable: true, RTTMs: 18, LinkClass: LinkClassReverseTunnel, MeasuredAtUnix: now.Unix()}},
		LiveReverseTunnels: []int64{houston.ID},
	}, now)
	require.NoError(t, err)

	liveRev := svc.LiveReverseTunnelsSnapshot(now)
	require.True(t, liveRev[houston.ID])

	// 3. Direct logical selection selects hyonix-la =(reverse_tunnel)=> houston-vm100 (2 hops, 18ms, ZERO intermediate transit!).
	entry, hops, cost, err := svc.SelectBestIngressAndRouteWithRTT(ctx, 0, houston.ID, liveRev, nil)
	require.NoError(t, err)
	require.Equal(t, hyLA.ID, entry.ID)
	require.Equal(t, 18, cost)
	require.Equal(t, []string{"hyonix-la", "houston-vm100"}, []string{hops[0].NodeName, hops[1].NodeName})
	require.Equal(t, LinkClassReverseTunnel, hops[1].LinkClass)

	// 4. Snapshot-only heartbeat (empty Status + empty slices) must NEVER wipe live reverse tunnels!
	_, err = svc.RecordHeartbeat(ctx, hyLA.ID, EdgeHeartbeatUpdate{
		Status:             "",
		MeasuredLinks:      []MeasuredPeerLink{},
		LiveReverseTunnels: []int64{},
	}, now.Add(500*time.Millisecond))
	require.NoError(t, err)
	liveRevSnap := svc.LiveReverseTunnelsSnapshot(now.Add(500 * time.Millisecond))
	require.True(t, liveRevSnap[houston.ID])
	_, hopsSnap, _, err := svc.SelectBestIngressAndRouteWithRTT(ctx, 0, houston.ID, liveRevSnap, nil)
	require.NoError(t, err)
	require.Len(t, hopsSnap, 2)

	// 5. When hyonix-la reports houston-vm100 disconnected, route is immediately withdrawn!
	_, err = svc.RecordHeartbeat(ctx, hyLA.ID, EdgeHeartbeatUpdate{
		Status:             EdgeNodeStatusActive,
		MeasuredLinks:      []MeasuredPeerLink{},
		LiveReverseTunnels: []int64{},
	}, now.Add(time.Second))
	require.NoError(t, err)
	liveRevAfter := svc.LiveReverseTunnelsSnapshot(now.Add(time.Second))
	require.False(t, liveRevAfter[houston.ID])
	_, _, _, err = svc.SelectBestIngressAndRouteWithRTT(ctx, 0, houston.ID, liveRevAfter, nil)
	require.ErrorIs(t, err, ErrNoRouteAvailable)
}

func TestSQLZoneStoreUpdateNode_SyncsLandingProxiesAndPreservesCustomNames(t *testing.T) {
	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	defer func() { _ = db.Close() }()

	now := time.Now()
	store := &sqlZoneStore{db: db}

	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT name, meta FROM berth_edge_nodes WHERE id = \$1 FOR UPDATE`).
		WithArgs(int64(9)).
		WillReturnRows(sqlmock.NewRows([]string{"name", "meta"}).AddRow("houston(host)", []byte(`{"agent_version":"0.2.25"}`)))
	mock.ExpectQuery(`UPDATE berth_edge_nodes SET`).
		WillReturnRows(sqlmock.NewRows([]string{
			"id", "name", "zone_id", "roles", "public_addr", "tunnel_addr", "mgmt_entry_addr",
			"connect_mode", "provider_region", "exit_ip", "exit_country_code", "exit_timezone",
			"exit_locale", "exit_asn_class", "pubkey_ed25519", "agent_cert_fingerprint",
			"status", "max_bytes_month", "used_bytes_month", "reserved_bytes_month",
			"last_heartbeat_at", "meta", "created_at", "updated_at",
		}).AddRow(
			int64(9), "Houston (母机)", int64(3), pq.Array([]string{EdgeRoleLanding}), "", "", "",
			ConnectModeReverseTunnel, "us-houston", "68.77.201.111", "US", "America/Chicago",
			"en_US.UTF-8", "residential", "", "", EdgeNodeStatusActive, int64(0), int64(0), int64(0),
			now, []byte(`{"agent_version":"0.2.25"}`), now, now,
		))
	mock.ExpectQuery(`SELECT p\.id, p\.name, p\.host, COALESCE\(g\.grantee_user_id, 0\)[\s\S]*FOR UPDATE OF p`).
		WithArgs(int64(9), ProxySourceTypeEdgeLandingGrant).
		WillReturnRows(sqlmock.NewRows([]string{"id", "name", "host", "grantee_user_id"}).
			AddRow(int64(56), "edge-landing-houston(host)-u1", "houston(host).edge.internal", int64(1)).
			AddRow(int64(57), "我的母机专属代理", "houston(host).edge.internal", int64(2)))

	// Default auto-generated name updates + host upgrades to canonical node-9.edge.internal.
	mock.ExpectExec(`UPDATE proxies\s+SET name = \$2, host = \$3, updated_at = NOW\(\)\s+WHERE id = \$1`).
		WithArgs(int64(56), "edge-landing-Houston (母机)-u1", "node-9.edge.internal").
		WillReturnResult(sqlmock.NewResult(0, 1))
	// Custom user-defined proxy name is preserved, while legacy host still upgrades to node-9.edge.internal.
	mock.ExpectExec(`UPDATE proxies\s+SET name = \$2, host = \$3, updated_at = NOW\(\)\s+WHERE id = \$1`).
		WithArgs(int64(57), "我的母机专属代理", "node-9.edge.internal").
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectCommit()

	updated, err := store.UpdateNode(context.Background(), EdgeNode{
		ID:          9,
		Name:        "Houston (母机)",
		ZoneID:      3,
		Roles:       []string{EdgeRoleLanding},
		ConnectMode: ConnectModeReverseTunnel,
		Status:      EdgeNodeStatusActive,
		Meta:        []byte(`{}`),
	})
	require.NoError(t, err)
	require.Equal(t, "Houston (母机)", updated.Name)
	require.NoError(t, mock.ExpectationsWereMet())
}

func TestBerthZoneService_BackupOnlyIngressSelectionAndZeroTransitSynthesis(t *testing.T) {
	ctx := context.Background()
	svc := NewBerthZoneServiceWithStore(NewMemoryZoneStore(true))
	zones, err := svc.ListZones(ctx)
	require.NoError(t, err)
	cnZoneID := zones[1].ID
	overseasZoneID := zones[2].ID

	hb := time.Now()
	normalEntry, err := svc.CreateNode(ctx, EdgeNode{
		Name:            "po0-gz",
		ZoneID:          cnZoneID,
		Roles:           []string{EdgeRoleIngressRelay},
		PublicAddr:      "http://81.71.126.162:19443",
		TunnelAddr:      "172.31.8.41:19443",
		Status:          EdgeNodeStatusActive,
		LastHeartbeatAt: &hb,
	})
	require.NoError(t, err)
	yuntuEntry, err := svc.CreateNode(ctx, EdgeNode{
		Name:            "yuntu-entry",
		ZoneID:          cnZoneID,
		Roles:           []string{EdgeRoleIngressRelay},
		PublicAddr:      "http://149.104.6.128:19443",
		TunnelAddr:      "149.104.6.128:19443",
		Status:          EdgeNodeStatusActive,
		LastHeartbeatAt: &hb,
		Meta:            []byte(`{"backup_only":true}`),
	})
	require.NoError(t, err)
	landing, err := svc.CreateNode(ctx, EdgeNode{
		Name:            "hyonix-sg",
		ZoneID:          overseasZoneID,
		Roles:           []string{EdgeRoleLanding},
		TunnelAddr:      "178.173.239.234:19443",
		Status:          EdgeNodeStatusActive,
		LastHeartbeatAt: &hb,
	})
	require.NoError(t, err)

	// Even with much higher client RTT on normalEntry, normalEntry MUST beat backup_only yuntuEntry!
	entry, selHops, _, err := svc.SelectBestIngressAndRouteWithRTT(ctx, cnZoneID, landing.ID, nil, map[int64]int{
		normalEntry.ID: 500,
		yuntuEntry.ID:  1,
	})
	require.NoError(t, err)
	require.Equal(t, normalEntry.ID, entry.ID)
	require.Equal(t, []string{"po0-gz", "hyonix-sg"}, []string{selHops[0].NodeName, selHops[1].NodeName})

	// Once normalEntry goes offline, backup_only yuntuEntry takes over seamlessly with 2-hop logical intent!
	_, err = svc.RecordHeartbeat(ctx, normalEntry.ID, EdgeHeartbeatUpdate{Status: EdgeNodeStatusOffline}, time.Now())
	require.NoError(t, err)
	failoverEntry, failoverHops, _, err := svc.SelectBestIngressAndRouteWithRTT(ctx, cnZoneID, landing.ID, nil, map[int64]int{
		yuntuEntry.ID: 1,
	})
	require.NoError(t, err)
	require.Equal(t, yuntuEntry.ID, failoverEntry.ID)
	require.Equal(t, []string{"yuntu-entry", "hyonix-sg"}, []string{failoverHops[0].NodeName, failoverHops[1].NodeName})
}

func TestBerthZoneService_CNMainlandToOverseasReverseTunnelHubHandoff(t *testing.T) {
	ctx := context.Background()
	svc := NewBerthZoneServiceWithStore(NewMemoryZoneStore(true))
	zones, err := svc.ListZones(ctx)
	require.NoError(t, err)
	zoneBySlug := map[string]int64{}
	for _, z := range zones {
		zoneBySlug[z.Slug] = z.ID
	}
	cnZoneID := zoneBySlug["cn_mainland"]
	overseasZoneID := zoneBySlug["overseas"]

	hb := time.Now()
	po0GZ, err := svc.CreateNode(ctx, EdgeNode{
		Name:            "po0-gz",
		ZoneID:          cnZoneID,
		Roles:           []string{EdgeRoleIngressRelay},
		PublicAddr:      "http://81.71.126.162:19443",
		TunnelAddr:      "81.71.126.162:19443",
		Status:          EdgeNodeStatusActive,
		LastHeartbeatAt: &hb,
	})
	require.NoError(t, err)
	tencentSH, err := svc.CreateNode(ctx, EdgeNode{
		Name:            "tencent-sh",
		ZoneID:          cnZoneID,
		Roles:           []string{EdgeRoleIngressRelay},
		PublicAddr:      "http://43.143.86.156:19443",
		TunnelAddr:      "43.143.86.156:19443",
		Status:          EdgeNodeStatusActive,
		LastHeartbeatAt: &hb,
	})
	require.NoError(t, err)
	hySG, err := svc.CreateNode(ctx, EdgeNode{
		Name:            "hyonix-sg",
		ZoneID:          overseasZoneID,
		Roles:           []string{EdgeRoleIngressRelay, EdgeRoleLanding},
		PublicAddr:      "http://178.173.239.234:19443",
		TunnelAddr:      "178.173.239.234:19443",
		Status:          EdgeNodeStatusActive,
		LastHeartbeatAt: &hb,
	})
	require.NoError(t, err)
	hyLA, err := svc.CreateNode(ctx, EdgeNode{
		Name:            "hyonix-la",
		ZoneID:          overseasZoneID,
		Roles:           []string{EdgeRoleIngressRelay, EdgeRoleLanding},
		PublicAddr:      "http://38.240.55.68:19443",
		TunnelAddr:      "38.240.55.68:19443",
		Status:          EdgeNodeStatusActive,
		LastHeartbeatAt: &hb,
	})
	require.NoError(t, err)
	legendSG, err := svc.CreateNode(ctx, EdgeNode{
		Name:            "legend-sg",
		ZoneID:          overseasZoneID,
		Roles:           []string{EdgeRoleLanding},
		ConnectMode:     ConnectModeReverseTunnel,
		Status:          EdgeNodeStatusActive,
		LastHeartbeatAt: &hb,
	})
	require.NoError(t, err)

	// 1. Direct-mode landing (hyonix-la) from cn_mainland MUST remain strictly 2-hop (ZERO transit!).
	directEntry, directHops, _, err := svc.SelectBestIngressAndRouteWithRTT(ctx, cnZoneID, hyLA.ID, nil, map[int64]int{
		po0GZ.ID:     15,
		tencentSH.ID: 40,
	})
	require.NoError(t, err)
	require.Equal(t, po0GZ.ID, directEntry.ID)
	require.Len(t, directHops, 2)
	require.Equal(t, []string{"po0-gz", "hyonix-la"}, []string{directHops[0].NodeName, directHops[1].NodeName})
	require.Equal(t, LinkClassDirect, directHops[1].LinkClass)

	// 2. Fresh per-hub telemetry: hyonix-sg (12ms) and hyonix-la (140ms) host legend-sg's BRT2 tunnel;
	//    neither CN node hosts it. cn_mainland client MUST stay on CN ingress (po0-gz / tencent-sh),
	//    NEVER degrade to overseas, and emit signed 3-hop [cn_ingress -> hyonix-sg -> legend-sg]!
	now := time.Now()
	_, err = svc.RecordHeartbeat(ctx, hySG.ID, EdgeHeartbeatUpdate{
		Status:             EdgeNodeStatusActive,
		MeasuredLinks:      []MeasuredPeerLink{{TargetNodeID: legendSG.ID, Reachable: true, RTTMs: 12, LinkClass: LinkClassReverseTunnel, MeasuredAtUnix: now.Unix()}},
		LiveReverseTunnels: []int64{legendSG.ID},
	}, now)
	require.NoError(t, err)
	_, err = svc.RecordHeartbeat(ctx, hyLA.ID, EdgeHeartbeatUpdate{
		Status:             EdgeNodeStatusActive,
		MeasuredLinks:      []MeasuredPeerLink{{TargetNodeID: legendSG.ID, Reachable: true, RTTMs: 140, LinkClass: LinkClassReverseTunnel, MeasuredAtUnix: now.Unix()}},
		LiveReverseTunnels: []int64{legendSG.ID},
	}, now)
	require.NoError(t, err)
	liveRev := svc.LiveReverseTunnelsSnapshot(now)
	require.True(t, liveRev[legendSG.ID])

	cnEntry, cnHops, cnCost, err := svc.SelectBestIngressAndRouteWithRTT(ctx, cnZoneID, legendSG.ID, liveRev, map[int64]int{
		po0GZ.ID:     12,
		tencentSH.ID: 35,
	})
	require.NoError(t, err)
	require.Equal(t, po0GZ.ID, cnEntry.ID, "cn_mainland must select CN ingress, never overseas hub")
	require.Equal(t, 12+defaultFabricLogicalCostMs+12, cnCost)
	require.Len(t, cnHops, 3)
	require.Equal(t, []string{"po0-gz", "hyonix-sg", "legend-sg"}, []string{cnHops[0].NodeName, cnHops[1].NodeName, cnHops[2].NodeName})
	require.Equal(t, EdgeRoleIngressRelay, cnHops[0].Role)
	require.Equal(t, LinkClassDirect, cnHops[0].LinkClass)
	require.Equal(t, EdgeRoleIngressRelay, cnHops[1].Role)
	require.Equal(t, LinkClassDirect, cnHops[1].LinkClass)
	require.Equal(t, EdgeRoleLanding, cnHops[2].Role)
	require.Equal(t, LinkClassReverseTunnel, cnHops[2].LinkClass)

	// 3. Direct client in overseas zone (where hyonix-sg directly hosts legend-sg) STILL gets 2-hop!
	osEntry, osHops, osCost, err := svc.SelectBestIngressAndRouteWithRTT(ctx, overseasZoneID, legendSG.ID, liveRev, nil)
	require.NoError(t, err)
	require.Equal(t, hySG.ID, osEntry.ID)
	require.Equal(t, 12, osCost)
	require.Len(t, osHops, 2)
	require.Equal(t, []string{"hyonix-sg", "legend-sg"}, []string{osHops[0].NodeName, osHops[1].NodeName})
	require.Equal(t, LinkClassReverseTunnel, osHops[1].LinkClass)

	// 4. Offline reverse tunnel (liveReverseTunnels[dst] == false) MUST still fail closed!
	_, _, _, err = svc.SelectBestIngressAndRouteWithRTT(ctx, cnZoneID, legendSG.ID, map[int64]bool{legendSG.ID: false}, nil)
	require.ErrorIs(t, err, ErrNoRouteAvailable)

	// 5. If all hubs reporting fresh telemetry for legend-sg become non-active (draining/offline) while
	//    stale-but-in-window measured telemetry exists, fail closed with ErrNoRouteAvailable!
	_, err = svc.RecordHeartbeat(ctx, hySG.ID, EdgeHeartbeatUpdate{Status: EdgeNodeStatusDraining}, now.Add(time.Second))
	require.NoError(t, err)
	_, err = svc.RecordHeartbeat(ctx, hyLA.ID, EdgeHeartbeatUpdate{Status: EdgeNodeStatusOffline}, now.Add(time.Second))
	require.NoError(t, err)
	_, _, _, err = svc.SelectBestIngressAndRouteWithRTT(ctx, cnZoneID, legendSG.ID, map[int64]bool{legendSG.ID: true}, nil)
	require.ErrorIs(t, err, ErrNoRouteAvailable)

	// 6. Legacy static berth_server_links MUST NOT synthesize manual hubs or weights,
	//    and without live hub telemetry a reverse-tunnel landing fails closed (ErrNoRouteAvailable).
	svcStatic := NewBerthZoneServiceWithStore(NewMemoryZoneStore(true))
	zStatic, err := svcStatic.ListZones(ctx)
	require.NoError(t, err)
	zStaticSlug := map[string]int64{}
	for _, z := range zStatic {
		zStaticSlug[z.Slug] = z.ID
	}
	_, err = svcStatic.CreateNode(ctx, EdgeNode{Name: "po0-gz", ZoneID: zStaticSlug["cn_mainland"], Roles: []string{EdgeRoleIngressRelay}, PublicAddr: "http://81.71.126.162:19443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &hb})
	require.NoError(t, err)
	sSG, err := svcStatic.CreateNode(ctx, EdgeNode{Name: "hyonix-sg", ZoneID: zStaticSlug["overseas"], Roles: []string{EdgeRoleIngressRelay}, PublicAddr: "http://178.173.239.234:19443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &hb})
	require.NoError(t, err)
	sLand, err := svcStatic.CreateNode(ctx, EdgeNode{Name: "legend-sg", ZoneID: zStaticSlug["overseas"], Roles: []string{EdgeRoleLanding}, ConnectMode: ConnectModeReverseTunnel, Status: EdgeNodeStatusActive, LastHeartbeatAt: &hb})
	require.NoError(t, err)
	_, err = svcStatic.CreateLink(ctx, ServerLink{SrcNodeID: sSG.ID, DstNodeID: sLand.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassReverseTunnel, Weight: 5, RTTMs: 15, Enabled: true})
	require.NoError(t, err)

	_, _, _, err = svcStatic.SelectBestIngressAndRouteWithRTT(ctx, zStaticSlug["cn_mainland"], sLand.ID, map[int64]bool{sLand.ID: true}, nil)
	require.ErrorIs(t, err, ErrNoRouteAvailable)
}
