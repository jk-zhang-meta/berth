package service

import (
	"context"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/jk-zhang-meta/berth/internal/pkg/edgeproto"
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

func TestBerthZoneService_DijkstraOneWayIPLCAndReverseTunnel(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryZoneStore(true)
	svc := NewBerthZoneServiceWithStore(store)

	zones, err := svc.ListZones(ctx)
	require.NoError(t, err)
	zoneID := map[string]int64{}
	for _, z := range zones {
		zoneID[z.Slug] = z.ID
	}

	sh, err := svc.CreateNode(ctx, EdgeNode{Name: "tencent-sh", ZoneID: zoneID["cn_mainland"], Roles: []string{EdgeRoleIngressRelay}, TunnelAddr: "10.0.0.1:9443", Status: EdgeNodeStatusActive})
	require.NoError(t, err)
	iplc, err := svc.CreateNode(ctx, EdgeNode{Name: "sh-jp-iplc", ZoneID: zoneID["cn_mainland"], Roles: []string{EdgeRoleTransit}, TunnelAddr: "10.0.0.2:9443", Status: EdgeNodeStatusActive})
	require.NoError(t, err)
	hk, err := svc.CreateNode(ctx, EdgeNode{Name: "po0-hk", ZoneID: zoneID["overseas"], Roles: []string{EdgeRoleTransit}, TunnelAddr: "10.0.0.3:9443", Status: EdgeNodeStatusActive})
	require.NoError(t, err)
	jpTransit, err := svc.CreateNode(ctx, EdgeNode{Name: "hyonix-tokyo", ZoneID: zoneID["overseas"], Roles: []string{EdgeRoleTransit}, TunnelAddr: "10.0.0.4:9443", Status: EdgeNodeStatusActive})
	require.NoError(t, err)
	tokyoHome, err := svc.CreateNode(ctx, EdgeNode{Name: "tokyo-home", ZoneID: zoneID["home_direct"], Roles: []string{EdgeRoleLanding}, ConnectMode: ConnectModeReverseTunnel, Status: EdgeNodeStatusActive})
	require.NoError(t, err)

	// Fast asymmetric 1-way IPLC path: tencent-sh -> sh-jp-iplc -> hyonix-tokyo (cost 20+20=40).
	_, err = svc.CreateLink(ctx, ServerLink{SrcNodeID: sh.ID, DstNodeID: iplc.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassIPLC, Weight: 10, RTTMs: 10, Enabled: true})
	require.NoError(t, err)
	_, err = svc.CreateLink(ctx, ServerLink{SrcNodeID: iplc.ID, DstNodeID: jpTransit.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassIPLC, Weight: 10, RTTMs: 10, Enabled: true})
	require.NoError(t, err)
	// Slower fallback via HK (cost 80+80=160).
	_, err = svc.CreateLink(ctx, ServerLink{SrcNodeID: sh.ID, DstNodeID: hk.ID, Direction: LinkDirectionBidirectional, LinkClass: LinkClassDirect, Weight: 50, RTTMs: 30, Enabled: true})
	require.NoError(t, err)
	_, err = svc.CreateLink(ctx, ServerLink{SrcNodeID: hk.ID, DstNodeID: jpTransit.ID, Direction: LinkDirectionBidirectional, LinkClass: LinkClassDirect, Weight: 50, RTTMs: 30, Enabled: true})
	require.NoError(t, err)
	// Reverse-tunnel last hop: hyonix-tokyo =(reverse_tunnel)=> tokyo-home.
	_, err = svc.CreateLink(ctx, ServerLink{SrcNodeID: jpTransit.ID, DstNodeID: tokyoHome.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassReverseTunnel, Weight: 5, RTTMs: 5, Enabled: true})
	require.NoError(t, err)

	// When reverse tunnel for tokyo-home is LIVE, Dijkstra picks 1-way IPLC path!
	hops, cost, err := svc.FindShortestPath(ctx, sh.ID, tokyoHome.ID, map[int64]bool{tokyoHome.ID: true})
	require.NoError(t, err)
	require.Equal(t, 50, cost)
	require.Len(t, hops, 4)
	require.Equal(t, []string{"tencent-sh", "sh-jp-iplc", "hyonix-tokyo", "tokyo-home"}, []string{hops[0].NodeName, hops[1].NodeName, hops[2].NodeName, hops[3].NodeName})
	require.Equal(t, LinkClassIPLC, hops[1].LinkClass)
	require.Equal(t, LinkClassReverseTunnel, hops[3].LinkClass)

	// One-way IPLC CANNOT be traversed backwards (hyonix-tokyo -> sh-jp-iplc is forbidden!).
	revHops, revCost, err := svc.FindShortestPath(ctx, jpTransit.ID, sh.ID, nil)
	require.NoError(t, err)
	require.Equal(t, 160, revCost)
	require.Equal(t, "po0-hk", revHops[1].NodeName)

	// When reverse tunnel disappears, route to tokyo-home MUST be withdrawn!
	_, _, err = svc.FindShortestPath(ctx, sh.ID, tokyoHome.ID, map[int64]bool{})
	require.ErrorIs(t, err, ErrNoRouteAvailable)

	// If sh-jp-iplc goes offline, Dijkstra seamlessly routes via po0-hk!
	_, err = svc.RecordHeartbeat(ctx, iplc.ID, EdgeHeartbeatUpdate{Status: EdgeNodeStatusOffline}, time.Now())
	require.NoError(t, err)
	hops, cost, err = svc.FindShortestPath(ctx, sh.ID, tokyoHome.ID, map[int64]bool{tokyoHome.ID: true})
	require.NoError(t, err)
	require.Equal(t, 170, cost)
	require.Equal(t, "po0-hk", hops[1].NodeName)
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

	// Two CN zone relay nodes identified as entries purely by public_addr (no separate ingress_relay tag needed).
	gz, err := svc.CreateNode(ctx, EdgeNode{
		Name:       "gz",
		ZoneID:     cnZoneID,
		Roles:      []string{EdgeRoleTransit},
		PublicAddr: "http://1.1.1.1:19443",
		Status:     EdgeNodeStatusActive,
	})
	require.NoError(t, err)
	sh, err := svc.CreateNode(ctx, EdgeNode{
		Name:       "sh",
		ZoneID:     cnZoneID,
		Roles:      []string{EdgeRoleTransit},
		PublicAddr: "http://2.2.2.2:19443",
		Status:     EdgeNodeStatusActive,
	})
	require.NoError(t, err)
	// Internal-only IPLC jump box (empty public_addr -> never picked as direct client entry).
	jump, err := svc.CreateNode(ctx, EdgeNode{
		Name:       "iplc-jump",
		ZoneID:     cnZoneID,
		Roles:      []string{EdgeRoleTransit},
		TunnelAddr: "10.0.0.1:19443",
		Status:     EdgeNodeStatusActive,
	})
	require.NoError(t, err)
	landing, err := svc.CreateNode(ctx, EdgeNode{
		Name:        "la-land",
		ZoneID:      overseasZoneID,
		Roles:       []string{EdgeRoleLanding},
		ConnectMode: ConnectModeReverseTunnel,
		Status:      EdgeNodeStatusActive,
	})
	require.NoError(t, err)

	_, err = svc.CreateLink(ctx, ServerLink{SrcNodeID: gz.ID, DstNodeID: jump.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassIPLC, Weight: 5, RTTMs: 10, Enabled: true})
	require.NoError(t, err)
	_, err = svc.CreateLink(ctx, ServerLink{SrcNodeID: jump.ID, DstNodeID: landing.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassDirect, Weight: 5, RTTMs: 120, Enabled: true})
	require.NoError(t, err)
	_, err = svc.CreateLink(ctx, ServerLink{SrcNodeID: sh.ID, DstNodeID: landing.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassDirect, Weight: 5, RTTMs: 125, Enabled: true})
	require.NoError(t, err)

	// Without client RTT, sh path (130) beats gz->jump->la (140), and jump is never picked as client entry.
	entry, hops, cost, err := svc.SelectBestIngressAndRouteWithRTT(ctx, cnZoneID, landing.ID, map[int64]bool{landing.ID: true}, nil)
	require.NoError(t, err)
	require.Equal(t, sh.ID, entry.ID)
	require.Equal(t, 130, cost)
	require.Equal(t, sh.ID, hops[0].NodeID)

	// With client RTT (Guangzhou client: 8ms to gz, 45ms to sh), gz wins end-to-end (148 < 175)!
	entry2, hops2, cost2, err := svc.SelectBestIngressAndRouteWithRTT(ctx, cnZoneID, landing.ID, map[int64]bool{landing.ID: true}, map[int64]int{
		gz.ID: 8,
		sh.ID: 45,
	})
	require.NoError(t, err)
	require.Equal(t, gz.ID, entry2.ID)
	require.Equal(t, 148, cost2)
	require.Equal(t, gz.ID, hops2[0].NodeID)
}

func TestBerthZoneService_FR125AutoMeasuredTopologyAndOverrides(t *testing.T) {
	ctx := context.Background()
	svc := NewBerthZoneServiceWithStore(NewMemoryZoneStore(true))
	zones, err := svc.ListZones(ctx)
	require.NoError(t, err)
	cnZoneID := zones[1].ID
	overseasZoneID := zones[2].ID

	// Zero static berth_server_links configured! Pure FR-125 auto-probed mesh!
	gz, err := svc.CreateNode(ctx, EdgeNode{Name: "po0-gz", ZoneID: cnZoneID, Roles: []string{EdgeRoleTransit}, PublicAddr: "http://81.71.126.162:19443", TunnelAddr: "172.31.8.41:19443", Status: EdgeNodeStatusActive})
	require.NoError(t, err)
	po0hk, err := svc.CreateNode(ctx, EdgeNode{Name: "po0-hk", ZoneID: overseasZoneID, Roles: []string{EdgeRoleTransit}, TunnelAddr: "10.42.2.114:19443", Status: EdgeNodeStatusActive})
	require.NoError(t, err)
	hyHK, err := svc.CreateNode(ctx, EdgeNode{Name: "hyonix-hk", ZoneID: overseasZoneID, Roles: []string{EdgeRoleTransit}, PublicAddr: "http://1.2.3.4:19443", TunnelAddr: "1.2.3.4:19443", Status: EdgeNodeStatusActive})
	require.NoError(t, err)
	hyLA, err := svc.CreateNode(ctx, EdgeNode{Name: "hyonix-la", ZoneID: overseasZoneID, Roles: []string{EdgeRoleTransit}, PublicAddr: "http://5.6.7.8:19443", TunnelAddr: "5.6.7.8:19443", Status: EdgeNodeStatusActive})
	require.NoError(t, err)
	houston, err := svc.CreateNode(ctx, EdgeNode{Name: "houston-vm100", ZoneID: overseasZoneID, Roles: []string{EdgeRoleLanding}, ConnectMode: ConnectModeReverseTunnel, Status: EdgeNodeStatusActive})
	require.NoError(t, err)

	now := time.Now()
	// 1. ProbeTargetsForNode excludes self and reverse_tunnel nodes.
	targets, err := svc.ProbeTargetsForNode(ctx, gz.ID)
	require.NoError(t, err)
	require.Len(t, targets, 3)

	// 2. Report real directional probes (no static links!):
	//    po0-gz -> po0-hk (7ms IPLC), po0-gz -> hyonix-la (220ms public)
	//    po0-hk -> hyonix-hk (3ms), po0-hk -> hyonix-la (145ms)
	//    hyonix-hk -> hyonix-la (140ms)
	//    hyonix-la -> houston-vm100 (reverse_tunnel, 18ms)
	_, err = svc.RecordHeartbeat(ctx, gz.ID, EdgeHeartbeatUpdate{
		Status: EdgeNodeStatusActive,
		MeasuredLinks: []MeasuredPeerLink{
			{TargetNodeID: po0hk.ID, Reachable: true, RTTMs: 7, LinkClass: LinkClassDirect, MeasuredAtUnix: now.Unix()},
			{TargetNodeID: hyLA.ID, Reachable: true, RTTMs: 220, LinkClass: LinkClassDirect, MeasuredAtUnix: now.Unix()},
		},
	}, now)
	require.NoError(t, err)
	_, err = svc.RecordHeartbeat(ctx, po0hk.ID, EdgeHeartbeatUpdate{
		Status: EdgeNodeStatusActive,
		MeasuredLinks: []MeasuredPeerLink{
			{TargetNodeID: hyHK.ID, Reachable: true, RTTMs: 3, LinkClass: LinkClassDirect, MeasuredAtUnix: now.Unix()},
			{TargetNodeID: hyLA.ID, Reachable: true, RTTMs: 145, LinkClass: LinkClassDirect, MeasuredAtUnix: now.Unix()},
		},
	}, now)
	require.NoError(t, err)
	_, err = svc.RecordHeartbeat(ctx, hyHK.ID, EdgeHeartbeatUpdate{
		Status: EdgeNodeStatusActive,
		MeasuredLinks: []MeasuredPeerLink{
			{TargetNodeID: hyLA.ID, Reachable: true, RTTMs: 140, LinkClass: LinkClassDirect, MeasuredAtUnix: now.Unix()},
		},
	}, now)
	require.NoError(t, err)
	_, err = svc.RecordHeartbeat(ctx, hyLA.ID, EdgeHeartbeatUpdate{
		Status:             EdgeNodeStatusActive,
		MeasuredLinks:      []MeasuredPeerLink{{TargetNodeID: houston.ID, Reachable: true, RTTMs: 18, LinkClass: LinkClassReverseTunnel, MeasuredAtUnix: now.Unix()}},
		LiveReverseTunnels: []int64{houston.ID},
	}, now)
	require.NoError(t, err)

	// 3. Pure auto-probed Dijkstra chooses po0-gz -> po0-hk -> hyonix-hk -> hyonix-la -> houston-vm100 (7+3+140+18 = 168ms < 7+145+18 = 170ms < 220+18 = 238ms)!
	liveRev := svc.LiveReverseTunnelsSnapshot(now)
	require.True(t, liveRev[houston.ID])

	entry, hops, cost, err := svc.SelectBestIngressAndRouteWithRTT(ctx, cnZoneID, houston.ID, liveRev, nil)
	require.NoError(t, err)
	require.Equal(t, gz.ID, entry.ID)
	require.Equal(t, 168, cost)
	require.Equal(t, []string{"po0-gz", "po0-hk", "hyonix-hk", "hyonix-la", "houston-vm100"},
		[]string{hops[0].NodeName, hops[1].NodeName, hops[2].NodeName, hops[3].NodeName, hops[4].NodeName})
	require.Equal(t, LinkClassReverseTunnel, hops[4].LinkClass)

	// 4. ListMeasuredTopology exposes all 6 live auto-discovered edges.
	topo, err := svc.ListMeasuredTopology(ctx)
	require.NoError(t, err)
	require.Len(t, topo, 6)

	// 5. Optional static disabled link acts as a hard blocklist on measured edge (po0-hk -> hyonix-hk)!
	_, err = svc.CreateLink(ctx, ServerLink{SrcNodeID: po0hk.ID, DstNodeID: hyHK.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassDirect, Enabled: false})
	require.NoError(t, err)
	_, hops2, cost2, err := svc.SelectBestIngressAndRouteWithRTT(ctx, cnZoneID, houston.ID, liveRev, nil)
	require.NoError(t, err)
	require.Equal(t, 170, cost2)
	require.Equal(t, []string{"po0-gz", "po0-hk", "hyonix-la", "houston-vm100"},
		[]string{hops2[0].NodeName, hops2[1].NodeName, hops2[2].NodeName, hops2[3].NodeName})

	// 5b. Snapshot-only heartbeat (empty Status + empty slices from edge revocation refresh)
	// must NEVER wipe existing measured links or live reverse tunnels!
	_, err = svc.RecordHeartbeat(ctx, hyLA.ID, EdgeHeartbeatUpdate{
		Status:             "",
		MeasuredLinks:      []MeasuredPeerLink{},
		LiveReverseTunnels: []int64{},
	}, now.Add(500*time.Millisecond))
	require.NoError(t, err)
	liveRevSnap := svc.LiveReverseTunnelsSnapshot(now.Add(500 * time.Millisecond))
	require.True(t, liveRevSnap[houston.ID])
	_, hopsSnap, _, err := svc.SelectBestIngressAndRouteWithRTT(ctx, cnZoneID, houston.ID, liveRevSnap, nil)
	require.NoError(t, err)
	require.Len(t, hopsSnap, 4)

	// 6. When hyonix-la reports houston-vm100 disconnected (empty non-nil LiveReverseTunnels), route is immediately withdrawn!
	_, err = svc.RecordHeartbeat(ctx, hyLA.ID, EdgeHeartbeatUpdate{
		Status:             EdgeNodeStatusActive,
		MeasuredLinks:      []MeasuredPeerLink{},
		LiveReverseTunnels: []int64{},
	}, now.Add(time.Second))
	require.NoError(t, err)
	liveRevAfter := svc.LiveReverseTunnelsSnapshot(now.Add(time.Second))
	require.False(t, liveRevAfter[houston.ID])
	_, _, _, err = svc.SelectBestIngressAndRouteWithRTT(ctx, cnZoneID, houston.ID, liveRevAfter, nil)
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

func TestBerthZoneService_CarrierNoTransitAndBackupOnlyGuards(t *testing.T) {
	ctx := context.Background()
	svc := NewBerthZoneServiceWithStore(NewMemoryZoneStore(true))
	zones, err := svc.ListZones(ctx)
	require.NoError(t, err)
	overseasZoneID := zones[2].ID

	po0hk, err := svc.CreateNode(ctx, EdgeNode{Name: "PO0(HK)", ZoneID: overseasZoneID, Roles: []string{EdgeRoleTransit}, TunnelAddr: "10.42.2.114:19443", Status: EdgeNodeStatusActive})
	require.NoError(t, err)
	isvoro, err := svc.CreateNode(ctx, EdgeNode{Name: "Isvoro(HK)", ZoneID: overseasZoneID, Roles: []string{EdgeRoleTransit}, TunnelAddr: "38.76.210.186:19443", Status: EdgeNodeStatusActive, Meta: []byte(`{"no_transit":true}`)})
	require.NoError(t, err)
	yuntu, err := svc.CreateNode(ctx, EdgeNode{Name: "Yuntu(HK)", ZoneID: overseasZoneID, Roles: []string{EdgeRoleTransit}, TunnelAddr: "149.104.6.127:19443", Status: EdgeNodeStatusActive, Meta: []byte(`{"backup_only":true}`)})
	require.NoError(t, err)
	hyHK, err := svc.CreateNode(ctx, EdgeNode{Name: "Hyonix(HK)", ZoneID: overseasZoneID, Roles: []string{EdgeRoleTransit}, TunnelAddr: "103.131.130.148:19443", Status: EdgeNodeStatusActive})
	require.NoError(t, err)
	hySG, err := svc.CreateNode(ctx, EdgeNode{Name: "Hyonix(SG)", ZoneID: overseasZoneID, Roles: []string{EdgeRoleTransit, EdgeRoleLanding}, TunnelAddr: "178.173.239.234:19443", Status: EdgeNodeStatusActive})
	require.NoError(t, err)

	// Even though Isvoro(HK) (1+10=11ms) and Yuntu(HK) (2+20=22ms) look cheaper than Hyonix(HK) (2+32=34ms),
	// Isvoro(HK) has no_transit=true (forbidden intermediate) and Yuntu(HK) has backup_only=true (Tier 3 emergency).
	_, err = svc.CreateLink(ctx, ServerLink{SrcNodeID: po0hk.ID, DstNodeID: isvoro.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassDirect, Weight: 1, RTTMs: 1, Enabled: true})
	require.NoError(t, err)
	_, err = svc.CreateLink(ctx, ServerLink{SrcNodeID: isvoro.ID, DstNodeID: hySG.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassDirect, Weight: 1, RTTMs: 10, Enabled: true})
	require.NoError(t, err)
	_, err = svc.CreateLink(ctx, ServerLink{SrcNodeID: po0hk.ID, DstNodeID: yuntu.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassDirect, Weight: 1, RTTMs: 2, Enabled: true})
	require.NoError(t, err)
	_, err = svc.CreateLink(ctx, ServerLink{SrcNodeID: yuntu.ID, DstNodeID: hySG.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassDirect, Weight: 1, RTTMs: 20, Enabled: true})
	require.NoError(t, err)
	_, err = svc.CreateLink(ctx, ServerLink{SrcNodeID: po0hk.ID, DstNodeID: hyHK.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassDirect, Weight: 5, RTTMs: 2, Enabled: true})
	require.NoError(t, err)
	_, err = svc.CreateLink(ctx, ServerLink{SrcNodeID: hyHK.ID, DstNodeID: hySG.ID, Direction: LinkDirectionBidirectional, LinkClass: LinkClassDirect, Weight: 5, RTTMs: 32, Enabled: true})
	require.NoError(t, err)

	// 1. Healthy Tier 1 path via Hyonix(HK) wins over both no_transit and backup_only nodes.
	hops, _, err := svc.FindShortestPath(ctx, po0hk.ID, hySG.ID, nil)
	require.NoError(t, err)
	require.Equal(t, []string{"PO0(HK)", "Hyonix(HK)", "Hyonix(SG)"}, []string{hops[0].NodeName, hops[1].NodeName, hops[2].NodeName})

	// 2. Direct destination to a no_transit node is still allowed.
	directHops, _, err := svc.FindShortestPath(ctx, po0hk.ID, isvoro.ID, nil)
	require.NoError(t, err)
	require.Equal(t, []string{"PO0(HK)", "Isvoro(HK)"}, []string{directHops[0].NodeName, directHops[1].NodeName})

	// 3. When Hyonix(HK) goes offline, backup_only Yuntu(HK) takes over automatically (still NEVER Isvoro(HK)!).
	_, err = svc.RecordHeartbeat(ctx, hyHK.ID, EdgeHeartbeatUpdate{Status: EdgeNodeStatusOffline}, time.Now())
	require.NoError(t, err)
	failoverHops, _, err := svc.FindShortestPath(ctx, po0hk.ID, hySG.ID, nil)
	require.NoError(t, err)
	require.Equal(t, []string{"PO0(HK)", "Yuntu(HK)", "Hyonix(SG)"}, []string{failoverHops[0].NodeName, failoverHops[1].NodeName, failoverHops[2].NodeName})

	// 4. If Yuntu(HK) also goes offline, no_transit Isvoro(HK) MUST STILL refuse to act as transit!
	_, err = svc.RecordHeartbeat(ctx, yuntu.ID, EdgeHeartbeatUpdate{Status: EdgeNodeStatusOffline}, time.Now())
	require.NoError(t, err)
	_, _, err = svc.FindShortestPath(ctx, po0hk.ID, hySG.ID, nil)
	require.ErrorIs(t, err, ErrNoRouteAvailable)
}

func TestBerthZoneService_CanonicalCarrierLinksAlignment(t *testing.T) {
	ctx := context.Background()
	svc := NewBerthZoneServiceWithStore(NewMemoryZoneStore(true))
	zones, err := svc.ListZones(ctx)
	require.NoError(t, err)
	cnZoneID := zones[1].ID
	overseasZoneID := zones[2].ID

	po0gz, _ := svc.CreateNode(ctx, EdgeNode{Name: "PO0(GZ)", ZoneID: cnZoneID, Roles: []string{EdgeRoleIngressRelay}, PublicAddr: "http://81.71.126.162:19443", TunnelAddr: "172.31.8.41:19443", Status: EdgeNodeStatusActive})
	tencSH, _ := svc.CreateNode(ctx, EdgeNode{Name: "Tencent(SH)", ZoneID: cnZoneID, Roles: []string{EdgeRoleIngressRelay}, PublicAddr: "http://43.143.86.156:19443", TunnelAddr: "43.143.86.156:19443", Status: EdgeNodeStatusActive})
	po0hk, _ := svc.CreateNode(ctx, EdgeNode{Name: "PO0(HK)", ZoneID: overseasZoneID, Roles: []string{EdgeRoleTransit}, TunnelAddr: "10.42.2.114:19443", Status: EdgeNodeStatusActive})
	iplc, _ := svc.CreateNode(ctx, EdgeNode{Name: "IPLC(SH-TYO)", ZoneID: overseasZoneID, Roles: []string{EdgeRoleTransit}, TunnelAddr: "163.53.55.118:19443", Status: EdgeNodeStatusActive})
	hyHK, _ := svc.CreateNode(ctx, EdgeNode{Name: "Hyonix(HK)", ZoneID: overseasZoneID, Roles: []string{EdgeRoleIngressRelay, EdgeRoleTransit}, PublicAddr: "http://103.131.130.148:19443", TunnelAddr: "103.131.130.148:19443", Status: EdgeNodeStatusActive})
	hyTYO, _ := svc.CreateNode(ctx, EdgeNode{Name: "Hyonix(TYO)", ZoneID: overseasZoneID, Roles: []string{EdgeRoleIngressRelay, EdgeRoleTransit}, PublicAddr: "http://207.189.15.125:19443", TunnelAddr: "207.189.15.125:19443", Status: EdgeNodeStatusActive})
	hySG, _ := svc.CreateNode(ctx, EdgeNode{Name: "Hyonix(SG)", ZoneID: overseasZoneID, Roles: []string{EdgeRoleIngressRelay, EdgeRoleTransit}, PublicAddr: "http://178.173.239.234:19443", TunnelAddr: "178.173.239.234:19443", Status: EdgeNodeStatusActive})
	hyLA, _ := svc.CreateNode(ctx, EdgeNode{Name: "Hyonix(LA)", ZoneID: overseasZoneID, Roles: []string{EdgeRoleIngressRelay, EdgeRoleTransit, EdgeRoleLanding}, PublicAddr: "http://38.240.55.68:19443", TunnelAddr: "38.240.55.68:19443", Status: EdgeNodeStatusActive})
	houston, _ := svc.CreateNode(ctx, EdgeNode{Name: "Houston(Host)", ZoneID: overseasZoneID, Roles: []string{EdgeRoleLanding}, ConnectMode: ConnectModeReverseTunnel, Status: EdgeNodeStatusActive})
	hySYD, _ := svc.CreateNode(ctx, EdgeNode{Name: "Hyonix(SYD)", ZoneID: overseasZoneID, Roles: []string{EdgeRoleLanding}, ConnectMode: ConnectModeReverseTunnel, Status: EdgeNodeStatusActive})
	legendSG, _ := svc.CreateNode(ctx, EdgeNode{Name: "LegendVPS(SG)", ZoneID: overseasZoneID, Roles: []string{EdgeRoleLanding}, ConnectMode: ConnectModeReverseTunnel, Status: EdgeNodeStatusActive})

	// Mirrors berth_links_align.sql exactly!
	alignedLinks := []ServerLink{
		{SrcNodeID: po0gz.ID, DstNodeID: po0hk.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassIPLC, Weight: 5, RTTMs: 7, Enabled: true},
		{SrcNodeID: tencSH.ID, DstNodeID: iplc.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassIPLC, Weight: 5, RTTMs: 6, Enabled: true},
		{SrcNodeID: po0hk.ID, DstNodeID: hyHK.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassDirect, Weight: 5, RTTMs: 2, Enabled: true},
		// Hard blocklist rows (enabled=false) block both static AND FR-125 auto-probed illegal bypasses!
		{SrcNodeID: po0hk.ID, DstNodeID: hySG.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassDirect, Weight: 10, RTTMs: 35, Enabled: false},
		{SrcNodeID: po0hk.ID, DstNodeID: hyTYO.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassDirect, Weight: 10, RTTMs: 46, Enabled: false},
		{SrcNodeID: po0hk.ID, DstNodeID: hyLA.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassDirect, Weight: 10, RTTMs: 145, Enabled: false},
		{SrcNodeID: po0hk.ID, DstNodeID: iplc.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassDirect, Weight: 10, RTTMs: 30, Enabled: false},
		{SrcNodeID: po0gz.ID, DstNodeID: iplc.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassDirect, Weight: 10, RTTMs: 30, Enabled: false},
		// IPLC exit + high-weight backup to SG behind IPLC->Hyonix(TYO)->Hyonix(SG)
		{SrcNodeID: iplc.ID, DstNodeID: hyTYO.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassDirect, Weight: 5, RTTMs: 26, Enabled: true},
		{SrcNodeID: iplc.ID, DstNodeID: hySG.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassDirect, Weight: 80, RTTMs: 70, Enabled: true},
		// Hyonix GSL sea-cable spine
		{SrcNodeID: hyHK.ID, DstNodeID: hyTYO.ID, Direction: LinkDirectionBidirectional, LinkClass: LinkClassDirect, Weight: 5, RTTMs: 45, Enabled: true},
		{SrcNodeID: hyHK.ID, DstNodeID: hySG.ID, Direction: LinkDirectionBidirectional, LinkClass: LinkClassDirect, Weight: 5, RTTMs: 32, Enabled: true},
		{SrcNodeID: hyHK.ID, DstNodeID: hyLA.ID, Direction: LinkDirectionBidirectional, LinkClass: LinkClassDirect, Weight: 5, RTTMs: 144, Enabled: true},
		{SrcNodeID: hyTYO.ID, DstNodeID: hyLA.ID, Direction: LinkDirectionBidirectional, LinkClass: LinkClassDirect, Weight: 5, RTTMs: 98, Enabled: true},
		{SrcNodeID: hyTYO.ID, DstNodeID: hySG.ID, Direction: LinkDirectionBidirectional, LinkClass: LinkClassDirect, Weight: 5, RTTMs: 70, Enabled: true},
		// Reverse-tunnel landing legs
		{SrcNodeID: hyHK.ID, DstNodeID: hySYD.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassReverseTunnel, Weight: 5, RTTMs: 122, Enabled: true},
		{SrcNodeID: hySG.ID, DstNodeID: legendSG.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassReverseTunnel, Weight: 5, RTTMs: 1, Enabled: true},
		{SrcNodeID: hyLA.ID, DstNodeID: houston.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassReverseTunnel, Weight: 5, RTTMs: 36, Enabled: true},
	}
	for _, l := range alignedLinks {
		_, err = svc.CreateLink(ctx, l)
		require.NoError(t, err)
	}

	liveRev := map[int64]bool{houston.ID: true, hySYD.ID: true, legendSG.ID: true}
	hopNames := func(hops []edgeproto.RouteHop) []string {
		out := make([]string, len(hops))
		for i, h := range hops {
			out[i] = h.NodeName
		}
		return out
	}

	// 1. PO0(GZ) -> LegendVPS(SG) MUST traverse PO0(HK) -> Hyonix(HK) -> Hyonix(SG) -> LegendVPS(SG).
	hops, _, err := svc.FindShortestPath(ctx, po0gz.ID, legendSG.ID, liveRev)
	require.NoError(t, err)
	require.Equal(t, []string{"PO0(GZ)", "PO0(HK)", "Hyonix(HK)", "Hyonix(SG)", "LegendVPS(SG)"}, hopNames(hops))

	// 2. PO0(GZ) -> Houston(Host) takes GSL HK->LA direct (not extra TYO hop).
	hops, _, err = svc.FindShortestPath(ctx, po0gz.ID, houston.ID, liveRev)
	require.NoError(t, err)
	require.Equal(t, []string{"PO0(GZ)", "PO0(HK)", "Hyonix(HK)", "Hyonix(LA)", "Houston(Host)"}, hopNames(hops))

	// 3. Tencent(SH) -> Houston(Host) takes IPLC -> Hyonix(TYO) -> Hyonix(LA) -> Houston(Host).
	hops, _, err = svc.FindShortestPath(ctx, tencSH.ID, houston.ID, liveRev)
	require.NoError(t, err)
	require.Equal(t, []string{"Tencent(SH)", "IPLC(SH-TYO)", "Hyonix(TYO)", "Hyonix(LA)", "Houston(Host)"}, hopNames(hops))

	// 4. Tencent(SH) -> LegendVPS(SG) prefers IPLC->Hyonix(TYO)->Hyonix(SG) over high-weight IPLC->Hyonix(SG) backup!
	hops, _, err = svc.FindShortestPath(ctx, tencSH.ID, legendSG.ID, liveRev)
	require.NoError(t, err)
	require.Equal(t, []string{"Tencent(SH)", "IPLC(SH-TYO)", "Hyonix(TYO)", "Hyonix(SG)", "LegendVPS(SG)"}, hopNames(hops))

	// 5. Even when FR-125 auto-probing reports a fast direct PO0(HK)->Hyonix(SG) probe (33ms),
	//    disabled blocklist row #4 hard-blocks the bypass so traffic stays on Hyonix(HK)!
	now := time.Now()
	_, err = svc.RecordHeartbeat(ctx, po0hk.ID, EdgeHeartbeatUpdate{
		Status: EdgeNodeStatusActive,
		MeasuredLinks: []MeasuredPeerLink{
			{TargetNodeID: hyHK.ID, Reachable: true, RTTMs: 2, LinkClass: LinkClassDirect, MeasuredAtUnix: now.Unix()},
			{TargetNodeID: hySG.ID, Reachable: true, RTTMs: 33, LinkClass: LinkClassDirect, MeasuredAtUnix: now.Unix()},
			{TargetNodeID: hyTYO.ID, Reachable: true, RTTMs: 45, LinkClass: LinkClassDirect, MeasuredAtUnix: now.Unix()},
		},
	}, now)
	require.NoError(t, err)
	hops, _, err = svc.FindShortestPath(ctx, po0gz.ID, legendSG.ID, liveRev)
	require.NoError(t, err)
	require.Equal(t, []string{"PO0(GZ)", "PO0(HK)", "Hyonix(HK)", "Hyonix(SG)", "LegendVPS(SG)"}, hopNames(hops))

	// 6. If Hyonix(TYO) goes offline, Tencent(SH)->LegendVPS(SG) cleanly fails over to IPLC->Hyonix(SG) backup!
	_, err = svc.RecordHeartbeat(ctx, hyTYO.ID, EdgeHeartbeatUpdate{Status: EdgeNodeStatusOffline}, now)
	require.NoError(t, err)
	hops, _, err = svc.FindShortestPath(ctx, tencSH.ID, legendSG.ID, liveRev)
	require.NoError(t, err)
	require.Equal(t, []string{"Tencent(SH)", "IPLC(SH-TYO)", "Hyonix(SG)", "LegendVPS(SG)"}, hopNames(hops))
}

func TestBerthZoneService_LexicographicBackupOnlyNeverBeatsHighCostNormalPath(t *testing.T) {
	ctx := context.Background()
	svc := NewBerthZoneServiceWithStore(NewMemoryZoneStore(true))
	zones, err := svc.ListZones(ctx)
	require.NoError(t, err)
	cnZoneID := zones[1].ID
	overseasZoneID := zones[2].ID

	// Two CN ingress entries:
	//   - normalEntryA -> normalTransit -> landing (total cost 15000: weight 7500 + 7500)
	//   - normalEntryB -> yuntuBackup (backup_only: true) -> landing (total cost 2: 1 + 1)
	//   - yuntuEntry (backup_only: true) -> landing (total cost 2)
	normalEntryA, err := svc.CreateNode(ctx, EdgeNode{
		Name:       "po0-gz",
		ZoneID:     cnZoneID,
		Roles:      []string{EdgeRoleIngressRelay},
		PublicAddr: "http://81.71.126.162:19443",
		TunnelAddr: "172.31.8.41:19443",
		Status:     EdgeNodeStatusActive,
	})
	require.NoError(t, err)
	normalEntryB, err := svc.CreateNode(ctx, EdgeNode{
		Name:       "tencent-sh",
		ZoneID:     cnZoneID,
		Roles:      []string{EdgeRoleIngressRelay},
		PublicAddr: "http://43.143.86.156:19443",
		TunnelAddr: "43.143.86.156:19443",
		Status:     EdgeNodeStatusActive,
	})
	require.NoError(t, err)
	normalTransit, err := svc.CreateNode(ctx, EdgeNode{
		Name:       "hyonix-hk",
		ZoneID:     overseasZoneID,
		Roles:      []string{EdgeRoleTransit},
		TunnelAddr: "103.131.130.148:19443",
		Status:     EdgeNodeStatusActive,
	})
	require.NoError(t, err)
	yuntuBackup, err := svc.CreateNode(ctx, EdgeNode{
		Name:       "yuntu-hk",
		ZoneID:     overseasZoneID,
		Roles:      []string{EdgeRoleTransit},
		TunnelAddr: "149.104.6.127:19443",
		Status:     EdgeNodeStatusActive,
		Meta:       []byte(`{"backup_only":true}`),
	})
	require.NoError(t, err)
	yuntuEntry, err := svc.CreateNode(ctx, EdgeNode{
		Name:       "yuntu-entry",
		ZoneID:     cnZoneID,
		Roles:      []string{EdgeRoleIngressRelay},
		PublicAddr: "http://149.104.6.128:19443",
		TunnelAddr: "149.104.6.128:19443",
		Status:     EdgeNodeStatusActive,
		Meta:       []byte(`{"backup_only":true}`),
	})
	require.NoError(t, err)
	landing, err := svc.CreateNode(ctx, EdgeNode{
		Name:       "hyonix-sg",
		ZoneID:     overseasZoneID,
		Roles:      []string{EdgeRoleLanding},
		TunnelAddr: "178.173.239.234:19443",
		Status:     EdgeNodeStatusActive,
	})
	require.NoError(t, err)

	// High-cost normal path: cost 7500 + 7500 = 15000 (exceeds old magic penalty 10000!).
	_, err = svc.CreateLink(ctx, ServerLink{SrcNodeID: normalEntryA.ID, DstNodeID: normalTransit.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassDirect, Weight: 7000, RTTMs: 500, Enabled: true})
	require.NoError(t, err)
	_, err = svc.CreateLink(ctx, ServerLink{SrcNodeID: normalTransit.ID, DstNodeID: landing.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassDirect, Weight: 7000, RTTMs: 500, Enabled: true})
	require.NoError(t, err)

	// Ultra-cheap backup_only transit paths: cost 1 + 1 = 2!
	_, err = svc.CreateLink(ctx, ServerLink{SrcNodeID: normalEntryA.ID, DstNodeID: yuntuBackup.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassDirect, Weight: 0, RTTMs: 1, Enabled: true})
	require.NoError(t, err)
	_, err = svc.CreateLink(ctx, ServerLink{SrcNodeID: normalEntryB.ID, DstNodeID: yuntuBackup.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassDirect, Weight: 0, RTTMs: 1, Enabled: true})
	require.NoError(t, err)
	_, err = svc.CreateLink(ctx, ServerLink{SrcNodeID: yuntuBackup.ID, DstNodeID: landing.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassDirect, Weight: 0, RTTMs: 1, Enabled: true})
	require.NoError(t, err)

	// Ultra-cheap backup_only ingress path: cost 2!
	_, err = svc.CreateLink(ctx, ServerLink{SrcNodeID: yuntuEntry.ID, DstNodeID: landing.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassDirect, Weight: 0, RTTMs: 2, Enabled: true})
	require.NoError(t, err)

	hopNames := func(hops []edgeproto.RouteHop) []string {
		out := make([]string, len(hops))
		for i, h := range hops {
			out[i] = h.NodeName
		}
		return out
	}

	// 1. Direct Dijkstra: normal path (cost 15000) MUST beat backup_only path (cost 2)!
	hops, cost, err := svc.FindShortestPath(ctx, normalEntryA.ID, landing.ID, nil)
	require.NoError(t, err)
	require.Equal(t, 15000, cost)
	require.Equal(t, []string{"po0-gz", "hyonix-hk", "hyonix-sg"}, hopNames(hops))

	// 2. SelectBestIngressAndRouteWithRTT: normalEntryA (15000 + client RTT 500 = 15500)
	//    MUST beat both normalEntryB->yuntu-hk (cost 2+1=3) AND yuntu-entry (cost 2+1=3)!
	entry, selHops, selCost, err := svc.SelectBestIngressAndRouteWithRTT(ctx, cnZoneID, landing.ID, nil, map[int64]int{
		normalEntryA.ID: 500,
		normalEntryB.ID: 1,
		yuntuEntry.ID:   1,
	})
	require.NoError(t, err)
	require.Equal(t, normalEntryA.ID, entry.ID)
	require.Equal(t, 15500, selCost)
	require.Equal(t, []string{"po0-gz", "hyonix-hk", "hyonix-sg"}, hopNames(selHops))

	// 3. Once the normal transit path goes down, backup_only path seamlessly takes over at its true cost (2)!
	_, err = svc.RecordHeartbeat(ctx, normalTransit.ID, EdgeHeartbeatUpdate{Status: EdgeNodeStatusOffline}, time.Now())
	require.NoError(t, err)

	failoverHops, failoverCost, err := svc.FindShortestPath(ctx, normalEntryA.ID, landing.ID, nil)
	require.NoError(t, err)
	require.Equal(t, 2, failoverCost)
	require.Equal(t, []string{"po0-gz", "yuntu-hk", "hyonix-sg"}, hopNames(failoverHops))

	failoverEntry, selFailoverHops, selFailoverCost, err := svc.SelectBestIngressAndRouteWithRTT(ctx, cnZoneID, landing.ID, nil, map[int64]int{
		normalEntryA.ID: 50,
		normalEntryB.ID: 5,
		yuntuEntry.ID:   1,
	})
	require.NoError(t, err)
	require.Equal(t, yuntuEntry.ID, failoverEntry.ID)
	require.Equal(t, 3, selFailoverCost)
	require.Equal(t, []string{"yuntu-entry", "hyonix-sg"}, hopNames(selFailoverHops))
}
