package service

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/jk-zhang-meta/berth/internal/pkg/edgeproto"
	"github.com/stretchr/testify/require"
)

func TestBerthEdgeLeaseService_MintRenewRevokeFailoverAndStrictEgress(t *testing.T) {
	ctx := context.Background()

	// Verify signing key generation, persistence, and reload.
	keyPath := filepath.Join(t.TempDir(), "edge_signing.key")
	pub1, priv1, kid1, err := LoadOrGenerateEdgeSigningKey("", keyPath)
	require.NoError(t, err)
	pub2, _, kid2, err := LoadOrGenerateEdgeSigningKey("", keyPath)
	require.NoError(t, err)
	require.Equal(t, pub1, pub2)
	require.Equal(t, kid1, kid2)

	revSeq := int64(1)
	zoneStore := NewMemoryZoneStore(true)
	zoneSvc := NewBerthZoneServiceWithStore(zoneStore)
	grantStore := NewMemoryLandingGrantStore(zoneStore, &revSeq)
	grantSvc := NewBerthLandingGrantServiceWithStore(grantStore)
	leaseStore := NewMemoryEdgeLeaseStore(&revSeq)
	leaseSvc := NewBerthEdgeLeaseServiceWithStore(leaseStore, zoneSvc, grantSvc, pub1, priv1, kid1)

	zones, err := zoneSvc.ListZones(ctx)
	require.NoError(t, err)
	zoneBySlug := map[string]int64{}
	for _, z := range zones {
		zoneBySlug[z.Slug] = z.ID
	}

	hb := time.Now()
	relayCN, err := zoneSvc.CreateNode(ctx, EdgeNode{Name: "gz-relay", ZoneID: zoneBySlug["cn_mainland"], Roles: []string{EdgeRoleIngressRelay}, TunnelAddr: "10.0.1.1:9443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &hb})
	require.NoError(t, err)
	landingJP1, err := zoneSvc.CreateNode(ctx, EdgeNode{Name: "tokyo-1", ZoneID: zoneBySlug["overseas"], Roles: []string{EdgeRoleLanding}, TunnelAddr: "10.0.2.1:9443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &hb, ExitCountryCode: "JP", ExitTimezone: "Asia/Tokyo", ExitLocale: "ja_JP.UTF-8"})
	require.NoError(t, err)
	landingJP2, err := zoneSvc.CreateNode(ctx, EdgeNode{Name: "tokyo-2", ZoneID: zoneBySlug["overseas"], Roles: []string{EdgeRoleLanding}, TunnelAddr: "10.0.2.2:9443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &hb, ExitCountryCode: "JP", ExitTimezone: "Asia/Tokyo", ExitLocale: "ja_JP.UTF-8"})
	require.NoError(t, err)
	landingUS, err := zoneSvc.CreateNode(ctx, EdgeNode{Name: "houston-1", ZoneID: zoneBySlug["overseas"], Roles: []string{EdgeRoleLanding}, TunnelAddr: "10.0.3.1:9443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &hb, ExitCountryCode: "US", ExitTimezone: "America/Chicago", ExitLocale: "en_US.UTF-8"})
	require.NoError(t, err)

	_, err = zoneSvc.CreateLink(ctx, ServerLink{SrcNodeID: relayCN.ID, DstNodeID: landingJP1.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassIPLC, Weight: 10, RTTMs: 30, Enabled: true})
	require.NoError(t, err)
	_, err = zoneSvc.CreateLink(ctx, ServerLink{SrcNodeID: relayCN.ID, DstNodeID: landingJP2.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassIPLC, Weight: 10, RTTMs: 35, Enabled: true})
	require.NoError(t, err)
	_, err = zoneSvc.CreateLink(ctx, ServerLink{SrcNodeID: relayCN.ID, DstNodeID: landingUS.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassDirect, Weight: 20, RTTMs: 120, Enabled: true})
	require.NoError(t, err)

	grant, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{
		NodeID:        landingJP1.ID,
		GranteeUserID: 42,
		MaxBytes:      1024 * 1024,
	})
	require.NoError(t, err)
	grantJP2, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{
		NodeID:        landingJP2.ID,
		GranteeUserID: 42,
		MaxBytes:      1024 * 1024,
	})
	require.NoError(t, err)

	// Mint lease for CN user targeting tokyo-1.
	minted, err := leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID:          42,
		APIKeyID:        77,
		WorkSessionID:   1001,
		Platform:        "openai",
		AccountID:       501,
		CageID:          88,
		CageEpoch:       2,
		GrantID:         grant.ID,
		LandingNodeID:   landingJP1.ID,
		PeerCountryCode: "CN",
	})
	require.NoError(t, err)
	require.Equal(t, "cn_mainland", minted.ClientZone)
	require.Equal(t, relayCN.ID, minted.IngressNode.ID)
	require.Equal(t, "Asia/Tokyo", minted.Cage.Timezone)
	require.Equal(t, edgeproto.DefaultFabricServiceTag, minted.ServiceTag)
	require.Equal(t, edgeproto.DefaultFabricTrafficClass, minted.TrafficClass)
	require.Len(t, minted.RouteChain, 2)

	// Verify signed Ed25519 lease token & signed RevocationSnapshot!
	claims, err := edgeproto.VerifyLease(pub1, minted.Token, time.Now())
	require.NoError(t, err)
	require.Equal(t, minted.LeaseID, claims.LeaseID)
	require.Equal(t, int64(88), claims.CageID)
	require.Equal(t, int64(2), claims.CageEpoch)
	require.Equal(t, edgeproto.DefaultFabricServiceTag, claims.ServiceTag)
	require.Equal(t, edgeproto.DefaultFabricTrafficClass, claims.TrafficClass)

	snap, err := leaseSvc.BuildRevocationSnapshot(ctx, time.Now())
	require.NoError(t, err)
	require.NoError(t, edgeproto.VerifyAndAuthorize(pub1, snap, claims, time.Now()))

	// Renew increments lease_epoch.
	renewed, err := leaseSvc.RenewLease(ctx, 42, minted.LeaseID)
	require.NoError(t, err)
	require.Equal(t, int64(2), renewed.LeaseEpoch)

	// Failover with a same-cohort JP candidate returns Action="switched" + fresh signed lease!
	foSame, err := leaseSvc.CoordinateFailover(ctx, EdgeFailoverRequest{
		LeaseID:         minted.LeaseID,
		FailedAccountID: 501,
		StatusCode:      429,
		Candidates: []FailoverCandidate{
			{AccountID: 502, CageID: 89, CageEpoch: 1, GrantID: grantJP2.ID, LandingNodeID: landingJP2.ID, CohortTimezone: "Asia/Tokyo", CohortCountryCode: "JP", CohortLocale: "ja_JP.UTF-8"},
		},
	})
	require.NoError(t, err)
	require.Equal(t, "switched", foSame.Action)
	require.NotNil(t, foSame.Lease)
	require.Equal(t, int64(502), foSame.Lease.AccountID)

	// Failover with ONLY cross-cohort US candidate MUST NOT switch silently; returns cage_rebind_required!
	foCross, err := leaseSvc.CoordinateFailover(ctx, EdgeFailoverRequest{
		LeaseID:         minted.LeaseID,
		FailedAccountID: 501,
		StatusCode:      529,
		Candidates: []FailoverCandidate{
			{AccountID: 601, CageID: 90, CageEpoch: 1, LandingNodeID: landingUS.ID, CohortTimezone: "America/Chicago", CohortCountryCode: "US", CohortLocale: "en_US.UTF-8"},
		},
	})
	require.NoError(t, err)
	require.Equal(t, "cage_rebind_required", foCross.Action)
	require.Nil(t, foCross.Lease)
	require.NotNil(t, foCross.RecommendedCohort)
	require.Equal(t, "America/Chicago", foCross.RecommendedCohort.CohortTimezone)

	// Revoke lease -> next RevocationSnapshot rejects original lease claims immediately!
	newSeq, err := leaseSvc.RevokeLease(ctx, 42, false, minted.LeaseID)
	require.NoError(t, err)
	require.Greater(t, newSeq, int64(1))
	snapAfter, err := leaseSvc.BuildRevocationSnapshot(ctx, time.Now())
	require.NoError(t, err)
	require.ErrorIs(t, edgeproto.VerifyAndAuthorize(pub1, snapAfter, claims, time.Now()), edgeproto.ErrLeaseRevoked)

	// EDGE_DATA_PLANE_STRICT=true blocks direct AI provider egress from Central.
	leaseSvc.SetEdgeDataPlaneStrict(true)
	require.ErrorIs(t, leaseSvc.AssertDirectProviderEgressAllowed(), ErrCentralDirectEgressBlocked)

	// OAuth task dispatch to Landing node.
	task := leaseSvc.EnqueueOAuthTask(EdgeOAuthTask{
		NodeID:    landingJP1.ID,
		AccountID: 501,
		Kind:      "token_refresh",
		TargetURL: "https://auth.openai.com/oauth/token",
		Method:    "POST",
	})
	pending := leaseSvc.ListPendingOAuthTasks(landingJP1.ID)
	require.Len(t, pending, 1)
	require.Equal(t, task.TaskID, pending[0].TaskID)
	doneTask, err := leaseSvc.CompleteOAuthTask(landingJP1.ID, task.TaskID, 200, `{"ok":true}`, "")
	require.NoError(t, err)
	require.Equal(t, "completed", doneTask.Status)
	require.Empty(t, leaseSvc.ListPendingOAuthTasks(landingJP1.ID))
}

type failoverAutoStore struct {
	*MemoryEdgeLeaseStore
	candidates []FailoverCandidate
}

func (f *failoverAutoStore) ListAuthorizedFailoverCandidates(_ context.Context, _, _ int64, _ string, excludeAccountID int64) ([]FailoverCandidate, error) {
	var out []FailoverCandidate
	for _, c := range f.candidates {
		if c.AccountID != excludeAccountID {
			out = append(out, c)
		}
	}
	return out, nil
}

func TestBerthEdgeLeaseService_CoordinateFailoverAutoResolvesCandidatesFromStore(t *testing.T) {
	ctx := context.Background()
	pub, priv, kid, err := LoadOrGenerateEdgeSigningKey("", filepath.Join(t.TempDir(), "k.pem"))
	require.NoError(t, err)

	revSeq := int64(1)
	zoneStore := NewMemoryZoneStore(true)
	zoneSvc := NewBerthZoneServiceWithStore(zoneStore)
	grantStore := NewMemoryLandingGrantStore(zoneStore, &revSeq)
	grantSvc := NewBerthLandingGrantServiceWithStore(grantStore)
	autoStore := &failoverAutoStore{MemoryEdgeLeaseStore: NewMemoryEdgeLeaseStore(&revSeq)}
	leaseSvc := NewBerthEdgeLeaseServiceWithStore(autoStore, zoneSvc, grantSvc, pub, priv, kid)

	zones, err := zoneSvc.ListZones(ctx)
	require.NoError(t, err)
	zoneBySlug := map[string]int64{}
	for _, z := range zones {
		zoneBySlug[z.Slug] = z.ID
	}
	hb := time.Now()
	relay, err := zoneSvc.CreateNode(ctx, EdgeNode{Name: "relay-1", ZoneID: zoneBySlug["overseas"], Roles: []string{EdgeRoleIngressRelay}, TunnelAddr: "10.1.0.1:9443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &hb})
	require.NoError(t, err)
	sg1, err := zoneSvc.CreateNode(ctx, EdgeNode{Name: "sg-1", ZoneID: zoneBySlug["overseas"], Roles: []string{EdgeRoleLanding}, TunnelAddr: "10.1.1.1:9443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &hb, ExitCountryCode: "SG", ExitTimezone: "Asia/Singapore", ExitLocale: "en_SG.UTF-8"})
	require.NoError(t, err)
	sg2, err := zoneSvc.CreateNode(ctx, EdgeNode{Name: "sg-2", ZoneID: zoneBySlug["overseas"], Roles: []string{EdgeRoleLanding}, TunnelAddr: "10.1.1.2:9443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &hb, ExitCountryCode: "SG", ExitTimezone: "Asia/Singapore", ExitLocale: "en_SG.UTF-8"})
	require.NoError(t, err)
	us1, err := zoneSvc.CreateNode(ctx, EdgeNode{Name: "us-1", ZoneID: zoneBySlug["overseas"], Roles: []string{EdgeRoleLanding}, TunnelAddr: "10.1.2.1:9443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &hb, ExitCountryCode: "US", ExitTimezone: "America/Los_Angeles", ExitLocale: "en_US.UTF-8"})
	require.NoError(t, err)
	for _, dst := range []*EdgeNode{sg1, sg2, us1} {
		_, err = zoneSvc.CreateLink(ctx, ServerLink{SrcNodeID: relay.ID, DstNodeID: dst.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassDirect, Weight: 10, RTTMs: 25, Enabled: true})
		require.NoError(t, err)
	}

	gSG1, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{NodeID: sg1.ID, GranteeUserID: 7, MaxBytes: 1024 * 1024})
	require.NoError(t, err)
	gSG2, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{NodeID: sg2.ID, GranteeUserID: 7, MaxBytes: 1024 * 1024})
	require.NoError(t, err)
	gUS1, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{NodeID: us1.ID, GranteeUserID: 7, MaxBytes: 1024 * 1024})
	require.NoError(t, err)

	minted, err := leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID: 7, APIKeyID: 9, WorkSessionID: 101, Platform: "anthropic",
		AccountID: 23, CageID: 23, CageEpoch: 1, GrantID: gSG1.ID, LandingNodeID: sg1.ID,
	})
	require.NoError(t, err)

	// 1. Edge sends empty Candidates -> Central auto-discovers same-cohort sg2 account #29 -> Action="switched"!
	autoStore.candidates = []FailoverCandidate{
		{AccountID: 24, CageID: 24, CageEpoch: 1, GrantID: gUS1.ID, LandingNodeID: us1.ID, CohortTimezone: "America/Los_Angeles", CohortCountryCode: "US", CohortLocale: "en_US.UTF-8"},
		{AccountID: 29, CageID: 29, CageEpoch: 1, GrantID: gSG2.ID, LandingNodeID: sg2.ID, CohortTimezone: "Asia/Singapore", CohortCountryCode: "SG", CohortLocale: "en_SG.UTF-8"},
	}
	foSame, err := leaseSvc.CoordinateFailover(ctx, EdgeFailoverRequest{
		LeaseID: minted.LeaseID, FailedAccountID: 23, StatusCode: 429,
	})
	require.NoError(t, err)
	require.Equal(t, "switched", foSame.Action)
	require.NotNil(t, foSame.Lease)
	require.Equal(t, int64(29), foSame.Lease.AccountID)

	// 2. When only cross-cohort US account #24 remains -> returns cage_rebind_required WITH RecommendedCohort!
	autoStore.candidates = []FailoverCandidate{
		{AccountID: 24, CageID: 24, CageEpoch: 1, GrantID: gUS1.ID, LandingNodeID: us1.ID, CohortTimezone: "America/Los_Angeles", CohortCountryCode: "US", CohortLocale: "en_US.UTF-8"},
	}
	foCross, err := leaseSvc.CoordinateFailover(ctx, EdgeFailoverRequest{
		LeaseID: minted.LeaseID, FailedAccountID: 23, StatusCode: 429,
	})
	require.NoError(t, err)
	require.Equal(t, "cage_rebind_required", foCross.Action)
	require.Nil(t, foCross.Lease)
	require.NotNil(t, foCross.RecommendedCohort)
	require.Equal(t, int64(24), foCross.RecommendedCohort.AccountID)
	require.Equal(t, "America/Los_Angeles", foCross.RecommendedCohort.CohortTimezone)
}

func TestBerthEdgeLeaseService_RenewAllowsSignedBRT2HubHandoffAndRejectsLegacyDirectTransit(t *testing.T) {
	ctx := context.Background()
	pub, priv, kid, err := LoadOrGenerateEdgeSigningKey("", filepath.Join(t.TempDir(), "k-brt2.pem"))
	require.NoError(t, err)

	revSeq := int64(1)
	zoneStore := NewMemoryZoneStore(true)
	zoneSvc := NewBerthZoneServiceWithStore(zoneStore)
	grantStore := NewMemoryLandingGrantStore(zoneStore, &revSeq)
	grantSvc := NewBerthLandingGrantServiceWithStore(grantStore)
	leaseStore := NewMemoryEdgeLeaseStore(&revSeq)
	leaseSvc := NewBerthEdgeLeaseServiceWithStore(leaseStore, zoneSvc, grantSvc, pub, priv, kid)

	zones, err := zoneSvc.ListZones(ctx)
	require.NoError(t, err)
	zoneBySlug := map[string]int64{}
	for _, z := range zones {
		zoneBySlug[z.Slug] = z.ID
	}
	hb := time.Now()
	po0GZ, err := zoneSvc.CreateNode(ctx, EdgeNode{Name: "po0-gz", ZoneID: zoneBySlug["cn_mainland"], Roles: []string{EdgeRoleIngressRelay}, PublicAddr: "http://81.71.126.162:19443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &hb})
	require.NoError(t, err)
	hySG, err := zoneSvc.CreateNode(ctx, EdgeNode{Name: "hyonix-sg", ZoneID: zoneBySlug["overseas"], Roles: []string{EdgeRoleIngressRelay}, PublicAddr: "http://178.173.239.234:19443", TunnelAddr: "178.173.239.234:19443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &hb})
	require.NoError(t, err)
	legendSG, err := zoneSvc.CreateNode(ctx, EdgeNode{Name: "legend-sg", ZoneID: zoneBySlug["overseas"], Roles: []string{EdgeRoleLanding}, ConnectMode: ConnectModeReverseTunnel, Status: EdgeNodeStatusActive, LastHeartbeatAt: &hb})
	require.NoError(t, err)

	now := time.Now()
	_, err = zoneSvc.RecordHeartbeat(ctx, hySG.ID, EdgeHeartbeatUpdate{
		Status:             EdgeNodeStatusActive,
		MeasuredLinks:      []MeasuredPeerLink{{TargetNodeID: legendSG.ID, Reachable: true, RTTMs: 12, LinkClass: LinkClassReverseTunnel, MeasuredAtUnix: now.Unix()}},
		LiveReverseTunnels: []int64{legendSG.ID},
	}, now)
	require.NoError(t, err)

	grant, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{NodeID: legendSG.ID, GranteeUserID: 42, MaxBytes: 1024 * 1024})
	require.NoError(t, err)

	// 1. Mint + renew 3-hop signed BRT2 hub handoff lease for CN client -> MUST keep CN ingress & renew cleanly!
	minted, err := leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID:          42,
		APIKeyID:        77,
		WorkSessionID:   2001,
		Platform:        "openai",
		AccountID:       601,
		CageID:          101,
		CageEpoch:       1,
		GrantID:         grant.ID,
		LandingNodeID:   legendSG.ID,
		PeerCountryCode: "CN",
	})
	require.NoError(t, err)
	require.Equal(t, "cn_mainland", minted.ClientZone)
	require.Equal(t, po0GZ.ID, minted.IngressNode.ID)
	require.Len(t, minted.RouteChain, 3)
	require.Equal(t, []string{"po0-gz", "hyonix-sg", "legend-sg"}, []string{
		minted.RouteChain[0].NodeName,
		minted.RouteChain[1].NodeName,
		minted.RouteChain[2].NodeName,
	})
	require.Equal(t, LinkClassReverseTunnel, minted.RouteChain[2].LinkClass)

	renewed, err := leaseSvc.RenewLease(ctx, 42, minted.LeaseID)
	require.NoError(t, err)
	require.Equal(t, int64(2), renewed.LeaseEpoch)
	require.Len(t, renewed.RouteChain, 3)

	// 1b. If legend-sg reconnects to a different healthy BRT2 hub (hyonix-la), pre-landing
	// renewal seamlessly updates RouteChain in place to [po0-gz, hyonix-la, legend-sg] while
	// keeping the exact same LeaseID and LandingNodeID; if ALL hubs drop legend-sg, renewal
	// fails closed with ErrEdgeLeaseRevoked!
	hyLA, err := zoneSvc.CreateNode(ctx, EdgeNode{Name: "hyonix-la", ZoneID: zoneBySlug["overseas"], Roles: []string{EdgeRoleIngressRelay}, PublicAddr: "http://38.240.55.68:19443", TunnelAddr: "38.240.55.68:19443", Status: EdgeNodeStatusActive})
	require.NoError(t, err)
	nowMove := time.Now().Add(time.Second)
	_, err = zoneSvc.RecordHeartbeat(ctx, hySG.ID, EdgeHeartbeatUpdate{
		Status:             EdgeNodeStatusActive,
		MeasuredLinks:      []MeasuredPeerLink{},
		LiveReverseTunnels: []int64{},
	}, nowMove)
	require.NoError(t, err)
	_, err = zoneSvc.RecordHeartbeat(ctx, hyLA.ID, EdgeHeartbeatUpdate{
		Status:             EdgeNodeStatusActive,
		MeasuredLinks:      []MeasuredPeerLink{{TargetNodeID: legendSG.ID, Reachable: true, RTTMs: 18, LinkClass: LinkClassReverseTunnel, MeasuredAtUnix: nowMove.Unix()}},
		LiveReverseTunnels: []int64{legendSG.ID},
	}, nowMove)
	require.NoError(t, err)
	renewedHub, err := leaseSvc.RenewLease(ctx, 42, minted.LeaseID)
	require.NoError(t, err)
	require.Equal(t, minted.LeaseID, renewedHub.LeaseID)
	require.Equal(t, legendSG.ID, renewedHub.LandingNode.ID)
	require.Equal(t, "renew_route_failover", renewedHub.ZoneSource)
	require.Equal(t, []string{"po0-gz", "hyonix-la", "legend-sg"}, []string{
		renewedHub.RouteChain[0].NodeName,
		renewedHub.RouteChain[1].NodeName,
		renewedHub.RouteChain[2].NodeName,
	})
	storedHubRec, err := leaseStore.GetLease(ctx, minted.LeaseID)
	require.NoError(t, err)
	require.Equal(t, hyLA.ID, storedHubRec.RouteChain[1].NodeID)

	// Dropping legend-sg from hyonix-la as well leaves zero live reverse tunnels -> fail closed!
	nowDrop := nowMove.Add(time.Second)
	_, err = zoneSvc.RecordHeartbeat(ctx, hyLA.ID, EdgeHeartbeatUpdate{
		Status:             EdgeNodeStatusActive,
		MeasuredLinks:      []MeasuredPeerLink{},
		LiveReverseTunnels: []int64{},
	}, nowDrop)
	require.NoError(t, err)
	_, err = leaseSvc.RenewLease(ctx, 42, minted.LeaseID)
	require.ErrorIs(t, err, ErrEdgeLeaseRevoked)

	// 2. Persisted legacy 3-hop direct transit lease MUST still fail closed on renewal!
	legacyRec := WorkSessionLeaseRecord{
		LeaseID:       "legacy-3hop-direct",
		UserID:        42,
		AccountID:     601,
		LandingNodeID: hySG.ID,
		IngressNodeID: po0GZ.ID,
		RouteChain: []edgeproto.RouteHop{
			{NodeID: po0GZ.ID, NodeName: "po0-gz", Role: EdgeRoleIngressRelay, LinkClass: LinkClassDirect},
			{NodeID: 999, NodeName: "retired-transit", Role: EdgeRoleTransit, LinkClass: LinkClassIPLC},
			{NodeID: hySG.ID, NodeName: "hyonix-sg", Role: EdgeRoleLanding, LinkClass: LinkClassDirect},
		},
		LeaseEpoch: 1,
		RevSeq:     1,
		ExpiresAt:  now.Add(10 * time.Minute),
		CreatedAt:  now,
	}
	require.NoError(t, leaseStore.InsertLease(ctx, legacyRec))
	_, err = leaseSvc.RenewLease(ctx, 42, legacyRec.LeaseID)
	require.ErrorIs(t, err, ErrEdgeLeaseRevoked)
}

type failover403TrackingStore struct {
	*MemoryEdgeLeaseStore
	candidates     []FailoverCandidate
	cooldownUntil  map[int64]time.Time
	cooldownReason map[int64]string
	cooldownErr    error
	cageOverrides  map[int64]struct {
		tz, cc, locale string
	}
	mu sync.Mutex
}

func (f *failover403TrackingStore) ListAuthorizedFailoverCandidates(_ context.Context, _, _ int64, _ string, excludeAccountID int64) ([]FailoverCandidate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now()
	var out []FailoverCandidate
	for _, c := range f.candidates {
		if c.AccountID == excludeAccountID {
			continue
		}
		if until, ok := f.cooldownUntil[c.AccountID]; ok && now.Before(until) {
			continue
		}
		out = append(out, c)
	}
	return out, nil
}

func (f *failover403TrackingStore) SetAccountTempUnschedulable(_ context.Context, accountID int64, until time.Time, reason string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.cooldownErr != nil {
		return f.cooldownErr
	}
	if f.cooldownUntil == nil {
		f.cooldownUntil = make(map[int64]time.Time)
	}
	if f.cooldownReason == nil {
		f.cooldownReason = make(map[int64]string)
	}
	if existing, ok := f.cooldownUntil[accountID]; !ok || existing.Before(until) {
		f.cooldownUntil[accountID] = until
		f.cooldownReason[accountID] = reason
	}
	return nil
}

func (f *failover403TrackingStore) ResolveAccountCageState(_ context.Context, accountID int64) (int64, int64, string, string, string, string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if ov, ok := f.cageOverrides[accountID]; ok {
		return accountID, 1, CageGateStateOpen, ov.tz, ov.cc, ov.locale, true, nil
	}
	return 0, 0, "", "", "", "", false, nil
}

func TestIsAccountLevel403ForFailover(t *testing.T) {
	positives := []string{
		`{"type":"error","error":{"type":"permission_error","code":"oauth_org_not_allowed","message":"OAuth authentication is currently not allowed for this organization."}}`,
		`{"error":{"type":"permission_error","message":"Claude Code can't use your Claude subscription, usually because your plan has ended or a payment is past due"}}`,
		`{"error":{"message":"Your organization has been disabled"}}`,
		`{"error":{"code":"insufficient_quota","message":"Your credit balance is too low to access the Anthropic API."}}`,
		`{"error":{"code":"grok_oauth_entitlement_denied","message":"entitlement denied"}}`,
		`{"error":{"code":"account_suspended","message":"account suspended"}}`,
		`{"error":{"message":"Your account has been suspended"}}`,
		`{"error":{"code":"account_disabled","message":"Account disabled"}}`,
	}
	for _, body := range positives {
		require.True(t, IsAccountLevel403ForFailover([]byte(body)), "expected positive match for %s", body)
	}

	negatives := []string{
		``,
		`<html><head><title>Attention Required! | Cloudflare</title></head><body>cf-ray</body></html>`,
		`{"error":{"code":"account_suspended","message":"Attention Required! Cloudflare cf-ray"}}`,
		`{"error":{"code":"account_suspended","message":"This prompt violates our usage policy."}}`,
		`{"error":{"code":"permission_error","message":"not_account_disabled"}}`,
		`{"error":{"cloudflare_error":true,"code":1010,"message":"account_suspended"}}`,
		`{"type":"error","error":{"type":"permission_error","message":"This prompt violates our usage policy."}}`,
		`{"type":"error","error":{"type":"permission_error","message":"This model is not allowed for this organization"}}`,
		`{"type":"error","error":{"type":"permission_error","message":"Your organization does not have access to claude-opus-4-6"}}`,
		`{"type":"error","error":{"type":"permission_error","message":"Your account has been denied access to this model"}}`,
		`{"note":"oauth_org_not_allowed mentioned in non-error field"}`,
		`not-valid-json oauth_org_not_allowed`,
	}
	for _, body := range negatives {
		require.False(t, IsAccountLevel403ForFailover([]byte(body)), "expected negative match for %s", body)
	}
}

func TestBerthEdgeLeaseService_CoordinateFailover403AccountLevelAndBlastRadius(t *testing.T) {
	ctx := context.Background()
	pub, priv, kid, err := LoadOrGenerateEdgeSigningKey("", filepath.Join(t.TempDir(), "k403.pem"))
	require.NoError(t, err)

	revSeq := int64(1)
	zoneStore := NewMemoryZoneStore(true)
	zoneSvc := NewBerthZoneServiceWithStore(zoneStore)
	grantStore := NewMemoryLandingGrantStore(zoneStore, &revSeq)
	grantSvc := NewBerthLandingGrantServiceWithStore(grantStore)
	trackStore := &failover403TrackingStore{MemoryEdgeLeaseStore: NewMemoryEdgeLeaseStore(&revSeq)}
	leaseSvc := NewBerthEdgeLeaseServiceWithStore(trackStore, zoneSvc, grantSvc, pub, priv, kid)

	zones, err := zoneSvc.ListZones(ctx)
	require.NoError(t, err)
	zoneBySlug := map[string]int64{}
	for _, z := range zones {
		zoneBySlug[z.Slug] = z.ID
	}
	hb := time.Now()
	relay, err := zoneSvc.CreateNode(ctx, EdgeNode{Name: "relay-1", ZoneID: zoneBySlug["overseas"], Roles: []string{EdgeRoleIngressRelay}, TunnelAddr: "10.2.0.1:9443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &hb})
	require.NoError(t, err)
	sg1, err := zoneSvc.CreateNode(ctx, EdgeNode{Name: "sg-1", ZoneID: zoneBySlug["overseas"], Roles: []string{EdgeRoleLanding}, TunnelAddr: "10.2.1.1:9443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &hb, ExitCountryCode: "SG", ExitTimezone: "Asia/Singapore", ExitLocale: "en_SG.UTF-8"})
	require.NoError(t, err)
	sg2, err := zoneSvc.CreateNode(ctx, EdgeNode{Name: "sg-2", ZoneID: zoneBySlug["overseas"], Roles: []string{EdgeRoleLanding}, TunnelAddr: "10.2.1.2:9443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &hb, ExitCountryCode: "SG", ExitTimezone: "Asia/Singapore", ExitLocale: "en_SG.UTF-8"})
	require.NoError(t, err)
	us1, err := zoneSvc.CreateNode(ctx, EdgeNode{Name: "us-1", ZoneID: zoneBySlug["overseas"], Roles: []string{EdgeRoleLanding}, TunnelAddr: "10.2.2.1:9443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &hb, ExitCountryCode: "US", ExitTimezone: "America/Chicago", ExitLocale: "en_US.UTF-8"})
	require.NoError(t, err)
	for _, dst := range []*EdgeNode{sg1, sg2, us1} {
		_, err = zoneSvc.CreateLink(ctx, ServerLink{SrcNodeID: relay.ID, DstNodeID: dst.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassDirect, Weight: 10, RTTMs: 20, Enabled: true})
		require.NoError(t, err)
	}

	gSG1, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{NodeID: sg1.ID, GranteeUserID: 7, MaxBytes: 1024 * 1024})
	require.NoError(t, err)
	gSG2, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{NodeID: sg2.ID, GranteeUserID: 7, MaxBytes: 1024 * 1024})
	require.NoError(t, err)
	gUS1, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{NodeID: us1.ID, GranteeUserID: 7, MaxBytes: 1024 * 1024})
	require.NoError(t, err)

	oauth403 := `{"type":"error","error":{"type":"permission_error","code":"oauth_org_not_allowed","message":"OAuth authentication is currently not allowed for this organization."}}`

	// 1. Non-account 403 (content/WAF) MUST return not_eligible with ZERO cooldown.
	l1, err := leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID: 7, APIKeyID: 9, WorkSessionID: 301, Platform: "anthropic",
		AccountID: 26, CageID: 26, CageEpoch: 1, GrantID: gSG1.ID, LandingNodeID: sg1.ID,
	})
	require.NoError(t, err)
	trackStore.candidates = []FailoverCandidate{
		{AccountID: 30, CageID: 30, CageEpoch: 1, GrantID: gUS1.ID, LandingNodeID: us1.ID, CohortTimezone: "America/Chicago", CohortCountryCode: "US", CohortLocale: "en_US.UTF-8"},
	}
	notElig, err := leaseSvc.CoordinateFailover(ctx, EdgeFailoverRequest{
		LeaseID:         l1.LeaseID,
		FailedAccountID: 26,
		StatusCode:      403,
		ErrorBody:       `{"error":{"type":"permission_error","message":"This prompt violates usage policy"}}`,
	})
	require.NoError(t, err)
	require.Equal(t, "not_eligible", notElig.Action)
	require.Empty(t, trackStore.cooldownUntil)

	// 2. Account-level 403 with cross-cohort Account 30 cools down Account 26 and returns cage_rebind_required!
	//    Rebind offer alone MUST NOT burn switch budget before the replacement lease is actually minted.
	foRebind, err := leaseSvc.CoordinateFailover(ctx, EdgeFailoverRequest{
		LeaseID:         l1.LeaseID,
		FailedAccountID: 26,
		StatusCode:      403,
		ErrorBody:       oauth403,
	})
	require.NoError(t, err)
	require.Equal(t, "cage_rebind_required", foRebind.Action)
	require.NotNil(t, foRebind.RecommendedCohort)
	require.Equal(t, int64(30), foRebind.RecommendedCohort.AccountID)
	require.Contains(t, trackStore.cooldownUntil, int64(26))
	require.Contains(t, trackStore.cooldownReason[26], "oauth_org_not_allowed")

	// Before MintLease completes rebind on Account 30, retrying failover on l1 still returns the offer (budget unspent!).
	foRebindRetry, err := leaseSvc.CoordinateFailover(ctx, EdgeFailoverRequest{
		LeaseID:         l1.LeaseID,
		FailedAccountID: 26,
		StatusCode:      403,
		ErrorBody:       oauth403,
	})
	require.NoError(t, err)
	require.Equal(t, "cage_rebind_required", foRebindRetry.Action)

	// 3. Once MintLease actually mints the rebound lease on Account 30 in session 301, the switch budget
	//    is consumed, so a subsequent 403 on Account 30 hits blast-radius cap (max 1 switch)!
	l2, err := leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID: 7, APIKeyID: 9, WorkSessionID: 301, Platform: "anthropic",
		AccountID: 30, CageID: 30, CageEpoch: 1, GrantID: gUS1.ID, LandingNodeID: us1.ID,
	})
	require.NoError(t, err)
	trackStore.candidates = []FailoverCandidate{
		{AccountID: 31, CageID: 31, CageEpoch: 1, GrantID: gSG2.ID, LandingNodeID: sg2.ID, CohortTimezone: "Asia/Singapore", CohortCountryCode: "SG", CohortLocale: "en_SG.UTF-8"},
	}
	capped, err := leaseSvc.CoordinateFailover(ctx, EdgeFailoverRequest{
		LeaseID:         l2.LeaseID,
		FailedAccountID: 30,
		StatusCode:      403,
		ErrorBody:       oauth403,
	})
	require.NoError(t, err)
	require.Equal(t, "blast_radius_capped", capped.Action)
	require.NotContains(t, trackStore.cooldownUntil, int64(30))

	// 4. Same-cohort account-level 403 switches transparently in a fresh session (302),
	//    AND concurrent duplicate 403 reports on the SAME lease allow strictly ONE switch (P1-5)!
	l3, err := leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID: 7, APIKeyID: 9, WorkSessionID: 302, Platform: "anthropic",
		AccountID: 26, CageID: 26, CageEpoch: 1, GrantID: gSG1.ID, LandingNodeID: sg1.ID,
	})
	require.NoError(t, err)
	trackStore.candidates = []FailoverCandidate{
		{AccountID: 29, CageID: 29, CageEpoch: 1, GrantID: gSG2.ID, LandingNodeID: sg2.ID, CohortTimezone: "Asia/Singapore", CohortCountryCode: "SG", CohortLocale: "en_SG.UTF-8"},
	}
	var wg sync.WaitGroup
	results := make([]*EdgeFailoverResponse, 2)
	errs := make([]error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx], errs[idx] = leaseSvc.CoordinateFailover(ctx, EdgeFailoverRequest{
				LeaseID:         l3.LeaseID,
				FailedAccountID: 26,
				StatusCode:      403,
				ErrorBody:       oauth403,
			})
		}(i)
	}
	wg.Wait()
	require.NoError(t, errs[0])
	require.NoError(t, errs[1])
	actions := []string{results[0].Action, results[1].Action}
	require.ElementsMatch(t, []string{"switched", "blast_radius_capped"}, actions)

	// 5. Standalone lease lineage WITHOUT WorkSessionID (WorkSessionID == 0, P1-5):
	//    1st switch returns replacement lease -> 2nd 403 on replacement lease is blast_radius_capped!
	lZeroWS, err := leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID: 7, APIKeyID: 9, WorkSessionID: 0, Platform: "anthropic",
		AccountID: 26, CageID: 26, CageEpoch: 1, GrantID: gSG1.ID, LandingNodeID: sg1.ID,
	})
	require.NoError(t, err)
	trackStore.candidates = []FailoverCandidate{
		{AccountID: 29, CageID: 29, CageEpoch: 1, GrantID: gSG2.ID, LandingNodeID: sg2.ID, CohortTimezone: "Asia/Singapore", CohortCountryCode: "SG", CohortLocale: "en_SG.UTF-8"},
		{AccountID: 30, CageID: 30, CageEpoch: 1, GrantID: gUS1.ID, LandingNodeID: us1.ID, CohortTimezone: "America/Chicago", CohortCountryCode: "US", CohortLocale: "en_US.UTF-8"},
	}
	foZero1, err := leaseSvc.CoordinateFailover(ctx, EdgeFailoverRequest{
		LeaseID: lZeroWS.LeaseID, FailedAccountID: 26, StatusCode: 403, ErrorBody: oauth403,
	})
	require.NoError(t, err)
	require.Equal(t, "switched", foZero1.Action)
	require.NotNil(t, foZero1.Lease)
	foZero2, err := leaseSvc.CoordinateFailover(ctx, EdgeFailoverRequest{
		LeaseID: foZero1.Lease.LeaseID, FailedAccountID: 29, StatusCode: 403, ErrorBody: oauth403,
	})
	require.NoError(t, err)
	require.Equal(t, "blast_radius_capped", foZero2.Action)

	// 6. Conflicting candidate vs authoritative cage cohort (P0-1) MUST NEVER silently switch!
	lP0, err := leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID: 7, APIKeyID: 9, WorkSessionID: 304, Platform: "anthropic",
		AccountID: 26, CageID: 26, CageEpoch: 1, GrantID: gSG1.ID, LandingNodeID: sg1.ID,
	})
	require.NoError(t, err)
	trackStore.cageOverrides = map[int64]struct{ tz, cc, locale string }{
		29: {tz: "America/Chicago", cc: "US", locale: "en_US.UTF-8"},
	}
	trackStore.candidates = []FailoverCandidate{
		// Candidate claims SG, but authoritative account_cages resolves to America/Chicago / US!
		{AccountID: 29, CageID: 29, CageEpoch: 1, GrantID: gSG2.ID, LandingNodeID: sg2.ID, CohortTimezone: "Asia/Singapore", CohortCountryCode: "SG", CohortLocale: "en_SG.UTF-8"},
	}
	foConflict, err := leaseSvc.CoordinateFailover(ctx, EdgeFailoverRequest{
		LeaseID: lP0.LeaseID, FailedAccountID: 26, StatusCode: 403, ErrorBody: oauth403,
	})
	require.NoError(t, err)
	require.Equal(t, "cage_rebind_required", foConflict.Action)
	require.Nil(t, foConflict.Lease)
	require.NotNil(t, foConflict.RecommendedCohort)
	require.Equal(t, "America/Chicago", foConflict.RecommendedCohort.CohortTimezone)
	require.Equal(t, "US", foConflict.RecommendedCohort.CohortCountryCode)
	trackStore.cageOverrides = nil

	// 6b. Conflicting candidate vs fresh landing node metadata when cage row is ABSENT (P0-1):
	//     Candidate claims SG on us1 (whose fresh landingNode exit metadata is America/Chicago/US),
	//     MintLease MUST use fresh landingNode cohort (NOT stale candidate fields) and reject silent switch!
	lP0b, err := leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID: 7, APIKeyID: 9, WorkSessionID: 306, Platform: "anthropic",
		AccountID: 26, CageID: 26, CageEpoch: 1, GrantID: gSG1.ID, LandingNodeID: sg1.ID,
	})
	require.NoError(t, err)
	trackStore.candidates = []FailoverCandidate{
		{AccountID: 30, CageID: 30, CageEpoch: 1, GrantID: gUS1.ID, LandingNodeID: us1.ID, CohortTimezone: "Asia/Singapore", CohortCountryCode: "SG", CohortLocale: "en_SG.UTF-8"},
	}
	foLandingConflict, err := leaseSvc.CoordinateFailover(ctx, EdgeFailoverRequest{
		LeaseID: lP0b.LeaseID, FailedAccountID: 26, StatusCode: 403, ErrorBody: oauth403,
	})
	require.NoError(t, err)
	require.Equal(t, "cage_rebind_required", foLandingConflict.Action)
	require.Nil(t, foLandingConflict.Lease)
	require.NotNil(t, foLandingConflict.RecommendedCohort)
	require.Equal(t, "America/Chicago", foLandingConflict.RecommendedCohort.CohortTimezone)
	require.Equal(t, "US", foLandingConflict.RecommendedCohort.CohortCountryCode)

	// 7. Account-level 403 with NO remaining candidates returns no_candidate AND does NOT burn switch budget!
	l4, err := leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID: 7, APIKeyID: 9, WorkSessionID: 303, Platform: "anthropic",
		AccountID: 26, CageID: 26, CageEpoch: 1, GrantID: gSG1.ID, LandingNodeID: sg1.ID,
	})
	require.NoError(t, err)
	trackStore.candidates = nil
	noCand, err := leaseSvc.CoordinateFailover(ctx, EdgeFailoverRequest{
		LeaseID:         l4.LeaseID,
		FailedAccountID: 26,
		StatusCode:      403,
		ErrorBody:       oauth403,
	})
	require.NoError(t, err)
	require.Equal(t, "no_candidate", noCand.Action)
	require.Nil(t, noCand.RecommendedCohort)

	// Once a candidate appears in session 303, switch still succeeds because no_candidate did not burn the cap!
	trackStore.candidates = []FailoverCandidate{
		{AccountID: 29, CageID: 29, CageEpoch: 1, GrantID: gSG2.ID, LandingNodeID: sg2.ID, CohortTimezone: "Asia/Singapore", CohortCountryCode: "SG", CohortLocale: "en_SG.UTF-8"},
	}
	foAfterNoCand, err := leaseSvc.CoordinateFailover(ctx, EdgeFailoverRequest{
		LeaseID: l4.LeaseID, FailedAccountID: 26, StatusCode: 403, ErrorBody: oauth403,
	})
	require.NoError(t, err)
	require.Equal(t, "switched", foAfterNoCand.Action)

	// 8. Cooldown persistence failure (P1-9) fails closed and returns error without silently switching!
	lErr, err := leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID: 7, APIKeyID: 9, WorkSessionID: 305, Platform: "anthropic",
		AccountID: 26, CageID: 26, CageEpoch: 1, GrantID: gSG1.ID, LandingNodeID: sg1.ID,
	})
	require.NoError(t, err)
	trackStore.cooldownErr = ErrEdgeLeaseInvalid
	_, err = leaseSvc.CoordinateFailover(ctx, EdgeFailoverRequest{
		LeaseID: lErr.LeaseID, FailedAccountID: 26, StatusCode: 403, ErrorBody: oauth403,
	})
	require.Error(t, err)
	trackStore.cooldownErr = nil
}
