package service

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/jk-zhang-meta/berth/internal/pkg/edgeproto"
	infraerrors "github.com/jk-zhang-meta/berth/internal/pkg/errors"
	"github.com/lib/pq"
	"github.com/stretchr/testify/require"
)

func TestEdgeHeartbeatFreshTTL_DerivedFromSnapshotTTLAndOverride(t *testing.T) {
	pub, priv, kid, err := LoadOrGenerateEdgeSigningKey("", "")
	require.NoError(t, err)

	revSeq := int64(1)
	zoneSvc := NewBerthZoneServiceWithStore(NewMemoryZoneStore(true))
	leaseSvc := NewBerthEdgeLeaseServiceWithStore(NewMemoryEdgeLeaseStore(&revSeq), zoneSvc, nil, pub, priv, kid)

	// DefaultSnapshotTTL = 60s -> 3/4 * 60s = 45s (3 * 15s heartbeat interval, 15s before expiry).
	require.Equal(t, DefaultEdgeNodeHeartbeatFreshTTL, leaseSvc.HeartbeatFreshTTL())
	require.Equal(t, 45*time.Second, leaseSvc.HeartbeatFreshTTL())
	require.Equal(t, 45*time.Second, zoneSvc.HeartbeatFreshTTL())

	// Adjusting snapshotTTL dynamically updates derived freshness cutoff on both services (capped at 90s).
	leaseSvc.SetSnapshotTTL(120 * time.Second)
	require.Equal(t, 90*time.Second, leaseSvc.HeartbeatFreshTTL())
	require.Equal(t, 90*time.Second, zoneSvc.HeartbeatFreshTTL())

	leaseSvc.SetSnapshotTTL(40 * time.Second)
	require.Equal(t, 30*time.Second, leaseSvc.HeartbeatFreshTTL())
	require.Equal(t, 30*time.Second, zoneSvc.HeartbeatFreshTTL())

	// Explicit override pins freshness TTL even if snapshotTTL later changes.
	leaseSvc.SetHeartbeatFreshTTL(25 * time.Second)
	require.Equal(t, 25*time.Second, leaseSvc.HeartbeatFreshTTL())
	require.Equal(t, 25*time.Second, zoneSvc.HeartbeatFreshTTL())
	leaseSvc.SetSnapshotTTL(60 * time.Second)
	require.Equal(t, 25*time.Second, leaseSvc.HeartbeatFreshTTL())

	// Exact boundary check: age == threshold is fresh; age == threshold + 1s, nil, or excessive future skew is stale.
	now := time.Now().UTC().Truncate(time.Second)
	atBoundary := now.Add(-25 * time.Second)
	pastBoundary := now.Add(-26 * time.Second)
	farFuture := now.Add(60 * time.Second)
	require.False(t, IsEdgeNodeHeartbeatFresh(&EdgeNode{Name: "nil-hb"}, now, 25*time.Second))
	require.True(t, IsEdgeNodeHeartbeatFresh(&EdgeNode{Name: "exact", LastHeartbeatAt: &atBoundary}, now, 25*time.Second))
	require.False(t, IsEdgeNodeHeartbeatFresh(&EdgeNode{Name: "stale", LastHeartbeatAt: &pastBoundary}, now, 25*time.Second))
	require.False(t, IsEdgeNodeHeartbeatFresh(&EdgeNode{Name: "future-skew", LastHeartbeatAt: &farFuture}, now, 25*time.Second))
	// Short snapshotTTL never floors above snapshotTTL; huge duration never overflows.
	require.LessOrEqual(t, EdgeHeartbeatFreshTTLForSnapshotTTL(500*time.Millisecond), 500*time.Millisecond)
	require.Equal(t, MaxDefaultEdgeNodeHeartbeatFreshTTL, EdgeHeartbeatFreshTTLForSnapshotTTL(time.Duration(1<<62)))
}

type livenessHintAndPinStore struct {
	*MemoryEdgeLeaseStore
	pinnedByAccount map[int64][2]int64 // [proxyID, edgeNodeID]
	candidates      []FailoverCandidate
}

func (s *livenessHintAndPinStore) ResolveAuthorizedAccountForLease(context.Context, int64, int64, string, []string) (int64, error) {
	return 0, sql.ErrNoRows
}

func (s *livenessHintAndPinStore) VerifyAccountAccessForLease(context.Context, int64, int64, int64) (bool, error) {
	return true, nil
}

func (s *livenessHintAndPinStore) ResolveActiveGrantForProxy(context.Context, int64) (int64, error) {
	return 0, sql.ErrNoRows
}

func (s *livenessHintAndPinStore) RevokeUserGroupLeases(context.Context, int64, int64, time.Time) (int, int64, error) {
	return 0, 0, nil
}

func (s *livenessHintAndPinStore) ResolveAccountProxyBinding(_ context.Context, accountID int64) (int64, int64, error) {
	if binding, ok := s.pinnedByAccount[accountID]; ok {
		return binding[0], binding[1], nil
	}
	return 0, 0, nil
}

func (s *livenessHintAndPinStore) ListAuthorizedFailoverCandidates(_ context.Context, _, _ int64, _ string, excludeAccountID int64) ([]FailoverCandidate, error) {
	var out []FailoverCandidate
	for _, c := range s.candidates {
		if c.AccountID != excludeAccountID {
			out = append(out, c)
		}
	}
	return out, nil
}

func TestBerthEdgeLeaseService_StaleLandingFailoverAndPinnedFailClosed(t *testing.T) {
	ctx := context.Background()
	pub, priv, kid, err := LoadOrGenerateEdgeSigningKey("", "")
	require.NoError(t, err)

	baseNow := time.Now().UTC().Truncate(time.Second)
	curNow := baseNow

	revSeq := int64(1)
	zoneStore := NewMemoryZoneStore(true)
	zoneSvc := NewBerthZoneServiceWithStore(zoneStore)
	grantSvc := NewBerthLandingGrantServiceWithStore(NewMemoryLandingGrantStore(zoneStore, &revSeq))
	customStore := &livenessHintAndPinStore{
		MemoryEdgeLeaseStore: NewMemoryEdgeLeaseStore(&revSeq),
		pinnedByAccount:      map[int64][2]int64{},
	}
	leaseSvc := NewBerthEdgeLeaseServiceWithStore(customStore, zoneSvc, grantSvc, pub, priv, kid)
	leaseSvc.SetNowFunc(func() time.Time { return curNow })

	zones, err := zoneSvc.ListZones(ctx)
	require.NoError(t, err)
	zoneBySlug := map[string]int64{}
	for _, z := range zones {
		zoneBySlug[z.Slug] = z.ID
	}

	freshHB := baseNow.Add(-10 * time.Second)
	staleHB := baseNow.Add(-22 * time.Minute)

	ingress, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "hyonix-sg", ZoneID: zoneBySlug["overseas"],
		Roles: []string{EdgeRoleIngressRelay}, PublicAddr: "https://sg.example.com:19443",
		TunnelAddr: "10.0.0.1:19443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &freshHB,
	})
	require.NoError(t, err)

	staleLanding, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "Houston(zhida)", ZoneID: zoneBySlug["overseas"],
		Roles: []string{EdgeRoleLanding}, TunnelAddr: "10.0.0.30:19443",
		ExitCountryCode: "US", ExitTimezone: "America/Chicago", ExitLocale: "en_US.UTF-8",
		Status: EdgeNodeStatusActive, LastHeartbeatAt: &staleHB,
	})
	require.NoError(t, err)

	nullHBLanding, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "houston-unbootstrapped", ZoneID: zoneBySlug["overseas"],
		Roles: []string{EdgeRoleLanding}, TunnelAddr: "10.0.0.31:19443",
		ExitCountryCode: "US", ExitTimezone: "America/Chicago", ExitLocale: "en_US.UTF-8",
		Status: EdgeNodeStatusActive, // LastHeartbeatAt intentionally nil
	})
	require.NoError(t, err)

	freshLanding, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "houston-healthy", ZoneID: zoneBySlug["overseas"],
		Roles: []string{EdgeRoleLanding}, TunnelAddr: "10.0.0.26:19443",
		ExitCountryCode: "US", ExitTimezone: "America/Chicago", ExitLocale: "en_US.UTF-8",
		Status: EdgeNodeStatusActive, LastHeartbeatAt: &freshHB,
	})
	require.NoError(t, err)

	freshSG, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "sg-healthy", ZoneID: zoneBySlug["overseas"],
		Roles: []string{EdgeRoleLanding}, TunnelAddr: "10.0.0.29:19443",
		ExitCountryCode: "SG", ExitTimezone: "Asia/Singapore", ExitLocale: "en_SG.UTF-8",
		Status: EdgeNodeStatusActive, LastHeartbeatAt: &freshHB,
	})
	require.NoError(t, err)

	gStale, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{NodeID: staleLanding.ID, GranteeUserID: 7, MaxBytes: 1024 * 1024})
	require.NoError(t, err)
	gNull, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{NodeID: nullHBLanding.ID, GranteeUserID: 7, MaxBytes: 1024 * 1024})
	require.NoError(t, err)
	gFresh, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{NodeID: freshLanding.ID, GranteeUserID: 7, MaxBytes: 1024 * 1024})
	require.NoError(t, err)
	_ = gNull

	// 1. Unpinned account auto-resolves grants: skips stale & NULL-heartbeat landing nodes, picks freshLanding!
	mintedAuto, err := leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID: 7, Platform: "anthropic", AccountID: 99,
	})
	require.NoError(t, err)
	require.Equal(t, freshLanding.ID, mintedAuto.LandingNode.ID)
	require.Equal(t, gFresh.ID, mintedAuto.GrantID)

	gSG, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{NodeID: freshSG.ID, GranteeUserID: 7, MaxBytes: 1024 * 1024})
	require.NoError(t, err)

	// 2. Pinned account (Account 30 -> stale Houston(zhida)) fails closed with HTTP 503 EDGE_NODE_STALE!
	customStore.pinnedByAccount[30] = [2]int64{*gStale.ProxyID, staleLanding.ID}
	customStore.pinnedByAccount[31] = [2]int64{*gNull.ProxyID, nullHBLanding.ID}
	customStore.pinnedByAccount[26] = [2]int64{*gFresh.ProxyID, freshLanding.ID}
	_, err = leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID: 7, Platform: "anthropic", AccountID: 30,
	})
	require.ErrorIs(t, err, ErrEdgeNodeStale)
	require.Equal(t, http.StatusServiceUnavailable, infraerrors.Code(err))
	require.Equal(t, "EDGE_NODE_STALE", infraerrors.Reason(err))
	require.Contains(t, infraerrors.Message(err), "Houston(zhida)")
	require.Contains(t, infraerrors.Message(err), "22m0s")

	// 3. Pinned account on NULL-heartbeat node fails closed with 503 EDGE_NODE_STALE until first heartbeat arrives!
	_, err = leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID: 7, Platform: "anthropic", AccountID: 31,
	})
	require.ErrorIs(t, err, ErrEdgeNodeStale)
	require.Contains(t, infraerrors.Message(err), "has not reported a heartbeat yet")

	_, err = zoneSvc.RecordHeartbeat(ctx, nullHBLanding.ID, EdgeHeartbeatUpdate{Status: EdgeNodeStatusActive}, curNow)
	require.NoError(t, err)
	mintedAfterHB, err := leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID: 7, Platform: "anthropic", AccountID: 31,
	})
	require.NoError(t, err)
	require.Equal(t, nullHBLanding.ID, mintedAfterHB.LandingNode.ID)

	// 4. CohortHint skips stale Houston(zhida) (Account 30) and selects healthy Account 26 in America/Chicago!
	customStore.candidates = []FailoverCandidate{
		{AccountID: 30, CageID: 30, CageEpoch: 1, GrantID: gStale.ID, LandingNodeID: staleLanding.ID, CohortTimezone: "America/Chicago", CohortCountryCode: "US", CohortLocale: "en_US.UTF-8"},
		{AccountID: 26, CageID: 26, CageEpoch: 1, GrantID: gFresh.ID, LandingNodeID: freshLanding.ID, CohortTimezone: "America/Chicago", CohortCountryCode: "US", CohortLocale: "en_US.UTF-8"},
	}
	mintedHint, err := leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID: 7, Platform: "anthropic", CohortHint: "America/Chicago",
	})
	require.NoError(t, err)
	require.Equal(t, int64(26), mintedHint.AccountID)
	require.Equal(t, freshLanding.ID, mintedHint.LandingNode.ID)

	// 5. CoordinateFailover skips stale same-cohort candidate (Account 30) and switches to fresh Account 31;
	//    and NEVER recommends a stale cross-cohort landing node in RecommendedCohort!
	leaseUS, err := leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID: 7, Platform: "anthropic", AccountID: 26, GrantID: gFresh.ID, LandingNodeID: freshLanding.ID,
	})
	require.NoError(t, err)
	customStore.candidates = []FailoverCandidate{
		{AccountID: 30, CageID: 30, CageEpoch: 1, GrantID: gStale.ID, LandingNodeID: staleLanding.ID, CohortTimezone: "America/Chicago", CohortCountryCode: "US", CohortLocale: "en_US.UTF-8"},
		{AccountID: 31, CageID: 31, CageEpoch: 1, GrantID: gNull.ID, LandingNodeID: nullHBLanding.ID, CohortTimezone: "America/Chicago", CohortCountryCode: "US", CohortLocale: "en_US.UTF-8"},
	}
	foSame, err := leaseSvc.CoordinateFailover(ctx, EdgeFailoverRequest{
		LeaseID: leaseUS.LeaseID, FailedAccountID: 26, StatusCode: 429,
	})
	require.NoError(t, err)
	require.Equal(t, "switched", foSame.Action)
	require.NotNil(t, foSame.Lease)
	require.Equal(t, int64(31), foSame.Lease.AccountID)

	// Cross-cohort failover from SG lease: stale Houston(zhida) MUST NOT be recommended; fresh Account 26 IS!
	leaseSG, err := leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID: 7, Platform: "anthropic", AccountID: 29, GrantID: gSG.ID, LandingNodeID: freshSG.ID,
	})
	require.NoError(t, err)
	customStore.candidates = []FailoverCandidate{
		{AccountID: 30, CageID: 30, CageEpoch: 1, GrantID: gStale.ID, LandingNodeID: staleLanding.ID, CohortTimezone: "America/Chicago", CohortCountryCode: "US", CohortLocale: "en_US.UTF-8"},
		{AccountID: 26, CageID: 26, CageEpoch: 1, GrantID: gFresh.ID, LandingNodeID: freshLanding.ID, CohortTimezone: "America/Chicago", CohortCountryCode: "US", CohortLocale: "en_US.UTF-8"},
	}
	foCross, err := leaseSvc.CoordinateFailover(ctx, EdgeFailoverRequest{
		LeaseID: leaseSG.LeaseID, FailedAccountID: 29, StatusCode: 429,
	})
	require.NoError(t, err)
	require.Equal(t, "cage_rebind_required", foCross.Action)
	require.NotNil(t, foCross.RecommendedCohort)
	require.Equal(t, int64(26), foCross.RecommendedCohort.AccountID)

	// 5b. When ALL failover alternatives are stale (both 429 and eligible 403), return 503 EDGE_NODE_STALE!
	customStore.candidates = []FailoverCandidate{
		{AccountID: 30, CageID: 30, CageEpoch: 1, GrantID: gStale.ID, LandingNodeID: staleLanding.ID, CohortTimezone: "America/Chicago", CohortCountryCode: "US", CohortLocale: "en_US.UTF-8"},
	}
	_, err = leaseSvc.CoordinateFailover(ctx, EdgeFailoverRequest{
		LeaseID: leaseSG.LeaseID, FailedAccountID: 29, StatusCode: 429,
	})
	require.ErrorIs(t, err, ErrEdgeNodeStale)
	_, err = leaseSvc.CoordinateFailover(ctx, EdgeFailoverRequest{
		LeaseID:         leaseSG.LeaseID,
		FailedAccountID: 29,
		StatusCode:      403,
		ErrorBody:       `{"error":{"code":"account_disabled","message":"Account disabled"}}`,
	})
	require.ErrorIs(t, err, ErrEdgeNodeStale)

	// 5c. Non-admin without a grant on staleLanding receives 403 ErrLandingGrantForbidden BEFORE stale diagnostics!
	_, err = leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID: 999, IsAdmin: false, Platform: "anthropic", AccountID: 99, LandingNodeID: staleLanding.ID,
	})
	require.ErrorIs(t, err, ErrLandingGrantForbidden)

	// 6. Advance wall clock past threshold (46s after freshHB -> 56s after baseNow-10s):
	//    RenewLease refuses with 503 EDGE_NODE_STALE, AND unpinned MintLease with all grants stale returns 503 EDGE_NODE_STALE!
	curNow = freshHB.Add(46 * time.Second)
	_, err = leaseSvc.RenewLease(ctx, 7, leaseUS.LeaseID)
	require.ErrorIs(t, err, ErrEdgeNodeStale)

	// Keep ingress fresh so we isolate landing-node staleness in unpinned grant selection.
	_, err = zoneSvc.RecordHeartbeat(ctx, ingress.ID, EdgeHeartbeatUpdate{Status: EdgeNodeStatusActive}, curNow)
	require.NoError(t, err)
	// Advance clock further so nullHBLanding (whose heartbeat was at baseNow) is also stale.
	curNow = baseNow.Add(2 * time.Minute)
	_, err = zoneSvc.RecordHeartbeat(ctx, ingress.ID, EdgeHeartbeatUpdate{Status: EdgeNodeStatusActive}, curNow)
	require.NoError(t, err)

	_, err = leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID: 7, Platform: "anthropic", AccountID: 99,
	})
	require.ErrorIs(t, err, ErrEdgeNodeStale)
}

func TestBerthZoneService_StaleIngressAndHubExclusionFailover(t *testing.T) {
	ctx := context.Background()
	pub, priv, kid, err := LoadOrGenerateEdgeSigningKey("", "")
	require.NoError(t, err)

	now := time.Now().UTC().Truncate(time.Second)
	freshHB := now.Add(-15 * time.Second)
	staleHB := now.Add(-5 * time.Minute)

	revSeq := int64(1)
	zoneStore := NewMemoryZoneStore(true)
	zoneSvc := NewBerthZoneServiceWithStore(zoneStore)
	grantSvc := NewBerthLandingGrantServiceWithStore(NewMemoryLandingGrantStore(zoneStore, &revSeq))
	leaseSvc := NewBerthEdgeLeaseServiceWithStore(NewMemoryEdgeLeaseStore(&revSeq), zoneSvc, grantSvc, pub, priv, kid)
	leaseSvc.SetNowFunc(func() time.Time { return now })

	zones, err := zoneSvc.ListZones(ctx)
	require.NoError(t, err)
	zID := map[string]int64{}
	for _, z := range zones {
		zID[z.Slug] = z.ID
	}

	po0Stale, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "po0-gz-stale", ZoneID: zID["cn_mainland"],
		Roles: []string{EdgeRoleIngressRelay}, PublicAddr: "http://81.71.126.162:19443",
		Status: EdgeNodeStatusActive, LastHeartbeatAt: &staleHB,
	})
	require.NoError(t, err)
	tencentFresh, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "tencent-sh-fresh", ZoneID: zID["cn_mainland"],
		Roles: []string{EdgeRoleIngressRelay}, PublicAddr: "http://43.143.86.156:19443",
		Status: EdgeNodeStatusActive, LastHeartbeatAt: &freshHB,
	})
	require.NoError(t, err)
	hyOverseasFresh, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "hyonix-sg-fresh", ZoneID: zID["overseas"],
		Roles: []string{EdgeRoleIngressRelay}, PublicAddr: "http://178.173.239.234:19443",
		Status: EdgeNodeStatusActive, LastHeartbeatAt: &freshHB,
	})
	require.NoError(t, err)
	landing, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "hyonix-la-land", ZoneID: zID["overseas"],
		Roles: []string{EdgeRoleLanding}, TunnelAddr: "38.240.55.68:19443",
		ExitCountryCode: "US", ExitTimezone: "America/Los_Angeles", ExitLocale: "en_US.UTF-8",
		Status: EdgeNodeStatusActive, LastHeartbeatAt: &freshHB,
	})
	require.NoError(t, err)

	// 1. Stale CN ingress with lower client RTT (5ms) is excluded; fresh CN ingress (40ms) wins!
	entry, hops, _, err := zoneSvc.SelectBestIngressAndRouteWithRTT(ctx, zID["cn_mainland"], landing.ID, nil, map[int64]int{
		po0Stale.ID:     5,
		tencentFresh.ID: 40,
	})
	require.NoError(t, err)
	require.Equal(t, tencentFresh.ID, entry.ID)
	require.Equal(t, []string{"tencent-sh-fresh", "hyonix-la-land"}, []string{hops[0].NodeName, hops[1].NodeName})

	// 2. When ALL CN ingress nodes go stale (advance clock +60s while overseas + landing keep heartbeating),
	//    MintLease automatically fails over to fresh overseas ingress and updates ClientZone + ZoneSource!
	t2 := now.Add(60 * time.Second)
	leaseSvc.SetNowFunc(func() time.Time { return t2 })
	_, err = zoneSvc.RecordHeartbeat(ctx, hyOverseasFresh.ID, EdgeHeartbeatUpdate{Status: EdgeNodeStatusActive}, t2)
	require.NoError(t, err)
	_, err = zoneSvc.RecordHeartbeat(ctx, landing.ID, EdgeHeartbeatUpdate{Status: EdgeNodeStatusActive}, t2)
	require.NoError(t, err)
	_, _, _, err = zoneSvc.SelectBestIngressAndRouteWithRTT(ctx, zID["cn_mainland"], landing.ID, nil, nil)
	require.ErrorIs(t, err, ErrEdgeNodeStale)

	grant, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{NodeID: landing.ID, GranteeUserID: 7, MaxBytes: 1024 * 1024})
	require.NoError(t, err)
	mintedFallback, err := leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID: 7, Platform: "openai", AccountID: 100, GrantID: grant.ID,
		LandingNodeID: landing.ID, PeerCountryCode: "CN",
	})
	require.NoError(t, err)
	require.Equal(t, hyOverseasFresh.ID, mintedFallback.IngressNode.ID)
	require.Equal(t, "overseas", mintedFallback.ClientZone)
	require.Equal(t, "fallback", mintedFallback.ZoneSource)

	// 2b. Strict admin pin (PinnedZoneSlug="cn_mainland") MUST NOT escape to overseas when CN ingress is stale!
	_, err = leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID: 7, Platform: "openai", AccountID: 100, GrantID: grant.ID,
		LandingNodeID: landing.ID, PinnedZoneSlug: "cn_mainland",
	})
	require.ErrorIs(t, err, ErrEdgeNodeStale)

	// 3. When ALL non-centre ingress nodes are stale (advance clock another +60s while only centre_isvoro + landing beat),
	//    unpinned fallback MUST NOT select centre_isvoro and fails closed with 503 EDGE_NODE_STALE!
	t3 := t2.Add(60 * time.Second)
	leaseSvc.SetNowFunc(func() time.Time { return t3 })
	_, err = zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "centre-isvoro-node", ZoneID: zID["centre_isvoro"],
		Roles: []string{EdgeRoleIngressRelay}, PublicAddr: "http://10.99.0.1:19443",
		Status: EdgeNodeStatusActive, LastHeartbeatAt: &t3,
	})
	require.NoError(t, err)
	_, err = zoneSvc.RecordHeartbeat(ctx, landing.ID, EdgeHeartbeatUpdate{Status: EdgeNodeStatusActive}, t3)
	require.NoError(t, err)
	_, err = leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID: 7, Platform: "openai", AccountID: 100, GrantID: grant.ID,
		LandingNodeID: landing.ID, PeerCountryCode: "CN",
	})
	require.ErrorIs(t, err, ErrEdgeNodeStale)

	// 4. Reverse-tunnel BRT2 hub handoff excludes stale hub (60s old, still inside 90s measured window)
	//    and fails over to fresh hub!
	revLanding, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "houston-vm103", ZoneID: zID["overseas"],
		Roles: []string{EdgeRoleLanding}, ConnectMode: ConnectModeReverseTunnel,
		Status: EdgeNodeStatusActive, LastHeartbeatAt: &t3,
	})
	require.NoError(t, err)
	hyLAHub, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "hyonix-la-hub", ZoneID: zID["overseas"],
		Roles: []string{EdgeRoleIngressRelay}, PublicAddr: "http://38.240.55.69:19443",
		Status: EdgeNodeStatusActive, LastHeartbeatAt: &t3,
	})
	require.NoError(t, err)
	// Record hub telemetry for hyOverseasFresh at t3, then advance clock +60s to t4 while refreshing
	// tencentFresh, revLanding, and hyLAHub -> hyOverseasFresh is 60s stale (within 90s measured TTL)
	// while hyLAHub is fresh!
	_, err = zoneSvc.RecordHeartbeat(ctx, hyOverseasFresh.ID, EdgeHeartbeatUpdate{
		Status:             EdgeNodeStatusActive,
		MeasuredLinks:      []MeasuredPeerLink{{TargetNodeID: revLanding.ID, Reachable: true, RTTMs: 5, LinkClass: LinkClassReverseTunnel, MeasuredAtUnix: t3.Unix()}},
		LiveReverseTunnels: []int64{revLanding.ID},
	}, t3)
	require.NoError(t, err)

	t4 := t3.Add(60 * time.Second)
	leaseSvc.SetNowFunc(func() time.Time { return t4 })
	_, err = zoneSvc.RecordHeartbeat(ctx, tencentFresh.ID, EdgeHeartbeatUpdate{Status: EdgeNodeStatusActive}, t4)
	require.NoError(t, err)
	_, err = zoneSvc.RecordHeartbeat(ctx, revLanding.ID, EdgeHeartbeatUpdate{Status: EdgeNodeStatusActive}, t4)
	require.NoError(t, err)
	_, err = zoneSvc.RecordHeartbeat(ctx, hyLAHub.ID, EdgeHeartbeatUpdate{
		Status:             EdgeNodeStatusActive,
		MeasuredLinks:      []MeasuredPeerLink{{TargetNodeID: revLanding.ID, Reachable: true, RTTMs: 40, LinkClass: LinkClassReverseTunnel, MeasuredAtUnix: t4.Unix()}},
		LiveReverseTunnels: []int64{revLanding.ID},
	}, t4)
	require.NoError(t, err)

	liveRev := map[int64]bool{revLanding.ID: true}
	_, revHops, _, err := zoneSvc.SelectBestIngressAndRouteWithRTT(ctx, zID["cn_mainland"], revLanding.ID, liveRev, nil)
	require.NoError(t, err)
	require.Len(t, revHops, 3)
	require.Equal(t, []string{"tencent-sh-fresh", "hyonix-la-hub", "houston-vm103"}, []string{
		revHops[0].NodeName, revHops[1].NodeName, revHops[2].NodeName,
	})

	// Advance clock another +60s to t5 while refreshing tencentFresh + revLanding so hyLAHub is also
	// 60s stale (still inside 90s measured window, past 45s heartbeat freshness cutoff) -> EDGE_NODE_STALE!
	t5 := t4.Add(60 * time.Second)
	leaseSvc.SetNowFunc(func() time.Time { return t5 })
	_, err = zoneSvc.RecordHeartbeat(ctx, tencentFresh.ID, EdgeHeartbeatUpdate{Status: EdgeNodeStatusActive}, t5)
	require.NoError(t, err)
	_, err = zoneSvc.RecordHeartbeat(ctx, revLanding.ID, EdgeHeartbeatUpdate{Status: EdgeNodeStatusActive}, t5)
	require.NoError(t, err)
	_, _, _, err = zoneSvc.SelectBestIngressAndRouteWithRTT(ctx, zID["cn_mainland"], revLanding.ID, liveRev, nil)
	require.ErrorIs(t, err, ErrEdgeNodeStale)
}

func TestSQLEdgeLeaseStore_HeartbeatFreshnessSQLQueries(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 28, 17, 0, 0, 0, time.UTC)
	expectedCutoff := now.Add(-DefaultEdgeNodeHeartbeatFreshTTL)
	expectedMaxSkew := now.Add(edgeproto.DefaultMaxClockSkew)

	t.Run("ResolveAuthorizedAccountForLease excludes stale or future-skewed Account 30 and fails over to fresh Account 26", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		store := &sqlEdgeLeaseStore{
			db:                db,
			heartbeatFreshTTL: func() time.Duration { return DefaultEdgeNodeHeartbeatFreshTTL },
			nowFn:             func() time.Time { return now },
		}

		// Pass 1 (preferred "30" with fresh landing lower+upper bounds & active proxy guard) misses because Account 30's node is stale or >30s future-skewed.
		mock.ExpectQuery(`LEFT JOIN proxies p ON p\.id = a\.proxy_id[\s\S]*LEFT JOIN berth_edge_nodes n ON n\.id = p\.edge_node_id[\s\S]*\(a\.proxy_id IS NULL OR \(p\.id IS NOT NULL AND p\.status = 'active'\)\)[\s\S]*n\.last_heartbeat_at IS NOT NULL[\s\S]*n\.last_heartbeat_at >= \$4[\s\S]*n\.last_heartbeat_at <= \$5[\s\S]*a\.id::text = \$6`).
			WithArgs(int64(7), "anthropic", int64(0), expectedCutoff, expectedMaxSkew, "30").
			WillReturnError(sql.ErrNoRows)

		// Pass 2 (any healthy authorized account on a fresh landing node) selects Account 26!
		mock.ExpectQuery(`LEFT JOIN proxies p ON p\.id = a\.proxy_id[\s\S]*LEFT JOIN berth_edge_nodes n ON n\.id = p\.edge_node_id[\s\S]*\(a\.proxy_id IS NULL OR \(p\.id IS NOT NULL AND p\.status = 'active'\)\)[\s\S]*n\.last_heartbeat_at IS NOT NULL[\s\S]*n\.last_heartbeat_at >= \$4[\s\S]*n\.last_heartbeat_at <= \$5`).
			WithArgs(int64(7), "anthropic", int64(0), expectedCutoff, expectedMaxSkew).
			WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(int64(26)))

		accID, err := store.ResolveAuthorizedAccountForLease(ctx, 7, 0, "anthropic", []string{"30"})
		require.NoError(t, err)
		require.Equal(t, int64(26), accID)
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("ResolveAuthorizedAccountForLease Pass 4 surfaces 503 EDGE_NODE_STALE via MintLease when all nodes stale", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		pub, priv, kid, err := LoadOrGenerateEdgeSigningKey("", "")
		require.NoError(t, err)
		revSeq := int64(1)
		zoneStore := NewMemoryZoneStore(true)
		zoneSvc := NewBerthZoneServiceWithStore(zoneStore)
		grantSvc := NewBerthLandingGrantServiceWithStore(NewMemoryLandingGrantStore(zoneStore, &revSeq))
		leaseSvc := NewBerthEdgeLeaseService(db, zoneSvc, grantSvc, pub, priv, kid)
		leaseSvc.SetNowFunc(func() time.Time { return now })

		zones, err := zoneSvc.ListZones(ctx)
		require.NoError(t, err)
		staleHB := now.Add(-22 * time.Minute)
		staleNode, err := zoneSvc.CreateNode(ctx, EdgeNode{
			Name: "Houston(zhida)", ZoneID: zones[2].ID,
			Roles: []string{EdgeRoleLanding}, Status: EdgeNodeStatusActive, LastHeartbeatAt: &staleHB,
		})
		require.NoError(t, err)
		grant, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{NodeID: staleNode.ID, GranteeUserID: 7, MaxBytes: 1024 * 1024})
		require.NoError(t, err)

		// Pass 2 (healthy+fresh) -> no rows; Pass 3 (cooling+fresh) -> no rows; Pass 4 (edge-pinned diagnostic fallback) -> Account 30!
		mock.ExpectQuery(`\(a\.proxy_id IS NULL OR \(p\.id IS NOT NULL AND p\.status = 'active'\)\)[\s\S]*n\.last_heartbeat_at IS NOT NULL[\s\S]*n\.last_heartbeat_at >= \$4[\s\S]*n\.last_heartbeat_at <= \$5`).
			WithArgs(int64(7), "anthropic", int64(0), expectedCutoff, expectedMaxSkew).
			WillReturnError(sql.ErrNoRows)
		mock.ExpectQuery(`\(a\.proxy_id IS NULL OR \(p\.id IS NOT NULL AND p\.status = 'active'\)\)[\s\S]*n\.last_heartbeat_at IS NOT NULL[\s\S]*n\.last_heartbeat_at >= \$4[\s\S]*n\.last_heartbeat_at <= \$5`).
			WithArgs(int64(7), "anthropic", int64(0), expectedCutoff, expectedMaxSkew).
			WillReturnError(sql.ErrNoRows)
		mock.ExpectQuery(`AND p\.edge_node_id IS NOT NULL[\s\S]*ORDER BY CASE WHEN p\.edge_node_id IS NOT NULL AND n\.status = 'active' THEN 0 ELSE 1 END ASC`).
			WithArgs(int64(7), "anthropic", int64(0)).
			WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(int64(30)))

		// ResolveAccountProxyBinding -> Account 30 pinned to active proxy backing staleNode.
		mock.ExpectQuery(`SELECT a\.proxy_id, p\.id, p\.status, p\.edge_node_id[\s\S]*FROM accounts a`).
			WithArgs(int64(30)).
			WillReturnRows(sqlmock.NewRows([]string{"proxy_id", "id", "status", "edge_node_id"}).AddRow(*grant.ProxyID, *grant.ProxyID, StatusActive, staleNode.ID))

		_, err = leaseSvc.MintLease(ctx, MintLeaseInput{
			UserID: 7, Platform: "anthropic",
		})
		require.ErrorIs(t, err, ErrEdgeNodeStale)
		require.Equal(t, http.StatusServiceUnavailable, infraerrors.Code(err))
		require.Equal(t, "EDGE_NODE_STALE", infraerrors.Reason(err))
		require.Contains(t, infraerrors.Message(err), "Houston(zhida)")
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("Zero authorized SQL accounts still returns 403 EDGE_LEASE_FORBIDDEN", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		pub, priv, kid, err := LoadOrGenerateEdgeSigningKey("", "")
		require.NoError(t, err)
		zoneSvc := NewBerthZoneServiceWithStore(NewMemoryZoneStore(true))
		leaseSvc := NewBerthEdgeLeaseService(db, zoneSvc, nil, pub, priv, kid)
		leaseSvc.SetNowFunc(func() time.Time { return now })

		mock.ExpectQuery(`n\.last_heartbeat_at >= \$4[\s\S]*n\.last_heartbeat_at <= \$5`).WithArgs(int64(7), "anthropic", int64(0), expectedCutoff, expectedMaxSkew).WillReturnError(sql.ErrNoRows)
		mock.ExpectQuery(`n\.last_heartbeat_at >= \$4[\s\S]*n\.last_heartbeat_at <= \$5`).WithArgs(int64(7), "anthropic", int64(0), expectedCutoff, expectedMaxSkew).WillReturnError(sql.ErrNoRows)
		mock.ExpectQuery(`AND p\.edge_node_id IS NOT NULL`).WithArgs(int64(7), "anthropic", int64(0)).WillReturnError(sql.ErrNoRows)

		_, err = leaseSvc.MintLease(ctx, MintLeaseInput{UserID: 7, Platform: "anthropic"})
		require.ErrorIs(t, err, ErrEdgeLeaseForbidden)
		require.Equal(t, http.StatusForbidden, infraerrors.Code(err))
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("ResolveAccountProxyBinding rejects disabled or soft-deleted proxy fail-closed", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		store := &sqlEdgeLeaseStore{db: db}
		mock.ExpectQuery(`SELECT a\.proxy_id, p\.id, p\.status, p\.edge_node_id`).WithArgs(int64(30)).
			WillReturnRows(sqlmock.NewRows([]string{"proxy_id", "id", "status", "edge_node_id"}).AddRow(int64(55), int64(55), "disabled", int64(12)))
		_, _, err = store.ResolveAccountProxyBinding(ctx, 30)
		require.ErrorIs(t, err, ErrLandingGrantInactive)

		mock.ExpectQuery(`SELECT a\.proxy_id, p\.id, p\.status, p\.edge_node_id`).WithArgs(int64(31)).
			WillReturnRows(sqlmock.NewRows([]string{"proxy_id", "id", "status", "edge_node_id"}).AddRow(int64(56), nil, nil, nil))
		_, _, err = store.ResolveAccountProxyBinding(ctx, 31)
		require.ErrorIs(t, err, ErrLandingGrantInactive)
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("FindStaleAuthorizedFailoverNode surfaces 503 EDGE_NODE_STALE for stale or future-skewed nodes", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		store := &sqlEdgeLeaseStore{
			db:                db,
			heartbeatFreshTTL: func() time.Duration { return DefaultEdgeNodeHeartbeatFreshTTL },
			nowFn:             func() time.Time { return now },
		}
		staleHB := now.Add(-22 * time.Minute)
		mock.ExpectQuery(`SELECT n\.id, n\.name, n\.last_heartbeat_at[\s\S]*\(n\.last_heartbeat_at IS NULL OR n\.last_heartbeat_at < \$5 OR n\.last_heartbeat_at > \$6\)`).
			WithArgs(int64(7), "anthropic", int64(0), int64(26), expectedCutoff, expectedMaxSkew).
			WillReturnRows(sqlmock.NewRows([]string{"id", "name", "last_heartbeat_at"}).AddRow(int64(103), "Houston(zhida)", staleHB))

		staleNode, err := store.FindStaleAuthorizedFailoverNode(ctx, 7, 0, "anthropic", 26)
		require.NoError(t, err)
		require.NotNil(t, staleNode)
		require.Equal(t, "Houston(zhida)", staleNode.Name)
		require.NotNil(t, staleNode.LastHeartbeatAt)
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("ListAuthorizedFailoverCandidates filters stale and future-skewed landing nodes in SQL", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		store := &sqlEdgeLeaseStore{
			db:                db,
			heartbeatFreshTTL: func() time.Duration { return DefaultEdgeNodeHeartbeatFreshTTL },
			nowFn:             func() time.Time { return now },
		}

		mock.ExpectQuery(`JOIN berth_edge_nodes n ON n\.id = p\.edge_node_id[\s\S]*n\.status = 'active'[\s\S]*n\.last_heartbeat_at IS NOT NULL[\s\S]*n\.last_heartbeat_at >= \$5[\s\S]*n\.last_heartbeat_at <= \$6`).
			WithArgs(int64(7), "anthropic", int64(0), int64(30), expectedCutoff, expectedMaxSkew).
			WillReturnRows(sqlmock.NewRows([]string{
				"id", "cage_id", "gate_epoch", "grant_id", "node_id", "tz", "cc", "locale",
			}).AddRow(int64(26), int64(26), int64(1), int64(5), int64(12), "America/Chicago", "US", "en_US.UTF-8"))

		cands, err := store.ListAuthorizedFailoverCandidates(ctx, 7, 0, "anthropic", 30)
		require.NoError(t, err)
		require.Len(t, cands, 1)
		require.Equal(t, int64(26), cands[0].AccountID)
		require.Equal(t, int64(12), cands[0].LandingNodeID)
		require.NoError(t, mock.ExpectationsWereMet())
	})
}

type failingGetNodeZoneStore struct {
	BerthZoneStore
	failNodeID  int64
	failErr     error
	listNodesFn func(ctx context.Context) ([]EdgeNode, error)
}

func (f *failingGetNodeZoneStore) GetNode(ctx context.Context, id int64) (*EdgeNode, error) {
	if id == f.failNodeID && f.failErr != nil {
		return nil, f.failErr
	}
	return f.BerthZoneStore.GetNode(ctx, id)
}

func (f *failingGetNodeZoneStore) ListNodes(ctx context.Context) ([]EdgeNode, error) {
	if f.listNodesFn != nil {
		return f.listNodesFn(ctx)
	}
	return f.BerthZoneStore.ListNodes(ctx)
}

func TestBerthEdgeLeaseService_RenewFailsClosedOnNodeLookupErrorAndRestartTelemetry(t *testing.T) {
	ctx := context.Background()
	pub, priv, kid, err := LoadOrGenerateEdgeSigningKey("", "")
	require.NoError(t, err)

	now := time.Now().UTC().Truncate(time.Second)
	freshHB := now.Add(-5 * time.Second)
	revSeq := int64(1)
	baseZoneStore := NewMemoryZoneStore(true)
	wrapZoneStore := &failingGetNodeZoneStore{BerthZoneStore: baseZoneStore}
	zoneSvc := NewBerthZoneServiceWithStore(wrapZoneStore)
	grantSvc := NewBerthLandingGrantServiceWithStore(NewMemoryLandingGrantStore(baseZoneStore, &revSeq))
	leaseStore := NewMemoryEdgeLeaseStore(&revSeq)
	leaseSvc := NewBerthEdgeLeaseServiceWithStore(leaseStore, zoneSvc, grantSvc, pub, priv, kid)
	leaseSvc.SetNowFunc(func() time.Time { return now })

	zones, err := zoneSvc.ListZones(ctx)
	require.NoError(t, err)
	zID := map[string]int64{}
	for _, z := range zones {
		zID[z.Slug] = z.ID
	}

	ing, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "po0-gz", ZoneID: zID["cn_mainland"], Roles: []string{EdgeRoleIngressRelay},
		PublicAddr: "http://81.71.126.162:19443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &freshHB,
	})
	require.NoError(t, err)
	hub, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "hyonix-sg", ZoneID: zID["overseas"], Roles: []string{EdgeRoleIngressRelay},
		PublicAddr: "http://178.173.239.234:19443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &freshHB,
	})
	require.NoError(t, err)
	directLand, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "hyonix-la", ZoneID: zID["overseas"], Roles: []string{EdgeRoleLanding},
		TunnelAddr: "38.240.55.68:19443", ExitCountryCode: "US", ExitTimezone: "America/Los_Angeles",
		Status: EdgeNodeStatusActive, LastHeartbeatAt: &freshHB,
	})
	require.NoError(t, err)
	revLand, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "legend-sg", ZoneID: zID["overseas"], Roles: []string{EdgeRoleLanding},
		ConnectMode: ConnectModeReverseTunnel, ExitCountryCode: "SG", ExitTimezone: "Asia/Singapore",
		Status: EdgeNodeStatusActive, LastHeartbeatAt: &freshHB,
	})
	require.NoError(t, err)

	gDirect, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{NodeID: directLand.ID, GranteeUserID: 7, MaxBytes: 1024 * 1024})
	require.NoError(t, err)
	gRev, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{NodeID: revLand.ID, GranteeUserID: 7, MaxBytes: 1024 * 1024})
	require.NoError(t, err)

	minted, err := leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID: 7, Platform: "openai", AccountID: 10, GrantID: gDirect.ID,
		LandingNodeID: directLand.ID, PeerCountryCode: "CN",
	})
	require.NoError(t, err)
	require.Equal(t, int64(1), minted.LeaseEpoch)

	// 1. Missing landing node or DB error on landing lookup MUST fail closed without incrementing epoch!
	wrapZoneStore.failNodeID = directLand.ID
	wrapZoneStore.failErr = ErrEdgeZoneNotFound
	_, err = leaseSvc.RenewLease(ctx, 7, minted.LeaseID)
	require.ErrorIs(t, err, ErrEdgeLeaseRevoked)
	wrapZoneStore.failErr = sql.ErrConnDone
	_, err = leaseSvc.RenewLease(ctx, 7, minted.LeaseID)
	require.ErrorIs(t, err, sql.ErrConnDone)

	// 2. Missing ingress node or DB error on ingress lookup MUST fail closed without incrementing epoch!
	wrapZoneStore.failNodeID = ing.ID
	wrapZoneStore.failErr = ErrEdgeZoneNotFound
	_, err = leaseSvc.RenewLease(ctx, 7, minted.LeaseID)
	require.ErrorIs(t, err, ErrEdgeLeaseRevoked)
	wrapZoneStore.failErr = sql.ErrConnDone
	_, err = leaseSvc.RenewLease(ctx, 7, minted.LeaseID)
	require.ErrorIs(t, err, sql.ErrConnDone)
	wrapZoneStore.failErr = nil

	recAfterErrors, err := leaseStore.GetLease(ctx, minted.LeaseID)
	require.NoError(t, err)
	require.Equal(t, int64(1), recAfterErrors.LeaseEpoch, "failed renewal must never increment lease epoch")

	// 3. Reverse-tunnel 3-hop lease renewal MUST fail closed when telemetry is empty (e.g. after Central restart)!
	_, err = zoneSvc.RecordHeartbeat(ctx, hub.ID, EdgeHeartbeatUpdate{
		Status:             EdgeNodeStatusActive,
		MeasuredLinks:      []MeasuredPeerLink{{TargetNodeID: revLand.ID, Reachable: true, RTTMs: 12, LinkClass: LinkClassReverseTunnel, MeasuredAtUnix: freshHB.Unix()}},
		LiveReverseTunnels: []int64{revLand.ID},
	}, freshHB)
	require.NoError(t, err)
	mintedRev, err := leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID: 7, Platform: "openai", AccountID: 11, GrantID: gRev.ID,
		LandingNodeID: revLand.ID, PeerCountryCode: "CN",
	})
	require.NoError(t, err)
	require.Len(t, mintedRev.RouteChain, 3)

	// Simulate Central restart: fresh BerthZoneService with empty measuredByNode map.
	restartedZoneSvc := NewBerthZoneServiceWithStore(baseZoneStore)
	restartedLeaseSvc := NewBerthEdgeLeaseServiceWithStore(leaseStore, restartedZoneSvc, grantSvc, pub, priv, kid)
	restartedLeaseSvc.SetNowFunc(func() time.Time { return now })
	_, err = restartedLeaseSvc.RenewLease(ctx, 7, mintedRev.LeaseID)
	require.ErrorIs(t, err, ErrEdgeLeaseRevoked)

	// 4. Transient ListNodes DB failure during reverse-tunnel route revalidation MUST propagate
	//    the DB error rather than misclassifying as 403 ErrEdgeLeaseRevoked!
	wrapZoneStore.listNodesFn = func(context.Context) ([]EdgeNode, error) {
		return nil, sql.ErrConnDone
	}
	_, err = leaseSvc.RenewLease(ctx, 7, mintedRev.LeaseID)
	require.ErrorIs(t, err, sql.ErrConnDone)
	require.NotErrorIs(t, err, ErrEdgeLeaseRevoked)
	wrapZoneStore.listNodesFn = nil
}

func TestBerthEdgeLeaseService_ConcurrentConfigSettersAndMintRenewRace(t *testing.T) {
	ctx := context.Background()
	pub, priv, kid, err := LoadOrGenerateEdgeSigningKey("", "")
	require.NoError(t, err)

	hb := time.Now().UTC()
	revSeq := int64(1)
	zoneStore := NewMemoryZoneStore(true)
	zoneSvc := NewBerthZoneServiceWithStore(zoneStore)
	grantSvc := NewBerthLandingGrantServiceWithStore(NewMemoryLandingGrantStore(zoneStore, &revSeq))
	leaseSvc := NewBerthEdgeLeaseServiceWithStore(NewMemoryEdgeLeaseStore(&revSeq), zoneSvc, grantSvc, pub, priv, kid)

	zones, err := zoneSvc.ListZones(ctx)
	require.NoError(t, err)
	node, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "race-node", ZoneID: zones[2].ID, Roles: []string{EdgeRoleIngressRelay, EdgeRoleLanding},
		PublicAddr: "https://race.example.com:19443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &hb,
		ExitCountryCode: "US", ExitTimezone: "America/Chicago",
	})
	require.NoError(t, err)
	grant, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{NodeID: node.ID, GranteeUserID: 7, MaxBytes: 1024 * 1024})
	require.NoError(t, err)

	seed, err := leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID: 7, Platform: "openai", AccountID: 1, GrantID: grant.ID, LandingNodeID: node.ID,
	})
	require.NoError(t, err)

	done := make(chan struct{})
	sqlSvc := NewBerthEdgeLeaseService(nil, zoneSvc, grantSvc, pub, priv, kid)
	sqlStore := sqlSvc.store.(*sqlEdgeLeaseStore)
	go func() {
		defer close(done)
		for i := 0; i < 40; i++ {
			leaseSvc.SetLeaseTTL(time.Duration(10+i%5) * time.Minute)
			leaseSvc.SetSnapshotTTL(time.Duration(60+i%20) * time.Second)
			leaseSvc.SetHeartbeatFreshTTL(time.Duration(40+i%10) * time.Second)
			ts := hb.Add(time.Duration(i) * time.Millisecond)
			leaseSvc.SetNowFunc(func() time.Time { return ts })
			sqlSvc.SetHeartbeatFreshTTL(time.Duration(40+i%10) * time.Second)
			sqlSvc.SetNowFunc(func() time.Time { return ts })
		}
	}()
	for i := 0; i < 20; i++ {
		_, mErr := leaseSvc.MintLease(ctx, MintLeaseInput{
			UserID: 7, Platform: "openai", AccountID: 1, GrantID: grant.ID, LandingNodeID: node.ID,
		})
		require.NoError(t, mErr)
		_, rErr := leaseSvc.RenewLease(ctx, 7, seed.LeaseID)
		require.NoError(t, rErr)
		_ = sqlStore.effectiveHeartbeatFreshTTL()
		_ = sqlStore.now()
	}
	<-done
}

type marketplaceFailoverStore struct {
	*MemoryEdgeLeaseStore
	candidates      []FailoverCandidate
	proxyByAcct     map[int64][2]int64 // [proxyID, edgeNodeID]
	grantByProxy    map[int64]int64
	grantLookupErr  error
	cageLookupErr   error
}

func (m *marketplaceFailoverStore) ResolveAuthorizedAccountForLease(_ context.Context, _, _ int64, _ string, _ []string) (int64, error) {
	return 0, sql.ErrNoRows
}

func (m *marketplaceFailoverStore) VerifyAccountAccessForLease(_ context.Context, _, _, _ int64) (bool, error) {
	return true, nil
}

func (m *marketplaceFailoverStore) ResolveActiveGrantForProxy(_ context.Context, proxyID int64) (int64, error) {
	if m.grantLookupErr != nil {
		return 0, m.grantLookupErr
	}
	return m.grantByProxy[proxyID], nil
}

func (m *marketplaceFailoverStore) ResolveAccountCageState(_ context.Context, accountID int64) (int64, int64, string, string, string, string, bool, error) {
	if m.cageLookupErr != nil {
		return 0, 0, "", "", "", "", false, m.cageLookupErr
	}
	return accountID, 1, CageGateStateOpen, "", "", "", false, nil
}

func (m *marketplaceFailoverStore) RevokeUserGroupLeases(_ context.Context, _, _ int64, _ time.Time) (int, int64, error) {
	return 0, 0, nil
}

func (m *marketplaceFailoverStore) ResolveAccountProxyBinding(_ context.Context, accountID int64) (int64, int64, error) {
	p := m.proxyByAcct[accountID]
	return p[0], p[1], nil
}

func (m *marketplaceFailoverStore) ListAuthorizedFailoverCandidates(_ context.Context, _, _ int64, _ string, excludeAccountID int64) ([]FailoverCandidate, error) {
	var out []FailoverCandidate
	for _, c := range m.candidates {
		if c.AccountID != excludeAccountID {
			out = append(out, c)
		}
	}
	return out, nil
}

func TestBerthEdgeLeaseService_FailoverPreservesIngressAndMarketplaceGrantAndPropagatesDBErrors(t *testing.T) {
	ctx := context.Background()
	pub, priv, kid, err := LoadOrGenerateEdgeSigningKey("", "")
	require.NoError(t, err)

	now := time.Now().UTC().Truncate(time.Second)
	freshHB := now.Add(-5 * time.Second)
	revSeq := int64(1)
	baseZoneStore := NewMemoryZoneStore(true)
	wrapZoneStore := &failingGetNodeZoneStore{BerthZoneStore: baseZoneStore}
	zoneSvc := NewBerthZoneServiceWithStore(wrapZoneStore)
	grantSvc := NewBerthLandingGrantServiceWithStore(NewMemoryLandingGrantStore(baseZoneStore, &revSeq))
	foStore := &marketplaceFailoverStore{
		MemoryEdgeLeaseStore: NewMemoryEdgeLeaseStore(&revSeq),
		proxyByAcct:          map[int64][2]int64{},
		grantByProxy:         map[int64]int64{},
	}
	leaseSvc := NewBerthEdgeLeaseServiceWithStore(foStore, zoneSvc, grantSvc, pub, priv, kid)
	leaseSvc.SetNowFunc(func() time.Time { return now })

	zones, err := zoneSvc.ListZones(ctx)
	require.NoError(t, err)
	zID := map[string]int64{}
	for _, z := range zones {
		zID[z.Slug] = z.ID
	}

	ingCN, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "po0-gz", ZoneID: zID["cn_mainland"], Roles: []string{EdgeRoleIngressRelay},
		PublicAddr: "http://81.71.126.162:19443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &freshHB,
	})
	require.NoError(t, err)
	land1, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "us-land-1", ZoneID: zID["overseas"], Roles: []string{EdgeRoleLanding},
		TunnelAddr: "10.0.0.1:19443", ExitCountryCode: "US", ExitTimezone: "America/Chicago",
		Status: EdgeNodeStatusActive, LastHeartbeatAt: &freshHB,
	})
	require.NoError(t, err)
	// land2 ALSO has ingress role in overseas: without RequiredIngressNodeID, MintLease would emit a
	// 1-hop self-landing route [land2] that ingCN cannot dispatch!
	land2Public, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "us-land-2-public", ZoneID: zID["overseas"], Roles: []string{EdgeRoleIngressRelay, EdgeRoleLanding},
		PublicAddr: "https://us2.example.com:19443", TunnelAddr: "10.0.0.2:19443",
		ExitCountryCode: "US", ExitTimezone: "America/Chicago",
		Status: EdgeNodeStatusActive, LastHeartbeatAt: &freshHB,
	})
	require.NoError(t, err)

	// Seller (user 99) owns both landing proxy grants; buyer (user 7) rents accounts 501 and 502.
	g1, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{NodeID: land1.ID, GranteeUserID: 99, MaxBytes: 1024 * 1024})
	require.NoError(t, err)
	g2, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{NodeID: land2Public.ID, GranteeUserID: 99, MaxBytes: 1024 * 1024})
	require.NoError(t, err)

	foStore.proxyByAcct[501] = [2]int64{*g1.ProxyID, land1.ID}
	foStore.grantByProxy[*g1.ProxyID] = g1.ID
	foStore.proxyByAcct[502] = [2]int64{*g2.ProxyID, land2Public.ID}
	foStore.grantByProxy[*g2.ProxyID] = g2.ID

	minted, err := leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID: 7, Platform: "anthropic", AccountID: 501, PeerCountryCode: "CN",
	})
	require.NoError(t, err)
	require.Equal(t, ingCN.ID, minted.IngressNode.ID)
	require.Len(t, minted.RouteChain, 2)

	// Failover passes seller's GrantID explicitly (matching ListAuthorizedFailoverCandidates) AND
	// targets public ingress-capable land2Public: MUST succeed and keep ingCN as hop 0 (2-hop)!
	foStore.candidates = []FailoverCandidate{
		{
			AccountID: 502, CageID: 502, CageEpoch: 1, GrantID: g2.ID,
			LandingNodeID: land2Public.ID, CohortTimezone: "America/Chicago", CohortCountryCode: "US",
		},
	}
	fo, err := leaseSvc.CoordinateFailover(ctx, EdgeFailoverRequest{
		LeaseID: minted.LeaseID, FailedAccountID: 501, StatusCode: 429,
	})
	require.NoError(t, err)
	require.Equal(t, "switched", fo.Action)
	require.NotNil(t, fo.Lease)
	require.Equal(t, int64(502), fo.Lease.AccountID)
	require.Equal(t, ingCN.ID, fo.Lease.IngressNode.ID, "failover lease must stay anchored to originating ingress")
	require.Len(t, fo.Lease.RouteChain, 2)
	require.Equal(t, ingCN.ID, fo.Lease.RouteChain[0].NodeID)
	require.Equal(t, land2Public.ID, fo.Lease.RouteChain[1].NodeID)

	// Mixed DB error + stale candidate MUST propagate the DB error instead of misclassifying as all-stale.
	staleHB := now.Add(-10 * time.Minute)
	staleLand, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "us-land-stale", ZoneID: zID["overseas"], Roles: []string{EdgeRoleLanding},
		ExitCountryCode: "US", ExitTimezone: "America/Chicago",
		Status: EdgeNodeStatusActive, LastHeartbeatAt: &staleHB,
	})
	require.NoError(t, err)
	gStale, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{NodeID: staleLand.ID, GranteeUserID: 99, MaxBytes: 1024 * 1024})
	require.NoError(t, err)
	foStore.proxyByAcct[503] = [2]int64{*gStale.ProxyID, staleLand.ID}
	foStore.grantByProxy[*gStale.ProxyID] = gStale.ID
	foStore.candidates = []FailoverCandidate{
		{AccountID: 502, CageID: 502, CageEpoch: 1, GrantID: g2.ID, LandingNodeID: land2Public.ID, CohortTimezone: "America/Chicago", CohortCountryCode: "US"},
		{AccountID: 503, CageID: 503, CageEpoch: 1, GrantID: gStale.ID, LandingNodeID: staleLand.ID, CohortTimezone: "America/Chicago", CohortCountryCode: "US"},
	}
	wrapZoneStore.failNodeID = land2Public.ID
	wrapZoneStore.failErr = sql.ErrConnDone
	_, err = leaseSvc.CoordinateFailover(ctx, EdgeFailoverRequest{
		LeaseID: minted.LeaseID, FailedAccountID: 501, StatusCode: 429,
	})
	require.ErrorIs(t, err, sql.ErrConnDone)
	wrapZoneStore.failErr = nil

	// Unexpected DB error in ResolveActiveGrantForProxy MUST propagate instead of turning into 403!
	foStore.candidates = []FailoverCandidate{
		{AccountID: 502, CageID: 502, CageEpoch: 1, GrantID: g2.ID, LandingNodeID: land2Public.ID, CohortTimezone: "America/Chicago", CohortCountryCode: "US"},
	}
	foStore.grantLookupErr = sql.ErrConnDone
	_, err = leaseSvc.CoordinateFailover(ctx, EdgeFailoverRequest{
		LeaseID: minted.LeaseID, FailedAccountID: 501, StatusCode: 429,
	})
	require.ErrorIs(t, err, sql.ErrConnDone)
	foStore.grantLookupErr = nil

	// Unexpected DB error in cross-cohort ResolveAccountCageState MUST propagate instead of emitting an unverified rebind offer!
	foStore.candidates = []FailoverCandidate{
		{AccountID: 502, CageID: 502, CageEpoch: 1, GrantID: g2.ID, LandingNodeID: land2Public.ID, CohortTimezone: "Asia/Tokyo", CohortCountryCode: "JP"},
	}
	foStore.cageLookupErr = sql.ErrConnDone
	_, err = leaseSvc.CoordinateFailover(ctx, EdgeFailoverRequest{
		LeaseID: minted.LeaseID, FailedAccountID: 501, StatusCode: 429,
	})
	require.ErrorIs(t, err, sql.ErrConnDone)
	foStore.cageLookupErr = nil
}

type failingRecordHeartbeatZoneStore struct {
	BerthZoneStore
	failErr  error
	onRecord func(ctx context.Context, nodeID int64, upd EdgeHeartbeatUpdate, at time.Time) (*EdgeNode, error)
}

func (f *failingRecordHeartbeatZoneStore) RecordHeartbeat(ctx context.Context, nodeID int64, upd EdgeHeartbeatUpdate, at time.Time) (*EdgeNode, error) {
	if f.failErr != nil {
		return nil, f.failErr
	}
	if f.onRecord != nil {
		return f.onRecord(ctx, nodeID, upd, at)
	}
	return f.BerthZoneStore.RecordHeartbeat(ctx, nodeID, upd, at)
}

func TestBerthZoneService_RecordHeartbeatAtomicAndMonotonic(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 28, 17, 0, 0, 0, time.UTC)
	baseStore := NewMemoryZoneStore(true)
	wrapStore := &failingRecordHeartbeatZoneStore{BerthZoneStore: baseStore}
	zoneSvc := NewBerthZoneServiceWithStore(wrapStore)
	zoneSvc.SetNowFunc(func() time.Time { return now })

	zones, err := zoneSvc.ListZones(ctx)
	require.NoError(t, err)
	hub, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "hub-1", ZoneID: zones[2].ID, Roles: []string{EdgeRoleIngressRelay},
		PublicAddr: "https://hub1.example.com:19443", Status: EdgeNodeStatusActive,
	})
	require.NoError(t, err)

	// 1. DB persistence error must NOT publish in-memory tunnel telemetry.
	wrapStore.failErr = errors.New("db write timeout")
	_, err = zoneSvc.RecordHeartbeat(ctx, hub.ID, EdgeHeartbeatUpdate{
		Status:             EdgeNodeStatusActive,
		LiveReverseTunnels: []int64{99},
	}, now)
	require.Error(t, err)
	require.Empty(t, zoneSvc.snapshotFreshMeasured(now))

	// 2. Monotonicity: newer heartbeat followed by older concurrent heartbeat preserves newer state.
	wrapStore.failErr = nil
	tNew := now.Add(10 * time.Second)
	tOld := now.Add(-5 * time.Second)
	_, err = zoneSvc.RecordHeartbeat(ctx, hub.ID, EdgeHeartbeatUpdate{
		Status:             EdgeNodeStatusActive,
		ExitIP:             "198.51.100.20",
		LiveReverseTunnels: []int64{200},
	}, tNew)
	require.NoError(t, err)

	_, err = zoneSvc.RecordHeartbeat(ctx, hub.ID, EdgeHeartbeatUpdate{
		Status:             EdgeNodeStatusOffline,
		ExitIP:             "198.51.100.10",
		LiveReverseTunnels: []int64{100},
	}, tOld)
	require.NoError(t, err)

	got, err := zoneSvc.GetNode(ctx, hub.ID)
	require.NoError(t, err)
	require.Equal(t, EdgeNodeStatusActive, got.Status)
	require.Equal(t, "198.51.100.20", got.ExitIP)
	require.Equal(t, tNew, *got.LastHeartbeatAt)
	measured := zoneSvc.snapshotFreshMeasured(tNew)
	require.Equal(t, []int64{200}, measured[hub.ID].liveReverseTunnels)

	// 3. SQL RecordHeartbeat enforces monotonic guard against out-of-order $9 < last_heartbeat_at.
	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	defer func() { _ = db.Close() }()
	sqlStore := &sqlZoneStore{db: db}
	mock.ExpectQuery(`UPDATE berth_edge_nodes SET[\s\S]*WHEN last_heartbeat_at IS NOT NULL AND \$9 < last_heartbeat_at[\s\S]*last_heartbeat_at = CASE WHEN last_heartbeat_at IS NULL OR \$9 >= last_heartbeat_at THEN \$9 ELSE last_heartbeat_at END`).
		WillReturnRows(sqlmock.NewRows([]string{
			"id", "name", "zone_id", "roles", "public_addr", "tunnel_addr", "mgmt_entry_addr",
			"connect_mode", "provider_region", "exit_ip", "exit_country_code", "exit_timezone",
			"exit_locale", "exit_asn_class", "pubkey_ed25519", "agent_cert_fingerprint",
			"status", "max_bytes_month", "used_bytes_month", "reserved_bytes_month",
			"last_heartbeat_at", "meta", "created_at", "updated_at",
		}).AddRow(
			int64(1), "hub-1", int64(3), pq.Array([]string{EdgeRoleIngressRelay}), "", "", "",
			ConnectModeDirect, "", "", "", "", "", "", "", "", EdgeNodeStatusActive,
			int64(0), int64(0), int64(0), tNew, []byte(`{}`), now, now,
		))
	_, err = sqlStore.RecordHeartbeat(ctx, 1, EdgeHeartbeatUpdate{Status: EdgeNodeStatusActive}, tOld)
	require.NoError(t, err)
	require.NoError(t, mock.ExpectationsWereMet())

	// 4. PostgreSQL microsecond truncation: a sub-microsecond timestamp (.123456789) is normalized
	//    to exact microseconds BEFORE persistence so Postgres never rounds it up past `at` and
	//    telemetry is never silently discarded!
	subMicro := time.Date(2026, 12, 28, 17, 1, 0, 123456789, time.UTC)
	var persistedArg time.Time
	wrapStore.onRecord = func(ctx context.Context, nodeID int64, upd EdgeHeartbeatUpdate, at time.Time) (*EdgeNode, error) {
		persistedArg = at
		return baseStore.RecordHeartbeat(ctx, nodeID, upd, at)
	}
	_, err = zoneSvc.RecordHeartbeat(ctx, hub.ID, EdgeHeartbeatUpdate{
		Status:             EdgeNodeStatusActive,
		LiveReverseTunnels: []int64{300},
	}, subMicro)
	require.NoError(t, err)
	require.Equal(t, 0, persistedArg.Nanosecond()%1000, "RecordHeartbeat must normalize timestamps to PostgreSQL microsecond precision")
	require.Equal(t, []int64{300}, zoneSvc.snapshotFreshMeasured(subMicro)[hub.ID].liveReverseTunnels)

	// 5. Concurrent offline withdrawal tombstone: if an older active heartbeat finishes DB persistence
	//    and pauses while a newer offline heartbeat commits, resuming the older goroutine MUST NOT
	//    resurrect stale tunnel telemetry!
	tOlderActive := subMicro.Add(10 * time.Second).Truncate(time.Microsecond)
	tNewerOffline := subMicro.Add(20 * time.Second).Truncate(time.Microsecond)
	olderPersisted := make(chan struct{})
	allowOlderResume := make(chan struct{})
	wrapStore.onRecord = func(ctx context.Context, nodeID int64, upd EdgeHeartbeatUpdate, at time.Time) (*EdgeNode, error) {
		node, rErr := baseStore.RecordHeartbeat(ctx, nodeID, upd, at)
		if at.Equal(tOlderActive) {
			close(olderPersisted)
			<-allowOlderResume
		}
		return node, rErr
	}
	olderDone := make(chan error, 1)
	go func() {
		_, rErr := zoneSvc.RecordHeartbeat(ctx, hub.ID, EdgeHeartbeatUpdate{
			Status:             EdgeNodeStatusActive,
			LiveReverseTunnels: []int64{404},
		}, tOlderActive)
		olderDone <- rErr
	}()
	<-olderPersisted
	_, err = zoneSvc.RecordHeartbeat(ctx, hub.ID, EdgeHeartbeatUpdate{
		Status: EdgeNodeStatusOffline,
	}, tNewerOffline)
	require.NoError(t, err)
	require.Empty(t, zoneSvc.snapshotFreshMeasured(tNewerOffline))

	close(allowOlderResume)
	require.NoError(t, <-olderDone)
	require.Empty(t, zoneSvc.snapshotFreshMeasured(tNewerOffline), "delayed older active heartbeat must not resurrect telemetry after newer offline withdrawal")
	wrapStore.onRecord = nil
}

func TestBerthEdgeLeaseService_RenewRevokesObsoleteDirectLeaseAfterReverseTunnelSwitch(t *testing.T) {
	ctx := context.Background()
	pub, priv, kid, err := LoadOrGenerateEdgeSigningKey("", "")
	require.NoError(t, err)

	now := time.Now().UTC().Truncate(time.Second)
	freshHB := now.Add(-5 * time.Second)
	revSeq := int64(1)
	zoneStore := NewMemoryZoneStore(true)
	zoneSvc := NewBerthZoneServiceWithStore(zoneStore)
	grantSvc := NewBerthLandingGrantServiceWithStore(NewMemoryLandingGrantStore(zoneStore, &revSeq))
	leaseSvc := NewBerthEdgeLeaseServiceWithStore(NewMemoryEdgeLeaseStore(&revSeq), zoneSvc, grantSvc, pub, priv, kid)
	leaseSvc.SetNowFunc(func() time.Time { return now })

	zones, err := zoneSvc.ListZones(ctx)
	require.NoError(t, err)
	zID := map[string]int64{}
	for _, z := range zones {
		zID[z.Slug] = z.ID
	}
	_, err = zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "po0-gz", ZoneID: zID["cn_mainland"], Roles: []string{EdgeRoleIngressRelay},
		PublicAddr: "http://81.71.126.162:19443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &freshHB,
	})
	require.NoError(t, err)
	landing, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "switchable-landing", ZoneID: zID["overseas"], Roles: []string{EdgeRoleLanding},
		ConnectMode: ConnectModeDirect, TunnelAddr: "198.51.100.5:19443",
		ExitCountryCode: "US", ExitTimezone: "America/Chicago",
		Status: EdgeNodeStatusActive, LastHeartbeatAt: &freshHB,
	})
	require.NoError(t, err)
	g, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{NodeID: landing.ID, GranteeUserID: 7, MaxBytes: 1024 * 1024})
	require.NoError(t, err)

	minted, err := leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID: 7, Platform: "openai", AccountID: 1, GrantID: g.ID, LandingNodeID: landing.ID, PeerCountryCode: "CN",
	})
	require.NoError(t, err)
	require.Equal(t, LinkClassDirect, minted.RouteChain[len(minted.RouteChain)-1].LinkClass)

	// Reconfigure landing node from direct to reverse_tunnel -> existing direct lease MUST be revoked on renewal!
	landing.ConnectMode = ConnectModeReverseTunnel
	_, err = zoneSvc.UpdateNode(ctx, *landing)
	require.NoError(t, err)

	_, err = leaseSvc.RenewLease(ctx, 7, minted.LeaseID)
	require.ErrorIs(t, err, ErrEdgeLeaseRevoked)
}

func TestBuildProbePlanForLandingNode_SkipsStaleLandingUsingInjectedClock(t *testing.T) {
	ctx := context.Background()
	pub, priv, kid, err := LoadOrGenerateEdgeSigningKey("", "")
	require.NoError(t, err)

	now := time.Date(2026, 12, 28, 17, 0, 0, 0, time.UTC)
	freshHB := now.Add(-5 * time.Second)
	staleHB := now.Add(-2 * time.Minute)
	revSeq := int64(1)
	zoneStore := NewMemoryZoneStore(true)
	zoneSvc := NewBerthZoneServiceWithStore(zoneStore)
	leaseSvc := NewBerthEdgeLeaseServiceWithStore(NewMemoryEdgeLeaseStore(&revSeq), zoneSvc, nil, pub, priv, kid)
	leaseSvc.SetNowFunc(func() time.Time { return now })

	zones, err := zoneSvc.ListZones(ctx)
	require.NoError(t, err)
	_, err = zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "ing-fresh", ZoneID: zones[2].ID, Roles: []string{EdgeRoleIngressRelay},
		PublicAddr: "https://ing.example.com:19443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &freshHB,
	})
	require.NoError(t, err)
	staleLanding, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "land-stale", ZoneID: zones[2].ID, Roles: []string{EdgeRoleLanding},
		TunnelAddr: "198.51.100.7:19443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &staleHB,
	})
	require.NoError(t, err)

	plan, err := leaseSvc.BuildProbePlanForLandingNode(ctx, 1, 10, staleLanding.ID)
	require.NoError(t, err)
	require.Empty(t, plan.Entries, "stale active landing node must yield zero probe entries")
}
