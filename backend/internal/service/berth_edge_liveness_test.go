package service

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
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
		mock.ExpectQuery(`AND p\.edge_node_id IS NOT NULL[\s\S]*n\.last_heartbeat_at < \$4[\s\S]*n\.last_heartbeat_at > \$5[\s\S]*ORDER BY CASE WHEN p\.edge_node_id IS NOT NULL AND n\.status = 'active' THEN 0 ELSE 1 END ASC`).
			WithArgs(int64(7), "anthropic", int64(0), expectedCutoff, expectedMaxSkew).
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
		mock.ExpectQuery(`AND p\.edge_node_id IS NOT NULL[\s\S]*n\.last_heartbeat_at < \$4`).WithArgs(int64(7), "anthropic", int64(0), expectedCutoff, expectedMaxSkew).WillReturnError(sql.ErrNoRows)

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
	candidates     []FailoverCandidate
	proxyByAcct    map[int64][2]int64 // [proxyID, edgeNodeID]
	grantByProxy   map[int64]int64
	grantLookupErr error
	cageLookupErr  error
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

func TestBerthEdgeLeaseService_RenewPreLandingIngressAutoFailover(t *testing.T) {
	ctx := context.Background()
	pub, priv, kid, err := LoadOrGenerateEdgeSigningKey("", "")
	require.NoError(t, err)

	baseNow := time.Now().UTC().Truncate(time.Second)
	curNow := baseNow
	freshHB := baseNow.Add(-5 * time.Second)

	revSeq := int64(1)
	zoneStore := NewMemoryZoneStore(true)
	zoneSvc := NewBerthZoneServiceWithStore(zoneStore)
	grantSvc := NewBerthLandingGrantServiceWithStore(NewMemoryLandingGrantStore(zoneStore, &revSeq))
	leaseStore := NewMemoryEdgeLeaseStore(&revSeq)
	leaseSvc := NewBerthEdgeLeaseServiceWithStore(leaseStore, zoneSvc, grantSvc, pub, priv, kid)
	leaseSvc.SetNowFunc(func() time.Time { return curNow })

	zones, err := zoneSvc.ListZones(ctx)
	require.NoError(t, err)
	zID := map[string]int64{}
	for _, z := range zones {
		zID[z.Slug] = z.ID
	}

	tencentSH, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "tencent-sh", ZoneID: zID["cn_mainland"], Roles: []string{EdgeRoleIngressRelay},
		PublicAddr: "http://43.143.86.156:19443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &freshHB,
	})
	require.NoError(t, err)
	po0GZ, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "po0-gz", ZoneID: zID["cn_mainland"], Roles: []string{EdgeRoleIngressRelay},
		PublicAddr: "http://81.71.126.162:19443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &freshHB,
	})
	require.NoError(t, err)
	hyonixSG, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "hyonix-sg", ZoneID: zID["overseas"], Roles: []string{EdgeRoleIngressRelay},
		PublicAddr: "http://178.173.239.234:19443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &freshHB,
	})
	require.NoError(t, err)
	centreNode, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "centre-isvoro", ZoneID: zID["centre_isvoro"], Roles: []string{EdgeRoleIngressRelay},
		PublicAddr: "http://10.99.0.1:19443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &freshHB,
	})
	require.NoError(t, err)
	houstonLand, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "houston-vm100", ZoneID: zID["overseas"], Roles: []string{EdgeRoleLanding},
		TunnelAddr: "198.51.100.100:19443", ExitCountryCode: "US", ExitTimezone: "America/Chicago", ExitLocale: "en_US.UTF-8",
		Status: EdgeNodeStatusActive, LastHeartbeatAt: &freshHB,
	})
	require.NoError(t, err)
	otherLand, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "hyonix-la-other", ZoneID: zID["overseas"], Roles: []string{EdgeRoleLanding},
		TunnelAddr: "198.51.100.101:19443", ExitCountryCode: "US", ExitTimezone: "America/Los_Angeles", ExitLocale: "en_US.UTF-8",
		Status: EdgeNodeStatusActive, LastHeartbeatAt: &freshHB,
	})
	require.NoError(t, err)

	gHouston, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{NodeID: houstonLand.ID, GranteeUserID: 7, MaxBytes: 1024 * 1024})
	require.NoError(t, err)
	_, err = grantSvc.CreateGrant(ctx, CreateLandingGrantInput{NodeID: otherLand.ID, GranteeUserID: 7, MaxBytes: 1024 * 1024})
	require.NoError(t, err)

	// Mint initial lease on Tencent(SH) -> Houston(VM100).
	minted, err := leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID: 7, Platform: "anthropic", AccountID: 26, CageID: 5, CageEpoch: 3,
		GrantID: gHouston.ID, LandingNodeID: houstonLand.ID, PeerCountryCode: "CN",
		EntryRTTMs: map[int64]int{tencentSH.ID: 10, po0GZ.ID: 50},
	})
	require.NoError(t, err)
	require.Equal(t, tencentSH.ID, minted.IngressNode.ID)
	require.Equal(t, houstonLand.ID, minted.LandingNode.ID)

	// 1. Tencent(SH) goes stale (+60s) while PO0(GZ), Hyonix(SG), centre, and Houston(VM100) stay fresh:
	//    RenewLease MUST automatically fail over to same-zone PO0(GZ) while keeping exact same landing/account/cage!
	curNow = baseNow.Add(60 * time.Second)
	for _, nid := range []int64{po0GZ.ID, hyonixSG.ID, centreNode.ID, houstonLand.ID, otherLand.ID} {
		_, err = zoneSvc.RecordHeartbeat(ctx, nid, EdgeHeartbeatUpdate{Status: EdgeNodeStatusActive}, curNow)
		require.NoError(t, err)
	}
	renewed, err := leaseSvc.RenewLease(ctx, 7, minted.LeaseID)
	require.NoError(t, err)
	require.Equal(t, minted.LeaseID, renewed.LeaseID)
	require.Equal(t, int64(26), renewed.AccountID)
	require.Equal(t, int64(5), renewed.Cage.CageID)
	require.Equal(t, houstonLand.ID, renewed.LandingNode.ID)
	require.Equal(t, po0GZ.ID, renewed.IngressNode.ID)
	require.Equal(t, "cn_mainland", renewed.ClientZone)
	require.Equal(t, "renew_ingress_failover", renewed.ZoneSource)
	require.Len(t, renewed.Zone.IngressCandidates, 1)
	require.Equal(t, po0GZ.PublicAddr, renewed.Zone.IngressCandidates[0].URL)
	require.Equal(t, int64(2), renewed.LeaseEpoch)

	claims, err := edgeproto.VerifyLease(pub, renewed.LeaseToken, curNow)
	require.NoError(t, err)
	require.Equal(t, po0GZ.ID, claims.IngressNodeID)
	require.Equal(t, houstonLand.ID, claims.LandingNodeID)
	require.Equal(t, po0GZ.ID, claims.RouteChain[0].NodeID)
	require.Equal(t, houstonLand.ID, claims.RouteChain[1].NodeID)

	storedRec, err := leaseStore.GetLease(ctx, minted.LeaseID)
	require.NoError(t, err)
	require.Equal(t, po0GZ.ID, storedRec.IngressNodeID)
	require.Equal(t, po0GZ.ID, storedRec.RouteChain[0].NodeID)

	// 2. Both CN ingress nodes (Tencent + PO0) go stale while overseas Hyonix(SG) & centre_isvoro stay fresh:
	//    - Admin PinnedZoneSlug="cn_mainland" MUST fail closed with 503 EDGE_NODE_STALE!
	//    - Unpinned renewal MUST fail over to overseas Hyonix(SG) (NEVER centre_isvoro!), keeping Houston(VM100)!
	curNow = curNow.Add(60 * time.Second)
	for _, nid := range []int64{hyonixSG.ID, centreNode.ID, houstonLand.ID, otherLand.ID} {
		_, err = zoneSvc.RecordHeartbeat(ctx, nid, EdgeHeartbeatUpdate{Status: EdgeNodeStatusActive}, curNow)
		require.NoError(t, err)
	}
	_, err = leaseSvc.RenewLeaseWithOptions(ctx, 7, 0, minted.LeaseID, RenewLeaseOptions{
		PinnedZoneSlug: "cn_mainland",
	})
	require.ErrorIs(t, err, ErrEdgeNodeStale)

	renewedOverseas, err := leaseSvc.RenewLease(ctx, 7, minted.LeaseID)
	require.NoError(t, err)
	require.Equal(t, hyonixSG.ID, renewedOverseas.IngressNode.ID)
	require.Equal(t, houstonLand.ID, renewedOverseas.LandingNode.ID)
	require.Equal(t, "overseas", renewedOverseas.ClientZone)
	require.Equal(t, "renew_ingress_failover", renewedOverseas.ZoneSource)

	// 3. Client-driven ExcludeIngressNodeIDs: bring PO0(GZ) & Tencent(SH) back fresh;
	//    client reports current ingress (hyonixSG) unreachable and prefers cn_mainland -> switches to PO0/Tencent!
	curNow = curNow.Add(10 * time.Second)
	for _, nid := range []int64{tencentSH.ID, po0GZ.ID, hyonixSG.ID, houstonLand.ID} {
		_, err = zoneSvc.RecordHeartbeat(ctx, nid, EdgeHeartbeatUpdate{Status: EdgeNodeStatusActive}, curNow)
		require.NoError(t, err)
	}
	renewedExcl, err := leaseSvc.RenewLeaseWithOptions(ctx, 7, 0, minted.LeaseID, RenewLeaseOptions{
		ExcludeIngressNodeIDs: []int64{hyonixSG.ID, tencentSH.ID},
		PreferredZoneSlug:     "cn_mainland",
	})
	require.NoError(t, err)
	require.Equal(t, po0GZ.ID, renewedExcl.IngressNode.ID)
	require.Equal(t, houstonLand.ID, renewedExcl.LandingNode.ID)

	// 3b. If caller excludes EVERY available ingress while current ingress (po0GZ) is still fresh on Central,
	//     preserve the live lease on po0GZ rather than breaking a single-path session.
	renewedKeep, err := leaseSvc.RenewLeaseWithOptions(ctx, 7, 0, minted.LeaseID, RenewLeaseOptions{
		ExcludeIngressNodeIDs: []int64{po0GZ.ID, tencentSH.ID, hyonixSG.ID},
	})
	require.NoError(t, err)
	require.Equal(t, po0GZ.ID, renewedKeep.IngressNode.ID)
	require.Equal(t, houstonLand.ID, renewedKeep.LandingNode.ID)

	// 4. All non-centre ingress nodes go stale while centre_isvoro + landing stay fresh -> MUST fail closed!
	curNow = curNow.Add(60 * time.Second)
	for _, nid := range []int64{centreNode.ID, houstonLand.ID} {
		_, err = zoneSvc.RecordHeartbeat(ctx, nid, EdgeHeartbeatUpdate{Status: EdgeNodeStatusActive}, curNow)
		require.NoError(t, err)
	}
	_, err = leaseSvc.RenewLease(ctx, 7, minted.LeaseID)
	require.ErrorIs(t, err, ErrEdgeNodeStale)

	// 5. LANDING NODE STALE (Houston VM100 stale) while ALL ingress nodes AND another landing node (otherLand) are fresh:
	//    RenewLease MUST FAIL CLOSED with 503 EDGE_NODE_STALE and NEVER switch landing node!
	curNow = curNow.Add(60 * time.Second)
	for _, nid := range []int64{tencentSH.ID, po0GZ.ID, hyonixSG.ID, otherLand.ID} {
		_, err = zoneSvc.RecordHeartbeat(ctx, nid, EdgeHeartbeatUpdate{Status: EdgeNodeStatusActive}, curNow)
		require.NoError(t, err)
	}
	_, err = leaseSvc.RenewLease(ctx, 7, minted.LeaseID)
	require.ErrorIs(t, err, ErrEdgeNodeStale)

	// 6. Pre-landing BRT2 hub failover: reverse-tunnel landing stays fresh while old hub goes stale
	//    and a fresh replacement hub hosts its live reverse tunnel -> RenewLease updates RouteChain in place!
	curNow = curNow.Add(10 * time.Second)
	revLand, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "tokyo-home", ZoneID: zID["overseas"], Roles: []string{EdgeRoleLanding},
		ConnectMode: ConnectModeReverseTunnel, ExitCountryCode: "JP", ExitTimezone: "Asia/Tokyo",
		Status: EdgeNodeStatusActive, LastHeartbeatAt: &curNow,
	})
	require.NoError(t, err)
	hubOld, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "hyonix-hk-hub", ZoneID: zID["overseas"], Roles: []string{EdgeRoleIngressRelay},
		PublicAddr: "http://103.131.130.148:19443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &curNow,
	})
	require.NoError(t, err)
	hubNew, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "hyonix-tokyo-hub", ZoneID: zID["overseas"], Roles: []string{EdgeRoleIngressRelay},
		PublicAddr: "http://203.0.113.20:19443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &curNow,
	})
	require.NoError(t, err)
	for _, nid := range []int64{po0GZ.ID, revLand.ID} {
		_, err = zoneSvc.RecordHeartbeat(ctx, nid, EdgeHeartbeatUpdate{Status: EdgeNodeStatusActive}, curNow)
		require.NoError(t, err)
	}
	_, err = zoneSvc.RecordHeartbeat(ctx, hubOld.ID, EdgeHeartbeatUpdate{
		Status:             EdgeNodeStatusActive,
		MeasuredLinks:      []MeasuredPeerLink{{TargetNodeID: revLand.ID, Reachable: true, RTTMs: 10, LinkClass: LinkClassReverseTunnel, MeasuredAtUnix: curNow.Unix()}},
		LiveReverseTunnels: []int64{revLand.ID},
	}, curNow)
	require.NoError(t, err)
	gRev, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{NodeID: revLand.ID, GranteeUserID: 7, MaxBytes: 1024 * 1024})
	require.NoError(t, err)

	mintedRev, err := leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID: 7, Platform: "anthropic", AccountID: 27, GrantID: gRev.ID,
		LandingNodeID: revLand.ID, PeerCountryCode: "CN",
		EntryRTTMs: map[int64]int{po0GZ.ID: 5, tencentSH.ID: 50},
	})
	require.NoError(t, err)
	require.Len(t, mintedRev.RouteChain, 3)
	require.Equal(t, []int64{po0GZ.ID, hubOld.ID, revLand.ID}, []int64{
		mintedRev.RouteChain[0].NodeID, mintedRev.RouteChain[1].NodeID, mintedRev.RouteChain[2].NodeID,
	})

	// Advance +60s so hubOld goes stale while po0GZ, hubNew (now hosting revLand), and revLand stay fresh!
	curNow = curNow.Add(60 * time.Second)
	_, err = zoneSvc.RecordHeartbeat(ctx, po0GZ.ID, EdgeHeartbeatUpdate{Status: EdgeNodeStatusActive}, curNow)
	require.NoError(t, err)
	_, err = zoneSvc.RecordHeartbeat(ctx, revLand.ID, EdgeHeartbeatUpdate{Status: EdgeNodeStatusActive}, curNow)
	require.NoError(t, err)
	_, err = zoneSvc.RecordHeartbeat(ctx, hubNew.ID, EdgeHeartbeatUpdate{
		Status:             EdgeNodeStatusActive,
		MeasuredLinks:      []MeasuredPeerLink{{TargetNodeID: revLand.ID, Reachable: true, RTTMs: 15, LinkClass: LinkClassReverseTunnel, MeasuredAtUnix: curNow.Unix()}},
		LiveReverseTunnels: []int64{revLand.ID},
	}, curNow)
	require.NoError(t, err)

	renewedRev, err := leaseSvc.RenewLease(ctx, 7, mintedRev.LeaseID)
	require.NoError(t, err)
	require.Equal(t, "renew_route_failover", renewedRev.ZoneSource)
	require.Equal(t, revLand.ID, renewedRev.LandingNode.ID)
	require.Equal(t, []int64{po0GZ.ID, hubNew.ID, revLand.ID}, []int64{
		renewedRev.RouteChain[0].NodeID, renewedRev.RouteChain[1].NodeID, renewedRev.RouteChain[2].NodeID,
	})
}

func TestSQLEdgeLeaseStore_RenewLeaseRecordWithRoute(t *testing.T) {
	ctx := context.Background()
	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	defer func() { _ = db.Close() }()

	store := &sqlEdgeLeaseStore{db: db}
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	newExp := now.Add(15 * time.Minute)
	newRoute := []edgeproto.RouteHop{
		{NodeID: 1, NodeName: "po0-gz", Role: EdgeRoleIngressRelay, Addr: "81.71.126.162:19443", LinkClass: LinkClassDirect},
		{NodeID: 10, NodeName: "houston-vm100", Role: EdgeRoleLanding, Addr: "198.51.100.100:19443", LinkClass: LinkClassDirect},
	}
	routeJSON, err := json.Marshal(newRoute)
	require.NoError(t, err)

	cols := []string{
		"lease_id", "work_session_id", "user_id", "api_key_id", "platform", "account_id",
		"marketplace_order_id", "cage_id", "cage_epoch", "grant_id", "landing_node_id", "ingress_node_id",
		"route_chain", "cohort_timezone", "cohort_country_code", "cohort_locale",
		"lease_epoch", "rev_seq", "expires_at", "revoked_at", "created_at",
	}
	mock.ExpectQuery(`UPDATE berth_work_session_leases[\s\S]*ingress_node_id = \$4[\s\S]*route_chain = \$5[\s\S]*lease_epoch = \$6[\s\S]*ingress_node_id = \$7[\s\S]*landing_node_id = \$8[\s\S]*RETURNING`).
		WithArgs("lease-1", int64(9), newExp, sql.NullInt64{Int64: 1, Valid: true}, string(routeJSON), int64(1), int64(2), int64(10)).
		WillReturnRows(sqlmock.NewRows(cols).AddRow(
			"lease-1", int64(100), int64(7), int64(55), "anthropic", int64(26),
			nil, int64(5), int64(3), int64(12), int64(10), int64(1),
			routeJSON, "America/Chicago", "US", "en_US.UTF-8",
			int64(2), int64(9), newExp, nil, now,
		))

	rec, err := store.RenewLeaseRecordWithRoute(ctx, "lease-1", 1, 2, 10, newExp, 9, 1, newRoute)
	require.NoError(t, err)
	require.Equal(t, int64(1), rec.IngressNodeID)
	require.Equal(t, int64(10), rec.LandingNodeID)
	require.Equal(t, int64(2), rec.LeaseEpoch)
	require.Len(t, rec.RouteChain, 2)
	require.Equal(t, "po0-gz", rec.RouteChain[0].NodeName)
	require.NoError(t, mock.ExpectationsWereMet())
}

func TestBerthEdgeLeaseService_RenewCodexHardeningInvariants(t *testing.T) {
	ctx := context.Background()
	pub, priv, kid, err := LoadOrGenerateEdgeSigningKey("", "")
	require.NoError(t, err)

	baseNow := time.Now().UTC().Truncate(time.Second)
	curNow := baseNow
	freshHB := baseNow.Add(-5 * time.Second)

	revSeq := int64(1)
	zoneStore := NewMemoryZoneStore(true)
	zoneSvc := NewBerthZoneServiceWithStore(zoneStore)
	grantSvc := NewBerthLandingGrantServiceWithStore(NewMemoryLandingGrantStore(zoneStore, &revSeq))
	leaseStore := NewMemoryEdgeLeaseStore(&revSeq)
	leaseSvc := NewBerthEdgeLeaseServiceWithStore(leaseStore, zoneSvc, grantSvc, pub, priv, kid)
	leaseSvc.SetNowFunc(func() time.Time { return curNow })

	zones, err := zoneSvc.ListZones(ctx)
	require.NoError(t, err)
	zID := map[string]int64{}
	for _, z := range zones {
		zID[z.Slug] = z.ID
	}

	cn1, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "tencent-sh", ZoneID: zID["cn_mainland"], Roles: []string{EdgeRoleIngressRelay},
		PublicAddr: "http://43.143.86.156:19443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &freshHB,
	})
	require.NoError(t, err)
	cn2, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "po0-gz", ZoneID: zID["cn_mainland"], Roles: []string{EdgeRoleIngressRelay},
		PublicAddr: "http://81.71.126.162:19443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &freshHB,
	})
	require.NoError(t, err)
	overseasIng, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "hyonix-sg", ZoneID: zID["overseas"], Roles: []string{EdgeRoleIngressRelay},
		PublicAddr: "http://178.173.239.234:19443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &freshHB,
	})
	require.NoError(t, err)
	centreHub, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "centre-isvoro-hub", ZoneID: zID["centre_isvoro"], Roles: []string{EdgeRoleIngressRelay},
		PublicAddr: "http://10.99.0.1:19443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &freshHB,
	})
	require.NoError(t, err)
	directLand, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "houston-vm100", ZoneID: zID["overseas"], Roles: []string{EdgeRoleLanding},
		TunnelAddr: "198.51.100.100:19443", ExitCountryCode: "US", ExitTimezone: "America/Chicago",
		Status: EdgeNodeStatusActive, LastHeartbeatAt: &freshHB,
	})
	require.NoError(t, err)
	revLand, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "tokyo-home", ZoneID: zID["overseas"], Roles: []string{EdgeRoleLanding},
		ConnectMode: ConnectModeReverseTunnel, ExitCountryCode: "JP", ExitTimezone: "Asia/Tokyo",
		Status: EdgeNodeStatusActive, LastHeartbeatAt: &freshHB,
	})
	require.NoError(t, err)

	gDirect, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{NodeID: directLand.ID, GranteeUserID: 7, MaxBytes: 1024 * 1024})
	require.NoError(t, err)

	minted, err := leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID: 7, Platform: "anthropic", AccountID: 26, GrantID: gDirect.ID,
		LandingNodeID: directLand.ID, PeerCountryCode: "CN",
		EntryRTTMs: map[int64]int{cn1.ID: 5, cn2.ID: 50},
	})
	require.NoError(t, err)
	require.Equal(t, cn1.ID, minted.IngressNode.ID)

	// 1. Non-positive exclusion ID MUST fail with ErrEdgeLeaseInvalid at service boundary.
	_, err = leaseSvc.RenewLeaseWithOptions(ctx, 7, 0, minted.LeaseID, RenewLeaseOptions{
		ExcludeIngressNodeIDs: []int64{0},
	})
	require.ErrorIs(t, err, ErrEdgeLeaseInvalid)

	// 2. PinnedZoneSlug="centre_isvoro" MUST fail closed with ErrEdgeZoneUnresolved.
	_, err = leaseSvc.RenewLeaseWithOptions(ctx, 7, 0, minted.LeaseID, RenewLeaseOptions{
		PinnedZoneSlug: "centre_isvoro",
	})
	require.ErrorIs(t, err, ErrEdgeZoneUnresolved)

	// 3. Unknown or centre PreferredZoneSlug falls back to same-zone (cn_mainland -> cn2), NOT overseas!
	renewSameZone, err := leaseSvc.RenewLeaseWithOptions(ctx, 7, 0, minted.LeaseID, RenewLeaseOptions{
		ExcludeIngressNodeIDs: []int64{cn1.ID},
		PreferredZoneSlug:     "centre_isvoro",
	})
	require.NoError(t, err)
	require.Equal(t, cn2.ID, renewSameZone.IngressNode.ID)
	require.Equal(t, "cn_mainland", renewSameZone.ClientZone)

	// 4. Healthy current ingress (cn2 in cn_mainland) MUST switch into PinnedZoneSlug="overseas" when pinned!
	renewPinned, err := leaseSvc.RenewLeaseWithOptions(ctx, 7, 0, minted.LeaseID, RenewLeaseOptions{
		PinnedZoneSlug: "overseas",
	})
	require.NoError(t, err)
	require.Equal(t, overseasIng.ID, renewPinned.IngressNode.ID)
	require.Equal(t, "overseas", renewPinned.ClientZone)

	// 5. Reconfigured ingress (ConnectModeReverseTunnel) is ineligible -> fails over to healthy direct ingress!
	overseasUpdated := *overseasIng
	overseasUpdated.ConnectMode = ConnectModeReverseTunnel
	_, err = zoneSvc.UpdateNode(ctx, overseasUpdated)
	require.NoError(t, err)
	renewAfterReconfig, err := leaseSvc.RenewLease(ctx, 7, minted.LeaseID)
	require.NoError(t, err)
	require.NotEqual(t, overseasIng.ID, renewAfterReconfig.IngressNode.ID)
	require.Equal(t, directLand.ID, renewAfterReconfig.LandingNode.ID)

	// 6. centre_isvoro node MUST NEVER be selected as either BRT2 hub OR explicit source ingress!
	_, err = zoneSvc.RecordHeartbeat(ctx, centreHub.ID, EdgeHeartbeatUpdate{
		Status:             EdgeNodeStatusActive,
		MeasuredLinks:      []MeasuredPeerLink{{TargetNodeID: revLand.ID, Reachable: true, RTTMs: 2, LinkClass: LinkClassReverseTunnel, MeasuredAtUnix: curNow.Unix()}},
		LiveReverseTunnels: []int64{revLand.ID},
	}, curNow)
	require.NoError(t, err)
	_, _, err = zoneSvc.ResolveLogicalRoute(ctx, cn1.ID, revLand.ID, map[int64]bool{revLand.ID: true})
	require.ErrorIs(t, err, ErrNoRouteAvailable, "centre_isvoro must NEVER be selected as a BRT2 intermediate hub")
	_, _, err = zoneSvc.ResolveLogicalRoute(ctx, centreHub.ID, directLand.ID, nil)
	require.ErrorIs(t, err, ErrNoRouteAvailable, "centre_isvoro must NEVER be accepted as a logical route source")
	_, err = leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID: 7, Platform: "anthropic", AccountID: 26, GrantID: gDirect.ID,
		LandingNodeID: directLand.ID, RequiredIngressNodeID: centreHub.ID,
	})
	require.ErrorIs(t, err, ErrNoRouteAvailable, "RequiredIngressNodeID must reject centre_isvoro")

	// 6b. Non-positive EntryRTTMs key rejected at service boundary; missing IngressNodeID rejected fail-closed!
	_, err = leaseSvc.RenewLeaseWithOptions(ctx, 7, 0, minted.LeaseID, RenewLeaseOptions{
		EntryRTTMs: map[int64]int{0: 10},
	})
	require.ErrorIs(t, err, ErrEdgeLeaseInvalid)
	orphanRec, err := leaseStore.GetLease(ctx, minted.LeaseID)
	require.NoError(t, err)
	orphanRec.LeaseID = "orphan-no-ingress"
	orphanRec.IngressNodeID = 0
	require.NoError(t, leaseStore.InsertLease(ctx, *orphanRec))
	_, err = leaseSvc.RenewLease(ctx, 7, "orphan-no-ingress")
	require.ErrorIs(t, err, ErrEdgeLeaseRevoked)

	// 7. Deterministic CAS barrier test: Renewal A (pinned to cn_mainland) pauses before
	//    ordinary RenewLeaseRecordWithExpectedEpoch while Renewal B switches ingress to overseas.
	//    A MUST hit ErrEdgeLeaseConflict, retry on epoch+1, and re-enforce its cn_mainland pin!
	overseasRestored := *overseasIng
	overseasRestored.ConnectMode = ConnectModeDirect
	_, err = zoneSvc.UpdateNode(ctx, overseasRestored)
	require.NoError(t, err)
	_, err = zoneSvc.RecordHeartbeat(ctx, overseasIng.ID, EdgeHeartbeatUpdate{Status: EdgeNodeStatusActive}, curNow)
	require.NoError(t, err)
	// Ensure lease starts on cn1 (cn_mainland) before the barrier test.
	_, err = leaseSvc.RenewLeaseWithOptions(ctx, 7, 0, minted.LeaseID, RenewLeaseOptions{
		PinnedZoneSlug: "cn_mainland",
	})
	require.NoError(t, err)

	aPaused := make(chan struct{})
	releaseA := make(chan struct{})
	barrierStore := &casBarrierLeaseStore{
		MemoryEdgeLeaseStore: leaseStore,
		pauseOnce:            true,
		onPaused:             aPaused,
		release:              releaseA,
	}
	barrierSvc := NewBerthEdgeLeaseServiceWithStore(barrierStore, zoneSvc, grantSvc, pub, priv, kid)
	barrierSvc.SetNowFunc(func() time.Time { return curNow })

	var wg sync.WaitGroup
	var respA, respB *MintedLeaseResponse
	var errA, errB error
	wg.Add(1)
	go func() {
		defer wg.Done()
		respA, errA = barrierSvc.RenewLeaseWithOptions(ctx, 7, 0, minted.LeaseID, RenewLeaseOptions{
			PinnedZoneSlug: "cn_mainland",
		})
	}()
	<-aPaused
	// While A is paused before ordinary CAS commit, B switches lease to overseas!
	respB, errB = barrierSvc.RenewLeaseWithOptions(ctx, 7, 0, minted.LeaseID, RenewLeaseOptions{
		ExcludeIngressNodeIDs: []int64{cn1.ID, cn2.ID},
	})
	require.NoError(t, errB)
	require.Equal(t, overseasIng.ID, respB.IngressNode.ID)
	close(releaseA)
	wg.Wait()

	require.NoError(t, errA)
	require.NotNil(t, respA)
	require.Equal(t, "cn_mainland", respA.ClientZone, "CAS retry MUST enforce cn_mainland pin instead of blindly renewing overseas")
	cA, vErr := edgeproto.VerifyLease(pub, respA.LeaseToken, curNow)
	require.NoError(t, vErr)
	require.Equal(t, respA.IngressNode.ID, cA.IngressNodeID)
	committed, err := leaseStore.GetLease(ctx, minted.LeaseID)
	require.NoError(t, err)
	require.Equal(t, committed.IngressNodeID, respA.IngressNode.ID)
	require.Equal(t, directLand.ID, cA.LandingNodeID)
	// 8. Addressless legacy ingress_relay (empty PublicAddr) ranking ahead by lower RTT
	//    MUST NOT be selected during automatic failover when a reachable PublicAddr relay exists!
	addresslessCN, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "cn-no-public-addr", ZoneID: zID["cn_mainland"], Roles: []string{EdgeRoleIngressRelay},
		PublicAddr: "", TunnelAddr: "10.0.0.55:19443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &curNow,
	})
	require.NoError(t, err)
	renewReachable, err := leaseSvc.RenewLeaseWithOptions(ctx, 7, 0, minted.LeaseID, RenewLeaseOptions{
		ExcludeIngressNodeIDs: []int64{respA.IngressNode.ID},
		EntryRTTMs:            map[int64]int{addresslessCN.ID: 1, cn1.ID: 80, cn2.ID: 80},
	})
	require.NoError(t, err)
	require.NotEqual(t, addresslessCN.ID, renewReachable.IngressNode.ID, "automatic failover must skip addressless relay")
	require.NotEmpty(t, renewReachable.Zone.IngressCandidates, "failover response must contain a usable client endpoint")

	// 9. Concurrent ON DELETE SET NULL clearing ingress_node_id between validation and commit
	//    MUST fail closed with ErrEdgeLeaseRevoked without bumping lease_epoch!
	delPaused := make(chan struct{})
	delRelease := make(chan struct{})
	delBarrierStore := &casBarrierLeaseStore{
		MemoryEdgeLeaseStore: leaseStore,
		pauseOnce:            true,
		onPaused:             delPaused,
		release:              delRelease,
	}
	delBarrierSvc := NewBerthEdgeLeaseServiceWithStore(delBarrierStore, zoneSvc, grantSvc, pub, priv, kid)
	delBarrierSvc.SetNowFunc(func() time.Time { return curNow })
	beforeDel, err := leaseStore.GetLease(ctx, minted.LeaseID)
	require.NoError(t, err)

	var delErr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, delErr = delBarrierSvc.RenewLease(ctx, 7, minted.LeaseID)
	}()
	<-delPaused
	leaseStore.mu.Lock()
	leaseStore.leases[minted.LeaseID].IngressNodeID = 0
	leaseStore.mu.Unlock()
	close(delRelease)
	wg.Wait()
	require.ErrorIs(t, delErr, ErrEdgeLeaseRevoked)
	afterDel, err := leaseStore.GetLease(ctx, minted.LeaseID)
	require.NoError(t, err)
	require.Equal(t, beforeDel.LeaseEpoch, afterDel.LeaseEpoch, "concurrent node deletion must not advance lease_epoch")
}

type casBarrierLeaseStore struct {
	*MemoryEdgeLeaseStore
	mu        sync.Mutex
	pauseOnce bool
	onPaused  chan struct{}
	release   chan struct{}
}

func (c *casBarrierLeaseStore) RenewLeaseRecordWithExpectedEpoch(
	ctx context.Context,
	leaseID string,
	expectedEpoch int64,
	expectedIngressID int64,
	expectedLandingID int64,
	newExpiresAt time.Time,
	revSeq int64,
) (*WorkSessionLeaseRecord, error) {
	c.mu.Lock()
	shouldPause := c.pauseOnce
	if shouldPause {
		c.pauseOnce = false
	}
	c.mu.Unlock()
	if shouldPause {
		close(c.onPaused)
		<-c.release
	}
	return c.MemoryEdgeLeaseStore.RenewLeaseRecordWithExpectedEpoch(ctx, leaseID, expectedEpoch, expectedIngressID, expectedLandingID, newExpiresAt, revSeq)
}

type multiAccountCandidateLaunchStore struct {
	*MemoryEdgeLeaseStore
	healthyLive      []int64
	coolingLive      []int64
	staleFallback    []int64
	cohortCandidates []FailoverCandidate
	proxyByAccount   map[int64]int64
	nodeByAccount    map[int64]int64
	grantByProxy     map[int64]int64
	cageGateByAcct   map[int64]string
	allowAccess      map[int64]bool
	proxyErrByAcct   map[int64]error

	tierCalls        map[authorizedAccountTier]int
	bindingCallAccts []int64
}

func (m *multiAccountCandidateLaunchStore) ResolveAuthorizedAccountForLease(ctx context.Context, userID, apiKeyID int64, platform string, preferred []string) (int64, error) {
	for _, tier := range []authorizedAccountTier{
		authorizedAccountTierHealthyLive,
		authorizedAccountTierCoolingLive,
		authorizedAccountTierStaleFallback,
	} {
		ids, err := m.ListAuthorizedAccountsByTier(ctx, userID, apiKeyID, platform, preferred, tier, 1)
		if err != nil {
			return 0, err
		}
		if len(ids) > 0 {
			return ids[0], nil
		}
	}
	return 0, sql.ErrNoRows
}

func (m *multiAccountCandidateLaunchStore) ListAuthorizedAccountsByTier(_ context.Context, _, _ int64, _ string, _ []string, tier authorizedAccountTier, limit int) ([]int64, error) {
	if m.tierCalls == nil {
		m.tierCalls = make(map[authorizedAccountTier]int)
	}
	m.tierCalls[tier]++
	var src []int64
	switch tier {
	case authorizedAccountTierHealthyLive:
		src = m.healthyLive
	case authorizedAccountTierCoolingLive:
		src = m.coolingLive
	case authorizedAccountTierStaleFallback:
		src = m.staleFallback
	}
	if limit > 0 && len(src) > limit {
		src = src[:limit]
	}
	return append([]int64(nil), src...), nil
}

func (m *multiAccountCandidateLaunchStore) ListAuthorizedFailoverCandidates(_ context.Context, _, _ int64, _ string, _ int64) ([]FailoverCandidate, error) {
	return append([]FailoverCandidate(nil), m.cohortCandidates...), nil
}

func (m *multiAccountCandidateLaunchStore) VerifyAccountAccessForLease(_ context.Context, _, _, accountID int64) (bool, error) {
	if len(m.allowAccess) == 0 {
		return true, nil
	}
	return m.allowAccess[accountID], nil
}

func (m *multiAccountCandidateLaunchStore) ResolveActiveGrantForProxy(_ context.Context, proxyID int64) (int64, error) {
	if gid := m.grantByProxy[proxyID]; gid > 0 {
		return gid, nil
	}
	return 0, sql.ErrNoRows
}

func (m *multiAccountCandidateLaunchStore) RevokeUserGroupLeases(_ context.Context, _, _ int64, _ time.Time) (int, int64, error) {
	return 0, 0, nil
}

func (m *multiAccountCandidateLaunchStore) ResolveAccountProxyBinding(_ context.Context, accountID int64) (int64, int64, error) {
	m.bindingCallAccts = append(m.bindingCallAccts, accountID)
	if err := m.proxyErrByAcct[accountID]; err != nil {
		return 0, 0, err
	}
	return m.proxyByAccount[accountID], m.nodeByAccount[accountID], nil
}

func (m *multiAccountCandidateLaunchStore) ResolveAccountCageState(_ context.Context, accountID int64) (int64, int64, string, string, string, string, bool, error) {
	gate, ok := m.cageGateByAcct[accountID]
	if !ok {
		return 0, 0, "", "", "", "", false, nil
	}
	return accountID * 10, 1, gate, "America/Chicago", "US", "en_US.UTF-8", true, nil
}

func TestBerthEdgeLeaseService_MintLeaseMultiAccountCandidateFailover(t *testing.T) {
	ctx := context.Background()
	pub, priv, kid, err := LoadOrGenerateEdgeSigningKey("", "")
	require.NoError(t, err)

	now := time.Now().UTC().Truncate(time.Second)
	freshHB := now.Add(-5 * time.Second)
	staleHB := now.Add(-5 * time.Minute)

	revSeq := int64(1)
	zoneStore := NewMemoryZoneStore(true)
	zoneSvc := NewBerthZoneServiceWithStore(zoneStore)
	grantSvc := NewBerthLandingGrantServiceWithStore(NewMemoryLandingGrantStore(zoneStore, &revSeq))

	zones, err := zoneSvc.ListZones(ctx)
	require.NoError(t, err)
	var overseasZoneID int64
	for _, z := range zones {
		if z.Slug == "overseas" {
			overseasZoneID = z.ID
			break
		}
	}
	require.Positive(t, overseasZoneID)

	_, err = zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "hyonix-tyo", ZoneID: overseasZoneID, Roles: []string{EdgeRoleIngressRelay},
		PublicAddr: "http://207.189.15.125:19443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &freshHB,
	})
	require.NoError(t, err)

	nodeStale, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "legend-sg", ZoneID: overseasZoneID, Roles: []string{EdgeRoleLanding},
		TunnelAddr: "217.116.175.208:19443", ExitCountryCode: "SG", ExitTimezone: "Asia/Singapore",
		Status: EdgeNodeStatusActive, LastHeartbeatAt: &staleHB,
	})
	require.NoError(t, err)
	nodeHealthy1, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "houston-1", ZoneID: overseasZoneID, Roles: []string{EdgeRoleLanding},
		TunnelAddr: "198.51.100.10:19443", ExitCountryCode: "US", ExitTimezone: "America/Chicago",
		Status: EdgeNodeStatusActive, LastHeartbeatAt: &freshHB,
	})
	require.NoError(t, err)
	nodeHealthy2, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "houston-2", ZoneID: overseasZoneID, Roles: []string{EdgeRoleLanding},
		TunnelAddr: "198.51.100.20:19443", ExitCountryCode: "US", ExitTimezone: "America/Chicago",
		Status: EdgeNodeStatusActive, LastHeartbeatAt: &freshHB,
	})
	require.NoError(t, err)
	nodeDraining, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "houston-draining", ZoneID: overseasZoneID, Roles: []string{EdgeRoleLanding},
		TunnelAddr: "198.51.100.30:19443", ExitCountryCode: "US", ExitTimezone: "America/Chicago",
		Status: EdgeNodeStatusDraining, LastHeartbeatAt: &freshHB,
	})
	require.NoError(t, err)

	gStale, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{NodeID: nodeStale.ID, GranteeUserID: 7, MaxBytes: 1024 * 1024})
	require.NoError(t, err)
	gQuar, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{NodeID: nodeHealthy1.ID, GranteeUserID: 7, MaxBytes: 1024 * 1024})
	require.NoError(t, err)
	gGood, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{NodeID: nodeHealthy2.ID, GranteeUserID: 7, MaxBytes: 1024 * 1024})
	require.NoError(t, err)
	gDraining, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{NodeID: nodeDraining.ID, GranteeUserID: 7, MaxBytes: 1024 * 1024})
	require.NoError(t, err)
	gExhausted, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{NodeID: nodeHealthy1.ID, GranteeUserID: 7, MaxBytes: 100})
	require.NoError(t, err)
	_, err = grantSvc.ReserveGrantByteSlice(ctx, gExhausted.ID, nodeHealthy1.ID, 100, now)
	require.NoError(t, err)
	// Settle the full 100 bytes so UsedBytes == MaxBytes (truly exhausted, not merely locally reserved).
	_, err = grantSvc.CommitGrantUsageReceipt(ctx, edgeproto.UsageReceipt{
		ReceiptID: "rcpt-exhaust-g", GrantID: gExhausted.ID, NodeID: nodeHealthy1.ID,
		TotalBytes: 100, RequestCount: 1, StatusCode: 200, CreatedAtUnix: now.Unix(),
	})
	require.NoError(t, err)

	pxStale := *gStale.ProxyID
	pxNoGrant := int64(99999)
	pxVanishedGrant := int64(99998)
	pxQuarantined := *gQuar.ProxyID
	pxGood := *gGood.ProxyID
	pxDraining := *gDraining.ProxyID
	pxExhausted := *gExhausted.ProxyID

	newStore := func() *multiAccountCandidateLaunchStore {
		return &multiAccountCandidateLaunchStore{
			MemoryEdgeLeaseStore: NewMemoryEdgeLeaseStore(&revSeq),
			healthyLive:          []int64{27, 28, 29, 31, 30},
			staleFallback:        []int64{26, 261},
			proxyByAccount: map[int64]int64{
				26:  pxStale,         // stale landing node
				261: pxStale,         // second stale landing node (must NOT be probed after first stale hit)
				27:  pxNoGrant,       // fresh landing node but missing active grant
				28:  pxQuarantined,   // fresh landing node & grant but cage quarantined
				29:  pxExhausted,     // fresh landing node & open cage but grant quota exhausted
				31:  pxVanishedGrant, // auto-resolved grant deleted concurrently -> ErrLandingGrantNotFound
				32:  pxDraining,      // draining landing node -> ErrNoRouteAvailable
				33:  0,               // unpinned account -> ErrEdgeLeaseInvalid
				30:  pxGood,          // healthy working account!
			},
			nodeByAccount: map[int64]int64{
				26:  nodeStale.ID,
				261: nodeStale.ID,
				27:  nodeHealthy1.ID,
				28:  nodeHealthy1.ID,
				29:  nodeHealthy1.ID,
				31:  nodeHealthy1.ID,
				32:  nodeDraining.ID,
				33:  0,
				30:  nodeHealthy2.ID,
			},
			grantByProxy: map[int64]int64{
				pxStale:         gStale.ID,
				pxQuarantined:   gQuar.ID,
				pxGood:          gGood.ID,
				pxDraining:      gDraining.ID,
				pxExhausted:     gExhausted.ID,
				pxVanishedGrant: 777777, // non-existent grant ID -> GetGrant returns ErrLandingGrantNotFound
			},
			cageGateByAcct: map[int64]string{
				26:  CageGateStateOpen,
				261: CageGateStateOpen,
				27:  CageGateStateOpen,
				28:  CageGateStateQuarantined,
				29:  CageGateStateOpen,
				31:  CageGateStateOpen,
				32:  CageGateStateOpen,
				33:  CageGateStateOpen,
				30:  CageGateStateOpen,
			},
		}
	}

	// 1. Auto-launch skips missing-grant (27), quarantined (28), exhausted-grant (29), and vanished-grant (31)
	//    to launch on healthy Account 30, WITHOUT querying CoolingLive or StaleFallback!
	store := newStore()
	leaseSvc := NewBerthEdgeLeaseServiceWithStore(store, zoneSvc, grantSvc, pub, priv, kid)
	leaseSvc.SetNowFunc(func() time.Time { return now })

	minted, err := leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID:   7,
		Platform: "anthropic",
	})
	require.NoError(t, err)
	require.Equal(t, int64(30), minted.AccountID)
	require.Equal(t, nodeHealthy2.ID, minted.LandingNode.ID, "working account must stay strictly pinned to its own landing node")
	require.Equal(t, 1, store.tierCalls[authorizedAccountTierHealthyLive])
	require.Equal(t, 0, store.tierCalls[authorizedAccountTierCoolingLive], "healthy launch must not query cooling tier")
	require.Equal(t, 0, store.tierCalls[authorizedAccountTierStaleFallback], "healthy launch must not query stale tier")

	// 2. Explicitly pinned broken account_id=26 MUST fail closed with ErrEdgeNodeStale (NEVER switch to 30).
	_, err = leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID:    7,
		Platform:  "anthropic",
		AccountID: 26,
	})
	require.ErrorIs(t, err, ErrEdgeNodeStale)

	// 3. Explicitly pinned unauthorized account_id=26 MUST fail closed with ErrEdgeLeaseForbidden even while 30 is healthy.
	unauthStore := newStore()
	unauthStore.allowAccess = map[int64]bool{26: false, 30: true}
	unauthSvc := NewBerthEdgeLeaseServiceWithStore(unauthStore, zoneSvc, grantSvc, pub, priv, kid)
	unauthSvc.SetNowFunc(func() time.Time { return now })
	_, err = unauthSvc.MintLease(ctx, MintLeaseInput{
		UserID:    7,
		Platform:  "anthropic",
		AccountID: 26,
	})
	require.ErrorIs(t, err, ErrEdgeLeaseForbidden)

	// 4. Mixed live broken (unpinned 33 for a user with zero personal grants + missing-grant 27 + quarantined 28)
	//    + stale fallback (26, 261): Stage 3 runs, hits ErrEdgeNodeStale on 26, and STOPS without probing 261!
	staleOnlyStore := newStore()
	staleOnlyStore.healthyLive = []int64{33, 27, 28}
	staleOnlySvc := NewBerthEdgeLeaseServiceWithStore(staleOnlyStore, zoneSvc, grantSvc, pub, priv, kid)
	staleOnlySvc.SetNowFunc(func() time.Time { return now })
	_, err = staleOnlySvc.MintLease(ctx, MintLeaseInput{
		UserID:   99,
		Platform: "anthropic",
	})
	require.ErrorIs(t, err, ErrEdgeNodeStale)
	require.Contains(t, staleOnlyStore.bindingCallAccts, int64(26))
	require.NotContains(t, staleOnlyStore.bindingCallAccts, int64(261), "stale diagnostic fallback must stop on first ErrEdgeNodeStale")

	// 5. Error precedence: unpinned (ErrEdgeLeaseInvalid) + quarantined (ErrEdgeLeaseForbidden) + draining (ErrNoRouteAvailable)
	//    with zero stale nodes MUST return 503 ErrNoRouteAvailable (never masked by 400/403)!
	prioStore := newStore()
	prioStore.healthyLive = []int64{33, 28, 32}
	prioStore.staleFallback = nil
	prioSvc := NewBerthEdgeLeaseServiceWithStore(prioStore, zoneSvc, grantSvc, pub, priv, kid)
	prioSvc.SetNowFunc(func() time.Time { return now })
	_, err = prioSvc.MintLease(ctx, MintLeaseInput{
		UserID:   99,
		Platform: "anthropic",
	})
	require.ErrorIs(t, err, ErrNoRouteAvailable)

	// 6. Non-failoverable DB error on candidate 1 MUST abort immediately without probing candidate 2!
	abortStore := newStore()
	abortStore.healthyLive = []int64{27, 30}
	abortStore.proxyErrByAcct = map[int64]error{27: sql.ErrConnDone}
	abortSvc := NewBerthEdgeLeaseServiceWithStore(abortStore, zoneSvc, grantSvc, pub, priv, kid)
	abortSvc.SetNowFunc(func() time.Time { return now })
	_, err = abortSvc.MintLease(ctx, MintLeaseInput{
		UserID:   7,
		Platform: "anthropic",
	})
	require.ErrorIs(t, err, sql.ErrConnDone)
	require.Equal(t, []int64{27}, abortStore.bindingCallAccts, "non-failoverable error must abort immediately")

	// 7. CohortHint failover (with whitespace-only AccountPreference still triggering CohortHint):
	//    first cohort match (28 quarantined) fails -> second cohort match (30 healthy) succeeds!
	cohortStore := newStore()
	cohortStore.healthyLive = []int64{27}
	cohortStore.cohortCandidates = []FailoverCandidate{
		{AccountID: 28, LandingNodeID: nodeHealthy1.ID, CohortTimezone: "America/Chicago", CohortCountryCode: "US"},
		{AccountID: 30, LandingNodeID: nodeHealthy2.ID, CohortTimezone: "America/Chicago", CohortCountryCode: "US"},
	}
	cohortSvc := NewBerthEdgeLeaseServiceWithStore(cohortStore, zoneSvc, grantSvc, pub, priv, kid)
	cohortSvc.SetNowFunc(func() time.Time { return now })
	mintedCohort, err := cohortSvc.MintLease(ctx, MintLeaseInput{
		UserID:            7,
		Platform:          "anthropic",
		CohortHint:        "America/Chicago",
		AccountPreference: []string{"   ", ""},
	})
	require.NoError(t, err)
	require.Equal(t, int64(30), mintedCohort.AccountID)
	require.Equal(t, 0, cohortStore.tierCalls[authorizedAccountTierHealthyLive], "successful cohort hint must skip SQL tier queries")

	// 8. Caller-pinned LandingNodeID with AccountID == 0 skips accounts pinned to other landing nodes
	//    and succeeds on Account 30 pinned to nodeHealthy2.
	pinLandStore := newStore()
	pinLandStore.healthyLive = []int64{28, 30}
	pinLandSvc := NewBerthEdgeLeaseServiceWithStore(pinLandStore, zoneSvc, grantSvc, pub, priv, kid)
	pinLandSvc.SetNowFunc(func() time.Time { return now })
	mintedPinLand, err := pinLandSvc.MintLease(ctx, MintLeaseInput{
		UserID:        7,
		Platform:      "anthropic",
		LandingNodeID: nodeHealthy2.ID,
	})
	require.NoError(t, err)
	require.Equal(t, int64(30), mintedPinLand.AccountID)
	require.Equal(t, nodeHealthy2.ID, mintedPinLand.LandingNode.ID)
}

func TestSQLEdgeLeaseStore_ListAuthorizedAccountsByTier(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	expectedCutoff := now.Add(-DefaultEdgeNodeHeartbeatFreshTTL)
	expectedMaxSkew := now.Add(edgeproto.DefaultMaxClockSkew)

	t.Run("HealthyLive deduplicates preferences, caps preference count, enforces limit, and omits cooling/stale", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		store := &sqlEdgeLeaseStore{
			db:                db,
			heartbeatFreshTTL: func() time.Duration { return DefaultEdgeNodeHeartbeatFreshTTL },
			nowFn:             func() time.Time { return now },
		}

		// API key group lookup (active key in group 9).
		mock.ExpectQuery(`SELECT group_id, status FROM api_keys`).
			WithArgs(int64(42), int64(7)).
			WillReturnRows(sqlmock.NewRows([]string{"group_id", "status"}).AddRow(int64(9), "active"))

		// Normalized unique preferences: ["30", "26"] (whitespace & case duplicates collapsed).
		// Every query uses LIMIT 3 (never LIMIT remaining) so overlapping general rows [30, 26, 35]
		// still yield distinct row 35 after Go-side deduplication!
		mock.ExpectQuery(`LIMIT 3`).
			WithArgs(int64(7), "anthropic", int64(9), expectedCutoff, expectedMaxSkew, "30").
			WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(int64(30)))
		mock.ExpectQuery(`LIMIT 3`).
			WithArgs(int64(7), "anthropic", int64(9), expectedCutoff, expectedMaxSkew, "26").
			WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(int64(26)).AddRow(int64(30))) // dup 30 ignored
		mock.ExpectQuery(`LIMIT 3`).
			WithArgs(int64(7), "anthropic", int64(9), expectedCutoff, expectedMaxSkew).
			WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(int64(30)).AddRow(int64(26)).AddRow(int64(35)))

		ids, err := store.ListAuthorizedAccountsByTier(ctx, 7, 42, "anthropic", []string{" 30 ", "", "30", "26", "26"}, authorizedAccountTierHealthyLive, 3)
		require.NoError(t, err)
		require.Equal(t, []int64{30, 26, 35}, ids)
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("CoolingLive and StaleFallback enforce disjoint SQL predicates", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		store := &sqlEdgeLeaseStore{
			db:                db,
			heartbeatFreshTTL: func() time.Duration { return DefaultEdgeNodeHeartbeatFreshTTL },
			nowFn:             func() time.Time { return now },
		}

		// Mandatory temp_unschedulable_until cooldown is excluded in ALL selection tiers;
		// CoolingLive only considers transient rate-limit or overload backoff.
		mock.ExpectQuery(`a\.temp_unschedulable_until IS NULL OR a\.temp_unschedulable_until <= clock_timestamp\(\)[\s\S]*a\.rate_limit_reset_at > clock_timestamp\(\)[\s\S]*a\.overload_until > clock_timestamp\(\)[\s\S]*n\.last_heartbeat_at >= \$4[\s\S]*LIMIT 10`).
			WithArgs(int64(7), "anthropic", int64(0), expectedCutoff, expectedMaxSkew).
			WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(int64(44)))
		coolingIDs, err := store.ListAuthorizedAccountsByTier(ctx, 7, 0, "anthropic", nil, authorizedAccountTierCoolingLive, 10)
		require.NoError(t, err)
		require.Equal(t, []int64{44}, coolingIDs)

		mock.ExpectQuery(`a\.temp_unschedulable_until IS NULL OR a\.temp_unschedulable_until <= clock_timestamp\(\)[\s\S]*AND p\.edge_node_id IS NOT NULL[\s\S]*n\.status <> 'active'[\s\S]*n\.last_heartbeat_at < \$4[\s\S]*n\.last_heartbeat_at > \$5[\s\S]*LIMIT 8`).
			WithArgs(int64(7), "anthropic", int64(0), expectedCutoff, expectedMaxSkew).
			WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(int64(26)))
		staleIDs, err := store.ListAuthorizedAccountsByTier(ctx, 7, 0, "anthropic", nil, authorizedAccountTierStaleFallback, 8)
		require.NoError(t, err)
		require.Equal(t, []int64{26}, staleIDs)
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("Inactive API key returns empty list without querying accounts", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		store := &sqlEdgeLeaseStore{db: db, nowFn: func() time.Time { return now }}
		mock.ExpectQuery(`SELECT group_id, status FROM api_keys`).
			WithArgs(int64(42), int64(7)).
			WillReturnRows(sqlmock.NewRows([]string{"group_id", "status"}).AddRow(int64(9), "disabled"))

		ids, err := store.ListAuthorizedAccountsByTier(ctx, 7, 42, "anthropic", nil, authorizedAccountTierHealthyLive, 10)
		require.NoError(t, err)
		require.Empty(t, ids)
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("Propagates DB query error cleanly", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		store := &sqlEdgeLeaseStore{
			db:                db,
			heartbeatFreshTTL: func() time.Duration { return DefaultEdgeNodeHeartbeatFreshTTL },
			nowFn:             func() time.Time { return now },
		}
		mock.ExpectQuery(`SELECT a\.id`).
			WithArgs(int64(7), "anthropic", int64(0), expectedCutoff, expectedMaxSkew).
			WillReturnError(sql.ErrConnDone)

		_, err = store.ListAuthorizedAccountsByTier(ctx, 7, 0, "anthropic", nil, authorizedAccountTierStaleFallback, 8)
		require.ErrorIs(t, err, sql.ErrConnDone)
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("normalizeAccountPreference caps large lists at maxMintAccountPreferences", func(t *testing.T) {
		in := make([]string, 0, 40)
		for i := 1; i <= 40; i++ {
			in = append(in, fmt.Sprintf("acct-%d", i))
		}
		got := normalizeAccountPreference(in)
		require.Len(t, got, maxMintAccountPreferences)
		require.Equal(t, "acct-1", got[0])
		require.Equal(t, fmt.Sprintf("acct-%d", maxMintAccountPreferences), got[len(got)-1])
	})
}
