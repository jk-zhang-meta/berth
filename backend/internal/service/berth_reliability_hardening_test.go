package service

import (
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/jk-zhang-meta/berth/internal/pkg/edgeproto"
	"github.com/lib/pq"
	"github.com/stretchr/testify/require"
)

func TestBerthReliability_NodeScopedGrantLimitsQuery(t *testing.T) {
	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	defer func() { _ = db.Close() }()

	grantSvc := NewBerthLandingGrantService(db)
	mock.ExpectQuery(`SELECT id, max_concurrency, max_rpm\s+FROM berth_landing_node_grants\s+WHERE node_id = \$1 AND status = 'active'`).
		WithArgs(int64(42)).
		WillReturnRows(sqlmock.NewRows([]string{"id", "max_concurrency", "max_rpm"}).
			AddRow(int64(101), 4, 60).
			AddRow(int64(102), 0, 0))

	limits, err := grantSvc.ListActiveNodeGrantLimits(context.Background(), 42)
	require.NoError(t, err)
	require.Len(t, limits, 2)
	require.Equal(t, LandingGrantRuntimeLimit{GrantID: 101, MaxConcurrency: 4, MaxRPM: 60}, limits[0])
	require.Equal(t, LandingGrantRuntimeLimit{GrantID: 102, MaxConcurrency: 0, MaxRPM: 0}, limits[1])
	require.NoError(t, mock.ExpectationsWereMet())
}

func TestBerthReliability_SnapshotOnlyHeartbeatPreservesCapabilities(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)

	t.Run("memory_store_preserves_capabilities_on_snapshot_only_heartbeat", func(t *testing.T) {
		zones := NewMemoryZoneStore(true)
		zoneSvc := NewBerthZoneServiceWithStore(zones)
		node, err := zoneSvc.CreateNode(ctx, EdgeNode{
			Name: "cap-node", ZoneID: 1, Roles: []string{EdgeRoleLanding}, Status: EdgeNodeStatusActive,
		})
		require.NoError(t, err)

		_, err = zoneSvc.RecordHeartbeat(ctx, node.ID, EdgeHeartbeatUpdate{
			Status:       EdgeNodeStatusActive,
			AgentVersion: "8.2.0",
			Meta:         json.RawMessage(`{"oauth_h1_isolated":true,"siwc_auth_mode":true,"zstd_request":true}`),
		}, now)
		require.NoError(t, err)

		// Snapshot-only heartbeat (empty status + absent meta/version/telemetry) MUST preserve capabilities!
		snapNode, err := zoneSvc.RecordHeartbeat(ctx, node.ID, EdgeHeartbeatUpdate{}, now.Add(time.Second))
		require.NoError(t, err)
		var meta map[string]any
		require.NoError(t, json.Unmarshal(snapNode.Meta, &meta))
		require.Equal(t, true, meta["oauth_h1_isolated"])
		require.Equal(t, true, meta["siwc_auth_mode"])
		require.Equal(t, true, meta["zstd_request"])
		require.Equal(t, "8.2.0", meta["agent_version"])
	})

	t.Run("sql_store_snapshot_only_does_not_overwrite_meta", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		zoneSvc := NewBerthZoneService(db)
		cols := []string{
			"id", "name", "zone_id", "roles", "public_addr", "tunnel_addr", "mgmt_entry_addr",
			"connect_mode", "provider_region", "exit_ip", "exit_country_code", "exit_timezone",
			"exit_locale", "exit_asn_class", "pubkey_ed25519", "agent_cert_fingerprint", "status",
			"max_bytes_month", "used_bytes_month", "reserved_bytes_month", "last_heartbeat_at",
			"meta", "created_at", "updated_at",
		}
		keptMeta := `{"oauth_h1_isolated":true,"siwc_auth_mode":true,"zstd_request":true}`
		mock.ExpectQuery(`UPDATE berth_edge_nodes SET\s+last_heartbeat_at = CASE`).
			WithArgs(int64(9), now).
			WillReturnRows(sqlmock.NewRows(cols).AddRow(
				int64(9), "us-node", int64(3), pq.StringArray{EdgeRoleLanding}, "", "", "",
				ConnectModeDirect, "", "1.2.3.4", "US", "America/Chicago",
				"en_US.UTF-8", "residential", "", "", EdgeNodeStatusActive,
				int64(0), int64(0), int64(0), now,
				[]byte(keptMeta), now, now,
			))

		node, err := zoneSvc.RecordHeartbeat(ctx, 9, EdgeHeartbeatUpdate{}, now)
		require.NoError(t, err)
		require.True(t, edgeNodeSupportsSIWCAuthMode(node))
		require.True(t, edgeNodeSupportsIsolatedOAuthH1(node))
		require.NoError(t, mock.ExpectationsWereMet())
	})
}

func TestBerthReliability_ReservedUnspentGrantEligibleAndRenewalChecksRole(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	zones := NewMemoryZoneStore(true)
	zoneSvc := NewBerthZoneServiceWithStore(zones)
	zoneSvc.SetNowFunc(func() time.Time { return now })
	var revSeq int64 = 1
	grantStore := NewMemoryLandingGrantStore(zones, &revSeq)
	grantSvc := NewBerthLandingGrantServiceWithStore(grantStore)
	leaseStore := NewMemoryEdgeLeaseStore(&revSeq)
	pub, priv, kid, err := LoadOrGenerateEdgeSigningKey("", "")
	require.NoError(t, err)
	leaseSvc := NewBerthEdgeLeaseServiceWithStore(leaseStore, zoneSvc, grantSvc, pub, priv, kid)
	leaseSvc.SetNowFunc(func() time.Time { return now })

	overseasZones, err := zoneSvc.ListZones(ctx)
	require.NoError(t, err)
	var overseasID int64
	for _, z := range overseasZones {
		if z.Slug == "overseas" {
			overseasID = z.ID
		}
	}
	landing, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "land-8m", ZoneID: overseasID, Roles: []string{EdgeRoleIngressRelay, EdgeRoleLanding},
		PublicAddr: "198.51.100.80:19443", TunnelAddr: "198.51.100.80:19443",
		ExitCountryCode: "US", ExitTimezone: "America/Chicago", ExitLocale: "en_US.UTF-8",
		Status: EdgeNodeStatusActive,
	})
	require.NoError(t, err)
	_, err = zoneSvc.RecordHeartbeat(ctx, landing.ID, EdgeHeartbeatUpdate{Status: EdgeNodeStatusActive}, now)
	require.NoError(t, err)

	// Create 8 MiB grant and reserve ALL 8 MiB locally (RemainingBytes == 0, UsedBytes == 0).
	const eightMiB = 8 * 1024 * 1024
	grant, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{
		NodeID: landing.ID, GranteeUserID: 7, MaxBytes: eightMiB,
	})
	require.NoError(t, err)
	_, err = grantSvc.ReserveGrantByteSlice(ctx, grant.ID, landing.ID, eightMiB, now)
	require.NoError(t, err)

	gAfterRes, err := grantSvc.GetGrant(ctx, grant.ID)
	require.NoError(t, err)
	require.Equal(t, int64(0), gAfterRes.RemainingBytes)
	require.True(t, gAfterRes.HasUnconsumedQuota())

	// P1-06: Lease mint and renew MUST succeed because unspent reserved bytes belong to this landing!
	minted, err := leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID: 7, AccountID: 100, Platform: "anthropic", GrantID: grant.ID, LandingNodeID: landing.ID,
	})
	require.NoError(t, err)
	require.Equal(t, grant.ID, minted.GrantID)

	renewed, err := leaseSvc.RenewLeaseWithOptions(ctx, 7, 0, minted.LeaseID, RenewLeaseOptions{})
	require.NoError(t, err)
	require.Equal(t, minted.LeaseID, renewed.LeaseID)

	// P1-15: Removing landing/compat role from the node MUST reject renewal with ErrEdgeLeaseRevoked!
	updated := *landing
	updated.Roles = []string{EdgeRoleIngressRelay}
	_, err = zoneSvc.UpdateNode(ctx, updated)
	require.NoError(t, err)

	_, err = leaseSvc.RenewLeaseWithOptions(ctx, 7, 0, minted.LeaseID, RenewLeaseOptions{})
	require.ErrorIs(t, err, ErrEdgeLeaseRevoked)
}

type flakyAuthLeaseStore struct {
	*MemoryEdgeLeaseStore
	authErr error
}

func (f *flakyAuthLeaseStore) VerifyAccountEdgeLandingAuthorization(_ context.Context, _, _ int64) error {
	return f.authErr
}

type ctxCheckingPermitCache struct {
	releaseCalled atomic.Bool
	releaseCtxErr atomic.Value
}

func (c *ctxCheckingPermitCache) AcquireEdgeAccountPermit(_ context.Context, _ int64, _ int, _ int64, _ int, _ string, _ int) (bool, int, error) {
	return true, 1, nil
}

func (c *ctxCheckingPermitCache) RefreshEdgeAccountPermit(_ context.Context, _ int64, _ int64, _ string, _ int) (bool, error) {
	return true, nil
}

func (c *ctxCheckingPermitCache) ReleaseEdgeAccountPermit(ctx context.Context, _ int64, _ int64, _ string) error {
	c.releaseCalled.Store(true)
	if ctx.Err() != nil {
		c.releaseCtxErr.Store(ctx.Err().Error())
	} else {
		c.releaseCtxErr.Store("ok")
	}
	return nil
}

type seqAccountLookup struct {
	calls atomic.Int32
	fn    func(call int32, ctx context.Context, id int64) (*Account, error)
}

func (s *seqAccountLookup) GetAccount(ctx context.Context, id int64) (*Account, error) {
	n := s.calls.Add(1)
	return s.fn(n, ctx, id)
}

func TestBerthReliability_PermitCompensationDetachedCtxAndSQLErrorsAs503(t *testing.T) {
	now := time.Date(2026, 12, 29, 14, 0, 0, 0, time.UTC)
	pub, priv, kid, err := LoadOrGenerateEdgeSigningKey("", "")
	require.NoError(t, err)
	var revSeq int64 = 1
	memStore := NewMemoryEdgeLeaseStore(&revSeq)
	flakyStore := &flakyAuthLeaseStore{MemoryEdgeLeaseStore: memStore}
	leaseSvc := NewBerthEdgeLeaseServiceWithStore(flakyStore, nil, nil, pub, priv, kid)
	require.NoError(t, memStore.InsertLease(context.Background(), WorkSessionLeaseRecord{
		LeaseID:       "lease-sql-503",
		UserID:        1,
		AccountID:     50,
		LandingNodeID: 12,
		ExpiresAt:     now.Add(time.Hour),
	}))

	// P1-11: Transient SQL error in VerifyAccountEdgeLandingAuthorization -> 503 (NOT 403!).
	flakyStore.authErr = errors.New("pq: connection reset by peer")
	acctLookup := &seqAccountLookup{fn: func(_ int32, _ context.Context, id int64) (*Account, error) {
		return &Account{ID: id, Status: StatusActive, Concurrency: 2, Platform: PlatformAnthropic, Type: AccountTypeAPIKey, Credentials: map[string]any{"api_key": "sk-test"}}, nil
	}}
	permits := &ctxCheckingPermitCache{}

	_, err = RefreshEdgeAccountPermitForLease(context.Background(), leaseSvc, acctLookup, permits, 12, "lease-sql-503", 50, 0, "op-1", now)
	require.ErrorIs(t, err, ErrEdgePermitUnavailable)
	require.NotErrorIs(t, err, ErrEdgeCredentialForbidden)

	_, err = ResolveUpstreamCredentialForLease(context.Background(), leaseSvc, acctLookup, 12, "lease-sql-503", 50, now)
	require.ErrorIs(t, err, ErrEdgeCredentialUnavailable)
	require.NotErrorIs(t, err, ErrEdgeCredentialForbidden)

	// Explicit policy denial still maps to 403 ErrEdgeCredentialForbidden.
	flakyStore.authErr = ErrLandingGrantForbidden
	_, err = RefreshEdgeAccountPermitForLease(context.Background(), leaseSvc, acctLookup, permits, 12, "lease-sql-503", 50, 0, "op-1", now)
	require.ErrorIs(t, err, ErrEdgeCredentialForbidden)

	// P1-10: Post-acquire compensation release MUST run with detached non-canceled context!
	flakyStore.authErr = nil
	ctx, cancel := context.WithCancel(context.Background())
	revalLookup := &seqAccountLookup{fn: func(call int32, _ context.Context, id int64) (*Account, error) {
		if call == 1 {
			return &Account{ID: id, Status: StatusActive, Concurrency: 2}, nil
		}
		// Simulate caller canceling context right before post-acquire revalidation fails.
		cancel()
		return nil, context.Canceled
	}}
	_, err = AcquireEdgeAccountPermitForLease(ctx, leaseSvc, revalLookup, permits, 12, "lease-sql-503", 50, "op-comp", now)
	require.ErrorIs(t, err, ErrEdgePermitUnavailable)
	require.True(t, permits.releaseCalled.Load(), "compensation release must be called")
	require.Equal(t, "ok", permits.releaseCtxErr.Load(), "compensation release context must not be canceled")
}

func TestBerthReliability_OAuthClaimLimitAndCompletionOutcome(t *testing.T) {
	ctx := context.Background()
	pub, priv, kid, err := LoadOrGenerateEdgeSigningKey("", "")
	require.NoError(t, err)
	var revSeq int64 = 1
	leaseSvc := NewBerthEdgeLeaseServiceWithStore(NewMemoryEdgeLeaseStore(&revSeq), nil, nil, pub, priv, kid)

	for i := 0; i < 4; i++ {
		leaseSvc.EnqueueOAuthTask(EdgeOAuthTask{
			NodeID: 7, AccountID: 10, Kind: "health_probe",
		})
	}
	// P1-20: Claim at most 2 tasks when worker advertises limit=2.
	claimed := leaseSvc.ListPendingOAuthTasksForNodeWithLimit(ctx, 7, 2)
	require.Len(t, claimed, 2)
	rest := leaseSvc.ListPendingOAuthTasksForNodeWithLimit(ctx, 7, 8)
	require.Len(t, rest, 2)

	// P1-21: Distinguish accepted, duplicate, and expired_late completion outcomes.
	t0 := claimed[0]
	ack1, err := leaseSvc.CompleteOAuthTaskWithPhase(7, t0.TaskID, t0.ClaimID, 200, "ok", "", nil, "", "")
	require.NoError(t, err)
	require.Equal(t, "accepted", ack1.CompletionOutcome)

	ackDup, err := leaseSvc.CompleteOAuthTaskWithPhase(7, t0.TaskID, t0.ClaimID, 200, "ok", "", nil, "", "")
	require.NoError(t, err)
	require.Equal(t, "duplicate", ackDup.CompletionOutcome)

	// After caller consumes completed task, late retry STILL sees "duplicate" via bounded tombstone!
	_, consumed := leaseSvc.ConsumeOAuthTask(t0.TaskID)
	require.True(t, consumed)
	ackAfterConsume, err := leaseSvc.CompleteOAuthTaskWithPhase(7, t0.TaskID, t0.ClaimID, 200, "ok", "", nil, "", "")
	require.NoError(t, err)
	require.Equal(t, "duplicate", ackAfterConsume.CompletionOutcome)

	// Timeout task 1 while claimed, then deliver late HTTP 200 success -> expired_late!
	t1 := claimed[1]
	_, outcome := leaseSvc.ResolveOrCancelOAuthTask(7, t1.TaskID, "timed out")
	require.Equal(t, EdgeOAuthCancelClaimedUnknown, outcome)

	ackLate, err := leaseSvc.CompleteOAuthTaskWithPhase(7, t1.TaskID, t1.ClaimID, 200, "rotated-token", "", nil, "", "")
	require.NoError(t, err)
	require.Equal(t, "expired_late", ackLate.CompletionOutcome)
}

func TestBerthReliability_IngestUsageOutboxPartialAcksWithoutHeadOfLineBlocking(t *testing.T) {
	ctx := context.Background()
	zones := NewMemoryZoneStore(true)
	zoneSvc := NewBerthZoneServiceWithStore(zones)
	var revSeq int64 = 1
	grantStore := NewMemoryLandingGrantStore(zones, &revSeq)
	grantSvc := NewBerthLandingGrantServiceWithStore(grantStore)
	leaseSvc := NewBerthEdgeLeaseServiceWithStore(NewMemoryEdgeLeaseStore(&revSeq), zoneSvc, grantSvc, nil, nil, "")

	n1, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "outbox-n1", ZoneID: 1, Roles: []string{EdgeRoleLanding}, Status: EdgeNodeStatusActive,
	})
	require.NoError(t, err)
	g1, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{
		NodeID: n1.ID, GranteeUserID: 1, MaxBytes: 1024 * 1024,
	})
	require.NoError(t, err)

	// Mixed batch: malformed receipt + cross-node receipt MUST be rejected without blocking valid receipts!
	acked, rejected, err := leaseSvc.IngestUsageOutboxDetailed(ctx, n1.ID, []edgeproto.UsageReceipt{
		{ReceiptID: "rcpt-bad-neg", NodeID: n1.ID, GrantID: g1.ID, RequestCount: -5, TotalBytes: 10, StatusCode: 200},
		{ReceiptID: "rcpt-wrong-node", NodeID: n1.ID + 99, GrantID: g1.ID, RequestCount: 1, TotalBytes: 10, StatusCode: 200},
		{ReceiptID: "rcpt-good-1", NodeID: n1.ID, GrantID: g1.ID, RequestCount: 1, TotalBytes: 120, StatusCode: 200},
		{ReceiptID: "rcpt-good-2", NodeID: n1.ID, GrantID: g1.ID, RequestCount: 1, TotalBytes: 80, StatusCode: 200},
	})
	require.ErrorIs(t, err, ErrLandingGrantInvalid)
	require.Equal(t, []string{"rcpt-good-1", "rcpt-good-2"}, acked)
	require.Equal(t, []string{"rcpt-bad-neg", "rcpt-wrong-node"}, rejected)

	gAfter, err := grantSvc.GetGrant(ctx, g1.ID)
	require.NoError(t, err)
	require.Equal(t, int64(200), gAfter.UsedBytes)
}

type fencedPermitTestCache struct {
	ownerToken map[string]string
	live       map[string]bool
}

func (f *fencedPermitTestCache) AcquireEdgeAccountPermit(_ context.Context, _ int64, _ int, _ int64, _ int, member string, _ int) (bool, int, error) {
	f.live[member] = true
	return true, 1, nil
}
func (f *fencedPermitTestCache) RefreshEdgeAccountPermit(_ context.Context, _ int64, _ int64, member string, _ int) (bool, error) {
	return f.live[member], nil
}
func (f *fencedPermitTestCache) ReleaseEdgeAccountPermit(_ context.Context, _ int64, _ int64, member string) error {
	delete(f.live, member)
	delete(f.ownerToken, member)
	return nil
}
func (f *fencedPermitTestCache) AcquireEdgeAccountPermitFenced(_ context.Context, _ int64, _ int, _ int64, _ int, member, token string, _ int) (bool, int, error) {
	f.live[member] = true
	if f.ownerToken[member] != "confirmed" {
		f.ownerToken[member] = "p:" + token
	}
	return true, 1, nil
}
func (f *fencedPermitTestCache) ConfirmEdgeAccountPermitFenced(_ context.Context, _ int64, _ int64, member string, _ int) (bool, error) {
	if !f.live[member] {
		return false, nil
	}
	f.ownerToken[member] = "confirmed"
	return true, nil
}
func (f *fencedPermitTestCache) ReleaseEdgeAccountPermitFenced(_ context.Context, _ int64, _ int64, member, token string) error {
	if f.ownerToken[member] != "p:"+token {
		return nil
	}
	delete(f.live, member)
	delete(f.ownerToken, member)
	return nil
}

func TestBerthReliability_FencedPermitCompensationAndSQLGrantCooldownParity(t *testing.T) {
	ctx := context.Background()

	// 1. Fenced compensation: both A->B->confirm->A-release AND B->confirm->A-late->A-release keep live permit!
	fc := &fencedPermitTestCache{
		ownerToken: make(map[string]string),
		live:       make(map[string]bool),
	}
	member := formatEdgePermitMember(5, "op-shared")
	_, _, err := fc.AcquireEdgeAccountPermitFenced(ctx, 10, 1, 0, 0, member, "tok-A", 60)
	require.NoError(t, err)
	_, _, err = fc.AcquireEdgeAccountPermitFenced(ctx, 10, 1, 0, 0, member, "tok-B", 60)
	require.NoError(t, err)
	confirmed, err := fc.ConfirmEdgeAccountPermitFenced(ctx, 10, 0, member, 60)
	require.NoError(t, err)
	require.True(t, confirmed)
	releaseEdgePermitCompensating(ctx, fc, 10, 0, member, "tok-A")
	require.True(t, fc.live[member], "stale compensation from attempt A must not remove attempt B's confirmed permit")
	// Late reverse-arrival attempt C cannot reclaim confirmed ownership or revoke it.
	_, _, err = fc.AcquireEdgeAccountPermitFenced(ctx, 10, 1, 0, 0, member, "tok-C-late", 60)
	require.NoError(t, err)
	releaseEdgePermitCompensating(ctx, fc, 10, 0, member, "tok-C-late")
	require.True(t, fc.live[member], "reverse-arrival attempt C must not evict confirmed permit")

	// 2. SQL parity: ResolveActiveGrantForProxy uses used_bytes < max_bytes (NOT subtracting reserved_bytes)
	//    and VerifyAccountAccessForLease enforces schedulable + temp_unschedulable_until!
	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	defer func() { _ = db.Close() }()
	store := &sqlEdgeLeaseStore{db: db}

	mock.ExpectQuery(`SELECT id FROM berth_landing_node_grants[\s\S]*max_bytes <= 0 OR used_bytes < max_bytes`).
		WithArgs(int64(77)).
		WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(int64(901)))
	gid, err := store.ResolveActiveGrantForProxy(ctx, 77)
	require.NoError(t, err)
	require.Equal(t, int64(901), gid)

	mock.ExpectQuery(`SELECT EXISTS\([\s\S]*a\.schedulable = TRUE[\s\S]*temp_unschedulable_until`).
		WithArgs(int64(7), int64(42), int64(0)).
		WillReturnRows(sqlmock.NewRows([]string{"exists"}).AddRow(false))
	allowed, err := store.VerifyAccountAccessForLease(ctx, 7, 0, 42)
	require.NoError(t, err)
	require.False(t, allowed)

	// 2b. SQL transactional revocation snapshot reader (NEW P0-1, NEW P1-1, P1 #5):
	//     Must select lease_id::text (ORDER BY lease_id ASC), include all 4 grant revocation
	//     statuses ('revoked', 'expired', 'quota_exhausted', 'paused'), and exclude non-tx local overlays!
	pub, priv, kid, err := LoadOrGenerateEdgeSigningKey("", "")
	require.NoError(t, err)
	now := time.Now().UTC().Truncate(time.Second)

	expectSnapshotTx := func(revSeq int64, leases []string, grants []int64) {
		mock.ExpectBegin()
		mock.ExpectQuery(`SELECT rev_seq FROM berth_edge_revocation_state WHERE id = 1`).
			WillReturnRows(sqlmock.NewRows([]string{"rev_seq"}).AddRow(revSeq))
		leaseRows := sqlmock.NewRows([]string{"lease_id"})
		for _, id := range leases {
			leaseRows.AddRow(id)
		}
		mock.ExpectQuery(`SELECT lease_id::text[\s\S]*FROM berth_work_session_leases[\s\S]*WHERE revoked_at IS NOT NULL AND expires_at > \$1[\s\S]*ORDER BY lease_id ASC`).
			WithArgs(now).
			WillReturnRows(leaseRows)
		grantRows := sqlmock.NewRows([]string{"id"})
		for _, g := range grants {
			grantRows.AddRow(g)
		}
		mock.ExpectQuery(`SELECT id[\s\S]*FROM berth_landing_node_grants[\s\S]*WHERE status IN \('revoked', 'expired', 'quota_exhausted', 'paused'\)[\s\S]*ORDER BY id ASC`).
			WillReturnRows(grantRows)
		mock.ExpectQuery(`SELECT cage_id, min_epoch FROM berth_edge_cage_min_epochs`).
			WillReturnRows(sqlmock.NewRows([]string{"cage_id", "min_epoch"}).AddRow(int64(7), int64(3)))
		mock.ExpectQuery(`SELECT api_key_id FROM berth_edge_revoked_api_keys ORDER BY api_key_id ASC`).
			WillReturnRows(sqlmock.NewRows([]string{"api_key_id"}).AddRow(int64(55)))
		mock.ExpectCommit()
	}

	grantSvc := NewBerthLandingGrantServiceWithStore(NewMemoryLandingGrantStore(NewMemoryZoneStore(true), nil))
	sqlLeaseSvc := NewBerthEdgeLeaseServiceWithStore(store, nil, grantSvc, pub, priv, kid)
	// Seed local maps that MUST NOT leak onto SQL transactional snapshot!
	sqlLeaseSvc.revokedAPIKeys[9999] = struct{}{}
	sqlLeaseSvc.cageMinEpochs[8888] = 99

	// Zero revoked leases case
	expectSnapshotTx(41, nil, []int64{10, 11, 12, 13})
	snapZero, err := sqlLeaseSvc.BuildRevocationSnapshot(ctx, now)
	require.NoError(t, err)
	require.Equal(t, int64(41), snapZero.Seq)
	require.Empty(t, snapZero.RevokedLeaseIDs)
	require.Equal(t, []int64{10, 11, 12, 13}, snapZero.RevokedGrantIDs)
	require.Equal(t, []int64{55}, snapZero.RevokedAPIKeyIDs, "SQL snapshot must not merge non-tx local revokedAPIKeys")
	require.Equal(t, map[int64]int64{7: 3}, snapZero.CageMinEpochs, "SQL snapshot must not merge non-tx local cageMinEpochs")

	// Multiple revoked leases case
	expectSnapshotTx(42, []string{"11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"}, []int64{10})
	snapMulti, err := sqlLeaseSvc.BuildRevocationSnapshot(ctx, now)
	require.NoError(t, err)
	require.Equal(t, int64(42), snapMulti.Seq)
	require.Equal(t, []string{"11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"}, snapMulti.RevokedLeaseIDs)
	require.NoError(t, mock.ExpectationsWereMet())

	// 3. Missing lease & missing account normalize to ErrEdgeCredentialForbidden (403), not 404/503!
	var revSeq int64 = 1
	leaseSvc := NewBerthEdgeLeaseServiceWithStore(NewMemoryEdgeLeaseStore(&revSeq), nil, nil, nil, nil, "")
	acctMissing := &seqAccountLookup{fn: func(_ int32, _ context.Context, _ int64) (*Account, error) {
		return nil, ErrAccountNotFound
	}}
	_, err = AcquireEdgeAccountPermitForLease(ctx, leaseSvc, acctMissing, fc, 5, "missing-lease", 10, "op-1", time.Now())
	require.ErrorIs(t, err, ErrEdgeCredentialForbidden)
}
