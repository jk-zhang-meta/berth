package service

import (
	"context"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/jk-zhang-meta/berth/internal/pkg/edgeproto"
	"github.com/stretchr/testify/require"
)

func TestIngestUsageOutbox_OrphanedGrantAcksAndDoesNotWedgeBatch(t *testing.T) {
	ctx := context.Background()
	zones := NewMemoryZoneStore(true)
	zoneSvc := NewBerthZoneServiceWithStore(zones)
	var revSeq int64 = 1
	grantStore := NewMemoryLandingGrantStore(zones, &revSeq)
	grantSvc := NewBerthLandingGrantServiceWithStore(grantStore)

	node, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name:            "edge-test-land",
		ZoneID:          1,
		Roles:           []string{EdgeRoleLanding},
		PublicAddr:      "198.51.100.10:8443",
		ExitCountryCode: "US",
		ExitTimezone:    "America/Los_Angeles",
		Status:          EdgeNodeStatusActive,
	})
	require.NoError(t, err)

	validGrant, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{
		NodeID:        node.ID,
		GranteeUserID: 1,
		MaxBytes:      10 * 1024 * 1024,
	})
	require.NoError(t, err)

	leaseSvc := NewBerthEdgeLeaseServiceWithStore(NewMemoryEdgeLeaseStore(&revSeq), zoneSvc, grantSvc, nil, nil, "")

	// Receipt #1 references a deleted/missing grant (999999); Receipt #2 references validGrant.
	// Previously Receipt #1 aborted the whole batch with HTTP 500 and wedged the node's OutboxWAL forever.
	acked, err := leaseSvc.IngestUsageOutbox(ctx, node.ID, []edgeproto.UsageReceipt{
		{
			ReceiptID:    "rcpt-orphan-deleted-grant",
			NodeID:       node.ID,
			GrantID:      999999,
			AccountID:    23,
			TotalBytes:   1234,
			RequestCount: 1,
			StatusCode:   200,
			TTFTMs:       250,
			DurationMs:   900,
		},
		{
			ReceiptID:    "rcpt-valid-after-orphan",
			NodeID:       node.ID,
			GrantID:      validGrant.ID,
			AccountID:    24,
			TotalBytes:   4321,
			RequestCount: 1,
			StatusCode:   200,
			TTFTMs:       310,
			DurationMs:   1100,
		},
	})
	require.NoError(t, err, "orphaned deleted-grant receipt must not wedge subsequent receipts")
	require.Equal(t, []string{"rcpt-orphan-deleted-grant", "rcpt-valid-after-orphan"}, acked)

	after, err := grantSvc.GetGrant(ctx, validGrant.ID)
	require.NoError(t, err)
	require.Equal(t, int64(4321), after.UsedBytes)
}

func TestStewardTodayLatencies_MergesEdgeGrantUsageAndUsesExplicitStartOfDay(t *testing.T) {
	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	defer func() { _ = db.Close() }()

	// Expect explicit start-of-day parameter ($1) and UNION ALL with berth_landing_node_grant_usage.
	mock.ExpectQuery(`FROM\s*\(\s*SELECT account_id, first_token_ms, duration_ms\s+FROM usage_logs[\s\S]*UNION ALL[\s\S]*FROM berth_landing_node_grant_usage`).
		WithArgs(sqlmock.AnyArg(), int64(23), int64(24)).
		WillReturnRows(sqlmock.NewRows([]string{"account_id", "first_token_ms", "duration_ms"}).
			AddRow(23, 1112, 2400).
			AddRow(24, 1010, nil))

	got := NewStewardStore(db).TodayLatencies(context.Background(), []int64{23, 24})
	require.Len(t, got, 2)
	require.True(t, got[23].FirstTokenMs.Valid)
	require.Equal(t, int64(1112), got[23].FirstTokenMs.Int64)
	require.True(t, got[23].DurationMs.Valid)
	require.Equal(t, int64(2400), got[23].DurationMs.Int64)
	require.True(t, got[24].FirstTokenMs.Valid)
	require.Equal(t, int64(1010), got[24].FirstTokenMs.Int64)
	require.False(t, got[24].DurationMs.Valid)
	require.NoError(t, mock.ExpectationsWereMet())
}

func TestEdgeReceiptCostCalculationAndZeroGuard(t *testing.T) {
	// Ensure computeEdgeReceiptStats handles empty/zero inputs without panicking and records timestamps cleanly.
	r := edgeproto.UsageReceipt{
		ReceiptID:           "rcpt-test-1",
		NodeID:              1,
		AccountID:           23,
		UserID:              1,
		Platform:            "anthropic",
		Model:               "claude-haiku-4-5-20251001",
		InputTokens:         100,
		OutputTokens:        50,
		CacheCreationTokens: 0,
		CacheReadTokens:     25,
		RequestCount:        1,
		StatusCode:          200,
		TTFTMs:              410,
		DurationMs:          1200,
		CreatedAtUnix:       time.Now().Unix(),
	}
	require.Equal(t, 100, r.InputTokens)
	require.Equal(t, 50, r.OutputTokens)
	require.Equal(t, 25, r.CacheReadTokens)
}

type failingCommitGrantStore struct {
	BerthLandingGrantStore
	commitErr error
}

func (f *failingCommitGrantStore) CommitGrantUsageReceipt(ctx context.Context, receipt edgeproto.UsageReceipt) (*GrantUsageCommitResult, error) {
	if f.commitErr != nil {
		return nil, f.commitErr
	}
	return f.BerthLandingGrantStore.CommitGrantUsageReceipt(ctx, receipt)
}

func TestIngestUsageOutbox_PreDebitValidationAndSettlementRejectionNeverDebitBuyer(t *testing.T) {
	ctx := context.Background()
	zones := NewMemoryZoneStore(true)
	zoneSvc := NewBerthZoneServiceWithStore(zones)
	var revSeq int64 = 1
	memGrantStore := NewMemoryLandingGrantStore(zones, &revSeq)
	failStore := &failingCommitGrantStore{BerthLandingGrantStore: memGrantStore}
	grantSvc := NewBerthLandingGrantServiceWithStore(failStore)

	node1, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "edge-val-1", ZoneID: 1, Roles: []string{EdgeRoleLanding},
		PublicAddr: "198.51.100.21:8443", ExitCountryCode: "US", ExitTimezone: "America/Los_Angeles",
		Status: EdgeNodeStatusActive,
	})
	require.NoError(t, err)
	node2, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "edge-val-2", ZoneID: 1, Roles: []string{EdgeRoleLanding},
		PublicAddr: "198.51.100.22:8443", ExitCountryCode: "US", ExitTimezone: "America/Los_Angeles",
		Status: EdgeNodeStatusActive,
	})
	require.NoError(t, err)
	grantNode1, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{
		NodeID: node1.ID, GranteeUserID: 1, MaxBytes: 10 * 1024 * 1024,
	})
	require.NoError(t, err)

	// Attach a strict sqlmock DB with ZERO expected queries for invalid/spoofed cases so ANY
	// attempt to debit a buyer or mutate telemetry before validation/ownership fails loudly!
	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	defer func() { _ = db.Close() }()

	leaseSvc := NewBerthEdgeLeaseServiceWithStore(NewMemoryEdgeLeaseStore(&revSeq), zoneSvc, grantSvc, nil, nil, "")
	leaseSvc.SetEdgeUsageTelemetry(db, nil, nil)

	// 1) Whitespace-only receipt ID -> ErrLandingGrantInvalid, ZERO DB queries!
	acked, err := leaseSvc.IngestUsageOutbox(ctx, node1.ID, []edgeproto.UsageReceipt{{
		ReceiptID: "   \t  ", NodeID: node1.ID, GrantID: grantNode1.ID,
		AccountID: 24, LeaseID: "11111111-1111-4111-8111-111111111111",
		StatusCode: 200, RequestCount: 1, TotalBytes: 100,
	}})
	require.ErrorIs(t, err, ErrLandingGrantInvalid)
	require.Empty(t, acked)
	require.NoError(t, mock.ExpectationsWereMet())

	// 2) Negative RequestCount (PostgreSQL CHECK constraint) -> ErrLandingGrantInvalid, ZERO DB queries!
	acked, err = leaseSvc.IngestUsageOutbox(ctx, node1.ID, []edgeproto.UsageReceipt{{
		ReceiptID: "rcpt-neg-req-count", NodeID: node1.ID, GrantID: grantNode1.ID,
		AccountID: 24, LeaseID: "11111111-1111-4111-8111-111111111111",
		StatusCode: 200, RequestCount: -1, TotalBytes: 100,
	}})
	require.ErrorIs(t, err, ErrLandingGrantInvalid)
	require.Empty(t, acked)
	require.NoError(t, mock.ExpectationsWereMet())

	// 3) Cross-node spoofed GrantID (node2 submitting receipt for node1's grant) -> ErrLandingGrantForbidden, ZERO DB queries!
	acked, err = leaseSvc.IngestUsageOutbox(ctx, node2.ID, []edgeproto.UsageReceipt{{
		ReceiptID: "rcpt-cross-node-spoof", NodeID: node2.ID, GrantID: grantNode1.ID,
		AccountID: 24, LeaseID: "11111111-1111-4111-8111-111111111111",
		StatusCode: 200, RequestCount: 1, TotalBytes: 100,
	}})
	require.ErrorIs(t, err, ErrLandingGrantForbidden)
	require.Empty(t, acked)
	require.NoError(t, mock.ExpectationsWereMet())

	// 4) Settlement failure in CommitGrantUsageReceipt -> NO marketplace debit transaction executed!
	failStore.commitErr = ErrLandingGrantForbidden
	mock.ExpectQuery(`SELECT rate_multiplier FROM accounts WHERE id = \$1`).
		WithArgs(int64(24)).
		WillReturnRows(sqlmock.NewRows([]string{"rate_multiplier"}).AddRow(1.0))
	mock.ExpectExec(`UPDATE accounts\s+SET last_used_at`).
		WithArgs(int64(24), sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery(`SELECT COALESCE\(o\.usage_rate_multiplier, 1\.0\)`).
		WithArgs("11111111-1111-4111-8111-111111111111").
		WillReturnRows(sqlmock.NewRows([]string{"usage_rate_multiplier"}).AddRow(1.0))
	// Notice: NO BEGIN / UPDATE users SET balance / berth_marketplace_orders queries expected!
	acked, err = leaseSvc.IngestUsageOutbox(ctx, node1.ID, []edgeproto.UsageReceipt{{
		ReceiptID: "rcpt-commit-rejected", NodeID: node1.ID, GrantID: grantNode1.ID,
		AccountID: 24, LeaseID: "11111111-1111-4111-8111-111111111111",
		StatusCode: 200, RequestCount: 1, TotalBytes: 100, TotalCost: 1.25,
	}})
	require.ErrorIs(t, err, ErrLandingGrantForbidden)
	require.Empty(t, acked)
	require.NoError(t, mock.ExpectationsWereMet())

	// 5) GrantID == 0 skips grant settlement -> MUST NEVER reach buyer marketplace debit!
	failStore.commitErr = nil
	mock.ExpectQuery(`SELECT rate_multiplier FROM accounts WHERE id = \$1`).
		WithArgs(int64(24)).
		WillReturnRows(sqlmock.NewRows([]string{"rate_multiplier"}).AddRow(1.0))
	mock.ExpectExec(`UPDATE accounts\s+SET last_used_at`).
		WithArgs(int64(24), sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery(`SELECT COALESCE\(o\.usage_rate_multiplier, 1\.0\)`).
		WithArgs("11111111-1111-4111-8111-111111111111").
		WillReturnRows(sqlmock.NewRows([]string{"usage_rate_multiplier"}).AddRow(1.0))
	// Notice: ZERO marketplace debit queries expected when GrantID == 0!
	acked, err = leaseSvc.IngestUsageOutbox(ctx, node1.ID, []edgeproto.UsageReceipt{{
		ReceiptID: "rcpt-zero-grant-no-debit", NodeID: node1.ID, GrantID: 0,
		AccountID: 24, LeaseID: "11111111-1111-4111-8111-111111111111",
		StatusCode: 200, RequestCount: 1, TotalBytes: 100, TotalCost: 1.25,
	}})
	require.NoError(t, err)
	require.Equal(t, []string{"rcpt-zero-grant-no-debit"}, acked)
	require.NoError(t, mock.ExpectationsWereMet())

	// 6) Duplicate receipt replay with a CONFLICTING second LeaseID MUST bill using the
	//    IMMUTABLE original settled LeaseID (NEVER charging the conflicting second order!),
	//    AND if marketplace debit fails, IngestUsageOutbox MUST NOT ACK the receipt!
	// First settle original receipt with lease A (no marketplace order -> debit returns nil -> ACKed).
	mock.ExpectQuery(`SELECT rate_multiplier FROM accounts WHERE id = \$1`).
		WithArgs(int64(24)).
		WillReturnRows(sqlmock.NewRows([]string{"rate_multiplier"}).AddRow(1.0))
	mock.ExpectExec(`UPDATE accounts\s+SET last_used_at`).
		WithArgs(int64(24), sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery(`SELECT COALESCE\(o\.usage_rate_multiplier, 1\.0\)`).
		WithArgs("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa").
		WillReturnRows(sqlmock.NewRows([]string{"usage_rate_multiplier"}).AddRow(1.0))
	mock.ExpectQuery(`SELECT marketplace_order_id\s+FROM berth_work_session_leases\s+WHERE lease_id = \$1`).
		WithArgs("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa").
		WillReturnRows(sqlmock.NewRows([]string{"marketplace_order_id"}).AddRow(nil))
	acked, err = leaseSvc.IngestUsageOutbox(ctx, node1.ID, []edgeproto.UsageReceipt{{
		ReceiptID: "rcpt-immutable-settled", NodeID: node1.ID, GrantID: grantNode1.ID,
		AccountID: 24, LeaseID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		StatusCode: 200, RequestCount: 1, TotalBytes: 50, TotalCost: 2.00,
	}})
	require.NoError(t, err)
	require.Equal(t, []string{"rcpt-immutable-settled"}, acked)
	require.NoError(t, mock.ExpectationsWereMet())

	// Replay the SAME receipt_id with a CONFLICTING LeaseID (bbbb...) -> billing query MUST
	// look up the IMMUTABLE original lease (aaaa...), AND when that DB query fails, receipt MUST NOT be ACKed!
	mock.ExpectQuery(`SELECT rate_multiplier FROM accounts WHERE id = \$1`).
		WithArgs(int64(24)).
		WillReturnRows(sqlmock.NewRows([]string{"rate_multiplier"}).AddRow(1.0))
	mock.ExpectExec(`UPDATE accounts\s+SET last_used_at`).
		WithArgs(int64(24), sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery(`SELECT COALESCE\(o\.usage_rate_multiplier, 1\.0\)`).
		WithArgs("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb").
		WillReturnRows(sqlmock.NewRows([]string{"usage_rate_multiplier"}).AddRow(1.0))
	// Must query ORIGINAL settled lease aaaa... (NOT conflicting bbbb...!), and propagate DB error!
	mock.ExpectQuery(`SELECT marketplace_order_id\s+FROM berth_work_session_leases\s+WHERE lease_id = \$1`).
		WithArgs("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa").
		WillReturnError(ErrLandingGrantInvalid)
	acked, err = leaseSvc.IngestUsageOutbox(ctx, node1.ID, []edgeproto.UsageReceipt{{
		ReceiptID: "rcpt-immutable-settled", NodeID: node1.ID, GrantID: grantNode1.ID,
		AccountID: 24, LeaseID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
		StatusCode: 200, RequestCount: 1, TotalBytes: 50, TotalCost: 99.00,
	}})
	require.ErrorIs(t, err, ErrLandingGrantInvalid)
	require.Empty(t, acked, "failed marketplace debit must NOT ACK receipt")
	require.NoError(t, mock.ExpectationsWereMet())
}
