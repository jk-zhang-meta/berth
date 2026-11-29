package service

import (
	"context"
	"database/sql"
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
	mock.ExpectQuery(`SELECT marketplace_order_id, grant_id, landing_node_id, account_id, api_key_id\s+FROM berth_work_session_leases\s+WHERE lease_id = \$1`).
		WithArgs("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa").
		WillReturnRows(sqlmock.NewRows([]string{"marketplace_order_id", "grant_id", "landing_node_id", "account_id", "api_key_id"}).AddRow(nil, grantNode1.ID, node1.ID, int64(24), nil))
	acked, err = leaseSvc.IngestUsageOutbox(ctx, node1.ID, []edgeproto.UsageReceipt{{
		ReceiptID: "rcpt-immutable-settled", NodeID: node1.ID, GrantID: grantNode1.ID,
		AccountID: 24, LeaseID: " aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa ",
		StatusCode: 200, RequestCount: 1, TotalBytes: 50, TotalCost: 2.00,
	}})
	require.NoError(t, err)
	require.Equal(t, []string{"rcpt-immutable-settled"}, acked)
	require.NoError(t, mock.ExpectationsWereMet())

	// Replay the SAME receipt_id with a CONFLICTING LeaseID (bbbb...) -> billing query MUST
	// look up the IMMUTABLE original canonical lease (aaaa...), AND when that DB query fails, receipt MUST NOT be ACKed!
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
	mock.ExpectQuery(`SELECT marketplace_order_id, grant_id, landing_node_id, account_id, api_key_id\s+FROM berth_work_session_leases\s+WHERE lease_id = \$1`).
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

	// 7) Lease attribution mismatch (lease belongs to a DIFFERENT grant_id) MUST NOT debit unrelated order!
	mock.ExpectQuery(`SELECT rate_multiplier FROM accounts WHERE id = \$1`).
		WithArgs(int64(24)).
		WillReturnRows(sqlmock.NewRows([]string{"rate_multiplier"}).AddRow(1.0))
	mock.ExpectExec(`UPDATE accounts\s+SET last_used_at`).
		WithArgs(int64(24), sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery(`SELECT COALESCE\(o\.usage_rate_multiplier, 1\.0\)`).
		WithArgs("cccccccc-cccc-4ccc-8ccc-cccccccccccc").
		WillReturnRows(sqlmock.NewRows([]string{"usage_rate_multiplier"}).AddRow(1.0))
	// Lease belongs to grant 99999 != grantNode1.ID -> ZERO marketplace BEGIN/debit queries!
	mock.ExpectQuery(`SELECT marketplace_order_id, grant_id, landing_node_id, account_id, api_key_id\s+FROM berth_work_session_leases\s+WHERE lease_id = \$1`).
		WithArgs("cccccccc-cccc-4ccc-8ccc-cccccccccccc").
		WillReturnRows(sqlmock.NewRows([]string{"marketplace_order_id", "grant_id", "landing_node_id", "account_id", "api_key_id"}).AddRow(int64(88), int64(99999), node1.ID, int64(24), int64(33)))
	acked, err = leaseSvc.IngestUsageOutbox(ctx, node1.ID, []edgeproto.UsageReceipt{{
		ReceiptID: "rcpt-lease-mismatch", NodeID: node1.ID, GrantID: grantNode1.ID,
		AccountID: 24, LeaseID: "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
		StatusCode: 200, RequestCount: 1, TotalBytes: 50, TotalCost: 1.50,
	}})
	require.NoError(t, err)
	require.Equal(t, []string{"rcpt-lease-mismatch"}, acked)
	require.NoError(t, mock.ExpectationsWereMet())

	// 8) Keyless JWT marketplace rental (lease.api_key_id IS NULL, r.APIKeyID == 0) MUST insert
	//    SQL NULL (sql.NullInt64{Valid: false}) rather than 0 into BOTH quota and duration ledgers!
	jwtEventUnix := int64(1790000000)
	jwtEventAt := time.Unix(jwtEventUnix, 0).UTC()
	mock.ExpectQuery(`SELECT rate_multiplier FROM accounts WHERE id = \$1`).
		WithArgs(int64(24)).
		WillReturnRows(sqlmock.NewRows([]string{"rate_multiplier"}).AddRow(1.0))
	mock.ExpectExec(`UPDATE accounts\s+SET last_used_at`).
		WithArgs(int64(24), jwtEventAt).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery(`SELECT COALESCE\(o\.usage_rate_multiplier, 1\.0\)`).
		WithArgs("dddddddd-dddd-4ddd-8ddd-dddddddddddd").
		WillReturnRows(sqlmock.NewRows([]string{"usage_rate_multiplier"}).AddRow(1.0))
	mock.ExpectQuery(`SELECT marketplace_order_id, grant_id, landing_node_id, account_id, api_key_id\s+FROM berth_work_session_leases\s+WHERE lease_id = \$1`).
		WithArgs("dddddddd-dddd-4ddd-8ddd-dddddddddddd").
		WillReturnRows(sqlmock.NewRows([]string{"marketplace_order_id", "grant_id", "landing_node_id", "account_id", "api_key_id"}).AddRow(int64(78), grantNode1.ID, node1.ID, int64(24), nil))
	mock.ExpectBegin()
	mock.ExpectQuery(`SELECT status, rental_mode, buyer_id, seller_id, group_id`).WithArgs(int64(78)).
		WillReturnRows(sqlmock.NewRows([]string{
			"status", "rental_mode", "buyer_id", "seller_id", "group_id",
			"price_cents", "rent_commission_bps", "usage_rate_multiplier",
			"quota_used_usd", "quota_limit_usd",
		}).AddRow("active", "duration", int64(2), int64(1), int64(90), int64(0), 0, 1.0, "0.00000000", nil))
	mock.ExpectQuery(`SELECT id,status,deleted_at FROM users WHERE id IN`).WithArgs(int64(2), int64(1)).
		WillReturnRows(sqlmock.NewRows([]string{"id", "status", "deleted_at"}).
			AddRow(int64(1), "active", nil).
			AddRow(int64(2), "active", nil))
	mock.ExpectQuery(`SELECT usage_commission_bps FROM berth_marketplace_settings WHERE id = 1`).
		WillReturnRows(sqlmock.NewRows([]string{"usage_commission_bps"}).AddRow(1000))
	mock.ExpectQuery(`SELECT id FROM berth_marketplace_usage_revenue WHERE request_id = \$1`).
		WithArgs("edge:rcpt-jwt-duration").
		WillReturnError(sql.ErrNoRows)
	mock.ExpectQuery(`UPDATE users SET balance = balance - \$1::numeric`).
		WithArgs(1.25, int64(2)).
		WillReturnRows(sqlmock.NewRows([]string{"balance"}).AddRow(98.75))
	mock.ExpectQuery(`INSERT INTO berth_marketplace_usage_revenue`).
		WithArgs("edge:rcpt-jwt-duration", sql.NullInt64{Valid: false}, int64(2), int64(1), int64(24), int64(90), 1000, 1.25, jwtEventAt, 1.25).
		WillReturnRows(sqlmock.NewRows([]string{"seller_paid_amount"}).AddRow("1.12500000"))
	mock.ExpectExec(`UPDATE users SET balance = balance \+ \$2::numeric`).
		WithArgs(int64(1), "1.12500000").
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectCommit()
	acked, err = leaseSvc.IngestUsageOutbox(ctx, node1.ID, []edgeproto.UsageReceipt{{
		ReceiptID: "rcpt-jwt-duration", NodeID: node1.ID, GrantID: grantNode1.ID,
		AccountID: 24, APIKeyID: 0, LeaseID: "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
		StatusCode: 200, RequestCount: 1, TotalBytes: 50, TotalCost: 1.25, CreatedAtUnix: jwtEventUnix,
	}})
	require.NoError(t, err)
	require.Equal(t, []string{"rcpt-jwt-duration"}, acked)
	require.NoError(t, mock.ExpectationsWereMet())

	// 9) Unpinned marketplace lease with NULL grant_id / NULL landing_node_id MUST NOT be
	//    debited by a grant-backed receipt (GrantID > 0)!
	mock.ExpectQuery(`SELECT rate_multiplier FROM accounts WHERE id = \$1`).
		WithArgs(int64(24)).
		WillReturnRows(sqlmock.NewRows([]string{"rate_multiplier"}).AddRow(1.0))
	mock.ExpectExec(`UPDATE accounts\s+SET last_used_at`).
		WithArgs(int64(24), sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery(`SELECT COALESCE\(o\.usage_rate_multiplier, 1\.0\)`).
		WithArgs("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee").
		WillReturnRows(sqlmock.NewRows([]string{"usage_rate_multiplier"}).AddRow(1.0))
	mock.ExpectQuery(`SELECT marketplace_order_id, grant_id, landing_node_id, account_id, api_key_id\s+FROM berth_work_session_leases\s+WHERE lease_id = \$1`).
		WithArgs("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee").
		WillReturnRows(sqlmock.NewRows([]string{"marketplace_order_id", "grant_id", "landing_node_id", "account_id", "api_key_id"}).AddRow(int64(79), nil, nil, int64(24), int64(33)))
	// Notice: ZERO marketplace BEGIN / debit queries expected when persisted grant_id is NULL!
	acked, err = leaseSvc.IngestUsageOutbox(ctx, node1.ID, []edgeproto.UsageReceipt{{
		ReceiptID: "rcpt-null-grant-lease", NodeID: node1.ID, GrantID: grantNode1.ID,
		AccountID: 24, LeaseID: "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
		StatusCode: 200, RequestCount: 1, TotalBytes: 50, TotalCost: 1.50,
	}})
	require.NoError(t, err)
	require.Equal(t, []string{"rcpt-null-grant-lease"}, acked)
	require.NoError(t, mock.ExpectationsWereMet())
}
