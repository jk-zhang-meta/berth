//go:build unit

package service

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	dbent "github.com/jk-zhang-meta/berth/ent"
	"github.com/jk-zhang-meta/berth/internal/payment"
	"github.com/jk-zhang-meta/berth/internal/pkg/edgeproto"
	infraerrors "github.com/jk-zhang-meta/berth/internal/pkg/errors"
	"github.com/lib/pq"
	"github.com/stretchr/testify/require"
)

// T3.1 — Marketplace quota reservation stays held when async billing is enqueued
// and releases idempotently if the task is abandoned before running.
func TestTrack3_T31_MarketplaceQuotaReservationHandleLifecycle(t *testing.T) {
	t.Run("un-enqueued reservation releases on defer", func(t *testing.T) {
		var released atomic.Int32
		h := NewMarketplaceQuotaReservationHandleForTest(func() { released.Add(1) })
		ctx := WithMarketplaceQuotaReservation(context.Background(), h)
		require.Same(t, h, MarketplaceQuotaReservationFromContext(ctx))

		h.ReleaseIfNotEnqueued()
		require.Equal(t, int32(1), released.Load())
		h.ReleaseIfNotEnqueued()
		require.Equal(t, int32(1), released.Load(), "release must be idempotent")
	})

	t.Run("enqueued reservation stays held across defer and releases on abandon", func(t *testing.T) {
		var released atomic.Int32
		h := NewMarketplaceQuotaReservationHandleForTest(func() { released.Add(1) })
		ctx := WithMarketplaceQuotaReservation(context.Background(), h)
		ctx = WithMarketplaceUsageRequest(ctx)
		require.True(t, IsMarketplaceUsageRequest(ctx))

		forceRelease := MarketplaceQuotaReservationFromContext(ctx).AcquireForBilling()
		require.NotNil(t, forceRelease)

		// Simulated handler defer after enqueuing async billing must NOT release early.
		h.ReleaseIfNotEnqueued()
		require.Equal(t, int32(0), released.Load(), "reservation must remain held while billing task is queued")

		// If the async billing worker drops/abandons the task before execution, forceRelease frees it once.
		forceRelease()
		require.Equal(t, int32(1), released.Load())
		forceRelease()
		require.Equal(t, int32(1), released.Load(), "abandon forceRelease must be idempotent")
	})

	t.Run("usageSnapshotForUser orders unreserved headroom first without filtering out fully-reserved orders", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
		market := NewMarketplaceService(db)
		// WHERE keeps active orders where quota_used_usd < quota_limit_usd; ORDER BY prefers unreserved headroom first!
		mock.ExpectQuery(`SELECT m\.group_id,m\.account_id,m\.owner_user_id[\s\S]*AND \(ord\.quota_limit_usd IS NULL OR ord\.quota_used_usd<ord\.quota_limit_usd\)\s+ORDER BY \(ord\.quota_limit_usd IS NULL OR ord\.quota_used_usd\+ord\.quota_reserved_usd<ord\.quota_limit_usd\) DESC`).
			WithArgs(int64(90), int64(2)).
			WillReturnRows(sqlmock.NewRows([]string{
				"group_id", "account_id", "owner_user_id", "usage_commission_bps", "rate_multiplier", "now", "order_id", "rental_mode",
			}).AddRow(int64(90), int64(11), int64(1), 500, 1.0, now, int64(302), "quota"))

		snap, err := market.usageSnapshotForUser(context.Background(), 2, 90)
		require.NoError(t, err)
		require.NotNil(t, snap)
		require.Equal(t, int64(302), snap.OrderID, "second order with unreserved headroom is chosen first")
		require.Equal(t, "quota", snap.RentalMode)

		// When ALL quota orders are fully reserved, lateral join still returns the reserved order
		// (never OrderID=0 wallet fallback), and ReserveMarketplaceQuota rejects with ErrMarketplaceQuotaInsufficient.
		mock.ExpectQuery(`SELECT m\.group_id,m\.account_id,m\.owner_user_id[\s\S]*ORDER BY \(ord\.quota_limit_usd IS NULL OR ord\.quota_used_usd\+ord\.quota_reserved_usd<ord\.quota_limit_usd\) DESC`).
			WithArgs(int64(90), int64(2)).
			WillReturnRows(sqlmock.NewRows([]string{
				"group_id", "account_id", "owner_user_id", "usage_commission_bps", "rate_multiplier", "now", "order_id", "rental_mode",
			}).AddRow(int64(90), int64(11), int64(1), 500, 1.0, now, int64(301), "quota"))

		reservedSnap, err := market.usageSnapshotForUser(context.Background(), 2, 90)
		require.NoError(t, err)
		require.NotNil(t, reservedSnap)
		require.Equal(t, int64(301), reservedSnap.OrderID, "must still return reserved order instead of OrderID=0 wallet fallback")

		mock.ExpectBegin()
		mock.ExpectQuery(`SELECT id,order_id,operation_id`).WithArgs(sqlmock.AnyArg()).WillReturnError(sql.ErrNoRows)
		mock.ExpectQuery(`SELECT status,buyer_id,rental_mode,starts_at,expires_at,terminating_at`).WithArgs(int64(301)).
			WillReturnRows(sqlmock.NewRows([]string{
				"status", "buyer_id", "rental_mode", "starts_at", "expires_at", "terminating_at",
				"quota_limit_usd", "quota_used_usd", "quota_reserved_usd", "now",
			}).AddRow("active", int64(2), "quota", now.Add(-time.Hour), nil, nil, "1.00000000", "0.75000000", "0.25000000", now))
		mock.ExpectRollback()

		apiSvc := &APIKeyService{marketplace: market}
		_, _, reserveErr := apiSvc.ReserveMarketplaceQuotaContext(context.Background(), &APIKey{
			UserID:           2,
			MarketplaceUsage: reservedSnap,
		})
		require.ErrorIs(t, reserveErr, ErrMarketplaceQuotaInsufficient)
		require.NoError(t, mock.ExpectationsWereMet())
	})
}

// T3.2 — Paid FAILED payment_orders are reconciled/verified without double-crediting
// and NEVER superseded into duplicate payment orders.
func TestTrack3_T32_FailedPaidOrderRecoveryAndNoSupersede(t *testing.T) {
	t.Run("ReconcilePaidMarketplaceIntents picks up FAILED paid payment_orders and runs ExecuteBalanceFulfillment", func(t *testing.T) {
		ctx := context.Background()
		client := newPaymentConfigServiceTestClient(t)

		user, err := client.User.Create().
			SetEmail("t32-failed-reconcile@example.com").
			SetPasswordHash("hash").
			SetUsername("t32-failed-reconcile").
			Save(ctx)
		require.NoError(t, err)

		po, err := client.PaymentOrder.Create().
			SetUserID(user.ID).
			SetUserEmail(user.Email).
			SetUserName(user.Username).
			SetAmount(15).
			SetPayAmount(15).
			SetFeeRate(0).
			SetRechargeCode("PAY-T32-FAIL").
			SetOutTradeNo("sub2_t32_failed_1").
			SetPaymentType(payment.TypeAlipay).
			SetPaymentTradeNo("ali-t32-1").
			SetOrderType(payment.OrderTypeBalance).
			SetStatus(OrderStatusPaid).
			SetExpiresAt(time.Now().Add(time.Hour)).
			SetPaidAt(time.Now()).
			SetClientIP("127.0.0.1").
			SetSrcHost("api.example.com").
			Save(ctx)
		require.NoError(t, err)

		balance := 0.0
		userRepo := &mockUserRepo{
			getByIDUser: &User{ID: user.ID, Email: user.Email, Username: user.Username, Balance: 0},
			updateBalanceFn: func(_ context.Context, _ int64, amount float64) error {
				balance += amount
				return nil
			},
		}
		redeemRepo := &paymentFulfillmentRedeemRepo{}
		redeemSvc := NewRedeemService(redeemRepo, userRepo, nil, nil, nil, client, nil, nil)
		hook := &stubMarketplacePaymentHook{
			completeErrs: []error{errors.New("transient phase2 outage"), nil},
		}
		paySvc := &PaymentService{entClient: client, redeemService: redeemSvc, userRepo: userRepo}
		paySvc.SetMarketplacePaymentHook(hook)

		// First attempt fails in Phase 2 -> payment_order becomes FAILED while balance was credited once.
		require.Error(t, paySvc.ExecuteBalanceFulfillment(ctx, po.ID))
		require.Equal(t, 15.0, balance)
		midPO, err := client.PaymentOrder.Get(ctx, po.ID)
		require.NoError(t, err)
		require.Equal(t, OrderStatusFailed, midPO.Status)

		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		payMarket := NewMarketplacePaymentService(db, NewMarketplaceService(db), paySvc, nil)
		paySvc.SetMarketplacePaymentHook(hook)
		mock.ExpectQuery(`SELECT i\.payment_order_id,po\.status\s+FROM berth_marketplace_payment_intents[\s\S]*'FAILED'`).
			WillReturnRows(sqlmock.NewRows([]string{"payment_order_id", "status"}).AddRow(po.ID, OrderStatusFailed))

		reconciled, err := payMarket.ReconcilePaidMarketplaceIntents(ctx)
		require.NoError(t, err)
		require.Equal(t, 1, reconciled)
		require.Equal(t, 15.0, balance, "reconciling FAILED order must NOT double-credit balance")
		require.Equal(t, 2, hook.completeCalls)

		donePO, err := client.PaymentOrder.Get(ctx, po.ID)
		require.NoError(t, err)
		require.Equal(t, OrderStatusCompleted, donePO.Status)
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("handleExistingPaymentIntent NEVER supersedes paid or FAILED payment orders", func(t *testing.T) {
		ctx := context.Background()
		client := newPaymentConfigServiceTestClient(t)
		now := time.Now()

		user, err := client.User.Create().
			SetEmail("t32-no-supersede@example.com").
			SetPasswordHash("hash").
			SetUsername("t32-no-supersede").
			Save(ctx)
		require.NoError(t, err)

		po, err := client.PaymentOrder.Create().
			SetUserID(user.ID).
			SetUserEmail(user.Email).
			SetUserName(user.Username).
			SetAmount(10).
			SetPayAmount(10).
			SetFeeRate(0).
			SetRechargeCode("PAY-T32-NOSUP").
			SetOutTradeNo("sub2_t32_nosup_1").
			SetPaymentType(payment.TypeAlipay).
			SetPaymentTradeNo("ali-nosup").
			SetOrderType(payment.OrderTypeBalance).
			SetStatus(OrderStatusFailed).
			SetExpiresAt(now.Add(time.Hour)).
			SetPaidAt(now).
			SetClientIP("127.0.0.1").
			SetSrcHost("api.example.com").
			Save(ctx)
		require.NoError(t, err)

		balance := 0.0
		userRepo := &mockUserRepo{
			getByIDUser: &User{ID: user.ID, Email: user.Email, Username: user.Username, Balance: 0},
			updateBalanceFn: func(_ context.Context, _ int64, amount float64) error {
				balance += amount
				return nil
			},
		}
		redeemSvc := NewRedeemService(&paymentFulfillmentRedeemRepo{}, userRepo, nil, nil, nil, client, nil, nil)
		hook := &stubMarketplacePaymentHook{}
		paySvc := &PaymentService{entClient: client, redeemService: redeemSvc, userRepo: userRepo}
		paySvc.SetMarketplacePaymentHook(hook)

		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		payMarket := NewMarketplacePaymentService(db, NewMarketplaceService(db), paySvc, nil)
		paySvc.SetMarketplacePaymentHook(hook)

		// 1. handleExistingPaymentIntent looks up the expired intent linked to our FAILED (paid) payment_order.
		mock.ExpectQuery(`SELECT id,payment_order_id,listing_id,listing_price_cents,shortfall_cents,status,marketplace_order_id`).
			WithArgs(user.ID, "idem-t32").
			WillReturnRows(sqlmock.NewRows([]string{
				"id", "payment_order_id", "listing_id", "listing_price_cents", "shortfall_cents", "status", "marketplace_order_id",
			}).AddRow(int64(77), po.ID, int64(10), int64(1000), int64(1000), MarketplacePaymentIntentStatusExpired, nil))

		// 2. recoverExistingPaidPaymentIntent runs ExecuteBalanceFulfillment (invokes hook), then CompletePaymentIntent (already completed), then GetPaymentIntent.
		mock.ExpectQuery(`SELECT id,buyer_id,listing_id,checkout_idempotency_key,listing_price_cents,status\s+FROM berth_marketplace_payment_intents WHERE payment_order_id=\$1`).
			WithArgs(po.ID).
			WillReturnRows(sqlmock.NewRows([]string{"id", "buyer_id", "listing_id", "checkout_idempotency_key", "listing_price_cents", "status"}).
				AddRow(int64(77), user.ID, int64(10), "idem-t32", int64(1000), MarketplacePaymentIntentStatusCompleted))

		intentCols := []string{
			"id", "payment_order_id", "out_trade_no", "po_status", "payment_type", "pay_amount",
			"buyer_id", "listing_id", "listing_price_cents", "shortfall_cents", "topup_credited_usd",
			"status", "marketplace_order_id", "failure_code", "failure_message",
			"created_at", "updated_at", "completed_at",
		}
		orderCols := []string{
			"id", "listing_id", "buyer_id", "seller_id", "title", "resource_type", "resource_id",
			"rental_mode", "duration_hours", "quota_limit_usd", "quota_used_usd", "quota_reserved_usd",
			"price_cents", "group_id", "rental_proxy_id", "starts_at", "expires_at", "terminating_at",
			"status", "completion_reason", "seller_earned_cents", "refund_cents", "settled_at",
			"created_at", "rent_commission_bps", "platform_commission_cents",
		}
		mock.ExpectQuery(`SELECT i\.id,i\.payment_order_id,COALESCE\(po\.out_trade_no`).
			WithArgs(int64(77)).
			WillReturnRows(sqlmock.NewRows(intentCols).AddRow(
				int64(77), po.ID, "sub2_t32_nosup_1", OrderStatusCompleted, payment.TypeAlipay, 10.0,
				user.ID, int64(10), int64(1000), int64(1000), 10.0,
				MarketplacePaymentIntentStatusCompleted, int64(301), "", "",
				now, now, now,
			))
		mock.ExpectQuery(`SELECT .+ FROM berth_marketplace_orders WHERE id=\$1`).
			WithArgs(int64(301)).
			WillReturnRows(sqlmock.NewRows(orderCols).AddRow(
				int64(301), int64(10), user.ID, int64(1), "Recovered Account", "account", int64(11),
				"duration", 24, nil, 0.0, 0.0,
				int64(1000), int64(90), nil, now, now.Add(24*time.Hour), nil,
				"active", nil, int64(0), int64(0), nil,
				now, 0, int64(0),
			))

		res, supersedeID, err := payMarket.handleExistingPaymentIntent(ctx, user.ID, 10, "idem-t32", payment.TypeAlipay, nil)
		require.NoError(t, err)
		require.Zero(t, supersedeID, "paid/FAILED payment order must NEVER be superseded")
		require.NotNil(t, res)
		require.Equal(t, MarketplaceCheckoutPaymentModeBalanceCompleted, res.Mode)
		require.NotNil(t, res.Order)
		require.Equal(t, int64(301), res.Order.ID)
		require.Equal(t, 1, hook.completeCalls)
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("B4: ReconcilePaidMarketplaceIntents, VerifyPaymentIntent, and recoverExistingPaidPaymentIntent recover stale RECHARGING orders", func(t *testing.T) {
		ctx := context.Background()
		client := newPaymentConfigServiceTestClient(t)
		staleAt := time.Now().UTC().Add(-paymentFulfillmentLeaseDuration - time.Minute)

		user, err := client.User.Create().
			SetEmail("b4-recharging@example.com").
			SetPasswordHash("hash").
			SetUsername("b4-recharging").
			Save(ctx)
		require.NoError(t, err)

		po, err := client.PaymentOrder.Create().
			SetUserID(user.ID).
			SetUserEmail(user.Email).
			SetUserName(user.Username).
			SetAmount(12).
			SetPayAmount(12).
			SetFeeRate(0).
			SetRechargeCode("PAY-B4-RECH").
			SetOutTradeNo("sub2_b4_recharging_1").
			SetPaymentType(payment.TypeAlipay).
			SetPaymentTradeNo("ali-b4-1").
			SetOrderType(payment.OrderTypeBalance).
			SetStatus(OrderStatusRecharging).
			SetExpiresAt(time.Now().Add(time.Hour)).
			SetPaidAt(staleAt).
			SetUpdatedAt(staleAt).
			SetClientIP("127.0.0.1").
			SetSrcHost("api.example.com").
			Save(ctx)
		require.NoError(t, err)

		balance := 0.0
		userRepo := &mockUserRepo{
			getByIDUser: &User{ID: user.ID, Email: user.Email, Username: user.Username, Balance: 0},
			updateBalanceFn: func(_ context.Context, _ int64, amount float64) error {
				balance += amount
				return nil
			},
		}
		redeemSvc := NewRedeemService(&paymentFulfillmentRedeemRepo{}, userRepo, nil, nil, nil, client, nil, nil)
		hook := &stubMarketplacePaymentHook{}
		paySvc := &PaymentService{entClient: client, redeemService: redeemSvc, userRepo: userRepo}
		paySvc.SetMarketplacePaymentHook(hook)

		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		payMarket := NewMarketplacePaymentService(db, NewMarketplaceService(db), paySvc, nil)
		paySvc.SetMarketplacePaymentHook(hook)

		// 1. ReconcilePaidMarketplaceIntents includes stale RECHARGING (>=5m) and fulfills cleanly.
		mock.ExpectQuery(`SELECT i\.payment_order_id,po\.status\s+FROM berth_marketplace_payment_intents[\s\S]*po\.status='RECHARGING' AND po\.updated_at<=clock_timestamp\(\)-INTERVAL '5 minutes'`).
			WillReturnRows(sqlmock.NewRows([]string{"payment_order_id", "status"}).AddRow(po.ID, OrderStatusRecharging))

		reconciled, err := payMarket.ReconcilePaidMarketplaceIntents(ctx)
		require.NoError(t, err)
		require.Equal(t, 1, reconciled)
		require.Equal(t, 12.0, balance)
		require.Equal(t, 1, hook.completeCalls)
		donePO, err := client.PaymentOrder.Get(ctx, po.ID)
		require.NoError(t, err)
		require.Equal(t, OrderStatusCompleted, donePO.Status)

		// 2. VerifyPaymentIntent recovers a stale RECHARGING order via ExecuteBalanceFulfillment.
		po2, err := client.PaymentOrder.Create().
			SetUserID(user.ID).
			SetUserEmail(user.Email).
			SetUserName(user.Username).
			SetAmount(8).
			SetPayAmount(8).
			SetFeeRate(0).
			SetRechargeCode("PAY-B4-RECH2").
			SetOutTradeNo("sub2_b4_recharging_2").
			SetPaymentType(payment.TypeAlipay).
			SetPaymentTradeNo("ali-b4-2").
			SetOrderType(payment.OrderTypeBalance).
			SetStatus(OrderStatusRecharging).
			SetExpiresAt(time.Now().Add(time.Hour)).
			SetPaidAt(staleAt).
			SetUpdatedAt(staleAt).
			SetClientIP("127.0.0.1").
			SetSrcHost("api.example.com").
			Save(ctx)
		require.NoError(t, err)

		intentCols := []string{
			"id", "payment_order_id", "out_trade_no", "po_status", "payment_type", "pay_amount",
			"buyer_id", "listing_id", "listing_price_cents", "shortfall_cents", "topup_credited_usd",
			"status", "marketplace_order_id", "failure_code", "failure_message",
			"created_at", "updated_at", "completed_at",
		}
		now := time.Now().UTC()
		mock.ExpectQuery(`SELECT\s+i\.id,i\.payment_order_id,COALESCE\(po\.out_trade_no`).
			WithArgs(int64(88)).
			WillReturnRows(sqlmock.NewRows(intentCols).AddRow(
				int64(88), po2.ID, "sub2_b4_recharging_2", OrderStatusRecharging, payment.TypeAlipay, 8.0,
				user.ID, int64(10), int64(800), int64(800), 8.0,
				MarketplacePaymentIntentStatusPending, nil, "", "",
				now, now, nil,
			))
		mock.ExpectQuery(`SELECT\s+i\.id,i\.payment_order_id,COALESCE\(po\.out_trade_no`).
			WithArgs(int64(88)).
			WillReturnRows(sqlmock.NewRows(intentCols).AddRow(
				int64(88), po2.ID, "sub2_b4_recharging_2", OrderStatusCompleted, payment.TypeAlipay, 8.0,
				user.ID, int64(10), int64(800), int64(800), 8.0,
				MarketplacePaymentIntentStatusCompleted, nil, "", "",
				now, now, now,
			))

		view, err := payMarket.VerifyPaymentIntent(ctx, user.ID, false, 88)
		require.NoError(t, err)
		require.Equal(t, MarketplacePaymentIntentStatusCompleted, view.Status)
		require.Equal(t, 20.0, balance)
		require.Equal(t, 2, hook.completeCalls)

		// 3. recoverExistingPaidPaymentIntent reclaims a stale RECHARGING order cleanly.
		po3, err := client.PaymentOrder.Create().
			SetUserID(user.ID).
			SetUserEmail(user.Email).
			SetUserName(user.Username).
			SetAmount(5).
			SetPayAmount(5).
			SetFeeRate(0).
			SetRechargeCode("PAY-B4-RECH3").
			SetOutTradeNo("sub2_b4_recharging_3").
			SetPaymentType(payment.TypeAlipay).
			SetPaymentTradeNo("ali-b4-3").
			SetOrderType(payment.OrderTypeBalance).
			SetStatus(OrderStatusRecharging).
			SetExpiresAt(time.Now().Add(time.Hour)).
			SetPaidAt(staleAt).
			SetUpdatedAt(staleAt).
			SetClientIP("127.0.0.1").
			SetSrcHost("api.example.com").
			Save(ctx)
		require.NoError(t, err)

		orderCols := []string{
			"id", "listing_id", "buyer_id", "seller_id", "title", "resource_type", "resource_id",
			"rental_mode", "duration_hours", "quota_limit_usd", "quota_used_usd", "quota_reserved_usd",
			"price_cents", "group_id", "rental_proxy_id", "starts_at", "expires_at", "terminating_at",
			"status", "completion_reason", "seller_earned_cents", "refund_cents", "settled_at",
			"created_at", "rent_commission_bps", "platform_commission_cents",
		}
		mock.ExpectQuery(`SELECT id,buyer_id,listing_id,checkout_idempotency_key,listing_price_cents,status\s+FROM berth_marketplace_payment_intents WHERE payment_order_id=\$1`).
			WithArgs(po3.ID).
			WillReturnRows(sqlmock.NewRows([]string{"id", "buyer_id", "listing_id", "checkout_idempotency_key", "listing_price_cents", "status"}).
				AddRow(int64(89), user.ID, int64(10), "idem-b4-3", int64(500), MarketplacePaymentIntentStatusCompleted))
		mock.ExpectQuery(`SELECT\s+i\.id,i\.payment_order_id,COALESCE\(po\.out_trade_no`).
			WithArgs(int64(89)).
			WillReturnRows(sqlmock.NewRows(intentCols).AddRow(
				int64(89), po3.ID, "sub2_b4_recharging_3", OrderStatusCompleted, payment.TypeAlipay, 5.0,
				user.ID, int64(10), int64(500), int64(500), 5.0,
				MarketplacePaymentIntentStatusCompleted, int64(305), "", "",
				now, now, now,
			))
		mock.ExpectQuery(`SELECT .+ FROM berth_marketplace_orders WHERE id=\$1`).
			WithArgs(int64(305)).
			WillReturnRows(sqlmock.NewRows(orderCols).AddRow(
				int64(305), int64(10), user.ID, int64(1), "Recovered Recharging", "account", int64(11),
				"duration", 24, nil, 0.0, 0.0,
				int64(500), int64(90), nil, now, now.Add(24*time.Hour), nil,
				"active", nil, int64(0), int64(0), nil,
				now, 0, int64(0),
			))

		recovered, supID, err := payMarket.recoverExistingPaidPaymentIntent(ctx, user.ID, 89, po3)
		require.NoError(t, err)
		require.Zero(t, supID)
		require.Equal(t, MarketplaceCheckoutPaymentModeBalanceCompleted, recovered.Mode)
		require.Equal(t, int64(305), recovered.Order.ID)
		require.Equal(t, 25.0, balance)
		require.NoError(t, mock.ExpectationsWereMet())
	})
}

// T3.3 — MintLease enforces landing/compat role and active non-admin grant.
func TestTrack3_T33_MintLeaseEnforcesLandingRoleAndNonAdminGrant(t *testing.T) {
	ctx := context.Background()
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)

	revSeq := int64(1)
	zoneStore := NewMemoryZoneStore(true)
	zoneSvc := NewBerthZoneServiceWithStore(zoneStore)
	grantStore := NewMemoryLandingGrantStore(zoneStore, &revSeq)
	grantSvc := NewBerthLandingGrantServiceWithStore(grantStore)
	leaseSvc := NewBerthEdgeLeaseServiceWithStore(NewMemoryEdgeLeaseStore(&revSeq), zoneSvc, grantSvc, pub, priv, "k33")

	zones, err := zoneSvc.ListZones(ctx)
	require.NoError(t, err)
	zoneID := zones[2].ID

	hb := time.Now()
	relay, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "relay-t33", ZoneID: zoneID, Roles: []string{EdgeRoleIngressRelay},
		TunnelAddr: "10.0.0.1:9443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &hb,
	})
	require.NoError(t, err)
	transitOnly, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "transit-t33", ZoneID: zoneID, Roles: []string{EdgeRoleTransit},
		TunnelAddr: "10.0.0.2:9443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &hb,
	})
	require.NoError(t, err)
	landing, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "landing-t33", ZoneID: zoneID, Roles: []string{EdgeRoleLanding},
		TunnelAddr: "10.0.0.3:9443", Status: EdgeNodeStatusActive, LastHeartbeatAt: &hb, ExitCountryCode: "JP", ExitTimezone: "Asia/Tokyo",
	})
	require.NoError(t, err)
	_, err = zoneSvc.CreateLink(ctx, ServerLink{SrcNodeID: relay.ID, DstNodeID: transitOnly.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassDirect, Weight: 1, RTTMs: 5, Enabled: true})
	require.NoError(t, err)
	_, err = zoneSvc.CreateLink(ctx, ServerLink{SrcNodeID: relay.ID, DstNodeID: landing.ID, Direction: LinkDirectionOneWay, LinkClass: LinkClassDirect, Weight: 1, RTTMs: 10, Enabled: true})
	require.NoError(t, err)

	// 1. Transit-only node rejected even for admins.
	_, err = leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID: 1, IsAdmin: true, Platform: "openai", AccountID: 100, LandingNodeID: transitOnly.ID,
	})
	require.ErrorIs(t, err, ErrEdgeLeaseInvalid)

	// 2. Non-admin with explicit LandingNodeID and NO active grant -> ErrLandingGrantForbidden.
	_, err = leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID: 42, IsAdmin: false, Platform: "openai", AccountID: 100, LandingNodeID: landing.ID,
	})
	require.ErrorIs(t, err, ErrLandingGrantForbidden)

	// 3. Admin with explicit LandingNodeID and GrantID=0 -> allowed.
	adminLease, err := leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID: 1, IsAdmin: true, Platform: "openai", AccountID: 100, LandingNodeID: landing.ID,
	})
	require.NoError(t, err)
	require.Equal(t, landing.ID, adminLease.LandingNode.ID)

	// 4. Non-admin AFTER receiving an active grant -> auto-binds GrantID and succeeds.
	grant, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{
		NodeID: landing.ID, GranteeUserID: 42, MaxBytes: 1024 * 1024,
	})
	require.NoError(t, err)
	userLease, err := leaseSvc.MintLease(ctx, MintLeaseInput{
		UserID: 42, IsAdmin: false, Platform: "openai", AccountID: 100, LandingNodeID: landing.ID,
	})
	require.NoError(t, err)
	require.Equal(t, grant.ID, userLease.GrantID)
}

// T3.4 — BuildUserProbePlans redacts admin landing node exit_ip for non-admin callers.
func TestTrack3_T34_BuildUserProbePlansRedactsExitIPForNonAdmin(t *testing.T) {
	ctx := context.Background()
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)

	revSeq := int64(1)
	zoneStore := NewMemoryZoneStore(true)
	zoneSvc := NewBerthZoneServiceWithStore(zoneStore)
	grantStore := NewMemoryLandingGrantStore(zoneStore, &revSeq)
	grantSvc := NewBerthLandingGrantServiceWithStore(grantStore)
	leaseSvc := NewBerthEdgeLeaseServiceWithStore(NewMemoryEdgeLeaseStore(&revSeq), zoneSvc, grantSvc, pub, priv, "k34")

	zones, err := zoneSvc.ListZones(ctx)
	require.NoError(t, err)
	hb := time.Now().UTC()
	landing, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name: "secret-landing", ZoneID: zones[0].ID, Roles: []string{EdgeRoleLanding},
		ExitIP: "198.51.100.77", ExitCountryCode: "US", ExitTimezone: "America/Chicago",
		Status: EdgeNodeStatusActive, LastHeartbeatAt: &hb,
	})
	require.NoError(t, err)
	grant, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{NodeID: landing.ID, GranteeUserID: 42})
	require.NoError(t, err)
	require.NotNil(t, grant.ProxyID)

	userPlans, err := leaseSvc.BuildUserProbePlans(ctx, 42, false, landing.ID)
	require.NoError(t, err)
	require.Len(t, userPlans, 1)
	require.Empty(t, userPlans[0].ExitIP, "non-admin probe plan must redact exit_ip")
	require.Equal(t, *grant.ProxyID, userPlans[0].ProxyID)

	userProxyPlans, err := leaseSvc.BuildUserProbePlansForTarget(ctx, 42, false, 0, *grant.ProxyID)
	require.NoError(t, err)
	require.Len(t, userProxyPlans, 1)
	require.Empty(t, userProxyPlans[0].ExitIP, "non-admin proxy_id probe plan must redact exit_ip")

	adminPlans, err := leaseSvc.BuildUserProbePlans(ctx, 1, true, landing.ID)
	require.NoError(t, err)
	require.Len(t, adminPlans, 1)
	require.Equal(t, "198.51.100.77", adminPlans[0].ExitIP)
}

// T3.5 + B5/B6/M1/M3 — UpdateProxy updates grant + proxy + rev_seq in ONE SQL transaction
// (node -> grant -> proxy lock order), forbids status transitions & max_accounts <= 0 on managed
// landing proxies, RevokeGrant sets proxies.status='inactive', and CommitGrantUsageReceipt preserves 0 AccountStatsCost.
func TestTrack3_T35_LandingGrantSyncRevokeInactiveAndZeroStatsCost(t *testing.T) {
	t.Run("B6: UpdateProxy updates grant, proxy projection, and rev_seq in ONE SQL transaction and locks fallback=none", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		backupID := int64(99)
		repo := &updatingProxyRepoStub{
			proxyRepoStub: &proxyRepoStub{},
			proxy: &Proxy{
				ID:             56,
				Name:           "edge-landing-tokyo-u1",
				Protocol:       "https",
				Host:           "node-9.edge.internal",
				Port:           443,
				Status:         StatusActive,
				FallbackMode:   FallbackModeNone,
				MaxAccounts:    5,
				MaxRPM:         100,
				MaxConcurrency: 10,
			},
		}
		svc := &adminServiceImpl{proxyRepo: repo, marketplace: &MarketplaceService{db: db}}

		// Capacity check in UpdateProxy when max_accounts is lowered to 3
		mock.ExpectQuery(`SELECT COALESCE\(p\.source_proxy_id, p\.id\)`).WithArgs(int64(56)).
			WillReturnRows(sqlmock.NewRows([]string{"root_id", "root_max"}).AddRow(int64(56), 5))
		mock.ExpectQuery(`SELECT COUNT\(\*\)`).WithArgs(int64(56)).
			WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(int64(1)))

		// enforceEdgeLandingProxyTransport binding lookup
		mock.ExpectQuery(`SELECT COALESCE\(source_type, ''\), edge_node_id`).WithArgs(int64(56)).
			WillReturnRows(sqlmock.NewRows([]string{"source_type", "edge_node_id"}).AddRow(ProxySourceTypeEdgeLandingGrant, int64(9)))

		// SyncEdgeLandingGrantFromProxyUpdate: ONE atomic SQL tx (node -> grant -> proxy lock order)
		mock.ExpectQuery(`SELECT id, node_id\s+FROM berth_landing_node_grants`).WithArgs(int64(56)).
			WillReturnRows(sqlmock.NewRows([]string{"id", "node_id"}).AddRow(int64(701), int64(9)))
		mock.ExpectBegin()
		mock.ExpectQuery(`SELECT id FROM berth_edge_nodes WHERE id = \$1 FOR UPDATE`).WithArgs(int64(9)).
			WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(int64(9)))
		mock.ExpectQuery(`SELECT status, expires_at, max_accounts, max_rpm, max_concurrency\s+FROM berth_landing_node_grants`).WithArgs(int64(701)).
			WillReturnRows(sqlmock.NewRows([]string{"status", "expires_at", "max_accounts", "max_rpm", "max_concurrency"}).
				AddRow(GrantStatusActive, nil, 5, 100, 10))
		mock.ExpectQuery(`SELECT status\s+FROM proxies\s+WHERE id = \$1 AND deleted_at IS NULL\s+FOR UPDATE`).WithArgs(int64(56)).
			WillReturnRows(sqlmock.NewRows([]string{"status"}).AddRow(StatusActive))
		mock.ExpectExec(`UPDATE berth_landing_node_grants\s+SET expires_at = \$2`).
			WithArgs(int64(701), sql.NullTime{}, 3, 50, 4).
			WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectExec(`UPDATE proxies\s+SET name = \$2[\s\S]*fallback_mode = 'none',\s+backup_proxy_id = NULL`).
			WithArgs(int64(56), "Tokyo Renamed", sql.NullTime{}, 0, 3, 50, 4).
			WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectExec(`UPDATE berth_edge_revocation_state\s+SET rev_seq = rev_seq \+ 1`).
			WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectCommit()

		maxAcc, maxRPM, maxConc := 3, 50, 4
		got, err := svc.UpdateProxy(context.Background(), 56, &UpdateProxyInput{
			Name:           "Tokyo Renamed",
			FallbackMode:   FallbackModeProxy,
			BackupProxyID:  &backupID,
			MaxAccounts:    &maxAcc,
			MaxRPM:         &maxRPM,
			MaxConcurrency: &maxConc,
		})
		require.NoError(t, err)
		require.Equal(t, "Tokyo Renamed", got.Name)
		require.Equal(t, FallbackModeNone, got.FallbackMode, "edge landing proxy fallback_mode must stay none")
		require.Nil(t, got.BackupProxyID, "edge landing proxy backup_proxy_id must stay nil")
		require.Equal(t, 0, repo.updateCalls, "atomic SQL transaction must update proxies directly without a second split-brain repo.Update call")
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("B5+M1: UpdateProxy rejects status transitions (active <-> inactive) and reactivating paused/revoked landing grants with 409", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			origStatus  string
			reqStatus   string
			grantStatus string
			dbProxyStat string
			hitsSQLTx   bool
		}{
			{name: "active -> inactive pause blocked", origStatus: StatusActive, reqStatus: "inactive", hitsSQLTx: false},
			{name: "inactive -> active reactivate blocked", origStatus: "inactive", reqStatus: StatusActive, hitsSQLTx: false},
			{name: "stale active read against concurrently paused grant blocked", origStatus: StatusActive, reqStatus: StatusActive, grantStatus: GrantStatusPaused, dbProxyStat: "inactive", hitsSQLTx: true},
			{name: "stale active read against concurrently revoked grant blocked", origStatus: StatusActive, reqStatus: StatusActive, grantStatus: GrantStatusRevoked, dbProxyStat: "inactive", hitsSQLTx: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				db, mock, err := sqlmock.New()
				require.NoError(t, err)
				defer func() { _ = db.Close() }()

				repo := &updatingProxyRepoStub{
					proxyRepoStub: &proxyRepoStub{},
					proxy: &Proxy{
						ID: 57, Name: "edge-landing-managed", Protocol: "https",
						Host: "node-9.edge.internal", Port: 443, Status: tc.origStatus, MaxAccounts: 2,
					},
				}
				svc := &adminServiceImpl{proxyRepo: repo, marketplace: &MarketplaceService{db: db}}

				mock.ExpectQuery(`SELECT COALESCE\(source_type, ''\), edge_node_id`).WithArgs(int64(57)).
					WillReturnRows(sqlmock.NewRows([]string{"source_type", "edge_node_id"}).AddRow(ProxySourceTypeEdgeLandingGrant, int64(9)))
				if tc.hitsSQLTx {
					mock.ExpectQuery(`SELECT id, node_id\s+FROM berth_landing_node_grants`).WithArgs(int64(57)).
						WillReturnRows(sqlmock.NewRows([]string{"id", "node_id"}).AddRow(int64(702), int64(9)))
					mock.ExpectBegin()
					mock.ExpectQuery(`SELECT id FROM berth_edge_nodes WHERE id = \$1 FOR UPDATE`).WithArgs(int64(9)).
						WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(int64(9)))
					mock.ExpectQuery(`SELECT status, expires_at, max_accounts, max_rpm, max_concurrency\s+FROM berth_landing_node_grants`).WithArgs(int64(702)).
						WillReturnRows(sqlmock.NewRows([]string{"status", "expires_at", "max_accounts", "max_rpm", "max_concurrency"}).
							AddRow(tc.grantStatus, nil, 2, 0, 0))
					mock.ExpectQuery(`SELECT status\s+FROM proxies\s+WHERE id = \$1 AND deleted_at IS NULL\s+FOR UPDATE`).WithArgs(int64(57)).
						WillReturnRows(sqlmock.NewRows([]string{"status"}).AddRow(tc.dbProxyStat))
					mock.ExpectRollback()
				}

				_, err = svc.UpdateProxy(context.Background(), 57, &UpdateProxyInput{Status: tc.reqStatus})
				require.Error(t, err)
				require.EqualValues(t, http.StatusConflict, infraerrors.Code(err))
				require.Equal(t, ErrLandingGrantStatusManaged.Reason, infraerrors.Reason(err))
				require.Contains(t, err.Error(), "平台落地节点授权")
				require.Equal(t, 0, repo.updateCalls)
				require.NoError(t, mock.ExpectationsWereMet())
			})
		}
	})

	t.Run("M3: UpdateProxy and SyncEdgeLandingGrantFromProxyUpdate reject max_accounts <= 0 with 400 Bad Request", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		repo := &updatingProxyRepoStub{
			proxyRepoStub: &proxyRepoStub{},
			proxy: &Proxy{
				ID: 58, Name: "edge-landing-cap", Protocol: "https",
				Host: "node-9.edge.internal", Port: 443, Status: StatusActive, MaxAccounts: 2,
			},
		}
		market := &MarketplaceService{db: db}
		svc := &adminServiceImpl{proxyRepo: repo, marketplace: market}

		mock.ExpectQuery(`SELECT COALESCE\(source_type, ''\), edge_node_id`).WithArgs(int64(58)).
			WillReturnRows(sqlmock.NewRows([]string{"source_type", "edge_node_id"}).AddRow(ProxySourceTypeEdgeLandingGrant, int64(9)))

		zero := 0
		_, err = svc.UpdateProxy(context.Background(), 58, &UpdateProxyInput{MaxAccounts: &zero})
		require.Error(t, err)
		require.EqualValues(t, http.StatusBadRequest, infraerrors.Code(err))
		require.Equal(t, 0, repo.updateCalls)

		handled, syncErr := market.SyncEdgeLandingGrantFromProxyUpdate(context.Background(), &Proxy{ID: 58, MaxAccounts: 0}, false, false, true, false, false)
		require.False(t, handled)
		require.Error(t, syncErr)
		require.EqualValues(t, http.StatusBadRequest, infraerrors.Code(syncErr))
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("sqlLandingGrantStore.RevokeGrant sets proxies.status='inactive' and CommitGrantUsageReceipt preserves zero AccountStatsCost", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()
		svc := NewBerthLandingGrantService(db)

		// RevokeGrant sets proxies.status = 'inactive'
		mock.ExpectBegin()
		mock.ExpectQuery(`SELECT node_id FROM berth_landing_node_grants`).WithArgs(int64(701)).
			WillReturnRows(sqlmock.NewRows([]string{"node_id"}).AddRow(int64(9)))
		mock.ExpectQuery(`SELECT reserved_bytes_month FROM berth_edge_nodes`).WithArgs(int64(9)).
			WillReturnRows(sqlmock.NewRows([]string{"reserved_bytes_month"}).AddRow(int64(1000)))
		mock.ExpectQuery(`SELECT proxy_id, reserved_bytes, notes`).WithArgs(int64(701)).
			WillReturnRows(sqlmock.NewRows([]string{"proxy_id", "reserved_bytes", "notes"}).AddRow(int64(56), int64(500), ""))
		mock.ExpectExec(`UPDATE berth_landing_node_grants\s+SET status = 'revoked'`).
			WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectExec(`UPDATE berth_edge_nodes\s+SET reserved_bytes_month`).
			WithArgs(int64(9), int64(500)).WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectExec(`UPDATE proxies SET status = 'inactive'`).
			WithArgs(int64(56)).WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectQuery(`UPDATE berth_edge_revocation_state`).
			WillReturnRows(sqlmock.NewRows([]string{"rev_seq"}).AddRow(int64(12)))
		mock.ExpectCommit()

		revSeq, err := svc.RevokeGrant(context.Background(), 701, "cleanup")
		require.NoError(t, err)
		require.Equal(t, int64(12), revSeq)

		// CommitGrantUsageReceipt preserves legitimate 0 AccountStatsCost when rate_multiplier == 0
		mock.ExpectBegin()
		mock.ExpectQuery(`SELECT id FROM berth_edge_nodes`).WithArgs(int64(9)).
			WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(int64(9)))
		mock.ExpectQuery(`SELECT node_id, reserved_bytes`).WithArgs(int64(701)).
			WillReturnRows(sqlmock.NewRows([]string{"node_id", "reserved_bytes"}).AddRow(int64(9), int64(1000)))
		mock.ExpectQuery(`INSERT INTO berth_landing_node_grant_usage`).
			WithArgs(
				"rcpt-zero-mult", int64(701), int64(9), nil, sql.NullInt64{Int64: 10, Valid: true},
				int64(100), int64(200), int64(300), 1, 10, 200,
				sql.NullInt64{}, sql.NullString{String: "gpt-5", Valid: true}, 10, 20, 0, 0,
				1.5, 1.5, sql.NullFloat64{Float64: 0, Valid: true}, sql.NullInt64{}, sqlmock.AnyArg(),
			).
			WillReturnRows(sqlmock.NewRows([]string{"id", "total_cost"}).AddRow(int64(1), 1.5))
		mock.ExpectExec(`UPDATE berth_edge_nodes`).WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectQuery(`UPDATE berth_landing_node_grants`).
			WillReturnRows(sqlmock.NewRows([]string{"max_bytes", "used_bytes", "reserved_bytes", "status"}).AddRow(int64(0), int64(300), int64(700), GrantStatusActive))
		mock.ExpectCommit()

		_, err = svc.CommitGrantUsageReceipt(context.Background(), edgeproto.UsageReceipt{
			ReceiptID:        "rcpt-zero-mult",
			GrantID:          701,
			NodeID:           9,
			AccountID:        10,
			IngressBytes:     100,
			EgressBytes:      200,
			RequestCount:     1,
			TTFTMs:           10,
			StatusCode:       200,
			Model:            "gpt-5",
			InputTokens:      10,
			OutputTokens:     20,
			TotalCost:        1.5,
			ActualCost:       1.5,
			AccountStatsCost: 0, // legitimate 0 for rate_multiplier==0
		})
		require.NoError(t, err)
		require.NoError(t, mock.ExpectationsWereMet())
	})
}

type stubGroupRepoForTrack3 struct {
	GroupRepository
	group       *Group
	updateCalls int
	deleteCalls int
}

func (s *stubGroupRepoForTrack3) GetByID(_ context.Context, id int64) (*Group, error) {
	cp := *s.group
	cp.ID = id
	return &cp, nil
}
func (s *stubGroupRepoForTrack3) GetByIDLite(ctx context.Context, id int64) (*Group, error) {
	return s.GetByID(ctx, id)
}
func (s *stubGroupRepoForTrack3) Update(_ context.Context, _ *Group) error {
	s.updateCalls++
	return nil
}
func (s *stubGroupRepoForTrack3) DeleteCascade(_ context.Context, _ int64) ([]int64, error) {
	s.deleteCalls++
	return nil, nil
}

// T3.6 — Managed private groups in berth_account_groups cannot be deleted, reparented, or copy-overwritten.
func TestTrack3_T36_ManagedPrivateAccountGroupProtected(t *testing.T) {
	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	defer func() { _ = db.Close() }()

	groupRepo := &stubGroupRepoForTrack3{
		group: &Group{ID: 31, Name: "priv-acct-26", Platform: PlatformAnthropic, Status: StatusActive, RateMultiplier: 1},
	}
	svc := &adminServiceImpl{
		groupRepo:   groupRepo,
		marketplace: &MarketplaceService{db: db},
	}

	// 1. DeleteGroup -> 409 Conflict
	mock.ExpectQuery(`SELECT EXISTS\(SELECT 1 FROM berth_account_groups WHERE group_id = \$1\)`).
		WithArgs(int64(31)).WillReturnRows(sqlmock.NewRows([]string{"exists"}).AddRow(true))
	err = svc.DeleteGroup(context.Background(), 31)
	require.ErrorIs(t, err, ErrManagedPrivateGroupProtected)
	require.EqualValues(t, http.StatusConflict, infraerrors.Code(err))

	// 2. DeleteGroupIfEmpty -> 409 Conflict
	mock.ExpectQuery(`SELECT EXISTS\(SELECT 1 FROM berth_account_groups WHERE group_id = \$1\)`).
		WithArgs(int64(31)).WillReturnRows(sqlmock.NewRows([]string{"exists"}).AddRow(true))
	err = svc.DeleteGroupIfEmpty(context.Background(), 31)
	require.ErrorIs(t, err, ErrManagedPrivateGroupProtected)

	// 3. UpdateGroup changing Platform -> 409 Conflict before repo.Update
	mock.ExpectQuery(`SELECT EXISTS\(SELECT 1 FROM berth_account_groups WHERE group_id = \$1\)`).
		WithArgs(int64(31)).WillReturnRows(sqlmock.NewRows([]string{"exists"}).AddRow(true))
	_, err = svc.UpdateGroup(context.Background(), 31, &UpdateGroupInput{Platform: PlatformOpenAI})
	require.ErrorIs(t, err, ErrManagedPrivateGroupProtected)

	// 4. UpdateGroup with CopyAccountsFromGroupIDs -> 409 Conflict before repo.Update
	mock.ExpectQuery(`SELECT EXISTS\(SELECT 1 FROM berth_account_groups WHERE group_id = \$1\)`).
		WithArgs(int64(31)).WillReturnRows(sqlmock.NewRows([]string{"exists"}).AddRow(true))
	_, err = svc.UpdateGroup(context.Background(), 31, &UpdateGroupInput{CopyAccountsFromGroupIDs: []int64{7}})
	require.ErrorIs(t, err, ErrManagedPrivateGroupProtected)

	require.Zero(t, groupRepo.updateCalls)
	require.Zero(t, groupRepo.deleteCalls)
	require.NoError(t, mock.ExpectationsWereMet())
}

// T3.7 — Deferred termination uses terminating_at as effective settlement time and
// only triggers Edge lease revocation on actual state transitions.
func TestTrack3_T37_DeferredTerminationEffectiveTimeAndTransitionOnlyRevoke(t *testing.T) {
	startsAt := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	terminatingAt := startsAt.Add(2 * time.Hour) // buyer clicked terminate at 50% of 4h window
	expiresAt := startsAt.Add(4 * time.Hour)     // order expiry
	settledNow := startsAt.Add(5 * time.Hour)    // in-flight request finished 1h AFTER expires_at!

	orderCols := []string{
		"id", "listing_id", "buyer_id", "seller_id", "title", "resource_type", "resource_id",
		"rental_mode", "duration_hours", "quota_limit_usd", "quota_used_usd", "quota_reserved_usd",
		"price_cents", "group_id", "rental_proxy_id", "starts_at", "expires_at", "terminating_at",
		"status", "completion_reason", "seller_earned_cents", "refund_cents", "settled_at",
		"created_at", "rent_commission_bps", "platform_commission_cents",
	}

	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	defer func() { _ = db.Close() }()
	svc := NewMarketplaceService(db)

	mock.ExpectBegin()
	mock.ExpectQuery("SELECT .+ FROM berth_marketplace_orders WHERE id=\\$1 FOR UPDATE").WithArgs(int64(88)).
		WillReturnRows(sqlmock.NewRows(orderCols).AddRow(
			int64(88), int64(10), int64(2), int64(1), "Hybrid Account", "account", int64(11),
			"hybrid", 4, 10.0, 2.0, 0.0,
			int64(1000), int64(90), nil, startsAt, expiresAt, terminatingAt,
			"active", MarketplaceCompletionBuyerTerminated, int64(0), int64(0), nil,
			startsAt, 0, int64(0),
		))
	mock.ExpectQuery("SELECT id,status,deleted_at FROM users WHERE id IN").WithArgs(int64(2), int64(1)).
		WillReturnRows(sqlmock.NewRows([]string{"id", "status", "deleted_at"}).
			AddRow(int64(1), "active", nil).
			AddRow(int64(2), "active", nil))
	mock.ExpectQuery("SELECT clock_timestamp\\(\\)").
		WillReturnRows(sqlmock.NewRows([]string{"now"}).AddRow(settledNow))
	mock.ExpectQuery("SELECT quota_used_usd::text,quota_limit_usd::text,terminating_at FROM berth_marketplace_orders").
		WithArgs(int64(88)).
		WillReturnRows(sqlmock.NewRows([]string{"quota_used_usd", "quota_limit_usd", "terminating_at"}).AddRow("2.00000000", "10.00000000", terminatingAt))
	mock.ExpectQuery("SELECT count\\(\\*\\) FROM berth_marketplace_quota_reservations").
		WithArgs(int64(88), settledNow).
		WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(0))

	// Effective time is terminatingAt (50% time, 20% quota -> max progress = 50% -> $5.00 earned, $5.00 refunded)!
	// NOT $10.00 earned / $0.00 refunded as if settledNow > expiresAt had been used!
	mock.ExpectExec(`UPDATE users SET balance=balance\+\$1::numeric/100,updated_at=clock_timestamp\(\) WHERE id=\$2`).
		WithArgs(int64(500), int64(1)).WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(`UPDATE users SET balance=balance\+\$1::numeric/100,updated_at=clock_timestamp\(\) WHERE id=\$2`).
		WithArgs(int64(500), int64(2)).WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(`INSERT INTO berth_marketplace_ledger\(order_id,user_id,kind,amount_cents\)`).
		WithArgs(int64(88), int64(1), int64(500), int64(2), int64(500)).
		WillReturnResult(sqlmock.NewResult(0, 2))
	mock.ExpectExec(`UPDATE berth_marketplace_quota_reservations SET status='expired'`).
		WithArgs(int64(88)).WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectExec(`UPDATE berth_marketplace_orders SET status=\$2,completion_reason=\$3,seller_earned_cents=\$4,refund_cents=\$5,settled_at=\$6,platform_commission_cents=\$7,quota_reserved_usd=0 WHERE id=\$1`).
		WithArgs(int64(88), "terminated", MarketplaceCompletionBuyerTerminated, int64(500), int64(500), settledNow, int64(0)).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectCommit()

	ord, err := svc.settleOrder(context.Background(), 88, 0, false, true)
	require.NoError(t, err)
	require.Equal(t, "terminated", ord.Status)
	require.NotNil(t, ord.CompletionReason)
	require.Equal(t, MarketplaceCompletionBuyerTerminated, *ord.CompletionReason)
	require.Equal(t, int64(500), ord.SellerEarnedCents, "must settle using terminating_at (50%), not settledNow (>100%)")
	require.Equal(t, int64(500), ord.RefundCents)
	require.NoError(t, mock.ExpectationsWereMet())

	// M4: Idempotent replay of already-terminal order retries Edge lease revocation
	// when buyer has NO newer active order for (buyer_id, group_id), and skips revocation
	// when buyer HAS a newer active order B (never revoking B's leases).
	revokedCalls := 0
	prevLeaseSvc := getDefaultEdgeLeaseService()
	stubStore := &track3RevokeCountingLeaseStore{MemoryEdgeLeaseStore: NewMemoryEdgeLeaseStore(nil), count: &revokedCalls}
	pub, priv, _ := ed25519.GenerateKey(nil)
	RegisterDefaultEdgeLeaseService(NewBerthEdgeLeaseServiceWithStore(stubStore, NewBerthZoneServiceWithStore(NewMemoryZoneStore(false)), nil, pub, priv, "k"))
	t.Cleanup(func() { RegisterDefaultEdgeLeaseService(prevLeaseSvc) })

	// Case 1: NO newer active order -> retries RevokeActiveEdgeLeasesForUserGroup to heal transient failure.
	mock.ExpectBegin()
	mock.ExpectQuery("SELECT .+ FROM berth_marketplace_orders WHERE id=\\$1 FOR UPDATE").WithArgs(int64(88)).
		WillReturnRows(sqlmock.NewRows(orderCols).AddRow(
			int64(88), int64(10), int64(2), int64(1), "Hybrid Account", "account", int64(11),
			"hybrid", 4, 10.0, 2.0, 0.0,
			int64(1000), int64(90), nil, startsAt, expiresAt, terminatingAt,
			"terminated", MarketplaceCompletionBuyerTerminated, int64(500), int64(500), settledNow,
			startsAt, 0, int64(0),
		))
	mock.ExpectQuery(`SELECT NOT EXISTS\(\s*SELECT 1 FROM berth_marketplace_orders`).WithArgs(int64(2), int64(90)).
		WillReturnRows(sqlmock.NewRows([]string{"not_exists"}).AddRow(true))
	mock.ExpectRollback()

	replayed, err := svc.Terminate(context.Background(), 2, false, 88)
	require.NoError(t, err)
	require.Equal(t, "terminated", replayed.Status)
	require.Equal(t, 1, revokedCalls, "replay with no newer active order must idempotently retry Edge lease revocation")

	// Case 2: Newer active order B exists for (buyer_id, group_id) -> NEVER revoke B's leases!
	mock.ExpectBegin()
	mock.ExpectQuery("SELECT .+ FROM berth_marketplace_orders WHERE id=\\$1 FOR UPDATE").WithArgs(int64(88)).
		WillReturnRows(sqlmock.NewRows(orderCols).AddRow(
			int64(88), int64(10), int64(2), int64(1), "Hybrid Account", "account", int64(11),
			"hybrid", 4, 10.0, 2.0, 0.0,
			int64(1000), int64(90), nil, startsAt, expiresAt, terminatingAt,
			"terminated", MarketplaceCompletionBuyerTerminated, int64(500), int64(500), settledNow,
			startsAt, 0, int64(0),
		))
	mock.ExpectQuery(`SELECT NOT EXISTS\(\s*SELECT 1 FROM berth_marketplace_orders`).WithArgs(int64(2), int64(90)).
		WillReturnRows(sqlmock.NewRows([]string{"not_exists"}).AddRow(false))
	mock.ExpectRollback()

	replayed, err = svc.Terminate(context.Background(), 2, false, 88)
	require.NoError(t, err)
	require.Equal(t, "terminated", replayed.Status)
	require.Equal(t, 1, revokedCalls, "replay when newer active order B exists must NOT revoke B's leases")
	require.NoError(t, mock.ExpectationsWereMet())
}

type track3RevokeCountingLeaseStore struct {
	*MemoryEdgeLeaseStore
	count *int
}

func (s *track3RevokeCountingLeaseStore) ResolveAuthorizedAccountForLease(context.Context, int64, int64, string, []string) (int64, error) {
	return 0, nil
}
func (s *track3RevokeCountingLeaseStore) VerifyAccountAccessForLease(context.Context, int64, int64, int64) (bool, error) {
	return true, nil
}
func (s *track3RevokeCountingLeaseStore) ResolveActiveGrantForProxy(context.Context, int64) (int64, error) {
	return 0, nil
}
func (s *track3RevokeCountingLeaseStore) RevokeUserGroupLeases(_ context.Context, _, _ int64, _ time.Time) (int, int64, error) {
	*s.count++
	return 1, 2, nil
}

// T3.8 — Expired rental clones excluded from family capacity + concurrent sibling bindings serialized on root proxy.
func TestTrack3_T38_ExpiredCloneCapacityExcludedAndRootLockSerialized(t *testing.T) {
	t.Run("PhysicalProxyFamilyCapacity query excludes inactive/expired rental clones", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()
		market := NewMarketplaceService(db)

		mock.ExpectQuery(`SELECT COALESCE\(p\.source_proxy_id, p\.id\)`).WithArgs(int64(55)).
			WillReturnRows(sqlmock.NewRows([]string{"root_id", "root_max"}).AddRow(int64(10), 2))
		mock.ExpectQuery(`p\.status = 'active'[\s\S]*o\.rental_proxy_id = p\.id[\s\S]*o\.status = 'active'`).
			WithArgs(int64(10)).
			WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(int64(1)))

		cnt, rootMax, err := market.PhysicalProxyFamilyCapacity(context.Background(), 55)
		require.NoError(t, err)
		require.Equal(t, int64(1), cnt)
		require.Equal(t, 2, rootMax)
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("withProxyCapacityLockTx serializes concurrent bindings on sibling clones sharing physical root", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()
		mock.MatchExpectationsInOrder(false)
		// Both clone 55 and clone 56 map to physical root proxy 10.
		mock.ExpectQuery(`SELECT COALESCE\(source_proxy_id, id\)`).WithArgs(int64(55)).
			WillReturnRows(sqlmock.NewRows([]string{"root_id"}).AddRow(int64(10)))
		mock.ExpectQuery(`SELECT COALESCE\(source_proxy_id, id\)`).WithArgs(int64(56)).
			WillReturnRows(sqlmock.NewRows([]string{"root_id"}).AddRow(int64(10)))

		svc := &adminServiceImpl{marketplace: NewMarketplaceService(db)}
		var inFlight atomic.Int32
		var maxConcurrent atomic.Int32
		var wg sync.WaitGroup
		for _, pid := range []int64{55, 56} {
			proxyID := pid
			wg.Add(1)
			go func() {
				defer wg.Done()
				err := svc.withProxyCapacityLockTx(context.Background(), &proxyID, func(context.Context) error {
					cur := inFlight.Add(1)
					for {
						prev := maxConcurrent.Load()
						if cur <= prev || maxConcurrent.CompareAndSwap(prev, cur) {
							break
						}
					}
					time.Sleep(15 * time.Millisecond)
					inFlight.Add(-1)
					return nil
				})
				require.NoError(t, err)
			}()
		}
		wg.Wait()
		require.Equal(t, int32(1), maxConcurrent.Load(), "sibling rental clones sharing root proxy must serialize")
		require.NoError(t, mock.ExpectationsWereMet())
	})
}

// T3.9 — Grant expiry releases reserved_bytes on both paths + periodic sweep + prevents duplicate active landing proxies.
func TestTrack3_T39_GrantExpiryBandwidthReleaseAndNoDuplicateProxies(t *testing.T) {
	ctx := context.Background()

	t.Run("MemoryLandingGrantStore releases reserved_bytes on Reserve/Refresh expiry and ExpireDueGrants", func(t *testing.T) {
		revSeq := int64(1)
		zoneStore := NewMemoryZoneStore(true)
		zoneSvc := NewBerthZoneServiceWithStore(zoneStore)
		grantStore := NewMemoryLandingGrantStore(zoneStore, &revSeq)
		grantStore.SetEnforceUniqueActive(true)
		grantSvc := NewBerthLandingGrantServiceWithStore(grantStore)

		zones, _ := zoneSvc.ListZones(ctx)
		node, err := zoneSvc.CreateNode(ctx, EdgeNode{
			Name: "land-t39", ZoneID: zones[0].ID, Roles: []string{EdgeRoleLanding},
			Status: EdgeNodeStatusActive, MaxBytesMonth: 10000,
		})
		require.NoError(t, err)

		now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
		exp := now.Add(5 * time.Minute)
		g1, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{
			NodeID: node.ID, GranteeUserID: 10, MaxBytes: 5000, ExpiresAt: &exp,
		})
		require.NoError(t, err)
		g2, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{
			NodeID: node.ID, GranteeUserID: 11, MaxBytes: 5000, ExpiresAt: &exp,
		})
		require.NoError(t, err)
		g3, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{
			NodeID: node.ID, GranteeUserID: 12, MaxBytes: 5000, ExpiresAt: &exp,
		})
		require.NoError(t, err)

		_, err = grantSvc.ReserveGrantByteSlice(ctx, g1.ID, node.ID, 1000, now)
		require.NoError(t, err)
		_, err = grantSvc.ReserveGrantByteSlice(ctx, g2.ID, node.ID, 1500, now)
		require.NoError(t, err)
		_, err = grantSvc.ReserveGrantByteSlice(ctx, g3.ID, node.ID, 2000, now)
		require.NoError(t, err)

		nMid, _ := zoneSvc.GetNode(ctx, node.ID)
		require.Equal(t, int64(4500), nMid.ReservedBytesMonth)

		afterExp := exp.Add(time.Second)

		// Path 1: ReserveGrantByteSlice expires g1 and releases 1000B.
		_, err = grantSvc.ReserveGrantByteSlice(ctx, g1.ID, node.ID, 500, afterExp)
		require.ErrorIs(t, err, ErrLandingGrantExpired)
		n1, _ := zoneSvc.GetNode(ctx, node.ID)
		require.Equal(t, int64(3500), n1.ReservedBytesMonth)

		// Path 2: RefreshGrantExpiry expires g2 and releases 1500B.
		_, err = grantSvc.RefreshGrantExpiry(ctx, g2.ID, node.ID, afterExp)
		require.ErrorIs(t, err, ErrLandingGrantExpired)
		n2, _ := zoneSvc.GetNode(ctx, node.ID)
		require.Equal(t, int64(2000), n2.ReservedBytesMonth)

		// Path 3: Periodic ExpireDueGrants sweeps idle expired g3 and releases final 2000B.
		swept, err := grantSvc.ExpireDueGrants(ctx, afterExp)
		require.NoError(t, err)
		require.Equal(t, 1, swept)
		n3, _ := zoneSvc.GetNode(ctx, node.ID)
		require.Equal(t, int64(0), n3.ReservedBytesMonth)
		for _, p := range grantStore.Proxies() {
			require.Equal(t, "inactive", p.Status)
		}
	})

	t.Run("Duplicate direct grant rejected and pending application superseded so ApproveGrant cannot create duplicate proxy", func(t *testing.T) {
		revSeq := int64(1)
		zoneStore := NewMemoryZoneStore(true)
		zoneSvc := NewBerthZoneServiceWithStore(zoneStore)
		grantStore := NewMemoryLandingGrantStore(zoneStore, &revSeq)
		grantStore.SetEnforceUniqueActive(true)
		grantSvc := NewBerthLandingGrantServiceWithStore(grantStore)

		zones, _ := zoneSvc.ListZones(ctx)
		node, err := zoneSvc.CreateNode(ctx, EdgeNode{
			Name: "land-dedup", ZoneID: zones[0].ID, Roles: []string{EdgeRoleLanding}, Status: EdgeNodeStatusActive,
		})
		require.NoError(t, err)

		// User 42 submits pending application first.
		app, err := grantSvc.ApplyForLandingNode(ctx, ApplyLandingGrantInput{
			NodeID: node.ID, GranteeUserID: 42, RequestReason: "need US IP",
		})
		require.NoError(t, err)
		require.Equal(t, GrantStatusPending, app.Status)

		// Admin creates direct grant -> succeeds AND auto-supersedes pending application!
		direct, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{
			NodeID: node.ID, GranteeUserID: 42, GrantedByAdminID: 1,
		})
		require.NoError(t, err)
		require.Equal(t, GrantStatusActive, direct.Status)

		// Second direct grant for same (user=42, node) -> 409 Conflict!
		_, err = grantSvc.CreateGrant(ctx, CreateLandingGrantInput{
			NodeID: node.ID, GranteeUserID: 42, GrantedByAdminID: 1,
		})
		require.ErrorIs(t, err, ErrLandingGrantActiveExists)
		require.EqualValues(t, http.StatusConflict, infraerrors.Code(err))

		// Old pending application was auto-rejected, so ApproveGrant cannot materialize a duplicate proxy!
		gotApp, err := grantSvc.GetGrant(ctx, app.ID)
		require.NoError(t, err)
		require.Equal(t, GrantStatusRejected, gotApp.Status)
		_, err = grantSvc.ApproveGrant(ctx, ApproveLandingGrantInput{GrantID: app.ID, AdminID: 1})
		require.ErrorIs(t, err, ErrLandingGrantNotPending)

		// Even if a second pending app exists somehow while active grant exists, ApproveGrant rejects it with ErrLandingGrantActiveExists!
		app2, err := grantSvc.ApplyForLandingNode(ctx, ApplyLandingGrantInput{
			NodeID: node.ID, GranteeUserID: 42, RequestReason: "duplicate try",
		})
		require.NoError(t, err)
		_, err = grantSvc.ApproveGrant(ctx, ApproveLandingGrantInput{GrantID: app2.ID, AdminID: 1})
		require.ErrorIs(t, err, ErrLandingGrantActiveExists)
		require.Len(t, grantStore.Proxies(), 1, "must materialize strictly ONE proxy")
	})

	t.Run("sqlLandingGrantStore.ExpireDueGrants follows node-before-grant lock order and releases reserved_bytes for active and paused grants", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()
		svc := NewBerthLandingGrantService(db)
		now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

		mock.ExpectQuery(`SELECT DISTINCT node_id\s+FROM berth_landing_node_grants\s+WHERE status IN \('active', 'paused'\)`).WithArgs(now).
			WillReturnRows(sqlmock.NewRows([]string{"node_id"}).AddRow(int64(9)))
		mock.ExpectBegin()
		mock.ExpectQuery(`SELECT id FROM berth_edge_nodes WHERE id = \$1 FOR UPDATE`).WithArgs(int64(9)).
			WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(int64(9)))
		mock.ExpectQuery(`SELECT id, proxy_id, reserved_bytes\s+FROM berth_landing_node_grants\s+WHERE node_id = \$1 AND status IN \('active', 'paused'\)`).WithArgs(int64(9), now).
			WillReturnRows(sqlmock.NewRows([]string{"id", "proxy_id", "reserved_bytes"}).
				AddRow(int64(701), int64(56), int64(4096)).
				AddRow(int64(702), int64(57), int64(2048)))
		mock.ExpectExec(`UPDATE berth_landing_node_grants\s+SET status = 'expired', reserved_bytes = 0`).
			WithArgs(pq.Array([]int64{701, 702})).WillReturnResult(sqlmock.NewResult(0, 2))
		mock.ExpectExec(`UPDATE berth_edge_nodes\s+SET reserved_bytes_month = GREATEST`).
			WithArgs(int64(9), int64(6144)).WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectExec(`UPDATE proxies\s+SET status = 'inactive'`).
			WithArgs(pq.Array([]int64{56, 57})).WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectExec(`UPDATE berth_edge_revocation_state\s+SET rev_seq = rev_seq \+ 1`).
			WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectCommit()

		n, err := svc.ExpireDueGrants(ctx, now)
		require.NoError(t, err)
		require.Equal(t, 2, n)

		// M2: RefreshGrantExpiry also expires an expired paused grant and releases its reserved_bytes.
		mock.ExpectBegin()
		mock.ExpectQuery(`SELECT status, max_bytes_month, used_bytes_month, reserved_bytes_month\s+FROM berth_edge_nodes`).
			WithArgs(int64(9)).
			WillReturnRows(sqlmock.NewRows([]string{"status", "max_bytes_month", "used_bytes_month", "reserved_bytes_month"}).
				AddRow(EdgeNodeStatusActive, int64(10000), int64(0), int64(2048)))
		mock.ExpectQuery(`SELECT node_id, status, expires_at, max_bytes, used_bytes, reserved_bytes\s+FROM berth_landing_node_grants`).
			WithArgs(int64(702)).
			WillReturnRows(sqlmock.NewRows([]string{"node_id", "status", "expires_at", "max_bytes", "used_bytes", "reserved_bytes"}).
				AddRow(int64(9), GrantStatusPaused, now.Add(-time.Minute), int64(5000), int64(0), int64(2048)))
		mock.ExpectExec(`UPDATE berth_landing_node_grants SET status = 'expired', reserved_bytes = 0`).
			WithArgs(int64(702)).WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectExec(`UPDATE berth_edge_nodes SET reserved_bytes_month = GREATEST`).
			WithArgs(int64(9), int64(2048)).WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectExec(`UPDATE proxies SET status = 'inactive'`).
			WithArgs(int64(702)).WillReturnResult(sqlmock.NewResult(0, 0))
		mock.ExpectExec(`UPDATE berth_edge_revocation_state SET rev_seq = rev_seq \+ 1`).
			WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectCommit()

		_, err = svc.RefreshGrantExpiry(ctx, 702, 9, now)
		require.ErrorIs(t, err, ErrLandingGrantExpired)
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("M2: MemoryLandingGrantStore expires paused grants and releases reserved_bytes", func(t *testing.T) {
		revSeq := int64(1)
		zoneStore := NewMemoryZoneStore(true)
		zoneSvc := NewBerthZoneServiceWithStore(zoneStore)
		grantStore := NewMemoryLandingGrantStore(zoneStore, &revSeq)
		grantSvc := NewBerthLandingGrantServiceWithStore(grantStore)

		zones, _ := zoneSvc.ListZones(ctx)
		node, err := zoneSvc.CreateNode(ctx, EdgeNode{
			Name: "land-m2-paused", ZoneID: zones[0].ID, Roles: []string{EdgeRoleLanding},
			Status: EdgeNodeStatusActive, MaxBytesMonth: 10000,
		})
		require.NoError(t, err)

		now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
		exp := now.Add(5 * time.Minute)
		g1, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{
			NodeID: node.ID, GranteeUserID: 21, MaxBytes: 5000, ExpiresAt: &exp,
		})
		require.NoError(t, err)
		g2, err := grantSvc.CreateGrant(ctx, CreateLandingGrantInput{
			NodeID: node.ID, GranteeUserID: 22, MaxBytes: 5000, ExpiresAt: &exp,
		})
		require.NoError(t, err)

		_, err = grantSvc.ReserveGrantByteSlice(ctx, g1.ID, node.ID, 1200, now)
		require.NoError(t, err)
		_, err = grantSvc.ReserveGrantByteSlice(ctx, g2.ID, node.ID, 800, now)
		require.NoError(t, err)

		// Simulate paused state on both grants.
		grantStore.mu.Lock()
		grantStore.grants[g1.ID].Status = GrantStatusPaused
		grantStore.grants[g2.ID].Status = GrantStatusPaused
		grantStore.mu.Unlock()

		afterExp := exp.Add(time.Second)
		_, err = grantSvc.RefreshGrantExpiry(ctx, g1.ID, node.ID, afterExp)
		require.ErrorIs(t, err, ErrLandingGrantExpired)
		n1, _ := zoneSvc.GetNode(ctx, node.ID)
		require.Equal(t, int64(800), n1.ReservedBytesMonth)

		swept, err := grantSvc.ExpireDueGrants(ctx, afterExp)
		require.NoError(t, err)
		require.Equal(t, 1, swept)
		n2, _ := zoneSvc.GetNode(ctx, node.ID)
		require.Equal(t, int64(0), n2.ReservedBytesMonth)
	})
}

// T3.10 — SetListingStatus removed-terminal guard + PG 23505 -> 409 + expected_price_cents guard.
func TestTrack3_T310_ListingRemovedTerminalAndExpectedPriceGuard(t *testing.T) {
	t.Run("SetListingStatus forbids exiting removed and maps PG 23505 to ErrMarketplaceConflict", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()
		svc := NewMarketplaceService(db)

		// Removed listing cannot transition back to active (WHERE status<>'removed' matches 0 rows -> NotFound).
		mock.ExpectBegin()
		mock.ExpectQuery(`UPDATE berth_marketplace_listings SET status=\$1[\s\S]*AND status<>'removed'`).
			WithArgs("active", int64(10), false, int64(1)).
			WillReturnError(sql.ErrNoRows)
		mock.ExpectRollback()
		_, err = svc.SetListingStatus(context.Background(), 1, false, 10, "active")
		require.ErrorIs(t, err, ErrMarketplaceNotFound)

		// PG 23505 on re-activating duplicate active listing maps to ErrMarketplaceConflict (409).
		mock.ExpectBegin()
		mock.ExpectQuery(`UPDATE berth_marketplace_listings SET status=\$1[\s\S]*AND status<>'removed'`).
			WithArgs("active", int64(11), false, int64(1)).
			WillReturnError(&pq.Error{Code: "23505"})
		mock.ExpectRollback()
		_, err = svc.SetListingStatus(context.Background(), 1, false, 11, "active")
		require.ErrorIs(t, err, ErrMarketplaceConflict)
		require.EqualValues(t, http.StatusConflict, infraerrors.Code(err))
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("CheckoutWithExpectedPrice rejects stale price_cents with ErrMarketplaceConflict", func(t *testing.T) {
		now := time.Now()
		listingCols := []string{
			"id", "resource_type", "resource_id", "seller_id", "title", "description",
			"rental_mode", "duration_hours", "quota_limit_usd", "price_cents", "capacity",
			"visibility", "target_buyer_id", "declined_at", "status", "admin_suspended",
			"created_at", "updated_at", "usage_rate_multiplier", "email", "username", "active_rentals",
		}
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()
		svc := NewMarketplaceService(db)

		mock.ExpectBegin()
		mock.ExpectExec("SELECT pg_advisory_xact_lock").WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectQuery("SELECT .+ FROM berth_marketplace_orders WHERE buyer_id=\\$1 AND idempotency_key=\\$2").
			WithArgs(int64(2), "idem-price-check").WillReturnError(sql.ErrNoRows)
		mock.ExpectQuery("SELECT resource_type,resource_id FROM berth_marketplace_listings").
			WithArgs(int64(10)).WillReturnRows(sqlmock.NewRows([]string{"resource_type", "resource_id"}).AddRow("account", int64(11)))
		mock.ExpectQuery("SELECT COALESCE\\(\\(SELECT user_id FROM account_stewards").
			WithArgs(int64(11)).WillReturnRows(sqlmock.NewRows([]string{"owner"}).AddRow(int64(1)))
		mock.ExpectQuery("SELECT .+ FROM berth_marketplace_listings l WHERE id=\\$1 FOR UPDATE OF l").
			WithArgs(int64(10)).WillReturnRows(sqlmock.NewRows(listingCols).AddRow(
			int64(10), "account", int64(11), int64(1), "Price Changed Account", "",
			"duration", 24, nil, int64(2000), 2,
			"public", nil, nil, "active", false,
			now, now, 1.0, "", "", 0,
		))
		mock.ExpectRollback()

		stalePrice := int64(1250)
		_, err = svc.CheckoutWithExpectedPrice(context.Background(), 2, 10, "idem-price-check", &stalePrice)
		require.ErrorIs(t, err, ErrMarketplaceConflict)
		require.EqualValues(t, http.StatusConflict, infraerrors.Code(err))
		require.NoError(t, mock.ExpectationsWereMet())
	})
}

type b1AccountRepoStub struct {
	AccountRepository
	accounts       map[int64]*Account
	nextID         int64
	events         *[]string
	proxyIDAfterFn func(id int64) *int64
}

func (r *b1AccountRepoStub) Create(ctx context.Context, account *Account) error {
	if dbent.TxFromContext(ctx) != nil {
		*r.events = append(*r.events, "repo.Create(in_tx)")
	} else {
		*r.events = append(*r.events, "repo.Create(no_tx)")
	}
	r.nextID++
	account.ID = r.nextID
	cp := *account
	r.accounts[account.ID] = &cp
	return nil
}

func (r *b1AccountRepoStub) CreateWithAccountGroups(ctx context.Context, account *Account, _ []AccountGroup) error {
	if dbent.TxFromContext(ctx) != nil {
		*r.events = append(*r.events, "repo.CreateWithAccountGroups(in_tx)")
	} else {
		*r.events = append(*r.events, "repo.CreateWithAccountGroups(no_tx)")
	}
	r.nextID++
	account.ID = r.nextID
	cp := *account
	r.accounts[account.ID] = &cp
	return nil
}

func (r *b1AccountRepoStub) GetByID(_ context.Context, id int64) (*Account, error) {
	if a, ok := r.accounts[id]; ok {
		cp := *a
		return &cp, nil
	}
	return nil, ErrAccountNotFound
}

func (r *b1AccountRepoStub) GetByIDs(_ context.Context, ids []int64) ([]*Account, error) {
	out := make([]*Account, 0, len(ids))
	for _, id := range ids {
		if a, ok := r.accounts[id]; ok {
			cp := *a
			out = append(out, &cp)
		}
	}
	return out, nil
}

func (r *b1AccountRepoStub) ListShadowsByParent(_ context.Context, _ int64) ([]*Account, error) {
	return nil, nil
}

func (r *b1AccountRepoStub) Update(_ context.Context, account *Account) error {
	*r.events = append(*r.events, "repo.Update")
	cp := *account
	r.accounts[account.ID] = &cp
	return nil
}

func (r *b1AccountRepoStub) BulkUpdate(_ context.Context, ids []int64, updates AccountBulkUpdate) (int64, error) {
	*r.events = append(*r.events, "repo.BulkUpdate")
	for _, id := range ids {
		if a, ok := r.accounts[id]; ok && updates.ProxyID != nil {
			pid := *updates.ProxyID
			a.ProxyID = &pid
		}
	}
	return int64(len(ids)), nil
}

func (r *b1AccountRepoStub) RevertProxyFallback(_ context.Context, id int64) error {
	*r.events = append(*r.events, "repo.RevertProxyFallback")
	if a, ok := r.accounts[id]; ok {
		a.ProxyID = a.ProxyFallbackOriginID
		a.ProxyFallbackOriginID = nil
	}
	return nil
}

func (r *b1AccountRepoStub) BindGroups(_ context.Context, _ int64, _ []int64) error {
	return nil
}

func (r *b1AccountRepoStub) FindByExtraField(_ context.Context, _ string, _ any) ([]Account, error) {
	return nil, nil
}

// B1 — Verify ensureAccountCage / rebindAccountCage execute strictly AFTER
// withProxyCapacityLockTx commits (never inside an open Ent tx holding accounts lock).
func TestReviewB1_AccountCageRunsOutsideProxyCapacityTx(t *testing.T) {
	now := time.Now().UTC()
	checkedAt := now
	proxy1 := &Proxy{
		ID: 10, Name: "p1", Protocol: "http", Host: "1.2.3.4", Port: 8080, Status: StatusActive,
		ExitIP: "1.2.3.4", ExitTimezone: "UTC", ExitCheckedAt: &checkedAt, MaxAccounts: 10,
	}
	proxy2 := &Proxy{
		ID: 20, Name: "p2", Protocol: "http", Host: "5.6.7.8", Port: 8080, Status: StatusActive,
		ExitIP: "5.6.7.8", ExitTimezone: "UTC", ExitCheckedAt: &checkedAt, MaxAccounts: 10,
	}

	newProxyRepo := func() *b1ProxyRepoStub {
		return &b1ProxyRepoStub{proxies: map[int64]*Proxy{10: proxy1, 20: proxy2}}
	}

	t.Run("CreateAccount runs ensureAccountCage after withProxyCapacityLockTx", func(t *testing.T) {
		cageDB, cageMock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = cageDB.Close() }()

		// Expect cage query strictly after repo.Create; simulate existing cage so EnsureCageForAccount returns cleanly.
		var events []string
		cageMock.ExpectQuery(`FROM account_cages`).WithArgs(int64(101)).
			WillReturnError(errors.New("cage-invoked-after-commit"))

		p1 := int64(10)
		acctRepo := &b1AccountRepoStub{accounts: map[int64]*Account{}, nextID: 100, events: &events}
		svc := &adminServiceImpl{
			accountRepo: acctRepo,
			proxyRepo:   newProxyRepo(),
			accountCage: &BerthAccountCageService{db: cageDB},
		}
		acc, err := svc.CreateAccount(context.Background(), &CreateAccountInput{
			Name:                 "b1-create",
			Platform:             PlatformAnthropic,
			Type:                 AccountTypeAPIKey,
			Credentials:          map[string]any{"api_key": "sk-test"},
			ProxyID:              &p1,
			Concurrency:          2,
			SkipDefaultGroupBind: true,
		})
		require.NoError(t, err)
		require.Equal(t, int64(101), acc.ID)
		require.Equal(t, []string{"repo.Create(no_tx)"}, events)
		require.NoError(t, cageMock.ExpectationsWereMet(), "ensureAccountCage must execute after CreateAccount tx")
	})

	t.Run("DuplicateAccount runs ensureAccountCage after withProxyCapacityLockTx", func(t *testing.T) {
		cageDB, cageMock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = cageDB.Close() }()

		p1 := int64(10)
		var events []string
		acctRepo := &b1AccountRepoStub{
			accounts: map[int64]*Account{
				150: {
					ID: 150, Name: "b1-src", Platform: PlatformAnthropic, Type: AccountTypeAPIKey, Status: StatusActive,
					Credentials: map[string]any{"api_key": "sk-test"}, ProxyID: &p1, Concurrency: 2,
				},
			},
			nextID: 150,
			events: &events,
		}
		cageMock.ExpectQuery(`FROM account_cages`).WithArgs(int64(151)).
			WillReturnError(errors.New("cage-after-duplicate"))

		svc := &adminServiceImpl{
			accountRepo:          acctRepo,
			accountDuplicateRepo: acctRepo,
			proxyRepo:            newProxyRepo(),
			accountCage:          &BerthAccountCageService{db: cageDB},
		}
		dup, err := svc.DuplicateAccount(context.Background(), 150, "admin", "dup-op-b1")
		require.NoError(t, err)
		require.Equal(t, int64(151), dup.ID)
		require.Equal(t, []string{"repo.CreateWithAccountGroups(no_tx)"}, events)
		require.NoError(t, cageMock.ExpectationsWereMet(), "ensureAccountCage must execute after DuplicateAccount tx")
	})

	t.Run("UpdateAccount, BulkUpdateAccounts, and RevertAccountProxyFallback run rebindAccountCage after withProxyCapacityLockTx", func(t *testing.T) {
		cageDB, cageMock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = cageDB.Close() }()

		p1 := int64(10)
		p2 := int64(20)
		var events []string
		acctRepo := &b1AccountRepoStub{
			accounts: map[int64]*Account{
				201: {
					ID: 201, Name: "b1-upd", Platform: PlatformAnthropic, Type: AccountTypeAPIKey, Status: StatusActive,
					Credentials: map[string]any{"api_key": "sk-test"}, ProxyID: &p1, Concurrency: 2,
				},
			},
			nextID: 201,
			events: &events,
		}
		svc := &adminServiceImpl{
			accountRepo: acctRepo,
			proxyRepo:   newProxyRepo(),
			accountCage: &BerthAccountCageService{db: cageDB},
		}

		// 1. UpdateAccount: rebindAccountCage runs AFTER repo.Update
		cageMock.ExpectQuery(`FROM account_cages`).WithArgs(int64(201)).WillReturnError(errors.New("cage-after-update"))
		_, err = svc.UpdateAccount(context.Background(), 201, &UpdateAccountInput{ProxyID: &p2})
		require.ErrorContains(t, err, "cage-after-update")
		require.Equal(t, []string{"repo.Update"}, events)

		// 2. BulkUpdateAccounts: rebindAccountCage runs AFTER repo.BulkUpdate
		cageMock.ExpectQuery(`FROM account_cages`).WithArgs(int64(201)).WillReturnError(errors.New("cage-after-bulk"))
		_, err = svc.BulkUpdateAccounts(context.Background(), &BulkUpdateAccountsInput{AccountIDs: []int64{201}, ProxyID: &p1})
		require.ErrorContains(t, err, "cage-after-bulk")
		require.Equal(t, []string{"repo.Update", "repo.BulkUpdate"}, events)

		// 3. RevertAccountProxyFallback: rebindAccountCage runs AFTER repo.RevertProxyFallback
		acctRepo.accounts[201].ProxyID = &p1
		acctRepo.accounts[201].ProxyFallbackOriginID = &p2
		cageMock.ExpectQuery(`FROM account_cages`).WithArgs(int64(201)).WillReturnError(errors.New("cage-after-revert"))
		err = svc.RevertAccountProxyFallback(context.Background(), 201)
		require.ErrorContains(t, err, "cage-after-revert")
		require.Equal(t, []string{"repo.Update", "repo.BulkUpdate", "repo.RevertProxyFallback"}, events)
		require.NoError(t, cageMock.ExpectationsWereMet())
	})
}

type b1ProxyRepoStub struct {
	ProxyRepository
	proxies map[int64]*Proxy
}

func (r *b1ProxyRepoStub) GetByID(_ context.Context, id int64) (*Proxy, error) {
	if p, ok := r.proxies[id]; ok {
		cp := *p
		return &cp, nil
	}
	return nil, ErrProxyNotFound
}

func (r *b1ProxyRepoStub) CountAccountsByProxyID(_ context.Context, _ int64) (int64, error) {
	return 0, nil
}
