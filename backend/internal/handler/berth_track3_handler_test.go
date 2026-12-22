//go:build unit

package handler

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jk-zhang-meta/berth/internal/server/middleware"
	"github.com/jk-zhang-meta/berth/internal/service"
	"github.com/stretchr/testify/require"
)

func TestTrack3_T31_WrapUsageRecordTaskContextAndMandatoryRouting(t *testing.T) {
	t.Run("wrapUsageRecordTaskContext marks billing enqueued synchronously and releases on abandon", func(t *testing.T) {
		var released atomic.Int32
		parent := context.Background()
		parent = service.WithMarketplaceUsageRequest(parent)

		// Attach a real reservation handle via test helper.
		handle := service.NewMarketplaceQuotaReservationHandleForTest(func() { released.Add(1) })
		parent = service.WithMarketplaceQuotaReservation(parent, handle)

		taskCtx, abandon := wrapUsageRecordTaskContext(parent, func(context.Context) {
			// Should not run when abandoned
		})
		require.NotNil(t, taskCtx)

		// Handler defer fires immediately after enqueuing async billing task:
		handle.ReleaseIfNotEnqueued()
		require.Equal(t, int32(0), released.Load(), "handler defer must NOT release reservation once wrapUsageRecordTaskContext enqueued billing")

		// If the worker pool abandons the task before running it, abandon() must release the reservation!
		abandon()
		require.Equal(t, int32(1), released.Load(), "abandon() must release marketplace reservation when task never ran")
	})

	t.Run("M5: wrapUsageRecordTaskContext defers idempotent reservation release on early exit or panic without releasing prematurely mid-task", func(t *testing.T) {
		var released atomic.Int32
		parent := service.WithMarketplaceQuotaReservation(
			context.Background(),
			service.NewMarketplaceQuotaReservationHandleForTest(func() { released.Add(1) }),
		)
		var sawHeldWhileRunning atomic.Bool
		var abandonFn func()
		wrapped, abandon := wrapUsageRecordTaskContext(parent, func(context.Context) {
			// Calling abandon() while task is actively executing must NOT release prematurely.
			abandonFn()
			sawHeldWhileRunning.Store(released.Load() == 0)
			// Return early without settling reservation (simulating RecordUsage error path).
		})
		abandonFn = abandon
		wrapped(context.Background())

		require.True(t, sawHeldWhileRunning.Load(), "reservation must remain held while billing task is running")
		require.Equal(t, int32(1), released.Load(), "deferred release must run when billing task exits early without settling")

		abandon()
		require.Equal(t, int32(1), released.Load(), "release must remain idempotent after task exit")

		// Panic inside billing task must also release the reservation immediately.
		var panicReleased atomic.Int32
		panicParent := service.WithMarketplaceQuotaReservation(
			context.Background(),
			service.NewMarketplaceQuotaReservationHandleForTest(func() { panicReleased.Add(1) }),
		)
		panicWrapped, _ := wrapUsageRecordTaskContext(panicParent, func(context.Context) {
			panic("boom before RecordUsage settled")
		})
		require.Panics(t, func() { panicWrapped(context.Background()) })
		require.Equal(t, int32(1), panicReleased.Load(), "deferred release must free reservation even on task panic")
	})
}

func TestTrack3_T34_UserBuildProbePlanRedactsExitIP(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ctx := context.Background()
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)

	revSeq := int64(1)
	zoneStore := service.NewMemoryZoneStore(true)
	zoneSvc := service.NewBerthZoneServiceWithStore(zoneStore)
	grantStore := service.NewMemoryLandingGrantStore(zoneStore, &revSeq)
	grantSvc := service.NewBerthLandingGrantServiceWithStore(grantStore)
	leaseSvc := service.NewBerthEdgeLeaseServiceWithStore(service.NewMemoryEdgeLeaseStore(&revSeq), zoneSvc, grantSvc, pub, priv, "k34h")

	zones, err := zoneSvc.ListZones(ctx)
	require.NoError(t, err)
	hb := time.Now().UTC()
	landing, err := zoneSvc.CreateNode(ctx, service.EdgeNode{
		Name: "jp-secret-node", ZoneID: zones[0].ID, Roles: []string{service.EdgeRoleLanding},
		ExitIP: "203.0.113.88", ExitCountryCode: "JP", ExitTimezone: "Asia/Tokyo",
		Status: service.EdgeNodeStatusActive, LastHeartbeatAt: &hb,
	})
	require.NoError(t, err)
	grant, err := grantSvc.CreateGrant(ctx, service.CreateLandingGrantInput{NodeID: landing.ID, GranteeUserID: 42})
	require.NoError(t, err)
	require.NotNil(t, grant.ProxyID)

	h := NewBerthEdgeHandler(zoneSvc, grantSvc, leaseSvc)

	r := gin.New()
	r.POST("/user/landing-nodes/probe-plan", func(c *gin.Context) {
		c.Set(string(middleware.ContextKeyUser), middleware.AuthSubject{UserID: 42})
		c.Set(string(middleware.ContextKeyUserRole), service.RoleUser)
		h.UserBuildProbePlan(c)
	})

	req := httptest.NewRequest(http.MethodPost, "/user/landing-nodes/probe-plan", strings.NewReader(`{"proxy_id":1}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.NotContains(t, rec.Body.String(), "203.0.113.88", "non-admin probe-plan must never leak admin exit_ip")

	var body struct {
		Data struct {
			Targets []service.EdgeProbeTargetPlan `json:"targets"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.Len(t, body.Data.Targets, 1)
	require.Equal(t, "edge_direct", body.Data.Targets[0].Mode)
	require.Empty(t, body.Data.Targets[0].ExitIP)
}
