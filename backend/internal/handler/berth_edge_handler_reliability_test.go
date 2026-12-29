package handler

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jk-zhang-meta/berth/internal/pkg/edgeproto"
	"github.com/jk-zhang-meta/berth/internal/server/middleware"
	"github.com/jk-zhang-meta/berth/internal/service"
	"github.com/stretchr/testify/require"
)

type failingListNodesZoneStore struct {
	service.BerthZoneStore
	failListNodes bool
}

func (f *failingListNodesZoneStore) ListNodes(ctx context.Context) ([]service.EdgeNode, error) {
	if f.failListNodes {
		return nil, errors.New("db transient error")
	}
	return f.BerthZoneStore.ListNodes(ctx)
}

func TestEdgeHeartbeat_OmitsPeerMapsOnListNodesError(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ctx := context.Background()

	baseZones := service.NewMemoryZoneStore(true)
	flakyZones := &failingListNodesZoneStore{BerthZoneStore: baseZones}
	zoneSvc := service.NewBerthZoneServiceWithStore(flakyZones)
	var revSeq int64 = 1
	grantSvc := service.NewBerthLandingGrantServiceWithStore(service.NewMemoryLandingGrantStore(baseZones, &revSeq))
	pub, priv, kid, err := service.LoadOrGenerateEdgeSigningKey("", "")
	require.NoError(t, err)
	leaseSvc := service.NewBerthEdgeLeaseServiceWithStore(service.NewMemoryEdgeLeaseStore(&revSeq), zoneSvc, grantSvc, pub, priv, kid)

	nodePub, nodePriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	node, err := zoneSvc.CreateNode(ctx, service.EdgeNode{
		Name: "hub-p05", ZoneID: 1, Roles: []string{service.EdgeRoleIngressRelay},
		PubkeyEd25519: base64.RawURLEncoding.EncodeToString(nodePub),
		Status:        service.EdgeNodeStatusActive,
	})
	require.NoError(t, err)

	h := NewBerthEdgeHandler(zoneSvc, grantSvc, leaseSvc)
	r := gin.New()
	h.RegisterRoutes(r, nil, nil, nil)

	sendHB := func() map[string]any {
		body := []byte(`{"status":"active"}`)
		ts := time.Now().Unix()
		sig, sErr := edgeproto.SignNodeRequest(nodePriv, node.ID, http.MethodPost, "/api/v1/internal/edge/heartbeat", ts, body)
		require.NoError(t, sErr)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/internal/edge/heartbeat", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(edgeproto.HeaderNodeID, strconv.FormatInt(node.ID, 10))
		req.Header.Set(edgeproto.HeaderNodeTimestamp, strconv.FormatInt(ts, 10))
		req.Header.Set(edgeproto.HeaderNodeSignature, sig)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		require.Equal(t, http.StatusOK, w.Code)
		var env struct {
			Data map[string]any `json:"data"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &env))
		return env.Data
	}

	// 1. Healthy ListNodes -> peer_public_keys & peer_roles are present.
	okData := sendHB()
	_, hasKeys := okData["peer_public_keys"]
	_, hasRoles := okData["peer_roles"]
	require.True(t, hasKeys)
	require.True(t, hasRoles)

	// 2. Failing ListNodes -> peer_public_keys, peer_roles AND probe_targets MUST be omitted so hub/client do NOT drop tunnels!
	flakyZones.failListNodes = true
	degradedData := sendHB()
	_, hasKeys = degradedData["peer_public_keys"]
	_, hasRoles = degradedData["peer_roles"]
	_, hasProbes := degradedData["probe_targets"]
	require.False(t, hasKeys, "peer_public_keys must be omitted when ListNodes fails")
	require.False(t, hasRoles, "peer_roles must be omitted when ListNodes fails")
	require.False(t, hasProbes, "probe_targets must be omitted when ListNodes fails")
}

type blockingAccountLookup struct {
	entered chan struct{}
}

func (b *blockingAccountLookup) GetAccount(ctx context.Context, _ int64) (*service.Account, error) {
	select {
	case b.entered <- struct{}{}:
	default:
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestEdgeHandler_GetLeaseStatusCanceledDoesNotReturn500(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ctx := context.Background()

	pub, priv, kid, err := service.LoadOrGenerateEdgeSigningKey("", "")
	require.NoError(t, err)
	var revSeq int64 = 1
	leaseStore := service.NewMemoryEdgeLeaseStore(&revSeq)
	leaseSvc := service.NewBerthEdgeLeaseServiceWithStore(leaseStore, nil, nil, pub, priv, kid)
	require.NoError(t, leaseStore.InsertLease(ctx, service.WorkSessionLeaseRecord{
		LeaseID:   "lease-cancel-test",
		UserID:    7,
		APIKeyID:  77,
		Platform:  service.PlatformAnthropic,
		AccountID: 99,
		ExpiresAt: time.Now().Add(time.Hour),
	}))

	blocker := &blockingAccountLookup{entered: make(chan struct{}, 1)}
	statusSvc := service.NewBerthLeaseStatusService(leaseSvc, blocker, nil, nil, nil)
	h := NewBerthEdgeHandler(nil, nil, leaseSvc)
	h.SetLeaseStatusService(statusSvc)

	r := gin.New()
	r.GET("/api/v1/ags/leases/:id/status", func(c *gin.Context) {
		c.Set(string(middleware.ContextKeyUser), middleware.AuthSubject{UserID: 7})
		c.Set(string(middleware.ContextKeyUserRole), service.RoleUser)
		c.Next()
	}, h.GetLeaseStatus)

	reqCtx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest(http.MethodGet, "/api/v1/ags/leases/lease-cancel-test/status", nil).WithContext(reqCtx)
	w := httptest.NewRecorder()

	done := make(chan struct{})
	go func() {
		defer close(done)
		r.ServeHTTP(w, req)
	}()

	select {
	case <-blocker.entered:
	case <-time.After(time.Second):
		t.Fatal("expected cold status lookup to begin")
	}
	cancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("handler did not unwind promptly on client cancel")
	}
	require.NotEqual(t, http.StatusInternalServerError, w.Code, "client cancellation must never produce HTTP 500")
	require.Equal(t, 499, w.Code)
}

func TestEdgeHandler_UsageOutboxReturnsPartialAcksAndRejectedIDs(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ctx := context.Background()

	zones := service.NewMemoryZoneStore(true)
	zoneSvc := service.NewBerthZoneServiceWithStore(zones)
	var revSeq int64 = 1
	grantSvc := service.NewBerthLandingGrantServiceWithStore(service.NewMemoryLandingGrantStore(zones, &revSeq))
	pub, priv, kid, err := service.LoadOrGenerateEdgeSigningKey("", "")
	require.NoError(t, err)
	leaseSvc := service.NewBerthEdgeLeaseServiceWithStore(service.NewMemoryEdgeLeaseStore(&revSeq), zoneSvc, grantSvc, pub, priv, kid)

	nodePub, nodePriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	node, err := zoneSvc.CreateNode(ctx, service.EdgeNode{
		Name: "land-outbox", ZoneID: 1, Roles: []string{service.EdgeRoleLanding},
		PubkeyEd25519: base64.RawURLEncoding.EncodeToString(nodePub),
		Status:        service.EdgeNodeStatusActive,
	})
	require.NoError(t, err)
	grant, err := grantSvc.CreateGrant(ctx, service.CreateLandingGrantInput{
		NodeID: node.ID, GranteeUserID: 1, MaxBytes: 1024 * 1024,
	})
	require.NoError(t, err)

	h := NewBerthEdgeHandler(zoneSvc, grantSvc, leaseSvc)
	r := gin.New()
	h.RegisterRoutes(r, nil, nil, nil)

	body, err := json.Marshal(map[string]any{
		"receipts": []edgeproto.UsageReceipt{
			{ReceiptID: "bad-1", NodeID: node.ID, GrantID: grant.ID, RequestCount: -1, TotalBytes: 10, StatusCode: 200},
			{ReceiptID: "good-1", NodeID: node.ID, GrantID: grant.ID, RequestCount: 1, TotalBytes: 50, StatusCode: 200},
		},
	})
	require.NoError(t, err)
	ts := time.Now().Unix()
	sig, err := edgeproto.SignNodeRequest(nodePriv, node.ID, http.MethodPost, "/api/v1/internal/edge/usage-outbox", ts, body)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/internal/edge/usage-outbox", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(edgeproto.HeaderNodeID, strconv.FormatInt(node.ID, 10))
	req.Header.Set(edgeproto.HeaderNodeTimestamp, strconv.FormatInt(ts, 10))
	req.Header.Set(edgeproto.HeaderNodeSignature, sig)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	var env struct {
		Data struct {
			AckedReceiptIDs    []string `json:"acked_receipt_ids"`
			RejectedReceiptIDs []string `json:"rejected_receipt_ids"`
			PartialError       string   `json:"partial_error"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &env))
	require.Equal(t, []string{"good-1"}, env.Data.AckedReceiptIDs)
	require.Equal(t, []string{"bad-1"}, env.Data.RejectedReceiptIDs)
	require.Equal(t, "usage_outbox_partial_failure", env.Data.PartialError)
}
