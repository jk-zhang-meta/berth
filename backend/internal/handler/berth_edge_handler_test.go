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

func TestBerthEdgeHandler_RoutesAuthAndContracts(t *testing.T) {
	gin.SetMode(gin.TestMode)

	centralPub, centralPriv, centralKid, err := service.LoadOrGenerateEdgeSigningKey("", "")
	require.NoError(t, err)
	nodePub, nodePriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	revSeq := int64(1)
	zoneStore := service.NewMemoryZoneStore(true)
	zoneSvc := service.NewBerthZoneServiceWithStore(zoneStore)
	grantStore := service.NewMemoryLandingGrantStore(zoneStore, &revSeq)
	grantSvc := service.NewBerthLandingGrantServiceWithStore(grantStore)
	leaseStore := service.NewMemoryEdgeLeaseStore(&revSeq)
	leaseSvc := service.NewBerthEdgeLeaseServiceWithStore(leaseStore, zoneSvc, grantSvc, centralPub, centralPriv, centralKid)

	h := NewBerthEdgeHandler(zoneSvc, grantSvc, leaseSvc)
	router := gin.New()

	// Auth middlewares driven by test headers.
	userAuth := func(c *gin.Context) {
		if uidStr := c.GetHeader("X-Test-User-ID"); uidStr != "" {
			uid, _ := strconv.ParseInt(uidStr, 10, 64)
			c.Set(string(middleware.ContextKeyUser), middleware.AuthSubject{UserID: uid})
			c.Set(string(middleware.ContextKeyUserRole), c.GetHeader("X-Test-Role"))
		}
		c.Next()
	}
	adminAuth := userAuth
	h.RegisterRoutes(router, userAuth, adminAuth, nil) // nil edgeAuth exercises built-in EdgeNodeAuthMiddleware!

	doReq := func(method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
		var rdr *bytes.Reader
		if body != nil {
			b, err := json.Marshal(body)
			require.NoError(t, err)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rdr)
		req.Header.Set("Content-Type", "application/json")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}

	adminHeaders := map[string]string{"X-Test-User-ID": "1", "X-Test-Role": service.RoleAdmin}
	userHeaders := map[string]string{"X-Test-User-ID": "42", "X-Test-Role": service.RoleUser}

	// Non-admin MUST receive 403 on admin topology routes!
	w := doReq(http.MethodGet, "/api/v1/admin/network/zones", nil, userHeaders)
	require.Equal(t, http.StatusForbidden, w.Code)

	// Admin lists seeded zones.
	w = doReq(http.MethodGet, "/api/v1/admin/network/zones", nil, adminHeaders)
	require.Equal(t, http.StatusOK, w.Code)

	// Admin creates relay + landing nodes with registered Ed25519 pubkey.
	zones, err := zoneSvc.ListZones(context.Background())
	require.NoError(t, err)
	cnZoneID := zones[1].ID
	overseasZoneID := zones[2].ID

	w = doReq(http.MethodPost, "/api/v1/admin/network/nodes", map[string]any{
		"name":           "cn-relay-1",
		"zone_id":        cnZoneID,
		"roles":          []string{service.EdgeRoleIngressRelay},
		"tunnel_addr":    "10.0.0.1:9443",
		"status":         service.EdgeNodeStatusActive,
		"pubkey_ed25519": base64.RawURLEncoding.EncodeToString(nodePub),
	}, adminHeaders)
	require.Equal(t, http.StatusCreated, w.Code)
	var relayEnv struct {
		Data service.EdgeNode `json:"data"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &relayEnv))

	w = doReq(http.MethodPost, "/api/v1/admin/network/nodes", map[string]any{
		"name":              "jp-landing-1",
		"zone_id":           overseasZoneID,
		"roles":             []string{service.EdgeRoleLanding},
		"tunnel_addr":       "10.0.0.2:9443",
		"status":            service.EdgeNodeStatusActive,
		"exit_country_code": "JP",
		"exit_timezone":     "Asia/Tokyo",
		"exit_locale":       "ja_JP.UTF-8",
		"max_bytes_month":   100000,
		"pubkey_ed25519":    base64.RawURLEncoding.EncodeToString(nodePub),
	}, adminHeaders)
	require.Equal(t, http.StatusCreated, w.Code)
	var landEnv struct {
		Data service.EdgeNode `json:"data"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &landEnv))

	// Admin links cn-relay-1 -> jp-landing-1.
	w = doReq(http.MethodPost, "/api/v1/admin/network/links", map[string]any{
		"src_node_id": relayEnv.Data.ID,
		"dst_node_id": landEnv.Data.ID,
		"direction":   service.LinkDirectionOneWay,
		"link_class":  service.LinkClassIPLC,
		"weight":      10,
		"rtt_ms":      25,
		"enabled":     true,
	}, adminHeaders)
	require.Equal(t, http.StatusCreated, w.Code)

	// Admin grants jp-landing-1 to user 42.
	w = doReq(http.MethodPost, "/api/v1/admin/network/grants", map[string]any{
		"node_id":         landEnv.Data.ID,
		"grantee_user_id": 42,
		"max_bytes":       50000,
		"max_accounts":    2,
	}, adminHeaders)
	require.Equal(t, http.StatusCreated, w.Code)
	var grantEnv struct {
		Data service.LandingNodeGrant `json:"data"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &grantEnv))

	// User 42 sees their own landing grants.
	w = doReq(http.MethodGet, "/api/v1/user/landing-grants", nil, userHeaders)
	require.Equal(t, http.StatusOK, w.Code)
	require.Contains(t, w.Body.String(), `"remaining_bytes":50000`)

	// Helper for Ed25519-signed Edge internal calls.
	doEdgeReq := func(nodeID int64, method, path string, body any) *httptest.ResponseRecorder {
		var raw []byte
		if body != nil {
			var err error
			raw, err = json.Marshal(body)
			require.NoError(t, err)
		}
		ts := time.Now().Unix()
		sig, err := edgeproto.SignNodeRequest(nodePriv, nodeID, method, path, ts, raw)
		require.NoError(t, err)
		req := httptest.NewRequest(method, path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(edgeproto.HeaderNodeID, strconv.FormatInt(nodeID, 10))
		req.Header.Set(edgeproto.HeaderNodeTimestamp, strconv.FormatInt(ts, 10))
		req.Header.Set(edgeproto.HeaderNodeSignature, sig)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}

	// Before nodes report their first heartbeat, lease minting MUST fail closed with 503 EDGE_NODE_STALE!
	w = doReq(http.MethodPost, "/api/v1/ags/leases", map[string]any{
		"work_session_id":   10,
		"platform":          "openai",
		"account_id":        501,
		"cage_id":           88,
		"cage_epoch":        1,
		"grant_id":          grantEnv.Data.ID,
		"landing_node_id":   landEnv.Data.ID,
		"peer_country_code": "CN",
	}, userHeaders)
	require.Equal(t, http.StatusServiceUnavailable, w.Code)
	require.Contains(t, w.Body.String(), `"reason":"EDGE_NODE_STALE"`)

	// Unauthenticated internal heartbeat MUST return 401.
	w = doReq(http.MethodPost, "/api/v1/internal/edge/heartbeat", map[string]any{"status": "active"}, nil)
	require.Equal(t, http.StatusUnauthorized, w.Code)

	// Signed heartbeats bring relay and landing live with fresh RevocationSnapshots!
	w = doEdgeReq(relayEnv.Data.ID, http.MethodPost, "/api/v1/internal/edge/heartbeat", map[string]any{"status": "active"})
	require.Equal(t, http.StatusOK, w.Code)
	w = doEdgeReq(landEnv.Data.ID, http.MethodPost, "/api/v1/internal/edge/heartbeat", map[string]any{"status": "active"})
	require.Equal(t, http.StatusOK, w.Code)
	var hbEnv struct {
		Data struct {
			RevocationSnapshot edgeproto.RevocationSnapshot `json:"revocation_snapshot"`
			ProbeTargets       []service.EdgeProbeTarget    `json:"probe_targets"`
			PeerRoles          map[int64][]string           `json:"peer_roles"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &hbEnv))
	require.NoError(t, edgeproto.VerifyRevocationSnapshot(centralPub, &hbEnv.Data.RevocationSnapshot, time.Now()))
	require.Empty(t, hbEnv.Data.ProbeTargets)
	require.Equal(t, []string{service.EdgeRoleIngressRelay}, hbEnv.Data.PeerRoles[relayEnv.Data.ID])
	require.Equal(t, []string{service.EdgeRoleLanding}, hbEnv.Data.PeerRoles[landEnv.Data.ID])

	// User 42 mints an AGS v2 lease once nodes have fresh heartbeats.
	w = doReq(http.MethodPost, "/api/v1/ags/leases", map[string]any{
		"work_session_id":   10,
		"platform":          "openai",
		"account_id":        501,
		"cage_id":           88,
		"cage_epoch":        1,
		"grant_id":          grantEnv.Data.ID,
		"landing_node_id":   landEnv.Data.ID,
		"peer_country_code": "CN",
	}, userHeaders)
	require.Equal(t, http.StatusOK, w.Code)
	var leaseEnv struct {
		Data service.MintedLeaseResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &leaseEnv))
	require.NotEmpty(t, leaseEnv.Data.Token)

	// Signed grant-slice reserves bytes atomically!
	w = doEdgeReq(landEnv.Data.ID, http.MethodPost, "/api/v1/internal/edge/grant-slice", map[string]any{
		"grant_id":        grantEnv.Data.ID,
		"requested_bytes": 10000,
	})
	require.Equal(t, http.StatusOK, w.Code)
	require.Contains(t, w.Body.String(), `"granted_bytes":10000`)

	// Signed failover with cross-cohort candidate returns HTTP 409 cage_rebind_required!
	w = doEdgeReq(relayEnv.Data.ID, http.MethodPost, "/api/v1/internal/edge/failover", service.EdgeFailoverRequest{
		LeaseID:         leaseEnv.Data.LeaseID,
		FailedAccountID: 501,
		StatusCode:      429,
		Candidates: []service.FailoverCandidate{
			{AccountID: 900, LandingNodeID: landEnv.Data.ID, CohortTimezone: "America/Chicago", CohortCountryCode: "US"},
		},
	})
	require.Equal(t, http.StatusConflict, w.Code)
	require.Equal(t, "cage_rebind_required", w.Header().Get(edgeproto.HeaderAction))

	// Signed failover when all candidate landing nodes are stale returns HTTP 503 EDGE_NODE_STALE!
	w = doReq(http.MethodPost, "/api/v1/admin/network/nodes", map[string]any{
		"name":              "us-stale-landing",
		"zone_id":           overseasZoneID,
		"roles":             []string{service.EdgeRoleLanding},
		"tunnel_addr":       "10.0.0.99:9443",
		"status":            service.EdgeNodeStatusActive,
		"exit_country_code": "US",
		"exit_timezone":     "America/Chicago",
		"exit_locale":       "en_US.UTF-8",
		"pubkey_ed25519":    base64.RawURLEncoding.EncodeToString(nodePub),
	}, adminHeaders)
	require.Equal(t, http.StatusCreated, w.Code)
	var staleLandEnv struct {
		Data service.EdgeNode `json:"data"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &staleLandEnv))
	w = doEdgeReq(relayEnv.Data.ID, http.MethodPost, "/api/v1/internal/edge/failover", service.EdgeFailoverRequest{
		LeaseID:         leaseEnv.Data.LeaseID,
		FailedAccountID: 501,
		StatusCode:      429,
		Candidates: []service.FailoverCandidate{
			{AccountID: 901, LandingNodeID: staleLandEnv.Data.ID, CohortTimezone: "America/Chicago", CohortCountryCode: "US"},
		},
	})
	require.Equal(t, http.StatusServiceUnavailable, w.Code)
	require.Contains(t, w.Body.String(), `"reason":"EDGE_NODE_STALE"`)

	// Signed usage-outbox ACKs receipts idempotently!
	w = doEdgeReq(landEnv.Data.ID, http.MethodPost, "/api/v1/internal/edge/usage-outbox", map[string]any{
		"receipts": []edgeproto.UsageReceipt{{
			ReceiptID: "r-100", NodeID: landEnv.Data.ID, GrantID: grantEnv.Data.ID, TotalBytes: 2500, RequestCount: 1, StatusCode: 200,
		}},
	})
	require.Equal(t, http.StatusOK, w.Code)
	require.Contains(t, w.Body.String(), `"r-100"`)

	// User revokes lease -> DELETE /api/v1/ags/leases/:id.
	w = doReq(http.MethodDelete, "/api/v1/ags/leases/"+leaseEnv.Data.LeaseID, nil, userHeaders)
	require.Equal(t, http.StatusOK, w.Code)
	require.Contains(t, w.Body.String(), `"revoked":true`)
}

type stubHandlerAccountLookup struct {
	accounts map[int64]*service.Account
}

func (s *stubHandlerAccountLookup) GetAccount(_ context.Context, id int64) (*service.Account, error) {
	acc, ok := s.accounts[id]
	if !ok {
		return nil, service.ErrAccountNotFound
	}
	return acc, nil
}

func TestBerthEdgeHandler_GetLeaseStatus(t *testing.T) {
	gin.SetMode(gin.TestMode)

	centralPub, centralPriv, centralKid, err := service.LoadOrGenerateEdgeSigningKey("", "")
	require.NoError(t, err)

	revSeq := int64(1)
	zoneStore := service.NewMemoryZoneStore(true)
	zoneSvc := service.NewBerthZoneServiceWithStore(zoneStore)
	grantStore := service.NewMemoryLandingGrantStore(zoneStore, &revSeq)
	grantSvc := service.NewBerthLandingGrantServiceWithStore(grantStore)
	leaseStore := service.NewMemoryEdgeLeaseStore(&revSeq)
	leaseSvc := service.NewBerthEdgeLeaseServiceWithStore(leaseStore, zoneSvc, grantSvc, centralPub, centralPriv, centralKid)

	now := time.Now()
	require.NoError(t, leaseStore.InsertLease(context.Background(), service.WorkSessionLeaseRecord{
		LeaseID:   "lease-siwc-1",
		UserID:    42,
		APIKeyID:  99,
		Platform:  service.PlatformOpenAI,
		AccountID: 501,
		CreatedAt: now,
		ExpiresAt: now.Add(time.Hour),
	}))
	revAt := now.Add(-time.Minute)
	require.NoError(t, leaseStore.InsertLease(context.Background(), service.WorkSessionLeaseRecord{
		LeaseID:   "lease-revoked-1",
		UserID:    42,
		APIKeyID:  99,
		Platform:  service.PlatformOpenAI,
		AccountID: 501,
		CreatedAt: now,
		ExpiresAt: now.Add(time.Hour),
		RevokedAt: &revAt,
	}))
	require.NoError(t, leaseStore.InsertLease(context.Background(), service.WorkSessionLeaseRecord{
		LeaseID:   "lease-expired-1",
		UserID:    42,
		APIKeyID:  99,
		Platform:  service.PlatformOpenAI,
		AccountID: 501,
		CreatedAt: now.Add(-2 * time.Hour),
		ExpiresAt: now.Add(-time.Minute),
	}))

	h := NewBerthEdgeHandler(zoneSvc, grantSvc, leaseSvc)
	router := gin.New()
	userAuth := func(c *gin.Context) {
		if uidStr := c.GetHeader("X-Test-User-ID"); uidStr != "" {
			uid, _ := strconv.ParseInt(uidStr, 10, 64)
			if keyStr := c.GetHeader("X-Test-APIKey-ID"); keyStr != "" {
				kid, _ := strconv.ParseInt(keyStr, 10, 64)
				c.Set(string(middleware.ContextKeyAPIKey), &service.APIKey{ID: kid, UserID: uid})
			} else {
				c.Set(string(middleware.ContextKeyUser), middleware.AuthSubject{UserID: uid})
			}
			c.Set(string(middleware.ContextKeyUserRole), c.GetHeader("X-Test-Role"))
		}
		c.Next()
	}
	h.RegisterRoutes(router, userAuth, userAuth, nil)

	doGet := func(path string, headers map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}

	ownerKeyHeaders := map[string]string{"X-Test-User-ID": "42", "X-Test-APIKey-ID": "99", "X-Test-Role": service.RoleUser}
	otherKeyHeaders := map[string]string{"X-Test-User-ID": "42", "X-Test-APIKey-ID": "100", "X-Test-Role": service.RoleUser}
	otherUserHeaders := map[string]string{"X-Test-User-ID": "43", "X-Test-APIKey-ID": "99", "X-Test-Role": service.RoleUser}

	// Unauthenticated -> 401
	require.Equal(t, http.StatusUnauthorized, doGet("/api/v1/ags/leases/lease-siwc-1/status", nil).Code)

	// Unwired service -> fail closed 503
	require.Equal(t, http.StatusServiceUnavailable, doGet("/api/v1/ags/leases/lease-siwc-1/status", ownerKeyHeaders).Code)

	// Wire LeaseStatusService
	accLookup := &stubHandlerAccountLookup{accounts: map[int64]*service.Account{
		501: {
			ID:       501,
			Platform: service.PlatformOpenAI,
			Type:     service.AccountTypeOAuth,
			Credentials: map[string]any{
				"auth_mode":    service.OpenAIAuthModeSIWC,
				"access_token": "super-secret-siwc-token",
			},
		},
	}}
	h.SetLeaseStatusService(service.NewBerthLeaseStatusService(leaseSvc, accLookup, nil, nil, nil))

	// Missing / wrong user / sibling API key / revoked / expired
	require.Equal(t, http.StatusNotFound, doGet("/api/v1/ags/leases/nonexistent/status", ownerKeyHeaders).Code)
	require.Equal(t, http.StatusForbidden, doGet("/api/v1/ags/leases/lease-siwc-1/status", otherUserHeaders).Code)
	require.Equal(t, http.StatusForbidden, doGet("/api/v1/ags/leases/lease-siwc-1/status", otherKeyHeaders).Code)
	require.Equal(t, http.StatusForbidden, doGet("/api/v1/ags/leases/lease-revoked-1/status", ownerKeyHeaders).Code)
	require.Equal(t, http.StatusForbidden, doGet("/api/v1/ags/leases/lease-expired-1/status", ownerKeyHeaders).Code)

	// Authorized caller gets 200 with sanitized JSON contract
	w := doGet("/api/v1/ags/leases/lease-siwc-1/status", ownerKeyHeaders)
	require.Equal(t, http.StatusOK, w.Code)
	require.NotContains(t, w.Body.String(), "super-secret-siwc-token")

	var env struct {
		Code int                        `json:"code"`
		Data service.LeaseAccountStatus `json:"data"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &env))
	require.Equal(t, int64(501), env.Data.AccountID)
	require.Equal(t, service.PlatformOpenAI, env.Data.Platform)
	require.Equal(t, service.AccountTypeOAuth, env.Data.AccountType)
	require.Equal(t, service.OpenAIAuthModeSIWC, env.Data.AuthMode)
	require.Greater(t, env.Data.FetchedAt, int64(0))
	require.Nil(t, env.Data.Windows)
	require.Nil(t, env.Data.Resets)
}

func TestBerthEdgeHandler_FailedHeartbeatSnapshotDoesNotAdvanceLastHeartbeatAt(t *testing.T) {
	gin.SetMode(gin.TestMode)

	nodePub, nodePriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	revSeq := int64(1)
	zoneStore := service.NewMemoryZoneStore(true)
	zoneSvc := service.NewBerthZoneServiceWithStore(zoneStore)
	grantSvc := service.NewBerthLandingGrantServiceWithStore(service.NewMemoryLandingGrantStore(zoneStore, &revSeq))
	// Invalid empty signing key forces BuildRevocationSnapshot to fail before heartbeat persistence.
	leaseSvc := service.NewBerthEdgeLeaseServiceWithStore(service.NewMemoryEdgeLeaseStore(&revSeq), zoneSvc, grantSvc, nil, nil, "")

	zones, err := zoneSvc.ListZones(context.Background())
	require.NoError(t, err)
	node, err := zoneSvc.CreateNode(context.Background(), service.EdgeNode{
		Name:          "unready-landing",
		ZoneID:        zones[2].ID,
		Roles:         []string{service.EdgeRoleLanding},
		Status:        service.EdgeNodeStatusActive,
		PubkeyEd25519: base64.RawURLEncoding.EncodeToString(nodePub),
	})
	require.NoError(t, err)
	require.Nil(t, node.LastHeartbeatAt)

	h := NewBerthEdgeHandler(zoneSvc, grantSvc, leaseSvc)
	router := gin.New()
	h.RegisterRoutes(router, nil, nil, nil)

	raw := []byte(`{"status":"active"}`)
	ts := time.Now().Unix()
	sig, err := edgeproto.SignNodeRequest(nodePriv, node.ID, http.MethodPost, "/api/v1/internal/edge/heartbeat", ts, raw)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/internal/edge/heartbeat", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(edgeproto.HeaderNodeID, strconv.FormatInt(node.ID, 10))
	req.Header.Set(edgeproto.HeaderNodeTimestamp, strconv.FormatInt(ts, 10))
	req.Header.Set(edgeproto.HeaderNodeSignature, sig)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	require.GreaterOrEqual(t, w.Code, 500)
	after, err := zoneSvc.GetNode(context.Background(), node.ID)
	require.NoError(t, err)
	require.Nil(t, after.LastHeartbeatAt, "failed heartbeat snapshot must never advance last_heartbeat_at")
}

type failingGrantLimitsStore struct {
	service.BerthLandingGrantStore
	err error
}

func (f *failingGrantLimitsStore) ListGrants(context.Context, int64) ([]service.LandingNodeGrant, error) {
	return nil, f.err
}

func TestBerthEdgeHandler_FailedGrantLimitsDoesNotAdvanceLastHeartbeatAt(t *testing.T) {
	gin.SetMode(gin.TestMode)

	centralPub, centralPriv, centralKid, err := service.LoadOrGenerateEdgeSigningKey("", "")
	require.NoError(t, err)
	nodePub, nodePriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	revSeq := int64(1)
	zoneStore := service.NewMemoryZoneStore(true)
	zoneSvc := service.NewBerthZoneServiceWithStore(zoneStore)
	grantSvc := service.NewBerthLandingGrantServiceWithStore(&failingGrantLimitsStore{
		BerthLandingGrantStore: service.NewMemoryLandingGrantStore(zoneStore, &revSeq),
		err:                    errors.New("grant db unavailable"),
	})
	leaseSvc := service.NewBerthEdgeLeaseServiceWithStore(service.NewMemoryEdgeLeaseStore(&revSeq), zoneSvc, grantSvc, centralPub, centralPriv, centralKid)

	zones, err := zoneSvc.ListZones(context.Background())
	require.NoError(t, err)
	node, err := zoneSvc.CreateNode(context.Background(), service.EdgeNode{
		Name:          "grant-err-landing",
		ZoneID:        zones[2].ID,
		Roles:         []string{service.EdgeRoleLanding},
		Status:        service.EdgeNodeStatusActive,
		PubkeyEd25519: base64.RawURLEncoding.EncodeToString(nodePub),
	})
	require.NoError(t, err)
	require.Nil(t, node.LastHeartbeatAt)

	h := NewBerthEdgeHandler(zoneSvc, grantSvc, leaseSvc)
	router := gin.New()
	h.RegisterRoutes(router, nil, nil, nil)

	raw := []byte(`{"status":"active"}`)
	ts := time.Now().Unix()
	sig, err := edgeproto.SignNodeRequest(nodePriv, node.ID, http.MethodPost, "/api/v1/internal/edge/heartbeat", ts, raw)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/internal/edge/heartbeat", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(edgeproto.HeaderNodeID, strconv.FormatInt(node.ID, 10))
	req.Header.Set(edgeproto.HeaderNodeTimestamp, strconv.FormatInt(ts, 10))
	req.Header.Set(edgeproto.HeaderNodeSignature, sig)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	require.GreaterOrEqual(t, w.Code, 500)
	after, err := zoneSvc.GetNode(context.Background(), node.ID)
	require.NoError(t, err)
	require.Nil(t, after.LastHeartbeatAt, "failed grant limits query must never advance last_heartbeat_at")
}

func TestBerthEdgeHandler_RenewLeaseIngressFailoverAndValidation(t *testing.T) {
	gin.SetMode(gin.TestMode)

	centralPub, centralPriv, centralKid, err := service.LoadOrGenerateEdgeSigningKey("", "")
	require.NoError(t, err)

	baseNow := time.Now().UTC().Truncate(time.Second)
	curNow := baseNow
	freshHB := baseNow.Add(-5 * time.Second)

	revSeq := int64(1)
	zoneStore := service.NewMemoryZoneStore(true)
	zoneSvc := service.NewBerthZoneServiceWithStore(zoneStore)
	grantSvc := service.NewBerthLandingGrantServiceWithStore(service.NewMemoryLandingGrantStore(zoneStore, &revSeq))
	leaseSvc := service.NewBerthEdgeLeaseServiceWithStore(service.NewMemoryEdgeLeaseStore(&revSeq), zoneSvc, grantSvc, centralPub, centralPriv, centralKid)
	leaseSvc.SetNowFunc(func() time.Time { return curNow })

	ctx := context.Background()
	zones, err := zoneSvc.ListZones(ctx)
	require.NoError(t, err)
	zID := map[string]int64{}
	for _, z := range zones {
		zID[z.Slug] = z.ID
	}
	ingA, err := zoneSvc.CreateNode(ctx, service.EdgeNode{
		Name: "tencent-sh", ZoneID: zID["cn_mainland"], Roles: []string{service.EdgeRoleIngressRelay},
		PublicAddr: "http://43.143.86.156:19443", Status: service.EdgeNodeStatusActive, LastHeartbeatAt: &freshHB,
	})
	require.NoError(t, err)
	ingB, err := zoneSvc.CreateNode(ctx, service.EdgeNode{
		Name: "po0-gz", ZoneID: zID["cn_mainland"], Roles: []string{service.EdgeRoleIngressRelay},
		PublicAddr: "http://81.71.126.162:19443", Status: service.EdgeNodeStatusActive, LastHeartbeatAt: &freshHB,
	})
	require.NoError(t, err)
	land, err := zoneSvc.CreateNode(ctx, service.EdgeNode{
		Name: "houston-vm100", ZoneID: zID["overseas"], Roles: []string{service.EdgeRoleLanding},
		TunnelAddr: "198.51.100.100:19443", ExitCountryCode: "US", ExitTimezone: "America/Chicago",
		Status: service.EdgeNodeStatusActive, LastHeartbeatAt: &freshHB,
	})
	require.NoError(t, err)
	grant, err := grantSvc.CreateGrant(ctx, service.CreateLandingGrantInput{
		NodeID: land.ID, GranteeUserID: 42, MaxBytes: 1024 * 1024,
	})
	require.NoError(t, err)

	minted, err := leaseSvc.MintLease(ctx, service.MintLeaseInput{
		UserID: 42, Platform: "anthropic", AccountID: 26, GrantID: grant.ID,
		LandingNodeID: land.ID, PeerCountryCode: "CN",
		EntryRTTMs: map[int64]int{ingA.ID: 5, ingB.ID: 50},
	})
	require.NoError(t, err)
	require.Equal(t, ingA.ID, minted.IngressNode.ID)

	h := NewBerthEdgeHandler(zoneSvc, grantSvc, leaseSvc)
	router := gin.New()
	userAuth := func(c *gin.Context) {
		c.Set(string(middleware.ContextKeyUser), middleware.AuthSubject{UserID: 42})
		c.Set(string(middleware.ContextKeyUserRole), service.RoleUser)
		c.Next()
	}
	h.RegisterRoutes(router, userAuth, userAuth, nil)

	postRenew := func(rawBody string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/ags/leases/"+minted.LeaseID+"/renew", bytes.NewBufferString(rawBody))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}

	// 1. Malformed JSON, trailing tokens, oversized body (>16 KiB), and non-positive IDs -> 400 Bad Request.
	require.Equal(t, http.StatusBadRequest, postRenew(`{"exclude_ingress_node_ids": [`).Code)
	require.Equal(t, http.StatusBadRequest, postRenew(`{}{}`).Code)
	require.Equal(t, http.StatusBadRequest, postRenew(`{} garbage`).Code)
	require.Equal(t, http.StatusBadRequest, postRenew(`{"exclude_ingress_node_ids": [0]}`).Code)
	require.Equal(t, http.StatusBadRequest, postRenew(`{"exclude_ingress_node_ids": [-5]}`).Code)
	require.Equal(t, http.StatusBadRequest, postRenew(`{"entry_rtt_ms": {"0": 10}}`).Code)
	require.Equal(t, http.StatusBadRequest, postRenew(`{"entry_rtt_ms": {"-5": 20}}`).Code)
	require.Equal(t, http.StatusBadRequest, postRenew(`{"entry_rtt_ms": {"1": -1}}`).Code)
	hugeBody := `{"preferred_zone_slug":"` + string(bytes.Repeat([]byte("a"), 20*1024)) + `"}`
	require.Equal(t, http.StatusBadRequest, postRenew(hugeBody).Code)

	// 2. Oversized exclusion list (>32) -> 400 Bad Request.
	tooMany := make([]int64, 33)
	for i := range tooMany {
		tooMany[i] = int64(i + 1)
	}
	b, _ := json.Marshal(map[string]any{"exclude_ingress_node_ids": tooMany})
	require.Equal(t, http.StatusBadRequest, postRenew(string(b)).Code)

	// 3. Client explicitly excludes ingA -> 200 OK switched to ingB while keeping land!
	exclBody, _ := json.Marshal(map[string]any{"exclude_ingress_node_ids": []int64{ingA.ID}})
	w := postRenew(string(exclBody))
	require.Equal(t, http.StatusOK, w.Code)
	var env struct {
		Data service.MintedLeaseResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &env))
	require.Equal(t, ingB.ID, env.Data.IngressNode.ID)
	require.Equal(t, land.ID, env.Data.LandingNode.ID)

	// 4. Empty body when ingB goes stale (while ingA & land stay fresh) -> 200 OK switched back to ingA!
	curNow = baseNow.Add(60 * time.Second)
	_, err = zoneSvc.RecordHeartbeat(ctx, ingA.ID, service.EdgeHeartbeatUpdate{Status: service.EdgeNodeStatusActive}, curNow)
	require.NoError(t, err)
	_, err = zoneSvc.RecordHeartbeat(ctx, land.ID, service.EdgeHeartbeatUpdate{Status: service.EdgeNodeStatusActive}, curNow)
	require.NoError(t, err)
	w = postRenew("")
	require.Equal(t, http.StatusOK, w.Code)
	env.Data = service.MintedLeaseResponse{}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &env))
	require.Equal(t, ingA.ID, env.Data.IngressNode.ID)
	require.Equal(t, land.ID, env.Data.LandingNode.ID)

	// 5. Landing goes stale while both ingress nodes are fresh -> MUST fail closed 503 EDGE_NODE_STALE!
	curNow = curNow.Add(60 * time.Second)
	_, err = zoneSvc.RecordHeartbeat(ctx, ingA.ID, service.EdgeHeartbeatUpdate{Status: service.EdgeNodeStatusActive}, curNow)
	require.NoError(t, err)
	_, err = zoneSvc.RecordHeartbeat(ctx, ingB.ID, service.EdgeHeartbeatUpdate{Status: service.EdgeNodeStatusActive}, curNow)
	require.NoError(t, err)
	w = postRenew("{}")
	require.Equal(t, http.StatusServiceUnavailable, w.Code)
	require.Contains(t, w.Body.String(), `"reason":"EDGE_NODE_STALE"`)
}
