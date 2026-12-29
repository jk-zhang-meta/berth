package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jk-zhang-meta/berth/internal/pkg/edgeproto"
	"github.com/jk-zhang-meta/berth/internal/pkg/response"
	"github.com/jk-zhang-meta/berth/internal/server/middleware"
	"github.com/jk-zhang-meta/berth/internal/service"
)

const contextKeyEdgeNodeID = "berth_edge_node_id"

// BerthEdgeHandler serves AGS v2 lease negotiation, Edge internal control-plane
// endpoints, Admin network topology & landing grant APIs, and User landing grant views.
type BerthEdgeHandler struct {
	zones                   *service.BerthZoneService
	grants                  *service.BerthLandingGrantService
	leases                  *service.BerthEdgeLeaseService
	accounts                service.EdgeAccountLookup
	cages                   service.EdgeCageLookup
	tokens                  service.EdgeTokenRefresher
	permits                 service.EdgeAccountPermitCache
	leaseStatus             *service.BerthLeaseStatusService
	allowUnwiredPassthrough bool
}

// NewBerthEdgeHandler constructs a BerthEdgeHandler.
func NewBerthEdgeHandler(
	zones *service.BerthZoneService,
	grants *service.BerthLandingGrantService,
	leases *service.BerthEdgeLeaseService,
) *BerthEdgeHandler {
	return &BerthEdgeHandler{
		zones:  zones,
		grants: grants,
		leases: leases,
	}
}

// SetAccountLookup attaches the account store used for ephemeral Landing upstream credential resolution.
func (h *BerthEdgeHandler) SetAccountLookup(lookup service.EdgeAccountLookup) {
	if h != nil {
		h.accounts = lookup
	}
}

// SetCageLookup attaches AccountCage lookup so Landing receives authoritative per-account identity.
func (h *BerthEdgeHandler) SetCageLookup(cages service.EdgeCageLookup) {
	if h != nil {
		h.cages = cages
	}
}

// SetTokenRefresher attaches unified OAuth token freshness coordination for Landing credentials.
func (h *BerthEdgeHandler) SetTokenRefresher(refresher service.EdgeTokenRefresher) {
	if h != nil {
		h.tokens = refresher
	}
}

// SetAccountPermitCache attaches the shared Redis concurrency store so Landing nodes
// atomically share account concurrency capacity with the ordinary Central gateway.
func (h *BerthEdgeHandler) SetAccountPermitCache(permits service.EdgeAccountPermitCache) {
	if h != nil {
		h.permits = permits
	}
}

// SetLeaseStatusService attaches the sanitized lease-authenticated account status service.
func (h *BerthEdgeHandler) SetLeaseStatusService(svc *service.BerthLeaseStatusService) {
	if h != nil {
		h.leaseStatus = svc
	}
}

// SetAllowUnwiredPassthroughForTests enables explicit 204 no-op responses strictly for
// unwired topology-only unit tests. Production handlers default to false and fail closed (503).
func (h *BerthEdgeHandler) SetAllowUnwiredPassthroughForTests(allow bool) {
	if h != nil {
		h.allowUnwiredPassthrough = allow
	}
}

// RegisterRoutes mounts all Berth v2 Track D routes cleanly onto r using the
// provided user, admin, and edge authentication middleware hooks.
func (h *BerthEdgeHandler) RegisterRoutes(r gin.IRouter, userAuth, adminAuth, edgeAuth gin.HandlerFunc) {
	if edgeAuth == nil && h.zones != nil {
		edgeAuth = EdgeNodeAuthMiddleware(h.zones)
	}

	// AGS v2 & User endpoints
	userGroup := r.Group("/api/v1")
	if userAuth != nil {
		userGroup.Use(userAuth)
	}
	userGroup.POST("/ags/leases", h.MintLease)
	userGroup.GET("/ags/leases/:id/status", h.GetLeaseStatus)
	userGroup.POST("/ags/leases/:id/renew", h.RenewLease)
	userGroup.DELETE("/ags/leases/:id", h.RevokeLease)
	userGroup.GET("/user/landing-nodes", h.ListAvailableLandingNodes)
	userGroup.POST("/user/landing-nodes/probe-plan", h.UserBuildProbePlan)
	userGroup.GET("/user/landing-grants", h.ListUserLandingGrants)
	userGroup.POST("/user/landing-grants/apply", h.ApplyUserLandingGrant)
	userGroup.DELETE("/user/landing-grants/:id", h.CancelUserLandingGrantApplication)

	// Edge Internal control-plane endpoints
	edgeGroup := r.Group("/api/v1/internal/edge")
	if edgeAuth != nil {
		edgeGroup.Use(edgeAuth)
	}
	edgeGroup.POST("/heartbeat", h.EdgeHeartbeat)
	edgeGroup.POST("/grant-slice", h.EdgeGrantSlice)
	edgeGroup.POST("/usage-outbox", h.EdgeUsageOutbox)
	edgeGroup.POST("/failover", h.EdgeFailover)
	edgeGroup.GET("/oauth-tasks", h.EdgeListOAuthTasks)
	edgeGroup.POST("/oauth-tasks/:id/complete", h.EdgeCompleteOAuthTask)
	edgeGroup.GET("/binary/:os/:arch", h.EdgeDownloadBinary)
	edgeGroup.POST("/account-credential", h.EdgeAccountCredential)
	edgeGroup.POST("/account-permit/acquire", h.EdgeAcquireAccountPermit)
	edgeGroup.POST("/account-permit/refresh", h.EdgeRefreshAccountPermit)
	edgeGroup.POST("/account-permit/release", h.EdgeReleaseAccountPermit)

	// Admin Topology & Landing Grants endpoints
	adminGroup := r.Group("/api/v1/admin/network")
	if adminAuth != nil {
		adminGroup.Use(adminAuth)
	}
	adminGroup.GET("/zones", h.AdminListZones)
	adminGroup.POST("/zones", h.AdminCreateZone)
	adminGroup.GET("/nodes", h.AdminListNodes)
	adminGroup.POST("/nodes", h.AdminCreateNode)
	adminGroup.PUT("/nodes/:id", h.AdminUpdateNode)
	adminGroup.GET("/links", h.AdminListLinks)
	adminGroup.POST("/links", h.AdminCreateLink)
	adminGroup.DELETE("/links/:id", h.AdminDeleteLink)
	adminGroup.GET("/topology", h.AdminListMeasuredTopology)
	adminGroup.POST("/probe-plan", h.AdminBuildProbePlan)
	adminGroup.GET("/edge-releases", h.AdminListEdgeReleases)
	adminGroup.GET("/grants", h.AdminListGrants)
	adminGroup.POST("/grants", h.AdminCreateGrant)
	adminGroup.POST("/grants/:id/approve", h.AdminApproveGrant)
	adminGroup.POST("/grants/:id/reject", h.AdminRejectGrant)
	adminGroup.DELETE("/grants/:id", h.AdminRevokeGrant)
}

// EdgeNodeAuthMiddleware authenticates berth-edge internal requests via Ed25519
// signed headers (X-Berth-Node-ID, X-Berth-Timestamp, X-Berth-Signature).
func EdgeNodeAuthMiddleware(zones *service.BerthZoneService) gin.HandlerFunc {
	return func(c *gin.Context) {
		nodeIDStr := strings.TrimSpace(c.GetHeader(edgeproto.HeaderNodeID))
		tsStr := strings.TrimSpace(c.GetHeader(edgeproto.HeaderNodeTimestamp))
		sig := strings.TrimSpace(c.GetHeader(edgeproto.HeaderNodeSignature))
		nodeID, err := strconv.ParseInt(nodeIDStr, 10, 64)
		if err != nil || nodeID <= 0 || tsStr == "" || sig == "" {
			response.Unauthorized(c, "Edge node authentication headers required")
			c.Abort()
			return
		}
		ts, err := strconv.ParseInt(tsStr, 10, 64)
		if err != nil {
			response.Unauthorized(c, "Invalid edge node timestamp")
			c.Abort()
			return
		}
		pub, err := zones.LookupNodePubKey(c.Request.Context(), nodeID)
		if err != nil {
			response.Unauthorized(c, "Unknown or suspended edge node")
			c.Abort()
			return
		}
		var body []byte
		if c.Request.Body != nil {
			body, err = io.ReadAll(io.LimitReader(c.Request.Body, 4*1024*1024))
			if err != nil {
				response.BadRequest(c, "Failed to read request body")
				c.Abort()
				return
			}
			c.Request.Body = io.NopCloser(bytes.NewReader(body))
		}
		if err := edgeproto.VerifyNodeRequest(pub, nodeID, c.Request.Method, c.Request.URL.Path, ts, body, sig, time.Now()); err != nil {
			response.Unauthorized(c, "Invalid edge node request signature")
			c.Abort()
			return
		}
		c.Set(contextKeyEdgeNodeID, nodeID)
		c.Next()
	}
}

func edgeCallerIdentity(c *gin.Context) (userID int64, apiKeyID int64, isAdmin bool, ok bool) {
	if key, hasKey := middleware.GetAPIKeyFromContext(c); hasKey && key != nil && key.UserID > 0 {
		role, _ := middleware.GetUserRoleFromContext(c)
		return key.UserID, key.ID, role == service.RoleAdmin, true
	}
	if sub, hasSub := middleware.GetAuthSubjectFromContext(c); hasSub && sub.UserID > 0 {
		role, _ := middleware.GetUserRoleFromContext(c)
		return sub.UserID, 0, role == service.RoleAdmin, true
	}
	response.Unauthorized(c, "Authentication required")
	return 0, 0, false, false
}

func requireEdgeAdmin(c *gin.Context) (int64, bool) {
	sub, ok := middleware.GetAuthSubjectFromContext(c)
	if !ok || sub.UserID <= 0 {
		response.Unauthorized(c, "Admin authentication required")
		return 0, false
	}
	role, hasRole := middleware.GetUserRoleFromContext(c)
	if !hasRole || role != service.RoleAdmin {
		response.Forbidden(c, "Admin access required")
		return 0, false
	}
	return sub.UserID, true
}

func getAuthenticatedEdgeNodeID(c *gin.Context) (int64, bool) {
	v, ok := c.Get(contextKeyEdgeNodeID)
	if ok {
		if id, ok := v.(int64); ok && id > 0 {
			return id, true
		}
	}
	// Fallback header when custom edgeAuth middleware authenticated mTLS and set header.
	if raw := strings.TrimSpace(c.GetHeader(edgeproto.HeaderNodeID)); raw != "" {
		if id, err := strconv.ParseInt(raw, 10, 64); err == nil && id > 0 {
			return id, true
		}
	}
	response.Unauthorized(c, "Edge node identity missing")
	return 0, false
}

func parsePathInt64(c *gin.Context, param string) (int64, bool) {
	id, err := strconv.ParseInt(c.Param(param), 10, 64)
	if err != nil || id <= 0 {
		response.BadRequest(c, "Invalid numeric identifier")
		return 0, false
	}
	return id, true
}

// ---------- AGS v2 & User Handlers ----------

type mintLeaseHTTPBody struct {
	WorkSessionID     json.RawMessage `json:"work_session_id"`
	Agent             string          `json:"agent"`
	Platform          string          `json:"platform"`
	AccountID         int64           `json:"account_id"`
	AccountPreference []string        `json:"account_preference"`
	CageID            int64           `json:"cage_id"`
	CageEpoch         int64           `json:"cage_epoch"`
	GrantID           int64           `json:"grant_id"`
	LandingNodeID     int64           `json:"landing_node_id"`
	PreferredZoneSlug string          `json:"preferred_zone_slug"`
	ZonePreference    string          `json:"zone_preference"`
	CohortHint        string          `json:"cohort_hint"`
	PeerCountryCode   string          `json:"peer_country_code"`
	DNSHintDomain     string          `json:"dns_hint_domain"`
	DefaultRouteVPN   bool            `json:"default_route_vpn"`
	LastCleanZoneSlug string          `json:"last_clean_zone_slug"`
	CohortTimezone    string          `json:"cohort_timezone"`
	CohortCountryCode string          `json:"cohort_country_code"`
	CohortLocale      string          `json:"cohort_locale"`
}

func parseFlexibleInt64(raw json.RawMessage) int64 {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return 0
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil && n > 0 {
		return n
	}
	var str string
	if err := json.Unmarshal(raw, &str); err == nil {
		str = strings.TrimSpace(str)
		if n, err := strconv.ParseInt(str, 10, 64); err == nil && n > 0 {
			return n
		}
	}
	return 0
}

func (h *BerthEdgeHandler) MintLease(c *gin.Context) {
	userID, apiKeyID, isAdmin, ok := edgeCallerIdentity(c)
	if !ok {
		return
	}
	var rawBody mintLeaseHTTPBody
	if err := c.ShouldBindJSON(&rawBody); err != nil {
		response.BadRequest(c, "Invalid lease request body")
		return
	}
	if len(rawBody.AccountPreference) > 32 {
		response.BadRequest(c, "Invalid account_preference: exceeds limit (max 32)")
		return
	}
	req := service.MintLeaseInput{
		UserID:            userID,
		APIKeyID:          apiKeyID,
		IsAdmin:           isAdmin,
		WorkSessionID:     parseFlexibleInt64(rawBody.WorkSessionID),
		Agent:             rawBody.Agent,
		Platform:          rawBody.Platform,
		AccountID:         rawBody.AccountID,
		AccountPreference: rawBody.AccountPreference,
		CageID:            rawBody.CageID,
		CageEpoch:         rawBody.CageEpoch,
		GrantID:           rawBody.GrantID,
		LandingNodeID:     rawBody.LandingNodeID,
		PreferredZoneSlug: rawBody.PreferredZoneSlug,
		ZonePreference:    rawBody.ZonePreference,
		CohortHint:        rawBody.CohortHint,
		PeerCountryCode:   rawBody.PeerCountryCode,
		DNSHintDomain:     rawBody.DNSHintDomain,
		DefaultRouteVPN:   rawBody.DefaultRouteVPN,
		LastCleanZoneSlug: rawBody.LastCleanZoneSlug,
		CohortTimezone:    rawBody.CohortTimezone,
		CohortCountryCode: rawBody.CohortCountryCode,
		CohortLocale:      rawBody.CohortLocale,
	}

	resp, err := h.leases.MintLease(c.Request.Context(), req)
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	response.Success(c, resp)
}

func (h *BerthEdgeHandler) GetLeaseStatus(c *gin.Context) {
	userID, apiKeyID, _, ok := edgeCallerIdentity(c)
	if !ok {
		return
	}
	if h.leaseStatus == nil {
		response.ErrorFrom(c, service.ErrEdgeLeaseStatusUnavailable)
		return
	}
	leaseID := strings.TrimSpace(c.Param("id"))
	if leaseID == "" {
		response.BadRequest(c, "Missing lease ID")
		return
	}
	status, err := h.leaseStatus.GetLeaseStatus(c.Request.Context(), userID, apiKeyID, leaseID)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			c.AbortWithStatus(499)
			return
		}
		if errors.Is(err, context.DeadlineExceeded) {
			response.ErrorWithDetails(c, http.StatusGatewayTimeout, "Lease status request timed out", "EDGE_LEASE_STATUS_TIMEOUT", nil)
			return
		}
		response.ErrorFrom(c, err)
		return
	}
	response.Success(c, status)
}

type renewLeaseHTTPBody struct {
	ExcludeIngressNodeIDs []int64       `json:"exclude_ingress_node_ids"`
	EntryRTTMs            map[int64]int `json:"entry_rtt_ms"`
	PreferredZoneSlug     string        `json:"preferred_zone_slug"`
}

func (h *BerthEdgeHandler) RenewLease(c *gin.Context) {
	userID, apiKeyID, _, ok := edgeCallerIdentity(c)
	if !ok {
		return
	}
	leaseID := strings.TrimSpace(c.Param("id"))
	if leaseID == "" {
		response.BadRequest(c, "Missing lease ID")
		return
	}
	var opts service.RenewLeaseOptions
	if c.Request.Body != nil {
		const maxRenewBodyBytes = 16 * 1024
		limitedBody := http.MaxBytesReader(c.Writer, c.Request.Body, maxRenewBodyBytes)
		rawBytes, readErr := io.ReadAll(limitedBody)
		if readErr != nil {
			var maxBytesErr *http.MaxBytesError
			if errors.As(readErr, &maxBytesErr) {
				response.BadRequest(c, "Renew lease request body too large")
				return
			}
			response.BadRequest(c, "Failed to read renew lease request body")
			return
		}
		trimmed := bytes.TrimSpace(rawBytes)
		if len(trimmed) > 0 {
			var rawBody renewLeaseHTTPBody
			dec := json.NewDecoder(bytes.NewReader(trimmed))
			if err := dec.Decode(&rawBody); err != nil {
				response.BadRequest(c, "Invalid renew lease request body")
				return
			}
			var trailing any
			if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
				response.BadRequest(c, "Invalid trailing content in renew lease request body")
				return
			}
			if len(rawBody.ExcludeIngressNodeIDs) > 32 || len(rawBody.EntryRTTMs) > 64 {
				response.BadRequest(c, "Renew lease options exceed limit")
				return
			}
			for _, id := range rawBody.ExcludeIngressNodeIDs {
				if id <= 0 {
					response.BadRequest(c, "Invalid exclude_ingress_node_ids value")
					return
				}
			}
			for nodeID, rtt := range rawBody.EntryRTTMs {
				if nodeID <= 0 || rtt < 0 {
					response.BadRequest(c, "Invalid entry_rtt_ms value")
					return
				}
			}
			opts = service.RenewLeaseOptions{
				ExcludeIngressNodeIDs: rawBody.ExcludeIngressNodeIDs,
				EntryRTTMs:            rawBody.EntryRTTMs,
				PreferredZoneSlug:     strings.TrimSpace(rawBody.PreferredZoneSlug),
			}
		}
	}
	resp, err := h.leases.RenewLeaseWithOptions(c.Request.Context(), userID, apiKeyID, leaseID, opts)
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	response.Success(c, resp)
}

func (h *BerthEdgeHandler) RevokeLease(c *gin.Context) {
	userID, apiKeyID, isAdmin, ok := edgeCallerIdentity(c)
	if !ok {
		return
	}
	leaseID := strings.TrimSpace(c.Param("id"))
	if leaseID == "" {
		response.BadRequest(c, "Missing lease ID")
		return
	}
	revSeq, err := h.leases.RevokeLeaseWithKey(c.Request.Context(), userID, apiKeyID, isAdmin, leaseID)
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	response.Success(c, gin.H{"lease_id": leaseID, "revoked": true, "rev_seq": revSeq})
}

func (h *BerthEdgeHandler) ListAvailableLandingNodes(c *gin.Context) {
	userID, _, _, ok := edgeCallerIdentity(c)
	if !ok {
		return
	}
	items, err := h.grants.ListAvailableLandingNodes(c.Request.Context(), userID)
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	response.Success(c, gin.H{"items": items})
}

func (h *BerthEdgeHandler) UserBuildProbePlan(c *gin.Context) {
	userID, _, isAdmin, ok := edgeCallerIdentity(c)
	if !ok {
		return
	}
	if h.leases == nil {
		response.ErrorFrom(c, service.ErrEdgePermitUnavailable)
		return
	}
	var body struct {
		ProxyID       int64 `json:"proxy_id"`
		LandingNodeID int64 `json:"landing_node_id"`
	}
	if c.Request.Body != nil && c.Request.ContentLength != 0 {
		_ = c.ShouldBindJSON(&body)
	}
	plans, err := h.leases.BuildUserProbePlansForTarget(c.Request.Context(), userID, isAdmin, body.LandingNodeID, body.ProxyID)
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	if !isAdmin {
		for i := range plans {
			plans[i].ExitIP = ""
		}
	}
	response.Success(c, gin.H{"targets": plans})
}

func (h *BerthEdgeHandler) AdminBuildProbePlan(c *gin.Context) {
	userID, _, _, ok := edgeCallerIdentity(c)
	if !ok {
		return
	}
	if h.leases == nil {
		response.ErrorFrom(c, service.ErrEdgePermitUnavailable)
		return
	}
	var body struct {
		ProxyID       int64 `json:"proxy_id"`
		LandingNodeID int64 `json:"landing_node_id"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		response.BadRequest(c, "Invalid probe plan request")
		return
	}
	var (
		plan *service.EdgeProbeTargetPlan
		err  error
	)
	if body.LandingNodeID > 0 {
		plan, err = h.leases.BuildProbePlanForLandingNode(c.Request.Context(), userID, body.ProxyID, body.LandingNodeID)
	} else if body.ProxyID > 0 {
		plan, err = h.leases.BuildProbePlanForProxy(c.Request.Context(), userID, body.ProxyID)
	} else {
		response.BadRequest(c, "proxy_id or landing_node_id is required")
		return
	}
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	response.Success(c, plan)
}

func (h *BerthEdgeHandler) ListUserLandingGrants(c *gin.Context) {
	userID, _, _, ok := edgeCallerIdentity(c)
	if !ok {
		return
	}
	items, err := h.grants.ListUserGrants(c.Request.Context(), userID)
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	response.Success(c, gin.H{"items": items})
}

func (h *BerthEdgeHandler) ApplyUserLandingGrant(c *gin.Context) {
	userID, _, _, ok := edgeCallerIdentity(c)
	if !ok {
		return
	}
	var in service.ApplyLandingGrantInput
	if err := c.ShouldBindJSON(&in); err != nil {
		response.BadRequest(c, "Invalid landing grant application body")
		return
	}
	in.GranteeUserID = userID
	created, err := h.grants.ApplyForLandingNode(c.Request.Context(), in)
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	response.Created(c, created)
}

func (h *BerthEdgeHandler) CancelUserLandingGrantApplication(c *gin.Context) {
	userID, _, _, ok := edgeCallerIdentity(c)
	if !ok {
		return
	}
	id, ok := parsePathInt64(c, "id")
	if !ok {
		return
	}
	if err := h.grants.CancelPendingApplication(c.Request.Context(), id, userID); err != nil {
		response.ErrorFrom(c, err)
		return
	}
	response.Success(c, gin.H{"cancelled": true, "id": id})
}

// ---------- Edge Internal Control-Plane Handlers ----------

func (h *BerthEdgeHandler) EdgeHeartbeat(c *gin.Context) {
	nodeID, ok := getAuthenticatedEdgeNodeID(c)
	if !ok {
		return
	}
	var upd service.EdgeHeartbeatUpdate
	if c.Request.ContentLength > 0 {
		if err := c.ShouldBindJSON(&upd); err != nil {
			response.BadRequest(c, "Invalid heartbeat payload")
			return
		}
	}
	now := time.Now()
	// Build signed RevocationSnapshot and load grant limits BEFORE persisting last_heartbeat_at
	// so failed heartbeat responses never advance node liveness eligibility.
	snap, err := h.leases.BuildRevocationSnapshot(c.Request.Context(), now)
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	grantLimits, glErr := h.grants.ListActiveNodeGrantLimits(c.Request.Context(), nodeID)
	if glErr != nil {
		response.ErrorFrom(c, glErr)
		return
	}
	node, err := h.zones.RecordHeartbeat(c.Request.Context(), nodeID, upd, now)
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	osName, archName := service.ParseEdgeArchPair(upd.AgentArch)
	edgeRelease, _, _ := service.LookupEdgeRelease(service.ResolveEdgeReleaseDir(), osName, archName)
	probeTargets, probeErr := h.zones.ProbeTargetsForNode(c.Request.Context(), nodeID)
	var peerPubKeys map[int64]string
	var peerRoles map[int64][]string
	if allNodes, lErr := h.zones.ListNodes(c.Request.Context()); lErr == nil {
		peerPubKeys = make(map[int64]string, len(allNodes))
		peerRoles = make(map[int64][]string, len(allNodes))
		for _, n := range allNodes {
			if n.Status == service.EdgeNodeStatusSuspended {
				continue
			}
			if pk := strings.TrimSpace(n.PubkeyEd25519); pk != "" {
				peerPubKeys[n.ID] = pk
			}
			if len(n.Roles) > 0 {
				rolesCopy := make([]string, len(n.Roles))
				copy(rolesCopy, n.Roles)
				peerRoles[n.ID] = rolesCopy
			}
		}
	} else {
		log.Printf("Berth: heartbeat ListNodes failed for node %d (omitting peer topology to preserve live tunnels): %v", nodeID, lErr)
	}
	payload := gin.H{
		"node":                node,
		"revocation_snapshot": snap,
		"central_pubkey":      h.leases.PublicKeyBase64(),
		"grant_limits":        grantLimits,
	}
	if probeErr == nil && peerPubKeys != nil {
		payload["probe_targets"] = probeTargets
	}
	if peerPubKeys != nil {
		payload["peer_public_keys"] = peerPubKeys
		payload["peer_roles"] = peerRoles
	}
	if edgeRelease != nil {
		payload["edge_release"] = edgeRelease
	}
	response.Success(c, payload)
}

func (h *BerthEdgeHandler) EdgeAccountCredential(c *gin.Context) {
	nodeID, ok := getAuthenticatedEdgeNodeID(c)
	if !ok {
		return
	}
	if h.accounts == nil {
		if h.allowUnwiredPassthrough {
			c.Status(http.StatusNoContent)
			return
		}
		response.ErrorFrom(c, service.ErrEdgePermitUnavailable)
		return
	}
	var body struct {
		LeaseID   string `json:"lease_id"`
		AccountID int64  `json:"account_id"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		response.BadRequest(c, "Invalid account credential request")
		return
	}
	cred, err := service.ResolveUpstreamCredentialForLeaseWithDeps(
		c.Request.Context(),
		h.leases,
		h.accounts,
		h.cages,
		h.tokens,
		nodeID,
		body.LeaseID,
		body.AccountID,
		time.Now(),
	)
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	response.Success(c, cred)
}

func (h *BerthEdgeHandler) EdgeAcquireAccountPermit(c *gin.Context) {
	nodeID, ok := getAuthenticatedEdgeNodeID(c)
	if !ok {
		return
	}
	if h.accounts == nil && h.permits == nil && h.allowUnwiredPassthrough {
		c.Status(http.StatusNoContent)
		return
	}
	if h.accounts == nil || h.permits == nil {
		// Fail closed unless unwired topology-only passthrough was explicitly enabled for tests!
		response.ErrorFrom(c, service.ErrEdgePermitUnavailable)
		return
	}
	var body struct {
		LeaseID     string `json:"lease_id"`
		AccountID   int64  `json:"account_id"`
		OperationID string `json:"operation_id"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		response.BadRequest(c, "Invalid account permit acquire request")
		return
	}
	res, err := service.AcquireEdgeAccountPermitForLease(
		c.Request.Context(),
		h.leases,
		h.accounts,
		h.permits,
		nodeID,
		body.LeaseID,
		body.AccountID,
		body.OperationID,
		time.Now(),
	)
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	if !res.Acquired {
		c.Header("Retry-After", "1")
		c.JSON(http.StatusTooManyRequests, gin.H{
			"code":    http.StatusTooManyRequests,
			"message": service.ErrEdgeAccountConcurrencyLimited.Message,
			"reason":  "EDGE_ACCOUNT_CONCURRENCY_LIMITED",
			"data":    res,
		})
		return
	}
	response.Success(c, res)
}

func (h *BerthEdgeHandler) EdgeRefreshAccountPermit(c *gin.Context) {
	nodeID, ok := getAuthenticatedEdgeNodeID(c)
	if !ok {
		return
	}
	if h.accounts == nil && h.permits == nil && h.allowUnwiredPassthrough {
		c.Status(http.StatusNoContent)
		return
	}
	if h.accounts == nil || h.permits == nil {
		response.ErrorFrom(c, service.ErrEdgePermitUnavailable)
		return
	}
	var body struct {
		LeaseID         string `json:"lease_id"`
		AccountID       int64  `json:"account_id"`
		ParentAccountID int64  `json:"parent_account_id"`
		OperationID     string `json:"operation_id"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		response.BadRequest(c, "Invalid account permit refresh request")
		return
	}
	owned, err := service.RefreshEdgeAccountPermitForLease(
		c.Request.Context(),
		h.leases,
		h.accounts,
		h.permits,
		nodeID,
		body.LeaseID,
		body.AccountID,
		body.ParentAccountID,
		body.OperationID,
		time.Now(),
	)
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	if !owned {
		c.JSON(http.StatusConflict, gin.H{
			"code":    http.StatusConflict,
			"message": service.ErrEdgePermitLost.Message,
			"reason":  "EDGE_PERMIT_LOST",
			"data":    gin.H{"owned": false},
		})
		return
	}
	response.Success(c, gin.H{
		"owned":       true,
		"ttl_seconds": service.EdgeAccountPermitTTLSeconds,
	})
}

func (h *BerthEdgeHandler) EdgeReleaseAccountPermit(c *gin.Context) {
	nodeID, ok := getAuthenticatedEdgeNodeID(c)
	if !ok {
		return
	}
	if h.permits == nil {
		c.Status(http.StatusNoContent)
		return
	}
	var body struct {
		AccountID       int64  `json:"account_id"`
		ParentAccountID int64  `json:"parent_account_id"`
		OperationID     string `json:"operation_id"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		response.BadRequest(c, "Invalid account permit release request")
		return
	}
	if err := service.ReleaseEdgeAccountPermitForNode(
		c.Request.Context(),
		h.accounts,
		h.permits,
		nodeID,
		body.AccountID,
		body.ParentAccountID,
		body.OperationID,
	); err != nil {
		response.ErrorFrom(c, err)
		return
	}
	response.Success(c, gin.H{"released": true})
}

func (h *BerthEdgeHandler) AdminListMeasuredTopology(c *gin.Context) {
	if _, ok := requireEdgeAdmin(c); !ok {
		return
	}
	items, err := h.zones.ListMeasuredTopology(c.Request.Context())
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	response.Success(c, gin.H{"items": items})
}

func (h *BerthEdgeHandler) EdgeDownloadBinary(c *gin.Context) {
	if _, ok := getAuthenticatedEdgeNodeID(c); !ok {
		return
	}
	goos := c.Param("os")
	goarch := c.Param("arch")
	rel, binPath, err := service.LookupEdgeRelease(service.ResolveEdgeReleaseDir(), goos, goarch)
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	if rel == nil || binPath == "" {
		response.NotFound(c, "No staged berth-edge binary for platform")
		return
	}
	c.Header("X-Berth-Edge-Version", rel.Version)
	c.Header("X-Berth-Edge-SHA256", rel.SHA256)
	c.Header("Content-Type", "application/octet-stream")
	c.File(binPath)
}

func (h *BerthEdgeHandler) AdminListEdgeReleases(c *gin.Context) {
	if _, ok := requireEdgeAdmin(c); !ok {
		return
	}
	items := service.ListEdgeReleases(service.ResolveEdgeReleaseDir())
	response.Success(c, gin.H{"items": items})
}

func (h *BerthEdgeHandler) EdgeGrantSlice(c *gin.Context) {
	nodeID, ok := getAuthenticatedEdgeNodeID(c)
	if !ok {
		return
	}
	var body struct {
		GrantID        int64  `json:"grant_id"`
		RequestedBytes int64  `json:"requested_bytes"`
		OperationID    string `json:"operation_id"`
		SyncExpiryOnly bool   `json:"sync_expiry_only"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		response.BadRequest(c, "Invalid grant slice request")
		return
	}
	if body.SyncExpiryOnly {
		res, err := h.grants.RefreshGrantExpiry(c.Request.Context(), body.GrantID, nodeID, time.Now())
		if err != nil {
			response.ErrorFrom(c, err)
			return
		}
		response.Success(c, res)
		return
	}
	res, err := h.grants.ReserveGrantByteSliceWithOp(c.Request.Context(), body.GrantID, nodeID, body.RequestedBytes, body.OperationID, time.Now())
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	response.Success(c, res)
}

func (h *BerthEdgeHandler) EdgeUsageOutbox(c *gin.Context) {
	nodeID, ok := getAuthenticatedEdgeNodeID(c)
	if !ok {
		return
	}
	var body struct {
		Receipts []edgeproto.UsageReceipt `json:"receipts"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		response.BadRequest(c, "Invalid outbox batch")
		return
	}
	acked, rejected, err := h.leases.IngestUsageOutboxDetailed(c.Request.Context(), nodeID, body.Receipts)
	if len(acked) == 0 && len(rejected) == 0 && err != nil {
		response.ErrorFrom(c, err)
		return
	}
	payload := gin.H{"acked_receipt_ids": acked}
	if len(rejected) > 0 {
		payload["rejected_receipt_ids"] = rejected
	}
	if err != nil {
		log.Printf("Berth: usage outbox partial ingest failure for node %d (acked=%d rejected=%d): %v", nodeID, len(acked), len(rejected), err)
		payload["partial_error"] = "usage_outbox_partial_failure"
	}
	response.Success(c, payload)
}

func (h *BerthEdgeHandler) EdgeFailover(c *gin.Context) {
	nodeID, ok := getAuthenticatedEdgeNodeID(c)
	if !ok {
		return
	}
	var req service.EdgeFailoverRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "Invalid failover request")
		return
	}
	req.CallerNodeID = nodeID
	resp, err := h.leases.CoordinateFailover(c.Request.Context(), req)
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	if resp.Action == "cage_rebind_required" {
		c.Header(edgeproto.HeaderAction, "cage_rebind_required")
		c.JSON(http.StatusConflict, gin.H{
			"code":    http.StatusConflict,
			"message": resp.Message,
			"reason":  "cage_rebind_required",
			"data":    resp,
		})
		return
	}
	response.Success(c, resp)
}

func (h *BerthEdgeHandler) EdgeListOAuthTasks(c *gin.Context) {
	nodeID, ok := getAuthenticatedEdgeNodeID(c)
	if !ok {
		return
	}
	claimLimit := 0
	if rawLimit := strings.TrimSpace(c.Query("limit")); rawLimit != "" {
		if n, err := strconv.Atoi(rawLimit); err == nil && n > 0 {
			claimLimit = n
		}
	}
	if rawWait := strings.TrimSpace(c.Query("wait")); rawWait != "" {
		if secs, err := strconv.Atoi(rawWait); err == nil && secs > 0 {
			if secs > 25 {
				secs = 25
			}
			tasks := h.leases.WaitPendingOAuthTasksWithLimit(c.Request.Context(), nodeID, time.Duration(secs)*time.Second, claimLimit)
			response.Success(c, gin.H{"tasks": tasks})
			return
		}
	}
	tasks := h.leases.ListPendingOAuthTasksForNodeWithLimit(c.Request.Context(), nodeID, claimLimit)
	response.Success(c, gin.H{"tasks": tasks})
}

func (h *BerthEdgeHandler) EdgeCompleteOAuthTask(c *gin.Context) {
	nodeID, ok := getAuthenticatedEdgeNodeID(c)
	if !ok {
		return
	}
	taskID := strings.TrimSpace(c.Param("id"))
	var body struct {
		ClaimID        string              `json:"claim_id"`
		StatusCode     int                 `json:"status_code"`
		RespHeaders    map[string][]string `json:"resp_headers"`
		RespBody       string              `json:"resp_body"`
		RespBodyBase64 string              `json:"resp_body_base64"`
		Error          string              `json:"error"`
		ErrorPhase     string              `json:"error_phase"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		response.BadRequest(c, "Invalid task completion body")
		return
	}
	task, err := h.leases.CompleteOAuthTaskWithPhase(
		nodeID,
		taskID,
		strings.TrimSpace(body.ClaimID),
		body.StatusCode,
		body.RespBody,
		body.RespBodyBase64,
		body.RespHeaders,
		body.Error,
		strings.TrimSpace(body.ErrorPhase),
	)
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	if task != nil && task.CompletionOutcome == "expired_late" {
		log.Printf("Berth: late OAuth task completion arrived after timeout node=%d task=%s status=%d (reconciliation may be required)", nodeID, taskID, body.StatusCode)
	}
	response.Success(c, task)
}

// ---------- Admin Topology & Landing Grants Handlers ----------

func (h *BerthEdgeHandler) AdminListZones(c *gin.Context) {
	if _, ok := requireEdgeAdmin(c); !ok {
		return
	}
	items, err := h.zones.ListZones(c.Request.Context())
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	response.Success(c, gin.H{"items": items})
}

func (h *BerthEdgeHandler) AdminCreateZone(c *gin.Context) {
	if _, ok := requireEdgeAdmin(c); !ok {
		return
	}
	var z service.NetworkZone
	if err := c.ShouldBindJSON(&z); err != nil {
		response.BadRequest(c, "Invalid zone body")
		return
	}
	created, err := h.zones.CreateZone(c.Request.Context(), z)
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	response.Created(c, created)
}

func (h *BerthEdgeHandler) AdminListNodes(c *gin.Context) {
	if _, ok := requireEdgeAdmin(c); !ok {
		return
	}
	items, err := h.zones.ListNodes(c.Request.Context())
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	response.Success(c, gin.H{"items": items})
}

func (h *BerthEdgeHandler) AdminCreateNode(c *gin.Context) {
	if _, ok := requireEdgeAdmin(c); !ok {
		return
	}
	var n service.EdgeNode
	if err := c.ShouldBindJSON(&n); err != nil {
		response.BadRequest(c, "Invalid edge node body")
		return
	}
	created, err := h.zones.CreateNode(c.Request.Context(), n)
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	response.Created(c, created)
}

type adminEdgeNodePatchBody struct {
	Name                 *string          `json:"name"`
	ZoneID               *int64           `json:"zone_id"`
	Roles                *[]string        `json:"roles"`
	PublicAddr           *string          `json:"public_addr"`
	TunnelAddr           *string          `json:"tunnel_addr"`
	MgmtEntryAddr        *string          `json:"mgmt_entry_addr"`
	ConnectMode          *string          `json:"connect_mode"`
	ProviderRegion       *string          `json:"provider_region"`
	ExitIP               *string          `json:"exit_ip"`
	ExitCountryCode      *string          `json:"exit_country_code"`
	ExitTimezone         *string          `json:"exit_timezone"`
	ExitLocale           *string          `json:"exit_locale"`
	ExitASNClass         *string          `json:"exit_asn_class"`
	PubkeyEd25519        *string          `json:"pubkey_ed25519"`
	AgentCertFingerprint *string          `json:"agent_cert_fingerprint"`
	Status               *string          `json:"status"`
	MaxBytesMonth        *int64           `json:"max_bytes_month"`
	Meta                 *json.RawMessage `json:"meta"`
}

func (h *BerthEdgeHandler) AdminUpdateNode(c *gin.Context) {
	if _, ok := requireEdgeAdmin(c); !ok {
		return
	}
	id, ok := parsePathInt64(c, "id")
	if !ok {
		return
	}
	var patch adminEdgeNodePatchBody
	if err := c.ShouldBindJSON(&patch); err != nil {
		response.BadRequest(c, "Invalid edge node body")
		return
	}
	existing, err := h.zones.GetNode(c.Request.Context(), id)
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	merged := *existing
	if patch.Name != nil {
		merged.Name = *patch.Name
	}
	if patch.ZoneID != nil {
		merged.ZoneID = *patch.ZoneID
	}
	if patch.Roles != nil {
		merged.Roles = *patch.Roles
	}
	if patch.PublicAddr != nil {
		merged.PublicAddr = *patch.PublicAddr
	}
	if patch.TunnelAddr != nil {
		merged.TunnelAddr = *patch.TunnelAddr
	}
	if patch.MgmtEntryAddr != nil {
		merged.MgmtEntryAddr = *patch.MgmtEntryAddr
	}
	if patch.ConnectMode != nil {
		merged.ConnectMode = *patch.ConnectMode
	}
	if patch.ProviderRegion != nil {
		merged.ProviderRegion = *patch.ProviderRegion
	}
	if patch.ExitIP != nil {
		merged.ExitIP = *patch.ExitIP
	}
	if patch.ExitCountryCode != nil {
		merged.ExitCountryCode = *patch.ExitCountryCode
	}
	if patch.ExitTimezone != nil {
		merged.ExitTimezone = *patch.ExitTimezone
	}
	if patch.ExitLocale != nil {
		merged.ExitLocale = *patch.ExitLocale
	}
	if patch.ExitASNClass != nil {
		merged.ExitASNClass = *patch.ExitASNClass
	}
	if patch.PubkeyEd25519 != nil {
		merged.PubkeyEd25519 = *patch.PubkeyEd25519
	}
	if patch.AgentCertFingerprint != nil {
		merged.AgentCertFingerprint = *patch.AgentCertFingerprint
	}
	if patch.Status != nil {
		merged.Status = *patch.Status
	}
	if patch.MaxBytesMonth != nil {
		merged.MaxBytesMonth = *patch.MaxBytesMonth
	}
	if patch.Meta != nil && len(*patch.Meta) > 0 {
		merged.Meta = *patch.Meta
	}
	updated, err := h.zones.UpdateNode(c.Request.Context(), merged)
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	response.Success(c, updated)
}

func (h *BerthEdgeHandler) AdminListLinks(c *gin.Context) {
	if _, ok := requireEdgeAdmin(c); !ok {
		return
	}
	items, err := h.zones.ListLinks(c.Request.Context())
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	response.Success(c, gin.H{"items": items})
}

func (h *BerthEdgeHandler) AdminCreateLink(c *gin.Context) {
	if _, ok := requireEdgeAdmin(c); !ok {
		return
	}
	var l service.ServerLink
	if err := c.ShouldBindJSON(&l); err != nil {
		response.BadRequest(c, "Invalid server link body")
		return
	}
	created, err := h.zones.CreateLink(c.Request.Context(), l)
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	response.Created(c, created)
}

func (h *BerthEdgeHandler) AdminDeleteLink(c *gin.Context) {
	if _, ok := requireEdgeAdmin(c); !ok {
		return
	}
	id, ok := parsePathInt64(c, "id")
	if !ok {
		return
	}
	if err := h.zones.DeleteLink(c.Request.Context(), id); err != nil {
		response.ErrorFrom(c, err)
		return
	}
	response.Success(c, gin.H{"deleted": true, "id": id})
}

func (h *BerthEdgeHandler) AdminListGrants(c *gin.Context) {
	if _, ok := requireEdgeAdmin(c); !ok {
		return
	}
	items, err := h.grants.ListAdminGrants(c.Request.Context())
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	response.Success(c, gin.H{"items": items})
}

func (h *BerthEdgeHandler) AdminCreateGrant(c *gin.Context) {
	adminID, ok := requireEdgeAdmin(c)
	if !ok {
		return
	}
	var in service.CreateLandingGrantInput
	if err := c.ShouldBindJSON(&in); err != nil {
		response.BadRequest(c, "Invalid landing grant body")
		return
	}
	in.GrantedByAdminID = adminID
	created, err := h.grants.CreateGrant(c.Request.Context(), in)
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	response.Created(c, created)
}

func (h *BerthEdgeHandler) AdminApproveGrant(c *gin.Context) {
	adminID, ok := requireEdgeAdmin(c)
	if !ok {
		return
	}
	id, ok := parsePathInt64(c, "id")
	if !ok {
		return
	}
	var in service.ApproveLandingGrantInput
	if c.Request.ContentLength > 0 {
		if err := c.ShouldBindJSON(&in); err != nil {
			response.BadRequest(c, "Invalid approval body")
			return
		}
	}
	in.GrantID = id
	in.AdminID = adminID
	approved, err := h.grants.ApproveGrant(c.Request.Context(), in)
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	response.Success(c, approved)
}

func (h *BerthEdgeHandler) AdminRejectGrant(c *gin.Context) {
	adminID, ok := requireEdgeAdmin(c)
	if !ok {
		return
	}
	id, ok := parsePathInt64(c, "id")
	if !ok {
		return
	}
	var body struct {
		ReviewNote string `json:"review_note"`
	}
	if c.Request.ContentLength > 0 {
		if err := c.ShouldBindJSON(&body); err != nil {
			response.BadRequest(c, "Invalid rejection body")
			return
		}
	}
	rejected, err := h.grants.RejectGrant(c.Request.Context(), id, adminID, body.ReviewNote)
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	response.Success(c, rejected)
}

func (h *BerthEdgeHandler) AdminRevokeGrant(c *gin.Context) {
	if _, ok := requireEdgeAdmin(c); !ok {
		return
	}
	id, ok := parsePathInt64(c, "id")
	if !ok {
		return
	}
	reason := strings.TrimSpace(c.Query("reason"))
	revSeq, err := h.grants.RevokeGrant(c.Request.Context(), id, reason)
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	response.Success(c, gin.H{"revoked": true, "id": id, "rev_seq": revSeq})
}
