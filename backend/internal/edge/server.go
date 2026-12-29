package edge

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jk-zhang-meta/berth/internal/pkg/edgeproto"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

// UpstreamExecutor executes admitted upstream AI provider HTTP/SSE/WS requests on
// Landing/Compat nodes. Designed as a clean seam so Track A's internal/pkg/cage.Transport
// plugs directly into berth-edge without changing any data-plane routing or admission logic.
type UpstreamExecutor interface {
	DoHTTP(ctx context.Context, req *http.Request, lease *edgeproto.SessionLeaseClaims) (*http.Response, error)
	DialWebSocket(ctx context.Context, targetURL string, headers http.Header, lease *edgeproto.SessionLeaseClaims) (net.Conn, *bufio.Reader, *http.Response, error)
}

// SafeUpstreamExecutor is the default fail-closed IPv4 UpstreamExecutor backed by CompatSSRFGuard.
type SafeUpstreamExecutor struct {
	Guard     *CompatSSRFGuard
	Client    *http.Client
	TLSConfig *tls.Config
}

// NewSafeUpstreamExecutor builds an SSRF-guarded UpstreamExecutor.
func NewSafeUpstreamExecutor(guard *CompatSSRFGuard, tlsCfg *tls.Config) *SafeUpstreamExecutor {
	return &SafeUpstreamExecutor{
		Guard:     guard,
		Client:    guard.NewSafeHTTPClient(tlsCfg),
		TLSConfig: tlsCfg,
	}
}

func (e *SafeUpstreamExecutor) DoHTTP(ctx context.Context, req *http.Request, _ *edgeproto.SessionLeaseClaims) (*http.Response, error) {
	if _, _, _, err := e.Guard.ValidateURL(req.URL.String()); err != nil {
		return nil, err
	}
	outReq := req.Clone(ctx)
	outReq.RequestURI = ""
	return e.Client.Do(outReq)
}

func (e *SafeUpstreamExecutor) DialWebSocket(ctx context.Context, targetURL string, headers http.Header, _ *edgeproto.SessionLeaseClaims) (net.Conn, *bufio.Reader, *http.Response, error) {
	return DialRFC6455WebSocket(ctx, e.Guard, e.TLSConfig, targetURL, headers)
}

// ---------- Central Control-Plane Client ----------

// FailoverCandidateDTO carries optional failover candidate descriptors for Central failover requests.
type FailoverCandidateDTO struct {
	AccountID         int64  `json:"account_id"`
	CageID            int64  `json:"cage_id"`
	CageEpoch         int64  `json:"cage_epoch"`
	GrantID           int64  `json:"grant_id"`
	LandingNodeID     int64  `json:"landing_node_id"`
	CohortTimezone    string `json:"cohort_timezone"`
	CohortCountryCode string `json:"cohort_country_code"`
	CohortLocale      string `json:"cohort_locale"`
}

// FailoverResult mirrors Berth Central's /api/v1/internal/edge/failover response.
type FailoverResult struct {
	Action  string `json:"action"` // switched | cage_rebind_required
	Code    string `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
	Lease   *struct {
		LeaseID    string               `json:"lease_id"`
		Token      string               `json:"token"`
		RouteChain []edgeproto.RouteHop `json:"route_chain"`
		AccountID  int64                `json:"account_id"`
	} `json:"lease,omitempty"`
	RecommendedCohort json.RawMessage `json:"recommended_cohort,omitempty"`
}

// OAuthTaskDTO mirrors Berth Central's Landing-dispatched OAuth/refresh/probe task.
type OAuthTaskDTO struct {
	TaskID     string            `json:"task_id"`
	NodeID     int64             `json:"node_id"`
	AccountID  int64             `json:"account_id"`
	Kind       string            `json:"kind"`
	TargetURL  string            `json:"target_url"`
	Method     string            `json:"method"`
	Headers    map[string]string `json:"headers,omitempty"`
	BodyBase64 string            `json:"body_base64,omitempty"`
}

// CentralClient speaks Ed25519-authenticated control-plane HTTP with Berth Central.
type CentralClient struct {
	BaseURL    string
	NodeID     int64
	PrivateKey ed25519.PrivateKey
	HTTPClient *http.Client
}

// NewCentralClient builds an Ed25519-authenticated Central control-plane client.
func NewCentralClient(baseURL string, nodeID int64, priv ed25519.PrivateKey, httpClient *http.Client) *CentralClient {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	return &CentralClient{
		BaseURL:    strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		NodeID:     nodeID,
		PrivateKey: priv,
		HTTPClient: httpClient,
	}
}

func (c *CentralClient) doSignedJSON(ctx context.Context, method, path string, reqBody any) (int, []byte, error) {
	if c == nil || c.BaseURL == "" {
		return 0, nil, errors.New("edge: central client not configured")
	}
	var raw []byte
	var err error
	if reqBody != nil {
		raw, err = json.Marshal(reqBody)
		if err != nil {
			return 0, nil, err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, bytes.NewReader(raw))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	ts := time.Now().Unix()
	sig, err := edgeproto.SignNodeRequest(c.PrivateKey, c.NodeID, method, path, ts, raw)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set(edgeproto.HeaderNodeID, strconv.FormatInt(c.NodeID, 10))
	req.Header.Set(edgeproto.HeaderNodeTimestamp, strconv.FormatInt(ts, 10))
	req.Header.Set(edgeproto.HeaderNodeSignature, sig)

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	return resp.StatusCode, respBytes, err
}

// HeartbeatReport describes the runtime status, running binary identity, and FR-125 peer probes.
type HeartbeatReport struct {
	Status             string             `json:"status"`
	AgentVersion       string             `json:"agent_version,omitempty"`
	AgentArch          string             `json:"agent_arch,omitempty"`
	AgentSHA256        string             `json:"agent_sha256,omitempty"`
	MeasuredLinks      []MeasuredPeerLink `json:"measured_links"`
	LiveReverseTunnels []int64            `json:"live_reverse_tunnels"`
}

// HeartbeatResult carries the fresh revocation snapshot, live node roles, grant limits, probe targets, and optional staged release.
type HeartbeatResult struct {
	RevocationSnapshot *edgeproto.RevocationSnapshot
	GrantLimits        map[int64]GrantLimits
	NodeRoles          []string
	EdgeRelease        *EdgeReleaseInfo
	ProbeTargets       []ProbeTarget
}

// Heartbeat reports node health to Berth Central and returns the fresh signed RevocationSnapshot.
func (c *CentralClient) Heartbeat(ctx context.Context, status string) (*edgeproto.RevocationSnapshot, error) {
	res, err := c.HeartbeatFull(ctx, HeartbeatReport{Status: status})
	if err != nil {
		return nil, err
	}
	return res.RevocationSnapshot, nil
}

// HeartbeatFull reports node health + running binary metadata and returns snapshot, live roles, grant limits, and staged release.
func (c *CentralClient) HeartbeatFull(ctx context.Context, report HeartbeatReport) (*HeartbeatResult, error) {
	code, raw, err := c.doSignedJSON(ctx, http.MethodPost, "/api/v1/internal/edge/heartbeat", report)
	if err != nil {
		return nil, err
	}
	if code != http.StatusOK {
		return nil, fmt.Errorf("edge: heartbeat failed with status %d", code)
	}
	var env struct {
		Data struct {
			Node *struct {
				Roles []string `json:"roles"`
			} `json:"node"`
			RevocationSnapshot *edgeproto.RevocationSnapshot `json:"revocation_snapshot"`
			GrantLimits        []struct {
				GrantID        int64 `json:"grant_id"`
				MaxConcurrency int   `json:"max_concurrency"`
				MaxRPM         int   `json:"max_rpm"`
			} `json:"grant_limits"`
			EdgeRelease  *EdgeReleaseInfo `json:"edge_release"`
			ProbeTargets []ProbeTarget    `json:"probe_targets"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, err
	}
	if env.Data.RevocationSnapshot == nil {
		return nil, edgeproto.ErrRevocationSnapshotMissing
	}
	res := &HeartbeatResult{
		RevocationSnapshot: env.Data.RevocationSnapshot,
		EdgeRelease:        env.Data.EdgeRelease,
		ProbeTargets:       env.Data.ProbeTargets,
	}
	if env.Data.GrantLimits != nil {
		res.GrantLimits = make(map[int64]GrantLimits, len(env.Data.GrantLimits))
		for _, v := range env.Data.GrantLimits {
			if v.GrantID > 0 {
				res.GrantLimits[v.GrantID] = GrantLimits{
					MaxConcurrency: v.MaxConcurrency,
					MaxRPM:         v.MaxRPM,
				}
			}
		}
	}
	if env.Data.Node != nil && env.Data.Node.Roles != nil {
		res.NodeRoles = make([]string, len(env.Data.Node.Roles))
		copy(res.NodeRoles, env.Data.Node.Roles)
	}
	return res, nil
}

// DownloadBinary fetches a Central-hosted berth-edge binary over an Ed25519-signed GET request.
func (c *CentralClient) DownloadBinary(ctx context.Context, path string, dst io.Writer) error {
	if c == nil || c.BaseURL == "" {
		return errors.New("edge: central client not configured")
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+path, nil)
	if err != nil {
		return err
	}
	ts := time.Now().Unix()
	sig, err := edgeproto.SignNodeRequest(c.PrivateKey, c.NodeID, http.MethodGet, req.URL.Path, ts, nil)
	if err != nil {
		return err
	}
	req.Header.Set(edgeproto.HeaderNodeID, strconv.FormatInt(c.NodeID, 10))
	req.Header.Set(edgeproto.HeaderNodeTimestamp, strconv.FormatInt(ts, 10))
	req.Header.Set(edgeproto.HeaderNodeSignature, sig)

	dlClient := &http.Client{
		Transport: c.HTTPClient.Transport,
		Timeout:   2 * time.Minute,
	}
	resp, err := dlClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: status %d", ErrDownloadFailed, resp.StatusCode)
	}
	_, err = io.Copy(dst, io.LimitReader(resp.Body, 64*1024*1024))
	return err
}

// RequestGrantSlice atomically reserves the next disjoint byte slice from Berth Central
// using the caller's durably persisted idempotent operationID.
func (c *CentralClient) RequestGrantSlice(ctx context.Context, grantID, wantBytes int64, operationID string) (string, int64, time.Time, error) {
	payload := map[string]any{
		"grant_id":        grantID,
		"requested_bytes": wantBytes,
	}
	if wantBytes == 0 {
		payload["sync_expiry_only"] = true
	}
	if strings.TrimSpace(operationID) != "" {
		payload["operation_id"] = strings.TrimSpace(operationID)
	}
	code, raw, err := c.doSignedJSON(ctx, http.MethodPost, "/api/v1/internal/edge/grant-slice", payload)
	if err != nil {
		return "", 0, time.Time{}, err
	}
	if code != http.StatusOK {
		return "", 0, time.Time{}, edgeproto.ErrGrantSliceExhausted
	}
	var env struct {
		Data *struct {
			SliceID      string          `json:"slice_id"`
			GrantedBytes *int64          `json:"granted_bytes"`
			ExpiresAt    json.RawMessage `json:"expires_at"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return "", 0, time.Time{}, err
	}
	if env.Data == nil || strings.TrimSpace(env.Data.SliceID) == "" || env.Data.GrantedBytes == nil || *env.Data.GrantedBytes < 0 {
		return "", 0, time.Time{}, errors.New("edge: malformed grant-slice response payload")
	}
	var exp time.Time
	rawExp := strings.TrimSpace(string(env.Data.ExpiresAt))
	if rawExp != "" && rawExp != "null" {
		var expStr string
		if err := json.Unmarshal([]byte(rawExp), &expStr); err != nil {
			return "", 0, time.Time{}, errors.New("edge: malformed expires_at in grant-slice response")
		}
		if strings.TrimSpace(expStr) == "" {
			return "", 0, time.Time{}, errors.New("edge: empty expires_at string in grant-slice response")
		}
		parsedExp, err := time.Parse(time.RFC3339Nano, expStr)
		if err != nil {
			return "", 0, time.Time{}, fmt.Errorf("edge: malformed expires_at %q in grant-slice response: %w", expStr, err)
		}
		if parsedExp.Unix() <= 0 {
			return "", 0, time.Time{}, errors.New("edge: non-positive expires_at in grant-slice response")
		}
		exp = parsedExp
	}
	return env.Data.SliceID, *env.Data.GrantedBytes, exp, nil
}

// FlushUsageOutbox delivers a batch of terminal receipts idempotently to Berth Central.
func (c *CentralClient) FlushUsageOutbox(ctx context.Context, batch []edgeproto.UsageReceipt) ([]string, error) {
	code, raw, err := c.doSignedJSON(ctx, http.MethodPost, "/api/v1/internal/edge/usage-outbox", map[string]any{
		"receipts": batch,
	})
	if err != nil {
		return nil, err
	}
	if code != http.StatusOK {
		return nil, fmt.Errorf("edge: usage-outbox flush failed status %d", code)
	}
	var env struct {
		Data struct {
			AckedReceiptIDs    []string `json:"acked_receipt_ids"`
			RejectedReceiptIDs []string `json:"rejected_receipt_ids"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, err
	}
	if len(env.Data.RejectedReceiptIDs) == 0 {
		return env.Data.AckedReceiptIDs, nil
	}
	seen := make(map[string]struct{}, len(env.Data.AckedReceiptIDs)+len(env.Data.RejectedReceiptIDs))
	retired := make([]string, 0, len(env.Data.AckedReceiptIDs)+len(env.Data.RejectedReceiptIDs))
	for _, id := range env.Data.AckedReceiptIDs {
		if _, dup := seen[id]; !dup {
			seen[id] = struct{}{}
			retired = append(retired, id)
		}
	}
	for _, id := range env.Data.RejectedReceiptIDs {
		if _, dup := seen[id]; !dup {
			seen[id] = struct{}{}
			retired = append(retired, id)
		}
	}
	return retired, nil
}

// RequestFailover asks Berth Central for same-cohort failover or 409 cage_rebind_required.
func (c *CentralClient) RequestFailover(ctx context.Context, leaseID string, failedAccountID int64, statusCode int, cands []FailoverCandidateDTO) (int, *FailoverResult, error) {
	code, raw, err := c.doSignedJSON(ctx, http.MethodPost, "/api/v1/internal/edge/failover", map[string]any{
		"lease_id":          leaseID,
		"failed_account_id": failedAccountID,
		"status_code":       statusCode,
		"candidates":        cands,
	})
	if err != nil {
		return code, nil, err
	}
	var env struct {
		Data *FailoverResult `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return code, nil, err
	}
	return code, env.Data, nil
}

// PollOAuthTasks retrieves pending OAuth/refresh/probe tasks assigned to this Landing node.
func (c *CentralClient) PollOAuthTasks(ctx context.Context) ([]OAuthTaskDTO, error) {
	code, raw, err := c.doSignedJSON(ctx, http.MethodGet, "/api/v1/internal/edge/oauth-tasks", nil)
	if err != nil {
		return nil, err
	}
	if code != http.StatusOK {
		return nil, fmt.Errorf("edge: poll oauth tasks status %d", code)
	}
	var env struct {
		Data struct {
			Tasks []OAuthTaskDTO `json:"tasks"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, err
	}
	return env.Data.Tasks, nil
}

// CompleteOAuthTask submits the upstream execution result of a dispatched OAuth/refresh/probe task.
func (c *CentralClient) CompleteOAuthTask(ctx context.Context, taskID string, statusCode int, respBody, errMsg string) error {
	code, _, err := c.doSignedJSON(ctx, http.MethodPost, "/api/v1/internal/edge/oauth-tasks/"+taskID+"/complete", map[string]any{
		"status_code": statusCode,
		"resp_body":   respBody,
		"error":       errMsg,
	})
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		return fmt.Errorf("edge: complete oauth task status %d", code)
	}
	return nil
}

// ErrUpstreamCredentialForbidden indicates Central rejected credential issuance for this lease/node.
var ErrUpstreamCredentialForbidden = errors.New("edge: upstream credential forbidden")

// UpstreamCredentialDTO mirrors Berth Central's ephemeral RAM-only upstream credential bundle.
type UpstreamCredentialDTO struct {
	AccountID     int64             `json:"account_id"`
	Platform      string            `json:"platform"`
	AccountType   string            `json:"account_type"`
	Headers       map[string]string `json:"headers"`
	BaseURL       string            `json:"base_url,omitempty"`
	ExpiresAtUnix int64             `json:"expires_at_unix"`
}

// FetchUpstreamCredential requests short-lived upstream auth headers from Berth Central
// strictly for an active SessionLease bound to this Landing node.
// A 204 No Content response indicates passthrough/test mode with no Central account store.
func (c *CentralClient) FetchUpstreamCredential(ctx context.Context, leaseID string, accountID int64) (*UpstreamCredentialDTO, error) {
	code, raw, err := c.doSignedJSON(ctx, http.MethodPost, "/api/v1/internal/edge/account-credential", map[string]any{
		"lease_id":   leaseID,
		"account_id": accountID,
	})
	if err != nil {
		return nil, err
	}
	if code == http.StatusNoContent {
		if os.Getenv("BERTH_EDGE_ALLOW_UNWIRED_204") == "1" {
			return nil, nil
		}
		return nil, errors.New("edge: central returned 204 without upstream credential (fail-closed)")
	}
	if code == http.StatusForbidden || code == http.StatusUnauthorized {
		return nil, fmt.Errorf("%w: status %d", ErrUpstreamCredentialForbidden, code)
	}
	if code != http.StatusOK {
		return nil, fmt.Errorf("edge: fetch upstream credential failed status %d", code)
	}
	var env struct {
		Data *UpstreamCredentialDTO `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, err
	}
	if env.Data == nil {
		return nil, errors.New("edge: empty upstream credential response")
	}
	return env.Data, nil
}

// AccountPermitDTO is returned by Central when reserving an account concurrency slot.
type AccountPermitDTO struct {
	Acquired           bool  `json:"acquired"`
	AccountID          int64 `json:"account_id"`
	ParentAccountID    int64 `json:"parent_account_id,omitempty"`
	MaxConcurrency     int   `json:"max_concurrency"`
	CurrentConcurrency int   `json:"current_concurrency"`
	TTLSeconds         int   `json:"ttl_seconds"`
}

var (
	ErrAccountPermitSaturated = errors.New("edge: account concurrency limit reached")
	ErrAccountPermitForbidden = errors.New("edge: account permit forbidden")
)

func (c *CentralClient) AcquireAccountPermit(ctx context.Context, leaseID string, accountID int64, opID string) (*AccountPermitDTO, error) {
	code, raw, err := c.doSignedJSON(ctx, http.MethodPost, "/api/v1/internal/edge/account-permit/acquire", map[string]any{
		"lease_id":     leaseID,
		"account_id":   accountID,
		"operation_id": opID,
	})
	if err != nil {
		return nil, err
	}
	if code == http.StatusNoContent {
		if os.Getenv("BERTH_EDGE_ALLOW_UNWIRED_204") == "1" {
			return nil, nil
		}
		return nil, errors.New("edge: central returned 204 without account permit (fail-closed)")
	}
	if code == http.StatusTooManyRequests {
		return nil, ErrAccountPermitSaturated
	}
	if code == http.StatusForbidden || code == http.StatusUnauthorized {
		return nil, fmt.Errorf("%w: status %d", ErrAccountPermitForbidden, code)
	}
	if code != http.StatusOK {
		return nil, fmt.Errorf("edge: acquire account permit failed status %d", code)
	}
	var env struct {
		Data *AccountPermitDTO `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, err
	}
	if env.Data == nil {
		return nil, errors.New("edge: empty account permit response")
	}
	if !env.Data.Acquired {
		return nil, ErrAccountPermitSaturated
	}
	return env.Data, nil
}

func (c *CentralClient) RefreshAccountPermit(ctx context.Context, leaseID string, accountID, parentAccountID int64, opID string) (bool, error) {
	code, raw, err := c.doSignedJSON(ctx, http.MethodPost, "/api/v1/internal/edge/account-permit/refresh", map[string]any{
		"lease_id":          leaseID,
		"account_id":        accountID,
		"parent_account_id": parentAccountID,
		"operation_id":      opID,
	})
	if err != nil {
		return false, err
	}
	if code == http.StatusNoContent {
		if os.Getenv("BERTH_EDGE_ALLOW_UNWIRED_204") == "1" {
			return true, nil
		}
		return false, errors.New("edge: central returned 204 on account permit refresh (fail-closed)")
	}
	if code == http.StatusConflict || code == http.StatusUnauthorized || code == http.StatusForbidden {
		return false, nil
	}
	if code != http.StatusOK {
		return false, fmt.Errorf("edge: refresh account permit failed status %d", code)
	}
	var env struct {
		Data *struct {
			Owned bool `json:"owned"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return false, err
	}
	if env.Data == nil {
		return false, nil
	}
	return env.Data.Owned, nil
}

func (s *EdgeServer) startAccountPermit(
	parentCtx context.Context,
	claims *edgeproto.SessionLeaseClaims,
	opID string,
) (context.Context, func(), error) {
	return s.startAccountPermitWithOnLost(parentCtx, claims, opID, nil)
}

func (s *EdgeServer) startAccountPermitWithOnLost(
	parentCtx context.Context,
	claims *edgeproto.SessionLeaseClaims,
	opID string,
	onLost func(),
) (context.Context, func(), error) {
	if s.central == nil || claims == nil || claims.AccountID <= 0 || claims.LeaseID == "" {
		return parentCtx, func() {}, nil
	}
	rpcStart := time.Now()
	permit, err := s.central.AcquireAccountPermit(parentCtx, claims.LeaseID, claims.AccountID, opID)
	if err != nil {
		return nil, nil, err
	}
	if permit == nil {
		return parentCtx, func() {}, nil
	}
	ttlSec := permit.TTLSeconds
	if ttlSec < 15 {
		ttlSec = 60
	}
	// Subtract 2s to dominate Redis whole-second timestamp floor truncation and RPC latency.
	safeTTL := time.Duration(ttlSec-2) * time.Second
	refreshEvery := time.Duration(max(ttlSec/3, 5)) * time.Second

	permitCtx, cancelPermit := context.WithCancelCause(parentCtx)
	var released atomic.Bool
	stopCh := make(chan struct{})
	var stopOnce sync.Once
	notifyLost := func(cause error) {
		cancelPermit(cause)
		if onLost != nil {
			onLost()
		}
	}

	go func() {
		deadline := rpcStart.Add(safeTTL)
		ticker := time.NewTicker(refreshEvery)
		defer ticker.Stop()
		timer := time.NewTimer(max(time.Until(deadline), time.Millisecond))
		defer timer.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-parentCtx.Done():
				return
			case <-timer.C:
				if !released.Load() {
					notifyLost(errors.New("edge: account permit TTL deadline reached"))
				}
				return
			case <-ticker.C:
				rem := time.Until(deadline)
				if rem <= 0 {
					if !released.Load() {
						notifyLost(errors.New("edge: account permit TTL deadline reached"))
					}
					return
				}
				refreshStart := time.Now()
				rCtx, rCancel := context.WithTimeout(parentCtx, rem)
				owned, rErr := s.central.RefreshAccountPermit(rCtx, claims.LeaseID, permit.AccountID, permit.ParentAccountID, opID)
				rCancel()
				if released.Load() {
					return
				}
				if rErr == nil && owned {
					deadline = refreshStart.Add(safeTTL)
					if !timer.Stop() {
						select {
						case <-timer.C:
						default:
						}
					}
					timer.Reset(max(time.Until(deadline), time.Millisecond))
				} else if rErr == nil && !owned {
					notifyLost(errors.New("edge: account permit ownership lost"))
					return
				}
			}
		}
	}()

	releaseFn := func() {
		if released.Swap(true) {
			return
		}
		stopOnce.Do(func() { close(stopCh) })
		// Note: Do NOT cancel permitCtx on ordinary release so an ordinary WS CLOSE releasing
		// its permit never falsely triggers revocation/permit-loss close handling!
		// permitCtx is cancelled solely by parentCtx revocation or actual renewal loss.
		relCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.central.ReleaseAccountPermit(relCtx, permit.AccountID, permit.ParentAccountID, opID)
	}
	return permitCtx, releaseFn, nil
}

func (c *CentralClient) ReleaseAccountPermit(ctx context.Context, accountID, parentAccountID int64, opID string) error {
	_, _, err := c.doSignedJSON(ctx, http.MethodPost, "/api/v1/internal/edge/account-permit/release", map[string]any{
		"account_id":        accountID,
		"parent_account_id": parentAccountID,
		"operation_id":      opID,
	})
	return err
}

// ---------- Unified Multi-Role EdgeServer ----------

type cachedUpstreamCred struct {
	cred      *UpstreamCredentialDTO
	expiresAt time.Time
}

// EdgeServer runs one or more berth-edge roles (ingress_relay, transit, landing, compat)
// over a single HTTP/2 + HTTP/1.1 (h2c or TLS) listener, sharing one fenced AdmissionGate.
type EdgeServer struct {
	cfg            *Config
	central        *CentralClient
	gate           *AdmissionGate
	outbox         *edgeproto.OutboxWAL
	grantWAL       *edgeproto.GrantWAL
	reverseHub     *ReverseTunnelHub
	upstream       UpstreamExecutor
	ssrfGuard      *CompatSSRFGuard
	h2Client       *http.Client
	failoverLookup func(*edgeproto.SessionLeaseClaims) []FailoverCandidateDTO
	credFetcher    func(ctx context.Context, leaseID string, accountID int64) (*UpstreamCredentialDTO, error)

	mu                  sync.Mutex
	srv                 *http.Server
	rolesMu             sync.RWMutex
	roles               []string
	credMu              sync.RWMutex
	creds               map[string]cachedUpstreamCred
	outboxWriteFailures atomic.Int64
}

// EdgeServerOptions configures an EdgeServer cleanly for production or E2E tests.
type EdgeServerOptions struct {
	Config            *Config
	CentralPubKey     ed25519.PublicKey
	CentralClient     *CentralClient
	GrantWAL          *edgeproto.GrantWAL
	OutboxWAL         *edgeproto.OutboxWAL
	ReverseHub        *ReverseTunnelHub
	Upstream          UpstreamExecutor
	SSRFGuard         *CompatSSRFGuard
	FailoverLookup    func(*edgeproto.SessionLeaseClaims) []FailoverCandidateDTO
	CredentialFetcher func(ctx context.Context, leaseID string, accountID int64) (*UpstreamCredentialDTO, error)
}

// NewEdgeServer initializes an EdgeServer with single-mux HTTP/2 transport and AdmissionGate.
func NewEdgeServer(opts EdgeServerOptions) (*EdgeServer, error) {
	if opts.Config == nil {
		return nil, errors.New("edge: nil config")
	}
	opts.Config.ApplyDefaults()

	guard := opts.SSRFGuard
	if guard == nil {
		guard = NewCompatSSRFGuard(opts.Config.AllowedUpstreamHosts, opts.Config.TestAllowLoopbackHosts, nil)
	}
	upstream := opts.Upstream
	if upstream == nil {
		upstream = NewSafeUpstreamExecutor(guard, nil)
	}

	var refiller SliceRefiller
	if opts.CentralClient != nil {
		refiller = opts.CentralClient.RequestGrantSlice
	}

	// Always attach GrantWAL when provided so nodes can hot-enable landing role at runtime.
	// AdmissionGate only touches GrantWAL when expectedLandingNodeID > 0 (landing execution).
	gate := NewAdmissionGate(opts.CentralPubKey, opts.GrantWAL, refiller, opts.Config.GrantSliceBytes, opts.Config.GrantLowWatermark)
	if opts.CentralClient != nil {
		cc := opts.CentralClient
		gate.SetSnapshotRefresher(func(ctx context.Context) (*edgeproto.RevocationSnapshot, error) {
			return cc.Heartbeat(ctx, "")
		})
	}

	// Single-mux HTTP/2 transport supporting both h2c (local/test) and TLS hops.
	h2Tr := &http2.Transport{
		AllowHTTP: true,
		DialTLSContext: func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
			d := &net.Dialer{Timeout: 10 * time.Second}
			return d.DialContext(ctx, network, addr)
		},
	}

	credFetcher := opts.CredentialFetcher
	if credFetcher == nil && opts.CentralClient != nil {
		credFetcher = opts.CentralClient.FetchUpstreamCredential
	}

	return &EdgeServer{
		cfg:            opts.Config,
		central:        opts.CentralClient,
		gate:           gate,
		outbox:         opts.OutboxWAL,
		grantWAL:       opts.GrantWAL,
		reverseHub:     opts.ReverseHub,
		upstream:       upstream,
		ssrfGuard:      guard,
		h2Client:       &http.Client{Transport: h2Tr},
		failoverLookup: opts.FailoverLookup,
		credFetcher:    credFetcher,
		roles:          append([]string(nil), opts.Config.Roles...),
		creds:          make(map[string]cachedUpstreamCred),
	}, nil
}

// HasRole checks whether role is currently active on this node (supporting runtime hot-updates).
func (s *EdgeServer) HasRole(role string) bool {
	s.rolesMu.RLock()
	defer s.rolesMu.RUnlock()
	for _, r := range s.roles {
		if r == role {
			return true
		}
	}
	return false
}

// Roles returns a copy of the node's current active runtime roles.
func (s *EdgeServer) Roles() []string {
	s.rolesMu.RLock()
	defer s.rolesMu.RUnlock()
	return append([]string(nil), s.roles...)
}

// ApplyRuntimeRoles atomically replaces the node's active runtime roles from Central heartbeat.
// Returns true if the role set changed.
func (s *EdgeServer) ApplyRuntimeRoles(next []string) bool {
	cleaned := make([]string, 0, len(next))
	seen := make(map[string]struct{}, len(next))
	for _, r := range next {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		if _, ok := seen[r]; ok {
			continue
		}
		seen[r] = struct{}{}
		cleaned = append(cleaned, r)
	}
	s.rolesMu.Lock()
	defer s.rolesMu.Unlock()
	changed := len(cleaned) != len(s.roles)
	if !changed {
		for i := range cleaned {
			if cleaned[i] != s.roles[i] {
				changed = true
				break
			}
		}
	}
	if changed {
		s.roles = cleaned
	}
	return changed
}

// Gate exposes the node's single fenced AdmissionGate.
func (s *EdgeServer) Gate() *AdmissionGate { return s.gate }

// Outbox exposes the node's durable UsageReceipt outbox WAL.
func (s *EdgeServer) Outbox() *edgeproto.OutboxWAL { return s.outbox }

// OutboxWriteFailures returns the count of failed durable outbox receipt appends observed.
func (s *EdgeServer) OutboxWriteFailures() int64 { return s.outboxWriteFailures.Load() }

// Handler returns the unified HTTP/1.1 + h2c HTTP/2 handler for this EdgeServer.
func (s *EdgeServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealthz)
	mux.HandleFunc(edgeproto.TunnelExecutePath, s.handleTunnelExecute)
	mux.HandleFunc(edgeproto.TunnelWSBridgePath, s.handleTunnelWSBridge)
	mux.HandleFunc(edgeproto.TunnelConnectPath, s.handleTunnelConnect)
	mux.HandleFunc("/", s.handleIngressClient)
	root := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			s.handleIngressClient(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	})
	return h2c.NewHandler(root, &http2.Server{
		MaxConcurrentStreams: uint32(s.cfg.MaxConcurrentStreams),
	})
}

// Serve runs the EdgeServer on ln until ctx is cancelled.
func (s *EdgeServer) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 15 * time.Second,
	}
	s.mu.Lock()
	s.srv = srv
	s.mu.Unlock()

	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	err := srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (s *EdgeServer) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":         "ok",
		"node_id":        s.cfg.NodeID,
		"node_name":      s.cfg.NodeName,
		"roles":          s.Roles(),
		"active_streams": s.gate.ActiveStreamCount(),
	})
}

func extractBearerLease(r *http.Request) string {
	if tok := strings.TrimSpace(r.Header.Get(edgeproto.HeaderLease)); tok != "" {
		return tok
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	return ""
}

func newReceiptID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return "rcpt-" + hex.EncodeToString(b[:])
}

// ---------- Ingress Relay Client Handling ----------

func defaultProviderBaseURL(platform, reqPath string) string {
	switch strings.ToLower(strings.TrimSpace(platform)) {
	case "openai", "codex":
		if strings.HasPrefix(reqPath, "/backend-api/") {
			return "https://chatgpt.com"
		}
		return "https://api.openai.com"
	case "anthropic", "claude":
		return "https://api.anthropic.com"
	case "antigravity", "gemini":
		if strings.HasPrefix(reqPath, "/v1internal") {
			return "https://cloudcode-pa.googleapis.com"
		}
		return "https://generativelanguage.googleapis.com"
	case "xai", "grok":
		return "https://api.x.ai"
	default:
		return ""
	}
}

func (s *EdgeServer) handleIngressClient(w http.ResponseWriter, r *http.Request) {
	leaseToken := extractBearerLease(r)
	if leaseToken == "" {
		http.Error(w, "missing session lease token", http.StatusUnauthorized)
		return
	}

	admitted, err := s.gate.Admit(r.Context(), leaseToken, 0, nil)
	if err != nil {
		writeAdmissionError(w, err)
		return
	}
	defer admitted.Release()

	// Uniform mesh entry check: Central's Ed25519-signed route_chain[0] cryptographically
	// authorizes this node as the client's zone entry hop (no static ingress_relay tag required).
	route := admitted.Claims().RouteChain
	if len(route) > 0 && route[0].NodeID != s.cfg.NodeID && !s.HasRole(RoleIngressRelay) {
		http.Error(w, "node is not authorized entry hop for this lease", http.StatusForbidden)
		return
	}

	if r.Method == http.MethodConnect {
		connectTarget := strings.TrimSpace(r.Header.Get(edgeproto.HeaderConnectTarget))
		if connectTarget == "" {
			connectTarget = strings.TrimSpace(r.Host)
		}
		if connectTarget == "" {
			http.Error(w, "missing CONNECT target host:port", http.StatusBadRequest)
			return
		}
		s.handleIngressConnect(w, r, admitted, leaseToken, connectTarget)
		return
	}

	targetURL := strings.TrimSpace(r.Header.Get(edgeproto.HeaderUpstreamURL))
	if targetURL == "" {
		base := strings.TrimRight(s.cfg.DefaultUpstreamBaseURL, "/")
		if base == "" {
			base = defaultProviderBaseURL(admitted.Claims().Platform, r.URL.Path)
		}
		if base == "" {
			http.Error(w, "missing upstream target url", http.StatusBadRequest)
			return
		}
		targetURL = base + r.URL.RequestURI()
	}

	if IsWebSocketUpgrade(r) {
		s.handleIngressWebSocket(w, r, admitted, leaseToken, targetURL)
		return
	}

	s.handleIngressHTTP(w, r, admitted, leaseToken, targetURL)
}

func (s *EdgeServer) handleIngressHTTP(
	w http.ResponseWriter,
	r *http.Request,
	admitted *AdmittedStream,
	leaseToken string,
	targetURL string,
) {
	// Buffer small request bodies so pre-commit failover can cleanly retry on a same-cohort account.
	var bodyBytes []byte
	if r.Body != nil {
		var err error
		bodyBytes, err = io.ReadAll(io.LimitReader(r.Body, 16*1024*1024))
		if err != nil {
			http.Error(w, "failed reading request body", http.StatusBadRequest)
			return
		}
	}

	curLeaseToken := leaseToken
	curClaims := admitted.Claims()
	curRoute := curClaims.RouteChain

	for attempt := 0; attempt < 2; attempt++ {
		resp, err := s.dispatchTunnelHTTP(admitted.Context(), curRoute, 0, curLeaseToken, r.Method, targetURL, r.Header, bodyBytes)
		if err != nil {
			http.Error(w, fmt.Sprintf("tunnel dispatch failed: %v", err), http.StatusBadGateway)
			return
		}

		// Pre-commit failover on upstream 429/529 (strictly BEFORE writing client headers!).
		// Local concurrency saturation (`X-Berth-Local-Limit`) MUST NOT switch accounts —
		// return 429 directly to the caller, matching Rust ingress (`edge/src/server.rs`).
		isLocalLimit := strings.TrimSpace(resp.Header.Get("X-Berth-Local-Limit")) != ""
		if attempt == 0 && !isLocalLimit && (resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == 529) && s.central != nil {
			_ = resp.Body.Close()
			var cands []FailoverCandidateDTO
			if s.failoverLookup != nil {
				cands = s.failoverLookup(curClaims)
			}
			foCode, foRes, foErr := s.central.RequestFailover(admitted.Context(), curClaims.LeaseID, curClaims.AccountID, resp.StatusCode, cands)
			if foErr == nil && foRes != nil {
				if foRes.Action == "switched" && foRes.Lease != nil && foRes.Lease.Token != "" {
					curLeaseToken = foRes.Lease.Token
					curRoute = foRes.Lease.RouteChain
					if nextClaims, verr := edgeproto.VerifyLease(s.gate.centralPubKey, curLeaseToken, time.Now()); verr == nil {
						curClaims = nextClaims
					}
					continue
				}
				if foCode == http.StatusConflict || foRes.Action == "cage_rebind_required" {
					w.Header().Set("Content-Type", "application/json")
					w.Header().Set(edgeproto.HeaderAction, "cage_rebind_required")
					w.WriteHeader(http.StatusConflict)
					_ = json.NewEncoder(w).Encode(map[string]any{
						"error": map[string]any{
							"code":               "cage_rebind_required",
							"message":            foRes.Message,
							"recommended_cohort": foRes.RecommendedCohort,
						},
					})
					return
				}
			}
			// If failover didn't switch or return 409, return 429/529 transparently.
			http.Error(w, "upstream rate limited", resp.StatusCode)
			return
		}

		defer func() { _ = resp.Body.Close() }()
		copyForwardHeaders(w.Header(), resp.Header)
		w.WriteHeader(resp.StatusCode)
		flusher, _ := w.(http.Flusher)
		if flusher != nil {
			flusher.Flush()
		}

		isSSE := strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream")
		buf := make([]byte, 16*1024)
		for {
			if err := admitted.Context().Err(); err != nil {
				if isSSE {
					_, _ = io.WriteString(w, "event: error\ndata: {\"code\":\"cage_rebind_required\",\"reason\":\"stream_revoked\"}\n\n")
					if flusher != nil {
						flusher.Flush()
					}
				}
				return
			}
			n, rerr := resp.Body.Read(buf)
			if n > 0 {
				if _, werr := w.Write(buf[:n]); werr != nil {
					return
				}
				if flusher != nil {
					flusher.Flush()
				}
			}
			if rerr != nil {
				if isSSE && admitted.Context().Err() != nil {
					_, _ = io.WriteString(w, "event: error\ndata: {\"code\":\"cage_rebind_required\",\"reason\":\"stream_revoked\"}\n\n")
					if flusher != nil {
						flusher.Flush()
					}
				}
				return
			}
		}
	}
}

func (s *EdgeServer) handleIngressWebSocket(
	w http.ResponseWriter,
	r *http.Request,
	admitted *AdmittedStream,
	leaseToken string,
	targetURL string,
) {
	secKey := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if secKey == "" {
		http.Error(w, "missing Sec-WebSocket-Key", http.StatusBadRequest)
		return
	}

	// Open bidirectional full-duplex H2 stream to Landing along route_chain BEFORE hijacking!
	pr, pw := io.Pipe()
	bridgeResp, err := s.dispatchTunnelWSBridge(admitted.Context(), admitted.Claims().RouteChain, 0, leaseToken, targetURL, r.Header, pr)
	if err != nil {
		_ = pw.Close()
		http.Error(w, fmt.Sprintf("ws bridge failed: %v", err), http.StatusBadGateway)
		return
	}
	if bridgeResp.StatusCode != http.StatusOK {
		errBody, _ := io.ReadAll(io.LimitReader(bridgeResp.Body, 4096))
		_ = bridgeResp.Body.Close()
		_ = pw.Close()
		http.Error(w, string(errBody), bridgeResp.StatusCode)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = bridgeResp.Body.Close()
		_ = pw.Close()
		http.Error(w, "websocket hijack unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, clientRW, err := hj.Hijack()
	if err != nil {
		_ = bridgeResp.Body.Close()
		_ = pw.Close()
		return
	}
	defer func() {
		_ = pw.Close()
		_ = bridgeResp.Body.Close()
		_ = clientConn.Close()
	}()

	// Complete RFC 6455 handshake with client.
	accept := ComputeWebSocketAccept(secKey)
	_, err = fmt.Fprintf(clientRW,
		"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n",
		accept,
	)
	if err != nil {
		return
	}
	if err := clientRW.Flush(); err != nil {
		return
	}

	var writeMu sync.Mutex
	writeClientFrame := func(op byte, payload []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return WriteRFC6455Frame(clientConn, op, payload, false)
	}

	done := make(chan struct{}, 2)

	// Watch revocation / stale snapshot -> send RFC 6455 close code 4009 immediately!
	go func() {
		<-admitted.Context().Done()
		writeMu.Lock()
		_ = WriteRFC6455Close(clientConn, WSCloseCageRebind, "stream_revoked", false)
		writeMu.Unlock()
		_ = pw.Close()
		_ = clientConn.Close()
	}()

	// Client WS frames -> H2 ws-bridge
	go func() {
		defer func() {
			_ = pw.Close()
			done <- struct{}{}
		}()
		for {
			op, payload, rerr := ReadRFC6455Frame(clientRW, edgeproto.DefaultMaxWSFrameBytes)
			if rerr != nil {
				return
			}
			if werr := edgeproto.WriteWSFrame(pw, op, payload); werr != nil {
				return
			}
			if (op & 0x0F) == edgeproto.WSOpClose {
				return
			}
		}
	}()

	// H2 ws-bridge -> Client WS frames
	go func() {
		defer func() { done <- struct{}{} }()
		for {
			op, payload, rerr := edgeproto.ReadWSFrame(bridgeResp.Body, edgeproto.DefaultMaxWSFrameBytes)
			if rerr != nil {
				return
			}
			if werr := writeClientFrame(op, payload); werr != nil {
				return
			}
			if (op & 0x0F) == edgeproto.WSOpClose {
				return
			}
		}
	}()

	<-done
}

// ErrTransitForwardingRetired is returned when an obsolete multi-hop intermediate
// transit forwarding request is dispatched. HarborFabric owns multi-hop forwarding.
var ErrTransitForwardingRetired = errors.New("edge: intermediate transit forwarding is retired; ingress must route directly to landing via HarborFabric")

func writeTransitForwardingRetired(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusGone)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]any{
			"code":    "transit_forwarding_retired",
			"message": ErrTransitForwardingRetired.Error(),
		},
	})
}

// isSignedBRT2HubHandoff reports whether route is the tightly-scoped 3-hop signed BRT2 hub handoff:
// [ingress (direct) -> brt2_hub (direct) -> landing (reverse_tunnel)] at hopIdx 0 or 1.
func isSignedBRT2HubHandoff(route []edgeproto.RouteHop, hopIdx int) bool {
	return len(route) == 3 &&
		route[1].LinkClass != "reverse_tunnel" &&
		route[2].LinkClass == "reverse_tunnel" &&
		(hopIdx == 0 || hopIdx == 1)
}

func (s *EdgeServer) handleBRT2HubHandoff(
	w http.ResponseWriter,
	r *http.Request,
	hdrRoute []edgeproto.RouteHop,
	hopIdx int,
	path string,
	method string,
	target string,
) {
	if hopIdx != 1 || !isSignedBRT2HubHandoff(hdrRoute, hopIdx) {
		writeTransitForwardingRetired(w)
		return
	}
	if s.reverseHub == nil {
		http.Error(w, "reverse tunnel hub unavailable", http.StatusServiceUnavailable)
		return
	}
	leaseToken := extractBearerLease(r)
	if leaseToken == "" {
		http.Error(w, "missing session lease token", http.StatusUnauthorized)
		return
	}
	admitted, err := s.gate.Admit(r.Context(), leaseToken, 0, nil)
	if err != nil {
		writeAdmissionError(w, err)
		return
	}
	defer admitted.Release()

	signedRoute := admitted.Claims().RouteChain
	if len(signedRoute) != len(hdrRoute) || !isSignedBRT2HubHandoff(signedRoute, hopIdx) || signedRoute[1].NodeID != s.cfg.NodeID {
		http.Error(w, "tunnel route header conflicts with signed lease route", http.StatusForbidden)
		return
	}
	for i := range signedRoute {
		if signedRoute[i] != hdrRoute[i] {
			http.Error(w, "tunnel route header conflicts with signed lease route", http.StatusForbidden)
			return
		}
	}

	resp, err := s.nextHopDispatch(admitted.Context(), signedRoute, hopIdx, path, leaseToken, method, target, r.Header, r.Body)
	if err != nil {
		http.Error(w, fmt.Sprintf("brt2 hub handoff failed: %v", err), http.StatusBadGateway)
		return
	}
	defer func() { _ = resp.Body.Close() }()

	copyForwardHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	flusher, _ := w.(http.Flusher)
	if flusher != nil {
		flusher.Flush()
	}
	buf := make([]byte, 32*1024)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if rerr != nil {
			return
		}
	}
}

// ---------- Tunnel Dispatch Helpers (Ingress -> Landing / Signed BRT2 Hub Handoff) ----------

func (s *EdgeServer) nextHopDispatch(
	ctx context.Context,
	route []edgeproto.RouteHop,
	curHopIdx int,
	path string,
	leaseToken string,
	method string,
	targetURL string,
	origHeaders http.Header,
	body io.Reader,
) (*http.Response, error) {
	nextIdx := curHopIdx + 1
	if len(route) == 0 {
		return nil, errors.New("edge: empty route chain")
	}
	if nextIdx >= len(route) {
		// Current node IS the final landing hop — execute directly locally via internal dispatch!
		return nil, errors.New("edge: no next hop in route")
	}
	// Pure intermediate transit forwarding is retired: allow ONLY 2-hop [ingress -> landing]
	// or the tightly-scoped signed 3-hop BRT2 hub handoff [ingress -> brt2_hub -> reverse_tunnel].
	brt2Handoff := isSignedBRT2HubHandoff(route, curHopIdx)
	allowedHop := (curHopIdx == 0 && (len(route) == 2 || brt2Handoff)) || (curHopIdx == 1 && brt2Handoff)
	if !allowedHop {
		return nil, ErrTransitForwardingRetired
	}

	nextHop := route[nextIdx]
	if curHopIdx == 1 && nextHop.LinkClass != "reverse_tunnel" {
		return nil, ErrTransitForwardingRetired
	}
	routeHdr, err := edgeproto.EncodeRouteHeader(route)
	if err != nil {
		return nil, err
	}

	reqURL := "http://" + nextHop.Addr + path
	if nextHop.LinkClass == "reverse_tunnel" {
		reqURL = fmt.Sprintf("http://node-%d.edge.internal%s", nextHop.NodeID, path)
	}
	fwdReq, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, body)
	if err != nil {
		return nil, err
	}
	if path == edgeproto.TunnelWSBridgePath || path == edgeproto.TunnelConnectPath {
		fwdReq.ContentLength = -1
	}
	copyForwardHeaders(fwdReq.Header, origHeaders)
	fwdReq.Header.Set(edgeproto.HeaderRoute, routeHdr)
	fwdReq.Header.Set(edgeproto.HeaderHopIndex, strconv.Itoa(nextIdx))
	fwdReq.Header.Set(edgeproto.HeaderLease, leaseToken)
	fwdReq.Header.Set(edgeproto.HeaderUpstreamMethod, method)
	if path == edgeproto.TunnelConnectPath {
		fwdReq.Header.Set(edgeproto.HeaderConnectTarget, targetURL)
	} else {
		fwdReq.Header.Set(edgeproto.HeaderUpstreamURL, targetURL)
	}

	if nextHop.LinkClass == "reverse_tunnel" {
		if s.reverseHub == nil {
			return nil, edgeproto.ErrReverseTunnelUnavailable
		}
		return s.reverseHub.RoundTrip(nextHop.NodeID, fwdReq)
	}
	return s.h2Client.Do(fwdReq)
}

func (s *EdgeServer) dispatchTunnelHTTP(
	ctx context.Context,
	route []edgeproto.RouteHop,
	curHopIdx int,
	leaseToken, method, targetURL string,
	origHeaders http.Header,
	bodyBytes []byte,
) (*http.Response, error) {
	// If single-hop (ingress relay IS also landing node), invoke locally over loopback/in-process.
	if len(route) == 1 && route[0].NodeID == s.cfg.NodeID {
		return s.nextHopDispatch(ctx, []edgeproto.RouteHop{route[0], route[0]}, 0, edgeproto.TunnelExecutePath, leaseToken, method, targetURL, origHeaders, bytes.NewReader(bodyBytes))
	}
	return s.nextHopDispatch(ctx, route, curHopIdx, edgeproto.TunnelExecutePath, leaseToken, method, targetURL, origHeaders, bytes.NewReader(bodyBytes))
}

func (s *EdgeServer) dispatchTunnelWSBridge(
	ctx context.Context,
	route []edgeproto.RouteHop,
	curHopIdx int,
	leaseToken, targetURL string,
	origHeaders http.Header,
	body io.Reader,
) (*http.Response, error) {
	if len(route) == 1 && route[0].NodeID == s.cfg.NodeID {
		return s.nextHopDispatch(ctx, []edgeproto.RouteHop{route[0], route[0]}, 0, edgeproto.TunnelWSBridgePath, leaseToken, http.MethodGet, targetURL, origHeaders, body)
	}
	return s.nextHopDispatch(ctx, route, curHopIdx, edgeproto.TunnelWSBridgePath, leaseToken, http.MethodGet, targetURL, origHeaders, body)
}

func (s *EdgeServer) dispatchTunnelConnect(
	ctx context.Context,
	route []edgeproto.RouteHop,
	curHopIdx int,
	leaseToken, connectTarget string,
	origHeaders http.Header,
	body io.Reader,
) (*http.Response, error) {
	if len(route) == 1 && route[0].NodeID == s.cfg.NodeID {
		return s.nextHopDispatch(ctx, []edgeproto.RouteHop{route[0], route[0]}, 0, edgeproto.TunnelConnectPath, leaseToken, http.MethodConnect, connectTarget, origHeaders, body)
	}
	return s.nextHopDispatch(ctx, route, curHopIdx, edgeproto.TunnelConnectPath, leaseToken, http.MethodConnect, connectTarget, origHeaders, body)
}

// ---------- Ingress & Transit/Landing Transparent CONNECT Tunnel ----------

func (s *EdgeServer) handleIngressConnect(
	w http.ResponseWriter,
	r *http.Request,
	admitted *AdmittedStream,
	leaseToken string,
	connectTarget string,
) {
	pr, pw := io.Pipe()
	bridgeResp, err := s.dispatchTunnelConnect(admitted.Context(), admitted.Claims().RouteChain, 0, leaseToken, connectTarget, r.Header, pr)
	if err != nil {
		_ = pw.Close()
		http.Error(w, fmt.Sprintf("connect tunnel failed: %v", err), http.StatusBadGateway)
		return
	}
	if bridgeResp.StatusCode != http.StatusOK {
		errBody, _ := io.ReadAll(io.LimitReader(bridgeResp.Body, 4096))
		_ = bridgeResp.Body.Close()
		_ = pw.Close()
		http.Error(w, string(errBody), bridgeResp.StatusCode)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = bridgeResp.Body.Close()
		_ = pw.Close()
		http.Error(w, "connect hijack unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, clientRW, err := hj.Hijack()
	if err != nil {
		_ = bridgeResp.Body.Close()
		_ = pw.Close()
		return
	}
	defer func() {
		_ = pw.Close()
		_ = bridgeResp.Body.Close()
		_ = clientConn.Close()
	}()

	if _, err := io.WriteString(clientRW, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if err := clientRW.Flush(); err != nil {
		return
	}

	done := make(chan struct{}, 2)
	go func() {
		<-admitted.Context().Done()
		_ = pw.Close()
		_ = bridgeResp.Body.Close()
		_ = clientConn.Close()
	}()
	go func() {
		defer func() {
			_ = pw.Close()
			done <- struct{}{}
		}()
		_, _ = io.Copy(pw, clientRW)
	}()
	go func() {
		defer func() {
			done <- struct{}{}
		}()
		_, _ = io.Copy(clientConn, bridgeResp.Body)
	}()

	<-done
}

func (s *EdgeServer) handleTunnelConnect(w http.ResponseWriter, r *http.Request) {
	route, err := edgeproto.DecodeRouteHeader(r.Header.Get(edgeproto.HeaderRoute))
	if err != nil || len(route) == 0 {
		http.Error(w, "invalid X-Berth-Route header", http.StatusBadRequest)
		return
	}
	hopIdx, err := strconv.Atoi(strings.TrimSpace(r.Header.Get(edgeproto.HeaderHopIndex)))
	if err != nil || hopIdx < 0 || hopIdx >= len(route) {
		http.Error(w, "invalid X-Berth-Hop-Index header", http.StatusBadRequest)
		return
	}

	// Intermediate Berth transit forwarding is retired; allow ONLY signed 3-hop BRT2 hub handoff at hop 1.
	if hopIdx < len(route)-1 {
		if hopIdx == 1 && isSignedBRT2HubHandoff(route, hopIdx) {
			connectTarget := strings.TrimSpace(r.Header.Get(edgeproto.HeaderConnectTarget))
			if connectTarget == "" {
				http.Error(w, "missing X-Berth-Connect-Target", http.StatusBadRequest)
				return
			}
			s.handleBRT2HubHandoff(w, r, route, hopIdx, edgeproto.TunnelConnectPath, http.MethodConnect, connectTarget)
			return
		}
		writeTransitForwardingRetired(w)
		return
	}

	s.handleLandingConnect(w, r)
}

func (s *EdgeServer) handleLandingConnect(w http.ResponseWriter, r *http.Request) {
	if !s.HasRole(RoleLanding) && !s.HasRole(RoleCompat) {
		http.Error(w, "landing/compat role not enabled", http.StatusForbidden)
		return
	}
	if s.outbox != nil && s.outbox.IsDegraded() {
		http.Error(w, "durable usage outbox unavailable; failing closed", http.StatusServiceUnavailable)
		return
	}

	startTime := time.Now()
	leaseToken := extractBearerLease(r)
	rc := http.NewResponseController(w)
	var rcMu sync.Mutex
	rcDisarmed := false
	interruptIO := func() {
		rcMu.Lock()
		if !rcDisarmed {
			now := time.Now()
			_ = rc.SetReadDeadline(now)
			_ = rc.SetWriteDeadline(now)
		}
		rcMu.Unlock()
	}
	defer func() {
		rcMu.Lock()
		rcDisarmed = true
		rcMu.Unlock()
	}()
	var targetMu sync.Mutex
	var targetConn net.Conn

	admitted, err := s.gate.Admit(r.Context(), leaseToken, s.cfg.NodeID, func(_ error) {
		targetMu.Lock()
		c := targetConn
		targetMu.Unlock()
		if c != nil {
			_ = c.Close()
		}
		interruptIO()
	})
	if err != nil {
		writeAdmissionError(w, err)
		return
	}
	defer admitted.Release()
	claims := admitted.Claims()

	connectTarget := strings.TrimSpace(r.Header.Get(edgeproto.HeaderConnectTarget))
	if connectTarget == "" {
		http.Error(w, "missing X-Berth-Connect-Target", http.StatusBadRequest)
		return
	}

	conn, _, err := s.ssrfGuard.DialValidatedPublicTCP(admitted.Context(), connectTarget)
	if err != nil {
		statusCode := http.StatusBadGateway
		if errors.Is(err, ErrSSRFAuthorityBlocked) || errors.Is(err, ErrSSRFPrivateIPBlocked) || errors.Is(err, ErrSSRFNoPublicIPv4Found) {
			statusCode = http.StatusForbidden
		}
		s.recordReceipt(claims, 0, 0, statusCode, 0, time.Since(startTime))
		http.Error(w, fmt.Sprintf("connect dial error: %v", err), statusCode)
		return
	}
	targetMu.Lock()
	targetConn = conn
	targetMu.Unlock()
	defer func() { _ = conn.Close() }()

	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)
	if flusher != nil {
		flusher.Flush()
	}

	var ingressBytes, egressBytes int64
	var bytesMu sync.Mutex
	var writeRespMu sync.Mutex
	respClosed := false

	inboundDone := make(chan struct{})
	outboundDone := make(chan struct{})

	// Client -> Target TCP (pre-debiting ingress bytes)
	go func() {
		defer func() {
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
			close(inboundDone)
		}()
		buf := make([]byte, min(s.cfg.PreDebitChunkSize, 32*1024))
		for {
			n, rerr := r.Body.Read(buf)
			if n > 0 {
				if _, derr := admitted.PreDebit(admitted.Context(), int64(n)); derr != nil {
					_ = conn.Close()
					return
				}
				if _, werr := conn.Write(buf[:n]); werr != nil {
					return
				}
				bytesMu.Lock()
				ingressBytes += int64(n)
				bytesMu.Unlock()
			}
			if rerr != nil {
				return
			}
		}
	}()

	// Target TCP -> Client (pre-debiting egress bytes and settling/refunding every debitID!)
	go func() {
		defer close(outboundDone)
		buf := make([]byte, min(s.cfg.PreDebitChunkSize, 32*1024))
		for {
			n, rerr := conn.Read(buf)
			if n > 0 {
				allowed, debitID, derr := admitted.PreDebitUpTo(admitted.Context(), int64(n))
				if allowed > 0 {
					writeRespMu.Lock()
					closed := respClosed
					var written int
					var werr error
					if !closed {
						written, werr = w.Write(buf[:allowed])
						if werr == nil && flusher != nil {
							flusher.Flush()
						}
					}
					writeRespMu.Unlock()
					if written > 0 {
						bytesMu.Lock()
						egressBytes += int64(written)
						bytesMu.Unlock()
					}
					if int64(written) < allowed {
						admitted.RefundConfirmedUnsent(debitID, allowed-int64(written))
					} else {
						admitted.MarkDebitSettled(debitID)
					}
					if closed || werr != nil {
						return
					}
				} else if debitID != "" {
					admitted.MarkDebitSettled(debitID)
				}
				if derr != nil || allowed < int64(n) {
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}()

	select {
	case <-admitted.Context().Done():
		// Release grant concurrency slot & unblock downstream write BEFORE waiting for outbound!
		admitted.Release()
		interruptIO()
		_ = conn.Close()
	case <-outboundDone:
		admitted.Release()
		_ = conn.Close()
	case <-inboundDone:
		// Wait briefly for target's remaining response bytes before closing.
		select {
		case <-outboundDone:
		case <-admitted.Context().Done():
			admitted.Release()
			interruptIO()
			_ = conn.Close()
		case <-time.After(10 * time.Second):
			interruptIO()
			_ = conn.Close()
		}
	}

	writeRespMu.Lock()
	respClosed = true
	writeRespMu.Unlock()
	_ = conn.Close()
	<-outboundDone

	bytesMu.Lock()
	inB, outB := ingressBytes, egressBytes
	bytesMu.Unlock()
	s.recordReceipt(claims, inB, outB, http.StatusOK, 0, time.Since(startTime))
}

// ---------- Transit & Landing HTTP / SSE Execution ----------

func (s *EdgeServer) handleTunnelExecute(w http.ResponseWriter, r *http.Request) {
	route, err := edgeproto.DecodeRouteHeader(r.Header.Get(edgeproto.HeaderRoute))
	if err != nil || len(route) == 0 {
		http.Error(w, "invalid X-Berth-Route header", http.StatusBadRequest)
		return
	}
	hopIdx, err := strconv.Atoi(strings.TrimSpace(r.Header.Get(edgeproto.HeaderHopIndex)))
	if err != nil || hopIdx < 0 || hopIdx >= len(route) {
		http.Error(w, "invalid X-Berth-Hop-Index header", http.StatusBadRequest)
		return
	}

	// Intermediate Berth transit forwarding is retired; allow ONLY signed 3-hop BRT2 hub handoff at hop 1.
	if hopIdx < len(route)-1 {
		if hopIdx == 1 && isSignedBRT2HubHandoff(route, hopIdx) {
			upMethod := strings.TrimSpace(r.Header.Get(edgeproto.HeaderUpstreamMethod))
			if upMethod == "" {
				upMethod = http.MethodPost
			}
			upURL := strings.TrimSpace(r.Header.Get(edgeproto.HeaderUpstreamURL))
			if upURL == "" {
				http.Error(w, "missing X-Berth-Upstream-URL", http.StatusBadRequest)
				return
			}
			s.handleBRT2HubHandoff(w, r, route, hopIdx, edgeproto.TunnelExecutePath, upMethod, upURL)
			return
		}
		writeTransitForwardingRetired(w)
		return
	}

	// Final Landing / Compat execution hop!
	s.handleLandingExecute(w, r)
}

func (s *EdgeServer) handleLandingExecute(w http.ResponseWriter, r *http.Request) {
	if !s.HasRole(RoleLanding) && !s.HasRole(RoleCompat) {
		http.Error(w, "landing/compat role not enabled", http.StatusForbidden)
		return
	}
	if s.outbox != nil && s.outbox.IsDegraded() {
		http.Error(w, "durable usage outbox unavailable; failing closed", http.StatusServiceUnavailable)
		return
	}

	startTime := time.Now()
	leaseToken := extractBearerLease(r)
	rc := http.NewResponseController(w)
	var rcMu sync.Mutex
	rcDisarmed := false
	interruptIO := func() {
		rcMu.Lock()
		if !rcDisarmed {
			now := time.Now()
			_ = rc.SetReadDeadline(now)
			_ = rc.SetWriteDeadline(now)
		}
		rcMu.Unlock()
	}
	defer func() {
		rcMu.Lock()
		rcDisarmed = true
		rcMu.Unlock()
	}()

	// SINGLE FENCED ADMISSION GATE (Codex Blocker #1.1 & #1.2).
	// Set immediate read+write deadlines on revocation so blocked r.Body.Read or w.Write unblocks promptly!
	admitted, err := s.gate.Admit(r.Context(), leaseToken, s.cfg.NodeID, func(_ error) {
		interruptIO()
	})
	if err != nil {
		writeAdmissionError(w, err)
		return
	}
	defer admitted.Release()
	claims := admitted.Claims()

	// Pre-debit request ingress bytes chunk-by-chunk BEFORE sending to upstream!
	var ingressBytes int64
	var reqBuf bytes.Buffer
	if r.Body != nil {
		chunk := make([]byte, min(s.cfg.PreDebitChunkSize, 32*1024))
		for {
			n, rerr := r.Body.Read(chunk)
			if n > 0 {
				if _, derr := admitted.PreDebit(admitted.Context(), int64(n)); derr != nil {
					s.recordReceipt(claims, ingressBytes, 0, http.StatusForbidden, 0, time.Since(startTime))
					writeAdmissionError(w, derr)
					return
				}
				ingressBytes += int64(n)
				_, _ = reqBuf.Write(chunk[:n])
			}
			if errors.Is(rerr, io.EOF) {
				break
			}
			if rerr != nil {
				http.Error(w, "failed reading request stream", http.StatusBadRequest)
				return
			}
		}
	}

	upMethod := strings.TrimSpace(r.Header.Get(edgeproto.HeaderUpstreamMethod))
	if upMethod == "" {
		upMethod = http.MethodPost
	}
	upURL := strings.TrimSpace(r.Header.Get(edgeproto.HeaderUpstreamURL))
	if upURL == "" {
		http.Error(w, "missing X-Berth-Upstream-URL", http.StatusBadRequest)
		return
	}

	cred, credErr := s.resolveUpstreamCredential(admitted.Context(), claims)
	if credErr != nil {
		statusCode := writeCredentialError(w, credErr)
		s.recordReceipt(claims, ingressBytes, 0, statusCode, 0, time.Since(startTime))
		return
	}
	if cred != nil && cred.BaseURL != "" {
		upURL = rewriteURLForCredentialBase(upURL, cred.BaseURL)
	}

	opID := fmt.Sprintf("go-http-%d-%d", s.cfg.NodeID, time.Now().UnixNano())
	permitCtx, releasePermit, pErr := s.startAccountPermitWithOnLost(admitted.Context(), claims, opID, interruptIO)
	if pErr != nil {
		statusCode := http.StatusServiceUnavailable
		if errors.Is(pErr, ErrAccountPermitSaturated) {
			statusCode = http.StatusTooManyRequests
			w.Header().Set("Retry-After", "1")
			w.Header().Set("X-Berth-Local-Limit", "account_concurrency")
		} else if errors.Is(pErr, ErrAccountPermitForbidden) {
			statusCode = http.StatusForbidden
		}
		s.recordReceipt(claims, ingressBytes, 0, statusCode, 0, time.Since(startTime))
		http.Error(w, pErr.Error(), statusCode)
		return
	}
	defer releasePermit()

	upReq, err := http.NewRequestWithContext(permitCtx, upMethod, upURL, bytes.NewReader(reqBuf.Bytes()))
	if err != nil {
		http.Error(w, "invalid upstream request", http.StatusBadRequest)
		return
	}
	copyUpstreamHeaders(upReq.Header, r.Header)
	if cred != nil {
		applyCredentialHeaders(upReq.Header, cred.Headers)
	}

	upResp, err := s.upstream.DoHTTP(permitCtx, upReq, claims)
	if err != nil {
		statusCode := http.StatusBadGateway
		if errors.Is(err, ErrSSRFAuthorityBlocked) || errors.Is(err, ErrSSRFSchemeBlocked) || errors.Is(err, ErrSSRFPrivateIPBlocked) {
			statusCode = http.StatusForbidden
		}
		s.recordReceipt(claims, ingressBytes, 0, statusCode, 0, time.Since(startTime))
		http.Error(w, fmt.Sprintf("upstream error: %v", err), statusCode)
		return
	}
	defer func() { _ = upResp.Body.Close() }()
	if upResp.StatusCode == http.StatusUnauthorized && cred != nil {
		s.evictUpstreamCredential(claims.LeaseID, claims.AccountID)
	}

	// Stream response while pre-debiting egress chunks BEFORE writing back to caller!
	copyForwardHeaders(w.Header(), upResp.Header)
	w.Header().Set(edgeproto.HeaderAccountID, strconv.FormatInt(claims.AccountID, 10))
	w.Header().Set(edgeproto.HeaderLandingNode, s.cfg.NodeName)
	w.Header().Set(edgeproto.HeaderCageCohort, fmt.Sprintf("%s:%s:%s", claims.Platform, claims.CohortCountryCode, claims.CohortTimezone))
	w.WriteHeader(upResp.StatusCode)
	flusher, _ := w.(http.Flusher)
	if flusher != nil {
		flusher.Flush()
	}

	var egressBytes int64
	var ttftMs int64
	isSSE := strings.Contains(strings.ToLower(upResp.Header.Get("Content-Type")), "text/event-stream")
	buf := make([]byte, min(s.cfg.PreDebitChunkSize, 32*1024))
	for {
		if err := permitCtx.Err(); err != nil {
			_ = upResp.Body.Close()
			releasePermit()
			admitted.Release()
			if isSSE {
				_ = rc.SetWriteDeadline(time.Now().Add(2 * time.Second))
				_, _ = io.WriteString(w, "event: error\ndata: {\"code\":\"cage_rebind_required\",\"reason\":\"stream_revoked\"}\n\n")
				if flusher != nil {
					flusher.Flush()
				}
			}
			break
		}
		n, rerr := upResp.Body.Read(buf)
		if n > 0 {
			if ttftMs == 0 {
				ttftMs = time.Since(startTime).Milliseconds()
			}
			// Pre-debit up to n bytes BEFORE forwarding to stop at the exact last admitted byte!
			allowed, debitID, derr := admitted.PreDebitUpTo(permitCtx, int64(n))
			exhausted := derr != nil || allowed < int64(n)
			if exhausted {
				// Release upstream body, account permit, AND grant concurrency slot BEFORE
				// flushing the final prefix/error so a stalled peer can NEVER retain capacity!
				_ = upResp.Body.Close()
				releasePermit()
				admitted.Release()
				_ = rc.SetWriteDeadline(time.Now().Add(2 * time.Second))
			}
			if allowed > 0 {
				written, werr := w.Write(buf[:allowed])
				if written > 0 {
					egressBytes += int64(written)
				}
				if int64(written) < allowed {
					admitted.RefundConfirmedUnsent(debitID, allowed-int64(written))
				} else {
					admitted.MarkDebitSettled(debitID)
				}
				if werr != nil {
					break
				}
				if flusher != nil {
					flusher.Flush()
				}
			} else if debitID != "" {
				admitted.MarkDebitSettled(debitID)
			}
			if exhausted {
				// Exact byte-cap cutoff reached — fail closed immediately!
				if isSSE {
					_ = rc.SetWriteDeadline(time.Now().Add(2 * time.Second))
					_, _ = io.WriteString(w, "event: error\ndata: {\"code\":\"landing_grant_exhausted\"}\n\n")
					if flusher != nil {
						flusher.Flush()
					}
				}
				break
			}
		}
		if rerr != nil {
			break
		}
	}
	_ = upResp.Body.Close()
	releasePermit()
	admitted.Release()

	// DURABLY PERSIST TERMINAL RECEIPT TO OUTBOX WAL BEFORE COMPLETING (Codex Blocker #1.1).
	s.recordReceipt(claims, ingressBytes, egressBytes, upResp.StatusCode, ttftMs, time.Since(startTime))
}

// ---------- Transit & Landing Full-Duplex WebSocket Bridge ----------

func (s *EdgeServer) handleTunnelWSBridge(w http.ResponseWriter, r *http.Request) {
	route, err := edgeproto.DecodeRouteHeader(r.Header.Get(edgeproto.HeaderRoute))
	if err != nil || len(route) == 0 {
		http.Error(w, "invalid X-Berth-Route header", http.StatusBadRequest)
		return
	}
	hopIdx, err := strconv.Atoi(strings.TrimSpace(r.Header.Get(edgeproto.HeaderHopIndex)))
	if err != nil || hopIdx < 0 || hopIdx >= len(route) {
		http.Error(w, "invalid X-Berth-Hop-Index header", http.StatusBadRequest)
		return
	}

	// Intermediate Berth transit forwarding is retired; allow ONLY signed 3-hop BRT2 hub handoff at hop 1.
	if hopIdx < len(route)-1 {
		if hopIdx == 1 && isSignedBRT2HubHandoff(route, hopIdx) {
			upURL := strings.TrimSpace(r.Header.Get(edgeproto.HeaderUpstreamURL))
			if upURL == "" {
				http.Error(w, "missing X-Berth-Upstream-URL", http.StatusBadRequest)
				return
			}
			s.handleBRT2HubHandoff(w, r, route, hopIdx, edgeproto.TunnelWSBridgePath, http.MethodGet, upURL)
			return
		}
		writeTransitForwardingRetired(w)
		return
	}

	// Final Landing / Compat WS hop — passes through the SAME single AdmissionGate!
	if !s.HasRole(RoleLanding) && !s.HasRole(RoleCompat) {
		http.Error(w, "landing/compat role not enabled", http.StatusForbidden)
		return
	}
	if s.outbox != nil && s.outbox.IsDegraded() {
		http.Error(w, "durable usage outbox unavailable; failing closed", http.StatusServiceUnavailable)
		return
	}

	startTime := time.Now()
	leaseToken := extractBearerLease(r)
	var upConnMu sync.Mutex
	var upConn net.Conn

	admitted, err := s.gate.Admit(r.Context(), leaseToken, s.cfg.NodeID, func(reason error) {
		upConnMu.Lock()
		c := upConn
		upConnMu.Unlock()
		if c != nil {
			_ = c.SetWriteDeadline(time.Now().Add(2 * time.Second))
			_ = WriteRFC6455Close(c, WSCloseCageRebind, "stream_revoked", true)
			_ = c.Close()
		}
	})
	if err != nil {
		writeAdmissionError(w, err)
		return
	}
	defer admitted.Release()
	claims := admitted.Claims()

	upURL := strings.TrimSpace(r.Header.Get(edgeproto.HeaderUpstreamURL))
	if upURL == "" {
		http.Error(w, "missing X-Berth-Upstream-URL", http.StatusBadRequest)
		return
	}

	cred, credErr := s.resolveUpstreamCredential(admitted.Context(), claims)
	if credErr != nil {
		statusCode := writeCredentialError(w, credErr)
		s.recordReceipt(claims, 0, 0, statusCode, 0, time.Since(startTime))
		return
	}
	if cred != nil && cred.BaseURL != "" {
		upURL = rewriteURLForCredentialBase(upURL, cred.BaseURL)
	}

	opID := fmt.Sprintf("go-ws-%d-%d", s.cfg.NodeID, time.Now().UnixNano())
	permitCtx, releasePermit, pErr := s.startAccountPermit(admitted.Context(), claims, opID)
	if pErr != nil {
		statusCode := http.StatusServiceUnavailable
		if errors.Is(pErr, ErrAccountPermitSaturated) {
			statusCode = http.StatusTooManyRequests
			w.Header().Set("Retry-After", "1")
			w.Header().Set("X-Berth-Local-Limit", "account_concurrency")
		} else if errors.Is(pErr, ErrAccountPermitForbidden) {
			statusCode = http.StatusForbidden
		}
		s.recordReceipt(claims, 0, 0, statusCode, 0, time.Since(startTime))
		http.Error(w, pErr.Error(), statusCode)
		return
	}
	defer releasePermit()

	upHeaders := http.Header{}
	copyUpstreamHeaders(upHeaders, r.Header)
	if cred != nil {
		applyCredentialHeaders(upHeaders, cred.Headers)
	}
	conn, br, wsResp, err := s.upstream.DialWebSocket(permitCtx, upURL, upHeaders, claims)
	if err != nil {
		if wsResp != nil && wsResp.StatusCode == http.StatusUnauthorized && cred != nil {
			s.evictUpstreamCredential(claims.LeaseID, claims.AccountID)
		}
		statusCode := http.StatusBadGateway
		if errors.Is(err, ErrSSRFAuthorityBlocked) || errors.Is(err, ErrSSRFSchemeBlocked) || errors.Is(err, ErrSSRFPrivateIPBlocked) {
			statusCode = http.StatusForbidden
		}
		s.recordReceipt(claims, 0, 0, statusCode, 0, time.Since(startTime))
		http.Error(w, fmt.Sprintf("upstream ws error: %v", err), statusCode)
		return
	}
	upConnMu.Lock()
	upConn = conn
	upConnMu.Unlock()
	defer func() { _ = conn.Close() }()

	w.WriteHeader(http.StatusOK)
	if fl, ok := w.(http.Flusher); ok {
		fl.Flush()
	}

	rc := http.NewResponseController(w)
	var ingressBytes, egressBytes int64
	var bytesMu sync.Mutex
	var abortReasonMu sync.Mutex
	var abortReason string
	setAbortReason := func(reason string) {
		abortReasonMu.Lock()
		if abortReason == "" {
			abortReason = reason
		}
		abortReasonMu.Unlock()
	}
	getAbortReason := func() string {
		abortReasonMu.Lock()
		defer abortReasonMu.Unlock()
		return abortReason
	}

	writeClose4009OnOwner := func(reason string) {
		payload := make([]byte, 2+len(reason))
		binary.BigEndian.PutUint16(payload[:2], WSCloseCageRebind)
		copy(payload[2:], reason)
		_ = rc.SetWriteDeadline(time.Now().Add(2 * time.Second))
		_ = edgeproto.WriteWSFrame(w, edgeproto.WSOpClose, payload)
	}

	inboundDone := make(chan struct{})
	outboundDone := make(chan struct{})
	var ordinaryClose atomic.Bool

	// Inbound H2 bridge -> Upstream WS (pre-debiting ingress frames!).
	// NEVER touches http.ResponseWriter directly — outbound goroutine is the SOLE writer owner!
	go func() {
		defer func() {
			_ = conn.Close()
			close(inboundDone)
		}()
		for {
			op, payload, rerr := edgeproto.ReadWSFrame(r.Body, edgeproto.DefaultMaxWSFrameBytes)
			if rerr != nil {
				return
			}
			if len(payload) > 0 && (op&0x0F) != edgeproto.WSOpClose {
				if _, derr := admitted.PreDebit(permitCtx, int64(len(payload))); derr != nil {
					setAbortReason("landing_grant_exhausted")
					releasePermit()
					admitted.Release()
					_ = conn.Close()
					return
				}
				bytesMu.Lock()
				ingressBytes += int64(len(payload))
				bytesMu.Unlock()
			}
			if (op & 0x0F) == edgeproto.WSOpClose {
				ordinaryClose.Store(true)
				releasePermit()
				_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
				_ = WriteRFC6455Frame(conn, op, payload, true)
				return
			}
			if werr := WriteRFC6455Frame(conn, op, payload, true); werr != nil {
				return
			}
		}
	}()

	// Upstream WS -> Outbound H2 bridge (SOLE owner of http.ResponseWriter w!).
	// Handler unconditionally joins <-outboundDone before returning so w is NEVER used after return.
	go func() {
		defer close(outboundDone)
		for {
			op, payload, rerr := ReadRFC6455Frame(br, edgeproto.DefaultMaxWSFrameBytes)
			if rerr != nil {
				reason := getAbortReason()
				if reason == "" && permitCtx.Err() != nil && !ordinaryClose.Load() {
					reason = "stream_revoked"
				}
				if reason != "" {
					releasePermit()
					admitted.Release()
					writeClose4009OnOwner(reason)
				}
				return
			}
			if len(payload) > 0 && (op&0x0F) != edgeproto.WSOpClose {
				if _, derr := admitted.PreDebit(permitCtx, int64(len(payload))); derr != nil {
					setAbortReason("landing_grant_exhausted")
					releasePermit()
					admitted.Release()
					_ = conn.Close()
					writeClose4009OnOwner("landing_grant_exhausted")
					return
				}
				bytesMu.Lock()
				egressBytes += int64(len(payload))
				bytesMu.Unlock()
			}
			if (op & 0x0F) == edgeproto.WSOpClose {
				ordinaryClose.Store(true)
				releasePermit()
				admitted.Release()
				_ = rc.SetWriteDeadline(time.Now().Add(2 * time.Second))
				_ = edgeproto.WriteWSFrame(w, op, payload)
				return
			}
			if werr := edgeproto.WriteWSFrame(w, op, payload); werr != nil {
				return
			}
		}
	}()

	select {
	case <-permitCtx.Done():
		if ordinaryClose.Load() {
			releasePermit()
			admitted.Release()
			_ = conn.Close()
			_ = rc.SetWriteDeadline(time.Now().Add(2 * time.Second))
			break
		}
		// Terminate upstream and release permit+grant FIRST, then bound downstream write and join owner!
		setAbortReason("stream_revoked")
		releasePermit()
		admitted.Release()
		_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		_ = WriteRFC6455Close(conn, WSCloseCageRebind, "stream_revoked", true)
		_ = conn.Close()
		_ = rc.SetWriteDeadline(time.Now().Add(2 * time.Second))
	case <-inboundDone:
		if getAbortReason() == "" && permitCtx.Err() == nil {
			ordinaryClose.Store(true)
		}
		releasePermit()
		admitted.Release()
		_ = conn.Close()
		_ = rc.SetWriteDeadline(time.Now().Add(2 * time.Second))
	case <-outboundDone:
		releasePermit()
		admitted.Release()
		_ = conn.Close()
	}

	// Join the single ResponseWriter owner unconditionally so Write/Flush can NEVER outlive this handler!
	<-outboundDone

	bytesMu.Lock()
	inB, outB := ingressBytes, egressBytes
	bytesMu.Unlock()
	s.recordReceipt(claims, inB, outB, http.StatusSwitchingProtocols, 0, time.Since(startTime))
}

// ExecutePendingOAuthTasks polls Berth Central for OAuth/refresh/probe tasks and
// executes them locally from this Landing node so Central NEVER contacts AI providers.
func (s *EdgeServer) ExecutePendingOAuthTasks(ctx context.Context) (int, error) {
	if s.central == nil || (!s.HasRole(RoleLanding) && !s.HasRole(RoleCompat)) {
		return 0, nil
	}
	tasks, err := s.central.PollOAuthTasks(ctx)
	if err != nil {
		return 0, err
	}
	executed := 0
	for _, task := range tasks {
		if err := s.ssrfGuard.ValidateOAuthDiscoveryURL(task.TargetURL); err != nil {
			_ = s.central.CompleteOAuthTask(ctx, task.TaskID, http.StatusForbidden, "", err.Error())
			continue
		}
		var body []byte
		if task.BodyBase64 != "" {
			body, _ = base64.StdEncoding.DecodeString(task.BodyBase64)
		}
		method := task.Method
		if method == "" {
			method = http.MethodPost
		}
		req, err := http.NewRequestWithContext(ctx, method, task.TargetURL, bytes.NewReader(body))
		if err != nil {
			_ = s.central.CompleteOAuthTask(ctx, task.TaskID, 0, "", err.Error())
			continue
		}
		for k, v := range task.Headers {
			req.Header.Set(k, v)
		}
		resp, err := s.upstream.DoHTTP(ctx, req, nil)
		if err != nil {
			_ = s.central.CompleteOAuthTask(ctx, task.TaskID, 0, "", err.Error())
			continue
		}
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
		_ = resp.Body.Close()
		_ = s.central.CompleteOAuthTask(ctx, task.TaskID, resp.StatusCode, string(respBody), "")
		executed++
	}
	return executed, nil
}

func (s *EdgeServer) recordReceipt(claims *edgeproto.SessionLeaseClaims, inB, outB int64, statusCode int, ttftMs int64, dur time.Duration) {
	if s.outbox == nil || claims == nil {
		return
	}
	receiptID := newReceiptID()
	var totalBytes int64
	if inB >= 0 && outB >= 0 && inB <= math.MaxInt64-outB {
		totalBytes = inB + outB
	}
	if err := s.outbox.Append(edgeproto.UsageReceipt{
		ReceiptID:     receiptID,
		NodeID:        s.cfg.NodeID,
		LeaseID:       claims.LeaseID,
		GrantID:       claims.GrantID,
		UserID:        claims.UserID,
		APIKeyID:      claims.APIKeyID,
		AccountID:     claims.AccountID,
		WorkSessionID: claims.WorkSessionID,
		Platform:      claims.Platform,
		IngressBytes:  inB,
		EgressBytes:   outB,
		TotalBytes:    totalBytes,
		RequestCount:  1,
		StatusCode:    statusCode,
		TTFTMs:        ttftMs,
		DurationMs:    dur.Milliseconds(),
		CreatedAtUnix: time.Now().Unix(),
	}); err != nil {
		failures := s.outboxWriteFailures.Add(1)
		log.Printf("[berth-edge] failed to durably append usage receipt %s (grant=%d account=%d failures=%d): %v",
			receiptID, claims.GrantID, claims.AccountID, failures, err)
	}
}

func writeAdmissionError(w http.ResponseWriter, err error) {
	w.Header().Set("Content-Type", "application/json")
	switch {
	case errors.Is(err, edgeproto.ErrGrantSliceExhausted), errors.Is(err, edgeproto.ErrGrantWALExpired), errors.Is(err, edgeproto.ErrGrantWALRevoked):
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": "landing_grant_exhausted", "message": err.Error()}})
	case errors.Is(err, ErrGrantConcurrencyLimit), errors.Is(err, ErrGrantRPMLimit):
		w.WriteHeader(http.StatusTooManyRequests)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": "landing_grant_rate_limited", "message": err.Error()}})
	case errors.Is(err, edgeproto.ErrLeaseRevoked), errors.Is(err, edgeproto.ErrGrantRevoked), errors.Is(err, edgeproto.ErrAPIKeyRevoked), errors.Is(err, edgeproto.ErrCageEpochStale), errors.Is(err, ErrLandingNodeMismatch):
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": "lease_revoked", "message": err.Error()}})
	case errors.Is(err, edgeproto.ErrRevocationSnapshotMissing), errors.Is(err, edgeproto.ErrRevocationSnapshotStale), errors.Is(err, edgeproto.ErrRevocationSnapshotBehind):
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": "revocation_snapshot_stale", "message": err.Error()}})
	default:
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": "lease_unauthorized", "message": err.Error()}})
	}
}

func copyForwardHeaders(dst, src http.Header) {
	for k, vals := range src {
		lk := strings.ToLower(k)
		if lk == "connection" || lk == "keep-alive" || lk == "proxy-authenticate" ||
			lk == "proxy-authorization" || lk == "te" || lk == "trailers" ||
			lk == "transfer-encoding" || lk == "upgrade" || lk == "content-length" {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func copyUpstreamHeaders(dst, src http.Header) {
	for k, vals := range src {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "x-berth-") || lk == "authorization" ||
			lk == "host" || lk == "connection" || lk == "transfer-encoding" ||
			lk == "content-length" || lk == "upgrade" {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func (s *EdgeServer) resolveUpstreamCredential(ctx context.Context, claims *edgeproto.SessionLeaseClaims) (*UpstreamCredentialDTO, error) {
	if s.credFetcher == nil || claims == nil || claims.LeaseID == "" || claims.AccountID <= 0 {
		return nil, nil
	}
	cacheKey := fmt.Sprintf("%s:%d", claims.LeaseID, claims.AccountID)
	now := time.Now()

	s.credMu.RLock()
	entry, ok := s.creds[cacheKey]
	s.credMu.RUnlock()
	if ok && now.Before(entry.expiresAt) {
		return entry.cred, nil
	}

	cred, err := s.credFetcher(ctx, claims.LeaseID, claims.AccountID)
	if err != nil || cred == nil {
		return cred, err
	}

	exp := now.Add(90 * time.Second)
	if cred.ExpiresAtUnix > 0 {
		t := time.Unix(cred.ExpiresAtUnix, 0)
		if t.Before(exp) {
			exp = t
		}
	}
	if exp.After(now) {
		s.credMu.Lock()
		if s.creds == nil {
			s.creds = make(map[string]cachedUpstreamCred)
		}
		// Opportunistically prune expired RAM-only entries so cache stays tiny.
		if len(s.creds) > 256 {
			for k, v := range s.creds {
				if !now.Before(v.expiresAt) {
					delete(s.creds, k)
				}
			}
		}
		s.creds[cacheKey] = cachedUpstreamCred{cred: cred, expiresAt: exp}
		s.credMu.Unlock()
	}
	return cred, nil
}

func (s *EdgeServer) evictUpstreamCredential(leaseID string, accountID int64) {
	cacheKey := fmt.Sprintf("%s:%d", leaseID, accountID)
	s.credMu.Lock()
	delete(s.creds, cacheKey)
	s.credMu.Unlock()
}

func writeCredentialError(w http.ResponseWriter, err error) int {
	w.Header().Set("Content-Type", "application/json")
	if errors.Is(err, ErrUpstreamCredentialForbidden) {
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": "upstream_credential_forbidden", "message": err.Error()}})
		return http.StatusForbidden
	}
	w.WriteHeader(http.StatusBadGateway)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": "upstream_credential_unavailable", "message": err.Error()}})
	return http.StatusBadGateway
}

func applyCredentialHeaders(dst http.Header, headers map[string]string) {
	for k, v := range headers {
		v = strings.TrimSpace(v)
		if k == "" || v == "" {
			continue
		}
		if strings.EqualFold(k, "anthropic-beta") {
			existing := strings.TrimSpace(dst.Get(k))
			if existing != "" {
				tokens := strings.Split(existing, ",")
				seen := make(map[string]struct{}, len(tokens)+2)
				merged := make([]string, 0, len(tokens)+2)
				for _, tok := range tokens {
					t := strings.TrimSpace(tok)
					if t == "" {
						continue
					}
					if _, dup := seen[t]; !dup {
						seen[t] = struct{}{}
						merged = append(merged, t)
					}
				}
				for _, tok := range strings.Split(v, ",") {
					t := strings.TrimSpace(tok)
					if t == "" {
						continue
					}
					if _, dup := seen[t]; !dup {
						seen[t] = struct{}{}
						merged = append(merged, t)
					}
				}
				dst.Set(k, strings.Join(merged, ","))
				continue
			}
		}
		dst.Set(k, v)
	}
}

func rewriteURLForCredentialBase(rawUpURL, rawBaseURL string) string {
	rawBaseURL = strings.TrimSpace(rawBaseURL)
	if rawBaseURL == "" {
		return rawUpURL
	}
	orig, err := url.Parse(rawUpURL)
	if err != nil || orig.Host == "" {
		return rawUpURL
	}
	base, err := url.Parse(rawBaseURL)
	if err != nil || base.Host == "" {
		return rawUpURL
	}

	scheme := base.Scheme
	if scheme == "" {
		scheme = orig.Scheme
	}
	// Preserve ws/wss scheme when rewriting WebSocket URLs onto an http/https base URL.
	switch strings.ToLower(orig.Scheme) {
	case "wss":
		scheme = "wss"
	case "ws":
		if strings.EqualFold(base.Scheme, "https") {
			scheme = "wss"
		} else {
			scheme = "ws"
		}
	}

	basePath := strings.TrimRight(base.Path, "/")
	origPath := orig.Path
	if origPath == "" {
		origPath = "/"
	}
	finalPath := origPath
	if basePath != "" {
		switch {
		case origPath == basePath || strings.HasPrefix(origPath, basePath+"/"):
			finalPath = origPath
		case strings.HasPrefix(basePath, "/backend-api/codex"):
			trimmed := strings.TrimPrefix(origPath, "/v1")
			if trimmed == "" || !strings.HasPrefix(trimmed, "/") {
				trimmed = "/" + strings.TrimPrefix(trimmed, "/")
			}
			finalPath = basePath + trimmed
		case strings.HasSuffix(basePath, "/v1") && (origPath == "/v1" || strings.HasPrefix(origPath, "/v1/")):
			finalPath = basePath + strings.TrimPrefix(origPath, "/v1")
		default:
			if !strings.HasPrefix(origPath, "/") {
				origPath = "/" + origPath
			}
			finalPath = basePath + origPath
		}
	}

	rewritten := url.URL{
		Scheme:   scheme,
		Host:     base.Host,
		Path:     finalPath,
		RawQuery: orig.RawQuery,
	}
	return rewritten.String()
}

func streamCopyWithFlush(w http.ResponseWriter, src io.Reader) {
	flusher, _ := w.(http.Flusher)
	buf := make([]byte, 16*1024)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if err != nil {
			return
		}
	}
}
