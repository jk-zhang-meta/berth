package service

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jk-zhang-meta/berth/internal/pkg/edgeproto"
	infraerrors "github.com/jk-zhang-meta/berth/internal/pkg/errors"
)

var (
	ErrEdgeLeaseInvalid           = infraerrors.New(http.StatusBadRequest, "EDGE_LEASE_INVALID", "Invalid edge lease request")
	ErrEdgeLeaseNotFound          = infraerrors.New(http.StatusNotFound, "EDGE_LEASE_NOT_FOUND", "Edge session lease not found")
	ErrEdgeLeaseForbidden         = infraerrors.New(http.StatusForbidden, "EDGE_LEASE_FORBIDDEN", "Edge session lease forbidden")
	ErrEdgeLeaseRevoked           = infraerrors.New(http.StatusForbidden, "EDGE_LEASE_REVOKED", "Edge session lease has been revoked")
	ErrEdgeLeaseConflict          = infraerrors.New(http.StatusConflict, "EDGE_LEASE_CONFLICT", "Edge session lease updated concurrently")
	ErrEdgeCageRebindRequired     = infraerrors.New(http.StatusConflict, "cage_rebind_required", "Current cage cohort has no healthy accounts; rebind required")
	ErrCentralDirectEgressBlocked = infraerrors.New(http.StatusForbidden, "EDGE_DATA_PLANE_STRICT", "Direct AI provider egress from Berth Central is blocked when EDGE_DATA_PLANE_STRICT=true")
)

const (
	DefaultEdgeLeaseTTL    = 15 * time.Minute
	DefaultSnapshotTTL     = 60 * time.Second
	EnvEdgeSigningKey      = "BERTH_EDGE_SIGNING_KEY"
	EnvEdgeDataPlaneStrict = "EDGE_DATA_PLANE_STRICT"
)

// LoadOrGenerateEdgeSigningKey loads an Ed25519 keypair from envVar (32B seed or 64B private key
// in base64/hex), or loads/persists a 0600 key file at keyPath, or generates an ephemeral keypair.
func LoadOrGenerateEdgeSigningKey(envVar, keyPath string) (ed25519.PublicKey, ed25519.PrivateKey, string, error) {
	parsePriv := func(raw string) (ed25519.PrivateKey, error) {
		raw = strings.TrimSpace(raw)
		for _, dec := range []func(string) ([]byte, error){
			base64.RawURLEncoding.DecodeString,
			base64.StdEncoding.DecodeString,
			hex.DecodeString,
		} {
			b, err := dec(raw)
			if err != nil {
				continue
			}
			switch len(b) {
			case ed25519.SeedSize:
				return ed25519.NewKeyFromSeed(b), nil
			case ed25519.PrivateKeySize:
				return ed25519.PrivateKey(b), nil
			}
		}
		return nil, errors.New("invalid ed25519 private key encoding")
	}

	if envVar != "" {
		if val := strings.TrimSpace(os.Getenv(envVar)); val != "" {
			priv, err := parsePriv(val)
			if err != nil {
				return nil, nil, "", err
			}
			pub := priv.Public().(ed25519.PublicKey)
			return pub, priv, edgeproto.KeyIDFromPublicKey(pub), nil
		}
	}

	if keyPath != "" {
		if b, err := os.ReadFile(keyPath); err == nil {
			priv, err := parsePriv(string(b))
			if err != nil {
				return nil, nil, "", err
			}
			pub := priv.Public().(ed25519.PublicKey)
			return pub, priv, edgeproto.KeyIDFromPublicKey(pub), nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, nil, "", err
		}
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, "", err
		}
		if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
			return nil, nil, "", err
		}
		enc := base64.RawURLEncoding.EncodeToString(priv.Seed())
		if err := os.WriteFile(keyPath, []byte(enc+"\n"), 0o600); err != nil {
			return nil, nil, "", err
		}
		return pub, priv, edgeproto.KeyIDFromPublicKey(pub), nil
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, "", err
	}
	return pub, priv, edgeproto.KeyIDFromPublicKey(pub), nil
}

// WorkSessionLeaseRecord represents a row in berth_work_session_leases.
type WorkSessionLeaseRecord struct {
	LeaseID            string               `json:"lease_id"`
	WorkSessionID      int64                `json:"work_session_id"`
	UserID             int64                `json:"user_id"`
	APIKeyID           int64                `json:"api_key_id"`
	Platform           string               `json:"platform"`
	AccountID          int64                `json:"account_id"`
	MarketplaceOrderID int64                `json:"marketplace_order_id,omitempty"`
	CageID             int64                `json:"cage_id"`
	CageEpoch          int64                `json:"cage_epoch"`
	GrantID            int64                `json:"grant_id"`
	LandingNodeID      int64                `json:"landing_node_id"`
	IngressNodeID      int64                `json:"ingress_node_id"`
	ServiceTag         string               `json:"service_tag,omitempty"`
	TrafficClass       string               `json:"traffic_class,omitempty"`
	RouteChain         []edgeproto.RouteHop `json:"route_chain"`
	CohortTimezone     string               `json:"cohort_timezone"`
	CohortCountryCode  string               `json:"cohort_country_code"`
	CohortLocale       string               `json:"cohort_locale"`
	LeaseEpoch         int64                `json:"lease_epoch"`
	RevSeq             int64                `json:"rev_seq"`
	ExpiresAt          time.Time            `json:"expires_at"`
	RevokedAt          *time.Time           `json:"revoked_at,omitempty"`
	CreatedAt          time.Time            `json:"created_at"`
}

// MintLeaseInput describes the AGS v2 POST /api/v1/ags/leases request.
type MintLeaseInput struct {
	UserID                    int64          `json:"-"`
	APIKeyID                  int64          `json:"-"`
	IsAdmin                   bool           `json:"-"`
	WorkSessionID             int64          `json:"work_session_id"`
	Agent                     string         `json:"agent,omitempty"`
	Platform                  string         `json:"platform"`
	AccountID                 int64          `json:"account_id"`
	AccountPreference         []string       `json:"account_preference,omitempty"`
	CageID                    int64          `json:"cage_id"`
	CageEpoch                 int64          `json:"cage_epoch"`
	GrantID                   int64          `json:"grant_id"`
	LandingNodeID             int64          `json:"landing_node_id"`
	PreferredZoneSlug         string         `json:"preferred_zone_slug"`
	ZonePreference            string         `json:"zone_preference,omitempty"`
	EntryRTTMs                map[int64]int  `json:"entry_rtt_ms,omitempty"`
	CohortHint                string         `json:"cohort_hint,omitempty"`
	PinnedZoneSlug            string         `json:"-"`
	PeerCountryCode           string         `json:"peer_country_code"`
	DNSHintDomain             string         `json:"dns_hint_domain"`
	DefaultRouteVPN           bool           `json:"default_route_vpn"`
	LastCleanZoneSlug         string         `json:"last_clean_zone_slug"`
	CohortTimezone            string         `json:"cohort_timezone"`
	CohortCountryCode         string         `json:"cohort_country_code"`
	CohortLocale              string         `json:"cohort_locale"`
	RequiredCohortTimezone    string         `json:"-"`
	RequiredCohortCountryCode string         `json:"-"`
	RequiredIngressNodeID     int64          `json:"-"`
	LiveReverseTunnels        map[int64]bool `json:"-"`
}

// MintedLeaseCage describes the authoritative Cage metadata returned to AGS v2.
type MintedLeaseCage struct {
	CageID         int64  `json:"cage_id"`
	CageEpoch      int64  `json:"cage_epoch"`
	GateEpoch      int64  `json:"gate_epoch"`
	Timezone       string `json:"timezone"`
	CountryCode    string `json:"country_code"`
	Locale         string `json:"locale"`
	AcceptLanguage string `json:"accept_language,omitempty"`
	StrictMode     bool   `json:"strict_mode"`
}

// MintedIngressCandidate mirrors AGS v2's IngressCandidate contract.
type MintedIngressCandidate struct {
	NodeID   string `json:"node_id"`
	Name     string `json:"name"`
	URL      string `json:"url"`
	ProbeURL string `json:"probe_url"`
	Weight   int    `json:"weight"`
}

// MintedLeaseZonePlan mirrors AGS v2's LeaseZonePlan contract.
type MintedLeaseZonePlan struct {
	ZoneSlug          string                   `json:"zone_slug"`
	ZoneSource        string                   `json:"zone_source,omitempty"`
	IngressCandidates []MintedIngressCandidate `json:"ingress_candidates"`
	LandingNodeID     int64                    `json:"landing_node_id,omitempty"`
	LandingNodeName   string                   `json:"landing_node_name,omitempty"`
}

// MintedLeaseResponse matches the AGS v2 /api/v1/ags/leases JSON contract.
type MintedLeaseResponse struct {
	LeaseID       string               `json:"lease_id"`
	Token         string               `json:"token"`
	LeaseToken    string               `json:"lease_token"`
	LeaseEpoch    int64                `json:"lease_epoch"`
	RevSeq        int64                `json:"rev_seq"`
	ExpiresAt     time.Time            `json:"expires_at"`
	WorkSessionID int64                `json:"work_session_id"`
	Platform      string               `json:"platform"`
	AccountID     int64                `json:"account_id"`
	GrantID       int64                `json:"grant_id"`
	ClientZone    string               `json:"client_zone"`
	ZoneSource    string               `json:"zone_source"`
	IngressNode   *EdgeNode            `json:"ingress_node,omitempty"`
	LandingNode   *EdgeNode            `json:"landing_node,omitempty"`
	ServiceTag    string               `json:"service_tag,omitempty"`
	TrafficClass  string               `json:"traffic_class,omitempty"`
	RouteChain    []edgeproto.RouteHop `json:"route_chain"`
	Cage          MintedLeaseCage      `json:"cage"`
	Zone          *MintedLeaseZonePlan `json:"zone,omitempty"`
}

// FailoverCandidate describes an eligible fallback account/landing node for failover evaluation.
type FailoverCandidate struct {
	AccountID         int64  `json:"account_id"`
	CageID            int64  `json:"cage_id"`
	CageEpoch         int64  `json:"cage_epoch"`
	GrantID           int64  `json:"grant_id"`
	LandingNodeID     int64  `json:"landing_node_id"`
	CohortTimezone    string `json:"cohort_timezone"`
	CohortCountryCode string `json:"cohort_country_code"`
	CohortLocale      string `json:"cohort_locale"`
}

// EdgeFailoverRequest is sent by Ingress Relay on upstream 429/529 or eligible account-level 403.
type EdgeFailoverRequest struct {
	LeaseID         string              `json:"lease_id"`
	FailedAccountID int64               `json:"failed_account_id"`
	StatusCode      int                 `json:"status_code"`
	ErrorBody       string              `json:"error_body,omitempty"`
	ErrorReason     string              `json:"error_reason,omitempty"`
	Candidates      []FailoverCandidate `json:"candidates"`
	CallerNodeID    int64               `json:"-"` // Populated from authenticated Ed25519 node header
}

// CageRebindOffer carries recommended cohort details for HTTP 409 cage_rebind_required.
type CageRebindOffer struct {
	AccountID         int64  `json:"account_id"`
	LandingNodeID     int64  `json:"landing_node_id"`
	CohortTimezone    string `json:"cohort_timezone"`
	CohortCountryCode string `json:"cohort_country_code"`
	CohortLocale      string `json:"cohort_locale"`
}

// EdgeFailoverResponse either returns a fresh same-cohort signed lease, requires cage rebind,
// or reports why pre-commit failover did not switch ("no_candidate" | "not_eligible" | "blast_radius_capped").
type EdgeFailoverResponse struct {
	Action            string               `json:"action"` // "switched" | "cage_rebind_required" | "no_candidate" | "not_eligible" | "blast_radius_capped"
	Code              string               `json:"code,omitempty"`
	Message           string               `json:"message,omitempty"`
	Lease             *MintedLeaseResponse `json:"lease,omitempty"`
	RecommendedCohort *CageRebindOffer     `json:"recommended_cohort,omitempty"`
}

const (
	EdgeOAuthErrorPhasePreSend  = "pre_send"
	EdgeOAuthErrorPhasePostSend = "post_send"
)

// EdgeOAuthCancelOutcome classifies the atomic state observed by ResolveOrCancelOAuthTask
// when a waiting caller cancels or times out on an in-flight Edge OAuth task.
type EdgeOAuthCancelOutcome string

const (
	// EdgeOAuthCancelAlreadyCompleted means the task was already terminal ("completed" or
	// "failed") before cancellation; callers MUST inspect the returned snapshot instead of
	// discarding a completed refresh response.
	EdgeOAuthCancelAlreadyCompleted EdgeOAuthCancelOutcome = "already_completed"
	// EdgeOAuthCancelProvenUnclaimed means the task was still "pending" or "verifying" in
	// Central before being handed to any Edge node, and was atomically removed and cancelled.
	EdgeOAuthCancelProvenUnclaimed EdgeOAuthCancelOutcome = "proven_unclaimed"
	// EdgeOAuthCancelClaimedUnknown means the task was already claimed by an Edge node (or
	// no longer present in the index), so upstream receipt is ambiguous and callers MUST fail closed.
	EdgeOAuthCancelClaimedUnknown EdgeOAuthCancelOutcome = "claimed_unknown"
)

// EdgeOAuthTask represents a Central-dispatched OAuth/refresh/probe task executed
// strictly by the bound Landing node so Central never contacts AI provider IPs.
type EdgeOAuthTask struct {
	TaskID            string              `json:"task_id"`
	NodeID            int64               `json:"node_id"`
	AccountID         int64               `json:"account_id"`
	CageEpoch         int64               `json:"cage_epoch,omitempty"`
	AcceptLanguage    string              `json:"accept_language,omitempty"`
	TLSProfile        string              `json:"tls_profile,omitempty"`
	HeaderOrder       []string            `json:"header_order,omitempty"`
	TimeoutMs         int64               `json:"timeout_ms,omitempty"`
	DeadlineUnixMs    int64               `json:"deadline_unix_ms,omitempty"`
	Kind              string              `json:"kind"` // oauth_exchange | token_refresh | health_probe
	TargetURL         string              `json:"target_url"`
	Method            string              `json:"method"`
	Headers           map[string]string   `json:"headers,omitempty"`
	BodyBase64        string              `json:"body_base64,omitempty"`
	FollowRedirects   bool                `json:"follow_redirects,omitempty"`
	ClaimID           string              `json:"claim_id,omitempty"`
	Status            string              `json:"status"`                       // pending | claimed | completed | failed
	CompletionOutcome string              `json:"completion_outcome,omitempty"` // accepted | duplicate | expired_late
	StatusCode        int                 `json:"status_code,omitempty"`
	RespHeaders       map[string][]string `json:"resp_headers,omitempty"`
	RespBody          string              `json:"resp_body,omitempty"`
	RespBodyBase64    string              `json:"resp_body_base64,omitempty"`
	Error             string              `json:"error,omitempty"`
	ErrorPhase        string              `json:"error_phase,omitempty"`
	CreatedAt         time.Time           `json:"created_at"`
	ClaimedAt         time.Time           `json:"-"`
	CompletedAt       time.Time           `json:"-"`
}

// BerthEdgeLeaseStore abstracts lease & revocation-sequence persistence.
type BerthEdgeLeaseStore interface {
	CurrentRevSeq(ctx context.Context) (int64, error)
	BumpRevSeq(ctx context.Context) (int64, error)
	InsertLease(ctx context.Context, rec WorkSessionLeaseRecord) error
	GetLease(ctx context.Context, leaseID string) (*WorkSessionLeaseRecord, error)
	RenewLeaseRecord(ctx context.Context, leaseID string, newExpiresAt time.Time, revSeq int64) (*WorkSessionLeaseRecord, error)
	RevokeLeaseRecord(ctx context.Context, leaseID string, revokedAt time.Time) (int64, error)
	ListActiveRevokedLeaseIDs(ctx context.Context, now time.Time) ([]string, error)
}

type edgeLeaseRouteRenewalStore interface {
	RenewLeaseRecordWithExpectedEpoch(
		ctx context.Context,
		leaseID string,
		expectedEpoch int64,
		expectedIngressID int64,
		expectedLandingID int64,
		newExpiresAt time.Time,
		revSeq int64,
	) (*WorkSessionLeaseRecord, error)
	RenewLeaseRecordWithRoute(
		ctx context.Context,
		leaseID string,
		expectedEpoch int64,
		expectedIngressID int64,
		expectedLandingID int64,
		newExpiresAt time.Time,
		revSeq int64,
		ingressNodeID int64,
		routeChain []edgeproto.RouteHop,
	) (*WorkSessionLeaseRecord, error)
}

const (
	maxRenewExcludeIngressIDs = 32
	maxRenewEntryRTTEntries   = 64
)

// RenewLeaseOptions supplies optional client hints during lease renewal so
// Central can seamlessly fail over a stale/unreachable pre-landing ingress node
// (or BRT2 hub) while keeping the exact same account, cage, and pinned landing node.
type RenewLeaseOptions struct {
	ExcludeIngressNodeIDs []int64       `json:"exclude_ingress_node_ids,omitempty"`
	EntryRTTMs            map[int64]int `json:"entry_rtt_ms,omitempty"`
	PreferredZoneSlug     string        `json:"preferred_zone_slug,omitempty"`
	PinnedZoneSlug        string        `json:"-"`
}

type failover403Window struct {
	switchedCount           int
	inFlight                bool
	pendingRebindFromAcctID int64
	windowExpires           time.Time
}

type failover403LineageEntry struct {
	lineageKey string
	expiresAt  time.Time
}

// BerthEdgeLeaseService manages Ed25519 Session Leases, signed RevocationSnapshots,
// failover coordination, Edge outbox ingestion, and Landing-dispatched OAuth tasks.
type BerthEdgeLeaseService struct {
	store               BerthEdgeLeaseStore
	zones               *BerthZoneService
	grants              *BerthLandingGrantService
	pubKey              ed25519.PublicKey
	privKey             ed25519.PrivateKey
	keyID               string
	leaseTTL            time.Duration
	snapshotTTL         time.Duration
	heartbeatFreshTTL   time.Duration
	nowFn               func() time.Time
	edgeDataPlaneStrict bool

	failover403Mu      sync.Mutex
	failover403Windows map[string]*failover403Window
	failover403Lineage map[string]failover403LineageEntry

	mu                       sync.RWMutex
	telemetryDB              *sql.DB
	billingSvc               *BillingService
	onUsageIngested          func()
	revokedAPIKeys           map[int64]struct{}
	cageMinEpochs            map[int64]int64
	liveRevTunnels           map[int64]bool
	oauthTasksByNode         map[int64][]*EdgeOAuthTask
	oauthTaskIndex           map[string]*EdgeOAuthTask
	oauthWaiters             map[string]chan struct{}
	oauthNotifyByNode        map[int64]chan struct{}
	oauthCompletedTombstones map[string]oauthCompletionTombstone
}

type oauthCompletionTombstone struct {
	nodeID    int64
	claimID   string
	outcome   string
	expiresAt time.Time
}

// NewBerthEdgeLeaseService constructs a PostgreSQL-backed BerthEdgeLeaseService.
func NewBerthEdgeLeaseService(
	db *sql.DB,
	zones *BerthZoneService,
	grants *BerthLandingGrantService,
	pub ed25519.PublicKey,
	priv ed25519.PrivateKey,
	keyID string,
) *BerthEdgeLeaseService {
	store := &sqlEdgeLeaseStore{db: db}
	svc := NewBerthEdgeLeaseServiceWithStore(store, zones, grants, pub, priv, keyID)
	store.heartbeatFreshTTL = svc.HeartbeatFreshTTL
	store.nowFn = svc.now
	return svc
}

// NewBerthEdgeLeaseServiceWithStore constructs a BerthEdgeLeaseService backed by a custom store.
func NewBerthEdgeLeaseServiceWithStore(
	store BerthEdgeLeaseStore,
	zones *BerthZoneService,
	grants *BerthLandingGrantService,
	pub ed25519.PublicKey,
	priv ed25519.PrivateKey,
	keyID string,
) *BerthEdgeLeaseService {
	if len(pub) == 0 && len(priv) == ed25519.PrivateKeySize {
		pub = priv.Public().(ed25519.PublicKey)
	}
	if keyID == "" && len(pub) == ed25519.PublicKeySize {
		keyID = edgeproto.KeyIDFromPublicKey(pub)
	}
	strict := strings.EqualFold(strings.TrimSpace(os.Getenv(EnvEdgeDataPlaneStrict)), "true")
	return &BerthEdgeLeaseService{
		store:                    store,
		zones:                    zones,
		grants:                   grants,
		pubKey:                   pub,
		privKey:                  priv,
		keyID:                    keyID,
		leaseTTL:                 DefaultEdgeLeaseTTL,
		snapshotTTL:              DefaultSnapshotTTL,
		edgeDataPlaneStrict:      strict,
		failover403Windows:       make(map[string]*failover403Window),
		failover403Lineage:       make(map[string]failover403LineageEntry),
		revokedAPIKeys:           make(map[int64]struct{}),
		cageMinEpochs:            make(map[int64]int64),
		liveRevTunnels:           make(map[int64]bool),
		oauthTasksByNode:         make(map[int64][]*EdgeOAuthTask),
		oauthTaskIndex:           make(map[string]*EdgeOAuthTask),
		oauthWaiters:             make(map[string]chan struct{}),
		oauthNotifyByNode:        make(map[int64]chan struct{}),
		oauthCompletedTombstones: make(map[string]oauthCompletionTombstone),
	}
}

func (s *BerthEdgeLeaseService) PublicKey() ed25519.PublicKey { return s.pubKey }
func (s *BerthEdgeLeaseService) PublicKeyBase64() string {
	return base64.RawURLEncoding.EncodeToString(s.pubKey)
}
func (s *BerthEdgeLeaseService) KeyID() string { return s.keyID }

func (s *BerthEdgeLeaseService) SetEdgeDataPlaneStrict(strict bool) {
	s.mu.Lock()
	s.edgeDataPlaneStrict = strict
	s.mu.Unlock()
}

func (s *BerthEdgeLeaseService) SetSnapshotTTL(d time.Duration) {
	if d <= 0 {
		return
	}
	s.mu.Lock()
	s.snapshotTTL = d
	if s.heartbeatFreshTTL <= 0 && s.zones != nil {
		// Acyclic lock order: BerthEdgeLeaseService.mu -> BerthZoneService.measuredMu (leaf).
		s.zones.SetHeartbeatFreshTTL(EdgeHeartbeatFreshTTLForSnapshotTTL(d))
	}
	s.mu.Unlock()
}

// SetHeartbeatFreshTTL overrides the maximum allowed edge node heartbeat age for lease
// allocation, failover, and route selection. When unset, it derives directly from snapshotTTL.
func (s *BerthEdgeLeaseService) SetHeartbeatFreshTTL(d time.Duration) {
	s.mu.Lock()
	if d > 0 {
		s.heartbeatFreshTTL = d
	} else {
		s.heartbeatFreshTTL = 0
	}
	eff := s.heartbeatFreshTTLLocked()
	if s.zones != nil {
		s.zones.SetHeartbeatFreshTTL(eff)
	}
	s.mu.Unlock()
}

func (s *BerthEdgeLeaseService) heartbeatFreshTTLLocked() time.Duration {
	if s.heartbeatFreshTTL > 0 {
		return s.heartbeatFreshTTL
	}
	return EdgeHeartbeatFreshTTLForSnapshotTTL(s.snapshotTTL)
}

// HeartbeatFreshTTL returns the effective stale-heartbeat threshold used to gate leases.
func (s *BerthEdgeLeaseService) HeartbeatFreshTTL() time.Duration {
	if s == nil {
		return DefaultEdgeNodeHeartbeatFreshTTL
	}
	s.mu.RLock()
	d := s.heartbeatFreshTTLLocked()
	s.mu.RUnlock()
	return d
}

// SetNowFunc overrides the wall clock used for freshness checks (intended for deterministic tests).
func (s *BerthEdgeLeaseService) SetNowFunc(fn func() time.Time) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.nowFn = fn
	if s.zones != nil {
		s.zones.SetNowFunc(fn)
	}
	s.mu.Unlock()
}

func (s *BerthEdgeLeaseService) now() time.Time {
	if s != nil {
		s.mu.RLock()
		fn := s.nowFn
		s.mu.RUnlock()
		if fn != nil {
			return fn()
		}
	}
	return time.Now()
}

func (s *BerthEdgeLeaseService) isNodeHeartbeatFresh(n *EdgeNode, now time.Time) bool {
	return IsEdgeNodeHeartbeatFresh(n, now, s.HeartbeatFreshTTL())
}

func (s *BerthEdgeLeaseService) SetLeaseTTL(d time.Duration) {
	if d <= 0 {
		return
	}
	s.mu.Lock()
	s.leaseTTL = d
	s.mu.Unlock()
}

func (s *BerthEdgeLeaseService) getLeaseTTL() time.Duration {
	if s == nil {
		return DefaultEdgeLeaseTTL
	}
	s.mu.RLock()
	d := s.leaseTTL
	s.mu.RUnlock()
	if d <= 0 {
		return DefaultEdgeLeaseTTL
	}
	return d
}

// AssertDirectProviderEgressAllowed enforces Codex Blocker #1.1 on Central.
func (s *BerthEdgeLeaseService) AssertDirectProviderEgressAllowed() error {
	s.mu.RLock()
	strict := s.edgeDataPlaneStrict
	s.mu.RUnlock()
	if strict {
		return ErrCentralDirectEgressBlocked
	}
	return nil
}

// SetReverseTunnelLive updates Central's view of a NAT/home Landing node's live reverse tunnel.
func (s *BerthEdgeLeaseService) SetReverseTunnelLive(nodeID int64, live bool) {
	s.mu.Lock()
	if live {
		s.liveRevTunnels[nodeID] = true
	} else {
		delete(s.liveRevTunnels, nodeID)
	}
	s.mu.Unlock()
}

func (s *BerthEdgeLeaseService) liveTunnelsSnapshot(override map[int64]bool) map[int64]bool {
	if override != nil {
		return override
	}
	var zoneSnap map[int64]bool
	if s.zones != nil {
		zoneSnap = s.zones.LiveReverseTunnelsSnapshot(s.now())
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.liveRevTunnels) == 0 && zoneSnap == nil {
		return nil
	}
	cp := make(map[int64]bool, len(s.liveRevTunnels)+len(zoneSnap))
	for k, v := range zoneSnap {
		if v {
			cp[k] = true
		}
	}
	for k, v := range s.liveRevTunnels {
		if v {
			cp[k] = true
		}
	}
	return cp
}

func normalizePOSIXLocale(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "en_US.UTF-8"
	}
	if strings.Contains(trimmed, ".") || strings.Contains(trimmed, "@") || !strings.Contains(trimmed, "_") {
		return trimmed
	}
	return trimmed + ".UTF-8"
}

func mapAgentToPlatform(agent string) string {
	switch strings.ToLower(strings.TrimSpace(agent)) {
	case "codex", "openai":
		return "openai"
	case "claude", "claude-code", "anthropic":
		return "anthropic"
	case "agy", "antigravity", "gemini":
		return "antigravity"
	case "grok", "xai":
		return "grok"
	default:
		return strings.ToLower(strings.TrimSpace(agent))
	}
}

type edgeLeaseAccountResolver interface {
	ResolveAccountForLease(ctx context.Context, userID int64, platform string, preferred []string) (int64, error)
}

type edgeLeaseAuthorizedAccountResolver interface {
	ResolveAuthorizedAccountForLease(ctx context.Context, userID, apiKeyID int64, platform string, preferred []string) (int64, error)
	VerifyAccountAccessForLease(ctx context.Context, userID, apiKeyID, accountID int64) (bool, error)
	ResolveActiveGrantForProxy(ctx context.Context, proxyID int64) (int64, error)
	RevokeUserGroupLeases(ctx context.Context, userID, groupID int64, revokedAt time.Time) (int, int64, error)
}

type authorizedAccountTier int

const (
	authorizedAccountTierHealthyLive authorizedAccountTier = iota
	authorizedAccountTierCoolingLive
	authorizedAccountTierStaleFallback
)

const (
	maxMintAccountPreferences    = 16
	maxLeaseCandidates           = 64
	maxCohortHintCandidates      = 16
	maxStaleDiagnosticCandidates = 8
)

type edgeLeaseAuthorizedAccountTierLister interface {
	ListAuthorizedAccountsByTier(ctx context.Context, userID, apiKeyID int64, platform string, preferred []string, tier authorizedAccountTier, limit int) ([]int64, error)
}

type edgeLeaseAccountProxyResolver interface {
	ResolveAccountProxyBinding(ctx context.Context, accountID int64) (proxyID int64, pinnedEdgeNodeID int64, err error)
}

type edgeLeaseAccountCageResolver interface {
	ResolveAccountCageState(ctx context.Context, accountID int64) (cageID, gateEpoch int64, gateState, tz, cc, locale string, found bool, err error)
}

type edgeLeaseDurableRevocationStore interface {
	PersistCageMinEpoch(ctx context.Context, cageID, minEpoch int64) (int64, error)
	PersistRevokedAPIKey(ctx context.Context, apiKeyID int64, reason string) (int64, error)
	ListPersistedCageMinEpochs(ctx context.Context) (map[int64]int64, error)
	ListPersistedRevokedAPIKeys(ctx context.Context) ([]int64, error)
}

type edgeLeaseFailoverCandidateResolver interface {
	ListAuthorizedFailoverCandidates(ctx context.Context, userID, apiKeyID int64, platform string, excludeAccountID int64) ([]FailoverCandidate, error)
}

type edgeLeaseStaleFailoverDetector interface {
	FindStaleAuthorizedFailoverNode(ctx context.Context, userID, apiKeyID int64, platform string, excludeAccountID int64) (*EdgeNode, error)
}

type edgeLeaseMarketplaceOrderResolver interface {
	ResolveActiveMarketplaceOrderForLease(ctx context.Context, userID, apiKeyID, accountID int64) (orderID int64, orderExpiresAt *time.Time, accountExpiresAt *time.Time, err error)
}

func normalizeAccountPreference(preferred []string) []string {
	if len(preferred) == 0 {
		return nil
	}
	out := make([]string, 0, min(len(preferred), maxMintAccountPreferences))
	seen := make(map[string]struct{}, min(len(preferred), maxMintAccountPreferences))
	for _, raw := range preferred {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		key := strings.ToLower(trimmed)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, trimmed)
		if len(out) >= maxMintAccountPreferences {
			break
		}
	}
	return out
}

func isAccountMintFailoverableError(err error, explicitGrantPinned bool) bool {
	if !explicitGrantPinned && errors.Is(err, ErrLandingGrantNotFound) {
		return true
	}
	return errors.Is(err, ErrEdgeNodeStale) ||
		errors.Is(err, ErrNoRouteAvailable) ||
		errors.Is(err, ErrLandingGrantForbidden) ||
		errors.Is(err, ErrLandingGrantInactive) ||
		errors.Is(err, ErrLandingGrantExpired) ||
		errors.Is(err, ErrLandingGrantQuotaExhausted) ||
		errors.Is(err, ErrEdgeLeaseForbidden) ||
		errors.Is(err, ErrEdgeLeaseInvalid) ||
		errors.Is(err, ErrEdgeCageRebindRequired) ||
		errors.Is(err, ErrEdgeZoneNotFound)
}

func accountMintErrorPriority(err error) int {
	switch {
	case errors.Is(err, ErrEdgeNodeStale):
		return 60
	case errors.Is(err, ErrNoRouteAvailable):
		return 50
	case errors.Is(err, ErrEdgeCageRebindRequired):
		return 40
	case errors.Is(err, ErrLandingGrantQuotaExhausted),
		errors.Is(err, ErrLandingGrantExpired),
		errors.Is(err, ErrLandingGrantInactive):
		return 30
	case errors.Is(err, ErrLandingGrantForbidden),
		errors.Is(err, ErrEdgeLeaseForbidden):
		return 20
	case errors.Is(err, ErrLandingGrantNotFound),
		errors.Is(err, ErrEdgeZoneNotFound):
		return 15
	default:
		return 10
	}
}

// MintLease resolves client zone, validates grant & landing node, solves shortest route,
// persists berth_work_session_leases, and signs a compact Ed25519 SessionLease JWS.
func (s *BerthEdgeLeaseService) MintLease(ctx context.Context, in MintLeaseInput) (*MintedLeaseResponse, error) {
	if in.Platform == "" && in.Agent != "" {
		in.Platform = mapAgentToPlatform(in.Agent)
	}
	if in.PreferredZoneSlug == "" && in.ZonePreference != "" && !strings.EqualFold(strings.TrimSpace(in.ZonePreference), "auto") {
		in.PreferredZoneSlug = strings.TrimSpace(in.ZonePreference)
	}
	in.AccountPreference = normalizeAccountPreference(in.AccountPreference)
	now := s.now()

	// 1. Resolve and strictly authorize the active schedulable account(s) FIRST (honoring API key group,
	//    steward ownership, and active marketplace rental orders) so each candidate stays strictly bound
	//    to its own pinned landing node / exit IP. When caller did not pin an explicit account_id, try
	//    authorized candidates lazily tier-by-tier so any single working account can launch cleanly
	//    without unnecessary fallback SQL queries or outage retry amplification.
	if in.UserID > 0 {
		if authResolver, ok := s.store.(edgeLeaseAuthorizedAccountResolver); ok {
			if in.AccountID > 0 {
				allowed, vErr := authResolver.VerifyAccountAccessForLease(ctx, in.UserID, in.APIKeyID, in.AccountID)
				if vErr != nil {
					return nil, fmt.Errorf("verify account %d lease access: %w", in.AccountID, vErr)
				}
				if !allowed {
					return nil, fmt.Errorf("%w: caller is not authorized to use account %d", ErrEdgeLeaseForbidden, in.AccountID)
				}
				return s.mintLeaseForResolvedAccount(ctx, in, now)
			}

			explicitGrantPinned := in.GrantID > 0
			tried := make(map[int64]struct{}, 16)
			liveAttempted := 0
			var bestErr error
			bestPriority := -1

			tryCandidates := func(ids []int64, maxToTry int, stopOnStale bool, countTowardLiveCap bool) (*MintedLeaseResponse, error) {
				triedThisBatch := 0
				for _, candID := range ids {
					if candID <= 0 {
						continue
					}
					if _, dup := tried[candID]; dup {
						continue
					}
					if countTowardLiveCap && liveAttempted >= maxLeaseCandidates {
						break
					}
					if maxToTry > 0 && triedThisBatch >= maxToTry {
						break
					}
					if err := ctx.Err(); err != nil {
						return nil, err
					}
					tried[candID] = struct{}{}
					triedThisBatch++
					if countTowardLiveCap {
						liveAttempted++
					}
					attempt := in
					attempt.AccountID = candID
					resp, err := s.mintLeaseForResolvedAccount(ctx, attempt, now)
					if err == nil {
						return resp, nil
					}
					if !isAccountMintFailoverableError(err, explicitGrantPinned) {
						return nil, err
					}
					prio := accountMintErrorPriority(err)
					if bestErr == nil || prio > bestPriority {
						bestErr = err
						bestPriority = prio
					}
					if stopOnStale && errors.Is(err, ErrEdgeNodeStale) {
						break
					}
				}
				return nil, nil
			}

			// Stage 0: CohortHint live accounts first when caller did not specify an account preference.
			if hint := strings.TrimSpace(in.CohortHint); hint != "" && len(in.AccountPreference) == 0 {
				if foResolver, ok := s.store.(edgeLeaseFailoverCandidateResolver); ok {
					if cands, cErr := foResolver.ListAuthorizedFailoverCandidates(ctx, in.UserID, in.APIKeyID, in.Platform, 0); cErr == nil {
						cohortIDs := make([]int64, 0, min(len(cands), maxCohortHintCandidates))
						for _, cand := range cands {
							if len(cohortIDs) >= maxCohortHintCandidates {
								break
							}
							if !strings.EqualFold(strings.TrimSpace(cand.CohortTimezone), hint) &&
								!strings.EqualFold(strings.TrimSpace(cand.CohortCountryCode), hint) {
								continue
							}
							if s.zones != nil && cand.LandingNodeID > 0 {
								node, nErr := s.zones.GetNode(ctx, cand.LandingNodeID)
								if nErr != nil || node == nil || node.Status != EdgeNodeStatusActive || !s.isNodeHeartbeatFresh(node, now) {
									continue
								}
							}
							cohortIDs = append(cohortIDs, cand.AccountID)
						}
						if resp, fatalErr := tryCandidates(cohortIDs, maxCohortHintCandidates, false, true); resp != nil || fatalErr != nil {
							return resp, fatalErr
						}
					}
				}
			}

			if tierLister, ok := s.store.(edgeLeaseAuthorizedAccountTierLister); ok {
				// Stage 1: Healthy accounts on live landing nodes (hot path: zero Pass 3/4 queries on success).
				if liveAttempted < maxLeaseCandidates {
					healthyIDs, lErr := tierLister.ListAuthorizedAccountsByTier(ctx, in.UserID, in.APIKeyID, in.Platform, in.AccountPreference, authorizedAccountTierHealthyLive, maxLeaseCandidates-liveAttempted)
					if lErr != nil && !errors.Is(lErr, sql.ErrNoRows) {
						return nil, fmt.Errorf("list authorized healthy accounts for lease: %w", lErr)
					}
					if resp, fatalErr := tryCandidates(healthyIDs, 0, false, true); resp != nil || fatalErr != nil {
						return resp, fatalErr
					}
				}

				// Stage 2: Cooling accounts on live landing nodes (only queried when Stage 0-1 did not succeed).
				if liveAttempted < maxLeaseCandidates {
					coolingIDs, lErr := tierLister.ListAuthorizedAccountsByTier(ctx, in.UserID, in.APIKeyID, in.Platform, in.AccountPreference, authorizedAccountTierCoolingLive, maxLeaseCandidates-liveAttempted)
					if lErr != nil && !errors.Is(lErr, sql.ErrNoRows) {
						return nil, fmt.Errorf("list authorized cooling accounts for lease: %w", lErr)
					}
					if resp, fatalErr := tryCandidates(coolingIDs, 0, false, true); resp != nil || fatalErr != nil {
						return resp, fatalErr
					}
				}

				// Stage 3: Bounded stale-landing diagnostic fallback (only queried when no live account
				// succeeded and we have not already captured ErrEdgeNodeStale). Stops on first stale hit.
				if !errors.Is(bestErr, ErrEdgeNodeStale) {
					staleIDs, lErr := tierLister.ListAuthorizedAccountsByTier(ctx, in.UserID, in.APIKeyID, in.Platform, in.AccountPreference, authorizedAccountTierStaleFallback, maxStaleDiagnosticCandidates)
					if lErr != nil && !errors.Is(lErr, sql.ErrNoRows) {
						return nil, fmt.Errorf("list authorized stale fallback accounts for lease: %w", lErr)
					}
					if resp, fatalErr := tryCandidates(staleIDs, maxStaleDiagnosticCandidates, true, false); resp != nil || fatalErr != nil {
						return resp, fatalErr
					}
				}
			} else {
				resolvedID, rErr := authResolver.ResolveAuthorizedAccountForLease(ctx, in.UserID, in.APIKeyID, in.Platform, in.AccountPreference)
				if rErr != nil && !errors.Is(rErr, sql.ErrNoRows) {
					return nil, fmt.Errorf("resolve authorized account for lease: %w", rErr)
				}
				if resolvedID > 0 {
					if resp, fatalErr := tryCandidates([]int64{resolvedID}, 1, false, true); resp != nil || fatalErr != nil {
						return resp, fatalErr
					}
				}
				if liveAttempted < maxLeaseCandidates {
					if foResolver, ok := s.store.(edgeLeaseFailoverCandidateResolver); ok {
						if extra, eErr := foResolver.ListAuthorizedFailoverCandidates(ctx, in.UserID, in.APIKeyID, in.Platform, 0); eErr == nil {
							extraIDs := make([]int64, 0, min(len(extra), maxLeaseCandidates-liveAttempted))
							for _, cand := range extra {
								extraIDs = append(extraIDs, cand.AccountID)
							}
							if resp, fatalErr := tryCandidates(extraIDs, 0, false, true); resp != nil || fatalErr != nil {
								return resp, fatalErr
							}
						}
					}
				}
			}

			if len(tried) == 0 {
				return nil, fmt.Errorf("%w: no authorized active account available for platform %q", ErrEdgeLeaseForbidden, in.Platform)
			}
			return nil, bestErr
		} else if in.AccountID <= 0 {
			if resolver, ok := s.store.(edgeLeaseAccountResolver); ok {
				if resolvedID, rErr := resolver.ResolveAccountForLease(ctx, in.UserID, in.Platform, in.AccountPreference); rErr == nil && resolvedID > 0 {
					in.AccountID = resolvedID
				}
			}
		}
	}

	return s.mintLeaseForResolvedAccount(ctx, in, now)
}

func (s *BerthEdgeLeaseService) mintLeaseForResolvedAccount(ctx context.Context, in MintLeaseInput, now time.Time) (*MintedLeaseResponse, error) {

	var pinnedProxyID int64
	var pinnedEdgeNodeID int64
	if in.AccountID > 0 {
		if pr, ok := s.store.(edgeLeaseAccountProxyResolver); ok {
			pid, eid, pErr := pr.ResolveAccountProxyBinding(ctx, in.AccountID)
			if pErr != nil && !errors.Is(pErr, sql.ErrNoRows) {
				return nil, fmt.Errorf("resolve account %d proxy binding: %w", in.AccountID, pErr)
			}
			pinnedProxyID = pid
			pinnedEdgeNodeID = eid
		}
	}

	// Enforce authoritative edge landing pin before any auto-resolution or explicit override.
	if pinnedEdgeNodeID > 0 && in.LandingNodeID > 0 && in.LandingNodeID != pinnedEdgeNodeID {
		return nil, fmt.Errorf("%w: account %d is pinned to landing node %d (cannot route via %d)",
			ErrLandingGrantForbidden, in.AccountID, pinnedEdgeNodeID, in.LandingNodeID)
	}

	// 2. Auto-resolve an eligible active Admin Landing Grant & active Landing node when
	//    AGS v2 omits explicit landing_node_id/grant_id. For marketplace renters using an
	//    authorized rented account pinned to a seller's landing proxy, resolve the active
	//    grant backing that pinned proxy so traffic exits strictly from the account's IP.
	grantBackedByAuthorizedAccount := false
	if in.UserID > 0 && s.grants != nil {
		if in.LandingNodeID <= 0 && in.GrantID > 0 {
			if g, gErr := s.grants.GetGrant(ctx, in.GrantID); gErr == nil && g != nil {
				in.LandingNodeID = g.NodeID
			}
		}
		if pinnedEdgeNodeID > 0 && in.LandingNodeID > 0 && in.LandingNodeID != pinnedEdgeNodeID {
			return nil, fmt.Errorf("%w: grant %d does not match account %d pinned landing node %d",
				ErrLandingGrantForbidden, in.GrantID, in.AccountID, pinnedEdgeNodeID)
		}
		if in.LandingNodeID <= 0 {
			userGrants, gErr := s.grants.ListUserGrants(ctx, in.UserID)
			if gErr != nil {
				return nil, fmt.Errorf("list user grants: %w", gErr)
			}
			hint := strings.ToLower(strings.TrimSpace(in.CohortHint))
			var pinnedGrant *LandingNodeGrant
			var hintGrant *LandingNodeGrant
			var fallbackGrant *LandingNodeGrant
			var staleLandingSample *EdgeNode
			for i := range userGrants {
				g := &userGrants[i]
				if g.Status != GrantStatusActive {
					continue
				}
				if g.ExpiresAt != nil && !now.Before(*g.ExpiresAt) {
					continue
				}
				if !g.HasUnconsumedQuota() {
					continue
				}
				node, nErr := s.zones.GetNode(ctx, g.NodeID)
				if nErr != nil || node == nil || node.Status != EdgeNodeStatusActive {
					continue
				}
				if !isEligibleLandingNode(node) {
					continue
				}
				if pinnedProxyID > 0 && g.ProxyID != nil && *g.ProxyID == pinnedProxyID {
					pinnedGrant = g
					break
				}
				if pinnedEdgeNodeID > 0 && g.NodeID == pinnedEdgeNodeID && pinnedGrant == nil {
					pinnedGrant = g
					continue
				}
				if pinnedEdgeNodeID > 0 {
					// Account has an authoritative edge landing pin; never select a different landing node.
					continue
				}
				if !s.isNodeHeartbeatFresh(node, now) {
					if staleLandingSample == nil {
						staleLandingSample = node
					}
					continue
				}
				if fallbackGrant == nil {
					fallbackGrant = g
				}
				if hintGrant == nil && hint != "" && (strings.Contains(strings.ToLower(node.Name), hint) ||
					strings.Contains(strings.ToLower(node.ExitTimezone), hint) ||
					strings.EqualFold(node.ExitCountryCode, hint)) {
					hintGrant = g
				}
			}
			chosen := pinnedGrant
			if chosen == nil && pinnedEdgeNodeID > 0 && pinnedProxyID > 0 {
				// Authorized renter/caller on an account pinned to a seller's edge landing proxy:
				// bind the active grant backing that proxy so the rented account exits from its pinned IP.
				if authResolver, ok := s.store.(edgeLeaseAuthorizedAccountResolver); ok {
					backingGrantID, bErr := authResolver.ResolveActiveGrantForProxy(ctx, pinnedProxyID)
					if bErr != nil && !errors.Is(bErr, sql.ErrNoRows) {
						return nil, fmt.Errorf("resolve active grant for proxy %d: %w", pinnedProxyID, bErr)
					}
					if backingGrantID > 0 {
						if bg, bgErr := s.grants.GetGrant(ctx, backingGrantID); bgErr == nil && bg != nil && bg.Status == GrantStatusActive && bg.NodeID == pinnedEdgeNodeID {
							chosen = bg
							grantBackedByAuthorizedAccount = true
						}
					}
				}
			}
			if chosen == nil && pinnedEdgeNodeID > 0 {
				return nil, fmt.Errorf("%w: no active landing grant matches account %d pinned landing node %d",
					ErrNoRouteAvailable, in.AccountID, pinnedEdgeNodeID)
			}
			if chosen == nil {
				chosen = hintGrant
			}
			if chosen == nil {
				chosen = fallbackGrant
			}
			if chosen == nil && staleLandingSample != nil {
				return nil, staleEdgeNodeError(staleLandingSample, now, s.HeartbeatFreshTTL())
			}
			if chosen != nil {
				in.GrantID = chosen.ID
				in.LandingNodeID = chosen.NodeID
			}
		}
	}

	if in.UserID <= 0 || in.AccountID <= 0 || in.LandingNodeID <= 0 {
		return nil, fmt.Errorf("%w: user_id, account_id, and landing_node_id are required", ErrEdgeLeaseInvalid)
	}
	if pinnedEdgeNodeID > 0 && in.LandingNodeID != pinnedEdgeNodeID {
		return nil, fmt.Errorf("%w: account %d must exit via pinned landing node %d",
			ErrLandingGrantForbidden, in.AccountID, pinnedEdgeNodeID)
	}

	// Validate landing node.
	landingNode, err := s.zones.GetNode(ctx, in.LandingNodeID)
	if err != nil {
		return nil, err
	}
	if landingNode.Status != EdgeNodeStatusActive {
		return nil, fmt.Errorf("%w: landing node %s is not active", ErrNoRouteAvailable, landingNode.Name)
	}
	if !isEligibleLandingNode(landingNode) {
		return nil, fmt.Errorf("%w: node %s does not have landing role", ErrEdgeLeaseInvalid, landingNode.Name)
	}

	// Validate landing grant BEFORE surfacing node heartbeat diagnostics so unauthorized
	// callers receive 403 ErrLandingGrantForbidden rather than node liveness details.
	// When an account is pinned to a Berth Edge Landing proxy, enforce a positive active
	// grant even if the caller supplied landing_node_id directly.
	if in.GrantID <= 0 && pinnedEdgeNodeID > 0 && pinnedProxyID > 0 && s.grants != nil {
		if authResolver, ok := s.store.(edgeLeaseAuthorizedAccountResolver); ok {
			backingGrantID, bErr := authResolver.ResolveActiveGrantForProxy(ctx, pinnedProxyID)
			if bErr != nil && !errors.Is(bErr, sql.ErrNoRows) {
				return nil, fmt.Errorf("resolve active grant for proxy %d: %w", pinnedProxyID, bErr)
			}
			if backingGrantID > 0 {
				in.GrantID = backingGrantID
				grantBackedByAuthorizedAccount = true
			}
		}
		if in.GrantID <= 0 {
			return nil, fmt.Errorf("%w: active landing grant required for account %d pinned to landing node %d",
				ErrLandingGrantForbidden, in.AccountID, pinnedEdgeNodeID)
		}
	}
	// For non-admin callers with landing grant enforcement enabled, require an active grant
	// authorizing (in.UserID, in.LandingNodeID) even when landing_node_id was supplied explicitly.
	if in.GrantID <= 0 && !in.IsAdmin && s.grants != nil {
		userGrants, gErr := s.grants.ListUserGrants(ctx, in.UserID)
		if gErr != nil {
			return nil, fmt.Errorf("list user grants: %w", gErr)
		}
		for i := range userGrants {
			g := &userGrants[i]
			if g.NodeID != in.LandingNodeID || g.Status != GrantStatusActive {
				continue
			}
			if g.ExpiresAt != nil && !now.Before(*g.ExpiresAt) {
				continue
			}
			if !g.HasUnconsumedQuota() {
				continue
			}
			if pinnedProxyID > 0 && g.ProxyID != nil && *g.ProxyID == pinnedProxyID {
				in.GrantID = g.ID
				break
			}
			if in.GrantID <= 0 {
				in.GrantID = g.ID
			}
		}
		if in.GrantID <= 0 {
			return nil, fmt.Errorf("%w: active landing grant required for landing node %d",
				ErrLandingGrantForbidden, in.LandingNodeID)
		}
	}
	var grantExpiry *time.Time
	if in.GrantID > 0 && s.grants != nil {
		grant, err := s.grants.GetGrant(ctx, in.GrantID)
		if err != nil {
			return nil, err
		}
		if grant.GranteeUserID != in.UserID {
			if !grantBackedByAuthorizedAccount && pinnedEdgeNodeID > 0 && pinnedProxyID > 0 {
				if authResolver, ok := s.store.(edgeLeaseAuthorizedAccountResolver); ok {
					backingGrantID, bErr := authResolver.ResolveActiveGrantForProxy(ctx, pinnedProxyID)
					if bErr != nil && !errors.Is(bErr, sql.ErrNoRows) {
						return nil, fmt.Errorf("resolve active grant for proxy %d: %w", pinnedProxyID, bErr)
					}
					if backingGrantID == in.GrantID {
						grantBackedByAuthorizedAccount = true
					}
				}
			}
			if !(grantBackedByAuthorizedAccount && pinnedProxyID > 0 && grant.ProxyID != nil && *grant.ProxyID == pinnedProxyID) {
				return nil, ErrLandingGrantForbidden
			}
		}
		if grant.NodeID != in.LandingNodeID {
			return nil, ErrLandingGrantForbidden
		}
		if pinnedEdgeNodeID > 0 && grant.NodeID != pinnedEdgeNodeID {
			return nil, ErrLandingGrantForbidden
		}
		if pinnedEdgeNodeID > 0 && pinnedProxyID > 0 && grant.ProxyID != nil && *grant.ProxyID != pinnedProxyID {
			return nil, ErrLandingGrantForbidden
		}
		if grant.Status != GrantStatusActive {
			return nil, ErrLandingGrantInactive
		}
		if grant.ExpiresAt != nil {
			if !now.Before(*grant.ExpiresAt) {
				return nil, ErrLandingGrantExpired
			}
			t := *grant.ExpiresAt
			grantExpiry = &t
		}
		if !grant.HasUnconsumedQuota() {
			return nil, ErrLandingGrantQuotaExhausted
		}
	}

	if !s.isNodeHeartbeatFresh(landingNode, now) {
		return nil, staleEdgeNodeError(landingNode, now, s.HeartbeatFreshTTL())
	}

	// Resolve client zone via FR-138.
	zoneRes, err := s.zones.ResolveClientZone(ctx, ZoneResolutionInput{
		PinnedZoneSlug:    in.PinnedZoneSlug,
		PreferredZoneSlug: in.PreferredZoneSlug,
		PeerCountryCode:   in.PeerCountryCode,
		DNSHintDomain:     in.DNSHintDomain,
		DefaultRouteVPN:   in.DefaultRouteVPN,
		LastCleanZoneSlug: in.LastCleanZoneSlug,
		Now:               now,
	})
	if err != nil {
		return nil, err
	}

	var clientZoneID int64
	clientZoneSlug := ""
	zoneSource := zoneRes.Source
	if zoneRes.Zone != nil {
		clientZoneID = zoneRes.Zone.ID
		clientZoneSlug = zoneRes.Zone.Slug
	}

	// Select best active public zone entry node and build logical (ingress -> landing) intent.
	// HarborFabric (`fabricd`) owns physical multi-hop convergence and carrier redlines.
	liveTunnels := s.liveTunnelsSnapshot(in.LiveReverseTunnels)
	var ingressNode *EdgeNode
	var routeChain []edgeproto.RouteHop
	if in.RequiredIngressNodeID > 0 {
		// Failover replacement leases must remain anchored to the originating ingress node so
		// that ingress can execute or dispatch the retry instead of receiving a foreign 1-hop route.
		ingressNode, err = s.zones.GetNode(ctx, in.RequiredIngressNodeID)
		if err != nil {
			return nil, err
		}
		if ingressNode == nil || ingressNode.Status != EdgeNodeStatusActive {
			return nil, ErrNoRouteAvailable
		}
		if !s.isNodeHeartbeatFresh(ingressNode, now) {
			return nil, staleEdgeNodeError(ingressNode, now, s.HeartbeatFreshTTL())
		}
		routeChain, _, err = s.zones.ResolveLogicalRoute(ctx, ingressNode.ID, landingNode.ID, liveTunnels)
		if err != nil {
			return nil, err
		}
		zoneSource = "failover_pinned"
		clientZoneSlug = ""
		if ingressNode.ZoneID > 0 {
			if zones, zErr := s.zones.ListZones(ctx); zErr == nil {
				for _, z := range zones {
					if z.ID == ingressNode.ZoneID {
						clientZoneSlug = z.Slug
						break
					}
				}
			}
		}
	} else {
		ingressNode, routeChain, _, err = s.zones.SelectBestIngressAndRouteWithRTT(ctx, clientZoneID, landingNode.ID, liveTunnels, in.EntryRTTMs)
		if err != nil && clientZoneID > 0 && zoneRes.Source != "pinned" &&
			(errors.Is(err, ErrNoRouteAvailable) || errors.Is(err, ErrEdgeNodeStale)) {
			// Fall back to any non-centre public entry if an unpinned resolved zone has no reachable entry node.
			ingressNode, routeChain, _, err = s.zones.SelectBestNonCentreIngressAndRouteWithRTT(ctx, landingNode.ID, liveTunnels, in.EntryRTTMs)
			if err == nil && ingressNode != nil && ingressNode.ZoneID > 0 && ingressNode.ZoneID != clientZoneID {
				zoneSource = "fallback"
				clientZoneSlug = ""
				if zones, zErr := s.zones.ListZones(ctx); zErr == nil {
					for _, z := range zones {
						if z.ID == ingressNode.ZoneID {
							clientZoneSlug = z.Slug
							break
						}
					}
				}
			}
		}
		if err != nil {
			return nil, err
		}
	}

	cohortTZ := strings.TrimSpace(landingNode.ExitTimezone)
	cohortCC := strings.TrimSpace(landingNode.ExitCountryCode)
	cohortLocale := strings.TrimSpace(landingNode.ExitLocale)
	cageID := in.CageID
	cageEpoch := in.CageEpoch

	// Derive authoritative cage_id, cage_epoch, gate_state, and cohort from DB
	// account_cages whenever backed by SQL (never trust caller-supplied cage claims
	// ahead of authoritative account_cages or fresh landing node metadata).
	if cageResolver, ok := s.store.(edgeLeaseAccountCageResolver); ok && in.AccountID > 0 {
		dbCageID, dbEpoch, gateState, dbTZ, dbCC, dbLocale, found, cErr := cageResolver.ResolveAccountCageState(ctx, in.AccountID)
		if cErr != nil {
			return nil, fmt.Errorf("resolve account %d cage state: %w", in.AccountID, cErr)
		}
		if found {
			if gateState == CageGateStateQuarantined || gateState == CageGateStateClosed {
				return nil, fmt.Errorf("%w: account %d cage %d is %s", ErrEdgeLeaseForbidden, in.AccountID, dbCageID, gateState)
			}
			cageID = dbCageID
			cageEpoch = dbEpoch
			if strings.TrimSpace(dbTZ) != "" {
				cohortTZ = strings.TrimSpace(dbTZ)
			}
			if strings.TrimSpace(dbCC) != "" {
				cohortCC = strings.TrimSpace(dbCC)
			}
			if strings.TrimSpace(dbLocale) != "" {
				cohortLocale = strings.TrimSpace(dbLocale)
			}
		}
	}
	if cohortTZ == "" {
		cohortTZ = strings.TrimSpace(in.CohortTimezone)
	}
	if cohortCC == "" {
		cohortCC = strings.TrimSpace(in.CohortCountryCode)
	}
	if cohortLocale == "" {
		cohortLocale = strings.TrimSpace(in.CohortLocale)
	}
	cohortLocale = normalizePOSIXLocale(cohortLocale)
	if reqTZ := strings.TrimSpace(in.RequiredCohortTimezone); reqTZ != "" && !strings.EqualFold(strings.TrimSpace(cohortTZ), reqTZ) {
		return nil, fmt.Errorf("%w: resolved cohort timezone %q differs from required %q", ErrEdgeCageRebindRequired, cohortTZ, reqTZ)
	}
	if reqCC := strings.TrimSpace(in.RequiredCohortCountryCode); reqCC != "" && !strings.EqualFold(strings.TrimSpace(cohortCC), reqCC) {
		return nil, fmt.Errorf("%w: resolved cohort country %q differs from required %q", ErrEdgeCageRebindRequired, cohortCC, reqCC)
	}
	if cageEpoch <= 0 {
		cageEpoch = 1
	}
	in.CageID = cageID

	revSeq, err := s.store.CurrentRevSeq(ctx)
	if err != nil {
		return nil, err
	}

	leaseID := uuid.NewString()
	exp := now.Add(s.getLeaseTTL())
	if grantExpiry != nil && grantExpiry.Before(exp) {
		exp = *grantExpiry
	}
	var marketplaceOrderID int64
	if ordResolver, ok := s.store.(edgeLeaseMarketplaceOrderResolver); ok && in.UserID > 0 && in.AccountID > 0 {
		oid, orderExp, acctExp, oErr := ordResolver.ResolveActiveMarketplaceOrderForLease(ctx, in.UserID, in.APIKeyID, in.AccountID)
		if oErr != nil {
			return nil, fmt.Errorf("resolve marketplace rental order for lease: %w", oErr)
		}
		marketplaceOrderID = oid
		if orderExp != nil {
			if !now.Before(*orderExp) {
				return nil, ErrEdgeLeaseForbidden
			}
			if orderExp.Before(exp) {
				exp = *orderExp
			}
		}
		if acctExp != nil {
			if !now.Before(*acctExp) {
				return nil, ErrEdgeLeaseForbidden
			}
			if acctExp.Before(exp) {
				exp = *acctExp
			}
		}
	}
	rec := WorkSessionLeaseRecord{
		LeaseID:            leaseID,
		WorkSessionID:      in.WorkSessionID,
		UserID:             in.UserID,
		APIKeyID:           in.APIKeyID,
		Platform:           in.Platform,
		AccountID:          in.AccountID,
		MarketplaceOrderID: marketplaceOrderID,
		CageID:             in.CageID,
		CageEpoch:          cageEpoch,
		GrantID:            in.GrantID,
		LandingNodeID:      landingNode.ID,
		IngressNodeID:      ingressNode.ID,
		ServiceTag:         edgeproto.DefaultFabricServiceTag,
		TrafficClass:       edgeproto.DefaultFabricTrafficClass,
		RouteChain:         routeChain,
		CohortTimezone:     cohortTZ,
		CohortCountryCode:  cohortCC,
		CohortLocale:       cohortLocale,
		LeaseEpoch:         1,
		RevSeq:             revSeq,
		ExpiresAt:          exp,
		CreatedAt:          now,
	}
	if err := s.store.InsertLease(ctx, rec); err != nil {
		return nil, err
	}
	s.recordPending403RebindCompletion(in.WorkSessionID, in.UserID, in.Platform, in.AccountID, now)

	tok, err := s.signRecord(rec, now)
	if err != nil {
		return nil, err
	}

	return buildMintedLeaseResponse(rec, tok, clientZoneSlug, zoneSource, ingressNode, landingNode), nil
}

func redactEdgeNodeForTenant(n *EdgeNode, isIngress bool) *EdgeNode {
	if n == nil {
		return nil
	}
	out := &EdgeNode{
		ID:              n.ID,
		Name:            n.Name,
		ZoneID:          n.ZoneID,
		Roles:           append([]string(nil), n.Roles...),
		ConnectMode:     n.ConnectMode,
		ExitCountryCode: n.ExitCountryCode,
		ExitTimezone:    n.ExitTimezone,
		ExitLocale:      n.ExitLocale,
		Status:          n.Status,
	}
	if isIngress {
		out.PublicAddr = n.PublicAddr
	}
	return out
}

func buildMintedLeaseResponse(
	rec WorkSessionLeaseRecord,
	tok string,
	clientZoneSlug string,
	zoneSource string,
	ingressNode *EdgeNode,
	landingNode *EdgeNode,
) *MintedLeaseResponse {
	zonePlan := &MintedLeaseZonePlan{
		ZoneSlug:   clientZoneSlug,
		ZoneSource: zoneSource,
	}
	if ingressNode != nil && strings.TrimSpace(ingressNode.PublicAddr) != "" {
		rawURL := strings.TrimSpace(ingressNode.PublicAddr)
		if !strings.HasPrefix(rawURL, "http://") && !strings.HasPrefix(rawURL, "https://") {
			rawURL = "https://" + rawURL
		}
		rawURL = strings.TrimRight(rawURL, "/")
		zonePlan.IngressCandidates = []MintedIngressCandidate{
			{
				NodeID:   fmt.Sprintf("%d", ingressNode.ID),
				Name:     ingressNode.Name,
				URL:      rawURL,
				ProbeURL: rawURL + "/healthz",
				Weight:   100,
			},
		}
	}
	if landingNode != nil {
		zonePlan.LandingNodeID = landingNode.ID
		zonePlan.LandingNodeName = landingNode.Name
	}
	serviceTag := strings.TrimSpace(rec.ServiceTag)
	if serviceTag == "" {
		serviceTag = edgeproto.DefaultFabricServiceTag
	}
	trafficClass := strings.TrimSpace(rec.TrafficClass)
	if trafficClass == "" {
		trafficClass = edgeproto.DefaultFabricTrafficClass
	}
	acceptLang := DeriveGeoIdentity(rec.CohortCountryCode, rec.CohortTimezone).AcceptLanguage
	return &MintedLeaseResponse{
		LeaseID:       rec.LeaseID,
		Token:         tok,
		LeaseToken:    tok,
		LeaseEpoch:    rec.LeaseEpoch,
		RevSeq:        rec.RevSeq,
		ExpiresAt:     rec.ExpiresAt,
		WorkSessionID: rec.WorkSessionID,
		Platform:      rec.Platform,
		AccountID:     rec.AccountID,
		GrantID:       rec.GrantID,
		ClientZone:    clientZoneSlug,
		ZoneSource:    zoneSource,
		IngressNode:   redactEdgeNodeForTenant(ingressNode, true),
		LandingNode:   redactEdgeNodeForTenant(landingNode, false),
		ServiceTag:    serviceTag,
		TrafficClass:  trafficClass,
		RouteChain:    rec.RouteChain,
		Cage: MintedLeaseCage{
			CageID:         rec.CageID,
			CageEpoch:      rec.CageEpoch,
			GateEpoch:      rec.CageEpoch,
			Timezone:       rec.CohortTimezone,
			CountryCode:    rec.CohortCountryCode,
			Locale:         rec.CohortLocale,
			AcceptLanguage: acceptLang,
			StrictMode:     true,
		},
		Zone: zonePlan,
	}
}

func (s *BerthEdgeLeaseService) signRecord(rec WorkSessionLeaseRecord, now time.Time) (string, error) {
	serviceTag := strings.TrimSpace(rec.ServiceTag)
	if serviceTag == "" {
		serviceTag = edgeproto.DefaultFabricServiceTag
	}
	trafficClass := strings.TrimSpace(rec.TrafficClass)
	if trafficClass == "" {
		trafficClass = edgeproto.DefaultFabricTrafficClass
	}
	claims := edgeproto.SessionLeaseClaims{
		LeaseID:           rec.LeaseID,
		JTI:               uuid.NewString(),
		UserID:            rec.UserID,
		APIKeyID:          rec.APIKeyID,
		WorkSessionID:     rec.WorkSessionID,
		Platform:          rec.Platform,
		AccountID:         rec.AccountID,
		CageID:            rec.CageID,
		CageEpoch:         rec.CageEpoch,
		GrantID:           rec.GrantID,
		IngressNodeID:     rec.IngressNodeID,
		LandingNodeID:     rec.LandingNodeID,
		ServiceTag:        serviceTag,
		TrafficClass:      trafficClass,
		RouteChain:        rec.RouteChain,
		CohortTimezone:    rec.CohortTimezone,
		CohortCountryCode: rec.CohortCountryCode,
		CohortLocale:      rec.CohortLocale,
		RevSeq:            rec.RevSeq,
		LeaseEpoch:        rec.LeaseEpoch,
		IssuedAt:          now.Unix(),
		ExpiresAt:         rec.ExpiresAt.Unix(),
	}
	return edgeproto.SignLease(s.privKey, s.keyID, claims)
}

func routeChainsEqual(a, b []edgeproto.RouteHop) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].NodeID != b[i].NodeID || a[i].LinkClass != b[i].LinkClass || a[i].Addr != b[i].Addr || a[i].Role != b[i].Role {
			return false
		}
	}
	return true
}

// RenewLease extends an existing non-revoked lease belonging to userID and mints a fresh signed token.
func (s *BerthEdgeLeaseService) RenewLease(ctx context.Context, userID int64, leaseID string) (*MintedLeaseResponse, error) {
	return s.RenewLeaseWithOptions(ctx, userID, 0, leaseID, RenewLeaseOptions{})
}

// RenewLeaseWithKey extends an existing non-revoked, non-expired lease belonging to
// (userID, apiKeyID) after re-verifying account access, current landing pin, and grant validity.
func (s *BerthEdgeLeaseService) RenewLeaseWithKey(ctx context.Context, userID, callerAPIKeyID int64, leaseID string) (*MintedLeaseResponse, error) {
	return s.RenewLeaseWithOptions(ctx, userID, callerAPIKeyID, leaseID, RenewLeaseOptions{})
}

// RenewLeaseWithOptions extends an existing non-revoked, non-expired lease belonging to
// (userID, callerAPIKeyID). The pinned landing node is ALWAYS fail-closed (never switched);
// if ONLY the pre-landing ingress node (or intermediate BRT2 hub) is stale, inactive, or
// explicitly excluded by the caller, Central automatically selects a healthy replacement
// pre-landing path to the exact same landing node, persists the updated ingress/route
// atomically, and signs a fresh lease token.
func (s *BerthEdgeLeaseService) RenewLeaseWithOptions(
	ctx context.Context,
	userID, callerAPIKeyID int64,
	leaseID string,
	opts RenewLeaseOptions,
) (*MintedLeaseResponse, error) {
	if len(opts.ExcludeIngressNodeIDs) > maxRenewExcludeIngressIDs || len(opts.EntryRTTMs) > maxRenewEntryRTTEntries {
		return nil, fmt.Errorf("%w: renew lease options exceed cardinality limit", ErrEdgeLeaseInvalid)
	}
	excludedIngress := make(map[int64]bool, len(opts.ExcludeIngressNodeIDs))
	for _, id := range opts.ExcludeIngressNodeIDs {
		if id <= 0 {
			return nil, fmt.Errorf("%w: exclude_ingress_node_ids must contain positive node IDs", ErrEdgeLeaseInvalid)
		}
		excludedIngress[id] = true
	}
	for nodeID, rtt := range opts.EntryRTTMs {
		if nodeID <= 0 || rtt < 0 {
			return nil, fmt.Errorf("%w: entry_rtt_ms requires positive node IDs and non-negative RTTs", ErrEdgeLeaseInvalid)
		}
	}

	const maxOptimisticRetries = 2
	for attempt := 0; attempt < maxOptimisticRetries; attempt++ {
		resp, err := s.renewLeaseWithOptionsOnce(ctx, userID, callerAPIKeyID, leaseID, opts, excludedIngress)
		if errors.Is(err, ErrEdgeLeaseConflict) && attempt+1 < maxOptimisticRetries {
			continue
		}
		return resp, err
	}
	return nil, ErrEdgeLeaseConflict
}

func (s *BerthEdgeLeaseService) renewLeaseWithOptionsOnce(
	ctx context.Context,
	userID, callerAPIKeyID int64,
	leaseID string,
	opts RenewLeaseOptions,
	excludedIngress map[int64]bool,
) (*MintedLeaseResponse, error) {
	rec, err := s.store.GetLease(ctx, leaseID)
	if err != nil {
		return nil, err
	}
	if userID > 0 && rec.UserID != userID {
		return nil, ErrEdgeLeaseForbidden
	}
	if callerAPIKeyID > 0 && rec.APIKeyID > 0 && callerAPIKeyID != rec.APIKeyID {
		return nil, ErrEdgeLeaseForbidden
	}
	now := s.now()
	if rec.RevokedAt != nil || (!rec.ExpiresAt.IsZero() && !now.Before(rec.ExpiresAt)) {
		return nil, ErrEdgeLeaseRevoked
	}
	// Reject persisted legacy multi-hop transit routes (physical transit hops retired under HarborFabric
	// two-layer peer separation), while permitting the tightly-scoped signed 3-hop BRT2 hub handoff.
	if !isAllowedLogicalRouteChain(rec.RouteChain) {
		return nil, ErrEdgeLeaseRevoked
	}
	// Reject orphaned leases whose landing_node_id or ingress_node_id was cleared (e.g. ON DELETE SET NULL) before mutation.
	if rec.LandingNodeID <= 0 || rec.IngressNodeID <= 0 {
		return nil, ErrEdgeLeaseRevoked
	}
	if authResolver, ok := s.store.(edgeLeaseAuthorizedAccountResolver); ok && rec.UserID > 0 && rec.AccountID > 0 {
		allowed, vErr := authResolver.VerifyAccountAccessForLease(ctx, rec.UserID, rec.APIKeyID, rec.AccountID)
		if vErr != nil {
			return nil, fmt.Errorf("re-verify lease account access: %w", vErr)
		}
		if !allowed {
			return nil, ErrEdgeLeaseForbidden
		}
	}
	if bindingResolver, ok := s.store.(edgeLeaseAccountProxyResolver); ok && rec.AccountID > 0 && rec.LandingNodeID > 0 {
		_, currentEdgeNodeID, bErr := bindingResolver.ResolveAccountProxyBinding(ctx, rec.AccountID)
		if bErr != nil {
			return nil, fmt.Errorf("re-verify account landing binding: %w", bErr)
		}
		if currentEdgeNodeID > 0 && currentEdgeNodeID != rec.LandingNodeID {
			return nil, ErrEdgeLeaseForbidden
		}
	}
	if cageResolver, ok := s.store.(edgeLeaseAccountCageResolver); ok && rec.AccountID > 0 {
		dbCageID, dbEpoch, gateState, _, _, _, found, cErr := cageResolver.ResolveAccountCageState(ctx, rec.AccountID)
		if cErr != nil {
			return nil, fmt.Errorf("re-verify account cage state: %w", cErr)
		}
		if found {
			if gateState == CageGateStateQuarantined || gateState == CageGateStateClosed {
				return nil, ErrEdgeLeaseRevoked
			}
			if dbCageID > 0 && dbCageID != rec.CageID {
				return nil, ErrEdgeLeaseRevoked
			}
			if rec.CageEpoch > 0 && dbEpoch > rec.CageEpoch {
				return nil, ErrEdgeLeaseRevoked
			}
		} else if rec.CageID > 0 {
			return nil, ErrEdgeLeaseRevoked
		}
	}

	nextExpiry := now.Add(s.getLeaseTTL())
	if rec.GrantID > 0 && s.grants != nil {
		grant, err := s.grants.GetGrant(ctx, rec.GrantID)
		if err != nil {
			return nil, err
		}
		if grant.Status != GrantStatusActive {
			return nil, ErrLandingGrantInactive
		}
		if rec.LandingNodeID > 0 && grant.NodeID != rec.LandingNodeID {
			return nil, ErrLandingGrantForbidden
		}
		if !grant.HasUnconsumedQuota() {
			return nil, ErrLandingGrantQuotaExhausted
		}
		if grant.ExpiresAt != nil {
			if !now.Before(*grant.ExpiresAt) {
				return nil, ErrLandingGrantExpired
			}
			if grant.ExpiresAt.Before(nextExpiry) {
				nextExpiry = *grant.ExpiresAt
			}
		}
	}
	if ordResolver, ok := s.store.(edgeLeaseMarketplaceOrderResolver); ok && rec.UserID > 0 && rec.AccountID > 0 {
		_, orderExp, acctExp, oErr := ordResolver.ResolveActiveMarketplaceOrderForLease(ctx, rec.UserID, rec.APIKeyID, rec.AccountID)
		if oErr != nil {
			return nil, fmt.Errorf("re-verify marketplace order expiry: %w", oErr)
		}
		if orderExp != nil {
			if !now.Before(*orderExp) {
				return nil, ErrEdgeLeaseRevoked
			}
			if orderExp.Before(nextExpiry) {
				nextExpiry = *orderExp
			}
		}
		if acctExp != nil {
			if !now.Before(*acctExp) {
				return nil, ErrEdgeLeaseRevoked
			}
			if acctExp.Before(nextExpiry) {
				nextExpiry = *acctExp
			}
		}
	}

	var landingNode, ingressNode *EdgeNode
	nextIngressNodeID := rec.IngressNodeID
	nextRouteChain := rec.RouteChain
	routeChanged := false
	zoneSource := "renew"
	var zoneSlugByID map[int64]string

	if s.zones != nil {
		zones, zErr := s.zones.ListZones(ctx)
		if zErr != nil {
			return nil, fmt.Errorf("list zones for lease renewal: %w", zErr)
		}
		zoneBySlug := make(map[string]*NetworkZone, len(zones))
		zoneIsCentre := make(map[int64]bool, len(zones))
		zoneSlugByID = make(map[int64]string, len(zones))
		for i := range zones {
			z := &zones[i]
			zoneBySlug[strings.ToLower(strings.TrimSpace(z.Slug))] = z
			zoneSlugByID[z.ID] = z.Slug
			if z.IsCentre {
				zoneIsCentre[z.ID] = true
			}
		}

		// Validate explicit administrative zone pin upfront (reject missing or centre zones).
		pinnedSlug := strings.ToLower(strings.TrimSpace(opts.PinnedZoneSlug))
		pinnedZoneID := int64(0)
		if pinnedSlug != "" {
			pz, ok := zoneBySlug[pinnedSlug]
			if !ok || pz.IsCentre {
				return nil, ErrEdgeZoneUnresolved
			}
			pinnedZoneID = pz.ID
		}

		// 1. Pinned landing node MUST ALWAYS be verified first and ALWAYS fail closed
		//    (never auto-switched across landing nodes / exit IPs).
		ln, lErr := s.zones.GetNode(ctx, rec.LandingNodeID)
		if lErr != nil {
			if errors.Is(lErr, ErrEdgeZoneNotFound) {
				return nil, ErrEdgeLeaseRevoked
			}
			return nil, fmt.Errorf("verify lease landing node %d: %w", rec.LandingNodeID, lErr)
		}
		if ln == nil {
			return nil, ErrEdgeLeaseRevoked
		}
		if !isEligibleLandingNode(ln) {
			return nil, fmt.Errorf("%w: landing node %s no longer has landing/compat role", ErrEdgeLeaseRevoked, ln.Name)
		}
		if ln.Status != EdgeNodeStatusActive {
			return nil, fmt.Errorf("%w: landing node %s is not active", ErrNoRouteAvailable, ln.Name)
		}
		if !s.isNodeHeartbeatFresh(ln, now) {
			return nil, staleEdgeNodeError(ln, now, s.HeartbeatFreshTTL())
		}
		landingNode = ln

		// 2. Enforce landing connect-mode compatibility (e.g., direct <-> reverse_tunnel switch
		//    always revokes the obsolete lease instead of silently changing landing transport mode).
		recIsReverse := len(rec.RouteChain) >= 2 && rec.RouteChain[len(rec.RouteChain)-1].LinkClass == LinkClassReverseTunnel
		landingIsReverse := landingNode.ConnectMode == ConnectModeReverseTunnel
		if recIsReverse != landingIsReverse {
			return nil, ErrEdgeLeaseRevoked
		}
		if landingIsReverse && len(rec.RouteChain) < 2 {
			return nil, ErrEdgeLeaseRevoked
		}

		liveTunnels := s.liveTunnelsSnapshot(nil)

		// 3. Evaluate current pre-landing ingress node; if stale, inactive, ineligible, outside
		//    the admin-pinned zone, excluded, or unroutable to the pinned landing node, seamlessly
		//    fail over pre-landing hops ONLY.
		if rec.IngressNodeID > 0 {
			var inNode *EdgeNode
			if rec.IngressNodeID == rec.LandingNodeID {
				inNode = landingNode
			} else {
				var iErr error
				inNode, iErr = s.zones.GetNode(ctx, rec.IngressNodeID)
				if iErr != nil {
					if errors.Is(iErr, ErrEdgeZoneNotFound) {
						return nil, ErrEdgeLeaseRevoked
					}
					return nil, fmt.Errorf("verify lease ingress node %d: %w", rec.IngressNodeID, iErr)
				}
				if inNode == nil {
					return nil, ErrEdgeLeaseRevoked
				}
			}

			inNodeEligible := inNode.Status == EdgeNodeStatusActive &&
				s.isNodeHeartbeatFresh(inNode, now) &&
				isZoneClientEntry(*inNode) &&
				!zoneIsCentre[inNode.ZoneID] &&
				(pinnedZoneID == 0 || inNode.ZoneID == pinnedZoneID)
			inNodeExcluded := excludedIngress[inNode.ID]

			var currentErr error
			if inNode.Status != EdgeNodeStatusActive {
				currentErr = fmt.Errorf("%w: ingress node %s is not active", ErrNoRouteAvailable, inNode.Name)
			} else if !s.isNodeHeartbeatFresh(inNode, now) {
				currentErr = staleEdgeNodeError(inNode, now, s.HeartbeatFreshTTL())
			} else if !isZoneClientEntry(*inNode) || zoneIsCentre[inNode.ZoneID] {
				currentErr = fmt.Errorf("%w: ingress node %s is no longer an eligible public entry", ErrNoRouteAvailable, inNode.Name)
			} else if pinnedZoneID > 0 && inNode.ZoneID != pinnedZoneID {
				currentErr = fmt.Errorf("%w: ingress node %s is outside pinned zone %s", ErrNoRouteAvailable, inNode.Name, pinnedSlug)
			}

			if inNodeEligible && !inNodeExcluded {
				if landingIsReverse {
					resolved, _, rErr := s.zones.ResolveLogicalRoute(ctx, inNode.ID, landingNode.ID, liveTunnels)
					if rErr == nil &&
						len(resolved) >= 2 &&
						isAllowedLogicalRouteChain(resolved) &&
						resolved[len(resolved)-1].NodeID == landingNode.ID &&
						resolved[len(resolved)-1].LinkClass == LinkClassReverseTunnel {
						ingressNode = inNode
						if !routeChainsEqual(resolved, rec.RouteChain) {
							nextRouteChain = resolved
							routeChanged = true
							zoneSource = "renew_route_failover"
						}
					} else if rErr != nil &&
						!errors.Is(rErr, ErrEdgeNodeStale) &&
						!errors.Is(rErr, ErrNoRouteAvailable) &&
						!errors.Is(rErr, ErrEdgeZoneNotFound) &&
						!errors.Is(rErr, ErrEdgeZoneInvalid) {
						return nil, fmt.Errorf("revalidate lease route: %w", rErr)
					} else if rErr != nil {
						currentErr = rErr
					} else {
						currentErr = ErrEdgeLeaseRevoked
					}
				} else {
					ingressNode = inNode
				}
			}

			// Automatic pre-landing ingress/hub failover while keeping landingNode.ID strictly pinned.
			if ingressNode == nil {
				failoverExcluded := make(map[int64]bool, len(excludedIngress)+1)
				for id := range excludedIngress {
					failoverExcluded[id] = true
				}
				if !inNodeEligible || currentErr != nil {
					failoverExcluded[inNode.ID] = true
				}

				prefZoneID := int64(0)
				currentZoneID := int64(0)
				if inNode.ZoneID > 0 && !zoneIsCentre[inNode.ZoneID] {
					currentZoneID = inNode.ZoneID
				}
				if pinnedZoneID > 0 {
					prefZoneID = pinnedZoneID
				} else if prefSlug := strings.ToLower(strings.TrimSpace(opts.PreferredZoneSlug)); prefSlug != "" {
					if pz, ok := zoneBySlug[prefSlug]; ok && !pz.IsCentre {
						prefZoneID = pz.ID
					}
				}

				var (
					altIngress *EdgeNode
					altHops    []edgeproto.RouteHop
					altErr     error
				)
				// Tier 1: pinned zone (strict) or explicit non-centre preferred zone.
				if prefZoneID > 0 {
					altIngress, altHops, _, altErr = s.zones.SelectBestIngressAndRouteExcluding(
						ctx, prefZoneID, landingNode.ID, liveTunnels, opts.EntryRTTMs, failoverExcluded,
					)
					if altErr != nil &&
						!errors.Is(altErr, ErrNoRouteAvailable) &&
						!errors.Is(altErr, ErrEdgeNodeStale) {
						return nil, fmt.Errorf("select replacement ingress in zone %d: %w", prefZoneID, altErr)
					}
				}
				// Tier 2 (unpinned): current non-centre zone when distinct from preferred zone.
				if altIngress == nil && pinnedZoneID == 0 && currentZoneID > 0 && currentZoneID != prefZoneID {
					czIngress, czHops, _, czErr := s.zones.SelectBestIngressAndRouteExcluding(
						ctx, currentZoneID, landingNode.ID, liveTunnels, opts.EntryRTTMs, failoverExcluded,
					)
					if czErr != nil &&
						!errors.Is(czErr, ErrNoRouteAvailable) &&
						!errors.Is(czErr, ErrEdgeNodeStale) {
						return nil, fmt.Errorf("select replacement ingress in current zone %d: %w", currentZoneID, czErr)
					}
					if czErr == nil && czIngress != nil {
						altIngress = czIngress
						altHops = czHops
						altErr = nil
					} else if altErr == nil {
						altErr = czErr
					}
				}
				// Tier 3 (unpinned): global non-centre fallback (centre_isvoro never eligible).
				if altIngress == nil && pinnedZoneID == 0 {
					fbIngress, fbHops, _, fbErr := s.zones.SelectBestNonCentreIngressAndRouteExcluding(
						ctx, landingNode.ID, liveTunnels, opts.EntryRTTMs, failoverExcluded,
					)
					if fbErr != nil &&
						!errors.Is(fbErr, ErrNoRouteAvailable) &&
						!errors.Is(fbErr, ErrEdgeNodeStale) {
						return nil, fmt.Errorf("select fallback non-centre ingress: %w", fbErr)
					}
					if fbErr == nil && fbIngress != nil {
						altIngress = fbIngress
						altHops = fbHops
						altErr = nil
					} else if altErr == nil {
						altErr = fbErr
					}
				}

				// Require exact agreement on pinned landingNode.ID, transport mode (direct vs
				// reverse_tunnel), non-centre zone, and admin pin before accepting replacement.
				altLastIsReverse := len(altHops) >= 2 && altHops[len(altHops)-1].LinkClass == LinkClassReverseTunnel
				validAlt := altIngress != nil &&
					len(altHops) >= 1 &&
					isAllowedLogicalRouteChain(altHops) &&
					altHops[len(altHops)-1].NodeID == landingNode.ID &&
					altLastIsReverse == landingIsReverse &&
					!zoneIsCentre[altIngress.ZoneID] &&
					(pinnedZoneID == 0 || altIngress.ZoneID == pinnedZoneID)

				if validAlt {
					ingressNode = altIngress
					nextIngressNodeID = altIngress.ID
					nextRouteChain = altHops
					routeChanged = true
					zoneSource = "renew_ingress_failover"
				} else if inNodeEligible && inNodeExcluded {
					// Caller suggested excluding current ingress, but zero healthy alternatives exist.
					// Always revalidate the complete retained route (including fresh landing state &
					// connect mode) before keeping inNode so a concurrent landing failure never slips through.
					resolved, _, rErr := s.zones.ResolveLogicalRoute(ctx, inNode.ID, landingNode.ID, liveTunnels)
					if rErr != nil {
						if !errors.Is(rErr, ErrEdgeNodeStale) &&
							!errors.Is(rErr, ErrNoRouteAvailable) &&
							!errors.Is(rErr, ErrEdgeZoneNotFound) &&
							!errors.Is(rErr, ErrEdgeZoneInvalid) {
							return nil, fmt.Errorf("revalidate retained lease route: %w", rErr)
						}
						if errors.Is(rErr, ErrEdgeNodeStale) {
							return nil, rErr
						}
						if landingIsReverse {
							return nil, ErrEdgeLeaseRevoked
						}
						return nil, rErr
					}
					resLastIsReverse := len(resolved) >= 2 && resolved[len(resolved)-1].LinkClass == LinkClassReverseTunnel
					if len(resolved) == 0 ||
						!isAllowedLogicalRouteChain(resolved) ||
						resolved[len(resolved)-1].NodeID != landingNode.ID ||
						resLastIsReverse != landingIsReverse {
						return nil, ErrEdgeLeaseRevoked
					}
					ingressNode = inNode
					if !routeChainsEqual(resolved, rec.RouteChain) {
						nextRouteChain = resolved
						routeChanged = true
						zoneSource = "renew_route_failover"
					}
				} else if landingIsReverse {
					if errors.Is(currentErr, ErrEdgeNodeStale) {
						return nil, currentErr
					}
					if errors.Is(altErr, ErrEdgeNodeStale) {
						return nil, altErr
					}
					return nil, ErrEdgeLeaseRevoked
				} else {
					if currentErr != nil {
						return nil, currentErr
					}
					if altErr != nil {
						return nil, altErr
					}
					return nil, ErrNoRouteAvailable
				}
			}
		}
	}

	revSeq, err := s.store.CurrentRevSeq(ctx)
	if err != nil {
		return nil, err
	}
	var updated *WorkSessionLeaseRecord
	if routeChanged {
		routeStore, ok := s.store.(edgeLeaseRouteRenewalStore)
		if !ok {
			return nil, fmt.Errorf("%w: lease store does not support atomic ingress route update", ErrNoRouteAvailable)
		}
		updated, err = routeStore.RenewLeaseRecordWithRoute(ctx, leaseID, rec.LeaseEpoch, rec.IngressNodeID, rec.LandingNodeID, nextExpiry, revSeq, nextIngressNodeID, nextRouteChain)
	} else if casStore, ok := s.store.(edgeLeaseRouteRenewalStore); ok {
		updated, err = casStore.RenewLeaseRecordWithExpectedEpoch(ctx, leaseID, rec.LeaseEpoch, rec.IngressNodeID, rec.LandingNodeID, nextExpiry, revSeq)
	} else {
		updated, err = s.store.RenewLeaseRecord(ctx, leaseID, nextExpiry, revSeq)
	}
	if err != nil {
		return nil, err
	}
	tok, err := s.signRecord(*updated, now)
	if err != nil {
		return nil, err
	}
	// Guarantee response metadata strictly reflects the committed DB record (even if a concurrent
	// renewal switched ingress_node_id between GetLease and RenewLeaseRecord).
	if s.zones != nil {
		if updated.LandingNodeID > 0 && (landingNode == nil || landingNode.ID != updated.LandingNodeID) {
			ln, lErr := s.zones.GetNode(ctx, updated.LandingNodeID)
			if lErr != nil {
				return nil, fmt.Errorf("load committed landing node %d: %w", updated.LandingNodeID, lErr)
			}
			landingNode = ln
		}
		if updated.IngressNodeID > 0 && (ingressNode == nil || ingressNode.ID != updated.IngressNodeID) {
			in, iErr := s.zones.GetNode(ctx, updated.IngressNodeID)
			if iErr != nil {
				return nil, fmt.Errorf("load committed ingress node %d: %w", updated.IngressNodeID, iErr)
			}
			ingressNode = in
		}
	}
	zoneSlug := ""
	if ingressNode != nil && ingressNode.ZoneID > 0 && zoneSlugByID != nil {
		zoneSlug = zoneSlugByID[ingressNode.ZoneID]
	}
	return buildMintedLeaseResponse(*updated, tok, zoneSlug, zoneSource, ingressNode, landingNode), nil
}

// GetLeaseRecord returns the persisted lease record by leaseID.
func (s *BerthEdgeLeaseService) GetLeaseRecord(ctx context.Context, leaseID string) (*WorkSessionLeaseRecord, error) {
	if s == nil || s.store == nil || strings.TrimSpace(leaseID) == "" {
		return nil, ErrEdgeLeaseNotFound
	}
	return s.store.GetLease(ctx, leaseID)
}

// RevokeLease revokes leaseID and immediately bumps monotonic rev_seq.
func (s *BerthEdgeLeaseService) RevokeLease(ctx context.Context, userID int64, isAdmin bool, leaseID string) (int64, error) {
	return s.RevokeLeaseWithKey(ctx, userID, 0, isAdmin, leaseID)
}

// RevokeLeaseWithKey revokes leaseID while preventing sibling API keys from
// revoking another API key's lease.
func (s *BerthEdgeLeaseService) RevokeLeaseWithKey(ctx context.Context, userID, callerAPIKeyID int64, isAdmin bool, leaseID string) (int64, error) {
	rec, err := s.store.GetLease(ctx, leaseID)
	if err != nil {
		return 0, err
	}
	if !isAdmin && rec.UserID != userID {
		return 0, ErrEdgeLeaseForbidden
	}
	if !isAdmin && callerAPIKeyID > 0 && rec.APIKeyID > 0 && callerAPIKeyID != rec.APIKeyID {
		return 0, ErrEdgeLeaseForbidden
	}
	return s.store.RevokeLeaseRecord(ctx, leaseID, time.Now())
}

func (s *BerthEdgeLeaseService) recordLocalCageMinEpoch(cageID, minEpoch int64) {
	if s == nil || cageID <= 0 || minEpoch <= 0 {
		return
	}
	s.mu.Lock()
	if cur := s.cageMinEpochs[cageID]; minEpoch > cur {
		s.cageMinEpochs[cageID] = minEpoch
	}
	s.mu.Unlock()
}

// BumpCageMinEpoch raises the minimum authorized cage epoch for cageID and bumps rev_seq.
func (s *BerthEdgeLeaseService) BumpCageMinEpoch(ctx context.Context, cageID, minEpoch int64) (int64, error) {
	if cageID <= 0 || minEpoch <= 0 {
		return 0, ErrEdgeLeaseInvalid
	}
	if durable, ok := s.store.(edgeLeaseDurableRevocationStore); ok {
		seq, err := durable.PersistCageMinEpoch(ctx, cageID, minEpoch)
		if err != nil {
			return 0, err
		}
		if _, hasConsistent := s.store.(edgeLeaseConsistentSnapshotReader); !hasConsistent {
			s.recordLocalCageMinEpoch(cageID, minEpoch)
		}
		return seq, nil
	}
	s.recordLocalCageMinEpoch(cageID, minEpoch)
	return s.store.BumpRevSeq(ctx)
}

// RevokeAPIKey marks an API key revoked in Edge revocation snapshots and bumps rev_seq.
func (s *BerthEdgeLeaseService) RevokeAPIKey(ctx context.Context, apiKeyID int64) (int64, error) {
	if apiKeyID <= 0 {
		return 0, ErrEdgeLeaseInvalid
	}
	if durable, ok := s.store.(edgeLeaseDurableRevocationStore); ok {
		seq, err := durable.PersistRevokedAPIKey(ctx, apiKeyID, "revoked")
		if err != nil {
			return 0, err
		}
		if _, hasConsistent := s.store.(edgeLeaseConsistentSnapshotReader); !hasConsistent {
			s.mu.Lock()
			s.revokedAPIKeys[apiKeyID] = struct{}{}
			s.mu.Unlock()
		}
		return seq, nil
	}
	s.mu.Lock()
	s.revokedAPIKeys[apiKeyID] = struct{}{}
	s.mu.Unlock()
	return s.store.BumpRevSeq(ctx)
}

type consistentRevocationSnapshotData struct {
	revSeq           int64
	revokedLeases    []string
	revokedGrants    []int64
	cageMinEpochs    map[int64]int64
	revokedAPIKeyIDs []int64
}

type edgeLeaseConsistentSnapshotReader interface {
	ReadConsistentRevocationSnapshotData(ctx context.Context, now time.Time) (*consistentRevocationSnapshotData, error)
}

// BuildRevocationSnapshot constructs and Ed25519-signs a fresh monotonic RevocationSnapshot.
func (s *BerthEdgeLeaseService) BuildRevocationSnapshot(ctx context.Context, now time.Time) (*edgeproto.RevocationSnapshot, error) {
	if now.IsZero() {
		now = time.Now()
	}
	if s.grants != nil {
		// Sweep due active grants BEFORE capturing the consistent snapshot view so idle
		// expired grants release reserved_bytes and bump rev_seq prior to snapshot read.
		_, _ = s.grants.SweepExpiredGrantsIfDue(ctx, now, 30*time.Second)
	}

	var (
		revSeq        int64
		revokedLeases []string
		revokedGrants []int64
		err           error
		usedTxReader  bool
	)
	revokedKeySet := make(map[int64]struct{})
	cageEpochs := make(map[int64]int64)

	if consistent, ok := s.store.(edgeLeaseConsistentSnapshotReader); ok {
		data, cErr := consistent.ReadConsistentRevocationSnapshotData(ctx, now)
		if cErr != nil {
			return nil, cErr
		}
		usedTxReader = true
		revSeq = data.revSeq
		revokedLeases = data.revokedLeases
		if s.grants != nil {
			revokedGrants = data.revokedGrants
		}
		for cid, ep := range data.cageMinEpochs {
			cageEpochs[cid] = ep
		}
		for _, kid := range data.revokedAPIKeyIDs {
			revokedKeySet[kid] = struct{}{}
		}
	} else {
		revSeq, err = s.store.CurrentRevSeq(ctx)
		if err != nil {
			return nil, err
		}
		revokedLeases, err = s.store.ListActiveRevokedLeaseIDs(ctx, now)
		if err != nil {
			return nil, err
		}
		if s.grants != nil {
			if latestSeq, seqErr := s.store.CurrentRevSeq(ctx); seqErr == nil && latestSeq > revSeq {
				revSeq = latestSeq
			}
			revokedGrants, err = s.grants.ListRevokedGrantIDs(ctx)
			if err != nil {
				return nil, err
			}
		}
		if durable, ok := s.store.(edgeLeaseDurableRevocationStore); ok {
			if dbEpochs, eErr := durable.ListPersistedCageMinEpochs(ctx); eErr == nil {
				for cid, ep := range dbEpochs {
					cageEpochs[cid] = ep
				}
			} else {
				return nil, eErr
			}
			if dbKeys, kErr := durable.ListPersistedRevokedAPIKeys(ctx); kErr == nil {
				for _, kid := range dbKeys {
					revokedKeySet[kid] = struct{}{}
				}
			} else {
				return nil, kErr
			}
		}
	}

	s.mu.RLock()
	snapshotTTL := s.snapshotTTL
	if !usedTxReader {
		// Only overlay in-process maps for non-transactional stores; SQL-backed stores
		// use the single REPEATABLE READ READ ONLY transaction exclusively so the signed
		// payload always matches rev_seq atomically.
		for k := range s.revokedAPIKeys {
			revokedKeySet[k] = struct{}{}
		}
		for cid, ep := range s.cageMinEpochs {
			if ep > cageEpochs[cid] {
				cageEpochs[cid] = ep
			}
		}
	}
	s.mu.RUnlock()

	revokedKeys := make([]int64, 0, len(revokedKeySet))
	for k := range revokedKeySet {
		revokedKeys = append(revokedKeys, k)
	}
	sort.Slice(revokedKeys, func(i, j int) bool { return revokedKeys[i] < revokedKeys[j] })

	snap := &edgeproto.RevocationSnapshot{
		Seq:              revSeq,
		IssuedAt:         now.Unix(),
		ValidUntil:       now.Add(snapshotTTL).Unix(),
		RevokedLeaseIDs:  revokedLeases,
		RevokedGrantIDs:  revokedGrants,
		RevokedAPIKeyIDs: revokedKeys,
		CageMinEpochs:    cageEpochs,
	}
	if err := edgeproto.SignRevocationSnapshot(s.privKey, s.keyID, snap); err != nil {
		return nil, err
	}
	return snap, nil
}

const edgeAccount403CooldownDuration = 30 * time.Minute

type edgeLeaseAccountCooldownWriter interface {
	SetAccountTempUnschedulable(ctx context.Context, accountID int64, until time.Time, reason string) error
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	end := maxBytes
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end]
}

func (s *BerthEdgeLeaseService) tryReserve403Switch(cur *WorkSessionLeaseRecord, platform string, now time.Time) (string, bool) {
	s.failover403Mu.Lock()
	defer s.failover403Mu.Unlock()

	// Bounded periodic GC of expired windows and lineage entries.
	if len(s.failover403Windows) > 4096 {
		for k, w := range s.failover403Windows {
			if !w.inFlight && !now.Before(w.windowExpires) {
				delete(s.failover403Windows, k)
			}
		}
	}
	if len(s.failover403Lineage) > 4096 {
		for k, e := range s.failover403Lineage {
			if !now.Before(e.expiresAt) {
				delete(s.failover403Lineage, k)
			}
		}
	}

	var lineageKey string
	if cur.WorkSessionID > 0 {
		lineageKey = fmt.Sprintf("ws:%d:u:%d:p:%s", cur.WorkSessionID, cur.UserID, strings.ToLower(platform))
	} else if entry, ok := s.failover403Lineage[cur.LeaseID]; ok && now.Before(entry.expiresAt) {
		lineageKey = entry.lineageKey
	} else {
		lineageKey = fmt.Sprintf("lease:%s", cur.LeaseID)
	}

	w := s.failover403Windows[lineageKey]
	if w == nil || (!w.inFlight && !now.Before(w.windowExpires)) {
		w = &failover403Window{windowExpires: now.Add(blastRadiusSessionWindow)}
		s.failover403Windows[lineageKey] = w
	}
	if w.inFlight || w.switchedCount >= MaxSwitchesForStatus(http.StatusForbidden) {
		return lineageKey, false
	}
	w.inFlight = true
	w.windowExpires = now.Add(blastRadiusSessionWindow)
	return lineageKey, true
}

func (s *BerthEdgeLeaseService) finish403Switch(
	lineageKey string,
	committedSwitch bool,
	pendingRebindFromAcctID int64,
	nextLeaseID string,
	now time.Time,
) {
	s.failover403Mu.Lock()
	defer s.failover403Mu.Unlock()

	if w := s.failover403Windows[lineageKey]; w != nil {
		w.inFlight = false
		if committedSwitch {
			w.switchedCount++
			w.pendingRebindFromAcctID = 0
			w.windowExpires = now.Add(blastRadiusSessionWindow)
		} else if pendingRebindFromAcctID > 0 {
			// Record pending rebind without consuming the switch budget until a replacement
			// lease on a different account is actually minted!
			w.pendingRebindFromAcctID = pendingRebindFromAcctID
			w.windowExpires = now.Add(blastRadiusSessionWindow)
		} else if w.switchedCount == 0 && w.pendingRebindFromAcctID == 0 {
			delete(s.failover403Windows, lineageKey)
		}
	}
	if committedSwitch && nextLeaseID != "" && strings.HasPrefix(lineageKey, "lease:") {
		s.failover403Lineage[nextLeaseID] = failover403LineageEntry{
			lineageKey: lineageKey,
			expiresAt:  now.Add(blastRadiusSessionWindow),
		}
	}
}

func (s *BerthEdgeLeaseService) recordPending403RebindCompletion(
	workSessionID, userID int64,
	platform string,
	newAccountID int64,
	now time.Time,
) {
	if workSessionID <= 0 || userID <= 0 || newAccountID <= 0 {
		return
	}
	key := fmt.Sprintf("ws:%d:u:%d:p:%s", workSessionID, userID, strings.ToLower(strings.TrimSpace(platform)))
	s.failover403Mu.Lock()
	defer s.failover403Mu.Unlock()
	w := s.failover403Windows[key]
	if w != nil && !w.inFlight && now.Before(w.windowExpires) && w.pendingRebindFromAcctID > 0 && w.pendingRebindFromAcctID != newAccountID {
		w.switchedCount++
		w.pendingRebindFromAcctID = 0
		w.windowExpires = now.Add(blastRadiusSessionWindow)
	}
}

// CoordinateFailover evaluates failover candidates after an upstream 429/529 or eligible
// account/subscription-level 403.
// Strictly matches exact (cohort_timezone, cohort_country_code) per Codex Blocker #7:
//   - If a healthy same-cohort candidate exists -> mints a new same-cohort signed lease
//     (re-verifying authoritative resolved cage cohort inside MintLease).
//   - Otherwise, if a healthy cross-cohort candidate exists -> NEVER switches across cohorts;
//     returns Action="cage_rebind_required" with recommended target cohort offer (HTTP 409).
//   - For account-level 403: verifies structured JSON payload, atomically reserves and counts
//     actual switches (max 1 per session/lease lineage within 5m), persists cooldown atomically
//     via accounts.temp_unschedulable_until (+30m) + scheduler_outbox, and returns
//     Action="no_candidate" (HTTP 200) if no fallback exists so Edge returns the exact 403 verbatim.
func (s *BerthEdgeLeaseService) CoordinateFailover(ctx context.Context, req EdgeFailoverRequest) (*EdgeFailoverResponse, error) {
	cur, err := s.store.GetLease(ctx, req.LeaseID)
	if err != nil {
		return nil, err
	}
	if cur.RevokedAt != nil {
		return nil, ErrEdgeLeaseRevoked
	}
	now := s.now()
	if !cur.ExpiresAt.IsZero() && !now.Before(cur.ExpiresAt) {
		return nil, ErrEdgeLeaseRevoked
	}
	if req.CallerNodeID > 0 {
		callerAuthorized := cur.IngressNodeID == req.CallerNodeID || cur.LandingNodeID == req.CallerNodeID
		if !callerAuthorized {
			for _, hop := range cur.RouteChain {
				if hop.NodeID == req.CallerNodeID {
					callerAuthorized = true
					break
				}
			}
		}
		if !callerAuthorized {
			return nil, ErrEdgeLeaseForbidden
		}
	}
	failedAccountID := req.FailedAccountID
	if failedAccountID <= 0 {
		failedAccountID = cur.AccountID
	} else if cur.AccountID > 0 && failedAccountID != cur.AccountID {
		return nil, ErrEdgeLeaseForbidden
	}

	platform := strings.TrimSpace(cur.Platform)
	if platform == "" && cur.AccountID > 0 {
		if platResolver, ok := s.store.(edgeLeaseAccountPlatformResolver); ok {
			if p, pErr := platResolver.ResolveAccountPlatform(ctx, cur.AccountID); pErr == nil {
				platform = strings.TrimSpace(p)
			}
		}
	}

	isAccount403 := req.StatusCode == http.StatusForbidden
	var (
		lineageKey              string
		reserved403             bool
		committed403            bool
		pendingRebindFromAcctID int64
		switchedLeaseID         string
	)
	if isAccount403 {
		if !IsAccountLevel403ForFailover([]byte(req.ErrorBody)) {
			return &EdgeFailoverResponse{
				Action:  "not_eligible",
				Code:    "not_eligible",
				Message: "Upstream 403 is not an eligible account/subscription-level failover error",
			}, nil
		}
		var allowed bool
		lineageKey, allowed = s.tryReserve403Switch(cur, platform, now)
		if !allowed {
			return &EdgeFailoverResponse{
				Action:  "blast_radius_capped",
				Code:    "blast_radius_403_cap",
				Message: "403 cross-account failover blast-radius cap reached for this session",
			}, nil
		}
		reserved403 = true
		defer func() {
			if reserved403 {
				s.finish403Switch(lineageKey, committed403, pendingRebindFromAcctID, switchedLeaseID, time.Now())
			}
		}()
		if failedAccountID > 0 {
			if cooldownWriter, ok := s.store.(edgeLeaseAccountCooldownWriter); ok {
				reasonSummary := strings.TrimSpace(req.ErrorReason)
				if reasonSummary == "" {
					if extracted, ok := extractStructured403ErrorText([]byte(req.ErrorBody)); ok {
						reasonSummary = extracted
					}
				}
				reasonSummary = truncateUTF8Bytes(reasonSummary, 220)
				if reasonSummary == "" {
					reasonSummary = "account_level_403"
				}
				cooldownReason := fmt.Sprintf("berth_edge_403_account_cooldown: %s", reasonSummary)
				if cdErr := cooldownWriter.SetAccountTempUnschedulable(
					ctx,
					failedAccountID,
					now.Add(edgeAccount403CooldownDuration),
					cooldownReason,
				); cdErr != nil {
					return nil, fmt.Errorf("persist account %d 403 cooldown: %w", failedAccountID, cdErr)
				}
			}
		}
	}

	var candidates []FailoverCandidate
	if foResolver, ok := s.store.(edgeLeaseFailoverCandidateResolver); ok {
		if platform == "" {
			return nil, ErrEdgeLeaseInvalid
		}
		resolved, rErr := foResolver.ListAuthorizedFailoverCandidates(
			ctx, cur.UserID, cur.APIKeyID, platform, failedAccountID,
		)
		if rErr != nil {
			return nil, rErr
		}
		candidates = resolved
	} else {
		// In-memory unit tests without SQL candidate store supply candidates explicitly.
		candidates = req.Candidates
	}

	callerIsAdmin := false
	if adminResolver, ok := s.store.(edgeLeaseUserAdminResolver); ok && cur.UserID > 0 {
		if isAdm, aErr := adminResolver.IsUserAdmin(ctx, cur.UserID); aErr == nil {
			callerIsAdmin = isAdm
		}
	}

	cageResolver, hasCageResolver := s.store.(edgeLeaseAccountCageResolver)
	var crossCohortOffer *CageRebindOffer
	var staleFailoverErr error
	var sawNonStaleFailure bool
	var unexpectedMintErr error
	recordCrossCohort := func(cand FailoverCandidate) {
		if crossCohortOffer != nil {
			return
		}
		var offerTZ, offerCC, offerLocale string
		if s.zones != nil && cand.LandingNodeID > 0 {
			node, nErr := s.zones.GetNode(ctx, cand.LandingNodeID)
			if nErr != nil {
				sawNonStaleFailure = true
				if !errors.Is(nErr, ErrEdgeZoneNotFound) && unexpectedMintErr == nil {
					unexpectedMintErr = nErr
				}
				return
			}
			if node == nil || node.Status != EdgeNodeStatusActive {
				sawNonStaleFailure = true
				return
			}
			if !s.isNodeHeartbeatFresh(node, now) {
				if staleFailoverErr == nil {
					staleFailoverErr = staleEdgeNodeError(node, now, s.HeartbeatFreshTTL())
				}
				return
			}
			offerTZ = strings.TrimSpace(node.ExitTimezone)
			offerCC = strings.TrimSpace(node.ExitCountryCode)
			offerLocale = strings.TrimSpace(node.ExitLocale)
		}
		if hasCageResolver {
			_, _, gateState, dbTZ, dbCC, dbLocale, found, cErr := cageResolver.ResolveAccountCageState(ctx, cand.AccountID)
			if cErr != nil {
				sawNonStaleFailure = true
				if !errors.Is(cErr, sql.ErrNoRows) && unexpectedMintErr == nil {
					unexpectedMintErr = fmt.Errorf("resolve candidate account %d cage state: %w", cand.AccountID, cErr)
				}
				return
			}
			if found {
				if gateState == CageGateStateQuarantined || gateState == CageGateStateClosed {
					sawNonStaleFailure = true
					return
				}
				if strings.TrimSpace(dbTZ) != "" {
					offerTZ = strings.TrimSpace(dbTZ)
				}
				if strings.TrimSpace(dbCC) != "" {
					offerCC = strings.TrimSpace(dbCC)
				}
				if strings.TrimSpace(dbLocale) != "" {
					offerLocale = strings.TrimSpace(dbLocale)
				}
			}
		}
		if offerTZ == "" {
			offerTZ = strings.TrimSpace(cand.CohortTimezone)
		}
		if offerCC == "" {
			offerCC = strings.TrimSpace(cand.CohortCountryCode)
		}
		if offerLocale == "" {
			offerLocale = strings.TrimSpace(cand.CohortLocale)
		}
		crossCohortOffer = &CageRebindOffer{
			AccountID:         cand.AccountID,
			LandingNodeID:     cand.LandingNodeID,
			CohortTimezone:    offerTZ,
			CohortCountryCode: offerCC,
			CohortLocale:      offerLocale,
		}
	}

	for _, cand := range candidates {
		if cand.AccountID <= 0 || cand.AccountID == failedAccountID || cand.LandingNodeID <= 0 {
			continue
		}
		sameCohort := strings.EqualFold(strings.TrimSpace(cand.CohortTimezone), strings.TrimSpace(cur.CohortTimezone)) &&
			strings.EqualFold(strings.TrimSpace(cand.CohortCountryCode), strings.TrimSpace(cur.CohortCountryCode))
		if sameCohort {
			minted, mintErr := s.MintLease(ctx, MintLeaseInput{
				UserID:                    cur.UserID,
				APIKeyID:                  cur.APIKeyID,
				IsAdmin:                   callerIsAdmin,
				WorkSessionID:             cur.WorkSessionID,
				Platform:                  platform,
				AccountID:                 cand.AccountID,
				CageID:                    cand.CageID,
				CageEpoch:                 cand.CageEpoch,
				GrantID:                   cand.GrantID,
				LandingNodeID:             cand.LandingNodeID,
				RequiredIngressNodeID:     cur.IngressNodeID,
				RequiredCohortTimezone:    cur.CohortTimezone,
				RequiredCohortCountryCode: cur.CohortCountryCode,
			})
			if mintErr == nil {
				committed403 = true
				switchedLeaseID = minted.LeaseID
				return &EdgeFailoverResponse{
					Action: "switched",
					Lease:  minted,
				}, nil
			}
			if errors.Is(mintErr, ErrEdgeCageRebindRequired) {
				recordCrossCohort(cand)
			} else if errors.Is(mintErr, ErrEdgeNodeStale) {
				if staleFailoverErr == nil {
					staleFailoverErr = mintErr
				}
			} else {
				sawNonStaleFailure = true
				if unexpectedMintErr == nil &&
					!errors.Is(mintErr, ErrEdgeLeaseForbidden) &&
					!errors.Is(mintErr, ErrLandingGrantForbidden) &&
					!errors.Is(mintErr, ErrLandingGrantInactive) &&
					!errors.Is(mintErr, ErrLandingGrantExpired) &&
					!errors.Is(mintErr, ErrNoRouteAvailable) &&
					!errors.Is(mintErr, ErrEdgeLeaseInvalid) &&
					!errors.Is(mintErr, ErrEdgeZoneNotFound) {
					unexpectedMintErr = mintErr
				}
			}
			continue
		}
		recordCrossCohort(cand)
	}

	if crossCohortOffer == nil && unexpectedMintErr != nil {
		return nil, unexpectedMintErr
	}

	// If SQL filtered out every authorized failover candidate, distinguish an all-stale
	// candidate pool (503 EDGE_NODE_STALE) from truly having zero alternative accounts.
	if len(candidates) == 0 && crossCohortOffer == nil && staleFailoverErr == nil && !sawNonStaleFailure {
		if staleDetector, ok := s.store.(edgeLeaseStaleFailoverDetector); ok && platform != "" {
			staleNode, dErr := staleDetector.FindStaleAuthorizedFailoverNode(
				ctx, cur.UserID, cur.APIKeyID, platform, failedAccountID,
			)
			if dErr != nil {
				return nil, dErr
			}
			if staleNode != nil {
				staleFailoverErr = staleEdgeNodeError(staleNode, now, s.HeartbeatFreshTTL())
			}
		}
	}

	if crossCohortOffer == nil && staleFailoverErr != nil && !sawNonStaleFailure {
		return nil, staleFailoverErr
	}

	if isAccount403 && crossCohortOffer == nil {
		return &EdgeFailoverResponse{
			Action:  "no_candidate",
			Code:    "no_candidate",
			Message: "No healthy fallback accounts remain after account-level 403",
		}, nil
	}

	if isAccount403 && crossCohortOffer != nil {
		pendingRebindFromAcctID = failedAccountID
	}

	return &EdgeFailoverResponse{
		Action:            "cage_rebind_required",
		Code:              "cage_rebind_required",
		Message:           fmt.Sprintf("No healthy accounts remain in cohort %s/%s; cage rebind required", cur.CohortCountryCode, cur.CohortTimezone),
		RecommendedCohort: crossCohortOffer,
	}, nil
}

type edgeLeaseAccountPlatformResolver interface {
	ResolveAccountPlatform(ctx context.Context, accountID int64) (string, error)
}

type edgeLeaseUserAdminResolver interface {
	IsUserAdmin(ctx context.Context, userID int64) (bool, error)
}

func isEligibleLandingNode(n *EdgeNode) bool {
	return n != nil && (n.HasRole(EdgeRoleLanding) || n.HasRole(EdgeRoleCompat))
}

// IngestUsageOutbox idempotently commits a batch of Landing usage receipts and returns ACKed receipt IDs.
func (s *BerthEdgeLeaseService) IngestUsageOutbox(ctx context.Context, nodeID int64, receipts []edgeproto.UsageReceipt) ([]string, error) {
	acked, _, err := s.IngestUsageOutboxDetailed(ctx, nodeID, receipts)
	return acked, err
}

// IngestUsageOutboxDetailed processes every receipt in the batch so one permanently
// malformed or unauthorized receipt never head-of-line blocks subsequent valid receipts.
// Returns:
//   - acked: receipt IDs durably committed (or permanently orphaned-grant ACKed)
//   - rejected: receipt IDs permanently rejected (malformed or cross-node forbidden)
//   - err: first per-receipt error encountered (if any)
func (s *BerthEdgeLeaseService) IngestUsageOutboxDetailed(ctx context.Context, nodeID int64, receipts []edgeproto.UsageReceipt) ([]string, []string, error) {
	acked := make([]string, 0, len(receipts))
	rejected := make([]string, 0)
	anyCommitted := false
	var firstErr error
	recordErr := func(err error) {
		if firstErr == nil && err != nil {
			firstErr = err
		}
	}

	for _, r := range receipts {
		if ctx.Err() != nil {
			recordErr(ctx.Err())
			break
		}
		if r.ReceiptID == "" {
			continue
		}
		if r.NodeID == 0 {
			r.NodeID = nodeID
		}
		if r.NodeID != nodeID {
			recordErr(ErrEdgeLeaseForbidden)
			rejected = append(rejected, r.ReceiptID)
			continue
		}
		// Enforce the EXACT validation parity with CommitGrantUsageReceipt (trimmed ReceiptID,
		// RequestCount >= 0 && <= MaxInt32, int32 bounds, non-negative IDs/tokens/bytes, no byte
		// overflow) AND grant ownership BEFORE any telemetry or billing side effects!
		if err := validateUsageReceipt(r); err != nil {
			recordErr(err)
			rejected = append(rejected, r.ReceiptID)
			continue
		}
		// Normalize lease ID & event timestamp ONCE so telemetry, settlement, and billing
		// share the exact canonical trimmed lease_id and pinned event timestamp, while
		// preserving the exact ReceiptID string for OutboxWAL ACK & SQL key compatibility!
		r.LeaseID = strings.TrimSpace(r.LeaseID)
		if r.CreatedAtUnix == 0 {
			r.CreatedAtUnix = time.Now().UTC().Unix()
		}
		if r.GrantID > 0 && s.grants != nil {
			grant, gErr := s.grants.GetGrant(ctx, r.GrantID)
			if gErr != nil {
				if errors.Is(gErr, ErrLandingGrantNotFound) {
					// Deleted/orphaned grant is a permanent failure: ACK so the Edge OutboxWAL
					// never head-of-line blocks subsequent valid receipts forever, with ZERO debit.
					acked = append(acked, r.ReceiptID)
					continue
				}
				recordErr(gErr)
				continue
			}
			if grant == nil || grant.NodeID != r.NodeID {
				recordErr(ErrLandingGrantForbidden)
				rejected = append(rejected, r.ReceiptID)
				continue
			}
		}
		eventAt := s.prepareEdgeReceiptTelemetry(ctx, &r)
		grantSettled := false
		var settledRes *GrantUsageCommitResult
		if r.GrantID > 0 && s.grants != nil {
			res, err := s.grants.CommitGrantUsageReceipt(ctx, r)
			if err != nil {
				if errors.Is(err, ErrLandingGrantNotFound) {
					// Raced grant deletion before commit: ACK without wedging WAL, with ZERO debit.
					acked = append(acked, r.ReceiptID)
					continue
				}
				recordErr(err)
				if errors.Is(err, ErrLandingGrantInvalid) || errors.Is(err, ErrLandingGrantForbidden) {
					rejected = append(rejected, r.ReceiptID)
				}
				continue
			}
			grantSettled = true
			settledRes = res
			if res != nil && !res.Duplicate {
				anyCommitted = true
			}
		} else {
			anyCommitted = true
		}
		// Execute marketplace buyer balance / quota debit STRICTLY AFTER successful grant
		// settlement (NEVER reachable for GrantID == 0 or s.grants == nil!). BOTH fresh AND
		// duplicate replays bill strictly from the canonical settled receipt returned by
		// CommitGrantUsageReceipt so fresh and replay NEVER disagree on lease/cost/time,
		// and NEVER ACK the receipt if the debit transaction fails!
		if grantSettled {
			billingReceipt := r
			billingEventAt := eventAt
			if settledRes != nil {
				billingReceipt.GrantID = settledRes.GrantID
				if settledRes.SettledNodeID > 0 {
					billingReceipt.NodeID = settledRes.SettledNodeID
				}
				billingReceipt.LeaseID = settledRes.SettledLeaseID
				billingReceipt.AccountID = settledRes.SettledAccountID
				billingReceipt.TotalCost = settledRes.SettledTotalCost
				billingReceipt.StatusCode = settledRes.SettledStatusCode
				if !settledRes.SettledCreatedAt.IsZero() {
					billingEventAt = settledRes.SettledCreatedAt
				}
			}
			if err := s.applyEdgeMarketplaceOrderDebit(ctx, &billingReceipt, billingEventAt); err != nil {
				recordErr(err)
				continue
			}
		}
		acked = append(acked, r.ReceiptID)
	}
	if anyCommitted || len(acked) > 0 {
		s.notifyUsageIngested()
	}
	return acked, rejected, firstErr
}

const (
	maxPendingOAuthTasksPerNode = 128
	maxClaimOAuthTaskBatch      = 8
	oauthTaskRetentionTTL       = 2 * time.Minute
)

func (s *BerthEdgeLeaseService) reapExpiredOAuthTasksLocked(now time.Time) {
	for id, t := range s.oauthTaskIndex {
		if t == nil {
			delete(s.oauthTaskIndex, id)
			continue
		}
		expired := false
		switch t.Status {
		case "completed", "failed":
			ref := t.CompletedAt
			if ref.IsZero() {
				ref = t.CreatedAt
			}
			expired = now.Sub(ref) > oauthTaskRetentionTTL
		case "claimed":
			ref := t.ClaimedAt
			if ref.IsZero() {
				ref = t.CreatedAt
			}
			expired = now.Sub(ref) > oauthTaskRetentionTTL
		default:
			expired = now.Sub(t.CreatedAt) > oauthTaskRetentionTTL
		}
		if expired {
			t.Headers = nil
			t.BodyBase64 = ""
			t.RespHeaders = nil
			t.RespBody = ""
			t.RespBodyBase64 = ""
			if ch, ok := s.oauthWaiters[id]; ok {
				close(ch)
				delete(s.oauthWaiters, id)
			}
			delete(s.oauthTaskIndex, id)
		}
	}
	for nid, list := range s.oauthTasksByNode {
		kept := list[:0]
		for _, t := range list {
			if t != nil && t.Status == "pending" && s.oauthTaskIndex[t.TaskID] == t {
				kept = append(kept, t)
			}
		}
		if len(kept) == 0 {
			delete(s.oauthTasksByNode, nid)
		} else {
			s.oauthTasksByNode[nid] = kept
		}
	}
}

func cloneEdgeOAuthTask(t *EdgeOAuthTask) EdgeOAuthTask {
	if t == nil {
		return EdgeOAuthTask{}
	}
	cp := *t
	if len(t.HeaderOrder) > 0 {
		cp.HeaderOrder = make([]string, len(t.HeaderOrder))
		copy(cp.HeaderOrder, t.HeaderOrder)
	}
	if len(t.Headers) > 0 {
		hdrCopy := make(map[string]string, len(t.Headers))
		for k, v := range t.Headers {
			hdrCopy[k] = v
		}
		cp.Headers = hdrCopy
	}
	if len(t.RespHeaders) > 0 {
		respHdrCopy := make(map[string][]string, len(t.RespHeaders))
		for k, vals := range t.RespHeaders {
			valCopy := make([]string, len(vals))
			copy(valCopy, vals)
			respHdrCopy[k] = valCopy
		}
		cp.RespHeaders = respHdrCopy
	}
	return cp
}

func purgeEdgeOAuthTaskSecretsLocked(t *EdgeOAuthTask) {
	if t == nil {
		return
	}
	t.Headers = nil
	t.BodyBase64 = ""
	t.RespHeaders = nil
	t.RespBody = ""
	t.RespBodyBase64 = ""
}

func (s *BerthEdgeLeaseService) removePendingOAuthTaskFromNodeLocked(nodeID int64, taskID string) {
	if list := s.oauthTasksByNode[nodeID]; len(list) > 0 {
		kept := list[:0]
		for _, item := range list {
			if item != nil && item.TaskID != taskID && item.Status == "pending" {
				kept = append(kept, item)
			}
		}
		if len(kept) == 0 {
			delete(s.oauthTasksByNode, nodeID)
		} else {
			s.oauthTasksByNode[nodeID] = kept
		}
	}
}

// EnqueueOAuthTask queues an upstream OAuth/refresh/probe task for execution strictly by nodeID.
func (s *BerthEdgeLeaseService) EnqueueOAuthTask(task EdgeOAuthTask) EdgeOAuthTask {
	if task.TaskID == "" {
		task.TaskID = uuid.NewString()
	}
	if task.Status == "" {
		task.Status = "pending"
	}
	now := time.Now()
	if task.CreatedAt.IsZero() {
		task.CreatedAt = now
	}
	cp := cloneEdgeOAuthTask(&task)
	s.mu.Lock()
	s.reapExpiredOAuthTasksLocked(now)
	if len(s.oauthTasksByNode[task.NodeID]) >= maxPendingOAuthTasksPerNode {
		cp.Status = "failed"
		cp.Error = "edge landing OAuth task queue full"
		cp.ErrorPhase = EdgeOAuthErrorPhasePreSend
		cp.CompletedAt = now
		s.mu.Unlock()
		return cp
	}
	s.oauthTasksByNode[task.NodeID] = append(s.oauthTasksByNode[task.NodeID], &cp)
	s.oauthTaskIndex[task.TaskID] = &cp
	if s.oauthWaiters == nil {
		s.oauthWaiters = make(map[string]chan struct{})
	}
	if _, exists := s.oauthWaiters[task.TaskID]; !exists {
		s.oauthWaiters[task.TaskID] = make(chan struct{})
	}
	ret := cloneEdgeOAuthTask(&cp) // Deep copy before releasing lock so concurrent completion cannot race.
	s.notifyNodeOAuthLocked(task.NodeID)
	s.mu.Unlock()
	return ret
}

// ListPendingOAuthTasks atomically claims up to a bounded batch of pending OAuth/refresh/probe
// tasks assigned to nodeID, removing them from the pending queue so a poller can NEVER execute
// the same single-use OAuth POST twice.
func (s *BerthEdgeLeaseService) ListPendingOAuthTasks(nodeID int64) []EdgeOAuthTask {
	return s.ListPendingOAuthTasksForNode(context.Background(), nodeID)
}

// ListPendingOAuthTasksForNode claims pending OAuth tasks for nodeID and re-verifies
// live account-to-node binding BEFORE releasing any secret-bearing task body so a
// mid-queue proxy rebind or revocation NEVER leaks secrets to a former Landing node.
func (s *BerthEdgeLeaseService) ListPendingOAuthTasksForNode(ctx context.Context, nodeID int64) []EdgeOAuthTask {
	return s.ListPendingOAuthTasksForNodeWithLimit(ctx, nodeID, maxClaimOAuthTaskBatch)
}

// ListPendingOAuthTasksForNodeWithLimit claims at most maxClaim pending OAuth tasks
// (clamped to [1, maxClaimOAuthTaskBatch]) so Edge never claims more tasks than its
// available execution worker slots.
func (s *BerthEdgeLeaseService) ListPendingOAuthTasksForNodeWithLimit(ctx context.Context, nodeID int64, maxClaim int) []EdgeOAuthTask {
	type claimVerifyTarget struct {
		task      *EdgeOAuthTask
		taskID    string
		accountID int64
		claimID   string
	}

	if maxClaim <= 0 || maxClaim > maxClaimOAuthTaskBatch {
		maxClaim = maxClaimOAuthTaskBatch
	}
	authVerifier, hasVerifier := s.store.(edgeLandingOAuthAuthVerifier)

	s.mu.Lock()
	now := time.Now()
	s.reapExpiredOAuthTasksLocked(now)
	list := s.oauthTasksByNode[nodeID]
	if len(list) == 0 {
		s.mu.Unlock()
		return []EdgeOAuthTask{}
	}
	out := make([]EdgeOAuthTask, 0, min(len(list), maxClaim))
	toVerify := make([]claimVerifyTarget, 0, min(len(list), maxClaim))
	remaining := make([]*EdgeOAuthTask, 0, len(list))
	claimedCount := 0
	for _, t := range list {
		if t == nil || t.Status != "pending" {
			continue
		}
		if claimedCount < maxClaim {
			t.ClaimID = uuid.NewString()
			claimedCount++
			if hasVerifier && t.AccountID > 0 {
				t.Status = "verifying"
				toVerify = append(toVerify, claimVerifyTarget{
					task:      t,
					taskID:    t.TaskID,
					accountID: t.AccountID,
					claimID:   t.ClaimID,
				})
			} else {
				t.Status = "claimed"
				t.ClaimedAt = now
				out = append(out, cloneEdgeOAuthTask(t))
			}
		} else {
			remaining = append(remaining, t)
		}
	}
	if len(remaining) == 0 {
		delete(s.oauthTasksByNode, nodeID)
	} else {
		s.oauthTasksByNode[nodeID] = remaining
	}
	s.mu.Unlock()

	for _, c := range toVerify {
		aErr := authVerifier.VerifyAccountEdgeLandingAuthorization(ctx, c.accountID, nodeID)
		s.mu.Lock()
		cur, ok := s.oauthTaskIndex[c.taskID]
		if !ok || cur != c.task || cur.Status != "verifying" || cur.ClaimID != c.claimID {
			// Task was concurrently cancelled, reaped, or otherwise moved out of "verifying" while verifying authorization.
			s.mu.Unlock()
			continue
		}
		if aErr != nil {
			cur.Status = "failed"
			cur.Error = fmt.Sprintf("landing node %d no longer authorized for account %d at claim time: %v", nodeID, c.accountID, aErr)
			cur.ErrorPhase = EdgeOAuthErrorPhasePreSend
			cur.Headers = nil
			cur.BodyBase64 = ""
			cur.CompletedAt = time.Now()
			if ch, exists := s.oauthWaiters[c.taskID]; exists {
				close(ch)
				delete(s.oauthWaiters, c.taskID)
			}
			s.mu.Unlock()
			continue
		}
		cur.Status = "claimed"
		cur.ClaimedAt = time.Now()
		out = append(out, cloneEdgeOAuthTask(cur))
		s.mu.Unlock()
	}
	return out
}

// CompleteOAuthTask records the Landing node's execution result for taskID (backward-compatible wrapper).
func (s *BerthEdgeLeaseService) CompleteOAuthTask(nodeID int64, taskID string, statusCode int, respBody, errMsg string) (*EdgeOAuthTask, error) {
	return s.CompleteOAuthTaskFull(nodeID, taskID, "", statusCode, respBody, "", nil, errMsg)
}

// CompleteOAuthTaskFull records the Landing node's execution result idempotently, binds completion
// to the claim token when present, and purges request secrets immediately.
func (s *BerthEdgeLeaseService) CompleteOAuthTaskFull(
	nodeID int64,
	taskID, claimID string,
	statusCode int,
	respBody, respBodyBase64 string,
	respHeaders map[string][]string,
	errMsg string,
) (*EdgeOAuthTask, error) {
	return s.CompleteOAuthTaskWithPhase(nodeID, taskID, claimID, statusCode, respBody, respBodyBase64, respHeaders, errMsg, "")
}

// CompleteOAuthTaskWithPhase records the Landing node's execution result along with its
// failure phase (`pre_send` vs `post_send`), binds completion to claimID when present,
// and purges request secrets immediately.
func (s *BerthEdgeLeaseService) CompleteOAuthTaskWithPhase(
	nodeID int64,
	taskID, claimID string,
	statusCode int,
	respBody, respBodyBase64 string,
	respHeaders map[string][]string,
	errMsg, errorPhase string,
) (*EdgeOAuthTask, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.oauthTaskIndex[taskID]
	if !ok || t == nil || t.NodeID != nodeID {
		if tomb, exists := s.oauthCompletedTombstones[taskID]; exists && tomb.nodeID == nodeID && time.Now().Before(tomb.expiresAt) {
			if tomb.claimID != "" && claimID != "" && tomb.claimID != claimID {
				return nil, ErrEdgeLeaseForbidden
			}
			return &EdgeOAuthTask{
				TaskID:            taskID,
				NodeID:            nodeID,
				ClaimID:           tomb.claimID,
				Status:            "completed",
				CompletionOutcome: tomb.outcome,
			}, nil
		}
		return nil, ErrEdgeLeaseNotFound
	}
	if t.ClaimID != "" && claimID != "" && t.ClaimID != claimID {
		return nil, ErrEdgeLeaseForbidden
	}
	if t.Status == "verifying" {
		return nil, ErrEdgeLeaseForbidden
	}
	// Terminal completion is strictly idempotent: never overwrite the first terminal result,
	// and explicitly distinguish duplicate retries from late arrivals after Central timeout!
	if t.Status == "completed" || t.Status == "failed" {
		cp := cloneEdgeOAuthTask(t)
		if t.Status == "failed" && errMsg == "" && statusCode > 0 {
			cp.CompletionOutcome = "expired_late"
		} else if t.Status == "failed" && t.StatusCode == 0 && statusCode == 0 && errMsg != "" && errMsg != t.Error {
			cp.CompletionOutcome = "expired_late"
		} else {
			cp.CompletionOutcome = "duplicate"
		}
		return &cp, nil
	}
	if errMsg != "" {
		t.Status = "failed"
		t.Error = errMsg
		switch strings.ToLower(strings.TrimSpace(errorPhase)) {
		case EdgeOAuthErrorPhasePreSend:
			t.ErrorPhase = EdgeOAuthErrorPhasePreSend
		case EdgeOAuthErrorPhasePostSend:
			t.ErrorPhase = EdgeOAuthErrorPhasePostSend
		default:
			t.ErrorPhase = ""
		}
	} else {
		t.Status = "completed"
		t.ErrorPhase = ""
	}
	t.CompletionOutcome = "accepted"
	t.StatusCode = statusCode
	t.RespBody = respBody
	t.RespBodyBase64 = respBodyBase64
	if len(respHeaders) > 0 {
		hdrCopy := make(map[string][]string, len(respHeaders))
		for k, vals := range respHeaders {
			cpVals := make([]string, len(vals))
			copy(cpVals, vals)
			hdrCopy[k] = cpVals
		}
		t.RespHeaders = hdrCopy
	}
	t.CompletedAt = time.Now()
	// Purge request secrets immediately once upstream execution completes.
	t.Headers = nil
	t.BodyBase64 = ""
	if ch, ok := s.oauthWaiters[taskID]; ok {
		close(ch)
		delete(s.oauthWaiters, taskID)
	}
	cp := cloneEdgeOAuthTask(t)
	return &cp, nil
}

func (s *BerthEdgeLeaseService) recordOAuthCompletionTombstoneLocked(taskID string, nodeID int64, claimID, outcome string) {
	if s.oauthCompletedTombstones == nil {
		s.oauthCompletedTombstones = make(map[string]oauthCompletionTombstone)
	}
	now := time.Now()
	if len(s.oauthCompletedTombstones) >= 1024 {
		for k, v := range s.oauthCompletedTombstones {
			if !now.Before(v.expiresAt) {
				delete(s.oauthCompletedTombstones, k)
			}
		}
		if len(s.oauthCompletedTombstones) >= 1024 {
			for k := range s.oauthCompletedTombstones {
				delete(s.oauthCompletedTombstones, k)
				if len(s.oauthCompletedTombstones) < 768 {
					break
				}
			}
		}
	}
	s.oauthCompletedTombstones[taskID] = oauthCompletionTombstone{
		nodeID:    nodeID,
		claimID:   claimID,
		outcome:   outcome,
		expiresAt: now.Add(10 * time.Minute),
	}
}

// ConsumeOAuthTask returns the completed task snapshot and immediately purges its payload
// and secrets from Central memory.
func (s *BerthEdgeLeaseService) ConsumeOAuthTask(taskID string) (EdgeOAuthTask, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.oauthTaskIndex[taskID]
	if !ok || t == nil {
		return EdgeOAuthTask{}, false
	}
	snap := cloneEdgeOAuthTask(t)
	s.recordOAuthCompletionTombstoneLocked(taskID, t.NodeID, t.ClaimID, "duplicate")
	purgeEdgeOAuthTaskSecretsLocked(t)
	delete(s.oauthTaskIndex, taskID)
	delete(s.oauthWaiters, taskID)
	return snap, true
}

// ResolveOrCancelOAuthTask atomically inspects taskID under s.mu.Lock():
//   - If already terminal ("completed" or "failed"): returns a full snapshot BEFORE
//     purging secrets and removes it from the active index (EdgeOAuthCancelAlreadyCompleted)
//     so an already-completed token refresh is NEVER discarded on timeout race.
//   - If still "pending" or "verifying": transitions to "failed" (pre_send), removes from the
//     node queue, and purges secrets (EdgeOAuthCancelProvenUnclaimed), because the task was
//     NEVER handed to any Edge node.
//   - If already "claimed" (or missing): transitions to "failed" and purges secrets
//     (EdgeOAuthCancelClaimedUnknown) so callers fail closed.
func (s *BerthEdgeLeaseService) ResolveOrCancelOAuthTask(nodeID int64, taskID, reason string) (EdgeOAuthTask, EdgeOAuthCancelOutcome) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.oauthTaskIndex[taskID]
	if !ok || t == nil {
		if ch, exists := s.oauthWaiters[taskID]; exists {
			close(ch)
			delete(s.oauthWaiters, taskID)
		}
		s.removePendingOAuthTaskFromNodeLocked(nodeID, taskID)
		return EdgeOAuthTask{}, EdgeOAuthCancelClaimedUnknown
	}

	switch t.Status {
	case "completed", "failed":
		snap := cloneEdgeOAuthTask(t)
		s.recordOAuthCompletionTombstoneLocked(taskID, t.NodeID, t.ClaimID, "duplicate")
		purgeEdgeOAuthTaskSecretsLocked(t)
		if ch, exists := s.oauthWaiters[taskID]; exists {
			close(ch)
			delete(s.oauthWaiters, taskID)
		}
		s.removePendingOAuthTaskFromNodeLocked(t.NodeID, taskID)
		if nodeID != t.NodeID {
			s.removePendingOAuthTaskFromNodeLocked(nodeID, taskID)
		}
		delete(s.oauthTaskIndex, taskID)
		return snap, EdgeOAuthCancelAlreadyCompleted

	case "pending", "verifying":
		t.Status = "failed"
		t.Error = reason
		t.ErrorPhase = EdgeOAuthErrorPhasePreSend
		t.CompletedAt = time.Now()
		purgeEdgeOAuthTaskSecretsLocked(t)
		if ch, exists := s.oauthWaiters[taskID]; exists {
			close(ch)
			delete(s.oauthWaiters, taskID)
		}
		s.removePendingOAuthTaskFromNodeLocked(t.NodeID, taskID)
		if nodeID != t.NodeID {
			s.removePendingOAuthTaskFromNodeLocked(nodeID, taskID)
		}
		return cloneEdgeOAuthTask(t), EdgeOAuthCancelProvenUnclaimed

	default:
		// "claimed" or any unexpected non-terminal state: fail closed.
		t.Status = "failed"
		t.Error = reason
		t.ErrorPhase = EdgeOAuthErrorPhasePostSend
		t.CompletedAt = time.Now()
		purgeEdgeOAuthTaskSecretsLocked(t)
		if ch, exists := s.oauthWaiters[taskID]; exists {
			close(ch)
			delete(s.oauthWaiters, taskID)
		}
		s.removePendingOAuthTaskFromNodeLocked(t.NodeID, taskID)
		if nodeID != t.NodeID {
			s.removePendingOAuthTaskFromNodeLocked(nodeID, taskID)
		}
		return cloneEdgeOAuthTask(t), EdgeOAuthCancelClaimedUnknown
	}
}

// CancelOAuthTask marks an expired/cancelled task as failed and purges its secrets from memory.
// Already-completed tasks are never wiped so a concurrent consumer can still commit them.
func (s *BerthEdgeLeaseService) CancelOAuthTask(nodeID int64, taskID, reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t, ok := s.oauthTaskIndex[taskID]; ok && t != nil {
		switch t.Status {
		case "pending", "verifying":
			t.Status = "failed"
			t.Error = reason
			t.ErrorPhase = EdgeOAuthErrorPhasePreSend
			t.CompletedAt = time.Now()
			purgeEdgeOAuthTaskSecretsLocked(t)
		case "claimed":
			t.Status = "failed"
			t.Error = reason
			t.ErrorPhase = EdgeOAuthErrorPhasePostSend
			t.CompletedAt = time.Now()
			purgeEdgeOAuthTaskSecretsLocked(t)
		case "completed", "failed":
			// Preserve terminal result so an in-flight consumer does not lose a completed refresh.
			return
		}
	}
	if ch, ok := s.oauthWaiters[taskID]; ok {
		close(ch)
		delete(s.oauthWaiters, taskID)
	}
	s.removePendingOAuthTaskFromNodeLocked(nodeID, taskID)
}

// ---------- PostgreSQL BerthEdgeLeaseStore ----------

type sqlEdgeLeaseStore struct {
	db                *sql.DB
	heartbeatFreshTTL func() time.Duration
	nowFn             func() time.Time
}

func (s *sqlEdgeLeaseStore) effectiveHeartbeatFreshTTL() time.Duration {
	if s != nil && s.heartbeatFreshTTL != nil {
		if d := s.heartbeatFreshTTL(); d > 0 {
			return d
		}
	}
	return DefaultEdgeNodeHeartbeatFreshTTL
}

func (s *sqlEdgeLeaseStore) now() time.Time {
	if s != nil && s.nowFn != nil {
		return s.nowFn()
	}
	return time.Now()
}

func (s *sqlEdgeLeaseStore) CurrentRevSeq(ctx context.Context) (int64, error) {
	var seq int64
	err := s.db.QueryRowContext(ctx, `SELECT rev_seq FROM berth_edge_revocation_state WHERE id = 1`).Scan(&seq)
	if errors.Is(err, sql.ErrNoRows) {
		return 1, nil
	}
	return seq, err
}

func (s *BerthEdgeLeaseService) RevokeLeasesForUserGroup(ctx context.Context, userID, groupID int64) (int, error) {
	if s == nil || userID <= 0 || groupID <= 0 {
		return 0, nil
	}
	authResolver, ok := s.store.(edgeLeaseAuthorizedAccountResolver)
	if !ok {
		return 0, nil
	}
	count, _, err := authResolver.RevokeUserGroupLeases(ctx, userID, groupID, time.Now())
	return count, err
}

// RevokeActiveEdgeLeasesForUserGroup revokes active Berth Edge leases belonging to
// userID on groupID via the globally registered BerthEdgeLeaseService (e.g. upon
// marketplace rental termination).
func RevokeActiveEdgeLeasesForUserGroup(ctx context.Context, userID, groupID int64) (int, error) {
	svc := getDefaultEdgeLeaseService()
	if svc == nil {
		return 0, nil
	}
	return svc.RevokeLeasesForUserGroup(ctx, userID, groupID)
}

func (s *sqlEdgeLeaseStore) ResolveAuthorizedAccountForLease(ctx context.Context, userID, apiKeyID int64, platform string, preferred []string) (int64, error) {
	keyGroupID, active, err := s.resolveActiveAPIKeyGroup(ctx, userID, apiKeyID)
	if err != nil {
		return 0, err
	}
	if !active {
		return 0, sql.ErrNoRows
	}
	prefs := normalizeAccountPreference(preferred)
	for _, tier := range []authorizedAccountTier{
		authorizedAccountTierHealthyLive,
		authorizedAccountTierCoolingLive,
		authorizedAccountTierStaleFallback,
	} {
		ids, lErr := s.listAuthorizedAccountsForTier(ctx, userID, keyGroupID, platform, prefs, tier, 1)
		if lErr != nil {
			return 0, lErr
		}
		if len(ids) > 0 {
			return ids[0], nil
		}
	}
	return 0, sql.ErrNoRows
}

func (s *sqlEdgeLeaseStore) ListAuthorizedAccountsByTier(ctx context.Context, userID, apiKeyID int64, platform string, preferred []string, tier authorizedAccountTier, limit int) ([]int64, error) {
	keyGroupID, active, err := s.resolveActiveAPIKeyGroup(ctx, userID, apiKeyID)
	if err != nil {
		return nil, err
	}
	if !active {
		return nil, nil
	}
	return s.listAuthorizedAccountsForTier(ctx, userID, keyGroupID, platform, normalizeAccountPreference(preferred), tier, limit)
}

func (s *sqlEdgeLeaseStore) resolveActiveAPIKeyGroup(ctx context.Context, userID, apiKeyID int64) (int64, bool, error) {
	if apiKeyID <= 0 {
		return 0, true, nil
	}
	var gid sql.NullInt64
	var keyStatus string
	if err := s.db.QueryRowContext(ctx, `
		SELECT group_id, status FROM api_keys
		WHERE id = $1 AND user_id = $2 AND deleted_at IS NULL`, apiKeyID, userID).Scan(&gid, &keyStatus); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, false, nil
		}
		return 0, false, err
	}
	if keyStatus != "active" {
		return 0, false, nil
	}
	if gid.Valid && gid.Int64 > 0 {
		return gid.Int64, true, nil
	}
	return 0, true, nil
}

func (s *sqlEdgeLeaseStore) listAuthorizedAccountsForTier(ctx context.Context, userID, keyGroupID int64, platform string, preferred []string, tier authorizedAccountTier, limit int) ([]int64, error) {
	if limit <= 0 {
		limit = maxLeaseCandidates
	}

	queryBase := `
		SELECT a.id
		FROM accounts a
		JOIN users u ON u.id = $1 AND u.deleted_at IS NULL AND u.status = 'active'
		LEFT JOIN account_cages c ON c.account_id = a.id AND c.deleted_at IS NULL
		LEFT JOIN proxies p ON p.id = a.proxy_id AND p.deleted_at IS NULL
		LEFT JOIN berth_edge_nodes n ON n.id = p.edge_node_id
		WHERE a.deleted_at IS NULL AND a.status = 'active' AND a.schedulable = TRUE
		  AND (a.temp_unschedulable_until IS NULL OR a.temp_unschedulable_until <= clock_timestamp())
		  AND (c.id IS NULL OR c.gate_state = 'open')
		  AND (a.proxy_id IS NULL OR (p.id IS NOT NULL AND p.status = 'active'))
		  AND (a.expires_at IS NULL OR a.expires_at > clock_timestamp())
		  AND (
		    $2 = ''
		    OR LOWER(a.platform) = LOWER($2)
		    OR (LOWER($2) IN ('antigravity','gemini') AND LOWER(a.platform) IN ('antigravity','gemini'))
		    OR (LOWER($2) IN ('grok','xai') AND LOWER(a.platform) IN ('grok','xai'))
		  )
		  AND (
		    ($3 > 0 AND EXISTS(
		      SELECT 1 FROM account_groups ag
		      JOIN groups g ON g.id = ag.group_id AND g.deleted_at IS NULL AND g.status = 'active'
		      WHERE ag.account_id = a.id AND ag.group_id = $3
		        AND (
		          u.role = 'admin'
		          OR NOT EXISTS(SELECT 1 FROM berth_account_groups bg WHERE bg.group_id = g.id)
		          OR EXISTS(
		            SELECT 1 FROM berth_account_groups bg
		            JOIN account_stewards st ON st.account_id = bg.account_id AND st.user_id = u.id
		            WHERE bg.group_id = g.id AND bg.owner_user_id = u.id
		          )
		          OR EXISTS(
		            SELECT 1 FROM berth_marketplace_orders o
		            WHERE o.group_id = g.id AND o.resource_type = 'account' AND o.resource_id = a.id
		              AND o.buyer_id = u.id AND o.status = 'active' AND o.terminating_at IS NULL
		              AND o.starts_at <= clock_timestamp()
		              AND (o.expires_at IS NULL OR o.expires_at > clock_timestamp())
		              AND (o.quota_limit_usd IS NULL OR o.quota_used_usd < o.quota_limit_usd)
		          )
		        )
		    ))
		    OR ($3 = 0 AND (
		      u.role = 'admin'
		      OR EXISTS(SELECT 1 FROM account_stewards st WHERE st.account_id = a.id AND st.user_id = u.id)
		      OR EXISTS(
		        SELECT 1 FROM berth_account_groups bg
		        JOIN berth_marketplace_orders o ON o.group_id = bg.group_id
		        WHERE bg.account_id = a.id AND o.resource_type = 'account' AND o.resource_id = a.id
		          AND o.buyer_id = u.id AND o.status = 'active' AND o.terminating_at IS NULL
		          AND o.starts_at <= clock_timestamp()
		          AND (o.expires_at IS NULL OR o.expires_at > clock_timestamp())
		          AND (o.quota_limit_usd IS NULL OR o.quota_used_usd < o.quota_limit_usd)
		      )
		    ))
		  )`

	healthyPred := `
		  AND (a.rate_limit_reset_at IS NULL OR a.rate_limit_reset_at <= clock_timestamp())
		  AND (a.overload_until IS NULL OR a.overload_until <= clock_timestamp())`
	coolingOnlyPred := `
		  AND (
		    a.rate_limit_reset_at > clock_timestamp()
		    OR a.overload_until > clock_timestamp()
		  )`
	freshLandingPred := `
		  AND (
		    p.edge_node_id IS NULL
		    OR (
		      n.id IS NOT NULL
		      AND n.status = 'active'
		      AND n.last_heartbeat_at IS NOT NULL
		      AND n.last_heartbeat_at >= $4
		      AND n.last_heartbeat_at <= $5
		    )
		  )`
	staleLandingPred := `
		  AND p.edge_node_id IS NOT NULL
		  AND (
		    n.id IS NULL
		    OR n.status <> 'active'
		    OR n.last_heartbeat_at IS NULL
		    OR n.last_heartbeat_at < $4
		    OR n.last_heartbeat_at > $5
		  )`
	grantReadyExpr := `CASE
		           WHEN COALESCE(p.source_type, '') <> 'edge_landing_grant'
		             OR EXISTS(
		               SELECT 1 FROM berth_landing_node_grants g3
		               WHERE g3.status = 'active'
		                 AND (g3.expires_at IS NULL OR g3.expires_at > clock_timestamp())
		                 AND (g3.max_bytes <= 0 OR (g3.max_bytes - g3.used_bytes) > 0)
		                 AND (g3.proxy_id = p.id OR (g3.node_id = n.id AND g3.grantee_user_id = $1))
		             ) THEN 0
		           ELSE 1
		         END ASC`
	// Rank accounts whose grant-backed proxy currently has an active non-exhausted landing grant ahead
	// of exhausted/missing-grant accounts so dead grants never starve healthy accounts under the cap,
	// while still allowing all-exhausted launches to surface the exact grant error rather than 403.
	baseOrder := `
		ORDER BY ` + grantReadyExpr + `,
		         EXISTS(SELECT 1 FROM account_groups ag2 WHERE ag2.account_id = a.id) DESC, a.priority ASC, a.id DESC`
	staleDiagnosticOrder := `
		ORDER BY CASE WHEN p.edge_node_id IS NOT NULL AND n.status = 'active' THEN 0 ELSE 1 END ASC,
		         ` + grantReadyExpr + `,
		         EXISTS(SELECT 1 FROM account_groups ag2 WHERE ag2.account_id = a.id) DESC, a.priority ASC, a.id DESC`

	now := s.now()
	minHeartbeatAt := now.Add(-s.effectiveHeartbeatFreshTTL())
	maxHeartbeatAt := now.Add(edgeproto.DefaultMaxClockSkew)

	out := make([]int64, 0, min(limit, 16))
	seen := make(map[int64]struct{}, min(limit, 16))
	appendRows := func(query string, args ...any) error {
		if len(out) >= limit {
			return nil
		}
		// Query up to `limit` rows (never `limit - len(out)`) so any preferred IDs that also sort at
		// the top of the general query cannot hide distinct remaining rows behind `seen` duplicates.
		rows, err := s.db.QueryContext(ctx, fmt.Sprintf("%s\n\t\t\tLIMIT %d", query, limit), args...)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				return err
			}
			if id <= 0 {
				continue
			}
			if _, dup := seen[id]; dup {
				continue
			}
			seen[id] = struct{}{}
			out = append(out, id)
			if len(out) >= limit {
				break
			}
		}
		return rows.Err()
	}

	switch tier {
	case authorizedAccountTierHealthyLive:
		for _, pref := range preferred {
			if len(out) >= limit {
				return out, nil
			}
			if err := appendRows(queryBase+healthyPred+freshLandingPred+`
				AND (a.id::text = $6 OR LOWER(a.name) = LOWER($6))`+baseOrder,
				userID, platform, keyGroupID, minHeartbeatAt, maxHeartbeatAt, pref); err != nil {
				return nil, err
			}
		}
		if len(out) < limit {
			if err := appendRows(queryBase+healthyPred+freshLandingPred+baseOrder,
				userID, platform, keyGroupID, minHeartbeatAt, maxHeartbeatAt); err != nil {
				return nil, err
			}
		}
	case authorizedAccountTierCoolingLive:
		for _, pref := range preferred {
			if len(out) >= limit {
				return out, nil
			}
			if err := appendRows(queryBase+coolingOnlyPred+freshLandingPred+`
				AND (a.id::text = $6 OR LOWER(a.name) = LOWER($6))`+baseOrder,
				userID, platform, keyGroupID, minHeartbeatAt, maxHeartbeatAt, pref); err != nil {
				return nil, err
			}
		}
		if len(out) < limit {
			if err := appendRows(queryBase+coolingOnlyPred+freshLandingPred+baseOrder,
				userID, platform, keyGroupID, minHeartbeatAt, maxHeartbeatAt); err != nil {
				return nil, err
			}
		}
	case authorizedAccountTierStaleFallback:
		for _, pref := range preferred {
			if len(out) >= limit {
				return out, nil
			}
			if err := appendRows(queryBase+staleLandingPred+`
				AND (a.id::text = $6 OR LOWER(a.name) = LOWER($6))`+staleDiagnosticOrder,
				userID, platform, keyGroupID, minHeartbeatAt, maxHeartbeatAt, pref); err != nil {
				return nil, err
			}
		}
		if len(out) < limit {
			if err := appendRows(queryBase+staleLandingPred+staleDiagnosticOrder,
				userID, platform, keyGroupID, minHeartbeatAt, maxHeartbeatAt); err != nil {
				return nil, err
			}
		}
	}

	return out, nil
}

func (s *sqlEdgeLeaseStore) VerifyAccountAccessForLease(ctx context.Context, userID, apiKeyID, accountID int64) (bool, error) {
	if userID <= 0 || accountID <= 0 {
		return false, nil
	}
	var keyGroupID int64
	if apiKeyID > 0 {
		var gid sql.NullInt64
		var keyStatus string
		if err := s.db.QueryRowContext(ctx, `
			SELECT group_id, status FROM api_keys
			WHERE id = $1 AND user_id = $2 AND deleted_at IS NULL`, apiKeyID, userID).Scan(&gid, &keyStatus); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return false, nil
			}
			return false, err
		}
		if keyStatus != "active" {
			return false, nil
		}
		if gid.Valid && gid.Int64 > 0 {
			keyGroupID = gid.Int64
		}
	}
	var allowed bool
	err := s.db.QueryRowContext(ctx, `
		SELECT EXISTS(
			SELECT 1
			FROM accounts a
			JOIN users u ON u.id = $1 AND u.deleted_at IS NULL AND u.status = 'active'
			WHERE a.id = $2 AND a.deleted_at IS NULL AND a.status = 'active'
			  AND a.schedulable = TRUE
			  AND (a.temp_unschedulable_until IS NULL OR a.temp_unschedulable_until <= clock_timestamp())
			  AND (a.expires_at IS NULL OR a.expires_at > clock_timestamp())
			  AND (
			    ($3 > 0 AND EXISTS(
			      SELECT 1 FROM account_groups ag
			      JOIN groups g ON g.id = ag.group_id AND g.deleted_at IS NULL AND g.status = 'active'
			      WHERE ag.account_id = a.id AND ag.group_id = $3
			        AND (
			          u.role = 'admin'
			          OR NOT EXISTS(SELECT 1 FROM berth_account_groups bg WHERE bg.group_id = g.id)
			          OR EXISTS(
			            SELECT 1 FROM berth_account_groups bg
			            JOIN account_stewards st ON st.account_id = bg.account_id AND st.user_id = u.id
			            WHERE bg.group_id = g.id AND bg.owner_user_id = u.id
			          )
			          OR EXISTS(
			            SELECT 1 FROM berth_marketplace_orders o
			            WHERE o.group_id = g.id AND o.resource_type = 'account' AND o.resource_id = a.id
			              AND o.buyer_id = u.id AND o.status = 'active' AND o.terminating_at IS NULL
			              AND o.starts_at <= clock_timestamp()
			              AND (o.expires_at IS NULL OR o.expires_at > clock_timestamp())
			              AND (o.quota_limit_usd IS NULL OR o.quota_used_usd < o.quota_limit_usd)
			          )
			        )
			    ))
			    OR ($3 = 0 AND (
			      u.role = 'admin'
			      OR EXISTS(SELECT 1 FROM account_stewards st WHERE st.account_id = a.id AND st.user_id = u.id)
			      OR EXISTS(
			        SELECT 1 FROM berth_account_groups bg
			        JOIN berth_marketplace_orders o ON o.group_id = bg.group_id
			        WHERE bg.account_id = a.id AND o.resource_type = 'account' AND o.resource_id = a.id
			          AND o.buyer_id = u.id AND o.status = 'active' AND o.terminating_at IS NULL
			          AND o.starts_at <= clock_timestamp()
			          AND (o.expires_at IS NULL OR o.expires_at > clock_timestamp())
			          AND (o.quota_limit_usd IS NULL OR o.quota_used_usd < o.quota_limit_usd)
			      )
			    ))
			  )
		)`, userID, accountID, keyGroupID).Scan(&allowed)
	return allowed, err
}

func (s *sqlEdgeLeaseStore) ResolveActiveGrantForProxy(ctx context.Context, proxyID int64) (int64, error) {
	if proxyID <= 0 {
		return 0, sql.ErrNoRows
	}
	var grantID int64
	err := s.db.QueryRowContext(ctx, `
		SELECT id FROM berth_landing_node_grants
		WHERE proxy_id = $1 AND status = 'active'
		  AND (expires_at IS NULL OR expires_at > clock_timestamp())
		  AND (max_bytes <= 0 OR used_bytes < max_bytes)
		ORDER BY id DESC
		LIMIT 1`, proxyID).Scan(&grantID)
	return grantID, err
}

func (s *sqlEdgeLeaseStore) RevokeUserGroupLeases(ctx context.Context, userID, groupID int64, revokedAt time.Time) (int, int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `
		UPDATE berth_work_session_leases
		SET revoked_at = COALESCE(revoked_at, $3)
		WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > $3
		  AND (
		    account_id IN (SELECT account_id FROM account_groups WHERE group_id = $2)
		    OR api_key_id IN (SELECT id FROM api_keys WHERE user_id = $1 AND group_id = $2)
		  )`, userID, groupID, revokedAt)
	if err != nil {
		return 0, 0, err
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return 0, 0, nil
	}
	var seq int64
	if err := tx.QueryRowContext(ctx, `
		UPDATE berth_edge_revocation_state
		SET rev_seq = rev_seq + 1, updated_at = NOW()
		WHERE id = 1
		RETURNING rev_seq`).Scan(&seq); err != nil {
		return 0, 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, err
	}
	return int(affected), seq, nil
}

func (s *sqlEdgeLeaseStore) ResolveAccountForLease(ctx context.Context, _ int64, platform string, preferred []string) (int64, error) {
	baseQuery := `
		SELECT a.id FROM accounts a
		LEFT JOIN proxies p ON p.id = a.proxy_id AND p.deleted_at IS NULL
		LEFT JOIN berth_edge_nodes n ON n.id = p.edge_node_id
		WHERE a.deleted_at IS NULL AND a.status = 'active' AND a.schedulable = TRUE
		  AND (a.proxy_id IS NULL OR (p.id IS NOT NULL AND p.status = 'active'))
		  AND (
		    $1 = ''
		    OR LOWER(a.platform) = LOWER($1)
		    OR (LOWER($1) IN ('antigravity','gemini') AND LOWER(a.platform) IN ('antigravity','gemini'))
		    OR (LOWER($1) IN ('grok','xai') AND LOWER(a.platform) IN ('grok','xai'))
		  )`
	freshLandingPred := `
		  AND (
		    p.edge_node_id IS NULL
		    OR (
		      n.id IS NOT NULL
		      AND n.status = 'active'
		      AND n.last_heartbeat_at IS NOT NULL
		      AND n.last_heartbeat_at >= $2
		      AND n.last_heartbeat_at <= $3
		    )
		  )`
	now := s.now()
	minHeartbeatAt := now.Add(-s.effectiveHeartbeatFreshTTL())
	maxHeartbeatAt := now.Add(edgeproto.DefaultMaxClockSkew)

	for _, pref := range preferred {
		pref = strings.TrimSpace(pref)
		if pref == "" {
			continue
		}
		var id int64
		if err := s.db.QueryRowContext(ctx, baseQuery+freshLandingPred+`
			AND (a.id::text = $4 OR LOWER(a.name) = LOWER($4))
			ORDER BY a.priority ASC, a.id ASC
			LIMIT 1`, platform, minHeartbeatAt, maxHeartbeatAt, pref).Scan(&id); err == nil && id > 0 {
			return id, nil
		} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return 0, err
		}
	}
	var id int64
	if err := s.db.QueryRowContext(ctx, baseQuery+freshLandingPred+`
		ORDER BY a.priority ASC, a.id ASC
		LIMIT 1`, platform, minHeartbeatAt, maxHeartbeatAt).Scan(&id); err == nil && id > 0 {
		return id, nil
	} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}

	// Fallback when zero accounts have a fresh landing node so MintLease fails closed with 503 EDGE_NODE_STALE.
	for _, pref := range preferred {
		pref = strings.TrimSpace(pref)
		if pref == "" {
			continue
		}
		var staleID int64
		if err := s.db.QueryRowContext(ctx, baseQuery+`
			AND p.edge_node_id IS NOT NULL
			AND (a.id::text = $2 OR LOWER(a.name) = LOWER($2))
			ORDER BY CASE WHEN n.status = 'active' THEN 0 ELSE 1 END ASC, a.priority ASC, a.id ASC
			LIMIT 1`, platform, pref).Scan(&staleID); err == nil && staleID > 0 {
			return staleID, nil
		} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return 0, err
		}
	}
	err := s.db.QueryRowContext(ctx, baseQuery+`
		AND p.edge_node_id IS NOT NULL
		ORDER BY CASE WHEN n.status = 'active' THEN 0 ELSE 1 END ASC, a.priority ASC, a.id ASC
		LIMIT 1`, platform).Scan(&id)
	if err != nil {
		return 0, err
	}
	return id, nil
}

func (s *sqlEdgeLeaseStore) ResolveAccountProxyBinding(ctx context.Context, accountID int64) (int64, int64, error) {
	var proxyID sql.NullInt64
	var activeProxyID sql.NullInt64
	var proxyStatus sql.NullString
	var edgeNodeID sql.NullInt64
	err := s.db.QueryRowContext(ctx, `
		SELECT a.proxy_id, p.id, p.status, p.edge_node_id
		FROM accounts a
		LEFT JOIN proxies p ON p.id = a.proxy_id AND p.deleted_at IS NULL
		WHERE a.id = $1 AND a.deleted_at IS NULL`, accountID).Scan(&proxyID, &activeProxyID, &proxyStatus, &edgeNodeID)
	if err != nil {
		return 0, 0, err
	}
	if proxyID.Valid && proxyID.Int64 > 0 {
		if !activeProxyID.Valid || !proxyStatus.Valid || proxyStatus.String != StatusActive {
			return 0, 0, ErrLandingGrantInactive
		}
	}
	var pid, eid int64
	if proxyID.Valid {
		pid = proxyID.Int64
	}
	if edgeNodeID.Valid {
		eid = edgeNodeID.Int64
	}
	return pid, eid, nil
}

func (s *sqlEdgeLeaseStore) ListAuthorizedFailoverCandidates(ctx context.Context, userID, apiKeyID int64, platform string, excludeAccountID int64) ([]FailoverCandidate, error) {
	if userID <= 0 {
		return nil, nil
	}
	var keyGroupID int64
	if apiKeyID > 0 {
		var gid sql.NullInt64
		var keyStatus string
		if err := s.db.QueryRowContext(ctx, `
			SELECT group_id, status FROM api_keys
			WHERE id = $1 AND user_id = $2 AND deleted_at IS NULL`, apiKeyID, userID).Scan(&gid, &keyStatus); err != nil {
			return nil, err
		}
		if keyStatus != "active" {
			return nil, nil
		}
		if gid.Valid && gid.Int64 > 0 {
			keyGroupID = gid.Int64
		}
	}

	now := s.now()
	minHeartbeatAt := now.Add(-s.effectiveHeartbeatFreshTTL())
	maxHeartbeatAt := now.Add(edgeproto.DefaultMaxClockSkew)
	rows, err := s.db.QueryContext(ctx, `
		SELECT a.id,
		       COALESCE(c.id, a.id),
		       COALESCE(c.gate_epoch, 1),
		       COALESCE((
		         SELECT g2.id FROM berth_landing_node_grants g2
		         WHERE g2.status = 'active'
		           AND (g2.expires_at IS NULL OR g2.expires_at > clock_timestamp())
		           AND (g2.max_bytes <= 0 OR (g2.max_bytes - g2.used_bytes) > 0)
		           AND (g2.proxy_id = p.id OR (g2.node_id = n.id AND g2.grantee_user_id = $1))
		         ORDER BY (g2.proxy_id = p.id) DESC, g2.id DESC
		         LIMIT 1
		       ), 0),
		       n.id,
		       COALESCE(NULLIF(c.timezone, ''), NULLIF(p.exit_timezone, ''), NULLIF(n.exit_timezone, ''), 'UTC'),
		       COALESCE(NULLIF(p.exit_country_code, ''), NULLIF(n.exit_country_code, ''), 'US'),
		       COALESCE(NULLIF(c.locale, ''), NULLIF(n.exit_locale, ''), '')
		FROM accounts a
		JOIN users u ON u.id = $1 AND u.deleted_at IS NULL AND u.status = 'active'
		JOIN proxies p ON p.id = a.proxy_id AND p.deleted_at IS NULL AND p.status = 'active'
		JOIN berth_edge_nodes n ON n.id = p.edge_node_id
		  AND n.status = 'active'
		  AND n.last_heartbeat_at IS NOT NULL
		  AND n.last_heartbeat_at >= $5
		  AND n.last_heartbeat_at <= $6
		LEFT JOIN account_cages c ON c.account_id = a.id AND c.deleted_at IS NULL
		WHERE a.deleted_at IS NULL AND a.status = 'active' AND a.schedulable = TRUE
		  AND (c.id IS NULL OR c.gate_state = 'open')
		  AND (a.temp_unschedulable_until IS NULL OR a.temp_unschedulable_until <= clock_timestamp())
		  AND (a.rate_limit_reset_at IS NULL OR a.rate_limit_reset_at <= clock_timestamp())
		  AND (a.overload_until IS NULL OR a.overload_until <= clock_timestamp())
		  AND (
		    COALESCE(p.source_type, '') <> 'edge_landing_grant'
		    OR EXISTS(
		      SELECT 1 FROM berth_landing_node_grants g3
		      WHERE g3.status = 'active'
		        AND (g3.expires_at IS NULL OR g3.expires_at > clock_timestamp())
		        AND (g3.max_bytes <= 0 OR (g3.max_bytes - g3.used_bytes) > 0)
		        AND (g3.proxy_id = p.id OR (g3.node_id = n.id AND g3.grantee_user_id = $1))
		    )
		  )
		  AND a.id <> $4
		  AND (a.expires_at IS NULL OR a.expires_at > clock_timestamp())
		  AND (
		    $2 = ''
		    OR LOWER(a.platform) = LOWER($2)
		    OR (LOWER($2) IN ('antigravity','gemini') AND LOWER(a.platform) IN ('antigravity','gemini'))
		    OR (LOWER($2) IN ('grok','xai') AND LOWER(a.platform) IN ('grok','xai'))
		  )
		  AND (
		    ($3 > 0 AND EXISTS(
		      SELECT 1 FROM account_groups ag
		      JOIN groups g ON g.id = ag.group_id AND g.deleted_at IS NULL AND g.status = 'active'
		      WHERE ag.account_id = a.id AND ag.group_id = $3
		        AND (
		          u.role = 'admin'
		          OR NOT EXISTS(SELECT 1 FROM berth_account_groups bg WHERE bg.group_id = g.id)
		          OR EXISTS(
		            SELECT 1 FROM berth_account_groups bg
		            JOIN account_stewards st ON st.account_id = bg.account_id AND st.user_id = u.id
		            WHERE bg.group_id = g.id AND bg.owner_user_id = u.id
		          )
		          OR EXISTS(
		            SELECT 1 FROM berth_marketplace_orders o
		            WHERE o.group_id = g.id AND o.resource_type = 'account' AND o.resource_id = a.id
		              AND o.buyer_id = u.id AND o.status = 'active' AND o.terminating_at IS NULL
		              AND o.starts_at <= clock_timestamp()
		              AND (o.expires_at IS NULL OR o.expires_at > clock_timestamp())
		              AND (o.quota_limit_usd IS NULL OR o.quota_used_usd < o.quota_limit_usd)
		          )
		        )
		    ))
		    OR ($3 = 0 AND (
		      u.role = 'admin'
		      OR EXISTS(SELECT 1 FROM account_stewards st WHERE st.account_id = a.id AND st.user_id = u.id)
		      OR EXISTS(
		        SELECT 1 FROM berth_account_groups bg
		        JOIN berth_marketplace_orders o ON o.group_id = bg.group_id
		        WHERE bg.account_id = a.id AND o.resource_type = 'account' AND o.resource_id = a.id
		          AND o.buyer_id = u.id AND o.status = 'active' AND o.terminating_at IS NULL
		          AND o.starts_at <= clock_timestamp()
		          AND (o.expires_at IS NULL OR o.expires_at > clock_timestamp())
		          AND (o.quota_limit_usd IS NULL OR o.quota_used_usd < o.quota_limit_usd)
		      )
		    ))
		  )
		ORDER BY a.priority ASC, a.id ASC
		LIMIT 64`, userID, platform, keyGroupID, excludeAccountID, minHeartbeatAt, maxHeartbeatAt)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []FailoverCandidate
	for rows.Next() {
		var c FailoverCandidate
		if err := rows.Scan(
			&c.AccountID, &c.CageID, &c.CageEpoch, &c.GrantID,
			&c.LandingNodeID, &c.CohortTimezone, &c.CohortCountryCode, &c.CohortLocale,
		); err != nil {
			return nil, err
		}
		if strings.TrimSpace(c.CohortLocale) == "" {
			c.CohortLocale = DeriveGeoIdentity(c.CohortCountryCode, c.CohortTimezone).Locale
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// FindStaleAuthorizedFailoverNode reports a sample active-but-stale landing node backing an
// otherwise-eligible failover candidate when ListAuthorizedFailoverCandidates returned empty.
func (s *sqlEdgeLeaseStore) FindStaleAuthorizedFailoverNode(
	ctx context.Context,
	userID, apiKeyID int64,
	platform string,
	excludeAccountID int64,
) (*EdgeNode, error) {
	if userID <= 0 {
		return nil, nil
	}
	var keyGroupID int64
	if apiKeyID > 0 {
		var gid sql.NullInt64
		var keyStatus string
		if err := s.db.QueryRowContext(ctx, `
			SELECT group_id, status FROM api_keys
			WHERE id = $1 AND user_id = $2 AND deleted_at IS NULL`, apiKeyID, userID).Scan(&gid, &keyStatus); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, nil
			}
			return nil, err
		}
		if keyStatus != "active" {
			return nil, nil
		}
		if gid.Valid && gid.Int64 > 0 {
			keyGroupID = gid.Int64
		}
	}

	now := s.now()
	minHeartbeatAt := now.Add(-s.effectiveHeartbeatFreshTTL())
	maxHeartbeatAt := now.Add(edgeproto.DefaultMaxClockSkew)
	var nodeID int64
	var nodeName string
	var lastHB sql.NullTime
	err := s.db.QueryRowContext(ctx, `
		SELECT n.id, n.name, n.last_heartbeat_at
		FROM accounts a
		JOIN users u ON u.id = $1 AND u.deleted_at IS NULL AND u.status = 'active'
		JOIN proxies p ON p.id = a.proxy_id AND p.deleted_at IS NULL AND p.status = 'active'
		JOIN berth_edge_nodes n ON n.id = p.edge_node_id
		  AND n.status = 'active'
		  AND (n.last_heartbeat_at IS NULL OR n.last_heartbeat_at < $5 OR n.last_heartbeat_at > $6)
		LEFT JOIN account_cages c ON c.account_id = a.id AND c.deleted_at IS NULL
		WHERE a.deleted_at IS NULL AND a.status = 'active' AND a.schedulable = TRUE
		  AND (c.id IS NULL OR c.gate_state = 'open')
		  AND (a.temp_unschedulable_until IS NULL OR a.temp_unschedulable_until <= clock_timestamp())
		  AND (a.rate_limit_reset_at IS NULL OR a.rate_limit_reset_at <= clock_timestamp())
		  AND (a.overload_until IS NULL OR a.overload_until <= clock_timestamp())
		  AND (
		    COALESCE(p.source_type, '') <> 'edge_landing_grant'
		    OR EXISTS(
		      SELECT 1 FROM berth_landing_node_grants g3
		      WHERE g3.status = 'active'
		        AND (g3.expires_at IS NULL OR g3.expires_at > clock_timestamp())
		        AND (g3.max_bytes <= 0 OR (g3.max_bytes - g3.used_bytes) > 0)
		        AND (g3.proxy_id = p.id OR (g3.node_id = n.id AND g3.grantee_user_id = $1))
		    )
		  )
		  AND a.id <> $4
		  AND (a.expires_at IS NULL OR a.expires_at > clock_timestamp())
		  AND (
		    $2 = ''
		    OR LOWER(a.platform) = LOWER($2)
		    OR (LOWER($2) IN ('antigravity','gemini') AND LOWER(a.platform) IN ('antigravity','gemini'))
		    OR (LOWER($2) IN ('grok','xai') AND LOWER(a.platform) IN ('grok','xai'))
		  )
		  AND (
		    ($3 > 0 AND EXISTS(
		      SELECT 1 FROM account_groups ag
		      JOIN groups g ON g.id = ag.group_id AND g.deleted_at IS NULL AND g.status = 'active'
		      WHERE ag.account_id = a.id AND ag.group_id = $3
		        AND (
		          u.role = 'admin'
		          OR NOT EXISTS(SELECT 1 FROM berth_account_groups bg WHERE bg.group_id = g.id)
		          OR EXISTS(
		            SELECT 1 FROM berth_account_groups bg
		            JOIN account_stewards st ON st.account_id = bg.account_id AND st.user_id = u.id
		            WHERE bg.group_id = g.id AND bg.owner_user_id = u.id
		          )
		          OR EXISTS(
		            SELECT 1 FROM berth_marketplace_orders o
		            WHERE o.group_id = g.id AND o.resource_type = 'account' AND o.resource_id = a.id
		              AND o.buyer_id = u.id AND o.status = 'active' AND o.terminating_at IS NULL
		              AND o.starts_at <= clock_timestamp()
		              AND (o.expires_at IS NULL OR o.expires_at > clock_timestamp())
		              AND (o.quota_limit_usd IS NULL OR o.quota_used_usd < o.quota_limit_usd)
		          )
		        )
		    ))
		    OR ($3 = 0 AND (
		      u.role = 'admin'
		      OR EXISTS(SELECT 1 FROM account_stewards st WHERE st.account_id = a.id AND st.user_id = u.id)
		      OR EXISTS(
		        SELECT 1 FROM berth_account_groups bg
		        JOIN berth_marketplace_orders o ON o.group_id = bg.group_id
		        WHERE bg.account_id = a.id AND o.resource_type = 'account' AND o.resource_id = a.id
		          AND o.buyer_id = u.id AND o.status = 'active' AND o.terminating_at IS NULL
		          AND o.starts_at <= clock_timestamp()
		          AND (o.expires_at IS NULL OR o.expires_at > clock_timestamp())
		          AND (o.quota_limit_usd IS NULL OR o.quota_used_usd < o.quota_limit_usd)
		      )
		    ))
		  )
		ORDER BY a.priority ASC, a.id ASC
		LIMIT 1`, userID, platform, keyGroupID, excludeAccountID, minHeartbeatAt, maxHeartbeatAt).Scan(&nodeID, &nodeName, &lastHB)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	n := &EdgeNode{ID: nodeID, Name: nodeName, Status: EdgeNodeStatusActive}
	if lastHB.Valid {
		t := lastHB.Time
		n.LastHeartbeatAt = &t
	}
	return n, nil
}

func (s *sqlEdgeLeaseStore) SetAccountTempUnschedulable(ctx context.Context, accountID int64, until time.Time, reason string) error {
	if s == nil || s.db == nil || accountID <= 0 {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `
		WITH updated AS (
			UPDATE accounts
			SET temp_unschedulable_until = $1,
			    temp_unschedulable_reason = $2,
			    updated_at = NOW()
			WHERE id = $3
			  AND deleted_at IS NULL
			  AND (temp_unschedulable_until IS NULL OR temp_unschedulable_until < $1)
			RETURNING id
		)
		INSERT INTO scheduler_outbox (event_type, account_id, group_id, payload)
		SELECT $4, updated.id, NULL, NULL FROM updated`,
		until, reason, accountID, SchedulerOutboxEventAccountChanged,
	)
	return err
}

func (s *sqlEdgeLeaseStore) BumpRevSeq(ctx context.Context) (int64, error) {
	var seq int64
	err := s.db.QueryRowContext(ctx, `
		UPDATE berth_edge_revocation_state
		SET rev_seq = rev_seq + 1, updated_at = NOW()
		WHERE id = 1
		RETURNING rev_seq`).Scan(&seq)
	return seq, err
}

func (s *sqlEdgeLeaseStore) ResolveAccountCageState(ctx context.Context, accountID int64) (int64, int64, string, string, string, string, bool, error) {
	var cageID, gateEpoch int64
	var gateState, tz, cc, locale string
	err := s.db.QueryRowContext(ctx, `
		SELECT c.id,
		       c.gate_epoch,
		       COALESCE(c.gate_state, 'closed'),
		       COALESCE(NULLIF(c.timezone, ''), NULLIF(p.exit_timezone, ''), ''),
		       COALESCE(NULLIF(p.exit_country_code, ''), ''),
		       COALESCE(NULLIF(c.locale, ''), '')
		FROM account_cages c
		LEFT JOIN proxies p ON p.id = c.proxy_id AND p.deleted_at IS NULL
		WHERE c.account_id = $1 AND c.deleted_at IS NULL`, accountID).Scan(
		&cageID, &gateEpoch, &gateState, &tz, &cc, &locale,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, "", "", "", "", false, nil
	}
	if err != nil {
		return 0, 0, "", "", "", "", false, err
	}
	return cageID, gateEpoch, gateState, tz, cc, locale, true, nil
}

func (s *sqlEdgeLeaseStore) PersistCageMinEpoch(ctx context.Context, cageID, minEpoch int64) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO berth_edge_cage_min_epochs (cage_id, min_epoch, updated_at)
		VALUES ($1, $2, NOW())
		ON CONFLICT (cage_id) DO UPDATE
		SET min_epoch = GREATEST(berth_edge_cage_min_epochs.min_epoch, EXCLUDED.min_epoch),
		    updated_at = NOW()`, cageID, minEpoch); err != nil {
		return 0, err
	}
	var seq int64
	if err := tx.QueryRowContext(ctx, `
		UPDATE berth_edge_revocation_state
		SET rev_seq = rev_seq + 1, updated_at = NOW()
		WHERE id = 1
		RETURNING rev_seq`).Scan(&seq); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return seq, nil
}

func (s *sqlEdgeLeaseStore) PersistRevokedAPIKey(ctx context.Context, apiKeyID int64, reason string) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO berth_edge_revoked_api_keys (api_key_id, reason, revoked_at)
		VALUES ($1, $2, NOW())
		ON CONFLICT (api_key_id) DO NOTHING`, apiKeyID, reason); err != nil {
		return 0, err
	}
	var seq int64
	if err := tx.QueryRowContext(ctx, `
		UPDATE berth_edge_revocation_state
		SET rev_seq = rev_seq + 1, updated_at = NOW()
		WHERE id = 1
		RETURNING rev_seq`).Scan(&seq); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return seq, nil
}

func (s *sqlEdgeLeaseStore) ReadConsistentRevocationSnapshotData(ctx context.Context, now time.Time) (*consistentRevocationSnapshotData, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	out := &consistentRevocationSnapshotData{
		cageMinEpochs: make(map[int64]int64),
	}
	if err := tx.QueryRowContext(ctx, `SELECT rev_seq FROM berth_edge_revocation_state WHERE id = 1`).Scan(&out.revSeq); err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		out.revSeq = 1
	}

	leaseRows, err := tx.QueryContext(ctx, `
		SELECT lease_id::text
		FROM berth_work_session_leases
		WHERE revoked_at IS NOT NULL AND expires_at > $1
		ORDER BY lease_id ASC`, now)
	if err != nil {
		return nil, err
	}
	for leaseRows.Next() {
		var id string
		if sErr := leaseRows.Scan(&id); sErr != nil {
			_ = leaseRows.Close()
			return nil, sErr
		}
		out.revokedLeases = append(out.revokedLeases, id)
	}
	if err := leaseRows.Err(); err != nil {
		_ = leaseRows.Close()
		return nil, err
	}
	_ = leaseRows.Close()

	grantRows, err := tx.QueryContext(ctx, `
		SELECT id
		FROM berth_landing_node_grants
		WHERE status IN ('revoked', 'expired', 'quota_exhausted', 'paused')
		ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	for grantRows.Next() {
		var gid int64
		if sErr := grantRows.Scan(&gid); sErr != nil {
			_ = grantRows.Close()
			return nil, sErr
		}
		out.revokedGrants = append(out.revokedGrants, gid)
	}
	if err := grantRows.Err(); err != nil {
		_ = grantRows.Close()
		return nil, err
	}
	_ = grantRows.Close()

	epochRows, err := tx.QueryContext(ctx, `SELECT cage_id, min_epoch FROM berth_edge_cage_min_epochs`)
	if err != nil {
		return nil, err
	}
	for epochRows.Next() {
		var cid, ep int64
		if sErr := epochRows.Scan(&cid, &ep); sErr != nil {
			_ = epochRows.Close()
			return nil, sErr
		}
		out.cageMinEpochs[cid] = ep
	}
	if err := epochRows.Err(); err != nil {
		_ = epochRows.Close()
		return nil, err
	}
	_ = epochRows.Close()

	keyRows, err := tx.QueryContext(ctx, `SELECT api_key_id FROM berth_edge_revoked_api_keys ORDER BY api_key_id ASC`)
	if err != nil {
		return nil, err
	}
	for keyRows.Next() {
		var kid int64
		if sErr := keyRows.Scan(&kid); sErr != nil {
			_ = keyRows.Close()
			return nil, sErr
		}
		out.revokedAPIKeyIDs = append(out.revokedAPIKeyIDs, kid)
	}
	if err := keyRows.Err(); err != nil {
		_ = keyRows.Close()
		return nil, err
	}
	_ = keyRows.Close()

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *sqlEdgeLeaseStore) ListPersistedCageMinEpochs(ctx context.Context) (map[int64]int64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT cage_id, min_epoch FROM berth_edge_cage_min_epochs`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make(map[int64]int64)
	for rows.Next() {
		var cid, ep int64
		if err := rows.Scan(&cid, &ep); err != nil {
			return nil, err
		}
		out[cid] = ep
	}
	return out, rows.Err()
}

func (s *sqlEdgeLeaseStore) ListPersistedRevokedAPIKeys(ctx context.Context) ([]int64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT api_key_id FROM berth_edge_revoked_api_keys ORDER BY api_key_id ASC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]int64, 0, 16)
	for rows.Next() {
		var kid int64
		if err := rows.Scan(&kid); err != nil {
			return nil, err
		}
		out = append(out, kid)
	}
	return out, rows.Err()
}

func (s *sqlEdgeLeaseStore) ResolveAccountPlatform(ctx context.Context, accountID int64) (string, error) {
	var platform string
	err := s.db.QueryRowContext(ctx, `
		SELECT COALESCE(platform, '')
		FROM accounts
		WHERE id = $1 AND deleted_at IS NULL`, accountID).Scan(&platform)
	return platform, err
}

func (s *sqlEdgeLeaseStore) IsUserAdmin(ctx context.Context, userID int64) (bool, error) {
	var isAdmin bool
	err := s.db.QueryRowContext(ctx, `
		SELECT EXISTS(SELECT 1 FROM users WHERE id = $1 AND deleted_at IS NULL AND role = 'admin')`, userID).Scan(&isAdmin)
	return isAdmin, err
}

func (s *sqlEdgeLeaseStore) ResolveActiveMarketplaceOrderForLease(
	ctx context.Context,
	userID, apiKeyID, accountID int64,
) (int64, *time.Time, *time.Time, error) {
	var acctExp sql.NullTime
	if err := s.db.QueryRowContext(ctx, `
		SELECT expires_at FROM accounts WHERE id = $1 AND deleted_at IS NULL`, accountID).Scan(&acctExp); err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			return 0, nil, nil, err
		}
	}
	var accountExpiresAt *time.Time
	if acctExp.Valid {
		t := acctExp.Time
		accountExpiresAt = &t
	}

	// Owner self-use is never attributed to a buyer rental order.
	var isOwner bool
	if err := s.db.QueryRowContext(ctx, `
		SELECT EXISTS(SELECT 1 FROM account_stewards WHERE account_id = $1 AND user_id = $2)`,
		accountID, userID).Scan(&isOwner); err != nil {
		return 0, nil, nil, err
	}
	if isOwner {
		return 0, nil, accountExpiresAt, nil
	}

	var keyGroupID int64
	if apiKeyID > 0 {
		var gid sql.NullInt64
		if err := s.db.QueryRowContext(ctx, `SELECT group_id FROM api_keys WHERE id = $1 AND user_id = $2 AND deleted_at IS NULL`, apiKeyID, userID).Scan(&gid); err != nil {
			if !errors.Is(err, sql.ErrNoRows) {
				return 0, nil, nil, err
			}
		} else if gid.Valid {
			keyGroupID = gid.Int64
		}
	}

	var orderID int64
	var orderExp sql.NullTime
	err := s.db.QueryRowContext(ctx, `
		SELECT o.id, o.expires_at
		FROM berth_marketplace_orders o
		WHERE o.resource_type = 'account'
		  AND o.resource_id = $1
		  AND o.buyer_id = $2
		  AND o.seller_id <> $2
		  AND ($3 = 0 OR o.group_id = $3)
		  AND o.status = 'active'
		  AND o.terminating_at IS NULL
		  AND o.starts_at <= clock_timestamp()
		  AND (o.expires_at IS NULL OR o.expires_at > clock_timestamp())
		  AND (o.quota_limit_usd IS NULL OR o.quota_used_usd < o.quota_limit_usd)
		ORDER BY CASE WHEN o.rental_mode IN ('quota','hybrid') THEN 0 ELSE 1 END,
		         o.expires_at ASC NULLS LAST,
		         o.id ASC
		LIMIT 1`, accountID, userID, keyGroupID).Scan(&orderID, &orderExp)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil, accountExpiresAt, nil
	}
	if err != nil {
		return 0, nil, accountExpiresAt, err
	}
	var orderExpiresAt *time.Time
	if orderExp.Valid {
		t := orderExp.Time
		orderExpiresAt = &t
	}
	return orderID, orderExpiresAt, accountExpiresAt, nil
}

func (s *sqlEdgeLeaseStore) VerifyAccountEdgeLandingAuthorization(ctx context.Context, accountID, targetNodeID int64) error {
	if accountID <= 0 || targetNodeID <= 0 {
		return ErrLandingGrantForbidden
	}
	var edgeNodeID sql.NullInt64
	var proxyID sql.NullInt64
	var proxyStatus sql.NullString
	var sourceType sql.NullString
	err := s.db.QueryRowContext(ctx, `
		SELECT p.id, p.edge_node_id, p.status, COALESCE(p.source_type, '')
		FROM accounts a
		LEFT JOIN proxies p ON p.id = a.proxy_id AND p.deleted_at IS NULL
		WHERE a.id = $1 AND a.deleted_at IS NULL`, accountID).Scan(&proxyID, &edgeNodeID, &proxyStatus, &sourceType)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrEdgeLeaseNotFound
		}
		return err
	}
	if !proxyID.Valid || proxyID.Int64 <= 0 || !edgeNodeID.Valid || edgeNodeID.Int64 != targetNodeID {
		return ErrLandingGrantForbidden
	}
	if !proxyStatus.Valid || proxyStatus.String != StatusActive {
		return ErrLandingGrantInactive
	}
	if sourceType.String == ProxySourceTypeEdgeLandingGrant {
		var grantID int64
		err = s.db.QueryRowContext(ctx, `
			SELECT id FROM berth_landing_node_grants
			WHERE proxy_id = $1 AND node_id = $2 AND status = 'active'
			  AND (expires_at IS NULL OR expires_at > clock_timestamp())
			  AND (max_bytes <= 0 OR (max_bytes - used_bytes) > 0)
			LIMIT 1`, proxyID.Int64, targetNodeID).Scan(&grantID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrLandingGrantInactive
			}
			return err
		}
	}
	return nil
}

func (s *sqlEdgeLeaseStore) InsertLease(ctx context.Context, rec WorkSessionLeaseRecord) error {
	routeJSON, err := json.Marshal(rec.RouteChain)
	if err != nil {
		return err
	}
	nullID := func(v int64) sql.NullInt64 {
		if v <= 0 {
			return sql.NullInt64{}
		}
		return sql.NullInt64{Int64: v, Valid: true}
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO berth_work_session_leases (
			lease_id, work_session_id, user_id, api_key_id, platform, account_id,
			marketplace_order_id, cage_id, cage_epoch, grant_id, landing_node_id, ingress_node_id,
			route_chain, cohort_timezone, cohort_country_code, cohort_locale,
			lease_epoch, rev_seq, expires_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)`,
		rec.LeaseID, nullID(rec.WorkSessionID), rec.UserID, nullID(rec.APIKeyID), strings.TrimSpace(rec.Platform), nullID(rec.AccountID),
		nullID(rec.MarketplaceOrderID), rec.CageID, rec.CageEpoch, nullID(rec.GrantID), nullID(rec.LandingNodeID), nullID(rec.IngressNodeID),
		string(routeJSON), rec.CohortTimezone, rec.CohortCountryCode, rec.CohortLocale,
		rec.LeaseEpoch, rec.RevSeq, rec.ExpiresAt,
	)
	return err
}

func scanLeaseRecord(sc interface{ Scan(...any) error }) (*WorkSessionLeaseRecord, error) {
	var rec WorkSessionLeaseRecord
	var wsID, keyID, acctID, orderID, grantID, landID, ingID sql.NullInt64
	var routeJSON []byte
	var revAt sql.NullTime
	err := sc.Scan(
		&rec.LeaseID, &wsID, &rec.UserID, &keyID, &rec.Platform, &acctID, &orderID,
		&rec.CageID, &rec.CageEpoch, &grantID, &landID, &ingID,
		&routeJSON, &rec.CohortTimezone, &rec.CohortCountryCode, &rec.CohortLocale,
		&rec.LeaseEpoch, &rec.RevSeq, &rec.ExpiresAt, &revAt, &rec.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrEdgeLeaseNotFound
		}
		return nil, err
	}
	if wsID.Valid {
		rec.WorkSessionID = wsID.Int64
	}
	if keyID.Valid {
		rec.APIKeyID = keyID.Int64
	}
	if acctID.Valid {
		rec.AccountID = acctID.Int64
	}
	if orderID.Valid {
		rec.MarketplaceOrderID = orderID.Int64
	}
	if grantID.Valid {
		rec.GrantID = grantID.Int64
	}
	if landID.Valid {
		rec.LandingNodeID = landID.Int64
	}
	if ingID.Valid {
		rec.IngressNodeID = ingID.Int64
	}
	if revAt.Valid {
		t := revAt.Time
		rec.RevokedAt = &t
	}
	if len(routeJSON) > 0 {
		_ = json.Unmarshal(routeJSON, &rec.RouteChain)
	}
	return &rec, nil
}

const leaseSelectCols = `
	lease_id::text, work_session_id, user_id, api_key_id, COALESCE(platform, ''), account_id,
	marketplace_order_id, cage_id, cage_epoch, grant_id, landing_node_id, ingress_node_id,
	route_chain, cohort_timezone, cohort_country_code, cohort_locale,
	lease_epoch, rev_seq, expires_at, revoked_at, created_at`

func (s *sqlEdgeLeaseStore) GetLease(ctx context.Context, leaseID string) (*WorkSessionLeaseRecord, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+leaseSelectCols+` FROM berth_work_session_leases WHERE lease_id = $1`, leaseID)
	return scanLeaseRecord(row)
}

func (s *sqlEdgeLeaseStore) RenewLeaseRecord(ctx context.Context, leaseID string, newExpiresAt time.Time, revSeq int64) (*WorkSessionLeaseRecord, error) {
	row := s.db.QueryRowContext(ctx, `
		UPDATE berth_work_session_leases
		SET lease_epoch = lease_epoch + 1,
		    rev_seq = $2,
		    expires_at = $3
		WHERE lease_id = $1 AND revoked_at IS NULL AND expires_at > NOW()
		RETURNING `+leaseSelectCols, leaseID, revSeq, newExpiresAt)
	return scanLeaseRecord(row)
}

func (s *sqlEdgeLeaseStore) RenewLeaseRecordWithExpectedEpoch(
	ctx context.Context,
	leaseID string,
	expectedEpoch int64,
	expectedIngressID int64,
	expectedLandingID int64,
	newExpiresAt time.Time,
	revSeq int64,
) (*WorkSessionLeaseRecord, error) {
	row := s.db.QueryRowContext(ctx, `
		UPDATE berth_work_session_leases
		SET lease_epoch = lease_epoch + 1,
		    rev_seq = $2,
		    expires_at = $3
		WHERE lease_id = $1
		  AND revoked_at IS NULL
		  AND expires_at > NOW()
		  AND lease_epoch = $4
		  AND ingress_node_id = $5
		  AND landing_node_id = $6
		RETURNING `+leaseSelectCols, leaseID, revSeq, newExpiresAt, expectedEpoch, expectedIngressID, expectedLandingID)
	rec, err := scanLeaseRecord(row)
	if errors.Is(err, ErrEdgeLeaseNotFound) {
		cur, gErr := s.GetLease(ctx, leaseID)
		if gErr == nil && cur != nil && cur.RevokedAt == nil {
			if cur.IngressNodeID <= 0 || cur.LandingNodeID <= 0 {
				return nil, ErrEdgeLeaseRevoked
			}
			if cur.LeaseEpoch != expectedEpoch || cur.IngressNodeID != expectedIngressID || cur.LandingNodeID != expectedLandingID {
				return nil, ErrEdgeLeaseConflict
			}
		}
	}
	return rec, err
}

func (s *sqlEdgeLeaseStore) RenewLeaseRecordWithRoute(
	ctx context.Context,
	leaseID string,
	expectedEpoch int64,
	expectedIngressID int64,
	expectedLandingID int64,
	newExpiresAt time.Time,
	revSeq int64,
	ingressNodeID int64,
	routeChain []edgeproto.RouteHop,
) (*WorkSessionLeaseRecord, error) {
	if !isAllowedLogicalRouteChain(routeChain) {
		return nil, ErrEdgeLeaseRevoked
	}
	routeJSON, err := json.Marshal(routeChain)
	if err != nil {
		return nil, err
	}
	var nullIngress sql.NullInt64
	if ingressNodeID > 0 {
		nullIngress = sql.NullInt64{Int64: ingressNodeID, Valid: true}
	}
	row := s.db.QueryRowContext(ctx, `
		UPDATE berth_work_session_leases
		SET lease_epoch = lease_epoch + 1,
		    rev_seq = $2,
		    expires_at = $3,
		    ingress_node_id = $4,
		    route_chain = $5
		WHERE lease_id = $1
		  AND revoked_at IS NULL
		  AND expires_at > NOW()
		  AND lease_epoch = $6
		  AND ingress_node_id = $7
		  AND landing_node_id = $8
		RETURNING `+leaseSelectCols, leaseID, revSeq, newExpiresAt, nullIngress, string(routeJSON), expectedEpoch, expectedIngressID, expectedLandingID)
	rec, err := scanLeaseRecord(row)
	if errors.Is(err, ErrEdgeLeaseNotFound) {
		cur, gErr := s.GetLease(ctx, leaseID)
		if gErr == nil && cur != nil && cur.RevokedAt == nil {
			if cur.IngressNodeID <= 0 || cur.LandingNodeID <= 0 {
				return nil, ErrEdgeLeaseRevoked
			}
			if cur.LeaseEpoch != expectedEpoch || cur.IngressNodeID != expectedIngressID || cur.LandingNodeID != expectedLandingID {
				return nil, ErrEdgeLeaseConflict
			}
		}
	}
	return rec, err
}

func (s *sqlEdgeLeaseStore) RevokeLeaseRecord(ctx context.Context, leaseID string, revokedAt time.Time) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `
		UPDATE berth_work_session_leases
		SET revoked_at = COALESCE(revoked_at, $2)
		WHERE lease_id = $1`, leaseID, revokedAt)
	if err != nil {
		return 0, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return 0, ErrEdgeLeaseNotFound
	}
	var seq int64
	if err := tx.QueryRowContext(ctx, `
		UPDATE berth_edge_revocation_state
		SET rev_seq = rev_seq + 1, updated_at = NOW()
		WHERE id = 1
		RETURNING rev_seq`).Scan(&seq); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return seq, nil
}

func (s *sqlEdgeLeaseStore) ListActiveRevokedLeaseIDs(ctx context.Context, now time.Time) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT lease_id::text
		FROM berth_work_session_leases
		WHERE revoked_at IS NOT NULL AND expires_at > $1
		ORDER BY lease_id ASC`, now)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]string, 0, 16)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ---------- In-Memory BerthEdgeLeaseStore (for unit/E2E tests) ----------

type MemoryEdgeLeaseStore struct {
	mu        sync.Mutex
	revSeqPtr *int64
	leases    map[string]*WorkSessionLeaseRecord
}

func NewMemoryEdgeLeaseStore(revSeqPtr *int64) *MemoryEdgeLeaseStore {
	if revSeqPtr == nil {
		v := int64(1)
		revSeqPtr = &v
	}
	return &MemoryEdgeLeaseStore{
		revSeqPtr: revSeqPtr,
		leases:    make(map[string]*WorkSessionLeaseRecord),
	}
}

func (m *MemoryEdgeLeaseStore) CurrentRevSeq(context.Context) (int64, error) {
	return atomic.LoadInt64(m.revSeqPtr), nil
}

func (m *MemoryEdgeLeaseStore) BumpRevSeq(context.Context) (int64, error) {
	return atomic.AddInt64(m.revSeqPtr, 1), nil
}

func cloneLeaseRecord(rec *WorkSessionLeaseRecord) *WorkSessionLeaseRecord {
	if rec == nil {
		return nil
	}
	cp := *rec
	if rec.RouteChain != nil {
		cp.RouteChain = append([]edgeproto.RouteHop(nil), rec.RouteChain...)
	}
	if rec.RevokedAt != nil {
		t := *rec.RevokedAt
		cp.RevokedAt = &t
	}
	return &cp
}

func (m *MemoryEdgeLeaseStore) InsertLease(_ context.Context, rec WorkSessionLeaseRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.leases[rec.LeaseID] = cloneLeaseRecord(&rec)
	return nil
}

func (m *MemoryEdgeLeaseStore) GetLease(_ context.Context, leaseID string) (*WorkSessionLeaseRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.leases[leaseID]
	if !ok {
		return nil, ErrEdgeLeaseNotFound
	}
	return cloneLeaseRecord(rec), nil
}

func (m *MemoryEdgeLeaseStore) RenewLeaseRecord(_ context.Context, leaseID string, newExpiresAt time.Time, revSeq int64) (*WorkSessionLeaseRecord, error) {
	return m.RenewLeaseRecordWithExpectedEpoch(context.Background(), leaseID, 0, 0, 0, newExpiresAt, revSeq)
}

func (m *MemoryEdgeLeaseStore) RenewLeaseRecordWithExpectedEpoch(
	_ context.Context,
	leaseID string,
	expectedEpoch int64,
	expectedIngressID int64,
	expectedLandingID int64,
	newExpiresAt time.Time,
	revSeq int64,
) (*WorkSessionLeaseRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.leases[leaseID]
	if !ok {
		return nil, ErrEdgeLeaseNotFound
	}
	if rec.RevokedAt != nil || (!rec.ExpiresAt.IsZero() && !time.Now().Before(rec.ExpiresAt)) {
		return nil, ErrEdgeLeaseRevoked
	}
	if (expectedIngressID > 0 && rec.IngressNodeID <= 0) || (expectedLandingID > 0 && rec.LandingNodeID <= 0) {
		return nil, ErrEdgeLeaseRevoked
	}
	if (expectedEpoch > 0 && rec.LeaseEpoch != expectedEpoch) ||
		(expectedIngressID > 0 && rec.IngressNodeID != expectedIngressID) ||
		(expectedLandingID > 0 && rec.LandingNodeID != expectedLandingID) {
		return nil, ErrEdgeLeaseConflict
	}
	// Reject persisted legacy multi-hop transit routes (physical transit hops retired under HarborFabric
	// two-layer peer separation), while permitting the tightly-scoped signed 3-hop BRT2 hub handoff.
	if !isAllowedLogicalRouteChain(rec.RouteChain) {
		return nil, ErrEdgeLeaseRevoked
	}
	rec.LeaseEpoch++
	rec.RevSeq = revSeq
	rec.ExpiresAt = newExpiresAt
	return cloneLeaseRecord(rec), nil
}

func (m *MemoryEdgeLeaseStore) RenewLeaseRecordWithRoute(
	_ context.Context,
	leaseID string,
	expectedEpoch int64,
	expectedIngressID int64,
	expectedLandingID int64,
	newExpiresAt time.Time,
	revSeq int64,
	ingressNodeID int64,
	routeChain []edgeproto.RouteHop,
) (*WorkSessionLeaseRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.leases[leaseID]
	if !ok {
		return nil, ErrEdgeLeaseNotFound
	}
	if rec.RevokedAt != nil || (!rec.ExpiresAt.IsZero() && !time.Now().Before(rec.ExpiresAt)) {
		return nil, ErrEdgeLeaseRevoked
	}
	if (expectedIngressID > 0 && rec.IngressNodeID <= 0) || (expectedLandingID > 0 && rec.LandingNodeID <= 0) {
		return nil, ErrEdgeLeaseRevoked
	}
	if (expectedEpoch > 0 && rec.LeaseEpoch != expectedEpoch) ||
		(expectedIngressID > 0 && rec.IngressNodeID != expectedIngressID) ||
		(expectedLandingID > 0 && rec.LandingNodeID != expectedLandingID) {
		return nil, ErrEdgeLeaseConflict
	}
	if !isAllowedLogicalRouteChain(routeChain) {
		return nil, ErrEdgeLeaseRevoked
	}
	rec.LeaseEpoch++
	rec.RevSeq = revSeq
	rec.ExpiresAt = newExpiresAt
	rec.IngressNodeID = ingressNodeID
	rec.RouteChain = append([]edgeproto.RouteHop(nil), routeChain...)
	return cloneLeaseRecord(rec), nil
}

func (m *MemoryEdgeLeaseStore) RevokeLeaseRecord(_ context.Context, leaseID string, revokedAt time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.leases[leaseID]
	if !ok {
		return 0, ErrEdgeLeaseNotFound
	}
	if rec.RevokedAt == nil {
		t := revokedAt
		rec.RevokedAt = &t
	}
	return atomic.AddInt64(m.revSeqPtr, 1), nil
}

func (m *MemoryEdgeLeaseStore) ListActiveRevokedLeaseIDs(_ context.Context, now time.Time) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0)
	for _, rec := range m.leases {
		if rec.RevokedAt != nil && rec.ExpiresAt.After(now) {
			out = append(out, rec.LeaseID)
		}
	}
	sort.Strings(out)
	return out, nil
}
