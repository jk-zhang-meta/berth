package service

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jk-zhang-meta/berth/internal/pkg/edgeproto"
	infraerrors "github.com/jk-zhang-meta/berth/internal/pkg/errors"
	"github.com/lib/pq"
)

const (
	GrantStatusPending        = "pending"
	GrantStatusActive         = "active"
	GrantStatusPaused         = "paused"
	GrantStatusRevoked        = "revoked"
	GrantStatusRejected       = "rejected"
	GrantStatusExpired        = "expired"
	GrantStatusQuotaExhausted = "quota_exhausted"

	ProxySourceTypeExternal          = "external_proxy"
	ProxySourceTypeEdgeLandingGrant  = "edge_landing_grant"
	ProxySourceTypeMarketplaceRental = "marketplace_rental"

	DefaultGrantSliceBytes int64 = 16 * 1024 * 1024 // 16 MiB disjoint slice cap (Codex Blocker #1.5)
)

var (
	ErrLandingGrantInvalid        = infraerrors.New(http.StatusBadRequest, "LANDING_GRANT_INVALID", "Invalid landing grant request")
	ErrLandingGrantNotFound       = infraerrors.New(http.StatusNotFound, "LANDING_GRANT_NOT_FOUND", "Landing grant not found")
	ErrLandingGrantForbidden      = infraerrors.New(http.StatusForbidden, "LANDING_GRANT_FORBIDDEN", "Landing grant access forbidden")
	ErrLandingGrantQuotaExhausted = infraerrors.New(http.StatusForbidden, "LANDING_GRANT_QUOTA_EXHAUSTED", "Landing grant or node byte quota exhausted")
	ErrLandingGrantExpired        = infraerrors.New(http.StatusForbidden, "LANDING_GRANT_EXPIRED", "Landing grant has expired")
	ErrLandingGrantInactive       = infraerrors.New(http.StatusForbidden, "LANDING_GRANT_INACTIVE", "Landing grant is not active")
	ErrLandingGrantPendingExists  = infraerrors.New(http.StatusConflict, "LANDING_GRANT_PENDING_EXISTS", "A pending application for this landing node already exists")
	ErrLandingGrantActiveExists   = infraerrors.New(http.StatusConflict, "LANDING_GRANT_ACTIVE_EXISTS", "An active grant for this landing node already exists")
	ErrLandingGrantNotPending     = infraerrors.New(http.StatusBadRequest, "LANDING_GRANT_NOT_PENDING", "Landing grant is not in pending state")
)

// LandingNodeGrant maps to berth_landing_node_grants with redacted node/proxy summary.
type LandingNodeGrant struct {
	ID               int64      `json:"id"`
	NodeID           int64      `json:"node_id"`
	NodeName         string     `json:"node_name,omitempty"`
	NodeStatus       string     `json:"node_status,omitempty"`
	NodeExitIP       string     `json:"node_exit_ip,omitempty"` // populated for admin views only; redacted for users
	ExitCountryCode  string     `json:"exit_country_code,omitempty"`
	ExitTimezone     string     `json:"exit_timezone,omitempty"`
	ExitLocale       string     `json:"exit_locale,omitempty"`
	GranteeUserID    int64      `json:"grantee_user_id"`
	GranteeEmail     string     `json:"grantee_email,omitempty"`
	GranteeUsername  string     `json:"grantee_username,omitempty"`
	GrantedByAdminID *int64     `json:"granted_by_admin_id,omitempty"`
	ProxyID          *int64     `json:"proxy_id,omitempty"`
	ExpiresAt        *time.Time `json:"expires_at,omitempty"`
	MaxBytes         int64      `json:"max_bytes"`
	UsedBytes        int64      `json:"used_bytes"`
	ReservedBytes    int64      `json:"reserved_bytes"`
	RemainingBytes   int64      `json:"remaining_bytes"` // -1 if unlimited
	MaxAccounts      int        `json:"max_accounts"`
	MaxRPM           int        `json:"max_rpm"`
	MaxConcurrency   int        `json:"max_concurrency"`
	Status           string     `json:"status"`
	Notes            string     `json:"notes"`
	RequestReason    string     `json:"request_reason,omitempty"`
	ReviewNote       string     `json:"review_note,omitempty"`
	ReviewedAt       *time.Time `json:"reviewed_at,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at"`
}

// AvailableLandingNode is a strictly redacted landing node summary shown to normal users
// when applying for landing access (never exposes raw exit IP, public address, or keys).
type AvailableLandingNode struct {
	ID                int64  `json:"id"`
	Name              string `json:"name"`
	ExitCountryCode   string `json:"exit_country_code"`
	ExitTimezone      string `json:"exit_timezone"`
	ExitLocale        string `json:"exit_locale"`
	Status            string `json:"status"`
	HasActiveGrant    bool   `json:"has_active_grant"`
	HasPendingRequest bool   `json:"has_pending_request"`
}

// ApplyLandingGrantInput carries a normal user's application for a landing node.
type ApplyLandingGrantInput struct {
	NodeID        int64  `json:"node_id"`
	GranteeUserID int64  `json:"-"`
	RequestReason string `json:"request_reason"`
	MaxAccounts   int    `json:"max_accounts"`
	MaxBytes      int64  `json:"max_bytes"`
}

// ApproveLandingGrantInput carries admin parameters when approving a pending application.
type ApproveLandingGrantInput struct {
	GrantID        int64      `json:"-"`
	AdminID        int64      `json:"-"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	MaxBytes       *int64     `json:"max_bytes,omitempty"`
	MaxAccounts    *int       `json:"max_accounts,omitempty"`
	MaxRPM         *int       `json:"max_rpm,omitempty"`
	MaxConcurrency *int       `json:"max_concurrency,omitempty"`
	ReviewNote     string     `json:"review_note"`
	Notes          string     `json:"notes"`
}

func (g *LandingNodeGrant) computeRemaining() {
	if g.MaxBytes <= 0 {
		g.RemainingBytes = -1
		return
	}
	rem := g.MaxBytes - g.UsedBytes - g.ReservedBytes
	if rem < 0 {
		rem = 0
	}
	g.RemainingBytes = rem
}

// HasUnconsumedQuota reports whether the grant still has unconsumed byte quota
// (MaxBytes <= 0 for unlimited, or MaxBytes - UsedBytes > 0), including bytes
// already reserved in a local slice on the grant's bound landing node.
func (g *LandingNodeGrant) HasUnconsumedQuota() bool {
	if g == nil || g.MaxBytes <= 0 {
		return true
	}
	return g.MaxBytes-g.UsedBytes > 0
}

// CreateLandingGrantInput carries admin creation inputs for a landing node grant.
type CreateLandingGrantInput struct {
	NodeID           int64      `json:"node_id"`
	GranteeUserID    int64      `json:"grantee_user_id"`
	GrantedByAdminID int64      `json:"-"`
	ExpiresAt        *time.Time `json:"expires_at,omitempty"`
	MaxBytes         int64      `json:"max_bytes"`
	MaxAccounts      int        `json:"max_accounts"`
	MaxRPM           int        `json:"max_rpm"`
	MaxConcurrency   int        `json:"max_concurrency"`
	Notes            string     `json:"notes"`
}

// GrantSliceReservation is the atomic disjoint slice returned to a Landing node.
type GrantSliceReservation struct {
	SliceID             string     `json:"slice_id"`
	GrantID             int64      `json:"grant_id"`
	NodeID              int64      `json:"node_id"`
	GrantedBytes        int64      `json:"granted_bytes"`
	ExpiresAt           *time.Time `json:"expires_at,omitempty"`
	GrantRemainingBytes int64      `json:"grant_remaining_bytes"` // -1 if unlimited
	NodeRemainingBytes  int64      `json:"node_remaining_bytes"`  // -1 if unlimited
}

// LandingGrantRuntimeLimit carries active grant concurrency/RPM enforcement caps
// pushed to Landing nodes on heartbeat (K-1).
type LandingGrantRuntimeLimit struct {
	GrantID        int64 `json:"grant_id"`
	MaxConcurrency int   `json:"max_concurrency"`
	MaxRPM         int   `json:"max_rpm"`
}

// GrantUsageCommitResult reports the idempotent settlement result for a usage receipt.
type GrantUsageCommitResult struct {
	ReceiptID           string `json:"receipt_id"`
	GrantID             int64  `json:"grant_id"`
	Duplicate           bool   `json:"duplicate"`
	ChargedBytes        int64  `json:"charged_bytes"`
	GrantUsedBytes      int64  `json:"grant_used_bytes"`
	GrantRemainingBytes int64  `json:"grant_remaining_bytes"`
	Status              string `json:"status"`
	// Immutable settled receipt fields returned on BOTH fresh commit and duplicate replay
	// so post-settlement marketplace billing always debits the exact original settled receipt!
	SettledNodeID     int64     `json:"-"`
	SettledLeaseID    string    `json:"-"`
	SettledAccountID  int64     `json:"-"`
	SettledTotalCost  float64   `json:"-"`
	SettledStatusCode int       `json:"-"`
	SettledCreatedAt  time.Time `json:"-"`
}

// BerthLandingGrantStore abstracts transactional persistence for Admin Landing Grants.
type BerthLandingGrantStore interface {
	CreateGrant(ctx context.Context, in CreateLandingGrantInput) (*LandingNodeGrant, error)
	ApplyForLandingNode(ctx context.Context, in ApplyLandingGrantInput) (*LandingNodeGrant, error)
	CancelPendingApplication(ctx context.Context, grantID, userID int64) error
	ApproveGrant(ctx context.Context, in ApproveLandingGrantInput) (*LandingNodeGrant, error)
	RejectGrant(ctx context.Context, grantID, adminID int64, reviewNote string) (*LandingNodeGrant, error)
	ListAvailableLandingNodes(ctx context.Context, userID int64) ([]AvailableLandingNode, error)
	GetGrant(ctx context.Context, grantID int64) (*LandingNodeGrant, error)
	ListGrants(ctx context.Context, userIDFilter int64) ([]LandingNodeGrant, error)
	ListRevokedGrantIDs(ctx context.Context) ([]int64, error)
	RevokeGrant(ctx context.Context, grantID int64, reason string) (newRevSeq int64, err error)
	ReserveGrantByteSlice(ctx context.Context, grantID, nodeID, requestedBytes int64, now time.Time) (*GrantSliceReservation, error)
	CommitGrantUsageReceipt(ctx context.Context, receipt edgeproto.UsageReceipt) (*GrantUsageCommitResult, error)
}

// BerthLandingGrantService coordinates Admin Landing Node Grants, materialized
// user-bindable proxies rows, atomic disjoint byte-slice reservation, and
// idempotent usage settlement.
type BerthLandingGrantService struct {
	store               BerthLandingGrantStore
	onGrantRevoked      func(ctx context.Context, grantID int64, newRevSeq int64)
	lastExpirySweepUnix atomic.Int64
}

// NewBerthLandingGrantService constructs a PostgreSQL-backed BerthLandingGrantService.
func NewBerthLandingGrantService(db *sql.DB) *BerthLandingGrantService {
	return &BerthLandingGrantService{store: &sqlLandingGrantStore{db: db}}
}

// NewBerthLandingGrantServiceWithStore constructs a service backed by a custom store.
func NewBerthLandingGrantServiceWithStore(store BerthLandingGrantStore) *BerthLandingGrantService {
	return &BerthLandingGrantService{store: store}
}

type landingGrantNodeLimitsStore interface {
	ListActiveNodeGrantLimits(ctx context.Context, nodeID int64) ([]LandingGrantRuntimeLimit, error)
}

// ListActiveNodeGrantLimits returns concurrency/RPM limits for all active grants
// targeting nodeID so Landing nodes enforce them via AdmissionGate (K-1).
func (s *BerthLandingGrantService) ListActiveNodeGrantLimits(ctx context.Context, nodeID int64) ([]LandingGrantRuntimeLimit, error) {
	if s == nil || s.store == nil || nodeID <= 0 {
		return nil, nil
	}
	if fastStore, ok := s.store.(landingGrantNodeLimitsStore); ok {
		return fastStore.ListActiveNodeGrantLimits(ctx, nodeID)
	}
	grants, err := s.store.ListGrants(ctx, 0)
	if err != nil {
		return nil, err
	}
	out := make([]LandingGrantRuntimeLimit, 0)
	for _, g := range grants {
		if g.NodeID != nodeID || g.Status != GrantStatusActive {
			continue
		}
		// Include ALL active grants (even when MaxConcurrency/MaxRPM == 0) so Landing nodes
		// can distinguish an explicit unlimited policy from an uninitialized policy cache.
		out = append(out, LandingGrantRuntimeLimit{
			GrantID:        g.ID,
			MaxConcurrency: g.MaxConcurrency,
			MaxRPM:         g.MaxRPM,
		})
	}
	return out, nil
}

type landingGrantExpirySyncStore interface {
	RefreshGrantExpiry(ctx context.Context, grantID, nodeID int64, now time.Time) (*GrantSliceReservation, error)
}

type landingGrantExpirySweepStore interface {
	ExpireDueGrants(ctx context.Context, now time.Time) (int, error)
}

// ExpireDueGrants transitions expired active grants to 'expired', releases their unused
// reserved_bytes back to berth_edge_nodes.reserved_bytes_month (node-before-grant lock order),
// deactivates linked proxies, and bumps rev_seq.
func (s *BerthLandingGrantService) ExpireDueGrants(ctx context.Context, now time.Time) (int, error) {
	if s == nil || s.store == nil {
		return 0, nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	if sweepStore, ok := s.store.(landingGrantExpirySweepStore); ok {
		return sweepStore.ExpireDueGrants(ctx, now)
	}
	return 0, nil
}

// SweepExpiredGrantsIfDue runs ExpireDueGrants at most once per minInterval so
// idle expired grants release reserved node bandwidth promptly without adding hot-path contention.
func (s *BerthLandingGrantService) SweepExpiredGrantsIfDue(ctx context.Context, now time.Time, minInterval time.Duration) (int, error) {
	if s == nil || s.store == nil {
		return 0, nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	if minInterval <= 0 {
		minInterval = 30 * time.Second
	}
	nowSec := now.Unix()
	prev := s.lastExpirySweepUnix.Load()
	if prev > 0 && nowSec-prev < int64(minInterval.Seconds()) {
		return 0, nil
	}
	if !s.lastExpirySweepUnix.CompareAndSwap(prev, nowSec) {
		return 0, nil
	}
	return s.ExpireDueGrants(ctx, now)
}

// RefreshGrantExpiry returns the authoritative active grant expiry with 0 newly reserved bytes
// so an upgraded Edge holding unused local bytes behind a stale R6 30-minute slice expiry can
// recover its balance even when Central's grant or node byte quota is already 100% reserved.
func (s *BerthLandingGrantService) RefreshGrantExpiry(
	ctx context.Context,
	grantID, nodeID int64,
	now time.Time,
) (*GrantSliceReservation, error) {
	if grantID <= 0 || nodeID <= 0 {
		return nil, ErrLandingGrantInvalid
	}
	if now.IsZero() {
		now = time.Now()
	}
	if syncStore, ok := s.store.(landingGrantExpirySyncStore); ok {
		return syncStore.RefreshGrantExpiry(ctx, grantID, nodeID, now)
	}
	return nil, errors.New("berth landing grant store does not support expiry-only refresh")
}

type landingGrantIdempotentSliceStore interface {
	ReserveGrantByteSliceWithOp(ctx context.Context, grantID, nodeID, requestedBytes int64, operationID string, now time.Time) (*GrantSliceReservation, error)
}

// ReserveGrantByteSliceWithOp atomically reserves a disjoint byte slice with
// optional idempotent operation_id deduplication (K-4).
func (s *BerthLandingGrantService) ReserveGrantByteSliceWithOp(
	ctx context.Context,
	grantID, nodeID, requestedBytes int64,
	operationID string,
	now time.Time,
) (*GrantSliceReservation, error) {
	if grantID <= 0 || nodeID <= 0 {
		return nil, ErrLandingGrantInvalid
	}
	if requestedBytes <= 0 {
		requestedBytes = DefaultGrantSliceBytes
	}
	if now.IsZero() {
		now = time.Now()
	}
	operationID = strings.TrimSpace(operationID)
	if operationID != "" {
		if idemStore, ok := s.store.(landingGrantIdempotentSliceStore); ok {
			return idemStore.ReserveGrantByteSliceWithOp(ctx, grantID, nodeID, requestedBytes, operationID, now)
		}
	}
	return s.store.ReserveGrantByteSlice(ctx, grantID, nodeID, requestedBytes, now)
}

// SetOnGrantRevoked registers an optional hook notified after grant revocation bumps rev_seq.
func (s *BerthLandingGrantService) SetOnGrantRevoked(fn func(ctx context.Context, grantID int64, newRevSeq int64)) {
	s.onGrantRevoked = fn
}

func (s *BerthLandingGrantService) CreateGrant(ctx context.Context, in CreateLandingGrantInput) (*LandingNodeGrant, error) {
	if in.NodeID <= 0 || in.GranteeUserID <= 0 {
		return nil, fmt.Errorf("%w: node_id and grantee_user_id are required", ErrLandingGrantInvalid)
	}
	if in.MaxBytes < 0 || in.MaxRPM < 0 || in.MaxConcurrency < 0 {
		return nil, fmt.Errorf("%w: limits must be >= 0", ErrLandingGrantInvalid)
	}
	if in.MaxAccounts <= 0 {
		in.MaxAccounts = 1
	}
	in.Notes = strings.TrimSpace(in.Notes)
	return s.store.CreateGrant(ctx, in)
}

func (s *BerthLandingGrantService) ListAvailableLandingNodes(ctx context.Context, userID int64) ([]AvailableLandingNode, error) {
	if userID <= 0 {
		return nil, ErrLandingGrantForbidden
	}
	return s.store.ListAvailableLandingNodes(ctx, userID)
}

func (s *BerthLandingGrantService) ApplyForLandingNode(ctx context.Context, in ApplyLandingGrantInput) (*LandingNodeGrant, error) {
	if in.NodeID <= 0 || in.GranteeUserID <= 0 {
		return nil, fmt.Errorf("%w: node_id is required", ErrLandingGrantInvalid)
	}
	if in.MaxBytes < 0 {
		return nil, fmt.Errorf("%w: max_bytes must be >= 0", ErrLandingGrantInvalid)
	}
	if in.MaxAccounts <= 0 {
		in.MaxAccounts = 1
	}
	in.RequestReason = strings.TrimSpace(in.RequestReason)
	if len(in.RequestReason) > 1000 {
		in.RequestReason = in.RequestReason[:1000]
	}
	return s.store.ApplyForLandingNode(ctx, in)
}

func (s *BerthLandingGrantService) CancelPendingApplication(ctx context.Context, grantID, userID int64) error {
	if grantID <= 0 || userID <= 0 {
		return ErrLandingGrantInvalid
	}
	return s.store.CancelPendingApplication(ctx, grantID, userID)
}

func (s *BerthLandingGrantService) ApproveGrant(ctx context.Context, in ApproveLandingGrantInput) (*LandingNodeGrant, error) {
	if in.GrantID <= 0 || in.AdminID <= 0 {
		return nil, ErrLandingGrantInvalid
	}
	if in.MaxBytes != nil && *in.MaxBytes < 0 {
		return nil, fmt.Errorf("%w: max_bytes must be >= 0", ErrLandingGrantInvalid)
	}
	if in.MaxAccounts != nil && *in.MaxAccounts < 1 {
		return nil, fmt.Errorf("%w: max_accounts must be >= 1", ErrLandingGrantInvalid)
	}
	if in.MaxRPM != nil && *in.MaxRPM < 0 {
		return nil, fmt.Errorf("%w: max_rpm must be >= 0", ErrLandingGrantInvalid)
	}
	if in.MaxConcurrency != nil && *in.MaxConcurrency < 0 {
		return nil, fmt.Errorf("%w: max_concurrency must be >= 0", ErrLandingGrantInvalid)
	}
	in.ReviewNote = strings.TrimSpace(in.ReviewNote)
	in.Notes = strings.TrimSpace(in.Notes)
	return s.store.ApproveGrant(ctx, in)
}

func (s *BerthLandingGrantService) RejectGrant(ctx context.Context, grantID, adminID int64, reviewNote string) (*LandingNodeGrant, error) {
	if grantID <= 0 || adminID <= 0 {
		return nil, ErrLandingGrantInvalid
	}
	return s.store.RejectGrant(ctx, grantID, adminID, strings.TrimSpace(reviewNote))
}

func (s *BerthLandingGrantService) GetGrant(ctx context.Context, grantID int64) (*LandingNodeGrant, error) {
	if grantID <= 0 {
		return nil, ErrLandingGrantInvalid
	}
	return s.store.GetGrant(ctx, grantID)
}

func (s *BerthLandingGrantService) ListAdminGrants(ctx context.Context) ([]LandingNodeGrant, error) {
	return s.store.ListGrants(ctx, 0)
}

func (s *BerthLandingGrantService) ListUserGrants(ctx context.Context, userID int64) ([]LandingNodeGrant, error) {
	if userID <= 0 {
		return nil, ErrLandingGrantForbidden
	}
	return s.store.ListGrants(ctx, userID)
}

func (s *BerthLandingGrantService) ListRevokedGrantIDs(ctx context.Context) ([]int64, error) {
	return s.store.ListRevokedGrantIDs(ctx)
}

func (s *BerthLandingGrantService) RevokeGrant(ctx context.Context, grantID int64, reason string) (int64, error) {
	if grantID <= 0 {
		return 0, ErrLandingGrantInvalid
	}
	revSeq, err := s.store.RevokeGrant(ctx, grantID, strings.TrimSpace(reason))
	if err != nil {
		return 0, err
	}
	if s.onGrantRevoked != nil {
		s.onGrantRevoked(ctx, grantID, revSeq)
	}
	return revSeq, nil
}

// ReserveGrantByteSlice atomically reserves a disjoint byte slice against BOTH
// grant.max_bytes and node.max_bytes_month in a single transaction (Codex Blocker #1.5).
func (s *BerthLandingGrantService) ReserveGrantByteSlice(
	ctx context.Context,
	grantID, nodeID, requestedBytes int64,
	now time.Time,
) (*GrantSliceReservation, error) {
	if grantID <= 0 || nodeID <= 0 {
		return nil, ErrLandingGrantInvalid
	}
	if requestedBytes <= 0 || requestedBytes > DefaultGrantSliceBytes {
		requestedBytes = DefaultGrantSliceBytes
	}
	if now.IsZero() {
		now = time.Now()
	}
	return s.store.ReserveGrantByteSlice(ctx, grantID, nodeID, requestedBytes, now)
}

// validateUsageReceipt enforces the exact field and PostgreSQL column constraints required
// by CommitGrantUsageReceipt (used at BOTH IngestUsageOutbox pre-telemetry boundary and
// CommitGrantUsageReceipt so an invalid receipt can never trigger billing before rejection).
func validateUsageReceipt(receipt edgeproto.UsageReceipt) error {
	if strings.TrimSpace(receipt.ReceiptID) == "" || receipt.NodeID <= 0 {
		return ErrLandingGrantInvalid
	}
	if receipt.GrantID < 0 || receipt.UserID < 0 || receipt.APIKeyID < 0 ||
		receipt.AccountID < 0 || receipt.WorkSessionID < 0 ||
		receipt.IngressBytes < 0 || receipt.EgressBytes < 0 || receipt.TotalBytes < 0 ||
		receipt.IngressBytes > math.MaxInt64-receipt.EgressBytes ||
		receipt.InputTokens < 0 || receipt.InputTokens > math.MaxInt32 ||
		receipt.OutputTokens < 0 || receipt.OutputTokens > math.MaxInt32 ||
		receipt.CacheCreationTokens < 0 || receipt.CacheCreationTokens > math.MaxInt32 ||
		receipt.CacheReadTokens < 0 || receipt.CacheReadTokens > math.MaxInt32 ||
		receipt.RequestCount < 0 || receipt.RequestCount > math.MaxInt32 ||
		receipt.TTFTMs < 0 || receipt.TTFTMs > math.MaxInt32 ||
		receipt.DurationMs < 0 || receipt.DurationMs > math.MaxInt32 ||
		receipt.StatusCode < 0 || receipt.StatusCode > math.MaxInt32 {
		return ErrLandingGrantInvalid
	}
	return nil
}

// CommitGrantUsageReceipt idempotently persists a Landing usage receipt keyed by receipt_id
// and settles reserved/used byte counters on both the grant and edge node.
func (s *BerthLandingGrantService) CommitGrantUsageReceipt(ctx context.Context, receipt edgeproto.UsageReceipt) (*GrantUsageCommitResult, error) {
	if err := validateUsageReceipt(receipt); err != nil || receipt.GrantID <= 0 {
		return nil, ErrLandingGrantInvalid
	}
	if receipt.TotalBytes == 0 {
		receipt.TotalBytes = receipt.IngressBytes + receipt.EgressBytes
	}
	return s.store.CommitGrantUsageReceipt(ctx, receipt)
}

// ---------- PostgreSQL BerthLandingGrantStore ----------

type sqlLandingGrantStore struct {
	db *sql.DB
}

func (s *sqlLandingGrantStore) CreateGrant(ctx context.Context, in CreateLandingGrantInput) (*LandingNodeGrant, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	// Lock & verify edge node carries landing role and is not suspended.
	var nodeName, status, exitIP, exitCC, exitTZ string
	var roles []string
	err = tx.QueryRowContext(ctx, `
		SELECT name, status, roles, exit_ip, exit_country_code, exit_timezone
		FROM berth_edge_nodes
		WHERE id = $1
		FOR UPDATE`, in.NodeID).Scan(&nodeName, &status, pq.Array(&roles), &exitIP, &exitCC, &exitTZ)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrEdgeZoneNotFound
		}
		return nil, err
	}
	if status == EdgeNodeStatusSuspended {
		return nil, fmt.Errorf("%w: landing node %s is suspended", ErrLandingGrantInvalid, nodeName)
	}
	hasLanding := false
	for _, r := range roles {
		if r == EdgeRoleLanding || r == EdgeRoleCompat {
			hasLanding = true
			break
		}
	}
	if !hasLanding {
		return nil, fmt.Errorf("%w: node %s does not have landing role", ErrLandingGrantInvalid, nodeName)
	}

	// Prevent duplicate active landing grants & proxies for the same (grantee_user_id, node_id).
	var activeCount int
	if err := tx.QueryRowContext(ctx, `
		SELECT COUNT(1)
		FROM berth_landing_node_grants
		WHERE grantee_user_id = $1 AND node_id = $2
		  AND status = 'active'
		  AND (expires_at IS NULL OR expires_at > NOW())`,
		in.GranteeUserID, in.NodeID).Scan(&activeCount); err != nil {
		return nil, err
	}
	if activeCount > 0 {
		return nil, ErrLandingGrantActiveExists
	}

	var adminID sql.NullInt64
	if in.GrantedByAdminID > 0 {
		adminID = sql.NullInt64{Int64: in.GrantedByAdminID, Valid: true}
	}

	// Auto-supersede any pending application for the same (grantee_user_id, node_id) so
	// approving it later can never materialize a second duplicate edge-landing proxy.
	if _, err := tx.ExecContext(ctx, `
		UPDATE berth_landing_node_grants
		SET status = 'rejected',
		    granted_by_admin_id = COALESCE(granted_by_admin_id, $3),
		    review_note = CASE
		        WHEN COALESCE(review_note, '') = '' THEN 'superseded by direct admin grant'
		        ELSE review_note || ' | superseded by direct admin grant'
		    END,
		    reviewed_at = COALESCE(reviewed_at, NOW()),
		    updated_at = NOW()
		WHERE grantee_user_id = $1 AND node_id = $2 AND status = 'pending'`,
		in.GranteeUserID, in.NodeID, adminID); err != nil {
		return nil, err
	}

	// Materialize a redacted, credential-free user-bindable proxies projection.
	proxyName := formatEdgeLandingProxyName(nodeName, in.GranteeUserID)
	proxyHost := EdgeInternalProxyHost(in.NodeID)
	var proxyID int64
	err = tx.QueryRowContext(ctx, `
		INSERT INTO proxies (
			name, protocol, host, port, username, password, status,
			max_accounts, max_rpm, max_concurrency,
			exit_ip, exit_country_code, exit_timezone, exit_checked_at, expires_at,
			edge_node_id, source_type
		) VALUES ($1, 'https', $2, 443, NULL, NULL, 'active', $3, $4, $5, $6, $7, $8, NOW(), $9, $10, $11)
		RETURNING id`,
		proxyName, proxyHost, in.MaxAccounts, in.MaxRPM, in.MaxConcurrency,
		nullIfEmpty(exitIP), nullIfEmpty(exitCC), nullIfEmpty(exitTZ), in.ExpiresAt,
		in.NodeID, ProxySourceTypeEdgeLandingGrant,
	).Scan(&proxyID)
	if err != nil {
		return nil, err
	}

	var grant LandingNodeGrant
	var retAdmin sql.NullInt64
	var retProxy sql.NullInt64
	var retExp sql.NullTime
	err = tx.QueryRowContext(ctx, `
		INSERT INTO berth_landing_node_grants (
			node_id, grantee_user_id, granted_by_admin_id, proxy_id,
			expires_at, max_bytes, max_accounts, max_rpm, max_concurrency, status, notes
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'active', $10)
		RETURNING id, node_id, grantee_user_id, granted_by_admin_id, proxy_id,
		          expires_at, max_bytes, used_bytes, reserved_bytes,
		          max_accounts, max_rpm, max_concurrency, status, notes, created_at, updated_at`,
		in.NodeID, in.GranteeUserID, adminID, proxyID,
		in.ExpiresAt, in.MaxBytes, in.MaxAccounts, in.MaxRPM, in.MaxConcurrency, in.Notes,
	).Scan(
		&grant.ID, &grant.NodeID, &grant.GranteeUserID, &retAdmin, &retProxy,
		&retExp, &grant.MaxBytes, &grant.UsedBytes, &grant.ReservedBytes,
		&grant.MaxAccounts, &grant.MaxRPM, &grant.MaxConcurrency, &grant.Status, &grant.Notes,
		&grant.CreatedAt, &grant.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}

	if _, err := tx.ExecContext(ctx, `UPDATE proxies SET grant_id = $1, updated_at = NOW() WHERE id = $2`, grant.ID, proxyID); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE berth_edge_revocation_state SET rev_seq = rev_seq + 1, updated_at = NOW() WHERE id = 1`); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}

	if retAdmin.Valid {
		v := retAdmin.Int64
		grant.GrantedByAdminID = &v
	}
	if retProxy.Valid {
		v := retProxy.Int64
		grant.ProxyID = &v
	}
	if retExp.Valid {
		t := retExp.Time
		grant.ExpiresAt = &t
	}
	grant.NodeName = nodeName
	grant.ExitCountryCode = exitCC
	grant.ExitTimezone = exitTZ
	grant.computeRemaining()
	return &grant, nil
}

func scanLandingGrant(sc interface{ Scan(...any) error }, includeAdminFields bool) (*LandingNodeGrant, error) {
	var g LandingNodeGrant
	var adminID, proxyID sql.NullInt64
	var exp, revAt sql.NullTime
	var nodeExitIP, granteeEmail, granteeUsername sql.NullString
	err := sc.Scan(
		&g.ID, &g.NodeID, &g.NodeName, &g.NodeStatus, &nodeExitIP,
		&g.ExitCountryCode, &g.ExitTimezone, &g.ExitLocale,
		&g.GranteeUserID, &granteeEmail, &granteeUsername,
		&adminID, &proxyID,
		&exp, &g.MaxBytes, &g.UsedBytes, &g.ReservedBytes,
		&g.MaxAccounts, &g.MaxRPM, &g.MaxConcurrency, &g.Status, &g.Notes,
		&g.RequestReason, &g.ReviewNote, &revAt,
		&g.CreatedAt, &g.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrLandingGrantNotFound
		}
		return nil, err
	}
	if includeAdminFields {
		if nodeExitIP.Valid {
			g.NodeExitIP = nodeExitIP.String
		}
		if granteeEmail.Valid {
			g.GranteeEmail = granteeEmail.String
		}
		if granteeUsername.Valid {
			g.GranteeUsername = granteeUsername.String
		}
	}
	if adminID.Valid {
		v := adminID.Int64
		g.GrantedByAdminID = &v
	}
	if proxyID.Valid {
		v := proxyID.Int64
		g.ProxyID = &v
	}
	if exp.Valid {
		t := exp.Time
		g.ExpiresAt = &t
	}
	if revAt.Valid {
		t := revAt.Time
		g.ReviewedAt = &t
	}
	g.computeRemaining()
	return &g, nil
}

const landingGrantSelectSQL = `
	SELECT g.id, g.node_id, n.name, n.status, n.exit_ip,
	       n.exit_country_code, n.exit_timezone, n.exit_locale,
	       g.grantee_user_id, u.email, u.username,
	       g.granted_by_admin_id, g.proxy_id,
	       g.expires_at, g.max_bytes, g.used_bytes, g.reserved_bytes,
	       g.max_accounts, g.max_rpm, g.max_concurrency, g.status, g.notes,
	       g.request_reason, g.review_note, g.reviewed_at,
	       g.created_at, g.updated_at
	FROM berth_landing_node_grants g
	JOIN berth_edge_nodes n ON n.id = g.node_id
	LEFT JOIN users u ON u.id = g.grantee_user_id`

func (s *sqlLandingGrantStore) GetGrant(ctx context.Context, grantID int64) (*LandingNodeGrant, error) {
	row := s.db.QueryRowContext(ctx, landingGrantSelectSQL+` WHERE g.id = $1`, grantID)
	return scanLandingGrant(row, true)
}

func (s *sqlLandingGrantStore) ListGrants(ctx context.Context, userIDFilter int64) ([]LandingNodeGrant, error) {
	var rows *sql.Rows
	var err error
	includeAdminFields := userIDFilter <= 0
	if userIDFilter > 0 {
		rows, err = s.db.QueryContext(ctx, landingGrantSelectSQL+` WHERE g.grantee_user_id = $1 ORDER BY CASE WHEN g.status = 'pending' THEN 0 WHEN g.status = 'active' THEN 1 ELSE 2 END, g.id DESC`, userIDFilter)
	} else {
		rows, err = s.db.QueryContext(ctx, landingGrantSelectSQL+` ORDER BY CASE WHEN g.status = 'pending' THEN 0 WHEN g.status = 'active' THEN 1 ELSE 2 END, g.id DESC`)
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	out := make([]LandingNodeGrant, 0, 16)
	for rows.Next() {
		g, err := scanLandingGrant(rows, includeAdminFields)
		if err != nil {
			return nil, err
		}
		out = append(out, *g)
	}
	return out, rows.Err()
}

func (s *sqlLandingGrantStore) ListActiveNodeGrantLimits(ctx context.Context, nodeID int64) ([]LandingGrantRuntimeLimit, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, max_concurrency, max_rpm
		FROM berth_landing_node_grants
		WHERE node_id = $1 AND status = 'active'
		ORDER BY id DESC`, nodeID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	out := make([]LandingGrantRuntimeLimit, 0)
	for rows.Next() {
		var lim LandingGrantRuntimeLimit
		if err := rows.Scan(&lim.GrantID, &lim.MaxConcurrency, &lim.MaxRPM); err != nil {
			return nil, err
		}
		out = append(out, lim)
	}
	return out, rows.Err()
}

func (s *sqlLandingGrantStore) ListAvailableLandingNodes(ctx context.Context, userID int64) ([]AvailableLandingNode, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT n.id, n.name, n.exit_country_code, n.exit_timezone, n.exit_locale, n.status,
		       EXISTS (
		           SELECT 1 FROM berth_landing_node_grants g
		           WHERE g.node_id = n.id AND g.grantee_user_id = $1 AND g.status = 'active'
		             AND (g.expires_at IS NULL OR g.expires_at > NOW())
		       ) AS has_active,
		       EXISTS (
		           SELECT 1 FROM berth_landing_node_grants g
		           WHERE g.node_id = n.id AND g.grantee_user_id = $1 AND g.status = 'pending'
		       ) AS has_pending
		FROM berth_edge_nodes n
		WHERE ('landing' = ANY(n.roles) OR 'compat' = ANY(n.roles))
		  AND n.status <> 'suspended'
		ORDER BY CASE WHEN n.status = 'active' THEN 0 ELSE 1 END, n.exit_country_code ASC, n.name ASC`, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	out := make([]AvailableLandingNode, 0, 16)
	for rows.Next() {
		var item AvailableLandingNode
		if err := rows.Scan(
			&item.ID, &item.Name, &item.ExitCountryCode, &item.ExitTimezone,
			&item.ExitLocale, &item.Status, &item.HasActiveGrant, &item.HasPendingRequest,
		); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *sqlLandingGrantStore) ApplyForLandingNode(ctx context.Context, in ApplyLandingGrantInput) (*LandingNodeGrant, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var nodeName, status string
	var roles []string
	err = tx.QueryRowContext(ctx, `
		SELECT name, status, roles
		FROM berth_edge_nodes
		WHERE id = $1`, in.NodeID).Scan(&nodeName, &status, pq.Array(&roles))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrEdgeZoneNotFound
		}
		return nil, err
	}
	if status == EdgeNodeStatusSuspended {
		return nil, fmt.Errorf("%w: landing node %s is suspended", ErrLandingGrantInvalid, nodeName)
	}
	hasLanding := false
	for _, r := range roles {
		if r == EdgeRoleLanding || r == EdgeRoleCompat {
			hasLanding = true
			break
		}
	}
	if !hasLanding {
		return nil, fmt.Errorf("%w: node %s does not have landing role", ErrLandingGrantInvalid, nodeName)
	}

	var exists int
	if err := tx.QueryRowContext(ctx, `
		SELECT COUNT(1) FROM berth_landing_node_grants
		WHERE grantee_user_id = $1 AND node_id = $2 AND status = 'pending'`,
		in.GranteeUserID, in.NodeID).Scan(&exists); err != nil {
		return nil, err
	}
	if exists > 0 {
		return nil, ErrLandingGrantPendingExists
	}

	var grantID int64
	err = tx.QueryRowContext(ctx, `
		INSERT INTO berth_landing_node_grants (
			node_id, grantee_user_id, granted_by_admin_id, proxy_id,
			max_bytes, max_accounts, max_rpm, max_concurrency,
			status, notes, request_reason
		) VALUES ($1, $2, NULL, NULL, $3, $4, 0, 0, 'pending', '', $5)
		RETURNING id`,
		in.NodeID, in.GranteeUserID, in.MaxBytes, in.MaxAccounts, in.RequestReason,
	).Scan(&grantID)
	if err != nil {
		if pqErr, ok := err.(*pq.Error); ok && pqErr.Code == "23505" {
			return nil, ErrLandingGrantPendingExists
		}
		return nil, err
	}

	row := tx.QueryRowContext(ctx, landingGrantSelectSQL+` WHERE g.id = $1`, grantID)
	created, err := scanLandingGrant(row, false)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return created, nil
}

func (s *sqlLandingGrantStore) CancelPendingApplication(ctx context.Context, grantID, userID int64) error {
	var ownerID int64
	var status string
	err := s.db.QueryRowContext(ctx, `
		SELECT grantee_user_id, status
		FROM berth_landing_node_grants
		WHERE id = $1`, grantID).Scan(&ownerID, &status)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrLandingGrantNotFound
		}
		return err
	}
	if ownerID != userID {
		return ErrLandingGrantForbidden
	}
	if status != GrantStatusPending {
		return ErrLandingGrantNotPending
	}
	res, err := s.db.ExecContext(ctx, `
		DELETE FROM berth_landing_node_grants
		WHERE id = $1 AND grantee_user_id = $2 AND status = 'pending' AND proxy_id IS NULL`,
		grantID, userID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrLandingGrantNotPending
	}
	return nil
}

func (s *sqlLandingGrantStore) ApproveGrant(ctx context.Context, in ApproveLandingGrantInput) (*LandingNodeGrant, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var nodeID int64
	if err := tx.QueryRowContext(ctx, `SELECT node_id FROM berth_landing_node_grants WHERE id = $1`, in.GrantID).Scan(&nodeID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrLandingGrantNotFound
		}
		return nil, err
	}

	// Lock hierarchy: berth_edge_nodes -> berth_landing_node_grants.
	var nodeName, nodeStatus, exitIP, exitCC, exitTZ string
	var roles []string
	err = tx.QueryRowContext(ctx, `
		SELECT name, status, roles, exit_ip, exit_country_code, exit_timezone
		FROM berth_edge_nodes
		WHERE id = $1
		FOR UPDATE`, nodeID).Scan(&nodeName, &nodeStatus, pq.Array(&roles), &exitIP, &exitCC, &exitTZ)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrEdgeZoneNotFound
		}
		return nil, err
	}
	if nodeStatus == EdgeNodeStatusSuspended {
		return nil, fmt.Errorf("%w: landing node %s is suspended", ErrLandingGrantInvalid, nodeName)
	}
	hasLanding := false
	for _, r := range roles {
		if r == EdgeRoleLanding || r == EdgeRoleCompat {
			hasLanding = true
			break
		}
	}
	if !hasLanding {
		return nil, fmt.Errorf("%w: node %s does not have landing role", ErrLandingGrantInvalid, nodeName)
	}

	var granteeUserID, curMaxBytes int64
	var curMaxAccounts, curMaxRPM, curMaxConc int
	var curStatus, curNotes string
	err = tx.QueryRowContext(ctx, `
		SELECT grantee_user_id, max_bytes, max_accounts, max_rpm, max_concurrency, status, notes
		FROM berth_landing_node_grants
		WHERE id = $1
		FOR UPDATE`, in.GrantID).Scan(
		&granteeUserID, &curMaxBytes, &curMaxAccounts, &curMaxRPM, &curMaxConc, &curStatus, &curNotes,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrLandingGrantNotFound
		}
		return nil, err
	}
	if curStatus != GrantStatusPending {
		return nil, ErrLandingGrantNotPending
	}

	// Guard against materializing a duplicate active grant/proxy for the same (grantee_user_id, node_id).
	var activeCount int
	if err := tx.QueryRowContext(ctx, `
		SELECT COUNT(1)
		FROM berth_landing_node_grants
		WHERE grantee_user_id = $1 AND node_id = $2 AND id <> $3
		  AND status = 'active'
		  AND (expires_at IS NULL OR expires_at > NOW())`,
		granteeUserID, nodeID, in.GrantID).Scan(&activeCount); err != nil {
		return nil, err
	}
	if activeCount > 0 {
		return nil, ErrLandingGrantActiveExists
	}

	maxBytes := curMaxBytes
	if in.MaxBytes != nil {
		maxBytes = *in.MaxBytes
	}
	maxAccounts := curMaxAccounts
	if in.MaxAccounts != nil {
		maxAccounts = *in.MaxAccounts
	}
	if maxAccounts <= 0 {
		maxAccounts = 1
	}
	maxRPM := curMaxRPM
	if in.MaxRPM != nil {
		maxRPM = *in.MaxRPM
	}
	maxConc := curMaxConc
	if in.MaxConcurrency != nil {
		maxConc = *in.MaxConcurrency
	}
	notes := curNotes
	if in.Notes != "" {
		notes = in.Notes
	}

	// Materialize redacted, credential-free proxies row for this approved landing grant.
	proxyName := formatEdgeLandingProxyName(nodeName, granteeUserID)
	proxyHost := EdgeInternalProxyHost(nodeID)
	var proxyID int64
	err = tx.QueryRowContext(ctx, `
		INSERT INTO proxies (
			name, protocol, host, port, username, password, status,
			max_accounts, max_rpm, max_concurrency,
			exit_ip, exit_country_code, exit_timezone, exit_checked_at, expires_at,
			edge_node_id, grant_id, source_type
		) VALUES ($1, 'https', $2, 443, NULL, NULL, 'active', $3, $4, $5, $6, $7, $8, NOW(), $9, $10, $11, $12)
		RETURNING id`,
		proxyName, proxyHost, maxAccounts, maxRPM, maxConc,
		nullIfEmpty(exitIP), nullIfEmpty(exitCC), nullIfEmpty(exitTZ), in.ExpiresAt,
		nodeID, in.GrantID, ProxySourceTypeEdgeLandingGrant,
	).Scan(&proxyID)
	if err != nil {
		return nil, err
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE berth_landing_node_grants
		SET status = 'active',
		    granted_by_admin_id = $2,
		    proxy_id = $3,
		    expires_at = $4,
		    max_bytes = $5,
		    max_accounts = $6,
		    max_rpm = $7,
		    max_concurrency = $8,
		    notes = $9,
		    review_note = $10,
		    reviewed_at = NOW(),
		    updated_at = NOW()
		WHERE id = $1`,
		in.GrantID, in.AdminID, proxyID, in.ExpiresAt,
		maxBytes, maxAccounts, maxRPM, maxConc, notes, in.ReviewNote,
	); err != nil {
		return nil, err
	}

	if _, err := tx.ExecContext(ctx, `UPDATE berth_edge_revocation_state SET rev_seq = rev_seq + 1, updated_at = NOW() WHERE id = 1`); err != nil {
		return nil, err
	}

	row := tx.QueryRowContext(ctx, landingGrantSelectSQL+` WHERE g.id = $1`, in.GrantID)
	approved, err := scanLandingGrant(row, true)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return approved, nil
}

func (s *sqlLandingGrantStore) RejectGrant(ctx context.Context, grantID, adminID int64, reviewNote string) (*LandingNodeGrant, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var curStatus string
	if err := tx.QueryRowContext(ctx, `SELECT status FROM berth_landing_node_grants WHERE id = $1 FOR UPDATE`, grantID).Scan(&curStatus); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrLandingGrantNotFound
		}
		return nil, err
	}
	if curStatus != GrantStatusPending {
		return nil, ErrLandingGrantNotPending
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE berth_landing_node_grants
		SET status = 'rejected',
		    granted_by_admin_id = $2,
		    review_note = $3,
		    reviewed_at = NOW(),
		    updated_at = NOW()
		WHERE id = $1`, grantID, adminID, reviewNote); err != nil {
		return nil, err
	}

	row := tx.QueryRowContext(ctx, landingGrantSelectSQL+` WHERE g.id = $1`, grantID)
	rejected, err := scanLandingGrant(row, true)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return rejected, nil
}

func (s *sqlLandingGrantStore) ListRevokedGrantIDs(ctx context.Context) ([]int64, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id FROM berth_landing_node_grants
		WHERE status IN ('revoked', 'expired', 'quota_exhausted', 'paused')
		ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]int64, 0, 16)
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func (s *sqlLandingGrantStore) RevokeGrant(ctx context.Context, grantID int64, reason string) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	// Lock grant first to find node_id, then lock node -> grant cleanly, or read node_id first.
	var nodeID int64
	err = tx.QueryRowContext(ctx, `SELECT node_id FROM berth_landing_node_grants WHERE id = $1`, grantID).Scan(&nodeID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, ErrLandingGrantNotFound
		}
		return 0, err
	}

	// Lock hierarchy: berth_edge_nodes -> berth_landing_node_grants.
	var nodeReserved int64
	if err := tx.QueryRowContext(ctx, `SELECT reserved_bytes_month FROM berth_edge_nodes WHERE id = $1 FOR UPDATE`, nodeID).Scan(&nodeReserved); err != nil {
		return 0, err
	}

	var proxyID sql.NullInt64
	var grantReserved int64
	var curNotes string
	err = tx.QueryRowContext(ctx, `
		SELECT proxy_id, reserved_bytes, notes
		FROM berth_landing_node_grants
		WHERE id = $1
		FOR UPDATE`, grantID).Scan(&proxyID, &grantReserved, &curNotes)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, ErrLandingGrantNotFound
		}
		return 0, err
	}

	nextNotes := curNotes
	if reason != "" {
		if nextNotes != "" {
			nextNotes += " | "
		}
		nextNotes += "revoked: " + reason
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE berth_landing_node_grants
		SET status = 'revoked', reserved_bytes = 0, notes = $2, updated_at = NOW()
		WHERE id = $1`, grantID, nextNotes); err != nil {
		return 0, err
	}

	if grantReserved > 0 {
		if _, err := tx.ExecContext(ctx, `
			UPDATE berth_edge_nodes
			SET reserved_bytes_month = GREATEST(0, reserved_bytes_month - $2), updated_at = NOW()
			WHERE id = $1`, nodeID, grantReserved); err != nil {
			return 0, err
		}
	}

	if proxyID.Valid {
		if _, err := tx.ExecContext(ctx, `UPDATE proxies SET status = 'inactive', updated_at = NOW() WHERE id = $1`, proxyID.Int64); err != nil {
			return 0, err
		}
	}

	var revSeq int64
	if err := tx.QueryRowContext(ctx, `
		UPDATE berth_edge_revocation_state
		SET rev_seq = rev_seq + 1, updated_at = NOW()
		WHERE id = 1
		RETURNING rev_seq`).Scan(&revSeq); err != nil {
		return 0, err
	}

	if err := tx.Commit(); err != nil {
		return 0, err
	}
	if leaseSvc := getDefaultEdgeLeaseService(); leaseSvc != nil {
		leaseSvc.CancelPendingOAuthTasksForNode(nodeID, "landing grant revoked")
	}
	return revSeq, nil
}

func (s *sqlLandingGrantStore) RefreshGrantExpiry(
	ctx context.Context,
	grantID, nodeID int64,
	now time.Time,
) (*GrantSliceReservation, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var nodeStatus string
	var nodeMax, nodeUsed, nodeRes int64
	err = tx.QueryRowContext(ctx, `
		SELECT status, max_bytes_month, used_bytes_month, reserved_bytes_month
		FROM berth_edge_nodes
		WHERE id = $1
		FOR UPDATE`, nodeID).Scan(&nodeStatus, &nodeMax, &nodeUsed, &nodeRes)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrEdgeZoneNotFound
		}
		return nil, err
	}
	if nodeStatus != EdgeNodeStatusActive {
		return nil, ErrLandingGrantInactive
	}

	var gNodeID, gMax, gUsed, gRes int64
	var gStatus string
	var gExp sql.NullTime
	err = tx.QueryRowContext(ctx, `
		SELECT node_id, status, expires_at, max_bytes, used_bytes, reserved_bytes
		FROM berth_landing_node_grants
		WHERE id = $1
		FOR UPDATE`, grantID).Scan(&gNodeID, &gStatus, &gExp, &gMax, &gUsed, &gRes)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrLandingGrantNotFound
		}
		return nil, err
	}
	if gNodeID != nodeID {
		return nil, ErrLandingGrantForbidden
	}
	if (gStatus == GrantStatusActive || gStatus == GrantStatusPaused) && gExp.Valid && !now.Before(gExp.Time) {
		_, _ = tx.ExecContext(ctx, `UPDATE berth_landing_node_grants SET status = 'expired', reserved_bytes = 0, updated_at = NOW() WHERE id = $1`, grantID)
		if gRes > 0 {
			_, _ = tx.ExecContext(ctx, `UPDATE berth_edge_nodes SET reserved_bytes_month = GREATEST(0, reserved_bytes_month - $2), updated_at = NOW() WHERE id = $1`, nodeID, gRes)
		}
		_, _ = tx.ExecContext(ctx, `UPDATE proxies SET status = 'inactive', updated_at = NOW() WHERE grant_id = $1 AND status = 'active'`, grantID)
		_, _ = tx.ExecContext(ctx, `UPDATE berth_edge_revocation_state SET rev_seq = rev_seq + 1, updated_at = NOW() WHERE id = 1`)
		_ = tx.Commit()
		return nil, ErrLandingGrantExpired
	}
	if gStatus != GrantStatusActive {
		return nil, ErrLandingGrantInactive
	}
	if gMax > 0 && gUsed >= gMax {
		_, _ = tx.ExecContext(ctx, `UPDATE berth_landing_node_grants SET status = 'quota_exhausted', reserved_bytes = 0, updated_at = NOW() WHERE id = $1`, grantID)
		if gRes > 0 {
			_, _ = tx.ExecContext(ctx, `UPDATE berth_edge_nodes SET reserved_bytes_month = GREATEST(0, reserved_bytes_month - $2), updated_at = NOW() WHERE id = $1`, nodeID, gRes)
		}
		_ = tx.Commit()
		return nil, ErrLandingGrantQuotaExhausted
	}
	grantRem := int64(-1)
	if gMax > 0 {
		grantRem = gMax - gUsed - gRes
		if grantRem < 0 {
			grantRem = 0
		}
	}
	nodeRem := int64(-1)
	if nodeMax > 0 {
		nodeRem = nodeMax - nodeUsed - nodeRes
		if nodeRem < 0 {
			nodeRem = 0
		}
	}
	res := &GrantSliceReservation{
		SliceID:             "exp-sync-" + uuid.NewString(),
		GrantID:             grantID,
		NodeID:              nodeID,
		GrantedBytes:        0,
		GrantRemainingBytes: grantRem,
		NodeRemainingBytes:  nodeRem,
	}
	if gExp.Valid {
		t := gExp.Time
		res.ExpiresAt = &t
	}
	return res, nil
}

func (s *sqlLandingGrantStore) ReserveGrantByteSlice(
	ctx context.Context,
	grantID, nodeID, requestedBytes int64,
	now time.Time,
) (*GrantSliceReservation, error) {
	return s.ReserveGrantByteSliceWithOp(ctx, grantID, nodeID, requestedBytes, "", now)
}

func (s *sqlLandingGrantStore) ReserveGrantByteSliceWithOp(
	ctx context.Context,
	grantID, nodeID, requestedBytes int64,
	operationID string,
	now time.Time,
) (*GrantSliceReservation, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	operationID = strings.TrimSpace(operationID)

	// Strict lock order: berth_edge_nodes -> berth_landing_node_grants.
	// Acquire row locks BEFORE checking operation_id so concurrent duplicate requests for
	// the same (nodeID, grantID, operationID) strictly serialize and can NEVER double-reserve!
	var nodeStatus string
	var nodeMax, nodeUsed, nodeRes int64
	err = tx.QueryRowContext(ctx, `
		SELECT status, max_bytes_month, used_bytes_month, reserved_bytes_month
		FROM berth_edge_nodes
		WHERE id = $1
		FOR UPDATE`, nodeID).Scan(&nodeStatus, &nodeMax, &nodeUsed, &nodeRes)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrEdgeZoneNotFound
		}
		return nil, err
	}
	if nodeStatus != EdgeNodeStatusActive {
		return nil, ErrLandingGrantInactive
	}

	var gNodeID, gMax, gUsed, gRes int64
	var gStatus string
	var gExp sql.NullTime
	err = tx.QueryRowContext(ctx, `
		SELECT node_id, status, expires_at, max_bytes, used_bytes, reserved_bytes
		FROM berth_landing_node_grants
		WHERE id = $1
		FOR UPDATE`, grantID).Scan(&gNodeID, &gStatus, &gExp, &gMax, &gUsed, &gRes)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrLandingGrantNotFound
		}
		return nil, err
	}
	if gNodeID != nodeID {
		return nil, ErrLandingGrantForbidden
	}

	// Idempotent replay lookup AFTER locking node+grant so serialized retries observe the
	// committed operation_id and return identical grant-expiry semantics (gExp, NOT the
	// 30-minute slice-table GC timestamp!).
	if operationID != "" {
		var existingSliceID string
		var existingGrantID, existingNodeID, existingBytes int64
		qErr := tx.QueryRowContext(ctx, `
			SELECT slice_id, grant_id, node_id, granted_bytes
			FROM berth_landing_grant_slices
			WHERE operation_id = $1`, operationID).Scan(&existingSliceID, &existingGrantID, &existingNodeID, &existingBytes)
		if qErr == nil {
			if existingGrantID != grantID || existingNodeID != nodeID {
				return nil, ErrLandingGrantForbidden
			}
			_ = tx.Rollback()
			res := &GrantSliceReservation{
				SliceID:             existingSliceID,
				GrantID:             existingGrantID,
				NodeID:              existingNodeID,
				GrantedBytes:        existingBytes,
				GrantRemainingBytes: -1,
				NodeRemainingBytes:  -1,
			}
			if gExp.Valid {
				t := gExp.Time
				res.ExpiresAt = &t
			}
			return res, nil
		}
		if !errors.Is(qErr, sql.ErrNoRows) {
			return nil, qErr
		}
	}

	if (gStatus == GrantStatusActive || gStatus == GrantStatusPaused) && gExp.Valid && !now.Before(gExp.Time) {
		_, _ = tx.ExecContext(ctx, `UPDATE berth_landing_node_grants SET status = 'expired', reserved_bytes = 0, updated_at = NOW() WHERE id = $1`, grantID)
		if gRes > 0 {
			_, _ = tx.ExecContext(ctx, `UPDATE berth_edge_nodes SET reserved_bytes_month = GREATEST(0, reserved_bytes_month - $2), updated_at = NOW() WHERE id = $1`, nodeID, gRes)
		}
		_, _ = tx.ExecContext(ctx, `UPDATE proxies SET status = 'inactive', updated_at = NOW() WHERE grant_id = $1 AND status = 'active'`, grantID)
		_, _ = tx.ExecContext(ctx, `UPDATE berth_edge_revocation_state SET rev_seq = rev_seq + 1, updated_at = NOW() WHERE id = 1`)
		_ = tx.Commit()
		return nil, ErrLandingGrantExpired
	}
	if gStatus != GrantStatusActive {
		return nil, ErrLandingGrantInactive
	}

	slice := requestedBytes
	if slice > DefaultGrantSliceBytes {
		slice = DefaultGrantSliceBytes
	}

	var grantRemBefore int64 = -1
	if gMax > 0 {
		grantRemBefore = gMax - gUsed - gRes
		if grantRemBefore <= 0 {
			if gUsed >= gMax {
				_, _ = tx.ExecContext(ctx, `UPDATE berth_landing_node_grants SET status = 'quota_exhausted', reserved_bytes = 0, updated_at = NOW() WHERE id = $1`, grantID)
				if gRes > 0 {
					_, _ = tx.ExecContext(ctx, `UPDATE berth_edge_nodes SET reserved_bytes_month = GREATEST(0, reserved_bytes_month - $2), updated_at = NOW() WHERE id = $1`, nodeID, gRes)
				}
				_ = tx.Commit()
			}
			return nil, ErrLandingGrantQuotaExhausted
		}
		if slice > grantRemBefore {
			slice = grantRemBefore
		}
	}

	var nodeRemBefore int64 = -1
	if nodeMax > 0 {
		nodeRemBefore = nodeMax - nodeUsed - nodeRes
		if nodeRemBefore <= 0 {
			return nil, ErrLandingGrantQuotaExhausted
		}
		if slice > nodeRemBefore {
			slice = nodeRemBefore
		}
	}

	if slice <= 0 {
		return nil, ErrLandingGrantQuotaExhausted
	}

	sliceID := uuid.NewString()
	sliceExp := now.Add(30 * time.Minute)
	if gExp.Valid && gExp.Time.Before(sliceExp) {
		sliceExp = gExp.Time
	}
	// Claim operation_id BEFORE incrementing reservation counters; on any unique conflict
	// (e.g., cross-grant/cross-node duplicate operation_id racing concurrently), roll back
	// without touching counters and reconcile against the winning row.
	if operationID != "" {
		var insertedSliceID string
		insErr := tx.QueryRowContext(ctx, `
			INSERT INTO berth_landing_grant_slices (operation_id, slice_id, grant_id, node_id, granted_bytes, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT (operation_id) DO NOTHING
			RETURNING slice_id`,
			operationID, sliceID, grantID, nodeID, slice, sliceExp).Scan(&insertedSliceID)
		if errors.Is(insErr, sql.ErrNoRows) {
			_ = tx.Rollback()
			var existingSliceID string
			var existingGrantID, existingNodeID, existingBytes int64
			if qErr := s.db.QueryRowContext(ctx, `
				SELECT slice_id, grant_id, node_id, granted_bytes
				FROM berth_landing_grant_slices
				WHERE operation_id = $1`, operationID).Scan(&existingSliceID, &existingGrantID, &existingNodeID, &existingBytes); qErr != nil {
				return nil, qErr
			}
			if existingGrantID != grantID || existingNodeID != nodeID {
				return nil, ErrLandingGrantForbidden
			}
			res := &GrantSliceReservation{
				SliceID:             existingSliceID,
				GrantID:             existingGrantID,
				NodeID:              existingNodeID,
				GrantedBytes:        existingBytes,
				GrantRemainingBytes: -1,
				NodeRemainingBytes:  -1,
			}
			if gExp.Valid {
				t := gExp.Time
				res.ExpiresAt = &t
			}
			return res, nil
		}
		if insErr != nil {
			return nil, insErr
		}
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE berth_landing_node_grants
		SET reserved_bytes = reserved_bytes + $2, updated_at = NOW()
		WHERE id = $1`, grantID, slice); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE berth_edge_nodes
		SET reserved_bytes_month = reserved_bytes_month + $2, updated_at = NOW()
		WHERE id = $1`, nodeID, slice); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}

	res := &GrantSliceReservation{
		SliceID:             sliceID,
		GrantID:             grantID,
		NodeID:              nodeID,
		GrantedBytes:        slice,
		GrantRemainingBytes: -1,
		NodeRemainingBytes:  -1,
	}
	if gExp.Valid {
		t := gExp.Time
		res.ExpiresAt = &t
	}
	if grantRemBefore >= 0 {
		res.GrantRemainingBytes = grantRemBefore - slice
	}
	if nodeRemBefore >= 0 {
		res.NodeRemainingBytes = nodeRemBefore - slice
	}
	return res, nil
}

func (s *sqlLandingGrantStore) CommitGrantUsageReceipt(ctx context.Context, receipt edgeproto.UsageReceipt) (*GrantUsageCommitResult, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	// Preserve global lock order: berth_edge_nodes -> berth_landing_node_grants (K-4).
	var lockedNodeID int64
	if err := tx.QueryRowContext(ctx, `
		SELECT id FROM berth_edge_nodes WHERE id = $1 FOR UPDATE`, receipt.NodeID).Scan(&lockedNodeID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrEdgeZoneNotFound
		}
		return nil, err
	}
	var grantNodeID, grantReservedBefore int64
	if err := tx.QueryRowContext(ctx, `
		SELECT node_id, reserved_bytes
		FROM berth_landing_node_grants
		WHERE id = $1
		FOR UPDATE`, receipt.GrantID).Scan(&grantNodeID, &grantReservedBefore); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrLandingGrantNotFound
		}
		return nil, err
	}
	if grantNodeID != receipt.NodeID {
		return nil, ErrLandingGrantForbidden
	}

	// Normalize lease ID & event timestamp once so fresh settlement and duplicate replay
	// ALWAYS agree on the exact persisted lease UUID, NUMERIC(20,10) cost, and timestamp,
	// while preserving exact receipt_id for OutboxWAL ACK compatibility.
	receipt.LeaseID = strings.TrimSpace(receipt.LeaseID)
	eventAt := time.Now().UTC().Truncate(time.Second)
	if receipt.CreatedAtUnix > 0 {
		eventAt = time.Unix(receipt.CreatedAtUnix, 0).UTC()
	}

	// Idempotent insert keyed by receipt_id UNIQUE.
	var leaseUUID any
	var canonicalLeaseID string
	if parsedUUID, parseErr := uuid.Parse(receipt.LeaseID); parseErr == nil {
		canonicalLeaseID = parsedUUID.String()
		leaseUUID = canonicalLeaseID
	}
	var acctID sql.NullInt64
	if receipt.AccountID > 0 {
		acctID = sql.NullInt64{Int64: receipt.AccountID, Valid: true}
	}
	var durMs sql.NullInt64
	if receipt.DurationMs > 0 {
		durMs = sql.NullInt64{Int64: receipt.DurationMs, Valid: true}
	}
	var acctStatsCost sql.NullFloat64
	if receipt.AccountStatsCost < 0 {
		if receipt.TotalCost > 0 {
			acctStatsCost = sql.NullFloat64{Float64: receipt.TotalCost, Valid: true}
		}
	} else if receipt.AccountStatsCost > 0 || receipt.TotalCost > 0 {
		acctStatsCost = sql.NullFloat64{Float64: receipt.AccountStatsCost, Valid: true}
	}
	var usageLogID sql.NullInt64
	if receipt.UsageLogID > 0 {
		usageLogID = sql.NullInt64{Int64: receipt.UsageLogID, Valid: true}
	}

	var insertedID int64
	var insertedTotalCost sql.NullFloat64
	err = tx.QueryRowContext(ctx, `
		INSERT INTO berth_landing_node_grant_usage (
			receipt_id, grant_id, node_id, lease_id, account_id,
			ingress_bytes, egress_bytes, total_bytes, request_count, ttft_ms, status_code,
			duration_ms, model, input_tokens, output_tokens, cache_creation_tokens, cache_read_tokens,
			total_cost, actual_cost, account_stats_cost, usage_log_id, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22)
		ON CONFLICT (receipt_id) DO NOTHING
		RETURNING id, total_cost`,
		receipt.ReceiptID, receipt.GrantID, receipt.NodeID, leaseUUID, acctID,
		receipt.IngressBytes, receipt.EgressBytes, receipt.TotalBytes,
		receipt.RequestCount, receipt.TTFTMs, receipt.StatusCode,
		durMs, nullIfEmpty(strings.TrimSpace(receipt.Model)),
		max(receipt.InputTokens, 0), max(receipt.OutputTokens, 0),
		max(receipt.CacheCreationTokens, 0), max(receipt.CacheReadTokens, 0),
		receipt.TotalCost, receipt.ActualCost, acctStatsCost, usageLogID, eventAt,
	).Scan(&insertedID, &insertedTotalCost)
	if errors.Is(err, sql.ErrNoRows) {
		// Duplicate receipt replay: load the IMMUTABLE settled receipt fields so downstream
		// marketplace billing retries ONLY the originally settled grant/node/lease/cost/time
		// (never letting a conflicting replay attribute a duplicate receipt_id to a second order!).
		var (
			settledGrantID    int64
			settledNodeID     int64
			settledLeaseID    sql.NullString
			settledAccountID  sql.NullInt64
			settledTotalCost  sql.NullFloat64
			settledStatusCode sql.NullInt64
			settledCreatedAt  time.Time
		)
		if qErr := tx.QueryRowContext(ctx, `
			SELECT grant_id, node_id, lease_id::text, account_id, total_cost, status_code, created_at
			FROM berth_landing_node_grant_usage
			WHERE receipt_id = $1`, receipt.ReceiptID).Scan(
			&settledGrantID, &settledNodeID, &settledLeaseID, &settledAccountID, &settledTotalCost, &settledStatusCode, &settledCreatedAt,
		); qErr != nil {
			return nil, qErr
		}
		var gMax, gUsed, gRes int64
		var gStatus string
		_ = tx.QueryRowContext(ctx, `
			SELECT max_bytes, used_bytes, reserved_bytes, status
			FROM berth_landing_node_grants WHERE id = $1`, settledGrantID).Scan(&gMax, &gUsed, &gRes, &gStatus)
		_ = tx.Commit()
		rem := int64(-1)
		if gMax > 0 {
			rem = clampNonNegativeInt64(gMax - gUsed - gRes)
		}
		return &GrantUsageCommitResult{
			ReceiptID:           receipt.ReceiptID,
			GrantID:             settledGrantID,
			Duplicate:           true,
			ChargedBytes:        0,
			GrantUsedBytes:      gUsed,
			GrantRemainingBytes: rem,
			Status:              gStatus,
			SettledNodeID:       settledNodeID,
			SettledLeaseID:      strings.TrimSpace(settledLeaseID.String),
			SettledAccountID:    settledAccountID.Int64,
			SettledTotalCost:    settledTotalCost.Float64,
			SettledStatusCode:   int(settledStatusCode.Int64),
			SettledCreatedAt:    settledCreatedAt.UTC(),
		}, nil
	}
	if err != nil {
		var pqErr *pq.Error
		if errors.As(err, &pqErr) && pqErr.Code == "23503" && pqErr.Constraint == "berth_landing_node_grant_usage_grant_id_fkey" {
			return nil, ErrLandingGrantNotFound
		}
		return nil, err
	}

	// Clamp node reserved release to LEAST(grantReservedBefore, receipt.TotalBytes) so a
	// post-revocation receipt (whose grant reserved_bytes was already zeroed on revoke)
	// cannot underflow another active grant's reserved_bytes_month on the same node (K-4).
	nodeReservedRelease := receipt.TotalBytes
	if nodeReservedRelease > grantReservedBefore {
		nodeReservedRelease = grantReservedBefore
	}
	if nodeReservedRelease < 0 {
		nodeReservedRelease = 0
	}

	// Lock hierarchy: berth_edge_nodes -> berth_landing_node_grants.
	if _, err := tx.ExecContext(ctx, `
		UPDATE berth_edge_nodes
		SET used_bytes_month = used_bytes_month + $2,
		    reserved_bytes_month = GREATEST(0, reserved_bytes_month - $3),
		    updated_at = NOW()
		WHERE id = $1`, receipt.NodeID, receipt.TotalBytes, nodeReservedRelease); err != nil {
		return nil, err
	}

	var gMax, gUsed, gRes int64
	var gStatus string
	err = tx.QueryRowContext(ctx, `
		UPDATE berth_landing_node_grants
		SET used_bytes = used_bytes + $2,
		    reserved_bytes = GREATEST(0, reserved_bytes - $2),
		    status = CASE
		        WHEN status = 'active' AND max_bytes > 0 AND (used_bytes + $2) >= max_bytes THEN 'quota_exhausted'
		        ELSE status
		    END,
		    updated_at = NOW()
		WHERE id = $1
		RETURNING max_bytes, used_bytes, reserved_bytes, status`,
		receipt.GrantID, receipt.TotalBytes,
	).Scan(&gMax, &gUsed, &gRes, &gStatus)
	if err != nil {
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}

	rem := int64(-1)
	if gMax > 0 {
		rem = clampNonNegativeInt64(gMax - gUsed - gRes)
	}
	return &GrantUsageCommitResult{
		ReceiptID:           receipt.ReceiptID,
		GrantID:             receipt.GrantID,
		Duplicate:           false,
		ChargedBytes:        receipt.TotalBytes,
		GrantUsedBytes:      gUsed,
		GrantRemainingBytes: rem,
		Status:              gStatus,
		SettledNodeID:       receipt.NodeID,
		SettledLeaseID:      canonicalLeaseID,
		SettledAccountID:    receipt.AccountID,
		SettledTotalCost:    insertedTotalCost.Float64,
		SettledStatusCode:   receipt.StatusCode,
		SettledCreatedAt:    eventAt,
	}, nil
}

func (s *sqlLandingGrantStore) ExpireDueGrants(ctx context.Context, now time.Time) (int, error) {
	return expireDueLandingGrantsSQL(ctx, s.db, now)
}

func expireDueLandingGrantsSQL(ctx context.Context, db *sql.DB, now time.Time) (int, error) {
	if db == nil {
		return 0, nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	rows, err := db.QueryContext(ctx, `
		SELECT DISTINCT node_id
		FROM berth_landing_node_grants
		WHERE status IN ('active', 'paused') AND expires_at IS NOT NULL AND expires_at <= $1
		ORDER BY node_id ASC`, now)
	if err != nil {
		if isUndefinedTableErr(err) {
			return 0, nil
		}
		return 0, err
	}
	var nodeIDs []int64
	for rows.Next() {
		var nid int64
		if scanErr := rows.Scan(&nid); scanErr != nil {
			_ = rows.Close()
			return 0, scanErr
		}
		nodeIDs = append(nodeIDs, nid)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, err
	}
	_ = rows.Close()
	if len(nodeIDs) == 0 {
		return 0, nil
	}

	expiredTotal := 0
	for _, nodeID := range nodeIDs {
		n, err := expireDueLandingGrantsForNodeSQL(ctx, db, nodeID, now)
		if err != nil {
			return expiredTotal, err
		}
		expiredTotal += n
	}
	return expiredTotal, nil
}

func expireDueLandingGrantsForNodeSQL(ctx context.Context, db *sql.DB, nodeID int64, now time.Time) (int, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	// Exact lock hierarchy matching RevokeGrant: berth_edge_nodes -> berth_landing_node_grants.
	var lockedNodeID int64
	if err := tx.QueryRowContext(ctx, `
		SELECT id FROM berth_edge_nodes WHERE id = $1 FOR UPDATE`, nodeID).Scan(&lockedNodeID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, nil
		}
		return 0, err
	}

	rows, err := tx.QueryContext(ctx, `
		SELECT id, proxy_id, reserved_bytes
		FROM berth_landing_node_grants
		WHERE node_id = $1 AND status IN ('active', 'paused') AND expires_at IS NOT NULL AND expires_at <= $2
		ORDER BY id ASC
		FOR UPDATE`, nodeID, now)
	if err != nil {
		return 0, err
	}
	var grantIDs []int64
	var proxyIDs []int64
	var releaseBytes int64
	for rows.Next() {
		var gid, gRes int64
		var pid sql.NullInt64
		if scanErr := rows.Scan(&gid, &pid, &gRes); scanErr != nil {
			_ = rows.Close()
			return 0, scanErr
		}
		grantIDs = append(grantIDs, gid)
		if pid.Valid && pid.Int64 > 0 {
			proxyIDs = append(proxyIDs, pid.Int64)
		}
		if gRes > 0 {
			releaseBytes += gRes
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, err
	}
	_ = rows.Close()
	if len(grantIDs) == 0 {
		return 0, nil
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE berth_landing_node_grants
		SET status = 'expired', reserved_bytes = 0, updated_at = NOW()
		WHERE id = ANY($1)`, pq.Array(grantIDs)); err != nil {
		return 0, err
	}
	if releaseBytes > 0 {
		if _, err := tx.ExecContext(ctx, `
			UPDATE berth_edge_nodes
			SET reserved_bytes_month = GREATEST(0, reserved_bytes_month - $2), updated_at = NOW()
			WHERE id = $1`, nodeID, releaseBytes); err != nil {
			return 0, err
		}
	}
	if len(proxyIDs) > 0 {
		if _, err := tx.ExecContext(ctx, `
			UPDATE proxies
			SET status = 'inactive', updated_at = NOW()
			WHERE id = ANY($1) AND status = 'active'`, pq.Array(proxyIDs)); err != nil {
			return 0, err
		}
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE berth_edge_revocation_state
		SET rev_seq = rev_seq + 1, updated_at = NOW()
		WHERE id = 1`); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return len(grantIDs), nil
}

func clampNonNegativeInt64(v int64) int64 {
	if v < 0 {
		return 0
	}
	return v
}

func nullIfEmpty(s string) sql.NullString {
	if strings.TrimSpace(s) == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: s, Valid: true}
}

// ---------- In-Memory BerthLandingGrantStore (for unit/E2E tests) ----------

type MemoryProxyProjection struct {
	ID             int64
	Name           string
	EdgeNodeID     int64
	GrantID        int64
	SourceType     string
	Status         string
	MaxAccounts    int
	MaxRPM         int
	MaxConcurrency int
}

type MemoryLandingGrantStore struct {
	mu                  sync.Mutex
	zones               *MemoryZoneStore
	revSeqPtr           *int64
	nextGrantID         int64
	nextProxyID         int64
	grants              map[int64]*LandingNodeGrant
	proxies             map[int64]*MemoryProxyProjection
	seenReceipts        map[string]edgeproto.UsageReceipt
	enforceUniqueActive bool
}

// SetEnforceUniqueActive enables strict rejection of duplicate active grants for the same
// (grantee_user_id, node_id) on CreateGrant (matching sqlLandingGrantStore production behavior).
func (m *MemoryLandingGrantStore) SetEnforceUniqueActive(enforce bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.enforceUniqueActive = enforce
}

func NewMemoryLandingGrantStore(zones *MemoryZoneStore, revSeqPtr *int64) *MemoryLandingGrantStore {
	if revSeqPtr == nil {
		v := int64(1)
		revSeqPtr = &v
	}
	return &MemoryLandingGrantStore{
		zones:        zones,
		revSeqPtr:    revSeqPtr,
		grants:       make(map[int64]*LandingNodeGrant),
		proxies:      make(map[int64]*MemoryProxyProjection),
		seenReceipts: make(map[string]edgeproto.UsageReceipt),
	}
}

func (m *MemoryLandingGrantStore) Proxies() []MemoryProxyProjection {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]MemoryProxyProjection, 0, len(m.proxies))
	for _, p := range m.proxies {
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (m *MemoryLandingGrantStore) CreateGrant(ctx context.Context, in CreateLandingGrantInput) (*LandingNodeGrant, error) {
	node, err := m.zones.GetNode(ctx, in.NodeID)
	if err != nil {
		return nil, err
	}
	if !node.HasRole(EdgeRoleLanding) && !node.HasRole(EdgeRoleCompat) {
		return nil, ErrLandingGrantInvalid
	}
	if node.Status == EdgeNodeStatusSuspended || (!node.HasRole(EdgeRoleLanding) && !node.HasRole(EdgeRoleCompat)) {
		return nil, ErrLandingGrantInvalid
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	if m.enforceUniqueActive {
		for _, existing := range m.grants {
			if existing.GranteeUserID == in.GranteeUserID && existing.NodeID == in.NodeID &&
				existing.Status == GrantStatusActive && (existing.ExpiresAt == nil || existing.ExpiresAt.After(now)) {
				return nil, ErrLandingGrantActiveExists
			}
		}
	}
	for _, existing := range m.grants {
		if existing.GranteeUserID == in.GranteeUserID && existing.NodeID == in.NodeID && existing.Status == GrantStatusPending {
			existing.Status = GrantStatusRejected
			existing.ReviewNote = "superseded by direct admin grant"
			t := now
			existing.ReviewedAt = &t
			existing.UpdatedAt = now
		}
	}
	m.nextGrantID++
	m.nextProxyID++
	pid := m.nextProxyID
	gid := m.nextGrantID

	m.proxies[pid] = &MemoryProxyProjection{
		ID:             pid,
		Name:           formatEdgeLandingProxyName(node.Name, in.GranteeUserID),
		EdgeNodeID:     node.ID,
		GrantID:        gid,
		SourceType:     ProxySourceTypeEdgeLandingGrant,
		Status:         "active",
		MaxAccounts:    in.MaxAccounts,
		MaxRPM:         in.MaxRPM,
		MaxConcurrency: in.MaxConcurrency,
	}

	g := &LandingNodeGrant{
		ID:              gid,
		NodeID:          node.ID,
		NodeName:        node.Name,
		ExitCountryCode: node.ExitCountryCode,
		ExitTimezone:    node.ExitTimezone,
		GranteeUserID:   in.GranteeUserID,
		ProxyID:         &pid,
		ExpiresAt:       in.ExpiresAt,
		MaxBytes:        in.MaxBytes,
		MaxAccounts:     in.MaxAccounts,
		MaxRPM:          in.MaxRPM,
		MaxConcurrency:  in.MaxConcurrency,
		Status:          GrantStatusActive,
		Notes:           in.Notes,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	if in.GrantedByAdminID > 0 {
		aid := in.GrantedByAdminID
		g.GrantedByAdminID = &aid
	}
	g.computeRemaining()
	m.grants[gid] = g
	if m.revSeqPtr != nil {
		atomic.AddInt64(m.revSeqPtr, 1)
	}
	cp := *g
	return &cp, nil
}

func (m *MemoryLandingGrantStore) ListAvailableLandingNodes(ctx context.Context, userID int64) ([]AvailableLandingNode, error) {
	nodes, err := m.zones.ListNodes(ctx)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	out := make([]AvailableLandingNode, 0, len(nodes))
	for _, n := range nodes {
		if (!n.HasRole(EdgeRoleLanding) && !n.HasRole(EdgeRoleCompat)) || n.Status == EdgeNodeStatusSuspended {
			continue
		}
		var hasActive, hasPending bool
		for _, g := range m.grants {
			if g.NodeID != n.ID || g.GranteeUserID != userID {
				continue
			}
			if g.Status == GrantStatusActive && (g.ExpiresAt == nil || g.ExpiresAt.After(now)) {
				hasActive = true
			}
			if g.Status == GrantStatusPending {
				hasPending = true
			}
		}
		out = append(out, AvailableLandingNode{
			ID:                n.ID,
			Name:              n.Name,
			ExitCountryCode:   n.ExitCountryCode,
			ExitTimezone:      n.ExitTimezone,
			ExitLocale:        n.ExitLocale,
			Status:            n.Status,
			HasActiveGrant:    hasActive,
			HasPendingRequest: hasPending,
		})
	}
	return out, nil
}

func (m *MemoryLandingGrantStore) ApplyForLandingNode(ctx context.Context, in ApplyLandingGrantInput) (*LandingNodeGrant, error) {
	node, err := m.zones.GetNode(ctx, in.NodeID)
	if err != nil {
		return nil, err
	}
	if (!node.HasRole(EdgeRoleLanding) && !node.HasRole(EdgeRoleCompat)) || node.Status == EdgeNodeStatusSuspended {
		return nil, ErrLandingGrantInvalid
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	for _, g := range m.grants {
		if g.GranteeUserID == in.GranteeUserID && g.NodeID == in.NodeID && g.Status == GrantStatusPending {
			return nil, ErrLandingGrantPendingExists
		}
	}
	m.nextGrantID++
	gid := m.nextGrantID
	now := time.Now()
	g := &LandingNodeGrant{
		ID:              gid,
		NodeID:          node.ID,
		NodeName:        node.Name,
		NodeStatus:      node.Status,
		ExitCountryCode: node.ExitCountryCode,
		ExitTimezone:    node.ExitTimezone,
		ExitLocale:      node.ExitLocale,
		GranteeUserID:   in.GranteeUserID,
		MaxBytes:        in.MaxBytes,
		MaxAccounts:     in.MaxAccounts,
		Status:          GrantStatusPending,
		RequestReason:   in.RequestReason,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	g.computeRemaining()
	m.grants[gid] = g
	cp := *g
	return &cp, nil
}

func (m *MemoryLandingGrantStore) CancelPendingApplication(_ context.Context, grantID, userID int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.grants[grantID]
	if !ok {
		return ErrLandingGrantNotFound
	}
	if g.GranteeUserID != userID {
		return ErrLandingGrantForbidden
	}
	if g.Status != GrantStatusPending {
		return ErrLandingGrantNotPending
	}
	delete(m.grants, grantID)
	return nil
}

func (m *MemoryLandingGrantStore) ApproveGrant(ctx context.Context, in ApproveLandingGrantInput) (*LandingNodeGrant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.grants[in.GrantID]
	if !ok {
		return nil, ErrLandingGrantNotFound
	}
	if g.Status != GrantStatusPending {
		return nil, ErrLandingGrantNotPending
	}
	now := time.Now()
	for _, existing := range m.grants {
		if existing.ID != g.ID && existing.GranteeUserID == g.GranteeUserID && existing.NodeID == g.NodeID &&
			existing.Status == GrantStatusActive && (existing.ExpiresAt == nil || existing.ExpiresAt.After(now)) {
			return nil, ErrLandingGrantActiveExists
		}
	}
	node, err := m.zones.GetNode(ctx, g.NodeID)
	if err != nil {
		return nil, err
	}
	if node.Status == EdgeNodeStatusSuspended || (!node.HasRole(EdgeRoleLanding) && !node.HasRole(EdgeRoleCompat)) {
		return nil, ErrLandingGrantInvalid
	}

	if in.MaxBytes != nil {
		g.MaxBytes = *in.MaxBytes
	}
	if in.MaxAccounts != nil {
		g.MaxAccounts = *in.MaxAccounts
	}
	if g.MaxAccounts <= 0 {
		g.MaxAccounts = 1
	}
	if in.MaxRPM != nil {
		g.MaxRPM = *in.MaxRPM
	}
	if in.MaxConcurrency != nil {
		g.MaxConcurrency = *in.MaxConcurrency
	}
	if in.Notes != "" {
		g.Notes = in.Notes
	}
	g.ExpiresAt = in.ExpiresAt
	g.ReviewNote = in.ReviewNote
	g.ReviewedAt = &now
	g.UpdatedAt = now
	aid := in.AdminID
	g.GrantedByAdminID = &aid

	m.nextProxyID++
	pid := m.nextProxyID
	m.proxies[pid] = &MemoryProxyProjection{
		ID:             pid,
		Name:           formatEdgeLandingProxyName(node.Name, g.GranteeUserID),
		EdgeNodeID:     node.ID,
		GrantID:        g.ID,
		SourceType:     ProxySourceTypeEdgeLandingGrant,
		Status:         "active",
		MaxAccounts:    g.MaxAccounts,
		MaxRPM:         g.MaxRPM,
		MaxConcurrency: g.MaxConcurrency,
	}
	g.ProxyID = &pid
	g.Status = GrantStatusActive
	g.computeRemaining()
	if m.revSeqPtr != nil {
		atomic.AddInt64(m.revSeqPtr, 1)
	}
	cp := *g
	return &cp, nil
}

func (m *MemoryLandingGrantStore) RejectGrant(_ context.Context, grantID, adminID int64, reviewNote string) (*LandingNodeGrant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.grants[grantID]
	if !ok {
		return nil, ErrLandingGrantNotFound
	}
	if g.Status != GrantStatusPending {
		return nil, ErrLandingGrantNotPending
	}
	now := time.Now()
	aid := adminID
	g.GrantedByAdminID = &aid
	g.Status = GrantStatusRejected
	g.ReviewNote = reviewNote
	g.ReviewedAt = &now
	g.UpdatedAt = now
	g.computeRemaining()
	cp := *g
	return &cp, nil
}

func (m *MemoryLandingGrantStore) GetGrant(_ context.Context, grantID int64) (*LandingNodeGrant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.grants[grantID]
	if !ok {
		return nil, ErrLandingGrantNotFound
	}
	cp := *g
	cp.computeRemaining()
	return &cp, nil
}

func (m *MemoryLandingGrantStore) ListGrants(_ context.Context, userIDFilter int64) ([]LandingNodeGrant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]LandingNodeGrant, 0, len(m.grants))
	for _, g := range m.grants {
		if userIDFilter > 0 && g.GranteeUserID != userIDFilter {
			continue
		}
		cp := *g
		cp.computeRemaining()
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	return out, nil
}

func (m *MemoryLandingGrantStore) ListActiveNodeGrantLimits(_ context.Context, nodeID int64) ([]LandingGrantRuntimeLimit, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]LandingGrantRuntimeLimit, 0)
	for _, g := range m.grants {
		if g.NodeID != nodeID || g.Status != GrantStatusActive {
			continue
		}
		out = append(out, LandingGrantRuntimeLimit{
			GrantID:        g.ID,
			MaxConcurrency: g.MaxConcurrency,
			MaxRPM:         g.MaxRPM,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].GrantID > out[j].GrantID })
	return out, nil
}

func (m *MemoryLandingGrantStore) ListRevokedGrantIDs(_ context.Context) ([]int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]int64, 0)
	for _, g := range m.grants {
		if g.Status == GrantStatusRevoked || g.Status == GrantStatusExpired || g.Status == GrantStatusQuotaExhausted || g.Status == GrantStatusPaused {
			out = append(out, g.ID)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

func (m *MemoryLandingGrantStore) RevokeGrant(_ context.Context, grantID int64, reason string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.grants[grantID]
	if !ok {
		return 0, ErrLandingGrantNotFound
	}
	m.zones.mu.Lock()
	if n, ok := m.zones.nodes[g.NodeID]; ok {
		n.ReservedBytesMonth = clampNonNegativeInt64(n.ReservedBytesMonth - g.ReservedBytes)
		m.zones.nodes[g.NodeID] = n
	}
	m.zones.mu.Unlock()

	g.Status = GrantStatusRevoked
	g.ReservedBytes = 0
	if reason != "" {
		g.Notes = strings.TrimSpace(g.Notes + " revoked:" + reason)
	}
	g.UpdatedAt = time.Now()
	g.computeRemaining()
	if g.ProxyID != nil {
		if p, ok := m.proxies[*g.ProxyID]; ok {
			p.Status = "inactive"
		}
	}
	return atomic.AddInt64(m.revSeqPtr, 1), nil
}

func (m *MemoryLandingGrantStore) expireGrantLocked(g *LandingNodeGrant, now time.Time) {
	if g == nil || (g.Status != GrantStatusActive && g.Status != GrantStatusPaused) {
		return
	}
	if g.ReservedBytes > 0 {
		m.zones.mu.Lock()
		if n, ok := m.zones.nodes[g.NodeID]; ok {
			n.ReservedBytesMonth = clampNonNegativeInt64(n.ReservedBytesMonth - g.ReservedBytes)
			m.zones.nodes[g.NodeID] = n
		}
		m.zones.mu.Unlock()
	}
	g.Status = GrantStatusExpired
	g.ReservedBytes = 0
	g.UpdatedAt = now
	g.computeRemaining()
	if g.ProxyID != nil {
		if p, ok := m.proxies[*g.ProxyID]; ok && p.Status == "active" {
			p.Status = "inactive"
		}
	}
	atomic.AddInt64(m.revSeqPtr, 1)
}

func (m *MemoryLandingGrantStore) ExpireDueGrants(_ context.Context, now time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if now.IsZero() {
		now = time.Now()
	}
	expired := 0
	for _, g := range m.grants {
		if (g.Status == GrantStatusActive || g.Status == GrantStatusPaused) && g.ExpiresAt != nil && !now.Before(*g.ExpiresAt) {
			m.expireGrantLocked(g, now)
			expired++
		}
	}
	return expired, nil
}

func (m *MemoryLandingGrantStore) RefreshGrantExpiry(_ context.Context, grantID, nodeID int64, now time.Time) (*GrantSliceReservation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.grants[grantID]
	if !ok {
		return nil, ErrLandingGrantNotFound
	}
	if g.NodeID != nodeID {
		return nil, ErrLandingGrantForbidden
	}
	if (g.Status == GrantStatusActive || g.Status == GrantStatusPaused) && g.ExpiresAt != nil && !now.Before(*g.ExpiresAt) {
		m.expireGrantLocked(g, now)
		return nil, ErrLandingGrantExpired
	}
	if g.Status != GrantStatusActive {
		return nil, ErrLandingGrantInactive
	}
	if g.MaxBytes > 0 && g.UsedBytes >= g.MaxBytes {
		if g.ReservedBytes > 0 {
			m.zones.mu.Lock()
			if n, ok := m.zones.nodes[g.NodeID]; ok {
				n.ReservedBytesMonth = clampNonNegativeInt64(n.ReservedBytesMonth - g.ReservedBytes)
				m.zones.nodes[g.NodeID] = n
			}
			m.zones.mu.Unlock()
			g.ReservedBytes = 0
		}
		g.Status = GrantStatusQuotaExhausted
		g.computeRemaining()
		return nil, ErrLandingGrantQuotaExhausted
	}
	m.zones.mu.Lock()
	defer m.zones.mu.Unlock()
	n, ok := m.zones.nodes[nodeID]
	if !ok {
		return nil, ErrEdgeZoneNotFound
	}
	if n.Status != EdgeNodeStatusActive {
		return nil, ErrLandingGrantInactive
	}
	grantRem := int64(-1)
	if g.MaxBytes > 0 {
		grantRem = g.MaxBytes - g.UsedBytes - g.ReservedBytes
		if grantRem < 0 {
			grantRem = 0
		}
	}
	nodeRem := int64(-1)
	if n.MaxBytesMonth > 0 {
		nodeRem = n.MaxBytesMonth - n.UsedBytesMonth - n.ReservedBytesMonth
		if nodeRem < 0 {
			nodeRem = 0
		}
	}
	res := &GrantSliceReservation{
		SliceID:             "exp-sync-" + uuid.NewString(),
		GrantID:             grantID,
		NodeID:              nodeID,
		GrantedBytes:        0,
		GrantRemainingBytes: grantRem,
		NodeRemainingBytes:  nodeRem,
	}
	if g.ExpiresAt != nil {
		t := *g.ExpiresAt
		res.ExpiresAt = &t
	}
	return res, nil
}

func (m *MemoryLandingGrantStore) ReserveGrantByteSlice(_ context.Context, grantID, nodeID, requestedBytes int64, now time.Time) (*GrantSliceReservation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.grants[grantID]
	if !ok {
		return nil, ErrLandingGrantNotFound
	}
	if g.NodeID != nodeID {
		return nil, ErrLandingGrantForbidden
	}
	if (g.Status == GrantStatusActive || g.Status == GrantStatusPaused) && g.ExpiresAt != nil && !now.Before(*g.ExpiresAt) {
		m.expireGrantLocked(g, now)
		return nil, ErrLandingGrantExpired
	}
	if g.Status != GrantStatusActive {
		return nil, ErrLandingGrantInactive
	}

	m.zones.mu.Lock()
	defer m.zones.mu.Unlock()
	n, ok := m.zones.nodes[nodeID]
	if !ok {
		return nil, ErrEdgeZoneNotFound
	}
	if n.Status != EdgeNodeStatusActive {
		return nil, ErrLandingGrantInactive
	}

	slice := requestedBytes
	if slice > DefaultGrantSliceBytes {
		slice = DefaultGrantSliceBytes
	}

	grantRemBefore := int64(-1)
	if g.MaxBytes > 0 {
		grantRemBefore = g.MaxBytes - g.UsedBytes - g.ReservedBytes
		if grantRemBefore <= 0 {
			if g.UsedBytes >= g.MaxBytes {
				if g.ReservedBytes > 0 {
					n.ReservedBytesMonth = clampNonNegativeInt64(n.ReservedBytesMonth - g.ReservedBytes)
					m.zones.nodes[nodeID] = n
					g.ReservedBytes = 0
				}
				g.Status = GrantStatusQuotaExhausted
				g.computeRemaining()
			}
			return nil, ErrLandingGrantQuotaExhausted
		}
		if slice > grantRemBefore {
			slice = grantRemBefore
		}
	}

	nodeRemBefore := int64(-1)
	if n.MaxBytesMonth > 0 {
		nodeRemBefore = n.MaxBytesMonth - n.UsedBytesMonth - n.ReservedBytesMonth
		if nodeRemBefore <= 0 {
			return nil, ErrLandingGrantQuotaExhausted
		}
		if slice > nodeRemBefore {
			slice = nodeRemBefore
		}
	}

	g.ReservedBytes += slice
	g.computeRemaining()
	n.ReservedBytesMonth += slice
	m.zones.nodes[nodeID] = n

	res := &GrantSliceReservation{
		SliceID:             uuid.NewString(),
		GrantID:             grantID,
		NodeID:              nodeID,
		GrantedBytes:        slice,
		ExpiresAt:           g.ExpiresAt,
		GrantRemainingBytes: -1,
		NodeRemainingBytes:  -1,
	}
	if grantRemBefore >= 0 {
		res.GrantRemainingBytes = grantRemBefore - slice
	}
	if nodeRemBefore >= 0 {
		res.NodeRemainingBytes = nodeRemBefore - slice
	}
	return res, nil
}

func (m *MemoryLandingGrantStore) CommitGrantUsageReceipt(_ context.Context, receipt edgeproto.UsageReceipt) (*GrantUsageCommitResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	receipt.LeaseID = strings.TrimSpace(receipt.LeaseID)
	if parsedUUID, err := uuid.Parse(receipt.LeaseID); err == nil {
		receipt.LeaseID = parsedUUID.String()
	} else {
		// Parity with SQL UUID column: non-UUID lease IDs are stored as NULL/empty
		// so fresh settlement and duplicate replay NEVER disagree on lease identity.
		receipt.LeaseID = ""
	}
	if receipt.CreatedAtUnix == 0 {
		receipt.CreatedAtUnix = time.Now().UTC().Unix()
	}
	g, ok := m.grants[receipt.GrantID]
	if !ok {
		return nil, ErrLandingGrantNotFound
	}
	if g.NodeID != receipt.NodeID {
		return nil, ErrLandingGrantForbidden
	}
	if prev, dup := m.seenReceipts[receipt.ReceiptID]; dup {
		g.computeRemaining()
		prevAt := time.Unix(prev.CreatedAtUnix, 0).UTC()
		return &GrantUsageCommitResult{
			ReceiptID:           receipt.ReceiptID,
			GrantID:             prev.GrantID,
			Duplicate:           true,
			ChargedBytes:        0,
			GrantUsedBytes:      g.UsedBytes,
			GrantRemainingBytes: g.RemainingBytes,
			Status:              g.Status,
			SettledNodeID:       prev.NodeID,
			SettledLeaseID:      prev.LeaseID,
			SettledAccountID:    prev.AccountID,
			SettledTotalCost:    prev.TotalCost,
			SettledStatusCode:   prev.StatusCode,
			SettledCreatedAt:    prevAt,
		}, nil
	}

	m.seenReceipts[receipt.ReceiptID] = receipt
	g.UsedBytes += receipt.TotalBytes
	g.ReservedBytes = clampNonNegativeInt64(g.ReservedBytes - receipt.TotalBytes)
	if g.Status == GrantStatusActive && g.MaxBytes > 0 && g.UsedBytes >= g.MaxBytes {
		g.Status = GrantStatusQuotaExhausted
	}
	g.computeRemaining()

	m.zones.mu.Lock()
	if n, ok := m.zones.nodes[receipt.NodeID]; ok {
		n.UsedBytesMonth += receipt.TotalBytes
		n.ReservedBytesMonth = clampNonNegativeInt64(n.ReservedBytesMonth - receipt.TotalBytes)
		m.zones.nodes[receipt.NodeID] = n
	}
	m.zones.mu.Unlock()

	curAt := time.Unix(receipt.CreatedAtUnix, 0).UTC()
	return &GrantUsageCommitResult{
		ReceiptID:           receipt.ReceiptID,
		GrantID:             receipt.GrantID,
		Duplicate:           false,
		ChargedBytes:        receipt.TotalBytes,
		GrantUsedBytes:      g.UsedBytes,
		GrantRemainingBytes: g.RemainingBytes,
		Status:              g.Status,
		SettledNodeID:       receipt.NodeID,
		SettledLeaseID:      receipt.LeaseID,
		SettledAccountID:    receipt.AccountID,
		SettledTotalCost:    receipt.TotalCost,
		SettledStatusCode:   receipt.StatusCode,
		SettledCreatedAt:    curAt,
	}, nil
}
