package service

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	infraerrors "github.com/jk-zhang-meta/berth/internal/pkg/errors"
)

const (
	// EdgeAccountPermitTTLSeconds matches repository liveLeaseTTLSeconds (60s) so
	// crashed Landing nodes automatically release capacity while healthy streams refresh.
	EdgeAccountPermitTTLSeconds = 60
)

var (
	ErrEdgePermitUnavailable         = infraerrors.New(http.StatusServiceUnavailable, "EDGE_PERMIT_UNAVAILABLE", "Account concurrency permit authority is unavailable")
	ErrEdgeAccountConcurrencyLimited = infraerrors.New(http.StatusTooManyRequests, "EDGE_ACCOUNT_CONCURRENCY_LIMITED", "Account concurrency limit reached")
	ErrEdgePermitLost                = infraerrors.New(http.StatusConflict, "EDGE_PERMIT_LOST", "Account concurrency permit ownership lost")
)

// EdgeAccountPermitCache coordinates short-lived, renewable account-level concurrency
// permits against the SAME Redis slot namespace used by the ordinary Central gateway.
type EdgeAccountPermitCache interface {
	AcquireEdgeAccountPermit(
		ctx context.Context,
		accountID int64,
		maxConcurrency int,
		parentAccountID int64,
		parentMaxConcurrency int,
		permitID string,
		ttlSeconds int,
	) (acquired bool, current int, err error)
	RefreshEdgeAccountPermit(
		ctx context.Context,
		accountID int64,
		parentAccountID int64,
		permitID string,
		ttlSeconds int,
	) (owned bool, err error)
	ReleaseEdgeAccountPermit(
		ctx context.Context,
		accountID int64,
		parentAccountID int64,
		permitID string,
	) error
}

// EdgeAccountPermitResult describes the authoritative permit state returned to a Landing node.
type EdgeAccountPermitResult struct {
	Acquired           bool  `json:"acquired"`
	AccountID          int64 `json:"account_id"`
	ParentAccountID    int64 `json:"parent_account_id,omitempty"`
	MaxConcurrency     int   `json:"max_concurrency"`
	CurrentConcurrency int   `json:"current_concurrency"`
	TTLSeconds         int   `json:"ttl_seconds"`
	PolicyVersion      int64 `json:"policy_version"`
}

func formatEdgePermitMember(nodeID int64, operationID string) string {
	return fmt.Sprintf("edge:%d:%s", nodeID, strings.TrimSpace(operationID))
}

func verifyEdgeLeaseAndBinding(
	ctx context.Context,
	leases *BerthEdgeLeaseService,
	callingNodeID int64,
	leaseID string,
	accountID int64,
	now time.Time,
) error {
	if leases == nil {
		return ErrEdgePermitUnavailable
	}
	if callingNodeID <= 0 || strings.TrimSpace(leaseID) == "" || accountID <= 0 {
		return ErrEdgeLeaseInvalid
	}
	if now.IsZero() {
		now = time.Now()
	}
	lease, err := leases.GetLeaseRecord(ctx, leaseID)
	if err != nil {
		return err
	}
	if lease.RevokedAt != nil {
		return ErrEdgeLeaseRevoked
	}
	if !now.Before(lease.ExpiresAt) {
		return ErrEdgeLeaseForbidden
	}
	if lease.LandingNodeID != callingNodeID || lease.AccountID != accountID {
		return fmt.Errorf("%w: node/account mismatch for lease %s", ErrEdgeCredentialForbidden, leaseID)
	}
	if leases.store != nil {
		if authVerifier, ok := leases.store.(edgeLandingOAuthAuthVerifier); ok {
			if aErr := authVerifier.VerifyAccountEdgeLandingAuthorization(ctx, accountID, callingNodeID); aErr != nil {
				return fmt.Errorf("%w: %v", ErrEdgeCredentialForbidden, aErr)
			}
		}
		if cageResolver, ok := leases.store.(edgeLeaseAccountCageResolver); ok {
			_, dbEpoch, gateState, _, _, _, found, cErr := cageResolver.ResolveAccountCageState(ctx, accountID)
			if cErr != nil {
				return fmt.Errorf("%w: cage lookup failed: %v", ErrEdgePermitUnavailable, cErr)
			}
			if found {
				if gateState == CageGateStateQuarantined || gateState == CageGateStateClosed {
					return fmt.Errorf("%w: account cage is %s", ErrEdgeCredentialForbidden, gateState)
				}
				if lease.CageEpoch > 0 && dbEpoch > lease.CageEpoch {
					return fmt.Errorf("%w: lease cage epoch %d is stale (current %d)", ErrEdgeCredentialForbidden, lease.CageEpoch, dbEpoch)
				}
			}
		}
	}
	return nil
}

// AcquireEdgeAccountPermitForLease atomically reserves one account-level concurrency slot
// against the authoritative Web account.Concurrency setting (and parent account if shadow).
func AcquireEdgeAccountPermitForLease(
	ctx context.Context,
	leases *BerthEdgeLeaseService,
	lookup EdgeAccountLookup,
	permits EdgeAccountPermitCache,
	callingNodeID int64,
	leaseID string,
	accountID int64,
	operationID string,
	now time.Time,
) (*EdgeAccountPermitResult, error) {
	if lookup == nil || permits == nil {
		return nil, ErrEdgePermitUnavailable
	}
	opID := strings.TrimSpace(operationID)
	if opID == "" || len(opID) > 128 {
		return nil, ErrEdgeLeaseInvalid
	}
	if err := verifyEdgeLeaseAndBinding(ctx, leases, callingNodeID, leaseID, accountID, now); err != nil {
		return nil, err
	}

	acc, err := lookup.GetAccount(ctx, accountID)
	if err != nil {
		return nil, fmt.Errorf("%w: account lookup failed: %v", ErrEdgePermitUnavailable, err)
	}
	if acc == nil || acc.Status != StatusActive {
		return nil, fmt.Errorf("%w: account %d is not active", ErrEdgeCredentialForbidden, accountID)
	}
	if acc.Concurrency <= 0 {
		return nil, fmt.Errorf("%w: account %d has non-positive concurrency %d", ErrEdgePermitUnavailable, acc.ID, acc.Concurrency)
	}
	effectiveConc := DefaultAIMDLimiter().EffectiveLimit(acc.ID, acc.Concurrency)

	var parentID int64
	var parentConc int
	policyVersion := acc.UpdatedAt.UnixNano()
	if acc.ParentAccountID != nil && *acc.ParentAccountID > 0 && *acc.ParentAccountID != acc.ID {
		parent, pErr := lookup.GetAccount(ctx, *acc.ParentAccountID)
		if pErr != nil {
			return nil, fmt.Errorf("%w: parent account %d lookup failed: %v", ErrEdgePermitUnavailable, *acc.ParentAccountID, pErr)
		}
		if parent == nil || parent.Status != StatusActive {
			return nil, fmt.Errorf("%w: parent account %d is not active", ErrEdgeCredentialForbidden, *acc.ParentAccountID)
		}
		if parent.Concurrency <= 0 {
			return nil, fmt.Errorf("%w: parent account %d has non-positive concurrency %d", ErrEdgePermitUnavailable, parent.ID, parent.Concurrency)
		}
		parentID = parent.ID
		parentConc = DefaultAIMDLimiter().EffectiveLimit(parent.ID, parent.Concurrency)
		if pv := parent.UpdatedAt.UnixNano(); pv > policyVersion {
			policyVersion = pv
		}
	}

	member := formatEdgePermitMember(callingNodeID, opID)
	acquired, current, err := permits.AcquireEdgeAccountPermit(
		ctx,
		acc.ID,
		effectiveConc,
		parentID,
		parentConc,
		member,
		EdgeAccountPermitTTLSeconds,
	)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEdgePermitUnavailable, err)
	}
	if acquired {
		// Post-acquire revalidation closes the SQL->Redis TOCTOU window when an operator shrinks
		// Account.Concurrency (e.g. 2 -> 1), AIMD throttles the account, or the account is
		// disabled concurrently with acquisition.
		freshAcc, fErr := lookup.GetAccount(ctx, accountID)
		if fErr != nil || freshAcc == nil || freshAcc.Status != StatusActive || freshAcc.Concurrency <= 0 {
			_ = permits.ReleaseEdgeAccountPermit(ctx, acc.ID, parentID, member)
			if fErr != nil {
				return nil, fmt.Errorf("%w: post-acquire account revalidation failed: %v", ErrEdgePermitUnavailable, fErr)
			}
			return nil, fmt.Errorf("%w: account %d became inactive or disabled during permit acquire", ErrEdgeCredentialForbidden, accountID)
		}
		if pv := freshAcc.UpdatedAt.UnixNano(); pv > policyVersion {
			policyVersion = pv
		}
		freshEffectiveConc := DefaultAIMDLimiter().EffectiveLimit(freshAcc.ID, freshAcc.Concurrency)
		if current > freshEffectiveConc {
			_ = permits.ReleaseEdgeAccountPermit(ctx, acc.ID, parentID, member)
			return &EdgeAccountPermitResult{
				Acquired:           false,
				AccountID:          freshAcc.ID,
				ParentAccountID:    parentID,
				MaxConcurrency:     freshEffectiveConc,
				CurrentConcurrency: current - 1,
				TTLSeconds:         EdgeAccountPermitTTLSeconds,
				PolicyVersion:      policyVersion,
			}, nil
		}
		var freshParentID int64
		if freshAcc.ParentAccountID != nil && *freshAcc.ParentAccountID > 0 && *freshAcc.ParentAccountID != freshAcc.ID {
			freshParentID = *freshAcc.ParentAccountID
		}
		if freshParentID != parentID {
			_ = permits.ReleaseEdgeAccountPermit(ctx, acc.ID, parentID, member)
			return &EdgeAccountPermitResult{
				Acquired:           false,
				AccountID:          freshAcc.ID,
				ParentAccountID:    freshParentID,
				MaxConcurrency:     freshEffectiveConc,
				CurrentConcurrency: current - 1,
				TTLSeconds:         EdgeAccountPermitTTLSeconds,
				PolicyVersion:      policyVersion,
			}, nil
		}
		if parentID > 0 {
			freshParent, fpErr := lookup.GetAccount(ctx, parentID)
			if fpErr != nil || freshParent == nil || freshParent.Status != StatusActive || freshParent.Concurrency <= 0 {
				_ = permits.ReleaseEdgeAccountPermit(ctx, acc.ID, parentID, member)
				if fpErr != nil {
					return nil, fmt.Errorf("%w: post-acquire parent revalidation failed: %v", ErrEdgePermitUnavailable, fpErr)
				}
				return nil, fmt.Errorf("%w: parent account %d became inactive during permit acquire", ErrEdgeCredentialForbidden, parentID)
			}
			if pv := freshParent.UpdatedAt.UnixNano(); pv > policyVersion {
				policyVersion = pv
			}
			freshParentConc := DefaultAIMDLimiter().EffectiveLimit(freshParent.ID, freshParent.Concurrency)
			if freshParentConc < parentConc {
				// Parent cap shrank (Web edit or AIMD throttle) during acquire; fail closed so caller retries.
				_ = permits.ReleaseEdgeAccountPermit(ctx, acc.ID, parentID, member)
				return &EdgeAccountPermitResult{
					Acquired:           false,
					AccountID:          freshAcc.ID,
					ParentAccountID:    parentID,
					MaxConcurrency:     freshParentConc,
					CurrentConcurrency: current - 1,
					TTLSeconds:         EdgeAccountPermitTTLSeconds,
					PolicyVersion:      policyVersion,
				}, nil
			}
		}
		acc = freshAcc
		effectiveConc = freshEffectiveConc
	}
	return &EdgeAccountPermitResult{
		Acquired:           acquired,
		AccountID:          acc.ID,
		ParentAccountID:    parentID,
		MaxConcurrency:     effectiveConc,
		CurrentConcurrency: current,
		TTLSeconds:         EdgeAccountPermitTTLSeconds,
		PolicyVersion:      policyVersion,
	}, nil
}

// RefreshEdgeAccountPermitForLease renews an owned permit while validating that the
// binding lease is still active and non-revoked. Never recreates an expired/lost permit,
// and fails closed if account lookup fails so a shadow parent slot can never silently drop.
func RefreshEdgeAccountPermitForLease(
	ctx context.Context,
	leases *BerthEdgeLeaseService,
	lookup EdgeAccountLookup,
	permits EdgeAccountPermitCache,
	callingNodeID int64,
	leaseID string,
	accountID int64,
	hintParentAccountID int64,
	operationID string,
	now time.Time,
) (bool, error) {
	if lookup == nil || permits == nil {
		return false, ErrEdgePermitUnavailable
	}
	opID := strings.TrimSpace(operationID)
	if opID == "" || len(opID) > 128 {
		return false, ErrEdgeLeaseInvalid
	}
	if err := verifyEdgeLeaseAndBinding(ctx, leases, callingNodeID, leaseID, accountID, now); err != nil {
		return false, err
	}

	acc, err := lookup.GetAccount(ctx, accountID)
	if err != nil {
		return false, fmt.Errorf("%w: account lookup failed during permit refresh: %v", ErrEdgePermitUnavailable, err)
	}
	if acc == nil || acc.Status != StatusActive {
		return false, fmt.Errorf("%w: account %d is not active", ErrEdgeCredentialForbidden, accountID)
	}
	var parentID int64
	if acc.ParentAccountID != nil && *acc.ParentAccountID > 0 && *acc.ParentAccountID != acc.ID {
		parentID = *acc.ParentAccountID
	} else if hintParentAccountID > 0 && hintParentAccountID != accountID {
		parentID = hintParentAccountID
	}
	if parentID > 0 {
		parent, pErr := lookup.GetAccount(ctx, parentID)
		if pErr != nil {
			return false, fmt.Errorf("%w: parent account lookup failed during permit refresh: %v", ErrEdgePermitUnavailable, pErr)
		}
		if parent == nil || parent.Status != StatusActive {
			return false, fmt.Errorf("%w: parent account %d is not active", ErrEdgeCredentialForbidden, parentID)
		}
	}

	member := formatEdgePermitMember(callingNodeID, opID)
	owned, err := permits.RefreshEdgeAccountPermit(ctx, accountID, parentID, member, EdgeAccountPermitTTLSeconds)
	if err != nil {
		return false, fmt.Errorf("%w: %v", ErrEdgePermitUnavailable, err)
	}
	return owned, nil
}

// ReleaseEdgeAccountPermitForNode idempotently releases a node-owned permit even if
// the underlying lease has already expired or been revoked.
func ReleaseEdgeAccountPermitForNode(
	ctx context.Context,
	lookup EdgeAccountLookup,
	permits EdgeAccountPermitCache,
	callingNodeID int64,
	accountID int64,
	parentAccountID int64,
	operationID string,
) error {
	if permits == nil {
		return nil
	}
	opID := strings.TrimSpace(operationID)
	if callingNodeID <= 0 || accountID <= 0 || opID == "" || len(opID) > 128 {
		return ErrEdgeLeaseInvalid
	}
	if parentAccountID <= 0 && lookup != nil {
		if acc, err := lookup.GetAccount(ctx, accountID); err == nil && acc != nil && acc.ParentAccountID != nil && *acc.ParentAccountID > 0 && *acc.ParentAccountID != acc.ID {
			parentAccountID = *acc.ParentAccountID
		}
	}
	member := formatEdgePermitMember(callingNodeID, opID)
	return permits.ReleaseEdgeAccountPermit(ctx, accountID, parentAccountID, member)
}
