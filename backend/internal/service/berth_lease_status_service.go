package service

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	infraerrors "github.com/jk-zhang-meta/berth/internal/pkg/errors"
	"golang.org/x/sync/singleflight"
)

const (
	defaultLeaseStatusPositiveTTL     = 5 * time.Minute
	defaultLeaseStatusNegativeTTL     = 60 * time.Second
	defaultLeaseStatusMaxStaleAge     = 30 * time.Minute
	defaultLeaseStatusMinPositiveTTL  = 5 * time.Second
	defaultLeaseStatusFetchTimeout    = 8 * time.Second
	defaultLeaseStatusPruneInterval   = 5 * time.Minute
	defaultLeaseStatusMaxCacheEntries = 4096
)

// ErrEdgeLeaseStatusUnavailable is returned when the lease status service is not wired.
var ErrEdgeLeaseStatusUnavailable = infraerrors.New(
	http.StatusServiceUnavailable,
	"EDGE_LEASE_STATUS_UNAVAILABLE",
	"Lease status service is unavailable",
)

// LeaseStatusWindow describes one normalized rate-limit window (e.g. five_hour, seven_day, seven_day_fable).
type LeaseStatusWindow struct {
	UsedPercentage float64 `json:"used_percentage"`
	ResetsAt       int64   `json:"resets_at,omitempty"`
	WindowMinutes  int     `json:"window_minutes,omitempty"`
}

// LeaseStatusAntigravityBucket describes one Antigravity quota bucket ("<family>-5h" / "<family>-weekly").
type LeaseStatusAntigravityBucket struct {
	RemainingFraction float64 `json:"remaining_fraction"`
	ResetTime         string  `json:"reset_time"`
}

// LeaseStatusResets describes sanitized reset-card inventory for an account.
type LeaseStatusResets struct {
	Known          bool   `json:"known"`
	AvailableCount int    `json:"available_count"`
	NextTitle      string `json:"next_title,omitempty"`
	NextExpiresAt  int64  `json:"next_expires_at,omitempty"`
}

// LeaseAccountStatus is the sanitized, real-time per-account quota + reset-card
// status payload returned by GET /api/v1/ags/leases/:id/status.
// It strictly omits upstream tokens, emails, organization IDs, and grant/credit IDs.
type LeaseAccountStatus struct {
	AccountID        int64                                    `json:"account_id"`
	Platform         string                                   `json:"platform"`
	AccountType      string                                   `json:"account_type"`
	AuthMode         string                                   `json:"auth_mode"`
	FetchedAt        int64                                    `json:"fetched_at"`
	Windows          map[string]*LeaseStatusWindow            `json:"windows,omitempty"`
	AntigravityQuota map[string]*LeaseStatusAntigravityBucket `json:"antigravity_quota,omitempty"`
	Resets           *LeaseStatusResets                       `json:"resets,omitempty"`
}

type leaseStatusUsageProvider interface {
	GetUsage(ctx context.Context, accountID int64, force ...bool) (*UsageInfo, error)
}

type leaseStatusClaudeResetProvider interface {
	Query(ctx context.Context, id int64) (*ClaudeResetCredits, error)
}

type leaseStatusOpenAIQuotaProvider interface {
	QueryUsage(ctx context.Context, accountID int64) (*OpenAIQuotaUsage, error)
}

type leaseStatusCacheEntry struct {
	status    *LeaseAccountStatus
	expiresAt time.Time
	degraded  bool
}

// BerthLeaseStatusService serves sanitized, per-account quota and reset-card
// snapshots for the exact account bound to an active, caller-owned AGS lease.
type BerthLeaseStatusService struct {
	leases       *BerthEdgeLeaseService
	accounts     EdgeAccountLookup
	usage        leaseStatusUsageProvider
	claudeResets leaseStatusClaudeResetProvider
	openaiQuota  leaseStatusOpenAIQuotaProvider

	positiveTTL     time.Duration
	negativeTTL     time.Duration
	maxStaleAge     time.Duration
	fetchTimeout    time.Duration
	pruneInterval   time.Duration
	maxCacheEntries int
	now             func() time.Time

	cacheMu     sync.RWMutex
	cache       map[int64]*leaseStatusCacheEntry
	refreshing  map[int64]struct{}
	lastPruneAt time.Time
	flight      singleflight.Group
}

// NewBerthLeaseStatusService constructs a BerthLeaseStatusService wired with
// the production Central services.
func NewBerthLeaseStatusService(
	leases *BerthEdgeLeaseService,
	accounts EdgeAccountLookup,
	usage *AccountUsageService,
	claudeResets *ClaudeResetCreditService,
	openaiQuota *OpenAIQuotaService,
) *BerthLeaseStatusService {
	var (
		usageProv  leaseStatusUsageProvider
		claudeProv leaseStatusClaudeResetProvider
		openAIProv leaseStatusOpenAIQuotaProvider
	)
	if usage != nil {
		usageProv = usage
	}
	if claudeResets != nil {
		claudeProv = claudeResets
	}
	if openaiQuota != nil {
		openAIProv = openaiQuota
	}
	return newBerthLeaseStatusServiceWithProviders(leases, accounts, usageProv, claudeProv, openAIProv)
}

func newBerthLeaseStatusServiceWithProviders(
	leases *BerthEdgeLeaseService,
	accounts EdgeAccountLookup,
	usage leaseStatusUsageProvider,
	claudeResets leaseStatusClaudeResetProvider,
	openaiQuota leaseStatusOpenAIQuotaProvider,
) *BerthLeaseStatusService {
	return &BerthLeaseStatusService{
		leases:          leases,
		accounts:        accounts,
		usage:           usage,
		claudeResets:    claudeResets,
		openaiQuota:     openaiQuota,
		positiveTTL:     defaultLeaseStatusPositiveTTL,
		negativeTTL:     defaultLeaseStatusNegativeTTL,
		maxStaleAge:     defaultLeaseStatusMaxStaleAge,
		fetchTimeout:    defaultLeaseStatusFetchTimeout,
		pruneInterval:   defaultLeaseStatusPruneInterval,
		maxCacheEntries: defaultLeaseStatusMaxCacheEntries,
		now:             time.Now,
		cache:           make(map[int64]*leaseStatusCacheEntry),
		refreshing:      make(map[int64]struct{}),
	}
}

// GetLeaseStatus validates that leaseID exists, is active (non-revoked, non-expired),
// and belongs to (userID, callerAPIKeyID), then returns a sanitized quota and reset-card
// status payload for the exact account currently bound to the lease.
func (s *BerthLeaseStatusService) GetLeaseStatus(
	ctx context.Context,
	userID, callerAPIKeyID int64,
	leaseID string,
) (*LeaseAccountStatus, error) {
	if s == nil || s.leases == nil || s.accounts == nil {
		return nil, ErrEdgeLeaseStatusUnavailable
	}
	leaseID = strings.TrimSpace(leaseID)
	if leaseID == "" {
		return nil, ErrEdgeLeaseInvalid
	}

	rec, err := s.leases.GetLeaseRecord(ctx, leaseID)
	if err != nil {
		return nil, err
	}
	if userID <= 0 || rec.UserID != userID {
		return nil, ErrEdgeLeaseForbidden
	}
	if callerAPIKeyID > 0 && rec.APIKeyID > 0 && callerAPIKeyID != rec.APIKeyID {
		return nil, ErrEdgeLeaseForbidden
	}
	now := s.now()
	if rec.RevokedAt != nil || (!rec.ExpiresAt.IsZero() && !now.Before(rec.ExpiresAt)) {
		return nil, ErrEdgeLeaseRevoked
	}
	if rec.AccountID <= 0 {
		return nil, ErrEdgeLeaseNotFound
	}

	if cached := s.getFreshCached(rec.AccountID, now); cached != nil {
		return cloneAndSanitizeLeaseAccountStatus(cached, now), nil
	}

	// Instant stale-while-revalidate: when valid stale data within maxStaleAge already
	// exists, fire ONE coalesced background refresh and return the stale snapshot
	// immediately instead of blocking the HTTP caller behind slow upstream fetches.
	if stale := s.getUsableStaleCached(rec.AccountID, now); stale != nil {
		s.triggerBackgroundRefresh(rec.AccountID, rec.Platform)
		return cloneAndSanitizeLeaseAccountStatus(stale, now), nil
	}

	key := strconv.FormatInt(rec.AccountID, 10)
	resCh := s.flight.DoChan(key, func() (any, error) {
		return s.loadOrRefreshAccountStatus(ctx, rec.AccountID, rec.Platform)
	})

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-resCh:
		if res.Err != nil {
			return nil, res.Err
		}
		st, _ := res.Val.(*LeaseAccountStatus)
		return cloneAndSanitizeLeaseAccountStatus(st, s.now()), nil
	}
}

func (s *BerthLeaseStatusService) getFreshCached(accountID int64, now time.Time) *LeaseAccountStatus {
	s.cacheMu.RLock()
	entry := s.cache[accountID]
	s.cacheMu.RUnlock()
	if entry == nil || entry.status == nil || !now.Before(entry.expiresAt) {
		return nil
	}
	if entry.degraded && hasLeaseStatusPayloadData(entry.status) && entry.status.FetchedAt > 0 && s.maxStaleAge > 0 &&
		now.Sub(time.Unix(entry.status.FetchedAt, 0)) > s.maxStaleAge {
		return nil
	}
	return entry.status
}

func (s *BerthLeaseStatusService) degradedCacheExpiresAt(st *LeaseAccountStatus, now time.Time) time.Time {
	exp := now.Add(s.negativeTTL)
	if st != nil && st.FetchedAt > 0 && s.maxStaleAge > 0 && hasLeaseStatusPayloadData(st) {
		staleCutoff := time.Unix(st.FetchedAt, 0).Add(s.maxStaleAge)
		if staleCutoff.Before(exp) {
			return staleCutoff
		}
	}
	return exp
}

func hasLeaseStatusPayloadData(st *LeaseAccountStatus) bool {
	if st == nil {
		return false
	}
	return len(st.Windows) > 0 || len(st.AntigravityQuota) > 0 || (st.Resets != nil && st.Resets.Known)
}

func (s *BerthLeaseStatusService) getUsableStaleCached(accountID int64, now time.Time) *LeaseAccountStatus {
	if s.maxStaleAge <= 0 {
		return nil
	}
	s.cacheMu.RLock()
	entry := s.cache[accountID]
	s.cacheMu.RUnlock()
	if entry == nil || entry.status == nil || entry.status.FetchedAt <= 0 {
		return nil
	}
	if now.Sub(time.Unix(entry.status.FetchedAt, 0)) > s.maxStaleAge {
		return nil
	}
	// Do not serve an empty cold-failure placeholder via SWR after its negative TTL
	// expires; let cold callers synchronously attempt recovery instead.
	if entry.degraded && !hasLeaseStatusPayloadData(entry.status) {
		return nil
	}
	return entry.status
}

func (s *BerthLeaseStatusService) triggerBackgroundRefresh(accountID int64, leasePlatform string) {
	s.cacheMu.Lock()
	if s.refreshing == nil {
		s.refreshing = make(map[int64]struct{})
	}
	if _, active := s.refreshing[accountID]; active {
		s.cacheMu.Unlock()
		return
	}
	s.refreshing[accountID] = struct{}{}
	s.cacheMu.Unlock()

	go func() {
		defer func() {
			s.cacheMu.Lock()
			delete(s.refreshing, accountID)
			s.cacheMu.Unlock()
		}()
		key := strconv.FormatInt(accountID, 10)
		_, _, _ = s.flight.Do(key, func() (any, error) {
			return s.loadOrRefreshAccountStatus(context.Background(), accountID, leasePlatform)
		})
	}()
}

func (s *BerthLeaseStatusService) loadOrRefreshAccountStatus(
	ctx context.Context,
	accountID int64,
	leasePlatform string,
) (*LeaseAccountStatus, error) {
	now := s.now()

	s.cacheMu.RLock()
	prev := s.cache[accountID]
	s.cacheMu.RUnlock()
	if prev != nil && prev.status != nil && now.Before(prev.expiresAt) {
		return prev.status, nil
	}

	var stale *LeaseAccountStatus
	if prev != nil && prev.status != nil && prev.status.FetchedAt > 0 && s.maxStaleAge > 0 &&
		now.Sub(time.Unix(prev.status.FetchedAt, 0)) <= s.maxStaleAge {
		stale = prev.status
	}

	fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.fetchTimeout)
	defer cancel()

	acc, err := s.accounts.GetAccount(fetchCtx, accountID)
	if err != nil || acc == nil {
		if errors.Is(err, ErrAccountNotFound) || errors.Is(err, sql.ErrNoRows) {
			s.evictCache(accountID)
			return nil, ErrAccountNotFound
		}
		fallback := stale
		if fallback == nil {
			fallback = &LeaseAccountStatus{
				AccountID: accountID,
				Platform:  strings.TrimSpace(leasePlatform),
				FetchedAt: now.Unix(),
			}
		}
		s.storeCache(accountID, fallback, s.degradedCacheExpiresAt(fallback, now), true)
		return fallback, nil
	}

	fresh, fetchErr := s.fetchAccountStatus(fetchCtx, acc, leasePlatform, now)
	if fetchErr != nil {
		final := mergeWithStaleStatus(fresh, stale)
		s.storeCache(accountID, final, s.degradedCacheExpiresAt(final, now), true)
		return final, nil
	}

	s.storeCache(accountID, fresh, s.positiveCacheExpiresAt(fresh, now), false)
	return fresh, nil
}

func (s *BerthLeaseStatusService) positiveCacheExpiresAt(fresh *LeaseAccountStatus, now time.Time) time.Time {
	ttl := s.positiveTTL
	expiresAt := now.Add(ttl)
	if fresh == nil || fresh.Resets == nil || !fresh.Resets.Known || fresh.Resets.AvailableCount <= 0 || fresh.Resets.NextExpiresAt <= 0 {
		return expiresAt
	}
	nextExp := time.Unix(fresh.Resets.NextExpiresAt, 0)
	if nextExp.After(now) && nextExp.Before(expiresAt) {
		floor := now.Add(defaultLeaseStatusMinPositiveTTL)
		if nextExp.Before(floor) {
			if floor.Before(expiresAt) {
				return floor
			}
			return expiresAt
		}
		return nextExp
	}
	return expiresAt
}

func (s *BerthLeaseStatusService) evictCache(accountID int64) {
	s.cacheMu.Lock()
	delete(s.cache, accountID)
	s.cacheMu.Unlock()
}

func (s *BerthLeaseStatusService) storeCache(accountID int64, status *LeaseAccountStatus, expiresAt time.Time, degraded bool) {
	if status == nil {
		return
	}
	stored := cloneLeaseAccountStatus(status)
	now := s.now()
	s.cacheMu.Lock()
	s.cache[accountID] = &leaseStatusCacheEntry{
		status:    stored,
		expiresAt: expiresAt,
		degraded:  degraded,
	}
	s.pruneCacheLocked(now, accountID)
	s.cacheMu.Unlock()
}

func (s *BerthLeaseStatusService) pruneCacheLocked(now time.Time, keepAccountID int64) {
	pruneEvery := s.pruneInterval
	if pruneEvery <= 0 {
		pruneEvery = defaultLeaseStatusPruneInterval
	}
	maxEntries := s.maxCacheEntries
	if maxEntries <= 0 {
		maxEntries = defaultLeaseStatusMaxCacheEntries
	}
	overCap := len(s.cache) > maxEntries
	if !overCap && !s.lastPruneAt.IsZero() && now.Sub(s.lastPruneAt) < pruneEvery {
		return
	}
	s.lastPruneAt = now
	for id, entry := range s.cache {
		if id == keepAccountID {
			continue
		}
		if entry == nil || entry.status == nil {
			delete(s.cache, id)
			continue
		}
		if now.Before(entry.expiresAt) {
			continue
		}
		if s.maxStaleAge <= 0 || entry.status.FetchedAt <= 0 ||
			now.Sub(time.Unix(entry.status.FetchedAt, 0)) > s.maxStaleAge {
			delete(s.cache, id)
		}
	}
	for len(s.cache) > maxEntries {
		var (
			oldestID  int64
			oldestExp time.Time
			found     bool
		)
		for id, entry := range s.cache {
			if id == keepAccountID {
				continue
			}
			exp := time.Time{}
			if entry != nil {
				exp = entry.expiresAt
			}
			if !found || exp.Before(oldestExp) {
				oldestID = id
				oldestExp = exp
				found = true
			}
		}
		if !found {
			break
		}
		delete(s.cache, oldestID)
	}
}

func (s *BerthLeaseStatusService) fetchAccountStatus(
	ctx context.Context,
	acc *Account,
	leasePlatform string,
	now time.Time,
) (*LeaseAccountStatus, error) {
	credAcc := acc
	if acc.IsShadow() && acc.ParentAccountID != nil && *acc.ParentAccountID > 0 && s.accounts != nil {
		if parent, err := s.accounts.GetAccount(ctx, *acc.ParentAccountID); err == nil && parent != nil {
			credAcc = parent
		}
	}

	platform := strings.TrimSpace(acc.Platform)
	if platform == "" {
		platform = strings.TrimSpace(leasePlatform)
	}
	accountType := strings.TrimSpace(acc.Type)
	if accountType == "" && credAcc != nil {
		accountType = strings.TrimSpace(credAcc.Type)
	}

	out := &LeaseAccountStatus{
		AccountID:   acc.ID,
		Platform:    platform,
		AccountType: accountType,
		AuthMode:    resolveLeaseStatusAuthMode(credAcc),
		FetchedAt:   now.Unix(),
	}

	edgeAccountID := acc.ID
	if acc.IsShadow() && (acc.ProxyID == nil || *acc.ProxyID <= 0) && credAcc != nil && credAcc.ID > 0 {
		edgeAccountID = credAcc.ID
	}
	accCtx := WithEdgeOAuthAccountID(ctx, edgeAccountID)

	switch strings.ToLower(platform) {
	case PlatformAnthropic, "claude":
		return s.populateAnthropicStatus(accCtx, acc, out, now)
	case PlatformOpenAI, "codex":
		return s.populateOpenAIStatus(accCtx, acc, credAcc, out, now)
	case PlatformAntigravity, PlatformGemini:
		return s.populateAntigravityStatus(accCtx, acc, out)
	case PlatformGrok, "xai":
		return s.populateGrokStatus(accCtx, acc, out)
	default:
		return out, nil
	}
}

func (s *BerthLeaseStatusService) populateAnthropicStatus(
	ctx context.Context,
	acc *Account,
	out *LeaseAccountStatus,
	now time.Time,
) (*LeaseAccountStatus, error) {
	if acc.Type != AccountTypeOAuth {
		return out, nil
	}

	var (
		usageInfo    *UsageInfo
		usageErr     error
		resetCredits *ClaudeResetCredits
		resetErr     error
		wg           sync.WaitGroup
	)
	if s.usage != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			usageInfo, usageErr = s.usage.GetUsage(ctx, acc.ID)
		}()
	}
	if s.claudeResets != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resetCredits, resetErr = s.claudeResets.Query(ctx, acc.ID)
		}()
	}
	wg.Wait()

	if usageErr == nil && usageInfo != nil {
		windows := make(map[string]*LeaseStatusWindow, 3)
		if w := leaseStatusWindowFromProgress(usageInfo.FiveHour, 300); w != nil {
			windows["five_hour"] = w
		}
		if w := leaseStatusWindowFromProgress(usageInfo.SevenDay, 10080); w != nil {
			windows["seven_day"] = w
		}
		if w := leaseStatusWindowFromProgress(usageInfo.SevenDayFable, 10080); w != nil {
			windows["seven_day_fable"] = w
		}
		if len(windows) > 0 {
			out.Windows = windows
		}
	}

	if resetErr == nil && resetCredits != nil {
		out.Resets = buildClaudeLeaseStatusResets(resetCredits, now)
	} else if s.claudeResets != nil {
		out.Resets = &LeaseStatusResets{Known: false}
	}

	if usageErr != nil {
		return out, usageErr
	}
	if resetErr != nil {
		return out, resetErr
	}
	return out, nil
}

func (s *BerthLeaseStatusService) populateOpenAIStatus(
	ctx context.Context,
	acc, credAcc *Account,
	out *LeaseAccountStatus,
	now time.Time,
) (*LeaseAccountStatus, error) {
	if credAcc == nil {
		credAcc = acc
	}
	if credAcc.Type != AccountTypeOAuth || credAcc.IsOpenAISIWC() || credAcc.IsOpenAIPersonalAccessToken() {
		return out, nil
	}

	if s.openaiQuota != nil {
		quotaUsage, err := s.openaiQuota.QueryUsage(ctx, acc.ID)
		if err != nil {
			if passive := buildCodexPassiveLeaseWindows(acc.Extra, now); len(passive) > 0 {
				out.Windows = passive
			}
			out.Resets = &LeaseStatusResets{Known: false}
			return out, err
		}
		if quotaUsage != nil {
			if windows := buildOpenAILeaseStatusWindows(selectOpenAIRateLimitForAccount(acc, quotaUsage), now); len(windows) > 0 {
				out.Windows = windows
			} else if passive := buildCodexPassiveLeaseWindows(acc.Extra, now); len(passive) > 0 {
				out.Windows = passive
			}
			if quotaUsage.RateLimitResetCredits != nil {
				out.Resets = buildOpenAILeaseStatusResets(quotaUsage.RateLimitResetCredits, now)
			} else {
				out.Resets = &LeaseStatusResets{Known: false}
			}
		} else {
			out.Resets = &LeaseStatusResets{Known: false}
		}
		return out, nil
	}

	if s.usage != nil {
		usageInfo, err := s.usage.GetUsage(ctx, acc.ID)
		if err != nil {
			out.Resets = &LeaseStatusResets{Known: false}
			return out, err
		}
		if usageInfo != nil {
			windows := make(map[string]*LeaseStatusWindow, 2)
			if w := leaseStatusWindowFromProgress(usageInfo.FiveHour, 300); w != nil {
				windows["five_hour"] = w
			}
			if w := leaseStatusWindowFromProgress(usageInfo.SevenDay, 10080); w != nil {
				windows["seven_day"] = w
			}
			if len(windows) > 0 {
				out.Windows = windows
			}
		}
	}
	out.Resets = &LeaseStatusResets{Known: false}
	return out, nil
}

func (s *BerthLeaseStatusService) populateAntigravityStatus(
	ctx context.Context,
	acc *Account,
	out *LeaseAccountStatus,
) (*LeaseAccountStatus, error) {
	if acc.Type != AccountTypeOAuth {
		return out, nil
	}
	if s.usage == nil {
		out.Resets = &LeaseStatusResets{Known: false}
		return out, nil
	}
	usageInfo, err := s.usage.GetUsage(ctx, acc.ID)
	if err != nil {
		out.Resets = &LeaseStatusResets{Known: false}
		return out, err
	}

	out.AntigravityQuota = buildAntigravityLeaseStatusBuckets(usageInfo)
	out.Resets = buildAntigravityLeaseStatusResets(usageInfo)

	if usageInfo != nil && (usageInfo.ErrorCode != "" || usageInfo.Error != "") && len(out.AntigravityQuota) == 0 {
		return out, errors.New("antigravity usage degraded")
	}
	return out, nil
}

func (s *BerthLeaseStatusService) populateGrokStatus(
	ctx context.Context,
	acc *Account,
	out *LeaseAccountStatus,
) (*LeaseAccountStatus, error) {
	if acc.Type != AccountTypeOAuth {
		return out, nil
	}
	out.Resets = &LeaseStatusResets{Known: false}
	if s.usage == nil {
		return out, nil
	}
	usageInfo, err := s.usage.GetUsage(ctx, acc.ID)
	if err != nil {
		return out, err
	}
	if usageInfo != nil {
		windows := make(map[string]*LeaseStatusWindow, 3)
		if w := leaseStatusWindowFromProgress(usageInfo.FiveHour, 300); w != nil {
			windows["five_hour"] = w
		}
		if w := leaseStatusWindowFromProgress(usageInfo.SevenDay, 10080); w != nil {
			windows["seven_day"] = w
		}
		if w := leaseStatusWindowFromProgress(usageInfo.ThirtyDay, 43200); w != nil {
			windows["thirty_day"] = w
		}
		if len(windows) > 0 {
			out.Windows = windows
		}
		if usageInfo.ErrorCode != "" && len(out.Windows) == 0 {
			return out, errors.New("grok usage degraded")
		}
	}
	return out, nil
}

func resolveLeaseStatusAuthMode(acc *Account) string {
	if acc == nil {
		return ""
	}
	if acc.IsOpenAISIWC() {
		return OpenAIAuthModeSIWC
	}
	if acc.IsOpenAIPersonalAccessToken() {
		return OpenAIAuthModePersonalAccessToken
	}
	return strings.TrimSpace(acc.GetCredential(openAIAuthModeCredentialKey))
}

func leaseStatusWindowFromProgress(p *UsageProgress, windowMinutes int) *LeaseStatusWindow {
	if p == nil || p.UtilizationUnknown {
		return nil
	}
	w := &LeaseStatusWindow{
		UsedPercentage: clampLeasePercentage(p.Utilization),
		WindowMinutes:  windowMinutes,
	}
	if p.ResetsAt != nil && !p.ResetsAt.IsZero() {
		w.ResetsAt = p.ResetsAt.Unix()
	}
	return w
}

func buildClaudeLeaseStatusResets(credits *ClaudeResetCredits, now time.Time) *LeaseStatusResets {
	if credits == nil {
		return &LeaseStatusResets{Known: false}
	}
	if !credits.Eligible {
		return &LeaseStatusResets{
			Known:          true,
			AvailableCount: 0,
		}
	}
	total := 0
	var earliest *ClaudeResetCredit
	var firstActive *ClaudeResetCredit
	for i := range credits.Credits {
		c := &credits.Credits[i]
		if c.ResetsLeft <= 0 {
			continue
		}
		if c.StartsAt != nil && now.Before(*c.StartsAt) {
			continue
		}
		if c.ExpiresAt != nil && !now.Before(*c.ExpiresAt) {
			continue
		}
		total += c.ResetsLeft
		if firstActive == nil {
			firstActive = c
		}
		if c.ExpiresAt != nil && !c.ExpiresAt.IsZero() {
			if earliest == nil || c.ExpiresAt.Before(*earliest.ExpiresAt) {
				earliest = c
			}
		}
	}
	res := &LeaseStatusResets{
		Known:          true,
		AvailableCount: total,
	}
	if total <= 0 {
		return res
	}
	chosen := earliest
	if chosen == nil {
		chosen = firstActive
	}
	if chosen != nil {
		res.NextTitle = claudeResetCreditTitle(chosen)
		if chosen.ExpiresAt != nil && !chosen.ExpiresAt.IsZero() {
			res.NextExpiresAt = chosen.ExpiresAt.Unix()
		}
	}
	return res
}

func claudeResetCreditTitle(c *ClaudeResetCredit) string {
	if c == nil {
		return ""
	}
	var hasFiveHour, hasSevenDay, hasFable bool
	for _, w := range c.Clears {
		switch strings.ToLower(strings.TrimSpace(w)) {
		case "five_hour":
			hasFiveHour = true
		case "seven_day":
			hasSevenDay = true
		case "seven_day_overage_included":
			hasFable = true
		}
	}
	if hasFable && !hasSevenDay {
		return "Fable reset"
	}
	if label := strings.TrimSpace(c.Label); label != "" {
		return label
	}
	switch {
	case hasFiveHour && hasSevenDay:
		return "Full reset"
	case hasSevenDay:
		return "Weekly reset"
	case hasFiveHour:
		return "Session reset"
	default:
		return "Reset"
	}
}

func selectOpenAIRateLimitForAccount(acc *Account, usage *OpenAIQuotaUsage) *OpenAIRateLimit {
	if usage == nil {
		return nil
	}
	if acc != nil && acc.IsShadow() {
		for i := range usage.AdditionalRateLimits {
			if usage.AdditionalRateLimits[i].MeteredFeature == "codex_bengalfox" &&
				usage.AdditionalRateLimits[i].RateLimit != nil {
				return usage.AdditionalRateLimits[i].RateLimit
			}
		}
	}
	return usage.RateLimit
}

func buildOpenAILeaseStatusWindows(rl *OpenAIRateLimit, now time.Time) map[string]*LeaseStatusWindow {
	if rl == nil {
		return nil
	}
	var fiveHourSrc, sevenDaySrc *OpenAIRateLimitWindow
	p, s := rl.PrimaryWindow, rl.SecondaryWindow
	switch {
	case p != nil && s != nil:
		pSec, sSec := p.LimitWindowSeconds, s.LimitWindowSeconds
		switch {
		case pSec > 0 && sSec > 0:
			if pSec < sSec {
				fiveHourSrc, sevenDaySrc = p, s
			} else {
				sevenDaySrc, fiveHourSrc = p, s
			}
		case pSec > 0:
			if pSec <= 6*3600 {
				fiveHourSrc, sevenDaySrc = p, s
			} else {
				sevenDaySrc, fiveHourSrc = p, s
			}
		case sSec > 0:
			if sSec <= 6*3600 {
				sevenDaySrc, fiveHourSrc = p, s
			} else {
				fiveHourSrc, sevenDaySrc = p, s
			}
		default:
			sevenDaySrc, fiveHourSrc = p, s
		}
	case p != nil:
		if p.LimitWindowSeconds > 0 && p.LimitWindowSeconds <= 6*3600 {
			fiveHourSrc = p
		} else {
			sevenDaySrc = p
		}
	case s != nil:
		if s.LimitWindowSeconds > 0 && s.LimitWindowSeconds <= 6*3600 {
			fiveHourSrc = s
		} else {
			sevenDaySrc = s
		}
	}

	windows := make(map[string]*LeaseStatusWindow, 2)
	if fiveHourSrc != nil {
		windows["five_hour"] = leaseStatusWindowFromOpenAI(fiveHourSrc, 300, now)
	}
	if sevenDaySrc != nil {
		windows["seven_day"] = leaseStatusWindowFromOpenAI(sevenDaySrc, 10080, now)
	}
	if len(windows) == 0 {
		return nil
	}
	return windows
}

func leaseStatusWindowFromOpenAI(src *OpenAIRateLimitWindow, defaultMinutes int, now time.Time) *LeaseStatusWindow {
	if src == nil {
		return nil
	}
	wm := defaultMinutes
	if src.LimitWindowSeconds > 0 {
		wm = int(src.LimitWindowSeconds / 60)
	}
	resetsAt := src.ResetAt
	if resetsAt <= 0 && src.ResetAfterSeconds > 0 {
		resetsAt = now.Unix() + src.ResetAfterSeconds
	}
	return &LeaseStatusWindow{
		UsedPercentage: clampLeasePercentage(src.UsedPercent),
		ResetsAt:       resetsAt,
		WindowMinutes:  wm,
	}
}

func buildCodexPassiveLeaseWindows(extra map[string]any, now time.Time) map[string]*LeaseStatusWindow {
	if len(extra) == 0 {
		return nil
	}
	windows := make(map[string]*LeaseStatusWindow, 2)
	if p5 := buildCodexUsageProgressFromExtra(extra, "5h", now); p5 != nil {
		windows["five_hour"] = leaseStatusWindowFromProgress(p5, 300)
	}
	if p7 := buildCodexUsageProgressFromExtra(extra, "7d", now); p7 != nil {
		windows["seven_day"] = leaseStatusWindowFromProgress(p7, 10080)
	}
	if len(windows) == 0 {
		return nil
	}
	return windows
}

func buildOpenAILeaseStatusResets(credits *OpenAIRateLimitResetCredits, now time.Time) *LeaseStatusResets {
	if credits == nil {
		return &LeaseStatusResets{Known: false}
	}
	var earliest time.Time
	nonExpiredCount := 0
	expiredCount := 0
	for _, c := range credits.Credits {
		raw := strings.TrimSpace(c.ExpiresAt)
		if raw == "" {
			nonExpiredCount++
			continue
		}
		t, err := parseTime(raw)
		if err != nil {
			nonExpiredCount++
			continue
		}
		if !now.Before(t) {
			expiredCount++
			continue
		}
		nonExpiredCount++
		if earliest.IsZero() || t.Before(earliest) {
			earliest = t
		}
	}
	available := credits.AvailableCount
	if available < 0 {
		available = 0
	}
	if len(credits.Credits) > 0 {
		if nonExpiredCount == 0 {
			available = 0
		} else if expiredCount > 0 {
			available -= expiredCount
			if available < 0 {
				available = 0
			}
		}
	}
	res := &LeaseStatusResets{
		Known:          true,
		AvailableCount: available,
	}
	if available > 0 {
		res.NextTitle = "Codex reset"
		if !earliest.IsZero() {
			res.NextExpiresAt = earliest.Unix()
		}
	}
	return res
}

func buildAntigravityLeaseStatusBuckets(info *UsageInfo) map[string]*LeaseStatusAntigravityBucket {
	if info == nil {
		return nil
	}
	buckets := make(map[string]*LeaseStatusAntigravityBucket)
	for _, group := range info.AntigravityQuotaGroups {
		if group == nil {
			continue
		}
		for _, w := range group.Windows {
			if w == nil {
				continue
			}
			bucketID := strings.TrimSpace(w.bucketID)
			if bucketID == "" && strings.TrimSpace(group.Key) != "" && strings.TrimSpace(w.Window) != "" {
				bucketID = strings.TrimSpace(group.Key) + "-" + strings.TrimSpace(w.Window)
			}
			if bucketID == "" {
				continue
			}
			var rem float64
			if w.remainingFraction != nil {
				rem = clampLeaseFraction(*w.remainingFraction)
			} else {
				rem = clampLeaseFraction(1.0 - w.Utilization/100.0)
			}
			resetTime := strings.TrimSpace(w.resetTimeRaw)
			if resetTime == "" && w.ResetsAt != nil && !w.ResetsAt.IsZero() {
				resetTime = w.ResetsAt.UTC().Format(time.RFC3339)
			}
			buckets[bucketID] = &LeaseStatusAntigravityBucket{
				RemainingFraction: rem,
				ResetTime:         resetTime,
			}
		}
	}
	if len(buckets) == 0 {
		return nil
	}
	return buckets
}

func buildAntigravityLeaseStatusResets(info *UsageInfo) *LeaseStatusResets {
	if info == nil || info.AntigravityBankedResets == nil || info.AntigravityBankedResets.TotalRemaining == nil {
		return &LeaseStatusResets{Known: false}
	}
	avail := *info.AntigravityBankedResets.TotalRemaining
	if avail < 0 {
		avail = 0
	}
	res := &LeaseStatusResets{
		Known:          true,
		AvailableCount: avail,
	}
	if rawExp := strings.TrimSpace(info.AntigravityBankedResets.SoonestExpireTime); rawExp != "" {
		if t, err := parseTime(rawExp); err == nil && !t.IsZero() {
			res.NextExpiresAt = t.Unix()
		}
	}
	return res
}

func mergeWithStaleStatus(fresh, stale *LeaseAccountStatus) *LeaseAccountStatus {
	if stale == nil {
		return fresh
	}
	if fresh == nil {
		return cloneLeaseAccountStatus(stale)
	}
	sameIdentity := stale.AccountID == fresh.AccountID &&
		stale.Platform == fresh.Platform &&
		stale.AccountType == fresh.AccountType &&
		stale.AuthMode == fresh.AuthMode
	if !sameIdentity {
		return fresh
	}
	hasFreshData := len(fresh.Windows) > 0 ||
		len(fresh.AntigravityQuota) > 0 ||
		(fresh.Resets != nil && fresh.Resets.Known)
	if !hasFreshData {
		return cloneLeaseAccountStatus(stale)
	}
	merged := cloneLeaseAccountStatus(fresh)
	inheritedStaleQuota := false
	if len(merged.Windows) == 0 && len(stale.Windows) > 0 {
		merged.Windows = cloneLeaseStatusWindows(stale.Windows)
		inheritedStaleQuota = true
	}
	if len(merged.AntigravityQuota) == 0 && len(stale.AntigravityQuota) > 0 {
		merged.AntigravityQuota = cloneLeaseStatusAntigravityBuckets(stale.AntigravityQuota)
		inheritedStaleQuota = true
	}
	if inheritedStaleQuota {
		merged.FetchedAt = stale.FetchedAt
	}
	if (merged.Resets == nil || !merged.Resets.Known) && stale.Resets != nil && stale.Resets.Known {
		r := *stale.Resets
		merged.Resets = &r
	}
	return merged
}

func cloneAndSanitizeLeaseAccountStatus(in *LeaseAccountStatus, now time.Time) *LeaseAccountStatus {
	out := cloneLeaseAccountStatus(in)
	if out != nil && out.Resets != nil && out.Resets.Known && out.Resets.AvailableCount > 0 && out.Resets.NextExpiresAt > 0 &&
		!now.Before(time.Unix(out.Resets.NextExpiresAt, 0)) {
		// Never expose already-expired positive reset credits on fresh, degraded, or SWR cache hits.
		out.Resets.Known = false
		out.Resets.AvailableCount = 0
		out.Resets.NextExpiresAt = 0
	}
	return out
}

func cloneLeaseAccountStatus(in *LeaseAccountStatus) *LeaseAccountStatus {
	if in == nil {
		return nil
	}
	cp := *in
	cp.Windows = cloneLeaseStatusWindows(in.Windows)
	cp.AntigravityQuota = cloneLeaseStatusAntigravityBuckets(in.AntigravityQuota)
	if in.Resets != nil {
		r := *in.Resets
		cp.Resets = &r
	}
	return &cp
}

func cloneLeaseStatusWindows(in map[string]*LeaseStatusWindow) map[string]*LeaseStatusWindow {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]*LeaseStatusWindow, len(in))
	for k, v := range in {
		if v == nil {
			continue
		}
		vc := *v
		out[k] = &vc
	}
	return out
}

func cloneLeaseStatusAntigravityBuckets(in map[string]*LeaseStatusAntigravityBucket) map[string]*LeaseStatusAntigravityBucket {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]*LeaseStatusAntigravityBucket, len(in))
	for k, v := range in {
		if v == nil {
			continue
		}
		vc := *v
		out[k] = &vc
	}
	return out
}

func clampLeasePercentage(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

func clampLeaseFraction(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}
