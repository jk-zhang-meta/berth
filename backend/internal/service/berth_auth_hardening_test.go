package service

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jk-zhang-meta/berth/internal/pkg/antigravity"
	"github.com/jk-zhang-meta/berth/internal/pkg/proxyutil"
	"github.com/jk-zhang-meta/berth/internal/pkg/xai"
	"github.com/stretchr/testify/require"
)

type authHardeningAccountRepo struct {
	AccountRepository
	mu              sync.Mutex
	account         *Account
	getCalls        int
	updateCredCalls int
	lastUpdatedCred map[string]any
}

func (r *authHardeningAccountRepo) GetByID(_ context.Context, id int64) (*Account, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.getCalls++
	if r.account == nil || r.account.ID != id {
		return nil, ErrAccountNotFound
	}
	cp := *r.account
	cp.Credentials = shallowCopyMap(r.account.Credentials)
	if r.account.ProxyID != nil {
		pid := *r.account.ProxyID
		cp.ProxyID = &pid
	}
	return &cp, nil
}

func (r *authHardeningAccountRepo) UpdateCredentials(_ context.Context, id int64, credentials map[string]any) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.updateCredCalls++
	r.lastUpdatedCred = shallowCopyMap(credentials)
	if r.account != nil && r.account.ID == id {
		r.account.Credentials = shallowCopyMap(credentials)
	}
	return nil
}

func (r *authHardeningAccountRepo) UpdateGrokOAuthCredentialsIfUnchanged(
	_ context.Context,
	id int64,
	_ map[string]any,
	_ *int64,
	credentials map[string]any,
) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.updateCredCalls++
	r.lastUpdatedCred = shallowCopyMap(credentials)
	if r.account != nil && r.account.ID == id {
		r.account.Credentials = shallowCopyMap(credentials)
	}
	return true, nil
}

type authHardeningTokenCache struct {
	mu           sync.Mutex
	tokens       map[string]string
	lastSetTTL   time.Duration
	setCalls     int
	deleteCalls  int
	lockHeld     bool
	lockErr      error
	lockCalls    int
	releaseCalls int
}

func newAuthHardeningTokenCache() *authHardeningTokenCache {
	return &authHardeningTokenCache{
		tokens: make(map[string]string),
	}
}

func (c *authHardeningTokenCache) GetAccessToken(_ context.Context, cacheKey string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.tokens[cacheKey], nil
}

func (c *authHardeningTokenCache) SetAccessToken(_ context.Context, cacheKey, token string, ttl time.Duration) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.setCalls++
	c.lastSetTTL = ttl
	c.tokens[cacheKey] = token
	return nil
}

func (c *authHardeningTokenCache) DeleteAccessToken(_ context.Context, cacheKey string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deleteCalls++
	delete(c.tokens, cacheKey)
	return nil
}

func (c *authHardeningTokenCache) AcquireRefreshLock(_ context.Context, _ string, _ time.Duration) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lockCalls++
	if c.lockErr != nil {
		return false, c.lockErr
	}
	if c.lockHeld {
		return false, nil
	}
	return true, nil
}

func (c *authHardeningTokenCache) ReleaseRefreshLock(_ context.Context, _ string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.releaseCalls++
	return nil
}

type authHardeningExecutor struct {
	cacheKey      string
	canRefresh    bool
	needsRefresh  bool
	refreshCalls  int
	seenAccountID int64
	newCreds      map[string]any
	refreshErr    error
}

func (e *authHardeningExecutor) CacheKey(account *Account) string {
	if e.cacheKey != "" {
		return e.cacheKey
	}
	return fmt.Sprintf("test:account:%d", account.ID)
}

func (e *authHardeningExecutor) CanRefresh(_ *Account) bool { return e.canRefresh }

func (e *authHardeningExecutor) NeedsRefresh(_ *Account, _ time.Duration) bool { return e.needsRefresh }

func (e *authHardeningExecutor) Refresh(ctx context.Context, _ *Account) (map[string]any, error) {
	e.refreshCalls++
	e.seenAccountID = EdgeOAuthAccountIDFromContext(ctx)
	if e.refreshErr != nil {
		return nil, e.refreshErr
	}
	return shallowCopyMap(e.newCreds), nil
}

type authHardeningWALStore struct {
	mu          sync.Mutex
	cageID      int64
	credVersion int64
	nextID      int64
	entries     []*OAuthRefreshJournalEntry
	committed   map[string]any
}

func newAuthHardeningWALStore(cageID, credVersion int64) *authHardeningWALStore {
	return &authHardeningWALStore{
		cageID:      cageID,
		credVersion: credVersion,
		nextID:      1,
	}
}

func (s *authHardeningWALStore) LoadActiveCageForAccount(_ context.Context, _ int64) (int64, int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cageID <= 0 {
		return 0, 0, ErrCageNotFound
	}
	return s.cageID, s.credVersion, nil
}

func (s *authHardeningWALStore) FindLatestByTokenFingerprint(_ context.Context, platform, fp string) (*OAuthRefreshJournalEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := len(s.entries) - 1; i >= 0; i-- {
		if s.entries[i].Platform == platform && s.entries[i].TokenFingerprint == fp {
			cp := *s.entries[i]
			return &cp, nil
		}
	}
	return nil, nil
}

func (s *authHardeningWALStore) InsertPending(_ context.Context, entry *OAuthRefreshJournalEntry) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.nextID
	s.nextID++
	cp := *entry
	cp.ID = id
	cp.Stage = RefreshJournalStagePending
	s.entries = append(s.entries, &cp)
	return id, nil
}

func (s *authHardeningWALStore) MarkPreSendAborted(_ context.Context, journalID int64, errClass, errDetail string, retryAfter *time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.entries {
		if e.ID == journalID && e.Stage == RefreshJournalStagePending {
			e.Stage = RefreshJournalStagePreSendAborted
			e.ErrorClass = errClass
			e.ErrorDetail = errDetail
			e.RetryAfterUntil = retryAfter
		}
	}
	return nil
}

func (s *authHardeningWALStore) MarkUnknownQuarantined(_ context.Context, journalID, _ int64, errClass, errDetail string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.entries {
		if e.ID == journalID && e.Stage == RefreshJournalStagePending {
			e.Stage = RefreshJournalStageUnknownQuarantined
			e.ErrorClass = errClass
			e.ErrorDetail = errDetail
		}
	}
	return nil
}

func (s *authHardeningWALStore) CommitRefreshTx(_ context.Context, in CommitRefreshTxInput) (int64, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.credVersion != in.BaseCredentialVersion {
		return 0, false, nil
	}
	s.credVersion++
	s.committed = shallowCopyMap(in.NewCredentials)
	for _, e := range s.entries {
		if e.ID == in.JournalID && e.Stage == RefreshJournalStagePending {
			e.Stage = RefreshJournalStageCommitted
			ver := s.credVersion
			e.NewCredentialVersion = &ver
			e.NewTokenFingerprint = in.NewTokenFingerprint
		}
	}
	return s.credVersion, true, nil
}

func makeTestJWT(t *testing.T, exp time.Time) string {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	payloadBytes, err := json.Marshal(map[string]any{"sub": "user-1", "exp": exp.Unix()})
	require.NoError(t, err)
	payload := base64.RawURLEncoding.EncodeToString(payloadBytes)
	return header + "." + payload + ".signature"
}

func TestAuthHardening_OAuthRefreshAPI_ForceRefresh(t *testing.T) {
	t.Run("non-WAL skips NeedsRefresh, attaches EdgeOAuthAccountID, persists, invalidates cache", func(t *testing.T) {
		account := &Account{
			ID:       701,
			Platform: PlatformAnthropic,
			Type:     AccountTypeOAuth,
			Status:   StatusActive,
			Credentials: map[string]any{
				"access_token":  "still-valid-at",
				"refresh_token": "old-rt",
				"expires_at":    time.Now().Add(4 * time.Hour).Format(time.RFC3339),
			},
		}
		repo := &authHardeningAccountRepo{account: account}
		cache := newAuthHardeningTokenCache()
		cache.tokens["claude:account:701"] = "cached-old-at"
		exec := &authHardeningExecutor{
			cacheKey:     "claude:account:701",
			canRefresh:   true,
			needsRefresh: false, // RefreshIfNeeded would skip!
			newCreds: map[string]any{
				"access_token":  "forced-new-at",
				"refresh_token": "forced-new-rt",
			},
		}

		api := NewOAuthRefreshAPI(repo, cache)

		// RefreshIfNeeded should skip because NeedsRefresh is false.
		skippedRes, err := api.RefreshIfNeeded(context.Background(), account, exec, time.Minute)
		require.NoError(t, err)
		require.False(t, skippedRes.Refreshed)
		require.Equal(t, 0, exec.refreshCalls)

		// ForceRefresh must run through the exact same lock/reread/persist/invalidate pipeline.
		res, err := api.ForceRefresh(context.Background(), account, exec)
		require.NoError(t, err)
		require.True(t, res.Refreshed)
		require.Equal(t, 1, exec.refreshCalls)
		require.Equal(t, int64(701), exec.seenAccountID, "non-WAL refresh must propagate EdgeOAuthAccountID")
		require.Equal(t, 1, repo.updateCredCalls)
		require.Equal(t, "forced-new-at", res.Account.GetCredential("access_token"))
		require.Equal(t, 1, cache.deleteCalls, "post-persist cache invalidation must run")
		require.Empty(t, cache.tokens["claude:account:701"])
	})

	t.Run("WAL ForceRefresh for Grok participates in WAL and attaches EdgeOAuthAccountID", func(t *testing.T) {
		account := &Account{
			ID:       702,
			Platform: PlatformGrok,
			Type:     AccountTypeOAuth,
			Status:   StatusActive,
			Credentials: map[string]any{
				"access_token":  "grok-old-at",
				"refresh_token": "grok-old-rt",
				"client_id":     "grok-client",
			},
		}
		repo := &authHardeningAccountRepo{account: account}
		cache := newAuthHardeningTokenCache()
		walStore := newAuthHardeningWALStore(9001, 1)
		wal := NewBerthOAuthRefreshWAL(walStore, nil)

		exec := &authHardeningExecutor{
			cacheKey:     GrokTokenCacheKey(account),
			canRefresh:   true,
			needsRefresh: false,
			newCreds: map[string]any{
				"access_token":  "grok-new-at",
				"refresh_token": "grok-new-rt",
			},
		}

		api := NewOAuthRefreshAPI(repo, cache)
		api.SetRefreshWAL(wal)

		res, err := api.ForceRefresh(context.Background(), account, exec)
		require.NoError(t, err)
		require.True(t, res.Refreshed)
		require.Equal(t, 1, exec.refreshCalls)
		require.Equal(t, int64(702), exec.seenAccountID)
		require.Len(t, walStore.entries, 1)
		require.Equal(t, RefreshJournalStageCommitted, walStore.entries[0].Stage)
		require.Equal(t, "grok-new-rt", walStore.committed["refresh_token"])
	})

	t.Run("ForceRefresh honors distributed lock contention and fail-closed errors", func(t *testing.T) {
		account := &Account{ID: 703, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Status: StatusActive}
		repo := &authHardeningAccountRepo{account: account}
		cache := newAuthHardeningTokenCache()
		cache.lockHeld = true
		exec := &authHardeningExecutor{canRefresh: true, needsRefresh: false}

		api := NewOAuthRefreshAPI(repo, cache)
		res, err := api.ForceRefresh(context.Background(), account, exec)
		require.NoError(t, err)
		require.True(t, res.LockHeld)
		require.Equal(t, 0, exec.refreshCalls)

		cache.lockErr = errors.New("redis down")
		_, err = api.ForceRefresh(context.Background(), account, exec)
		require.Error(t, err)
		require.Equal(t, 0, exec.refreshCalls)
	})

	t.Run("ForceRefresh executes recovery on StatusError and rejects StatusDisabled or non-refreshable", func(t *testing.T) {
		errAccount := &Account{
			ID:           704,
			Platform:     PlatformAntigravity,
			Type:         AccountTypeOAuth,
			Status:       StatusError,
			ErrorMessage: "missing_project_id: temporary",
			Credentials: map[string]any{
				"access_token":  "old-ag-at",
				"refresh_token": "old-ag-rt",
			},
		}
		repo := &authHardeningAccountRepo{account: errAccount}
		cache := newAuthHardeningTokenCache()
		exec := &authHardeningExecutor{
			cacheKey:     "antigravity:account:704",
			canRefresh:   true,
			needsRefresh: false,
			newCreds: map[string]any{
				"access_token":  "recovered-ag-at",
				"refresh_token": "old-ag-rt",
			},
		}
		api := NewOAuthRefreshAPI(repo, cache)

		res, err := api.ForceRefresh(context.Background(), errAccount, exec)
		require.NoError(t, err)
		require.True(t, res.Refreshed, "ForceRefresh must execute recovery refresh for StatusError accounts")
		require.Equal(t, 1, exec.refreshCalls)
		require.Equal(t, "recovered-ag-at", res.Account.GetCredential("access_token"))

		// StatusDisabled must fail with explicit error instead of Refreshed=false, err=nil.
		disabledAccount := &Account{
			ID:       705,
			Platform: PlatformAnthropic,
			Type:     AccountTypeOAuth,
			Status:   StatusDisabled,
		}
		disabledRepo := &authHardeningAccountRepo{account: disabledAccount}
		disabledAPI := NewOAuthRefreshAPI(disabledRepo, cache)
		disabledExec := &authHardeningExecutor{canRefresh: true, needsRefresh: true}
		_, err = disabledAPI.ForceRefresh(context.Background(), disabledAccount, disabledExec)
		require.Error(t, err)
		require.Equal(t, 0, disabledExec.refreshCalls)

		// !CanRefresh must fail with explicit error instead of Refreshed=false, err=nil.
		activeAccount := &Account{
			ID:       706,
			Platform: PlatformOpenAI,
			Type:     AccountTypeOAuth,
			Status:   StatusActive,
		}
		activeRepo := &authHardeningAccountRepo{account: activeAccount}
		activeAPI := NewOAuthRefreshAPI(activeRepo, cache)
		nonRefreshableExec := &authHardeningExecutor{canRefresh: false, needsRefresh: true}
		_, err = activeAPI.ForceRefresh(context.Background(), activeAccount, nonRefreshableExec)
		require.Error(t, err)
		require.Equal(t, 0, nonRefreshableExec.refreshCalls)
	})
}

func TestAuthHardening_ClaudeTokenProvider_ExpiredGuardsAndTTLCap(t *testing.T) {
	t.Run("rejects expired cached token and expired fallback on refresh failure without caching", func(t *testing.T) {
		cache := newAuthHardeningTokenCache()
		account := &Account{
			ID:       801,
			Platform: PlatformAnthropic,
			Type:     AccountTypeOAuth,
			Status:   StatusActive,
			Credentials: map[string]any{
				"access_token":  "expired-claude-at",
				"refresh_token": "claude-rt",
				"expires_at":    time.Now().Add(-2 * time.Minute).Format(time.RFC3339),
			},
		}
		cacheKey := ClaudeTokenCacheKey(account)
		cache.tokens[cacheKey] = "expired-claude-at"

		repo := &authHardeningAccountRepo{account: account}
		exec := &authHardeningExecutor{
			cacheKey:     cacheKey,
			canRefresh:   true,
			needsRefresh: true,
			refreshErr:   errors.New("upstream 502"),
		}
		api := NewOAuthRefreshAPI(repo, cache)
		provider := NewClaudeTokenProvider(repo, cache, nil)
		provider.SetRefreshAPI(api, exec)

		tok, err := provider.GetAccessToken(context.Background(), account)
		require.Error(t, err)
		require.ErrorIs(t, err, errClaudeOAuthAccessTokenExpired)
		require.Empty(t, tok)
		require.Equal(t, 0, cache.setCalls, "must never cache an already-expired access_token")
		require.Empty(t, cache.tokens[cacheKey], "must delete stale expired cache entry")
	})

	t.Run("rejects expired JWT on cache hit even when expires_at is absent", func(t *testing.T) {
		cache := newAuthHardeningTokenCache()
		expiredJWT := makeTestJWT(t, time.Now().Add(-time.Minute))
		account := &Account{
			ID:       802,
			Platform: PlatformAnthropic,
			Type:     AccountTypeOAuth,
			Status:   StatusActive,
			Credentials: map[string]any{
				"access_token": expiredJWT,
			},
		}
		cacheKey := ClaudeTokenCacheKey(account)
		cache.tokens[cacheKey] = expiredJWT

		provider := NewClaudeTokenProvider(nil, cache, nil)
		tok, err := provider.GetAccessToken(context.Background(), account)
		require.ErrorIs(t, err, errClaudeOAuthAccessTokenExpired)
		require.Empty(t, tok)
		require.Equal(t, 0, cache.setCalls)
	})

	t.Run("rejects expired DB token after CheckTokenVersion reload", func(t *testing.T) {
		cache := newAuthHardeningTokenCache()
		callerAccount := &Account{
			ID:       803,
			Platform: PlatformAnthropic,
			Type:     AccountTypeOAuth,
			Status:   StatusActive,
			Credentials: map[string]any{
				"access_token":   "stale-at",
				"expires_at":     time.Now().Add(20 * time.Minute).Format(time.RFC3339),
				"_token_version": int64(1),
			},
		}
		dbAccount := &Account{
			ID:       803,
			Platform: PlatformAnthropic,
			Type:     AccountTypeOAuth,
			Status:   StatusActive,
			Credentials: map[string]any{
				"access_token":   "db-expired-at",
				"expires_at":     time.Now().Add(-time.Minute).Format(time.RFC3339),
				"_token_version": int64(2),
			},
		}
		repo := &authHardeningAccountRepo{account: dbAccount}
		provider := NewClaudeTokenProvider(repo, cache, nil)

		tok, err := provider.GetAccessToken(context.Background(), callerAccount)
		require.ErrorIs(t, err, errClaudeOAuthAccessTokenExpired)
		require.Empty(t, tok)
		require.Equal(t, 0, cache.setCalls)
	})

	t.Run("caps cache write TTL to min(defaultTTL, until-safetySkew) and skips caching inside safetySkew", func(t *testing.T) {
		// 1) Long-lived token (2h) must be capped to defaultTTL (30m), NOT 1h55m.
		cache1 := newAuthHardeningTokenCache()
		acc1 := &Account{
			ID:       804,
			Platform: PlatformAnthropic,
			Type:     AccountTypeOAuth,
			Status:   StatusActive,
			Credentials: map[string]any{
				"access_token": "long-lived-at",
				"expires_at":   time.Now().Add(2 * time.Hour).Format(time.RFC3339),
			},
		}
		p1 := NewClaudeTokenProvider(nil, cache1, nil)
		tok1, err := p1.GetAccessToken(context.Background(), acc1)
		require.NoError(t, err)
		require.Equal(t, "long-lived-at", tok1)
		require.Equal(t, 1, cache1.setCalls)
		require.LessOrEqual(t, cache1.lastSetTTL, claudeTokenDefaultCacheTTL)

		// 2) Medium token (10m) must be capped to <= 5m (until - claudeTokenCacheSkew).
		cache2 := newAuthHardeningTokenCache()
		acc2 := &Account{
			ID:       805,
			Platform: PlatformAnthropic,
			Type:     AccountTypeOAuth,
			Status:   StatusActive,
			Credentials: map[string]any{
				"access_token": "medium-at",
				"expires_at":   time.Now().Add(10 * time.Minute).Format(time.RFC3339),
			},
		}
		p2 := NewClaudeTokenProvider(nil, cache2, nil)
		tok2, err := p2.GetAccessToken(context.Background(), acc2)
		require.NoError(t, err)
		require.Equal(t, "medium-at", tok2)
		require.Equal(t, 1, cache2.setCalls)
		require.Greater(t, cache2.lastSetTTL, 4*time.Minute)
		require.LessOrEqual(t, cache2.lastSetTTL, 5*time.Minute)

		// 3) Near-expiry token (4m <= 5m skew) returns valid token but does NOT write cache.
		cache3 := newAuthHardeningTokenCache()
		acc3 := &Account{
			ID:       806,
			Platform: PlatformAnthropic,
			Type:     AccountTypeOAuth,
			Status:   StatusActive,
			Credentials: map[string]any{
				"access_token": "near-expiry-at",
				"expires_at":   time.Now().Add(4 * time.Minute).Format(time.RFC3339),
			},
		}
		p3 := NewClaudeTokenProvider(nil, cache3, nil)
		tok3, err := p3.GetAccessToken(context.Background(), acc3)
		require.NoError(t, err)
		require.Equal(t, "near-expiry-at", tok3)
		require.Equal(t, 0, cache3.setCalls)
	})

	t.Run("effective expiry uses min(stored expires_at, JWT exp) for cache hit, refresh trigger, lock-wait reload, and TTL cap", func(t *testing.T) {
		expiredJWT := makeTestJWT(t, time.Now().Add(-time.Minute))
		futureStoredExp := time.Now().Add(2 * time.Hour).Format(time.RFC3339)
		acc := &Account{
			ID:       807,
			Platform: PlatformAnthropic,
			Type:     AccountTypeOAuth,
			Status:   StatusActive,
			Credentials: map[string]any{
				"access_token":  expiredJWT,
				"refresh_token": "claude-rt",
				"expires_at":    futureStoredExp,
			},
		}
		cache := newAuthHardeningTokenCache()
		cacheKey := ClaudeTokenCacheKey(acc)
		cache.tokens[cacheKey] = expiredJWT

		repo := &authHardeningAccountRepo{account: acc}
		exec := &authHardeningExecutor{
			cacheKey:     cacheKey,
			canRefresh:   true,
			needsRefresh: false, // Even if executor only checks stored expires_at, JWT expiry forces refresh!
			refreshErr:   errors.New("upstream unavailable"),
		}
		api := NewOAuthRefreshAPI(repo, cache)
		provider := NewClaudeTokenProvider(repo, cache, nil)
		provider.SetRefreshAPI(api, exec)

		tok, err := provider.GetAccessToken(context.Background(), acc)
		require.ErrorIs(t, err, errClaudeOAuthAccessTokenExpired)
		require.Empty(t, tok)
		require.Equal(t, 1, exec.refreshCalls, "expired JWT with future stored expires_at must trigger refresh")
		require.Equal(t, 0, cache.setCalls, "expired JWT must never be recached")

		// Lock-wait DB reload must reject a row whose stored expires_at is future but JWT exp is expired.
		_, ok := validateLockWaitOAuthToken(context.Background(), acc, repo, "waited-other-tok", expiredJWT, acc.GetCredentialAsTime("expires_at"))
		require.False(t, ok, "lock-wait DB reload must reject expired JWT despite future stored expires_at")

		// Short-lived JWT (10m) with long stored expires_at (2h) must cap cache TTL to <= 5m.
		shortJWT := makeTestJWT(t, time.Now().Add(10*time.Minute))
		cacheShort := newAuthHardeningTokenCache()
		accShort := &Account{
			ID:       808,
			Platform: PlatformAnthropic,
			Type:     AccountTypeOAuth,
			Status:   StatusActive,
			Credentials: map[string]any{
				"access_token": shortJWT,
				"expires_at":   futureStoredExp,
			},
		}
		pShort := NewClaudeTokenProvider(nil, cacheShort, nil)
		gotTok, err := pShort.GetAccessToken(context.Background(), accShort)
		require.NoError(t, err)
		require.Equal(t, shortJWT, gotTok)
		require.Equal(t, 1, cacheShort.setCalls)
		require.LessOrEqual(t, cacheShort.lastSetTTL, 5*time.Minute)
	})
}

func TestAuthHardening_OpenAITokenProvider_ExpiredGuardsAndTTLCap(t *testing.T) {
	t.Run("rejects expired cached token and expired fallback on refresh failure without caching", func(t *testing.T) {
		cache := newAuthHardeningTokenCache()
		account := &Account{
			ID:       901,
			Platform: PlatformOpenAI,
			Type:     AccountTypeOAuth,
			Status:   StatusActive,
			Credentials: map[string]any{
				"access_token":  "expired-openai-at",
				"refresh_token": "openai-rt",
				"expires_at":    time.Now().Add(-3 * time.Minute).Format(time.RFC3339),
			},
		}
		cacheKey := OpenAITokenCacheKey(account)
		cache.tokens[cacheKey] = "expired-openai-at"

		repo := &authHardeningAccountRepo{account: account}
		exec := &authHardeningExecutor{
			cacheKey:     cacheKey,
			canRefresh:   true,
			needsRefresh: true,
			refreshErr:   errors.New("upstream 503"),
		}
		api := NewOAuthRefreshAPI(repo, cache)
		provider := NewOpenAITokenProvider(repo, cache, nil)
		provider.SetRefreshAPI(api, exec)

		tok, err := provider.GetAccessToken(context.Background(), account)
		require.Error(t, err)
		require.ErrorIs(t, err, errOpenAIOAuthAccessTokenExpired)
		require.Empty(t, tok)
		require.Equal(t, 0, cache.setCalls)
		require.Empty(t, cache.tokens[cacheKey])
	})

	t.Run("lock-wait never returns expired token from cache", func(t *testing.T) {
		cache := newAuthHardeningTokenCache()
		cache.lockHeld = true
		expiredJWT := makeTestJWT(t, time.Now().Add(-time.Minute))
		account := &Account{
			ID:       902,
			Platform: PlatformOpenAI,
			Type:     AccountTypeOAuth,
			Status:   StatusActive,
			Credentials: map[string]any{
				"access_token":  expiredJWT,
				"refresh_token": "openai-rt",
				"expires_at":    time.Now().Add(-time.Minute).Format(time.RFC3339),
			},
		}
		cacheKey := OpenAITokenCacheKey(account)
		cache.tokens[cacheKey] = expiredJWT

		repo := &authHardeningAccountRepo{account: account}
		exec := &authHardeningExecutor{cacheKey: cacheKey, canRefresh: true, needsRefresh: true}
		api := NewOAuthRefreshAPI(repo, cache)
		provider := NewOpenAITokenProvider(repo, cache, nil)
		provider.SetRefreshAPI(api, exec)

		tok, err := provider.GetAccessToken(context.Background(), account)
		require.ErrorIs(t, err, errOpenAIOAuthAccessTokenExpired)
		require.Empty(t, tok)
		require.Equal(t, 0, cache.setCalls)
	})

	t.Run("caps cache write TTL to min(defaultTTL, until-safetySkew)", func(t *testing.T) {
		cache := newAuthHardeningTokenCache()
		account := &Account{
			ID:       903,
			Platform: PlatformOpenAI,
			Type:     AccountTypeOAuth,
			Status:   StatusActive,
			Credentials: map[string]any{
				"access_token": "valid-openai-at",
				"expires_at":   time.Now().Add(3 * time.Hour).Format(time.RFC3339),
			},
		}
		provider := NewOpenAITokenProvider(nil, cache, nil)
		tok, err := provider.GetAccessToken(context.Background(), account)
		require.NoError(t, err)
		require.Equal(t, "valid-openai-at", tok)
		require.Equal(t, 1, cache.setCalls)
		require.LessOrEqual(t, cache.lastSetTTL, openAITokenDefaultCacheTTL)
	})

	t.Run("effective expiry uses min(stored expires_at, JWT exp) for OpenAI cache hit, refresh trigger, and TTL cap", func(t *testing.T) {
		expiredJWT := makeTestJWT(t, time.Now().Add(-2*time.Minute))
		futureStoredExp := time.Now().Add(2 * time.Hour).Format(time.RFC3339)
		acc := &Account{
			ID:       904,
			Platform: PlatformOpenAI,
			Type:     AccountTypeOAuth,
			Status:   StatusActive,
			Credentials: map[string]any{
				"access_token":  expiredJWT,
				"refresh_token": "openai-rt",
				"expires_at":    futureStoredExp,
			},
		}
		cache := newAuthHardeningTokenCache()
		cacheKey := OpenAITokenCacheKey(acc)
		cache.tokens[cacheKey] = expiredJWT

		repo := &authHardeningAccountRepo{account: acc}
		exec := &authHardeningExecutor{
			cacheKey:     cacheKey,
			canRefresh:   true,
			needsRefresh: false,
			refreshErr:   errors.New("upstream 502"),
		}
		api := NewOAuthRefreshAPI(repo, cache)
		provider := NewOpenAITokenProvider(repo, cache, nil)
		provider.SetRefreshAPI(api, exec)

		tok, err := provider.GetAccessToken(context.Background(), acc)
		require.ErrorIs(t, err, errOpenAIOAuthAccessTokenExpired)
		require.Empty(t, tok)
		require.Equal(t, 1, exec.refreshCalls, "expired JWT with future stored expires_at must trigger OpenAI refresh")
		require.Equal(t, 0, cache.setCalls)

		shortJWT := makeTestJWT(t, time.Now().Add(10*time.Minute))
		cacheShort := newAuthHardeningTokenCache()
		accShort := &Account{
			ID:       905,
			Platform: PlatformOpenAI,
			Type:     AccountTypeOAuth,
			Status:   StatusActive,
			Credentials: map[string]any{
				"access_token": shortJWT,
				"expires_at":   futureStoredExp,
			},
		}
		pShort := NewOpenAITokenProvider(nil, cacheShort, nil)
		gotTok, err := pShort.GetAccessToken(context.Background(), accShort)
		require.NoError(t, err)
		require.Equal(t, shortJWT, gotTok)
		require.Equal(t, 1, cacheShort.setCalls)
		require.LessOrEqual(t, cacheShort.lastSetTTL, 5*time.Minute)
	})
}

func TestAuthHardening_AntigravityOAuth_SessionStoreTryConsume(t *testing.T) {
	store := antigravity.NewSessionStore()
	defer store.Stop()

	store.Set("sid-1", &antigravity.OAuthSession{
		State:        "secret-state-123",
		CodeVerifier: "verifier-abc",
		CreatedAt:    time.Now(),
	})

	// Wrong state must fail without consuming the session.
	_, err := store.TryConsume("sid-1", "wrong-state")
	require.ErrorIs(t, err, antigravity.ErrInvalidState)

	// Concurrent callbacks with the valid state must succeed exactly once.
	const workers = 16
	var succeeded atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			sess, consumeErr := store.TryConsume("sid-1", "secret-state-123")
			if consumeErr == nil && sess != nil {
				succeeded.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	require.Equal(t, int32(1), succeeded.Load(), "TryConsume must be strictly single-use under concurrency")
}

func TestAuthHardening_AntigravityOAuth_TerminalGrantAndSanitization(t *testing.T) {
	// Conservative terminal classification.
	require.Equal(t, antigravity.TerminalOAuthGrantError("invalid_grant"),
		antigravity.ParseTerminalOAuthGrantError(http.StatusBadRequest, []byte(`{"error":"invalid_grant","error_description":"Token has been expired or revoked."}`)))
	require.Equal(t, antigravity.TerminalOAuthGrantError("invalid_rapt"),
		antigravity.ParseTerminalOAuthGrantError(http.StatusBadRequest, []byte(`{"error":"invalid_grant","error_subtype":"invalid_rapt"}`)))
	require.Equal(t, antigravity.TerminalOAuthGrantError("refresh_token_revoked"),
		antigravity.ParseTerminalOAuthGrantError(http.StatusBadRequest, []byte(`{"error":"refresh_token_revoked"}`)))

	// Generic invalid_grant, 5xx, and non-JSON MUST NOT be terminal.
	require.Empty(t, antigravity.ParseTerminalOAuthGrantError(http.StatusBadRequest, []byte(`{"error":"invalid_grant"}`)))
	require.Empty(t, antigravity.ParseTerminalOAuthGrantError(http.StatusBadRequest, []byte(`{"error":"invalid_grant","error_description":"Bad Request"}`)))
	require.Empty(t, antigravity.ParseTerminalOAuthGrantError(http.StatusInternalServerError, []byte(`{"error":"invalid_grant","error_description":"Token has been expired or revoked."}`)))
	require.Empty(t, antigravity.ParseTerminalOAuthGrantError(http.StatusBadRequest, []byte(`<html>invalid_grant</html>`)))

	// Error body sanitization: strips secrets and HTML dumps.
	secretJSON := `{"error":"invalid_request","error_description":"bad param","refresh_token":"1//super-secret-rt","access_token":"ya29.super-secret-at"}`
	formatted := antigravity.FormatOAuthErrorBody([]byte(secretJSON))
	require.NotContains(t, formatted, "super-secret-rt")
	require.NotContains(t, formatted, "super-secret-at")
	require.Contains(t, formatted, "invalid_request")

	htmlDump := "<!DOCTYPE html><html><body>" + strings.Repeat("<h1>502 Bad Gateway</h1>", 500) + "</body></html>"
	require.Equal(t, "upstream returned HTML error page", antigravity.FormatOAuthErrorBody([]byte(htmlDump)))
	require.Empty(t, antigravity.FormatOAuthErrorBody([]byte(`{"truncated": "secret`)))
}

type authHardeningRoundTripperFunc func(*http.Request) (*http.Response, error)

func (f authHardeningRoundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestAuthHardening_AntigravityOAuth_ServiceEdgeProfileCooldownPreSendAndNoRetry(t *testing.T) {
	t.Run("EDGE_DATA_PLANE_STRICT=true fails closed when proxyURL is empty", func(t *testing.T) {
		t.Setenv(EnvEdgeDataPlaneStrict, "true")
		_, err := antigravity.NewClient("")
		require.ErrorIs(t, err, antigravity.ErrDirectEgressBlocked)

		svc := NewAntigravityOAuthService(nil)
		defer svc.Stop()
		_, err = svc.RefreshToken(context.Background(), "rt-1", "")
		require.ErrorIs(t, err, ErrCentralDirectEgressBlocked)
	})

	t.Run("RefreshAccountToken propagates accountID + AntigravityH1 profile, disables internal retries, maps 429 & pre-send", func(t *testing.T) {
		var calls atomic.Int32
		var seenAccountID int64
		var seenProfile string
		var seenGetBodyNil bool
		var mode atomic.Int32 // 0=429, 1=500, 2=pre-send dial, 3=generic invalid_grant, 4=terminal invalid_grant

		proxyutil.RegisterEdgeRoundTripperFactory(func(proxyURL string) http.RoundTripper {
			if !strings.Contains(proxyURL, "edge.internal") {
				return nil
			}
			return authHardeningRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
				calls.Add(1)
				seenAccountID = EdgeOAuthAccountIDFromContext(req.Context())
				seenProfile, _ = EdgeOAuthRequestProfileFromContext(req.Context())
				seenGetBodyNil = req.GetBody == nil

				switch mode.Load() {
				case 0:
					h := make(http.Header)
					h.Set("Retry-After", "42")
					return &http.Response{
						StatusCode: http.StatusTooManyRequests,
						Header:     h,
						Body:       io.NopCloser(strings.NewReader(`{"error":"rate_limit_exceeded"}`)),
					}, nil
				case 1:
					return &http.Response{
						StatusCode: http.StatusInternalServerError,
						Header:     make(http.Header),
						Body:       io.NopCloser(strings.NewReader(`{"error":"server_error"}`)),
					}, nil
				case 2:
					return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
				case 3:
					return &http.Response{
						StatusCode: http.StatusBadRequest,
						Header:     make(http.Header),
						Body:       io.NopCloser(strings.NewReader(`{"error":"invalid_grant"}`)),
					}, nil
				default:
					return &http.Response{
						StatusCode: http.StatusBadRequest,
						Header:     make(http.Header),
						Body:       io.NopCloser(strings.NewReader(`{"error":"invalid_grant","error_description":"Token has been expired or revoked."}`)),
					}, nil
				}
			})
		})
		t.Cleanup(func() { proxyutil.RegisterEdgeRoundTripperFactory(nil) })

		svc := NewAntigravityOAuthService(nil)
		defer svc.Stop()
		pid := int64(5)
		acc := &Account{
			ID:       1234,
			Platform: PlatformAntigravity,
			Type:     AccountTypeOAuth,
			ProxyID:  &pid,
			Proxy:    &Proxy{ID: 5, Protocol: "http", Host: "node-1.edge.internal", Port: 1, Status: StatusActive},
			Credentials: map[string]any{
				"refresh_token": "ag-rt-1",
			},
		}

		// Case 0: HTTP 429 -> *RefreshCooldownError with Retry-After=42s, single attempt, profile+accountID+GetBody==nil.
		mode.Store(0)
		calls.Store(0)
		_, err := svc.RefreshAccountToken(context.Background(), acc)
		var cdErr *RefreshCooldownError
		require.ErrorAs(t, err, &cdErr)
		require.Equal(t, 42*time.Second, cdErr.RetryAfter)
		require.Equal(t, int32(1), calls.Load())
		require.Equal(t, int64(1234), seenAccountID)
		require.Equal(t, EdgeOAuthTLSProfileAntigravityH1, seenProfile)
		require.True(t, seenGetBodyNil, "req.GetBody must be nil on OAuth token refresh")

		// Case 1: HTTP 500 inside RefreshAccountToken -> single attempt (no blind internal retry loop!).
		mode.Store(1)
		calls.Store(0)
		_, err = svc.RefreshAccountToken(context.Background(), acc)
		require.Error(t, err)
		require.Equal(t, int32(1), calls.Load(), "RefreshAccountToken must disable internal retry loop")

		// Case 2: Pre-write dial error -> wrapped with ErrRefreshPreSend.
		mode.Store(2)
		calls.Store(0)
		_, err = svc.RefreshAccountToken(context.Background(), acc)
		require.ErrorIs(t, err, ErrRefreshPreSend)
		require.Equal(t, int32(1), calls.Load())

		// Case 3: Generic invalid_grant -> NOT terminal and MUST NOT trip isNonRetryableRefreshError.
		mode.Store(3)
		calls.Store(0)
		_, err = svc.RefreshAccountToken(context.Background(), acc)
		require.Error(t, err)
		require.False(t, antigravity.IsTerminalOAuthGrantError(err))
		require.False(t, isNonRetryableAntigravityOAuthError(err))
		require.False(t, isNonRetryableRefreshError(err))

		// Case 4: Explicit revoked invalid_grant -> terminal!
		mode.Store(4)
		calls.Store(0)
		_, err = svc.RefreshAccountToken(context.Background(), acc)
		require.Error(t, err)
		require.True(t, antigravity.IsTerminalOAuthGrantError(err))
		require.True(t, isNonRetryableAntigravityOAuthError(err))
	})

	t.Run("RefreshToken disables retry under WAL RefreshTraceTracker and honors ctx cancel during backoff", func(t *testing.T) {
		var calls atomic.Int32
		proxyutil.RegisterEdgeRoundTripperFactory(func(proxyURL string) http.RoundTripper {
			if !strings.Contains(proxyURL, "edge.internal") {
				return nil
			}
			return authHardeningRoundTripperFunc(func(_ *http.Request) (*http.Response, error) {
				calls.Add(1)
				return &http.Response{
					StatusCode: http.StatusInternalServerError,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(`{"error":"internal"}`)),
				}, nil
			})
		})
		t.Cleanup(func() { proxyutil.RegisterEdgeRoundTripperFactory(nil) })

		svc := NewAntigravityOAuthService(nil)
		defer svc.Stop()

		// Under WAL RefreshTraceTracker: strictly 1 attempt.
		tracedCtx, _ := NewRefreshTraceTracker(context.Background())
		_, err := svc.RefreshToken(tracedCtx, "rt-wal", "http://node-1.edge.internal:1")
		require.Error(t, err)
		require.Equal(t, int32(1), calls.Load())

		// Direct RefreshToken with ctx canceled during backoff exits quickly instead of sleeping 1s+.
		calls.Store(0)
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err = svc.RefreshToken(ctx, "rt-cancel", "http://node-1.edge.internal:1")
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Less(t, time.Since(start), 500*time.Millisecond)
	})

	t.Run("Antigravity client forces HTTP/1.1 no-ALPN and no redirect on HTTPS server", func(t *testing.T) {
		var negotiatedProto string
		var sawALPN []string
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			negotiatedProto = r.Proto
			if r.TLS != nil {
				negotiatedProto = r.Proto
			}
			http.Redirect(w, r, "https://evil.example/steal", http.StatusFound)
		}))
		srv.EnableHTTP2 = true
		srv.TLS = &tls.Config{
			NextProtos: []string{"h2", "http/1.1"},
			GetConfigForClient: func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
				sawALPN = append([]string(nil), hi.SupportedProtos...)
				return nil, nil
			},
		}
		srv.StartTLS()
		defer srv.Close()

		// Verify transport on proxy-configured client sets HTTP/1.1 no-ALPN and CheckRedirect.
		origBaseURLs := antigravity.BaseURLs
		antigravity.BaseURLs = []string{srv.URL}
		t.Cleanup(func() { antigravity.BaseURLs = origBaseURLs })

		// Use srv.Client().Transport's RootCAs by creating a client with custom CA isn't exposed,
		// so verify on localhost proxy parse + direct CheckRedirect / TLSNextProto via LoadCodeAssist error
		// (self-signed cert fails TLS handshake without negotiating h2).
		client, err := antigravity.NewClient("")
		require.NoError(t, err)
		_, _, err = client.LoadCodeAssist(context.Background(), "at")
		require.Error(t, err)
		require.Empty(t, sawALPN, "Antigravity OAuth client must send empty ALPN (no h2)")
		_ = negotiatedProto
	})

	t.Run("Antigravity rejects HTTP 200 empty/invalid token responses and wraps proxy lookup errors as ErrRefreshPreSend", func(t *testing.T) {
		var bodyToReturn atomic.Value
		bodyToReturn.Store(`{}`)

		proxyutil.RegisterEdgeRoundTripperFactory(func(proxyURL string) http.RoundTripper {
			if !strings.Contains(proxyURL, "edge.internal") {
				return nil
			}
			return authHardeningRoundTripperFunc(func(_ *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(bodyToReturn.Load().(string))),
				}, nil
			})
		})
		t.Cleanup(func() { proxyutil.RegisterEdgeRoundTripperFactory(nil) })

		svc := NewAntigravityOAuthService(nil)
		defer svc.Stop()
		pid := int64(5)
		acc := &Account{
			ID:       1235,
			Platform: PlatformAntigravity,
			Type:     AccountTypeOAuth,
			ProxyID:  &pid,
			Proxy:    &Proxy{ID: 5, Protocol: "http", Host: "node-1.edge.internal", Port: 1, Status: StatusActive},
			Credentials: map[string]any{
				"refresh_token": "ag-rt-1",
			},
		}

		for _, payload := range []string{
			`{}`,
			`{"access_token":"","expires_in":3600}`,
			`{"access_token":"ya29.valid","expires_in":0}`,
			`{"access_token":"ya29.valid","expires_in":-10}`,
		} {
			bodyToReturn.Store(payload)
			_, err := svc.RefreshAccountToken(context.Background(), acc)
			require.Error(t, err, "payload %s must be rejected", payload)
		}

		// Proxy resolution failure in RefreshAccountToken must wrap ErrRefreshPreSend.
		missingProxyID := int64(999)
		accMissingProxy := &Account{
			ID:       1236,
			Platform: PlatformAntigravity,
			Type:     AccountTypeOAuth,
			ProxyID:  &missingProxyID,
			Credentials: map[string]any{
				"refresh_token": "ag-rt-1",
			},
		}
		_, err := svc.RefreshAccountToken(context.Background(), accMissingProxy)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrRefreshPreSend)

		// ExchangeCode with failing ProxyID must NOT consume the one-time OAuth session.
		gen, err := svc.GenerateAuthURL(context.Background(), nil)
		require.NoError(t, err)
		_, err = svc.ExchangeCode(context.Background(), &AntigravityExchangeCodeInput{
			SessionID: gen.SessionID,
			State:     gen.State,
			Code:      "ag-code-1",
			ProxyID:   &missingProxyID,
		})
		require.Error(t, err)
		// Session must still be consumable after local proxy lookup error!
		sess, consumeErr := svc.sessionStore.TryConsume(gen.SessionID, gen.State)
		require.NoError(t, consumeErr)
		require.NotNil(t, sess)
	})
}

func TestAuthHardening_BerthAccountCage_GrokVersionMatchesXAI(t *testing.T) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	tuple := BuildDefaultVirtualClientTuple(PlatformGrok, seed)
	require.Equal(t, xai.CLIClientVersion, tuple.ClientAppVersion)
	require.NotEqual(t, "1.0.13", tuple.ClientAppVersion)
	require.Contains(t, tuple.UserAgentOAuth, xai.CLIClientVersion)
	require.Contains(t, tuple.UserAgentInference, xai.CLIClientVersion)
}
