package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"
)

const (
	claudeTokenRefreshSkew     = 3 * time.Minute
	claudeTokenCacheSkew       = 5 * time.Minute
	claudeTokenDefaultCacheTTL = 30 * time.Minute
	claudeLockWaitMax          = 4 * time.Second
)

var errClaudeOAuthAccessTokenExpired = errors.New("claude oauth access token is expired")

// ClaudeTokenCache token cache interface.
type ClaudeTokenCache = GeminiTokenCache

// ClaudeTokenProvider manages access_token for Claude OAuth and Vertex service account accounts.
type ClaudeTokenProvider struct {
	accountRepo   AccountRepository
	tokenCache    ClaudeTokenCache
	oauthService  *OAuthService
	refreshAPI    *OAuthRefreshAPI
	executor      OAuthRefreshExecutor
	refreshPolicy ProviderRefreshPolicy
}

func NewClaudeTokenProvider(
	accountRepo AccountRepository,
	tokenCache ClaudeTokenCache,
	oauthService *OAuthService,
) *ClaudeTokenProvider {
	return &ClaudeTokenProvider{
		accountRepo:   accountRepo,
		tokenCache:    tokenCache,
		oauthService:  oauthService,
		refreshPolicy: ClaudeProviderRefreshPolicy(),
	}
}

// SetRefreshAPI injects unified OAuth refresh API and executor.
func (p *ClaudeTokenProvider) SetRefreshAPI(api *OAuthRefreshAPI, executor OAuthRefreshExecutor) {
	p.refreshAPI = api
	p.executor = executor
}

// SetRefreshPolicy injects caller-side refresh policy.
func (p *ClaudeTokenProvider) SetRefreshPolicy(policy ProviderRefreshPolicy) {
	p.refreshPolicy = policy
}

// GetAccessToken returns a valid access_token.
func (p *ClaudeTokenProvider) GetAccessToken(ctx context.Context, account *Account) (string, error) {
	if account == nil {
		return "", errors.New("account is nil")
	}
	if account.Platform != PlatformAnthropic || (account.Type != AccountTypeOAuth && account.Type != AccountTypeServiceAccount) {
		return "", errors.New("not an anthropic oauth or service account")
	}
	if account.Type == AccountTypeServiceAccount {
		return p.getServiceAccountAccessToken(ctx, account)
	}

	cacheKey := ClaudeTokenCacheKey(account)
	initialToken := strings.TrimSpace(account.GetCredential("access_token"))
	expiresAt := effectiveOAuthTokenExpiry(account.GetCredentialAsTime("expires_at"), initialToken)

	// 1) Try cache first, validating expiry before returning.
	if p.tokenCache != nil {
		if token, err := p.tokenCache.GetAccessToken(ctx, cacheKey); err == nil && strings.TrimSpace(token) != "" {
			if validToken, ok := validateCachedOAuthToken(ctx, account, p.accountRepo, token, claudeTokenRefreshSkew, false); ok {
				slog.Debug("claude_token_cache_hit", "account_id", account.ID)
				return validToken, nil
			}
			slog.Debug("claude_token_cache_entry_expired_or_stale", "account_id", account.ID)
		} else if err != nil {
			slog.Warn("claude_token_cache_get_failed", "account_id", account.ID, "error", err)
		}
	}

	slog.Debug("claude_token_cache_miss", "account_id", account.ID)

	// 2) Refresh if needed (pre-expiry skew).
	needsRefresh := expiresAt == nil || time.Until(*expiresAt) <= claudeTokenRefreshSkew
	refreshFailed := false
	var refreshErr error

	if needsRefresh && p.refreshAPI != nil && p.executor != nil {
		result, err := p.refreshAPI.RefreshIfNeeded(ctx, account, p.executor, claudeTokenRefreshSkew)
		if err != nil {
			if p.refreshPolicy.OnRefreshError == ProviderRefreshErrorReturn {
				return "", err
			}
			slog.Warn("claude_token_refresh_failed", "account_id", account.ID, "error", err)
			refreshFailed = true
			refreshErr = err
		} else if result.LockHeld {
			if p.refreshPolicy.OnLockHeld == ProviderLockHeldWaitForCache && p.tokenCache != nil {
				if token, waitErr := waitForRefreshedTokenWithJitter(ctx, p.tokenCache, cacheKey, claudeLockWaitMax); waitErr == nil && strings.TrimSpace(token) != "" {
					if validToken, ok := validateLockWaitOAuthToken(ctx, account, p.accountRepo, token, initialToken, expiresAt); ok {
						slog.Debug("claude_token_cache_hit_after_wait", "account_id", account.ID)
						return validToken, nil
					}
					slog.Warn("claude_token_cache_after_wait_expired", "account_id", account.ID)
				}
			}
		} else if result != nil && result.Account != nil {
			account = result.Account
			expiresAt = effectiveOAuthTokenExpiry(account.GetCredentialAsTime("expires_at"), account.GetCredential("access_token"))
		}
	} else if needsRefresh && p.tokenCache != nil {
		// Backward-compatible test path when refreshAPI is not injected.
		locked, lockErr := p.tokenCache.AcquireRefreshLock(ctx, cacheKey, 30*time.Second)
		if lockErr == nil && locked {
			defer func() { _ = p.tokenCache.ReleaseRefreshLock(ctx, cacheKey) }()
		} else if lockErr != nil {
			slog.Warn("claude_token_lock_failed", "account_id", account.ID, "error", lockErr)
		} else {
			if token, waitErr := waitForRefreshedTokenWithJitter(ctx, p.tokenCache, cacheKey, claudeLockWaitMax); waitErr == nil && strings.TrimSpace(token) != "" {
				if validToken, ok := validateLockWaitOAuthToken(ctx, account, p.accountRepo, token, initialToken, expiresAt); ok {
					slog.Debug("claude_token_cache_hit_after_wait", "account_id", account.ID)
					return validToken, nil
				}
				slog.Warn("claude_token_cache_after_wait_expired", "account_id", account.ID)
			}
		}
	}

	// 3) Check DB version staleness before evaluating expiry and populating cache.
	versionStale := false
	if p.accountRepo != nil {
		if latestAccount, isStale := CheckTokenVersion(ctx, account, p.accountRepo); isStale && latestAccount != nil {
			versionStale = true
			slog.Debug("claude_token_version_stale_use_latest", "account_id", account.ID)
			account = latestAccount
		}
	}

	accessToken := strings.TrimSpace(account.GetCredential("access_token"))
	if accessToken == "" {
		if versionStale {
			return "", errors.New("access_token not found after version check")
		}
		return "", errors.New("access_token not found in credentials")
	}
	expiresAt = effectiveOAuthTokenExpiry(account.GetCredentialAsTime("expires_at"), accessToken)
	// Never return or cache an already-expired access_token on refresh failure, lock-wait, or DB-reload paths.
	if expiresAt != nil && !time.Now().Before(*expiresAt) {
		if p.tokenCache != nil {
			_ = p.tokenCache.DeleteAccessToken(ctx, cacheKey)
		}
		if refreshErr != nil {
			return "", fmt.Errorf("%w: %w", errClaudeOAuthAccessTokenExpired, refreshErr)
		}
		return "", errClaudeOAuthAccessTokenExpired
	}

	// 4) Populate cache with TTL capped to min(defaultTTL, time.Until(expiresAt) - safetySkew).
	if p.tokenCache != nil && !versionStale {
		baseTTL := claudeTokenDefaultCacheTTL
		if refreshFailed {
			if p.refreshPolicy.FailureTTL > 0 {
				baseTTL = p.refreshPolicy.FailureTTL
			} else {
				baseTTL = time.Minute
			}
			slog.Debug("claude_token_cache_short_ttl", "account_id", account.ID, "reason", "refresh_failed")
		}
		if ttl := computeCappedTokenCacheTTL(baseTTL, expiresAt, claudeTokenCacheSkew); ttl > 0 {
			if err := p.tokenCache.SetAccessToken(ctx, cacheKey, accessToken, ttl); err != nil {
				slog.Warn("claude_token_cache_set_failed", "account_id", account.ID, "error", err)
			}
		}
	}

	return accessToken, nil
}

func computeCappedTokenCacheTTL(defaultTTL time.Duration, expiresAt *time.Time, safetySkew time.Duration) time.Duration {
	if defaultTTL <= 0 {
		return 0
	}
	if expiresAt == nil {
		return defaultTTL
	}
	until := time.Until(*expiresAt)
	if until <= 0 {
		return 0
	}
	safeTTL := until - safetySkew
	if safeTTL <= 0 {
		return 0
	}
	if safeTTL < defaultTTL {
		return safeTTL
	}
	return defaultTTL
}

func parseOAuthJWTExpiry(token string) (time.Time, bool) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return time.Time{}, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}, false
	}
	var claims struct {
		Exp *float64 `json:"exp"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil || claims.Exp == nil || *claims.Exp <= 0 {
		return time.Time{}, false
	}
	return time.Unix(int64(*claims.Exp), 0), true
}

// effectiveOAuthTokenExpiry returns the earliest valid timestamp between stored
// expires_at and a parseable JWT exp claim in accessToken so an expired JWT can
// never be treated as valid or recached when stored expires_at is still in the future.
func effectiveOAuthTokenExpiry(storedExpiresAt *time.Time, accessToken string) *time.Time {
	var effective *time.Time
	if storedExpiresAt != nil && !storedExpiresAt.IsZero() {
		t := *storedExpiresAt
		effective = &t
	}
	if jwtExp, ok := parseOAuthJWTExpiry(accessToken); ok && !jwtExp.IsZero() {
		if effective == nil || jwtExp.Before(*effective) {
			t := jwtExp
			effective = &t
		}
	}
	return effective
}

func validateCachedOAuthToken(
	ctx context.Context,
	account *Account,
	repo AccountRepository,
	cachedToken string,
	refreshSkew time.Duration,
	skipRefreshSkew bool,
) (string, bool) {
	cachedToken = strings.TrimSpace(cachedToken)
	if cachedToken == "" {
		return "", false
	}
	now := time.Now()
	if jwtExp, ok := parseOAuthJWTExpiry(cachedToken); ok {
		if !now.Before(jwtExp) {
			return "", false
		}
		if !skipRefreshSkew && jwtExp.Sub(now) <= refreshSkew {
			return "", false
		}
	}
	storedExp := account.GetCredentialAsTime("expires_at")
	accountToken := strings.TrimSpace(account.GetCredential("access_token"))
	if cachedToken == accountToken {
		if effExp := effectiveOAuthTokenExpiry(storedExp, cachedToken); effExp != nil {
			if !now.Before(*effExp) {
				return "", false
			}
			if !skipRefreshSkew && effExp.Sub(now) <= refreshSkew {
				return "", false
			}
		}
		return cachedToken, true
	}
	// Cached token differs from caller's snapshot: validate against DB when available.
	if repo != nil {
		latest, err := repo.GetByID(ctx, account.ID)
		if err == nil && latest != nil {
			latestToken := strings.TrimSpace(latest.GetCredential("access_token"))
			if cachedToken != latestToken {
				return "", false
			}
			if latestExp := effectiveOAuthTokenExpiry(latest.GetCredentialAsTime("expires_at"), latestToken); latestExp != nil {
				if !now.Before(*latestExp) {
					return "", false
				}
				if !skipRefreshSkew && latestExp.Sub(now) <= refreshSkew {
					return "", false
				}
			}
			return cachedToken, true
		}
	}
	// Without authoritative DB confirmation, never return a cached token when the
	// caller's known account expiry is already in the past.
	if knownExp := effectiveOAuthTokenExpiry(storedExp, accountToken); knownExp != nil && !now.Before(*knownExp) {
		return "", false
	}
	return cachedToken, true
}

func validateLockWaitOAuthToken(
	ctx context.Context,
	account *Account,
	repo AccountRepository,
	waitedToken string,
	initialToken string,
	initialExpiresAt *time.Time,
) (string, bool) {
	waitedToken = strings.TrimSpace(waitedToken)
	if waitedToken == "" {
		return "", false
	}
	now := time.Now()
	if jwtExp, ok := parseOAuthJWTExpiry(waitedToken); ok && !now.Before(jwtExp) {
		return "", false
	}
	if repo != nil {
		latest, err := repo.GetByID(ctx, account.ID)
		if err == nil && latest != nil {
			latestToken := strings.TrimSpace(latest.GetCredential("access_token"))
			if latestToken == "" {
				return "", false
			}
			latestExp := effectiveOAuthTokenExpiry(latest.GetCredentialAsTime("expires_at"), latestToken)
			if latestExp != nil && !now.Before(*latestExp) {
				return "", false
			}
			return latestToken, true
		}
	}
	// Without DB repo: reject if the waited token is the exact same already-expired token.
	initialEff := effectiveOAuthTokenExpiry(initialExpiresAt, initialToken)
	if initialEff != nil && !now.Before(*initialEff) && waitedToken == initialToken {
		return "", false
	}
	return waitedToken, true
}

func (p *ClaudeTokenProvider) getServiceAccountAccessToken(ctx context.Context, account *Account) (string, error) {
	return getVertexServiceAccountAccessToken(ctx, p.tokenCache, account)
}
