package service

import (
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"strconv"
	"strings"
	"time"
)

const (
	geminiTokenRefreshSkew     = 3 * time.Minute
	geminiTokenCacheSkew       = 5 * time.Minute
	geminiTokenDefaultCacheTTL = 30 * time.Minute
	geminiLockWaitMax          = 4 * time.Second
)

var errGeminiOAuthAccessTokenExpired = errors.New("gemini oauth access token is expired")

// GeminiTokenProvider manages access_token for Gemini OAuth and Vertex service account accounts.
type GeminiTokenProvider struct {
	accountRepo        AccountRepository
	tokenCache         GeminiTokenCache
	geminiOAuthService *GeminiOAuthService
	refreshAPI         *OAuthRefreshAPI
	executor           OAuthRefreshExecutor
	refreshPolicy      ProviderRefreshPolicy
}

func NewGeminiTokenProvider(
	accountRepo AccountRepository,
	tokenCache GeminiTokenCache,
	geminiOAuthService *GeminiOAuthService,
) *GeminiTokenProvider {
	return &GeminiTokenProvider{
		accountRepo:        accountRepo,
		tokenCache:         tokenCache,
		geminiOAuthService: geminiOAuthService,
		refreshPolicy:      GeminiProviderRefreshPolicy(),
	}
}

// SetRefreshAPI injects unified OAuth refresh API and executor.
func (p *GeminiTokenProvider) SetRefreshAPI(api *OAuthRefreshAPI, executor OAuthRefreshExecutor) {
	p.refreshAPI = api
	p.executor = executor
}

// SetRefreshPolicy injects caller-side refresh policy.
func (p *GeminiTokenProvider) SetRefreshPolicy(policy ProviderRefreshPolicy) {
	p.refreshPolicy = policy
}

func (p *GeminiTokenProvider) GetAccessToken(ctx context.Context, account *Account) (string, error) {
	if account == nil {
		return "", errors.New("account is nil")
	}
	if account.Platform != PlatformGemini || (account.Type != AccountTypeOAuth && account.Type != AccountTypeServiceAccount) {
		return "", errors.New("not a gemini oauth or service account")
	}
	if account.Type == AccountTypeServiceAccount {
		return p.getServiceAccountAccessToken(ctx, account)
	}

	cacheKey := GeminiTokenCacheKey(account)
	initialToken := strings.TrimSpace(account.GetCredential("access_token"))
	expiresAt := effectiveOAuthTokenExpiry(account.GetCredentialAsTime("expires_at"), initialToken)

	// 1) Try cache first, validating expiry before returning.
	if p.tokenCache != nil {
		if token, err := p.tokenCache.GetAccessToken(ctx, cacheKey); err == nil && strings.TrimSpace(token) != "" {
			if validToken, ok := validateCachedOAuthToken(ctx, account, p.accountRepo, token, geminiTokenRefreshSkew, false); ok {
				return validToken, nil
			}
			slog.Debug("gemini_token_cache_entry_expired_or_stale", "account_id", account.ID)
		}
	}

	// 2) Refresh if needed (pre-expiry skew).
	needsRefresh := expiresAt == nil || time.Until(*expiresAt) <= geminiTokenRefreshSkew
	var refreshErr error

	if needsRefresh && p.refreshAPI != nil && p.executor != nil {
		result, err := p.refreshAPI.RefreshIfNeeded(ctx, account, p.executor, geminiTokenRefreshSkew)
		if err != nil {
			if p.refreshPolicy.OnRefreshError == ProviderRefreshErrorReturn {
				return "", err
			}
			refreshErr = err
		} else if result.LockHeld {
			if p.refreshPolicy.OnLockHeld == ProviderLockHeldWaitForCache && p.tokenCache != nil {
				if token, waitErr := waitForRefreshedTokenWithJitter(ctx, p.tokenCache, cacheKey, geminiLockWaitMax); waitErr == nil && strings.TrimSpace(token) != "" {
					if validToken, ok := validateLockWaitOAuthToken(ctx, account, p.accountRepo, token, initialToken, expiresAt); ok {
						return validToken, nil
					}
					slog.Warn("gemini_token_cache_after_wait_expired", "account_id", account.ID)
				}
			}
			slog.Debug("gemini_token_lock_held_fallback", "account_id", account.ID)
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
			slog.Warn("gemini_token_lock_failed", "account_id", account.ID, "error", lockErr)
		} else if p.refreshPolicy.OnLockHeld == ProviderLockHeldWaitForCache {
			if token, waitErr := waitForRefreshedTokenWithJitter(ctx, p.tokenCache, cacheKey, geminiLockWaitMax); waitErr == nil && strings.TrimSpace(token) != "" {
				if validToken, ok := validateLockWaitOAuthToken(ctx, account, p.accountRepo, token, initialToken, expiresAt); ok {
					return validToken, nil
				}
				slog.Warn("gemini_token_cache_after_wait_expired", "account_id", account.ID)
			}
		}
	}

	// 3) Check DB version staleness before evaluating expiry and populating cache.
	versionStale := false
	if p.accountRepo != nil {
		if latestAccount, isStale := CheckTokenVersion(ctx, account, p.accountRepo); isStale && latestAccount != nil {
			versionStale = true
			slog.Debug("gemini_token_version_stale_use_latest", "account_id", account.ID)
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
	// Never return or cache an already-expired access_token.
	if expiresAt != nil && !time.Now().Before(*expiresAt) {
		if p.tokenCache != nil {
			_ = p.tokenCache.DeleteAccessToken(ctx, cacheKey)
		}
		if refreshErr != nil {
			return "", fmt.Errorf("%w: %w", errGeminiOAuthAccessTokenExpired, refreshErr)
		}
		return "", errGeminiOAuthAccessTokenExpired
	}

	// project_id is optional now:
	// - If present: use Code Assist API (requires project_id)
	// - If absent: use AI Studio API with OAuth token.
	projectID := strings.TrimSpace(account.GetCredential("project_id"))
	autoDetectProjectID := account.GetCredential("auto_detect_project_id") == "true"

	if projectID == "" && autoDetectProjectID {
		if p.geminiOAuthService == nil {
			return accessToken, nil
		}

		proxyURL, proxyErr := resolveRequiredProxyURL(ctx, p.geminiOAuthService.proxyRepo, account.ProxyID, account.Proxy)
		if proxyErr != nil {
			log.Printf("[GeminiTokenProvider] Auto-detect project_id skipped: bound proxy unavailable: %v", proxyErr)
			return accessToken, nil
		}

		detected, tierID, err := p.geminiOAuthService.fetchProjectID(ctx, accessToken, proxyURL)
		if err != nil {
			log.Printf("[GeminiTokenProvider] Auto-detect project_id failed: %v, fallback to AI Studio API mode", err)
			return accessToken, nil
		}
		detected = strings.TrimSpace(detected)
		tierID = strings.TrimSpace(tierID)
		if detected != "" {
			if account.Credentials == nil {
				account.Credentials = make(map[string]any)
			}
			account.Credentials["project_id"] = detected
			if tierID != "" {
				account.Credentials["tier_id"] = tierID
			}
			_ = persistAccountCredentials(ctx, p.accountRepo, account, account.Credentials)
		}
	}

	// 4) Populate cache with capped TTL (never cache expired or inside-skew tokens).
	if p.tokenCache != nil && !versionStale {
		if ttl := computeCappedTokenCacheTTL(geminiTokenDefaultCacheTTL, expiresAt, geminiTokenCacheSkew); ttl > 0 {
			_ = p.tokenCache.SetAccessToken(ctx, cacheKey, accessToken, ttl)
		}
	}

	return accessToken, nil
}

func (p *GeminiTokenProvider) getServiceAccountAccessToken(ctx context.Context, account *Account) (string, error) {
	return getVertexServiceAccountAccessToken(ctx, p.tokenCache, account)
}

func GeminiTokenCacheKey(account *Account) string {
	if account != nil && account.Type == AccountTypeServiceAccount {
		if key, err := parseVertexServiceAccountKey(account); err == nil {
			return vertexServiceAccountCacheKey(account, key)
		}
	}
	projectID := strings.TrimSpace(account.GetCredential("project_id"))
	if projectID != "" {
		return "gemini:" + projectID
	}
	return "gemini:account:" + strconv.FormatInt(account.ID, 10)
}
