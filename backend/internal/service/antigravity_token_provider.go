package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	antigravityTokenRefreshSkew     = 3 * time.Minute
	antigravityTokenCacheSkew       = 5 * time.Minute
	antigravityTokenDefaultCacheTTL = 30 * time.Minute
	antigravityLockWaitMax          = 4 * time.Second
	antigravityBackfillCooldown     = 5 * time.Minute
	// antigravityRequestRefreshTimeout 请求路径上 token 刷新的最大等待时间。
	// 超过此时间直接放弃刷新、标记账号临时不可调度并触发 failover，
	// 让后台 TokenRefreshService 在下个周期继续重试。
	antigravityRequestRefreshTimeout = 8 * time.Second
)

var errAntigravityOAuthAccessTokenExpired = errors.New("antigravity oauth access token is expired")

// AntigravityTokenCache token cache interface.
type AntigravityTokenCache = GeminiTokenCache

// AntigravityTokenProvider manages access_token for antigravity accounts.
type AntigravityTokenProvider struct {
	accountRepo             AccountRepository
	tokenCache              AntigravityTokenCache
	antigravityOAuthService *AntigravityOAuthService
	backfillCooldown        sync.Map // key: accountID -> last attempt time
	refreshAPI              *OAuthRefreshAPI
	executor                OAuthRefreshExecutor
	refreshPolicy           ProviderRefreshPolicy
	tempUnschedCache        TempUnschedCache // 用于同步更新 Redis 临时不可调度缓存
}

func NewAntigravityTokenProvider(
	accountRepo AccountRepository,
	tokenCache AntigravityTokenCache,
	antigravityOAuthService *AntigravityOAuthService,
) *AntigravityTokenProvider {
	return &AntigravityTokenProvider{
		accountRepo:             accountRepo,
		tokenCache:              tokenCache,
		antigravityOAuthService: antigravityOAuthService,
		refreshPolicy:           AntigravityProviderRefreshPolicy(),
	}
}

// SetRefreshAPI injects unified OAuth refresh API and executor.
func (p *AntigravityTokenProvider) SetRefreshAPI(api *OAuthRefreshAPI, executor OAuthRefreshExecutor) {
	p.refreshAPI = api
	p.executor = executor
}

// SetRefreshPolicy injects caller-side refresh policy.
func (p *AntigravityTokenProvider) SetRefreshPolicy(policy ProviderRefreshPolicy) {
	p.refreshPolicy = policy
}

// SetTempUnschedCache injects temp unschedulable cache for immediate scheduler sync.
func (p *AntigravityTokenProvider) SetTempUnschedCache(cache TempUnschedCache) {
	p.tempUnschedCache = cache
}

// GetAccessToken returns a valid access_token.
func (p *AntigravityTokenProvider) GetAccessToken(ctx context.Context, account *Account) (string, error) {
	if account == nil {
		return "", errors.New("account is nil")
	}
	if account.Platform != PlatformAntigravity {
		return "", errors.New("not an antigravity account")
	}

	// upstream accounts use static api_key and never refresh oauth token.
	if account.Type == AccountTypeUpstream {
		apiKey := account.GetCredential("api_key")
		if apiKey == "" {
			return "", errors.New("upstream account missing api_key in credentials")
		}
		return apiKey, nil
	}
	if account.Type != AccountTypeOAuth {
		return "", errors.New("not an antigravity oauth account")
	}

	cacheKey := AntigravityTokenCacheKey(account)
	initialToken := strings.TrimSpace(account.GetCredential("access_token"))
	expiresAt := effectiveOAuthTokenExpiry(account.GetCredentialAsTime("expires_at"), initialToken)

	// 1) Try cache first, validating expiry before returning.
	if p.tokenCache != nil {
		if token, err := p.tokenCache.GetAccessToken(ctx, cacheKey); err == nil && strings.TrimSpace(token) != "" {
			if validToken, ok := validateCachedOAuthToken(ctx, account, p.accountRepo, token, antigravityTokenRefreshSkew, false); ok {
				return validToken, nil
			}
			slog.Debug("antigravity_token_cache_entry_expired_or_stale", "account_id", account.ID)
		}
	}

	// 2) Refresh if needed (pre-expiry skew).
	needsRefresh := expiresAt == nil || time.Until(*expiresAt) <= antigravityTokenRefreshSkew
	var refreshErr error
	if needsRefresh && p.refreshAPI != nil && p.executor != nil {
		// 请求路径使用短超时，避免代理不通时阻塞过久（后台刷新服务会继续重试）
		refreshCtx, cancel := context.WithTimeout(ctx, antigravityRequestRefreshTimeout)
		defer cancel()
		result, err := p.refreshAPI.RefreshIfNeeded(refreshCtx, account, p.executor, antigravityTokenRefreshSkew)
		if err != nil {
			// 标记账号临时不可调度，避免后续请求继续命中
			p.markTempUnschedulable(account, err)
			if p.refreshPolicy.OnRefreshError == ProviderRefreshErrorReturn {
				return "", err
			}
			refreshErr = err
		} else if result.LockHeld {
			if p.refreshPolicy.OnLockHeld == ProviderLockHeldWaitForCache && p.tokenCache != nil {
				if token, waitErr := waitForRefreshedTokenWithJitter(ctx, p.tokenCache, cacheKey, antigravityLockWaitMax); waitErr == nil && strings.TrimSpace(token) != "" {
					if validToken, ok := validateLockWaitOAuthToken(ctx, account, p.accountRepo, token, initialToken, expiresAt); ok {
						return validToken, nil
					}
					slog.Warn("antigravity_token_cache_after_wait_expired", "account_id", account.ID)
				}
			}
		} else if result != nil && result.Account != nil {
			account = result.Account
			expiresAt = effectiveOAuthTokenExpiry(account.GetCredentialAsTime("expires_at"), account.GetCredential("access_token"))
		}
	} else if needsRefresh && p.tokenCache != nil {
		// Backward-compatible test path when refreshAPI is not injected.
		locked, err := p.tokenCache.AcquireRefreshLock(ctx, cacheKey, 30*time.Second)
		if err == nil && locked {
			defer func() { _ = p.tokenCache.ReleaseRefreshLock(ctx, cacheKey) }()
		} else if err == nil && p.refreshPolicy.OnLockHeld == ProviderLockHeldWaitForCache {
			if token, waitErr := waitForRefreshedTokenWithJitter(ctx, p.tokenCache, cacheKey, antigravityLockWaitMax); waitErr == nil && strings.TrimSpace(token) != "" {
				if validToken, ok := validateLockWaitOAuthToken(ctx, account, p.accountRepo, token, initialToken, expiresAt); ok {
					return validToken, nil
				}
				slog.Warn("antigravity_token_cache_after_wait_expired", "account_id", account.ID)
			}
		}
	}

	// 3) Check DB version staleness before evaluating expiry and populating cache.
	versionStale := false
	if p.accountRepo != nil {
		if latestAccount, isStale := CheckTokenVersion(ctx, account, p.accountRepo); isStale && latestAccount != nil {
			versionStale = true
			slog.Debug("antigravity_token_version_stale_use_latest", "account_id", account.ID)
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
			return "", fmt.Errorf("%w: %w", errAntigravityOAuthAccessTokenExpired, refreshErr)
		}
		return "", errAntigravityOAuthAccessTokenExpired
	}

	// Backfill project_id online when missing, with cooldown to avoid hammering.
	if strings.TrimSpace(account.GetCredential("project_id")) == "" && p.antigravityOAuthService != nil {
		if p.shouldAttemptBackfill(account.ID) {
			p.markBackfillAttempted(account.ID)
			if projectID, err := p.antigravityOAuthService.FillProjectID(ctx, account, accessToken); err == nil && projectID != "" {
				account.Credentials["project_id"] = projectID
				if updateErr := persistAccountCredentials(ctx, p.accountRepo, account, account.Credentials); updateErr != nil {
					slog.Warn("antigravity_project_id_backfill_persist_failed",
						"account_id", account.ID,
						"error", updateErr,
					)
				}
			}
		}
	}

	// 4) Populate cache with capped TTL (never cache expired or inside-skew tokens).
	if p.tokenCache != nil && !versionStale {
		if ttl := computeCappedTokenCacheTTL(antigravityTokenDefaultCacheTTL, expiresAt, antigravityTokenCacheSkew); ttl > 0 {
			_ = p.tokenCache.SetAccessToken(ctx, cacheKey, accessToken, ttl)
		}
	}

	return accessToken, nil
}

// shouldAttemptBackfill checks backfill cooldown.
func (p *AntigravityTokenProvider) shouldAttemptBackfill(accountID int64) bool {
	if v, ok := p.backfillCooldown.Load(accountID); ok {
		if lastAttempt, ok := v.(time.Time); ok {
			return time.Since(lastAttempt) > antigravityBackfillCooldown
		}
	}
	return true
}

// markTempUnschedulable 在请求路径上 token 刷新失败时标记账号临时不可调度。
// 同时写 DB 和 Redis 缓存，确保调度器立即跳过该账号。
// 使用 background context 因为请求 context 可能已超时。
func (p *AntigravityTokenProvider) markTempUnschedulable(account *Account, refreshErr error) {
	if p.accountRepo == nil || account == nil {
		return
	}
	now := time.Now()
	until := now.Add(tokenRefreshTempUnschedDuration)
	reason := "token refresh failed on request path: " + refreshErr.Error()
	bgCtx := context.Background()
	if err := p.accountRepo.SetTempUnschedulable(bgCtx, account.ID, until, reason); err != nil {
		slog.Warn("antigravity_token_provider.set_temp_unschedulable_failed",
			"account_id", account.ID,
			"error", err,
		)
		return
	}
	slog.Warn("antigravity_token_provider.temp_unschedulable_set",
		"account_id", account.ID,
		"until", until.Format(time.RFC3339),
		"reason", reason,
	)
	// 同步写 Redis 缓存，调度器立即生效
	if p.tempUnschedCache != nil {
		state := &TempUnschedState{
			UntilUnix:       until.Unix(),
			TriggeredAtUnix: now.Unix(),
			ErrorMessage:    reason,
		}
		if err := p.tempUnschedCache.SetTempUnsched(bgCtx, account.ID, state); err != nil {
			slog.Warn("antigravity_token_provider.temp_unsched_cache_set_failed",
				"account_id", account.ID,
				"error", err,
			)
		}
	}
}

func (p *AntigravityTokenProvider) markBackfillAttempted(accountID int64) {
	p.backfillCooldown.Store(accountID, time.Now())
}

func AntigravityTokenCacheKey(account *Account) string {
	return "ag:account:" + strconv.FormatInt(account.ID, 10)
}
