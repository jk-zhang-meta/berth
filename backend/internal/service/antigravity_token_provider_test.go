//go:build unit

package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestAntigravityTokenProvider_GetAccessToken_Upstream(t *testing.T) {
	provider := &AntigravityTokenProvider{}

	t.Run("upstream account with valid api_key", func(t *testing.T) {
		account := &Account{
			Platform: PlatformAntigravity,
			Type:     AccountTypeUpstream,
			Credentials: map[string]any{
				"api_key": "sk-test-key-12345",
			},
		}
		token, err := provider.GetAccessToken(context.Background(), account)
		require.NoError(t, err)
		require.Equal(t, "sk-test-key-12345", token)
	})

	t.Run("upstream account missing api_key", func(t *testing.T) {
		account := &Account{
			Platform:    PlatformAntigravity,
			Type:        AccountTypeUpstream,
			Credentials: map[string]any{},
		}
		token, err := provider.GetAccessToken(context.Background(), account)
		require.Error(t, err)
		require.Contains(t, err.Error(), "upstream account missing api_key")
		require.Empty(t, token)
	})

	t.Run("upstream account with empty api_key", func(t *testing.T) {
		account := &Account{
			Platform: PlatformAntigravity,
			Type:     AccountTypeUpstream,
			Credentials: map[string]any{
				"api_key": "",
			},
		}
		token, err := provider.GetAccessToken(context.Background(), account)
		require.Error(t, err)
		require.Contains(t, err.Error(), "upstream account missing api_key")
		require.Empty(t, token)
	})

	t.Run("upstream account with nil credentials", func(t *testing.T) {
		account := &Account{
			Platform: PlatformAntigravity,
			Type:     AccountTypeUpstream,
		}
		token, err := provider.GetAccessToken(context.Background(), account)
		require.Error(t, err)
		require.Contains(t, err.Error(), "upstream account missing api_key")
		require.Empty(t, token)
	})
}

func TestAntigravityTokenProvider_GetAccessToken_Guards(t *testing.T) {
	provider := &AntigravityTokenProvider{}

	t.Run("nil account", func(t *testing.T) {
		token, err := provider.GetAccessToken(context.Background(), nil)
		require.Error(t, err)
		require.Contains(t, err.Error(), "account is nil")
		require.Empty(t, token)
	})

	t.Run("non-antigravity platform", func(t *testing.T) {
		account := &Account{
			Platform: PlatformAnthropic,
			Type:     AccountTypeOAuth,
		}
		token, err := provider.GetAccessToken(context.Background(), account)
		require.Error(t, err)
		require.Contains(t, err.Error(), "not an antigravity account")
		require.Empty(t, token)
	})

	t.Run("unsupported account type", func(t *testing.T) {
		account := &Account{
			Platform: PlatformAntigravity,
			Type:     AccountTypeAPIKey,
		}
		token, err := provider.GetAccessToken(context.Background(), account)
		require.Error(t, err)
		require.Contains(t, err.Error(), "not an antigravity oauth account")
		require.Empty(t, token)
	})
}

type antigravityProviderTestRepo struct {
	*authHardeningAccountRepo
}

func (r *antigravityProviderTestRepo) SetTempUnschedulable(_ context.Context, _ int64, _ time.Time, _ string) error {
	return nil
}

func TestAntigravityTokenProvider_LockHeldWaitsForCacheAndRejectsExpiredToken(t *testing.T) {
	t.Run("lock_held_waits_for_refreshed_cache_token", func(t *testing.T) {
		cache := newAuthHardeningTokenCache()
		cache.lockHeld = true
		account := &Account{
			ID:       611,
			Platform: PlatformAntigravity,
			Type:     AccountTypeOAuth,
			Status:   StatusActive,
			Credentials: map[string]any{
				"access_token":  "expired-ag-at",
				"refresh_token": "ag-rt",
				"expires_at":    time.Now().Add(-2 * time.Minute).Format(time.RFC3339),
			},
		}
		repoAccount := &Account{
			ID:       611,
			Platform: PlatformAntigravity,
			Type:     AccountTypeOAuth,
			Status:   StatusActive,
			Credentials: map[string]any{
				"access_token":  "expired-ag-at",
				"refresh_token": "ag-rt",
				"expires_at":    time.Now().Add(-2 * time.Minute).Format(time.RFC3339),
			},
		}
		cacheKey := AntigravityTokenCacheKey(account)
		baseRepo := &authHardeningAccountRepo{account: repoAccount}
		repo := &antigravityProviderTestRepo{authHardeningAccountRepo: baseRepo}
		exec := &authHardeningExecutor{cacheKey: cacheKey, canRefresh: true, needsRefresh: true}
		api := NewOAuthRefreshAPI(repo, cache)
		provider := NewAntigravityTokenProvider(repo, cache, nil)
		provider.SetRefreshAPI(api, exec)

		done := make(chan struct{})
		go func() {
			defer close(done)
			time.Sleep(40 * time.Millisecond)
			baseRepo.mu.Lock()
			baseRepo.account = &Account{
				ID:       611,
				Platform: PlatformAntigravity,
				Type:     AccountTypeOAuth,
				Status:   StatusActive,
				Credentials: map[string]any{
					"access_token":  "refreshed-ag-at",
					"refresh_token": "ag-rt",
					"expires_at":    time.Now().Add(time.Hour).Format(time.RFC3339),
				},
			}
			baseRepo.mu.Unlock()
			_ = cache.SetAccessToken(context.Background(), cacheKey, "refreshed-ag-at", 30*time.Minute)
		}()

		tok, err := provider.GetAccessToken(context.Background(), account)
		<-done
		require.NoError(t, err)
		require.Equal(t, "refreshed-ag-at", tok)
	})

	t.Run("expired_token_is_never_returned_or_cached_with_1m_fallback", func(t *testing.T) {
		cache := newAuthHardeningTokenCache()
		account := &Account{
			ID:       612,
			Platform: PlatformAntigravity,
			Type:     AccountTypeOAuth,
			Status:   StatusActive,
			Credentials: map[string]any{
				"access_token":  "expired-ag-at",
				"refresh_token": "ag-rt",
				"expires_at":    time.Now().Add(-time.Minute).Format(time.RFC3339),
			},
		}
		cacheKey := AntigravityTokenCacheKey(account)
		cache.tokens[cacheKey] = "expired-ag-at"
		repo := &antigravityProviderTestRepo{authHardeningAccountRepo: &authHardeningAccountRepo{account: account}}
		exec := &authHardeningExecutor{
			cacheKey:     cacheKey,
			canRefresh:   true,
			needsRefresh: true,
			refreshErr:   errors.New("upstream 503"),
		}
		api := NewOAuthRefreshAPI(repo, cache)
		provider := NewAntigravityTokenProvider(repo, cache, nil)
		provider.SetRefreshAPI(api, exec)
		provider.SetRefreshPolicy(ProviderRefreshPolicy{
			OnRefreshError: ProviderRefreshErrorUseExistingToken,
			OnLockHeld:     ProviderLockHeldWaitForCache,
		})

		tok, err := provider.GetAccessToken(context.Background(), account)
		require.ErrorIs(t, err, errAntigravityOAuthAccessTokenExpired)
		require.Empty(t, tok)
		require.Equal(t, 0, cache.setCalls, "expired Antigravity token must never be cached with 1-minute fallback TTL")
		require.Empty(t, cache.tokens[cacheKey], "expired cache entry must be purged")
	})
}
