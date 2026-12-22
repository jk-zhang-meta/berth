//go:build unit

package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestGeminiTokenProvider_LockHeldWaitsForCacheAndRejectsExpiredToken(t *testing.T) {
	t.Run("lock_held_waits_for_refreshed_cache_token", func(t *testing.T) {
		cache := newAuthHardeningTokenCache()
		cache.lockHeld = true
		account := &Account{
			ID:       601,
			Platform: PlatformGemini,
			Type:     AccountTypeOAuth,
			Status:   StatusActive,
			Credentials: map[string]any{
				"access_token":  "expired-gemini-at",
				"refresh_token": "gemini-rt",
				"expires_at":    time.Now().Add(-2 * time.Minute).Format(time.RFC3339),
			},
		}
		repoAccount := &Account{
			ID:       601,
			Platform: PlatformGemini,
			Type:     AccountTypeOAuth,
			Status:   StatusActive,
			Credentials: map[string]any{
				"access_token":  "expired-gemini-at",
				"refresh_token": "gemini-rt",
				"expires_at":    time.Now().Add(-2 * time.Minute).Format(time.RFC3339),
			},
		}
		cacheKey := GeminiTokenCacheKey(account)
		repo := &authHardeningAccountRepo{account: repoAccount}
		exec := &authHardeningExecutor{cacheKey: cacheKey, canRefresh: true, needsRefresh: true}
		api := NewOAuthRefreshAPI(repo, cache)
		provider := NewGeminiTokenProvider(repo, cache, nil)
		provider.SetRefreshAPI(api, exec)

		done := make(chan struct{})
		go func() {
			defer close(done)
			time.Sleep(40 * time.Millisecond)
			repo.mu.Lock()
			repo.account = &Account{
				ID:       601,
				Platform: PlatformGemini,
				Type:     AccountTypeOAuth,
				Status:   StatusActive,
				Credentials: map[string]any{
					"access_token":  "refreshed-gemini-at",
					"refresh_token": "gemini-rt",
					"expires_at":    time.Now().Add(time.Hour).Format(time.RFC3339),
				},
			}
			repo.mu.Unlock()
			_ = cache.SetAccessToken(context.Background(), cacheKey, "refreshed-gemini-at", 30*time.Minute)
		}()

		tok, err := provider.GetAccessToken(context.Background(), account)
		<-done
		require.NoError(t, err)
		require.Equal(t, "refreshed-gemini-at", tok)
	})

	t.Run("expired_token_is_never_returned_or_cached_with_1m_fallback", func(t *testing.T) {
		cache := newAuthHardeningTokenCache()
		account := &Account{
			ID:       602,
			Platform: PlatformGemini,
			Type:     AccountTypeOAuth,
			Status:   StatusActive,
			Credentials: map[string]any{
				"access_token":  "expired-gemini-at",
				"refresh_token": "gemini-rt",
				"expires_at":    time.Now().Add(-time.Minute).Format(time.RFC3339),
			},
		}
		cacheKey := GeminiTokenCacheKey(account)
		cache.tokens[cacheKey] = "expired-gemini-at"
		repo := &authHardeningAccountRepo{account: account}
		exec := &authHardeningExecutor{
			cacheKey:     cacheKey,
			canRefresh:   true,
			needsRefresh: true,
			refreshErr:   errors.New("upstream 503"),
		}
		api := NewOAuthRefreshAPI(repo, cache)
		provider := NewGeminiTokenProvider(repo, cache, nil)
		provider.SetRefreshAPI(api, exec)
		// Even if policy allows falling through on refresh error, expired token MUST NOT be returned or cached!
		provider.SetRefreshPolicy(ProviderRefreshPolicy{
			OnRefreshError: ProviderRefreshErrorUseExistingToken,
			OnLockHeld:     ProviderLockHeldWaitForCache,
		})

		tok, err := provider.GetAccessToken(context.Background(), account)
		require.ErrorIs(t, err, errGeminiOAuthAccessTokenExpired)
		require.Empty(t, tok)
		require.Equal(t, 0, cache.setCalls, "expired Gemini token must never be cached with 1-minute fallback TTL")
		require.Empty(t, cache.tokens[cacheKey], "expired cache entry must be purged")
	})
}
