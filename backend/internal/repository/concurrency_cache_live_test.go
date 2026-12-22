package repository

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/jk-zhang-meta/berth/internal/service"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestLiveLeaseReplacesRegularSlotsAndCountsTowardLimits(t *testing.T) {
	redisServer := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: redisServer.Addr()})
	regular := NewConcurrencyCache(client, 15, 900)
	live, ok := regular.(service.LiveConcurrencyCache)
	require.True(t, ok)
	ctx := context.Background()

	accountAcquired, err := regular.AcquireAccountSlot(ctx, 10, 1, "regular-account")
	require.NoError(t, err)
	require.True(t, accountAcquired)
	userAcquired, err := regular.AcquireUserSlot(ctx, 20, 1, "regular-user")
	require.NoError(t, err)
	require.True(t, userAcquired)

	acquired, err := live.AcquireLiveLease(ctx, 10, 1, 20, 1, 30, "live-lease", true)
	require.NoError(t, err)
	require.True(t, acquired)
	require.NoError(t, regular.ReleaseAccountSlot(ctx, 10, "regular-account"))
	require.NoError(t, regular.ReleaseUserSlot(ctx, 20, "regular-user"))

	accountCount, err := regular.GetAccountConcurrency(ctx, 10)
	require.NoError(t, err)
	require.Equal(t, 1, accountCount)
	userCount, err := regular.GetUserConcurrency(ctx, 20)
	require.NoError(t, err)
	require.Equal(t, 1, userCount)
	accountAcquired, err = regular.AcquireAccountSlot(ctx, 10, 1, "ordinary-blocked")
	require.NoError(t, err)
	require.False(t, accountAcquired)

	refreshed, err := live.RefreshLiveLease(ctx, 10, 20, 30, "live-lease")
	require.NoError(t, err)
	require.True(t, refreshed)
	require.NoError(t, live.ReleaseLiveLease(ctx, 10, 20, 30, "live-lease"))
	accountAcquired, err = regular.AcquireAccountSlot(ctx, 10, 1, "ordinary-allowed")
	require.NoError(t, err)
	require.True(t, accountAcquired)
}

func TestLiveLeaseExpiresWithoutRefresh(t *testing.T) {
	redisServer := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: redisServer.Addr()})
	regular := NewConcurrencyCache(client, 15, 900)
	live, ok := regular.(service.LiveConcurrencyCache)
	require.True(t, ok)
	ctx := context.Background()

	acquired, err := live.AcquireLiveLease(ctx, 10, 1, 20, 1, 30, "expired-live", false)
	require.NoError(t, err)
	require.True(t, acquired)

	redisServer.FastForward(61 * time.Second)
	acquired, err = regular.AcquireAccountSlot(ctx, 10, 1, "ordinary-after-expiry")
	require.NoError(t, err)
	require.True(t, acquired)
	refreshed, err := live.RefreshLiveLease(ctx, 10, 20, 30, "expired-live")
	require.NoError(t, err)
	require.False(t, refreshed)
}

func TestProxyConcurrencyHardLimit(t *testing.T) {
	redisServer := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: redisServer.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	cache := NewConcurrencyCache(client, 15, 900).(*concurrencyCache)
	ctx := context.Background()

	acquired, err := cache.AcquireProxySlot(ctx, 9, 2, "proxy-1")
	require.NoError(t, err)
	require.True(t, acquired)
	acquired, err = cache.AcquireProxySlot(ctx, 9, 2, "proxy-2")
	require.NoError(t, err)
	require.True(t, acquired)
	acquired, err = cache.AcquireProxySlot(ctx, 9, 2, "proxy-3")
	require.NoError(t, err)
	require.False(t, acquired)

	require.NoError(t, cache.ReleaseProxySlot(ctx, 9, "proxy-1"))
	acquired, err = cache.AcquireProxySlot(ctx, 9, 2, "proxy-3")
	require.NoError(t, err)
	require.True(t, acquired)
}

func TestLiveLeasePrunesExpiredRegularAccountAndUserSlots(t *testing.T) {
	redisServer := miniredis.RunT(t)
	baseTime := time.Unix(1700000000, 0)
	redisServer.SetTime(baseTime)
	client := redis.NewClient(&redis.Options{Addr: redisServer.Addr()})
	t.Cleanup(func() { _ = client.Close() })

	// slotTTLMinutes = 1 -> slotTTLSeconds = 60.
	cache := NewConcurrencyCache(client, 1, 900)
	live, ok := cache.(service.LiveConcurrencyCache)
	require.True(t, ok)
	ctx := context.Background()

	// Seed slot-1 at t=0 on both account=10 and user=20.
	okAcc, err := cache.AcquireAccountSlot(ctx, 10, 2, "stale-acc-1")
	require.NoError(t, err)
	require.True(t, okAcc)
	okUser, err := cache.AcquireUserSlot(ctx, 20, 2, "stale-user-1")
	require.NoError(t, err)
	require.True(t, okUser)

	// Advance 45s (both Redis TIME and key TTL) and acquire slot-2, refreshing the ZSET keys' EXPIRE to t=105s.
	redisServer.SetTime(baseTime.Add(45 * time.Second))
	redisServer.FastForward(45 * time.Second)
	okAcc, err = cache.AcquireAccountSlot(ctx, 10, 2, "fresh-acc-2")
	require.NoError(t, err)
	require.True(t, okAcc)
	okUser, err = cache.AcquireUserSlot(ctx, 20, 2, "fresh-user-2")
	require.NoError(t, err)
	require.True(t, okUser)

	// Advance 20s to t=65s: keys are still alive (<105s), slot-1 is expired (0 <= 65-60),
	// slot-2 is still active (45 > 5). Without ZREMRANGEBYSCORE on regular ZSETs,
	// ZCARD would report 2 == max(2) and reject AcquireLiveLease.
	redisServer.SetTime(baseTime.Add(65 * time.Second))
	redisServer.FastForward(20 * time.Second)
	acquired, err := live.AcquireLiveLease(ctx, 10, 2, 20, 2, 30, "live-after-prune", false)
	require.NoError(t, err)
	require.True(t, acquired, "AcquireLiveLease must prune expired regular account & user slots before ZCARD")

	// Also verify AcquireLiveLeaseWithParent prunes expired userRegular slots before ZCARD.
	cc, ok := cache.(*concurrencyCache)
	require.True(t, ok)
	t2 := baseTime.Add(65 * time.Second)
	okUser, err = cache.AcquireUserSlot(ctx, 21, 2, "stale-parent-user-1")
	require.NoError(t, err)
	require.True(t, okUser)
	redisServer.SetTime(t2.Add(45 * time.Second))
	redisServer.FastForward(45 * time.Second)
	okUser, err = cache.AcquireUserSlot(ctx, 21, 2, "fresh-parent-user-2")
	require.NoError(t, err)
	require.True(t, okUser)
	redisServer.SetTime(t2.Add(65 * time.Second))
	redisServer.FastForward(20 * time.Second)

	acquiredWithParent, err := cc.AcquireLiveLeaseWithParent(ctx, 11, 2, 12, 2, 21, 2, 31, "live-parent-after-prune", false)
	require.NoError(t, err)
	require.True(t, acquiredWithParent, "AcquireLiveLeaseWithParent must prune expired regular user slots before ZCARD")
}
