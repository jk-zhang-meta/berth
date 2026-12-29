package repository

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestConcurrencyCache_EdgeAccountPermitFencingLuaScripts(t *testing.T) {
	redisServer := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: redisServer.Addr()})
	defer func() { _ = client.Close() }()

	cache, ok := NewConcurrencyCache(client, 15, 900).(*concurrencyCache)
	require.True(t, ok)
	ctx := context.Background()

	// Ordering 1 (A acquires -> B acquires -> B confirms -> delayed A compensates):
	// A's delayed compensation MUST be a no-op and B's live permit MUST remain intact.
	permit1 := "edge:7:op-ord1"
	acq, cur, err := cache.AcquireEdgeAccountPermitFenced(ctx, 101, 1, 201, 2, permit1, "tok-A", 60)
	require.NoError(t, err)
	require.True(t, acq)
	require.Equal(t, 1, cur)

	acq, cur, err = cache.AcquireEdgeAccountPermitFenced(ctx, 101, 1, 201, 2, permit1, "tok-B", 60)
	require.NoError(t, err)
	require.True(t, acq)
	require.Equal(t, 1, cur)

	confirmed, err := cache.ConfirmEdgeAccountPermitFenced(ctx, 101, 201, permit1, 60)
	require.NoError(t, err)
	require.True(t, confirmed)

	require.NoError(t, cache.ReleaseEdgeAccountPermitFenced(ctx, 101, 201, permit1, "tok-A"))
	alive, err := cache.RefreshEdgeAccountPermit(ctx, 101, 201, permit1, 60)
	require.NoError(t, err)
	require.True(t, alive, "stale compensation from attempt A must not evict confirmed permit")

	// Ordering 2 (Reverse arrival: B acquires -> B confirms -> delayed A arrives at Redis -> A compensates):
	// Delayed A MUST NOT overwrite 'confirmed' ownership, and A's compensation MUST be a no-op!
	permit2 := "edge:7:op-ord2"
	acq, _, err = cache.AcquireEdgeAccountPermitFenced(ctx, 102, 1, 202, 2, permit2, "tok-B", 60)
	require.NoError(t, err)
	require.True(t, acq)
	confirmed, err = cache.ConfirmEdgeAccountPermitFenced(ctx, 102, 202, permit2, 60)
	require.NoError(t, err)
	require.True(t, confirmed)

	// Delayed attempt A reaches Redis AFTER B already confirmed.
	acq, _, err = cache.AcquireEdgeAccountPermitFenced(ctx, 102, 1, 202, 2, permit2, "tok-A-late", 60)
	require.NoError(t, err)
	require.True(t, acq)
	ownerVal, err := client.Get(ctx, edgePermitOwnerKey(permit2)).Result()
	require.NoError(t, err)
	require.Equal(t, "confirmed", ownerVal, "late attempt must never overwrite confirmed owner marker")

	// Delayed attempt A fails post-acquire validation and compensates with tok-A-late -> NO-OP!
	require.NoError(t, cache.ReleaseEdgeAccountPermitFenced(ctx, 102, 202, permit2, "tok-A-late"))
	alive, err = cache.RefreshEdgeAccountPermit(ctx, 102, 202, permit2, 60)
	require.NoError(t, err)
	require.True(t, alive, "late reverse-arrival compensation must not delete confirmed live permit")

	// Ordering 3 (Concurrent unconfirmed: B acquires -> A overwrites provisional -> A compensates before B confirms):
	// B's Confirm MUST return false so Central never hands out a ghost permit!
	permit3 := "edge:7:op-ord3"
	acq, _, err = cache.AcquireEdgeAccountPermitFenced(ctx, 103, 1, 0, 0, permit3, "tok-B", 60)
	require.NoError(t, err)
	require.True(t, acq)
	acq, _, err = cache.AcquireEdgeAccountPermitFenced(ctx, 103, 1, 0, 0, permit3, "tok-A", 60)
	require.NoError(t, err)
	require.True(t, acq)
	require.NoError(t, cache.ReleaseEdgeAccountPermitFenced(ctx, 103, 0, permit3, "tok-A"))
	confirmed, err = cache.ConfirmEdgeAccountPermitFenced(ctx, 103, 0, permit3, 60)
	require.NoError(t, err)
	require.False(t, confirmed, "confirm must fail closed if provisional slot was already removed")

	// Ordering 4 (Explicit ReleaseEdgeAccountPermit unconditionally frees confirmed permit & owner key).
	require.NoError(t, cache.ReleaseEdgeAccountPermit(ctx, 102, 202, permit2))
	alive, err = cache.RefreshEdgeAccountPermit(ctx, 102, 202, permit2, 60)
	require.NoError(t, err)
	require.False(t, alive)
	exists, err := client.Exists(ctx, edgePermitOwnerKey(permit2)).Result()
	require.NoError(t, err)
	require.Zero(t, exists)

	// Ordering 5 (P1-1: Parent reassignment P1 -> P2 with child cap > 1):
	// B acquires & confirms against P2=212; delayed A tries to acquire against old P1=211.
	// A MUST be rejected (acq=false), ownerKey MUST remain 'confirmed', and B's permit MUST stay live!
	permit5 := "edge:7:op-parent-reassign"
	acq, cur, err = cache.AcquireEdgeAccountPermitFenced(ctx, 105, 2, 212, 2, permit5, "tok-B-p2", 60)
	require.NoError(t, err)
	require.True(t, acq)
	require.Equal(t, 1, cur)
	confirmed, err = cache.ConfirmEdgeAccountPermitFenced(ctx, 105, 212, permit5, 60)
	require.NoError(t, err)
	require.True(t, confirmed)

	acq, _, err = cache.AcquireEdgeAccountPermitFenced(ctx, 105, 2, 211, 2, permit5, "tok-A-p1", 60)
	require.NoError(t, err)
	require.False(t, acq, "mismatched parent binding for existing child permit must be rejected")
	ownerVal, err = client.Get(ctx, edgePermitOwnerKey(permit5)).Result()
	require.NoError(t, err)
	require.Equal(t, "confirmed", ownerVal, "conflicting parent acquire must never overwrite confirmed ownership")
	require.NoError(t, cache.ReleaseEdgeAccountPermitFenced(ctx, 105, 211, permit5, "tok-A-p1"))
	alive, err = cache.RefreshEdgeAccountPermit(ctx, 105, 212, permit5, 60)
	require.NoError(t, err)
	require.True(t, alive, "B's confirmed permit under P2 must remain intact")

	// Ordering 6 (P1-2: Atomic Lua refresh extends BOTH live ZSETs AND confirmed owner key TTL):
	// Advance Redis time +45s, refresh with 60s TTL, then advance another +30s (75s total > initial 60s).
	// Both live membership AND ownerKey='confirmed' MUST still be alive!
	permit6 := "edge:7:op-atomic-refresh"
	acq, _, err = cache.AcquireEdgeAccountPermitFenced(ctx, 106, 2, 216, 2, permit6, "tok-ref", 60)
	require.NoError(t, err)
	require.True(t, acq)
	confirmed, err = cache.ConfirmEdgeAccountPermitFenced(ctx, 106, 216, permit6, 60)
	require.NoError(t, err)
	require.True(t, confirmed)

	redisServer.FastForward(45 * time.Second)
	// Also advance ZSET scores' clock basis using miniredis SetTime so Redis TIME() advances.
	tNow := time.Now().Add(45 * time.Second)
	redisServer.SetTime(tNow)
	alive, err = cache.RefreshEdgeAccountPermit(ctx, 106, 216, permit6, 60)
	require.NoError(t, err)
	require.True(t, alive)

	redisServer.FastForward(30 * time.Second)
	redisServer.SetTime(tNow.Add(30 * time.Second))
	ownerVal, err = client.Get(ctx, edgePermitOwnerKey(permit6)).Result()
	require.NoError(t, err)
	require.Equal(t, "confirmed", ownerVal, "atomic refresh must extend confirmed owner key TTL past initial expiry")
	alive, err = cache.RefreshEdgeAccountPermit(ctx, 106, 216, permit6, 60)
	require.NoError(t, err)
	require.True(t, alive)

	// Ordering 7 (P2-A: ConfirmEdgeAccountPermitFenced rejects logically expired ZSET membership
	// even when another member keeps the ZSET key itself alive!).
	permit7 := "edge:7:op-expired-confirm"
	acq, _, err = cache.AcquireEdgeAccountPermitFenced(ctx, 107, 2, 0, 0, permit7, "tok-exp", 60)
	require.NoError(t, err)
	require.True(t, acq)
	// Advance 65s past permit7's TTL, and insert a fresh unrelated member to keep accLive key alive.
	redisServer.FastForward(65 * time.Second)
	redisServer.SetTime(tNow.Add(95 * time.Second))
	_, _, err = cache.AcquireEdgeAccountPermitFenced(ctx, 107, 2, 0, 0, "edge:7:op-keeper", "tok-keep", 60)
	require.NoError(t, err)
	// Even if permit7 were somehow still in the ZSET with an expired score, force an expired score to verify Confirm prunes it!
	require.NoError(t, client.ZAdd(ctx, liveAccountSlotKey(107), redis.Z{
		Score:  float64(tNow.Add(95*time.Second).Unix() - 120),
		Member: permit7,
	}).Err())
	confirmed, err = cache.ConfirmEdgeAccountPermitFenced(ctx, 107, 0, permit7, 60)
	require.NoError(t, err)
	require.False(t, confirmed, "confirm must reject logically expired ZSET member even when ZSET key is kept alive")

	// Ordering 8 (P2-2: Ambiguous permit acquired against parent P1=221, account then reassigned
	// to parent P2=222 before Edge abandonment cleanup passes parentID=0 or new parent P2=222):
	// ReleaseEdgeAccountPermit MUST still atomically free original parent P1=221 with zero orphan!
	permit8 := "edge:7:op-ambig-parent-move"
	acq, _, err = cache.AcquireEdgeAccountPermitFenced(ctx, 108, 1, 221, 1, permit8, "tok-p1", 60)
	require.NoError(t, err)
	require.True(t, acq)
	// Confirm P1=221 is currently full (cap 1).
	acqOther, _, err := cache.AcquireEdgeAccountPermitFenced(ctx, 109, 1, 221, 1, "edge:7:op-other", "tok-o", 60)
	require.NoError(t, err)
	require.False(t, acqOther, "parent P1 must be full while permit8 holds its slot")

	// Abandonment cleanup arrives with new parent P2=222 (after account moved P1 -> P2!).
	require.NoError(t, cache.ReleaseEdgeAccountPermit(ctx, 108, 222, permit8))
	// Original parent P1=221 MUST now be free immediately!
	acqOther, _, err = cache.AcquireEdgeAccountPermitFenced(ctx, 109, 1, 221, 1, "edge:7:op-other", "tok-o2", 60)
	require.NoError(t, err)
	require.True(t, acqOther, "atomic release must free originally-acquired parent P1 via persisted parent binding")
	// Parent binding key must also be deleted.
	pExists, err := client.Exists(ctx, edgePermitParentKey(permit8)).Result()
	require.NoError(t, err)
	require.Zero(t, pExists)

	// Ordering 9 (Parent-to-none detachment rejection):
	// Confirmed permit9 bound to parent P=231 MUST reject a conflicting acquire with parentID=0
	// (detachment mismatch) without altering ownerKey='confirmed' or evicting parent membership!
	permit9 := "edge:7:op-parent-detach"
	acq, _, err = cache.AcquireEdgeAccountPermitFenced(ctx, 111, 2, 231, 2, permit9, "tok-p9", 60)
	require.NoError(t, err)
	require.True(t, acq)
	confirmed, err = cache.ConfirmEdgeAccountPermitFenced(ctx, 111, 231, permit9, 60)
	require.NoError(t, err)
	require.True(t, confirmed)

	acq, _, err = cache.AcquireEdgeAccountPermitFenced(ctx, 111, 2, 0, 0, permit9, "tok-p9-detach", 60)
	require.NoError(t, err)
	require.False(t, acq, "parent-to-none detachment mismatch on existing permit must be rejected")
	ownerVal, err = client.Get(ctx, edgePermitOwnerKey(permit9)).Result()
	require.NoError(t, err)
	require.Equal(t, "confirmed", ownerVal, "rejected detachment must not overwrite confirmed ownership")
	alive, err = cache.RefreshEdgeAccountPermit(ctx, 111, 231, permit9, 60)
	require.NoError(t, err)
	require.True(t, alive, "confirmed permit under parent 231 must remain intact")

	// Ordering 10 (Matching-token fenced compensation with omitted parentID=0):
	// Provisional permit10 acquired with parent P=232 (cap=1); fenced compensation passes parentID=0.
	// Lua script MUST still remove persisted parent 232 membership atomically and clean up keys!
	permit10 := "edge:7:op-fenced-omit-parent"
	acq, _, err = cache.AcquireEdgeAccountPermitFenced(ctx, 112, 1, 232, 1, permit10, "tok-p10", 60)
	require.NoError(t, err)
	require.True(t, acq)
	acqOther, _, err = cache.AcquireEdgeAccountPermitFenced(ctx, 113, 1, 232, 1, "edge:7:op-p10-other", "tok-o10", 60)
	require.NoError(t, err)
	require.False(t, acqOther, "parent 232 must be full while provisional permit10 holds its slot")

	require.NoError(t, cache.ReleaseEdgeAccountPermitFenced(ctx, 112, 0, permit10, "tok-p10"))
	acqOther, _, err = cache.AcquireEdgeAccountPermitFenced(ctx, 113, 1, 232, 1, "edge:7:op-p10-other", "tok-o10b", 60)
	require.NoError(t, err)
	require.True(t, acqOther, "fenced compensation with parentID=0 must atomically free persisted parent 232")
	pExists, err = client.Exists(ctx, edgePermitParentKey(permit10)).Result()
	require.NoError(t, err)
	require.Zero(t, pExists)
}
