package service

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type shadowLiveTestCache struct {
	ConcurrencyCache
	mu         sync.Mutex
	childLive  map[int64]map[string]struct{}
	parentLive map[int64]map[string]struct{}
	refreshes  atomic.Int32
	releases   atomic.Int32
}

func newShadowLiveTestCache() *shadowLiveTestCache {
	return &shadowLiveTestCache{
		childLive:  make(map[int64]map[string]struct{}),
		parentLive: make(map[int64]map[string]struct{}),
	}
}

func (c *shadowLiveTestCache) AcquireLiveLease(context.Context, int64, int, int64, int, int64, string, bool) (bool, error) {
	return false, nil
}
func (c *shadowLiveTestCache) RefreshLiveLease(context.Context, int64, int64, int64, string) (bool, error) {
	return false, nil
}
func (c *shadowLiveTestCache) ReleaseLiveLease(context.Context, int64, int64, int64, string) error {
	return nil
}

func (c *shadowLiveTestCache) AcquireLiveLeaseWithParent(
	_ context.Context,
	accountID int64,
	accountMax int,
	parentAccountID int64,
	parentAccountMax int,
	_ int64,
	_ int,
	_ int64,
	leaseID string,
	_ bool,
) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.childLive[accountID]) >= accountMax || len(c.parentLive[parentAccountID]) >= parentAccountMax {
		return false, nil
	}
	if c.childLive[accountID] == nil {
		c.childLive[accountID] = make(map[string]struct{})
	}
	if c.parentLive[parentAccountID] == nil {
		c.parentLive[parentAccountID] = make(map[string]struct{})
	}
	c.childLive[accountID][leaseID] = struct{}{}
	c.parentLive[parentAccountID][leaseID] = struct{}{}
	return true, nil
}

func (c *shadowLiveTestCache) RefreshLiveLeaseWithParent(
	_ context.Context,
	accountID, parentAccountID, _, _ int64,
	leaseID string,
) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, okC := c.childLive[accountID][leaseID]
	_, okP := c.parentLive[parentAccountID][leaseID]
	if !okC || !okP {
		return false, nil
	}
	c.refreshes.Add(1)
	return true, nil
}

func (c *shadowLiveTestCache) ReleaseLiveLeaseWithParent(
	_ context.Context,
	accountID, parentAccountID, _, _ int64,
	leaseID string,
) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.childLive[accountID], leaseID)
	delete(c.parentLive[parentAccountID], leaseID)
	c.releases.Add(1)
	return nil
}

// Verifies R7 & R8:
// 1. OpenAI Live shadow calls hold, refresh (EVEN during a sideband dial outage via observeLiveCall!),
//    and release BOTH child and parent reservations, blocking sibling shadow accounts while active.
// 2. Surviving pre-R7 legacy shadow records lacking ParentAccountID fail closed on refresh.
func TestOpenAILiveShadowParentLeaseHeldRefreshedAndReleased(t *testing.T) {
	origRefresh := liveLeaseRefreshInterval
	origRetry := liveObserverStoreRetryInterval
	liveLeaseRefreshInterval = 25 * time.Millisecond
	liveObserverStoreRetryInterval = 20 * time.Millisecond
	defer func() {
		liveLeaseRefreshInterval = origRefresh
		liveObserverStoreRetryInterval = origRetry
	}()

	cache := newShadowLiveTestCache()
	const (
		parentID = int64(24)
		child1ID = int64(124)
		child2ID = int64(125)
	)

	store := &liveTestStore{}
	concSvc := &ConcurrencyService{cache: cache}
	concSvc.SetAccountCapValidator(func(_ context.Context, accountID int64) (AccountCapSnapshot, error) {
		if accountID == child1ID || accountID == child2ID {
			return AccountCapSnapshot{
				MaxConcurrency:       2,
				Active:               true,
				ParentAccountID:      parentID,
				ParentMaxConcurrency: 1,
				ParentActive:         true,
			}, nil
		}
		return AccountCapSnapshot{MaxConcurrency: 1, Active: true}, nil
	})

	svc := &OpenAIGatewayService{
		cache:              store,
		concurrencyService: concSvc,
		accountRepo: &liveTestAccountRepo{
			account: &Account{
				ID:       child1ID,
				Platform: PlatformOpenAI,
				Type:     AccountTypeOAuth,
				Credentials: map[string]any{
					"access_token":       "test-live-tok",
					"chatgpt_account_id": "acct-live-shadow",
				},
			},
		},
		// Always fail sideband dial to simulate a sideband outage while media continues!
		openaiWSPassthroughDialer: liveTestDialerFunc(func(context.Context, string, http.Header, string) (openAIWSClientConn, int, http.Header, error) {
			return nil, 503, nil, errors.New("simulated sideband outage")
		}),
	}

	acquired, err := cache.AcquireLiveLeaseWithParent(context.Background(), child1ID, 2, parentID, 1, 1, 5, 10, "lease-1", true)
	require.NoError(t, err)
	require.True(t, acquired)

	// Sibling shadow account sharing parentID (cap=1) MUST be rejected while Live call is active!
	siblingAcquired, err := cache.AcquireLiveLeaseWithParent(context.Background(), child2ID, 2, parentID, 1, 1, 5, 10, "lease-2", true)
	require.NoError(t, err)
	require.False(t, siblingAcquired)

	rec := &LiveCallRecord{
		CallID:          "call-shadow-outage",
		CallHash:        hashLiveCallID("call-shadow-outage"),
		AccountID:       child1ID,
		ParentAccountID: parentID,
		UserID:          1,
		APIKeyID:        10,
		LeaseID:         "lease-1",
		CreatedAt:       time.Now(),
		ExpiresAt:       time.Now().Add(180 * time.Millisecond),
		Controller:      LiveControllerPending,
	}
	require.NoError(t, store.SaveLiveCall(context.Background(), rec, time.Minute))

	// Run real observeLiveCall through repeated sideband dial failures: media-scoped
	// lease keeper MUST refresh the child+parent Live lease multiple times during the outage,
	// then finalize and release BOTH child & parent cleanly at ExpiresAt!
	svc.observeLiveCall(rec)

	require.GreaterOrEqual(t, cache.refreshes.Load(), int32(2), "parent+child Live lease must keep refreshing during sideband dial outage")
	require.Equal(t, int32(1), cache.releases.Load(), "finalize must release child+parent Live lease once")
	require.Empty(t, cache.parentLive[parentID])
	require.Empty(t, cache.childLive[child1ID])

	// Surviving pre-R7 legacy shadow record (`ParentAccountID == 0`) MUST fail closed on refresh!
	legacyRec := &LiveCallRecord{
		CallID:          "call-legacy-r6",
		CallHash:        hashLiveCallID("call-legacy-r6"),
		AccountID:       child1ID,
		ParentAccountID: 0,
		UserID:          1,
		APIKeyID:        10,
		LeaseID:         "legacy-lease",
		CreatedAt:       time.Now(),
		ExpiresAt:       time.Now().Add(time.Minute),
	}
	require.False(t, svc.refreshLiveLease(legacyRec), "unparented legacy shadow Live record must fail closed")

	// After release, sibling shadow account can now acquire!
	siblingAfter, err := cache.AcquireLiveLeaseWithParent(context.Background(), child2ID, 2, parentID, 1, 1, 5, 10, "lease-2", true)
	require.NoError(t, err)
	require.True(t, siblingAfter)
}

type liveTestDialerFunc func(ctx context.Context, targetURL string, headers http.Header, proxyURL string) (openAIWSClientConn, int, http.Header, error)

func (f liveTestDialerFunc) Dial(ctx context.Context, targetURL string, headers http.Header, proxyURL string) (openAIWSClientConn, int, http.Header, error) {
	return f(ctx, targetURL, headers, proxyURL)
}

type renewableLossTestCache struct {
	ConcurrencyCache
	ttlSec      int
	failNext    atomic.Bool
	errAll      atomic.Bool
	refreshHits atomic.Int32
}

func (c *renewableLossTestCache) AcquireAccountSlot(context.Context, int64, int, string) (bool, error) {
	return true, nil
}
func (c *renewableLossTestCache) ReleaseAccountSlot(context.Context, int64, string) error {
	return nil
}
func (c *renewableLossTestCache) AccountSlotTTLSeconds() int { return c.ttlSec }
func (c *renewableLossTestCache) RefreshAccountSlot(context.Context, int64, int64, string) (bool, error) {
	c.refreshHits.Add(1)
	if c.errAll.Load() {
		return false, errors.New("redis unavailable")
	}
	if c.failNext.Load() {
		return false, nil
	}
	return true, nil
}

// Verifies R8: regular account slot renewal signals definite ownership loss AND unconfirmed
// TTL deadline expiry via BOTH AcquireResult.SlotCtx and WithAccountSlotLossCanceler.
func TestConcurrencyService_RegularSlotLossSignalsRequestCancellation(t *testing.T) {
	t.Run("definite ownership loss cancels SlotCtx and request canceler", func(t *testing.T) {
		cache := &renewableLossTestCache{ttlSec: 3}
		cache.failNext.Store(true)
		svc := NewConcurrencyService(cache)

		reqCtx, cancelReq := context.WithCancelCause(context.Background())
		defer cancelReq(nil)
		ctx := WithAccountSlotLossCanceler(reqCtx, cancelReq)

		res, err := svc.AcquireAccountSlot(ctx, 26, 2)
		require.NoError(t, err)
		require.True(t, res.Acquired)
		defer res.ReleaseFunc()

		select {
		case <-res.SlotCtx.Done():
			require.ErrorIs(t, context.Cause(res.SlotCtx), ErrAccountSlotLost)
		case <-time.After(3 * time.Second):
			t.Fatal("expected SlotCtx to cancel on definite ownership loss")
		}
		require.ErrorIs(t, context.Cause(reqCtx), ErrAccountSlotLost)
	})

	t.Run("repeated Redis errors cancel SlotCtx at safeTTL deadline", func(t *testing.T) {
		cache := &renewableLossTestCache{ttlSec: 3} // safeTTL = 1s
		cache.errAll.Store(true)
		svc := NewConcurrencyService(cache)

		reqCtx, cancelReq := context.WithCancelCause(context.Background())
		defer cancelReq(nil)
		ctx := WithAccountSlotLossCanceler(reqCtx, cancelReq)

		res, err := svc.AcquireAccountSlot(ctx, 26, 2)
		require.NoError(t, err)
		require.True(t, res.Acquired)
		defer res.ReleaseFunc()

		select {
		case <-res.SlotCtx.Done():
			require.ErrorIs(t, context.Cause(res.SlotCtx), ErrAccountSlotLost)
		case <-time.After(3 * time.Second):
			t.Fatal("expected SlotCtx to cancel once safeTTL elapsed under repeated Redis errors")
		}
		require.ErrorIs(t, context.Cause(reqCtx), ErrAccountSlotLost)
	})
}
