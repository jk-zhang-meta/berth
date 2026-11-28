package service

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	coderws "github.com/coder/websocket"
	"github.com/jk-zhang-meta/berth/internal/config"
	pkghttputil "github.com/jk-zhang-meta/berth/internal/pkg/httputil"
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
	origStoreRetry := liveObserverStoreRetryInterval
	origDialRetry := liveObserverRetryInterval
	liveLeaseRefreshInterval = 25 * time.Millisecond
	liveObserverStoreRetryInterval = 20 * time.Millisecond
	liveObserverRetryInterval = 25 * time.Millisecond
	defer func() {
		liveLeaseRefreshInterval = origRefresh
		liveObserverStoreRetryInterval = origStoreRetry
		liveObserverRetryInterval = origDialRetry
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

	attestationCipher := newLiveAttestationCipher(&config.Config{
		JWT: config.JWTConfig{Secret: "live-shadow-parent-test-secret"},
	})
	var dialAttempts atomic.Int32
	svc := &OpenAIGatewayService{
		cache:                 store,
		concurrencyService:    concSvc,
		liveAttestationCipher: attestationCipher,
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
		// Always fail sideband dial to simulate repeated sideband outages while media continues!
		openaiWSPassthroughDialer: liveTestDialerFunc(func(context.Context, string, http.Header, string) (openAIWSClientConn, int, http.Header, error) {
			dialAttempts.Add(1)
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

	attCT, err := attestationCipher.Encrypt(`{"v":1,"s":0,"t":"v1.sideband"}`)
	require.NoError(t, err)
	rec := &LiveCallRecord{
		CallID:                "call-shadow-outage",
		CallHash:              hashLiveCallID("call-shadow-outage"),
		AccountID:             child1ID,
		ParentAccountID:       parentID,
		UserID:                1,
		APIKeyID:              10,
		LeaseID:               "lease-1",
		AttestationCiphertext: attCT,
		CreatedAt:             time.Now(),
		ExpiresAt:             time.Now().Add(220 * time.Millisecond),
		Controller:            LiveControllerPending,
	}
	require.NoError(t, store.SaveLiveCall(context.Background(), rec, time.Minute))

	// Run real observeLiveCall through MULTIPLE repeated sideband dial failures: media-scoped
	// lease keeper MUST keep refreshing the child+parent Live lease across retries, then
	// finalize and release BOTH child & parent cleanly at ExpiresAt!
	svc.observeLiveCall(rec)

	require.GreaterOrEqual(t, dialAttempts.Load(), int32(3), "observer must traverse multiple dial retries during outage")
	require.GreaterOrEqual(t, cache.refreshes.Load(), int32(3), "parent+child Live lease must keep refreshing across repeated dial failures")
	require.Equal(t, int32(1), cache.releases.Load(), "finalize must release child+parent Live lease once")
	require.Empty(t, cache.parentLive[parentID])
	require.Empty(t, cache.childLive[child1ID])

	// Also verify finalizeLiveCallAfterExpiry (used on initial claimErr or 5 store errors)
	// keeps renewing the child+parent lease through the store outage until ExpiresAt!
	acquired2, err := cache.AcquireLiveLeaseWithParent(context.Background(), child1ID, 2, parentID, 1, 1, 5, 10, "lease-claim-err", true)
	require.NoError(t, err)
	require.True(t, acquired2)
	storeErr := &liveTestStore{claimErr: errors.New("redis transient")}
	rec2 := &LiveCallRecord{
		CallID:          "call-claim-err",
		CallHash:        hashLiveCallID("call-claim-err"),
		AccountID:       child1ID,
		ParentAccountID: parentID,
		UserID:          1,
		APIKeyID:        10,
		LeaseID:         "lease-claim-err",
		CreatedAt:       time.Now(),
		ExpiresAt:       time.Now().Add(120 * time.Millisecond),
		Controller:      LiveControllerPending,
	}
	require.NoError(t, storeErr.SaveLiveCall(context.Background(), rec2, time.Minute))
	svcStoreErr := &OpenAIGatewayService{cache: storeErr, concurrencyService: concSvc}
	refBefore := cache.refreshes.Load()
	svcStoreErr.observeLiveCall(rec2)
	require.GreaterOrEqual(t, cache.refreshes.Load()-refBefore, int32(2), "finalizeLiveCallAfterExpiry must continue refreshing Live lease until ExpiresAt")
	require.Empty(t, cache.parentLive[parentID])

	// Verify connected sideband observer sends upstream {"type":"session.close"} on lease loss!
	conn := newLiveTestFrameConn()
	connCtx, cancelConn := context.WithCancelCause(context.Background())
	cancelConn(ErrLiveUnavailable)
	runErr := svc.runLiveObserverConnection(connCtx, &LiveCallRecord{
		CallID:    "call-conn-loss",
		CallHash:  hashLiveCallID("call-conn-loss"),
		ExpiresAt: time.Now().Add(time.Minute),
	}, conn)
	require.ErrorIs(t, runErr, ErrLiveUnavailable)
	require.ErrorIs(t, runErr, errLiveProviderClosed)
	select {
	case frame := <-conn.writes:
		require.JSONEq(t, `{"type":"session.close"}`, string(frame.payload))
	default:
		t.Fatal("expected connected observer to send upstream session.close on lease loss")
	}

	// Verify runLiveController does NOT terminate on transient Redis refresh errors, AND
	// if session.close WriteFrame fails, returns errLiveCloseUnconfirmed instead of claiming closed!
	transientCache := &liveRefreshErrorTestCache{errOnce: errors.New("redis blip")}
	transientSvc := &OpenAIGatewayService{
		concurrencyService: NewConcurrencyService(transientCache),
	}
	ctrlConn := newLiveTestFrameConn()
	ctrlErrCh := make(chan error, 1)
	ctrlDone := make(chan error, 1)
	go func() {
		ctrlDone <- transientSvc.runLiveController(context.Background(), &LiveCallRecord{
			CallID:          "call-transient",
			CallHash:        hashLiveCallID("call-transient"),
			AccountID:       child1ID,
			ParentAccountID: 0,
			LeaseID:         "lease-transient",
			CreatedAt:       time.Now(),
			ExpiresAt:       time.Now().Add(200 * time.Millisecond),
		}, ctrlConn, ctrlErrCh)
	}()
	time.Sleep(60 * time.Millisecond)
	select {
	case err := <-ctrlDone:
		t.Fatalf("transient Redis refresh error must NOT terminate active Live controller, got: %v", err)
	default:
	}
	ctrlErrCh <- ErrLiveCallNotFound
	require.ErrorIs(t, <-ctrlDone, ErrLiveCallNotFound)
	require.GreaterOrEqual(t, transientCache.calls.Load(), int32(2), "controller must retry refresh after transient Redis error")

	// Verify failed session.close WriteFrame before provider hard expiry returns errLiveCloseUnconfirmed!
	failingConn := &liveFailingWriteFrameConn{writeErr: errors.New("broken pipe")}
	failCtx, cancelFail := context.WithCancelCause(context.Background())
	cancelFail(ErrLiveUnavailable)
	failErr := svc.runLiveObserverConnection(failCtx, &LiveCallRecord{
		CallID:    "call-fail-close",
		CallHash:  hashLiveCallID("call-fail-close"),
		ExpiresAt: time.Now().Add(time.Minute),
	}, failingConn)
	require.ErrorIs(t, failErr, errLiveCloseUnconfirmed)
	require.NotErrorIs(t, failErr, errLiveProviderClosed)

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

type liveRefreshErrorTestCache struct {
	liveTestConcurrencyCache
	errOnce error
	calls   atomic.Int32
}

func (c *liveRefreshErrorTestCache) RefreshLiveLease(_ context.Context, _, _, _ int64, _ string) (bool, error) {
	if c.calls.Add(1) == 1 && c.errOnce != nil {
		return false, c.errOnce
	}
	return true, nil
}

type liveFailingWriteFrameConn struct {
	writeErr error
}

func (c *liveFailingWriteFrameConn) ReadFrame(ctx context.Context) (coderws.MessageType, []byte, error) {
	<-ctx.Done()
	return 0, nil, ctx.Err()
}

func (c *liveFailingWriteFrameConn) WriteFrame(_ context.Context, _ coderws.MessageType, _ []byte) error {
	return c.writeErr
}

func (c *liveFailingWriteFrameConn) Close() error { return nil }

type renewableLossTestCache struct {
	ConcurrencyCache
	ttlSec      int
	failNext    atomic.Bool
	errAll      atomic.Bool
	refreshHits atomic.Int32
	blockCh     chan struct{}
	enteredCh   chan struct{}
	enteredOnce sync.Once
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
	if c.enteredCh != nil {
		c.enteredOnce.Do(func() { close(c.enteredCh) })
	}
	if c.blockCh != nil {
		<-c.blockCh
	}
	if c.errAll.Load() {
		return false, errors.New("redis unavailable")
	}
	if c.failNext.Load() {
		return false, nil
	}
	return true, nil
}

// Verifies R9:
// 1. Definite ownership loss triggers refresh and cancels BOTH SlotCtx and request canceler BEFORE safeTTL.
// 2. An independent safeTTL watchdog fires EVEN WHILE RefreshAccountSlot is blocked indefinitely on I/O.
// 3. ErrAccountSlotLost immediately aborts a real upstream HTTP request waiting on response headers,
//    bypassing the 180-second billing drain window!
func TestConcurrencyService_RegularSlotLossSignalsRequestCancellation(t *testing.T) {
	origTiming := accountSlotRenewTimingOverride
	accountSlotRenewTimingOverride = func(int) (time.Duration, time.Duration) {
		return 35 * time.Millisecond, 180 * time.Millisecond
	}
	defer func() { accountSlotRenewTimingOverride = origTiming }()

	t.Run("definite ownership loss cancels before safeTTL after refresh runs", func(t *testing.T) {
		cache := &renewableLossTestCache{ttlSec: 30}
		cache.failNext.Store(true)
		svc := NewConcurrencyService(cache)

		reqCtx, cancelReq := context.WithCancelCause(context.Background())
		defer cancelReq(nil)
		ctx := WithAccountSlotLossCanceler(reqCtx, cancelReq)

		start := time.Now()
		res, err := svc.AcquireAccountSlot(ctx, 26, 2)
		require.NoError(t, err)
		require.True(t, res.Acquired)
		defer res.ReleaseFunc()

		select {
		case <-res.SlotCtx.Done():
			require.ErrorIs(t, context.Cause(res.SlotCtx), ErrAccountSlotLost)
		case <-time.After(time.Second):
			t.Fatal("expected SlotCtx to cancel on definite ownership loss")
		}
		require.GreaterOrEqual(t, cache.refreshHits.Load(), int32(1), "cancellation must be driven by RefreshAccountSlot observing !owned")
		require.Less(t, time.Since(start), 150*time.Millisecond, "definite loss must cancel before safeTTL")
		require.ErrorIs(t, context.Cause(reqCtx), ErrAccountSlotLost)
	})

	t.Run("blocked RefreshAccountSlot still enforces safeTTL independently", func(t *testing.T) {
		unblock := make(chan struct{})
		entered := make(chan struct{})
		defer close(unblock)

		cache := &renewableLossTestCache{
			ttlSec:    30,
			blockCh:   unblock,
			enteredCh: entered,
		}
		svc := NewConcurrencyService(cache)

		reqCtx, cancelReq := context.WithCancelCause(context.Background())
		defer cancelReq(nil)
		ctx := WithAccountSlotLossCanceler(reqCtx, cancelReq)

		res, err := svc.AcquireAccountSlot(ctx, 26, 2)
		require.NoError(t, err)
		require.True(t, res.Acquired)
		defer res.ReleaseFunc()

		// Confirm RefreshAccountSlot has entered and is currently blocked!
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatal("expected RefreshAccountSlot to be invoked")
		}

		// Independent watchdog MUST cancel BOTH SlotCtx and reqCtx BEFORE unblock is closed!
		// Await BOTH Done channels under one deadline so valid scheduling between cancelSlot
		// and reqLossCancel can never flake the assertion.
		deadline := time.After(time.Second)
		select {
		case <-res.SlotCtx.Done():
			require.ErrorIs(t, context.Cause(res.SlotCtx), ErrAccountSlotLost)
		case <-deadline:
			t.Fatal("expected safeTTL watchdog to cancel SlotCtx while RefreshAccountSlot is blocked")
		}
		select {
		case <-reqCtx.Done():
			require.ErrorIs(t, context.Cause(reqCtx), ErrAccountSlotLost)
		case <-deadline:
			t.Fatal("expected safeTTL watchdog to cancel reqCtx while RefreshAccountSlot is blocked")
		}
		require.Equal(t, int32(1), cache.refreshHits.Load())
	})

	t.Run("post-acquisition validation consuming full safeTTL fails closed synchronously", func(t *testing.T) {
		cache := &renewableLossTestCache{ttlSec: 30}
		svc := NewConcurrencyService(cache)
		svc.SetAccountCapValidator(func(_ context.Context, _ int64) (AccountCapSnapshot, error) {
			// Exceed the 200ms test safeTTL so deadline is already expired before watchdog setup.
			time.Sleep(240 * time.Millisecond)
			return AccountCapSnapshot{Active: true, MaxConcurrency: 2}, nil
		})
		res, err := svc.AcquireAccountSlot(context.Background(), 26, 2)
		require.NoError(t, err)
		require.False(t, res.Acquired, "must NOT publish Acquired=true when safeTTL already elapsed during validation")
	})

	t.Run("ErrAccountSlotLost aborts real upstream HTTP request waiting on headers immediately", func(t *testing.T) {
		headersHeld := make(chan struct{})
		releaseSrv := make(chan struct{})
		defer close(releaseSrv)

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(headersHeld)
			select {
			case <-r.Context().Done():
			case <-releaseSrv:
			}
		}))
		defer srv.Close()

		reqCtx, cancelReq := context.WithCancelCause(context.Background())
		defer cancelReq(nil)
		detached := pkghttputil.DetachUpstreamContext(reqCtx, 180*time.Second)
		attemptCtx, attemptCancel := pkghttputil.NewUpstreamAttemptContext(detached, 180*time.Second)
		defer attemptCancel()

		httpReq, err := http.NewRequestWithContext(attemptCtx, http.MethodPost, srv.URL, nil)
		require.NoError(t, err)

		doErrCh := make(chan error, 1)
		go func() {
			resp, doErr := srv.Client().Do(httpReq)
			if resp != nil && resp.Body != nil {
				_ = resp.Body.Close()
			}
			doErrCh <- doErr
		}()

		select {
		case <-headersHeld:
		case <-time.After(2 * time.Second):
			t.Fatal("upstream server did not receive request")
		}

		cancelStart := time.Now()
		cancelReq(ErrAccountSlotLost)

		select {
		case doErr := <-doErrCh:
			require.Error(t, doErr)
			require.Less(t, time.Since(cancelStart), 500*time.Millisecond, "slot loss must abort real upstream HTTP transport immediately rather than waiting 180s drain")
		case <-time.After(2 * time.Second):
			t.Fatal("real upstream HTTP transport did not abort promptly on ErrAccountSlotLost")
		}
	})
}
