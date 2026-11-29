package service

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	coderws "github.com/coder/websocket"
	"github.com/jk-zhang-meta/berth/internal/config"
	pkghttputil "github.com/jk-zhang-meta/berth/internal/pkg/httputil"
	"github.com/jk-zhang-meta/berth/internal/pkg/tlsfingerprint"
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

func (c *shadowLiveTestCache) AcquireAccountSlot(context.Context, int64, int, string) (bool, error) {
	return true, nil
}
func (c *shadowLiveTestCache) ReleaseAccountSlot(context.Context, int64, string) error {
	return nil
}
func (c *shadowLiveTestCache) AcquireAccountSlotWithParent(context.Context, int64, int, int64, int, string) (bool, error) {
	return true, nil
}
func (c *shadowLiveTestCache) ReleaseAccountSlotWithParent(context.Context, int64, int64, string) error {
	return nil
}
func (c *shadowLiveTestCache) GetAccountsLoadBatch(context.Context, []AccountWithConcurrency) (map[int64]*AccountLoadInfo, error) {
	return map[int64]*AccountLoadInfo{}, nil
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
	origAckTimeout := liveCloseAckTimeout
	liveLeaseRefreshInterval = 25 * time.Millisecond
	liveObserverStoreRetryInterval = 20 * time.Millisecond
	liveObserverRetryInterval = 25 * time.Millisecond
	liveCloseAckTimeout = 60 * time.Millisecond
	defer func() {
		liveLeaseRefreshInterval = origRefresh
		liveObserverStoreRetryInterval = origStoreRetry
		liveObserverRetryInterval = origDialRetry
		liveCloseAckTimeout = origAckTimeout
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

	// Verify connected sideband observer sends upstream {"type":"session.close"} on lease loss:
	// 1) Outbound WriteFrame WITHOUT provider acknowledgment MUST return errLiveCloseUnconfirmed
	//    (never immediately releasing capacity without provider confirmation!).
	connNoAck := newLiveTestFrameConn()
	connCtxNoAck, cancelConnNoAck := context.WithCancelCause(context.Background())
	cancelConnNoAck(ErrLiveUnavailable)
	runErrNoAck := svc.runLiveObserverConnection(connCtxNoAck, &LiveCallRecord{
		CallID:    "call-conn-loss-no-ack",
		CallHash:  hashLiveCallID("call-conn-loss-no-ack"),
		ExpiresAt: time.Now().Add(time.Minute),
	}, connNoAck)
	require.ErrorIs(t, runErrNoAck, ErrLiveUnavailable)
	require.ErrorIs(t, runErrNoAck, errLiveCloseUnconfirmed)
	require.NotErrorIs(t, runErrNoAck, errLiveProviderClosed)
	select {
	case frame := <-connNoAck.writes:
		require.JSONEq(t, `{"type":"session.close"}`, string(frame.payload))
	default:
		t.Fatal("expected connected observer to send upstream session.close on lease loss")
	}

	// 2) Outbound session.close FOLLOWED BY explicit provider {"type":"session.closed"} ack
	//    returns errLiveProviderClosed!
	connAck := newLiveTestFrameConn()
	go func() {
		frame := <-connAck.writes
		if string(frame.payload) == `{"type":"session.close"}` {
			connAck.reads <- liveTestFrame{messageType: coderws.MessageText, payload: []byte(`{"type":"session.closed"}`)}
		}
	}()
	connCtxAck, cancelConnAck := context.WithCancelCause(context.Background())
	cancelConnAck(ErrLiveUnavailable)
	runErrAck := svc.runLiveObserverConnection(connCtxAck, &LiveCallRecord{
		CallID:    "call-conn-loss-ack",
		CallHash:  hashLiveCallID("call-conn-loss-ack"),
		ExpiresAt: time.Now().Add(time.Minute),
	}, connAck)
	require.ErrorIs(t, runErrAck, ErrLiveUnavailable)
	require.ErrorIs(t, runErrAck, errLiveProviderClosed)

	// 3) Verify dialLiveSideband wraps HTTP 404 as ErrLiveCallNotFound so tryConfirmLiveProviderClose
	//    confirms already-ended calls on real HTTP 404 handshakes!
	testCipher := newLiveAttestationCipher(&config.Config{JWT: config.JWTConfig{Secret: "test-live-secret"}})
	attCiphertext, err := testCipher.Encrypt("test-attestation-token")
	require.NoError(t, err)
	svc404 := &OpenAIGatewayService{
		liveAttestationCipher: testCipher,
		accountRepo: &liveTestAccountRepo{account: &Account{
			ID:       child1ID,
			Platform: PlatformOpenAI,
			Type:     AccountTypeOAuth,
			Credentials: map[string]any{
				"access_token": "tok-test",
			},
			Extra: map[string]any{
				"chatgpt_account_id": "acct-test-404",
			},
		}},
		openaiWSPassthroughDialer: liveTestDialerFunc(func(_ context.Context, _ string, _ http.Header, _ string) (openAIWSClientConn, int, http.Header, error) {
			return nil, http.StatusNotFound, nil, errors.New("404 not found")
		}),
	}
	require.True(t, svc404.tryConfirmLiveProviderClose(&LiveCallRecord{
		CallID:                "call-already-404",
		CallHash:              hashLiveCallID("call-already-404"),
		AccountID:             child1ID,
		AttestationCiphertext: attCiphertext,
	}), "HTTP 404 on sideband dial must satisfy ErrLiveCallNotFound confirmation")

	// 4) Verify confirmLiveCloseAndFinalizeWithHandoff(releaseDirectlyIfUnstored=true) keeps
	//    Live lease renewed until providerHardExpiry (when SaveLiveCall failed after upstream creation)
	//    and then releases capacity directly without depending on an unstored Redis mapping!
	//    Also verify liveProviderHardExpiry extends a shorter configured local limit to 60m!
	shortCfgSvc := &OpenAIGatewayService{
		cfg: &config.Config{Gateway: config.GatewayConfig{Live: config.GatewayLiveConfig{MaxSessionDurationSeconds: 300}}},
	}
	t0 := time.Now()
	hardExp := shortCfgSvc.liveProviderHardExpiry(&LiveCallRecord{
		CreatedAt: t0,
		ExpiresAt: t0.Add(5 * time.Minute),
	})
	require.Equal(t, t0.Add(liveProviderMaxSessionDuration), hardExp, "liveProviderHardExpiry must enforce full 60m provider lifetime when local max duration is shorter")

	unstoredLeaseID := "lease-unstored-save-err"
	okUnstored, err := cache.AcquireLiveLeaseWithParent(context.Background(), child1ID, 2, parentID, 1, 1, 5, 10, unstoredLeaseID, true)
	require.NoError(t, err)
	require.True(t, okUnstored)
	refBeforeUnstored := cache.refreshes.Load()
	var slowDialCalls atomic.Int32
	svcUnstored := &OpenAIGatewayService{
		cache:                 store, // mapping NOT saved in store
		concurrencyService:    concSvc,
		liveAttestationCipher: testCipher,
		accountRepo: &liveTestAccountRepo{account: &Account{
			ID:       child1ID,
			Platform: PlatformOpenAI,
			Type:     AccountTypeOAuth,
			Credentials: map[string]any{
				"access_token": "tok-slow-dial",
			},
			Extra: map[string]any{
				"chatgpt_account_id": "acct-slow-dial",
			},
		}},
		// Block EVERY synchronous sideband redial for >3x liveLeaseRefreshInterval (90ms vs 25ms)
		// to prove confirmLiveCloseAndFinalizeWithHandoff renews leases on an INDEPENDENT goroutine!
		openaiWSPassthroughDialer: liveTestDialerFunc(func(_ context.Context, _ string, _ http.Header, _ string) (openAIWSClientConn, int, http.Header, error) {
			slowDialCalls.Add(1)
			time.Sleep(90 * time.Millisecond)
			return nil, http.StatusServiceUnavailable, nil, errors.New("slow redial timeout")
		}),
	}
	unstoredRec := &LiveCallRecord{
		CallID:                "call-save-failed",
		CallHash:              hashLiveCallID("call-save-failed"),
		AccountID:             child1ID,
		ParentAccountID:       parentID,
		UserID:                1,
		APIKeyID:              10,
		LeaseID:               unstoredLeaseID,
		AttestationCiphertext: attCiphertext,
		CreatedAt:             time.Now(),
		ExpiresAt:             time.Now().Add(200 * time.Millisecond),
	}
	svcUnstored.confirmLiveCloseAndFinalizeWithHandoff(unstoredRec, nil, true)
	require.GreaterOrEqual(t, slowDialCalls.Load(), int32(2), "slow redial path must actually execute")
	require.GreaterOrEqual(t, cache.refreshes.Load()-refBeforeUnstored, int32(5), "independent lease keeper must keep renewing continuously EVEN while synchronous sideband redials block >3x refresh interval")
	require.Empty(t, cache.parentLive[parentID], "failed SaveLiveCall must release parent lease directly after provider hard expiry")

	// 5) Verify Proxy disconnect with FAILED ReleaseLiveController retains continuous lease renewal
	//    instead of handing off to observeLiveCall (which would fail ClaimLiveController on `proxy`
	//    and exit!), then recovers cleanly once ReleaseLiveController succeeds or hard expiry elapses!
	proxyRelLease := "lease-proxy-rel-err"
	okProxyRel, err := cache.AcquireLiveLeaseWithParent(context.Background(), child1ID, 2, parentID, 1, 1, 5, 10, proxyRelLease, true)
	require.NoError(t, err)
	require.True(t, okProxyRel)
	proxyRelStore := &liveTestStore{releaseErr: errors.New("redis release failed")}
	proxyOwner := "proxy-owner-stuck"
	proxyRec := &LiveCallRecord{
		CallID:                "call-proxy-rel-err",
		CallHash:              hashLiveCallID("call-proxy-rel-err"),
		AccountID:             child1ID,
		ParentAccountID:       parentID,
		UserID:                1,
		APIKeyID:              10,
		LeaseID:               proxyRelLease,
		AttestationCiphertext: attCiphertext,
		CreatedAt:             time.Now(),
		ExpiresAt:             time.Now().Add(180 * time.Millisecond),
		Controller:            LiveControllerProxy,
		ControllerOwner:       proxyOwner,
	}
	require.NoError(t, proxyRelStore.SaveLiveCall(context.Background(), proxyRec, time.Minute))
	svcProxyRel := &OpenAIGatewayService{
		cache:              proxyRelStore,
		concurrencyService: concSvc,
	}
	refBeforeProxyRel := cache.refreshes.Load()
	stopProxyHandoff, _, _ := svcProxyRel.startLiveLeaseKeepAlive(proxyRec)
	svcProxyRel.handoffFromProxyWithKeepAlive(proxyRelStore, proxyRec, proxyOwner, errors.New("client disconnect"), stopProxyHandoff)
	require.Eventually(t, func() bool {
		cache.mu.Lock()
		defer cache.mu.Unlock()
		return len(cache.parentLive[parentID]) == 0
	}, 2*time.Second, 15*time.Millisecond, "failed proxy ReleaseLiveController must wait until expiry and release parent lease")
	require.GreaterOrEqual(t, cache.refreshes.Load()-refBeforeProxyRel, int32(4), "failed proxy ReleaseLiveController must keep refreshing Live lease continuously rather than exiting on unclaimed observer")

	// 6) Verify 2xx Live creation response whose body read/size fails STILL captures Location CallID
	//    into *liveCreatedBodyError and does NOT fail over to another account!
	errBodyUpstream := &liveCustomHTTPUpstream{
		resp: &http.Response{
			StatusCode: http.StatusCreated,
			Header: http.Header{
				"Location": {"/backend-api/codex/call_orphan_body_err"},
			},
			Body: io.NopCloser(&failingTestReader{err: errors.New("truncated SDP stream")}),
		},
	}
	svcBodyErr := &OpenAIGatewayService{
		cfg:          &config.Config{},
		httpUpstream: errBodyUpstream,
	}
	acctBodyErr := &Account{
		ID:       child1ID,
		Platform: PlatformOpenAI,
		Type:     AccountTypeOAuth,
		Credentials: map[string]any{
			"access_token":       "tok-body-err",
			"chatgpt_account_id": "acct-body-err",
		},
	}
	_, createBodyErr := svcBodyErr.createUpstreamLiveCall(context.Background(), acctBodyErr, &LiveCallRequest{
		SDP:     "v=0\r\n",
		Session: []byte(`{"model":"gpt-live"}`),
	}, "att")
	var capturedBodyErr *liveCreatedBodyError
	require.ErrorAs(t, createBodyErr, &capturedBodyErr, "2xx body read failure with valid Location must capture CallID in *liveCreatedBodyError")
	require.Equal(t, "call_orphan_body_err", capturedBodyErr.callID)
	require.False(t, svcBodyErr.shouldFailoverLiveCreateError(acctBodyErr, createBodyErr), "captured 2xx allocation must NOT fail over to another account")

	// 7) Verify ProxyLiveSideband with ambiguous ClaimLiveController error (Redis committed
	//    controller=proxy then dropped the reply!) STILL keeps renewing the Live lease and
	//    recovers/releases cleanly instead of returning early without a keeper!
	ambigLease := "lease-ambig-claim-commit"
	okAmbig, err := cache.AcquireLiveLeaseWithParent(context.Background(), child1ID, 2, parentID, 1, 1, 5, 10, ambigLease, true)
	require.NoError(t, err)
	require.True(t, okAmbig)
	ambigStore := &liveTestStore{
		claimCommitThenErr: errors.New("redis reply lost after commit"),
		releaseErr:         errors.New("redis still degraded"),
	}
	ambigRec := &LiveCallRecord{
		CallID:                "call-ambig-claim",
		CallHash:              hashLiveCallID("call-ambig-claim"),
		AccountID:             child1ID,
		ParentAccountID:       parentID,
		UserID:                1,
		APIKeyID:              10,
		LeaseID:               ambigLease,
		AttestationCiphertext: attCiphertext,
		CreatedAt:             time.Now(),
		ExpiresAt:             time.Now().Add(180 * time.Millisecond),
		Controller:            LiveControllerObserver,
		ControllerOwner:       "obs-prev",
	}
	require.NoError(t, ambigStore.SaveLiveCall(context.Background(), ambigRec, time.Minute))
	svcAmbig := &OpenAIGatewayService{
		cache:              ambigStore,
		concurrencyService: concSvc,
	}
	refBeforeAmbig := cache.refreshes.Load()
	proxyErr := svcAmbig.ProxyLiveSideband(context.Background(), ambigRec, &coderws.Conn{})
	require.Error(t, proxyErr)
	// Confirm Redis really DID commit proxy ownership despite returning an error!
	ctrlCommitted, ctrlErr := ambigStore.GetLiveController(context.Background(), ambigRec.CallHash)
	require.NoError(t, ctrlErr)
	require.Equal(t, LiveControllerProxy, ctrlCommitted)
	require.Eventually(t, func() bool {
		cache.mu.Lock()
		defer cache.mu.Unlock()
		return len(cache.parentLive[parentID]) == 0
	}, 2*time.Second, 15*time.Millisecond, "ambiguous committed proxy claim must keep renewing through expiry and finalize cleanly")
	require.GreaterOrEqual(t, cache.refreshes.Load()-refBeforeAmbig, int32(4), "ambiguous committed proxy claim must NOT leave established call without a lease keeper")

	// 8) Verify CreateLiveCall refuses to return SDP (and tears down provider allocation)
	//    when the Live lease suffers definite ownership loss during upstream creation!
	lostCreateStore := &liveTestStore{GatewayCache: &schedulerTestGatewayCache{}}
	var closeDialCallID atomic.Value
	lostCreateDialDone := make(chan struct{})
	var closeDialOnce sync.Once
	createAccount := &Account{
		ID:          child1ID,
		Platform:    PlatformOpenAI,
		Type:        AccountTypeOAuth,
		Status:      StatusActive,
		Schedulable: true,
		Concurrency: 2,
		Credentials: map[string]any{
			"access_token":       "tok-create-loss",
			"chatgpt_account_id": "acct-create-loss",
		},
	}
	slowEvictingUpstream := &liveCustomHTTPUpstream{
		fn: func(_ *http.Request) (*http.Response, error) {
			// Evict the active child+parent lease from cache mid-creation so the provisional
			// keepalive goroutine observes definite liveLeaseRefreshLost before 200 returns!
			cache.mu.Lock()
			clear(cache.childLive[child1ID])
			clear(cache.parentLive[parentID])
			cache.mu.Unlock()
			time.Sleep(70 * time.Millisecond)
			return &http.Response{
				StatusCode: http.StatusCreated,
				Header: http.Header{
					"Location": {"/backend-api/codex/call_lost_during_create"},
				},
				Body: io.NopCloser(strings.NewReader("v=0\r\n")),
			}, nil
		},
	}
	createCfg := &config.Config{}
	createCfg.Gateway.Scheduling.LoadBatchEnabled = false
	svcCreateLoss := &OpenAIGatewayService{
		cfg:                   createCfg,
		cache:                 lostCreateStore,
		concurrencyService:    concSvc,
		httpUpstream:          slowEvictingUpstream,
		liveAttestation:       liveAttestationStub{header: `{"v":1,"s":0,"t":"v1.test"}`},
		liveAttestationCipher: attestationCipher,
		accountRepo:           schedulerTestOpenAIAccountRepo{accounts: []Account{*createAccount}},
		openaiWSPassthroughDialer: liveTestDialerFunc(func(_ context.Context, targetURL string, _ http.Header, _ string) (openAIWSClientConn, int, http.Header, error) {
			closeDialCallID.Store(targetURL)
			closeDialOnce.Do(func() { close(lostCreateDialDone) })
			return nil, http.StatusNotFound, nil, errors.New("404 closed")
		}),
	}
	createdLost, errLost := svcCreateLoss.CreateLiveCall(
		context.Background(),
		&LiveCallRequest{SDP: "v=0\r\n", Session: []byte(`{"model":"gpt-live"}`)},
		LiveCallIdentity{UserID: 1, APIKeyID: 10},
		5,
	)
	require.Nil(t, createdLost, "CreateLiveCall MUST NOT return SDP after known lease loss")
	require.ErrorIs(t, errLost, ErrLiveUnavailable)
	_, getLostErr := lostCreateStore.GetLiveCall(context.Background(), hashLiveCallID("call_lost_during_create"))
	require.ErrorIs(t, getLostErr, ErrLiveCallNotFound, "CreateLiveCall MUST NOT publish active mapping after known lease loss")
	select {
	case <-lostCreateDialDone:
		require.Contains(t, closeDialCallID.Load().(string), "call_lost_during_create")
	case <-time.After(2 * time.Second):
		t.Fatal("expected confirmLiveCloseAndFinalizeWithHandoff to close provider allocation after create lease loss")
	}

	// 9) Verify CreateLiveCall refuses to return SDP when lease loss occurs DURING SaveLiveCall,
	//    marks admission `closing` (blocking GetLiveCallForIdentity & ClaimLiveController) WITHOUT
	//    marking `closed`, keeps retrying provider teardown after a failed first close attempt,
	//    and once provider close is confirmed transitions `closing -> closed` (`first=true`) to
	//    explicitly release the Live lease AND write the usage log!
	saveEvictCloseDone := make(chan struct{})
	var saveEvictOnce sync.Once
	var saveEvictDialAttempts atomic.Int32
	var saveEvictDialURL atomic.Value
	saveEvictUsageRepo := &liveTestUsageRepo{}
	saveEvictStore := &liveTestStore{
		GatewayCache: &schedulerTestGatewayCache{},
		onSave: func() {
			cache.mu.Lock()
			clear(cache.childLive[child1ID])
			clear(cache.parentLive[parentID])
			cache.mu.Unlock()
		},
	}
	okCreateUpstream := &liveCustomHTTPUpstream{
		fn: func(_ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusCreated,
				Header: http.Header{
					"Location": {"/backend-api/codex/call_lost_during_save"},
				},
				Body: io.NopCloser(strings.NewReader("v=0\r\n")),
			}, nil
		},
	}
	svcSaveLoss := &OpenAIGatewayService{
		cfg:                   createCfg,
		cache:                 saveEvictStore,
		concurrencyService:    concSvc,
		usageLogRepo:          saveEvictUsageRepo,
		httpUpstream:          okCreateUpstream,
		liveAttestation:       liveAttestationStub{header: `{"v":1,"s":0,"t":"v1.test"}`},
		liveAttestationCipher: attestationCipher,
		accountRepo:           schedulerTestOpenAIAccountRepo{accounts: []Account{*createAccount}},
		openaiWSPassthroughDialer: liveTestDialerFunc(func(_ context.Context, targetURL string, _ http.Header, _ string) (openAIWSClientConn, int, http.Header, error) {
			saveEvictDialURL.Store(targetURL)
			attempt := saveEvictDialAttempts.Add(1)
			if attempt == 1 {
				// First provider-close attempt fails (unconfirmed 500): worker MUST NOT treat
				// admission-closed (`closing`) as finalized and MUST retry provider close!
				return nil, http.StatusInternalServerError, nil, errors.New("500 transient provider error")
			}
			saveEvictOnce.Do(func() { close(saveEvictCloseDone) })
			return nil, http.StatusNotFound, nil, errors.New("404 closed")
		}),
	}
	releasesBeforeSaveLoss := cache.releases.Load()
	createdSaveLost, errSaveLost := svcSaveLoss.CreateLiveCall(
		context.Background(),
		&LiveCallRequest{SDP: "v=0\r\n", Session: []byte(`{"model":"gpt-live"}`)},
		LiveCallIdentity{UserID: 1, APIKeyID: 10},
		5,
	)
	require.Nil(t, createdSaveLost, "CreateLiveCall MUST NOT return SDP after lease loss during SaveLiveCall")
	require.ErrorIs(t, errSaveLost, ErrLiveUnavailable)
	// Admission MUST be blocked immediately even while provider close is still retrying (`closing`).
	_, admitErr := svcSaveLoss.GetLiveCallForIdentity(context.Background(), "call_lost_during_save", LiveCallIdentity{UserID: 1, APIKeyID: 10})
	require.ErrorIs(t, admitErr, ErrLiveCallNotFound, "admission-closed call must not be attachable via GetLiveCallForIdentity")
	claimedWhileClosing, claimCloseErr := saveEvictStore.ClaimLiveController(context.Background(), hashLiveCallID("call_lost_during_save"), LiveControllerProxy, "hijack-owner")
	require.NoError(t, claimCloseErr)
	require.False(t, claimedWhileClosing, "admission-closed call must reject ClaimLiveController")
	select {
	case <-saveEvictCloseDone:
		require.Contains(t, saveEvictDialURL.Load().(string), "call_lost_during_save")
		require.GreaterOrEqual(t, saveEvictDialAttempts.Load(), int32(2), "close worker must retry provider close after unconfirmed first attempt while controller=closing")
	case <-time.After(2 * time.Second):
		t.Fatal("expected provider close retry after failed first attempt during SaveLiveCall loss")
	}
	require.Eventually(t, func() bool {
		rec, err := saveEvictStore.GetLiveCall(context.Background(), hashLiveCallID("call_lost_during_save"))
		if err != nil || rec.Controller != LiveControllerClosed {
			return false
		}
		saveEvictUsageRepo.mu.Lock()
		nLogs := len(saveEvictUsageRepo.logs)
		saveEvictUsageRepo.mu.Unlock()
		return cache.releases.Load() > releasesBeforeSaveLoss && nLogs == 1
	}, 2*time.Second, 15*time.Millisecond, "confirmed close after closing state must transition to closed (first=true), explicitly release lease, and write usage log")

	// 9b) Verify that if the Redis mapping disappears (`ErrLiveCallNotFound`) while the first
	//     provider-close attempt fails (500), confirmLiveCloseAndFinalizeWithHandoff STILL keeps
	//     the Live lease renewed (NOT exiting early on ErrLiveCallNotFound!), retries provider
	//     close until confirmed (404), and explicitly releases the child+parent Live lease!
	okMissingLease, err := cache.AcquireLiveLeaseWithParent(context.Background(), child1ID, 2, parentID, 1, 1, 5, 10, "lease-r17-missing-map", true)
	require.NoError(t, err)
	require.True(t, okMissingLease)
	missingMapStore := &liveTestStore{} // record == nil -> GetLiveController returns ErrLiveCallNotFound!
	var missingMapAttempts atomic.Int32
	missingMapDone := make(chan struct{})
	var missingMapOnce sync.Once
	missingMapRec := &LiveCallRecord{
		CallID:                "call-r17-missing-map",
		CallHash:              hashLiveCallID("call-r17-missing-map"),
		AccountID:             child1ID,
		ParentAccountID:       parentID,
		UserID:                1,
		APIKeyID:              10,
		LeaseID:               "lease-r17-missing-map",
		CreatedAt:             time.Now(),
		ExpiresAt:             time.Now().Add(4 * time.Second),
		Controller:            LiveControllerClosing,
		AttestationCiphertext: attCT,
	}
	svcMissingMap := &OpenAIGatewayService{
		cfg:                   createCfg,
		cache:                 missingMapStore,
		concurrencyService:    concSvc,
		liveAttestationCipher: attestationCipher,
		accountRepo:           schedulerTestOpenAIAccountRepo{accounts: []Account{*createAccount}},
		openaiWSPassthroughDialer: liveTestDialerFunc(func(_ context.Context, _ string, _ http.Header, _ string) (openAIWSClientConn, int, http.Header, error) {
			attempt := missingMapAttempts.Add(1)
			if attempt == 1 {
				return nil, http.StatusInternalServerError, nil, errors.New("500 transient")
			}
			// Verify the exact lease is STILL held in child & parent sets during retry!
			cache.mu.Lock()
			_, childStillHeld := cache.childLive[child1ID]["lease-r17-missing-map"]
			_, parentStillHeld := cache.parentLive[parentID]["lease-r17-missing-map"]
			cache.mu.Unlock()
			if !childStillHeld || !parentStillHeld {
				return nil, http.StatusInternalServerError, nil, errors.New("lease dropped prematurely before retry")
			}
			missingMapOnce.Do(func() { close(missingMapDone) })
			return nil, http.StatusNotFound, nil, errors.New("404 confirmed")
		}),
	}
	go svcMissingMap.confirmLiveCloseAndFinalizeWithHandoff(missingMapRec, nil, false)
	select {
	case <-missingMapDone:
		require.GreaterOrEqual(t, missingMapAttempts.Load(), int32(2))
	case <-time.After(2 * time.Second):
		t.Fatal("confirmLiveCloseAndFinalizeWithHandoff must NOT exit early when Redis mapping disappears before provider close confirmation")
	}
	require.Eventually(t, func() bool {
		cache.mu.Lock()
		defer cache.mu.Unlock()
		_, childHeld := cache.childLive[child1ID]["lease-r17-missing-map"]
		_, parentHeld := cache.parentLive[parentID]["lease-r17-missing-map"]
		return !childHeld && !parentHeld
	}, 2*time.Second, 15*time.Millisecond, "confirmed provider close with missing Redis mapping must still explicitly release child+parent lease")

	// 9c) Verify that if a CONNECTED observer hits Redis `ErrLiveCallNotFound` on
	//     GetLiveController poll while the provider call is still running (session.close
	//     not acknowledged on live sideband AND first recovery close returns 500), the
	//     observer MUST NOT confuse storage ErrLiveCallNotFound with provider 404! It must
	//     keep child+parent leases held through confirmLiveCloseAndFinalizeWithHandoff and
	//     release ONLY after provider confirms 404!
	okObsMissLease, err := cache.AcquireLiveLeaseWithParent(context.Background(), child1ID, 2, parentID, 1, 1, 5, 10, "lease-r18-obs-miss", true)
	require.NoError(t, err)
	require.True(t, okObsMissLease)
	obsMissStore := &liveTestStore{}
	obsMissRec := &LiveCallRecord{
		CallID:                "call-r18-obs-miss",
		CallHash:              hashLiveCallID("call-r18-obs-miss"),
		AccountID:             child1ID,
		ParentAccountID:       parentID,
		UserID:                1,
		APIKeyID:              10,
		LeaseID:               "lease-r18-obs-miss",
		CreatedAt:             time.Now(),
		ExpiresAt:             time.Now().Add(4 * time.Second),
		Controller:            LiveControllerPending,
		AttestationCiphertext: attCT,
	}
	require.NoError(t, obsMissStore.SaveLiveCall(context.Background(), obsMissRec, time.Minute))
	var obsMissDialAttempts atomic.Int32
	obsMissConfirmed := make(chan struct{})
	var obsMissOnce sync.Once
	restoreAck := liveCloseAckTimeout
	liveCloseAckTimeout = 40 * time.Millisecond
	defer func() { liveCloseAckTimeout = restoreAck }()
	svcObsMiss := &OpenAIGatewayService{
		cfg:                   createCfg,
		cache:                 obsMissStore,
		concurrencyService:    concSvc,
		liveAttestationCipher: attestationCipher,
		accountRepo:           schedulerTestOpenAIAccountRepo{accounts: []Account{*createAccount}},
		openaiWSPassthroughDialer: liveTestDialerFunc(func(_ context.Context, _ string, _ http.Header, _ string) (openAIWSClientConn, int, http.Header, error) {
			attempt := obsMissDialAttempts.Add(1)
			if attempt == 1 {
				// First dial: connected observer sideband. Evict Redis mapping right away,
				// then ignore session.close (never sending session.closed) so close is UNCONFIRMED!
				obsMissStore.mu.Lock()
				obsMissStore.record = nil
				obsMissStore.mu.Unlock()
				return newLiveTestFrameConn(), http.StatusSwitchingProtocols, nil, nil
			}
			if attempt == 2 {
				// First provider-close recovery dial: return 500 AND verify BOTH child+parent
				// leases are STILL held (storage ErrLiveCallNotFound did NOT drop them)!
				cache.mu.Lock()
				_, childHeld := cache.childLive[child1ID]["lease-r18-obs-miss"]
				_, parentHeld := cache.parentLive[parentID]["lease-r18-obs-miss"]
				cache.mu.Unlock()
				if !childHeld || !parentHeld {
					return nil, http.StatusInternalServerError, nil, errors.New("observer dropped leases on Redis ErrLiveCallNotFound")
				}
				return nil, http.StatusInternalServerError, nil, errors.New("500 transient")
			}
			cache.mu.Lock()
			_, childHeld := cache.childLive[child1ID]["lease-r18-obs-miss"]
			_, parentHeld := cache.parentLive[parentID]["lease-r18-obs-miss"]
			cache.mu.Unlock()
			if !childHeld || !parentHeld {
				return nil, http.StatusInternalServerError, nil, errors.New("leases dropped before 404 confirmation")
			}
			obsMissOnce.Do(func() { close(obsMissConfirmed) })
			return nil, http.StatusNotFound, nil, errors.New("404 confirmed")
		}),
	}
	go svcObsMiss.observeLiveCall(obsMissRec)
	select {
	case <-obsMissConfirmed:
		require.GreaterOrEqual(t, obsMissDialAttempts.Load(), int32(3))
	case <-time.After(3 * time.Second):
		t.Fatal("connected observer must keep leases alive on Redis ErrLiveCallNotFound and retry provider close until confirmed")
	}
	require.Eventually(t, func() bool {
		cache.mu.Lock()
		defer cache.mu.Unlock()
		_, childHeld := cache.childLive[child1ID]["lease-r18-obs-miss"]
		_, parentHeld := cache.parentLive[parentID]["lease-r18-obs-miss"]
		return !childHeld && !parentHeld
	}, 2*time.Second, 15*time.Millisecond, "observer recovery must release child+parent leases once provider confirms 404")

	// 9d) Verify: (i) waitForLiveObserverRetryOutcome returns (retry=false, needsRecovery=true)
	//     directly on ErrLiveCallNotFound without a second Redis lookup; and (ii) a refused
	//     observer claim followed by a Redis GetLiveController error keeps renewing via
	//     finalizeLiveCallAfterExpiryWithHandoff (NEVER silently dropping the incoming keeper!).
	retryMiss, needsRecMiss := (&OpenAIGatewayService{cache: &liveTestStore{}}).waitForLiveObserverRetryOutcome(context.Background(), obsMissRec)
	require.False(t, retryMiss)
	require.True(t, needsRecMiss, "ErrLiveCallNotFound on retry lookup must directly signal recovery without a second Redis lookup")

	okRefusedLease, err := cache.AcquireLiveLeaseWithParent(context.Background(), child1ID, 2, parentID, 1, 1, 5, 10, "lease-r19-refused-err", true)
	require.NoError(t, err)
	require.True(t, okRefusedLease)
	refusedErrStore := &liveTestStore{
		// record == nil -> ClaimLiveController returns (false, nil); GetLiveController returns Redis error!
		getControllerErr: errors.New("redis: i/o timeout"),
	}
	refusedErrRec := &LiveCallRecord{
		CallID:                "call-r19-refused-err",
		CallHash:              hashLiveCallID("call-r19-refused-err"),
		AccountID:             child1ID,
		ParentAccountID:       parentID,
		UserID:                1,
		APIKeyID:              10,
		LeaseID:               "lease-r19-refused-err",
		CreatedAt:             time.Now(),
		ExpiresAt:             time.Now().Add(180 * time.Millisecond),
		Controller:            LiveControllerPending,
		AttestationCiphertext: attCT,
	}
	refusedCloseDone := make(chan struct{})
	var refusedOnce sync.Once
	svcRefusedErr := &OpenAIGatewayService{
		cfg:                   createCfg,
		cache:                 refusedErrStore,
		concurrencyService:    concSvc,
		liveAttestationCipher: attestationCipher,
		accountRepo:           schedulerTestOpenAIAccountRepo{accounts: []Account{*createAccount}},
		openaiWSPassthroughDialer: liveTestDialerFunc(func(_ context.Context, _ string, _ http.Header, _ string) (openAIWSClientConn, int, http.Header, error) {
			cache.mu.Lock()
			_, childHeld := cache.childLive[child1ID]["lease-r19-refused-err"]
			_, parentHeld := cache.parentLive[parentID]["lease-r19-refused-err"]
			cache.mu.Unlock()
			if !childHeld || !parentHeld {
				return nil, http.StatusInternalServerError, nil, errors.New("lease dropped on refused claim + GetLiveController error")
			}
			refusedOnce.Do(func() { close(refusedCloseDone) })
			return nil, http.StatusNotFound, nil, errors.New("404 confirmed")
		}),
	}
	refusedRefreshesBefore := cache.refreshes.Load()
	stopIncoming, _, _ := svcRefusedErr.startLiveLeaseKeepAlive(refusedErrRec)
	go svcRefusedErr.observeLiveCallWithHandoff(refusedErrRec, stopIncoming)
	select {
	case <-refusedCloseDone:
		require.Greater(t, cache.refreshes.Load(), refusedRefreshesBefore, "refused claim + Redis error must keep renewing via finalizeLiveCallAfterExpiryWithHandoff")
	case <-time.After(3 * time.Second):
		t.Fatal("refused observer claim followed by GetLiveController error must hand off to finalizeLiveCallAfterExpiryWithHandoff instead of exiting silently")
	}
	require.Eventually(t, func() bool {
		cache.mu.Lock()
		defer cache.mu.Unlock()
		_, childHeld := cache.childLive[child1ID]["lease-r19-refused-err"]
		_, parentHeld := cache.parentLive[parentID]["lease-r19-refused-err"]
		return !childHeld && !parentHeld
	}, 2*time.Second, 15*time.Millisecond)

	// 10) Verify ProxyLiveSideband renews the Live lease DURING a slow ClaimLiveController RPC
	//     AND repeated ambiguous claim errors coalesce onto ONE bounded recovery worker per callHash!
	okClaimLease, err := cache.AcquireLiveLeaseWithParent(context.Background(), child1ID, 2, parentID, 1, 1, 5, 10, "lease-r14-claim", true)
	require.NoError(t, err)
	require.True(t, okClaimLease)
	var duringClaimRefreshes atomic.Int32
	refAtClaimStart := cache.refreshes.Load()
	r14ClaimStore := &liveTestStore{
		claimErr:   errors.New("redis write error"),
		releaseErr: errors.New("redis release still down"),
		onClaim: func() {
			time.Sleep(85 * time.Millisecond)
			duringClaimRefreshes.Store(cache.refreshes.Load() - refAtClaimStart)
		},
	}
	r14ClaimRec := &LiveCallRecord{
		CallID:          "call-r14-bounded-claim",
		CallHash:        hashLiveCallID("call-r14-bounded-claim"),
		AccountID:       child1ID,
		ParentAccountID: parentID,
		UserID:          1,
		APIKeyID:        10,
		LeaseID:         "lease-r14-claim",
		CreatedAt:       time.Now(),
		ExpiresAt:       time.Now().Add(4 * time.Second),
		Controller:      LiveControllerObserver,
	}
	require.NoError(t, r14ClaimStore.SaveLiveCall(context.Background(), r14ClaimRec, time.Minute))
	svcBounded := &OpenAIGatewayService{
		cache:              r14ClaimStore,
		concurrencyService: concSvc,
	}
	for i := 0; i < 4; i++ {
		cErr := svcBounded.ProxyLiveSideband(context.Background(), r14ClaimRec, new(coderws.Conn))
		require.Error(t, cErr)
	}
	require.GreaterOrEqual(t, duringClaimRefreshes.Load(), int32(2), "Live lease MUST renew DURING an outstanding ClaimLiveController RPC")
	recAny, loaded := svcBounded.liveClaimRecovery.Load(r14ClaimRec.CallHash)
	require.True(t, loaded, "expected single per-call recovery worker")
	recState := recAny.(*liveCallClaimRecovery)
	recState.mu.Lock()
	ownerCount := len(recState.owners)
	recState.mu.Unlock()
	require.Equal(t, 4, ownerCount, "repeated ambiguous claims must coalesce onto ONE worker preserving all 4 owners")
	// Recover Redis: worker must release all 4 owners, hand off/exit cleanly, and delete its map entry!
	r14ClaimStore.mu.Lock()
	r14ClaimStore.releaseErr = nil
	r14ClaimStore.record.Controller = LiveControllerClosed
	r14ClaimStore.mu.Unlock()
	require.Eventually(t, func() bool {
		_, stillPresent := svcBounded.liveClaimRecovery.Load(r14ClaimRec.CallHash)
		return !stillPresent
	}, 2*time.Second, 15*time.Millisecond, "bounded claim recovery worker must drain all queued owners and exit cleanly")
	_ = cache.ReleaseLiveLeaseWithParent(context.Background(), child1ID, parentID, 1, 10, "lease-r14-claim")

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

		deadline := time.After(time.Second)
		select {
		case <-res.SlotCtx.Done():
			require.ErrorIs(t, context.Cause(res.SlotCtx), ErrAccountSlotLost)
		case <-deadline:
			t.Fatal("expected SlotCtx to cancel on definite ownership loss")
		}
		select {
		case <-reqCtx.Done():
			require.ErrorIs(t, context.Cause(reqCtx), ErrAccountSlotLost)
		case <-deadline:
			t.Fatal("expected reqCtx to cancel on definite ownership loss")
		}
		require.GreaterOrEqual(t, cache.refreshHits.Load(), int32(1), "cancellation must be driven by RefreshAccountSlot observing !owned")
		require.Less(t, time.Since(start), 150*time.Millisecond, "definite loss must cancel before safeTTL")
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

	t.Run("disconnect-first drain longer than slot TTL keeps renewing and blocks sibling until attempt finishes", func(t *testing.T) {
		ttlCache := newExpiringSlotTestCache(160 * time.Millisecond)
		svc := NewConcurrencyService(ttlCache)

		clientCtx, cancelClient := context.WithCancelCause(context.Background())
		defer cancelClient(nil)
		fencedCtx := pkghttputil.WithUpstreamSlotFence(WithAccountSlotLossCanceler(clientCtx, cancelClient))
		fence := pkghttputil.UpstreamSlotFenceFromContext(fencedCtx)

		res, err := svc.AcquireAccountSlot(fencedCtx, 26, 1)
		require.NoError(t, err)
		require.True(t, res.Acquired)
		context.AfterFunc(fencedCtx, func() {
			fence.ReleaseOnClientCancel(res.ReleaseFunc)
		})

		headersPending := make(chan struct{})
		allowFinish := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(headersPending)
			select {
			case <-allowFinish:
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("drained-ok"))
			case <-r.Context().Done():
			}
		}))
		defer srv.Close()

		detached := pkghttputil.DetachUpstreamContext(fencedCtx, 5*time.Second)
		attemptCtx, _, finishAttempt := pkghttputil.NewUpstreamAttemptLifecycle(detached, 5*time.Second)
		req, err := http.NewRequestWithContext(attemptCtx, http.MethodPost, srv.URL, nil)
		require.NoError(t, err)

		doDone := make(chan error, 1)
		go func() {
			resp, doErr := srv.Client().Do(req)
			if resp != nil && resp.Body != nil {
				_ = resp.Body.Close()
			}
			finishAttempt()
			doDone <- doErr
		}()
		<-headersPending

		// Client disconnects FIRST while upstream drains for >2.5x the 160ms slot TTL!
		cancelClient(context.Canceled)
		time.Sleep(420 * time.Millisecond)

		// Renewal MUST have kept the slot alive across multiple TTL windows, blocking sibling!
		require.GreaterOrEqual(t, ttlCache.refreshes.Load(), int32(5), "slot renewal must continue after client disconnect throughout upstream drain")
		sib, err := svc.AcquireAccountSlot(context.Background(), 26, 1)
		require.NoError(t, err)
		require.False(t, sib.Acquired, "sibling must be rejected while draining upstream holds renewed slot")

		// Now let upstream complete -> finishAttempt leaves fence -> slot releases -> sibling acquires!
		close(allowFinish)
		require.NoError(t, <-doDone)
		require.Eventually(t, func() bool {
			s2, sErr := svc.AcquireAccountSlot(context.Background(), 26, 1)
			if sErr != nil || !s2.Acquired {
				return false
			}
			s2.ReleaseFunc()
			return true
		}, time.Second, 10*time.Millisecond, "sibling must acquire cleanly once drain finishes and fence releases")
	})

	t.Run("slot ownership lost AFTER client disconnect during 180s drain aborts upstream immediately", func(t *testing.T) {
		ttlCache := newExpiringSlotTestCache(160 * time.Millisecond)
		svc := NewConcurrencyService(ttlCache)

		clientCtx, cancelClient := context.WithCancelCause(context.Background())
		defer cancelClient(nil)
		fencedCtx := pkghttputil.WithUpstreamSlotFence(WithAccountSlotLossCanceler(clientCtx, cancelClient))
		fence := pkghttputil.UpstreamSlotFenceFromContext(fencedCtx)

		res, err := svc.AcquireAccountSlot(fencedCtx, 26, 1)
		require.NoError(t, err)
		require.True(t, res.Acquired)
		context.AfterFunc(fencedCtx, func() {
			fence.ReleaseOnClientCancel(res.ReleaseFunc)
		})

		headersPending := make(chan struct{})
		releaseSrv := make(chan struct{})
		defer close(releaseSrv)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(headersPending)
			select {
			case <-r.Context().Done():
			case <-releaseSrv:
			}
		}))
		defer srv.Close()

		detached := pkghttputil.DetachUpstreamContext(fencedCtx, 180*time.Second)
		attemptCtx, _, finishAttempt := pkghttputil.NewUpstreamAttemptLifecycle(detached, 180*time.Second)
		req, err := http.NewRequestWithContext(attemptCtx, http.MethodPost, srv.URL, nil)
		require.NoError(t, err)

		doDone := make(chan error, 1)
		go func() {
			resp, doErr := srv.Client().Do(req)
			if resp != nil && resp.Body != nil {
				_ = resp.Body.Close()
			}
			finishAttempt()
			doDone <- doErr
		}()
		<-headersPending

		// Step 1: Client disconnects FIRST -> transport enters 180s drain window with context.Canceled cause!
		cancelClient(context.Canceled)
		time.Sleep(120 * time.Millisecond)
		select {
		case err := <-doDone:
			t.Fatalf("healthy drain should still be running before slot loss, got: %v", err)
		default:
		}

		// Step 2: NOW Redis loses slot ownership while draining -> fence.SignalSlotLoss() MUST
		// override the armed 180s drain timer and abort the live upstream HTTP request immediately!
		lossAt := time.Now()
		ttlCache.evictAll(26)

		select {
		case doErr := <-doDone:
			require.Error(t, doErr)
			require.Less(t, time.Since(lossAt), 500*time.Millisecond, "slot ownership loss during post-disconnect drain MUST abort draining upstream HTTP request immediately")
		case <-time.After(2 * time.Second):
			t.Fatal("draining upstream HTTP request failed to abort after subsequent Redis slot ownership loss")
		}
	})
}

type liveCustomHTTPUpstream struct {
	resp *http.Response
	err  error
	fn   func(*http.Request) (*http.Response, error)
}

func (u *liveCustomHTTPUpstream) Do(r *http.Request, _ string, _ int64, _ int) (*http.Response, error) {
	if u.fn != nil {
		return u.fn(r)
	}
	return u.resp, u.err
}

func (u *liveCustomHTTPUpstream) DoWithTLS(r *http.Request, p string, id int64, c int, _ *tlsfingerprint.Profile) (*http.Response, error) {
	return u.Do(r, p, id, c)
}

type failingTestReader struct {
	err error
}

func (f *failingTestReader) Read(_ []byte) (int, error) {
	return 0, f.err
}

type expiringSlotTestCache struct {
	ConcurrencyCache
	mu        sync.Mutex
	ttl       time.Duration
	slots     map[int64]map[string]time.Time
	refreshes atomic.Int32
}

func newExpiringSlotTestCache(ttl time.Duration) *expiringSlotTestCache {
	return &expiringSlotTestCache{
		ttl:   ttl,
		slots: make(map[int64]map[string]time.Time),
	}
}

func (c *expiringSlotTestCache) pruneLocked(accountID int64, now time.Time) {
	m := c.slots[accountID]
	for id, exp := range m {
		if !now.Before(exp) {
			delete(m, id)
		}
	}
}

func (c *expiringSlotTestCache) AcquireAccountSlot(_ context.Context, accountID int64, maxConcurrency int, requestID string) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	c.pruneLocked(accountID, now)
	if c.slots[accountID] == nil {
		c.slots[accountID] = make(map[string]time.Time)
	}
	if len(c.slots[accountID]) >= maxConcurrency {
		return false, nil
	}
	c.slots[accountID][requestID] = now.Add(c.ttl)
	return true, nil
}

func (c *expiringSlotTestCache) ReleaseAccountSlot(_ context.Context, accountID int64, requestID string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.slots[accountID], requestID)
	return nil
}

func (c *expiringSlotTestCache) AccountSlotTTLSeconds() int { return 60 }

func (c *expiringSlotTestCache) evictAll(accountID int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.slots, accountID)
}

func (c *expiringSlotTestCache) RefreshAccountSlot(_ context.Context, accountID, _ int64, requestID string) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	c.pruneLocked(accountID, now)
	if _, ok := c.slots[accountID][requestID]; !ok {
		return false, nil
	}
	c.slots[accountID][requestID] = now.Add(c.ttl)
	c.refreshes.Add(1)
	return true, nil
}
