package service

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/jk-zhang-meta/berth/internal/pkg/cage"
	"github.com/lib/pq"
	"github.com/stretchr/testify/require"
)

type trackAAuthAndCageStore struct {
	*MemoryEdgeLeaseStore
	mu             sync.Mutex
	authErr        error
	authCalls      int
	authBlockCh    chan struct{}
	authEnteredCh  chan struct{}
	cageFound      bool
	cageID         int64
	gateEpoch      int64
	gateState      string
	cageLocale     string
	cageErr        error
	cageResolveCnt int
}

func (s *trackAAuthAndCageStore) VerifyAccountEdgeLandingAuthorization(ctx context.Context, accountID, targetNodeID int64) error {
	s.mu.Lock()
	s.authCalls++
	blockCh := s.authBlockCh
	enteredCh := s.authEnteredCh
	authErr := s.authErr
	s.mu.Unlock()
	if enteredCh != nil {
		select {
		case enteredCh <- struct{}{}:
		default:
		}
	}
	if blockCh != nil {
		select {
		case <-blockCh:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return authErr
}

func (s *trackAAuthAndCageStore) ResolveAccountCageState(context.Context, int64) (int64, int64, string, string, string, string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cageResolveCnt++
	if s.cageErr != nil {
		return 0, 0, "", "", "", "", false, s.cageErr
	}
	if !s.cageFound {
		return 0, 0, "", "", "", "", false, nil
	}
	return s.cageID, s.gateEpoch, s.gateState, "America/Chicago", "US", s.cageLocale, true, nil
}

type trackAInMemWALStore struct {
	mu                       sync.Mutex
	nextID                   int64
	cageID                   int64
	credVersion              int64
	credentials              map[string]any
	entries                  []*OAuthRefreshJournalEntry
	preSendAbortErr          error
	quarantineErr            error
	onMarkPreSendAbort       func(entries []*OAuthRefreshJournalEntry)
	onMarkUnknownQuarantined func(entries []*OAuthRefreshJournalEntry)
}

func newTrackAInMemWALStore(cageID, credVer int64) *trackAInMemWALStore {
	return &trackAInMemWALStore{
		nextID:      1,
		cageID:      cageID,
		credVersion: credVer,
		credentials: map[string]any{"refresh_token": "rt-init"},
	}
}

func (s *trackAInMemWALStore) LoadActiveCageForAccount(context.Context, int64) (int64, int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cageID, s.credVersion, nil
}

func (s *trackAInMemWALStore) FindLatestByTokenFingerprint(_ context.Context, platform, fp string) (*OAuthRefreshJournalEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := len(s.entries) - 1; i >= 0; i-- {
		if s.entries[i].Platform == platform && s.entries[i].TokenFingerprint == fp {
			cp := *s.entries[i]
			return &cp, nil
		}
	}
	return nil, nil
}

func (s *trackAInMemWALStore) InsertPending(_ context.Context, entry *OAuthRefreshJournalEntry) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, existing := range s.entries {
		if existing.Platform == entry.Platform && existing.TokenFingerprint == entry.TokenFingerprint &&
			(existing.Stage == RefreshJournalStagePending || existing.Stage == RefreshJournalStageUnknownQuarantined) {
			return 0, ErrRefreshInFlight
		}
	}
	cp := *entry
	cp.ID = s.nextID
	s.nextID++
	s.entries = append(s.entries, &cp)
	return cp.ID, nil
}

func (s *trackAInMemWALStore) MarkPreSendAborted(_ context.Context, journalID int64, errClass, errDetail string, retryAfter *time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.onMarkPreSendAbort != nil {
		s.onMarkPreSendAbort(s.entries)
	}
	if s.preSendAbortErr != nil {
		return s.preSendAbortErr
	}
	for _, e := range s.entries {
		if e.ID == journalID && e.Stage == RefreshJournalStagePending {
			e.Stage = RefreshJournalStagePreSendAborted
			e.ErrorClass = errClass
			e.ErrorDetail = errDetail
			e.RetryAfterUntil = retryAfter
			return nil
		}
	}
	return errors.New("not pending")
}

func (s *trackAInMemWALStore) MarkUnknownQuarantined(_ context.Context, journalID, _ int64, errClass, errDetail string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.onMarkUnknownQuarantined != nil {
		s.onMarkUnknownQuarantined(s.entries)
	}
	if s.quarantineErr != nil {
		return s.quarantineErr
	}
	for _, e := range s.entries {
		if e.ID == journalID && e.Stage == RefreshJournalStagePending {
			e.Stage = RefreshJournalStageUnknownQuarantined
			e.ErrorClass = errClass
			e.ErrorDetail = errDetail
			return nil
		}
	}
	return errors.New("not pending")
}

func (s *trackAInMemWALStore) CommitRefreshTx(_ context.Context, in CommitRefreshTxInput) (int64, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.credVersion != in.BaseCredentialVersion {
		return 0, false, nil
	}
	s.credVersion++
	s.credentials = shallowCopyMap(in.NewCredentials)
	for _, e := range s.entries {
		if e.ID == in.JournalID && e.Stage == RefreshJournalStagePending {
			e.Stage = RefreshJournalStageCommitted
			v := s.credVersion
			e.NewCredentialVersion = &v
			e.NewTokenFingerprint = in.NewTokenFingerprint
			return s.credVersion, true, nil
		}
	}
	return 0, false, errors.New("not pending")
}

func setupTrackAEdgeFixture(t *testing.T, nodeMeta json.RawMessage, store *trackAAuthAndCageStore) (*BerthEdgeLeaseService, *BerthZoneService, *EdgeNode) {
	t.Helper()
	ctx := context.Background()
	zoneStore := NewMemoryZoneStore(true)
	zoneSvc := NewBerthZoneServiceWithStore(zoneStore)
	zones, err := zoneSvc.ListZones(ctx)
	require.NoError(t, err)

	node, err := zoneSvc.CreateNode(ctx, EdgeNode{
		Name:            "us-landing-a",
		ZoneID:          zones[2].ID,
		Roles:           []string{EdgeRoleLanding},
		ConnectMode:     ConnectModeReverseTunnel,
		Status:          EdgeNodeStatusActive,
		ExitIP:          "68.77.201.111",
		ExitCountryCode: "US",
		ExitTimezone:    "America/Chicago",
		Meta:            nodeMeta,
	})
	require.NoError(t, err)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	if store == nil {
		store = &trackAAuthAndCageStore{MemoryEdgeLeaseStore: NewMemoryEdgeLeaseStore(nil)}
	}
	leaseSvc := NewBerthEdgeLeaseServiceWithStore(store, zoneSvc, nil, pub, priv, "k-track-a")
	return leaseSvc, zoneSvc, node
}

func TestEdgeOAuthContextHelpersAndConstants(t *testing.T) {
	require.Equal(t, "claude_oauth_h1_no_alpn", EdgeOAuthTLSProfileClaudeH1NoALPN)
	require.Equal(t, "openai_oauth_h1", EdgeOAuthTLSProfileOpenAIH1)
	require.Equal(t, "antigravity_oauth_h1", EdgeOAuthTLSProfileAntigravityH1)
	require.Equal(t, "pre_send", EdgeOAuthErrorPhasePreSend)
	require.Equal(t, "post_send", EdgeOAuthErrorPhasePostSend)

	require.Equal(t, int64(0), EdgeOAuthAccountIDFromContext(nil))
	require.Equal(t, int64(0), EdgeOAuthAccountIDFromContext(context.Background()))
	ctx := WithEdgeOAuthAccountID(context.Background(), 77)
	require.Equal(t, int64(77), EdgeOAuthAccountIDFromContext(ctx))
	// Zero/negative must not clobber existing positive account ID.
	require.Equal(t, int64(77), EdgeOAuthAccountIDFromContext(WithEdgeOAuthAccountID(ctx, 0)))
	require.Equal(t, int64(77), EdgeOAuthAccountIDFromContext(WithEdgeOAuthAccountID(ctx, -5)))

	origOrder := []string{"Host", "User-Agent", "Content-Type"}
	pCtx := WithEdgeOAuthRequestProfile(ctx, " "+EdgeOAuthTLSProfileOpenAIH1+" ", origOrder)
	origOrder[0] = "Mutated"
	prof, gotOrder := EdgeOAuthRequestProfileFromContext(pCtx)
	require.Equal(t, EdgeOAuthTLSProfileOpenAIH1, prof)
	require.Equal(t, []string{"Host", "User-Agent", "Content-Type"}, gotOrder)
	gotOrder[1] = "Tampered"
	_, gotOrder2 := EdgeOAuthRequestProfileFromContext(pCtx)
	require.Equal(t, []string{"Host", "User-Agent", "Content-Type"}, gotOrder2)

	// Verify JSON serialization of new EdgeOAuthTask fields.
	task := EdgeOAuthTask{
		TaskID:      "t-json",
		NodeID:      1,
		TLSProfile:  EdgeOAuthTLSProfileClaudeH1NoALPN,
		HeaderOrder: []string{"Content-Type", "Accept-Encoding"},
		ErrorPhase:  EdgeOAuthErrorPhasePreSend,
		Status:      "failed",
	}
	raw, err := json.Marshal(task)
	require.NoError(t, err)
	require.Contains(t, string(raw), `"tls_profile":"claude_oauth_h1_no_alpn"`)
	require.Contains(t, string(raw), `"header_order":["Content-Type","Accept-Encoding"]`)
	require.Contains(t, string(raw), `"error_phase":"pre_send"`)
}

func TestEdgeOAuthRollingUpgradeCageEpochGateAndPreDispatchErrors(t *testing.T) {
	t.Run("legacy_240_edge_receives_cage_epoch_zero_but_enforces_auth_cage_profile_and_accept_encoding", func(t *testing.T) {
		store := &trackAAuthAndCageStore{
			MemoryEdgeLeaseStore: NewMemoryEdgeLeaseStore(nil),
			cageFound:            true,
			cageID:               501,
			gateEpoch:            9,
			gateState:            CageGateStateOpen,
			cageLocale:           "en_US.UTF-8",
		}
		leaseSvc, _, node := setupTrackAEdgeFixture(t, json.RawMessage(`{"agent_version":"2.4.0"}`), store)
		RegisterDefaultEdgeLeaseService(leaseSvc)
		defer RegisterDefaultEdgeLeaseService(nil)

		var capturedTask EdgeOAuthTask
		doneCh := make(chan struct{})
		go func() {
			defer close(doneCh)
			tasks := leaseSvc.WaitPendingOAuthTasks(context.Background(), node.ID, 5*time.Second)
			if len(tasks) == 1 {
				capturedTask = tasks[0]
				_, _ = leaseSvc.CompleteOAuthTaskWithPhase(
					node.ID, tasks[0].TaskID, tasks[0].ClaimID, 200,
					`{"access_token":"ok"}`, "", map[string][]string{"Content-Encoding": {"gzip"}}, "", "",
				)
			}
		}()

		rt := NewEdgeLandingRoundTripper("https://" + EdgeInternalProxyHost(node.ID) + ":443")
		require.NotNil(t, rt)
		ctx := WithEdgeOAuthAccountID(context.Background(), 42)
		ctx = WithEdgeOAuthRequestProfile(ctx, EdgeOAuthTLSProfileClaudeH1NoALPN, []string{"Content-Type", "Accept-Encoding", "User-Agent"})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://platform.claude.com/v1/oauth/token", strings.NewReader(`{"grant_type":"refresh_token"}`))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept-Encoding", "gzip, deflate, br")
		req.Header.Set("Connection", "keep-alive")
		req.Header.Set("Host", "spoofed.invalid")

		resp, err := rt.RoundTrip(req)
		require.NoError(t, err)
		<-doneCh
		require.Equal(t, 200, resp.StatusCode)
		// Response headers including Content-Encoding are preserved verbatim.
		require.Equal(t, "gzip", resp.Header.Get("Content-Encoding"))
		_ = resp.Body.Close()

		require.Equal(t, int64(42), capturedTask.AccountID)
		require.Equal(t, int64(0), capturedTask.CageEpoch, "legacy Edge without oauth_h1_isolated MUST receive CageEpoch=0")
		require.Empty(t, capturedTask.AcceptLanguage, "Claude OAuth H1 profile MUST suppress synthetic Accept-Language")
		require.Equal(t, EdgeOAuthTLSProfileClaudeH1NoALPN, capturedTask.TLSProfile)
		require.Equal(t, []string{"Content-Type", "Accept-Encoding", "User-Agent"}, capturedTask.HeaderOrder)
		require.Equal(t, "gzip, deflate, br", capturedTask.Headers["Accept-Encoding"])
		require.NotContains(t, capturedTask.Headers, "Connection")
		require.NotContains(t, capturedTask.Headers, "Host")

		store.mu.Lock()
		require.GreaterOrEqual(t, store.authCalls, 1)
		require.Equal(t, 1, store.cageResolveCnt)
		store.mu.Unlock()
	})

	t.Run("upgraded_edge_with_oauth_h1_isolated_receives_nonzero_cage_epoch", func(t *testing.T) {
		store := &trackAAuthAndCageStore{
			MemoryEdgeLeaseStore: NewMemoryEdgeLeaseStore(nil),
			cageFound:            true,
			cageID:               502,
			gateEpoch:            11,
			gateState:            CageGateStateOpen,
			cageLocale:           "ja_JP.UTF-8",
		}
		leaseSvc, _, node := setupTrackAEdgeFixture(t, json.RawMessage(`{"oauth_h1_isolated":true}`), store)

		var capturedTask EdgeOAuthTask
		doneCh := make(chan struct{})
		go func() {
			defer close(doneCh)
			tasks := leaseSvc.WaitPendingOAuthTasks(context.Background(), node.ID, 5*time.Second)
			if len(tasks) == 1 {
				capturedTask = tasks[0]
				_, _ = leaseSvc.CompleteOAuthTaskWithPhase(node.ID, tasks[0].TaskID, tasks[0].ClaimID, 200, `{"ok":true}`, "", nil, "", "")
			}
		}()

		ctx := WithEdgeOAuthAccountID(context.Background(), 55)
		ctx = WithEdgeOAuthRequestProfile(ctx, EdgeOAuthTLSProfileAntigravityH1, []string{"User-Agent"})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://oauth2.googleapis.com/token", strings.NewReader("grant_type=refresh_token"))
		require.NoError(t, err)
		selector := strings.TrimSuffix(EdgeInternalProxyHost(node.ID), edgeInternalHostSuffix)
		resp, err := leaseSvc.ExecuteOAuthTaskSync(ctx, selector, req)
		require.NoError(t, err)
		<-doneCh
		_ = resp.Body.Close()

		require.Equal(t, int64(55), capturedTask.AccountID)
		require.Equal(t, int64(11), capturedTask.CageEpoch)
		require.Equal(t, EdgeOAuthTLSProfileAntigravityH1, capturedTask.TLSProfile)
		require.Equal(t, []string{"User-Agent"}, capturedTask.HeaderOrder)
	})

	t.Run("pre_dispatch_failures_all_wrap_ErrRefreshPreSend", func(t *testing.T) {
		store := &trackAAuthAndCageStore{
			MemoryEdgeLeaseStore: NewMemoryEdgeLeaseStore(nil),
			cageFound:            true,
			cageID:               503,
			gateEpoch:            3,
			gateState:            CageGateStateQuarantined,
		}
		leaseSvc, zoneSvc, node := setupTrackAEdgeFixture(t, json.RawMessage(`{"oauth_h1_isolated":false}`), store)
		selector := strings.TrimSuffix(EdgeInternalProxyHost(node.ID), edgeInternalHostSuffix)
		mkReq := func(ctx context.Context) *http.Request {
			r, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://auth.openai.com/oauth/token", strings.NewReader("a=b"))
			require.NoError(t, err)
			return r
		}

		// 1. Quarantined cage -> ErrRefreshPreSend (even on legacy 2.4.0 node).
		_, err := leaseSvc.ExecuteOAuthTaskSyncForAccount(context.Background(), selector, 99, mkReq(context.Background()))
		require.ErrorIs(t, err, ErrRefreshPreSend)

		// 2. Closed cage -> ErrRefreshPreSend.
		store.gateState = CageGateStateClosed
		_, err = leaseSvc.ExecuteOAuthTaskSyncForAccount(context.Background(), selector, 99, mkReq(context.Background()))
		require.ErrorIs(t, err, ErrRefreshPreSend)

		// 3. Auth denied -> ErrRefreshPreSend.
		store.gateState = CageGateStateOpen
		store.authErr = errors.New("proxy unbound")
		_, err = leaseSvc.ExecuteOAuthTaskSyncForAccount(context.Background(), selector, 99, mkReq(context.Background()))
		require.ErrorIs(t, err, ErrRefreshPreSend)
		store.authErr = nil

		// 4. Node not found -> ErrRefreshPreSend.
		_, err = leaseSvc.ExecuteOAuthTaskSyncForAccount(context.Background(), "node-99999", 99, mkReq(context.Background()))
		require.ErrorIs(t, err, ErrRefreshPreSend)

		// 5. Oversized request body -> ErrRefreshPreSend.
		bigReq, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://auth.openai.com/oauth/token", bytes.NewReader(make([]byte, maxEdgeOAuthRequestBody+1)))
		require.NoError(t, err)
		_, err = leaseSvc.ExecuteOAuthTaskSyncForAccount(context.Background(), selector, 99, bigReq)
		require.ErrorIs(t, err, ErrRefreshPreSend)

		// 6. Inactive node -> ErrRefreshPreSend.
		node.Status = EdgeNodeStatusOffline
		_, err = zoneSvc.UpdateNode(context.Background(), *node)
		require.NoError(t, err)
		_, err = leaseSvc.ExecuteOAuthTaskSyncForAccount(context.Background(), selector, 99, mkReq(context.Background()))
		require.ErrorIs(t, err, ErrRefreshPreSend)

		// 7. Nil service on RoundTripper -> ErrRefreshPreSend.
		RegisterDefaultEdgeLeaseService(nil)
		rt := NewEdgeLandingRoundTripper("https://" + EdgeInternalProxyHost(node.ID) + ":443")
		_, err = rt.RoundTrip(mkReq(context.Background()))
		require.ErrorIs(t, err, ErrRefreshPreSend)
	})
}

func TestCancelOAuthTaskAtomicOutcomesAndErrorPhases(t *testing.T) {
	leaseSvc, _, node := setupTrackAEdgeFixture(t, json.RawMessage(`{"oauth_h1_isolated":true}`), nil)
	selector := strings.TrimSuffix(EdgeInternalProxyHost(node.ID), edgeInternalHostSuffix)

	t.Run("resolve_or_cancel_pending_claimed_completed_and_missing", func(t *testing.T) {
		// 1. Pending -> ProvenUnclaimed, removed from queue, secrets purged.
		tPending := leaseSvc.EnqueueOAuthTask(EdgeOAuthTask{
			NodeID:     node.ID,
			AccountID:  10,
			Kind:       "oauth_exchange",
			TargetURL:  "https://auth.openai.com/oauth/token",
			Method:     http.MethodPost,
			Headers:    map[string]string{"Authorization": "Bearer secret"},
			BodyBase64: base64.StdEncoding.EncodeToString([]byte("refresh_token=rt_secret")),
		})
		snap, outcome := leaseSvc.ResolveOrCancelOAuthTask(node.ID, tPending.TaskID, "timeout")
		require.Equal(t, EdgeOAuthCancelProvenUnclaimed, outcome)
		require.Equal(t, "failed", snap.Status)
		require.Equal(t, EdgeOAuthErrorPhasePreSend, snap.ErrorPhase)
		require.Empty(t, snap.BodyBase64)
		require.Empty(t, snap.Headers)
		require.Empty(t, leaseSvc.ListPendingOAuthTasks(node.ID))

		// 2. Claimed -> ClaimedUnknown, secrets purged.
		tClaimed := leaseSvc.EnqueueOAuthTask(EdgeOAuthTask{
			NodeID:     node.ID,
			AccountID:  11,
			Kind:       "oauth_exchange",
			TargetURL:  "https://auth.openai.com/oauth/token",
			Method:     http.MethodPost,
			BodyBase64: base64.StdEncoding.EncodeToString([]byte("refresh_token=rt_claimed")),
		})
		claimedList := leaseSvc.ListPendingOAuthTasks(node.ID)
		require.Len(t, claimedList, 1)
		snap, outcome = leaseSvc.ResolveOrCancelOAuthTask(node.ID, tClaimed.TaskID, "timeout after claim")
		require.Equal(t, EdgeOAuthCancelClaimedUnknown, outcome)
		require.Equal(t, "failed", snap.Status)
		require.Equal(t, EdgeOAuthErrorPhasePostSend, snap.ErrorPhase)
		require.Empty(t, snap.BodyBase64)

		// 3. Already completed -> AlreadyCompleted with full response body preserved BEFORE purge!
		tDone := leaseSvc.EnqueueOAuthTask(EdgeOAuthTask{
			NodeID:    node.ID,
			AccountID: 12,
			Kind:      "oauth_exchange",
			TargetURL: "https://auth.openai.com/oauth/token",
			Method:    http.MethodPost,
		})
		doneClaimed := leaseSvc.ListPendingOAuthTasks(node.ID)
		require.Len(t, doneClaimed, 1)
		_, err := leaseSvc.CompleteOAuthTaskWithPhase(
			node.ID, tDone.TaskID, doneClaimed[0].ClaimID, 200,
			"", base64.StdEncoding.EncodeToString([]byte(`{"refresh_token":"rt_new_rotated"}`)),
			map[string][]string{"Content-Type": {"application/json"}}, "", "",
		)
		require.NoError(t, err)
		// CancelOAuthTask must NOT wipe an already-completed task.
		leaseSvc.CancelOAuthTask(node.ID, tDone.TaskID, "late cancel must be no-op")
		snap, outcome = leaseSvc.ResolveOrCancelOAuthTask(node.ID, tDone.TaskID, "timeout race")
		require.Equal(t, EdgeOAuthCancelAlreadyCompleted, outcome)
		require.Equal(t, "completed", snap.Status)
		require.Equal(t, 200, snap.StatusCode)
		rawBody, decErr := base64.StdEncoding.DecodeString(snap.RespBodyBase64)
		require.NoError(t, decErr)
		require.Contains(t, string(rawBody), "rt_new_rotated")
		// Index entry purged after AlreadyCompleted snapshot returned.
		_, stillThere := leaseSvc.ConsumeOAuthTask(tDone.TaskID)
		require.False(t, stillThere)

		// 4. Unknown/missing task -> ClaimedUnknown (fail closed).
		_, outcome = leaseSvc.ResolveOrCancelOAuthTask(node.ID, "nonexistent-task-id", "timeout")
		require.Equal(t, EdgeOAuthCancelClaimedUnknown, outcome)
	})

	t.Run("sync_timeout_unclaimed_vs_claimed_and_error_phases", func(t *testing.T) {
		// Unclaimed timeout -> ErrRefreshPreSend.
		shortCtx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		defer cancel()
		req, _ := http.NewRequestWithContext(shortCtx, http.MethodPost, "https://auth.openai.com/oauth/token", strings.NewReader("x=1"))
		_, err := leaseSvc.ExecuteOAuthTaskSyncForAccount(shortCtx, selector, 10, req)
		require.ErrorIs(t, err, ErrRefreshPreSend)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Empty(t, leaseSvc.ListPendingOAuthTasks(node.ID))

		// Claimed timeout -> NOT ErrRefreshPreSend (fail closed!).
		claimedCh := make(chan struct{})
		go func() {
			tasks := leaseSvc.WaitPendingOAuthTasks(context.Background(), node.ID, 5*time.Second)
			if len(tasks) == 1 {
				close(claimedCh)
			}
		}()
		ctxClaim, cancelClaim := context.WithCancel(context.Background())
		go func() {
			<-claimedCh
			cancelClaim()
		}()
		reqClaim, _ := http.NewRequestWithContext(ctxClaim, http.MethodPost, "https://auth.openai.com/oauth/token", strings.NewReader("x=2"))
		_, err = leaseSvc.ExecuteOAuthTaskSyncForAccount(ctxClaim, selector, 10, reqClaim)
		require.Error(t, err)
		require.False(t, errors.Is(err, ErrRefreshPreSend), "claimed timeout must fail closed and NEVER return ErrRefreshPreSend")

		// Edge reports error_phase == "pre_send" -> ErrRefreshPreSend.
		go func() {
			tasks := leaseSvc.WaitPendingOAuthTasks(context.Background(), node.ID, 5*time.Second)
			if len(tasks) == 1 {
				_, _ = leaseSvc.CompleteOAuthTaskWithPhase(node.ID, tasks[0].TaskID, tasks[0].ClaimID, 0, "", "", nil, "tls handshake timeout", EdgeOAuthErrorPhasePreSend)
			}
		}()
		reqPre, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://auth.openai.com/oauth/token", strings.NewReader("x=3"))
		_, err = leaseSvc.ExecuteOAuthTaskSyncForAccount(context.Background(), selector, 10, reqPre)
		require.ErrorIs(t, err, ErrRefreshPreSend)

		// Edge reports error_phase == "post_send" -> NOT ErrRefreshPreSend.
		go func() {
			tasks := leaseSvc.WaitPendingOAuthTasks(context.Background(), node.ID, 5*time.Second)
			if len(tasks) == 1 {
				_, _ = leaseSvc.CompleteOAuthTaskWithPhase(node.ID, tasks[0].TaskID, tasks[0].ClaimID, 0, "", "", nil, "unexpected EOF reading body", EdgeOAuthErrorPhasePostSend)
			}
		}()
		reqPost, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://auth.openai.com/oauth/token", strings.NewReader("x=4"))
		_, err = leaseSvc.ExecuteOAuthTaskSyncForAccount(context.Background(), selector, 10, reqPost)
		require.Error(t, err)
		require.False(t, errors.Is(err, ErrRefreshPreSend))

		// Legacy Edge reports empty error_phase -> fail closed (NOT ErrRefreshPreSend).
		go func() {
			tasks := leaseSvc.WaitPendingOAuthTasks(context.Background(), node.ID, 5*time.Second)
			if len(tasks) == 1 {
				_, _ = leaseSvc.CompleteOAuthTaskFull(node.ID, tasks[0].TaskID, tasks[0].ClaimID, 0, "", "", nil, "upstream dial/io error")
			}
		}()
		reqLegacy, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://auth.openai.com/oauth/token", strings.NewReader("x=5"))
		_, err = leaseSvc.ExecuteOAuthTaskSyncForAccount(context.Background(), selector, 10, reqLegacy)
		require.Error(t, err)
		require.False(t, errors.Is(err, ErrRefreshPreSend))

		// Race between waitCtx cancellation and Edge completion MUST ALWAYS preserve the completed 200 response!
		for i := 0; i < 40; i++ {
			raceCtx, raceCancel := context.WithCancel(context.Background())
			go func() {
				tasks := leaseSvc.WaitPendingOAuthTasks(context.Background(), node.ID, 5*time.Second)
				if len(tasks) == 1 {
					_, _ = leaseSvc.CompleteOAuthTaskWithPhase(
						node.ID, tasks[0].TaskID, tasks[0].ClaimID, 200,
						`{"refresh_token":"rt_preserved_on_race"}`, "",
						map[string][]string{"Content-Type": {"application/json"}}, "", "",
					)
					raceCancel()
				}
			}()
			reqRace, _ := http.NewRequestWithContext(raceCtx, http.MethodPost, "https://auth.openai.com/oauth/token", strings.NewReader("x=race"))
			resp, rErr := leaseSvc.ExecuteOAuthTaskSyncForAccount(raceCtx, selector, 10, reqRace)
			raceCancel()
			require.NoError(t, rErr, "completed refresh must never be discarded on waitCtx cancellation race (iter %d)", i)
			require.Equal(t, 200, resp.StatusCode)
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			require.Contains(t, string(b), "rt_preserved_on_race")
		}
	})
}

func TestEdgeOAuthListPendingConcurrentCancelAndClaimAuthDenialRace(t *testing.T) {
	t.Run("concurrent_cancel_during_claim_verification_never_returns_cancelled_task", func(t *testing.T) {
		blockCh := make(chan struct{})
		enteredCh := make(chan struct{}, 1)
		store := &trackAAuthAndCageStore{
			MemoryEdgeLeaseStore: NewMemoryEdgeLeaseStore(nil),
			authBlockCh:          blockCh,
			authEnteredCh:        enteredCh,
		}
		leaseSvc, _, node := setupTrackAEdgeFixture(t, json.RawMessage(`{"oauth_h1_isolated":true}`), store)

		task := leaseSvc.EnqueueOAuthTask(EdgeOAuthTask{
			NodeID:     node.ID,
			AccountID:  77,
			Kind:       "oauth_exchange",
			TargetURL:  "https://platform.claude.com/v1/oauth/token",
			Method:     http.MethodPost,
			Headers:    map[string]string{"Authorization": "Bearer topsecret"},
			BodyBase64: base64.StdEncoding.EncodeToString([]byte("secret-body")),
		})

		gotTasksCh := make(chan []EdgeOAuthTask, 1)
		go func() {
			gotTasksCh <- leaseSvc.ListPendingOAuthTasksForNode(context.Background(), node.ID)
		}()

		<-enteredCh
		// Cancel concurrently while VerifyAccountEdgeLandingAuthorization is blocked.
		// Because the task is still "verifying" and has NOT been handed to Edge, cancellation
		// MUST classify as EdgeOAuthCancelProvenUnclaimed (pre_send) rather than ClaimedUnknown.
		snap, outcome := leaseSvc.ResolveOrCancelOAuthTask(node.ID, task.TaskID, "caller timed out during claim verify")
		require.Equal(t, EdgeOAuthCancelProvenUnclaimed, outcome)
		require.Equal(t, EdgeOAuthErrorPhasePreSend, snap.ErrorPhase)
		close(blockCh)

		gotTasks := <-gotTasksCh
		require.Empty(t, gotTasks, "cancelled task must NOT be returned to Edge after concurrent cancellation")
	})

	t.Run("claim_time_auth_denial_marks_pre_send_and_unblocks_waiter", func(t *testing.T) {
		store := &trackAAuthAndCageStore{
			MemoryEdgeLeaseStore: NewMemoryEdgeLeaseStore(nil),
		}
		leaseSvc, _, node := setupTrackAEdgeFixture(t, json.RawMessage(`{"oauth_h1_isolated":true}`), store)
		selector := strings.TrimSuffix(EdgeInternalProxyHost(node.ID), edgeInternalHostSuffix)

		// Enqueue succeeds initially, then auth fails before Edge claims.
		go func() {
			for i := 0; i < 100; i++ {
				leaseSvc.mu.RLock()
				n := len(leaseSvc.oauthTasksByNode[node.ID])
				leaseSvc.mu.RUnlock()
				if n > 0 {
					store.mu.Lock()
					store.authErr = errors.New("landing grant revoked mid-queue")
					store.mu.Unlock()
					tasks := leaseSvc.ListPendingOAuthTasksForNode(context.Background(), node.ID)
					if len(tasks) != 0 {
						t.Errorf("expected 0 tasks on claim-time auth denial, got %d", len(tasks))
					}
					return
				}
				time.Sleep(5 * time.Millisecond)
			}
		}()

		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://auth.openai.com/oauth/token", strings.NewReader("k=v"))
		_, err := leaseSvc.ExecuteOAuthTaskSyncForAccount(context.Background(), selector, 88, req)
		require.ErrorIs(t, err, ErrRefreshPreSend)
	})
}

func TestPreConnectErrorClassificationAndTraceTracker(t *testing.T) {
	// 1. httptrace callbacks set WroteHeaders on WroteHeaders, WroteRequest, and GotFirstResponseByte.
	ctx1, tr1 := NewRefreshTraceTracker(context.Background())
	require.False(t, tr1.WroteHeaders())
	httptrace.ContextClientTrace(ctx1).WroteHeaders()
	require.True(t, tr1.WroteHeaders())
	require.True(t, tr1.Connected())

	ctx2, tr2 := NewRefreshTraceTracker(context.Background())
	httptrace.ContextClientTrace(ctx2).WroteRequest(httptrace.WroteRequestInfo{})
	require.True(t, tr2.WroteHeaders())
	require.True(t, tr2.WroteRequest())

	ctx3, tr3 := NewRefreshTraceTracker(context.Background())
	httptrace.ContextClientTrace(ctx3).GotFirstResponseByte()
	require.True(t, tr3.WroteHeaders())

	// 2. WroteHeaders or WroteRequest ALWAYS forces IsProvenPreConnectError == false even with ErrRefreshPreSend!
	preSendErr := errors.Join(ErrRefreshPreSend, errors.New("tls handshake failed"))
	require.False(t, IsProvenPreConnectError(tr1, preSendErr))
	require.False(t, IsProvenPreConnectError(tr2, preSendErr))
	require.False(t, IsProvenPreConnectError(tr3, preSendErr))

	// 3. Connected (TCP succeeded) + NOT WroteHeaders/WroteRequest + ErrRefreshPreSend (e.g. TLS handshake failure) -> TRUE!
	_, trTLS := NewRefreshTraceTracker(context.Background())
	trTLS.MarkConnected()
	require.True(t, IsProvenPreConnectError(trTLS, preSendErr))

	// 4. Nil tracker (or Edge transport where httptrace wasn't invoked) + ErrRefreshPreSend -> TRUE!
	require.True(t, IsProvenPreConnectError(nil, preSendErr))
	_, trUnused := NewRefreshTraceTracker(context.Background())
	require.True(t, IsProvenPreConnectError(trUnused, preSendErr))

	// 5. Connected + untagged error -> FALSE!
	require.False(t, IsProvenPreConnectError(trTLS, io.ErrUnexpectedEOF))

	// 6. Strict pre-connect dial/DNS error without ErrRefreshPreSend -> TRUE!
	_, trDial := NewRefreshTraceTracker(context.Background())
	trDial.connectAttempted.Store(true)
	require.True(t, IsProvenPreConnectError(trDial, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("refused")}))
	require.True(t, IsProvenPreConnectError(trDial, &url.Error{Op: "Post", URL: "https://auth.openai.com", Err: &net.DNSError{Name: "auth.openai.com"}}))

	// 7. Nil or untagged error without dial/DNS -> FALSE!
	require.False(t, IsProvenPreConnectError(trDial, nil))
	require.False(t, IsProvenPreConnectError(nil, errors.New("ambiguous failure")))
}

func TestRefreshWALPropagatesAccountIDAndSQLRowsAffectedGuards(t *testing.T) {
	t.Run("execute_singleflight_attaches_account_id_and_integrates_with_edge_error_phases", func(t *testing.T) {
		edgeStore := &trackAAuthAndCageStore{
			MemoryEdgeLeaseStore: NewMemoryEdgeLeaseStore(nil),
			cageFound:            true,
			cageID:               601,
			gateEpoch:            4,
			gateState:            CageGateStateOpen,
			cageLocale:           "en_US.UTF-8",
		}
		leaseSvc, _, node := setupTrackAEdgeFixture(t, json.RawMessage(`{"oauth_h1_isolated":true}`), edgeStore)
		RegisterDefaultEdgeLeaseService(leaseSvc)
		defer RegisterDefaultEdgeLeaseService(nil)

		walStore := newTrackAInMemWALStore(601, 1)
		wal := NewBerthOAuthRefreshWAL(walStore, nil)
		proxyURL := "https://" + EdgeInternalProxyHost(node.ID) + ":443"
		rt := NewEdgeLandingRoundTripper(proxyURL) // accountID == 0 on RoundTripper; MUST resolve from WAL context!

		// Attempt 1: Edge fails with pre_send -> WAL marks pre_send_aborted, account ID reached Edge.
		var seenTask EdgeOAuthTask
		seenDone := make(chan struct{})
		go func() {
			defer close(seenDone)
			tasks := leaseSvc.WaitPendingOAuthTasks(context.Background(), node.ID, 5*time.Second)
			if len(tasks) == 1 {
				seenTask = tasks[0]
				_, _ = leaseSvc.CompleteOAuthTaskWithPhase(node.ID, tasks[0].TaskID, tasks[0].ClaimID, 0, "", "", nil, "dial refused", EdgeOAuthErrorPhasePreSend)
			}
		}()

		var seenCtxAccountID int64
		req := WALRefreshRequest{AccountID: 707, Platform: PlatformAnthropic, ClientID: "claude-cid", RefreshToken: "rt-edge-1"}
		_, err := wal.ExecuteRefresh(context.Background(), req, func(tracedCtx context.Context, _ *RefreshTraceTracker) (map[string]any, error) {
			seenCtxAccountID = EdgeOAuthAccountIDFromContext(tracedCtx)
			httpReq, _ := http.NewRequestWithContext(tracedCtx, http.MethodPost, "https://platform.claude.com/v1/oauth/token", strings.NewReader(`{}`))
			resp, rErr := rt.RoundTrip(httpReq)
			if rErr != nil {
				return nil, rErr
			}
			_ = resp.Body.Close()
			return map[string]any{"access_token": "at", "refresh_token": "rt2"}, nil
		})
		<-seenDone
		require.ErrorIs(t, err, ErrRefreshPreSend)
		require.Equal(t, int64(707), seenCtxAccountID)
		require.Equal(t, int64(707), seenTask.AccountID)
		require.Equal(t, int64(4), seenTask.CageEpoch)
		require.Len(t, walStore.entries, 1)
		require.Equal(t, RefreshJournalStagePreSendAborted, walStore.entries[0].Stage)

		// Attempt 2: Edge fails with post_send -> WAL quarantines!
		go func() {
			tasks := leaseSvc.WaitPendingOAuthTasks(context.Background(), node.ID, 5*time.Second)
			if len(tasks) == 1 {
				_, _ = leaseSvc.CompleteOAuthTaskWithPhase(node.ID, tasks[0].TaskID, tasks[0].ClaimID, 0, "", "", nil, "read reset", EdgeOAuthErrorPhasePostSend)
			}
		}()
		_, err = wal.ExecuteRefresh(context.Background(), req, func(tracedCtx context.Context, _ *RefreshTraceTracker) (map[string]any, error) {
			httpReq, _ := http.NewRequestWithContext(tracedCtx, http.MethodPost, "https://platform.claude.com/v1/oauth/token", strings.NewReader(`{}`))
			_, rErr := rt.RoundTrip(httpReq)
			return nil, rErr
		})
		require.ErrorIs(t, err, ErrRefreshOutcomeUnknownQuarantined)
		require.Equal(t, RefreshJournalStageUnknownQuarantined, walStore.entries[1].Stage)
	})

	t.Run("postgres_wal_store_requires_rows_affected_eq_1", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()
		store := NewPostgresOAuthRefreshWALStore(db)

		// MarkPreSendAborted: rowsAffected == 1 succeeds, rowsAffected == 0 fails.
		mock.ExpectExec(`UPDATE oauth_refresh_journal\s+SET stage = 'pre_send_aborted'`).
			WillReturnResult(sqlmock.NewResult(0, 1))
		require.NoError(t, store.MarkPreSendAborted(context.Background(), 10, "pre_send", "dial", nil))

		mock.ExpectExec(`UPDATE oauth_refresh_journal\s+SET stage = 'pre_send_aborted'`).
			WillReturnResult(sqlmock.NewResult(0, 0))
		require.Error(t, store.MarkPreSendAborted(context.Background(), 10, "pre_send", "dial", nil))

		// MarkUnknownQuarantined: rowsAffected == 0 rolls back WITHOUT touching account_cages!
		mock.ExpectBegin()
		mock.ExpectExec(`UPDATE oauth_refresh_journal\s+SET stage = 'unknown_quarantined'`).
			WillReturnResult(sqlmock.NewResult(0, 0))
		mock.ExpectRollback()
		require.Error(t, store.MarkUnknownQuarantined(context.Background(), 11, 50, "stale_pending_abandoned", "timeout"))

		// MarkUnknownQuarantined: rowsAffected == 1 quarantines cage and commits.
		mock.ExpectBegin()
		mock.ExpectExec(`UPDATE oauth_refresh_journal\s+SET stage = 'unknown_quarantined'`).
			WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectExec(`UPDATE account_cages\s+SET gate_state = 'quarantined'`).
			WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectCommit()
		require.NoError(t, store.MarkUnknownQuarantined(context.Background(), 12, 50, "outcome_unknown", "eof"))

		// CommitRefreshTx: rowsAffected == 0 on journal update rolls back entire tx and returns error.
		mock.ExpectBegin()
		mock.ExpectQuery(`UPDATE account_cages\s+SET credential_version = credential_version \+ 1`).
			WithArgs(int64(50), int64(2)).
			WillReturnRows(sqlmock.NewRows([]string{"credential_version"}).AddRow(int64(3)))
		mock.ExpectExec(`UPDATE accounts\s+SET credentials`).
			WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectExec(`UPDATE oauth_refresh_journal\s+SET stage = 'committed'`).
			WillReturnResult(sqlmock.NewResult(0, 0))
		mock.ExpectRollback()
		_, applied, err := store.CommitRefreshTx(context.Background(), CommitRefreshTxInput{
			JournalID:             13,
			AccountID:             5,
			CageID:                50,
			BaseCredentialVersion: 2,
			NewCredentials:        map[string]any{"refresh_token": "rt-new"},
			NewTokenFingerprint:   ComputeRefreshTokenFingerprint("cid", "rt-new"),
		})
		require.Error(t, err)
		require.False(t, applied)
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("stale_pending_race_loss_does_not_quarantine_live_gate", func(t *testing.T) {
		now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
		walStore := newTrackAInMemWALStore(77, 2)
		walStore.quarantineErr = errors.New("oauth_refresh_journal 1 not pending (rows_affected=0)")
		walStore.entries = []*OAuthRefreshJournalEntry{{
			ID:                    1,
			AccountID:             33,
			CageID:                77,
			Platform:              PlatformOpenAI,
			TokenFingerprint:      ComputeRefreshTokenFingerprint("cid", "rt-raced"),
			Stage:                 RefreshJournalStagePending,
			BaseCredentialVersion: 2,
			CreatedAt:             now.Add(-5 * time.Minute),
			UpdatedAt:             now.Add(-5 * time.Minute),
		}}

		cageSvc := &BerthAccountCageService{}
		wal := NewBerthOAuthRefreshWAL(walStore, cageSvc)
		wal.nowFn = func() time.Time { return now }

		_, err := wal.ExecuteRefresh(context.Background(), WALRefreshRequest{
			AccountID:    33,
			Platform:     PlatformOpenAI,
			ClientID:     "cid",
			RefreshToken: "rt-raced",
		}, func(context.Context, *RefreshTraceTracker) (map[string]any, error) {
			return nil, errors.New("must not dial")
		})
		require.Error(t, err)
		require.False(t, errors.Is(err, ErrRefreshOutcomeUnknownQuarantined))
		require.NotEqual(t, CageGateStateQuarantined, cageSvc.LiveGate(77).Snapshot().State.String())
	})
}

func TestRetryAfterCooldownRFC9110(t *testing.T) {
	cause := errors.New("too many requests")

	// P0 RFC 9110 Rule: ONLY HTTP 429 returns non-nil; 503 MUST NEVER return a cooldown error!
	h503 := http.Header{}
	h503.Set("Retry-After", "30")
	require.Nil(t, ParseRetryAfterCooldown(http.StatusServiceUnavailable, h503, cause))
	require.Nil(t, ParseRetryAfterCooldown(http.StatusBadGateway, h503, cause))
	require.Nil(t, ParseRetryAfterCooldown(http.StatusInternalServerError, h503, cause))
	require.Nil(t, ParseRetryAfterCooldown(http.StatusOK, h503, cause))

	// 429 missing/unparseable/negative -> default 60s.
	cd := ParseRetryAfterCooldown(http.StatusTooManyRequests, nil, cause)
	require.NotNil(t, cd)
	require.Equal(t, 60*time.Second, cd.RetryAfter)
	require.ErrorIs(t, cd, cause)

	for _, raw := range []string{"", "not-a-number", "-15"} {
		h := http.Header{}
		if raw != "" {
			h.Set("Retry-After", raw)
		}
		got := ParseRetryAfterCooldown(http.StatusTooManyRequests, h, cause)
		require.NotNil(t, got)
		require.Equal(t, 60*time.Second, got.RetryAfter, "raw=%q", raw)
	}

	// Delta-seconds parsing + clamping [5s, 5m].
	casesSec := []struct {
		raw  string
		want time.Duration
	}{
		{"0", 5 * time.Second},
		{"2", 5 * time.Second},
		{"5", 5 * time.Second},
		{"45", 45 * time.Second},
		{"300", 5 * time.Minute},
		{"9999999999999", 5 * time.Minute},
	}
	for _, tc := range casesSec {
		h := http.Header{}
		h.Set("Retry-After", tc.raw)
		got := ParseRetryAfterCooldown(http.StatusTooManyRequests, h, cause)
		require.NotNil(t, got)
		require.Equal(t, tc.want, got.RetryAfter, "Retry-After=%q", tc.raw)
	}

	// Retry-After-Ms parsing + clamping [5s, 5m] + fallback when invalid.
	casesMs := []struct {
		ms   string
		sec  string
		want time.Duration
	}{
		{"500", "", 5 * time.Second},
		{"15000", "90", 15 * time.Second},
		{"600000", "", 5 * time.Minute},
		{"9999999999999999", "", 5 * time.Minute},
		{"invalid", "25", 25 * time.Second},
		{"-100", "35", 35 * time.Second},
	}
	for _, tc := range casesMs {
		h := http.Header{}
		h.Set("Retry-After-Ms", tc.ms)
		if tc.sec != "" {
			h.Set("Retry-After", tc.sec)
		}
		got := ParseRetryAfterCooldown(http.StatusTooManyRequests, h, cause)
		require.NotNil(t, got)
		require.Equal(t, tc.want, got.RetryAfter, "ms=%q sec=%q", tc.ms, tc.sec)
	}

	// HTTP-date (http.TimeFormat) parsing: future within range, far future clamped, past clamped.
	hDateMid := http.Header{}
	hDateMid.Set("Retry-After", time.Now().UTC().Add(30*time.Second).Format(http.TimeFormat))
	gotMid := ParseRetryAfterCooldown(http.StatusTooManyRequests, hDateMid, cause)
	require.NotNil(t, gotMid)
	require.GreaterOrEqual(t, gotMid.RetryAfter, 25*time.Second)
	require.LessOrEqual(t, gotMid.RetryAfter, 32*time.Second)

	hDateFar := http.Header{}
	hDateFar.Set("Retry-After", time.Now().UTC().Add(2*time.Hour).Format(http.TimeFormat))
	gotFar := ParseRetryAfterCooldown(http.StatusTooManyRequests, hDateFar, cause)
	require.NotNil(t, gotFar)
	require.Equal(t, 5*time.Minute, gotFar.RetryAfter)

	hDatePast := http.Header{}
	hDatePast.Set("Retry-After", time.Now().UTC().Add(-20*time.Second).Format(http.TimeFormat))
	gotPast := ParseRetryAfterCooldown(http.StatusTooManyRequests, hDatePast, cause)
	require.NotNil(t, gotPast)
	require.Equal(t, 5*time.Second, gotPast.RetryAfter)
}

func TestZoneHeartbeatCapabilityRollback(t *testing.T) {
	ctx := context.Background()

	t.Run("memory_store_replaces_capabilities_and_preserves_unrelated_metadata", func(t *testing.T) {
		zoneStore := NewMemoryZoneStore(true)
		zoneSvc := NewBerthZoneServiceWithStore(zoneStore)
		zones, err := zoneSvc.ListZones(ctx)
		require.NoError(t, err)

		node, err := zoneSvc.CreateNode(ctx, EdgeNode{
			Name:        "us-rollback-node",
			ZoneID:      zones[2].ID,
			Roles:       []string{EdgeRoleLanding},
			ConnectMode: ConnectModeReverseTunnel,
			Status:      EdgeNodeStatusActive,
			Meta:        json.RawMessage(`{"probe_https_base":"https://probe.example.com","agent_arch":"linux/amd64"}`),
		})
		require.NoError(t, err)

		// 1. 2.5.0 heartbeat advertises all 3 capabilities while preserving existing metadata.
		hb250, err := zoneSvc.RecordHeartbeat(ctx, node.ID, EdgeHeartbeatUpdate{
			Status:       EdgeNodeStatusActive,
			AgentVersion: "2.5.0",
			Meta:         json.RawMessage(`{"oauth_h1_isolated":true,"siwc_auth_mode":true,"zstd_request":true}`),
		}, time.Now())
		require.NoError(t, err)
		require.True(t, edgeNodeSupportsIsolatedOAuthH1(hb250))

		var m250 map[string]any
		require.NoError(t, json.Unmarshal(hb250.Meta, &m250))
		require.Equal(t, "https://probe.example.com", m250["probe_https_base"])
		require.Equal(t, "linux/amd64", m250["agent_arch"])
		require.Equal(t, "2.5.0", m250["agent_version"])
		require.Equal(t, true, m250["oauth_h1_isolated"])
		require.Equal(t, true, m250["siwc_auth_mode"])
		require.Equal(t, true, m250["zstd_request"])

		// 2. Partial capability update replaces omitted capabilities with false.
		hbPartial, err := zoneSvc.RecordHeartbeat(ctx, node.ID, EdgeHeartbeatUpdate{
			Status: EdgeNodeStatusActive,
			Meta:   json.RawMessage(`{"oauth_h1_isolated":true,"custom_tag":"kept"}`),
		}, time.Now())
		require.NoError(t, err)
		var mPartial map[string]any
		require.NoError(t, json.Unmarshal(hbPartial.Meta, &mPartial))
		require.Equal(t, "https://probe.example.com", mPartial["probe_https_base"])
		require.Equal(t, "linux/amd64", mPartial["agent_arch"])
		require.Equal(t, "kept", mPartial["custom_tag"])
		require.Equal(t, true, mPartial["oauth_h1_isolated"])
		require.Equal(t, false, mPartial["siwc_auth_mode"])
		require.Equal(t, false, mPartial["zstd_request"])

		// 3. Rollback to 2.4.0 omits meta capability flags -> all 3 MUST flip to false immediately!
		hb240, err := zoneSvc.RecordHeartbeat(ctx, node.ID, EdgeHeartbeatUpdate{
			Status:       EdgeNodeStatusActive,
			AgentVersion: "2.4.0",
		}, time.Now())
		require.NoError(t, err)
		require.False(t, edgeNodeSupportsIsolatedOAuthH1(hb240))

		var m240 map[string]any
		require.NoError(t, json.Unmarshal(hb240.Meta, &m240))
		require.Equal(t, "https://probe.example.com", m240["probe_https_base"])
		require.Equal(t, "linux/amd64", m240["agent_arch"])
		require.Equal(t, "2.4.0", m240["agent_version"])
		require.Equal(t, "kept", m240["custom_tag"])
		require.Equal(t, false, m240["oauth_h1_isolated"])
		require.Equal(t, false, m240["siwc_auth_mode"])
		require.Equal(t, false, m240["zstd_request"])

		// 4. Bare heartbeat (no Meta, no AgentVersion) after re-enabling 2.5.0 STILL clears stale true flags!
		_, err = zoneSvc.RecordHeartbeat(ctx, node.ID, EdgeHeartbeatUpdate{
			Status: EdgeNodeStatusActive,
			Meta:   json.RawMessage(`{"oauth_h1_isolated":true,"siwc_auth_mode":true,"zstd_request":true}`),
		}, time.Now())
		require.NoError(t, err)

		hbBare, err := zoneSvc.RecordHeartbeat(ctx, node.ID, EdgeHeartbeatUpdate{
			Status: EdgeNodeStatusActive,
		}, time.Now())
		require.NoError(t, err)
		require.False(t, edgeNodeSupportsIsolatedOAuthH1(hbBare))
		var mBare map[string]any
		require.NoError(t, json.Unmarshal(hbBare.Meta, &mBare))
		require.Equal(t, "https://probe.example.com", mBare["probe_https_base"])
		require.Equal(t, false, mBare["oauth_h1_isolated"])
		require.Equal(t, false, mBare["siwc_auth_mode"])
		require.Equal(t, false, mBare["zstd_request"])
	})

	t.Run("sql_store_query_resets_omitted_capabilities_while_preserving_other_meta", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		zoneSvc := NewBerthZoneService(db)
		now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

		cols := []string{
			"id", "name", "zone_id", "roles", "public_addr", "tunnel_addr", "mgmt_entry_addr",
			"connect_mode", "provider_region", "exit_ip", "exit_country_code", "exit_timezone",
			"exit_locale", "exit_asn_class", "pubkey_ed25519", "agent_cert_fingerprint", "status",
			"max_bytes_month", "used_bytes_month", "reserved_bytes_month", "last_heartbeat_at",
			"meta", "created_at", "updated_at",
		}
		returnedMeta := `{"probe_https_base":"https://probe.example.com","agent_version":"2.4.0","oauth_h1_isolated":false,"siwc_auth_mode":false,"zstd_request":false}`

		mock.ExpectQuery(`UPDATE berth_edge_nodes SET[\s\S]*jsonb_build_object\([\s\S]*'oauth_h1_isolated'[\s\S]*'siwc_auth_mode'[\s\S]*'zstd_request'[\s\S]*- 'oauth_h1_isolated' - 'siwc_auth_mode' - 'zstd_request'`).
			WithArgs(
				int64(9),
				EdgeNodeStatusActive,
				"", "", "", "", "",
				sqlmock.AnyArg(),
				now,
			).
			WillReturnRows(sqlmock.NewRows(cols).AddRow(
				int64(9), "us-node", int64(3), pq.StringArray{EdgeRoleLanding}, "", "", "",
				ConnectModeReverseTunnel, "", "1.2.3.4", "US", "America/Chicago",
				"en_US.UTF-8", "residential", "", "", EdgeNodeStatusActive,
				int64(0), int64(0), int64(0), now,
				[]byte(returnedMeta), now, now,
			))

		node, err := zoneSvc.RecordHeartbeat(ctx, 9, EdgeHeartbeatUpdate{
			Status:       EdgeNodeStatusActive,
			AgentVersion: "2.4.0",
		}, now)
		require.NoError(t, err)
		require.False(t, edgeNodeSupportsIsolatedOAuthH1(node))
		require.NoError(t, mock.ExpectationsWereMet())
	})
}

func TestRefreshWALConcurrentReauthCASProtection(t *testing.T) {
	ctx := context.Background()

	t.Run("predial_detects_concurrent_reauth_between_account_read_and_cage_load", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		store := NewPostgresOAuthRefreshWALStore(db)
		wal := NewBerthOAuthRefreshWAL(store, nil)

		// DB already has reauthorized refresh token "rt-reauth" (even with same or bumped credential_version).
		mock.ExpectQuery(`FROM account_cages c\s+JOIN accounts a ON a\.id = c\.account_id`).
			WithArgs(int64(101)).
			WillReturnRows(sqlmock.NewRows([]string{"id", "credential_version", "refresh_token", "client_id"}).
				AddRow(int64(501), int64(4), "rt-reauth", "cid-1"))

		// No committed journal row exists for the stale token "rt-stale".
		staleFP := ComputeRefreshTokenFingerprint("cid-1", "rt-stale")
		mock.ExpectQuery(`FROM oauth_refresh_journal`).
			WithArgs(PlatformOpenAI, staleFP).
			WillReturnRows(sqlmock.NewRows([]string{
				"id", "account_id", "cage_id", "platform", "token_fingerprint", "attempt_id",
				"stage", "base_credential_version", "new_credential_version", "new_token_fingerprint",
				"error_class", "error_detail", "retry_after_until", "created_at", "updated_at",
			}))

		dialed := false
		_, err = wal.ExecuteRefresh(ctx, WALRefreshRequest{
			AccountID:    101,
			Platform:     PlatformOpenAI,
			ClientID:     "cid-1",
			RefreshToken: "rt-stale",
		}, func(context.Context, *RefreshTraceTracker) (map[string]any, error) {
			dialed = true
			return map[string]any{"refresh_token": "rt-should-never-happen"}, nil
		})
		require.ErrorIs(t, err, ErrRefreshCredentialVersionConflict)
		require.False(t, dialed, "stale refresh token after concurrent reauth must abort before dialing upstream")
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("commit_tx_aborts_before_overwriting_when_db_refresh_token_changed_mid_flight", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		store := NewPostgresOAuthRefreshWALStore(db)
		oldFP := ComputeRefreshTokenFingerprint("cid-1", "rt-old")

		mock.ExpectBegin()
		mock.ExpectQuery(`SELECT COALESCE\(NULLIF\(BTRIM\(credentials->>'refresh_token'\), ''\), NULLIF\(BTRIM\(credentials->>'grok_refresh_token'\), ''\), ''\)[\s\S]*FROM accounts\s+WHERE id = \$1\s+FOR UPDATE`).
			WithArgs(int64(102)).
			WillReturnRows(sqlmock.NewRows([]string{"refresh_token", "client_id"}).
				AddRow("rt-reauth-midflight", "cid-1"))
		mock.ExpectRollback()

		newVer, applied, err := store.CommitRefreshTx(ctx, CommitRefreshTxInput{
			JournalID:                77,
			AccountID:                102,
			CageID:                   502,
			BaseCredentialVersion:    5,
			ExpectedClientID:         "cid-1",
			ExpectedTokenFingerprint: oldFP,
			NewCredentials:           map[string]any{"access_token": "stale-at", "refresh_token": "stale-new-rt"},
			NewTokenFingerprint:      ComputeRefreshTokenFingerprint("cid-1", "stale-new-rt"),
		})
		require.NoError(t, err)
		require.False(t, applied, "CommitRefreshTx MUST abort without updating account_cages or accounts on token mismatch")
		require.Zero(t, newVer)
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("commit_tx_succeeds_when_db_refresh_token_matches_expected_fingerprint", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		store := NewPostgresOAuthRefreshWALStore(db)
		oldFP := ComputeRefreshTokenFingerprint("cid-1", "rt-current")

		mock.ExpectBegin()
		mock.ExpectQuery(`FROM accounts\s+WHERE id = \$1\s+FOR UPDATE`).
			WithArgs(int64(103)).
			WillReturnRows(sqlmock.NewRows([]string{"refresh_token", "client_id"}).
				AddRow("rt-current", "cid-1"))
		mock.ExpectQuery(`UPDATE account_cages\s+SET credential_version = credential_version \+ 1`).
			WithArgs(int64(503), int64(2)).
			WillReturnRows(sqlmock.NewRows([]string{"credential_version"}).AddRow(int64(3)))
		mock.ExpectExec(`UPDATE accounts\s+SET credentials`).
			WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectExec(`UPDATE oauth_refresh_journal\s+SET stage = 'committed'`).
			WillReturnResult(sqlmock.NewResult(0, 1))
		mock.ExpectCommit()

		newVer, applied, err := store.CommitRefreshTx(ctx, CommitRefreshTxInput{
			JournalID:                78,
			AccountID:                103,
			CageID:                   503,
			BaseCredentialVersion:    2,
			ExpectedClientID:         "cid-1",
			ExpectedTokenFingerprint: oldFP,
			NewCredentials:           map[string]any{"access_token": "at-new", "refresh_token": "rt-rotated"},
			NewTokenFingerprint:      ComputeRefreshTokenFingerprint("cid-1", "rt-rotated"),
		})
		require.NoError(t, err)
		require.True(t, applied)
		require.Equal(t, int64(3), newVer)
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("normal_wal_rotation_still_returns_already_committed_even_when_db_token_advanced", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		store := NewPostgresOAuthRefreshWALStore(db)
		wal := NewBerthOAuthRefreshWAL(store, nil)

		oldFP := ComputeRefreshTokenFingerprint("cid-1", "rt-old")
		newFP := ComputeRefreshTokenFingerprint("cid-1", "rt-rotated")
		now := time.Now()

		mock.ExpectQuery(`FROM account_cages c\s+JOIN accounts a ON a\.id = c\.account_id`).
			WithArgs(int64(104)).
			WillReturnRows(sqlmock.NewRows([]string{"id", "credential_version", "refresh_token", "client_id"}).
				AddRow(int64(504), int64(3), "rt-rotated", "cid-1"))
		mock.ExpectQuery(`FROM oauth_refresh_journal`).
			WithArgs(PlatformOpenAI, oldFP).
			WillReturnRows(sqlmock.NewRows([]string{
				"id", "account_id", "cage_id", "platform", "token_fingerprint", "attempt_id",
				"stage", "base_credential_version", "new_credential_version", "new_token_fingerprint",
				"error_class", "error_detail", "retry_after_until", "created_at", "updated_at",
			}).AddRow(
				int64(88), int64(104), int64(504), PlatformOpenAI, oldFP, "att-1",
				RefreshJournalStageCommitted, int64(2), int64(3), newFP,
				"", "", nil, now, now,
			))

		res, err := wal.ExecuteRefresh(ctx, WALRefreshRequest{
			AccountID:    104,
			Platform:     PlatformOpenAI,
			ClientID:     "cid-1",
			RefreshToken: "rt-old",
		}, func(context.Context, *RefreshTraceTracker) (map[string]any, error) {
			return nil, errors.New("must not dial")
		})
		require.NoError(t, err)
		require.True(t, res.AlreadyCommitted)
		require.Equal(t, int64(3), res.NewCredentialVersion)
		require.NoError(t, mock.ExpectationsWereMet())
	})
}

func TestRefreshWALTransitionFailureHandling(t *testing.T) {
	ctx := context.Background()

	t.Run("mark_pre_send_aborted_failure_surfaces_stranded_pending_error", func(t *testing.T) {
		walStore := newTrackAInMemWALStore(801, 1)
		dbErr := errors.New("db connection dropped during abort")
		walStore.preSendAbortErr = dbErr
		wal := NewBerthOAuthRefreshWAL(walStore, nil)

		_, err := wal.ExecuteRefresh(ctx, WALRefreshRequest{
			AccountID:    201,
			Platform:     PlatformAnthropic,
			ClientID:     "cid",
			RefreshToken: "rt-presend-fail",
		}, func(context.Context, *RefreshTraceTracker) (map[string]any, error) {
			return nil, fmt.Errorf("%w: proxy lookup failed", ErrRefreshPreSend)
		})
		require.Error(t, err)
		require.ErrorIs(t, err, dbErr)
		require.ErrorIs(t, err, ErrRefreshPreSend)
		require.Contains(t, err.Error(), "pre_send_aborted")
		require.Equal(t, RefreshJournalStagePending, walStore.entries[0].Stage)
	})

	t.Run("mark_pre_send_aborted_failure_reconciles_already_committed_row", func(t *testing.T) {
		walStore := newTrackAInMemWALStore(802, 1)
		walStore.preSendAbortErr = errors.New("rows_affected=0")
		walStore.onMarkPreSendAbort = func(entries []*OAuthRefreshJournalEntry) {
			v := int64(2)
			entries[0].Stage = RefreshJournalStageCommitted
			entries[0].NewCredentialVersion = &v
			entries[0].NewTokenFingerprint = ComputeRefreshTokenFingerprint("cid", "rt-rotated")
		}
		wal := NewBerthOAuthRefreshWAL(walStore, nil)

		res, err := wal.ExecuteRefresh(ctx, WALRefreshRequest{
			AccountID:    202,
			Platform:     PlatformAnthropic,
			ClientID:     "cid",
			RefreshToken: "rt-presend-raced-commit",
		}, func(context.Context, *RefreshTraceTracker) (map[string]any, error) {
			return nil, &RefreshCooldownError{RetryAfter: 15 * time.Second, Err: errors.New("429")}
		})
		require.NoError(t, err)
		require.True(t, res.AlreadyCommitted)
		require.Equal(t, int64(2), res.NewCredentialVersion)
	})

	t.Run("mark_unknown_quarantined_failure_does_not_quarantine_live_gate_when_already_committed", func(t *testing.T) {
		walStore := newTrackAInMemWALStore(803, 1)
		walStore.quarantineErr = errors.New("rows_affected=0")
		walStore.onMarkUnknownQuarantined = func(entries []*OAuthRefreshJournalEntry) {
			v := int64(2)
			entries[0].Stage = RefreshJournalStageCommitted
			entries[0].NewCredentialVersion = &v
			entries[0].NewTokenFingerprint = ComputeRefreshTokenFingerprint("cid", "rt-committed-elsewhere")
		}
		cageSvc := &BerthAccountCageService{}
		wal := NewBerthOAuthRefreshWAL(walStore, cageSvc)

		res, err := wal.ExecuteRefresh(ctx, WALRefreshRequest{
			AccountID:    203,
			Platform:     PlatformOpenAI,
			ClientID:     "cid",
			RefreshToken: "rt-raced-commit",
		}, func(_ context.Context, tr *RefreshTraceTracker) (map[string]any, error) {
			tr.MarkConnected()
			return nil, io.ErrUnexpectedEOF
		})
		require.NoError(t, err)
		require.True(t, res.AlreadyCommitted)
		require.Equal(t, int64(2), res.NewCredentialVersion)
		require.NotEqual(t, CageGateStateQuarantined, cageSvc.LiveGate(803).Snapshot().State.String(),
			"LiveGate MUST NOT be quarantined when journal row was already committed")
	})

	t.Run("mark_unknown_quarantined_failure_quarantines_live_gate_only_when_reconciled_unknown_quarantined", func(t *testing.T) {
		walStore := newTrackAInMemWALStore(804, 1)
		walStore.quarantineErr = errors.New("rows_affected=0")
		walStore.onMarkUnknownQuarantined = func(entries []*OAuthRefreshJournalEntry) {
			entries[0].Stage = RefreshJournalStageUnknownQuarantined
		}
		cageSvc := &BerthAccountCageService{}
		wal := NewBerthOAuthRefreshWAL(walStore, cageSvc)

		_, err := wal.ExecuteRefresh(ctx, WALRefreshRequest{
			AccountID:    204,
			Platform:     PlatformOpenAI,
			ClientID:     "cid",
			RefreshToken: "rt-raced-quarantine",
		}, func(_ context.Context, tr *RefreshTraceTracker) (map[string]any, error) {
			tr.MarkConnected()
			return nil, io.ErrUnexpectedEOF
		})
		require.ErrorIs(t, err, ErrRefreshOutcomeUnknownQuarantined)
		require.Equal(t, CageGateStateQuarantined, cageSvc.LiveGate(804).Snapshot().State.String(),
			"LiveGate SHOULD be quarantined when reconciliation confirms row is unknown_quarantined")
	})

	t.Run("mark_unknown_quarantined_failure_on_db_error_does_not_blindly_quarantine_live_gate", func(t *testing.T) {
		walStore := newTrackAInMemWALStore(805, 1)
		dbErr := errors.New("db write timeout")
		walStore.quarantineErr = dbErr
		cageSvc := &BerthAccountCageService{}
		wal := NewBerthOAuthRefreshWAL(walStore, cageSvc)

		_, err := wal.ExecuteRefresh(ctx, WALRefreshRequest{
			AccountID:    205,
			Platform:     PlatformOpenAI,
			ClientID:     "cid",
			RefreshToken: "rt-db-err",
		}, func(_ context.Context, tr *RefreshTraceTracker) (map[string]any, error) {
			tr.MarkConnected()
			return nil, nil // exercises Step 4B nil credentials path too
		})
		require.Error(t, err)
		require.ErrorIs(t, err, dbErr)
		require.False(t, errors.Is(err, ErrRefreshOutcomeUnknownQuarantined))
		require.NotEqual(t, CageGateStateQuarantined, cageSvc.LiveGate(805).Snapshot().State.String())
	})
}

type walHardeningFailingProxyRepoStub struct {
	ProxyRepository
	err error
}

func (r *walHardeningFailingProxyRepoStub) GetByID(context.Context, int64) (*Proxy, error) {
	return nil, r.err
}

type stubRateLimitInnerExecutor struct {
	calls int
}

func (s *stubRateLimitInnerExecutor) CacheKey(*Account) string                { return "k" }
func (s *stubRateLimitInnerExecutor) CanRefresh(*Account) bool                { return true }
func (s *stubRateLimitInnerExecutor) NeedsRefresh(*Account, time.Duration) bool { return true }
func (s *stubRateLimitInnerExecutor) Refresh(context.Context, *Account) (map[string]any, error) {
	s.calls++
	return map[string]any{"access_token": "at"}, nil
}

func TestPreDispatchProxyLookupAndRateAdmissionWrapErrRefreshPreSend(t *testing.T) {
	ctx := context.Background()

	t.Run("oauth_service_proxy_lookup_failure_wraps_pre_send_and_never_quarantines_wal", func(t *testing.T) {
		proxyErr := errors.New("proxy db unreachable")
		svc := NewOAuthService(&walHardeningFailingProxyRepoStub{err: proxyErr}, nil)
		defer svc.Stop()

		pid := int64(42)
		acc := &Account{
			ID:       301,
			Platform: PlatformAnthropic,
			Type:     AccountTypeOAuth,
			ProxyID:  &pid,
			Credentials: map[string]any{
				"refresh_token": "rt-proxy-fail",
			},
		}

		walStore := newTrackAInMemWALStore(901, 1)
		cageSvc := &BerthAccountCageService{}
		wal := NewBerthOAuthRefreshWAL(walStore, cageSvc)

		_, err := wal.ExecuteRefresh(ctx, WALRefreshRequest{
			AccountID:    acc.ID,
			Platform:     acc.Platform,
			ClientID:     "claude-cid",
			RefreshToken: "rt-proxy-fail",
		}, func(tracedCtx context.Context, _ *RefreshTraceTracker) (map[string]any, error) {
			_, rErr := svc.RefreshAccountToken(tracedCtx, acc)
			return nil, rErr
		})
		require.Error(t, err)
		require.ErrorIs(t, err, ErrRefreshPreSend)
		require.ErrorIs(t, err, cage.ErrProxyUnavailable)
		require.False(t, errors.Is(err, ErrRefreshOutcomeUnknownQuarantined))
		require.Len(t, walStore.entries, 1)
		require.Equal(t, RefreshJournalStagePreSendAborted, walStore.entries[0].Stage)
		require.NotEqual(t, CageGateStateQuarantined, cageSvc.LiveGate(901).Snapshot().State.String())
	})

	t.Run("provider_rate_admission_skip_and_context_cancel_wrap_pre_send_and_never_quarantine_wal", func(t *testing.T) {
		// 1. Tripped provider state returns ErrRefreshPreSend + errRefreshSkipped.
		trippedState := &tokenRefreshProviderState{tripped: true}
		inner := &stubRateLimitInnerExecutor{}
		execTripped := &rateLimitedOAuthRefreshExecutor{
			OAuthRefreshExecutor: inner,
			acquireRate:          trippedState.acquireRate,
		}

		walStore1 := newTrackAInMemWALStore(902, 1)
		cageSvc := &BerthAccountCageService{}
		wal1 := NewBerthOAuthRefreshWAL(walStore1, cageSvc)
		_, err := wal1.ExecuteRefresh(ctx, WALRefreshRequest{
			AccountID:    302,
			Platform:     PlatformOpenAI,
			ClientID:     "cid",
			RefreshToken: "rt-rate-tripped",
		}, func(tracedCtx context.Context, _ *RefreshTraceTracker) (map[string]any, error) {
			return execTripped.Refresh(tracedCtx, &Account{ID: 302})
		})
		require.ErrorIs(t, err, ErrRefreshPreSend)
		require.ErrorIs(t, err, errRefreshSkipped)
		require.Zero(t, inner.calls)
		require.Equal(t, RefreshJournalStagePreSendAborted, walStore1.entries[0].Stage)
		require.NotEqual(t, CageGateStateQuarantined, cageSvc.LiveGate(902).Snapshot().State.String())

		// 2. Context cancellation while waiting on rateGate wraps ErrRefreshPreSend + context.Canceled.
		rateGate := newTokenRefreshRateGateWithInterval(time.Hour)
		require.NoError(t, rateGate.wait(context.Background())) // consume immediate slot
		activeState := &tokenRefreshProviderState{rateGate: rateGate}
		execWait := &rateLimitedOAuthRefreshExecutor{
			OAuthRefreshExecutor: inner,
			acquireRate:          activeState.acquireRate,
		}

		walStore2 := newTrackAInMemWALStore(903, 1)
		wal2 := NewBerthOAuthRefreshWAL(walStore2, cageSvc)
		cancelCtx, cancel := context.WithCancel(context.Background())
		_, err = wal2.ExecuteRefresh(context.Background(), WALRefreshRequest{
			AccountID:    303,
			Platform:     PlatformOpenAI,
			ClientID:     "cid",
			RefreshToken: "rt-rate-cancel",
		}, func(_ context.Context, _ *RefreshTraceTracker) (map[string]any, error) {
			cancel()
			return execWait.Refresh(cancelCtx, &Account{ID: 303})
		})
		require.ErrorIs(t, err, ErrRefreshPreSend)
		require.ErrorIs(t, err, context.Canceled)
		require.Zero(t, inner.calls)
		require.Equal(t, RefreshJournalStagePreSendAborted, walStore2.entries[0].Stage)
		require.NotEqual(t, CageGateStateQuarantined, cageSvc.LiveGate(903).Snapshot().State.String())
	})
}

func TestEdgeOAuthTimeoutDuringAsyncClaimVerificationIsPreSend(t *testing.T) {
	blockCh := make(chan struct{})
	enteredCh := make(chan struct{}, 2)
	edgeStore := &trackAAuthAndCageStore{
		MemoryEdgeLeaseStore: NewMemoryEdgeLeaseStore(nil),
		cageFound:            true,
		cageID:               950,
		gateEpoch:            2,
		gateState:            CageGateStateOpen,
		cageLocale:           "en_US.UTF-8",
	}
	leaseSvc, _, node := setupTrackAEdgeFixture(t, json.RawMessage(`{"oauth_h1_isolated":true}`), edgeStore)
	selector := strings.TrimSuffix(EdgeInternalProxyHost(node.ID), edgeInternalHostSuffix)

	// Enqueue succeeds (1st VerifyAccountEdgeLandingAuthorization call), then block on claim-time verification (2nd call).
	walStore := newTrackAInMemWALStore(950, 1)
	cageSvc := &BerthAccountCageService{}
	wal := NewBerthOAuthRefreshWAL(walStore, cageSvc)

	waitCtx, waitCancel := context.WithCancel(context.Background())
	defer waitCancel()

	// Start Edge poller that will enter claim-time auth verification once the task is queued.
	pollerTasksCh := make(chan []EdgeOAuthTask, 1)
	var verifyingTaskID string
	go func() {
		for i := 0; i < 200; i++ {
			leaseSvc.mu.RLock()
			list := leaseSvc.oauthTasksByNode[node.ID]
			if len(list) > 0 {
				verifyingTaskID = list[0].TaskID
			}
			leaseSvc.mu.RUnlock()
			if verifyingTaskID != "" {
				edgeStore.mu.Lock()
				edgeStore.authEnteredCh = enteredCh
				edgeStore.authBlockCh = blockCh
				edgeStore.mu.Unlock()
				pollerTasksCh <- leaseSvc.ListPendingOAuthTasksForNode(context.Background(), node.ID)
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		pollerTasksCh <- nil
	}()

	go func() {
		<-enteredCh
		// While task is in "verifying", CompleteOAuthTaskWithPhase MUST reject premature completion!
		_, compErr := leaseSvc.CompleteOAuthTaskWithPhase(node.ID, verifyingTaskID, "", 200, "{}", "", nil, "", "")
		if !errors.Is(compErr, ErrEdgeLeaseForbidden) {
			t.Errorf("expected ErrEdgeLeaseForbidden completing verifying task, got %v", compErr)
		}
		waitCancel()
	}()

	_, err := wal.ExecuteRefresh(context.Background(), WALRefreshRequest{
		AccountID:    401,
		Platform:     PlatformOpenAI,
		ClientID:     "cid",
		RefreshToken: "rt-verify-timeout",
	}, func(_ context.Context, _ *RefreshTraceTracker) (map[string]any, error) {
		req, rErr := http.NewRequestWithContext(waitCtx, http.MethodPost, "https://auth.openai.com/oauth/token", strings.NewReader("grant_type=refresh_token"))
		if rErr != nil {
			return nil, rErr
		}
		_, rErr = leaseSvc.ExecuteOAuthTaskSyncForAccount(waitCtx, selector, 401, req)
		return nil, rErr
	})
	close(blockCh)
	pollerTasks := <-pollerTasksCh

	require.ErrorIs(t, err, ErrRefreshPreSend, "timeout during async claim verification must be proven pre-send")
	require.False(t, errors.Is(err, ErrRefreshOutcomeUnknownQuarantined))
	require.Empty(t, pollerTasks, "cancelled verifying task must NEVER be returned to Edge")
	require.Len(t, walStore.entries, 1)
	require.Equal(t, RefreshJournalStagePreSendAborted, walStore.entries[0].Stage)
	require.NotEqual(t, CageGateStateQuarantined, cageSvc.LiveGate(950).Snapshot().State.String())
}
