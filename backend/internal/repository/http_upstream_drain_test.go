package repository

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	pkghttputil "github.com/jk-zhang-meta/berth/internal/pkg/httputil"
	"github.com/stretchr/testify/require"
)

func TestHTTPUpstreamDrainContinuousPingsCannotExtendBudget(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_ = http.NewResponseController(w).Flush()
		ticker := time.NewTicker(5 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-r.Context().Done():
				return
			case <-ticker.C:
				_, _ = io.WriteString(w, ": ping\n\n")
				_ = http.NewResponseController(w).Flush()
			}
		}
	}))
	defer srv.Close()
	client, cancelClient := context.WithCancel(context.Background())
	defer cancelClient()
	req, err := http.NewRequestWithContext(pkghttputil.DetachUpstreamContext(client), http.MethodGet, srv.URL, nil)
	require.NoError(t, err)
	resp, err := doUpstreamRequest(srv.Client(), req, 40*time.Millisecond)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	cancelClient()
	started := time.Now()
	body, err := io.ReadAll(resp.Body)
	require.Error(t, err)
	require.Contains(t, string(body), ": ping")
	require.Less(t, time.Since(started), time.Second)
}

func TestHTTPUpstreamDrainPreservesLateTerminalUsage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_ = http.NewResponseController(w).Flush()
		time.Sleep(20 * time.Millisecond)
		_, _ = io.WriteString(w, "data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":7}}\n\ndata: {\"type\":\"message_stop\"}\n\n")
	}))
	defer srv.Close()
	client, cancelClient := context.WithCancel(context.Background())
	defer cancelClient()
	req, err := http.NewRequestWithContext(pkghttputil.DetachUpstreamContext(client), http.MethodGet, srv.URL, nil)
	require.NoError(t, err)
	resp, err := doUpstreamRequest(srv.Client(), req, 200*time.Millisecond)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	cancelClient()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.True(t, strings.Contains(string(body), "output_tokens\":7") && strings.Contains(string(body), "message_stop"))
}

// TestCancelOnCloseBodyLeavesSlotFenceOnlyAfterUnderlyingClose verifies R11 P1 #2:
// Even when a client disconnects first while an upstream response body is actively being read,
// cancelOnCloseBody.Close() cancels the attempt context (for Go HTTP/1 connection reuse) and
// waits for the active Read AND underlying ReadCloser.Close() to finish BEFORE leaving
// UpstreamSlotFence so the account concurrency slot is NEVER released while provider I/O continues!
func TestCancelOnCloseBodyLeavesSlotFenceOnlyAfterUnderlyingClose(t *testing.T) {
	clientCtx, cancelClient := context.WithCancel(context.Background())
	defer cancelClient()
	fencedCtx := pkghttputil.WithUpstreamSlotFence(clientCtx)
	fence := pkghttputil.UpstreamSlotFenceFromContext(fencedCtx)

	var slotReleased atomic.Bool
	context.AfterFunc(fencedCtx, func() {
		fence.ReleaseOnClientCancel(func() {
			slotReleased.Store(true)
		})
	})

	detached := pkghttputil.DetachUpstreamContext(fencedCtx, 5*time.Second)
	attemptCtx, abortAttempt, finishAttempt := pkghttputil.NewUpstreamAttemptLifecycle(detached, 5*time.Second)

	readEntered := make(chan struct{})
	allowCloseDone := make(chan struct{})
	closeEntered := make(chan struct{})

	rawBody := &blockingCloseTestBody{
		ctx:            attemptCtx,
		readEntered:    readEntered,
		closeEntered:   closeEntered,
		allowCloseDone: allowCloseDone,
	}
	wrapped := &cancelOnCloseBody{
		ReadCloser: rawBody,
		cancel:     abortAttempt,
		afterClose: finishAttempt,
	}

	readDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 16)
		_, rErr := wrapped.Read(buf)
		readDone <- rErr
	}()
	<-readEntered

	// Client disconnects FIRST while active Read is in flight.
	cancelClient()
	time.Sleep(40 * time.Millisecond)
	require.False(t, slotReleased.Load(), "slot must remain held after disconnect while body is still open")

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- wrapped.Close()
	}()
	<-readDone
	<-closeEntered

	// Even AFTER b.cancel() ran and active Read returned, underlying ReadCloser.Close() has not
	// finished yet -> slot MUST STILL BE HELD!
	time.Sleep(40 * time.Millisecond)
	require.False(t, slotReleased.Load(), "slot must remain held until underlying ReadCloser.Close() finishes")

	close(allowCloseDone)
	require.NoError(t, <-closeDone)
	require.Eventually(t, slotReleased.Load, time.Second, 5*time.Millisecond, "slot must release once underlying ReadCloser.Close() completes")
}

type blockingCloseTestBody struct {
	ctx            context.Context
	readEntered    chan struct{}
	closeEntered   chan struct{}
	allowCloseDone chan struct{}
}

func (b *blockingCloseTestBody) Read([]byte) (int, error) {
	close(b.readEntered)
	<-b.ctx.Done()
	return 0, b.ctx.Err()
}

func (b *blockingCloseTestBody) Close() error {
	close(b.closeEntered)
	<-b.allowCloseDone
	return nil
}
