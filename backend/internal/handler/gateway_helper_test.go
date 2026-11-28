package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	pkghttputil "github.com/jk-zhang-meta/berth/internal/pkg/httputil"
	"github.com/stretchr/testify/require"
)

// TestWrapReleaseOnDone_NoGoroutineLeak 验证 wrapReleaseOnDone 修复后不会泄露 goroutine
func TestWrapReleaseOnDone_NoGoroutineLeak(t *testing.T) {
	// 记录测试开始时的 goroutine 数量
	runtime.GC()
	time.Sleep(100 * time.Millisecond)
	initialGoroutines := runtime.NumGoroutine()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var releaseCount int32
	release := wrapReleaseOnDone(ctx, func() {
		atomic.AddInt32(&releaseCount, 1)
	})

	// 正常释放
	release()

	// 等待足够时间确保 goroutine 退出
	time.Sleep(200 * time.Millisecond)

	// 验证只释放一次
	if count := atomic.LoadInt32(&releaseCount); count != 1 {
		t.Errorf("expected release count to be 1, got %d", count)
	}

	// 强制 GC，清理已退出的 goroutine
	runtime.GC()
	time.Sleep(100 * time.Millisecond)

	// 验证 goroutine 数量没有增加（允许±2的误差，考虑到测试框架本身可能创建的 goroutine）
	finalGoroutines := runtime.NumGoroutine()
	if finalGoroutines > initialGoroutines+2 {
		t.Errorf("goroutine leak detected: initial=%d, final=%d, leaked=%d",
			initialGoroutines, finalGoroutines, finalGoroutines-initialGoroutines)
	}
}

// TestWrapReleaseOnDone_ContextCancellation 验证 context 取消时也能正确释放
func TestWrapReleaseOnDone_ContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())

	var releaseCount int32
	_ = wrapReleaseOnDone(ctx, func() {
		atomic.AddInt32(&releaseCount, 1)
	})

	// 取消 context，应该触发释放
	cancel()

	// 等待释放完成
	time.Sleep(100 * time.Millisecond)

	// 验证释放被调用
	if count := atomic.LoadInt32(&releaseCount); count != 1 {
		t.Errorf("expected release count to be 1, got %d", count)
	}
}

func TestWrapReleaseOnDone_AlreadyCancelledReleasesExactlyOnce(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	var releaseCount int32
	release := wrapReleaseOnDone(ctx, func() {
		atomic.AddInt32(&releaseCount, 1)
	})
	release()

	require.Eventually(t, func() bool {
		return atomic.LoadInt32(&releaseCount) == 1
	}, time.Second, time.Millisecond)
}

// TestWrapReleaseOnDone_MultipleCallsOnlyReleaseOnce 验证多次调用 release 只释放一次
func TestWrapReleaseOnDone_MultipleCallsOnlyReleaseOnce(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var releaseCount int32
	release := wrapReleaseOnDone(ctx, func() {
		atomic.AddInt32(&releaseCount, 1)
	})

	// 调用多次
	release()
	release()
	release()

	// 等待执行完成
	time.Sleep(100 * time.Millisecond)

	// 验证只释放一次
	if count := atomic.LoadInt32(&releaseCount); count != 1 {
		t.Errorf("expected release count to be 1, got %d", count)
	}
}

// TestWrapReleaseOnDone_NilReleaseFunc 验证 nil releaseFunc 不会 panic
func TestWrapReleaseOnDone_NilReleaseFunc(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	release := wrapReleaseOnDone(ctx, nil)

	if release != nil {
		t.Error("expected nil release function when releaseFunc is nil")
	}
}

// TestWrapReleaseOnDone_ConcurrentCalls 验证并发调用的安全性
func TestWrapReleaseOnDone_ConcurrentCalls(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var releaseCount int32
	release := wrapReleaseOnDone(ctx, func() {
		atomic.AddInt32(&releaseCount, 1)
	})

	// 并发调用 release
	const numGoroutines = 10
	for i := 0; i < numGoroutines; i++ {
		go release()
	}

	// 等待所有 goroutine 完成
	time.Sleep(200 * time.Millisecond)

	// 验证只释放一次
	if count := atomic.LoadInt32(&releaseCount); count != 1 {
		t.Errorf("expected release count to be 1, got %d", count)
	}
}

// BenchmarkWrapReleaseOnDone 性能基准测试
func BenchmarkWrapReleaseOnDone(b *testing.B) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		release := wrapReleaseOnDone(ctx, func() {})
		release()
	}
}

// TestWrapReleaseOnDone_DisconnectFirstHoldsSlotUntilUpstreamDrainFinishes verifies R10 P1 #2:
// When a client disconnects FIRST while a real upstream HTTP request is pending/draining under
// DetachUpstreamContext + UpstreamSlotFence, wrapReleaseOnDone MUST keep the account slot HELD
// (blocking sibling acquisition) until the upstream transport attempt finishes & releases!
func TestWrapReleaseOnDone_DisconnectFirstHoldsSlotUntilUpstreamDrainFinishes(t *testing.T) {
	headersPending := make(chan struct{})
	releaseUpstream := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(headersPending)
		select {
		case <-releaseUpstream:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()

	clientCtx, cancelClient := context.WithCancel(context.Background())
	fencedCtx := pkghttputil.WithUpstreamSlotFence(clientCtx)

	var slotHeld atomic.Bool
	slotHeld.Store(true)
	var releaseCount atomic.Int32
	accountRelease := wrapReleaseOnDone(fencedCtx, func() {
		releaseCount.Add(1)
		slotHeld.Store(false)
	})

	detached := pkghttputil.DetachUpstreamContext(fencedCtx, 5*time.Second)
	attemptCtx, attemptRelease := pkghttputil.NewUpstreamAttemptContext(detached, 5*time.Second)
	req, err := http.NewRequestWithContext(attemptCtx, http.MethodPost, srv.URL, nil)
	require.NoError(t, err)

	doDone := make(chan error, 1)
	go func() {
		resp, doErr := srv.Client().Do(req)
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		attemptRelease()
		doDone <- doErr
	}()

	select {
	case <-headersPending:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream did not receive request")
	}

	// Client disconnects FIRST while upstream headers are still pending (draining).
	cancelClient()
	time.Sleep(80 * time.Millisecond)

	// Account slot MUST STILL BE HELD (sibling cannot acquire while provider work runs)!
	require.True(t, slotHeld.Load(), "account slot must remain held during post-disconnect upstream drain")
	require.Equal(t, int32(0), releaseCount.Load())

	// Allow upstream to complete its response & release attempt.
	close(releaseUpstream)
	select {
	case doErr := <-doDone:
		require.NoError(t, doErr)
	case <-time.After(2 * time.Second):
		t.Fatal("draining upstream request did not complete")
	}

	// Slot MUST release cleanly once upstream transport finishes, and explicit handler defer is idempotent.
	require.Eventually(t, func() bool {
		return !slotHeld.Load() && releaseCount.Load() == 1
	}, time.Second, 5*time.Millisecond)
	accountRelease()
	require.Equal(t, int32(1), releaseCount.Load())
}
