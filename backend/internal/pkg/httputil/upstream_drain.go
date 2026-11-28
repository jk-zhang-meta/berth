package httputil

import (
	"context"
	"errors"
	"sync"
	"time"
)

const DefaultUpstreamDrainTimeout = 180 * time.Second

// ErrAccountSlotLost marks a gateway request whose Redis account concurrency slot
// was lost or exceeded its unconfirmed TTL deadline. Upstream attempts MUST cancel
// immediately rather than entering the billing drain window!
var ErrAccountSlotLost = errors.New("account concurrency slot lost")

type upstreamDrainKey struct{}
type upstreamDrainPolicy struct {
	client  context.Context
	timeout time.Duration
}

type upstreamSlotFenceKey struct{}

// UpstreamSlotFence coordinates gateway account/user concurrency slot release with
// detached upstream HTTP transport attempts so a client disconnect can NEVER release
// an account slot back to Redis while an upstream HTTP request is still in-flight or
// draining for billing!
//
// Invariant enforced under mu:
//   - While active > 0, ReleaseOnClientCancel/ReleaseOnReturn defers slot release until
//     active drops to 0 (when the upstream attempt finishes / response body closes).
//   - Once clientReleased == true (client cancelled while active == 0), any racing
//     TryEnter returns false so NewUpstreamAttemptContext immediately cancels before
//     sending any bytes upstream.
type UpstreamSlotFence struct {
	mu             sync.Mutex
	active         int
	clientReleased bool
	slotLost       bool
	nextAbortID    uint64
	abortFuncs     map[uint64]context.CancelFunc
	deferred       []func()
}

// WithUpstreamSlotFence attaches a request-scoped UpstreamSlotFence to ctx.
// Because DetachUpstreamContext uses context.WithoutCancel, the fence automatically
// propagates into detached upstream HTTP transport attempts.
func WithUpstreamSlotFence(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, ok := ctx.Value(upstreamSlotFenceKey{}).(*UpstreamSlotFence); ok {
		return ctx
	}
	return context.WithValue(ctx, upstreamSlotFenceKey{}, &UpstreamSlotFence{})
}

// UpstreamSlotFenceFromContext returns the request's UpstreamSlotFence, if any.
func UpstreamSlotFenceFromContext(ctx context.Context) *UpstreamSlotFence {
	if ctx == nil {
		return nil
	}
	fence, _ := ctx.Value(upstreamSlotFenceKey{}).(*UpstreamSlotFence)
	return fence
}

// TryEnter registers an in-flight upstream transport attempt. Returns false if the
// request's client-disconnect slot release has already completed or slot ownership
// was lost, meaning no new upstream attempt may begin without holding accounted capacity.
func (f *UpstreamSlotFence) TryEnter() bool {
	_, ok := f.TryEnterWithAbort(nil)
	return ok
}

// TryEnterWithAbort registers an in-flight upstream attempt along with an abort callback
// invoked immediately if account concurrency slot ownership is lost later (including
// AFTER a client disconnect has already armed a post-disconnect billing drain window!).
func (f *UpstreamSlotFence) TryEnterWithAbort(abort context.CancelFunc) (uint64, bool) {
	if f == nil {
		return 0, true
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.clientReleased || f.slotLost {
		return 0, false
	}
	f.active++
	f.nextAbortID++
	id := f.nextAbortID
	if abort != nil {
		if f.abortFuncs == nil {
			f.abortFuncs = make(map[uint64]context.CancelFunc)
		}
		f.abortFuncs[id] = abort
	}
	return id, true
}

// IsSlotLost reports whether account slot ownership has been lost for this request.
func (f *UpstreamSlotFence) IsSlotLost() bool {
	if f == nil {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.slotLost
}

// SignalSlotLoss marks the request's account concurrency slot lost and IMMEDIATELY
// aborts every active or draining upstream HTTP attempt registered on this fence,
// overriding any already-armed post-client-disconnect drain timer!
func (f *UpstreamSlotFence) SignalSlotLoss() {
	if f == nil {
		return
	}
	f.mu.Lock()
	f.slotLost = true
	var toAbort []context.CancelFunc
	if len(f.abortFuncs) > 0 {
		toAbort = make([]context.CancelFunc, 0, len(f.abortFuncs))
		for id, fn := range f.abortFuncs {
			if fn != nil {
				toAbort = append(toAbort, fn)
			}
			delete(f.abortFuncs, id)
		}
	}
	f.mu.Unlock()
	for _, fn := range toAbort {
		fn()
	}
}

// Leave marks an upstream transport attempt finished (error or response body closed).
// When the final active attempt finishes, any deferred slot releases execute immediately.
func (f *UpstreamSlotFence) Leave() {
	f.LeaveWithAbort(0)
}

// LeaveWithAbort unregisters an attempt's slot-loss abort hook and leaves the fence.
func (f *UpstreamSlotFence) LeaveWithAbort(abortID uint64) {
	if f == nil {
		return
	}
	f.mu.Lock()
	if abortID != 0 && f.abortFuncs != nil {
		delete(f.abortFuncs, abortID)
	}
	if f.active > 0 {
		f.active--
	}
	var toRun []func()
	if f.active == 0 && len(f.deferred) > 0 {
		toRun = f.deferred
		f.deferred = nil
	}
	f.mu.Unlock()
	for _, fn := range toRun {
		fn()
	}
}

// ReleaseOnClientCancel is invoked when the client request context cancels.
// If any upstream transport attempt is currently active/draining, release is deferred
// until Leave() drops active to 0 (keeping capacity accounted & renewed throughout drain).
// If no upstream attempt is active, clientReleased is set and release executes immediately.
func (f *UpstreamSlotFence) ReleaseOnClientCancel(fn func()) {
	if fn == nil {
		return
	}
	if f == nil {
		fn()
		return
	}
	f.mu.Lock()
	f.clientReleased = true
	if f.active > 0 {
		f.deferred = append(f.deferred, fn)
		f.mu.Unlock()
		return
	}
	f.mu.Unlock()
	fn()
}

// ReleaseOnReturn is invoked when the handler explicitly releases a slot (normal exit or
// failover retry). It defers release if an upstream attempt is still open, without marking
// clientReleased so healthy failover retries on the same request can still start attempts.
func (f *UpstreamSlotFence) ReleaseOnReturn(fn func()) {
	if fn == nil {
		return
	}
	if f == nil {
		fn()
		return
	}
	f.mu.Lock()
	if f.active > 0 {
		f.deferred = append(f.deferred, fn)
		f.mu.Unlock()
		return
	}
	f.mu.Unlock()
	fn()
}

// DetachUpstreamContext keeps billing reads alive after the client leaves. It
// records the original cancellation signal without starting a timer or changing
// existing construction-time release semantics. The transport owns the actual
// attempt lifetime and installs the bounded drain when sending the request.
func DetachUpstreamContext(ctx context.Context, timeout ...time.Duration) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	policy := upstreamDrainPolicy{client: ctx}
	if previous, ok := ctx.Value(upstreamDrainKey{}).(upstreamDrainPolicy); ok {
		policy = previous
	}
	if len(timeout) > 0 && timeout[0] > 0 {
		policy.timeout = timeout[0]
	}
	return context.WithValue(context.WithoutCancel(ctx), upstreamDrainKey{}, policy)
}

// NewUpstreamAttemptContext starts a total drain budget when the original client
// context is cancelled. Incoming bytes do not extend this budget. Until then the
// request may stream for arbitrarily long, and late usage remains readable
// throughout the drain window. release must run on error or response-body close.
func NewUpstreamAttemptContext(parent context.Context, defaultTimeout time.Duration) (context.Context, context.CancelFunc) {
	ctx, _, finish := NewUpstreamAttemptLifecycle(parent, defaultTimeout)
	return ctx, finish
}

// NewUpstreamAttemptLifecycle separates cancelling an in-flight HTTP attempt (`abort`,
// needed before acquiring a body read lock for Go HTTP/1 connection reuse) from leaving
// the request's UpstreamSlotFence (`finish`, called ONLY AFTER any active Read returns
// and the underlying response body has closed so capacity is never returned early!).
func NewUpstreamAttemptLifecycle(parent context.Context, defaultTimeout time.Duration) (context.Context, context.CancelFunc, func()) {
	ctx, cancel := context.WithCancel(parent)
	fence := UpstreamSlotFenceFromContext(parent)
	var mu sync.Mutex
	var timer *time.Timer
	var stopAfter func() bool
	closed := false
	abort := func() {
		mu.Lock()
		closed = true
		s := stopAfter
		stopAfter = nil
		t := timer
		timer = nil
		mu.Unlock()
		if s != nil {
			s()
		}
		if t != nil {
			t.Stop()
		}
		cancel()
	}
	abortID, entered := fence.TryEnterWithAbort(abort)
	if !entered {
		abort()
		return ctx, abort, abort
	}
	var leaveOnce sync.Once
	leaveFence := func() {
		leaveOnce.Do(func() {
			fence.LeaveWithAbort(abortID)
		})
	}
	policy, ok := parent.Value(upstreamDrainKey{}).(upstreamDrainPolicy)
	if !ok || policy.client.Done() == nil {
		return ctx, abort, func() {
			abort()
			leaveFence()
		}
	}
	if errors.Is(context.Cause(policy.client), ErrAccountSlotLost) || fence.IsSlotLost() {
		abort()
		leaveFence()
		return ctx, abort, func() {
			abort()
			leaveFence()
		}
	}
	timeout := policy.timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	if timeout <= 0 {
		timeout = DefaultUpstreamDrainTimeout
	}
	startDrain := func() {
		mu.Lock()
		defer mu.Unlock()
		if !closed {
			// Loss of account concurrency slot ownership MUST abort the live upstream HTTP
			// attempt immediately (even while response headers are pending), bypassing any
			// post-client-disconnect billing drain window!
			if errors.Is(context.Cause(policy.client), ErrAccountSlotLost) || fence.IsSlotLost() {
				cancel()
				return
			}
			timer = time.AfterFunc(timeout, cancel)
		}
	}
	stopFn := context.AfterFunc(policy.client, startDrain)
	mu.Lock()
	if closed {
		mu.Unlock()
		stopFn()
	} else {
		stopAfter = stopFn
		mu.Unlock()
	}
	finish := func() {
		abort()
		leaveFence()
	}
	return ctx, abort, finish
}
