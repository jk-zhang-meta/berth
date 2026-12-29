package edge

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jk-zhang-meta/berth/internal/pkg/edgeproto"
)

var (
	ErrGrantConcurrencyLimit = errors.New("edge: landing grant concurrency limit exceeded")
	ErrGrantRPMLimit         = errors.New("edge: landing grant RPM limit exceeded")
	ErrLandingNodeMismatch   = errors.New("edge: lease landing_node_id does not match this node")
	ErrMissingLandingGrant   = errors.New("edge: tenant landing lease requires a positive grant_id")
	ErrStreamRevoked         = errors.New("edge: active stream terminated by revocation or snapshot expiry")
)

// GrantLimits configures per-grant runtime concurrency and RPM enforcement at Landing.
type GrantLimits struct {
	MaxConcurrency int
	MaxRPM         int
}

// SliceRefiller requests the next disjoint byte slice for grantID from Berth Central
// using the caller's durably persisted idempotent operationID.
type SliceRefiller func(ctx context.Context, grantID int64, wantBytes int64, operationID string) (sliceID string, grantedBytes int64, expiresAt time.Time, err error)

type rpmWindow struct {
	mu         sync.Mutex
	timestamps []int64
}

func (w *rpmWindow) allow(limit int, now time.Time) bool {
	if limit <= 0 {
		return true
	}
	cutoff := now.Add(-time.Minute).UnixNano()
	nowNs := now.UnixNano()
	w.mu.Lock()
	defer w.mu.Unlock()
	kept := w.timestamps[:0]
	for _, ts := range w.timestamps {
		if ts > cutoff {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= limit {
		w.timestamps = kept
		return false
	}
	w.timestamps = append(kept, nowNs)
	return true
}

type activeStreamEntry struct {
	id         uint64
	claims     *edgeproto.SessionLeaseClaims
	cancel     context.CancelCauseFunc
	cbMu       sync.Mutex
	disarmed   bool
	onRevoke   func(reason error)
	revokeOnce sync.Once
}

func (e *activeStreamEntry) terminate(reason error) {
	e.revokeOnce.Do(func() {
		if e.cancel != nil {
			e.cancel(reason)
		}
		e.cbMu.Lock()
		if !e.disarmed && e.onRevoke != nil {
			e.onRevoke(reason)
		}
		e.cbMu.Unlock()
	})
}

// disarm prevents any future revocation sweep from invoking onRevoke AND synchronously
// joins any in-flight onRevoke call before Release returns (so captured ResponseControllers
// can NEVER be touched after the HTTP handler exits!).
func (e *activeStreamEntry) disarm() {
	e.cbMu.Lock()
	e.disarmed = true
	e.onRevoke = nil
	e.cbMu.Unlock()
}

// AdmissionGate is the SINGLE fenced admission authority shared across HTTP, SSE,
// WebSocket, and Compat execution paths (Codex Blockers #1.1, #1.2, #1.5):
//   - Verifies Ed25519 lease signature + bound claims + landing node match
//   - Enforces fresh Central-signed RevocationSnapshot (fails closed when missing/stale)
//   - Tracks all active streams by (lease_id, grant_id, cage_id, api_key_id) and
//     immediately terminates live HTTP/SSE/WS streams on revocation or snapshot staleness
//   - Enforces per-grant concurrency, RPM, and durable pre-debited disjoint byte-slice WAL
type AdmissionGate struct {
	centralPubKey ed25519.PublicKey
	wal           *edgeproto.GrantWAL
	refiller      SliceRefiller
	sliceBytes    int64
	lowWatermark  int64
	nowFn         func() time.Time

	mu                sync.RWMutex
	snapshot          *edgeproto.RevocationSnapshot
	snapRefresher     func(ctx context.Context) (*edgeproto.RevocationSnapshot, error)
	snapRefreshMu     sync.Mutex
	grantLimits       map[int64]GrantLimits
	grantPolicyLoaded bool
	grantInflight     map[int64]int
	grantRPM          map[int64]*rpmWindow
	refillSemByGrant  map[int64]chan struct{}
	activeStreams     map[uint64]*activeStreamEntry
	nextStreamID      atomic.Uint64
}

// NewAdmissionGate constructs a single fenced AdmissionGate.
// wal and refiller may be nil on pure Ingress Relay nodes (which verify leases &
// revocations without performing Landing byte-slice debiting).
func NewAdmissionGate(
	centralPubKey ed25519.PublicKey,
	wal *edgeproto.GrantWAL,
	refiller SliceRefiller,
	sliceBytes, lowWatermark int64,
) *AdmissionGate {
	if sliceBytes <= 0 {
		sliceBytes = DefaultGrantSliceBytes
	}
	if lowWatermark <= 0 {
		lowWatermark = min(DefaultGrantLowWatermark, sliceBytes/4)
	}
	return &AdmissionGate{
		centralPubKey:    centralPubKey,
		wal:              wal,
		refiller:         refiller,
		sliceBytes:       sliceBytes,
		lowWatermark:     lowWatermark,
		nowFn:            time.Now,
		grantLimits:      make(map[int64]GrantLimits),
		grantInflight:    make(map[int64]int),
		grantRPM:         make(map[int64]*rpmWindow),
		refillSemByGrant: make(map[int64]chan struct{}),
		activeStreams:    make(map[uint64]*activeStreamEntry),
	}
}

// SetNowFunc overrides the clock for deterministic unit tests.
func (g *AdmissionGate) SetNowFunc(fn func() time.Time) {
	if fn != nil {
		g.nowFn = fn
	}
}

// SetSnapshotRefresher configures an on-demand Central snapshot fetcher invoked
// strictly when a validly-signed lease carries a newer rev_seq than Edge's local
// snapshot (ErrRevocationSnapshotBehind), preventing false 503s right after a
// sibling lease release while remaining strictly fail-closed on stale/missing snapshots.
func (g *AdmissionGate) SetSnapshotRefresher(fn func(ctx context.Context) (*edgeproto.RevocationSnapshot, error)) {
	g.mu.Lock()
	g.snapRefresher = fn
	g.mu.Unlock()
}

// SetGrantLimits configures concurrency/RPM caps for a landing grant.
func (g *AdmissionGate) SetGrantLimits(grantID int64, limits GrantLimits) {
	g.mu.Lock()
	g.grantLimits[grantID] = limits
	g.grantPolicyLoaded = true
	g.mu.Unlock()
}

// ReplaceGrantLimits replaces the full landing grant limit map and enables fail-closed missing-grant checks.
func (g *AdmissionGate) ReplaceGrantLimits(limits map[int64]GrantLimits) {
	g.mu.Lock()
	g.grantLimits = make(map[int64]GrantLimits, len(limits))
	for k, v := range limits {
		g.grantLimits[k] = v
	}
	g.grantPolicyLoaded = true
	g.mu.Unlock()
}

// UpdateSnapshot verifies a signed Central RevocationSnapshot, installs it if
// monotonic, updates WAL revocations, and IMMEDIATELY terminates any active
// HTTP/SSE/WS streams invalidated by the new snapshot!
func (g *AdmissionGate) UpdateSnapshot(snap *edgeproto.RevocationSnapshot) error {
	now := g.nowFn()
	if err := edgeproto.VerifyRevocationSnapshot(g.centralPubKey, snap, now); err != nil {
		return err
	}

	var toTerminate []*activeStreamEntry
	var termReasons []error

	g.mu.Lock()
	if g.snapshot != nil {
		older := snap.Seq < g.snapshot.Seq ||
			(snap.Seq == g.snapshot.Seq && (snap.IssuedAt < g.snapshot.IssuedAt ||
				(snap.IssuedAt == g.snapshot.IssuedAt && snap.ValidUntil < g.snapshot.ValidUntil)))
		if older {
			g.mu.Unlock()
			return edgeproto.ErrRevocationSnapshotBehind
		}
		if snap.Seq == g.snapshot.Seq && snap.IssuedAt == g.snapshot.IssuedAt && snap.ValidUntil == g.snapshot.ValidUntil {
			curCanon, cErr := g.snapshot.CanonicalBytes()
			newCanon, nErr := snap.CanonicalBytes()
			if cErr != nil || nErr != nil || !bytes.Equal(curCanon, newCanon) {
				g.mu.Unlock()
				return edgeproto.ErrRevocationSnapshotBehind
			}
			g.mu.Unlock()
			return nil
		}
	}
	cp := *snap
	g.snapshot = &cp

	for _, st := range g.activeStreams {
		if err := cp.IsAuthorized(st.claims, now); err != nil {
			toTerminate = append(toTerminate, st)
			termReasons = append(termReasons, err)
		}
	}
	g.mu.Unlock()

	if g.wal != nil {
		for _, gid := range snap.RevokedGrantIDs {
			_ = g.wal.RevokeGrant(gid)
		}
	}
	for i, st := range toTerminate {
		st.terminate(fmt.Errorf("%w: %v", ErrStreamRevoked, termReasons[i]))
	}
	return nil
}

// SweepFreshness checks all active streams against the current snapshot and wall clock.
// If the revocation snapshot is missing or expired (stale), ALL active streams are
// immediately terminated fail-closed (Codex Blocker #1.2).
func (g *AdmissionGate) SweepFreshness() int {
	now := g.nowFn()
	var toTerminate []*activeStreamEntry
	var termReasons []error

	g.mu.RLock()
	snap := g.snapshot
	for _, st := range g.activeStreams {
		if err := snap.IsAuthorized(st.claims, now); err != nil {
			toTerminate = append(toTerminate, st)
			termReasons = append(termReasons, err)
		}
	}
	g.mu.RUnlock()

	for i, st := range toTerminate {
		st.terminate(fmt.Errorf("%w: %v", ErrStreamRevoked, termReasons[i]))
	}
	return len(toTerminate)
}

// StartFreshnessWatchdog periodically runs SweepFreshness until ctx is cancelled.
func (g *AdmissionGate) StartFreshnessWatchdog(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 500 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			g.SweepFreshness()
		}
	}
}

// ActiveStreamCount returns the number of currently admitted active streams.
func (g *AdmissionGate) ActiveStreamCount() int {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return len(g.activeStreams)
}

func (g *AdmissionGate) getGrantRefillSem(grantID int64) chan struct{} {
	g.mu.Lock()
	defer g.mu.Unlock()
	sem, ok := g.refillSemByGrant[grantID]
	if !ok {
		sem = make(chan struct{}, 1)
		g.refillSemByGrant[grantID] = sem
	}
	return sem
}

func (g *AdmissionGate) ensureSliceCapacity(ctx context.Context, grantID int64, minNeeded int64) error {
	if g.wal == nil || grantID <= 0 {
		return nil
	}
	if g.wal.PendingRefillOp(grantID) == "" && !g.wal.NeedsRefillAt(grantID, max(g.lowWatermark, minNeeded), g.nowFn()) {
		return nil
	}
	if g.refiller == nil {
		return nil
	}
	refillSem := g.getGrantRefillSem(grantID)
	select {
	case refillSem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		<-refillSem
		return err
	}

	if g.wal.PendingRefillOp(grantID) == "" && !g.wal.NeedsRefillAt(grantID, max(g.lowWatermark, minNeeded), g.nowFn()) {
		<-refillSem
		return nil
	}
	syncOnlyFirst := g.wal.HasExpiredLocalBalance(grantID, g.nowFn())
	want := max(g.sliceBytes, minNeeded)
	// Run the refill RPC + WAL write in a detached goroutine that OWNS refillSem until completion,
	// decoupled from caller cancellation so Central's committed slice is ALWAYS persisted to WAL
	// and concurrent refills remain strictly serialized per grant!
	done := make(chan error, 1)
	go func() {
		defer func() { <-refillSem }()
		rpcCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		// 1. If unused local bytes are trapped behind a stale cached expiry, sync authoritative
		//    expiry independently (empty operation_id + wal.SyncExpiry) WITHOUT touching any
		//    durable pending refill operation_id!
		if syncOnlyFirst {
			_, _, exp, sErr := g.refiller(rpcCtx, grantID, 0, "")
			if sErr == nil {
				if aErr := g.wal.SyncExpiry(grantID, exp); aErr != nil {
					done <- aErr
					return
				}
			}
		}
		// 2. If a prior pending refill operation_id exists (e.g., lost reply after Central commit),
		//    replay THAT exact operation_id first so committed bytes are recovered idempotently
		//    exactly once even when Central's remaining quota is 0!
		existingPendingOp := g.wal.PendingRefillOp(grantID)
		needsRefillNow := g.wal.NeedsRefillAt(grantID, max(g.lowWatermark, minNeeded), g.nowFn())
		if existingPendingOp == "" && !needsRefillNow {
			done <- nil
			return
		}
		opID := existingPendingOp
		if opID == "" {
			var oErr error
			opID, oErr = g.wal.GetOrCreatePendingRefillOp(grantID)
			if oErr != nil {
				if g.wal.RemainingAt(grantID, g.nowFn()) >= minNeeded {
					done <- nil
					return
				}
				done <- oErr
				return
			}
		}
		sliceID, granted, exp, rErr := g.refiller(rpcCtx, grantID, want, opID)
		if rErr != nil {
			// Decide current admission strictly against minNeeded: if recovered/existing
			// balance already covers minNeeded, treat proactive refill failure as best-effort!
			if g.wal.RemainingAt(grantID, g.nowFn()) >= minNeeded {
				done <- nil
				return
			}
			done <- rErr
			return
		}
		if granted == 0 {
			if aErr := g.wal.SyncExpiry(grantID, exp); aErr != nil {
				done <- aErr
				return
			}
			if g.wal.RemainingAt(grantID, g.nowFn()) >= minNeeded {
				done <- nil
				return
			}
			done <- edgeproto.ErrGrantSliceExhausted
			return
		}
		if granted < 0 {
			if g.wal.RemainingAt(grantID, g.nowFn()) >= minNeeded {
				done <- nil
				return
			}
			done <- edgeproto.ErrGrantSliceExhausted
			return
		}
		done <- g.wal.AddSlice(sliceID, grantID, granted, exp)
	}()
	select {
	case rErr := <-done:
		return rErr
	case <-ctx.Done():
		return ctx.Err()
	}
}

// AdmittedStream represents a live stream fenced by AdmissionGate.
type AdmittedStream struct {
	gate                 *AdmissionGate
	id                   uint64
	entry                *activeStreamEntry
	claims               *edgeproto.SessionLeaseClaims
	countedGrantInflight bool
	ctx                  context.Context
	cancel               context.CancelCauseFunc
	releaseOnce          sync.Once
}

// Context returns the stream's cancellable context (cancelled immediately on revocation/stale snapshot).
func (s *AdmittedStream) Context() context.Context { return s.ctx }

// Claims returns the verified Ed25519 SessionLeaseClaims for this stream.
func (s *AdmittedStream) Claims() *edgeproto.SessionLeaseClaims { return s.claims }

// PreDebit durably pre-debits exactly chunkBytes BEFORE forwarding in either direction.
// Uses PreDebitSettled because callers do not refund these debits, preventing unbounded
// activeDebits map growth under sustained traffic.
func (s *AdmittedStream) PreDebit(ctx context.Context, chunkBytes int64) (string, error) {
	if s.gate.wal == nil || s.claims.GrantID <= 0 || chunkBytes <= 0 {
		return "", nil
	}
	if err := s.ctx.Err(); err != nil {
		return "", context.Cause(s.ctx)
	}
	now := s.gate.nowFn()
	if debitID, err := s.gate.wal.PreDebitSettled(s.claims.GrantID, chunkBytes, now); err == nil {
		// Proactively trigger refill if below low watermark (best-effort).
		if s.gate.wal.NeedsRefillAt(s.claims.GrantID, s.gate.lowWatermark, now) {
			_ = s.gate.ensureSliceCapacity(ctx, s.claims.GrantID, chunkBytes)
		}
		return debitID, nil
	} else if !errors.Is(err, edgeproto.ErrGrantSliceExhausted) {
		return "", err
	}

	// Refill synchronously and retry once.
	if err := s.gate.ensureSliceCapacity(ctx, s.claims.GrantID, chunkBytes); err != nil {
		return "", edgeproto.ErrGrantSliceExhausted
	}
	return s.gate.wal.PreDebitSettled(s.claims.GrantID, chunkBytes, s.gate.nowFn())
}

// PreDebitUpTo durably pre-debits min(wantBytes, remaining) so streaming stops at
// the exact last admitted byte without overspending. Callers MUST call MarkDebitSettled
// or RefundConfirmedUnsent for every non-empty returned debitID.
func (s *AdmittedStream) PreDebitUpTo(ctx context.Context, wantBytes int64) (int64, string, error) {
	if s.gate.wal == nil || s.claims.GrantID <= 0 || wantBytes <= 0 {
		return wantBytes, "", nil
	}
	if err := s.ctx.Err(); err != nil {
		return 0, "", context.Cause(s.ctx)
	}
	if s.gate.wal.NeedsRefillAt(s.claims.GrantID, s.gate.lowWatermark, s.gate.nowFn()) {
		_ = s.gate.ensureSliceCapacity(ctx, s.claims.GrantID, wantBytes)
	}
	admitted, debitID, err := s.gate.wal.PreDebitUpTo(s.claims.GrantID, wantBytes, s.gate.nowFn())
	if errors.Is(err, edgeproto.ErrGrantSliceExhausted) {
		if refillErr := s.gate.ensureSliceCapacity(ctx, s.claims.GrantID, wantBytes); refillErr == nil {
			return s.gate.wal.PreDebitUpTo(s.claims.GrantID, wantBytes, s.gate.nowFn())
		}
	}
	return admitted, debitID, err
}

// RefundConfirmedUnsent refunds strictly unused tail bytes after an in-process short read/write.
func (s *AdmittedStream) RefundConfirmedUnsent(debitID string, unusedBytes int64) {
	if s.gate.wal == nil || s.claims.GrantID <= 0 || debitID == "" || unusedBytes <= 0 {
		return
	}
	_ = s.gate.wal.RefundConfirmedUnsent(debitID, s.claims.GrantID, unusedBytes)
}

// MarkDebitSettled clears an active in-process debit entry once its bytes have been written.
func (s *AdmittedStream) MarkDebitSettled(debitID string) {
	if s.gate.wal == nil || debitID == "" {
		return
	}
	s.gate.wal.MarkDebitSettled(debitID)
}

// Release disarms any revocation callback (joining any in-flight invocation), unregisters
// the stream, and releases per-grant concurrency capacity.
func (s *AdmittedStream) Release() {
	s.releaseOnce.Do(func() {
		if s.entry != nil {
			s.entry.disarm()
		}
		s.cancel(nil)
		s.gate.mu.Lock()
		delete(s.gate.activeStreams, s.id)
		if s.countedGrantInflight && s.claims.GrantID > 0 {
			if cur := s.gate.grantInflight[s.claims.GrantID]; cur <= 1 {
				delete(s.gate.grantInflight, s.claims.GrantID)
			} else {
				s.gate.grantInflight[s.claims.GrantID] = cur - 1
			}
		}
		s.gate.mu.Unlock()
	})
}

// Admit verifies the Ed25519 lease, enforces the current fresh RevocationSnapshot,
// checks expectedLandingNodeID (when > 0), checks grant concurrency/RPM/WAL budget,
// and registers the live stream for instant revocation termination.
func (g *AdmissionGate) Admit(
	parentCtx context.Context,
	leaseToken string,
	expectedLandingNodeID int64,
	onRevoke func(reason error),
) (*AdmittedStream, error) {
	now := g.nowFn()

	claims, err := edgeproto.VerifyLease(g.centralPubKey, leaseToken, now)
	if err != nil {
		return nil, err
	}
	if expectedLandingNodeID > 0 && claims.LandingNodeID != expectedLandingNodeID {
		return nil, fmt.Errorf("%w: lease=%d self=%d", ErrLandingNodeMismatch, claims.LandingNodeID, expectedLandingNodeID)
	}

	g.mu.Lock()
	snap := g.snapshot
	authErr := snap.IsAuthorized(claims, now)
	refresher := g.snapRefresher
	if errors.Is(authErr, edgeproto.ErrRevocationSnapshotBehind) && refresher != nil {
		g.mu.Unlock()
		g.snapRefreshMu.Lock()
		g.mu.RLock()
		stillBehind := g.snapshot == nil || g.snapshot.Seq < claims.RevSeq
		g.mu.RUnlock()
		if stillBehind {
			if freshSnap, rErr := refresher(parentCtx); rErr == nil && freshSnap != nil {
				_ = g.UpdateSnapshot(freshSnap)
			}
		}
		g.snapRefreshMu.Unlock()
		g.mu.Lock()
		now = g.nowFn()
		snap = g.snapshot
		authErr = snap.IsAuthorized(claims, now)
	}
	if authErr != nil {
		g.mu.Unlock()
		return nil, authErr
	}

	// Enforce per-grant concurrency & RPM limits strictly at the fenced Landing owner
	// (expectedLandingNodeID > 0), NOT on an ingress relay hop forwarding to another landing node.
	isLandingHop := expectedLandingNodeID > 0
	if isLandingHop && g.wal != nil && claims.UserID > 0 && claims.GrantID <= 0 {
		g.mu.Unlock()
		return nil, ErrMissingLandingGrant
	}
	countedGrantInflight := false
	if isLandingHop && claims.GrantID > 0 {
		if g.snapRefresher != nil && !g.grantPolicyLoaded {
			g.mu.Unlock()
			return nil, edgeproto.ErrRevocationSnapshotMissing
		}
		lim, ok := g.grantLimits[claims.GrantID]
		if !ok && g.grantPolicyLoaded {
			g.mu.Unlock()
			return nil, ErrMissingLandingGrant
		}
		if lim.MaxConcurrency > 0 && g.grantInflight[claims.GrantID] >= lim.MaxConcurrency {
			g.mu.Unlock()
			return nil, ErrGrantConcurrencyLimit
		}
		if lim.MaxRPM > 0 {
			win, ok := g.grantRPM[claims.GrantID]
			if !ok {
				win = &rpmWindow{}
				g.grantRPM[claims.GrantID] = win
			}
			if !win.allow(lim.MaxRPM, now) {
				g.mu.Unlock()
				return nil, ErrGrantRPMLimit
			}
		}
		g.grantInflight[claims.GrantID]++
		countedGrantInflight = true
	}

	streamCtx, cancel := context.WithCancelCause(parentCtx)
	streamID := g.nextStreamID.Add(1)
	entry := &activeStreamEntry{
		id:       streamID,
		claims:   claims,
		cancel:   cancel,
		onRevoke: onRevoke,
	}
	g.activeStreams[streamID] = entry
	g.mu.Unlock()

	stream := &AdmittedStream{
		gate:                 g,
		id:                   streamID,
		entry:                entry,
		claims:               claims,
		countedGrantInflight: countedGrantInflight,
		ctx:                  streamCtx,
		cancel:               cancel,
	}

	// On the fenced Landing hop (expectedLandingNodeID > 0, wal != nil) with a bound grant,
	// verify at least 1 byte is available (requesting a disjoint slice from Central if needed)
	// before admitting the request. Hybrid ingress_relay+landing nodes skip local WAL debiting
	// when forwarding an ingress stream to a remote landing node.
	if isLandingHop && g.wal != nil && claims.GrantID > 0 {
		if g.wal.RemainingAt(claims.GrantID, g.nowFn()) <= 0 {
			if err := g.ensureSliceCapacity(streamCtx, claims.GrantID, 1); err != nil {
				stream.Release()
				return nil, edgeproto.ErrGrantSliceExhausted
			}
		}
		if g.wal.RemainingAt(claims.GrantID, g.nowFn()) <= 0 {
			stream.Release()
			return nil, edgeproto.ErrGrantSliceExhausted
		}
	}

	return stream, nil
}
