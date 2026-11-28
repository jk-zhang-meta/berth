package edge

import (
	"context"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jk-zhang-meta/berth/internal/pkg/edgeproto"
)

// Verifies R9 P1 #4 end-to-end through AdmissionGate.ensureSliceCapacity:
// An upgraded R6 WAL holding unused local bytes trapped behind a stale 30-minute
// replay expiry recovers its authoritative unbounded expiry via a 0-byte sync request
// WITHOUT requiring fresh byte allocation on a 100%-reserved Central grant!
func TestAdmissionGate_RecoversStrandedExpiredR6BalanceViaZeroByteSync(t *testing.T) {
	dir := t.TempDir()
	walPath := filepath.Join(dir, "grant.wal")
	wal, err := edgeproto.OpenGrantWAL(walPath)
	if err != nil {
		t.Fatalf("open wal: %v", err)
	}
	now := time.Now()
	if err := wal.AddSlice("slice-r6-orig", 62, 50_000, now.Add(-5*time.Minute)); err != nil {
		t.Fatalf("seed expired r6 slice: %v", err)
	}
	if rem := wal.RemainingAt(62, now); rem != 0 {
		t.Fatalf("expected remaining=0 while trapped by stale expiry, got %d", rem)
	}

	var syncCalls atomic.Int32
	var allocCalls atomic.Int32
	gate := NewAdmissionGate(nil, wal, func(_ context.Context, grantID, wantBytes int64, _ string) (string, int64, time.Time, error) {
		if wantBytes == 0 {
			syncCalls.Add(1)
			// Central has 0 unreserved bytes left, yet returns 0-byte authoritative unbounded expiry!
			return "exp-sync-62", 0, time.Time{}, nil
		}
		allocCalls.Add(1)
		return "", 0, time.Time{}, edgeproto.ErrGrantSliceExhausted
	}, 1024, 16384)

	if err := gate.ensureSliceCapacity(context.Background(), 62, 1024); err != nil {
		t.Fatalf("expected 0-byte expiry sync to recover stranded R6 balance, got: %v", err)
	}
	if syncCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 zero-byte expiry sync call, got %d", syncCalls.Load())
	}
	if allocCalls.Load() != 0 {
		t.Fatalf("expected 0 fresh byte allocation calls on exhausted Central grant, got %d", allocCalls.Load())
	}
	if rem := wal.RemainingAt(62, now); rem != 50_000 {
		t.Fatalf("expected stranded 50000 bytes unlocked, got %d", rem)
	}
	if err := wal.Close(); err != nil {
		t.Fatalf("close wal: %v", err)
	}

	// Restart MUST preserve the recovered balance!
	wal2, err := edgeproto.OpenGrantWAL(walPath)
	if err != nil {
		t.Fatalf("reopen wal: %v", err)
	}
	defer func() { _ = wal2.Close() }()
	if rem := wal2.RemainingAt(62, now); rem != 50_000 {
		t.Fatalf("expected recovered 50000 bytes after restart, got %d", rem)
	}
}
