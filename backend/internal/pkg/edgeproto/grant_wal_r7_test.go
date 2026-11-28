package edgeproto

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Verifies R7:
// 1. A torn trailing WAL JSON line without trailing '\n' is truncated cleanly during replay
//    so a subsequent fsynced refill_pending operation_id survives restart intact.
// 2. PreDebitSettled never inserts into activeDebits (zero unbounded memory growth).
func TestGrantWALTornTailTruncationAndSettledDebitBounds(t *testing.T) {
	dir := t.TempDir()
	walPath := filepath.Join(dir, "grant.wal")

	w, err := OpenGrantWAL(walPath)
	if err != nil {
		t.Fatalf("open wal: %v", err)
	}
	now := time.Now()
	if err := w.AddSlice("slice-1", 7, 1000, now.Add(time.Hour)); err != nil {
		t.Fatalf("add slice: %v", err)
	}
	for i := 0; i < 10; i++ {
		if _, err := w.PreDebitSettled(7, 50, now); err != nil {
			t.Fatalf("pre-debit settled %d: %v", i, err)
		}
	}
	w.mu.Lock()
	activeCount := len(w.activeDebits)
	w.mu.Unlock()
	if activeCount != 0 {
		t.Fatalf("expected 0 activeDebits after PreDebitSettled, got %d", activeCount)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close wal: %v", err)
	}

	// Simulate mid-write crash leaving a torn JSON tail WITHOUT a trailing newline.
	f, err := os.OpenFile(walPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("open for torn append: %v", err)
	}
	if _, err := f.WriteString(`{"op":"pre_debit","grant_id":7,"bytes":`); err != nil {
		t.Fatalf("write torn tail: %v", err)
	}
	_ = f.Close()

	// Reopen: replay must truncate torn tail before appending refill_pending!
	w2, err := OpenGrantWAL(walPath)
	if err != nil {
		t.Fatalf("reopen wal after torn tail: %v", err)
	}
	if rem := w2.Remaining(7); rem != 500 {
		t.Fatalf("expected remaining=500 after torn-tail replay, got %d", rem)
	}
	opID, err := w2.GetOrCreatePendingRefillOp(7)
	if err != nil || opID == "" {
		t.Fatalf("GetOrCreatePendingRefillOp failed: op=%q err=%v", opID, err)
	}
	if err := w2.Close(); err != nil {
		t.Fatalf("close wal2: %v", err)
	}

	// Second restart MUST recover the exact persisted operation_id!
	w3, err := OpenGrantWAL(walPath)
	if err != nil {
		t.Fatalf("reopen wal3: %v", err)
	}
	defer func() { _ = w3.Close() }()
	opIDAgain, err := w3.GetOrCreatePendingRefillOp(7)
	if err != nil {
		t.Fatalf("second GetOrCreatePendingRefillOp: %v", err)
	}
	if opIDAgain != opID {
		t.Fatalf("persisted refill_pending lost after torn-tail recovery: got %q want %q", opIDAgain, opID)
	}
}
