package edgeproto

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Verifies R7 & R8:
// 1. A torn trailing WAL JSON line without trailing '\n' at confirmed EOF is truncated cleanly
//    during replay so a subsequent fsynced refill_pending operation_id survives restart intact.
// 2. Interior malformed newline-terminated WAL lines fail recovery closed (never silently skipped).
// 3. PreDebitSettled never inserts into activeDebits (zero unbounded memory growth).
// 4. An unbounded slice (expiresAt == zero) — including a replayed slice_id — clears a stale
//    R6 expired timestamp and persists cleanly across restart.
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

	// Simulate R6 expired bounded slice on grant 9, then recover via replayed unbounded slice (time.Time{}).
	if err := w.AddSlice("slice-r6-exp", 9, 4096, now.Add(-time.Minute)); err != nil {
		t.Fatalf("add expired r6 slice: %v", err)
	}
	if rem := w.Remaining(9); rem != 0 {
		t.Fatalf("expected remaining=0 for expired r6 slice, got %d", rem)
	}
	if !w.NeedsRefill(9, 100) {
		t.Fatalf("expected NeedsRefill=true for expired r6 slice")
	}
	if err := w.AddSlice("slice-r6-exp", 9, 4096, time.Time{}); err != nil {
		t.Fatalf("replay unbounded slice-r6-exp: %v", err)
	}
	if rem := w.Remaining(9); rem != 4096 {
		t.Fatalf("expected remaining=4096 after clearing stale R6 expiry, got %d", rem)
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

	// Reopen: replay must truncate torn EOF tail before appending refill_pending!
	w2, err := OpenGrantWAL(walPath)
	if err != nil {
		t.Fatalf("reopen wal after torn tail: %v", err)
	}
	if rem := w2.Remaining(7); rem != 500 {
		t.Fatalf("expected remaining=500 after torn-tail replay, got %d", rem)
	}
	if rem9 := w2.Remaining(9); rem9 != 4096 {
		t.Fatalf("expected grant 9 recovered unbounded balance=4096 after restart, got %d", rem9)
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

	// Interior malformed newline-terminated record MUST fail recovery closed without truncating!
	badPath := filepath.Join(dir, "bad-interior.wal")
	rawBad := "{\"op\":\"slice_granted\",\"slice_id\":\"s1\",\"grant_id\":1,\"bytes\":100}\n{CORRUPT\n{\"op\":\"pre_debit\",\"grant_id\":1,\"bytes\":50}\n"
	if err := os.WriteFile(badPath, []byte(rawBad), 0o600); err != nil {
		t.Fatalf("write bad interior wal: %v", err)
	}
	if _, err := OpenGrantWAL(badPath); err == nil {
		t.Fatalf("expected interior malformed newline-terminated WAL record to fail closed")
	}
	afterRaw, err := os.ReadFile(badPath)
	if err != nil || string(afterRaw) != rawBad {
		t.Fatalf("failed recovery must preserve file intact without truncating")
	}

	// Valid-JSON record with an unrecognized accounting operation MUST fail recovery closed
	// WITHOUT truncating the WAL file!
	unkPath := filepath.Join(dir, "unknown-op.wal")
	rawUnk := "{\"op\":\"slice_granted\",\"slice_id\":\"s1\",\"grant_id\":1,\"bytes\":100}\n{\"op\":\"pre_debit_corrupted\",\"grant_id\":1,\"bytes\":50}\n"
	if err := os.WriteFile(unkPath, []byte(rawUnk), 0o600); err != nil {
		t.Fatalf("write unknown-op wal: %v", err)
	}
	if _, err := OpenGrantWAL(unkPath); err == nil {
		t.Fatalf("expected unrecognized WAL operation to fail recovery closed")
	}
	afterUnk, err := os.ReadFile(unkPath)
	if err != nil || string(afterUnk) != rawUnk {
		t.Fatalf("unknown-op recovery failure must preserve original WAL intact")
	}

	// Complete pre_debit record missing bytes (decodes to 0) MUST fail closed so spent quota
	// can NEVER be silently restored!
	zeroDebitPath := filepath.Join(dir, "zero-pre-debit.wal")
	rawZero := "{\"op\":\"slice_granted\",\"slice_id\":\"s1\",\"grant_id\":1,\"bytes\":100}\n{\"op\":\"pre_debit\",\"grant_id\":1}\n"
	if err := os.WriteFile(zeroDebitPath, []byte(rawZero), 0o600); err != nil {
		t.Fatalf("write zero-pre-debit wal: %v", err)
	}
	if _, err := OpenGrantWAL(zeroDebitPath); err == nil {
		t.Fatalf("expected missing-amount pre_debit WAL record to fail closed")
	}
	if afterZero, err := os.ReadFile(zeroDebitPath); err != nil || string(afterZero) != rawZero {
		t.Fatalf("failed pre_debit recovery must preserve original WAL intact")
	}

	// OutboxWAL MUST reject interior malformed JSON, unknown op, and put missing receipt without
	// truncating or discarding pending settlement receipts during compaction!
	for name, rawOutbox := range map[string]string{
		"malformed_interior": "{\"op\":\"put\",\"receipt\":{\"receipt_id\":\"r1\",\"total_bytes\":10}}\n{CORRUPT\n",
		"unknown_op":         "{\"op\":\"put\",\"receipt\":{\"receipt_id\":\"r1\",\"total_bytes\":10}}\n{\"op\":\"bogus\"}\n",
		"put_missing_rcpt":   "{\"op\":\"put\"}\n",
		"ack_empty":          "{\"op\":\"ack\"}\n",
	} {
		outPath := filepath.Join(dir, "outbox-"+name+".wal")
		if err := os.WriteFile(outPath, []byte(rawOutbox), 0o600); err != nil {
			t.Fatalf("write outbox %s: %v", name, err)
		}
		if _, err := OpenOutboxWAL(outPath); err == nil {
			t.Fatalf("expected corrupt outbox WAL (%s) to fail recovery closed", name)
		}
		if afterOut, err := os.ReadFile(outPath); err != nil || string(afterOut) != rawOutbox {
			t.Fatalf("corrupt outbox WAL (%s) must remain intact without truncation", name)
		}
	}
}
