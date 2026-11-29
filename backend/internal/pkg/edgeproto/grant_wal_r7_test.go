package edgeproto

import (
	"context"
	"math"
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

	// Complete pre_debit missing bytes OR refund_unused missing debit_id MUST fail closed!
	for name, rawBadGrant := range map[string]string{
		"zero_pre_debit":      "{\"op\":\"slice_granted\",\"slice_id\":\"s1\",\"grant_id\":1,\"bytes\":100}\n{\"op\":\"pre_debit\",\"grant_id\":1}\n",
		"refund_no_debit_id":  "{\"op\":\"slice_granted\",\"slice_id\":\"s1\",\"grant_id\":1,\"bytes\":100}\n{\"op\":\"refund_unused\",\"grant_id\":1,\"bytes\":50}\n",
	} {
		p := filepath.Join(dir, name+".wal")
		if err := os.WriteFile(p, []byte(rawBadGrant), 0o600); err != nil {
			t.Fatalf("write %s wal: %v", name, err)
		}
		if _, err := OpenGrantWAL(p); err == nil {
			t.Fatalf("expected corrupt grant WAL (%s) to fail closed", name)
		}
		if after, err := os.ReadFile(p); err != nil || string(after) != rawBadGrant {
			t.Fatalf("failed %s recovery must preserve original WAL intact", name)
		}
	}

	// AddSlice MUST reject negative expiry BEFORE appending to disk!
	negExpPath := filepath.Join(dir, "neg-exp.wal")
	negWAL, err := OpenGrantWAL(negExpPath)
	if err != nil {
		t.Fatalf("open neg-exp wal: %v", err)
	}
	if err := negWAL.AddSlice("s-neg", 1, 100, time.Unix(-5, 0)); err == nil {
		t.Fatalf("expected negative expiresAt in AddSlice to be rejected before append")
	}
	if err := negWAL.AddSlice("s-epoch0", 1, 100, time.Unix(0, 0)); err == nil {
		t.Fatalf("expected explicit Unix epoch 0 expiresAt in AddSlice to be rejected (must never alias unbounded 0)")
	}
	if err := negWAL.SyncExpiry(1, time.Unix(0, 500_000_000)); err == nil {
		t.Fatalf("expected explicit Unix second 0 expiresAt in SyncExpiry to be rejected")
	}
	_ = negWAL.Close()
	if _, err := OpenGrantWAL(negExpPath); err != nil {
		t.Fatalf("rejected AddSlice must not have polluted WAL on disk: %v", err)
	}

	// OutboxWAL MUST reject interior malformed JSON, unknown op, put missing receipt,
	// and put missing ANY writer-emitted required field (grant_id, account_id, lease_id, platform, etc.)
	// without truncating or discarding pending receipts!
	validReceiptJSON := `{"receipt_id":"r1","node_id":1,"lease_id":"l1","grant_id":1,"user_id":1,"api_key_id":1,"account_id":1,"work_session_id":1,"platform":"claude","ingress_bytes":5,"egress_bytes":5,"total_bytes":10,"request_count":1,"status_code":200,"ttft_ms":1,"duration_ms":1,"created_at":1}`
	for name, rawOutbox := range map[string]string{
		"malformed_interior":     "{\"op\":\"put\",\"receipt\":" + validReceiptJSON + "}\n{CORRUPT\n",
		"unknown_op":             "{\"op\":\"put\",\"receipt\":" + validReceiptJSON + "}\n{\"op\":\"bogus\"}\n",
		"put_missing_rcpt":       "{\"op\":\"put\"}\n",
		"put_missing_grant_id":   "{\"op\":\"put\",\"receipt\":{\"receipt_id\":\"r1\",\"node_id\":1,\"lease_id\":\"l1\",\"user_id\":1,\"api_key_id\":1,\"account_id\":1,\"work_session_id\":1,\"platform\":\"claude\",\"ingress_bytes\":5,\"egress_bytes\":5,\"total_bytes\":10,\"request_count\":1,\"status_code\":200,\"ttft_ms\":1,\"duration_ms\":1,\"created_at\":1}}\n",
		"put_missing_account_id": "{\"op\":\"put\",\"receipt\":{\"receipt_id\":\"r1\",\"node_id\":1,\"lease_id\":\"l1\",\"grant_id\":1,\"user_id\":1,\"api_key_id\":1,\"work_session_id\":1,\"platform\":\"claude\",\"ingress_bytes\":5,\"egress_bytes\":5,\"total_bytes\":10,\"request_count\":1,\"status_code\":200,\"ttft_ms\":1,\"duration_ms\":1,\"created_at\":1}}\n",
		"put_missing_lease_id":   "{\"op\":\"put\",\"receipt\":{\"receipt_id\":\"r1\",\"node_id\":1,\"grant_id\":1,\"user_id\":1,\"api_key_id\":1,\"account_id\":1,\"work_session_id\":1,\"platform\":\"claude\",\"ingress_bytes\":5,\"egress_bytes\":5,\"total_bytes\":10,\"request_count\":1,\"status_code\":200,\"ttft_ms\":1,\"duration_ms\":1,\"created_at\":1}}\n",
		"put_missing_platform":   "{\"op\":\"put\",\"receipt\":{\"receipt_id\":\"r1\",\"node_id\":1,\"lease_id\":\"l1\",\"grant_id\":1,\"user_id\":1,\"api_key_id\":1,\"account_id\":1,\"work_session_id\":1,\"ingress_bytes\":5,\"egress_bytes\":5,\"total_bytes\":10,\"request_count\":1,\"status_code\":200,\"ttft_ms\":1,\"duration_ms\":1,\"created_at\":1}}\n",
		"ack_empty":              "{\"op\":\"ack\"}\n",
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

	// OutboxWAL.Append MUST reject negative CreatedAtUnix and negative attribution fields BEFORE writing to disk!
	negOutPath := filepath.Join(dir, "outbox-neg-writer.wal")
	negOut, err := OpenOutboxWAL(negOutPath)
	if err != nil {
		t.Fatalf("open neg outbox wal: %v", err)
	}
	if err := negOut.Append(UsageReceipt{
		ReceiptID:     "r-neg-ts",
		NodeID:        1,
		LeaseID:       "l1",
		GrantID:       1,
		AccountID:     1,
		Platform:      "claude",
		CreatedAtUnix: -5,
	}); err == nil {
		t.Fatalf("expected negative CreatedAtUnix in OutboxWAL.Append to be rejected before append")
	}
	if err := negOut.Append(UsageReceipt{
		ReceiptID: "r-neg-acct",
		NodeID:    1,
		LeaseID:   "l1",
		GrantID:   1,
		AccountID: -2,
		Platform:  "claude",
	}); err == nil {
		t.Fatalf("expected negative AccountID in OutboxWAL.Append to be rejected before append")
	}
	if err := negOut.Append(UsageReceipt{
		ReceiptID:   "r-neg-tok",
		NodeID:      1,
		LeaseID:     "l1",
		GrantID:     1,
		AccountID:   1,
		Platform:    "claude",
		InputTokens: -7,
	}); err == nil {
		t.Fatalf("expected negative InputTokens in OutboxWAL.Append to be rejected before append")
	}
	if err := negOut.Append(UsageReceipt{
		ReceiptID:    "r-overflow-bytes",
		NodeID:       1,
		LeaseID:      "l1",
		GrantID:      1,
		AccountID:    1,
		Platform:     "claude",
		IngressBytes: math.MaxInt64,
		EgressBytes:  10,
	}); err == nil {
		t.Fatalf("expected IngressBytes+EgressBytes overflow in OutboxWAL.Append to be rejected before append")
	}
	if err := negOut.Append(UsageReceipt{
		ReceiptID:    "r-overflow-nonzero-total",
		NodeID:       1,
		LeaseID:      "l1",
		GrantID:      1,
		AccountID:    1,
		Platform:     "claude",
		IngressBytes: math.MaxInt64,
		EgressBytes:  10,
		TotalBytes:   123,
	}); err == nil {
		t.Fatalf("expected IngressBytes+EgressBytes overflow even with nonzero TotalBytes to be rejected")
	}
	_ = negOut.Close()
	if _, err := OpenOutboxWAL(negOutPath); err != nil {
		t.Fatalf("rejected OutboxWAL.Append must not poison WAL on disk: %v", err)
	}
	// Replay MUST also reject negative optional token fields AND overflowing ingress+egress!
	negTokReplayPath := filepath.Join(dir, "outbox-neg-tok-replay.wal")
	rawNegTok := `{"op":"put","receipt":{"receipt_id":"r1","node_id":1,"lease_id":"l1","grant_id":1,"user_id":1,"api_key_id":1,"account_id":1,"work_session_id":1,"platform":"claude","input_tokens":-1,"ingress_bytes":5,"egress_bytes":5,"total_bytes":10,"request_count":1,"status_code":200,"ttft_ms":1,"duration_ms":1,"created_at":1}}` + "\n"
	if err := os.WriteFile(negTokReplayPath, []byte(rawNegTok), 0o600); err != nil {
		t.Fatalf("write neg tok replay wal: %v", err)
	}
	if _, err := OpenOutboxWAL(negTokReplayPath); err == nil {
		t.Fatalf("expected negative optional input_tokens in outbox replay to fail closed")
	}
	overflowReplayPath := filepath.Join(dir, "outbox-overflow-replay.wal")
	rawOverflow := `{"op":"put","receipt":{"receipt_id":"r1","node_id":1,"lease_id":"l1","grant_id":1,"user_id":1,"api_key_id":1,"account_id":1,"work_session_id":1,"platform":"claude","ingress_bytes":9223372036854775807,"egress_bytes":10,"total_bytes":100,"request_count":1,"status_code":200,"ttft_ms":1,"duration_ms":1,"created_at":1}}` + "\n"
	if err := os.WriteFile(overflowReplayPath, []byte(rawOverflow), 0o600); err != nil {
		t.Fatalf("write overflow replay wal: %v", err)
	}
	if _, err := OpenOutboxWAL(overflowReplayPath); err == nil {
		t.Fatalf("expected overflowing ingress_bytes+egress_bytes in outbox replay to fail closed")
	}

	// GrantWAL aggregate balance overflow MUST be rejected BEFORE persisting to disk AND on replay!
	ovGrantPath := filepath.Join(dir, "grant-overflow.wal")
	ovGrant, err := OpenGrantWAL(ovGrantPath)
	if err != nil {
		t.Fatalf("open ovGrant: %v", err)
	}
	if err := ovGrant.AddSlice("s-huge-1", 7, math.MaxInt64-5, time.Time{}); err != nil {
		t.Fatalf("add first huge slice: %v", err)
	}
	if err := ovGrant.AddSlice("s-huge-2", 7, 100, time.Time{}); err == nil {
		t.Fatalf("expected overflowing aggregate slice balance to be rejected before append")
	}
	if err := ovGrant.Close(); err != nil {
		t.Fatalf("close ovGrant: %v", err)
	}
	if _, err := OpenGrantWAL(ovGrantPath); err != nil {
		t.Fatalf("rejected overflowing AddSlice must not poison WAL on disk: %v", err)
	}
	ovGrantReplayPath := filepath.Join(dir, "grant-overflow-replay.wal")
	rawGrantOv := `{"op":"slice_granted","slice_id":"s1","grant_id":7,"bytes":9223372036854775807,"ts":1}` + "\n" +
		`{"op":"slice_granted","slice_id":"s2","grant_id":7,"bytes":100,"ts":2}` + "\n"
	if err := os.WriteFile(ovGrantReplayPath, []byte(rawGrantOv), 0o600); err != nil {
		t.Fatalf("write ovGrantReplay: %v", err)
	}
	if _, err := OpenGrantWAL(ovGrantReplayPath); err == nil {
		t.Fatalf("expected overflowing aggregate balance on GrantWAL replay to fail closed")
	}

	// OutboxWAL durable write failure MUST mark degraded, preserve receipt in Pending(), and allow FlushOnce delivery!
	failOutPath := filepath.Join(dir, "outbox-fail.wal")
	failOut, err := OpenOutboxWAL(failOutPath)
	if err != nil {
		t.Fatalf("open failOut: %v", err)
	}
	_ = failOut.Close() // simulate disk/handle write failure
	if err := failOut.Append(UsageReceipt{
		ReceiptID:    "r-survived-disk-err",
		NodeID:       1,
		LeaseID:      "l1",
		GrantID:      1,
		AccountID:    1,
		Platform:     "claude",
		IngressBytes: 10,
		EgressBytes:  20,
		TotalBytes:   30,
	}); err == nil {
		t.Fatalf("expected Append on closed/failed WAL to return error")
	}
	if !failOut.IsDegraded() {
		t.Fatalf("expected OutboxWAL.IsDegraded() == true after durable append failure")
	}
	if failOut.PendingCount() != 1 || failOut.Pending()[0].ReceiptID != "r-survived-disk-err" {
		t.Fatalf("expected valid receipt to be preserved in unpersisted pending queue after disk failure")
	}

	// R16 P1 regressions:
	// 1) Durable ACK while degraded (with a torn tail on disk!) MUST NOT append an ACK record
	//    onto the torn tail; instead it atomically compacts to a clean WAL and stays replayable!
	tornAckPath := filepath.Join(dir, "outbox-torn-ack.wal")
	tornAck, err := OpenOutboxWAL(tornAckPath)
	if err != nil {
		t.Fatalf("open tornAck: %v", err)
	}
	if err := tornAck.Append(UsageReceipt{
		ReceiptID: "r-durable-1", NodeID: 1, LeaseID: "l1", GrantID: 1, AccountID: 1,
		Platform: "claude", IngressBytes: 5, EgressBytes: 5, TotalBytes: 10, RequestCount: 1, StatusCode: 200,
	}); err != nil {
		t.Fatalf("append r-durable-1: %v", err)
	}
	if err := tornAck.Append(UsageReceipt{
		ReceiptID: "r-durable-2", NodeID: 1, LeaseID: "l1", GrantID: 1, AccountID: 1,
		Platform: "claude", IngressBytes: 5, EgressBytes: 5, TotalBytes: 10, RequestCount: 1, StatusCode: 200,
	}); err != nil {
		t.Fatalf("append r-durable-2: %v", err)
	}
	// Simulate an unrolled-back torn tail at EOF while degraded=true.
	if f, err := os.OpenFile(tornAckPath, os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
		_, _ = f.Write([]byte(`{"op":"put","receipt":{"receipt_id":"torn-partial`))
		_ = f.Close()
	}
	tornAck.degraded.Store(true)
	if err := tornAck.Ack([]string{"r-durable-1"}); err != nil {
		t.Fatalf("degraded Ack must repair via atomic compaction instead of appending to torn tail: %v", err)
	}
	if tornAck.IsDegraded() {
		t.Fatalf("expected degraded flag cleared after clean Ack compaction")
	}
	_ = tornAck.Close()
	reopenedTorn, err := OpenOutboxWAL(tornAckPath)
	if err != nil {
		t.Fatalf("reopening compacted WAL after degraded Ack must succeed cleanly: %v", err)
	}
	if reopenedTorn.PendingCount() != 1 || reopenedTorn.Pending()[0].ReceiptID != "r-durable-2" {
		t.Fatalf("expected only r-durable-2 after degraded Ack compaction, got %+v", reopenedTorn.Pending())
	}
	_ = reopenedTorn.Close()

	// 2) Compaction failure AFTER closing writer handle MUST set IsDegraded() == true so
	//    admission NEVER stays open with a nil writer!
	closedCompDir := filepath.Join(dir, "closed-compact-dir")
	if err := os.MkdirAll(closedCompDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	closedCompPath := filepath.Join(closedCompDir, "outbox.wal")
	closedComp, err := OpenOutboxWAL(closedCompPath)
	if err != nil {
		t.Fatalf("open closedComp: %v", err)
	}
	if err := closedComp.Append(UsageReceipt{
		ReceiptID: "r-close-compact", NodeID: 1, LeaseID: "l1", GrantID: 1, AccountID: 1,
		Platform: "claude", IngressBytes: 1, EgressBytes: 1, TotalBytes: 2, RequestCount: 1, StatusCode: 200,
	}); err != nil {
		t.Fatalf("append: %v", err)
	}
	// Replace destination path with a directory so os.Rename(tmpPath, o.path) fails AFTER o.file is closed!
	if err := os.Remove(closedCompPath); err != nil {
		t.Fatalf("remove wal file: %v", err)
	}
	if err := os.Mkdir(closedCompPath, 0o700); err != nil {
		t.Fatalf("mkdir obstructing target: %v", err)
	}
	if err := closedComp.Ack([]string{"r-close-compact"}); err == nil {
		t.Fatalf("expected final-ACK compaction rename into directory target to fail")
	}
	if !closedComp.IsDegraded() {
		t.Fatalf("compaction failure after closing writer MUST flip IsDegraded() == true so admission fails closed")
	}
	_ = os.Remove(closedCompPath)
	_ = os.Remove(closedCompPath + ".compact.tmp")
	// Once obstruction clears, FlushOnce MUST recover and clear IsDegraded() even with PendingCount()==0!
	if _, err := closedComp.FlushOnce(context.Background(), 10, func(context.Context, []UsageReceipt) ([]string, error) {
		return nil, nil
	}); err != nil {
		t.Fatalf("recovery FlushOnce failed: %v", err)
	}
	if closedComp.IsDegraded() {
		t.Fatalf("expected IsDegraded() == false after recovery FlushOnce reopened writer")
	}
	_ = closedComp.Close()

	// R18 P1 regressions:
	// 1) First-startup creation of multi-level nested WAL directories must durably create and
	//    fsync all newly created ancestor directories and replay cleanly.
	nestedGrantPath := filepath.Join(dir, "new-root", "nested-a", "nested-b", "grant.wal")
	nestedGrant, err := OpenGrantWAL(nestedGrantPath)
	if err != nil {
		t.Fatalf("OpenGrantWAL nested dirs: %v", err)
	}
	if err := nestedGrant.AddSlice("s-nested", 11, 2048, time.Time{}); err != nil {
		t.Fatalf("AddSlice nested: %v", err)
	}
	_ = nestedGrant.Close()
	nestedGrant2, err := OpenGrantWAL(nestedGrantPath)
	if err != nil || nestedGrant2.Remaining(11) != 2048 {
		t.Fatalf("reopen nested grant WAL failed: err=%v rem=%d", err, nestedGrant2.Remaining(11))
	}
	_ = nestedGrant2.Close()

	nestedOutboxPath := filepath.Join(dir, "new-outbox-root", "sub1", "sub2", "outbox.wal")
	nestedOutbox, err := OpenOutboxWAL(nestedOutboxPath)
	if err != nil {
		t.Fatalf("OpenOutboxWAL nested dirs: %v", err)
	}
	if err := nestedOutbox.Append(UsageReceipt{
		ReceiptID: "r-nested", NodeID: 1, LeaseID: "l1", GrantID: 11, AccountID: 1,
		Platform: "claude", IngressBytes: 1, EgressBytes: 1, TotalBytes: 2, RequestCount: 1, StatusCode: 200,
	}); err != nil {
		t.Fatalf("append nested outbox: %v", err)
	}
	// Drain notifyCh, force sustained degraded state, and verify additional degraded appends
	// do NOT re-signal notifyCh (preserving RunFlusher exponential backoff!).
	select {
	case <-nestedOutbox.notifyCh:
	default:
	}
	nestedOutbox.degraded.Store(true)
	if err := os.Remove(nestedOutboxPath); err != nil {
		t.Fatalf("remove nestedOutboxPath: %v", err)
	}
	if err := os.Mkdir(nestedOutboxPath, 0o700); err != nil {
		t.Fatalf("mkdir obstructing nestedOutboxPath: %v", err)
	}
	_ = nestedOutbox.Append(UsageReceipt{
		ReceiptID: "r-degraded-no-wake", NodeID: 1, LeaseID: "l1", GrantID: 11, AccountID: 1,
		Platform: "claude", IngressBytes: 1, EgressBytes: 1, TotalBytes: 2, RequestCount: 1, StatusCode: 200,
	})
	select {
	case <-nestedOutbox.notifyCh:
		t.Fatalf("degraded Append while already degraded must NOT wake flusher ahead of backoff")
	default:
	}
	_ = os.Remove(nestedOutboxPath)
	_ = os.Remove(nestedOutboxPath + ".compact.tmp")
	_ = nestedOutbox.Close()

	// R21 P1 regression: final-component symlinks (both dangling and live) MUST be rejected
	// via O_NOFOLLOW on BOTH first open AND restart so a WAL can never be created/reopened
	// in an unsynced target directory!
	symTargetDir := filepath.Join(dir, "sym-target-dir")
	if err := os.MkdirAll(symTargetDir, 0o700); err != nil {
		t.Fatalf("mkdir symTargetDir: %v", err)
	}
	danglingTarget := filepath.Join(symTargetDir, "target-outbox.wal")
	danglingLink := filepath.Join(dir, "dangling-outbox.wal")
	if err := os.Symlink(danglingTarget, danglingLink); err != nil {
		t.Fatalf("symlink dangling: %v", err)
	}
	if _, err := OpenOutboxWAL(danglingLink); err == nil {
		t.Fatalf("OpenOutboxWAL MUST reject dangling final-component symlink on first open")
	}
	if _, err := os.Lstat(danglingTarget); !os.IsNotExist(err) {
		t.Fatalf("OpenOutboxWAL MUST NOT create dangling symlink target")
	}
	if _, err := OpenOutboxWAL(danglingLink); err == nil {
		t.Fatalf("OpenOutboxWAL MUST reject dangling final-component symlink on restart")
	}
	if _, err := OpenGrantWAL(danglingLink); err == nil {
		t.Fatalf("OpenGrantWAL MUST reject dangling final-component symlink")
	}
	// Live target symlink must also be rejected!
	if err := os.WriteFile(danglingTarget, nil, 0o600); err != nil {
		t.Fatalf("seed live target: %v", err)
	}
	if _, err := OpenOutboxWAL(danglingLink); err == nil {
		t.Fatalf("OpenOutboxWAL MUST reject live final-component symlink")
	}
	if _, err := OpenGrantWAL(danglingLink); err == nil {
		t.Fatalf("OpenGrantWAL MUST reject live final-component symlink")
	}

	// R22 P1 regression: failed GrantWAL.Compact rename MUST NOT create an empty WAL file
	// via O_CREATE; an absent destination stays absent, w.file stays nil (closed), and the
	// next grant mutation fails closed!
	absentPath := filepath.Join(dir, "absent-grant-existing-only.wal")
	if _, err := openWALAppendExistingNoFollow(absentPath); !os.IsNotExist(err) {
		t.Fatalf("openWALAppendExistingNoFollow on absent path must return ErrNotExist, got %v", err)
	}
	if _, err := os.Lstat(absentPath); !os.IsNotExist(err) {
		t.Fatalf("openWALAppendExistingNoFollow MUST NOT create absent WAL file")
	}
	compactFailDir := filepath.Join(dir, "grant-compact-fail")
	compactFailPath := filepath.Join(compactFailDir, "grant.wal")
	gwFail, err := OpenGrantWAL(compactFailPath)
	if err != nil {
		t.Fatalf("OpenGrantWAL compactFail: %v", err)
	}
	if err := gwFail.AddSlice("s-compact-fail", 21, 1024, time.Time{}); err != nil {
		t.Fatalf("AddSlice compactFail: %v", err)
	}
	// Replace live WAL pathname with a directory so os.Rename fails after w.file is closed!
	if err := os.Remove(compactFailPath); err != nil {
		t.Fatalf("remove compactFailPath: %v", err)
	}
	if err := os.Mkdir(compactFailPath, 0o700); err != nil {
		t.Fatalf("mkdir obstructing compactFailPath: %v", err)
	}
	if err := gwFail.Compact(); err == nil {
		t.Fatalf("expected GrantWAL.Compact rename into obstructing dir to fail")
	}
	if gwFail.file != nil {
		t.Fatalf("failed GrantWAL.Compact rename must leave writer closed (w.file == nil)")
	}
	if _, err := gwFail.PreDebit(21, 64, time.Now()); err == nil {
		t.Fatalf("grant mutation after failed Compact with closed writer MUST return an error")
	}
	_ = os.Remove(compactFailPath)
	_ = os.Remove(compactFailPath + ".compact.tmp")
	_ = gwFail.Close()
}
