package edge

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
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

// Verifies R10 P1 #3 & P2 #3:
//  1. Restart with BOTH an expired local balance (100 KiB) AND an unacknowledged durable
//     pending refill operation_id already committed on Central (50 KiB, leaving Central at 0
//     unreserved bytes) MUST:
//     - sync expiry via empty operation_id + SyncExpiry WITHOUT clearing the pending operation_id,
//     - replay that EXACT pending operation_id idempotently to recover the 50 KiB slice once,
//     - yield total 150 KiB (and never double-credit on subsequent calls).
//  2. When recovered balance (50 KiB) covers minNeeded (4 KiB) while staying below lowWatermark
//     (1 MiB) and Central rejects fresh byte allocation as quota-exhausted, the current admission
//     MUST succeed using the recovered 50 KiB!
func TestAdmissionGate_ExpirySyncPreservesPendingOpAndAdmitsBelowWatermark(t *testing.T) {
	t.Run("restart recovers expired balance AND committed pending refill exactly once", func(t *testing.T) {
		dir := t.TempDir()
		walPath := filepath.Join(dir, "grant.wal")
		wal, err := edgeproto.OpenGrantWAL(walPath)
		if err != nil {
			t.Fatalf("open wal: %v", err)
		}
		now := time.Now()
		if err := wal.AddSlice("slice-old", 77, 100_000, now.Add(-5*time.Minute)); err != nil {
			t.Fatalf("seed expired balance: %v", err)
		}
		committedOp, err := wal.GetOrCreatePendingRefillOp(77)
		if err != nil || committedOp == "" {
			t.Fatalf("create pending op: %v", err)
		}
		if err := wal.Close(); err != nil {
			t.Fatalf("close before restart: %v", err)
		}

		wal2, err := edgeproto.OpenGrantWAL(walPath)
		if err != nil {
			t.Fatalf("reopen wal: %v", err)
		}
		defer func() { _ = wal2.Close() }()

		var syncOpSeen string
		var replayedOpSeen string
		gate := NewAdmissionGate(nil, wal2, func(_ context.Context, grantID, wantBytes int64, opID string) (string, int64, time.Time, error) {
			if wantBytes == 0 {
				syncOpSeen = opID
				return "exp-sync-77", 0, time.Time{}, nil
			}
			if opID == committedOp {
				replayedOpSeen = opID
				// Central idempotent lookup returns the committed 50 KiB even though grant quota is 100% reserved!
				return "slice-committed-final", 50_000, time.Time{}, nil
			}
			return "", 0, time.Time{}, edgeproto.ErrGrantSliceExhausted
		}, 1024, 16384)

		if err := gate.ensureSliceCapacity(context.Background(), 77, 4096); err != nil {
			t.Fatalf("expected restart recovery to succeed: %v", err)
		}
		if syncOpSeen != "" {
			t.Fatalf("expiry sync must NOT consume pending opID, got %q", syncOpSeen)
		}
		if replayedOpSeen != committedOp {
			t.Fatalf("expected committed pending opID %q to be replayed, got %q", committedOp, replayedOpSeen)
		}
		if rem := wal2.RemainingAt(77, now); rem != 150_000 {
			t.Fatalf("expected 100000 + 50000 = 150000 recovered bytes, got %d", rem)
		}
		if pending := wal2.PendingRefillOp(77); pending != "" {
			t.Fatalf("expected pending op cleared after committed slice applied, got %q", pending)
		}
	})

	t.Run("recovered balance below lowWatermark still admits minNeeded when Central is full", func(t *testing.T) {
		dir := t.TempDir()
		walPath := filepath.Join(dir, "grant-low.wal")
		wal, err := edgeproto.OpenGrantWAL(walPath)
		if err != nil {
			t.Fatalf("open wal: %v", err)
		}
		defer func() { _ = wal.Close() }()
		now := time.Now()
		// Recovered balance (50 KiB) is well above minNeeded (4 KiB) yet below lowWatermark (1 MiB).
		if err := wal.AddSlice("slice-small-exp", 88, 50_000, now.Add(-time.Minute)); err != nil {
			t.Fatalf("seed expired slice: %v", err)
		}
		gate := NewAdmissionGate(nil, wal, func(_ context.Context, grantID, wantBytes int64, _ string) (string, int64, time.Time, error) {
			if wantBytes == 0 {
				return "exp-sync-88", 0, time.Time{}, nil
			}
			return "", 0, time.Time{}, edgeproto.ErrGrantSliceExhausted
		}, 1024*1024, 4*1024*1024)

		if err := gate.ensureSliceCapacity(context.Background(), 88, 4096); err != nil {
			t.Fatalf("expected admission for 4096 bytes to succeed using recovered 50000 bytes despite Central exhaustion, got: %v", err)
		}
		if rem := wal.RemainingAt(88, now); rem != 50_000 {
			t.Fatalf("expected remaining=50000, got %d", rem)
		}
	})

	t.Run("upgrade from R9 WAL with legacy synthetic exp-sync slice_granted still recovers committed pending refill", func(t *testing.T) {
		dir := t.TempDir()
		walPath := filepath.Join(dir, "grant-r9-legacy.wal")
		// Exact R9-written WAL sequence: expired balance -> durable pending op -> legacy R9 synthetic
		// 0-byte `slice_granted` with `slice_id: "exp-sync-..."`!
		rawR9 := "{\"op\":\"slice_granted\",\"slice_id\":\"slice-old\",\"grant_id\":91,\"bytes\":100000,\"expires_at_unix\":1000,\"ts\":1000}\n" +
			"{\"op\":\"refill_pending\",\"operation_id\":\"op-r9-committed\",\"grant_id\":91,\"ts\":1001}\n" +
			"{\"op\":\"slice_granted\",\"slice_id\":\"exp-sync-r9-91\",\"grant_id\":91,\"bytes\":0,\"expires_at_unix\":0,\"ts\":1002}\n"
		if err := os.WriteFile(walPath, []byte(rawR9), 0o600); err != nil {
			t.Fatalf("write legacy R9 wal: %v", err)
		}
		wal, err := edgeproto.OpenGrantWAL(walPath)
		if err != nil {
			t.Fatalf("reopen legacy R9 wal: %v", err)
		}
		defer func() { _ = wal.Close() }()
		if got := wal.PendingRefillOp(91); got != "op-r9-committed" {
			t.Fatalf("R9 legacy exp-sync slice_granted must NOT erase durable pending op, got %q", got)
		}
		var replayed string
		gate := NewAdmissionGate(nil, wal, func(_ context.Context, grantID, wantBytes int64, opID string) (string, int64, time.Time, error) {
			if opID == "op-r9-committed" {
				replayed = opID
				return "slice-r9-recovered", 50_000, time.Time{}, nil
			}
			return "", 0, time.Time{}, edgeproto.ErrGrantSliceExhausted
		}, 1024, 16384)
		if err := gate.ensureSliceCapacity(context.Background(), 91, 4096); err != nil {
			t.Fatalf("expected R9 upgrade recovery to succeed: %v", err)
		}
		if replayed != "op-r9-committed" {
			t.Fatalf("expected op-r9-committed replay, got %q", replayed)
		}
		if rem := wal.RemainingAt(91, time.Now()); rem != 150_000 {
			t.Fatalf("expected 150000 bytes after R9 upgrade recovery, got %d", rem)
		}
	})

	t.Run("RequestGrantSlice rejects malformed HTTP 200 missing granted_bytes or empty expires_at", func(t *testing.T) {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		var payload string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(payload))
		}))
		defer srv.Close()
		client := &CentralClient{
			BaseURL:    srv.URL,
			NodeID:     1,
			PrivateKey: priv,
			HTTPClient: srv.Client(),
		}

		for name, bad := range map[string]string{
			"missing_granted_bytes": `{"code":0,"data":{"slice_id":"s1"}}`,
			"null_granted_bytes":    `{"code":0,"data":{"slice_id":"s1","granted_bytes":null}}`,
			"empty_expires_at":      `{"code":0,"data":{"slice_id":"s1","granted_bytes":0,"expires_at":""}}`,
			"whitespace_expires_at": `{"code":0,"data":{"slice_id":"s1","granted_bytes":0,"expires_at":"   "}}`,
			"unix_epoch_zero":       `{"code":0,"data":{"slice_id":"s1","granted_bytes":0,"expires_at":"1970-01-01T00:00:00Z"}}`,
			"unix_epoch_zero_frac":  `{"code":0,"data":{"slice_id":"s1","granted_bytes":0,"expires_at":"1970-01-01T00:00:00.500Z"}}`,
			"bad_rfc3339":           `{"code":0,"data":{"slice_id":"s1","granted_bytes":0,"expires_at":"not-a-time"}}`,
		} {
			payload = bad
			if _, _, _, err := client.RequestGrantSlice(context.Background(), 62, 0, ""); err == nil {
				t.Fatalf("expected malformed HTTP 200 (%s) to be rejected", name)
			}
		}

		for name, okBody := range map[string]string{
			"omitted_expires_at": `{"code":0,"data":{"slice_id":"s-ok-1","granted_bytes":0}}`,
			"null_expires_at":    `{"code":0,"data":{"slice_id":"s-ok-2","granted_bytes":1024,"expires_at":null}}`,
		} {
			payload = okBody
			sid, granted, exp, err := client.RequestGrantSlice(context.Background(), 62, 0, "")
			if err != nil || sid == "" || granted < 0 || !exp.IsZero() {
				t.Fatalf("expected valid unbounded HTTP 200 (%s) to succeed, got sid=%q granted=%d exp=%v err=%v", name, sid, granted, exp, err)
			}
		}
	})

	t.Run("UpdateSnapshot rejects equal tuple with divergent signed KeyID", func(t *testing.T) {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		now := time.Now().UTC().Truncate(time.Second)
		gate := NewAdmissionGate(pub, nil, nil, 0, 0)
		snap1 := &edgeproto.RevocationSnapshot{
			Seq:        10,
			IssuedAt:   now.Unix(),
			ValidUntil: now.Add(2 * time.Minute).Unix(),
		}
		if err := edgeproto.SignRevocationSnapshot(priv, "kid-a", snap1); err != nil {
			t.Fatalf("sign snap1: %v", err)
		}
		if err := gate.UpdateSnapshot(snap1); err != nil {
			t.Fatalf("initial snapshot failed: %v", err)
		}

		// Identical canonical payload with same tuple is idempotent.
		if err := gate.UpdateSnapshot(snap1); err != nil {
			t.Fatalf("identical snapshot should be idempotent, got %v", err)
		}

		// Same (Seq, IssuedAt, ValidUntil) with different signed KeyID MUST be rejected!
		snap2 := &edgeproto.RevocationSnapshot{
			Seq:        10,
			IssuedAt:   now.Unix(),
			ValidUntil: now.Add(2 * time.Minute).Unix(),
		}
		if err := edgeproto.SignRevocationSnapshot(priv, "kid-b", snap2); err != nil {
			t.Fatalf("sign snap2: %v", err)
		}
		if err := gate.UpdateSnapshot(snap2); !errors.Is(err, edgeproto.ErrRevocationSnapshotBehind) {
			t.Fatalf("expected ErrRevocationSnapshotBehind for divergent KeyID, got %v", err)
		}
	})
}
