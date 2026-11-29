package edgeproto

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var (
	ErrGrantSliceExhausted = errors.New("edgeproto: grant byte slice exhausted")
	ErrGrantWALExpired     = errors.New("edgeproto: landing grant expired")
	ErrGrantWALRevoked     = errors.New("edgeproto: landing grant revoked")
	ErrGrantInvalidAmount  = errors.New("edgeproto: invalid byte amount")
)

type grantWALOp string

const (
	walOpSliceGranted  grantWALOp = "slice_granted"
	walOpExpirySynced  grantWALOp = "expiry_synced"
	walOpPreDebit      grantWALOp = "pre_debit"
	walOpRefundUnused  grantWALOp = "refund_unused"
	walOpRevokeGrant   grantWALOp = "revoke_grant"
	walOpSnapshotState grantWALOp = "snapshot_state"
	walOpRefillPending grantWALOp = "refill_pending"
)

type grantWALRecord struct {
	Op            grantWALOp `json:"op"`
	SliceID       string     `json:"slice_id,omitempty"`
	DebitID       string     `json:"debit_id,omitempty"`
	OperationID   string     `json:"operation_id,omitempty"`
	GrantID       int64      `json:"grant_id"`
	Bytes         int64      `json:"bytes,omitempty"`
	ExpiresAtUnix int64      `json:"expires_at_unix,omitempty"`
	Revoked       bool       `json:"revoked,omitempty"`
	TimestampUnix int64      `json:"ts"`
}

type grantState struct {
	remaining     int64
	consumed      int64
	expiresAtUnix int64 // 0 means no expiry
	revoked       bool
}

// GrantWAL implements the Codex Blocker #1.5 pre-debited disjoint byte-slice WAL
// for Landing nodes:
//   - Slices granted by Central are deduplicated by slice_id and persisted durably.
//   - Pending refill operation_ids are persisted BEFORE the Central RPC and cleared only when
//     a slice is durably recorded, guaranteeing exact replay recovery after ambiguous/lost replies.
//   - Every forwarded chunk is durably pre-debited (fsynced) BEFORE bytes cross the wire.
//   - On restart/crash recovery, uncertain in-flight pre-debits remain charged (never refunded),
//     guaranteeing a crash or parallel stream can NEVER double-spend a slice.
//   - Fails closed with ErrGrantSliceExhausted at the exact last admitted byte.
type GrantWAL struct {
	mu               sync.Mutex
	path             string
	file             *os.File
	grants           map[int64]*grantState
	seenSlices       map[string]struct{}
	pendingRefillOps map[int64]string
	activeDebits     map[string]int64 // debitID -> remaining refundable bytes (only in-process before crash)
	recordCount      int
	needsDirSync     bool // true after rename succeeded until parent dir fsync succeeds
}

// OpenGrantWAL opens (or creates) and replays a durable GrantWAL at path.
func OpenGrantWAL(path string) (*GrantWAL, error) {
	if path == "" {
		return nil, errors.New("edgeproto: empty grant WAL path")
	}
	if err := mkdirAllDurable(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}

	w := &GrantWAL{
		path:             path,
		grants:           make(map[int64]*grantState),
		seenSlices:       make(map[string]struct{}),
		pendingRefillOps: make(map[int64]string),
		activeDebits:     make(map[string]int64),
	}

	if err := w.replay(); err != nil {
		return nil, err
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syncDir(filepath.Dir(path)); err != nil {
		_ = f.Close()
		return nil, err
	}
	w.file = f
	return w, nil
}

func (w *GrantWAL) replay() error {
	f, err := os.Open(w.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	reader := bufio.NewReaderSize(f, 64*1024)
	var validOffset int64
	needsTruncate := false
	for {
		chunk, rErr := reader.ReadBytes('\n')
		// Inspect non-EOF read errors BEFORE examining partial data so an I/O fault
		// NEVER triggers WAL truncation or discards valid later records!
		if rErr != nil && !errors.Is(rErr, io.EOF) {
			_ = f.Close()
			return rErr
		}
		if len(chunk) > 0 {
			endsWithNL := chunk[len(chunk)-1] == '\n'
			trimmed := bytes.TrimSpace(chunk)
			if len(trimmed) == 0 {
				if endsWithNL {
					validOffset += int64(len(chunk))
				} else if errors.Is(rErr, io.EOF) {
					needsTruncate = true
					break
				}
			} else {
				var rec grantWALRecord
				if uErr := json.Unmarshal(trimmed, &rec); uErr != nil {
					if !endsWithNL && errors.Is(rErr, io.EOF) {
						// Demonstrable torn trailing record at confirmed EOF: truncate to last
						// verified newline boundary before opening with O_APPEND.
						needsTruncate = true
						break
					}
					_ = f.Close()
					return fmt.Errorf("edgeproto: grant WAL interior corruption at byte offset %d: %w", validOffset, uErr)
				}
				if !endsWithNL && errors.Is(rErr, io.EOF) {
					// Unterminated trailing JSON at confirmed EOF: truncate before O_APPEND
					// so future records start cleanly on their own line.
					needsTruncate = true
					break
				}
				if aErr := w.applyRecordLocked(rec, true); aErr != nil {
					_ = f.Close()
					return fmt.Errorf("edgeproto: grant WAL interior corruption at byte offset %d: %w", validOffset, aErr)
				}
				w.recordCount++
				validOffset += int64(len(chunk))
			}
		}
		if errors.Is(rErr, io.EOF) {
			break
		}
	}
	_ = f.Close()
	if needsTruncate {
		wf, oErr := os.OpenFile(w.path, os.O_WRONLY, 0o600)
		if oErr != nil {
			return oErr
		}
		tErr := wf.Truncate(validOffset)
		sErr := wf.Sync()
		cErr := wf.Close()
		if tErr != nil {
			return tErr
		}
		if sErr != nil {
			return sErr
		}
		if cErr != nil {
			return cErr
		}
	}
	return nil
}

func (w *GrantWAL) getOrCreateLocked(grantID int64) *grantState {
	st, ok := w.grants[grantID]
	if !ok {
		st = &grantState{}
		w.grants[grantID] = st
	}
	return st
}

func (w *GrantWAL) applyRecordLocked(rec grantWALRecord, replaying bool) error {
	switch rec.Op {
	case walOpSliceGranted:
		if rec.GrantID <= 0 || rec.Bytes < 0 || rec.ExpiresAtUnix < 0 {
			return fmt.Errorf("corrupt slice_granted record (grant_id=%d, bytes=%d, expires_at_unix=%d)", rec.GrantID, rec.Bytes, rec.ExpiresAtUnix)
		}
		st := w.getOrCreateLocked(rec.GrantID)
		// Preserve durable pendingRefillOps across legacy R9 synthetic 0-byte `exp-sync-*`
		// slice_granted records so upgrading from an R9 WAL still recovers an earlier
		// committed-but-unacknowledged refill operation_id idempotently!
		isLegacyExpirySync := rec.Bytes == 0 && strings.HasPrefix(rec.SliceID, "exp-sync-")
		if !isLegacyExpirySync {
			delete(w.pendingRefillOps, rec.GrantID)
		}
		if rec.SliceID != "" {
			if _, dup := w.seenSlices[rec.SliceID]; dup {
				// Even for a replayed slice_id, adopt the authoritative grant expiry
				// (including 0 for unbounded grants) so an R6 30-minute replay expiry
				// can never keep an unbounded grant permanently expired!
				st.expiresAtUnix = rec.ExpiresAtUnix
				return nil
			}
			w.seenSlices[rec.SliceID] = struct{}{}
		}
		if rec.Bytes > 0 {
			if st.remaining > math.MaxInt64-rec.Bytes {
				return fmt.Errorf("%w: grant_id=%d remaining balance overflow", ErrGrantInvalidAmount, rec.GrantID)
			}
			st.remaining += rec.Bytes
		}
		// Always replace cached expiry with Central's authoritative grant expiry
		// (0 clears any stale R6 bounded timestamp for an unbounded grant!).
		st.expiresAtUnix = rec.ExpiresAtUnix
	case walOpExpirySynced:
		if rec.GrantID <= 0 || rec.ExpiresAtUnix < 0 {
			return fmt.Errorf("corrupt expiry_synced record (grant_id=%d, expires_at_unix=%d)", rec.GrantID, rec.ExpiresAtUnix)
		}
		st := w.getOrCreateLocked(rec.GrantID)
		// Persists authoritative expiry WITHOUT clearing pendingRefillOps!
		st.expiresAtUnix = rec.ExpiresAtUnix
	case walOpRefillPending:
		if rec.GrantID <= 0 || rec.OperationID == "" {
			return fmt.Errorf("corrupt refill_pending record (grant_id=%d, empty_op=%v)", rec.GrantID, rec.OperationID == "")
		}
		w.pendingRefillOps[rec.GrantID] = rec.OperationID
	case walOpPreDebit:
		if rec.GrantID <= 0 || rec.Bytes <= 0 {
			return fmt.Errorf("corrupt pre_debit record (grant_id=%d, bytes=%d)", rec.GrantID, rec.Bytes)
		}
		st := w.getOrCreateLocked(rec.GrantID)
		if st.remaining >= rec.Bytes {
			st.remaining -= rec.Bytes
		} else {
			st.remaining = 0
		}
		if st.consumed <= math.MaxInt64-rec.Bytes {
			st.consumed += rec.Bytes
		} else {
			st.consumed = math.MaxInt64
		}
		if !replaying && rec.DebitID != "" {
			w.activeDebits[rec.DebitID] = rec.Bytes
		}
	case walOpRefundUnused:
		if rec.GrantID <= 0 || rec.Bytes <= 0 || rec.DebitID == "" {
			return fmt.Errorf("corrupt refund_unused record (grant_id=%d, bytes=%d, empty_debit=%v)", rec.GrantID, rec.Bytes, rec.DebitID == "")
		}
		st := w.getOrCreateLocked(rec.GrantID)
		if st.remaining > math.MaxInt64-rec.Bytes {
			return fmt.Errorf("%w: grant_id=%d refund balance overflow", ErrGrantInvalidAmount, rec.GrantID)
		}
		st.remaining += rec.Bytes
		if st.consumed >= rec.Bytes {
			st.consumed -= rec.Bytes
		} else {
			st.consumed = 0
		}
	case walOpRevokeGrant:
		if rec.GrantID <= 0 {
			return fmt.Errorf("corrupt revoke_grant record (grant_id=%d)", rec.GrantID)
		}
		st := w.getOrCreateLocked(rec.GrantID)
		delete(w.pendingRefillOps, rec.GrantID)
		st.revoked = true
		st.remaining = 0
	case walOpSnapshotState:
		if rec.SliceID != "" {
			w.seenSlices[rec.SliceID] = struct{}{}
		} else if rec.OperationID != "" {
			if rec.GrantID <= 0 {
				return fmt.Errorf("corrupt snapshot_state pending op (grant_id=%d)", rec.GrantID)
			}
			w.pendingRefillOps[rec.GrantID] = rec.OperationID
		} else {
			if rec.GrantID <= 0 || rec.Bytes < 0 || rec.ExpiresAtUnix < 0 {
				return fmt.Errorf("corrupt snapshot_state grant record (grant_id=%d, bytes=%d, expires_at_unix=%d)", rec.GrantID, rec.Bytes, rec.ExpiresAtUnix)
			}
			st := w.getOrCreateLocked(rec.GrantID)
			st.remaining = rec.Bytes
			st.expiresAtUnix = rec.ExpiresAtUnix
			st.revoked = rec.Revoked
		}
	default:
		return fmt.Errorf("unknown grant WAL op %q", rec.Op)
	}
	return nil
}

func (w *GrantWAL) appendDurableLocked(rec grantWALRecord) error {
	if w.file == nil {
		return errors.New("edgeproto: grant WAL closed")
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if _, err := w.file.Write(raw); err != nil {
		return err
	}
	if err := w.file.Sync(); err != nil {
		return err
	}
	w.recordCount++
	return nil
}

func newRandomHexID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// PendingRefillOp returns any durably recorded pending refill operation_id without creating one.
func (w *GrantWAL) PendingRefillOp(grantID int64) string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.pendingRefillOps[grantID]
}

// SyncExpiry durably persists Central's authoritative grant expiry WITHOUT adding bytes
// or clearing any durable pendingRefillOps[grantID] identity!
func (w *GrantWAL) SyncExpiry(grantID int64, expiresAt time.Time) error {
	if grantID <= 0 {
		return ErrGrantInvalidAmount
	}
	var expiresAtUnix int64
	if !expiresAt.IsZero() {
		expiresAtUnix = expiresAt.Unix()
		if expiresAtUnix <= 0 {
			return ErrGrantInvalidAmount
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if st, ok := w.grants[grantID]; ok && st.revoked {
		return ErrGrantWALRevoked
	}
	rec := grantWALRecord{
		Op:            walOpExpirySynced,
		GrantID:       grantID,
		ExpiresAtUnix: expiresAtUnix,
		TimestampUnix: time.Now().Unix(),
	}
	if err := w.appendDurableLocked(rec); err != nil {
		return err
	}
	if err := w.applyRecordLocked(rec, false); err != nil {
		return err
	}
	return nil
}

// GetOrCreatePendingRefillOp durably persists an idempotent operation_id for grantID BEFORE
// contacting Central so any transport/decode error or crash can replay the exact same
// operation_id and recover an already-committed slice without stranding final quota bytes.
func (w *GrantWAL) GetOrCreatePendingRefillOp(grantID int64) (string, error) {
	if grantID <= 0 {
		return "", ErrGrantInvalidAmount
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if st, ok := w.grants[grantID]; ok && st.revoked {
		return "", ErrGrantWALRevoked
	}
	if opID := w.pendingRefillOps[grantID]; opID != "" {
		return opID, nil
	}
	opID := fmt.Sprintf("slice-%d-%s", grantID, newRandomHexID())
	rec := grantWALRecord{
		Op:            walOpRefillPending,
		OperationID:   opID,
		GrantID:       grantID,
		TimestampUnix: time.Now().Unix(),
	}
	if err := w.appendDurableLocked(rec); err != nil {
		return "", err
	}
	w.applyRecordLocked(rec, false)
	return opID, nil
}

// AddSlice durably records a disjoint byte slice reserved from Berth Central.
// Replaying the same sliceID is idempotent and never adds bytes twice.
func (w *GrantWAL) AddSlice(sliceID string, grantID int64, bytes int64, expiresAt time.Time) error {
	if sliceID == "" || grantID <= 0 || bytes < 0 {
		return ErrGrantInvalidAmount
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	var expUnix int64
	if !expiresAt.IsZero() {
		expUnix = expiresAt.Unix()
		if expUnix <= 0 {
			return ErrGrantInvalidAmount
		}
	}
	st := w.getOrCreateLocked(grantID)
	if st.revoked {
		return ErrGrantWALRevoked
	}
	if _, dup := w.seenSlices[sliceID]; dup {
		if !(bytes == 0 && strings.HasPrefix(sliceID, "exp-sync-")) {
			delete(w.pendingRefillOps, grantID)
		}
		// If Central replayed an already-seen slice with a corrected grant expiry
		// (e.g., clearing a stale R6 30-minute timestamp to 0 for an unbounded grant),
		// persist the expiry update with 0 extra bytes so restart preserves recovery!
		if st.expiresAtUnix != expUnix {
			rec := grantWALRecord{
				Op:            walOpSliceGranted,
				SliceID:       sliceID,
				GrantID:       grantID,
				Bytes:         0,
				ExpiresAtUnix: expUnix,
				TimestampUnix: time.Now().Unix(),
			}
			if err := w.appendDurableLocked(rec); err != nil {
				return err
			}
			if err := w.applyRecordLocked(rec, false); err != nil {
				return err
			}
		}
		return nil
	}
	if bytes > 0 && st.remaining > math.MaxInt64-bytes {
		return fmt.Errorf("%w: grant_id=%d remaining balance overflow", ErrGrantInvalidAmount, grantID)
	}
	rec := grantWALRecord{
		Op:            walOpSliceGranted,
		SliceID:       sliceID,
		GrantID:       grantID,
		Bytes:         bytes,
		ExpiresAtUnix: expUnix,
		TimestampUnix: time.Now().Unix(),
	}
	if err := w.appendDurableLocked(rec); err != nil {
		return err
	}
	if err := w.applyRecordLocked(rec, false); err != nil {
		return err
	}
	return nil
}

// PreDebit durably commits chunkBytes BEFORE forwarding bytes in either direction,
// tracking the debit in activeDebits so the caller can refund confirmed-unsent tail bytes
// or call MarkDebitSettled once sent.
func (w *GrantWAL) PreDebit(grantID int64, chunkBytes int64, now time.Time) (string, error) {
	return w.preDebitInternal(grantID, chunkBytes, now, true)
}

// PreDebitSettled durably commits chunkBytes for callers that never refund that debit
// (e.g. HTTP ingress, WS frames, raw tunnel), avoiding unbounded activeDebits growth.
func (w *GrantWAL) PreDebitSettled(grantID int64, chunkBytes int64, now time.Time) (string, error) {
	return w.preDebitInternal(grantID, chunkBytes, now, false)
}

func (w *GrantWAL) preDebitInternal(grantID int64, chunkBytes int64, now time.Time, trackActive bool) (string, error) {
	if grantID <= 0 || chunkBytes <= 0 {
		return "", ErrGrantInvalidAmount
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	st := w.getOrCreateLocked(grantID)
	if st.revoked {
		return "", ErrGrantWALRevoked
	}
	if st.expiresAtUnix > 0 && now.Unix() >= st.expiresAtUnix {
		return "", ErrGrantWALExpired
	}
	if st.remaining < chunkBytes {
		return "", fmt.Errorf("%w: grant=%d need=%d rem=%d", ErrGrantSliceExhausted, grantID, chunkBytes, st.remaining)
	}
	debitID := newRandomHexID()
	rec := grantWALRecord{
		Op:            walOpPreDebit,
		DebitID:       debitID,
		GrantID:       grantID,
		Bytes:         chunkBytes,
		TimestampUnix: now.Unix(),
	}
	if err := w.appendDurableLocked(rec); err != nil {
		return "", err
	}
	w.applyRecordLocked(rec, !trackActive)
	return debitID, nil
}

// PreDebitUpTo durably pre-debits min(wantBytes, remaining) so streaming cutoffs
// stop at the exact last admitted byte without over-spending.
func (w *GrantWAL) PreDebitUpTo(grantID int64, wantBytes int64, now time.Time) (int64, string, error) {
	if grantID <= 0 || wantBytes <= 0 {
		return 0, "", ErrGrantInvalidAmount
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	st := w.getOrCreateLocked(grantID)
	if st.revoked {
		return 0, "", ErrGrantWALRevoked
	}
	if st.expiresAtUnix > 0 && now.Unix() >= st.expiresAtUnix {
		return 0, "", ErrGrantWALExpired
	}
	if st.remaining <= 0 {
		return 0, "", fmt.Errorf("%w: grant=%d rem=0", ErrGrantSliceExhausted, grantID)
	}
	admit := wantBytes
	if admit > st.remaining {
		admit = st.remaining
	}
	debitID := newRandomHexID()
	rec := grantWALRecord{
		Op:            walOpPreDebit,
		DebitID:       debitID,
		GrantID:       grantID,
		Bytes:         admit,
		TimestampUnix: now.Unix(),
	}
	if err := w.appendDurableLocked(rec); err != nil {
		return 0, "", err
	}
	w.applyRecordLocked(rec, false)
	return admit, debitID, nil
}

// RefundConfirmedUnsent refunds strictly unused tail bytes from an active in-process
// pre-debit when the caller proves those bytes were never forwarded. Because activeDebits
// is in-memory only, a crash after PreDebit can NEVER trigger a refund upon restart.
func (w *GrantWAL) RefundConfirmedUnsent(debitID string, grantID int64, unusedBytes int64) error {
	if debitID == "" || grantID <= 0 || unusedBytes <= 0 {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	orig, ok := w.activeDebits[debitID]
	if !ok || unusedBytes > orig {
		return fmt.Errorf("%w: refund exceeds debit", ErrGrantInvalidAmount)
	}
	st := w.getOrCreateLocked(grantID)
	if st.revoked {
		delete(w.activeDebits, debitID)
		return nil
	}
	if st.remaining > math.MaxInt64-unusedBytes {
		return fmt.Errorf("%w: grant_id=%d refund balance overflow", ErrGrantInvalidAmount, grantID)
	}
	rec := grantWALRecord{
		Op:            walOpRefundUnused,
		DebitID:       debitID,
		GrantID:       grantID,
		Bytes:         unusedBytes,
		TimestampUnix: time.Now().Unix(),
	}
	if err := w.appendDurableLocked(rec); err != nil {
		return err
	}
	w.applyRecordLocked(rec, false)
	delete(w.activeDebits, debitID)
	return nil
}

// MarkDebitSettled clears an in-process debit entry once its bytes have crossed the wire.
func (w *GrantWAL) MarkDebitSettled(debitID string) {
	w.mu.Lock()
	delete(w.activeDebits, debitID)
	w.mu.Unlock()
}

// RevokeGrant durably marks a grant revoked and zeroes its local remaining slice.
func (w *GrantWAL) RevokeGrant(grantID int64) error {
	if grantID <= 0 {
		return ErrGrantInvalidAmount
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	rec := grantWALRecord{
		Op:            walOpRevokeGrant,
		GrantID:       grantID,
		Revoked:       true,
		TimestampUnix: time.Now().Unix(),
	}
	if err := w.appendDurableLocked(rec); err != nil {
		return err
	}
	w.applyRecordLocked(rec, false)
	return nil
}

// Remaining returns the currently available pre-debitable bytes for grantID at wall clock now.
func (w *GrantWAL) Remaining(grantID int64) int64 {
	return w.RemainingAt(grantID, time.Now())
}

// RemainingAt returns the currently available pre-debitable bytes for grantID at now.
func (w *GrantWAL) RemainingAt(grantID int64, now time.Time) int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	st, ok := w.grants[grantID]
	if !ok || st.revoked {
		return 0
	}
	if st.expiresAtUnix > 0 && now.Unix() >= st.expiresAtUnix {
		return 0
	}
	return st.remaining
}

// HasExpiredLocalBalance reports whether grantID holds positive unspent local bytes
// trapped behind an elapsed cached expiry timestamp (e.g., an R6 30-minute replay expiry).
func (w *GrantWAL) HasExpiredLocalBalance(grantID int64, now time.Time) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	st, ok := w.grants[grantID]
	if !ok || st.revoked || st.remaining <= 0 || st.expiresAtUnix <= 0 {
		return false
	}
	return now.Unix() >= st.expiresAtUnix
}

// TotalConsumed returns the cumulative durably charged bytes for grantID.
func (w *GrantWAL) TotalConsumed(grantID int64) int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	st, ok := w.grants[grantID]
	if !ok {
		return 0
	}
	return st.consumed
}

// NeedsRefill reports whether grantID's remaining slice is at or below lowWatermark
// or its cached slice expiry has elapsed at wall clock now.
func (w *GrantWAL) NeedsRefill(grantID int64, lowWatermark int64) bool {
	return w.NeedsRefillAt(grantID, lowWatermark, time.Now())
}

// NeedsRefillAt reports whether grantID's remaining slice is at or below lowWatermark
// or its cached slice expiry has elapsed at now.
func (w *GrantWAL) NeedsRefillAt(grantID int64, lowWatermark int64, now time.Time) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	st, ok := w.grants[grantID]
	if !ok {
		return true
	}
	if st.revoked {
		return false
	}
	if st.expiresAtUnix > 0 && now.Unix() >= st.expiresAtUnix {
		return true
	}
	return st.remaining <= lowWatermark
}

// Compact atomically rewrites the WAL to a compact snapshot preserving seenSliceIDs
// and per-grant remaining/revoked state.
func (w *GrantWAL) Compact() error {
	w.mu.Lock()
	defer w.mu.Unlock()

	tmpPath := w.path + ".compact.tmp"
	tmp, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	nowUnix := time.Now().Unix()
	writeRec := func(rec grantWALRecord) error {
		b, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		b = append(b, '\n')
		_, err = tmp.Write(b)
		return err
	}

	for sid := range w.seenSlices {
		if err := writeRec(grantWALRecord{
			Op:            walOpSnapshotState,
			SliceID:       sid,
			TimestampUnix: nowUnix,
		}); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
			return err
		}
	}
	for gid, opID := range w.pendingRefillOps {
		if err := writeRec(grantWALRecord{
			Op:            walOpSnapshotState,
			OperationID:   opID,
			GrantID:       gid,
			TimestampUnix: nowUnix,
		}); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
			return err
		}
	}
	for gid, st := range w.grants {
		if err := writeRec(grantWALRecord{
			Op:            walOpSnapshotState,
			GrantID:       gid,
			Bytes:         st.remaining,
			ExpiresAtUnix: st.expiresAtUnix,
			Revoked:       st.revoked,
			TimestampUnix: nowUnix,
		}); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
			return err
		}
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}

	if w.file != nil {
		_ = w.file.Close()
		w.file = nil
	}
	if err := os.Rename(tmpPath, w.path); err != nil {
		// Best-effort restore writer handle on failed rename ONLY when the existing WAL inode
		// was previously durably synced (never reopen a prior unsynced replacement inode!).
		if !w.needsDirSync {
			if rf, rErr := os.OpenFile(w.path, os.O_WRONLY|os.O_APPEND, 0o600); rErr == nil {
				w.file = rf
			}
		}
		return err
	}
	w.needsDirSync = true
	if err := syncDir(filepath.Dir(w.path)); err != nil {
		// Rename succeeded but parent directory fsync failed: leave w.file nil and
		// needsDirSync=true so subsequent grant appends (or failed retries) fail closed
		// rather than claiming durable debits on an unsynced replacement inode!
		return err
	}
	w.needsDirSync = false
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	w.file = f
	w.recordCount = len(w.seenSlices) + len(w.grants)
	return nil
}

// Close closes the underlying WAL file cleanly.
func (w *GrantWAL) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file != nil {
		err := w.file.Close()
		w.file = nil
		return err
	}
	return nil
}
