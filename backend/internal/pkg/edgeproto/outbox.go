package edgeproto

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

// UsageReceipt is the immutable idempotent usage/TTFT/status receipt emitted by
// Landing nodes to Berth Central (Codex Blocker #1.1).
type UsageReceipt struct {
	ReceiptID           string  `json:"receipt_id"`
	NodeID              int64   `json:"node_id"`
	LeaseID             string  `json:"lease_id"`
	GrantID             int64   `json:"grant_id"`
	UserID              int64   `json:"user_id"`
	APIKeyID            int64   `json:"api_key_id"`
	AccountID           int64   `json:"account_id"`
	WorkSessionID       int64   `json:"work_session_id"`
	Platform            string  `json:"platform"`
	Model               string  `json:"model,omitempty"`
	InputTokens         int     `json:"input_tokens,omitempty"`
	OutputTokens        int     `json:"output_tokens,omitempty"`
	CacheCreationTokens int     `json:"cache_creation_tokens,omitempty"`
	CacheReadTokens     int     `json:"cache_read_tokens,omitempty"`
	Stream              bool    `json:"stream,omitempty"`
	IngressBytes        int64   `json:"ingress_bytes"`
	EgressBytes         int64   `json:"egress_bytes"`
	TotalBytes          int64   `json:"total_bytes"`
	RequestCount        int     `json:"request_count"`
	StatusCode          int     `json:"status_code"`
	TTFTMs              int64   `json:"ttft_ms"`
	DurationMs          int64   `json:"duration_ms"`
	CreatedAtUnix       int64   `json:"created_at"`
	// Server-side settlement telemetry populated by Berth Central during outbox ingestion.
	TotalCost        float64 `json:"-"`
	ActualCost       float64 `json:"-"`
	AccountStatsCost float64 `json:"-"`
	UsageLogID       int64   `json:"-"`
}

type outboxEntry struct {
	Op      string        `json:"op"` // "put" | "ack"
	Receipt *UsageReceipt `json:"receipt,omitempty"`
	AckIDs  []string      `json:"ack_ids,omitempty"`
}

// outboxReplayReceipt mirrors ALL 17 non-omitempty writer-emitted fields of UsageReceipt as
// pointers so Go's encoding/json CANNOT silently default any missing/truncated attribution,
// grant, lease, timing, or metering field to zero during WAL recovery (matching Rust serde!).
type outboxReplayReceipt struct {
	ReceiptID           *string `json:"receipt_id"`
	NodeID              *int64  `json:"node_id"`
	LeaseID             *string `json:"lease_id"`
	GrantID             *int64  `json:"grant_id"`
	UserID              *int64  `json:"user_id"`
	APIKeyID            *int64  `json:"api_key_id"`
	AccountID           *int64  `json:"account_id"`
	WorkSessionID       *int64  `json:"work_session_id"`
	Platform            *string `json:"platform"`
	InputTokens         *int    `json:"input_tokens,omitempty"`
	OutputTokens        *int    `json:"output_tokens,omitempty"`
	CacheCreationTokens *int    `json:"cache_creation_tokens,omitempty"`
	CacheReadTokens     *int    `json:"cache_read_tokens,omitempty"`
	IngressBytes        *int64  `json:"ingress_bytes"`
	EgressBytes         *int64  `json:"egress_bytes"`
	TotalBytes          *int64  `json:"total_bytes"`
	RequestCount        *int    `json:"request_count"`
	StatusCode          *int    `json:"status_code"`
	TTFTMs              *int64  `json:"ttft_ms"`
	DurationMs          *int64  `json:"duration_ms"`
	CreatedAtUnix       *int64  `json:"created_at"`
}

type outboxReplayEntry struct {
	Op      string               `json:"op"`
	Receipt *outboxReplayReceipt `json:"receipt,omitempty"`
}

func validateReplayPutJSON(trimmed []byte) error {
	var raw outboxReplayEntry
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	r := raw.Receipt
	if r == nil ||
		r.ReceiptID == nil || *r.ReceiptID == "" ||
		r.NodeID == nil || *r.NodeID < 0 ||
		r.LeaseID == nil ||
		r.GrantID == nil || *r.GrantID < 0 ||
		r.UserID == nil || *r.UserID < 0 ||
		r.APIKeyID == nil || *r.APIKeyID < 0 ||
		r.AccountID == nil || *r.AccountID < 0 ||
		r.WorkSessionID == nil || *r.WorkSessionID < 0 ||
		r.Platform == nil ||
		(r.InputTokens != nil && *r.InputTokens < 0) ||
		(r.OutputTokens != nil && *r.OutputTokens < 0) ||
		(r.CacheCreationTokens != nil && *r.CacheCreationTokens < 0) ||
		(r.CacheReadTokens != nil && *r.CacheReadTokens < 0) ||
		r.IngressBytes == nil || *r.IngressBytes < 0 ||
		r.EgressBytes == nil || *r.EgressBytes < 0 ||
		*r.IngressBytes > math.MaxInt64-*r.EgressBytes ||
		r.TotalBytes == nil || *r.TotalBytes < 0 ||
		r.RequestCount == nil || *r.RequestCount < 0 ||
		r.StatusCode == nil || *r.StatusCode < 0 ||
		r.TTFTMs == nil || *r.TTFTMs < 0 ||
		r.DurationMs == nil || *r.DurationMs < 0 ||
		r.CreatedAtUnix == nil || *r.CreatedAtUnix < 0 {
		return errors.New("missing or negative required writer-emitted receipt fields")
	}
	return nil
}

// OutboxWAL persists terminal usage receipts to an append-only JSONL WAL BEFORE
// completing requests and flushes them idempotently to Berth Central with
// exponential backoff + compaction after ACK (Codex Blocker #1.1).
type OutboxWAL struct {
	mu               sync.Mutex
	path             string
	file             *os.File
	pending          map[string]UsageReceipt
	order            []string
	unpersisted      map[string]UsageReceipt
	unpersistedOrder []string
	degraded         atomic.Bool
	ackedCount       int
	compactHint      int
	notifyCh         chan struct{}
}

// OpenOutboxWAL opens (or creates) and replays an OutboxWAL at path.
func OpenOutboxWAL(path string) (*OutboxWAL, error) {
	if path == "" {
		return nil, errors.New("edgeproto: empty outbox WAL path")
	}
	if err := mkdirAllDurable(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}

	o := &OutboxWAL{
		path:        path,
		pending:     make(map[string]UsageReceipt),
		unpersisted: make(map[string]UsageReceipt),
		compactHint: 64,
		notifyCh:    make(chan struct{}, 1),
	}

	if err := o.replay(); err != nil {
		return nil, err
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	// Durably sync parent directory so initial WAL file creation survives power loss before
	// the first compaction!
	if err := syncDir(filepath.Dir(path)); err != nil {
		_ = f.Close()
		return nil, err
	}
	o.file = f
	return o, nil
}

func (o *OutboxWAL) replay() error {
	f, err := os.Open(o.path)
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
				var ent outboxEntry
				if uErr := json.Unmarshal(trimmed, &ent); uErr != nil {
					if !endsWithNL && errors.Is(rErr, io.EOF) {
						// Demonstrable torn trailing record at confirmed EOF.
						needsTruncate = true
						break
					}
					_ = f.Close()
					return fmt.Errorf("edgeproto: outbox WAL interior corruption at byte offset %d: %w", validOffset, uErr)
				}
				if !endsWithNL && errors.Is(rErr, io.EOF) {
					needsTruncate = true
					break
				}
				switch ent.Op {
				case "put":
					if err := validateReplayPutJSON(trimmed); err != nil || ent.Receipt == nil || ent.Receipt.ReceiptID == "" {
						_ = f.Close()
						return fmt.Errorf("edgeproto: outbox WAL corrupt put at byte offset %d: %v", validOffset, err)
					}
					if _, exists := o.pending[ent.Receipt.ReceiptID]; !exists {
						o.order = append(o.order, ent.Receipt.ReceiptID)
					}
					o.pending[ent.Receipt.ReceiptID] = *ent.Receipt
				case "ack":
					if len(ent.AckIDs) == 0 {
						_ = f.Close()
						return fmt.Errorf("edgeproto: outbox WAL corrupt ack at byte offset %d: empty ack_ids", validOffset)
					}
					for _, id := range ent.AckIDs {
						if id == "" {
							_ = f.Close()
							return fmt.Errorf("edgeproto: outbox WAL corrupt ack at byte offset %d: empty receipt id", validOffset)
						}
						if _, exists := o.pending[id]; exists {
							delete(o.pending, id)
							o.ackedCount++
						}
					}
				default:
					_ = f.Close()
					return fmt.Errorf("edgeproto: outbox WAL unknown op %q at byte offset %d", ent.Op, validOffset)
				}
				validOffset += int64(len(chunk))
			}
		}
		if errors.Is(rErr, io.EOF) {
			break
		}
	}
	_ = f.Close()
	if needsTruncate {
		wf, oErr := os.OpenFile(o.path, os.O_WRONLY, 0o600)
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
	o.rebuildOrderLocked()
	return nil
}

func (o *OutboxWAL) rebuildOrderLocked() {
	kept := o.order[:0]
	for _, id := range o.order {
		if _, ok := o.pending[id]; ok {
			kept = append(kept, id)
		}
	}
	o.order = kept
}

func (o *OutboxWAL) writeDurableLocked(ent outboxEntry) error {
	if o.file == nil {
		return errors.New("edgeproto: outbox WAL closed")
	}
	raw, err := json.Marshal(ent)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	var prevSize int64 = -1
	if st, statErr := o.file.Stat(); statErr == nil {
		prevSize = st.Size()
	}
	if _, err := o.file.Write(raw); err != nil {
		if prevSize >= 0 {
			_ = o.file.Truncate(prevSize)
			_, _ = o.file.Seek(prevSize, io.SeekStart)
		}
		return err
	}
	if err := o.file.Sync(); err != nil {
		if prevSize >= 0 {
			_ = o.file.Truncate(prevSize)
			_, _ = o.file.Seek(prevSize, io.SeekStart)
		}
		return err
	}
	return nil
}

// IsDegraded reports whether a prior durable WAL write/fsync failed and unpersisted receipts
// remain or disk durability has not yet recovered. Landing admission MUST fail closed while true.
func (o *OutboxWAL) IsDegraded() bool {
	if o == nil {
		return false
	}
	return o.degraded.Load()
}

func (o *OutboxWAL) retryUnpersistedLocked() bool {
	// Atomically rewrite the entire WAL (durable pending + unpersisted fallback) to a verified
	// clean boundary via compactLocked() so no short write from a prior I/O failure can ever
	// poison subsequent replay!
	if err := o.compactLocked(); err != nil {
		return false
	}
	return true
}

// Append durably commits a terminal UsageReceipt to disk (fsync) before request finalization.
// If durable disk persistence fails on a valid receipt, the receipt is retained in the in-memory
// unpersisted fallback queue for Central settlement and IsDegraded() flips true so new landing
// traffic fails closed until disk durability recovers.
func (o *OutboxWAL) Append(r UsageReceipt) error {
	if r.ReceiptID == "" {
		return errors.New("edgeproto: receipt_id is required")
	}
	if r.NodeID < 0 || r.GrantID < 0 || r.UserID < 0 || r.APIKeyID < 0 || r.AccountID < 0 ||
		r.WorkSessionID < 0 || r.InputTokens < 0 || r.OutputTokens < 0 ||
		r.CacheCreationTokens < 0 || r.CacheReadTokens < 0 ||
		r.IngressBytes < 0 || r.EgressBytes < 0 || r.TotalBytes < 0 ||
		r.RequestCount < 0 || r.StatusCode < 0 || r.TTFTMs < 0 || r.DurationMs < 0 || r.CreatedAtUnix < 0 {
		return fmt.Errorf("edgeproto: invalid usage receipt (receipt_id=%q grant_id=%d)", r.ReceiptID, r.GrantID)
	}
	if r.IngressBytes > math.MaxInt64-r.EgressBytes {
		return fmt.Errorf("edgeproto: usage receipt byte sum overflow (receipt_id=%q)", r.ReceiptID)
	}
	if r.CreatedAtUnix == 0 {
		r.CreatedAtUnix = time.Now().Unix()
	}
	if r.TotalBytes == 0 && (r.IngressBytes > 0 || r.EgressBytes > 0) {
		r.TotalBytes = r.IngressBytes + r.EgressBytes
	}

	o.mu.Lock()
	defer o.mu.Unlock()

	if _, dup := o.pending[r.ReceiptID]; dup {
		return nil
	}
	if _, dup := o.unpersisted[r.ReceiptID]; dup {
		return nil
	}
	if o.degraded.Load() {
		// While degraded, recover via atomic full compaction BEFORE appending new lines so no
		// prior torn write can ever merge with a subsequent record on disk! Do NOT signal
		// notifyCh when already degraded so sustained disk faults respect exponential backoff.
		if !o.retryUnpersistedLocked() {
			o.unpersisted[r.ReceiptID] = r
			o.unpersistedOrder = append(o.unpersistedOrder, r.ReceiptID)
			return errors.New("edgeproto: outbox WAL degraded; retained receipt in memory fallback")
		}
		o.degraded.Store(false)
	}
	if err := o.writeDurableLocked(outboxEntry{Op: "put", Receipt: &r}); err != nil {
		o.degraded.Store(true)
		o.unpersisted[r.ReceiptID] = r
		o.unpersistedOrder = append(o.unpersistedOrder, r.ReceiptID)
		select {
		case o.notifyCh <- struct{}{}:
		default:
		}
		return err
	}
	o.pending[r.ReceiptID] = r
	o.order = append(o.order, r.ReceiptID)

	select {
	case o.notifyCh <- struct{}{}:
	default:
	}
	return nil
}

// Pending returns a snapshot slice of all un-ACKed receipts with memory-only `unpersisted`
// receipts FIRST (ahead of disk-durable receipts) so durable batch ACK failures can NEVER
// starve crash-vulnerable memory-only receipts!
func (o *OutboxWAL) Pending() []UsageReceipt {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make([]UsageReceipt, 0, len(o.pending)+len(o.unpersisted))
	seen := make(map[string]struct{}, len(o.unpersisted))
	for _, id := range o.unpersistedOrder {
		if r, ok := o.unpersisted[id]; ok {
			out = append(out, r)
			seen[id] = struct{}{}
		}
	}
	for _, id := range o.order {
		if _, dup := seen[id]; dup {
			continue
		}
		if r, ok := o.pending[id]; ok {
			out = append(out, r)
		}
	}
	return out
}

// PendingCount returns the number of un-ACKed receipts waiting for Central delivery.
func (o *OutboxWAL) PendingCount() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return len(o.pending) + len(o.unpersisted)
}

// Ack durably records Central acknowledgements and compacts the WAL when warranted.
func (o *OutboxWAL) Ack(receiptIDs []string) error {
	if len(receiptIDs) == 0 {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()

	matched := make([]string, 0, len(receiptIDs))
	unpersistedMatched := false
	for _, id := range receiptIDs {
		if _, ok := o.pending[id]; ok {
			matched = append(matched, id)
		}
		if _, ok := o.unpersisted[id]; ok {
			delete(o.unpersisted, id)
			unpersistedMatched = true
		}
	}
	if unpersistedMatched {
		kept := o.unpersistedOrder[:0]
		for _, id := range o.unpersistedOrder {
			if _, ok := o.unpersisted[id]; ok {
				kept = append(kept, id)
			}
		}
		o.unpersistedOrder = kept
	}
	if len(matched) == 0 {
		if unpersistedMatched && o.degraded.Load() && o.retryUnpersistedLocked() {
			o.degraded.Store(false)
		}
		return nil
	}
	if o.degraded.Load() || o.file == nil {
		// NEVER append durable ACK lines onto an unrepaired/torn WAL! Remove Central-ACKed IDs
		// from in-memory pending and atomically rewrite a clean WAL via compactLocked() instead.
		// If compaction fails, the old WAL stays untouched (no torn-tail line termination!) and
		// degraded remains true until disk recovers.
		for _, id := range matched {
			delete(o.pending, id)
			o.ackedCount++
		}
		o.rebuildOrderLocked()
		if err := o.compactLocked(); err != nil {
			o.degraded.Store(true)
			return err
		}
		o.degraded.Store(false)
		return nil
	}
	if err := o.writeDurableLocked(outboxEntry{Op: "ack", AckIDs: matched}); err != nil {
		o.degraded.Store(true)
		return err
	}
	for _, id := range matched {
		delete(o.pending, id)
		o.ackedCount++
	}
	o.rebuildOrderLocked()

	if o.ackedCount >= o.compactHint || len(o.pending) == 0 {
		return o.compactLocked()
	}
	return nil
}

// syncDir durably flushes directory metadata (e.g., atomic rename) to stable storage so
// crash/power-loss recovery cannot revert a compacted WAL to its pre-rename inode.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

// mkdirAllDurable creates dir and any missing ancestor directories and fsyncs the full
// ancestor chain up to the filesystem root on EVERY startup (even if a prior interrupted
// startup already created the directories before its ancestor fsync completed), failing
// closed on any non-permission I/O error or any error on newly created directories /
// their immediate existing parent.
func mkdirAllDurable(dir string, perm os.FileMode) error {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	var missing []string
	cur := absDir
	for {
		info, statErr := os.Stat(cur)
		if statErr == nil {
			if !info.IsDir() {
				return fmt.Errorf("edgeproto: %q exists and is not a directory", cur)
			}
			break
		}
		if !errors.Is(statErr, os.ErrNotExist) {
			return statErr
		}
		missing = append(missing, cur)
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	existingRoot := cur
	if len(missing) > 0 {
		if err := os.MkdirAll(absDir, perm); err != nil {
			return err
		}
	}
	// Sync every directory from absDir up to filesystem root. This finishes any interrupted
	// ancestor fsync from a prior startup even when len(missing) == 0!
	requiredSync := make(map[string]struct{}, len(missing)+2)
	requiredSync[absDir] = struct{}{}
	requiredSync[existingRoot] = struct{}{}
	for _, m := range missing {
		requiredSync[m] = struct{}{}
	}
	p := absDir
	for {
		if err := syncDir(p); err != nil {
			_, mustSucceed := requiredSync[p]
			if mustSucceed || !errors.Is(err, os.ErrPermission) {
				return err
			}
			// Higher already-existing system ancestor is mode 0111/inaccessible to this UID.
			break
		}
		parent := filepath.Dir(p)
		if parent == p {
			break
		}
		p = parent
	}
	return nil
}

// Compact atomically rewrites the outbox WAL keeping only un-ACKed receipts.
func (o *OutboxWAL) Compact() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.compactLocked()
}

func (o *OutboxWAL) compactLocked() error {
	tmpPath := o.path + ".compact.tmp"
	tmp, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	for _, id := range o.order {
		r, ok := o.pending[id]
		if !ok {
			continue
		}
		b, err := json.Marshal(outboxEntry{Op: "put", Receipt: &r})
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
			return err
		}
		b = append(b, '\n')
		if _, err := tmp.Write(b); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
			return err
		}
	}
	for _, id := range o.unpersistedOrder {
		if _, dup := o.pending[id]; dup {
			continue
		}
		r, ok := o.unpersisted[id]
		if !ok {
			continue
		}
		b, err := json.Marshal(outboxEntry{Op: "put", Receipt: &r})
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
			return err
		}
		b = append(b, '\n')
		if _, err := tmp.Write(b); err != nil {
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
	wasDegraded := o.degraded.Load()
	// Flip degraded=true BEFORE closing the active writer handle so landing admission fails
	// closed even while rename, directory fsync, or reopen is in flight or stalled!
	o.degraded.Store(true)
	if o.file != nil {
		_ = o.file.Close()
		o.file = nil
	}
	// Only signal notifyCh on a fresh healthy->degraded transition so sustained disk faults
	// respect RunFlusher's exponential backoff instead of busy-looping!
	failAfterClose := func(opErr error) error {
		o.degraded.Store(true)
		if !wasDegraded {
			select {
			case o.notifyCh <- struct{}{}:
			default:
			}
		}
		return opErr
	}
	if err := os.Rename(tmpPath, o.path); err != nil {
		return failAfterClose(err)
	}
	if err := syncDir(filepath.Dir(o.path)); err != nil {
		return failAfterClose(err)
	}
	f, err := os.OpenFile(o.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return failAfterClose(err)
	}
	o.file = f
	for _, id := range o.unpersistedOrder {
		if r, ok := o.unpersisted[id]; ok {
			if _, dup := o.pending[id]; !dup {
				o.order = append(o.order, id)
			}
			o.pending[id] = r
		}
	}
	clear(o.unpersisted)
	o.unpersistedOrder = nil
	o.ackedCount = 0
	o.degraded.Store(false)
	return nil
}

// FlushOnce sends all pending receipts (in batches up to maxBatch) via sender and ACKs returned IDs.
func (o *OutboxWAL) FlushOnce(ctx context.Context, maxBatch int, sender func(ctx context.Context, batch []UsageReceipt) ([]string, error)) (int, error) {
	if sender == nil {
		return 0, errors.New("edgeproto: nil outbox sender")
	}
	if maxBatch <= 0 {
		maxBatch = 100
	}
	// Always attempt atomic WAL recovery while degraded (EVEN when Pending() is empty!) so
	// restoring disk health automatically clears IsDegraded() and reopens landing admission!
	o.mu.Lock()
	if o.degraded.Load() && o.retryUnpersistedLocked() {
		o.degraded.Store(false)
	}
	o.mu.Unlock()
	pending := o.Pending()
	if len(pending) == 0 {
		return 0, nil
	}

	flushed := 0
	for start := 0; start < len(pending); start += maxBatch {
		end := start + maxBatch
		if end > len(pending) {
			end = len(pending)
		}
		batch := pending[start:end]
		acked, err := sender(ctx, batch)
		if len(acked) > 0 {
			if ackErr := o.Ack(acked); ackErr != nil {
				return flushed, ackErr
			}
			flushed += len(acked)
		}
		if err != nil {
			return flushed, err
		}
	}
	return flushed, nil
}

// RunFlusher runs a background idempotent flush loop with exponential backoff until ctx is cancelled.
func (o *OutboxWAL) RunFlusher(
	ctx context.Context,
	baseBackoff, maxBackoff time.Duration,
	sender func(ctx context.Context, batch []UsageReceipt) ([]string, error),
) {
	if baseBackoff <= 0 {
		baseBackoff = 200 * time.Millisecond
	}
	if maxBackoff < baseBackoff {
		maxBackoff = 30 * time.Second
	}
	backoff := baseBackoff
	timer := time.NewTimer(baseBackoff)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-o.notifyCh:
		case <-timer.C:
		}

		if o.PendingCount() > 0 || o.IsDegraded() {
			_, err := o.FlushOnce(ctx, 100, sender)
			if err != nil || o.IsDegraded() {
				backoff *= 2
				if backoff > maxBackoff {
					backoff = maxBackoff
				}
			} else {
				backoff = baseBackoff
			}
		} else {
			backoff = baseBackoff
		}

		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(backoff)
	}
}

// Close closes the underlying outbox WAL file.
func (o *OutboxWAL) Close() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.file != nil {
		err := o.file.Close()
		o.file = nil
		return err
	}
	return nil
}
