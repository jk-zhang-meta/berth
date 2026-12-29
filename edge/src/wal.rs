use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::sync::Mutex;
use std::time::Duration;

use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::Notify;

use crate::proto::{UsageReceipt, now_unix};

pub const GRANT_WAL_COMPACT_THRESHOLD: usize = 2048;
pub const GRANT_WAL_MAX_SEEN_SLICES: usize = 512;

#[derive(Debug, Error)]
pub enum WalError {
    #[error("edgeproto: grant byte slice exhausted: grant={grant_id} need={need} rem={rem}")]
    GrantSliceExhausted { grant_id: i64, need: i64, rem: i64 },
    #[error("edgeproto: landing grant expired")]
    GrantExpired,
    #[error("edgeproto: landing grant revoked")]
    GrantRevoked,
    #[error("edgeproto: landing grant authority unavailable: {0}")]
    GrantAuthorityUnavailable(String),
    #[error("edgeproto: invalid byte amount")]
    InvalidAmount,
    #[error("edgeproto: wal io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("edgeproto: wal json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("edgeproto: wal interior corruption at byte offset {0}: {1}")]
    Corrupted(u64, String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GrantWalRecord {
    op: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    slice_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    debit_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    operation_id: String,
    #[serde(default)]
    grant_id: i64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    bytes: i64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    consumed: i64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    expires_at_unix: i64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    revoked: bool,
    #[serde(default)]
    ts: i64,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

#[derive(Debug, Default, Clone)]
struct GrantState {
    remaining: i64,
    consumed: i64,
    expires_at_unix: i64,
    revoked: bool,
}

struct GrantWalInner {
    file: Option<File>,
    grants: HashMap<i64, GrantState>,
    seen_slices: HashMap<String, i64>,
    seen_slices_order: VecDeque<String>,
    pending_refill_ops: HashMap<i64, String>,
    active_debits: HashMap<String, i64>,
    record_count: usize,
}

fn is_grant_active(grant_id: i64, grants: &HashMap<i64, GrantState>, now: i64) -> bool {
    grant_id > 0
        && grants
            .get(&grant_id)
            .is_some_and(|st| !st.revoked && (st.expires_at_unix == 0 || now < st.expires_at_unix))
}

pub struct GrantWal {
    path: PathBuf,
    compact_threshold: usize,
    max_seen_slices: usize,
    inner: Mutex<GrantWalInner>,
}

/// Reads newline-delimited JSON records safely:
/// - Fails closed on any I/O error or interior malformed newline-terminated record.
/// - Repairs ONLY a demonstrably torn tail at EOF (missing trailing `\n`) by truncating
///   the file to the last verified newline boundary before opening for append.
fn replay_jsonl_verified<T, F>(path: &Path, mut on_record: F) -> Result<(), WalError>
where
    T: serde::de::DeserializeOwned,
    F: FnMut(T) -> Result<(), String>,
{
    let f = match open_read_nofollow(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(WalError::Io(e)),
    };
    let file_len = f.metadata()?.len();
    let mut reader = BufReader::new(f);
    let mut valid_offset: u64 = 0;
    let mut buf = Vec::new();
    let mut needs_truncate = false;

    loop {
        buf.clear();
        let n = reader.read_until(b'\n', &mut buf)?;
        if n == 0 {
            break;
        }
        let ends_with_nl = buf.ends_with(b"\n");
        let trimmed = std::str::from_utf8(&buf)
            .map(|s| s.trim())
            .map_err(|e| (e.to_string(), ends_with_nl));

        match trimmed {
            Ok("") => {
                if ends_with_nl {
                    valid_offset += n as u64;
                } else {
                    needs_truncate = true;
                    break;
                }
            }
            Ok(line) => match serde_json::from_str::<T>(line) {
                Ok(rec) => {
                    if !ends_with_nl {
                        // Valid JSON without trailing newline at EOF — truncate to avoid
                        // concatenating the next record onto the same line.
                        needs_truncate = true;
                        break;
                    }
                    if let Err(msg) = on_record(rec) {
                        return Err(WalError::Corrupted(valid_offset, msg));
                    }
                    valid_offset += n as u64;
                }
                Err(e) => {
                    if !ends_with_nl && valid_offset + (n as u64) == file_len {
                        // Demonstrable torn tail from crash mid-write at EOF: truncate cleanly.
                        needs_truncate = true;
                        break;
                    }
                    return Err(WalError::Corrupted(valid_offset, e.to_string()));
                }
            },
            Err((msg, true)) => {
                return Err(WalError::Corrupted(valid_offset, msg));
            }
            Err((msg, false)) => {
                if valid_offset + (n as u64) == file_len {
                    needs_truncate = true;
                    break;
                }
                return Err(WalError::Corrupted(valid_offset, msg));
            }
        }
    }
    drop(reader);

    if needs_truncate {
        let wf = open_write_nofollow(path)?;
        wf.set_len(valid_offset)?;
        wf.sync_all()?;
    }
    Ok(())
}

impl GrantWal {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, WalError> {
        Self::open_with_limits(path, GRANT_WAL_COMPACT_THRESHOLD, GRANT_WAL_MAX_SEEN_SLICES)
    }

    pub fn open_with_limits(
        path: impl AsRef<Path>,
        compact_threshold: usize,
        max_seen_slices: usize,
    ) -> Result<Self, WalError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            create_dir_all_durable(parent)?;
        }
        let mut inner = GrantWalInner {
            file: None,
            grants: HashMap::new(),
            seen_slices: HashMap::new(),
            seen_slices_order: VecDeque::new(),
            pending_refill_ops: HashMap::new(),
            active_debits: HashMap::new(),
            record_count: 0,
        };
        replay_jsonl_verified::<GrantWalRecord, _>(&path, |rec| {
            let is_delta = rec.op != "snapshot_state";
            apply_grant_record(&mut inner, &rec, true)?;
            if is_delta {
                inner.record_count += 1;
            }
            Ok(())
        })?;
        inner.file = Some(open_append_0600(&path)?);
        sync_parent_dir(&path)?;
        Ok(Self {
            path,
            compact_threshold: compact_threshold.max(1),
            max_seen_slices: max_seen_slices.max(1),
            inner: Mutex::new(inner),
        })
    }

    pub fn compact(&self) -> Result<(), WalError> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        self.compact_locked(&mut inner)
    }

    fn maybe_compact_locked(&self, inner: &mut GrantWalInner) -> Result<(), WalError> {
        if inner.record_count < self.compact_threshold {
            return Ok(());
        }
        if let Err(err) = self.compact_locked(inner) {
            if inner.file.is_none() {
                return Err(err);
            }
            tracing::warn!("grant WAL compaction failed (continuing with existing WAL): {err}");
        }
        Ok(())
    }

    fn compact_locked(&self, inner: &mut GrantWalInner) -> Result<(), WalError> {
        let now = now_unix();
        // Compute pruned seen_slices into local collections WITHOUT mutating `inner` until the
        // atomic snapshot write + fsync + rename + dir sync + reopen all succeed.
        // Always preserve EVERY seen slice belonging to an active (non-revoked, non-expired) grant
        // so compaction can never drop replay protection and cause duplicate credit!
        let mut excess = inner
            .seen_slices_order
            .len()
            .saturating_sub(self.max_seen_slices);
        let mut kept_order = VecDeque::with_capacity(inner.seen_slices_order.len());
        let mut kept_slices = HashMap::with_capacity(inner.seen_slices.len());
        for slice_id in &inner.seen_slices_order {
            let gid = inner.seen_slices.get(slice_id).copied().unwrap_or(0);
            if excess > 0 && !is_grant_active(gid, &inner.grants, now) {
                excess -= 1;
                continue;
            }
            kept_order.push_back(slice_id.clone());
            kept_slices.insert(slice_id.clone(), gid);
        }

        let tmp_path = PathBuf::from(format!("{}.compact.tmp", self.path.display()));
        let write_res: Result<(), WalError> = (|| {
            let mut tmp = open_trunc_0600(&tmp_path)?;
            let mut grant_ids: Vec<i64> = inner.grants.keys().copied().collect();
            grant_ids.sort_unstable();
            for gid in grant_ids {
                if gid <= 0 {
                    continue;
                }
                if let Some(st) = inner.grants.get(&gid) {
                    let rec = GrantWalRecord {
                        op: "snapshot_state".into(),
                        slice_id: String::new(),
                        debit_id: String::new(),
                        operation_id: String::new(),
                        grant_id: gid,
                        bytes: st.remaining,
                        consumed: st.consumed,
                        expires_at_unix: st.expires_at_unix,
                        revoked: st.revoked,
                        ts: now,
                    };
                    let mut raw = serde_json::to_vec(&rec)?;
                    raw.push(b'\n');
                    tmp.write_all(&raw)?;
                }
            }
            let mut op_grant_ids: Vec<i64> = inner.pending_refill_ops.keys().copied().collect();
            op_grant_ids.sort_unstable();
            for gid in op_grant_ids {
                if gid <= 0 {
                    continue;
                }
                if let Some(op_id) = inner.pending_refill_ops.get(&gid) {
                    let rec = GrantWalRecord {
                        op: "snapshot_state".into(),
                        slice_id: String::new(),
                        debit_id: String::new(),
                        operation_id: op_id.clone(),
                        grant_id: gid,
                        bytes: 0,
                        consumed: 0,
                        expires_at_unix: 0,
                        revoked: false,
                        ts: now,
                    };
                    let mut raw = serde_json::to_vec(&rec)?;
                    raw.push(b'\n');
                    tmp.write_all(&raw)?;
                }
            }
            for slice_id in &kept_order {
                let gid = kept_slices.get(slice_id).copied().unwrap_or(0);
                let rec = GrantWalRecord {
                    op: "snapshot_state".into(),
                    slice_id: slice_id.clone(),
                    debit_id: String::new(),
                    operation_id: String::new(),
                    grant_id: gid,
                    bytes: 0,
                    consumed: 0,
                    expires_at_unix: 0,
                    revoked: false,
                    ts: now,
                };
                let mut raw = serde_json::to_vec(&rec)?;
                raw.push(b'\n');
                tmp.write_all(&raw)?;
            }
            tmp.sync_all()?;
            Ok(())
        })();
        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }

        if let Err(err) = fs::rename(&tmp_path, &self.path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(WalError::Io(err));
        }
        // Rename succeeded: old inode is unlinked, so drop old handle before syncing dir & reopening.
        inner.file = None;
        sync_parent_dir(&self.path)?;
        inner.file = Some(open_append_0600(&self.path)?);
        inner.seen_slices = kept_slices;
        inner.seen_slices_order = kept_order;
        inner.record_count = 0;
        Ok(())
    }

    /// Durably persists an idempotent `operation_id` for `grant_id` BEFORE calling Central's
    /// `grant-slice` RPC, returning the existing pending `operation_id` across retries, transport
    /// errors, or process restarts until `add_slice` durably commits the slice.
    pub fn get_or_create_pending_refill_op(&self, grant_id: i64) -> Result<String, WalError> {
        if grant_id <= 0 {
            return Err(WalError::InvalidAmount);
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.grants.get(&grant_id).is_some_and(|st| st.revoked) {
            return Err(WalError::GrantRevoked);
        }
        if let Some(op_id) = inner.pending_refill_ops.get(&grant_id) {
            return Ok(op_id.clone());
        }
        let op_id = format!("slice-{grant_id}-{}", random_hex_12());
        let rec = GrantWalRecord {
            op: "refill_pending".into(),
            slice_id: String::new(),
            debit_id: String::new(),
            operation_id: op_id.clone(),
            grant_id,
            bytes: 0,
            consumed: 0,
            expires_at_unix: 0,
            revoked: false,
            ts: now_unix(),
        };
        append_durable(&mut inner.file, &rec)?;
        inner.record_count += 1;
        let _ = apply_grant_record(&mut inner, &rec, false);
        self.maybe_compact_locked(&mut inner)?;
        Ok(op_id)
    }

    pub fn add_slice(
        &self,
        slice_id: &str,
        grant_id: i64,
        bytes: i64,
        expires_at_unix: i64,
    ) -> Result<(), WalError> {
        if slice_id.is_empty() || grant_id <= 0 || bytes < 0 || expires_at_unix < 0 {
            return Err(WalError::InvalidAmount);
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.grants.get(&grant_id).is_some_and(|st| st.revoked) {
            return Err(WalError::GrantRevoked);
        }
        if inner.seen_slices.contains_key(slice_id) {
            if !(bytes == 0 && slice_id.starts_with("exp-sync-")) {
                inner.pending_refill_ops.remove(&grant_id);
            }
            // If Central replayed an already-seen slice with a corrected grant expiry
            // (e.g., clearing a stale R6 30-minute timestamp to 0 for an unbounded grant),
            // durably persist the expiry correction with 0 extra bytes!
            let cur_exp = inner
                .grants
                .get(&grant_id)
                .map(|st| st.expires_at_unix)
                .unwrap_or(0);
            if cur_exp != expires_at_unix {
                let rec = GrantWalRecord {
                    op: "slice_granted".into(),
                    slice_id: slice_id.to_string(),
                    debit_id: String::new(),
                    operation_id: String::new(),
                    grant_id,
                    bytes: 0,
                    consumed: 0,
                    expires_at_unix,
                    revoked: false,
                    ts: now_unix(),
                };
                append_durable(&mut inner.file, &rec)?;
                inner.record_count += 1;
                apply_grant_record(&mut inner, &rec, false)
                    .map_err(|msg| WalError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, msg)))?;
                self.maybe_compact_locked(&mut inner)?;
            }
            return Ok(());
        }
        if bytes > 0 {
            let cur_rem = inner.grants.get(&grant_id).map(|st| st.remaining).unwrap_or(0);
            if cur_rem.checked_add(bytes).is_none() {
                return Err(WalError::InvalidAmount);
            }
        }
        let rec = GrantWalRecord {
            op: "slice_granted".into(),
            slice_id: slice_id.to_string(),
            debit_id: String::new(),
            operation_id: String::new(),
            grant_id,
            bytes,
            consumed: 0,
            expires_at_unix,
            revoked: false,
            ts: now_unix(),
        };
        append_durable(&mut inner.file, &rec)?;
        inner.record_count += 1;
        apply_grant_record(&mut inner, &rec, false)
            .map_err(|msg| WalError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, msg)))?;
        self.maybe_compact_locked(&mut inner)?;
        Ok(())
    }

    pub fn pre_debit(
        &self,
        grant_id: i64,
        chunk_bytes: i64,
        now_secs: i64,
    ) -> Result<String, WalError> {
        self.pre_debit_exact_inner(grant_id, chunk_bytes, now_secs, false)
    }

    /// Tracked exact-size debit variant for callers that need full-frame funding with
    /// refund tracking (`mark_debit_settled` / `refund_confirmed_unsent`).
    pub fn pre_debit_tracked(
        &self,
        grant_id: i64,
        chunk_bytes: i64,
        now_secs: i64,
    ) -> Result<String, WalError> {
        self.pre_debit_exact_inner(grant_id, chunk_bytes, now_secs, true)
    }

    fn pre_debit_exact_inner(
        &self,
        grant_id: i64,
        chunk_bytes: i64,
        now_secs: i64,
        track_active: bool,
    ) -> Result<String, WalError> {
        if grant_id <= 0 || chunk_bytes <= 0 {
            return Err(WalError::InvalidAmount);
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let st = inner.grants.entry(grant_id).or_default();
        if st.revoked {
            return Err(WalError::GrantRevoked);
        }
        if st.expires_at_unix > 0 && now_secs >= st.expires_at_unix {
            return Err(WalError::GrantExpired);
        }
        if st.remaining < chunk_bytes {
            return Err(WalError::GrantSliceExhausted {
                grant_id,
                need: chunk_bytes,
                rem: st.remaining,
            });
        }
        let debit_id = random_hex_12();
        let rec = GrantWalRecord {
            op: "pre_debit".into(),
            slice_id: String::new(),
            debit_id: debit_id.clone(),
            operation_id: String::new(),
            grant_id,
            bytes: chunk_bytes,
            consumed: 0,
            expires_at_unix: 0,
            revoked: false,
            ts: now_secs,
        };
        append_durable(&mut inner.file, &rec)?;
        inner.record_count += 1;
        let _ = apply_grant_record(&mut inner, &rec, !track_active);
        self.maybe_compact_locked(&mut inner)?;
        Ok(debit_id)
    }

    pub fn pre_debit_up_to(
        &self,
        grant_id: i64,
        want_bytes: i64,
        now_secs: i64,
    ) -> Result<(i64, String), WalError> {
        self.pre_debit_up_to_inner(grant_id, want_bytes, now_secs, false)
    }

    /// Tracked variant for callers that commit to calling either `mark_debit_settled` or
    /// `refund_confirmed_unsent` for the returned `debit_id`.
    pub fn pre_debit_up_to_tracked(
        &self,
        grant_id: i64,
        want_bytes: i64,
        now_secs: i64,
    ) -> Result<(i64, String), WalError> {
        self.pre_debit_up_to_inner(grant_id, want_bytes, now_secs, true)
    }

    fn pre_debit_up_to_inner(
        &self,
        grant_id: i64,
        want_bytes: i64,
        now_secs: i64,
        track_active: bool,
    ) -> Result<(i64, String), WalError> {
        if grant_id <= 0 || want_bytes <= 0 {
            return Err(WalError::InvalidAmount);
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let st = inner.grants.entry(grant_id).or_default();
        if st.revoked {
            return Err(WalError::GrantRevoked);
        }
        if st.expires_at_unix > 0 && now_secs >= st.expires_at_unix {
            return Err(WalError::GrantExpired);
        }
        if st.remaining <= 0 {
            return Err(WalError::GrantSliceExhausted {
                grant_id,
                need: want_bytes,
                rem: 0,
            });
        }
        let admit = want_bytes.min(st.remaining);
        let debit_id = random_hex_12();
        let rec = GrantWalRecord {
            op: "pre_debit".into(),
            slice_id: String::new(),
            debit_id: debit_id.clone(),
            operation_id: String::new(),
            grant_id,
            bytes: admit,
            consumed: 0,
            expires_at_unix: 0,
            revoked: false,
            ts: now_secs,
        };
        append_durable(&mut inner.file, &rec)?;
        inner.record_count += 1;
        let _ = apply_grant_record(&mut inner, &rec, !track_active);
        self.maybe_compact_locked(&mut inner)?;
        Ok((admit, debit_id))
    }

    /// Refunds strictly confirmed-unsent bytes from an active in-process debit (never populated
    /// on crash replay so crash recovery stays conservatively fail-closed against double-spend).
    pub fn refund_confirmed_unsent(
        &self,
        debit_id: &str,
        grant_id: i64,
        unused_bytes: i64,
    ) -> Result<(), WalError> {
        if debit_id.is_empty() || grant_id <= 0 || unused_bytes <= 0 {
            return Ok(());
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(&orig) = inner.active_debits.get(debit_id) else {
            return Err(WalError::InvalidAmount);
        };
        if unused_bytes > orig {
            return Err(WalError::InvalidAmount);
        }
        if inner.grants.get(&grant_id).is_some_and(|st| st.revoked) {
            inner.active_debits.remove(debit_id);
            return Ok(());
        }
        let cur_rem = inner.grants.get(&grant_id).map(|st| st.remaining).unwrap_or(0);
        if cur_rem.checked_add(unused_bytes).is_none() {
            return Err(WalError::InvalidAmount);
        }
        let rec = GrantWalRecord {
            op: "refund_unused".into(),
            slice_id: String::new(),
            debit_id: debit_id.to_string(),
            operation_id: String::new(),
            grant_id,
            bytes: unused_bytes,
            consumed: 0,
            expires_at_unix: 0,
            revoked: false,
            ts: now_unix(),
        };
        append_durable(&mut inner.file, &rec)?;
        inner.record_count += 1;
        let _ = apply_grant_record(&mut inner, &rec, false);
        inner.active_debits.remove(debit_id);
        self.maybe_compact_locked(&mut inner)?;
        Ok(())
    }

    pub fn mark_debit_settled(&self, debit_id: &str) {
        if debit_id.is_empty() {
            return;
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.active_debits.remove(debit_id);
    }

    pub fn revoke_grant(&self, grant_id: i64) -> Result<(), WalError> {
        if grant_id <= 0 {
            return Err(WalError::InvalidAmount);
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let rec = GrantWalRecord {
            op: "revoke_grant".into(),
            slice_id: String::new(),
            debit_id: String::new(),
            operation_id: String::new(),
            grant_id,
            bytes: 0,
            consumed: 0,
            expires_at_unix: 0,
            revoked: true,
            ts: now_unix(),
        };
        append_durable(&mut inner.file, &rec)?;
        inner.record_count += 1;
        let _ = apply_grant_record(&mut inner, &rec, false);
        self.maybe_compact_locked(&mut inner)?;
        Ok(())
    }

    pub fn remaining(&self, grant_id: i64) -> i64 {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = now_unix();
        inner
            .grants
            .get(&grant_id)
            .filter(|st| !st.revoked && (st.expires_at_unix == 0 || now < st.expires_at_unix))
            .map(|st| st.remaining)
            .unwrap_or(0)
    }

    /// Returns any durably recorded pending refill `operation_id` without creating a new one.
    pub fn pending_refill_op(&self, grant_id: i64) -> Option<String> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.pending_refill_ops.get(&grant_id).cloned()
    }

    /// Durably updates authoritative grant expiry WITHOUT adding bytes or clearing any
    /// durable `pending_refill_ops[grant_id]` entry (so a pending committed slice replay is
    /// never discarded by a 0-byte expiry sync!).
    pub fn sync_expiry(&self, grant_id: i64, expires_at_unix: i64) -> Result<(), WalError> {
        if grant_id <= 0 || expires_at_unix < 0 {
            return Err(WalError::InvalidAmount);
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.grants.get(&grant_id).is_some_and(|st| st.revoked) {
            return Err(WalError::GrantRevoked);
        }
        let rec = GrantWalRecord {
            op: "expiry_synced".into(),
            slice_id: String::new(),
            debit_id: String::new(),
            operation_id: String::new(),
            grant_id,
            bytes: 0,
            consumed: 0,
            expires_at_unix,
            revoked: false,
            ts: now_unix(),
        };
        append_durable(&mut inner.file, &rec)?;
        inner.record_count += 1;
        apply_grant_record(&mut inner, &rec, false)
            .map_err(|msg| WalError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, msg)))?;
        self.maybe_compact_locked(&mut inner)?;
        Ok(())
    }

    /// Returns true if `grant_id` holds unspent local bytes trapped behind an expired
    /// cached timestamp (e.g., an R6 30-minute replay expiry), signaling AdmissionGate to
    /// issue a 0-byte expiry-sync request before attempting fresh byte allocation.
    pub fn has_expired_local_balance(&self, grant_id: i64) -> bool {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = now_unix();
        inner.grants.get(&grant_id).is_some_and(|st| {
            !st.revoked && st.remaining > 0 && st.expires_at_unix > 0 && now >= st.expires_at_unix
        })
    }

    /// Returns true if `grant_id` has been locally marked revoked in the WAL.
    pub fn is_revoked(&self, grant_id: i64) -> bool {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.grants.get(&grant_id).is_some_and(|st| st.revoked)
    }

    /// Returns true if `grant_id` has an expired cached expiry timestamp (regardless of remaining balance).
    pub fn is_locally_expired(&self, grant_id: i64) -> bool {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = now_unix();
        inner.grants.get(&grant_id).is_some_and(|st| {
            !st.revoked && st.expires_at_unix > 0 && now >= st.expires_at_unix
        })
    }

    pub fn needs_refill(&self, grant_id: i64, low_watermark: i64) -> bool {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = now_unix();
        match inner.grants.get(&grant_id) {
            None => true,
            Some(st) if st.revoked => false,
            Some(st) if st.expires_at_unix > 0 && now >= st.expires_at_unix => true,
            Some(st) => st.remaining <= low_watermark,
        }
    }

    pub fn consumed(&self, grant_id: i64) -> i64 {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner
            .grants
            .get(&grant_id)
            .map(|st| st.consumed)
            .unwrap_or(0)
    }

    #[cfg(test)]
    pub fn active_debits_len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active_debits
            .len()
    }

    #[cfg(test)]
    pub fn seen_slices_len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .seen_slices
            .len()
    }

    #[cfg(test)]
    pub fn record_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record_count
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn apply_grant_record(
    inner: &mut GrantWalInner,
    rec: &GrantWalRecord,
    replaying: bool,
) -> Result<(), String> {
    match rec.op.as_str() {
        "slice_granted" => {
            if rec.grant_id <= 0 || rec.bytes < 0 || rec.expires_at_unix < 0 {
                return Err(format!(
                    "corrupt slice_granted record (grant_id={}, bytes={}, expires_at_unix={})",
                    rec.grant_id, rec.bytes, rec.expires_at_unix
                ));
            }
            let st = inner.grants.entry(rec.grant_id).or_default();
            // Preserve durable pending_refill_ops across legacy R9 synthetic 0-byte `exp-sync-*`
            // slice_granted records so upgrading from an R9 WAL still recovers an earlier
            // committed-but-unacknowledged refill operation_id idempotently!
            let is_legacy_expiry_sync = rec.bytes == 0 && rec.slice_id.starts_with("exp-sync-");
            if !is_legacy_expiry_sync {
                inner.pending_refill_ops.remove(&rec.grant_id);
            }
            if !rec.slice_id.is_empty() {
                if let Some(existing_gid) = inner.seen_slices.get_mut(&rec.slice_id) {
                    if *existing_gid == 0 && rec.grant_id > 0 {
                        *existing_gid = rec.grant_id;
                    }
                    // Replayed slice still updates authoritative grant expiry (including 0
                    // for unbounded grants) so a stale R6 expiry never traps the balance!
                    st.expires_at_unix = rec.expires_at_unix;
                    return Ok(());
                }
                inner.seen_slices.insert(rec.slice_id.clone(), rec.grant_id);
                inner.seen_slices_order.push_back(rec.slice_id.clone());
            }
            if rec.bytes > 0 {
                st.remaining = st.remaining.checked_add(rec.bytes).ok_or_else(|| {
                    format!("grant_id={} remaining balance overflow", rec.grant_id)
                })?;
            }
            // Unconditionally adopt Central's authoritative grant expiry (0 = unbounded).
            st.expires_at_unix = rec.expires_at_unix;
        }
        "expiry_synced" => {
            if rec.grant_id <= 0 || rec.expires_at_unix < 0 {
                return Err(format!(
                    "corrupt expiry_synced record (grant_id={}, expires_at_unix={})",
                    rec.grant_id, rec.expires_at_unix
                ));
            }
            let st = inner.grants.entry(rec.grant_id).or_default();
            // Updates ONLY authoritative grant expiry; intentionally preserves pending_refill_ops!
            st.expires_at_unix = rec.expires_at_unix;
        }
        "refill_pending" => {
            if rec.grant_id <= 0 || rec.operation_id.is_empty() {
                return Err(format!(
                    "corrupt refill_pending record (grant_id={}, operation_id_empty={})",
                    rec.grant_id,
                    rec.operation_id.is_empty()
                ));
            }
            inner
                .pending_refill_ops
                .insert(rec.grant_id, rec.operation_id.clone());
        }
        "pre_debit" => {
            if rec.grant_id <= 0 || rec.bytes <= 0 {
                return Err(format!(
                    "corrupt pre_debit record (grant_id={}, bytes={})",
                    rec.grant_id, rec.bytes
                ));
            }
            let st = inner.grants.entry(rec.grant_id).or_default();
            st.remaining = (st.remaining - rec.bytes).max(0);
            st.consumed = st.consumed.saturating_add(rec.bytes);
            if !replaying && !rec.debit_id.is_empty() {
                inner.active_debits.insert(rec.debit_id.clone(), rec.bytes);
            }
        }
        "refund_unused" => {
            if rec.grant_id <= 0 || rec.bytes <= 0 || rec.debit_id.is_empty() {
                return Err(format!(
                    "corrupt refund_unused record (grant_id={}, bytes={}, debit_id_empty={})",
                    rec.grant_id,
                    rec.bytes,
                    rec.debit_id.is_empty()
                ));
            }
            let st = inner.grants.entry(rec.grant_id).or_default();
            st.remaining = st.remaining.checked_add(rec.bytes).ok_or_else(|| {
                format!("grant_id={} refund balance overflow", rec.grant_id)
            })?;
            st.consumed = (st.consumed - rec.bytes).max(0);
        }
        "revoke_grant" => {
            if rec.grant_id <= 0 {
                return Err(format!("corrupt revoke_grant record (grant_id={})", rec.grant_id));
            }
            let st = inner.grants.entry(rec.grant_id).or_default();
            inner.pending_refill_ops.remove(&rec.grant_id);
            st.revoked = true;
            st.remaining = 0;
        }
        "snapshot_state" => {
            if !rec.slice_id.is_empty() {
                match inner.seen_slices.get_mut(&rec.slice_id) {
                    Some(existing_gid) => {
                        if *existing_gid == 0 && rec.grant_id > 0 {
                            *existing_gid = rec.grant_id;
                        }
                    }
                    None => {
                        inner.seen_slices.insert(rec.slice_id.clone(), rec.grant_id);
                        inner.seen_slices_order.push_back(rec.slice_id.clone());
                    }
                }
            } else if !rec.operation_id.is_empty() {
                if rec.grant_id <= 0 {
                    return Err("corrupt snapshot_state pending op with non-positive grant_id".into());
                }
                inner
                    .pending_refill_ops
                    .insert(rec.grant_id, rec.operation_id.clone());
            } else {
                if rec.grant_id <= 0 || rec.bytes < 0 || rec.consumed < 0 || rec.expires_at_unix < 0 {
                    return Err(format!(
                        "corrupt snapshot_state grant record (grant_id={}, bytes={}, consumed={}, expires_at_unix={})",
                        rec.grant_id, rec.bytes, rec.consumed, rec.expires_at_unix
                    ));
                }
                let st = inner.grants.entry(rec.grant_id).or_default();
                st.remaining = rec.bytes;
                st.consumed = rec.consumed;
                st.expires_at_unix = rec.expires_at_unix;
                st.revoked = rec.revoked;
            }
        }
        other => {
            return Err(format!("unknown grant WAL op `{other}`"));
        }
    }
    Ok(())
}

// ---------- Durable OutboxWAL ----------

#[derive(Debug, Serialize, Deserialize)]
struct OutboxEntry {
    op: String, // "put" | "ack"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    receipt: Option<UsageReceipt>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    ack_ids: Vec<String>,
}

struct OutboxInner {
    file: Option<File>,
    pending: HashMap<String, UsageReceipt>,
    order: Vec<String>,
    unpersisted: HashMap<String, UsageReceipt>,
    unpersisted_order: Vec<String>,
    acked_count: usize,
}

pub struct OutboxWal {
    path: PathBuf,
    compact_hint: usize,
    inner: Mutex<OutboxInner>,
    degraded: AtomicBool,
    notify: Notify,
    #[cfg(test)]
    compact_count: AtomicUsize,
}

impl OutboxWal {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, WalError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            create_dir_all_durable(parent)?;
        }
        let mut inner = OutboxInner {
            file: None,
            pending: HashMap::new(),
            order: Vec::new(),
            unpersisted: HashMap::new(),
            unpersisted_order: Vec::new(),
            acked_count: 0,
        };
        replay_jsonl_verified::<OutboxEntry, _>(&path, |ent| match ent.op.as_str() {
            "put" => {
                let Some(r) = ent.receipt else {
                    return Err("outbox WAL put missing receipt".into());
                };
                if r.receipt_id.is_empty()
                    || r.grant_id < 0
                    || r.node_id < 0
                    || r.user_id < 0
                    || r.api_key_id < 0
                    || r.account_id < 0
                    || r.work_session_id < 0
                    || r.input_tokens < 0
                    || r.output_tokens < 0
                    || r.cache_creation_tokens < 0
                    || r.cache_read_tokens < 0
                    || r.ingress_bytes < 0
                    || r.egress_bytes < 0
                    || r.ingress_bytes.checked_add(r.egress_bytes).is_none()
                    || r.total_bytes < 0
                    || r.request_count < 0
                    || r.status_code < 0
                    || r.ttft_ms < 0
                    || r.duration_ms < 0
                    || r.created_at < 0
                {
                    return Err(format!(
                        "outbox WAL put has invalid receipt (receipt_id={}, grant_id={})",
                        r.receipt_id, r.grant_id
                    ));
                }
                if !inner.pending.contains_key(&r.receipt_id) {
                    inner.order.push(r.receipt_id.clone());
                }
                inner.pending.insert(r.receipt_id.clone(), r);
                Ok(())
            }
            "ack" => {
                if ent.ack_ids.is_empty() {
                    return Err("outbox WAL ack missing ack_ids".into());
                }
                for id in ent.ack_ids {
                    if id.is_empty() {
                        return Err("outbox WAL ack contains empty receipt_id".into());
                    }
                    if inner.pending.remove(&id).is_some() {
                        inner.acked_count += 1;
                    }
                }
                Ok(())
            }
            other => Err(format!("unknown outbox WAL op `{other}`")),
        })?;
        inner.order.retain(|id| inner.pending.contains_key(id));
        inner.file = Some(open_append_0600(&path)?);
        sync_parent_dir(&path)?;
        Ok(Self {
            path,
            compact_hint: 64,
            inner: Mutex::new(inner),
            degraded: AtomicBool::new(false),
            notify: Notify::new(),
            #[cfg(test)]
            compact_count: AtomicUsize::new(0),
        })
    }

    /// Returns true after a durable WAL write/fsync failure until disk persistence recovers
    /// and all unpersisted receipts have been committed or ACKed. Landing admission fails closed.
    pub fn is_degraded(&self) -> bool {
        self.degraded.load(Ordering::Acquire)
    }

    fn recover_degraded_locked(&self, inner: &mut OutboxInner) -> bool {
        // Atomically rewrite durable pending + unpersisted fallback receipts to a verified clean
        // boundary via compact_locked() so no short write from a prior I/O failure can ever
        // poison subsequent restart replay!
        self.compact_locked(inner).is_ok()
    }

    pub fn append(&self, mut receipt: UsageReceipt) -> Result<(), WalError> {
        if receipt.receipt_id.is_empty()
            || receipt.grant_id < 0
            || receipt.node_id < 0
            || receipt.user_id < 0
            || receipt.api_key_id < 0
            || receipt.account_id < 0
            || receipt.work_session_id < 0
            || receipt.input_tokens < 0
            || receipt.output_tokens < 0
            || receipt.cache_creation_tokens < 0
            || receipt.cache_read_tokens < 0
            || receipt.ingress_bytes < 0
            || receipt.egress_bytes < 0
            || receipt.total_bytes < 0
            || receipt.request_count < 0
            || receipt.status_code < 0
            || receipt.ttft_ms < 0
            || receipt.duration_ms < 0
            || receipt.created_at < 0
        {
            return Err(WalError::InvalidAmount);
        }
        let byte_sum = receipt
            .ingress_bytes
            .checked_add(receipt.egress_bytes)
            .ok_or(WalError::InvalidAmount)?;
        if receipt.created_at == 0 {
            receipt.created_at = now_unix();
        }
        if receipt.total_bytes == 0 && (receipt.ingress_bytes > 0 || receipt.egress_bytes > 0) {
            receipt.total_bytes = byte_sum;
        }
        {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if inner.pending.contains_key(&receipt.receipt_id)
                || inner.unpersisted.contains_key(&receipt.receipt_id)
            {
                return Ok(());
            }
            if self.degraded.load(Ordering::Acquire) {
                if !self.recover_degraded_locked(&mut inner) {
                    inner.unpersisted_order.push(receipt.receipt_id.clone());
                    inner
                        .unpersisted
                        .insert(receipt.receipt_id.clone(), receipt);
                    // Do not wake flusher when already degraded so sustained disk faults
                    // respect exponential backoff instead of busy-looping.
                    return Err(WalError::Io(std::io::Error::other(
                        "outbox WAL degraded; retained receipt in memory fallback",
                    )));
                }
                self.degraded.store(false, Ordering::Release);
            }
            let ent = OutboxEntry {
                op: "put".into(),
                receipt: Some(receipt.clone()),
                ack_ids: Vec::new(),
            };
            if let Err(err) = append_durable(&mut inner.file, &ent) {
                self.degraded.store(true, Ordering::Release);
                inner.unpersisted_order.push(receipt.receipt_id.clone());
                inner
                    .unpersisted
                    .insert(receipt.receipt_id.clone(), receipt);
                drop(inner);
                self.notify.notify_one();
                return Err(err);
            }
            inner.order.push(receipt.receipt_id.clone());
            inner.pending.insert(receipt.receipt_id.clone(), receipt);
        }
        self.notify.notify_one();
        Ok(())
    }

    /// Returns un-ACKed receipts with memory-only `unpersisted` receipts FIRST (ahead of
    /// disk-durable receipts) so durable batch ACK failures can NEVER starve memory-only receipts!
    pub fn pending(&self) -> Vec<UsageReceipt> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::with_capacity(inner.pending.len() + inner.unpersisted.len());
        let mut seen = HashSet::with_capacity(inner.unpersisted.len());
        for id in &inner.unpersisted_order {
            if let Some(r) = inner.unpersisted.get(id) {
                out.push(r.clone());
                seen.insert(id.as_str());
            }
        }
        for id in &inner.order {
            if !seen.contains(id.as_str())
                && let Some(r) = inner.pending.get(id)
            {
                out.push(r.clone());
            }
        }
        out
    }

    /// Returns up to `max_batch` un-ACKed receipts without cloning the entire queue, prioritizing
    /// memory-only `unpersisted` receipts FIRST ahead of disk-durable receipts.
    pub fn pending_batch(&self, max_batch: usize) -> Vec<UsageReceipt> {
        self.pending_batch_excluding(max_batch, &HashSet::new())
    }

    fn pending_batch_excluding(
        &self,
        max_batch: usize,
        excluded: &HashSet<String>,
    ) -> Vec<UsageReceipt> {
        if max_batch == 0 {
            return Vec::new();
        }
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let cap = max_batch.min(inner.pending.len() + inner.unpersisted.len());
        let mut out = Vec::with_capacity(cap);
        let mut seen = HashSet::with_capacity(cap);
        for id in &inner.unpersisted_order {
            if out.len() >= max_batch {
                break;
            }
            if excluded.contains(id) {
                continue;
            }
            if let Some(r) = inner.unpersisted.get(id)
                && seen.insert(id.as_str())
            {
                out.push(r.clone());
            }
        }
        for id in &inner.order {
            if out.len() >= max_batch {
                break;
            }
            if excluded.contains(id) || seen.contains(id.as_str()) {
                continue;
            }
            if let Some(r) = inner.pending.get(id) {
                out.push(r.clone());
            }
        }
        out
    }

    pub fn pending_count(&self) -> usize {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.pending.len() + inner.unpersisted.len()
    }

    fn should_compact_locked(&self, inner: &OutboxInner) -> bool {
        if inner.pending.is_empty() && inner.unpersisted.is_empty() {
            return true;
        }
        inner.acked_count >= self.compact_hint && inner.acked_count >= inner.pending.len()
    }

    pub fn ack(&self, ids: &[String]) -> Result<(), WalError> {
        self.ack_inner(ids, false)
    }

    fn ack_inner(&self, ids: &[String], defer_compact: bool) -> Result<(), WalError> {
        if ids.is_empty() {
            return Ok(());
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let matched: Vec<String> = ids
            .iter()
            .filter(|id| inner.pending.contains_key(id.as_str()))
            .cloned()
            .collect();
        let mut unpersisted_removed = false;
        for id in ids {
            if inner.unpersisted.remove(id.as_str()).is_some() {
                unpersisted_removed = true;
            }
        }
        if unpersisted_removed {
            let OutboxInner {
                ref mut unpersisted_order,
                ref unpersisted,
                ..
            } = *inner;
            unpersisted_order.retain(|id| unpersisted.contains_key(id));
        }
        if matched.is_empty() {
            if unpersisted_removed
                && self.degraded.load(Ordering::Acquire)
                && self.recover_degraded_locked(&mut inner)
            {
                self.degraded.store(false, Ordering::Release);
            }
            return Ok(());
        }
        if self.degraded.load(Ordering::Acquire) || inner.file.is_none() {
            // NEVER append durable ACK lines onto an unrepaired/torn WAL! Drop Central-ACKed IDs
            // from in-memory pending and atomically rewrite a clean WAL via compact_locked().
            for id in &matched {
                if inner.pending.remove(id).is_some() {
                    inner.acked_count += 1;
                }
            }
            let OutboxInner {
                ref mut order,
                ref pending,
                ..
            } = *inner;
            order.retain(|id| pending.contains_key(id));
            if let Err(err) = self.compact_locked(&mut inner) {
                self.degraded.store(true, Ordering::Release);
                return Err(err);
            }
            self.degraded.store(false, Ordering::Release);
            return Ok(());
        }
        let ent = OutboxEntry {
            op: "ack".into(),
            receipt: None,
            ack_ids: matched.clone(),
        };
        if let Err(err) = append_durable(&mut inner.file, &ent) {
            self.degraded.store(true, Ordering::Release);
            return Err(err);
        }
        for id in &matched {
            if inner.pending.remove(id).is_some() {
                inner.acked_count += 1;
            }
        }
        let OutboxInner {
            ref mut order,
            ref pending,
            ..
        } = *inner;
        order.retain(|id| pending.contains_key(id));
        if !defer_compact && self.should_compact_locked(&inner) {
            self.compact_locked(&mut inner)?;
        }
        Ok(())
    }

    fn compact_locked(&self, inner: &mut OutboxInner) -> Result<(), WalError> {
        let tmp_path = PathBuf::from(format!("{}.compact.tmp", self.path.display()));
        {
            let mut tmp = open_trunc_0600(&tmp_path)?;
            for id in &inner.order {
                if let Some(r) = inner.pending.get(id) {
                    let ent = OutboxEntry {
                        op: "put".into(),
                        receipt: Some(r.clone()),
                        ack_ids: Vec::new(),
                    };
                    let mut raw = serde_json::to_vec(&ent)?;
                    raw.push(b'\n');
                    tmp.write_all(&raw)?;
                }
            }
            for id in &inner.unpersisted_order {
                if inner.pending.contains_key(id) {
                    continue;
                }
                if let Some(r) = inner.unpersisted.get(id) {
                    let ent = OutboxEntry {
                        op: "put".into(),
                        receipt: Some(r.clone()),
                        ack_ids: Vec::new(),
                    };
                    let mut raw = serde_json::to_vec(&ent)?;
                    raw.push(b'\n');
                    tmp.write_all(&raw)?;
                }
            }
            tmp.sync_all()?;
        }
        let was_degraded = self.degraded.load(Ordering::Acquire);
        // Appends/acks are serialized by `self.inner` mutex: NEVER set `degraded = true`
        // during routine healthy compaction (which would spuriously 503 concurrent landing
        // admissions). Only transition to `degraded = true` if rename/dir-sync/reopen fails!
        inner.file = None;
        let fail_after_close = |err: std::io::Error| -> WalError {
            self.degraded.store(true, Ordering::Release);
            if !was_degraded {
                self.notify.notify_one();
            }
            WalError::Io(err)
        };
        fs::rename(&tmp_path, &self.path).map_err(fail_after_close)?;
        sync_parent_dir(&self.path).map_err(fail_after_close)?;
        let f = open_append_0600(&self.path).map_err(fail_after_close)?;
        inner.file = Some(f);
        let promoted_order = std::mem::take(&mut inner.unpersisted_order);
        for id in promoted_order {
            if let Some(r) = inner.unpersisted.remove(&id) {
                if !inner.pending.contains_key(&id) {
                    inner.order.push(id.clone());
                }
                inner.pending.insert(id, r);
            }
        }
        inner.unpersisted.clear();
        inner.acked_count = 0;
        #[cfg(test)]
        self.compact_count.fetch_add(1, Ordering::Relaxed);
        if was_degraded {
            self.degraded.store(false, Ordering::Release);
        }
        Ok(())
    }

    pub async fn flush_once<F, Fut>(&self, max_batch: usize, sender: F) -> anyhow::Result<usize>
    where
        F: Fn(Vec<UsageReceipt>) -> Fut,
        Fut: std::future::Future<Output = anyhow::Result<Vec<String>>>,
    {
        let max_batch = if max_batch == 0 { 100 } else { max_batch };
        // Always attempt atomic WAL recovery while degraded (EVEN when pending is empty!)
        // so restoring disk health automatically clears is_degraded() and reopens admission!
        {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if self.degraded.load(Ordering::Acquire) && self.recover_degraded_locked(&mut inner) {
                self.degraded.store(false, Ordering::Release);
            }
        }
        // Bound each flush_once pass to the initial pending backlog ceiling so sustained
        // incoming receipts cannot starve deferred compaction or the flusher's shutdown check.
        let pass_budget = self.pending_count().max(max_batch);
        let mut flushed = 0usize;
        let mut attempted = 0usize;
        let mut needs_compact_check = false;
        let mut skipped: HashSet<String> = HashSet::new();
        while attempted < pass_budget {
            let batch_limit = max_batch.min(pass_budget - attempted);
            let batch = self.pending_batch_excluding(batch_limit, &skipped);
            if batch.is_empty() {
                break;
            }
            let batch_len = batch.len();
            let sent_ids: Vec<String> = batch.iter().map(|r| r.receipt_id.clone()).collect();
            let acked = match sender(batch).await {
                Ok(a) => a,
                Err(e) => {
                    if needs_compact_check {
                        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                        if !self.degraded.load(Ordering::Acquire)
                            && self.should_compact_locked(&inner)
                        {
                            let _ = self.compact_locked(&mut inner);
                        }
                    }
                    return Err(e);
                }
            };
            attempted += batch_len;
            if acked.is_empty() {
                skipped.extend(sent_ids);
                continue;
            }
            let acked_set: HashSet<&str> = acked.iter().map(String::as_str).collect();
            for id in sent_ids {
                if !acked_set.contains(id.as_str()) {
                    skipped.insert(id);
                }
            }
            self.ack_inner(&acked, true)?;
            flushed += acked.len();
            needs_compact_check = true;
        }
        if needs_compact_check {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if !self.degraded.load(Ordering::Acquire) && self.should_compact_locked(&inner) {
                self.compact_locked(&mut inner)?;
            }
        }
        Ok(flushed)
    }

    pub async fn run_flusher<F, Fut>(
        &self,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
        base_backoff: Duration,
        max_backoff: Duration,
        sender: F,
    ) where
        F: Fn(Vec<UsageReceipt>) -> Fut,
        Fut: std::future::Future<Output = anyhow::Result<Vec<String>>>,
    {
        let base_backoff = if base_backoff.is_zero() {
            Duration::from_millis(200)
        } else {
            base_backoff
        };
        let max_backoff = max_backoff.max(base_backoff);
        let mut backoff = base_backoff;
        let mut next_retry_at: Option<tokio::time::Instant> = None;
        loop {
            if *shutdown.borrow() {
                return;
            }
            if let Some(deadline) = next_retry_at {
                // During remote-delivery or disk-degraded backoff, strictly enforce the monotonic
                // deadline so incoming `notify_one()` receipts NEVER defeat exponential backoff!
                tokio::select! {
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() { return; }
                    }
                    _ = tokio::time::sleep_until(deadline) => {}
                }
            } else {
                tokio::select! {
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() { return; }
                    }
                    _ = self.notify.notified() => {}
                    _ = tokio::time::sleep(base_backoff) => {}
                }
            }
            if *shutdown.borrow() {
                return;
            }
            let had_pending = self.pending_count() > 0;
            if had_pending || self.is_degraded() {
                match self.flush_once(100, &sender).await {
                    Ok(flushed)
                        if !self.is_degraded()
                            && (!had_pending || flushed > 0 || self.pending_count() == 0) =>
                    {
                        backoff = base_backoff;
                        next_retry_at = None;
                    }
                    _ => {
                        next_retry_at = Some(tokio::time::Instant::now() + backoff);
                        backoff = (backoff * 2).min(max_backoff);
                    }
                }
            } else {
                backoff = base_backoff;
                next_retry_at = None;
            }
        }
    }
}

fn append_durable<T: Serialize>(file: &mut Option<File>, rec: &T) -> Result<(), WalError> {
    let f = file
        .as_mut()
        .ok_or_else(|| WalError::Io(std::io::Error::other("WAL closed")))?;
    let mut raw = serde_json::to_vec(rec)?;
    raw.push(b'\n');
    let prev_len = f.metadata().ok().map(|m| m.len());
    if let Err(err) = f.write_all(&raw).and_then(|_| f.sync_all()) {
        if let Some(len) = prev_len {
            let _ = f.set_len(len);
        }
        return Err(WalError::Io(err));
    }
    Ok(())
}

fn sync_parent_dir(path: &Path) -> std::io::Result<()> {
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let d = File::open(dir)?;
    d.sync_all()
}

fn create_dir_all_durable(dir: &Path) -> std::io::Result<()> {
    let abs = if dir.as_os_str().is_empty() {
        std::env::current_dir()?
    } else if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        std::env::current_dir()?.join(dir)
    };
    fs::create_dir_all(&abs)?;
    let real_dir = fs::canonicalize(&abs)?;
    // Always sync every real directory along the resolved ancestor chain up to the
    // filesystem root, failing closed on ANY open or fsync error (including permission
    // errors on a parent) so neither first startup nor a restart after a failed startup
    // can acknowledge a WAL whose directory entry was never durably synced in its parent.
    let mut p: &Path = real_dir.as_path();
    loop {
        File::open(p)?.sync_all()?;
        match p.parent() {
            Some(parent) if parent != p => p = parent,
            _ => break,
        }
    }
    Ok(())
}

fn open_read_nofollow(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(path)
}

fn open_write_nofollow(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(path)
}

fn open_append_0600(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(path)
}

fn open_trunc_0600(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(path)
}

fn random_hex_12() -> String {
    let mut b = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut b);
    hex::encode(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_debits_bounded_for_untracked_and_settled_for_tracked() {
        let dir = tempfile::tempdir().unwrap();
        let wal = GrantWal::open(dir.path().join("grant.wal")).unwrap();
        let now = now_unix();
        wal.add_slice("slice-1", 42, 10_000, now + 3600).unwrap();

        for _ in 0..25 {
            wal.pre_debit(42, 100, now).unwrap();
        }
        assert_eq!(wal.active_debits_len(), 0, "untracked pre_debit must not grow active_debits");

        let (n1, d1) = wal.pre_debit_up_to_tracked(42, 500, now).unwrap();
        assert_eq!(n1, 500);
        assert_eq!(wal.active_debits_len(), 1);
        wal.mark_debit_settled(&d1);
        assert_eq!(wal.active_debits_len(), 0);

        let (n2, d2) = wal.pre_debit_up_to_tracked(42, 500, now).unwrap();
        assert_eq!(n2, 500);
        assert_eq!(wal.active_debits_len(), 1);
        wal.refund_confirmed_unsent(&d2, 42, 200).unwrap();
        assert_eq!(wal.active_debits_len(), 0);
        assert_eq!(wal.remaining(42), 10_000 - 2500 - 500 - 300);

        // Expired balance must return remaining=0 and needs_refill=true, AND a subsequent
        // unbounded slice (expires_at_unix == 0) — even for a replayed slice_id — must clear
        // the stale expired timestamp and make the balance usable again!
        wal.add_slice("slice-exp", 99, 50_000, now - 10).unwrap();
        assert_eq!(wal.remaining(99), 0);
        assert!(wal.has_expired_local_balance(99));
        assert!(wal.needs_refill(99, 100));
        // Zero-byte expiry-sync slice (when Central quota is 100% reserved) unlocks stranded balance
        // AND MUST preserve any durable pending refill operation_id for idempotent replay!
        let op99 = wal.get_or_create_pending_refill_op(99).unwrap();
        wal.sync_expiry(99, 0).unwrap();
        assert_eq!(wal.remaining(99), 50_000);
        assert!(!wal.has_expired_local_balance(99));
        assert!(!wal.needs_refill(99, 100));
        assert_eq!(
            wal.pending_refill_op(99).as_deref(),
            Some(op99.as_str()),
            "sync_expiry must preserve durable pending_refill_op for idempotent replay"
        );

        // Unrecognized accounting op OR corrupt missing-amount pre_debit MUST fail closed without truncating!
        let unk_path = dir.path().join("unknown_op.wal");
        let raw_unk = "{\"op\":\"slice_granted\",\"slice_id\":\"s1\",\"grant_id\":1,\"bytes\":100}\n{\"op\":\"pre_debit_corrupted\",\"grant_id\":1,\"bytes\":50}\n";
        fs::write(&unk_path, raw_unk).unwrap();
        assert!(GrantWal::open(&unk_path).is_err(), "unknown WAL op must fail recovery closed");
        assert_eq!(fs::read_to_string(&unk_path).unwrap(), raw_unk, "failed WAL open must preserve file intact");

        let zero_debit_path = dir.path().join("zero_pre_debit.wal");
        let raw_zero = "{\"op\":\"slice_granted\",\"slice_id\":\"s1\",\"grant_id\":1,\"bytes\":100}\n{\"op\":\"pre_debit\",\"grant_id\":1}\n";
        fs::write(&zero_debit_path, raw_zero).unwrap();
        assert!(GrantWal::open(&zero_debit_path).is_err(), "pre_debit with missing/zero bytes must fail recovery closed");
        assert_eq!(fs::read_to_string(&zero_debit_path).unwrap(), raw_zero);

        let refund_no_debit_path = dir.path().join("refund_no_debit.wal");
        let raw_refund_no_debit = "{\"op\":\"slice_granted\",\"slice_id\":\"s1\",\"grant_id\":1,\"bytes\":100}\n{\"op\":\"refund_unused\",\"grant_id\":1,\"bytes\":50}\n";
        fs::write(&refund_no_debit_path, raw_refund_no_debit).unwrap();
        assert!(GrantWal::open(&refund_no_debit_path).is_err(), "refund_unused without debit_id must fail recovery closed");
        assert_eq!(fs::read_to_string(&refund_no_debit_path).unwrap(), raw_refund_no_debit);

        // Writer must reject negative expiry BEFORE appending to disk!
        let neg_wal_path = dir.path().join("neg_exp.wal");
        let neg_wal = GrantWal::open(&neg_wal_path).unwrap();
        assert!(neg_wal.add_slice("s-neg", 1, 100, -5).is_err());
        drop(neg_wal);
        assert!(GrantWal::open(&neg_wal_path).is_ok(), "rejected add_slice must not pollute WAL");

        // Legacy R9 synthetic 0-byte exp-sync slice_granted MUST preserve durable pending_refill_op!
        let r9_wal_path = dir.path().join("r9_legacy.wal");
        let raw_r9 = "{\"op\":\"slice_granted\",\"slice_id\":\"s-old\",\"grant_id\":91,\"bytes\":1000,\"expires_at_unix\":1000,\"ts\":1000}\n\
{\"op\":\"refill_pending\",\"operation_id\":\"op-r9-committed\",\"grant_id\":91,\"ts\":1001}\n\
{\"op\":\"slice_granted\",\"slice_id\":\"exp-sync-r9-91\",\"grant_id\":91,\"bytes\":0,\"expires_at_unix\":0,\"ts\":1002}\n";
        fs::write(&r9_wal_path, raw_r9).unwrap();
        let r9_wal = GrantWal::open(&r9_wal_path).unwrap();
        assert_eq!(r9_wal.remaining(91), 1000);
        assert_eq!(r9_wal.pending_refill_op(91).as_deref(), Some("op-r9-committed"));

        let bad_outbox_path = dir.path().join("bad_outbox.wal");
        let raw_bad_outbox = "{\"op\":\"put\"}\n";
        fs::write(&bad_outbox_path, raw_bad_outbox).unwrap();
        assert!(OutboxWal::open(&bad_outbox_path).is_err(), "outbox put missing receipt must fail recovery closed");
        assert_eq!(fs::read_to_string(&bad_outbox_path).unwrap(), raw_bad_outbox);

        let no_grant_outbox_path = dir.path().join("no_grant_outbox.wal");
        let raw_no_grant = "{\"op\":\"put\",\"receipt\":{\"receipt_id\":\"r1\",\"node_id\":1,\"lease_id\":\"l1\",\"user_id\":1,\"api_key_id\":1,\"account_id\":1,\"work_session_id\":1,\"platform\":\"claude\",\"ingress_bytes\":1,\"egress_bytes\":1,\"total_bytes\":2,\"request_count\":1,\"status_code\":200,\"ttft_ms\":1,\"duration_ms\":1,\"created_at\":1}}\n";
        fs::write(&no_grant_outbox_path, raw_no_grant).unwrap();
        assert!(OutboxWal::open(&no_grant_outbox_path).is_err(), "outbox put missing grant_id must fail recovery closed");
        assert_eq!(fs::read_to_string(&no_grant_outbox_path).unwrap(), raw_no_grant);

        // Rust OutboxWal::append MUST reject negative created_at / attribution fields BEFORE writing!
        let neg_outbox_path = dir.path().join("neg_outbox_writer.wal");
        let neg_outbox = OutboxWal::open(&neg_outbox_path).unwrap();
        let bad_ts_rcpt = UsageReceipt {
            receipt_id: "r-neg-ts".into(),
            node_id: 1,
            lease_id: "l1".into(),
            grant_id: 1,
            user_id: 1,
            api_key_id: 1,
            account_id: 1,
            work_session_id: 1,
            platform: "claude".into(),
            model: String::new(),
            input_tokens: 0,
            output_tokens: 0,
            cache_creation_tokens: 0,
            cache_read_tokens: 0,
            stream: false,
            ingress_bytes: 1,
            egress_bytes: 1,
            total_bytes: 2,
            request_count: 1,
            status_code: 200,
            ttft_ms: 1,
            duration_ms: 1,
            created_at: -5,
        };
        assert!(neg_outbox.append(bad_ts_rcpt.clone()).is_err());
        let mut neg_tok_rcpt = bad_ts_rcpt.clone();
        neg_tok_rcpt.receipt_id = "r-neg-tok".into();
        neg_tok_rcpt.created_at = 1;
        neg_tok_rcpt.input_tokens = -3;
        assert!(neg_outbox.append(neg_tok_rcpt).is_err());
        let mut overflow_rcpt = bad_ts_rcpt.clone();
        overflow_rcpt.receipt_id = "r-overflow".into();
        overflow_rcpt.created_at = 1;
        overflow_rcpt.ingress_bytes = i64::MAX;
        overflow_rcpt.egress_bytes = 10;
        overflow_rcpt.total_bytes = 0;
        assert!(neg_outbox.append(overflow_rcpt.clone()).is_err());
        overflow_rcpt.receipt_id = "r-overflow-nonzero".into();
        overflow_rcpt.total_bytes = 123;
        assert!(neg_outbox.append(overflow_rcpt).is_err());
        drop(neg_outbox);
        assert!(OutboxWal::open(&neg_outbox_path).is_ok());

        // Replay must reject overflowing ingress_bytes + egress_bytes even with nonzero total_bytes!
        let ov_outbox_path = dir.path().join("overflow_outbox_replay.wal");
        fs::write(
            &ov_outbox_path,
            "{\"op\":\"put\",\"receipt\":{\"receipt_id\":\"r1\",\"node_id\":1,\"lease_id\":\"l1\",\"grant_id\":1,\"user_id\":1,\"api_key_id\":1,\"account_id\":1,\"work_session_id\":1,\"platform\":\"claude\",\"ingress_bytes\":9223372036854775807,\"egress_bytes\":10,\"total_bytes\":50,\"request_count\":1,\"status_code\":200,\"ttft_ms\":1,\"duration_ms\":1,\"created_at\":1}}\n",
        )
        .unwrap();
        assert!(OutboxWal::open(&ov_outbox_path).is_err());

        // GrantWal must reject aggregate remaining balance overflow on both add_slice and replay!
        let ov_grant_path = dir.path().join("ov_grant.wal");
        let ov_grant = GrantWal::open(&ov_grant_path).unwrap();
        ov_grant.add_slice("s1", 7, i64::MAX - 5, 0).unwrap();
        assert!(ov_grant.add_slice("s2", 7, 100, 0).is_err());
        drop(ov_grant);
        assert!(GrantWal::open(&ov_grant_path).is_ok());
        let ov_grant_replay_path = dir.path().join("ov_grant_replay.wal");
        fs::write(
            &ov_grant_replay_path,
            "{\"op\":\"slice_granted\",\"slice_id\":\"s1\",\"grant_id\":7,\"bytes\":9223372036854775807,\"ts\":1}\n{\"op\":\"slice_granted\",\"slice_id\":\"s2\",\"grant_id\":7,\"bytes\":100,\"ts\":2}\n",
        )
        .unwrap();
        assert!(GrantWal::open(&ov_grant_replay_path).is_err());

        // OutboxWal durable write failure must set is_degraded() and retain valid receipt in pending()!
        let fail_outbox_path = dir.path().join("fail_outbox.wal");
        let fail_outbox = OutboxWal::open(&fail_outbox_path).unwrap();
        fail_outbox.inner.lock().unwrap().file = None;
        let mut ok_rcpt = bad_ts_rcpt;
        ok_rcpt.receipt_id = "r-retained-on-io-err".into();
        ok_rcpt.created_at = 1;
        assert!(fail_outbox.append(ok_rcpt.clone()).is_err());
        assert!(fail_outbox.is_degraded());
        assert_eq!(fail_outbox.pending_count(), 1);
        assert_eq!(fail_outbox.pending()[0].receipt_id, "r-retained-on-io-err");

        // R16 P1 regressions:
        // 1) Degraded ack with a torn tail on disk MUST atomically compact instead of appending
        //    an ACK onto the torn line, preserving clean restart replay!
        let torn_ack_path = dir.path().join("torn_ack.wal");
        let torn_ack = OutboxWal::open(&torn_ack_path).unwrap();
        let mut r1 = ok_rcpt.clone();
        r1.receipt_id = "r-torn-1".into();
        let mut r2 = ok_rcpt.clone();
        r2.receipt_id = "r-torn-2".into();
        torn_ack.append(r1).unwrap();
        torn_ack.append(r2).unwrap();
        {
            let mut f = OpenOptions::new().append(true).open(&torn_ack_path).unwrap();
            f.write_all(br#"{"op":"put","receipt":{"receipt_id":"torn-tail"#)
                .unwrap();
        }
        torn_ack.degraded.store(true, Ordering::Release);
        torn_ack.ack(&["r-torn-1".into()]).unwrap();
        assert!(!torn_ack.is_degraded());
        drop(torn_ack);
        let reopened = OutboxWal::open(&torn_ack_path).unwrap();
        assert_eq!(reopened.pending_count(), 1);
        assert_eq!(reopened.pending()[0].receipt_id, "r-torn-2");

        // 2) Compaction failure AFTER closing inner.file MUST flip is_degraded() == true so
        //    landing admission NEVER stays open with a closed writer!
        let closed_comp_path = dir.path().join("closed_compact.wal");
        let closed_comp = OutboxWal::open(&closed_comp_path).unwrap();
        let mut r3 = ok_rcpt.clone();
        r3.receipt_id = "r-close-compact".into();
        closed_comp.append(r3).unwrap();
        fs::remove_file(&closed_comp_path).unwrap();
        fs::create_dir(&closed_comp_path).unwrap();
        assert!(closed_comp.ack(&["r-close-compact".into()]).is_err());
        assert!(
            closed_comp.is_degraded(),
            "compaction failure after closing writer MUST flip is_degraded() == true"
        );
        fs::remove_dir(&closed_comp_path).unwrap();
        let _ = fs::remove_file(format!("{}.compact.tmp", closed_comp_path.display()));
        // Recovery compaction must reopen the writer and clear is_degraded()!
        let mut inner = closed_comp.inner.lock().unwrap();
        assert!(closed_comp.recover_degraded_locked(&mut inner));
        closed_comp.degraded.store(false, Ordering::Release);
        assert!(inner.file.is_some());
        drop(inner);

        // R18 P1 regression: first-startup creation of multi-level brand-new nested WAL
        // directories durably fsyncs all created ancestors and replays cleanly.
        let nested_grant_path = dir.path().join("fresh-root/sub-a/sub-b/grant.wal");
        let nested_grant = GrantWal::open(&nested_grant_path).unwrap();
        nested_grant.add_slice("s-nested", 19, 4096, 0).unwrap();
        drop(nested_grant);
        let nested_grant2 = GrantWal::open(&nested_grant_path).unwrap();
        assert_eq!(nested_grant2.remaining(19), 4096);

        let nested_outbox_path = dir.path().join("fresh-outbox/sub-1/sub-2/outbox.wal");
        let nested_outbox = OutboxWal::open(&nested_outbox_path).unwrap();
        let mut rn = ok_rcpt;
        rn.receipt_id = "r-nested-rust".into();
        nested_outbox.append(rn).unwrap();
        drop(nested_outbox);
        let nested_outbox2 = OutboxWal::open(&nested_outbox_path).unwrap();
        assert_eq!(nested_outbox2.pending_count(), 1);
        assert_eq!(nested_outbox2.pending()[0].receipt_id, "r-nested-rust");

        // R21 P1 regression: final-component symlinks (both dangling and live) MUST be rejected
        // via O_NOFOLLOW on first open AND restart so a WAL can never target an unsynced dir!
        #[cfg(unix)]
        {
            let sym_target_dir = dir.path().join("sym-target");
            fs::create_dir_all(&sym_target_dir).unwrap();
            let dangling_target = sym_target_dir.join("target.wal");
            let dangling_link = dir.path().join("dangling.wal");
            std::os::unix::fs::symlink(&dangling_target, &dangling_link).unwrap();
            assert!(OutboxWal::open(&dangling_link).is_err());
            assert!(!dangling_target.exists());
            assert!(OutboxWal::open(&dangling_link).is_err());
            assert!(GrantWal::open(&dangling_link).is_err());
            fs::write(&dangling_target, b"").unwrap();
            assert!(OutboxWal::open(&dangling_link).is_err());
            assert!(GrantWal::open(&dangling_link).is_err());
        }
    }

    #[test]
    fn grant_wal_threshold_snapshot_compaction_preserves_state_and_bounds_seen_slices() {
        let dir = tempfile::tempdir().unwrap();
        let wal_path = dir.path().join("grant_compact.wal");
        let now = now_unix();
        // Low compaction threshold (20) & inactive seen_slices cap (4) for deterministic verification.
        let wal = GrantWal::open_with_limits(&wal_path, 20, 4).unwrap();

        // Add 6 slices across active grant 10 (exceeding max_seen_slices=4) + active grant 20
        // + revoked grant 30 (3 slices) + expired grant 40 (3 slices).
        for i in 1..=6 {
            wal.add_slice(&format!("slice-{i}"), 10, 1000, now + 3600)
                .unwrap();
        }
        wal.add_slice("slice-g20", 20, 5000, now + 7200).unwrap();
        let pending_op = wal.get_or_create_pending_refill_op(20).unwrap();
        for i in 1..=3 {
            wal.add_slice(&format!("slice-g30-{i}"), 30, 500, 0)
                .unwrap();
        }
        wal.revoke_grant(30).unwrap();
        for i in 1..=3 {
            wal.add_slice(&format!("slice-g40-{i}"), 40, 500, now - 60)
                .unwrap();
        }

        // Trigger threshold compaction with pre_debits on grant 10.
        for _ in 0..15 {
            wal.pre_debit(10, 100, now).unwrap();
        }
        // Record count should have reset below threshold after automatic compaction!
        assert!(wal.record_count() < 20, "compaction should reset delta record_count");
        // All 7 active-grant slices (6 on grant 10 + 1 on grant 20) MUST be preserved,
        // while the 6 inactive slices (revoked grant 30 + expired grant 40) MUST be pruned!
        assert_eq!(
            wal.seen_slices_len(),
            7,
            "compaction must preserve all active-grant seen_slices while pruning inactive grants"
        );

        // Replaying the oldest slice ("slice-1") on active grant 10 after compaction MUST NOT double-credit!
        wal.add_slice("slice-1", 10, 1000, now + 3600).unwrap();

        // Verify post-compaction appends continue working on reopened append handle.
        wal.pre_debit(10, 250, now).unwrap();
        let exp_rem_10 = 6000 - 1500 - 250;
        let exp_cons_10 = 1500 + 250;
        assert_eq!(wal.remaining(10), exp_rem_10);
        assert_eq!(wal.consumed(10), exp_cons_10);
        drop(wal);

        // Verify on-disk file contains snapshot_state lines and stayed compact.
        // Compaction fires at record #20 (12 snapshot lines), followed by 11 post-compaction
        // pre_debit lines = 23 lines (vs 31+ uncompacted raw ops).
        let disk_raw = fs::read_to_string(&wal_path).unwrap();
        assert!(
            disk_raw.contains(r#""op":"snapshot_state""#),
            "compacted WAL must contain snapshot_state records"
        );
        let line_count = disk_raw.lines().count();
        assert!(
            line_count <= 25,
            "compacted WAL should stay compact, got {line_count} lines"
        );

        // Reopen and verify full state fidelity: remaining, consumed, expiry, revoked,
        // pending_refill_ops, and durable active-grant seen_slices replay protection!
        let reopened = GrantWal::open_with_limits(&wal_path, 20, 4).unwrap();
        assert_eq!(reopened.remaining(10), exp_rem_10);
        assert_eq!(reopened.consumed(10), exp_cons_10);
        assert_eq!(reopened.remaining(20), 5000);
        assert_eq!(
            reopened.pending_refill_op(20).as_deref(),
            Some(pending_op.as_str())
        );
        assert_eq!(reopened.remaining(30), 0);
        assert!(matches!(
            reopened.pre_debit(30, 1, now),
            Err(WalError::GrantRevoked)
        ));
        assert_eq!(reopened.seen_slices_len(), 7);
        // Replaying BOTH oldest ("slice-1") and recent ("slice-g20") active-grant slices after
        // compaction + reopen MUST NOT double-credit!
        reopened.add_slice("slice-1", 10, 9999, now + 3600).unwrap();
        assert_eq!(reopened.remaining(10), exp_rem_10);
        reopened.add_slice("slice-g20", 20, 9999, now + 7200).unwrap();
        assert_eq!(reopened.remaining(20), 5000);
    }

    #[test]
    fn grant_wal_failed_compaction_does_not_mutate_seen_slices() {
        let dir = tempfile::tempdir().unwrap();
        let wal_path = dir.path().join("grant_fail_compact.wal");
        let now = now_unix();
        let wal = GrantWal::open_with_limits(&wal_path, 100, 2).unwrap();

        wal.add_slice("active-1", 10, 1000, now + 3600).unwrap();
        for i in 1..=4 {
            wal.add_slice(&format!("expired-{i}"), 20, 500, now - 60)
                .unwrap();
        }
        assert_eq!(wal.seen_slices_len(), 5);

        // Block compaction tmp path by creating a directory at `<path>.compact.tmp`.
        let tmp_blocker = PathBuf::from(format!("{}.compact.tmp", wal_path.display()));
        fs::create_dir(&tmp_blocker).unwrap();
        assert!(wal.compact().is_err(), "compaction must fail when tmp path is a directory");
        fs::remove_dir(&tmp_blocker).unwrap();

        // Failed compaction MUST NOT have evicted any seen_slices in memory!
        assert_eq!(
            wal.seen_slices_len(),
            5,
            "failed compaction must leave in-memory seen_slices untouched"
        );
        // Replaying an active slice must still be deduplicated.
        wal.add_slice("active-1", 10, 1000, now + 3600).unwrap();
        assert_eq!(wal.remaining(10), 1000);
    }

    fn make_test_receipt(id: &str) -> UsageReceipt {
        UsageReceipt {
            receipt_id: id.into(),
            node_id: 1,
            lease_id: "l1".into(),
            grant_id: 1,
            user_id: 1,
            api_key_id: 1,
            account_id: 1,
            work_session_id: 1,
            platform: "claude".into(),
            model: String::new(),
            input_tokens: 0,
            output_tokens: 0,
            cache_creation_tokens: 0,
            cache_read_tokens: 0,
            stream: false,
            ingress_bytes: 10,
            egress_bytes: 20,
            total_bytes: 30,
            request_count: 1,
            status_code: 200,
            ttft_ms: 1,
            duration_ms: 2,
            created_at: 1,
        }
    }

    #[tokio::test]
    async fn outbox_wal_routine_compaction_never_flashes_degraded_and_avoids_quadratic_rewrites() {
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap();
        let wal = Arc::new(OutboxWal::open(dir.path().join("outbox_non_degraded.wal")).unwrap());

        // Seed 350 receipts (4 batches of 100).
        for i in 0..350 {
            wal.append(make_test_receipt(&format!("rcpt-{i:04}")))
                .unwrap();
        }
        assert_eq!(wal.pending_count(), 350);

        // Concurrently poll is_degraded() across routine compaction during backlog drain!
        let saw_degraded = Arc::new(AtomicBool::new(false));
        let stop_poll = Arc::new(AtomicBool::new(false));
        let wal_p = Arc::clone(&wal);
        let saw_p = Arc::clone(&saw_degraded);
        let stop_p = Arc::clone(&stop_poll);
        let poller = std::thread::spawn(move || {
            while !stop_p.load(Ordering::Relaxed) {
                if wal_p.is_degraded() {
                    saw_p.store(true, Ordering::Relaxed);
                }
            }
        });

        let batch_sizes = Arc::new(Mutex::new(Vec::new()));
        let bs = Arc::clone(&batch_sizes);
        let flushed = wal
            .flush_once(100, move |batch| {
                let bs = Arc::clone(&bs);
                async move {
                    bs.lock().unwrap().push(batch.len());
                    Ok(batch.into_iter().map(|r| r.receipt_id).collect())
                }
            })
            .await
            .unwrap();

        stop_poll.store(true, Ordering::Relaxed);
        poller.join().unwrap();

        assert_eq!(flushed, 350);
        assert_eq!(wal.pending_count(), 0);
        assert_eq!(*batch_sizes.lock().unwrap(), vec![100, 100, 100, 50]);
        assert!(
            !saw_degraded.load(Ordering::Relaxed),
            "routine healthy compaction MUST NEVER flash is_degraded() == true"
        );
        assert_eq!(
            wal.compact_count.load(Ordering::Relaxed),
            1,
            "backlog recovery across 4 batches must compact ONCE, not once per batch"
        );
    }

    #[tokio::test]
    async fn outbox_flusher_enforces_monotonic_backoff_despite_incoming_notifications() {
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap();
        let wal = Arc::new(OutboxWal::open(dir.path().join("outbox_backoff.wal")).unwrap());
        wal.append(make_test_receipt("r-initial")).unwrap();

        let attempts = Arc::new(AtomicUsize::new(0));
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);

        let wal_f = Arc::clone(&wal);
        let att_f = Arc::clone(&attempts);
        let flusher = tokio::spawn(async move {
            wal_f
                .run_flusher(
                    stop_rx,
                    Duration::from_millis(80),
                    Duration::from_millis(400),
                    move |_batch| {
                        let att = Arc::clone(&att_f);
                        async move {
                            att.fetch_add(1, Ordering::SeqCst);
                            anyhow::bail!("HTTP 503 Service Unavailable")
                        }
                    },
                )
                .await;
        });

        // Spam new receipts (triggering notify_one() every 10ms) over ~220ms during Central 503.
        // Without monotonic next_retry_at, 20 appends would trigger ~20 immediate attempts.
        // With 80ms -> 160ms exponential backoff, attempts in ~220ms MUST stay <= 3!
        for i in 0..20 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            wal.append(make_test_receipt(&format!("r-spam-{i}")))
                .unwrap();
        }
        let _ = stop_tx.send(true);
        let _ = flusher.await;

        let total_attempts = attempts.load(Ordering::SeqCst);
        assert!(
            (1..=3).contains(&total_attempts),
            "expected monotonic exponential backoff (1..=3 attempts in 220ms despite 20 notifies), got {total_attempts}"
        );
    }

    #[tokio::test]
    async fn outbox_wal_flush_once_bounds_pass_budget_under_continuous_traffic_and_compacts() {
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap();
        let wal = Arc::new(OutboxWal::open(dir.path().join("outbox_bounded_pass.wal")).unwrap());

        // Seed 120 initial receipts (> compact_hint=64, max_batch=50 -> pass_budget=120).
        for i in 0..120 {
            wal.append(make_test_receipt(&format!("init-{i:04}")))
                .unwrap();
        }
        assert_eq!(wal.pending_count(), 120);

        let next_seq = Arc::new(AtomicUsize::new(0));
        let wal_c = Arc::clone(&wal);
        let seq_c = Arc::clone(&next_seq);
        let flushed = wal
            .flush_once(50, move |batch| {
                let wal_c = Arc::clone(&wal_c);
                let seq_c = Arc::clone(&seq_c);
                async move {
                    // Simulate continuous incoming traffic arriving during every batch flush!
                    for _ in 0..30 {
                        let id = seq_c.fetch_add(1, Ordering::Relaxed);
                        wal_c
                            .append(make_test_receipt(&format!("live-{id:04}")))
                            .unwrap();
                    }
                    Ok(batch.into_iter().map(|r| r.receipt_id).collect())
                }
            })
            .await
            .unwrap();

        // Must return promptly after draining the initial 120-receipt pass budget (3 batches: 50+50+20),
        // leaving the 90 newly arrived receipts for the next pass AND triggering deferred compaction!
        assert_eq!(flushed, 120, "flush_once must stop at initial pass budget under continuous traffic");
        assert_eq!(wal.pending_count(), 90);
        assert_eq!(
            wal.compact_count.load(Ordering::Relaxed),
            1,
            "deferred compaction must run once flush_once exits its bounded pass"
        );
    }
}
