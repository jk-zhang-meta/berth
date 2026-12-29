use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use ed25519_dalek::VerifyingKey;
use futures_util::future::BoxFuture;
use rand::Rng as _;
use thiserror::Error;
use tokio::sync::watch;

use crate::config::{DEFAULT_GRANT_LOW_WATERMARK, DEFAULT_GRANT_SLICE_BYTES};
use crate::proto::{
    ProtoError, RevocationSnapshot, SessionLeaseClaims, now_unix, verify_lease,
    verify_revocation_snapshot,
};
use crate::wal::{GrantWal, WalError};

#[derive(Debug, Error)]
pub enum AdmissionError {
    #[error("edge: landing grant concurrency limit exceeded")]
    GrantConcurrencyLimit,
    #[error("edge: landing grant RPM limit exceeded")]
    GrantRpmLimit,
    #[error("edge: lease landing_node_id ({lease}) does not match self ({self_id})")]
    LandingNodeMismatch { lease: i64, self_id: i64 },
    #[error("edge: tenant landing lease requires a positive grant_id")]
    MissingLandingGrant,
    #[error("edge: active stream terminated: {0}")]
    StreamRevoked(String),
    #[error(transparent)]
    Proto(#[from] ProtoError),
    #[error(transparent)]
    Wal(#[from] WalError),
}

impl AdmissionError {
    pub fn http_status_and_code(&self) -> (u16, &'static str) {
        match self {
            Self::Wal(WalError::GrantAuthorityUnavailable(_)) => {
                (503, "landing_grant_authority_unavailable")
            }
            Self::Wal(WalError::Io(_)) => (503, "landing_grant_persistence_unavailable"),
            Self::Wal(WalError::GrantSliceExhausted { .. })
            | Self::Wal(WalError::GrantExpired)
            | Self::Wal(WalError::GrantRevoked) => (403, "landing_grant_exhausted"),
            Self::GrantConcurrencyLimit | Self::GrantRpmLimit => (429, "landing_grant_rate_limited"),
            Self::Proto(ProtoError::LeaseRevoked)
            | Self::Proto(ProtoError::GrantRevoked)
            | Self::Proto(ProtoError::ApiKeyRevoked)
            | Self::Proto(ProtoError::CageEpochStale)
            | Self::LandingNodeMismatch { .. }
            | Self::MissingLandingGrant => (403, "lease_revoked"),
            Self::Proto(ProtoError::RevocationSnapshotMissing)
            | Self::Proto(ProtoError::RevocationSnapshotStale)
            | Self::Proto(ProtoError::RevocationSnapshotBehind) => (503, "revocation_snapshot_stale"),
            _ => (401, "lease_unauthorized"),
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct GrantLimits {
    pub max_concurrency: usize,
    pub max_rpm: usize,
}

pub type SliceRefiller = Arc<
    dyn Fn(i64, i64, String) -> BoxFuture<'static, Result<(String, i64, i64), WalError>> + Send + Sync,
>;

pub type SnapshotRefresher = Arc<
    dyn Fn() -> BoxFuture<'static, anyhow::Result<(RevocationSnapshot, Option<HashMap<i64, GrantLimits>>)>>
        + Send
        + Sync,
>;

struct RpmWindow {
    timestamps: Vec<Instant>,
}

impl RpmWindow {
    fn new() -> Self {
        Self {
            timestamps: Vec::new(),
        }
    }

    fn allow(&mut self, limit: usize, now: Instant) -> bool {
        if limit == 0 {
            return true;
        }
        self.timestamps
            .retain(|&t| now.saturating_duration_since(t) < Duration::from_secs(60));
        if self.timestamps.len() >= limit {
            return false;
        }
        self.timestamps.push(now);
        true
    }
}

struct ActiveStreamEntry {
    claims: SessionLeaseClaims,
    cancel_tx: watch::Sender<Option<String>>,
}

const DEFAULT_SNAPSHOT_REFRESH_COOLDOWN: Duration = Duration::from_secs(2);
const DEFAULT_ADMISSION_REFRESH_WAIT: Duration = Duration::from_secs(8);
const DEFAULT_GRANT_REFILL_WAIT: Duration = Duration::from_secs(15);
const MISSING_GRANT_REFRESH_COOLDOWN: Duration = Duration::from_secs(2);

#[derive(Clone)]
enum RefillOutcome {
    Ok,
    Exhausted { grant_id: i64, need: i64, rem: i64 },
    Expired,
    Revoked,
    Persistence(String),
    Unavailable(String),
}

impl RefillOutcome {
    fn from_wal_error(err: WalError) -> Self {
        match err {
            WalError::GrantSliceExhausted { grant_id, need, rem } => {
                Self::Exhausted { grant_id, need, rem }
            }
            WalError::GrantExpired => Self::Expired,
            WalError::GrantRevoked => Self::Revoked,
            WalError::Io(e) => Self::Persistence(e.to_string()),
            WalError::GrantAuthorityUnavailable(msg) => Self::Unavailable(msg),
            other => Self::Unavailable(other.to_string()),
        }
    }

    fn into_result(self) -> Result<(), WalError> {
        match self {
            Self::Ok => Ok(()),
            Self::Exhausted { grant_id, need, rem } => {
                Err(WalError::GrantSliceExhausted { grant_id, need, rem })
            }
            Self::Expired => Err(WalError::GrantExpired),
            Self::Revoked => Err(WalError::GrantRevoked),
            Self::Persistence(msg) => Err(WalError::Io(std::io::Error::other(msg))),
            Self::Unavailable(msg) => Err(WalError::GrantAuthorityUnavailable(msg)),
        }
    }
}

#[derive(Default)]
struct GrantRefillSlot {
    in_flight: Option<watch::Receiver<Option<RefillOutcome>>>,
    consecutive_failures: u32,
    backoff_until: Option<Instant>,
}

#[derive(Clone)]
enum SnapRefreshOutcome {
    Ok { policy_authoritative: bool },
    Failed(String),
}

#[derive(Default)]
struct SnapRefreshState {
    in_flight: Option<watch::Receiver<Option<SnapRefreshOutcome>>>,
    cooldown_until: Option<Instant>,
    last_error: Option<String>,
}

fn compute_refill_backoff(consecutive_failures: u32) -> Duration {
    let shift = consecutive_failures.saturating_sub(1).min(5);
    let base_ms = 500u64.saturating_mul(1u64 << shift).min(15_000);
    let jitter_span = (base_ms / 4).max(1);
    let jitter = rand::thread_rng().gen_range(0..=jitter_span);
    Duration::from_millis((base_ms + jitter).min(15_000))
}

struct GateState {
    snapshot: Option<RevocationSnapshot>,
    grant_limits: HashMap<i64, GrantLimits>,
    grant_policy_loaded: bool,
    missing_grant_refreshed_at: HashMap<i64, Instant>,
    grant_inflight: HashMap<i64, usize>,
    grant_rpm: HashMap<i64, RpmWindow>,
    active_streams: HashMap<u64, ActiveStreamEntry>,
}

pub struct AdmissionGate {
    central_pub_key: Option<VerifyingKey>,
    wal: Option<Arc<GrantWal>>,
    refiller: Option<SliceRefiller>,
    snap_refresher: RwLock<Option<SnapshotRefresher>>,
    snap_refresh_state: Arc<Mutex<SnapRefreshState>>,
    snap_refresh_cooldown: RwLock<Duration>,
    snap_refresh_wait: RwLock<Duration>,
    refill_states: Arc<Mutex<HashMap<i64, GrantRefillSlot>>>,
    slice_bytes: i64,
    low_watermark: i64,
    state: RwLock<GateState>,
    next_stream_id: AtomicU64,
}

impl AdmissionGate {
    pub fn new(
        central_pub_key: Option<VerifyingKey>,
        wal: Option<Arc<GrantWal>>,
        refiller: Option<SliceRefiller>,
        slice_bytes: i64,
        low_watermark: i64,
    ) -> Arc<Self> {
        let slice_bytes = if slice_bytes > 0 {
            slice_bytes
        } else {
            DEFAULT_GRANT_SLICE_BYTES
        };
        let low_watermark = if low_watermark > 0 {
            low_watermark
        } else {
            DEFAULT_GRANT_LOW_WATERMARK.min(slice_bytes / 4).max(1)
        };
        Arc::new(Self {
            central_pub_key,
            wal,
            refiller,
            snap_refresher: RwLock::new(None),
            snap_refresh_state: Arc::new(Mutex::new(SnapRefreshState::default())),
            snap_refresh_cooldown: RwLock::new(DEFAULT_SNAPSHOT_REFRESH_COOLDOWN),
            snap_refresh_wait: RwLock::new(DEFAULT_ADMISSION_REFRESH_WAIT),
            refill_states: Arc::new(Mutex::new(HashMap::new())),
            slice_bytes,
            low_watermark,
            state: RwLock::new(GateState {
                snapshot: None,
                grant_limits: HashMap::new(),
                grant_policy_loaded: false,
                missing_grant_refreshed_at: HashMap::new(),
                grant_inflight: HashMap::new(),
                grant_rpm: HashMap::new(),
                active_streams: HashMap::new(),
            }),
            next_stream_id: AtomicU64::new(1),
        })
    }

    pub fn set_snapshot_refresh_timing(&self, cooldown: Duration, max_wait: Duration) {
        *self
            .snap_refresh_cooldown
            .write()
            .unwrap_or_else(|e| e.into_inner()) = cooldown;
        *self
            .snap_refresh_wait
            .write()
            .unwrap_or_else(|e| e.into_inner()) = max_wait;
    }

    pub fn clear_snapshot_refresh_cooldown(&self) {
        let mut st = self
            .snap_refresh_state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        st.cooldown_until = None;
        st.last_error = None;
    }

    pub fn central_pub_key(&self) -> Option<&VerifyingKey> {
        self.central_pub_key.as_ref()
    }

    pub fn set_snapshot_refresher(&self, refresher: SnapshotRefresher) {
        *self.snap_refresher.write().unwrap_or_else(|e| e.into_inner()) = Some(refresher);
    }

    pub fn set_grant_limits(&self, grant_id: i64, limits: GrantLimits) {
        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
        st.grant_limits.insert(grant_id, limits);
        st.grant_policy_loaded = true;
    }

    pub fn replace_grant_limits(&self, limits: HashMap<i64, GrantLimits>) {
        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
        st.grant_limits = limits;
        st.grant_policy_loaded = true;
    }

    pub fn update_snapshot_and_grant_limits(
        &self,
        snap: RevocationSnapshot,
        limits: Option<HashMap<i64, GrantLimits>>,
    ) -> Result<(), AdmissionError> {
        let now = now_unix();
        let pub_key = self
            .central_pub_key
            .as_ref()
            .ok_or(ProtoError::RevocationSnapshotInvalid)?;
        verify_revocation_snapshot(pub_key, &snap, now)?;

        let mut to_terminate = Vec::new();
        {
            let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
            let mut same_tuple_noop = false;
            if let Some(cur) = &st.snapshot {
                let incoming_key = (snap.seq, snap.issued_at, snap.valid_until);
                let cur_key = (cur.seq, cur.issued_at, cur.valid_until);
                if incoming_key < cur_key {
                    return Err(AdmissionError::Proto(ProtoError::RevocationSnapshotBehind));
                }
                if incoming_key == cur_key {
                    if snap.canonical_bytes().ok() != cur.canonical_bytes().ok() {
                        return Err(AdmissionError::Proto(ProtoError::RevocationSnapshotBehind));
                    }
                    same_tuple_noop = true;
                }
            }
            if !same_tuple_noop {
                for entry in st.active_streams.values() {
                    if let Err(reason) = snap.is_authorized(&entry.claims, now) {
                        to_terminate.push((entry.cancel_tx.clone(), reason.to_string()));
                    }
                }
                st.snapshot = Some(snap.clone());
            }
            if let Some(lim_map) = limits {
                st.grant_limits = lim_map;
                st.grant_policy_loaded = true;
            }
        }
        self.clear_snapshot_refresh_cooldown();

        if let Some(wal) = &self.wal {
            for &gid in &snap.revoked_grant_ids {
                let _ = wal.revoke_grant(gid);
            }
        }
        for (tx, reason) in to_terminate {
            let _ = tx.send(Some(reason));
        }
        Ok(())
    }

    pub fn active_stream_count(&self) -> usize {
        self.state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .active_streams
            .len()
    }

    pub fn update_snapshot(&self, snap: RevocationSnapshot) -> Result<(), AdmissionError> {
        let now = now_unix();
        let pub_key = self
            .central_pub_key
            .as_ref()
            .ok_or(ProtoError::RevocationSnapshotInvalid)?;
        verify_revocation_snapshot(pub_key, &snap, now)?;

        let mut to_terminate = Vec::new();
        {
            let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
            let mut same_tuple_noop = false;
            if let Some(cur) = &st.snapshot {
                let incoming_key = (snap.seq, snap.issued_at, snap.valid_until);
                let cur_key = (cur.seq, cur.issued_at, cur.valid_until);
                if incoming_key < cur_key {
                    return Err(AdmissionError::Proto(ProtoError::RevocationSnapshotBehind));
                }
                if incoming_key == cur_key {
                    if snap.canonical_bytes().ok() != cur.canonical_bytes().ok() {
                        return Err(AdmissionError::Proto(ProtoError::RevocationSnapshotBehind));
                    }
                    same_tuple_noop = true;
                }
            }
            if !same_tuple_noop {
                for entry in st.active_streams.values() {
                    if let Err(reason) = snap.is_authorized(&entry.claims, now) {
                        to_terminate.push((entry.cancel_tx.clone(), reason.to_string()));
                    }
                }
                st.snapshot = Some(snap.clone());
            }
        }
        self.clear_snapshot_refresh_cooldown();

        if let Some(wal) = &self.wal {
            for &gid in &snap.revoked_grant_ids {
                let _ = wal.revoke_grant(gid);
            }
        }
        for (tx, reason) in to_terminate {
            let _ = tx.send(Some(reason));
        }
        Ok(())
    }

    pub fn sweep_freshness(&self) -> usize {
        let now = now_unix();
        let mut to_terminate = Vec::new();
        {
            let st = self.state.read().unwrap_or_else(|e| e.into_inner());
            for entry in st.active_streams.values() {
                let auth = match &st.snapshot {
                    Some(snap) => snap.is_authorized(&entry.claims, now),
                    None => Err(ProtoError::RevocationSnapshotMissing),
                };
                if let Err(reason) = auth {
                    to_terminate.push((entry.cancel_tx.clone(), reason.to_string()));
                }
            }
        }
        let count = to_terminate.len();
        for (tx, reason) in to_terminate {
            let _ = tx.send(Some(reason));
        }
        count
    }

    pub async fn run_freshness_watchdog(
        self: Arc<Self>,
        mut shutdown: watch::Receiver<bool>,
        interval: Duration,
    ) {
        let interval = if interval.is_zero() {
            Duration::from_millis(500)
        } else {
            interval
        };
        let mut ticker = tokio::time::interval(interval);
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() { return; }
                }
                _ = ticker.tick() => {
                    self.sweep_freshness();
                }
            }
        }
    }

    /// Spawns at most ONE coalesced refill task for `grant_id` and returns its result watch
    /// channel. When `background_only` is true, respects failure backoff cooldown and returns
    /// `None` if a cooldown is active (so funded chunks NEVER block or storm Central).
    fn start_or_join_refill(
        &self,
        grant_id: i64,
        min_needed: i64,
        force_expiry_sync: bool,
        background_only: bool,
    ) -> Option<watch::Receiver<Option<RefillOutcome>>> {
        let wal = self.wal.as_ref()?;
        let refiller = self.refiller.as_ref()?;
        if grant_id <= 0 {
            return None;
        }
        let threshold = self.low_watermark.max(min_needed);
        if !force_expiry_sync
            && wal.pending_refill_op(grant_id).is_none()
            && !wal.needs_refill(grant_id, threshold)
        {
            return None;
        }

        let mut states = self
            .refill_states
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let slot = states.entry(grant_id).or_default();
        if let Some(rx) = &slot.in_flight {
            return Some(rx.clone());
        }
        if background_only
            && slot
                .backoff_until
                .is_some_and(|until| Instant::now() < until)
        {
            return None;
        }

        let (tx, rx) = watch::channel(None);
        slot.in_flight = Some(rx.clone());
        drop(states);

        let refiller_bg = Arc::clone(refiller);
        let wal_bg = Arc::clone(wal);
        let states_bg = Arc::clone(&self.refill_states);
        let want = self.slice_bytes.max(min_needed);
        tokio::spawn(async move {
            let outcome = run_single_grant_refill(
                &wal_bg,
                &refiller_bg,
                grant_id,
                min_needed,
                threshold,
                want,
                force_expiry_sync,
            )
            .await;
            {
                let mut map = states_bg.lock().unwrap_or_else(|e| e.into_inner());
                let entry = map.entry(grant_id).or_default();
                entry.in_flight = None;
                match &outcome {
                    RefillOutcome::Ok => {
                        entry.consecutive_failures = 0;
                        entry.backoff_until = None;
                    }
                    RefillOutcome::Unavailable(_) | RefillOutcome::Persistence(_) => {
                        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
                        entry.backoff_until =
                            Some(Instant::now() + compute_refill_backoff(entry.consecutive_failures));
                    }
                    RefillOutcome::Exhausted { .. }
                    | RefillOutcome::Expired
                    | RefillOutcome::Revoked => {
                        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
                        entry.backoff_until = Some(Instant::now() + Duration::from_secs(1));
                    }
                }
            }
            let _ = tx.send(Some(outcome));
        });

        Some(rx)
    }

    fn trigger_background_refill(&self, grant_id: i64, min_needed: i64) {
        let _ = self.start_or_join_refill(grant_id, min_needed, false, true);
    }

    async fn await_slice_capacity(
        &self,
        grant_id: i64,
        min_needed: i64,
        force_expiry_sync: bool,
        max_wait: Duration,
    ) -> Result<(), WalError> {
        let Some(wal) = &self.wal else {
            return Ok(());
        };
        if grant_id <= 0 {
            return Ok(());
        }
        if self.refiller.is_none() {
            return Ok(());
        }
        if max_wait.is_zero() {
            if !force_expiry_sync
                && wal.remaining(grant_id) >= min_needed
                && !wal.is_locally_expired(grant_id)
            {
                return Ok(());
            }
            return Err(WalError::GrantAuthorityUnavailable(
                "grant refill deadline exceeded".into(),
            ));
        }
        let Some(mut rx) = self.start_or_join_refill(grant_id, min_needed, force_expiry_sync, false)
        else {
            return Ok(());
        };
        let local_funded = || -> bool {
            !wal.is_revoked(grant_id)
                && !wal.is_locally_expired(grant_id)
                && wal.remaining(grant_id) >= min_needed
        };
        let resolve_outcome = |outcome: RefillOutcome| -> Result<(), WalError> {
            match outcome {
                RefillOutcome::Ok => Ok(()),
                RefillOutcome::Exhausted { .. } | RefillOutcome::Unavailable(_) if local_funded() => {
                    // A concurrent stream refunded enough confirmed-unsent bytes while this
                    // waiter awaited Central: proceed with local funded balance instead of
                    // propagating false exhaustion or transient outage!
                    Ok(())
                }
                other => other.into_result(),
            }
        };
        if let Some(outcome) = rx.borrow().clone() {
            return resolve_outcome(outcome);
        }
        let wait_res = tokio::time::timeout(max_wait, async {
            while rx.changed().await.is_ok() {
                if let Some(outcome) = rx.borrow().clone() {
                    return Ok(outcome);
                }
            }
            Err(())
        })
        .await;
        match wait_res {
            Ok(Ok(outcome)) => resolve_outcome(outcome),
            Ok(Err(())) => {
                if local_funded() {
                    Ok(())
                } else {
                    Err(WalError::GrantAuthorityUnavailable(
                        "grant refill task terminated unexpectedly".into(),
                    ))
                }
            }
            Err(_) => {
                if local_funded() {
                    Ok(())
                } else {
                    Err(WalError::GrantAuthorityUnavailable(
                        "grant refill timed out waiting for Central".into(),
                    ))
                }
            }
        }
    }

    /// Singleflight coalesced snapshot refresh broadcasting BOTH success and failure to all
    /// concurrent waiters, with a short failure cooldown so sustained Central outages never
    /// serialize waiting admissions.
    async fn refresh_snapshot_coalesced(
        self: &Arc<Self>,
        refresher: SnapshotRefresher,
    ) -> Result<bool, String> {
        let max_wait = *self
            .snap_refresh_wait
            .read()
            .unwrap_or_else(|e| e.into_inner());
        let cooldown = *self
            .snap_refresh_cooldown
            .read()
            .unwrap_or_else(|e| e.into_inner());

        let mut rx = {
            let mut st = self
                .snap_refresh_state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = &st.in_flight {
                existing.clone()
            } else if st
                .cooldown_until
                .is_some_and(|until| Instant::now() < until)
            {
                return Err(st
                    .last_error
                    .clone()
                    .unwrap_or_else(|| "snapshot refresh in failure cooldown".into()));
            } else {
                let (tx, rx) = watch::channel(None);
                st.in_flight = Some(rx.clone());
                drop(st);

                let gate = Arc::clone(self);
                tokio::spawn(async move {
                    let outcome = match refresher().await {
                        Ok((fresh, limits)) => {
                            let policy_authoritative = limits.is_some();
                            match gate.update_snapshot_and_grant_limits(fresh, limits) {
                                Ok(()) => SnapRefreshOutcome::Ok {
                                    policy_authoritative,
                                },
                                Err(e) => SnapRefreshOutcome::Failed(e.to_string()),
                            }
                        }
                        Err(e) => SnapRefreshOutcome::Failed(format!("{e:#}")),
                    };
                    {
                        let mut st = gate
                            .snap_refresh_state
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        st.in_flight = None;
                        match &outcome {
                            SnapRefreshOutcome::Ok { .. } => {
                                st.cooldown_until = None;
                                st.last_error = None;
                            }
                            SnapRefreshOutcome::Failed(msg) => {
                                if !cooldown.is_zero() {
                                    st.cooldown_until = Some(Instant::now() + cooldown);
                                }
                                st.last_error = Some(msg.clone());
                            }
                        }
                    }
                    let _ = tx.send(Some(outcome));
                });
                rx
            }
        };

        if let Some(outcome) = rx.borrow().clone() {
            return match outcome {
                SnapRefreshOutcome::Ok {
                    policy_authoritative,
                } => Ok(policy_authoritative),
                SnapRefreshOutcome::Failed(msg) => Err(msg),
            };
        }
        let wait_res = tokio::time::timeout(max_wait, async {
            while rx.changed().await.is_ok() {
                if let Some(outcome) = rx.borrow().clone() {
                    return Ok(outcome);
                }
            }
            Err("snapshot refresh channel closed".to_string())
        })
        .await;
        match wait_res {
            Ok(Ok(SnapRefreshOutcome::Ok {
                policy_authoritative,
            })) => Ok(policy_authoritative),
            Ok(Ok(SnapRefreshOutcome::Failed(msg))) => Err(msg),
            Ok(Err(msg)) => Err(msg),
            Err(_) => Err("snapshot refresh wait timed out".into()),
        }
    }

    pub async fn admit(
        self: &Arc<Self>,
        lease_token: &str,
        expected_landing_node_id: i64,
    ) -> Result<AdmittedStream, AdmissionError> {
        let now = now_unix();
        let pub_key = self
            .central_pub_key
            .as_ref()
            .ok_or(ProtoError::LeaseSignatureInvalid)?;
        let claims = verify_lease(pub_key, lease_token, now)?;
        if expected_landing_node_id > 0 && claims.landing_node_id != expected_landing_node_id {
            return Err(AdmissionError::LandingNodeMismatch {
                lease: claims.landing_node_id,
                self_id: expected_landing_node_id,
            });
        }

        let has_refresher = self
            .snap_refresher
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_some();
        let refresh_in_flight = self
            .snap_refresh_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .in_flight
            .is_some();
        let is_landing = expected_landing_node_id > 0;
        let (needs_refresh, missing_grant_trigger) = {
            let st = self.state.read().unwrap_or_else(|e| e.into_inner());
            let snap_needs = match &st.snapshot {
                Some(snap) => matches!(
                    snap.is_authorized(&claims, now),
                    Err(ProtoError::RevocationSnapshotBehind | ProtoError::RevocationSnapshotStale)
                ),
                None => true,
            };
            let policy_unloaded =
                is_landing && claims.grant_id > 0 && has_refresher && !st.grant_policy_loaded;
            // Join any already-inflight refresh BEFORE consulting negative cooldown so concurrent
            // callers for a newly minted grant share the singleflight refresh instead of getting 403!
            let missing_individual_grant = is_landing
                && claims.grant_id > 0
                && has_refresher
                && st.grant_policy_loaded
                && !st.grant_limits.contains_key(&claims.grant_id)
                && (refresh_in_flight
                    || st
                        .missing_grant_refreshed_at
                        .get(&claims.grant_id)
                        .is_none_or(|t| t.elapsed() >= MISSING_GRANT_REFRESH_COOLDOWN));
            (
                snap_needs || policy_unloaded || missing_individual_grant,
                missing_individual_grant,
            )
        };

        let mut missing_grant_refresh_failed = false;
        if needs_refresh {
            let refresher = self
                .snap_refresher
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if let Some(refresher) = refresher {
                match self.refresh_snapshot_coalesced(refresher).await {
                    Ok(policy_authoritative) => {
                        if missing_grant_trigger {
                            let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
                            if st.grant_limits.contains_key(&claims.grant_id) {
                                st.missing_grant_refreshed_at.remove(&claims.grant_id);
                            } else if policy_authoritative {
                                // Only record authoritative absence when Central explicitly returned
                                // a grant_limits policy map; omitted/null grant_limits MUST NOT be
                                // mistaken for confirmed grant revocation!
                                if st.missing_grant_refreshed_at.len() > 1024 {
                                    st.missing_grant_refreshed_at.retain(|_, t| {
                                        t.elapsed() < MISSING_GRANT_REFRESH_COOLDOWN * 10
                                    });
                                }
                                st.missing_grant_refreshed_at
                                    .insert(claims.grant_id, Instant::now());
                            } else {
                                missing_grant_refresh_failed = true;
                            }
                        }
                    }
                    Err(_) => {
                        if missing_grant_trigger {
                            missing_grant_refresh_failed = true;
                        }
                    }
                }
            }
        }

        let now_after = now_unix();
        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
        let auth_res = match &st.snapshot {
            Some(snap) => snap.is_authorized(&claims, now_after),
            None => Err(ProtoError::RevocationSnapshotMissing),
        };
        auth_res?;

        if is_landing && self.wal.is_some() && claims.user_id > 0 && claims.grant_id <= 0 {
            return Err(AdmissionError::MissingLandingGrant);
        }
        let mut counted_inflight = false;
        if is_landing && claims.grant_id > 0 {
            if has_refresher && !st.grant_policy_loaded {
                return Err(AdmissionError::Proto(ProtoError::RevocationSnapshotMissing));
            }
            let Some(lim) = st.grant_limits.get(&claims.grant_id).copied() else {
                if has_refresher {
                    if missing_grant_refresh_failed {
                        return Err(AdmissionError::Proto(ProtoError::RevocationSnapshotStale));
                    }
                    return Err(AdmissionError::MissingLandingGrant);
                }
                // Unit tests without a Central refresher don't populate grant_limits.
                *st.grant_inflight.entry(claims.grant_id).or_insert(0) += 1;
                counted_inflight = true;
                let stream_id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
                let (cancel_tx, cancel_rx) = watch::channel(None);
                st.active_streams.insert(
                    stream_id,
                    ActiveStreamEntry {
                        claims: claims.clone(),
                        cancel_tx,
                    },
                );
                return Ok(AdmittedStream {
                    gate: Arc::clone(self),
                    stream_id,
                    claims,
                    counted_inflight,
                    cancel_rx,
                });
            };
            if lim.max_concurrency > 0 {
                let cur = st.grant_inflight.get(&claims.grant_id).copied().unwrap_or(0);
                if cur >= lim.max_concurrency {
                    return Err(AdmissionError::GrantConcurrencyLimit);
                }
            }
            if lim.max_rpm > 0 {
                let win = st
                    .grant_rpm
                    .entry(claims.grant_id)
                    .or_insert_with(RpmWindow::new);
                if !win.allow(lim.max_rpm, Instant::now()) {
                    return Err(AdmissionError::GrantRpmLimit);
                }
            }
            *st.grant_inflight.entry(claims.grant_id).or_insert(0) += 1;
            counted_inflight = true;
        }

        let stream_id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        let (cancel_tx, cancel_rx) = watch::channel(None);
        st.active_streams.insert(
            stream_id,
            ActiveStreamEntry {
                claims: claims.clone(),
                cancel_tx,
            },
        );
        Ok(AdmittedStream {
            gate: Arc::clone(self),
            stream_id,
            claims,
            counted_inflight,
            cancel_rx,
        })
    }
}

pub struct AdmittedStream {
    gate: Arc<AdmissionGate>,
    stream_id: u64,
    claims: SessionLeaseClaims,
    counted_inflight: bool,
    cancel_rx: watch::Receiver<Option<String>>,
}

impl AdmittedStream {
    pub fn claims(&self) -> &SessionLeaseClaims {
        &self.claims
    }

    pub fn is_revoked(&self) -> Option<String> {
        self.cancel_rx.borrow().clone()
    }

    pub fn cancel_receiver(&self) -> watch::Receiver<Option<String>> {
        self.cancel_rx.clone()
    }

    pub async fn ensure_grant_capacity(&self) -> Result<(), AdmissionError> {
        self.ensure_grant_capacity_until(Instant::now() + DEFAULT_GRANT_REFILL_WAIT)
            .await
    }

    pub async fn ensure_grant_capacity_with_wait(
        &self,
        max_wait: Duration,
    ) -> Result<(), AdmissionError> {
        self.ensure_grant_capacity_until(Instant::now() + max_wait)
            .await
    }

    pub async fn ensure_grant_capacity_until(&self, deadline: Instant) -> Result<(), AdmissionError> {
        let Some(wal) = &self.gate.wal else {
            return Ok(());
        };
        if self.claims.grant_id <= 0 {
            return Ok(());
        }
        let gid = self.claims.grant_id;
        loop {
            if let Some(reason) = self.is_revoked() {
                return Err(AdmissionError::StreamRevoked(reason));
            }
            if wal.is_revoked(gid) {
                return Err(AdmissionError::Wal(WalError::GrantRevoked));
            }
            if wal.remaining(gid) > 0 && !wal.is_locally_expired(gid) {
                if wal.pending_refill_op(gid).is_some()
                    || wal.needs_refill(gid, self.gate.low_watermark)
                {
                    self.gate.trigger_background_refill(gid, 1);
                }
                return Ok(());
            }
            if self.gate.refiller.is_none() {
                if wal.is_locally_expired(gid) {
                    return Err(AdmissionError::Wal(WalError::GrantExpired));
                }
                return Err(AdmissionError::Wal(WalError::GrantSliceExhausted {
                    grant_id: gid,
                    need: 1,
                    rem: 0,
                }));
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(AdmissionError::Wal(WalError::GrantAuthorityUnavailable(
                    "grant capacity refill deadline exceeded under contention".into(),
                )));
            }
            self.gate
                .await_slice_capacity(gid, 1, wal.is_locally_expired(gid), rem)
                .await?;
            tokio::task::yield_now().await;
        }
    }

    pub async fn pre_debit(&self, chunk_bytes: i64) -> Result<(), AdmissionError> {
        self.pre_debit_until(chunk_bytes, Instant::now() + DEFAULT_GRANT_REFILL_WAIT)
            .await
    }

    pub async fn pre_debit_tracked(&self, chunk_bytes: i64) -> Result<String, AdmissionError> {
        self.pre_debit_tracked_until(chunk_bytes, Instant::now() + DEFAULT_GRANT_REFILL_WAIT)
            .await
    }

    pub async fn pre_debit_with_wait(
        &self,
        chunk_bytes: i64,
        max_wait: Duration,
    ) -> Result<(), AdmissionError> {
        self.pre_debit_until(chunk_bytes, Instant::now() + max_wait)
            .await
    }

    pub async fn pre_debit_until(
        &self,
        chunk_bytes: i64,
        deadline: Instant,
    ) -> Result<(), AdmissionError> {
        self.pre_debit_exact_inner(chunk_bytes, deadline, false)
            .await
            .map(|_| ())
    }

    pub async fn pre_debit_tracked_until(
        &self,
        chunk_bytes: i64,
        deadline: Instant,
    ) -> Result<String, AdmissionError> {
        self.pre_debit_exact_inner(chunk_bytes, deadline, true)
            .await
    }

    async fn pre_debit_exact_inner(
        &self,
        chunk_bytes: i64,
        deadline: Instant,
        track_active: bool,
    ) -> Result<String, AdmissionError> {
        if self.gate.wal.is_none() || self.claims.grant_id <= 0 || chunk_bytes <= 0 {
            return Ok(String::new());
        }
        let wal = self.gate.wal.as_ref().unwrap();
        let gid = self.claims.grant_id;
        loop {
            if let Some(reason) = self.is_revoked() {
                return Err(AdmissionError::StreamRevoked(reason));
            }
            let res = if track_active {
                wal.pre_debit_tracked(gid, chunk_bytes, now_unix())
            } else {
                wal.pre_debit(gid, chunk_bytes, now_unix())
            };
            match res {
                Ok(debit_id) => {
                    // Local balance already funded this chunk: trigger at most ONE coalesced
                    // asynchronous background refill without ever blocking the request hot path!
                    if wal.pending_refill_op(gid).is_some()
                        || wal.needs_refill(gid, self.gate.low_watermark)
                    {
                        self.gate.trigger_background_refill(gid, chunk_bytes);
                    }
                    return Ok(debit_id);
                }
                Err(WalError::GrantSliceExhausted { need, rem, .. }) => {
                    if self.gate.refiller.is_none() {
                        return Err(AdmissionError::Wal(WalError::GrantSliceExhausted {
                            grant_id: gid,
                            need,
                            rem,
                        }));
                    }
                    let wait_rem = deadline.saturating_duration_since(Instant::now());
                    if wait_rem.is_zero() {
                        return Err(AdmissionError::Wal(WalError::GrantAuthorityUnavailable(
                            "grant slice refill deadline exceeded under contention".into(),
                        )));
                    }
                    self.gate
                        .await_slice_capacity(gid, chunk_bytes, false, wait_rem)
                        .await?;
                    tokio::task::yield_now().await;
                }
                Err(WalError::GrantExpired) => {
                    if self.gate.refiller.is_none() {
                        return Err(AdmissionError::Wal(WalError::GrantExpired));
                    }
                    let wait_rem = deadline.saturating_duration_since(Instant::now());
                    if wait_rem.is_zero() {
                        return Err(AdmissionError::Wal(WalError::GrantAuthorityUnavailable(
                            "grant expiry sync deadline exceeded".into(),
                        )));
                    }
                    self.gate
                        .await_slice_capacity(gid, chunk_bytes, true, wait_rem)
                        .await?;
                    tokio::task::yield_now().await;
                }
                Err(e) => return Err(AdmissionError::Wal(e)),
            }
        }
    }

    pub async fn pre_debit_up_to(&self, want_bytes: i64) -> Result<i64, AdmissionError> {
        Ok(self.pre_debit_up_to_inner(want_bytes, false).await?.0)
    }

    pub async fn pre_debit_up_to_tracked(
        &self,
        want_bytes: i64,
    ) -> Result<(i64, String), AdmissionError> {
        self.pre_debit_up_to_inner(want_bytes, true).await
    }

    async fn pre_debit_up_to_inner(
        &self,
        want_bytes: i64,
        track_active: bool,
    ) -> Result<(i64, String), AdmissionError> {
        if self.gate.wal.is_none() || self.claims.grant_id <= 0 || want_bytes <= 0 {
            return Ok((want_bytes, String::new()));
        }
        let wal = self.gate.wal.as_ref().unwrap();
        let gid = self.claims.grant_id;
        let deadline = Instant::now() + DEFAULT_GRANT_REFILL_WAIT;

        let exact_debit = |now| {
            if track_active {
                wal.pre_debit_tracked(gid, want_bytes, now)
            } else {
                wal.pre_debit(gid, want_bytes, now)
            }
        };
        let partial_debit = |now| {
            if track_active {
                wal.pre_debit_up_to_tracked(gid, want_bytes, now)
            } else {
                wal.pre_debit_up_to(gid, want_bytes, now)
            }
        };

        // Always attempt FULL-frame atomic debit first, looping against the outer deadline under
        // contention. ONLY fall back to a terminal partial prefix after authoritative
        // GrantSliceExhausted from Central (or when no refiller is configured in unit tests)!
        loop {
            if let Some(reason) = self.is_revoked() {
                return Err(AdmissionError::StreamRevoked(reason));
            }
            match exact_debit(now_unix()) {
                Ok(debit_id) => {
                    if wal.pending_refill_op(gid).is_some()
                        || wal.needs_refill(gid, self.gate.low_watermark)
                    {
                        self.gate.trigger_background_refill(gid, want_bytes);
                    }
                    return Ok((want_bytes, debit_id));
                }
                Err(WalError::GrantSliceExhausted { .. }) => {
                    if self.gate.refiller.is_none() {
                        return Ok(partial_debit(now_unix())?);
                    }
                    let wait_rem = deadline.saturating_duration_since(Instant::now());
                    if wait_rem.is_zero() {
                        return Err(AdmissionError::Wal(WalError::GrantAuthorityUnavailable(
                            "grant slice refill deadline exceeded under contention".into(),
                        )));
                    }
                    match self
                        .gate
                        .await_slice_capacity(gid, want_bytes, false, wait_rem)
                        .await
                    {
                        Ok(()) => {
                            tokio::task::yield_now().await;
                            continue;
                        }
                        Err(WalError::GrantSliceExhausted { .. }) => {
                            // Authoritative exhaustion from Central: fund the remaining local prefix!
                            return Ok(partial_debit(now_unix())?);
                        }
                        Err(e) => return Err(AdmissionError::Wal(e)),
                    }
                }
                Err(WalError::GrantExpired) => {
                    if self.gate.refiller.is_none() {
                        return Err(AdmissionError::Wal(WalError::GrantExpired));
                    }
                    let wait_rem = deadline.saturating_duration_since(Instant::now());
                    if wait_rem.is_zero() {
                        return Err(AdmissionError::Wal(WalError::GrantAuthorityUnavailable(
                            "grant expiry sync deadline exceeded".into(),
                        )));
                    }
                    match self
                        .gate
                        .await_slice_capacity(gid, want_bytes, true, wait_rem)
                        .await
                    {
                        Ok(()) => {
                            tokio::task::yield_now().await;
                            continue;
                        }
                        Err(WalError::GrantSliceExhausted { .. }) => {
                            return Ok(partial_debit(now_unix())?);
                        }
                        Err(e) => return Err(AdmissionError::Wal(e)),
                    }
                }
                Err(e) => return Err(AdmissionError::Wal(e)),
            }
        }
    }

    pub fn refund_confirmed_unsent(&self, debit_id: &str, unused_bytes: i64) {
        if let Some(wal) = &self.gate.wal
            && self.claims.grant_id > 0
            && !debit_id.is_empty()
            && unused_bytes > 0
        {
            let _ = wal.refund_confirmed_unsent(debit_id, self.claims.grant_id, unused_bytes);
        }
    }

    pub fn mark_debit_settled(&self, debit_id: &str) {
        if let Some(wal) = &self.gate.wal {
            wal.mark_debit_settled(debit_id);
        }
    }

    /// Releases the per-grant concurrency slot immediately once upstream execution has ended
    /// (while keeping `cancel_rx` active until `Drop` so revocation can still abort a backpressured
    /// final funded-prefix flush and confirmed-unsent WAL refunds still work).
    pub fn release_grant_slot(&mut self) {
        if !self.counted_inflight || self.claims.grant_id <= 0 {
            return;
        }
        let mut st = self.gate.state.write().unwrap_or_else(|e| e.into_inner());
        if let Some(cur) = st.grant_inflight.get_mut(&self.claims.grant_id) {
            if *cur <= 1 {
                st.grant_inflight.remove(&self.claims.grant_id);
            } else {
                *cur -= 1;
            }
        }
        self.counted_inflight = false;
    }
}

impl Drop for AdmittedStream {
    fn drop(&mut self) {
        let mut st = self.gate.state.write().unwrap_or_else(|e| e.into_inner());
        st.active_streams.remove(&self.stream_id);
        if self.counted_inflight
            && self.claims.grant_id > 0
            && let Some(cur) = st.grant_inflight.get_mut(&self.claims.grant_id)
        {
            if *cur <= 1 {
                st.grant_inflight.remove(&self.claims.grant_id);
            } else {
                *cur -= 1;
            }
        }
    }
}

async fn run_single_grant_refill(
    wal: &GrantWal,
    refiller: &SliceRefiller,
    grant_id: i64,
    min_needed: i64,
    threshold: i64,
    want: i64,
    force_expiry_sync: bool,
) -> RefillOutcome {
    let sync_only_first = force_expiry_sync
        || wal.has_expired_local_balance(grant_id)
        || wal.is_locally_expired(grant_id);
    if sync_only_first {
        match refiller(grant_id, 0, String::new()).await {
            Ok((_slice_id, _granted, exp_unix)) => {
                if let Err(e) = wal.sync_expiry(grant_id, exp_unix) {
                    return RefillOutcome::from_wal_error(e);
                }
                // If expiry synchronization alone restored usable local balance covering
                // min_needed, return Ok immediately! Any further low-water replenishment is
                // scheduled asynchronously by the caller after debiting so an empty Central
                // unreserved pool can NEVER reject already-funded local credit.
                if !wal.is_locally_expired(grant_id) && wal.remaining(grant_id) >= min_needed {
                    return RefillOutcome::Ok;
                }
            }
            Err(e) => {
                // Propagate explicit expiry/revocation/authority-unavailability cleanly.
                if wal.is_locally_expired(grant_id) || wal.remaining(grant_id) < min_needed {
                    return RefillOutcome::from_wal_error(e);
                }
                return RefillOutcome::Ok;
            }
        }
    }
    let existing_pending_op = wal.pending_refill_op(grant_id);
    let still_needs_refill = wal.needs_refill(grant_id, threshold);
    if existing_pending_op.is_none() && !still_needs_refill {
        return RefillOutcome::Ok;
    }
    let active_op_id = match existing_pending_op {
        Some(op) => op,
        None => match wal.get_or_create_pending_refill_op(grant_id) {
            Ok(op) => op,
            Err(e) => {
                if wal.remaining(grant_id) >= min_needed && !wal.is_locally_expired(grant_id) {
                    return RefillOutcome::Ok;
                }
                return RefillOutcome::from_wal_error(e);
            }
        },
    };
    match refiller(grant_id, want, active_op_id).await {
        Ok((slice_id, granted, exp_unix)) => {
            if granted == 0 {
                match wal.sync_expiry(grant_id, exp_unix) {
                    Ok(()) if wal.remaining(grant_id) >= min_needed => RefillOutcome::Ok,
                    Ok(()) => RefillOutcome::Exhausted {
                        grant_id,
                        need: min_needed,
                        rem: wal.remaining(grant_id),
                    },
                    Err(e) => RefillOutcome::from_wal_error(e),
                }
            } else if granted < 0 {
                if wal.remaining(grant_id) >= min_needed {
                    RefillOutcome::Ok
                } else {
                    RefillOutcome::Exhausted {
                        grant_id,
                        need: min_needed,
                        rem: wal.remaining(grant_id),
                    }
                }
            } else {
                match wal.add_slice(&slice_id, grant_id, granted, exp_unix) {
                    Ok(()) => RefillOutcome::Ok,
                    Err(e) => RefillOutcome::from_wal_error(e),
                }
            }
        }
        Err(e) => RefillOutcome::from_wal_error(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{RouteHop, sign_lease, sign_revocation_snapshot};
    use ed25519_dalek::SigningKey;
    use futures_util::FutureExt;
    use std::collections::BTreeMap;
    use std::sync::atomic::AtomicUsize;

    #[tokio::test]
    async fn admit_refreshes_on_both_stale_and_behind_revocation_snapshot() {
        let sk = SigningKey::from_bytes(&[9u8; 32]);
        let vk = sk.verifying_key();
        let now = now_unix();

        let make_lease = |rev_seq: i64| {
            let claims = SessionLeaseClaims {
                lease_id: format!("lease-{rev_seq}"),
                jti: format!("jti-{rev_seq}"),
                user_id: 1,
                api_key_id: 2,
                work_session_id: 3,
                platform: "anthropic".into(),
                account_id: 4,
                cage_id: 5,
                cage_epoch: 1,
                grant_id: 0,
                ingress_node_id: 7,
                landing_node_id: 7,
                service_tag: String::new(),
                route_chain: vec![RouteHop {
                    node_id: 7,
                    node_name: "n7".into(),
                    role: "landing".into(),
                    addr: String::new(),
                    link_class: "direct".into(),
                }],
                cohort_timezone: "UTC".into(),
                cohort_country_code: "US".into(),
                cohort_locale: "en_US.UTF-8".into(),
                rev_seq,
                lease_epoch: 1,
                iat: now - 5,
                exp: now + 300,
            };
            sign_lease(&sk, "k1", &claims).unwrap()
        };

        let make_snap = |seq: i64, issued_at: i64, valid_until: i64| {
            let mut snap = RevocationSnapshot {
                seq,
                issued_at,
                valid_until,
                revoked_lease_ids: vec![],
                revoked_grant_ids: vec![],
                revoked_api_key_ids: vec![],
                cage_min_epochs: BTreeMap::new(),
                kid: String::new(),
                sig: String::new(),
            };
            sign_revocation_snapshot(&sk, "k1", &mut snap).unwrap();
            snap
        };

        let gate = AdmissionGate::new(Some(vk), None, None, 0, 0);
        let refresh_calls = Arc::new(AtomicUsize::new(0));
        let sk_c = sk.clone();
        let rc_c = Arc::clone(&refresh_calls);
        gate.set_snapshot_refresher(Arc::new(move || {
            let sk_inner = sk_c.clone();
            let rc_inner = Arc::clone(&rc_c);
            async move {
                let n = rc_inner.fetch_add(1, Ordering::SeqCst) + 1;
                let cur = now_unix();
                let mut snap = RevocationSnapshot {
                    seq: (n as i64) * 10,
                    issued_at: cur - 1,
                    valid_until: cur + 60,
                    revoked_lease_ids: vec![],
                    revoked_grant_ids: vec![],
                    revoked_api_key_ids: vec![],
                    cage_min_epochs: BTreeMap::new(),
                    kid: String::new(),
                    sig: String::new(),
                };
                sign_revocation_snapshot(&sk_inner, "k1", &mut snap).unwrap();
                Ok((snap, None))
            }
            .boxed()
        }));

        // 1) Seed an EXPIRED (stale) snapshot with sufficient seq (seq=5 >= lease.rev_seq=1).
        {
            let mut st = gate.state.write().unwrap();
            st.snapshot = Some(make_snap(5, now - 120, now - 1));
        }
        let tok_stale = make_lease(1);
        let admitted1 = gate
            .admit(&tok_stale, 0)
            .await
            .expect("admit must trigger on-demand refresh on RevocationSnapshotStale");
        assert_eq!(refresh_calls.load(Ordering::SeqCst), 1);
        drop(admitted1);

        // 2) Lease with rev_seq ahead of current snapshot (seq=10 < lease.rev_seq=15) triggers refresh.
        let tok_behind = make_lease(15);
        let admitted2 = gate
            .admit(&tok_behind, 0)
            .await
            .expect("admit must trigger on-demand refresh on RevocationSnapshotBehind");
        assert_eq!(refresh_calls.load(Ordering::SeqCst), 2);
        drop(admitted2);
    }

    #[tokio::test]
    async fn async_low_water_refill_never_blocks_funded_chunks_and_coalesces_failures() {
        let dir = tempfile::tempdir().unwrap();
        let wal = Arc::new(GrantWal::open(dir.path().join("grant.wal")).unwrap());
        let sk = SigningKey::from_bytes(&[19u8; 32]);
        let vk = sk.verifying_key();
        let now = now_unix();

        // Seed 512 KiB locally (well below 4 MiB low-water mark) with valid expiry.
        wal.add_slice("slice-init", 77, 512 * 1024, now + 600).unwrap();

        let refill_calls = Arc::new(AtomicUsize::new(0));
        let rc = Arc::clone(&refill_calls);
        let refiller: SliceRefiller = Arc::new(move |_gid, _want, _op| {
            let rc = Arc::clone(&rc);
            async move {
                rc.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(250)).await;
                Err(WalError::GrantAuthorityUnavailable(
                    "central unreachable".into(),
                ))
            }
            .boxed()
        });

        let gate = AdmissionGate::new(
            Some(vk),
            Some(Arc::clone(&wal)),
            Some(refiller),
            8 * 1024 * 1024,
            4 * 1024 * 1024,
        );
        let mut snap = RevocationSnapshot {
            seq: 1,
            issued_at: now - 1,
            valid_until: now + 120,
            revoked_lease_ids: vec![],
            revoked_grant_ids: vec![],
            revoked_api_key_ids: vec![],
            cage_min_epochs: BTreeMap::new(),
            kid: String::new(),
            sig: String::new(),
        };
        sign_revocation_snapshot(&sk, "k1", &mut snap).unwrap();
        gate.update_snapshot_and_grant_limits(snap, None).unwrap();

        let claims = SessionLeaseClaims {
            lease_id: "lease-async-refill".into(),
            jti: "jti-async-refill".into(),
            user_id: 1,
            api_key_id: 2,
            work_session_id: 3,
            platform: "anthropic".into(),
            account_id: 4,
            cage_id: 5,
            cage_epoch: 1,
            grant_id: 77,
            ingress_node_id: 7,
            landing_node_id: 7,
            service_tag: String::new(),
            route_chain: vec![RouteHop {
                node_id: 7,
                node_name: "n7".into(),
                role: "landing".into(),
                addr: String::new(),
                link_class: "direct".into(),
            }],
            cohort_timezone: "UTC".into(),
            cohort_country_code: "US".into(),
            cohort_locale: "en_US.UTF-8".into(),
            rev_seq: 1,
            lease_epoch: 1,
            iat: now - 5,
            exp: now + 300,
        };
        let tok = sign_lease(&sk, "k1", &claims).unwrap();

        let start = Instant::now();
        let admitted = gate.admit(&tok, 7).await.expect("admission succeeds");
        for _ in 0..16 {
            admitted
                .pre_debit_with_wait(32 * 1024, Duration::from_secs(2))
                .await
                .expect("locally funded chunk must never block on slow low-water refill");
        }
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_millis(150),
            "16 locally funded chunks must not wait on 250ms background refill; took {elapsed:?}"
        );

        // Wait for the single background refill to finish and confirm backoff suppresses storms.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            refill_calls.load(Ordering::SeqCst),
            1,
            "low-water refills must coalesce into a single background attempt"
        );
        drop(admitted);
    }

    #[tokio::test]
    async fn singleflight_snapshot_refresh_coalesces_concurrent_failures_and_respects_cooldown() {
        let sk = SigningKey::from_bytes(&[29u8; 32]);
        let vk = sk.verifying_key();
        let now = now_unix();

        let gate = AdmissionGate::new(Some(vk), None, None, 0, 0);
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_c = Arc::clone(&calls);
        gate.set_snapshot_refresher(Arc::new(move || {
            let calls_inner = Arc::clone(&calls_c);
            async move {
                calls_inner.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(60)).await;
                Err(anyhow::anyhow!("central unavailable"))
            }
            .boxed()
        }));

        let claims = SessionLeaseClaims {
            lease_id: "lease-sf".into(),
            jti: "jti-sf".into(),
            user_id: 1,
            api_key_id: 2,
            work_session_id: 3,
            platform: "anthropic".into(),
            account_id: 4,
            cage_id: 5,
            cage_epoch: 1,
            grant_id: 0,
            ingress_node_id: 7,
            landing_node_id: 7,
            service_tag: String::new(),
            route_chain: vec![RouteHop {
                node_id: 7,
                node_name: "n7".into(),
                role: "landing".into(),
                addr: String::new(),
                link_class: "direct".into(),
            }],
            cohort_timezone: "UTC".into(),
            cohort_country_code: "US".into(),
            cohort_locale: "en_US.UTF-8".into(),
            rev_seq: 1,
            lease_epoch: 1,
            iat: now - 5,
            exp: now + 300,
        };
        let tok = sign_lease(&sk, "k1", &claims).unwrap();

        let start = Instant::now();
        let mut handles = Vec::new();
        for _ in 0..50 {
            let g = Arc::clone(&gate);
            let t = tok.clone();
            handles.push(tokio::spawn(async move { g.admit(&t, 0).await }));
        }
        for h in handles {
            assert!(h.await.unwrap().is_err());
        }
        assert!(
            start.elapsed() < Duration::from_millis(600),
            "50 concurrent admissions must coalesce onto one singleflight RPC"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Immediate subsequent admission hits cooldown without issuing a second Central RPC.
        assert!(gate.admit(&tok, 0).await.is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn snapshot_rejects_equal_seq_older_timestamp_and_refreshes_missing_grant_id() {
        let sk = SigningKey::from_bytes(&[39u8; 32]);
        let vk = sk.verifying_key();
        let now = now_unix();

        let make_snap = |seq: i64, issued_at: i64, valid_until: i64| {
            let mut snap = RevocationSnapshot {
                seq,
                issued_at,
                valid_until,
                revoked_lease_ids: vec![],
                revoked_grant_ids: vec![],
                revoked_api_key_ids: vec![],
                cage_min_epochs: BTreeMap::new(),
                kid: String::new(),
                sig: String::new(),
            };
            sign_revocation_snapshot(&sk, "k1", &mut snap).unwrap();
            snap
        };

        let gate = AdmissionGate::new(Some(vk), None, None, 0, 0);
        let mut initial_limits = HashMap::new();
        initial_limits.insert(100, GrantLimits { max_concurrency: 4, max_rpm: 60 });
        gate.update_snapshot_and_grant_limits(
            make_snap(10, now - 5, now + 120),
            Some(initial_limits),
        )
        .unwrap();

        // Equal seq with strictly older issued_at MUST be rejected.
        let older_same_seq = make_snap(10, now - 20, now + 120);
        assert!(matches!(
            gate.update_snapshot(older_same_seq),
            Err(AdmissionError::Proto(ProtoError::RevocationSnapshotBehind))
        ));

        // Grant ID 200 missing from loaded grant_limits triggers ONE coalesced refresh and succeeds!
        let sk_c = sk.clone();
        let refresh_calls = Arc::new(AtomicUsize::new(0));
        let rc = Arc::clone(&refresh_calls);
        gate.set_snapshot_refresher(Arc::new(move || {
            let sk_in = sk_c.clone();
            let rc_in = Arc::clone(&rc);
            async move {
                rc_in.fetch_add(1, Ordering::SeqCst);
                let cur = now_unix();
                let mut snap = RevocationSnapshot {
                    seq: 11,
                    issued_at: cur - 1,
                    valid_until: cur + 120,
                    revoked_lease_ids: vec![],
                    revoked_grant_ids: vec![],
                    revoked_api_key_ids: vec![],
                    cage_min_epochs: BTreeMap::new(),
                    kid: String::new(),
                    sig: String::new(),
                };
                sign_revocation_snapshot(&sk_in, "k1", &mut snap).unwrap();
                let mut lim = HashMap::new();
                lim.insert(100, GrantLimits { max_concurrency: 4, max_rpm: 60 });
                lim.insert(200, GrantLimits { max_concurrency: 2, max_rpm: 30 });
                Ok((snap, Some(lim)))
            }
            .boxed()
        }));

        let claims = SessionLeaseClaims {
            lease_id: "lease-missing-gid".into(),
            jti: "jti-missing-gid".into(),
            user_id: 1,
            api_key_id: 2,
            work_session_id: 3,
            platform: "anthropic".into(),
            account_id: 4,
            cage_id: 5,
            cage_epoch: 1,
            grant_id: 200,
            ingress_node_id: 7,
            landing_node_id: 7,
            service_tag: String::new(),
            route_chain: vec![RouteHop {
                node_id: 7,
                node_name: "n7".into(),
                role: "landing".into(),
                addr: String::new(),
                link_class: "direct".into(),
            }],
            cohort_timezone: "UTC".into(),
            cohort_country_code: "US".into(),
            cohort_locale: "en_US.UTF-8".into(),
            rev_seq: 10,
            lease_epoch: 1,
            iat: now - 5,
            exp: now + 300,
        };
        let tok = sign_lease(&sk, "k1", &claims).unwrap();
        let admitted = gate
            .admit(&tok, 7)
            .await
            .expect("missing grant_id must trigger refresh and succeed");
        assert_eq!(refresh_calls.load(Ordering::SeqCst), 1);
        drop(admitted);
    }

    #[tokio::test]
    async fn expired_grant_syncs_with_central_and_outage_maps_to_http_503() {
        let dir = tempfile::tempdir().unwrap();
        let wal = Arc::new(GrantWal::open(dir.path().join("grant-exp.wal")).unwrap());
        let sk = SigningKey::from_bytes(&[49u8; 32]);
        let vk = sk.verifying_key();
        let now = now_unix();

        // Seed grant 88 with locally expired timestamp but non-zero balance.
        wal.add_slice("slice-exp", 88, 65536, now - 10).unwrap();

        let extended_exp = now + 600;
        let fail_mode = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let fail_c = Arc::clone(&fail_mode);
        let refiller: SliceRefiller = Arc::new(move |_gid, _want, _op| {
            let should_fail = fail_c.load(Ordering::SeqCst);
            async move {
                if should_fail {
                    Err(WalError::GrantAuthorityUnavailable(
                        "central timeout".into(),
                    ))
                } else {
                    Ok(("sync-ok".to_string(), 0i64, extended_exp))
                }
            }
            .boxed()
        });

        let gate = AdmissionGate::new(
            Some(vk),
            Some(Arc::clone(&wal)),
            Some(refiller),
            65536,
            4096,
        );
        let mut snap = RevocationSnapshot {
            seq: 1,
            issued_at: now - 1,
            valid_until: now + 120,
            revoked_lease_ids: vec![],
            revoked_grant_ids: vec![],
            revoked_api_key_ids: vec![],
            cage_min_epochs: BTreeMap::new(),
            kid: String::new(),
            sig: String::new(),
        };
        sign_revocation_snapshot(&sk, "k1", &mut snap).unwrap();
        gate.update_snapshot_and_grant_limits(snap, None).unwrap();

        let claims = SessionLeaseClaims {
            lease_id: "lease-exp".into(),
            jti: "jti-exp".into(),
            user_id: 1,
            api_key_id: 2,
            work_session_id: 3,
            platform: "anthropic".into(),
            account_id: 4,
            cage_id: 5,
            cage_epoch: 1,
            grant_id: 88,
            ingress_node_id: 7,
            landing_node_id: 7,
            service_tag: String::new(),
            route_chain: vec![RouteHop {
                node_id: 7,
                node_name: "n7".into(),
                role: "landing".into(),
                addr: String::new(),
                link_class: "direct".into(),
            }],
            cohort_timezone: "UTC".into(),
            cohort_country_code: "US".into(),
            cohort_locale: "en_US.UTF-8".into(),
            rev_seq: 1,
            lease_epoch: 1,
            iat: now - 5,
            exp: now + 300,
        };
        let tok = sign_lease(&sk, "k1", &claims).unwrap();

        // 1) Central outage during expiry sync MUST surface typed 503 (never 403 exhausted!).
        let admitted1 = gate.admit(&tok, 7).await.expect("admit");
        let err = admitted1
            .pre_debit_with_wait(1024, Duration::from_secs(2))
            .await
            .expect_err("outage must fail with 503");
        assert_eq!(
            err.http_status_and_code(),
            (503, "landing_grant_authority_unavailable")
        );
        drop(admitted1);

        // 2) Once Central extends grant expiry, coalesced sync succeeds immediately!
        fail_mode.store(false, Ordering::SeqCst);
        let admitted2 = gate.admit(&tok, 7).await.expect("admit");
        admitted2
            .pre_debit_with_wait(1024, Duration::from_secs(2))
            .await
            .expect("centrally extended grant must immediately accept POST");
        drop(admitted2);
    }

    #[tokio::test]
    async fn pre_debit_up_to_tracked_awaits_full_frame_before_partial_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let wal = Arc::new(GrantWal::open(dir.path().join("grant-up-to.wal")).unwrap());
        let sk = SigningKey::from_bytes(&[51u8; 32]);
        let vk = sk.verifying_key();
        let now = now_unix();

        // Seed only 1 KiB locally; request a 16 KiB frame.
        wal.add_slice("slice-tiny", 91, 1024, now + 300).unwrap();

        let exhausted = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let exhausted_c = Arc::clone(&exhausted);
        let seq = Arc::new(AtomicUsize::new(0));
        let seq_c = Arc::clone(&seq);
        let refiller: SliceRefiller = Arc::new(move |gid, want, _op| {
            let ex = exhausted_c.load(Ordering::SeqCst);
            let n = seq_c.fetch_add(1, Ordering::SeqCst) + 1;
            async move {
                tokio::time::sleep(Duration::from_millis(20)).await;
                if ex {
                    Err(WalError::GrantSliceExhausted {
                        grant_id: gid,
                        need: want,
                        rem: 0,
                    })
                } else {
                    Ok((format!("slice-refill-{n}"), 32768i64, now + 300))
                }
            }
            .boxed()
        });

        let gate = AdmissionGate::new(
            Some(vk),
            Some(Arc::clone(&wal)),
            Some(refiller),
            32768,
            4096,
        );
        let mut snap = RevocationSnapshot {
            seq: 1,
            issued_at: now - 1,
            valid_until: now + 120,
            revoked_lease_ids: vec![],
            revoked_grant_ids: vec![],
            revoked_api_key_ids: vec![],
            cage_min_epochs: BTreeMap::new(),
            kid: String::new(),
            sig: String::new(),
        };
        sign_revocation_snapshot(&sk, "k1", &mut snap).unwrap();
        gate.update_snapshot_and_grant_limits(snap, None).unwrap();

        let claims = SessionLeaseClaims {
            lease_id: "lease-up-to".into(),
            jti: "jti-up-to".into(),
            user_id: 1,
            api_key_id: 2,
            work_session_id: 3,
            platform: "anthropic".into(),
            account_id: 4,
            cage_id: 5,
            cage_epoch: 1,
            grant_id: 91,
            ingress_node_id: 7,
            landing_node_id: 7,
            service_tag: String::new(),
            route_chain: vec![RouteHop {
                node_id: 7,
                node_name: "n7".into(),
                role: "landing".into(),
                addr: String::new(),
                link_class: "direct".into(),
            }],
            cohort_timezone: "UTC".into(),
            cohort_country_code: "US".into(),
            cohort_locale: "en_US.UTF-8".into(),
            rev_seq: 1,
            lease_epoch: 1,
            iat: now - 5,
            exp: now + 300,
        };
        let tok = sign_lease(&sk, "k1", &claims).unwrap();
        let admitted = gate.admit(&tok, 7).await.expect("admit");

        // 1) Refill available -> must await refill and fund FULL 16 KiB frame (not 1 KiB partial!).
        let (funded, debit_id) = admitted
            .pre_debit_up_to_tracked(16384)
            .await
            .expect("must await refill for full frame");
        assert_eq!(funded, 16384);
        admitted.mark_debit_settled(&debit_id);

        // Drain down to exactly 1024 remaining (1024 + 32768 - 16384 = 17408; debit 16384 -> 1024).
        let (funded2, debit_id2) = admitted.pre_debit_up_to_tracked(16384).await.unwrap();
        assert_eq!(funded2, 16384);
        admitted.mark_debit_settled(&debit_id2);
        assert_eq!(wal.remaining(91), 1024);

        // 2) Refiller authoritatively exhausted -> gracefully falls back to 1024-byte partial prefix!
        exhausted.store(true, Ordering::SeqCst);
        let (partial, debit_id3) = admitted
            .pre_debit_up_to_tracked(16384)
            .await
            .expect("must admit final partial prefix on authoritative exhaustion");
        assert_eq!(partial, 1024);
        admitted.mark_debit_settled(&debit_id3);
        assert_eq!(wal.remaining(91), 0);

        // 3) Next frame sees true exhaustion.
        let err = admitted
            .pre_debit_up_to_tracked(1024)
            .await
            .expect_err("zero bytes remaining must fail");
        assert_eq!(err.http_status_and_code(), (403, "landing_grant_exhausted"));
        drop(admitted);
    }

    #[tokio::test]
    async fn concurrent_waiters_loop_on_competing_slice_consumption_and_expiry_sync_needs_zero_new_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let wal = Arc::new(GrantWal::open(dir.path().join("grant-loop.wal")).unwrap());
        let sk = SigningKey::from_bytes(&[52u8; 32]);
        let vk = sk.verifying_key();
        let now = now_unix();

        // Grant 93 has 64 KiB trapped behind expired local timestamp; Central has 0 new bytes left.
        wal.add_slice("slice-exp-93", 93, 65536, now - 10).unwrap();

        let refill_92_calls = Arc::new(AtomicUsize::new(0));
        let refill_92_c = Arc::clone(&refill_92_calls);
        let refill_93_calls = Arc::new(AtomicUsize::new(0));
        let refill_93_c = Arc::clone(&refill_93_calls);
        let refiller: SliceRefiller = Arc::new(move |gid, want, _op| {
            let r92 = Arc::clone(&refill_92_c);
            let r93 = Arc::clone(&refill_93_c);
            async move {
                tokio::time::sleep(Duration::from_millis(25)).await;
                if gid == 92 {
                    let n = r92.fetch_add(1, Ordering::SeqCst) + 1;
                    Ok((format!("slice-92-{n}"), 32768i64, now + 300))
                } else {
                    r93.fetch_add(1, Ordering::SeqCst);
                    if want == 0 {
                        Ok(("exp-sync-93".to_string(), 0i64, now + 600))
                    } else {
                        Err(WalError::GrantSliceExhausted {
                            grant_id: gid,
                            need: want,
                            rem: 0,
                        })
                    }
                }
            }
            .boxed()
        });

        let gate = AdmissionGate::new(
            Some(vk),
            Some(Arc::clone(&wal)),
            Some(refiller),
            32768,
            4096,
        );
        let mut snap = RevocationSnapshot {
            seq: 1,
            issued_at: now - 1,
            valid_until: now + 120,
            revoked_lease_ids: vec![],
            revoked_grant_ids: vec![],
            revoked_api_key_ids: vec![],
            cage_min_epochs: BTreeMap::new(),
            kid: String::new(),
            sig: String::new(),
        };
        sign_revocation_snapshot(&sk, "k1", &mut snap).unwrap();
        gate.update_snapshot_and_grant_limits(snap, None).unwrap();

        let make_tok = |lease_id: &str, gid: i64| {
            let claims = SessionLeaseClaims {
                lease_id: lease_id.into(),
                jti: format!("jti-{lease_id}"),
                user_id: 1,
                api_key_id: 2,
                work_session_id: 3,
                platform: "anthropic".into(),
                account_id: 4,
                cage_id: 5,
                cage_epoch: 1,
                grant_id: gid,
                ingress_node_id: 7,
                landing_node_id: 7,
                service_tag: String::new(),
                route_chain: vec![RouteHop {
                    node_id: 7,
                    node_name: "n7".into(),
                    role: "landing".into(),
                    addr: String::new(),
                    link_class: "direct".into(),
                }],
                cohort_timezone: "UTC".into(),
                cohort_country_code: "US".into(),
                cohort_locale: "en_US.UTF-8".into(),
                rev_seq: 1,
                lease_epoch: 1,
                iat: now - 5,
                exp: now + 300,
            };
            sign_lease(&sk, "k1", &claims).unwrap()
        };

        // 1) Two concurrent 32 KiB debits against empty grant 92 where each refill grants 32 KiB:
        //    both MUST succeed (loser loops and starts refill #2 instead of false exhaustion!).
        let a1 = Arc::new(gate.admit(&make_tok("l-92-a", 92), 7).await.unwrap());
        let a2 = Arc::new(gate.admit(&make_tok("l-92-b", 92), 7).await.unwrap());
        let (r1, r2) = tokio::join!(
            a1.pre_debit_with_wait(32768, Duration::from_secs(2)),
            a2.pre_debit_with_wait(32768, Duration::from_secs(2))
        );
        r1.expect("first concurrent 32 KiB debit must succeed");
        r2.expect("second concurrent 32 KiB debit must loop for second refill and succeed");
        assert!(refill_92_calls.load(Ordering::SeqCst) >= 2);
        drop(a1);
        drop(a2);

        // 2) Expired grant 93 with 64 KiB locally and 0 unreserved bytes at Central:
        //    0-byte expiry sync unlocks local balance without requesting new bytes!
        let a3 = gate.admit(&make_tok("l-93", 93), 7).await.unwrap();
        a3.pre_debit_with_wait(1024, Duration::from_secs(2))
            .await
            .expect("expiry sync restoring local balance must not fail with exhaustion");
        assert_eq!(refill_93_calls.load(Ordering::SeqCst), 1);
        drop(a3);
    }

    #[tokio::test]
    async fn missing_grant_concurrent_refresh_coalesces_returns_503_on_outage_and_rejects_divergent_equal_tuple() {
        let sk = SigningKey::from_bytes(&[53u8; 32]);
        let vk = sk.verifying_key();
        let now = now_unix();

        let make_snap = |seq: i64, issued_at: i64, valid_until: i64, revoked: Vec<String>| {
            let mut snap = RevocationSnapshot {
                seq,
                issued_at,
                valid_until,
                revoked_lease_ids: revoked,
                revoked_grant_ids: vec![],
                revoked_api_key_ids: vec![],
                cage_min_epochs: BTreeMap::new(),
                kid: String::new(),
                sig: String::new(),
            };
            sign_revocation_snapshot(&sk, "k1", &mut snap).unwrap();
            snap
        };

        let gate = AdmissionGate::new(Some(vk), None, None, 0, 0);
        let mut initial_limits = HashMap::new();
        initial_limits.insert(100, GrantLimits { max_concurrency: 16, max_rpm: 120 });
        gate.update_snapshot_and_grant_limits(
            make_snap(10, now - 5, now + 120, vec![]),
            Some(initial_limits),
        )
        .unwrap();

        // P1 #5: Equal (seq, issued_at, valid_until) tuple with divergent payload MUST be rejected!
        let divergent = make_snap(10, now - 5, now + 120, vec!["lease-divergent".into()]);
        assert!(matches!(
            gate.update_snapshot(divergent),
            Err(AdmissionError::Proto(ProtoError::RevocationSnapshotBehind))
        ));

        let make_tok = |lease_id: &str, gid: i64| {
            let claims = SessionLeaseClaims {
                lease_id: lease_id.into(),
                jti: format!("jti-{lease_id}"),
                user_id: 1,
                api_key_id: 2,
                work_session_id: 3,
                platform: "anthropic".into(),
                account_id: 4,
                cage_id: 5,
                cage_epoch: 1,
                grant_id: gid,
                ingress_node_id: 7,
                landing_node_id: 7,
                service_tag: String::new(),
                route_chain: vec![RouteHop {
                    node_id: 7,
                    node_name: "n7".into(),
                    role: "landing".into(),
                    addr: String::new(),
                    link_class: "direct".into(),
                }],
                cohort_timezone: "UTC".into(),
                cohort_country_code: "US".into(),
                cohort_locale: "en_US.UTF-8".into(),
                rev_seq: 10,
                lease_epoch: 1,
                iat: now - 5,
                exp: now + 300,
            };
            sign_lease(&sk, "k1", &claims).unwrap()
        };

        // P1 #4a: 10 concurrent callers for missing grant 201 when Central is down:
        //         coalesce to 1 refresh and return 503 RevocationSnapshotStale (never 403!).
        let fail_calls = Arc::new(AtomicUsize::new(0));
        let fail_calls_c = Arc::clone(&fail_calls);
        gate.set_snapshot_refresher(Arc::new(move || {
            let fc = Arc::clone(&fail_calls_c);
            async move {
                fc.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(40)).await;
                Err(anyhow::anyhow!("central unavailable"))
            }
            .boxed()
        }));
        let tok_201 = make_tok("l-201", 201);
        let mut hs = Vec::new();
        for _ in 0..10 {
            let g = Arc::clone(&gate);
            let t = tok_201.clone();
            hs.push(tokio::spawn(async move { g.admit(&t, 7).await }));
        }
        for h in hs {
            let err = match h.await.unwrap() {
                Ok(_) => panic!("must fail during central outage"),
                Err(e) => e,
            };
            assert_eq!(err.http_status_and_code(), (503, "revocation_snapshot_stale"));
        }
        assert_eq!(fail_calls.load(Ordering::SeqCst), 1);

        // P1 #4b: 10 concurrent callers for missing grant 202 when refresh succeeds:
        //         all share 1 refresh and ALL 10 succeed (zero false 403 from premature cooldown!).
        let ok_calls = Arc::new(AtomicUsize::new(0));
        let ok_calls_c = Arc::clone(&ok_calls);
        let sk_c = sk.clone();
        let gate2 = AdmissionGate::new(Some(vk), None, None, 0, 0);
        let mut init2 = HashMap::new();
        init2.insert(100, GrantLimits { max_concurrency: 16, max_rpm: 120 });
        gate2
            .update_snapshot_and_grant_limits(
                make_snap(10, now - 5, now + 120, vec![]),
                Some(init2),
            )
            .unwrap();
        gate2.set_snapshot_refresher(Arc::new(move || {
            let oc = Arc::clone(&ok_calls_c);
            let sk_in = sk_c.clone();
            async move {
                oc.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(40)).await;
                let cur = now_unix();
                let mut snap = RevocationSnapshot {
                    seq: 11,
                    issued_at: cur - 1,
                    valid_until: cur + 120,
                    revoked_lease_ids: vec![],
                    revoked_grant_ids: vec![],
                    revoked_api_key_ids: vec![],
                    cage_min_epochs: BTreeMap::new(),
                    kid: String::new(),
                    sig: String::new(),
                };
                sign_revocation_snapshot(&sk_in, "k1", &mut snap).unwrap();
                let mut lim = HashMap::new();
                lim.insert(100, GrantLimits { max_concurrency: 16, max_rpm: 120 });
                lim.insert(202, GrantLimits { max_concurrency: 16, max_rpm: 120 });
                Ok((snap, Some(lim)))
            }
            .boxed()
        }));
        let tok_202 = make_tok("l-202", 202);
        let mut hs2 = Vec::new();
        for _ in 0..10 {
            let g = Arc::clone(&gate2);
            let t = tok_202.clone();
            hs2.push(tokio::spawn(async move { g.admit(&t, 7).await }));
        }
        for h in hs2 {
            let admitted = h.await.unwrap().expect("all concurrent callers must succeed");
            drop(admitted);
        }
        assert_eq!(ok_calls.load(Ordering::SeqCst), 1);

        // P1 #4c: Snapshot refresh succeeding with grant_limits=None (omitted/null) MUST NOT record
        //         negative absence cooldown and MUST return 503 RevocationSnapshotStale (never 403!).
        let omitted_calls = Arc::new(AtomicUsize::new(0));
        let omitted_calls_c = Arc::clone(&omitted_calls);
        let sk_c2 = sk.clone();
        let gate3 = AdmissionGate::new(Some(vk), None, None, 0, 0);
        let mut init3 = HashMap::new();
        init3.insert(100, GrantLimits { max_concurrency: 16, max_rpm: 120 });
        gate3
            .update_snapshot_and_grant_limits(
                make_snap(10, now - 5, now + 120, vec![]),
                Some(init3),
            )
            .unwrap();
        gate3.set_snapshot_refresher(Arc::new(move || {
            let oc = Arc::clone(&omitted_calls_c);
            let sk_in = sk_c2.clone();
            async move {
                let n = oc.fetch_add(1, Ordering::SeqCst);
                let cur = now_unix();
                let mut snap = RevocationSnapshot {
                    seq: 11 + n as i64,
                    issued_at: cur - 1,
                    valid_until: cur + 120,
                    revoked_lease_ids: vec![],
                    revoked_grant_ids: vec![],
                    revoked_api_key_ids: vec![],
                    cage_min_epochs: BTreeMap::new(),
                    kid: String::new(),
                    sig: String::new(),
                };
                sign_revocation_snapshot(&sk_in, "k1", &mut snap).unwrap();
                Ok((snap, None))
            }
            .boxed()
        }));
        let tok_203 = make_tok("l-203", 203);
        let err1 = match gate3.admit(&tok_203, 7).await {
            Ok(_) => panic!("omitted grant_limits must fail closed with 503"),
            Err(e) => e,
        };
        assert_eq!(err1.http_status_and_code(), (503, "revocation_snapshot_stale"));
        // Second call immediately retries refresh (no premature negative cooldown recorded!).
        let err2 = match gate3.admit(&tok_203, 7).await {
            Ok(_) => panic!("second omitted grant_limits must also return 503"),
            Err(e) => e,
        };
        assert_eq!(err2.http_status_and_code(), (503, "revocation_snapshot_stale"));
        assert_eq!(omitted_calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn high_contention_twelve_consumers_succeed_and_deadline_expiry_maps_to_503() {
        let dir = tempfile::tempdir().unwrap();
        let wal = Arc::new(GrantWal::open(dir.path().join("grant-12x.wal")).unwrap());
        let sk = SigningKey::from_bytes(&[54u8; 32]);
        let vk = sk.verifying_key();
        let now = now_unix();

        // Each refill grants exactly 32 KiB after 5ms; 12 concurrent consumers (> old 8-round cap)
        // calling pre_debit_up_to_tracked(32768) MUST ALL receive full 32 KiB (zero false partial
        // prefix and zero false 403 exhaustion!).
        let slice_seq = Arc::new(AtomicUsize::new(0));
        let slice_seq_c = Arc::clone(&slice_seq);
        let refiller: SliceRefiller = Arc::new(move |_gid, _want, _op| {
            let n = slice_seq_c.fetch_add(1, Ordering::SeqCst) + 1;
            async move {
                tokio::time::sleep(Duration::from_millis(5)).await;
                Ok((format!("slice-12x-{n}"), 32768i64, now + 300))
            }
            .boxed()
        });

        let gate = AdmissionGate::new(
            Some(vk),
            Some(Arc::clone(&wal)),
            Some(refiller),
            32768,
            4096,
        );
        let mut snap = RevocationSnapshot {
            seq: 1,
            issued_at: now - 1,
            valid_until: now + 120,
            revoked_lease_ids: vec![],
            revoked_grant_ids: vec![],
            revoked_api_key_ids: vec![],
            cage_min_epochs: BTreeMap::new(),
            kid: String::new(),
            sig: String::new(),
        };
        sign_revocation_snapshot(&sk, "k1", &mut snap).unwrap();
        gate.update_snapshot_and_grant_limits(snap, None).unwrap();

        let make_tok = |idx: usize| {
            let claims = SessionLeaseClaims {
                lease_id: format!("lease-12x-{idx}"),
                jti: format!("jti-12x-{idx}"),
                user_id: 1,
                api_key_id: 2,
                work_session_id: 3,
                platform: "anthropic".into(),
                account_id: 4,
                cage_id: 5,
                cage_epoch: 1,
                grant_id: 94,
                ingress_node_id: 7,
                landing_node_id: 7,
                service_tag: String::new(),
                route_chain: vec![RouteHop {
                    node_id: 7,
                    node_name: "n7".into(),
                    role: "landing".into(),
                    addr: String::new(),
                    link_class: "direct".into(),
                }],
                cohort_timezone: "UTC".into(),
                cohort_country_code: "US".into(),
                cohort_locale: "en_US.UTF-8".into(),
                rev_seq: 1,
                lease_epoch: 1,
                iat: now - 5,
                exp: now + 300,
            };
            sign_lease(&sk, "k1", &claims).unwrap()
        };

        let mut tasks = Vec::new();
        for i in 0..12 {
            let admitted = gate.admit(&make_tok(i), 7).await.unwrap();
            tasks.push(tokio::spawn(async move {
                let (funded, did) = admitted
                    .pre_debit_up_to_tracked(32768)
                    .await
                    .expect("all 12 contending consumers must get full 32 KiB");
                admitted.mark_debit_settled(&did);
                funded
            }));
        }
        for t in tasks {
            assert_eq!(t.await.unwrap(), 32768);
        }
        assert!(slice_seq.load(Ordering::SeqCst) >= 12);

        // Zero-budget deadline on empty grant MUST map to 503 unavailable (never false 403!).
        let admitted_dl = gate.admit(&make_tok(99), 7).await.unwrap();
        let err = admitted_dl
            .ensure_grant_capacity_until(Instant::now())
            .await
            .expect_err("expired capacity deadline must return 503");
        assert_eq!(
            err.http_status_and_code(),
            (503, "landing_grant_authority_unavailable")
        );

        // RefillOutcome preserves WalError::Io persistence classification across coalesced refills,
        // AND concurrent refund unlocks a waiting stream before propagating exhaustion!
        let pers = RefillOutcome::from_wal_error(WalError::Io(std::io::Error::other("enospc")));
        let pers_err = AdmissionError::Wal(pers.into_result().unwrap_err());
        assert_eq!(
            pers_err.http_status_and_code(),
            (503, "landing_grant_persistence_unavailable")
        );

        // Refund-during-refill check: fund grant 95 with 5000 bytes (low_watermark=512).
        // Stream A debits 4096 leaving 904 (> 512, so stream A initiates ZERO refill).
        // Stream B then requests 4096, misses local balance (904 < 4096), and ITSELF starts
        // the refill. While stream B is blocked waiting on the refill, stream A refunds 4096
        // (balance -> 5000) and Central returns GrantSliceExhausted -> B rechecks local WAL and succeeds!
        wal.add_slice("slice-95-init", 95, 5000, now + 300).unwrap();
        let refill_calls_95 = Arc::new(AtomicUsize::new(0));
        let refill_calls_95_c = Arc::clone(&refill_calls_95);
        let started_95 = Arc::new(tokio::sync::Notify::new());
        let started_95_c = Arc::clone(&started_95);
        let release_95 = Arc::new(tokio::sync::Notify::new());
        let release_95_c = Arc::clone(&release_95);
        let refiller_95: SliceRefiller = Arc::new(move |gid, want, _op| {
            let calls = Arc::clone(&refill_calls_95_c);
            let st = Arc::clone(&started_95_c);
            let rel = Arc::clone(&release_95_c);
            async move {
                calls.fetch_add(1, Ordering::SeqCst);
                let rel_fut = rel.notified();
                tokio::pin!(rel_fut);
                rel_fut.as_mut().enable();
                st.notify_one();
                rel_fut.await;
                Err(WalError::GrantSliceExhausted {
                    grant_id: gid,
                    need: want,
                    rem: 0,
                })
            }
            .boxed()
        });
        let gate_95 = AdmissionGate::new(
            Some(vk),
            Some(Arc::clone(&wal)),
            Some(refiller_95),
            32768,
            512,
        );
        let mut snap_95 = RevocationSnapshot {
            seq: 1,
            issued_at: now - 1,
            valid_until: now + 120,
            revoked_lease_ids: vec![],
            revoked_grant_ids: vec![],
            revoked_api_key_ids: vec![],
            cage_min_epochs: BTreeMap::new(),
            kid: String::new(),
            sig: String::new(),
        };
        sign_revocation_snapshot(&sk, "k1", &mut snap_95).unwrap();
        gate_95.update_snapshot_and_grant_limits(snap_95, None).unwrap();
        let make_95_tok = |id: &str| {
            let claims = SessionLeaseClaims {
                lease_id: id.into(),
                jti: format!("jti-{id}"),
                user_id: 1,
                api_key_id: 2,
                work_session_id: 3,
                platform: "anthropic".into(),
                account_id: 4,
                cage_id: 5,
                cage_epoch: 1,
                grant_id: 95,
                ingress_node_id: 7,
                landing_node_id: 7,
                service_tag: String::new(),
                route_chain: vec![RouteHop {
                    node_id: 7,
                    node_name: "n7".into(),
                    role: "landing".into(),
                    addr: String::new(),
                    link_class: "direct".into(),
                }],
                cohort_timezone: "UTC".into(),
                cohort_country_code: "US".into(),
                cohort_locale: "en_US.UTF-8".into(),
                rev_seq: 1,
                lease_epoch: 1,
                iat: now - 5,
                exp: now + 300,
            };
            sign_lease(&sk, "k1", &claims).unwrap()
        };
        let sa = gate_95.admit(&make_95_tok("l-95-a"), 7).await.unwrap();
        let sb = gate_95.admit(&make_95_tok("l-95-b"), 7).await.unwrap();
        let (got_a, debit_a) = sa.pre_debit_up_to_tracked(4096).await.unwrap();
        assert_eq!(got_a, 4096);
        assert_eq!(wal.remaining(95), 904);
        assert_eq!(
            refill_calls_95.load(Ordering::SeqCst),
            0,
            "stream A debit above low_watermark must not start refill before stream B waits"
        );
        let h_b = tokio::spawn(async move { sb.pre_debit_with_wait(4096, Duration::from_secs(2)).await });
        tokio::time::timeout(Duration::from_secs(2), started_95.notified())
            .await
            .expect("stream B must initiate and block on refill");
        assert_eq!(refill_calls_95.load(Ordering::SeqCst), 1);
        sa.refund_confirmed_unsent(&debit_a, 4096);
        release_95.notify_one();
        h_b.await
            .unwrap()
            .expect("concurrent refund must unlock waiter instead of propagating false exhaustion");
        assert_eq!(wal.remaining(95), 904);
    }
}
