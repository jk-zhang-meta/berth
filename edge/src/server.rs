use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use futures_util::Stream;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::service::Service;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use rand::{Rng as _, RngCore};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, mpsc, watch};
use tracing::{error, info, warn};

use crate::admission::{AdmissionError, AdmissionGate, AdmittedStream};
use crate::cage::{
    LandingCageExecutor, TlsProfile, resolve_oauth_timeout,
    rewrite_url_for_credential_base_with_mode,
};
use crate::central::{
    CentralClient, CredentialError, HeartbeatResult, OAuthCompletionOutcome, PermitError,
    UpstreamCredentialDto,
};
use crate::config::{
    Config, ROLE_COMPAT, ROLE_INGRESS_RELAY, ROLE_LANDING, normalize_listen_addr,
    parse_ed25519_public_key,
};
use crate::fabric::{
    EARLY_UPSTREAM_DROP_WINDOW, EarlyDropFeedback, FabricBridge, FabricRouteInstance, FabricStream,
    FabricStreamLease, FabricTransportIntent, dial_stream_with_intent_tracked,
    make_intent_route_id, scope_for_link_class, tune_tcp_stream,
};
use fabric_proto::{
    LinkDirection, RegisterTrunkServiceRequest, TrunkLocalTarget, TrunkProtectionMode,
};
use crate::identity::{
    AntigravityBridgeMode, AntigravitySseUnwrapper, WsFrameContext,
    is_blocked_upstream_response_header, normalize_ws_client_frame,
    prepare_landing_http_request, prepare_landing_ws_session,
    transform_v1internal_models_response, unwrap_v1internal_unary_response,
};
use crate::proto::{
    DEFAULT_MAX_WS_FRAME_BYTES, HEADER_ACCOUNT_ID, HEADER_CAGE_COHORT,
    HEADER_CONNECT_TARGET, HEADER_HOP_INDEX, HEADER_LANDING_NODE, HEADER_LEASE,
    HEADER_PROBE_TOKEN, HEADER_ROUTE, HEADER_UPSTREAM_METHOD, HEADER_UPSTREAM_URL,
    PROBE_TARGET_GSTATIC_204, RouteHop, SessionLeaseClaims, TUNNEL_CONNECT_PATH,
    TUNNEL_EXECUTE_PATH, TUNNEL_PROBE_204_PATH, TUNNEL_PROBE_PING_PATH, TUNNEL_WS_BRIDGE_PATH,
    UsageReceipt, WS_CLOSE_CAGE_REBIND, WS_OP_CLOSE, compute_websocket_accept,
    decode_route_header, encode_route_header, encode_ws_h2_frame, now_unix, read_rfc6455_frame,
    verify_lease, verify_probe_token, write_rfc6455_close, write_rfc6455_frame,
};
use crate::prober::PeerProber;
use crate::reverse_tunnel::{
    EdgeBody, EdgeBodyError, ReverseTunnelClient, ReverseTunnelHub, derive_allowed_hub_node_ids,
};
use crate::ssrf::CompatSsrfGuard;
use crate::usage_extract::{
    ExtractedUsage, UsageStreamSniffer, decompress_bounded, extract_request_meta,
};
use crate::wal::OutboxWal;

struct MpscFrameStream {
    rx: mpsc::Receiver<Result<Frame<Bytes>, EdgeBodyError>>,
    terminal_err: Option<Arc<Mutex<Option<EdgeBodyError>>>>,
}

impl Stream for MpscFrameStream {
    type Item = Result<Frame<Bytes>, EdgeBodyError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(item)) => Poll::Ready(Some(item)),
            Poll::Ready(None) => {
                if let Some(ref slot) = self.terminal_err
                    && let Some(err) = slot.lock().unwrap_or_else(|e| e.into_inner()).take()
                {
                    return Poll::Ready(Some(Err(err)));
                }
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

fn channel_body(rx: mpsc::Receiver<Result<Frame<Bytes>, EdgeBodyError>>) -> EdgeBody {
    StreamBody::new(MpscFrameStream {
        rx,
        terminal_err: None,
    })
    .boxed()
}

fn channel_body_with_error_slot(
    rx: mpsc::Receiver<Result<Frame<Bytes>, EdgeBodyError>>,
    terminal_err: Arc<Mutex<Option<EdgeBodyError>>>,
) -> EdgeBody {
    StreamBody::new(MpscFrameStream {
        rx,
        terminal_err: Some(terminal_err),
    })
    .boxed()
}

fn set_terminal_body_error(slot: &Arc<Mutex<Option<EdgeBodyError>>>, err: EdgeBodyError) {
    let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
    if guard.is_none() {
        *guard = Some(err);
    }
}

fn stream_io_body_error(kind: std::io::ErrorKind, msg: impl Into<String>) -> EdgeBodyError {
    Box::new(std::io::Error::new(kind, msg.into()))
}

fn incoming_to_edge_body(body: Incoming) -> EdgeBody {
    body.map_err(|e| Box::new(e) as EdgeBodyError).boxed()
}

fn stream_timeout_body_error(msg: &'static str) -> EdgeBodyError {
    Box::new(std::io::Error::new(std::io::ErrorKind::TimedOut, msg))
}

fn full_body(bytes: impl Into<Bytes>) -> EdgeBody {
    Full::new(bytes.into())
        .map_err(|never| match never {})
        .boxed()
}

fn text_response(status: u16, msg: impl Into<String>) -> Response<EdgeBody> {
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(full_body(msg.into()))
        .unwrap()
}

fn json_response(status: u16, val: &serde_json::Value) -> Response<EdgeBody> {
    let raw = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(full_body(raw))
        .unwrap()
}

fn admission_error_response(err: &AdmissionError) -> Response<EdgeBody> {
    let (status, code) = err.http_status_and_code();
    let public_message = match err {
        AdmissionError::Wal(crate::wal::WalError::GrantAuthorityUnavailable(_)) => {
            warn!("landing grant authority unavailable: {err}");
            "landing grant authority temporarily unavailable".to_string()
        }
        AdmissionError::Wal(crate::wal::WalError::Io(_)) => {
            warn!("landing grant WAL I/O failure: {err}");
            "landing grant persistence temporarily unavailable".to_string()
        }
        _ => err.to_string(),
    };
    let mut resp = json_response(
        status,
        &serde_json::json!({
            "error": {
                "code": code,
                "message": public_message,
            }
        }),
    );
    if status == 429 {
        // Mark local grant concurrency/RPM limits so ingress NEVER triggers cross-account
        // provider failover on local throttling.
        resp.headers_mut()
            .insert(HEADER_LOCAL_LIMIT, HeaderValue::from_static("true"));
    }
    resp
}

const HEADER_LOCAL_LIMIT: &str = "x-berth-local-limit";
const HEADER_WS_SUBPROTOCOL: &str = "x-berth-ws-subprotocol";
const ACCOUNT_WAIT_QUEUE_MAX: usize = 2;
const ACCOUNT_WAIT_MAX: Duration = Duration::from_secs(10);
const ACCOUNT_WAIT_POLL: Duration = Duration::from_millis(250);

struct AccountWaitQueue {
    /// Bounds queued waiters per account_id (at most ACCOUNT_WAIT_QUEUE_MAX).
    wait_slots: Arc<Semaphore>,
    /// Serializes FIFO wake/retry polling order among queued waiters.
    fifo_turn: Arc<tokio::sync::Mutex<()>>,
}

impl AccountWaitQueue {
    fn new() -> Self {
        Self {
            wait_slots: Arc::new(Semaphore::new(ACCOUNT_WAIT_QUEUE_MAX)),
            fifo_turn: Arc::new(tokio::sync::Mutex::new(())),
        }
    }
}

struct ActiveAccountPermit {
    central: Arc<CentralClient>,
    account_id: i64,
    parent_account_id: i64,
    operation_id: String,
    policy_version: i64,
    stop_tx: watch::Sender<bool>,
    lost_rx: watch::Receiver<bool>,
    released: Arc<std::sync::atomic::AtomicBool>,
}

impl ActiveAccountPermit {
    #[allow(clippy::too_many_arguments)]
    fn start(
        central: Arc<CentralClient>,
        lease_id: String,
        account_id: i64,
        parent_account_id: i64,
        operation_id: String,
        ttl_seconds: u64,
        policy_version: i64,
        acquired_at: tokio::time::Instant,
    ) -> Self {
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let (lost_tx, lost_rx) = watch::channel(false);
        let ttl = ttl_seconds.max(15);
        let refresh_interval = Duration::from_secs((ttl / 3).max(5));
        // Subtract 2s to dominate Redis whole-second timestamp floor truncation + RPC latency.
        let safe_ttl = Duration::from_secs(ttl.saturating_sub(2).max(1));
        let released = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let released_bg = Arc::clone(&released);
        let c_bg = Arc::clone(&central);
        let op_bg = operation_id.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(refresh_interval);
            ticker.tick().await; // skip immediate tick
            let mut deadline = acquired_at + safe_ttl;
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            return;
                        }
                    }
                    // Independent ownership deadline timer fences hung refresh RPCs BEFORE Redis TTL expires!
                    _ = tokio::time::sleep_until(deadline) => {
                        if !released_bg.load(Ordering::SeqCst) {
                            warn!("berth-edge account permit TTL deadline reached without refresh confirmation account={account_id} op={op_bg}");
                            let _ = lost_tx.send(true);
                        }
                        return;
                    }
                    _ = ticker.tick() => {
                        if released_bg.load(Ordering::SeqCst) {
                            return;
                        }
                        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                        if remaining.is_zero() {
                            if !released_bg.load(Ordering::SeqCst) {
                                let _ = lost_tx.send(true);
                            }
                            return;
                        }
                        let refresh_started = tokio::time::Instant::now();
                        match tokio::time::timeout(
                            remaining,
                            c_bg.refresh_account_permit(&lease_id, account_id, parent_account_id, &op_bg),
                        ).await {
                            Ok(Ok(true)) => {
                                if released_bg.load(Ordering::SeqCst) {
                                    return;
                                }
                                deadline = refresh_started + safe_ttl;
                            }
                            Ok(Ok(false)) => {
                                if !released_bg.load(Ordering::SeqCst) {
                                    let _ = lost_tx.send(true);
                                }
                                return;
                            }
                            Ok(Err(e)) => {
                                if released_bg.load(Ordering::SeqCst) {
                                    return;
                                }
                                warn!("berth-edge account permit refresh failed account={account_id} op={op_bg}: {e}");
                                if tokio::time::Instant::now() >= deadline {
                                    let _ = lost_tx.send(true);
                                    return;
                                }
                            }
                            Err(_) => {
                                if !released_bg.load(Ordering::SeqCst) {
                                    warn!("berth-edge account permit refresh timed out at TTL deadline account={account_id} op={op_bg}");
                                    let _ = lost_tx.send(true);
                                }
                                return;
                            }
                        }
                    }
                }
            }
        });
        Self {
            central,
            account_id,
            parent_account_id,
            operation_id,
            policy_version,
            stop_tx,
            lost_rx,
            released,
        }
    }

    fn policy_version(&self) -> i64 {
        self.policy_version
    }

    fn lost_receiver(&self) -> watch::Receiver<bool> {
        self.lost_rx.clone()
    }

    fn release_now(&self) {
        if self.released.swap(true, Ordering::SeqCst) {
            return;
        }
        let _ = self.stop_tx.send(true);
        let c = Arc::clone(&self.central);
        let account_id = self.account_id;
        let parent_account_id = self.parent_account_id;
        let op = self.operation_id.clone();
        tokio::spawn(async move {
            for attempt in 0..3 {
                if c.release_account_permit(account_id, parent_account_id, &op)
                    .await
                    .is_ok()
                {
                    return;
                }
                if attempt < 2 {
                    tokio::time::sleep(Duration::from_millis(300 * (attempt as u64 + 1))).await;
                }
            }
            warn!("berth-edge failed releasing account permit account={account_id} op={op} after retries");
        });
    }
}

impl Drop for ActiveAccountPermit {
    fn drop(&mut self) {
        self.release_now();
    }
}

/// Waits until permit ownership is lost (`true`) or the permit is released normally (`false`).
/// Returning `false` on watch-channel close prevents detached Tokio watcher tasks from leaking.
async fn wait_permit_lost_status(rx: &mut watch::Receiver<bool>) -> bool {
    if *rx.borrow() {
        return true;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return true;
        }
    }
    false
}

/// For `tokio::select!` arms scoped to a stream/session: resolves ONLY when permit loss is signaled.
async fn wait_permit_lost(rx: &mut watch::Receiver<bool>) {
    if wait_permit_lost_status(rx).await {
        return;
    }
    std::future::pending::<()>().await;
}

/// For `tokio::select!` arms scoped to a WebSocket session: resolves ONLY when the tagged turn
/// generation matches `turn_gen`, preventing an old turn's detached watcher from terminating a
/// successor turn.
async fn wait_permit_lost_gen(
    rx: &mut watch::Receiver<u64>,
    turn_gen: &std::sync::atomic::AtomicU64,
) {
    let cur = *rx.borrow();
    if cur != 0 && cur == turn_gen.load(Ordering::Acquire) {
        return;
    }
    while rx.changed().await.is_ok() {
        let v = *rx.borrow();
        if v != 0 && v == turn_gen.load(Ordering::Acquire) {
            return;
        }
    }
    std::future::pending::<()>().await;
}

fn account_concurrency_limited_response(max: usize, current: usize) -> Response<EdgeBody> {
    let raw = serde_json::to_vec(&serde_json::json!({
        "error": {
            "code": "account_concurrency_limited",
            "message": format!("account concurrency limit reached ({current}/{max}); retry shortly"),
        }
    }))
    .unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(StatusCode::TOO_MANY_REQUESTS)
        .header(http::header::CONTENT_TYPE, "application/json")
        .header(http::header::RETRY_AFTER, "1")
        .header(HEADER_LOCAL_LIMIT, "account_concurrency")
        .body(full_body(raw))
        .unwrap()
}

fn ws_client_frame_starts_turn(payload: &[u8]) -> bool {
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(payload) else {
        return false;
    };
    matches!(
        v.get("type").and_then(|t| t.as_str()),
        Some("response.create")
    )
}

#[derive(Default)]
struct WsTurnState {
    response_started: bool,
    active_response_id: Option<String>,
}

fn extract_ws_event_response_id(v: &serde_json::Value) -> Option<String> {
    v.get("response")
        .and_then(|r| r.get("id"))
        .and_then(|s| s.as_str())
        .or_else(|| v.get("response_id").and_then(|s| s.as_str()))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

/// Correlates upstream WebSocket events with the active turn's `response.id` so an unrelated
/// terminal or non-terminal error event cannot prematurely release the active account permit.
fn ws_server_observe_event(payload: &[u8], st: &mut WsTurnState) -> bool {
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(payload) else {
        return false;
    };
    let evt_type = v.get("type").and_then(|t| t.as_str());
    let evt_resp_id = extract_ws_event_response_id(&v);
    match evt_type {
        Some("response.created" | "response.in_progress") => {
            st.response_started = true;
            if st.active_response_id.is_none() {
                st.active_response_id = evt_resp_id;
            }
            false
        }
        Some(
            "response.completed"
            | "response.done"
            | "response.failed"
            | "response.incomplete"
            | "response.cancelled"
            | "response.canceled",
        ) => {
            if let Some(ref active) = st.active_response_id
                && evt_resp_id.as_deref() != Some(active.as_str())
            {
                return false;
            }
            st.response_started = false;
            st.active_response_id = None;
            true
        }
        // A generic `error` ends the turn only before `response.created` (immediate request rejection)
        // AND only if it matches any already-tracked active response_id.
        Some("error") => {
            if st.response_started {
                return false;
            }
            if let Some(ref active) = st.active_response_id
                && evt_resp_id.as_deref() != Some(active.as_str())
            {
                return false;
            }
            st.active_response_id = None;
            true
        }
        _ => false,
    }
}

#[derive(Clone)]
struct CachedCred {
    cred: UpstreamCredentialDto,
    expires_at: Instant,
}

const MAX_H2C_POOL_ENTRIES: usize = 512;

/// Mode-isolated connection pool key for inter-node HTTP/2 cleartext (H2C) transit hops.
///
/// Includes the exact [`FabricTransportIntent`] (protection mode + peer node ID + service tag)
/// alongside the logical `dial_addr` so an HTTP/2 pool can NEVER reuse a cleartext `ExistingRoute`
/// connection when a hop requires `TrunkAuthenticatedTls`, nor can a fallback cleartext connection
/// pollute a `TrunkAuthenticatedTls` pool bucket.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct H2cPoolKey {
    pub(crate) dial_addr: String,
    pub(crate) intent: FabricTransportIntent,
}

struct PooledH2cEntry {
    sender: hyper::client::conn::http2::SendRequest<EdgeBody>,
    generation: u64,
    last_used: Instant,
}

/// Thin zero-copy TCP stream wrapper that observes immediate post-connect upstream EOFs
/// (`< 2s` lifetime with zero bytes ever received from upstream) on `fabricd`-backed loopback
/// sockets and feeds them back into [`FabricBridge`] strictly scoped to this socket's exact
/// [`FabricRouteInstance`] — with zero cross-request shared mutable state.
struct FabricTrackedStream {
    inner: FabricStream,
    fabric: Option<Arc<FabricBridge>>,
    fabric_route: Option<FabricRouteInstance>,
    _stream_lease: Option<FabricStreamLease>,
    connected_at: Instant,
    received_any_bytes: bool,
    reported_early_drop: bool,
    /// Optional request-local observer flag used exclusively by single-request idempotent probes
    /// (`handle_probe_204`), never shared across requests.
    request_local_received_flag: Option<Arc<AtomicBool>>,
}

impl FabricTrackedStream {
    fn new(
        inner: FabricStream,
        fabric: Option<Arc<FabricBridge>>,
        fabric_route: Option<FabricRouteInstance>,
        stream_lease: Option<FabricStreamLease>,
        connected_at: Instant,
    ) -> Self {
        Self {
            inner,
            fabric,
            fabric_route,
            _stream_lease: stream_lease,
            connected_at,
            received_any_bytes: false,
            reported_early_drop: false,
            request_local_received_flag: None,
        }
    }

    fn new_probe_observer(
        inner: FabricStream,
        stream_lease: Option<FabricStreamLease>,
        connected_at: Instant,
        received_flag: Arc<AtomicBool>,
    ) -> Self {
        Self {
            inner,
            fabric: None,
            fabric_route: None,
            _stream_lease: stream_lease,
            connected_at,
            received_any_bytes: false,
            reported_early_drop: false,
            request_local_received_flag: Some(received_flag),
        }
    }

    fn maybe_report_early_drop(&mut self) {
        if self.received_any_bytes
            || self.reported_early_drop
            || self.connected_at.elapsed() >= EARLY_UPSTREAM_DROP_WINDOW
        {
            return;
        }
        let Some(instance) = self.fabric_route.clone() else {
            return;
        };
        self.reported_early_drop = true;
        if let Some(fb) = self.fabric.clone() {
            tokio::spawn(async move {
                let _ = fb.report_early_upstream_drop(&instance).await;
            });
        }
    }
}

impl tokio::io::AsyncRead for FabricTrackedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => {
                if buf.filled().len() > before {
                    self.received_any_bytes = true;
                    if let Some(ref flag) = self.request_local_received_flag {
                        flag.store(true, Ordering::Release);
                    }
                } else {
                    self.maybe_report_early_drop();
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => {
                self.maybe_report_early_drop();
                Poll::Ready(Err(e))
            }
        }
    }
}

impl tokio::io::AsyncWrite for FabricTrackedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Ready(Err(e)) => {
                self.maybe_report_early_drop();
                Poll::Ready(Err(e))
            }
            other => other,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Ready(Err(e)) => {
                self.maybe_report_early_drop();
                Poll::Ready(Err(e))
            }
            other => other,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        match Pin::new(&mut self.inner).poll_write_vectored(cx, bufs) {
            Poll::Ready(Err(e)) => {
                self.maybe_report_early_drop();
                Poll::Ready(Err(e))
            }
            other => other,
        }
    }
}

fn uri_to_dial_addr(uri: &Uri) -> std::io::Result<String> {
    let host = uri.host().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("missing host in transit URI `{uri}`"),
        )
    })?;
    let port = match uri.port_u16() {
        Some(p) => p,
        None => match uri.scheme_str() {
            Some("https") => 443,
            _ => 80,
        },
    };
    if host.contains(':') && !host.starts_with('[') {
        Ok(format!("[{host}]:{port}"))
    } else {
        Ok(format!("{host}:{port}"))
    }
}

fn strict_loopback_target_for_listener(bound_addr: SocketAddr) -> Option<SocketAddr> {
    if bound_addr.port() == 0 {
        return None;
    }
    if bound_addr.ip().is_loopback() {
        Some(bound_addr)
    } else if bound_addr.ip().is_unspecified() {
        let ip = if bound_addr.is_ipv4() {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        };
        Some(SocketAddr::new(ip, bound_addr.port()))
    } else {
        None
    }
}

type CredFetchOutcome = Result<Option<UpstreamCredentialDto>, CredentialError>;

#[derive(Clone)]
#[allow(clippy::large_enum_variant)]
enum CredFlightMsg {
    Result(CredFetchOutcome),
    Superseded,
}

struct InflightCredFlight {
    flight_id: u64,
    tx: watch::Sender<Option<CredFlightMsg>>,
    rx: watch::Receiver<Option<CredFlightMsg>>,
}

#[derive(Default)]
struct CredCacheState {
    entries: HashMap<String, CachedCred>,
    next_flight_id: u64,
    inflight: HashMap<String, InflightCredFlight>,
}

fn compute_credential_cache_base_ttl(
    expires_at_unix: i64,
    now_secs: i64,
) -> Result<Duration, CredentialError> {
    if expires_at_unix > 0 {
        let rem = expires_at_unix - now_secs;
        if rem <= 15 {
            // Fail closed on expired or near-expiry (<= 15s) envelopes without
            // any negative signed-to-unsigned conversion or caching.
            return Err(CredentialError::Unavailable(
                "upstream credential envelope expired or near expiry".into(),
            ));
        }
        // Derive soft TTL with refresh headroom so Central's 120s credential
        // envelopes revalidate around 50-55s while ~65s hard validity remains
        // (making bounded SWR reachable during transient Central outages!).
        let soft_secs = if rem > 45 {
            ((rem / 2) as u64).clamp(30, 55)
        } else {
            ((rem - 15) as u64).max(1)
        };
        Ok(Duration::from_secs(soft_secs))
    } else {
        Ok(Duration::from_secs(55))
    }
}

fn apply_credential_ttl_jitter(base: Duration, jitter_secs: u64) -> Duration {
    if base > Duration::from_secs(30) {
        base.saturating_sub(Duration::from_secs(jitter_secs.min(5)))
    } else {
        base
    }
}

fn compute_credential_cache_ttl(
    expires_at_unix: i64,
    now_secs: i64,
) -> Result<Duration, CredentialError> {
    let base = compute_credential_cache_base_ttl(expires_at_unix, now_secs)?;
    let jitter_secs = rand::thread_rng().gen_range(0..=5u64);
    Ok(apply_credential_ttl_jitter(base, jitter_secs))
}

pub struct EdgeServer {
    cfg: Config,
    central: Option<Arc<CentralClient>>,
    gate: Arc<AdmissionGate>,
    outbox: Option<Arc<OutboxWal>>,
    rev_hub: Option<Arc<ReverseTunnelHub>>,
    upstream: Arc<LandingCageExecutor>,
    ssrf_guard: Arc<CompatSsrfGuard>,
    fabric: Option<Arc<FabricBridge>>,
    h2c_pools: Arc<tokio::sync::Mutex<HashMap<H2cPoolKey, PooledH2cEntry>>>,
    h2c_pool_gen: AtomicU64,
    roles: RwLock<Vec<String>>,
    cred_state: Arc<Mutex<CredCacheState>>,
    account_queues: Mutex<HashMap<i64, Arc<AccountWaitQueue>>>,
    conn_sem: Arc<Semaphore>,
    oauth_sem: Arc<Semaphore>,
    oauth_delivery_sem: Arc<Semaphore>,
    oauth_inflight: Mutex<HashSet<String>>,
    probe_sem: Arc<Semaphore>,
    probe_jti_uses: Mutex<HashMap<String, (u8, Instant)>>,
    probe_http: reqwest::Client,
    outbox_write_failures: AtomicI64,
}

impl EdgeServer {
    pub fn new(
        cfg: Config,
        central: Option<Arc<CentralClient>>,
        gate: Arc<AdmissionGate>,
        outbox: Option<Arc<OutboxWal>>,
        rev_hub: Option<Arc<ReverseTunnelHub>>,
        upstream: Arc<LandingCageExecutor>,
        ssrf_guard: Arc<CompatSsrfGuard>,
    ) -> Arc<Self> {
        Self::new_with_fabric(cfg, central, gate, outbox, rev_hub, upstream, ssrf_guard, None)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_fabric(
        cfg: Config,
        central: Option<Arc<CentralClient>>,
        gate: Arc<AdmissionGate>,
        outbox: Option<Arc<OutboxWal>>,
        rev_hub: Option<Arc<ReverseTunnelHub>>,
        upstream: Arc<LandingCageExecutor>,
        ssrf_guard: Arc<CompatSsrfGuard>,
        fabric: Option<Arc<FabricBridge>>,
    ) -> Arc<Self> {
        let initial_roles = cfg.roles.clone();
        let conn_limit = (cfg.max_concurrent_streams as usize).saturating_mul(4).max(256);
        let probe_http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(4))
            .timeout(Duration::from_secs(6))
            .pool_max_idle_per_host(0)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Arc::new(Self {
            cfg,
            central,
            gate,
            outbox,
            rev_hub,
            upstream,
            ssrf_guard,
            fabric,
            h2c_pools: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            h2c_pool_gen: AtomicU64::new(1),
            roles: RwLock::new(initial_roles),
            cred_state: Arc::new(Mutex::new(CredCacheState::default())),
            account_queues: Mutex::new(HashMap::new()),
            conn_sem: Arc::new(Semaphore::new(conn_limit)),
            oauth_sem: Arc::new(Semaphore::new(8)),
            oauth_delivery_sem: Arc::new(Semaphore::new(64)),
            oauth_inflight: Mutex::new(HashSet::new()),
            probe_sem: Arc::new(Semaphore::new(16)),
            probe_jti_uses: Mutex::new(HashMap::new()),
            probe_http,
            outbox_write_failures: AtomicI64::new(0),
        })
    }

    pub fn outbox_write_failures(&self) -> i64 {
        self.outbox_write_failures.load(Ordering::Relaxed)
    }

    fn check_landing_outbox(&self) -> Result<(), Response<EdgeBody>> {
        if self.outbox.as_ref().is_some_and(|o| o.is_degraded()) {
            return Err(text_response(
                503,
                "durable usage outbox unavailable; failing closed",
            ));
        }
        Ok(())
    }

    pub fn gate(&self) -> &Arc<AdmissionGate> {
        &self.gate
    }

    pub fn has_role(&self, role: &str) -> bool {
        self.roles
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|r| r == role)
    }

    pub fn roles(&self) -> Vec<String> {
        self.roles.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Replaces the active runtime role list with an authoritative Central snapshot.
    /// An empty `next` vector explicitly clears all obsolete roles (e.g., retired `transit`).
    pub fn apply_runtime_roles(&self, next: Vec<String>) -> bool {
        let mut cleaned = Vec::with_capacity(next.len());
        for r in next {
            let trimmed = r.trim();
            if !trimmed.is_empty() && !cleaned.iter().any(|x| x == trimmed) {
                cleaned.push(trimmed.to_string());
            }
        }
        let mut guard = self.roles.write().unwrap_or_else(|e| e.into_inner());
        if *guard != cleaned {
            *guard = cleaned;
            true
        } else {
            false
        }
    }

    pub fn service(self: &Arc<Self>) -> EdgeHttpService {
        EdgeHttpService {
            server: Arc::clone(self),
        }
    }

    pub async fn listen_and_serve(
        self: Arc<Self>,
        listen_addr: &str,
        shutdown: watch::Receiver<bool>,
    ) -> anyhow::Result<()> {
        let bind_addr = normalize_listen_addr(listen_addr);
        let listener = TcpListener::bind(&bind_addr).await?;
        self.serve_listener(listener, shutdown).await
    }

    async fn register_trunk_h2c_service_for_listener(&self, bound_addr: SocketAddr) {
        let Some(fb) = self.fabric.as_deref() else {
            return;
        };
        if !fb.trunk_enabled() {
            return;
        }
        let Some(loopback_target) = strict_loopback_target_for_listener(bound_addr) else {
            warn!(
                %bound_addr,
                "berth-edge H2C listener is not loopback/unspecified; skipping fabricd trunk loopback service registration"
            );
            return;
        };
        let req = RegisterTrunkServiceRequest {
            business_id: fb.business_id().to_owned(),
            tenant_id: String::new(),
            service_tag: fb.trunk_h2c_service_tag().to_owned(),
            local_target: TrunkLocalTarget::LoopbackTcp {
                addr: loopback_target,
            },
            permitted_modes: vec![TrunkProtectionMode::E2eTls13],
            max_lanes: 1,
            one_shot: false,
            ttl_secs: 60,
            authorization_ref: None,
        };
        // Durably record desired service BEFORE any bounded network wait so initial `fabricd`
        // unavailability or startup timeout never drops `berth.h2c` registration recovery.
        if let Err(e) = fb.record_desired_trunk_service(&req).await {
            warn!(
                %loopback_target,
                error = %e,
                "berth-edge H2C trunk service validation rejected; skipping registration"
            );
            return;
        }
        match tokio::time::timeout(Duration::from_secs(2), fb.register_trunk_service(&req)).await {
            Ok(Ok(resp)) => {
                info!(
                    service_id = %resp.service_id,
                    service_tag = %resp.service_tag,
                    %loopback_target,
                    ttl_secs = resp.ttl_secs,
                    "berth-edge registered H2C e2e_tls13 trunk service with fabricd"
                );
            }
            Ok(Err(e)) => {
                warn!(
                    %loopback_target,
                    error = %e,
                    "berth-edge H2C trunk service registration unavailable; listener continues with direct/legacy routes"
                );
            }
            Err(_) => {
                warn!(
                    %loopback_target,
                    "berth-edge H2C trunk service registration timed out; listener continues with direct/legacy routes"
                );
            }
        }
    }

    pub async fn serve_listener(
        self: Arc<Self>,
        listener: TcpListener,
        mut shutdown: watch::Receiver<bool>,
    ) -> anyhow::Result<()> {
        let bound_addr = listener.local_addr()?;
        info!(
            "berth-edge[{}] data-plane listening on {} roles={:?} (pure Rust HTTP/1.1+h2c)",
            self.cfg.node_name,
            bound_addr,
            self.roles()
        );
        self.register_trunk_h2c_service_for_listener(bound_addr).await;
        let max_streams = self.cfg.max_concurrent_streams;
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() { return Ok(()); }
                }
                res = listener.accept() => {
                    match res {
                        Ok((stream, _peer)) => {
                            let Ok(permit) = Arc::clone(&self.conn_sem).try_acquire_owned() else {
                                warn!("berth-edge[{}] connection intake limit reached; shedding", self.cfg.node_name);
                                drop(stream);
                                continue;
                            };
                            tune_tcp_stream(&stream);
                            let svc = self.service();
                            tokio::spawn(async move {
                                let _permit = permit;
                                let mut builder = AutoServerBuilder::new(TokioExecutor::new());
                                builder.http2().max_concurrent_streams(max_streams);
                                let _ = builder
                                    .serve_connection_with_upgrades(TokioIo::new(stream), svc)
                                    .await;
                            });
                        }
                        Err(e) => {
                            warn!("data-plane accept error: {e}");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
    }

    pub async fn handle_request(self: Arc<Self>, req: Request<Incoming>) -> Response<EdgeBody> {
        let path = req.uri().path().to_string();
        if req.method() == Method::CONNECT {
            return self.handle_ingress_client(req).await;
        }
        match path.as_str() {
            "/healthz" => self.handle_healthz(),
            TUNNEL_PROBE_PING_PATH => self.handle_probe_ping(req.method(), req.headers()),
            TUNNEL_PROBE_204_PATH => self.handle_probe_204(req).await,
            TUNNEL_EXECUTE_PATH => self.handle_tunnel_execute(req).await,
            TUNNEL_WS_BRIDGE_PATH => self.handle_tunnel_ws_bridge(req).await,
            TUNNEL_CONNECT_PATH => self.handle_tunnel_connect(req).await,
            _ => self.handle_ingress_client(req).await,
        }
    }

    fn handle_healthz(&self) -> Response<EdgeBody> {
        json_response(
            200,
            &serde_json::json!({
                "status": "ok",
                "node_id": self.cfg.node_id,
                "node_name": self.cfg.node_name,
                "roles": self.roles(),
                "active_streams": self.gate.active_stream_count(),
                "runtime": "rust",
            }),
        )
    }

    // ---------- Browser & CLI Direct Probe (/edge/v1/probe/ping & /edge/v1/probe/204) ----------

    fn allowed_probe_cors_origin(&self, headers: &HeaderMap) -> Option<String> {
        let origin = header_str(headers, "origin")?;
        let trimmed = origin.trim();
        if trimmed.is_empty() {
            return None;
        }
        if matches!(
            trimmed,
            "https://berth.itachi.fans"
                | "https://www.itachi.fans"
                | "https://www.itachi.fans:844"
        ) {
            return Some(trimmed.to_string());
        }
        if let Some(port) = trimmed
            .strip_prefix("http://localhost:")
            .or_else(|| trimmed.strip_prefix("http://127.0.0.1:"))
            && !port.is_empty()
            && port.len() <= 5
            && port.bytes().all(|b| b.is_ascii_digit())
        {
            return Some(trimmed.to_string());
        }
        if self
            .cfg
            .probe_cors_origins
            .iter()
            .any(|allowed| allowed.trim() == trimmed)
        {
            return Some(trimmed.to_string());
        }
        None
    }

    fn attach_probe_cors_headers(&self, mut resp: Response<EdgeBody>, origin: Option<&str>) -> Response<EdgeBody> {
        let hdrs = resp.headers_mut();
        hdrs.insert("cache-control", HeaderValue::from_static("no-store"));
        hdrs.insert("vary", HeaderValue::from_static("Origin"));
        if let Some(orig) = origin
            && let Ok(val) = HeaderValue::from_str(orig)
        {
            hdrs.insert("access-control-allow-origin", val);
            hdrs.insert(
                "access-control-allow-methods",
                HeaderValue::from_static("GET, POST, OPTIONS"),
            );
            hdrs.insert(
                "access-control-allow-headers",
                HeaderValue::from_static("X-Berth-Probe-Token, Authorization"),
            );
            hdrs.insert("access-control-max-age", HeaderValue::from_static("600"));
        }
        resp
    }

    fn handle_probe_ping(&self, method: &Method, headers: &HeaderMap) -> Response<EdgeBody> {
        let origin = self.allowed_probe_cors_origin(headers);
        if method != Method::GET && method != Method::HEAD && method != Method::OPTIONS {
            return self.attach_probe_cors_headers(
                text_response(405, "method not allowed"),
                origin.as_deref(),
            );
        }
        let resp = Response::builder()
            .status(StatusCode::NO_CONTENT)
            .body(full_body(Bytes::new()))
            .unwrap();
        self.attach_probe_cors_headers(resp, origin.as_deref())
    }

    fn record_probe_jti_use(&self, jti: &str) -> bool {
        const MAX_USES_PER_JTI: u8 = 6;
        const JTI_TTL: Duration = Duration::from_secs(150);
        let now = Instant::now();
        let mut guard = self.probe_jti_uses.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() > 1024 {
            guard.retain(|_, (_, exp)| *exp > now);
        }
        let entry = guard
            .entry(jti.to_string())
            .or_insert((0, now + JTI_TTL));
        if entry.1 <= now {
            *entry = (0, now + JTI_TTL);
        }
        if entry.0 >= MAX_USES_PER_JTI {
            return false;
        }
        entry.0 += 1;
        true
    }

    fn resolve_probe_204_url(&self) -> String {
        if !self.cfg.test_allow_loopback_hosts.is_empty() {
            if !self.cfg.test_probe_204_url.trim().is_empty() {
                return self.cfg.test_probe_204_url.trim().to_string();
            }
            if let Ok(custom) = std::env::var("BERTH_EDGE_TEST_PROBE_204_URL")
                && !custom.trim().is_empty()
            {
                return custom.trim().to_string();
            }
        }
        "https://www.gstatic.com/generate_204".to_string()
    }

    async fn handle_probe_204(self: Arc<Self>, req: Request<Incoming>) -> Response<EdgeBody> {
        let origin = self.allowed_probe_cors_origin(req.headers());
        if req.method() == Method::OPTIONS {
            let resp = Response::builder()
                .status(StatusCode::NO_CONTENT)
                .body(full_body(Bytes::new()))
                .unwrap();
            return self.attach_probe_cors_headers(resp, origin.as_deref());
        }
        if req.method() != Method::GET && req.method() != Method::POST {
            return self.attach_probe_cors_headers(
                json_response(405, &serde_json::json!({ "ok": false, "error": "method not allowed" })),
                origin.as_deref(),
            );
        }

        let Ok(_permit) = Arc::clone(&self.probe_sem).try_acquire_owned() else {
            return self.attach_probe_cors_headers(
                json_response(429, &serde_json::json!({ "ok": false, "error": "probe concurrency limit reached" })),
                origin.as_deref(),
            );
        };

        let probe_token = header_str(req.headers(), HEADER_PROBE_TOKEN)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                header_str(req.headers(), "authorization")
                    .and_then(|s| s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")).map(|v| v.trim().to_string()))
            })
            .unwrap_or_default();
        if probe_token.is_empty() {
            return self.attach_probe_cors_headers(
                json_response(401, &serde_json::json!({ "ok": false, "error": "missing probe token" })),
                origin.as_deref(),
            );
        }

        let Some(pub_key) = self.gate.central_pub_key() else {
            return self.attach_probe_cors_headers(
                json_response(503, &serde_json::json!({ "ok": false, "error": "central verifying key not configured" })),
                origin.as_deref(),
            );
        };

        let claims = match verify_probe_token(pub_key, &probe_token, now_unix()) {
            Ok(c) => c,
            Err(e) => {
                return self.attach_probe_cors_headers(
                    json_response(401, &serde_json::json!({ "ok": false, "error": e.to_string() })),
                    origin.as_deref(),
                );
            }
        };

        let hop_idx: usize = match header_str(req.headers(), HEADER_HOP_INDEX) {
            Some(raw) if !raw.is_empty() => match raw.parse::<usize>() {
                Ok(n) => n,
                Err(_) => {
                    return self.attach_probe_cors_headers(
                        json_response(400, &serde_json::json!({ "ok": false, "error": "invalid X-Berth-Hop-Index" })),
                        origin.as_deref(),
                    );
                }
            },
            _ => 0,
        };

        if hop_idx >= claims.route_chain.len() || claims.route_chain[hop_idx].node_id != self.cfg.node_id {
            return self.attach_probe_cors_headers(
                json_response(403, &serde_json::json!({ "ok": false, "error": "probe route hop mismatch" })),
                origin.as_deref(),
            );
        }

        if !self.record_probe_jti_use(&claims.jti) {
            return self.attach_probe_cors_headers(
                json_response(429, &serde_json::json!({ "ok": false, "error": "probe token usage limit exceeded" })),
                origin.as_deref(),
            );
        }

        let is_landing_hop = hop_idx == claims.route_chain.len() - 1;
        if !is_landing_hop {
            // Retire intermediate transit forwarding: allow ONLY hop 0 -> landing (2-hop) or the
            // tightly-scoped signed 3-hop BRT2 hub handoff (hop 0 -> brt2_hub -> reverse_tunnel landing).
            let brt2_hub_handoff = is_signed_brt2_hub_handoff(&claims.route_chain, hop_idx);
            let allowed_probe_hop = (hop_idx == 0
                && (claims.route_chain.len() == 2 || brt2_hub_handoff))
                || (hop_idx == 1 && brt2_hub_handoff);
            if !allowed_probe_hop {
                return self.attach_probe_cors_headers(
                    json_response(
                        410,
                        &serde_json::json!({
                            "ok": false,
                            "code": "transit_forwarding_retired",
                            "error": "intermediate Berth transit forwarding is retired; ingress must probe landing directly via HarborFabric"
                        }),
                    ),
                    origin.as_deref(),
                );
            }
            let next_idx = hop_idx + 1;
            let next_hop = &claims.route_chain[next_idx];
            if hop_idx == 1 && next_hop.link_class != "reverse_tunnel" {
                return self.attach_probe_cors_headers(
                    json_response(
                        410,
                        &serde_json::json!({
                            "ok": false,
                            "code": "transit_forwarding_retired",
                            "error": "brt2 hub handoff probe hop 1 may only dispatch to local reverse_tunnel landing"
                        }),
                    ),
                    origin.as_deref(),
                );
            }
            let service_tag_override = (!claims.service_tag.trim().is_empty())
                .then_some(claims.service_tag.as_str());
            let req_uri_str = if next_hop.link_class == "reverse_tunnel" {
                format!("http://node-{}.edge.internal{TUNNEL_PROBE_204_PATH}", next_hop.node_id)
            } else {
                format!("http://{}{TUNNEL_PROBE_204_PATH}", next_hop.addr)
            };
            let uri: Uri = match req_uri_str.parse() {
                Ok(u) => u,
                Err(e) => {
                    return self.attach_probe_cors_headers(
                        json_response(502, &serde_json::json!({ "ok": false, "error": format!("invalid next hop uri: {e}") })),
                        origin.as_deref(),
                    );
                }
            };
            let build_probe_req = || {
                Request::builder()
                    .method(Method::POST)
                    .uri(uri.clone())
                    .header(HEADER_PROBE_TOKEN, &probe_token)
                    .header(HEADER_HOP_INDEX, next_idx.to_string())
                    .body(full_body(Bytes::new()))
            };
            let fwd_req = match build_probe_req() {
                Ok(r) => r,
                Err(e) => {
                    return self.attach_probe_cors_headers(
                        json_response(500, &serde_json::json!({ "ok": false, "error": format!("build forward probe request: {e}") })),
                        origin.as_deref(),
                    );
                }
            };

            let t_start = Instant::now();
            let fwd_res = tokio::time::timeout(Duration::from_secs(10), async {
                if hop_idx == 1 || next_hop.link_class == "reverse_tunnel" {
                    let hub = self
                        .rev_hub
                        .as_ref()
                        .ok_or_else(|| anyhow::anyhow!("reverse tunnel hub unavailable"))?;
                    hub.round_trip(next_hop.node_id, fwd_req)
                        .await
                        .map_err(|e| anyhow::anyhow!("{e}"))
                } else {
                    // Strictly idempotent latency probe using the exact same Fabric RouteIntent as
                    // production traffic (`service_tag`, `TrafficClass::Interactive`).
                    match self
                        .send_idempotent_probe_h2c_once(&uri, next_hop, service_tag_override, fwd_req)
                        .await
                    {
                        Ok(r) => Ok(r),
                        Err((e, Some(failed_route))) => {
                            if let Some(fb) = self.fabric.as_deref()
                                && fb.report_early_upstream_drop(&failed_route).await
                                    == EarlyDropFeedback::FastRetryRecommended
                                && let Ok(retry_req) = build_probe_req()
                            {
                                self.send_idempotent_probe_h2c_once(
                                    &uri,
                                    next_hop,
                                    service_tag_override,
                                    retry_req,
                                )
                                .await
                                .map_err(|(re, _)| {
                                    anyhow::anyhow!("next hop probe retry failed: {re:#}")
                                })
                            } else {
                                Err(anyhow::anyhow!("next hop probe request failed: {e:#}"))
                            }
                        }
                        Err((e, None)) => {
                            Err(anyhow::anyhow!("next hop probe request failed: {e:#}"))
                        }
                    }
                }
            })
            .await;

            let resp = match fwd_res {
                Ok(Ok(r)) => r,
                Ok(Err(e)) => {
                    warn!("berth-edge[{}] probe tunnel hop failed: {e:#}", self.cfg.node_name);
                    return self.attach_probe_cors_headers(
                        json_response(502, &serde_json::json!({ "ok": false, "error": "probe tunnel hop failed" })),
                        origin.as_deref(),
                    );
                }
                Err(_) => {
                    return self.attach_probe_cors_headers(
                        json_response(504, &serde_json::json!({ "ok": false, "error": "probe tunnel hop timed out" })),
                        origin.as_deref(),
                    );
                }
            };
            let status = resp.status();
            let body = match collect_capped(resp.into_body(), 64 * 1024).await {
                Ok(b) => b,
                Err(e) => {
                    return self.attach_probe_cors_headers(
                        json_response(502, &serde_json::json!({ "ok": false, "error": format!("read probe downstream body: {e}") })),
                        origin.as_deref(),
                    );
                }
            };
            // On BRT2 hub handoff (hop 1), pass Landing's JSON straight back to Ingress (hop 0)
            // so hop 0 measures the true end-to-end tunnel_ms and preserves ingress identity.
            if hop_idx == 1 {
                let passthrough = Response::builder()
                    .status(status)
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .body(full_body(body))
                    .unwrap();
                return self.attach_probe_cors_headers(passthrough, origin.as_deref());
            }
            let edge_total_ms = (t_start.elapsed().as_millis() as i64).max(1);

            let downstream: serde_json::Value =
                serde_json::from_slice(&body).unwrap_or_else(|_| serde_json::json!({ "ok": false, "error": "invalid downstream probe payload" }));
            let upstream_ms = downstream.get("upstream_ms").and_then(|v| v.as_i64()).unwrap_or(0);
            let upstream_status = downstream.get("upstream_status").and_then(|v| v.as_u64()).unwrap_or(0);
            let ok = status.is_success() && downstream.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
            let tunnel_ms = edge_total_ms.saturating_sub(upstream_ms).max(0);
            let route_hops: Vec<String> = claims
                .route_chain
                .iter()
                .map(|h| if h.node_name.is_empty() { format!("node-{}", h.node_id) } else { h.node_name.clone() })
                .collect();
            let out = serde_json::json!({
                "ok": ok,
                "probe_target": PROBE_TARGET_GSTATIC_204,
                "ingress_node_id": self.cfg.node_id,
                "ingress_node_name": self.cfg.node_name,
                "landing_node_id": claims.landing_node_id,
                "landing_node_name": downstream.get("landing_node_name").and_then(|v| v.as_str()).unwrap_or(""),
                "route_hops": route_hops,
                "upstream_status": upstream_status,
                "tunnel_ms": tunnel_ms,
                "upstream_ms": upstream_ms,
                "edge_total_ms": edge_total_ms,
                "error": downstream.get("error").and_then(|v| v.as_str()),
            });
            return self.attach_probe_cors_headers(
                json_response(if ok { 200 } else { 502 }, &out),
                origin.as_deref(),
            );
        }

        // Landing hop: execute hardcoded `https://www.gstatic.com/generate_204` probe directly from Landing egress!
        if !self.has_role(ROLE_LANDING) && !self.has_role(ROLE_COMPAT) {
            return self.attach_probe_cors_headers(
                json_response(403, &serde_json::json!({ "ok": false, "error": "landing role not enabled" })),
                origin.as_deref(),
            );
        }

        let probe_url = self.resolve_probe_204_url();
        let t_up = Instant::now();
        let up_res = self
            .probe_http
            .get(&probe_url)
            .header("User-Agent", "berth-edge-probe/1.0")
            .send()
            .await;
        let upstream_ms = (t_up.elapsed().as_millis() as i64).max(1);

        let route_hops: Vec<String> = claims
            .route_chain
            .iter()
            .map(|h| if h.node_name.is_empty() { format!("node-{}", h.node_id) } else { h.node_name.clone() })
            .collect();

        match up_res {
            Ok(resp) => {
                let code = resp.status().as_u16();
                let ok = code == 204 || (200..300).contains(&code);
                let out = serde_json::json!({
                    "ok": ok,
                    "probe_target": PROBE_TARGET_GSTATIC_204,
                    "ingress_node_id": claims.ingress_node_id,
                    "ingress_node_name": claims.route_chain.first().map(|h| h.node_name.as_str()).unwrap_or(""),
                    "landing_node_id": self.cfg.node_id,
                    "landing_node_name": self.cfg.node_name,
                    "route_hops": route_hops,
                    "upstream_status": code,
                    "tunnel_ms": 0,
                    "upstream_ms": upstream_ms,
                    "edge_total_ms": upstream_ms,
                    "error": if ok { serde_json::Value::Null } else { serde_json::Value::String(format!("unexpected probe HTTP {code}")) },
                });
                self.attach_probe_cors_headers(
                    json_response(if ok { 200 } else { 502 }, &out),
                    origin.as_deref(),
                )
            }
            Err(e) => {
                let out = serde_json::json!({
                    "ok": false,
                    "probe_target": PROBE_TARGET_GSTATIC_204,
                    "ingress_node_id": claims.ingress_node_id,
                    "ingress_node_name": claims.route_chain.first().map(|h| h.node_name.as_str()).unwrap_or(""),
                    "landing_node_id": self.cfg.node_id,
                    "landing_node_name": self.cfg.node_name,
                    "route_hops": route_hops,
                    "upstream_status": 0,
                    "tunnel_ms": 0,
                    "upstream_ms": upstream_ms,
                    "edge_total_ms": upstream_ms,
                    "error": format!("gstatic generate_204 probe failed: {e}"),
                });
                self.attach_probe_cors_headers(json_response(502, &out), origin.as_deref())
            }
        }
    }

    // ---------- Ingress Client Entry ----------

    async fn handle_ingress_client(self: Arc<Self>, req: Request<Incoming>) -> Response<EdgeBody> {
        let lease_token = extract_bearer_lease(req.headers());
        if lease_token.is_empty() {
            return text_response(401, "missing session lease token");
        }
        let admitted = match self.gate.admit(&lease_token, 0).await {
            Ok(a) => a,
            Err(e) => return admission_error_response(&e),
        };
        let route = admitted.claims().route_chain.clone();
        if !route.is_empty()
            && route[0].node_id != self.cfg.node_id
            && !self.has_role(ROLE_INGRESS_RELAY)
        {
            return text_response(403, "node is not authorized entry hop for this lease");
        }

        if req.method() == Method::CONNECT {
            let connect_target = header_str(req.headers(), HEADER_CONNECT_TARGET)
                .filter(|s| !s.is_empty())
                .or_else(|| req.uri().authority().map(|a| a.to_string()))
                .or_else(|| header_str(req.headers(), "host"))
                .unwrap_or_default();
            if connect_target.is_empty() {
                return text_response(400, "missing CONNECT target host:port");
            }
            return self
                .handle_ingress_connect(req, admitted, lease_token, connect_target)
                .await;
        }

        let target_url = match header_str(req.headers(), HEADER_UPSTREAM_URL).filter(|s| !s.is_empty())
        {
            Some(u) => u,
            None => {
                let req_path = req.uri().path();
                let base = if !self.cfg.default_upstream_base_url.trim().is_empty() {
                    self.cfg
                        .default_upstream_base_url
                        .trim()
                        .trim_end_matches('/')
                        .to_string()
                } else {
                    default_provider_base_url(&admitted.claims().platform, req_path).to_string()
                };
                if base.is_empty() {
                    return text_response(400, "missing upstream target url");
                }
                let pq = req
                    .uri()
                    .path_and_query()
                    .map(|p| p.as_str())
                    .unwrap_or("/");
                format!("{base}{pq}")
            }
        };

        if is_websocket_upgrade(req.headers()) {
            return self
                .handle_ingress_ws(req, admitted, lease_token, target_url)
                .await;
        }

        self.handle_ingress_http(req, admitted, lease_token, target_url)
            .await
    }

    async fn handle_ingress_http(
        self: Arc<Self>,
        req: Request<Incoming>,
        admitted: AdmittedStream,
        lease_token: String,
        target_url: String,
    ) -> Response<EdgeBody> {
        let method = req.method().as_str().to_string();
        let headers = req.headers().clone();
        let body_bytes = match tokio::time::timeout(
            Duration::from_secs(30),
            collect_capped(req.into_body(), 16 * 1024 * 1024),
        )
        .await
        {
            Ok(Ok(b)) => b,
            Ok(Err(CollectCappedError::TooLarge(limit))) => {
                return json_response(
                    413,
                    &serde_json::json!({
                        "error": {
                            "code": "request_body_too_large",
                            "message": format!("request body exceeds limit ({limit} bytes)"),
                        }
                    }),
                );
            }
            Ok(Err(CollectCappedError::Read(e))) => {
                return text_response(400, format!("failed reading request body: {e}"));
            }
            Ok(Err(CollectCappedError::IdleTimeout)) | Err(_) => {
                return text_response(408, "request body read timed out");
            }
        };

        let mut cur_lease_token = lease_token;
        let mut cur_claims = admitted.claims().clone();
        let mut cur_route = cur_claims.route_chain.clone();
        let mut cur_admitted = admitted;
        let mut cur_headers = headers;

        for attempt in 0..2 {
            // Single-hop direct landing optimization!
            if cur_route.len() <= 1
                && (cur_route.is_empty() || cur_route[0].node_id == self.cfg.node_id)
                && (self.has_role(ROLE_LANDING) || self.has_role(ROLE_COMPAT))
            {
                let resp = self
                    .clone()
                    .execute_landing_http_inner(
                        &cur_lease_token,
                        &method,
                        &target_url,
                        &cur_headers,
                        body_bytes.clone(),
                        attempt > 0,
                    )
                    .await;
                if attempt == 0
                    && matches!(resp.status().as_u16(), 429 | 529)
                    && !resp.headers().contains_key(HEADER_LOCAL_LIMIT)
                    && self.central.is_some()
                    && let Some(alt) = self
                        .try_precommit_failover(&cur_claims, resp.status().as_u16(), None)
                        .await
                {
                    match alt {
                        FailoverAction::Switched { token, route, claims } => {
                            drop(resp);
                            // Re-admit switched lease so revocation & cage-epoch monitoring tracks the NEW lease!
                            let next_admitted = match self.gate.admit(&token, 0).await {
                                Ok(a) => a,
                                Err(e) => return admission_error_response(&e),
                            };
                            cur_admitted = next_admitted;
                            cur_lease_token = token;
                            cur_route = route;
                            if let Some(c) = claims {
                                cur_claims = c;
                            }
                            // Strip account-scoped Codex turn state before retrying on a different account.
                            cur_headers.remove("x-codex-turn-state");
                            continue;
                        }
                        FailoverAction::RebindRequired(rebind_resp) => return rebind_resp,
                    }
                }
                if attempt == 0
                    && resp.status() == StatusCode::FORBIDDEN
                    && !resp.headers().contains_key(HEADER_LOCAL_LIMIT)
                    && resp_account_matches_claim(resp.headers(), cur_claims.account_id)
                    && self.central.is_some()
                {
                    match inspect_403_for_failover_with_timeouts(
                        resp,
                        Some(cur_admitted),
                        self.cfg.stream_upstream_idle_timeout(),
                        self.cfg.stream_downstream_write_timeout(),
                    )
                    .await
                    {
                        Inspected403::Eligible {
                            snippet,
                            passthrough,
                        } => {
                            if let Some(alt) = self
                                .try_precommit_failover(&cur_claims, 403, Some(&snippet))
                                .await
                            {
                                match alt {
                                    FailoverAction::Switched { token, route, claims } => {
                                        drop(passthrough);
                                        let next_admitted = match self.gate.admit(&token, 0).await {
                                            Ok(a) => a,
                                            Err(e) => return admission_error_response(&e),
                                        };
                                        cur_admitted = next_admitted;
                                        cur_lease_token = token;
                                        cur_route = route;
                                        if let Some(c) = claims {
                                            cur_claims = c;
                                        }
                                        cur_headers.remove("x-codex-turn-state");
                                        continue;
                                    }
                                    FailoverAction::RebindRequired(rebind_resp) => {
                                        drop(passthrough);
                                        return rebind_resp;
                                    }
                                }
                            }
                            return passthrough.into_response();
                        }
                        Inspected403::NotEligible(passthrough) => return passthrough,
                    }
                }
                return resp;
            }

            // Never auto-replay non-idempotent ingress HTTP requests (POST/PATCH/etc.) after an
            // early H2C drop: HTTP/2 may have already transmitted request headers/body before the
            // peer's first SETTINGS frame. `FabricTrackedStream` feeds the early drop back into
            // `FabricBridge` so subsequent requests immediately route over the refreshed path.
            if cur_route.len() > 2 && !is_signed_brt2_hub_handoff(&cur_route, 0) {
                return transit_forwarding_retired_response();
            }
            let service_tag_override = (!cur_claims.service_tag.trim().is_empty())
                .then_some(cur_claims.service_tag.as_str());
            let resp = match self
                .next_hop_dispatch(
                    &cur_route,
                    0,
                    TUNNEL_EXECUTE_PATH,
                    &cur_lease_token,
                    &method,
                    &target_url,
                    &cur_headers,
                    full_body(body_bytes.clone()),
                    service_tag_override,
                )
                .await
            {
                Ok(r) => r,
                Err(e) => {
                    warn!("berth-edge[{}] tunnel dispatch failed: {e:#}", self.cfg.node_name);
                    if is_relay_timeout_error(&e) {
                        return json_response(
                            504,
                            &serde_json::json!({
                                "error": {
                                    "code": "relay_response_header_timeout",
                                    "message": "tunnel dispatch timed out waiting for landing response headers",
                                }
                            }),
                        );
                    }
                    return text_response(502, "tunnel dispatch failed");
                }
            };

            let status = resp.status();
            if attempt == 0
                && matches!(status.as_u16(), 429 | 529)
                && !resp.headers().contains_key(HEADER_LOCAL_LIMIT)
                && self.central.is_some()
            {
                if let Some(alt) = self
                    .try_precommit_failover(&cur_claims, status.as_u16(), None)
                    .await
                {
                    match alt {
                        FailoverAction::Switched { token, route, claims } => {
                            drop(resp);
                            // Re-admit switched lease so stream cancellation watches the NEW lease!
                            let next_admitted = match self.gate.admit(&token, 0).await {
                                Ok(a) => a,
                                Err(e) => return admission_error_response(&e),
                            };
                            cur_admitted = next_admitted;
                            cur_lease_token = token;
                            cur_route = route;
                            if let Some(c) = claims {
                                cur_claims = c;
                            }
                            cur_headers.remove("x-codex-turn-state");
                            continue;
                        }
                        FailoverAction::RebindRequired(rebind_resp) => {
                            drop(resp);
                            return rebind_resp;
                        }
                    }
                }
                // Failover unavailable: preserve real provider 429/529 response (including Retry-After!).
                return self.stream_incoming_with_revocation(resp, cur_admitted);
            }

            if attempt == 0
                && status == StatusCode::FORBIDDEN
                && !resp.headers().contains_key(HEADER_LOCAL_LIMIT)
                && resp_account_matches_claim(resp.headers(), cur_claims.account_id)
                && self.central.is_some()
            {
                match inspect_403_for_failover_with_timeouts(
                    resp,
                    Some(cur_admitted),
                    self.cfg.stream_upstream_idle_timeout(),
                    self.cfg.stream_downstream_write_timeout(),
                )
                .await
                {
                    Inspected403::Eligible {
                        snippet,
                        passthrough,
                    } => {
                        if let Some(alt) = self
                            .try_precommit_failover(&cur_claims, 403, Some(&snippet))
                            .await
                        {
                            match alt {
                                FailoverAction::Switched { token, route, claims } => {
                                    drop(passthrough);
                                    let next_admitted = match self.gate.admit(&token, 0).await {
                                        Ok(a) => a,
                                        Err(e) => return admission_error_response(&e),
                                    };
                                    cur_admitted = next_admitted;
                                    cur_lease_token = token;
                                    cur_route = route;
                                    if let Some(c) = claims {
                                        cur_claims = c;
                                    }
                                    cur_headers.remove("x-codex-turn-state");
                                    continue;
                                }
                                FailoverAction::RebindRequired(rebind_resp) => {
                                    drop(passthrough);
                                    return rebind_resp;
                                }
                            }
                        }
                        return passthrough.into_response();
                    }
                    Inspected403::NotEligible(passthrough) => return passthrough,
                }
            }

            return self.stream_incoming_with_revocation(resp, cur_admitted);
        }
        text_response(502, "tunnel dispatch exhausted retries")
    }

    async fn try_precommit_failover(
        &self,
        claims: &SessionLeaseClaims,
        status_code: u16,
        error_body: Option<&str>,
    ) -> Option<FailoverAction> {
        let central = self.central.as_ref()?;
        let (fo_code, fo_res) = match central
            .request_failover(
                &claims.lease_id,
                claims.account_id,
                status_code,
                &[],
                error_body,
            )
            .await
        {
            Ok(v) => v,
            Err(e) => {
                warn!(
                    "berth-edge[{}] pre-commit failover RPC failed account={}: {e:#}",
                    self.cfg.node_name, claims.account_id
                );
                return None;
            }
        };
        if fo_code == 503 {
            // All failover alternatives are stale/unavailable on Central; log operationally and
            // return None so the caller preserves the authentic upstream 429/529/403 response.
            warn!(
                "berth-edge[{}] pre-commit failover unavailable (HTTP 503) for account={} upstream_status={}",
                self.cfg.node_name, claims.account_id, status_code
            );
            return None;
        }
        let res = fo_res?;
        if res.action == "switched"
            && let Some(ref lease) = res.lease
            && !lease.token.is_empty()
        {
            let next_claims = self
                .gate
                .central_pub_key()
                .and_then(|pk| verify_lease(pk, &lease.token, now_unix()).ok());
            return Some(FailoverAction::Switched {
                token: lease.token.clone(),
                route: lease.route_chain.clone(),
                claims: next_claims,
            });
        }
        if fo_code == 409 || res.action == "cage_rebind_required" {
            return build_rebind_failover_action(&res);
        }
        None
    }

    // ---------- Ingress Transparent CONNECT Tunnel ----------

    async fn handle_ingress_connect(
        self: Arc<Self>,
        req: Request<Incoming>,
        admitted: AdmittedStream,
        lease_token: String,
        connect_target: String,
    ) -> Response<EdgeBody> {
        let route = admitted.claims().route_chain.clone();
        let headers = req.headers().clone();

        // Single-hop self-landing CONNECT directly (re-admit with local landing node_id so
        // per-grant concurrency and RPM caps are strictly enforced before dialing).
        if route.len() <= 1
            && (route.is_empty() || route[0].node_id == self.cfg.node_id)
            && (self.has_role(ROLE_LANDING) || self.has_role(ROLE_COMPAT))
        {
            drop(admitted);
            if let Err(resp) = self.check_landing_outbox() {
                return resp;
            }
            let landing_admitted = match self.gate.admit(&lease_token, self.cfg.node_id).await {
                Ok(a) => a,
                Err(e) => return admission_error_response(&e),
            };
            if let Err(e) = landing_admitted.ensure_grant_capacity().await {
                self.record_receipt(
                    landing_admitted.claims(),
                    0,
                    0,
                    e.http_status_and_code().0,
                    0,
                    Duration::ZERO,
                );
                return admission_error_response(&e);
            }
            let target_dialed = match self
                .ssrf_guard
                .dial_validated_public_tcp_tracked(&connect_target)
                .await
            {
                Ok((d, _)) => d,
                Err(e) => {
                    let sc = if e.is_policy_forbidden() { 403 } else { 502 };
                    self.record_receipt(landing_admitted.claims(), 0, 0, sc, 0, Duration::ZERO);
                    return text_response(sc, format!("connect dial error: {e}"));
                }
            };
            let target_conn = target_dialed.stream;
            let _target_lease = target_dialed.stream_lease;
            let me = Arc::clone(&self);
            tokio::spawn(async move {
                let _lease_guard = _target_lease;
                let start = Instant::now();
                let Ok(upgraded) = hyper::upgrade::on(req).await else {
                    return;
                };
                let (in_b, out_b) = splice_upgraded_with_target(
                    TokioIo::new(upgraded),
                    target_conn,
                    &landing_admitted,
                )
                .await;
                me.record_receipt(landing_admitted.claims(), in_b, out_b, 200, 0, start.elapsed());
            });
            return Response::builder()
                .status(StatusCode::OK)
                .body(full_body(Bytes::new()))
                .unwrap();
        }

        if route.len() > 2 && !is_signed_brt2_hub_handoff(&route, 0) {
            return transit_forwarding_retired_response();
        }
        let service_tag_override = (!admitted.claims().service_tag.trim().is_empty())
            .then(|| admitted.claims().service_tag.clone());
        let (up_tx, up_rx) = mpsc::channel::<Result<Frame<Bytes>, EdgeBodyError>>(32);
        let bridge_resp = match self
            .next_hop_dispatch(
                &route,
                0,
                TUNNEL_CONNECT_PATH,
                &lease_token,
                "CONNECT",
                &connect_target,
                &headers,
                channel_body(up_rx),
                service_tag_override.as_deref(),
            )
            .await
        {
            Ok(r) => r,
            Err(e) => {
                warn!("berth-edge[{}] connect tunnel failed: {e:#}", self.cfg.node_name);
                return text_response(502, "connect tunnel failed");
            }
        };

        if bridge_resp.status() != StatusCode::OK {
            let status = bridge_resp.status().as_u16();
            let retry_after = bridge_resp.headers().get(http::header::RETRY_AFTER).cloned();
            let local_limit = bridge_resp.headers().get(HEADER_LOCAL_LIMIT).cloned();
            let err_body = collect_capped(bridge_resp.into_body(), 4096)
                .await
                .unwrap_or_default();
            let mut resp = text_response(status, String::from_utf8_lossy(&err_body).into_owned());
            if let Some(ra) = retry_after {
                resp.headers_mut().insert(http::header::RETRY_AFTER, ra);
            }
            if let Some(ll) = local_limit {
                resp.headers_mut()
                    .insert(HeaderName::from_static(HEADER_LOCAL_LIMIT), ll);
            }
            return resp;
        }

        tokio::spawn(async move {
            let Ok(upgraded) = hyper::upgrade::on(req).await else {
                return;
            };
            let (mut client_r, mut client_w) = tokio::io::split(TokioIo::new(upgraded));
            let mut cancel_rx = admitted.cancel_receiver();
            let mut down_body = bridge_resp.into_body();
            let act_c2u = SpliceActivity::new();
            let act_u2c = SpliceActivity::new();

            let c2u = async {
                let mut buf = [0u8; 32 * 1024];
                let exit = loop {
                    match client_r.read(&mut buf).await {
                        Ok(0) => break SpliceDirExit::CleanEof,
                        Err(_) => break SpliceDirExit::Abort,
                        Ok(n) => {
                            act_c2u.touch();
                            if up_tx
                                .send(Ok(Frame::data(Bytes::copy_from_slice(&buf[..n]))))
                                .await
                                .is_err()
                            {
                                break SpliceDirExit::Abort;
                            }
                            act_c2u.touch();
                        }
                    }
                };
                drop(up_tx);
                exit
            };
            let u2c = async {
                let mut exit = SpliceDirExit::CleanEof;
                while let Some(frame_res) = down_body.frame().await {
                    let Ok(frame) = frame_res else {
                        exit = SpliceDirExit::Abort;
                        break;
                    };
                    if let Some(data) = frame.data_ref()
                        && !data.is_empty()
                    {
                        act_u2c.touch();
                        if client_w.write_all(data).await.is_err() {
                            exit = SpliceDirExit::Abort;
                            break;
                        }
                        act_u2c.touch();
                    }
                }
                let _ = client_w.shutdown().await;
                exit
            };

            run_bidirectional_splice(
                c2u,
                &act_c2u,
                u2c,
                &act_u2c,
                &mut cancel_rx,
                CONNECT_HALF_CLOSE_IDLE_TIMEOUT,
            )
            .await;
            drop(admitted);
        });

        Response::builder()
            .status(StatusCode::OK)
            .body(full_body(Bytes::new()))
            .unwrap()
    }

    // ---------- Ingress WebSocket Upgrade ----------

    async fn handle_ingress_ws(
        self: Arc<Self>,
        req: Request<Incoming>,
        admitted: AdmittedStream,
        lease_token: String,
        target_url: String,
    ) -> Response<EdgeBody> {
        let Some(sec_key) = header_str(req.headers(), "sec-websocket-key").filter(|s| !s.is_empty())
        else {
            return text_response(400, "missing Sec-WebSocket-Key");
        };
        let route = admitted.claims().route_chain.clone();
        let headers = req.headers().clone();

        // Single-hop self-landing WebSocket route: bridge directly to upstream after landing admission!
        if route.len() <= 1
            && (route.is_empty() || route[0].node_id == self.cfg.node_id)
            && (self.has_role(ROLE_LANDING) || self.has_role(ROLE_COMPAT))
        {
            drop(admitted);
            if let Err(resp) = self.check_landing_outbox() {
                return resp;
            }
            let start = Instant::now();
            let landing_admitted = match self.gate.admit(&lease_token, self.cfg.node_id).await {
                Ok(a) => a,
                Err(e) => return admission_error_response(&e),
            };
            let claims = landing_admitted.claims().clone();
            if let Err(e) = landing_admitted.ensure_grant_capacity().await {
                self.record_receipt(
                    &claims,
                    0,
                    0,
                    e.http_status_and_code().0,
                    0,
                    start.elapsed(),
                );
                return admission_error_response(&e);
            }
            let mut up_url = target_url;
            let cred = match self.resolve_upstream_credential(&claims).await {
                Ok(c) => c,
                Err(e) => {
                    let (sc, client_msg) = match e {
                        CredentialError::Forbidden(_) => (403, "upstream credential forbidden"),
                        CredentialError::Unavailable(_) => (502, "upstream credential unavailable"),
                    };
                    warn!(
                        "berth-edge[{}] upstream credential resolution failed account={}: {e}",
                        self.cfg.node_name, claims.account_id
                    );
                    self.record_receipt(&claims, 0, 0, sc, 0, start.elapsed());
                    return text_response(sc, client_msg);
                }
            };
            if let Some(ref c) = cred {
                if !c.headers.is_empty() && c.base_url.trim().is_empty() {
                    self.record_receipt(&claims, 0, 0, 403, 0, start.elapsed());
                    return text_response(403, "upstream credential missing authoritative base_url");
                }
                if !c.base_url.is_empty() {
                    match rewrite_url_for_credential_base_with_mode(&up_url, &c.base_url, &c.auth_mode) {
                        Ok(rewritten) => up_url = rewritten,
                        Err(e) => {
                            self.record_receipt(&claims, 0, 0, 403, 0, start.elapsed());
                            return text_response(403, format!("invalid upstream credential base_url: {e}"));
                        }
                    }
                }
            }
            let (up_headers, ws_frame_ctx) =
                match prepare_landing_ws_session(&headers, &claims, cred.as_ref()) {
                    Ok(v) => v,
                    Err(e) => {
                        let sc = e.status_code();
                        self.record_receipt(&claims, 0, 0, sc, 0, start.elapsed());
                        return json_response(
                            sc,
                            &serde_json::json!({ "error": { "code": e.code(), "message": e.to_string() } }),
                        );
                    }
                };
            let (up_ws, selected_subproto) = match self
                .upstream
                .dial_websocket(&up_url, &up_headers, Some(&claims))
                .await
            {
                Ok(s) => s,
                Err(crate::cage::UpstreamError::WsRejected {
                    status,
                    retry_after,
                }) => {
                    if status == 401 {
                        self.evict_upstream_credential(&claims.lease_id, claims.account_id);
                    }
                    self.record_receipt(&claims, 0, 0, status, 0, start.elapsed());
                    let mut resp = text_response(
                        status,
                        format!("upstream ws upgrade rejected with status {status}"),
                    );
                    if let Some(ra) = retry_after
                        && let Ok(val) = HeaderValue::from_str(&ra)
                    {
                        resp.headers_mut().insert(http::header::RETRY_AFTER, val);
                    }
                    return resp;
                }
                Err(e) => {
                    let sc = match &e {
                        crate::cage::UpstreamError::Ssrf(se) if se.is_policy_forbidden() => 403,
                        _ => 502,
                    };
                    self.record_receipt(&claims, 0, 0, sc, 0, start.elapsed());
                    return text_response(sc, format!("upstream ws error: {e}"));
                }
            };
            let accept = compute_websocket_accept(&sec_key);
            let me = Arc::clone(&self);
            tokio::spawn(async move {
                let Ok(upgraded) = hyper::upgrade::on(req).await else {
                    return;
                };
                let (client_r, client_w) = tokio::io::split(TokioIo::new(upgraded));
                let client_w = tokio::sync::Mutex::new(client_w);
                let mut client_br = BufReader::new(client_r);
                let (ws_r, mut ws_w) = tokio::io::split(up_ws);
                let mut ws_br = BufReader::new(ws_r);
                let mut cancel_rx = landing_admitted.cancel_receiver();
                let in_b = AtomicI64::new(0);
                let out_b = AtomicI64::new(0);
                let ttft_ms = AtomicI64::new(0);
                let sniffer = Mutex::new(UsageStreamSniffer::new_ws(extract_request_meta(&up_url, &[])));
                // Idle open WebSocket holds ZERO account work slots; permits are acquired per active turn.
                let active_turn_permit: Mutex<Option<ActiveAccountPermit>> = Mutex::new(None);
                let turn_state: Mutex<WsTurnState> = Mutex::new(WsTurnState::default());
                let turn_gen = Arc::new(std::sync::atomic::AtomicU64::new(0));
                let (permit_lost_tx, mut permit_lost_rx) = watch::channel(0u64);

                let mut policy_abort_tx = Some(tokio::sync::oneshot::channel::<()>());
                let (pa_tx, pa_rx) = policy_abort_tx.take().unwrap();
                let pa_tx = Mutex::new(Some(pa_tx));
                let mut c2u_cancel = landing_admitted.cancel_receiver();
                let c2u = async {
                    let mut frag_msg_buf: Option<(u8, Vec<u8>)> = None;
                    loop {
                        let Ok((op, payload)) =
                            read_rfc6455_frame(&mut client_br, DEFAULT_MAX_WS_FRAME_BYTES).await
                        else {
                            break;
                        };
                        let opcode = op & 0x0F;
                        // Match proto::write_rfc6455_frame FIN contract: bare opcodes (`<= 0x0F`,
                        // e.g. Go ingress) AND `0x80` frames are final; only `0x40` without `0x80`
                        // marks a non-final RFC 6455 fragment.
                        let is_fin = !((op & 0x40) != 0 && (op & 0x80) == 0);
                        if !payload.is_empty() && opcode != WS_OP_CLOSE {
                            if landing_admitted.pre_debit(payload.len() as i64).await.is_err() {
                                // Release active turn permit & signal abort FIRST so backpressured close writes never stall cleanup!
                                turn_gen.fetch_add(1, Ordering::AcqRel);
                                let _ = active_turn_permit.lock().unwrap_or_else(|e| e.into_inner()).take();
                                if let Some(tx) = pa_tx.lock().unwrap_or_else(|e| e.into_inner()).take() {
                                    let _ = tx.send(());
                                }
                                let _ = tokio::time::timeout(Duration::from_secs(2), async {
                                    let mut cw = client_w.lock().await;
                                    write_rfc6455_close(&mut *cw, WS_CLOSE_CAGE_REBIND, "landing_grant_exhausted", false).await
                                }).await;
                                let _ = tokio::time::timeout(
                                    Duration::from_secs(2),
                                    write_rfc6455_close(&mut ws_w, 1000, "landing_grant_exhausted", true),
                                ).await;
                                break;
                            }
                            in_b.fetch_add(payload.len() as i64, Ordering::Relaxed);
                        }
                        // Unconditionally reassemble BOTH fragmented text (1) AND binary (2) RFC 6455
                        // messages so Codex metadata normalization and per-turn permit accounting
                        // cover every message form accepted by Central/providers!
                        let mut out_op = op;
                        let mut out_payload = payload;
                        if opcode == 1 || opcode == 2 {
                            if !is_fin {
                                frag_msg_buf = Some((opcode, out_payload));
                                continue;
                            }
                            frag_msg_buf = None;
                        } else if opcode == 0
                            && let Some((orig_op, mut buf)) = frag_msg_buf.take()
                        {
                            if buf.len().saturating_add(out_payload.len())
                                > DEFAULT_MAX_WS_FRAME_BYTES
                            {
                                turn_gen.fetch_add(1, Ordering::AcqRel);
                                let _ = active_turn_permit.lock().unwrap_or_else(|e| e.into_inner()).take();
                                if let Some(tx) = pa_tx.lock().unwrap_or_else(|e| e.into_inner()).take() {
                                    let _ = tx.send(());
                                }
                                break;
                            }
                            buf.extend_from_slice(&out_payload);
                            if !is_fin {
                                frag_msg_buf = Some((orig_op, buf));
                                continue;
                            }
                            out_op = 0x80 | orig_op;
                            out_payload = buf;
                        }
                        if matches!(out_op & 0x0F, 1 | 2) && !out_payload.is_empty() {
                            if let Some(ref ws_ctx) = ws_frame_ctx {
                                match normalize_ws_client_frame(&out_payload, ws_ctx) {
                                    Ok(Some(patched)) => out_payload = patched,
                                    Ok(None) => {}
                                    Err(_) => {
                                        let close_reason = match ws_ctx {
                                            WsFrameContext::Codex(_) => "invalid_client_metadata",
                                            WsFrameContext::OpenAiSiwc => "invalid_ws_frame",
                                        };
                                        turn_gen.fetch_add(1, Ordering::AcqRel);
                                        let _ = active_turn_permit.lock().unwrap_or_else(|e| e.into_inner()).take();
                                        if let Some(tx) = pa_tx.lock().unwrap_or_else(|e| e.into_inner()).take() {
                                            let _ = tx.send(());
                                        }
                                        let _ = tokio::time::timeout(Duration::from_secs(2), async {
                                            let mut cw = client_w.lock().await;
                                            write_rfc6455_close(&mut *cw, 1008, close_reason, false).await
                                        }).await;
                                        let _ = tokio::time::timeout(
                                            Duration::from_secs(2),
                                            write_rfc6455_close(&mut ws_w, 1000, "policy_violation", true),
                                        ).await;
                                        break;
                                    }
                                }
                            }
                            if ws_client_frame_starts_turn(&out_payload) {
                                let has_active = active_turn_permit
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .is_some();
                                if has_active {
                                    let err_evt = br#"{"type":"error","error":{"type":"rate_limit_error","code":"ws_turn_already_in_flight","message":"another turn is already active on this WebSocket"}}"#;
                                    let mut cw = client_w.lock().await;
                                    let _ = write_rfc6455_frame(&mut *cw, 0x80 | 1, err_evt, false).await;
                                    continue;
                                }
                                match me.acquire_account_permit_with_wait(&claims, &mut c2u_cancel).await {
                                    Ok(Some(p)) => {
                                        *turn_state.lock().unwrap_or_else(|e| e.into_inner()) = WsTurnState::default();
                                        let my_gen = turn_gen.fetch_add(1, Ordering::AcqRel) + 1;
                                        let gen_ref = Arc::clone(&turn_gen);
                                        let mut lrx = p.lost_receiver();
                                        let ltx = permit_lost_tx.clone();
                                        tokio::spawn(async move {
                                            if wait_permit_lost_status(&mut lrx).await {
                                                // Atomic monotonic publish prevents a delayed old watcher
                                                // from overwriting an unread newer turn's permit loss!
                                                ltx.send_if_modified(|cur| {
                                                    if my_gen > *cur
                                                        && gen_ref.load(Ordering::Acquire) == my_gen
                                                    {
                                                        *cur = my_gen;
                                                        true
                                                    } else {
                                                        false
                                                    }
                                                });
                                            }
                                        });
                                        *active_turn_permit.lock().unwrap_or_else(|e| e.into_inner()) = Some(p);
                                    }
                                    Ok(None) => {}
                                    Err(err_resp) => {
                                        let code = if err_resp.status() == StatusCode::TOO_MANY_REQUESTS {
                                            "account_concurrency_limited"
                                        } else {
                                            "account_permit_unavailable"
                                        };
                                        let err_evt = serde_json::json!({
                                            "type": "error",
                                            "error": {
                                                "type": "rate_limit_error",
                                                "code": code,
                                                "message": format!("account concurrency permit rejected (HTTP {})", err_resp.status().as_u16()),
                                            }
                                        })
                                        .to_string();
                                        let mut cw = client_w.lock().await;
                                        let _ = write_rfc6455_frame(&mut *cw, 0x80 | 1, err_evt.as_bytes(), false).await;
                                        continue;
                                    }
                                }
                            }
                            sniffer
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .feed_ws_client_text(&out_payload);
                        }
                        if opcode == WS_OP_CLOSE {
                            // Release active turn permit BEFORE bounded close-frame forward!
                            turn_gen.fetch_add(1, Ordering::AcqRel);
                            let _ = active_turn_permit.lock().unwrap_or_else(|e| e.into_inner()).take();
                            let _ = tokio::time::timeout(
                                Duration::from_secs(2),
                                write_rfc6455_frame(&mut ws_w, out_op, &out_payload, true),
                            )
                            .await;
                            break;
                        }
                        if write_rfc6455_frame(&mut ws_w, out_op, &out_payload, true)
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                };
                let u2c = async {
                    let mut u_frag_msg_buf: Option<(u8, Vec<u8>)> = None;
                    loop {
                        let Ok((op, payload)) =
                            read_rfc6455_frame(&mut ws_br, DEFAULT_MAX_WS_FRAME_BYTES).await
                        else {
                            break;
                        };
                        let u_opcode = op & 0x0F;
                        let u_is_fin = (op & 0x80) != 0;
                        if !payload.is_empty() && u_opcode != WS_OP_CLOSE {
                            if ttft_ms.load(Ordering::Relaxed) == 0 {
                                let _ = ttft_ms.compare_exchange(
                                    0,
                                    (start.elapsed().as_millis() as i64).max(1),
                                    Ordering::Relaxed,
                                    Ordering::Relaxed,
                                );
                            }
                            if landing_admitted.pre_debit(payload.len() as i64).await.is_err() {
                                turn_gen.fetch_add(1, Ordering::AcqRel);
                                let _ = active_turn_permit.lock().unwrap_or_else(|e| e.into_inner()).take();
                                let _ = tokio::time::timeout(Duration::from_secs(2), async {
                                    let mut cw = client_w.lock().await;
                                    write_rfc6455_close(&mut *cw, WS_CLOSE_CAGE_REBIND, "landing_grant_exhausted", false).await
                                }).await;
                                break;
                            }
                            out_b.fetch_add(payload.len() as i64, Ordering::Relaxed);
                        }
                        // Reassemble BOTH fragmented text (1) AND binary (2) upstream JSON messages
                        // even when the final continuation frame is empty; fail closed on oversize.
                        if matches!(u_opcode, 0..=2) {
                            let mut complete_msg: Option<Vec<u8>> = None;
                            if u_opcode == 1 || u_opcode == 2 {
                                if u_is_fin {
                                    u_frag_msg_buf = None;
                                    if !payload.is_empty() {
                                        complete_msg = Some(payload.clone());
                                    }
                                } else {
                                    u_frag_msg_buf = Some((u_opcode, payload.clone()));
                                }
                            } else if let Some((orig_op, mut buf)) = u_frag_msg_buf.take() {
                                if buf.len().saturating_add(payload.len()) > DEFAULT_MAX_WS_FRAME_BYTES {
                                    turn_gen.fetch_add(1, Ordering::AcqRel);
                                    let _ = active_turn_permit.lock().unwrap_or_else(|e| e.into_inner()).take();
                                    break;
                                }
                                buf.extend_from_slice(&payload);
                                if u_is_fin {
                                    if !buf.is_empty() {
                                        complete_msg = Some(buf);
                                    }
                                } else {
                                    u_frag_msg_buf = Some((orig_op, buf));
                                }
                            }
                            if let Some(ref msg) = complete_msg {
                                sniffer
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .feed_ws_server_text(msg);
                                let ended = {
                                    let mut ts = turn_state.lock().unwrap_or_else(|e| e.into_inner());
                                    ws_server_observe_event(msg, &mut ts)
                                };
                                if ended {
                                    turn_gen.fetch_add(1, Ordering::AcqRel);
                                    let _ = active_turn_permit
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .take();
                                }
                            }
                        }
                        if u_opcode == WS_OP_CLOSE {
                            // Release active turn permit BEFORE bounded close-frame forward!
                            turn_gen.fetch_add(1, Ordering::AcqRel);
                            let _ = active_turn_permit.lock().unwrap_or_else(|e| e.into_inner()).take();
                            let _ = tokio::time::timeout(Duration::from_secs(2), async {
                                let mut cw = client_w.lock().await;
                                write_rfc6455_frame(&mut *cw, op, &payload, false).await
                            })
                            .await;
                            break;
                        }
                        let write_res = {
                            let mut cw = client_w.lock().await;
                            write_rfc6455_frame(&mut *cw, op, &payload, false).await
                        };
                        if write_res.is_err() {
                            break;
                        }
                    }
                };
                let mut revoked = false;
                let mut permit_lost = false;
                tokio::select! {
                    _ = wait_revoked(&mut cancel_rx) => {
                        revoked = true;
                    }
                    _ = wait_permit_lost_gen(&mut permit_lost_rx, &turn_gen) => {
                        permit_lost = true;
                    }
                    _ = pa_rx => {}
                    _ = c2u => {}
                    _ = u2c => {}
                }
                // Release turn permit immediately before bounded close-frame teardown!
                turn_gen.fetch_add(1, Ordering::AcqRel);
                let _ = active_turn_permit
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take();
                if revoked || permit_lost {
                    let reason = if revoked { "stream_revoked" } else { "account_permit_lost" };
                    let _ = tokio::time::timeout(Duration::from_secs(2), async {
                        let mut cw = client_w.lock().await;
                        write_rfc6455_close(&mut *cw, WS_CLOSE_CAGE_REBIND, reason, false).await
                    }).await;
                    let _ = tokio::time::timeout(
                        Duration::from_secs(2),
                        write_rfc6455_close(&mut ws_w, WS_CLOSE_CAGE_REBIND, reason, true),
                    ).await;
                }
                let extracted = sniffer.into_inner().unwrap_or_else(|e| e.into_inner()).finish();
                me.record_receipt_with_usage(
                    &claims,
                    in_b.load(Ordering::Relaxed),
                    out_b.load(Ordering::Relaxed),
                    101,
                    ttft_ms.load(Ordering::Relaxed),
                    start.elapsed(),
                    Some(extracted),
                );
                drop(landing_admitted);
            });
            let mut resp_b = Response::builder()
                .status(StatusCode::SWITCHING_PROTOCOLS)
                .header(http::header::UPGRADE, "websocket")
                .header(http::header::CONNECTION, "Upgrade")
                .header("Sec-WebSocket-Accept", accept);
            if let Some(proto) = selected_subproto {
                resp_b = resp_b.header("Sec-WebSocket-Protocol", proto);
            }
            return resp_b.body(full_body(Bytes::new())).unwrap();
        }

        if route.len() > 2 && !is_signed_brt2_hub_handoff(&route, 0) {
            return transit_forwarding_retired_response();
        }
        let service_tag_override = (!admitted.claims().service_tag.trim().is_empty())
            .then(|| admitted.claims().service_tag.clone());
        let (up_tx, up_rx) = mpsc::channel::<Result<Frame<Bytes>, EdgeBodyError>>(32);
        let bridge_resp = match self
            .next_hop_dispatch(
                &route,
                0,
                TUNNEL_WS_BRIDGE_PATH,
                &lease_token,
                "GET",
                &target_url,
                &headers,
                channel_body(up_rx),
                service_tag_override.as_deref(),
            )
            .await
        {
            Ok(r) => r,
            Err(e) => {
                warn!("berth-edge[{}] ws bridge failed: {e:#}", self.cfg.node_name);
                return text_response(502, "ws bridge failed");
            }
        };
        if bridge_resp.status() != StatusCode::OK {
            let status = bridge_resp.status().as_u16();
            let retry_after = bridge_resp.headers().get(http::header::RETRY_AFTER).cloned();
            let local_limit = bridge_resp.headers().get(HEADER_LOCAL_LIMIT).cloned();
            let err_body = collect_capped(bridge_resp.into_body(), 4096)
                .await
                .unwrap_or_default();
            let mut resp = text_response(status, String::from_utf8_lossy(&err_body).into_owned());
            if let Some(ra) = retry_after {
                resp.headers_mut().insert(http::header::RETRY_AFTER, ra);
            }
            if let Some(ll) = local_limit {
                resp.headers_mut()
                    .insert(HeaderName::from_static(HEADER_LOCAL_LIMIT), ll);
            }
            return resp;
        }
        let selected_subproto = header_str(bridge_resp.headers(), HEADER_WS_SUBPROTOCOL)
            .filter(|s| !s.is_empty());

        let accept = compute_websocket_accept(&sec_key);
        tokio::spawn(async move {
            let Ok(upgraded) = hyper::upgrade::on(req).await else {
                return;
            };
            let (client_r, mut client_w) = tokio::io::split(TokioIo::new(upgraded));
            let mut client_br = BufReader::new(client_r);
            let mut cancel_rx = admitted.cancel_receiver();
            let mut down_reader = IncomingFrameReader::new(bridge_resp.into_body());

            let c2u = async {
                loop {
                    let Ok((op, payload)) =
                        read_rfc6455_frame(&mut client_br, DEFAULT_MAX_WS_FRAME_BYTES).await
                    else {
                        break;
                    };
                    let raw = encode_ws_h2_frame(op, &payload);
                    if up_tx.send(Ok(Frame::data(Bytes::from(raw)))).await.is_err() {
                        break;
                    }
                    if (op & 0x0F) == WS_OP_CLOSE {
                        break;
                    }
                }
                drop(up_tx);
            };
            let u2c = async {
                loop {
                    let Ok((op, payload)) = down_reader.read_ws_h2_frame().await else {
                        break;
                    };
                    if write_rfc6455_frame(&mut client_w, op, &payload, false)
                        .await
                        .is_err()
                    {
                        break;
                    }
                    if (op & 0x0F) == WS_OP_CLOSE {
                        break;
                    }
                }
            };

            tokio::select! {
                _ = wait_revoked(&mut cancel_rx) => {
                    let _ = write_rfc6455_close(&mut client_w, WS_CLOSE_CAGE_REBIND, "stream_revoked", false).await;
                }
                _ = c2u => {}
                _ = u2c => {}
            }
            drop(admitted);
        });

        let mut resp_b = Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header(http::header::UPGRADE, "websocket")
            .header(http::header::CONNECTION, "Upgrade")
            .header("Sec-WebSocket-Accept", accept);
        if let Some(proto) = selected_subproto {
            resp_b = resp_b.header("Sec-WebSocket-Protocol", proto);
        }
        resp_b.body(full_body(Bytes::new())).unwrap()
    }

    // ---------- Ingress -> Landing Logical Tunnel Dispatch ----------

    fn resolve_h2c_intent(
        &self,
        next_hop: &RouteHop,
        dial_addr: &str,
        service_tag_override: Option<&str>,
    ) -> FabricTransportIntent {
        self.fabric
            .as_deref()
            .map(|fb| {
                fb.resolve_trunk_h2c_intent_with_tag(
                    next_hop.node_id,
                    &next_hop.node_name,
                    dial_addr,
                    service_tag_override,
                )
            })
            .unwrap_or(FabricTransportIntent::ExistingRoute)
    }

    async fn evict_h2c_pool_entry(&self, key: &H2cPoolKey, generation: u64) {
        let mut pool = self.h2c_pools.lock().await;
        if pool.get(key).is_some_and(|e| e.generation == generation) {
            pool.remove(key);
        }
    }

    async fn send_h2c_request_pooled(
        &self,
        next_hop: &RouteHop,
        uri: &Uri,
        req: Request<EdgeBody>,
        service_tag_override: Option<&str>,
    ) -> anyhow::Result<Response<Incoming>> {
        let dial_addr = uri_to_dial_addr(uri)?;
        let desired_intent = self.resolve_h2c_intent(next_hop, &dial_addr, service_tag_override);
        // Defense in depth: inter-VPS cleartext H2C MUST NEVER use opaque passthrough_splice.
        debug_assert!(
            !matches!(desired_intent, FabricTransportIntent::TrunkOpaque { .. }),
            "inter-VPS cleartext H2C must never request TrunkOpaque"
        );
        let desired_key = H2cPoolKey {
            dial_addr: dial_addr.clone(),
            intent: desired_intent.clone(),
        };

        // 1. Check the mode-isolated pool for an active H2 sender matching the EXACT desired intent.
        //    A cleartext `ExistingRoute` connection can NEVER satisfy `TrunkAuthenticatedTls`.
        let cached = {
            let mut pool = self.h2c_pools.lock().await;
            if let Some(entry) = pool.get_mut(&desired_key) {
                if entry.sender.is_closed() {
                    pool.remove(&desired_key);
                    None
                } else {
                    entry.last_used = Instant::now();
                    Some((entry.sender.clone(), entry.generation))
                }
            } else {
                None
            }
        };

        if let Some((mut sender, generation)) = cached {
            if matches!(
                tokio::time::timeout(Duration::from_secs(10), sender.ready()).await,
                Ok(Ok(()))
            ) {
                // Request is transmitted once; NEVER replay non-idempotent requests on error.
                return match sender.send_request(req).await {
                    Ok(resp) => Ok(resp),
                    Err(e) => {
                        self.evict_h2c_pool_entry(&desired_key, generation).await;
                        Err(e.into())
                    }
                };
            }
            // Connection became unready before consuming `req`; evict and dial cleanly below.
            self.evict_h2c_pool_entry(&desired_key, generation).await;
        }

        // 2. Dial a fresh TCP stream via FabricBridge with typed protection intent BEFORE consuming `req`.
        let target_node_id = desired_intent
            .peer_and_service()
            .map(|(peer, _)| peer.to_owned())
            .unwrap_or_else(|| format!("berth-node-{}", next_hop.node_id));
        let scope = scope_for_link_class(&next_hop.link_class);
        let route_id = make_intent_route_id(
            &format!("berth-hop-{}", self.cfg.node_id),
            &target_node_id,
            &dial_addr,
            LinkDirection::Unidirectional,
            scope,
            &desired_intent,
        );
        let dialed = dial_stream_with_intent_tracked(
            self.fabric.as_deref(),
            &route_id,
            &target_node_id,
            &dial_addr,
            LinkDirection::Unidirectional,
            scope,
            &desired_intent,
            None,
            Duration::from_secs(10),
        )
        .await?;

        // CRITICAL POOL ISOLATION: key the pooled sender by the ACTUAL achieved protection intent!
        // If `TrunkAuthenticatedTls` fell back to an authorized `ExistingRoute`/direct stream due to
        // `trunk_unavailable`, store it ONLY under `ExistingRoute` so it NEVER pollutes the
        // `TrunkAuthenticatedTls` pool bucket or blocks upgrade once trunk recovers.
        let actual_key = H2cPoolKey {
            dial_addr,
            intent: dialed.actual_transport_intent(),
        };
        let tracked = FabricTrackedStream::new(
            dialed.stream,
            self.fabric.clone(),
            dialed.fabric_route,
            dialed.stream_lease,
            dialed.connected_at,
        );

        let mut h2_builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
        h2_builder
            .timer(TokioTimer::new())
            .keep_alive_interval(Some(Duration::from_secs(20)))
            .keep_alive_timeout(Duration::from_secs(10))
            .keep_alive_while_idle(true);

        let (mut sender, h2_conn) = h2_builder.handshake(TokioIo::new(tracked)).await?;
        let generation = self.h2c_pool_gen.fetch_add(1, Ordering::Relaxed);
        let pools_for_task = Arc::clone(&self.h2c_pools);
        let key_for_task = actual_key.clone();
        tokio::spawn(async move {
            let _ = h2_conn.await;
            let mut pool = pools_for_task.lock().await;
            if pool
                .get(&key_for_task)
                .is_some_and(|e| e.generation == generation)
            {
                pool.remove(&key_for_task);
            }
        });

        {
            let mut pool = self.h2c_pools.lock().await;
            if pool.len() >= MAX_H2C_POOL_ENTRIES && !pool.contains_key(&actual_key) {
                pool.retain(|_, entry| !entry.sender.is_closed());
                if pool.len() >= MAX_H2C_POOL_ENTRIES
                    && let Some(oldest_key) = pool
                        .iter()
                        .min_by_key(|(_, entry)| entry.last_used)
                        .map(|(k, _)| k.clone())
                {
                    pool.remove(&oldest_key);
                }
            }
            pool.insert(
                actual_key.clone(),
                PooledH2cEntry {
                    sender: sender.clone(),
                    generation,
                    last_used: Instant::now(),
                },
            );
        }

        if let Err(e) = sender.ready().await {
            self.evict_h2c_pool_entry(&actual_key, generation).await;
            return Err(e.into());
        }
        match sender.send_request(req).await {
            Ok(resp) => Ok(resp),
            Err(e) => {
                self.evict_h2c_pool_entry(&actual_key, generation).await;
                Err(e.into())
            }
        }
    }

    async fn send_idempotent_probe_h2c_once(
        &self,
        uri: &Uri,
        next_hop: &RouteHop,
        service_tag_override: Option<&str>,
        req: Request<EdgeBody>,
    ) -> Result<Response<Incoming>, (anyhow::Error, Option<FabricRouteInstance>)> {
        let dial_addr = uri_to_dial_addr(uri).map_err(|e| (e.into(), None))?;
        let desired_intent = self.resolve_h2c_intent(next_hop, &dial_addr, service_tag_override);
        let target_node_id = desired_intent
            .peer_and_service()
            .map(|(peer, _)| peer.to_owned())
            .unwrap_or_else(|| format!("berth-node-{}", next_hop.node_id));
        let scope = scope_for_link_class(&next_hop.link_class);
        let route_id = make_intent_route_id(
            &format!("berth-hop-{}", self.cfg.node_id),
            &target_node_id,
            &dial_addr,
            LinkDirection::Unidirectional,
            scope,
            &desired_intent,
        );
        let dialed = dial_stream_with_intent_tracked(
            self.fabric.as_deref(),
            &route_id,
            &target_node_id,
            &dial_addr,
            LinkDirection::Unidirectional,
            scope,
            &desired_intent,
            None,
            Duration::from_secs(5),
        )
        .await
        .map_err(|e| (e.into(), None))?;
        let fabric_route = dialed.fabric_route.clone();
        let connected_at = dialed.connected_at;
        let received_any_bytes = Arc::new(AtomicBool::new(false));
        let tracked = FabricTrackedStream::new_probe_observer(
            dialed.stream,
            dialed.stream_lease,
            connected_at,
            Arc::clone(&received_any_bytes),
        );

        let mut h2_builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
        h2_builder.timer(TokioTimer::new());
        let early_drop_instance = |rec: &AtomicBool| -> Option<FabricRouteInstance> {
            if !rec.load(Ordering::Acquire) && connected_at.elapsed() < EARLY_UPSTREAM_DROP_WINDOW {
                fabric_route.clone()
            } else {
                None
            }
        };
        let (mut sender, h2_conn) = match h2_builder.handshake(TokioIo::new(tracked)).await {
            Ok(pair) => pair,
            Err(e) => return Err((e.into(), early_drop_instance(&received_any_bytes))),
        };
        tokio::spawn(async move {
            let _ = h2_conn.await;
        });
        if let Err(e) = sender.ready().await {
            return Err((e.into(), early_drop_instance(&received_any_bytes)));
        }
        match sender.send_request(req).await {
            Ok(resp) => Ok(resp),
            Err(e) => Err((e.into(), early_drop_instance(&received_any_bytes))),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn next_hop_dispatch(
        &self,
        route: &[RouteHop],
        cur_hop_idx: usize,
        path: &str,
        lease_token: &str,
        method: &str,
        target: &str,
        orig_headers: &HeaderMap,
        body: EdgeBody,
        service_tag_override: Option<&str>,
    ) -> anyhow::Result<Response<Incoming>> {
        let next_idx = cur_hop_idx + 1;
        if route.is_empty() || next_idx >= route.len() {
            anyhow::bail!("no next hop in route (len={}, cur={cur_hop_idx})", route.len());
        }
        // Pure intermediate transit forwarding is retired: allow ONLY 2-hop [ingress -> landing]
        // or the tightly-scoped signed 3-hop BRT2 hub handoff [ingress -> brt2_hub -> reverse_tunnel].
        let brt2_hub_handoff = is_signed_brt2_hub_handoff(route, cur_hop_idx);
        let allowed_hop = (cur_hop_idx == 0 && (route.len() == 2 || brt2_hub_handoff))
            || (cur_hop_idx == 1 && brt2_hub_handoff);
        if !allowed_hop {
            anyhow::bail!(
                "transit_forwarding_retired: intermediate Berth transit forwarding is retired (cur_hop={cur_hop_idx}, route_len={}); ingress must route directly to landing via HarborFabric",
                route.len()
            );
        }
        let next_hop = &route[next_idx];
        if cur_hop_idx == 1 && next_hop.link_class != "reverse_tunnel" {
            anyhow::bail!(
                "transit_forwarding_retired: brt2 hub handoff hop 1 may only dispatch to local reverse_tunnel landing"
            );
        }
        let route_hdr = encode_route_header(route)?;
        let req_uri_str = if next_hop.link_class == "reverse_tunnel" {
            format!("http://node-{}.edge.internal{path}", next_hop.node_id)
        } else {
            format!("http://{}{path}", next_hop.addr)
        };
        let uri: Uri = req_uri_str.parse()?;

        let mut builder = Request::builder().method(Method::POST).uri(uri.clone());
        let conn_nominated = connection_nominated_headers(orig_headers);
        for (k, v) in orig_headers {
            let lk = k.as_str().to_ascii_lowercase();
            let preserve_exec_hint = matches!(
                lk.as_str(),
                "x-berth-exec-os" | "x-berth-exec-os-version" | "x-berth-exec-arch"
            );
            if is_hop_by_hop(&lk)
                || (lk.starts_with("x-berth-") && !preserve_exec_hint)
                || conn_nominated.contains(lk.as_str())
            {
                continue;
            }
            builder = builder.header(k.clone(), v.clone());
        }
        builder = builder
            .header(HEADER_ROUTE, route_hdr)
            .header(HEADER_HOP_INDEX, next_idx.to_string())
            .header(HEADER_LEASE, lease_token)
            .header(HEADER_UPSTREAM_METHOD, method);
        if path == TUNNEL_CONNECT_PATH {
            builder = builder.header(HEADER_CONNECT_TARGET, target);
        } else {
            builder = builder.header(HEADER_UPSTREAM_URL, target);
        }

        let fwd_req = builder.body(body)?;
        let header_budget = if path == TUNNEL_EXECUTE_PATH {
            Some(self.cfg.upstream_response_header_timeout() + Duration::from_secs(15))
        } else {
            Some(Duration::from_secs(30))
        };
        let dispatch_fut = async {
            if cur_hop_idx == 1 || next_hop.link_class == "reverse_tunnel" {
                let hub = self
                    .rev_hub
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("reverse tunnel hub unavailable"))?;
                Ok::<_, anyhow::Error>(hub.round_trip(next_hop.node_id, fwd_req).await?)
            } else {
                self.send_h2c_request_pooled(next_hop, &uri, fwd_req, service_tag_override)
                    .await
            }
        };
        match header_budget {
            Some(limit) => tokio::time::timeout(limit, dispatch_fut)
                .await
                .map_err(|_| anyhow::anyhow!("{RELAY_RESPONSE_HEADER_TIMEOUT_MARKER} ({limit:?})"))?,
            None => dispatch_fut.await,
        }
    }

    // ---------- Authenticated Tunnel Hop Verification (Landing + Signed BRT2 Hub Handoff) ----------

    async fn authenticate_tunnel_hop(
        &self,
        headers: &HeaderMap,
    ) -> Result<(AdmittedStream, String, Vec<RouteHop>, usize), Response<EdgeBody>> {
        let (hdr_route, hop_idx) = parse_route_and_hop(headers)?;
        let lease_token = single_bearer_lease(headers)?;
        if lease_token.is_empty() {
            return Err(text_response(401, "missing session lease token"));
        }
        let is_landing_hop = hop_idx == hdr_route.len() - 1;
        let is_brt2_hub_hop = hop_idx == 1 && is_signed_brt2_hub_handoff(&hdr_route, hop_idx);
        if !is_landing_hop && !is_brt2_hub_hop {
            return Err(transit_forwarding_retired_response());
        }
        if is_landing_hop {
            self.check_landing_outbox()?;
        } else if self.rev_hub.is_none() {
            return Err(text_response(503, "reverse tunnel hub unavailable"));
        }
        let expected_landing = if is_landing_hop { self.cfg.node_id } else { 0 };
        let admitted = self
            .gate
            .admit(&lease_token, expected_landing)
            .await
            .map_err(|e| admission_error_response(&e))?;
        let signed_route = admitted.claims().route_chain.clone();
        if signed_route.is_empty() || signed_route != hdr_route {
            return Err(text_response(
                403,
                "tunnel route header conflicts with signed lease route",
            ));
        }
        if hop_idx >= signed_route.len() || signed_route[hop_idx].node_id != self.cfg.node_id {
            return Err(text_response(403, "route hop node mismatch"));
        }
        if is_landing_hop {
            if !self.has_role(ROLE_LANDING) && !self.has_role(ROLE_COMPAT) {
                return Err(text_response(403, "landing/compat role not enabled"));
            }
        } else if !is_signed_brt2_hub_handoff(&signed_route, hop_idx)
            || signed_route[1].node_id != self.cfg.node_id
            || signed_route[2].link_class != "reverse_tunnel"
        {
            return Err(transit_forwarding_retired_response());
        }
        Ok((admitted, lease_token, signed_route, hop_idx))
    }

    // ---------- /edge/v1/execute (Landing + Signed BRT2 Hub Handoff; transit retired) ----------

    async fn handle_tunnel_execute(self: Arc<Self>, req: Request<Incoming>) -> Response<EdgeBody> {
        let headers = req.headers().clone();
        let (admitted, lease_tok, signed_route, hop_idx) =
            match self.authenticate_tunnel_hop(&headers).await {
                Ok(v) => v,
                Err(resp) => return resp,
            };
        if hop_idx < signed_route.len() - 1 {
            if !(hop_idx == 1 && is_signed_brt2_hub_handoff(&signed_route, hop_idx)) {
                return transit_forwarding_retired_response();
            }
            let up_method = match single_header_opt(&headers, HEADER_UPSTREAM_METHOD) {
                Ok(Some(m)) if !m.is_empty() => m,
                Ok(_) => "POST".into(),
                Err(resp) => return resp,
            };
            let up_url = match single_header_opt(&headers, HEADER_UPSTREAM_URL) {
                Ok(Some(u)) if !u.is_empty() => u,
                Ok(_) => return text_response(400, "missing X-Berth-Upstream-URL"),
                Err(resp) => return resp,
            };
            let service_tag_override = (!admitted.claims().service_tag.trim().is_empty())
                .then(|| admitted.claims().service_tag.clone());
            return match self
                .next_hop_dispatch(
                    &signed_route,
                    hop_idx,
                    TUNNEL_EXECUTE_PATH,
                    &lease_tok,
                    &up_method,
                    &up_url,
                    &headers,
                    incoming_to_edge_body(req.into_body()),
                    service_tag_override.as_deref(),
                )
                .await
            {
                Ok(resp) => self.stream_incoming_with_revocation(resp, admitted),
                Err(e) => {
                    warn!("berth-edge[{}] brt2 hub handoff execute failed: {e:#}", self.cfg.node_name);
                    if is_relay_timeout_error(&e) {
                        return json_response(
                            504,
                            &serde_json::json!({
                                "error": {
                                    "code": "relay_response_header_timeout",
                                    "message": "brt2 hub handoff timed out waiting for landing response headers",
                                }
                            }),
                        );
                    }
                    text_response(502, "brt2 hub handoff execute failed")
                }
            };
        }
        let up_method = match single_header_opt(&headers, HEADER_UPSTREAM_METHOD) {
            Ok(Some(m)) if !m.is_empty() => m,
            Ok(_) => "POST".into(),
            Err(resp) => return resp,
        };
        let up_url = match single_header_opt(&headers, HEADER_UPSTREAM_URL) {
            Ok(Some(u)) if !u.is_empty() => u,
            Ok(_) => return text_response(400, "missing X-Berth-Upstream-URL"),
            Err(resp) => return resp,
        };

        // Landing hop: already authenticated & admitted BEFORE reading request body!
        let body_bytes = match tokio::time::timeout(
            Duration::from_secs(30),
            collect_capped(req.into_body(), 16 * 1024 * 1024),
        )
        .await
        {
            Ok(Ok(b)) => b,
            Ok(Err(CollectCappedError::TooLarge(limit))) => {
                return json_response(
                    413,
                    &serde_json::json!({
                        "error": {
                            "code": "request_body_too_large",
                            "message": format!("request stream exceeds limit ({limit} bytes)"),
                        }
                    }),
                );
            }
            Ok(Err(CollectCappedError::Read(e))) => {
                return text_response(400, format!("failed reading request stream: {e}"));
            }
            Ok(Err(CollectCappedError::IdleTimeout)) | Err(_) => {
                return text_response(408, "request stream read timed out");
            }
        };
        self.execute_landing_http_admitted(admitted, &up_method, &up_url, &headers, body_bytes, false)
            .await
    }

    async fn execute_landing_http_inner(
        self: Arc<Self>,
        lease_token: &str,
        up_method_str: &str,
        raw_up_url: &str,
        orig_headers: &HeaderMap,
        body_bytes: Bytes,
        is_failover_retry: bool,
    ) -> Response<EdgeBody> {
        if !self.has_role(ROLE_LANDING) && !self.has_role(ROLE_COMPAT) {
            return text_response(403, "landing/compat role not enabled");
        }
        if let Err(resp) = self.check_landing_outbox() {
            return resp;
        }
        let admitted = match self.gate.admit(lease_token, self.cfg.node_id).await {
            Ok(a) => a,
            Err(e) => return admission_error_response(&e),
        };
        self.execute_landing_http_admitted(
            admitted,
            up_method_str,
            raw_up_url,
            orig_headers,
            body_bytes,
            is_failover_retry,
        )
        .await
    }

    async fn execute_landing_http_admitted(
        self: Arc<Self>,
        admitted: AdmittedStream,
        up_method_str: &str,
        raw_up_url: &str,
        orig_headers: &HeaderMap,
        body_bytes: Bytes,
        is_failover_retry: bool,
    ) -> Response<EdgeBody> {
        let start = Instant::now();
        let header_timeout = self.cfg.upstream_response_header_timeout();
        let header_deadline = start + header_timeout;
        let claims = admitted.claims().clone();

        let header_timeout_resp = |ingress_b: i64| {
            self.record_receipt(&claims, ingress_b, 0, 504, 0, start.elapsed());
            json_response(
                504,
                &serde_json::json!({
                    "error": {
                        "code": "upstream_response_header_timeout",
                        "message": "request exceeded response header deadline before upstream headers arrived",
                    }
                }),
            )
        };

        // Pre-debit ingress bytes BEFORE contacting upstream (and fail closed on 0-byte GETs if grant is exhausted)!
        // Preserve AdmissionError classification (503 landing_grant_authority_unavailable vs 403)
        // on failed grant waits; reserve 504 upstream_response_header_timeout for upstream dispatch!
        let mut ingress_bytes = 0i64;
        if body_bytes.is_empty()
            && let Err(e) = admitted.ensure_grant_capacity_until(header_deadline).await
        {
            self.record_receipt(
                &claims,
                0,
                0,
                e.http_status_and_code().0,
                0,
                start.elapsed(),
            );
            return admission_error_response(&e);
        }
        let chunk_sz = (self.cfg.pre_debit_chunk_size.min(32 * 1024) as usize).max(1024);
        for chunk in body_bytes.chunks(chunk_sz) {
            if let Err(e) = admitted
                .pre_debit_until(chunk.len() as i64, header_deadline)
                .await
            {
                self.record_receipt(
                    &claims,
                    ingress_bytes,
                    0,
                    e.http_status_and_code().0,
                    0,
                    start.elapsed(),
                );
                return admission_error_response(&e);
            }
            ingress_bytes += chunk.len() as i64;
        }

        if Instant::now() >= header_deadline {
            return header_timeout_resp(ingress_bytes);
        }
        let mut cred = match self
            .resolve_upstream_credential_until(&claims, Some(header_deadline))
            .await
        {
            Ok(c) => c,
            Err(e) => {
                if Instant::now() >= header_deadline {
                    return header_timeout_resp(ingress_bytes);
                }
                let (sc, code, client_msg) = match e {
                    CredentialError::Forbidden(_) => (403, "upstream_credential_forbidden", "upstream credential forbidden"),
                    CredentialError::Unavailable(_) => (502, "upstream_credential_unavailable", "upstream credential unavailable"),
                };
                warn!(
                    "berth-edge[{}] upstream credential resolution failed account={}: {e}",
                    self.cfg.node_name, claims.account_id
                );
                self.record_receipt(&claims, ingress_bytes, 0, sc, 0, start.elapsed());
                return json_response(
                    sc,
                    &serde_json::json!({ "error": { "code": code, "message": client_msg } }),
                );
            }
        };

        let raw_method = Method::from_bytes(up_method_str.as_bytes()).unwrap_or(Method::POST);
        let raw_body_for_reprepare = body_bytes.clone();
        let build_prepared = |active_cred: Option<&UpstreamCredentialDto>,
                              req_body: Bytes|
         -> Result<(String, crate::identity::PreparedUpstreamRequest), Response<EdgeBody>> {
            let mut up_url = raw_up_url.to_string();
            if let Some(c) = active_cred {
                if !c.headers.is_empty() && c.base_url.trim().is_empty() {
                    return Err(text_response(
                        403,
                        "upstream credential missing authoritative base_url",
                    ));
                }
                if !c.base_url.is_empty() {
                    match rewrite_url_for_credential_base_with_mode(
                        &up_url,
                        &c.base_url,
                        &c.auth_mode,
                    ) {
                        Ok(rewritten) => up_url = rewritten,
                        Err(e) => {
                            return Err(text_response(
                                403,
                                format!("invalid upstream credential base_url: {e}"),
                            ));
                        }
                    }
                }
            }
            match prepare_landing_http_request(
                raw_method.clone(),
                &up_url,
                orig_headers,
                req_body,
                &claims,
                active_cred,
                is_failover_retry,
            ) {
                Ok(p) => Ok((up_url, p)),
                Err(e) => {
                    let sc = e.status_code();
                    Err(json_response(
                        sc,
                        &serde_json::json!({ "error": { "code": e.code(), "message": e.to_string() } }),
                    ))
                }
            }
        };

        let (mut up_url, mut prepared) = match build_prepared(cred.as_ref(), body_bytes) {
            Ok(v) => v,
            Err(err_resp) => {
                self.record_receipt(
                    &claims,
                    ingress_bytes,
                    0,
                    err_resp.status().as_u16(),
                    0,
                    start.elapsed(),
                );
                return err_resp;
            }
        };

        // Reserve authoritative per-account concurrency permit from Central immediately BEFORE
        // dispatching to the upstream provider (shared atomically with Central gateway slots!).
        let mut pre_dispatch_cancel = admitted.cancel_receiver();
        let account_permit = match self
            .acquire_account_permit_with_wait_until(
                &claims,
                &mut pre_dispatch_cancel,
                Some(header_deadline),
            )
            .await
        {
            Ok(p) => p,
            Err(err_resp) => {
                self.record_receipt(
                    &claims,
                    ingress_bytes,
                    0,
                    err_resp.status().as_u16(),
                    0,
                    start.elapsed(),
                );
                return err_resp;
            }
        };

        // Revalidate cached credential freshness & policy_version AFTER permit queuing so a
        // credential nearing expiry or superseded while waiting in queue is refreshed before dial!
        let cred_stale_against_permit = |cand: Option<&UpstreamCredentialDto>| -> bool {
            cand.is_some_and(|c| {
                let expiring_soon = c.expires_at_unix > 0 && c.expires_at_unix - now_unix() <= 15;
                let policy_changed = account_permit.as_ref().is_some_and(|p| {
                    p.policy_version() > 0
                        && c.policy_version > 0
                        && p.policy_version() != c.policy_version
                });
                expiring_soon || policy_changed
            })
        };
        if cred_stale_against_permit(cred.as_ref()) {
            let mut refreshed_ok = false;
            for _ in 0..2 {
                if Instant::now() >= header_deadline {
                    drop(account_permit);
                    return header_timeout_resp(ingress_bytes);
                }
                self.evict_upstream_credential(&claims.lease_id, claims.account_id);
                match self
                    .resolve_upstream_credential_until(&claims, Some(header_deadline))
                    .await
                {
                    Ok(fresh_cred) => {
                        if cred_stale_against_permit(fresh_cred.as_ref()) {
                            continue;
                        }
                        cred = fresh_cred;
                        refreshed_ok = true;
                        break;
                    }
                    Err(e) => {
                        drop(account_permit);
                        if Instant::now() >= header_deadline {
                            return header_timeout_resp(ingress_bytes);
                        }
                        let (sc, code, client_msg) = match e {
                            CredentialError::Forbidden(_) => (
                                403,
                                "upstream_credential_forbidden",
                                "upstream credential forbidden",
                            ),
                            CredentialError::Unavailable(_) => (
                                502,
                                "upstream_credential_unavailable",
                                "upstream credential unavailable",
                            ),
                        };
                        self.record_receipt(&claims, ingress_bytes, 0, sc, 0, start.elapsed());
                        return json_response(
                            sc,
                            &serde_json::json!({ "error": { "code": code, "message": client_msg } }),
                        );
                    }
                }
            }
            if !refreshed_ok {
                drop(account_permit);
                self.record_receipt(&claims, ingress_bytes, 0, 503, 0, start.elapsed());
                return json_response(
                    503,
                    &serde_json::json!({
                        "error": {
                            "code": "upstream_credential_stale",
                            "message": "refreshed upstream credential remained superseded or near expiry",
                        }
                    }),
                );
            }
            match build_prepared(cred.as_ref(), raw_body_for_reprepare) {
                Ok((new_url, new_prep)) => {
                    up_url = new_url;
                    prepared = new_prep;
                }
                Err(err_resp) => {
                    drop(account_permit);
                    self.record_receipt(
                        &claims,
                        ingress_bytes,
                        0,
                        err_resp.status().as_u16(),
                        0,
                        start.elapsed(),
                    );
                    return err_resp;
                }
            }
        }

        let req_meta = extract_request_meta(&up_url, &prepared.body);
        let agy_bridge = prepared.agy_bridge;

        // Enforce final deadline & revocation check BEFORE constructing or polling upstream dispatch
        // so an expired request can NEVER submit a POST on a ready pooled sender!
        if pre_dispatch_cancel.borrow().is_some() {
            drop(account_permit);
            self.record_receipt(&claims, ingress_bytes, 0, 403, 0, start.elapsed());
            return json_response(403, &serde_json::json!({
                "error": { "code": "lease_revoked", "message": "lease revoked before upstream dispatch" }
            }));
        }
        if header_deadline.saturating_duration_since(Instant::now()).is_zero() {
            drop(account_permit);
            warn!(
                "berth-edge[{}] upstream response header deadline ({:?}) exceeded prior to dispatch account={}",
                self.cfg.node_name, header_timeout, claims.account_id
            );
            self.record_receipt(&claims, ingress_bytes, 0, 504, 0, start.elapsed());
            return json_response(504, &serde_json::json!({
                "error": {
                    "code": "upstream_response_header_timeout",
                    "message": "upstream provider did not return response headers within deadline",
                }
            }));
        }

        let mut pre_permit_lost = account_permit.as_ref().map(|p| p.lost_receiver());
        let up_resp = {
            let do_http_fut = self.upstream.do_http(
                prepared.method,
                &prepared.url,
                prepared.headers,
                prepared.body,
                Some(&claims),
            );
            tokio::select! {
                biased;
                _ = tokio::time::sleep_until(tokio::time::Instant::from_std(header_deadline)) => {
                    drop(account_permit);
                    warn!(
                        "berth-edge[{}] upstream response header deadline ({:?}) exceeded account={}",
                        self.cfg.node_name, header_timeout, claims.account_id
                    );
                    self.record_receipt(&claims, ingress_bytes, 0, 504, 0, start.elapsed());
                    return json_response(504, &serde_json::json!({
                        "error": {
                            "code": "upstream_response_header_timeout",
                            "message": "upstream provider did not return response headers within deadline",
                        }
                    }));
                }
                _ = wait_revoked(&mut pre_dispatch_cancel) => {
                    drop(account_permit);
                    self.record_receipt(&claims, ingress_bytes, 0, 403, 0, start.elapsed());
                    return json_response(403, &serde_json::json!({
                        "error": { "code": "lease_revoked", "message": "lease revoked during upstream dispatch" }
                    }));
                }
                _ = async {
                    if let Some(ref mut prx) = pre_permit_lost {
                        wait_permit_lost(prx).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    drop(account_permit);
                    self.record_receipt(&claims, ingress_bytes, 0, 503, 0, start.elapsed());
                    return json_response(503, &serde_json::json!({
                        "error": { "code": "account_permit_lost", "message": "account concurrency permit expired before upstream headers arrived" }
                    }));
                }
                res = do_http_fut => match res {
                    Ok(r) => r,
                    Err(e) => {
                        drop(account_permit);
                        let sc = match &e {
                            crate::cage::UpstreamError::Ssrf(se) if se.is_policy_forbidden() => 403,
                            _ => 502,
                        };
                        self.record_receipt(&claims, ingress_bytes, 0, sc, 0, start.elapsed());
                        return text_response(sc, format!("upstream error: {e}"));
                    }
                }
            }
        };

        let status = up_resp.status();
        if status == StatusCode::UNAUTHORIZED && cred.is_some() {
            self.evict_upstream_credential(&claims.lease_id, claims.account_id);
        }

        let is_sse = up_resp
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/event-stream"));
        let content_encoding = up_resp
            .headers()
            .get(http::header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let is_compressed = content_encoding
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_some_and(|s| !s.eq_ignore_ascii_case("identity"));

        // Non-streaming Antigravity v1internal bridge transformations (ModelsList / UnaryGenerate).
        if status.is_success()
            && !is_compressed
            && matches!(
                agy_bridge,
                AntigravityBridgeMode::ModelsList | AntigravityBridgeMode::UnaryGenerate
            )
        {
            let idle_timeout = self.cfg.stream_upstream_idle_timeout();
            let raw_body = match collect_agy_unary_body(
                up_resp.into_body(),
                16 * 1024 * 1024,
                idle_timeout,
                &mut pre_dispatch_cancel,
                pre_permit_lost.as_mut(),
            )
            .await
            {
                Ok(b) => b,
                Err(AgyUnaryError::Revoked) => {
                    drop(account_permit);
                    self.record_receipt(&claims, ingress_bytes, 0, 403, 0, start.elapsed());
                    return json_response(403, &serde_json::json!({
                        "error": { "code": "lease_revoked", "message": "lease revoked while collecting upstream response" }
                    }));
                }
                Err(AgyUnaryError::PermitLost) => {
                    drop(account_permit);
                    self.record_receipt(&claims, ingress_bytes, 0, 503, 0, start.elapsed());
                    return json_response(503, &serde_json::json!({
                        "error": { "code": "account_permit_lost", "message": "account permit expired while collecting upstream response" }
                    }));
                }
                Err(AgyUnaryError::IdleTimeout) => {
                    drop(account_permit);
                    self.record_receipt(&claims, ingress_bytes, 0, 504, 0, start.elapsed());
                    return json_response(504, &serde_json::json!({
                        "error": {
                            "code": "upstream_stream_idle_timeout",
                            "message": "upstream timed out while streaming unary response body",
                        }
                    }));
                }
                Err(AgyUnaryError::Read(msg)) => {
                    drop(account_permit);
                    self.record_receipt(&claims, ingress_bytes, 0, 502, 0, start.elapsed());
                    return text_response(502, format!("read upstream response failed: {msg}"));
                }
            };
            let transformed = match agy_bridge {
                AntigravityBridgeMode::ModelsList => transform_v1internal_models_response(&raw_body),
                AntigravityBridgeMode::UnaryGenerate => unwrap_v1internal_unary_response(&raw_body),
                _ => raw_body.to_vec(),
            };
            let debit_res = debit_agy_unary_body(
                &admitted,
                transformed.len() as i64,
                &mut pre_dispatch_cancel,
                pre_permit_lost.as_mut(),
            )
            .await;
            drop(account_permit);
            match debit_res {
                Ok(()) => {}
                Err(AgyUnaryDebitError::Revoked) => {
                    self.record_receipt(&claims, ingress_bytes, 0, 403, 0, start.elapsed());
                    return json_response(403, &serde_json::json!({
                        "error": { "code": "lease_revoked", "message": "lease revoked before delivering upstream response" }
                    }));
                }
                Err(AgyUnaryDebitError::PermitLost) => {
                    self.record_receipt(&claims, ingress_bytes, 0, 503, 0, start.elapsed());
                    return json_response(503, &serde_json::json!({
                        "error": { "code": "account_permit_lost", "message": "account permit expired before delivering upstream response" }
                    }));
                }
                Err(AgyUnaryDebitError::Admission(e)) => {
                    self.record_receipt(
                        &claims,
                        ingress_bytes,
                        0,
                        e.http_status_and_code().0,
                        0,
                        start.elapsed(),
                    );
                    return admission_error_response(&e);
                }
            }
            let mut sniffer = UsageStreamSniffer::new_http(req_meta, false, None);
            sniffer.feed_http_chunk(&transformed);
            let extracted = sniffer.finish();
            let ttft_ms = (start.elapsed().as_millis() as i64).max(1);
            self.record_receipt_with_usage(
                &claims,
                ingress_bytes,
                transformed.len() as i64,
                status.as_u16(),
                ttft_ms,
                start.elapsed(),
                Some(extracted),
            );
            return Response::builder()
                .status(status)
                .header(http::header::CONTENT_TYPE, "application/json")
                .header(HEADER_ACCOUNT_ID, claims.account_id.to_string())
                .header(HEADER_LANDING_NODE, self.cfg.node_name.clone())
                .header(
                    HEADER_CAGE_COHORT,
                    format!(
                        "{}:{}:{}",
                        claims.platform, claims.cohort_country_code, claims.cohort_timezone
                    ),
                )
                .body(full_body(transformed))
                .unwrap();
        }

        let mut resp_builder = Response::builder().status(status);
        for (k, v) in up_resp.headers() {
            // Strip hop-by-hop AND any upstream-spoofed `x-berth-*` control headers!
            if !is_hop_by_hop(k.as_str()) && !is_blocked_upstream_response_header(k.as_str()) {
                resp_builder = resp_builder.header(k.clone(), v.clone());
            }
        }
        resp_builder = resp_builder
            .header(HEADER_ACCOUNT_ID, claims.account_id.to_string())
            .header(HEADER_LANDING_NODE, self.cfg.node_name.clone())
            .header(
                HEADER_CAGE_COHORT,
                format!(
                    "{}:{}:{}",
                    claims.platform, claims.cohort_country_code, claims.cohort_timezone
                ),
            );

        let unwrap_agy_sse =
            status.is_success() && !is_compressed && agy_bridge == AntigravityBridgeMode::StreamGenerate;

        let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, EdgeBodyError>>(32);
        let term_err: Arc<Mutex<Option<EdgeBodyError>>> = Arc::new(Mutex::new(None));
        let term_err_bg = Arc::clone(&term_err);
        let upstream_idle_timeout = self.cfg.stream_upstream_idle_timeout();
        let downstream_write_timeout = self.cfg.stream_downstream_write_timeout();
        let me = Arc::clone(&self);
        tokio::spawn(async move {
            #[derive(Clone, Copy)]
            enum SendOutcome {
                Sent,
                Closed,
                Revoked,
                PermitLost,
                WriteStall,
            }

            let mut admitted = admitted;
            let mut permit_guard = account_permit;
            let mut permit_lost_rx = permit_guard.as_ref().map(|p| p.lost_receiver());
            let mut body_opt = Some(up_resp.into_body());
            let mut egress_bytes = 0i64;
            let mut ttft_ms = 0i64;
            let mut terminal_status = status.as_u16();
            let mut cancel_rx = admitted.cancel_receiver();
            let mut sniffer =
                UsageStreamSniffer::new_http(req_meta, is_sse, content_encoding.as_deref());
            let mut agy_unwrapper = unwrap_agy_sse.then(AntigravitySseUnwrapper::default);
            let mut deferred_trailers: Vec<Frame<Bytes>> = Vec::new();

            loop {
                let frame_opt = {
                    let body = body_opt.as_mut().expect("body active in streaming loop");
                    tokio::select! {
                        biased;
                        _ = tx.closed() => {
                            // Downstream disconnected even on a quiet stream: abort upstream and release permit immediately!
                            if terminal_status < 400 {
                                terminal_status = 499;
                            }
                            break;
                        }
                        _ = wait_revoked(&mut cancel_rx) => {
                            // Drop upstream body & release permit BEFORE best-effort non-blocking SSE notice!
                            drop(body_opt.take());
                            drop(permit_guard.take());
                            admitted.release_grant_slot();
                            if terminal_status < 400 {
                                terminal_status = 403;
                            }
                            if is_sse && !is_compressed {
                                let _ = tx.try_send(Ok(Frame::data(Bytes::from_static(
                                    b"event: error\ndata: {\"code\":\"cage_rebind_required\",\"reason\":\"stream_revoked\"}\n\n"
                                ))));
                            }
                            set_terminal_body_error(
                                &term_err_bg,
                                stream_io_body_error(std::io::ErrorKind::ConnectionAborted, "stream revoked"),
                            );
                            break;
                        }
                        _ = async {
                            if let Some(ref mut prx) = permit_lost_rx {
                                wait_permit_lost(prx).await;
                            } else {
                                std::future::pending::<()>().await;
                            }
                        } => {
                            drop(body_opt.take());
                            drop(permit_guard.take());
                            admitted.release_grant_slot();
                            if terminal_status < 400 {
                                terminal_status = 503;
                            }
                            if is_sse && !is_compressed {
                                let _ = tx.try_send(Ok(Frame::data(Bytes::from_static(
                                    b"event: error\ndata: {\"code\":\"account_permit_lost\",\"reason\":\"permit_lost\"}\n\n"
                                ))));
                            }
                            set_terminal_body_error(
                                &term_err_bg,
                                stream_io_body_error(std::io::ErrorKind::ConnectionAborted, "account permit lost"),
                            );
                            break;
                        }
                        _ = tokio::time::sleep(upstream_idle_timeout) => {
                            drop(body_opt.take());
                            drop(permit_guard.take());
                            admitted.release_grant_slot();
                            if terminal_status < 400 {
                                terminal_status = 504;
                            }
                            warn!(
                                "berth-edge[{}] upstream stream idle timeout ({:?}) account={} orig_status={}",
                                me.cfg.node_name, upstream_idle_timeout, claims.account_id, status.as_u16()
                            );
                            if is_sse && !is_compressed {
                                let _ = tx.try_send(Ok(Frame::data(Bytes::from_static(
                                    b"event: error\ndata: {\"code\":\"upstream_stream_idle_timeout\"}\n\n"
                                ))));
                            }
                            set_terminal_body_error(
                                &term_err_bg,
                                stream_timeout_body_error("upstream stream idle timeout"),
                            );
                            break;
                        }
                        f = body.frame() => f,
                    }
                };
                match frame_opt {
                    Some(Ok(frame)) => {
                        if let Some(data) = frame.data_ref() {
                            if data.is_empty() {
                                continue;
                            }
                            let out_chunk: Bytes = if let Some(ref mut unwrapper) = agy_unwrapper {
                                let unwrapped = unwrapper.push_chunk(data);
                                if unwrapped.is_empty() {
                                    continue;
                                }
                                Bytes::from(unwrapped)
                            } else {
                                data.clone()
                            };
                            if ttft_ms == 0 {
                                ttft_ms = (start.elapsed().as_millis() as i64).max(1);
                            }
                            sniffer.feed_http_chunk(&out_chunk);
                            // Fence grant refill inside cancellation/permit-loss select so slow refill never holds permit past expiry!
                            let debit_res = tokio::select! {
                                biased;
                                _ = tx.closed() => {
                                    if terminal_status < 400 {
                                        terminal_status = 499;
                                    }
                                    None
                                }
                                _ = wait_revoked(&mut cancel_rx) => {
                                    if terminal_status < 400 {
                                        terminal_status = 403;
                                    }
                                    set_terminal_body_error(
                                        &term_err_bg,
                                        stream_io_body_error(std::io::ErrorKind::ConnectionAborted, "stream revoked"),
                                    );
                                    None
                                }
                                _ = async {
                                    if let Some(ref mut prx) = permit_lost_rx {
                                        wait_permit_lost(prx).await;
                                    } else {
                                        std::future::pending::<()>().await;
                                    }
                                } => {
                                    if terminal_status < 400 {
                                        terminal_status = 503;
                                    }
                                    set_terminal_body_error(
                                        &term_err_bg,
                                        stream_io_body_error(std::io::ErrorKind::ConnectionAborted, "account permit lost"),
                                    );
                                    None
                                }
                                res = admitted.pre_debit_up_to_tracked(out_chunk.len() as i64) => Some(res),
                            };
                            let Some(debit_res) = debit_res else {
                                break;
                            };
                            match debit_res {
                                Ok((allowed, debit_id)) => {
                                    let n = (allowed as usize).min(out_chunk.len());
                                    let exhausted = n < out_chunk.len();
                                    if exhausted {
                                        // Exhaustion is already known: drop upstream body, release renewable
                                        // permit, AND release grant concurrency slot BEFORE waiting to enqueue
                                        // the final funded prefix so a backpressured client NEVER retains capacity!
                                        drop(body_opt.take());
                                        drop(permit_guard.take());
                                        admitted.release_grant_slot();
                                    }
                                    if n > 0 {
                                        // Bound downstream send stall so a connected but non-reading client
                                        // releases upstream, permits, and grant slots cleanly while refunding
                                        // any confirmed-unsent WAL debit. Always check permit_lost_rx even
                                        // after early release so already-signaled permit loss cannot be bypassed.
                                        let send_outcome = tokio::select! {
                                            biased;
                                            _ = tx.closed() => SendOutcome::Closed,
                                            _ = wait_revoked(&mut cancel_rx) => SendOutcome::Revoked,
                                            _ = async {
                                                if let Some(ref mut prx) = permit_lost_rx {
                                                    wait_permit_lost(prx).await;
                                                } else {
                                                    std::future::pending::<()>().await;
                                                }
                                            } => SendOutcome::PermitLost,
                                            _ = tokio::time::sleep(downstream_write_timeout) => SendOutcome::WriteStall,
                                            res = tx.send(Ok(Frame::data(out_chunk.slice(..n)))) => {
                                                if res.is_ok() { SendOutcome::Sent } else { SendOutcome::Closed }
                                            }
                                        };
                                        match send_outcome {
                                            SendOutcome::Sent => {
                                                admitted.mark_debit_settled(&debit_id);
                                                egress_bytes += n as i64;
                                            }
                                            other => {
                                                admitted.refund_confirmed_unsent(&debit_id, n as i64);
                                                drop(body_opt.take());
                                                drop(permit_guard.take());
                                                admitted.release_grant_slot();
                                                match other {
                                                    SendOutcome::Closed => {
                                                        if terminal_status < 400 {
                                                            terminal_status = 499;
                                                        }
                                                    }
                                                    SendOutcome::WriteStall => {
                                                        if terminal_status < 400 {
                                                            terminal_status = 504;
                                                        }
                                                        set_terminal_body_error(
                                                            &term_err_bg,
                                                            stream_timeout_body_error("downstream write stall timeout"),
                                                        );
                                                    }
                                                    SendOutcome::Revoked => {
                                                        if terminal_status < 400 {
                                                            terminal_status = 403;
                                                        }
                                                        set_terminal_body_error(
                                                            &term_err_bg,
                                                            stream_io_body_error(std::io::ErrorKind::ConnectionAborted, "stream revoked"),
                                                        );
                                                    }
                                                    SendOutcome::PermitLost => {
                                                        if terminal_status < 400 {
                                                            terminal_status = 503;
                                                        }
                                                        set_terminal_body_error(
                                                            &term_err_bg,
                                                            stream_io_body_error(std::io::ErrorKind::ConnectionAborted, "account permit lost"),
                                                        );
                                                    }
                                                    SendOutcome::Sent => {}
                                                }
                                                break;
                                            }
                                        }
                                    }
                                    if exhausted {
                                        if terminal_status < 400 {
                                            terminal_status = 403;
                                        }
                                        if is_sse && !is_compressed {
                                            let _ = tx.try_send(Ok(Frame::data(Bytes::from_static(
                                                b"event: error\ndata: {\"code\":\"landing_grant_exhausted\"}\n\n"
                                            ))));
                                        }
                                        set_terminal_body_error(
                                            &term_err_bg,
                                            stream_io_body_error(std::io::ErrorKind::PermissionDenied, "landing_grant_exhausted"),
                                        );
                                        break;
                                    }
                                }
                                Err(err) => {
                                    drop(body_opt.take());
                                    drop(permit_guard.take());
                                    admitted.release_grant_slot();
                                    let (err_status, err_code) = err.http_status_and_code();
                                    if terminal_status < 400 {
                                        terminal_status = err_status;
                                    }
                                    if is_sse && !is_compressed {
                                        let notice = format!(
                                            "event: error\ndata: {{\"code\":\"{err_code}\"}}\n\n"
                                        );
                                        let _ = tx.try_send(Ok(Frame::data(Bytes::from(notice))));
                                    }
                                    set_terminal_body_error(
                                        &term_err_bg,
                                        stream_io_body_error(std::io::ErrorKind::Other, err_code),
                                    );
                                    break;
                                }
                            }
                        } else if frame.is_trailers() {
                            if agy_unwrapper.is_some() {
                                // Defer trailers until after buffered Antigravity SSE tail data
                                // is flushed at EOF so frame ordering (DATA before TRAILERS) holds.
                                deferred_trailers.push(frame);
                            } else {
                                let send_outcome = tokio::select! {
                                    biased;
                                    _ = tx.closed() => SendOutcome::Closed,
                                    _ = wait_revoked(&mut cancel_rx) => SendOutcome::Revoked,
                                    _ = async {
                                        if let Some(ref mut prx) = permit_lost_rx {
                                            wait_permit_lost(prx).await;
                                        } else {
                                            std::future::pending::<()>().await;
                                        }
                                    } => SendOutcome::PermitLost,
                                    _ = tokio::time::sleep(downstream_write_timeout) => SendOutcome::WriteStall,
                                    res = tx.send(Ok(frame)) => {
                                        if res.is_ok() { SendOutcome::Sent } else { SendOutcome::Closed }
                                    }
                                };
                                match send_outcome {
                                    SendOutcome::Sent => {}
                                    other => {
                                        drop(body_opt.take());
                                        drop(permit_guard.take());
                                        admitted.release_grant_slot();
                                        match other {
                                            SendOutcome::Closed => {
                                                if terminal_status < 400 {
                                                    terminal_status = 499;
                                                }
                                            }
                                            SendOutcome::WriteStall => {
                                                if terminal_status < 400 {
                                                    terminal_status = 504;
                                                }
                                                set_terminal_body_error(
                                                    &term_err_bg,
                                                    stream_timeout_body_error("downstream write stall timeout"),
                                                );
                                            }
                                            SendOutcome::Revoked => {
                                                if terminal_status < 400 {
                                                    terminal_status = 403;
                                                }
                                                set_terminal_body_error(
                                                    &term_err_bg,
                                                    stream_io_body_error(std::io::ErrorKind::ConnectionAborted, "stream revoked"),
                                                );
                                            }
                                            SendOutcome::PermitLost => {
                                                if terminal_status < 400 {
                                                    terminal_status = 503;
                                                }
                                                set_terminal_body_error(
                                                    &term_err_bg,
                                                    stream_io_body_error(std::io::ErrorKind::ConnectionAborted, "account permit lost"),
                                                );
                                            }
                                            SendOutcome::Sent => {}
                                        }
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    Some(Err(err)) => {
                        drop(body_opt.take());
                        drop(permit_guard.take());
                        admitted.release_grant_slot();
                        if terminal_status < 400 {
                            terminal_status = 502;
                        }
                        warn!(
                            "berth-edge[{}] upstream body stream error account={} orig_status={}: {err}",
                            me.cfg.node_name, claims.account_id, status.as_u16()
                        );
                        if is_sse && !is_compressed {
                            let _ = tx.try_send(Ok(Frame::data(Bytes::from_static(
                                b"event: error\ndata: {\"code\":\"upstream_stream_error\"}\n\n"
                            ))));
                        }
                        set_terminal_body_error(&term_err_bg, Box::new(err) as EdgeBodyError);
                        break;
                    }
                    None => {
                        // Upstream finished: drop upstream body, release account permit, AND
                        // release grant concurrency slot BEFORE flushing final Agy EOF tail!
                        drop(body_opt.take());
                        drop(permit_guard.take());
                        admitted.release_grant_slot();
                        // Check already-signaled permit loss or revocation before flushing EOF tails/trailers.
                        if permit_lost_rx.as_ref().is_some_and(|prx| *prx.borrow()) {
                            if terminal_status < 400 {
                                terminal_status = 503;
                            }
                            set_terminal_body_error(
                                &term_err_bg,
                                stream_io_body_error(std::io::ErrorKind::ConnectionAborted, "account permit lost"),
                            );
                            break;
                        }
                        let mut tail_aborted = false;
                        if let Some(ref mut unwrapper) = agy_unwrapper {
                            let tail = unwrapper.finish();
                            if !tail.is_empty() {
                                sniffer.feed_http_chunk(&tail);
                                let debit_res = tokio::select! {
                                    biased;
                                    _ = tx.closed() => {
                                        if terminal_status < 400 {
                                            terminal_status = 499;
                                        }
                                        tail_aborted = true;
                                        None
                                    }
                                    _ = wait_revoked(&mut cancel_rx) => {
                                        if terminal_status < 400 {
                                            terminal_status = 403;
                                        }
                                        set_terminal_body_error(
                                            &term_err_bg,
                                            stream_io_body_error(std::io::ErrorKind::ConnectionAborted, "stream revoked"),
                                        );
                                        tail_aborted = true;
                                        None
                                    }
                                    _ = async {
                                        if let Some(ref mut prx) = permit_lost_rx {
                                            wait_permit_lost(prx).await;
                                        } else {
                                            std::future::pending::<()>().await;
                                        }
                                    } => {
                                        if terminal_status < 400 {
                                            terminal_status = 503;
                                        }
                                        set_terminal_body_error(
                                            &term_err_bg,
                                            stream_io_body_error(std::io::ErrorKind::ConnectionAborted, "account permit lost"),
                                        );
                                        tail_aborted = true;
                                        None
                                    }
                                    res = admitted.pre_debit_up_to_tracked(tail.len() as i64) => Some(res),
                                };
                                match debit_res {
                                    Some(Ok((allowed, debit_id))) => {
                                        let n = (allowed as usize).min(tail.len());
                                        let partial = n < tail.len();
                                        if n > 0 {
                                            let send_outcome = tokio::select! {
                                                biased;
                                                _ = tx.closed() => SendOutcome::Closed,
                                                _ = wait_revoked(&mut cancel_rx) => SendOutcome::Revoked,
                                                _ = async {
                                                    if let Some(ref mut prx) = permit_lost_rx {
                                                        wait_permit_lost(prx).await;
                                                    } else {
                                                        std::future::pending::<()>().await;
                                                    }
                                                } => SendOutcome::PermitLost,
                                                _ = tokio::time::sleep(downstream_write_timeout) => SendOutcome::WriteStall,
                                                res = tx.send(Ok(Frame::data(Bytes::from(tail[..n].to_vec())))) => {
                                                    if res.is_ok() { SendOutcome::Sent } else { SendOutcome::Closed }
                                                }
                                            };
                                            match send_outcome {
                                                SendOutcome::Sent => {
                                                    admitted.mark_debit_settled(&debit_id);
                                                    egress_bytes += n as i64;
                                                }
                                                other => {
                                                    admitted.refund_confirmed_unsent(&debit_id, n as i64);
                                                    tail_aborted = true;
                                                    match other {
                                                        SendOutcome::Closed => {
                                                            if terminal_status < 400 {
                                                                terminal_status = 499;
                                                            }
                                                        }
                                                        SendOutcome::WriteStall => {
                                                            if terminal_status < 400 {
                                                                terminal_status = 504;
                                                            }
                                                            set_terminal_body_error(
                                                                &term_err_bg,
                                                                stream_timeout_body_error("downstream write stall timeout"),
                                                            );
                                                        }
                                                        SendOutcome::Revoked => {
                                                            if terminal_status < 400 {
                                                                terminal_status = 403;
                                                            }
                                                            set_terminal_body_error(
                                                                &term_err_bg,
                                                                stream_io_body_error(std::io::ErrorKind::ConnectionAborted, "stream revoked"),
                                                            );
                                                        }
                                                        SendOutcome::PermitLost => {
                                                            if terminal_status < 400 {
                                                                terminal_status = 503;
                                                            }
                                                            set_terminal_body_error(
                                                                &term_err_bg,
                                                                stream_io_body_error(std::io::ErrorKind::ConnectionAborted, "account permit lost"),
                                                            );
                                                        }
                                                        SendOutcome::Sent => {}
                                                    }
                                                }
                                            }
                                        }
                                        if !tail_aborted && partial {
                                            tail_aborted = true;
                                            if terminal_status < 400 {
                                                terminal_status = 403;
                                            }
                                            if is_sse && !is_compressed {
                                                let _ = tx.try_send(Ok(Frame::data(Bytes::from_static(
                                                    b"event: error\ndata: {\"code\":\"landing_grant_exhausted\"}\n\n"
                                                ))));
                                            }
                                            set_terminal_body_error(
                                                &term_err_bg,
                                                stream_io_body_error(std::io::ErrorKind::PermissionDenied, "landing_grant_exhausted"),
                                            );
                                        }
                                    }
                                    Some(Err(err)) => {
                                        tail_aborted = true;
                                        let (err_status, err_code) = err.http_status_and_code();
                                        if terminal_status < 400 {
                                            terminal_status = err_status;
                                        }
                                        if is_sse && !is_compressed {
                                            let notice = format!(
                                                "event: error\ndata: {{\"code\":\"{err_code}\"}}\n\n"
                                            );
                                            let _ = tx.try_send(Ok(Frame::data(Bytes::from(notice))));
                                        }
                                        set_terminal_body_error(
                                            &term_err_bg,
                                            stream_io_body_error(std::io::ErrorKind::Other, err_code),
                                        );
                                    }
                                    None => {}
                                }
                            }
                        }
                        if !tail_aborted {
                            for trailer_frame in deferred_trailers.drain(..) {
                                let send_outcome = tokio::select! {
                                    biased;
                                    _ = tx.closed() => SendOutcome::Closed,
                                    _ = wait_revoked(&mut cancel_rx) => SendOutcome::Revoked,
                                    _ = async {
                                        if let Some(ref mut prx) = permit_lost_rx {
                                            wait_permit_lost(prx).await;
                                        } else {
                                            std::future::pending::<()>().await;
                                        }
                                    } => SendOutcome::PermitLost,
                                    _ = tokio::time::sleep(downstream_write_timeout) => SendOutcome::WriteStall,
                                    res = tx.send(Ok(trailer_frame)) => {
                                        if res.is_ok() { SendOutcome::Sent } else { SendOutcome::Closed }
                                    }
                                };
                                match send_outcome {
                                    SendOutcome::Sent => {}
                                    SendOutcome::Closed => {
                                        if terminal_status < 400 {
                                            terminal_status = 499;
                                        }
                                        break;
                                    }
                                    SendOutcome::WriteStall => {
                                        if terminal_status < 400 {
                                            terminal_status = 504;
                                        }
                                        set_terminal_body_error(
                                            &term_err_bg,
                                            stream_timeout_body_error("downstream write stall timeout"),
                                        );
                                        break;
                                    }
                                    SendOutcome::Revoked => {
                                        if terminal_status < 400 {
                                            terminal_status = 403;
                                        }
                                        set_terminal_body_error(
                                            &term_err_bg,
                                            stream_io_body_error(std::io::ErrorKind::ConnectionAborted, "stream revoked"),
                                        );
                                        break;
                                    }
                                    SendOutcome::PermitLost => {
                                        if terminal_status < 400 {
                                            terminal_status = 503;
                                        }
                                        set_terminal_body_error(
                                            &term_err_bg,
                                            stream_io_body_error(std::io::ErrorKind::ConnectionAborted, "account permit lost"),
                                        );
                                        break;
                                    }
                                }
                            }
                        }
                        break;
                    }
                }
            }
            drop(body_opt.take());
            drop(permit_guard.take());
            drop(tx);
            let extracted = sniffer.finish();
            me.record_receipt_with_usage(
                &claims,
                ingress_bytes,
                egress_bytes,
                terminal_status,
                ttft_ms,
                start.elapsed(),
                Some(extracted),
            );
            drop(admitted);
        });

        resp_builder
            .body(channel_body_with_error_slot(rx, term_err))
            .unwrap()
    }

    // ---------- /edge/v1/connect (Landing + Signed BRT2 Hub Handoff; transit retired) ----------

    async fn handle_tunnel_connect(self: Arc<Self>, req: Request<Incoming>) -> Response<EdgeBody> {
        let headers = req.headers().clone();
        let (admitted, lease_tok, signed_route, hop_idx) =
            match self.authenticate_tunnel_hop(&headers).await {
                Ok(v) => v,
                Err(resp) => return resp,
            };
        if hop_idx < signed_route.len() - 1 {
            if !(hop_idx == 1 && is_signed_brt2_hub_handoff(&signed_route, hop_idx)) {
                return transit_forwarding_retired_response();
            }
            let connect_target = match single_header_opt(&headers, HEADER_CONNECT_TARGET) {
                Ok(Some(t)) if !t.is_empty() => t,
                Ok(_) => return text_response(400, "missing X-Berth-Connect-Target"),
                Err(resp) => return resp,
            };
            let service_tag_override = (!admitted.claims().service_tag.trim().is_empty())
                .then(|| admitted.claims().service_tag.clone());
            return match self
                .next_hop_dispatch(
                    &signed_route,
                    hop_idx,
                    TUNNEL_CONNECT_PATH,
                    &lease_tok,
                    "CONNECT",
                    &connect_target,
                    &headers,
                    incoming_to_edge_body(req.into_body()),
                    service_tag_override.as_deref(),
                )
                .await
            {
                Ok(resp) => self.stream_incoming_with_revocation_mode(
                    resp,
                    admitted,
                    RelayStreamMode::ConnectTunnel,
                ),
                Err(e) => {
                    warn!("berth-edge[{}] brt2 hub handoff connect failed: {e:#}", self.cfg.node_name);
                    text_response(502, "brt2 hub handoff connect failed")
                }
            };
        }
        let connect_target = match single_header_opt(&headers, HEADER_CONNECT_TARGET) {
            Ok(Some(t)) if !t.is_empty() => t,
            Ok(_) => return text_response(400, "missing X-Berth-Connect-Target"),
            Err(resp) => return resp,
        };

        let start = Instant::now();
        let claims = admitted.claims().clone();
        if let Err(e) = admitted.ensure_grant_capacity().await {
            self.record_receipt(
                &claims,
                0,
                0,
                e.http_status_and_code().0,
                0,
                start.elapsed(),
            );
            return admission_error_response(&e);
        }

        let target_dialed = match self
            .ssrf_guard
            .dial_validated_public_tcp_tracked(&connect_target)
            .await
        {
            Ok((d, _)) => d,
            Err(e) => {
                let sc = if e.is_policy_forbidden() { 403 } else { 502 };
                self.record_receipt(&claims, 0, 0, sc, 0, start.elapsed());
                return text_response(sc, format!("connect dial error: {e}"));
            }
        };
        let target_conn = target_dialed.stream;
        let _target_lease = target_dialed.stream_lease;

        let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, EdgeBodyError>>(32);
        let me = Arc::clone(&self);
        let mut req_body = req.into_body();
        let chunk_sz = (self.cfg.pre_debit_chunk_size.min(32 * 1024) as usize).max(4096);

        tokio::spawn(async move {
            let _lease_guard = _target_lease;
            let (mut target_r, mut target_w) = target_conn.into_split();
            let mut cancel_rx = admitted.cancel_receiver();
            let ingress_bytes = AtomicI64::new(0);
            let egress_bytes = AtomicI64::new(0);
            let act_c2t = SpliceActivity::new();
            let act_t2c = SpliceActivity::new();

            let c2t = async {
                let mut exit = SpliceDirExit::CleanEof;
                while let Some(frame_res) = req_body.frame().await {
                    let Ok(frame) = frame_res else {
                        exit = SpliceDirExit::Abort;
                        break;
                    };
                    if let Some(data) = frame.data_ref() {
                        if data.is_empty() {
                            continue;
                        }
                        act_c2t.touch();
                        if admitted.pre_debit(data.len() as i64).await.is_err() {
                            exit = SpliceDirExit::Abort;
                            break;
                        }
                        if target_w.write_all(data).await.is_err() {
                            exit = SpliceDirExit::Abort;
                            break;
                        }
                        act_c2t.touch();
                        ingress_bytes.fetch_add(data.len() as i64, Ordering::Relaxed);
                    }
                }
                let _ = target_w.shutdown().await;
                exit
            };

            let t2c = async {
                let mut buf = vec![0u8; chunk_sz];
                let exit = loop {
                    match target_r.read(&mut buf).await {
                        Ok(0) => break SpliceDirExit::CleanEof,
                        Err(_) => break SpliceDirExit::Abort,
                        Ok(n) => {
                            act_t2c.touch();
                            match admitted.pre_debit_up_to(n as i64).await {
                                Ok(allowed) => {
                                    let k = (allowed as usize).min(n);
                                    if k > 0 {
                                        if tx
                                            .send(Ok(Frame::data(Bytes::copy_from_slice(&buf[..k]))))
                                            .await
                                            .is_err()
                                        {
                                            break SpliceDirExit::Abort;
                                        }
                                        act_t2c.touch();
                                        egress_bytes.fetch_add(k as i64, Ordering::Relaxed);
                                    }
                                    if k < n {
                                        break SpliceDirExit::Abort;
                                    }
                                }
                                Err(_) => break SpliceDirExit::Abort,
                            }
                        }
                    }
                };
                drop(tx);
                exit
            };

            run_bidirectional_splice(
                c2t,
                &act_c2t,
                t2c,
                &act_t2c,
                &mut cancel_rx,
                CONNECT_HALF_CLOSE_IDLE_TIMEOUT,
            )
            .await;
            me.record_receipt(
                &claims,
                ingress_bytes.load(Ordering::Relaxed),
                egress_bytes.load(Ordering::Relaxed),
                200,
                0,
                start.elapsed(),
            );
            drop(admitted);
        });

        Response::builder()
            .status(StatusCode::OK)
            .body(channel_body(rx))
            .unwrap()
    }

    // ---------- /edge/v1/ws-bridge (Landing + Signed BRT2 Hub Handoff; transit retired) ----------

    async fn handle_tunnel_ws_bridge(self: Arc<Self>, req: Request<Incoming>) -> Response<EdgeBody> {
        let headers = req.headers().clone();
        let (admitted, lease_tok, signed_route, hop_idx) =
            match self.authenticate_tunnel_hop(&headers).await {
                Ok(v) => v,
                Err(resp) => return resp,
            };
        if hop_idx < signed_route.len() - 1 {
            if !(hop_idx == 1 && is_signed_brt2_hub_handoff(&signed_route, hop_idx)) {
                return transit_forwarding_retired_response();
            }
            let up_url = match single_header_opt(&headers, HEADER_UPSTREAM_URL) {
                Ok(Some(u)) if !u.is_empty() => u,
                Ok(_) => return text_response(400, "missing X-Berth-Upstream-URL"),
                Err(resp) => return resp,
            };
            let service_tag_override = (!admitted.claims().service_tag.trim().is_empty())
                .then(|| admitted.claims().service_tag.clone());
            return match self
                .next_hop_dispatch(
                    &signed_route,
                    hop_idx,
                    TUNNEL_WS_BRIDGE_PATH,
                    &lease_tok,
                    "GET",
                    &up_url,
                    &headers,
                    incoming_to_edge_body(req.into_body()),
                    service_tag_override.as_deref(),
                )
                .await
            {
                Ok(resp) => self.stream_incoming_with_revocation_mode(
                    resp,
                    admitted,
                    RelayStreamMode::WsBridge,
                ),
                Err(e) => {
                    warn!("berth-edge[{}] brt2 hub handoff ws-bridge failed: {e:#}", self.cfg.node_name);
                    text_response(502, "brt2 hub handoff ws-bridge failed")
                }
            };
        }
        let mut up_url = match single_header_opt(&headers, HEADER_UPSTREAM_URL) {
            Ok(Some(u)) if !u.is_empty() => u,
            Ok(_) => return text_response(400, "missing X-Berth-Upstream-URL"),
            Err(resp) => return resp,
        };

        let start = Instant::now();
        let claims = admitted.claims().clone();
        if let Err(e) = admitted.ensure_grant_capacity().await {
            self.record_receipt(
                &claims,
                0,
                0,
                e.http_status_and_code().0,
                0,
                start.elapsed(),
            );
            return admission_error_response(&e);
        }

        let cred = match self.resolve_upstream_credential(&claims).await {
            Ok(c) => c,
            Err(e) => {
                let (sc, client_msg) = match e {
                    CredentialError::Forbidden(_) => (403, "upstream credential forbidden"),
                    CredentialError::Unavailable(_) => (502, "upstream credential unavailable"),
                };
                warn!(
                    "berth-edge[{}] upstream credential resolution failed account={}: {e}",
                    self.cfg.node_name, claims.account_id
                );
                self.record_receipt(&claims, 0, 0, sc, 0, start.elapsed());
                return text_response(sc, client_msg);
            }
        };
        if let Some(ref c) = cred {
            if !c.headers.is_empty() && c.base_url.trim().is_empty() {
                self.record_receipt(&claims, 0, 0, 403, 0, start.elapsed());
                return text_response(403, "upstream credential missing authoritative base_url");
            }
            if !c.base_url.is_empty() {
                match rewrite_url_for_credential_base_with_mode(&up_url, &c.base_url, &c.auth_mode) {
                    Ok(rewritten) => up_url = rewritten,
                    Err(e) => {
                        self.record_receipt(&claims, 0, 0, 403, 0, start.elapsed());
                        return text_response(403, format!("invalid upstream credential base_url: {e}"));
                    }
                }
            }
        }
        let (up_headers, ws_frame_ctx) =
            match prepare_landing_ws_session(&headers, &claims, cred.as_ref()) {
                Ok(v) => v,
                Err(e) => {
                    let sc = e.status_code();
                    self.record_receipt(&claims, 0, 0, sc, 0, start.elapsed());
                    return json_response(
                        sc,
                        &serde_json::json!({ "error": { "code": e.code(), "message": e.to_string() } }),
                    );
                }
            };

        let (up_ws, selected_subproto) = match self
            .upstream
            .dial_websocket(&up_url, &up_headers, Some(&claims))
            .await
        {
            Ok(s) => s,
            Err(crate::cage::UpstreamError::WsRejected {
                status,
                retry_after,
            }) => {
                if status == 401 {
                    self.evict_upstream_credential(&claims.lease_id, claims.account_id);
                }
                self.record_receipt(&claims, 0, 0, status, 0, start.elapsed());
                let mut resp = text_response(
                    status,
                    format!("upstream ws upgrade rejected with status {status}"),
                );
                if let Some(ra) = retry_after
                    && let Ok(val) = HeaderValue::from_str(&ra)
                {
                    resp.headers_mut().insert(http::header::RETRY_AFTER, val);
                }
                return resp;
            }
            Err(e) => {
                let sc = match &e {
                    crate::cage::UpstreamError::Ssrf(se) if se.is_policy_forbidden() => 403,
                    _ => 502,
                };
                self.record_receipt(&claims, 0, 0, sc, 0, start.elapsed());
                return text_response(sc, format!("upstream ws error: {e}"));
            }
        };

        let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, EdgeBodyError>>(32);
        let me = Arc::clone(&self);
        let mut in_reader = IncomingFrameReader::new(req.into_body());

        tokio::spawn(async move {
            let (ws_r, mut ws_w) = tokio::io::split(up_ws);
            let mut ws_br = BufReader::new(ws_r);
            let mut cancel_rx = admitted.cancel_receiver();
            let in_b = AtomicI64::new(0);
            let out_b = AtomicI64::new(0);
            let ttft_ms = AtomicI64::new(0);
            let sniffer = Mutex::new(UsageStreamSniffer::new_ws(extract_request_meta(&up_url, &[])));
            let active_turn_permit: Mutex<Option<ActiveAccountPermit>> = Mutex::new(None);
            let turn_state: Mutex<WsTurnState> = Mutex::new(WsTurnState::default());
            let turn_gen = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let (permit_lost_tx, mut permit_lost_rx) = watch::channel(0u64);

            let (pa_tx, pa_rx) = tokio::sync::oneshot::channel::<()>();
            let pa_tx = Mutex::new(Some(pa_tx));
            let mut c2u_cancel = admitted.cancel_receiver();
            let c2u = async {
                let mut frag_msg_buf: Option<(u8, Vec<u8>)> = None;
                loop {
                    let Ok((op, payload)) = in_reader.read_ws_h2_frame().await else {
                        break;
                    };
                    let opcode = op & 0x0F;
                    // Match proto::write_rfc6455_frame FIN contract so bare opcodes (`0x01`)
                    // from Go ingress peers are treated as final messages immediately instead
                    // of buffering forever for a continuation frame!
                    let is_fin = !((op & 0x40) != 0 && (op & 0x80) == 0);
                    if !payload.is_empty() && opcode != WS_OP_CLOSE {
                        if admitted.pre_debit(payload.len() as i64).await.is_err() {
                            // Release active turn permit & signal abort FIRST so backpressured close writes never stall cleanup!
                            turn_gen.fetch_add(1, Ordering::AcqRel);
                            let _ = active_turn_permit.lock().unwrap_or_else(|e| e.into_inner()).take();
                            if let Some(t) = pa_tx.lock().unwrap_or_else(|e| e.into_inner()).take() {
                                let _ = t.send(());
                            }
                            let mut close_p = WS_CLOSE_CAGE_REBIND.to_be_bytes().to_vec();
                            close_p.extend_from_slice(b"landing_grant_exhausted");
                            let _ = tx.try_send(Ok(Frame::data(Bytes::from(encode_ws_h2_frame(
                                0x80 | WS_OP_CLOSE,
                                &close_p,
                            )))));
                            let _ = tokio::time::timeout(
                                Duration::from_secs(2),
                                write_rfc6455_close(&mut ws_w, 1000, "landing_grant_exhausted", true),
                            ).await;
                            break;
                        }
                        in_b.fetch_add(payload.len() as i64, Ordering::Relaxed);
                    }
                    let mut out_op = op;
                    let mut out_payload = payload;
                    if opcode == 1 || opcode == 2 {
                        if !is_fin {
                            frag_msg_buf = Some((opcode, out_payload));
                            continue;
                        }
                        frag_msg_buf = None;
                    } else if opcode == 0
                        && let Some((orig_op, mut buf)) = frag_msg_buf.take()
                    {
                        if buf.len().saturating_add(out_payload.len())
                            > DEFAULT_MAX_WS_FRAME_BYTES
                        {
                            turn_gen.fetch_add(1, Ordering::AcqRel);
                            let _ = active_turn_permit.lock().unwrap_or_else(|e| e.into_inner()).take();
                            if let Some(t) = pa_tx.lock().unwrap_or_else(|e| e.into_inner()).take() {
                                let _ = t.send(());
                            }
                            break;
                        }
                        buf.extend_from_slice(&out_payload);
                        if !is_fin {
                            frag_msg_buf = Some((orig_op, buf));
                            continue;
                        }
                        out_op = 0x80 | orig_op;
                        out_payload = buf;
                    }
                    if matches!(out_op & 0x0F, 1 | 2) && !out_payload.is_empty() {
                        if let Some(ref ws_ctx) = ws_frame_ctx {
                            match normalize_ws_client_frame(&out_payload, ws_ctx) {
                                Ok(Some(patched)) => out_payload = patched,
                                Ok(None) => {}
                                Err(_) => {
                                    let close_reason = match ws_ctx {
                                        WsFrameContext::Codex(_) => "invalid_client_metadata",
                                        WsFrameContext::OpenAiSiwc => "invalid_ws_frame",
                                    };
                                    turn_gen.fetch_add(1, Ordering::AcqRel);
                                    let _ = active_turn_permit.lock().unwrap_or_else(|e| e.into_inner()).take();
                                    if let Some(t) = pa_tx.lock().unwrap_or_else(|e| e.into_inner()).take() {
                                        let _ = t.send(());
                                    }
                                    let mut close_p = 1008u16.to_be_bytes().to_vec();
                                    close_p.extend_from_slice(close_reason.as_bytes());
                                    let _ = tx.try_send(Ok(Frame::data(Bytes::from(encode_ws_h2_frame(
                                        0x80 | WS_OP_CLOSE,
                                        &close_p,
                                    )))));
                                    let _ = tokio::time::timeout(
                                        Duration::from_secs(2),
                                        write_rfc6455_close(&mut ws_w, 1000, "policy_violation", true),
                                    ).await;
                                    break;
                                }
                            }
                        }
                        if ws_client_frame_starts_turn(&out_payload) {
                            let has_active = active_turn_permit
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .is_some();
                            if has_active {
                                let err_evt = br#"{"type":"error","error":{"type":"rate_limit_error","code":"ws_turn_already_in_flight","message":"another turn is already active on this WebSocket"}}"#;
                                let _ = tx
                                    .send(Ok(Frame::data(Bytes::from(encode_ws_h2_frame(
                                        0x80 | 1,
                                        err_evt,
                                    )))))
                                    .await;
                                continue;
                            }
                            match me.acquire_account_permit_with_wait(&claims, &mut c2u_cancel).await {
                                Ok(Some(p)) => {
                                    *turn_state.lock().unwrap_or_else(|e| e.into_inner()) = WsTurnState::default();
                                    let my_gen = turn_gen.fetch_add(1, Ordering::AcqRel) + 1;
                                    let gen_ref = Arc::clone(&turn_gen);
                                    let mut lrx = p.lost_receiver();
                                    let ltx = permit_lost_tx.clone();
                                    tokio::spawn(async move {
                                        if wait_permit_lost_status(&mut lrx).await {
                                            // Atomic monotonic publish prevents a delayed old watcher
                                            // from overwriting an unread newer turn's permit loss!
                                            ltx.send_if_modified(|cur| {
                                                if my_gen > *cur
                                                    && gen_ref.load(Ordering::Acquire) == my_gen
                                                {
                                                    *cur = my_gen;
                                                    true
                                                } else {
                                                    false
                                                }
                                            });
                                        }
                                    });
                                    *active_turn_permit.lock().unwrap_or_else(|e| e.into_inner()) = Some(p);
                                }
                                Ok(None) => {}
                                Err(err_resp) => {
                                    let code = if err_resp.status() == StatusCode::TOO_MANY_REQUESTS {
                                        "account_concurrency_limited"
                                    } else {
                                        "account_permit_unavailable"
                                    };
                                    let err_evt = serde_json::json!({
                                        "type": "error",
                                        "error": {
                                            "type": "rate_limit_error",
                                            "code": code,
                                            "message": format!("account concurrency permit rejected (HTTP {})", err_resp.status().as_u16()),
                                        }
                                    })
                                    .to_string();
                                    let _ = tx
                                        .send(Ok(Frame::data(Bytes::from(encode_ws_h2_frame(
                                            0x80 | 1,
                                            err_evt.as_bytes(),
                                        )))))
                                        .await;
                                    continue;
                                }
                            }
                        }
                        sniffer
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .feed_ws_client_text(&out_payload);
                    }
                    if opcode == WS_OP_CLOSE {
                        // Release active turn permit BEFORE bounded close-frame forward!
                        turn_gen.fetch_add(1, Ordering::AcqRel);
                        let _ = active_turn_permit.lock().unwrap_or_else(|e| e.into_inner()).take();
                        let _ = tokio::time::timeout(
                            Duration::from_secs(2),
                            write_rfc6455_frame(&mut ws_w, out_op, &out_payload, true),
                        )
                        .await;
                        break;
                    }
                    if write_rfc6455_frame(&mut ws_w, out_op, &out_payload, true)
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            };

            let u2c = async {
                let mut u_frag_msg_buf: Option<(u8, Vec<u8>)> = None;
                loop {
                    let Ok((op, payload)) =
                        read_rfc6455_frame(&mut ws_br, DEFAULT_MAX_WS_FRAME_BYTES).await
                    else {
                        break;
                    };
                    let u_opcode = op & 0x0F;
                    let u_is_fin = (op & 0x80) != 0;
                    if !payload.is_empty() && u_opcode != WS_OP_CLOSE {
                        if ttft_ms.load(Ordering::Relaxed) == 0 {
                            let _ = ttft_ms.compare_exchange(
                                0,
                                (start.elapsed().as_millis() as i64).max(1),
                                Ordering::Relaxed,
                                Ordering::Relaxed,
                            );
                        }
                        if admitted.pre_debit(payload.len() as i64).await.is_err() {
                            turn_gen.fetch_add(1, Ordering::AcqRel);
                            let _ = active_turn_permit.lock().unwrap_or_else(|e| e.into_inner()).take();
                            let mut close_p = WS_CLOSE_CAGE_REBIND.to_be_bytes().to_vec();
                            close_p.extend_from_slice(b"landing_grant_exhausted");
                            let _ = tx.try_send(Ok(Frame::data(Bytes::from(encode_ws_h2_frame(
                                0x80 | WS_OP_CLOSE,
                                &close_p,
                            )))));
                            break;
                        }
                        out_b.fetch_add(payload.len() as i64, Ordering::Relaxed);
                    }
                    // Reassemble BOTH fragmented text (1) AND binary (2) upstream JSON messages
                    // even when the final continuation frame is empty; fail closed on oversize.
                    if matches!(u_opcode, 0..=2) {
                        let mut complete_msg: Option<Vec<u8>> = None;
                        if u_opcode == 1 || u_opcode == 2 {
                            if u_is_fin {
                                u_frag_msg_buf = None;
                                if !payload.is_empty() {
                                    complete_msg = Some(payload.clone());
                                }
                            } else {
                                u_frag_msg_buf = Some((u_opcode, payload.clone()));
                            }
                        } else if let Some((orig_op, mut buf)) = u_frag_msg_buf.take() {
                            if buf.len().saturating_add(payload.len()) > DEFAULT_MAX_WS_FRAME_BYTES {
                                turn_gen.fetch_add(1, Ordering::AcqRel);
                                let _ = active_turn_permit.lock().unwrap_or_else(|e| e.into_inner()).take();
                                break;
                            }
                            buf.extend_from_slice(&payload);
                            if u_is_fin {
                                if !buf.is_empty() {
                                    complete_msg = Some(buf);
                                }
                            } else {
                                u_frag_msg_buf = Some((orig_op, buf));
                            }
                        }
                        if let Some(ref msg) = complete_msg {
                            sniffer
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .feed_ws_server_text(msg);
                            let ended = {
                                let mut ts = turn_state.lock().unwrap_or_else(|e| e.into_inner());
                                ws_server_observe_event(msg, &mut ts)
                            };
                            if ended {
                                turn_gen.fetch_add(1, Ordering::AcqRel);
                                let _ = active_turn_permit
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .take();
                            }
                        }
                    }
                    if u_opcode == WS_OP_CLOSE {
                        // Release active turn permit BEFORE bounded close-frame forward!
                        turn_gen.fetch_add(1, Ordering::AcqRel);
                        let _ = active_turn_permit.lock().unwrap_or_else(|e| e.into_inner()).take();
                        let _ = tokio::time::timeout(
                            Duration::from_secs(2),
                            tx.send(Ok(Frame::data(Bytes::from(encode_ws_h2_frame(
                                op, &payload,
                            ))))),
                        )
                        .await;
                        break;
                    }
                    if tx
                        .send(Ok(Frame::data(Bytes::from(encode_ws_h2_frame(
                            op, &payload,
                        )))))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            };

            let mut close_reason: Option<&'static str> = None;
            tokio::select! {
                _ = tx.closed() => {}
                _ = wait_revoked(&mut cancel_rx) => {
                    close_reason = Some("stream_revoked");
                }
                _ = wait_permit_lost_gen(&mut permit_lost_rx, &turn_gen) => {
                    close_reason = Some("account_permit_lost");
                }
                _ = pa_rx => {}
                _ = c2u => {}
                _ = u2c => {}
            }
            // Release turn permit BEFORE bounded close-frame writes so backpressured relays never stall release!
            turn_gen.fetch_add(1, Ordering::AcqRel);
            let _ = active_turn_permit
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            if let Some(reason) = close_reason {
                let mut close_p = WS_CLOSE_CAGE_REBIND.to_be_bytes().to_vec();
                close_p.extend_from_slice(reason.as_bytes());
                let _ = tokio::time::timeout(
                    Duration::from_secs(2),
                    tx.send(Ok(Frame::data(Bytes::from(encode_ws_h2_frame(0x80 | WS_OP_CLOSE, &close_p))))),
                ).await;
                let _ = tokio::time::timeout(
                    Duration::from_secs(2),
                    write_rfc6455_close(&mut ws_w, WS_CLOSE_CAGE_REBIND, reason, true),
                ).await;
            }
            let extracted = sniffer.into_inner().unwrap_or_else(|e| e.into_inner()).finish();
            me.record_receipt_with_usage(
                &claims,
                in_b.load(Ordering::Relaxed),
                out_b.load(Ordering::Relaxed),
                101,
                ttft_ms.load(Ordering::Relaxed),
                start.elapsed(),
                Some(extracted),
            );
            drop(admitted);
        });

        let mut resp_b = Response::builder().status(StatusCode::OK);
        if let Some(proto) = selected_subproto {
            resp_b = resp_b.header(HEADER_WS_SUBPROTOCOL, proto);
        }
        resp_b.body(channel_body(rx)).unwrap()
    }

    // ---------- Landing OAuth Long-Poll Worker ----------

    pub async fn run_oauth_task_loop(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        let Some(central) = self.central.clone() else {
            return;
        };
        let mut backoff = Duration::from_secs(1);
        loop {
            if *shutdown.borrow() {
                return;
            }
            if !self.has_role(ROLE_LANDING) && !self.has_role(ROLE_COMPAT) {
                tokio::select! {
                    _ = shutdown.changed() => return,
                    _ = tokio::time::sleep(Duration::from_secs(5)) => continue,
                }
            }
            // Never claim more OAuth tasks than available execution slots: if all slots
            // are occupied, wait for at least one execution slot to free before polling!
            if self.oauth_sem.available_permits() == 0 {
                let freed = tokio::select! {
                    _ = shutdown.changed() => return,
                    res = self.oauth_sem.acquire() => res,
                };
                let Ok(probe_permit) = freed else {
                    return;
                };
                drop(probe_permit);
            }
            // Apply bounded backpressure when either execution OR completion-delivery capacity
            // is saturated so stalled /complete RPCs can NEVER accumulate an unbounded queue!
            let avail_exec = self.oauth_sem.available_permits();
            let avail_del = self.oauth_delivery_sem.available_permits();
            if avail_exec == 0 || avail_del == 0 {
                let wait_sem = if avail_del == 0 {
                    Arc::clone(&self.oauth_delivery_sem)
                } else {
                    Arc::clone(&self.oauth_sem)
                };
                tokio::select! {
                    _ = shutdown.changed() => return,
                    permit_res = wait_sem.acquire_owned() => {
                        if permit_res.is_err() {
                            return;
                        }
                    }
                }
                continue;
            }
            let claim_limit = avail_exec.min(avail_del).clamp(1, 8);
            let poll_res = tokio::select! {
                _ = shutdown.changed() => return,
                r = central.poll_oauth_tasks_with_limit(15, claim_limit) => r,
            };
            match poll_res {
                Ok(tasks) => {
                    backoff = Duration::from_secs(1);
                    for task in tasks {
                        // Local belt-and-suspenders dedup alongside Central's atomic single-claim.
                        {
                            let mut set = self.oauth_inflight.lock().unwrap_or_else(|e| e.into_inner());
                            if !set.insert(task.task_id.clone()) {
                                continue;
                            }
                        }
                        // Reserve BOTH execution and completion-delivery permits UPFRONT so
                        // completion retries never accumulate unbounded tasks while still
                        // releasing execution capacity the instant provider I/O completes!
                        let delivery_permit = match Arc::clone(&self.oauth_delivery_sem)
                            .acquire_owned()
                            .await
                        {
                            Ok(p) => p,
                            Err(_) => {
                                self.oauth_inflight
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .remove(&task.task_id);
                                continue;
                            }
                        };
                        let exec_permit = match Arc::clone(&self.oauth_sem).acquire_owned().await {
                            Ok(p) => p,
                            Err(_) => {
                                drop(delivery_permit);
                                self.oauth_inflight
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .remove(&task.task_id);
                                continue;
                            }
                        };
                        let me = Arc::clone(&self);
                        let central_c = Arc::clone(&central);
                        tokio::spawn(async move {
                            let tid = task.task_id.clone();
                            let completion = me.execute_single_oauth_task_only(task).await;
                            // Release execution semaphore IMMEDIATELY after provider execution so
                            // completion delivery retries NEVER occupy OAuth execution capacity!
                            drop(exec_permit);
                            let _delivery_permit = delivery_permit;
                            me.report_oauth_completion(&central_c, &completion).await;
                            me.oauth_inflight
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .remove(&tid);
                        });
                    }
                }
                Err(e) => {
                    warn!("berth-edge[{}] oauth long-poll error: {e:#}", self.cfg.node_name);
                    tokio::select! {
                        _ = shutdown.changed() => return,
                        _ = tokio::time::sleep(backoff) => {
                            backoff = (backoff * 2).min(Duration::from_secs(15));
                        }
                    }
                }
            }
        }
    }

    async fn report_oauth_completion(
        &self,
        central: &CentralClient,
        completion: &OAuthCompletionPayload,
    ) {
        // Retry delivery of the already-computed result without ever re-executing the provider POST!
        for attempt in 0..3 {
            match central
                .complete_oauth_task(
                    &completion.task_id,
                    &completion.claim_id,
                    completion.status_code,
                    &completion.resp_headers,
                    &completion.resp_body_b64,
                    &completion.resp_body,
                    &completion.err_msg,
                    completion.error_phase,
                )
                .await
            {
                Ok(OAuthCompletionOutcome::Accepted | OAuthCompletionOutcome::Duplicate) => return,
                Ok(OAuthCompletionOutcome::ExpiredLate) => {
                    warn!(
                        "berth-edge[{}] OAuth task {} completion arrived after Central timeout (status={}); skipping retries",
                        self.cfg.node_name, completion.task_id, completion.status_code
                    );
                    return;
                }
                Err(e) => {
                    warn!(
                        "berth-edge[{}] complete_oauth_task {} attempt {} failed: {e:#}",
                        self.cfg.node_name,
                        completion.task_id,
                        attempt + 1
                    );
                    if attempt < 2 {
                        tokio::time::sleep(Duration::from_millis(300 * (attempt as u64 + 1))).await;
                    }
                }
            }
        }
    }

    async fn execute_single_oauth_task_only(
        &self,
        task: crate::central::OAuthTaskDto,
    ) -> OAuthCompletionPayload {
        if task.kind == "health_probe" {
            return OAuthCompletionPayload::ok(
                task.task_id,
                task.claim_id,
                200,
                HashMap::new(),
                String::new(),
                "ok".into(),
            );
        }
        if let Err(e) = self.ssrf_guard.validate_http_url(&task.target_url) {
            let sanitized_target = task.target_url.split('?').next().unwrap_or("");
            warn!(
                "berth-edge[{}] blocked OAuth task {} target {}: {e}",
                self.cfg.node_name, task.task_id, sanitized_target
            );
            return OAuthCompletionPayload::err(
                task.task_id,
                task.claim_id,
                403,
                e.to_string(),
                Some("pre_send"),
            );
        }
        let body = if task.body_base64.is_empty() {
            Bytes::new()
        } else {
            match STANDARD.decode(task.body_base64.trim()) {
                Ok(b) => Bytes::from(b),
                Err(e) => {
                    return OAuthCompletionPayload::err(
                        task.task_id,
                        task.claim_id,
                        0,
                        format!("invalid base64: {e}"),
                        Some("pre_send"),
                    );
                }
            }
        };
        let method = if task.method.trim().is_empty() {
            Method::POST
        } else {
            Method::from_bytes(task.method.trim().as_bytes()).unwrap_or(Method::POST)
        };
        let mut headers = HeaderMap::new();
        for (k, v) in &task.headers {
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                headers.insert(hn, hv);
            }
        }
        const OAUTH_DEADLINE_DELIVERY_MARGIN_MS: i64 = 250;
        let tls_profile = TlsProfile::for_oauth(&task.tls_profile);
        let mut timeout = resolve_oauth_timeout(task.timeout_ms);
        if task.deadline_unix_ms > 0 {
            let now_ms = chrono::Utc::now().timestamp_millis();
            let rem_ms = task.deadline_unix_ms - now_ms;
            if rem_ms <= OAUTH_DEADLINE_DELIVERY_MARGIN_MS {
                warn!(
                    "berth-edge[{}] rejecting OAuth task {} with insufficient remaining deadline ({rem_ms}ms <= {OAUTH_DEADLINE_DELIVERY_MARGIN_MS}ms margin)",
                    self.cfg.node_name, task.task_id
                );
                return OAuthCompletionPayload::err(
                    task.task_id,
                    task.claim_id,
                    0,
                    "oauth task expired before provider dispatch".into(),
                    Some("pre_send"),
                );
            }
            timeout = timeout.min(Duration::from_millis(
                (rem_ms - OAUTH_DEADLINE_DELIVERY_MARGIN_MS) as u64,
            ));
        }
        match self
            .upstream
            .do_oauth_http_with_timeout(
                method,
                &task.target_url,
                headers,
                body,
                task.account_id,
                task.cage_epoch,
                &task.accept_language,
                task.follow_redirects,
                tls_profile,
                &task.header_order,
                timeout,
            )
            .await
        {
            Ok(res) => {
                info!(
                    "berth-edge[{}] executed OAuth task {} -> status={} bytes={}",
                    self.cfg.node_name,
                    task.task_id,
                    res.status,
                    res.body.len()
                );
                let b64 = STANDARD.encode(&res.body);
                OAuthCompletionPayload::ok(
                    task.task_id,
                    task.claim_id,
                    res.status,
                    res.headers,
                    b64,
                    String::new(),
                )
            }
            Err(e) => {
                let phase = e.phase();
                warn!(
                    "berth-edge[{}] OAuth task {} failed (phase={phase}): {e}",
                    self.cfg.node_name, task.task_id
                );
                OAuthCompletionPayload::err(
                    task.task_id,
                    task.claim_id,
                    0,
                    e.to_string(),
                    Some(phase),
                )
            }
        }
    }

    // ---------- Authoritative Per-Account Concurrency Permit Acquisition ----------

    fn account_queue(&self, account_id: i64) -> Arc<AccountWaitQueue> {
        let mut map = self
            .account_queues
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.entry(account_id)
            .or_insert_with(|| Arc::new(AccountWaitQueue::new()))
            .clone()
    }

    async fn acquire_account_permit_with_wait(
        &self,
        claims: &SessionLeaseClaims,
        cancel_rx: &mut watch::Receiver<Option<String>>,
    ) -> Result<Option<ActiveAccountPermit>, Response<EdgeBody>> {
        self.acquire_account_permit_with_wait_until(claims, cancel_rx, None)
            .await
    }

    async fn acquire_account_permit_with_wait_until(
        &self,
        claims: &SessionLeaseClaims,
        cancel_rx: &mut watch::Receiver<Option<String>>,
        outer_deadline: Option<Instant>,
    ) -> Result<Option<ActiveAccountPermit>, Response<EdgeBody>> {
        let Some(central) = self.central.clone() else {
            return Ok(None);
        };
        if claims.lease_id.is_empty() || claims.account_id <= 0 {
            return Ok(None);
        }
        let mut rb = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut rb);
        let op_id = format!("op-{}", hex::encode(rb));

        // Start overall wait deadline BEFORE the first acquire RPC so a slow initial RPC
        // cannot silently double the configured wait budget.
        let mut deadline = Instant::now() + ACCOUNT_WAIT_MAX;
        if let Some(outer) = outer_deadline
            && outer < deadline
        {
            deadline = outer;
        }
        // RAII cleanup guard armed BEFORE polling any acquire RPC so lease cancellation,
        // timeout, or future drop (client disconnect mid-RPC) ALWAYS releases any slot
        // that Central may have committed for `op_id`.
        struct PermitAcquireAbandonGuard {
            central: Arc<CentralClient>,
            account_id: i64,
            op_id: String,
            armed: bool,
            /// Set once any attempt with `op_id` encountered an ambiguous outcome (transport
            /// error / timeout / 5xx). A subsequent definitive 403/429 rejection on a retry
            /// MUST NOT disarm compensation owed to that earlier ambiguous attempt!
            had_ambiguous: bool,
        }
        impl PermitAcquireAbandonGuard {
            fn arm(&mut self) {
                self.armed = true;
            }
            fn mark_ambiguous(&mut self) {
                self.had_ambiguous = true;
                self.armed = true;
            }
            fn disarm_acquired(&mut self) {
                self.armed = false;
                self.had_ambiguous = false;
            }
            fn disarm_definitive_non_acquire(&mut self) {
                if !self.had_ambiguous {
                    self.armed = false;
                }
            }
        }
        impl Drop for PermitAcquireAbandonGuard {
            fn drop(&mut self) {
                if self.armed {
                    let c = Arc::clone(&self.central);
                    let account_id = self.account_id;
                    let op_s = self.op_id.clone();
                    tokio::spawn(async move {
                        let _ = c.release_account_permit(account_id, 0, &op_s).await;
                    });
                }
            }
        }
        let mut abandon_guard = PermitAcquireAbandonGuard {
            central: Arc::clone(&central),
            account_id: claims.account_id,
            op_id: op_id.clone(),
            armed: false,
            had_ambiguous: false,
        };

        // Initial attempt (with bounded transient transport retry using the SAME idempotent op_id!).
        let mut transient_retries = 0u32;
        let (sat_max, sat_cur, sat_retry_after) = loop {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(json_response(
                    503,
                    &serde_json::json!({
                        "error": {
                            "code": "account_permit_unavailable",
                            "message": "account concurrency permit authority timed out",
                        }
                    }),
                ));
            }
            let attempt_started = tokio::time::Instant::now();
            // Arm BEFORE polling the acquire RPC so mid-RPC cancellation/drop releases!
            abandon_guard.arm();
            let rpc_res = tokio::select! {
                _ = wait_revoked(cancel_rx) => {
                    return Err(json_response(
                        403,
                        &serde_json::json!({
                            "error": {
                                "code": "lease_revoked",
                                "message": "lease revoked while acquiring account concurrency slot",
                            }
                        }),
                    ));
                }
                r = tokio::time::timeout(
                    rem,
                    central.acquire_account_permit(&claims.lease_id, claims.account_id, &op_id),
                ) => match r {
                    Ok(inner) => inner,
                    Err(_) => {
                        return Err(json_response(
                            503,
                            &serde_json::json!({
                                "error": {
                                    "code": "account_permit_unavailable",
                                    "message": "account concurrency permit authority timed out",
                                }
                            }),
                        ));
                    }
                }
            };
            match rpc_res {
                Ok(Some(dto)) => {
                    abandon_guard.disarm_acquired();
                    return Ok(Some(ActiveAccountPermit::start(
                        central,
                        claims.lease_id.clone(),
                        dto.account_id,
                        dto.parent_account_id,
                        op_id,
                        dto.ttl_seconds,
                        dto.policy_version,
                        attempt_started,
                    )));
                }
                Ok(None) => {
                    abandon_guard.disarm_acquired();
                    return Ok(None);
                }
                Err(PermitError::Forbidden(sc, msg)) => {
                    abandon_guard.disarm_definitive_non_acquire();
                    warn!(
                        "berth-edge[{}] account permit forbidden account={} status={}: {msg}",
                        self.cfg.node_name, claims.account_id, sc
                    );
                    return Err(json_response(
                        sc,
                        &serde_json::json!({
                            "error": {
                                "code": "account_permit_forbidden",
                                "message": "account concurrency permit forbidden",
                            }
                        }),
                    ));
                }
                Err(PermitError::Unavailable(msg)) => {
                    // Preserve compensation obligation across subsequent attempts!
                    abandon_guard.mark_ambiguous();
                    warn!(
                        "berth-edge[{}] account permit authority unavailable account={} attempt={}: {msg}",
                        self.cfg.node_name,
                        claims.account_id,
                        transient_retries + 1
                    );
                    let rem_after = deadline.saturating_duration_since(Instant::now());
                    if transient_retries < 2 && rem_after > Duration::from_millis(300) {
                        transient_retries += 1;
                        let base_ms = 250u64.saturating_mul(1u64 << (transient_retries - 1));
                        let jitter_ms = rand::thread_rng().gen_range(0..=150u64);
                        let backoff = Duration::from_millis(base_ms + jitter_ms).min(rem_after);
                        tokio::select! {
                            _ = wait_revoked(cancel_rx) => {
                                return Err(json_response(
                                    403,
                                    &serde_json::json!({
                                        "error": {
                                            "code": "lease_revoked",
                                            "message": "lease revoked while retrying account permit",
                                        }
                                    }),
                                ));
                            }
                            _ = tokio::time::sleep(backoff) => {}
                        }
                        continue;
                    }
                    return Err(json_response(
                        503,
                        &serde_json::json!({
                            "error": {
                                "code": "account_permit_unavailable",
                                "message": "account concurrency permit authority unavailable",
                            }
                        }),
                    ));
                }
                Err(PermitError::Saturated {
                    max,
                    current,
                    retry_after,
                }) => {
                    // Only disarm if no earlier attempt had an ambiguous outcome.
                    abandon_guard.disarm_definitive_non_acquire();
                    break (max, current, retry_after);
                }
            }
        };

        // Bounded FIFO wait (at most ACCOUNT_WAIT_QUEUE_MAX waiters, bounded by overall `deadline`).
        let queue = self.account_queue(claims.account_id);
        let Ok(_wait_slot) = Arc::clone(&queue.wait_slots).try_acquire_owned() else {
            return Err(account_concurrency_limited_response_with_retry_after(
                sat_max,
                sat_cur,
                sat_retry_after,
            ));
        };
        let _fifo_guard = tokio::select! {
            _ = wait_revoked(cancel_rx) => {
                return Err(json_response(
                    403,
                    &serde_json::json!({
                        "error": {
                            "code": "lease_revoked",
                            "message": "lease revoked while waiting for account concurrency slot",
                        }
                    }),
                ));
            }
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {
                return Err(account_concurrency_limited_response_with_retry_after(
                    sat_max,
                    sat_cur,
                    sat_retry_after,
                ));
            }
            g = queue.fifo_turn.lock() => g,
        };
        let mut last_max = sat_max;
        let mut last_cur = sat_cur;
        let mut last_retry_after = sat_retry_after;
        let mut next_poll_wait = compute_permit_retry_delay(sat_retry_after);
        let mut wait_transient_retries = 0u32;
        loop {
            let now = Instant::now();
            let rem_budget = deadline.saturating_duration_since(now);
            if rem_budget.is_zero() {
                return Err(account_concurrency_limited_response_with_retry_after(
                    last_max,
                    last_cur,
                    last_retry_after,
                ));
            }
            // Honor Central's explicit Retry-After minimum: if it exceeds remaining wait budget,
            // return 429 immediately rather than retrying before Central's requested floor!
            if let Some(min_ra) = last_retry_after
                && min_ra >= rem_budget
            {
                return Err(account_concurrency_limited_response_with_retry_after(
                    last_max,
                    last_cur,
                    Some(min_ra),
                ));
            }
            let sleep_dur = next_poll_wait.min(rem_budget);
            tokio::select! {
                _ = wait_revoked(cancel_rx) => {
                    return Err(json_response(
                        403,
                        &serde_json::json!({
                            "error": {
                                "code": "lease_revoked",
                                "message": "lease revoked while waiting for account concurrency slot",
                            }
                        }),
                    ));
                }
                _ = tokio::time::sleep(sleep_dur) => {}
            }
            let rpc_rem = deadline.saturating_duration_since(Instant::now());
            if rpc_rem.is_zero() {
                return Err(account_concurrency_limited_response_with_retry_after(
                    last_max,
                    last_cur,
                    last_retry_after,
                ));
            }
            let retry_started = tokio::time::Instant::now();
            abandon_guard.arm();
            let rpc_res = tokio::select! {
                _ = wait_revoked(cancel_rx) => {
                    return Err(json_response(
                        403,
                        &serde_json::json!({
                            "error": {
                                "code": "lease_revoked",
                                "message": "lease revoked while acquiring account concurrency slot",
                            }
                        }),
                    ));
                }
                r = tokio::time::timeout(
                    rpc_rem,
                    central.acquire_account_permit(&claims.lease_id, claims.account_id, &op_id),
                ) => match r {
                    Ok(inner) => inner,
                    Err(_) => {
                        return Err(account_concurrency_limited_response_with_retry_after(
                            last_max,
                            last_cur,
                            last_retry_after,
                        ));
                    }
                }
            };
            match rpc_res {
                Ok(Some(dto)) => {
                    abandon_guard.disarm_acquired();
                    return Ok(Some(ActiveAccountPermit::start(
                        central,
                        claims.lease_id.clone(),
                        dto.account_id,
                        dto.parent_account_id,
                        op_id,
                        dto.ttl_seconds,
                        dto.policy_version,
                        retry_started,
                    )));
                }
                Ok(None) => {
                    abandon_guard.disarm_acquired();
                    return Ok(None);
                }
                Err(PermitError::Saturated {
                    max: m,
                    current: c,
                    retry_after,
                }) => {
                    abandon_guard.disarm_definitive_non_acquire();
                    last_max = m;
                    last_cur = c;
                    last_retry_after = retry_after;
                    next_poll_wait = compute_permit_retry_delay(retry_after);
                }
                Err(PermitError::Forbidden(sc, msg)) => {
                    abandon_guard.disarm_definitive_non_acquire();
                    warn!(
                        "berth-edge[{}] account permit forbidden after wait account={} status={}: {msg}",
                        self.cfg.node_name, claims.account_id, sc
                    );
                    return Err(json_response(
                        sc,
                        &serde_json::json!({
                            "error": {
                                "code": "account_permit_forbidden",
                                "message": "account concurrency permit forbidden",
                            }
                        }),
                    ));
                }
                Err(PermitError::Unavailable(msg)) => {
                    // Preserve compensation obligation across subsequent attempts!
                    abandon_guard.mark_ambiguous();
                    warn!(
                        "berth-edge[{}] account permit authority unavailable after wait account={}: {msg}",
                        self.cfg.node_name, claims.account_id
                    );
                    if wait_transient_retries < 2
                        && deadline.saturating_duration_since(Instant::now())
                            > Duration::from_millis(300)
                    {
                        wait_transient_retries += 1;
                        last_retry_after = None;
                        next_poll_wait = Duration::from_millis(
                            250u64.saturating_mul(1u64 << (wait_transient_retries - 1))
                                + rand::thread_rng().gen_range(0..=150u64),
                        );
                        continue;
                    }
                    return Err(json_response(
                        503,
                        &serde_json::json!({
                            "error": {
                                "code": "account_permit_unavailable",
                                "message": "account concurrency permit authority unavailable",
                            }
                        }),
                    ));
                }
            }
        }
    }

    // ---------- Ephemeral RAM-only Upstream Credential Cache (Generation-Aware Singleflight + Bounded SWR) ----------

    async fn resolve_upstream_credential(
        &self,
        claims: &SessionLeaseClaims,
    ) -> Result<Option<UpstreamCredentialDto>, CredentialError> {
        self.resolve_upstream_credential_until(claims, None).await
    }

    async fn resolve_upstream_credential_until(
        &self,
        claims: &SessionLeaseClaims,
        deadline: Option<Instant>,
    ) -> Result<Option<UpstreamCredentialDto>, CredentialError> {
        let Some(central) = self.central.clone() else {
            return Ok(None);
        };
        if claims.lease_id.is_empty() || claims.account_id <= 0 {
            return Ok(None);
        }
        let key = format!("{}:{}", claims.lease_id, claims.account_id);
        let remaining_budget = || -> Duration {
            match deadline {
                Some(dl) => dl.saturating_duration_since(Instant::now()),
                None => Duration::from_secs(15),
            }
        };

        // Loop at most twice: if an eviction supersedes an in-flight fetch on round 0, immediately
        // discard the superseded credential and issue ONE fresh fetch with a brand-new flight_id!
        for _round in 0..2 {
            let now = Instant::now();
            let now_u = now_unix();
            let (flight_id, stale_grace_candidate, mut rx, is_leader) = {
                let mut st = self.cred_state.lock().unwrap_or_else(|e| e.into_inner());
                let mut stale_cand = None;
                if let Some(entry) = st.entries.get(&key) {
                    let hard_rem = if entry.cred.expires_at_unix > 0 {
                        entry.cred.expires_at_unix - now_u
                    } else {
                        i64::MAX
                    };
                    if now < entry.expires_at && hard_rem > 15 {
                        return Ok(Some(entry.cred.clone()));
                    }
                    // Require an explicit positive hard expiry with > 30s headroom for bounded SWR grace!
                    if entry.cred.expires_at_unix > 0 && hard_rem > 30 {
                        stale_cand = Some(entry.cred.clone());
                    }
                }
                if let Some(existing) = st.inflight.get(&key) {
                    (existing.flight_id, stale_cand, existing.rx.clone(), false)
                } else {
                    st.next_flight_id = st.next_flight_id.saturating_add(1);
                    let fid = st.next_flight_id;
                    let (tx, rx) = watch::channel(None);
                    st.inflight.insert(
                        key.clone(),
                        InflightCredFlight {
                            flight_id: fid,
                            tx,
                            rx: rx.clone(),
                        },
                    );
                    (fid, stale_cand, rx, true)
                }
            };

            if !is_leader {
                let waited = if let Some(msg) = rx.borrow().clone() {
                    Some(msg)
                } else {
                    let wait_budget = remaining_budget();
                    if wait_budget.is_zero() {
                        return Err(CredentialError::Unavailable(
                            "credential singleflight deadline exceeded".into(),
                        ));
                    }
                    tokio::time::timeout(wait_budget, async {
                        while rx.changed().await.is_ok() {
                            if let Some(msg) = rx.borrow().clone() {
                                return Some(msg);
                            }
                        }
                        None
                    })
                    .await
                    .ok()
                    .flatten()
                };
                match waited {
                    Some(CredFlightMsg::Superseded) => continue,
                    Some(CredFlightMsg::Result(res)) => return res,
                    None => {
                        let still_same_flight = {
                            let st = self.cred_state.lock().unwrap_or_else(|e| e.into_inner());
                            st.inflight
                                .get(&key)
                                .is_some_and(|f| f.flight_id == flight_id)
                        };
                        if still_same_flight
                            && deadline.is_none_or(|dl| Instant::now() < dl)
                            && let Some(stale) = stale_grace_candidate
                            && stale.expires_at_unix > 0
                            && stale.expires_at_unix - now_unix() > 30
                        {
                            return Ok(Some(stale));
                        }
                        return Err(CredentialError::Unavailable(
                            "credential singleflight waiter timed out".into(),
                        ));
                    }
                }
            }

            struct CredFlightCleanup {
                state: Arc<Mutex<CredCacheState>>,
                key: String,
                flight_id: u64,
            }
            impl Drop for CredFlightCleanup {
                fn drop(&mut self) {
                    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    if st
                        .inflight
                        .get(&self.key)
                        .is_some_and(|f| f.flight_id == self.flight_id)
                    {
                        st.inflight.remove(&self.key);
                    }
                }
            }
            let _cleanup = CredFlightCleanup {
                state: Arc::clone(&self.cred_state),
                key: key.clone(),
                flight_id,
            };

            let fetch_budget = remaining_budget();
            let fetch_res = if fetch_budget.is_zero() {
                Err(CredentialError::Unavailable(
                    "credential fetch deadline exceeded".into(),
                ))
            } else {
                match tokio::time::timeout(
                    fetch_budget,
                    central.fetch_upstream_credential(&claims.lease_id, claims.account_id),
                )
                .await
                {
                    Ok(r) => r,
                    Err(_) => Err(CredentialError::Unavailable(
                        "credential fetch timed out".into(),
                    )),
                }
            };

            // Atomically verify this exact unique `flight_id` is STILL registered in `st.inflight`
            // before publishing into `st.entries` or broadcasting to waiters. Because eviction
            // immediately unregisters `st.inflight` and notifies waiters `Superseded`, a detached
            // stale fetch can NEVER publish or leak regardless of how many unrelated keys are evicted!
            let mut superseded = false;
            let result: CredFetchOutcome = match fetch_res {
                Ok(None) => {
                    let mut st = self.cred_state.lock().unwrap_or_else(|e| e.into_inner());
                    if st
                        .inflight
                        .get(&key)
                        .is_some_and(|f| f.flight_id == flight_id)
                    {
                        if let Some(flight) = st.inflight.remove(&key) {
                            let _ = flight.tx.send(Some(CredFlightMsg::Result(Ok(None))));
                        }
                        Ok(None)
                    } else {
                        superseded = true;
                        Err(CredentialError::Unavailable(
                            "upstream credential superseded by concurrent eviction".into(),
                        ))
                    }
                }
                Ok(Some(cred)) => {
                    let now_after = Instant::now();
                    match compute_credential_cache_ttl(cred.expires_at_unix, now_unix()) {
                        Err(e) => {
                            let mut st = self.cred_state.lock().unwrap_or_else(|e| e.into_inner());
                            if st
                                .inflight
                                .get(&key)
                                .is_some_and(|f| f.flight_id == flight_id)
                                && let Some(flight) = st.inflight.remove(&key)
                            {
                                let _ = flight
                                    .tx
                                    .send(Some(CredFlightMsg::Result(Err(e.clone()))));
                            }
                            Err(e)
                        }
                        Ok(ttl) => {
                            let mut st = self.cred_state.lock().unwrap_or_else(|e| e.into_inner());
                            if st
                                .inflight
                                .get(&key)
                                .is_some_and(|f| f.flight_id == flight_id)
                            {
                                if st.entries.len() > 256 {
                                    st.entries.retain(|_, v| now_after < v.expires_at);
                                }
                                st.entries.insert(
                                    key.clone(),
                                    CachedCred {
                                        cred: cred.clone(),
                                        expires_at: now_after + ttl,
                                    },
                                );
                                if let Some(flight) = st.inflight.remove(&key) {
                                    let _ = flight.tx.send(Some(CredFlightMsg::Result(Ok(Some(
                                        cred.clone(),
                                    )))));
                                }
                                Ok(Some(cred))
                            } else {
                                superseded = true;
                                Err(CredentialError::Unavailable(
                                    "upstream credential superseded by concurrent eviction".into(),
                                ))
                            }
                        }
                    }
                }
                Err(CredentialError::Forbidden(sc)) => {
                    let mut st = self.cred_state.lock().unwrap_or_else(|e| e.into_inner());
                    if st
                        .inflight
                        .get(&key)
                        .is_some_and(|f| f.flight_id == flight_id)
                    {
                        // Only remove cache entry when this flight is STILL the active flight;
                        // a delayed Forbidden from an evicted flight MUST NOT delete a newer
                        // replacement credential published by a successor flight!
                        st.entries.remove(&key);
                        if let Some(flight) = st.inflight.remove(&key) {
                            let _ = flight.tx.send(Some(CredFlightMsg::Result(Err(
                                CredentialError::Forbidden(sc),
                            ))));
                        }
                        Err(CredentialError::Forbidden(sc))
                    } else {
                        superseded = true;
                        Err(CredentialError::Unavailable(
                            "credential denial superseded by concurrent eviction".into(),
                        ))
                    }
                }
                Err(CredentialError::Unavailable(msg)) => {
                    // Bounded stale-while-revalidate grace ONLY when Central is transiently
                    // unavailable, the request still has budget, this `flight_id` was NOT
                    // evicted, AND the cached token has > 30s hard validity remaining.
                    let can_try_swr = deadline.is_none_or(|dl| Instant::now() < dl)
                        && stale_grace_candidate
                            .as_ref()
                            .is_some_and(|s| s.expires_at_unix > 0 && s.expires_at_unix - now_unix() > 30);
                    let mut st = self.cred_state.lock().unwrap_or_else(|e| e.into_inner());
                    if st
                        .inflight
                        .get(&key)
                        .is_some_and(|f| f.flight_id == flight_id)
                    {
                        let out = if can_try_swr
                            && let Some(stale) = stale_grace_candidate
                        {
                            let rem = stale.expires_at_unix - now_unix();
                            let grace_secs = ((rem - 30) as u64).min(30);
                            if grace_secs > 0 {
                                st.entries.insert(
                                    key.clone(),
                                    CachedCred {
                                        cred: stale.clone(),
                                        expires_at: Instant::now() + Duration::from_secs(grace_secs),
                                    },
                                );
                            }
                            warn!(
                                "berth-edge[{}] using bounded SWR credential grace ({}s) for account={} during Central outage: {msg}",
                                self.cfg.node_name, grace_secs, claims.account_id
                            );
                            Ok(Some(stale))
                        } else {
                            Err(CredentialError::Unavailable(msg))
                        };
                        if let Some(flight) = st.inflight.remove(&key) {
                            let _ = flight.tx.send(Some(CredFlightMsg::Result(out.clone())));
                        }
                        out
                    } else {
                        superseded = true;
                        Err(CredentialError::Unavailable(
                            "stale credential superseded by concurrent eviction".into(),
                        ))
                    }
                }
            };

            drop(_cleanup);
            if superseded {
                continue;
            }
            return result;
        }
        Err(CredentialError::Unavailable(
            "upstream credential superseded by repeated eviction".into(),
        ))
    }

    fn evict_upstream_credential(&self, lease_id: &str, account_id: i64) {
        let key = format!("{lease_id}:{account_id}");
        let evicted_tx = {
            let mut st = self.cred_state.lock().unwrap_or_else(|e| e.into_inner());
            st.entries.remove(&key);
            st.inflight.remove(&key).map(|f| f.tx)
        };
        // Immediately wake any waiters on the evicted flight so they retry on a fresh flight!
        if let Some(tx) = evicted_tx {
            let _ = tx.send(Some(CredFlightMsg::Superseded));
        }
    }

    fn record_receipt(
        &self,
        claims: &SessionLeaseClaims,
        in_b: i64,
        out_b: i64,
        status_code: u16,
        ttft_ms: i64,
        dur: Duration,
    ) {
        self.record_receipt_with_usage(claims, in_b, out_b, status_code, ttft_ms, dur, None);
    }

    #[allow(clippy::too_many_arguments)]
    fn record_receipt_with_usage(
        &self,
        claims: &SessionLeaseClaims,
        in_b: i64,
        out_b: i64,
        status_code: u16,
        ttft_ms: i64,
        dur: Duration,
        usage: Option<ExtractedUsage>,
    ) {
        let Some(outbox) = &self.outbox else {
            return;
        };
        let u = usage.unwrap_or_default();
        let req_count = u.request_count.max(1);
        let mut rb = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut rb);
        let receipt_id = format!("rcpt-{}", hex::encode(rb));
        let total_bytes = in_b.checked_add(out_b).unwrap_or(0);
        if let Err(err) = outbox.append(UsageReceipt {
            receipt_id: receipt_id.clone(),
            node_id: self.cfg.node_id,
            lease_id: claims.lease_id.clone(),
            grant_id: claims.grant_id,
            user_id: claims.user_id,
            api_key_id: claims.api_key_id,
            account_id: claims.account_id,
            work_session_id: claims.work_session_id,
            platform: claims.platform.clone(),
            model: u.model,
            input_tokens: u.input_tokens,
            output_tokens: u.output_tokens,
            cache_creation_tokens: u.cache_creation_tokens,
            cache_read_tokens: u.cache_read_tokens,
            stream: u.stream,
            ingress_bytes: in_b,
            egress_bytes: out_b,
            total_bytes,
            request_count: req_count,
            status_code: status_code as i32,
            ttft_ms,
            duration_ms: dur.as_millis() as i64,
            created_at: now_unix(),
        }) {
            let count = self.outbox_write_failures.fetch_add(1, Ordering::Relaxed) + 1;
            error!(
                receipt_id = %receipt_id,
                grant_id = claims.grant_id,
                account_id = claims.account_id,
                failures = count,
                error = %err,
                "failed to durably append landing usage receipt to outbox WAL (outbox degraded; failing closed on future landing admissions)"
            );
        }
    }
}

struct OAuthCompletionPayload {
    task_id: String,
    claim_id: String,
    status_code: u16,
    resp_headers: HashMap<String, Vec<String>>,
    resp_body_b64: String,
    resp_body: String,
    err_msg: String,
    error_phase: Option<&'static str>,
}

impl OAuthCompletionPayload {
    fn ok(
        task_id: String,
        claim_id: String,
        status_code: u16,
        resp_headers: HashMap<String, Vec<String>>,
        resp_body_b64: String,
        resp_body: String,
    ) -> Self {
        Self {
            task_id,
            claim_id,
            status_code,
            resp_headers,
            resp_body_b64,
            resp_body,
            err_msg: String::new(),
            error_phase: None,
        }
    }

    fn err(
        task_id: String,
        claim_id: String,
        status_code: u16,
        err_msg: String,
        error_phase: Option<&'static str>,
    ) -> Self {
        Self {
            task_id,
            claim_id,
            status_code,
            resp_headers: HashMap::new(),
            resp_body_b64: String::new(),
            resp_body: String::new(),
            err_msg,
            error_phase,
        }
    }
}

const RELAY_RESPONSE_HEADER_TIMEOUT_MARKER: &str = "relay_response_header_timeout";

fn is_relay_timeout_error(err: &anyhow::Error) -> bool {
    format!("{err:#}").contains(RELAY_RESPONSE_HEADER_TIMEOUT_MARKER)
}

fn compute_permit_retry_delay(retry_after: Option<Duration>) -> Duration {
    let base = retry_after
        .map(|d| d.max(ACCOUNT_WAIT_POLL))
        .unwrap_or(ACCOUNT_WAIT_POLL);
    let jitter_ms = rand::thread_rng().gen_range(0..=150u64);
    base + Duration::from_millis(jitter_ms)
}

fn account_concurrency_limited_response_with_retry_after(
    max: usize,
    cur: usize,
    retry_after: Option<Duration>,
) -> Response<EdgeBody> {
    let mut resp = account_concurrency_limited_response(max, cur);
    if let Some(ra) = retry_after {
        let secs = ra.as_secs().max(1);
        if let Ok(val) = HeaderValue::from_str(&secs.to_string()) {
            resp.headers_mut().insert(http::header::RETRY_AFTER, val);
        }
    }
    resp
}

#[allow(clippy::large_enum_variant)]
enum FailoverAction {
    Switched {
        token: String,
        route: Vec<RouteHop>,
        claims: Option<SessionLeaseClaims>,
    },
    RebindRequired(Response<EdgeBody>),
}

#[derive(Clone)]
pub struct EdgeHttpService {
    server: Arc<EdgeServer>,
}

impl Service<Request<Incoming>> for EdgeHttpService {
    type Response = Response<EdgeBody>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn call(&self, req: Request<Incoming>) -> Self::Future {
        let srv = Arc::clone(&self.server);
        Box::pin(async move { Ok(srv.handle_request(req).await) })
    }
}

// ---------- Helpers ----------

async fn wait_revoked(rx: &mut watch::Receiver<Option<String>>) {
    if rx.borrow().is_some() {
        return;
    }
    while rx.changed().await.is_ok() {
        if rx.borrow().is_some() {
            return;
        }
    }
    std::future::pending::<()>().await;
}

fn header_str(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
}

fn extract_bearer_lease(headers: &HeaderMap) -> String {
    if let Some(tok) = header_str(headers, HEADER_LEASE).filter(|s| !s.is_empty()) {
        return tok;
    }
    if let Some(auth) = header_str(headers, "authorization")
        && auth.len() >= 7
        && auth[..7].eq_ignore_ascii_case("bearer ")
    {
        return auth[7..].trim().to_string();
    }
    String::new()
}

fn is_websocket_upgrade(headers: &HeaderMap) -> bool {
    let upgrade_ws = header_str(headers, "upgrade")
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    let conn_upgrade = header_str(headers, "connection").is_some_and(|v| {
        v.split(',')
            .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
    });
    upgrade_ws && conn_upgrade
}

fn single_header_opt(
    headers: &HeaderMap,
    name: &str,
) -> Result<Option<String>, Response<EdgeBody>> {
    let mut iter = headers.get_all(name).iter();
    let Some(first) = iter.next() else {
        return Ok(None);
    };
    if iter.next().is_some() {
        return Err(text_response(400, format!("duplicate control header {name}")));
    }
    let val = first
        .to_str()
        .map_err(|_| text_response(400, format!("invalid UTF-8 in header {name}")))?;
    Ok(Some(val.trim().to_string()))
}

fn single_bearer_lease(headers: &HeaderMap) -> Result<String, Response<EdgeBody>> {
    if let Some(tok) = single_header_opt(headers, HEADER_LEASE)?
        && !tok.is_empty()
    {
        return Ok(tok);
    }
    if let Some(auth) = single_header_opt(headers, "authorization")?
        && auth.len() >= 7
        && auth[..7].eq_ignore_ascii_case("bearer ")
    {
        return Ok(auth[7..].trim().to_string());
    }
    Ok(String::new())
}

fn connection_nominated_headers(headers: &HeaderMap) -> HashSet<String> {
    let mut set = HashSet::new();
    for v in headers.get_all(http::header::CONNECTION) {
        if let Ok(s) = v.to_str() {
            for tok in s.split(',') {
                let t = tok.trim().to_ascii_lowercase();
                if !t.is_empty() {
                    set.insert(t);
                }
            }
        }
    }
    set
}

fn parse_route_and_hop(headers: &HeaderMap) -> Result<(Vec<RouteHop>, usize), Response<EdgeBody>> {
    let route_raw = single_header_opt(headers, HEADER_ROUTE)?.unwrap_or_default();
    let route = decode_route_header(&route_raw)
        .map_err(|_| text_response(400, "invalid X-Berth-Route header"))?;
    if route.is_empty() {
        return Err(text_response(400, "empty X-Berth-Route header"));
    }
    let hop_idx = single_header_opt(headers, HEADER_HOP_INDEX)?
        .and_then(|s| s.parse::<usize>().ok())
        .ok_or_else(|| text_response(400, "invalid X-Berth-Hop-Index header"))?;
    if hop_idx >= route.len() {
        return Err(text_response(400, "X-Berth-Hop-Index out of bounds"));
    }
    Ok((route, hop_idx))
}

fn default_provider_base_url(platform: &str, req_path: &str) -> &'static str {
    match platform.trim().to_ascii_lowercase().as_str() {
        "openai" | "codex" => {
            if req_path.starts_with("/backend-api/") {
                "https://chatgpt.com"
            } else {
                "https://api.openai.com"
            }
        }
        "anthropic" | "claude" => "https://api.anthropic.com",
        "antigravity" | "gemini" => {
            if req_path.starts_with("/v1internal") {
                "https://cloudcode-pa.googleapis.com"
            } else {
                "https://generativelanguage.googleapis.com"
            }
        }
        "xai" | "grok" => "https://api.x.ai",
        _ => "",
    }
}

fn is_hop_by_hop(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
            | "content-length"
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RelayStreamMode {
    Http,
    WsBridge,
    ConnectTunnel,
}

impl EdgeServer {
    fn stream_incoming_with_revocation(
        &self,
        resp: Response<Incoming>,
        admitted: AdmittedStream,
    ) -> Response<EdgeBody> {
        self.stream_incoming_with_revocation_mode(resp, admitted, RelayStreamMode::Http)
    }

    fn stream_incoming_with_revocation_mode<B>(
        &self,
        resp: Response<B>,
        admitted: AdmittedStream,
        mode: RelayStreamMode,
    ) -> Response<EdgeBody>
    where
        B: hyper::body::Body<Data = Bytes> + Send + Unpin + 'static,
        B::Error: Into<EdgeBodyError> + Send + 'static,
    {
        let upstream_idle = self.cfg.stream_upstream_idle_timeout() + Duration::from_secs(15);
        let downstream_write = self.cfg.stream_downstream_write_timeout();
        stream_incoming_with_revocation_timed(
            resp,
            admitted,
            mode,
            upstream_idle,
            downstream_write,
        )
    }
}

fn stream_incoming_with_revocation_timed<B>(
    resp: Response<B>,
    admitted: AdmittedStream,
    mode: RelayStreamMode,
    upstream_idle_timeout: Duration,
    downstream_write_timeout: Duration,
) -> Response<EdgeBody>
where
    B: hyper::body::Body<Data = Bytes> + Send + Unpin + 'static,
    B::Error: Into<EdgeBodyError> + Send + 'static,
{
    let status = resp.status();
    let is_ws_bridge = mode == RelayStreamMode::WsBridge;
    let is_duplex_tunnel = matches!(mode, RelayStreamMode::WsBridge | RelayStreamMode::ConnectTunnel);
    let is_sse = !is_duplex_tunnel
        && resp
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/event-stream"));
    let is_compressed = resp
        .headers()
        .get(http::header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_some_and(|s| !s.eq_ignore_ascii_case("identity"));
    let mut builder = Response::builder().status(status);
    for (k, v) in resp.headers() {
        if !is_hop_by_hop(k.as_str()) {
            builder = builder.header(k.clone(), v.clone());
        }
    }
    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, EdgeBodyError>>(32);
    let term_err: Arc<Mutex<Option<EdgeBodyError>>> = Arc::new(Mutex::new(None));
    let term_err_bg = Arc::clone(&term_err);
    tokio::spawn(async move {
        let mut body_opt = Some(resp.into_body());
        let mut cancel_rx = admitted.cancel_receiver();
        let emit_revoked_notice = |tx: &mpsc::Sender<Result<Frame<Bytes>, EdgeBodyError>>| {
            if is_ws_bridge {
                let mut close_p = WS_CLOSE_CAGE_REBIND.to_be_bytes().to_vec();
                close_p.extend_from_slice(b"stream_revoked");
                let _ = tx.try_send(Ok(Frame::data(Bytes::from(encode_ws_h2_frame(
                    0x80 | WS_OP_CLOSE,
                    &close_p,
                )))));
            } else if is_sse && !is_compressed {
                let _ = tx.try_send(Ok(Frame::data(Bytes::from_static(
                    b"event: error\ndata: {\"code\":\"cage_rebind_required\",\"reason\":\"stream_revoked\"}\n\n"
                ))));
            }
        };
        loop {
            let frame_opt = {
                let Some(ref mut body) = body_opt else {
                    break;
                };
                if is_duplex_tunnel {
                    tokio::select! {
                        biased;
                        _ = tx.closed() => {
                            break;
                        }
                        _ = wait_revoked(&mut cancel_rx) => {
                            drop(body_opt.take());
                            emit_revoked_notice(&tx);
                            set_terminal_body_error(
                                &term_err_bg,
                                stream_io_body_error(std::io::ErrorKind::ConnectionAborted, "stream revoked"),
                            );
                            break;
                        }
                        f = body.frame() => f,
                    }
                } else {
                    tokio::select! {
                        biased;
                        _ = tx.closed() => {
                            break;
                        }
                        _ = wait_revoked(&mut cancel_rx) => {
                            drop(body_opt.take());
                            emit_revoked_notice(&tx);
                            set_terminal_body_error(
                                &term_err_bg,
                                stream_io_body_error(std::io::ErrorKind::ConnectionAborted, "stream revoked"),
                            );
                            break;
                        }
                        _ = tokio::time::sleep(upstream_idle_timeout) => {
                            drop(body_opt.take());
                            if is_sse && !is_compressed {
                                let _ = tx.try_send(Ok(Frame::data(Bytes::from_static(
                                    b"event: error\ndata: {\"code\":\"relay_stream_idle_timeout\"}\n\n"
                                ))));
                            }
                            set_terminal_body_error(
                                &term_err_bg,
                                stream_timeout_body_error("relay stream idle timeout"),
                            );
                            break;
                        }
                        f = body.frame() => f,
                    }
                }
            };
            match frame_opt {
                Some(Ok(frame)) => {
                    let send_ok = tokio::select! {
                        biased;
                        _ = tx.closed() => false,
                        _ = wait_revoked(&mut cancel_rx) => {
                            drop(body_opt.take());
                            emit_revoked_notice(&tx);
                            set_terminal_body_error(
                                &term_err_bg,
                                stream_io_body_error(std::io::ErrorKind::ConnectionAborted, "stream revoked"),
                            );
                            false
                        }
                        _ = tokio::time::sleep(downstream_write_timeout) => {
                            drop(body_opt.take());
                            set_terminal_body_error(
                                &term_err_bg,
                                stream_timeout_body_error("relay downstream write stall timeout"),
                            );
                            false
                        }
                        res = tx.send(Ok(frame)) => res.is_ok(),
                    };
                    if !send_ok {
                        break;
                    }
                }
                Some(Err(err)) => {
                    drop(body_opt.take());
                    if is_sse && !is_compressed {
                        let _ = tx.try_send(Ok(Frame::data(Bytes::from_static(
                            b"event: error\ndata: {\"code\":\"upstream_stream_error\"}\n\n"
                        ))));
                    }
                    set_terminal_body_error(&term_err_bg, err.into());
                    break;
                }
                None => break,
            }
        }
        drop(body_opt.take());
        drop(tx);
        drop(admitted);
    });
    builder
        .body(channel_body_with_error_slot(rx, term_err))
        .unwrap()
}

enum CollectCappedError {
    TooLarge(usize),
    Read(String),
    IdleTimeout,
}

impl std::fmt::Display for CollectCappedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge(limit) => write!(f, "body exceeds limit ({limit} bytes)"),
            Self::Read(msg) => f.write_str(msg),
            Self::IdleTimeout => f.write_str("upstream response body idle timeout"),
        }
    }
}

async fn collect_capped(mut body: Incoming, max_bytes: usize) -> Result<Bytes, CollectCappedError> {
    let mut out = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|e| CollectCappedError::Read(e.to_string()))?;
        if let Some(data) = frame.data_ref() {
            if out.len().saturating_add(data.len()) > max_bytes {
                return Err(CollectCappedError::TooLarge(max_bytes));
            }
            out.extend_from_slice(data);
        }
    }
    Ok(Bytes::from(out))
}

async fn collect_capped_with_idle<B>(
    mut body: B,
    max_bytes: usize,
    idle_timeout: Duration,
) -> Result<Bytes, CollectCappedError>
where
    B: hyper::body::Body<Data = Bytes> + Unpin,
    B::Error: std::fmt::Display,
{
    let mut out = Vec::new();
    loop {
        let frame_opt = match tokio::time::timeout(idle_timeout, body.frame()).await {
            Ok(opt) => opt,
            Err(_) => return Err(CollectCappedError::IdleTimeout),
        };
        let Some(frame_res) = frame_opt else {
            break;
        };
        let frame = frame_res.map_err(|e| CollectCappedError::Read(e.to_string()))?;
        if let Some(data) = frame.data_ref() {
            if out.len().saturating_add(data.len()) > max_bytes {
                return Err(CollectCappedError::TooLarge(max_bytes));
            }
            out.extend_from_slice(data);
        }
    }
    Ok(Bytes::from(out))
}

#[derive(Debug)]
enum AgyUnaryError {
    Revoked,
    PermitLost,
    IdleTimeout,
    Read(String),
}

async fn collect_agy_unary_body<B>(
    body: B,
    max_bytes: usize,
    idle_timeout: Duration,
    cancel_rx: &mut watch::Receiver<Option<String>>,
    mut permit_lost_rx: Option<&mut watch::Receiver<bool>>,
) -> Result<Bytes, AgyUnaryError>
where
    B: hyper::body::Body<Data = Bytes> + Unpin,
    B::Error: std::fmt::Display,
{
    if cancel_rx.borrow().is_some() {
        return Err(AgyUnaryError::Revoked);
    }
    if permit_lost_rx.as_ref().is_some_and(|prx| *prx.borrow()) {
        return Err(AgyUnaryError::PermitLost);
    }
    let collected = tokio::select! {
        biased;
        _ = wait_revoked(cancel_rx) => return Err(AgyUnaryError::Revoked),
        _ = async {
            if let Some(prx) = permit_lost_rx.as_deref_mut() {
                wait_permit_lost(prx).await;
            } else {
                std::future::pending::<()>().await;
            }
        } => return Err(AgyUnaryError::PermitLost),
        res = collect_capped_with_idle(body, max_bytes, idle_timeout) => res,
    };
    if cancel_rx.borrow().is_some() {
        return Err(AgyUnaryError::Revoked);
    }
    if permit_lost_rx.as_ref().is_some_and(|prx| *prx.borrow()) {
        return Err(AgyUnaryError::PermitLost);
    }
    match collected {
        Ok(b) => Ok(b),
        Err(CollectCappedError::IdleTimeout) => Err(AgyUnaryError::IdleTimeout),
        Err(e) => Err(AgyUnaryError::Read(e.to_string())),
    }
}

#[derive(Debug)]
enum AgyUnaryDebitError {
    Revoked,
    PermitLost,
    Admission(AdmissionError),
}

async fn debit_agy_unary_body(
    admitted: &AdmittedStream,
    bytes: i64,
    cancel_rx: &mut watch::Receiver<Option<String>>,
    permit_lost_rx: Option<&mut watch::Receiver<bool>>,
) -> Result<(), AgyUnaryDebitError> {
    debit_agy_unary_body_with_after_debit(admitted, bytes, cancel_rx, permit_lost_rx, || {}).await
}

async fn debit_agy_unary_body_with_after_debit(
    admitted: &AdmittedStream,
    bytes: i64,
    cancel_rx: &mut watch::Receiver<Option<String>>,
    mut permit_lost_rx: Option<&mut watch::Receiver<bool>>,
    after_debit: impl FnOnce(),
) -> Result<(), AgyUnaryDebitError> {
    if cancel_rx.borrow().is_some() {
        return Err(AgyUnaryDebitError::Revoked);
    }
    if permit_lost_rx.as_ref().is_some_and(|prx| *prx.borrow()) {
        return Err(AgyUnaryDebitError::PermitLost);
    }
    let debit_res = tokio::select! {
        biased;
        _ = wait_revoked(cancel_rx) => return Err(AgyUnaryDebitError::Revoked),
        _ = async {
            if let Some(prx) = permit_lost_rx.as_deref_mut() {
                wait_permit_lost(prx).await;
            } else {
                std::future::pending::<()>().await;
            }
        } => return Err(AgyUnaryDebitError::PermitLost),
        r = admitted.pre_debit_tracked(bytes) => r,
    };
    after_debit();
    if cancel_rx.borrow().is_some() {
        if let Ok(ref debit_id) = debit_res {
            admitted.refund_confirmed_unsent(debit_id, bytes);
        }
        return Err(AgyUnaryDebitError::Revoked);
    }
    if permit_lost_rx.as_ref().is_some_and(|prx| *prx.borrow()) {
        if let Ok(ref debit_id) = debit_res {
            admitted.refund_confirmed_unsent(debit_id, bytes);
        }
        return Err(AgyUnaryDebitError::PermitLost);
    }
    match debit_res {
        Ok(debit_id) => {
            admitted.mark_debit_settled(&debit_id);
            Ok(())
        }
        Err(e) => Err(AgyUnaryDebitError::Admission(e)),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SpliceDirExit {
    /// Clean EOF from the read side (normal TCP/H2 half-close).
    CleanEof,
    /// Terminal I/O error or landing grant exhaustion requiring immediate cross-cancellation.
    Abort,
}

const CONNECT_HALF_CLOSE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

struct SpliceActivity {
    epoch: Instant,
    last_activity_us: AtomicU64,
}

impl SpliceActivity {
    fn new() -> Self {
        Self {
            epoch: Instant::now(),
            last_activity_us: AtomicU64::new(0),
        }
    }

    fn touch(&self) {
        let elapsed_us = self.epoch.elapsed().as_micros().min(u64::MAX as u128) as u64;
        self.last_activity_us
            .fetch_max(elapsed_us, Ordering::AcqRel);
    }

    fn last_instant(&self) -> Instant {
        self.epoch + Duration::from_micros(self.last_activity_us.load(Ordering::Acquire))
    }
}

async fn wait_until_idle(activity: &SpliceActivity, idle_timeout: Duration) {
    // Anchor idle countdown at the moment half-close begins, then extend on every forwarded chunk.
    activity.touch();
    loop {
        let deadline = activity.last_instant() + idle_timeout;
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return;
        }
        tokio::time::sleep(rem).await;
    }
}

async fn run_bidirectional_splice<F1, F2>(
    dir_a: F1,
    act_a: &SpliceActivity,
    dir_b: F2,
    act_b: &SpliceActivity,
    cancel_rx: &mut watch::Receiver<Option<String>>,
    half_close_idle: Duration,
) where
    F1: Future<Output = SpliceDirExit>,
    F2: Future<Output = SpliceDirExit>,
{
    tokio::pin!(dir_a);
    tokio::pin!(dir_b);

    enum FirstDone {
        Revoked,
        A(SpliceDirExit),
        B(SpliceDirExit),
    }

    let first = tokio::select! {
        _ = wait_revoked(cancel_rx) => FirstDone::Revoked,
        res = &mut dir_a => FirstDone::A(res),
        res = &mut dir_b => FirstDone::B(res),
    };

    match first {
        FirstDone::Revoked
        | FirstDone::A(SpliceDirExit::Abort)
        | FirstDone::B(SpliceDirExit::Abort) => {}
        FirstDone::A(SpliceDirExit::CleanEof) => {
            tokio::select! {
                _ = wait_revoked(cancel_rx) => {}
                _ = &mut dir_b => {}
                _ = wait_until_idle(act_b, half_close_idle) => {}
            }
        }
        FirstDone::B(SpliceDirExit::CleanEof) => {
            tokio::select! {
                _ = wait_revoked(cancel_rx) => {}
                _ = &mut dir_a => {}
                _ = wait_until_idle(act_a, half_close_idle) => {}
            }
        }
    }
}

async fn splice_upgraded_with_target<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    upgraded: T,
    target: tokio::net::TcpStream,
    admitted: &AdmittedStream,
) -> (i64, i64) {
    let (mut cr, mut cw) = tokio::io::split(upgraded);
    let (mut tr, mut tw) = target.into_split();
    let mut cancel_rx = admitted.cancel_receiver();
    let in_bytes = AtomicI64::new(0);
    let out_bytes = AtomicI64::new(0);
    let act_c2t = SpliceActivity::new();
    let act_t2c = SpliceActivity::new();

    let c2t = async {
        let mut buf = [0u8; 32 * 1024];
        let exit = loop {
            match cr.read(&mut buf).await {
                Ok(0) => break SpliceDirExit::CleanEof,
                Err(_) => break SpliceDirExit::Abort,
                Ok(n) => {
                    act_c2t.touch();
                    if admitted.pre_debit(n as i64).await.is_err() {
                        break SpliceDirExit::Abort;
                    }
                    if tw.write_all(&buf[..n]).await.is_err() {
                        break SpliceDirExit::Abort;
                    }
                    act_c2t.touch();
                    in_bytes.fetch_add(n as i64, Ordering::Relaxed);
                }
            }
        };
        let _ = tw.shutdown().await;
        exit
    };
    let t2c = async {
        let mut buf = [0u8; 32 * 1024];
        let exit = loop {
            match tr.read(&mut buf).await {
                Ok(0) => break SpliceDirExit::CleanEof,
                Err(_) => break SpliceDirExit::Abort,
                Ok(n) => {
                    act_t2c.touch();
                    match admitted.pre_debit_up_to(n as i64).await {
                        Ok(allowed) => {
                            let k = (allowed as usize).min(n);
                            if k > 0 {
                                if cw.write_all(&buf[..k]).await.is_err() {
                                    break SpliceDirExit::Abort;
                                }
                                act_t2c.touch();
                                out_bytes.fetch_add(k as i64, Ordering::Relaxed);
                            }
                            if k < n {
                                break SpliceDirExit::Abort;
                            }
                        }
                        Err(_) => break SpliceDirExit::Abort,
                    }
                }
            }
        };
        let _ = cw.shutdown().await;
        exit
    };

    run_bidirectional_splice(
        c2t,
        &act_c2t,
        t2c,
        &act_t2c,
        &mut cancel_rx,
        CONNECT_HALF_CLOSE_IDLE_TIMEOUT,
    )
    .await;
    (
        in_bytes.load(Ordering::Relaxed),
        out_bytes.load(Ordering::Relaxed),
    )
}

struct IncomingFrameReader {
    body: Incoming,
    buf: Vec<u8>,
}

impl IncomingFrameReader {
    fn new(body: Incoming) -> Self {
        Self {
            body,
            buf: Vec::new(),
        }
    }

    async fn read_exact(&mut self, n: usize) -> anyhow::Result<Vec<u8>> {
        while self.buf.len() < n {
            match self.body.frame().await {
                Some(Ok(frame)) => {
                    if let Some(data) = frame.data_ref() {
                        self.buf.extend_from_slice(data);
                    }
                }
                Some(Err(e)) => return Err(e.into()),
                None => anyhow::bail!("unexpected EOF"),
            }
        }
        let rest = self.buf.split_off(n);
        let out = std::mem::replace(&mut self.buf, rest);
        Ok(out)
    }

    async fn read_ws_h2_frame(&mut self) -> anyhow::Result<(u8, Vec<u8>)> {
        let hdr = self.read_exact(5).await?;
        let op = hdr[0];
        let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        if len > DEFAULT_MAX_WS_FRAME_BYTES {
            anyhow::bail!("ws-over-h2 frame too large: {len}");
        }
        let payload = if len == 0 {
            Vec::new()
        } else {
            self.read_exact(len).await?
        };
        Ok((op, payload))
    }
}

/// Returns `true` ONLY for the tightly-scoped, Central Ed25519-signed 3-hop Reverse-Tunnel Hub
/// handoff: `[ingress (direct) -> brt2_hub (direct via HarborFabric) -> landing (reverse_tunnel)]`.
/// All other multi-hop / intermediate transit chains remain permanently retired (`HTTP 410`).
fn is_signed_brt2_hub_handoff(route: &[RouteHop], hop_idx: usize) -> bool {
    route.len() == 3
        && route[1].link_class != "reverse_tunnel"
        && route[2].link_class == "reverse_tunnel"
        && (hop_idx == 0 || hop_idx == 1)
}

fn transit_forwarding_retired_response() -> Response<EdgeBody> {
    json_response(
        410,
        &serde_json::json!({
            "error": {
                "code": "transit_forwarding_retired",
                "message": "intermediate Berth transit forwarding is retired; ingress must route directly to landing via HarborFabric"
            }
        }),
    )
}

/// Applies an authoritative Central [`HeartbeatResult`] snapshot onto runtime edge state with
/// explicit empty-collection clear semantics (`Option<Vec<...>>`):
/// - `Some(vec![])` for `probe_targets` clears all obsolete probe targets.
/// - `Some(vec![])` for `node_roles` clears all obsolete roles (e.g., retired `transit`).
/// - Authoritative `peer_roles` or `probe_targets` replaces `allowed_hub_node_ids` even when empty
///   so retired hubs are removed instead of sticking forever.
#[allow(clippy::too_many_arguments)]
pub fn apply_heartbeat_config_snapshot(
    node_id: i64,
    node_name: &str,
    dial_addr: &str,
    explicit_hub_ids: &[i64],
    fabric_hub_ids: &[i64],
    srv: &EdgeServer,
    prober: &PeerProber,
    rev_hub: Option<&ReverseTunnelHub>,
    rev_client: Option<&ReverseTunnelClient>,
    res: HeartbeatResult,
) -> bool {
    let limits_map = res.grant_limits.map(|raw_limits| {
        raw_limits
            .into_iter()
            .map(|gl| {
                (
                    gl.grant_id,
                    crate::admission::GrantLimits {
                        max_concurrency: gl.max_concurrency,
                        max_rpm: gl.max_rpm,
                    },
                )
            })
            .collect()
    });
    if let Err(e) = srv
        .gate()
        .update_snapshot_and_grant_limits(res.revocation_snapshot, limits_map)
    {
        warn!(
            "berth-edge[{node_name}] rejecting outdated/invalid heartbeat snapshot (skipping topology/role mutation): {e}"
        );
        return false;
    }

    // Only clear/replace dynamically discovered hubs when authoritative `peer_roles` were
    // supplied, non-empty `probe_targets` were returned, or explicit/Fabric pins exist.
    let authoritative_hub_snapshot = res.peer_roles.is_some()
        || res.probe_targets.as_ref().is_some_and(|v| !v.is_empty())
        || !explicit_hub_ids.is_empty()
        || !fabric_hub_ids.is_empty();
    if let Some(c) = rev_client
        && authoritative_hub_snapshot
    {
        let probe_slice = res.probe_targets.as_deref().unwrap_or(&[]);
        let allowed_hubs = derive_allowed_hub_node_ids(
            node_id,
            dial_addr,
            explicit_hub_ids,
            fabric_hub_ids,
            res.peer_roles.as_ref(),
            probe_slice,
        );
        c.update_allowed_hub_node_ids(allowed_hubs);
    }

    if let Some(targets) = res.probe_targets {
        prober.update_targets(targets);
    }

    if let Some(raw_keys) = res.peer_public_keys {
        let mut parsed = HashMap::new();
        for (id, raw) in raw_keys {
            if let Ok(pk) = parse_ed25519_public_key(&raw) {
                parsed.insert(id, pk);
            }
        }
        if let Some(h) = rev_hub {
            h.update_peer_keys(parsed.clone());
        }
        if let Some(c) = rev_client {
            c.update_peer_keys(parsed);
        }
    }

    if let Some(roles) = res.node_roles {
        let prev = srv.roles();
        if srv.apply_runtime_roles(roles) {
            info!(
                "berth-edge[{node_name}] runtime roles updated: {prev:?} -> {:?}",
                srv.roles()
            );
        }
    }
    true
}

const MAX_FAILOVER_403_INSPECT_BYTES: usize = 64 * 1024;
const MAX_FAILOVER_403_CENTRAL_SNIPPET_BYTES: usize = 4096;
const FAILOVER_403_COLLECT_TIMEOUT: Duration = Duration::from_secs(5);

const ACCOUNT_LEVEL_403_EXACT_CODES: &[&str] = &[
    "oauth_org_not_allowed",
    "organization_disabled",
    "account_suspended",
    "account_disabled",
    "account_banned",
    "api_key_revoked",
    "invalid_api_key",
    "subscription_inactive",
    "subscription_expired",
    "subscription_canceled",
    "subscription_cancelled",
    "grok_oauth_entitlement_denied",
    "insufficient_quota",
    "billing_hard_limit",
    "billing_hard_limit_reached",
];

const NON_ACCOUNT_403_EXCLUSION_MARKERS: &[&str] = &[
    "usage policy",
    "safety policy",
    "content policy",
    "content filter",
    "moderation",
    "access to model",
    "access to this model",
    "model is not allowed",
    "model is not available",
    "does not have access to model",
    "not have access to the model",
    "unsupported model",
    "model_not_found",
    "claude-opus",
    "claude-sonnet",
    "claude-haiku",
    "gpt-4",
    "gpt-5",
    "o1-",
    "o3-",
    "insufficient scope",
    "missing scope",
    "read-only",
    "ip address",
    "region not supported",
    "country, region, or territory not supported",
];

const ACCOUNT_LEVEL_403_MESSAGE_MARKERS: &[&str] = &[
    "oauth_org_not_allowed",
    "oauth authentication is currently not allowed",
    "oauth is not allowed for this organization",
    "does not have access to claude code",
    "does not have an active subscription",
    "can't use your claude subscription",
    "plan has ended",
    "payment is past due",
    "subscription_inactive",
    "subscription_expired",
    "subscription_canceled",
    "subscription_cancelled",
    "subscription has ended",
    "subscription has expired",
    "subscription is inactive",
    "subscription is past due",
    "active subscription required",
    "grok_oauth_entitlement_denied",
    "credit balance is too low",
    "insufficient_quota",
    "billing_hard_limit",
    "account_suspended",
    "account suspended",
    "account has been suspended",
    "account_disabled",
    "account has been disabled",
    "account is disabled",
    "organization has been disabled",
    "organization_disabled",
    "api_key_revoked",
    "invalid_api_key",
    "invalid api key",
    "invalid x-api-key",
    "account_banned",
    "your account has been banned",
];

fn is_cloudflare_403_marker(text: &str) -> bool {
    text.contains("cloudflare")
        || text.contains("cf-ray")
        || text.contains("attention required")
        || text.contains("just a moment")
        || text.contains("error 1020")
}

/// Recursive Cloudflare bot-block JSON parity with Central `containsCloudflareBotBlockCode`.
fn contains_cloudflare_bot_block_code(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Object(map) => {
            let cloudflare_error = map
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("cloudflare_error") && v.as_bool() == Some(true));
            for (k, v) in map {
                if k.eq_ignore_ascii_case("error_name")
                    && v.as_str()
                        .is_some_and(|s| s.trim().eq_ignore_ascii_case("browser_signature_banned"))
                {
                    return true;
                }
                if cloudflare_error
                    && (k.eq_ignore_ascii_case("code") || k.eq_ignore_ascii_case("error_code"))
                {
                    let is_1010 = v.as_i64() == Some(1010)
                        || v.as_u64() == Some(1010)
                        || v.as_f64() == Some(1010.0)
                        || v.as_str().is_some_and(|s| s.trim() == "1010");
                    if is_1010 {
                        return true;
                    }
                }
                if contains_cloudflare_bot_block_code(v) {
                    return true;
                }
            }
            false
        }
        serde_json::Value::Array(arr) => arr.iter().any(contains_cloudflare_bot_block_code),
        _ => false,
    }
}

fn is_ascii_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn contains_identifier_or_phrase(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    let hb = haystack.as_bytes();
    let mut offset = 0usize;
    while offset + needle.len() <= haystack.len() {
        let Some(rel) = haystack[offset..].find(needle) else {
            return false;
        };
        let start = offset + rel;
        let end = start + needle.len();
        let left_ok = start == 0 || !is_ascii_ident_byte(hb[start - 1]);
        let right_ok = end == haystack.len() || !is_ascii_ident_byte(hb[end]);
        if left_ok && right_ok {
            return true;
        }
        offset = start + 1;
    }
    false
}

fn resp_account_matches_claim(headers: &HeaderMap, expected_account_id: i64) -> bool {
    if expected_account_id <= 0 {
        return false;
    }
    headers
        .get(HEADER_ACCOUNT_ID)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<i64>().ok())
        .is_some_and(|id| id == expected_account_id)
}

struct Extracted403Fields {
    codes: Vec<String>,
    types: Vec<String>,
    messages: Vec<String>,
    combined: String,
}

fn extract_structured_403_fields(body: &[u8]) -> Option<Extracted403Fields> {
    let trimmed = body.trim_ascii();
    if trimmed.is_empty() || trimmed[0] != b'{' {
        return None;
    }
    let val = serde_json::from_slice::<serde_json::Value>(trimmed).ok()?;
    if contains_cloudflare_bot_block_code(&val) {
        return None;
    }
    let obj = val.as_object()?;
    let mut codes = Vec::new();
    let mut types = Vec::new();
    let mut messages = Vec::new();
    let mut all_fields = Vec::new();
    let mut push_field = |v: Option<&serde_json::Value>, target: &mut Vec<String>| {
        if let Some(s) = v.and_then(|x| x.as_str()) {
            let t = s.trim();
            if !t.is_empty() {
                let lower = t.to_ascii_lowercase();
                all_fields.push(lower.clone());
                target.push(lower);
            }
        }
    };
    if let Some(err_obj) = obj.get("error").and_then(|v| v.as_object()) {
        push_field(err_obj.get("code"), &mut codes);
        push_field(err_obj.get("type"), &mut types);
        push_field(err_obj.get("message"), &mut messages);
    } else {
        push_field(obj.get("error"), &mut messages);
    }
    if let Some(err_obj) = obj
        .get("response")
        .and_then(|v| v.as_object())
        .and_then(|r| r.get("error"))
        .and_then(|v| v.as_object())
    {
        push_field(err_obj.get("code"), &mut codes);
        push_field(err_obj.get("type"), &mut types);
        push_field(err_obj.get("message"), &mut messages);
    }
    push_field(obj.get("code"), &mut codes);
    push_field(obj.get("type"), &mut types);
    push_field(obj.get("message"), &mut messages);
    if all_fields.is_empty() {
        return None;
    }
    let combined = all_fields.join(" | ");
    if is_cloudflare_403_marker(&combined) {
        return None;
    }
    Some(Extracted403Fields {
        codes,
        types,
        messages,
        combined,
    })
}

/// Classifies whether an upstream 403 body is an explicit account-, org-, subscription-,
/// entitlement-, or billing-level denial eligible for pre-commit failover.
/// Must remain isomorphic with Central `IsAccountLevel403ForFailover`.
fn is_account_level_403(body: &[u8]) -> bool {
    let Some(fields) = extract_structured_403_fields(body) else {
        return false;
    };
    if NON_ACCOUNT_403_EXCLUSION_MARKERS
        .iter()
        .any(|excl| fields.combined.contains(excl))
    {
        return false;
    }
    if fields
        .codes
        .iter()
        .any(|c| ACCOUNT_LEVEL_403_EXACT_CODES.contains(&c.as_str()))
    {
        return true;
    }
    ACCOUNT_LEVEL_403_MESSAGE_MARKERS
        .iter()
        .any(|marker| contains_identifier_or_phrase(&fields.combined, marker))
}

fn sanitize_compact_text(s: &str) -> String {
    s.chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect()
}

fn slice_utf8_window(s: &str, center_start: usize, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let half = max_bytes / 2;
    let mut start = center_start.saturating_sub(half);
    while start > 0 && !s.is_char_boundary(start) {
        start -= 1;
    }
    let mut end = (start + max_bytes).min(s.len());
    while end > start && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[start..end]
}

/// Builds a bounded (`<= 4096` serialized bytes), guaranteed-valid JSON payload for Central's
/// `IsAccountLevel403ForFailover` re-verification, even when the upstream 403 JSON
/// body is between 4 KiB and 64 KiB or contains heavy JSON-escaped control characters.
fn build_central_403_error_body(decoded: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(decoded).ok()?.trim();
    if text.len() <= MAX_FAILOVER_403_CENTRAL_SNIPPET_BYTES {
        return Some(text.to_owned());
    }
    let fields = extract_structured_403_fields(decoded)?;
    let chosen_code = fields
        .codes
        .iter()
        .find(|c| ACCOUNT_LEVEL_403_EXACT_CODES.contains(&c.as_str()))
        .or_else(|| fields.codes.first())
        .map(|s| sanitize_compact_text(s));
    let chosen_type = fields
        .types
        .iter()
        .find(|t| {
            ACCOUNT_LEVEL_403_MESSAGE_MARKERS
                .iter()
                .any(|m| contains_identifier_or_phrase(t, m))
        })
        .or_else(|| fields.types.first())
        .map(|s| sanitize_compact_text(s));
    let raw_joined = sanitize_compact_text(&fields.messages.join(" | "));
    let marker_offset = ACCOUNT_LEVEL_403_MESSAGE_MARKERS
        .iter()
        .find_map(|m| {
            let mut off = 0usize;
            while off + m.len() <= raw_joined.len() {
                let rel = raw_joined[off..].find(m)?;
                let st = off + rel;
                let en = st + m.len();
                let hb = raw_joined.as_bytes();
                if (st == 0 || !is_ascii_ident_byte(hb[st - 1]))
                    && (en == raw_joined.len() || !is_ascii_ident_byte(hb[en]))
                {
                    return Some(st);
                }
                off = st + 1;
            }
            None
        })
        .unwrap_or(0);

    let mut msg_budget = 1024usize;
    loop {
        let mut err_map = serde_json::Map::new();
        if let Some(ref code) = chosen_code {
            err_map.insert(
                "code".into(),
                serde_json::Value::String(slice_utf8_window(code, 0, 128).to_owned()),
            );
        }
        if let Some(ref typ) = chosen_type {
            err_map.insert(
                "type".into(),
                serde_json::Value::String(slice_utf8_window(typ, 0, 128).to_owned()),
            );
        }
        if !raw_joined.is_empty() && msg_budget > 0 {
            err_map.insert(
                "message".into(),
                serde_json::Value::String(
                    slice_utf8_window(&raw_joined, marker_offset, msg_budget).to_owned(),
                ),
            );
        }
        let serialized = serde_json::to_string(&serde_json::json!({ "error": err_map })).ok()?;
        if serialized.len() <= MAX_FAILOVER_403_CENTRAL_SNIPPET_BYTES {
            return is_account_level_403(serialized.as_bytes()).then_some(serialized);
        }
        if msg_budget == 0 {
            return None;
        }
        msg_budget /= 2;
    }
}

struct Buffered403Passthrough {
    parts: http::response::Parts,
    raw_bytes: Bytes,
    trailers: Vec<Frame<Bytes>>,
    admitted: Option<AdmittedStream>,
    upstream_idle_timeout: Duration,
    downstream_write_timeout: Duration,
}

impl Buffered403Passthrough {
    fn into_response(self) -> Response<EdgeBody> {
        if self
            .admitted
            .as_ref()
            .is_some_and(|a| a.is_revoked().is_some())
        {
            return rebuild_streamed_passthrough::<EdgeBody>(
                self.parts,
                Vec::new(),
                Vec::new(),
                Some(stream_io_body_error(
                    std::io::ErrorKind::ConnectionAborted,
                    "stream revoked",
                )),
                None,
                self.admitted,
                self.upstream_idle_timeout,
                self.downstream_write_timeout,
            );
        }
        if self.trailers.is_empty() && self.admitted.is_none() {
            Response::from_parts(self.parts, full_body(self.raw_bytes))
        } else {
            rebuild_streamed_passthrough::<EdgeBody>(
                self.parts,
                self.raw_bytes.to_vec(),
                self.trailers,
                None,
                None,
                self.admitted,
                self.upstream_idle_timeout,
                self.downstream_write_timeout,
            )
        }
    }
}

enum Inspected403 {
    Eligible {
        snippet: String,
        passthrough: Box<Buffered403Passthrough>,
    },
    NotEligible(Response<EdgeBody>),
}

#[allow(clippy::too_many_arguments)]
fn rebuild_streamed_passthrough<B>(
    parts: http::response::Parts,
    prefix: Vec<u8>,
    buffered_frames: Vec<Frame<Bytes>>,
    terminal_err: Option<EdgeBodyError>,
    body: Option<B>,
    admitted: Option<AdmittedStream>,
    upstream_idle_timeout: Duration,
    downstream_write_timeout: Duration,
) -> Response<EdgeBody>
where
    B: hyper::body::Body<Data = Bytes> + Send + Unpin + 'static,
    B::Error: Into<EdgeBodyError> + Send + 'static,
{
    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, EdgeBodyError>>(32);
    let term_err = Arc::new(Mutex::new(None));
    let term_err_bg = Arc::clone(&term_err);
    tokio::spawn(async move {
        let mut body_opt = body;
        let mut cancel_rx = admitted.as_ref().map(|a| a.cancel_receiver());

        macro_rules! send_passthrough_frame {
            ($frame:expr) => {{
                let sent_ok = if let Some(ref mut crx) = cancel_rx {
                    tokio::select! {
                        biased;
                        _ = tx.closed() => false,
                        _ = wait_revoked(crx) => {
                            set_terminal_body_error(
                                &term_err_bg,
                                stream_io_body_error(std::io::ErrorKind::ConnectionAborted, "stream revoked"),
                            );
                            false
                        }
                        _ = tokio::time::sleep(downstream_write_timeout) => {
                            set_terminal_body_error(
                                &term_err_bg,
                                stream_timeout_body_error("downstream write stall timeout"),
                            );
                            false
                        }
                        res = tx.send(Ok($frame)) => res.is_ok(),
                    }
                } else {
                    tokio::select! {
                        biased;
                        _ = tx.closed() => false,
                        _ = tokio::time::sleep(downstream_write_timeout) => {
                            set_terminal_body_error(
                                &term_err_bg,
                                stream_timeout_body_error("downstream write stall timeout"),
                            );
                            false
                        }
                        res = tx.send(Ok($frame)) => res.is_ok(),
                    }
                };
                sent_ok
            }};
        }

        let mut aborted = false;
        if !prefix.is_empty() && !send_passthrough_frame!(Frame::data(Bytes::from(prefix))) {
            aborted = true;
        }
        if !aborted {
            for frame in buffered_frames {
                if !send_passthrough_frame!(frame) {
                    aborted = true;
                    break;
                }
            }
        }
        if !aborted && let Some(err) = terminal_err {
            set_terminal_body_error(&term_err_bg, err);
            aborted = true;
        }
        if !aborted {
            loop {
                let frame_opt = {
                    let Some(ref mut b) = body_opt else {
                        break;
                    };
                    if let Some(ref mut crx) = cancel_rx {
                        tokio::select! {
                            biased;
                            _ = tx.closed() => break,
                            _ = wait_revoked(crx) => {
                                set_terminal_body_error(
                                    &term_err_bg,
                                    stream_io_body_error(std::io::ErrorKind::ConnectionAborted, "stream revoked"),
                                );
                                break;
                            }
                            _ = tokio::time::sleep(upstream_idle_timeout) => {
                                set_terminal_body_error(
                                    &term_err_bg,
                                    stream_timeout_body_error("upstream stream idle timeout"),
                                );
                                break;
                            }
                            f = b.frame() => f,
                        }
                    } else {
                        tokio::select! {
                            biased;
                            _ = tx.closed() => break,
                            _ = tokio::time::sleep(upstream_idle_timeout) => {
                                set_terminal_body_error(
                                    &term_err_bg,
                                    stream_timeout_body_error("upstream stream idle timeout"),
                                );
                                break;
                            }
                            f = b.frame() => f,
                        }
                    }
                };
                match frame_opt {
                    Some(Ok(frame)) => {
                        if !send_passthrough_frame!(frame) {
                            break;
                        }
                    }
                    Some(Err(err)) => {
                        set_terminal_body_error(&term_err_bg, err.into());
                        break;
                    }
                    None => break,
                }
            }
        }
        drop(body_opt.take());
        drop(tx);
        drop(admitted);
    });
    Response::from_parts(parts, channel_body_with_error_slot(rx, term_err))
}

#[cfg(test)]
async fn inspect_403_for_failover<B>(
    resp: Response<B>,
    admitted: Option<AdmittedStream>,
) -> Inspected403
where
    B: hyper::body::Body<Data = Bytes> + Send + Unpin + 'static,
    B::Error: Into<EdgeBodyError> + Send + 'static,
{
    inspect_403_for_failover_with_timeouts(
        resp,
        admitted,
        Duration::from_secs(120),
        Duration::from_secs(30),
    )
    .await
}

async fn inspect_403_for_failover_with_timeouts<B>(
    resp: Response<B>,
    admitted: Option<AdmittedStream>,
    upstream_idle_timeout: Duration,
    downstream_write_timeout: Duration,
) -> Inspected403
where
    B: hyper::body::Body<Data = Bytes> + Send + Unpin + 'static,
    B::Error: Into<EdgeBodyError> + Send + 'static,
{
    let (parts, mut body) = resp.into_parts();
    let mut buf = Vec::new();
    let mut trailers = Vec::new();
    let mut cancel_rx = admitted.as_ref().map(|a| a.cancel_receiver());
    let deadline = tokio::time::Instant::now() + FAILOVER_403_COLLECT_TIMEOUT;
    loop {
        if cancel_rx.as_ref().is_some_and(|crx| crx.borrow().is_some()) {
            return Inspected403::NotEligible(rebuild_streamed_passthrough::<B>(
                parts,
                Vec::new(),
                Vec::new(),
                Some(stream_io_body_error(
                    std::io::ErrorKind::ConnectionAborted,
                    "stream revoked",
                )),
                None,
                admitted,
                upstream_idle_timeout,
                downstream_write_timeout,
            ));
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Inspected403::NotEligible(rebuild_streamed_passthrough(
                parts,
                buf,
                trailers,
                None,
                Some(body),
                admitted,
                upstream_idle_timeout,
                downstream_write_timeout,
            ));
        }
        let step = if let Some(ref mut crx) = cancel_rx {
            tokio::select! {
                biased;
                _ = wait_revoked(crx) => None,
                r = tokio::time::timeout(remaining, body.frame()) => Some(r),
            }
        } else {
            Some(tokio::time::timeout(remaining, body.frame()).await)
        };
        let Some(timed_frame) = step else {
            return Inspected403::NotEligible(rebuild_streamed_passthrough::<B>(
                parts,
                Vec::new(),
                Vec::new(),
                Some(stream_io_body_error(
                    std::io::ErrorKind::ConnectionAborted,
                    "stream revoked",
                )),
                None,
                admitted,
                upstream_idle_timeout,
                downstream_write_timeout,
            ));
        };
        match timed_frame {
            Ok(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    if buf.len().saturating_add(data.len()) > MAX_FAILOVER_403_INSPECT_BYTES {
                        let mut extra = trailers;
                        extra.push(frame);
                        return Inspected403::NotEligible(rebuild_streamed_passthrough(
                            parts,
                            buf,
                            extra,
                            None,
                            Some(body),
                            admitted,
                            upstream_idle_timeout,
                            downstream_write_timeout,
                        ));
                    }
                    buf.extend_from_slice(data);
                } else if frame.is_trailers() {
                    trailers.push(frame);
                }
            }
            Ok(None) => break,
            Ok(Some(Err(err))) => {
                return Inspected403::NotEligible(rebuild_streamed_passthrough::<B>(
                    parts,
                    buf,
                    trailers,
                    Some(err.into()),
                    None,
                    admitted,
                    upstream_idle_timeout,
                    downstream_write_timeout,
                ));
            }
            Err(_) => {
                return Inspected403::NotEligible(rebuild_streamed_passthrough(
                    parts,
                    buf,
                    trailers,
                    None,
                    Some(body),
                    admitted,
                    upstream_idle_timeout,
                    downstream_write_timeout,
                ));
            }
        }
    }

    if admitted.as_ref().is_some_and(|a| a.is_revoked().is_some()) {
        return Inspected403::NotEligible(rebuild_streamed_passthrough::<B>(
            parts,
            Vec::new(),
            Vec::new(),
            Some(stream_io_body_error(
                std::io::ErrorKind::ConnectionAborted,
                "stream revoked",
            )),
            None,
            admitted,
            upstream_idle_timeout,
            downstream_write_timeout,
        ));
    }

    let raw_bytes = Bytes::from(buf);
    let content_encoding = parts
        .headers
        .get(http::header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let decoded_opt = decompress_bounded(
        &raw_bytes,
        content_encoding.as_deref(),
        MAX_FAILOVER_403_INSPECT_BYTES,
    );
    let passthrough = Buffered403Passthrough {
        parts,
        raw_bytes,
        trailers,
        admitted,
        upstream_idle_timeout,
        downstream_write_timeout,
    };

    if let Some(decoded) = decoded_opt
        && is_account_level_403(&decoded)
        && let Some(snippet) = build_central_403_error_body(&decoded)
    {
        return Inspected403::Eligible {
            snippet,
            passthrough: Box::new(passthrough),
        };
    }

    Inspected403::NotEligible(passthrough.into_response())
}

/// Converts a Central `409 cage_rebind_required` failover reply into a client-facing
/// `FailoverAction::RebindRequired` ONLY when Central actually offers an alternative
/// cross-cohort target (`recommended_cohort.is_some()`). When no healthy alternative
/// exists in ANY cohort, returns `None` so Edge preserves the genuine upstream `429`/`529`
/// response and `Retry-After` header.
fn build_rebind_failover_action(res: &crate::central::FailoverResult) -> Option<FailoverAction> {
    res.recommended_cohort.as_ref()?;
    let mut resp = json_response(
        409,
        &serde_json::json!({
            "error": {
                "code": "cage_rebind_required",
                "message": res.message,
                "recommended_cohort": res.recommended_cohort,
            }
        }),
    );
    resp.headers_mut().insert(
        HeaderName::from_static("x-berth-action"),
        HeaderValue::from_static("cage_rebind_required"),
    );
    Some(FailoverAction::RebindRequired(resp))
}

#[cfg(test)]
mod failover_tests {
    use super::*;
    use crate::central::FailoverResult;

    #[test]
    fn rebind_action_is_suppressed_when_no_cross_cohort_target_exists() {
        let res = FailoverResult {
            action: "cage_rebind_required".into(),
            code: "cage_rebind_required".into(),
            message: "No healthy accounts remain in cohort US/America/Chicago".into(),
            lease: None,
            recommended_cohort: None,
        };
        assert!(build_rebind_failover_action(&res).is_none());
    }

    #[test]
    fn is_account_level_403_matches_subscription_org_errors_and_rejects_waf_and_content() {
        let positives = [
            br#"{"type":"error","error":{"type":"permission_error","code":"oauth_org_not_allowed","message":"OAuth authentication is currently not allowed for this organization."}}"#.as_slice(),
            br#"{"error":{"type":"permission_error","message":"Claude Code can't use your Claude subscription, usually because your plan has ended or a payment is past due"}}"#.as_slice(),
            br#"{"error":{"message":"Your organization has been disabled"}}"#.as_slice(),
            br#"{"error":{"code":"insufficient_quota","message":"Your credit balance is too low"}}"#.as_slice(),
            br#"{"error":{"code":"grok_oauth_entitlement_denied","message":"denied"}}"#.as_slice(),
            br#"{"error":{"code":"account_suspended","message":"account suspended"}}"#.as_slice(),
            br#"{"error":{"message":"Your account has been suspended"}}"#.as_slice(),
            br#"{"error":{"code":"account_disabled","message":"Account disabled"}}"#.as_slice(),
        ];
        for body in positives {
            assert!(
                is_account_level_403(body),
                "expected positive match for {}",
                String::from_utf8_lossy(body)
            );
        }

        let negatives = [
            b"".as_slice(),
            b"<html><head><title>Attention Required! | Cloudflare</title></head><body>cf-ray</body></html>".as_slice(),
            br#"{"error":{"code":"account_suspended","message":"Attention Required! Cloudflare cf-ray"}}"#.as_slice(),
            br#"{"error":{"code":"account_suspended","message":"This prompt violates our usage policy."}}"#.as_slice(),
            br#"{"error":{"code":"permission_error","message":"not_account_disabled"}}"#.as_slice(),
            br#"{"error":{"cloudflare_error":true,"code":1010,"message":"account_suspended"}}"#.as_slice(),
            br#"{"type":"error","error":{"type":"permission_error","message":"This prompt violates our usage policy."}}"#.as_slice(),
            br#"{"type":"error","error":{"type":"permission_error","message":"This model is not allowed for this organization"}}"#.as_slice(),
            br#"{"type":"error","error":{"type":"permission_error","message":"Your organization does not have access to claude-opus-4-6"}}"#.as_slice(),
            br#"{"type":"error","error":{"type":"permission_error","message":"Your account has been denied access to this model"}}"#.as_slice(),
            br#"{"note":"oauth_org_not_allowed in non-error field"}"#.as_slice(),
            b"not-valid-json oauth_org_not_allowed".as_slice(),
        ];
        for body in negatives {
            assert!(
                !is_account_level_403(body),
                "expected negative match for {}",
                String::from_utf8_lossy(body)
            );
        }

        // Large valid JSON with control chars AND qualifying marker far past offset 2048 MUST
        // yield valid JSON <= 4096 bytes that STILL passes is_account_level_403!
        let large_json = serde_json::json!({
            "error": {
                "type": "permission_error",
                "message": format!("{} subscription has expired {}", "\x01".repeat(2500), "y".repeat(2500))
            }
        })
        .to_string();
        assert!(large_json.len() > 4096);
        let snippet = build_central_403_error_body(large_json.as_bytes()).unwrap();
        assert!(snippet.len() <= MAX_FAILOVER_403_CENTRAL_SNIPPET_BYTES);
        assert!(serde_json::from_str::<serde_json::Value>(&snippet).is_ok());
        assert!(is_account_level_403(snippet.as_bytes()));

        // Large JSON where qualifying marker appears ONLY in secondary top-level `type` field
        // MUST preserve that qualifying type in the compact Central snippet!
        let large_secondary_type = serde_json::json!({
            "type": "account_suspended",
            "error": {
                "type": "permission_error",
                "message": "z".repeat(5000)
            }
        })
        .to_string();
        assert!(large_secondary_type.len() > 4096);
        let snippet2 = build_central_403_error_body(large_secondary_type.as_bytes()).unwrap();
        assert!(snippet2.len() <= MAX_FAILOVER_403_CENTRAL_SNIPPET_BYTES);
        assert!(is_account_level_403(snippet2.as_bytes()));
    }

    #[tokio::test]
    async fn inspect_403_handles_gzip_json_corrupt_compression_and_preserves_original_response_verbatim() {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use std::io::Write;

        let json_body = br#"{"type":"error","error":{"type":"permission_error","code":"oauth_org_not_allowed","message":"OAuth authentication is currently not allowed for this organization."}}"#;
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(json_body).unwrap();
        let gzipped = enc.finish().unwrap();

        let resp = Response::builder()
            .status(StatusCode::FORBIDDEN)
            .header(http::header::CONTENT_TYPE, "application/json")
            .header(http::header::CONTENT_ENCODING, "gzip")
            .header(HEADER_ACCOUNT_ID, "26")
            .body(full_body(gzipped.clone()))
            .unwrap();

        match inspect_403_for_failover(resp, None).await {
            Inspected403::Eligible {
                snippet,
                passthrough,
            } => {
                let passthrough = passthrough.into_response();
                assert!(snippet.contains("oauth_org_not_allowed"));
                assert_eq!(passthrough.status(), StatusCode::FORBIDDEN);
                assert_eq!(
                    passthrough
                        .headers()
                        .get(http::header::CONTENT_ENCODING)
                        .and_then(|v| v.to_str().ok()),
                    Some("gzip")
                );
                let out_bytes = passthrough.into_body().collect().await.unwrap().to_bytes();
                assert_eq!(out_bytes.as_ref(), gzipped.as_slice());
            }
            Inspected403::NotEligible(_) => panic!("expected gzipped oauth_org_not_allowed 403 to be eligible"),
        }

        // Corrupt gzip CRC (last 4 bytes flipped) MUST be rejected as NotEligible (P1-10)
        // while preserving raw bytes verbatim!
        let mut corrupt_gz = gzipped.clone();
        let len = corrupt_gz.len();
        corrupt_gz[len - 5] ^= 0xFF;
        let corrupt_resp = Response::builder()
            .status(StatusCode::FORBIDDEN)
            .header(http::header::CONTENT_TYPE, "application/json")
            .header(http::header::CONTENT_ENCODING, "gzip")
            .header(HEADER_ACCOUNT_ID, "26")
            .body(full_body(corrupt_gz.clone()))
            .unwrap();
        match inspect_403_for_failover(corrupt_resp, None).await {
            Inspected403::NotEligible(passthrough) => {
                let out_bytes = passthrough.into_body().collect().await.unwrap().to_bytes();
                assert_eq!(out_bytes.as_ref(), corrupt_gz.as_slice());
            }
            Inspected403::Eligible { .. } => {
                panic!("corrupt gzip CRC must never trigger 403 failover")
            }
        }

        // Account header mismatch check (P2-3).
        let mut h_match = HeaderMap::new();
        h_match.insert(HEADER_ACCOUNT_ID, HeaderValue::from_static("26"));
        assert!(resp_account_matches_claim(&h_match, 26));
        assert!(!resp_account_matches_claim(&h_match, 30));

        // Non-account 403 (>64 KiB HTML WAF page) MUST NOT truncate and MUST be NotEligible.
        let huge_html = format!("<html><body>{}</body></html>", "A".repeat(80 * 1024));
        let waf_resp = Response::builder()
            .status(StatusCode::FORBIDDEN)
            .header(http::header::CONTENT_TYPE, "text/html")
            .header(HEADER_ACCOUNT_ID, "26")
            .body(full_body(huge_html.clone()))
            .unwrap();
        match inspect_403_for_failover(waf_resp, None).await {
            Inspected403::NotEligible(passthrough) => {
                assert_eq!(passthrough.status(), StatusCode::FORBIDDEN);
                let out_bytes = passthrough.into_body().collect().await.unwrap().to_bytes();
                assert_eq!(out_bytes.len(), huge_html.len());
                assert_eq!(out_bytes.as_ref(), huge_html.as_bytes());
            }
            Inspected403::Eligible { .. } => panic!("huge HTML WAF 403 must never be eligible"),
        }
    }

    #[test]
    fn rebind_action_emits_409_when_cross_cohort_target_is_offered() {
        let res = FailoverResult {
            action: "cage_rebind_required".into(),
            code: "cage_rebind_required".into(),
            message: "No healthy accounts remain; switch cohort".into(),
            lease: None,
            recommended_cohort: Some(serde_json::json!({
                "account_id": 26,
                "cohort_timezone": "Asia/Singapore",
                "cohort_country_code": "SG"
            })),
        };
        match build_rebind_failover_action(&res) {
            Some(FailoverAction::RebindRequired(resp)) => {
                assert_eq!(resp.status(), StatusCode::CONFLICT);
                assert_eq!(
                    resp.headers().get("x-berth-action").and_then(|v| v.to_str().ok()),
                    Some("cage_rebind_required")
                );
            }
            _ => panic!("expected RebindRequired(409)"),
        }
    }

    #[test]
    fn ws_fin_interpretation_handles_go_bare_opcodes_and_rust_fragments() {
        let is_fin = |op: u8| !((op & 0x40) != 0 && (op & 0x80) == 0);
        // Go ingress bare complete text frame (0x01) MUST be treated as final immediately!
        assert!(is_fin(0x01));
        assert!(is_fin(0x02));
        // Rust RFC 6455 FIN=1 frames (0x81, 0x80 continuation final) MUST be final!
        assert!(is_fin(0x81));
        assert!(is_fin(0x80));
        // Rust RFC 6455 FIN=0 non-final fragment (0x41, 0x40) MUST buffer until final!
        assert!(!is_fin(0x41));
        assert!(!is_fin(0x40));
    }

    #[test]
    fn ws_server_observe_event_enforces_strict_response_id_and_done_canceled() {
        let mut st = WsTurnState::default();
        assert!(!ws_server_observe_event(
            br#"{"type":"response.created","response":{"id":"resp_1"}}"#,
            &mut st
        ));
        // Uncorrelated terminal (missing response_id) MUST NOT release active resp_1 early!
        assert!(!ws_server_observe_event(br#"{"type":"response.completed"}"#, &mut st));
        assert!(!ws_server_observe_event(br#"{"type":"response.done"}"#, &mut st));
        // Mismatched response_id MUST NOT release active resp_1!
        assert!(!ws_server_observe_event(
            br#"{"type":"response.canceled","response":{"id":"resp_other"}}"#,
            &mut st
        ));
        // Matching `response.done` MUST release active resp_1!
        assert!(ws_server_observe_event(
            br#"{"type":"response.done","response":{"id":"resp_1"}}"#,
            &mut st
        ));
        // Matching `response.canceled` (single 'l') MUST release active resp_2!
        assert!(!ws_server_observe_event(
            br#"{"type":"response.created","response":{"id":"resp_2"}}"#,
            &mut st
        ));
        assert!(ws_server_observe_event(
            br#"{"type":"response.canceled","response_id":"resp_2"}"#,
            &mut st
        ));
    }

    #[tokio::test]
    async fn connect_bidirectional_splice_aborts_immediately_on_error_and_bounds_half_close_drain() {
        let (_tx, mut cancel_rx) = watch::channel(None);

        // 1) Error/Abort in dir_a cancels an infinitely pending dir_b immediately (NOT waiting for idle timeout!).
        let act_a = SpliceActivity::new();
        let act_b = SpliceActivity::new();
        let start = Instant::now();
        run_bidirectional_splice(
            async { SpliceDirExit::Abort },
            &act_a,
            async {
                futures_util::future::pending::<()>().await;
                SpliceDirExit::CleanEof
            },
            &act_b,
            &mut cancel_rx,
            Duration::from_secs(10),
        )
        .await;
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "Abort must cancel opposite direction immediately without waiting for idle timeout"
        );

        // 2) Clean half-close EOF in dir_a lets an actively streaming dir_b survive WELL PAST
        //    the idle timeout window (5 chunks * 40ms = 200ms > 80ms idle timeout)!
        let act_a2 = SpliceActivity::new();
        let act_b2 = SpliceActivity::new();
        let chunks_sent = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let chunks_c = Arc::clone(&chunks_sent);
        let start_stream = Instant::now();
        run_bidirectional_splice(
            async { SpliceDirExit::CleanEof },
            &act_a2,
            async {
                for _ in 0..5 {
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    act_b2.touch();
                    chunks_c.fetch_add(1, Ordering::SeqCst);
                }
                SpliceDirExit::CleanEof
            },
            &act_b2,
            &mut cancel_rx,
            Duration::from_millis(80),
        )
        .await;
        assert_eq!(
            chunks_sent.load(Ordering::SeqCst),
            5,
            "steady half-closed stream must survive past idle timeout window without truncation"
        );
        assert!(
            start_stream.elapsed() >= Duration::from_millis(180),
            "stream should have run for full 200ms across multiple idle windows"
        );

        // 3) Clean half-close EOF with truly stalled peer exits promptly once idle timeout expires.
        let act_a3 = SpliceActivity::new();
        let act_b3 = SpliceActivity::new();
        let start_hc = Instant::now();
        run_bidirectional_splice(
            async { SpliceDirExit::CleanEof },
            &act_a3,
            async {
                futures_util::future::pending::<()>().await;
                SpliceDirExit::CleanEof
            },
            &act_b3,
            &mut cancel_rx,
            Duration::from_millis(80),
        )
        .await;
        assert!(
            start_hc.elapsed() >= Duration::from_millis(70)
                && start_hc.elapsed() < Duration::from_secs(1),
            "stalled reverse direction must be closed promptly by idle timeout"
        );

        // 4) Revocation cancels an actively half-closed stream immediately.
        let (rev_tx, mut rev_rx) = watch::channel(None);
        let act_a4 = SpliceActivity::new();
        let act_b4 = SpliceActivity::new();
        let start_rev = Instant::now();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            let _ = rev_tx.send(Some("revoked".into()));
        });
        run_bidirectional_splice(
            async { SpliceDirExit::CleanEof },
            &act_a4,
            async {
                loop {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    act_b4.touch();
                }
                #[allow(unreachable_code)]
                SpliceDirExit::CleanEof
            },
            &act_b4,
            &mut rev_rx,
            Duration::from_secs(10),
        )
        .await;
        assert!(
            start_rev.elapsed() < Duration::from_secs(1),
            "revocation must cancel active half-closed stream immediately"
        );
    }

    #[tokio::test]
    async fn splice_upgraded_with_target_cancels_reverse_direction_on_grant_exhaustion() {
        use crate::proto::{RevocationSnapshot, sign_lease, sign_revocation_snapshot};
        use crate::wal::GrantWal;
        use ed25519_dalek::SigningKey;
        use std::collections::BTreeMap;

        let dir = tempfile::tempdir().unwrap();
        let wal = Arc::new(GrantWal::open(dir.path().join("grant.wal")).unwrap());
        let now = now_unix();
        wal.add_slice("s1", 55, 10, now + 3600).unwrap();

        let sk = SigningKey::from_bytes(&[11u8; 32]);
        let gate = AdmissionGate::new(Some(sk.verifying_key()), Some(wal), None, 0, 0);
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
        gate.update_snapshot(snap).unwrap();

        let claims = SessionLeaseClaims {
            lease_id: "l-connect".into(),
            jti: "j-connect".into(),
            user_id: 1,
            api_key_id: 1,
            work_session_id: 1,
            platform: "anthropic".into(),
            account_id: 1,
            cage_id: 1,
            cage_epoch: 1,
            grant_id: 55,
            ingress_node_id: 7,
            landing_node_id: 7,
            service_tag: String::new(),
            route_chain: vec![],
            cohort_timezone: String::new(),
            cohort_country_code: String::new(),
            cohort_locale: String::new(),
            rev_seq: 1,
            lease_epoch: 1,
            iat: now - 1,
            exp: now + 300,
        };
        let tok = sign_lease(&sk, "k1", &claims).unwrap();
        let admitted = gate.admit(&tok, 7).await.unwrap();

        // Target server stays open silently (never sends or closes), simulating half-open peer.
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let _srv = tokio::spawn(async move {
            let (_s, _) = ln.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(30)).await;
        });
        let target = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut client_side, upgraded) = tokio::io::duplex(4096);

        // Client sends 32 bytes (> 10-byte grant balance) -> c2t hits grant exhaustion (Abort)
        // and MUST cancel the silent t2c direction immediately (no 15s hang)!
        client_side.write_all(&[b'A'; 32]).await.unwrap();
        let start = Instant::now();
        let (in_b, out_b) = splice_upgraded_with_target(upgraded, target, &admitted).await;
        assert_eq!(in_b, 0);
        assert_eq!(out_b, 0);
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "grant exhaustion in c2t must cancel stuck t2c immediately"
        );
    }

    #[tokio::test]
    async fn self_landing_connect_and_ws_reject_zero_grant_capacity_before_dialing_upstream() {
        use crate::proto::{RevocationSnapshot, sign_lease, sign_revocation_snapshot};
        use crate::wal::GrantWal;
        use ed25519_dalek::SigningKey;
        use std::collections::BTreeMap;
        use std::sync::atomic::AtomicUsize;

        let dir = tempfile::tempdir().unwrap();
        // Grant WAL with ZERO balance for grant_id=88 (and no refiller).
        let wal = Arc::new(GrantWal::open(dir.path().join("grant_empty.wal")).unwrap());
        let sk = SigningKey::from_bytes(&[12u8; 32]);
        let now = now_unix();
        let gate = AdmissionGate::new(Some(sk.verifying_key()), Some(wal), None, 0, 0);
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
        gate.update_snapshot(snap).unwrap();

        // Upstream dummy listener that counts dials (MUST remain 0!).
        let up_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_ln.local_addr().unwrap();
        let up_dials = Arc::new(AtomicUsize::new(0));
        let up_dials_c = Arc::clone(&up_dials);
        let _up_task = tokio::spawn(async move {
            while let Ok((_s, _)) = up_ln.accept().await {
                up_dials_c.fetch_add(1, Ordering::SeqCst);
            }
        });

        let mut cfg = Config {
            node_id: 7,
            node_name: "self-land-7".into(),
            roles: vec![ROLE_INGRESS_RELAY.into(), ROLE_LANDING.into()],
            test_allow_loopback_hosts: vec![up_addr.to_string()],
            ..Config::default()
        };
        cfg.apply_defaults();

        let guard = Arc::new(CompatSsrfGuard::new(&[], &[up_addr.to_string()]));
        let exec = LandingCageExecutor::new(Arc::clone(&guard));
        let srv = EdgeServer::new(cfg, None, Arc::clone(&gate), None, None, exec, guard);

        let srv_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_ln.local_addr().unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        let srv_task = tokio::spawn({
            let s = Arc::clone(&srv);
            async move { s.serve_listener(srv_ln, stop_rx).await }
        });

        let claims = SessionLeaseClaims {
            lease_id: "l-empty".into(),
            jti: "j-empty".into(),
            user_id: 1,
            api_key_id: 1,
            work_session_id: 1,
            platform: "openai".into(),
            account_id: 1,
            cage_id: 1,
            cage_epoch: 1,
            grant_id: 88,
            ingress_node_id: 7,
            landing_node_id: 7,
            service_tag: String::new(),
            route_chain: vec![RouteHop {
                node_id: 7,
                node_name: "self-land-7".into(),
                role: "landing".into(),
                addr: String::new(),
                link_class: "direct".into(),
            }],
            cohort_timezone: String::new(),
            cohort_country_code: String::new(),
            cohort_locale: String::new(),
            rev_seq: 1,
            lease_epoch: 1,
            iat: now - 1,
            exp: now + 300,
        };
        let lease_tok = sign_lease(&sk, "k1", &claims).unwrap();

        // 1) Self-landing CONNECT with exhausted grant -> 403 BEFORE dialing upstream!
        let mut s_conn = tokio::net::TcpStream::connect(srv_addr).await.unwrap();
        let connect_req = format!(
            "CONNECT {up_addr} HTTP/1.1\r\nHost: {up_addr}\r\nX-Berth-Lease: {lease_tok}\r\n\r\n"
        );
        s_conn.write_all(connect_req.as_bytes()).await.unwrap();
        let mut resp_buf = vec![0u8; 2048];
        let n = s_conn.read(&mut resp_buf).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp_buf[..n]);
        assert!(
            resp_str.starts_with("HTTP/1.1 403"),
            "self-landing CONNECT must fail with 403 on zero grant capacity, got: {resp_str}"
        );

        // 2) Self-landing WebSocket upgrade with exhausted grant -> 403 BEFORE dialing upstream!
        let mut s_ws = tokio::net::TcpStream::connect(srv_addr).await.unwrap();
        let ws_req = format!(
            "GET /v1/responses HTTP/1.1\r\nHost: {up_addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nX-Berth-Lease: {lease_tok}\r\nX-Berth-Upstream-URL: ws://{up_addr}/v1/responses\r\n\r\n"
        );
        s_ws.write_all(ws_req.as_bytes()).await.unwrap();
        let n2 = s_ws.read(&mut resp_buf).await.unwrap();
        let resp_ws = String::from_utf8_lossy(&resp_buf[..n2]);
        assert!(
            resp_ws.starts_with("HTTP/1.1 403"),
            "self-landing WS must fail with 403 on zero grant capacity, got: {resp_ws}"
        );

        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(
            up_dials.load(Ordering::SeqCst),
            0,
            "exhausted grant MUST reject self-landing CONNECT & WS BEFORE dialing upstream"
        );

        let _ = stop_tx.send(true);
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn intermediate_transit_forwarding_commands_return_410_gone() {
        use crate::proto::{RevocationSnapshot, sign_lease, sign_revocation_snapshot};
        use ed25519_dalek::SigningKey;
        use std::collections::BTreeMap;

        let sk = SigningKey::from_bytes(&[19u8; 32]);
        let now = now_unix();
        let gate = AdmissionGate::new(Some(sk.verifying_key()), None, None, 0, 0);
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
        gate.update_snapshot(snap).unwrap();

        let mut cfg = Config {
            node_id: 2,
            node_name: "retired-transit-2".into(),
            roles: vec!["transit".into(), ROLE_LANDING.into()],
            ..Config::default()
        };
        cfg.apply_defaults();

        let guard = Arc::new(CompatSsrfGuard::new(&[], &[]));
        let exec = LandingCageExecutor::new(Arc::clone(&guard));
        let srv = EdgeServer::new(cfg, None, Arc::clone(&gate), None, None, exec, guard);

        let srv_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_ln.local_addr().unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        let srv_task = tokio::spawn({
            let s = Arc::clone(&srv);
            async move { s.serve_listener(srv_ln, stop_rx).await }
        });

        let route = vec![
            RouteHop {
                node_id: 1,
                node_name: "po0-gz".into(),
                role: "ingress_relay".into(),
                addr: "127.0.0.1:1".into(),
                link_class: "direct".into(),
            },
            RouteHop {
                node_id: 2,
                node_name: "retired-transit-2".into(),
                role: "transit".into(),
                addr: srv_addr.to_string(),
                link_class: "iplc".into(),
            },
            RouteHop {
                node_id: 3,
                node_name: "hyonix-la".into(),
                role: "landing".into(),
                addr: "127.0.0.1:3".into(),
                link_class: "direct".into(),
            },
        ];
        let claims = SessionLeaseClaims {
            lease_id: "l-transit".into(),
            jti: "j-transit".into(),
            user_id: 1,
            api_key_id: 1,
            work_session_id: 1,
            platform: "openai".into(),
            account_id: 1,
            cage_id: 1,
            cage_epoch: 1,
            grant_id: 0,
            ingress_node_id: 1,
            landing_node_id: 3,
            service_tag: String::new(),
            route_chain: route.clone(),
            cohort_timezone: String::new(),
            cohort_country_code: String::new(),
            cohort_locale: String::new(),
            rev_seq: 1,
            lease_epoch: 1,
            iat: now - 1,
            exp: now + 300,
        };
        let lease_tok = sign_lease(&sk, "k1", &claims).unwrap();
        let route_hdr = encode_route_header(&route).unwrap();

        for path in [TUNNEL_EXECUTE_PATH, TUNNEL_CONNECT_PATH, TUNNEL_WS_BRIDGE_PATH] {
            let mut stream = tokio::net::TcpStream::connect(srv_addr).await.unwrap();
            let req = format!(
                "POST {path} HTTP/1.1\r\nHost: {srv_addr}\r\nX-Berth-Route: {route_hdr}\r\nX-Berth-Hop-Index: 1\r\nX-Berth-Lease: {lease_tok}\r\nX-Berth-Upstream-URL: https://api.openai.com/v1/responses\r\nX-Berth-Connect-Target: api.openai.com:443\r\nContent-Length: 0\r\n\r\n"
            );
            stream.write_all(req.as_bytes()).await.unwrap();
            let mut buf = vec![0u8; 2048];
            let n = stream.read(&mut buf).await.unwrap();
            let resp = String::from_utf8_lossy(&buf[..n]);
            assert!(
                resp.starts_with("HTTP/1.1 410") && resp.contains("transit_forwarding_retired"),
                "expected 410 transit_forwarding_retired for {path}, got: {resp}"
            );
        }

        let _ = stop_tx.send(true);
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn signed_brt2_hub_handoff_routes_execute_connect_ws_and_probe_and_rejects_forged_direct() {
        use crate::proto::{
            PROBE_TARGET_GSTATIC_204, ProbeTokenClaims, RevocationSnapshot, WS_CLOSE_NORMAL,
            WS_OP_TEXT, sign_lease, sign_probe_token, sign_revocation_snapshot,
        };
        use ed25519_dalek::SigningKey;
        use std::collections::BTreeMap;

        let central_sk = SigningKey::from_bytes(&[31u8; 32]);
        let hub_sk = SigningKey::from_bytes(&[32u8; 32]);
        let land_sk = SigningKey::from_bytes(&[33u8; 32]);
        let now = now_unix();

        let make_gate = || {
            let g = AdmissionGate::new(Some(central_sk.verifying_key()), None, None, 0, 0);
            let mut snap = RevocationSnapshot {
                seq: 1,
                issued_at: now - 1,
                valid_until: now + 300,
                revoked_lease_ids: vec![],
                revoked_grant_ids: vec![],
                revoked_api_key_ids: vec![],
                cage_min_epochs: BTreeMap::new(),
                kid: String::new(),
                sig: String::new(),
            };
            sign_revocation_snapshot(&central_sk, "k1", &mut snap).unwrap();
            g.update_snapshot(snap).unwrap();
            g
        };

        // 1) Local upstream test servers (HTTP execute + /generate_204, TCP echo for CONNECT, WS echo).
        let up_http_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_http_addr = up_http_ln.local_addr().unwrap();
        let up_http_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = up_http_ln.accept().await else { break };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let Ok(n) = s.read(&mut buf).await else { return };
                    let req_text = String::from_utf8_lossy(&buf[..n]);
                    if req_text.starts_with("GET /generate_204") {
                        let _ = s
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    } else if req_text.to_ascii_lowercase().contains("upgrade: websocket") {
                        let key = req_text
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim().eq_ignore_ascii_case("sec-websocket-key").then(|| v.trim())
                            })
                            .unwrap_or("");
                        let accept = compute_websocket_accept(key);
                        let hs = format!(
                            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                        );
                        if s.write_all(hs.as_bytes()).await.is_err() {
                            return;
                        }
                        let (r, mut w) = s.into_split();
                        let mut br = BufReader::new(r);
                        if let Ok((op, payload)) = read_rfc6455_frame(&mut br, 65536).await {
                            let mut echoed = b"ws-echo:".to_vec();
                            echoed.extend_from_slice(&payload);
                            let _ = write_rfc6455_frame(&mut w, op, &echoed, false).await;
                            let _ = write_rfc6455_close(&mut w, WS_CLOSE_NORMAL, "bye", false).await;
                        }
                    } else {
                        let body = b"{\"ok\":true,\"via\":\"brt2-handoff\"}";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                        let _ = s.write_all(body).await;
                    }
                });
            }
        });

        let up_tcp_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_tcp_addr = up_tcp_ln.local_addr().unwrap();
        let up_tcp_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = up_tcp_ln.accept().await else { break };
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = s.read(&mut buf).await
                        && n > 0
                    {
                        let mut out = b"tcp-echo:".to_vec();
                        out.extend_from_slice(&buf[..n]);
                        let _ = s.write_all(&out).await;
                        let _ = s.shutdown().await;
                    }
                });
            }
        });

        let (stop_tx, stop_rx) = watch::channel(false);

        // 2) Node 2 (hyonix-sg): BRT2 Hub with real ReverseTunnelHub.
        let mut peer_keys = HashMap::new();
        peer_keys.insert(2, hub_sk.verifying_key());
        peer_keys.insert(3, land_sk.verifying_key());
        let rev_hub = ReverseTunnelHub::new(2, hub_sk, peer_keys.clone());
        let rev_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rev_addr = rev_ln.local_addr().unwrap();
        let rev_hub_task = tokio::spawn({
            let h = Arc::clone(&rev_hub);
            let rx = stop_rx.clone();
            async move { h.serve_listener(rev_ln, rx).await }
        });

        let mut hub_cfg = Config {
            node_id: 2,
            node_name: "hyonix-sg".into(),
            roles: vec![ROLE_INGRESS_RELAY.into()],
            ..Config::default()
        };
        hub_cfg.apply_defaults();
        let hub_guard = Arc::new(CompatSsrfGuard::new(&[], &[]));
        let hub_exec = LandingCageExecutor::new(Arc::clone(&hub_guard));
        let hub_srv = EdgeServer::new(
            hub_cfg,
            None,
            make_gate(),
            None,
            Some(Arc::clone(&rev_hub)),
            hub_exec,
            hub_guard,
        );
        let hub_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hub_addr = hub_ln.local_addr().unwrap();
        let hub_srv_task = tokio::spawn({
            let s = Arc::clone(&hub_srv);
            let rx = stop_rx.clone();
            async move { s.serve_listener(hub_ln, rx).await }
        });

        // 3) Node 3 (legend-sg): NAT Landing connected outbound to Node 2's ReverseTunnelHub.
        let mut land_cfg = Config {
            node_id: 3,
            node_name: "legend-sg".into(),
            roles: vec![ROLE_LANDING.into()],
            test_allow_loopback_hosts: vec![up_http_addr.to_string(), up_tcp_addr.to_string()],
            test_probe_204_url: format!("http://{up_http_addr}/generate_204"),
            ..Config::default()
        };
        land_cfg.apply_defaults();
        let land_guard = Arc::new(CompatSsrfGuard::new(&[], &land_cfg.test_allow_loopback_hosts));
        let land_exec = LandingCageExecutor::new(Arc::clone(&land_guard));
        let land_srv = EdgeServer::new(
            land_cfg,
            None,
            make_gate(),
            None,
            None,
            land_exec,
            land_guard,
        );
        let rev_client = ReverseTunnelClient::new(3, land_sk, rev_addr.to_string(), peer_keys);
        rev_client.update_allowed_hub_node_ids(HashSet::from([2]));
        let rev_client_task = tokio::spawn({
            let c = Arc::clone(&rev_client);
            let svc = EdgeHttpService {
                server: Arc::clone(&land_srv),
            };
            let rx = stop_rx.clone();
            async move { c.run(svc, rx).await }
        });
        let wait_rev = Instant::now() + Duration::from_secs(3);
        while !rev_hub.connected_node_ids().contains(&3) {
            assert!(Instant::now() < wait_rev, "legend-sg must connect to hyonix-sg BRT2 hub");
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        // 4) Node 1 (po0-gz): CN Mainland Ingress (NO rev_hub!).
        let mut ing_cfg = Config {
            node_id: 1,
            node_name: "po0-gz".into(),
            roles: vec![ROLE_INGRESS_RELAY.into()],
            ..Config::default()
        };
        ing_cfg.apply_defaults();
        let ing_guard = Arc::new(CompatSsrfGuard::new(&[], &[]));
        let ing_exec = LandingCageExecutor::new(Arc::clone(&ing_guard));
        let ing_srv = EdgeServer::new(ing_cfg, None, make_gate(), None, None, ing_exec, ing_guard);
        let ing_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ing_addr = ing_ln.local_addr().unwrap();
        let ing_srv_task = tokio::spawn({
            let s = Arc::clone(&ing_srv);
            let rx = stop_rx.clone();
            async move { s.serve_listener(ing_ln, rx).await }
        });

        let brt2_route = vec![
            RouteHop {
                node_id: 1,
                node_name: "po0-gz".into(),
                role: ROLE_INGRESS_RELAY.into(),
                addr: ing_addr.to_string(),
                link_class: "direct".into(),
            },
            RouteHop {
                node_id: 2,
                node_name: "hyonix-sg".into(),
                role: ROLE_INGRESS_RELAY.into(),
                addr: hub_addr.to_string(),
                link_class: "direct".into(),
            },
            RouteHop {
                node_id: 3,
                node_name: "legend-sg".into(),
                role: ROLE_LANDING.into(),
                addr: String::new(),
                link_class: "reverse_tunnel".into(),
            },
        ];
        let lease_claims = SessionLeaseClaims {
            lease_id: "l-brt2-handoff".into(),
            jti: "j-brt2-handoff".into(),
            user_id: 1,
            api_key_id: 1,
            work_session_id: 1,
            platform: "openai".into(),
            account_id: 1,
            cage_id: 1,
            cage_epoch: 1,
            grant_id: 0,
            ingress_node_id: 1,
            landing_node_id: 3,
            service_tag: String::new(),
            route_chain: brt2_route.clone(),
            cohort_timezone: String::new(),
            cohort_country_code: String::new(),
            cohort_locale: String::new(),
            rev_seq: 1,
            lease_epoch: 1,
            iat: now - 1,
            exp: now + 300,
        };
        let brt2_lease_tok = sign_lease(&central_sk, "k1", &lease_claims).unwrap();

        // A) /edge/v1/execute through full 3-hop [po0-gz -> hyonix-sg -> legend-sg (reverse_tunnel)]!
        {
            let mut s = tokio::net::TcpStream::connect(ing_addr).await.unwrap();
            let req = format!(
                "POST /v1/responses HTTP/1.1\r\nHost: {ing_addr}\r\nAuthorization: Bearer {brt2_lease_tok}\r\nX-Berth-Upstream-URL: http://{up_http_addr}/v1/responses\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
            );
            s.write_all(req.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            s.read_to_end(&mut resp).await.unwrap();
            let resp_str = String::from_utf8_lossy(&resp);
            assert!(
                resp_str.starts_with("HTTP/1.1 200")
                    && resp_str.contains("brt2-handoff")
                    && resp_str.to_ascii_lowercase().contains("x-berth-landing-node: legend-sg"),
                "3-hop BRT2 hub handoff execute failed: {resp_str}"
            );
        }

        // B) /edge/v1/connect through full 3-hop [po0-gz -> hyonix-sg -> legend-sg (reverse_tunnel)]!
        {
            let mut s = tokio::net::TcpStream::connect(ing_addr).await.unwrap();
            let req = format!(
                "CONNECT {up_tcp_addr} HTTP/1.1\r\nHost: {up_tcp_addr}\r\nX-Berth-Lease: {brt2_lease_tok}\r\n\r\n"
            );
            s.write_all(req.as_bytes()).await.unwrap();
            let mut hs = vec![0u8; 256];
            let n = s.read(&mut hs).await.unwrap();
            let hs_str = String::from_utf8_lossy(&hs[..n]);
            assert!(
                hs_str.starts_with("HTTP/1.1 200"),
                "3-hop BRT2 hub handoff CONNECT failed: {hs_str}"
            );
            s.write_all(b"hello-connect").await.unwrap();
            let mut echoed = vec![0u8; 64];
            let m = s.read(&mut echoed).await.unwrap();
            assert_eq!(&echoed[..m], b"tcp-echo:hello-connect");
        }

        // C) /edge/v1/ws-bridge through full 3-hop [po0-gz -> hyonix-sg -> legend-sg (reverse_tunnel)]!
        {
            let mut s = tokio::net::TcpStream::connect(ing_addr).await.unwrap();
            let req = format!(
                "GET /v1/realtime HTTP/1.1\r\nHost: {up_http_addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nX-Berth-Lease: {brt2_lease_tok}\r\nX-Berth-Upstream-URL: ws://{up_http_addr}/v1/realtime\r\n\r\n"
            );
            s.write_all(req.as_bytes()).await.unwrap();
            let mut br = BufReader::new(s);
            let mut hs_lines = String::new();
            loop {
                let mut line = String::new();
                tokio::io::AsyncBufReadExt::read_line(&mut br, &mut line)
                    .await
                    .unwrap();
                hs_lines.push_str(&line);
                if line == "\r\n" || line.is_empty() {
                    break;
                }
            }
            assert!(
                hs_lines.starts_with("HTTP/1.1 101"),
                "3-hop BRT2 hub handoff WS upgrade failed: {hs_lines}"
            );
            write_rfc6455_frame(br.get_mut(), 0x80 | WS_OP_TEXT, b"ping-ws", true)
                .await
                .unwrap();
            let (op, payload) = read_rfc6455_frame(&mut br, 65536).await.unwrap();
            assert_eq!(op & 0x0F, WS_OP_TEXT);
            assert_eq!(&payload, b"ws-echo:ping-ws");
        }

        // D) /edge/v1/probe/204 through full 3-hop [po0-gz -> hyonix-sg -> legend-sg (reverse_tunnel)]!
        {
            let probe_claims = ProbeTokenClaims {
                jti: "probe-brt2-1".into(),
                user_id: 1,
                proxy_id: 53,
                ingress_node_id: 1,
                landing_node_id: 3,
                service_tag: String::new(),
                traffic_class: String::new(),
                route_chain: brt2_route.clone(),
                probe_target: PROBE_TARGET_GSTATIC_204.into(),
                iat: now - 1,
                exp: now + 60,
            };
            let probe_tok = sign_probe_token(&central_sk, "k1", &probe_claims).unwrap();
            let mut s = tokio::net::TcpStream::connect(ing_addr).await.unwrap();
            let req = format!(
                "POST {TUNNEL_PROBE_204_PATH} HTTP/1.1\r\nHost: {ing_addr}\r\nX-Berth-Probe-Token: {probe_tok}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            s.write_all(req.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            s.read_to_end(&mut resp).await.unwrap();
            let resp_str = String::from_utf8_lossy(&resp);
            assert!(
                resp_str.starts_with("HTTP/1.1 200"),
                "3-hop BRT2 hub handoff probe/204 failed: {resp_str}"
            );
            let body_json: serde_json::Value =
                serde_json::from_str(resp_str.split("\r\n\r\n").nth(1).unwrap()).unwrap();
            assert_eq!(body_json["ok"], serde_json::json!(true));
            assert_eq!(body_json["upstream_status"], serde_json::json!(204));
            assert_eq!(body_json["ingress_node_id"], serde_json::json!(1));
            assert_eq!(body_json["landing_node_id"], serde_json::json!(3));
            assert_eq!(body_json["landing_node_name"], serde_json::json!("legend-sg"));
            assert_eq!(
                body_json["route_hops"],
                serde_json::json!(["po0-gz", "hyonix-sg", "legend-sg"])
            );
        }

        // E) Security regression checks:
        //    1) Signed 3-hop DIRECT landing (route[2].link_class == "direct") -> HTTP 410 transit_forwarding_retired
        //       on execute, connect, ws-bridge, AND probe/204!
        //    2) Forged header claiming link_class == "reverse_tunnel" against a signed direct lease -> HTTP 403!
        let mut direct_3hop = brt2_route.clone();
        direct_3hop[2].link_class = "direct".into();
        direct_3hop[2].addr = "127.0.0.1:9".into();
        let mut direct_claims = lease_claims.clone();
        direct_claims.lease_id = "l-direct-3hop".into();
        direct_claims.jti = "j-direct-3hop".into();
        direct_claims.route_chain = direct_3hop.clone();
        let direct_lease_tok = sign_lease(&central_sk, "k1", &direct_claims).unwrap();
        let direct_route_hdr = encode_route_header(&direct_3hop).unwrap();
        let forged_brt2_hdr = encode_route_header(&brt2_route).unwrap();

        for path in [TUNNEL_EXECUTE_PATH, TUNNEL_CONNECT_PATH, TUNNEL_WS_BRIDGE_PATH] {
            let mut s = tokio::net::TcpStream::connect(hub_addr).await.unwrap();
            let req = format!(
                "POST {path} HTTP/1.1\r\nHost: {hub_addr}\r\nX-Berth-Route: {direct_route_hdr}\r\nX-Berth-Hop-Index: 1\r\nX-Berth-Lease: {direct_lease_tok}\r\nX-Berth-Upstream-URL: http://{up_http_addr}/v1/responses\r\nX-Berth-Connect-Target: {up_tcp_addr}\r\nContent-Length: 0\r\n\r\n"
            );
            s.write_all(req.as_bytes()).await.unwrap();
            let mut buf = vec![0u8; 2048];
            let n = s.read(&mut buf).await.unwrap();
            let resp = String::from_utf8_lossy(&buf[..n]);
            assert!(
                resp.starts_with("HTTP/1.1 410") && resp.contains("transit_forwarding_retired"),
                "direct 3-hop must return 410 on {path}, got: {resp}"
            );

            // Forged header claiming reverse_tunnel while signed lease has direct -> 403!
            let mut sf = tokio::net::TcpStream::connect(hub_addr).await.unwrap();
            let forged_req = format!(
                "POST {path} HTTP/1.1\r\nHost: {hub_addr}\r\nX-Berth-Route: {forged_brt2_hdr}\r\nX-Berth-Hop-Index: 1\r\nX-Berth-Lease: {direct_lease_tok}\r\nX-Berth-Upstream-URL: http://{up_http_addr}/v1/responses\r\nX-Berth-Connect-Target: {up_tcp_addr}\r\nContent-Length: 0\r\n\r\n"
            );
            sf.write_all(forged_req.as_bytes()).await.unwrap();
            let nf = sf.read(&mut buf).await.unwrap();
            let resp_f = String::from_utf8_lossy(&buf[..nf]);
            assert!(
                resp_f.starts_with("HTTP/1.1 403"),
                "forged reverse_tunnel header against direct lease must return 403 on {path}, got: {resp_f}"
            );
        }

        let direct_probe_claims = ProbeTokenClaims {
            jti: "probe-direct-3hop".into(),
            user_id: 1,
            proxy_id: 53,
            ingress_node_id: 1,
            landing_node_id: 3,
            service_tag: String::new(),
            traffic_class: String::new(),
            route_chain: direct_3hop,
            probe_target: PROBE_TARGET_GSTATIC_204.into(),
            iat: now - 1,
            exp: now + 60,
        };
        let direct_probe_tok = sign_probe_token(&central_sk, "k1", &direct_probe_claims).unwrap();
        let mut sp = tokio::net::TcpStream::connect(hub_addr).await.unwrap();
        let probe_req = format!(
            "POST {TUNNEL_PROBE_204_PATH} HTTP/1.1\r\nHost: {hub_addr}\r\nX-Berth-Probe-Token: {direct_probe_tok}\r\nX-Berth-Hop-Index: 1\r\nContent-Length: 0\r\n\r\n"
        );
        sp.write_all(probe_req.as_bytes()).await.unwrap();
        let mut pbuf = vec![0u8; 2048];
        let pn = sp.read(&mut pbuf).await.unwrap();
        let presp = String::from_utf8_lossy(&pbuf[..pn]);
        assert!(
            presp.starts_with("HTTP/1.1 410") && presp.contains("transit_forwarding_retired"),
            "direct 3-hop probe at hop 1 must return 410, got: {presp}"
        );

        let _ = stop_tx.send(true);
        up_http_task.abort();
        up_tcp_task.abort();
        let _ = ing_srv_task.await;
        let _ = hub_srv_task.await;
        let _ = rev_client_task.await;
        let _ = rev_hub_task.await;
    }

    #[test]
    fn empty_collection_heartbeat_snapshot_clears_obsolete_roles_probes_and_hubs() {
        use crate::prober::ProbeTarget;
        use crate::proto::{RevocationSnapshot, sign_revocation_snapshot};
        use ed25519_dalek::SigningKey;
        use std::collections::BTreeMap;

        let sk = SigningKey::from_bytes(&[23u8; 32]);
        let now = now_unix();
        let gate = AdmissionGate::new(Some(sk.verifying_key()), None, None, 0, 0);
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

        let mut cfg = Config {
            node_id: 10,
            node_name: "node-10".into(),
            roles: vec!["transit".into(), ROLE_LANDING.into()],
            ..Config::default()
        };
        cfg.apply_defaults();

        let guard = Arc::new(CompatSsrfGuard::new(&[], &[]));
        let exec = LandingCageExecutor::new(Arc::clone(&guard));
        let srv = EdgeServer::new(cfg, None, Arc::clone(&gate), None, None, exec, guard);
        let prober = PeerProber::new(10, None, Duration::from_secs(20));
        let rev_client = ReverseTunnelClient::new(10, sk.clone(), "hub.example.com:19445".into(), HashMap::new());

        // 1) Seed non-empty roles, probe targets, and allowed hubs.
        prober.update_targets(vec![ProbeTarget {
            node_id: 5,
            node_name: "hyonix-hk".into(),
            addr: "103.131.130.148:19443".into(),
            roles: vec!["ingress_relay".into()],
        }]);
        rev_client.update_allowed_hub_node_ids(HashSet::from([5]));
        assert_eq!(srv.roles(), vec!["transit", "landing"]);
        assert_eq!(prober.targets().len(), 1);
        assert_eq!(rev_client.allowed_hub_node_ids(), HashSet::from([5]));

        // 2) Omitted fields (`None`) MUST preserve existing state.
        apply_heartbeat_config_snapshot(
            10,
            "node-10",
            "hub.example.com:19445",
            &[],
            &[],
            &srv,
            &prober,
            None,
            Some(&rev_client),
            HeartbeatResult {
                revocation_snapshot: snap.clone(),
                node_roles: None,
                probe_targets: None,
                peer_public_keys: None,
                peer_roles: None,
                grant_limits: None,
            },
        );
        assert_eq!(srv.roles(), vec!["transit", "landing"]);
        assert_eq!(prober.targets().len(), 1);
        assert_eq!(rev_client.allowed_hub_node_ids(), HashSet::from([5]));

        // 3) Authoritative empty collections (`Some(vec![])`) MUST clear obsolete roles, probes, and retired hubs!
        let mut snap2 = snap;
        snap2.seq = 2;
        sign_revocation_snapshot(&sk, "k1", &mut snap2).unwrap();
        apply_heartbeat_config_snapshot(
            10,
            "node-10",
            "hub.example.com:19445",
            &[],
            &[],
            &srv,
            &prober,
            None,
            Some(&rev_client),
            HeartbeatResult {
                revocation_snapshot: snap2,
                node_roles: Some(vec![]),
                probe_targets: Some(vec![]),
                peer_public_keys: Some(HashMap::new()),
                peer_roles: Some(HashMap::new()),
                grant_limits: Some(vec![]),
            },
        );
        assert!(
            srv.roles().is_empty(),
            "authoritative empty node_roles MUST clear obsolete roles"
        );
        assert!(
            prober.targets().is_empty(),
            "authoritative empty probe_targets MUST clear obsolete probe targets"
        );
        assert!(
            rev_client.has_authoritative_allowed_hubs() && rev_client.allowed_hub_node_ids().is_empty(),
            "authoritative empty hub snapshot MUST clear retired hubs"
        );
    }

    #[tokio::test]
    async fn sanitized_http_error_responses_never_leak_central_or_fabric_details() {
        use crate::central::CentralClient;
        use crate::proto::{sign_lease, sign_revocation_snapshot, RevocationSnapshot, RouteHop};
        use ed25519_dalek::SigningKey;
        use http_body_util::BodyExt;
        use std::collections::BTreeMap;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let central_sk = SigningKey::from_bytes(&[31u8; 32]);
        let node_sk = SigningKey::from_bytes(&[32u8; 32]);
        let now = now_unix();

        // 1) Local mock Central returning 403 with internal diagnostic details.
        let mock_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_ln.local_addr().unwrap();
        let mock_task = tokio::spawn(async move {
            if let Ok((mut s, _)) = mock_ln.accept().await {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                let body = b"{\"error\":\"internal_sql_secret=leak-999\"}";
                let resp = format!(
                    "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.write_all(body).await;
            }
        });

        let gate = AdmissionGate::new(Some(central_sk.verifying_key()), None, None, 0, 0);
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
        sign_revocation_snapshot(&central_sk, "k1", &mut snap).unwrap();
        gate.update_snapshot(snap).unwrap();

        let claims = SessionLeaseClaims {
            lease_id: "lease-sanitize-1".into(),
            jti: "jti-sanitize-1".into(),
            work_session_id: 1,
            user_id: 7,
            api_key_id: 0,
            platform: "anthropic".into(),
            account_id: 30,
            cage_id: 30,
            cage_epoch: 1,
            grant_id: 1,
            landing_node_id: 20,
            ingress_node_id: 10,
            service_tag: String::new(),
            route_chain: vec![
                RouteHop {
                    node_id: 10,
                    node_name: "ing-10".into(),
                    role: ROLE_INGRESS_RELAY.into(),
                    addr: "127.0.0.1:19443".into(),
                    link_class: "direct".into(),
                },
                RouteHop {
                    node_id: 20,
                    node_name: "land-20".into(),
                    role: ROLE_LANDING.into(),
                    addr: "127.0.0.1:1".into(),
                    link_class: "direct".into(),
                },
            ],
            cohort_timezone: "America/Chicago".into(),
            cohort_country_code: "US".into(),
            cohort_locale: "en_US.UTF-8".into(),
            lease_epoch: 1,
            rev_seq: 1,
            iat: now - 1,
            exp: now + 300,
        };
        let lease_token = sign_lease(&central_sk, "k1", &claims).unwrap();

        // A) Central 403 permit denial must NOT forward Central's raw body to the client.
        let central_403 = Arc::new(CentralClient::new(&format!("http://{mock_addr}"), 10, node_sk.clone()).unwrap());
        let mut cfg = Config {
            node_id: 10,
            node_name: "ing-10".into(),
            roles: vec![ROLE_INGRESS_RELAY.into()],
            ..Config::default()
        };
        cfg.apply_defaults();
        let guard = Arc::new(CompatSsrfGuard::new(&[], &[]));
        let exec = LandingCageExecutor::new(Arc::clone(&guard));
        let srv_403 = EdgeServer::new(cfg.clone(), Some(central_403), Arc::clone(&gate), None, None, exec, guard);
        let (_cancel_tx, mut cancel_rx) = watch::channel(None);
        let Err(resp_403) = srv_403
            .acquire_account_permit_with_wait(&claims, &mut cancel_rx)
            .await
        else {
            panic!("expected 403 permit error response");
        };
        assert_eq!(resp_403.status(), StatusCode::FORBIDDEN);
        let body_403 = String::from_utf8_lossy(&resp_403.into_body().collect().await.unwrap().to_bytes()).into_owned();
        assert!(body_403.contains("account_permit_forbidden"), "body={body_403}");
        assert!(!body_403.contains("leak-999") && !body_403.contains("internal_sql_secret"), "leaked raw central body: {body_403}");
        mock_task.await.unwrap();

        // B) Unreachable Central permit authority must return sanitized 503 without peer address/error chain.
        let central_down = Arc::new(CentralClient::new("http://127.0.0.1:1", 10, node_sk).unwrap());
        let guard2 = Arc::new(CompatSsrfGuard::new(&[], &[]));
        let exec2 = LandingCageExecutor::new(Arc::clone(&guard2));
        let srv_down = EdgeServer::new(cfg, Some(central_down), Arc::clone(&gate), None, None, exec2, guard2);
        let Err(resp_503) = srv_down
            .acquire_account_permit_with_wait(&claims, &mut cancel_rx)
            .await
        else {
            panic!("expected 503 permit unavailable response");
        };
        assert_eq!(resp_503.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body_503 = String::from_utf8_lossy(&resp_503.into_body().collect().await.unwrap().to_bytes()).into_owned();
        assert!(body_503.contains("account_permit_unavailable"), "body={body_503}");
        assert!(!body_503.contains("127.0.0.1:1") && !body_503.contains("Connection refused"), "leaked internal transport error: {body_503}");

        // B2) NEW P2-2 & P2-6: GrantAuthorityUnavailable AND WalError::Io must return sanitized 503
        //     without internal Fabric/Central/filesystem diagnostics (never HTTP 401!).
        let grant_err_resp = admission_error_response(&AdmissionError::Wal(
            crate::wal::WalError::GrantAuthorityUnavailable(
                "central HarborFabric trunk dial to unix:///run/fabricd.sock failed: secret-diag".into(),
            ),
        ));
        assert_eq!(grant_err_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let grant_err_body = String::from_utf8_lossy(
            &grant_err_resp.into_body().collect().await.unwrap().to_bytes(),
        )
        .into_owned();
        assert!(grant_err_body.contains("landing_grant_authority_unavailable"), "body={grant_err_body}");
        assert!(
            !grant_err_body.contains("fabricd.sock") && !grant_err_body.contains("secret-diag"),
            "leaked grant authority transport details: {grant_err_body}"
        );

        let wal_io_err = AdmissionError::Wal(crate::wal::WalError::Io(std::io::Error::other(
            "ENOSPC on /var/lib/berth/grant.wal",
        )));
        assert_eq!(
            wal_io_err.http_status_and_code(),
            (503, "landing_grant_persistence_unavailable")
        );
        let wal_io_resp = admission_error_response(&wal_io_err);
        assert_eq!(wal_io_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let wal_io_body = String::from_utf8_lossy(
            &wal_io_resp.into_body().collect().await.unwrap().to_bytes(),
        )
        .into_owned();
        assert!(wal_io_body.contains("landing_grant_persistence_unavailable"), "body={wal_io_body}");
        assert!(
            !wal_io_body.contains("ENOSPC") && !wal_io_body.contains("/var/lib/berth"),
            "leaked WAL filesystem diagnostics: {wal_io_body}"
        );

        // C) Ingress tunnel dispatch failure to unreachable next hop must return sanitized 502 body.
        let srv_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_ln.local_addr().unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        let srv_task = tokio::spawn({
            let s = Arc::clone(&srv_down);
            async move { s.serve_listener(srv_ln, stop_rx).await }
        });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let http_resp = client
            .get(format!("http://{srv_addr}/v1/messages"))
            .header("X-Berth-Lease", &lease_token)
            .header("X-Berth-Upstream-URL", "https://api.anthropic.com/v1/messages")
            .send()
            .await
            .unwrap();
        assert_eq!(http_resp.status().as_u16(), 502);
        let http_body = http_resp.text().await.unwrap();
        assert_eq!(http_body, "tunnel dispatch failed");
        let _ = stop_tx.send(true);
        let _ = srv_task.await;
    }

    #[test]
    fn local_grant_429_sets_local_limit_header_and_rejected_snapshot_skips_config_mutation() {
        use crate::prober::ProbeTarget;
        use crate::proto::{RevocationSnapshot, sign_revocation_snapshot};
        use ed25519_dalek::SigningKey;
        use std::collections::BTreeMap;

        for err in [
            AdmissionError::GrantConcurrencyLimit,
            AdmissionError::GrantRpmLimit,
        ] {
            let resp = admission_error_response(&err);
            assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(
                resp.headers()
                    .get(HEADER_LOCAL_LIMIT)
                    .and_then(|v| v.to_str().ok()),
                Some("true"),
                "local grant 429 must mark x-berth-local-limit: true"
            );
        }

        let sk = SigningKey::from_bytes(&[61u8; 32]);
        let now = now_unix();
        let gate = AdmissionGate::new(Some(sk.verifying_key()), None, None, 0, 0);
        let mut snap_hi = RevocationSnapshot {
            seq: 10,
            issued_at: now - 1,
            valid_until: now + 120,
            revoked_lease_ids: vec![],
            revoked_grant_ids: vec![],
            revoked_api_key_ids: vec![],
            cage_min_epochs: BTreeMap::new(),
            kid: String::new(),
            sig: String::new(),
        };
        sign_revocation_snapshot(&sk, "k1", &mut snap_hi).unwrap();
        gate.update_snapshot(snap_hi).unwrap();

        let mut cfg = Config {
            node_id: 10,
            node_name: "node-10".into(),
            roles: vec![ROLE_LANDING.into()],
            ..Config::default()
        };
        cfg.apply_defaults();
        let guard = Arc::new(CompatSsrfGuard::new(&[], &[]));
        let exec = LandingCageExecutor::new(Arc::clone(&guard));
        let srv = EdgeServer::new(cfg, None, Arc::clone(&gate), None, None, exec, guard);
        let prober = PeerProber::new(10, None, Duration::from_secs(20));
        prober.update_targets(vec![ProbeTarget {
            node_id: 5,
            node_name: "hub-5".into(),
            addr: "198.51.100.5:19443".into(),
            roles: vec![ROLE_INGRESS_RELAY.into()],
        }]);

        // Stale seq=5 snapshot carrying empty roles/probes MUST be rejected without mutating roles/probes!
        let mut snap_old = RevocationSnapshot {
            seq: 5,
            issued_at: now - 2,
            valid_until: now + 120,
            revoked_lease_ids: vec![],
            revoked_grant_ids: vec![],
            revoked_api_key_ids: vec![],
            cage_min_epochs: BTreeMap::new(),
            kid: String::new(),
            sig: String::new(),
        };
        sign_revocation_snapshot(&sk, "k1", &mut snap_old).unwrap();
        apply_heartbeat_config_snapshot(
            10,
            "node-10",
            "",
            &[],
            &[],
            &srv,
            &prober,
            None,
            None,
            HeartbeatResult {
                revocation_snapshot: snap_old,
                node_roles: Some(vec![]),
                probe_targets: Some(vec![]),
                peer_public_keys: None,
                peer_roles: None,
                grant_limits: None,
            },
        );
        assert_eq!(srv.roles(), vec![ROLE_LANDING]);
        assert_eq!(prober.targets().len(), 1);
    }

    #[tokio::test]
    async fn response_header_deadline_body_error_propagation_and_sse_idle_stall() {
        use crate::proto::{RevocationSnapshot, RouteHop, sign_lease, sign_revocation_snapshot};
        use ed25519_dalek::SigningKey;
        use http_body_util::BodyExt;
        use std::collections::BTreeMap;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let central_sk = SigningKey::from_bytes(&[62u8; 32]);
        let now = now_unix();

        // Mock upstream:
        // - /hang: never sends headers (tests first-response-header deadline -> 504)
        // - /truncated: sends 200 + chunked + 1 chunk then abruptly resets/closes without 0\r\n\r\n
        // - /sse-stall: sends 200 text/event-stream + 1 event then stalls forever
        let up_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_ln.local_addr().unwrap();
        let up_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = up_ln.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let Ok(n) = s.read(&mut buf).await else { return };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("/");
                    if path == "/hang" {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    } else if path == "/truncated" {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n5\r\nhello\r\n")
                            .await;
                        let _ = s.flush().await;
                        drop(s);
                    } else if path == "/sse-stall" {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/event-stream\r\n\r\nf\r\ndata: {\"a\":1}\n\n\r\n")
                            .await;
                        let _ = s.flush().await;
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    }
                });
            }
        });

        let gate = AdmissionGate::new(Some(central_sk.verifying_key()), None, None, 0, 0);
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
        sign_revocation_snapshot(&central_sk, "k1", &mut snap).unwrap();
        gate.update_snapshot(snap).unwrap();

        let mut cfg = Config {
            node_id: 7,
            node_name: "land-timers".into(),
            roles: vec![ROLE_INGRESS_RELAY.into(), ROLE_LANDING.into()],
            test_allow_loopback_hosts: vec![up_addr.to_string()],
            upstream_response_header_timeout: Some(Duration::from_millis(200)),
            stream_upstream_idle_timeout: Some(Duration::from_millis(200)),
            stream_downstream_write_timeout: Some(Duration::from_millis(200)),
            ..Config::default()
        };
        cfg.apply_defaults();
        let guard = Arc::new(CompatSsrfGuard::new(&[], &[up_addr.to_string()]));
        let exec = LandingCageExecutor::new(Arc::clone(&guard));
        let srv = EdgeServer::new(cfg, None, Arc::clone(&gate), None, None, exec, guard);

        let claims = SessionLeaseClaims {
            lease_id: "l-timers".into(),
            jti: "j-timers".into(),
            work_session_id: 1,
            user_id: 1,
            api_key_id: 1,
            platform: "anthropic".into(),
            account_id: 1,
            cage_id: 1,
            cage_epoch: 1,
            grant_id: 0,
            ingress_node_id: 7,
            landing_node_id: 7,
            service_tag: String::new(),
            route_chain: vec![RouteHop {
                node_id: 7,
                node_name: "land-timers".into(),
                role: ROLE_LANDING.into(),
                addr: String::new(),
                link_class: "direct".into(),
            }],
            cohort_timezone: "UTC".into(),
            cohort_country_code: "US".into(),
            cohort_locale: "en_US.UTF-8".into(),
            lease_epoch: 1,
            rev_seq: 1,
            iat: now - 1,
            exp: now + 300,
        };
        let lease_tok = sign_lease(&central_sk, "k1", &claims).unwrap();

        // 1) Hanging upstream response headers -> 504 within ~200ms!
        let t0 = Instant::now();
        let resp_hang = Arc::clone(&srv)
            .execute_landing_http_inner(
                &lease_tok,
                "POST",
                &format!("http://{up_addr}/hang"),
                &HeaderMap::new(),
                Bytes::from_static(b"{}"),
                false,
            )
            .await;
        assert_eq!(resp_hang.status(), StatusCode::GATEWAY_TIMEOUT);
        assert!(t0.elapsed() < Duration::from_secs(2));

        // 2) Truncated upstream chunked body -> body stream yields Err (NOT clean EOF None)!
        let resp_trunc = Arc::clone(&srv)
            .execute_landing_http_inner(
                &lease_tok,
                "POST",
                &format!("http://{up_addr}/truncated"),
                &HeaderMap::new(),
                Bytes::from_static(b"{}"),
                false,
            )
            .await;
        assert_eq!(resp_trunc.status(), StatusCode::OK);
        let mut trunc_body = resp_trunc.into_body();
        let mut saw_err = false;
        while let Some(frame_res) = trunc_body.frame().await {
            if frame_res.is_err() {
                saw_err = true;
                break;
            }
        }
        assert!(saw_err, "truncated upstream chunked stream must propagate body error instead of clean EOF");

        // 3) Stalled SSE stream -> idle timer fires ~200ms, emits idle timeout error frame/error and terminates!
        let t_sse = Instant::now();
        let resp_sse = Arc::clone(&srv)
            .execute_landing_http_inner(
                &lease_tok,
                "POST",
                &format!("http://{up_addr}/sse-stall"),
                &HeaderMap::new(),
                Bytes::from_static(b"{}"),
                false,
            )
            .await;
        assert_eq!(resp_sse.status(), StatusCode::OK);
        let mut sse_body = resp_sse.into_body();
        let mut saw_idle_notice = false;
        let mut saw_idle_err = false;
        while let Some(frame_res) = sse_body.frame().await {
            match frame_res {
                Ok(f) => {
                    if let Some(d) = f.data_ref()
                        && String::from_utf8_lossy(d).contains("upstream_stream_idle_timeout")
                    {
                        saw_idle_notice = true;
                    }
                }
                Err(_) => {
                    saw_idle_err = true;
                    break;
                }
            }
        }
        assert!(saw_idle_notice && saw_idle_err, "stalled SSE must emit idle timeout notice and error");
        assert!(t_sse.elapsed() < Duration::from_secs(2));

        up_task.abort();
    }

    #[tokio::test]
    async fn credential_singleflight_swr_grace_and_permit_retry_after_same_op_id() {
        use crate::central::CentralClient;
        use crate::proto::RouteHop;
        use ed25519_dalek::SigningKey;
        use std::sync::atomic::AtomicUsize;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let now = now_unix();
        let cred_calls = Arc::new(AtomicUsize::new(0));
        let cred_calls_c = Arc::clone(&cred_calls);
        let cred_fail_mode = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let cred_fail_c = Arc::clone(&cred_fail_mode);
        let cred_hold = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let cred_hold_c = Arc::clone(&cred_hold);
        let cred_entered = Arc::new(tokio::sync::Notify::new());
        let cred_entered_c = Arc::clone(&cred_entered);
        let cred_release = Arc::new(tokio::sync::Notify::new());
        let cred_release_c = Arc::clone(&cred_release);
        let permit_ops: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let permit_ops_c = Arc::clone(&permit_ops);

        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let srv_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = ln.accept().await {
                let cred_calls_c = Arc::clone(&cred_calls_c);
                let cred_fail_c = Arc::clone(&cred_fail_c);
                let cred_hold_c = Arc::clone(&cred_hold_c);
                let cred_entered_c = Arc::clone(&cred_entered_c);
                let cred_release_c = Arc::clone(&cred_release_c);
                let permit_ops_c = Arc::clone(&permit_ops_c);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let Ok(n) = s.read(&mut buf).await else { return };
                    let raw = String::from_utf8_lossy(&buf[..n]);
                    let first = raw.lines().next().unwrap_or("");
                    let path = first.split_whitespace().nth(1).unwrap_or("");
                    let body_str = raw.split("\r\n\r\n").nth(1).unwrap_or("");

                    if path.starts_with("/api/v1/internal/edge/account-credential") {
                        cred_calls_c.fetch_add(1, Ordering::SeqCst);
                        if cred_hold_c.load(Ordering::SeqCst) {
                            let release_fut = cred_release_c.notified();
                            tokio::pin!(release_fut);
                            release_fut.as_mut().enable();
                            cred_entered_c.notify_one();
                            release_fut.await;
                        }
                        if cred_fail_c.load(Ordering::SeqCst) {
                            let resp = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
                            let _ = s.write_all(resp.as_bytes()).await;
                        } else {
                            let body = format!(
                                r#"{{"code":0,"data":{{"account_id":30,"platform":"anthropic","account_type":"oauth","base_url":"https://api.anthropic.com","headers":{{"authorization":"Bearer tok-1"}},"expires_at_unix":{},"policy_version":1}}}}"#,
                                now + 120
                            );
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = s.write_all(resp.as_bytes()).await;
                        }
                    } else if path.starts_with("/api/v1/internal/edge/account-permit/acquire") {
                        let v: serde_json::Value = serde_json::from_str(body_str).unwrap_or_default();
                        let op = v["operation_id"].as_str().unwrap_or("").to_string();
                        let attempt = {
                            let mut ops = permit_ops_c.lock().unwrap();
                            ops.push(op);
                            ops.len()
                        };
                        let resp = if attempt == 1 {
                            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_string()
                        } else if attempt == 2 {
                            let b = r#"{"code":0,"data":{"acquired":false,"account_id":30,"max_concurrency":1,"current_concurrency":1}}"#;
                            format!(
                                "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nRetry-After: 1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                b.len(),
                                b
                            )
                        } else {
                            let b = r#"{"code":0,"data":{"acquired":true,"account_id":30,"parent_account_id":0,"max_concurrency":1,"current_concurrency":1,"ttl_seconds":30,"policy_version":2}}"#;
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                b.len(),
                                b
                            )
                        };
                        let _ = s.write_all(resp.as_bytes()).await;
                    } else {
                        let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
                        let _ = s.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        let central = Arc::new(
            CentralClient::new(
                &format!("http://{addr}"),
                10,
                SigningKey::from_bytes(&[63u8; 32]),
            )
            .unwrap(),
        );
        let mut cfg = Config {
            node_id: 10,
            node_name: "land-10".into(),
            roles: vec![ROLE_LANDING.into()],
            ..Config::default()
        };
        cfg.apply_defaults();
        let gate = AdmissionGate::new(None, None, None, 0, 0);
        let guard = Arc::new(CompatSsrfGuard::new(&[], &[]));
        let exec = LandingCageExecutor::new(Arc::clone(&guard));
        let srv = EdgeServer::new(cfg, Some(central), gate, None, None, exec, guard);

        let claims = SessionLeaseClaims {
            lease_id: "l-cred-sf".into(),
            jti: "j-cred-sf".into(),
            work_session_id: 1,
            user_id: 1,
            api_key_id: 1,
            platform: "anthropic".into(),
            account_id: 30,
            cage_id: 30,
            cage_epoch: 1,
            grant_id: 0,
            ingress_node_id: 10,
            landing_node_id: 10,
            service_tag: String::new(),
            route_chain: vec![RouteHop {
                node_id: 10,
                node_name: "land-10".into(),
                role: ROLE_LANDING.into(),
                addr: String::new(),
                link_class: "direct".into(),
            }],
            cohort_timezone: "UTC".into(),
            cohort_country_code: "US".into(),
            cohort_locale: "en_US.UTF-8".into(),
            lease_epoch: 1,
            rev_seq: 1,
            iat: now - 1,
            exp: now + 300,
        };

        // 1) 20 concurrent credential misses coalesce to EXACTLY 1 Central RPC!
        let mut futs = Vec::new();
        for _ in 0..20 {
            let s = Arc::clone(&srv);
            let c = claims.clone();
            futs.push(tokio::spawn(async move {
                s.resolve_upstream_credential(&c).await
            }));
        }
        tokio::time::timeout(Duration::from_secs(2), cred_entered.notified())
            .await
            .expect("leader credential RPC must enter server");
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                // 1 stored inside InflightCredFlight + 1 leader rx + 19 joiners = 21 receivers.
                let subscribed = srv
                    .cred_state
                    .lock()
                    .unwrap()
                    .inflight
                    .get("l-cred-sf:30")
                    .is_some_and(|f| f.tx.receiver_count() >= 21);
                if subscribed {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("all 20 concurrent callers must subscribe to singleflight");
        cred_hold.store(false, Ordering::SeqCst);
        cred_release.notify_waiters();
        for f in futs {
            assert!(f.await.unwrap().unwrap().is_some());
        }
        assert_eq!(cred_calls.load(Ordering::SeqCst), 1);

        // 2) Verify realistic 120s Central envelope gets soft TTL <= 55s (leaving >60s SWR window),
        //    and when local soft TTL expires during Central 503 -> bounded SWR grace succeeds!
        {
            let mut st = srv.cred_state.lock().unwrap();
            let entry = st.entries.get_mut("l-cred-sf:30").unwrap();
            let soft_rem = entry.expires_at.saturating_duration_since(Instant::now());
            assert!(
                soft_rem <= Duration::from_secs(56),
                "120s credential envelope must soft-expire well before hard expiry; got {soft_rem:?}"
            );
            entry.expires_at = Instant::now() - Duration::from_secs(1);
        }
        cred_fail_mode.store(true, Ordering::SeqCst);
        let swr = srv.resolve_upstream_credential(&claims).await.unwrap();
        assert!(swr.is_some(), "valid >30s token must use bounded SWR grace during Central 503");

        // 3) Hard validity <= 30s MUST NOT use SWR grace -> fails closed with Unavailable!
        {
            let mut st = srv.cred_state.lock().unwrap();
            let entry = st.entries.get_mut("l-cred-sf:30").unwrap();
            entry.expires_at = Instant::now() - Duration::from_secs(1);
            entry.cred.expires_at_unix = now_unix() + 25;
        }
        assert!(matches!(
            srv.resolve_upstream_credential(&claims).await,
            Err(CredentialError::Unavailable(_))
        ));

        // 3b) P1 #13: Evicting while an inflight fetch is pending supersedes the old flight so a
        //     post-eviction caller starts a fresh fetch instead of joining the stale inflight RPC!
        cred_fail_mode.store(false, Ordering::SeqCst);
        srv.evict_upstream_credential("l-cred-sf", 30);
        let calls_before_evict = cred_calls.load(Ordering::SeqCst);
        cred_hold.store(true, Ordering::SeqCst);
        let srv_f1 = Arc::clone(&srv);
        let claims_f1 = claims.clone();
        let h_old = tokio::spawn(async move { srv_f1.resolve_upstream_credential(&claims_f1).await });
        tokio::time::timeout(Duration::from_secs(2), cred_entered.notified())
            .await
            .expect("pre-eviction credential RPC must enter server");
        srv.evict_upstream_credential("l-cred-sf", 30);
        cred_hold.store(false, Ordering::SeqCst);
        let r_new = srv.resolve_upstream_credential(&claims).await;
        assert!(r_new.unwrap().is_some());
        cred_release.notify_waiters();
        let _ = h_old.await;
        assert!(
            cred_calls.load(Ordering::SeqCst) >= calls_before_evict + 2,
            "post-eviction caller must issue a fresh credential RPC instead of joining pre-eviction inflight"
        );

        // 4) Permit acquire retries transient 503 and honors Retry-After: 1 on 429 using SAME operation_id!
        let (_tx, mut cancel_rx) = watch::channel(None);
        let t_p = Instant::now();
        let permit = srv
            .acquire_account_permit_with_wait(&claims, &mut cancel_rx)
            .await
            .expect("permit must succeed on 3rd attempt")
            .expect("some permit");
        assert!(t_p.elapsed() >= Duration::from_millis(950), "must honor Retry-After: 1");
        assert_eq!(permit.policy_version(), 2);
        let ops = permit_ops.lock().unwrap().clone();
        assert_eq!(ops.len(), 3);
        assert_eq!(ops[0], ops[1]);
        assert_eq!(ops[1], ops[2]);
        drop(permit);
        srv_task.abort();
    }

    #[tokio::test]
    async fn ws_non_101_status_propagation_and_oauth_expired_deadline_plus_sem_release() {
        use crate::central::{CentralClient, OAuthTaskDto};
        use crate::proto::{RevocationSnapshot, RouteHop, sign_lease, sign_revocation_snapshot};
        use ed25519_dalek::SigningKey;
        use std::collections::BTreeMap;
        use std::sync::atomic::AtomicUsize;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let now = now_unix();
        let central_sk = SigningKey::from_bytes(&[64u8; 32]);

        // 1) Mock WS upstream rejecting first with 401 and second with 429 + Retry-After: 7.
        let ws_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_addr = ws_ln.local_addr().unwrap();
        let ws_hits = Arc::new(AtomicUsize::new(0));
        let ws_hits_c = Arc::clone(&ws_hits);
        let ws_task = tokio::spawn(async move {
            for i in 0..2usize {
                let Ok((mut s, _)) = ws_ln.accept().await else { break };
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                ws_hits_c.fetch_add(1, Ordering::SeqCst);
                let resp = if i == 0 {
                    "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 7\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                };
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });

        let gate = AdmissionGate::new(Some(central_sk.verifying_key()), None, None, 0, 0);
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
        sign_revocation_snapshot(&central_sk, "k1", &mut snap).unwrap();
        gate.update_snapshot(snap).unwrap();

        let mut cfg = Config {
            node_id: 7,
            node_name: "land-ws-oauth".into(),
            roles: vec![ROLE_INGRESS_RELAY.into(), ROLE_LANDING.into()],
            test_allow_loopback_hosts: vec![ws_addr.to_string()],
            ..Config::default()
        };
        cfg.apply_defaults();
        let guard = Arc::new(CompatSsrfGuard::new(&[], &[ws_addr.to_string()]));
        let exec = LandingCageExecutor::new(Arc::clone(&guard));
        let srv = EdgeServer::new(cfg, None, Arc::clone(&gate), None, None, exec, guard);

        let claims = SessionLeaseClaims {
            lease_id: "l-ws-err".into(),
            jti: "j-ws-err".into(),
            work_session_id: 1,
            user_id: 1,
            api_key_id: 1,
            platform: "openai".into(),
            account_id: 42,
            cage_id: 42,
            cage_epoch: 1,
            grant_id: 0,
            ingress_node_id: 7,
            landing_node_id: 7,
            service_tag: String::new(),
            route_chain: vec![RouteHop {
                node_id: 7,
                node_name: "land-ws-oauth".into(),
                role: ROLE_LANDING.into(),
                addr: String::new(),
                link_class: "direct".into(),
            }],
            cohort_timezone: "UTC".into(),
            cohort_country_code: "US".into(),
            cohort_locale: "en_US.UTF-8".into(),
            lease_epoch: 1,
            rev_seq: 1,
            iat: now - 1,
            exp: now + 300,
        };
        let lease_tok = sign_lease(&central_sk, "k1", &claims).unwrap();

        // Seed cached credential and verify 401 evicts it!
        srv.cred_state.lock().unwrap().entries.insert(
            "l-ws-err:42".into(),
            CachedCred {
                cred: UpstreamCredentialDto {
                    account_id: 42,
                    platform: "openai".into(),
                    account_type: "oauth".into(),
                    auth_mode: String::new(),
                    base_url: format!("http://{ws_addr}"),
                    headers: HashMap::new(),
                    expires_at_unix: now + 300,
                    account_concurrency: 0,
                    policy_version: 1,
                    cage_identity: None,
                },
                expires_at: Instant::now() + Duration::from_secs(60),
            },
        );
        let req_401 = Request::builder()
            .method(Method::POST)
            .uri(TUNNEL_WS_BRIDGE_PATH)
            .header(HEADER_LEASE, &lease_tok)
            .header(HEADER_UPSTREAM_URL, format!("ws://{ws_addr}/v1/responses"))
            .body(full_body(Bytes::new()))
            .unwrap();
        // Test through dial_websocket directly + handle_tunnel_ws_bridge mapping via live listener.
        drop(req_401);

        let srv_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_ln.local_addr().unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        let srv_task = tokio::spawn({
            let s = Arc::clone(&srv);
            async move { s.serve_listener(srv_ln, stop_rx).await }
        });

        let route_hdr = encode_route_header(&claims.route_chain).unwrap();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let r401 = client
            .post(format!("http://{srv_addr}{TUNNEL_WS_BRIDGE_PATH}"))
            .header(HEADER_LEASE, &lease_tok)
            .header(HEADER_ROUTE, &route_hdr)
            .header(HEADER_HOP_INDEX, "0")
            .header(HEADER_UPSTREAM_URL, format!("ws://{ws_addr}/v1/responses"))
            .send()
            .await
            .unwrap();
        assert_eq!(r401.status().as_u16(), 401);
        assert!(
            !srv.cred_state.lock().unwrap().entries.contains_key("l-ws-err:42"),
            "401 WS handshake must evict cached upstream credential"
        );

        let r429 = client
            .post(format!("http://{srv_addr}{TUNNEL_WS_BRIDGE_PATH}"))
            .header(HEADER_LEASE, &lease_tok)
            .header(HEADER_ROUTE, &route_hdr)
            .header(HEADER_HOP_INDEX, "0")
            .header(HEADER_UPSTREAM_URL, format!("ws://{ws_addr}/v1/responses"))
            .send()
            .await
            .unwrap();
        assert_eq!(r429.status().as_u16(), 429);
        assert_eq!(
            r429.headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok()),
            Some("7")
        );

        // 2) OAuth task with past deadline_unix_ms MUST fail pre_send with ZERO provider dials!
        let hits_before = ws_hits.load(Ordering::SeqCst);
        let expired_task = OAuthTaskDto {
            task_id: "t-exp".into(),
            node_id: 7,
            account_id: 42,
            cage_epoch: 1,
            accept_language: String::new(),
            kind: "oauth_exchange".into(),
            target_url: format!("http://{ws_addr}/oauth/token"),
            method: "POST".into(),
            headers: HashMap::new(),
            body_base64: String::new(),
            follow_redirects: false,
            claim_id: "c-exp".into(),
            tls_profile: String::new(),
            header_order: Vec::new(),
            timeout_ms: 5000,
            deadline_unix_ms: chrono::Utc::now().timestamp_millis() - 500,
        };
        let completion = srv.execute_single_oauth_task_only(expired_task).await;
        assert_eq!(completion.error_phase, Some("pre_send"));
        assert_eq!(ws_hits.load(Ordering::SeqCst), hits_before);

        // 3) Slow Central /complete delivery runs detached without occupying oauth_sem!
        let comp_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let comp_addr = comp_ln.local_addr().unwrap();
        let comp_done = Arc::new(AtomicUsize::new(0));
        let comp_done_c = Arc::clone(&comp_done);
        let comp_srv = tokio::spawn(async move {
            if let Ok((mut s, _)) = comp_ln.accept().await {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                tokio::time::sleep(Duration::from_millis(250)).await;
                let b = r#"{"code":0,"data":{"completion_outcome":"accepted"}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    b.len(),
                    b
                );
                let _ = s.write_all(resp.as_bytes()).await;
                comp_done_c.fetch_add(1, Ordering::SeqCst);
            }
        });
        let comp_central = Arc::new(
            CentralClient::new(
                &format!("http://{comp_addr}"),
                7,
                SigningKey::from_bytes(&[65u8; 32]),
            )
            .unwrap(),
        );
        let sem_before = srv.oauth_sem.available_permits();
        let del_permit = Arc::clone(&srv.oauth_delivery_sem).acquire_owned().await.unwrap();
        let srv_del = Arc::clone(&srv);
        let del_task = tokio::spawn(async move {
            let _dp = del_permit;
            srv_del.report_oauth_completion(&comp_central, &completion).await;
        });
        assert_eq!(
            srv.oauth_sem.available_permits(),
            sem_before,
            "detached completion delivery must not hold execution oauth_sem permits"
        );
        del_task.await.unwrap();
        comp_srv.await.unwrap();
        assert_eq!(comp_done.load(Ordering::SeqCst), 1);

        let _ = stop_tx.send(true);
        let _ = srv_task.await;
        ws_task.abort();
    }

    #[tokio::test]
    async fn stream_error_slot_nonblocking_permit_abandon_release_and_oauth_loop_decoupling() {
        use crate::central::{CentralClient, OAuthTaskDto};
        use crate::proto::RouteHop;
        use ed25519_dalek::SigningKey;
        use http_body_util::BodyExt;
        use std::sync::atomic::AtomicUsize;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // 1) P1 #10: Terminal error slot delivers error without blocking producer even when channel is full!
        let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, EdgeBodyError>>(2);
        let err_slot = Arc::new(Mutex::new(None));
        let mut body = channel_body_with_error_slot(rx, Arc::clone(&err_slot));
        tx.try_send(Ok(Frame::data(Bytes::from_static(b"chunk-1"))))
            .unwrap();
        tx.try_send(Ok(Frame::data(Bytes::from_static(b"chunk-2"))))
            .unwrap();
        // Channel is now completely full; setting terminal error & dropping tx must return immediately.
        set_terminal_body_error(
            &err_slot,
            stream_io_body_error(std::io::ErrorKind::BrokenPipe, "upstream_stream_reset"),
        );
        drop(tx);
        let mut chunks = Vec::new();
        let mut saw_terminal_err = false;
        while let Some(res) = body.frame().await {
            match res {
                Ok(f) => {
                    if let Some(d) = f.data_ref() {
                        chunks.push(d.clone());
                    }
                }
                Err(e) => {
                    assert!(e.to_string().contains("upstream_stream_reset"));
                    saw_terminal_err = true;
                    break;
                }
            }
        }
        assert_eq!(chunks.len(), 2);
        assert!(saw_terminal_err, "terminal error slot must fire after queued frames drain");

        // 2) P1 #14: Dropping acquire_account_permit_with_wait mid-RPC triggers RAII release with SAME op_id!
        let acquired_op: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let acquired_op_c = Arc::clone(&acquired_op);
        let released_op: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let released_op_c = Arc::clone(&released_op);
        let permit_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let permit_addr = permit_ln.local_addr().unwrap();
        let permit_srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = permit_ln.accept().await {
                let acq = Arc::clone(&acquired_op_c);
                let rel = Arc::clone(&released_op_c);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let Ok(n) = s.read(&mut buf).await else { return };
                    let raw = String::from_utf8_lossy(&buf[..n]);
                    let first = raw.lines().next().unwrap_or("");
                    let path = first.split_whitespace().nth(1).unwrap_or("");
                    let body_str = raw.split("\r\n\r\n").nth(1).unwrap_or("");
                    let v: serde_json::Value = serde_json::from_str(body_str).unwrap_or_default();
                    let op = v["operation_id"].as_str().unwrap_or("").to_string();
                    if path.contains("/account-permit/acquire") {
                        *acq.lock().unwrap() = Some(op);
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        let b = r#"{"code":0,"data":{"acquired":true,"account_id":55,"parent_account_id":0,"max_concurrency":1,"current_concurrency":1,"ttl_seconds":30,"policy_version":1}}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            b.len(),
                            b
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    } else if path.contains("/account-permit/release") {
                        *rel.lock().unwrap() = Some(op);
                        let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
                        let _ = s.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        let permit_central = Arc::new(
            CentralClient::new(
                &format!("http://{permit_addr}"),
                11,
                SigningKey::from_bytes(&[71u8; 32]),
            )
            .unwrap(),
        );
        let mut cfg = Config {
            node_id: 11,
            node_name: "land-abandon".into(),
            roles: vec![ROLE_LANDING.into()],
            ..Config::default()
        };
        cfg.apply_defaults();
        let gate = AdmissionGate::new(None, None, None, 0, 0);
        let guard = Arc::new(CompatSsrfGuard::new(&[], &[]));
        let exec = LandingCageExecutor::new(Arc::clone(&guard));
        let srv = EdgeServer::new(cfg, Some(permit_central), gate, None, None, exec, guard);

        let now = now_unix();
        let claims = SessionLeaseClaims {
            lease_id: "l-abandon".into(),
            jti: "j-abandon".into(),
            work_session_id: 1,
            user_id: 1,
            api_key_id: 1,
            platform: "anthropic".into(),
            account_id: 55,
            cage_id: 55,
            cage_epoch: 1,
            grant_id: 0,
            ingress_node_id: 11,
            landing_node_id: 11,
            service_tag: String::new(),
            route_chain: vec![RouteHop {
                node_id: 11,
                node_name: "land-abandon".into(),
                role: ROLE_LANDING.into(),
                addr: String::new(),
                link_class: "direct".into(),
            }],
            cohort_timezone: "UTC".into(),
            cohort_country_code: "US".into(),
            cohort_locale: "en_US.UTF-8".into(),
            lease_epoch: 1,
            rev_seq: 1,
            iat: now - 1,
            exp: now + 300,
        };
        let (_tx, mut cancel_rx) = watch::channel(None);
        let timed_out = tokio::time::timeout(
            Duration::from_millis(50),
            srv.acquire_account_permit_with_wait(&claims, &mut cancel_rx),
        )
        .await;
        assert!(timed_out.is_err(), "future must be dropped mid-acquire");
        // Wait briefly for RAII Drop guard's spawned release RPC to arrive at Central.
        let mut matched = false;
        for _ in 0..40 {
            let a = acquired_op.lock().unwrap().clone();
            let r = released_op.lock().unwrap().clone();
            if a.is_some() && a == r {
                matched = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(
            matched,
            "dropping acquire_account_permit mid-RPC must trigger automatic release for the exact operation_id"
        );
        permit_srv.abort();

        // 3) P1 #17 & P2 #4: Real run_oauth_task_loop frees oauth_sem before slow /complete
        //    so a 2nd provider task runs immediately, AND tasks with <=250ms remaining fail pre_send!
        let prov_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let prov_addr = prov_ln.local_addr().unwrap();
        let prov_hits = Arc::new(AtomicUsize::new(0));
        let prov_hits_c = Arc::clone(&prov_hits);
        let prov_srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = prov_ln.accept().await {
                let ph = Arc::clone(&prov_hits_c);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = s.read(&mut buf).await;
                    ph.fetch_add(1, Ordering::SeqCst);
                    let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });

        let comp_unblock = Arc::new(tokio::sync::Notify::new());
        let comp_unblock_c = Arc::clone(&comp_unblock);
        let comp_started = Arc::new(AtomicUsize::new(0));
        let comp_started_c = Arc::clone(&comp_started);
        let comp_finished = Arc::new(AtomicUsize::new(0));
        let comp_finished_c = Arc::clone(&comp_finished);
        let poll_round = Arc::new(AtomicUsize::new(0));
        let poll_round_c = Arc::clone(&poll_round);

        let oauth_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let oauth_addr = oauth_ln.local_addr().unwrap();
        let prov_url = format!("http://{prov_addr}/oauth/token");
        let oauth_srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = oauth_ln.accept().await {
                let pr = Arc::clone(&poll_round_c);
                let cs = Arc::clone(&comp_started_c);
                let cf = Arc::clone(&comp_finished_c);
                let cu = Arc::clone(&comp_unblock_c);
                let purl = prov_url.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let Ok(n) = s.read(&mut buf).await else { return };
                    let raw = String::from_utf8_lossy(&buf[..n]);
                    let first = raw.lines().next().unwrap_or("");
                    let path = first.split_whitespace().nth(1).unwrap_or("");
                    if path.starts_with("/api/v1/internal/edge/oauth-tasks?") {
                        let round = pr.fetch_add(1, Ordering::SeqCst);
                        let deadline = chrono::Utc::now().timestamp_millis() + 10_000;
                        let body = if round == 0 {
                            format!(
                                r#"{{"code":0,"data":{{"tasks":[{{"task_id":"t-loop-1","claim_id":"c-1","node_id":12,"account_id":1,"cage_epoch":1,"kind":"oauth_exchange","target_url":"{purl}","method":"POST","timeout_ms":5000,"deadline_unix_ms":{deadline}}}]}}}}"#
                            )
                        } else if round == 1 {
                            format!(
                                r#"{{"code":0,"data":{{"tasks":[{{"task_id":"t-loop-2","claim_id":"c-2","node_id":12,"account_id":1,"cage_epoch":1,"kind":"oauth_exchange","target_url":"{purl}","method":"POST","timeout_ms":5000,"deadline_unix_ms":{deadline}}}]}}}}"#
                            )
                        } else {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            r#"{"code":0,"data":{"tasks":[]}}"#.to_string()
                        };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    } else if path.ends_with("/complete") {
                        cs.fetch_add(1, Ordering::SeqCst);
                        if path.contains("t-loop-1") {
                            cu.notified().await;
                        }
                        let body = r#"{"code":0,"data":{"completion_outcome":"accepted"}}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                        cf.fetch_add(1, Ordering::SeqCst);
                    }
                });
            }
        });

        let oauth_central = Arc::new(
            CentralClient::new(
                &format!("http://{oauth_addr}"),
                12,
                SigningKey::from_bytes(&[72u8; 32]),
            )
            .unwrap(),
        );
        let mut ocfg = Config {
            node_id: 12,
            node_name: "land-oauth-loop".into(),
            roles: vec![ROLE_LANDING.into()],
            test_allow_loopback_hosts: vec![prov_addr.to_string()],
            ..Config::default()
        };
        ocfg.apply_defaults();
        let oguard = Arc::new(CompatSsrfGuard::new(&[], &[prov_addr.to_string()]));
        let oexec = LandingCageExecutor::new(Arc::clone(&oguard));
        let mut osrv = EdgeServer::new(
            ocfg,
            Some(oauth_central),
            AdmissionGate::new(None, None, None, 0, 0),
            None,
            None,
            oexec,
            oguard,
        );
        // Restrict execution concurrency to 1 slot (delivery has 4 slots): task 2 can ONLY run
        // while task 1's /complete is blocked if run_oauth_task_loop released oauth_sem first!
        Arc::get_mut(&mut osrv).unwrap().oauth_sem = Arc::new(Semaphore::new(1));
        let (o_stop_tx, o_stop_rx) = watch::channel(false);
        let loop_h = tokio::spawn(Arc::clone(&osrv).run_oauth_task_loop(o_stop_rx));

        let mut both_ran_while_t1_blocked = false;
        for _ in 0..80 {
            if prov_hits.load(Ordering::SeqCst) >= 2 && comp_started.load(Ordering::SeqCst) >= 2 {
                both_ran_while_t1_blocked = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(
            both_ran_while_t1_blocked,
            "task 2 must execute on the single oauth_sem slot while task 1 is still blocked on /complete"
        );
        comp_unblock.notify_waiters();
        for _ in 0..40 {
            if comp_finished.load(Ordering::SeqCst) >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(comp_finished.load(Ordering::SeqCst), 2);

        // P1 #17: Task with only 100ms remaining (< 250ms delivery margin) MUST fail pre_send with 0 provider dials!
        let hits_before_margin = prov_hits.load(Ordering::SeqCst);
        let near_deadline_task = OAuthTaskDto {
            task_id: "t-margin".into(),
            node_id: 12,
            account_id: 1,
            cage_epoch: 1,
            accept_language: String::new(),
            kind: "oauth_exchange".into(),
            target_url: format!("http://{prov_addr}/oauth/token"),
            method: "POST".into(),
            headers: HashMap::new(),
            body_base64: String::new(),
            follow_redirects: false,
            claim_id: "c-margin".into(),
            tls_profile: String::new(),
            header_order: Vec::new(),
            timeout_ms: 5000,
            deadline_unix_ms: chrono::Utc::now().timestamp_millis() + 100,
        };
        let comp_margin = osrv.execute_single_oauth_task_only(near_deadline_task).await;
        assert_eq!(comp_margin.error_phase, Some("pre_send"));
        assert_eq!(
            prov_hits.load(Ordering::SeqCst),
            hits_before_margin,
            "task inside 250ms delivery margin must not dial provider"
        );

        let _ = o_stop_tx.send(true);
        let _ = loop_h.await;
        oauth_srv.abort();
        prov_srv.abort();
    }

    #[tokio::test]
    async fn short_credential_lifetimes_never_panic_eviction_blocks_stale_publish_and_ambiguous_permit_compensates_after_403() {
        use crate::central::CentralClient;
        use crate::proto::RouteHop;
        use ed25519_dalek::SigningKey;
        use std::sync::atomic::AtomicUsize;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let rem_seq = Arc::new(Mutex::new(std::collections::VecDeque::from([1i64, 14, 15, 20, 120, 120, 120, 120])));
        let rem_seq_c = Arc::clone(&rem_seq);
        let cred_idx = Arc::new(AtomicUsize::new(0));
        let cred_idx_c = Arc::clone(&cred_idx);
        // Deterministic barriers (P2-5) for eviction + delayed-403 tests instead of sleeps!
        let barrier_armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let barrier_armed_c = Arc::clone(&barrier_armed);
        let barrier_return_403 = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let barrier_return_403_c = Arc::clone(&barrier_return_403);
        let fetch_started = Arc::new(tokio::sync::Notify::new());
        let fetch_started_c = Arc::clone(&fetch_started);
        let fetch_release = Arc::new(tokio::sync::Notify::new());
        let fetch_release_c = Arc::clone(&fetch_release);

        let acq_count = Arc::new(AtomicUsize::new(0));
        let acq_count_c = Arc::clone(&acq_count);
        let ambig_op: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let ambig_op_c = Arc::clone(&ambig_op);
        let rel_op: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let rel_op_c = Arc::clone(&rel_op);

        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let srv_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = ln.accept().await {
                let rseq = Arc::clone(&rem_seq_c);
                let cidx = Arc::clone(&cred_idx_c);
                let armed_c = Arc::clone(&barrier_armed_c);
                let ret403_c = Arc::clone(&barrier_return_403_c);
                let started_c = Arc::clone(&fetch_started_c);
                let release_c = Arc::clone(&fetch_release_c);
                let acq_c = Arc::clone(&acq_count_c);
                let aop = Arc::clone(&ambig_op_c);
                let rop = Arc::clone(&rel_op_c);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let Ok(n) = s.read(&mut buf).await else { return };
                    let raw = String::from_utf8_lossy(&buf[..n]);
                    let first = raw.lines().next().unwrap_or("");
                    let path = first.split_whitespace().nth(1).unwrap_or("");
                    let body_str = raw.split("\r\n\r\n").nth(1).unwrap_or("");
                    if path.contains("/account-credential") {
                        let idx = cidx.fetch_add(1, Ordering::SeqCst) + 1;
                        let rem = rseq.lock().unwrap().pop_front().unwrap_or(120);
                        let is_gated = armed_c.swap(false, Ordering::SeqCst);
                        let emit_403 = is_gated && ret403_c.swap(false, Ordering::SeqCst);
                        if is_gated {
                            started_c.notify_one();
                            release_c.notified().await;
                        }
                        if emit_403 {
                            let resp = "HTTP/1.1 403 Forbidden\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
                            let _ = s.write_all(resp.as_bytes()).await;
                            return;
                        }
                        let exp = now_unix() + rem;
                        let body = format!(
                            r#"{{"code":0,"data":{{"account_id":80,"platform":"anthropic","account_type":"oauth","base_url":"https://api.anthropic.com","headers":{{"authorization":"Bearer tok-{idx}"}},"expires_at_unix":{exp},"policy_version":{idx}}}}}"#
                        );
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    } else if path.contains("/account-permit/acquire") {
                        let v: serde_json::Value = serde_json::from_str(body_str).unwrap_or_default();
                        let op = v["operation_id"].as_str().unwrap_or("").to_string();
                        let attempt = acq_c.fetch_add(1, Ordering::SeqCst) + 1;
                        if attempt == 1 {
                            *aop.lock().unwrap() = Some(op);
                            let resp = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
                            let _ = s.write_all(resp.as_bytes()).await;
                        } else {
                            let resp = "HTTP/1.1 403 Forbidden\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
                            let _ = s.write_all(resp.as_bytes()).await;
                        }
                    } else if path.contains("/account-permit/release") {
                        let v: serde_json::Value = serde_json::from_str(body_str).unwrap_or_default();
                        let op = v["operation_id"].as_str().unwrap_or("").to_string();
                        *rop.lock().unwrap() = Some(op);
                        let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
                        let _ = s.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        let central = Arc::new(
            CentralClient::new(
                &format!("http://{addr}"),
                15,
                SigningKey::from_bytes(&[75u8; 32]),
            )
            .unwrap(),
        );
        let mut cfg = Config {
            node_id: 15,
            node_name: "land-cred-edge".into(),
            roles: vec![ROLE_LANDING.into()],
            ..Config::default()
        };
        cfg.apply_defaults();
        let guard = Arc::new(CompatSsrfGuard::new(&[], &[]));
        let exec = LandingCageExecutor::new(Arc::clone(&guard));
        let srv = EdgeServer::new(cfg, Some(central), AdmissionGate::new(None, None, None, 0, 0), None, None, exec, guard);

        let now = now_unix();
        let claims = SessionLeaseClaims {
            lease_id: "l-short-ttl".into(),
            jti: "j-short-ttl".into(),
            work_session_id: 1,
            user_id: 1,
            api_key_id: 1,
            platform: "anthropic".into(),
            account_id: 80,
            cage_id: 80,
            cage_epoch: 1,
            grant_id: 0,
            ingress_node_id: 15,
            landing_node_id: 15,
            service_tag: String::new(),
            route_chain: vec![RouteHop {
                node_id: 15,
                node_name: "land-cred-edge".into(),
                role: ROLE_LANDING.into(),
                addr: String::new(),
                link_class: "direct".into(),
            }],
            cohort_timezone: "UTC".into(),
            cohort_country_code: "US".into(),
            cohort_locale: "en_US.UTF-8".into(),
            lease_epoch: 1,
            rev_seq: 1,
            iat: now - 1,
            exp: now + 300,
        };

        // 1) NEW P1-2 & P2-4: Deterministic pure base-TTL + explicit jitter endpoints (0, 1, 14, 15, 16, 45, 120s)!
        let fixed_now = 1_800_000_000i64;
        for rem in [0i64, 1, 14, 15] {
            assert!(
                matches!(
                    compute_credential_cache_base_ttl(fixed_now + rem, fixed_now),
                    Err(CredentialError::Unavailable(_))
                ),
                "remaining lifetime {rem}s must fail closed deterministically"
            );
        }
        assert_eq!(
            compute_credential_cache_base_ttl(fixed_now + 16, fixed_now).unwrap(),
            Duration::from_secs(1)
        );
        assert_eq!(
            compute_credential_cache_base_ttl(fixed_now + 45, fixed_now).unwrap(),
            Duration::from_secs(30)
        );
        let base_120 = compute_credential_cache_base_ttl(fixed_now + 120, fixed_now).unwrap();
        assert_eq!(base_120, Duration::from_secs(55));
        assert_eq!(apply_credential_ttl_jitter(base_120, 0), Duration::from_secs(55));
        assert_eq!(apply_credential_ttl_jitter(base_120, 5), Duration::from_secs(50));
        assert_eq!(
            apply_credential_ttl_jitter(Duration::from_secs(30), 5),
            Duration::from_secs(30)
        );

        // End-to-end short-TTL fetches (1s, 14s, 15s fail closed; use 20s for non-flaky wall-clock Ok).
        for rem_expected in [1, 14, 15] {
            let res = srv.resolve_upstream_credential(&claims).await;
            assert!(
                matches!(res, Err(CredentialError::Unavailable(_))),
                "remaining lifetime {rem_expected}s must fail closed without panicking"
            );
        }
        let ok20 = srv
            .resolve_upstream_credential(&claims)
            .await
            .expect("20s envelope must succeed without panic")
            .expect("some cred");
        assert_eq!(ok20.policy_version, 4);

        // 2) P1-3 & P2-5: Deterministic barrier-synchronized concurrent eviction + 2,500 unrelated
        //    evictions while slow fetch is active MUST still discard superseded `tok-5` and return `tok-6`!
        srv.evict_upstream_credential("l-short-ttl", 80);
        barrier_armed.store(true, Ordering::SeqCst);
        let s_bg = Arc::clone(&srv);
        let c_bg = claims.clone();
        let h_fetch = tokio::spawn(async move { s_bg.resolve_upstream_credential(&c_bg).await });
        fetch_started.notified().await;
        srv.evict_upstream_credential("l-short-ttl", 80);
        for i in 0..2500 {
            srv.evict_upstream_credential(&format!("unrelated-{i}"), 999);
        }
        fetch_release.notify_one();
        let final_cred = h_fetch
            .await
            .unwrap()
            .expect("superseded fetch must retry with a new flight_id and succeed")
            .expect("some cred");
        assert_eq!(
            final_cred.policy_version, 6,
            "caller must receive fresh post-eviction credential (6), never superseded (5)"
        );

        // 2b) P2-1: Delayed Forbidden from evicted Flight A arriving AFTER Flight B published
        //     replacement `tok-8` MUST NOT delete Flight B's valid cached credential!
        srv.evict_upstream_credential("l-short-ttl", 80);
        barrier_armed.store(true, Ordering::SeqCst);
        barrier_return_403.store(true, Ordering::SeqCst);
        let s_a = Arc::clone(&srv);
        let c_a = claims.clone();
        let h_a = tokio::spawn(async move { s_a.resolve_upstream_credential(&c_a).await });
        fetch_started.notified().await;
        // Evict Flight A, then let Flight B fetch & cache `tok-8` completely before releasing Flight A's 403!
        srv.evict_upstream_credential("l-short-ttl", 80);
        let cred_b = srv
            .resolve_upstream_credential(&claims)
            .await
            .expect("Flight B must succeed")
            .expect("some cred B");
        assert_eq!(cred_b.policy_version, 8);
        fetch_release.notify_one();
        let res_a = h_a.await.unwrap().expect("Flight A retries and hits Flight B cache").expect("cred");
        assert_eq!(res_a.policy_version, 8);
        assert!(
            srv.cred_state
                .lock()
                .unwrap()
                .entries
                .get("l-short-ttl:80")
                .is_some_and(|e| e.cred.policy_version == 8),
            "superseded Forbidden from evicted Flight A must never delete Flight B's cached credential"
        );

        // 3) P1 #14: Attempt 1 returns ambiguous 503, retry Attempt 2 returns 403 Forbidden ->
        //    guard MUST remain armed and still compensate `op_id` via /account-permit/release!
        let (_tx, mut cancel_rx) = watch::channel(None);
        let res_p = srv
            .acquire_account_permit_with_wait(&claims, &mut cancel_rx)
            .await;
        assert!(res_p.is_err());
        let mut compensated = false;
        for _ in 0..40 {
            let a = ambig_op.lock().unwrap().clone();
            let r = rel_op.lock().unwrap().clone();
            if a.is_some() && a == r {
                compensated = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(
            compensated,
            "subsequent 403 denial must NOT disarm compensation owed to an earlier ambiguous 503 attempt"
        );
        srv_task.abort();

        // 4) P1-6, P1-2 (Relay), & P2-3 (Buffered 403): Already-signaled revocation MUST
        //    deterministically win over ready data/writable channels on:
        //      (a) rebuild_streamed_passthrough,
        //      (b) inspect_403_for_failover_with_timeouts (small buffered 403), and
        //      (c) EdgeServer::stream_incoming_with_revocation_mode (actual relay helper)!
        use crate::proto::{RevocationSnapshot, sign_lease, sign_revocation_snapshot};
        use http_body_util::BodyExt;
        use std::collections::BTreeMap;
        let sk = SigningKey::from_bytes(&[76u8; 32]);
        let gate_rev = AdmissionGate::new(Some(sk.verifying_key()), None, None, 0, 0);
        let mut snap1 = RevocationSnapshot {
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
        sign_revocation_snapshot(&sk, "k1", &mut snap1).unwrap();
        gate_rev.update_snapshot(snap1).unwrap();
        let tok_rev = sign_lease(&sk, "k1", &claims).unwrap();
        let admitted_a = gate_rev.admit(&tok_rev, 15).await.unwrap();
        let admitted_b = gate_rev.admit(&tok_rev, 15).await.unwrap();
        let admitted_c = gate_rev.admit(&tok_rev, 15).await.unwrap();
        // Signal revocation BEFORE invoking all three streaming paths!
        let mut snap2 = RevocationSnapshot {
            seq: 2,
            issued_at: now,
            valid_until: now + 120,
            revoked_lease_ids: vec![claims.lease_id.clone()],
            revoked_grant_ids: vec![],
            revoked_api_key_ids: vec![],
            cage_min_epochs: BTreeMap::new(),
            kid: String::new(),
            sig: String::new(),
        };
        sign_revocation_snapshot(&sk, "k1", &mut snap2).unwrap();
        gate_rev.update_snapshot(snap2).unwrap();
        assert!(admitted_a.is_revoked().is_some());

        // (a) rebuild_streamed_passthrough
        let (parts, _) = Response::builder().status(403).body(()).unwrap().into_parts();
        let rebuilt = rebuild_streamed_passthrough::<EdgeBody>(
            parts,
            b"must-not-be-enqueued-after-revocation".to_vec(),
            vec![],
            None,
            None,
            Some(admitted_a),
            Duration::from_secs(5),
            Duration::from_secs(5),
        );
        let first_frame = rebuilt
            .into_body()
            .frame()
            .await
            .expect("revoked passthrough must yield terminal error frame");
        assert!(
            first_frame.is_err(),
            "already-signaled revocation must beat writable downstream channel deterministically"
        );

        // (b) P2-3: inspect_403_for_failover_with_timeouts on small buffered 403
        let small_403 = Response::builder()
            .status(403)
            .body(full_body(Bytes::from_static(b"{\"error\":\"waf\"}")))
            .unwrap();
        let Inspected403::NotEligible(small_pt) = inspect_403_for_failover_with_timeouts(
            small_403,
            Some(admitted_b),
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .await
        else {
            panic!("revoked small 403 must not be failover-eligible");
        };
        let small_frame = small_pt
            .into_body()
            .frame()
            .await
            .expect("revoked small 403 passthrough must yield terminal error");
        assert!(
            small_frame.is_err(),
            "revoked small buffered 403 must yield error instead of delivering raw bytes"
        );

        // (c) P1-2: Actual relay helper stream_incoming_with_revocation_mode with ready body & writable channel
        let ready_resp = Response::builder()
            .status(200)
            .body(full_body(Bytes::from_static(b"must-not-relay-after-revocation")))
            .unwrap();
        let relayed = srv.stream_incoming_with_revocation_mode(
            ready_resp,
            admitted_c,
            RelayStreamMode::Http,
        );
        let relay_frame = relayed
            .into_body()
            .frame()
            .await
            .expect("revoked relay stream must yield terminal error");
        assert!(
            relay_frame.is_err(),
            "already-signaled revocation must deterministically beat ready upstream data in relay helper"
        );

        // (d) P1-1: Already-signaled permit_lost_rx deterministically beats ready EOF & ready channel in biased select!
        let (lost_tx, mut lost_rx) = watch::channel(true);
        let _keep_tx = lost_tx;
        let (d_tx, _d_rx) = mpsc::channel::<u8>(8);
        let permit_won = tokio::select! {
            biased;
            _ = wait_permit_lost(&mut lost_rx) => true,
            _ = d_tx.send(1u8) => false,
        };
        assert!(permit_won, "already-signaled permit loss must deterministically beat writable channel");
    }

    #[tokio::test]
    async fn agy_unary_collect_and_debit_prioritize_revocation_and_permit_loss() {
        use crate::proto::{RevocationSnapshot, RouteHop, sign_lease, sign_revocation_snapshot};
        use ed25519_dalek::SigningKey;
        use std::collections::BTreeMap;

        let now = now_unix();
        let sk = SigningKey::from_bytes(&[83u8; 32]);
        let gate = AdmissionGate::new(Some(sk.verifying_key()), None, None, 0, 0);
        let mut snap1 = RevocationSnapshot {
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
        sign_revocation_snapshot(&sk, "k1", &mut snap1).unwrap();
        gate.update_snapshot(snap1).unwrap();
        let claims = SessionLeaseClaims {
            lease_id: "l-agy-unary-prio".into(),
            jti: "j-agy-unary-prio".into(),
            work_session_id: 1,
            user_id: 1,
            api_key_id: 1,
            platform: "antigravity".into(),
            account_id: 41,
            cage_id: 41,
            cage_epoch: 1,
            grant_id: 0,
            ingress_node_id: 10,
            landing_node_id: 10,
            service_tag: String::new(),
            route_chain: vec![RouteHop {
                node_id: 10,
                node_name: "land-10".into(),
                role: ROLE_LANDING.into(),
                addr: String::new(),
                link_class: "direct".into(),
            }],
            cohort_timezone: "UTC".into(),
            cohort_country_code: "US".into(),
            cohort_locale: "en_US.UTF-8".into(),
            lease_epoch: 1,
            rev_seq: 1,
            iat: now - 1,
            exp: now + 300,
        };
        let tok = sign_lease(&sk, "k1", &claims).unwrap();
        let admitted = gate.admit(&tok, 10).await.unwrap();

        // 1) Ready body + already-signaled permit loss MUST deterministically fail with PermitLost!
        let (_ct, mut ok_cancel) = watch::channel(None);
        let (_lt, mut lost_rx) = watch::channel(true);
        for _ in 0..8 {
            let res = collect_agy_unary_body(
                full_body(Bytes::from_static(br#"{"response":{"ok":true}}"#)),
                1024,
                Duration::from_secs(5),
                &mut ok_cancel,
                Some(&mut lost_rx),
            )
            .await;
            assert!(
                matches!(res, Err(AgyUnaryError::PermitLost)),
                "already-signaled permit loss must deterministically beat ready unary body, got {res:?}"
            );
        }

        // 2) Ready body + already-signaled revocation MUST deterministically fail with Revoked!
        let (_rt, mut revoked_rx) = watch::channel(Some("lease_revoked".to_string()));
        let res = collect_agy_unary_body(
            full_body(Bytes::from_static(br#"{"response":{"ok":true}}"#)),
            1024,
            Duration::from_secs(5),
            &mut revoked_rx,
            Some(&mut lost_rx),
        )
        .await;
        assert!(matches!(res, Err(AgyUnaryError::Revoked)));

        // 3) Ready pre_debit + already-signaled permit loss MUST fail with PermitLost!
        for _ in 0..8 {
            let dres = debit_agy_unary_body(&admitted, 64, &mut ok_cancel, Some(&mut lost_rx)).await;
            assert!(
                matches!(dres, Err(AgyUnaryDebitError::PermitLost)),
                "already-signaled permit loss must deterministically beat ready pre_debit, got {dres:?}"
            );
        }

        // 4) Ready pre_debit + already-signaled revocation MUST fail with Revoked!
        let dres_rev = debit_agy_unary_body(&admitted, 64, &mut revoked_rx, Some(&mut lost_rx)).await;
        assert!(matches!(dres_rev, Err(AgyUnaryDebitError::Revoked)));

        // 5) Healthy non-revoked stream + healthy permit succeeds end-to-end.
        let (_ok_lt, mut ok_permit_rx) = watch::channel(false);
        let body = collect_agy_unary_body(
            full_body(Bytes::from_static(br#"{"response":{"ok":true}}"#)),
            1024,
            Duration::from_secs(5),
            &mut ok_cancel,
            Some(&mut ok_permit_rx),
        )
        .await
        .expect("healthy unary collect must succeed");
        assert_eq!(body.as_ref(), br#"{"response":{"ok":true}}"#);
        debit_agy_unary_body(&admitted, body.len() as i64, &mut ok_cancel, Some(&mut ok_permit_rx))
            .await
            .expect("healthy unary debit must succeed");

        // 6) Funded-WAL regression: cancellation or permit loss racing AFTER durable WAL debit
        //    persistence MUST refund confirmed-unsent bytes durably (surviving WAL reopen), and
        //    successful commitment MUST settle active_debits with zero leak!
        let wal_dir = tempfile::tempdir().unwrap();
        let wal_path = wal_dir.path().join("agy-unary-grant.wal");
        let wal = Arc::new(crate::wal::GrantWal::open(&wal_path).unwrap());
        wal.add_slice("slice-agy-41", 41, 8192, now + 300).unwrap();
        let gate_wal = AdmissionGate::new(
            Some(sk.verifying_key()),
            Some(Arc::clone(&wal)),
            None,
            16384,
            1024,
        );
        let mut snap_wal = RevocationSnapshot {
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
        sign_revocation_snapshot(&sk, "k1", &mut snap_wal).unwrap();
        gate_wal.update_snapshot(snap_wal).unwrap();

        let make_wal_tok = |lid: &str| {
            let mut c = claims.clone();
            c.lease_id = lid.into();
            c.jti = format!("j-{lid}");
            c.grant_id = 41;
            sign_lease(&sk, "k1", &c).unwrap()
        };

        // 6a) Permit loss signaled right AFTER durable pre_debit_tracked persistence -> full refund!
        let admitted_wal = gate_wal.admit(&make_wal_tok("l-agy-wal-permit"), 10).await.unwrap();
        let mut wal_cancel = admitted_wal.cancel_receiver();
        let (race_permit_tx, mut race_permit_rx) = watch::channel(false);
        let res_permit_race = debit_agy_unary_body_with_after_debit(
            &admitted_wal,
            2048,
            &mut wal_cancel,
            Some(&mut race_permit_rx),
            || {
                assert_eq!(wal.remaining(41), 6144, "debit must be persisted before post-debit race");
                race_permit_tx.send_replace(true);
            },
        )
        .await;
        assert!(matches!(res_permit_race, Err(AgyUnaryDebitError::PermitLost)));
        assert_eq!(wal.remaining(41), 8192, "permit loss after debit must refund WAL balance");
        assert_eq!(wal.active_debits_len(), 0);
        assert_eq!(
            crate::wal::GrantWal::open(&wal_path).unwrap().remaining(41),
            8192,
            "refunded balance must persist across WAL reopen"
        );

        // 6b) Individual lease revocation signaled right AFTER durable debit (grant stays active) -> full refund!
        let admitted_wal_rev = gate_wal.admit(&make_wal_tok("l-agy-wal-rev"), 10).await.unwrap();
        let mut wal_rev_cancel = admitted_wal_rev.cancel_receiver();
        let mut snap_rev = RevocationSnapshot {
            seq: 2,
            issued_at: now,
            valid_until: now + 120,
            revoked_lease_ids: vec!["l-agy-wal-rev".into()],
            revoked_grant_ids: vec![],
            revoked_api_key_ids: vec![],
            cage_min_epochs: BTreeMap::new(),
            kid: String::new(),
            sig: String::new(),
        };
        sign_revocation_snapshot(&sk, "k1", &mut snap_rev).unwrap();
        let res_rev_race = debit_agy_unary_body_with_after_debit(
            &admitted_wal_rev,
            3072,
            &mut wal_rev_cancel,
            None,
            || {
                assert_eq!(wal.remaining(41), 5120, "debit must be persisted before lease revocation");
                gate_wal.update_snapshot(snap_rev).unwrap();
            },
        )
        .await;
        assert!(matches!(res_rev_race, Err(AgyUnaryDebitError::Revoked)));
        assert_eq!(wal.remaining(41), 8192, "lease revocation after debit must refund WAL balance");
        assert_eq!(wal.active_debits_len(), 0);
        assert_eq!(
            crate::wal::GrantWal::open(&wal_path).unwrap().remaining(41),
            8192,
            "refunded balance after lease revocation must persist across WAL reopen"
        );

        // 6c) Successful unary delivery commits durable debit and clears active_debits tracking.
        debit_agy_unary_body(&admitted_wal, 1024, &mut wal_cancel, Some(&mut ok_permit_rx))
            .await
            .expect("healthy funded-WAL unary debit must succeed");
        assert_eq!(wal.remaining(41), 7168);
        assert_eq!(wal.active_debits_len(), 0, "settled debit must clear active_debits");
        assert_eq!(crate::wal::GrantWal::open(&wal_path).unwrap().remaining(41), 7168);
    }

    #[tokio::test]
    async fn buffered_403_revoked_during_failover_aborts_delivery() {
        use crate::proto::{RevocationSnapshot, RouteHop, sign_lease, sign_revocation_snapshot};
        use ed25519_dalek::SigningKey;
        use http_body_util::BodyExt;
        use std::collections::BTreeMap;

        let now = now_unix();
        let sk = SigningKey::from_bytes(&[84u8; 32]);
        let gate = AdmissionGate::new(Some(sk.verifying_key()), None, None, 0, 0);
        let mut snap1 = RevocationSnapshot {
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
        sign_revocation_snapshot(&sk, "k1", &mut snap1).unwrap();
        gate.update_snapshot(snap1).unwrap();
        let claims = SessionLeaseClaims {
            lease_id: "l-403-failover-rev".into(),
            jti: "j-403-failover-rev".into(),
            work_session_id: 1,
            user_id: 1,
            api_key_id: 1,
            platform: "anthropic".into(),
            account_id: 42,
            cage_id: 42,
            cage_epoch: 1,
            grant_id: 0,
            ingress_node_id: 10,
            landing_node_id: 10,
            service_tag: String::new(),
            route_chain: vec![RouteHop {
                node_id: 10,
                node_name: "land-10".into(),
                role: ROLE_LANDING.into(),
                addr: String::new(),
                link_class: "direct".into(),
            }],
            cohort_timezone: "UTC".into(),
            cohort_country_code: "US".into(),
            cohort_locale: "en_US.UTF-8".into(),
            lease_epoch: 1,
            rev_seq: 1,
            iat: now - 1,
            exp: now + 300,
        };
        let tok = sign_lease(&sk, "k1", &claims).unwrap();
        let admitted = gate.admit(&tok, 10).await.unwrap();

        let resp_403 = Response::builder()
            .status(StatusCode::FORBIDDEN)
            .header(http::header::CONTENT_TYPE, "application/json")
            .header(HEADER_ACCOUNT_ID, "42")
            .body(full_body(Bytes::from_static(
                br#"{"type":"error","error":{"type":"permission_error","code":"oauth_org_not_allowed","message":"OAuth authentication is currently not allowed for this organization."}}"#,
            )))
            .unwrap();
        let Inspected403::Eligible {
            snippet,
            passthrough,
        } = inspect_403_for_failover_with_timeouts(
            resp_403,
            Some(admitted),
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .await
        else {
            panic!("expected account-level 403 to be failover-eligible before revocation");
        };
        assert!(snippet.contains("oauth_org_not_allowed"));

        // Lease is revoked WHILE Central pre-commit failover RPC is in flight!
        let mut snap2 = RevocationSnapshot {
            seq: 2,
            issued_at: now,
            valid_until: now + 120,
            revoked_lease_ids: vec![claims.lease_id.clone()],
            revoked_grant_ids: vec![],
            revoked_api_key_ids: vec![],
            cage_min_epochs: BTreeMap::new(),
            kid: String::new(),
            sig: String::new(),
        };
        sign_revocation_snapshot(&sk, "k1", &mut snap2).unwrap();
        gate.update_snapshot(snap2).unwrap();

        // Failover unavailable -> deliver passthrough, which MUST abort with terminal error!
        let out_resp = passthrough.into_response();
        let first_frame = out_resp
            .into_body()
            .frame()
            .await
            .expect("revoked buffered 403 passthrough must yield terminal error frame");
        assert!(
            first_frame.is_err(),
            "buffered 403 revoked during failover RPC must NOT deliver buffered upstream bytes"
        );
    }
}
