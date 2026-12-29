use std::collections::HashMap;
use std::io::{self, IoSlice, Write};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use boring::ssl::{
    CertificateCompressionAlgorithm, CertificateCompressor, SslConnector, SslMethod, SslOptions,
    SslVerifyMode, SslVersion,
};
use boring::x509::X509;
use boring::x509::store::X509StoreBuilder;
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, Uri};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rand::RngCore;
use thiserror::Error;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio_boring::SslStream;
use tokio_boring::client::{AsTarget, Connector as BoringConnector, Target as BoringTarget};
use url::Url;

use crate::fabric::FabricLeasedStream;
use crate::proto::{SessionLeaseClaims, compute_websocket_accept};
use crate::ssrf::{CompatSsrfGuard, SsrfError};

pub const MAX_OAUTH_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_ORDERED_H1_HEAD_BYTES: usize = 64 * 1024;
pub const DEFAULT_OAUTH_TIMEOUT_MS: u64 = 30_000;
pub const MIN_OAUTH_TIMEOUT_MS: u64 = 1_000;
pub const MAX_OAUTH_TIMEOUT_MS: u64 = 120_000;
const WS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_WS_HEADER_LINE_BYTES: usize = 8 * 1024;
const MAX_WS_HEADERS: usize = 100;

/// Resolves wire `timeout_ms` for `do_oauth_http`:
/// - `0` defaults to `30_000` ms.
/// - Non-zero values are clamped to `[1_000, 120_000]` ms.
pub fn resolve_oauth_timeout(timeout_ms: u64) -> Duration {
    if timeout_ms == 0 {
        Duration::from_millis(DEFAULT_OAUTH_TIMEOUT_MS)
    } else {
        Duration::from_millis(timeout_ms.clamp(MIN_OAUTH_TIMEOUT_MS, MAX_OAUTH_TIMEOUT_MS))
    }
}

fn is_idempotent_http_method(method: &Method) -> bool {
    matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

fn can_retry_pooled_h2_error(method: &Method, err: &hyper::Error) -> bool {
    is_idempotent_http_method(method) || err.is_canceled()
}

// Modern Chrome / Bun BoringSSL cipher list (TLS 1.3 + TLS 1.2 AEAD suites).
const BORING_CIPHER_LIST: &str = "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305";
const BORING_CURVES_PQ: &str = "X25519MLKEM768:X25519:P-256:P-384";
const BORING_CURVES_CLASSIC: &str = "X25519:P-256:P-384";
const BORING_SIGALGS: &str = "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha512";

const ALPN_H2_HTTP1: &[u8] = b"\x02h2\x08http/1.1";
const ALPN_HTTP1_ONLY: &[u8] = b"\x08http/1.1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TlsProfile {
    /// Existing Chrome/Bun H2+H1 post-quantum profile for pooled inference cages.
    DefaultH2Pq,
    /// Isolated single-use HTTP/1.1 Claude OAuth profile: PQ curves, NO ALPN, NO_TICKET, cache 0.
    ClaudeOAuthH1NoAlpn,
    /// Classic fallback for Claude OAuth when PQ handshake fails before HTTP submission.
    ClaudeOAuthH1NoAlpnClassic,
    /// Isolated single-use HTTP/1.1 OpenAI OAuth profile: ALPN http/1.1 only, NO_TICKET, cache 0.
    OpenAiOAuthH1,
    /// Isolated single-use HTTP/1.1 Antigravity OAuth profile: NO ALPN, NO_TICKET, cache 0.
    AntigravityOAuthH1,
    /// Fallback classic curves H2+H1 profile.
    ClassicH2,
}

impl TlsProfile {
    /// Parses a wire `tls_profile` string.
    pub fn from_wire_name(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "claude_oauth_h1_no_alpn" => Self::ClaudeOAuthH1NoAlpn,
            "claude_oauth_h1_no_alpn_classic" => Self::ClaudeOAuthH1NoAlpnClassic,
            "openai_oauth_h1" => Self::OpenAiOAuthH1,
            "antigravity_oauth_h1" => Self::AntigravityOAuthH1,
            "classic_h2" => Self::ClassicH2,
            _ => Self::DefaultH2Pq,
        }
    }

    /// Parses a wire `tls_profile` string for `do_oauth_http`.
    /// Supports all isolated OAuth H1 profiles plus inference-probe H2/H1 profiles
    /// (`"default_h2_pq"`, `"classic_h2"`). Empty/unknown values default to `OpenAiOAuthH1`
    /// for backward compatibility.
    pub fn for_oauth(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "claude_oauth_h1_no_alpn" => Self::ClaudeOAuthH1NoAlpn,
            "claude_oauth_h1_no_alpn_classic" => Self::ClaudeOAuthH1NoAlpnClassic,
            "openai_oauth_h1" => Self::OpenAiOAuthH1,
            "antigravity_oauth_h1" => Self::AntigravityOAuthH1,
            "default_h2_pq" => Self::DefaultH2Pq,
            "classic_h2" => Self::ClassicH2,
            _ => Self::OpenAiOAuthH1,
        }
    }

    pub fn alpn_protos(self) -> Option<&'static [u8]> {
        match self {
            Self::DefaultH2Pq | Self::ClassicH2 => Some(ALPN_H2_HTTP1),
            Self::OpenAiOAuthH1 => Some(ALPN_HTTP1_ONLY),
            Self::ClaudeOAuthH1NoAlpn
            | Self::ClaudeOAuthH1NoAlpnClassic
            | Self::AntigravityOAuthH1 => None,
        }
    }

    pub fn uses_pq_curves(self) -> bool {
        matches!(
            self,
            Self::DefaultH2Pq
                | Self::ClaudeOAuthH1NoAlpn
                | Self::OpenAiOAuthH1
                | Self::AntigravityOAuthH1
        )
    }

    pub fn is_isolated_oauth(self) -> bool {
        matches!(
            self,
            Self::ClaudeOAuthH1NoAlpn
                | Self::ClaudeOAuthH1NoAlpnClassic
                | Self::OpenAiOAuthH1
                | Self::AntigravityOAuthH1
        )
    }
}

#[derive(Debug, Error)]
pub enum OAuthHttpError {
    /// Failure occurred strictly before any HTTP request submission started (safe to retry).
    #[error("{0}")]
    PreSend(String),
    /// Failure occurred at or after HTTP request submission started (MUST NOT auto-retry!).
    #[error("{0}")]
    PostSend(String),
}

impl OAuthHttpError {
    pub fn phase(&self) -> &'static str {
        match self {
            Self::PreSend(_) => "pre_send",
            Self::PostSend(_) => "post_send",
        }
    }
}

#[derive(Debug, Clone)]
pub struct OAuthHttpResult {
    pub status: u16,
    pub headers: HashMap<String, Vec<String>>,
    pub body: Vec<u8>,
}

pub(crate) struct OwnedTarget {
    pub(crate) host: String,
    pub(crate) port: u16,
}

impl AsTarget for OwnedTarget {
    fn as_target(&self) -> BoringTarget<'_> {
        BoringTarget::new(&self.host, self.port)
    }
}

/// Classifies whether a BoringSSL TLS handshake error represents a genuine pre-handshake raw
/// transport drop (TCP EOF / reset / broken pipe behind `fabricd`'s loopback listener) rather
/// than a clean TLS `close_notify` (`ErrorCode::ZERO_RETURN`) or TLS certificate/protocol alert
/// (`ErrorCode::SSL`).
pub(crate) fn is_retryable_boring_handshake_error(
    code: Option<boring::ssl::ErrorCode>,
    io_kind: Option<io::ErrorKind>,
    msg: &str,
) -> bool {
    if matches!(
        code,
        Some(boring::ssl::ErrorCode::ZERO_RETURN | boring::ssl::ErrorCode::SSL)
    ) {
        return false;
    }
    if let Some(kind) = io_kind {
        return matches!(
            kind,
            io::ErrorKind::UnexpectedEof
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::BrokenPipe
                | io::ErrorKind::ConnectionAborted
        );
    }
    if code == Some(boring::ssl::ErrorCode::SYSCALL) {
        let lower = msg.to_ascii_lowercase();
        return lower.contains("eof")
            || lower.contains("connection reset")
            || lower.contains("broken pipe")
            || lower.contains("connection aborted");
    }
    false
}

fn is_early_boring_transport_drop<S>(err: &tokio_boring::HandshakeError<S>) -> bool {
    is_retryable_boring_handshake_error(
        err.code(),
        err.as_io_error().map(io::Error::kind),
        &err.to_string(),
    )
}

struct BrotliCertDecompressor;

impl CertificateCompressor for BrotliCertDecompressor {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::BROTLI;
    const CAN_COMPRESS: bool = false;
    const CAN_DECOMPRESS: bool = true;

    fn decompress<W: Write>(&self, input: &[u8], output: &mut W) -> io::Result<()> {
        let mut cursor = io::Cursor::new(input);
        brotli::BrotliDecompress(&mut cursor, output)
            .map_err(|e| io::Error::other(format!("brotli cert decompress: {e}")))
    }
}

fn has_secret_headers(headers: &HeaderMap) -> bool {
    headers.keys().any(|k| {
        matches!(
            k.as_str().to_ascii_lowercase().as_str(),
            "authorization" | "cookie" | "x-api-key" | "x-goog-api-key" | "proxy-authorization"
        )
    })
}

fn build_boring_connector_with_extra_roots(
    alpn: Option<&[u8]>,
    use_pq_curves: bool,
    no_ticket: bool,
    session_cache_capacity: usize,
    extra_roots_der: &[&[u8]],
) -> Result<Arc<BoringConnector<OwnedTarget>>, UpstreamError> {
    let mut builder = SslConnector::builder(SslMethod::tls())
        .map_err(|e| UpstreamError::Http(format!("boring ssl builder: {e}")))?;

    builder.set_verify(SslVerifyMode::PEER);
    builder
        .set_min_proto_version(Some(SslVersion::TLS1_2))
        .map_err(|e| UpstreamError::Http(format!("boring min tls: {e}")))?;
    builder
        .set_max_proto_version(Some(SslVersion::TLS1_3))
        .map_err(|e| UpstreamError::Http(format!("boring max tls: {e}")))?;

    // Authentic Chrome / Bun BoringSSL ClientHello fingerprint features:
    // GREASE, TLS extension permutation, Brotli cert compression, OCSP stapling, SCT,
    // modern AEAD cipher list, PQ hybrid curves (or classic), and optional ALPN.
    builder.set_grease_enabled(true);
    builder.set_permute_extensions(true);
    builder.enable_ocsp_stapling();
    builder.enable_signed_cert_timestamps();
    let _ = builder.add_certificate_compression_algorithm(BrotliCertDecompressor);

    if no_ticket {
        builder.set_options(SslOptions::NO_TICKET);
    }

    builder
        .set_cipher_list(BORING_CIPHER_LIST)
        .map_err(|e| UpstreamError::Http(format!("boring ciphers: {e}")))?;
    if use_pq_curves {
        if builder.set_curves_list(BORING_CURVES_PQ).is_err() {
            builder
                .set_curves_list(BORING_CURVES_CLASSIC)
                .map_err(|e| UpstreamError::Http(format!("boring curves: {e}")))?;
        }
    } else {
        builder
            .set_curves_list(BORING_CURVES_CLASSIC)
            .map_err(|e| UpstreamError::Http(format!("boring curves: {e}")))?;
    }
    builder
        .set_sigalgs_list(BORING_SIGALGS)
        .map_err(|e| UpstreamError::Http(format!("boring sigalgs: {e}")))?;
    if let Some(alpn_bytes) = alpn {
        builder
            .set_alpn_protos(alpn_bytes)
            .map_err(|e| UpstreamError::Http(format!("boring alpn: {e}")))?;
    }

    // Load bundled Mozilla roots (webpki-root-certs) so verification never depends on host CA paths.
    let mut store = X509StoreBuilder::new()
        .map_err(|e| UpstreamError::Http(format!("boring root store: {e}")))?;
    for der in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
        if let Ok(cert) = X509::from_der(der.as_ref()) {
            let _ = store.add_cert(cert);
        }
    }
    for der in extra_roots_der {
        if let Ok(cert) = X509::from_der(der) {
            let _ = store.add_cert(cert);
        }
    }
    builder.set_cert_store(store.build());

    let effective_cache = if no_ticket { 0 } else { session_cache_capacity };
    let connector = BoringConnector::with_session_cache_capacity(builder, effective_cache)
        .map_err(|e| UpstreamError::Http(format!("boring connector: {e}")))?;
    Ok(Arc::new(connector))
}

pub(crate) fn build_boring_connector_for_profile(
    profile: TlsProfile,
    session_cache_capacity: usize,
) -> Result<Arc<BoringConnector<OwnedTarget>>, UpstreamError> {
    let cache = if profile.is_isolated_oauth() {
        0
    } else {
        session_cache_capacity
    };
    build_boring_connector_with_extra_roots(
        profile.alpn_protos(),
        profile.uses_pq_curves(),
        profile.is_isolated_oauth(),
        cache,
        &[],
    )
}

fn build_boring_connector(
    alpn: &[u8],
    session_cache_capacity: usize,
) -> Result<Arc<BoringConnector<OwnedTarget>>, UpstreamError> {
    build_boring_connector_with_extra_roots(Some(alpn), true, false, session_cache_capacity, &[])
}

#[derive(Debug, Error)]
pub enum UpstreamError {
    #[error(transparent)]
    Ssrf(#[from] SsrfError),
    #[error("landing cage: ws upgrade rejected with status {status}")]
    WsRejected {
        status: u16,
        retry_after: Option<String>,
    },
    #[error("landing cage: {0}")]
    Http(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct AccountCageKey {
    account_id: i64,
    cage_epoch: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct H2PoolKey {
    account_id: i64,
    cage_epoch: i64,
    host: String,
    port: u16,
}

struct CageTlsPair {
    http: Arc<BoringConnector<OwnedTarget>>,
    ws: Arc<BoringConnector<OwnedTarget>>,
}

/// Protocol-level antidetect Account Cage executor on Landing nodes:
/// - Strict IPv4-only SSRF-guarded direct dialing (zero IPv6, zero private/IMDS IPs)
/// - Authentic BoringSSL TLS ClientHello (GREASE, extension permutation, Brotli cert
///   compression, OCSP/SCT, X25519MLKEM768/X25519, ALPN `h2` + `http/1.1`)
/// - Isolated per-(account_id, cage_epoch) BoringSSL TLS session cache AND persistent
///   multiplexed HTTP/2 connection pool so tickets/sockets NEVER cross account boundaries
/// - Monotonic `cage_epoch` bump atomically wipes previous TLS sessions AND H2 connections
/// - Geo-aligned `Accept-Language` derived from `SessionLeaseClaims.cohort_locale`
pub struct LandingCageExecutor {
    guard: Arc<CompatSsrfGuard>,
    state: Mutex<CagePoolState>,
}

struct CagePoolState {
    account_epoch: HashMap<i64, i64>,
    tls_connectors: HashMap<AccountCageKey, Arc<CageTlsPair>>,
    h2_senders: HashMap<H2PoolKey, hyper::client::conn::http2::SendRequest<Full<Bytes>>>,
}

impl LandingCageExecutor {
    pub fn new(guard: Arc<CompatSsrfGuard>) -> Arc<Self> {
        Arc::new(Self {
            guard,
            state: Mutex::new(CagePoolState {
                account_epoch: HashMap::new(),
                tls_connectors: HashMap::new(),
                h2_senders: HashMap::new(),
            }),
        })
    }

    pub fn guard(&self) -> &Arc<CompatSsrfGuard> {
        &self.guard
    }

    pub fn evict_account(&self, account_id: i64) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.tls_connectors.retain(|k, _| k.account_id != account_id);
        st.h2_senders.retain(|k, _| k.account_id != account_id);
    }

    fn enforce_cage_epoch(&self, account_id: i64, cage_epoch: i64) -> Result<(), UpstreamError> {
        if account_id <= 0 || cage_epoch <= 0 {
            return Ok(());
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(&prev) = st.account_epoch.get(&account_id) {
            if cage_epoch < prev {
                return Err(UpstreamError::Http(format!(
                    "stale cage_epoch {cage_epoch} < current {prev} for account {account_id}"
                )));
            }
            if cage_epoch > prev {
                st.tls_connectors.retain(|k, _| k.account_id != account_id);
                st.h2_senders.retain(|k, _| k.account_id != account_id);
            }
        }
        let cur = st.account_epoch.entry(account_id).or_insert(0);
        if cage_epoch > *cur {
            *cur = cage_epoch;
        }
        Ok(())
    }

    fn connectors_for(
        &self,
        account_id: i64,
        cage_epoch: i64,
    ) -> Result<Arc<CageTlsPair>, UpstreamError> {
        // Never share TLS session tickets across unassociated / OAuth signup calls.
        if account_id <= 0 || cage_epoch <= 0 {
            return Ok(Arc::new(CageTlsPair {
                http: build_boring_connector(ALPN_H2_HTTP1, 0)?,
                ws: build_boring_connector(ALPN_HTTP1_ONLY, 0)?,
            }));
        }
        self.enforce_cage_epoch(account_id, cage_epoch)?;
        let key = AccountCageKey {
            account_id,
            cage_epoch,
        };
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pair) = st.tls_connectors.get(&key) {
            return Ok(Arc::clone(pair));
        }
        let pair = Arc::new(CageTlsPair {
            http: build_boring_connector(ALPN_H2_HTTP1, 16)?,
            ws: build_boring_connector(ALPN_HTTP1_ONLY, 16)?,
        });
        st.tls_connectors.insert(key, Arc::clone(&pair));
        Ok(pair)
    }

    fn get_pooled_h2(
        &self,
        account_id: i64,
        cage_epoch: i64,
        host: &str,
        port: u16,
    ) -> Option<hyper::client::conn::http2::SendRequest<Full<Bytes>>> {
        if account_id <= 0 || cage_epoch <= 0 {
            return None;
        }
        let key = H2PoolKey {
            account_id,
            cage_epoch,
            host: host.to_string(),
            port,
        };
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(sender) = st.h2_senders.get(&key) {
            if !sender.is_closed() {
                return Some(sender.clone());
            }
            st.h2_senders.remove(&key);
        }
        None
    }

    fn put_pooled_h2(
        &self,
        account_id: i64,
        cage_epoch: i64,
        host: &str,
        port: u16,
        sender: hyper::client::conn::http2::SendRequest<Full<Bytes>>,
    ) {
        if account_id <= 0 || cage_epoch <= 0 || sender.is_closed() {
            return;
        }
        let key = H2PoolKey {
            account_id,
            cage_epoch,
            host: host.to_string(),
            port,
        };
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.account_epoch.get(&account_id).copied().unwrap_or(0) > cage_epoch {
            return; // Cage epoch advanced while dialing; never insert stale connection.
        }
        st.h2_senders.insert(key, sender);
    }

    fn remove_pooled_h2(&self, account_id: i64, cage_epoch: i64, host: &str, port: u16) {
        if account_id <= 0 || cage_epoch <= 0 {
            return;
        }
        let key = H2PoolKey {
            account_id,
            cage_epoch,
            host: host.to_string(),
            port,
        };
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.h2_senders.remove(&key);
    }

    pub(crate) async fn dial_validated_boring_tls(
        &self,
        host: &str,
        port: u16,
        connector: &BoringConnector<OwnedTarget>,
    ) -> Result<SslStream<FabricLeasedStream>, UpstreamError> {
        let target = OwnedTarget {
            host: host.to_string(),
            port,
        };
        let dialed = self.guard.dial_validated_tcp_tracked(host, port).await?;
        let fabric_route = dialed.fabric_route.clone();
        let connected_at = dialed.connected_at;
        let leased_stream = dialed.into_leased_stream();
        match tokio::time::timeout(
            Duration::from_secs(15),
            connector.connect(&target, leased_stream),
        )
        .await
        {
            Ok(Ok(tls)) => Ok(tls),
            Ok(Err(err)) => {
                // Pre-handshake BoringSSL transport EOF/reset on a `fabricd`-backed socket: zero
                // application bytes were ever sent, so reporting the exact failed route instance
                // and performing a single pre-handshake retry on the refreshed route is safe.
                // Drop `err` (releasing the failed socket's `FabricStreamLease`) BEFORE reporting
                // so idle daemon listeners are reclaimed immediately without waiting on drop order.
                let is_transport_drop = is_early_boring_transport_drop(&err);
                let err_msg = err.to_string();
                drop(err);
                if is_transport_drop
                    && self
                        .guard
                        .report_early_fabric_egress_drop(fabric_route.as_ref(), connected_at)
                        .await
                {
                    let retry_stream = self
                        .guard
                        .dial_validated_tcp_tracked(host, port)
                        .await?
                        .into_leased_stream();
                    return tokio::time::timeout(
                        Duration::from_secs(15),
                        connector.connect(&target, retry_stream),
                    )
                    .await
                    .map_err(|_| {
                        UpstreamError::Http(format!("TLS handshake timeout {host}:{port}"))
                    })?
                    .map_err(|e| UpstreamError::Http(format!("TLS handshake {host}:{port}: {e}")));
                }
                Err(UpstreamError::Http(format!(
                    "TLS handshake {host}:{port}: {err_msg}"
                )))
            }
            Err(_) => Err(UpstreamError::Http(format!(
                "TLS handshake timeout {host}:{port}"
            ))),
        }
    }

    /// Executes an SSRF-guarded HTTP/2 (with HTTP/1.1 fallback) request over BoringSSL
    /// with strict HTTPS enforcement and same-origin-guarded redirect following.
    pub async fn do_http(
        &self,
        method: Method,
        raw_url: &str,
        headers: HeaderMap,
        body: Bytes,
        lease: Option<&SessionLeaseClaims>,
    ) -> Result<Response<Incoming>, UpstreamError> {
        let (account_id, cage_epoch, locale) = match lease {
            Some(l) => (l.account_id, l.cage_epoch, l.cohort_locale.as_str()),
            None => (0, 0, ""),
        };
        self.do_http_inner(
            method, raw_url, headers, body, account_id, cage_epoch, locale, true,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn do_http_inner(
        &self,
        method: Method,
        raw_url: &str,
        headers: HeaderMap,
        body: Bytes,
        account_id: i64,
        cage_epoch: i64,
        locale: &str,
        follow_redirects: bool,
    ) -> Result<Response<Incoming>, UpstreamError> {
        let mut cur_url = raw_url.to_string();
        let mut cur_method = method;
        let mut cur_body = body;
        let carries_secrets = has_secret_headers(&headers);
        let mut initial_origin: Option<(String, String, u16)> = None;

        let max_hops = if follow_redirects { 5 } else { 0 };
        for redirects in 0..=max_hops {
            let (host, port, _is_test) = self.guard.validate_http_url(&cur_url)?;
            let parsed = Url::parse(&cur_url)
                .map_err(|e| UpstreamError::Http(format!("invalid url: {e}")))?;
            let scheme_lc = parsed.scheme().to_ascii_lowercase();
            let is_https = scheme_lc == "https";
            let cur_origin = (scheme_lc, host.clone(), port);
            if let Some(ref orig) = initial_origin {
                if carries_secrets && orig != &cur_origin {
                    return Err(UpstreamError::Http(format!(
                        "blocked cross-origin redirect for credential-bearing request: {}:{} -> {}:{}",
                        orig.1, orig.2, cur_origin.1, cur_origin.2
                    )));
                }
            } else {
                initial_origin = Some(cur_origin);
            }

            let path_and_query = match parsed.query() {
                Some(q) => format!("{}?{q}", parsed.path()),
                None => parsed.path().to_string(),
            };
            let host_header = if (is_https && port == 443) || (!is_https && port == 80) {
                host.clone()
            } else {
                format!("{host}:{port}")
            };

            let resp = if is_https {
                // Ensure cage_epoch monotonicity is enforced BEFORE touching any pooled H2 socket!
                let pair = self.connectors_for(account_id, cage_epoch)?;
                let h2_uri: Uri = format!("https://{host_header}{path_and_query}")
                    .parse()
                    .map_err(|e| UpstreamError::Http(format!("invalid h2 uri: {e}")))?;

                // 1) Fast path: reuse live multiplexed HTTP/2 connection bound strictly to this Account Cage.
                let mut pooled_resp = None;
                if let Some(mut sender) = self.get_pooled_h2(account_id, cage_epoch, &host, port) {
                    if sender.ready().await.is_ok() {
                        let req_h2 = build_hyper_request(
                            cur_method.clone(),
                            h2_uri.clone(),
                            None,
                            &headers,
                            cur_body.clone(),
                            account_id,
                            locale,
                            true,
                        )?;
                        match sender.send_request(req_h2).await {
                            Ok(r) => pooled_resp = Some(r),
                            Err(e) => {
                                self.remove_pooled_h2(account_id, cage_epoch, &host, port);
                                if !can_retry_pooled_h2_error(&cur_method, &e) {
                                    return Err(UpstreamError::Http(format!(
                                        "http2 pooled request: {e}"
                                    )));
                                }
                            }
                        }
                    } else {
                        self.remove_pooled_h2(account_id, cage_epoch, &host, port);
                    }
                }

                if let Some(r) = pooled_resp {
                    r
                } else {
                    // 2) Dial validated IPv4 TCP + BoringSSL TLS with ALPN ["h2", "http/1.1"].
                    let tls_stream = self
                        .dial_validated_boring_tls(&host, port, &pair.http)
                        .await?;
                    let negotiated_h2 = tls_stream.ssl().selected_alpn_protocol() == Some(b"h2");
                    if negotiated_h2 {
                        let mut sender = handshake_http2_over_io(tls_stream).await?;
                        if sender.ready().await.is_err() {
                            return Err(UpstreamError::Http("http2 sender closed after handshake".into()));
                        }
                        self.put_pooled_h2(account_id, cage_epoch, &host, port, sender.clone());
                        let req_h2 = build_hyper_request(
                            cur_method.clone(),
                            h2_uri,
                            None,
                            &headers,
                            cur_body.clone(),
                            account_id,
                            locale,
                            true,
                        )?;
                        sender
                            .send_request(req_h2)
                            .await
                            .map_err(|e| UpstreamError::Http(format!("http2 request: {e}")))?
                    } else {
                        let h1_uri: Uri = path_and_query
                            .parse()
                            .map_err(|e| UpstreamError::Http(format!("invalid path `{path_and_query}`: {e}")))?;
                        let req_h1 = build_hyper_request(
                            cur_method.clone(),
                            h1_uri,
                            Some(&host_header),
                            &headers,
                            cur_body.clone(),
                            account_id,
                            locale,
                            false,
                        )?;
                        send_http1_over_io(tls_stream, req_h1).await?
                    }
                }
            } else {
                let tcp = self
                    .guard
                    .dial_validated_tcp_tracked(&host, port)
                    .await?
                    .into_leased_stream();
                let h1_uri: Uri = path_and_query
                    .parse()
                    .map_err(|e| UpstreamError::Http(format!("invalid path `{path_and_query}`: {e}")))?;
                let req_h1 = build_hyper_request(
                    cur_method.clone(),
                    h1_uri,
                    Some(&host_header),
                    &headers,
                    cur_body.clone(),
                    account_id,
                    locale,
                    false,
                )?;
                send_http1_over_io(tcp, req_h1).await?
            };

            let status = resp.status();
            if follow_redirects
                && status.is_redirection()
                && let Some(loc) = resp.headers().get(http::header::LOCATION)
            {
                if redirects == max_hops {
                    return Err(UpstreamError::Http("too many upstream redirects".into()));
                }
                let loc_str = loc
                    .to_str()
                    .map_err(|_| UpstreamError::Http("non-utf8 redirect Location".into()))?;
                let next_url = parsed
                    .join(loc_str)
                    .map_err(|e| UpstreamError::Http(format!("bad redirect url: {e}")))?;
                let (next_host, next_port, _) =
                    self.guard.validate_http_url(next_url.as_str())?;
                let next_origin = (next_url.scheme().to_ascii_lowercase(), next_host, next_port);
                if carries_secrets && initial_origin.as_ref() != Some(&next_origin) {
                    return Err(UpstreamError::Http(format!(
                        "blocked cross-origin redirect for credential-bearing request to {}:{}",
                        next_origin.1, next_origin.2
                    )));
                }
                cur_url = next_url.to_string();
                if matches!(
                    status,
                    http::StatusCode::MOVED_PERMANENTLY
                        | http::StatusCode::FOUND
                        | http::StatusCode::SEE_OTHER
                ) && cur_method != Method::GET
                    && cur_method != Method::HEAD
                {
                    cur_method = Method::GET;
                    cur_body = Bytes::new();
                }
                continue;
            }
            return Ok(resp);
        }
        Err(UpstreamError::Http("too many upstream redirects".into()))
    }

    async fn dial_oauth_tls_with_roots(
        &self,
        host: &str,
        port: u16,
        profile: TlsProfile,
        extra_roots_der: &[&[u8]],
    ) -> Result<SslStream<FabricLeasedStream>, UpstreamError> {
        let build_conn = |p: TlsProfile| -> Result<Arc<BoringConnector<OwnedTarget>>, UpstreamError> {
            if extra_roots_der.is_empty() {
                build_boring_connector_for_profile(p, 0)
            } else {
                build_boring_connector_with_extra_roots(
                    p.alpn_protos(),
                    p.uses_pq_curves(),
                    p.is_isolated_oauth(),
                    0,
                    extra_roots_der,
                )
            }
        };
        let connector = build_conn(profile)?;
        match self.dial_validated_boring_tls(host, port, &connector).await {
            Ok(tls) => Ok(tls),
            Err(UpstreamError::Ssrf(se)) => Err(UpstreamError::Ssrf(se)),
            Err(first_err) if profile == TlsProfile::ClaudeOAuthH1NoAlpn => {
                let fallback = build_conn(TlsProfile::ClaudeOAuthH1NoAlpnClassic)?;
                self.dial_validated_boring_tls(host, port, &fallback)
                    .await
                    .map_err(|fallback_err| {
                        UpstreamError::Http(format!(
                            "PQ TLS handshake failed ({first_err}); classic fallback failed ({fallback_err})"
                        ))
                    })
            }
            Err(err) => Err(err),
        }
    }

    /// Executes an SSRF-guarded OAuth/refresh/quota/probe HTTP request on a **fresh, isolated,
    /// non-pooled connection** (NEVER sharing `h2_senders`, NEVER retrying after HTTP submission
    /// starts), returning strict `PreSend` vs `PostSend` error classification and preserving exact
    /// raw response bytes and multi-valued headers.
    #[allow(clippy::too_many_arguments)]
    pub async fn do_oauth_http(
        &self,
        method: Method,
        raw_url: &str,
        headers: HeaderMap,
        body: Bytes,
        account_id: i64,
        cage_epoch: i64,
        locale: &str,
        follow_redirects: bool,
        tls_profile: TlsProfile,
        header_order: &[String],
    ) -> Result<OAuthHttpResult, OAuthHttpError> {
        self.do_oauth_http_with_timeout(
            method,
            raw_url,
            headers,
            body,
            account_id,
            cage_epoch,
            locale,
            follow_redirects,
            tls_profile,
            header_order,
            Duration::from_millis(DEFAULT_OAUTH_TIMEOUT_MS),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn do_oauth_http_with_timeout(
        &self,
        method: Method,
        raw_url: &str,
        headers: HeaderMap,
        body: Bytes,
        account_id: i64,
        cage_epoch: i64,
        locale: &str,
        follow_redirects: bool,
        tls_profile: TlsProfile,
        header_order: &[String],
        timeout: Duration,
    ) -> Result<OAuthHttpResult, OAuthHttpError> {
        self.do_oauth_http_inner(
            method,
            raw_url,
            headers,
            body,
            account_id,
            cage_epoch,
            locale,
            follow_redirects,
            tls_profile,
            header_order,
            timeout,
            &[],
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn do_oauth_http_inner(
        &self,
        method: Method,
        raw_url: &str,
        headers: HeaderMap,
        body: Bytes,
        account_id: i64,
        cage_epoch: i64,
        locale: &str,
        follow_redirects: bool,
        tls_profile: TlsProfile,
        header_order: &[String],
        timeout: Duration,
        extra_roots_der: &[&[u8]],
    ) -> Result<OAuthHttpResult, OAuthHttpError> {
        let effective_profile = tls_profile;
        let submitted = AtomicBool::new(false);

        let fut = async {
            let map_err = |msg: String| {
                if submitted.load(Ordering::SeqCst) {
                    OAuthHttpError::PostSend(msg)
                } else {
                    OAuthHttpError::PreSend(msg)
                }
            };

            let mut cur_url = raw_url.to_string();
            let mut cur_method = method;
            let mut cur_body = body;
            let carries_secrets = has_secret_headers(&headers);
            let mut initial_origin: Option<(String, String, u16)> = None;
            let max_hops = if follow_redirects { 5 } else { 0 };

            for redirects in 0..=max_hops {
                let (host, port, _is_test) = self
                    .guard
                    .validate_http_url(&cur_url)
                    .map_err(|e| map_err(e.to_string()))?;
                let parsed = Url::parse(&cur_url)
                    .map_err(|e| map_err(format!("invalid url: {e}")))?;
                let scheme_lc = parsed.scheme().to_ascii_lowercase();
                let is_https = scheme_lc == "https";
                let cur_origin = (scheme_lc, host.clone(), port);
                if let Some(ref orig) = initial_origin {
                    if carries_secrets && orig != &cur_origin {
                        return Err(map_err(format!(
                            "blocked cross-origin redirect for credential-bearing request: {}:{} -> {}:{}",
                            orig.1, orig.2, cur_origin.1, cur_origin.2
                        )));
                    }
                } else {
                    initial_origin = Some(cur_origin);
                }

                // Enforce cage_epoch monotonicity in PreSend before any dial/submission!
                self.enforce_cage_epoch(account_id, cage_epoch)
                    .map_err(|e| map_err(e.to_string()))?;

                let path_and_query = match parsed.query() {
                    Some(q) => format!("{}?{q}", parsed.path()),
                    None => parsed.path().to_string(),
                };
                let host_header = if (is_https && port == 443) || (!is_https && port == 80) {
                    host.clone()
                } else {
                    format!("{host}:{port}")
                };

                let result = if is_https {
                    let tls_stream = self
                        .dial_oauth_tls_with_roots(&host, port, effective_profile, extra_roots_der)
                        .await
                        .map_err(|e| map_err(e.to_string()))?;
                    let negotiated_h2 = tls_stream.ssl().selected_alpn_protocol() == Some(b"h2");
                    if negotiated_h2 {
                        let h2_uri: Uri = format!("https://{host_header}{path_and_query}")
                            .parse()
                            .map_err(|e| map_err(format!("invalid h2 uri: {e}")))?;
                        let req_h2 = build_hyper_request_inner(
                            cur_method.clone(),
                            h2_uri,
                            None,
                            &headers,
                            cur_body.clone(),
                            account_id,
                            locale,
                            true,
                            Some(effective_profile),
                            &[],
                        )
                        .map_err(|e| map_err(e.to_string()))?;
                        send_oauth_http2_owned(tls_stream, req_h2, &submitted).await?
                    } else {
                        let h1_uri: Uri = path_and_query
                            .parse()
                            .map_err(|e| map_err(format!("invalid path `{path_and_query}`: {e}")))?;
                        let req_h1 = build_oauth_hyper_request(
                            cur_method.clone(),
                            h1_uri,
                            &host_header,
                            &headers,
                            cur_body.clone(),
                            account_id,
                            locale,
                            effective_profile,
                            header_order,
                        )
                        .map_err(|e| map_err(e.to_string()))?;
                        send_oauth_http1_owned(tls_stream, req_h1, header_order, &submitted).await?
                    }
                } else {
                    let h1_uri: Uri = path_and_query
                        .parse()
                        .map_err(|e| map_err(format!("invalid path `{path_and_query}`: {e}")))?;
                    let req_h1 = build_oauth_hyper_request(
                        cur_method.clone(),
                        h1_uri,
                        &host_header,
                        &headers,
                        cur_body.clone(),
                        account_id,
                        locale,
                        effective_profile,
                        header_order,
                    )
                    .map_err(|e| map_err(e.to_string()))?;
                    let tcp = self
                        .guard
                        .dial_validated_tcp_tracked(&host, port)
                        .await
                        .map_err(|e| map_err(e.to_string()))?
                        .into_leased_stream();
                    send_oauth_http1_owned(tcp, req_h1, header_order, &submitted).await?
                };

                if follow_redirects
                    && (300..400).contains(&result.status)
                    && let Some(loc_str) = result
                        .headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                        .and_then(|(_, vals)| vals.first())
                {
                    if redirects == max_hops {
                        return Err(OAuthHttpError::PostSend(
                            "too many upstream redirects".into(),
                        ));
                    }
                    let next_url = parsed
                        .join(loc_str)
                        .map_err(|e| OAuthHttpError::PostSend(format!("bad redirect url: {e}")))?;
                    let (next_host, next_port, _) = self
                        .guard
                        .validate_http_url(next_url.as_str())
                        .map_err(|e| OAuthHttpError::PostSend(e.to_string()))?;
                    let next_origin =
                        (next_url.scheme().to_ascii_lowercase(), next_host, next_port);
                    if carries_secrets && initial_origin.as_ref() != Some(&next_origin) {
                        return Err(OAuthHttpError::PostSend(format!(
                            "blocked cross-origin redirect for credential-bearing request to {}:{}",
                            next_origin.1, next_origin.2
                        )));
                    }
                    cur_url = next_url.to_string();
                    if matches!(result.status, 301..=303)
                        && cur_method != Method::GET
                        && cur_method != Method::HEAD
                    {
                        cur_method = Method::GET;
                        cur_body = Bytes::new();
                    }
                    continue;
                }
                return Ok(result);
            }
            Err(map_err("too many upstream redirects".into()))
        };

        match tokio::time::timeout(timeout, fut).await {
            Ok(res) => res,
            Err(_) => {
                // Timeout has synchronously dropped `fut` and the owned Hyper H1 `conn` driver!
                if submitted.load(Ordering::SeqCst) {
                    Err(OAuthHttpError::PostSend(
                        "upstream OAuth request timed out".into(),
                    ))
                } else {
                    Err(OAuthHttpError::PreSend(
                        "upstream OAuth dial/handshake timed out".into(),
                    ))
                }
            }
        }
    }

    /// Dials an RFC 6455 WebSocket connection over an SSRF-guarded IPv4 TCP + BoringSSL stream
    /// (negotiating `http/1.1` ALPN strictly for RFC 6455 `101 Switching Protocols`).
    pub async fn dial_websocket(
        &self,
        target_url: &str,
        headers: &HeaderMap,
        lease: Option<&SessionLeaseClaims>,
    ) -> Result<(BoxedWsStream, Option<String>), UpstreamError> {
        self.dial_websocket_with_timeout(target_url, headers, lease, WS_HANDSHAKE_TIMEOUT)
            .await
    }

    async fn dial_websocket_with_timeout(
        &self,
        target_url: &str,
        headers: &HeaderMap,
        lease: Option<&SessionLeaseClaims>,
        handshake_timeout: Duration,
    ) -> Result<(BoxedWsStream, Option<String>), UpstreamError> {
        let (host, port, _is_test) = self.guard.validate_ws_url(target_url)?;
        let parsed = Url::parse(target_url)
            .map_err(|e| UpstreamError::Http(format!("invalid ws url: {e}")))?;
        let is_tls = parsed.scheme().eq_ignore_ascii_case("wss");
        let (account_id, cage_epoch, locale) = match lease {
            Some(l) => (l.account_id, l.cage_epoch, l.cohort_locale.as_str()),
            None => (0, 0, ""),
        };
        let stream: BoxedWsIo = if is_tls {
            let pair = self.connectors_for(account_id, cage_epoch)?;
            let tls = self.dial_validated_boring_tls(&host, port, &pair.ws).await?;
            Box::new(tls)
        } else {
            let tcp = self
                .guard
                .dial_validated_tcp_tracked(&host, port)
                .await?
                .into_leased_stream();
            Box::new(tcp)
        };

        let mut key_bytes = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut key_bytes);
        let sec_key = STANDARD.encode(key_bytes);

        let path = match parsed.query() {
            Some(q) => format!("{}?{q}", parsed.path()),
            None => {
                if parsed.path().is_empty() {
                    "/".to_string()
                } else {
                    parsed.path().to_string()
                }
            }
        };
        let host_hdr = if (is_tls && port == 443) || (!is_tls && port == 80) {
            host.clone()
        } else {
            format!("{host}:{port}")
        };

        let mut req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {sec_key}\r\nSec-WebSocket-Version: 13\r\n"
        );
        let has_accept_lang = headers.contains_key(http::header::ACCEPT_LANGUAGE);
        if !has_accept_lang && !locale.is_empty() {
            req.push_str(&format!(
                "Accept-Language: {}\r\n",
                accept_language_for_locale(locale)
            ));
        }
        for (k, v) in headers {
            let lk = k.as_str().to_ascii_lowercase();
            if (lk == "host"
                || lk == "upgrade"
                || lk == "connection"
                || lk.starts_with("sec-websocket-"))
                && lk != "sec-websocket-protocol"
            {
                continue;
            }
            if let Ok(vs) = v.to_str() {
                req.push_str(&format!("{}: {vs}\r\n", k.as_str()));
            }
        }
        req.push_str("\r\n");

        let mut br = BufReader::new(stream);
        let (status_code, accept_hdr, selected_proto, retry_after) = tokio::time::timeout(
            handshake_timeout,
            async {
                br.get_mut()
                    .write_all(req.as_bytes())
                    .await
                    .map_err(|e| UpstreamError::Http(format!("ws handshake write: {e}")))?;
                br.get_mut()
                    .flush()
                    .await
                    .map_err(|e| UpstreamError::Http(format!("ws handshake flush: {e}")))?;

                let status_line = read_bounded_line(&mut br, MAX_WS_HEADER_LINE_BYTES)
                    .await?
                    .ok_or_else(|| {
                        UpstreamError::Http("ws handshake closed before status line".into())
                    })?;
                let status_code = status_line
                    .split_whitespace()
                    .nth(1)
                    .and_then(|s| s.parse::<u16>().ok())
                    .unwrap_or(0);
                let mut accept_hdr = String::new();
                let mut selected_proto: Option<String> = None;
                let mut retry_after: Option<String> = None;
                let mut header_count = 0usize;
                loop {
                    let Some(line) = read_bounded_line(&mut br, MAX_WS_HEADER_LINE_BYTES).await?
                    else {
                        break;
                    };
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                    header_count += 1;
                    if header_count > MAX_WS_HEADERS {
                        return Err(UpstreamError::Http(format!(
                            "ws handshake exceeded {MAX_WS_HEADERS} headers"
                        )));
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        let kt = k.trim();
                        if kt.eq_ignore_ascii_case("sec-websocket-accept") {
                            accept_hdr = v.trim().to_string();
                        } else if kt.eq_ignore_ascii_case("sec-websocket-protocol") {
                            let proto = v.trim();
                            if !proto.is_empty() {
                                selected_proto = Some(proto.to_string());
                            }
                        } else if kt.eq_ignore_ascii_case("retry-after") {
                            let ra = v.trim();
                            if !ra.is_empty() {
                                retry_after = Some(ra.to_string());
                            }
                        }
                    }
                }
                Ok::<_, UpstreamError>((status_code, accept_hdr, selected_proto, retry_after))
            },
        )
        .await
        .map_err(|_| UpstreamError::Http("ws handshake timed out".into()))??;
        if status_code != 101 {
            if (400..600).contains(&status_code) {
                return Err(UpstreamError::WsRejected {
                    status: status_code,
                    retry_after,
                });
            }
            return Err(UpstreamError::Http(format!(
                "upstream ws upgrade rejected with status {status_code}"
            )));
        }
        if accept_hdr != compute_websocket_accept(&sec_key) {
            return Err(UpstreamError::Http(
                "upstream ws invalid Sec-WebSocket-Accept".into(),
            ));
        }
        // RFC 6455 §4.1: if upstream selected a subprotocol, validate it was requested by client.
        if let Some(ref sel) = selected_proto {
            let requested: Vec<String> = headers
                .get_all("sec-websocket-protocol")
                .iter()
                .filter_map(|v| v.to_str().ok())
                .flat_map(|s| s.split(','))
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if requested.is_empty() || !requested.iter().any(|r| r == sel) {
                return Err(UpstreamError::Http(format!(
                    "upstream ws returned unrequested Sec-WebSocket-Protocol: {sel}"
                )));
            }
        }
        Ok((br, selected_proto))
    }
}

pub trait WsIo: AsyncRead + AsyncWrite + Send + Unpin {}
impl WsIo for FabricLeasedStream {}
impl WsIo for SslStream<FabricLeasedStream> {}
pub type BoxedWsIo = Box<dyn WsIo>;
pub type BoxedWsStream = BufReader<BoxedWsIo>;

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_len: usize,
) -> Result<Option<String>, UpstreamError> {
    let mut buf = Vec::new();
    loop {
        let available = reader
            .fill_buf()
            .await
            .map_err(|e| UpstreamError::Http(format!("ws header read: {e}")))?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            return String::from_utf8(buf)
                .map(Some)
                .map_err(|_| UpstreamError::Http("ws handshake non-utf8 header line".into()));
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len().saturating_add(take) > max_len {
                return Err(UpstreamError::Http(format!(
                    "ws handshake header line exceeds {max_len} bytes"
                )));
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            return String::from_utf8(buf)
                .map(Some)
                .map_err(|_| UpstreamError::Http("ws handshake non-utf8 header line".into()));
        }
        let avail_len = available.len();
        if buf.len().saturating_add(avail_len) > max_len {
            return Err(UpstreamError::Http(format!(
                "ws handshake header line exceeds {max_len} bytes"
            )));
        }
        buf.extend_from_slice(available);
        reader.consume(avail_len);
    }
}

#[allow(clippy::too_many_arguments)]
fn build_hyper_request(
    method: Method,
    uri: Uri,
    host_header: Option<&str>,
    headers: &HeaderMap,
    body: Bytes,
    account_id: i64,
    locale: &str,
    is_h2: bool,
) -> Result<Request<Full<Bytes>>, UpstreamError> {
    build_hyper_request_inner(
        method,
        uri,
        host_header,
        headers,
        body,
        account_id,
        locale,
        is_h2,
        None,
        &[],
    )
}

#[allow(clippy::too_many_arguments)]
fn build_oauth_hyper_request(
    method: Method,
    uri: Uri,
    host_header: &str,
    headers: &HeaderMap,
    body: Bytes,
    account_id: i64,
    locale: &str,
    tls_profile: TlsProfile,
    header_order: &[String],
) -> Result<Request<Full<Bytes>>, UpstreamError> {
    build_hyper_request_inner(
        method,
        uri,
        Some(host_header),
        headers,
        body,
        account_id,
        locale,
        false,
        Some(tls_profile),
        header_order,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_hyper_request_inner(
    method: Method,
    uri: Uri,
    host_header: Option<&str>,
    headers: &HeaderMap,
    body: Bytes,
    account_id: i64,
    locale: &str,
    is_h2: bool,
    oauth_profile: Option<TlsProfile>,
    header_order: &[String],
) -> Result<Request<Full<Bytes>>, UpstreamError> {
    let mut req_builder = Request::builder().method(method).uri(uri);
    if is_h2 {
        req_builder = req_builder.version(http::Version::HTTP_2);
    } else if let Some(host_h) = host_header {
        req_builder = req_builder.header(http::header::HOST, host_h);
    }

    let has_accept_lang = headers.contains_key(http::header::ACCEPT_LANGUAGE);
    let trimmed_locale = locale.trim();
    // Native Claude Code OAuth (Bun/axios) never emits `Accept-Language` on
    // `/v1/oauth/token`, `/api/oauth/profile`, or `/api/oauth/claude_cli/roles`.
    // Synthesizing it would append an unexpected header after `Connection: close`.
    let suppress_accept_lang = matches!(
        oauth_profile,
        Some(TlsProfile::ClaudeOAuthH1NoAlpn | TlsProfile::ClaudeOAuthH1NoAlpnClassic)
    );
    let enforce_accept_lang = !suppress_accept_lang
        && !has_accept_lang
        && (account_id > 0 || !trimmed_locale.is_empty())
        && !trimmed_locale.is_empty();
    if enforce_accept_lang {
        let formatted = if trimmed_locale.contains(',')
            || trimmed_locale.to_ascii_lowercase().contains(";q=")
        {
            trimmed_locale.to_string()
        } else {
            accept_language_for_locale(trimmed_locale)
        };
        if let Ok(val) = HeaderValue::from_str(&formatted) {
            req_builder = req_builder.header(http::header::ACCEPT_LANGUAGE, val);
        }
    }
    let is_oauth_h1 = oauth_profile.is_some_and(TlsProfile::is_isolated_oauth);
    let mut has_oauth_connection = false;
    for (k, v) in headers {
        let lk = k.as_str().to_ascii_lowercase();
        if is_oauth_h1 && lk == "connection" {
            // Preserve explicit standard HTTP/1.1 Connection values (`close` / `keep-alive`)
            // on OAuth tasks so ordered H1 wire profiles match client framing cleanly.
            if let Ok(vs) = v.to_str() {
                let tv = vs.trim();
                if tv.eq_ignore_ascii_case("close") || tv.eq_ignore_ascii_case("keep-alive") {
                    req_builder = req_builder.header(k.clone(), v.clone());
                    has_oauth_connection = true;
                }
            }
            continue;
        }
        // RFC 9113 §8.2.2 forbids connection-specific headers on HTTP/2; also strip hop-by-hop on H1.
        // Note: `accept-encoding` is deliberately preserved when explicitly passed by the caller.
        if matches!(
            lk.as_str(),
            "host"
                | "connection"
                | "keep-alive"
                | "proxy-connection"
                | "transfer-encoding"
                | "content-length"
                | "upgrade"
                | "te"
        ) {
            continue;
        }
        req_builder = req_builder.header(k.clone(), v.clone());
    }
    // Central strips hop-by-hop `Connection` before enqueueing OAuth tasks; synthesize
    // `Connection: close` for isolated Claude H1 OAuth profiles or when `header_order`
    // explicitly schedules `Connection` so `OrderedH1RequestIo` emits it in its exact slot.
    if is_oauth_h1
        && !has_oauth_connection
        && (matches!(
            oauth_profile,
            Some(TlsProfile::ClaudeOAuthH1NoAlpn | TlsProfile::ClaudeOAuthH1NoAlpnClassic)
        ) || header_order
            .iter()
            .any(|h| h.trim().eq_ignore_ascii_case("connection")))
    {
        req_builder = req_builder.header(
            http::header::CONNECTION,
            HeaderValue::from_static("close"),
        );
    }
    req_builder
        .body(Full::new(body))
        .map_err(|e| UpstreamError::Http(format!("build upstream req: {e}")))
}

/// Bounded HTTP/1.1 request-head adapter (max 64 KiB head buffer, Rust analogue of Go
/// `pkg/httpwire/ordered_conn.go`). Buffers ONLY up to `\r\n\r\n`, reorders outbound
/// HTTP/1.1 headers to match `header_order` with exact configured wire casing, validates
/// strict HTTP/1.1 framing, writes the reordered head once, and switches to zero-copy
/// passthrough for body streaming.
pub struct OrderedH1RequestIo<IO> {
    inner: IO,
    order_index: HashMap<String, usize>,
    canonical_wire: HashMap<String, String>,
    max_head_bytes: usize,
    state: OrderedH1WriteState,
}

enum OrderedH1WriteState {
    BufferingHead { buf: Vec<u8> },
    FlushingHead { out: Vec<u8>, written: usize },
    Passthrough,
}

impl<IO> OrderedH1RequestIo<IO> {
    pub fn new(inner: IO, header_order: &[String]) -> Self {
        let mut order_index = HashMap::with_capacity(header_order.len());
        let mut canonical_wire = HashMap::with_capacity(header_order.len());
        let mut next_slot = 0usize;
        for raw in header_order {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let lower = trimmed.to_ascii_lowercase();
            if order_index.contains_key(&lower) {
                continue;
            }
            order_index.insert(lower.clone(), next_slot);
            canonical_wire.insert(lower, trimmed.to_string());
            next_slot += 1;
        }
        Self {
            inner,
            order_index,
            canonical_wire,
            max_head_bytes: MAX_ORDERED_H1_HEAD_BYTES,
            state: OrderedH1WriteState::BufferingHead {
                buf: Vec::with_capacity(1024),
            },
        }
    }

    #[cfg(test)]
    fn with_max_head_bytes(mut self, max_bytes: usize) -> Self {
        self.max_head_bytes = max_bytes;
        self
    }

    fn rewrite_head(&self, raw_head: &[u8]) -> io::Result<Vec<u8>> {
        let head_body = raw_head.strip_suffix(b"\r\n\r\n").ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "ordered h1: malformed request head terminator",
            )
        })?;
        let head_str = std::str::from_utf8(head_body).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "ordered h1: non-utf8 request head",
            )
        })?;
        let mut lines = head_str.split("\r\n");
        let req_line = lines.next().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "ordered h1: missing request line",
            )
        })?;
        if req_line.is_empty() || req_line.contains('\r') || req_line.contains('\n') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ordered h1: malformed request line",
            ));
        }
        let mut req_parts = req_line.split(' ');
        let m = req_parts.next().unwrap_or("");
        let target = req_parts.next().unwrap_or("");
        let proto = req_parts.next().unwrap_or("");
        if m.is_empty()
            || target.is_empty()
            || !proto.starts_with("HTTP/1.")
            || req_parts.next().is_some()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ordered h1: invalid HTTP/1.x request line",
            ));
        }

        struct RawHdr {
            wire_name: String,
            lower: String,
            value: String,
        }

        let mut parsed_hdrs = Vec::new();
        let mut cl_count = 0usize;
        let mut has_te = false;
        let mut te_chunked_count = 0usize;
        let mut te_final_chunked = false;

        for line in lines {
            if line.is_empty() || line.contains('\r') || line.contains('\n') {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ordered h1: malformed header line",
                ));
            }
            if line.starts_with(' ') || line.starts_with('\t') {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ordered h1: obs-fold header rejected",
                ));
            }
            let Some((raw_name, raw_val)) = line.split_once(':') else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ordered h1: header missing colon",
                ));
            };
            if !is_valid_h1_header_name(raw_name) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ordered h1: invalid header name",
                ));
            }
            let value = raw_val.trim().to_string();
            let lower = raw_name.to_ascii_lowercase();
            match lower.as_str() {
                "content-length" => {
                    cl_count += 1;
                    if cl_count > 1 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "ordered h1: duplicate Content-Length",
                        ));
                    }
                    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "ordered h1: invalid Content-Length value",
                        ));
                    }
                    if value.parse::<u64>().is_err() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "ordered h1: Content-Length overflow",
                        ));
                    }
                }
                "transfer-encoding" => {
                    has_te = true;
                    let tokens: Vec<&str> = value.split(',').collect();
                    if tokens.is_empty() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "ordered h1: empty Transfer-Encoding",
                        ));
                    }
                    for (idx, raw_tok) in tokens.iter().enumerate() {
                        let tok = raw_tok.trim().to_ascii_lowercase();
                        if tok.is_empty() {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "ordered h1: empty Transfer-Encoding token",
                            ));
                        }
                        if tok == "chunked" {
                            te_chunked_count += 1;
                            if te_chunked_count > 1 {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "ordered h1: duplicate chunked Transfer-Encoding",
                                ));
                            }
                            te_final_chunked = idx == tokens.len() - 1;
                        } else {
                            te_final_chunked = false;
                        }
                    }
                }
                _ => {}
            }
            let wire_name = self
                .canonical_wire
                .get(&lower)
                .cloned()
                .unwrap_or_else(|| raw_name.to_string());
            parsed_hdrs.push(RawHdr {
                wire_name,
                lower,
                value,
            });
        }

        if has_te && cl_count > 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ordered h1: ambiguous Transfer-Encoding + Content-Length",
            ));
        }
        if has_te && !te_final_chunked {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ordered h1: Transfer-Encoding must terminate with chunked",
            ));
        }

        let ordered = if self.order_index.is_empty() || parsed_hdrs.len() <= 1 {
            parsed_hdrs
        } else {
            let mut buckets: Vec<Vec<RawHdr>> =
                (0..self.order_index.len()).map(|_| Vec::new()).collect();
            let mut extras = Vec::new();
            for h in parsed_hdrs {
                if let Some(&slot) = self.order_index.get(&h.lower) {
                    buckets[slot].push(h);
                } else {
                    extras.push(h);
                }
            }
            let mut merged = Vec::with_capacity(buckets.len() + extras.len());
            for mut b in buckets {
                merged.append(&mut b);
            }
            merged.append(&mut extras);
            merged
        };

        let mut out = Vec::with_capacity(raw_head.len() + 32);
        out.extend_from_slice(req_line.as_bytes());
        out.extend_from_slice(b"\r\n");
        for h in ordered {
            out.extend_from_slice(h.wire_name.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(h.value.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        Ok(out)
    }

    fn poll_drain_flushing(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        IO: AsyncWrite + Unpin,
    {
        match &mut self.state {
            OrderedH1WriteState::FlushingHead { out, written } => {
                while *written < out.len() {
                    match Pin::new(&mut self.inner).poll_write(cx, &out[*written..]) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Ok(0)) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "ordered h1: write zero flushing request head",
                            )));
                        }
                        Poll::Ready(Ok(n)) => *written += n,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    }
                }
                self.state = OrderedH1WriteState::Passthrough;
                Poll::Ready(Ok(()))
            }
            OrderedH1WriteState::Passthrough | OrderedH1WriteState::BufferingHead { .. } => {
                Poll::Ready(Ok(()))
            }
        }
    }
}

fn is_valid_h1_header_name(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    for b in name.bytes() {
        if b <= 0x20 || b >= 0x7f {
            return false;
        }
        if matches!(
            b,
            b'(' | b')'
                | b'<'
                | b'>'
                | b'@'
                | b','
                | b';'
                | b':'
                | b'\\'
                | b'"'
                | b'/'
                | b'['
                | b']'
                | b'?'
                | b'='
                | b'{'
                | b'}'
        ) {
            return false;
        }
    }
    true
}

impl<IO: AsyncRead + Unpin> AsyncRead for OrderedH1RequestIo<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for OrderedH1RequestIo<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.as_mut().get_mut();

        match this.state {
            OrderedH1WriteState::Passthrough => {
                return Pin::new(&mut this.inner).poll_write(cx, buf);
            }
            OrderedH1WriteState::FlushingHead { .. } => {
                match this.poll_drain_flushing(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        return Pin::new(&mut this.inner).poll_write(cx, buf);
                    }
                }
            }
            OrderedH1WriteState::BufferingHead { .. } => {}
        }

        // State is BufferingHead.
        let (consumed, maybe_raw_head) = match &mut this.state {
            OrderedH1WriteState::BufferingHead { buf: head_buf } => {
                let prev_len = head_buf.len();
                let max_add = (this.max_head_bytes + 4).saturating_sub(prev_len);
                if max_add == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "ordered h1: request head exceeds maximum size",
                    )));
                }
                let take_len = buf.len().min(max_add);
                head_buf.extend_from_slice(&buf[..take_len]);
                let search_start = prev_len.saturating_sub(3);
                if let Some(rel_idx) = head_buf[search_start..]
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                {
                    let head_end = search_start + rel_idx + 4;
                    let consumed_from_buf = head_end - prev_len;
                    head_buf.truncate(head_end);
                    let raw = std::mem::take(head_buf);
                    (consumed_from_buf, Some(raw))
                } else if head_buf.len() > this.max_head_bytes {
                    head_buf.clear();
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "ordered h1: request head exceeds maximum size",
                    )));
                } else {
                    (take_len, None)
                }
            }
            _ => unreachable!(),
        };

        if let Some(raw_head) = maybe_raw_head {
            let reordered = match this.rewrite_head(&raw_head) {
                Ok(r) => r,
                Err(e) => return Poll::Ready(Err(e)),
            };
            this.state = OrderedH1WriteState::FlushingHead {
                out: reordered,
                written: 0,
            };
            // Best-effort flush immediately; if inner returns Poll::Pending, we have ALREADY
            // consumed `consumed` bytes of `buf` into FlushingHead so we return Ready(Ok(consumed))
            // and finish flushing on the next poll_write/poll_flush/poll_shutdown.
            match this.poll_drain_flushing(cx) {
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) | Poll::Pending => {}
            }
        }

        Poll::Ready(Ok(consumed))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        match this.poll_drain_flushing(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        match this.poll_drain_flushing(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        matches!(self.state, OrderedH1WriteState::Passthrough) && self.inner.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if matches!(self.state, OrderedH1WriteState::Passthrough) {
            return Pin::new(&mut self.as_mut().get_mut().inner).poll_write_vectored(cx, bufs);
        }
        let Some(first) = bufs.iter().find(|s| !s.is_empty()) else {
            return Poll::Ready(Ok(0));
        };
        self.poll_write(cx, first)
    }
}

async fn send_oauth_http1_owned<IO>(
    io: IO,
    req: Request<Full<Bytes>>,
    header_order: &[String],
    submitted: &AtomicBool,
) -> Result<OAuthHttpResult, OAuthHttpError>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if header_order.is_empty() {
        drive_oauth_http1_connection(io, req, submitted).await
    } else {
        let ordered_io = OrderedH1RequestIo::new(io, header_order);
        drive_oauth_http1_connection(ordered_io, req, submitted).await
    }
}

async fn drive_oauth_http1_connection<IO>(
    io: IO,
    req: Request<Full<Bytes>>,
    submitted: &AtomicBool,
) -> Result<OAuthHttpResult, OAuthHttpError>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // PreSend phase: Hyper HTTP/1.1 client state setup (zero HTTP request bytes written yet).
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io))
        .await
        .map_err(|e| {
            if submitted.load(Ordering::SeqCst) {
                OAuthHttpError::PostSend(format!("http1 oauth handshake: {e}"))
            } else {
                OAuthHttpError::PreSend(format!("http1 oauth handshake: {e}"))
            }
        })?;

    // === POINT OF NO RETURN: flip to PostSend BEFORE sender.send_request begins writing! ===
    submitted.store(true, Ordering::SeqCst);

    // Own `conn` inline (NEVER detach with tokio::spawn!) so timeout or error drops it synchronously.
    let mut conn = Box::pin(conn);
    let mut conn_done = false;
    let mut conn_err: Option<hyper::Error> = None;

    let resp = {
        let send_fut = sender.send_request(req);
        tokio::pin!(send_fut);
        let resp = loop {
            if conn_done {
                break send_fut.await.map_err(|e| match conn_err.take() {
                    Some(ce) => {
                        OAuthHttpError::PostSend(format!("http1 oauth request: {e} ({ce})"))
                    }
                    None => OAuthHttpError::PostSend(format!("http1 oauth request: {e}")),
                })?;
            }
            tokio::select! {
                res = &mut send_fut => {
                    break res.map_err(|e| OAuthHttpError::PostSend(format!("http1 oauth request: {e}")))?;
                }
                conn_res = &mut conn => {
                    conn_done = true;
                    if let Err(e) = conn_res {
                        // Do not abort before checking `send_fut`: if the peer sent a complete
                        // `Connection: close` response and closed TCP before TLS `close_notify`,
                        // Hyper's `poll_shutdown` returns a shutdown error AFTER delivering the
                        // complete response to `send_fut` + `body_stream`.
                        conn_err = Some(e);
                    }
                }
            }
        };
        // Drop sender immediately so `conn` terminates cleanly once this single response finishes.
        drop(sender);
        resp
    };

    let status = resp.status().as_u16();
    let mut resp_headers: HashMap<String, Vec<String>> = HashMap::new();
    for (k, v) in resp.headers() {
        if let Ok(vs) = v.to_str() {
            resp_headers
                .entry(k.as_str().to_string())
                .or_default()
                .push(vs.to_string());
        }
    }

    let mut body_stream = resp.into_body();
    let mut out = Vec::new();
    loop {
        let frame_opt = if conn_done {
            body_stream.frame().await
        } else {
            tokio::select! {
                frame = body_stream.frame() => frame,
                conn_res = &mut conn => {
                    conn_done = true;
                    if let Err(e) = conn_res {
                        conn_err = Some(e);
                    }
                    continue;
                }
            }
        };
        match frame_opt {
            Some(Ok(frame)) => {
                if let Some(data) = frame.data_ref() {
                    if out.len().saturating_add(data.len()) > MAX_OAUTH_RESPONSE_BYTES {
                        return Err(OAuthHttpError::PostSend(format!(
                            "upstream OAuth response body exceeds {} bytes",
                            MAX_OAUTH_RESPONSE_BYTES
                        )));
                    }
                    out.extend_from_slice(data);
                }
            }
            Some(Err(e)) => {
                return Err(match conn_err.take() {
                    Some(ce) => {
                        OAuthHttpError::PostSend(format!("read OAuth response frame: {e} ({ce})"))
                    }
                    None => OAuthHttpError::PostSend(format!("read OAuth response frame: {e}")),
                });
            }
            None => break,
        }
    }

    Ok(OAuthHttpResult {
        status,
        headers: resp_headers,
        body: out,
    })
}

async fn send_oauth_http2_owned<IO>(
    io: IO,
    req: Request<Full<Bytes>>,
    submitted: &AtomicBool,
) -> Result<OAuthHttpResult, OAuthHttpError>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
    builder
        .timer(TokioTimer::new())
        .initial_stream_window_size(6_291_456)
        .initial_connection_window_size(15_728_640)
        .max_header_list_size(262_144);

    let (mut sender, conn) = builder
        .handshake(TokioIo::new(io))
        .await
        .map_err(|e| {
            if submitted.load(Ordering::SeqCst) {
                OAuthHttpError::PostSend(format!("http2 oauth handshake: {e}"))
            } else {
                OAuthHttpError::PreSend(format!("http2 oauth handshake: {e}"))
            }
        })?;

    let mut conn = Box::pin(conn);
    let mut conn_done = false;
    let mut conn_err: Option<hyper::Error> = None;

    {
        let ready_fut = sender.ready();
        tokio::pin!(ready_fut);
        loop {
            if conn_done {
                ready_fut
                    .await
                    .map_err(|e| OAuthHttpError::PreSend(format!("http2 oauth ready: {e}")))?;
                break;
            }
            tokio::select! {
                res = &mut ready_fut => {
                    res.map_err(|e| OAuthHttpError::PreSend(format!("http2 oauth ready: {e}")))?;
                    break;
                }
                conn_res = &mut conn => {
                    conn_done = true;
                    if let Err(e) = conn_res {
                        conn_err = Some(e);
                    }
                }
            }
        }
    }

    // === POINT OF NO RETURN: flip to PostSend BEFORE sender.send_request begins writing! ===
    submitted.store(true, Ordering::SeqCst);

    let resp = {
        let send_fut = sender.send_request(req);
        tokio::pin!(send_fut);
        let resp = loop {
            if conn_done {
                break send_fut.await.map_err(|e| match conn_err.take() {
                    Some(ce) => {
                        OAuthHttpError::PostSend(format!("http2 oauth request: {e} ({ce})"))
                    }
                    None => OAuthHttpError::PostSend(format!("http2 oauth request: {e}")),
                })?;
            }
            tokio::select! {
                res = &mut send_fut => {
                    break res.map_err(|e| OAuthHttpError::PostSend(format!("http2 oauth request: {e}")))?;
                }
                conn_res = &mut conn => {
                    conn_done = true;
                    if let Err(e) = conn_res {
                        conn_err = Some(e);
                    }
                }
            }
        };
        drop(sender);
        resp
    };

    let status = resp.status().as_u16();
    let mut resp_headers: HashMap<String, Vec<String>> = HashMap::new();
    for (k, v) in resp.headers() {
        if let Ok(vs) = v.to_str() {
            resp_headers
                .entry(k.as_str().to_string())
                .or_default()
                .push(vs.to_string());
        }
    }

    let mut body_stream = resp.into_body();
    let mut out = Vec::new();
    loop {
        let frame_opt = if conn_done {
            body_stream.frame().await
        } else {
            tokio::select! {
                frame = body_stream.frame() => frame,
                conn_res = &mut conn => {
                    conn_done = true;
                    if let Err(e) = conn_res {
                        conn_err = Some(e);
                    }
                    continue;
                }
            }
        };
        match frame_opt {
            Some(Ok(frame)) => {
                if let Some(data) = frame.data_ref() {
                    if out.len().saturating_add(data.len()) > MAX_OAUTH_RESPONSE_BYTES {
                        return Err(OAuthHttpError::PostSend(format!(
                            "upstream OAuth response body exceeds {} bytes",
                            MAX_OAUTH_RESPONSE_BYTES
                        )));
                    }
                    out.extend_from_slice(data);
                }
            }
            Some(Err(e)) => {
                return Err(match conn_err.take() {
                    Some(ce) => {
                        OAuthHttpError::PostSend(format!("read OAuth h2 frame: {e} ({ce})"))
                    }
                    None => OAuthHttpError::PostSend(format!("read OAuth h2 frame: {e}")),
                });
            }
            None => break,
        }
    }

    Ok(OAuthHttpResult {
        status,
        headers: resp_headers,
        body: out,
    })
}

async fn handshake_http2_over_io<IO>(
    io: IO,
) -> Result<hyper::client::conn::http2::SendRequest<Full<Bytes>>, UpstreamError>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
    builder
        .timer(TokioTimer::new())
        .initial_stream_window_size(6_291_456)
        .initial_connection_window_size(15_728_640)
        .max_header_list_size(262_144)
        .keep_alive_interval(Some(Duration::from_secs(30)))
        .keep_alive_timeout(Duration::from_secs(10))
        .keep_alive_while_idle(true);

    let (sender, conn) = builder
        .handshake(TokioIo::new(io))
        .await
        .map_err(|e| UpstreamError::Http(format!("http2 handshake: {e}")))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok(sender)
}

async fn send_http1_over_io<IO>(
    io: IO,
    req: Request<Full<Bytes>>,
) -> Result<Response<Incoming>, UpstreamError>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io))
        .await
        .map_err(|e| UpstreamError::Http(format!("http1 handshake: {e}")))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    sender
        .send_request(req)
        .await
        .map_err(|e| UpstreamError::Http(format!("http1 request: {e}")))
}

pub fn accept_language_for_locale(locale: &str) -> String {
    let trimmed = locale.trim();
    if trimmed.is_empty() {
        return "en-US,en;q=0.9".to_string();
    }
    // Preserve already-formatted HTTP Accept-Language values verbatim (e.g. "en-US,en;q=0.9").
    if trimmed.contains(',') || trimmed.to_ascii_lowercase().contains(";q=") {
        return trimmed.to_string();
    }
    let mut l = trimmed.to_string();
    if let Some(idx) = l.find(['.', '@']) {
        l.truncate(idx);
    }
    l = l.replace('_', "-");
    if l.is_empty() || l.eq_ignore_ascii_case("C") || l.eq_ignore_ascii_case("POSIX") {
        return "en-US,en;q=0.9".to_string();
    }
    if let Some((lang_raw, region_raw)) = l.split_once('-') {
        let lang = lang_raw.to_ascii_lowercase();
        if !region_raw.is_empty() {
            let tag = format!("{lang}-{}", region_raw.to_ascii_uppercase());
            if lang == "en" {
                return format!("{tag},en;q=0.9");
            }
            return format!("{tag},{lang};q=0.9,en-US;q=0.8,en;q=0.7");
        }
    }
    let lang = l.to_ascii_lowercase();
    if lang == "en" {
        "en-US,en;q=0.9".to_string()
    } else {
        format!("{lang},en-US;q=0.8,en;q=0.7")
    }
}

pub fn apply_credential_headers(dst: &mut HeaderMap, headers: &HashMap<String, String>) {
    for (k, raw_v) in headers {
        let v = raw_v.trim();
        if k.is_empty() || v.is_empty() {
            continue;
        }
        let Ok(name) = HeaderName::from_bytes(k.as_bytes()) else {
            continue;
        };
        if k.eq_ignore_ascii_case("anthropic-beta")
            && let Some(existing) = dst.get(&name).and_then(|hv| hv.to_str().ok())
        {
            let existing = existing.trim();
            if !existing.is_empty() {
                let mut merged: Vec<String> = Vec::new();
                for tok in existing.split(',').chain(v.split(',')) {
                    let t = tok.trim();
                    if !t.is_empty() && !merged.iter().any(|m| m == t) {
                        merged.push(t.to_string());
                    }
                }
                if let Ok(hv) = HeaderValue::from_str(&merged.join(",")) {
                    dst.insert(name, hv);
                }
                continue;
            }
        }
        if let Ok(hv) = HeaderValue::from_str(v) {
            dst.insert(name, hv);
        }
    }
}

pub fn rewrite_url_for_credential_base(raw_up_url: &str, raw_base_url: &str) -> String {
    rewrite_url_for_credential_base_with_mode(raw_up_url, raw_base_url, "")
        .unwrap_or_else(|_| raw_up_url.to_string())
}

/// Fail-closed URL rewrite against Central's authoritative credential base_url (S-5).
/// Returns an error if `raw_base_url` is non-empty yet malformed or lacks a host so
/// credentials are NEVER sent to a caller-supplied fallback origin.
pub fn rewrite_url_for_credential_base_strict(
    raw_up_url: &str,
    raw_base_url: &str,
) -> Result<String, UpstreamError> {
    rewrite_url_for_credential_base_with_mode(raw_up_url, raw_base_url, "")
}

/// Fail-closed URL rewrite against Central's authoritative credential base_url with
/// `auth_mode` awareness (SIWC guard: when `auth_mode == "siwc"`, `/v1/responses` is
/// NEVER rewritten to Codex `/backend-api/codex/responses`).
pub fn rewrite_url_for_credential_base_with_mode(
    raw_up_url: &str,
    raw_base_url: &str,
    auth_mode: &str,
) -> Result<String, UpstreamError> {
    let is_siwc = auth_mode.trim().eq_ignore_ascii_case("siwc");
    let raw_base = raw_base_url.trim();
    if raw_base.is_empty() {
        return Ok(raw_up_url.to_string());
    }
    let orig = Url::parse(raw_up_url)
        .map_err(|e| UpstreamError::Http(format!("invalid upstream target url: {e}")))?;
    let base = Url::parse(raw_base)
        .map_err(|e| UpstreamError::Http(format!("invalid credential base_url: {e}")))?;
    let Some(base_host) = base.host_str().filter(|h| !h.is_empty()) else {
        return Err(UpstreamError::Http("credential base_url missing host".into()));
    };
    let mut scheme = if base.scheme().is_empty() {
        orig.scheme().to_string()
    } else {
        base.scheme().to_string()
    };
    match orig.scheme().to_ascii_lowercase().as_str() {
        "wss" => scheme = "wss".into(),
        "ws" => {
            scheme = if base.scheme().eq_ignore_ascii_case("https") {
                "wss".into()
            } else {
                "ws".into()
            };
        }
        _ => {}
    }

    let base_path = base.path().trim_end_matches('/');
    let orig_path = if orig.path().is_empty() {
        "/"
    } else {
        orig.path()
    };

    // SIWC guard: Sign in with ChatGPT accounts target OpenAI API (`/v1/responses`), NEVER
    // Codex `/backend-api/codex/responses`. If a stale Codex base_url is passed under SIWC,
    // fail safely onto authoritative `api.openai.com` preserving `/v1/responses` (never leaking
    // tokens to an untrusted caller host).
    if is_siwc && base_path.starts_with("/backend-api/codex") {
        let siwc_scheme = match orig.scheme().to_ascii_lowercase().as_str() {
            "wss" | "ws" => "wss",
            _ => "https",
        };
        let siwc_path = if orig_path == "/responses" {
            "/v1/responses"
        } else {
            orig_path
        };
        return Ok(match orig.query() {
            Some(q) => format!("{siwc_scheme}://api.openai.com{siwc_path}?{q}"),
            None => format!("{siwc_scheme}://api.openai.com{siwc_path}"),
        });
    }

    let final_path = if !base_path.is_empty() {
        if orig_path == base_path || orig_path.starts_with(&format!("{base_path}/")) {
            orig_path.to_string()
        } else if !is_siwc && base_path.starts_with("/backend-api/codex") {
            let trimmed = orig_path.strip_prefix("/v1").unwrap_or(orig_path);
            let trimmed = if trimmed.is_empty() || !trimmed.starts_with('/') {
                format!("/{}", trimmed.trim_start_matches('/'))
            } else {
                trimmed.to_string()
            };
            format!("{base_path}{trimmed}")
        } else if base_path.ends_with("/v1")
            && (orig_path == "/v1" || orig_path.starts_with("/v1/"))
        {
            format!("{base_path}{}", orig_path.strip_prefix("/v1").unwrap_or(""))
        } else if orig_path.starts_with('/') {
            format!("{base_path}{orig_path}")
        } else {
            format!("{base_path}/{orig_path}")
        }
    } else {
        orig_path.to_string()
    };

    let host_port = match base.port() {
        Some(p) => format!("{base_host}:{p}"),
        None => base_host.to_string(),
    };
    Ok(match orig.query() {
        Some(q) => format!("{scheme}://{host_port}{final_path}?{q}"),
        None => format!("{scheme}://{host_port}{final_path}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locale_url_rewrite_and_boring_cage_isolation() {
        assert_eq!(accept_language_for_locale("en_SG.UTF-8"), "en-SG,en;q=0.9");
        assert_eq!(
            accept_language_for_locale("ja_JP.UTF-8"),
            "ja-JP,ja;q=0.9,en-US;q=0.8,en;q=0.7"
        );
        assert_eq!(
            rewrite_url_for_credential_base(
                "https://api.openai.com/v1/responses?stream=1",
                "https://chatgpt.com/backend-api/codex"
            ),
            "https://chatgpt.com/backend-api/codex/responses?stream=1"
        );
        // S-5: strict rewrite fails closed on malformed base_url and treats x-goog-api-key as secret.
        assert!(
            rewrite_url_for_credential_base_strict(
                "https://api.openai.com/v1/responses",
                "://bad-url"
            )
            .is_err()
        );
        let mut h = HeaderMap::new();
        h.insert("x-goog-api-key", HeaderValue::from_static("AIza-secret"));
        assert!(has_secret_headers(&h));

        // C-9: LandingCageExecutor builds BoringSSL connectors and rejects stale cage_epoch regression.
        let exec = LandingCageExecutor::new(Arc::new(CompatSsrfGuard::new(&[], &[])));
        assert!(exec.connectors_for(23, 3).is_ok());
        assert!(exec.connectors_for(23, 2).is_err());
        assert!(exec.connectors_for(23, 4).is_ok());
        // No-resumption connector builds cleanly for unassociated OAuth signup.
        assert!(exec.connectors_for(0, 0).is_ok());
    }

    #[test]
    fn accept_language_non_mangling_and_accept_encoding_preserved() {
        assert_eq!(
            accept_language_for_locale("en-US,en;q=0.9"),
            "en-US,en;q=0.9"
        );
        assert_eq!(
            accept_language_for_locale("zh-CN,zh;q=0.9,en;q=0.8"),
            "zh-CN,zh;q=0.9,en;q=0.8"
        );
        assert_eq!(accept_language_for_locale("ja;q=0.9"), "ja;q=0.9");
        assert_eq!(accept_language_for_locale("en_SG.UTF-8"), "en-SG,en;q=0.9");
        assert_eq!(
            accept_language_for_locale("ja_JP.UTF-8"),
            "ja-JP,ja;q=0.9,en-US;q=0.8,en;q=0.7"
        );
        assert_eq!(accept_language_for_locale("C"), "en-US,en;q=0.9");
        assert_eq!(accept_language_for_locale(""), "en-US,en;q=0.9");

        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            http::header::ACCEPT_ENCODING,
            HeaderValue::from_static("gzip, deflate, br"),
        );
        hdrs.insert(
            http::header::CONNECTION,
            HeaderValue::from_static("close"),
        );
        // Claude OAuth (Bun/axios) suppresses synthetic Accept-Language while preserving
        // Accept-Encoding and explicit Connection: close.
        let claude_req = build_oauth_hyper_request(
            Method::POST,
            "/v1/oauth/token".parse().unwrap(),
            "platform.claude.com",
            &hdrs,
            Bytes::from_static(b"{}"),
            26,
            "en-US,en;q=0.9",
            TlsProfile::ClaudeOAuthH1NoAlpn,
            &[],
        )
        .unwrap();
        assert!(claude_req.headers().get(http::header::ACCEPT_LANGUAGE).is_none());
        assert_eq!(
            claude_req.headers().get(http::header::ACCEPT_ENCODING).unwrap(),
            "gzip, deflate, br"
        );
        assert_eq!(
            claude_req.headers().get(http::header::CONNECTION).unwrap(),
            "close"
        );

        // Non-Claude OAuth (e.g. OpenAI) still emits non-mangled cage Accept-Language.
        let req = build_oauth_hyper_request(
            Method::POST,
            "/oauth/token".parse().unwrap(),
            "auth.openai.com",
            &hdrs,
            Bytes::from_static(b"{}"),
            26,
            "en-US,en;q=0.9",
            TlsProfile::OpenAiOAuthH1,
            &[],
        )
        .unwrap();
        assert_eq!(
            req.headers().get(http::header::ACCEPT_LANGUAGE).unwrap(),
            "en-US,en;q=0.9"
        );
        assert_eq!(
            req.headers().get(http::header::ACCEPT_ENCODING).unwrap(),
            "gzip, deflate, br"
        );
        assert_eq!(
            req.headers().get(http::header::CONNECTION).unwrap(),
            "close"
        );
    }

    #[test]
    fn siwc_url_guard_never_rewrites_v1_responses_to_codex() {
        // Codex (non-SIWC) continues rewriting /v1/responses -> /backend-api/codex/responses.
        assert_eq!(
            rewrite_url_for_credential_base_with_mode(
                "https://api.openai.com/v1/responses",
                "https://chatgpt.com/backend-api/codex",
                "",
            )
            .unwrap(),
            "https://chatgpt.com/backend-api/codex/responses"
        );

        // SIWC keeps /v1/responses on api.openai.com for api.openai.com base_url (with or without /v1).
        assert_eq!(
            rewrite_url_for_credential_base_with_mode(
                "https://api.openai.com/v1/responses",
                "https://api.openai.com",
                "siwc",
            )
            .unwrap(),
            "https://api.openai.com/v1/responses"
        );
        assert_eq!(
            rewrite_url_for_credential_base_with_mode(
                "https://api.openai.com/v1/responses?foo=1",
                "https://api.openai.com/v1",
                "SIWC",
            )
            .unwrap(),
            "https://api.openai.com/v1/responses?foo=1"
        );

        // SIWC guard: even if a stale Codex base_url is supplied, NEVER rewrite to /backend-api/codex!
        assert_eq!(
            rewrite_url_for_credential_base_with_mode(
                "https://api.openai.com/v1/responses",
                "https://chatgpt.com/backend-api/codex",
                "siwc",
            )
            .unwrap(),
            "https://api.openai.com/v1/responses"
        );
        assert_eq!(
            rewrite_url_for_credential_base_with_mode(
                "wss://api.openai.com/v1/responses",
                "https://chatgpt.com/backend-api/codex",
                "siwc",
            )
            .unwrap(),
            "wss://api.openai.com/v1/responses"
        );
        // S-5 defense: untrusted caller host with stale Codex base_url still routes strictly to api.openai.com.
        assert_eq!(
            rewrite_url_for_credential_base_with_mode(
                "https://evil.example/v1/responses",
                "https://chatgpt.com/backend-api/codex",
                "siwc",
            )
            .unwrap(),
            "https://api.openai.com/v1/responses"
        );
    }

    #[tokio::test]
    async fn ordered_h1_request_io_emits_exact_wire_bytes_including_fragmented_writes() {
        use tokio::io::AsyncReadExt;

        let order: Vec<String> = vec![
            "Host",
            "Accept",
            "Content-Type",
            "User-Agent",
            "Accept-Language",
            "Content-Length",
            "Accept-Encoding",
            "Connection",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        let raw_in = concat!(
            "POST /v1/oauth/token HTTP/1.1\r\n",
            "x-extra-tail: keep-me\r\n",
            "connection: close\r\n",
            "accept-encoding: gzip, deflate, br\r\n",
            "content-length: 13\r\n",
            "user-agent: axios/1.15.2\r\n",
            "content-type: application/json\r\n",
            "accept-language: en-US,en;q=0.9\r\n",
            "accept: application/json\r\n",
            "host: platform.claude.com\r\n",
            "\r\n",
            "{\"ok\":\"body\"}"
        );
        let expected_out = concat!(
            "POST /v1/oauth/token HTTP/1.1\r\n",
            "Host: platform.claude.com\r\n",
            "Accept: application/json\r\n",
            "Content-Type: application/json\r\n",
            "User-Agent: axios/1.15.2\r\n",
            "Accept-Language: en-US,en;q=0.9\r\n",
            "Content-Length: 13\r\n",
            "Accept-Encoding: gzip, deflate, br\r\n",
            "Connection: close\r\n",
            "x-extra-tail: keep-me\r\n",
            "\r\n",
            "{\"ok\":\"body\"}"
        );

        // 1) 1-byte fragmented writes across every byte (including \r\n\r\n boundary and body)
        let (client, mut server) = tokio::io::duplex(4096);
        let mut ordered = OrderedH1RequestIo::new(client, &order);
        for b in raw_in.as_bytes() {
            ordered.write_all(&[*b]).await.unwrap();
        }
        ordered.flush().await.unwrap();
        ordered.shutdown().await.unwrap();
        let mut got = Vec::new();
        server.read_to_end(&mut got).await.unwrap();
        assert_eq!(String::from_utf8(got).unwrap(), expected_out);

        // 2) Single combined head+body write
        let (client2, mut server2) = tokio::io::duplex(4096);
        let mut ordered2 = OrderedH1RequestIo::new(client2, &order);
        ordered2.write_all(raw_in.as_bytes()).await.unwrap();
        ordered2.flush().await.unwrap();
        ordered2.shutdown().await.unwrap();
        let mut got2 = Vec::new();
        server2.read_to_end(&mut got2).await.unwrap();
        assert_eq!(String::from_utf8(got2).unwrap(), expected_out);

        // 3) Split right inside \r\n\r + \nBODY
        let split_at = raw_in.find("\r\n\r\n").unwrap() + 3;
        let (client3, mut server3) = tokio::io::duplex(4096);
        let mut ordered3 = OrderedH1RequestIo::new(client3, &order);
        ordered3.write_all(&raw_in.as_bytes()[..split_at]).await.unwrap();
        ordered3.write_all(&raw_in.as_bytes()[split_at..]).await.unwrap();
        ordered3.flush().await.unwrap();
        ordered3.shutdown().await.unwrap();
        let mut got3 = Vec::new();
        server3.read_to_end(&mut got3).await.unwrap();
        assert_eq!(String::from_utf8(got3).unwrap(), expected_out);

        // 4) Framing rejections: TE+CL smuggling, duplicate CL, obs-fold, oversized head
        for bad_head in [
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n",
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\n",
            "POST / HTTP/1.1\r\nHost: a\r\n folded: bad\r\n\r\n",
        ] {
            let (c, _s) = tokio::io::duplex(1024);
            let mut o = OrderedH1RequestIo::new(c, &order);
            assert!(
                o.write_all(bad_head.as_bytes()).await.is_err(),
                "must reject malformed/ambiguous head: {bad_head:?}"
            );
        }

        let (c_big, _s_big) = tokio::io::duplex(1024);
        let mut o_big = OrderedH1RequestIo::new(c_big, &order).with_max_head_bytes(32);
        assert!(
            o_big
                .write_all(b"GET /very-long-path-exceeding-32-bytes HTTP/1.1\r\nHost: a\r\n\r\n")
                .await
                .is_err()
        );
    }

    /// Parses TLS ClientHello extensions from a raw TLS record (RFC 5246 / RFC 8446).
    /// Returns `(alpn_protocols, has_session_ticket_ext, supported_groups)`.
    fn parse_tls_client_hello_extensions(record: &[u8]) -> (Option<Vec<String>>, bool, Vec<u16>) {
        assert!(record.len() >= 9 && record[0] == 0x16, "expected TLS handshake record");
        let hs = &record[5..];
        assert_eq!(hs[0], 0x01, "expected ClientHello");
        let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
        let body = &hs[4..4 + hs_len];
        let mut p = 2 + 32; // version + random
        let sid_len = body[p] as usize;
        p += 1 + sid_len;
        let cs_len = u16::from_be_bytes([body[p], body[p + 1]]) as usize;
        p += 2 + cs_len;
        let comp_len = body[p] as usize;
        p += 1 + comp_len;
        let ext_total = u16::from_be_bytes([body[p], body[p + 1]]) as usize;
        p += 2;
        let ext_end = p + ext_total;

        let mut alpn = None;
        let mut has_ticket = false;
        let mut groups = Vec::new();
        while p + 4 <= ext_end {
            let ext_type = u16::from_be_bytes([body[p], body[p + 1]]);
            let ext_len = u16::from_be_bytes([body[p + 2], body[p + 3]]) as usize;
            p += 4;
            let data = &body[p..p + ext_len];
            p += ext_len;
            match ext_type {
                0x0010 => {
                    // ALPN extension
                    let mut list = Vec::new();
                    let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
                    let mut q = 2;
                    while q < 2 + list_len {
                        let plen = data[q] as usize;
                        q += 1;
                        list.push(String::from_utf8_lossy(&data[q..q + plen]).into_owned());
                        q += plen;
                    }
                    alpn = Some(list);
                }
                0x0023 => has_ticket = true,
                0x000a => {
                    let glist_len = u16::from_be_bytes([data[0], data[1]]) as usize;
                    let mut q = 2;
                    while q + 2 <= 2 + glist_len {
                        groups.push(u16::from_be_bytes([data[q], data[q + 1]]));
                        q += 2;
                    }
                }
                _ => {}
            }
        }
        (alpn, has_ticket, groups)
    }

    async fn capture_client_hello_for_profile(
        profile: TlsProfile,
    ) -> (Option<Vec<String>>, bool, Vec<u16>) {
        use tokio::io::AsyncReadExt;
        use tokio::net::{TcpListener, TcpStream};

        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = ln.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            buf.truncate(n);
            buf
        });
        let connector = build_boring_connector_for_profile(profile, 0).unwrap();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let target = OwnedTarget {
            host: "platform.claude.com".into(),
            port: 443,
        };
        let _ = connector.connect(&target, tcp).await;
        let raw = srv.await.unwrap();
        parse_tls_client_hello_extensions(&raw)
    }

    #[tokio::test]
    async fn tls_profile_client_hello_no_alpn_no_ticket_and_pq_vs_classic() {
        const GROUP_X25519_MLKEM768: u16 = 0x11ec;
        const GROUP_X25519: u16 = 0x001d;

        let (alpn_claude, ticket_claude, groups_claude) =
            capture_client_hello_for_profile(TlsProfile::ClaudeOAuthH1NoAlpn).await;
        assert!(alpn_claude.is_none(), "ClaudeOAuthH1NoAlpn MUST omit ALPN");
        assert!(!ticket_claude, "ClaudeOAuthH1NoAlpn MUST disable session_ticket");
        assert!(groups_claude.contains(&GROUP_X25519));
        assert!(
            groups_claude.contains(&GROUP_X25519_MLKEM768),
            "ClaudeOAuthH1NoAlpn should offer PQ X25519MLKEM768 group: {groups_claude:x?}"
        );

        let (alpn_classic, ticket_classic, groups_classic) =
            capture_client_hello_for_profile(TlsProfile::ClaudeOAuthH1NoAlpnClassic).await;
        assert!(alpn_classic.is_none(), "ClaudeOAuthH1NoAlpnClassic MUST omit ALPN");
        assert!(!ticket_classic, "ClaudeOAuthH1NoAlpnClassic MUST disable session_ticket");
        assert!(groups_classic.contains(&GROUP_X25519));
        assert!(
            !groups_classic.contains(&GROUP_X25519_MLKEM768),
            "ClaudeOAuthH1NoAlpnClassic MUST NOT offer PQ group"
        );

        let (alpn_oai, ticket_oai, _) =
            capture_client_hello_for_profile(TlsProfile::OpenAiOAuthH1).await;
        assert_eq!(
            alpn_oai,
            Some(vec!["http/1.1".to_string()]),
            "OpenAiOAuthH1 MUST offer http/1.1 ALPN only"
        );
        assert!(!ticket_oai, "OpenAiOAuthH1 MUST disable session_ticket");

        let (alpn_agy, ticket_agy, _) =
            capture_client_hello_for_profile(TlsProfile::AntigravityOAuthH1).await;
        assert!(alpn_agy.is_none(), "AntigravityOAuthH1 MUST omit ALPN");
        assert!(!ticket_agy, "AntigravityOAuthH1 MUST disable session_ticket");

        let (alpn_h2, _, _) =
            capture_client_hello_for_profile(TlsProfile::DefaultH2Pq).await;
        assert_eq!(
            alpn_h2,
            Some(vec!["h2".to_string(), "http/1.1".to_string()])
        );
    }

    fn generate_self_signed_loopback_cert() -> (boring::pkey::PKey<boring::pkey::Private>, X509, Vec<u8>) {
        use boring::asn1::Asn1Time;
        use boring::bn::BigNum;
        use boring::ec::{EcGroup, EcKey};
        use boring::hash::MessageDigest;
        use boring::nid::Nid;
        use boring::pkey::PKey;
        use boring::x509::X509NameBuilder;
        use boring::x509::extension::{BasicConstraints, SubjectAlternativeName};

        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let ec = EcKey::generate(&group).unwrap();
        let pkey = PKey::from_ec_key(ec).unwrap();

        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "127.0.0.1").unwrap();
        let name = name.build();

        let mut b = X509::builder().unwrap();
        b.set_version(2).unwrap();
        let serial = BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap();
        b.set_serial_number(&serial).unwrap();
        b.set_subject_name(&name).unwrap();
        b.set_issuer_name(&name).unwrap();
        b.set_pubkey(&pkey).unwrap();
        b.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
        b.set_not_after(&Asn1Time::days_from_now(1).unwrap()).unwrap();
        b.append_extension(&BasicConstraints::new().ca().build().unwrap())
            .unwrap();
        let san = SubjectAlternativeName::new()
            .ip("127.0.0.1")
            .dns("localhost")
            .build(&b.x509v3_context(None, None))
            .unwrap();
        b.append_extension(&san).unwrap();
        b.sign(&pkey, MessageDigest::sha256()).unwrap();
        let cert = b.build();
        let der = cert.to_der().unwrap();
        (pkey, cert, der)
    }

    #[tokio::test]
    async fn claude_oauth_h1_no_alpn_falls_back_from_pq_to_classic_before_http_send() {
        use std::sync::atomic::AtomicUsize;
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpListener;

        let (pkey, cert, cert_der) = generate_self_signed_loopback_cert();
        let mut acc_b = boring::ssl::SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        acc_b.set_private_key(&pkey).unwrap();
        acc_b.set_certificate(&cert).unwrap();
        acc_b.set_curves_list(BORING_CURVES_CLASSIC).unwrap();
        let acceptor = Arc::new(acc_b.build());

        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let conn_count = Arc::new(AtomicUsize::new(0));
        let http_count = Arc::new(AtomicUsize::new(0));
        let captured_wire = Arc::new(Mutex::new(String::new()));

        let cc = Arc::clone(&conn_count);
        let hc = Arc::clone(&http_count);
        let cw = Arc::clone(&captured_wire);
        let acc = Arc::clone(&acceptor);
        let srv = tokio::spawn(async move {
            // Connection 1: PQ ClientHello arrives -> reject with TLS handshake_failure alert!
            let (mut s1, _) = ln.accept().await.unwrap();
            cc.fetch_add(1, Ordering::SeqCst);
            let mut ch1 = vec![0u8; 4096];
            let n1 = s1.read(&mut ch1).await.unwrap();
            let (alpn1, ticket1, groups1) = parse_tls_client_hello_extensions(&ch1[..n1]);
            assert!(alpn1.is_none());
            assert!(!ticket1);
            assert!(groups1.contains(&0x11ec), "first attempt must offer PQ group");
            // TLS fatal handshake_failure alert (level=2, desc=40)
            let _ = s1.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]).await;
            drop(s1);

            // Connection 2: Classic fallback ClientHello arrives -> peek raw bytes, verify no PQ & no ALPN, then complete TLS!
            let (s2, _) = ln.accept().await.unwrap();
            cc.fetch_add(1, Ordering::SeqCst);
            let mut peek_buf = vec![0u8; 4096];
            let mut peeked = 0;
            while peeked < 9 {
                peeked = s2.peek(&mut peek_buf).await.unwrap();
            }
            let (alpn2, ticket2, groups2) = parse_tls_client_hello_extensions(&peek_buf[..peeked]);
            assert!(alpn2.is_none(), "classic fallback must still omit ALPN");
            assert!(!ticket2, "classic fallback must still disable session_ticket");
            assert!(!groups2.contains(&0x11ec), "classic fallback MUST NOT offer PQ group");

            let mut tls_s2 = tokio_boring::accept(&acc, s2).await.unwrap();
            assert!(tls_s2.ssl().selected_alpn_protocol().is_none());
            let mut req_buf = vec![0u8; 4096];
            let rn = tls_s2.read(&mut req_buf).await.unwrap();
            hc.fetch_add(1, Ordering::SeqCst);
            *cw.lock().unwrap() = String::from_utf8_lossy(&req_buf[..rn]).into_owned();
            let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nRetry-After: 7\r\nContent-Length: 17\r\nConnection: close\r\n\r\n{\"fallback\":true}";
            tls_s2.write_all(resp.as_bytes()).await.unwrap();
            tls_s2.flush().await.unwrap();
        });

        let guard = Arc::new(CompatSsrfGuard::new(&[], &[addr.to_string()]));
        let exec = LandingCageExecutor::new(guard);
        let mut hdrs = HeaderMap::new();
        hdrs.insert(http::header::ACCEPT, HeaderValue::from_static("application/json"));
        hdrs.insert(http::header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
        hdrs.insert(http::header::USER_AGENT, HeaderValue::from_static("axios/1.15.2"));
        hdrs.insert(http::header::ACCEPT_ENCODING, HeaderValue::from_static("gzip, deflate"));
        hdrs.insert(http::header::CONNECTION, HeaderValue::from_static("close"));
        let order: Vec<String> = vec![
            "Accept",
            "Content-Type",
            "User-Agent",
            "Content-Length",
            "Accept-Encoding",
            "Host",
            "Connection",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        let res = exec
            .do_oauth_http_inner(
                Method::POST,
                &format!("https://{addr}/v1/oauth/token"),
                hdrs,
                Bytes::from_static(b"{\"grant_type\":\"refresh_token\"}"),
                26,
                1,
                "en-US,en;q=0.9",
                false,
                TlsProfile::ClaudeOAuthH1NoAlpn,
                &order,
                Duration::from_secs(10),
                &[cert_der.as_slice()],
            )
            .await
            .expect("classic TLS fallback must succeed");

        srv.await.unwrap();
        assert_eq!(res.status, 200);
        assert_eq!(res.body, b"{\"fallback\":true}");
        assert_eq!(res.headers.get("retry-after").unwrap(), &vec!["7".to_string()]);
        assert_eq!(conn_count.load(Ordering::SeqCst), 2);
        assert_eq!(http_count.load(Ordering::SeqCst), 1);

        let wire = captured_wire.lock().unwrap().clone();
        let head = wire.split("\r\n\r\n").next().unwrap();
        let names: Vec<&str> = head
            .lines()
            .skip(1)
            .map(|l| l.split(':').next().unwrap())
            .collect();
        assert_eq!(
            names,
            vec![
                "Accept",
                "Content-Type",
                "User-Agent",
                "Content-Length",
                "Accept-Encoding",
                "Host",
                "Connection",
            ]
        );
        assert!(!head.to_ascii_lowercase().contains("accept-language:"));
    }

    #[tokio::test]
    async fn oauth_http_zero_double_post_presend_vs_postsend_and_timeout_drops_conn() {
        use std::sync::atomic::AtomicUsize;
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpListener;

        // 1) PreSend: SSRF block
        let exec_ssrf = LandingCageExecutor::new(Arc::new(CompatSsrfGuard::new(&[], &[])));
        let err = exec_ssrf
            .do_oauth_http(
                Method::POST,
                "https://169.254.169.254/latest/meta-data",
                HeaderMap::new(),
                Bytes::new(),
                0,
                0,
                "",
                false,
                TlsProfile::OpenAiOAuthH1,
                &[],
            )
            .await
            .unwrap_err();
        assert_eq!(err.phase(), "pre_send");

        // 2) PreSend: stale cage_epoch
        assert!(exec_ssrf.enforce_cage_epoch(77, 5).is_ok());
        let ln_unused = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let unused_addr = ln_unused.local_addr().unwrap();
        drop(ln_unused);
        let exec_epoch = LandingCageExecutor::new(Arc::new(CompatSsrfGuard::new(
            &[],
            &[unused_addr.to_string()],
        )));
        assert!(exec_epoch.enforce_cage_epoch(77, 5).is_ok());
        let err_epoch = exec_epoch
            .do_oauth_http(
                Method::POST,
                &format!("http://{unused_addr}/token"),
                HeaderMap::new(),
                Bytes::new(),
                77,
                4,
                "",
                false,
                TlsProfile::OpenAiOAuthH1,
                &[],
            )
            .await
            .unwrap_err();
        assert_eq!(err_epoch.phase(), "pre_send");

        // 3) PreSend: connection refused (nothing ever sent)
        let err_refused = exec_epoch
            .do_oauth_http(
                Method::POST,
                &format!("http://{unused_addr}/token"),
                HeaderMap::new(),
                Bytes::new(),
                0,
                0,
                "",
                false,
                TlsProfile::OpenAiOAuthH1,
                &[],
            )
            .await
            .unwrap_err();
        assert_eq!(err_refused.phase(), "pre_send");

        // 4) PostSend + Zero Double-POST: server reads POST then abruptly closes without response
        let drop_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let drop_addr = drop_ln.local_addr().unwrap();
        let post_hits = Arc::new(AtomicUsize::new(0));
        let post_hits_c = Arc::clone(&post_hits);
        tokio::spawn(async move {
            while let Ok((mut s, _)) = drop_ln.accept().await {
                let mut buf = vec![0u8; 4096];
                let _ = s.read(&mut buf).await;
                post_hits_c.fetch_add(1, Ordering::SeqCst);
                drop(s);
            }
        });
        let exec_drop = LandingCageExecutor::new(Arc::new(CompatSsrfGuard::new(
            &[],
            &[drop_addr.to_string()],
        )));
        let err_drop = exec_drop
            .do_oauth_http(
                Method::POST,
                &format!("http://{drop_addr}/v1/oauth/token"),
                HeaderMap::new(),
                Bytes::from_static(b"{\"code\":\"one-time\"}"),
                26,
                1,
                "en-US,en;q=0.9",
                false,
                TlsProfile::OpenAiOAuthH1,
                &[],
            )
            .await
            .unwrap_err();
        assert_eq!(err_drop.phase(), "post_send");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            post_hits.load(Ordering::SeqCst),
            1,
            "OAuth POST MUST NEVER be retried after submission starts"
        );

        // 5) PostSend + Timeout immediately drops owned Hyper H1 conn (server observes EOF promptly)
        let hang_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hang_addr = hang_ln.local_addr().unwrap();
        let (eof_tx, eof_rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let (mut s, _) = hang_ln.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = s.read(&mut buf).await;
            // Wait for client to close socket upon timeout drop of Hyper H1 `conn`!
            loop {
                match s.read(&mut buf).await {
                    Ok(0) | Err(_) => {
                        let _ = eof_tx.send(());
                        break;
                    }
                    Ok(_) => {}
                }
            }
        });
        let exec_hang = LandingCageExecutor::new(Arc::new(CompatSsrfGuard::new(
            &[],
            &[hang_addr.to_string()],
        )));
        let err_to = exec_hang
            .do_oauth_http_inner(
                Method::POST,
                &format!("http://{hang_addr}/v1/oauth/token"),
                HeaderMap::new(),
                Bytes::from_static(b"{}"),
                0,
                0,
                "",
                false,
                TlsProfile::OpenAiOAuthH1,
                &[],
                Duration::from_millis(120),
                &[],
            )
            .await
            .unwrap_err();
        assert_eq!(err_to.phase(), "post_send");
        tokio::time::timeout(Duration::from_secs(2), eof_rx)
            .await
            .expect("owned Hyper H1 conn MUST drop and close socket immediately on timeout")
            .unwrap();

        // 6) PostSend: >4 MiB response body cap
        let big_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let big_addr = big_ln.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = big_ln.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = s.read(&mut buf).await;
            let len = MAX_OAUTH_RESPONSE_BYTES + 1024;
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
            );
            let _ = s.write_all(head.as_bytes()).await;
            let chunk = vec![b'x'; 65536];
            let mut rem = len;
            while rem > 0 {
                let n = rem.min(chunk.len());
                if s.write_all(&chunk[..n]).await.is_err() {
                    break;
                }
                rem -= n;
            }
        });
        let exec_big = LandingCageExecutor::new(Arc::new(CompatSsrfGuard::new(
            &[],
            &[big_addr.to_string()],
        )));
        let err_big = exec_big
            .do_oauth_http(
                Method::GET,
                &format!("http://{big_addr}/big"),
                HeaderMap::new(),
                Bytes::new(),
                0,
                0,
                "",
                false,
                TlsProfile::OpenAiOAuthH1,
                &[],
            )
            .await
            .unwrap_err();
        assert_eq!(err_big.phase(), "post_send");
    }

    #[tokio::test]
    async fn claude_oauth_h1_synthesizes_connection_close_in_exact_ordered_slot_when_omitted() {
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpListener;

        // 1) Unit checks on `build_oauth_hyper_request` when Central stripped `Connection`.
        let empty_hdrs = HeaderMap::new();
        for profile in [
            TlsProfile::ClaudeOAuthH1NoAlpn,
            TlsProfile::ClaudeOAuthH1NoAlpnClassic,
        ] {
            let req = build_oauth_hyper_request(
                Method::POST,
                "/v1/oauth/token".parse().unwrap(),
                "platform.claude.com",
                &empty_hdrs,
                Bytes::from_static(b"{}"),
                26,
                "en-US,en;q=0.9",
                profile,
                &[],
            )
            .unwrap();
            assert_eq!(
                req.headers().get(http::header::CONNECTION).unwrap(),
                "close",
                "{profile:?} must synthesize Connection: close when absent"
            );
        }

        // OpenAiOAuthH1 with `Connection` in header_order synthesizes `Connection: close`;
        // without `Connection` in header_order it does not.
        let order_with_conn = vec!["Host".to_string(), "connection".to_string()];
        let req_oai_ordered = build_oauth_hyper_request(
            Method::POST,
            "/oauth/token".parse().unwrap(),
            "auth.openai.com",
            &empty_hdrs,
            Bytes::from_static(b"{}"),
            12,
            "en-US,en;q=0.9",
            TlsProfile::OpenAiOAuthH1,
            &order_with_conn,
        )
        .unwrap();
        assert_eq!(
            req_oai_ordered.headers().get(http::header::CONNECTION).unwrap(),
            "close"
        );

        let req_oai_plain = build_oauth_hyper_request(
            Method::POST,
            "/oauth/token".parse().unwrap(),
            "auth.openai.com",
            &empty_hdrs,
            Bytes::from_static(b"{}"),
            12,
            "en-US,en;q=0.9",
            TlsProfile::OpenAiOAuthH1,
            &["Host".to_string(), "Accept".to_string()],
        )
        .unwrap();
        assert!(req_oai_plain.headers().get(http::header::CONNECTION).is_none());

        // Explicit `Connection: keep-alive` is preserved without adding a duplicate `close`.
        let mut ka_hdrs = HeaderMap::new();
        ka_hdrs.insert(http::header::CONNECTION, HeaderValue::from_static("keep-alive"));
        let req_ka = build_oauth_hyper_request(
            Method::POST,
            "/v1/oauth/token".parse().unwrap(),
            "platform.claude.com",
            &ka_hdrs,
            Bytes::from_static(b"{}"),
            26,
            "en-US,en;q=0.9",
            TlsProfile::ClaudeOAuthH1NoAlpn,
            &order_with_conn,
        )
        .unwrap();
        let conn_vals: Vec<&str> = req_ka
            .headers()
            .get_all(http::header::CONNECTION)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(conn_vals, vec!["keep-alive"]);

        // Disallowed `Connection: upgrade` is stripped and replaced by synthesized `close`.
        let mut bad_conn_hdrs = HeaderMap::new();
        bad_conn_hdrs.insert(http::header::CONNECTION, HeaderValue::from_static("upgrade"));
        let req_bad_conn = build_oauth_hyper_request(
            Method::POST,
            "/v1/oauth/token".parse().unwrap(),
            "platform.claude.com",
            &bad_conn_hdrs,
            Bytes::from_static(b"{}"),
            26,
            "en-US,en;q=0.9",
            TlsProfile::ClaudeOAuthH1NoAlpn,
            &order_with_conn,
        )
        .unwrap();
        assert_eq!(
            req_bad_conn.headers().get(http::header::CONNECTION).unwrap(),
            "close"
        );

        // 2) Full wire serialization check via `do_oauth_http_inner` + `OrderedH1RequestIo`
        // WITHOUT any caller-supplied `Connection` header (exact Central-enqueued OAuth task!).
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let captured_wire = Arc::new(Mutex::new(String::new()));
        let cw = Arc::clone(&captured_wire);
        let srv = tokio::spawn(async move {
            let (mut s, _) = ln.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = s.read(&mut buf).await.unwrap();
            *cw.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).into_owned();
            let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}";
            s.write_all(resp.as_bytes()).await.unwrap();
            s.flush().await.unwrap();
        });

        let guard = Arc::new(CompatSsrfGuard::new(&[], &[addr.to_string()]));
        let exec = LandingCageExecutor::new(guard);
        let mut hdrs = HeaderMap::new();
        hdrs.insert(http::header::ACCEPT, HeaderValue::from_static("application/json, text/plain, */*"));
        hdrs.insert(http::header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
        hdrs.insert(http::header::USER_AGENT, HeaderValue::from_static("axios/1.15.2"));
        hdrs.insert(http::header::ACCEPT_ENCODING, HeaderValue::from_static("gzip, compress, deflate, br"));
        // Deliberately NO `Connection` header in `hdrs`, and non-empty `locale`
        // to prove ClaudeOAuthH1NoAlpn NEVER synthesizes `Accept-Language`.
        let order: Vec<String> = vec![
            "Accept",
            "Content-Type",
            "User-Agent",
            "Content-Length",
            "Accept-Encoding",
            "Host",
            "Connection",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        let res = exec
            .do_oauth_http_inner(
                Method::POST,
                &format!("http://{addr}/v1/oauth/token"),
                hdrs,
                Bytes::from_static(b"{\"grant_type\":\"refresh_token\"}"),
                26,
                1,
                "en-US,en;q=0.9",
                false,
                TlsProfile::ClaudeOAuthH1NoAlpn,
                &order,
                Duration::from_secs(5),
                &[],
            )
            .await
            .expect("ordered Claude H1 OAuth request must succeed");
        srv.await.unwrap();
        assert_eq!(res.status, 200);

        let wire = captured_wire.lock().unwrap().clone();
        let head = wire.split("\r\n\r\n").next().unwrap();
        let lines: Vec<&str> = head.lines().skip(1).collect();
        let names: Vec<&str> = lines
            .iter()
            .map(|l| l.split(':').next().unwrap())
            .collect();
        assert_eq!(
            names,
            vec![
                "Accept",
                "Content-Type",
                "User-Agent",
                "Content-Length",
                "Accept-Encoding",
                "Host",
                "Connection",
            ]
        );
        assert_eq!(*lines.last().unwrap(), "Connection: close");

        // OpenAI OAuth profile still synthesizes cage Accept-Language when locale is present.
        let req_openai = build_oauth_hyper_request(
            Method::POST,
            "/oauth/token".parse().unwrap(),
            "auth.openai.com",
            &HeaderMap::new(),
            Bytes::from_static(b"{}"),
            26,
            "en-US,en;q=0.9",
            TlsProfile::OpenAiOAuthH1,
            &[],
        )
        .unwrap();
        assert_eq!(
            req_openai
                .headers()
                .get(http::header::ACCEPT_LANGUAGE)
                .unwrap(),
            "en-US,en;q=0.9"
        );
    }

    #[test]
    fn oauth_timeout_clamping_and_inference_tls_profile_parsing() {
        assert_eq!(resolve_oauth_timeout(0), Duration::from_millis(30_000));
        assert_eq!(resolve_oauth_timeout(1), Duration::from_millis(1_000));
        assert_eq!(resolve_oauth_timeout(999), Duration::from_millis(1_000));
        assert_eq!(resolve_oauth_timeout(1_000), Duration::from_millis(1_000));
        assert_eq!(resolve_oauth_timeout(45_000), Duration::from_millis(45_000));
        assert_eq!(resolve_oauth_timeout(120_000), Duration::from_millis(120_000));
        assert_eq!(resolve_oauth_timeout(999_999), Duration::from_millis(120_000));

        assert_eq!(TlsProfile::for_oauth(""), TlsProfile::OpenAiOAuthH1);
        assert_eq!(TlsProfile::for_oauth("unknown"), TlsProfile::OpenAiOAuthH1);
        assert_eq!(
            TlsProfile::for_oauth("claude_oauth_h1_no_alpn"),
            TlsProfile::ClaudeOAuthH1NoAlpn
        );
        assert_eq!(
            TlsProfile::for_oauth("claude_oauth_h1_no_alpn_classic"),
            TlsProfile::ClaudeOAuthH1NoAlpnClassic
        );
        assert_eq!(
            TlsProfile::for_oauth("openai_oauth_h1"),
            TlsProfile::OpenAiOAuthH1
        );
        assert_eq!(
            TlsProfile::for_oauth("antigravity_oauth_h1"),
            TlsProfile::AntigravityOAuthH1
        );
        assert_eq!(
            TlsProfile::for_oauth("default_h2_pq"),
            TlsProfile::DefaultH2Pq
        );
        assert_eq!(TlsProfile::for_oauth("classic_h2"), TlsProfile::ClassicH2);
    }

    #[tokio::test]
    async fn do_oauth_http_executes_default_h2_pq_over_h2_when_negotiated() {
        use tokio::net::TcpListener;

        let (pkey, cert, cert_der) = generate_self_signed_loopback_cert();
        let mut acc_b =
            boring::ssl::SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        acc_b.set_private_key(&pkey).unwrap();
        acc_b.set_certificate(&cert).unwrap();
        acc_b.set_alpn_select_callback(|_, client_protos| {
            boring::ssl::select_next_proto(b"\x02h2\x08http/1.1", client_protos)
                .ok_or(boring::ssl::AlpnError::NOACK)
        });
        let acceptor = Arc::new(acc_b.build());

        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let acc = Arc::clone(&acceptor);
        let srv = tokio::spawn(async move {
            let (sock, _) = ln.accept().await.unwrap();
            let tls = tokio_boring::accept(&acc, sock).await.unwrap();
            assert_eq!(
                tls.ssl().selected_alpn_protocol(),
                Some(b"h2".as_slice()),
                "default_h2_pq must offer and negotiate h2 ALPN"
            );
            let h2_srv = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
            let svc = hyper::service::service_fn(|req: Request<Incoming>| async move {
                assert_eq!(req.version(), http::Version::HTTP_2);
                Ok::<_, std::convert::Infallible>(
                    Response::builder()
                        .status(200)
                        .header("x-proto", "h2")
                        .body(Full::new(Bytes::from_static(b"{\"h2\":true}")))
                        .unwrap(),
                )
            });
            let _ = h2_srv.serve_connection(TokioIo::new(tls), svc).await;
        });

        let guard = Arc::new(CompatSsrfGuard::new(&[], &[addr.to_string()]));
        let exec = LandingCageExecutor::new(guard);
        let res = exec
            .do_oauth_http_inner(
                Method::POST,
                &format!("https://{addr}/v1/messages"),
                HeaderMap::new(),
                Bytes::from_static(b"{}"),
                0,
                0,
                "",
                false,
                TlsProfile::for_oauth("default_h2_pq"),
                &[],
                Duration::from_secs(5),
                &[cert_der.as_slice()],
            )
            .await
            .expect("default_h2_pq probe over H2 must succeed");
        srv.await.unwrap();
        assert_eq!(res.status, 200);
        assert_eq!(res.body, b"{\"h2\":true}");
        assert_eq!(res.headers.get("x-proto").unwrap(), &vec!["h2".to_string()]);
    }

    #[tokio::test]
    async fn pooled_h2_refuses_retry_for_non_idempotent_post_but_allows_idempotent_get() {
        use std::sync::atomic::AtomicUsize;
        use tokio::net::{TcpListener, TcpStream};

        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let accept_hits = Arc::new(AtomicUsize::new(0));
        let post_hits = Arc::new(AtomicUsize::new(0));
        let ah = Arc::clone(&accept_hits);
        let ph = Arc::clone(&post_hits);

        tokio::spawn(async move {
            while let Ok((sock, _)) = ln.accept().await {
                let hit = ah.fetch_add(1, Ordering::SeqCst);
                let ph = Arc::clone(&ph);
                tokio::spawn(async move {
                    if hit == 0 || hit == 1 {
                        // Serve H2C over loopback, receive the request, then abruptly drop TCP
                        // (ambiguous mid-flight error after upstream receipt!).
                        let (drop_tx, drop_rx) = tokio::sync::oneshot::channel::<()>();
                        let drop_tx = Arc::new(Mutex::new(Some(drop_tx)));
                        let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
                            let ph = Arc::clone(&ph);
                            let drop_tx = Arc::clone(&drop_tx);
                            async move {
                                if req.method() == Method::POST {
                                    ph.fetch_add(1, Ordering::SeqCst);
                                }
                                if let Some(tx) = drop_tx.lock().unwrap().take() {
                                    let _ = tx.send(());
                                }
                                // Keep handler pending until connection is forcefully aborted.
                                futures_util::future::pending::<()>().await;
                                Ok::<_, std::convert::Infallible>(Response::new(Full::new(
                                    Bytes::new(),
                                )))
                            }
                        });
                        let h2_srv =
                            hyper::server::conn::http2::Builder::new(TokioExecutor::new());
                        tokio::select! {
                            _ = h2_srv.serve_connection(TokioIo::new(sock), svc) => {}
                            _ = drop_rx => {}
                        }
                    } else {
                        // Subsequent redial attempt (e.g. GET falling through to TLS redial).
                        drop(sock);
                    }
                });
            }
        });

        let guard = Arc::new(CompatSsrfGuard::new(&[], &[addr.to_string()]));
        let exec = LandingCageExecutor::new(guard);
        let lease = SessionLeaseClaims {
            lease_id: "l-h2".into(),
            jti: "j-h2".into(),
            user_id: 1,
            api_key_id: 1,
            work_session_id: 1,
            platform: "anthropic".into(),
            account_id: 42,
            cage_id: 1,
            cage_epoch: 1,
            grant_id: 0,
            ingress_node_id: 1,
            landing_node_id: 1,
            service_tag: String::new(),
            route_chain: vec![],
            cohort_timezone: String::new(),
            cohort_country_code: String::new(),
            cohort_locale: String::new(),
            rev_seq: 1,
            lease_epoch: 1,
            iat: 1,
            exp: 9999999999,
        };

        // 1) POST on pooled H2 connection that drops mid-flight MUST NOT redial/retry!
        let tcp1 = TcpStream::connect(addr).await.unwrap();
        let sender1 = handshake_http2_over_io(tcp1).await.unwrap();
        exec.put_pooled_h2(42, 1, "127.0.0.1", addr.port(), sender1);

        let err_post = exec
            .do_http(
                Method::POST,
                &format!("https://{addr}/v1/messages"),
                HeaderMap::new(),
                Bytes::from_static(b"{\"prompt\":\"charge-once\"}"),
                Some(&lease),
            )
            .await
            .unwrap_err();
        assert!(
            err_post.to_string().contains("http2 pooled request"),
            "POST must fail immediately without redial, got: {err_post}"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(post_hits.load(Ordering::SeqCst), 1);
        assert_eq!(
            accept_hits.load(Ordering::SeqCst),
            1,
            "POST MUST NOT open a second TCP connection to redial"
        );
        assert!(
            exec.get_pooled_h2(42, 1, "127.0.0.1", addr.port()).is_none(),
            "dead pooled H2 sender must be evicted"
        );

        // 2) GET on pooled H2 connection that drops mid-flight DOES evict and attempt redial!
        let tcp2 = TcpStream::connect(addr).await.unwrap();
        let sender2 = handshake_http2_over_io(tcp2).await.unwrap();
        exec.put_pooled_h2(42, 1, "127.0.0.1", addr.port(), sender2);

        let _ = exec
            .do_http(
                Method::GET,
                &format!("https://{addr}/v1/models"),
                HeaderMap::new(),
                Bytes::new(),
                Some(&lease),
            )
            .await;
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            accept_hits.load(Ordering::SeqCst) >= 3,
            "idempotent GET must fall through to redial (expected >= 3 accepts, got {})",
            accept_hits.load(Ordering::SeqCst)
        );
    }

    #[tokio::test]
    async fn dial_websocket_enforces_handshake_timeout_and_bounded_headers() {
        use tokio::net::TcpListener;

        // 1) Hanging server -> handshake timeout fires promptly.
        let hang_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hang_addr = hang_ln.local_addr().unwrap();
        tokio::spawn(async move {
            let (_s, _) = hang_ln.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let exec_hang = LandingCageExecutor::new(Arc::new(CompatSsrfGuard::new(
            &[],
            &[hang_addr.to_string()],
        )));
        let err_to = exec_hang
            .dial_websocket_with_timeout(
                &format!("ws://{hang_addr}/ws"),
                &HeaderMap::new(),
                None,
                Duration::from_millis(100),
            )
            .await
            .err()
            .expect("hanging ws handshake must time out");
        assert!(err_to.to_string().contains("timed out"), "got: {err_to}");

        // 2) Oversized header line (>8 KiB) -> rejected without unbounded read.
        let long_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let long_addr = long_ln.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = long_ln.accept().await.unwrap();
            let big_line = format!("HTTP/1.1 101 Switching Protocols\r\nX-Big: {}\r\n\r\n", "a".repeat(10_000));
            let _ = s.write_all(big_line.as_bytes()).await;
        });
        let exec_long = LandingCageExecutor::new(Arc::new(CompatSsrfGuard::new(
            &[],
            &[long_addr.to_string()],
        )));
        let err_long = exec_long
            .dial_websocket_with_timeout(
                &format!("ws://{long_addr}/ws"),
                &HeaderMap::new(),
                None,
                Duration::from_secs(2),
            )
            .await
            .err()
            .expect("oversized ws header line must be rejected");
        assert!(err_long.to_string().contains("exceeds"), "got: {err_long}");

        // 3) Too many headers (>100) -> rejected.
        let many_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let many_addr = many_ln.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = many_ln.accept().await.unwrap();
            let mut resp = String::from("HTTP/1.1 101 Switching Protocols\r\n");
            for i in 0..105 {
                resp.push_str(&format!("X-H-{i}: v\r\n"));
            }
            resp.push_str("\r\n");
            let _ = s.write_all(resp.as_bytes()).await;
        });
        let exec_many = LandingCageExecutor::new(Arc::new(CompatSsrfGuard::new(
            &[],
            &[many_addr.to_string()],
        )));
        let err_many = exec_many
            .dial_websocket_with_timeout(
                &format!("ws://{many_addr}/ws"),
                &HeaderMap::new(),
                None,
                Duration::from_secs(2),
            )
            .await
            .err()
            .expect("too many ws headers must be rejected");
        assert!(
            err_many.to_string().contains("exceeded"),
            "got: {err_many}"
        );
    }
}
