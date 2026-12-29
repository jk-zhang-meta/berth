use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use bytes::Bytes;
use chrono::DateTime;
use ed25519_dalek::SigningKey;
use fabric_proto::TrunkProtectionMode;
use http::HeaderMap;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use rand::Rng as _;
use reqwest::Client;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio_rustls::TlsConnector;
use url::Url;

use crate::fabric::FabricBridge;
use crate::prober::{MeasuredPeerLink, ProbeTarget};
use crate::proto::{
    HEADER_NODE_ID, HEADER_NODE_SIGNATURE, HEADER_NODE_TIMESTAMP, RevocationSnapshot, RouteHop,
    UsageReceipt, now_unix, sign_node_request,
};

#[derive(Debug, Clone, Error)]
pub enum CredentialError {
    #[error("edge: upstream credential forbidden (status {0})")]
    Forbidden(u16),
    #[error("edge: upstream credential unavailable: {0}")]
    Unavailable(String),
}

#[derive(Debug, Clone, Error)]
pub enum GrantSliceError {
    #[error("edge: landing grant quota exhausted (status {0}): {1}")]
    QuotaExhausted(u16, String),
    #[error("edge: landing grant expired (status {0}): {1}")]
    Expired(u16, String),
    #[error("edge: landing grant forbidden or revoked (status {0}): {1}")]
    Forbidden(u16, String),
    #[error("edge: landing grant authority unavailable: {0}")]
    Unavailable(String),
}

#[derive(Debug, Error)]
pub enum PermitError {
    #[error("edge: account concurrency limit reached ({current}/{max})")]
    Saturated {
        max: usize,
        current: usize,
        retry_after: Option<Duration>,
    },
    #[error("edge: account permit forbidden (status {0}): {1}")]
    Forbidden(u16, String),
    #[error("edge: account permit authority unavailable: {0}")]
    Unavailable(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OAuthCompletionOutcome {
    Accepted,
    Duplicate,
    ExpiredLate,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AccountPermitDto {
    #[serde(default)]
    pub acquired: bool,
    pub account_id: i64,
    #[serde(default)]
    pub parent_account_id: i64,
    #[serde(default)]
    pub max_concurrency: usize,
    #[serde(default)]
    pub current_concurrency: usize,
    #[serde(default)]
    pub ttl_seconds: u64,
    #[serde(default)]
    pub policy_version: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeartbeatReport {
    pub status: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub agent_version: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub agent_arch: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub agent_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measured_links: Option<Vec<MeasuredPeerLink>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_reverse_tunnels: Option<Vec<i64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<serde_json::Value>,
}

impl HeartbeatReport {
    /// Capability flags advertised in heartbeat `meta` so Central can safely detect
    /// upgraded Edge nodes during a Central-first rolling upgrade.
    pub fn default_capabilities_meta() -> serde_json::Value {
        serde_json::json!({
            "oauth_h1_isolated": true,
            "siwc_auth_mode": true,
            "zstd_request": true,
        })
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct GrantLimitDto {
    pub grant_id: i64,
    #[serde(default)]
    pub max_concurrency: usize,
    #[serde(default)]
    pub max_rpm: usize,
}

#[derive(Debug, Clone)]
pub struct HeartbeatResult {
    pub revocation_snapshot: RevocationSnapshot,
    /// `Some(vec![])` means Central authoritatively cleared all roles; `None` means omitted.
    pub node_roles: Option<Vec<String>>,
    /// `Some(vec![])` means Central authoritatively cleared all probe targets; `None` means omitted.
    pub probe_targets: Option<Vec<ProbeTarget>>,
    pub peer_public_keys: Option<HashMap<i64, String>>,
    pub peer_roles: Option<HashMap<i64, Vec<String>>>,
    pub grant_limits: Option<Vec<GrantLimitDto>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthTaskDto {
    pub task_id: String,
    #[serde(default)]
    pub node_id: i64,
    #[serde(default)]
    pub account_id: i64,
    #[serde(default)]
    pub cage_epoch: i64,
    #[serde(default)]
    pub accept_language: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub target_url: String,
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub body_base64: String,
    #[serde(default)]
    pub follow_redirects: bool,
    #[serde(default)]
    pub claim_id: String,
    #[serde(default)]
    pub tls_profile: String,
    #[serde(default)]
    pub header_order: Vec<String>,
    #[serde(default)]
    pub timeout_ms: u64,
    #[serde(default)]
    pub deadline_unix_ms: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CageIdentityDto {
    #[serde(default)]
    pub client_os: String,
    #[serde(default)]
    pub client_os_version: String,
    #[serde(default)]
    pub client_arch: String,
    #[serde(default)]
    pub client_runtime: String,
    #[serde(default)]
    pub client_runtime_version: String,
    #[serde(default)]
    pub client_app_version: String,
    #[serde(default)]
    pub user_agent_inference: String,
    #[serde(default)]
    pub user_agent_oauth: String,
    #[serde(default)]
    pub originator: String,
    #[serde(default)]
    pub accept_language: String,
    #[serde(default)]
    pub oai_language: String,
    #[serde(default)]
    pub timezone: String,
    #[serde(default)]
    pub claude_device_id: String,
    #[serde(default)]
    pub claude_account_uuid: String,
    #[serde(default)]
    pub codex_installation_id: String,
    #[serde(default)]
    pub codex_fingerprint_mode: String,
    #[serde(default)]
    pub antigravity_project_id: String,
    #[serde(default)]
    pub antigravity_plan_type: String,
    #[serde(default)]
    pub tls_profile: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamCredentialDto {
    pub account_id: i64,
    #[serde(default)]
    pub platform: String,
    #[serde(default)]
    pub account_type: String,
    #[serde(default)]
    pub auth_mode: String,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub base_url: String,
    #[serde(default)]
    pub expires_at_unix: i64,
    #[serde(default)]
    pub account_concurrency: usize,
    #[serde(default)]
    pub policy_version: i64,
    #[serde(default)]
    pub cage_identity: Option<CageIdentityDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FailoverCandidateDto {
    pub account_id: i64,
    pub cage_id: i64,
    pub cage_epoch: i64,
    pub grant_id: i64,
    pub landing_node_id: i64,
    pub cohort_timezone: String,
    pub cohort_country_code: String,
    pub cohort_locale: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FailoverLeaseDto {
    pub lease_id: String,
    pub token: String,
    #[serde(default)]
    pub route_chain: Vec<RouteHop>,
    #[serde(default)]
    pub account_id: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FailoverResult {
    pub action: String,
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub lease: Option<FailoverLeaseDto>,
    #[serde(default)]
    pub recommended_cohort: Option<serde_json::Value>,
}

const MAX_CENTRAL_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const CENTRAL_RPC_TIMEOUT: Duration = Duration::from_secs(15);
const CENTRAL_LONG_POLL_TIMEOUT: Duration = Duration::from_secs(35);
const FABRIC_H1_IDLE_TTL: Duration = Duration::from_secs(45);
const FABRIC_H1_CONTROL_MAX_IDLE: usize = 4;
const FABRIC_H1_CONTROL_MAX_ACTIVE: usize = 8;
const FABRIC_H1_INTERACTIVE_MAX_IDLE: usize = 12;
const FABRIC_H1_INTERACTIVE_MAX_ACTIVE: usize = 32;
const FABRIC_LONG_POLL_MAX_ACTIVE: usize = 4;
const FABRIC_PRE_SEND_MAX_ATTEMPTS: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CentralLane {
    Control,
    Interactive,
    LongPoll,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RetryPolicy {
    /// Safe to retry on stale keep-alive reuse EOF as well as proven pre-send dial/TLS failures.
    Idempotent,
    /// Only retry on proven pre-send dial/TLS/not-sent failures; NEVER replay after bytes hit wire.
    PreSendOnly,
}

struct PooledH1Conn {
    sender: hyper::client::conn::http1::SendRequest<Full<Bytes>>,
    last_used: Instant,
}

struct FabricH1Pool {
    idle: Mutex<VecDeque<PooledH1Conn>>,
    active: Arc<tokio::sync::Semaphore>,
    max_idle: usize,
    idle_ttl: Duration,
}

impl FabricH1Pool {
    fn new(max_idle: usize, max_active: usize, idle_ttl: Duration) -> Self {
        Self {
            idle: Mutex::new(VecDeque::with_capacity(max_idle)),
            active: Arc::new(tokio::sync::Semaphore::new(max_active.max(1))),
            max_idle,
            idle_ttl,
        }
    }

    fn active_semaphore(&self) -> Arc<tokio::sync::Semaphore> {
        Arc::clone(&self.active)
    }

    fn checkout(&self) -> Option<PooledH1Conn> {
        let mut guard = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        while let Some(conn) = guard.pop_back() {
            if now.saturating_duration_since(conn.last_used) >= self.idle_ttl
                || conn.sender.is_closed()
            {
                continue;
            }
            return Some(conn);
        }
        None
    }

    fn checkin(&self, mut conn: PooledH1Conn) {
        if conn.sender.is_closed() {
            return;
        }
        conn.last_used = Instant::now();
        let mut guard = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        guard.push_back(conn);
        while guard.len() > self.max_idle {
            guard.pop_front();
        }
    }
}

pub struct CentralClient {
    base_url: String,
    central_host: String,
    central_port: u16,
    central_host_header: String,
    node_id: i64,
    priv_key: SigningKey,
    http: Client,
    long_poll_http: Client,
    fabric: Option<Arc<FabricBridge>>,
    tls_connector: TlsConnector,
    control_pool: FabricH1Pool,
    interactive_pool: FabricH1Pool,
    long_poll_active: Arc<tokio::sync::Semaphore>,
}

fn build_central_tls_connector() -> Result<TlsConnector> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    build_central_tls_connector_with_roots(roots)
}

fn build_central_tls_connector_with_roots(roots: rustls::RootCertStore) -> Result<TlsConnector> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("configure rustls TLS 1.3 protocol version")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsConnector::from(Arc::new(cfg)))
}

impl CentralClient {
    pub fn new(base_url: &str, node_id: i64, priv_key: SigningKey) -> Result<Self> {
        Self::new_with_fabric(base_url, node_id, priv_key, None)
    }

    pub fn new_with_fabric(
        base_url: &str,
        node_id: i64,
        priv_key: SigningKey,
        fabric: Option<Arc<FabricBridge>>,
    ) -> Result<Self> {
        let tls_connector = build_central_tls_connector()?;
        Self::new_with_fabric_and_tls(base_url, node_id, priv_key, fabric, tls_connector)
    }

    fn new_with_fabric_and_tls(
        base_url: &str,
        node_id: i64,
        priv_key: SigningKey,
        fabric: Option<Arc<FabricBridge>>,
        tls_connector: TlsConnector,
    ) -> Result<Self> {
        let trimmed = base_url.trim().trim_end_matches('/').to_string();
        let parsed = Url::parse(&trimmed)
            .with_context(|| format!("parse central_url `{trimmed}`"))?;
        let scheme = parsed.scheme().to_ascii_lowercase();
        if scheme != "http" && scheme != "https" {
            bail!("unsupported central_url scheme `{scheme}`");
        }
        if fabric.is_some() && scheme != "https" {
            bail!(
                "central_url `{trimmed}` must use https:// when HarborFabric berth.bhe1 transport is enabled (e2e_tls13)"
            );
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            bail!("central_url `{trimmed}` must not contain query or fragment");
        }
        let base_path = parsed.path().trim_end_matches('/');
        if fabric.is_some() && !base_path.is_empty() {
            bail!(
                "central_url `{trimmed}` must use root path (Central serves /api/v1/internal/edge at root; non-root prefix `{base_path}` is unsupported)"
            );
        }
        let host = parsed
            .host_str()
            .filter(|h| !h.is_empty())
            .ok_or_else(|| anyhow!("central_url `{trimmed}` missing host"))?
            .to_owned();
        let port = parsed
            .port_or_known_default()
            .ok_or_else(|| anyhow!("central_url `{trimmed}` missing port"))?;
        let default_port = if scheme == "https" { 443 } else { 80 };
        let host_header = if port == default_port {
            host.clone()
        } else {
            format!("{host}:{port}")
        };
        let http = Client::builder()
            .timeout(CENTRAL_RPC_TIMEOUT)
            .build()
            .context("build central http client")?;
        let long_poll_http = Client::builder()
            .timeout(CENTRAL_LONG_POLL_TIMEOUT)
            .build()
            .context("build central long-poll client")?;
        Ok(Self {
            base_url: trimmed,
            central_host: host,
            central_port: port,
            central_host_header: host_header,
            node_id,
            priv_key,
            http,
            long_poll_http,
            fabric,
            tls_connector,
            control_pool: FabricH1Pool::new(
                FABRIC_H1_CONTROL_MAX_IDLE,
                FABRIC_H1_CONTROL_MAX_ACTIVE,
                FABRIC_H1_IDLE_TTL,
            ),
            interactive_pool: FabricH1Pool::new(
                FABRIC_H1_INTERACTIVE_MAX_IDLE,
                FABRIC_H1_INTERACTIVE_MAX_ACTIVE,
                FABRIC_H1_IDLE_TTL,
            ),
            long_poll_active: Arc::new(tokio::sync::Semaphore::new(FABRIC_LONG_POLL_MAX_ACTIVE)),
        })
    }

    fn pool_for_lane(&self, lane: CentralLane) -> Option<&FabricH1Pool> {
        match lane {
            CentralLane::Control => Some(&self.control_pool),
            CentralLane::Interactive => Some(&self.interactive_pool),
            CentralLane::LongPoll => None,
        }
    }

    fn active_semaphore_for_lane(&self, lane: CentralLane) -> Arc<tokio::sync::Semaphore> {
        match lane {
            CentralLane::Control => self.control_pool.active_semaphore(),
            CentralLane::Interactive => self.interactive_pool.active_semaphore(),
            CentralLane::LongPoll => Arc::clone(&self.long_poll_active),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn do_signed_json(
        &self,
        client: &Client,
        method: reqwest::Method,
        path_with_query: &str,
        body_bytes: Vec<u8>,
        lane: CentralLane,
        retry_policy: RetryPolicy,
        timeout: Duration,
    ) -> Result<(u16, HeaderMap, Vec<u8>)> {
        let ts = now_unix();
        // Central verifies against `c.Request.URL.Path` (path WITHOUT query string)!
        let sig = sign_node_request(
            &self.priv_key,
            self.node_id,
            method.as_str(),
            path_with_query,
            ts,
            &body_bytes,
        )?;
        let std_deadline = Instant::now() + timeout;
        let tokio_deadline = tokio::time::Instant::now() + timeout;
        let lane_sem = self.active_semaphore_for_lane(lane);
        // Bound concurrent in-flight Central RPCs per lane across BOTH HarborFabric and direct
        // HTTP transports under one outer RPC deadline so interactive bursts never starve Control.
        let _active_permit = tokio::time::timeout_at(tokio_deadline, lane_sem.acquire_owned())
            .await
            .map_err(|_| anyhow!("central request {path_with_query} timed out awaiting lane slot"))?
            .map_err(|_| anyhow!("central lane semaphore closed"))?;

        if let Some(ref fb) = self.fabric {
            return self
                .do_signed_json_via_fabric(
                    fb,
                    method.as_str(),
                    path_with_query,
                    ts,
                    &sig,
                    body_bytes,
                    lane,
                    retry_policy,
                    std_deadline,
                    tokio_deadline,
                )
                .await;
        }
        let rem = std_deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            bail!("central request {path_with_query} timed out before direct send");
        }
        let url = format!("{}{}", self.base_url, path_with_query);
        let mut req = client
            .request(method, &url)
            .timeout(rem)
            .header("Content-Type", "application/json")
            .header(HEADER_NODE_ID, self.node_id.to_string())
            .header(HEADER_NODE_TIMESTAMP, ts.to_string())
            .header(HEADER_NODE_SIGNATURE, sig);
        if !body_bytes.is_empty() {
            req = req.body(body_bytes);
        }
        let resp = tokio::time::timeout_at(tokio_deadline, req.send())
            .await
            .map_err(|_| anyhow!("central request {url} timed out"))?
            .with_context(|| format!("central request {url}"))?;
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let raw = tokio::time::timeout_at(tokio_deadline, resp.bytes())
            .await
            .map_err(|_| anyhow!("central response body {url} timed out"))??
            .to_vec();
        Ok((status, headers, raw))
    }

    #[allow(clippy::too_many_arguments)]
    fn build_fabric_http1_request(
        &self,
        method: &http::Method,
        path_with_query: &str,
        ts: i64,
        sig: &str,
        body_bytes: &Bytes,
        keep_alive: bool,
    ) -> Result<http::Request<Full<Bytes>>> {
        let mut builder = http::Request::builder()
            .method(method.clone())
            .uri(path_with_query)
            .header(http::header::HOST, &self.central_host_header)
            .header(http::header::CONTENT_TYPE, "application/json")
            .header(HEADER_NODE_ID, self.node_id.to_string())
            .header(HEADER_NODE_TIMESTAMP, ts.to_string())
            .header(HEADER_NODE_SIGNATURE, sig);
        if keep_alive {
            builder = builder.header(http::header::CONNECTION, "keep-alive");
        } else {
            builder = builder.header(http::header::CONNECTION, "close");
        }
        builder
            .body(Full::new(body_bytes.clone()))
            .context("build central fabric HTTP/1.1 request")
    }

    #[allow(clippy::too_many_arguments)]
    async fn do_signed_json_via_fabric(
        &self,
        fb: &FabricBridge,
        method_str: &str,
        path_with_query: &str,
        ts: i64,
        sig: &str,
        body_bytes: Vec<u8>,
        lane: CentralLane,
        retry_policy: RetryPolicy,
        std_deadline: Instant,
        tokio_deadline: tokio::time::Instant,
    ) -> Result<(u16, HeaderMap, Vec<u8>)> {
        let target_addr = format!("{}:{}", self.central_host, self.central_port);
        let intent = fb.resolve_trunk_mgmt_intent(&target_addr);
        let Some((peer_node_id, service_tag)) = intent.peer_and_service() else {
            bail!(
                "central request via HarborFabric fail-closed: trunk_mgmt_peer_node_id not configured for `{target_addr}`"
            );
        };
        let method = http::Method::from_bytes(method_str.as_bytes())
            .context("invalid central HTTP method")?;
        let sni = ServerName::try_from(self.central_host.clone())
            .map_err(|_| anyhow!("invalid central TLS SNI host `{}`", self.central_host))?;
        let payload = Bytes::from(body_bytes);
        let pool = self.pool_for_lane(lane);
        let keep_alive = pool.is_some();

        tokio::time::timeout_at(tokio_deadline, async {
            // 1. Try reusing a live HTTP/1.1 keep-alive connection from this lane's pool.
            if let Some(p) = pool {
                while let Some(mut pooled) = p.checkout() {
                    if pooled.sender.ready().await.is_err() {
                        // Connection closed before we wrote anything; drop and try next.
                        continue;
                    }
                    let req = self.build_fabric_http1_request(
                        &method,
                        path_with_query,
                        ts,
                        sig,
                        &payload,
                        true,
                    )?;
                    match send_http1_on_sender(&mut pooled.sender, req).await {
                        Ok((status, headers, raw, server_closed)) => {
                            if !server_closed && !pooled.sender.is_closed() {
                                p.checkin(pooled);
                            }
                            return Ok((status, headers, raw));
                        }
                        Err(err) => {
                            // Never return a broken connection to the pool.
                            if err.can_retry_reused(retry_policy) {
                                // Stale keep-alive socket died on reuse: fall through to fresh dial.
                                break;
                            }
                            return Err(err.into_anyhow());
                        }
                    }
                }
            }

            // 2. Dial a fresh HarborFabric berth.bhe1 trunk + TLS 1.3 + HTTP/1.1 connection,
            //    retrying proven pre-send dial/HFT1/TLS failures with bounded jittered backoff
            //    within the single outer RPC deadline.
            let mut last_err: Option<anyhow::Error> = None;
            for attempt in 0..FABRIC_PRE_SEND_MAX_ATTEMPTS {
                if attempt > 0 {
                    let rem = std_deadline.saturating_duration_since(Instant::now());
                    if rem < Duration::from_millis(400) {
                        break;
                    }
                    let base_ms = 150u64.saturating_mul(1u64 << (attempt - 1));
                    let jitter_ms = rand::thread_rng().gen_range(0..=100u64);
                    let delay = Duration::from_millis(base_ms + jitter_ms).min(rem / 2);
                    tokio::time::sleep(delay).await;
                }

                let dialed = match fb
                    .dial_trunk(
                        peer_node_id,
                        service_tag,
                        TrunkProtectionMode::E2eTls13,
                        None,
                        std_deadline,
                    )
                    .await
                {
                    Ok(d) => d,
                    Err(fabric_err) => {
                        let retryable = is_retryable_fabric_dial_error(&fabric_err);
                        let wrapped = anyhow::Error::new(fabric_err).context(format!(
                            "central HarborFabric trunk dial peer={peer_node_id} tag={service_tag} path={path_with_query}"
                        ));
                        last_err = Some(wrapped);
                        if !retryable {
                            break;
                        }
                        continue;
                    }
                };

                let tls_stream = match self.tls_connector.connect(sni.clone(), dialed.stream).await {
                    Ok(s) => s,
                    Err(io_err) => {
                        let retryable = is_retryable_tls_handshake_io(&io_err);
                        let wrapped = anyhow::Error::new(io_err).context(format!(
                            "central TLS handshake over {service_tag} to {}",
                            self.central_host
                        ));
                        last_err = Some(wrapped);
                        if !retryable {
                            break;
                        }
                        continue;
                    }
                };

                let (mut sender, conn) =
                    match hyper::client::conn::http1::handshake(TokioIo::new(tls_stream)).await {
                        Ok(pair) => pair,
                        Err(e) => {
                            last_err = Some(anyhow::Error::new(e).context("central HTTP/1.1 handshake"));
                            continue;
                        }
                    };
                tokio::spawn(async move {
                    let _ = conn.await;
                });

                let req = self.build_fabric_http1_request(
                    &method,
                    path_with_query,
                    ts,
                    sig,
                    &payload,
                    keep_alive,
                )?;
                match send_http1_on_sender(&mut sender, req).await {
                    Ok((status, headers, raw, server_closed)) => {
                        if let Some(p) = pool
                            && !server_closed
                            && !sender.is_closed()
                        {
                            p.checkin(PooledH1Conn {
                                sender,
                                last_used: Instant::now(),
                            });
                        }
                        return Ok((status, headers, raw));
                    }
                    Err(err) => {
                        // Once send_request began on a fresh connection, ONLY retry if hyper
                        // guarantees the request was canceled before transmission!
                        let retryable = err.is_guaranteed_unsent();
                        last_err = Some(err.into_anyhow());
                        if !retryable {
                            break;
                        }
                    }
                }
            }

            Err(last_err.unwrap_or_else(|| {
                anyhow!("central fabric request {path_with_query} failed without detail")
            }))
        })
        .await
        .map_err(|_| anyhow!("central fabric request {path_with_query} timed out"))?
    }

    pub async fn heartbeat_full(&self, report: &HeartbeatReport) -> Result<HeartbeatResult> {
        self.heartbeat_full_with_timeout(report, CENTRAL_RPC_TIMEOUT)
            .await
    }

    pub async fn heartbeat_full_with_timeout(
        &self,
        report: &HeartbeatReport,
        timeout: Duration,
    ) -> Result<HeartbeatResult> {
        let body = serde_json::to_vec(report)?;
        let (code, _, raw) = self
            .do_signed_json(
                &self.http,
                reqwest::Method::POST,
                "/api/v1/internal/edge/heartbeat",
                body,
                CentralLane::Control,
                RetryPolicy::Idempotent,
                timeout,
            )
            .await?;
        if code != 200 {
            bail!("heartbeat failed with status {code}");
        }
        #[derive(Deserialize)]
        struct NodeInfo {
            #[serde(default)]
            roles: Option<Vec<String>>,
        }
        #[derive(Deserialize)]
        struct Data {
            #[serde(default)]
            node: Option<NodeInfo>,
            revocation_snapshot: Option<RevocationSnapshot>,
            #[serde(default)]
            probe_targets: Option<Vec<ProbeTarget>>,
            #[serde(default)]
            peer_public_keys: Option<HashMap<i64, String>>,
            #[serde(default)]
            peer_roles: Option<HashMap<i64, Vec<String>>>,
            #[serde(default)]
            grant_limits: Option<Vec<GrantLimitDto>>,
        }
        #[derive(Deserialize)]
        struct Env {
            data: Data,
        }
        let env: Env = serde_json::from_slice(&raw)?;
        let snap = env
            .data
            .revocation_snapshot
            .ok_or_else(|| anyhow::anyhow!("heartbeat missing revocation_snapshot"))?;
        let roles = env.data.node.and_then(|n| n.roles);
        Ok(HeartbeatResult {
            revocation_snapshot: snap,
            node_roles: roles,
            probe_targets: env.data.probe_targets,
            peer_public_keys: env.data.peer_public_keys,
            peer_roles: env.data.peer_roles,
            grant_limits: env.data.grant_limits,
        })
    }

    pub async fn heartbeat_snapshot(&self) -> Result<RevocationSnapshot> {
        let report = HeartbeatReport {
            status: String::new(),
            agent_version: String::new(),
            agent_arch: String::new(),
            agent_sha256: String::new(),
            measured_links: None,
            live_reverse_tunnels: None,
            meta: None,
        };
        Ok(self.heartbeat_full(&report).await?.revocation_snapshot)
    }

    pub async fn request_grant_slice(
        &self,
        grant_id: i64,
        want_bytes: i64,
        operation_id: &str,
    ) -> std::result::Result<(String, i64, i64), GrantSliceError> {
        let mut payload = serde_json::json!({
            "grant_id": grant_id,
            "requested_bytes": want_bytes,
        });
        if want_bytes == 0 {
            payload["sync_expiry_only"] = serde_json::json!(true);
            if !operation_id.trim().is_empty() {
                payload["operation_id"] = serde_json::json!(operation_id.trim());
            }
        } else {
            let op_id = if operation_id.trim().is_empty() {
                let mut nonce = [0u8; 16];
                rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut nonce);
                format!("slice-{}-{}-{}", self.node_id, grant_id, hex::encode(nonce))
            } else {
                operation_id.trim().to_string()
            };
            payload["operation_id"] = serde_json::json!(op_id);
        }
        let body = serde_json::to_vec(&payload)
            .map_err(|e| GrantSliceError::Unavailable(e.to_string()))?;
        let (code, _, raw) = self
            .do_signed_json(
                &self.http,
                reqwest::Method::POST,
                "/api/v1/internal/edge/grant-slice",
                body,
                CentralLane::Interactive,
                RetryPolicy::Idempotent,
                CENTRAL_RPC_TIMEOUT,
            )
            .await
            .map_err(|e| GrantSliceError::Unavailable(format!("{e:#}")))?;
        if code != 200 {
            if code >= 500 || code == 429 || code == 408 {
                return Err(GrantSliceError::Unavailable(format!(
                    "grant-slice authority status {code}"
                )));
            }
            #[derive(Deserialize)]
            struct ErrEnv {
                #[serde(default)]
                reason: String,
                #[serde(default)]
                message: String,
            }
            let parsed = serde_json::from_slice::<ErrEnv>(&raw).ok();
            let reason = parsed
                .as_ref()
                .map(|e| e.reason.trim().to_ascii_uppercase())
                .unwrap_or_default();
            let msg = parsed
                .as_ref()
                .map(|e| e.message.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("grant-slice status {code}"));
            return match reason.as_str() {
                "LANDING_GRANT_EXPIRED" => Err(GrantSliceError::Expired(code, msg)),
                "LANDING_GRANT_QUOTA_EXHAUSTED" => Err(GrantSliceError::QuotaExhausted(code, msg)),
                "LANDING_GRANT_FORBIDDEN"
                | "LANDING_GRANT_INACTIVE"
                | "LANDING_GRANT_NOT_FOUND"
                | "LANDING_GRANT_REVOKED" => Err(GrantSliceError::Forbidden(code, msg)),
                // Never guess exhaustion/expiry from arbitrary free-text error messages (e.g.
                // an intermediary returning 403 `{"message":"quota service unavailable"}`):
                // require explicit structured Central reasons and treat unknown responses as
                // retryable Unavailable so active streams never falsely terminate as exhausted!
                _ => Err(GrantSliceError::Unavailable(format!(
                    "grant-slice unexpected status {code} reason={reason}: {msg}"
                ))),
            };
        }
        #[derive(Deserialize)]
        struct Data {
            slice_id: String,
            granted_bytes: i64,
            #[serde(default)]
            expires_at: Option<String>,
        }
        #[derive(Deserialize)]
        struct Env {
            data: Data,
        }
        let env: Env = serde_json::from_slice(&raw)
            .map_err(|e| GrantSliceError::Unavailable(format!("decode grant-slice response: {e}")))?;
        if env.data.slice_id.trim().is_empty() || env.data.granted_bytes < 0 {
            return Err(GrantSliceError::Unavailable(
                "malformed grant-slice response payload".into(),
            ));
        }
        let exp_unix = match env.data.expires_at.as_deref() {
            None => 0,
            Some(raw_s) => {
                let s = raw_s.trim();
                if s.is_empty() {
                    return Err(GrantSliceError::Unavailable(
                        "empty expires_at string in grant-slice response".into(),
                    ));
                }
                let dt = DateTime::parse_from_rfc3339(s).map_err(|e| {
                    GrantSliceError::Unavailable(format!(
                        "malformed expires_at `{s}` in grant-slice response: {e}"
                    ))
                })?;
                let ts = dt.timestamp();
                if ts <= 0 {
                    return Err(GrantSliceError::Unavailable(format!(
                        "non-positive expires_at `{s}` in grant-slice response"
                    )));
                }
                ts
            }
        };
        Ok((env.data.slice_id, env.data.granted_bytes, exp_unix))
    }

    pub async fn flush_usage_outbox(&self, batch: Vec<UsageReceipt>) -> Result<Vec<String>> {
        let body = serde_json::to_vec(&serde_json::json!({ "receipts": batch }))?;
        let (code, _, raw) = self
            .do_signed_json(
                &self.http,
                reqwest::Method::POST,
                "/api/v1/internal/edge/usage-outbox",
                body,
                CentralLane::Interactive,
                RetryPolicy::Idempotent,
                CENTRAL_RPC_TIMEOUT,
            )
            .await?;
        if code != 200 {
            bail!("usage-outbox flush failed status {code}");
        }
        #[derive(Deserialize)]
        struct Data {
            #[serde(default)]
            acked_receipt_ids: Vec<String>,
            #[serde(default)]
            rejected_receipt_ids: Vec<String>,
            #[serde(default)]
            partial_error: String,
        }
        #[derive(Deserialize)]
        struct Env {
            data: Data,
        }
        let env: Env = serde_json::from_slice(&raw)?;
        let mut combined = env.data.acked_receipt_ids;
        if !env.data.rejected_receipt_ids.is_empty() {
            tracing::error!(
                node_id = self.node_id,
                rejected = ?env.data.rejected_receipt_ids,
                partial_error = %env.data.partial_error,
                "central permanently rejected malformed/unauthorized usage receipts; evicting from outbox WAL so valid receipts continue"
            );
            for rid in env.data.rejected_receipt_ids {
                if !rid.is_empty() && !combined.contains(&rid) {
                    combined.push(rid);
                }
            }
        }
        Ok(combined)
    }

    pub async fn request_failover(
        &self,
        lease_id: &str,
        failed_account_id: i64,
        status_code: u16,
        candidates: &[FailoverCandidateDto],
        error_body: Option<&str>,
    ) -> Result<(u16, Option<FailoverResult>)> {
        let mut payload = serde_json::json!({
            "lease_id": lease_id,
            "failed_account_id": failed_account_id,
            "status_code": status_code,
            "candidates": candidates,
        });
        if let Some(err_body) = error_body.filter(|s| !s.trim().is_empty())
            && let Some(obj) = payload.as_object_mut()
        {
            obj.insert(
                "error_body".into(),
                serde_json::Value::String(err_body.to_owned()),
            );
        }
        let body = serde_json::to_vec(&payload)?;
        let (code, _, raw) = self
            .do_signed_json(
                &self.http,
                reqwest::Method::POST,
                "/api/v1/internal/edge/failover",
                body,
                CentralLane::Interactive,
                RetryPolicy::PreSendOnly,
                CENTRAL_RPC_TIMEOUT,
            )
            .await?;
        #[derive(Deserialize)]
        struct Env {
            data: Option<FailoverResult>,
        }
        let env: Env = serde_json::from_slice(&raw)?;
        Ok((code, env.data))
    }

    /// Long-polls `/api/v1/internal/edge/oauth-tasks?wait=<wait_secs>` for instant Landing OAuth execution!
    pub async fn poll_oauth_tasks(&self, wait_secs: u64) -> Result<Vec<OAuthTaskDto>> {
        self.poll_oauth_tasks_with_limit(wait_secs, 0).await
    }

    pub async fn poll_oauth_tasks_with_limit(
        &self,
        wait_secs: u64,
        limit: usize,
    ) -> Result<Vec<OAuthTaskDto>> {
        let mut params = Vec::new();
        if wait_secs > 0 {
            params.push(format!("wait={}", wait_secs.min(25)));
        }
        if limit > 0 {
            params.push(format!("limit={}", limit.min(8)));
        }
        let path = if params.is_empty() {
            "/api/v1/internal/edge/oauth-tasks".to_string()
        } else {
            format!("/api/v1/internal/edge/oauth-tasks?{}", params.join("&"))
        };
        let (client, lane, timeout) = if wait_secs > 0 {
            (&self.long_poll_http, CentralLane::LongPoll, CENTRAL_LONG_POLL_TIMEOUT)
        } else {
            (&self.http, CentralLane::Interactive, CENTRAL_RPC_TIMEOUT)
        };
        let (code, _, raw) = self
            .do_signed_json(
                client,
                reqwest::Method::GET,
                &path,
                Vec::new(),
                lane,
                RetryPolicy::PreSendOnly,
                timeout,
            )
            .await?;
        if code != 200 {
            bail!("poll oauth tasks status {code}");
        }
        #[derive(Deserialize)]
        struct Data {
            #[serde(default)]
            tasks: Vec<OAuthTaskDto>,
        }
        #[derive(Deserialize)]
        struct Env {
            data: Data,
        }
        let env: Env = serde_json::from_slice(&raw)?;
        Ok(env.data.tasks)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn complete_oauth_task(
        &self,
        task_id: &str,
        claim_id: &str,
        status_code: u16,
        resp_headers: &HashMap<String, Vec<String>>,
        resp_body_base64: &str,
        resp_body: &str,
        error_msg: &str,
        error_phase: Option<&str>,
    ) -> Result<OAuthCompletionOutcome> {
        #[derive(Serialize)]
        struct CompleteOAuthBody<'a> {
            claim_id: &'a str,
            status_code: u16,
            resp_headers: &'a HashMap<String, Vec<String>>,
            resp_body_base64: &'a str,
            resp_body: &'a str,
            error: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            error_phase: Option<&'a str>,
        }
        let payload = CompleteOAuthBody {
            claim_id,
            status_code,
            resp_headers,
            resp_body_base64,
            resp_body,
            error: error_msg,
            error_phase: error_phase.filter(|s| !s.is_empty()),
        };
        let body = serde_json::to_vec(&payload)?;
        let path = format!("/api/v1/internal/edge/oauth-tasks/{task_id}/complete");
        let (code, _, raw) = self
            .do_signed_json(
                &self.http,
                reqwest::Method::POST,
                &path,
                body,
                CentralLane::Interactive,
                RetryPolicy::Idempotent,
                CENTRAL_RPC_TIMEOUT,
            )
            .await?;
        if code == 404 {
            return Ok(OAuthCompletionOutcome::ExpiredLate);
        }
        if code != 200 {
            bail!("complete oauth task status {code}");
        }
        #[derive(Deserialize)]
        struct TaskAck {
            #[serde(default)]
            completion_outcome: String,
            #[serde(default)]
            status: String,
            #[serde(default)]
            task_id: String,
        }
        #[derive(Deserialize)]
        struct Env {
            #[serde(default)]
            data: Option<TaskAck>,
        }
        let env: Env = serde_json::from_slice(&raw)
            .context("parse complete oauth task acknowledgment JSON")?;
        let ack = env
            .data
            .ok_or_else(|| anyhow!("complete oauth task returned empty data envelope"))?;
        let outcome = match ack.completion_outcome.trim() {
            "accepted" => OAuthCompletionOutcome::Accepted,
            "duplicate" => OAuthCompletionOutcome::Duplicate,
            "expired_late" => OAuthCompletionOutcome::ExpiredLate,
            "" if !ack.status.trim().is_empty() || !ack.task_id.trim().is_empty() => {
                OAuthCompletionOutcome::Accepted
            }
            other => bail!("unrecognized complete oauth task outcome `{other}`"),
        };
        Ok(outcome)
    }

    pub async fn fetch_upstream_credential(
        &self,
        lease_id: &str,
        account_id: i64,
    ) -> std::result::Result<Option<UpstreamCredentialDto>, CredentialError> {
        let body = serde_json::to_vec(&serde_json::json!({
            "lease_id": lease_id,
            "account_id": account_id,
        }))
        .map_err(|e| CredentialError::Unavailable(e.to_string()))?;
        let (code, _, raw) = self
            .do_signed_json(
                &self.http,
                reqwest::Method::POST,
                "/api/v1/internal/edge/account-credential",
                body,
                CentralLane::Interactive,
                RetryPolicy::Idempotent,
                CENTRAL_RPC_TIMEOUT,
            )
            .await
            .map_err(|e| CredentialError::Unavailable(format!("{e:#}")))?;
        if code == 204 {
            if std::env::var("BERTH_EDGE_ALLOW_UNWIRED_204").as_deref() == Ok("1") {
                return Ok(None);
            }
            return Err(CredentialError::Unavailable(
                "central returned 204 without upstream credential (fail-closed)".into(),
            ));
        }
        if code == 401 || code == 403 || code == 404 {
            return Err(CredentialError::Forbidden(code));
        }
        if code != 200 {
            return Err(CredentialError::Unavailable(format!("status {code}")));
        }
        #[derive(Deserialize)]
        struct Env {
            data: Option<UpstreamCredentialDto>,
        }
        let env: Env = serde_json::from_slice(&raw)
            .map_err(|e| CredentialError::Unavailable(e.to_string()))?;
        let cred = env
            .data
            .ok_or_else(|| CredentialError::Unavailable("empty upstream credential response".into()))?;
        Ok(Some(cred))
    }

    /// Atomically reserves a short-lived renewable per-account concurrency permit from Central.
    /// Returns `Ok(None)` ONLY when a topology-only mock Central explicitly returns 204 No Content.
    pub async fn acquire_account_permit(
        &self,
        lease_id: &str,
        account_id: i64,
        operation_id: &str,
    ) -> std::result::Result<Option<AccountPermitDto>, PermitError> {
        let body = serde_json::to_vec(&serde_json::json!({
            "lease_id": lease_id,
            "account_id": account_id,
            "operation_id": operation_id,
        }))
        .map_err(|e| PermitError::Unavailable(e.to_string()))?;
        let (code, headers, raw) = self
            .do_signed_json(
                &self.http,
                reqwest::Method::POST,
                "/api/v1/internal/edge/account-permit/acquire",
                body,
                CentralLane::Interactive,
                // Use PreSendOnly so a mid-response reset on a reused Fabric connection ALWAYS
                // surfaces PermitError::Unavailable to EdgeServer's PermitAcquireAbandonGuard
                // (preserving `had_ambiguous` even if a subsequent retry receives 403/429!).
                RetryPolicy::PreSendOnly,
                CENTRAL_RPC_TIMEOUT,
            )
            .await
            .map_err(|e| PermitError::Unavailable(format!("{e:#}")))?;
        if code == 204 {
            if std::env::var("BERTH_EDGE_ALLOW_UNWIRED_204").as_deref() == Ok("1") {
                return Ok(None);
            }
            return Err(PermitError::Unavailable(
                "central returned 204 without account permit (fail-closed)".into(),
            ));
        }
        if code == 429 {
            #[derive(Deserialize)]
            struct Env {
                #[serde(default)]
                data: Option<AccountPermitDto>,
            }
            let (max, current) = serde_json::from_slice::<Env>(&raw)
                .ok()
                .and_then(|e| e.data)
                .map(|d| (d.max_concurrency, d.current_concurrency))
                .unwrap_or((0, 0));
            return Err(PermitError::Saturated {
                max,
                current,
                retry_after: parse_retry_after_header(&headers),
            });
        }
        if code == 401 || code == 403 || code == 404 {
            let msg = String::from_utf8_lossy(&raw).into_owned();
            return Err(PermitError::Forbidden(code, msg));
        }
        if code != 200 {
            return Err(PermitError::Unavailable(format!("status {code}")));
        }
        #[derive(Deserialize)]
        struct Env {
            data: Option<AccountPermitDto>,
        }
        let env: Env = serde_json::from_slice(&raw)
            .map_err(|e| PermitError::Unavailable(e.to_string()))?;
        let dto = env
            .data
            .ok_or_else(|| PermitError::Unavailable("empty account permit response".into()))?;
        if !dto.acquired {
            return Err(PermitError::Saturated {
                max: dto.max_concurrency,
                current: dto.current_concurrency,
                retry_after: parse_retry_after_header(&headers),
            });
        }
        Ok(Some(dto))
    }

    /// Renews an already-owned per-account permit. Returns `Ok(false)` if ownership was lost.
    pub async fn refresh_account_permit(
        &self,
        lease_id: &str,
        account_id: i64,
        parent_account_id: i64,
        operation_id: &str,
    ) -> std::result::Result<bool, PermitError> {
        let body = serde_json::to_vec(&serde_json::json!({
            "lease_id": lease_id,
            "account_id": account_id,
            "parent_account_id": parent_account_id,
            "operation_id": operation_id,
        }))
        .map_err(|e| PermitError::Unavailable(e.to_string()))?;
        let (code, _, raw) = self
            .do_signed_json(
                &self.http,
                reqwest::Method::POST,
                "/api/v1/internal/edge/account-permit/refresh",
                body,
                CentralLane::Control,
                RetryPolicy::Idempotent,
                CENTRAL_RPC_TIMEOUT,
            )
            .await
            .map_err(|e| PermitError::Unavailable(format!("{e:#}")))?;
        if code == 204 {
            if std::env::var("BERTH_EDGE_ALLOW_UNWIRED_204").as_deref() == Ok("1") {
                return Ok(true);
            }
            return Err(PermitError::Unavailable(
                "central returned 204 on permit refresh (fail-closed)".into(),
            ));
        }
        if code == 409 || code == 401 || code == 403 || code == 404 {
            return Ok(false);
        }
        if code != 200 {
            return Err(PermitError::Unavailable(format!("refresh status {code}")));
        }
        #[derive(Deserialize)]
        struct Data {
            #[serde(default)]
            owned: bool,
        }
        #[derive(Deserialize)]
        struct Env {
            data: Option<Data>,
        }
        let env: Env = serde_json::from_slice(&raw)
            .map_err(|e| PermitError::Unavailable(e.to_string()))?;
        Ok(env.data.is_some_and(|d| d.owned))
    }

    /// Idempotently releases a node-owned per-account concurrency permit.
    pub async fn release_account_permit(
        &self,
        account_id: i64,
        parent_account_id: i64,
        operation_id: &str,
    ) -> Result<()> {
        let body = serde_json::to_vec(&serde_json::json!({
            "account_id": account_id,
            "parent_account_id": parent_account_id,
            "operation_id": operation_id,
        }))?;
        let (code, _, _) = self
            .do_signed_json(
                &self.http,
                reqwest::Method::POST,
                "/api/v1/internal/edge/account-permit/release",
                body,
                CentralLane::Control,
                RetryPolicy::Idempotent,
                CENTRAL_RPC_TIMEOUT,
            )
            .await?;
        if code != 200 && code != 204 {
            bail!("release account permit status {code}");
        }
        Ok(())
    }
}

fn parse_retry_after_header(headers: &HeaderMap) -> Option<Duration> {
    let raw = headers
        .get(http::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim();
    if raw.is_empty() {
        return None;
    }
    if let Ok(secs) = raw.parse::<u64>() {
        return Some(Duration::from_secs(secs.clamp(1, 60)));
    }
    None
}

fn is_retryable_fabric_dial_error(err: &fabric_client::FabricError) -> bool {
    matches!(
        err,
        fabric_client::FabricError::Timeout
            | fabric_client::FabricError::Unavailable(_)
            | fabric_client::FabricError::Io(_)
    )
}

fn is_retryable_tls_handshake_io(io_err: &std::io::Error) -> bool {
    if let Some(inner) = io_err.get_ref()
        && inner.downcast_ref::<rustls::Error>().is_some()
    {
        // Certificate verification, protocol version mismatch (e.g. TLS 1.2-only server),
        // and TLS alerts are non-transient failures.
        return false;
    }
    matches!(
        io_err.kind(),
        std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::Other
    )
}

enum Http1SendError {
    Send(hyper::Error),
    Body(anyhow::Error),
}

impl Http1SendError {
    fn is_guaranteed_unsent(&self) -> bool {
        matches!(self, Self::Send(e) if e.is_canceled())
    }

    fn can_retry_reused(&self, policy: RetryPolicy) -> bool {
        match self {
            Self::Send(e) => {
                if e.is_canceled() {
                    return true;
                }
                if policy != RetryPolicy::Idempotent {
                    return false;
                }
                if e.is_closed() || e.is_incomplete_message() || e.is_timeout() {
                    return true;
                }
                let mut src: Option<&(dyn std::error::Error + 'static)> =
                    std::error::Error::source(e);
                while let Some(err) = src {
                    if let Some(io_err) = err.downcast_ref::<std::io::Error>()
                        && matches!(
                            io_err.kind(),
                            std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::BrokenPipe
                                | std::io::ErrorKind::UnexpectedEof
                                | std::io::ErrorKind::ConnectionAborted
                        )
                    {
                        return true;
                    }
                    src = err.source();
                }
                false
            }
            Self::Body(_) => false,
        }
    }

    fn into_anyhow(self) -> anyhow::Error {
        match self {
            Self::Send(e) => anyhow::Error::new(e).context("central HTTP/1.1 send_request"),
            Self::Body(e) => e,
        }
    }
}

fn response_requests_connection_close(headers: &HeaderMap, version: http::Version) -> bool {
    let mut saw_keep_alive = false;
    for val in headers.get_all(http::header::CONNECTION) {
        if let Ok(s) = val.to_str() {
            for tok in s.split(',') {
                let t = tok.trim();
                if t.eq_ignore_ascii_case("close") {
                    return true;
                }
                if t.eq_ignore_ascii_case("keep-alive") {
                    saw_keep_alive = true;
                }
            }
        }
    }
    version < http::Version::HTTP_11 && !saw_keep_alive
}

async fn send_http1_on_sender(
    sender: &mut hyper::client::conn::http1::SendRequest<Full<Bytes>>,
    req: http::Request<Full<Bytes>>,
) -> std::result::Result<(u16, HeaderMap, Vec<u8>, bool), Http1SendError> {
    let resp = sender.send_request(req).await.map_err(Http1SendError::Send)?;
    let status = resp.status().as_u16();
    let version = resp.version();
    let headers = resp.headers().clone();
    let server_closed = response_requests_connection_close(&headers, version);
    let mut body = resp.into_body();
    let mut out = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res
            .context("read central HTTP/1.1 body frame")
            .map_err(Http1SendError::Body)?;
        if let Some(chunk) = frame.data_ref() {
            if out.len().saturating_add(chunk.len()) > MAX_CENTRAL_RESPONSE_BYTES {
                return Err(Http1SendError::Body(anyhow!(
                    "central response body exceeded {MAX_CENTRAL_RESPONSE_BYTES} bytes"
                )));
            }
            out.extend_from_slice(chunk);
        }
    }
    Ok((status, headers, out, server_closed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn serve_once(resp_body: String) -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        (format!("http://{}", addr), handle)
    }

    #[tokio::test]
    async fn request_grant_slice_rejects_empty_expiry_and_missing_granted_bytes() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        for bad in [
            r#"{"code":0,"data":{"slice_id":"s1"}}"#,
            r#"{"code":0,"data":{"slice_id":"s1","granted_bytes":null}}"#,
            r#"{"code":0,"data":{"slice_id":"s1","granted_bytes":0,"expires_at":""}}"#,
            r#"{"code":0,"data":{"slice_id":"s1","granted_bytes":0,"expires_at":"   "}}"#,
            r#"{"code":0,"data":{"slice_id":"s1","granted_bytes":0,"expires_at":"1970-01-01T00:00:00Z"}}"#,
            r#"{"code":0,"data":{"slice_id":"s1","granted_bytes":0,"expires_at":"1970-01-01T00:00:00.500Z"}}"#,
            r#"{"code":0,"data":{"slice_id":"s1","granted_bytes":0,"expires_at":"1969-12-31T23:59:59Z"}}"#,
        ] {
            let (url, h) = serve_once(bad.to_string()).await;
            let cli = CentralClient::new(&url, 1, key.clone()).unwrap();
            assert!(
                cli.request_grant_slice(62, 0, "").await.is_err(),
                "malformed HTTP 200 must be rejected: {bad}"
            );
            let _ = h.await;
        }
        for ok in [
            r#"{"code":0,"data":{"slice_id":"s-ok","granted_bytes":0}}"#,
            r#"{"code":0,"data":{"slice_id":"s-ok2","granted_bytes":256,"expires_at":null}}"#,
        ] {
            let (url, h) = serve_once(ok.to_string()).await;
            let cli = CentralClient::new(&url, 1, key.clone()).unwrap();
            let (sid, bytes, exp) = cli.request_grant_slice(62, 0, "").await.unwrap();
            assert!(!sid.is_empty());
            assert!(bytes >= 0);
            assert_eq!(exp, 0);
            let _ = h.await;
        }
    }

    #[test]
    fn wire_dtos_serialize_and_deserialize_v250_fields() {
        let hb = HeartbeatReport {
            status: "active".into(),
            agent_version: "2.5.0-edge-rs".into(),
            agent_arch: "linux/amd64".into(),
            agent_sha256: "abc".into(),
            measured_links: None,
            live_reverse_tunnels: None,
            meta: Some(HeartbeatReport::default_capabilities_meta()),
        };
        let hb_val: serde_json::Value = serde_json::to_value(&hb).unwrap();
        assert_eq!(hb_val["meta"]["oauth_h1_isolated"], true);
        assert_eq!(hb_val["meta"]["siwc_auth_mode"], true);
        assert_eq!(hb_val["meta"]["zstd_request"], true);

        let task: OAuthTaskDto = serde_json::from_str(
            r#"{
                "task_id": "t-1",
                "tls_profile": "claude_oauth_h1_no_alpn",
                "header_order": ["Host", "Accept", "Content-Type", "User-Agent"]
            }"#,
        )
        .unwrap();
        assert_eq!(task.tls_profile, "claude_oauth_h1_no_alpn");
        assert_eq!(task.timeout_ms, 0);
        assert_eq!(
            task.header_order,
            vec!["Host", "Accept", "Content-Type", "User-Agent"]
        );

        let task_probe: OAuthTaskDto = serde_json::from_str(
            r#"{
                "task_id": "t-2",
                "tls_profile": "default_h2_pq",
                "timeout_ms": 45000
            }"#,
        )
        .unwrap();
        assert_eq!(task_probe.tls_profile, "default_h2_pq");
        assert_eq!(task_probe.timeout_ms, 45_000);

        let cred: UpstreamCredentialDto = serde_json::from_str(
            r#"{
                "account_id": 42,
                "platform": "openai",
                "account_type": "oauth",
                "auth_mode": "siwc",
                "base_url": "https://api.openai.com"
            }"#,
        )
        .unwrap();
        assert_eq!(cred.auth_mode, "siwc");
    }

    #[tokio::test]
    async fn complete_oauth_task_omits_error_phase_on_success_and_emits_on_error() {
        let key = SigningKey::from_bytes(&[9u8; 32]);
        let capture_body = |expected_phase: Option<&'static str>| async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let handle = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap();
                let raw = String::from_utf8_lossy(&buf[..n]);
                let body_str = raw.split("\r\n\r\n").nth(1).unwrap_or("");
                let v: serde_json::Value = serde_json::from_str(body_str).unwrap();
                match expected_phase {
                    None => assert!(
                        v.get("error_phase").is_none(),
                        "error_phase must be omitted on success: {v}"
                    ),
                    Some(p) => assert_eq!(v["error_phase"], p),
                }
                let body = r#"{"code":0,"data":{"completion_outcome":"accepted"}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
            (format!("http://{addr}"), handle)
        };

        let hdrs = HashMap::new();
        let (u1, h1) = capture_body(None).await;
        CentralClient::new(&u1, 1, key.clone())
            .unwrap()
            .complete_oauth_task("t1", "c1", 200, &hdrs, "", "ok", "", None)
            .await
            .unwrap();
        h1.await.unwrap();

        let (u2, h2) = capture_body(Some("pre_send")).await;
        CentralClient::new(&u2, 1, key.clone())
            .unwrap()
            .complete_oauth_task("t2", "c2", 0, &hdrs, "", "", "tls fail", Some("pre_send"))
            .await
            .unwrap();
        h2.await.unwrap();

        let (u3, h3) = capture_body(Some("post_send")).await;
        CentralClient::new(&u3, 1, key.clone())
            .unwrap()
            .complete_oauth_task("t3", "c3", 0, &hdrs, "", "", "timeout", Some("post_send"))
            .await
            .unwrap();
        h3.await.unwrap();

        // Empty JSON `{}` HTTP 200 MUST be rejected as an invalid completion acknowledgment.
        let (u4, h4) = serve_once("{}".to_string()).await;
        assert!(
            CentralClient::new(&u4, 1, key)
                .unwrap()
                .complete_oauth_task("t4", "c4", 200, &hdrs, "", "ok", "", None)
                .await
                .is_err(),
            "empty {{}} 200 response must be rejected"
        );
        let _ = h4.await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn central_client_with_fabric_fails_closed_without_mgmt_peer_and_never_dials_direct() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let direct_hits = Arc::new(AtomicUsize::new(0));
        let hits_c = Arc::clone(&direct_hits);
        let srv = tokio::spawn(async move {
            while let Ok((_s, _)) = listener.accept().await {
                hits_c.fetch_add(1, Ordering::SeqCst);
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let fcfg = crate::fabric::FabricIntegrationConfig {
            enabled: Some(true),
            trunk_enabled: true,
            socket: dir.path().join("absent.sock").to_string_lossy().into_owned(),
            ..Default::default()
        };
        // Deliberately omit trunk_mgmt_peer_node_id: CentralClient MUST fail closed!
        let fb = FabricBridge::start_with_timing(
            fcfg,
            2,
            "tencent-sh",
            Duration::from_millis(50),
            Duration::from_secs(30),
        )
        .await
        .expect("bridge");

        let key = SigningKey::from_bytes(&[11u8; 32]);
        // 1) Plaintext http:// MUST be rejected fail-closed when HarborFabric is enabled!
        let http_err = match CentralClient::new_with_fabric(
            &format!("http://{addr}"),
            2,
            key.clone(),
            Some(Arc::clone(&fb)),
        ) {
            Ok(_) => panic!("must reject http:// central_url when HarborFabric is enabled"),
            Err(e) => e,
        };
        assert!(http_err.to_string().contains("https://"));

        // 2) Non-root central_url path prefix MUST be rejected fail-closed (Central serves at root)!
        let prefix_err = match CentralClient::new_with_fabric(
            &format!("https://{addr}/berth"),
            2,
            key.clone(),
            Some(Arc::clone(&fb)),
        ) {
            Ok(_) => panic!("must reject non-root central_url path prefix when HarborFabric is enabled"),
            Err(e) => e,
        };
        assert!(prefix_err.to_string().contains("root path"));

        // 3) Even with https:// root URL, missing trunk_mgmt_peer_node_id MUST fail closed with zero direct hits!
        let cli = CentralClient::new_with_fabric(
            &format!("https://{addr}"),
            2,
            key,
            Some(Arc::clone(&fb)),
        )
        .unwrap();
        let err = cli
            .heartbeat_snapshot()
            .await
            .expect_err("must fail closed when trunk_mgmt_peer_node_id is unset");
        assert!(
            err.to_string().contains("fail-closed"),
            "unexpected error: {err}"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(
            direct_hits.load(Ordering::SeqCst),
            0,
            "CentralClient with FabricBridge must never fall back to direct TCP"
        );

        srv.abort();
        fb.shutdown().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn central_client_with_fabric_sends_signed_https_request_with_base_path_over_berth_bhe1() {
        use boring::asn1::Asn1Time;
        use boring::hash::MessageDigest;
        use boring::pkey::PKey;
        use boring::rsa::Rsa;
        use boring::ssl::{SslAcceptor, SslMethod};
        use boring::x509::extension::SubjectAlternativeName;
        use boring::x509::{X509Builder, X509NameBuilder};
        use fabric_proto::{
            DataplaneCapabilityStatus, DialTrunkRequest, DialTrunkResponse, HealthResponse,
            HttpResponse, PlanTrunkRequest, PlanTrunkResponse, RegisterBusinessResponse,
            TrunkCipherDto, TrunkPlannedPath, read_http_request, write_http_response,
        };
        use tokio::net::UnixListener;

        // Generate ephemeral X.509 cert for SAN `DNS:berth.test` so tokio-rustls verifies real TLS 1.3!
        let rsa = Rsa::generate(2048).unwrap();
        let pkey = PKey::from_rsa(rsa).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "berth.test").unwrap();
        let name = name.build();
        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&pkey).unwrap();
        builder.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
        builder.set_not_after(&Asn1Time::days_from_now(7).unwrap()).unwrap();
        let san = SubjectAlternativeName::new()
            .dns("berth.test")
            .build(&builder.x509v3_context(None, None))
            .unwrap();
        builder.append_extension(&san).unwrap();
        builder.sign(&pkey, MessageDigest::sha256()).unwrap();
        let cert = builder.build();
        let cert_der = cert.to_der().unwrap();

        let mut acceptor_builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        acceptor_builder
            .set_min_proto_version(Some(boring::ssl::SslVersion::TLS1_3))
            .unwrap();
        acceptor_builder.set_private_key(&pkey).unwrap();
        acceptor_builder.set_certificate(&cert).unwrap();
        let acceptor = Arc::new(acceptor_builder.build());

        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(cert_der))
            .unwrap();
        let tls_connector = build_central_tls_connector_with_roots(roots).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let ctrl_sock = dir.path().join("fabricd.sock");
        let data_sock = dir.path().join("trunk-data.sock");
        let ctrl_ln = UnixListener::bind(&ctrl_sock).unwrap();
        let data_ln = UnixListener::bind(&data_sock).unwrap();

        let captured_tag = Arc::new(tokio::sync::Mutex::new(String::new()));
        let captured_dst = Arc::new(tokio::sync::Mutex::new(String::new()));
        let captured_path = Arc::new(tokio::sync::Mutex::new(String::new()));

        let key = SigningKey::from_bytes(&[12u8; 32]);
        let verifying_key = key.verifying_key();

        let data_path_c = Arc::clone(&captured_path);
        let acceptor_c = Arc::clone(&acceptor);
        let data_task = tokio::spawn(async move {
            let (mut s, _) = data_ln.accept().await.unwrap();
            let mut line = Vec::new();
            let mut b = [0u8; 1];
            while s.read_exact(&mut b).await.is_ok() {
                line.push(b[0]);
                if b[0] == b'\n' {
                    break;
                }
            }
            assert!(line.starts_with(b"HFT1-ATTACH "));
            s.write_all(b"OK\n").await.unwrap();

            // Terminate real TLS over the trunk stream and verify the exact Ed25519 request
            // signature against the received HTTP method, path, timestamp, and body (matching Central).
            let mut tls_srv = tokio_boring::accept(&acceptor_c, s).await.unwrap();
            let mut buf = vec![0u8; 8192];
            let n = tls_srv.read(&mut buf).await.unwrap();
            let raw = &buf[..n];
            let sep = raw
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .expect("HTTP header/body separator");
            let head = std::str::from_utf8(&raw[..sep]).unwrap();
            let body_slice = &raw[sep + 4..];
            let mut lines = head.lines();
            let first_line = lines.next().unwrap_or("").to_string();
            *data_path_c.lock().await = first_line.clone();
            let parts: Vec<&str> = first_line.split_whitespace().collect();
            assert_eq!(parts[0], "POST");
            assert_eq!(parts[1], "/api/v1/internal/edge/grant-slice");

            let mut hdr_node_id = None;
            let mut hdr_ts = None;
            let mut hdr_sig = None;
            for l in lines {
                if let Some((k, v)) = l.split_once(':') {
                    let kl = k.trim().to_ascii_lowercase();
                    let vt = v.trim();
                    if kl == HEADER_NODE_ID.to_ascii_lowercase() {
                        hdr_node_id = Some(vt.parse::<i64>().unwrap());
                    } else if kl == HEADER_NODE_TIMESTAMP.to_ascii_lowercase() {
                        hdr_ts = Some(vt.parse::<i64>().unwrap());
                    } else if kl == HEADER_NODE_SIGNATURE.to_ascii_lowercase() {
                        hdr_sig = Some(vt.to_string());
                    }
                }
            }
            crate::proto::verify_node_request(
                &verifying_key,
                hdr_node_id.expect("node id header"),
                parts[0],
                parts[1],
                hdr_ts.expect("ts header"),
                body_slice,
                hdr_sig.as_deref().expect("sig header"),
                now_unix(),
            )
            .expect("Ed25519 signature over berth.bhe1 must match Central verification");

            let body = r#"{"code":0,"data":{"slice_id":"bhe1-slice","granted_bytes":4096}}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            tls_srv.write_all(resp.as_bytes()).await.unwrap();
            tls_srv.flush().await.unwrap();
        });

        let tag_c = Arc::clone(&captured_tag);
        let dst_c = Arc::clone(&captured_dst);
        let data_ep = format!("unix://{}", data_sock.display());
        let ctrl_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = ctrl_ln.accept().await {
                let tag_c = Arc::clone(&tag_c);
                let dst_c = Arc::clone(&dst_c);
                let data_ep = data_ep.clone();
                tokio::spawn(async move {
                    let Ok(req) = read_http_request(&mut s).await else { return };
                    let resp = match (req.method.as_str(), req.path.as_str()) {
                        ("GET", "/v1/health") => HttpResponse::json(
                            200,
                            serde_json::to_vec(&HealthResponse {
                                status: "ok".into(),
                                node_id: "tencent-sh".into(),
                                version: "0.2.0".into(),
                                protocol: "v1".into(),
                                kernel_fastpath: true,
                                dataplane_name: "splice".into(),
                                capabilities: DataplaneCapabilityStatus::default(),
                                active_businesses: 1,
                                active_routes: 0,
                                replay_ready: true,
                            })
                            .unwrap(),
                        ),
                        ("POST", "/v1/businesses/register") => HttpResponse::json(
                            200,
                            serde_json::to_vec(&RegisterBusinessResponse {
                                lease_id: "lease-bhe1".into(),
                                ttl_secs: 60,
                            })
                            .unwrap(),
                        ),
                        ("POST", "/v1/trunk/plan") => {
                            let preq: PlanTrunkRequest = serde_json::from_slice(&req.body).unwrap();
                            HttpResponse::json(
                                200,
                                serde_json::to_vec(&PlanTrunkResponse {
                                    eligible: true,
                                    dst_node_id: preq.dst_node_id,
                                    service_tag: preq.service_tag,
                                    mode: preq.mode,
                                    selected: Some(TrunkPlannedPath {
                                        manifest_id: "m-bhe1".into(),
                                        manifest_hash_hex: "a".repeat(64),
                                        effective_chain: vec!["tencent-sh".into(), "isvoro-hk".into()],
                                        hop_count: 1,
                                        recommended_cipher: TrunkCipherDto::Auto,
                                        recommended_lanes: 1,
                                        max_lanes: 1,
                                        est_rtt_ms: 40.0,
                                        backup_only: false,
                                        route_generation: 1,
                                        graph_epoch: 1,
                                        expires_at_ms: 9_999_999_999,
                                    }),
                                    alternates: Vec::new(),
                                    error_code: None,
                                    reason: String::new(),
                                })
                                .unwrap(),
                            )
                        }
                        ("POST", "/v1/trunk/dial") => {
                            let dreq: DialTrunkRequest = serde_json::from_slice(&req.body).unwrap();
                            *tag_c.lock().await = dreq.service_tag.clone();
                            *dst_c.lock().await = dreq.dst_node_id.clone();
                            HttpResponse::json(
                                200,
                                serde_json::to_vec(&DialTrunkResponse {
                                    flow_id: "0123456789abcdef0123456789abcdef".into(),
                                    attach_endpoint: data_ep,
                                    attach_ticket: "b".repeat(64),
                                    attach_timeout_ms: 3_000,
                                    channel_binding_hex: "c".repeat(64),
                                    effective_chain: vec!["tencent-sh".into(), "isvoro-hk".into()],
                                    mode: dreq.mode,
                                    cipher: TrunkCipherDto::Aes128Gcm,
                                    route_generation: 1,
                                })
                                .unwrap(),
                            )
                        }
                        _ => HttpResponse::json(200, b"{}".to_vec()),
                    };
                    let _ = write_http_response(&mut s, &resp).await;
                });
            }
        });

        let fcfg = crate::fabric::FabricIntegrationConfig {
            enabled: Some(true),
            trunk_enabled: true,
            socket: ctrl_sock.to_string_lossy().into_owned(),
            trunk_mgmt_peer_node_id: Some("isvoro-hk".into()),
            ..Default::default()
        };
        let fb = FabricBridge::start_with_timing(
            fcfg,
            2,
            "tencent-sh",
            Duration::from_secs(2),
            Duration::from_secs(30),
        )
        .await
        .expect("bridge");

        // Non-resolvable host `berth.test` proves real TLS 1.3 + Ed25519 auth exclusively
        // over the UDS HarborFabric berth.bhe1 trunk!
        let cli = CentralClient::new_with_fabric_and_tls(
            "https://berth.test",
            2,
            key,
            Some(Arc::clone(&fb)),
            tls_connector,
        )
        .unwrap();
        let (sid, bytes, exp) = cli.request_grant_slice(7, 4096, "op-bhe1").await.unwrap();
        assert_eq!(sid, "bhe1-slice");
        assert_eq!(bytes, 4096);
        assert_eq!(exp, 0);
        assert_eq!(*captured_tag.lock().await, "berth.bhe1");
        assert_eq!(*captured_dst.lock().await, "isvoro-hk");
        assert!(
            captured_path
                .lock()
                .await
                .contains("POST /api/v1/internal/edge/grant-slice HTTP/1.1"),
            "unexpected path: {}",
            *captured_path.lock().await
        );

        data_task.await.unwrap();
        ctrl_task.abort();
        fb.shutdown().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn central_fabric_error_chain_formats_underlying_cause_without_leaking_secrets() {
        use fabric_proto::{
            DataplaneCapabilityStatus, HealthResponse, HttpResponse, PlanTrunkResponse,
            RegisterBusinessResponse, read_http_request, write_http_response,
        };
        use tokio::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let ctrl_sock = dir.path().join("fabricd-err-chain.sock");
        let ctrl_ln = UnixListener::bind(&ctrl_sock).unwrap();

        let root_cause = "no healthy physical path to isvoro-hk (carrier probe timeout)";
        let secret_fabric_token = "secret-fabric-auth-token-9f8e7d6c5b4a";
        let root_cause_c = root_cause.to_string();

        let ctrl_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = ctrl_ln.accept().await {
                let root_cause_c = root_cause_c.clone();
                tokio::spawn(async move {
                    let Ok(req) = read_http_request(&mut s).await else { return };
                    let resp = match (req.method.as_str(), req.path.as_str()) {
                        ("GET", "/v1/health") => HttpResponse::json(
                            200,
                            serde_json::to_vec(&HealthResponse {
                                status: "ok".into(),
                                node_id: "houston-vm103".into(),
                                version: "0.2.0".into(),
                                protocol: "v1".into(),
                                kernel_fastpath: true,
                                dataplane_name: "splice".into(),
                                capabilities: DataplaneCapabilityStatus::default(),
                                active_businesses: 1,
                                active_routes: 0,
                                replay_ready: true,
                            })
                            .unwrap(),
                        ),
                        ("POST", "/v1/businesses/register") => HttpResponse::json(
                            200,
                            serde_json::to_vec(&RegisterBusinessResponse {
                                lease_id: "lease-err-chain".into(),
                                ttl_secs: 60,
                            })
                            .unwrap(),
                        ),
                        ("POST", "/v1/trunk/plan") => HttpResponse::json(
                            200,
                            serde_json::to_vec(&PlanTrunkResponse {
                                eligible: false,
                                dst_node_id: "isvoro-hk".into(),
                                service_tag: "berth.bhe1".into(),
                                mode: TrunkProtectionMode::E2eTls13,
                                selected: None,
                                alternates: Vec::new(),
                                error_code: Some(fabric_proto::TrunkErrorCode::TrunkUnavailable),
                                reason: root_cause_c,
                            })
                            .unwrap(),
                        ),
                        _ => HttpResponse::json(200, b"{}".to_vec()),
                    };
                    let _ = write_http_response(&mut s, &resp).await;
                });
            }
        });

        let fcfg = crate::fabric::FabricIntegrationConfig {
            enabled: Some(true),
            trunk_enabled: true,
            socket: ctrl_sock.to_string_lossy().into_owned(),
            auth_token: secret_fabric_token.into(),
            trunk_mgmt_peer_node_id: Some("isvoro-hk".into()),
            ..Default::default()
        };
        let fb = FabricBridge::start_with_timing(
            fcfg,
            103,
            "houston-vm103",
            Duration::from_secs(2),
            Duration::from_secs(30),
        )
        .await
        .expect("bridge");

        let key = SigningKey::from_bytes(&[0x42u8; 32]);
        let cli = CentralClient::new_with_fabric(
            "https://berth.test",
            103,
            key,
            Some(Arc::clone(&fb)),
        )
        .unwrap();

        let hb_err = cli
            .heartbeat_snapshot()
            .await
            .expect_err("heartbeat must fail when fabricd reports no healthy path");
        let shallow = format!("{hb_err}");
        let full_chain = format!("{hb_err:#}");
        assert!(
            shallow.contains("central HarborFabric trunk dial"),
            "outer context missing: {shallow}"
        );
        assert!(
            !shallow.contains(root_cause),
            "regression check: Display without # swallows root cause: {shallow}"
        );
        assert!(
            full_chain.contains("central HarborFabric trunk dial")
                && full_chain.contains(root_cause),
            "alternate Display {{e:#}} must include outer context and fabricd root cause: {full_chain}"
        );

        let poll_err = cli
            .poll_oauth_tasks(1)
            .await
            .expect_err("oauth long-poll must fail with fabricd root cause");
        let poll_chain = format!("{poll_err:#}");
        assert!(
            poll_chain.contains("/api/v1/internal/edge/oauth-tasks")
                && poll_chain.contains(root_cause),
            "oauth long-poll {{e:#}} must include path and fabricd root cause: {poll_chain}"
        );

        let cred_err = cli
            .fetch_upstream_credential("lease-1", 30)
            .await
            .expect_err("credential lookup must propagate root cause");
        let permit_err = cli
            .acquire_account_permit("lease-1", 30, "op-1")
            .await
            .expect_err("permit acquire must propagate root cause");
        let refresh_err = cli
            .refresh_account_permit("lease-1", 30, 0, "op-1")
            .await
            .expect_err("permit refresh must propagate root cause");

        for rendered in [
            &full_chain,
            &poll_chain,
            &cred_err.to_string(),
            &permit_err.to_string(),
            &refresh_err.to_string(),
        ] {
            assert!(
                rendered.contains(root_cause),
                "expected underlying fabricd root cause in: {rendered}"
            );
            assert!(
                !rendered.contains(secret_fabric_token)
                    && !rendered.contains("Bearer ")
                    && !rendered.contains(HEADER_NODE_SIGNATURE)
                    && !rendered.contains("X-Fabric-Token"),
                "formatted error chain must never leak secrets/tokens: {rendered}"
            );
        }

        ctrl_task.abort();
        fb.shutdown().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fabric_h1_pool_reuses_trunk_recovers_stale_eof_and_rejects_tls12_only() {
        use boring::asn1::Asn1Time;
        use boring::hash::MessageDigest;
        use boring::pkey::PKey;
        use boring::rsa::Rsa;
        use boring::ssl::{SslAcceptor, SslMethod};
        use boring::x509::extension::SubjectAlternativeName;
        use boring::x509::{X509Builder, X509NameBuilder};
        use fabric_proto::{
            DataplaneCapabilityStatus, DialTrunkRequest, DialTrunkResponse, HealthResponse,
            HttpResponse, PlanTrunkRequest, PlanTrunkResponse, RegisterBusinessResponse,
            TrunkCipherDto, TrunkPlannedPath, read_http_request, write_http_response,
        };
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::UnixListener;

        let rsa = Rsa::generate(2048).unwrap();
        let pkey = PKey::from_rsa(rsa).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "berth.test").unwrap();
        let name = name.build();
        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&pkey).unwrap();
        builder.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
        builder.set_not_after(&Asn1Time::days_from_now(7).unwrap()).unwrap();
        let san = SubjectAlternativeName::new()
            .dns("berth.test")
            .build(&builder.x509v3_context(None, None))
            .unwrap();
        builder.append_extension(&san).unwrap();
        builder.sign(&pkey, MessageDigest::sha256()).unwrap();
        let cert = builder.build();
        let cert_der = cert.to_der().unwrap();

        let mut acc_tls13 = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        acc_tls13
            .set_min_proto_version(Some(boring::ssl::SslVersion::TLS1_3))
            .unwrap();
        acc_tls13.set_private_key(&pkey).unwrap();
        acc_tls13.set_certificate(&cert).unwrap();
        let acc_tls13 = Arc::new(acc_tls13.build());

        let mut acc_tls12_only = SslAcceptor::mozilla_modern(SslMethod::tls()).unwrap();
        acc_tls12_only.set_private_key(&pkey).unwrap();
        acc_tls12_only.set_certificate(&cert).unwrap();
        let acc_tls12_only = Arc::new(acc_tls12_only.build());

        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(cert_der))
            .unwrap();
        let tls_connector = build_central_tls_connector_with_roots(roots).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let ctrl_sock = dir.path().join("fabricd-pool.sock");
        let data_sock = dir.path().join("trunk-data-pool.sock");
        let ctrl_ln = UnixListener::bind(&ctrl_sock).unwrap();
        let data_ln = UnixListener::bind(&data_sock).unwrap();

        let dial_count = Arc::new(AtomicUsize::new(0));
        let dial_count_c = Arc::clone(&dial_count);
        let req_count = Arc::new(AtomicUsize::new(0));
        let req_count_c = Arc::clone(&req_count);
        let acc_tls13_c = Arc::clone(&acc_tls13);
        let acc_tls12_c = Arc::clone(&acc_tls12_only);

        // Connection 1 serves 2 keep-alive requests then drops idle socket (stale EOF!).
        // Connection 2 serves 1 keep-alive request cleanly (recovered on retry!).
        // Connection 3 serves TLS 1.2-only (must fail immediately with ProtocolVersion!).
        let data_task = tokio::spawn(async move {
            for conn_idx in 0..3usize {
                let Ok((mut s, _)) = data_ln.accept().await else {
                    break;
                };
                let mut line = Vec::new();
                let mut b = [0u8; 1];
                while s.read_exact(&mut b).await.is_ok() {
                    line.push(b[0]);
                    if b[0] == b'\n' {
                        break;
                    }
                }
                assert!(line.starts_with(b"HFT1-ATTACH "));
                s.write_all(b"OK\n").await.unwrap();

                if conn_idx == 2 {
                    let _ = tokio_boring::accept(&acc_tls12_c, s).await;
                    continue;
                }
                let mut tls_srv = tokio_boring::accept(&acc_tls13_c, s).await.unwrap();
                let serve_n = if conn_idx == 0 { 2 } else { 1 };
                for _ in 0..serve_n {
                    let mut buf = vec![0u8; 8192];
                    let n = tls_srv.read(&mut buf).await.unwrap();
                    assert!(n > 0);
                    let idx = req_count_c.fetch_add(1, Ordering::SeqCst) + 1;
                    let body = format!(
                        r#"{{"code":0,"data":{{"slice_id":"s-{idx}","granted_bytes":4096}}}}"#
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    tls_srv.write_all(resp.as_bytes()).await.unwrap();
                    tls_srv.flush().await.unwrap();
                }
                drop(tls_srv);
            }
        });

        let data_ep = format!("unix://{}", data_sock.display());
        let ctrl_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = ctrl_ln.accept().await {
                let data_ep = data_ep.clone();
                let dial_count_c = Arc::clone(&dial_count_c);
                tokio::spawn(async move {
                    let Ok(req) = read_http_request(&mut s).await else {
                        return;
                    };
                    let resp = match (req.method.as_str(), req.path.as_str()) {
                        ("GET", "/v1/health") => HttpResponse::json(
                            200,
                            serde_json::to_vec(&HealthResponse {
                                status: "ok".into(),
                                node_id: "tencent-sh".into(),
                                version: "0.2.0".into(),
                                protocol: "v1".into(),
                                kernel_fastpath: true,
                                dataplane_name: "splice".into(),
                                capabilities: DataplaneCapabilityStatus::default(),
                                active_businesses: 1,
                                active_routes: 0,
                                replay_ready: true,
                            })
                            .unwrap(),
                        ),
                        ("POST", "/v1/businesses/register") => HttpResponse::json(
                            200,
                            serde_json::to_vec(&RegisterBusinessResponse {
                                lease_id: "lease-pool".into(),
                                ttl_secs: 60,
                            })
                            .unwrap(),
                        ),
                        ("POST", "/v1/trunk/plan") => {
                            let preq: PlanTrunkRequest = serde_json::from_slice(&req.body).unwrap();
                            HttpResponse::json(
                                200,
                                serde_json::to_vec(&PlanTrunkResponse {
                                    eligible: true,
                                    dst_node_id: preq.dst_node_id,
                                    service_tag: preq.service_tag,
                                    mode: preq.mode,
                                    selected: Some(TrunkPlannedPath {
                                        manifest_id: "m-pool".into(),
                                        manifest_hash_hex: "a".repeat(64),
                                        effective_chain: vec![
                                            "tencent-sh".into(),
                                            "isvoro-hk".into(),
                                        ],
                                        hop_count: 1,
                                        recommended_cipher: TrunkCipherDto::Auto,
                                        recommended_lanes: 1,
                                        max_lanes: 1,
                                        est_rtt_ms: 40.0,
                                        backup_only: false,
                                        route_generation: 1,
                                        graph_epoch: 1,
                                        expires_at_ms: 9_999_999_999,
                                    }),
                                    alternates: Vec::new(),
                                    error_code: None,
                                    reason: String::new(),
                                })
                                .unwrap(),
                            )
                        }
                        ("POST", "/v1/trunk/dial") => {
                            dial_count_c.fetch_add(1, Ordering::SeqCst);
                            let dreq: DialTrunkRequest = serde_json::from_slice(&req.body).unwrap();
                            HttpResponse::json(
                                200,
                                serde_json::to_vec(&DialTrunkResponse {
                                    flow_id: "0123456789abcdef0123456789abcdef".into(),
                                    attach_endpoint: data_ep,
                                    attach_ticket: "b".repeat(64),
                                    attach_timeout_ms: 3_000,
                                    channel_binding_hex: "c".repeat(64),
                                    effective_chain: vec![
                                        "tencent-sh".into(),
                                        "isvoro-hk".into(),
                                    ],
                                    mode: dreq.mode,
                                    cipher: TrunkCipherDto::Aes128Gcm,
                                    route_generation: 1,
                                })
                                .unwrap(),
                            )
                        }
                        _ => HttpResponse::json(200, b"{}".to_vec()),
                    };
                    let _ = write_http_response(&mut s, &resp).await;
                });
            }
        });

        let fcfg = crate::fabric::FabricIntegrationConfig {
            enabled: Some(true),
            trunk_enabled: true,
            socket: ctrl_sock.to_string_lossy().into_owned(),
            trunk_mgmt_peer_node_id: Some("isvoro-hk".into()),
            ..Default::default()
        };
        let fb = FabricBridge::start_with_timing(
            fcfg,
            2,
            "tencent-sh",
            Duration::from_secs(2),
            Duration::from_secs(30),
        )
        .await
        .expect("bridge");

        let cli = CentralClient::new_with_fabric_and_tls(
            "https://berth.test",
            2,
            SigningKey::from_bytes(&[15u8; 32]),
            Some(Arc::clone(&fb)),
            tls_connector,
        )
        .unwrap();

        // Requests 1 and 2 MUST share ONE single persistent keep-alive trunk!
        let (s1, _, _) = cli.request_grant_slice(7, 4096, "op-1").await.unwrap();
        let (s2, _, _) = cli.request_grant_slice(7, 4096, "op-2").await.unwrap();
        assert_eq!(s1, "s-1");
        assert_eq!(s2, "s-2");
        assert_eq!(
            dial_count.load(Ordering::SeqCst),
            1,
            "two sequential RPCs must reuse a single pooled keep-alive trunk"
        );

        // Server closed conn 1 after 2nd reply; give FIN a moment to arrive, then 3rd RPC MUST recover via 1 redial!
        tokio::time::sleep(Duration::from_millis(40)).await;
        let (s3, _, _) = cli.request_grant_slice(7, 4096, "op-3").await.unwrap();
        assert_eq!(s3, "s-3");
        assert_eq!(
            dial_count.load(Ordering::SeqCst),
            2,
            "stale keep-alive EOF must transparently evict and redial exactly once"
        );

        // Connection 2 also closed after 1 reply; connection 3 is TLS 1.2-only -> MUST fail immediately with ProtocolVersion (dial_count == 3, no retry!).
        tokio::time::sleep(Duration::from_millis(40)).await;
        let err = cli
            .request_grant_slice(7, 4096, "op-4")
            .await
            .expect_err("TLS 1.2-only server must be rejected");
        assert!(
            err.to_string().contains("ProtocolVersion"),
            "expected TLS ProtocolVersion rejection, got: {err}"
        );
        assert_eq!(
            dial_count.load(Ordering::SeqCst),
            3,
            "non-transient TLS ProtocolVersion alert must not trigger blind retries"
        );

        data_task.await.unwrap();
        ctrl_task.abort();
        fb.shutdown().await;
    }

    #[tokio::test]
    async fn flush_usage_outbox_merges_rejected_ids_and_oauth_poll_passes_limit_and_outcome() {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let seen_poll_uri = Arc::new(tokio::sync::Mutex::new(String::new()));
        let seen_poll_uri_c = Arc::clone(&seen_poll_uri);

        let srv = tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut sock, _)) = ln.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let uri = first_line.split_whitespace().nth(1).unwrap_or("");
                let body = if uri.starts_with("/api/v1/internal/edge/usage-outbox") {
                    r#"{"code":0,"data":{"acked_receipt_ids":["r-ok"],"rejected_receipt_ids":["r-bad"]}}"#.to_string()
                } else if uri.starts_with("/api/v1/internal/edge/oauth-tasks?") {
                    *seen_poll_uri_c.lock().await = uri.to_string();
                    r#"{"code":0,"data":{"tasks":[{"task_id":"t-1","deadline_unix_ms":1900000000000}]}}"#.to_string()
                } else if uri.ends_with("/t-late/complete") {
                    r#"{"code":0,"data":{"completion_outcome":"expired_late"}}"#.to_string()
                } else {
                    r#"{"code":0,"data":{"completion_outcome":"duplicate"}}"#.to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let cli = CentralClient::new(
            &format!("http://{addr}"),
            10,
            SigningKey::from_bytes(&[21u8; 32]),
        )
        .unwrap();

        let acked = cli
            .flush_usage_outbox(vec![crate::proto::UsageReceipt {
                receipt_id: "r-ok".into(),
                node_id: 10,
                lease_id: "l-1".into(),
                grant_id: 1,
                user_id: 1,
                api_key_id: 1,
                account_id: 1,
                work_session_id: 1,
                platform: "anthropic".into(),
                model: String::new(),
                stream: false,
                input_tokens: 0,
                output_tokens: 0,
                cache_creation_tokens: 0,
                cache_read_tokens: 0,
                request_count: 1,
                ingress_bytes: 10,
                egress_bytes: 20,
                total_bytes: 30,
                status_code: 200,
                ttft_ms: 5,
                duration_ms: 10,
                created_at: now_unix(),
            }])
            .await
            .unwrap();
        assert_eq!(acked, vec!["r-ok".to_string(), "r-bad".to_string()]);

        let tasks = cli.poll_oauth_tasks_with_limit(5, 3).await.unwrap();
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].deadline_unix_ms, 1_900_000_000_000);
        assert_eq!(
            *seen_poll_uri.lock().await,
            "/api/v1/internal/edge/oauth-tasks?wait=5&limit=3"
        );

        let empty_hdrs = HashMap::new();
        let late = cli
            .complete_oauth_task("t-late", "c-1", 200, &empty_hdrs, "", "", "", None)
            .await
            .unwrap();
        assert_eq!(late, OAuthCompletionOutcome::ExpiredLate);
        let dup = cli
            .complete_oauth_task("t-dup", "c-2", 200, &empty_hdrs, "", "", "", None)
            .await
            .unwrap();
        assert_eq!(dup, OAuthCompletionOutcome::Duplicate);

        srv.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fabric_permanent_denial_never_retries_and_idempotent_reset_recovers_immediately() {
        use fabric_proto::{
            DataplaneCapabilityStatus, HealthResponse, HttpResponse, RegisterBusinessResponse,
            read_http_request, write_http_response,
        };
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let ctrl_sock = dir.path().join("fabricd-perm.sock");
        let ctrl_ln = UnixListener::bind(&ctrl_sock).unwrap();

        let plan_calls = Arc::new(AtomicUsize::new(0));
        let plan_calls_c = Arc::clone(&plan_calls);
        let ctrl_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = ctrl_ln.accept().await {
                let pc = Arc::clone(&plan_calls_c);
                tokio::spawn(async move {
                    let Ok(req) = read_http_request(&mut s).await else {
                        return;
                    };
                    let resp = match (req.method.as_str(), req.path.as_str()) {
                        ("GET", "/v1/health") => HttpResponse::json(
                            200,
                            serde_json::to_vec(&HealthResponse {
                                status: "ok".into(),
                                node_id: "tencent-sh".into(),
                                version: "0.2.0".into(),
                                protocol: "v1".into(),
                                kernel_fastpath: true,
                                dataplane_name: "splice".into(),
                                capabilities: DataplaneCapabilityStatus::default(),
                                active_businesses: 1,
                                active_routes: 0,
                                replay_ready: true,
                            })
                            .unwrap(),
                        ),
                        ("POST", "/v1/businesses/register") => HttpResponse::json(
                            200,
                            serde_json::to_vec(&RegisterBusinessResponse {
                                lease_id: "lease-perm".into(),
                                ttl_secs: 60,
                            })
                            .unwrap(),
                        ),
                        ("POST", "/v1/trunk/plan") => {
                            pc.fetch_add(1, Ordering::SeqCst);
                            HttpResponse::json(
                                429,
                                br#"{"code":"quota_exhausted","message":"business quota exhausted"}"#
                                    .to_vec(),
                            )
                        }
                        _ => HttpResponse::json(200, b"{}".to_vec()),
                    };
                    let _ = write_http_response(&mut s, &resp).await;
                });
            }
        });

        let fcfg = crate::fabric::FabricIntegrationConfig {
            enabled: Some(true),
            trunk_enabled: true,
            socket: ctrl_sock.to_string_lossy().into_owned(),
            trunk_mgmt_peer_node_id: Some("isvoro-hk".into()),
            ..Default::default()
        };
        let fb = FabricBridge::start_with_timing(
            fcfg,
            2,
            "tencent-sh",
            Duration::from_secs(2),
            Duration::from_secs(30),
        )
        .await
        .expect("bridge");

        let cli = CentralClient::new_with_fabric(
            "https://berth.test",
            2,
            SigningKey::from_bytes(&[16u8; 32]),
            Some(Arc::clone(&fb)),
        )
        .unwrap();

        let err = cli
            .heartbeat_snapshot()
            .await
            .expect_err("QuotaExhausted must fail closed immediately");
        assert!(
            format!("{err:#}").contains("quota"),
            "expected quota error chain, got: {err:#}"
        );
        assert_eq!(
            plan_calls.load(Ordering::SeqCst),
            1,
            "non-retryable FabricError::QuotaExhausted must NOT retry"
        );

        // Verify typed Retry-After clamping bounds (P2 #1).
        let mut hm = HeaderMap::new();
        hm.insert(http::header::RETRY_AFTER, http::HeaderValue::from_static("0"));
        assert_eq!(parse_retry_after_header(&hm), Some(Duration::from_secs(1)));
        hm.insert(http::header::RETRY_AFTER, http::HeaderValue::from_static("999"));
        assert_eq!(parse_retry_after_header(&hm), Some(Duration::from_secs(60)));
        hm.insert(http::header::RETRY_AFTER, http::HeaderValue::from_static("5"));
        assert_eq!(parse_retry_after_header(&hm), Some(Duration::from_secs(5)));

        ctrl_task.abort();
        fb.shutdown().await;
    }

    #[tokio::test]
    async fn direct_http_transport_enforces_lane_active_semaphore_bound() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let active = Arc::new(AtomicUsize::new(0));
        let max_seen = Arc::new(AtomicUsize::new(0));
        let active_c = Arc::clone(&active);
        let max_seen_c = Arc::clone(&max_seen);

        let srv = tokio::spawn(async move {
            while let Ok((mut sock, _)) = ln.accept().await {
                let a = Arc::clone(&active_c);
                let m = Arc::clone(&max_seen_c);
                tokio::spawn(async move {
                    let cur = a.fetch_add(1, Ordering::SeqCst) + 1;
                    m.fetch_max(cur, Ordering::SeqCst);
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    tokio::time::sleep(Duration::from_millis(60)).await;
                    let body = r#"{"code":0,"data":{"tasks":[]}}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    a.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });

        let cli = Arc::new(
            CentralClient::new(
                &format!("http://{addr}"),
                10,
                SigningKey::from_bytes(&[22u8; 32]),
            )
            .unwrap(),
        );
        // Launch 8 concurrent LongPoll-lane requests (limit = FABRIC_LONG_POLL_MAX_ACTIVE = 4).
        let mut hs = Vec::new();
        for _ in 0..8 {
            let c = Arc::clone(&cli);
            hs.push(tokio::spawn(async move {
                c.poll_oauth_tasks_with_limit(1, 1).await
            }));
        }
        for h in hs {
            assert!(h.await.unwrap().is_ok());
        }
        assert!(
            max_seen.load(Ordering::SeqCst) <= FABRIC_LONG_POLL_MAX_ACTIVE,
            "direct transport must enforce LongPoll lane concurrency limit ({}), saw {}",
            FABRIC_LONG_POLL_MAX_ACTIVE,
            max_seen.load(Ordering::SeqCst)
        );
        srv.abort();
    }

    #[tokio::test]
    async fn grant_slice_rejects_free_text_exhaustion_and_requires_explicit_reason() {
        let key = SigningKey::from_bytes(&[23u8; 32]);

        // 1) Intermediary returning 403 free-text containing "quota" MUST map to Unavailable (NOT QuotaExhausted!).
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            for body in [
                r#"{"message":"quota service unavailable"}"#,
                r#"{"reason":"LANDING_GRANT_QUOTA_EXHAUSTED","message":"quota reached"}"#,
                r#"{"reason":"LANDING_GRANT_EXPIRED","message":"expired"}"#,
            ] {
                let Ok((mut s, _)) = ln.accept().await else { break };
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });
        let cli = CentralClient::new(&format!("http://{addr}"), 10, key).unwrap();

        let err_freetext = cli
            .request_grant_slice(7, 4096, "op-ft")
            .await
            .expect_err("free-text 403 must fail");
        assert!(
            matches!(err_freetext, GrantSliceError::Unavailable(_)),
            "free-text 403 with 'quota' must be Unavailable (never QuotaExhausted!), got: {err_freetext:?}"
        );

        let err_exhausted = cli
            .request_grant_slice(7, 4096, "op-ex")
            .await
            .expect_err("explicit quota exhaustion must fail");
        assert!(matches!(err_exhausted, GrantSliceError::QuotaExhausted(403, _)));

        let err_expired = cli
            .request_grant_slice(7, 4096, "op-exp")
            .await
            .expect_err("explicit expiry must fail");
        assert!(matches!(err_expired, GrantSliceError::Expired(403, _)));

        srv.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn acquire_account_permit_over_pooled_fabric_surfaces_ambiguity_instead_of_hiding_reset_behind_retry() {
        use boring::asn1::Asn1Time;
        use boring::hash::MessageDigest;
        use boring::pkey::PKey;
        use boring::rsa::Rsa;
        use boring::ssl::{SslAcceptor, SslMethod};
        use boring::x509::extension::SubjectAlternativeName;
        use boring::x509::{X509Builder, X509NameBuilder};
        use fabric_proto::{
            DataplaneCapabilityStatus, DialTrunkRequest, DialTrunkResponse, HealthResponse,
            HttpResponse, PlanTrunkRequest, PlanTrunkResponse, RegisterBusinessResponse,
            TrunkCipherDto, TrunkPlannedPath, read_http_request, write_http_response,
        };
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::UnixListener;

        let rsa = Rsa::generate(2048).unwrap();
        let pkey = PKey::from_rsa(rsa).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "berth.test").unwrap();
        let name = name.build();
        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&pkey).unwrap();
        builder.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
        builder.set_not_after(&Asn1Time::days_from_now(7).unwrap()).unwrap();
        let san = SubjectAlternativeName::new()
            .dns("berth.test")
            .build(&builder.x509v3_context(None, None))
            .unwrap();
        builder.append_extension(&san).unwrap();
        builder.sign(&pkey, MessageDigest::sha256()).unwrap();
        let cert = builder.build();
        let cert_der = cert.to_der().unwrap();

        let mut acc = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        acc.set_min_proto_version(Some(boring::ssl::SslVersion::TLS1_3))
            .unwrap();
        acc.set_private_key(&pkey).unwrap();
        acc.set_certificate(&cert).unwrap();
        let acc = Arc::new(acc.build());

        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(cert_der))
            .unwrap();
        let tls_connector = build_central_tls_connector_with_roots(roots).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let ctrl_sock = dir.path().join("fabricd-perm-reset.sock");
        let data_sock = dir.path().join("trunk-perm-reset.sock");
        let ctrl_ln = UnixListener::bind(&ctrl_sock).unwrap();
        let data_ln = UnixListener::bind(&data_sock).unwrap();

        let dial_count = Arc::new(AtomicUsize::new(0));
        let dial_count_c = Arc::clone(&dial_count);

        // Connection 1 serves 1 keep-alive grant-slice, then reads the 2nd request (acquire_account_permit)
        // and drops the TLS stream BEFORE replying (simulating mid-response reset after Central committed!).
        // If acquire_account_permit secretly retried on Connection 2 (which returns 403), the outer guard
        // would falsely see 403 instead of Unavailable! With PreSendOnly, dial_count MUST stay 1 and
        // acquire_account_permit MUST return PermitError::Unavailable!
        let data_task = tokio::spawn(async move {
            for conn_idx in 0..2usize {
                let Ok((mut s, _)) = data_ln.accept().await else { break };
                let mut line = Vec::new();
                let mut b = [0u8; 1];
                while s.read_exact(&mut b).await.is_ok() {
                    line.push(b[0]);
                    if b[0] == b'\n' {
                        break;
                    }
                }
                s.write_all(b"OK\n").await.unwrap();
                let mut tls_srv = tokio_boring::accept(&acc, s).await.unwrap();
                if conn_idx == 0 {
                    let mut buf = vec![0u8; 8192];
                    let _ = tls_srv.read(&mut buf).await.unwrap();
                    let body = r#"{"code":0,"data":{"slice_id":"s-prime","granted_bytes":4096}}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    tls_srv.write_all(resp.as_bytes()).await.unwrap();
                    tls_srv.flush().await.unwrap();

                    // Read the acquire_account_permit request, then drop without sending response!
                    let _ = tls_srv.read(&mut buf).await;
                    drop(tls_srv);
                } else {
                    let mut buf = vec![0u8; 8192];
                    let _ = tls_srv.read(&mut buf).await;
                    let resp = "HTTP/1.1 403 Forbidden\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
                    let _ = tls_srv.write_all(resp.as_bytes()).await;
                    drop(tls_srv);
                }
            }
        });

        let data_ep = format!("unix://{}", data_sock.display());
        let ctrl_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = ctrl_ln.accept().await {
                let data_ep = data_ep.clone();
                let dc = Arc::clone(&dial_count_c);
                tokio::spawn(async move {
                    let Ok(req) = read_http_request(&mut s).await else { return };
                    let resp = match (req.method.as_str(), req.path.as_str()) {
                        ("GET", "/v1/health") => HttpResponse::json(
                            200,
                            serde_json::to_vec(&HealthResponse {
                                status: "ok".into(),
                                node_id: "tencent-sh".into(),
                                version: "0.2.0".into(),
                                protocol: "v1".into(),
                                kernel_fastpath: true,
                                dataplane_name: "splice".into(),
                                capabilities: DataplaneCapabilityStatus::default(),
                                active_businesses: 1,
                                active_routes: 0,
                                replay_ready: true,
                            })
                            .unwrap(),
                        ),
                        ("POST", "/v1/businesses/register") => HttpResponse::json(
                            200,
                            serde_json::to_vec(&RegisterBusinessResponse {
                                lease_id: "lease-pr".into(),
                                ttl_secs: 60,
                            })
                            .unwrap(),
                        ),
                        ("POST", "/v1/trunk/plan") => {
                            let preq: PlanTrunkRequest = serde_json::from_slice(&req.body).unwrap();
                            HttpResponse::json(
                                200,
                                serde_json::to_vec(&PlanTrunkResponse {
                                    eligible: true,
                                    dst_node_id: preq.dst_node_id,
                                    service_tag: preq.service_tag,
                                    mode: preq.mode,
                                    selected: Some(TrunkPlannedPath {
                                        manifest_id: "m-pr".into(),
                                        manifest_hash_hex: "a".repeat(64),
                                        effective_chain: vec!["tencent-sh".into(), "isvoro-hk".into()],
                                        hop_count: 1,
                                        recommended_cipher: TrunkCipherDto::Auto,
                                        recommended_lanes: 1,
                                        max_lanes: 1,
                                        est_rtt_ms: 40.0,
                                        backup_only: false,
                                        route_generation: 1,
                                        graph_epoch: 1,
                                        expires_at_ms: 9_999_999_999,
                                    }),
                                    alternates: Vec::new(),
                                    error_code: None,
                                    reason: String::new(),
                                })
                                .unwrap(),
                            )
                        }
                        ("POST", "/v1/trunk/dial") => {
                            dc.fetch_add(1, Ordering::SeqCst);
                            let dreq: DialTrunkRequest = serde_json::from_slice(&req.body).unwrap();
                            HttpResponse::json(
                                200,
                                serde_json::to_vec(&DialTrunkResponse {
                                    flow_id: "0123456789abcdef0123456789abcdef".into(),
                                    attach_endpoint: data_ep,
                                    attach_ticket: "b".repeat(64),
                                    attach_timeout_ms: 3_000,
                                    channel_binding_hex: "c".repeat(64),
                                    effective_chain: vec!["tencent-sh".into(), "isvoro-hk".into()],
                                    mode: dreq.mode,
                                    cipher: TrunkCipherDto::Aes128Gcm,
                                    route_generation: 1,
                                })
                                .unwrap(),
                            )
                        }
                        _ => HttpResponse::json(200, b"{}".to_vec()),
                    };
                    let _ = write_http_response(&mut s, &resp).await;
                });
            }
        });

        let fcfg = crate::fabric::FabricIntegrationConfig {
            enabled: Some(true),
            trunk_enabled: true,
            socket: ctrl_sock.to_string_lossy().into_owned(),
            trunk_mgmt_peer_node_id: Some("isvoro-hk".into()),
            ..Default::default()
        };
        let fb = FabricBridge::start_with_timing(
            fcfg,
            2,
            "tencent-sh",
            Duration::from_secs(2),
            Duration::from_secs(30),
        )
        .await
        .expect("bridge");

        let cli = CentralClient::new_with_fabric_and_tls(
            "https://berth.test",
            2,
            SigningKey::from_bytes(&[24u8; 32]),
            Some(Arc::clone(&fb)),
            tls_connector,
        )
        .unwrap();

        // Prime Interactive keep-alive pool with 1 successful grant-slice on Conn 1.
        let _ = cli.request_grant_slice(7, 4096, "op-prime").await.unwrap();
        assert_eq!(dial_count.load(Ordering::SeqCst), 1);

        // acquire_account_permit reuses Conn 1, hits mid-response reset -> MUST return Unavailable
        // with dial_count STILL 1 (NOT silently redialing Conn 2 and returning 403!).
        let err = cli
            .acquire_account_permit("lease-1", 30, "op-ambig-fabric")
            .await
            .expect_err("mid-response reset must fail ambiguously");
        assert!(
            matches!(err, PermitError::Unavailable(_)),
            "mid-response Fabric reset must surface PermitError::Unavailable, got: {err:?}"
        );
        assert_eq!(
            dial_count.load(Ordering::SeqCst),
            1,
            "acquire_account_permit must not silently retry post-send reset inside Fabric pool"
        );

        data_task.abort();
        ctrl_task.abort();
        fb.shutdown().await;
    }
}
