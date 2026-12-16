//! Optional, zero-SPOF integration with a local `HarborFabric` (`fabricd`) L4 forwarding daemon.
//!
//! # Architectural Invariants
//! - **100% Safe Rust**: inherits crate-level `#![forbid(unsafe_code)]`.
//! - **Strict Policy vs Mechanism Separation**: `berth-edge` retains ALL L7 and security policy
//!   (BoringSSL+H2 Cage, RPM/TPM admission, WAL, SSRF validation, Ed25519 lease & peer auth).
//!   `HarborFabric` only receives caller-declared `allowed_targets`, `allowed_peers`,
//!   `eligible_links` (`LinkDirection`, `NetworkScope`), and L4 route forwarding registrations.
//! - **Zero Single Point of Failure**: if `fabricd` is absent, unreachable, restarting, or rejects
//!   a route due to hard quota / policy, `FabricBridge` logs a clear warning and returns `None`
//!   so callers transparently fall back to Berth's existing direct dialer.

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
#[cfg(unix)]
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use fabric_proto::{
    DEFAULT_SOCKET_PATH, EligibleLink, FabricClient, FabricClientError, HeartbeatRequest,
    LinkDirection, MAX_ROUTE_ID_LEN, NetworkScope, RegisterBusinessRequest, RegisterRouteRequest,
    StreamDirection, TrafficClass, UnregisterRouteRequest, is_valid_route_id,
};
use futures_util::future::join_all;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, RwLock, Semaphore, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::config::Config;

/// Default local Unix Domain Socket path for `fabricd`.
pub const DEFAULT_FABRIC_SOCKET: &str = DEFAULT_SOCKET_PATH;
/// Default business ID registered by `berth-edge`.
pub const DEFAULT_FABRIC_BUSINESS_ID: &str = "berth-edge";
/// Default human-readable business display name.
pub const DEFAULT_FABRIC_DISPLAY_NAME: &str = "Berth Edge";
/// Default advisory node capacity share (`0..=100`).
pub const DEFAULT_FABRIC_QUOTA_SHARE_PCT: u8 = 50;
/// Default maximum number of cached L4 routes retained before idle-LRU eviction.
pub const DEFAULT_MAX_CACHED_ROUTES: usize = 128;

pub const ENV_FABRIC_SOCKET: &str = "BERTH_FABRIC_SOCKET";
pub const ENV_FABRIC_ENABLED: &str = "BERTH_FABRIC_ENABLED";
pub const ENV_FABRIC_TOKEN: &str = "BERTH_FABRIC_TOKEN";
pub const ENV_FABRIC_PROXY_EGRESS: &str = "BERTH_FABRIC_PROXY_EGRESS";

const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_DEGRADED_BACKOFF: Duration = Duration::from_secs(5);
const DEFAULT_STATUS_POLL_INTERVAL: Duration = Duration::from_secs(5);
const MIN_HEARTBEAT_INTERVAL: Duration = Duration::from_millis(100);
const SHUTDOWN_UNREGISTER_DEADLINE: Duration = Duration::from_secs(2);
const SHUTDOWN_UNREGISTER_CONCURRENCY: usize = 16;
const RESTORE_ROUTE_CONCURRENCY: usize = 8;
const RESTORE_ROUTES_DEADLINE: Duration = Duration::from_secs(5);
const EVICTION_UNREGISTER_TIMEOUT: Duration = Duration::from_millis(500);
const EVICTION_UNREGISTER_CONCURRENCY: usize = 4;

fn default_fabric_socket() -> String {
    DEFAULT_FABRIC_SOCKET.to_owned()
}

fn default_business_id() -> String {
    DEFAULT_FABRIC_BUSINESS_ID.to_owned()
}

fn default_display_name() -> String {
    DEFAULT_FABRIC_DISPLAY_NAME.to_owned()
}

const fn default_quota_share_pct() -> u8 {
    DEFAULT_FABRIC_QUOTA_SHARE_PCT
}

const fn default_max_cached_routes() -> usize {
    DEFAULT_MAX_CACHED_ROUTES
}

/// Optional HarborFabric L4 forwarding integration configuration.
///
/// Backwards-compatible with all existing `berth-edge` YAML configs (`#[serde(default)]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FabricIntegrationConfig {
    /// - `None`: auto-detect (activate only when the local Unix socket exists, or when an explicit
    ///   `http://` control-plane URI is configured).
    /// - `Some(true)`: explicitly enabled (still gracefully falls back if `fabricd` is unreachable).
    /// - `Some(false)`: explicitly disabled.
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Local `fabricd` socket path (`/run/harbor-fabric/fabricd.sock`), `unix:///...`, or
    /// loopback HTTP URI (`http://127.0.0.1:9440`).
    #[serde(default = "default_fabric_socket")]
    pub socket: String,
    /// Optional shared authentication token sent via `RegisterBusinessRequest.auth_token` and
    /// `X-Fabric-Token`.
    #[serde(default)]
    pub auth_token: String,
    /// Registered business identifier (defaults to `"berth-edge"`).
    #[serde(default = "default_business_id")]
    pub business_id: String,
    /// Human-readable display name for operator observability.
    #[serde(default = "default_display_name")]
    pub display_name: String,
    /// Advisory capacity share (`0..=100`) reported to `fabricd`.
    #[serde(default = "default_quota_share_pct")]
    pub quota_share_pct: u8,
    /// Explicit caller-declared target allowlist (`ip:port`, `host:port`, or `"*"`).
    /// When non-empty, passed verbatim to `fabricd` as a hard filter.
    #[serde(default)]
    pub allowed_targets: Vec<String>,
    /// Explicit caller-declared peer allowlist (`node_id`).
    /// When non-empty, passed verbatim to `fabricd` as a hard filter.
    #[serde(default)]
    pub allowed_peers: Vec<String>,
    /// Explicit caller-declared reachability link graph (`LinkDirection`, `NetworkScope`, endpoint).
    /// When non-empty, enforced strictly by `fabricd` without per-route link overrides.
    #[serde(default)]
    pub eligible_links: Vec<EligibleLink>,
    /// Optional logical source node ID override.
    #[serde(default)]
    pub source_node_id: Option<String>,
    /// Default traffic class for Berth L4 routes.
    #[serde(default)]
    pub default_traffic_class: TrafficClass,
    /// Whether arbitrary public-internet outbound egress (`CompatSsrfGuard`, including raw
    /// `CONNECT`) should route through `HarborFabric` after SSRF validation.
    ///
    /// Defaults to `false`: Berth's inter-VPS / management / reverse-tunnel / transit hops route
    /// through `HarborFabric` automatically when `fabricd` is present, while public internet
    /// egress stays direct unless explicitly opted in.
    #[serde(default)]
    pub proxy_egress: bool,
    /// Maximum number of cached L4 routes retained in `FabricBridge` before idle-LRU eviction
    /// unregisters the least-recently-used route from `fabricd` (defaults to `128`).
    #[serde(default = "default_max_cached_routes")]
    pub max_cached_routes: usize,
}

impl Default for FabricIntegrationConfig {
    fn default() -> Self {
        Self {
            enabled: None,
            socket: default_fabric_socket(),
            auth_token: String::new(),
            business_id: default_business_id(),
            display_name: default_display_name(),
            quota_share_pct: default_quota_share_pct(),
            allowed_targets: Vec::new(),
            allowed_peers: Vec::new(),
            eligible_links: Vec::new(),
            source_node_id: None,
            default_traffic_class: TrafficClass::Interactive,
            proxy_egress: false,
            max_cached_routes: default_max_cached_routes(),
        }
    }
}

impl FabricIntegrationConfig {
    /// Applies environment variable overrides (`BERTH_FABRIC_ENABLED`, `BERTH_FABRIC_SOCKET`,
    /// `BERTH_FABRIC_TOKEN`, `BERTH_FABRIC_PROXY_EGRESS`).
    pub fn apply_env_overrides(&mut self) {
        let env_enabled = std::env::var(ENV_FABRIC_ENABLED).ok();
        let env_socket = std::env::var(ENV_FABRIC_SOCKET).ok();
        let env_token = std::env::var(ENV_FABRIC_TOKEN).ok();
        let env_proxy_egress = std::env::var(ENV_FABRIC_PROXY_EGRESS).ok();
        self.apply_env_values(
            env_enabled.as_deref(),
            env_socket.as_deref(),
            env_token.as_deref(),
        );
        self.apply_proxy_egress_env(env_proxy_egress.as_deref());
    }

    /// Deterministic helper applying optional string env overrides without touching process env.
    pub fn apply_env_values(
        &mut self,
        enabled: Option<&str>,
        socket: Option<&str>,
        token: Option<&str>,
    ) {
        if let Some(raw) = enabled {
            let trimmed = raw.trim().to_ascii_lowercase();
            match trimmed.as_str() {
                "" => {}
                "auto" => self.enabled = None,
                "1" | "true" | "yes" | "on" => self.enabled = Some(true),
                "0" | "false" | "no" | "off" => self.enabled = Some(false),
                other => {
                    warn!(
                        env = ENV_FABRIC_ENABLED,
                        value = other,
                        "ignoring unrecognized boolean value; keeping existing setting"
                    );
                }
            }
        }
        if let Some(raw) = socket {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                self.socket = trimmed.to_owned();
            }
        }
        if let Some(raw) = token {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                self.auth_token = trimmed.to_owned();
            }
        }
    }

    /// Deterministic helper applying optional `BERTH_FABRIC_PROXY_EGRESS` override.
    pub fn apply_proxy_egress_env(&mut self, raw: Option<&str>) {
        if let Some(val) = raw {
            let trimmed = val.trim().to_ascii_lowercase();
            match trimmed.as_str() {
                "" => {}
                "1" | "true" | "yes" | "on" => self.proxy_egress = true,
                "0" | "false" | "no" | "off" => self.proxy_egress = false,
                other => {
                    warn!(
                        env = ENV_FABRIC_PROXY_EGRESS,
                        value = other,
                        "ignoring unrecognized boolean value; keeping existing proxy_egress setting"
                    );
                }
            }
        }
    }

    /// Normalizes blank fields to safe defaults and clamps bounds.
    pub fn normalize(&mut self) {
        self.socket = self.socket.trim().to_owned();
        if self.socket.is_empty() {
            self.socket = default_fabric_socket();
        }
        self.auth_token = self.auth_token.trim().to_owned();
        self.business_id = self.business_id.trim().to_owned();
        if self.business_id.is_empty() {
            self.business_id = default_business_id();
        }
        self.display_name = self.display_name.trim().to_owned();
        if self.display_name.is_empty() {
            self.display_name = default_display_name();
        }
        self.quota_share_pct = self.quota_share_pct.min(100);
        self.max_cached_routes = self.max_cached_routes.max(1);
        if let Some(src) = &mut self.source_node_id {
            let trimmed = src.trim().to_owned();
            if trimmed.is_empty() {
                self.source_node_id = None;
            } else {
                *src = trimmed;
            }
        }
    }

    /// Returns `true` if `berth-edge` should initialize `FabricBridge`.
    ///
    /// In auto-detect mode (`enabled == None`), activates only when the configured Unix socket
    /// path exists on disk (or an explicit `http://` control-plane URI was configured).
    pub fn should_activate(&self) -> bool {
        match self.enabled {
            Some(false) => false,
            Some(true) => true,
            None => {
                let sock = self.socket.trim();
                if sock.is_empty() {
                    return false;
                }
                if sock.starts_with("http://") {
                    return true;
                }
                #[cfg(unix)]
                {
                    let path = sock.strip_prefix("unix://").unwrap_or(sock);
                    !path.is_empty() && Path::new(path).exists()
                }
                #[cfg(not(unix))]
                {
                    false
                }
            }
        }
    }

    /// Builds a `FabricClient` for the configured Unix socket path or URI.
    pub fn build_client(&self) -> Result<FabricClient, FabricClientError> {
        let raw = self.socket.trim();
        let client = if raw.starts_with("unix://") || raw.starts_with("http://") {
            FabricClient::connect_uri(raw)?
        } else {
            #[cfg(unix)]
            {
                if raw.is_empty() {
                    return Err(FabricClientError::InvalidUri(raw.to_owned()));
                }
                FabricClient::connect_unix(PathBuf::from(raw))
            }
            #[cfg(not(unix))]
            {
                return Err(FabricClientError::InvalidUri(raw.to_owned()));
            }
        };
        if self.auth_token.is_empty() {
            Ok(client)
        } else {
            Ok(client.with_auth_token(self.auth_token.clone()))
        }
    }

    fn resolve_local_node_id(&self, berth_node_id: i64) -> String {
        if let Some(ref src) = self.source_node_id
            && !src.trim().is_empty()
        {
            return src.trim().to_owned();
        }
        if berth_node_id > 0 {
            format!("berth-node-{berth_node_id}")
        } else {
            self.business_id.clone()
        }
    }

    /// Constructs Berth's declarative `RegisterBusinessRequest` from Berth's own policy.
    ///
    /// ONLY populates `RegisterBusinessRequest.eligible_links` when `self.eligible_links` was
    /// EXPLICITLY configured by the operator. Leaving it empty otherwise allows `fabricd` to
    /// enforce each dynamic/multi-role route's exact per-route `eligible_links` without rejecting
    /// valid transit/reverse-tunnel/management hops on business-level intersection.
    pub fn build_business_request(&self, berth_node_name: &str) -> RegisterBusinessRequest {
        let display_name =
            if self.display_name == DEFAULT_FABRIC_DISPLAY_NAME && !berth_node_name.trim().is_empty()
            {
                format!("{DEFAULT_FABRIC_DISPLAY_NAME} ({})", berth_node_name.trim())
            } else {
                self.display_name.clone()
            };

        let mut req = RegisterBusinessRequest::new(
            self.business_id.clone(),
            display_name,
            self.auth_token.clone(),
        );
        // Strict Policy vs Mechanism Separation: pass operator-declared allowlists verbatim;
        // when unset, declare `"*"` for targets because Berth's own SSRF guard & Ed25519
        // signed-lease verifier authorize every target BEFORE calling `ensure_tcp_route`.
        req.allowed_targets = if self.allowed_targets.is_empty() {
            vec!["*".to_owned()]
        } else {
            self.allowed_targets.clone()
        };
        req.allowed_peers = self.allowed_peers.clone();
        // Only populate business-level `eligible_links` when explicitly configured by the operator.
        req.eligible_links = self.eligible_links.clone();
        req.default_traffic_class = self.default_traffic_class;
        req.quota_share_pct = self.quota_share_pct.min(100);
        req
    }
}

/// Active L4 TCP route handle resolved through `FabricBridge`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedFabricRoute {
    pub route_id: String,
    pub local_listen_addr: SocketAddr,
}

struct CachedRoute {
    local_listen_addr: SocketAddr,
    target_node_id: String,
    target_addr: String,
    direction: LinkDirection,
    scope: NetworkScope,
    last_used_seq: AtomicU64,
}

#[derive(Debug, Clone)]
struct RouteSnapshot {
    route_id: String,
    target_node_id: String,
    target_addr: String,
    direction: LinkDirection,
    scope: NetworkScope,
}

#[derive(Debug, Clone)]
struct LeaseState {
    lease_id: String,
    ttl_secs: u64,
}

struct BridgeState {
    lease: Option<LeaseState>,
    routes: HashMap<String, CachedRoute>,
    degraded_until: Option<Instant>,
    hard_exhausted: bool,
    status_supported: bool,
    shutting_down: bool,
}

/// Manages `berth-edge`'s optional registration, lease heartbeat, bounded LRU L4 TCP route cache,
/// quota hard-exhaustion pre-bypass, and graceful teardown against a local `HarborFabric`
/// (`fabricd`) daemon.
pub struct FabricBridge {
    client: FabricClient,
    config: FabricIntegrationConfig,
    business_req: RegisterBusinessRequest,
    local_node_id: String,
    has_explicit_eligible_links: bool,
    max_cached_routes: usize,
    rpc_timeout: Duration,
    degraded_backoff: Duration,
    lru_clock: AtomicU64,
    state: RwLock<BridgeState>,
    business_lock: Mutex<()>,
    inflight_routes: std::sync::Mutex<HashMap<String, Weak<Mutex<()>>>>,
    shutdown_tx: watch::Sender<bool>,
    heartbeat_task: Mutex<Option<JoinHandle<()>>>,
}

impl fmt::Debug for FabricBridge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FabricBridge")
            .field("endpoint", self.client.endpoint())
            .field("business_id", &self.business_req.business_id)
            .field("local_node_id", &self.local_node_id)
            .field("has_auth_token", &!self.config.auth_token.is_empty())
            .field(
                "has_explicit_eligible_links",
                &self.has_explicit_eligible_links,
            )
            .field("proxy_egress", &self.config.proxy_egress)
            .field("max_cached_routes", &self.max_cached_routes)
            .finish()
    }
}

impl FabricBridge {
    /// Initializes `FabricBridge` if enabled (or auto-detected via an existing local socket).
    ///
    /// NEVER fails `berth-edge` startup: returns `None` when disabled/undetected/invalid URI,
    /// and starts in graceful degraded fallback mode if `fabricd` is temporarily unreachable.
    pub async fn start_if_enabled(cfg: &Config) -> Option<Arc<Self>> {
        let mut fabric_cfg = cfg.fabric.clone();
        fabric_cfg.normalize();
        if !fabric_cfg.should_activate() {
            debug!(
                socket = %fabric_cfg.socket,
                enabled = ?fabric_cfg.enabled,
                "HarborFabric integration inactive; using direct Berth dialer"
            );
            return None;
        }
        Self::start_internal(
            fabric_cfg,
            cfg.node_id,
            &cfg.node_name,
            DEFAULT_RPC_TIMEOUT,
            DEFAULT_DEGRADED_BACKOFF,
        )
        .await
    }

    /// Starts a `FabricBridge` directly from a `FabricIntegrationConfig` (attempting initial
    /// business registration and spawning the background lease heartbeat task).
    pub async fn start(
        fabric_cfg: FabricIntegrationConfig,
        berth_node_id: i64,
        berth_node_name: &str,
    ) -> Option<Arc<Self>> {
        Self::start_internal(
            fabric_cfg,
            berth_node_id,
            berth_node_name,
            DEFAULT_RPC_TIMEOUT,
            DEFAULT_DEGRADED_BACKOFF,
        )
        .await
    }

    /// Internal/testable constructor allowing custom RPC timeout and degraded retry backoff.
    pub async fn start_with_timing(
        fabric_cfg: FabricIntegrationConfig,
        berth_node_id: i64,
        berth_node_name: &str,
        rpc_timeout: Duration,
        degraded_backoff: Duration,
    ) -> Option<Arc<Self>> {
        Self::start_internal(
            fabric_cfg,
            berth_node_id,
            berth_node_name,
            rpc_timeout,
            degraded_backoff,
        )
        .await
    }

    async fn start_internal(
        mut fabric_cfg: FabricIntegrationConfig,
        berth_node_id: i64,
        berth_node_name: &str,
        rpc_timeout: Duration,
        degraded_backoff: Duration,
    ) -> Option<Arc<Self>> {
        fabric_cfg.normalize();
        let client = match fabric_cfg.build_client() {
            Ok(c) => c,
            Err(e) => {
                warn!(
                    socket = %fabric_cfg.socket,
                    error = %e,
                    "invalid HarborFabric socket/URI; falling back to direct dialer"
                );
                return None;
            }
        };

        let local_node_id = fabric_cfg.resolve_local_node_id(berth_node_id);
        let has_explicit_eligible_links = !fabric_cfg.eligible_links.is_empty();
        let max_cached_routes = fabric_cfg.max_cached_routes;
        let business_req = fabric_cfg.build_business_request(berth_node_name);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let effective_rpc_timeout = rpc_timeout.max(Duration::from_millis(50));

        let bridge = Arc::new(Self {
            client,
            config: fabric_cfg,
            business_req,
            local_node_id,
            has_explicit_eligible_links,
            max_cached_routes,
            rpc_timeout: effective_rpc_timeout,
            degraded_backoff: degraded_backoff.max(Duration::from_millis(50)),
            lru_clock: AtomicU64::new(0),
            state: RwLock::new(BridgeState {
                lease: None,
                routes: HashMap::new(),
                degraded_until: None,
                hard_exhausted: false,
                status_supported: true,
                shutting_down: false,
            }),
            business_lock: Mutex::new(()),
            inflight_routes: std::sync::Mutex::new(HashMap::new()),
            shutdown_tx,
            heartbeat_task: Mutex::new(None),
        });

        // Best-effort initial business registration (never fatal on failure).
        {
            let _guard = bridge.business_lock.lock().await;
            let _ = bridge
                .register_business_under_lock(Instant::now() + effective_rpc_timeout)
                .await;
        }

        // Spawn background lease heartbeat + quota status monitor holding a Weak reference so
        // dropping FabricBridge never leaks a detached task even without explicit shutdown().
        let weak = Arc::downgrade(&bridge);
        let handle = tokio::spawn(run_heartbeat_loop(weak, shutdown_rx));
        *bridge.heartbeat_task.lock().await = Some(handle);

        Some(bridge)
    }

    pub fn business_id(&self) -> &str {
        &self.business_req.business_id
    }

    pub fn local_node_id(&self) -> &str {
        &self.local_node_id
    }

    pub fn proxy_egress_enabled(&self) -> bool {
        self.config.proxy_egress
    }

    pub fn max_cached_routes(&self) -> usize {
        self.max_cached_routes
    }

    pub async fn is_registered(&self) -> bool {
        self.state.read().await.lease.is_some()
    }

    pub async fn is_hard_exhausted(&self) -> bool {
        self.state.read().await.hard_exhausted
    }

    pub async fn current_lease_id(&self) -> Option<String> {
        self.state
            .read()
            .await
            .lease
            .as_ref()
            .map(|l| l.lease_id.clone())
    }

    pub async fn active_route_count(&self) -> usize {
        self.state.read().await.routes.len()
    }

    /// Queries `fabricd` `GET /v1/status` and refreshes `BridgeState.hard_exhausted`.
    ///
    /// Returns `Some(hard_exhausted)` on success or `None` if `/v1/status` is unsupported or
    /// temporarily unreachable.
    pub async fn refresh_quota_status(&self) -> Option<bool> {
        self.refresh_quota_status_with_timeout(self.rpc_timeout)
            .await
    }

    async fn refresh_quota_status_with_timeout(&self, timeout: Duration) -> Option<bool> {
        if timeout.is_zero() {
            return None;
        }
        {
            let st = self.state.read().await;
            if st.shutting_down || !st.status_supported {
                return None;
            }
        }
        match tokio::time::timeout(timeout, self.client.status()).await {
            Ok(Ok(status)) => {
                let mut st = self.state.write().await;
                let prev = st.hard_exhausted;
                st.hard_exhausted = status.hard_exhausted;
                if status.hard_exhausted && !prev {
                    warn!(
                        business_id = %self.business_req.business_id,
                        node_id = %status.node_id,
                        effective_billed_bytes = status.effective_billed_bytes,
                        "HarborFabric VPS carrier hard quota exhausted; bypassing fabricd and falling back to direct dialer"
                    );
                } else if !status.hard_exhausted && prev {
                    info!(
                        business_id = %self.business_req.business_id,
                        node_id = %status.node_id,
                        "HarborFabric VPS carrier quota recovered; re-enabling fabricd forwarding"
                    );
                }
                Some(status.hard_exhausted)
            }
            Ok(Err(FabricClientError::Api { status: 404, .. })) => {
                let mut st = self.state.write().await;
                st.status_supported = false;
                None
            }
            Ok(Err(e)) => {
                debug!(
                    business_id = %self.business_req.business_id,
                    error = %e,
                    "HarborFabric /v1/status check failed"
                );
                None
            }
            Err(_) => {
                debug!(
                    business_id = %self.business_req.business_id,
                    timeout_ms = timeout.as_millis(),
                    "HarborFabric /v1/status check timed out"
                );
                None
            }
        }
    }

    /// Ensures an immutable destination-specific L4 TCP forwarding route is registered with
    /// `fabricd` and returns its local loopback listener address (`127.0.0.1:<port>`).
    ///
    /// Returns `None` cleanly whenever `fabricd` is unavailable, shutting down, reports
    /// `hard_exhausted`, or rejects the route, allowing callers to fall back transparently
    /// to dialing `target_addr` directly.
    ///
    /// SECURITY INVARIANT: Callers MUST enforce all Berth SSRF checks, DNS validation, and
    /// cryptographic route/peer authorization BEFORE calling this method.
    pub async fn ensure_tcp_route(
        &self,
        route_id: &str,
        target_node_id: &str,
        target_addr: &str,
        direction: LinkDirection,
        scope: NetworkScope,
    ) -> Option<SocketAddr> {
        let deadline = Instant::now() + self.rpc_timeout;
        self.ensure_tcp_route_until(
            route_id,
            target_node_id,
            target_addr,
            direction,
            scope,
            deadline,
        )
        .await
        .map(|resolved| resolved.local_listen_addr)
    }

    /// Deadline-bounded variant of [`Self::ensure_tcp_route`] returning both the effective
    /// destination-specific `route_id` and its local loopback listener address.
    pub async fn ensure_tcp_route_until(
        &self,
        route_id: &str,
        target_node_id: &str,
        target_addr: &str,
        direction: LinkDirection,
        scope: NetworkScope,
        deadline: Instant,
    ) -> Option<ResolvedFabricRoute> {
        let route_id = route_id.trim();
        let target_node_id = target_node_id.trim();
        let target_addr = target_addr.trim();
        if !is_valid_route_id(route_id) || target_node_id.is_empty() || target_addr.is_empty() {
            warn!(
                route_id,
                target_node_id,
                target_addr,
                "HarborFabric skipping route with invalid identifier or empty target; falling back to direct dial"
            );
            return None;
        }

        // Enforce destination-specific immutable route IDs so a changed concrete `target_addr`
        // (e.g. DNS rotation) ALWAYS registers a new route generation instead of replacing an
        // existing listener and cancelling active relays on the previous IP.
        let effective_route_id = canonical_destination_route_id(
            route_id,
            target_node_id,
            target_addr,
            direction,
            scope,
        );

        // Fast read-locked cache hit / hard_exhausted / degraded short-circuit (zero write-lock
        // and zero cross-route lock contention).
        {
            let st = self.state.read().await;
            if st.shutting_down || st.hard_exhausted {
                return None;
            }
            if st.lease.is_some()
                && let Some(cached) = st.routes.get(&effective_route_id)
                && cached.target_node_id == target_node_id
                && cached.target_addr == target_addr
                && cached.direction == direction
                && cached.scope == scope
            {
                cached
                    .last_used_seq
                    .store(self.next_lru_seq(), Ordering::Relaxed);
                return Some(ResolvedFabricRoute {
                    route_id: effective_route_id,
                    local_listen_addr: cached.local_listen_addr,
                });
            }
            if st.degraded_until.is_some_and(|until| Instant::now() < until) {
                return None;
            }
        }

        let rem = remaining_until(deadline)?;

        // Per-route single-flight coordination: deduplicates concurrent cold dials for the SAME
        // destination without stalling unrelated destinations behind a global lock.
        let route_lock = self.route_coordination_lock(&effective_route_id);
        let Ok(_route_guard) = tokio::time::timeout(rem, route_lock.lock()).await else {
            warn!(
                route_id = %effective_route_id,
                target_addr,
                "timed out waiting for HarborFabric per-route lock; falling back to direct dial"
            );
            return None;
        };

        let has_lease = {
            let st = self.state.read().await;
            if st.shutting_down || st.hard_exhausted {
                return None;
            }
            if st.lease.is_some()
                && let Some(cached) = st.routes.get(&effective_route_id)
                && cached.target_node_id == target_node_id
                && cached.target_addr == target_addr
                && cached.direction == direction
                && cached.scope == scope
            {
                cached
                    .last_used_seq
                    .store(self.next_lru_seq(), Ordering::Relaxed);
                return Some(ResolvedFabricRoute {
                    route_id: effective_route_id,
                    local_listen_addr: cached.local_listen_addr,
                });
            }
            if st.degraded_until.is_some_and(|until| Instant::now() < until) {
                return None;
            }
            st.lease.is_some()
        };

        if !has_lease && !self.ensure_business_registered(deadline).await {
            return None;
        }
        if self.state.read().await.hard_exhausted {
            return None;
        }

        let req = self.build_route_request(
            &effective_route_id,
            target_node_id,
            target_addr,
            direction,
            scope,
        );
        match self.send_register_route(&req, deadline).await {
            Ok(resp) => {
                self.finish_route_registration(
                    effective_route_id,
                    resp.local_listen_addr,
                    target_node_id,
                    target_addr,
                    direction,
                    scope,
                    deadline,
                )
                .await
            }
            Err(RouteRpcOutcome::BusinessLost) => {
                warn!(
                    route_id = %effective_route_id,
                    "HarborFabric returned business_not_found during route register; re-registering business"
                );
                if !self.reregister_business_after_loss(deadline).await {
                    return None;
                }
                if self.state.read().await.hard_exhausted {
                    return None;
                }
                match self.send_register_route(&req, deadline).await {
                    Ok(resp) => {
                        self.finish_route_registration(
                            effective_route_id,
                            resp.local_listen_addr,
                            target_node_id,
                            target_addr,
                            direction,
                            scope,
                            deadline,
                        )
                        .await
                    }
                    Err(other) => {
                        self.handle_route_failure(&effective_route_id, target_addr, other)
                            .await;
                        None
                    }
                }
            }
            Err(other) => {
                self.handle_route_failure(&effective_route_id, target_addr, other)
                    .await;
                None
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn finish_route_registration(
        &self,
        effective_route_id: String,
        local_listen_addr: SocketAddr,
        target_node_id: &str,
        target_addr: &str,
        direction: LinkDirection,
        scope: NetworkScope,
        deadline: Instant,
    ) -> Option<ResolvedFabricRoute> {
        let (abort_cleanup, evicted) = {
            let mut st = self.state.write().await;
            if st.shutting_down || st.hard_exhausted {
                (true, Vec::new())
            } else {
                st.degraded_until = None;
                let evicted = self.insert_route_and_evict_lru(
                    &mut st,
                    effective_route_id.clone(),
                    local_listen_addr,
                    target_node_id.to_owned(),
                    target_addr.to_owned(),
                    direction,
                    scope,
                );
                (false, evicted)
            }
        };

        if abort_cleanup {
            self.unregister_routes_with_budget(
                vec![effective_route_id],
                remaining_until(deadline).unwrap_or(Duration::ZERO),
            )
            .await;
            return None;
        }

        if !evicted.is_empty() {
            debug!(
                evicted_count = evicted.len(),
                max_cached_routes = self.max_cached_routes,
                "evicting least-recently-used HarborFabric routes from bounded cache"
            );
            self.unregister_routes_with_budget(
                evicted,
                remaining_until(deadline).unwrap_or(Duration::ZERO),
            )
            .await;
        }

        debug!(
            route_id = %effective_route_id,
            listen = %local_listen_addr,
            target = target_addr,
            ?direction,
            ?scope,
            "registered HarborFabric L4 TCP route"
        );
        Some(ResolvedFabricRoute {
            route_id: effective_route_id,
            local_listen_addr,
        })
    }

    /// Evicts a cached route entry (for example, if connecting to the cached local listener
    /// failed because `fabricd` restarted or closed the listener).
    pub async fn invalidate_route(&self, route_id: &str) {
        let mut st = self.state.write().await;
        st.routes.remove(route_id);
    }

    /// Gracefully stops the background heartbeat task and unregisters all active Berth routes
    /// from `fabricd` in parallel under a single 2-second global deadline.
    pub async fn shutdown(&self) {
        {
            let mut st = self.state.write().await;
            st.shutting_down = true;
        }
        let _ = self.shutdown_tx.send(true);

        if let Some(handle) = self.heartbeat_task.lock().await.take()
            && tokio::time::timeout(Duration::from_secs(2), handle)
                .await
                .is_err()
        {
            warn!("HarborFabric heartbeat task did not stop within timeout");
        }

        let (route_ids, had_lease) = {
            let mut st = self.state.write().await;
            let ids: Vec<String> = st.routes.drain().map(|(id, _)| id).collect();
            let had_lease = st.lease.take().is_some();
            (ids, had_lease)
        };

        if !had_lease || route_ids.is_empty() {
            return;
        }

        let sem = Arc::new(Semaphore::new(SHUTDOWN_UNREGISTER_CONCURRENCY));
        let futs = route_ids.into_iter().map(|route_id| {
            let sem = Arc::clone(&sem);
            let client = self.client.clone();
            let business_id = self.business_req.business_id.clone();
            let per_rpc = self.rpc_timeout.min(SHUTDOWN_UNREGISTER_DEADLINE);
            async move {
                let Ok(_permit) = sem.acquire_owned().await else {
                    return;
                };
                unregister_route_once(&client, &business_id, &route_id, per_rpc, "shutdown").await;
            }
        });
        if tokio::time::timeout(SHUTDOWN_UNREGISTER_DEADLINE, join_all(futs))
            .await
            .is_err()
        {
            warn!("HarborFabric shutdown route unregistration reached 2s global deadline");
        }
    }

    fn next_lru_seq(&self) -> u64 {
        self.lru_clock.fetch_add(1, Ordering::Relaxed) + 1
    }

    fn route_coordination_lock(&self, route_id: &str) -> Arc<Mutex<()>> {
        let mut map = self
            .inflight_routes
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = map.get(route_id).and_then(Weak::upgrade) {
            return existing;
        }
        if map.len() > self.max_cached_routes {
            map.retain(|_, w| w.strong_count() > 0);
        }
        let lock = Arc::new(Mutex::new(()));
        map.insert(route_id.to_owned(), Arc::downgrade(&lock));
        lock
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_route_and_evict_lru(
        &self,
        st: &mut BridgeState,
        route_id: String,
        local_listen_addr: SocketAddr,
        target_node_id: String,
        target_addr: String,
        direction: LinkDirection,
        scope: NetworkScope,
    ) -> Vec<String> {
        let seq = self.next_lru_seq();
        st.routes.insert(
            route_id.clone(),
            CachedRoute {
                local_listen_addr,
                target_node_id,
                target_addr,
                direction,
                scope,
                last_used_seq: AtomicU64::new(seq),
            },
        );
        let mut evicted = Vec::new();
        while st.routes.len() > self.max_cached_routes {
            let victim = st
                .routes
                .iter()
                .filter(|(k, _)| k.as_str() != route_id.as_str())
                .min_by_key(|(_, v)| v.last_used_seq.load(Ordering::Relaxed))
                .map(|(k, _)| k.clone());
            let Some(victim_id) = victim else {
                break;
            };
            st.routes.remove(&victim_id);
            evicted.push(victim_id);
        }
        evicted
    }

    async fn unregister_routes_with_budget(&self, route_ids: Vec<String>, remaining: Duration) {
        if route_ids.is_empty() {
            return;
        }
        let client = self.client.clone();
        let business_id = self.business_req.business_id.clone();
        let per_rpc = self.rpc_timeout.min(EVICTION_UNREGISTER_TIMEOUT);

        // If caller still has meaningful remaining deadline budget, complete eviction cleanup
        // synchronously (local UDS/loopback DELETE completes in <1ms) bounded by EVICTION_UNREGISTER_TIMEOUT;
        // otherwise offload bounded cleanup so we never exceed the caller's dial deadline.
        if remaining >= Duration::from_millis(25) {
            let budget = remaining.min(EVICTION_UNREGISTER_TIMEOUT);
            let sem = Arc::new(Semaphore::new(EVICTION_UNREGISTER_CONCURRENCY));
            let futs = route_ids.into_iter().map(|route_id| {
                let sem = Arc::clone(&sem);
                let client = client.clone();
                let business_id = business_id.clone();
                async move {
                    let Ok(_permit) = sem.acquire_owned().await else {
                        return;
                    };
                    unregister_route_once(&client, &business_id, &route_id, per_rpc, "eviction")
                        .await;
                }
            });
            let _ = tokio::time::timeout(budget, join_all(futs)).await;
        } else {
            tokio::spawn(async move {
                let sem = Arc::new(Semaphore::new(EVICTION_UNREGISTER_CONCURRENCY));
                let futs = route_ids.into_iter().map(|route_id| {
                    let sem = Arc::clone(&sem);
                    let client = client.clone();
                    let business_id = business_id.clone();
                    async move {
                        let Ok(_permit) = sem.acquire_owned().await else {
                            return;
                        };
                        unregister_route_once(
                            &client,
                            &business_id,
                            &route_id,
                            per_rpc,
                            "eviction",
                        )
                        .await;
                    }
                });
                let _ = tokio::time::timeout(EVICTION_UNREGISTER_TIMEOUT, join_all(futs)).await;
            });
        }
    }

    fn build_route_request(
        &self,
        route_id: &str,
        target_node_id: &str,
        target_addr: &str,
        direction: LinkDirection,
        scope: NetworkScope,
    ) -> RegisterRouteRequest {
        let mut req = RegisterRouteRequest::tcp(
            self.business_req.business_id.clone(),
            route_id,
            target_node_id,
            target_addr,
        );
        req.traffic_class = self.config.default_traffic_class;
        req.link_direction = direction;
        req.stream_direction = StreamDirection::Bidirectional;
        req.network_scope = scope;
        if self.has_explicit_eligible_links {
            // Preserve the operator's business-level `eligible_links` hard filter in `fabricd`.
            req.source_node_id = if self.config.source_node_id.is_some()
                || self
                    .config
                    .eligible_links
                    .iter()
                    .any(|l| l.from_node == self.local_node_id)
            {
                Some(self.local_node_id.clone())
            } else {
                None
            };
        } else {
            req.source_node_id = Some(self.local_node_id.clone());
            req.eligible_links = vec![EligibleLink {
                from_node: self.local_node_id.clone(),
                to_node: target_node_id.to_owned(),
                direction,
                scope,
                endpoint: target_addr.to_owned(),
                pinned_hops: Vec::new(),
            }];
        }
        req
    }

    async fn ensure_business_registered(&self, deadline: Instant) -> bool {
        let Some(rem) = remaining_until(deadline) else {
            return false;
        };
        let Ok(_guard) = tokio::time::timeout(rem, self.business_lock.lock()).await else {
            return false;
        };
        {
            let st = self.state.read().await;
            if st.shutting_down || st.hard_exhausted {
                return false;
            }
            if st.lease.is_some() {
                return true;
            }
            if st.degraded_until.is_some_and(|until| Instant::now() < until) {
                return false;
            }
        }
        self.register_business_under_lock(deadline).await
    }

    async fn reregister_business_after_loss(&self, deadline: Instant) -> bool {
        let Some(rem) = remaining_until(deadline) else {
            return false;
        };
        let Ok(_guard) = tokio::time::timeout(rem, self.business_lock.lock()).await else {
            return false;
        };
        {
            let mut st = self.state.write().await;
            if st.shutting_down {
                return false;
            }
            st.lease = None;
            st.routes.clear();
        }
        self.register_business_under_lock(deadline).await
    }

    async fn register_business_under_lock(&self, deadline: Instant) -> bool {
        if self.state.read().await.shutting_down {
            return false;
        }
        let Some(rem) = remaining_until(deadline) else {
            return false;
        };
        let timeout = self.rpc_timeout.min(rem);
        match tokio::time::timeout(timeout, self.client.register_business(&self.business_req)).await
        {
            Ok(Ok(resp)) => {
                {
                    let mut st = self.state.write().await;
                    if st.shutting_down {
                        return false;
                    }
                    st.lease = Some(LeaseState {
                        lease_id: resp.lease_id.clone(),
                        ttl_secs: resp.ttl_secs.max(1),
                    });
                    st.degraded_until = None;
                }
                info!(
                    business_id = %self.business_req.business_id,
                    lease_id = %resp.lease_id,
                    ttl_secs = resp.ttl_secs,
                    endpoint = ?self.client.endpoint(),
                    "registered Berth Edge with HarborFabric daemon"
                );
                // Immediately refresh VPS carrier quota status so `hard_exhausted` bypasses
                // loopback BEFORE any route registration or connection attempt.
                if let Some(status_rem) = remaining_until(deadline) {
                    let _ = self
                        .refresh_quota_status_with_timeout(self.rpc_timeout.min(status_rem))
                        .await;
                }
                true
            }
            Ok(Err(e)) => {
                warn!(
                    business_id = %self.business_req.business_id,
                    endpoint = ?self.client.endpoint(),
                    error = %e,
                    "HarborFabric business registration failed; falling back to direct dialer"
                );
                let mut st = self.state.write().await;
                st.lease = None;
                st.routes.clear();
                st.degraded_until = Some(Instant::now() + self.degraded_backoff);
                false
            }
            Err(_) => {
                warn!(
                    business_id = %self.business_req.business_id,
                    endpoint = ?self.client.endpoint(),
                    timeout_ms = timeout.as_millis(),
                    "HarborFabric business registration timed out; falling back to direct dialer"
                );
                let mut st = self.state.write().await;
                st.lease = None;
                st.routes.clear();
                st.degraded_until = Some(Instant::now() + self.degraded_backoff);
                false
            }
        }
    }

    async fn send_register_route(
        &self,
        req: &RegisterRouteRequest,
        deadline: Instant,
    ) -> Result<fabric_proto::RegisterRouteResponse, RouteRpcOutcome> {
        let Some(rem) = remaining_until(deadline) else {
            return Err(RouteRpcOutcome::DeadlineExceeded);
        };
        let timeout = self.rpc_timeout.min(rem);
        match tokio::time::timeout(timeout, self.client.register_route(req)).await {
            Ok(Ok(resp)) => Ok(resp),
            Ok(Err(FabricClientError::Api {
                status,
                code,
                message,
            })) => {
                if code == "business_not_found" || code == "invalid_lease" {
                    Err(RouteRpcOutcome::BusinessLost)
                } else {
                    Err(RouteRpcOutcome::ApiRejected {
                        status,
                        code,
                        message,
                    })
                }
            }
            Ok(Err(err)) => Err(RouteRpcOutcome::Transport(err.to_string())),
            Err(_) => {
                if Instant::now() >= deadline && timeout < self.rpc_timeout {
                    Err(RouteRpcOutcome::DeadlineExceeded)
                } else {
                    Err(RouteRpcOutcome::Transport(format!(
                        "RPC timeout after {}ms",
                        timeout.as_millis()
                    )))
                }
            }
        }
    }

    async fn handle_route_failure(&self, route_id: &str, target_addr: &str, err: RouteRpcOutcome) {
        match err {
            RouteRpcOutcome::ApiRejected {
                status,
                code,
                message,
            } => {
                if status == 429
                    || code.contains("quota")
                    || code.contains("exhausted")
                {
                    let mut st = self.state.write().await;
                    st.hard_exhausted = true;
                }
                warn!(
                    route_id,
                    target_addr,
                    status,
                    code,
                    message,
                    "HarborFabric rejected route registration; falling back to direct dialer"
                );
            }
            RouteRpcOutcome::DeadlineExceeded => {
                warn!(
                    route_id,
                    target_addr,
                    "HarborFabric route registration exceeded caller dial budget; falling back to direct dialer"
                );
            }
            RouteRpcOutcome::BusinessLost => {
                warn!(
                    route_id,
                    target_addr,
                    "HarborFabric business lease unavailable after retry; falling back to direct dialer"
                );
                let mut st = self.state.write().await;
                st.lease = None;
                st.routes.clear();
                st.degraded_until = Some(Instant::now() + self.degraded_backoff);
            }
            RouteRpcOutcome::Transport(reason) => {
                warn!(
                    route_id,
                    target_addr,
                    error = %reason,
                    "HarborFabric unreachable during route registration; falling back to direct dialer"
                );
                let mut st = self.state.write().await;
                st.lease = None;
                st.routes.clear();
                st.degraded_until = Some(Instant::now() + self.degraded_backoff);
            }
        }
    }

    /// Re-registers the business and best-effort restores previously active routes with bounded
    /// concurrency after a `fabricd` restart (`business_not_found` / `invalid_lease`).
    async fn recover_after_daemon_restart(&self) {
        let previous_routes: Vec<RouteSnapshot> = {
            let _guard = self.business_lock.lock().await;
            let snapshot: Vec<RouteSnapshot> = {
                let mut st = self.state.write().await;
                if st.shutting_down {
                    return;
                }
                st.lease = None;
                st.routes
                    .drain()
                    .map(|(route_id, r)| RouteSnapshot {
                        route_id,
                        target_node_id: r.target_node_id,
                        target_addr: r.target_addr,
                        direction: r.direction,
                        scope: r.scope,
                    })
                    .collect()
            };

            if !self
                .register_business_under_lock(Instant::now() + self.rpc_timeout)
                .await
            {
                return;
            }
            snapshot
        };

        if previous_routes.is_empty() || self.state.read().await.hard_exhausted {
            return;
        }

        let restore_deadline = Instant::now() + RESTORE_ROUTES_DEADLINE;
        let sem = Arc::new(Semaphore::new(RESTORE_ROUTE_CONCURRENCY));
        let futs = previous_routes.into_iter().map(|prev| {
            let sem = Arc::clone(&sem);
            async move {
                let Ok(_permit) = sem.acquire_owned().await else {
                    return;
                };
                if self.state.read().await.shutting_down {
                    return;
                }
                let req = self.build_route_request(
                    &prev.route_id,
                    &prev.target_node_id,
                    &prev.target_addr,
                    prev.direction,
                    prev.scope,
                );
                match self.send_register_route(&req, restore_deadline).await {
                    Ok(resp) => {
                        let _ = self
                            .finish_route_registration(
                                prev.route_id.clone(),
                                resp.local_listen_addr,
                                &prev.target_node_id,
                                &prev.target_addr,
                                prev.direction,
                                prev.scope,
                                restore_deadline,
                            )
                            .await;
                        info!(
                            route_id = %prev.route_id,
                            listen = %resp.local_listen_addr,
                            "restored HarborFabric L4 route after daemon restart"
                        );
                    }
                    Err(err) => {
                        self.handle_route_failure(&prev.route_id, &prev.target_addr, err)
                            .await;
                    }
                }
            }
        });
        let _ = tokio::time::timeout(RESTORE_ROUTES_DEADLINE, join_all(futs)).await;
    }

    async fn heartbeat_tick(&self) -> Duration {
        let current_lease = {
            let st = self.state.read().await;
            if st.shutting_down {
                return self.degraded_backoff;
            }
            st.lease.clone()
        };

        let Some(lease) = current_lease else {
            let _guard = self.business_lock.lock().await;
            if self
                .register_business_under_lock(Instant::now() + self.rpc_timeout)
                .await
            {
                let ttl = self
                    .state
                    .read()
                    .await
                    .lease
                    .as_ref()
                    .map(|l| l.ttl_secs)
                    .unwrap_or(60);
                return heartbeat_interval_for_ttl(ttl);
            }
            return self.degraded_backoff;
        };

        let req = HeartbeatRequest {
            business_id: self.business_req.business_id.clone(),
            lease_id: lease.lease_id.clone(),
        };

        match tokio::time::timeout(self.rpc_timeout, self.client.heartbeat(&req)).await {
            Ok(Ok(resp)) => {
                let ttl = resp.ttl_secs.max(1);
                {
                    let mut st = self.state.write().await;
                    if let Some(ref mut cur) = st.lease
                        && cur.lease_id == lease.lease_id
                    {
                        cur.ttl_secs = ttl;
                    }
                    st.degraded_until = None;
                }
                let _ = self.refresh_quota_status().await;
                debug!(
                    business_id = %self.business_req.business_id,
                    lease_id = %resp.lease_id,
                    active_routes = resp.active_routes,
                    "renewed HarborFabric business lease"
                );
                heartbeat_interval_for_ttl(ttl)
            }
            Ok(Err(FabricClientError::Api { code, message, .. }))
                if code == "business_not_found" || code == "invalid_lease" =>
            {
                warn!(
                    business_id = %self.business_req.business_id,
                    code,
                    message,
                    "HarborFabric lease invalidated (daemon restarted?); re-registering"
                );
                self.recover_after_daemon_restart().await;
                let next_ttl = self.state.read().await.lease.as_ref().map(|l| l.ttl_secs);
                next_ttl
                    .map(heartbeat_interval_for_ttl)
                    .unwrap_or(self.degraded_backoff)
            }
            Ok(Err(e)) => {
                warn!(
                    business_id = %self.business_req.business_id,
                    error = %e,
                    "HarborFabric heartbeat failed; degrading to direct dialer until reconnection"
                );
                let mut st = self.state.write().await;
                st.lease = None;
                st.routes.clear();
                st.degraded_until = Some(Instant::now() + self.degraded_backoff);
                self.degraded_backoff
            }
            Err(_) => {
                warn!(
                    business_id = %self.business_req.business_id,
                    "HarborFabric heartbeat timed out; degrading to direct dialer until reconnection"
                );
                let mut st = self.state.write().await;
                st.lease = None;
                st.routes.clear();
                st.degraded_until = Some(Instant::now() + self.degraded_backoff);
                self.degraded_backoff
            }
        }
    }
}

enum RouteRpcOutcome {
    BusinessLost,
    DeadlineExceeded,
    ApiRejected {
        status: u16,
        code: String,
        message: String,
    },
    Transport(String),
}

fn remaining_until(deadline: Instant) -> Option<Duration> {
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() { None } else { Some(rem) }
}

async fn unregister_route_once(
    client: &FabricClient,
    business_id: &str,
    route_id: &str,
    timeout: Duration,
    reason: &'static str,
) {
    let req = UnregisterRouteRequest {
        business_id: business_id.to_owned(),
        route_id: route_id.to_owned(),
    };
    match tokio::time::timeout(timeout, client.unregister_route_for(&req)).await {
        Ok(Ok(_)) => {
            debug!(route_id, reason, "unregistered HarborFabric route");
        }
        Ok(Err(FabricClientError::Api { code, .. }))
            if code == "route_not_found" || code == "business_not_found" =>
        {
            debug!(
                route_id,
                code,
                reason,
                "HarborFabric route already absent during unregister"
            );
        }
        Ok(Err(e)) => {
            warn!(
                route_id,
                reason,
                error = %e,
                "failed to unregister HarborFabric route"
            );
        }
        Err(_) => {
            warn!(route_id, reason, "timed out unregistering HarborFabric route");
        }
    }
}

fn heartbeat_interval_for_ttl(ttl_secs: u64) -> Duration {
    let base = Duration::from_secs(ttl_secs.max(1)) / 3;
    base.max(MIN_HEARTBEAT_INTERVAL)
}

async fn run_heartbeat_loop(weak: Weak<FabricBridge>, mut shutdown_rx: watch::Receiver<bool>) {
    let mut hb_wait = match weak.upgrade() {
        Some(bridge) => {
            let st = bridge.state.read().await;
            st.lease
                .as_ref()
                .map(|l| heartbeat_interval_for_ttl(l.ttl_secs))
                .unwrap_or(bridge.degraded_backoff)
        }
        None => return,
    };

    let mut next_hb = Instant::now() + hb_wait;
    let mut next_status = Instant::now() + hb_wait.min(DEFAULT_STATUS_POLL_INTERVAL);

    loop {
        let now = Instant::now();
        let next_wake = next_hb.min(next_status);
        let sleep_dur = next_wake.saturating_duration_since(now);
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    return;
                }
            }
            _ = tokio::time::sleep(sleep_dur) => {
                if *shutdown_rx.borrow() {
                    return;
                }
                let Some(bridge) = weak.upgrade() else {
                    return;
                };
                let tick_now = Instant::now();
                if tick_now >= next_hb {
                    hb_wait = bridge.heartbeat_tick().await;
                    let after = Instant::now();
                    next_hb = after + hb_wait;
                    next_status = after + hb_wait.min(DEFAULT_STATUS_POLL_INTERVAL);
                } else {
                    if bridge.is_registered().await {
                        let _ = bridge.refresh_quota_status().await;
                    }
                    next_status = Instant::now() + hb_wait.min(DEFAULT_STATUS_POLL_INTERVAL);
                }
            }
        }
    }
}

/// Maps Berth's `RouteHop.link_class` into HarborFabric's caller-declared `NetworkScope`.
pub fn scope_for_link_class(link_class: &str) -> NetworkScope {
    match link_class.trim().to_ascii_lowercase().as_str() {
        "iplc" | "private" | "private_intranet" | "intranet" | "lan" | "wg" | "wireguard" => {
            NetworkScope::PrivateIntranet
        }
        "reverse_tunnel" => NetworkScope::ReverseTunnel,
        _ => NetworkScope::PublicInternet,
    }
}

fn direction_tag(direction: LinkDirection) -> &'static str {
    match direction {
        LinkDirection::Unidirectional => "uni",
        LinkDirection::Bidirectional => "bi",
    }
}

fn scope_tag(scope: NetworkScope) -> &'static str {
    match scope {
        NetworkScope::PrivateIntranet => "intranet",
        NetworkScope::PublicInternet => "public",
        NetworkScope::ReverseTunnel => "rev",
    }
}

fn destination_fingerprint(
    target_node_id: &str,
    target_addr: &str,
    direction: LinkDirection,
    scope: NetworkScope,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(target_node_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(target_addr.as_bytes());
    hasher.update(b"\0");
    hasher.update(direction_tag(direction).as_bytes());
    hasher.update(b"\0");
    hasher.update(scope_tag(scope).as_bytes());
    let digest = hex::encode(hasher.finalize());
    digest.get(..16).unwrap_or(&digest).to_owned()
}

fn join_route_id_with_suffix(head: &str, suffix: &str) -> String {
    let mut candidate = sanitize_component(head);
    let max_head = MAX_ROUTE_ID_LEN.saturating_sub(suffix.len() + 1);
    if candidate.len() > max_head {
        candidate.truncate(max_head);
    }
    while candidate.ends_with('.') || candidate.ends_with('-') {
        candidate.pop();
    }
    if candidate.is_empty() {
        format!("route-{suffix}")
    } else {
        format!("{candidate}-{suffix}")
    }
}

/// Produces a deterministic, immutable, destination-specific `fabric-proto`-valid `route_id`
/// incorporating the role prefix, logical `target_node_id`, concrete `target_addr` (`ip:port`),
/// link direction, and network scope.
///
/// Incorporating concrete `target_addr` ensures DNS rotation or peer IP changes create a new
/// route generation on `fabricd` without replacing or cancelling active flows on the previous IP.
pub fn make_destination_route_id(
    role: &str,
    target_node_id: &str,
    target_addr: &str,
    direction: LinkDirection,
    scope: NetworkScope,
) -> String {
    let fp = destination_fingerprint(target_node_id, target_addr, direction, scope);
    let clean_role = sanitize_component(role);
    let clean_node = sanitize_component(target_node_id);
    let head = match (clean_role.is_empty(), clean_node.is_empty()) {
        (true, true) => String::new(),
        (true, false) => clean_node,
        (false, true) => clean_role,
        (false, false) => format!("{clean_role}-{clean_node}"),
    };
    join_route_id_with_suffix(&head, &fp)
}

fn canonical_destination_route_id(
    route_id: &str,
    target_node_id: &str,
    target_addr: &str,
    direction: LinkDirection,
    scope: NetworkScope,
) -> String {
    let fp = destination_fingerprint(target_node_id, target_addr, direction, scope);
    let suffix = format!("-{fp}");
    if route_id.ends_with(&suffix) && is_valid_route_id(route_id) {
        route_id.to_owned()
    } else {
        join_route_id_with_suffix(route_id, &fp)
    }
}

/// Produces a deterministic `fabric-proto`-valid `route_id` (`1..=128` ASCII `[a-zA-Z0-9._:-]`,
/// never `"."` or containing `".."`).
pub fn make_route_id(prefix: &str, key: &str) -> String {
    let clean_prefix = sanitize_component(prefix);
    let clean_key = sanitize_component(key);
    let mut candidate = if clean_prefix.is_empty() {
        clean_key.clone()
    } else if clean_key.is_empty() {
        clean_prefix.clone()
    } else {
        format!("{clean_prefix}-{clean_key}")
    };

    let needs_hash = candidate.is_empty()
        || candidate != format!("{prefix}-{key}")
        || candidate.len() > MAX_ROUTE_ID_LEN
        || !is_valid_route_id(&candidate);

    if !needs_hash {
        return candidate;
    }

    let mut hasher = Sha256::new();
    hasher.update(prefix.as_bytes());
    hasher.update(b"\0");
    hasher.update(key.as_bytes());
    let digest = hex::encode(hasher.finalize());
    let suffix = digest.get(..16).unwrap_or(&digest);

    let max_head = MAX_ROUTE_ID_LEN.saturating_sub(suffix.len() + 1);
    if candidate.len() > max_head {
        candidate.truncate(max_head);
    }
    while candidate.ends_with('.') || candidate.ends_with('-') {
        candidate.pop();
    }
    if candidate.is_empty() {
        format!("route-{suffix}")
    } else {
        format!("{candidate}-{suffix}")
    }
}

/// Produces a clean logical `target_node_id` for HarborFabric route registrations.
pub fn sanitize_node_id(prefix: &str, raw: &str) -> String {
    let clean_prefix = sanitize_component(prefix);
    let clean_raw = sanitize_component(raw);
    let mut out = if clean_prefix.is_empty() {
        clean_raw
    } else if clean_raw.is_empty() {
        clean_prefix
    } else {
        format!("{clean_prefix}-{clean_raw}")
    };
    if out.len() > MAX_ROUTE_ID_LEN {
        out.truncate(MAX_ROUTE_ID_LEN);
    }
    if out.is_empty() || out == "." {
        "berth-target".to_owned()
    } else {
        out
    }
}

fn sanitize_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_dot = false;
    for b in raw.bytes() {
        let ch = if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':') {
            b as char
        } else {
            '-'
        };
        if ch == '.' {
            if prev_dot {
                out.push('-');
                prev_dot = false;
            } else {
                out.push('.');
                prev_dot = true;
            }
        } else {
            prev_dot = false;
            out.push(ch);
        }
    }
    out.trim_matches('.').to_owned()
}

/// Attempts to connect to a pre-validated TCP target via `FabricBridge`, transparently falling
/// back to a direct `TcpStream::connect(direct_addr)` if `fabricd` is absent, unavailable,
/// reports `hard_exhausted`, rejects registration, or fails to accept on the cached loopback
/// listener.
///
/// Shares ONE absolute `Instant` deadline derived from `dial_timeout` across route registration,
/// loopback connect, and direct fallback so total dial time never exceeds `dial_timeout`.
///
/// SECURITY INVARIANT: Callers MUST complete all SSRF checks, DNS validation, and cryptographic
/// route/peer authorization BEFORE calling this helper.
pub async fn dial_tcp_with_fallback(
    fabric: Option<&FabricBridge>,
    route_id: &str,
    target_node_id: &str,
    direct_addr: &str,
    direction: LinkDirection,
    scope: NetworkScope,
    dial_timeout: Duration,
) -> std::io::Result<TcpStream> {
    let now = Instant::now();
    let total_deadline = now + dial_timeout;

    if let Some(fb) = fabric {
        // Reserve at least half of `dial_timeout` for direct fallback if `fabricd` hangs, while
        // keeping the entire Fabric attempt + direct fallback strictly within `total_deadline`.
        let fabric_budget = (dial_timeout / 2)
            .max(Duration::from_millis(50))
            .min(dial_timeout);
        let fabric_deadline = now + fabric_budget;

        if let Some(resolved) = fb
            .ensure_tcp_route_until(
                route_id,
                target_node_id,
                direct_addr,
                direction,
                scope,
                fabric_deadline,
            )
            .await
            && let Some(loopback_rem) = remaining_until(fabric_deadline)
        {
            match tokio::time::timeout(loopback_rem, TcpStream::connect(resolved.local_listen_addr))
                .await
            {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(e)) => {
                    warn!(
                        route_id = %resolved.route_id,
                        local_addr = %resolved.local_listen_addr,
                        direct_addr,
                        error = %e,
                        "HarborFabric local listener dial failed; invalidating cache and falling back to direct dial"
                    );
                    fb.invalidate_route(&resolved.route_id).await;
                }
                Err(_) => {
                    warn!(
                        route_id = %resolved.route_id,
                        local_addr = %resolved.local_listen_addr,
                        direct_addr,
                        "HarborFabric local listener dial timed out; invalidating cache and falling back to direct dial"
                    );
                    fb.invalidate_route(&resolved.route_id).await;
                }
            }
        }
    }

    let Some(direct_rem) = remaining_until(total_deadline) else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("connect timeout to {direct_addr}"),
        ));
    };

    tokio::time::timeout(direct_rem, TcpStream::connect(direct_addr))
        .await
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("connect timeout to {direct_addr}"),
            )
        })?
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use fabric_proto::{
        ApiErrorResponse, CarrierBillingMode, HeartbeatResponse, HttpRequest, HttpResponse,
        NodeQuotaStatusResponse, RegisterBusinessResponse, RegisterRouteResponse,
        UnregisterRouteResponse, read_http_request, write_http_response,
    };
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
    use tokio::net::TcpListener;
    #[cfg(unix)]
    use tokio::net::UnixListener;

    use crate::ssrf::CompatSsrfGuard;

    #[derive(Default)]
    struct MockFabricState {
        expected_token: Option<String>,
        ttl_secs: u64,
        lease_seq: usize,
        hard_exhausted: bool,
        reject_routes_with: Option<(u16, String, String)>,
        route_delay_prefix: Option<(String, Duration)>,
        unregister_delay: Duration,
        businesses: HashMap<String, (RegisterBusinessRequest, String)>,
        routes: HashMap<String, (SocketAddr, watch::Sender<bool>)>,
        register_business_calls: usize,
        heartbeat_calls: usize,
        status_calls: usize,
        register_route_calls: usize,
        unregister_route_calls: Vec<String>,
        last_business_req: Option<RegisterBusinessRequest>,
        last_route_req: Option<RegisterRouteRequest>,
    }

    struct MockFabricServer {
        endpoint: String,
        state: Arc<Mutex<MockFabricState>>,
        shutdown_tx: watch::Sender<bool>,
        task: JoinHandle<()>,
        _tempdir: Option<tempfile::TempDir>,
    }

    impl MockFabricServer {
        #[cfg(unix)]
        async fn start_unix(expected_token: Option<&str>, ttl_secs: u64) -> Self {
            let dir = tempfile::tempdir().expect("tempdir");
            let sock_path = dir.path().join("fabricd.sock");
            let listener = UnixListener::bind(&sock_path).expect("bind mock unix socket");
            let state = Arc::new(Mutex::new(MockFabricState {
                expected_token: expected_token.map(ToOwned::to_owned),
                ttl_secs: ttl_secs.max(1),
                ..Default::default()
            }));
            let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
            let st = Arc::clone(&state);
            let task = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() { break; }
                        }
                        res = listener.accept() => {
                            let Ok((stream, _)) = res else { break; };
                            let st_c = Arc::clone(&st);
                            tokio::spawn(async move {
                                serve_mock_conn(stream, st_c).await;
                            });
                        }
                    }
                }
            });
            Self {
                endpoint: sock_path.to_string_lossy().into_owned(),
                state,
                shutdown_tx,
                task,
                _tempdir: Some(dir),
            }
        }

        async fn start_tcp(expected_token: Option<&str>, ttl_secs: u64) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind mock tcp");
            let addr = listener.local_addr().expect("local addr");
            let state = Arc::new(Mutex::new(MockFabricState {
                expected_token: expected_token.map(ToOwned::to_owned),
                ttl_secs: ttl_secs.max(1),
                ..Default::default()
            }));
            let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
            let st = Arc::clone(&state);
            let task = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() { break; }
                        }
                        res = listener.accept() => {
                            let Ok((stream, _)) = res else { break; };
                            let st_c = Arc::clone(&st);
                            tokio::spawn(async move {
                                serve_mock_conn(stream, st_c).await;
                            });
                        }
                    }
                }
            });
            Self {
                endpoint: format!("http://{addr}"),
                state,
                shutdown_tx,
                task,
                _tempdir: None,
            }
        }

        async fn simulate_restart(&self) {
            let mut st = self.state.lock().await;
            st.businesses.clear();
            for (_, (_, cancel)) in st.routes.drain() {
                let _ = cancel.send(true);
            }
        }

        async fn stop(self) {
            let _ = self.shutdown_tx.send(true);
            let _ = self.task.await;
            let mut st = self.state.lock().await;
            for (_, (_, cancel)) in st.routes.drain() {
                let _ = cancel.send(true);
            }
        }
    }

    async fn serve_mock_conn<S: AsyncRead + AsyncWrite + Unpin>(
        mut stream: S,
        state: Arc<Mutex<MockFabricState>>,
    ) {
        let Ok(req) = read_http_request(&mut stream).await else {
            return;
        };
        let resp = handle_mock_request(req, &state).await;
        let _ = write_http_response(&mut stream, &resp).await;
    }

    fn json_resp<T: Serialize>(status: u16, val: &T) -> HttpResponse {
        HttpResponse::json(status, serde_json::to_vec(val).unwrap())
    }

    fn err_resp(status: u16, code: &str, msg: &str) -> HttpResponse {
        json_resp(
            status,
            &ApiErrorResponse {
                code: code.to_owned(),
                error: msg.to_owned(),
            },
        )
    }

    async fn handle_mock_request(
        req: HttpRequest,
        state: &Arc<Mutex<MockFabricState>>,
    ) -> HttpResponse {
        let auth = req.header("x-fabric-token").map(ToOwned::to_owned);
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/v1/status") => {
                let mut st = state.lock().await;
                st.status_calls += 1;
                json_resp(
                    200,
                    &NodeQuotaStatusResponse {
                        node_id: "mock-fabric".into(),
                        billing_mode: CarrierBillingMode::Bidirectional2x,
                        monthly_quota_bytes: Some(1_000_000),
                        soft_limit_pct: 80,
                        hard_limit_pct: 95,
                        soft_limit_bytes: Some(800_000),
                        hard_limit_bytes: Some(950_000),
                        uplink_bytes: 0,
                        downlink_bytes: 0,
                        raw_billed_bytes: 0,
                        calibrated_offset_bytes: 0,
                        effective_billed_bytes: if st.hard_exhausted { 960_000 } else { 0 },
                        quota_used_ratio: Some(if st.hard_exhausted { 0.96 } else { 0.0 }),
                        quota_elapsed_ratio: 0.1,
                        soft_throttled: st.hard_exhausted,
                        hard_exhausted: st.hard_exhausted,
                        period_start_utc: "2026-01-01T00:00:00Z".into(),
                        period_end_utc: "2026-02-01T00:00:00Z".into(),
                        businesses: Vec::new(),
                    },
                )
            }
            ("POST", "/v1/businesses/register") => {
                let body: RegisterBusinessRequest = match serde_json::from_slice(&req.body) {
                    Ok(b) => b,
                    Err(e) => return err_resp(400, "invalid_json", &e.to_string()),
                };
                let mut st = state.lock().await;
                if let Some(ref expected) = st.expected_token
                    && (auth.as_deref() != Some(expected.as_str())
                        || body.auth_token != *expected)
                {
                    return err_resp(401, "invalid_auth_token", "token mismatch");
                }
                st.register_business_calls += 1;
                st.lease_seq += 1;
                let lease_id = format!("mock-lease-{}", st.lease_seq);
                st.last_business_req = Some(body.clone());
                st.businesses
                    .insert(body.business_id.clone(), (body, lease_id.clone()));
                json_resp(
                    200,
                    &RegisterBusinessResponse {
                        lease_id,
                        ttl_secs: st.ttl_secs,
                    },
                )
            }
            ("POST", "/v1/businesses/heartbeat") => {
                let body: HeartbeatRequest = match serde_json::from_slice(&req.body) {
                    Ok(b) => b,
                    Err(e) => return err_resp(400, "invalid_json", &e.to_string()),
                };
                let mut st = state.lock().await;
                st.heartbeat_calls += 1;
                let Some((_, active_lease)) = st.businesses.get(&body.business_id) else {
                    return err_resp(404, "business_not_found", "business not registered");
                };
                if *active_lease != body.lease_id {
                    return err_resp(401, "invalid_lease", "lease mismatch");
                }
                let active_routes = st.routes.len();
                json_resp(
                    200,
                    &HeartbeatResponse {
                        lease_id: body.lease_id,
                        ttl_secs: st.ttl_secs,
                        active_routes,
                    },
                )
            }
            ("POST", "/v1/routes/register") => {
                let body: RegisterRouteRequest = match serde_json::from_slice(&req.body) {
                    Ok(b) => b,
                    Err(e) => return err_resp(400, "invalid_json", &e.to_string()),
                };
                let delay = {
                    let st = state.lock().await;
                    st.route_delay_prefix
                        .as_ref()
                        .filter(|(prefix, _)| body.route_id.starts_with(prefix))
                        .map(|(_, d)| *d)
                };
                if let Some(d) = delay {
                    tokio::time::sleep(d).await;
                }
                let mut st = state.lock().await;
                st.register_route_calls += 1;
                st.last_route_req = Some(body.clone());
                if let Some((status, code, msg)) = &st.reject_routes_with {
                    return err_resp(*status, code, msg);
                }
                if !st.businesses.contains_key(&body.business_id) {
                    return err_resp(404, "business_not_found", "business not registered");
                }
                if let Some(ref expected) = st.expected_token
                    && auth.as_deref() != Some(expected.as_str())
                {
                    return err_resp(401, "invalid_auth_token", "token mismatch");
                }
                // Bind a real ephemeral loopback TCP proxy listener forwarding to `target_addr`.
                // Mirrors real `fabricd` cancellation semantics: replacing a route cancels active relays.
                let listener = TcpListener::bind("127.0.0.1:0")
                    .await
                    .expect("bind mock route listener");
                let listen_addr = listener.local_addr().unwrap();
                let (cancel_tx, mut cancel_rx) = watch::channel(false);
                let target = body.target_addr.clone();
                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            biased;
                            _ = cancel_rx.changed() => {
                                if *cancel_rx.borrow() { break; }
                            }
                            accepted = listener.accept() => {
                                let Ok((mut inbound, _)) = accepted else { break; };
                                let tgt = target.clone();
                                let mut conn_cancel = cancel_rx.clone();
                                tokio::spawn(async move {
                                    if let Ok(mut outbound) = TcpStream::connect(&tgt).await {
                                        tokio::select! {
                                            biased;
                                            _ = conn_cancel.changed() => {}
                                            _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound) => {}
                                        }
                                    }
                                });
                            }
                        }
                    }
                });
                if let Some((_, old_cancel)) =
                    st.routes.insert(body.route_id.clone(), (listen_addr, cancel_tx))
                {
                    let _ = old_cancel.send(true);
                }
                json_resp(
                    200,
                    &RegisterRouteResponse {
                        route_id: body.route_id,
                        local_listen_addr: listen_addr,
                        next_hop_addr: body.target_addr,
                        effective_chain: vec![
                            body.source_node_id.unwrap_or_else(|| "mock-local".into()),
                            body.target_node_id,
                        ],
                        kernel_fastpath: false,
                        direction: body.link_direction,
                        scope: body.network_scope,
                    },
                )
            }
            ("DELETE", path) if path.starts_with("/v1/routes/") => {
                let route_id = path["/v1/routes/".len()..].to_owned();
                let delay = state.lock().await.unregister_delay;
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                let mut st = state.lock().await;
                st.unregister_route_calls.push(route_id.clone());
                let removed = if let Some((_, cancel)) = st.routes.remove(&route_id) {
                    let _ = cancel.send(true);
                    true
                } else {
                    false
                };
                if removed {
                    json_resp(
                        200,
                        &UnregisterRouteResponse {
                            route_id,
                            removed: true,
                        },
                    )
                } else {
                    err_resp(404, "route_not_found", "not found")
                }
            }
            _ => err_resp(404, "not_found", "unknown route"),
        }
    }

    async fn spawn_echo_server() -> (SocketAddr, Arc<AtomicUsize>, watch::Sender<bool>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let (stop_tx, mut stop_rx) = watch::channel(false);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() { break; }
                    }
                    res = listener.accept() => {
                        let Ok((mut s, _)) = res else { break; };
                        hits_bg.fetch_add(1, Ordering::Relaxed);
                        tokio::spawn(async move {
                            let mut buf = [0u8; 256];
                            if let Ok(n) = s.read(&mut buf).await {
                                let _ = s.write_all(&buf[..n]).await;
                            }
                        });
                    }
                }
            }
        });
        (addr, hits, stop_tx)
    }

    #[test]
    fn config_defaults_env_overrides_and_activation_rules() {
        let mut cfg = FabricIntegrationConfig::default();
        assert_eq!(cfg.enabled, None);
        assert_eq!(cfg.socket, DEFAULT_FABRIC_SOCKET);
        assert_eq!(cfg.business_id, DEFAULT_FABRIC_BUSINESS_ID);
        assert_eq!(cfg.quota_share_pct, DEFAULT_FABRIC_QUOTA_SHARE_PCT);

        cfg.apply_env_values(Some("true"), Some("/tmp/custom-fabricd.sock"), Some("s3cr3t"));
        assert_eq!(cfg.enabled, Some(true));
        assert_eq!(cfg.socket, "/tmp/custom-fabricd.sock");
        assert_eq!(cfg.auth_token, "s3cr3t");
        assert!(cfg.should_activate());

        cfg.apply_env_values(Some("false"), None, None);
        assert_eq!(cfg.enabled, Some(false));
        assert!(!cfg.should_activate());

        cfg.apply_env_values(Some("auto"), Some("http://127.0.0.1:9440"), None);
        assert_eq!(cfg.enabled, None);
        assert!(cfg.should_activate());

        let missing = FabricIntegrationConfig {
            enabled: None,
            socket: "/tmp/nonexistent-harbor-fabric-test-socket-99999.sock".into(),
            ..Default::default()
        };
        assert!(!missing.should_activate());
    }

    #[test]
    fn route_id_sanitization_and_scope_mapping() {
        assert_eq!(scope_for_link_class("iplc"), NetworkScope::PrivateIntranet);
        assert_eq!(
            scope_for_link_class("reverse_tunnel"),
            NetworkScope::ReverseTunnel
        );
        assert_eq!(scope_for_link_class("direct"), NetworkScope::PublicInternet);
        assert_eq!(scope_for_link_class(""), NetworkScope::PublicInternet);

        let clean = make_route_id("berth-hop", "7-to-15");
        assert_eq!(clean, "berth-hop-7-to-15");
        assert!(is_valid_route_id(&clean));

        let tricky = make_route_id("berth", "../evil/path?foo=bar#baz");
        assert!(is_valid_route_id(&tricky));
        assert!(!tricky.contains(".."));
        assert!(!tricky.contains('/'));

        let huge = make_route_id("berth-egress", &"a".repeat(200));
        assert!(huge.len() <= MAX_ROUTE_ID_LEN);
        assert!(is_valid_route_id(&huge));
    }

    #[tokio::test]
    async fn graceful_fallback_when_socket_does_not_exist() {
        let dir = tempfile::tempdir().unwrap();
        let missing_sock = dir.path().join("missing-fabricd.sock");
        let fabric_cfg = FabricIntegrationConfig {
            enabled: Some(true),
            socket: missing_sock.to_string_lossy().into_owned(),
            ..Default::default()
        };

        let bridge = FabricBridge::start_with_timing(
            fabric_cfg,
            7,
            "hyonix-sg",
            Duration::from_millis(300),
            Duration::from_secs(10),
        )
        .await
        .expect("bridge must start cleanly even when socket is absent");

        assert!(!bridge.is_registered().await);
        let route = bridge
            .ensure_tcp_route(
                "berth-hop-7-to-15",
                "berth-node-15",
                "127.0.0.1:19443",
                LinkDirection::Unidirectional,
                NetworkScope::PublicInternet,
            )
            .await;
        assert!(route.is_none(), "absent socket must cleanly return None");

        // End-to-end dial fallback seamlessly connects directly to the real target.
        let (echo_addr, hits, stop_echo) = spawn_echo_server().await;
        let mut stream = dial_tcp_with_fallback(
            Some(&bridge),
            "berth-fallback-test",
            "berth-node-15",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect("direct fallback dial must succeed");
        stream.write_all(b"ping-direct").await.unwrap();
        let mut reply = [0u8; 11];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ping-direct");
        assert_eq!(hits.load(Ordering::Relaxed), 1);

        bridge.shutdown().await;
        let _ = stop_echo.send(true);
    }

    #[tokio::test]
    async fn registers_business_heartbeats_caches_route_forwards_and_tears_down() {
        #[cfg(unix)]
        let server = MockFabricServer::start_unix(Some("berth-secret-tok"), 1).await;
        #[cfg(not(unix))]
        let server = MockFabricServer::start_tcp(Some("berth-secret-tok"), 1).await;

        let (echo_addr, hits, stop_echo) = spawn_echo_server().await;
        let declared_link = EligibleLink {
            from_node: "berth-node-7".into(),
            to_node: "berth-node-15".into(),
            direction: LinkDirection::Unidirectional,
            scope: NetworkScope::PrivateIntranet,
            endpoint: echo_addr.to_string(),
            pinned_hops: vec!["sg-iplc".into()],
        };

        let fabric_cfg = FabricIntegrationConfig {
            enabled: Some(true),
            socket: server.endpoint.clone(),
            auth_token: "berth-secret-tok".into(),
            quota_share_pct: 40,
            allowed_targets: vec![echo_addr.to_string()],
            allowed_peers: vec!["berth-node-15".into()],
            eligible_links: vec![declared_link.clone()],
            source_node_id: Some("berth-node-7".into()),
            ..Default::default()
        };

        let bridge = FabricBridge::start_with_timing(
            fabric_cfg,
            7,
            "hyonix-sg",
            Duration::from_secs(2),
            Duration::from_millis(200),
        )
        .await
        .expect("bridge started");

        assert!(bridge.is_registered().await);
        {
            let st = server.state.lock().await;
            let biz = st.last_business_req.as_ref().expect("business registered");
            assert_eq!(biz.business_id, "berth-edge");
            assert_eq!(biz.auth_token, "berth-secret-tok");
            assert_eq!(biz.quota_share_pct, 40);
            assert_eq!(biz.allowed_targets, vec![echo_addr.to_string()]);
            assert_eq!(biz.allowed_peers, vec!["berth-node-15".to_owned()]);
            assert_eq!(biz.eligible_links, vec![declared_link]);
        }

        // First call registers route with fabricd.
        let local_addr = bridge
            .ensure_tcp_route(
                "berth-hop-7-to-15",
                "berth-node-15",
                &echo_addr.to_string(),
                LinkDirection::Unidirectional,
                NetworkScope::PrivateIntranet,
            )
            .await
            .expect("route registered");

        // Second identical call hits in-memory cache without another RPC.
        let cached_addr = bridge
            .ensure_tcp_route(
                "berth-hop-7-to-15",
                "berth-node-15",
                &echo_addr.to_string(),
                LinkDirection::Unidirectional,
                NetworkScope::PrivateIntranet,
            )
            .await
            .expect("cached route returned");
        assert_eq!(local_addr, cached_addr);
        assert_eq!(server.state.lock().await.register_route_calls, 1);

        // Because operator declared explicit eligible_links on business, per-route eligible_links
        // must remain empty so fabricd enforces the operator's hard filter.
        {
            let st = server.state.lock().await;
            let r = st.last_route_req.as_ref().unwrap();
            assert!(r.eligible_links.is_empty());
            assert_eq!(r.link_direction, LinkDirection::Unidirectional);
            assert_eq!(r.network_scope, NetworkScope::PrivateIntranet);
        }

        // Verify live L4 forwarding through the returned local listener!
        let mut stream = dial_tcp_with_fallback(
            Some(&bridge),
            "berth-hop-7-to-15",
            "berth-node-15",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PrivateIntranet,
            Duration::from_secs(2),
        )
        .await
        .expect("dial via fabric listener");
        assert_eq!(stream.peer_addr().unwrap(), local_addr);
        stream.write_all(b"hello-fabric").await.unwrap();
        let mut reply = [0u8; 12];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"hello-fabric");
        assert_eq!(hits.load(Ordering::Relaxed), 1);

        // Wait for at least one automatic lease heartbeat (`ttl_secs = 1` -> interval ~333ms).
        let heartbeat_seen = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if server.state.lock().await.heartbeat_calls >= 1 {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap_or(false);
        assert!(heartbeat_seen, "background heartbeat must renew lease");

        // Graceful shutdown must cancel heartbeat and unregister active Berth routes.
        let expected_rid = canonical_destination_route_id(
            "berth-hop-7-to-15",
            "berth-node-15",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PrivateIntranet,
        );
        bridge.shutdown().await;
        assert_eq!(bridge.active_route_count().await, 0);
        assert!(
            server
                .state
                .lock()
                .await
                .unregister_route_calls
                .contains(&expected_rid),
            "shutdown must unregister active route"
        );

        server.stop().await;
        let _ = stop_echo.send(true);
    }

    #[tokio::test]
    async fn reregisters_business_and_routes_after_simulated_fabricd_restart() {
        let server = MockFabricServer::start_tcp(Some("restart-tok"), 1).await;
        let (echo_addr, _hits, stop_echo) = spawn_echo_server().await;

        let fabric_cfg = FabricIntegrationConfig {
            enabled: Some(true),
            socket: server.endpoint.clone(),
            auth_token: "restart-tok".into(),
            ..Default::default()
        };
        let bridge = FabricBridge::start_with_timing(
            fabric_cfg,
            15,
            "legend-sg",
            Duration::from_secs(2),
            Duration::from_millis(150),
        )
        .await
        .expect("bridge started");

        let lease_before = bridge.current_lease_id().await.expect("initial lease");
        let listen_before = bridge
            .ensure_tcp_route(
                "berth-rev-15",
                "berth-rev-hub",
                &echo_addr.to_string(),
                LinkDirection::Unidirectional,
                NetworkScope::ReverseTunnel,
            )
            .await
            .expect("initial route registered");

        // Simulate `fabricd` restart: wipes in-memory businesses & routes so next heartbeat gets
        // HTTP 404 `business_not_found`.
        server.simulate_restart().await;

        // Heartbeat loop detects `business_not_found`, re-registers business AND restores route.
        let recovered = tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                if let Some(cur_lease) = bridge.current_lease_id().await
                    && cur_lease != lease_before
                    && let Some(new_listen) = bridge
                        .ensure_tcp_route(
                            "berth-rev-15",
                            "berth-rev-hub",
                            &echo_addr.to_string(),
                            LinkDirection::Unidirectional,
                            NetworkScope::ReverseTunnel,
                        )
                        .await
                    && new_listen != listen_before
                {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap_or(false);
        assert!(
            recovered,
            "bridge must auto re-register business and restore routes after business_not_found"
        );
        assert!(server.state.lock().await.register_business_calls >= 2);

        // Also test immediate on-demand recovery when `ensure_tcp_route` itself sees `business_not_found`.
        server.simulate_restart().await;
        let on_demand = bridge
            .ensure_tcp_route(
                "berth-ondemand-route",
                "berth-node-9",
                &echo_addr.to_string(),
                LinkDirection::Unidirectional,
                NetworkScope::PublicInternet,
            )
            .await;
        assert!(
            on_demand.is_some(),
            "ensure_tcp_route must recover immediately on business_not_found"
        );

        bridge.shutdown().await;
        server.stop().await;
        let _ = stop_echo.send(true);
    }

    #[tokio::test]
    async fn quota_rejection_falls_back_and_ssrf_runs_before_fabric() {
        let server = MockFabricServer::start_tcp(None, 60).await;
        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                ..Default::default()
            },
            15,
            "landing-15",
            Duration::from_secs(2),
            Duration::from_millis(200),
        )
        .await
        .expect("bridge started");

        // 1. SSRF validation MUST run BEFORE FabricBridge is ever touched (even when opt-in
        //    `proxy_egress: true` is enabled)!
        let egress_bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                proxy_egress: true,
                ..Default::default()
            },
            15,
            "landing-15",
            Duration::from_secs(2),
            Duration::from_millis(200),
        )
        .await
        .expect("egress bridge started");
        let guard = CompatSsrfGuard::new(&[], &[]).with_fabric(Arc::clone(&egress_bridge));
        for blocked in [
            ("169.254.169.254", 443),
            ("127.0.0.1", 443),
            ("10.0.0.1", 443),
            ("100.64.0.1", 443),
            ("localhost", 443),
        ] {
            let err = guard
                .dial_validated_tcp(blocked.0, blocked.1)
                .await
                .expect_err("SSRF guard must block private/IMDS/loopback targets");
            assert!(err.is_policy_forbidden());
        }
        let connect_err = guard
            .dial_validated_public_tcp("169.254.169.254:80")
            .await
            .expect_err("SSRF guard must block IMDS on CONNECT");
        assert!(connect_err.is_policy_forbidden());
        assert_eq!(
            server.state.lock().await.register_route_calls,
            0,
            "SSRF-blocked targets must NEVER reach HarborFabric"
        );
        egress_bridge.shutdown().await;

        // 2. When fabricd rejects route registration (e.g. hard carrier quota 429),
        //    ensure_tcp_route cleanly returns None and marks hard_exhausted without destroying
        //    the business lease.
        server.state.lock().await.reject_routes_with = Some((
            429,
            "hard_quota_exhausted".into(),
            "VPS monthly carrier quota exceeded".into(),
        ));
        let rejected = bridge
            .ensure_tcp_route(
                "berth-egress-openai",
                "upstream-api.openai.com",
                "203.0.113.10:443",
                LinkDirection::Unidirectional,
                NetworkScope::PublicInternet,
            )
            .await;
        assert!(rejected.is_none());
        assert!(bridge.is_hard_exhausted().await);
        assert!(
            bridge.is_registered().await,
            "per-route quota/policy rejection must not destroy business lease"
        );

        // 3. Once quota recovers, direct dial fallback still works when a cached listener is torn down!
        server.state.lock().await.reject_routes_with = None;
        assert_eq!(bridge.refresh_quota_status().await, Some(false));
        assert!(!bridge.is_hard_exhausted().await);
        let (echo_addr, hits, stop_echo) = spawn_echo_server().await;
        let resolved_stale = bridge
            .ensure_tcp_route_until(
                "berth-stale-listener",
                "berth-node-9",
                &echo_addr.to_string(),
                LinkDirection::Unidirectional,
                NetworkScope::PublicInternet,
                Instant::now() + Duration::from_secs(2),
            )
            .await
            .expect("route registered");
        assert_ne!(resolved_stale.local_listen_addr, echo_addr);
        // Kill the mock route listener while bridge still has resolved_stale cached.
        let killed = AtomicBool::new(false);
        {
            let mut st = server.state.lock().await;
            if let Some((_, cancel)) = st.routes.remove(&resolved_stale.route_id) {
                let _ = cancel.send(true);
                killed.store(true, Ordering::SeqCst);
            }
        }
        assert!(killed.load(Ordering::SeqCst));
        tokio::time::sleep(Duration::from_millis(50)).await;

        let mut s = dial_tcp_with_fallback(
            Some(&bridge),
            "berth-stale-listener",
            "berth-node-9",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect("stale cached listener must transparently fall back to direct dial");
        s.write_all(b"ok").await.unwrap();
        let mut buf = [0u8; 2];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ok");
        assert_eq!(hits.load(Ordering::Relaxed), 1);

        bridge.shutdown().await;
        server.stop().await;
        let _ = stop_echo.send(true);
    }

    #[tokio::test]
    async fn reverse_tunnel_client_establishes_brt2_session_via_fabric_bridge() {
        use crate::admission::AdmissionGate;
        use crate::cage::LandingCageExecutor;
        use crate::config::{ROLE_LANDING, ROLE_TRANSIT};
        use crate::reverse_tunnel::{ReverseTunnelClient, ReverseTunnelHub};
        use crate::server::EdgeServer;
        use ed25519_dalek::SigningKey;
        use http::Request;
        use http_body_util::{BodyExt, Empty};

        let server = MockFabricServer::start_tcp(Some("rev-tok"), 60).await;
        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                auth_token: "rev-tok".into(),
                ..Default::default()
            },
            15,
            "landing-15",
            Duration::from_secs(2),
            Duration::from_millis(200),
        )
        .await
        .expect("bridge started");

        let hub_sk = SigningKey::from_bytes(&[7u8; 32]);
        let client_sk = SigningKey::from_bytes(&[15u8; 32]);
        let mut hub_peers = HashMap::new();
        hub_peers.insert(15, client_sk.verifying_key());
        let mut client_peers = HashMap::new();
        client_peers.insert(7, hub_sk.verifying_key());

        let (stop_tx, stop_rx) = watch::channel(false);
        let hub = ReverseTunnelHub::new(7, hub_sk, hub_peers);
        let probe_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hub_addr = probe_ln.local_addr().unwrap();
        drop(probe_ln);
        {
            let h = Arc::clone(&hub);
            let rx = stop_rx.clone();
            let addr_s = hub_addr.to_string();
            tokio::spawn(async move {
                let _ = h.listen_and_serve(&addr_s, rx).await;
            });
        }
        tokio::time::sleep(Duration::from_millis(50)).await;

        let mut landing_cfg = Config {
            node_id: 15,
            node_name: "landing-15".into(),
            roles: vec![ROLE_LANDING.into(), ROLE_TRANSIT.into()],
            ..Config::default()
        };
        landing_cfg.apply_defaults();
        let ssrf = Arc::new(CompatSsrfGuard::new(&[], &[]));
        let gate = AdmissionGate::new(None, None, None, 0, 0);
        let srv = EdgeServer::new_with_fabric(
            landing_cfg,
            None,
            gate,
            None,
            None,
            LandingCageExecutor::new(Arc::clone(&ssrf)),
            ssrf,
            Some(Arc::clone(&bridge)),
        );

        let rev_client = ReverseTunnelClient::new_with_fabric(
            15,
            client_sk,
            hub_addr.to_string(),
            client_peers,
            Some(Arc::clone(&bridge)),
        );
        {
            let c = Arc::clone(&rev_client);
            let svc = srv.service();
            let rx = stop_rx.clone();
            tokio::spawn(async move {
                c.run(svc, rx).await;
            });
        }

        let connected = tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                if hub.connected_node_ids().contains(&15) {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
        })
        .await
        .unwrap_or(false);
        assert!(connected, "BRT2 reverse tunnel must connect via FabricBridge");

        // Verify mock fabricd registered a ReverseTunnel route targeting the hub address!
        {
            let st = server.state.lock().await;
            assert!(st.register_route_calls >= 1);
            let route = st.last_route_req.as_ref().expect("route registered");
            assert_eq!(route.network_scope, NetworkScope::ReverseTunnel);
            assert_eq!(route.link_direction, LinkDirection::Unidirectional);
            assert_eq!(route.target_addr, hub_addr.to_string());
        }

        // Send a real H2 /healthz request over the BRT2-over-Fabric tunnel!
        let body = Empty::<bytes::Bytes>::new()
            .map_err(|never| match never {})
            .boxed();
        let req = Request::builder()
            .method("GET")
            .uri("http://node-15.edge.internal/healthz")
            .body(body)
            .unwrap();
        let resp = hub.round_trip(15, req).await.expect("round_trip via BRT2");
        assert_eq!(resp.status().as_u16(), 200);

        let _ = stop_tx.send(true);
        bridge.shutdown().await;
        server.stop().await;
    }

    #[tokio::test]
    async fn transit_next_hop_dispatch_routes_iplc_hop_via_fabric_bridge() {
        use crate::admission::AdmissionGate;
        use crate::cage::LandingCageExecutor;
        use crate::config::ROLE_TRANSIT;
        use crate::proto::{
            HEADER_HOP_INDEX, HEADER_LEASE, HEADER_ROUTE, HEADER_UPSTREAM_METHOD,
            HEADER_UPSTREAM_URL, RevocationSnapshot, RouteHop, SessionLeaseClaims,
            TUNNEL_EXECUTE_PATH, encode_route_header, now_unix, sign_lease,
            sign_revocation_snapshot,
        };
        use crate::server::EdgeServer;
        use ed25519_dalek::SigningKey;
        use http::{Method, Request, Response};
        use http_body_util::Full;
        use hyper::service::service_fn;
        use hyper_util::rt::{TokioExecutor, TokioIo};
        use std::collections::BTreeMap;

        let server = MockFabricServer::start_tcp(Some("hop-tok"), 60).await;
        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                auth_token: "hop-tok".into(),
                ..Default::default()
            },
            7,
            "transit-7",
            Duration::from_secs(2),
            Duration::from_millis(200),
        )
        .await
        .expect("bridge started");

        // Start a minimal h2c peer pretending to be landing node 15.
        let peer_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer_ln.local_addr().unwrap();
        let expected_authority = peer_addr.to_string();
        let peer_hits = Arc::new(AtomicUsize::new(0));
        let peer_hits_bg = Arc::clone(&peer_hits);
        let seen_authorities = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_authorities_bg = Arc::clone(&seen_authorities);
        let (stop_tx, mut stop_rx) = watch::channel(false);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() { break; }
                    }
                    res = peer_ln.accept() => {
                        let Ok((stream, _)) = res else { break; };
                        let hits_c = Arc::clone(&peer_hits_bg);
                        let auths_c = Arc::clone(&seen_authorities_bg);
                        tokio::spawn(async move {
                            let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                                let hits_inner = Arc::clone(&hits_c);
                                let auths_inner = Arc::clone(&auths_c);
                                async move {
                                    assert_eq!(req.uri().path(), TUNNEL_EXECUTE_PATH);
                                    if let Some(auth) = req.uri().authority() {
                                        auths_inner.lock().await.push(auth.as_str().to_owned());
                                    }
                                    assert_eq!(
                                        req.headers().get(HEADER_HOP_INDEX).and_then(|v| v.to_str().ok()),
                                        Some("1")
                                    );
                                    use http_body_util::BodyExt as _;
                                    let body_bytes = req
                                        .into_body()
                                        .collect()
                                        .await
                                        .expect("collect forwarded body")
                                        .to_bytes();
                                    assert_eq!(&body_bytes[..], b"{\"ok\":true}");
                                    hits_inner.fetch_add(1, Ordering::Relaxed);
                                    Ok::<_, std::convert::Infallible>(
                                        Response::builder()
                                            .status(200)
                                            .body(Full::new(bytes::Bytes::from_static(b"via-fabric-hop")))
                                            .unwrap(),
                                    )
                                }
                            });
                            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                                .serve_connection(TokioIo::new(stream), svc)
                                .await;
                        });
                    }
                }
            }
        });

        let central_sk = SigningKey::from_bytes(&[99u8; 32]);
        let central_vk = central_sk.verifying_key();
        let now = now_unix();
        let mut snap = RevocationSnapshot {
            seq: 1,
            issued_at: now - 5,
            valid_until: now + 300,
            revoked_lease_ids: vec![],
            revoked_grant_ids: vec![],
            revoked_api_key_ids: vec![],
            cage_min_epochs: BTreeMap::new(),
            kid: String::new(),
            sig: String::new(),
        };
        sign_revocation_snapshot(&central_sk, "k1", &mut snap).unwrap();

        let route = vec![
            RouteHop {
                node_id: 7,
                node_name: "transit-7".into(),
                role: ROLE_TRANSIT.into(),
                addr: "127.0.0.1:19443".into(),
                link_class: "direct".into(),
            },
            RouteHop {
                node_id: 15,
                node_name: "landing-15".into(),
                role: "landing".into(),
                addr: peer_addr.to_string(),
                link_class: "iplc".into(),
            },
        ];
        let claims = SessionLeaseClaims {
            lease_id: "lease-fabric-hop".into(),
            jti: "jti-fabric-hop".into(),
            user_id: 1,
            api_key_id: 1,
            work_session_id: 1,
            platform: "openai".into(),
            account_id: 42,
            cage_id: 1,
            cage_epoch: 1,
            grant_id: 55,
            ingress_node_id: 7,
            landing_node_id: 15,
            route_chain: route.clone(),
            cohort_timezone: "Asia/Singapore".into(),
            cohort_country_code: "SG".into(),
            cohort_locale: "en-US".into(),
            rev_seq: 1,
            lease_epoch: 1,
            iat: now - 5,
            exp: now + 300,
        };
        let lease_tok = sign_lease(&central_sk, "k1", &claims).unwrap();

        let gate = AdmissionGate::new(Some(central_vk), None, None, 0, 0);
        gate.update_snapshot(snap).unwrap();
        let mut transit_cfg = Config {
            node_id: 7,
            node_name: "transit-7".into(),
            roles: vec![ROLE_TRANSIT.into()],
            ..Config::default()
        };
        transit_cfg.apply_defaults();
        let ssrf = Arc::new(CompatSsrfGuard::new(&[], &[]));
        let transit_srv = EdgeServer::new_with_fabric(
            transit_cfg,
            None,
            gate,
            None,
            None,
            LandingCageExecutor::new(Arc::clone(&ssrf)),
            ssrf,
            Some(Arc::clone(&bridge)),
        );

        let transit_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let transit_addr = transit_ln.local_addr().unwrap();
        drop(transit_ln);
        {
            let s = Arc::clone(&transit_srv);
            let rx = stop_tx.subscribe();
            let addr_s = transit_addr.to_string();
            tokio::spawn(async move {
                let _ = s.listen_and_serve(&addr_s, rx).await;
            });
        }
        tokio::time::sleep(Duration::from_millis(50)).await;

        let client = reqwest::Client::new();
        let resp = client
            .request(Method::POST, format!("http://{transit_addr}{TUNNEL_EXECUTE_PATH}"))
            .header(HEADER_LEASE, &lease_tok)
            .header(HEADER_ROUTE, encode_route_header(&route).unwrap())
            .header(HEADER_HOP_INDEX, "0")
            .header(HEADER_UPSTREAM_METHOD, "POST")
            .header(HEADER_UPSTREAM_URL, "https://api.openai.com/v1/responses")
            .body("{\"ok\":true}")
            .send()
            .await
            .expect("transit request");
        assert_eq!(resp.status().as_u16(), 200);
        let body = resp.bytes().await.unwrap();
        assert_eq!(&body[..], b"via-fabric-hop");
        assert_eq!(peer_hits.load(Ordering::Relaxed), 1);

        let expected_hop_rid = make_destination_route_id(
            "berth-hop-7",
            "berth-node-15",
            &peer_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PrivateIntranet,
        );
        {
            let st = server.state.lock().await;
            assert_eq!(st.register_route_calls, 1);
            let r = st.last_route_req.as_ref().expect("hop route registered");
            assert_eq!(r.route_id, expected_hop_rid);
            assert_eq!(r.target_node_id, "berth-node-15");
            assert_eq!(r.target_addr, peer_addr.to_string());
            assert_eq!(r.network_scope, NetworkScope::PrivateIntranet);
            assert_eq!(r.link_direction, LinkDirection::Unidirectional);
        }
        // HTTP/2 `:authority` MUST remain the original logical `peer_addr`, NEVER loopback!
        assert_eq!(
            seen_authorities.lock().await.as_slice(),
            std::slice::from_ref(&expected_authority)
        );

        // Kill the fabricd route listener & pooled H2 connection; the VERY NEXT streaming POST
        // must fall back cleanly inside `FabricH2cConnector` BEFORE sending the request body!
        {
            let mut st = server.state.lock().await;
            for (_, (_, cancel)) in st.routes.drain() {
                let _ = cancel.send(true);
            }
            st.reject_routes_with = Some((503, "daemon_unavailable".into(), "down".into()));
        }
        tokio::time::sleep(Duration::from_millis(60)).await;

        let resp2 = client
            .request(Method::POST, format!("http://{transit_addr}{TUNNEL_EXECUTE_PATH}"))
            .header(HEADER_LEASE, &lease_tok)
            .header(HEADER_ROUTE, encode_route_header(&route).unwrap())
            .header(HEADER_HOP_INDEX, "0")
            .header(HEADER_UPSTREAM_METHOD, "POST")
            .header(HEADER_UPSTREAM_URL, "https://api.openai.com/v1/responses")
            .body("{\"ok\":true}")
            .send()
            .await
            .expect("transit direct fallback request");
        assert_eq!(resp2.status().as_u16(), 200);
        let body2 = resp2.bytes().await.unwrap();
        assert_eq!(&body2[..], b"via-fabric-hop");
        assert_eq!(peer_hits.load(Ordering::Relaxed), 2);
        assert_eq!(
            seen_authorities.lock().await.as_slice(),
            &[expected_authority.clone(), expected_authority]
        );

        let _ = stop_tx.send(true);
        bridge.shutdown().await;
        server.stop().await;
    }

    async fn spawn_persistent_echo_server() -> (SocketAddr, watch::Sender<bool>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, mut stop_rx) = watch::channel(false);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() { break; }
                    }
                    res = listener.accept() => {
                        let Ok((mut s, _)) = res else { break; };
                        tokio::spawn(async move {
                            let mut buf = [0u8; 256];
                            loop {
                                match s.read(&mut buf).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        if s.write_all(&buf[..n]).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                        });
                    }
                }
            }
        });
        (addr, stop_tx)
    }

    #[tokio::test]
    async fn destination_specific_route_id_preserves_active_flow_across_ip_rotation() {
        let server = MockFabricServer::start_tcp(None, 60).await;
        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                ..Default::default()
            },
            7,
            "transit-7",
            Duration::from_secs(2),
            Duration::from_millis(200),
        )
        .await
        .expect("bridge started");

        let (echo1, stop1) = spawn_persistent_echo_server().await;
        let (echo2, stop2) = spawn_persistent_echo_server().await;

        // Open a live TCP stream to IP/port #1 using logical route name "berth-egress-api".
        let mut flow1 = dial_tcp_with_fallback(
            Some(&bridge),
            "berth-egress-api",
            "upstream-api.example.com",
            &echo1.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect("flow1 dial");
        flow1.write_all(b"gen1-a").await.unwrap();
        let mut r1 = [0u8; 6];
        flow1.read_exact(&mut r1).await.unwrap();
        assert_eq!(&r1, b"gen1-a");

        // Simulate DNS rotation: SAME logical route name & target_node_id, NEW concrete target_addr!
        let mut flow2 = dial_tcp_with_fallback(
            Some(&bridge),
            "berth-egress-api",
            "upstream-api.example.com",
            &echo2.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect("flow2 dial");
        flow2.write_all(b"gen2-a").await.unwrap();
        let mut r2 = [0u8; 6];
        flow2.read_exact(&mut r2).await.unwrap();
        assert_eq!(&r2, b"gen2-a");

        // Both routes coexist as distinct immutable route IDs; flow1 MUST stay alive!
        assert_eq!(bridge.active_route_count().await, 2);
        assert_eq!(server.state.lock().await.routes.len(), 2);

        flow1.write_all(b"gen1-b").await.unwrap();
        let mut r1b = [0u8; 6];
        flow1
            .read_exact(&mut r1b)
            .await
            .expect("active flow on previous IP must not be killed by IP rotation");
        assert_eq!(&r1b, b"gen1-b");

        let _ = stop1.send(true);
        let _ = stop2.send(true);
        bridge.shutdown().await;
        server.stop().await;
    }

    #[tokio::test]
    async fn bounded_route_cache_evicts_lru_and_unregisters_from_fabricd() {
        let server = MockFabricServer::start_tcp(None, 60).await;
        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                max_cached_routes: 2,
                ..Default::default()
            },
            7,
            "transit-7",
            Duration::from_secs(2),
            Duration::from_millis(200),
        )
        .await
        .expect("bridge started");

        let r1 = bridge
            .ensure_tcp_route_until(
                "berth-lru",
                "node-1",
                "127.0.0.1:41001",
                LinkDirection::Unidirectional,
                NetworkScope::PublicInternet,
                Instant::now() + Duration::from_secs(2),
            )
            .await
            .expect("route 1");
        let r2 = bridge
            .ensure_tcp_route_until(
                "berth-lru",
                "node-2",
                "127.0.0.1:41002",
                LinkDirection::Unidirectional,
                NetworkScope::PublicInternet,
                Instant::now() + Duration::from_secs(2),
            )
            .await
            .expect("route 2");

        // Touch route 1 again so route 2 becomes least-recently-used.
        let r1_again = bridge
            .ensure_tcp_route_until(
                "berth-lru",
                "node-1",
                "127.0.0.1:41001",
                LinkDirection::Unidirectional,
                NetworkScope::PublicInternet,
                Instant::now() + Duration::from_secs(2),
            )
            .await
            .expect("route 1 cache hit");
        assert_eq!(r1_again.local_listen_addr, r1.local_listen_addr);

        // Inserting route 3 must evict route 2 (LRU) and unregister it from fabricd!
        let r3 = bridge
            .ensure_tcp_route_until(
                "berth-lru",
                "node-3",
                "127.0.0.1:41003",
                LinkDirection::Unidirectional,
                NetworkScope::PublicInternet,
                Instant::now() + Duration::from_secs(2),
            )
            .await
            .expect("route 3");

        assert_eq!(bridge.active_route_count().await, 2);
        {
            let st = server.state.lock().await;
            assert!(
                st.unregister_route_calls.contains(&r2.route_id),
                "evicted LRU route must be unregistered from fabricd"
            );
            assert!(st.routes.contains_key(&r1.route_id));
            assert!(!st.routes.contains_key(&r2.route_id));
            assert!(st.routes.contains_key(&r3.route_id));
        }

        bridge.shutdown().await;
        server.stop().await;
    }

    #[tokio::test]
    async fn hard_exhausted_bypasses_fabricd_before_loopback_and_recovers() {
        let server = MockFabricServer::start_tcp(None, 60).await;
        let (echo_addr, hits, stop_echo) = spawn_echo_server().await;
        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                ..Default::default()
            },
            7,
            "transit-7",
            Duration::from_secs(2),
            Duration::from_millis(200),
        )
        .await
        .expect("bridge started");

        // Healthy initially -> registers route and dials loopback listener.
        let s1 = dial_tcp_with_fallback(
            Some(&bridge),
            "berth-quota-test",
            "berth-node-15",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect("dial via fabric");
        assert_ne!(s1.peer_addr().unwrap(), echo_addr);
        drop(s1);
        let calls_before = server.state.lock().await.register_route_calls;

        // Mark `fabricd` VPS carrier quota hard_exhausted and refresh status.
        server.state.lock().await.hard_exhausted = true;
        assert_eq!(bridge.refresh_quota_status().await, Some(true));
        assert!(bridge.is_hard_exhausted().await);

        // Must immediately bypass `fabricd` BEFORE loopback connect and dial echo_addr directly!
        let mut s2 = dial_tcp_with_fallback(
            Some(&bridge),
            "berth-quota-test-2",
            "berth-node-15",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect("direct fallback when hard_exhausted");
        assert_eq!(
            s2.peer_addr().unwrap(),
            echo_addr,
            "hard_exhausted must bypass loopback and dial direct"
        );
        s2.write_all(b"direct").await.unwrap();
        let mut buf = [0u8; 6];
        s2.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"direct");
        assert_eq!(
            server.state.lock().await.register_route_calls,
            calls_before,
            "hard_exhausted must not send new route registrations"
        );
        assert!(hits.load(Ordering::Relaxed) >= 1);

        // Recovery: once hard_exhausted clears, FabricBridge resumes using fabricd.
        server.state.lock().await.hard_exhausted = false;
        assert_eq!(bridge.refresh_quota_status().await, Some(false));
        let s3 = dial_tcp_with_fallback(
            Some(&bridge),
            "berth-quota-test",
            "berth-node-15",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect("dial via fabric after recovery");
        assert_ne!(s3.peer_addr().unwrap(), echo_addr);

        let _ = stop_echo.send(true);
        bridge.shutdown().await;
        server.stop().await;
    }

    #[tokio::test]
    async fn business_eligible_links_stay_empty_unless_explicitly_configured() {
        let server = MockFabricServer::start_tcp(None, 60).await;
        let mut cfg = Config {
            node_id: 7,
            node_name: "transit-7".into(),
            reverse_tunnel_dial_addr: "203.0.113.5:19444".into(),
            mgmt_central_target: "203.0.113.6:18443".into(),
            fabric: FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                ..Default::default()
            },
            ..Config::default()
        };
        cfg.apply_defaults();

        let bridge = FabricBridge::start_if_enabled(&cfg)
            .await
            .expect("bridge started");
        {
            let st = server.state.lock().await;
            let biz = st.last_business_req.as_ref().expect("business registered");
            assert!(
                biz.eligible_links.is_empty(),
                "RegisterBusinessRequest.eligible_links must remain empty unless explicitly configured"
            );
        }

        bridge.shutdown().await;
        server.stop().await;
    }

    #[tokio::test]
    async fn proxy_egress_defaults_to_direct_and_supports_opt_in() {
        let server = MockFabricServer::start_tcp(None, 60).await;
        let (echo_addr, hits, stop_echo) = spawn_echo_server().await;
        let allow = vec![echo_addr.to_string()];

        // Default `proxy_egress: false`: CompatSsrfGuard dials direct without touching fabricd.
        let bridge_default = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                ..Default::default()
            },
            15,
            "landing-15",
            Duration::from_secs(2),
            Duration::from_millis(200),
        )
        .await
        .expect("default bridge");
        assert!(!bridge_default.proxy_egress_enabled());
        let guard_default =
            CompatSsrfGuard::new(&[], &allow).with_fabric(Arc::clone(&bridge_default));

        let s_http = guard_default
            .dial_validated_tcp("127.0.0.1", echo_addr.port())
            .await
            .expect("direct validated tcp");
        assert_eq!(s_http.peer_addr().unwrap(), echo_addr);
        let (s_conn, _) = guard_default
            .dial_validated_public_tcp(&echo_addr.to_string())
            .await
            .expect("direct connect tcp");
        assert_eq!(s_conn.peer_addr().unwrap(), echo_addr);
        assert_eq!(server.state.lock().await.register_route_calls, 0);
        bridge_default.shutdown().await;

        // Opt-in `proxy_egress: true`: CompatSsrfGuard routes validated concrete ip:port via fabricd.
        let bridge_opt_in = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                proxy_egress: true,
                ..Default::default()
            },
            15,
            "landing-15",
            Duration::from_secs(2),
            Duration::from_millis(200),
        )
        .await
        .expect("opt-in bridge");
        assert!(bridge_opt_in.proxy_egress_enabled());
        let guard_opt_in =
            CompatSsrfGuard::new(&[], &allow).with_fabric(Arc::clone(&bridge_opt_in));

        let mut s_fabric = guard_opt_in
            .dial_validated_tcp("127.0.0.1", echo_addr.port())
            .await
            .expect("fabric egress tcp");
        assert_ne!(s_fabric.peer_addr().unwrap(), echo_addr);
        s_fabric.write_all(b"egress").await.unwrap();
        let mut buf = [0u8; 6];
        s_fabric.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"egress");
        assert_eq!(server.state.lock().await.register_route_calls, 1);
        assert!(hits.load(Ordering::Relaxed) >= 1);

        bridge_opt_in.shutdown().await;
        let _ = stop_echo.send(true);
        server.stop().await;
    }

    #[tokio::test]
    async fn shared_deadline_bounds_hung_fabricd_and_falls_back_to_direct() {
        let server = MockFabricServer::start_tcp(None, 60).await;
        let (echo_addr, _hits, stop_echo) = spawn_echo_server().await;
        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                ..Default::default()
            },
            7,
            "transit-7",
            Duration::from_secs(2),
            Duration::from_millis(200),
        )
        .await
        .expect("bridge started");

        // Stall route registration for 3s while caller gives a 400ms total dial_timeout.
        server.state.lock().await.route_delay_prefix =
            Some(("berth-slow".into(), Duration::from_secs(3)));

        let start = Instant::now();
        let mut s = dial_tcp_with_fallback(
            Some(&bridge),
            "berth-slow-hop",
            "berth-node-15",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_millis(400),
        )
        .await
        .expect("must fall back cleanly to direct within shared deadline");
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_millis(650),
            "total dial + fallback elapsed {elapsed:?} exceeded shared deadline budget"
        );
        assert_eq!(s.peer_addr().unwrap(), echo_addr);
        s.write_all(b"fast").await.unwrap();
        let mut buf = [0u8; 4];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"fast");

        let _ = stop_echo.send(true);
        bridge.shutdown().await;
        server.stop().await;
    }

    #[tokio::test]
    async fn per_route_coordination_does_not_block_unrelated_routes() {
        let server = MockFabricServer::start_tcp(None, 60).await;
        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                ..Default::default()
            },
            7,
            "transit-7",
            Duration::from_secs(2),
            Duration::from_millis(200),
        )
        .await
        .expect("bridge started");

        server.state.lock().await.route_delay_prefix =
            Some(("berth-route-a".into(), Duration::from_millis(600)));

        let b_a = Arc::clone(&bridge);
        let task_a = tokio::spawn(async move {
            b_a.ensure_tcp_route(
                "berth-route-a",
                "node-a",
                "127.0.0.1:42001",
                LinkDirection::Unidirectional,
                NetworkScope::PublicInternet,
            )
            .await
        });

        tokio::time::sleep(Duration::from_millis(40)).await;
        let start_b = Instant::now();
        let res_b = bridge
            .ensure_tcp_route(
                "berth-route-b",
                "node-b",
                "127.0.0.1:42002",
                LinkDirection::Unidirectional,
                NetworkScope::PublicInternet,
            )
            .await;
        let elapsed_b = start_b.elapsed();
        assert!(res_b.is_some());
        assert!(
            elapsed_b < Duration::from_millis(300),
            "unrelated route B waited {elapsed_b:?} behind stalled route A"
        );
        assert!(task_a.await.unwrap().is_some());

        bridge.shutdown().await;
        server.stop().await;
    }

    #[tokio::test]
    async fn parallel_shutdown_unregisters_many_routes_within_global_deadline() {
        let server = MockFabricServer::start_tcp(None, 60).await;
        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                ..Default::default()
            },
            7,
            "transit-7",
            Duration::from_secs(2),
            Duration::from_millis(200),
        )
        .await
        .expect("bridge started");

        for i in 0..16u16 {
            let res = bridge
                .ensure_tcp_route(
                    "berth-par",
                    &format!("node-{i}"),
                    &format!("127.0.0.1:{}", 43000 + i),
                    LinkDirection::Unidirectional,
                    NetworkScope::PublicInternet,
                )
                .await;
            assert!(res.is_some());
        }
        assert_eq!(bridge.active_route_count().await, 16);

        // 16 × 120ms = 1920ms sequentially, but ~150ms in parallel!
        server.state.lock().await.unregister_delay = Duration::from_millis(120);
        let start = Instant::now();
        bridge.shutdown().await;
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_millis(900),
            "parallel shutdown took {elapsed:?} instead of running concurrently"
        );
        assert_eq!(server.state.lock().await.unregister_route_calls.len(), 16);

        server.stop().await;
    }
}
