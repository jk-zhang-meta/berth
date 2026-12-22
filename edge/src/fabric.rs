//! Optional, zero-SPOF integration with a local `HarborFabric` (`fabricd`) L4 forwarding daemon.
//!
//! # Architectural Invariants
//! - **100% Safe Rust**: inherits crate-level `#![forbid(unsafe_code)]`.
//! - **Strict Policy vs Mechanism Separation**: `berth-edge` retains ALL L7 and security policy
//!   (BoringSSL+H2 Cage, RPM/TPM admission, WAL, SSRF validation, Ed25519 lease & peer auth).
//!   `HarborFabric` only receives caller-declared `allowed_targets`, `allowed_peers`,
//!   `eligible_links` (`LinkDirection`, `NetworkScope`), and L4 route forwarding registrations.
//! - **Zero Single Point of Failure**: if `fabricd` is absent, unreachable, restarting, or reports
//!   hard quota exhaustion, `FabricBridge` logs a clear warning and returns `Ok(None)` so callers
//!   transparently fall back to Berth's existing direct dialer. Explicit carrier policy rejections
//!   (`403 carrier_policy_rejected` or `Enforce` mode `!direct_allowed` without `operator_override`)
//!   propagate `FabricDialError::CarrierPolicyRejected` (`io::ErrorKind::PermissionDenied`) so
//!   Berth never silently bypasses carrier enforcement by direct-dialing a forbidden IP.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
#[cfg(unix)]
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use fabric_proto::{
    AcceptTrunkRequest, AcceptTrunkResponse, DEFAULT_SOCKET_PATH, DialTrunkRequest,
    DialTrunkResponse, EligibleLink, FabricClient, FabricClientError, FibPath, HeartbeatRequest,
    LinkDirection, MAX_ROUTE_ID_LEN, NetworkScope, PlanTrunkRequest, PlanTrunkResponse,
    RegisterBusinessRequest, RegisterRouteRequest, RegisterRouteResponse,
    RegisterTrunkServiceRequest, RegisterTrunkServiceResponse, ResolveRouteRequest,
    ResolveRouteResponse, RouteRoutingMode, RoutingEnforcementMode, RoutingHealthResponse,
    StreamDirection, TrafficClass, TrunkCapabilityResponse, TrunkCipherDto, TrunkErrorCode,
    TrunkLocalTarget, TrunkProtectionMode, TrunkServiceHeartbeatRequest,
    TrunkServiceHeartbeatResponse, UnregisterRouteRequest, is_valid_hex_128, is_valid_hex_256,
    is_valid_resource_id, is_valid_route_id, is_valid_service_tag,
};
use futures_util::future::join_all;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use socket2::{SockRef, TcpKeepalive};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio::sync::{Mutex, Notify, RwLock, Semaphore, watch};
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
pub const ENV_FABRIC_OPERATOR_OVERRIDE: &str = "BERTH_FABRIC_OPERATOR_OVERRIDE";
pub const ENV_FABRIC_TRUNK_ENABLED: &str = "BERTH_FABRIC_TRUNK_ENABLED";
pub const ENV_FABRIC_TRUNK_H2C_SERVICE_TAG: &str = "BERTH_FABRIC_TRUNK_H2C_SERVICE_TAG";
pub const ENV_FABRIC_TRUNK_BRT2_SERVICE_TAG: &str = "BERTH_FABRIC_TRUNK_BRT2_SERVICE_TAG";
pub const ENV_FABRIC_TRUNK_MGMT_SERVICE_TAG: &str = "BERTH_FABRIC_TRUNK_MGMT_SERVICE_TAG";
pub const ENV_FABRIC_TRUNK_PEER_MAP: &str = "BERTH_FABRIC_TRUNK_PEER_MAP";
pub const ENV_FABRIC_TRUNK_HUB_PEER_NODE_ID: &str = "BERTH_FABRIC_TRUNK_HUB_PEER_NODE_ID";
pub const ENV_FABRIC_TRUNK_MGMT_PEER_NODE_ID: &str = "BERTH_FABRIC_TRUNK_MGMT_PEER_NODE_ID";
pub const ENV_FABRIC_TRUNK_LOOPBACK_ATTACH_ADDR: &str = "BERTH_FABRIC_TRUNK_LOOPBACK_ATTACH_ADDR";
pub const ENV_FABRIC_TRUNK_REQUIRE_CHANNEL_BINDING: &str =
    "BERTH_FABRIC_TRUNK_REQUIRE_CHANNEL_BINDING";
pub const ENV_FABRIC_TRUNK_AUTHORIZATION_REF: &str = "BERTH_FABRIC_TRUNK_AUTHORIZATION_REF";

pub const DEFAULT_TRUNK_H2C_SERVICE_TAG: &str = "berth.h2c";
pub const DEFAULT_TRUNK_BRT2_SERVICE_TAG: &str = "berth.brt2";
pub const DEFAULT_TRUNK_MGMT_SERVICE_TAG: &str = "berth.bhe1";

const LOOPBACK_KEY_DOMAIN: &[u8] = b"HFT1-LOOPBACK-KEY-V1\0";
const LOOPBACK_CLIENT_DOMAIN: &[u8] = b"HFT1-LOOPBACK-CLIENT-V1\0";
const LOOPBACK_SERVER_DOMAIN: &[u8] = b"HFT1-LOOPBACK-SERVER-V1\0";
const UDS_ATTACH_PREFIX: &str = "HFT1-ATTACH ";
const UDS_ATTACH_OK: &[u8] = b"OK\n";
const DEFAULT_TRUNK_ATTACH_TIMEOUT_MS: u64 = 3_000;
const MAX_TRUNK_ATTACH_TIMEOUT_MS: u64 = 10_000;
const MAX_UNIX_ATTACH_PATH_LEN: usize = 104;

const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_CARRIER_RESOLVE_TIMEOUT: Duration = Duration::from_millis(500);
const DEFAULT_CARRIER_ROUTE_RECHECK_TTL: Duration = Duration::from_secs(10);
const DEFAULT_DEGRADED_BACKOFF: Duration = Duration::from_secs(5);
const DEFAULT_STATUS_POLL_INTERVAL: Duration = Duration::from_secs(5);
const MIN_HEARTBEAT_INTERVAL: Duration = Duration::from_millis(100);
const SHUTDOWN_UNREGISTER_DEADLINE: Duration = Duration::from_secs(2);
const SHUTDOWN_UNREGISTER_CONCURRENCY: usize = 16;
const RESTORE_ROUTE_CONCURRENCY: usize = 8;
const RESTORE_ROUTES_DEADLINE: Duration = Duration::from_secs(5);
const EVICTION_UNREGISTER_TIMEOUT: Duration = Duration::from_millis(500);
const EVICTION_UNREGISTER_CONCURRENCY: usize = 4;
const MAX_PENDING_TRUNK_FLOW_CANCELS: usize = 4096;
const MAX_TRUNK_FLOW_CANCEL_RETRIES: u32 = 8;
const TRUNK_CANCEL_ERROR_BACKOFF: Duration = Duration::from_millis(250);

/// Immediate post-connect upstream failure window: if a `fabricd`-backed socket drops with zero
/// valid upstream handshake/frames within this lifetime, treat it as an upstream dial failure
/// behind `fabricd`'s loopback accept so the route cache is invalidated and Carrier FIB / health
/// is re-queried immediately.
pub const EARLY_UPSTREAM_DROP_WINDOW: Duration = Duration::from_secs(2);

/// TCP keepalive tuning matching `fabricd`'s dataplane (`idle = 60s, interval = 15s, retries = 4`).
const FABRIC_TCP_KEEPALIVE_IDLE: Duration = Duration::from_secs(60);
const FABRIC_TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
const FABRIC_TCP_KEEPALIVE_PROBES: u32 = 4;
const EARLY_DROP_REFRESH_DEBOUNCE: Duration = Duration::from_millis(250);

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

fn default_trunk_h2c_service_tag() -> String {
    DEFAULT_TRUNK_H2C_SERVICE_TAG.to_owned()
}

fn default_trunk_brt2_service_tag() -> String {
    DEFAULT_TRUNK_BRT2_SERVICE_TAG.to_owned()
}

fn default_trunk_mgmt_service_tag() -> String {
    DEFAULT_TRUNK_MGMT_SERVICE_TAG.to_owned()
}

/// Resolved Carrier FIB response returned by `fabricd`'s `POST /v1/routing/resolve`.
pub type CarrierResolveResponse = ResolveRouteResponse;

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
    /// When `true`, propagates `operator_override: true` and `routing_mode: "manual_override"`
    /// on HarborFabric route registrations so operator-pinned links ALWAYS bypass Carrier Graph
    /// enforcement rules. Defaults to `false`.
    #[serde(default)]
    pub operator_override: bool,
    /// Opt-in gate for HarborFabric SOTA authenticated split-TCP trunk transport (§5).
    /// Defaults to `false` so existing deployments continue using `ExistingRoute` seamlessly
    /// until explicitly enabled on upgraded fleets (`BERTH_FABRIC_TRUNK_ENABLED=1`).
    #[serde(default)]
    pub trunk_enabled: bool,
    /// Terminal service tag used for inter-VPS cleartext H2C over `e2e_tls13` trunk
    /// (defaults to `"berth.h2c"`).
    #[serde(default = "default_trunk_h2c_service_tag")]
    pub trunk_h2c_service_tag: String,
    /// Terminal service tag used for BRT2 reverse tunnels over `passthrough_splice` trunk
    /// (defaults to `"berth.brt2"`).
    #[serde(default = "default_trunk_brt2_service_tag")]
    pub trunk_brt2_service_tag: String,
    /// Terminal service tag used for management BHE1 over `e2e_tls13` trunk
    /// (defaults to `"berth.bhe1"`).
    #[serde(default = "default_trunk_mgmt_service_tag")]
    pub trunk_mgmt_service_tag: String,
    /// Mapping from Berth node ID / node name / target address / logical alias to canonical
    /// HarborFabric `peer_node_id` (e.g. `"15" -> "hyonix-la"`, `"berth-rev-hub" -> "hyonix-hk"`).
    #[serde(default)]
    pub trunk_peer_map: BTreeMap<String, String>,
    /// Optional explicit remote HarborFabric peer node ID for outbound BRT2 reverse-tunnel hub.
    #[serde(default)]
    pub trunk_hub_peer_node_id: Option<String>,
    /// Optional explicit remote HarborFabric peer node ID for outbound BHE1 management central target.
    #[serde(default)]
    pub trunk_mgmt_peer_node_id: Option<String>,
    /// Optional validated loopback TCP data-adapter override (`127.0.0.1:<port>` or `[::1]:<port>`)
    /// used when `fabricd` advertises `unix://...` alongside its loopback adapter.
    #[serde(default)]
    pub trunk_loopback_attach_addr: Option<SocketAddr>,
    /// When `true` on a BRT2 reverse-tunnel hub, requires every incoming connection to establish
    /// and verify the authenticated Fabric channel binding `C`. Defaults to `false` (trunk-accepted
    /// connections ALWAYS verify `C` regardless of this flag).
    #[serde(default)]
    pub trunk_require_channel_binding: bool,
    /// Optional explicit business authorization reference supplied in `DialTrunkRequest`.
    #[serde(default)]
    pub trunk_authorization_ref: String,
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
            operator_override: false,
            trunk_enabled: false,
            trunk_h2c_service_tag: default_trunk_h2c_service_tag(),
            trunk_brt2_service_tag: default_trunk_brt2_service_tag(),
            trunk_mgmt_service_tag: default_trunk_mgmt_service_tag(),
            trunk_peer_map: BTreeMap::new(),
            trunk_hub_peer_node_id: None,
            trunk_mgmt_peer_node_id: None,
            trunk_loopback_attach_addr: None,
            trunk_require_channel_binding: false,
            trunk_authorization_ref: String::new(),
        }
    }
}

impl FabricIntegrationConfig {
    /// Applies environment variable overrides (`BERTH_FABRIC_ENABLED`, `BERTH_FABRIC_SOCKET`,
    /// `BERTH_FABRIC_TOKEN`, `BERTH_FABRIC_PROXY_EGRESS`, `BERTH_FABRIC_OPERATOR_OVERRIDE`,
    /// and `BERTH_FABRIC_TRUNK_*`).
    pub fn apply_env_overrides(&mut self) {
        let env_enabled = std::env::var(ENV_FABRIC_ENABLED).ok();
        let env_socket = std::env::var(ENV_FABRIC_SOCKET).ok();
        let env_token = std::env::var(ENV_FABRIC_TOKEN).ok();
        let env_proxy_egress = std::env::var(ENV_FABRIC_PROXY_EGRESS).ok();
        let env_operator_override = std::env::var(ENV_FABRIC_OPERATOR_OVERRIDE).ok();
        let env_trunk_enabled = std::env::var(ENV_FABRIC_TRUNK_ENABLED).ok();
        let env_trunk_h2c_tag = std::env::var(ENV_FABRIC_TRUNK_H2C_SERVICE_TAG).ok();
        let env_trunk_brt2_tag = std::env::var(ENV_FABRIC_TRUNK_BRT2_SERVICE_TAG).ok();
        let env_trunk_mgmt_tag = std::env::var(ENV_FABRIC_TRUNK_MGMT_SERVICE_TAG).ok();
        let env_trunk_peer_map = std::env::var(ENV_FABRIC_TRUNK_PEER_MAP).ok();
        let env_trunk_hub_peer = std::env::var(ENV_FABRIC_TRUNK_HUB_PEER_NODE_ID).ok();
        let env_trunk_mgmt_peer = std::env::var(ENV_FABRIC_TRUNK_MGMT_PEER_NODE_ID).ok();
        let env_trunk_loopback_addr = std::env::var(ENV_FABRIC_TRUNK_LOOPBACK_ATTACH_ADDR).ok();
        let env_trunk_req_cb = std::env::var(ENV_FABRIC_TRUNK_REQUIRE_CHANNEL_BINDING).ok();
        let env_trunk_auth_ref = std::env::var(ENV_FABRIC_TRUNK_AUTHORIZATION_REF).ok();
        self.apply_env_values(
            env_enabled.as_deref(),
            env_socket.as_deref(),
            env_token.as_deref(),
        );
        self.apply_proxy_egress_env(env_proxy_egress.as_deref());
        self.apply_operator_override_env(env_operator_override.as_deref());
        self.apply_trunk_env_values(
            env_trunk_enabled.as_deref(),
            env_trunk_h2c_tag.as_deref(),
            env_trunk_brt2_tag.as_deref(),
            env_trunk_mgmt_tag.as_deref(),
            env_trunk_peer_map.as_deref(),
            env_trunk_hub_peer.as_deref(),
            env_trunk_mgmt_peer.as_deref(),
            env_trunk_loopback_addr.as_deref(),
            env_trunk_req_cb.as_deref(),
            env_trunk_auth_ref.as_deref(),
        );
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

    /// Deterministic helper applying optional `BERTH_FABRIC_OPERATOR_OVERRIDE` override.
    pub fn apply_operator_override_env(&mut self, raw: Option<&str>) {
        if let Some(val) = raw {
            let trimmed = val.trim().to_ascii_lowercase();
            match trimmed.as_str() {
                "" => {}
                "1" | "true" | "yes" | "on" => self.operator_override = true,
                "0" | "false" | "no" | "off" => self.operator_override = false,
                other => {
                    warn!(
                        env = ENV_FABRIC_OPERATOR_OVERRIDE,
                        value = other,
                        "ignoring unrecognized boolean value; keeping existing operator_override setting"
                    );
                }
            }
        }
    }

    /// Deterministic helper applying optional `BERTH_FABRIC_TRUNK_*` overrides without touching
    /// process environment state.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_trunk_env_values(
        &mut self,
        trunk_enabled: Option<&str>,
        h2c_tag: Option<&str>,
        brt2_tag: Option<&str>,
        mgmt_tag: Option<&str>,
        peer_map: Option<&str>,
        hub_peer_node_id: Option<&str>,
        mgmt_peer_node_id: Option<&str>,
        loopback_attach_addr: Option<&str>,
        require_channel_binding: Option<&str>,
        authorization_ref: Option<&str>,
    ) {
        if let Some(val) = trunk_enabled {
            match val.trim().to_ascii_lowercase().as_str() {
                "" => {}
                "1" | "true" | "yes" | "on" => self.trunk_enabled = true,
                "0" | "false" | "no" | "off" => self.trunk_enabled = false,
                other => {
                    warn!(
                        env = ENV_FABRIC_TRUNK_ENABLED,
                        value = other,
                        "ignoring unrecognized boolean value; keeping existing trunk_enabled setting"
                    );
                }
            }
        }
        if let Some(tag) = h2c_tag.map(str::trim).filter(|s| !s.is_empty()) {
            self.trunk_h2c_service_tag = tag.to_owned();
        }
        if let Some(tag) = brt2_tag.map(str::trim).filter(|s| !s.is_empty()) {
            self.trunk_brt2_service_tag = tag.to_owned();
        }
        if let Some(tag) = mgmt_tag.map(str::trim).filter(|s| !s.is_empty()) {
            self.trunk_mgmt_service_tag = tag.to_owned();
        }
        if let Some(raw_map) = peer_map.map(str::trim).filter(|s| !s.is_empty()) {
            for entry in raw_map.split(',') {
                if let Some((k, v)) = entry.split_once('=') {
                    let k = k.trim();
                    let v = v.trim();
                    if !k.is_empty() && is_valid_resource_id(v) {
                        self.trunk_peer_map.insert(k.to_owned(), v.to_owned());
                    } else if !k.is_empty() || !v.is_empty() {
                        warn!(
                            env = ENV_FABRIC_TRUNK_PEER_MAP,
                            entry = entry.trim(),
                            "ignoring invalid trunk peer mapping entry"
                        );
                    }
                }
            }
        }
        if let Some(peer) = hub_peer_node_id.map(str::trim).filter(|s| !s.is_empty()) {
            self.trunk_hub_peer_node_id = Some(peer.to_owned());
        }
        if let Some(peer) = mgmt_peer_node_id.map(str::trim).filter(|s| !s.is_empty()) {
            self.trunk_mgmt_peer_node_id = Some(peer.to_owned());
        }
        if let Some(raw_addr) = loopback_attach_addr.map(str::trim).filter(|s| !s.is_empty()) {
            let trimmed = raw_addr.strip_prefix("tcp://").unwrap_or(raw_addr);
            match trimmed.parse::<SocketAddr>() {
                Ok(sa) if is_strict_loopback_socket_addr(sa) => {
                    self.trunk_loopback_attach_addr = Some(sa);
                }
                _ => {
                    warn!(
                        env = ENV_FABRIC_TRUNK_LOOPBACK_ATTACH_ADDR,
                        value = raw_addr,
                        "ignoring non-loopback or invalid trunk loopback attach address"
                    );
                }
            }
        }
        if let Some(val) = require_channel_binding {
            match val.trim().to_ascii_lowercase().as_str() {
                "" => {}
                "1" | "true" | "yes" | "on" => self.trunk_require_channel_binding = true,
                "0" | "false" | "no" | "off" => self.trunk_require_channel_binding = false,
                other => {
                    warn!(
                        env = ENV_FABRIC_TRUNK_REQUIRE_CHANNEL_BINDING,
                        value = other,
                        "ignoring unrecognized boolean value; keeping existing trunk_require_channel_binding"
                    );
                }
            }
        }
        if let Some(auth_ref) = authorization_ref.map(str::trim).filter(|s| !s.is_empty()) {
            self.trunk_authorization_ref = auth_ref.to_owned();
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
        self.trunk_h2c_service_tag = self.trunk_h2c_service_tag.trim().to_owned();
        if !is_valid_service_tag(&self.trunk_h2c_service_tag) {
            self.trunk_h2c_service_tag = default_trunk_h2c_service_tag();
        }
        self.trunk_brt2_service_tag = self.trunk_brt2_service_tag.trim().to_owned();
        if !is_valid_service_tag(&self.trunk_brt2_service_tag) {
            self.trunk_brt2_service_tag = default_trunk_brt2_service_tag();
        }
        self.trunk_mgmt_service_tag = self.trunk_mgmt_service_tag.trim().to_owned();
        if !is_valid_service_tag(&self.trunk_mgmt_service_tag) {
            self.trunk_mgmt_service_tag = default_trunk_mgmt_service_tag();
        }
        self.trunk_peer_map
            .retain(|k, v| !k.trim().is_empty() && is_valid_resource_id(v.trim()));
        if let Some(peer) = &mut self.trunk_hub_peer_node_id {
            let trimmed = peer.trim().to_owned();
            if !is_valid_resource_id(&trimmed) {
                self.trunk_hub_peer_node_id = None;
            } else {
                *peer = trimmed;
            }
        }
        if let Some(peer) = &mut self.trunk_mgmt_peer_node_id {
            let trimmed = peer.trim().to_owned();
            if !is_valid_resource_id(&trimmed) {
                self.trunk_mgmt_peer_node_id = None;
            } else {
                *peer = trimmed;
            }
        }
        if let Some(addr) = self.trunk_loopback_attach_addr
            && !is_strict_loopback_socket_addr(addr)
        {
            warn!(
                addr = %addr,
                "clearing non-loopback trunk_loopback_attach_addr from FabricIntegrationConfig"
            );
            self.trunk_loopback_attach_addr = None;
        }
        self.trunk_authorization_ref = self.trunk_authorization_ref.trim().to_owned();
    }

    /// Returns `true` if `berth-edge` should initialize `FabricBridge`.
    ///
    /// In auto-detect mode (`enabled == None`), activates when:
    /// - `trunk_enabled == true` or `trunk_require_channel_binding == true` (even if the local
    ///   Unix socket does not exist yet at startup, so background recovery, desired trunk service
    ///   registration, and mandatory BRT2 channel binding remain active across startup outages),
    /// - an explicit `http://` control-plane URI is configured, OR
    /// - the configured Unix socket path already exists on disk.
    pub fn should_activate(&self) -> bool {
        match self.enabled {
            Some(false) => false,
            Some(true) => true,
            None => {
                let sock = self.socket.trim();
                if sock.is_empty() {
                    return false;
                }
                if self.trunk_enabled || self.trunk_require_channel_binding {
                    return true;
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

fn format_recommended_chain(chain: &[String]) -> String {
    if chain.is_empty() {
        String::new()
    } else {
        format!(" (recommended_chain: {})", chain.join(" -> "))
    }
}

/// Typed transport-security intent for outbound `FabricBridge` dials (`CODEX_SOTA_SPEC.md` §5.2).
///
/// Explicitly separates Berth's distinct transport-security boundaries:
/// - `ExistingRoute`: legacy L4 `fabricd` forwarding (and BoringSSL Cage upstream TLS).
/// - `TrunkAuthenticatedTls`: HarborFabric endpoint TLS 1.3 (`mode = "e2e_tls13"`) for cleartext
///   inter-VPS H2C and management BHE1 hops.
/// - `TrunkOpaque`: HarborFabric `passthrough_splice` for protocols with independent end-to-end
///   authenticated encryption and in-tunnel channel binding `C` verification (BRT2 reverse tunnel).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum FabricTransportIntent {
    ExistingRoute,
    TrunkAuthenticatedTls {
        peer_node_id: String,
        service_tag: String,
    },
    TrunkOpaque {
        peer_node_id: String,
        service_tag: String,
    },
}

impl FabricTransportIntent {
    pub fn is_trunk(&self) -> bool {
        !matches!(self, Self::ExistingRoute)
    }

    pub fn protection_mode(&self) -> Option<TrunkProtectionMode> {
        match self {
            Self::ExistingRoute => None,
            Self::TrunkAuthenticatedTls { .. } => Some(TrunkProtectionMode::E2eTls13),
            Self::TrunkOpaque { .. } => Some(TrunkProtectionMode::PassthroughSplice),
        }
    }

    pub fn peer_and_service(&self) -> Option<(&str, &str)> {
        match self {
            Self::ExistingRoute => None,
            Self::TrunkAuthenticatedTls {
                peer_node_id,
                service_tag,
            }
            | Self::TrunkOpaque {
                peer_node_id,
                service_tag,
            } => Some((peer_node_id.as_str(), service_tag.as_str())),
        }
    }

    /// Deterministic tag encoding protection mode, peer node, and service tag for cache/pool
    /// isolation so pools never reuse a connection across changed protection requirements.
    pub fn cache_tag(&self) -> String {
        match self {
            Self::ExistingRoute => "existing_route".to_owned(),
            Self::TrunkAuthenticatedTls {
                peer_node_id,
                service_tag,
            } => format!("e2e_tls13:{peer_node_id}:{service_tag}"),
            Self::TrunkOpaque {
                peer_node_id,
                service_tag,
            } => format!("passthrough_splice:{peer_node_id}:{service_tag}"),
        }
    }
}

/// Authenticated trunk flow context retained on [`FabricRouteInstance`] / [`DialedTcp`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FabricTrunkContext {
    pub flow_id: String,
    pub route_generation: u64,
    pub channel_binding_hex: String,
    pub mode: TrunkProtectionMode,
    pub cipher: TrunkCipherDto,
    pub peer_node_id: String,
    pub service_tag: String,
    pub effective_chain: Vec<String>,
}

impl FabricTrunkContext {
    /// Decodes the 32-byte authenticated endpoint channel binding `C` (`channel_binding_hex`).
    pub fn channel_binding_bytes(&self) -> Result<[u8; 32], String> {
        decode_channel_binding_hex(&self.channel_binding_hex)
    }

    /// Reconstructs the concrete [`FabricTransportIntent`] satisfied by this trunk flow.
    pub fn transport_intent(&self) -> FabricTransportIntent {
        match self.mode {
            TrunkProtectionMode::E2eTls13 => FabricTransportIntent::TrunkAuthenticatedTls {
                peer_node_id: self.peer_node_id.clone(),
                service_tag: self.service_tag.clone(),
            },
            TrunkProtectionMode::PassthroughSplice => FabricTransportIntent::TrunkOpaque {
                peer_node_id: self.peer_node_id.clone(),
                service_tag: self.service_tag.clone(),
            },
        }
    }
}

/// Typed trunk failure classification enforcing §3.9 / §5.2 hard-deny vs authorized-fallback rules.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FabricTrunkError {
    #[error(
        "HarborFabric trunk hard-denied ({}): {reason}{}",
        .code.as_str(),
        format_recommended_chain(.recommended_chain)
    )]
    HardDeny {
        code: TrunkErrorCode,
        reason: String,
        recommended_chain: Vec<String>,
    },
    #[error("HarborFabric trunk security violation: {reason}")]
    SecurityViolation { reason: String },
    #[error("HarborFabric trunk stale generation: {reason}")]
    StaleGeneration { reason: String },
    #[error("HarborFabric trunk unavailable ({code:?}): {reason}")]
    AuthorizedFallback {
        code: Option<TrunkErrorCode>,
        reason: String,
    },
}

impl FabricTrunkError {
    pub fn is_hard_deny(&self) -> bool {
        matches!(self, Self::HardDeny { .. } | Self::SecurityViolation { .. })
    }
}

/// Typed error returned when `fabricd` explicitly rejects a route or trunk flow due to carrier
/// policy, authentication/authorization, quota, replay, stale generation, or attachment security
/// violation.
///
/// Unlike transport/availability fallbacks (which permit independently authorized fallback),
/// these errors MUST NEVER silently direct-dial the forbidden address.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FabricDialError {
    #[error(
        "HarborFabric carrier policy rejected route: {reason}{}",
        format_recommended_chain(.recommended_chain)
    )]
    CarrierPolicyRejected {
        reason: String,
        recommended_chain: Vec<String>,
    },
    #[error(
        "HarborFabric trunk hard-denied ({}): {reason}{}",
        .code.as_str(),
        format_recommended_chain(.recommended_chain)
    )]
    TrunkHardDenied {
        code: TrunkErrorCode,
        reason: String,
        recommended_chain: Vec<String>,
    },
    #[error("HarborFabric trunk security error: {reason}")]
    TrunkSecurityViolation { reason: String },
    #[error("HarborFabric trunk stale generation: {reason}")]
    TrunkStaleGeneration { reason: String },
}

impl From<FabricDialError> for std::io::Error {
    fn from(err: FabricDialError) -> Self {
        match &err {
            FabricDialError::TrunkStaleGeneration { .. } => std::io::Error::other(err),
            _ => std::io::Error::new(std::io::ErrorKind::PermissionDenied, err),
        }
    }
}

/// Feedback returned by [`FabricBridge::report_early_upstream_drop`] indicating whether callers
/// should perform a bounded one-shot fast failover retry after route invalidation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EarlyDropFeedback {
    /// Cached route was invalidated and `fabricd` Carrier FIB / quota health refreshed; a bounded
    /// one-shot fast failover retry is recommended.
    FastRetryRecommended,
    /// `fabricd` is shutting down; use standard caller backoff.
    NormalBackoff,
}

/// Deduplicated FIFO queue for pending `DELETE /v1/trunk/flows/{flow_id}` cancellations.
///
/// Tracks BOTH queued and currently `in_flight` IDs so `shutdown()` snapshots `pending ∪ in_flight`
/// without losing an overlapping reclamation batch, while bounding total queue capacity
/// (`MAX_PENDING_TRUNK_FLOW_CANCELS`) and per-flow retry attempts (`MAX_TRUNK_FLOW_CANCEL_RETRIES`)
/// to prevent unbounded growth or permanent head-of-line stalling.
#[derive(Debug, Default)]
struct PendingTrunkFlowCancelQueue {
    order: VecDeque<String>,
    present: HashSet<String>,
    in_flight: HashSet<String>,
    retries: HashMap<String, u32>,
}

impl PendingTrunkFlowCancelQueue {
    fn push_back(&mut self, flow_id: String) {
        if self.in_flight.contains(&flow_id) || self.present.contains(&flow_id) {
            return;
        }
        while self.order.len() >= MAX_PENDING_TRUNK_FLOW_CANCELS {
            if let Some(evicted) = self.order.pop_front() {
                self.present.remove(&evicted);
                self.retries.remove(&evicted);
                warn!(
                    flow_id = %evicted,
                    cap = MAX_PENDING_TRUNK_FLOW_CANCELS,
                    "pending trunk flow cancel queue at capacity; evicting oldest entry"
                );
            } else {
                break;
            }
        }
        self.present.insert(flow_id.clone());
        self.order.push_back(flow_id);
    }

    fn drain_batch(&mut self, max_batch: usize) -> Vec<String> {
        let take_n = self.order.len().min(max_batch);
        let mut out = Vec::with_capacity(take_n);
        for _ in 0..take_n {
            if let Some(fid) = self.order.pop_front() {
                self.present.remove(&fid);
                self.in_flight.insert(fid.clone());
                out.push(fid);
            }
        }
        out
    }

    fn finish_batch(
        &mut self,
        batch: Vec<String>,
        started: &HashSet<String>,
        acked: &HashSet<String>,
        shutdown: bool,
    ) -> (usize, usize) {
        let mut unstarted = Vec::new();
        let mut first_retry = Vec::new();
        let mut rotated_retry = Vec::new();
        let mut failed_count = 0usize;
        let mut dropped_count = 0usize;
        for fid in batch {
            self.in_flight.remove(&fid);
            if acked.contains(&fid) {
                self.retries.remove(&fid);
            } else if !started.contains(&fid) {
                // Never acquired a concurrency permit / never started an RPC:
                // re-queue cleanly without consuming any retry budget!
                if !shutdown {
                    unstarted.push(fid);
                }
            } else {
                failed_count += 1;
                if !shutdown {
                    let attempts = self.retries.entry(fid.clone()).or_insert(0);
                    *attempts += 1;
                    if *attempts >= MAX_TRUNK_FLOW_CANCEL_RETRIES {
                        self.retries.remove(&fid);
                        dropped_count += 1;
                        warn!(
                            flow_id = %fid,
                            attempts = MAX_TRUNK_FLOW_CANCEL_RETRIES,
                            "dropping trunk flow cancel after max retries to prevent head-of-line stall"
                        );
                    } else if *attempts == 1 {
                        first_retry.push(fid);
                    } else {
                        // Rotate repeated failures behind healthy queued flows to avoid HOL blocking.
                        rotated_retry.push(fid);
                    }
                }
            }
        }
        if !shutdown {
            for fid in first_retry.into_iter().rev() {
                if !self.in_flight.contains(&fid) && self.present.insert(fid.clone()) {
                    self.order.push_front(fid);
                }
            }
            for fid in unstarted.into_iter().rev() {
                if !self.in_flight.contains(&fid) && self.present.insert(fid.clone()) {
                    self.order.push_front(fid);
                }
            }
            for fid in rotated_retry {
                if !self.in_flight.contains(&fid) && self.present.insert(fid.clone()) {
                    self.order.push_back(fid);
                }
            }
            while self.order.len() > MAX_PENDING_TRUNK_FLOW_CANCELS {
                if let Some(evicted) = self.order.pop_back() {
                    self.present.remove(&evicted);
                    self.retries.remove(&evicted);
                } else {
                    break;
                }
            }
        }
        (failed_count, dropped_count)
    }

    #[cfg(test)]
    fn retry_count(&self, flow_id: &str) -> u32 {
        self.retries.get(flow_id).copied().unwrap_or(0)
    }

    fn drain_all_including_in_flight(&mut self) -> Vec<String> {
        let mut seen = HashSet::with_capacity(self.order.len() + self.in_flight.len());
        let mut out = Vec::with_capacity(self.order.len() + self.in_flight.len());
        for fid in self.in_flight.drain() {
            if seen.insert(fid.clone()) {
                out.push(fid);
            }
        }
        for fid in self.order.drain(..) {
            if seen.insert(fid.clone()) {
                out.push(fid);
            }
        }
        self.present.clear();
        self.retries.clear();
        out
    }

    fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    fn len(&self) -> usize {
        self.order.len()
    }

    #[cfg(test)]
    fn contains(&self, flow_id: &str) -> bool {
        self.present.contains(flow_id)
    }
}

#[derive(Debug)]
enum StreamLeaseKind {
    LegacyRoute {
        active_streams: Arc<AtomicUsize>,
        retired: Arc<AtomicBool>,
        reclaim_notify: Arc<Notify>,
    },
    TrunkFlow {
        flow_id: String,
        active_flows: Arc<std::sync::Mutex<HashSet<String>>>,
        pending_cancels: Arc<std::sync::Mutex<PendingTrunkFlowCancelQueue>>,
        reclaim_notify: Arc<Notify>,
    },
}

/// RAII stream lease tracking an active connection on either a legacy `fabricd` loopback listener
/// or an authenticated `fabric-trunk` flow.
///
/// - For legacy routes: decrements `active_streams` on `Drop` and wakes the reaper when the last
///   stream on a retired route closes.
/// - For trunk flows: queues `DELETE /v1/trunk/flows/{flow_id}` on `Drop` and immediately wakes
///   the background reaper so cancelled/closed flows are cleanly torn down on `fabricd`.
#[derive(Debug)]
pub struct FabricStreamLease {
    kind: StreamLeaseKind,
}

impl FabricStreamLease {
    fn acquire(
        active_streams: &Arc<AtomicUsize>,
        retired: &Arc<AtomicBool>,
        reclaim_notify: &Arc<Notify>,
    ) -> Self {
        active_streams.fetch_add(1, Ordering::SeqCst);
        Self {
            kind: StreamLeaseKind::LegacyRoute {
                active_streams: Arc::clone(active_streams),
                retired: Arc::clone(retired),
                reclaim_notify: Arc::clone(reclaim_notify),
            },
        }
    }

    fn for_trunk_flow(
        flow_id: String,
        active_flows: &Arc<std::sync::Mutex<HashSet<String>>>,
        pending_cancels: &Arc<std::sync::Mutex<PendingTrunkFlowCancelQueue>>,
        reclaim_notify: &Arc<Notify>,
    ) -> Self {
        active_flows
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(flow_id.clone());
        Self {
            kind: StreamLeaseKind::TrunkFlow {
                flow_id,
                active_flows: Arc::clone(active_flows),
                pending_cancels: Arc::clone(pending_cancels),
                reclaim_notify: Arc::clone(reclaim_notify),
            },
        }
    }
}

impl Drop for FabricStreamLease {
    fn drop(&mut self) {
        match &self.kind {
            StreamLeaseKind::LegacyRoute {
                active_streams,
                retired,
                reclaim_notify,
            } => {
                if active_streams.fetch_sub(1, Ordering::SeqCst) == 1
                    && retired.load(Ordering::SeqCst)
                {
                    reclaim_notify.notify_one();
                }
            }
            StreamLeaseKind::TrunkFlow {
                flow_id,
                active_flows,
                pending_cancels,
                reclaim_notify,
            } => {
                let removed = active_flows
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(flow_id);
                if removed {
                    pending_cancels
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push_back(flow_id.clone());
                    reclaim_notify.notify_one();
                }
            }
        }
    }
}

/// Zero-copy [`TcpStream`] wrapper retaining a route's [`FabricStreamLease`] for the entire
/// lifetime of the stream (including TLS handshakes, pooled H2 connections, and WebSockets).
#[derive(Debug)]
pub struct FabricLeasedStream {
    inner: TcpStream,
    _lease: Option<FabricStreamLease>,
}

impl FabricLeasedStream {
    pub fn new(inner: TcpStream, lease: Option<FabricStreamLease>) -> Self {
        Self {
            inner,
            _lease: lease,
        }
    }

    pub fn get_ref(&self) -> &TcpStream {
        &self.inner
    }

    pub fn get_mut(&mut self) -> &mut TcpStream {
        &mut self.inner
    }

    pub fn into_parts(self) -> (TcpStream, Option<FabricStreamLease>) {
        (self.inner, self._lease)
    }
}

impl AsyncRead for FabricLeasedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for FabricLeasedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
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
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }
}

/// Exact cached-route generation identity for a `fabricd`-backed connection.
///
/// Scopes early post-connect drop invalidation to the exact `(route_id, local_listen_addr,
/// route_epoch)` that failed so a delayed EOF on an older socket can never evict or penalize a
/// newer healthy replacement route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FabricRouteInstance {
    pub(crate) cache_key: String,
    pub route_id: String,
    pub local_listen_addr: SocketAddr,
    pub route_epoch: u64,
    pub trunk: Option<FabricTrunkContext>,
}

/// Safe `#![forbid(unsafe_code)]` bidirectional byte stream backing `HarborFabric` trunk
/// connections over BOTH default Unix Domain Socket (`unix:///run/harbor-fabric/trunk-data.sock`)
/// and authenticated loopback TCP (`tcp://127.0.0.1:<port>`) attachment adapters.
#[derive(Debug)]
pub enum FabricStream {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(UnixStream),
}

impl FabricStream {
    pub fn is_tcp(&self) -> bool {
        matches!(self, Self::Tcp(_))
    }

    pub fn is_unix(&self) -> bool {
        #[cfg(unix)]
        {
            matches!(self, Self::Unix(_))
        }
        #[cfg(not(unix))]
        {
            false
        }
    }

    pub fn as_tcp(&self) -> Option<&TcpStream> {
        match self {
            Self::Tcp(s) => Some(s),
            #[cfg(unix)]
            Self::Unix(_) => None,
        }
    }

    pub fn peer_socket_addr(&self) -> Option<SocketAddr> {
        match self {
            Self::Tcp(s) => s.peer_addr().ok(),
            #[cfg(unix)]
            Self::Unix(_) => None,
        }
    }

    pub fn tune_if_tcp(&self) {
        if let Self::Tcp(s) = self {
            tune_tcp_stream(s);
        }
    }
}

impl From<TcpStream> for FabricStream {
    fn from(stream: TcpStream) -> Self {
        Self::Tcp(stream)
    }
}

#[cfg(unix)]
impl From<UnixStream> for FabricStream {
    fn from(stream: UnixStream) -> Self {
        Self::Unix(stream)
    }
}

impl AsyncRead for FabricStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for FabricStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match &mut *self {
            Self::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Tcp(s) => Pin::new(s).poll_flush(cx),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_shutdown(cx),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Tcp(s) => s.is_write_vectored(),
            #[cfg(unix)]
            Self::Unix(s) => s.is_write_vectored(),
        }
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        match &mut *self {
            Self::Tcp(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_write_vectored(cx, bufs),
        }
    }
}

/// Connected stream returned by [`dial_stream_with_intent_tracked`], [`FabricBridge::dial_trunk`],
/// or [`FabricBridge::accept_trunk`], supporting both UDS (`unix://`) and loopback TCP (`tcp://`)
/// trunk attachment as well as legacy TCP routes and authorized direct fallback.
#[derive(Debug)]
pub struct DialedStream {
    pub stream: FabricStream,
    /// Exact `fabricd` route or trunk flow identity iff this connection traversed `fabricd`.
    pub fabric_route: Option<FabricRouteInstance>,
    /// Active stream lease preventing premature reclamation of a retired `fabricd` listener (or
    /// cancelling a trunk flow via `DELETE /v1/trunk/flows/{flow_id}`) on drop.
    pub stream_lease: Option<FabricStreamLease>,
    /// Timestamp when the connection completed.
    pub connected_at: Instant,
}

impl DialedStream {
    pub fn via_fabric(&self) -> bool {
        self.fabric_route.is_some()
    }

    pub fn is_trunk(&self) -> bool {
        self.fabric_route
            .as_ref()
            .is_some_and(|r| r.trunk.is_some())
    }

    pub fn trunk_context(&self) -> Option<&FabricTrunkContext> {
        self.fabric_route.as_ref().and_then(|r| r.trunk.as_ref())
    }

    pub fn trunk_channel_binding_bytes(&self) -> Option<Result<[u8; 32], String>> {
        self.trunk_context()
            .map(FabricTrunkContext::channel_binding_bytes)
    }

    pub fn actual_transport_intent(&self) -> FabricTransportIntent {
        self.trunk_context()
            .map(FabricTrunkContext::transport_intent)
            .unwrap_or(FabricTransportIntent::ExistingRoute)
    }

    pub fn fabric_route_id(&self) -> Option<&str> {
        self.fabric_route.as_ref().map(|r| r.route_id.as_str())
    }

    pub fn is_within_early_drop_window(&self) -> bool {
        self.connected_at.elapsed() < EARLY_UPSTREAM_DROP_WINDOW
    }
}

impl From<DialedTcp> for DialedStream {
    fn from(dialed: DialedTcp) -> Self {
        Self {
            stream: FabricStream::Tcp(dialed.stream),
            fabric_route: dialed.fabric_route,
            stream_lease: dialed.stream_lease,
            connected_at: dialed.connected_at,
        }
    }
}

/// Connected TCP stream returned by [`dial_tcp_with_fallback_tracked`], preserving whether the
/// connection traversed `fabricd`'s local loopback listener (including route generation and RAII
/// stream lease).
#[derive(Debug)]
pub struct DialedTcp {
    pub stream: TcpStream,
    /// Exact `fabricd` route or trunk flow identity iff this socket traversed `fabricd`.
    pub fabric_route: Option<FabricRouteInstance>,
    /// Active stream lease preventing premature reclamation of a retired `fabricd` listener (or
    /// cancelling a trunk flow via `DELETE /v1/trunk/flows/{flow_id}`) on drop.
    pub stream_lease: Option<FabricStreamLease>,
    /// Timestamp when the TCP connection completed.
    pub connected_at: Instant,
}

impl DialedTcp {
    pub fn via_fabric(&self) -> bool {
        self.fabric_route.is_some()
    }

    pub fn is_trunk(&self) -> bool {
        self.fabric_route
            .as_ref()
            .is_some_and(|r| r.trunk.is_some())
    }

    pub fn trunk_context(&self) -> Option<&FabricTrunkContext> {
        self.fabric_route.as_ref().and_then(|r| r.trunk.as_ref())
    }

    pub fn trunk_channel_binding_bytes(&self) -> Option<Result<[u8; 32], String>> {
        self.trunk_context()
            .map(FabricTrunkContext::channel_binding_bytes)
    }

    pub fn actual_transport_intent(&self) -> FabricTransportIntent {
        self.trunk_context()
            .map(FabricTrunkContext::transport_intent)
            .unwrap_or(FabricTransportIntent::ExistingRoute)
    }

    pub fn fabric_route_id(&self) -> Option<&str> {
        self.fabric_route.as_ref().map(|r| r.route_id.as_str())
    }

    pub fn is_within_early_drop_window(&self) -> bool {
        self.connected_at.elapsed() < EARLY_UPSTREAM_DROP_WINDOW
    }

    pub fn into_leased_stream(self) -> FabricLeasedStream {
        FabricLeasedStream::new(self.stream, self.stream_lease)
    }
}

/// Active L4 TCP route handle resolved through `FabricBridge`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedFabricRoute {
    pub(crate) cache_key: String,
    pub route_id: String,
    pub local_listen_addr: SocketAddr,
    pub route_epoch: u64,
}

impl ResolvedFabricRoute {
    fn to_instance(&self) -> FabricRouteInstance {
        FabricRouteInstance {
            cache_key: self.cache_key.clone(),
            route_id: self.route_id.clone(),
            local_listen_addr: self.local_listen_addr,
            route_epoch: self.route_epoch,
            trunk: None,
        }
    }
}

struct LeasedFabricRoute {
    resolved: ResolvedFabricRoute,
    stream_lease: Option<FabricStreamLease>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CarrierRoutingSnapshot {
    table_configured: bool,
    generation: u64,
    neighbor_health: Vec<(String, bool)>,
}

impl CarrierRoutingSnapshot {
    fn from_health(resp: &RoutingHealthResponse) -> Self {
        let neighbor_health = resp
            .neighbors
            .iter()
            .map(|(peer, st)| (peer.clone(), st.healthy && !st.manual_drain))
            .collect();
        Self {
            table_configured: resp.table_configured,
            generation: resp.generation,
            neighbor_health,
        }
    }

    fn is_peer_unhealthy(&self, peer_node_id: &str) -> bool {
        self.table_configured
            && self
                .neighbor_health
                .iter()
                .any(|(peer, healthy)| peer == peer_node_id && !*healthy)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LegRefinements {
    scope: NetworkScope,
    egress_if: Option<String>,
    resolved_next_hop_node_id: Option<String>,
    resolved_next_hop_ip: Option<String>,
    failover_active: bool,
    recommended_chain: Vec<String>,
    from_carrier_fib: bool,
    /// `true` ONLY when a live `fabricd` `/v1/routing/resolve` explicitly confirmed `Advisory`
    /// or `Disabled`, or live `/v1/routing/health` confirmed `table_configured == false` when
    /// `/v1/routing/resolve` returned `404`. Never `true` on resolve errors/timeouts or `Enforce`.
    confirmed_non_enforce: bool,
    selected_unhealthy: bool,
}

impl LegRefinements {
    fn passthrough(caller_scope: NetworkScope, confirmed_non_enforce: bool) -> Self {
        Self {
            scope: caller_scope,
            egress_if: None,
            resolved_next_hop_node_id: None,
            resolved_next_hop_ip: None,
            failover_active: false,
            recommended_chain: Vec::new(),
            from_carrier_fib: false,
            confirmed_non_enforce,
            selected_unhealthy: false,
        }
    }
}

enum CarrierResolveOutcome {
    Resolved(Box<CarrierResolveResponse>),
    ConfirmedUnconfigured,
    Unsupported404,
    FailedOrUnavailable,
}

struct CachedRoute {
    daemon_route_id: String,
    local_listen_addr: SocketAddr,
    route_epoch: u64,
    active_streams: Arc<AtomicUsize>,
    retired: Arc<AtomicBool>,
    target_node_id: String,
    target_addr: String,
    direction: LinkDirection,
    scope: NetworkScope,
    effective_scope: NetworkScope,
    egress_if: Option<String>,
    resolved_next_hop_node_id: Option<String>,
    resolved_next_hop_ip: Option<String>,
    failover_active: bool,
    carrier_epoch: u64,
    checked_at: Instant,
    last_used_seq: AtomicU64,
}

struct RetiredRoute {
    cache_key: String,
    daemon_route_id: String,
    active_streams: Arc<AtomicUsize>,
    deleting: bool,
    #[allow(dead_code)]
    retired_at: Instant,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FailedRouteSignature {
    effective_scope: NetworkScope,
    egress_if: Option<String>,
    resolved_next_hop_ip: Option<String>,
    carrier_epoch: u64,
}

#[derive(Debug, Clone)]
struct RouteEarlyDropPenalty {
    recorded_at: Instant,
    until: Instant,
    route_epoch: u64,
    failed_sig: Option<FailedRouteSignature>,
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

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TrunkPlanCacheKey {
    peer_node_id: String,
    service_tag: String,
    mode: TrunkProtectionMode,
}

#[derive(Debug, Clone)]
struct CachedTrunkPlan {
    manifest_hash_hex: Option<String>,
    recommended_cipher: TrunkCipherDto,
    route_generation: u64,
    cached_at: Instant,
}

#[derive(Debug, Clone)]
struct ActiveTrunkServiceLease {
    service_id: String,
    service_mapping_generation: u64,
    ttl_secs: u64,
}

#[derive(Debug, Clone)]
struct DesiredTrunkServiceState {
    req: RegisterTrunkServiceRequest,
    active: Option<ActiveTrunkServiceLease>,
    next_retry_at: Option<Instant>,
    retry_failures: u32,
}

struct BridgeState {
    lease: Option<LeaseState>,
    routes: HashMap<String, CachedRoute>,
    retired_routes: Vec<RetiredRoute>,
    /// Next generation suffix (`-g<gen>`) for a canonical destination key when creating a fresh
    /// replacement route so existing healthy streams on prior generations are never cancelled.
    next_route_gen: HashMap<String, u64>,
    degraded_until: Option<Instant>,
    hard_exhausted: bool,
    auth_rejected_reason: Option<String>,
    status_supported: bool,
    routing_resolve_404_until: Option<Instant>,
    routing_health_404_until: Option<Instant>,
    trunk_404_until: Option<Instant>,
    trunk_plans: HashMap<TrunkPlanCacheKey, CachedTrunkPlan>,
    trunk_services: HashMap<String, DesiredTrunkServiceState>,
    carrier_routing_epoch: u64,
    carrier_routing_snapshot: Option<CarrierRoutingSnapshot>,
    carrier_routing_snapshot_updated_at: Option<Instant>,
    early_drop_penalties: HashMap<String, RouteEarlyDropPenalty>,
    last_early_drop_refresh_completed_at: Option<Instant>,
    shutting_down: bool,
}

/// Manages `berth-edge`'s optional registration, lease heartbeat, bounded LRU L4 TCP route cache,
/// authenticated `fabric-trunk` client, quota hard-exhaustion pre-bypass, and graceful teardown
/// against a local `HarborFabric` (`fabricd`) daemon.
pub struct FabricBridge {
    client: FabricClient,
    config: FabricIntegrationConfig,
    #[cfg(unix)]
    unix_socket_path: Option<PathBuf>,
    business_req: RegisterBusinessRequest,
    local_node_id: String,
    has_explicit_eligible_links: bool,
    max_cached_routes: usize,
    rpc_timeout: Duration,
    degraded_backoff: Duration,
    carrier_recheck_ttl_ms: AtomicU64,
    lru_clock: AtomicU64,
    route_epoch_clock: AtomicU64,
    replacement_gen_clock: AtomicU64,
    retired_reclaim_notify: Arc<Notify>,
    auth_rejected: AtomicBool,
    active_trunk_flows: Arc<std::sync::Mutex<HashSet<String>>>,
    pending_trunk_flow_cancels: Arc<std::sync::Mutex<PendingTrunkFlowCancelQueue>>,
    state: Arc<RwLock<BridgeState>>,
    business_lock: Mutex<()>,
    early_drop_refresh_lock: Mutex<()>,
    trunk_cancel_reclaim_lock: Mutex<()>,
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
            .field("operator_override", &self.config.operator_override)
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
        #[cfg(unix)]
        let unix_socket_path = {
            let raw = fabric_cfg.socket.trim();
            if raw.starts_with("http://") || raw.is_empty() {
                None
            } else {
                let path = raw.strip_prefix("unix://").unwrap_or(raw);
                (!path.is_empty()).then(|| PathBuf::from(path))
            }
        };
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let effective_rpc_timeout = rpc_timeout.max(Duration::from_millis(50));

        let retired_reclaim_notify = Arc::new(Notify::new());
        let bridge = Arc::new(Self {
            client,
            config: fabric_cfg,
            #[cfg(unix)]
            unix_socket_path,
            business_req,
            local_node_id,
            has_explicit_eligible_links,
            max_cached_routes,
            rpc_timeout: effective_rpc_timeout,
            degraded_backoff: degraded_backoff.max(Duration::from_millis(50)),
            carrier_recheck_ttl_ms: AtomicU64::new(
                DEFAULT_CARRIER_ROUTE_RECHECK_TTL.as_millis() as u64,
            ),
            lru_clock: AtomicU64::new(0),
            route_epoch_clock: AtomicU64::new(0),
            replacement_gen_clock: AtomicU64::new(0),
            retired_reclaim_notify: Arc::clone(&retired_reclaim_notify),
            auth_rejected: AtomicBool::new(false),
            active_trunk_flows: Arc::new(std::sync::Mutex::new(HashSet::new())),
            pending_trunk_flow_cancels: Arc::new(std::sync::Mutex::new(
                PendingTrunkFlowCancelQueue::default(),
            )),
            state: Arc::new(RwLock::new(BridgeState {
                lease: None,
                routes: HashMap::new(),
                retired_routes: Vec::new(),
                next_route_gen: HashMap::new(),
                degraded_until: None,
                hard_exhausted: false,
                auth_rejected_reason: None,
                status_supported: true,
                routing_resolve_404_until: None,
                routing_health_404_until: None,
                trunk_404_until: None,
                trunk_plans: HashMap::new(),
                trunk_services: HashMap::new(),
                carrier_routing_epoch: 0,
                carrier_routing_snapshot: None,
                carrier_routing_snapshot_updated_at: None,
                early_drop_penalties: HashMap::new(),
                last_early_drop_refresh_completed_at: None,
                shutting_down: false,
            })),
            business_lock: Mutex::new(()),
            early_drop_refresh_lock: Mutex::new(()),
            trunk_cancel_reclaim_lock: Mutex::new(()),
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

        // Spawn background lease heartbeat + quota status + retired-route reaper holding a Weak
        // reference so dropping FabricBridge never leaks a detached task even without shutdown().
        let weak = Arc::downgrade(&bridge);
        let handle = tokio::spawn(run_heartbeat_loop(
            weak,
            shutdown_rx,
            retired_reclaim_notify,
        ));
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

    pub fn operator_override_enabled(&self) -> bool {
        self.config.operator_override
    }

    pub fn trunk_enabled(&self) -> bool {
        self.config.trunk_enabled
    }

    pub fn trunk_h2c_service_tag(&self) -> &str {
        &self.config.trunk_h2c_service_tag
    }

    pub fn trunk_brt2_service_tag(&self) -> &str {
        &self.config.trunk_brt2_service_tag
    }

    pub fn trunk_mgmt_service_tag(&self) -> &str {
        &self.config.trunk_mgmt_service_tag
    }

    pub fn trunk_require_channel_binding(&self) -> bool {
        self.config.trunk_require_channel_binding
    }

    /// Resolves the canonical HarborFabric peer `node_id` for a Berth peer from
    /// `config.trunk_peer_map`, node metadata, or explicit overrides.
    pub fn resolve_trunk_peer_node_id(
        &self,
        berth_node_id: Option<i64>,
        node_name: Option<&str>,
        fallback_key: &str,
        addr: &str,
    ) -> Option<String> {
        let map = &self.config.trunk_peer_map;
        if let Some(id) = berth_node_id {
            if let Some(mapped) = map.get(&id.to_string()) {
                return Some(mapped.clone());
            }
            if let Some(mapped) = map.get(&format!("berth-node-{id}")) {
                return Some(mapped.clone());
            }
        }
        if let Some(name) = node_name.map(str::trim).filter(|s| !s.is_empty())
            && let Some(mapped) = map.get(name)
        {
            return Some(mapped.clone());
        }
        if !fallback_key.trim().is_empty()
            && let Some(mapped) = map.get(fallback_key.trim())
        {
            return Some(mapped.clone());
        }
        if !addr.trim().is_empty()
            && let Some(mapped) = map.get(addr.trim())
        {
            return Some(mapped.clone());
        }
        if let Some(name) = node_name.map(str::trim).filter(|s| is_valid_resource_id(s)) {
            return Some(name.to_owned());
        }
        if let Some(id) = berth_node_id {
            let candidate = format!("berth-node-{id}");
            if is_valid_resource_id(&candidate) {
                return Some(candidate);
            }
        }
        None
    }

    /// Resolves the `FabricTransportIntent` for an inter-VPS cleartext H2C hop (`e2e_tls13` when
    /// trunk is enabled, `ExistingRoute` otherwise — NEVER `passthrough_splice`).
    pub fn resolve_trunk_h2c_intent(
        &self,
        berth_node_id: i64,
        node_name: &str,
        dial_addr: &str,
    ) -> FabricTransportIntent {
        if !self.config.trunk_enabled {
            return FabricTransportIntent::ExistingRoute;
        }
        let fallback_key = format!("berth-node-{berth_node_id}");
        match self.resolve_trunk_peer_node_id(
            Some(berth_node_id),
            Some(node_name),
            &fallback_key,
            dial_addr,
        ) {
            Some(peer_node_id) => FabricTransportIntent::TrunkAuthenticatedTls {
                peer_node_id,
                service_tag: self.config.trunk_h2c_service_tag.clone(),
            },
            None => FabricTransportIntent::ExistingRoute,
        }
    }

    /// Resolves the `FabricTransportIntent` for an outbound BRT2 reverse-tunnel dial
    /// (`TrunkOpaque` when trunk is enabled and a real remote hub `peer_node_id` is known).
    pub fn resolve_trunk_brt2_intent(
        &self,
        explicit_hub_peer: Option<&str>,
        hub_addr: &str,
    ) -> FabricTransportIntent {
        if !self.config.trunk_enabled {
            return FabricTransportIntent::ExistingRoute;
        }
        let peer = explicit_hub_peer
            .map(str::trim)
            .filter(|s| is_valid_resource_id(s))
            .map(ToOwned::to_owned)
            .or_else(|| self.config.trunk_hub_peer_node_id.clone())
            .or_else(|| {
                self.resolve_trunk_peer_node_id(None, None, "berth-rev-hub", hub_addr)
            });
        match peer {
            Some(peer_node_id) => FabricTransportIntent::TrunkOpaque {
                peer_node_id,
                service_tag: self.config.trunk_brt2_service_tag.clone(),
            },
            None => FabricTransportIntent::ExistingRoute,
        }
    }

    /// Resolves the `FabricTransportIntent` for an outbound management BHE1 hop (`e2e_tls13` when
    /// trunk is enabled and a real remote central `peer_node_id` is configured).
    pub fn resolve_trunk_mgmt_intent(&self, central_target: &str) -> FabricTransportIntent {
        if !self.config.trunk_enabled {
            return FabricTransportIntent::ExistingRoute;
        }
        let peer = self
            .config
            .trunk_mgmt_peer_node_id
            .clone()
            .or_else(|| {
                self.resolve_trunk_peer_node_id(None, None, "berth-central", central_target)
            });
        match peer {
            Some(peer_node_id) => FabricTransportIntent::TrunkAuthenticatedTls {
                peer_node_id,
                service_tag: self.config.trunk_mgmt_service_tag.clone(),
            },
            None => FabricTransportIntent::ExistingRoute,
        }
    }

    /// Queries `GET /v1/trunk/capabilities` on the local `fabricd` control socket (§3.9).
    pub async fn trunk_capabilities(&self) -> Result<TrunkCapabilityResponse, FabricTrunkError> {
        if self.is_local_socket_missing() {
            self.mark_local_socket_unavailable().await;
            return Err(FabricTrunkError::AuthorizedFallback {
                code: Some(TrunkErrorCode::TrunkUnavailable),
                reason: "local fabricd Unix socket missing".into(),
            });
        }
        let timeout = self.rpc_timeout;
        match tokio::time::timeout(timeout, self.client.trunk_capabilities()).await {
            Ok(Ok(resp)) => {
                if self.state.read().await.trunk_404_until.is_some() {
                    self.state.write().await.trunk_404_until = None;
                }
                Ok(resp)
            }
            Ok(Err(e)) => Err(self.handle_trunk_client_error(e).await),
            Err(_) => Err(FabricTrunkError::AuthorizedFallback {
                code: Some(TrunkErrorCode::TrunkUnavailable),
                reason: format!("GET /v1/trunk/capabilities timed out after {}ms", timeout.as_millis()),
            }),
        }
    }

    /// Records a validated persistent trunk service specification (`one_shot == false`) in
    /// `FabricBridge` desired state BEFORE attempting network registration so initial outages or
    /// caller timeouts never drop the desired service; background reconnect/heartbeat ticks retry
    /// with bounded backoff until registered.
    pub async fn record_desired_trunk_service(
        &self,
        req: &RegisterTrunkServiceRequest,
    ) -> Result<(), FabricTrunkError> {
        req.validate()
            .map_err(|reason| FabricTrunkError::SecurityViolation { reason })?;
        if let TrunkLocalTarget::LoopbackTcp { addr } = req.local_target
            && !is_strict_loopback_socket_addr(addr)
        {
            return Err(FabricTrunkError::SecurityViolation {
                reason: format!("refusing non-loopback trunk service local_target `{addr}`"),
            });
        }
        if !req.one_shot {
            let mut st = self.state.write().await;
            let preserve_active = st
                .trunk_services
                .get(&req.service_tag)
                .filter(|cur| cur.req == *req)
                .and_then(|cur| cur.active.clone());
            st.trunk_services.insert(
                req.service_tag.clone(),
                DesiredTrunkServiceState {
                    req: req.clone(),
                    active: preserve_active,
                    next_retry_at: None,
                    retry_failures: 0,
                },
            );
        }
        Ok(())
    }

    /// Returns the currently active `service_id` assigned by `fabricd` for `service_tag`, if any.
    pub async fn active_trunk_service_id(&self, service_tag: &str) -> Option<String> {
        self.state
            .read()
            .await
            .trunk_services
            .get(service_tag)
            .and_then(|s| s.active.as_ref())
            .map(|a| a.service_id.clone())
    }

    fn trunk_service_retry_backoff(&self, failures: u32) -> Duration {
        let base_ms = self.degraded_backoff.as_millis().clamp(50, 200) as u64;
        let shift = failures.saturating_sub(1).min(5);
        let ms = base_ms.saturating_mul(1u64 << shift).min(5_000);
        Duration::from_millis(ms)
    }

    /// Registers a terminal-local trunk service via `POST /v1/trunk/services/register` (§3.9).
    ///
    /// Strictly validates `local_target` is loopback TCP (`127.0.0.1:<port>` / `[::1]:<port>`),
    /// clean absolute `UnixSocket`, or `AcceptPull` BEFORE recording or issuing the RPC.
    /// Persistent services (`one_shot == false`) are durably recorded as desired state BEFORE any
    /// RPC so initial `fabricd` unavailability or expired service leases recover automatically!
    pub async fn register_trunk_service(
        &self,
        req: &RegisterTrunkServiceRequest,
    ) -> Result<RegisterTrunkServiceResponse, FabricTrunkError> {
        self.record_desired_trunk_service(req).await?;
        let deadline = Instant::now() + self.rpc_timeout;
        if !self.is_registered().await && !self.ensure_business_registered(deadline).await {
            if !req.one_shot {
                let mut st = self.state.write().await;
                if let Some(svc) = st.trunk_services.get_mut(&req.service_tag) {
                    svc.active = None;
                    svc.retry_failures = svc.retry_failures.saturating_add(1);
                    svc.next_retry_at =
                        Some(Instant::now() + self.trunk_service_retry_backoff(svc.retry_failures));
                }
            }
            if self.auth_rejected.load(Ordering::Acquire) {
                let reason = self
                    .state
                    .read()
                    .await
                    .auth_rejected_reason
                    .clone()
                    .unwrap_or_else(|| "HarborFabric business authentication rejected".into());
                return Err(FabricTrunkError::HardDeny {
                    code: TrunkErrorCode::AuthorizationRevoked,
                    reason,
                    recommended_chain: Vec::new(),
                });
            }
            return Err(FabricTrunkError::AuthorizedFallback {
                code: Some(TrunkErrorCode::TrunkUnavailable),
                reason: "business lease unavailable for trunk service registration".into(),
            });
        }
        let timeout = remaining_until(deadline).unwrap_or(self.rpc_timeout);
        match tokio::time::timeout(timeout, self.client.register_trunk_service(req)).await {
            Ok(Ok(resp)) => {
                if !req.one_shot {
                    let mut st = self.state.write().await;
                    st.trunk_404_until = None;
                    let entry = st
                        .trunk_services
                        .entry(req.service_tag.clone())
                        .or_insert_with(|| DesiredTrunkServiceState {
                            req: req.clone(),
                            active: None,
                            next_retry_at: None,
                            retry_failures: 0,
                        });
                    entry.req = req.clone();
                    entry.active = Some(ActiveTrunkServiceLease {
                        service_id: resp.service_id.clone(),
                        service_mapping_generation: resp.service_mapping_generation,
                        ttl_secs: resp.ttl_secs.max(1),
                    });
                    entry.next_retry_at = None;
                    entry.retry_failures = 0;
                }
                Ok(resp)
            }
            Ok(Err(e)) => {
                if !req.one_shot {
                    let mut st = self.state.write().await;
                    if let Some(svc) = st.trunk_services.get_mut(&req.service_tag) {
                        svc.active = None;
                        svc.retry_failures = svc.retry_failures.saturating_add(1);
                        svc.next_retry_at = Some(
                            Instant::now() + self.trunk_service_retry_backoff(svc.retry_failures),
                        );
                    }
                }
                Err(self.handle_trunk_client_error(e).await)
            }
            Err(_) => {
                if !req.one_shot {
                    let mut st = self.state.write().await;
                    if let Some(svc) = st.trunk_services.get_mut(&req.service_tag) {
                        svc.active = None;
                        svc.retry_failures = svc.retry_failures.saturating_add(1);
                        svc.next_retry_at = Some(
                            Instant::now() + self.trunk_service_retry_backoff(svc.retry_failures),
                        );
                    }
                }
                Err(FabricTrunkError::AuthorizedFallback {
                    code: Some(TrunkErrorCode::TrunkUnavailable),
                    reason: "POST /v1/trunk/services/register timed out".into(),
                })
            }
        }
    }

    /// Renews a registered terminal-local trunk service lease via
    /// `POST /v1/trunk/services/heartbeat` (§3.9).
    pub async fn heartbeat_trunk_service(
        &self,
        req: &TrunkServiceHeartbeatRequest,
    ) -> Result<TrunkServiceHeartbeatResponse, FabricTrunkError> {
        req.validate()
            .map_err(|reason| FabricTrunkError::SecurityViolation { reason })?;
        match tokio::time::timeout(self.rpc_timeout, self.client.heartbeat_trunk_service(req)).await
        {
            Ok(Ok(resp)) => {
                let mut st = self.state.write().await;
                if let Some(svc) = st.trunk_services.get_mut(&resp.service_tag)
                    && let Some(ref mut active) = svc.active
                    && active.service_id == resp.service_id
                {
                    active.service_mapping_generation = resp.service_mapping_generation;
                    active.ttl_secs = resp.ttl_secs.max(1);
                }
                Ok(resp)
            }
            Ok(Err(e)) => Err(self.handle_trunk_client_error(e).await),
            Err(_) => Err(FabricTrunkError::AuthorizedFallback {
                code: Some(TrunkErrorCode::TrunkUnavailable),
                reason: "POST /v1/trunk/services/heartbeat timed out".into(),
            }),
        }
    }

    /// Queries authorized trunk paths & cipher recommendation via `POST /v1/trunk/plan` (§3.9).
    pub async fn plan_trunk(
        &self,
        req: &PlanTrunkRequest,
    ) -> Result<PlanTrunkResponse, FabricTrunkError> {
        req.validate()
            .map_err(|reason| FabricTrunkError::SecurityViolation { reason })?;
        let timeout = self.rpc_timeout.min(DEFAULT_CARRIER_RESOLVE_TIMEOUT);
        match tokio::time::timeout(timeout, self.client.plan_trunk(req)).await {
            Ok(Ok(resp)) => {
                if self.state.read().await.trunk_404_until.is_some() {
                    self.state.write().await.trunk_404_until = None;
                }
                Ok(resp)
            }
            Ok(Err(e)) => Err(self.handle_trunk_client_error(e).await),
            Err(_) => Err(FabricTrunkError::AuthorizedFallback {
                code: Some(TrunkErrorCode::TrunkUnavailable),
                reason: format!("POST /v1/trunk/plan timed out after {}ms", timeout.as_millis()),
            }),
        }
    }

    /// Establishes an authenticated `fabric-trunk` flow via `POST /v1/trunk/dial` and completes
    /// local data-plane attachment over EITHER HarborFabric's default UDS adapter
    /// (`unix:///run/harbor-fabric/trunk-data.sock`, `HFT1-ATTACH <ticket>\n` -> `OK\n`) OR the
    /// authenticated loopback TCP mutual HMAC-SHA256 challenge adapter (`tcp://127.0.0.1:<port>`)
    /// (§3.9, §5.2).
    ///
    /// Security & failure classification invariants:
    /// - NEVER dials a non-loopback `tcp://` or relative/`..` `unix://` `attach_endpoint`.
    /// - Rejects any tampered/mismatched server HMAC-SHA256 challenge MAC in constant time.
    /// - Rejects any mode downgrade (`resp.mode != requested_mode`).
    /// - Classifies `carrier_policy_rejected`, `authorization_revoked`, `replay_rejected`, and
    ///   `quota_exhausted` as `HardDeny` (NEVER falls back to direct dial).
    /// - Handles `stale_generation` uniformly on BOTH `POST /v1/trunk/plan` and `POST /v1/trunk/dial`:
    ///   invalidates cached plan/generation, refreshes state, retries ONCE, and if still stale
    ///   returns explicit `FabricTrunkError::StaleGeneration` (NEVER silent `AuthorizedFallback`).
    /// - Attaches an RAII [`FabricStreamLease`] that queues `DELETE /v1/trunk/flows/{flow_id}` on
    ///   stream drop/cancel or bridge shutdown.
    pub async fn dial_trunk(
        &self,
        peer_node_id: &str,
        service_tag: &str,
        mode: TrunkProtectionMode,
        authorization_ref: Option<&str>,
        deadline: Instant,
    ) -> Result<DialedStream, FabricTrunkError> {
        let peer_node_id = peer_node_id.trim();
        let service_tag = service_tag.trim();
        if !is_valid_resource_id(peer_node_id) {
            return Err(FabricTrunkError::SecurityViolation {
                reason: format!("invalid trunk peer_node_id `{peer_node_id}`"),
            });
        }
        if !is_valid_service_tag(service_tag) {
            return Err(FabricTrunkError::SecurityViolation {
                reason: format!("invalid trunk service_tag `{service_tag}`"),
            });
        }
        // Check security/quota hard-deny states BEFORE any missing-socket or degraded-cooldown
        // availability fallback so neither socket disappearance after hard quota exhaustion nor
        // HTTP 401/403 business auth rejection can ever silently bypass into direct TCP!
        {
            let st = self.state.read().await;
            if st.shutting_down {
                return Err(FabricTrunkError::AuthorizedFallback {
                    code: Some(TrunkErrorCode::TrunkUnavailable),
                    reason: "FabricBridge shutting down".into(),
                });
            }
            if st.hard_exhausted {
                return Err(FabricTrunkError::HardDeny {
                    code: TrunkErrorCode::QuotaExhausted,
                    reason: "HarborFabric VPS carrier quota hard-exhausted; trunk bypass denied"
                        .into(),
                    recommended_chain: Vec::new(),
                });
            }
            if self.auth_rejected.load(Ordering::Acquire) {
                let reason = st
                    .auth_rejected_reason
                    .clone()
                    .unwrap_or_else(|| "HarborFabric business authentication rejected".into());
                return Err(FabricTrunkError::HardDeny {
                    code: TrunkErrorCode::AuthorizationRevoked,
                    reason,
                    recommended_chain: Vec::new(),
                });
            }
        }
        if self.is_local_socket_missing() {
            self.mark_local_socket_unavailable().await;
            return Err(FabricTrunkError::AuthorizedFallback {
                code: Some(TrunkErrorCode::TrunkUnavailable),
                reason: "local fabricd Unix socket missing".into(),
            });
        }
        {
            let st = self.state.read().await;
            let now = Instant::now();
            if st.degraded_until.is_some_and(|u| now < u) {
                return Err(FabricTrunkError::AuthorizedFallback {
                    code: Some(TrunkErrorCode::TrunkUnavailable),
                    reason: "HarborFabric control plane temporarily degraded".into(),
                });
            }
            if st.trunk_404_until.is_some_and(|u| now < u) {
                return Err(FabricTrunkError::AuthorizedFallback {
                    code: Some(TrunkErrorCode::TrunkUnavailable),
                    reason: "local fabricd trunk API unavailable (404 cooldown)".into(),
                });
            }
        }
        if !self.is_registered().await && !self.ensure_business_registered(deadline).await {
            if self.auth_rejected.load(Ordering::Acquire) {
                let reason = self
                    .state
                    .read()
                    .await
                    .auth_rejected_reason
                    .clone()
                    .unwrap_or_else(|| "HarborFabric business authentication rejected".into());
                return Err(FabricTrunkError::HardDeny {
                    code: TrunkErrorCode::AuthorizationRevoked,
                    reason,
                    recommended_chain: Vec::new(),
                });
            }
            return Err(FabricTrunkError::AuthorizedFallback {
                code: Some(TrunkErrorCode::TrunkUnavailable),
                reason: "business lease unavailable for trunk dial".into(),
            });
        }
        if self.state.read().await.hard_exhausted {
            return Err(FabricTrunkError::HardDeny {
                code: TrunkErrorCode::QuotaExhausted,
                reason: "HarborFabric VPS carrier quota hard-exhausted; trunk bypass denied"
                    .into(),
                recommended_chain: Vec::new(),
            });
        }

        let plan_key = TrunkPlanCacheKey {
            peer_node_id: peer_node_id.to_owned(),
            service_tag: service_tag.to_owned(),
            mode,
        };
        let mut last_stale_reason: Option<String> = None;

        for attempt in 0..2u8 {
            let Some(rem) = remaining_until(deadline) else {
                if let Some(reason) = last_stale_reason {
                    return Err(FabricTrunkError::StaleGeneration { reason });
                }
                return Err(FabricTrunkError::AuthorizedFallback {
                    code: Some(TrunkErrorCode::TrunkUnavailable),
                    reason: "trunk dial exceeded caller deadline".into(),
                });
            };

            let (manifest_hash_hex, preferred_cipher) = match self
                .get_or_refresh_trunk_plan(&plan_key, attempt > 0, rem)
                .await
            {
                Ok(pair) => pair,
                Err(FabricTrunkError::StaleGeneration { reason }) => {
                    self.state.write().await.trunk_plans.remove(&plan_key);
                    if attempt == 0 {
                        last_stale_reason = Some(reason);
                        let _ = tokio::time::timeout(
                            remaining_until(deadline)
                                .unwrap_or(Duration::ZERO)
                                .min(Duration::from_millis(250)),
                            self.refresh_carrier_routing_state(),
                        )
                        .await;
                        debug!(
                            peer_node_id,
                            service_tag,
                            ?mode,
                            "trunk plan returned stale_generation; refreshing generation and retrying once"
                        );
                        continue;
                    }
                    return Err(FabricTrunkError::StaleGeneration { reason });
                }
                Err(other) => return Err(other),
            };

            let auth_ref = self.resolve_trunk_auth_ref(authorization_ref).await;
            let req = DialTrunkRequest {
                business_id: self.business_req.business_id.clone(),
                tenant_id: None,
                dst_node_id: peer_node_id.to_owned(),
                service_tag: service_tag.to_owned(),
                mode,
                cipher: preferred_cipher,
                traffic_class: self.config.default_traffic_class,
                bundle_id: random_hex_128(),
                lane_index: 0,
                lane_count: 1,
                authorization_ref: auth_ref,
                manifest_hash_hex,
                allow_backup_only: true,
                // Berth inter-VPS H2C, BRT2, and BHE1 streams are indefinite: keep `None` so
                // endpoints stay on full-duplex userspace rustls with unlimited TLS 1.3 KeyUpdate.
                bounded_transfer_bytes: None,
            };
            let rpc_budget = remaining_until(deadline)
                .unwrap_or(Duration::ZERO)
                .min(self.rpc_timeout);
            if rpc_budget.is_zero() {
                if let Some(reason) = last_stale_reason {
                    return Err(FabricTrunkError::StaleGeneration { reason });
                }
                return Err(FabricTrunkError::AuthorizedFallback {
                    code: Some(TrunkErrorCode::TrunkUnavailable),
                    reason: "trunk dial RPC budget exhausted".into(),
                });
            }

            let resp = match tokio::time::timeout(rpc_budget, self.client.dial_trunk(&req)).await {
                Ok(Ok(r)) => r,
                Ok(Err(FabricClientError::Api {
                    code,
                    message,
                    status,
                })) => {
                    if TrunkErrorCode::from_api_code(&code) == Some(TrunkErrorCode::StaleGeneration)
                    {
                        self.state.write().await.trunk_plans.remove(&plan_key);
                        if attempt == 0 {
                            last_stale_reason = Some(message);
                            let _ = tokio::time::timeout(
                                remaining_until(deadline)
                                    .unwrap_or(Duration::ZERO)
                                    .min(Duration::from_millis(250)),
                                self.refresh_carrier_routing_state(),
                            )
                            .await;
                            debug!(
                                peer_node_id,
                                service_tag,
                                ?mode,
                                "trunk dial returned stale_generation; refreshing plan and retrying once"
                            );
                            continue;
                        }
                        return Err(FabricTrunkError::StaleGeneration { reason: message });
                    }
                    return Err(self
                        .handle_trunk_client_error(FabricClientError::Api {
                            status,
                            code,
                            message,
                        })
                        .await);
                }
                Ok(Err(e)) => return Err(self.handle_trunk_client_error(e).await),
                Err(_) => {
                    return Err(FabricTrunkError::AuthorizedFallback {
                        code: Some(TrunkErrorCode::TrunkUnavailable),
                        reason: "POST /v1/trunk/dial timed out".into(),
                    });
                }
            };

            return self
                .attach_dialed_trunk_response(resp, mode, peer_node_id, service_tag, deadline)
                .await;
        }

        Err(FabricTrunkError::StaleGeneration {
            reason: last_stale_reason
                .unwrap_or_else(|| "trunk dial failed after stale_generation refresh".into()),
        })
    }

    /// Claims an incoming terminal `AcceptPull` trunk flow via `POST /v1/trunk/accept` and
    /// attaches over EITHER default `unix://` UDS (`HFT1-ATTACH <ticket>\n` -> `OK\n`) OR
    /// authenticated loopback TCP mutual HMAC-SHA256 (`tcp://127.0.0.1:<port>`) (§3.9, §5.2).
    pub async fn accept_trunk(
        &self,
        req: &AcceptTrunkRequest,
        deadline: Instant,
    ) -> Result<(DialedStream, AcceptTrunkResponse), FabricTrunkError> {
        req.validate()
            .map_err(|reason| FabricTrunkError::SecurityViolation { reason })?;
        let Some(rpc_budget) = remaining_until(deadline) else {
            return Err(FabricTrunkError::AuthorizedFallback {
                code: Some(TrunkErrorCode::TrunkUnavailable),
                reason: "trunk accept deadline expired".into(),
            });
        };
        let resp = match tokio::time::timeout(rpc_budget, self.client.accept_trunk(req)).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => return Err(self.handle_trunk_client_error(e).await),
            Err(_) => {
                return Err(FabricTrunkError::AuthorizedFallback {
                    code: Some(TrunkErrorCode::TrunkUnavailable),
                    reason: "POST /v1/trunk/accept timed out".into(),
                });
            }
        };

        let attach_timeout = remaining_until(deadline)
            .unwrap_or(Duration::from_millis(DEFAULT_TRUNK_ATTACH_TIMEOUT_MS))
            .min(Duration::from_millis(
                resp.attach_timeout_ms
                    .clamp(250, MAX_TRUNK_ATTACH_TIMEOUT_MS),
            ));
        let (stream, listen_addr) = match self
            .attach_trunk_endpoint(
                &resp.attach_endpoint,
                &resp.flow_id,
                &resp.attach_ticket,
                attach_timeout,
            )
            .await
        {
            Ok(pair) => pair,
            Err(err) => {
                let _ = self.delete_trunk_flow(&resp.flow_id).await;
                return Err(err);
            }
        };

        let intent = match resp.mode {
            TrunkProtectionMode::E2eTls13 => FabricTransportIntent::TrunkAuthenticatedTls {
                peer_node_id: resp.origin_node_id.clone(),
                service_tag: resp.service_tag.clone(),
            },
            TrunkProtectionMode::PassthroughSplice => FabricTransportIntent::TrunkOpaque {
                peer_node_id: resp.origin_node_id.clone(),
                service_tag: resp.service_tag.clone(),
            },
        };
        let lease = FabricStreamLease::for_trunk_flow(
            resp.flow_id.clone(),
            &self.active_trunk_flows,
            &self.pending_trunk_flow_cancels,
            &self.retired_reclaim_notify,
        );
        let dialed = DialedStream {
            stream,
            fabric_route: Some(FabricRouteInstance {
                cache_key: format!("trunk-accept:{}", intent.cache_tag()),
                route_id: resp.flow_id.clone(),
                local_listen_addr: listen_addr,
                route_epoch: resp.route_generation,
                trunk: Some(FabricTrunkContext {
                    flow_id: resp.flow_id.clone(),
                    route_generation: resp.route_generation,
                    channel_binding_hex: resp.channel_binding_hex.clone(),
                    mode: resp.mode,
                    cipher: resp.cipher,
                    peer_node_id: resp.origin_node_id.clone(),
                    service_tag: resp.service_tag.clone(),
                    effective_chain: Vec::new(),
                }),
            }),
            stream_lease: Some(lease),
            connected_at: Instant::now(),
        };
        Ok((dialed, resp))
    }

    /// Cancels an active or pending trunk flow via `DELETE /v1/trunk/flows/{flow_id}` (§3.9).
    /// Returns `true` when `fabricd` confirms removal or absence (`200` / `404`).
    pub async fn delete_trunk_flow(&self, flow_id: &str) -> bool {
        if !is_valid_resource_id(flow_id) || self.is_local_socket_missing() {
            return false;
        }
        let timeout = self.rpc_timeout.min(EVICTION_UNREGISTER_TIMEOUT);
        cancel_trunk_flow_once(&self.client, flow_id, timeout, "drop").await
    }

    async fn resolve_trunk_auth_ref(&self, explicit: Option<&str>) -> String {
        if let Some(s) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
            return s.to_owned();
        }
        if !self.config.trunk_authorization_ref.is_empty() {
            return self.config.trunk_authorization_ref.clone();
        }
        if let Some(ref lease) = self.state.read().await.lease {
            return format!("berth-lease:{}", lease.lease_id);
        }
        format!("berth-biz:{}", self.business_req.business_id)
    }

    async fn get_or_refresh_trunk_plan(
        &self,
        key: &TrunkPlanCacheKey,
        force_refresh: bool,
        remaining: Duration,
    ) -> Result<(Option<String>, TrunkCipherDto), FabricTrunkError> {
        let recheck_ttl = self.carrier_recheck_ttl();
        if !force_refresh {
            let st = self.state.read().await;
            if let Some(cached) = st.trunk_plans.get(key)
                && cached.cached_at.elapsed() < recheck_ttl
            {
                return Ok((cached.manifest_hash_hex.clone(), cached.recommended_cipher));
            }
        }
        let req = PlanTrunkRequest {
            business_id: self.business_req.business_id.clone(),
            tenant_id: None,
            dst_node_id: key.peer_node_id.clone(),
            service_tag: key.service_tag.clone(),
            mode: key.mode,
            preferred_cipher: TrunkCipherDto::Auto,
            traffic_class: self.config.default_traffic_class,
            requested_lanes: 1,
            allow_backup_only: true,
        };
        let timeout = (remaining / 2)
            .max(Duration::from_millis(50))
            .min(self.rpc_timeout)
            .min(DEFAULT_CARRIER_RESOLVE_TIMEOUT);
        match tokio::time::timeout(timeout, self.client.plan_trunk(&req)).await {
            Ok(Ok(resp)) => {
                if !resp.eligible {
                    let reason = if resp.reason.trim().is_empty() {
                        format!(
                            "trunk plan ineligible for peer `{}` service `{}`",
                            key.peer_node_id, key.service_tag
                        )
                    } else {
                        resp.reason
                    };
                    if resp.error_code == Some(TrunkErrorCode::StaleGeneration) {
                        return Err(FabricTrunkError::StaleGeneration { reason });
                    }
                    if let Some(code) = resp.error_code
                        && code.is_hard_deny()
                    {
                        return Err(FabricTrunkError::HardDeny {
                            code,
                            reason,
                            recommended_chain: resp
                                .alternates
                                .first()
                                .map(|a| a.effective_chain.clone())
                                .unwrap_or_default(),
                        });
                    }
                    if resp.error_code == Some(TrunkErrorCode::DeliveryUncertain) {
                        return Err(FabricTrunkError::HardDeny {
                            code: TrunkErrorCode::DeliveryUncertain,
                            reason,
                            recommended_chain: Vec::new(),
                        });
                    }
                    return Err(FabricTrunkError::AuthorizedFallback {
                        code: resp.error_code.or(Some(TrunkErrorCode::TrunkUnavailable)),
                        reason,
                    });
                }
                let (manifest_hash_hex, recommended_cipher, route_generation) =
                    match resp.selected {
                        Some(sel) => {
                            let mh = is_valid_hex_256(&sel.manifest_hash_hex)
                                .then_some(sel.manifest_hash_hex);
                            (mh, sel.recommended_cipher, sel.route_generation)
                        }
                        None => (None, TrunkCipherDto::Auto, 0),
                    };
                let mut st = self.state.write().await;
                st.trunk_404_until = None;
                if st.trunk_plans.len() >= self.max_cached_routes.max(16)
                    && !st.trunk_plans.contains_key(key)
                    && let Some(oldest) = st
                        .trunk_plans
                        .iter()
                        .min_by_key(|(_, v)| v.cached_at)
                        .map(|(k, _)| k.clone())
                {
                    st.trunk_plans.remove(&oldest);
                }
                st.trunk_plans.insert(
                    key.clone(),
                    CachedTrunkPlan {
                        manifest_hash_hex: manifest_hash_hex.clone(),
                        recommended_cipher,
                        route_generation,
                        cached_at: Instant::now(),
                    },
                );
                Ok((manifest_hash_hex, recommended_cipher))
            }
            Ok(Err(e)) => Err(self.handle_trunk_client_error(e).await),
            Err(_) => Err(FabricTrunkError::AuthorizedFallback {
                code: Some(TrunkErrorCode::TrunkUnavailable),
                reason: "POST /v1/trunk/plan timed out".into(),
            }),
        }
    }

    async fn attach_dialed_trunk_response(
        &self,
        resp: DialTrunkResponse,
        expected_mode: TrunkProtectionMode,
        peer_node_id: &str,
        service_tag: &str,
        deadline: Instant,
    ) -> Result<DialedStream, FabricTrunkError> {
        if resp.mode != expected_mode {
            let _ = self.delete_trunk_flow(&resp.flow_id).await;
            return Err(FabricTrunkError::SecurityViolation {
                reason: format!(
                    "fabricd trunk mode mismatch: requested {:?}, got {:?}",
                    expected_mode, resp.mode
                ),
            });
        }
        let attach_timeout = remaining_until(deadline)
            .unwrap_or(Duration::from_millis(DEFAULT_TRUNK_ATTACH_TIMEOUT_MS))
            .min(Duration::from_millis(
                resp.attach_timeout_ms
                    .clamp(250, MAX_TRUNK_ATTACH_TIMEOUT_MS),
            ));
        let (stream, attach_addr) = match self
            .attach_trunk_endpoint(
                &resp.attach_endpoint,
                &resp.flow_id,
                &resp.attach_ticket,
                attach_timeout,
            )
            .await
        {
            Ok(pair) => pair,
            Err(err) => {
                let _ = self.delete_trunk_flow(&resp.flow_id).await;
                return Err(err);
            }
        };

        let intent = match resp.mode {
            TrunkProtectionMode::E2eTls13 => FabricTransportIntent::TrunkAuthenticatedTls {
                peer_node_id: peer_node_id.to_owned(),
                service_tag: service_tag.to_owned(),
            },
            TrunkProtectionMode::PassthroughSplice => FabricTransportIntent::TrunkOpaque {
                peer_node_id: peer_node_id.to_owned(),
                service_tag: service_tag.to_owned(),
            },
        };
        let lease = FabricStreamLease::for_trunk_flow(
            resp.flow_id.clone(),
            &self.active_trunk_flows,
            &self.pending_trunk_flow_cancels,
            &self.retired_reclaim_notify,
        );
        Ok(DialedStream {
            stream,
            fabric_route: Some(FabricRouteInstance {
                cache_key: format!("trunk:{}", intent.cache_tag()),
                route_id: resp.flow_id.clone(),
                local_listen_addr: attach_addr,
                route_epoch: resp.route_generation,
                trunk: Some(FabricTrunkContext {
                    flow_id: resp.flow_id,
                    route_generation: resp.route_generation,
                    channel_binding_hex: resp.channel_binding_hex,
                    mode: resp.mode,
                    cipher: resp.cipher,
                    peer_node_id: peer_node_id.to_owned(),
                    service_tag: service_tag.to_owned(),
                    effective_chain: resp.effective_chain,
                }),
            }),
            stream_lease: Some(lease),
            connected_at: Instant::now(),
        })
    }

    async fn attach_trunk_endpoint(
        &self,
        attach_endpoint: &str,
        flow_id: &str,
        attach_ticket: &str,
        timeout: Duration,
    ) -> Result<(FabricStream, SocketAddr), FabricTrunkError> {
        let parsed = parse_and_validate_trunk_attach_endpoint(attach_endpoint)?;
        match parsed {
            ParsedTrunkAttachEndpoint::LoopbackTcp(sa) => {
                let stream =
                    attach_loopback_trunk_stream(sa, flow_id, attach_ticket, timeout).await?;
                Ok((FabricStream::Tcp(stream), sa))
            }
            #[cfg(unix)]
            ParsedTrunkAttachEndpoint::UnixSocket(path) => {
                if let Some(sa) = self
                    .config
                    .trunk_loopback_attach_addr
                    .filter(|a| is_strict_loopback_socket_addr(*a))
                {
                    let stream =
                        attach_loopback_trunk_stream(sa, flow_id, attach_ticket, timeout).await?;
                    Ok((FabricStream::Tcp(stream), sa))
                } else {
                    let stream = attach_uds_trunk_stream(&path, attach_ticket, timeout).await?;
                    Ok((
                        FabricStream::Unix(stream),
                        SocketAddr::from(([127, 0, 0, 1], 0)),
                    ))
                }
            }
        }
    }

    async fn handle_trunk_client_error(&self, err: FabricClientError) -> FabricTrunkError {
        if let FabricClientError::Api {
            status: 404,
            ref code,
            ..
        } = err
            && (code == "not_found" || code == "http_error" || code.is_empty())
        {
            self.state.write().await.trunk_404_until =
                Some(Instant::now() + self.carrier_recheck_ttl());
        }
        classify_trunk_client_error(err)
    }

    #[cfg(test)]
    async fn reclaim_pending_trunk_flow_cancels(&self) {
        let _ = self.reclaim_pending_trunk_flow_cancels_once().await;
    }

    /// Reclaims up to 32 pending trunk flow cancellations and returns `(remaining_len, failed_count)`.
    async fn reclaim_pending_trunk_flow_cancels_once(&self) -> (usize, usize) {
        const MAX_CANCEL_BATCH: usize = 32;
        if *self.shutdown_tx.borrow() || self.is_local_socket_missing() {
            return (0, 0);
        }
        let _reclaim_guard = self.trunk_cancel_reclaim_lock.lock().await;
        if *self.shutdown_tx.borrow() || self.is_local_socket_missing() {
            return (0, 0);
        }
        let batch_ids: Vec<String> = {
            let mut q = self
                .pending_trunk_flow_cancels
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if q.is_empty() {
                return (0, 0);
            }
            q.drain_batch(MAX_CANCEL_BATCH)
        };
        let started = Arc::new(std::sync::Mutex::new(HashSet::with_capacity(batch_ids.len())));
        let acked = Arc::new(std::sync::Mutex::new(HashSet::with_capacity(batch_ids.len())));
        let client = self.client.clone();
        let per_rpc = self.rpc_timeout.min(EVICTION_UNREGISTER_TIMEOUT);
        let batch_deadline = Instant::now() + EVICTION_UNREGISTER_TIMEOUT;
        let sem = Arc::new(Semaphore::new(EVICTION_UNREGISTER_CONCURRENCY));
        let futs = batch_ids.iter().cloned().map(|fid| {
            let sem = Arc::clone(&sem);
            let client = client.clone();
            let started = Arc::clone(&started);
            let acked = Arc::clone(&acked);
            async move {
                let Ok(_permit) = sem.acquire_owned().await else {
                    return;
                };
                let Some(rem) = batch_deadline.checked_duration_since(Instant::now()) else {
                    return;
                };
                if rem.is_zero() {
                    return;
                }
                started
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(fid.clone());
                if cancel_trunk_flow_once(&client, &fid, per_rpc.min(rem), "reaper").await {
                    acked.lock().unwrap_or_else(|e| e.into_inner()).insert(fid);
                }
            }
        });
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        tokio::select! {
            biased;
            _ = async {
                while !*shutdown_rx.borrow() {
                    if shutdown_rx.changed().await.is_err() {
                        break;
                    }
                }
            } => {}
            _ = tokio::time::timeout(EVICTION_UNREGISTER_TIMEOUT, join_all(futs)) => {}
        }

        let started_set = started.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let acked_set = acked.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let mut q = self
            .pending_trunk_flow_cancels
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (failed_count, _dropped_count) =
            q.finish_batch(batch_ids, &started_set, &acked_set, false);
        (q.len(), failed_count)
    }

    async fn reconcile_and_renew_trunk_services(&self) {
        if self.is_local_socket_missing() {
            return;
        }
        let services: Vec<DesiredTrunkServiceState> = {
            let st = self.state.read().await;
            if st.shutting_down || st.lease.is_none() || st.trunk_services.is_empty() {
                return;
            }
            st.trunk_services.values().cloned().collect()
        };
        let now = Instant::now();
        for svc in services {
            let tag = svc.req.service_tag.clone();
            let Some(active) = svc.active else {
                if svc.next_retry_at.is_some_and(|t| now < t) {
                    continue;
                }
                match self.register_trunk_service(&svc.req).await {
                    Ok(resp) => {
                        info!(
                            service_tag = %resp.service_tag,
                            service_id = %resp.service_id,
                            "reconciled pending HarborFabric trunk service registration"
                        );
                    }
                    Err(err) => {
                        debug!(
                            service_tag = %tag,
                            error = %err,
                            "pending HarborFabric trunk service registration retry deferred"
                        );
                    }
                }
                continue;
            };

            let hb_req = TrunkServiceHeartbeatRequest {
                business_id: self.business_req.business_id.clone(),
                service_id: active.service_id.clone(),
                service_tag: tag.clone(),
                service_mapping_generation: active.service_mapping_generation,
            };
            match tokio::time::timeout(
                self.rpc_timeout,
                self.client.heartbeat_trunk_service(&hb_req),
            )
            .await
            {
                Ok(Ok(resp)) => {
                    let mut st = self.state.write().await;
                    if let Some(entry) = st.trunk_services.get_mut(&tag)
                        && let Some(ref mut cur) = entry.active
                        && cur.service_id == resp.service_id
                    {
                        cur.service_mapping_generation = resp.service_mapping_generation;
                        cur.ttl_secs = resp.ttl_secs.max(1);
                    }
                }
                Ok(Err(FabricClientError::Api {
                    status,
                    code,
                    message,
                })) if status == 404
                    || matches!(
                        code.as_str(),
                        "service_not_found"
                            | "service_unavailable"
                            | "invalid_service"
                            | "stale_generation"
                            | "business_not_found"
                            | "invalid_lease"
                    ) =>
                {
                    warn!(
                        service_tag = %tag,
                        old_service_id = %active.service_id,
                        status,
                        code,
                        message,
                        "HarborFabric trunk service missing/expired on heartbeat; re-registering"
                    );
                    {
                        let mut st = self.state.write().await;
                        if let Some(entry) = st.trunk_services.get_mut(&tag) {
                            entry.active = None;
                            entry.next_retry_at = None;
                        }
                    }
                    if let Err(reg_err) = self.register_trunk_service(&svc.req).await {
                        warn!(
                            service_tag = %tag,
                            error = %reg_err,
                            "HarborFabric trunk service re-registration after expiry failed; will retry"
                        );
                    }
                }
                Ok(Err(err)) => {
                    debug!(
                        service_tag = %tag,
                        error = %err,
                        "HarborFabric trunk service heartbeat transient failure; will retry on next tick"
                    );
                }
                Err(_) => {
                    debug!(
                        service_tag = %tag,
                        "HarborFabric trunk service heartbeat timed out; will retry on next tick"
                    );
                }
            }
        }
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

    pub fn is_auth_rejected(&self) -> bool {
        self.auth_rejected.load(Ordering::Acquire)
    }

    async fn auth_rejected_reason(&self) -> String {
        self.state
            .read()
            .await
            .auth_rejected_reason
            .clone()
            .unwrap_or_else(|| "HarborFabric business authentication rejected".into())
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

    pub async fn retired_route_count(&self) -> usize {
        self.state.read().await.retired_routes.len()
    }

    fn carrier_recheck_ttl(&self) -> Duration {
        Duration::from_millis(self.carrier_recheck_ttl_ms.load(Ordering::Relaxed))
    }

    fn is_local_socket_missing(&self) -> bool {
        #[cfg(unix)]
        {
            self.unix_socket_path
                .as_deref()
                .is_some_and(|p| !p.exists())
        }
        #[cfg(not(unix))]
        {
            false
        }
    }

    async fn mark_local_socket_unavailable(&self) {
        let mut st = self.state.write().await;
        if st.shutting_down {
            return;
        }
        self.degrade_after_transient_error_locked(&mut st);
    }

    #[cfg(test)]
    fn set_carrier_recheck_ttl_for_test(&self, ttl: Duration) {
        self.carrier_recheck_ttl_ms
            .store(ttl.as_millis().max(1) as u64, Ordering::Relaxed);
    }

    /// Queries `fabricd` `GET /v1/routing/health` to track carrier routing table generation and
    /// live neighbor drain/health state. Evicts & unregisters cached routes whenever generation
    /// or neighbor availability changes so failover takes effect immediately.
    ///
    /// Returns `Some(true)` if cached routing state was invalidated, `Some(false)` if unchanged,
    /// or `None` if `/v1/routing/health` is unsupported or temporarily unreachable.
    pub async fn refresh_carrier_routing_state(&self) -> Option<bool> {
        self.refresh_carrier_routing_state_with_timeout(
            self.rpc_timeout.min(DEFAULT_CARRIER_RESOLVE_TIMEOUT),
            false,
        )
        .await
    }

    async fn apply_routing_health_snapshot(
        &self,
        health: &RoutingHealthResponse,
        unregister_timeout: Duration,
    ) -> Option<bool> {
        let next_snapshot = CarrierRoutingSnapshot::from_health(health);
        let (changed, to_unregister) = {
            let mut st = self.state.write().await;
            if st.shutting_down {
                return None;
            }
            let now = Instant::now();
            st.routing_health_404_until = None;
            let changed = match st.carrier_routing_snapshot {
                Some(ref prev) if *prev != next_snapshot => {
                    let prev_gen = prev.generation;
                    st.carrier_routing_snapshot = Some(next_snapshot);
                    st.carrier_routing_snapshot_updated_at = Some(now);
                    st.carrier_routing_epoch = st.carrier_routing_epoch.saturating_add(1);
                    st.routing_resolve_404_until = None;
                    st.early_drop_penalties.clear();
                    let drained: Vec<(String, CachedRoute)> = st.routes.drain().collect();
                    let drained_count = drained.len();
                    for (cache_key, route) in drained {
                        self.retire_route_into_queue_locked(&mut st, &cache_key, route);
                    }
                    info!(
                        business_id = %self.business_req.business_id,
                        prev_generation = prev_gen,
                        new_generation = health.generation,
                        table_configured = health.table_configured,
                        evicted_routes = drained_count,
                        "HarborFabric carrier routing generation or neighbor health changed; invalidating cached routes"
                    );
                    true
                }
                None => {
                    let activated_table = next_snapshot.table_configured;
                    st.carrier_routing_snapshot = Some(next_snapshot);
                    st.carrier_routing_snapshot_updated_at = Some(now);
                    if activated_table {
                        st.routing_resolve_404_until = None;
                        if !st.routes.is_empty() {
                            st.carrier_routing_epoch = st.carrier_routing_epoch.saturating_add(1);
                            st.early_drop_penalties.clear();
                            let drained: Vec<(String, CachedRoute)> = st.routes.drain().collect();
                            for (cache_key, route) in drained {
                                self.retire_route_into_queue_locked(&mut st, &cache_key, route);
                            }
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                }
                Some(_) => {
                    st.carrier_routing_snapshot_updated_at = Some(now);
                    false
                }
            };
            let to_unregister = self.claim_idle_retired_routes_locked(&mut st);
            (changed, to_unregister)
        };
        if !to_unregister.is_empty() {
            self.unregister_routes_with_budget(to_unregister, unregister_timeout)
                .await;
        }
        Some(changed)
    }

    async fn refresh_carrier_routing_state_with_timeout(
        &self,
        timeout: Duration,
        bypass_404_cache: bool,
    ) -> Option<bool> {
        if timeout.is_zero() {
            return None;
        }
        {
            let st = self.state.read().await;
            let now = Instant::now();
            if st.shutting_down
                || st.degraded_until.is_some_and(|until| now < until)
                || (!bypass_404_cache
                    && st
                        .routing_health_404_until
                        .is_some_and(|until| now < until))
            {
                return None;
            }
        }
        match tokio::time::timeout(timeout, self.client.get_routing_health()).await {
            Ok(Ok(health)) => self.apply_routing_health_snapshot(&health, timeout).await,
            Ok(Err(FabricClientError::Api {
                status: 404,
                code,
                ..
            })) => {
                if code == "not_found" || code == "http_error" || code.is_empty() {
                    self.state.write().await.routing_health_404_until =
                        Some(Instant::now() + self.carrier_recheck_ttl());
                }
                debug!(
                    business_id = %self.business_req.business_id,
                    code,
                    "HarborFabric /v1/routing/health unavailable (older fabricd); using TTL recheck only"
                );
                None
            }
            Ok(Err(e)) => {
                debug!(
                    business_id = %self.business_req.business_id,
                    error = %e,
                    "HarborFabric /v1/routing/health check failed"
                );
                None
            }
            Err(_) => {
                debug!(
                    business_id = %self.business_req.business_id,
                    timeout_ms = timeout.as_millis(),
                    "HarborFabric /v1/routing/health check timed out"
                );
                None
            }
        }
    }

    /// Executes a live `GET /v1/routing/health` RPC on the current attempt (NEVER trusting any
    /// cached snapshot or prior 404 backoff) and returns `true` ONLY when `fabricd` explicitly
    /// responds `200 OK` with `table_configured == false`. Any error, timeout, 404, or
    /// `table_configured == true` returns `false` (fail-closed for Carrier Enforce).
    async fn probe_live_routing_health_unconfigured(&self, timeout: Duration) -> bool {
        if timeout.is_zero() {
            return false;
        }
        {
            let st = self.state.read().await;
            if st.shutting_down
                || st.degraded_until.is_some_and(|until| Instant::now() < until)
            {
                return false;
            }
        }
        match tokio::time::timeout(timeout, self.client.get_routing_health()).await {
            Ok(Ok(health)) => {
                let _ = self.apply_routing_health_snapshot(&health, timeout).await;
                !health.table_configured
            }
            Ok(Err(e)) => {
                debug!(
                    business_id = %self.business_req.business_id,
                    error = %e,
                    "live HarborFabric /v1/routing/health probe failed; keeping Carrier Enforce fail-closed"
                );
                false
            }
            Err(_) => {
                debug!(
                    business_id = %self.business_req.business_id,
                    timeout_ms = timeout.as_millis(),
                    "live HarborFabric /v1/routing/health probe timed out; keeping Carrier Enforce fail-closed"
                );
                false
            }
        }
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

    /// Queries local `fabricd`'s Carrier FIB via `POST /v1/routing/resolve` with a short timeout
    /// (500ms cap).
    ///
    /// Preserves 100% Zero-SPOF: cleanly returns `None` if `fabricd` is unreachable, times out,
    /// returns `404` (older `fabricd` without Carrier FIB), or reports `table_configured == false`.
    pub async fn resolve_carrier_route(
        &self,
        dst_node_id: Option<&str>,
        dst_ip: Option<&str>,
    ) -> Option<CarrierResolveResponse> {
        match self
            .resolve_carrier_route_with_timeout(
                dst_node_id,
                dst_ip,
                self.rpc_timeout.min(DEFAULT_CARRIER_RESOLVE_TIMEOUT),
                false,
            )
            .await
        {
            CarrierResolveOutcome::Resolved(resp) => Some(*resp),
            CarrierResolveOutcome::ConfirmedUnconfigured
            | CarrierResolveOutcome::Unsupported404
            | CarrierResolveOutcome::FailedOrUnavailable => None,
        }
    }

    async fn resolve_carrier_route_with_timeout(
        &self,
        dst_node_id: Option<&str>,
        dst_ip: Option<&str>,
        timeout: Duration,
        bypass_404_cache: bool,
    ) -> CarrierResolveOutcome {
        if timeout.is_zero() {
            return CarrierResolveOutcome::FailedOrUnavailable;
        }
        let dst_node_id = dst_node_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let dst_ip = dst_ip
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        if dst_node_id.is_none() && dst_ip.is_none() {
            return CarrierResolveOutcome::FailedOrUnavailable;
        }
        {
            let st = self.state.read().await;
            let now = Instant::now();
            if st.shutting_down
                || st.hard_exhausted
                || st.degraded_until.is_some_and(|until| now < until)
            {
                return CarrierResolveOutcome::FailedOrUnavailable;
            }
            if !bypass_404_cache
                && st
                    .routing_resolve_404_until
                    .is_some_and(|until| now < until)
            {
                return CarrierResolveOutcome::Unsupported404;
            }
        }
        let req = ResolveRouteRequest {
            dst_node_id,
            dst_ip,
            business_id: Some(self.business_req.business_id.clone()),
            operator_override: self.config.operator_override,
            allow_backup_only: true,
        };
        match tokio::time::timeout(timeout, self.client.resolve_route(&req)).await {
            Ok(Ok(resp)) => {
                if self.state.read().await.routing_resolve_404_until.is_some() {
                    self.state.write().await.routing_resolve_404_until = None;
                }
                if resp.enforcement_mode == RoutingEnforcementMode::Disabled
                    && resp.selected.is_none()
                    && resp.primary.is_none()
                    && resp.backups.is_empty()
                {
                    debug!(
                        business_id = %self.business_req.business_id,
                        reason = %resp.reason,
                        "HarborFabric Carrier FIB not configured; proceeding with caller route defaults"
                    );
                    return CarrierResolveOutcome::ConfirmedUnconfigured;
                }
                CarrierResolveOutcome::Resolved(Box::new(resp))
            }
            Ok(Err(FabricClientError::Api {
                status: 404,
                code,
                ..
            })) => {
                if code == "not_found" || code == "http_error" || code.is_empty() {
                    self.state.write().await.routing_resolve_404_until =
                        Some(Instant::now() + self.carrier_recheck_ttl());
                }
                debug!(
                    business_id = %self.business_req.business_id,
                    code,
                    "HarborFabric /v1/routing/resolve unavailable (older fabricd or unconfigured); zero-SPOF fallback"
                );
                CarrierResolveOutcome::Unsupported404
            }
            Ok(Err(e)) => {
                debug!(
                    business_id = %self.business_req.business_id,
                    error = %e,
                    "HarborFabric /v1/routing/resolve failed; zero-SPOF fallback"
                );
                CarrierResolveOutcome::FailedOrUnavailable
            }
            Err(_) => {
                debug!(
                    business_id = %self.business_req.business_id,
                    timeout_ms = timeout.as_millis(),
                    "HarborFabric /v1/routing/resolve timed out; zero-SPOF fallback"
                );
                CarrierResolveOutcome::FailedOrUnavailable
            }
        }
    }

    async fn resolve_leg_refinements(
        &self,
        route_id: &str,
        target_node_id: &str,
        target_addr: &str,
        caller_scope: NetworkScope,
        deadline: Instant,
        require_live_enforcement_check: bool,
    ) -> Result<LegRefinements, FabricDialError> {
        if self.config.operator_override {
            return Ok(LegRefinements::passthrough(caller_scope, false));
        }
        let Some(rem) = remaining_until(deadline) else {
            return Ok(LegRefinements::passthrough(caller_scope, false));
        };
        let resolve_timeout = (rem / 2)
            .min(DEFAULT_CARRIER_RESOLVE_TIMEOUT)
            .min(self.rpc_timeout);
        let dst_ip = extract_ip_from_addr(target_addr);
        let resolved = match self
            .resolve_carrier_route_with_timeout(
                Some(target_node_id),
                dst_ip.as_deref(),
                resolve_timeout,
                require_live_enforcement_check,
            )
            .await
        {
            CarrierResolveOutcome::Resolved(resp) => *resp,
            CarrierResolveOutcome::ConfirmedUnconfigured => {
                return Ok(LegRefinements::passthrough(caller_scope, true));
            }
            CarrierResolveOutcome::Unsupported404 => {
                // NEVER trust any cached `table_configured == false` snapshot! Only confirm
                // non-Enforce if a live fresh `/v1/routing/health` RPC on THIS attempt explicitly
                // succeeds with `table_configured == false`; otherwise stay fail-closed so
                // `fabricd`'s route registration endpoint enforces any active carrier policy.
                let confirmed_unconfigured = if require_live_enforcement_check {
                    let health_timeout = remaining_until(deadline)
                        .map(|r| (r / 2).min(DEFAULT_CARRIER_RESOLVE_TIMEOUT).min(self.rpc_timeout))
                        .unwrap_or(Duration::ZERO);
                    self.probe_live_routing_health_unconfigured(health_timeout)
                        .await
                } else {
                    false
                };
                return Ok(LegRefinements::passthrough(
                    caller_scope,
                    confirmed_unconfigured,
                ));
            }
            CarrierResolveOutcome::FailedOrUnavailable => {
                return Ok(LegRefinements::passthrough(caller_scope, false));
            }
        };

        if resolved.failover_active {
            let primary_hop = resolved
                .primary
                .as_ref()
                .map(|p| p.next_hop_node_id.as_str())
                .unwrap_or("");
            let backup = resolved.selected.as_ref();
            warn!(
                route_id,
                target_node_id,
                target_addr,
                matched_dst_node_id = %resolved.matched_dst_node_id,
                primary_next_hop = primary_hop,
                backup_next_hop = backup.map(|p| p.next_hop_node_id.as_str()).unwrap_or(""),
                backup_next_hop_ip = backup.map(|p| p.next_hop_ip.as_str()).unwrap_or(""),
                backup_egress_if = backup.and_then(|p| p.egress_if.as_deref()).unwrap_or(""),
                backup_scope = ?backup.map(|p| p.scope),
                backup_carrier = backup.map(|p| p.carrier_name.as_str()).unwrap_or(""),
                backup_tier = ?backup.map(|p| p.carrier_tier),
                backup_only = backup.is_some_and(|p| p.backup_only),
                reason = %resolved.reason,
                "HarborFabric carrier failover active; primary unhealthy, routing via healthy backup next-hop"
            );
        }

        let recommended_chain = if !resolved.recommended_chain.is_empty() {
            resolved.recommended_chain.clone()
        } else {
            resolved
                .selected
                .as_ref()
                .map(|p| p.full_chain.clone())
                .unwrap_or_default()
        };

        if resolved.enforcement_mode == RoutingEnforcementMode::Enforce {
            if !resolved.direct_allowed {
                let reason = if resolved.reason.trim().is_empty() {
                    format!(
                        "direct dial to `{target_addr}` ({target_node_id}) disallowed under carrier enforcement"
                    )
                } else {
                    resolved.reason.clone()
                };
                return Err(FabricDialError::CarrierPolicyRejected {
                    reason,
                    recommended_chain,
                });
            }
            if resolved.failover_active
                && let Some(ref selected) = resolved.selected
                && backup_requires_different_next_hop(selected, dst_ip.as_deref())
            {
                let reason = format!(
                    "carrier failover requires relay hop `{}` ({}) instead of direct `{target_addr}`: {}",
                    selected.next_hop_node_id, selected.next_hop_ip, resolved.reason
                );
                return Err(FabricDialError::CarrierPolicyRejected {
                    reason,
                    recommended_chain,
                });
            }
        }

        let confirmed_non_enforce = matches!(
            resolved.enforcement_mode,
            RoutingEnforcementMode::Disabled | RoutingEnforcementMode::Advisory
        );
        let Some(selected) = resolved.selected else {
            return Ok(LegRefinements {
                scope: caller_scope,
                egress_if: None,
                resolved_next_hop_node_id: None,
                resolved_next_hop_ip: None,
                failover_active: resolved.failover_active,
                recommended_chain,
                from_carrier_fib: true,
                confirmed_non_enforce,
                selected_unhealthy: false,
            });
        };

        let egress_if = selected
            .egress_if
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let resolved_next_hop_node_id = {
            let nh_node = selected.next_hop_node_id.trim();
            if nh_node.is_empty() {
                None
            } else {
                Some(nh_node.to_owned())
            }
        };
        let resolved_next_hop_ip = {
            let nh = selected.next_hop_ip.trim();
            if nh.is_empty() {
                None
            } else {
                Some(nh.to_owned())
            }
        };
        let refined_scope = if selected.scope == NetworkScope::PrivateIntranet
            || resolved.failover_active
            || caller_scope == NetworkScope::PublicInternet
        {
            selected.scope
        } else {
            caller_scope
        };
        let selected_unhealthy = !selected.healthy && confirmed_non_enforce;
        Ok(LegRefinements {
            scope: refined_scope,
            egress_if,
            resolved_next_hop_node_id,
            resolved_next_hop_ip,
            failover_active: resolved.failover_active,
            recommended_chain,
            from_carrier_fib: true,
            confirmed_non_enforce,
            selected_unhealthy,
        })
    }

    /// Ensures an immutable destination-specific L4 TCP forwarding route is registered with
    /// `fabricd` and returns its local loopback listener address (`127.0.0.1:<port>`).
    ///
    /// Returns `Ok(None)` cleanly whenever `fabricd` is unavailable, shutting down, or reports
    /// `hard_exhausted` (Zero-SPOF fallback), and `Err(FabricDialError::CarrierPolicyRejected)`
    /// when `fabricd` explicitly enforces a carrier policy rejection.
    ///
    /// SECURITY INVARIANT: Callers MUST enforce all Berth SSRF checks, DNS validation, and
    /// cryptographic route/peer authorization BEFORE calling this method.
    pub async fn try_ensure_tcp_route(
        &self,
        route_id: &str,
        target_node_id: &str,
        target_addr: &str,
        direction: LinkDirection,
        scope: NetworkScope,
    ) -> Result<Option<SocketAddr>, FabricDialError> {
        let deadline = Instant::now() + self.rpc_timeout;
        Ok(self
            .try_ensure_tcp_route_until(
                route_id,
                target_node_id,
                target_addr,
                direction,
                scope,
                deadline,
            )
            .await?
            .map(|resolved| resolved.local_listen_addr))
    }

    /// Convenience wrapper over [`Self::try_ensure_tcp_route`] collapsing policy rejections into `None`.
    /// Callers dialing sockets MUST prefer [`dial_tcp_with_fallback`] or [`Self::try_ensure_tcp_route_until`]
    /// so explicit carrier policy rejections are never bypassed via direct dial.
    pub async fn ensure_tcp_route(
        &self,
        route_id: &str,
        target_node_id: &str,
        target_addr: &str,
        direction: LinkDirection,
        scope: NetworkScope,
    ) -> Option<SocketAddr> {
        self.try_ensure_tcp_route(route_id, target_node_id, target_addr, direction, scope)
            .await
            .ok()
            .flatten()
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
        self.try_ensure_tcp_route_until(
            route_id,
            target_node_id,
            target_addr,
            direction,
            scope,
            deadline,
        )
        .await
        .ok()
        .flatten()
    }

    /// Deadline-bounded, policy-aware route registration distinguishing Zero-SPOF transport
    /// fallback (`Ok(None)`) from explicit carrier policy rejection (`Err(FabricDialError)`).
    pub async fn try_ensure_tcp_route_until(
        &self,
        route_id: &str,
        target_node_id: &str,
        target_addr: &str,
        direction: LinkDirection,
        scope: NetworkScope,
        deadline: Instant,
    ) -> Result<Option<ResolvedFabricRoute>, FabricDialError> {
        Ok(self
            .try_ensure_tcp_route_inner(
                route_id,
                target_node_id,
                target_addr,
                direction,
                scope,
                deadline,
                false,
            )
            .await?
            .map(|leased| leased.resolved))
    }

    #[allow(clippy::too_many_arguments)]
    async fn try_ensure_tcp_route_inner(
        &self,
        route_id: &str,
        target_node_id: &str,
        target_addr: &str,
        direction: LinkDirection,
        scope: NetworkScope,
        deadline: Instant,
        acquire_lease: bool,
    ) -> Result<Option<LeasedFabricRoute>, FabricDialError> {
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
            return Ok(None);
        }

        // Enforce destination-specific immutable route IDs so a changed concrete `target_addr`
        // (e.g. DNS rotation) ALWAYS registers a new route generation instead of replacing an
        // existing listener and cancelling active relays on the previous IP.
        let base_route_id = canonical_destination_route_id(
            route_id,
            target_node_id,
            target_addr,
            direction,
            scope,
        );
        let recheck_ttl = self.carrier_recheck_ttl();

        // Pre-dial liveness check: if `fabricd`'s local Unix socket itself is absent on disk,
        // skip stale cached loopback listeners and RPC wait, going straight to direct fallback.
        if self.is_local_socket_missing() {
            warn!(
                route_id = %base_route_id,
                target_addr,
                socket = %self.config.socket,
                "HarborFabric local Unix socket is missing; skipping loopback route and falling back to direct dial"
            );
            self.mark_local_socket_unavailable().await;
            return Ok(None);
        }

        // Fast read-locked cache hit / hard_exhausted / degraded short-circuit (zero write-lock
        // and zero cross-route lock contention).
        {
            let st = self.state.read().await;
            if st.shutting_down || st.hard_exhausted {
                return Ok(None);
            }
            if st.lease.is_some()
                && let Some(cached) = st.routes.get(&base_route_id)
                && cached.target_node_id == target_node_id
                && cached.target_addr == target_addr
                && cached.direction == direction
                && cached.scope == scope
                && cached.carrier_epoch == st.carrier_routing_epoch
                && is_strict_ipv4_loopback_listener(cached.local_listen_addr)
                && !is_cached_route_marked_unhealthy(
                    cached,
                    self.config.operator_override,
                    st.carrier_routing_snapshot.as_ref(),
                    st.carrier_routing_snapshot_updated_at,
                )
                && (self.config.operator_override || cached.checked_at.elapsed() < recheck_ttl)
            {
                cached
                    .last_used_seq
                    .store(self.next_lru_seq(), Ordering::Relaxed);
                let stream_lease = acquire_lease.then(|| {
                    FabricStreamLease::acquire(
                        &cached.active_streams,
                        &cached.retired,
                        &self.retired_reclaim_notify,
                    )
                });
                return Ok(Some(LeasedFabricRoute {
                    resolved: ResolvedFabricRoute {
                        cache_key: base_route_id,
                        route_id: cached.daemon_route_id.clone(),
                        local_listen_addr: cached.local_listen_addr,
                        route_epoch: cached.route_epoch,
                    },
                    stream_lease,
                }));
            }
            if st.degraded_until.is_some_and(|until| Instant::now() < until) {
                return Ok(None);
            }
        }

        let Some(rem) = remaining_until(deadline) else {
            return Ok(None);
        };

        // Per-route single-flight coordination: deduplicates concurrent cold dials for the SAME
        // destination without stalling unrelated destinations behind a global lock.
        let route_lock = self.route_coordination_lock(&base_route_id);
        let Ok(_route_guard) = tokio::time::timeout(rem, route_lock.lock()).await else {
            warn!(
                route_id = %base_route_id,
                target_addr,
                "timed out waiting for HarborFabric per-route lock; falling back to direct dial"
            );
            return Ok(None);
        };

        let (has_lease, stale_cached) = {
            let st = self.state.read().await;
            if st.shutting_down || st.hard_exhausted {
                return Ok(None);
            }
            if st.lease.is_some()
                && let Some(cached) = st.routes.get(&base_route_id)
                && cached.target_node_id == target_node_id
                && cached.target_addr == target_addr
                && cached.direction == direction
                && cached.scope == scope
            {
                let unhealthy = is_cached_route_marked_unhealthy(
                    cached,
                    self.config.operator_override,
                    st.carrier_routing_snapshot.as_ref(),
                    st.carrier_routing_snapshot_updated_at,
                );
                if cached.carrier_epoch == st.carrier_routing_epoch
                    && is_strict_ipv4_loopback_listener(cached.local_listen_addr)
                    && !unhealthy
                    && (self.config.operator_override || cached.checked_at.elapsed() < recheck_ttl)
                {
                    cached
                        .last_used_seq
                        .store(self.next_lru_seq(), Ordering::Relaxed);
                    let stream_lease = acquire_lease.then(|| {
                        FabricStreamLease::acquire(
                            &cached.active_streams,
                            &cached.retired,
                            &self.retired_reclaim_notify,
                        )
                    });
                    return Ok(Some(LeasedFabricRoute {
                        resolved: ResolvedFabricRoute {
                            cache_key: base_route_id,
                            route_id: cached.daemon_route_id.clone(),
                            local_listen_addr: cached.local_listen_addr,
                            route_epoch: cached.route_epoch,
                        },
                        stream_lease,
                    }));
                }
                (
                    true,
                    Some((
                        cached.daemon_route_id.clone(),
                        cached.local_listen_addr,
                        cached.route_epoch,
                        cached.effective_scope,
                        cached.egress_if.clone(),
                        cached.resolved_next_hop_ip.clone(),
                        cached.failover_active,
                        cached.carrier_epoch,
                    )),
                )
            } else {
                if st.degraded_until.is_some_and(|until| Instant::now() < until) {
                    return Ok(None);
                }
                (st.lease.is_some(), None)
            }
        };

        if !has_lease && !self.ensure_business_registered(deadline).await {
            return Ok(None);
        }
        let active_penalty = {
            let now = Instant::now();
            let st = self.state.read().await;
            if st.hard_exhausted {
                return Ok(None);
            }
            st.early_drop_penalties
                .get(&base_route_id)
                .filter(|p| now < p.until)
                .cloned()
        };

        let refinements = match self
            .resolve_leg_refinements(
                &base_route_id,
                target_node_id,
                target_addr,
                scope,
                deadline,
                active_penalty.is_some(),
            )
            .await
        {
            Ok(r) => r,
            Err(policy_err) => {
                if stale_cached.is_some() {
                    self.force_remove_and_unregister_route(
                        &base_route_id,
                        remaining_until(deadline).unwrap_or(Duration::ZERO),
                    )
                    .await;
                }
                warn!(
                    route_id = %base_route_id,
                    target_node_id,
                    target_addr,
                    error = %policy_err,
                    "HarborFabric Carrier FIB rejected direct leg under Enforce mode; refusing direct-dial bypass"
                );
                return Err(policy_err);
            }
        };

        let observed_epoch = {
            let st = self.state.read().await;
            if st.hard_exhausted {
                return Ok(None);
            }
            st.carrier_routing_epoch
        };

        let had_stale_cached = stale_cached.is_some();

        // Pre-dial health bypass: if Carrier FIB explicitly marks the chosen non-Enforce route
        // unhealthy, retire any stale route and let the caller fall back directly instead of
        // dialing a known-dead loopback listener.
        if refinements.selected_unhealthy {
            if had_stale_cached {
                self.retire_route_by_key(
                    &base_route_id,
                    remaining_until(deadline).unwrap_or(Duration::ZERO),
                )
                .await;
            }
            warn!(
                route_id = %base_route_id,
                target_node_id,
                target_addr,
                "HarborFabric Carrier FIB reports selected route unhealthy; skipping loopback listener and falling back to direct dial"
            );
            return Ok(None);
        }

        // If this route recently suffered an immediate post-connect upstream drop behind
        // `fabricd`'s loopback accept, check whether Carrier FIB switched to an alternate path
        // or epoch. If unchanged and live checks confirmed non-Enforce, bypass `fabricd`
        // during the short cooldown so failover succeeds immediately instead of looping into the
        // same broken relay.
        if let Some(penalty) = active_penalty {
            if refinements.confirmed_non_enforce {
                let candidate_sig = FailedRouteSignature {
                    effective_scope: refinements.scope,
                    egress_if: refinements.egress_if.clone(),
                    resolved_next_hop_ip: refinements.resolved_next_hop_ip.clone(),
                    carrier_epoch: observed_epoch,
                };
                let unchanged = match penalty.failed_sig {
                    Some(ref prev_sig) => *prev_sig == candidate_sig,
                    None => !refinements.from_carrier_fib,
                };
                if unchanged {
                    warn!(
                        route_id = %base_route_id,
                        target_node_id,
                        target_addr,
                        "HarborFabric route recently suffered immediate post-connect upstream EOF with confirmed non-Enforce unchanged path; bypassing to direct fallback during cooldown"
                    );
                    return Ok(None);
                }
            }
            self.state
                .write()
                .await
                .early_drop_penalties
                .remove(&base_route_id);
        }

        // If we held an expired cached route, reuse it without churning `fabricd` whenever the
        // carrier routing epoch and resolved path attributes are unchanged; otherwise retire it
        // cleanly (preserving live streams on the previous generation!) and register a fresh
        // generation with updated failover attributes.
        if let Some((
            cached_daemon_id,
            cached_listen,
            cached_route_epoch,
            cached_eff_scope,
            cached_egress_if,
            cached_next_hop,
            cached_failover,
            cached_epoch,
        )) = stale_cached
        {
            let route_changed = cached_epoch != observed_epoch
                || (refinements.from_carrier_fib
                    && (refinements.failover_active != cached_failover
                        || refinements.scope != cached_eff_scope
                        || refinements.egress_if != cached_egress_if
                        || refinements.resolved_next_hop_ip != cached_next_hop));
            if !route_changed {
                let mut st = self.state.write().await;
                if st.lease.is_some()
                    && st.carrier_routing_epoch == observed_epoch
                    && let Some(entry) = st.routes.get_mut(&base_route_id)
                    && entry.daemon_route_id == cached_daemon_id
                    && entry.local_listen_addr == cached_listen
                    && entry.route_epoch == cached_route_epoch
                {
                    entry.checked_at = Instant::now();
                    entry
                        .last_used_seq
                        .store(self.next_lru_seq(), Ordering::Relaxed);
                    let stream_lease = acquire_lease.then(|| {
                        FabricStreamLease::acquire(
                            &entry.active_streams,
                            &entry.retired,
                            &self.retired_reclaim_notify,
                        )
                    });
                    return Ok(Some(LeasedFabricRoute {
                        resolved: ResolvedFabricRoute {
                            cache_key: base_route_id,
                            route_id: cached_daemon_id,
                            local_listen_addr: cached_listen,
                            route_epoch: cached_route_epoch,
                        },
                        stream_lease,
                    }));
                }
            } else {
                info!(
                    route_id = %base_route_id,
                    daemon_route_id = %cached_daemon_id,
                    target_node_id,
                    target_addr,
                    prev_scope = ?cached_eff_scope,
                    new_scope = ?refinements.scope,
                    prev_egress_if = ?cached_egress_if,
                    new_egress_if = ?refinements.egress_if,
                    failover_active = refinements.failover_active,
                    "retiring stale cached HarborFabric route after carrier routing update/failover"
                );
                self.retire_route_by_key(
                    &base_route_id,
                    remaining_until(deadline).unwrap_or(Duration::ZERO),
                )
                .await;
            }
        }

        // Reclaim any drained retired routes before registering a new listener so total active +
        // retired daemon listeners stay tightly bounded.
        let (daemon_route_id, idle_retired) = {
            let mut st = self.state.write().await;
            let idle = self.claim_idle_retired_routes_locked(&mut st);
            let generation = st.next_route_gen.get(&base_route_id).copied().unwrap_or(0);
            let daemon_id = make_generation_route_id(&base_route_id, generation);
            (daemon_id, idle)
        };
        if !idle_retired.is_empty() {
            self.unregister_routes_with_budget(
                idle_retired,
                remaining_until(deadline).unwrap_or(Duration::ZERO),
            )
            .await;
        }

        let req = self.build_route_request(
            &daemon_route_id,
            target_node_id,
            target_addr,
            direction,
            refinements.scope,
            refinements.egress_if.clone(),
        );
        match self.send_register_route(&req, deadline).await {
            Ok(resp) => Ok(self
                .finish_route_registration(
                    base_route_id,
                    daemon_route_id,
                    resp.local_listen_addr,
                    target_node_id,
                    target_addr,
                    direction,
                    scope,
                    &refinements,
                    observed_epoch,
                    deadline,
                    acquire_lease,
                )
                .await),
            Err(RouteRpcOutcome::CarrierPolicyRejected { message }) => {
                if had_stale_cached {
                    self.force_remove_and_unregister_route(
                        &base_route_id,
                        remaining_until(deadline).unwrap_or(Duration::ZERO),
                    )
                    .await;
                }
                warn!(
                    route_id = %daemon_route_id,
                    target_node_id,
                    target_addr,
                    reason = %message,
                    "HarborFabric explicitly rejected route registration (403 carrier_policy_rejected); refusing direct-dial bypass"
                );
                Err(FabricDialError::CarrierPolicyRejected {
                    reason: message,
                    recommended_chain: refinements.recommended_chain,
                })
            }
            Err(RouteRpcOutcome::BusinessLost) => {
                warn!(
                    route_id = %daemon_route_id,
                    "HarborFabric returned business_not_found during route register; re-registering business"
                );
                if !self.reregister_business_after_loss(deadline).await {
                    return Ok(None);
                }
                let retry_epoch = {
                    let st = self.state.read().await;
                    if st.hard_exhausted {
                        return Ok(None);
                    }
                    st.carrier_routing_epoch
                };
                match self.send_register_route(&req, deadline).await {
                    Ok(resp) => Ok(self
                        .finish_route_registration(
                            base_route_id,
                            daemon_route_id,
                            resp.local_listen_addr,
                            target_node_id,
                            target_addr,
                            direction,
                            scope,
                            &refinements,
                            retry_epoch,
                            deadline,
                            acquire_lease,
                        )
                        .await),
                    Err(RouteRpcOutcome::CarrierPolicyRejected { message }) => {
                        self.force_remove_and_unregister_route(
                            &base_route_id,
                            remaining_until(deadline).unwrap_or(Duration::ZERO),
                        )
                        .await;
                        warn!(
                            route_id = %daemon_route_id,
                            target_node_id,
                            target_addr,
                            reason = %message,
                            "HarborFabric explicitly rejected route registration (403 carrier_policy_rejected) after business re-register; refusing direct-dial bypass"
                        );
                        Err(FabricDialError::CarrierPolicyRejected {
                            reason: message,
                            recommended_chain: refinements.recommended_chain,
                        })
                    }
                    Err(other) => {
                        self.handle_route_failure(&daemon_route_id, target_addr, other)
                            .await;
                        Ok(None)
                    }
                }
            }
            Err(other) => {
                self.handle_route_failure(&daemon_route_id, target_addr, other)
                    .await;
                Ok(None)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn finish_route_registration(
        &self,
        base_route_id: String,
        daemon_route_id: String,
        local_listen_addr: SocketAddr,
        target_node_id: &str,
        target_addr: &str,
        direction: LinkDirection,
        scope: NetworkScope,
        refinements: &LegRefinements,
        carrier_epoch: u64,
        deadline: Instant,
        acquire_lease: bool,
    ) -> Option<LeasedFabricRoute> {
        if !is_strict_ipv4_loopback_listener(local_listen_addr) {
            warn!(
                route_id = %daemon_route_id,
                listen = %local_listen_addr,
                target = target_addr,
                "HarborFabric returned non-127.0.0.1 local_listen_addr; refusing route and unregistering immediately"
            );
            {
                let mut st = self.state.write().await;
                self.bump_route_generation_locked(&mut st, &base_route_id);
                if !st.shutting_down {
                    st.retired_routes.push(RetiredRoute {
                        cache_key: base_route_id,
                        daemon_route_id: daemon_route_id.clone(),
                        active_streams: Arc::new(AtomicUsize::new(0)),
                        deleting: true,
                        retired_at: Instant::now(),
                    });
                }
            }
            self.unregister_routes_with_budget(
                vec![daemon_route_id],
                remaining_until(deadline).unwrap_or(Duration::ZERO),
            )
            .await;
            return None;
        }

        let route_epoch = self.next_route_epoch();
        let active_streams = Arc::new(AtomicUsize::new(0));
        let retired = Arc::new(AtomicBool::new(false));
        let (abort_cleanup, evicted, stream_lease) = {
            let mut st = self.state.write().await;
            if st.shutting_down || st.hard_exhausted {
                self.bump_route_generation_locked(&mut st, &base_route_id);
                if !st.shutting_down {
                    st.retired_routes.push(RetiredRoute {
                        cache_key: base_route_id.clone(),
                        daemon_route_id: daemon_route_id.clone(),
                        active_streams: Arc::new(AtomicUsize::new(0)),
                        deleting: true,
                        retired_at: Instant::now(),
                    });
                }
                (true, Vec::new(), None)
            } else {
                st.degraded_until = None;
                st.early_drop_penalties.remove(&base_route_id);
                let lease = acquire_lease.then(|| {
                    FabricStreamLease::acquire(
                        &active_streams,
                        &retired,
                        &self.retired_reclaim_notify,
                    )
                });
                let evicted = self.insert_route_and_evict_lru(
                    &mut st,
                    base_route_id.clone(),
                    daemon_route_id.clone(),
                    local_listen_addr,
                    route_epoch,
                    active_streams,
                    retired,
                    target_node_id.to_owned(),
                    target_addr.to_owned(),
                    direction,
                    scope,
                    refinements,
                    carrier_epoch,
                );
                (false, evicted, lease)
            }
        };

        if abort_cleanup {
            self.unregister_routes_with_budget(
                vec![daemon_route_id],
                remaining_until(deadline).unwrap_or(Duration::ZERO),
            )
            .await;
            return None;
        }

        if !evicted.is_empty() {
            debug!(
                evicted_count = evicted.len(),
                max_cached_routes = self.max_cached_routes,
                "unregistering idle/evicted HarborFabric routes from bounded cache"
            );
            self.unregister_routes_with_budget(
                evicted,
                remaining_until(deadline).unwrap_or(Duration::ZERO),
            )
            .await;
        }

        debug!(
            route_id = %daemon_route_id,
            cache_key = %base_route_id,
            listen = %local_listen_addr,
            route_epoch,
            target = target_addr,
            ?direction,
            ?scope,
            "registered HarborFabric L4 TCP route"
        );
        Some(LeasedFabricRoute {
            resolved: ResolvedFabricRoute {
                cache_key: base_route_id,
                route_id: daemon_route_id,
                local_listen_addr,
                route_epoch,
            },
            stream_lease,
        })
    }

    async fn force_remove_and_unregister_route(&self, cache_key: &str, budget: Duration) {
        let to_unregister = {
            let mut st = self.state.write().await;
            let mut ids = self.claim_idle_retired_routes_locked(&mut st);
            if let Some(removed) = st.routes.remove(cache_key) {
                removed.retired.store(true, Ordering::SeqCst);
                self.bump_route_generation_locked(&mut st, cache_key);
                let daemon_id = removed.daemon_route_id;
                let can_delete_now =
                    !st.shutting_down && st.lease.is_some() && !self.is_local_socket_missing();
                st.retired_routes.push(RetiredRoute {
                    cache_key: cache_key.to_owned(),
                    daemon_route_id: daemon_id.clone(),
                    active_streams: removed.active_streams,
                    deleting: can_delete_now,
                    retired_at: Instant::now(),
                });
                if can_delete_now {
                    ids.push(daemon_id);
                }
            }
            ids
        };
        if !to_unregister.is_empty() {
            self.unregister_routes_with_budget(to_unregister, budget)
                .await;
        }
    }

    async fn retire_route_by_key(&self, cache_key: &str, budget: Duration) {
        let to_unregister = {
            let mut st = self.state.write().await;
            if let Some(removed) = st.routes.remove(cache_key) {
                self.retire_route_into_queue_locked(&mut st, cache_key, removed);
            }
            self.claim_idle_retired_routes_locked(&mut st)
        };
        if !to_unregister.is_empty() {
            self.unregister_routes_with_budget(to_unregister, budget)
                .await;
        }
    }

    /// Reclaims all retired routes whose `active_streams` count has dropped to `0` via
    /// `DELETE /v1/routes/<daemon_route_id>`, keeping them tracked until deletion is confirmed
    /// (`200 OK` or `404` / `route_not_found` / `business_not_found`).
    async fn reclaim_drained_retired_routes(&self) {
        let to_unregister = {
            let mut st = self.state.write().await;
            self.claim_idle_retired_routes_locked(&mut st)
        };
        if !to_unregister.is_empty() {
            self.unregister_routes_with_budget(to_unregister, EVICTION_UNREGISTER_TIMEOUT)
                .await;
        }
    }

    /// Retires a cached route entry unconditionally by canonical cache key or daemon `route_id`,
    /// advancing its generation and reclaiming its daemon listener once idle.
    pub async fn invalidate_route(&self, route_id: &str) {
        let to_unregister = {
            let mut st = self.state.write().await;
            let matched_key = if st.routes.contains_key(route_id) {
                Some(route_id.to_owned())
            } else {
                st.routes
                    .iter()
                    .find(|(_, r)| r.daemon_route_id == route_id)
                    .map(|(k, _)| k.clone())
            };
            if let Some(key) = matched_key
                && let Some(removed) = st.routes.remove(&key)
            {
                self.retire_route_into_queue_locked(&mut st, &key, removed);
            }
            self.claim_idle_retired_routes_locked(&mut st)
        };
        if !to_unregister.is_empty() {
            self.unregister_routes_with_budget(to_unregister, EVICTION_UNREGISTER_TIMEOUT)
                .await;
        }
    }

    /// Retires a cached route entry if and only if it still matches the exact
    /// `(route_id, local_listen_addr, route_epoch)` of the failed connection, moving it into the
    /// retired-route lifecycle (unregistering immediately if idle, or automatically once live
    /// streams drain) and advancing the route generation so replacements never cancel live flows.
    pub async fn invalidate_route_if_matches(&self, instance: &FabricRouteInstance) -> bool {
        let (matched, to_unregister) = {
            let mut st = self.state.write().await;
            let matches = st.routes.get(&instance.cache_key).is_some_and(|cur| {
                cur.daemon_route_id == instance.route_id
                    && cur.local_listen_addr == instance.local_listen_addr
                    && cur.route_epoch == instance.route_epoch
            });
            if matches && let Some(removed) = st.routes.remove(&instance.cache_key) {
                self.retire_route_into_queue_locked(&mut st, &instance.cache_key, removed);
                (true, self.claim_idle_retired_routes_locked(&mut st))
            } else {
                (false, self.claim_idle_retired_routes_locked(&mut st))
            }
        };
        if !to_unregister.is_empty() {
            self.unregister_routes_with_budget(to_unregister, EVICTION_UNREGISTER_TIMEOUT)
                .await;
        }
        matched
    }

    /// Feeds back an immediate post-connect upstream drop (`< 2s` lifetime with zero valid
    /// upstream handshake/frames) on a `fabricd`-backed loopback socket.
    ///
    /// Scoped strictly to `instance`'s exact `(route_id, local_listen_addr, route_epoch)` so a
    /// delayed EOF from an older socket NEVER evicts or penalizes a newer healthy replacement
    /// route. Retires the evicted listener non-disruptively (preserving live streams on the old
    /// generation while advancing the generation suffix for replacements and reclaiming idle
    /// listeners cleanly), and coalesces concurrent refreshes behind a single-flight lock
    /// recording completion timestamp AFTER RPCs finish to eliminate thundering-herd serialization.
    pub async fn report_early_upstream_drop(
        &self,
        instance: &FabricRouteInstance,
    ) -> EarlyDropFeedback {
        let reported_at = Instant::now();
        if let Some(ref trunk) = instance.trunk {
            let plan_key = TrunkPlanCacheKey {
                peer_node_id: trunk.peer_node_id.clone(),
                service_tag: trunk.service_tag.clone(),
                mode: trunk.mode,
            };
            {
                let mut st = self.state.write().await;
                if st.shutting_down {
                    return EarlyDropFeedback::NormalBackoff;
                }
                if let Some(cached) = st.trunk_plans.get(&plan_key)
                    && cached.route_generation <= trunk.route_generation
                {
                    st.trunk_plans.remove(&plan_key);
                }
            }
            let _ = self.delete_trunk_flow(&trunk.flow_id).await;
            if self.is_local_socket_missing() {
                self.mark_local_socket_unavailable().await;
                return EarlyDropFeedback::FastRetryRecommended;
            }
            let _refresh_guard = self.early_drop_refresh_lock.lock().await;
            {
                let st = self.state.read().await;
                if st.shutting_down {
                    return EarlyDropFeedback::NormalBackoff;
                }
                let now = Instant::now();
                if st.last_early_drop_refresh_completed_at.is_some_and(|done_at| {
                    done_at >= reported_at
                        || now.saturating_duration_since(done_at) < EARLY_DROP_REFRESH_DEBOUNCE
                }) {
                    return EarlyDropFeedback::FastRetryRecommended;
                }
            }
            let budget = self.rpc_timeout.min(DEFAULT_CARRIER_RESOLVE_TIMEOUT);
            let _ = tokio::join!(
                self.refresh_carrier_routing_state_with_timeout(budget, true),
                self.refresh_quota_status_with_timeout(budget),
            );
            self.state
                .write()
                .await
                .last_early_drop_refresh_completed_at = Some(Instant::now());
            return EarlyDropFeedback::FastRetryRecommended;
        }
        let to_unregister = {
            let mut st = self.state.write().await;
            if st.shutting_down {
                return EarlyDropFeedback::NormalBackoff;
            }
            if let Some(cur) = st.routes.get(&instance.cache_key)
                && (cur.daemon_route_id != instance.route_id
                    || cur.local_listen_addr != instance.local_listen_addr
                    || cur.route_epoch != instance.route_epoch)
            {
                debug!(
                    route_id = %instance.route_id,
                    stale_addr = %instance.local_listen_addr,
                    stale_epoch = instance.route_epoch,
                    active_route_id = %cur.daemon_route_id,
                    active_addr = %cur.local_listen_addr,
                    active_epoch = cur.route_epoch,
                    "ignoring stale HarborFabric early upstream drop; newer route already active"
                );
                return EarlyDropFeedback::FastRetryRecommended;
            }
            let evicted = st.routes.remove(&instance.cache_key);
            let existing_penalty = st
                .early_drop_penalties
                .get(&instance.cache_key)
                .filter(|p| reported_at < p.until)
                .cloned();
            if let Some(ref existing) = existing_penalty
                && existing.route_epoch > instance.route_epoch
            {
                return EarlyDropFeedback::FastRetryRecommended;
            }
            let failed_sig = evicted
                .as_ref()
                .map(|r| FailedRouteSignature {
                    effective_scope: r.effective_scope,
                    egress_if: r.egress_if.clone(),
                    resolved_next_hop_ip: r.resolved_next_hop_ip.clone(),
                    carrier_epoch: r.carrier_epoch,
                })
                .or_else(|| existing_penalty.and_then(|p| p.failed_sig));
            if let Some(route) = evicted {
                self.retire_route_into_queue_locked(&mut st, &instance.cache_key, route);
            }
            let to_unregister = self.claim_idle_retired_routes_locked(&mut st);
            st.early_drop_penalties.retain(|_, p| reported_at < p.until);
            let cap = self.max_cached_routes.saturating_mul(2).max(16);
            if st.early_drop_penalties.len() >= cap
                && !st.early_drop_penalties.contains_key(&instance.cache_key)
                && let Some(oldest) = st
                    .early_drop_penalties
                    .iter()
                    .min_by_key(|(_, p)| p.recorded_at)
                    .map(|(k, _)| k.clone())
            {
                st.early_drop_penalties.remove(&oldest);
            }
            st.early_drop_penalties.insert(
                instance.cache_key.clone(),
                RouteEarlyDropPenalty {
                    recorded_at: reported_at,
                    until: reported_at + self.degraded_backoff,
                    route_epoch: instance.route_epoch,
                    failed_sig,
                },
            );
            to_unregister
        };

        if self.is_local_socket_missing() {
            warn!(
                route_id = %instance.route_id,
                socket = %self.config.socket,
                "HarborFabric early upstream drop detected while Unix socket is missing; marking degraded for immediate direct fallback"
            );
            self.mark_local_socket_unavailable().await;
            return EarlyDropFeedback::FastRetryRecommended;
        }

        // Always reclaim idle retired daemon listeners BEFORE any refresh debounce short-circuit
        // so listeners are never leaked even if traffic falls back directly and never revisits
        // this destination.
        if !to_unregister.is_empty() {
            self.unregister_routes_with_budget(
                to_unregister,
                self.rpc_timeout.min(EVICTION_UNREGISTER_TIMEOUT),
            )
            .await;
        }

        // Coalesced single-flight refresh: record completion time AFTER the RPCs finish so 100
        // concurrent early drops trigger ONE refresh instead of serializing 100 redundant RPCs.
        let _refresh_guard = self.early_drop_refresh_lock.lock().await;
        {
            let st = self.state.read().await;
            if st.shutting_down {
                return EarlyDropFeedback::NormalBackoff;
            }
            let now = Instant::now();
            if st.last_early_drop_refresh_completed_at.is_some_and(|done_at| {
                done_at >= reported_at
                    || now.saturating_duration_since(done_at) < EARLY_DROP_REFRESH_DEBOUNCE
            }) {
                return EarlyDropFeedback::FastRetryRecommended;
            }
        }

        let budget = self.rpc_timeout.min(DEFAULT_CARRIER_RESOLVE_TIMEOUT);
        let (health_changed, quota_exhausted) = tokio::join!(
            self.refresh_carrier_routing_state_with_timeout(budget, true),
            self.refresh_quota_status_with_timeout(budget),
        );
        {
            let mut st = self.state.write().await;
            st.last_early_drop_refresh_completed_at = Some(Instant::now());
        }
        warn!(
            route_id = %instance.route_id,
            local_addr = %instance.local_listen_addr,
            route_epoch = instance.route_epoch,
            ?health_changed,
            ?quota_exhausted,
            "HarborFabric immediate post-connect upstream drop reported; retired cached route and refreshed Carrier FIB/quota health"
        );

        EarlyDropFeedback::FastRetryRecommended
    }

    /// Gracefully stops the background heartbeat/reaper task and unregisters ALL active and
    /// retired Berth routes from `fabricd` in parallel under a single 2-second global deadline.
    pub async fn shutdown(&self) {
        {
            let mut st = self.state.write().await;
            st.shutting_down = true;
        }
        let _ = self.shutdown_tx.send(true);
        self.retired_reclaim_notify.notify_waiters();

        if let Some(handle) = self.heartbeat_task.lock().await.take()
            && tokio::time::timeout(Duration::from_secs(2), handle)
                .await
                .is_err()
        {
            warn!("HarborFabric heartbeat task did not stop within timeout");
        }

        // Synchronize with any overlapping trunk-flow reclamation pass before snapshotting
        // `pending ∪ in_flight`, so shutdown NEVER misses an in-flight cancellation batch.
        let _reclaim_guard = tokio::time::timeout(
            Duration::from_millis(500),
            self.trunk_cancel_reclaim_lock.lock(),
        )
        .await
        .ok();

        let (route_ids, trunk_flow_ids) = {
            let mut st = self.state.write().await;
            let mut seen = HashSet::new();
            let mut ids = Vec::new();
            for (_, r) in st.routes.drain() {
                if seen.insert(r.daemon_route_id.clone()) {
                    ids.push(r.daemon_route_id);
                }
            }
            for r in st.retired_routes.drain(..) {
                if seen.insert(r.daemon_route_id.clone()) {
                    ids.push(r.daemon_route_id);
                }
            }
            st.next_route_gen.clear();
            st.trunk_plans.clear();
            st.trunk_services.clear();
            let _ = st.lease.take();

            let mut flow_seen = HashSet::new();
            let mut flow_ids = Vec::new();
            {
                let mut active = self
                    .active_trunk_flows
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                for fid in active.drain() {
                    if flow_seen.insert(fid.clone()) {
                        flow_ids.push(fid);
                    }
                }
            }
            {
                let mut pending = self
                    .pending_trunk_flow_cancels
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                for fid in pending.drain_all_including_in_flight() {
                    if flow_seen.insert(fid.clone()) {
                        flow_ids.push(fid);
                    }
                }
            }
            (ids, flow_ids)
        };

        if (route_ids.is_empty() && trunk_flow_ids.is_empty()) || self.is_local_socket_missing() {
            return;
        }

        let sem = Arc::new(Semaphore::new(SHUTDOWN_UNREGISTER_CONCURRENCY));
        let route_futs = route_ids.into_iter().map(|route_id| {
            let sem = Arc::clone(&sem);
            let client = self.client.clone();
            let business_id = self.business_req.business_id.clone();
            let per_rpc = self.rpc_timeout.min(SHUTDOWN_UNREGISTER_DEADLINE);
            async move {
                let Ok(_permit) = sem.acquire_owned().await else {
                    return;
                };
                let _ = unregister_route_once(&client, &business_id, &route_id, per_rpc, "shutdown")
                    .await;
            }
        });
        let flow_futs = trunk_flow_ids.into_iter().map(|flow_id| {
            let sem = Arc::clone(&sem);
            let client = self.client.clone();
            let per_rpc = self.rpc_timeout.min(SHUTDOWN_UNREGISTER_DEADLINE);
            async move {
                let Ok(_permit) = sem.acquire_owned().await else {
                    return;
                };
                let _ = cancel_trunk_flow_once(&client, &flow_id, per_rpc, "shutdown").await;
            }
        });
        if tokio::time::timeout(
            SHUTDOWN_UNREGISTER_DEADLINE,
            async {
                tokio::join!(join_all(route_futs), join_all(flow_futs));
            },
        )
        .await
        .is_err()
        {
            warn!("HarborFabric shutdown route/trunk unregistration reached 2s global deadline");
        }
    }

    fn next_lru_seq(&self) -> u64 {
        self.lru_clock.fetch_add(1, Ordering::Relaxed) + 1
    }

    fn next_route_epoch(&self) -> u64 {
        self.route_epoch_clock.fetch_add(1, Ordering::Relaxed) + 1
    }

    fn next_replacement_gen(&self) -> u64 {
        self.replacement_gen_clock.fetch_add(1, Ordering::Relaxed) + 1
    }

    fn bump_route_generation_locked(&self, st: &mut BridgeState, cache_key: &str) {
        let next_gen = self.next_replacement_gen();
        st.next_route_gen.insert(cache_key.to_owned(), next_gen);
        let max_gens = self.max_cached_routes.saturating_mul(4).max(64);
        if st.next_route_gen.len() > max_gens {
            let routes = &st.routes;
            let retired = &st.retired_routes;
            let penalties = &st.early_drop_penalties;
            st.next_route_gen.retain(|k, _| {
                k == cache_key
                    || routes.contains_key(k)
                    || penalties.contains_key(k)
                    || retired.iter().any(|r| r.cache_key == *k)
            });
        }
    }

    /// Retires `route` into `st.retired_routes` and ALWAYS advances `next_route_gen` (even when
    /// `active_streams == 0`) so any concurrent or subsequent redial registers a distinct
    /// `-g<N+1>` daemon ID and a delayed `DELETE` on `-g<N>` can never cancel the replacement.
    ///
    /// Never force-evicts draining routes with `active_streams > 0`: they self-reclaim
    /// automatically when their last [`FabricStreamLease`] drops, and `shutdown()` cleans up all
    /// remaining routes.
    fn retire_route_into_queue_locked(
        &self,
        st: &mut BridgeState,
        cache_key: &str,
        route: CachedRoute,
    ) {
        route.retired.store(true, Ordering::SeqCst);
        self.bump_route_generation_locked(st, cache_key);
        st.retired_routes.push(RetiredRoute {
            cache_key: cache_key.to_owned(),
            daemon_route_id: route.daemon_route_id,
            active_streams: route.active_streams,
            deleting: false,
            retired_at: Instant::now(),
        });
    }

    /// Claims all idle (`active_streams == 0 && !deleting`) retired routes for `DELETE`
    /// reclamation WITHOUT removing them from `st.retired_routes` until `DELETE` succeeds or
    /// confirms `404` (`route_not_found` / `business_not_found`).
    ///
    /// Returns empty without modifying `st.retired_routes` when shutting down, disconnected
    /// (`lease.is_none()`), or when the local Unix socket is absent so no retired route is ever
    /// silently discarded.
    fn claim_idle_retired_routes_locked(&self, st: &mut BridgeState) -> Vec<String> {
        if st.shutting_down || st.lease.is_none() || self.is_local_socket_missing() {
            return Vec::new();
        }
        let mut batch = Vec::new();
        for retired in &mut st.retired_routes {
            if !retired.deleting && retired.active_streams.load(Ordering::SeqCst) == 0 {
                retired.deleting = true;
                batch.push(retired.daemon_route_id.clone());
            }
        }
        batch
    }

    /// Degrades control-plane state after a transient heartbeat/transport error WITHOUT clearing
    /// monotonic `next_route_gen` counters or abandoning live/draining `retired_routes`. Moves
    /// all cached routes into `retired_routes` so re-registering before daemon lease expiry never
    /// collides with an existing draining stream's ID and never orphans listeners on reconnect.
    fn degrade_after_transient_error_locked(&self, st: &mut BridgeState) {
        st.lease = None;
        st.routing_resolve_404_until = None;
        st.routing_health_404_until = None;
        st.trunk_404_until = None;
        st.trunk_plans.clear();
        st.carrier_routing_snapshot = None;
        st.carrier_routing_snapshot_updated_at = None;
        st.early_drop_penalties.clear();
        let drained: Vec<(String, CachedRoute)> = st.routes.drain().collect();
        for (cache_key, route) in drained {
            self.retire_route_into_queue_locked(st, &cache_key, route);
        }
        for retired in &mut st.retired_routes {
            retired.deleting = false;
        }
        for svc in st.trunk_services.values_mut() {
            svc.next_retry_at = None;
            svc.retry_failures = 0;
        }
        st.degraded_until = Some(Instant::now() + self.degraded_backoff);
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
        base_route_id: String,
        daemon_route_id: String,
        local_listen_addr: SocketAddr,
        route_epoch: u64,
        active_streams: Arc<AtomicUsize>,
        retired: Arc<AtomicBool>,
        target_node_id: String,
        target_addr: String,
        direction: LinkDirection,
        scope: NetworkScope,
        refinements: &LegRefinements,
        carrier_epoch: u64,
    ) -> Vec<String> {
        let seq = self.next_lru_seq();
        let replaced = st.routes.insert(
            base_route_id.clone(),
            CachedRoute {
                daemon_route_id: daemon_route_id.clone(),
                local_listen_addr,
                route_epoch,
                active_streams,
                retired,
                target_node_id,
                target_addr,
                direction,
                scope,
                effective_scope: refinements.scope,
                egress_if: refinements.egress_if.clone(),
                resolved_next_hop_node_id: refinements.resolved_next_hop_node_id.clone(),
                resolved_next_hop_ip: refinements.resolved_next_hop_ip.clone(),
                failover_active: refinements.failover_active,
                carrier_epoch,
                checked_at: Instant::now(),
                last_used_seq: AtomicU64::new(seq),
            },
        );
        if let Some(old) = replaced
            && old.daemon_route_id != daemon_route_id
        {
            self.retire_route_into_queue_locked(st, &base_route_id, old);
        }
        while st.routes.len() > self.max_cached_routes {
            // Prefer evicting idle routes (`active_streams == 0`) first to avoid disrupting active
            // streams; fall back to global LRU if every cached route currently has live streams.
            let idle_victim = st
                .routes
                .iter()
                .filter(|(k, v)| {
                    k.as_str() != base_route_id.as_str()
                        && v.active_streams.load(Ordering::SeqCst) == 0
                })
                .min_by_key(|(_, v)| v.last_used_seq.load(Ordering::Relaxed))
                .map(|(k, _)| k.clone());
            let victim = idle_victim.or_else(|| {
                st.routes
                    .iter()
                    .filter(|(k, _)| k.as_str() != base_route_id.as_str())
                    .min_by_key(|(_, v)| v.last_used_seq.load(Ordering::Relaxed))
                    .map(|(k, _)| k.clone())
            });
            let Some(victim_key) = victim else {
                break;
            };
            if let Some(victim_route) = st.routes.remove(&victim_key) {
                self.retire_route_into_queue_locked(st, &victim_key, victim_route);
            }
        }
        self.claim_idle_retired_routes_locked(st)
    }

    async fn unregister_routes_with_budget(&self, route_ids: Vec<String>, remaining: Duration) {
        if route_ids.is_empty() {
            return;
        }
        let client = self.client.clone();
        let business_id = self.business_req.business_id.clone();
        let per_rpc = self.rpc_timeout.min(EVICTION_UNREGISTER_TIMEOUT);
        let state = Arc::clone(&self.state);

        // If caller still has meaningful remaining deadline budget, complete eviction cleanup
        // synchronously (local UDS/loopback DELETE completes in <1ms) bounded by
        // EVICTION_UNREGISTER_TIMEOUT; otherwise offload bounded cleanup so we never exceed the
        // caller's dial deadline. In BOTH paths, only IDs whose DELETE succeeds (or returns 404 /
        // route_not_found / business_not_found) are removed from `st.retired_routes`; any
        // transient-error / timed-out / budget-skipped IDs have `deleting` reset to `false` so
        // subsequent ticks or `shutdown()` retry them cleanly.
        if remaining >= Duration::from_millis(25) {
            let budget = remaining.min(EVICTION_UNREGISTER_TIMEOUT);
            run_reclaim_batch(state, client, business_id, route_ids, per_rpc, budget).await;
        } else {
            tokio::spawn(run_reclaim_batch(
                state,
                client,
                business_id,
                route_ids,
                per_rpc,
                EVICTION_UNREGISTER_TIMEOUT,
            ));
        }
    }

    fn build_route_request(
        &self,
        route_id: &str,
        target_node_id: &str,
        target_addr: &str,
        direction: LinkDirection,
        scope: NetworkScope,
        egress_if: Option<String>,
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
        req.egress_if = egress_if;
        // Security invariant: `berth-edge` outbound `fabricd` routes ALWAYS bind strictly to
        // `127.0.0.1:0` (ephemeral loopback) so zero public ports are ever opened via `fabricd`.
        req.bind_local = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        req.operator_override = self.config.operator_override;
        req.routing_mode = if self.config.operator_override {
            RouteRoutingMode::ManualOverride
        } else {
            RouteRoutingMode::AutoCarrier
        };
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
            st.retired_routes.clear();
            st.next_route_gen.clear();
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
                    st.auth_rejected_reason = None;
                }
                self.auth_rejected.store(false, Ordering::Release);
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
                if let Some(health_rem) = remaining_until(deadline) {
                    let _ = self
                        .refresh_carrier_routing_state_with_timeout(
                            self.rpc_timeout
                                .min(DEFAULT_CARRIER_RESOLVE_TIMEOUT)
                                .min(health_rem),
                            false,
                        )
                        .await;
                }
                // Reclaim any idle routes that were retired during a prior transient outage.
                self.reclaim_drained_retired_routes().await;
                true
            }
            Ok(Err(e)) => {
                let auth_denied = is_business_register_auth_rejected(&e);
                warn!(
                    business_id = %self.business_req.business_id,
                    endpoint = ?self.client.endpoint(),
                    auth_denied,
                    error = %e,
                    "HarborFabric business registration failed"
                );
                let mut st = self.state.write().await;
                if auth_denied {
                    st.auth_rejected_reason = Some(e.to_string());
                    self.auth_rejected.store(true, Ordering::Release);
                }
                self.degrade_after_transient_error_locked(&mut st);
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
                self.degrade_after_transient_error_locked(&mut st);
                false
            }
        }
    }

    async fn send_register_route(
        &self,
        req: &RegisterRouteRequest,
        deadline: Instant,
    ) -> Result<RegisterRouteResponse, RouteRpcOutcome> {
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
                } else if is_carrier_policy_rejected(status, &code) {
                    Err(RouteRpcOutcome::CarrierPolicyRejected { message })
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
                } else if status == 401
                    || (status == 403 && !is_carrier_policy_rejected(status, &code))
                    || matches!(
                        code.as_str(),
                        "invalid_auth_token"
                            | "unauthorized"
                            | "forbidden"
                            | "authorization_revoked"
                    )
                {
                    let mut st = self.state.write().await;
                    st.auth_rejected_reason = Some(format!("HTTP {status} ({code}): {message}"));
                    self.auth_rejected.store(true, Ordering::Release);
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
            RouteRpcOutcome::CarrierPolicyRejected { message } => {
                warn!(
                    route_id,
                    target_addr,
                    reason = %message,
                    "HarborFabric rejected route registration due to carrier policy"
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
                st.routing_resolve_404_until = None;
                st.routing_health_404_until = None;
                st.carrier_routing_snapshot = None;
                st.carrier_routing_snapshot_updated_at = None;
                st.early_drop_penalties.clear();
                st.routes.clear();
                st.retired_routes.clear();
                st.next_route_gen.clear();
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
                self.degrade_after_transient_error_locked(&mut st);
            }
        }
    }

    /// Re-registers the business and best-effort restores previously active routes and desired
    /// trunk services with bounded concurrency after a `fabricd` restart (`business_not_found` /
    /// `invalid_lease`).
    async fn recover_after_daemon_restart(&self) {
        let previous_routes: Vec<RouteSnapshot> = {
            let _guard = self.business_lock.lock().await;
            let snapshot = {
                let mut st = self.state.write().await;
                if st.shutting_down {
                    return;
                }
                st.lease = None;
                st.routing_resolve_404_until = None;
                st.routing_health_404_until = None;
                st.trunk_404_until = None;
                st.trunk_plans.clear();
                st.carrier_routing_snapshot = None;
                st.carrier_routing_snapshot_updated_at = None;
                st.early_drop_penalties.clear();
                st.retired_routes.clear();
                st.next_route_gen.clear();
                // Preserve desired trunk service specs across restart; mark them pending so they
                // re-register immediately on recovery (or on subsequent heartbeat ticks if still down).
                for svc in st.trunk_services.values_mut() {
                    svc.active = None;
                    svc.next_retry_at = None;
                    svc.retry_failures = 0;
                }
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

        self.reconcile_and_renew_trunk_services().await;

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
                let observed_epoch = {
                    let st = self.state.read().await;
                    if st.shutting_down {
                        return;
                    }
                    st.carrier_routing_epoch
                };
                let refinements = match self
                    .resolve_leg_refinements(
                        &prev.route_id,
                        &prev.target_node_id,
                        &prev.target_addr,
                        prev.scope,
                        restore_deadline,
                        false,
                    )
                    .await
                {
                    Ok(r) => r,
                    Err(policy_err) => {
                        warn!(
                            route_id = %prev.route_id,
                            target_addr = %prev.target_addr,
                            error = %policy_err,
                            "skipping HarborFabric route restore after daemon restart due to carrier policy rejection"
                        );
                        return;
                    }
                };
                let req = self.build_route_request(
                    &prev.route_id,
                    &prev.target_node_id,
                    &prev.target_addr,
                    prev.direction,
                    refinements.scope,
                    refinements.egress_if.clone(),
                );
                match self.send_register_route(&req, restore_deadline).await {
                    Ok(resp) => {
                        let _ = self
                            .finish_route_registration(
                                prev.route_id.clone(),
                                prev.route_id.clone(),
                                resp.local_listen_addr,
                                &prev.target_node_id,
                                &prev.target_addr,
                                prev.direction,
                                prev.scope,
                                &refinements,
                                observed_epoch,
                                restore_deadline,
                                false,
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
            let registered = {
                let _guard = self.business_lock.lock().await;
                self.register_business_under_lock(Instant::now() + self.rpc_timeout)
                    .await
            };
            if registered {
                {
                    let mut st = self.state.write().await;
                    for svc in st.trunk_services.values_mut() {
                        svc.next_retry_at = None;
                    }
                }
                self.reconcile_and_renew_trunk_services().await;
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
                    st.auth_rejected_reason = None;
                }
                self.auth_rejected.store(false, Ordering::Release);
                let _ = self.refresh_quota_status().await;
                let _ = self.refresh_carrier_routing_state().await;
                self.reconcile_and_renew_trunk_services().await;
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
                let auth_denied = is_business_heartbeat_auth_rejected(&e);
                warn!(
                    business_id = %self.business_req.business_id,
                    auth_denied,
                    error = %e,
                    "HarborFabric heartbeat failed"
                );
                let mut st = self.state.write().await;
                if auth_denied {
                    st.auth_rejected_reason = Some(e.to_string());
                    self.auth_rejected.store(true, Ordering::Release);
                }
                self.degrade_after_transient_error_locked(&mut st);
                self.degraded_backoff
            }
            Err(_) => {
                warn!(
                    business_id = %self.business_req.business_id,
                    "HarborFabric heartbeat timed out; degrading to direct dialer until reconnection"
                );
                let mut st = self.state.write().await;
                self.degrade_after_transient_error_locked(&mut st);
                self.degraded_backoff
            }
        }
    }
}

enum RouteRpcOutcome {
    BusinessLost,
    DeadlineExceeded,
    CarrierPolicyRejected {
        message: String,
    },
    ApiRejected {
        status: u16,
        code: String,
        message: String,
    },
    Transport(String),
}

fn is_carrier_policy_rejected(status: u16, code: &str) -> bool {
    status == 403
        && matches!(
            code,
            "carrier_policy_rejected" | "carrier_policy_forbidden"
        )
}

fn is_business_register_auth_rejected(err: &FabricClientError) -> bool {
    matches!(
        err,
        FabricClientError::Api { status, code, .. }
            if *status == 401
                || *status == 403
                || matches!(
                    code.as_str(),
                    "invalid_auth_token" | "unauthorized" | "forbidden" | "authorization_revoked"
                )
    )
}

fn is_business_heartbeat_auth_rejected(err: &FabricClientError) -> bool {
    matches!(
        err,
        FabricClientError::Api { status, code, .. }
            if (*status == 401 || *status == 403)
                && code != "invalid_lease"
                && code != "business_not_found"
    )
}

fn backup_requires_different_next_hop(selected: &FibPath, dst_ip: Option<&str>) -> bool {
    if selected.full_chain.len() > 2 {
        return true;
    }
    let next_hop_ip = selected.next_hop_ip.trim();
    if next_hop_ip.is_empty() {
        return false;
    }
    let Some(dst) = dst_ip else {
        return false;
    };
    match (next_hop_ip.parse::<IpAddr>(), dst.parse::<IpAddr>()) {
        (Ok(a), Ok(b)) => a != b,
        _ => next_hop_ip != dst,
    }
}

fn remaining_until(deadline: Instant) -> Option<Duration> {
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() { None } else { Some(rem) }
}

fn extract_ip_from_addr(addr: &str) -> Option<String> {
    let trimmed = addr.trim();
    if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        return Some(sa.ip().to_string());
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    None
}

async fn run_reclaim_batch(
    state: Arc<RwLock<BridgeState>>,
    client: FabricClient,
    business_id: String,
    batch_ids: Vec<String>,
    per_rpc: Duration,
    budget: Duration,
) {
    let completed = Arc::new(std::sync::Mutex::new(HashSet::<String>::new()));
    let sem = Arc::new(Semaphore::new(EVICTION_UNREGISTER_CONCURRENCY));
    let futs = batch_ids.iter().cloned().map(|route_id| {
        let sem = Arc::clone(&sem);
        let client = client.clone();
        let business_id = business_id.clone();
        let completed = Arc::clone(&completed);
        async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                return;
            };
            if unregister_route_once(&client, &business_id, &route_id, per_rpc, "eviction").await {
                completed
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(route_id);
            }
        }
    });
    let _ = tokio::time::timeout(budget, join_all(futs)).await;

    let done = completed
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let attempted: HashSet<&str> = batch_ids.iter().map(String::as_str).collect();
    let mut st = state.write().await;
    st.retired_routes
        .retain(|r| !done.contains(r.daemon_route_id.as_str()));
    for retired in &mut st.retired_routes {
        if attempted.contains(retired.daemon_route_id.as_str()) {
            retired.deleting = false;
        }
    }
}

/// Issues `DELETE /v1/routes/<route_id>` and returns `true` ONLY when `fabricd` confirms removal
/// (`200 OK`) or absence (`404` / `route_not_found` / `business_not_found`). Returns `false` on
/// transient errors or timeouts so callers keep tracking and retry later.
async fn unregister_route_once(
    client: &FabricClient,
    business_id: &str,
    route_id: &str,
    timeout: Duration,
    reason: &'static str,
) -> bool {
    let req = UnregisterRouteRequest {
        business_id: business_id.to_owned(),
        route_id: route_id.to_owned(),
    };
    match tokio::time::timeout(timeout, client.unregister_route_for(&req)).await {
        Ok(Ok(_)) => {
            debug!(route_id, reason, "unregistered HarborFabric route");
            true
        }
        Ok(Err(FabricClientError::Api { status, code, .. }))
            if status == 404 || code == "route_not_found" || code == "business_not_found" =>
        {
            debug!(
                route_id,
                status,
                code,
                reason,
                "HarborFabric route already absent during unregister"
            );
            true
        }
        Ok(Err(e)) => {
            warn!(
                route_id,
                reason,
                error = %e,
                "failed to unregister HarborFabric route"
            );
            false
        }
        Err(_) => {
            warn!(route_id, reason, "timed out unregistering HarborFabric route");
            false
        }
    }
}

fn heartbeat_interval_for_ttl(ttl_secs: u64) -> Duration {
    let base = Duration::from_secs(ttl_secs.max(1)) / 3;
    base.max(MIN_HEARTBEAT_INTERVAL)
}

async fn run_heartbeat_loop(
    weak: Weak<FabricBridge>,
    mut shutdown_rx: watch::Receiver<bool>,
    reclaim_notify: Arc<Notify>,
) {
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
    let mut next_cancel_retry: Option<Instant> = None;

    loop {
        if *shutdown_rx.borrow() {
            return;
        }
        let Some(bridge) = weak.upgrade() else {
            return;
        };
        let now = Instant::now();
        // Always prioritize due heartbeat / status ticks before any reclamation pass so
        // continuous flow-drop pressure can NEVER starve business or trunk service lease renewal.
        if now >= next_hb {
            hb_wait = bridge.heartbeat_tick().await;
            let after = Instant::now();
            next_hb = after + hb_wait;
            next_status = after + hb_wait.min(DEFAULT_STATUS_POLL_INTERVAL);
            bridge.reclaim_drained_retired_routes().await;
            let (remaining, failed) = bridge.reclaim_pending_trunk_flow_cancels_once().await;
            if remaining > 0 {
                if failed > 0 {
                    next_cancel_retry = Some(Instant::now() + TRUNK_CANCEL_ERROR_BACKOFF);
                } else {
                    next_cancel_retry = None;
                    reclaim_notify.notify_one();
                }
            } else {
                next_cancel_retry = None;
            }
            continue;
        }
        if now >= next_status {
            if bridge.is_registered().await {
                let _ = bridge.refresh_quota_status().await;
                let _ = bridge.refresh_carrier_routing_state().await;
                bridge.reconcile_and_renew_trunk_services().await;
            }
            next_status = Instant::now() + hb_wait.min(DEFAULT_STATUS_POLL_INTERVAL);
            continue;
        }
        if let Some(retry_at) = next_cancel_retry
            && now >= retry_at
        {
            next_cancel_retry = None;
            bridge.reclaim_drained_retired_routes().await;
            let (remaining, failed) = bridge.reclaim_pending_trunk_flow_cancels_once().await;
            if remaining > 0 {
                if failed > 0 {
                    next_cancel_retry = Some(Instant::now() + TRUNK_CANCEL_ERROR_BACKOFF);
                } else {
                    reclaim_notify.notify_one();
                }
            }
            continue;
        }

        let mut next_wake = next_hb.min(next_status);
        if let Some(retry_at) = next_cancel_retry {
            next_wake = next_wake.min(retry_at);
        }
        let sleep_dur = next_wake.saturating_duration_since(now);
        drop(bridge);

        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    return;
                }
            }
            _ = tokio::time::sleep(sleep_dur) => {
                // Top of loop services due next_hb / next_status / next_cancel_retry immediately.
            }
            _ = reclaim_notify.notified() => {
                if *shutdown_rx.borrow() {
                    return;
                }
                let Some(bridge) = weak.upgrade() else {
                    return;
                };
                bridge.reclaim_drained_retired_routes().await;
                let (remaining, failed) = bridge.reclaim_pending_trunk_flow_cancels_once().await;
                if remaining > 0 {
                    if failed > 0 {
                        next_cancel_retry = Some(Instant::now() + TRUNK_CANCEL_ERROR_BACKOFF);
                    } else {
                        next_cancel_retry = None;
                        reclaim_notify.notify_one();
                    }
                } else {
                    next_cancel_retry = None;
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

/// Produces a deterministic, immutable, destination-specific `fabric-proto`-valid `route_id`
/// incorporating the role prefix, logical `target_node_id`, concrete `target_addr` (`ip:port`),
/// link direction, network scope, AND explicit [`FabricTransportIntent`] (protection mode, peer,
/// and service tag) so cache identity never aliases across distinct protection boundaries (§5.2).
pub fn make_intent_route_id(
    role: &str,
    target_node_id: &str,
    target_addr: &str,
    direction: LinkDirection,
    scope: NetworkScope,
    intent: &FabricTransportIntent,
) -> String {
    if !intent.is_trunk() {
        return make_destination_route_id(role, target_node_id, target_addr, direction, scope);
    }
    let mut hasher = Sha256::new();
    hasher.update(target_node_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(target_addr.as_bytes());
    hasher.update(b"\0");
    hasher.update(direction_tag(direction).as_bytes());
    hasher.update(b"\0");
    hasher.update(scope_tag(scope).as_bytes());
    hasher.update(b"\0");
    hasher.update(intent.cache_tag().as_bytes());
    let digest = hex::encode(hasher.finalize());
    let fp = digest.get(..16).unwrap_or(&digest);
    let clean_role = sanitize_component(role);
    let clean_node = sanitize_component(target_node_id);
    let head = match (clean_role.is_empty(), clean_node.is_empty()) {
        (true, true) => String::new(),
        (true, false) => clean_node,
        (false, true) => clean_role,
        (false, false) => format!("{clean_role}-{clean_node}"),
    };
    join_route_id_with_suffix(&head, fp)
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

/// Derives a `fabric-proto`-valid generation-suffixed `route_id` (`<base>-g<gen>`) for
/// non-disruptive replacement routes so `fabricd` opens a new listener without cancelling active
/// streams still draining on earlier generations.
fn make_generation_route_id(base_route_id: &str, generation: u64) -> String {
    if generation == 0 {
        return base_route_id.to_owned();
    }
    let suffix = format!("g{generation}");
    let direct = format!("{base_route_id}-{suffix}");
    if direct.len() <= MAX_ROUTE_ID_LEN && is_valid_route_id(&direct) {
        return direct;
    }
    let mut hasher = Sha256::new();
    hasher.update(base_route_id.as_bytes());
    let digest = hex::encode(hasher.finalize());
    let fp = digest.get(..16).unwrap_or(&digest);
    let combined_suffix = format!("{fp}-{suffix}");
    join_route_id_with_suffix(base_route_id, &combined_suffix)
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

fn is_strict_ipv4_loopback_listener(addr: SocketAddr) -> bool {
    addr.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST) && addr.port() != 0
}

/// Validates that `addr` is strictly a loopback TCP address (`127.0.0.0/8` or `::1`, non-zero port).
pub fn is_strict_loopback_socket_addr(addr: SocketAddr) -> bool {
    if addr.port() == 0 {
        return false;
    }
    match addr.ip() {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                v4.is_loopback()
            } else {
                v6.is_loopback()
            }
        }
    }
}

/// Constant-time 32-byte equality comparison (100% safe Rust).
pub(crate) fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Pure safe Rust RFC 2104 HMAC-SHA256 over `sha2::Sha256`.
fn hmac_sha256(key: &[u8], chunks: &[&[u8]]) -> [u8; 32] {
    const BLOCK_LEN: usize = 64;
    let mut key_block = [0u8; BLOCK_LEN];
    if key.len() > BLOCK_LEN {
        let hashed: [u8; 32] = Sha256::digest(key).into();
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK_LEN];
    let mut opad = [0x5cu8; BLOCK_LEN];
    for i in 0..BLOCK_LEN {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    for chunk in chunks {
        inner.update(chunk);
    }
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

/// Derives `LOOPBACK_KEY = SHA256("HFT1-LOOPBACK-KEY-V1\0" || ticket)` matching
/// `HarborFabric/crates/fabric-trunk/src/service.rs`.
pub(crate) fn derive_loopback_hmac_key(attach_ticket: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(LOOPBACK_KEY_DOMAIN);
    h.update(attach_ticket.as_bytes());
    h.finalize().into()
}

/// Computes loopback challenge HMAC-SHA256 matching `fabric-trunk/src/service.rs`.
pub(crate) fn compute_loopback_challenge_mac(
    key: &[u8; 32],
    domain: &[u8],
    flow_id: &str,
    server_nonce: &[u8; 32],
    client_nonce: &[u8; 32],
) -> [u8; 32] {
    hmac_sha256(key, &[domain, flow_id.as_bytes(), server_nonce, client_nonce])
}

/// Decodes a 64-char hex-encoded 32-byte Fabric endpoint channel binding `C`.
pub fn decode_channel_binding_hex(hex_str: &str) -> Result<[u8; 32], String> {
    let trimmed = hex_str.trim();
    if !is_valid_hex_256(trimmed) {
        return Err(format!(
            "invalid 32-byte channel_binding_hex (len={})",
            trimmed.len()
        ));
    }
    let bytes = hex::decode(trimmed).map_err(|e| format!("decode channel_binding_hex: {e}"))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn random_hex_128() -> String {
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedTrunkAttachEndpoint {
    LoopbackTcp(SocketAddr),
    #[cfg(unix)]
    UnixSocket(PathBuf),
}

/// Parses and strictly validates a `fabricd` trunk `attach_endpoint` URI.
///
/// Security invariant:
/// - `tcp://<addr>` MUST be a strict loopback address with non-zero port (`127.0.0.0/8` or `::1`).
///   NEVER permits dialing a non-loopback IP or wildcard bind address!
/// - `unix://<path>` MUST be a clean absolute path without `..`, NUL, CR, or LF.
pub fn parse_and_validate_trunk_attach_endpoint(
    raw: &str,
) -> Result<ParsedTrunkAttachEndpoint, FabricTrunkError> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("tcp://") {
        let addr: SocketAddr = rest.parse().map_err(|_| FabricTrunkError::SecurityViolation {
            reason: format!("malformed trunk TCP attach_endpoint `{raw}`"),
        })?;
        if !is_strict_loopback_socket_addr(addr) {
            return Err(FabricTrunkError::SecurityViolation {
                reason: format!("refusing non-loopback trunk attach_endpoint `{raw}`"),
            });
        }
        return Ok(ParsedTrunkAttachEndpoint::LoopbackTcp(addr));
    }
    #[cfg(unix)]
    if let Some(path) = trimmed.strip_prefix("unix://") {
        if !path.starts_with('/')
            || path.len() < 2
            || path.len() > MAX_UNIX_ATTACH_PATH_LEN
            || path.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n')
            || path.split('/').any(|seg| seg == "..")
        {
            return Err(FabricTrunkError::SecurityViolation {
                reason: format!("refusing unsafe trunk unix attach_endpoint `{raw}`"),
            });
        }
        return Ok(ParsedTrunkAttachEndpoint::UnixSocket(PathBuf::from(path)));
    }
    Err(FabricTrunkError::SecurityViolation {
        reason: format!("unsupported trunk attach_endpoint scheme `{raw}`"),
    })
}

/// Connects to `fabricd`'s authenticated loopback TCP trunk data adapter and completes the
/// one-time mutual HMAC-SHA256 challenge handshake matching
/// `HarborFabric/crates/fabric-trunk/src/service.rs` (§3.9).
pub async fn attach_loopback_trunk_stream(
    addr: SocketAddr,
    flow_id: &str,
    attach_ticket: &str,
    timeout: Duration,
) -> Result<TcpStream, FabricTrunkError> {
    if !is_strict_loopback_socket_addr(addr) {
        return Err(FabricTrunkError::SecurityViolation {
            reason: format!("refusing non-loopback trunk data adapter `{addr}`"),
        });
    }
    if !is_valid_hex_128(flow_id) {
        return Err(FabricTrunkError::SecurityViolation {
            reason: format!("loopback trunk attach requires 32-char hex flow_id, got `{flow_id}`"),
        });
    }
    if attach_ticket.trim().is_empty() {
        return Err(FabricTrunkError::SecurityViolation {
            reason: "loopback trunk attach requires non-empty attach_ticket".into(),
        });
    }

    let deadline = Instant::now() + timeout.max(Duration::from_millis(50));
    let conn_rem = remaining_until(deadline).unwrap_or(Duration::from_millis(50));
    let mut stream = tokio::time::timeout(conn_rem, TcpStream::connect(addr))
        .await
        .map_err(|_| FabricTrunkError::AuthorizedFallback {
            code: Some(TrunkErrorCode::TrunkUnavailable),
            reason: format!("loopback trunk data adapter `{addr}` connect timed out"),
        })?
        .map_err(|e| FabricTrunkError::AuthorizedFallback {
            code: Some(TrunkErrorCode::TrunkUnavailable),
            reason: format!("loopback trunk data adapter `{addr}` connect failed: {e}"),
        })?;
    tune_tcp_stream(&stream);

    let hs_rem = remaining_until(deadline).unwrap_or(Duration::from_millis(50));
    tokio::time::timeout(hs_rem, async {
        let mut server_nonce = [0u8; 32];
        stream
            .read_exact(&mut server_nonce)
            .await
            .map_err(|e| FabricTrunkError::SecurityViolation {
                reason: format!("loopback trunk attach failed reading server_nonce: {e}"),
            })?;

        let mut client_nonce = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut client_nonce);

        let key = derive_loopback_hmac_key(attach_ticket);
        let client_mac = compute_loopback_challenge_mac(
            &key,
            LOOPBACK_CLIENT_DOMAIN,
            flow_id,
            &server_nonce,
            &client_nonce,
        );

        let mut req = [0u8; 96];
        req[0..32].copy_from_slice(flow_id.as_bytes());
        req[32..64].copy_from_slice(&client_nonce);
        req[64..96].copy_from_slice(&client_mac);
        stream
            .write_all(&req)
            .await
            .map_err(|e| FabricTrunkError::SecurityViolation {
                reason: format!("loopback trunk attach failed writing client challenge: {e}"),
            })?;
        stream
            .flush()
            .await
            .map_err(|e| FabricTrunkError::SecurityViolation {
                reason: format!("loopback trunk attach failed flushing client challenge: {e}"),
            })?;

        let mut server_mac = [0u8; 32];
        stream
            .read_exact(&mut server_mac)
            .await
            .map_err(|e| FabricTrunkError::SecurityViolation {
                reason: format!("loopback trunk attach failed reading server_mac: {e}"),
            })?;

        let expected_server_mac = compute_loopback_challenge_mac(
            &key,
            LOOPBACK_SERVER_DOMAIN,
            flow_id,
            &server_nonce,
            &client_nonce,
        );
        if !ct_eq_32(&server_mac, &expected_server_mac) {
            return Err(FabricTrunkError::SecurityViolation {
                reason: "loopback trunk attach server HMAC-SHA256 verification failed".into(),
            });
        }
        Ok::<(), FabricTrunkError>(())
    })
    .await
    .map_err(|_| FabricTrunkError::SecurityViolation {
        reason: "loopback trunk mutual HMAC-SHA256 handshake timed out".into(),
    })??;

    Ok(stream)
}

/// Connects to `fabricd`'s local Unix Domain Socket data adapter (`trunk-data.sock`) and claims
/// a single-use 64-hex `attach_ticket` via `HFT1-ATTACH <ticket>\n` -> `OK\n` (§3.9).
#[cfg(unix)]
pub async fn attach_uds_trunk_stream(
    socket_path: &Path,
    attach_ticket: &str,
    timeout: Duration,
) -> Result<UnixStream, FabricTrunkError> {
    if !is_valid_hex_256(attach_ticket) {
        return Err(FabricTrunkError::SecurityViolation {
            reason: "UDS trunk attach requires 64-char hex attach_ticket".into(),
        });
    }
    let deadline = Instant::now() + timeout.max(Duration::from_millis(50));
    let conn_rem = remaining_until(deadline).unwrap_or(Duration::from_millis(50));
    let mut stream = tokio::time::timeout(conn_rem, UnixStream::connect(socket_path))
        .await
        .map_err(|_| FabricTrunkError::AuthorizedFallback {
            code: Some(TrunkErrorCode::TrunkUnavailable),
            reason: format!("UDS trunk data adapter `{}` connect timed out", socket_path.display()),
        })?
        .map_err(|e| FabricTrunkError::AuthorizedFallback {
            code: Some(TrunkErrorCode::TrunkUnavailable),
            reason: format!("UDS trunk data adapter `{}` connect failed: {e}", socket_path.display()),
        })?;

    let hs_rem = remaining_until(deadline).unwrap_or(Duration::from_millis(50));
    tokio::time::timeout(hs_rem, async {
        let line = format!("{UDS_ATTACH_PREFIX}{attach_ticket}\n");
        stream
            .write_all(line.as_bytes())
            .await
            .map_err(|e| FabricTrunkError::SecurityViolation {
                reason: format!("UDS trunk attach write failed: {e}"),
            })?;
        stream
            .flush()
            .await
            .map_err(|e| FabricTrunkError::SecurityViolation {
                reason: format!("UDS trunk attach flush failed: {e}"),
            })?;
        let mut ack = [0u8; 3];
        stream
            .read_exact(&mut ack)
            .await
            .map_err(|e| FabricTrunkError::SecurityViolation {
                reason: format!("UDS trunk attach ack read failed: {e}"),
            })?;
        if ack != UDS_ATTACH_OK {
            return Err(FabricTrunkError::SecurityViolation {
                reason: "UDS trunk attach rejected by fabricd".into(),
            });
        }
        Ok::<(), FabricTrunkError>(())
    })
    .await
    .map_err(|_| FabricTrunkError::SecurityViolation {
        reason: "UDS trunk attach handshake timed out".into(),
    })??;

    Ok(stream)
}

/// Classifies a `FabricClientError` from `/v1/trunk/*` endpoints into §3.9 / §5.2 hard-deny vs
/// authorized-fallback categories.
pub fn classify_trunk_client_error(err: FabricClientError) -> FabricTrunkError {
    match err {
        FabricClientError::Api {
            status,
            code,
            message,
        } => {
            if let Some(tc) = TrunkErrorCode::from_api_code(&code) {
                if tc.is_hard_deny() {
                    return FabricTrunkError::HardDeny {
                        code: tc,
                        reason: message,
                        recommended_chain: Vec::new(),
                    };
                }
                if tc.allows_authorized_fallback() {
                    return FabricTrunkError::AuthorizedFallback {
                        code: Some(tc),
                        reason: message,
                    };
                }
                if tc == TrunkErrorCode::StaleGeneration {
                    return FabricTrunkError::StaleGeneration { reason: message };
                }
                if tc == TrunkErrorCode::DeliveryUncertain {
                    return FabricTrunkError::HardDeny {
                        code: tc,
                        reason: message,
                        recommended_chain: Vec::new(),
                    };
                }
                return FabricTrunkError::AuthorizedFallback {
                    code: Some(tc),
                    reason: message,
                };
            }
            if is_carrier_policy_rejected(status, &code) {
                return FabricTrunkError::HardDeny {
                    code: TrunkErrorCode::CarrierPolicyRejected,
                    reason: message,
                    recommended_chain: Vec::new(),
                };
            }
            if status == 401 || status == 403 {
                return FabricTrunkError::HardDeny {
                    code: TrunkErrorCode::AuthorizationRevoked,
                    reason: message,
                    recommended_chain: Vec::new(),
                };
            }
            if status == 429 || code.contains("quota") || code.contains("exhausted") {
                return FabricTrunkError::HardDeny {
                    code: TrunkErrorCode::QuotaExhausted,
                    reason: message,
                    recommended_chain: Vec::new(),
                };
            }
            FabricTrunkError::AuthorizedFallback {
                code: Some(TrunkErrorCode::TrunkUnavailable),
                reason: format!("HTTP {status} ({code}): {message}"),
            }
        }
        FabricClientError::InvalidTrunkRequest(reason) => {
            FabricTrunkError::SecurityViolation { reason }
        }
        FabricClientError::InvalidResourceId(id) => FabricTrunkError::SecurityViolation {
            reason: format!("invalid resource identifier `{id}`"),
        },
        other => FabricTrunkError::AuthorizedFallback {
            code: Some(TrunkErrorCode::TrunkUnavailable),
            reason: other.to_string(),
        },
    }
}

async fn cancel_trunk_flow_once(
    client: &FabricClient,
    flow_id: &str,
    timeout: Duration,
    reason: &'static str,
) -> bool {
    match tokio::time::timeout(timeout, client.cancel_trunk_flow(flow_id)).await {
        Ok(Ok(_)) => {
            debug!(flow_id, reason, "cancelled HarborFabric trunk flow");
            true
        }
        Ok(Err(FabricClientError::Api { status, code, .. }))
            if status == 404 || code == "flow_not_found" || code == "business_not_found" =>
        {
            debug!(
                flow_id,
                status,
                code,
                reason,
                "HarborFabric trunk flow already absent during cancel"
            );
            true
        }
        Ok(Err(e)) => {
            warn!(
                flow_id,
                reason,
                error = %e,
                "failed to cancel HarborFabric trunk flow"
            );
            false
        }
        Err(_) => {
            warn!(flow_id, reason, "timed out cancelling HarborFabric trunk flow");
            false
        }
    }
}

fn is_cached_route_marked_unhealthy(
    cached: &CachedRoute,
    operator_override: bool,
    snapshot: Option<&CarrierRoutingSnapshot>,
    snapshot_updated_at: Option<Instant>,
) -> bool {
    if operator_override {
        return false;
    }
    let Some(updated_at) = snapshot_updated_at else {
        return false;
    };
    if updated_at < cached.checked_at {
        return false;
    }
    let Some(snap) = snapshot else {
        return false;
    };
    let hop = cached
        .resolved_next_hop_node_id
        .as_deref()
        .unwrap_or(cached.target_node_id.as_str());
    snap.is_peer_unhealthy(hop)
}

/// Applies low-latency (`TCP_NODELAY = true`) and dead-peer-detection TCP keepalive matching
/// `fabricd`'s dataplane tuning (`idle = 60s, interval = 15s, retries = 4`) in 100% safe Rust.
pub fn tune_tcp_stream(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let sock = SockRef::from(stream);
    let _ = sock.set_keepalive(true);
    let keepalive = TcpKeepalive::new()
        .with_time(FABRIC_TCP_KEEPALIVE_IDLE)
        .with_interval(FABRIC_TCP_KEEPALIVE_INTERVAL)
        .with_retries(FABRIC_TCP_KEEPALIVE_PROBES);
    let _ = sock.set_tcp_keepalive(&keepalive);
}

/// Attempts to connect to a pre-validated target via `FabricBridge` respecting an explicit
/// [`FabricTransportIntent`] (`CODEX_SOTA_SPEC.md` §5.2), returning a safe [`DialedStream`] that
/// supports BOTH HarborFabric's default UDS (`unix://`) and loopback TCP (`tcp://127.0.0.1:<port>`)
/// trunk adapters as well as legacy L4 TCP routes and authorized direct fallback:
///
/// - When `intent` is `TrunkAuthenticatedTls` or `TrunkOpaque` AND `fabric` has `trunk_enabled`,
///   dials `POST /v1/trunk/dial` and completes the local UDS or loopback HMAC-SHA256 attachment:
///   - `carrier_policy_rejected`, `authorization_revoked`, `replay_rejected`, `quota_exhausted`,
///     and security violations are **HARD DENIED** (`io::ErrorKind::PermissionDenied`) — NEVER
///     bypassed to direct dial!
///   - Repeated `stale_generation` returns an explicit [`FabricDialError::TrunkStaleGeneration`]
///     error (NEVER silently falls back to direct dial!).
///   - `trunk_unavailable`, `unsupported_capability`, and `service_unavailable` fall back ONLY
///     to the independently authorized `ExistingRoute` / authorized direct path.
/// - When `intent` is `ExistingRoute` (or trunk is disabled), preserves the exact legacy route
///   caching, generation failover, and Zero-SPOF direct fallback behavior.
///
/// SECURITY INVARIANT: Callers MUST complete all SSRF checks, DNS validation, and cryptographic
/// route/peer authorization BEFORE calling this helper.
#[allow(clippy::too_many_arguments)]
pub async fn dial_stream_with_intent_tracked(
    fabric: Option<&FabricBridge>,
    route_id: &str,
    target_node_id: &str,
    direct_addr: &str,
    direction: LinkDirection,
    scope: NetworkScope,
    intent: &FabricTransportIntent,
    authorization_ref: Option<&str>,
    dial_timeout: Duration,
) -> std::io::Result<DialedStream> {
    let now = Instant::now();
    let total_deadline = now + dial_timeout;

    let mut trunk_intent_active = false;
    if let Some(fb) = fabric
        && let (Some(mode), Some((peer_node_id, service_tag))) =
            (intent.protection_mode(), intent.peer_and_service())
        && fb.trunk_enabled()
    {
        trunk_intent_active = true;
        let trunk_budget = (dial_timeout / 2)
            .max(Duration::from_millis(100))
            .min(dial_timeout);
        let trunk_deadline = now + trunk_budget;
        match fb
            .dial_trunk(
                peer_node_id,
                service_tag,
                mode,
                authorization_ref,
                trunk_deadline,
            )
            .await
        {
            Ok(dialed) => return Ok(dialed),
            Err(FabricTrunkError::HardDeny {
                code,
                reason,
                recommended_chain,
            }) => {
                warn!(
                    peer_node_id,
                    service_tag,
                    ?mode,
                    code = code.as_str(),
                    reason = %reason,
                    "HarborFabric trunk hard-denied flow; refusing fallback/direct bypass"
                );
                return Err(FabricDialError::TrunkHardDenied {
                    code,
                    reason,
                    recommended_chain,
                }
                .into());
            }
            Err(FabricTrunkError::SecurityViolation { reason }) => {
                warn!(
                    peer_node_id,
                    service_tag,
                    ?mode,
                    reason = %reason,
                    "HarborFabric trunk security violation during attach; refusing fallback/direct bypass"
                );
                return Err(FabricDialError::TrunkSecurityViolation { reason }.into());
            }
            Err(FabricTrunkError::StaleGeneration { reason }) => {
                warn!(
                    peer_node_id,
                    service_tag,
                    ?mode,
                    reason = %reason,
                    "HarborFabric trunk dial failed with repeated stale_generation; returning explicit error without silent fallback"
                );
                return Err(FabricDialError::TrunkStaleGeneration { reason }.into());
            }
            Err(FabricTrunkError::AuthorizedFallback { code, reason }) => {
                warn!(
                    peer_node_id,
                    service_tag,
                    ?mode,
                    ?code,
                    reason = %reason,
                    "HarborFabric trunk unavailable; falling back to independently authorized ExistingRoute/direct path"
                );
            }
        }
    }

    let Some(remaining) = remaining_until(total_deadline) else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("connect timeout to {direct_addr}"),
        ));
    };

    dial_tcp_with_fallback_tracked_inner(
        fabric,
        route_id,
        target_node_id,
        direct_addr,
        direction,
        scope,
        remaining,
        trunk_intent_active,
    )
    .await
    .map(DialedStream::from)
}

/// Attempts to connect to a pre-validated TCP target via `FabricBridge`, transparently falling
/// back to a direct `TcpStream::connect(direct_addr)` if `fabricd` is absent, unavailable,
/// reports `hard_exhausted`, returns HTTP `404` for unsupported endpoints, or fails to accept on
/// the cached loopback listener.
///
/// Always configures `TCP_NODELAY = true` and TCP keepalive matching `fabricd` on every returned
/// socket (both `fabricd`-backed loopback and direct fallback) for minimum SSE tail latency.
///
/// Explicit carrier policy rejections (`403 carrier_policy_rejected` or `Enforce` mode
/// `!direct_allowed` / multi-hop backup detour without `operator_override`) are NEVER silently
/// bypassed via direct dial; instead this returns `io::ErrorKind::PermissionDenied` wrapping
/// [`FabricDialError::CarrierPolicyRejected`].
///
/// Shares ONE absolute `Instant` deadline derived from `dial_timeout` across route registration,
/// loopback connect, and direct fallback so total dial time never exceeds `dial_timeout`.
///
/// SECURITY INVARIANT: Callers MUST complete all SSRF checks, DNS validation, and cryptographic
/// route/peer authorization BEFORE calling this helper.
pub async fn dial_tcp_with_fallback_tracked(
    fabric: Option<&FabricBridge>,
    route_id: &str,
    target_node_id: &str,
    direct_addr: &str,
    direction: LinkDirection,
    scope: NetworkScope,
    dial_timeout: Duration,
) -> std::io::Result<DialedTcp> {
    dial_tcp_with_fallback_tracked_inner(
        fabric,
        route_id,
        target_node_id,
        direct_addr,
        direction,
        scope,
        dial_timeout,
        false,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn dial_tcp_with_fallback_tracked_inner(
    fabric: Option<&FabricBridge>,
    route_id: &str,
    target_node_id: &str,
    direct_addr: &str,
    direction: LinkDirection,
    scope: NetworkScope,
    dial_timeout: Duration,
    deny_direct_on_auth_or_quota: bool,
) -> std::io::Result<DialedTcp> {
    let now = Instant::now();
    let total_deadline = now + dial_timeout;

    if let Some(fb) = fabric {
        // Reserve at least half of `dial_timeout` for direct fallback if `fabricd` hangs, while
        // keeping the entire Fabric attempt + direct fallback strictly within `total_deadline`.
        let fabric_budget = (dial_timeout / 2)
            .max(Duration::from_millis(50))
            .min(dial_timeout);
        let fabric_deadline = now + fabric_budget;

        match fb
            .try_ensure_tcp_route_inner(
                route_id,
                target_node_id,
                direct_addr,
                direction,
                scope,
                fabric_deadline,
                true,
            )
            .await
        {
            Ok(Some(leased)) => {
                let LeasedFabricRoute {
                    resolved,
                    stream_lease,
                } = leased;
                let instance = resolved.to_instance();
                if !is_strict_ipv4_loopback_listener(resolved.local_listen_addr) {
                    warn!(
                        route_id = %resolved.route_id,
                        local_addr = %resolved.local_listen_addr,
                        direct_addr,
                        "HarborFabric resolved non-127.0.0.1 listener; retiring cache entry and falling back to direct dial"
                    );
                    drop(stream_lease);
                    fb.invalidate_route_if_matches(&instance).await;
                } else if let Some(loopback_rem) = remaining_until(fabric_deadline) {
                    match tokio::time::timeout(
                        loopback_rem,
                        TcpStream::connect(resolved.local_listen_addr),
                    )
                    .await
                    {
                        Ok(Ok(stream)) => {
                            tune_tcp_stream(&stream);
                            return Ok(DialedTcp {
                                stream,
                                fabric_route: Some(instance),
                                stream_lease,
                                connected_at: Instant::now(),
                            });
                        }
                        Ok(Err(e)) => {
                            warn!(
                                route_id = %resolved.route_id,
                                local_addr = %resolved.local_listen_addr,
                                direct_addr,
                                error = %e,
                                "HarborFabric local listener dial failed; retiring cache entry and falling back to direct dial"
                            );
                            drop(stream_lease);
                            fb.invalidate_route_if_matches(&instance).await;
                        }
                        Err(_) => {
                            warn!(
                                route_id = %resolved.route_id,
                                local_addr = %resolved.local_listen_addr,
                                direct_addr,
                                "HarborFabric local listener dial timed out; retiring cache entry and falling back to direct dial"
                            );
                            drop(stream_lease);
                            fb.invalidate_route_if_matches(&instance).await;
                        }
                    }
                } else {
                    drop(stream_lease);
                }
            }
            Ok(None) => {
                // Zero-SPOF transport/availability fallback -> proceed to direct dial unless a
                // trunk-intent fallback encountered explicit auth or hard-quota denial below.
            }
            Err(policy_err) => {
                // Explicit carrier policy rejection -> NEVER direct-dial the forbidden IP!
                return Err(policy_err.into());
            }
        }
    }

    if deny_direct_on_auth_or_quota
        && let Some(fb) = fabric
    {
        if fb.is_auth_rejected() {
            let reason = fb.auth_rejected_reason().await;
            return Err(FabricDialError::TrunkHardDenied {
                code: TrunkErrorCode::AuthorizationRevoked,
                reason,
                recommended_chain: Vec::new(),
            }
            .into());
        }
        if fb.is_hard_exhausted().await {
            return Err(FabricDialError::TrunkHardDenied {
                code: TrunkErrorCode::QuotaExhausted,
                reason: "HarborFabric VPS carrier quota hard-exhausted; trunk fallback direct bypass denied"
                    .into(),
                recommended_chain: Vec::new(),
            }
            .into());
        }
    }

    let Some(direct_rem) = remaining_until(total_deadline) else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("connect timeout to {direct_addr}"),
        ));
    };

    let stream = tokio::time::timeout(direct_rem, TcpStream::connect(direct_addr))
        .await
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("connect timeout to {direct_addr}"),
            )
        })??;
    tune_tcp_stream(&stream);
    Ok(DialedTcp {
        stream,
        fabric_route: None,
        stream_lease: None,
        connected_at: Instant::now(),
    })
}

/// Convenience wrapper over [`dial_tcp_with_fallback_tracked`] returning only the tuned [`TcpStream`].
pub async fn dial_tcp_with_fallback(
    fabric: Option<&FabricBridge>,
    route_id: &str,
    target_node_id: &str,
    direct_addr: &str,
    direction: LinkDirection,
    scope: NetworkScope,
    dial_timeout: Duration,
) -> std::io::Result<TcpStream> {
    dial_tcp_with_fallback_tracked(
        fabric,
        route_id,
        target_node_id,
        direct_addr,
        direction,
        scope,
        dial_timeout,
    )
    .await
    .map(|dialed| dialed.stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use fabric_proto::{
        ApiErrorResponse, CarrierBillingMode, CarrierTier, DeleteResourceResponse, FibPath,
        HeartbeatResponse, HttpRequest, HttpResponse, NeighborHealthState, NodeQuotaStatusResponse,
        RegisterBusinessResponse, RoutingHealthResponse, TrunkCapability, TrunkPlannedPath,
        UnregisterRouteResponse, read_http_request, write_http_response,
    };
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
    use tokio::net::TcpListener;
    #[cfg(unix)]
    use tokio::net::UnixListener;

    use crate::ssrf::CompatSsrfGuard;

    struct MockPendingAcceptFlow {
        service_tag: String,
        response: AcceptTrunkResponse,
    }

    #[derive(Default)]
    struct MockFabricState {
        expected_token: Option<String>,
        ttl_secs: u64,
        lease_seq: usize,
        hard_exhausted: bool,
        reject_routes_with: Option<(u16, String, String)>,
        enforce_carrier_block_without_override: bool,
        override_route_listen_addr: Option<SocketAddr>,
        drop_on_accept_egress_if: Option<Option<String>>,
        drop_next_accepts: Arc<AtomicUsize>,
        route_accept_count: Arc<AtomicUsize>,
        resolve_response: Option<CarrierResolveResponse>,
        resolve_error: Option<(u16, String, String)>,
        routing_health: Option<RoutingHealthResponse>,
        health_error: Option<(u16, String, String)>,
        health_delay: Duration,
        route_delay_prefix: Option<(String, Duration)>,
        unregister_delay: Duration,
        unregister_error: Option<(u16, String, String)>,
        register_business_error: Option<(u16, String, String)>,
        heartbeat_error: Option<(u16, String, String)>,
        businesses: HashMap<String, (RegisterBusinessRequest, String)>,
        routes: HashMap<String, (SocketAddr, watch::Sender<bool>)>,
        register_business_calls: usize,
        heartbeat_calls: usize,
        status_calls: usize,
        resolve_calls: usize,
        routing_health_calls: usize,
        register_route_calls: usize,
        unregister_route_calls: Vec<String>,
        last_business_req: Option<RegisterBusinessRequest>,
        last_resolve_req: Option<ResolveRouteRequest>,
        last_route_req: Option<RegisterRouteRequest>,
        last_route_raw_json: Option<serde_json::Value>,
        // §5 Trunk mock control + data plane state
        trunk_capabilities: Option<TrunkCapabilityResponse>,
        trunk_services: HashMap<String, (String, RegisterTrunkServiceRequest)>,
        trunk_service_seq: usize,
        trunk_service_register_calls: usize,
        trunk_service_heartbeats: usize,
        trunk_service_heartbeat_error: Option<(u16, String, String)>,
        trunk_plan_calls: usize,
        trunk_plan_error: Option<(u16, String, String)>,
        trunk_plan_override: Option<PlanTrunkResponse>,
        trunk_plan_stale_once: bool,
        trunk_dial_calls: usize,
        trunk_dial_requests: Vec<DialTrunkRequest>,
        trunk_dial_error: Option<(u16, String, String)>,
        trunk_dial_stale_once: bool,
        trunk_flow_seq: usize,
        trunk_route_generation: u64,
        trunk_cancel_delay: Duration,
        trunk_cancel_error: Option<(u16, String, String)>,
        trunk_cancelled_flows: Vec<String>,
        trunk_active_flows: HashMap<String, watch::Sender<bool>>,
        trunk_channel_binding_hex: Option<String>,
        trunk_accept_channel_binding_hex: Option<String>,
        trunk_override_attach_endpoint: Option<String>,
        trunk_override_dial_mode: Option<TrunkProtectionMode>,
        trunk_tamper_server_mac: bool,
        trunk_use_uds_attach_dir: Option<PathBuf>,
        trunk_upstream_targets: HashMap<String, SocketAddr>,
        trunk_pending_accepts: Vec<MockPendingAcceptFlow>,
        trunk_accept_notify: Arc<Notify>,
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
            let mut srv = Self::start_unix_at_path(sock_path, expected_token, ttl_secs).await;
            srv._tempdir = Some(dir);
            srv
        }

        #[cfg(unix)]
        async fn start_unix_at_path(
            sock_path: PathBuf,
            expected_token: Option<&str>,
            ttl_secs: u64,
        ) -> Self {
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
                _tempdir: None,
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
                if let Some((status, ref code, ref msg)) = st.register_business_error {
                    return err_resp(status, code, msg);
                }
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
                if let Some((status, ref code, ref msg)) = st.heartbeat_error {
                    return err_resp(status, code, msg);
                }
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
            ("GET", "/v1/routing/health") => {
                let delay = state.lock().await.health_delay;
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                let mut st = state.lock().await;
                if let Some(ref expected) = st.expected_token
                    && auth.as_deref() != Some(expected.as_str())
                {
                    return err_resp(401, "invalid_auth_token", "token mismatch");
                }
                st.routing_health_calls += 1;
                if let Some((status, ref code, ref msg)) = st.health_error {
                    err_resp(status, code, msg)
                } else if let Some(ref health) = st.routing_health {
                    json_resp(200, health)
                } else {
                    err_resp(404, "not_found", "unknown route")
                }
            }
            ("POST", "/v1/routing/resolve") => {
                let body: ResolveRouteRequest = match serde_json::from_slice(&req.body) {
                    Ok(b) => b,
                    Err(e) => return err_resp(400, "invalid_json", &e.to_string()),
                };
                let mut st = state.lock().await;
                if let Some(ref expected) = st.expected_token
                    && auth.as_deref() != Some(expected.as_str())
                {
                    return err_resp(401, "invalid_auth_token", "token mismatch");
                }
                st.resolve_calls += 1;
                st.last_resolve_req = Some(body);
                if let Some((status, ref code, ref msg)) = st.resolve_error {
                    err_resp(status, code, msg)
                } else if let Some(ref resp) = st.resolve_response {
                    json_resp(200, resp)
                } else {
                    err_resp(404, "not_found", "unknown route")
                }
            }
            ("POST", "/v1/routes/register") => {
                let raw_json: serde_json::Value = match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(e) => return err_resp(400, "invalid_json", &e.to_string()),
                };
                let body: RegisterRouteRequest = match serde_json::from_slice(&req.body) {
                    Ok(b) => b,
                    Err(e) => return err_resp(400, "invalid_json", &e.to_string()),
                };
                let operator_override = body.operator_override;
                let routing_mode = body.routing_mode;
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
                st.last_route_raw_json = Some(raw_json);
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
                if st.enforce_carrier_block_without_override && !operator_override {
                    return err_resp(
                        403,
                        "carrier_policy_rejected",
                        "route blocked by carrier graph unless operator_override=true",
                    );
                }
                // Bind a real ephemeral loopback TCP proxy listener forwarding to `target_addr`.
                // Pass a typed `SocketAddr` (not `&str`) so Tokio binds inline without spawning a
                // blocking DNS worker thread under high test parallelism.
                let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
                    .await
                    .expect("bind mock route listener");
                let real_listen_addr = listener.local_addr().unwrap();
                let listen_addr = st.override_route_listen_addr.unwrap_or(real_listen_addr);
                let drop_on_accept = st
                    .drop_on_accept_egress_if
                    .as_ref()
                    .is_some_and(|wanted| *wanted == body.egress_if);
                let drop_next_accepts = Arc::clone(&st.drop_next_accepts);
                let accept_counter = Arc::clone(&st.route_accept_count);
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
                                accept_counter.fetch_add(1, Ordering::Relaxed);
                                let drop_this = drop_on_accept
                                    || drop_next_accepts
                                        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                                            n.checked_sub(1)
                                        })
                                        .is_ok();
                                if drop_this {
                                    drop(inbound);
                                    continue;
                                }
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
                        operator_override,
                        routing_mode,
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
                if let Some((status, ref code, ref msg)) = st.unregister_error {
                    return err_resp(status, code, msg);
                }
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
            ("GET", "/v1/trunk/capabilities") => {
                let st = state.lock().await;
                if let Some(ref expected) = st.expected_token
                    && auth.as_deref() != Some(expected.as_str())
                {
                    return err_resp(401, "invalid_auth_token", "token mismatch");
                }
                if let Some(ref caps) = st.trunk_capabilities {
                    json_resp(200, caps)
                } else {
                    json_resp(
                        200,
                        &TrunkCapabilityResponse {
                            trunk_enabled: true,
                            allow_transit: true,
                            allow_passthrough: true,
                            enable_ktls: false,
                            enable_metered_ktls: false,
                            trunk_port: 9444,
                            data_attach_endpoint: "tcp://127.0.0.1:9445".into(),
                            max_lanes: 4,
                            max_hops: 4,
                            snapshot_generation: 1,
                            snapshot_complete: true,
                            local: TrunkCapability {
                                node_id: "mock-fabric".into(),
                                kernel_release: "6.8.0".into(),
                                cpu_model: "mock-cpu".into(),
                                aes: true,
                                vaes: false,
                                avx512f: false,
                                sha_ni: true,
                                tx_checksum: true,
                                ktls_aes_tx_rx: false,
                                ktls_chacha_tx_rx: false,
                                ktls_rekey: false,
                                metered_ktls_qualified: false,
                                capability_generation: 1,
                            },
                            supported_modes: vec![
                                TrunkProtectionMode::E2eTls13,
                                TrunkProtectionMode::PassthroughSplice,
                            ],
                            supported_ciphers: vec![
                                TrunkCipherDto::Aes128Gcm,
                                TrunkCipherDto::ChaCha20Poly1305,
                            ],
                        },
                    )
                }
            }
            ("POST", "/v1/trunk/services/register") => {
                let body: RegisterTrunkServiceRequest = match serde_json::from_slice(&req.body) {
                    Ok(b) => b,
                    Err(e) => return err_resp(400, "invalid_json", &e.to_string()),
                };
                if let Err(e) = body.validate() {
                    return err_resp(400, "invalid_request", &e);
                }
                let mut st = state.lock().await;
                if let Some(ref expected) = st.expected_token
                    && auth.as_deref() != Some(expected.as_str())
                {
                    return err_resp(401, "invalid_auth_token", "token mismatch");
                }
                st.trunk_service_register_calls += 1;
                st.trunk_service_seq += 1;
                let seq = st.trunk_service_seq;
                let service_id = format!("svc-{}-{seq}", body.service_tag.replace('.', "-"));
                let tag = body.service_tag.clone();
                let one_shot = body.one_shot;
                let ttl_secs = body.ttl_secs;
                st.trunk_services.insert(tag.clone(), (service_id.clone(), body));
                json_resp(
                    200,
                    &RegisterTrunkServiceResponse {
                        service_id,
                        service_tag: tag,
                        service_mapping_generation: seq as u64,
                        one_shot,
                        ttl_secs,
                        expires_at_ms: 1_900_000_000_000,
                    },
                )
            }
            ("POST", "/v1/trunk/services/heartbeat") => {
                let body: TrunkServiceHeartbeatRequest = match serde_json::from_slice(&req.body) {
                    Ok(b) => b,
                    Err(e) => return err_resp(400, "invalid_json", &e.to_string()),
                };
                let mut st = state.lock().await;
                st.trunk_service_heartbeats += 1;
                if let Some((status, ref code, ref msg)) = st.trunk_service_heartbeat_error {
                    return err_resp(status, code, msg);
                }
                json_resp(
                    200,
                    &TrunkServiceHeartbeatResponse {
                        service_id: body.service_id,
                        service_tag: body.service_tag,
                        service_mapping_generation: body.service_mapping_generation.max(1),
                        ttl_secs: 60,
                        expires_at_ms: 1_900_000_000_000,
                        active_flows: st.trunk_active_flows.len() as u32,
                    },
                )
            }
            ("POST", "/v1/trunk/plan") => {
                let body: PlanTrunkRequest = match serde_json::from_slice(&req.body) {
                    Ok(b) => b,
                    Err(e) => return err_resp(400, "invalid_json", &e.to_string()),
                };
                let mut st = state.lock().await;
                if let Some(ref expected) = st.expected_token
                    && auth.as_deref() != Some(expected.as_str())
                {
                    return err_resp(401, "invalid_auth_token", "token mismatch");
                }
                st.trunk_plan_calls += 1;
                if st.trunk_plan_stale_once {
                    st.trunk_plan_stale_once = false;
                    st.trunk_route_generation = st.trunk_route_generation.max(1) + 1;
                    return json_resp(
                        200,
                        &PlanTrunkResponse {
                            eligible: false,
                            dst_node_id: body.dst_node_id,
                            service_tag: body.service_tag,
                            mode: body.mode,
                            selected: None,
                            alternates: Vec::new(),
                            error_code: Some(TrunkErrorCode::StaleGeneration),
                            reason: "plan generation superseded".into(),
                        },
                    );
                }
                if let Some((status, ref code, ref msg)) = st.trunk_plan_error {
                    return err_resp(status, code, msg);
                }
                if let Some(ref custom) = st.trunk_plan_override {
                    return json_resp(200, custom);
                }
                let route_gen = st.trunk_route_generation.max(1);
                json_resp(
                    200,
                    &PlanTrunkResponse {
                        eligible: true,
                        dst_node_id: body.dst_node_id.clone(),
                        service_tag: body.service_tag.clone(),
                        mode: body.mode,
                        selected: Some(TrunkPlannedPath {
                            manifest_id: format!("man-{route_gen}"),
                            manifest_hash_hex: format!("{:064x}", route_gen),
                            effective_chain: vec!["mock-local".into(), body.dst_node_id],
                            hop_count: 1,
                            recommended_cipher: TrunkCipherDto::Aes128Gcm,
                            recommended_lanes: 1,
                            max_lanes: 4,
                            est_rtt_ms: 8.5,
                            backup_only: false,
                            route_generation: route_gen,
                            graph_epoch: 1,
                            expires_at_ms: 1_900_000_000_000,
                        }),
                        alternates: Vec::new(),
                        error_code: None,
                        reason: String::new(),
                    },
                )
            }
            ("POST", "/v1/trunk/dial") => {
                let body: DialTrunkRequest = match serde_json::from_slice(&req.body) {
                    Ok(b) => b,
                    Err(e) => return err_resp(400, "invalid_json", &e.to_string()),
                };
                if let Err(e) = body.validate() {
                    return err_resp(400, "invalid_request", &e);
                }
                let mut st = state.lock().await;
                if let Some(ref expected) = st.expected_token
                    && auth.as_deref() != Some(expected.as_str())
                {
                    return err_resp(401, "invalid_auth_token", "token mismatch");
                }
                st.trunk_dial_calls += 1;
                st.trunk_dial_requests.push(body.clone());
                if st.trunk_dial_stale_once {
                    st.trunk_dial_stale_once = false;
                    st.trunk_route_generation = st.trunk_route_generation.max(1) + 1;
                    return err_resp(409, "stale_generation", "manifest generation superseded");
                }
                if let Some((status, ref code, ref msg)) = st.trunk_dial_error {
                    return err_resp(status, code, msg);
                }

                st.trunk_flow_seq += 1;
                let seq = st.trunk_flow_seq;
                let flow_id = format!("{seq:032x}");
                let dial_ticket = format!("{:064x}", seq * 2 - 1);
                let route_generation = st.trunk_route_generation.max(1);
                let cb_hex = st
                    .trunk_channel_binding_hex
                    .clone()
                    .unwrap_or_else(|| "ab".repeat(32));
                let tamper_mac = st.trunk_tamper_server_mac;
                let resp_mode = st.trunk_override_dial_mode.unwrap_or(body.mode);
                let (cancel_tx, cancel_rx) = watch::channel(false);
                st.trunk_active_flows.insert(flow_id.clone(), cancel_tx);

                let is_accept_pull = st
                    .trunk_services
                    .get(&body.service_tag)
                    .is_some_and(|(_, reg)| matches!(reg.local_target, TrunkLocalTarget::AcceptPull));
                let forward_target = st.trunk_upstream_targets.get(&body.service_tag).copied().or_else(|| {
                    st.trunk_services.get(&body.service_tag).and_then(|(_, reg)| match reg.local_target {
                        TrunkLocalTarget::LoopbackTcp { addr } => Some(addr),
                        _ => None,
                    })
                });

                let uds_dir = st.trunk_use_uds_attach_dir.clone();
                let attach_endpoint = if let Some(ref overridden) = st.trunk_override_attach_endpoint {
                    overridden.clone()
                } else if let Some(dir) = uds_dir {
                    #[cfg(unix)]
                    {
                        let dial_sock = dir.join(format!("dial-{seq}.sock"));
                        let dial_ln = UnixListener::bind(&dial_sock).expect("bind mock dial UDS");
                        if is_accept_pull {
                            let accept_sock = dir.join(format!("accept-{seq}.sock"));
                            let accept_ln =
                                UnixListener::bind(&accept_sock).expect("bind mock accept UDS");
                            let accept_ticket = format!("{:064x}", seq * 2);
                            let accept_cb = st
                                .trunk_accept_channel_binding_hex
                                .clone()
                                .unwrap_or_else(|| cb_hex.clone());
                            let dt_bg = dial_ticket.clone();
                            let at_bg = accept_ticket.clone();
                            let mut rx_bg = cancel_rx.clone();
                            tokio::spawn(async move {
                                let dial_fut = mock_accept_uds_attach_stream(dial_ln, &dt_bg);
                                let accept_fut = mock_accept_uds_attach_stream(accept_ln, &at_bg);
                                if let (Ok(mut s_dial), Ok(mut s_accept)) =
                                    tokio::join!(dial_fut, accept_fut)
                                {
                                    tokio::select! {
                                        biased;
                                        _ = rx_bg.changed() => {}
                                        _ = tokio::io::copy_bidirectional(&mut s_dial, &mut s_accept) => {}
                                    }
                                }
                            });
                            st.trunk_pending_accepts.push(MockPendingAcceptFlow {
                                service_tag: body.service_tag.clone(),
                                response: AcceptTrunkResponse {
                                    flow_id: flow_id.clone(),
                                    bundle_id: body.bundle_id.clone(),
                                    lane_index: body.lane_index,
                                    lane_count: body.lane_count,
                                    origin_node_id: "mock-local".into(),
                                    service_tag: body.service_tag.clone(),
                                    mode: resp_mode,
                                    cipher: body.cipher,
                                    channel_binding_hex: accept_cb,
                                    attach_endpoint: format!("unix://{}", accept_sock.display()),
                                    attach_ticket: accept_ticket,
                                    attach_timeout_ms: 5_000,
                                    route_generation,
                                },
                            });
                            st.trunk_accept_notify.notify_waiters();
                        } else {
                            let dt_bg = dial_ticket.clone();
                            let mut rx_bg = cancel_rx.clone();
                            tokio::spawn(async move {
                                if let Ok(mut s_dial) =
                                    mock_accept_uds_attach_stream(dial_ln, &dt_bg).await
                                    && let Some(target_addr) = forward_target
                                    && let Ok(mut outbound) = TcpStream::connect(target_addr).await
                                {
                                    tokio::select! {
                                        biased;
                                        _ = rx_bg.changed() => {}
                                        _ = tokio::io::copy_bidirectional(&mut s_dial, &mut outbound) => {}
                                    }
                                }
                            });
                        }
                        format!("unix://{}", dial_sock.display())
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = dir;
                        unreachable!("UDS tests only run on unix")
                    }
                } else if is_accept_pull {
                    let dial_ln = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
                        .await
                        .expect("bind mock dial loopback adapter");
                    let accept_ln = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
                        .await
                        .expect("bind mock accept loopback adapter");
                    let dial_addr = dial_ln.local_addr().unwrap();
                    let accept_addr = accept_ln.local_addr().unwrap();
                    let accept_ticket = format!("{:064x}", seq * 2);
                    let accept_cb = st
                        .trunk_accept_channel_binding_hex
                        .clone()
                        .unwrap_or_else(|| cb_hex.clone());
                    let fid_bg = flow_id.clone();
                    let dt_bg = dial_ticket.clone();
                    let at_bg = accept_ticket.clone();
                    let mut rx_bg = cancel_rx.clone();
                    tokio::spawn(async move {
                        let dial_fut = mock_accept_loopback_hmac_stream(
                            dial_ln,
                            &fid_bg,
                            &dt_bg,
                            tamper_mac,
                        );
                        let accept_fut = mock_accept_loopback_hmac_stream(
                            accept_ln,
                            &fid_bg,
                            &at_bg,
                            false,
                        );
                        if let (Ok(mut s_dial), Ok(mut s_accept)) = tokio::join!(dial_fut, accept_fut) {
                            tokio::select! {
                                biased;
                                _ = rx_bg.changed() => {}
                                _ = tokio::io::copy_bidirectional(&mut s_dial, &mut s_accept) => {}
                            }
                        }
                    });
                    st.trunk_pending_accepts.push(MockPendingAcceptFlow {
                        service_tag: body.service_tag.clone(),
                        response: AcceptTrunkResponse {
                            flow_id: flow_id.clone(),
                            bundle_id: body.bundle_id.clone(),
                            lane_index: body.lane_index,
                            lane_count: body.lane_count,
                            origin_node_id: "mock-local".into(),
                            service_tag: body.service_tag.clone(),
                            mode: resp_mode,
                            cipher: body.cipher,
                            channel_binding_hex: accept_cb,
                            attach_endpoint: format!("tcp://{accept_addr}"),
                            attach_ticket: accept_ticket,
                            attach_timeout_ms: 5_000,
                            route_generation,
                        },
                    });
                    st.trunk_accept_notify.notify_waiters();
                    format!("tcp://{dial_addr}")
                } else {
                    let dial_ln = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
                        .await
                        .expect("bind mock dial loopback adapter");
                    let dial_addr = dial_ln.local_addr().unwrap();
                    let fid_bg = flow_id.clone();
                    let dt_bg = dial_ticket.clone();
                    let mut rx_bg = cancel_rx.clone();
                    tokio::spawn(async move {
                        if let Ok(mut s_dial) = mock_accept_loopback_hmac_stream(
                            dial_ln,
                            &fid_bg,
                            &dt_bg,
                            tamper_mac,
                        )
                        .await
                            && let Some(target_addr) = forward_target
                            && let Ok(mut outbound) = TcpStream::connect(target_addr).await
                        {
                            tokio::select! {
                                biased;
                                _ = rx_bg.changed() => {}
                                _ = tokio::io::copy_bidirectional(&mut s_dial, &mut outbound) => {}
                            }
                        }
                    });
                    format!("tcp://{dial_addr}")
                };

                json_resp(
                    200,
                    &DialTrunkResponse {
                        flow_id,
                        attach_endpoint,
                        attach_ticket: dial_ticket,
                        route_generation,
                        effective_chain: vec!["mock-local".into(), body.dst_node_id],
                        mode: resp_mode,
                        cipher: body.cipher,
                        channel_binding_hex: cb_hex,
                        attach_timeout_ms: 5_000,
                    },
                )
            }
            ("POST", "/v1/trunk/accept") => {
                let body: AcceptTrunkRequest = match serde_json::from_slice(&req.body) {
                    Ok(b) => b,
                    Err(e) => return err_resp(400, "invalid_json", &e.to_string()),
                };
                let wait = Duration::from_millis(body.wait_timeout_ms.clamp(50, 5_000));
                let deadline = Instant::now() + wait;
                loop {
                    let notify = {
                        let mut st = state.lock().await;
                        if let Some(pos) = st
                            .trunk_pending_accepts
                            .iter()
                            .position(|p| p.service_tag == body.service_tag)
                        {
                            let pending = st.trunk_pending_accepts.remove(pos);
                            return json_resp(200, &pending.response);
                        }
                        Arc::clone(&st.trunk_accept_notify)
                    };
                    let Some(rem) = remaining_until(deadline) else {
                        return err_resp(408, "trunk_unavailable", "accept wait timed out");
                    };
                    let _ = tokio::time::timeout(rem, notify.notified()).await;
                }
            }
            ("DELETE", path) if path.starts_with("/v1/trunk/flows/") => {
                let flow_id = path["/v1/trunk/flows/".len()..].to_owned();
                let delay = state.lock().await.trunk_cancel_delay;
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                let mut st = state.lock().await;
                if let Some((status, ref code, ref msg)) = st.trunk_cancel_error {
                    return err_resp(status, code, msg);
                }
                st.trunk_cancelled_flows.push(flow_id.clone());
                let removed = if let Some(cancel) = st.trunk_active_flows.remove(&flow_id) {
                    let _ = cancel.send(true);
                    true
                } else {
                    false
                };
                if removed {
                    json_resp(
                        200,
                        &DeleteResourceResponse {
                            resource_id: flow_id,
                            removed: true,
                        },
                    )
                } else {
                    err_resp(404, "flow_not_found", "flow not found")
                }
            }
            _ => err_resp(404, "not_found", "unknown route"),
        }
    }

    async fn mock_accept_loopback_hmac_stream(
        listener: TcpListener,
        expected_flow_id: &str,
        attach_ticket: &str,
        tamper_server_mac: bool,
    ) -> Result<TcpStream, std::io::Error> {
        let (mut stream, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "accept timeout"))??;
        let mut server_nonce = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut server_nonce);
        stream.write_all(&server_nonce).await?;
        stream.flush().await?;

        let mut req = [0u8; 96];
        stream.read_exact(&mut req).await?;
        let flow_id = std::str::from_utf8(&req[0..32]).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "non-utf8 flow_id")
        })?;
        if flow_id != expected_flow_id {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "flow_id mismatch",
            ));
        }
        let mut client_nonce = [0u8; 32];
        client_nonce.copy_from_slice(&req[32..64]);
        let mut client_mac = [0u8; 32];
        client_mac.copy_from_slice(&req[64..96]);
        let key = derive_loopback_hmac_key(attach_ticket);
        let expected_client_mac = compute_loopback_challenge_mac(
            &key,
            LOOPBACK_CLIENT_DOMAIN,
            flow_id,
            &server_nonce,
            &client_nonce,
        );
        if !ct_eq_32(&client_mac, &expected_client_mac) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "client mac mismatch",
            ));
        }
        let mut server_mac = compute_loopback_challenge_mac(
            &key,
            LOOPBACK_SERVER_DOMAIN,
            flow_id,
            &server_nonce,
            &client_nonce,
        );
        if tamper_server_mac {
            server_mac[0] ^= 0x01;
        }
        stream.write_all(&server_mac).await?;
        stream.flush().await?;
        if tamper_server_mac {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "injected tampered server_mac",
            ));
        }
        Ok(stream)
    }

    #[cfg(unix)]
    async fn mock_accept_uds_attach_stream(
        listener: UnixListener,
        expected_ticket: &str,
    ) -> Result<UnixStream, std::io::Error> {
        let (mut stream, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "uds accept timeout"))??;
        let expected = format!("{UDS_ATTACH_PREFIX}{expected_ticket}\n");
        let mut buf = vec![0u8; expected.len()];
        stream.read_exact(&mut buf).await?;
        if buf != expected.as_bytes() {
            let _ = stream.write_all(b"ERR").await;
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "uds ticket mismatch",
            ));
        }
        stream.write_all(UDS_ATTACH_OK).await?;
        stream.flush().await?;
        Ok(stream)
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
            Some(("berth-route-a".into(), Duration::from_millis(900)));

        let b_a = Arc::clone(&bridge);
        let route_a_done = Arc::new(AtomicBool::new(false));
        let route_a_done_bg = Arc::clone(&route_a_done);
        let task_a = tokio::spawn(async move {
            let res = b_a
                .ensure_tcp_route(
                    "berth-route-a",
                    "node-a",
                    "127.0.0.1:42001",
                    LinkDirection::Unidirectional,
                    NetworkScope::PublicInternet,
                )
                .await;
            route_a_done_bg.store(true, Ordering::Release);
            res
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
            !route_a_done.load(Ordering::Acquire) && elapsed_b < Duration::from_millis(550),
            "unrelated route B waited {elapsed_b:?} behind stalled route A (route_a_done={})",
            route_a_done.load(Ordering::Acquire)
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

    #[tokio::test]
    async fn carrier_resolve_happy_path_applies_egress_if_and_scope() {
        #[cfg(unix)]
        let server = MockFabricServer::start_unix(Some("carrier-tok"), 60).await;
        #[cfg(not(unix))]
        let server = MockFabricServer::start_tcp(Some("carrier-tok"), 60).await;

        let (echo_addr, hits, stop_echo) = spawn_echo_server().await;
        let selected_path = FibPath {
            next_hop_node_id: "po0-hk".into(),
            next_hop_ip: "10.42.2.114".into(),
            egress_if: Some("eth1".into()),
            scope: NetworkScope::PrivateIntranet,
            carrier_tier: CarrierTier::Tier1Cable,
            carrier_name: "CCN-GD-HK".into(),
            full_chain: vec!["po0-gz".into(), "po0-hk".into()],
            est_rtt_ms: 7.1,
            priority: 10,
            backup_only: false,
            healthy: true,
        };
        server.state.lock().await.resolve_response = Some(CarrierResolveResponse {
            matched_dst_node_id: "po0-hk".into(),
            used_default: false,
            enforcement_mode: RoutingEnforcementMode::Enforce,
            selected: Some(selected_path.clone()),
            primary: Some(selected_path.clone()),
            backups: Vec::new(),
            failover_active: false,
            direct_allowed: true,
            recommended_chain: vec!["po0-gz".into(), "po0-hk".into()],
            reason: "primary CCN intranet path healthy".into(),
        });

        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                auth_token: "carrier-tok".into(),
                source_node_id: Some("po0-gz".into()),
                ..Default::default()
            },
            1,
            "PO0(GZ)",
            Duration::from_secs(2),
            Duration::from_millis(200),
        )
        .await
        .expect("bridge started");

        // Direct `resolve_carrier_route` returns the exact contract v1 response.
        let direct_resolved = bridge
            .resolve_carrier_route(Some("po0-hk"), Some("10.42.2.114"))
            .await
            .expect("carrier FIB resolved");
        assert_eq!(direct_resolved.matched_dst_node_id, "po0-hk");
        assert_eq!(
            direct_resolved.enforcement_mode,
            RoutingEnforcementMode::Enforce
        );
        assert!(!direct_resolved.failover_active);
        assert_eq!(direct_resolved.selected.as_ref(), Some(&selected_path));

        // Verify snake_case wire serialization of enums against contract.md v1.
        let encoded = serde_json::to_value(&direct_resolved).unwrap();
        assert_eq!(encoded["enforcement_mode"], "enforce");
        assert_eq!(encoded["selected"]["carrier_tier"], "tier1_cable");
        assert_eq!(encoded["selected"]["scope"], "private_intranet");

        // Registering a Berth inter-node tunnel leg refines PublicInternet -> PrivateIntranet
        // and propagates `egress_if = Some("eth1")` onto `RegisterRouteRequest`.
        let mut stream = dial_tcp_with_fallback(
            Some(&bridge),
            "berth-hop-1-to-3",
            "po0-hk",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect("dial via carrier-refined fabric route");
        assert_ne!(stream.peer_addr().unwrap(), echo_addr);
        stream.write_all(b"ccn-ok").await.unwrap();
        let mut reply = [0u8; 6];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ccn-ok");
        assert_eq!(hits.load(Ordering::Relaxed), 1);

        {
            let st = server.state.lock().await;
            let resolve_req = st.last_resolve_req.as_ref().expect("resolve queried");
            assert_eq!(resolve_req.dst_node_id.as_deref(), Some("po0-hk"));
            assert_eq!(resolve_req.dst_ip.as_deref(), Some("127.0.0.1"));
            assert_eq!(
                resolve_req.business_id.as_deref(),
                Some(DEFAULT_FABRIC_BUSINESS_ID)
            );
            assert!(!resolve_req.operator_override);
            assert!(resolve_req.allow_backup_only);

            let route_req = st.last_route_req.as_ref().expect("route registered");
            assert_eq!(route_req.egress_if.as_deref(), Some("eth1"));
            assert_eq!(route_req.network_scope, NetworkScope::PrivateIntranet);
            assert!(!route_req.operator_override);
            assert_eq!(route_req.routing_mode, RouteRoutingMode::AutoCarrier);
            assert_eq!(
                route_req.eligible_links[0].scope,
                NetworkScope::PrivateIntranet
            );

            let raw = st.last_route_raw_json.as_ref().expect("raw JSON captured");
            assert_eq!(raw["operator_override"], false);
            assert_eq!(raw["routing_mode"], "auto_carrier");
        }

        bridge.shutdown().await;
        server.stop().await;
        let _ = stop_echo.send(true);
    }

    #[tokio::test]
    async fn carrier_resolve_failover_active_selects_backup_and_enforces_multihop_detour() {
        #[cfg(unix)]
        let server = MockFabricServer::start_unix(Some("failover-tok"), 60).await;
        #[cfg(not(unix))]
        let server = MockFabricServer::start_tcp(Some("failover-tok"), 60).await;

        let (echo_addr, hits, stop_echo) = spawn_echo_server().await;
        let unhealthy_primary = FibPath {
            next_hop_node_id: "po0-hk".into(),
            next_hop_ip: echo_addr.ip().to_string(),
            egress_if: Some("eth1".into()),
            scope: NetworkScope::PrivateIntranet,
            carrier_tier: CarrierTier::Tier1Cable,
            carrier_name: "CCN".into(),
            full_chain: vec!["po0-gz".into(), "po0-hk".into()],
            est_rtt_ms: 7.1,
            priority: 10,
            backup_only: false,
            healthy: false,
        };
        let same_hop_backup = FibPath {
            next_hop_node_id: "po0-hk".into(),
            next_hop_ip: echo_addr.ip().to_string(),
            egress_if: Some("eth2".into()),
            scope: NetworkScope::PublicInternet,
            carrier_tier: CarrierTier::Tier2LocalIx,
            carrier_name: "Backup-Egress".into(),
            full_chain: vec!["po0-gz".into(), "po0-hk".into()],
            est_rtt_ms: 19.0,
            priority: 20,
            backup_only: false,
            healthy: true,
        };
        server.state.lock().await.resolve_response = Some(CarrierResolveResponse {
            matched_dst_node_id: "po0-hk".into(),
            used_default: false,
            enforcement_mode: RoutingEnforcementMode::Enforce,
            selected: Some(same_hop_backup.clone()),
            primary: Some(unhealthy_primary),
            backups: vec![same_hop_backup.clone()],
            failover_active: true,
            direct_allowed: true,
            recommended_chain: same_hop_backup.full_chain.clone(),
            reason: "primary eth1 link unhealthy; failing over to backup interface eth2".into(),
        });

        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                auth_token: "failover-tok".into(),
                source_node_id: Some("po0-gz".into()),
                ..Default::default()
            },
            3,
            "PO0(GZ)",
            Duration::from_secs(2),
            Duration::from_millis(200),
        )
        .await
        .expect("bridge started");

        // 1. Same-hop backup failover (`direct_allowed: true`, same next_hop_ip): applies backup's
        //    egress_if (`eth2`) and scope (`PublicInternet`) and keeps traffic flowing seamlessly!
        let mut stream = dial_tcp_with_fallback(
            Some(&bridge),
            "berth-hop-3-to-15",
            "po0-hk",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PrivateIntranet,
            Duration::from_secs(2),
        )
        .await
        .expect("same-hop failover backup dial must succeed seamlessly");
        assert_ne!(stream.peer_addr().unwrap(), echo_addr);
        stream.write_all(b"backup-ok").await.unwrap();
        let mut reply = [0u8; 9];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"backup-ok");
        assert_eq!(hits.load(Ordering::Relaxed), 1);

        {
            let st = server.state.lock().await;
            let route_req = st.last_route_req.as_ref().expect("route registered");
            assert_eq!(route_req.egress_if.as_deref(), Some("eth2"));
            assert_eq!(route_req.network_scope, NetworkScope::PublicInternet);
            assert_eq!(
                route_req.eligible_links[0].scope,
                NetworkScope::PublicInternet
            );
        }

        // 2. Multi-hop detour failover under `Enforce` mode (`!direct_allowed` AND backup
        //    `next_hop_ip` differs from target_addr IP): MUST NOT silently dial the forbidden
        //    direct IP; returns PermissionDenied carrying `recommended_chain` for Berth replanning!
        let multihop_backup = FibPath {
            next_hop_node_id: "datawave-hk".into(),
            next_hop_ip: "82.22.31.180".into(),
            egress_if: Some("eth2".into()),
            scope: NetworkScope::PublicInternet,
            carrier_tier: CarrierTier::Tier2LocalIx,
            carrier_name: "DataWave-HK".into(),
            full_chain: vec!["po0-hk".into(), "datawave-hk".into(), "legend-sg".into()],
            est_rtt_ms: 33.0,
            priority: 20,
            backup_only: false,
            healthy: true,
        };
        server.state.lock().await.resolve_response = Some(CarrierResolveResponse {
            matched_dst_node_id: "legend-sg".into(),
            used_default: false,
            enforcement_mode: RoutingEnforcementMode::Enforce,
            selected: Some(multihop_backup.clone()),
            primary: None,
            backups: vec![multihop_backup.clone()],
            failover_active: true,
            direct_allowed: false,
            recommended_chain: multihop_backup.full_chain.clone(),
            reason: "primary next_hop hyonix-hk unhealthy; detour via datawave-hk required".into(),
        });

        let detour_err = dial_tcp_with_fallback(
            Some(&bridge),
            "berth-hop-3-to-19",
            "legend-sg",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect_err("Enforce multi-hop detour must reject direct dial instead of bypassing");
        assert_eq!(detour_err.kind(), std::io::ErrorKind::PermissionDenied);
        let typed = detour_err
            .get_ref()
            .and_then(|e| e.downcast_ref::<FabricDialError>())
            .expect("error must wrap FabricDialError");
        match typed {
            FabricDialError::CarrierPolicyRejected {
                recommended_chain, ..
            } => {
                assert_eq!(
                    recommended_chain,
                    &vec!["po0-hk".to_owned(), "datawave-hk".to_owned(), "legend-sg".to_owned()]
                );
            }
            other => panic!("expected CarrierPolicyRejected, got {other:?}"),
        }
        assert_eq!(
            hits.load(Ordering::Relaxed),
            1,
            "forbidden direct IP must NOT be dialed on multi-hop detour rejection"
        );

        bridge.shutdown().await;
        server.stop().await;
        let _ = stop_echo.send(true);
    }

    #[tokio::test]
    async fn operator_override_propagates_to_register_route_and_bypasses_carrier_block() {
        #[cfg(unix)]
        let server = MockFabricServer::start_unix(Some("override-tok"), 60).await;
        #[cfg(not(unix))]
        let server = MockFabricServer::start_tcp(Some("override-tok"), 60).await;

        let (echo_addr, hits, stop_echo) = spawn_echo_server().await;
        server.state.lock().await.enforce_carrier_block_without_override = true;

        // Verify YAML & env override helpers default to false and accept true cleanly.
        let mut parsed_cfg: FabricIntegrationConfig =
            serde_yaml::from_str("operator_override: true\n").unwrap();
        assert!(parsed_cfg.operator_override);
        parsed_cfg.apply_operator_override_env(Some("false"));
        assert!(!parsed_cfg.operator_override);
        parsed_cfg.apply_operator_override_env(Some("true"));
        assert!(parsed_cfg.operator_override);

        // 1. Default (`operator_override: false`) sends `auto_carrier` and receives HTTP 403
        //    `carrier_policy_rejected`: `dial_tcp_with_fallback` MUST return PermissionDenied
        //    and NEVER silently direct-dial `echo_addr`!
        let auto_bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                auth_token: "override-tok".into(),
                ..Default::default()
            },
            3,
            "PO0(HK)",
            Duration::from_secs(2),
            Duration::from_millis(200),
        )
        .await
        .expect("auto bridge started");
        assert!(!auto_bridge.operator_override_enabled());
        let blocked = dial_tcp_with_fallback(
            Some(&auto_bridge),
            "berth-pinned-override",
            "hyonix-sg",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect_err("403 carrier_policy_rejected must NOT silently direct-dial forbidden IP");
        assert_eq!(blocked.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(
            blocked
                .get_ref()
                .and_then(|e| e.downcast_ref::<FabricDialError>())
                .is_some(),
            "PermissionDenied must carry typed FabricDialError"
        );
        assert_eq!(
            hits.load(Ordering::Relaxed),
            0,
            "forbidden target must receive ZERO direct connections"
        );
        assert!(
            auto_bridge.is_registered().await,
            "carrier policy rejection must not tear down the business lease"
        );
        {
            let st = server.state.lock().await;
            let raw = st.last_route_raw_json.as_ref().expect("raw JSON captured");
            assert_eq!(raw["operator_override"], false);
            assert_eq!(raw["routing_mode"], "auto_carrier");
        }
        auto_bridge.shutdown().await;

        // 2. Explicit `operator_override: true` propagates `operator_override: true` and
        //    `routing_mode: "manual_override"` so operator-pinned links ALWAYS succeed!
        let override_bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                auth_token: "override-tok".into(),
                operator_override: true,
                ..Default::default()
            },
            3,
            "PO0(HK)",
            Duration::from_secs(2),
            Duration::from_millis(200),
        )
        .await
        .expect("override bridge started");
        assert!(override_bridge.operator_override_enabled());

        let mut stream = dial_tcp_with_fallback(
            Some(&override_bridge),
            "berth-pinned-override",
            "hyonix-sg",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect("operator_override route must bypass carrier block and connect via fabricd");
        assert_ne!(stream.peer_addr().unwrap(), echo_addr);
        stream.write_all(b"override").await.unwrap();
        let mut reply = [0u8; 8];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"override");
        assert_eq!(hits.load(Ordering::Relaxed), 1);

        {
            let st = server.state.lock().await;
            let route_req = st.last_route_req.as_ref().expect("route registered");
            assert!(route_req.operator_override);
            assert_eq!(route_req.routing_mode, RouteRoutingMode::ManualOverride);
            let raw = st.last_route_raw_json.as_ref().expect("raw JSON captured");
            assert_eq!(raw["operator_override"], true);
            assert_eq!(raw["routing_mode"], "manual_override");
        }

        override_bridge.shutdown().await;
        server.stop().await;
        let _ = stop_echo.send(true);
    }

    #[tokio::test]
    async fn carrier_policy_rejected_403_denies_direct_while_404_and_unreachable_fallback_zero_spof() {
        #[cfg(unix)]
        let server = MockFabricServer::start_unix(Some("p0-tok"), 60).await;
        #[cfg(not(unix))]
        let server = MockFabricServer::start_tcp(Some("p0-tok"), 60).await;

        let (echo_addr, hits, stop_echo) = spawn_echo_server().await;
        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                auth_token: "p0-tok".into(),
                ..Default::default()
            },
            3,
            "PO0(HK)",
            Duration::from_secs(2),
            Duration::from_millis(200),
        )
        .await
        .expect("bridge started");

        // 1. Explicit `403 carrier_policy_rejected` on `POST /v1/routes/register`:
        //    MUST return PermissionDenied and MUST NOT dial `echo_addr` directly!
        server.state.lock().await.reject_routes_with = Some((
            403,
            "carrier_policy_rejected".into(),
            "forbidden public IP; route via Hyonix(HK)".into(),
        ));
        let err = dial_tcp_with_fallback(
            Some(&bridge),
            "berth-p0-403",
            "hyonix-sg",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect_err("403 carrier_policy_rejected must return PermissionDenied");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(
            hits.load(Ordering::Relaxed),
            0,
            "403 carrier_policy_rejected must never fall back to direct dial"
        );

        // 2. Explicit `404 not_found` on `POST /v1/routes/register` (unsupported endpoint):
        //    retains Zero-SPOF direct fallback!
        server.state.lock().await.reject_routes_with = Some((
            404,
            "not_found".into(),
            "endpoint unsupported on legacy daemon".into(),
        ));
        let mut s_404 = dial_tcp_with_fallback(
            Some(&bridge),
            "berth-p0-404",
            "hyonix-sg",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect("404 unsupported endpoint must keep Zero-SPOF direct fallback");
        assert_eq!(s_404.peer_addr().unwrap(), echo_addr);
        s_404.write_all(b"z404").await.unwrap();
        let mut buf = [0u8; 4];
        s_404.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"z404");
        assert_eq!(hits.load(Ordering::Relaxed), 1);

        // 3. `fabricd` unreachable / stopped: retains Zero-SPOF direct fallback!
        server.stop().await;
        let mut s_down = dial_tcp_with_fallback(
            Some(&bridge),
            "berth-p0-down",
            "hyonix-sg",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect("unreachable fabricd must keep Zero-SPOF direct fallback");
        assert_eq!(s_down.peer_addr().unwrap(), echo_addr);
        s_down.write_all(b"down").await.unwrap();
        s_down.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"down");
        assert_eq!(hits.load(Ordering::Relaxed), 2);

        bridge.shutdown().await;
        let _ = stop_echo.send(true);
    }

    #[tokio::test]
    async fn cached_route_invalidates_on_primary_drain_generation_bump_and_ttl_recheck() {
        #[cfg(unix)]
        let server = MockFabricServer::start_unix(Some("cache-tok"), 60).await;
        #[cfg(not(unix))]
        let server = MockFabricServer::start_tcp(Some("cache-tok"), 60).await;

        let (echo_addr, hits, stop_echo) = spawn_echo_server().await;

        let primary_path = FibPath {
            next_hop_node_id: "po0-hk".into(),
            next_hop_ip: echo_addr.ip().to_string(),
            egress_if: Some("eth1".into()),
            scope: NetworkScope::PrivateIntranet,
            carrier_tier: CarrierTier::Tier1Cable,
            carrier_name: "CCN-GD-HK".into(),
            full_chain: vec!["po0-gz".into(), "po0-hk".into()],
            est_rtt_ms: 7.0,
            priority: 10,
            backup_only: false,
            healthy: true,
        };
        let mut neighbors_gen1 = BTreeMap::new();
        neighbors_gen1.insert(
            "po0-hk".to_owned(),
            NeighborHealthState {
                peer_node_id: "po0-hk".into(),
                healthy: true,
                consecutive_failures: 0,
                consecutive_successes: 3,
                last_rtt_ms: Some(7.0),
                ewma_rtt_ms: Some(7.0),
                degraded: false,
                consecutive_high_rtt: 0,
                consecutive_timeouts: 0,
                last_checked_unix: Some(1_700_000_000),
                manual_drain: false,
                probe_addr: Some(echo_addr.to_string()),
                last_error: None,
            },
        );
        {
            let mut st = server.state.lock().await;
            st.routing_health = Some(RoutingHealthResponse {
                local_node_id: "po0-gz".into(),
                table_configured: true,
                generation: 1,
                neighbors: neighbors_gen1,
            });
            st.resolve_response = Some(CarrierResolveResponse {
                matched_dst_node_id: "po0-hk".into(),
                used_default: false,
                enforcement_mode: RoutingEnforcementMode::Enforce,
                selected: Some(primary_path.clone()),
                primary: Some(primary_path.clone()),
                backups: Vec::new(),
                failover_active: false,
                direct_allowed: true,
                recommended_chain: primary_path.full_chain.clone(),
                reason: "primary healthy".into(),
            });
        }

        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                auth_token: "cache-tok".into(),
                source_node_id: Some("po0-gz".into()),
                ..Default::default()
            },
            1,
            "PO0(GZ)",
            Duration::from_secs(2),
            Duration::from_millis(200),
        )
        .await
        .expect("bridge started");

        // 1. Cold dial registers and caches primary route (`eth1`, PrivateIntranet).
        let mut s1 = dial_tcp_with_fallback(
            Some(&bridge),
            "berth-hop-1-to-3",
            "po0-hk",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect("initial primary dial via fabricd");
        assert_ne!(s1.peer_addr().unwrap(), echo_addr);
        s1.write_all(b"p1").await.unwrap();
        let mut b2 = [0u8; 2];
        s1.read_exact(&mut b2).await.unwrap();
        assert_eq!(&b2, b"p1");
        assert_eq!(bridge.active_route_count().await, 1);
        assert_eq!(server.state.lock().await.register_route_calls, 1);

        // Second dial hits cache cleanly without re-registering.
        let mut s2 = dial_tcp_with_fallback(
            Some(&bridge),
            "berth-hop-1-to-3",
            "po0-hk",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect("cached primary dial via fabricd");
        s2.write_all(b"p2").await.unwrap();
        s2.read_exact(&mut b2).await.unwrap();
        assert_eq!(&b2, b"p2");
        assert_eq!(server.state.lock().await.register_route_calls, 1);
        assert_eq!(hits.load(Ordering::Relaxed), 2);

        // 2. Drain primary neighbor (`manual_drain = true`) + bump routing table generation 1 -> 2,
        //    and switch `resolve` to Enforce multi-hop detour via backup `yuntu-hk`.
        let detour_backup = FibPath {
            next_hop_node_id: "yuntu-hk".into(),
            next_hop_ip: "149.104.6.127".into(),
            egress_if: Some("eth0".into()),
            scope: NetworkScope::PublicInternet,
            carrier_tier: CarrierTier::Tier3Backup,
            carrier_name: "Yuntu-HK".into(),
            full_chain: vec!["po0-gz".into(), "yuntu-hk".into(), "po0-hk".into()],
            est_rtt_ms: 28.0,
            priority: 30,
            backup_only: true,
            healthy: true,
        };
        {
            let mut st = server.state.lock().await;
            let health = st.routing_health.as_mut().unwrap();
            health.generation = 2;
            health.neighbors.get_mut("po0-hk").unwrap().manual_drain = true;
            st.resolve_response = Some(CarrierResolveResponse {
                matched_dst_node_id: "po0-hk".into(),
                used_default: false,
                enforcement_mode: RoutingEnforcementMode::Enforce,
                selected: Some(detour_backup.clone()),
                primary: Some(FibPath {
                    healthy: false,
                    ..primary_path.clone()
                }),
                backups: vec![detour_backup.clone()],
                failover_active: true,
                direct_allowed: false,
                recommended_chain: detour_backup.full_chain.clone(),
                reason: "primary neighbor po0-hk drained; detour via yuntu-hk".into(),
            });
        }

        // Health/generation refresh MUST invalidate & unregister the stale cached route immediately!
        assert_eq!(bridge.refresh_carrier_routing_state().await, Some(true));
        assert_eq!(
            bridge.active_route_count().await,
            0,
            "draining primary / bumping generation must evict stale cached routes"
        );
        assert_eq!(
            server.state.lock().await.unregister_route_calls.len(),
            1,
            "evicted stale route must be unregistered on fabricd"
        );

        // Next dial MUST NOT reuse the stale route or direct-dial the drained primary IP!
        let err = dial_tcp_with_fallback(
            Some(&bridge),
            "berth-hop-1-to-3",
            "po0-hk",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect_err("drained primary requiring multi-hop detour must return PermissionDenied");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(
            hits.load(Ordering::Relaxed),
            2,
            "stale/drained primary must receive zero direct connections"
        );
        match err
            .get_ref()
            .and_then(|e| e.downcast_ref::<FabricDialError>())
            .expect("typed FabricDialError")
        {
            FabricDialError::CarrierPolicyRejected {
                recommended_chain, ..
            } => {
                assert_eq!(
                    recommended_chain,
                    &vec!["po0-gz".to_owned(), "yuntu-hk".to_owned(), "po0-hk".to_owned()]
                );
            }
            other => panic!("expected CarrierPolicyRejected, got {other:?}"),
        }

        // 3. Per-route TTL recheck (even without `/v1/routing/health` generation bump):
        //    re-establish primary, expire TTL, switch `resolve` to same-IP backup interface `eth2`
        //    (`failover_active = true`, `direct_allowed = true`), and verify automatic re-register!
        bridge.set_carrier_recheck_ttl_for_test(Duration::from_millis(40));
        server.state.lock().await.resolve_response = Some(CarrierResolveResponse {
            matched_dst_node_id: "po0-hk".into(),
            used_default: false,
            enforcement_mode: RoutingEnforcementMode::Enforce,
            selected: Some(primary_path.clone()),
            primary: Some(primary_path.clone()),
            backups: Vec::new(),
            failover_active: false,
            direct_allowed: true,
            recommended_chain: primary_path.full_chain.clone(),
            reason: "primary recovered".into(),
        });
        let s3 = dial_tcp_with_fallback(
            Some(&bridge),
            "berth-hop-1-to-3",
            "po0-hk",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect("recovered primary route");
        assert_ne!(s3.peer_addr().unwrap(), echo_addr);
        let reg_calls_before_ttl = server.state.lock().await.register_route_calls;
        assert_eq!(
            server
                .state
                .lock()
                .await
                .last_route_req
                .as_ref()
                .unwrap()
                .egress_if
                .as_deref(),
            Some("eth1")
        );

        // Switch `resolve` to backup interface `eth2` without changing routing_health generation.
        let same_ip_backup = FibPath {
            next_hop_node_id: "po0-hk".into(),
            next_hop_ip: echo_addr.ip().to_string(),
            egress_if: Some("eth2".into()),
            scope: NetworkScope::PublicInternet,
            carrier_tier: CarrierTier::Tier2LocalIx,
            carrier_name: "Backup-Eth2".into(),
            full_chain: vec!["po0-gz".into(), "po0-hk".into()],
            est_rtt_ms: 15.0,
            priority: 20,
            backup_only: false,
            healthy: true,
        };
        server.state.lock().await.resolve_response = Some(CarrierResolveResponse {
            matched_dst_node_id: "po0-hk".into(),
            used_default: false,
            enforcement_mode: RoutingEnforcementMode::Enforce,
            selected: Some(same_ip_backup.clone()),
            primary: Some(FibPath {
                healthy: false,
                ..primary_path
            }),
            backups: vec![same_ip_backup.clone()],
            failover_active: true,
            direct_allowed: true,
            recommended_chain: same_ip_backup.full_chain.clone(),
            reason: "eth1 unhealthy; failover to eth2".into(),
        });
        tokio::time::sleep(Duration::from_millis(65)).await;

        let s4 = dial_tcp_with_fallback(
            Some(&bridge),
            "berth-hop-1-to-3",
            "po0-hk",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect("TTL recheck must invalidate stale eth1 route and re-register eth2 backup");
        assert_ne!(s4.peer_addr().unwrap(), echo_addr);
        {
            let st = server.state.lock().await;
            assert_eq!(
                st.register_route_calls,
                reg_calls_before_ttl + 1,
                "TTL recheck with changed failover egress_if must re-register route"
            );
            let req = st.last_route_req.as_ref().unwrap();
            assert_eq!(req.egress_if.as_deref(), Some("eth2"));
            assert_eq!(req.network_scope, NetworkScope::PublicInternet);
        }

        bridge.shutdown().await;
        server.stop().await;
        let _ = stop_echo.send(true);
    }

    #[tokio::test]
    async fn carrier_resolve_404_and_unconfigured_table_gracefully_fallback_zero_spof() {
        #[cfg(unix)]
        let server = MockFabricServer::start_unix(Some("legacy-tok"), 60).await;
        #[cfg(not(unix))]
        let server = MockFabricServer::start_tcp(Some("legacy-tok"), 60).await;

        let (echo_addr, hits, stop_echo) = spawn_echo_server().await;

        // 1. Older `fabricd`: `resolve_response == None` -> returns HTTP 404 (`not_found`).
        let legacy_bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                auth_token: "legacy-tok".into(),
                ..Default::default()
            },
            5,
            "Hyonix(HK)",
            Duration::from_secs(2),
            Duration::from_millis(200),
        )
        .await
        .expect("legacy bridge started");

        assert!(
            legacy_bridge
                .resolve_carrier_route(Some("hyonix-sg"), Some("178.173.239.234"))
                .await
                .is_none(),
            "404 from older fabricd must cleanly return None"
        );
        assert_eq!(server.state.lock().await.resolve_calls, 1);

        // Subsequent calls short-circuit without spamming 404s, and route registration succeeds!
        let mut stream = dial_tcp_with_fallback(
            Some(&legacy_bridge),
            "berth-hop-5-to-7",
            "hyonix-sg",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect("dial via legacy fabricd must succeed with zero SPOF");
        assert_ne!(stream.peer_addr().unwrap(), echo_addr);
        stream.write_all(b"legacy").await.unwrap();
        let mut reply = [0u8; 6];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"legacy");
        assert_eq!(hits.load(Ordering::Relaxed), 1);
        {
            let st = server.state.lock().await;
            assert_eq!(
                st.resolve_calls, 1,
                "after 404 not_found, subsequent routes must not spam /v1/routing/resolve"
            );
            let route_req = st.last_route_req.as_ref().expect("route registered");
            assert_eq!(route_req.egress_if, None);
            assert_eq!(route_req.network_scope, NetworkScope::PublicInternet);
        }
        legacy_bridge.shutdown().await;

        // 2. Modern `fabricd` with unconfigured carrier table (`enforcement_mode: Disabled`,
        //    `selected/primary: None`, `backups: []`, matching real `fabricd` reconcilers.rs):
        //    returns `None` cleanly and keeps forwarding with caller defaults.
        server.state.lock().await.resolve_response = Some(CarrierResolveResponse {
            matched_dst_node_id: "hyonix-sg".into(),
            used_default: false,
            enforcement_mode: RoutingEnforcementMode::Disabled,
            selected: None,
            primary: None,
            backups: Vec::new(),
            failover_active: false,
            direct_allowed: true,
            recommended_chain: Vec::new(),
            reason: "carrier routing table not configured; direct routing allowed".into(),
        });
        let unconfigured_bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                auth_token: "legacy-tok".into(),
                ..Default::default()
            },
            5,
            "Hyonix(HK)",
            Duration::from_secs(2),
            Duration::from_millis(200),
        )
        .await
        .expect("unconfigured bridge started");

        assert!(
            unconfigured_bridge
                .resolve_carrier_route(Some("hyonix-sg"), Some("178.173.239.234"))
                .await
                .is_none(),
            "table_configured == false must cleanly return None"
        );
        let listen = unconfigured_bridge
            .ensure_tcp_route(
                "berth-unconfigured-route",
                "hyonix-sg",
                &echo_addr.to_string(),
                LinkDirection::Unidirectional,
                NetworkScope::PublicInternet,
            )
            .await
            .expect("route registration must succeed when table_configured == false");
        assert_ne!(listen, echo_addr);

        unconfigured_bridge.shutdown().await;
        server.stop().await;
        let _ = stop_echo.send(true);
    }

    #[tokio::test]
    async fn tcp_nodelay_and_keepalive_enabled_on_fabric_and_direct_sockets() {
        let server = MockFabricServer::start_tcp(Some("tune-tok"), 60).await;
        let (echo_addr, _hits, stop_echo) = spawn_echo_server().await;

        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                auth_token: "tune-tok".into(),
                ..Default::default()
            },
            7,
            "tune-node",
            Duration::from_secs(2),
            Duration::from_millis(200),
        )
        .await
        .expect("bridge started");

        // 1. fabricd-backed loopback socket must have TCP_NODELAY = true and SO_KEEPALIVE = true.
        let dialed_fabric = dial_tcp_with_fallback_tracked(
            Some(&bridge),
            "berth-tune-fabric",
            "berth-node-15",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PrivateIntranet,
            Duration::from_secs(2),
        )
        .await
        .expect("dial via fabricd");
        assert!(dialed_fabric.via_fabric());
        assert_eq!(
            dialed_fabric.stream.peer_addr().unwrap().ip(),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
        assert!(dialed_fabric.stream.nodelay().unwrap());
        assert!(SockRef::from(&dialed_fabric.stream).keepalive().unwrap());

        // 2. Direct fallback socket must also have TCP_NODELAY = true and SO_KEEPALIVE = true.
        let dialed_direct = dial_tcp_with_fallback_tracked(
            None,
            "berth-tune-direct",
            "berth-node-15",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect("dial direct");
        assert!(!dialed_direct.via_fabric());
        assert_eq!(dialed_direct.stream.peer_addr().unwrap(), echo_addr);
        assert!(dialed_direct.stream.nodelay().unwrap());
        assert!(SockRef::from(&dialed_direct.stream).keepalive().unwrap());

        bridge.shutdown().await;
        server.stop().await;
        let _ = stop_echo.send(true);
    }

    #[tokio::test]
    async fn loopback_only_bind_enforcement_for_outbound_fabric_routes_and_listeners() {
        use crate::config::normalize_listen_addr;
        use crate::mgmt_entry::MgmtEntryProxy;
        use ed25519_dalek::SigningKey;

        let server = MockFabricServer::start_tcp(Some("lo-tok"), 60).await;
        let (echo_addr, hits, stop_echo) = spawn_echo_server().await;

        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                auth_token: "lo-tok".into(),
                ..Default::default()
            },
            7,
            "sec-node",
            Duration::from_secs(2),
            Duration::from_millis(200),
        )
        .await
        .expect("bridge started");

        // 1. Outbound route registration MUST explicitly request `bind_local = 127.0.0.1:0`.
        let listen = bridge
            .ensure_tcp_route(
                "berth-loopback-check",
                "berth-node-15",
                &echo_addr.to_string(),
                LinkDirection::Unidirectional,
                NetworkScope::PrivateIntranet,
            )
            .await
            .expect("loopback route registered");
        assert_eq!(listen.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_ne!(listen.port(), 0);
        {
            let st = server.state.lock().await;
            let req = st.last_route_req.as_ref().expect("route req captured");
            assert_eq!(
                req.bind_local,
                Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
                "every berth-edge outbound fabricd route must pin bind_local to 127.0.0.1:0"
            );
        }

        // 2. If a buggy/misconfigured daemon ever returns `0.0.0.0:<port>` or a non-loopback IP,
        //    FabricBridge MUST refuse it, unregister it immediately, and never cache or dial it!
        for bad_addr in [
            "0.0.0.0:18080".parse::<SocketAddr>().unwrap(),
            "192.0.2.10:18080".parse::<SocketAddr>().unwrap(),
            "[::1]:18080".parse::<SocketAddr>().unwrap(),
        ] {
            server.state.lock().await.override_route_listen_addr = Some(bad_addr);
            let before_unreg = server.state.lock().await.unregister_route_calls.len();
            let before_accepts = server
                .state
                .lock()
                .await
                .route_accept_count
                .load(Ordering::Relaxed);
            let mut dialed = dial_tcp_with_fallback_tracked(
                Some(&bridge),
                &format!("berth-bad-bind-{}", bad_addr.ip()),
                "berth-node-99",
                &echo_addr.to_string(),
                LinkDirection::Unidirectional,
                NetworkScope::PublicInternet,
                Duration::from_secs(2),
            )
            .await
            .expect("non-127.0.0.1 fabricd response must fall back cleanly instead of dialing bad addr");
            assert!(
                !dialed.via_fabric(),
                "non-127.0.0.1 local_listen_addr {bad_addr} must never be dialed as a fabricd route"
            );
            assert_eq!(dialed.stream.peer_addr().unwrap(), echo_addr);
            dialed.stream.write_all(b"ok").await.unwrap();
            let mut b2 = [0u8; 2];
            dialed.stream.read_exact(&mut b2).await.unwrap();
            assert_eq!(&b2, b"ok");
            let st = server.state.lock().await;
            assert_eq!(
                st.unregister_route_calls.len(),
                before_unreg + 1,
                "rejected non-127.0.0.1 route {bad_addr} must be immediately unregistered on fabricd"
            );
            assert_eq!(
                st.route_accept_count.load(Ordering::Relaxed),
                before_accepts,
                "rejected non-127.0.0.1 route {bad_addr} must receive zero connects"
            );
        }
        assert_eq!(hits.load(Ordering::Relaxed), 3);
        assert_eq!(bridge.active_route_count().await, 1); // only the valid 127.0.0.1 route cached

        // 3. Listener address normalization MUST preserve explicit loopback/IP binds and never
        //    silently widen `127.0.0.1:<port>` to `0.0.0.0:<port>`.
        assert_eq!(normalize_listen_addr("127.0.0.1:18443"), "127.0.0.1:18443");
        assert_eq!(normalize_listen_addr(" 127.0.0.1:19443 "), "127.0.0.1:19443");
        assert_eq!(normalize_listen_addr("[::1]:19443"), "[::1]:19443");
        assert_eq!(normalize_listen_addr("10.0.0.5:18443"), "10.0.0.5:18443");
        assert_eq!(normalize_listen_addr(":18443"), "0.0.0.0:18443");

        // Verify MgmtEntryProxy binds strictly to 127.0.0.1 when configured with 127.0.0.1:<port>.
        let probe_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mgmt_addr = probe_ln.local_addr().unwrap();
        drop(probe_ln);
        let (stop_tx, stop_rx) = watch::channel(false);
        let proxy = MgmtEntryProxy::new_with_fabric(
            7,
            SigningKey::from_bytes(&[7u8; 32]),
            echo_addr.to_string(),
            Some(Arc::clone(&bridge)),
        );
        let mgmt_task = tokio::spawn({
            let addr_s = mgmt_addr.to_string();
            async move { proxy.listen_and_serve(&addr_s, stop_rx).await }
        });
        let probe_conn = wait_tcp_ready(mgmt_addr).await;
        assert_eq!(
            probe_conn.peer_addr().unwrap().ip(),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
        drop(probe_conn);
        let _ = stop_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(1), mgmt_task).await;

        bridge.shutdown().await;
        server.stop().await;
        let _ = stop_echo.send(true);
    }

    #[tokio::test]
    async fn early_upstream_eof_invalidates_cached_route_and_triggers_fast_carrier_failover() {
        let server = MockFabricServer::start_tcp(Some("eof-tok"), 60).await;
        let (echo_addr, hits, stop_echo) = spawn_echo_server().await;

        let primary_path = FibPath {
            next_hop_node_id: "po0-hk".into(),
            next_hop_ip: echo_addr.ip().to_string(),
            egress_if: Some("eth1".into()),
            scope: NetworkScope::PrivateIntranet,
            carrier_tier: CarrierTier::Tier1Cable,
            carrier_name: "Primary-Eth1".into(),
            full_chain: vec!["po0-gz".into(), "po0-hk".into()],
            est_rtt_ms: 8.0,
            priority: 10,
            backup_only: false,
            healthy: true,
        };
        let backup_path = FibPath {
            next_hop_node_id: "po0-hk".into(),
            next_hop_ip: echo_addr.ip().to_string(),
            egress_if: Some("eth2".into()),
            scope: NetworkScope::PublicInternet,
            carrier_tier: CarrierTier::Tier2LocalIx,
            carrier_name: "Backup-Eth2".into(),
            full_chain: vec!["po0-gz".into(), "po0-hk".into()],
            est_rtt_ms: 14.0,
            priority: 20,
            backup_only: false,
            healthy: true,
        };

        {
            let mut st = server.state.lock().await;
            let mut neighbors = BTreeMap::new();
            neighbors.insert(
                "po0-hk".to_owned(),
                NeighborHealthState {
                    peer_node_id: "po0-hk".into(),
                    healthy: true,
                    consecutive_failures: 0,
                    consecutive_successes: 3,
                    last_rtt_ms: Some(8.0),
                    ewma_rtt_ms: Some(8.0),
                    degraded: false,
                    consecutive_high_rtt: 0,
                    consecutive_timeouts: 0,
                    last_checked_unix: Some(1_700_000_000),
                    manual_drain: false,
                    probe_addr: Some(echo_addr.to_string()),
                    last_error: None,
                },
            );
            st.routing_health = Some(RoutingHealthResponse {
                local_node_id: "po0-gz".into(),
                table_configured: true,
                generation: 1,
                neighbors,
            });
            st.resolve_response = Some(CarrierResolveResponse {
                matched_dst_node_id: "po0-hk".into(),
                used_default: false,
                enforcement_mode: RoutingEnforcementMode::Advisory,
                selected: Some(primary_path.clone()),
                primary: Some(primary_path.clone()),
                backups: vec![backup_path.clone()],
                failover_active: false,
                direct_allowed: true,
                recommended_chain: primary_path.full_chain.clone(),
                reason: "primary eth1".into(),
            });
            // Simulate fabricd accepting loopback TCP connect on eth1, then immediately dropping
            // when upstream dial fails!
            st.drop_on_accept_egress_if = Some(Some("eth1".into()));
        }

        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                auth_token: "eof-tok".into(),
                source_node_id: Some("po0-gz".into()),
                ..Default::default()
            },
            1,
            "PO0(GZ)",
            Duration::from_secs(2),
            Duration::from_secs(5),
        )
        .await
        .expect("bridge started");

        // 1. First dial succeeds on loopback (early-success penalty), then immediately hits EOF!
        let mut d1 = dial_tcp_with_fallback_tracked(
            Some(&bridge),
            "berth-eof-hop",
            "po0-hk",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect("loopback connect succeeds");
        assert!(d1.via_fabric());
        assert_eq!(bridge.active_route_count().await, 1);
        let mut probe = [0u8; 4];
        let read_res = d1.stream.read(&mut probe).await;
        assert!(
            matches!(read_res, Ok(0) | Err(_)),
            "dropped eth1 route must produce immediate EOF/error"
        );
        assert!(d1.is_within_early_drop_window());

        // Switch Carrier FIB to healthy backup `eth2` and bump generation.
        let health_calls_before = server.state.lock().await.routing_health_calls;
        let status_calls_before = server.state.lock().await.status_calls;
        {
            let mut st = server.state.lock().await;
            st.routing_health.as_mut().unwrap().generation = 2;
            st.resolve_response = Some(CarrierResolveResponse {
                matched_dst_node_id: "po0-hk".into(),
                used_default: false,
                enforcement_mode: RoutingEnforcementMode::Advisory,
                selected: Some(backup_path.clone()),
                primary: Some(FibPath {
                    healthy: false,
                    ..primary_path
                }),
                backups: vec![backup_path.clone()],
                failover_active: true,
                direct_allowed: true,
                recommended_chain: backup_path.full_chain.clone(),
                reason: "eth1 dropped; failover to eth2".into(),
            });
        }

        // Feed early drop back -> MUST invalidate cache AND immediately re-query health + status!
        let instance1 = d1.fabric_route.as_ref().unwrap();
        assert_eq!(
            bridge.report_early_upstream_drop(instance1).await,
            EarlyDropFeedback::FastRetryRecommended
        );
        assert_eq!(
            bridge.active_route_count().await,
            0,
            "early upstream drop must immediately invalidate cached fabricd route"
        );
        {
            let st = server.state.lock().await;
            assert!(
                st.routing_health_calls > health_calls_before,
                "early drop must immediately re-query fabricd /v1/routing/health"
            );
            assert!(
                st.status_calls > status_calls_before,
                "early drop must immediately re-query fabricd /v1/status"
            );
        }

        // 2. Immediate next dial re-resolves Carrier FIB, registers backup `eth2`, and succeeds!
        let mut d2 = dial_tcp_with_fallback_tracked(
            Some(&bridge),
            "berth-eof-hop",
            "po0-hk",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect("failover dial via backup eth2 must succeed");
        assert!(d2.via_fabric());
        d2.stream.write_all(b"eth2").await.unwrap();
        d2.stream.read_exact(&mut probe).await.unwrap();
        assert_eq!(&probe, b"eth2");
        assert_eq!(hits.load(Ordering::Relaxed), 1);
        assert_eq!(
            server
                .state
                .lock()
                .await
                .last_route_req
                .as_ref()
                .unwrap()
                .egress_if
                .as_deref(),
            Some("eth2")
        );

        // 3. If `eth2` ALSO drops immediately and Carrier FIB stays unchanged in Advisory mode,
        //    reporting early drop triggers direct-fallback bypass during cooldown!
        server.state.lock().await.drop_on_accept_egress_if = Some(Some("eth2".into()));
        assert_eq!(
            bridge
                .report_early_upstream_drop(d2.fabric_route.as_ref().unwrap())
                .await,
            EarlyDropFeedback::FastRetryRecommended
        );
        let mut d3 = dial_tcp_with_fallback_tracked(
            Some(&bridge),
            "berth-eof-hop",
            "po0-hk",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect("unchanged failing non-Enforce route must bypass to direct fallback");
        assert!(!d3.via_fabric());
        assert_eq!(d3.stream.peer_addr().unwrap(), echo_addr);
        d3.stream.write_all(b"dir3").await.unwrap();
        d3.stream.read_exact(&mut probe).await.unwrap();
        assert_eq!(&probe, b"dir3");
        assert_eq!(hits.load(Ordering::Relaxed), 2);

        bridge.shutdown().await;
        server.stop().await;
        let _ = stop_echo.send(true);
    }

    async fn wait_tcp_ready(addr: SocketAddr) -> TcpStream {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if let Ok(stream) = TcpStream::connect(addr).await {
                return stream;
            }
            assert!(
                Instant::now() < deadline,
                "test listener {addr} did not become ready within 2s"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    async fn send_local_http1_post(
        addr: SocketAddr,
        path: &str,
        header_name: &str,
        header_val: &str,
        body: &[u8],
    ) -> (u16, Vec<u8>) {
        use http::{Method, Request};
        use http_body_util::{BodyExt, Full};
        use hyper_util::rt::TokioIo;

        let stream = wait_tcp_ready(addr).await;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .expect("http1 handshake");
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header("host", addr.to_string())
            .header(header_name, header_val)
            .body(Full::new(bytes::Bytes::copy_from_slice(body)))
            .unwrap();
        let resp = sender.send_request(req).await.expect("send http1 request");
        let status = resp.status().as_u16();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .expect("read http1 body")
            .to_bytes()
            .to_vec();
        (status, bytes)
    }

    #[tokio::test]
    async fn reverse_tunnel_early_fabric_drop_fast_failover_and_bounded_backoff_no_spin() {
        use crate::reverse_tunnel::{EdgeBody, ReverseTunnelClient, ReverseTunnelHub};
        use ed25519_dalek::SigningKey;
        use http::{Request, Response};
        use http_body_util::{BodyExt, Full};
        use hyper::service::service_fn;

        let make_noop_svc = || {
            service_fn(|_req: Request<hyper::body::Incoming>| async {
                let body: EdgeBody = Full::new(bytes::Bytes::from_static(b"ok"))
                    .map_err(|never| match never {})
                    .boxed();
                Ok::<_, std::convert::Infallible>(Response::builder().status(200).body(body).unwrap())
            })
        };

        // Part A: Fast failover (<1.2s) when fabricd listener drops immediately after loopback accept
        // (and live fabricd confirms Carrier FIB is unconfigured / Disabled).
        let server = MockFabricServer::start_tcp(Some("rt-fast"), 60).await;
        {
            let mut st = server.state.lock().await;
            st.drop_on_accept_egress_if = Some(None);
            st.routing_health = Some(RoutingHealthResponse {
                local_node_id: "landing-15".into(),
                table_configured: false,
                generation: 0,
                neighbors: BTreeMap::new(),
            });
        }
        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                auth_token: "rt-fast".into(),
                ..Default::default()
            },
            15,
            "landing-15",
            Duration::from_secs(2),
            Duration::from_secs(5),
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
        let hub = ReverseTunnelHub::new(7, hub_sk.clone(), hub_peers);
        let probe_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hub_addr = probe_ln.local_addr().unwrap();
        drop(probe_ln);
        tokio::spawn({
            let h = Arc::clone(&hub);
            let rx = stop_rx.clone();
            let addr_s = hub_addr.to_string();
            async move {
                let _ = h.listen_and_serve(&addr_s, rx).await;
            }
        });
        drop(wait_tcp_ready(hub_addr).await);

        let rev_client = ReverseTunnelClient::new_with_fabric(
            15,
            client_sk.clone(),
            hub_addr.to_string(),
            client_peers.clone(),
            Some(Arc::clone(&bridge)),
        );
        let started = Instant::now();
        tokio::spawn({
            let c = Arc::clone(&rev_client);
            let svc = make_noop_svc();
            let rx = stop_rx.clone();
            async move {
                c.run(svc, rx).await;
            }
        });

        let connected = tokio::time::timeout(Duration::from_millis(1200), async {
            loop {
                if hub.connected_node_ids().contains(&15) {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap_or(false);
        assert!(
            connected,
            "BRT2 client must recover rapidly via fast failover after immediate fabricd drop (elapsed={}ms)",
            started.elapsed().as_millis()
        );
        assert_eq!(
            server
                .state
                .lock()
                .await
                .route_accept_count
                .load(Ordering::Relaxed),
            1,
            "initial failing fabricd route must be hit once then invalidated/bypassed"
        );
        let _ = stop_tx.send(true);
        bridge.shutdown().await;
        server.stop().await;

        // Part B: Persistent failure MUST NOT tight-spin! Enforce mode keeps retries on fabricd
        // (whose listener always drops on accept); over 850ms the one-shot ~100ms fast retry +
        // exponential backoff (200ms -> 400ms -> ...) must cap total attempts at <= 4.
        let spin_server = MockFabricServer::start_tcp(Some("rt-spin"), 60).await;
        let dead_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_hub_addr = dead_ln.local_addr().unwrap();
        drop(dead_ln);
        {
            let mut st = spin_server.state.lock().await;
            st.drop_on_accept_egress_if = Some(Some("eth1".into()));
            let p = FibPath {
                next_hop_node_id: "berth-rev-hub".into(),
                next_hop_ip: dead_hub_addr.ip().to_string(),
                egress_if: Some("eth1".into()),
                scope: NetworkScope::ReverseTunnel,
                carrier_tier: CarrierTier::Tier1Cable,
                carrier_name: "Enforced-Eth1".into(),
                full_chain: vec!["berth-node-15".into(), "berth-rev-hub".into()],
                est_rtt_ms: 10.0,
                priority: 10,
                backup_only: false,
                healthy: true,
            };
            st.resolve_response = Some(CarrierResolveResponse {
                matched_dst_node_id: "berth-rev-hub".into(),
                used_default: false,
                enforcement_mode: RoutingEnforcementMode::Enforce,
                selected: Some(p.clone()),
                primary: Some(p.clone()),
                backups: Vec::new(),
                failover_active: false,
                direct_allowed: true,
                recommended_chain: p.full_chain,
                reason: "enforce eth1".into(),
            });
        }
        let spin_bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: spin_server.endpoint.clone(),
                auth_token: "rt-spin".into(),
                ..Default::default()
            },
            15,
            "landing-15",
            Duration::from_secs(2),
            Duration::from_secs(5),
        )
        .await
        .expect("spin bridge started");

        let (spin_stop_tx, spin_stop_rx) = watch::channel(false);
        let spin_client = ReverseTunnelClient::new_with_fabric(
            15,
            client_sk,
            dead_hub_addr.to_string(),
            client_peers,
            Some(Arc::clone(&spin_bridge)),
        );
        let spin_task = tokio::spawn({
            let c = Arc::clone(&spin_client);
            let svc = make_noop_svc();
            let rx = spin_stop_rx.clone();
            async move {
                c.run(svc, rx).await;
            }
        });
        tokio::time::sleep(Duration::from_millis(850)).await;
        let _ = spin_stop_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(1), spin_task).await;

        let attempts = spin_server
            .state
            .lock()
            .await
            .route_accept_count
            .load(Ordering::Relaxed);
        assert!(
            (2..=4).contains(&attempts),
            "expected bounded 2..=4 attempts in 850ms (1 initial + 1 fast retry + exp backoff), got {attempts}"
        );
        assert!(!spin_client.is_connected());

        spin_bridge.shutdown().await;
        spin_server.stop().await;
    }

    #[tokio::test]
    async fn predial_health_check_skips_unhealthy_fib_route_and_missing_unix_socket() {
        let (echo_addr, hits, stop_echo) = spawn_echo_server().await;

        // Part A: Carrier FIB explicitly marks selected path unhealthy (Observe mode) ->
        // skip registering/dialing fabricd and connect directly!
        let server = MockFabricServer::start_tcp(Some("pre-tok"), 60).await;
        {
            let mut st = server.state.lock().await;
            let unhealthy = FibPath {
                next_hop_node_id: "po0-hk".into(),
                next_hop_ip: echo_addr.ip().to_string(),
                egress_if: Some("eth1".into()),
                scope: NetworkScope::PrivateIntranet,
                carrier_tier: CarrierTier::Tier1Cable,
                carrier_name: "Dead-Primary".into(),
                full_chain: vec!["po0-gz".into(), "po0-hk".into()],
                est_rtt_ms: 999.0,
                priority: 10,
                backup_only: false,
                healthy: false,
            };
            st.resolve_response = Some(CarrierResolveResponse {
                matched_dst_node_id: "po0-hk".into(),
                used_default: false,
                enforcement_mode: RoutingEnforcementMode::Advisory,
                selected: Some(unhealthy.clone()),
                primary: Some(unhealthy),
                backups: Vec::new(),
                failover_active: false,
                direct_allowed: true,
                recommended_chain: Vec::new(),
                reason: "selected route unhealthy".into(),
            });
        }
        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                auth_token: "pre-tok".into(),
                source_node_id: Some("po0-gz".into()),
                ..Default::default()
            },
            1,
            "PO0(GZ)",
            Duration::from_secs(2),
            Duration::from_millis(200),
        )
        .await
        .expect("bridge started");

        let mut d1 = dial_tcp_with_fallback_tracked(
            Some(&bridge),
            "berth-unhealthy-fib",
            "po0-hk",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect("unhealthy non-Enforce FIB path must fall back direct");
        assert!(!d1.via_fabric());
        assert_eq!(d1.stream.peer_addr().unwrap(), echo_addr);
        assert_eq!(
            server.state.lock().await.register_route_calls,
            0,
            "pre-dial health check must skip registering a known-unhealthy route"
        );
        d1.stream.write_all(b"ok").await.unwrap();
        let mut b2 = [0u8; 2];
        d1.stream.read_exact(&mut b2).await.unwrap();
        assert_eq!(&b2, b"ok");
        assert_eq!(hits.load(Ordering::Relaxed), 1);

        bridge.shutdown().await;
        server.stop().await;

        // Part B: Missing Unix socket file skips cached loopback listener immediately!
        #[cfg(unix)]
        {
            let uds_server = MockFabricServer::start_unix(Some("uds-tok"), 60).await;
            let uds_bridge = FabricBridge::start_with_timing(
                FabricIntegrationConfig {
                    enabled: Some(true),
                    socket: uds_server.endpoint.clone(),
                    auth_token: "uds-tok".into(),
                    ..Default::default()
                },
                1,
                "UDS-Node",
                Duration::from_secs(2),
                Duration::from_millis(200),
            )
            .await
            .expect("uds bridge started");

            let mut d_cached = dial_tcp_with_fallback_tracked(
                Some(&uds_bridge),
                "berth-uds-live",
                "po0-hk",
                &echo_addr.to_string(),
                LinkDirection::Unidirectional,
                NetworkScope::PublicInternet,
                Duration::from_secs(2),
            )
            .await
            .expect("initial uds dial");
            assert!(d_cached.via_fabric());
            d_cached.stream.write_all(b"hi").await.unwrap();
            let mut hi = [0u8; 2];
            d_cached.stream.read_exact(&mut hi).await.unwrap();
            assert_eq!(&hi, b"hi");
            assert_eq!(uds_bridge.active_route_count().await, 1);
            let accepts_before = uds_server
                .state
                .lock()
                .await
                .route_accept_count
                .load(Ordering::Relaxed);
            assert_eq!(accepts_before, 1);

            // Remove the UDS file on disk while leaving the stale mock TCP listener open.
            std::fs::remove_file(&uds_server.endpoint).expect("unlink mock fabricd socket");

            let d_after = dial_tcp_with_fallback_tracked(
                Some(&uds_bridge),
                "berth-uds-live",
                "po0-hk",
                &echo_addr.to_string(),
                LinkDirection::Unidirectional,
                NetworkScope::PublicInternet,
                Duration::from_secs(2),
            )
            .await
            .expect("missing uds must skip stale loopback route and dial direct");
            assert!(!d_after.via_fabric());
            assert_eq!(d_after.stream.peer_addr().unwrap(), echo_addr);
            assert_eq!(uds_bridge.active_route_count().await, 0);
            assert_eq!(
                uds_server
                    .state
                    .lock()
                    .await
                    .route_accept_count
                    .load(Ordering::Relaxed),
                accepts_before,
                "stale cached loopback listener must not be dialed when fabricd Unix socket is gone"
            );

            uds_bridge.shutdown().await;
            uds_server.stop().await;
        }

        let _ = stop_echo.send(true);
    }

    #[tokio::test]
    async fn non_idempotent_post_is_never_replayed_on_early_fabric_drop_and_next_request_recovers() {
        use crate::admission::AdmissionGate;
        use crate::cage::LandingCageExecutor;
        use crate::config::ROLE_INGRESS_RELAY;
        use crate::proto::{
            HEADER_LEASE, RevocationSnapshot, RouteHop, SessionLeaseClaims, TUNNEL_EXECUTE_PATH,
            now_unix, sign_lease, sign_revocation_snapshot,
        };
        use crate::server::EdgeServer;
        use ed25519_dalek::SigningKey;
        use http::{Request, Response};
        use http_body_util::Full;
        use hyper::service::service_fn;
        use hyper_util::rt::{TokioExecutor, TokioIo};

        let server = MockFabricServer::start_tcp(Some("h2c-eof"), 60).await;
        {
            let mut st = server.state.lock().await;
            st.drop_on_accept_egress_if = Some(None);
            st.routing_health = Some(RoutingHealthResponse {
                local_node_id: "ingress-7".into(),
                table_configured: false,
                generation: 0,
                neighbors: BTreeMap::new(),
            });
        }

        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                auth_token: "h2c-eof".into(),
                ..Default::default()
            },
            7,
            "ingress-7",
            Duration::from_secs(2),
            Duration::from_secs(5),
        )
        .await
        .expect("bridge started");

        let peer_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer_ln.local_addr().unwrap();
        let peer_hits = Arc::new(AtomicUsize::new(0));
        let peer_hits_bg = Arc::clone(&peer_hits);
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
                        tokio::spawn(async move {
                            let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                                let hits_inner = Arc::clone(&hits_c);
                                async move {
                                    assert_eq!(req.uri().path(), TUNNEL_EXECUTE_PATH);
                                    hits_inner.fetch_add(1, Ordering::Relaxed);
                                    Ok::<_, std::convert::Infallible>(
                                        Response::builder()
                                            .status(200)
                                            .header("content-type", "text/event-stream")
                                            .body(Full::new(bytes::Bytes::from_static(
                                                b"data: {\"delta\":\"ok\"}\n\n",
                                            )))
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

        let central_sk = SigningKey::from_bytes(&[88u8; 32]);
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
                node_name: "ingress-7".into(),
                role: ROLE_INGRESS_RELAY.into(),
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
            lease_id: "lease-h2c-eof".into(),
            jti: "jti-h2c-eof".into(),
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
            route_chain: route,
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
        let mut ingress_cfg = Config {
            node_id: 7,
            node_name: "ingress-7".into(),
            roles: vec![ROLE_INGRESS_RELAY.into()],
            ..Config::default()
        };
        ingress_cfg.apply_defaults();
        let ssrf = Arc::new(CompatSsrfGuard::new(&[], &[]));
        let ingress_srv = EdgeServer::new_with_fabric(
            ingress_cfg,
            None,
            gate,
            None,
            None,
            LandingCageExecutor::new(Arc::clone(&ssrf)),
            ssrf,
            Some(Arc::clone(&bridge)),
        );

        let ingress_ln = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let ingress_addr = ingress_ln.local_addr().unwrap();
        tokio::spawn({
            let s = Arc::clone(&ingress_srv);
            let rx = stop_tx.subscribe();
            async move {
                let _ = s.serve_listener(ingress_ln, rx).await;
            }
        });

        // 1. Non-idempotent POST MUST NOT be auto-replayed after an early H2C drop (returns 502
        //    so caller never suffers duplicate AI provider execution / double quota debit).
        let (status1, _body1) = send_local_http1_post(
            ingress_addr,
            "/v1/responses",
            HEADER_LEASE,
            &lease_tok,
            b"{\"input\":\"hello\"}",
        )
        .await;
        assert_eq!(status1, 502);
        assert_eq!(peer_hits.load(Ordering::Relaxed), 0);
        assert_eq!(
            server
                .state
                .lock()
                .await
                .route_accept_count
                .load(Ordering::Relaxed),
            1
        );

        // Wait briefly for FabricTrackedStream's async report_early_upstream_drop to finish.
        let evicted = tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if bridge.active_route_count().await == 0 {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .unwrap_or(false);
        assert!(evicted, "FabricTrackedStream must evict failed route asynchronously");

        // 2. The NEXT request immediately uses the refreshed/bypassed healthy path and succeeds!
        let (status2, body2) = send_local_http1_post(
            ingress_addr,
            "/v1/responses",
            HEADER_LEASE,
            &lease_tok,
            b"{\"input\":\"retry-by-caller\"}",
        )
        .await;
        assert_eq!(status2, 200);
        assert_eq!(&body2[..], b"data: {\"delta\":\"ok\"}\n\n");
        assert_eq!(peer_hits.load(Ordering::Relaxed), 1);
        assert_eq!(
            server
                .state
                .lock()
                .await
                .route_accept_count
                .load(Ordering::Relaxed),
            1,
            "second request must not hit broken fabricd route again during cooldown"
        );

        let _ = stop_tx.send(true);
        bridge.shutdown().await;
        server.stop().await;
    }

    #[tokio::test]
    async fn idempotent_probe_204_retries_once_scoped_to_request_on_early_fabric_drop() {
        use crate::admission::AdmissionGate;
        use crate::cage::LandingCageExecutor;
        use crate::config::ROLE_INGRESS_RELAY;
        use crate::proto::{
            HEADER_PROBE_TOKEN, PROBE_TARGET_GSTATIC_204, ProbeTokenClaims, RouteHop,
            TUNNEL_PROBE_204_PATH, now_unix, sign_probe_token,
        };
        use crate::server::EdgeServer;
        use ed25519_dalek::SigningKey;
        use http::{Request, Response};
        use http_body_util::Full;
        use hyper::service::service_fn;
        use hyper_util::rt::{TokioExecutor, TokioIo};

        let server = MockFabricServer::start_tcp(Some("probe-eof"), 60).await;
        {
            let mut st = server.state.lock().await;
            st.drop_on_accept_egress_if = Some(None);
            st.routing_health = Some(RoutingHealthResponse {
                local_node_id: "ingress-7".into(),
                table_configured: false,
                generation: 0,
                neighbors: BTreeMap::new(),
            });
        }
        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                auth_token: "probe-eof".into(),
                ..Default::default()
            },
            7,
            "ingress-7",
            Duration::from_secs(2),
            Duration::from_secs(5),
        )
        .await
        .expect("bridge started");

        // Live downstream probe hop peer.
        let peer_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer_ln.local_addr().unwrap();
        let peer_hits = Arc::new(AtomicUsize::new(0));
        let peer_hits_bg = Arc::clone(&peer_hits);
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
                        tokio::spawn(async move {
                            let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                                let hits_inner = Arc::clone(&hits_c);
                                async move {
                                    assert_eq!(req.uri().path(), TUNNEL_PROBE_204_PATH);
                                    hits_inner.fetch_add(1, Ordering::Relaxed);
                                    Ok::<_, std::convert::Infallible>(
                                        Response::builder()
                                            .status(200)
                                            .header("content-type", "application/json")
                                            .body(Full::new(bytes::Bytes::from_static(
                                                b"{\"ok\":true,\"upstream_ms\":12,\"upstream_status\":204}",
                                            )))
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

        let central_sk = SigningKey::from_bytes(&[77u8; 32]);
        let central_vk = central_sk.verifying_key();
        let now = now_unix();
        let route = vec![
            RouteHop {
                node_id: 7,
                node_name: "ingress-7".into(),
                role: ROLE_INGRESS_RELAY.into(),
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
        let probe_claims = ProbeTokenClaims {
            jti: "probe-jti-1".into(),
            user_id: 1,
            proxy_id: 1,
            ingress_node_id: 7,
            landing_node_id: 15,
            route_chain: route,
            probe_target: PROBE_TARGET_GSTATIC_204.into(),
            iat: now - 5,
            exp: now + 60,
        };
        let probe_tok = sign_probe_token(&central_sk, "k1", &probe_claims).unwrap();

        let gate = AdmissionGate::new(Some(central_vk), None, None, 0, 0);
        let mut ingress_cfg = Config {
            node_id: 7,
            node_name: "ingress-7".into(),
            roles: vec![ROLE_INGRESS_RELAY.into()],
            ..Config::default()
        };
        ingress_cfg.apply_defaults();
        let ssrf = Arc::new(CompatSsrfGuard::new(&[], &[]));
        let ingress_srv = EdgeServer::new_with_fabric(
            ingress_cfg,
            None,
            gate,
            None,
            None,
            LandingCageExecutor::new(Arc::clone(&ssrf)),
            ssrf,
            Some(Arc::clone(&bridge)),
        );

        let ingress_ln = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let ingress_addr = ingress_ln.local_addr().unwrap();
        tokio::spawn({
            let s = Arc::clone(&ingress_srv);
            let rx = stop_tx.subscribe();
            async move {
                let _ = s.serve_listener(ingress_ln, rx).await;
            }
        });

        let (status, body) = send_local_http1_post(
            ingress_addr,
            TUNNEL_PROBE_204_PATH,
            HEADER_PROBE_TOKEN,
            &probe_tok,
            b"",
        )
        .await;
        assert_eq!(status, 200);
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json.get("upstream_status").and_then(|v| v.as_u64()), Some(204));
        assert_eq!(peer_hits.load(Ordering::Relaxed), 1);
        assert_eq!(
            server
                .state
                .lock()
                .await
                .route_accept_count
                .load(Ordering::Relaxed),
            1
        );

        let _ = stop_tx.send(true);
        bridge.shutdown().await;
        server.stop().await;
    }

    #[tokio::test]
    async fn failed_or_timed_out_carrier_resolve_never_bypasses_enforce_during_cooldown() {
        let server = MockFabricServer::start_tcp(Some("enf-tok"), 60).await;
        let (echo_addr, hits, stop_echo) = spawn_echo_server().await;

        let enforced_path = FibPath {
            next_hop_node_id: "po0-hk".into(),
            next_hop_ip: echo_addr.ip().to_string(),
            egress_if: Some("eth1".into()),
            scope: NetworkScope::PrivateIntranet,
            carrier_tier: CarrierTier::Tier1Cable,
            carrier_name: "Enforced-Eth1".into(),
            full_chain: vec!["po0-gz".into(), "po0-hk".into()],
            est_rtt_ms: 8.0,
            priority: 10,
            backup_only: false,
            healthy: true,
        };
        {
            let mut st = server.state.lock().await;
            st.drop_on_accept_egress_if = Some(Some("eth1".into()));
            st.resolve_response = Some(CarrierResolveResponse {
                matched_dst_node_id: "po0-hk".into(),
                used_default: false,
                enforcement_mode: RoutingEnforcementMode::Enforce,
                selected: Some(enforced_path.clone()),
                primary: Some(enforced_path),
                backups: Vec::new(),
                failover_active: false,
                direct_allowed: true,
                recommended_chain: vec!["po0-gz".into(), "po0-hk".into()],
                reason: "enforce eth1".into(),
            });
        }

        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                auth_token: "enf-tok".into(),
                source_node_id: Some("po0-gz".into()),
                ..Default::default()
            },
            1,
            "PO0(GZ)",
            Duration::from_secs(2),
            Duration::from_secs(5),
        )
        .await
        .expect("bridge started");

        // 1. Dial once under Enforce and trigger an early upstream drop -> enters cooldown.
        let d1 = dial_tcp_with_fallback_tracked(
            Some(&bridge),
            "berth-enf-cooldown",
            "po0-hk",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect("initial enforced dial");
        assert!(d1.via_fabric());
        let instance1 = d1.fabric_route.as_ref().unwrap();
        assert_eq!(
            bridge.report_early_upstream_drop(instance1).await,
            EarlyDropFeedback::FastRetryRecommended
        );

        // 2. Now `/v1/routing/resolve` errors (503) while `fabricd` route registration enforces
        //    `403 carrier_policy_rejected`! Cooldown MUST NOT coerce mode to Disabled or bypass
        //    to direct dial; it MUST attempt `fabricd` registration and return PermissionDenied!
        {
            let mut st = server.state.lock().await;
            st.resolve_error = Some((503, "resolve_unavailable".into(), "transient error".into()));
            st.enforce_carrier_block_without_override = true;
        }
        let err = dial_tcp_with_fallback_tracked(
            Some(&bridge),
            "berth-enf-cooldown",
            "po0-hk",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect_err("failed /v1/routing/resolve during cooldown must never bypass Enforce");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(
            hits.load(Ordering::Relaxed),
            0,
            "forbidden target must receive zero direct connections when resolve errors"
        );

        bridge.shutdown().await;
        server.stop().await;
        let _ = stop_echo.send(true);
    }

    #[tokio::test]
    async fn stale_route_epoch_early_drop_never_evicts_newer_healthy_route() {
        let server = MockFabricServer::start_tcp(Some("gen-tok"), 60).await;
        let (echo_addr, hits, stop_echo) = spawn_echo_server().await;

        let path1 = FibPath {
            next_hop_node_id: "po0-hk".into(),
            next_hop_ip: echo_addr.ip().to_string(),
            egress_if: Some("eth1".into()),
            scope: NetworkScope::PrivateIntranet,
            carrier_tier: CarrierTier::Tier1Cable,
            carrier_name: "Primary-Eth1".into(),
            full_chain: vec!["po0-gz".into(), "po0-hk".into()],
            est_rtt_ms: 8.0,
            priority: 10,
            backup_only: false,
            healthy: true,
        };
        let path2 = FibPath {
            egress_if: Some("eth2".into()),
            scope: NetworkScope::PublicInternet,
            carrier_name: "Backup-Eth2".into(),
            ..path1.clone()
        };
        {
            let mut st = server.state.lock().await;
            st.routing_health = Some(RoutingHealthResponse {
                local_node_id: "po0-gz".into(),
                table_configured: true,
                generation: 1,
                neighbors: BTreeMap::new(),
            });
            st.resolve_response = Some(CarrierResolveResponse {
                matched_dst_node_id: "po0-hk".into(),
                used_default: false,
                enforcement_mode: RoutingEnforcementMode::Advisory,
                selected: Some(path1.clone()),
                primary: Some(path1.clone()),
                backups: vec![path2.clone()],
                failover_active: false,
                direct_allowed: true,
                recommended_chain: path1.full_chain.clone(),
                reason: "eth1".into(),
            });
        }

        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                auth_token: "gen-tok".into(),
                source_node_id: Some("po0-gz".into()),
                ..Default::default()
            },
            1,
            "PO0(GZ)",
            Duration::from_secs(2),
            Duration::from_secs(5),
        )
        .await
        .expect("bridge started");

        // 1. Dial route generation 1 (`eth1`) and hold its stale instance identity.
        let d1 = dial_tcp_with_fallback_tracked(
            Some(&bridge),
            "berth-stale-gen",
            "po0-hk",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect("gen 1 dial");
        let stale_instance = d1.fabric_route.clone().expect("gen 1 via fabric");

        // 2. Bump Carrier FIB generation to `eth2`, refresh health, and establish healthy gen 2.
        {
            let mut st = server.state.lock().await;
            st.routing_health.as_mut().unwrap().generation = 2;
            st.resolve_response = Some(CarrierResolveResponse {
                matched_dst_node_id: "po0-hk".into(),
                used_default: false,
                enforcement_mode: RoutingEnforcementMode::Advisory,
                selected: Some(path2.clone()),
                primary: Some(path1),
                backups: vec![path2.clone()],
                failover_active: true,
                direct_allowed: true,
                recommended_chain: path2.full_chain,
                reason: "eth2".into(),
            });
        }
        assert_eq!(bridge.refresh_carrier_routing_state().await, Some(true));

        let d2 = dial_tcp_with_fallback_tracked(
            Some(&bridge),
            "berth-stale-gen",
            "po0-hk",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect("gen 2 dial");
        let active_instance = d2.fabric_route.clone().expect("gen 2 via fabric");
        assert!(active_instance.route_epoch > stale_instance.route_epoch);
        assert_ne!(
            active_instance.local_listen_addr,
            stale_instance.local_listen_addr
        );
        let reg_calls_after_gen2 = server.state.lock().await.register_route_calls;
        let health_calls_after_gen2 = server.state.lock().await.routing_health_calls;

        // 3. Delayed early-drop report from stale gen-1 socket MUST NOT evict, penalize, or
        //    trigger re-registration of the active healthy gen-2 route!
        assert_eq!(
            bridge.report_early_upstream_drop(&stale_instance).await,
            EarlyDropFeedback::FastRetryRecommended
        );
        assert_eq!(
            bridge.active_route_count().await,
            1,
            "stale socket EOF must not evict newer healthy cached route"
        );
        assert_eq!(
            server.state.lock().await.routing_health_calls,
            health_calls_after_gen2,
            "stale socket EOF must not churn fabricd health endpoint"
        );

        let mut d3 = dial_tcp_with_fallback_tracked(
            Some(&bridge),
            "berth-stale-gen",
            "po0-hk",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect("subsequent dial must reuse healthy gen 2 route");
        assert_eq!(d3.fabric_route.as_ref(), Some(&active_instance));
        assert_eq!(
            server.state.lock().await.register_route_calls,
            reg_calls_after_gen2,
            "healthy gen 2 route must stay cached with zero churn"
        );
        d3.stream.write_all(b"ok").await.unwrap();
        let mut b2 = [0u8; 2];
        d3.stream.read_exact(&mut b2).await.unwrap();
        assert_eq!(&b2, b"ok");
        assert!(hits.load(Ordering::Relaxed) >= 1);

        bridge.shutdown().await;
        server.stop().await;
        let _ = stop_echo.send(true);
    }

    #[tokio::test]
    async fn concurrent_early_drop_reporters_coalesce_into_single_refresh() {
        let server = MockFabricServer::start_tcp(Some("herd-tok"), 60).await;
        let (echo_addr, _hits, stop_echo) = spawn_echo_server().await;
        {
            let mut st = server.state.lock().await;
            st.routing_health = Some(RoutingHealthResponse {
                local_node_id: "herd-node".into(),
                table_configured: false,
                generation: 1,
                neighbors: BTreeMap::new(),
            });
        }

        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                auth_token: "herd-tok".into(),
                ..Default::default()
            },
            1,
            "herd-node",
            Duration::from_secs(2),
            Duration::from_secs(5),
        )
        .await
        .expect("bridge started");

        let d1 = dial_tcp_with_fallback_tracked(
            Some(&bridge),
            "berth-herd-route",
            "po0-hk",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect("initial dial");
        let instance = d1.fabric_route.expect("via fabric");

        // Add 120ms latency to `/v1/routing/health` (> old 50ms bug window!).
        server.state.lock().await.health_delay = Duration::from_millis(120);
        let health_before = server.state.lock().await.routing_health_calls;
        let status_before = server.state.lock().await.status_calls;

        let started = Instant::now();
        let futs = (0..20).map(|_| {
            let b = Arc::clone(&bridge);
            let inst = instance.clone();
            async move { b.report_early_upstream_drop(&inst).await }
        });
        let results = join_all(futs).await;
        let elapsed = started.elapsed();

        assert!(results
            .iter()
            .all(|&r| r == EarlyDropFeedback::FastRetryRecommended));
        let st = server.state.lock().await;
        assert_eq!(
            st.routing_health_calls,
            health_before + 1,
            "20 concurrent reporters must coalesce into exactly 1 /v1/routing/health call"
        );
        assert_eq!(
            st.status_calls,
            status_before + 1,
            "20 concurrent reporters must coalesce into exactly 1 /v1/status call"
        );
        assert!(
            elapsed < Duration::from_millis(700),
            "coalesced single-flight refresh must not serialize 20x120ms (took {}ms)",
            elapsed.as_millis()
        );
        drop(st);

        bridge.shutdown().await;
        server.stop().await;
        let _ = stop_echo.send(true);
    }

    #[tokio::test]
    async fn boring_ssl_cage_pre_handshake_early_fabric_drop_reports_and_retries_once() {
        use crate::cage::{LandingCageExecutor, OwnedTarget};
        use boring::asn1::Asn1Time;
        use boring::ec::{EcGroup, EcKey};
        use boring::hash::MessageDigest;
        use boring::nid::Nid;
        use boring::pkey::PKey;
        use boring::ssl::{SslAcceptor, SslConnector, SslMethod, SslVerifyMode};
        use boring::x509::{X509, X509NameBuilder};
        use tokio_boring::client::Connector as BoringConnector;

        // Build an in-memory self-signed ECDSA TLS server using BoringSSL (100% safe Rust).
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let ec_key = EcKey::generate(&group).unwrap();
        let pkey = PKey::from_ec_key(ec_key).unwrap();
        let mut name_b = X509NameBuilder::new().unwrap();
        name_b.append_entry_by_text("CN", "127.0.0.1").unwrap();
        let name = name_b.build();
        let mut cert_b = X509::builder().unwrap();
        cert_b.set_version(2).unwrap();
        cert_b.set_subject_name(&name).unwrap();
        cert_b.set_issuer_name(&name).unwrap();
        cert_b.set_pubkey(&pkey).unwrap();
        cert_b
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        cert_b
            .set_not_after(&Asn1Time::days_from_now(30).unwrap())
            .unwrap();
        cert_b.sign(&pkey, MessageDigest::sha256()).unwrap();
        let cert = cert_b.build();

        let mut acc_b = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        acc_b.set_private_key(&pkey).unwrap();
        acc_b.set_certificate(&cert).unwrap();
        let acceptor = Arc::new(acc_b.build());

        let tls_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tls_addr = tls_ln.local_addr().unwrap();
        let tls_handshakes = Arc::new(AtomicUsize::new(0));
        let tls_handshakes_bg = Arc::clone(&tls_handshakes);
        let (stop_tx, mut stop_rx) = watch::channel(false);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() { break; }
                    }
                    res = tls_ln.accept() => {
                        let Ok((stream, _)) = res else { break; };
                        let acc = Arc::clone(&acceptor);
                        let hs = Arc::clone(&tls_handshakes_bg);
                        tokio::spawn(async move {
                            if let Ok(mut ssl) = tokio_boring::accept(&acc, stream).await {
                                hs.fetch_add(1, Ordering::Relaxed);
                                let mut buf = [0u8; 4];
                                if ssl.read_exact(&mut buf).await.is_ok() {
                                    let _ = ssl.write_all(&buf).await;
                                    let _ = ssl.flush().await;
                                }
                            }
                        });
                    }
                }
            }
        });

        // Mock fabricd confirms non-Enforce (`table_configured: false`) and immediately drops on
        // accept, simulating upstream dial failure behind fabricd's loopback listener.
        let server = MockFabricServer::start_tcp(Some("cage-tok"), 60).await;
        {
            let mut st = server.state.lock().await;
            st.drop_on_accept_egress_if = Some(None);
            st.routing_health = Some(RoutingHealthResponse {
                local_node_id: "landing-15".into(),
                table_configured: false,
                generation: 0,
                neighbors: BTreeMap::new(),
            });
        }
        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                auth_token: "cage-tok".into(),
                proxy_egress: true,
                ..Default::default()
            },
            15,
            "landing-15",
            Duration::from_secs(2),
            Duration::from_secs(5),
        )
        .await
        .expect("bridge started");

        let guard = Arc::new(
            CompatSsrfGuard::new(&[], &[tls_addr.to_string()]).with_fabric(Arc::clone(&bridge)),
        );
        let exec = LandingCageExecutor::new(guard);

        let mut cli_b = SslConnector::builder(SslMethod::tls()).unwrap();
        cli_b.set_verify(SslVerifyMode::NONE);
        let test_connector: BoringConnector<OwnedTarget> = BoringConnector::new(cli_b).unwrap();

        let mut ssl = exec
            .dial_validated_boring_tls("127.0.0.1", tls_addr.port(), &test_connector)
            .await
            .expect("BoringSSL pre-handshake early fabricd drop must report and retry once cleanly");
        ssl.write_all(b"ping").await.unwrap();
        ssl.flush().await.unwrap();
        let mut reply = [0u8; 4];
        ssl.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ping");

        assert_eq!(
            server
                .state
                .lock()
                .await
                .route_accept_count
                .load(Ordering::Relaxed),
            1,
            "broken fabricd route must be hit once before pre-handshake failover"
        );
        assert_eq!(
            bridge.active_route_count().await,
            0,
            "early BoringSSL transport drop must evict the broken fabricd route"
        );
        assert_eq!(tls_handshakes.load(Ordering::Relaxed), 1);

        let _ = stop_tx.send(true);
        bridge.shutdown().await;
        server.stop().await;
    }

    #[tokio::test]
    async fn stale_table_configured_false_snapshot_with_resolve_404_and_failed_health_never_bypasses_enforce() {
        let server = MockFabricServer::start_tcp(Some("r2-p1-1-tok"), 60).await;
        let (echo_addr, hits, stop_echo) = spawn_echo_server().await;

        // 1. Start with `table_configured: false` so FabricBridge caches a negative snapshot,
        //    and drop on accept so `d1` simulates an early upstream drop without ever reaching `echo_addr`.
        {
            let mut st = server.state.lock().await;
            st.drop_on_accept_egress_if = Some(None);
            st.routing_health = Some(RoutingHealthResponse {
                local_node_id: "po0-gz".into(),
                table_configured: false,
                generation: 0,
                neighbors: BTreeMap::new(),
            });
        }
        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                auth_token: "r2-p1-1-tok".into(),
                ..Default::default()
            },
            1,
            "PO0(GZ)",
            Duration::from_secs(2),
            Duration::from_secs(5),
        )
        .await
        .expect("bridge started");
        bridge.set_carrier_recheck_ttl_for_test(Duration::from_millis(40));

        // Dial once and report early drop to enter cooldown while snapshot still has table_configured=false.
        let d1 = dial_tcp_with_fallback_tracked(
            Some(&bridge),
            "berth-stale-snap",
            "po0-hk",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect("initial dial");
        let inst1 = d1.fabric_route.clone().expect("via fabric");
        drop(d1);
        assert_eq!(
            bridge.report_early_upstream_drop(&inst1).await,
            EarlyDropFeedback::FastRetryRecommended
        );

        // 2. Now simulate `/v1/routing/resolve` returning 404 AND `/v1/routing/health` failing
        //    with 503 while `fabricd` enforces carrier policy (`403 carrier_policy_rejected`).
        //    Cooldown MUST NOT trust the stale cached `table_configured == false` snapshot!
        let health_calls_before = server.state.lock().await.routing_health_calls;
        {
            let mut st = server.state.lock().await;
            st.resolve_response = None;
            st.health_error = Some((503, "health_unavailable".into(), "reloading table".into()));
            st.enforce_carrier_block_without_override = true;
        }
        let err = dial_tcp_with_fallback_tracked(
            Some(&bridge),
            "berth-stale-snap",
            "po0-hk",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect_err("resolve 404 + failed live health refresh must never bypass Carrier Enforce");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(
            server.state.lock().await.routing_health_calls > health_calls_before,
            "404 cooldown check must issue a live fresh /v1/routing/health RPC on the current attempt"
        );
        assert_eq!(
            hits.load(Ordering::Relaxed),
            0,
            "forbidden destination must receive ZERO direct connections"
        );

        // 3. Also verify `/v1/routing/resolve` 404 is NOT permanently latched: after the 404 TTL
        //    expires and `fabricd` activates a Carrier FIB table in Enforce mode, Berth picks it up!
        {
            let mut st = server.state.lock().await;
            st.health_error = None;
            st.enforce_carrier_block_without_override = false;
            st.resolve_response = Some(CarrierResolveResponse {
                matched_dst_node_id: "legend-sg".into(),
                used_default: false,
                enforcement_mode: RoutingEnforcementMode::Enforce,
                selected: None,
                primary: None,
                backups: Vec::new(),
                failover_active: false,
                direct_allowed: false,
                recommended_chain: vec!["po0-gz".into(), "po0-hk".into(), "legend-sg".into()],
                reason: "carrier table activated after upgrade".into(),
            });
        }
        tokio::time::sleep(Duration::from_millis(65)).await;
        let err_after_upgrade = dial_tcp_with_fallback_tracked(
            Some(&bridge),
            "berth-post-upgrade",
            "legend-sg",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect_err("after 404 backoff expires, newly activated Carrier FIB Enforce must apply");
        assert_eq!(err_after_upgrade.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(hits.load(Ordering::Relaxed), 0);

        bridge.shutdown().await;
        server.stop().await;
        let _ = stop_echo.send(true);
    }

    #[tokio::test]
    async fn early_drop_replacement_allocates_new_route_generation_without_cancelling_live_stream() {
        let server = MockFabricServer::start_tcp(Some("r2-p1-2-tok"), 60).await;
        let (echo_addr, stop_echo) = spawn_persistent_echo_server().await;

        let path1 = FibPath {
            next_hop_node_id: "po0-hk".into(),
            next_hop_ip: echo_addr.ip().to_string(),
            egress_if: Some("eth1".into()),
            scope: NetworkScope::PrivateIntranet,
            carrier_tier: CarrierTier::Tier1Cable,
            carrier_name: "Primary-Eth1".into(),
            full_chain: vec!["po0-gz".into(), "po0-hk".into()],
            est_rtt_ms: 8.0,
            priority: 10,
            backup_only: false,
            healthy: true,
        };
        let path2 = FibPath {
            egress_if: Some("eth2".into()),
            scope: NetworkScope::PublicInternet,
            carrier_name: "Backup-Eth2".into(),
            ..path1.clone()
        };
        {
            let mut st = server.state.lock().await;
            st.routing_health = Some(RoutingHealthResponse {
                local_node_id: "po0-gz".into(),
                table_configured: true,
                generation: 1,
                neighbors: BTreeMap::new(),
            });
            st.resolve_response = Some(CarrierResolveResponse {
                matched_dst_node_id: "po0-hk".into(),
                used_default: false,
                enforcement_mode: RoutingEnforcementMode::Advisory,
                selected: Some(path1.clone()),
                primary: Some(path1.clone()),
                backups: vec![path2.clone()],
                failover_active: false,
                direct_allowed: true,
                recommended_chain: path1.full_chain.clone(),
                reason: "primary eth1".into(),
            });
        }

        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                auth_token: "r2-p1-2-tok".into(),
                source_node_id: Some("po0-gz".into()),
                ..Default::default()
            },
            1,
            "PO0(GZ)",
            Duration::from_secs(2),
            Duration::from_secs(5),
        )
        .await
        .expect("bridge started");

        // 1. Open long-lived healthy stream `s1` on generation 0 and keep it streaming.
        let mut s1 = dial_tcp_with_fallback_tracked(
            Some(&bridge),
            "berth-live-stream",
            "po0-hk",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect("gen 0 stream");
        let gen0_route_id = s1.fabric_route_id().expect("via fabric").to_owned();
        s1.stream.write_all(b"turn-1").await.unwrap();
        let mut buf6 = [0u8; 6];
        s1.stream.read_exact(&mut buf6).await.unwrap();
        assert_eq!(&buf6, b"turn-1");

        // 2. Simulate a second connection `s2` on the SAME destination suffering an immediate
        //    post-connect upstream EOF, and switch Carrier FIB to backup `eth2`.
        server
            .state
            .lock()
            .await
            .drop_next_accepts
            .store(1, Ordering::Release);
        let mut s2 = dial_tcp_with_fallback_tracked(
            Some(&bridge),
            "berth-live-stream",
            "po0-hk",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect("s2 loopback accept");
        let s2_inst = s2.fabric_route.clone().expect("via fabric");
        assert_eq!(s2_inst.route_id, gen0_route_id);
        let mut probe = [0u8; 4];
        let _ = s2.stream.write_all(b"drop").await;
        assert!(matches!(s2.stream.read(&mut probe).await, Ok(0) | Err(_)));
        drop(s2);

        {
            let mut st = server.state.lock().await;
            st.routing_health.as_mut().unwrap().generation = 2;
            st.resolve_response = Some(CarrierResolveResponse {
                matched_dst_node_id: "po0-hk".into(),
                used_default: false,
                enforcement_mode: RoutingEnforcementMode::Advisory,
                selected: Some(path2.clone()),
                primary: Some(FibPath {
                    healthy: false,
                    ..path1
                }),
                backups: vec![path2.clone()],
                failover_active: true,
                direct_allowed: true,
                recommended_chain: path2.full_chain,
                reason: "eth1 dropped; switch to eth2".into(),
            });
        }
        assert_eq!(
            bridge.report_early_upstream_drop(&s2_inst).await,
            EarlyDropFeedback::FastRetryRecommended
        );
        assert_eq!(bridge.active_route_count().await, 0);
        assert_eq!(
            bridge.retired_route_count().await,
            1,
            "old route with active stream s1 must stay in retired_routes while draining"
        );
        assert!(
            !server
                .state
                .lock()
                .await
                .unregister_route_calls
                .contains(&gen0_route_id),
            "old daemon listener must NOT be deleted while live stream s1 is still active"
        );

        // 3. Replacement dial `s3` MUST allocate a new generation-suffixed route_id (`-g1`),
        //    opening a brand new listener without cancelling `s1`!
        let mut s3 = dial_tcp_with_fallback_tracked(
            Some(&bridge),
            "berth-live-stream",
            "po0-hk",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect("replacement gen 1 stream");
        let gen1_route_id = s3.fabric_route_id().expect("via fabric").to_owned();
        assert_ne!(
            gen1_route_id, gen0_route_id,
            "replacement route must use a fresh generation route_id"
        );
        assert!(
            gen1_route_id.ends_with("-g1") && is_valid_route_id(&gen1_route_id),
            "unexpected replacement route_id `{gen1_route_id}`"
        );
        s3.stream.write_all(b"gen1ok").await.unwrap();
        s3.stream.read_exact(&mut buf6).await.unwrap();
        assert_eq!(&buf6, b"gen1ok");

        // 4. PROVE `s1` on the old generation stayed alive completely uninterrupted!
        s1.stream.write_all(b"alive!").await.unwrap();
        s1.stream.read_exact(&mut buf6).await.unwrap();
        assert_eq!(&buf6, b"alive!");

        // 5. Once `s1` finishes and drops its `FabricStreamLease`, the background reaper MUST
        //    automatically unregister the retired gen-0 listener via `DELETE /v1/routes/<old>`.
        drop(s1);
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let reclaimed = {
                let st = server.state.lock().await;
                st.unregister_route_calls.contains(&gen0_route_id)
                    && !st.routes.contains_key(&gen0_route_id)
            };
            if reclaimed && bridge.retired_route_count().await == 0 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for automatic reclamation of drained retired route {gen0_route_id}"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        // `s3` on generation 1 must STILL be alive and unaffected by gen-0 reclamation!
        s3.stream.write_all(b"still1").await.unwrap();
        s3.stream.read_exact(&mut buf6).await.unwrap();
        assert_eq!(&buf6, b"still1");
        drop(s3);

        bridge.shutdown().await;
        assert!(
            server.state.lock().await.routes.is_empty(),
            "shutdown must leave zero active/retired listeners on fabricd"
        );
        server.stop().await;
        let _ = stop_echo.send(true);
    }

    #[tokio::test]
    async fn retired_routes_reclaim_on_direct_fallback_and_unconditionally_on_shutdown() {
        // Verify generation suffix stays within MAX_ROUTE_ID_LEN even for a 128-char base ID.
        let long_base = make_destination_route_id(
            &"a".repeat(120),
            "node-long-target",
            "127.0.0.1:443",
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
        );
        assert_eq!(long_base.len(), MAX_ROUTE_ID_LEN);
        let long_gen = make_generation_route_id(&long_base, 7);
        assert_ne!(long_gen, long_base);
        assert!(long_gen.len() <= MAX_ROUTE_ID_LEN);
        assert!(is_valid_route_id(&long_gen));

        let server = MockFabricServer::start_tcp(Some("r2-p1-3-tok"), 60).await;
        let (echo_addr, hits, stop_echo) = spawn_echo_server().await;
        {
            let mut st = server.state.lock().await;
            st.drop_on_accept_egress_if = Some(None);
            st.routing_health = Some(RoutingHealthResponse {
                local_node_id: "node-7".into(),
                table_configured: false,
                generation: 0,
                neighbors: BTreeMap::new(),
            });
        }
        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                auth_token: "r2-p1-3-tok".into(),
                ..Default::default()
            },
            7,
            "node-7",
            Duration::from_secs(2),
            Duration::from_secs(5),
        )
        .await
        .expect("bridge started");

        // Part A: Early drop when stream already dropped (`active_streams == 0`) followed by
        // direct fallback (destination X never revisited on fabricd) MUST immediately unregister
        // the daemon listener with zero leaks!
        let d_x = dial_tcp_with_fallback_tracked(
            Some(&bridge),
            "berth-reclaim-x",
            "peer-x",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect("dial X");
        let inst_x = d_x.fabric_route.clone().expect("via fabric");
        drop(d_x);
        assert_eq!(
            bridge.report_early_upstream_drop(&inst_x).await,
            EarlyDropFeedback::FastRetryRecommended
        );
        assert_eq!(bridge.active_route_count().await, 0);
        assert_eq!(bridge.retired_route_count().await, 0);
        {
            let st = server.state.lock().await;
            assert!(
                st.unregister_route_calls.contains(&inst_x.route_id),
                "idle evicted route must be unregistered immediately via DELETE /v1/routes/<id>"
            );
            assert!(
                st.routes.is_empty(),
                "zero leaked daemon listeners after direct fallback"
            );
        }

        // Next dial to X goes direct (never revisits fabricd for X); listener stays cleaned up.
        let hits_before_direct = hits.load(Ordering::Relaxed);
        let mut d_direct = dial_tcp_with_fallback_tracked(
            Some(&bridge),
            "berth-reclaim-x",
            "peer-x",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect("direct fallback for X");
        assert!(!d_direct.via_fabric());
        assert_eq!(d_direct.stream.peer_addr().unwrap(), echo_addr);
        d_direct.stream.write_all(b"ok").await.unwrap();
        let mut b2 = [0u8; 2];
        d_direct.stream.read_exact(&mut b2).await.unwrap();
        assert_eq!(&b2, b"ok");
        assert_eq!(hits.load(Ordering::Relaxed), hits_before_direct + 1);
        assert!(server.state.lock().await.routes.is_empty());

        // Part B: Route Y retired while stream `d_y` is still alive (`retired_route_count == 1`),
        // then `bridge.shutdown()` MUST unconditionally unregister the retired listener too!
        let d_y = dial_tcp_with_fallback_tracked(
            Some(&bridge),
            "berth-reclaim-y",
            "peer-y",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect("dial Y");
        let inst_y = d_y.fabric_route.clone().expect("via fabric");
        assert_eq!(
            bridge.report_early_upstream_drop(&inst_y).await,
            EarlyDropFeedback::FastRetryRecommended
        );
        assert_eq!(bridge.retired_route_count().await, 1);
        assert!(
            server.state.lock().await.routes.contains_key(&inst_y.route_id),
            "route Y remains alive while d_y lease is held"
        );

        bridge.shutdown().await;
        {
            let st = server.state.lock().await;
            assert!(
                st.unregister_route_calls.contains(&inst_y.route_id),
                "shutdown must unconditionally unregister still-retired listeners"
            );
            assert!(
                st.routes.is_empty(),
                "zero leaked daemon listeners after shutdown"
            );
        }
        drop(d_y);
        server.stop().await;
        let _ = stop_echo.send(true);
    }

    #[tokio::test]
    async fn boring_ssl_zero_return_and_tls_alerts_are_not_classified_as_early_fabric_drops() {
        use crate::cage::{
            LandingCageExecutor, OwnedTarget, is_retryable_boring_handshake_error,
        };
        use boring::ssl::{ErrorCode, SslConnector, SslMethod, SslVerifyMode};
        use std::io::ErrorKind;
        use tokio_boring::client::Connector as BoringConnector;

        // 1. Direct classifier assertions: `ErrorCode::ZERO_RETURN` (clean TLS close_notify) and
        //    `ErrorCode::SSL` (TLS cert/protocol alert) MUST NEVER be treated as fabric drops!
        assert!(!is_retryable_boring_handshake_error(
            Some(ErrorCode::ZERO_RETURN),
            None,
            "clean TLS close_notify"
        ));
        assert!(!is_retryable_boring_handshake_error(
            Some(ErrorCode::ZERO_RETURN),
            Some(ErrorKind::UnexpectedEof),
            "unexpected eof"
        ));
        assert!(!is_retryable_boring_handshake_error(
            Some(ErrorCode::SSL),
            None,
            "certificate verify failed"
        ));
        assert!(!is_retryable_boring_handshake_error(
            None,
            Some(ErrorKind::TimedOut),
            "timed out"
        ));
        assert!(is_retryable_boring_handshake_error(
            Some(ErrorCode::SYSCALL),
            Some(ErrorKind::UnexpectedEof),
            "unexpected eof"
        ));
        assert!(is_retryable_boring_handshake_error(
            Some(ErrorCode::SYSCALL),
            Some(ErrorKind::ConnectionReset),
            "connection reset"
        ));
        assert!(is_retryable_boring_handshake_error(
            Some(ErrorCode::SYSCALL),
            None,
            "unexpected EOF"
        ));

        // 2. End-to-end BoringSSL test: peer sends a clean TLS `close_notify` alert record
        //    (content_type=21 alert, version=0x0303, len=2, level=1 warning, desc=0 close_notify)
        //    in response to ClientHello. This proves `fabricd` DID reach the remote TLS peer, so
        //    `dial_validated_boring_tls` MUST NOT retry or evict the healthy `fabricd` route!
        let alert_ln = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let alert_addr = alert_ln.local_addr().unwrap();
        let peer_hits = Arc::new(AtomicUsize::new(0));
        let peer_hits_bg = Arc::clone(&peer_hits);
        let (stop_tx, mut stop_rx) = watch::channel(false);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() { break; }
                    }
                    res = alert_ln.accept() => {
                        let Ok((mut stream, _)) = res else { break; };
                        peer_hits_bg.fetch_add(1, Ordering::Relaxed);
                        tokio::spawn(async move {
                            let mut ch = [0u8; 512];
                            let _ = stream.read(&mut ch).await;
                            // TLS 1.2 Alert record: warning(1), close_notify(0).
                            let _ = stream.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00]).await;
                            let _ = stream.shutdown().await;
                        });
                    }
                }
            }
        });

        let server = MockFabricServer::start_tcp(Some("r2-p1-6-tok"), 60).await;
        {
            let mut st = server.state.lock().await;
            st.routing_health = Some(RoutingHealthResponse {
                local_node_id: "landing-15".into(),
                table_configured: false,
                generation: 0,
                neighbors: BTreeMap::new(),
            });
        }
        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                auth_token: "r2-p1-6-tok".into(),
                proxy_egress: true,
                ..Default::default()
            },
            15,
            "landing-15",
            Duration::from_secs(2),
            Duration::from_secs(5),
        )
        .await
        .expect("bridge started");

        let guard = Arc::new(
            CompatSsrfGuard::new(&[], &[alert_addr.to_string()]).with_fabric(Arc::clone(&bridge)),
        );
        let exec = LandingCageExecutor::new(guard);
        let mut cli_b = SslConnector::builder(SslMethod::tls()).unwrap();
        cli_b.set_verify(SslVerifyMode::NONE);
        let test_connector: BoringConnector<OwnedTarget> = BoringConnector::new(cli_b).unwrap();

        let err = exec
            .dial_validated_boring_tls("127.0.0.1", alert_addr.port(), &test_connector)
            .await
            .expect_err("TLS close_notify alert during handshake must fail without retrying");
        assert!(
            err.to_string().contains("TLS handshake"),
            "unexpected error: {err}"
        );
        assert_eq!(
            peer_hits.load(Ordering::Relaxed),
            1,
            "TLS close_notify alert must NOT trigger a second dial/retry"
        );
        assert_eq!(
            bridge.active_route_count().await,
            1,
            "TLS close_notify alert must NOT evict the healthy fabricd route"
        );

        let _ = stop_tx.send(true);
        bridge.shutdown().await;
        server.stop().await;
    }

    #[tokio::test]
    async fn retired_draining_streams_never_force_deleted_idle_retirement_bumps_gen_and_failed_delete_retries() {
        let server = MockFabricServer::start_tcp(Some("r3-tok-1"), 60).await;
        let (echo_addr, stop_echo) = spawn_persistent_echo_server().await;
        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                auth_token: "r3-tok-1".into(),
                max_cached_routes: 1,
                ..Default::default()
            },
            7,
            "node-7",
            Duration::from_secs(2),
            Duration::from_secs(5),
        )
        .await
        .expect("bridge started");

        // 1. Fix 1: With `max_cached_routes = 1`, open 3 live streams across 3 destinations so 2
        //    draining routes sit in `retired_routes` (> max_cached_routes). Neither draining route
        //    may be force-deleted while `active_streams > 0`!
        let mut s1 = dial_tcp_with_fallback_tracked(
            Some(&bridge),
            "berth-r3-a",
            "peer-a",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect("s1");
        let id1 = s1.fabric_route_id().expect("s1 fabric").to_owned();

        let mut s2 = dial_tcp_with_fallback_tracked(
            Some(&bridge),
            "berth-r3-b",
            "peer-b",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect("s2");
        let id2 = s2.fabric_route_id().expect("s2 fabric").to_owned();

        let mut s3 = dial_tcp_with_fallback_tracked(
            Some(&bridge),
            "berth-r3-c",
            "peer-c",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect("s3");
        let id3 = s3.fabric_route_id().expect("s3 fabric").to_owned();

        assert_eq!(bridge.active_route_count().await, 1);
        assert_eq!(bridge.retired_route_count().await, 2);
        assert!(
            server.state.lock().await.unregister_route_calls.is_empty(),
            "draining retired routes with active_streams > 0 must NEVER be force-unregistered"
        );
        // Prove ALL 3 live streams remain uninterrupted!
        for (stream, tag) in [
            (&mut s1.stream, b"one!"),
            (&mut s2.stream, b"two!"),
            (&mut s3.stream, b"tre!"),
        ] {
            stream.write_all(tag).await.unwrap();
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, tag);
        }

        // 2. Fix 3: Inject transient 503 on `DELETE /v1/routes/<id>` and drop `s1` + `s2`.
        //    Retired routes MUST remain tracked in `retired_routes` until DELETE succeeds or 404!
        server.state.lock().await.unregister_error = Some((503, "busy".into(), "retry".into()));
        drop(s1);
        drop(s2);
        let wait_attempt = Instant::now() + Duration::from_secs(2);
        loop {
            let calls = server.state.lock().await.unregister_route_calls.clone();
            if calls.contains(&id1) && calls.contains(&id2) {
                break;
            }
            assert!(Instant::now() < wait_attempt, "expected DELETE attempts");
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(
            bridge.retired_route_count().await,
            2,
            "retired routes whose DELETE returned 503 must remain tracked for retry"
        );
        assert!(server.state.lock().await.routes.contains_key(&id1));
        assert!(server.state.lock().await.routes.contains_key(&id2));

        // Clear transient DELETE error -> retry reclaims both `id1` and `id2` cleanly!
        server.state.lock().await.unregister_error = None;
        bridge.reclaim_drained_retired_routes().await;
        assert_eq!(bridge.retired_route_count().await, 0);
        {
            let st = server.state.lock().await;
            assert!(!st.routes.contains_key(&id1));
            assert!(!st.routes.contains_key(&id2));
            assert!(st.routes.contains_key(&id3));
        }

        // 3. Fix 2: Drop `s3` (`active_streams == 0`), retire via `invalidate_route`, and verify
        //    the next dial for destination C ALWAYS advances generation (`-g<N>`) even when idle!
        drop(s3);
        bridge.invalidate_route(&id3).await;
        assert_eq!(bridge.active_route_count().await, 0);
        assert_eq!(bridge.retired_route_count().await, 0);
        assert!(!server.state.lock().await.routes.contains_key(&id3));

        let s3_next = dial_tcp_with_fallback_tracked(
            Some(&bridge),
            "berth-r3-c",
            "peer-c",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect("redial destination C after idle retirement");
        let id3_next = s3_next.fabric_route_id().expect("s3_next fabric").to_owned();
        assert_ne!(
            id3_next, id3,
            "idle route retirement must still advance generation so delayed DELETE cannot cancel redial"
        );
        assert!(is_valid_route_id(&id3_next));
        drop(s3_next);

        bridge.shutdown().await;
        assert!(server.state.lock().await.routes.is_empty());
        server.stop().await;
        let _ = stop_echo.send(true);
    }

    #[tokio::test]
    async fn transient_heartbeat_failure_preserves_route_generations_and_draining_retired_routes() {
        let server = MockFabricServer::start_tcp(Some("r3-tok-2"), 1).await;
        let (echo_addr, stop_echo) = spawn_persistent_echo_server().await;
        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                auth_token: "r3-tok-2".into(),
                ..Default::default()
            },
            7,
            "node-7",
            Duration::from_secs(2),
            Duration::from_millis(80),
        )
        .await
        .expect("bridge started");

        // Open live persistent stream `s_live` on destination X AND an idle cached route on Y.
        let mut s_live = dial_tcp_with_fallback_tracked(
            Some(&bridge),
            "berth-r3-live",
            "peer-x",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect("live stream X");
        let live_id = s_live.fabric_route_id().expect("via fabric").to_owned();
        s_live.stream.write_all(b"pre!").await.unwrap();
        let mut buf4 = [0u8; 4];
        s_live.stream.read_exact(&mut buf4).await.unwrap();
        assert_eq!(&buf4, b"pre!");

        let d_idle = dial_tcp_with_fallback_tracked(
            Some(&bridge),
            "berth-r3-idle",
            "peer-y",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect("idle route Y");
        let idle_id = d_idle.fabric_route_id().expect("via fabric").to_owned();
        drop(d_idle);

        // Inject a transient heartbeat 503 WITHOUT restarting fabricd (daemon still holds listeners!).
        server.state.lock().await.heartbeat_error =
            Some((503, "transient".into(), "control plane busy".into()));
        let wait_degraded = Instant::now() + Duration::from_secs(3);
        while bridge.is_registered().await {
            assert!(
                Instant::now() < wait_degraded,
                "bridge did not degrade on heartbeat 503"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(bridge.active_route_count().await, 0);
        assert_eq!(
            bridge.retired_route_count().await,
            2,
            "transient heartbeat failure must move routes to retired_routes instead of dropping them"
        );

        // Recover control plane: reconnect MUST reclaim idle `idle_id` while keeping `live_id`
        // intact, and redialing destination X MUST allocate a distinct `-g<N>` ID!
        server.state.lock().await.heartbeat_error = None;
        let wait_reconnect = Instant::now() + Duration::from_secs(3);
        while !bridge.is_registered().await {
            assert!(
                Instant::now() < wait_reconnect,
                "bridge did not reconnect after heartbeat 503 cleared"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let wait_idle_reclaim = Instant::now() + Duration::from_secs(2);
        loop {
            let reclaimed = {
                let st = server.state.lock().await;
                !st.routes.contains_key(&idle_id) && st.unregister_route_calls.contains(&idle_id)
            };
            if reclaimed && bridge.retired_route_count().await == 1 {
                break;
            }
            assert!(
                Instant::now() < wait_idle_reclaim,
                "idle route retired during transient outage was not reclaimed after reconnect"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        // Redial destination X: MUST get a strictly distinct generation ID so `s_live` survives!
        let mut s_new = dial_tcp_with_fallback_tracked(
            Some(&bridge),
            "berth-r3-live",
            "peer-x",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect("redial X after transient outage");
        let new_id = s_new.fabric_route_id().expect("via fabric").to_owned();
        assert_ne!(
            new_id, live_id,
            "preserved next_route_gen must prevent colliding with still-draining route after transient outage"
        );
        s_new.stream.write_all(b"new!").await.unwrap();
        s_new.stream.read_exact(&mut buf4).await.unwrap();
        assert_eq!(&buf4, b"new!");

        // Original `s_live` MUST STILL be alive uninterrupted!
        s_live.stream.write_all(b"old!").await.unwrap();
        s_live.stream.read_exact(&mut buf4).await.unwrap();
        assert_eq!(&buf4, b"old!");

        // Dropping `s_live` reclaims `live_id` automatically!
        drop(s_live);
        let wait_live_reclaim = Instant::now() + Duration::from_secs(2);
        loop {
            let reclaimed = {
                let st = server.state.lock().await;
                !st.routes.contains_key(&live_id) && st.unregister_route_calls.contains(&live_id)
            };
            if reclaimed && bridge.retired_route_count().await == 0 {
                break;
            }
            assert!(
                Instant::now() < wait_live_reclaim,
                "draining route from transient outage did not self-reclaim after last lease dropped"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        drop(s_new);
        bridge.shutdown().await;
        assert!(server.state.lock().await.routes.is_empty());
        server.stop().await;
        let _ = stop_echo.send(true);
    }

    // ========================================================================
    // CODEX_SOTA_SPEC §5: HarborFabric Trunk Integration Tests
    // ========================================================================

    #[test]
    fn trunk_golden_json_wire_parity_and_config_env_overrides() {
        // 1. Exact golden JSON wire parity against HarborFabric/crates/fabric-proto/src/trunk.rs
        assert_eq!(
            serde_json::to_string(&TrunkProtectionMode::E2eTls13).unwrap(),
            "\"e2e_tls13\""
        );
        assert_eq!(
            serde_json::to_string(&TrunkProtectionMode::PassthroughSplice).unwrap(),
            "\"passthrough_splice\""
        );
        assert_eq!(
            serde_json::to_string(&TrunkCipherDto::Auto).unwrap(),
            "\"auto\""
        );
        assert_eq!(
            serde_json::to_string(&TrunkCipherDto::Aes128Gcm).unwrap(),
            "\"aes_128_gcm\""
        );
        assert_eq!(
            serde_json::to_string(&TrunkCipherDto::ChaCha20Poly1305).unwrap(),
            "\"chacha20_poly1305\""
        );
        for (code, wire, hard_deny, fallback) in [
            (TrunkErrorCode::CarrierPolicyRejected, "carrier_policy_rejected", true, false),
            (TrunkErrorCode::AuthorizationRevoked, "authorization_revoked", true, false),
            (TrunkErrorCode::ReplayRejected, "replay_rejected", true, false),
            (TrunkErrorCode::QuotaExhausted, "quota_exhausted", true, false),
            (TrunkErrorCode::TrunkUnavailable, "trunk_unavailable", false, true),
            (TrunkErrorCode::UnsupportedCapability, "unsupported_capability", false, true),
            (TrunkErrorCode::ServiceUnavailable, "service_unavailable", false, true),
            (TrunkErrorCode::StaleGeneration, "stale_generation", false, false),
            (TrunkErrorCode::DeliveryUncertain, "delivery_uncertain", false, false),
        ] {
            assert_eq!(code.as_str(), wire);
            assert_eq!(TrunkErrorCode::from_api_code(wire), Some(code));
            assert_eq!(serde_json::to_string(&code).unwrap(), format!("\"{wire}\""));
            assert_eq!(code.is_hard_deny(), hard_deny);
            assert_eq!(code.allows_authorized_fallback(), fallback);
        }

        let reg_req = RegisterTrunkServiceRequest {
            business_id: "berth-edge-node-7".into(),
            tenant_id: String::new(),
            service_tag: "berth.h2c".into(),
            local_target: TrunkLocalTarget::LoopbackTcp {
                addr: SocketAddr::from(([127, 0, 0, 1], 19443)),
            },
            permitted_modes: vec![TrunkProtectionMode::E2eTls13],
            max_lanes: 1,
            one_shot: false,
            ttl_secs: 60,
            authorization_ref: None,
        };
        let reg_val = serde_json::to_value(&reg_req).unwrap();
        assert_eq!(reg_val["service_tag"], "berth.h2c");
        assert_eq!(reg_val["local_target"]["kind"], "loopback_tcp");
        assert_eq!(reg_val["local_target"]["addr"], "127.0.0.1:19443");
        assert_eq!(reg_val["permitted_modes"], serde_json::json!(["e2e_tls13"]));
        let reg_rt: RegisterTrunkServiceRequest = serde_json::from_value(reg_val).unwrap();
        assert_eq!(reg_rt, reg_req);

        let pull_val = serde_json::to_value(&TrunkLocalTarget::AcceptPull).unwrap();
        assert_eq!(pull_val, serde_json::json!({ "kind": "accept_pull" }));

        let dial_req = DialTrunkRequest {
            business_id: "berth-edge-node-7".into(),
            tenant_id: None,
            dst_node_id: "hyonix-hk".into(),
            service_tag: "berth.brt2".into(),
            mode: TrunkProtectionMode::PassthroughSplice,
            cipher: TrunkCipherDto::Aes128Gcm,
            traffic_class: TrafficClass::Interactive,
            bundle_id: "0123456789abcdef0123456789abcdef".into(),
            lane_index: 0,
            lane_count: 1,
            authorization_ref: "secret-auth-ref-xyz".into(),
            manifest_hash_hex: Some("aa".repeat(32)),
            allow_backup_only: true,
            bounded_transfer_bytes: None,
        };
        assert!(format!("{dial_req:?}").contains("[REDACTED]"));
        assert!(!format!("{dial_req:?}").contains("secret-auth-ref-xyz"));
        let dial_val = serde_json::to_value(&dial_req).unwrap();
        assert_eq!(dial_val["mode"], "passthrough_splice");
        assert_eq!(dial_val["cipher"], "aes_128_gcm");
        assert_eq!(dial_val["traffic_class"], "interactive");
        assert!(dial_val.get("bounded_transfer_bytes").is_none());
        let dial_rt: DialTrunkRequest = serde_json::from_value(dial_val).unwrap();
        assert_eq!(dial_rt, dial_req);

        let dial_resp = DialTrunkResponse {
            flow_id: "0123456789abcdef0123456789abcdef".into(),
            attach_endpoint: "tcp://127.0.0.1:9445".into(),
            attach_ticket: "super-secret-ticket-hex".into(),
            route_generation: 7,
            effective_chain: vec!["po0-gz".into(), "hyonix-hk".into()],
            mode: TrunkProtectionMode::E2eTls13,
            cipher: TrunkCipherDto::Aes128Gcm,
            channel_binding_hex: "ab".repeat(32),
            attach_timeout_ms: 5000,
        };
        assert!(format!("{dial_resp:?}").contains("[REDACTED]"));
        assert!(!format!("{dial_resp:?}").contains("super-secret-ticket-hex"));
        let dial_resp_rt: DialTrunkResponse =
            serde_json::from_slice(&serde_json::to_vec(&dial_resp).unwrap()).unwrap();
        assert_eq!(dial_resp_rt, dial_resp);

        let accept_resp = AcceptTrunkResponse {
            flow_id: "0123456789abcdef0123456789abcdef".into(),
            bundle_id: "fedcba9876543210fedcba9876543210".into(),
            lane_index: 0,
            lane_count: 1,
            origin_node_id: "po0-gz".into(),
            service_tag: "berth.brt2".into(),
            mode: TrunkProtectionMode::PassthroughSplice,
            cipher: TrunkCipherDto::ChaCha20Poly1305,
            channel_binding_hex: "cd".repeat(32),
            attach_endpoint: "tcp://127.0.0.1:9446".into(),
            attach_ticket: "accept-secret-ticket".into(),
            attach_timeout_ms: 5000,
            route_generation: 7,
        };
        assert!(format!("{accept_resp:?}").contains("[REDACTED]"));
        assert!(!format!("{accept_resp:?}").contains("accept-secret-ticket"));
        let accept_resp_rt: AcceptTrunkResponse =
            serde_json::from_slice(&serde_json::to_vec(&accept_resp).unwrap()).unwrap();
        assert_eq!(accept_resp_rt, accept_resp);

        // 2. Opt-in config defaults, env parsing, and strict loopback validation
        let mut cfg = FabricIntegrationConfig::default();
        cfg.normalize();
        assert!(!cfg.trunk_enabled, "trunk must be opt-in (default false)");
        assert_eq!(cfg.trunk_h2c_service_tag, DEFAULT_TRUNK_H2C_SERVICE_TAG);
        assert_eq!(cfg.trunk_brt2_service_tag, DEFAULT_TRUNK_BRT2_SERVICE_TAG);
        assert_eq!(cfg.trunk_mgmt_service_tag, DEFAULT_TRUNK_MGMT_SERVICE_TAG);
        assert!(!cfg.trunk_require_channel_binding);

        cfg.apply_trunk_env_values(
            Some("1"),
            Some("berth.h2c.v2"),
            Some("berth.brt2.v2"),
            Some("berth.bhe1.v2"),
            Some("15=landing-hk,hyonix-hk=hyonix-hk,10.0.0.2:19443=po0-hk"),
            Some("hub-hk"),
            Some("central-hk"),
            Some("8.8.8.8:9445"), // non-loopback MUST be rejected!
            Some("true"),
            Some("op-auth-ref"),
        );
        cfg.normalize();
        assert!(cfg.trunk_enabled);
        assert_eq!(cfg.trunk_h2c_service_tag, "berth.h2c.v2");
        assert_eq!(cfg.trunk_brt2_service_tag, "berth.brt2.v2");
        assert_eq!(cfg.trunk_mgmt_service_tag, "berth.bhe1.v2");
        assert_eq!(cfg.trunk_peer_map.get("15").map(String::as_str), Some("landing-hk"));
        assert_eq!(cfg.trunk_hub_peer_node_id.as_deref(), Some("hub-hk"));
        assert_eq!(cfg.trunk_mgmt_peer_node_id.as_deref(), Some("central-hk"));
        assert_eq!(
            cfg.trunk_loopback_attach_addr, None,
            "non-loopback trunk_loopback_attach_addr must be rejected"
        );
        assert!(cfg.trunk_require_channel_binding);
        assert_eq!(cfg.trunk_authorization_ref, "op-auth-ref");

        cfg.apply_trunk_env_values(
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some("127.0.0.1:9445"),
            None,
            None,
        );
        assert_eq!(
            cfg.trunk_loopback_attach_addr,
            Some(SocketAddr::from(([127, 0, 0, 1], 9445)))
        );

        // 3. Cache/route identity MUST separate protection modes, peers, and service tags
        let r_legacy = make_intent_route_id(
            "berth-hop-7",
            "landing-hk",
            "10.0.0.2:19443",
            LinkDirection::Unidirectional,
            NetworkScope::PrivateIntranet,
            &FabricTransportIntent::ExistingRoute,
        );
        let r_tls = make_intent_route_id(
            "berth-hop-7",
            "landing-hk",
            "10.0.0.2:19443",
            LinkDirection::Unidirectional,
            NetworkScope::PrivateIntranet,
            &FabricTransportIntent::TrunkAuthenticatedTls {
                peer_node_id: "landing-hk".into(),
                service_tag: "berth.h2c".into(),
            },
        );
        let r_opaque = make_intent_route_id(
            "berth-hop-7",
            "landing-hk",
            "10.0.0.2:19443",
            LinkDirection::Unidirectional,
            NetworkScope::PrivateIntranet,
            &FabricTransportIntent::TrunkOpaque {
                peer_node_id: "landing-hk".into(),
                service_tag: "berth.h2c".into(),
            },
        );
        let r_other_svc = make_intent_route_id(
            "berth-hop-7",
            "landing-hk",
            "10.0.0.2:19443",
            LinkDirection::Unidirectional,
            NetworkScope::PrivateIntranet,
            &FabricTransportIntent::TrunkAuthenticatedTls {
                peer_node_id: "landing-hk".into(),
                service_tag: "berth.bhe1".into(),
            },
        );
        let unique: HashSet<&str> = [
            r_legacy.as_str(),
            r_tls.as_str(),
            r_opaque.as_str(),
            r_other_svc.as_str(),
        ]
        .into_iter()
        .collect();
        assert_eq!(unique.len(), 4);
        for id in unique {
            assert!(is_valid_route_id(id), "invalid route id `{id}`");
        }
    }

    #[tokio::test]
    async fn trunk_loopback_hmac_mutual_challenge_tampered_mac_non_loopback_reject_and_uds_attach() {
        // 1. RFC 4231 Test Case 1 & 2 golden vectors for pure safe Rust `hmac_sha256`
        assert_eq!(
            hex::encode(hmac_sha256(&[0x0b; 20], &[b"Hi There"])),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            hex::encode(hmac_sha256(b"Jefe", &[b"what do ya want for nothing?"])),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        let a = [0x42u8; 32];
        let mut b = a;
        assert!(ct_eq_32(&a, &b));
        b[31] ^= 0x01;
        assert!(!ct_eq_32(&a, &b));

        // 2. Endpoint parser MUST reject non-loopback / zero-port / path-traversal attach endpoints
        assert!(matches!(
            parse_and_validate_trunk_attach_endpoint("tcp://127.0.0.1:9445"),
            Ok(ParsedTrunkAttachEndpoint::LoopbackTcp(sa)) if sa == SocketAddr::from(([127, 0, 0, 1], 9445))
        ));
        for bad in [
            "tcp://8.8.8.8:9445",
            "tcp://0.0.0.0:9445",
            "tcp://127.0.0.1:0",
            "tcp://[::]:9445",
            "http://127.0.0.1:9445",
            "unix://relative/path.sock",
            "unix:///run/../etc/passwd",
        ] {
            assert!(
                matches!(
                    parse_and_validate_trunk_attach_endpoint(bad),
                    Err(FabricTrunkError::SecurityViolation { .. })
                ),
                "expected SecurityViolation for `{bad}`"
            );
        }

        // 3. Full loopback mutual HMAC-SHA256 happy path + TCP_NODELAY/Keepalive + DELETE on drop
        let (echo_addr, echo_hits, stop_echo) = spawn_echo_server().await;
        let server = MockFabricServer::start_tcp(Some("trunk-tok"), 60).await;
        server
            .state
            .lock()
            .await
            .trunk_upstream_targets
            .insert("berth.h2c".into(), echo_addr);

        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                auth_token: "trunk-tok".into(),
                trunk_enabled: true,
                ..Default::default()
            },
            7,
            "ingress-7",
            Duration::from_secs(2),
            Duration::from_secs(5),
        )
        .await
        .expect("bridge started");

        let caps = bridge.trunk_capabilities().await.expect("trunk caps");
        assert!(caps.trunk_enabled);
        assert!(caps.supported_modes.contains(&TrunkProtectionMode::E2eTls13));

        // Reject non-loopback service registration locally BEFORE hitting fabricd
        let bad_svc = RegisterTrunkServiceRequest {
            business_id: bridge.business_id().to_owned(),
            tenant_id: String::new(),
            service_tag: "berth.bad".into(),
            local_target: TrunkLocalTarget::LoopbackTcp {
                addr: SocketAddr::from(([8, 8, 8, 8], 19443)),
            },
            permitted_modes: vec![TrunkProtectionMode::E2eTls13],
            max_lanes: 1,
            one_shot: false,
            ttl_secs: 60,
            authorization_ref: None,
        };
        assert!(matches!(
            bridge.register_trunk_service(&bad_svc).await,
            Err(FabricTrunkError::SecurityViolation { .. })
        ));

        let good_svc = RegisterTrunkServiceRequest {
            business_id: bridge.business_id().to_owned(),
            tenant_id: String::new(),
            service_tag: "berth.h2c".into(),
            local_target: TrunkLocalTarget::LoopbackTcp { addr: echo_addr },
            permitted_modes: vec![TrunkProtectionMode::E2eTls13],
            max_lanes: 1,
            one_shot: false,
            ttl_secs: 60,
            authorization_ref: None,
        };
        let reg_resp = bridge
            .register_trunk_service(&good_svc)
            .await
            .expect("register loopback trunk service");
        let hb_resp = bridge
            .heartbeat_trunk_service(&TrunkServiceHeartbeatRequest {
                business_id: bridge.business_id().to_owned(),
                service_id: reg_resp.service_id.clone(),
                service_tag: reg_resp.service_tag.clone(),
                service_mapping_generation: reg_resp.service_mapping_generation,
            })
            .await
            .expect("heartbeat trunk service");
        assert_eq!(hb_resp.service_tag, "berth.h2c");

        let mut dialed = bridge
            .dial_trunk(
                "landing-hk",
                "berth.h2c",
                TrunkProtectionMode::E2eTls13,
                None,
                Instant::now() + Duration::from_secs(3),
            )
            .await
            .expect("trunk dial + loopback HMAC-SHA256 attach");
        assert!(dialed.is_trunk());
        assert_eq!(
            dialed.actual_transport_intent(),
            FabricTransportIntent::TrunkAuthenticatedTls {
                peer_node_id: "landing-hk".into(),
                service_tag: "berth.h2c".into(),
            }
        );
        assert!(dialed.stream.as_tcp().unwrap().nodelay().unwrap());
        assert!(SockRef::from(dialed.stream.as_tcp().unwrap()).keepalive().unwrap());
        let flow_id = dialed.trunk_context().unwrap().flow_id.clone();

        dialed.stream.write_all(b"ping-trunk").await.unwrap();
        let mut buf = [0u8; 10];
        dialed.stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping-trunk");
        assert_eq!(echo_hits.load(Ordering::Relaxed), 1);

        // Dropping DialedTcp MUST queue and execute DELETE /v1/trunk/flows/{flow_id}
        drop(dialed);
        let wait_cancel = Instant::now() + Duration::from_secs(2);
        loop {
            if server
                .state
                .lock()
                .await
                .trunk_cancelled_flows
                .contains(&flow_id)
            {
                break;
            }
            assert!(
                Instant::now() < wait_cancel,
                "dropping trunk DialedTcp did not cancel flow via DELETE /v1/trunk/flows/{{id}}"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        // 4. Tampered server HMAC-SHA256 -> SecurityViolation (PermissionDenied, NEVER falls back to direct!)
        server.state.lock().await.trunk_tamper_server_mac = true;
        let tampered_err = dial_stream_with_intent_tracked(
            Some(&bridge),
            "berth-hop-7",
            "landing-hk",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PrivateIntranet,
            &FabricTransportIntent::TrunkAuthenticatedTls {
                peer_node_id: "landing-hk".into(),
                service_tag: "berth.h2c".into(),
            },
            None,
            Duration::from_secs(3),
        )
        .await
        .expect_err("tampered server_mac MUST be rejected");
        assert_eq!(tampered_err.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(
            echo_hits.load(Ordering::Relaxed),
            1,
            "tampered server_mac MUST NOT fall back to direct dial"
        );
        server.state.lock().await.trunk_tamper_server_mac = false;

        // 5. Non-loopback attach_endpoint -> SecurityViolation BEFORE dialing + cancels flow
        server.state.lock().await.trunk_override_attach_endpoint =
            Some("tcp://8.8.8.8:9445".into());
        let non_loop_err = dial_stream_with_intent_tracked(
            Some(&bridge),
            "berth-hop-7",
            "landing-hk",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PrivateIntranet,
            &FabricTransportIntent::TrunkAuthenticatedTls {
                peer_node_id: "landing-hk".into(),
                service_tag: "berth.h2c".into(),
            },
            None,
            Duration::from_secs(3),
        )
        .await
        .expect_err("non-loopback attach_endpoint MUST be rejected");
        assert_eq!(non_loop_err.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(echo_hits.load(Ordering::Relaxed), 1);
        server.state.lock().await.trunk_override_attach_endpoint = None;

        // 6. Mode downgrade (fabricd returns PassthroughSplice for E2eTls13 request) -> SecurityViolation
        server.state.lock().await.trunk_override_dial_mode =
            Some(TrunkProtectionMode::PassthroughSplice);
        let downgrade_err = dial_stream_with_intent_tracked(
            Some(&bridge),
            "berth-hop-7",
            "landing-hk",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PrivateIntranet,
            &FabricTransportIntent::TrunkAuthenticatedTls {
                peer_node_id: "landing-hk".into(),
                service_tag: "berth.h2c".into(),
            },
            None,
            Duration::from_secs(3),
        )
        .await
        .expect_err("trunk mode downgrade MUST be rejected");
        assert_eq!(downgrade_err.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(echo_hits.load(Ordering::Relaxed), 1);
        server.state.lock().await.trunk_override_dial_mode = None;

        // 7. Unix UDS attach helper (`HFT1-ATTACH <64-hex>\n` -> `OK\n`) + bad-ack rejection
        #[cfg(unix)]
        {
            let dir = tempfile::tempdir().unwrap();
            let uds_path = dir.path().join("trunk-data.sock");
            let uds_ln = UnixListener::bind(&uds_path).unwrap();
            let ticket = "11".repeat(32);
            let ticket_bg = ticket.clone();
            let uds_task = tokio::spawn(async move {
                // First connection: valid ticket -> OK\n + echo 4 bytes
                let (mut s1, _) = uds_ln.accept().await.unwrap();
                let mut line = vec![0u8; UDS_ATTACH_PREFIX.len() + 65];
                s1.read_exact(&mut line).await.unwrap();
                assert_eq!(
                    std::str::from_utf8(&line).unwrap(),
                    format!("HFT1-ATTACH {ticket_bg}\n")
                );
                s1.write_all(b"OK\n").await.unwrap();
                let mut p = [0u8; 4];
                s1.read_exact(&mut p).await.unwrap();
                s1.write_all(&p).await.unwrap();

                // Second connection: rejected ack -> ERR\n
                let (mut s2, _) = uds_ln.accept().await.unwrap();
                let mut line2 = vec![0u8; UDS_ATTACH_PREFIX.len() + 65];
                s2.read_exact(&mut line2).await.unwrap();
                s2.write_all(b"ERR").await.unwrap();
            });
            let mut u1 = attach_uds_trunk_stream(&uds_path, &ticket, Duration::from_secs(2))
                .await
                .expect("UDS attach OK");
            u1.write_all(b"uds!").await.unwrap();
            let mut ubuf = [0u8; 4];
            u1.read_exact(&mut ubuf).await.unwrap();
            assert_eq!(&ubuf, b"uds!");
            drop(u1);

            assert!(matches!(
                attach_uds_trunk_stream(&uds_path, &ticket, Duration::from_secs(2)).await,
                Err(FabricTrunkError::SecurityViolation { .. })
            ));
            let _ = uds_task.await;
        }

        bridge.shutdown().await;
        server.stop().await;
        let _ = stop_echo.send(true);
    }

    #[tokio::test]
    async fn trunk_error_classification_hard_deny_vs_authorized_fallback_and_stale_generation_retry()
    {
        let (echo_addr, echo_hits, stop_echo) = spawn_echo_server().await;
        let server = MockFabricServer::start_tcp(Some("cls-tok"), 60).await;
        server
            .state
            .lock()
            .await
            .trunk_upstream_targets
            .insert("berth.h2c".into(), echo_addr);

        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                auth_token: "cls-tok".into(),
                trunk_enabled: true,
                ..Default::default()
            },
            7,
            "ingress-7",
            Duration::from_secs(2),
            Duration::from_secs(5),
        )
        .await
        .expect("bridge started");

        let intent = FabricTransportIntent::TrunkAuthenticatedTls {
            peer_node_id: "landing-hk".into(),
            service_tag: "berth.h2c".into(),
        };

        // 1. Every HARD DENY error MUST fail with PermissionDenied and ZERO direct/legacy fallback!
        for (status, code) in [
            (403, "carrier_policy_rejected"),
            (403, "authorization_revoked"),
            (409, "replay_rejected"),
            (429, "quota_exhausted"),
        ] {
            server.state.lock().await.trunk_dial_error =
                Some((status, code.to_owned(), format!("denied by {code}")));
            let err = dial_stream_with_intent_tracked(
                Some(&bridge),
                "berth-hop-7",
                "landing-hk",
                &echo_addr.to_string(),
                LinkDirection::Unidirectional,
                NetworkScope::PrivateIntranet,
                &intent,
                None,
                Duration::from_secs(3),
            )
            .await
            .expect_err("hard-deny error MUST NOT fall back");
            assert_eq!(
                err.kind(),
                std::io::ErrorKind::PermissionDenied,
                "expected PermissionDenied for {code}"
            );
            assert_eq!(
                echo_hits.load(Ordering::Relaxed),
                0,
                "hard-deny {code} must NEVER dial direct upstream"
            );
        }

        // 2. Authorized fallback errors MUST cleanly fall back to ExistingRoute / authorized direct
        let mut expected_hits = 0usize;
        for (status, code) in [
            (503, "trunk_unavailable"),
            (501, "unsupported_capability"),
            (503, "service_unavailable"),
        ] {
            server.state.lock().await.trunk_dial_error =
                Some((status, code.to_owned(), format!("fallback for {code}")));
            let mut dialed = dial_stream_with_intent_tracked(
                Some(&bridge),
                "berth-hop-7",
                "landing-hk",
                &echo_addr.to_string(),
                LinkDirection::Unidirectional,
                NetworkScope::PrivateIntranet,
                &intent,
                None,
                Duration::from_secs(3),
            )
            .await
            .expect("authorized fallback must succeed");
            assert!(!dialed.is_trunk());
            assert_eq!(
                dialed.actual_transport_intent(),
                FabricTransportIntent::ExistingRoute
            );
            dialed.stream.write_all(b"fb!!").await.unwrap();
            let mut b4 = [0u8; 4];
            dialed.stream.read_exact(&mut b4).await.unwrap();
            assert_eq!(&b4, b"fb!!");
            expected_hits += 1;
            assert_eq!(echo_hits.load(Ordering::Relaxed), expected_hits);
        }

        // 3. `409 stale_generation` invalidates cached plan and retries ONCE cleanly!
        {
            let mut st = server.state.lock().await;
            st.trunk_dial_error = None;
            st.trunk_dial_stale_once = true;
            st.trunk_plan_calls = 0;
            st.trunk_dial_calls = 0;
        }
        let mut recovered = dial_stream_with_intent_tracked(
            Some(&bridge),
            "berth-hop-7",
            "landing-hk",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PrivateIntranet,
            &intent,
            None,
            Duration::from_secs(3),
        )
        .await
        .expect("stale_generation should refresh plan and succeed on retry");
        assert!(recovered.is_trunk());
        assert_eq!(recovered.trunk_context().unwrap().route_generation, 2);
        {
            let st = server.state.lock().await;
            assert_eq!(st.trunk_dial_calls, 2, "must retry dial once after stale_generation");
            assert!(st.trunk_plan_calls >= 1, "must refresh trunk plan on stale_generation");
        }
        recovered.stream.write_all(b"gen2").await.unwrap();
        let mut b4 = [0u8; 4];
        recovered.stream.read_exact(&mut b4).await.unwrap();
        assert_eq!(&b4, b"gen2");
        drop(recovered);

        // 4. Hard-exhausted FabricBridge quota MUST hard-deny trunk dial (no quota bypass!)
        server.state.lock().await.hard_exhausted = true;
        assert_eq!(bridge.refresh_quota_status().await, Some(true));
        let quota_err = dial_stream_with_intent_tracked(
            Some(&bridge),
            "berth-hop-7",
            "landing-hk",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PrivateIntranet,
            &intent,
            None,
            Duration::from_secs(3),
        )
        .await
        .expect_err("hard_exhausted must hard-deny trunk dial");
        assert_eq!(quota_err.kind(), std::io::ErrorKind::PermissionDenied);

        bridge.shutdown().await;
        server.stop().await;
        let _ = stop_echo.send(true);
    }

    #[tokio::test]
    async fn brt2_trunk_opaque_channel_binding_match_mismatch_downgrade_and_legacy_compat() {
        use crate::admission::AdmissionGate;
        use crate::cage::LandingCageExecutor;
        use crate::config::{Config, ROLE_LANDING};
        use crate::reverse_tunnel::{EdgeBody, ReverseTunnelClient, ReverseTunnelHub};
        use crate::server::EdgeServer;
        use ed25519_dalek::SigningKey;
        use http::{Method, Request};
        use http_body_util::{BodyExt, Full};

        let hub_sk = SigningKey::from_bytes(&[31u8; 32]);
        let client_sk = SigningKey::from_bytes(&[32u8; 32]);
        let mut hub_peers = HashMap::new();
        hub_peers.insert(12i64, client_sk.verifying_key());
        let mut client_peers = HashMap::new();
        client_peers.insert(7i64, hub_sk.verifying_key());

        let mut landing_cfg = Config {
            node_id: 12,
            node_name: "landing-12".into(),
            roles: vec![ROLE_LANDING.into()],
            ..Config::default()
        };
        landing_cfg.apply_defaults();
        let ssrf = Arc::new(CompatSsrfGuard::new(&[], &[]));
        let landing_srv = EdgeServer::new(
            landing_cfg,
            None,
            AdmissionGate::new(None, None, None, 0, 0),
            None,
            None,
            LandingCageExecutor::new(Arc::clone(&ssrf)),
            ssrf,
        );

        let server = MockFabricServer::start_tcp(Some("brt2-trunk"), 60).await;
        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                auth_token: "brt2-trunk".into(),
                trunk_enabled: true,
                trunk_hub_peer_node_id: Some("hyonix-hk".into()),
                ..Default::default()
            },
            12,
            "landing-12",
            Duration::from_secs(2),
            Duration::from_secs(5),
        )
        .await
        .expect("bridge started");

        // 1. Happy path: TrunkOpaque + matching encrypted C channel-binding exchange -> H2 /healthz OK!
        let hub = ReverseTunnelHub::new(7, hub_sk.clone(), hub_peers.clone());
        hub.set_require_trunk_binding(true);
        let (stop_tx, stop_rx) = watch::channel(false);
        let hub_accept_task = tokio::spawn({
            let h = Arc::clone(&hub);
            let fb = Arc::clone(&bridge);
            let rx = stop_rx.clone();
            async move {
                h.run_trunk_accept_loop(fb, "berth.brt2".into(), rx).await;
            }
        });
        // Wait until AcceptPull service is registered in mock fabricd.
        let wait_reg = Instant::now() + Duration::from_secs(2);
        while !server
            .state
            .lock()
            .await
            .trunk_services
            .contains_key("berth.brt2")
        {
            assert!(Instant::now() < wait_reg, "hub did not register berth.brt2");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let client = ReverseTunnelClient::new_with_fabric_peer(
            12,
            client_sk.clone(),
            "127.0.0.1:1".into(), // unreachable direct address: proves traffic went over TrunkOpaque!
            Some("hyonix-hk".into()),
            client_peers.clone(),
            Some(Arc::clone(&bridge)),
        );
        let client_task = tokio::spawn({
            let c = Arc::clone(&client);
            let svc = landing_srv.service();
            let rx = stop_rx.clone();
            async move {
                c.run(svc, rx).await;
            }
        });

        let wait_conn = Instant::now() + Duration::from_secs(3);
        while !hub.connected_node_ids().contains(&12) {
            assert!(
                Instant::now() < wait_conn,
                "BRT2 TrunkOpaque client did not establish C-verified session"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        // Verify dial requested PassthroughSplice (TrunkOpaque) for real peer hyonix-hk
        {
            let st = server.state.lock().await;
            let last = st.trunk_dial_requests.last().expect("trunk dial recorded");
            assert_eq!(last.dst_node_id, "hyonix-hk");
            assert_eq!(last.service_tag, "berth.brt2");
            assert_eq!(last.mode, TrunkProtectionMode::PassthroughSplice);
        }
        let body: EdgeBody = Full::new(bytes::Bytes::new())
            .map_err(|never| match never {})
            .boxed();
        let req = Request::builder()
            .method(Method::GET)
            .uri("http://node-12.edge.internal/healthz")
            .body(body)
            .unwrap();
        let resp = hub
            .round_trip(12, req)
            .await
            .expect("H2 /healthz over C-bound BRT2 trunk");
        assert_eq!(resp.status(), 200);

        let _ = stop_tx.send(true);
        let _ = client_task.await;
        let _ = hub_accept_task.await;

        // 2. Swapped-C mismatch: hub has C_hub != C_client -> aborts BEFORE H2, peer NOT registered!
        {
            let mut st = server.state.lock().await;
            st.trunk_channel_binding_hex = Some("aa".repeat(32));
            st.trunk_accept_channel_binding_hex = Some("bb".repeat(32));
        }
        let hub_mismatch = ReverseTunnelHub::new(7, hub_sk.clone(), hub_peers.clone());
        let (stop_m_tx, stop_m_rx) = watch::channel(false);
        let hub_m_task = tokio::spawn({
            let h = Arc::clone(&hub_mismatch);
            let fb = Arc::clone(&bridge);
            let rx = stop_m_rx.clone();
            async move {
                h.run_trunk_accept_loop(fb, "berth.brt2".into(), rx).await;
            }
        });
        let client_m = ReverseTunnelClient::new_with_fabric_peer(
            12,
            client_sk.clone(),
            "127.0.0.1:1".into(),
            Some("hyonix-hk".into()),
            client_peers.clone(),
            Some(Arc::clone(&bridge)),
        );
        let client_m_task = tokio::spawn({
            let c = Arc::clone(&client_m);
            let svc = landing_srv.service();
            let rx = stop_m_rx.clone();
            async move {
                c.run(svc, rx).await;
            }
        });
        // Wait for at least one dial attempt and confirm zero peers registered!
        let dial_before = server.state.lock().await.trunk_dial_calls;
        let wait_attempt = Instant::now() + Duration::from_secs(2);
        while server.state.lock().await.trunk_dial_calls == dial_before {
            assert!(Instant::now() < wait_attempt, "client never dialed");
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(
            hub_mismatch.connected_node_ids().is_empty(),
            "swapped-C mismatch MUST abort tunnel before registering peer or starting H2"
        );
        let _ = stop_m_tx.send(true);
        let _ = client_m_task.await;
        let _ = hub_m_task.await;

        // 3. Anti-downgrade: legacy BRT2_VERSION=2 client MUST be rejected when hub requires binding!
        let hub_strict = ReverseTunnelHub::new(7, hub_sk.clone(), hub_peers.clone());
        hub_strict.set_require_trunk_binding(true);
        let strict_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let strict_addr = strict_probe.local_addr().unwrap();
        drop(strict_probe);
        let (stop_d_tx, stop_d_rx) = watch::channel(false);
        tokio::spawn({
            let h = Arc::clone(&hub_strict);
            let addr = strict_addr.to_string();
            async move {
                let _ = h.listen_and_serve(&addr, stop_d_rx).await;
            }
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        let legacy_client = ReverseTunnelClient::new(
            12,
            client_sk.clone(),
            strict_addr.to_string(),
            client_peers.clone(),
        );
        let legacy_task = tokio::spawn({
            let c = Arc::clone(&legacy_client);
            let svc = landing_srv.service();
            let rx = stop_d_tx.subscribe();
            async move {
                c.run(svc, rx).await;
            }
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            hub_strict.connected_node_ids().is_empty(),
            "legacy v2 client MUST be rejected when hub requires trunk channel binding"
        );
        let _ = stop_d_tx.send(true);
        let _ = legacy_task.await;

        // 4. Backward compatibility: when trunk is disabled, legacy BRT2_VERSION=2 connects cleanly!
        let hub_compat = ReverseTunnelHub::new(7, hub_sk, hub_peers);
        let compat_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let compat_addr = compat_probe.local_addr().unwrap();
        drop(compat_probe);
        let (stop_c_tx, stop_c_rx) = watch::channel(false);
        tokio::spawn({
            let h = Arc::clone(&hub_compat);
            let addr = compat_addr.to_string();
            async move {
                let _ = h.listen_and_serve(&addr, stop_c_rx).await;
            }
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        let compat_client = ReverseTunnelClient::new(
            12,
            client_sk,
            compat_addr.to_string(),
            client_peers,
        );
        let compat_task = tokio::spawn({
            let c = Arc::clone(&compat_client);
            let svc = landing_srv.service();
            let rx = stop_c_tx.subscribe();
            async move {
                c.run(svc, rx).await;
            }
        });
        let wait_compat = Instant::now() + Duration::from_secs(2);
        while !hub_compat.connected_node_ids().contains(&12) {
            assert!(
                Instant::now() < wait_compat,
                "legacy v2 client failed backward-compatible non-trunk connect"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        let _ = stop_c_tx.send(true);
        let _ = compat_task.await;

        bridge.shutdown().await;
        server.stop().await;
    }

    #[tokio::test]
    async fn h2c_pool_isolates_protection_modes_uses_e2e_tls13_and_mgmt_bhe1_trunk() {
        use crate::admission::AdmissionGate;
        use crate::cage::LandingCageExecutor;
        use crate::config::{Config, ROLE_INGRESS_RELAY};
        use crate::mgmt_entry::MgmtEntryProxy;
        use crate::proto::{
            HEADER_LEASE, RevocationSnapshot, RouteHop, SessionLeaseClaims, TUNNEL_EXECUTE_PATH,
            now_unix, sign_lease, sign_revocation_snapshot,
        };
        use crate::server::{EdgeServer, H2cPoolKey};
        use ed25519_dalek::SigningKey;
        use http::{Request, Response};
        use http_body_util::Full;
        use hyper::service::service_fn;
        use hyper_util::rt::{TokioExecutor, TokioIo};

        // 1. Spawn downstream H2C peer (tracks direct vs trunk connections!)
        let peer_ln = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let peer_addr = peer_ln.local_addr().unwrap();
        let peer_hits = Arc::new(AtomicUsize::new(0));
        let peer_hits_bg = Arc::clone(&peer_hits);
        let (stop_tx, mut stop_rx) = watch::channel(false);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => { if *stop_rx.borrow() { break; } }
                    res = peer_ln.accept() => {
                        let Ok((stream, _)) = res else { break; };
                        let hits_c = Arc::clone(&peer_hits_bg);
                        tokio::spawn(async move {
                            let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                                let hits_inner = Arc::clone(&hits_c);
                                async move {
                                    assert_eq!(req.uri().path(), TUNNEL_EXECUTE_PATH);
                                    hits_inner.fetch_add(1, Ordering::Relaxed);
                                    Ok::<_, std::convert::Infallible>(
                                        Response::builder()
                                            .status(200)
                                            .body(Full::new(bytes::Bytes::from_static(b"ok")))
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

        let central_sk = SigningKey::from_bytes(&[91u8; 32]);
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
                node_name: "ingress-7".into(),
                role: ROLE_INGRESS_RELAY.into(),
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
            lease_id: "lease-h2c-pool".into(),
            jti: "jti-h2c-pool".into(),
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
            route_chain: route,
            cohort_timezone: "Asia/Singapore".into(),
            cohort_country_code: "SG".into(),
            cohort_locale: "en-US".into(),
            rev_seq: 1,
            lease_epoch: 1,
            iat: now - 5,
            exp: now + 300,
        };
        let lease_tok = sign_lease(&central_sk, "k1", &claims).unwrap();

        let server = MockFabricServer::start_tcp(Some("h2c-trunk"), 60).await;
        {
            let mut st = server.state.lock().await;
            st.trunk_upstream_targets.insert("berth.h2c".into(), peer_addr);
            st.trunk_dial_error = Some((
                503,
                "trunk_unavailable".into(),
                "peer trunk temporarily unavailable".into(),
            ));
        }

        let mut peer_map = BTreeMap::new();
        peer_map.insert("15".into(), "landing-hk".into());
        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                auth_token: "h2c-trunk".into(),
                trunk_enabled: true,
                trunk_peer_map: peer_map,
                trunk_mgmt_peer_node_id: Some("central-hk".into()),
                ..Default::default()
            },
            7,
            "ingress-7",
            Duration::from_secs(2),
            Duration::from_secs(5),
        )
        .await
        .expect("bridge started");

        let gate = AdmissionGate::new(Some(central_vk), None, None, 0, 0);
        gate.update_snapshot(snap.clone()).unwrap();
        let mut ingress_cfg = Config {
            node_id: 7,
            node_name: "ingress-7".into(),
            roles: vec![ROLE_INGRESS_RELAY.into()],
            ..Config::default()
        };
        ingress_cfg.apply_defaults();
        let ssrf = Arc::new(CompatSsrfGuard::new(&[], &[]));
        let ingress_srv = EdgeServer::new_with_fabric(
            ingress_cfg.clone(),
            None,
            gate,
            None,
            None,
            LandingCageExecutor::new(Arc::clone(&ssrf)),
            Arc::clone(&ssrf),
            Some(Arc::clone(&bridge)),
        );
        let ingress_ln = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let ingress_addr = ingress_ln.local_addr().unwrap();
        tokio::spawn({
            let s = Arc::clone(&ingress_srv);
            let rx = stop_tx.subscribe();
            async move {
                let _ = s.serve_listener(ingress_ln, rx).await;
            }
        });

        // Verify serve_listener registered strict loopback H2C e2e_tls13 trunk service!
        let wait_h2c_svc = Instant::now() + Duration::from_secs(2);
        while !server
            .state
            .lock()
            .await
            .trunk_services
            .contains_key("berth.h2c")
        {
            assert!(Instant::now() < wait_h2c_svc, "serve_listener did not register berth.h2c");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        {
            let st = server.state.lock().await;
            let (_, reg) = st.trunk_services.get("berth.h2c").unwrap();
            assert_eq!(
                reg.local_target,
                TrunkLocalTarget::LoopbackTcp { addr: ingress_addr }
            );
            assert_eq!(reg.permitted_modes, vec![TrunkProtectionMode::E2eTls13]);
        }

        // 2. Request 1 while trunk_unavailable -> falls back to ExistingRoute and pools ONLY under
        //    ExistingRoute (NEVER pollutes TrunkAuthenticatedTls pool!).
        let (st1, b1) = send_local_http1_post(
            ingress_addr,
            "/v1/responses",
            HEADER_LEASE,
            &lease_tok,
            b"{\"req\":1}",
        )
        .await;
        assert_eq!(st1, 200);
        assert_eq!(&b1[..], b"ok");
        let keys_after_fallback = ingress_srv.h2c_pool_keys_for_test().await;
        assert_eq!(
            keys_after_fallback,
            vec![H2cPoolKey {
                dial_addr: peer_addr.to_string(),
                intent: FabricTransportIntent::ExistingRoute,
            }],
            "cleartext fallback connection MUST be pooled strictly under ExistingRoute"
        );

        // 3. Trunk recovers! Request 2 MUST NOT reuse the pooled ExistingRoute cleartext H2 conn;
        //    it MUST dial POST /v1/trunk/dial with mode=e2e_tls13 (NEVER passthrough_splice)!
        server.state.lock().await.trunk_dial_error = None;
        let dials_before = server.state.lock().await.trunk_dial_calls;
        let (st2, b2) = send_local_http1_post(
            ingress_addr,
            "/v1/responses",
            HEADER_LEASE,
            &lease_tok,
            b"{\"req\":2}",
        )
        .await;
        assert_eq!(st2, 200);
        assert_eq!(&b2[..], b"ok");
        {
            let st = server.state.lock().await;
            assert_eq!(
                st.trunk_dial_calls,
                dials_before + 1,
                "TrunkAuthenticatedTls request MUST NOT reuse ExistingRoute pooled connection"
            );
            let last = st.trunk_dial_requests.last().unwrap();
            assert_eq!(last.dst_node_id, "landing-hk");
            assert_eq!(last.service_tag, "berth.h2c");
            assert_eq!(last.mode, TrunkProtectionMode::E2eTls13);
        }
        let expected_tls_key = H2cPoolKey {
            dial_addr: peer_addr.to_string(),
            intent: FabricTransportIntent::TrunkAuthenticatedTls {
                peer_node_id: "landing-hk".into(),
                service_tag: "berth.h2c".into(),
            },
        };
        let keys_after_trunk = ingress_srv.h2c_pool_keys_for_test().await;
        assert!(
            keys_after_trunk.contains(&expected_tls_key),
            "e2e_tls13 trunk connection must be pooled under its exact TrunkAuthenticatedTls key"
        );

        // 4. Request 3 reuses the pooled TrunkAuthenticatedTls H2 connection (0 new trunk dials!)
        let dials_after_req2 = server.state.lock().await.trunk_dial_calls;
        let (st3, b3) = send_local_http1_post(
            ingress_addr,
            "/v1/responses",
            HEADER_LEASE,
            &lease_tok,
            b"{\"req\":3}",
        )
        .await;
        assert_eq!(st3, 200);
        assert_eq!(&b3[..], b"ok");
        assert_eq!(
            server.state.lock().await.trunk_dial_calls,
            dials_after_req2,
            "subsequent identical TrunkAuthenticatedTls request should reuse its pooled H2 connection"
        );

        // 5. Hard-deny (carrier_policy_rejected) on a fresh EdgeServer returns 502 with ZERO direct fallback!
        server.state.lock().await.trunk_dial_error = Some((
            403,
            "carrier_policy_rejected".into(),
            "forbidden carrier hop".into(),
        ));
        let gate_deny = AdmissionGate::new(Some(central_vk), None, None, 0, 0);
        gate_deny.update_snapshot(snap).unwrap();
        let deny_srv = EdgeServer::new_with_fabric(
            ingress_cfg,
            None,
            gate_deny,
            None,
            None,
            LandingCageExecutor::new(Arc::clone(&ssrf)),
            ssrf,
            Some(Arc::clone(&bridge)),
        );
        let deny_ln = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let deny_addr = deny_ln.local_addr().unwrap();
        tokio::spawn({
            let s = Arc::clone(&deny_srv);
            let rx = stop_tx.subscribe();
            async move {
                let _ = s.serve_listener(deny_ln, rx).await;
            }
        });
        let hits_before_deny = peer_hits.load(Ordering::Relaxed);
        let (st_deny, _) = send_local_http1_post(
            deny_addr,
            "/v1/responses",
            HEADER_LEASE,
            &lease_tok,
            b"{\"req\":4}",
        )
        .await;
        assert_eq!(st_deny, 502);
        assert_eq!(
            peer_hits.load(Ordering::Relaxed),
            hits_before_deny,
            "HardDeny must NEVER fall back to direct H2C peer"
        );

        // 6. MgmtEntryProxy BHE1 uses TrunkAuthenticatedTls (e2e_tls13, berth.bhe1) when trunk enabled!
        let bhe_ln = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let bhe_target = bhe_ln.local_addr().unwrap();
        let bhe_saw_magic = Arc::new(AtomicBool::new(false));
        let bhe_saw_bg = Arc::clone(&bhe_saw_magic);
        tokio::spawn(async move {
            if let Ok((mut s, _)) = bhe_ln.accept().await {
                let mut head = [0u8; 4];
                if s.read_exact(&mut head).await.is_ok() && &head == b"BHE1" {
                    bhe_saw_bg.store(true, Ordering::Release);
                    let _ = s.write_all(b"OKB1").await;
                }
            }
        });
        {
            let mut st = server.state.lock().await;
            st.trunk_dial_error = None;
            st.trunk_upstream_targets
                .insert("berth.bhe1".into(), bhe_target);
        }
        let mgmt_proxy = MgmtEntryProxy::new_with_fabric(
            7,
            SigningKey::from_bytes(&[92u8; 32]),
            "127.0.0.1:1".into(), // unreachable direct addr: proves BHE1 went through TrunkAuthenticatedTls!
            Some(Arc::clone(&bridge)),
        );
        let mgmt_probe_ln = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let mgmt_listen = mgmt_probe_ln.local_addr().unwrap();
        drop(mgmt_probe_ln);
        tokio::spawn({
            let p = Arc::clone(&mgmt_proxy);
            let rx = stop_tx.subscribe();
            let addr = mgmt_listen.to_string();
            async move {
                let _ = p.listen_and_serve(&addr, rx).await;
            }
        });
        let mut mgmt_client = {
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                match TcpStream::connect(mgmt_listen).await {
                    Ok(s) => break s,
                    Err(_) if Instant::now() < deadline => {
                        tokio::time::sleep(Duration::from_millis(15)).await;
                    }
                    Err(e) => panic!("connect mgmt_entry failed: {e}"),
                }
            }
        };
        let mut reply = [0u8; 4];
        mgmt_client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"OKB1");
        assert!(bhe_saw_magic.load(Ordering::Acquire));
        {
            let st = server.state.lock().await;
            let last = st.trunk_dial_requests.last().unwrap();
            assert_eq!(last.dst_node_id, "central-hk");
            assert_eq!(last.service_tag, "berth.bhe1");
            assert_eq!(last.mode, TrunkProtectionMode::E2eTls13);
        }

        let _ = stop_tx.send(true);
        bridge.shutdown().await;
        server.stop().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn trunk_uds_default_attach_end_to_end_dial_and_brt2_accept() {
        use crate::admission::AdmissionGate;
        use crate::cage::LandingCageExecutor;
        use crate::config::{Config, ROLE_LANDING};
        use crate::reverse_tunnel::{EdgeBody, ReverseTunnelClient, ReverseTunnelHub};
        use crate::server::EdgeServer;
        use ed25519_dalek::SigningKey;
        use http::{Method, Request};
        use http_body_util::{BodyExt, Full};

        // 1. Mock fabricd advertises default `unix://.../trunk-data.sock` (NO loopback TCP adapter!)
        let uds_dir = tempfile::tempdir().expect("uds tempdir");
        let (echo_addr, echo_hits, stop_echo) = spawn_echo_server().await;
        let server = MockFabricServer::start_unix(Some("uds-default"), 60).await;
        {
            let mut st = server.state.lock().await;
            st.trunk_use_uds_attach_dir = Some(uds_dir.path().to_path_buf());
            st.trunk_upstream_targets.insert("berth.h2c".into(), echo_addr);
        }

        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                auth_token: "uds-default".into(),
                trunk_enabled: true,
                trunk_hub_peer_node_id: Some("hyonix-hk".into()),
                trunk_loopback_attach_addr: None,
                ..Default::default()
            },
            12,
            "landing-12",
            Duration::from_secs(2),
            Duration::from_secs(5),
        )
        .await
        .expect("bridge started over unix socket");

        // 2. Dial path over default `unix://` attach endpoint (E2eTls13)
        let mut dialed = dial_stream_with_intent_tracked(
            Some(&bridge),
            "berth-hop-12",
            "landing-hk",
            "127.0.0.1:1", // unreachable direct addr: proves UDS trunk path was used!
            LinkDirection::Unidirectional,
            NetworkScope::PrivateIntranet,
            &FabricTransportIntent::TrunkAuthenticatedTls {
                peer_node_id: "landing-hk".into(),
                service_tag: "berth.h2c".into(),
            },
            None,
            Duration::from_secs(3),
        )
        .await
        .expect("default UDS trunk dial must succeed");
        assert!(dialed.is_trunk());
        assert!(
            dialed.stream.is_unix(),
            "expected FabricStream::Unix for default unix:// attach_endpoint"
        );
        let uds_flow_id = dialed.trunk_context().unwrap().flow_id.clone();
        dialed.stream.write_all(b"uds-dial").await.unwrap();
        let mut buf8 = [0u8; 8];
        dialed.stream.read_exact(&mut buf8).await.unwrap();
        assert_eq!(&buf8, b"uds-dial");
        assert_eq!(echo_hits.load(Ordering::Relaxed), 1);

        // Verify DialTrunkRequest explicitly kept `bounded_transfer_bytes == None` (indefinite stream)
        assert_eq!(
            server
                .state
                .lock()
                .await
                .trunk_dial_requests
                .last()
                .unwrap()
                .bounded_transfer_bytes,
            None
        );
        drop(dialed);
        let wait_cancel = Instant::now() + Duration::from_secs(2);
        while !server
            .state
            .lock()
            .await
            .trunk_cancelled_flows
            .contains(&uds_flow_id)
        {
            assert!(Instant::now() < wait_cancel, "UDS trunk flow not cancelled on drop");
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        // 3. Accept + Dial BRT2 path over default `unix://` attach on BOTH sides!
        let hub_sk = SigningKey::from_bytes(&[41u8; 32]);
        let client_sk = SigningKey::from_bytes(&[42u8; 32]);
        let mut hub_peers = HashMap::new();
        hub_peers.insert(12i64, client_sk.verifying_key());
        let mut client_peers = HashMap::new();
        client_peers.insert(7i64, hub_sk.verifying_key());

        let mut landing_cfg = Config {
            node_id: 12,
            node_name: "landing-12".into(),
            roles: vec![ROLE_LANDING.into()],
            ..Config::default()
        };
        landing_cfg.apply_defaults();
        let ssrf = Arc::new(CompatSsrfGuard::new(&[], &[]));
        let landing_srv = EdgeServer::new(
            landing_cfg,
            None,
            AdmissionGate::new(None, None, None, 0, 0),
            None,
            None,
            LandingCageExecutor::new(Arc::clone(&ssrf)),
            ssrf,
        );

        let hub = ReverseTunnelHub::new(7, hub_sk, hub_peers);
        hub.set_require_trunk_binding(true);
        let (stop_tx, stop_rx) = watch::channel(false);
        let hub_task = tokio::spawn({
            let h = Arc::clone(&hub);
            let fb = Arc::clone(&bridge);
            let rx = stop_rx.clone();
            async move {
                h.run_trunk_accept_loop(fb, "berth.brt2".into(), rx).await;
            }
        });
        let wait_reg = Instant::now() + Duration::from_secs(2);
        while !server
            .state
            .lock()
            .await
            .trunk_services
            .contains_key("berth.brt2")
        {
            assert!(Instant::now() < wait_reg, "hub did not register berth.brt2");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let client = ReverseTunnelClient::new_with_fabric_peer(
            12,
            client_sk,
            "127.0.0.1:1".into(),
            Some("hyonix-hk".into()),
            client_peers,
            Some(Arc::clone(&bridge)),
        );
        let client_task = tokio::spawn({
            let c = Arc::clone(&client);
            let svc = landing_srv.service();
            let rx = stop_rx.clone();
            async move {
                c.run(svc, rx).await;
            }
        });

        let wait_conn = Instant::now() + Duration::from_secs(3);
        while !hub.connected_node_ids().contains(&12) {
            assert!(
                Instant::now() < wait_conn,
                "BRT2 TrunkOpaque did not connect over default unix:// attach"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        let body: EdgeBody = Full::new(bytes::Bytes::new())
            .map_err(|never| match never {})
            .boxed();
        let req = Request::builder()
            .method(Method::GET)
            .uri("http://node-12.edge.internal/healthz")
            .body(body)
            .unwrap();
        let resp = hub
            .round_trip(12, req)
            .await
            .expect("H2 /healthz over default UDS-attached BRT2 trunk");
        assert_eq!(resp.status(), 200);

        let _ = stop_tx.send(true);
        let _ = client_task.await;
        let _ = hub_task.await;
        bridge.shutdown().await;
        server.stop().await;
        let _ = stop_echo.send(true);
    }

    #[tokio::test]
    async fn trunk_stale_generation_plan_and_dial_refresh_once_and_never_fallback() {
        let (echo_addr, echo_hits, stop_echo) = spawn_echo_server().await;
        let server = MockFabricServer::start_tcp(Some("stale-tok"), 60).await;
        server
            .state
            .lock()
            .await
            .trunk_upstream_targets
            .insert("berth.h2c".into(), echo_addr);

        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                auth_token: "stale-tok".into(),
                trunk_enabled: true,
                ..Default::default()
            },
            7,
            "ingress-7",
            Duration::from_secs(2),
            Duration::from_secs(5),
        )
        .await
        .expect("bridge started");

        let intent = FabricTransportIntent::TrunkAuthenticatedTls {
            peer_node_id: "landing-hk".into(),
            service_tag: "berth.h2c".into(),
        };

        // 1. Single ineligible-plan `stale_generation` -> refreshes and retries ONCE cleanly!
        {
            let mut st = server.state.lock().await;
            st.trunk_plan_stale_once = true;
            st.trunk_plan_calls = 0;
            st.trunk_dial_calls = 0;
        }
        let mut recovered = dial_stream_with_intent_tracked(
            Some(&bridge),
            "berth-hop-7",
            "landing-hk",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PrivateIntranet,
            &intent,
            None,
            Duration::from_secs(3),
        )
        .await
        .expect("single ineligible-plan stale_generation must refresh and succeed on retry");
        assert!(recovered.is_trunk());
        assert_eq!(recovered.trunk_context().unwrap().route_generation, 2);
        {
            let st = server.state.lock().await;
            assert_eq!(st.trunk_plan_calls, 2, "must call plan twice (initial stale + 1 refresh)");
            assert_eq!(st.trunk_dial_calls, 1);
        }
        recovered.stream.write_all(b"okp!").await.unwrap();
        let mut b4 = [0u8; 4];
        recovered.stream.read_exact(&mut b4).await.unwrap();
        assert_eq!(&b4, b"okp!");
        drop(recovered);
        let hits_before = echo_hits.load(Ordering::Relaxed);

        // 2. Persistent ineligible-plan `stale_generation` -> refreshes ONCE, then explicit error
        //    (NEVER silently falls back to direct!)
        bridge.state.write().await.trunk_plans.clear();
        {
            let mut st = server.state.lock().await;
            st.trunk_plan_calls = 0;
            st.trunk_dial_calls = 0;
            st.trunk_plan_override = Some(PlanTrunkResponse {
                eligible: false,
                dst_node_id: "landing-hk".into(),
                service_tag: "berth.h2c".into(),
                mode: TrunkProtectionMode::E2eTls13,
                selected: None,
                alternates: Vec::new(),
                error_code: Some(TrunkErrorCode::StaleGeneration),
                reason: "carrier graph generation continuously rotating".into(),
            });
        }
        let err_plan = dial_stream_with_intent_tracked(
            Some(&bridge),
            "berth-hop-7",
            "landing-hk",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PrivateIntranet,
            &intent,
            None,
            Duration::from_secs(3),
        )
        .await
        .expect_err("repeated ineligible-plan stale_generation must fail explicitly");
        assert!(
            matches!(
                err_plan
                    .get_ref()
                    .and_then(|e| e.downcast_ref::<FabricDialError>()),
                Some(FabricDialError::TrunkStaleGeneration { .. })
            ),
            "expected FabricDialError::TrunkStaleGeneration, got {err_plan:?}"
        );
        assert_eq!(
            echo_hits.load(Ordering::Relaxed),
            hits_before,
            "repeated plan stale_generation must NEVER silently fall back to direct dial"
        );
        {
            let st = server.state.lock().await;
            assert_eq!(st.trunk_plan_calls, 2, "must retry plan strictly once");
            assert_eq!(st.trunk_dial_calls, 0);
        }

        // 3. Persistent dial `409 stale_generation` -> refreshes plan + retries ONCE, then explicit
        //    error (NEVER silently falls back to direct!)
        bridge.state.write().await.trunk_plans.clear();
        {
            let mut st = server.state.lock().await;
            st.trunk_plan_override = None;
            st.trunk_plan_calls = 0;
            st.trunk_dial_calls = 0;
            st.trunk_dial_error = Some((
                409,
                "stale_generation".into(),
                "manifest hash persistently stale".into(),
            ));
        }
        let err_dial = dial_stream_with_intent_tracked(
            Some(&bridge),
            "berth-hop-7",
            "landing-hk",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PrivateIntranet,
            &intent,
            None,
            Duration::from_secs(3),
        )
        .await
        .expect_err("repeated dial stale_generation must fail explicitly");
        assert!(
            matches!(
                err_dial
                    .get_ref()
                    .and_then(|e| e.downcast_ref::<FabricDialError>()),
                Some(FabricDialError::TrunkStaleGeneration { .. })
            ),
            "expected FabricDialError::TrunkStaleGeneration, got {err_dial:?}"
        );
        assert_eq!(
            echo_hits.load(Ordering::Relaxed),
            hits_before,
            "repeated dial stale_generation must NEVER silently fall back to direct dial"
        );
        {
            let st = server.state.lock().await;
            assert_eq!(st.trunk_dial_calls, 2, "must retry dial strictly once");
            assert_eq!(st.trunk_plan_calls, 2, "must re-plan before retry");
        }

        bridge.shutdown().await;
        server.stop().await;
        let _ = stop_echo.send(true);
    }

    #[tokio::test]
    async fn trunk_desired_service_survives_startup_outage_and_reregisters_on_heartbeat_expiry() {
        use crate::admission::AdmissionGate;
        use crate::cage::LandingCageExecutor;
        use crate::config::{Config, ROLE_INGRESS_RELAY};
        use crate::server::EdgeServer;

        // 1. Start mock fabricd initially returning 503 on business registration (outage at startup!)
        let server = MockFabricServer::start_tcp(Some("svc-rec"), 1).await;
        server.state.lock().await.register_business_error = Some((
            503,
            "daemon_starting".into(),
            "fabricd still booting".into(),
        ));

        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                auth_token: "svc-rec".into(),
                trunk_enabled: true,
                ..Default::default()
            },
            7,
            "ingress-7",
            Duration::from_millis(500),
            Duration::from_millis(60),
        )
        .await
        .expect("bridge starts in degraded mode during startup outage");
        assert!(!bridge.is_registered().await);

        // Start EdgeServer listener while fabricd is unavailable -> initial `berth.h2c` registration
        // fails, but the desired service spec MUST be durably stored in FabricBridge!
        let mut cfg = Config {
            node_id: 7,
            node_name: "ingress-7".into(),
            roles: vec![ROLE_INGRESS_RELAY.into()],
            ..Config::default()
        };
        cfg.apply_defaults();
        let ssrf = Arc::new(CompatSsrfGuard::new(&[], &[]));
        let srv = EdgeServer::new_with_fabric(
            cfg,
            None,
            AdmissionGate::new(None, None, None, 0, 0),
            None,
            None,
            LandingCageExecutor::new(Arc::clone(&ssrf)),
            ssrf,
            Some(Arc::clone(&bridge)),
        );
        let ln = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let bound_addr = ln.local_addr().unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        let srv_task = tokio::spawn({
            let s = Arc::clone(&srv);
            async move {
                let _ = s.serve_listener(ln, stop_rx).await;
            }
        });
        // Give serve_listener a brief moment to record desired `berth.h2c` while outage is active.
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            bridge.active_trunk_service_id("berth.h2c").await.is_none(),
            "service must not be active while fabricd is unavailable"
        );

        // 2. Fabricd comes online -> heartbeat reconnect MUST automatically register `berth.h2c`!
        server.state.lock().await.register_business_error = None;
        let wait_reg = Instant::now() + Duration::from_secs(3);
        let initial_service_id = loop {
            if let Some(sid) = bridge.active_trunk_service_id("berth.h2c").await {
                break sid;
            }
            assert!(
                Instant::now() < wait_reg,
                "desired berth.h2c service did not auto-register once fabricd recovered"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        {
            let st = server.state.lock().await;
            let (recorded_sid, reg) = st
                .trunk_services
                .get("berth.h2c")
                .expect("berth.h2c registered in mock fabricd");
            assert_eq!(recorded_sid, &initial_service_id);
            assert_eq!(
                reg.local_target,
                TrunkLocalTarget::LoopbackTcp { addr: bound_addr }
            );
        }

        // 3. Simulate expired/missing service on heartbeat (`404 service_not_found`) ->
        //    next heartbeat tick MUST automatically re-register and update `service_id`!
        server.state.lock().await.trunk_service_heartbeat_error = Some((
            404,
            "service_not_found".into(),
            "service lease expired".into(),
        ));
        let wait_rereg = Instant::now() + Duration::from_secs(3);
        let refreshed_service_id = loop {
            if let Some(sid) = bridge.active_trunk_service_id("berth.h2c").await
                && sid != initial_service_id
            {
                break sid;
            }
            assert!(
                Instant::now() < wait_rereg,
                "expired berth.h2c service did not auto re-register with a new service_id"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        };
        assert_ne!(refreshed_service_id, initial_service_id);
        assert!(
            server.state.lock().await.trunk_service_register_calls >= 2,
            "expected at least 2 register calls (initial recovery + post-expiry re-registration)"
        );

        let _ = stop_tx.send(true);
        let _ = srv_task.await;
        bridge.shutdown().await;
        server.stop().await;
    }

    #[tokio::test]
    async fn trunk_flow_cancellation_batch_timeout_retries_and_never_starves_heartbeat() {
        let (echo_addr, _echo_hits, stop_echo) = spawn_echo_server().await;
        let server = MockFabricServer::start_tcp(Some("hb-fair"), 1).await;
        server
            .state
            .lock()
            .await
            .trunk_upstream_targets
            .insert("berth.h2c".into(), echo_addr);

        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                auth_token: "hb-fair".into(),
                trunk_enabled: true,
                ..Default::default()
            },
            7,
            "ingress-7",
            Duration::from_secs(2),
            Duration::from_millis(100),
        )
        .await
        .expect("bridge started");

        // 1. Batch cancellation timeout MUST NOT discard unacknowledged flow IDs!
        //    Inject a 700ms cancel delay (> 500ms EVICTION_UNREGISTER_TIMEOUT) plus 503 on delayed
        //    completion so the initial timed-out pass CANNOT mark flows cancelled on the server.
        {
            let mut st = server.state.lock().await;
            st.trunk_cancel_delay = Duration::from_millis(700);
            st.trunk_cancel_error = Some((503, "transient".into(), "slow cancel".into()));
        }
        let mut flow_ids = Vec::new();
        for _ in 0..3 {
            let dialed = bridge
                .dial_trunk(
                    "landing-hk",
                    "berth.h2c",
                    TrunkProtectionMode::E2eTls13,
                    None,
                    Instant::now() + Duration::from_secs(3),
                )
                .await
                .expect("dial trunk flow");
            flow_ids.push(dialed.trunk_context().unwrap().flow_id.clone());
            drop(dialed);
        }
        // Let the first reaper pass hit the 500ms batch timeout; zero flows cancelled yet.
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert!(
            server.state.lock().await.trunk_cancelled_flows.is_empty(),
            "no flow should have been cancelled while cancel endpoint is timing out"
        );

        // Clear delay/error -> trigger reclaim -> ALL 3 flow IDs MUST survive the timed-out batch
        // and complete DELETE on retry!
        {
            let mut st = server.state.lock().await;
            st.trunk_cancel_delay = Duration::ZERO;
            st.trunk_cancel_error = None;
        }
        bridge.retired_reclaim_notify.notify_one();
        let wait_all = Instant::now() + Duration::from_secs(3);
        loop {
            let all_cancelled = {
                let st = server.state.lock().await;
                flow_ids
                    .iter()
                    .all(|fid| st.trunk_cancelled_flows.contains(fid))
            };
            if all_cancelled {
                break;
            }
            bridge.retired_reclaim_notify.notify_one();
            assert!(
                Instant::now() < wait_all,
                "unacknowledged trunk flow cancellations did not survive timed-out batch and complete on retry"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        // 2. Continuous flow-drop notification pressure MUST NOT starve business heartbeat renewal!
        let hb_before = server.state.lock().await.heartbeat_calls;
        let (spam_stop_tx, spam_stop_rx) = watch::channel(false);
        let spam_notify = Arc::clone(&bridge.retired_reclaim_notify);
        let spam_task = tokio::spawn(async move {
            while !*spam_stop_rx.borrow() {
                spam_notify.notify_one();
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        });
        // With ttl_secs = 1 (MIN_HEARTBEAT_INTERVAL = 1s), heartbeat MUST still fire promptly
        // despite continuous reclaim_notify wakeups every 2ms!
        let wait_hb = Instant::now() + Duration::from_secs(2);
        loop {
            if server.state.lock().await.heartbeat_calls > hb_before {
                break;
            }
            assert!(
                Instant::now() < wait_hb,
                "continuous flow-drop reclaim notifications starved business heartbeat renewal!"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let _ = spam_stop_tx.send(true);
        let _ = spam_task.await;

        bridge.shutdown().await;
        server.stop().await;
        let _ = stop_echo.send(true);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn trunk_enabled_activates_bridge_when_socket_absent_enforces_binding_and_recovers() {
        use crate::admission::AdmissionGate;
        use crate::cage::LandingCageExecutor;
        use crate::config::{Config, ROLE_INGRESS_RELAY};
        use crate::reverse_tunnel::{ReverseTunnelClient, ReverseTunnelHub};
        use crate::server::EdgeServer;
        use ed25519_dalek::SigningKey;

        // 1. Auto-detect (`enabled: None`) + `trunk_enabled: true` + missing socket path at startup
        let dir = tempfile::tempdir().expect("tempdir");
        let late_sock = dir.path().join("late-fabricd.sock");
        assert!(!late_sock.exists());

        let mut cfg = Config {
            node_id: 7,
            node_name: "ingress-7".into(),
            roles: vec![ROLE_INGRESS_RELAY.into()],
            fabric: FabricIntegrationConfig {
                enabled: None,
                socket: late_sock.to_string_lossy().into_owned(),
                auth_token: "late-start".into(),
                trunk_enabled: true,
                trunk_require_channel_binding: true,
                ..Default::default()
            },
            ..Config::default()
        };
        cfg.apply_defaults();
        assert!(
            cfg.fabric.should_activate(),
            "trunk_enabled=true MUST activate FabricBridge even when enabled=None and socket is absent"
        );

        // Prove production entrypoint `FabricBridge::start_if_enabled(&cfg)` creates the bridge!
        let prod_bridge = FabricBridge::start_if_enabled(&cfg)
            .await
            .expect("start_if_enabled must construct FabricBridge when trunk_enabled=true even if socket is absent");
        assert!(prod_bridge.trunk_enabled());
        assert!(prod_bridge.trunk_require_channel_binding());
        assert!(!prod_bridge.is_registered().await);

        // Verify mandatory BRT2 channel binding is enforced while socket is still missing!
        let hub_sk = SigningKey::from_bytes(&[51u8; 32]);
        let client_sk = SigningKey::from_bytes(&[52u8; 32]);
        let mut hub_peers = HashMap::new();
        hub_peers.insert(12i64, client_sk.verifying_key());
        let mut client_peers = HashMap::new();
        client_peers.insert(7i64, hub_sk.verifying_key());
        let hub = ReverseTunnelHub::new(7, hub_sk, hub_peers);
        let hub_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hub_addr = hub_probe.local_addr().unwrap();
        drop(hub_probe);
        let (stop_tx, stop_rx) = watch::channel(false);
        tokio::spawn({
            let h = Arc::clone(&hub);
            let addr = hub_addr.to_string();
            let rx = stop_rx.clone();
            async move {
                let _ = h.listen_and_serve(&addr, rx).await;
            }
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        let ssrf_tmp = Arc::new(CompatSsrfGuard::new(&[], &[]));
        let dummy_srv = EdgeServer::new(
            cfg.clone(),
            None,
            AdmissionGate::new(None, None, None, 0, 0),
            None,
            None,
            LandingCageExecutor::new(Arc::clone(&ssrf_tmp)),
            ssrf_tmp,
        );
        let rev_client = ReverseTunnelClient::new_with_fabric_peer(
            12,
            client_sk,
            hub_addr.to_string(),
            Some("hyonix-hk".into()),
            client_peers,
            Some(Arc::clone(&prod_bridge)),
        );
        let rev_task = tokio::spawn({
            let c = Arc::clone(&rev_client);
            let svc = dummy_srv.service();
            let rx = stop_rx.clone();
            async move {
                c.run(svc, rx).await;
            }
        });
        tokio::time::sleep(Duration::from_millis(180)).await;
        assert!(
            hub.connected_node_ids().is_empty(),
            "mandatory channel binding must refuse legacy v2 fallback while fabricd socket is absent"
        );
        let _ = stop_tx.send(true);
        let _ = rev_task.await;
        prod_bridge.shutdown().await;

        // 2. Start EdgeServer with fast-backoff bridge while socket is absent -> once socket
        //    appears later, `berth.h2c` MUST register automatically!
        let fast_bridge = FabricBridge::start_with_timing(
            cfg.fabric.clone(),
            7,
            "ingress-7",
            Duration::from_millis(500),
            Duration::from_millis(60),
        )
        .await
        .expect("fast bridge created while socket absent");
        let ssrf = Arc::new(CompatSsrfGuard::new(&[], &[]));
        let srv = EdgeServer::new_with_fabric(
            cfg,
            None,
            AdmissionGate::new(None, None, None, 0, 0),
            None,
            None,
            LandingCageExecutor::new(Arc::clone(&ssrf)),
            ssrf,
            Some(Arc::clone(&fast_bridge)),
        );
        let ln = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let bound_addr = ln.local_addr().unwrap();
        let (srv_stop_tx, srv_stop_rx) = watch::channel(false);
        let srv_task = tokio::spawn({
            let s = Arc::clone(&srv);
            async move {
                let _ = s.serve_listener(ln, srv_stop_rx).await;
            }
        });
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(fast_bridge.active_trunk_service_id("berth.h2c").await.is_none());

        // Mock fabricd socket now appears on disk!
        let server =
            MockFabricServer::start_unix_at_path(late_sock, Some("late-start"), 60).await;
        let wait_reg = Instant::now() + Duration::from_secs(3);
        let sid = loop {
            if let Some(sid) = fast_bridge.active_trunk_service_id("berth.h2c").await {
                break sid;
            }
            assert!(
                Instant::now() < wait_reg,
                "berth.h2c did not auto-register after late-appearing fabricd Unix socket came up"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        {
            let st = server.state.lock().await;
            let (recorded_sid, reg) = st.trunk_services.get("berth.h2c").unwrap();
            assert_eq!(recorded_sid, &sid);
            assert_eq!(
                reg.local_target,
                TrunkLocalTarget::LoopbackTcp { addr: bound_addr }
            );
        }

        let _ = srv_stop_tx.send(true);
        let _ = srv_task.await;
        fast_bridge.shutdown().await;
        server.stop().await;
    }

    #[tokio::test]
    async fn trunk_flow_cancel_backlog_never_discards_unacked_drained_ids_and_drains_on_shutdown() {
        let server = MockFabricServer::start_tcp(Some("backlog-tok"), 60).await;
        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                auth_token: "backlog-tok".into(),
                trunk_enabled: true,
                ..Default::default()
            },
            7,
            "ingress-7",
            Duration::from_secs(2),
            Duration::from_secs(5),
        )
        .await
        .expect("bridge started");

        // Enqueue 1,056 pending cancellations (> old 1,024 cap) without notifying the background
        // task yet, and configure a 700ms cancel delay + 503 so the first 32-ID batch times out!
        {
            let mut st = server.state.lock().await;
            st.trunk_cancel_delay = Duration::from_millis(700);
            st.trunk_cancel_error = Some((503, "transient".into(), "slow cancel".into()));
        }
        let all_ids: Vec<String> = (1..=1056usize).map(|i| format!("{i:032x}")).collect();
        let first_batch: Vec<String> = all_ids[..32].to_vec();
        {
            let mut q = bridge
                .pending_trunk_flow_cancels
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for fid in &all_ids {
                q.push_back(fid.clone());
            }
            assert_eq!(q.len(), 1056);
        }

        // Run one reclamation pass: hits the 500ms batch timeout for all 32 drained IDs!
        bridge.reclaim_pending_trunk_flow_cancels().await;
        {
            let q = bridge
                .pending_trunk_flow_cancels
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            assert_eq!(
                q.len(),
                1056,
                "ALL 32 timed-out drained flow IDs MUST be restored under 1,056-item backlog"
            );
            for fid in &first_batch {
                assert!(
                    q.contains(fid),
                    "drained unacked flow_id `{fid}` was dropped under backlog!"
                );
            }
        }

        // Clear cancel delay/error -> next reclamation pass completes the first 32 IDs cleanly!
        {
            let mut st = server.state.lock().await;
            st.trunk_cancel_delay = Duration::ZERO;
            st.trunk_cancel_error = None;
        }
        bridge.reclaim_pending_trunk_flow_cancels().await;
        {
            let st = server.state.lock().await;
            for fid in &first_batch {
                assert!(
                    st.trunk_cancelled_flows.contains(fid),
                    "restored flow_id `{fid}` did not complete on retry"
                );
            }
        }
        assert_eq!(
            bridge
                .pending_trunk_flow_cancels
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .len(),
            1024
        );

        // Shutdown MUST drain and cancel ALL remaining 1,024 flow IDs cleanly!
        bridge.shutdown().await;
        {
            let st = server.state.lock().await;
            let cancelled: HashSet<&str> =
                st.trunk_cancelled_flows.iter().map(String::as_str).collect();
            assert_eq!(
                cancelled.len(),
                1056,
                "shutdown must drain all remaining pending trunk flow cancellations"
            );
        }
        server.stop().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn trunk_hard_exhausted_persists_as_hard_deny_even_after_socket_disappears() {
        let (echo_addr, echo_hits, stop_echo) = spawn_echo_server().await;
        let server = MockFabricServer::start_unix(Some("quota-rm"), 60).await;
        let sock_path = PathBuf::from(&server.endpoint);
        server.state.lock().await.hard_exhausted = true;

        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                auth_token: "quota-rm".into(),
                trunk_enabled: true,
                ..Default::default()
            },
            7,
            "ingress-7",
            Duration::from_secs(2),
            Duration::from_secs(5),
        )
        .await
        .expect("bridge started");
        assert!(bridge.is_hard_exhausted().await);

        // Stop daemon AND delete Unix socket so `is_local_socket_missing()` is true!
        server.stop().await;
        let _ = std::fs::remove_file(&sock_path);
        assert!(!sock_path.exists());

        let err = dial_stream_with_intent_tracked(
            Some(&bridge),
            "berth-hop-7",
            "landing-hk",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PrivateIntranet,
            &FabricTransportIntent::TrunkAuthenticatedTls {
                peer_node_id: "landing-hk".into(),
                service_tag: "berth.h2c".into(),
            },
            None,
            Duration::from_secs(3),
        )
        .await
        .expect_err("cached hard_exhausted MUST still hard-deny even after socket disappears");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(matches!(
            err.get_ref()
                .and_then(|e| e.downcast_ref::<FabricDialError>()),
            Some(FabricDialError::TrunkHardDenied {
                code: TrunkErrorCode::QuotaExhausted,
                ..
            })
        ));
        assert_eq!(
            echo_hits.load(Ordering::Relaxed),
            0,
            "missing socket after hard quota exhaustion MUST NEVER fall back to direct TCP"
        );

        bridge.shutdown().await;
        let _ = stop_echo.send(true);
    }

    #[tokio::test]
    async fn trunk_business_auth_401_is_hard_deny_never_direct_fallback_and_recovers_on_valid_auth()
    {
        let (echo_addr, echo_hits, stop_echo) = spawn_echo_server().await;
        let server = MockFabricServer::start_tcp(Some("expected-secret"), 60).await;
        server
            .state
            .lock()
            .await
            .trunk_upstream_targets
            .insert("berth.h2c".into(), echo_addr);

        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                auth_token: "wrong-token".into(),
                trunk_enabled: true,
                ..Default::default()
            },
            7,
            "ingress-7",
            Duration::from_secs(1),
            Duration::from_millis(80),
        )
        .await
        .expect("bridge created");
        assert!(!bridge.is_registered().await);

        let intent = FabricTransportIntent::TrunkAuthenticatedTls {
            peer_node_id: "landing-hk".into(),
            service_tag: "berth.h2c".into(),
        };

        // 1. HTTP 401 `invalid_auth_token` on `/v1/businesses/register` MUST hard-deny trunk dial
        //    with PermissionDenied (`AuthorizationRevoked`) and ZERO direct TCP fallback!
        let err = dial_stream_with_intent_tracked(
            Some(&bridge),
            "berth-hop-7",
            "landing-hk",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PrivateIntranet,
            &intent,
            None,
            Duration::from_secs(3),
        )
        .await
        .expect_err("HTTP 401 business registration MUST hard-deny trunk dial");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(matches!(
            err.get_ref()
                .and_then(|e| e.downcast_ref::<FabricDialError>()),
            Some(FabricDialError::TrunkHardDenied {
                code: TrunkErrorCode::AuthorizationRevoked,
                ..
            })
        ));
        assert_eq!(
            echo_hits.load(Ordering::Relaxed),
            0,
            "HTTP 401 business auth rejection MUST NEVER fall back to direct TCP"
        );

        // 2. Once credentials match again, subsequent registration clears `auth_rejected` and
        //    trunk dialing recovers cleanly!
        server.state.lock().await.expected_token = Some("wrong-token".into());
        let wait_rec = Instant::now() + Duration::from_secs(3);
        while !bridge.is_registered().await {
            assert!(
                Instant::now() < wait_rec,
                "bridge did not recover after daemon token matched"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let mut dialed = dial_stream_with_intent_tracked(
            Some(&bridge),
            "berth-hop-7",
            "landing-hk",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PrivateIntranet,
            &intent,
            None,
            Duration::from_secs(3),
        )
        .await
        .expect("trunk dial must recover after valid business registration");
        assert!(dialed.is_trunk());
        dialed.stream.write_all(b"auth").await.unwrap();
        let mut b4 = [0u8; 4];
        dialed.stream.read_exact(&mut b4).await.unwrap();
        assert_eq!(&b4, b"auth");
        drop(dialed);

        bridge.shutdown().await;
        server.stop().await;
        let _ = stop_echo.send(true);
    }

    #[tokio::test]
    async fn trunk_shutdown_synchronizes_overlapping_in_flight_cancel_batch() {
        let server = MockFabricServer::start_tcp(Some("sd-sync"), 60).await;
        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                auth_token: "sd-sync".into(),
                trunk_enabled: true,
                ..Default::default()
            },
            7,
            "ingress-7",
            Duration::from_secs(2),
            Duration::from_secs(5),
        )
        .await
        .expect("bridge started");

        // Configure a slow cancel + 503 during the overlapping reclamation pass so in-flight IDs
        // cannot be marked cancelled before `shutdown()` overlaps!
        {
            let mut st = server.state.lock().await;
            st.trunk_cancel_delay = Duration::from_millis(600);
            st.trunk_cancel_error = Some((503, "transient".into(), "slow in-flight cancel".into()));
        }
        let ids: Vec<String> = (1..=16usize).map(|i| format!("{i:032x}")).collect();
        {
            let mut q = bridge
                .pending_trunk_flow_cancels
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for fid in &ids {
                q.push_back(fid.clone());
            }
        }

        // Launch an overlapping reclamation pass (drains all 16 IDs into `in_flight`!).
        let reclaim_task = tokio::spawn({
            let fb = Arc::clone(&bridge);
            async move {
                fb.reclaim_pending_trunk_flow_cancels().await;
            }
        });
        // Wait until the reclamation pass has drained the batch into `in_flight`.
        let wait_inflight = Instant::now() + Duration::from_secs(1);
        loop {
            let inflight_len = bridge
                .pending_trunk_flow_cancels
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .in_flight
                .len();
            if inflight_len == ids.len() {
                break;
            }
            assert!(
                Instant::now() < wait_inflight,
                "reclamation pass did not enter in-flight state"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        // Now clear the transient cancel fault and immediately call `shutdown()` WHILE the
        // reclamation pass holds all 16 IDs in-flight!
        {
            let mut st = server.state.lock().await;
            st.trunk_cancel_delay = Duration::ZERO;
            st.trunk_cancel_error = None;
        }
        bridge.shutdown().await;
        let _ = reclaim_task.await;

        let cancelled: HashSet<String> = server
            .state
            .lock()
            .await
            .trunk_cancelled_flows
            .iter()
            .cloned()
            .collect();
        for fid in &ids {
            assert!(
                cancelled.contains(fid),
                "shutdown missed overlapping in-flight trunk flow cancellation `{fid}`!"
            );
        }
        server.stop().await;
    }

    #[tokio::test]
    async fn trunk_legacy_fallback_rechecks_auth_rejected_and_hard_exhausted_before_direct_tcp() {
        let (echo_addr, echo_hits, stop_echo) = spawn_echo_server().await;
        let intent = FabricTransportIntent::TrunkAuthenticatedTls {
            peer_node_id: "landing-hk".into(),
            service_tag: "berth.h2c".into(),
        };

        // Case 1: trunk returns `trunk_unavailable` -> legacy fallback hits `business_not_found` ->
        // business re-registration returns HTTP 401 `invalid_auth_token` -> MUST return
        // `PermissionDenied` (`AuthorizationRevoked`) with ZERO direct TCP connections!
        let server_auth = MockFabricServer::start_tcp(Some("tok-1"), 60).await;
        let bridge_auth = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server_auth.endpoint.clone(),
                auth_token: "tok-1".into(),
                trunk_enabled: true,
                ..Default::default()
            },
            7,
            "ingress-7",
            Duration::from_secs(2),
            Duration::from_secs(5),
        )
        .await
        .expect("bridge_auth started");
        assert!(bridge_auth.is_registered().await);

        {
            let mut st = server_auth.state.lock().await;
            st.trunk_dial_error = Some((
                503,
                "trunk_unavailable".into(),
                "trunk temporarily unavailable".into(),
            ));
            // Drop registered business + inject HTTP 401 on `/v1/businesses/register` so trunk
            // returns `503 trunk_unavailable`, legacy `/v1/routes/register` returns
            // `404 business_not_found`, and business re-registration hits HTTP 401!
            st.businesses.clear();
            st.register_business_error = Some((
                401,
                "invalid_auth_token".into(),
                "business token revoked".into(),
            ));
        }
        let err_auth = dial_stream_with_intent_tracked(
            Some(&bridge_auth),
            "berth-hop-7",
            "landing-hk",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PrivateIntranet,
            &intent,
            None,
            Duration::from_secs(3),
        )
        .await
        .expect_err("legacy fallback hitting 401 during trunk dial MUST hard-deny direct TCP");
        assert_eq!(err_auth.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(matches!(
            err_auth
                .get_ref()
                .and_then(|e| e.downcast_ref::<FabricDialError>()),
            Some(FabricDialError::TrunkHardDenied {
                code: TrunkErrorCode::AuthorizationRevoked,
                ..
            })
        ));
        assert!(bridge_auth.is_auth_rejected());
        {
            let st = server_auth.state.lock().await;
            assert_eq!(st.trunk_dial_calls, 1, "must have attempted trunk dial first");
            assert_eq!(
                st.register_route_calls, 1,
                "must have entered legacy fallback route registration before hitting 401"
            );
        }
        assert_eq!(
            echo_hits.load(Ordering::Relaxed),
            0,
            "trunk fallback hitting 401 auth rejection must NEVER dial direct TCP"
        );
        bridge_auth.shutdown().await;
        server_auth.stop().await;

        // Case 2: trunk returns `trunk_unavailable` -> legacy `/v1/routes/register` returns HTTP 429
        // quota exhaustion -> sets `hard_exhausted` -> MUST return `PermissionDenied`
        // (`QuotaExhausted`) with ZERO direct TCP connections!
        let server_quota = MockFabricServer::start_tcp(Some("tok-2"), 60).await;
        let bridge_quota = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server_quota.endpoint.clone(),
                auth_token: "tok-2".into(),
                trunk_enabled: true,
                ..Default::default()
            },
            7,
            "ingress-7",
            Duration::from_secs(2),
            Duration::from_secs(5),
        )
        .await
        .expect("bridge_quota started");
        assert!(bridge_quota.is_registered().await);

        {
            let mut st = server_quota.state.lock().await;
            st.trunk_dial_error = Some((
                503,
                "trunk_unavailable".into(),
                "trunk temporarily unavailable".into(),
            ));
            st.reject_routes_with = Some((
                429,
                "quota_exhausted".into(),
                "carrier monthly quota hard-exhausted".into(),
            ));
        }
        let err_quota = dial_stream_with_intent_tracked(
            Some(&bridge_quota),
            "berth-hop-7",
            "landing-hk",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PrivateIntranet,
            &intent,
            None,
            Duration::from_secs(3),
        )
        .await
        .expect_err("legacy fallback hitting 429 quota exhaustion during trunk dial MUST hard-deny direct TCP");
        assert_eq!(err_quota.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(matches!(
            err_quota
                .get_ref()
                .and_then(|e| e.downcast_ref::<FabricDialError>()),
            Some(FabricDialError::TrunkHardDenied {
                code: TrunkErrorCode::QuotaExhausted,
                ..
            })
        ));
        assert_eq!(
            echo_hits.load(Ordering::Relaxed),
            0,
            "trunk fallback hitting 429 quota exhaustion must NEVER dial direct TCP"
        );

        bridge_quota.shutdown().await;
        server_quota.stop().await;
        let _ = stop_echo.send(true);
    }

    #[test]
    fn pending_trunk_flow_cancel_queue_caps_size_and_evicts_poison_flow_after_max_retries() {
        let mut q = PendingTrunkFlowCancelQueue::default();

        // 1) Queue cap strictly bounds memory at MAX_PENDING_TRUNK_FLOW_CANCELS.
        for i in 0..(MAX_PENDING_TRUNK_FLOW_CANCELS + 50) {
            q.push_back(format!("flow-{i:06}"));
        }
        assert_eq!(q.len(), MAX_PENDING_TRUNK_FLOW_CANCELS);
        assert!(!q.contains("flow-000000"), "oldest overflow entry must be evicted");
        assert!(q.contains(&format!("flow-{:06}", MAX_PENDING_TRUNK_FLOW_CANCELS + 49)));

        // 2) Poison flow failing MAX_TRUNK_FLOW_CANCEL_RETRIES times is rotated after 2nd failure
        //    and eventually dropped so it can never permanently HOL-stall healthy flows.
        let mut q2 = PendingTrunkFlowCancelQueue::default();
        q2.push_back("poison".into());
        q2.push_back("healthy".into());

        // Attempt 1: poison fails, healthy succeeds -> poison stays at front for 1 immediate retry.
        let b1 = q2.drain_batch(2);
        let s1: HashSet<String> = b1.iter().cloned().collect();
        let ack1 = HashSet::from(["healthy".to_string()]);
        let (failed1, dropped1) = q2.finish_batch(b1, &s1, &ack1, false);
        assert_eq!((failed1, dropped1), (1, 0));
        assert!(q2.contains("poison"));

        // Push a new healthy flow; Attempt 2: poison fails again -> rotated behind new flows.
        q2.push_back("healthy-2".into());
        let b2 = q2.drain_batch(1);
        assert_eq!(b2, vec!["poison".to_string()]);
        let s2: HashSet<String> = b2.iter().cloned().collect();
        let (failed2, dropped2) = q2.finish_batch(b2, &s2, &HashSet::new(), false);
        assert_eq!((failed2, dropped2), (1, 0));
        // Next pop must be healthy-2, NOT poison!
        let b3 = q2.drain_batch(1);
        assert_eq!(b3, vec!["healthy-2".to_string()]);
        let s3: HashSet<String> = b3.iter().cloned().collect();
        q2.finish_batch(b3, &s3, &HashSet::from(["healthy-2".to_string()]), false);

        // Drain poison through remaining retries until evicted at MAX_TRUNK_FLOW_CANCEL_RETRIES.
        let mut evicted = false;
        for _ in 2..MAX_TRUNK_FLOW_CANCEL_RETRIES {
            let b = q2.drain_batch(1);
            assert_eq!(b, vec!["poison".to_string()]);
            let s: HashSet<String> = b.iter().cloned().collect();
            let (_, dropped) = q2.finish_batch(b, &s, &HashSet::new(), false);
            if dropped > 0 {
                evicted = true;
            }
        }
        assert!(evicted, "poison flow must be dropped at MAX_TRUNK_FLOW_CANCEL_RETRIES");
        assert!(q2.is_empty());

        // 3) Unstarted flows (never acquired semaphore permit before batch timeout) MUST preserve
        //    their entire retry budget and NOT be charged failures or dropped!
        let mut q3 = PendingTrunkFlowCancelQueue::default();
        for id in ["slow-1", "slow-2", "unstarted-1", "unstarted-2"] {
            q3.push_back(id.into());
        }
        for round in 1..=MAX_TRUNK_FLOW_CANCEL_RETRIES {
            let batch = q3.drain_batch(4);
            // Simulate only "slow-1" and "slow-2" acquiring permits and timing out.
            let started = HashSet::from(["slow-1".to_string(), "slow-2".to_string()]);
            let (failed, dropped) = q3.finish_batch(batch, &started, &HashSet::new(), false);
            if round < MAX_TRUNK_FLOW_CANCEL_RETRIES {
                assert_eq!((failed, dropped), (2, 0));
                assert_eq!(q3.retry_count("slow-1"), round);
                assert_eq!(q3.retry_count("slow-2"), round);
            } else {
                assert_eq!((failed, dropped), (2, 2));
                assert!(!q3.contains("slow-1"));
                assert!(!q3.contains("slow-2"));
            }
            assert!(q3.contains("unstarted-1"), "unstarted-1 must never be dropped");
            assert!(q3.contains("unstarted-2"), "unstarted-2 must never be dropped");
            assert_eq!(
                q3.retry_count("unstarted-1"),
                0,
                "unstarted flow must retain full retry budget (0 retries charged)"
            );
            assert_eq!(
                q3.retry_count("unstarted-2"),
                0,
                "unstarted flow must retain full retry budget (0 retries charged)"
            );
        }
    }

    #[tokio::test]
    async fn trunk_reclaim_drains_over_32_flow_cancels_automatically_via_renotify() {
        let server = MockFabricServer::start_tcp(Some("drain-64"), 60).await;
        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                auth_token: "drain-64".into(),
                trunk_enabled: true,
                ..Default::default()
            },
            7,
            "ingress-7",
            Duration::from_secs(30),
            Duration::from_secs(30),
        )
        .await
        .expect("bridge started");

        // Enqueue 70 pending cancellations (> 2x MAX_CANCEL_BATCH=32) and notify once!
        let ids: Vec<String> = (1..=70usize).map(|i| format!("{i:032x}")).collect();
        {
            let mut q = bridge
                .pending_trunk_flow_cancels
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for fid in &ids {
                q.push_back(fid.clone());
            }
        }
        bridge.retired_reclaim_notify.notify_one();

        // All 70 flows MUST drain quickly (well before the 30s heartbeat interval!) via re-notify.
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let cancelled_len = server.state.lock().await.trunk_cancelled_flows.len();
            if cancelled_len == 70 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "expected all 70 trunk flow cancels to drain automatically via re-notify, got {cancelled_len}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            bridge
                .pending_trunk_flow_cancels
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty()
        );
        bridge.shutdown().await;
        server.stop().await;
    }

    #[tokio::test]
    async fn trunk_reclaim_slow_batch_charges_retries_only_to_started_rpcs() {
        let server = MockFabricServer::start_tcp(Some("started-only-tok"), 60).await;
        let bridge = FabricBridge::start_with_timing(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: server.endpoint.clone(),
                auth_token: "started-only-tok".into(),
                trunk_enabled: true,
                ..Default::default()
            },
            7,
            "ingress-7",
            Duration::from_secs(30),
            Duration::from_secs(30),
        )
        .await
        .expect("bridge started");

        // Delay cancel RPCs beyond the 500ms batch timeout so ONLY the first
        // EVICTION_UNREGISTER_CONCURRENCY (4) flows acquire a semaphore permit and start RPCs,
        // while the remaining 8 flows never start!
        {
            let mut st = server.state.lock().await;
            st.trunk_cancel_delay = Duration::from_millis(700);
            st.trunk_cancel_error = Some((503, "transient".into(), "slow cancel".into()));
        }
        let ids: Vec<String> = (1..=12usize).map(|i| format!("flow-{i:04}")).collect();
        {
            let mut q = bridge
                .pending_trunk_flow_cancels
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for fid in &ids {
                q.push_back(fid.clone());
            }
        }

        let (remaining, failed) = bridge.reclaim_pending_trunk_flow_cancels_once().await;
        assert_eq!(remaining, 12);
        assert_eq!(
            failed, EVICTION_UNREGISTER_CONCURRENCY,
            "only the {EVICTION_UNREGISTER_CONCURRENCY} permit-holding flows should count as failed"
        );
        {
            let q = bridge
                .pending_trunk_flow_cancels
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let charged: usize = ids.iter().filter(|id| q.retry_count(id) == 1).count();
            let uncharged: usize = ids.iter().filter(|id| q.retry_count(id) == 0).count();
            assert_eq!(charged, EVICTION_UNREGISTER_CONCURRENCY);
            assert_eq!(uncharged, 12 - EVICTION_UNREGISTER_CONCURRENCY);
        }

        bridge.shutdown().await;
        server.stop().await;
    }
}
