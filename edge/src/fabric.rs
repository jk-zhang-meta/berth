//! Shared HarborFabric (`fabricd`) tenant integration for `berth-edge`.
//!
//! # Architectural Invariants (Two-Layer Peer Model)
//! - **100% Safe Rust**: inherits crate-level `#![forbid(unsafe_code)]`.
//! - **Shared SDK Delegation**: delegates UDS connection, `AppTenant` registration
//!   (`allow_physical_overrides = false`), lease heartbeats, restart recovery, terminal
//!   service registration (`ServiceSpec`), and logical dialing (`RouteIntent`) to the shared
//!   `fabric-client` crate.
//! - **Zero Physical Routing Overrides**: Berth NEVER sends `pin_hops`, `eligible_links`,
//!   `operator_override`, `RouteRoutingMode::ManualOverride`, or raw `manifest_hash_hex`
//!   selections to `fabricd`. HarborFabric exclusively owns physical paths, carrier redlines,
//!   and failover.
//! - **Fail-Closed Policy Enforcement**: for all fabric-managed traffic (`fabric.is_some()`),
//!   policy, redline, quota, and no-legal-path rejections (`FabricError::is_policy_denial()`)
//!   are authoritative and NEVER fall back to direct internet dialing.
//! - **Strict L7 Separation**: `berth-edge` retains BoringSSL/H2 fingerprinting (`cage.rs`),
//!   SSRF/DNS validation, OAuth isolation, RPM/TPM/WAL accounting, and AI provider health.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
#[cfg(unix)]
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

pub use fabric_client::{
    DEFAULT_DIAL_TIMEOUT, DEFAULT_HEARTBEAT_INTERVAL, DEFAULT_SOCKET_PATH,
    DEFAULT_TRUNK_DATA_SOCKET_PATH, DoctorReport, EndpointIntent,
    FabricClient as SdkFabricClient, FabricError, FabricIdentity, HealthResponse,
    NodeQuotaStatusResponse, ReachableExitSummary, RouteIntent, ServiceLease, ServiceSpec,
};
use fabric_proto::{
    AcceptTrunkRequest, AcceptTrunkResponse, DialTrunkRequest, EligibleLink,
    FabricClient as RawProtoClient, FabricClientError, LinkDirection, MAX_ROUTE_ID_LEN,
    NetworkScope, PlanTrunkRequest, RegisterRouteRequest, RegisterTrunkServiceRequest,
    RegisterTrunkServiceResponse, RouteRoutingMode, StreamDirection, TrafficClass,
    TrunkCipherDto, TrunkErrorCode, TrunkLocalTarget, TrunkProtectionMode, is_valid_hex_128,
    is_valid_hex_256, is_valid_resource_id, is_valid_route_id, is_valid_service_tag,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use socket2::{SockRef, TcpKeepalive};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio::sync::{Mutex, Notify, RwLock, watch};
use tracing::{debug, info, warn};

use crate::config::Config;

/// Default local Unix Domain Socket path for `fabricd`.
pub const DEFAULT_FABRIC_SOCKET: &str = DEFAULT_SOCKET_PATH;
/// Default HarborFabric application tenant identifier for Berth.
pub const DEFAULT_FABRIC_TENANT_ID: &str = "default";
/// Default business ID registered by `berth-edge`.
pub const DEFAULT_FABRIC_BUSINESS_ID: &str = "berth-edge";
/// Default human-readable business display name.
pub const DEFAULT_FABRIC_DISPLAY_NAME: &str = "Berth Edge";
/// Default advisory node capacity share (`0..=100`).
pub const DEFAULT_FABRIC_QUOTA_SHARE_PCT: u8 = 50;
/// Default legacy route cache cap (kept for YAML backwards compatibility).
pub const DEFAULT_MAX_CACHED_ROUTES: usize = 128;

pub const ENV_FABRIC_SOCKET: &str = "BERTH_FABRIC_SOCKET";
pub const ENV_FABRIC_ENABLED: &str = "BERTH_FABRIC_ENABLED";
pub const ENV_FABRIC_TOKEN: &str = "BERTH_FABRIC_TOKEN";
pub const ENV_FABRIC_TENANT_ID: &str = "BERTH_FABRIC_TENANT_ID";
pub const ENV_FABRIC_PROXY_EGRESS: &str = "BERTH_FABRIC_PROXY_EGRESS";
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

/// Immediate post-connect drop window used by callers (`cage.rs`, `mgmt_entry.rs`,
/// `reverse_tunnel.rs`, `server.rs`) to identify pre-handshake transport drops.
pub const EARLY_UPSTREAM_DROP_WINDOW: Duration = Duration::from_secs(2);

const FABRIC_TCP_KEEPALIVE_IDLE: Duration = Duration::from_secs(60);
const FABRIC_TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
const FABRIC_TCP_KEEPALIVE_PROBES: u32 = 4;

const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(2);
const LOOPBACK_KEY_DOMAIN: &[u8] = b"HFT1-LOOPBACK-KEY-V1\0";
const LOOPBACK_CLIENT_DOMAIN: &[u8] = b"HFT1-LOOPBACK-CLIENT-V1\0";
const LOOPBACK_SERVER_DOMAIN: &[u8] = b"HFT1-LOOPBACK-SERVER-V1\0";
const UDS_ATTACH_PREFIX: &str = "HFT1-ATTACH ";
const UDS_ATTACH_OK: &[u8] = b"OK\n";
const DEFAULT_TRUNK_ATTACH_TIMEOUT_MS: u64 = 3_000;
const MAX_TRUNK_ATTACH_TIMEOUT_MS: u64 = 10_000;
const MAX_UNIX_ATTACH_PATH_LEN: usize = 104;

fn default_fabric_socket() -> String {
    DEFAULT_FABRIC_SOCKET.to_owned()
}

fn default_tenant_id() -> String {
    DEFAULT_FABRIC_TENANT_ID.to_owned()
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

/// Optional HarborFabric tenant integration configuration.
///
/// Backwards-compatible with existing `berth-edge` YAML files (`#[serde(default)]`).
/// Deprecated physical-routing fields (`eligible_links`, `operator_override`) remain parseable
/// for rolling upgrades but are strictly ignored on the wire — HarborFabric exclusively owns
/// physical routing, redlines, and failover.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FabricIntegrationConfig {
    /// - `None`: auto-detect (activate when the local Unix socket exists or trunk is enabled).
    /// - `Some(true)`: explicitly enabled (fail-closed on managed traffic).
    /// - `Some(false)`: explicitly disabled.
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Local `fabricd` Unix Domain Socket path (`/run/harbor-fabric/fabricd.sock` or `unix:///...`).
    #[serde(default = "default_fabric_socket")]
    pub socket: String,
    /// Optional shared authentication token sent to `fabricd`.
    #[serde(default)]
    pub auth_token: String,
    /// Application tenant identifier registered with `fabricd` (defaults to `"default"`).
    #[serde(default = "default_tenant_id")]
    pub tenant_id: String,
    /// Registered business identifier (defaults to `"berth-edge"`).
    #[serde(default = "default_business_id")]
    pub business_id: String,
    /// Human-readable display name for operator observability.
    #[serde(default = "default_display_name")]
    pub display_name: String,
    /// Advisory capacity share (`0..=100`, retained for YAML compatibility).
    #[serde(default = "default_quota_share_pct")]
    pub quota_share_pct: u8,
    /// Deprecated YAML field — ignored on wire (SSRF / allowlists are enforced locally by Berth).
    #[serde(default)]
    pub allowed_targets: Vec<String>,
    /// Deprecated YAML field — ignored on wire.
    #[serde(default)]
    pub allowed_peers: Vec<String>,
    /// Deprecated YAML field — NEVER sent to `fabricd` (HarborFabric owns physical links).
    #[serde(default)]
    pub eligible_links: Vec<EligibleLink>,
    /// Optional logical source node ID override.
    #[serde(default)]
    pub source_node_id: Option<String>,
    /// Default logical traffic class (defaults to `TrafficClass::Interactive`).
    #[serde(default)]
    pub default_traffic_class: TrafficClass,
    /// Whether public-internet outbound egress (`CompatSsrfGuard`) routes through `fabricd`.
    /// Defaults to `false` so exit-side AI provider traffic stays on Berth's BoringSSL/H2 cage.
    #[serde(default)]
    pub proxy_egress: bool,
    /// Retained for YAML compatibility.
    #[serde(default = "default_max_cached_routes")]
    pub max_cached_routes: usize,
    /// Deprecated YAML field — NEVER sent to `fabricd` (`AppTenant` cannot override redlines).
    #[serde(default)]
    pub operator_override: bool,
    /// Enable authenticated HarborFabric logical trunk transport (`RouteIntent`).
    #[serde(default)]
    pub trunk_enabled: bool,
    /// Terminal service tag used for inter-VPS H2C (`berth.h2c`).
    #[serde(default = "default_trunk_h2c_service_tag")]
    pub trunk_h2c_service_tag: String,
    /// Terminal service tag used for BRT2 reverse tunnels (`berth.brt2`).
    #[serde(default = "default_trunk_brt2_service_tag")]
    pub trunk_brt2_service_tag: String,
    /// Terminal service tag used for management BHE1 (`berth.bhe1`).
    #[serde(default = "default_trunk_mgmt_service_tag")]
    pub trunk_mgmt_service_tag: String,
    /// Mapping from Berth node ID / node name / target address / alias to HarborFabric `egress_node_id`.
    #[serde(default)]
    pub trunk_peer_map: BTreeMap<String, String>,
    /// Optional explicit remote HarborFabric peer node ID for outbound BRT2 reverse-tunnel hub.
    #[serde(default)]
    pub trunk_hub_peer_node_id: Option<String>,
    /// Optional explicit remote HarborFabric peer node ID for outbound BHE1 management target.
    #[serde(default)]
    pub trunk_mgmt_peer_node_id: Option<String>,
    /// Optional validated loopback TCP data-adapter override (`127.0.0.1:<port>` or `[::1]:<port>`).
    #[serde(default)]
    pub trunk_loopback_attach_addr: Option<SocketAddr>,
    /// Require authenticated Fabric channel binding `C` on incoming BRT2 reverse tunnels.
    #[serde(default)]
    pub trunk_require_channel_binding: bool,
    /// Optional explicit business authorization reference for BRT2 accept/dial flows.
    #[serde(default)]
    pub trunk_authorization_ref: String,
}

impl Default for FabricIntegrationConfig {
    fn default() -> Self {
        Self {
            enabled: None,
            socket: default_fabric_socket(),
            auth_token: String::new(),
            tenant_id: default_tenant_id(),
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
    /// Applies environment variable overrides (`BERTH_FABRIC_*`).
    pub fn apply_env_overrides(&mut self) {
        let env_enabled = std::env::var(ENV_FABRIC_ENABLED).ok();
        let env_socket = std::env::var(ENV_FABRIC_SOCKET).ok();
        let env_token = std::env::var(ENV_FABRIC_TOKEN).ok();
        let env_tenant = std::env::var(ENV_FABRIC_TENANT_ID).ok();
        let env_proxy_egress = std::env::var(ENV_FABRIC_PROXY_EGRESS).ok();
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
        if let Some(tid) = env_tenant.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            self.tenant_id = tid.to_owned();
        }
        self.apply_proxy_egress_env(env_proxy_egress.as_deref());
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

    pub fn apply_env_values(
        &mut self,
        enabled: Option<&str>,
        socket: Option<&str>,
        token: Option<&str>,
    ) {
        if let Some(raw) = enabled {
            match raw.trim().to_ascii_lowercase().as_str() {
                "" => {}
                "auto" => self.enabled = None,
                "1" | "true" | "yes" | "on" => self.enabled = Some(true),
                "0" | "false" | "no" | "off" => self.enabled = Some(false),
                other => warn!(
                    env = ENV_FABRIC_ENABLED,
                    value = other,
                    "ignoring unrecognized boolean value"
                ),
            }
        }
        if let Some(raw) = socket.map(str::trim).filter(|s| !s.is_empty()) {
            self.socket = raw.to_owned();
        }
        if let Some(raw) = token.map(str::trim).filter(|s| !s.is_empty()) {
            self.auth_token = raw.to_owned();
        }
    }

    pub fn apply_proxy_egress_env(&mut self, raw: Option<&str>) {
        if let Some(val) = raw {
            match val.trim().to_ascii_lowercase().as_str() {
                "" => {}
                "1" | "true" | "yes" | "on" => self.proxy_egress = true,
                "0" | "false" | "no" | "off" => self.proxy_egress = false,
                other => warn!(
                    env = ENV_FABRIC_PROXY_EGRESS,
                    value = other,
                    "ignoring unrecognized boolean value"
                ),
            }
        }
    }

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
                other => warn!(
                    env = ENV_FABRIC_TRUNK_ENABLED,
                    value = other,
                    "ignoring unrecognized boolean value"
                ),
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
            if let Ok(sa) = trimmed.parse::<SocketAddr>()
                && is_strict_loopback_socket_addr(sa)
            {
                self.trunk_loopback_attach_addr = Some(sa);
            }
        }
        if let Some(val) = require_channel_binding {
            match val.trim().to_ascii_lowercase().as_str() {
                "" => {}
                "1" | "true" | "yes" | "on" => self.trunk_require_channel_binding = true,
                "0" | "false" | "no" | "off" => self.trunk_require_channel_binding = false,
                other => warn!(
                    env = ENV_FABRIC_TRUNK_REQUIRE_CHANNEL_BINDING,
                    value = other,
                    "ignoring unrecognized boolean value"
                ),
            }
        }
        if let Some(auth_ref) = authorization_ref.map(str::trim).filter(|s| !s.is_empty()) {
            self.trunk_authorization_ref = auth_ref.to_owned();
        }
    }

    pub fn normalize(&mut self) {
        self.socket = self.socket.trim().to_owned();
        if self.socket.is_empty() {
            self.socket = default_fabric_socket();
        }
        self.auth_token = self.auth_token.trim().to_owned();
        self.tenant_id = self.tenant_id.trim().to_owned();
        if !is_valid_resource_id(&self.tenant_id) {
            self.tenant_id = default_tenant_id();
        }
        self.business_id = self.business_id.trim().to_owned();
        if !is_valid_resource_id(&self.business_id) {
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
            self.trunk_loopback_attach_addr = None;
        }
        self.trunk_authorization_ref = self.trunk_authorization_ref.trim().to_owned();
    }

    /// Returns `true` when `berth-edge` should initialize `FabricBridge`.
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

    /// Builds the shared SDK [`FabricIdentity`] for connecting via `fabric_client::FabricClient`.
    pub fn to_sdk_identity(
        &self,
        berth_node_name: &str,
        heartbeat_interval: Duration,
    ) -> FabricIdentity {
        let display_name =
            if self.display_name == DEFAULT_FABRIC_DISPLAY_NAME && !berth_node_name.trim().is_empty()
            {
                format!("{DEFAULT_FABRIC_DISPLAY_NAME} ({})", berth_node_name.trim())
            } else {
                self.display_name.clone()
            };
        let raw_sock = self.socket.trim();
        let sock_str = raw_sock.strip_prefix("unix://").unwrap_or(raw_sock);
        let socket_path = std::path::PathBuf::from(if sock_str.is_empty() {
            DEFAULT_SOCKET_PATH
        } else {
            sock_str
        });
        let trunk_data_socket_path = socket_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|dir| dir.join("trunk-data.sock"))
            .unwrap_or_else(|| std::path::PathBuf::from(DEFAULT_TRUNK_DATA_SOCKET_PATH));

        let mut identity = FabricIdentity::new(
            self.tenant_id.clone(),
            self.business_id.clone(),
            display_name,
        );
        identity.socket_path = socket_path;
        identity.trunk_data_socket_path = trunk_data_socket_path;
        let trimmed_tok = self.auth_token.trim();
        identity.auth_token = (!trimmed_tok.is_empty()).then(|| trimmed_tok.to_owned());
        identity.heartbeat_interval = heartbeat_interval;
        identity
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
}

/// Typed logical transport intent for outbound `FabricBridge` dials.
///
/// Intentionally exposes ZERO physical hops, eligible links, operator overrides, or manifest hashes.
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

    /// Converts a logical trunk intent into a routing-opaque [`fabric_client::RouteIntent`].
    pub fn to_route_intent(
        &self,
        traffic_class: TrafficClass,
        timeout: Duration,
    ) -> Option<RouteIntent> {
        let (peer_node_id, service_tag) = self.peer_and_service()?;
        Some(RouteIntent {
            egress_node_id: peer_node_id.to_owned(),
            service_tag: service_tag.to_owned(),
            traffic_class,
            timeout,
        })
    }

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

/// Authenticated trunk flow context attached to [`FabricRouteInstance`].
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
    pub fn channel_binding_bytes(&self) -> Result<[u8; 32], String> {
        decode_channel_binding_hex(&self.channel_binding_hex)
    }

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

/// Typed error classification for BRT2 `AcceptPull` / trunk service operations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FabricTrunkError {
    #[error("HarborFabric trunk policy/redline denied ({}): {reason}", .code.as_str())]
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

    pub fn from_sdk_error(err: &FabricError) -> Self {
        match err {
            FabricError::RedlineDenied(reason) => Self::HardDeny {
                code: TrunkErrorCode::CarrierPolicyRejected,
                reason: reason.clone(),
                recommended_chain: Vec::new(),
            },
            FabricError::QuotaExhausted(reason) => Self::HardDeny {
                code: TrunkErrorCode::QuotaExhausted,
                reason: reason.clone(),
                recommended_chain: Vec::new(),
            },
            FabricError::NoLegalPath(reason) => Self::HardDeny {
                code: TrunkErrorCode::CarrierPolicyRejected,
                reason: reason.clone(),
                recommended_chain: Vec::new(),
            },
            FabricError::AuthFailed(reason) => Self::HardDeny {
                code: TrunkErrorCode::AuthorizationRevoked,
                reason: reason.clone(),
                recommended_chain: Vec::new(),
            },
            FabricError::Protocol(reason) => Self::SecurityViolation {
                reason: reason.clone(),
            },
            FabricError::Timeout => Self::AuthorizedFallback {
                code: Some(TrunkErrorCode::TrunkUnavailable),
                reason: "fabric operation timed out".into(),
            },
            FabricError::Unavailable(reason) => Self::AuthorizedFallback {
                code: Some(TrunkErrorCode::TrunkUnavailable),
                reason: reason.clone(),
            },
            FabricError::Io(e) => Self::AuthorizedFallback {
                code: Some(TrunkErrorCode::TrunkUnavailable),
                reason: e.to_string(),
            },
        }
    }
}

/// Typed fail-closed error returned when fabric-managed dialing is rejected by HarborFabric.
#[derive(Debug, thiserror::Error)]
pub enum FabricDialError {
    #[error("HarborFabric policy denial (fail-closed, no direct fallback): {0}")]
    PolicyDenied(FabricError),
    #[error("HarborFabric trunk security violation: {reason}")]
    TrunkSecurityViolation { reason: String },
    #[error("HarborFabric daemon unavailable for managed traffic (fail-closed): {reason}")]
    DaemonUnavailable { reason: String },
}

impl From<FabricDialError> for std::io::Error {
    fn from(err: FabricDialError) -> Self {
        match &err {
            FabricDialError::PolicyDenied(_) | FabricDialError::TrunkSecurityViolation { .. } => {
                std::io::Error::new(std::io::ErrorKind::PermissionDenied, err)
            }
            FabricDialError::DaemonUnavailable { .. } => {
                std::io::Error::new(std::io::ErrorKind::NotConnected, err)
            }
        }
    }
}

/// Feedback returned by [`FabricBridge::report_early_upstream_drop`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EarlyDropFeedback {
    FastRetryRecommended,
    NormalBackoff,
}

/// Lightweight RAII stream lease guard for callers tracking stream lifetime.
#[derive(Debug)]
pub struct FabricStreamLease {
    flow_cancel: Option<(RawProtoClient, String)>,
}

impl FabricStreamLease {
    fn for_raw_flow(client: RawProtoClient, flow_id: String) -> Self {
        Self {
            flow_cancel: Some((client, flow_id)),
        }
    }
}

impl Drop for FabricStreamLease {
    fn drop(&mut self) {
        if let Some((client, flow_id)) = self.flow_cancel.take()
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            handle.spawn(async move {
                let _ = tokio::time::timeout(
                    Duration::from_millis(500),
                    client.cancel_trunk_flow(&flow_id),
                )
                .await;
            });
        }
    }
}

/// Zero-copy [`TcpStream`] wrapper retaining an optional [`FabricStreamLease`].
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

/// Flow/route identity attached to a `fabricd`-backed connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FabricRouteInstance {
    pub(crate) cache_key: String,
    pub route_id: String,
    pub local_listen_addr: SocketAddr,
    pub route_epoch: u64,
    pub trunk: Option<FabricTrunkContext>,
}

/// Safe `#![forbid(unsafe_code)]` bidirectional byte stream over TCP, Unix socket, or the
/// shared [`fabric_client::FabricStream`] SDK stream.
#[derive(Debug)]
pub enum FabricStream {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(UnixStream),
    Sdk(Box<fabric_client::FabricStream>),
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

    pub fn is_sdk(&self) -> bool {
        matches!(self, Self::Sdk(_))
    }

    pub fn as_tcp(&self) -> Option<&TcpStream> {
        match self {
            Self::Tcp(s) => Some(s),
            #[cfg(unix)]
            Self::Unix(_) => None,
            Self::Sdk(_) => None,
        }
    }

    pub fn peer_socket_addr(&self) -> Option<SocketAddr> {
        match self {
            Self::Tcp(s) => s.peer_addr().ok(),
            #[cfg(unix)]
            Self::Unix(_) => None,
            Self::Sdk(_) => None,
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

impl From<fabric_client::FabricStream> for FabricStream {
    fn from(stream: fabric_client::FabricStream) -> Self {
        Self::Sdk(Box::new(stream))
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
            Self::Sdk(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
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
            Self::Sdk(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Tcp(s) => Pin::new(s).poll_flush(cx),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_flush(cx),
            Self::Sdk(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_shutdown(cx),
            Self::Sdk(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Tcp(s) => s.is_write_vectored(),
            #[cfg(unix)]
            Self::Unix(s) => s.is_write_vectored(),
            Self::Sdk(_) => false,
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
            Self::Sdk(s) => Pin::new(s.as_mut()).poll_write_vectored(cx, bufs),
        }
    }
}

/// Connected stream returned by [`dial_stream_with_intent_tracked`] or [`FabricBridge::accept_trunk`].
#[derive(Debug)]
pub struct DialedStream {
    pub stream: FabricStream,
    pub fabric_route: Option<FabricRouteInstance>,
    pub stream_lease: Option<FabricStreamLease>,
    pub connected_at: Instant,
}

impl DialedStream {
    pub fn via_fabric(&self) -> bool {
        self.fabric_route.is_some()
    }

    pub fn is_trunk(&self) -> bool {
        self.fabric_route.as_ref().is_some_and(|r| r.trunk.is_some())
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

/// Connected TCP stream returned by [`dial_tcp_with_fallback_tracked`].
#[derive(Debug)]
pub struct DialedTcp {
    pub stream: TcpStream,
    pub fabric_route: Option<FabricRouteInstance>,
    pub stream_lease: Option<FabricStreamLease>,
    pub connected_at: Instant,
}

impl DialedTcp {
    pub fn via_fabric(&self) -> bool {
        self.fabric_route.is_some()
    }

    pub fn into_leased_stream(self) -> FabricLeasedStream {
        FabricLeasedStream::new(self.stream, self.stream_lease)
    }
}

#[derive(Debug, Clone)]
struct Brt2ServiceLeaseState {
    request: RegisterTrunkServiceRequest,
    ttl_secs: u64,
    next_renew_at: Instant,
}

/// Thin Berth adapter around the shared [`fabric_client::FabricClient`] SDK.
///
/// Delegates UDS connection, `AppTenant` registration, background heartbeats, restart recovery,
/// terminal service leases (`ServiceSpec`), and logical dialing (`RouteIntent`) directly to
/// `fabric-client`.
pub struct FabricBridge {
    config: FabricIntegrationConfig,
    identity: FabricIdentity,
    local_node_id: String,
    rpc_timeout: Duration,
    sdk: RwLock<Option<SdkFabricClient>>,
    connect_lock: Mutex<()>,
    service_sync_lock: Mutex<()>,
    service_leases: Mutex<HashMap<String, ServiceLease>>,
    desired_services: Mutex<HashMap<String, ServiceSpec>>,
    proto_client: Option<RawProtoClient>,
    brt2_service_ids: RwLock<HashMap<String, String>>,
    brt2_services: Mutex<HashMap<String, Brt2ServiceLeaseState>>,
    service_sync_notify: Arc<Notify>,
    shutdown_tx: watch::Sender<bool>,
    shutting_down: AtomicBool,
}

impl fmt::Debug for FabricBridge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FabricBridge")
            .field("identity", &self.identity)
            .field("local_node_id", &self.local_node_id)
            .field("trunk_enabled", &self.config.trunk_enabled)
            .field("proxy_egress", &self.config.proxy_egress)
            .finish()
    }
}

impl FabricBridge {
    /// Initializes `FabricBridge` if enabled (or auto-detected via an existing local socket).
    pub async fn start_if_enabled(cfg: &Config) -> Option<Arc<Self>> {
        let mut fabric_cfg = cfg.fabric.clone();
        fabric_cfg.normalize();
        if !fabric_cfg.should_activate() {
            debug!(
                socket = %fabric_cfg.socket,
                enabled = ?fabric_cfg.enabled,
                "HarborFabric integration inactive; using standalone Berth transport"
            );
            return None;
        }
        Self::start_internal(
            fabric_cfg,
            cfg.node_id,
            &cfg.node_name,
            DEFAULT_RPC_TIMEOUT,
            DEFAULT_HEARTBEAT_INTERVAL,
        )
        .await
    }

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
            DEFAULT_HEARTBEAT_INTERVAL,
        )
        .await
    }

    pub async fn start_with_timing(
        fabric_cfg: FabricIntegrationConfig,
        berth_node_id: i64,
        berth_node_name: &str,
        rpc_timeout: Duration,
        heartbeat_interval: Duration,
    ) -> Option<Arc<Self>> {
        Self::start_internal(
            fabric_cfg,
            berth_node_id,
            berth_node_name,
            rpc_timeout,
            heartbeat_interval,
        )
        .await
    }

    async fn start_internal(
        mut fabric_cfg: FabricIntegrationConfig,
        berth_node_id: i64,
        berth_node_name: &str,
        rpc_timeout: Duration,
        heartbeat_interval: Duration,
    ) -> Option<Arc<Self>> {
        fabric_cfg.normalize();
        let local_node_id = fabric_cfg.resolve_local_node_id(berth_node_id);
        let mut identity = fabric_cfg.to_sdk_identity(berth_node_name, heartbeat_interval);
        let effective_auth_token = identity
            .auth_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(random_hex_256);
        identity.auth_token = Some(effective_auth_token.clone());

        #[cfg(unix)]
        let proto_client = Some(
            RawProtoClient::connect_unix(&identity.socket_path)
                .with_auth_token(effective_auth_token),
        );
        #[cfg(not(unix))]
        let proto_client: Option<RawProtoClient> = None;

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let bridge = Arc::new(Self {
            config: fabric_cfg,
            identity,
            local_node_id,
            rpc_timeout: rpc_timeout.max(Duration::from_millis(50)),
            sdk: RwLock::new(None),
            connect_lock: Mutex::new(()),
            service_sync_lock: Mutex::new(()),
            service_leases: Mutex::new(HashMap::new()),
            desired_services: Mutex::new(HashMap::new()),
            proto_client,
            brt2_service_ids: RwLock::new(HashMap::new()),
            brt2_services: Mutex::new(HashMap::new()),
            service_sync_notify: Arc::new(Notify::new()),
            shutdown_tx,
            shutting_down: AtomicBool::new(false),
        });

        // Best-effort initial SDK connect; if fabricd is starting up, the background supervisor
        // and lazy ensure_sdk() reconnect automatically while keeping managed traffic fail-closed.
        match tokio::time::timeout(bridge.rpc_timeout, bridge.ensure_sdk()).await {
            Ok(Ok(_)) => {
                info!(
                    tenant_id = %bridge.identity.tenant_id,
                    business_id = %bridge.identity.business_id,
                    socket = %bridge.identity.socket_path.display(),
                    "connected Berth Edge to HarborFabric via shared fabric-client SDK"
                );
            }
            Ok(Err(err)) => {
                warn!(
                    tenant_id = %bridge.identity.tenant_id,
                    socket = %bridge.identity.socket_path.display(),
                    error = %err,
                    "initial fabric-client SDK connect deferred; managed traffic remains fail-closed until fabricd is reachable"
                );
            }
            Err(_) => {
                warn!(
                    tenant_id = %bridge.identity.tenant_id,
                    socket = %bridge.identity.socket_path.display(),
                    "initial fabric-client SDK connect timed out; will retry lazily"
                );
            }
        }

        tokio::spawn(Self::run_service_supervisor(
            Arc::downgrade(&bridge),
            shutdown_rx,
        ));

        Some(bridge)
    }

    async fn run_service_supervisor(weak: Weak<Self>, mut shutdown_rx: watch::Receiver<bool>) {
        let mut retry_backoff = Duration::from_millis(200);
        let max_backoff = Duration::from_secs(10);

        loop {
            if *shutdown_rx.borrow() {
                return;
            }
            let Some(bridge) = weak.upgrade() else {
                return;
            };
            if bridge.shutting_down.load(Ordering::Acquire) {
                return;
            }

            let pending_any = bridge.reconcile_pending_sdk_services().await;
            let next_brt2_delay = bridge.renew_due_brt2_services().await;

            let sleep_for = if pending_any {
                let d = retry_backoff.min(bridge.identity.heartbeat_interval.max(Duration::from_millis(50)));
                retry_backoff = (retry_backoff * 2).min(max_backoff);
                next_brt2_delay.map_or(d, |b| d.min(b))
            } else {
                retry_backoff = Duration::from_millis(200);
                next_brt2_delay.unwrap_or(Duration::from_secs(30))
            };

            let notify = Arc::clone(&bridge.service_sync_notify);
            drop(bridge);

            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        return;
                    }
                }
                _ = notify.notified() => {
                    retry_backoff = Duration::from_millis(200);
                }
                _ = tokio::time::sleep(sleep_for) => {}
            }
        }
    }

    async fn reconcile_pending_sdk_services(&self) -> bool {
        let _sync_guard = self.service_sync_lock.lock().await;
        let missing: Vec<ServiceSpec> = {
            let desired = self.desired_services.lock().await;
            let leases = self.service_leases.lock().await;
            desired
                .iter()
                .filter(|(tag, _)| !leases.contains_key(*tag))
                .map(|(_, spec)| spec.clone())
                .collect()
        };
        if missing.is_empty() {
            return false;
        }
        let sdk = match tokio::time::timeout(self.rpc_timeout, self.ensure_sdk()).await {
            Ok(Ok(sdk)) => sdk,
            Ok(Err(err)) => {
                debug!(
                    pending_count = missing.len(),
                    error = %err,
                    "deferred pending HarborFabric terminal service registration retry; fabricd unavailable"
                );
                return true;
            }
            Err(_) => {
                debug!(
                    pending_count = missing.len(),
                    "timed out connecting to fabricd while retrying pending terminal service registrations"
                );
                return true;
            }
        };

        let mut still_pending = false;
        for spec in missing {
            if self.service_leases.lock().await.contains_key(&spec.service_tag) {
                continue;
            }
            match tokio::time::timeout(self.rpc_timeout, sdk.register_service(spec.clone())).await {
                Ok(Ok(lease)) => {
                    info!(
                        service_tag = %spec.service_tag,
                        service_id = %lease.service_id(),
                        "registered deferred HarborFabric terminal service"
                    );
                    self.service_leases
                        .lock()
                        .await
                        .insert(spec.service_tag, lease);
                }
                Ok(Err(err)) => {
                    warn!(
                        service_tag = %spec.service_tag,
                        error = %err,
                        "HarborFabric terminal service registration retry failed; will keep retrying"
                    );
                    still_pending = true;
                }
                Err(_) => {
                    warn!(
                        service_tag = %spec.service_tag,
                        "HarborFabric terminal service registration retry timed out; will keep retrying"
                    );
                    still_pending = true;
                }
            }
        }
        still_pending
    }

    fn brt2_renew_interval(ttl_secs: u64) -> Duration {
        let secs = (ttl_secs / 3).clamp(1, 20);
        Duration::from_secs(secs)
    }

    async fn renew_due_brt2_services(&self) -> Option<Duration> {
        let now = Instant::now();
        let due: Vec<(String, RegisterTrunkServiceRequest)> = {
            let guard = self.brt2_services.lock().await;
            if guard.is_empty() {
                return None;
            }
            guard
                .iter()
                .filter(|(_, state)| state.next_renew_at <= now)
                .map(|(tag, state)| (tag.clone(), state.request.clone()))
                .collect()
        };

        if let Some(ref raw) = self.proto_client {
            for (tag, req) in due {
                let mut scoped_req = req.clone();
                scoped_req.tenant_id = self.identity.tenant_id.clone();
                scoped_req.business_id = self.identity.business_id.clone();
                match tokio::time::timeout(self.rpc_timeout, raw.register_trunk_service(&scoped_req))
                    .await
                {
                    Ok(Ok(resp)) => {
                        let ttl_secs = resp.ttl_secs.max(3);
                        self.brt2_service_ids
                            .write()
                            .await
                            .insert(resp.service_tag.clone(), resp.service_id.clone());
                        if let Some(state) = self.brt2_services.lock().await.get_mut(&tag) {
                            state.ttl_secs = ttl_secs;
                            state.next_renew_at =
                                Instant::now() + Self::brt2_renew_interval(ttl_secs);
                        }
                    }
                    Ok(Err(err)) => {
                        warn!(
                            service_tag = %tag,
                            error = %err,
                            "HarborFabric BRT2 trunk service lease renewal failed; retrying shortly"
                        );
                        if let Some(state) = self.brt2_services.lock().await.get_mut(&tag) {
                            state.next_renew_at = Instant::now() + Duration::from_secs(2);
                        }
                    }
                    Err(_) => {
                        warn!(
                            service_tag = %tag,
                            "HarborFabric BRT2 trunk service lease renewal timed out; retrying shortly"
                        );
                        if let Some(state) = self.brt2_services.lock().await.get_mut(&tag) {
                            state.next_renew_at = Instant::now() + Duration::from_secs(2);
                        }
                    }
                }
            }
        }

        let guard = self.brt2_services.lock().await;
        let now_after = Instant::now();
        guard
            .values()
            .map(|s| s.next_renew_at.saturating_duration_since(now_after))
            .min()
    }

    pub fn tenant_id(&self) -> &str {
        &self.identity.tenant_id
    }

    pub fn business_id(&self) -> &str {
        &self.identity.business_id
    }

    pub fn local_node_id(&self) -> &str {
        &self.local_node_id
    }

    pub fn proxy_egress_enabled(&self) -> bool {
        self.config.proxy_egress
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

    /// Ensures a live [`fabric_client::FabricClient`] connection exists, replaying any pending
    /// desired terminal [`ServiceSpec`] registrations automatically on connect.
    pub async fn ensure_sdk(&self) -> Result<SdkFabricClient, FabricError> {
        if self.shutting_down.load(Ordering::Acquire) {
            return Err(FabricError::Unavailable("FabricBridge shutting down".into()));
        }
        if let Some(existing) = self.sdk.read().await.clone() {
            return Ok(existing);
        }
        let _guard = self.connect_lock.lock().await;
        if let Some(existing) = self.sdk.read().await.clone() {
            return Ok(existing);
        }
        let client = SdkFabricClient::connect(self.identity.clone()).await?;
        *self.sdk.write().await = Some(client.clone());

        let pending_specs: Vec<ServiceSpec> = {
            let desired = self.desired_services.lock().await;
            let leases = self.service_leases.lock().await;
            desired
                .iter()
                .filter(|(tag, _)| !leases.contains_key(*tag))
                .map(|(_, spec)| spec.clone())
                .collect()
        };
        let mut had_failed_replay = false;
        for spec in pending_specs {
            match client.register_service(spec.clone()).await {
                Ok(lease) => {
                    self.service_leases
                        .lock()
                        .await
                        .insert(spec.service_tag, lease);
                }
                Err(err) => {
                    warn!(
                        service_tag = %spec.service_tag,
                        error = %err,
                        "replaying pending HarborFabric service registration failed; supervisor will retry"
                    );
                    had_failed_replay = true;
                }
            }
        }
        if had_failed_replay {
            self.service_sync_notify.notify_one();
        }
        Ok(client)
    }

    /// Dials a logical egress service through the shared [`fabric_client::FabricClient`] SDK.
    ///
    /// Carries ONLY `(egress_node_id, service_tag, traffic_class, timeout)` — zero intermediate
    /// hops, eligible links, operator overrides, or raw manifest hashes.
    pub async fn dial_route(
        &self,
        intent: RouteIntent,
    ) -> Result<fabric_client::FabricStream, FabricError> {
        let sdk = self.ensure_sdk().await?;
        sdk.dial(intent).await
    }

    /// Registers a terminal-local service directly via [`fabric_client::FabricClient::register_service`].
    pub async fn register_service(&self, spec: ServiceSpec) -> Result<ServiceLease, FabricError> {
        let _sync_guard = self.service_sync_lock.lock().await;
        self.desired_services
            .lock()
            .await
            .insert(spec.service_tag.clone(), spec.clone());
        let sdk = match self.ensure_sdk().await {
            Ok(sdk) => sdk,
            Err(err) => {
                self.service_sync_notify.notify_one();
                return Err(err);
            }
        };
        match sdk.register_service(spec).await {
            Ok(lease) => Ok(lease),
            Err(err) => {
                self.service_sync_notify.notify_one();
                Err(err)
            }
        }
    }

    /// Queries local physical carrier quota status via the shared SDK (`GET /v1/status`).
    pub async fn quota_status(&self) -> Result<NodeQuotaStatusResponse, FabricError> {
        let sdk = self.ensure_sdk().await?;
        sdk.quota_status().await
    }

    /// Lists reachable logical exits via the shared SDK (`GET /v1/fabric/exits`).
    pub async fn list_reachable_exits(&self) -> Result<Vec<ReachableExitSummary>, FabricError> {
        let sdk = self.ensure_sdk().await?;
        sdk.list_reachable_exits().await
    }

    /// Resolves the canonical HarborFabric `egress_node_id` for a Berth peer from
    /// `trunk_peer_map`, node name, or Berth node ID.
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

    /// Resolves the logical H2C intent (`TrunkAuthenticatedTls`, `service_tag = "berth.h2c"` by
    /// default or signed claim override).
    pub fn resolve_trunk_h2c_intent_with_tag(
        &self,
        berth_node_id: i64,
        node_name: &str,
        dial_addr: &str,
        service_tag_override: Option<&str>,
    ) -> FabricTransportIntent {
        if !self.config.trunk_enabled {
            return FabricTransportIntent::ExistingRoute;
        }
        let service_tag = service_tag_override
            .map(str::trim)
            .filter(|s| is_valid_service_tag(s))
            .unwrap_or(&self.config.trunk_h2c_service_tag)
            .to_owned();
        let fallback_key = format!("berth-node-{berth_node_id}");
        match self.resolve_trunk_peer_node_id(
            Some(berth_node_id),
            Some(node_name),
            &fallback_key,
            dial_addr,
        ) {
            Some(peer_node_id) => FabricTransportIntent::TrunkAuthenticatedTls {
                peer_node_id,
                service_tag,
            },
            None => FabricTransportIntent::ExistingRoute,
        }
    }

    pub fn resolve_trunk_h2c_intent(
        &self,
        berth_node_id: i64,
        node_name: &str,
        dial_addr: &str,
    ) -> FabricTransportIntent {
        self.resolve_trunk_h2c_intent_with_tag(berth_node_id, node_name, dial_addr, None)
    }

    /// Resolves the logical BRT2 reverse-tunnel intent (`TrunkOpaque`, `service_tag = "berth.brt2"`).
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
            .or_else(|| self.resolve_trunk_peer_node_id(None, None, "berth-rev-hub", hub_addr));
        match peer {
            Some(peer_node_id) => FabricTransportIntent::TrunkOpaque {
                peer_node_id,
                service_tag: self.config.trunk_brt2_service_tag.clone(),
            },
            None => FabricTransportIntent::ExistingRoute,
        }
    }

    /// Resolves the logical BHE1 management intent (`TrunkAuthenticatedTls`, `service_tag = "berth.bhe1"`).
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

    /// Records a desired terminal-local service specification before network registration.
    pub async fn record_desired_trunk_service(
        &self,
        req: &RegisterTrunkServiceRequest,
    ) -> Result<(), FabricTrunkError> {
        self.record_desired_trunk_service_internal(req, true).await
    }

    async fn record_desired_trunk_service_internal(
        &self,
        req: &RegisterTrunkServiceRequest,
        notify_supervisor: bool,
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
        if !req.one_shot && !req.permitted_modes.contains(&TrunkProtectionMode::PassthroughSplice) {
            let spec = trunk_req_to_service_spec(req)?;
            self.desired_services
                .lock()
                .await
                .insert(spec.service_tag.clone(), spec);
            if notify_supervisor {
                self.service_sync_notify.notify_one();
            }
        }
        Ok(())
    }

    pub async fn active_trunk_service_id(&self, service_tag: &str) -> Option<String> {
        if let Some(lease) = self.service_leases.lock().await.get(service_tag) {
            return Some(lease.service_id().to_owned());
        }
        self.brt2_service_ids.read().await.get(service_tag).cloned()
    }

    /// Registers a terminal-local trunk service.
    ///
    /// - For `E2eTls13` services (`berth.h2c`, `berth.bhe1`), delegates directly to
    ///   [`fabric_client::FabricClient::register_service`] so heartbeat renewal and restart
    ///   re-registration are owned exclusively by the shared SDK.
    /// - For `PassthroughSplice` `AcceptPull` services (`berth.brt2`), ensures the SDK tenant
    ///   session is connected and registers with `(tenant_id, business_id, service_tag)`.
    pub async fn register_trunk_service(
        &self,
        req: &RegisterTrunkServiceRequest,
    ) -> Result<RegisterTrunkServiceResponse, FabricTrunkError> {
        let _sync_guard = self.service_sync_lock.lock().await;
        req.validate()
            .map_err(|reason| FabricTrunkError::SecurityViolation { reason })?;
        if let TrunkLocalTarget::LoopbackTcp { addr } = req.local_target
            && !is_strict_loopback_socket_addr(addr)
        {
            return Err(FabricTrunkError::SecurityViolation {
                reason: format!("refusing non-loopback trunk service local_target `{addr}`"),
            });
        }

        let is_passthrough = req
            .permitted_modes
            .contains(&TrunkProtectionMode::PassthroughSplice);
        if !is_passthrough && !req.one_shot {
            let spec = trunk_req_to_service_spec(req)?;
            let sdk = match self.ensure_sdk().await {
                Ok(sdk) => sdk,
                Err(e) => {
                    self.desired_services
                        .lock()
                        .await
                        .insert(spec.service_tag.clone(), spec);
                    self.service_sync_notify.notify_one();
                    return Err(FabricTrunkError::from_sdk_error(&e));
                }
            };
            self.desired_services
                .lock()
                .await
                .insert(spec.service_tag.clone(), spec.clone());
            let lease = match sdk.register_service(spec).await {
                Ok(lease) => lease,
                Err(e) => {
                    self.service_sync_notify.notify_one();
                    return Err(FabricTrunkError::from_sdk_error(&e));
                }
            };
            let resp = RegisterTrunkServiceResponse {
                service_id: lease.service_id().to_owned(),
                service_tag: lease.service_tag().to_owned(),
                service_mapping_generation: lease.service_mapping_generation(),
                one_shot: false,
                ttl_secs: self
                    .identity
                    .heartbeat_interval
                    .as_secs()
                    .saturating_mul(3)
                    .max(30),
                expires_at_ms: lease.expires_at_ms(),
            };
            self.service_leases
                .lock()
                .await
                .insert(req.service_tag.clone(), lease);
            return Ok(resp);
        }

        // BRT2 AcceptPull / PassthroughSplice registration over the same tenant UDS session.
        let _ = self
            .ensure_sdk()
            .await
            .map_err(|e| FabricTrunkError::from_sdk_error(&e))?;
        let Some(ref raw) = self.proto_client else {
            return Err(FabricTrunkError::AuthorizedFallback {
                code: Some(TrunkErrorCode::TrunkUnavailable),
                reason: "local fabricd Unix socket unsupported on this platform".into(),
            });
        };
        let mut scoped_req = req.clone();
        scoped_req.tenant_id = self.identity.tenant_id.clone();
        scoped_req.business_id = self.identity.business_id.clone();
        let resp = tokio::time::timeout(self.rpc_timeout, raw.register_trunk_service(&scoped_req))
            .await
            .map_err(|_| FabricTrunkError::AuthorizedFallback {
                code: Some(TrunkErrorCode::TrunkUnavailable),
                reason: "POST /v1/trunk/services/register timed out".into(),
            })?
            .map_err(|e| FabricTrunkError::from_sdk_error(&proto_error_to_fabric_error(e)))?;

        if !req.one_shot {
            let ttl_secs = resp.ttl_secs.max(3);
            self.brt2_service_ids
                .write()
                .await
                .insert(resp.service_tag.clone(), resp.service_id.clone());
            self.brt2_services.lock().await.insert(
                resp.service_tag.clone(),
                Brt2ServiceLeaseState {
                    request: req.clone(),
                    ttl_secs,
                    next_renew_at: Instant::now() + Self::brt2_renew_interval(ttl_secs),
                },
            );
            self.service_sync_notify.notify_one();
        }
        Ok(resp)
    }

    /// Dials an authenticated HarborFabric trunk flow.
    ///
    /// - `E2eTls13` (`berth.h2c`, `berth.bhe1`): delegates 100% to `fabric_client::FabricClient::dial`
    ///   with a pure logical `RouteIntent { egress_node_id, service_tag, traffic_class: Interactive, timeout }`.
    /// - `PassthroughSplice` (`berth.brt2`): sends logical `PlanTrunkRequest` + `DialTrunkRequest`
    ///   with `manifest_hash_hex: None`, `traffic_class: Interactive`, zero physical overrides,
    ///   verifies 256-bit `channel_binding_hex`, and surfaces all policy/redline/quota rejections
    ///   as `FabricError` with `is_policy_denial() == true`.
    pub async fn dial_trunk(
        &self,
        peer_node_id: &str,
        service_tag: &str,
        mode: TrunkProtectionMode,
        authorization_ref: Option<&str>,
        deadline: Instant,
    ) -> Result<DialedStream, FabricError> {
        let Some(rem) = remaining_until(deadline) else {
            return Err(FabricError::Timeout);
        };
        if mode == TrunkProtectionMode::E2eTls13 {
            let intent = RouteIntent {
                egress_node_id: peer_node_id.trim().to_owned(),
                service_tag: service_tag.trim().to_owned(),
                traffic_class: TrafficClass::Interactive,
                timeout: rem,
            };
            let sdk_stream = self.dial_route(intent).await?;
            let meta = sdk_stream.metadata().clone();
            let cache_key = format!(
                "trunk:e2e_tls13:{}:{}",
                meta.egress_node_id, meta.service_tag
            );
            return Ok(DialedStream {
                stream: FabricStream::Sdk(Box::new(sdk_stream)),
                fabric_route: Some(FabricRouteInstance {
                    cache_key,
                    route_id: meta.flow_id.clone(),
                    local_listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
                    route_epoch: meta.route_generation,
                    trunk: Some(FabricTrunkContext {
                        flow_id: meta.flow_id,
                        route_generation: meta.route_generation,
                        channel_binding_hex: meta.channel_binding_hex,
                        mode: meta.mode,
                        cipher: meta.cipher,
                        peer_node_id: meta.egress_node_id,
                        service_tag: meta.service_tag,
                        effective_chain: Vec::new(),
                    }),
                }),
                stream_lease: None,
                connected_at: Instant::now(),
            });
        }

        // PassthroughSplice (BRT2 reverse tunnel with independent ChaCha20-Poly1305 AEAD + channel binding C).
        self.dial_brt2_passthrough(peer_node_id, service_tag, authorization_ref, deadline)
            .await
    }

    async fn dial_brt2_passthrough(
        &self,
        peer_node_id: &str,
        service_tag: &str,
        authorization_ref: Option<&str>,
        deadline: Instant,
    ) -> Result<DialedStream, FabricError> {
        let peer_node_id = peer_node_id.trim();
        let service_tag = service_tag.trim();
        if !is_valid_resource_id(peer_node_id) {
            return Err(FabricError::Protocol(format!(
                "invalid egress_node_id `{peer_node_id}`"
            )));
        }
        if !is_valid_service_tag(service_tag) {
            return Err(FabricError::Protocol(format!(
                "invalid service_tag `{service_tag}`"
            )));
        }

        let _sdk = self.ensure_sdk().await?;
        let Some(ref raw) = self.proto_client else {
            return Err(FabricError::Unavailable(
                "local fabricd Unix socket unsupported on this platform".into(),
            ));
        };

        let rem = remaining_until(deadline).ok_or(FabricError::Timeout)?;
        let plan_req = PlanTrunkRequest {
            business_id: self.identity.business_id.clone(),
            tenant_id: Some(self.identity.tenant_id.clone()),
            dst_node_id: peer_node_id.to_owned(),
            service_tag: service_tag.to_owned(),
            mode: TrunkProtectionMode::PassthroughSplice,
            preferred_cipher: TrunkCipherDto::Auto,
            traffic_class: TrafficClass::Interactive,
            requested_lanes: 1,
            allow_backup_only: false,
        };
        let plan = tokio::time::timeout(rem, raw.plan_trunk(&plan_req))
            .await
            .map_err(|_| FabricError::Timeout)?
            .map_err(proto_error_to_fabric_error)?;
        if !plan.eligible || plan.selected.is_none() {
            return Err(plan_rejection_to_fabric_error(plan.error_code, plan.reason));
        }

        let rem = remaining_until(deadline).ok_or(FabricError::Timeout)?;
        let auth_ref = authorization_ref
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| {
                (!self.config.trunk_authorization_ref.is_empty())
                    .then(|| self.config.trunk_authorization_ref.clone())
            })
            .unwrap_or_else(|| format!("{}:{}", self.identity.tenant_id, self.identity.business_id));

        let dial_req = DialTrunkRequest {
            business_id: self.identity.business_id.clone(),
            tenant_id: Some(self.identity.tenant_id.clone()),
            dst_node_id: peer_node_id.to_owned(),
            service_tag: service_tag.to_owned(),
            mode: TrunkProtectionMode::PassthroughSplice,
            cipher: TrunkCipherDto::Auto,
            traffic_class: TrafficClass::Interactive,
            bundle_id: random_hex_128(),
            lane_index: 0,
            lane_count: 1,
            authorization_ref: auth_ref,
            // NEVER pin a raw manifest hash or intermediate hop — fabricd owns physical path selection.
            manifest_hash_hex: None,
            allow_backup_only: false,
            bounded_transfer_bytes: None,
        };
        let resp = tokio::time::timeout(rem, raw.dial_trunk(&dial_req))
            .await
            .map_err(|_| FabricError::Timeout)?
            .map_err(proto_error_to_fabric_error)?;

        if resp.mode != TrunkProtectionMode::PassthroughSplice {
            let _ = raw.cancel_trunk_flow(&resp.flow_id).await;
            return Err(FabricError::Protocol(format!(
                "fabricd mode mismatch for BRT2 trunk: expected PassthroughSplice, got {:?}",
                resp.mode
            )));
        }
        if !is_valid_hex_256(&resp.channel_binding_hex) {
            let _ = raw.cancel_trunk_flow(&resp.flow_id).await;
            return Err(FabricError::Protocol(format!(
                "fabricd returned invalid channel_binding_hex for flow `{}`",
                resp.flow_id
            )));
        }

        let attach_timeout = remaining_until(deadline)
            .ok_or(FabricError::Timeout)?
            .min(Duration::from_millis(
                resp.attach_timeout_ms
                    .clamp(250, MAX_TRUNK_ATTACH_TIMEOUT_MS),
            ));
        let (stream, attach_addr) = match self
            .attach_raw_trunk_endpoint(
                &resp.attach_endpoint,
                &resp.flow_id,
                &resp.attach_ticket,
                attach_timeout,
            )
            .await
        {
            Ok(pair) => pair,
            Err(err) => {
                let _ = raw.cancel_trunk_flow(&resp.flow_id).await;
                return Err(err);
            }
        };

        let lease = FabricStreamLease::for_raw_flow(raw.clone(), resp.flow_id.clone());
        Ok(DialedStream {
            stream,
            fabric_route: Some(FabricRouteInstance {
                cache_key: format!("trunk:passthrough_splice:{peer_node_id}:{service_tag}"),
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
                    effective_chain: Vec::new(),
                }),
            }),
            stream_lease: Some(lease),
            connected_at: Instant::now(),
        })
    }

    /// Claims an incoming terminal `AcceptPull` BRT2 trunk flow (`POST /v1/trunk/accept`).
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
        let Some(ref raw) = self.proto_client else {
            return Err(FabricTrunkError::AuthorizedFallback {
                code: Some(TrunkErrorCode::TrunkUnavailable),
                reason: "local fabricd Unix socket unsupported on this platform".into(),
            });
        };
        let mut scoped_req = req.clone();
        scoped_req.tenant_id = Some(self.identity.tenant_id.clone());
        scoped_req.business_id = self.identity.business_id.clone();

        let resp = tokio::time::timeout(rpc_budget, raw.accept_trunk(&scoped_req))
            .await
            .map_err(|_| FabricTrunkError::AuthorizedFallback {
                code: Some(TrunkErrorCode::TrunkUnavailable),
                reason: "POST /v1/trunk/accept timed out".into(),
            })?
            .map_err(|e| match e {
                // `fabricd` maps `ServiceRegistryError::AcceptTimedOut(service_tag)` to
                // HTTP 503 `service_unavailable` whose message is the exact `service_tag`.
                // Classify ONLY that documented idle long-poll response as `accept_idle_timeout`
                // so genuine 503 failures still back off and recover cleanly.
                FabricClientError::Api {
                    status: 503,
                    ref code,
                    ref message,
                } if code.eq_ignore_ascii_case("service_unavailable")
                    && message.trim() == req.service_tag =>
                {
                    FabricTrunkError::AuthorizedFallback {
                        code: Some(TrunkErrorCode::ServiceUnavailable),
                        reason: format!("accept_idle_timeout: {code}: {}", message.trim()),
                    }
                }
                // `fabricd` maps `ServiceRegistryError::ServiceNotFound(service_id)` to
                // HTTP 404 `service_unavailable` (or `service_not_found`/`invalid_service`).
                // Evict cached service_id and trigger recoverable re-registration (NEVER hard-deny).
                FabricClientError::Api {
                    status: 404,
                    ref code,
                    ref message,
                } if matches!(
                    code.to_ascii_lowercase().as_str(),
                    "service_unavailable"
                        | "service_not_found"
                        | "invalid_service"
                        | "service_expired"
                        | "unknown_service"
                ) =>
                {
                    if let Ok(mut ids) = self.brt2_service_ids.try_write() {
                        ids.remove(&req.service_tag);
                    }
                    let detail = if message.is_empty() {
                        code.clone()
                    } else {
                        format!("{code}: {message}")
                    };
                    FabricTrunkError::AuthorizedFallback {
                        code: Some(TrunkErrorCode::ServiceUnavailable),
                        reason: format!("service_not_found: {detail}"),
                    }
                }
                FabricClientError::Api {
                    status: 409,
                    ref code,
                    ref message,
                } if code.eq_ignore_ascii_case("stale_generation") => {
                    if let Ok(mut ids) = self.brt2_service_ids.try_write() {
                        ids.remove(&req.service_tag);
                    }
                    FabricTrunkError::StaleGeneration {
                        reason: if message.is_empty() {
                            code.clone()
                        } else {
                            format!("{code}: {message}")
                        },
                    }
                }
                other => {
                    let mapped =
                        FabricTrunkError::from_sdk_error(&proto_error_to_fabric_error(other));
                    if let FabricTrunkError::AuthorizedFallback { reason, .. } = &mapped {
                        let lower = reason.to_ascii_lowercase();
                        if (lower.contains("service_not_found")
                            || lower.contains("invalid_service")
                            || lower.contains("service_expired"))
                            && let Ok(mut ids) = self.brt2_service_ids.try_write()
                        {
                            ids.remove(&req.service_tag);
                        }
                    }
                    mapped
                }
            })?;

        if !is_valid_hex_256(&resp.channel_binding_hex) {
            let _ = raw.cancel_trunk_flow(&resp.flow_id).await;
            return Err(FabricTrunkError::SecurityViolation {
                reason: format!(
                    "fabricd returned invalid channel_binding_hex for accepted flow `{}`",
                    resp.flow_id
                ),
            });
        }

        let attach_timeout = remaining_until(deadline)
            .unwrap_or(Duration::from_millis(DEFAULT_TRUNK_ATTACH_TIMEOUT_MS))
            .min(Duration::from_millis(
                resp.attach_timeout_ms
                    .clamp(250, MAX_TRUNK_ATTACH_TIMEOUT_MS),
            ));
        let (stream, listen_addr) = match self
            .attach_raw_trunk_endpoint(
                &resp.attach_endpoint,
                &resp.flow_id,
                &resp.attach_ticket,
                attach_timeout,
            )
            .await
        {
            Ok(pair) => pair,
            Err(err) => {
                let _ = raw.cancel_trunk_flow(&resp.flow_id).await;
                return Err(FabricTrunkError::from_sdk_error(&err));
            }
        };

        let lease = FabricStreamLease::for_raw_flow(raw.clone(), resp.flow_id.clone());
        let dialed = DialedStream {
            stream,
            fabric_route: Some(FabricRouteInstance {
                cache_key: format!(
                    "trunk-accept:{}:{}",
                    resp.origin_node_id, resp.service_tag
                ),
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

    async fn attach_raw_trunk_endpoint(
        &self,
        attach_endpoint: &str,
        flow_id: &str,
        attach_ticket: &str,
        timeout: Duration,
    ) -> Result<(FabricStream, SocketAddr), FabricError> {
        let trimmed = attach_endpoint.trim();
        if let Some(rest) = trimmed.strip_prefix("tcp://") {
            let addr: SocketAddr = rest.parse().map_err(|_| {
                FabricError::Protocol(format!("malformed trunk TCP attach_endpoint `{trimmed}`"))
            })?;
            let stream = attach_loopback_trunk_stream(addr, flow_id, attach_ticket, timeout).await?;
            return Ok((FabricStream::Tcp(stream), addr));
        }
        #[cfg(unix)]
        if let Some(path) = trimmed.strip_prefix("unix://") {
            if !path.starts_with('/')
                || path.len() < 2
                || path.len() > MAX_UNIX_ATTACH_PATH_LEN
                || path.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n')
                || path.split('/').any(|seg| seg == "..")
            {
                return Err(FabricError::Protocol(format!(
                    "refusing unsafe trunk unix attach_endpoint `{trimmed}`"
                )));
            }
            if let Some(sa) = self
                .config
                .trunk_loopback_attach_addr
                .filter(|a| is_strict_loopback_socket_addr(*a))
            {
                let stream =
                    attach_loopback_trunk_stream(sa, flow_id, attach_ticket, timeout).await?;
                return Ok((FabricStream::Tcp(stream), sa));
            }
            let stream = attach_uds_trunk_stream(Path::new(path), attach_ticket, timeout).await?;
            return Ok((
                FabricStream::Unix(stream),
                SocketAddr::from(([127, 0, 0, 1], 0)),
            ));
        }
        Err(FabricError::Protocol(format!(
            "unsupported trunk attach_endpoint `{trimmed}`"
        )))
    }

    /// Registers a managed L4 TCP forwarding route with `fabricd` (strictly ZERO `pin_hops`,
    /// `eligible_links`, `operator_override`, or `egress_if`) and connects to `fabricd`'s
    /// local loopback listener. Any policy/redline/quota denial surfaces as `FabricError`
    /// where `is_policy_denial() == true` and NEVER falls back direct.
    async fn dial_managed_tcp_route(
        &self,
        route_id: &str,
        target_node_id: &str,
        target_addr: &str,
        direction: LinkDirection,
        scope: NetworkScope,
        deadline: Instant,
    ) -> Result<DialedTcp, FabricError> {
        let route_id = route_id.trim();
        let target_node_id = target_node_id.trim();
        let target_addr = target_addr.trim();
        if !is_valid_route_id(route_id) || target_node_id.is_empty() || target_addr.is_empty() {
            return Err(FabricError::Protocol(format!(
                "invalid managed fabric route arguments (route_id={route_id}, target={target_node_id})"
            )));
        }

        let sdk = self.ensure_sdk().await?;
        // Check physical quota hard exhaustion proactively before opening a managed leg.
        if let Ok(status) = tokio::time::timeout(
            remaining_until(deadline)
                .ok_or(FabricError::Timeout)?
                .min(self.rpc_timeout),
            sdk.quota_status(),
        )
        .await
            && let Ok(qs) = status
            && qs.hard_exhausted
        {
            return Err(FabricError::QuotaExhausted(
                "fabricd physical carrier quota hard-exhausted".into(),
            ));
        }

        let Some(ref raw) = self.proto_client else {
            return Err(FabricError::Unavailable(
                "local fabricd Unix socket unsupported on this platform".into(),
            ));
        };

        let mut req = RegisterRouteRequest::tcp(
            self.identity.business_id.clone(),
            route_id,
            target_node_id,
            target_addr,
        );
        req.source_node_id = Some(self.local_node_id.clone());
        req.traffic_class = TrafficClass::Interactive;
        req.link_direction = direction;
        req.stream_direction = StreamDirection::Bidirectional;
        req.network_scope = scope;
        // Hard invariant: ZERO physical routing overrides ever sent by Berth!
        req.pin_hops.clear();
        req.eligible_links.clear();
        req.operator_override = false;
        req.routing_mode = RouteRoutingMode::AutoCarrier;
        req.egress_if = None;

        let rem = remaining_until(deadline).ok_or(FabricError::Timeout)?;
        let resp = tokio::time::timeout(rem.min(self.rpc_timeout), raw.register_route(&req))
            .await
            .map_err(|_| FabricError::Timeout)?
            .map_err(proto_error_to_fabric_error)?;

        if !is_strict_ipv4_loopback_listener(resp.local_listen_addr) {
            return Err(FabricError::Protocol(format!(
                "fabricd returned non-loopback listener `{}`",
                resp.local_listen_addr
            )));
        }

        let conn_rem = remaining_until(deadline).ok_or(FabricError::Timeout)?;
        let stream = tokio::time::timeout(conn_rem, TcpStream::connect(resp.local_listen_addr))
            .await
            .map_err(|_| FabricError::Timeout)?
            .map_err(|e| FabricError::Unavailable(format!("connect fabricd loopback listener: {e}")))?;
        tune_tcp_stream(&stream);

        Ok(DialedTcp {
            stream,
            fabric_route: Some(FabricRouteInstance {
                cache_key: route_id.to_owned(),
                route_id: route_id.to_owned(),
                local_listen_addr: resp.local_listen_addr,
                route_epoch: 0,
                trunk: None,
            }),
            stream_lease: None,
            connected_at: Instant::now(),
        })
    }

    /// Notifies `FabricBridge` of an immediate pre-handshake upstream drop on a `fabricd` flow.
    /// `fabricd` converges failover autonomously, so a single bounded retry is safe unless shutting down.
    pub async fn report_early_upstream_drop(
        &self,
        _instance: &FabricRouteInstance,
    ) -> EarlyDropFeedback {
        if self.shutting_down.load(Ordering::Acquire) {
            return EarlyDropFeedback::NormalBackoff;
        }
        EarlyDropFeedback::FastRetryRecommended
    }

    /// Gracefully releases all SDK service leases and stops the background heartbeat supervisor.
    pub async fn shutdown(&self) {
        self.shutting_down.store(true, Ordering::Release);
        let _ = self.shutdown_tx.send(true);
        self.service_sync_notify.notify_waiters();
        self.brt2_services.lock().await.clear();
        self.brt2_service_ids.write().await.clear();
        let leases: Vec<ServiceLease> = self
            .service_leases
            .lock()
            .await
            .drain()
            .map(|(_, l)| l)
            .collect();
        for lease in leases {
            lease.release().await;
        }
        if let Some(sdk) = self.sdk.write().await.take() {
            sdk.shutdown().await;
        }
    }
}

/// Applies low-latency (`TCP_NODELAY = true`) and dead-peer-detection TCP keepalive in 100% safe Rust.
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

/// Dials a pre-validated peer respecting [`FabricTransportIntent`].
///
/// **Fail-Closed Policy Invariant (Codex R4 §5)**:
/// - When `fabric` is `Some(fb)`, traffic is fabric-managed. Policy, redline, quota, and
///   no-legal-path rejections (`FabricError::is_policy_denial()`) FAIL CLOSED AUTHORITATIVELY
///   (`ErrorKind::PermissionDenied`) and NEVER silently fall back to direct internet dial.
/// - Transient `fabricd` outages on fabric-managed traffic ALSO fail closed (no direct bypass).
/// - Direct `TcpStream::connect(direct_addr)` is used ONLY when `fabric` is `None` (standalone
///   host without HarborFabric).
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
    let deadline = Instant::now() + dial_timeout;

    let Some(fb) = fabric else {
        return dial_direct_unmanaged(direct_addr, dial_timeout)
            .await
            .map(DialedStream::from);
    };

    if !fb.trunk_enabled() {
        let err = FabricError::NoLegalPath(
            "HarborFabric trunk_enabled=false; legacy L4 ExistingRoute fallback is forbidden"
                .into(),
        );
        return Err(log_and_map_managed_fabric_error(
            target_node_id,
            route_id,
            err,
        ));
    }
    let (Some(mode), Some((peer_node_id, service_tag))) =
        (intent.protection_mode(), intent.peer_and_service())
    else {
        let err = FabricError::NoLegalPath(format!(
            "unresolved HarborFabric trunk peer for `{target_node_id}` (route `{route_id}`); legacy L4 ExistingRoute / direct fallback is forbidden"
        ));
        return Err(log_and_map_managed_fabric_error(
            target_node_id,
            route_id,
            err,
        ));
    };
    let _ = (direction, scope);
    fb.dial_trunk(peer_node_id, service_tag, mode, authorization_ref, deadline)
        .await
        .map_err(|err| log_and_map_managed_fabric_error(peer_node_id, service_tag, err))
}

/// Dials a pre-validated TCP target via `FabricBridge` when fabric-managed, or directly when
/// `fabric` is `None`.
///
/// **Fail-Closed Policy Invariant**: when `fabric` is `Some(fb)`, policy/redline/quota/no-legal-path
/// denials (`FabricError::is_policy_denial()`) and daemon failures NEVER silently bypass to direct
/// `TcpStream::connect(direct_addr)`.
pub async fn dial_tcp_with_fallback_tracked(
    fabric: Option<&FabricBridge>,
    route_id: &str,
    target_node_id: &str,
    direct_addr: &str,
    direction: LinkDirection,
    scope: NetworkScope,
    dial_timeout: Duration,
) -> std::io::Result<DialedTcp> {
    let Some(fb) = fabric else {
        return dial_direct_unmanaged(direct_addr, dial_timeout).await;
    };

    let deadline = Instant::now() + dial_timeout;
    fb.dial_managed_tcp_route(
        route_id,
        target_node_id,
        direct_addr,
        direction,
        scope,
        deadline,
    )
    .await
    .map_err(|err| log_and_map_managed_fabric_error(target_node_id, route_id, err))
}

async fn dial_direct_unmanaged(direct_addr: &str, dial_timeout: Duration) -> std::io::Result<DialedTcp> {
    let stream = tokio::time::timeout(dial_timeout, TcpStream::connect(direct_addr))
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

fn log_and_map_managed_fabric_error(
    target: &str,
    service_or_route: &str,
    err: FabricError,
) -> std::io::Error {
    if err.is_policy_denial() {
        warn!(
            target,
            service_or_route,
            error = %err,
            "HarborFabric authoritatively denied managed flow (fail-closed; direct fallback forbidden)"
        );
        return FabricDialError::PolicyDenied(err).into();
    }
    match err {
        FabricError::AuthFailed(reason) | FabricError::Protocol(reason) => {
            warn!(
                target,
                service_or_route,
                reason = %reason,
                "HarborFabric auth/protocol failure on managed flow (fail-closed)"
            );
            FabricDialError::TrunkSecurityViolation { reason }.into()
        }
        FabricError::Timeout => {
            warn!(
                target,
                service_or_route,
                "HarborFabric managed dial timed out (fail-closed; no direct bypass)"
            );
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("HarborFabric managed dial timed out for `{target}`"),
            )
        }
        other => {
            warn!(
                target,
                service_or_route,
                error = %other,
                "HarborFabric unavailable for managed flow (fail-closed; no direct bypass)"
            );
            FabricDialError::DaemonUnavailable {
                reason: other.to_string(),
            }
            .into()
        }
    }
}

fn trunk_req_to_service_spec(req: &RegisterTrunkServiceRequest) -> Result<ServiceSpec, FabricTrunkError> {
    let local_target = match &req.local_target {
        TrunkLocalTarget::LoopbackTcp { addr } => addr.to_string(),
        TrunkLocalTarget::UnixSocket { path } => format!("unix://{path}"),
        TrunkLocalTarget::AcceptPull => "accept_pull".to_owned(),
    };
    Ok(ServiceSpec {
        service_tag: req.service_tag.clone(),
        local_target,
        max_concurrent_flows: Some(u32::from(req.max_lanes)),
    })
}

fn proto_error_to_fabric_error(err: FabricClientError) -> FabricError {
    match err {
        FabricClientError::Api {
            status,
            code,
            message,
        } => {
            let lower = code.to_ascii_lowercase();
            let detail = if message.is_empty() {
                code.clone()
            } else {
                format!("{code}: {message}")
            };
            if status == 401 {
                FabricError::AuthFailed(detail)
            } else if status == 429 || lower == "quota_exhausted" {
                FabricError::QuotaExhausted(detail)
            } else if status == 403 {
                FabricError::RedlineDenied(detail)
            } else if lower == "service_not_found"
                || lower == "invalid_service"
                || lower == "service_expired"
                || lower == "unknown_service"
            {
                FabricError::Unavailable(detail)
            } else if status == 404
                || lower == "no_legal_path"
                || lower == "no_route"
                || lower == "unreachable"
            {
                FabricError::NoLegalPath(detail)
            } else if status == 503 {
                if lower == "carrier_policy_rejected" || lower == "no_legal_path" {
                    FabricError::NoLegalPath(detail)
                } else if lower == "quota_exhausted" {
                    FabricError::QuotaExhausted(detail)
                } else {
                    FabricError::Unavailable(detail)
                }
            } else {
                FabricError::Protocol(format!("HTTP {status} ({detail})"))
            }
        }
        FabricClientError::Io(e) => match e.kind() {
            std::io::ErrorKind::NotFound
            | std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::UnexpectedEof => FabricError::Unavailable(e.to_string()),
            std::io::ErrorKind::TimedOut => FabricError::Timeout,
            _ => FabricError::Io(e),
        },
        FabricClientError::Codec(e) => FabricError::Protocol(e.to_string()),
        FabricClientError::Json(e) => FabricError::Protocol(e.to_string()),
        FabricClientError::InvalidUri(u) => FabricError::Protocol(format!("invalid URI `{u}`")),
        FabricClientError::InvalidResourceId(id) => {
            FabricError::Protocol(format!("invalid resource id `{id}`"))
        }
        FabricClientError::InvalidTrunkRequest(msg) => FabricError::Protocol(msg),
    }
}

fn plan_rejection_to_fabric_error(
    error_code: Option<TrunkErrorCode>,
    reason: String,
) -> FabricError {
    let detail = if reason.is_empty() {
        error_code
            .map(|c| c.as_str().to_owned())
            .unwrap_or_else(|| "ineligible trunk plan".to_owned())
    } else {
        reason
    };
    match error_code {
        Some(TrunkErrorCode::QuotaExhausted) => FabricError::QuotaExhausted(detail),
        Some(
            TrunkErrorCode::CarrierPolicyRejected
            | TrunkErrorCode::AuthorizationRevoked
            | TrunkErrorCode::ReplayRejected,
        ) => FabricError::RedlineDenied(detail),
        Some(TrunkErrorCode::TrunkUnavailable | TrunkErrorCode::ServiceUnavailable) => {
            FabricError::Unavailable(detail)
        }
        Some(
            TrunkErrorCode::UnsupportedCapability
            | TrunkErrorCode::StaleGeneration
            | TrunkErrorCode::DeliveryUncertain,
        ) => FabricError::Protocol(detail),
        None => FabricError::NoLegalPath(detail),
    }
}

fn remaining_until(deadline: Instant) -> Option<Duration> {
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() { None } else { Some(rem) }
}

/// Maps Berth's `RouteHop.link_class` into HarborFabric's `NetworkScope`.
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

fn derive_loopback_hmac_key(attach_ticket: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(LOOPBACK_KEY_DOMAIN);
    h.update(attach_ticket.as_bytes());
    h.finalize().into()
}

fn compute_loopback_challenge_mac(
    key: &[u8; 32],
    domain: &[u8],
    flow_id: &str,
    server_nonce: &[u8; 32],
    client_nonce: &[u8; 32],
) -> [u8; 32] {
    hmac_sha256(key, &[domain, flow_id.as_bytes(), server_nonce, client_nonce])
}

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

fn random_hex_256() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

async fn attach_loopback_trunk_stream(
    addr: SocketAddr,
    flow_id: &str,
    attach_ticket: &str,
    timeout: Duration,
) -> Result<TcpStream, FabricError> {
    if !is_strict_loopback_socket_addr(addr) {
        return Err(FabricError::Protocol(format!(
            "refusing non-loopback trunk data adapter `{addr}`"
        )));
    }
    if !is_valid_hex_128(flow_id) {
        return Err(FabricError::Protocol(format!(
            "loopback trunk attach requires 32-char hex flow_id, got `{flow_id}`"
        )));
    }
    if attach_ticket.trim().is_empty() {
        return Err(FabricError::Protocol(
            "loopback trunk attach requires non-empty attach_ticket".into(),
        ));
    }

    let deadline = Instant::now() + timeout.max(Duration::from_millis(50));
    let conn_rem = remaining_until(deadline).ok_or(FabricError::Timeout)?;
    let mut stream = tokio::time::timeout(conn_rem, TcpStream::connect(addr))
        .await
        .map_err(|_| FabricError::Timeout)?
        .map_err(|e| FabricError::Unavailable(format!("loopback attach `{addr}` failed: {e}")))?;
    tune_tcp_stream(&stream);

    let hs_rem = remaining_until(deadline).ok_or(FabricError::Timeout)?;
    tokio::time::timeout(hs_rem, async {
        let mut server_nonce = [0u8; 32];
        stream
            .read_exact(&mut server_nonce)
            .await
            .map_err(|e| FabricError::Protocol(format!("read server_nonce: {e}")))?;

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
            .map_err(|e| FabricError::Protocol(format!("write client challenge: {e}")))?;
        stream
            .flush()
            .await
            .map_err(|e| FabricError::Protocol(format!("flush client challenge: {e}")))?;

        let mut server_mac = [0u8; 32];
        stream
            .read_exact(&mut server_mac)
            .await
            .map_err(|e| FabricError::Protocol(format!("read server_mac: {e}")))?;

        let expected = compute_loopback_challenge_mac(
            &key,
            LOOPBACK_SERVER_DOMAIN,
            flow_id,
            &server_nonce,
            &client_nonce,
        );
        if !ct_eq_32(&server_mac, &expected) {
            return Err(FabricError::Protocol(
                "loopback trunk server HMAC verification failed".into(),
            ));
        }
        Ok::<(), FabricError>(())
    })
    .await
    .map_err(|_| FabricError::Timeout)??;

    Ok(stream)
}

#[cfg(unix)]
async fn attach_uds_trunk_stream(
    socket_path: &Path,
    attach_ticket: &str,
    timeout: Duration,
) -> Result<UnixStream, FabricError> {
    if !is_valid_hex_256(attach_ticket) {
        return Err(FabricError::Protocol(
            "UDS trunk attach requires 64-char hex attach_ticket".into(),
        ));
    }
    let deadline = Instant::now() + timeout.max(Duration::from_millis(50));
    let conn_rem = remaining_until(deadline).ok_or(FabricError::Timeout)?;
    let mut stream = tokio::time::timeout(conn_rem, UnixStream::connect(socket_path))
        .await
        .map_err(|_| FabricError::Timeout)?
        .map_err(|e| {
            FabricError::Unavailable(format!(
                "UDS trunk data adapter `{}` connect failed: {e}",
                socket_path.display()
            ))
        })?;

    let hs_rem = remaining_until(deadline).ok_or(FabricError::Timeout)?;
    tokio::time::timeout(hs_rem, async {
        let line = format!("{UDS_ATTACH_PREFIX}{attach_ticket}\n");
        stream
            .write_all(line.as_bytes())
            .await
            .map_err(|e| FabricError::Protocol(format!("UDS attach write: {e}")))?;
        stream
            .flush()
            .await
            .map_err(|e| FabricError::Protocol(format!("UDS attach flush: {e}")))?;
        let mut ack = [0u8; 3];
        stream
            .read_exact(&mut ack)
            .await
            .map_err(|e| FabricError::Protocol(format!("UDS attach ack: {e}")))?;
        if ack != UDS_ATTACH_OK {
            return Err(FabricError::Protocol(
                "UDS trunk attach rejected by fabricd".into(),
            ));
        }
        Ok::<(), FabricError>(())
    })
    .await
    .map_err(|_| FabricError::Timeout)??;

    Ok(stream)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    use std::path::PathBuf;
    use std::sync::atomic::AtomicUsize;

    use fabric_proto::{
        ApiErrorResponse, CallerRole, DataplaneCapabilityStatus, DialTrunkResponse,
        HealthResponse, HeartbeatResponse, HttpResponse, PlanTrunkResponse,
        RegisterBusinessRequest, RegisterBusinessResponse, RegisterRouteRequest,
        RegisterTrunkServiceResponse, TrunkPlannedPath, read_http_request, write_http_response,
    };
    use tokio::net::{TcpListener, UnixListener};
    use tokio::sync::watch;

    #[derive(Default)]
    struct MockFabricState {
        enforce_auth_token: bool,
        registered_tokens: HashMap<String, String>,
        verified_requests: Vec<(String, String, String)>,
        last_business_req: Option<RegisterBusinessRequest>,
        last_business_raw: Option<serde_json::Value>,
        last_plan_raw: Option<serde_json::Value>,
        last_dial_raw: Option<serde_json::Value>,
        last_route_raw: Option<serde_json::Value>,
        registered_services: Vec<RegisterTrunkServiceRequest>,
        cancelled_flows: Vec<String>,
        plan_error: Option<(u16, String, String)>,
        dial_error: Option<(u16, String, String)>,
        accept_error: Option<(u16, String, String)>,
        route_error: Option<(u16, String, String)>,
    }

    struct MockUdsFabric {
        control_socket: PathBuf,
        data_socket: PathBuf,
        state: Arc<Mutex<MockFabricState>>,
        shutdown_tx: watch::Sender<bool>,
        _tempdir: tempfile::TempDir,
    }

    impl MockUdsFabric {
        async fn start() -> Self {
            Self::start_with_auth(tempfile::tempdir().expect("tempdir"), false).await
        }

        async fn start_enforcing_auth() -> Self {
            Self::start_with_auth(tempfile::tempdir().expect("tempdir"), true).await
        }

        async fn start_in_dir(dir: tempfile::TempDir) -> Self {
            Self::start_with_auth(dir, false).await
        }

        async fn start_with_auth(dir: tempfile::TempDir, enforce_auth_token: bool) -> Self {
            let control_socket = dir.path().join("fabricd.sock");
            let data_socket = dir.path().join("trunk-data.sock");
            let control_ln = UnixListener::bind(&control_socket).expect("bind control uds");
            let data_ln = UnixListener::bind(&data_socket).expect("bind data uds");

            let state = Arc::new(Mutex::new(MockFabricState {
                enforce_auth_token,
                ..MockFabricState::default()
            }));
            let (shutdown_tx, shutdown_rx) = watch::channel(false);

            // Spawn data-plane UDS echo listener (HFT1-ATTACH <ticket>\n -> OK\n -> echo).
            {
                let mut stop = shutdown_rx.clone();
                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            _ = stop.changed() => {
                                if *stop.borrow() { return; }
                            }
                            res = data_ln.accept() => {
                                let Ok((mut s, _)) = res else { break };
                                tokio::spawn(async move {
                                    let mut line = Vec::new();
                                    let mut b = [0u8; 1];
                                    while line.len() < 256 {
                                        if s.read_exact(&mut b).await.is_err() {
                                            return;
                                        }
                                        line.push(b[0]);
                                        if b[0] == b'\n' {
                                            break;
                                        }
                                    }
                                    if !line.starts_with(b"HFT1-ATTACH ") {
                                        let _ = s.write_all(b"NO\n").await;
                                        return;
                                    }
                                    if s.write_all(b"OK\n").await.is_err() {
                                        return;
                                    }
                                    let mut buf = [0u8; 1024];
                                    while let Ok(n) = s.read(&mut buf).await {
                                        if n == 0 {
                                            break;
                                        }
                                        if s.write_all(&buf[..n]).await.is_err() {
                                            break;
                                        }
                                    }
                                });
                            }
                        }
                    }
                });
            }

            // Spawn control-plane UDS HTTP/1.1 mock.
            {
                let state_c = Arc::clone(&state);
                let data_sock_str = format!("unix://{}", data_socket.display());
                let mut stop = shutdown_rx.clone();
                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            _ = stop.changed() => {
                                if *stop.borrow() { return; }
                            }
                            res = control_ln.accept() => {
                                let Ok((mut s, _)) = res else { break };
                                let st = Arc::clone(&state_c);
                                let attach_ep = data_sock_str.clone();
                                tokio::spawn(async move {
                                    let Ok(req) = read_http_request(&mut s).await else { return };
                                    let auth_hdr = req.header("x-fabric-token").map(str::to_owned);
                                    let resp = handle_mock_request(
                                        &st,
                                        &attach_ep,
                                        req.method.as_str(),
                                        req.path.as_str(),
                                        auth_hdr.as_deref(),
                                        &req.body,
                                    )
                                    .await;
                                    let _ = write_http_response(&mut s, &resp).await;
                                });
                            }
                        }
                    }
                });
            }

            Self {
                control_socket,
                data_socket,
                state,
                shutdown_tx,
                _tempdir: dir,
            }
        }
    }

    impl Drop for MockUdsFabric {
        fn drop(&mut self) {
            let _ = self.shutdown_tx.send(true);
        }
    }

    fn json_resp<T: Serialize>(status: u16, value: &T) -> HttpResponse {
        HttpResponse::json(status, serde_json::to_vec(value).unwrap())
    }

    fn invalid_auth_resp() -> HttpResponse {
        json_resp(
            401,
            &ApiErrorResponse {
                code: "invalid_auth_token".into(),
                error: "X-Fabric-Token does not match business auth_token".into(),
            },
        )
    }

    fn verify_mock_business_auth(
        st: &mut MockFabricState,
        business_id: &str,
        method: &str,
        path: &str,
        auth_hdr: Option<&str>,
    ) -> Result<(), HttpResponse> {
        if !st.enforce_auth_token {
            return Ok(());
        }
        let Some(expected) = st.registered_tokens.get(business_id) else {
            return Err(json_resp(
                404,
                &ApiErrorResponse {
                    code: "business_not_found".into(),
                    error: format!("business `{business_id}` must register before managing resources"),
                },
            ));
        };
        match auth_hdr {
            Some(tok) if tok == expected => {
                st.verified_requests
                    .push((method.to_owned(), path.to_owned(), tok.to_owned()));
                Ok(())
            }
            _ => Err(invalid_auth_resp()),
        }
    }

    async fn handle_mock_request(
        state: &Arc<Mutex<MockFabricState>>,
        attach_endpoint: &str,
        method: &str,
        path: &str,
        auth_hdr: Option<&str>,
        body: &[u8],
    ) -> HttpResponse {
        match (method, path) {
            ("GET", "/v1/health") => json_resp(
                200,
                &HealthResponse {
                    status: "ok".into(),
                    node_id: "po0-gz".into(),
                    version: "0.2.0".into(),
                    protocol: "v1".into(),
                    kernel_fastpath: true,
                    dataplane_name: "splice".into(),
                    capabilities: DataplaneCapabilityStatus::default(),
                    active_businesses: 1,
                    active_routes: 0,
                    replay_ready: true,
                },
            ),
            ("POST", "/v1/businesses/register") => {
                let raw: serde_json::Value = serde_json::from_slice(body).unwrap();
                let req: RegisterBusinessRequest = serde_json::from_slice(body).unwrap();
                let mut st = state.lock().await;
                if st.enforce_auth_token {
                    if let Some(existing) = st.registered_tokens.get(&req.business_id)
                        && auth_hdr != Some(existing.as_str())
                    {
                        return invalid_auth_resp();
                    }
                    st.registered_tokens
                        .insert(req.business_id.clone(), req.auth_token.clone());
                    st.verified_requests.push((
                        method.to_owned(),
                        path.to_owned(),
                        req.auth_token.clone(),
                    ));
                }
                st.last_business_req = Some(req);
                st.last_business_raw = Some(raw);
                json_resp(
                    200,
                    &RegisterBusinessResponse {
                        lease_id: "lease-sdk-1".into(),
                        ttl_secs: 60,
                    },
                )
            }
            ("POST", "/v1/businesses/heartbeat") => {
                let raw: serde_json::Value = serde_json::from_slice(body).unwrap();
                let bid = raw
                    .get("business_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                let mut st = state.lock().await;
                if let Err(resp) = verify_mock_business_auth(&mut st, bid, method, path, auth_hdr) {
                    return resp;
                }
                json_resp(
                    200,
                    &HeartbeatResponse {
                        lease_id: "lease-sdk-1".into(),
                        ttl_secs: 60,
                        active_routes: 0,
                    },
                )
            }
            ("POST", "/v1/trunk/services/register") => {
                let req: RegisterTrunkServiceRequest = serde_json::from_slice(body).unwrap();
                let mut st = state.lock().await;
                if let Err(resp) =
                    verify_mock_business_auth(&mut st, &req.business_id, method, path, auth_hdr)
                {
                    return resp;
                }
                let tag = req.service_tag.clone();
                st.registered_services.push(req);
                json_resp(
                    200,
                    &RegisterTrunkServiceResponse {
                        service_id: "svc-h2c-1".into(),
                        service_tag: tag,
                        service_mapping_generation: 1,
                        one_shot: false,
                        ttl_secs: 60,
                        expires_at_ms: 9_999_999_999,
                    },
                )
            }
            ("POST", "/v1/trunk/plan") => {
                let raw: serde_json::Value = serde_json::from_slice(body).unwrap();
                let req: PlanTrunkRequest = serde_json::from_slice(body).unwrap();
                let mut st = state.lock().await;
                if let Err(resp) =
                    verify_mock_business_auth(&mut st, &req.business_id, method, path, auth_hdr)
                {
                    return resp;
                }
                st.last_plan_raw = Some(raw);
                if let Some((status, code, message)) = st.plan_error.clone() {
                    return json_resp(
                        status,
                        &ApiErrorResponse {
                            code,
                            error: message,
                        },
                    );
                }
                json_resp(
                    200,
                    &PlanTrunkResponse {
                        eligible: true,
                        dst_node_id: req.dst_node_id,
                        service_tag: req.service_tag,
                        mode: req.mode,
                        selected: Some(TrunkPlannedPath {
                            manifest_id: "mf-1".into(),
                            manifest_hash_hex: "a".repeat(64),
                            effective_chain: vec!["po0-gz".into(), "hyonix-la".into()],
                            hop_count: 1,
                            recommended_cipher: TrunkCipherDto::Auto,
                            recommended_lanes: 1,
                            max_lanes: 1,
                            est_rtt_ms: 120.0,
                            backup_only: false,
                            route_generation: 7,
                            graph_epoch: 3,
                            expires_at_ms: 9_999_999_999,
                        }),
                        alternates: Vec::new(),
                        error_code: None,
                        reason: String::new(),
                    },
                )
            }
            ("POST", "/v1/trunk/dial") => {
                let raw: serde_json::Value = serde_json::from_slice(body).unwrap();
                let req: DialTrunkRequest = serde_json::from_slice(body).unwrap();
                let mut st = state.lock().await;
                if let Err(resp) =
                    verify_mock_business_auth(&mut st, &req.business_id, method, path, auth_hdr)
                {
                    return resp;
                }
                st.last_dial_raw = Some(raw);
                if let Some((status, code, message)) = st.dial_error.clone() {
                    return json_resp(
                        status,
                        &ApiErrorResponse {
                            code,
                            error: message,
                        },
                    );
                }
                json_resp(
                    200,
                    &DialTrunkResponse {
                        flow_id: "0123456789abcdef0123456789abcdef".into(),
                        attach_endpoint: attach_endpoint.to_owned(),
                        attach_ticket: "b".repeat(64),
                        attach_timeout_ms: 3_000,
                        channel_binding_hex: "c".repeat(64),
                        effective_chain: vec!["po0-gz".into(), "hyonix-la".into()],
                        mode: req.mode,
                        cipher: TrunkCipherDto::Aes128Gcm,
                        route_generation: 7,
                    },
                )
            }
            ("POST", "/v1/trunk/accept") => {
                let req: AcceptTrunkRequest = serde_json::from_slice(body).unwrap();
                let mut st = state.lock().await;
                if let Err(resp) =
                    verify_mock_business_auth(&mut st, &req.business_id, method, path, auth_hdr)
                {
                    return resp;
                }
                if let Some((status, code, message)) = st.accept_error.clone() {
                    return json_resp(
                        status,
                        &ApiErrorResponse {
                            code,
                            error: message,
                        },
                    );
                }
                json_resp(
                    503,
                    &ApiErrorResponse {
                        code: "service_unavailable".into(),
                        error: req.service_tag,
                    },
                )
            }
            ("DELETE", p) if p.starts_with("/v1/trunk/flows/") => {
                let flow_id = p.trim_start_matches("/v1/trunk/flows/").to_owned();
                let mut st = state.lock().await;
                if st.enforce_auth_token {
                    let matched = auth_hdr
                        .filter(|tok| st.registered_tokens.values().any(|exp| exp == tok))
                        .map(str::to_owned);
                    let Some(tok) = matched else {
                        return invalid_auth_resp();
                    };
                    st.verified_requests
                        .push((method.to_owned(), p.to_owned(), tok));
                }
                st.cancelled_flows.push(flow_id.clone());
                json_resp(200, &serde_json::json!({ "cancelled": true, "flow_id": flow_id }))
            }
            ("POST", "/v1/routes/register") => {
                let raw: serde_json::Value = serde_json::from_slice(body).unwrap();
                let req: RegisterRouteRequest = serde_json::from_slice(body).unwrap();
                let mut st = state.lock().await;
                if let Err(resp) =
                    verify_mock_business_auth(&mut st, &req.business_id, method, path, auth_hdr)
                {
                    return resp;
                }
                st.last_route_raw = Some(raw);
                if let Some((status, code, message)) = st.route_error.clone() {
                    return json_resp(
                        status,
                        &ApiErrorResponse {
                            code,
                            error: message,
                        },
                    );
                }
                json_resp(
                    404,
                    &ApiErrorResponse {
                        code: "no_legal_path".into(),
                        error: "no route".into(),
                    },
                )
            }
            _ => json_resp(
                404,
                &ApiErrorResponse {
                    code: "not_found".into(),
                    error: format!("unhandled {method} {path}"),
                },
            ),
        }
    }

    #[tokio::test]
    async fn sdk_route_intent_sends_zero_physical_overrides_and_completes_uds_dial() {
        let mock = MockUdsFabric::start().await;
        assert!(mock.data_socket.exists());

        let mut cfg = FabricIntegrationConfig {
            enabled: Some(true),
            socket: mock.control_socket.to_string_lossy().into_owned(),
            trunk_enabled: true,
            // Even if legacy YAML sets deprecated override fields, they MUST NEVER reach fabricd!
            operator_override: true,
            ..Default::default()
        };
        cfg.eligible_links.push(EligibleLink {
            from_node: "po0-gz".into(),
            to_node: "sh-jp-iplc".into(),
            direction: LinkDirection::Unidirectional,
            scope: NetworkScope::PrivateIntranet,
            endpoint: "198.51.100.1:27443".into(),
            pinned_hops: Vec::new(),
        });
        cfg.trunk_peer_map
            .insert("15".into(), "hyonix-la".into());

        let bridge = FabricBridge::start_with_timing(
            cfg,
            7,
            "po0-gz",
            Duration::from_secs(2),
            Duration::from_secs(30),
        )
        .await
        .expect("bridge should start");

        // Register terminal H2C service via SDK ServiceSpec.
        let reg = RegisterTrunkServiceRequest {
            business_id: bridge.business_id().to_owned(),
            tenant_id: String::new(),
            service_tag: "berth.h2c".into(),
            local_target: TrunkLocalTarget::LoopbackTcp {
                addr: "127.0.0.1:19443".parse().unwrap(),
            },
            permitted_modes: vec![TrunkProtectionMode::E2eTls13],
            max_lanes: 1,
            one_shot: false,
            ttl_secs: 60,
            authorization_ref: None,
        };
        let svc_resp = bridge.register_trunk_service(&reg).await.unwrap();
        assert_eq!(svc_resp.service_tag, "berth.h2c");

        // Dial via logical RouteIntent (H2C interactive).
        let intent = bridge.resolve_trunk_h2c_intent(15, "hyonix-la", "38.240.55.68:19443");
        let route_intent = intent
            .to_route_intent(TrafficClass::Interactive, Duration::from_secs(3))
            .expect("route intent");
        assert_eq!(route_intent.egress_node_id, "hyonix-la");
        assert_eq!(route_intent.service_tag, "berth.h2c");
        assert_eq!(route_intent.traffic_class, TrafficClass::Interactive);

        let mut dialed = dial_stream_with_intent_tracked(
            Some(&bridge),
            "berth-hop-7-15",
            "hyonix-la",
            "127.0.0.1:1", // unused — goes through SDK UDS
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            &intent,
            None,
            Duration::from_secs(3),
        )
        .await
        .expect("SDK UDS dial should succeed");
        assert!(dialed.stream.is_sdk());
        assert!(dialed.is_trunk());

        dialed.stream.write_all(b"ping-berth").await.unwrap();
        let mut buf = [0u8; 10];
        dialed.stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping-berth");

        // Verify wire requests sent to fabricd contain ZERO physical overrides!
        let st = mock.state.lock().await;
        let biz = st.last_business_req.as_ref().expect("business registered");
        assert_eq!(biz.caller_role, Some(CallerRole::AppTenant));
        assert_eq!(biz.allow_physical_overrides, Some(false));
        assert!(
            biz.eligible_links.is_empty(),
            "Berth MUST NOT transmit eligible_links to fabricd"
        );

        let dial_raw = st.last_dial_raw.as_ref().expect("dial sent");
        assert!(
            dial_raw.get("manifest_hash_hex").is_none()
                || dial_raw.get("manifest_hash_hex") == Some(&serde_json::Value::Null),
            "SDK RouteIntent must NEVER send raw manifest_hash_hex: {dial_raw}"
        );
        assert!(dial_raw.get("pin_hops").is_none());
        assert!(dial_raw.get("eligible_links").is_none());
        assert!(dial_raw.get("operator_override").is_none());
        assert_eq!(
            dial_raw.get("traffic_class").and_then(|v| v.as_str()),
            Some("interactive")
        );
        assert_eq!(
            dial_raw.get("dst_node_id").and_then(|v| v.as_str()),
            Some("hyonix-la")
        );

        assert_eq!(st.registered_services.len(), 1);
        assert_eq!(st.registered_services[0].tenant_id, "default");
        drop(st);

        bridge.shutdown().await;
    }

    #[tokio::test]
    async fn redline_quota_and_no_legal_path_denials_fail_closed_without_direct_fallback() {
        let mock = MockUdsFabric::start().await;

        // Spin up a reachable direct TCP listener to PROVE it is NEVER dialed on policy denial!
        let direct_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let direct_addr = direct_ln.local_addr().unwrap().to_string();
        let direct_accepts = Arc::new(AtomicUsize::new(0));
        let accepts_c = Arc::clone(&direct_accepts);
        let direct_task = tokio::spawn(async move {
            while let Ok((_s, _)) = direct_ln.accept().await {
                accepts_c.fetch_add(1, Ordering::SeqCst);
            }
        });

        let cfg = FabricIntegrationConfig {
            enabled: Some(true),
            socket: mock.control_socket.to_string_lossy().into_owned(),
            trunk_enabled: true,
            ..Default::default()
        };

        let bridge = FabricBridge::start_with_timing(
            cfg,
            7,
            "po0-gz",
            Duration::from_secs(2),
            Duration::from_secs(30),
        )
        .await
        .expect("bridge should start");

        let intent = FabricTransportIntent::TrunkAuthenticatedTls {
            peer_node_id: "sh-jp-iplc".into(),
            service_tag: "berth.h2c".into(),
        };

        // 1) RedlineDenied (HTTP 403 carrier_policy_rejected) -> PermissionDenied, 0 direct dials!
        mock.state.lock().await.plan_error = Some((
            403,
            "carrier_policy_rejected".into(),
            "po0-gz prohibited from sh-jp-iplc".into(),
        ));
        let err = dial_stream_with_intent_tracked(
            Some(&bridge),
            "berth-hop-7-iplc",
            "sh-jp-iplc",
            &direct_addr,
            LinkDirection::Unidirectional,
            NetworkScope::PrivateIntranet,
            &intent,
            None,
            Duration::from_secs(2),
        )
        .await
        .expect_err("RedlineDenied MUST fail closed");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("fail-closed"));

        // 2) QuotaExhausted (HTTP 429 quota_exhausted) -> PermissionDenied, 0 direct dials!
        mock.state.lock().await.plan_error = Some((
            429,
            "quota_exhausted".into(),
            "95% carrier cap exceeded".into(),
        ));
        let err = dial_stream_with_intent_tracked(
            Some(&bridge),
            "berth-hop-7-iplc",
            "sh-jp-iplc",
            &direct_addr,
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            &intent,
            None,
            Duration::from_secs(2),
        )
        .await
        .expect_err("QuotaExhausted MUST fail closed");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);

        // 3) NoLegalPath (HTTP 404 no_legal_path) -> PermissionDenied, 0 direct dials!
        mock.state.lock().await.plan_error = Some((
            404,
            "no_legal_path".into(),
            "no legal path under active redlines".into(),
        ));
        let err = dial_stream_with_intent_tracked(
            Some(&bridge),
            "berth-hop-7-iplc",
            "sh-jp-iplc",
            &direct_addr,
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            &intent,
            None,
            Duration::from_secs(2),
        )
        .await
        .expect_err("NoLegalPath MUST fail closed");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);

        // 4) Unresolved ExistingRoute intent under active FabricBridge MUST fail closed
        //    (NEVER silently fall back to legacy L4 register_route or direct TCP dial)!
        let err = dial_stream_with_intent_tracked(
            Some(&bridge),
            "berth-hop-7-unmapped",
            "unmapped-peer",
            &direct_addr,
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            &FabricTransportIntent::ExistingRoute,
            None,
            Duration::from_secs(2),
        )
        .await
        .expect_err("ExistingRoute under FabricBridge MUST fail closed");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(
            mock.state.lock().await.last_route_raw.is_none(),
            "ExistingRoute must NEVER invoke legacy /v1/routes/register"
        );

        // 5) Non-trunk managed L4 dial (`dial_tcp_with_fallback_tracked`) with 403 -> PermissionDenied, 0 direct dials & zero physical overrides on wire!
        mock.state.lock().await.route_error = Some((
            403,
            "carrier_policy_rejected".into(),
            "redline blocked direct leg".into(),
        ));
        let err = dial_tcp_with_fallback_tracked(
            Some(&bridge),
            "berth-egress-test",
            "sh-jp-iplc",
            &direct_addr,
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect_err("managed L4 RedlineDenied MUST fail closed");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        let route_raw = mock
            .state
            .lock()
            .await
            .last_route_raw
            .clone()
            .expect("route request recorded");
        assert_eq!(route_raw["pin_hops"], serde_json::json!([]));
        assert_eq!(route_raw["eligible_links"], serde_json::json!([]));
        assert_eq!(route_raw["operator_override"], serde_json::json!(false));

        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(
            direct_accepts.load(Ordering::SeqCst),
            0,
            "managed traffic MUST NEVER fall back to direct TCP dial on policy denial"
        );

        // 5) Unmanaged traffic (`fabric == None`) still dials directly normally.
        let direct_ok = dial_tcp_with_fallback_tracked(
            None,
            "unmanaged-route",
            "direct-peer",
            &direct_addr,
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(2),
        )
        .await
        .expect("unmanaged dial without fabric should connect directly");
        assert!(!direct_ok.via_fabric());
        drop(direct_ok);

        direct_task.abort();
        bridge.shutdown().await;
    }

    #[test]
    fn service_not_found_404_is_recoverable_not_hard_deny() {
        let err = proto_error_to_fabric_error(FabricClientError::Api {
            status: 404,
            code: "service_not_found".into(),
            message: "brt2 service lease expired".into(),
        });
        assert!(
            matches!(err, FabricError::Unavailable(_)),
            "404 service_not_found must map to Unavailable, not NoLegalPath: {err:?}"
        );
        let trunk_err = FabricTrunkError::from_sdk_error(&err);
        assert!(
            !trunk_err.is_hard_deny(),
            "404 service_not_found must trigger re-registration, never hard-deny: {trunk_err:?}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn inbound_only_pending_service_retries_until_fabricd_recovers() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("fabricd.sock");

        let cfg = FabricIntegrationConfig {
            enabled: Some(true),
            socket: sock_path.display().to_string(),
            trunk_enabled: true,
            ..Default::default()
        };

        // Start FabricBridge BEFORE mock fabricd binds its UDS socket.
        let bridge = FabricBridge::start_with_timing(
            cfg,
            42,
            "landing-inbound-only",
            Duration::from_millis(250),
            Duration::from_millis(200),
        )
        .await
        .expect("bridge starts even when fabricd is temporarily down");

        let req = RegisterTrunkServiceRequest {
            business_id: bridge.business_id().to_owned(),
            tenant_id: String::new(),
            service_tag: "berth.h2c".to_owned(),
            local_target: TrunkLocalTarget::LoopbackTcp {
                addr: SocketAddr::from(([127, 0, 0, 1], 19443)),
            },
            permitted_modes: vec![TrunkProtectionMode::E2eTls13],
            max_lanes: 4,
            one_shot: false,
            ttl_secs: 60,
            authorization_ref: None,
        };
        bridge
            .record_desired_trunk_service(&req)
            .await
            .expect("record desired service succeeds while offline");
        assert!(bridge.active_trunk_service_id("berth.h2c").await.is_none());

        // Bring mock fabricd online AFTER startup without calling any method on FabricBridge.
        let _mock = MockUdsFabric::start_in_dir(dir).await;

        let deadline = Instant::now() + Duration::from_secs(3);
        let mut recovered = None;
        while Instant::now() < deadline {
            if let Some(id) = bridge.active_trunk_service_id("berth.h2c").await {
                recovered = Some(id);
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            recovered.is_some(),
            "background supervisor must automatically register pending inbound service once fabricd recovers"
        );
        bridge.shutdown().await;
    }

    #[tokio::test]
    async fn empty_auth_token_shares_single_ephemeral_token_across_sdk_and_brt2_proto_client() {
        let mock = MockUdsFabric::start_enforcing_auth().await;

        let cfg = FabricIntegrationConfig {
            enabled: Some(true),
            socket: mock.control_socket.to_string_lossy().into_owned(),
            auth_token: String::new(), // Omitted static token -> must generate ONE shared CSPRNG 64-hex token!
            trunk_enabled: true,
            ..Default::default()
        };

        let bridge = FabricBridge::start_with_timing(
            cfg,
            15,
            "legend-sg",
            Duration::from_secs(2),
            Duration::from_secs(30),
        )
        .await
        .expect("bridge should start with empty auth_token");

        // 1) BRT2 PassthroughSplice AcceptPull registration uses proto_client -> MUST carry exact SDK token!
        let brt2_reg = RegisterTrunkServiceRequest {
            business_id: bridge.business_id().to_owned(),
            tenant_id: String::new(),
            service_tag: "berth.brt2".into(),
            local_target: TrunkLocalTarget::AcceptPull,
            permitted_modes: vec![TrunkProtectionMode::PassthroughSplice],
            max_lanes: 4,
            one_shot: false,
            ttl_secs: 60,
            authorization_ref: None,
        };
        let reg_resp = bridge
            .register_trunk_service(&brt2_reg)
            .await
            .expect("BRT2 register_trunk_service must pass strict X-Fabric-Token check");
        assert_eq!(reg_resp.service_tag, "berth.brt2");

        // 2) BRT2 PassthroughSplice dial calls plan_trunk + dial_trunk on proto_client -> MUST pass strict auth!
        let mut dialed = bridge
            .dial_trunk(
                "hyonix-sg",
                "berth.brt2",
                TrunkProtectionMode::PassthroughSplice,
                None,
                Instant::now() + Duration::from_secs(3),
            )
            .await
            .expect("BRT2 plan_trunk + dial_trunk must pass strict X-Fabric-Token check");
        dialed.stream.write_all(b"brt2-ok!").await.unwrap();
        let mut echo = [0u8; 8];
        dialed.stream.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"brt2-ok!");
        // Dropping dialed spawns cancel_trunk_flow via cloned proto_client -> verify it also carries the token!
        drop(dialed);

        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if !mock.state.lock().await.cancelled_flows.is_empty() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "cancel_trunk_flow on drop must authenticate with the shared X-Fabric-Token"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // 3) Verify a missing or mismatched X-Fabric-Token is rejected fail-closed with 401 invalid_auth_token!
        let unauth_client = RawProtoClient::connect_unix(&mock.control_socket);
        let plan_req = PlanTrunkRequest {
            business_id: bridge.business_id().to_owned(),
            tenant_id: Some(bridge.tenant_id().to_owned()),
            dst_node_id: "hyonix-sg".into(),
            service_tag: "berth.brt2".into(),
            mode: TrunkProtectionMode::PassthroughSplice,
            preferred_cipher: TrunkCipherDto::Auto,
            traffic_class: TrafficClass::Interactive,
            requested_lanes: 1,
            allow_backup_only: false,
        };
        let err_missing = unauth_client
            .plan_trunk(&plan_req)
            .await
            .expect_err("missing X-Fabric-Token must be rejected");
        assert!(
            matches!(
                err_missing,
                FabricClientError::Api { status: 401, ref code, .. } if code == "invalid_auth_token"
            ),
            "expected 401 invalid_auth_token for missing token, got: {err_missing:?}"
        );

        let wrong_client = RawProtoClient::connect_unix(&mock.control_socket)
            .with_auth_token("0".repeat(64));
        let err_wrong = wrong_client
            .plan_trunk(&plan_req)
            .await
            .expect_err("mismatched X-Fabric-Token must be rejected");
        assert!(
            matches!(
                err_wrong,
                FabricClientError::Api { status: 401, ref code, .. } if code == "invalid_auth_token"
            ),
            "expected 401 invalid_auth_token for mismatched token, got: {err_wrong:?}"
        );

        // 4) Confirm every verified RPC carried the exact same 64-char CSPRNG hex token!
        let st = mock.state.lock().await;
        let expected_tok = st
            .registered_tokens
            .get(bridge.business_id())
            .expect("business token registered")
            .clone();
        assert!(
            is_valid_hex_256(&expected_tok),
            "generated ephemeral auth_token must be 64-char hex, got len={}",
            expected_tok.len()
        );
        let expected_paths = [
            ("POST", "/v1/businesses/register"),
            ("POST", "/v1/trunk/services/register"),
            ("POST", "/v1/trunk/plan"),
            ("POST", "/v1/trunk/dial"),
            ("DELETE", "/v1/trunk/flows/0123456789abcdef0123456789abcdef"),
        ];
        for (method, path) in expected_paths {
            assert!(
                st.verified_requests
                    .iter()
                    .any(|(m, p, tok)| m == method && p == path && tok == &expected_tok),
                "missing verified X-Fabric-Token match for {method} {path} in {:?}",
                st.verified_requests
            );
        }
        drop(st);

        bridge.shutdown().await;
    }

    #[tokio::test]
    async fn accept_trunk_distinguishes_503_idle_timeout_from_404_service_not_found() {
        let mock = MockUdsFabric::start().await;
        let cfg = FabricIntegrationConfig {
            enabled: Some(true),
            socket: mock.control_socket.to_string_lossy().into_owned(),
            trunk_enabled: true,
            ..Default::default()
        };

        let bridge = FabricBridge::start_with_timing(
            cfg,
            5,
            "hyonix-hk",
            Duration::from_secs(2),
            Duration::from_secs(30),
        )
        .await
        .expect("bridge");

        let accept_req = AcceptTrunkRequest {
            business_id: bridge.business_id().to_owned(),
            tenant_id: None,
            service_id: "tsvc-2".into(),
            service_tag: "berth.brt2".into(),
            flow_id: None,
            wait_timeout_ms: 5_000,
            authorization_ref: None,
        };

        // 1) HTTP 503 service_unavailable: berth.brt2 (exact service_tag) -> normal idle poll timeout!
        mock.state.lock().await.accept_error = Some((
            503,
            "service_unavailable".into(),
            "berth.brt2".into(),
        ));
        let err503 = bridge
            .accept_trunk(&accept_req, Instant::now() + Duration::from_secs(2))
            .await
            .expect_err("expected idle timeout");
        assert!(
            crate::reverse_tunnel::is_trunk_accept_idle_timeout(&err503, "berth.brt2"),
            "HTTP 503 service_unavailable: <service_tag> from fabricd must classify as idle timeout: {err503:?}"
        );
        assert!(!err503.is_hard_deny());

        // 2) Genuine non-idle HTTP 503 (different message) MUST NOT classify as idle timeout!
        mock.state.lock().await.accept_error = Some((
            503,
            "service_unavailable".into(),
            "daemon overloaded".into(),
        ));
        let err503_other = bridge
            .accept_trunk(&accept_req, Instant::now() + Duration::from_secs(2))
            .await
            .expect_err("expected non-idle 503");
        assert!(
            !crate::reverse_tunnel::is_trunk_accept_idle_timeout(&err503_other, "berth.brt2"),
            "non-idle HTTP 503 must not spin as idle timeout: {err503_other:?}"
        );

        // 3) HTTP 404 service_unavailable: tsvc-2 -> service invalidated (re-register, NOT idle timeout, NOT hard deny)!
        mock.state.lock().await.accept_error = Some((
            404,
            "service_unavailable".into(),
            "tsvc-2".into(),
        ));
        let err404 = bridge
            .accept_trunk(&accept_req, Instant::now() + Duration::from_secs(2))
            .await
            .expect_err("expected service not found");
        assert!(
            !crate::reverse_tunnel::is_trunk_accept_idle_timeout(&err404, "berth.brt2"),
            "HTTP 404 service_unavailable must trigger re-register, not idle timeout: {err404:?}"
        );
        assert!(
            !err404.is_hard_deny(),
            "HTTP 404 service_unavailable must not hard-deny: {err404:?}"
        );

        // 4) HTTP 409 stale_generation -> recoverable re-register, NOT idle timeout, NOT hard deny!
        mock.state.lock().await.accept_error = Some((
            409,
            "stale_generation".into(),
            "stale service_mapping_generation (expected 2, got 1)".into(),
        ));
        let err409 = bridge
            .accept_trunk(&accept_req, Instant::now() + Duration::from_secs(2))
            .await
            .expect_err("expected stale generation");
        assert!(
            !crate::reverse_tunnel::is_trunk_accept_idle_timeout(&err409, "berth.brt2"),
            "HTTP 409 stale_generation must not classify as idle timeout: {err409:?}"
        );
        assert!(
            !err409.is_hard_deny(),
            "HTTP 409 stale_generation must trigger recoverable re-register: {err409:?}"
        );

        bridge.shutdown().await;
    }
}
