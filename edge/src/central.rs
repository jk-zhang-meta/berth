use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use bytes::Bytes;
use chrono::DateTime;
use ed25519_dalek::SigningKey;
use fabric_proto::TrunkProtectionMode;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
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

#[derive(Debug, Error)]
pub enum CredentialError {
    #[error("edge: upstream credential forbidden (status {0})")]
    Forbidden(u16),
    #[error("edge: upstream credential unavailable: {0}")]
    Unavailable(String),
}

#[derive(Debug, Error)]
pub enum PermitError {
    #[error("edge: account concurrency limit reached ({current}/{max})")]
    Saturated { max: usize, current: usize },
    #[error("edge: account permit forbidden (status {0}): {1}")]
    Forbidden(u16, String),
    #[error("edge: account permit authority unavailable: {0}")]
    Unavailable(String),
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
}

fn build_central_tls_connector() -> Result<TlsConnector> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    build_central_tls_connector_with_roots(roots)
}

fn build_central_tls_connector_with_roots(roots: rustls::RootCertStore) -> Result<TlsConnector> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("configure rustls protocol versions")?
        .with_root_certificates(roots)
        .with_no_client_auth();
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
        })
    }

    async fn do_signed_json(
        &self,
        client: &Client,
        method: reqwest::Method,
        path_with_query: &str,
        body_bytes: Vec<u8>,
    ) -> Result<(u16, Vec<u8>)> {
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
        if let Some(ref fb) = self.fabric {
            let timeout = if std::ptr::eq(client, &self.long_poll_http) {
                CENTRAL_LONG_POLL_TIMEOUT
            } else {
                CENTRAL_RPC_TIMEOUT
            };
            return self
                .do_signed_json_via_fabric(
                    fb,
                    method.as_str(),
                    path_with_query,
                    ts,
                    &sig,
                    body_bytes,
                    timeout,
                )
                .await;
        }
        let url = format!("{}{}", self.base_url, path_with_query);
        let mut req = client
            .request(method, &url)
            .header("Content-Type", "application/json")
            .header(HEADER_NODE_ID, self.node_id.to_string())
            .header(HEADER_NODE_TIMESTAMP, ts.to_string())
            .header(HEADER_NODE_SIGNATURE, sig);
        if !body_bytes.is_empty() {
            req = req.body(body_bytes);
        }
        let resp = req.send().await.with_context(|| format!("central request {url}"))?;
        let status = resp.status().as_u16();
        let raw = resp.bytes().await?.to_vec();
        Ok((status, raw))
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
        timeout: Duration,
    ) -> Result<(u16, Vec<u8>)> {
        let target_addr = format!("{}:{}", self.central_host, self.central_port);
        let intent = fb.resolve_trunk_mgmt_intent(&target_addr);
        let Some((peer_node_id, service_tag)) = intent.peer_and_service() else {
            bail!(
                "central request via HarborFabric fail-closed: trunk_mgmt_peer_node_id not configured for `{target_addr}`"
            );
        };
        let method = http::Method::from_bytes(method_str.as_bytes())
            .context("invalid central HTTP method")?;
        let req = http::Request::builder()
            .method(method)
            .uri(path_with_query)
            .header(http::header::HOST, &self.central_host_header)
            .header(http::header::CONTENT_TYPE, "application/json")
            .header(http::header::CONNECTION, "close")
            .header(HEADER_NODE_ID, self.node_id.to_string())
            .header(HEADER_NODE_TIMESTAMP, ts.to_string())
            .header(HEADER_NODE_SIGNATURE, sig)
            .body(Full::new(Bytes::from(body_bytes)))
            .context("build central fabric HTTP/1.1 request")?;

        let sni = ServerName::try_from(self.central_host.clone())
            .map_err(|_| anyhow!("invalid central TLS SNI host `{}`", self.central_host))?;

        let std_deadline = Instant::now() + timeout;
        let tokio_deadline = tokio::time::Instant::now() + timeout;
        tokio::time::timeout_at(tokio_deadline, async {
            let dialed = fb
                .dial_trunk(
                    peer_node_id,
                    service_tag,
                    TrunkProtectionMode::E2eTls13,
                    None,
                    std_deadline,
                )
                .await
                .with_context(|| {
                    format!(
                        "central HarborFabric trunk dial peer={peer_node_id} tag={service_tag} path={path_with_query}"
                    )
                })?;

            let tls_stream = self
                .tls_connector
                .connect(sni, dialed.stream)
                .await
                .with_context(|| {
                    format!(
                        "central TLS handshake over {service_tag} to {}",
                        self.central_host
                    )
                })?;
            send_http1_once(tls_stream, req).await
        })
        .await
        .map_err(|_| anyhow!("central fabric request {path_with_query} timed out"))?
    }

    pub async fn heartbeat_full(&self, report: &HeartbeatReport) -> Result<HeartbeatResult> {
        let body = serde_json::to_vec(report)?;
        let (code, raw) = self
            .do_signed_json(
                &self.http,
                reqwest::Method::POST,
                "/api/v1/internal/edge/heartbeat",
                body,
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
    ) -> Result<(String, i64, i64)> {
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
        let body = serde_json::to_vec(&payload)?;
        let (code, raw) = self
            .do_signed_json(
                &self.http,
                reqwest::Method::POST,
                "/api/v1/internal/edge/grant-slice",
                body,
            )
            .await?;
        if code != 200 {
            bail!("grant-slice failed status {code}");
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
        let env: Env = serde_json::from_slice(&raw)?;
        if env.data.slice_id.trim().is_empty() || env.data.granted_bytes < 0 {
            bail!("malformed grant-slice response payload");
        }
        let exp_unix = match env.data.expires_at.as_deref() {
            None => 0,
            Some(raw_s) => {
                let s = raw_s.trim();
                if s.is_empty() {
                    bail!("empty expires_at string in grant-slice response");
                }
                let dt = DateTime::parse_from_rfc3339(s)
                    .map_err(|e| anyhow::anyhow!("malformed expires_at `{s}` in grant-slice response: {e}"))?;
                let ts = dt.timestamp();
                if ts <= 0 {
                    bail!("non-positive expires_at `{s}` in grant-slice response");
                }
                ts
            }
        };
        Ok((env.data.slice_id, env.data.granted_bytes, exp_unix))
    }

    pub async fn flush_usage_outbox(&self, batch: Vec<UsageReceipt>) -> Result<Vec<String>> {
        let body = serde_json::to_vec(&serde_json::json!({ "receipts": batch }))?;
        let (code, raw) = self
            .do_signed_json(
                &self.http,
                reqwest::Method::POST,
                "/api/v1/internal/edge/usage-outbox",
                body,
            )
            .await?;
        if code != 200 {
            bail!("usage-outbox flush failed status {code}");
        }
        #[derive(Deserialize)]
        struct Data {
            #[serde(default)]
            acked_receipt_ids: Vec<String>,
        }
        #[derive(Deserialize)]
        struct Env {
            data: Data,
        }
        let env: Env = serde_json::from_slice(&raw)?;
        Ok(env.data.acked_receipt_ids)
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
        let (code, raw) = self
            .do_signed_json(
                &self.http,
                reqwest::Method::POST,
                "/api/v1/internal/edge/failover",
                body,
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
        let path = if wait_secs > 0 {
            format!("/api/v1/internal/edge/oauth-tasks?wait={}", wait_secs.min(25))
        } else {
            "/api/v1/internal/edge/oauth-tasks".to_string()
        };
        let client = if wait_secs > 0 {
            &self.long_poll_http
        } else {
            &self.http
        };
        let (code, raw) = self
            .do_signed_json(client, reqwest::Method::GET, &path, Vec::new())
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
    ) -> Result<()> {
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
        let (code, _) = self
            .do_signed_json(&self.http, reqwest::Method::POST, &path, body)
            .await?;
        if code != 200 {
            bail!("complete oauth task status {code}");
        }
        Ok(())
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
        let (code, raw) = self
            .do_signed_json(
                &self.http,
                reqwest::Method::POST,
                "/api/v1/internal/edge/account-credential",
                body,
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
        if code == 401 || code == 403 {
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
        let (code, raw) = self
            .do_signed_json(
                &self.http,
                reqwest::Method::POST,
                "/api/v1/internal/edge/account-permit/acquire",
                body,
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
            return Err(PermitError::Saturated { max, current });
        }
        if code == 401 || code == 403 {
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
        let (code, raw) = self
            .do_signed_json(
                &self.http,
                reqwest::Method::POST,
                "/api/v1/internal/edge/account-permit/refresh",
                body,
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
        if code == 409 || code == 401 || code == 403 {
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
        let (code, _) = self
            .do_signed_json(
                &self.http,
                reqwest::Method::POST,
                "/api/v1/internal/edge/account-permit/release",
                body,
            )
            .await?;
        if code != 200 && code != 204 {
            bail!("release account permit status {code}");
        }
        Ok(())
    }
}

async fn send_http1_once<IO>(
    stream: IO,
    req: http::Request<Full<Bytes>>,
) -> Result<(u16, Vec<u8>)>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .context("central HTTP/1.1 handshake")?;
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender
        .send_request(req)
        .await
        .context("central HTTP/1.1 send_request")?;
    let status = resp.status().as_u16();
    let mut body = resp.into_body();
    let mut out = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.context("read central HTTP/1.1 body frame")?;
        if let Some(chunk) = frame.data_ref() {
            if out.len().saturating_add(chunk.len()) > MAX_CENTRAL_RESPONSE_BYTES {
                conn_task.abort();
                bail!("central response body exceeded {MAX_CENTRAL_RESPONSE_BYTES} bytes");
            }
            out.extend_from_slice(chunk);
        }
    }
    let _ = conn_task.await;
    Ok((status, out))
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
                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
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
        CentralClient::new(&u3, 1, key)
            .unwrap()
            .complete_oauth_task("t3", "c3", 0, &hdrs, "", "", "timeout", Some("post_send"))
            .await
            .unwrap();
        h3.await.unwrap();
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
        let mut fcfg = crate::fabric::FabricIntegrationConfig::default();
        fcfg.enabled = Some(true);
        fcfg.trunk_enabled = true;
        fcfg.socket = dir.path().join("absent.sock").to_string_lossy().into_owned();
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

        let mut acceptor_builder = SslAcceptor::mozilla_modern(SslMethod::tls()).unwrap();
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

        let mut fcfg = crate::fabric::FabricIntegrationConfig::default();
        fcfg.enabled = Some(true);
        fcfg.trunk_enabled = true;
        fcfg.socket = ctrl_sock.to_string_lossy().into_owned();
        fcfg.trunk_mgmt_peer_node_id = Some("isvoro-hk".into());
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
}
