use std::collections::HashMap;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use chrono::DateTime;
use ed25519_dalek::SigningKey;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use thiserror::Error;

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

pub struct CentralClient {
    base_url: String,
    node_id: i64,
    priv_key: SigningKey,
    http: Client,
    long_poll_http: Client,
}

impl CentralClient {
    pub fn new(base_url: &str, node_id: i64, priv_key: SigningKey) -> Result<Self> {
        let http = Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .context("build central http client")?;
        let long_poll_http = Client::builder()
            .timeout(Duration::from_secs(35))
            .build()
            .context("build central long-poll client")?;
        Ok(Self {
            base_url: base_url.trim().trim_end_matches('/').to_string(),
            node_id,
            priv_key,
            http,
            long_poll_http,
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
    ) -> Result<(u16, Option<FailoverResult>)> {
        let body = serde_json::to_vec(&serde_json::json!({
            "lease_id": lease_id,
            "failed_account_id": failed_account_id,
            "status_code": status_code,
            "candidates": candidates,
        }))?;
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
            .map_err(|e| CredentialError::Unavailable(e.to_string()))?;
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
            .map_err(|e| PermitError::Unavailable(e.to_string()))?;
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
            .map_err(|e| PermitError::Unavailable(e.to_string()))?;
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
}
