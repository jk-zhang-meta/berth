use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use ed25519_dalek::SigningKey;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use berth_edge::admission::{AdmissionGate, GrantLimits};
use berth_edge::cage::LandingCageExecutor;
use berth_edge::central::CentralClient;
use berth_edge::config::{Config, ROLE_INGRESS_RELAY, ROLE_LANDING, ROLE_TRANSIT};
use berth_edge::mgmt_entry::MgmtEntryProxy;
use berth_edge::proto::{
    NonceGuard, RevocationSnapshot, RouteHop, SessionLeaseClaims, now_unix, read_and_verify_bhe1,
    sign_lease, sign_revocation_snapshot,
};
use berth_edge::reverse_tunnel::{ReverseTunnelClient, ReverseTunnelHub};
use berth_edge::server::EdgeServer;
use berth_edge::ssrf::CompatSsrfGuard;
use berth_edge::wal::{GrantWal, OutboxWal};

#[tokio::test]
async fn e2e_ingress_transit_reverse_tunnel_landing_and_oauth_longpoll() {
    let tmp = TempDir::new().unwrap();

    // 1. Mock upstream AI provider on loopback (explicitly test-allowlisted).
    let upstream_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_ln.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = upstream_ln.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let path = req.uri().path().to_string();
                    let body = req.into_body().collect().await.unwrap().to_bytes();
                    let resp_body = format!(
                        r#"{{"ok":true,"path":"{}","echo_len":{}}}"#,
                        path,
                        body.len()
                    );
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("Content-Type", "application/json")
                            .body(Full::new(Bytes::from(resp_body)))
                            .unwrap(),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    // 2. Keys for Central, Transit (node 7), Landing (node 15).
    let central_sk = SigningKey::from_bytes(&[1u8; 32]);
    let central_vk = central_sk.verifying_key();
    let transit_sk = SigningKey::from_bytes(&[7u8; 32]);
    let transit_vk = transit_sk.verifying_key();
    let landing_sk = SigningKey::from_bytes(&[15u8; 32]);
    let landing_vk = landing_sk.verifying_key();

    // 3. Mock Central server for OAuth long-poll + completion verification.
    let completed_task: Arc<Mutex<Option<(u16, String, String)>>> = Arc::new(Mutex::new(None));
    let completed_c = Arc::clone(&completed_task);
    let task_dispatched = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let task_dispatched_c = Arc::clone(&task_dispatched);
    let oauth_target = format!("http://{upstream_addr}/v1/oauth/token");
    let central_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let central_addr = central_ln.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = central_ln.accept().await {
            let completed_c = Arc::clone(&completed_c);
            let task_dispatched_c = Arc::clone(&task_dispatched_c);
            let oauth_target = oauth_target.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let completed_c = Arc::clone(&completed_c);
                    let task_dispatched_c = Arc::clone(&task_dispatched_c);
                    let oauth_target = oauth_target.clone();
                    async move {
                        let path = req.uri().path().to_string();
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        if path == "/api/v1/internal/edge/oauth-tasks" {
                            let tasks = if !task_dispatched_c
                                .swap(true, std::sync::atomic::Ordering::SeqCst)
                            {
                                serde_json::json!([{
                                    "task_id": "oauth-task-1",
                                    "node_id": 15,
                                    "kind": "oauth_exchange",
                                    "target_url": oauth_target,
                                    "method": "POST",
                                    "headers": {"Content-Type": "application/json"},
                                    "body_base64": "eyJncmFudF90eXBlIjoiYXV0aG9yaXphdGlvbl9jb2RlIn0="
                                }])
                            } else {
                                tokio::time::sleep(Duration::from_millis(200)).await;
                                serde_json::json!([])
                            };
                            let raw = serde_json::json!({"data": {"tasks": tasks}}).to_string();
                            return Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(200)
                                    .header("Content-Type", "application/json")
                                    .body(Full::new(Bytes::from(raw)))
                                    .unwrap(),
                            );
                        }
                        if path == "/api/v1/internal/edge/oauth-tasks/oauth-task-1/complete" {
                            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
                            let decoded_body = if let Some(b64) = v["resp_body_base64"].as_str() {
                                if !b64.is_empty() {
                                    use base64::Engine as _;
                                    let raw = base64::engine::general_purpose::STANDARD
                                        .decode(b64)
                                        .unwrap();
                                    String::from_utf8_lossy(&raw).into_owned()
                                } else {
                                    v["resp_body"].as_str().unwrap_or("").to_string()
                                }
                            } else {
                                v["resp_body"].as_str().unwrap_or("").to_string()
                            };
                            *completed_c.lock().unwrap() = Some((
                                v["status_code"].as_u64().unwrap_or(0) as u16,
                                decoded_body,
                                v["error"].as_str().unwrap_or("").to_string(),
                            ));
                            return Ok(Response::builder()
                                .status(200)
                                .header("Content-Type", "application/json")
                                .body(Full::new(Bytes::from(r#"{"data":{"status":"completed"}}"#)))
                                .unwrap());
                        }
                        if path == "/api/v1/internal/edge/account-credential" {
                            let base_url = oauth_target
                                .strip_suffix("/v1/oauth/token")
                                .unwrap_or(&oauth_target);
                            let raw = serde_json::json!({
                                "data": {
                                    "account_id": 100,
                                    "platform": "anthropic",
                                    "account_type": "api_key",
                                    "headers": {"x-api-key": "sk-test-e2e-cred"},
                                    "base_url": base_url,
                                    "expires_at_unix": now_unix() + 300,
                                    "account_concurrency": 4,
                                    "policy_version": 1
                                }
                            }).to_string();
                            return Ok(Response::builder()
                                .status(200)
                                .header("Content-Type", "application/json")
                                .body(Full::new(Bytes::from(raw)))
                                .unwrap());
                        }
                        if path == "/api/v1/internal/edge/account-permit/acquire" {
                            let raw = serde_json::json!({
                                "data": {
                                    "acquired": true,
                                    "account_id": 100,
                                    "parent_account_id": 0,
                                    "max_concurrency": 4,
                                    "current_concurrency": 1,
                                    "ttl_seconds": 60,
                                    "policy_version": 1
                                }
                            }).to_string();
                            return Ok(Response::builder()
                                .status(200)
                                .header("Content-Type", "application/json")
                                .body(Full::new(Bytes::from(raw)))
                                .unwrap());
                        }
                        if path == "/api/v1/internal/edge/account-permit/refresh" {
                            return Ok(Response::builder()
                                .status(200)
                                .header("Content-Type", "application/json")
                                .body(Full::new(Bytes::from(r#"{"data":{"owned":true,"ttl_seconds":60}}"#)))
                                .unwrap());
                        }
                        if path == "/api/v1/internal/edge/account-permit/release" {
                            return Ok(Response::builder()
                                .status(200)
                                .header("Content-Type", "application/json")
                                .body(Full::new(Bytes::from(r#"{"data":{"released":true}}"#)))
                                .unwrap());
                        }
                        Ok(Response::builder()
                            .status(404)
                            .body(Full::new(Bytes::new()))
                            .unwrap())
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    // 4. Start Transit+Ingress node (id=7) with BRT2 Encrypted ReverseTunnelHub.
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut hub_peer_keys = HashMap::new();
    hub_peer_keys.insert(15, landing_vk);
    let rev_hub = ReverseTunnelHub::new(7, transit_sk.clone(), hub_peer_keys);

    let hub_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hub_addr = hub_ln.local_addr().unwrap();
    drop(hub_ln);
    {
        let h = Arc::clone(&rev_hub);
        let rx = shutdown_rx.clone();
        let addr_s = hub_addr.to_string();
        tokio::spawn(async move {
            let _ = h.listen_and_serve(&addr_s, rx).await;
        });
    }

    let mut snap = RevocationSnapshot {
        seq: 1,
        issued_at: now_unix() - 5,
        valid_until: now_unix() + 120,
        revoked_lease_ids: vec![],
        revoked_grant_ids: vec![],
        revoked_api_key_ids: vec![],
        cage_min_epochs: BTreeMap::new(),
        kid: String::new(),
        sig: String::new(),
    };
    sign_revocation_snapshot(&central_sk, "k1", &mut snap).unwrap();

    let transit_gate = AdmissionGate::new(Some(central_vk), None, None, 0, 0);
    transit_gate.update_snapshot(snap.clone()).unwrap();
    let mut transit_cfg = Config {
        node_id: 7,
        node_name: "hyonix-sg".into(),
        roles: vec![ROLE_INGRESS_RELAY.into(), ROLE_TRANSIT.into()],
        ..Config::default()
    };
    transit_cfg.apply_defaults();
    let transit_ssrf = Arc::new(CompatSsrfGuard::new(&[], &[upstream_addr.to_string()]));
    let transit_srv = EdgeServer::new(
        transit_cfg,
        None,
        transit_gate,
        None,
        Some(Arc::clone(&rev_hub)),
        LandingCageExecutor::new(Arc::clone(&transit_ssrf)),
        transit_ssrf,
    );
    let ingress_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ingress_addr = ingress_ln.local_addr().unwrap();
    drop(ingress_ln);
    {
        let s = Arc::clone(&transit_srv);
        let rx = shutdown_rx.clone();
        let addr_s = ingress_addr.to_string();
        tokio::spawn(async move {
            let _ = s.listen_and_serve(&addr_s, rx).await;
        });
    }

    // 5. Start NAT Landing node (id=15) dialing ReverseTunnelHub + running OAuth long-poll loop!
    let grant_wal = Arc::new(GrantWal::open(tmp.path().join("grant_wal.jsonl")).unwrap());
    grant_wal.add_slice("slice-1", 55, 1024 * 1024, now_unix() + 3600).unwrap();
    let outbox_wal = Arc::new(OutboxWal::open(tmp.path().join("outbox_wal.jsonl")).unwrap());
    let landing_gate = AdmissionGate::new(
        Some(central_vk),
        Some(Arc::clone(&grant_wal)),
        None,
        0,
        0,
    );
    landing_gate.update_snapshot(snap).unwrap();

    let mut landing_cfg = Config {
        node_id: 15,
        node_name: "legend-sg".into(),
        roles: vec![ROLE_LANDING.into()],
        central_url: format!("http://{central_addr}"),
        test_allow_loopback_hosts: vec![upstream_addr.to_string()],
        ..Config::default()
    };
    landing_cfg.apply_defaults();
    let central_client = Arc::new(
        CentralClient::new(&landing_cfg.central_url, 15, landing_sk.clone()).unwrap(),
    );
    let landing_ssrf = Arc::new(CompatSsrfGuard::new(&[], &[upstream_addr.to_string()]));
    let landing_srv = EdgeServer::new(
        landing_cfg,
        Some(central_client),
        landing_gate,
        Some(Arc::clone(&outbox_wal)),
        None,
        LandingCageExecutor::new(Arc::clone(&landing_ssrf)),
        landing_ssrf,
    );
    {
        let mut client_peer_keys = HashMap::new();
        client_peer_keys.insert(7, transit_vk);
        let rev_client = ReverseTunnelClient::new(
            15,
            landing_sk.clone(),
            hub_addr.to_string(),
            client_peer_keys,
        );
        let svc = landing_srv.service();
        let rx = shutdown_rx.clone();
        tokio::spawn(async move {
            rev_client.run(svc, rx).await;
        });
    }
    {
        let s = Arc::clone(&landing_srv);
        let rx = shutdown_rx.clone();
        tokio::spawn(async move {
            s.run_oauth_task_loop(rx).await;
        });
    }

    // Wait for reverse tunnel to connect and OAuth task to complete.
    for _ in 0..50 {
        if rev_hub.connected_node_ids() == vec![15] && completed_task.lock().unwrap().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(rev_hub.connected_node_ids(), vec![15]);

    // Verify OAuth task executed end-to-end through Landing node!
    let oauth_res = completed_task.lock().unwrap().clone().expect("oauth task completed");
    assert_eq!(oauth_res.0, 200);
    assert!(oauth_res.1.contains("/v1/oauth/token"));
    assert!(oauth_res.2.is_empty());

    // 6. Send signed Ingress HTTP request -> Transit(7) -> ReverseTunnel H2 -> Landing(15) -> Upstream!
    let lease_claims = SessionLeaseClaims {
        lease_id: "lease-e2e-1".into(),
        jti: "jti-e2e-1".into(),
        user_id: 1,
        api_key_id: 26,
        work_session_id: 1,
        platform: "anthropic".into(),
        account_id: 22,
        cage_id: 1,
        cage_epoch: 1,
        grant_id: 55,
        ingress_node_id: 7,
        landing_node_id: 15,
        service_tag: String::new(),
        route_chain: vec![
            RouteHop {
                node_id: 7,
                node_name: "hyonix-sg".into(),
                role: "ingress_relay".into(),
                addr: ingress_addr.to_string(),
                link_class: "direct".into(),
            },
            RouteHop {
                node_id: 15,
                node_name: "legend-sg".into(),
                role: "landing".into(),
                addr: String::new(),
                link_class: "reverse_tunnel".into(),
            },
        ],
        cohort_timezone: "Asia/Singapore".into(),
        cohort_country_code: "SG".into(),
        cohort_locale: "en_SG.UTF-8".into(),
        rev_seq: 1,
        lease_epoch: 1,
        iat: now_unix() - 5,
        exp: now_unix() + 300,
    };
    let lease_tok = sign_lease(&central_sk, "k1", &lease_claims).unwrap();

    let client = reqwest::Client::new();
    let resp = client
        .post(format!("http://{ingress_addr}/v1/messages"))
        .header("X-Berth-Lease", &lease_tok)
        .header("X-Berth-Upstream-URL", format!("http://{upstream_addr}/v1/messages"))
        .body(r#"{"model":"claude-sonnet-4-6"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("x-berth-landing-node").unwrap(),
        "legend-sg"
    );
    let body_text = resp.text().await.unwrap();
    assert!(body_text.contains(r#""ok":true"#));
    assert!(body_text.contains(r#""path":"/v1/messages""#));

    // Verify durable OutboxWAL captured the receipt and GrantWAL debited bytes!
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(outbox_wal.pending_count(), 1);
    assert!(grant_wal.remaining(55) < 1024 * 1024);

    // 7. Verify BHE1 MgmtEntryProxy attests peer IP cleanly.
    let central_mgmt_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let central_mgmt_addr = central_mgmt_ln.local_addr().unwrap();
    let entry_sk = SigningKey::from_bytes(&[9u8; 32]);
    let entry_vk = entry_sk.verifying_key();
    let mgmt_proxy = MgmtEntryProxy::new(1, entry_sk, central_mgmt_addr.to_string());
    let mgmt_listen_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mgmt_listen_addr = mgmt_listen_ln.local_addr().unwrap();
    drop(mgmt_listen_ln);
    {
        let mp = Arc::clone(&mgmt_proxy);
        let rx = shutdown_rx.clone();
        let addr_s = mgmt_listen_addr.to_string();
        tokio::spawn(async move {
            let _ = mp.listen_and_serve(&addr_s, rx).await;
        });
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    let server_check = tokio::spawn(async move {
        let (mut sock, _) = central_mgmt_ln.accept().await.unwrap();
        let guard = NonceGuard::default_guard();
        let att = read_and_verify_bhe1(
            &mut sock,
            |id| (id == 1).then_some(entry_vk),
            Some(&guard),
            now_unix(),
        )
        .await
        .unwrap();
        assert_eq!(att.client_ip.to_string(), "127.0.0.1");
        let mut msg = [0u8; 5];
        sock.read_exact(&mut msg).await.unwrap();
        assert_eq!(&msg, b"hello");
        sock.write_all(b"world").await.unwrap();
    });

    let mut c = TcpStream::connect(mgmt_listen_addr).await.unwrap();
    c.write_all(b"hello").await.unwrap();
    let mut reply = [0u8; 5];
    c.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"world");
    server_check.await.unwrap();

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn security_regressions_transit_auth_ssrf_schemes_and_wal_recovery() {
    let tmp = TempDir::new().unwrap();

    // 1. SSRF scheme separation: HTTP validator rejects wss:// (prevents plaintext credential leak!)
    let guard = CompatSsrfGuard::new(&[], &[]);
    assert!(guard.validate_http_url("https://api.openai.com/v1/responses").is_ok());
    assert!(guard.validate_http_url("wss://api.openai.com/v1/responses").is_err());
    assert!(guard.validate_ws_url("wss://api.openai.com/v1/realtime").is_ok());
    assert!(guard.validate_ws_url("https://api.openai.com/v1/realtime").is_err());

    // 2. Transit /edge/v1/execute MUST reject unauthenticated requests (no lease) before dialing!
    let central_sk = SigningKey::from_bytes(&[31u8; 32]);
    let central_vk = central_sk.verifying_key();
    let gate = AdmissionGate::new(Some(central_vk), None, None, 0, 0);
    let mut cfg = Config {
        node_id: 7,
        node_name: "hyonix-sg".into(),
        roles: vec![ROLE_INGRESS_RELAY.into(), ROLE_TRANSIT.into()],
        ..Config::default()
    };
    cfg.apply_defaults();
    let ssrf = Arc::new(CompatSsrfGuard::new(&[], &[]));
    let srv = EdgeServer::new(
        cfg,
        None,
        gate,
        None,
        None,
        LandingCageExecutor::new(Arc::clone(&ssrf)),
        ssrf,
    );
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    drop(ln);
    let (_tx, rx) = watch::channel(false);
    let srv_c = Arc::clone(&srv);
    let addr_s = addr.to_string();
    tokio::spawn(async move {
        let _ = srv_c.listen_and_serve(&addr_s, rx).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let forged_route = berth_edge::proto::encode_route_header(&[
        RouteHop {
            node_id: 7,
            node_name: "hyonix-sg".into(),
            role: "transit".into(),
            addr: addr.to_string(),
            link_class: "direct".into(),
        },
        RouteHop {
            node_id: 15,
            node_name: "legend-sg".into(),
            role: "landing".into(),
            addr: "127.0.0.1:9".into(),
            link_class: "direct".into(),
        },
    ])
    .unwrap();
    let resp = reqwest::Client::new()
        .post(format!("http://{addr}/edge/v1/execute"))
        .header("X-Berth-Route", &forged_route)
        .header("X-Berth-Hop-Index", "0")
        .header("X-Berth-Upstream-URL", "https://api.openai.com/v1/responses")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);

    // 3. WAL torn-tail repair vs interior corruption fail-closed!
    let wal_path = tmp.path().join("torn.jsonl");
    {
        let w = GrantWal::open(&wal_path).unwrap();
        w.add_slice("s1", 10, 5000, now_unix() + 3600).unwrap();
        w.pre_debit(10, 1200, now_unix()).unwrap();
    }
    // Append an unterminated torn tail (simulated mid-write crash at EOF).
    {
        let mut f = std::fs::OpenOptions::new().append(true).open(&wal_path).unwrap();
        use std::io::Write as _;
        f.write_all(br#"{"op":"pre_debit","grant_id":10,"bytes":999"#).unwrap();
    }
    {
        let w2 = GrantWal::open(&wal_path).unwrap();
        assert_eq!(w2.remaining(10), 3800);
        // Subsequent append must survive restart cleanly (not concatenated onto torn tail!).
        w2.pre_debit(10, 800, now_unix()).unwrap();
    }
    {
        let w3 = GrantWal::open(&wal_path).unwrap();
        assert_eq!(w3.remaining(10), 3000);
    }

    // Interior corrupt newline-terminated record MUST fail closed!
    let bad_path = tmp.path().join("corrupt.jsonl");
    std::fs::write(&bad_path, "{\"op\":\"slice_granted\",\"slice_id\":\"s1\",\"grant_id\":1,\"bytes\":100}\n{CORRUPT\n{\"op\":\"pre_debit\",\"grant_id\":1,\"bytes\":10}\n").unwrap();
    assert!(GrantWal::open(&bad_path).is_err());
}

#[tokio::test]
async fn e2e_account_concurrency_permits_queue_overflow_ws_and_outage() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use berth_edge::proto::{compute_websocket_accept, read_rfc6455_frame, write_rfc6455_frame};

    let tmp = tempfile::tempdir().unwrap();
    let central_sk = SigningKey::from_bytes(&[11u8; 32]);
    let central_vk = central_sk.verifying_key();
    let landing_sk = SigningKey::from_bytes(&[12u8; 32]);

    // 1. Instrumented Mock Upstream tracking exact peak concurrent dispatches + WS responses!
    let upstream_inflight = Arc::new(AtomicUsize::new(0));
    let upstream_peak = Arc::new(AtomicUsize::new(0));
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let up_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_ln.local_addr().unwrap();
    {
        let inflight = Arc::clone(&upstream_inflight);
        let peak = Arc::clone(&upstream_peak);
        let hits = Arc::clone(&upstream_hits);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = up_ln.accept().await else { break };
                let inflight = Arc::clone(&inflight);
                let peak = Arc::clone(&peak);
                let hits = Arc::clone(&hits);
                tokio::spawn(async move {
                    let mut br = BufReader::new(stream);
                    let mut req_line = String::new();
                    if br.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let path = req_line.split_whitespace().nth(1).unwrap_or("/").to_string();
                    let mut ws_key = String::new();
                    let mut ws_proto = String::new();
                    let mut content_len = 0usize;
                    loop {
                        let mut line = String::new();
                        if br.read_line(&mut line).await.unwrap_or(0) == 0 || line == "\r\n" || line == "\n" {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("sec-websocket-key") {
                                ws_key = v.trim().to_string();
                            } else if k.trim().eq_ignore_ascii_case("sec-websocket-protocol") {
                                ws_proto = v.trim().to_string();
                            } else if k.trim().eq_ignore_ascii_case("content-length") {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if !ws_key.is_empty() {
                        let accept = compute_websocket_accept(&ws_key);
                        let mut hdr = format!(
                            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n"
                        );
                        if !ws_proto.is_empty() {
                            let first = ws_proto.split(',').next().unwrap_or("").trim();
                            if !first.is_empty() {
                                hdr.push_str(&format!("Sec-WebSocket-Protocol: {first}\r\n"));
                            }
                        }
                        hdr.push_str("\r\n");
                        let _ = br.get_mut().write_all(hdr.as_bytes()).await;
                        let _ = br.get_mut().flush().await;
                        while let Ok((op, payload)) = read_rfc6455_frame(&mut br, 1024 * 1024).await {
                            if (op & 0x0F) == 8 {
                                break;
                            }
                            if (op & 0x0F) == 1 {
                                let cur = inflight.fetch_add(1, Ordering::SeqCst) + 1;
                                peak.fetch_max(cur, Ordering::SeqCst);
                                hits.fetch_add(1, Ordering::SeqCst);
                                tokio::time::sleep(Duration::from_millis(180)).await;
                                let resp_evt = format!(r#"{{"type":"response.completed","echo_len":{}}}"#, payload.len());
                                let _ = write_rfc6455_frame(br.get_mut(), 0x80 | 1, resp_evt.as_bytes(), false).await;
                                inflight.fetch_sub(1, Ordering::SeqCst);
                            }
                        }
                        return;
                    }
                    if content_len > 0 {
                        let mut sink = vec![0u8; content_len];
                        let _ = tokio::io::AsyncReadExt::read_exact(&mut br, &mut sink).await;
                    }
                    let cur = inflight.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(cur, Ordering::SeqCst);
                    hits.fetch_add(1, Ordering::SeqCst);
                    let hold_ms = if path.contains("slow") { 350 } else { 80 };
                    tokio::time::sleep(Duration::from_millis(hold_ms)).await;
                    inflight.fetch_sub(1, Ordering::SeqCst);
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}";
                    let _ = br.get_mut().write_all(resp.as_bytes()).await;
                });
            }
        });
    }

    // 2. Mock Central with authoritative cap=1 permit coordinator + toggleable outage flag.
    let active_permits: Arc<Mutex<std::collections::HashSet<String>>> =
        Arc::new(Mutex::new(std::collections::HashSet::new()));
    let permit_cap = Arc::new(AtomicUsize::new(1));
    let central_outage = Arc::new(AtomicBool::new(false));
    let central_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let central_addr = central_ln.local_addr().unwrap();
    {
        let active_permits = Arc::clone(&active_permits);
        let permit_cap = Arc::clone(&permit_cap);
        let central_outage = Arc::clone(&central_outage);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = central_ln.accept().await else { break };
                let active_permits = Arc::clone(&active_permits);
                let permit_cap = Arc::clone(&permit_cap);
                let central_outage = Arc::clone(&central_outage);
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                        let active_permits = Arc::clone(&active_permits);
                        let permit_cap = Arc::clone(&permit_cap);
                        let central_outage = Arc::clone(&central_outage);
                        async move {
                            let path = req.uri().path().to_string();
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            if path == "/api/v1/internal/edge/account-credential" {
                                let payload = serde_json::json!({
                                    "data": {
                                        "account_id": 24,
                                        "platform": "openai",
                                        "account_type": "api_key",
                                        "headers": {"authorization": "Bearer sk-test-conc"},
                                        "base_url": format!("http://{up_addr}"),
                                        "expires_at_unix": now_unix() + 300,
                                        "account_concurrency": 1,
                                        "policy_version": 1
                                    }
                                })
                                .to_string();
                                return Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(200)
                                        .header("Content-Type", "application/json")
                                        .body(Full::new(Bytes::from(payload)))
                                        .unwrap(),
                                );
                            }
                            if central_outage.load(Ordering::SeqCst) {
                                return Ok(Response::builder().status(503).body(Full::new(Bytes::new())).unwrap());
                            }
                            if path == "/api/v1/internal/edge/account-permit/acquire" {
                                let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
                                let op = v["operation_id"].as_str().unwrap_or("").to_string();
                                let cap = permit_cap.load(Ordering::SeqCst);
                                let mut set = active_permits.lock().unwrap();
                                if set.contains(&op) || set.len() < cap {
                                    set.insert(op);
                                    let cur = set.len();
                                    let payload = serde_json::json!({
                                        "data": {
                                            "acquired": true,
                                            "account_id": 24,
                                            "max_concurrency": cap,
                                            "current_concurrency": cur,
                                            "ttl_seconds": 60,
                                            "policy_version": 1,
                                        }
                                    })
                                    .to_string();
                                    return Ok(Response::builder().status(200).body(Full::new(Bytes::from(payload))).unwrap());
                                }
                                let cur = set.len();
                                let payload = serde_json::json!({
                                    "data": {
                                        "acquired": false,
                                        "account_id": 24,
                                        "max_concurrency": cap,
                                        "current_concurrency": cur,
                                        "ttl_seconds": 60,
                                    }
                                })
                                .to_string();
                                return Ok(Response::builder().status(429).body(Full::new(Bytes::from(payload))).unwrap());
                            }
                            if path == "/api/v1/internal/edge/account-permit/refresh" {
                                let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
                                let op = v["operation_id"].as_str().unwrap_or("");
                                let owned = active_permits.lock().unwrap().contains(op);
                                let sc = if owned { 200 } else { 409 };
                                let payload = serde_json::json!({ "data": { "owned": owned, "ttl_seconds": 60 } }).to_string();
                                return Ok(Response::builder().status(sc).body(Full::new(Bytes::from(payload))).unwrap());
                            }
                            if path == "/api/v1/internal/edge/account-permit/release" {
                                let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
                                let op = v["operation_id"].as_str().unwrap_or("");
                                active_permits.lock().unwrap().remove(op);
                                return Ok(Response::builder().status(200).body(Full::new(Bytes::from(r#"{"data":{"released":true}}"#))).unwrap());
                            }
                            Ok(Response::builder().status(404).body(Full::new(Bytes::new())).unwrap())
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
    }

    // 3. Start Single-Hop Direct Landing Edge node (id=20).
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut snap = RevocationSnapshot {
        seq: 1,
        issued_at: now_unix() - 5,
        valid_until: now_unix() + 120,
        revoked_lease_ids: vec![],
        revoked_grant_ids: vec![],
        revoked_api_key_ids: vec![],
        cage_min_epochs: BTreeMap::new(),
        kid: String::new(),
        sig: String::new(),
    };
    sign_revocation_snapshot(&central_sk, "k1", &mut snap).unwrap();

    let grant_wal = Arc::new(GrantWal::open(tmp.path().join("grant_wal_c.jsonl")).unwrap());
    grant_wal.add_slice("slice-c", 62, 1024 * 1024, now_unix() + 3600).unwrap();
    let gate = AdmissionGate::new(Some(central_vk), Some(grant_wal), None, 0, 0);
    let mut grant_limits = HashMap::new();
    grant_limits.insert(62, GrantLimits { max_concurrency: 10, max_rpm: 0 });
    gate.update_snapshot_and_grant_limits(snap, Some(grant_limits)).unwrap();
    let mut cfg = Config {
        node_id: 20,
        node_name: "land-conc".into(),
        roles: vec![ROLE_INGRESS_RELAY.into(), ROLE_LANDING.into()],
        central_url: format!("http://{central_addr}"),
        test_allow_loopback_hosts: vec![up_addr.to_string()],
        ..Config::default()
    };
    cfg.apply_defaults();
    let central_client = Arc::new(CentralClient::new(&cfg.central_url, 20, landing_sk).unwrap());
    let ssrf = Arc::new(CompatSsrfGuard::new(&[], &[up_addr.to_string()]));
    let srv = EdgeServer::new(
        cfg,
        Some(central_client),
        gate,
        None,
        None,
        LandingCageExecutor::new(Arc::clone(&ssrf)),
        ssrf,
    );
    let edge_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = edge_ln.local_addr().unwrap();
    drop(edge_ln);
    {
        let s = Arc::clone(&srv);
        let rx = shutdown_rx.clone();
        let addr_s = edge_addr.to_string();
        tokio::spawn(async move {
            let _ = s.listen_and_serve(&addr_s, rx).await;
        });
    }
    tokio::time::sleep(Duration::from_millis(40)).await;

    let lease_claims = SessionLeaseClaims {
        lease_id: "lease-conc-1".into(),
        jti: "jti-conc-1".into(),
        user_id: 1,
        api_key_id: 27,
        work_session_id: 1,
        platform: "openai".into(),
        account_id: 24,
        cage_id: 1,
        cage_epoch: 1,
        grant_id: 62,
        ingress_node_id: 20,
        landing_node_id: 20,
        service_tag: String::new(),
        route_chain: vec![RouteHop {
            node_id: 20,
            node_name: "land-conc".into(),
            role: "landing".into(),
            addr: edge_addr.to_string(),
            link_class: "direct".into(),
        }],
        cohort_timezone: "America/Chicago".into(),
        cohort_country_code: "US".into(),
        cohort_locale: "en_US.UTF-8".into(),
        rev_seq: 1,
        lease_epoch: 1,
        iat: now_unix() - 5,
        exp: now_unix() + 300,
    };
    let lease_tok = sign_lease(&central_sk, "k1", &lease_claims).unwrap();

    // Test A: 4 simultaneous HTTP requests under cap=1 (1 active + 2 queued + 1 immediate 429 overflow).
    // Peak upstream concurrent dispatches MUST NEVER exceed 1!
    let client = reqwest::Client::new();
    let mut futs = Vec::new();
    for _ in 0..4 {
        let c = client.clone();
        let tok = lease_tok.clone();
        let u = format!("http://{edge_addr}/slow");
        let up = format!("http://{up_addr}/slow");
        futs.push(tokio::spawn(async move {
            let r = c
                .post(&u)
                .header("X-Berth-Lease", &tok)
                .header("X-Berth-Upstream-URL", &up)
                .body(r#"{"input":"hi"}"#)
                .send()
                .await
                .unwrap();
            let status = r.status().as_u16();
            let local_lim = r
                .headers()
                .get("x-berth-local-limit")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let body_s = String::from_utf8_lossy(&r.bytes().await.unwrap_or_default()).into_owned();
            (status, local_lim, body_s)
        }));
    }
    let mut ok_count = 0usize;
    let mut limited_count = 0usize;
    for f in futs {
        let (sc, lim, body_s) = f.await.unwrap();
        if sc == 200 {
            ok_count += 1;
        } else if sc == 429 && lim.as_deref() == Some("account_concurrency") {
            limited_count += 1;
        } else {
            panic!("unexpected status={sc} local_limit={lim:?} body={body_s}");
        }
    }
    assert_eq!(upstream_peak.load(Ordering::SeqCst), 1, "upstream concurrency MUST NEVER exceed 1!");
    assert_eq!(ok_count, 3, "1 active + 2 FIFO queued requests should succeed cleanly");
    assert_eq!(limited_count, 1, "4th overflow request must return local 429 account_concurrency_limited");

    // Wait briefly for async permit release to settle.
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(active_permits.lock().unwrap().len(), 0);

    // Test B: Idle WebSocket consumes ZERO account permits (HTTP succeeds while WS stays open) AND preserves Sec-WebSocket-Protocol!
    let mut ws_tcp = tokio::net::TcpStream::connect(edge_addr).await.unwrap();
    let ws_key = "dGhlIHNhbXBsZSBub25jZQ==";
    let ws_req = format!(
        "GET /v1/responses HTTP/1.1\r\nHost: {edge_addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: realtime-v1\r\nX-Berth-Lease: {lease_tok}\r\nX-Berth-Upstream-URL: ws://{up_addr}/ws\r\n\r\n"
    );
    ws_tcp.write_all(ws_req.as_bytes()).await.unwrap();
    let mut ws_br = BufReader::new(ws_tcp);
    let mut status_line = String::new();
    ws_br.read_line(&mut status_line).await.unwrap();
    assert!(status_line.contains("101"), "expected 101, got {status_line}");
    let mut negotiated_proto = String::new();
    loop {
        let mut l = String::new();
        ws_br.read_line(&mut l).await.unwrap();
        if l == "\r\n" || l == "\n" {
            break;
        }
        if let Some((k, v)) = l.split_once(':')
            && k.trim().eq_ignore_ascii_case("sec-websocket-protocol")
        {
            negotiated_proto = v.trim().to_string();
        }
    }
    assert_eq!(negotiated_proto, "realtime-v1", "Sec-WebSocket-Protocol must be returned on 101");
    assert_eq!(active_permits.lock().unwrap().len(), 0, "idle WS must hold 0 account permits");

    // HTTP turn runs cleanly while WS is idle!
    let r_idle = client
        .post(format!("http://{edge_addr}/v1/responses"))
        .header("X-Berth-Lease", &lease_tok)
        .header("X-Berth-Upstream-URL", format!("http://{up_addr}/fast"))
        .body(r#"{"input":"while-ws-idle"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r_idle.status(), 200);
    let _ = r_idle.bytes().await;

    // Now send WS `response.create` turn + competing HTTP turn simultaneously -> peak MUST stay 1!
    write_rfc6455_frame(
        ws_br.get_mut(),
        0x80 | 1,
        br#"{"type":"response.create","input":"ws-turn-1"}"#,
        true,
    )
    .await
    .unwrap();
    let http_compete = tokio::spawn({
        let c = client.clone();
        let tok = lease_tok.clone();
        async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            let r = c
                .post(format!("http://{edge_addr}/v1/responses"))
                .header("X-Berth-Lease", &tok)
                .header("X-Berth-Upstream-URL", format!("http://{up_addr}/fast"))
                .body(r#"{"input":"compete-with-ws"}"#)
                .send()
                .await
                .unwrap();
            r.status().as_u16()
        }
    });
    let (op, payload) = read_rfc6455_frame(&mut ws_br, 1024 * 1024).await.unwrap();
    assert_eq!(op & 0x0F, 1);
    assert!(std::str::from_utf8(&payload).unwrap().contains("response.completed"));
    assert_eq!(http_compete.await.unwrap(), 200);
    assert_eq!(upstream_peak.load(Ordering::SeqCst), 1, "WS turn + HTTP turn MUST serialize under cap=1!");
    drop(ws_br);

    // Test C: Central coordinator outage MUST fail closed (503) BEFORE touching upstream!
    tokio::time::sleep(Duration::from_millis(80)).await;
    let hits_before_outage = upstream_hits.load(Ordering::SeqCst);
    central_outage.store(true, Ordering::SeqCst);
    let r_outage = client
        .post(format!("http://{edge_addr}/v1/responses"))
        .header("X-Berth-Lease", &lease_tok)
        .header("X-Berth-Upstream-URL", format!("http://{up_addr}/fast"))
        .body(r#"{"input":"outage"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r_outage.status(), 503);
    assert_eq!(
        upstream_hits.load(Ordering::SeqCst),
        hits_before_outage,
        "coordinator outage MUST fail closed before dialing upstream!"
    );

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn e2e_browser_probe_ping_cors_and_multihop_reverse_tunnel_gstatic_204() {
    use berth_edge::proto::{
        HEADER_PROBE_TOKEN, PROBE_TARGET_GSTATIC_204, ProbeTokenClaims, TUNNEL_PROBE_204_PATH,
        TUNNEL_PROBE_PING_PATH, sign_probe_token,
    };

    let central_sk = SigningKey::from_bytes(&[71u8; 32]);
    let central_vk = central_sk.verifying_key();
    let ingress_sk = SigningKey::from_bytes(&[73u8; 32]);
    let ingress_vk = ingress_sk.verifying_key();
    let landing_sk = SigningKey::from_bytes(&[72u8; 32]);
    let landing_vk = landing_sk.verifying_key();

    // 1. Mock gstatic /generate_204 responder on loopback (returns HTTP 204 after 15ms).
    let gstatic_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gstatic_addr = gstatic_ln.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = gstatic_ln.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|_req: Request<Incoming>| async move {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    Ok::<_, hyper::Error>(
                        Response::builder()
                            .status(StatusCode::NO_CONTENT)
                            .body(Full::new(Bytes::new()))
                            .unwrap(),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // 2. Start ReverseTunnelHub on Ingress (node 5).
    let rev_hub = ReverseTunnelHub::new(
        5,
        ingress_sk,
        HashMap::from([(10, landing_vk)]),
    );
    let hub_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hub_addr = hub_ln.local_addr().unwrap();
    drop(hub_ln);
    {
        let h = Arc::clone(&rev_hub);
        let rx = shutdown_rx.clone();
        let addr_s = hub_addr.to_string();
        tokio::spawn(async move {
            let _ = h.listen_and_serve(&addr_s, rx).await;
        });
    }

    // 3. Start Ingress EdgeServer (node 5).
    let mut ingress_cfg = Config {
        node_id: 5,
        node_name: "hyonix-hk".into(),
        roles: vec![ROLE_INGRESS_RELAY.into(), ROLE_TRANSIT.into()],
        ..Config::default()
    };
    ingress_cfg.apply_defaults();
    let ingress_gate = AdmissionGate::new(Some(central_vk), None, None, 0, 0);
    let ingress_ssrf = Arc::new(CompatSsrfGuard::new(&[], &[]));
    let ingress_srv = EdgeServer::new(
        ingress_cfg,
        None,
        ingress_gate,
        None,
        Some(Arc::clone(&rev_hub)),
        LandingCageExecutor::new(Arc::clone(&ingress_ssrf)),
        ingress_ssrf,
    );
    let ingress_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ingress_addr = ingress_ln.local_addr().unwrap();
    drop(ingress_ln);
    {
        let s = Arc::clone(&ingress_srv);
        let rx = shutdown_rx.clone();
        let addr_s = ingress_addr.to_string();
        tokio::spawn(async move {
            let _ = s.listen_and_serve(&addr_s, rx).await;
        });
    }

    // 4. Start Landing EdgeServer (node 10) connected via ReverseTunnelClient to node 5.
    let mut landing_cfg = Config {
        node_id: 10,
        node_name: "houston(zongze)".into(),
        roles: vec![ROLE_LANDING.into()],
        test_allow_loopback_hosts: vec!["127.0.0.1".into()],
        test_probe_204_url: format!("http://{gstatic_addr}/generate_204"),
        ..Config::default()
    };
    landing_cfg.apply_defaults();
    let landing_gate = AdmissionGate::new(Some(central_vk), None, None, 0, 0);
    let landing_ssrf = Arc::new(CompatSsrfGuard::new(&[], &["127.0.0.1".into()]));
    let landing_srv = EdgeServer::new(
        landing_cfg,
        None,
        landing_gate,
        None,
        None,
        LandingCageExecutor::new(Arc::clone(&landing_ssrf)),
        landing_ssrf,
    );
    let rev_client = ReverseTunnelClient::new(
        10,
        landing_sk,
        hub_addr.to_string(),
        HashMap::from([(5, ingress_vk)]),
    );
    {
        let svc = landing_srv.service();
        let rx = shutdown_rx.clone();
        tokio::spawn(async move { rev_client.run(svc, rx).await });
    }

    // Wait for reverse tunnel registration.
    for _ in 0..50 {
        if rev_hub.connected_node_ids().contains(&10) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        rev_hub.connected_node_ids().contains(&10),
        "landing node 10 reverse tunnel must connect"
    );

    let client = reqwest::Client::new();

    // A. /edge/v1/probe/ping returns 204 with exact allowed CORS Origin and strips untrusted Origin.
    let ping_ok = client
        .get(format!("http://{ingress_addr}{TUNNEL_PROBE_PING_PATH}"))
        .header("Origin", "https://berth.itachi.fans")
        .send()
        .await
        .unwrap();
    assert_eq!(ping_ok.status(), 204);
    assert_eq!(
        ping_ok.headers().get("access-control-allow-origin").unwrap(),
        "https://berth.itachi.fans"
    );
    let ping_evil = client
        .get(format!("http://{ingress_addr}{TUNNEL_PROBE_PING_PATH}"))
        .header("Origin", "https://evil.example")
        .send()
        .await
        .unwrap();
    assert_eq!(ping_evil.status(), 204);
    assert!(ping_evil.headers().get("access-control-allow-origin").is_none());

    // B. Missing probe token returns 401 with CORS headers.
    let unauth = client
        .get(format!("http://{ingress_addr}{TUNNEL_PROBE_204_PATH}"))
        .header("Origin", "https://berth.itachi.fans")
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), 401);
    assert_eq!(
        unauth.headers().get("access-control-allow-origin").unwrap(),
        "https://berth.itachi.fans"
    );

    // C. Valid Central-signed probe token traverses Ingress(5) -> ReverseTunnel -> Landing(10) -> gstatic 204!
    let now = now_unix();
    let claims = ProbeTokenClaims {
        jti: "e2e-probe-jti-1".into(),
        user_id: 1,
        proxy_id: 53,
        ingress_node_id: 5,
        landing_node_id: 10,
        service_tag: "berth.h2c".into(),
        traffic_class: "interactive".into(),
        route_chain: vec![
            RouteHop {
                node_id: 5,
                node_name: "hyonix-hk".into(),
                role: ROLE_INGRESS_RELAY.into(),
                addr: ingress_addr.to_string(),
                link_class: "direct".into(),
            },
            RouteHop {
                node_id: 10,
                node_name: "houston(zongze)".into(),
                role: ROLE_LANDING.into(),
                addr: String::new(),
                link_class: "reverse_tunnel".into(),
            },
        ],
        probe_target: PROBE_TARGET_GSTATIC_204.into(),
        iat: now,
        exp: now + 60,
    };
    let token = sign_probe_token(&central_sk, "k1", &claims).unwrap();

    let res = client
        .get(format!("http://{ingress_addr}{TUNNEL_PROBE_204_PATH}"))
        .header("Origin", "https://berth.itachi.fans")
        .header(HEADER_PROBE_TOKEN, &token)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(
        res.headers().get("access-control-allow-origin").unwrap(),
        "https://berth.itachi.fans"
    );
    let body: serde_json::Value = res.json().await.unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(body["upstream_status"], 204);
    assert_eq!(body["ingress_node_id"], 5);
    assert_eq!(body["landing_node_id"], 10);
    assert!(body["upstream_ms"].as_i64().unwrap() >= 10);
    assert_eq!(
        body["route_hops"],
        serde_json::json!(["hyonix-hk", "houston(zongze)"])
    );

    // D. Replay beyond max JTI uses (6) MUST return 429!
    for _ in 0..5 {
        let r = client
            .get(format!("http://{ingress_addr}{TUNNEL_PROBE_204_PATH}"))
            .header(HEADER_PROBE_TOKEN, &token)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
    }
    let throttled = client
        .get(format!("http://{ingress_addr}{TUNNEL_PROBE_204_PATH}"))
        .header(HEADER_PROBE_TOKEN, &token)
        .send()
        .await
        .unwrap();
    assert_eq!(throttled.status(), 429);

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn e2e_oauth_error_phase_retry_after_ordered_headers_and_zero_double_post() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let landing_sk = SigningKey::from_bytes(&[81u8; 32]);

    // 1. Raw HTTP/1.1 mock provider #1: returns 429 + Retry-After: 45 and captures exact wire bytes!
    let ok_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ok_addr = ok_ln.local_addr().unwrap();
    let captured_wire: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let captured_wire_c = Arc::clone(&captured_wire);
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = ok_ln.accept().await {
            let mut buf = vec![0u8; 8192];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            *captured_wire_c.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).into_owned();
            let body = r#"{"error":"rate_limited"}"#;
            let resp = format!(
                "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nRetry-After: 45\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    // 2. Raw HTTP/1.1 mock provider #2: accepts POST, increments hit counter, immediately drops socket!
    let drop_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let drop_addr = drop_ln.local_addr().unwrap();
    let drop_hits = Arc::new(AtomicUsize::new(0));
    let drop_hits_c = Arc::clone(&drop_hits);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = drop_ln.accept().await {
            let mut buf = vec![0u8; 4096];
            let _ = sock.read(&mut buf).await;
            drop_hits_c.fetch_add(1, Ordering::SeqCst);
            drop(sock);
        }
    });

    // 3. Closed loopback port for PreSend dial failure.
    let closed_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = closed_ln.local_addr().unwrap();
    drop(closed_ln);

    // 4. Mock Central serving 4 OAuth tasks and recording every completion JSON payload.
    let completions: Arc<Mutex<HashMap<String, serde_json::Value>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let completions_c = Arc::clone(&completions);
    let dispatched = Arc::new(AtomicBool::new(false));
    let dispatched_c = Arc::clone(&dispatched);

    let central_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let central_addr = central_ln.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = central_ln.accept().await {
            let completions_c = Arc::clone(&completions_c);
            let dispatched_c = Arc::clone(&dispatched_c);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let completions_c = Arc::clone(&completions_c);
                    let dispatched_c = Arc::clone(&dispatched_c);
                    async move {
                        let path = req.uri().path().to_string();
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        if path == "/api/v1/internal/edge/oauth-tasks" {
                            let tasks = if !dispatched_c.swap(true, Ordering::SeqCst) {
                                serde_json::json!([
                                    {
                                        "task_id": "t-429-ordered",
                                        "claim_id": "c-1",
                                        "node_id": 25,
                                        "account_id": 26,
                                        "cage_epoch": 1,
                                        "accept_language": "en-US,en;q=0.9",
                                        "kind": "oauth_exchange",
                                        "target_url": format!("http://{ok_addr}/v1/oauth/token"),
                                        "method": "POST",
                                        "tls_profile": "claude_oauth_h1_no_alpn",
                                        "header_order": [
                                            "Host",
                                            "Accept",
                                            "Content-Type",
                                            "User-Agent",
                                            "Accept-Language",
                                            "Content-Length",
                                            "Accept-Encoding",
                                            "Connection"
                                        ],
                                        "headers": {
                                            "User-Agent": "axios/1.15.2",
                                            "Content-Type": "application/json",
                                            "Accept": "application/json",
                                            "Accept-Encoding": "gzip, deflate",
                                            "Connection": "close"
                                        },
                                        "body_base64": "eyJjb2RlIjoiYWJjIn0="
                                    },
                                    {
                                        "task_id": "t-ssrf-presend",
                                        "claim_id": "c-2",
                                        "node_id": 25,
                                        "kind": "oauth_exchange",
                                        "target_url": "https://169.254.169.254/latest/meta-data",
                                        "method": "GET"
                                    },
                                    {
                                        "task_id": "t-drop-postsend",
                                        "claim_id": "c-3",
                                        "node_id": 25,
                                        "kind": "oauth_exchange",
                                        "target_url": format!("http://{drop_addr}/v1/oauth/token"),
                                        "method": "POST",
                                        "body_base64": "eyJvbmVfdGltZSI6dHJ1ZX0="
                                    },
                                    {
                                        "task_id": "t-refused-presend",
                                        "claim_id": "c-4",
                                        "node_id": 25,
                                        "kind": "oauth_exchange",
                                        "target_url": format!("http://{closed_addr}/v1/oauth/token"),
                                        "method": "POST",
                                        "body_base64": "e30="
                                    }
                                ])
                            } else {
                                tokio::time::sleep(Duration::from_millis(150)).await;
                                serde_json::json!([])
                            };
                            let raw = serde_json::json!({"data": {"tasks": tasks}}).to_string();
                            return Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(200)
                                    .header("Content-Type", "application/json")
                                    .body(Full::new(Bytes::from(raw)))
                                    .unwrap(),
                            );
                        }
                        if let Some(rest) = path.strip_prefix("/api/v1/internal/edge/oauth-tasks/")
                            && let Some(tid) = rest.strip_suffix("/complete")
                        {
                            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
                            completions_c.lock().unwrap().insert(tid.to_string(), v);
                            return Ok(Response::builder()
                                .status(200)
                                .header("Content-Type", "application/json")
                                .body(Full::new(Bytes::from(r#"{"data":{"status":"ok"}}"#)))
                                .unwrap());
                        }
                        Ok(Response::builder()
                            .status(404)
                            .body(Full::new(Bytes::new()))
                            .unwrap())
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut cfg = Config {
        node_id: 25,
        node_name: "land-oauth-hardened".into(),
        roles: vec![ROLE_LANDING.into()],
        central_url: format!("http://{central_addr}"),
        test_allow_loopback_hosts: vec![
            ok_addr.to_string(),
            drop_addr.to_string(),
            closed_addr.to_string(),
        ],
        ..Config::default()
    };
    cfg.apply_defaults();
    let central_client = Arc::new(CentralClient::new(&cfg.central_url, 25, landing_sk).unwrap());
    let ssrf = Arc::new(CompatSsrfGuard::new(&[], &cfg.test_allow_loopback_hosts));
    let gate = AdmissionGate::new(None, None, None, 0, 0);
    let srv = EdgeServer::new(
        cfg,
        Some(central_client),
        gate,
        None,
        None,
        LandingCageExecutor::new(Arc::clone(&ssrf)),
        ssrf,
    );
    {
        let s = Arc::clone(&srv);
        let rx = shutdown_rx.clone();
        tokio::spawn(async move { s.run_oauth_task_loop(rx).await });
    }

    for _ in 0..80 {
        if completions.lock().unwrap().len() == 4 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let map = completions.lock().unwrap().clone();
    assert_eq!(map.len(), 4, "all 4 OAuth tasks must report completion");

    // Verify Task 1: 429 + Retry-After preserved, error_phase omitted, ordered H1 wire bytes,
    // and Claude OAuth suppresses synthetic Accept-Language (aligning with Claude Code 2.1.355).
    let c1 = &map["t-429-ordered"];
    assert_eq!(c1["status_code"], 429);
    assert!(c1.get("error_phase").is_none(), "success/HTTP-reply must omit error_phase");
    assert_eq!(c1["resp_headers"]["retry-after"], serde_json::json!(["45"]));
    let wire = captured_wire.lock().unwrap().clone();
    let head = wire.split("\r\n\r\n").next().unwrap();
    let hdr_names: Vec<&str> = head
        .lines()
        .skip(1)
        .map(|l| l.split(':').next().unwrap())
        .collect();
    assert_eq!(
        hdr_names,
        vec![
            "Host",
            "Accept",
            "Content-Type",
            "User-Agent",
            "Content-Length",
            "Accept-Encoding",
            "Connection",
        ]
    );
    assert!(!head.to_ascii_lowercase().contains("accept-language:"));
    assert!(head.contains("Accept-Encoding: gzip, deflate"));

    // Verify Task 2: SSRF block -> pre_send
    assert_eq!(map["t-ssrf-presend"]["error_phase"], "pre_send");

    // Verify Task 3: Post-submission drop -> post_send + exactly 1 hit (zero double-POST)
    assert_eq!(map["t-drop-postsend"]["error_phase"], "post_send");
    assert_eq!(drop_hits.load(Ordering::SeqCst), 1);

    // Verify Task 4: Dial refused -> pre_send
    assert_eq!(map["t-refused-presend"]["error_phase"], "pre_send");

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn e2e_siwc_landing_http_zstd_request_and_response_usage() {
    let tmp = TempDir::new().unwrap();
    let central_sk = SigningKey::from_bytes(&[91u8; 32]);
    let central_vk = central_sk.verifying_key();
    let landing_sk = SigningKey::from_bytes(&[92u8; 32]);

    // 1. Mock OpenAI SIWC upstream verifying clean `/v1/responses`, no Codex headers, decoded JSON with
    //    store:false + stream:true, and returning a zstd-compressed SSE response with token usage!
    type CapturedSiwcReq = (String, HashMap<String, String>, serde_json::Value);
    let seen_req: Arc<Mutex<Option<CapturedSiwcReq>>> = Arc::new(Mutex::new(None));
    let seen_req_c = Arc::clone(&seen_req);
    let up_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_ln.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = up_ln.accept().await {
            let seen_req_c = Arc::clone(&seen_req_c);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let seen_req_c = Arc::clone(&seen_req_c);
                    async move {
                        let path = req.uri().path().to_string();
                        let mut hdrs = HashMap::new();
                        for (k, v) in req.headers() {
                            if let Ok(vs) = v.to_str() {
                                hdrs.insert(k.as_str().to_ascii_lowercase(), vs.to_string());
                            }
                        }
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        let json_val: serde_json::Value = serde_json::from_slice(&body).unwrap();
                        *seen_req_c.lock().unwrap() = Some((path, hdrs, json_val));

                        let sse = b"data: {\"type\":\"response.completed\",\"response\":{\"model\":\"gpt-5.4\",\"usage\":{\"input_tokens\":500,\"input_tokens_details\":{\"cached_tokens\":120},\"output_tokens\":45}}}\n\n";
                        let zst = zstd::stream::encode_all(std::io::Cursor::new(sse), 3).unwrap();
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(200)
                                .header("Content-Type", "text/event-stream")
                                .header("Content-Encoding", "zstd")
                                .body(Full::new(Bytes::from(zst)))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    // 2. Mock Central returning an OpenAI OAuth credential with `auth_mode: "siwc"`.
    let central_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let central_addr = central_ln.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = central_ln.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| async move {
                    let path = req.uri().path().to_string();
                    let _ = req.into_body().collect().await;
                    if path == "/api/v1/internal/edge/account-credential" {
                        let raw = serde_json::json!({
                            "data": {
                                "account_id": 88,
                                "platform": "openai",
                                "account_type": "oauth",
                                "auth_mode": "siwc",
                                "headers": {"Authorization": "Bearer siwc-e2e-tok"},
                                "base_url": format!("http://{up_addr}"),
                                "expires_at_unix": now_unix() + 300,
                                "account_concurrency": 2,
                                "policy_version": 1,
                                "cage_identity": {
                                    "accept_language": "en-US,en;q=0.9"
                                }
                            }
                        })
                        .to_string();
                        return Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(200)
                                .header("Content-Type", "application/json")
                                .body(Full::new(Bytes::from(raw)))
                                .unwrap(),
                        );
                    }
                    if path == "/api/v1/internal/edge/account-permit/acquire" {
                        return Ok(Response::builder()
                            .status(200)
                            .header("Content-Type", "application/json")
                            .body(Full::new(Bytes::from(
                                r#"{"data":{"acquired":true,"account_id":88,"max_concurrency":2,"current_concurrency":1,"ttl_seconds":60,"policy_version":1}}"#,
                            )))
                            .unwrap());
                    }
                    if path == "/api/v1/internal/edge/account-permit/release" {
                        return Ok(Response::builder()
                            .status(200)
                            .header("Content-Type", "application/json")
                            .body(Full::new(Bytes::from(r#"{"data":{"released":true}}"#)))
                            .unwrap());
                    }
                    Ok(Response::builder()
                        .status(404)
                        .body(Full::new(Bytes::new()))
                        .unwrap())
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    // 3. Start Single-Hop Direct Landing Edge node (id=30).
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut snap = RevocationSnapshot {
        seq: 1,
        issued_at: now_unix() - 5,
        valid_until: now_unix() + 120,
        revoked_lease_ids: vec![],
        revoked_grant_ids: vec![],
        revoked_api_key_ids: vec![],
        cage_min_epochs: BTreeMap::new(),
        kid: String::new(),
        sig: String::new(),
    };
    sign_revocation_snapshot(&central_sk, "k1", &mut snap).unwrap();

    let grant_wal = Arc::new(GrantWal::open(tmp.path().join("grant_siwc.jsonl")).unwrap());
    grant_wal.add_slice("s-siwc", 70, 1024 * 1024, now_unix() + 3600).unwrap();
    let outbox_wal = Arc::new(OutboxWal::open(tmp.path().join("outbox_siwc.jsonl")).unwrap());
    let gate = AdmissionGate::new(Some(central_vk), Some(grant_wal), None, 0, 0);
    gate.update_snapshot(snap).unwrap();

    let mut cfg = Config {
        node_id: 30,
        node_name: "land-siwc".into(),
        roles: vec![ROLE_INGRESS_RELAY.into(), ROLE_LANDING.into()],
        central_url: format!("http://{central_addr}"),
        test_allow_loopback_hosts: vec![up_addr.to_string()],
        ..Config::default()
    };
    cfg.apply_defaults();
    let central_client = Arc::new(CentralClient::new(&cfg.central_url, 30, landing_sk).unwrap());
    let ssrf = Arc::new(CompatSsrfGuard::new(&[], &[up_addr.to_string()]));
    let srv = EdgeServer::new(
        cfg,
        Some(central_client),
        gate,
        Some(Arc::clone(&outbox_wal)),
        None,
        LandingCageExecutor::new(Arc::clone(&ssrf)),
        ssrf,
    );
    let edge_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = edge_ln.local_addr().unwrap();
    drop(edge_ln);
    {
        let s = Arc::clone(&srv);
        let rx = shutdown_rx.clone();
        let addr_s = edge_addr.to_string();
        tokio::spawn(async move { let _ = s.listen_and_serve(&addr_s, rx).await; });
    }
    tokio::time::sleep(Duration::from_millis(40)).await;

    let lease_claims = SessionLeaseClaims {
        lease_id: "lease-siwc-1".into(),
        jti: "jti-siwc-1".into(),
        user_id: 1,
        api_key_id: 28,
        work_session_id: 1,
        platform: "openai".into(),
        account_id: 88,
        cage_id: 1,
        cage_epoch: 1,
        grant_id: 70,
        ingress_node_id: 30,
        landing_node_id: 30,
        service_tag: String::new(),
        route_chain: vec![RouteHop {
            node_id: 30,
            node_name: "land-siwc".into(),
            role: "landing".into(),
            addr: edge_addr.to_string(),
            link_class: "direct".into(),
        }],
        cohort_timezone: "America/Chicago".into(),
        cohort_country_code: "US".into(),
        cohort_locale: "en_US.UTF-8".into(),
        rev_seq: 1,
        lease_epoch: 1,
        iat: now_unix() - 5,
        exp: now_unix() + 300,
    };
    let lease_tok = sign_lease(&central_sk, "k1", &lease_claims).unwrap();

    let zstd_req = zstd::stream::encode_all(
        std::io::Cursor::new(br#"{"model":"gpt-5.4","store":true,"input":"hello e2e siwc"}"#),
        3,
    )
    .unwrap();
    let resp = reqwest::Client::new()
        .post(format!("http://{edge_addr}/v1/responses"))
        .header("X-Berth-Lease", &lease_tok)
        .header("X-Berth-Upstream-URL", format!("http://{up_addr}/v1/responses"))
        .header("Content-Type", "application/json")
        .header("Content-Encoding", "zstd")
        .header("originator", "codex_cli_rs")
        .header("chatgpt-account-id", "spoof-acct")
        .header("x-openai-fedramp", "true")
        .header("version", "0.177.3")
        .body(zstd_req)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let _ = resp.bytes().await.unwrap();

    tokio::time::sleep(Duration::from_millis(80)).await;
    let (up_path, up_hdrs, up_json) = seen_req.lock().unwrap().clone().expect("upstream hit");
    assert_eq!(up_path, "/v1/responses");
    assert_eq!(up_hdrs.get("authorization").map(String::as_str), Some("Bearer siwc-e2e-tok"));
    assert!(!up_hdrs.contains_key("originator"));
    assert!(!up_hdrs.contains_key("chatgpt-account-id"));
    assert!(!up_hdrs.contains_key("x-openai-fedramp"));
    assert!(!up_hdrs.contains_key("version"));
    assert!(!up_hdrs.contains_key("content-encoding"));
    assert_eq!(up_json["store"], false);
    assert_eq!(up_json["stream"], true);
    assert!(up_json.get("instructions").is_none());

    // OutboxWAL recorded exact zstd SSE usage!
    let batch = outbox_wal.pending();
    assert_eq!(batch.len(), 1);
    assert_eq!(batch[0].model, "gpt-5.4");
    assert_eq!(batch[0].input_tokens, 380);
    assert_eq!(batch[0].cache_read_tokens, 120);
    assert_eq!(batch[0].output_tokens, 45);

    let _ = shutdown_tx.send(true);
}
