#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use clap::Parser;
use futures_util::FutureExt;
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tracing::{info, warn};

use berth_edge::VERSION;
use berth_edge::admission::{AdmissionGate, SliceRefiller, SnapshotRefresher};
use berth_edge::cage::LandingCageExecutor;
use berth_edge::central::{CentralClient, GrantSliceError, HeartbeatReport};
use berth_edge::config::{
    Config, ROLE_MGMT_ENTRY, load_node_private_key, normalize_listen_addr,
    parse_ed25519_public_key,
};
use berth_edge::fabric::FabricBridge;
use berth_edge::mgmt_entry::MgmtEntryProxy;
use berth_edge::prober::PeerProber;
use berth_edge::reverse_tunnel::{
    ReverseTunnelClient, ReverseTunnelHub, derive_allowed_hub_node_ids, derive_fabric_hub_node_ids,
};
use berth_edge::server::{EdgeServer, apply_heartbeat_config_snapshot};
use berth_edge::ssrf::CompatSsrfGuard;
use berth_edge::wal::{GrantWal, OutboxWal, WalError};

#[derive(Parser, Debug)]
#[command(name = "berth-edge", disable_version_flag = true)]
struct Cli {
    #[arg(long)]
    config: Option<PathBuf>,
    #[arg(long = "node-id", default_value_t = 0)]
    node_id: i64,
    #[arg(long = "node-name", default_value = "")]
    node_name: String,
    #[arg(long, default_value = "")]
    roles: String,
    #[arg(long, default_value = "")]
    listen: String,
    #[arg(long = "central-url", default_value = "")]
    central_url: String,
    #[arg(long = "central-pubkey", default_value = "")]
    central_pubkey: String,
    #[arg(long = "mgmt-entry-listen", default_value = "")]
    mgmt_entry_listen: String,
    #[arg(long = "mgmt-central-target", default_value = "")]
    mgmt_central_target: String,
    #[arg(long = "reverse-tunnel-hub", default_value = "")]
    reverse_tunnel_hub: String,
    #[arg(long = "reverse-tunnel-dial", default_value = "")]
    reverse_tunnel_dial: String,
    #[arg(long = "wal-dir", default_value = "")]
    wal_dir: String,
    #[arg(long)]
    version: bool,
}

fn compute_self_sha256() -> String {
    let Ok(exe) = std::env::current_exe() else {
        return String::new();
    };
    let resolved = std::fs::canonicalize(&exe).unwrap_or(exe);
    let Ok(raw) = std::fs::read(&resolved) else {
        return String::new();
    };
    hex::encode(Sha256::digest(&raw))
}

fn runtime_arch_pair() -> String {
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    };
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    format!("{os}/{arch}")
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    if cli.version {
        let commit = option_env!("BERTH_EDGE_COMMIT").unwrap_or("rust");
        println!("berth-edge {VERSION} (commit: {commit})");
        return Ok(());
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let mut cfg = match cli.config {
        Some(path) => Config::load(&path)?,
        None => Config::default(),
    };
    if cli.node_id > 0 {
        cfg.node_id = cli.node_id;
    }
    if !cli.node_name.is_empty() {
        cfg.node_name = cli.node_name;
    }
    if !cli.roles.is_empty() {
        cfg.roles = cli
            .roles
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    if !cli.listen.is_empty() {
        cfg.listen_addr = cli.listen;
    }
    if !cli.central_url.is_empty() {
        cfg.central_url = cli.central_url;
    }
    if !cli.central_pubkey.is_empty() {
        cfg.central_pubkey = cli.central_pubkey;
    }
    if !cli.mgmt_entry_listen.is_empty() {
        cfg.mgmt_entry_listen_addr = cli.mgmt_entry_listen;
    }
    if !cli.mgmt_central_target.is_empty() {
        cfg.mgmt_central_target = cli.mgmt_central_target;
    }
    if !cli.reverse_tunnel_hub.is_empty() {
        cfg.reverse_tunnel_hub_addr = cli.reverse_tunnel_hub;
    }
    if !cli.reverse_tunnel_dial.is_empty() {
        cfg.reverse_tunnel_dial_addr = cli.reverse_tunnel_dial;
    }
    if !cli.wal_dir.is_empty() {
        cfg.wal_dir = cli.wal_dir;
    }
    cfg.fabric.apply_env_overrides();
    cfg.apply_defaults();

    if cfg.node_id <= 0 {
        bail!("berth-edge: --node-id or config.node_id is required");
    }
    if cfg.roles.is_empty() {
        bail!("berth-edge: at least one role is required");
    }
    match cfg.fabric.enabled {
        None => {
            bail!(
                "berth-edge: explicit fabric.enabled (true/false) is required; refusing silent unmanaged fallback"
            );
        }
        Some(true) if !cfg.fabric.trunk_enabled => {
            bail!(
                "berth-edge: fabric.enabled=true requires fabric.trunk_enabled=true (legacy L4 ExistingRoute is retired)"
            );
        }
        _ => {}
    }

    let node_priv = load_node_private_key(&cfg).context("load node private key")?;
    let central_pub = if !cfg.central_pubkey.trim().is_empty() {
        Some(parse_ed25519_public_key(&cfg.central_pubkey).context("parse central_pubkey")?)
    } else {
        None
    };

    // Bind ALL mandatory local listeners synchronously BEFORE starting FabricBridge or
    // spawning the heartbeat task so an occupied port fails fast instead of running headless
    // while reporting "active" to Central.
    let mgmt_listener =
        if cfg.has_role(ROLE_MGMT_ENTRY) && !cfg.mgmt_central_target.trim().is_empty() {
            let bind_addr = normalize_listen_addr(&cfg.mgmt_entry_listen_addr);
            Some(
                TcpListener::bind(&bind_addr)
                    .await
                    .with_context(|| format!("bind mgmt_entry listener {bind_addr}"))?,
            )
        } else {
            None
        };
    let hub_listener = if !cfg.reverse_tunnel_hub_addr.trim().is_empty() {
        let bind_addr = normalize_listen_addr(&cfg.reverse_tunnel_hub_addr);
        Some(
            TcpListener::bind(&bind_addr)
                .await
                .with_context(|| format!("bind reverse_tunnel hub listener {bind_addr}"))?,
        )
    } else {
        None
    };
    let data_listener = if !cfg.listen_addr.trim().is_empty() {
        let bind_addr = normalize_listen_addr(&cfg.listen_addr);
        Some(
            TcpListener::bind(&bind_addr)
                .await
                .with_context(|| format!("bind data-plane listener {bind_addr}"))?,
        )
    } else {
        None
    };

    let wal_dir = if cfg.wal_dir.trim().is_empty() {
        std::env::temp_dir().join(format!("berth-edge-{}", cfg.node_id))
    } else {
        PathBuf::from(&cfg.wal_dir)
    };
    let grant_wal = Arc::new(
        GrantWal::open(wal_dir.join("grant_wal.jsonl")).context("open grant WAL")?,
    );
    let outbox_wal = Arc::new(
        OutboxWal::open(wal_dir.join("outbox_wal.jsonl")).context("open outbox WAL")?,
    );

    let fabric = FabricBridge::start_if_enabled(&cfg).await;

    let central = if !cfg.central_url.trim().is_empty() {
        Some(Arc::new(CentralClient::new_with_fabric(
            &cfg.central_url,
            cfg.node_id,
            node_priv.clone(),
            fabric.clone(),
        )?))
    } else {
        None
    };

    let mut initial_peer_keys = HashMap::new();
    for (&id, raw) in &cfg.peer_public_keys {
        if let Ok(pk) = parse_ed25519_public_key(raw) {
            initial_peer_keys.insert(id, pk);
        }
    }

    let rev_hub = if !cfg.reverse_tunnel_hub_addr.trim().is_empty() {
        let hub = ReverseTunnelHub::new(
            cfg.node_id,
            node_priv.clone(),
            initial_peer_keys.clone(),
        );
        let require_binding = cfg.fabric.trunk_require_channel_binding
            || fabric
                .as_deref()
                .is_some_and(|fb| fb.trunk_require_channel_binding());
        hub.set_require_trunk_binding(require_binding);
        Some(hub)
    } else {
        None
    };

    let fabric_hub_ids = derive_fabric_hub_node_ids(
        cfg.node_id,
        cfg.fabric.trunk_hub_peer_node_id.as_deref(),
        &cfg.fabric.trunk_peer_map,
    );

    let rev_client = if !cfg.reverse_tunnel_dial_addr.trim().is_empty() {
        let client = ReverseTunnelClient::new_with_fabric_peer(
            cfg.node_id,
            node_priv.clone(),
            cfg.reverse_tunnel_dial_addr.clone(),
            cfg.fabric.trunk_hub_peer_node_id.clone(),
            initial_peer_keys,
            fabric.clone(),
        );
        let initial_allowed_hubs = derive_allowed_hub_node_ids(
            cfg.node_id,
            &cfg.reverse_tunnel_dial_addr,
            &cfg.reverse_tunnel_hub_node_ids,
            &fabric_hub_ids,
            None,
            &[],
        );
        if !initial_allowed_hubs.is_empty() {
            client.update_allowed_hub_node_ids(initial_allowed_hubs);
        }
        Some(client)
    } else {
        None
    };

    let ssrf_guard = Arc::new(
        CompatSsrfGuard::new(&cfg.allowed_upstream_hosts, &cfg.test_allow_loopback_hosts)
            .with_optional_fabric(fabric.clone()),
    );
    let landing_exec = LandingCageExecutor::new(Arc::clone(&ssrf_guard));

    let refiller: Option<SliceRefiller> = central.as_ref().map(|c| {
        let cc = Arc::clone(c);
        Arc::new(move |grant_id: i64, want: i64, op_id: String| {
            let cc = Arc::clone(&cc);
            async move {
                cc.request_grant_slice(grant_id, want, &op_id)
                    .await
                    .map_err(|e| match e {
                        GrantSliceError::QuotaExhausted(_, _) => WalError::GrantSliceExhausted {
                            grant_id,
                            need: want,
                            rem: 0,
                        },
                        GrantSliceError::Expired(_, _) => WalError::GrantExpired,
                        GrantSliceError::Forbidden(_, _) => WalError::GrantRevoked,
                        GrantSliceError::Unavailable(msg) => WalError::GrantAuthorityUnavailable(msg),
                    })
            }
            .boxed()
        }) as SliceRefiller
    });

    let gate = AdmissionGate::new(
        central_pub,
        Some(Arc::clone(&grant_wal)),
        refiller,
        cfg.grant_slice_bytes,
        cfg.grant_low_watermark,
    );
    if let Some(c) = &central {
        let cc = Arc::clone(c);
        let refresher: SnapshotRefresher = Arc::new(move || {
            let cc = Arc::clone(&cc);
            async move {
                let report = HeartbeatReport {
                    status: String::new(),
                    agent_version: String::new(),
                    agent_arch: String::new(),
                    agent_sha256: String::new(),
                    measured_links: None,
                    live_reverse_tunnels: None,
                    meta: None,
                };
                let res = cc.heartbeat_full(&report).await?;
                let limits = res.grant_limits.map(|raw_limits| {
                    raw_limits
                        .into_iter()
                        .map(|gl| {
                            (
                                gl.grant_id,
                                berth_edge::admission::GrantLimits {
                                    max_concurrency: gl.max_concurrency,
                                    max_rpm: gl.max_rpm,
                                },
                            )
                        })
                        .collect()
                });
                Ok((res.revocation_snapshot, limits))
            }
            .boxed()
        });
        gate.set_snapshot_refresher(refresher);
    }

    let srv = EdgeServer::new_with_fabric(
        cfg.clone(),
        central.clone(),
        Arc::clone(&gate),
        Some(Arc::clone(&outbox_wal)),
        rev_hub.clone(),
        landing_exec,
        ssrf_guard,
        fabric.clone(),
    );

    let prober = PeerProber::new_with_fabric(
        cfg.node_id,
        rev_hub.clone(),
        fabric.clone(),
        Duration::from_secs(20),
    );
    let self_sha256 = compute_self_sha256();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let mut tasks = Vec::new();

    // 1. Freshness watchdog (500ms fail-closed revocation enforcement).
    {
        let g = Arc::clone(&gate);
        let rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            g.run_freshness_watchdog(rx, Duration::from_millis(500)).await;
        }));
    }

    // 2. FR-125 PeerProber.
    if central.is_some() {
        let p = Arc::clone(&prober);
        let rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            p.run(rx).await;
        }));
    }

    // 3. Heartbeat + revocation snapshot + dynamic roles + BRT2 peer keys sync.
    if let Some(cc) = central.clone() {
        let srv_c = Arc::clone(&srv);
        let prober_c = Arc::clone(&prober);
        let hub_c = rev_hub.clone();
        let client_c = rev_client.clone();
        let node_id = cfg.node_id;
        let node_name = cfg.node_name.clone();
        let dial_addr_c = cfg.reverse_tunnel_dial_addr.clone();
        let explicit_hub_ids = cfg.reverse_tunnel_hub_node_ids.clone();
        let fabric_hub_ids_c = fabric_hub_ids.clone();
        let hb_interval = cfg.heartbeat_duration();
        let sha_c = self_sha256.clone();
        let mut rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            use rand::Rng as _;
            let commit = option_env!("BERTH_EDGE_COMMIT").unwrap_or("rust");
            let agent_version = format!("{VERSION}-{commit}");
            let arch = runtime_arch_pair();
            let hb_attempt_timeout = Duration::from_secs(8).min(hb_interval.max(Duration::from_secs(8)));
            let mut consecutive_failures: u32 = 0;
            loop {
                if *rx.borrow() {
                    return;
                }
                let (links, live_rev) = prober_c.snapshot();
                let report = HeartbeatReport {
                    status: "active".into(),
                    agent_version: agent_version.clone(),
                    agent_arch: arch.clone(),
                    agent_sha256: sha_c.clone(),
                    measured_links: Some(links),
                    live_reverse_tunnels: Some(live_rev),
                    meta: Some(HeartbeatReport::default_capabilities_meta()),
                };
                let next_delay = match tokio::select! {
                    _ = rx.changed() => {
                        if *rx.borrow() { return; }
                        continue;
                    }
                    res = cc.heartbeat_full_with_timeout(&report, hb_attempt_timeout) => res,
                } {
                    Ok(res) => {
                        let applied = apply_heartbeat_config_snapshot(
                            node_id,
                            &node_name,
                            &dial_addr_c,
                            &explicit_hub_ids,
                            &fabric_hub_ids_c,
                            &srv_c,
                            &prober_c,
                            hub_c.as_deref(),
                            client_c.as_deref(),
                            res,
                        );
                        if applied {
                            consecutive_failures = 0;
                            srv_c.gate().clear_snapshot_refresh_cooldown();
                            hb_interval
                        } else {
                            consecutive_failures = consecutive_failures.saturating_add(1);
                            let shift = consecutive_failures.saturating_sub(1).min(2);
                            let base_ms = 2_000u64.saturating_mul(1u64 << shift);
                            let jitter_ms = rand::thread_rng().gen_range(0..=500u64);
                            let retry_delay =
                                Duration::from_millis(base_ms + jitter_ms).min(hb_interval);
                            warn!(
                                "berth-edge[{node_name}] heartbeat snapshot rejected (attempt={consecutive_failures}, retrying in {}ms)",
                                retry_delay.as_millis()
                            );
                            retry_delay
                        }
                    }
                    Err(e) => {
                        consecutive_failures = consecutive_failures.saturating_add(1);
                        // Fast jittered retry on heartbeat failure (2s -> 4s -> 8s, capped at hb_interval)
                        // so transient blips recover well before Central's 45s freshness cutoff.
                        let shift = consecutive_failures.saturating_sub(1).min(2);
                        let base_ms = 2_000u64.saturating_mul(1u64 << shift);
                        let jitter_ms = rand::thread_rng().gen_range(0..=500u64);
                        let retry_delay = Duration::from_millis(base_ms + jitter_ms).min(hb_interval);
                        warn!(
                            "berth-edge[{node_name}] heartbeat failed (attempt={consecutive_failures}, retrying in {}ms): {e:#}",
                            retry_delay.as_millis()
                        );
                        retry_delay
                    }
                };
                tokio::select! {
                    _ = rx.changed() => {
                        if *rx.borrow() { return; }
                    }
                    _ = tokio::time::sleep(next_delay) => {}
                }
            }
        }));
    }

    // 4. Dedicated Landing OAuth task long-poll worker (instant sub-second wakeup!).
    if central.is_some() {
        let srv_c = Arc::clone(&srv);
        let rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            srv_c.run_oauth_task_loop(rx).await;
        }));
    }

    // 5. Durable OutboxWAL flusher.
    if let Some(cc) = central.clone() {
        let ob = Arc::clone(&outbox_wal);
        let rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            ob.run_flusher(
                rx,
                Duration::from_millis(500),
                Duration::from_secs(30),
                move |batch| {
                    let cc = Arc::clone(&cc);
                    async move { cc.flush_usage_outbox(batch).await }
                },
            )
            .await;
        }));
    }

    let mut mandatory_listeners: JoinSet<(&'static str, Result<()>)> = JoinSet::new();

    // 6. BHE1 Management-Entry TCP proxy (pre-bound).
    if let Some(listener) = mgmt_listener {
        let proxy = MgmtEntryProxy::new_with_fabric(
            cfg.node_id,
            node_priv.clone(),
            cfg.mgmt_central_target.clone(),
            fabric.clone(),
        );
        let rx = shutdown_rx.clone();
        mandatory_listeners.spawn(async move {
            ("mgmt_entry", proxy.serve_listener(listener, rx).await)
        });
    }

    // 7. Reverse-Tunnel Hub (Transit role, pre-bound).
    if let Some(hub) = rev_hub {
        if let Some(ref fb) = fabric
            && fb.trunk_enabled()
        {
            let hub_trunk = Arc::clone(&hub);
            let fb_trunk = Arc::clone(fb);
            let service_tag = fb.trunk_brt2_service_tag().to_owned();
            let rx_trunk = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                hub_trunk
                    .run_trunk_accept_loop(fb_trunk, service_tag, rx_trunk)
                    .await;
            }));
        }
        if let Some(listener) = hub_listener {
            let rx = shutdown_rx.clone();
            mandatory_listeners.spawn(async move {
                ("reverse_tunnel_hub", hub.serve_listener(listener, rx).await)
            });
        }
    }

    // 8. Reverse-Tunnel Outbound Client (NAT Landing role, BRT2 mutually-authenticated AEAD).
    if let Some(client) = rev_client {
        let svc = srv.service();
        let rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            client.run(svc, rx).await;
        }));
    }

    // 9. Primary HTTP/1.1 + HTTP/2 (h2c) data-plane listener (pre-bound).
    if let Some(listener) = data_listener {
        let srv_c = Arc::clone(&srv);
        let rx = shutdown_rx.clone();
        mandatory_listeners.spawn(async move {
            ("data_plane", srv_c.serve_listener(listener, rx).await)
        });
    }

    info!(
        "berth-edge[{}] started (id={}, roles={:?}, version={VERSION})",
        cfg.node_name, cfg.node_id, cfg.roles
    );

    let mut fatal_exit: Option<String> = None;
    if mandatory_listeners.is_empty() {
        wait_for_shutdown_signal().await;
    } else {
        tokio::select! {
            _ = wait_for_shutdown_signal() => {}
            Some(join_res) = mandatory_listeners.join_next() => {
                let reason = match join_res {
                    Ok((name, Err(e))) => format!("mandatory listener `{name}` exited with error: {e:#}"),
                    Ok((name, Ok(()))) => format!("mandatory listener `{name}` exited unexpectedly"),
                    Err(e) => format!("mandatory listener task failed: {e}"),
                };
                warn!("berth-edge[{}] {reason}; initiating fail-fast shutdown", cfg.node_name);
                fatal_exit = Some(reason);
            }
        }
    }

    info!("berth-edge[{}] shutting down...", cfg.node_name);
    let _ = shutdown_tx.send(true);

    // Brief bounded drain wait for listeners and background tasks BEFORE final outbox flush
    // so receipts recorded during drain are included in the final flush.
    let drain_deadline = Instant::now() + Duration::from_secs(2);
    while !mandatory_listeners.is_empty() {
        let rem = drain_deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            mandatory_listeners.abort_all();
            break;
        }
        if tokio::time::timeout(rem, mandatory_listeners.join_next())
            .await
            .is_err()
        {
            mandatory_listeners.abort_all();
            break;
        }
    }
    for t in tasks {
        let rem = drain_deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            t.abort();
            continue;
        }
        let _ = tokio::time::timeout(rem, t).await;
    }

    if let Some(cc) = central {
        let _ = tokio::time::timeout(
            Duration::from_secs(3),
            outbox_wal.flush_once(100, move |batch| {
                let cc = Arc::clone(&cc);
                async move { cc.flush_usage_outbox(batch).await }
            }),
        )
        .await;
    }

    if let Some(ref fb) = fabric {
        fb.shutdown().await;
    }
    if let Some(reason) = fatal_exit {
        bail!("{reason}");
    }
    Ok(())
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
