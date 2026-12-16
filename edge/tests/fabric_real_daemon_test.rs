#![forbid(unsafe_code)]

#[cfg(unix)]
mod real_fabricd_tests {
    use std::net::SocketAddr;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    use berth_edge::config::Config;
    use berth_edge::fabric::{
        FabricBridge, FabricIntegrationConfig, dial_tcp_with_fallback, make_destination_route_id,
    };
    use fabric_proto::{EligibleLink, FabricClient, LinkDirection, NetworkScope};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::watch;

    struct ChildGuard {
        child: Child,
    }

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    fn real_fabricd_bin() -> Option<PathBuf> {
        let raw = std::env::var("BERTH_REAL_FABRICD_BIN").ok()?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let path = PathBuf::from(trimmed);
        assert!(
            path.is_file(),
            "BERTH_REAL_FABRICD_BIN={} does not exist",
            path.display()
        );
        Some(path)
    }

    fn make_test_dir(prefix: &str) -> tempfile::TempDir {
        if let Ok(base) = std::env::var("BERTH_REAL_FABRIC_TEST_DIR")
            && !base.trim().is_empty()
        {
            let base_path = PathBuf::from(base.trim());
            std::fs::create_dir_all(&base_path).expect("create test base dir");
            return tempfile::Builder::new()
                .prefix(prefix)
                .tempdir_in(base_path)
                .expect("create tempdir in BERTH_REAL_FABRIC_TEST_DIR");
        }
        tempfile::Builder::new()
            .prefix(prefix)
            .tempdir()
            .expect("create tempdir")
    }

    async fn spawn_fabricd(bin: &Path, sock_path: &Path, extra_args: &[&str]) -> ChildGuard {
        let mut cmd = Command::new(bin);
        cmd.arg("--unix-socket")
            .arg(sock_path)
            .arg("--ssh-port")
            .arg("none")
            .args(extra_args)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let child = cmd.spawn().expect("spawn real fabricd");
        let guard = ChildGuard { child };

        let client = FabricClient::connect_unix(sock_path.to_path_buf());
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(health) = client.health().await
                && health.status == "ok"
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "real fabricd did not become healthy on {}",
                sock_path.display()
            );
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        guard
    }

    async fn spawn_persistent_echo() -> (SocketAddr, watch::Sender<bool>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
        let addr = listener.local_addr().expect("echo addr");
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
                            let mut buf = [0u8; 4096];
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
    async fn real_fabricd_e2e_splice_route_generations_lru_eligible_links_and_shutdown() {
        let Some(bin) = real_fabricd_bin() else {
            eprintln!("skipping real fabricd E2E test (set BERTH_REAL_FABRICD_BIN to run)");
            return;
        };

        let dir = make_test_dir("berth-real-e2e-");
        let sock_path = dir.path().join("fabricd.sock");
        let _daemon = spawn_fabricd(&bin, &sock_path, &["--node-id", "real-fabric-e2e"]).await;
        let client = FabricClient::connect_unix(sock_path.clone());

        let health = client.health().await.expect("fabricd health");
        assert_eq!(health.status, "ok");
        #[cfg(target_os = "linux")]
        assert!(
            health.capabilities.splice_zero_copy,
            "Linux real fabricd must advertise splice(2) zero-copy dataplane"
        );

        let (echo_rev, stop_rev) = spawn_persistent_echo().await;
        let (echo_mgmt, stop_mgmt) = spawn_persistent_echo().await;
        let (echo_hop_a, stop_a) = spawn_persistent_echo().await;
        let (echo_hop_b, stop_b) = spawn_persistent_echo().await;

        // Start Berth's FabricBridge from a full Config with reverse_tunnel & mgmt targets set
        // AND empty `fabric.eligible_links` (verifying P1 business-level eligible_links fix!).
        let mut cfg = Config {
            node_id: 7,
            node_name: "real-transit-7".into(),
            reverse_tunnel_dial_addr: echo_rev.to_string(),
            mgmt_central_target: echo_mgmt.to_string(),
            fabric: FabricIntegrationConfig {
                enabled: Some(true),
                socket: sock_path.to_string_lossy().into_owned(),
                max_cached_routes: 3,
                ..Default::default()
            },
            ..Config::default()
        };
        cfg.apply_defaults();

        let bridge = FabricBridge::start_if_enabled(&cfg)
            .await
            .expect("FabricBridge started against real fabricd");
        assert!(bridge.is_registered().await);
        assert!(!bridge.is_hard_exhausted().await);

        let health_after = client.health().await.expect("health after register");
        assert_eq!(health_after.active_businesses, 1);

        // 1. Combined multi-role routes on real `fabricd` (reverse_tunnel + mgmt + IPLC transit).
        let rev_rid = make_destination_route_id(
            "berth-rev-hub-7",
            "berth-rev-hub",
            &echo_rev.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::ReverseTunnel,
        );
        let mut rev_stream = dial_tcp_with_fallback(
            Some(&bridge),
            &rev_rid,
            "berth-rev-hub",
            &echo_rev.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::ReverseTunnel,
            Duration::from_secs(3),
        )
        .await
        .expect("dial reverse_tunnel route via real fabricd");
        assert_ne!(rev_stream.peer_addr().unwrap(), echo_rev);
        rev_stream.write_all(b"real-rev-ok").await.unwrap();
        let mut buf = [0u8; 11];
        rev_stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"real-rev-ok");
        drop(rev_stream);

        let mgmt_rid = make_destination_route_id(
            "berth-mgmt-7",
            "berth-central",
            &echo_mgmt.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
        );
        let mut mgmt_stream = dial_tcp_with_fallback(
            Some(&bridge),
            &mgmt_rid,
            "berth-central",
            &echo_mgmt.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(3),
        )
        .await
        .expect("dial mgmt route via real fabricd");
        assert_ne!(mgmt_stream.peer_addr().unwrap(), echo_mgmt);
        mgmt_stream.write_all(b"real-mgmt-1").await.unwrap();
        mgmt_stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"real-mgmt-1");
        drop(mgmt_stream);

        // 2. P0 #2: Hold an active splice(2) stream open on IP/port A while registering IP/port B
        //    for the SAME logical hop & target_node_id ("berth-node-15").
        let mut flow_a = dial_tcp_with_fallback(
            Some(&bridge),
            "berth-hop-7",
            "berth-node-15",
            &echo_hop_a.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PrivateIntranet,
            Duration::from_secs(3),
        )
        .await
        .expect("dial hop generation A via real fabricd");
        assert_ne!(flow_a.peer_addr().unwrap(), echo_hop_a);
        flow_a.write_all(b"before-rot!").await.unwrap();
        flow_a.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"before-rot!");

        // Register generation B for the same logical route -> creates distinct destination route_id
        // AND triggers LRU eviction of `rev_rid` (since max_cached_routes == 3)!
        let mut flow_b = dial_tcp_with_fallback(
            Some(&bridge),
            "berth-hop-7",
            "berth-node-15",
            &echo_hop_b.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PrivateIntranet,
            Duration::from_secs(3),
        )
        .await
        .expect("dial hop generation B via real fabricd");
        assert_ne!(flow_b.peer_addr().unwrap(), echo_hop_b);
        flow_b.write_all(b"gen-b-live!").await.unwrap();
        flow_b.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"gen-b-live!");

        // Active stream on generation A MUST stay alive and keep transferring bytes!
        flow_a.write_all(b"after-rot!!").await.unwrap();
        flow_a
            .read_exact(&mut buf)
            .await
            .expect("active real fabricd splice flow must survive destination IP rotation");
        assert_eq!(&buf, b"after-rot!!");
        drop(flow_a);
        drop(flow_b);

        // 3. Verify LRU eviction unregistered `rev_rid` on real `fabricd` (3 routes remain).
        assert_eq!(bridge.active_route_count().await, 3);
        let routes_now = client.list_routes().await.expect("list routes");
        let berth_routes: Vec<_> = routes_now
            .routes
            .iter()
            .filter(|r| r.business_id == "berth-edge")
            .collect();
        assert_eq!(berth_routes.len(), 3);
        assert!(
            !berth_routes.iter().any(|r| r.route_id == rev_rid),
            "LRU-evicted route must be unregistered on real fabricd"
        );
        #[cfg(target_os = "linux")]
        assert!(
            berth_routes.iter().all(|r| r.kernel_fastpath),
            "Linux real fabricd routes must use splice(2) kernel fastpath"
        );

        // Give splice tasks a moment to record flow metrics on close.
        tokio::time::sleep(Duration::from_millis(80)).await;
        let metrics = client.get_metrics_json().await.expect("fabricd metrics");
        assert!(metrics.total_tcp_flows >= 4);
        #[cfg(target_os = "linux")]
        assert!(
            metrics.total_splice_flows >= 4,
            "expected Linux splice(2) flows >= 4, got {}",
            metrics.total_splice_flows
        );

        // 4. Verify explicit operator `eligible_links` hard filter on real `fabricd`.
        let strict_cfg = FabricIntegrationConfig {
            enabled: Some(true),
            socket: sock_path.to_string_lossy().into_owned(),
            business_id: "berth-strict".into(),
            eligible_links: vec![EligibleLink {
                from_node: "berth-node-7".into(),
                to_node: "berth-node-15".into(),
                direction: LinkDirection::Unidirectional,
                scope: NetworkScope::PrivateIntranet,
                endpoint: echo_hop_a.to_string(),
                pinned_hops: Vec::new(),
            }],
            ..Default::default()
        };
        let strict_bridge = FabricBridge::start(strict_cfg, 7, "strict-7")
            .await
            .expect("strict bridge");
        let allowed = strict_bridge
            .ensure_tcp_route(
                "berth-strict-ok",
                "berth-node-15",
                &echo_hop_a.to_string(),
                LinkDirection::Unidirectional,
                NetworkScope::PrivateIntranet,
            )
            .await;
        assert!(
            allowed.is_some(),
            "explicitly permitted eligible_link must succeed on real fabricd"
        );
        let denied = strict_bridge
            .ensure_tcp_route(
                "berth-strict-no",
                "berth-node-99",
                &echo_hop_b.to_string(),
                LinkDirection::Unidirectional,
                NetworkScope::PublicInternet,
            )
            .await;
        assert!(
            denied.is_none(),
            "unlisted peer/scope must be rejected by real fabricd eligible_links filter"
        );
        strict_bridge.shutdown().await;

        // 5. Verify clean shutdown unregisters ALL remaining routes on real `fabricd`.
        bridge.shutdown().await;
        assert_eq!(bridge.active_route_count().await, 0);
        let routes_after = client.list_routes().await.expect("list routes after shutdown");
        assert!(
            routes_after.routes.is_empty(),
            "all routes must be unregistered on real fabricd after shutdown, remaining: {:?}",
            routes_after.routes
        );

        let _ = stop_rev.send(true);
        let _ = stop_mgmt.send(true);
        let _ = stop_a.send(true);
        let _ = stop_b.send(true);
    }

    #[tokio::test]
    async fn real_fabricd_e2e_hard_quota_exhaustion_bypasses_before_loopback() {
        let Some(bin) = real_fabricd_bin() else {
            eprintln!("skipping real fabricd quota E2E test (set BERTH_REAL_FABRICD_BIN to run)");
            return;
        };

        let dir = make_test_dir("berth-real-quota-");
        let sock_path = dir.path().join("fabricd-quota.sock");
        let _daemon = spawn_fabricd(
            &bin,
            &sock_path,
            &[
                "--node-id",
                "real-fabric-quota",
                "--monthly-quota-bytes",
                "2048",
                "--billing-mode",
                "bidirectional2x",
                "--soft-limit-pct",
                "40",
                "--hard-limit-pct",
                "50",
            ],
        )
        .await;

        let (echo_addr, stop_echo) = spawn_persistent_echo().await;
        let bridge = FabricBridge::start(
            FabricIntegrationConfig {
                enabled: Some(true),
                socket: sock_path.to_string_lossy().into_owned(),
                ..Default::default()
            },
            7,
            "quota-node-7",
        )
        .await
        .expect("bridge started");
        assert!(!bridge.is_hard_exhausted().await);

        // Push >1024 bytes through real fabricd to cross the 50% hard quota limit of 2048 bytes.
        let mut s1 = dial_tcp_with_fallback(
            Some(&bridge),
            "berth-quota-real",
            "berth-node-15",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(3),
        )
        .await
        .expect("initial dial via real fabricd");
        assert_ne!(s1.peer_addr().unwrap(), echo_addr);
        let payload = vec![b'x'; 2048];
        let _ = s1.write_all(&payload).await;
        let mut drain = [0u8; 2048];
        let _ = tokio::time::timeout(Duration::from_millis(300), s1.read(&mut drain)).await;
        drop(s1);

        // Wait briefly for real fabricd quota ledger to observe hard_exhausted == true.
        let exhausted = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if bridge.refresh_quota_status().await == Some(true) {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap_or(false);
        assert!(
            exhausted && bridge.is_hard_exhausted().await,
            "real fabricd must report hard_exhausted after exceeding hard quota"
        );

        // Next dial MUST bypass fabricd BEFORE dialing loopback and connect directly to echo_addr!
        let mut s2 = dial_tcp_with_fallback(
            Some(&bridge),
            "berth-quota-real",
            "berth-node-15",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(3),
        )
        .await
        .expect("direct fallback dial when real fabricd hard_exhausted");
        assert_eq!(
            s2.peer_addr().unwrap(),
            echo_addr,
            "hard_exhausted must bypass real fabricd loopback and dial direct"
        );
        s2.write_all(b"direct-ok").await.unwrap();
        let mut reply = [0u8; 9];
        s2.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"direct-ok");

        bridge.shutdown().await;
        let _ = stop_echo.send(true);
    }
}
