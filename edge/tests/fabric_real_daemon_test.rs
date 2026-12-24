#![forbid(unsafe_code)]

#[cfg(unix)]
mod real_fabricd_tests {
    use std::net::SocketAddr;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    use berth_edge::config::Config;
    use berth_edge::fabric::{
        FabricBridge, FabricIntegrationConfig, ServiceSpec, dial_tcp_with_fallback_tracked,
        make_destination_route_id,
    };
    use fabric_proto::{FabricClient, LinkDirection, NetworkScope};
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
    async fn real_fabricd_e2e_sdk_connect_service_registration_and_managed_forwarding() {
        let Some(bin) = real_fabricd_bin() else {
            eprintln!("skipping real fabricd E2E test (set BERTH_REAL_FABRICD_BIN to run)");
            return;
        };

        let dir = make_test_dir("berth-real-e2e-");
        let sock_path = dir.path().join("fabricd.sock");
        let _daemon = spawn_fabricd(&bin, &sock_path, &["--node-id", "real-fabric-e2e"]).await;

        let (echo_addr, stop_echo) = spawn_persistent_echo().await;

        let mut cfg = Config {
            node_id: 7,
            node_name: "real-ingress-7".into(),
            fabric: FabricIntegrationConfig {
                enabled: Some(true),
                socket: sock_path.to_string_lossy().into_owned(),
                ..Default::default()
            },
            ..Config::default()
        };
        cfg.apply_defaults();

        let bridge = FabricBridge::start_if_enabled(&cfg)
            .await
            .expect("FabricBridge started against real fabricd");

        let status = bridge.quota_status().await.expect("SDK quota_status");
        assert!(!status.hard_exhausted);

        let lease = bridge
            .register_service(ServiceSpec {
                service_tag: "berth.h2c".into(),
                local_target: echo_addr.to_string(),
                max_concurrent_flows: Some(1),
            })
            .await
            .expect("SDK register_service");
        assert_eq!(lease.service_tag(), "berth.h2c");

        let rid = make_destination_route_id(
            "berth-hop-7",
            "berth-node-15",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
        );
        let mut dialed = dial_tcp_with_fallback_tracked(
            Some(&bridge),
            &rid,
            "berth-node-15",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(3),
        )
        .await
        .expect("managed dial via real fabricd");
        assert!(dialed.via_fabric());
        assert_ne!(dialed.stream.peer_addr().unwrap(), echo_addr);
        dialed.stream.write_all(b"real-sdk-ok").await.unwrap();
        let mut buf = [0u8; 11];
        dialed.stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"real-sdk-ok");
        drop(dialed);

        lease.release().await;
        bridge.shutdown().await;
        let _ = stop_echo.send(true);
    }

    #[tokio::test]
    async fn real_fabricd_e2e_hard_quota_exhaustion_fails_closed_without_direct_fallback() {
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
        assert!(!bridge.quota_status().await.unwrap().hard_exhausted);

        let mut s1 = dial_tcp_with_fallback_tracked(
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
        let payload = vec![b'x'; 2048];
        let _ = s1.stream.write_all(&payload).await;
        let mut drain = [0u8; 2048];
        let _ = tokio::time::timeout(Duration::from_millis(300), s1.stream.read(&mut drain)).await;
        drop(s1);

        let exhausted = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if bridge
                    .quota_status()
                    .await
                    .is_ok_and(|q| q.hard_exhausted)
                {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap_or(false);
        assert!(
            exhausted,
            "real fabricd must report hard_exhausted after exceeding hard quota"
        );

        // Phase B3 fail-closed invariant: hard_exhausted MUST fail closed with PermissionDenied
        // and NEVER bypass fabricd to dial echo_addr directly!
        let err = dial_tcp_with_fallback_tracked(
            Some(&bridge),
            "berth-quota-real",
            "berth-node-15",
            &echo_addr.to_string(),
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            Duration::from_secs(3),
        )
        .await
        .expect_err("hard_exhausted MUST fail closed without direct fallback");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);

        bridge.shutdown().await;
        let _ = stop_echo.send(true);
    }
}
