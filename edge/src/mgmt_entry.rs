use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use fabric_proto::{LinkDirection, NetworkScope};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tracing::{info, warn};

use crate::config::normalize_listen_addr;
use crate::fabric::{
    EARLY_UPSTREAM_DROP_WINDOW, EarlyDropFeedback, FabricBridge, FabricTransportIntent,
    dial_stream_with_intent_tracked, make_intent_route_id, tune_tcp_stream,
};
use crate::proto::{encode_bhe1, now_unix};

const DEFAULT_MAX_CONNS: usize = 1024;
const DEFAULT_MAX_PER_SOURCE: usize = 32;
const DEFAULT_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(180);

pub struct MgmtEntryProxy {
    node_id: i64,
    priv_key: SigningKey,
    central_target: String,
    max_conns: usize,
    max_per_source: usize,
    dial_timeout: Duration,
    idle_timeout: Duration,
    active_total: AtomicUsize,
    per_source: Mutex<HashMap<IpAddr, usize>>,
    fabric: Option<Arc<FabricBridge>>,
}

impl MgmtEntryProxy {
    pub fn new(node_id: i64, priv_key: SigningKey, central_target: String) -> Arc<Self> {
        Self::new_with_fabric(node_id, priv_key, central_target, None)
    }

    pub fn new_with_fabric(
        node_id: i64,
        priv_key: SigningKey,
        central_target: String,
        fabric: Option<Arc<FabricBridge>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            node_id,
            priv_key,
            central_target,
            max_conns: DEFAULT_MAX_CONNS,
            max_per_source: DEFAULT_MAX_PER_SOURCE,
            dial_timeout: DEFAULT_DIAL_TIMEOUT,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            active_total: AtomicUsize::new(0),
            per_source: Mutex::new(HashMap::new()),
            fabric,
        })
    }

    fn acquire_slot(&self, ip: IpAddr) -> bool {
        if self.active_total.fetch_add(1, Ordering::AcqRel) + 1 > self.max_conns {
            self.active_total.fetch_sub(1, Ordering::AcqRel);
            return false;
        }
        let mut map = self.per_source.lock().unwrap_or_else(|e| e.into_inner());
        let entry = map.entry(ip).or_insert(0);
        if *entry >= self.max_per_source {
            self.active_total.fetch_sub(1, Ordering::AcqRel);
            return false;
        }
        *entry += 1;
        true
    }

    fn release_slot(&self, ip: IpAddr) {
        {
            let mut map = self.per_source.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(c) = map.get_mut(&ip) {
                if *c <= 1 {
                    map.remove(&ip);
                } else {
                    *c -= 1;
                }
            }
        }
        self.active_total.fetch_sub(1, Ordering::AcqRel);
    }

    pub async fn listen_and_serve(
        self: Arc<Self>,
        listen_addr: &str,
        shutdown: watch::Receiver<bool>,
    ) -> anyhow::Result<()> {
        let bind_addr = normalize_listen_addr(listen_addr);
        let listener = TcpListener::bind(&bind_addr).await?;
        self.serve_listener(listener, shutdown).await
    }

    pub async fn serve_listener(
        self: Arc<Self>,
        listener: TcpListener,
        mut shutdown: watch::Receiver<bool>,
    ) -> anyhow::Result<()> {
        info!(
            "mgmt_entry BHE1 listening on {} -> {}",
            listener.local_addr()?,
            self.central_target
        );
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() { return Ok(()); }
                }
                res = listener.accept() => {
                    match res {
                        Ok((conn, peer)) => {
                            let me = Arc::clone(&self);
                            let stop = shutdown.clone();
                            tokio::spawn(async move {
                                me.handle_conn(conn, peer.ip(), stop).await;
                            });
                        }
                        Err(e) => {
                            warn!("mgmt_entry accept error: {e}");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
    }

    async fn handle_conn(
        &self,
        mut client: TcpStream,
        peer_ip: IpAddr,
        mut shutdown: watch::Receiver<bool>,
    ) {
        if !self.acquire_slot(peer_ip) {
            return;
        }
        let _guard = SlotGuard {
            proxy: self,
            ip: peer_ip,
        };
        tune_tcp_stream(&client);

        let intent = self
            .fabric
            .as_deref()
            .map(|fb| fb.resolve_trunk_mgmt_intent(&self.central_target))
            .unwrap_or(FabricTransportIntent::ExistingRoute);
        let target_node_id = intent
            .peer_and_service()
            .map(|(peer, _)| peer)
            .unwrap_or("berth-central");
        let route_id = make_intent_route_id(
            &format!("berth-mgmt-{}", self.node_id),
            target_node_id,
            &self.central_target,
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            &intent,
        );
        let Ok(preface) = encode_bhe1(&self.priv_key, self.node_id, peer_ip, now_unix()) else {
            return;
        };

        let mut dialed = match dial_stream_with_intent_tracked(
            self.fabric.as_deref(),
            &route_id,
            target_node_id,
            &self.central_target,
            LinkDirection::Unidirectional,
            NetworkScope::PublicInternet,
            &intent,
            None,
            self.dial_timeout,
        )
        .await
        {
            Ok(d) => d,
            Err(_) => return,
        };

        if dialed.stream.write_all(&preface).await.is_err() {
            let failed_route = dialed.fabric_route.clone();
            let within_window = dialed.is_within_early_drop_window();
            drop(dialed);
            let can_fast_retry = if let (Some(fb), Some(instance)) =
                (self.fabric.as_deref(), failed_route.as_ref())
                && within_window
            {
                fb.report_early_upstream_drop(instance).await
                    == EarlyDropFeedback::FastRetryRecommended
            } else {
                false
            };
            if !can_fast_retry {
                return;
            }
            dialed = match dial_stream_with_intent_tracked(
                self.fabric.as_deref(),
                &route_id,
                target_node_id,
                &self.central_target,
                LinkDirection::Unidirectional,
                NetworkScope::PublicInternet,
                &intent,
                None,
                self.dial_timeout,
            )
            .await
            {
                Ok(d) => d,
                Err(_) => return,
            };
            if dialed.stream.write_all(&preface).await.is_err() {
                return;
            }
        }

        let fabric_route = dialed.fabric_route;
        let _stream_lease = dialed.stream_lease;
        let connected_at = dialed.connected_at;
        let upstream = dialed.stream;

        let (mut cr, mut cw) = client.split();
        let (mut ur, mut uw) = tokio::io::split(upstream);
        let idle = self.idle_timeout;

        let c2u = async {
            let mut buf = [0u8; 32 * 1024];
            loop {
                match tokio::time::timeout(idle, cr.read(&mut buf)).await {
                    Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
                    Ok(Ok(n)) => {
                        if !matches!(
                            tokio::time::timeout(idle, uw.write_all(&buf[..n])).await,
                            Ok(Ok(()))
                        ) {
                            break;
                        }
                    }
                }
            }
            let _ = uw.shutdown().await;
        };
        let fabric_ref = self.fabric.as_deref();
        let u2c = async {
            let mut buf = [0u8; 32 * 1024];
            let mut received_any_upstream_bytes = false;
            loop {
                match tokio::time::timeout(idle, ur.read(&mut buf)).await {
                    Ok(Ok(0)) | Ok(Err(_)) => {
                        if !received_any_upstream_bytes
                            && connected_at.elapsed() < EARLY_UPSTREAM_DROP_WINDOW
                            && let (Some(fb), Some(instance)) =
                                (fabric_ref, fabric_route.as_ref())
                        {
                            let _ = fb.report_early_upstream_drop(instance).await;
                        }
                        break;
                    }
                    Err(_) => break,
                    Ok(Ok(n)) => {
                        received_any_upstream_bytes = true;
                        if !matches!(
                            tokio::time::timeout(idle, cw.write_all(&buf[..n])).await,
                            Ok(Ok(()))
                        ) {
                            break;
                        }
                    }
                }
            }
            let _ = cw.shutdown().await;
        };

        tokio::select! {
            _ = shutdown.changed() => {}
            _ = async { tokio::join!(c2u, u2c) } => {}
        }
    }
}

struct SlotGuard<'a> {
    proxy: &'a MgmtEntryProxy,
    ip: IpAddr,
}

impl Drop for SlotGuard<'_> {
    fn drop(&mut self) {
        self.proxy.release_slot(self.ip);
    }
}
