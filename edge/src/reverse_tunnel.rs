use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use chacha20poly1305::aead::AeadInPlace;
use chacha20poly1305::{ChaCha20Poly1305, Key, KeyInit, Nonce, Tag};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use http::{Request, Response};
use http_body_util::combinators::BoxBody;
use hyper::body::Incoming;
use hyper::client::conn::http2::SendRequest;
use hyper::service::Service;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rand::RngCore;
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, watch};
use tracing::{info, warn};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

use crate::config::normalize_listen_addr;
use crate::fabric::{
    EarlyDropFeedback, FabricBridge, FabricRouteInstance, FabricStream, FabricStreamLease,
    FabricTransportIntent, FabricTrunkError, ct_eq_32, decode_channel_binding_hex,
    dial_stream_with_intent_tracked, make_intent_route_id,
};
use crate::prober::ProbeTarget;
use crate::proto::{NonceGuard, now_unix};
use fabric_proto::{
    AcceptTrunkRequest, LinkDirection, NetworkScope, RegisterTrunkServiceRequest, TrunkErrorCode,
    TrunkLocalTarget, TrunkProtectionMode,
};

pub type EdgeBody = BoxBody<Bytes, hyper::Error>;

const MAX_CONCURRENT_HANDSHAKES: usize = 256;

const BRT2_MAGIC: &[u8; 4] = b"BRT2";
const BRT2_VERSION: u8 = 2;
/// Opt-in BRT2 version carrying a mandatory in-tunnel encrypted HarborFabric channel-binding `C`
/// verification exchange immediately after AEAD establishment and before HTTP/2 traffic (§5.2).
const BRT2_VERSION_TRUNK_BOUND: u8 = 3;
const BRT2_CHANNEL_BINDING_MAGIC: &[u8; 8] = b"HFT1-CB\0";
const BRT2_CHANNEL_BINDING_FRAME_LEN: usize = 8 + 32; // 40 bytes inside AEAD
const BRT2_CLIENT_HELLO_LEN: usize = 4 + 1 + 8 + 8 + 8 + 16 + 32 + 64; // 141 bytes
const BRT2_SERVER_HELLO_LEN: usize = 4 + 1 + 8 + 32 + 64; // 109 bytes
const BRT2_MAX_RECORD_PLAIN: usize = 16 * 1024;
const BRT2_TAG_LEN: usize = 16;

#[derive(Debug, Error)]
pub enum ReverseTunnelError {
    #[error("edgeproto: reverse tunnel generation is stale (got {got} <= active {active})")]
    StaleGeneration { got: u64, active: u64 },
    #[error("edgeproto: reverse tunnel unavailable for node {0}")]
    Unavailable(i64),
    #[error("edgeproto: reverse tunnel h2 error: {0}")]
    Http2(String),
    #[error("edgeproto: reverse tunnel handshake error: {0}")]
    Handshake(String),
}

// ---------- Mutually-Authenticated Forward-Secret BRT2 AEAD Stream ----------

fn derive_brt2_keys(
    shared: &[u8; 32],
    client_hello: &[u8],
    server_hello: &[u8],
) -> ([u8; 32], [u8; 32]) {
    let mut th = Sha256::new();
    th.update(client_hello);
    th.update(server_hello);
    let transcript = th.finalize();

    let mut c2s = Sha256::new();
    c2s.update(b"brt2-c2s-v2");
    c2s.update(shared);
    c2s.update(transcript);

    let mut s2c = Sha256::new();
    s2c.update(b"brt2-s2c-v2");
    s2c.update(shared);
    s2c.update(transcript);

    (c2s.finalize().into(), s2c.finalize().into())
}

fn make_nonce(seq: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..12].copy_from_slice(&seq.to_be_bytes());
    n
}

struct Brt2AeadStream {
    io: FabricStream,
    tx_cipher: ChaCha20Poly1305,
    rx_cipher: ChaCha20Poly1305,
    tx_seq: u64,
    rx_seq: u64,
    read_wire: Vec<u8>,
    read_plain: Vec<u8>,
    read_plain_pos: usize,
    write_wire: Vec<u8>,
    write_wire_pos: usize,
}

impl Brt2AeadStream {
    fn new(io: FabricStream, tx_key: [u8; 32], rx_key: [u8; 32]) -> Self {
        Self {
            io,
            tx_cipher: ChaCha20Poly1305::new(Key::from_slice(&tx_key)),
            rx_cipher: ChaCha20Poly1305::new(Key::from_slice(&rx_key)),
            tx_seq: 0,
            rx_seq: 0,
            read_wire: Vec::with_capacity(4096),
            read_plain: Vec::new(),
            read_plain_pos: 0,
            write_wire: Vec::new(),
            write_wire_pos: 0,
        }
    }

    fn flush_write_wire(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        while this.write_wire_pos < this.write_wire.len() {
            let n = match Pin::new(&mut this.io)
                .poll_write(cx, &this.write_wire[this.write_wire_pos..])
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "brt2 underlying write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => n,
            };
            this.write_wire_pos += n;
        }
        this.write_wire.clear();
        this.write_wire_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for Brt2AeadStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        loop {
            if this.read_plain_pos < this.read_plain.len() {
                let avail = &this.read_plain[this.read_plain_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                this.read_plain_pos += n;
                if this.read_plain_pos >= this.read_plain.len() {
                    this.read_plain.clear();
                    this.read_plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            // Determine how many wire bytes we need next.
            let target_len = if this.read_wire.len() < 2 {
                2
            } else {
                let plain_len = u16::from_be_bytes([this.read_wire[0], this.read_wire[1]]) as usize;
                if plain_len == 0 || plain_len > BRT2_MAX_RECORD_PLAIN {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("brt2 invalid record length {plain_len}"),
                    )));
                }
                2 + plain_len + BRT2_TAG_LEN
            };

            if this.read_wire.len() >= target_len && target_len > 2 {
                if this.rx_seq == u64::MAX {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "brt2 rx sequence exhausted",
                    )));
                }
                let aad = [this.read_wire[0], this.read_wire[1]];
                let plain_len = u16::from_be_bytes(aad) as usize;
                let tag_start = 2 + plain_len;
                let mut payload = this.read_wire[2..tag_start].to_vec();
                let tag = *Tag::from_slice(&this.read_wire[tag_start..tag_start + BRT2_TAG_LEN]);
                let nonce_bytes = make_nonce(this.rx_seq);
                let nonce = Nonce::from_slice(&nonce_bytes);
                if this
                    .rx_cipher
                    .decrypt_in_place_detached(nonce, &aad, &mut payload, &tag)
                    .is_err()
                {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "brt2 AEAD tag verification failed",
                    )));
                }
                this.rx_seq += 1;
                this.read_wire.drain(..target_len);
                this.read_plain = payload;
                this.read_plain_pos = 0;
                continue;
            }

            let need = target_len - this.read_wire.len();
            let mut tmp = [0u8; 4096];
            let cap = need.min(tmp.len());
            let mut rb = ReadBuf::new(&mut tmp[..cap]);
            match Pin::new(&mut this.io).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let got = rb.filled().len();
                    if got == 0 {
                        if this.read_wire.is_empty() {
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "brt2 truncated AEAD frame",
                        )));
                    }
                    this.read_wire.extend_from_slice(rb.filled());
                }
            }
        }
    }
}

impl AsyncWrite for Brt2AeadStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Poll::Pending = self.as_mut().flush_write_wire(cx)? {
            return Poll::Pending;
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.as_mut().get_mut();
        if this.tx_seq == u64::MAX {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Other,
                "brt2 tx sequence exhausted",
            )));
        }
        let chunk_len = buf.len().min(BRT2_MAX_RECORD_PLAIN);
        let aad = (chunk_len as u16).to_be_bytes();
        let mut payload = buf[..chunk_len].to_vec();
        let nonce_bytes = make_nonce(this.tx_seq);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let tag = this
            .tx_cipher
            .encrypt_in_place_detached(nonce, &aad, &mut payload)
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "brt2 AEAD encrypt failed"))?;
        this.tx_seq += 1;

        this.write_wire.clear();
        this.write_wire.reserve(2 + chunk_len + BRT2_TAG_LEN);
        this.write_wire.extend_from_slice(&aad);
        this.write_wire.extend_from_slice(&payload);
        this.write_wire.extend_from_slice(tag.as_slice());
        this.write_wire_pos = 0;

        // Best-effort immediate flush; any remainder is flushed on subsequent write/flush.
        let _ = self.as_mut().flush_write_wire(cx)?;
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Poll::Pending = self.as_mut().flush_write_wire(cx)? {
            return Poll::Pending;
        }
        Pin::new(&mut self.as_mut().get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Poll::Pending = self.as_mut().flush_write_wire(cx)? {
            return Poll::Pending;
        }
        Pin::new(&mut self.as_mut().get_mut().io).poll_shutdown(cx)
    }
}

async fn client_exchange_channel_binding(
    stream: &mut Brt2AeadStream,
    local_c: &[u8; 32],
) -> Result<(), ReverseTunnelError> {
    let mut frame = [0u8; BRT2_CHANNEL_BINDING_FRAME_LEN];
    frame[0..8].copy_from_slice(BRT2_CHANNEL_BINDING_MAGIC);
    frame[8..40].copy_from_slice(local_c);
    stream
        .write_all(&frame)
        .await
        .map_err(|e| ReverseTunnelError::Handshake(format!("write BRT2 channel binding: {e}")))?;
    stream
        .flush()
        .await
        .map_err(|e| ReverseTunnelError::Handshake(format!("flush BRT2 channel binding: {e}")))?;

    let mut peer_frame = [0u8; BRT2_CHANNEL_BINDING_FRAME_LEN];
    stream.read_exact(&mut peer_frame).await.map_err(|e| {
        ReverseTunnelError::Handshake(format!("read hub BRT2 channel binding: {e}"))
    })?;
    if &peer_frame[0..8] != BRT2_CHANNEL_BINDING_MAGIC {
        return Err(ReverseTunnelError::Handshake(
            "invalid hub BRT2 channel binding frame magic".into(),
        ));
    }
    let peer_c: [u8; 32] = peer_frame[8..40].try_into().unwrap();
    if !ct_eq_32(&peer_c, local_c) {
        return Err(ReverseTunnelError::Handshake(
            "BRT2 HarborFabric channel binding C mismatch (client abort)".into(),
        ));
    }
    Ok(())
}

async fn server_exchange_channel_binding(
    stream: &mut Brt2AeadStream,
    expected_c: Option<&[u8; 32]>,
) -> Result<(), ReverseTunnelError> {
    let Some(local_c) = expected_c else {
        return Err(ReverseTunnelError::Handshake(
            "BRT2 peer requested Fabric channel binding without local trunk context".into(),
        ));
    };
    let mut peer_frame = [0u8; BRT2_CHANNEL_BINDING_FRAME_LEN];
    stream.read_exact(&mut peer_frame).await.map_err(|e| {
        ReverseTunnelError::Handshake(format!("read client BRT2 channel binding: {e}"))
    })?;
    if &peer_frame[0..8] != BRT2_CHANNEL_BINDING_MAGIC {
        return Err(ReverseTunnelError::Handshake(
            "invalid client BRT2 channel binding frame magic".into(),
        ));
    }
    let peer_c: [u8; 32] = peer_frame[8..40].try_into().unwrap();
    if !ct_eq_32(&peer_c, local_c) {
        return Err(ReverseTunnelError::Handshake(
            "BRT2 HarborFabric channel binding C mismatch (hub abort)".into(),
        ));
    }

    let mut reply = [0u8; BRT2_CHANNEL_BINDING_FRAME_LEN];
    reply[0..8].copy_from_slice(BRT2_CHANNEL_BINDING_MAGIC);
    reply[8..40].copy_from_slice(local_c);
    stream
        .write_all(&reply)
        .await
        .map_err(|e| ReverseTunnelError::Handshake(format!("write hub BRT2 channel binding: {e}")))?;
    stream
        .flush()
        .await
        .map_err(|e| ReverseTunnelError::Handshake(format!("flush hub BRT2 channel binding: {e}")))?;
    Ok(())
}

struct TunnelEntry {
    generation: u64,
    sender: SendRequest<EdgeBody>,
    closed: Arc<AtomicBool>,
    close_notify: Arc<Notify>,
}

/// Generation-fenced, mutually-authenticated X25519+Ed25519+ChaCha20-Poly1305 (`BRT2`)
/// single-H2-mux reverse-tunnel hub running on Transit nodes.
pub struct ReverseTunnelHub {
    hub_node_id: i64,
    hub_priv_key: SigningKey,
    peer_keys: RwLock<HashMap<i64, VerifyingKey>>,
    nonce_guard: NonceGuard,
    tunnels: RwLock<HashMap<i64, TunnelEntry>>,
    handshake_wait: Duration,
    handshake_sem: Arc<Semaphore>,
    require_trunk_binding: AtomicBool,
}

impl ReverseTunnelHub {
    pub fn new(
        hub_node_id: i64,
        hub_priv_key: SigningKey,
        peer_keys: HashMap<i64, VerifyingKey>,
    ) -> Arc<Self> {
        Arc::new(Self {
            hub_node_id,
            hub_priv_key,
            peer_keys: RwLock::new(peer_keys),
            nonce_guard: NonceGuard::default_guard(),
            tunnels: RwLock::new(HashMap::new()),
            handshake_wait: Duration::from_secs(10),
            handshake_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_HANDSHAKES)),
            require_trunk_binding: AtomicBool::new(false),
        })
    }

    /// Configures whether all incoming connections on this hub must complete the in-tunnel
    /// HarborFabric channel-binding `C` verification exchange. Trunk-accepted connections ALWAYS
    /// enforce `C` verification regardless of this flag.
    pub fn set_require_trunk_binding(&self, required: bool) {
        self.require_trunk_binding.store(required, Ordering::Release);
    }

    pub fn update_peer_keys(&self, updates: HashMap<i64, VerifyingKey>) {
        let mut revoked_nodes = Vec::new();
        {
            let mut map = self.peer_keys.write().unwrap_or_else(|e| e.into_inner());
            for (&id, old_pk) in map.iter() {
                match updates.get(&id) {
                    None => revoked_nodes.push(id),
                    Some(new_pk) if new_pk.as_bytes() != old_pk.as_bytes() => {
                        revoked_nodes.push(id);
                    }
                    _ => {}
                }
            }
            *map = updates;
        }
        // Immediately terminate active reverse tunnels for suspended/revoked or rekeyed peers (S-4).
        let mut tunnels = self.tunnels.write().unwrap_or_else(|e| e.into_inner());
        let peer_keys = self.peer_keys.read().unwrap_or_else(|e| e.into_inner());
        let active_ids: Vec<i64> = tunnels.keys().copied().collect();
        for id in active_ids {
            if revoked_nodes.contains(&id) || !peer_keys.contains_key(&id) {
                if let Some(entry) = tunnels.remove(&id) {
                    entry.closed.store(true, Ordering::Release);
                    entry.close_notify.notify_waiters();
                    warn!("reverse_tunnel closed revoked/suspended peer node_id={id}");
                }
            }
        }
    }

    pub fn connected_node_ids(&self) -> Vec<i64> {
        let map = self.tunnels.read().unwrap_or_else(|e| e.into_inner());
        let mut ids: Vec<i64> = map
            .iter()
            .filter(|(_, e)| !e.closed.load(Ordering::Acquire))
            .map(|(&id, _)| id)
            .collect();
        ids.sort_unstable();
        ids
    }

    pub fn active_generation(&self, node_id: i64) -> u64 {
        let map = self.tunnels.read().unwrap_or_else(|e| e.into_inner());
        map.get(&node_id)
            .filter(|e| !e.closed.load(Ordering::Acquire))
            .map(|e| e.generation)
            .unwrap_or(0)
    }

    pub async fn round_trip(
        &self,
        node_id: i64,
        req: Request<EdgeBody>,
    ) -> Result<Response<Incoming>, ReverseTunnelError> {
        let (mut sender, gen_id, closed) = {
            let map = self.tunnels.read().unwrap_or_else(|e| e.into_inner());
            match map.get(&node_id) {
                Some(e) if !e.closed.load(Ordering::Acquire) => {
                    (e.sender.clone(), e.generation, Arc::clone(&e.closed))
                }
                _ => return Err(ReverseTunnelError::Unavailable(node_id)),
            }
        };
        if sender.ready().await.is_err() {
            closed.store(true, Ordering::Release);
            self.unregister(node_id, gen_id);
            return Err(ReverseTunnelError::Unavailable(node_id));
        }
        match sender.send_request(req).await {
            Ok(resp) => Ok(resp),
            Err(e) => {
                if e.is_closed() {
                    closed.store(true, Ordering::Release);
                    self.unregister(node_id, gen_id);
                }
                Err(ReverseTunnelError::Http2(e.to_string()))
            }
        }
    }

    pub fn unregister(&self, node_id: i64, generation: u64) {
        let mut map = self.tunnels.write().unwrap_or_else(|e| e.into_inner());
        if let Some(cur) = map.get(&node_id) {
            if cur.generation == generation {
                cur.closed.store(true, Ordering::Release);
                cur.close_notify.notify_waiters();
                map.remove(&node_id);
                info!("reverse_tunnel unregistered node_id={node_id} gen={generation}");
            }
        }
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
            "reverse_tunnel BRT2 encrypted hub listening on {}",
            listener.local_addr()?
        );
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        let mut map = self.tunnels.write().unwrap_or_else(|e| e.into_inner());
                        for (_, e) in map.drain() {
                            e.closed.store(true, Ordering::Release);
                            e.close_notify.notify_waiters();
                        }
                        return Ok(());
                    }
                }
                res = listener.accept() => {
                    match res {
                        Ok((conn, peer)) => {
                            let Ok(permit) = Arc::clone(&self.handshake_sem).try_acquire_owned() else {
                                warn!("reverse_tunnel handshake concurrency limit reached; dropping {peer}");
                                drop(conn);
                                continue;
                            };
                            let me = Arc::clone(&self);
                            tokio::spawn(async move {
                                me.accept_one(conn, peer, Some(permit)).await;
                            });
                        }
                        Err(e) => {
                            warn!("reverse_tunnel accept error: {e}");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
    }

    async fn handshake_server(
        &self,
        conn: &mut FabricStream,
        expected_binding: Option<&[u8; 32]>,
    ) -> Result<(i64, u64, [u8; 32], [u8; 32], bool), ReverseTunnelError> {
        let mut ch = [0u8; BRT2_CLIENT_HELLO_LEN];
        conn.read_exact(&mut ch)
            .await
            .map_err(|e| ReverseTunnelError::Handshake(format!("read client hello: {e}")))?;
        let version = ch[4];
        if &ch[0..4] != BRT2_MAGIC
            || (version != BRT2_VERSION && version != BRT2_VERSION_TRUNK_BOUND)
        {
            return Err(ReverseTunnelError::Handshake(
                "invalid BRT2 magic/version (plaintext BRT1 rejected)".into(),
            ));
        }
        let wants_binding = version == BRT2_VERSION_TRUNK_BOUND;
        let must_bind =
            expected_binding.is_some() || self.require_trunk_binding.load(Ordering::Acquire);
        if must_bind && !wants_binding {
            return Err(ReverseTunnelError::Handshake(
                "BRT2 peer omitted required HarborFabric channel binding C (downgrade rejected)"
                    .into(),
            ));
        }
        if wants_binding && expected_binding.is_none() {
            return Err(ReverseTunnelError::Handshake(
                "BRT2 peer requested Fabric channel binding without local trunk context".into(),
            ));
        }
        let node_id = i64::from_be_bytes(ch[5..13].try_into().unwrap());
        let generation = u64::from_be_bytes(ch[13..21].try_into().unwrap());
        let ts_unix = i64::from_be_bytes(ch[21..29].try_into().unwrap());
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&ch[29..45]);
        let mut c_pub_bytes = [0u8; 32];
        c_pub_bytes.copy_from_slice(&ch[45..77]);
        let sig = Signature::from_slice(&ch[77..141])
            .map_err(|_| ReverseTunnelError::Handshake("malformed client ed25519 sig".into()))?;
        if node_id <= 0 || generation == 0 {
            return Err(ReverseTunnelError::Handshake("invalid node_id or generation".into()));
        }

        let peer_vk = {
            let map = self.peer_keys.read().unwrap_or_else(|e| e.into_inner());
            map.get(&node_id).copied()
        }
        .ok_or_else(|| ReverseTunnelError::Handshake(format!("unknown peer node_id={node_id}")))?;

        peer_vk
            .verify(&ch[..77], &sig)
            .map_err(|_| ReverseTunnelError::Handshake("client ed25519 signature invalid".into()))?;
        self.nonce_guard
            .check_and_record(node_id, nonce, ts_unix, now_unix())
            .map_err(|e| ReverseTunnelError::Handshake(e.to_string()))?;

        // Generate ephemeral X25519 keypair and sign server hello bound to client hello hash.
        let mut sk_bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut sk_bytes);
        let s_sk = X25519StaticSecret::from(sk_bytes);
        let s_pk = X25519PublicKey::from(&s_sk);
        let shared = s_sk.diffie_hellman(&X25519PublicKey::from(c_pub_bytes));
        if shared.to_bytes().iter().all(|&b| b == 0) {
            return Err(ReverseTunnelError::Handshake("all-zero X25519 shared secret".into()));
        }

        let ch_hash = Sha256::digest(ch);
        let mut sign_input = Vec::with_capacity(11 + 32 + 8 + 32);
        sign_input.extend_from_slice(b"BRT2-HUB-v2");
        sign_input.extend_from_slice(&ch_hash);
        sign_input.extend_from_slice(&self.hub_node_id.to_be_bytes());
        sign_input.extend_from_slice(s_pk.as_bytes());
        let hub_sig = self.hub_priv_key.sign(&sign_input);

        let mut sh = [0u8; BRT2_SERVER_HELLO_LEN];
        sh[0..4].copy_from_slice(BRT2_MAGIC);
        sh[4] = version;
        sh[5..13].copy_from_slice(&self.hub_node_id.to_be_bytes());
        sh[13..45].copy_from_slice(s_pk.as_bytes());
        sh[45..109].copy_from_slice(&hub_sig.to_bytes());
        conn.write_all(&sh)
            .await
            .map_err(|e| ReverseTunnelError::Handshake(format!("write server hello: {e}")))?;
        conn.flush()
            .await
            .map_err(|e| ReverseTunnelError::Handshake(format!("flush server hello: {e}")))?;

        let (c2s_key, s2c_key) = derive_brt2_keys(shared.as_bytes(), &ch, &sh);
        // Hub sends with s2c_key and receives with c2s_key.
        Ok((node_id, generation, s2c_key, c2s_key, wants_binding))
    }

    async fn accept_one(
        self: Arc<Self>,
        conn: TcpStream,
        peer: std::net::SocketAddr,
        handshake_permit: Option<OwnedSemaphorePermit>,
    ) {
        self.accept_one_inner(FabricStream::Tcp(conn), peer, None, None, handshake_permit)
            .await;
    }

    /// Accepts an incoming BRT2 reverse-tunnel stream delivered over HarborFabric `passthrough_splice`
    /// trunk (via either default `unix://` UDS or loopback `tcp://` attachment), enforcing
    /// constant-time verification of the authenticated 32-byte channel binding `C` inside the
    /// encrypted BRT2 AEAD tunnel BEFORE releasing any HTTP/2 traffic (§5.2).
    pub async fn accept_trunk_connection(
        self: Arc<Self>,
        conn: FabricStream,
        peer: std::net::SocketAddr,
        expected_channel_binding: [u8; 32],
        stream_lease: Option<FabricStreamLease>,
    ) {
        let Ok(permit) = Arc::clone(&self.handshake_sem).try_acquire_owned() else {
            warn!("reverse_tunnel trunk handshake concurrency limit reached; dropping {peer}");
            return;
        };
        self.accept_one_inner(
            conn,
            peer,
            Some(expected_channel_binding),
            stream_lease,
            Some(permit),
        )
        .await;
    }

    /// Registers a terminal-local `AcceptPull` trunk service for `service_tag`
    /// (`mode: passthrough_splice`) and claims incoming BRT2 trunk flows with authenticated `C`
    /// channel-binding enforcement until `shutdown` fires.
    pub async fn run_trunk_accept_loop(
        self: Arc<Self>,
        fabric: Arc<FabricBridge>,
        service_tag: String,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let mut backoff = Duration::from_millis(200);
        let max_backoff = Duration::from_secs(5);

        loop {
            if *shutdown.borrow() {
                return;
            }
            let reg_req = RegisterTrunkServiceRequest {
                business_id: fabric.business_id().to_owned(),
                tenant_id: String::new(),
                service_tag: service_tag.clone(),
                local_target: TrunkLocalTarget::AcceptPull,
                permitted_modes: vec![TrunkProtectionMode::PassthroughSplice],
                max_lanes: 1,
                one_shot: false,
                ttl_secs: 60,
                authorization_ref: None,
            };
            let service_id = match fabric.register_trunk_service(&reg_req).await {
                Ok(resp) => {
                    backoff = Duration::from_millis(200);
                    info!(
                        service_tag = %resp.service_tag,
                        service_id = %resp.service_id,
                        "registered HarborFabric BRT2 AcceptPull trunk service"
                    );
                    resp.service_id
                }
                Err(e) => {
                    warn!(
                        service_tag = %service_tag,
                        error = %e,
                        "HarborFabric BRT2 trunk service registration deferred; retrying"
                    );
                    tokio::select! {
                        _ = shutdown.changed() => {
                            if *shutdown.borrow() { return; }
                        }
                        _ = tokio::time::sleep(backoff) => {
                            backoff = (backoff * 2).min(max_backoff);
                        }
                    }
                    continue;
                }
            };

            loop {
                if *shutdown.borrow() {
                    return;
                }
                let active_service_id = fabric
                    .active_trunk_service_id(&service_tag)
                    .await
                    .unwrap_or_else(|| service_id.clone());
                let accept_req = AcceptTrunkRequest {
                    business_id: fabric.business_id().to_owned(),
                    tenant_id: None,
                    service_id: active_service_id,
                    service_tag: service_tag.clone(),
                    flow_id: None,
                    wait_timeout_ms: 5_000,
                    authorization_ref: None,
                };
                let accept_fut = fabric.accept_trunk(
                    &accept_req,
                    std::time::Instant::now() + Duration::from_secs(7),
                );
                tokio::select! {
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() { return; }
                    }
                    res = accept_fut => {
                        match res {
                            Ok((dialed, accepted)) => {
                                if accepted.mode != TrunkProtectionMode::PassthroughSplice {
                                    warn!(
                                        flow_id = %accepted.flow_id,
                                        mode = ?accepted.mode,
                                        "rejecting BRT2 trunk flow with unexpected protection mode"
                                    );
                                    drop(dialed);
                                    continue;
                                }
                                match decode_channel_binding_hex(&accepted.channel_binding_hex) {
                                    Ok(expected_c) => {
                                        let peer = dialed
                                            .stream
                                            .peer_socket_addr()
                                            .unwrap_or_else(|| {
                                                std::net::SocketAddr::from(([127, 0, 0, 1], 0))
                                            });
                                        let hub = Arc::clone(&self);
                                        tokio::spawn(async move {
                                            hub.accept_trunk_connection(
                                                dialed.stream,
                                                peer,
                                                expected_c,
                                                dialed.stream_lease,
                                            )
                                            .await;
                                        });
                                    }
                                    Err(err) => {
                                        warn!(
                                            flow_id = %accepted.flow_id,
                                            error = %err,
                                            "rejecting BRT2 trunk flow with missing/malformed channel_binding_hex"
                                        );
                                        drop(dialed);
                                    }
                                }
                            }
                            Err(e) => {
                                if is_trunk_accept_idle_timeout(&e, &service_tag) {
                                    // Normal idle poll timeout (no incoming connection within 5s):
                                    // stay in accept loop instead of re-registering every 5s!
                                    continue;
                                } else if e.is_hard_deny() {
                                    warn!(
                                        service_tag = %service_tag,
                                        error = %e,
                                        "HarborFabric BRT2 trunk accept hard-denied; backing off"
                                    );
                                    tokio::select! {
                                        _ = shutdown.changed() => {
                                            if *shutdown.borrow() { return; }
                                        }
                                        _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                                    }
                                } else {
                                    // Genuine service-invalidated / stale generation / 503 overload /
                                    // transport error -> back off briefly and re-register cleanly.
                                    warn!(
                                        service_tag = %service_tag,
                                        error = %e,
                                        "HarborFabric BRT2 trunk accept invalidated; re-registering service"
                                    );
                                    tokio::select! {
                                        _ = shutdown.changed() => {
                                            if *shutdown.borrow() { return; }
                                        }
                                        _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                                    }
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    async fn accept_one_inner(
        self: Arc<Self>,
        mut conn: FabricStream,
        peer: std::net::SocketAddr,
        expected_binding: Option<[u8; 32]>,
        stream_lease: Option<FabricStreamLease>,
        handshake_permit: Option<OwnedSemaphorePermit>,
    ) {
        let _stream_lease = stream_lease;
        conn.tune_if_tcp();
        let (node_id, generation, tx_key, rx_key, wants_binding) = match tokio::time::timeout(
            self.handshake_wait,
            self.handshake_server(&mut conn, expected_binding.as_ref()),
        )
        .await
        {
            Ok(Ok(res)) => res,
            Ok(Err(e)) => {
                warn!("reverse_tunnel rejected {peer}: {e}");
                return;
            }
            Err(_) => {
                warn!("reverse_tunnel BRT2 handshake timeout from {peer}");
                return;
            }
        };

        let mut aead_stream = Brt2AeadStream::new(conn, tx_key, rx_key);
        if wants_binding {
            match tokio::time::timeout(
                self.handshake_wait,
                server_exchange_channel_binding(&mut aead_stream, expected_binding.as_ref()),
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    warn!("reverse_tunnel Fabric channel binding rejected node_id={node_id} peer={peer}: {e}");
                    return;
                }
                Err(_) => {
                    warn!("reverse_tunnel Fabric channel binding timeout node_id={node_id} peer={peer}");
                    return;
                }
            }
        }
        let mut h2_builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
        h2_builder
            .timer(TokioTimer::new())
            .keep_alive_interval(Duration::from_secs(20))
            .keep_alive_timeout(Duration::from_secs(10))
            .keep_alive_while_idle(true);

        let (sender, h2_conn) = match tokio::time::timeout(
            self.handshake_wait,
            h2_builder.handshake(TokioIo::new(aead_stream)),
        )
        .await
        {
            Ok(Ok(pair)) => pair,
            Ok(Err(e)) => {
                warn!("reverse_tunnel H2 handshake failed for node {node_id}: {e}");
                return;
            }
            Err(_) => {
                warn!("reverse_tunnel H2 handshake timeout for node {node_id} peer={peer}");
                return;
            }
        };
        // Release handshake concurrency permit once the tunnel session is established.
        drop(handshake_permit);

        let closed = Arc::new(AtomicBool::new(false));
        let close_notify = Arc::new(Notify::new());
        {
            let mut map = self.tunnels.write().unwrap_or_else(|e| e.into_inner());
            if let Some(cur) = map.get(&node_id) {
                if generation <= cur.generation {
                    warn!(
                        "reverse_tunnel stale gen for node {node_id}: got {generation} <= active {}",
                        cur.generation
                    );
                    return;
                }
                cur.closed.store(true, Ordering::Release);
                cur.close_notify.notify_waiters();
            }
            map.insert(
                node_id,
                TunnelEntry {
                    generation,
                    sender,
                    closed: Arc::clone(&closed),
                    close_notify: Arc::clone(&close_notify),
                },
            );
        }

        info!(
            "reverse_tunnel BRT2 encrypted session connected node_id={node_id} gen={generation} peer={peer}"
        );

        let me = Arc::clone(&self);
        // Latch cancellation before entering select so a concurrent replacement cannot miss notify_waiters().
        let notified = close_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if !closed.load(Ordering::Acquire) {
            tokio::select! {
                res = h2_conn => {
                    if let Err(e) = res {
                        warn!("reverse_tunnel H2 conn ended node_id={node_id}: {e}");
                    }
                }
                _ = notified => {}
            }
        }
        closed.store(true, Ordering::Release);
        me.unregister(node_id, generation);
    }
}

/// Outbound mutually-authenticated encrypted (`BRT2`) reverse-tunnel client running on
/// NAT/home Landing nodes (e.g. `legend-sg`, `houston-vm100`).
pub struct ReverseTunnelClient {
    node_id: i64,
    priv_key: SigningKey,
    hub_addr: String,
    hub_peer_node_id: RwLock<Option<String>>,
    peer_keys: RwLock<HashMap<i64, VerifyingKey>>,
    /// `None` means no authoritative hub allowlist has been pushed yet;
    /// `Some(set)` enforces strict membership (including `Some(empty)` rejecting retired hubs!).
    allowed_hub_node_ids: RwLock<Option<HashSet<i64>>>,
    generation: AtomicU64,
    connected: AtomicBool,
    fabric: Option<Arc<FabricBridge>>,
}

impl ReverseTunnelClient {
    pub fn new(
        node_id: i64,
        priv_key: SigningKey,
        hub_addr: String,
        peer_keys: HashMap<i64, VerifyingKey>,
    ) -> Arc<Self> {
        Self::new_with_fabric(node_id, priv_key, hub_addr, peer_keys, None)
    }

    pub fn new_with_fabric(
        node_id: i64,
        priv_key: SigningKey,
        hub_addr: String,
        peer_keys: HashMap<i64, VerifyingKey>,
        fabric: Option<Arc<FabricBridge>>,
    ) -> Arc<Self> {
        Self::new_with_fabric_peer(node_id, priv_key, hub_addr, None, peer_keys, fabric)
    }

    /// Constructs a `ReverseTunnelClient` with an explicit remote HarborFabric hub `peer_node_id`
    /// used when dialing via `FabricTransportIntent::TrunkOpaque` (§5.2).
    pub fn new_with_fabric_peer(
        node_id: i64,
        priv_key: SigningKey,
        hub_addr: String,
        hub_peer_node_id: Option<String>,
        peer_keys: HashMap<i64, VerifyingKey>,
        fabric: Option<Arc<FabricBridge>>,
    ) -> Arc<Self> {
        // Seed initial generation from current unix milliseconds so restarts ALWAYS
        // produce a strictly higher generation than any previous process run!
        let seed_gen = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(1)
            .max(1);
        Arc::new(Self {
            node_id,
            priv_key,
            hub_addr,
            hub_peer_node_id: RwLock::new(hub_peer_node_id),
            peer_keys: RwLock::new(peer_keys),
            allowed_hub_node_ids: RwLock::new(None),
            generation: AtomicU64::new(seed_gen),
            connected: AtomicBool::new(false),
            fabric,
        })
    }

    pub fn set_hub_peer_node_id(&self, peer_node_id: Option<String>) {
        *self
            .hub_peer_node_id
            .write()
            .unwrap_or_else(|e| e.into_inner()) = peer_node_id;
    }

    pub fn update_peer_keys(&self, updates: HashMap<i64, VerifyingKey>) {
        let mut map = self.peer_keys.write().unwrap_or_else(|e| e.into_inner());
        *map = updates;
    }

    /// Replaces the authoritative set of BRT2 hub node IDs accepted during `ServerHello`
    /// verification. An empty `HashSet` explicitly clears all previously authorized hubs so
    /// retired hubs are rejected fail-closed.
    pub fn update_allowed_hub_node_ids(&self, allowed: HashSet<i64>) {
        let filtered: HashSet<i64> = allowed
            .into_iter()
            .filter(|&id| id > 0 && id != self.node_id)
            .collect();
        *self
            .allowed_hub_node_ids
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(filtered);
    }

    pub fn allowed_hub_node_ids(&self) -> HashSet<i64> {
        self.allowed_hub_node_ids
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .unwrap_or_default()
    }

    pub fn has_authoritative_allowed_hubs(&self) -> bool {
        self.allowed_hub_node_ids
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Acquire)
    }

    pub async fn run<S>(
        self: Arc<Self>,
        service: S,
        mut shutdown: watch::Receiver<bool>,
    ) where
        S: Service<Request<Incoming>, Response = Response<EdgeBody>, Error = std::convert::Infallible>
            + Clone
            + Send
            + Sync
            + 'static,
        S::Future: Send + 'static,
    {
        let base_backoff = Duration::from_millis(200);
        let max_backoff = Duration::from_secs(10);
        let mut backoff = base_backoff;
        let mut fast_retry_available = true;

        loop {
            if *shutdown.borrow() {
                return;
            }
            let sleep_override = match self.connect_once(service.clone(), shutdown.clone()).await {
                ConnectOutcome::SessionEnded => {
                    backoff = base_backoff;
                    fast_retry_available = true;
                    None
                }
                ConnectOutcome::SessionError(e) => {
                    warn!("reverse_tunnel session {} ended: {e:#}", self.hub_addr);
                    backoff = base_backoff;
                    fast_retry_available = true;
                    None
                }
                ConnectOutcome::EarlyFabricDrop { err, feedback } => {
                    warn!(
                        "reverse_tunnel early HarborFabric upstream drop {} error: {err:#}",
                        self.hub_addr
                    );
                    if fast_retry_available
                        && feedback == EarlyDropFeedback::FastRetryRecommended
                    {
                        fast_retry_available = false;
                        Some(fast_retry_delay())
                    } else {
                        None
                    }
                }
                ConnectOutcome::DialOrHandshakeError(e) => {
                    warn!("reverse_tunnel dial {} error: {e:#}", self.hub_addr);
                    None
                }
            };
            if *shutdown.borrow() {
                return;
            }
            if let Some(delay) = sleep_override {
                tokio::select! {
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() { return; }
                    }
                    _ = tokio::time::sleep(delay) => {}
                }
                continue;
            }
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() { return; }
                }
                _ = tokio::time::sleep(backoff) => {
                    backoff = (backoff * 2).min(max_backoff);
                }
            }
        }
    }

    async fn connect_once<S>(
        &self,
        service: S,
        mut shutdown: watch::Receiver<bool>,
    ) -> ConnectOutcome
    where
        S: Service<Request<Incoming>, Response = Response<EdgeBody>, Error = std::convert::Infallible>
            + Clone
            + Send
            + Sync
            + 'static,
        S::Future: Send + 'static,
    {
        // Fail closed until we hold at least one authenticated hub public key (from config or Central HTTPS heartbeat).
        if self
            .peer_keys
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty()
        {
            return ConnectOutcome::DialOrHandshakeError(anyhow::anyhow!(
                "waiting for peer public keys before BRT2 dial"
            ));
        }

        let explicit_hub_peer = self
            .hub_peer_node_id
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let intent = self
            .fabric
            .as_deref()
            .map(|fb| fb.resolve_trunk_brt2_intent(explicit_hub_peer.as_deref(), &self.hub_addr))
            .unwrap_or(FabricTransportIntent::ExistingRoute);
        let target_node_id = intent
            .peer_and_service()
            .map(|(peer, _)| peer)
            .unwrap_or("berth-rev-hub");
        let route_id = make_intent_route_id(
            &format!("berth-rev-hub-{}", self.node_id),
            target_node_id,
            &self.hub_addr,
            LinkDirection::Unidirectional,
            NetworkScope::ReverseTunnel,
            &intent,
        );
        let dialed = match dial_stream_with_intent_tracked(
            self.fabric.as_deref(),
            &route_id,
            target_node_id,
            &self.hub_addr,
            LinkDirection::Unidirectional,
            NetworkScope::ReverseTunnel,
            &intent,
            None,
            Duration::from_secs(10),
        )
        .await
        {
            Ok(d) => d,
            Err(e) => return ConnectOutcome::DialOrHandshakeError(e.into()),
        };
        let expected_channel_binding = if dialed.is_trunk() {
            match dialed.trunk_channel_binding_bytes() {
                Some(Ok(c)) => Some(c),
                Some(Err(err)) => {
                    return ConnectOutcome::DialOrHandshakeError(anyhow::anyhow!(
                        "BRT2 trunk-opaque flow missing/malformed channel_binding_hex: {err}"
                    ));
                }
                None => {
                    return ConnectOutcome::DialOrHandshakeError(anyhow::anyhow!(
                        "BRT2 trunk-opaque flow missing Fabric channel binding context"
                    ));
                }
            }
        } else if self
            .fabric
            .as_deref()
            .is_some_and(|fb| fb.trunk_require_channel_binding())
        {
            return ConnectOutcome::DialOrHandshakeError(anyhow::anyhow!(
                "BRT2 trunk channel binding required by policy, refusing non-trunk fallback"
            ));
        } else {
            None
        };
        let brt2_version = if expected_channel_binding.is_some() {
            BRT2_VERSION_TRUNK_BOUND
        } else {
            BRT2_VERSION
        };
        let fabric_route = dialed.fabric_route;
        let stream_lease = dialed.stream_lease;
        let connected_at = dialed.connected_at;
        let mut conn = dialed.stream;

        let gen_id = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        let mut sk_bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut sk_bytes);
        let c_sk = X25519StaticSecret::from(sk_bytes);
        let c_pk = X25519PublicKey::from(&c_sk);
        let mut nonce = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let ts = now_unix();

        let mut ch = [0u8; BRT2_CLIENT_HELLO_LEN];
        ch[0..4].copy_from_slice(BRT2_MAGIC);
        ch[4] = brt2_version;
        ch[5..13].copy_from_slice(&self.node_id.to_be_bytes());
        ch[13..21].copy_from_slice(&gen_id.to_be_bytes());
        ch[21..29].copy_from_slice(&ts.to_be_bytes());
        ch[29..45].copy_from_slice(&nonce);
        ch[45..77].copy_from_slice(c_pk.as_bytes());
        let c_sig = self.priv_key.sign(&ch[..77]);
        ch[77..141].copy_from_slice(&c_sig.to_bytes());

        let write_res = tokio::time::timeout(Duration::from_secs(10), async {
            conn.write_all(&ch).await?;
            conn.flush().await
        })
        .await;
        match write_res {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                drop(conn);
                drop(stream_lease);
                return self
                    .classify_pre_handshake_drop(
                        anyhow::Error::from(e),
                        fabric_route.as_ref(),
                        connected_at,
                    )
                    .await;
            }
            Err(e) => {
                drop(conn);
                drop(stream_lease);
                return self
                    .classify_pre_handshake_drop(
                        anyhow::Error::from(e),
                        fabric_route.as_ref(),
                        connected_at,
                    )
                    .await;
            }
        }

        let mut sh = [0u8; BRT2_SERVER_HELLO_LEN];
        match tokio::time::timeout(Duration::from_secs(10), conn.read_exact(&mut sh)).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                drop(conn);
                drop(stream_lease);
                return self
                    .classify_pre_handshake_drop(
                        anyhow::Error::from(e),
                        fabric_route.as_ref(),
                        connected_at,
                    )
                    .await;
            }
            Err(e) => {
                drop(conn);
                drop(stream_lease);
                return self
                    .classify_pre_handshake_drop(
                        anyhow::Error::from(e),
                        fabric_route.as_ref(),
                        connected_at,
                    )
                    .await;
            }
        }
        if &sh[0..4] != BRT2_MAGIC || sh[4] != brt2_version {
            return ConnectOutcome::DialOrHandshakeError(anyhow::anyhow!(
                "invalid BRT2 server hello magic/version"
            ));
        }
        let hub_node_id = i64::from_be_bytes(sh[5..13].try_into().unwrap());
        if hub_node_id <= 0 || hub_node_id == self.node_id {
            return ConnectOutcome::DialOrHandshakeError(anyhow::anyhow!(
                "invalid BRT2 hub node_id={hub_node_id}"
            ));
        }
        {
            let allowed = self
                .allowed_hub_node_ids
                .read()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(ref set) = *allowed
                && !set.contains(&hub_node_id)
            {
                return ConnectOutcome::DialOrHandshakeError(anyhow::anyhow!(
                    "unauthorized BRT2 hub node_id={hub_node_id} (not in allowed hub set)"
                ));
            }
        }
        let mut s_pub_bytes = [0u8; 32];
        s_pub_bytes.copy_from_slice(&sh[13..45]);
        let hub_sig = match Signature::from_slice(&sh[45..109]) {
            Ok(s) => s,
            Err(_) => {
                return ConnectOutcome::DialOrHandshakeError(anyhow::anyhow!(
                    "malformed hub ed25519 signature"
                ));
            }
        };

        let Some(hub_vk) = ({
            let map = self.peer_keys.read().unwrap_or_else(|e| e.into_inner());
            map.get(&hub_node_id).copied()
        }) else {
            return ConnectOutcome::DialOrHandshakeError(anyhow::anyhow!(
                "untrusted BRT2 hub node_id={hub_node_id}"
            ));
        };

        let ch_hash = Sha256::digest(ch);
        let mut sign_input = Vec::with_capacity(11 + 32 + 8 + 32);
        sign_input.extend_from_slice(b"BRT2-HUB-v2");
        sign_input.extend_from_slice(&ch_hash);
        sign_input.extend_from_slice(&hub_node_id.to_be_bytes());
        sign_input.extend_from_slice(&s_pub_bytes);
        if hub_vk.verify(&sign_input, &hub_sig).is_err() {
            return ConnectOutcome::DialOrHandshakeError(anyhow::anyhow!(
                "BRT2 hub ed25519 signature verification failed"
            ));
        }

        let shared = c_sk.diffie_hellman(&X25519PublicKey::from(s_pub_bytes));
        if shared.to_bytes().iter().all(|&b| b == 0) {
            return ConnectOutcome::DialOrHandshakeError(anyhow::anyhow!(
                "all-zero X25519 shared secret"
            ));
        }
        let (c2s_key, s2c_key) = derive_brt2_keys(shared.as_bytes(), &ch, &sh);
        // Client sends with c2s_key and receives with s2c_key.
        let mut aead_stream = Brt2AeadStream::new(conn, c2s_key, s2c_key);
        if let Some(ref local_c) = expected_channel_binding {
            match tokio::time::timeout(
                Duration::from_secs(10),
                client_exchange_channel_binding(&mut aead_stream, local_c),
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    return ConnectOutcome::DialOrHandshakeError(anyhow::anyhow!(
                        "BRT2 Fabric channel binding verification failed: {e}"
                    ));
                }
                Err(_) => {
                    return ConnectOutcome::DialOrHandshakeError(anyhow::anyhow!(
                        "BRT2 Fabric channel binding verification timed out"
                    ));
                }
            }
        }

        self.connected.store(true, Ordering::Release);
        info!(
            "reverse_tunnel BRT2 encrypted session established to {} (hub_node_id={} node_id={} gen={})",
            self.hub_addr, hub_node_id, self.node_id, gen_id
        );

        let mut h2_srv = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
        h2_srv
            .timer(TokioTimer::new())
            .keep_alive_interval(Some(Duration::from_secs(20)))
            .keep_alive_timeout(Duration::from_secs(10));

        let _stream_lease = stream_lease;
        let conn_fut = h2_srv.serve_connection(TokioIo::new(aead_stream), service);
        tokio::select! {
            res = conn_fut => {
                self.connected.store(false, Ordering::Release);
                if let Err(e) = res {
                    return ConnectOutcome::SessionError(anyhow::anyhow!("h2 serve ended: {e}"));
                }
            }
            _ = shutdown.changed() => {
                self.connected.store(false, Ordering::Release);
            }
        }
        ConnectOutcome::SessionEnded
    }

    async fn classify_pre_handshake_drop(
        &self,
        err: anyhow::Error,
        fabric_route: Option<&FabricRouteInstance>,
        connected_at: std::time::Instant,
    ) -> ConnectOutcome {
        if let (Some(fb), Some(instance)) = (self.fabric.as_deref(), fabric_route)
            && connected_at.elapsed() < crate::fabric::EARLY_UPSTREAM_DROP_WINDOW
        {
            let feedback = fb.report_early_upstream_drop(instance).await;
            return ConnectOutcome::EarlyFabricDrop { err, feedback };
        }
        ConnectOutcome::DialOrHandshakeError(err)
    }
}

enum ConnectOutcome {
    SessionEnded,
    SessionError(anyhow::Error),
    EarlyFabricDrop {
        err: anyhow::Error,
        feedback: EarlyDropFeedback,
    },
    DialOrHandshakeError(anyhow::Error),
}

fn fast_retry_delay() -> Duration {
    let jitter_ms = u64::from(rand::rngs::OsRng.next_u32() % 31);
    Duration::from_millis(100 + jitter_ms)
}

fn is_hub_capable_role(role: &str) -> bool {
    matches!(
        role.trim().to_ascii_lowercase().as_str(),
        "transit" | "ingress_relay" | "ingress" | "hub" | "compat"
    )
}

fn extract_host_from_addr(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .split('/')
        .next()
        .unwrap_or("")
        .trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let end = rest.find(']')?;
        return Some(rest[..end].to_ascii_lowercase());
    }
    if let Some((host, _port)) = trimmed.rsplit_once(':') {
        if !host.is_empty() && !host.contains(':') {
            return Some(host.to_ascii_lowercase());
        }
    }
    Some(trimmed.to_ascii_lowercase())
}

/// Resolves persistent hub node IDs from HarborFabric configuration
/// (`trunk_hub_peer_node_id` + `trunk_peer_map`), excluding non-positive IDs and `self_node_id`.
pub fn derive_fabric_hub_node_ids(
    self_node_id: i64,
    trunk_hub_peer_node_id: Option<&str>,
    trunk_peer_map: &BTreeMap<String, String>,
) -> Vec<i64> {
    let Some(hub_peer) = trunk_hub_peer_node_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return Vec::new();
    };
    let mut ids: Vec<i64> = trunk_peer_map
        .iter()
        .filter(|(_, v)| v.trim() == hub_peer)
        .filter_map(|(k, _)| k.trim().parse::<i64>().ok())
        .filter(|&id| id > 0 && id != self_node_id)
        .collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

/// Derives the authorized set of BRT2 hub node IDs for `ReverseTunnelClient`:
/// 1. Explicit operator-pinned `explicit_hub_ids` (if non-empty) take highest precedence.
/// 2. Persistent HarborFabric-derived `fabric_hub_ids` (`trunk_hub_peer_node_id` via
///    `trunk_peer_map`, if non-empty) take precedence over heartbeat `peer_roles` and
///    `probe_targets` inference so heartbeats never wipe out the configured Fabric hub.
/// 3. Explicit `peer_roles` map from Central (if provided): keeps peers with `transit`/`ingress`/
///    `hub`/`compat` roles, excluding pure NAT landing peers.
/// 4. Direct-reachable `probe_targets` from Central (which already exclude `reverse_tunnel` NAT
///    landing peers!):
///    - If any target carries `roles`, filter to hub-capable roles.
///    - Else if `hub_addr` specifies a literal IP matching one or more `probe_targets`, pin to
///      those matching hub node IDs.
///    - Else accept all active direct `probe_targets` node IDs (never NAT landing-only peers).
pub fn derive_allowed_hub_node_ids(
    self_node_id: i64,
    hub_addr: &str,
    explicit_hub_ids: &[i64],
    fabric_hub_ids: &[i64],
    peer_roles: Option<&HashMap<i64, Vec<String>>>,
    probe_targets: &[ProbeTarget],
) -> HashSet<i64> {
    if !explicit_hub_ids.is_empty() {
        return explicit_hub_ids
            .iter()
            .copied()
            .filter(|&id| id > 0 && id != self_node_id)
            .collect();
    }
    if !fabric_hub_ids.is_empty() {
        let pinned_fabric: HashSet<i64> = fabric_hub_ids
            .iter()
            .copied()
            .filter(|&id| id > 0 && id != self_node_id)
            .collect();
        if !pinned_fabric.is_empty() {
            return pinned_fabric;
        }
    }
    if let Some(roles_map) = peer_roles {
        return roles_map
            .iter()
            .filter(|&(&id, roles)| {
                id > 0 && id != self_node_id && roles.iter().any(|r| is_hub_capable_role(r))
            })
            .map(|(&id, _)| id)
            .collect();
    }
    if probe_targets.is_empty() {
        return HashSet::new();
    }
    if probe_targets.iter().any(|t| !t.roles.is_empty()) {
        let role_filtered: HashSet<i64> = probe_targets
            .iter()
            .filter(|t| {
                t.node_id > 0
                    && t.node_id != self_node_id
                    && t.roles.iter().any(|r| is_hub_capable_role(r))
            })
            .map(|t| t.node_id)
            .collect();
        if !role_filtered.is_empty() {
            return role_filtered;
        }
    }
    if let Some(hub_host) = extract_host_from_addr(hub_addr) {
        if hub_host.parse::<IpAddr>().is_ok() {
            let ip_matched: HashSet<i64> = probe_targets
                .iter()
                .filter(|t| {
                    t.node_id > 0
                        && t.node_id != self_node_id
                        && extract_host_from_addr(&t.addr).as_deref() == Some(hub_host.as_str())
                })
                .map(|t| t.node_id)
                .collect();
            if !ip_matched.is_empty() {
                return ip_matched;
            }
        }
    }
    probe_targets
        .iter()
        .filter(|t| t.node_id > 0 && t.node_id != self_node_id)
        .map(|t| t.node_id)
        .collect()
}

/// Returns `true` when `err` from `FabricBridge::accept_trunk` represents a normal idle long-poll
/// timeout (no incoming connection within `wait_timeout_ms`), so `run_trunk_accept_loop` keeps
/// polling without churning `register_trunk_service` every 5 seconds.
pub(crate) fn is_trunk_accept_idle_timeout(err: &FabricTrunkError, service_tag: &str) -> bool {
    match err {
        FabricTrunkError::AuthorizedFallback {
            code: Some(TrunkErrorCode::TrunkUnavailable | TrunkErrorCode::ServiceUnavailable),
            reason,
        } => {
            let lower = reason.trim().to_ascii_lowercase();
            let exact_idle = format!("service_unavailable: {}", service_tag.to_ascii_lowercase());
            lower == "trunk accept deadline expired"
                || lower == "post /v1/trunk/accept timed out"
                || lower == "accept wait timed out"
                || lower.starts_with("accept_idle_timeout:")
                || lower == exact_idle
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::{BodyExt, Full};

    #[derive(Clone)]
    struct DummyService;

    impl Service<Request<Incoming>> for DummyService {
        type Response = Response<EdgeBody>;
        type Error = std::convert::Infallible;
        type Future = std::future::Ready<Result<Self::Response, Self::Error>>;

        fn call(&self, _req: Request<Incoming>) -> Self::Future {
            let body: EdgeBody = Full::new(Bytes::from_static(b"ok"))
                .map_err(|never| match never {})
                .boxed();
            std::future::ready(Ok(Response::new(body)))
        }
    }

    fn dummy_service() -> DummyService {
        DummyService
    }

    #[test]
    fn trunk_accept_idle_timeout_classifier_distinguishes_idle_timeout_from_invalidation() {
        assert!(is_trunk_accept_idle_timeout(
            &FabricTrunkError::AuthorizedFallback {
                code: Some(TrunkErrorCode::TrunkUnavailable),
                reason: "accept wait timed out".into(),
            },
            "berth.brt2",
        ));
        assert!(is_trunk_accept_idle_timeout(
            &FabricTrunkError::AuthorizedFallback {
                code: Some(TrunkErrorCode::TrunkUnavailable),
                reason: "POST /v1/trunk/accept timed out".into(),
            },
            "berth.brt2",
        ));
        assert!(is_trunk_accept_idle_timeout(
            &FabricTrunkError::AuthorizedFallback {
                code: Some(TrunkErrorCode::TrunkUnavailable),
                reason: "trunk accept deadline expired".into(),
            },
            "berth.brt2",
        ));
        assert!(is_trunk_accept_idle_timeout(
            &FabricTrunkError::AuthorizedFallback {
                code: Some(TrunkErrorCode::ServiceUnavailable),
                reason: "accept_idle_timeout: service_unavailable: berth.brt2".into(),
            },
            "berth.brt2",
        ));
        assert!(is_trunk_accept_idle_timeout(
            &FabricTrunkError::AuthorizedFallback {
                code: Some(TrunkErrorCode::TrunkUnavailable),
                reason: "service_unavailable: berth.brt2".into(),
            },
            "berth.brt2",
        ));
        assert!(!is_trunk_accept_idle_timeout(
            &FabricTrunkError::AuthorizedFallback {
                code: Some(TrunkErrorCode::ServiceUnavailable),
                reason: "service_unavailable: daemon overloaded".into(),
            },
            "berth.brt2",
        ));
        assert!(!is_trunk_accept_idle_timeout(
            &FabricTrunkError::AuthorizedFallback {
                code: Some(TrunkErrorCode::ServiceUnavailable),
                reason: "service_unavailable: upstream timeout".into(),
            },
            "berth.brt2",
        ));
        assert!(!is_trunk_accept_idle_timeout(
            &FabricTrunkError::AuthorizedFallback {
                code: Some(TrunkErrorCode::ServiceUnavailable),
                reason: "service_not_found: service_unavailable: tsvc-2".into(),
            },
            "berth.brt2",
        ));
        assert!(!is_trunk_accept_idle_timeout(
            &FabricTrunkError::StaleGeneration {
                reason: "stale_generation".into(),
            },
            "berth.brt2",
        ));
        assert!(!is_trunk_accept_idle_timeout(
            &FabricTrunkError::AuthorizedFallback {
                code: Some(TrunkErrorCode::ServiceUnavailable),
                reason: "service_not_found".into(),
            },
            "berth.brt2",
        ));
        assert!(!is_trunk_accept_idle_timeout(
            &FabricTrunkError::AuthorizedFallback {
                code: Some(TrunkErrorCode::TrunkUnavailable),
                reason: "service `berth.brt2` not found or expired".into(),
            },
            "berth.brt2",
        ));
        assert!(!is_trunk_accept_idle_timeout(
            &FabricTrunkError::AuthorizedFallback {
                code: Some(TrunkErrorCode::TrunkUnavailable),
                reason: "HTTP 404 (invalid_service): invalid service".into(),
            },
            "berth.brt2",
        ));
        assert!(!is_trunk_accept_idle_timeout(
            &FabricTrunkError::AuthorizedFallback {
                code: Some(TrunkErrorCode::TrunkUnavailable),
                reason: "connection refused".into(),
            },
            "berth.brt2",
        ));
    }

    #[test]
    fn derive_allowed_hub_node_ids_retains_hubs_from_peer_roles_when_probe_targets_empty() {
        let mut peer_roles = HashMap::new();
        peer_roles.insert(5, vec!["ingress_relay".to_string(), "transit".to_string()]);
        peer_roles.insert(8, vec!["ingress_relay".to_string(), "landing".to_string()]);
        peer_roles.insert(14, vec!["landing".to_string()]);
        let allowed = derive_allowed_hub_node_ids(15, "", &[], &[], Some(&peer_roles), &[]);
        assert!(allowed.contains(&5), "hub 5 must stay authorized via peer_roles");
        assert!(allowed.contains(&8), "hub 8 must stay authorized via peer_roles");
        assert!(!allowed.contains(&14), "pure landing node must not be authorized as hub");
        assert!(!allowed.contains(&15), "self must not be authorized as hub");
    }

    #[test]
    fn derive_allowed_hub_node_ids_pins_hubs_and_excludes_nat_landing_peers() {
        let targets = vec![
            ProbeTarget {
                node_id: 5,
                node_name: "hyonix-hk".into(),
                addr: "103.131.130.148:19443".into(),
                roles: vec![],
            },
            ProbeTarget {
                node_id: 7,
                node_name: "hyonix-sg".into(),
                addr: "103.131.130.149:19443".into(),
                roles: vec![],
            },
        ];

        // 1) Explicit hub IDs override everything and exclude self_node_id.
        let explicit = derive_allowed_hub_node_ids(10, "103.131.130.148:19445", &[7, 10], &[5], None, &targets);
        assert_eq!(explicit, HashSet::from([7]));

        // 2) Persistent Fabric-derived hub IDs survive heartbeats with empty/None peer_roles
        //    and unrelated probe_targets, never letting probe inference overwrite the Fabric hub!
        let trunk_map = BTreeMap::from([
            ("5".to_string(), "hf-hub-hk".to_string()),
            ("10".to_string(), "hf-hub-hk".to_string()), // self_node_id excluded
            ("9".to_string(), "hf-other".to_string()),
        ]);
        let fabric_ids = derive_fabric_hub_node_ids(10, Some("hf-hub-hk"), &trunk_map);
        assert_eq!(fabric_ids, vec![5]);
        let empty_roles: HashMap<i64, Vec<String>> = HashMap::new();
        let other_targets = vec![ProbeTarget {
            node_id: 7,
            node_name: "hyonix-sg".into(),
            addr: "103.131.130.149:19443".into(),
            roles: vec!["transit".into()],
        }];
        assert_eq!(
            derive_allowed_hub_node_ids(10, "103.131.130.149:19445", &[], &fabric_ids, None, &other_targets),
            HashSet::from([5]),
            "heartbeat with None peer_roles must preserve Fabric-derived hub ID"
        );
        assert_eq!(
            derive_allowed_hub_node_ids(
                10,
                "103.131.130.149:19445",
                &[],
                &fabric_ids,
                Some(&empty_roles),
                &other_targets
            ),
            HashSet::from([5]),
            "heartbeat with empty peer_roles must preserve Fabric-derived hub ID"
        );

        // 3) Literal IP hub_addr pins to the matching transit node ID when no explicit/Fabric hub is set.
        let ip_pinned = derive_allowed_hub_node_ids(10, "103.131.130.148:19445", &[], &[], None, &targets);
        assert_eq!(ip_pinned, HashSet::from([5]));

        // 4) Hostname hub_addr accepts direct non-reverse_tunnel probe_targets (never NAT landing node 15).
        let dns_allowed = derive_allowed_hub_node_ids(10, "hub.example.com:19445", &[], &[], None, &targets);
        assert_eq!(dns_allowed, HashSet::from([5, 7]));
        assert!(!dns_allowed.contains(&15));

        // 5) Explicit peer_roles filters strictly to transit/ingress/hub/compat peers (never landing-only).
        let roles_map = HashMap::from([
            (5, vec!["ingress_relay".into(), "transit".into()]),
            (15, vec!["landing".into()]),
        ]);
        let role_allowed =
            derive_allowed_hub_node_ids(10, "hub.example.com:19445", &[], &[], Some(&roles_map), &targets);
        assert_eq!(role_allowed, HashSet::from([5]));

        // 6) Authoritative empty peer_roles map clears allowed hubs instead of falling back to probe_targets.
        let retired_empty_roles: HashMap<i64, Vec<String>> = HashMap::new();
        let cleared = derive_allowed_hub_node_ids(
            10,
            "103.131.130.148:19445",
            &[],
            &[],
            Some(&retired_empty_roles),
            &targets,
        );
        assert!(
            cleared.is_empty(),
            "authoritative empty peer_roles map must not fall back to probe_targets inference"
        );
    }

    #[tokio::test]
    async fn reverse_tunnel_client_rejects_unauthorized_nat_landing_peer_key_impersonating_hub() {
        let client_sk = SigningKey::from_bytes(&[1u8; 32]);
        let legit_hub_sk = SigningKey::from_bytes(&[2u8; 32]);
        let rogue_landing_sk = SigningKey::from_bytes(&[3u8; 32]);

        let mut peer_keys = HashMap::new();
        peer_keys.insert(10, client_sk.verifying_key());
        peer_keys.insert(5, legit_hub_sk.verifying_key());
        peer_keys.insert(15, rogue_landing_sk.verifying_key()); // NAT landing peer key in cluster map!

        // Spin up a rogue hub using NAT landing peer #15's valid Ed25519 key!
        let rogue_hub = ReverseTunnelHub::new(15, rogue_landing_sk, peer_keys.clone());
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        let hub_task = tokio::spawn({
            let h = Arc::clone(&rogue_hub);
            async move { h.serve_listener(ln, stop_rx).await }
        });

        let client = ReverseTunnelClient::new(10, client_sk.clone(), addr.to_string(), peer_keys.clone());
        // Pin allowed hubs to legitimate transit node #5 only!
        client.update_allowed_hub_node_ids(HashSet::from([5]));

        let (_c_stop_tx, c_stop_rx) = watch::channel(false);
        match client.connect_once(dummy_service(), c_stop_rx).await {
            ConnectOutcome::DialOrHandshakeError(e) => {
                assert!(
                    e.to_string().contains("unauthorized BRT2 hub node_id=15"),
                    "expected hub pinning rejection, got: {e}"
                );
            }
            _ => panic!("client MUST reject rogue NAT landing peer impersonating hub"),
        }
        assert!(!client.is_connected());
        let _ = stop_tx.send(true);
        let _ = hub_task.await;

        // Now connect to legitimate transit hub #5 (in allowed_hub_node_ids = {5}) -> MUST succeed!
        let legit_hub = ReverseTunnelHub::new(5, legit_hub_sk, peer_keys.clone());
        let legit_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let legit_addr = legit_ln.local_addr().unwrap();
        let (legit_stop_tx, legit_stop_rx) = watch::channel(false);
        let legit_task = tokio::spawn({
            let h = Arc::clone(&legit_hub);
            async move { h.serve_listener(legit_ln, legit_stop_rx).await }
        });
        let client_ok = ReverseTunnelClient::new(10, client_sk, legit_addr.to_string(), peer_keys);
        client_ok.update_allowed_hub_node_ids(HashSet::from([5]));
        let (ok_stop_tx, ok_stop_rx) = watch::channel(false);
        let c_task = tokio::spawn({
            let c = Arc::clone(&client_ok);
            async move { c.run(dummy_service(), ok_stop_rx).await }
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while !client_ok.is_connected() {
            assert!(
                std::time::Instant::now() < deadline,
                "client must connect to authorized transit hub #5"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(legit_hub.connected_node_ids(), vec![10]);
        let _ = ok_stop_tx.send(true);
        let _ = legit_stop_tx.send(true);
        let _ = c_task.await;
        let _ = legit_task.await;
    }

    #[tokio::test]
    async fn reverse_tunnel_hub_enforces_handshake_timeout_and_accept_semaphore() {
        let hub_sk = SigningKey::from_bytes(&[5u8; 32]);
        let hub = Arc::new(ReverseTunnelHub {
            hub_node_id: 5,
            hub_priv_key: hub_sk,
            peer_keys: RwLock::new(HashMap::new()),
            nonce_guard: NonceGuard::default_guard(),
            tunnels: RwLock::new(HashMap::new()),
            handshake_wait: Duration::from_millis(150),
            handshake_sem: Arc::new(Semaphore::new(2)),
            require_trunk_binding: AtomicBool::new(false),
        });

        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        let hub_task = tokio::spawn({
            let h = Arc::clone(&hub);
            async move { h.serve_listener(ln, stop_rx).await }
        });

        // 1) Open 2 stalled connections occupying all 2 handshake permits.
        let mut s1 = TcpStream::connect(addr).await.unwrap();
        let mut s2 = TcpStream::connect(addr).await.unwrap();
        let wait_permits = std::time::Instant::now() + Duration::from_secs(1);
        while hub.handshake_sem.available_permits() != 0 {
            assert!(std::time::Instant::now() < wait_permits);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        // 2) 3rd connection MUST be shed immediately by the accept concurrency semaphore (before 150ms timeout).
        let mut s3 = TcpStream::connect(addr).await.unwrap();
        let mut buf3 = [0u8; 16];
        let shed_start = std::time::Instant::now();
        let res3 = tokio::time::timeout(Duration::from_millis(100), s3.read(&mut buf3))
            .await
            .expect("3rd connection must be dropped immediately when handshake semaphore is saturated");
        assert!(matches!(res3, Ok(0) | Err(_)), "expected immediate EOF/reset on shed connection");
        assert!(shed_start.elapsed() < Duration::from_millis(100));

        // 3) Stalled s1 & s2 MUST time out within handshake_wait and release all permits back to 2.
        let mut buf = [0u8; 16];
        let eof1 = tokio::time::timeout(Duration::from_secs(2), s1.read(&mut buf))
            .await
            .expect("s1 must time out");
        let eof2 = tokio::time::timeout(Duration::from_secs(2), s2.read(&mut buf))
            .await
            .expect("s2 must time out");
        assert!(matches!(eof1, Ok(0) | Err(_)));
        assert!(matches!(eof2, Ok(0) | Err(_)));
        let wait_restore = std::time::Instant::now() + Duration::from_secs(1);
        while hub.handshake_sem.available_permits() != 2 {
            assert!(std::time::Instant::now() < wait_restore);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        // 4) Verify timeout wraps hyper H2 client handshake cleanly when underlying I/O stalls on flush.
        let (client_io, _stalled_peer) = tokio::io::duplex(4);
        let h2_builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
        let h2_res = tokio::time::timeout(
            Duration::from_millis(80),
            async move {
                let (_sender, conn) = h2_builder
                    .handshake::<_, EdgeBody>(TokioIo::new(client_io))
                    .await?;
                conn.await
            },
        )
        .await;
        assert!(h2_res.is_err(), "stalled H2 connection must be bounded by timeout");

        let _ = stop_tx.send(true);
        let _ = hub_task.await;
    }
}
