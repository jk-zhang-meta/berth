use std::collections::HashMap;
use std::io;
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
use tokio::sync::{Notify, watch};
use tracing::{info, warn};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

use crate::config::normalize_listen_addr;
use crate::fabric::{
    EarlyDropFeedback, FabricBridge, FabricRouteInstance, FabricStream, FabricStreamLease,
    FabricTransportIntent, ct_eq_32, decode_channel_binding_hex, dial_stream_with_intent_tracked,
    make_intent_route_id,
};
use crate::proto::{NonceGuard, now_unix};
use fabric_proto::{
    AcceptTrunkRequest, LinkDirection, NetworkScope, RegisterTrunkServiceRequest,
    TrunkLocalTarget, TrunkProtectionMode,
};

pub type EdgeBody = BoxBody<Bytes, hyper::Error>;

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
        mut shutdown: watch::Receiver<bool>,
    ) -> anyhow::Result<()> {
        let bind_addr = normalize_listen_addr(listen_addr);
        let listener = TcpListener::bind(&bind_addr).await?;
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
                            let me = Arc::clone(&self);
                            tokio::spawn(async move {
                                me.accept_one(conn, peer).await;
                            });
                        }
                        Err(e) => warn!("reverse_tunnel accept error: {e}"),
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

    async fn accept_one(self: Arc<Self>, conn: TcpStream, peer: std::net::SocketAddr) {
        self.accept_one_inner(FabricStream::Tcp(conn), peer, None, None)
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
        self.accept_one_inner(conn, peer, Some(expected_channel_binding), stream_lease)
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
                                if e.is_hard_deny() {
                                    warn!(
                                        service_tag = %service_tag,
                                        error = %e,
                                        "HarborFabric BRT2 trunk accept hard-denied; backing off"
                                    );
                                    tokio::time::sleep(Duration::from_secs(1)).await;
                                } else {
                                    // Timeout / transient error -> re-register if service expired.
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

        let (sender, h2_conn) = match h2_builder.handshake(TokioIo::new(aead_stream)).await {
            Ok(pair) => pair,
            Err(e) => {
                warn!("reverse_tunnel H2 handshake failed for node {node_id}: {e}");
                return;
            }
        };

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
                    warn!("reverse_tunnel session {} ended: {e}", self.hub_addr);
                    backoff = base_backoff;
                    fast_retry_available = true;
                    None
                }
                ConnectOutcome::EarlyFabricDrop { err, feedback } => {
                    warn!(
                        "reverse_tunnel early HarborFabric upstream drop {} error: {err}",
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
                    warn!("reverse_tunnel dial {} error: {e}", self.hub_addr);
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
