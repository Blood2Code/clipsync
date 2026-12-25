//! Direct device-to-device sync on the same network (no server on the path).
//!
//! Devices of one group find each other with mDNS (`_clipsync._tcp`), prove they hold the group key with a mutual
//! challenge-response, then exchange the same encrypted clips the server relays. The server is still used for
//! signing in and pairing, for the web page, and as the fallback when the other device is not on this network.
//!
//! What an attacker on the same Wi-Fi can and cannot do:
//! - They can see that a ClipSync device is there (mDNS) and open a TCP connection. Before the handshake succeeds
//!   they get a nonce and nothing else; the handshake has a short timeout and the number of half-open
//!   connections is capped.
//! - They cannot read clips (AES-256-GCM under the group key) or inject one (a payload that does not decrypt is
//!   dropped by the receiver, exactly as on the server path). The mDNS tag is an HKDF output, so it does not reveal
//!   the group key or id; it only lets devices of the same group recognise each other.
//! - They could drop or replay frames on the wire. Replays are ignored (clip ids are deduplicated).
//!
//! Wire protocol: see `docs/protocol.md`, section "Same-network sync".

use crate::api::ClipDto;
use crate::crypto::Key;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use rand::RngExt;
use sha2::Sha256;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch, Semaphore};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

pub const SERVICE_TYPE: &str = "_clipsync._tcp.local.";
const PROTOCOL_VERSION: u64 = 1;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const IDLE_LIMIT: Duration = Duration::from_secs(75);
const PING_EVERY: Duration = Duration::from_secs(25);
/// A frame is one encrypted clip (at most about 1 MiB of base64) plus JSON around it.
const MAX_FRAME_BYTES: usize = 2 * 1024 * 1024;
/// Connections that have not finished the handshake yet.
const MAX_HALF_OPEN: usize = 16;
const MAX_PEERS: usize = 8;
/// Recent clips handed to a device that has just connected, so one that was asleep catches up.
const RECENT: usize = 10;
/// Catch-up clips older than this are not handed out (the server forgets clips after 24 h anyway).
const RECENT_MAX_AGE: Duration = Duration::from_secs(3600);
/// Deleted clip ids remembered so a peer cannot bring a deleted clip back.
const TOMBSTONES: usize = 500;
/// How many tombstones a connecting device is told about.
const TOMBSTONES_SENT: usize = 50;
const SEEN: usize = 500;
/// Clips older than this are refused outright (the server keeps clips for 24 h), and ones from the future too.
const MAX_AGE: Duration = Duration::from_secs(24 * 3600);
const MAX_SKEW: Duration = Duration::from_secs(300);

/// Deleted clip ids. Process-wide on purpose: turning same-network sync off and on, or a new group key, creates a new
/// node, and a deletion must not be forgotten by that. (Not written to disk: after a restart a peer that still holds a
/// deleted clip in memory could offer it again until that peer is told. It expires within the hour either way.)
static DELETED: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());

fn is_deleted(id: &str) -> bool {
    DELETED.lock().unwrap().iter().any(|d| d == id)
}

fn recent_deleted() -> Vec<String> {
    DELETED.lock().unwrap().iter().take(TOMBSTONES_SENT).cloned().collect()
}
/// A peer that stops reading is disconnected instead of letting frames pile up in memory.
const PEER_QUEUE: usize = 64;
const SEND_TIMEOUT: Duration = Duration::from_secs(10);
/// A clip older than this is shown in the history but not written to the clipboard when it arrives as catch-up.
const FRESH_FOR: Duration = Duration::from_secs(60);

type HmacSha256 = Hmac<Sha256>;

/// Files and images move between devices on the same network without the server: the sender keeps the sealed blob
/// (the very bytes it would upload) for a while and a device asks for it over the authenticated session.
pub const LAN_MAX_FILE_BYTES: u64 = 50 * 1024 * 1024;
/// Raw bytes per `blob_data` frame (a little over 256 KiB as base64, far below the 2 MiB frame limit).
const BLOB_FRAME_BYTES: usize = 192 * 1024;
const BLOB_CACHE_BYTES: usize = 160 * 1024 * 1024;
const BLOB_CACHE_AGE: Duration = Duration::from_secs(3600);
/// Requests from one device that we serve at once (one is sent, the rest wait).
const MAX_UPLOADS_PER_PEER: usize = 4;
const BLOB_HEAD_WAIT: Duration = Duration::from_secs(10);
const BLOB_STALL: Duration = Duration::from_secs(20);

/// The size of the sealed blob for `plain` bytes: header, plus a tag per 64 KiB chunk (see `blob.rs`).
pub fn sealed_len(plain: u64) -> usize {
    plain as usize + 20 + (plain as usize / crate::blob::CHUNK + 1) * 16
}

fn valid_blob_id(id: &str) -> bool {
    id.len() == 36 && id.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
}

#[derive(Default)]
struct BlobCache {
    items: VecDeque<(String, Arc<Vec<u8>>, std::time::Instant)>,
}

impl BlobCache {
    fn put(&mut self, id: &str, data: Arc<Vec<u8>>) {
        self.items.retain(|(i, _, t)| i != id && t.elapsed() < BLOB_CACHE_AGE);
        self.items.push_front((id.to_string(), data, std::time::Instant::now()));
        // newest first; drop the oldest until it fits, but always keep the newest
        while self.items.len() > 1 && self.items.iter().map(|(_, d, _)| d.len()).sum::<usize>() > BLOB_CACHE_BYTES {
            self.items.pop_back();
        }
    }
    fn get(&mut self, id: &str) -> Option<Arc<Vec<u8>>> {
        self.items.retain(|(_, _, t)| t.elapsed() < BLOB_CACHE_AGE);
        self.items.iter().find(|(i, _, _)| i == id).map(|(_, d, _)| d.clone())
    }
}

enum BlobMsg {
    Head(u64),
    Data { i: u64, bytes: Vec<u8> },
    Missing,
}

struct FetchSlot {
    peer: String,
    tx: mpsc::UnboundedSender<BlobMsg>,
}

/// One blob we are sending to a peer.
struct Upload {
    id: String,
    data: Arc<Vec<u8>>,
    offset: usize,
    index: u64,
    head_sent: bool,
}


fn derive(group_key: &Key, info: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    Hkdf::<Sha256>::new(Some(&[0u8; 32]), group_key).expand(info, &mut out).expect("32 bytes is a valid HKDF length");
    out
}

/// Key used only to authenticate LAN peers. Never sent.
fn auth_key(group_key: &Key) -> [u8; 32] {
    derive(group_key, b"clipsync/v2/lan-auth")
}

/// Public tag put in the mDNS record: equal for devices of one group, useless without the key.
pub fn group_tag(group_key: &Key) -> String {
    URL_SAFE_NO_PAD.encode(&derive(group_key, b"clipsync/v2/lan-id")[..9])
}

fn random_b64(n: usize) -> String {
    let mut b = vec![0u8; n];
    rand::rng().fill(&mut b[..]);
    URL_SAFE_NO_PAD.encode(b)
}

fn mac(key: &[u8; 32], label: &str, parts: &[&str]) -> HmacSha256 {
    let mut m = <HmacSha256 as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
    m.update(label.as_bytes());
    for p in parts {
        // length-prefixed so that ("ab","c") and ("a","bc") differ
        m.update(&(p.len() as u32).to_be_bytes());
        m.update(p.as_bytes());
    }
    m
}

fn tag_b64(m: HmacSha256) -> String {
    URL_SAFE_NO_PAD.encode(m.finalize().into_bytes())
}

fn verify(m: HmacSha256, tag: &str) -> bool {
    URL_SAFE_NO_PAD.decode(tag).map(|t| m.verify_slice(&t).is_ok()).unwrap_or(false)
}

/// Keys for the frames after the handshake, one per direction, bound to this connection's nonces and both ids:
/// (dialer to listener, listener to dialer).
fn session_keys(key: &[u8; 32], sn: &str, cn: &str, did: &str, lid: &str) -> ([u8; 32], [u8; 32]) {
    let salt = [sn.as_bytes(), b"|", cn.as_bytes()].concat();
    let h = Hkdf::<Sha256>::new(Some(&salt), key);
    let (mut d2l, mut l2d) = ([0u8; 32], [0u8; 32]);
    h.expand(format!("clipsync/v2/lan-session/d2l/{did}/{lid}").as_bytes(), &mut d2l).expect("32 bytes");
    h.expand(format!("clipsync/v2/lan-session/l2d/{did}/{lid}").as_bytes(), &mut l2d).expect("32 bytes");
    (d2l, l2d)
}

/// Every frame after the handshake carries a counter and a MAC under the session key, so a frame cannot be forged,
/// replayed (not even with a different clip id) or reordered, and one from another connection does not verify.
fn seal(key: &[u8; 32], n: u64, inner: &str) -> String {
    let m = tag_b64(mac(key, "clipsync-lan-frame", &[&n.to_string(), inner]));
    serde_json::json!({"n": n, "d": inner, "m": m}).to_string()
}

/// The inner frame if `text` is exactly frame number `expected` and its MAC verifies.
fn open(key: &[u8; 32], expected: u64, text: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(text).ok()?;
    let (n, d, m) = (v["n"].as_u64()?, v["d"].as_str()?, v["m"].as_str()?);
    (n == expected && verify(mac(key, "clipsync-lan-frame", &[&n.to_string(), d]), m)).then(|| d.to_string())
}

fn valid_device_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// A clip that arrived from a peer.
#[derive(Debug, Clone)]
pub struct LanClip {
    pub dto: ClipDto,
    /// the device that sent it: a blob the clip announces can be fetched from it directly
    pub peer: String,
    /// false for old catch-up clips: show them, do not overwrite the clipboard
    pub apply: bool,
}

#[derive(Clone)]
pub struct Config {
    pub group_key: Key,
    /// Random per run; used to recognise ourselves and to decide who connects to whom.
    pub device_id: String,
}

struct Peer {
    tx: mpsc::Sender<String>,
    /// Id of the device that opened this connection, and a serial, so that of two simultaneous connections
    /// both sides keep the same one: the one opened by the smaller id.
    dialer: String,
    serial: u64,
}

struct Inner {
    cfg: Config,
    peers: Mutex<HashMap<String, Peer>>,
    serial: std::sync::atomic::AtomicU64,
    recent: Mutex<VecDeque<ClipDto>>,
    /// ids of every clip seen, so that dropping an old clip from `recent` does not make it acceptable again
    seen: Mutex<VecDeque<String>>,
    deleted_sink: Mutex<Option<mpsc::UnboundedSender<String>>>,
    blobs: Mutex<BlobCache>,
    fetches: Mutex<HashMap<String, FetchSlot>>,
    incoming: mpsc::UnboundedSender<LanClip>,
    half_open: Arc<Semaphore>,
    idle_limit: Duration,
}

/// Handle to a running LAN node. Dropping it (or `stop`) closes everything.
pub struct Lan {
    inner: Arc<Inner>,
    pub port: u16,
    stop: watch::Sender<bool>,
}

impl Lan {
    /// Starts listening and, if `discover`, advertising and browsing with mDNS.
    pub async fn start(cfg: Config, incoming: mpsc::UnboundedSender<LanClip>, discover: bool) -> std::io::Result<Lan> {
        Self::start_with_idle_limit(cfg, incoming, discover, IDLE_LIMIT).await
    }

    async fn start_with_idle_limit(cfg: Config, incoming: mpsc::UnboundedSender<LanClip>, discover: bool, idle_limit: Duration) -> std::io::Result<Lan> {
        let listener = TcpListener::bind(("0.0.0.0", 0)).await?;
        let port = listener.local_addr()?.port();
        let inner = Arc::new(Inner {
            cfg,
            peers: Mutex::new(HashMap::new()),
            serial: std::sync::atomic::AtomicU64::new(0),
            recent: Mutex::new(VecDeque::new()),
            seen: Mutex::new(VecDeque::new()),
            deleted_sink: Mutex::new(None),
            blobs: Mutex::new(BlobCache::default()),
            fetches: Mutex::new(HashMap::new()),
            incoming,
            half_open: Arc::new(Semaphore::new(MAX_HALF_OPEN)),
            idle_limit,
        });
        let (stop, stop_rx) = watch::channel(false);
        tokio::spawn(accept_loop(inner.clone(), listener, stop_rx.clone()));
        if discover {
            let (i, rt) = (inner.clone(), tokio::runtime::Handle::current());
            std::thread::spawn(move || discovery(i, port, stop_rx, rt));
        }
        Ok(Lan { inner, port, stop })
    }

    /// Sends a clip we created to every connected device, and remembers it for devices that connect later.
    pub fn broadcast(&self, dto: &ClipDto) {
        remember(&self.inner, dto);
        let frame = serde_json::json!({"type": "clip", "clip": dto}).to_string();
        send_to_all(&self.inner, &frame);
    }

    /// A clip was deleted: stop offering it to devices that connect later, refuse it if a peer sends it again,
    /// and tell the devices that are connected now.
    pub fn forget(&self, id: &str) {
        if forget_local(&self.inner, id, false) {
            send_to_all(&self.inner, &deleted_frame(id));
        }
    }

    /// Receives the ids of clips that a peer says were deleted (so the app can remove them from its history).
    pub fn on_deleted(&self, tx: mpsc::UnboundedSender<String>) {
        *self.inner.deleted_sink.lock().unwrap() = Some(tx);
    }

    /// Keeps a sealed blob so devices on this network can fetch it from us.
    pub fn offer_blob(&self, id: &str, sealed: Arc<Vec<u8>>) {
        if valid_blob_id(id) {
            self.inner.blobs.lock().unwrap().put(id, sealed);
        }
    }

    /// Fetches the sealed blob `blob_id` straight from `peer` (at most `max_sealed` bytes). The caller decrypts it
    /// (which also proves it is the right blob: the id is part of the encryption).
    pub async fn fetch_blob(&self, peer: &str, blob_id: &str, max_sealed: usize) -> Result<Vec<u8>, String> {
        if !valid_blob_id(blob_id) {
            return Err("bad blob id".into());
        }
        let queue = self.inner.peers.lock().unwrap().get(peer).map(|p| p.tx.clone()).ok_or("that device is not connected")?;
        let (tx, mut rx) = mpsc::unbounded_channel();
        {
            let mut f = self.inner.fetches.lock().unwrap();
            if f.contains_key(blob_id) {
                return Err("already being fetched".into());
            }
            f.insert(blob_id.to_string(), FetchSlot { peer: peer.to_string(), tx });
        }
        struct Guard<'a>(&'a Inner, &'a str);
        impl Drop for Guard<'_> {
            fn drop(&mut self) {
                self.0.fetches.lock().unwrap().remove(self.1);
            }
        }
        let _guard = Guard(&self.inner, blob_id);
        let ask = serde_json::json!({"type": "blob_get", "id": blob_id}).to_string();
        queue.try_send(ask).map_err(|_| "that device is busy")?;
        // chunks of an earlier, abandoned answer to the same id may still be on their way: skip them
        let first = tokio::time::timeout(BLOB_HEAD_WAIT, async {
            loop {
                match rx.recv().await {
                    Some(BlobMsg::Data { .. }) => continue,
                    other => return other,
                }
            }
        })
        .await;
        let size = match first {
            Ok(Some(BlobMsg::Head(n))) if n >= 36 && n <= max_sealed as u64 => n as usize,
            Ok(Some(BlobMsg::Head(_))) => return Err("the file is larger than allowed".into()),
            Ok(Some(BlobMsg::Missing)) => return Err("that device no longer has it".into()),
            _ => return Err("that device did not answer".into()),
        };
        let mut out = Vec::with_capacity(size);
        let mut next = 0u64;
        // the whole transfer has a deadline too (a slow trickle of tiny chunks must not hold the caller): 30 s plus
        // the time a 256 KiB/s link would need
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30 + size as u64 / (256 * 1024));
        while out.len() < size {
            let wait = BLOB_STALL.min(deadline.saturating_duration_since(tokio::time::Instant::now()));
            match tokio::time::timeout(wait, rx.recv()).await {
                // every chunk but the last is exactly BLOB_FRAME_BYTES
                Ok(Some(BlobMsg::Data { i, bytes }))
                    if i == next && (bytes.len() == BLOB_FRAME_BYTES || (!bytes.is_empty() && out.len() + bytes.len() == size)) && out.len() + bytes.len() <= size =>
                {
                    out.extend_from_slice(&bytes);
                    next += 1;
                }
                Ok(Some(BlobMsg::Missing)) => return Err("that device no longer has it".into()),
                _ => return Err("the transfer broke off".into()),
            }
        }
        Ok(out)
    }

    pub fn peer_count(&self) -> usize {
        self.inner.peers.lock().unwrap().len()
    }

    /// Connects to a known address (discovery uses this; so do the tests).
    pub async fn connect(&self, addr: SocketAddr) -> Result<(), String> {
        connect_to(self.inner.clone(), addr, self.stop.subscribe()).await
    }

    pub fn stop(&self) {
        let _ = self.stop.send(true);
    }
}

impl Drop for Lan {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
    }
}

/// Queues a frame for every peer; a peer whose queue is full is not reading, so it is dropped.
fn send_to_all(inner: &Inner, frame: &str) {
    let mut peers = inner.peers.lock().unwrap();
    peers.retain(|_, p| p.tx.try_send(frame.to_string()).is_ok());
}

/// Is this timestamp one a real clip can have: not older than the server keeps clips, not from the future?
fn plausible(created_at: &str) -> bool {
    chrono::DateTime::parse_from_rfc3339(created_at)
        .map(|t| {
            let age = chrono::Utc::now().signed_duration_since(t.with_timezone(&chrono::Utc));
            age >= -chrono::Duration::from_std(MAX_SKEW).unwrap() && age <= chrono::Duration::from_std(MAX_AGE).unwrap()
        })
        .unwrap_or(false)
}

/// true if the clip was not known yet (and not deleted)
fn remember(inner: &Inner, dto: &ClipDto) -> bool {
    if is_deleted(&dto.id) {
        return false;
    }
    {
        let mut seen = inner.seen.lock().unwrap();
        if seen.iter().any(|i| *i == dto.id) {
            return false;
        }
        seen.push_front(dto.id.clone());
        seen.truncate(SEEN);
    }
    let mut r = inner.recent.lock().unwrap();
    r.push_front(dto.clone());
    r.truncate(RECENT);
    true
}

/// true if this is news to us. `from_peer`: also tell the app, so it can drop the clip from its history.
fn forget_local(inner: &Inner, id: &str, from_peer: bool) -> bool {
    inner.recent.lock().unwrap().retain(|c| c.id != id);
    let mut d = DELETED.lock().unwrap();
    if d.iter().any(|x| x == id) {
        return false;
    }
    d.push_front(id.to_string());
    d.truncate(TOMBSTONES);
    drop(d);
    if from_peer {
        if let Some(tx) = &*inner.deleted_sink.lock().unwrap() {
            let _ = tx.send(id.to_string());
        }
    }
    true
}

/// Clips for a device that just connected: only fairly recent ones, judged by the clip's own time.
fn recent_for_catch_up(inner: &Inner) -> Vec<ClipDto> {
    let mut r = inner.recent.lock().unwrap();
    r.retain(|c| {
        chrono::DateTime::parse_from_rfc3339(&c.created_at)
            .map(|t| chrono::Utc::now().signed_duration_since(t.with_timezone(&chrono::Utc)) <= chrono::Duration::from_std(RECENT_MAX_AGE).unwrap())
            .unwrap_or(false)
    });
    r.iter().cloned().collect()
}

async fn send_frame<S>(ws: &mut WebSocketStream<S>, msg: Message) -> bool
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    matches!(tokio::time::timeout(SEND_TIMEOUT, ws.send(msg)).await, Ok(Ok(())))
}

fn ws_config() -> WebSocketConfig {
    WebSocketConfig::default().max_message_size(Some(MAX_FRAME_BYTES)).max_frame_size(Some(MAX_FRAME_BYTES))
}

async fn accept_loop(inner: Arc<Inner>, listener: TcpListener, stop: watch::Receiver<bool>) {
    let mut stop_wait = stop.clone();
    loop {
        tokio::select! {
            _ = stop_wait.changed() => return,
            r = listener.accept() => {
                let Ok((stream, _)) = r else { continue };
                // too many connections still in the handshake: refuse the newcomer instead of piling up
                let Ok(permit) = inner.half_open.clone().try_acquire_owned() else { continue };
                let (inner, stop) = (inner.clone(), stop.clone());
                tokio::spawn(async move {
                    let _ = serve(inner, stream, permit, stop).await;
                });
            }
        }
    }
}

async fn next_text<S>(ws: &mut WebSocketStream<S>) -> Result<serde_json::Value, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    loop {
        match ws.next().await {
            Some(Ok(Message::Text(t))) => return serde_json::from_str(&t).map_err(|_| "bad frame".to_string()),
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
            _ => return Err("connection closed".into()),
        }
    }
}

async fn serve(inner: Arc<Inner>, stream: TcpStream, permit: tokio::sync::OwnedSemaphorePermit, stop: watch::Receiver<bool>) -> Result<(), String> {
    let _ = stream.set_nodelay(true);
    let me = inner.cfg.device_id.clone();
    let key = auth_key(&inner.cfg.group_key);
    let mut ws = tokio::time::timeout(HANDSHAKE_TIMEOUT, tokio_tungstenite::accept_async_with_config(stream, Some(ws_config())))
        .await
        .map_err(|_| "handshake timeout")?
        .map_err(|e| e.to_string())?;

    let sn = random_b64(16);
    let hello = serde_json::json!({"type": "hello", "v": PROTOCOL_VERSION, "nonce": sn, "id": me}).to_string();
    let (peer_id, send_key, recv_key) = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        ws.send(Message::text(hello)).await.map_err(|e| e.to_string())?;
        let a = next_text(&mut ws).await?;
        let (cn, cid, tag) = (a["nonce"].as_str().unwrap_or(""), a["id"].as_str().unwrap_or(""), a["mac"].as_str().unwrap_or(""));
        if a["type"] != "auth" || cn.is_empty() || cn.len() > 64 || !valid_device_id(cid) || cid == me {
            return Err("bad auth frame".to_string());
        }
        if !verify(mac(&key, "clipsync-lan-client", &[&sn, cn, cid, &me]), tag) {
            return Err("wrong key".to_string());
        }
        let ready = serde_json::json!({"type": "ready", "mac": tag_b64(mac(&key, "clipsync-lan-server", &[&sn, cn, cid, &me]))}).to_string();
        ws.send(Message::text(ready)).await.map_err(|e| e.to_string())?;
        let (d2l, l2d) = session_keys(&key, &sn, cn, cid, &me);
        Ok((cid.to_string(), l2d, d2l))
    })
    .await
    .map_err(|_| "handshake timeout".to_string())??;
    drop(permit);
    let dialer = peer_id.clone();
    run_peer(inner, ws, peer_id, dialer, send_key, recv_key, stop).await;
    Ok(())
}

async fn connect_to(inner: Arc<Inner>, addr: SocketAddr, stop: watch::Receiver<bool>) -> Result<(), String> {
    let me = inner.cfg.device_id.clone();
    let key = auth_key(&inner.cfg.group_key);
    let stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(addr)).await.map_err(|_| "connect timeout")?.map_err(|e| e.to_string())?;
    let _ = stream.set_nodelay(true);
    let url = format!("ws://{addr}/");
    let (mut ws, _) = tokio::time::timeout(HANDSHAKE_TIMEOUT, tokio_tungstenite::client_async_with_config(url, stream, Some(ws_config())))
        .await
        .map_err(|_| "handshake timeout")?
        .map_err(|e| e.to_string())?;

    let (peer_id, send_key, recv_key) = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let h = next_text(&mut ws).await?;
        let (sn, sid) = (h["nonce"].as_str().unwrap_or("").to_string(), h["id"].as_str().unwrap_or("").to_string());
        if h["type"] != "hello" || h["v"] != PROTOCOL_VERSION || sn.is_empty() || sn.len() > 64 || !valid_device_id(&sid) || sid == me {
            return Err("bad hello".to_string());
        }
        let cn = random_b64(16);
        let auth = serde_json::json!({"type": "auth", "nonce": cn, "id": me, "mac": tag_b64(mac(&key, "clipsync-lan-client", &[&sn, &cn, &me, &sid]))}).to_string();
        ws.send(Message::text(auth)).await.map_err(|e| e.to_string())?;
        let r = next_text(&mut ws).await?;
        // the server proves it holds the key too, so a stranger cannot make us trust it
        if r["type"] != "ready" || !verify(mac(&key, "clipsync-lan-server", &[&sn, &cn, &me, &sid]), r["mac"].as_str().unwrap_or("")) {
            return Err("peer did not prove the group key".to_string());
        }
        let (d2l, l2d) = session_keys(&key, &sn, &cn, &me, &sid);
        Ok((sid, d2l, l2d))
    })
    .await
    .map_err(|_| "handshake timeout".to_string())??;
    tokio::spawn(run_peer(inner, ws, peer_id, me, send_key, recv_key, stop));
    Ok(())
}

fn is_fresh(created_at: &str) -> bool {
    chrono::DateTime::parse_from_rfc3339(created_at)
        .map(|t| {
            let age = chrono::Utc::now().signed_duration_since(t.with_timezone(&chrono::Utc));
            age >= chrono::Duration::seconds(-5) && age <= chrono::Duration::from_std(FRESH_FOR).unwrap()
        })
        .unwrap_or(false)
}

enum Accepted {
    New,
    Ignored,
    /// The peer offered a clip we know was deleted: tell it.
    Deleted,
}

fn accept_clip(inner: &Inner, v: &serde_json::Value, apply: bool, peer: &str) -> Accepted {
    let Ok(dto) = serde_json::from_value::<ClipDto>(v.clone()) else { return Accepted::Ignored };
    if dto.id.is_empty() || dto.id.len() > 64 || dto.payload.len() > MAX_FRAME_BYTES || !plausible(&dto.created_at) {
        return Accepted::Ignored;
    }
    if is_deleted(&dto.id) {
        return Accepted::Deleted;
    }
    if remember(inner, &dto) {
        let _ = inner.incoming.send(LanClip { dto, peer: peer.to_string(), apply });
        return Accepted::New;
    }
    Accepted::Ignored
}

fn deleted_frame(id: &str) -> String {
    serde_json::json!({"type": "deleted", "id": id}).to_string()
}

async fn run_peer<S>(inner: Arc<Inner>, mut ws: WebSocketStream<S>, peer_id: String, dialer: String, send_key: [u8; 32], recv_key: [u8; 32], mut stop: watch::Receiver<bool>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (tx, mut out) = mpsc::channel::<String>(PEER_QUEUE);
    let serial = inner.serial.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    {
        let mut peers = inner.peers.lock().unwrap();
        match peers.get(&peer_id) {
            // both devices dialled at once: keep the connection opened by the smaller id (the same one on both sides)
            Some(existing) if existing.dialer <= dialer => return,
            None if peers.len() >= MAX_PEERS => return,
            _ => {}
        }
        // replacing an entry drops its sender, which ends the old connection's loop
        peers.insert(peer_id.clone(), Peer { tx, dialer, serial });
    }
    let recent = recent_for_catch_up(&inner);
    let (mut sent, mut received) = (0u64, 0u64);
    let mut next_out = |frame: &str| {
        sent += 1;
        Message::text(seal(&send_key, sent - 1, frame))
    };
    let first = serde_json::json!({"type": "recent", "clips": recent, "deleted": recent_deleted()}).to_string();
    let mut alive = send_frame(&mut ws, next_out(&first)).await;
    let mut uploads: VecDeque<Upload> = VecDeque::new();
    let mut last_rx = tokio::time::Instant::now();
    let mut ping = tokio::time::interval(PING_EVERY);
    ping.tick().await;
    while alive {
        tokio::select! {
            _ = stop.changed() => break,
            // the deadline moves only when an authentic frame arrives: our own pings must not keep a silent peer alive
            _ = tokio::time::sleep_until(last_rx + inner.idle_limit) => break,
            frame = out.recv() => match frame {
                Some(frame) => alive = send_frame(&mut ws, next_out(&frame)).await,
                None => break, // replaced by a preferred connection
            },
            _ = ping.tick() => alive = send_frame(&mut ws, next_out(r#"{"type":"ping"}"#)).await,
            // one blob frame per turn, so pings, clips and incoming frames are never starved by a big transfer
            _ = std::future::ready(()), if !uploads.is_empty() => {
                let up = uploads.front_mut().expect("not empty");
                let frame = if !up.head_sent {
                    up.head_sent = true;
                    serde_json::json!({"type": "blob_head", "id": up.id, "size": up.data.len()}).to_string()
                } else {
                    let end = (up.offset + BLOB_FRAME_BYTES).min(up.data.len());
                    let f = serde_json::json!({"type": "blob_data", "id": up.id, "i": up.index, "d": STANDARD.encode(&up.data[up.offset..end])}).to_string();
                    up.offset = end;
                    up.index += 1;
                    f
                };
                if uploads.front().is_some_and(|u| u.head_sent && u.offset >= u.data.len()) {
                    uploads.pop_front();
                }
                alive = send_frame(&mut ws, next_out(&frame)).await;
            },
            msg = ws.next() => match msg {
                Some(Ok(Message::Text(t))) => {
                    // anything that is not exactly the next authentic frame ends the connection
                    let Some(inner_text) = open(&recv_key, received, &t) else { break };
                    received += 1;
                    last_rx = tokio::time::Instant::now();
                    let Ok(v) = serde_json::from_str::<serde_json::Value>(&inner_text) else { continue };
                    match v["type"].as_str() {
                        Some("clip") => {
                            if let Accepted::Deleted = accept_clip(&inner, &v["clip"], true, &peer_id) {
                                if let Some(id) = v["clip"]["id"].as_str() {
                                    alive = send_frame(&mut ws, next_out(&deleted_frame(id))).await;
                                }
                            }
                        }
                        Some("deleted") => {
                            if let Some(id) = v["id"].as_str().filter(|i| i.len() <= 64) {
                                // pass it on only if it was news, so deletions cannot bounce around forever
                                if forget_local(&inner, id, true) {
                                    send_to_all(&inner, &deleted_frame(id));
                                }
                            }
                        }
                        Some("recent") => {
                            // newest first; only the newest, and only if it is fresh, may touch the clipboard
                            // deletions first, so a clip deleted while we were away is not shown
                            for id in v["deleted"].as_array().into_iter().flatten().filter_map(|i| i.as_str()).filter(|i| i.len() <= 64).take(TOMBSTONES_SENT) {
                                forget_local(&inner, id, true);
                            }
                            if let Some(list) = v["clips"].as_array() {
                                for (i, c) in list.iter().take(RECENT).enumerate().rev() {
                                    let apply = i == 0 && is_fresh(c["createdAt"].as_str().unwrap_or(""));
                                    accept_clip(&inner, c, apply, &peer_id);
                                }
                            }
                        }
                        Some("blob_get") => {
                            let Some(id) = v["id"].as_str().filter(|i| valid_blob_id(i)) else { continue };
                            // asking again means the first answer is no longer wanted: start over
                            uploads.retain(|u| u.id != id);
                            if uploads.len() >= MAX_UPLOADS_PER_PEER {
                                continue;
                            }
                            let found = inner.blobs.lock().unwrap().get(id);
                            match found {
                                Some(data) => uploads.push_back(Upload { id: id.to_string(), data, offset: 0, index: 0, head_sent: false }),
                                None => alive = send_frame(&mut ws, next_out(&serde_json::json!({"type": "blob_none", "id": id}).to_string())).await,
                            }
                        }
                        Some(kind @ ("blob_head" | "blob_data" | "blob_none")) => {
                            let Some(id) = v["id"].as_str() else { continue };
                            // only the device we asked may answer, and only while we are waiting
                            let tx = inner.fetches.lock().unwrap().get(id).filter(|s| s.peer == peer_id).map(|s| s.tx.clone());
                            let Some(tx) = tx else { continue };
                            let msg = match kind {
                                "blob_head" => v["size"].as_u64().map(BlobMsg::Head),
                                "blob_none" => Some(BlobMsg::Missing),
                                _ => v["i"].as_u64().zip(v["d"].as_str().and_then(|d| STANDARD.decode(d).ok())).map(|(i, bytes)| BlobMsg::Data { i, bytes }),
                            };
                            let _ = tx.send(msg.unwrap_or(BlobMsg::Missing));
                        }
                        _ => {}
                    }
                }
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                _ => break,
            }
        }
    }
    let mut peers = inner.peers.lock().unwrap();
    if peers.get(&peer_id).is_some_and(|p| p.serial == serial) {
        peers.remove(&peer_id);
    }
}

/// Runs on its own thread: mdns-sd has its own daemon thread and blocking channels.
fn discovery(inner: Arc<Inner>, port: u16, stop: watch::Receiver<bool>, rt: tokio::runtime::Handle) {
    use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
    let Ok(daemon) = ServiceDaemon::new() else { return };
    let me = inner.cfg.device_id.clone();
    let tag = group_tag(&inner.cfg.group_key);
    let instance: String = me.chars().take(12).collect();
    let props = [("t", tag.as_str()), ("d", me.as_str()), ("v", "1")];
    match ServiceInfo::new(SERVICE_TYPE, &instance, &format!("clipsync-{instance}.local."), "", port, &props[..]) {
        Ok(info) => {
            let _ = daemon.register(info.enable_addr_auto());
        }
        Err(_) => return,
    }
    let Ok(events) = daemon.browse(SERVICE_TYPE) else { return };
    let mut known: HashMap<String, (String, SocketAddr)> = HashMap::new(); // fullname -> (device id, address)
    let dialing: Arc<Mutex<HashSet<String>>> = Arc::default();
    let mut last_retry = std::time::Instant::now();
    while !*stop.borrow() {
        match events.recv_timeout(Duration::from_millis(500)) {
            Ok(ServiceEvent::ServiceResolved(info)) => {
                let theirs = info.get_property_val_str("t").unwrap_or("");
                let id = info.get_property_val_str("d").unwrap_or("").to_string();
                if theirs != tag || id == me || !valid_device_id(&id) {
                    continue;
                }
                if let Some(ip) = info.get_addresses_v4().into_iter().next() {
                    known.insert(info.get_fullname().to_string(), (id, SocketAddr::new((*ip).into(), info.get_port())));
                    last_retry = std::time::Instant::now() - Duration::from_secs(60); // dial now
                }
            }
            Ok(ServiceEvent::ServiceRemoved(_, fullname)) => {
                known.remove(&fullname);
            }
            _ => {}
        }
        if last_retry.elapsed() >= Duration::from_secs(10) {
            last_retry = std::time::Instant::now();
            for (id, addr) in known.values() {
                // the device with the smaller id dials, so a pair never ends up with two connections
                if me.as_str() >= id.as_str() || inner.peers.lock().unwrap().contains_key(id) || !dialing.lock().unwrap().insert(id.clone()) {
                    continue;
                }
                let (inner, dialing, id, addr, stop) = (inner.clone(), dialing.clone(), id.clone(), *addr, stop.clone());
                rt.spawn(async move {
                    let _ = connect_to(inner, addr, stop).await;
                    dialing.lock().unwrap().remove(&id);
                });
            }
        }
    }
    let _ = daemon.shutdown();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dto(id: &str, key: &Key, text: &str, created: &str) -> ClipDto {
        ClipDto { id: id.into(), payload: crate::crypto::encrypt(key, text), created_at: created.into() }
    }

    fn ago(secs: i64) -> String {
        (chrono::Utc::now() - chrono::Duration::seconds(secs)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
    }

    fn now() -> String {
        chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
    }

    async fn node(key: Key, id: &str) -> (Lan, mpsc::UnboundedReceiver<LanClip>) {
        let (tx, rx) = mpsc::unbounded_channel();
        (Lan::start(Config { group_key: key, device_id: id.into() }, tx, false).await.unwrap(), rx)
    }

    fn local(l: &Lan) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], l.port))
    }

    async fn until(f: impl Fn() -> bool) {
        for _ in 0..100 {
            if f() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("condition not reached");
    }

    #[test]
    fn frames_are_bound_to_the_session_and_their_order() {
        let (d2l, l2d) = session_keys(&[1; 32], "sn", "cn", "dd", "ll");
        assert_ne!(d2l, l2d, "one key per direction");
        assert_ne!(session_keys(&[1; 32], "sn2", "cn", "dd", "ll").0, d2l, "another connection, another key");
        let f0 = seal(&d2l, 0, r#"{"type":"clip"}"#);
        assert_eq!(open(&d2l, 0, &f0).as_deref(), Some(r#"{"type":"clip"}"#));
        assert!(open(&d2l, 1, &f0).is_none(), "replay of frame 0 where 1 is expected");
        assert!(open(&l2d, 0, &f0).is_none(), "reflected into the other direction");
        assert!(open(&session_keys(&[2; 32], "sn", "cn", "dd", "ll").0, 0, &f0).is_none(), "wrong group key");
        let tampered = f0.replace("clip", "clop");
        assert!(open(&d2l, 0, &tampered).is_none());
        let mut v: serde_json::Value = serde_json::from_str(&f0).unwrap();
        v["n"] = 5.into();
        assert!(open(&d2l, 5, &v.to_string()).is_none(), "counter is covered by the MAC");
    }

    #[test]
    fn tag_matches_only_within_one_group() {
        assert_eq!(group_tag(&[1; 32]), group_tag(&[1; 32]));
        assert_ne!(group_tag(&[1; 32]), group_tag(&[2; 32]));
        assert!(group_tag(&[1; 32]).len() <= 20 && group_tag(&[1; 32]).is_ascii());
    }

    #[tokio::test]
    async fn clips_travel_both_ways_between_devices_of_one_group() {
        let key = [7u8; 32];
        let (a, mut a_in) = node(key, "aaaa").await;
        let (b, mut b_in) = node(key, "bbbb").await;
        a.connect(local(&b)).await.unwrap();
        until(|| a.peer_count() == 1 && b.peer_count() == 1).await;

        a.broadcast(&dto("c1", &key, "hello from a", &now()));
        let got = tokio::time::timeout(Duration::from_secs(2), b_in.recv()).await.unwrap().unwrap();
        assert_eq!(got.dto.id, "c1");
        assert!(got.apply);
        assert_eq!(crate::crypto::decrypt(&key, &got.dto.payload).unwrap(), "hello from a");

        b.broadcast(&dto("c2", &key, "hello from b", &now()));
        let back = tokio::time::timeout(Duration::from_secs(2), a_in.recv()).await.unwrap().unwrap();
        assert_eq!(back.dto.id, "c2");
    }

    #[tokio::test]
    async fn a_device_with_another_key_is_refused_on_both_sides() {
        let (a, mut a_in) = node([1; 32], "aaaa").await;
        let (b, mut b_in) = node([2; 32], "bbbb").await;
        assert!(a.connect(local(&b)).await.is_err());
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!((a.peer_count(), b.peer_count()), (0, 0));
        a.broadcast(&dto("x", &[1; 32], "secret", &now()));
        assert!(tokio::time::timeout(Duration::from_millis(300), b_in.recv()).await.is_err());
        assert!(a_in.try_recv().is_err());
    }

    #[tokio::test]
    async fn a_stranger_that_cannot_answer_the_challenge_gets_nothing() {
        let (b, mut b_in) = node([2; 32], "bbbb").await;
        let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://127.0.0.1:{}/", b.port)).await.unwrap();
        let hello = next_text(&mut ws).await.unwrap();
        assert_eq!(hello["type"], "hello");
        let forged = serde_json::json!({"type": "auth", "nonce": "zz", "id": "evil", "mac": "AAAA"}).to_string();
        ws.send(Message::text(forged)).await.unwrap();
        // not accepted, and a clip frame sent anyway is never delivered
        let _ = ws.send(Message::text(serde_json::json!({"type": "clip", "clip": dto("e", &[9; 32], "x", &now())}).to_string())).await;
        assert!(tokio::time::timeout(Duration::from_millis(400), b_in.recv()).await.is_err());
        assert_eq!(b.peer_count(), 0);
    }

    #[tokio::test]
    async fn a_device_that_was_away_catches_up_but_only_a_fresh_clip_touches_the_clipboard() {
        let key = [5u8; 32];
        let (a, _a_in) = node(key, "aaaa").await;
        a.broadcast(&dto("old", &key, "old", &ago(1800)));
        a.broadcast(&dto("new", &key, "new", &now()));
        let (b, mut b_in) = node(key, "bbbb").await;
        b.connect(local(&a)).await.unwrap();
        let first = tokio::time::timeout(Duration::from_secs(2), b_in.recv()).await.unwrap().unwrap();
        let second = tokio::time::timeout(Duration::from_secs(2), b_in.recv()).await.unwrap().unwrap();
        assert_eq!((first.dto.id.as_str(), first.apply), ("old", false));
        assert_eq!((second.dto.id.as_str(), second.apply), ("new", true));
    }

    #[tokio::test]
    async fn the_same_clip_is_delivered_once() {
        let key = [3u8; 32];
        let (a, _a_in) = node(key, "aaaa").await;
        let (b, mut b_in) = node(key, "bbbb").await;
        a.connect(local(&b)).await.unwrap();
        until(|| a.peer_count() == 1 && b.peer_count() == 1).await;
        let c = dto("dup", &key, "once", &now());
        a.broadcast(&c);
        // a duplicate arriving later (replay) is ignored
        a.inner.recent.lock().unwrap().clear(); // as if the sender forgot it, to prove the receiver dedupes by itself
        a.broadcast(&c);
        assert!(tokio::time::timeout(Duration::from_secs(2), b_in.recv()).await.unwrap().is_some());
        assert!(tokio::time::timeout(Duration::from_millis(300), b_in.recv()).await.is_err());
    }

    #[tokio::test]
    async fn two_connections_for_one_device_collapse_to_one() {
        let key = [4u8; 32];
        let (a, _a_in) = node(key, "aaaa").await;
        let (b, _b_in) = node(key, "bbbb").await;
        let (r1, r2) = tokio::join!(a.connect(local(&b)), b.connect(local(&a)));
        assert!(r1.is_ok() && r2.is_ok());
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!((a.peer_count(), b.peer_count()), (1, 1));
    }

    /// Needs a network with multicast, so it is not part of the normal run: `cargo test --lib -- --ignored mdns`
    #[tokio::test(flavor = "multi_thread")]
    #[ignore]
    async fn mdns_devices_of_one_group_find_each_other_and_a_stranger_group_does_not() {
        let key = [8u8; 32];
        let (tx_a, _ra) = mpsc::unbounded_channel();
        let (tx_b, mut rb) = mpsc::unbounded_channel();
        let (tx_c, _rc) = mpsc::unbounded_channel();
        let a = Lan::start(Config { group_key: key, device_id: "aaaa".into() }, tx_a, true).await.unwrap();
        let b = Lan::start(Config { group_key: key, device_id: "bbbb".into() }, tx_b, true).await.unwrap();
        let other = Lan::start(Config { group_key: [9u8; 32], device_id: "cccc".into() }, tx_c, true).await.unwrap();
        for _ in 0..300 {
            if a.peer_count() == 1 && b.peer_count() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!((a.peer_count(), b.peer_count()), (1, 1), "found by mDNS alone");
        assert_eq!(other.peer_count(), 0, "a device of another group never connects");
        a.broadcast(&dto("m1", &key, "over mdns", &now()));
        let got = tokio::time::timeout(Duration::from_secs(3), rb.recv()).await.unwrap().unwrap();
        assert_eq!(got.dto.id, "m1");
    }

    #[tokio::test]
    async fn a_deleted_clip_is_not_offered_again_and_cannot_be_brought_back() {
        let key = [6u8; 32];
        let (a, _a_in) = node(key, "aaaa").await;
        let (b, mut b_in) = node(key, "bbbb").await;
        a.broadcast(&dto("gone", &key, "private", &now()));
        a.forget("gone");
        // a device connecting now is not handed the deleted clip
        b.connect(local(&a)).await.unwrap();
        until(|| a.peer_count() == 1 && b.peer_count() == 1).await;
        assert!(tokio::time::timeout(Duration::from_millis(400), b_in.recv()).await.is_err());
        // a peer that sends the deleted clip again is ignored (and told it was deleted)
        a.broadcast(&dto("gone", &key, "private", &now()));
        assert!(tokio::time::timeout(Duration::from_millis(400), b_in.recv()).await.is_err(), "tombstone beats a resend");
        // and a clip that was not deleted still arrives
        a.broadcast(&dto("fine", &key, "fine", &now()));
        let got = tokio::time::timeout(Duration::from_secs(2), b_in.recv()).await.unwrap().unwrap();
        assert_eq!(got.dto.id, "fine");
    }

    #[tokio::test]
    async fn a_deletion_reaches_connected_devices_and_old_catch_up_clips_expire() {
        let key = [2u8; 32];
        let (a, _a_in) = node(key, "aaaa").await;
        let (b, _b_in) = node(key, "bbbb").await;
        a.connect(local(&b)).await.unwrap();
        until(|| a.peer_count() == 1 && b.peer_count() == 1).await;
        b.broadcast(&dto("x", &key, "x", &now()));
        a.forget("x");
        until(|| is_deleted("x")).await;
        until(|| b.inner.recent.lock().unwrap().iter().all(|c| c.id != "x")).await;
        // a clip older than the catch-up window is not handed out
        a.inner.recent.lock().unwrap().push_back(dto("stale", &key, "o", &ago(2 * 3600)));
        assert!(recent_for_catch_up(&a.inner).iter().all(|c| c.id != "stale"));
    }

    #[test]
    fn timestamps_must_be_real() {
        assert!(plausible(&now()));
        assert!(plausible(&ago(23 * 3600)));
        assert!(!plausible(&ago(25 * 3600)), "older than the server keeps clips");
        assert!(!plausible(&ago(-3600)), "from the future");
        assert!(!plausible("yesterday"));
        assert!(!plausible(""));
    }

    #[tokio::test]
    async fn clips_with_implausible_times_never_reach_the_app() {
        let key = [9u8; 32];
        let (a, _a_in) = node(key, "aaaa").await;
        let (b, mut b_in) = node(key, "bbbb").await;
        a.connect(local(&b)).await.unwrap();
        until(|| a.peer_count() == 1 && b.peer_count() == 1).await;
        for (id, when) in [("t-old", ago(48 * 3600)), ("t-future", ago(-7200)), ("t-bad", "soon".to_string())] {
            a.broadcast(&dto(id, &key, "x", &when));
        }
        assert!(tokio::time::timeout(Duration::from_millis(400), b_in.recv()).await.is_err());
        a.broadcast(&dto("t-ok", &key, "x", &now()));
        assert_eq!(tokio::time::timeout(Duration::from_secs(2), b_in.recv()).await.unwrap().unwrap().dto.id, "t-ok");
    }

    #[tokio::test]
    async fn a_deletion_that_comes_from_a_peer_is_reported_to_the_app() {
        let (b, _b_in) = node([1u8; 32], "bbbb").await;
        let (tx, mut rx) = mpsc::unbounded_channel();
        b.on_deleted(tx);
        assert!(forget_local(&b.inner, "from-peer-1", true));
        assert_eq!(rx.try_recv().unwrap(), "from-peer-1");
        assert!(!forget_local(&b.inner, "from-peer-1", true), "second time is not news");
        assert!(rx.try_recv().is_err());
        b.forget("local-only"); // our own deletion is not reported back to us
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn a_peer_that_never_sends_is_dropped_even_though_we_keep_pinging_it() {
        let key = [1u8; 32];
        let (tx_a, _a_in) = mpsc::unbounded_channel();
        // a short idle limit; our own pings (every 25 s) must not be what keeps the connection alive
        let a = Lan::start_with_idle_limit(Config { group_key: key, device_id: "aaaa".into() }, tx_a, false, Duration::from_millis(600)).await.unwrap();
        let (b, _b_in) = node(key, "bbbb").await;
        b.connect(local(&a)).await.unwrap();
        until(|| a.peer_count() == 1).await;
        // b is connected and healthy but sends nothing (its first ping is 25 s away)
        tokio::time::sleep(Duration::from_millis(900)).await;
        assert_eq!(a.peer_count(), 0, "a silent peer does not hold a slot");
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// The numbers every client must reproduce (tests/vectors/lan.json). Run with LAN_WRITE_VECTORS=1 to regenerate.
    #[test]
    fn shared_vectors() {
        let group: Key = std::array::from_fn(|i| i as u8);
        let (sn, cn, did, lid) = ("c24tMTIzNDU2Nzg5MGFiYw", "Y24tMTIzNDU2Nzg5MGFiYw", "dialer-1", "listener-2");
        let key = auth_key(&group);
        let (d2l, l2d) = session_keys(&key, sn, cn, did, lid);
        let inner = r#"{"type":"clip","clip":{"id":"c1","payload":"AAAA","createdAt":"2026-01-01T00:00:00.000Z"}}"#;
        let v = serde_json::json!({
            "groupKeyHex": hex(&group),
            "groupTag": group_tag(&group),
            "authKeyHex": hex(&key),
            "serverNonce": sn, "clientNonce": cn, "dialerId": did, "listenerId": lid,
            "clientMac": tag_b64(mac(&key, "clipsync-lan-client", &[sn, cn, did, lid])),
            "serverMac": tag_b64(mac(&key, "clipsync-lan-server", &[sn, cn, did, lid])),
            "dialerToListenerKeyHex": hex(&d2l),
            "listenerToDialerKeyHex": hex(&l2d),
            "innerFrame": inner,
            "sealedCounter0": seal(&d2l, 0, inner),
            "sealedCounter7": seal(&l2d, 7, inner),
        });
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/vectors/lan.json");
        let text = serde_json::to_string_pretty(&v).unwrap() + "\n";
        if std::env::var("LAN_WRITE_VECTORS").is_ok() {
            std::fs::write(&path, &text).unwrap();
        }
        let on_disk: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).expect("run with LAN_WRITE_VECTORS=1 once")).unwrap();
        assert_eq!(on_disk, v, "tests/vectors/lan.json is out of date");
        // the sealed frames in the file open with the keys in the file
        assert_eq!(open(&d2l, 0, v["sealedCounter0"].as_str().unwrap()).as_deref(), Some(inner));
        assert_eq!(open(&l2d, 7, v["sealedCounter7"].as_str().unwrap()).as_deref(), Some(inner));
    }

    async fn connected_pair() -> (Lan, Lan, String, String) {
        let key = [7u8; 32];
        let (a, _ra) = node(key, "aaaa").await;
        let (b, _rb) = node(key, "bbbb").await;
        b.connect(local(&a)).await.unwrap();
        until(|| a.peer_count() == 1 && b.peer_count() == 1).await;
        (a, b, "aaaa".into(), "bbbb".into())
    }

    fn blob_id() -> String {
        uuid::Uuid::new_v4().to_string()
    }

    #[tokio::test]
    async fn a_blob_is_fetched_straight_from_the_device_that_has_it() {
        let (a, b, a_id, _) = connected_pair().await;
        // sizes around the frame size, and several frames
        for len in [36usize, 1000, BLOB_FRAME_BYTES - 1, BLOB_FRAME_BYTES, BLOB_FRAME_BYTES + 1, 3 * 1024 * 1024 + 5] {
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let id = blob_id();
            a.offer_blob(&id, Arc::new(data.clone()));
            let got = b.fetch_blob(&a_id, &id, len).await.unwrap();
            assert_eq!(got, data, "{len} bytes");
        }
    }

    #[tokio::test]
    async fn the_largest_allowed_file_travels_and_stays_encrypted_end_to_end() {
        let (a, b, a_id, _) = connected_pair().await;
        let key: Key = [7u8; 32];
        let plain: Vec<u8> = (0..LAN_MAX_FILE_BYTES as usize).map(|i| (i * 31 % 253) as u8).collect();
        let id = blob_id();
        let sealed = crate::blob::seal(&key, &id, &plain);
        assert!(sealed.len() <= sealed_len(LAN_MAX_FILE_BYTES));
        a.offer_blob(&id, Arc::new(sealed));
        let got = b.fetch_blob(&a_id, &id, sealed_len(LAN_MAX_FILE_BYTES)).await.unwrap();
        assert_eq!(crate::blob::open(&key, &id, &got).unwrap(), plain);
        // a different id as the encryption context does not open it
        assert!(crate::blob::open(&key, &blob_id(), &got).is_err());
    }

    #[tokio::test]
    async fn a_missing_or_oversized_blob_is_refused_cleanly() {
        let (a, b, a_id, b_id) = connected_pair().await;
        assert!(b.fetch_blob(&a_id, &blob_id(), 1000).await.unwrap_err().contains("no longer has it"));
        let id = blob_id();
        a.offer_blob(&id, Arc::new(vec![9; 5000]));
        assert!(b.fetch_blob(&a_id, &id, 4999).await.unwrap_err().contains("larger than allowed"));
        assert!(b.fetch_blob("nobody", &id, 10_000).await.is_err());
        assert!(b.fetch_blob(&a_id, "../etc/passwd", 10_000).await.is_err());
        // the connection still works afterwards
        assert_eq!(b.fetch_blob(&a_id, &id, 5000).await.unwrap().len(), 5000);
        // and we never serve what we do not have, even to the device that asked first
        assert!(a.fetch_blob(&b_id, &id, 5000).await.is_err());
    }

    #[tokio::test]
    async fn two_blobs_at_once_and_a_clip_in_between_all_arrive() {
        let (a, b, a_id, _) = connected_pair().await;
        let (i1, i2) = (blob_id(), blob_id());
        a.offer_blob(&i1, Arc::new(vec![1; 2 * 1024 * 1024]));
        a.offer_blob(&i2, Arc::new(vec![2; 1024 * 1024]));
        let (r1, r2) = tokio::join!(b.fetch_blob(&a_id, &i1, 3_000_000), b.fetch_blob(&a_id, &i2, 3_000_000));
        assert_eq!(r1.unwrap(), vec![1; 2 * 1024 * 1024]);
        assert_eq!(r2.unwrap(), vec![2; 1024 * 1024]);
    }

    #[tokio::test]
    async fn the_cache_keeps_the_newest_and_forgets_the_oldest() {
        let mut c = BlobCache::default();
        c.put("old", Arc::new(vec![0; BLOB_CACHE_BYTES - 10]));
        c.put("new", Arc::new(vec![0; 100]));
        assert!(c.get("old").is_none());
        assert!(c.get("new").is_some());
        c.put("huge", Arc::new(vec![0; BLOB_CACHE_BYTES + 1]));
        assert!(c.get("huge").is_some(), "the newest is always kept");
    }
}
