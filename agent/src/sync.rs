//! The sync loop: keeps a WebSocket to the server, decrypts incoming clips and hands them to a sink
//! (the macOS pasteboard in the app, a recorder in tests). Reconnects with backoff.

use crate::api::{self, ApiError, ClipDto};
use crate::config::ws_url;
use crate::crypto::{self, Key};
use futures_util::{SinkExt, StreamExt};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::tungstenite::Message;

/// Where decrypted text goes. The app implements this with the system pasteboard.
pub trait ClipSink: Send + Sync {
    fn set_text(&self, text: &str) -> Result<(), String>;
    fn set_image(&self, _image: &image::RgbaImage) -> Result<(), String> {
        Err("this clipboard cannot take images".into())
    }
    /// Put saved files on the clipboard so they can be pasted into a folder.
    fn set_files(&self, _paths: &[std::path::PathBuf]) -> Result<(), String> {
        Err("this clipboard cannot take files".into())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    Connecting,
    Connected,
    Reconnecting(String),
    /// Syncing directly on the network only: this device is not connected to the server at all.
    Direct,
    /// Direct sync is paused: the server has not confirmed this device for 24 hours (it resumes by itself when it does).
    DirectPaused,
    /// The server rejected our token (revoked or wrong): the user has to sign in again.
    AuthFailed,
}

#[derive(Debug, Clone)]
pub struct ClipItem {
    pub id: String,
    pub text: String,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub enum Event {
    Status(Status),
    /// `applied` = this clip was written to the clipboard
    Clip { item: ClipItem, applied: bool },
    /// The server answered the account check: this device is still allowed
    Verified,
    /// The account check could not reach the server
    CheckFailed,
    /// This computer sent a clip (shown on the local page; not added to the menu history)
    Sent(ClipItem),
    Deleted(String),
    Notice(String),
    /// The name of the group this device is in (shown in the menu)
    Group(String),
    /// This device was moved to another group: the app stores the new key and restarts syncing with it.
    KeyChanged { key: Key, group_name: String },
}

#[derive(Clone)]
pub struct Params {
    pub server_url: String,
    pub token: String,
    /// Key of the group this device is in
    pub key: Key,
    /// Wraps group keys: lets us fetch the new key after a move
    pub account_key: Key,
    pub max_clip_bytes: usize,
}

/// Survives pause/resume and reconnects so the same clip is never applied twice.
#[derive(Default)]
pub struct Shared {
    seen: VecDeque<String>,
    connected_before: bool,
}

impl Shared {
    fn mark(&mut self, id: &str) -> bool {
        if self.seen.iter().any(|s| s == id) {
            return false;
        }
        self.seen.push_back(id.to_string());
        if self.seen.len() > 200 {
            self.seen.pop_front();
        }
        true
    }
}

pub type SharedState = Arc<Mutex<Shared>>;

pub fn new_shared() -> SharedState {
    Arc::new(Mutex::new(Shared::default()))
}

const HISTORY: u32 = 10;
const PING_EVERY: Duration = Duration::from_secs(25);
const SILENCE_LIMIT: Duration = Duration::from_secs(75);

pub fn backoff(attempt: u32) -> Duration {
    Duration::from_secs((1u64 << attempt.min(5)).min(30))
}

struct Ctx {
    p: Params,
    sink: Arc<dyn ClipSink>,
    tx: mpsc::UnboundedSender<Event>,
    shared: SharedState,
    /// set when clips also arrive directly from devices on this network
    lan: Option<Arc<crate::lan::Lan>>,
    /// never ask the server for anything (direct-only mode)
    direct_only: bool,
}

impl Ctx {
    /// The sealed bytes of a blob: from the device that sent the clip if it is on this network, else from the server.
    /// `server_limit` is what the server accepts; a bigger blob exists only on the sending device.
    async fn fetch_sealed(p: &Params, direct_only: bool, lan: Option<(Arc<crate::lan::Lan>, String)>, blob_id: &str, size: u64, server_limit: u64) -> Result<Vec<u8>, String> {
        let limit = crate::lan::sealed_len(size);
        let mut why = String::from("it was not sent from this network");
        if let Some((lan, peer)) = lan {
            match lan.fetch_blob(&peer, blob_id, limit).await {
                Ok(b) => return Ok(b),
                Err(e) => why = e,
            }
        }
        if direct_only {
            return Err(format!("it could not be fetched from the device on this network ({why}); direct-only mode never asks the server"));
        }
        if size > server_limit {
            return Err(format!("it is over {} MB, so it can only come straight from the other device on the same network ({why})", server_limit / 1048576));
        }
        api::get_blob(&p.server_url, &p.token, blob_id, limit).await.map_err(|e| e.to_string())
    }

    fn emit(&self, e: Event) {
        let _ = self.tx.send(e);
    }

    /// Decrypts a clip and writes it to the sink if `apply`. Returns false if it was already handled.
    fn handle(&self, dto: &ClipDto, apply: bool, peer: Option<&str>) -> bool {
        if !self.shared.lock().unwrap().mark(&dto.id) {
            return false;
        }
        if dto.payload.len() > self.p.max_clip_bytes * 2 {
            self.emit(Event::Notice(format!(
                "A clip was skipped: it is larger than your limit ({} bytes). Raise it in Settings.",
                self.p.max_clip_bytes
            )));
            return false;
        }
        let text = match crypto::decrypt(&self.p.key, &dto.payload) {
            Ok(t) => t,
            Err(_) => {
                self.emit(Event::Notice("A clip could not be decrypted. Is this Mac paired with the same key?".into()));
                return false;
            }
        };
        if text.len() > self.p.max_clip_bytes {
            self.emit(Event::Notice(format!(
                "A clip was skipped: {} bytes is over your {} byte limit. Raise it in Settings.",
                text.len(),
                self.p.max_clip_bytes
            )));
            return false;
        }
        if let Some(meta) = crate::blob::parse_image_meta(&text) {
            return self.handle_image(dto, meta, apply, peer);
        }
        if let Some(meta) = crate::blob::parse_file_meta(&text) {
            return self.handle_file(dto, meta, apply, peer);
        }
        let applied = if apply {
            match self.sink.set_text(&text) {
                Ok(()) => true,
                Err(e) => {
                    self.emit(Event::Notice(format!("Could not write to the clipboard: {e}")));
                    false
                }
            }
        } else {
            false
        };
        self.emit(Event::Clip {
            item: ClipItem { id: dto.id.clone(), text, created_at: dto.created_at.clone() },
            applied,
        });
        true
    }
}

/// A new file inside [dir] that never overwrites anything: "name.pdf", then "name (1).pdf", ...
fn create_unique(dir: &std::path::Path, name: &str) -> std::io::Result<(std::path::PathBuf, std::fs::File)> {
    use std::io::ErrorKind;
    let (stem, ext) = match name.rfind('.') {
        Some(d) if d > 0 => (&name[..d], &name[d..]),
        _ => (name, ""),
    };
    for n in 0..1000 {
        let candidate = if n == 0 { name.to_string() } else { format!("{stem} ({n}){ext}") };
        let path = dir.join(&candidate);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o644); // never executable
        }
        match opts.open(&path) {
            Ok(f) => return Ok((path, f)),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(ErrorKind::AlreadyExists, "too many files with this name"))
}

impl Ctx {
    /// A file clip: fetched, decrypted, saved under a safe name in ~/Downloads/ClipSync, then put on the clipboard as a file.
    fn handle_file(&self, dto: &ClipDto, meta: crate::blob::FileMeta, apply: bool, peer: Option<&str>) -> bool {
        let source = self.lan.clone().zip(peer.map(str::to_string));
        let direct_only = self.direct_only;
        let shown = crate::blob::safe_name(&meta.name);
        let item = ClipItem { id: dto.id.clone(), text: format!("📎 {shown}"), created_at: dto.created_at.clone() };
        if !apply {
            self.emit(Event::Clip { item, applied: false });
            return true;
        }
        let (p, sink, tx) = (self.p.clone(), self.sink.clone(), self.tx.clone());
        tokio::spawn(async move {
            static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
            let _slot = SLOTS.acquire().await;
            let result = async {
                let blob = Ctx::fetch_sealed(&p, direct_only, source, &meta.blob, meta.size, crate::blob::MAX_FILE_BYTES).await?;
                let (key, blob_id, name) = (p.key, meta.blob.clone(), shown.clone());
                let path = tokio::task::spawn_blocking(move || -> Result<std::path::PathBuf, String> {
                    let bytes = crate::blob::open(&key, &blob_id, &blob).map_err(str::to_string)?;
                    if bytes.len() as u64 != meta.size {
                        return Err("the file does not match its description".into());
                    }
                    let dir = crate::platform::downloads_dir();
                    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
                    let (path, mut file) = create_unique(&dir, &name).map_err(|e| e.to_string())?;
                    std::io::Write::write_all(&mut file, &bytes).map_err(|e| e.to_string())?;
                    drop(file);
                    // mark it as downloaded from the internet, so the OS warns before running it; if that fails, keep nothing
                    if let Err(e) = crate::platform::mark_untrusted(&path) {
                        let _ = std::fs::remove_file(&path);
                        return Err(format!("could not mark the file as downloaded: {e}"));
                    }
                    Ok(path)
                })
                .await
                .map_err(|e| e.to_string())??;
                sink.set_files(std::slice::from_ref(&path))?;
                Ok::<_, String>(path)
            }
            .await;
            match result {
                Ok(path) => {
                    let _ = tx.send(Event::Notice(format!("Received {} (saved in {})", item.text, path.parent().map(|d| d.display().to_string()).unwrap_or_default())));
                    let _ = tx.send(Event::Clip { item, applied: true });
                }
                Err(e) => {
                    let _ = tx.send(Event::Notice(format!("Could not receive a file: {e}")));
                }
            }
        });
        true
    }

    /// An image clip: the clip itself is tiny; the bytes are fetched, decrypted and put on the pasteboard in the background.
    fn handle_image(&self, dto: &ClipDto, meta: crate::blob::ImageMeta, apply: bool, peer: Option<&str>) -> bool {
        let source = self.lan.clone().zip(peer.map(str::to_string));
        let direct_only = self.direct_only;
        let label = format!("🖼 Image {}×{}", meta.w, meta.h);
        let item = ClipItem { id: dto.id.clone(), text: label, created_at: dto.created_at.clone() };
        if !apply {
            self.emit(Event::Clip { item, applied: false });
            return true;
        }
        if meta.size > crate::image::MAX_IMAGE_BYTES as u64 {
            self.emit(Event::Notice("An image was skipped: it is larger than 10 MB.".into()));
            return false;
        }
        let (p, sink, tx) = (self.p.clone(), self.sink.clone(), self.tx.clone());
        tokio::spawn(async move {
            // at most two images are downloaded and decoded at the same time
            static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
            let _slot = SLOTS.acquire().await;
            let result = async {
                // ciphertext is the image plus the header and one tag per 64 KiB chunk
                let blob = Ctx::fetch_sealed(&p, direct_only, source, &meta.blob, meta.size, crate::image::MAX_IMAGE_BYTES as u64).await?;
                let key = p.key;
                let (mime, w, h, blob_id) = (meta.mime.clone(), meta.w, meta.h, meta.blob.clone());
                let img = tokio::task::spawn_blocking(move || {
                    let bytes = crate::blob::open(&key, &blob_id, &blob).map_err(str::to_string)?;
                    crate::image::decode(&bytes, &mime, w, h)
                })
                .await
                .map_err(|e| e.to_string())??;
                sink.set_image(&img)
            }
            .await;
            match result {
                Ok(()) => {
                    let _ = tx.send(Event::Clip { item, applied: true });
                }
                Err(e) => {
                    let _ = tx.send(Event::Notice(format!("Could not receive an image: {e}")));
                }
            }
        });
        true
    }
}

/// Clips that arrive directly from devices on this network. Shares the dedupe state with [`run`], so a clip that also
/// comes through the server is applied once.
pub async fn run_lan(
    p: Params,
    sink: Arc<dyn ClipSink>,
    tx: mpsc::UnboundedSender<Event>,
    shared: SharedState,
    mut incoming: mpsc::UnboundedReceiver<crate::lan::LanClip>,
    lan: Arc<crate::lan::Lan>,
    direct_only: bool,
    mut stop: watch::Receiver<bool>,
) {
    let ctx = Ctx { p, sink, tx, shared, lan: Some(lan), direct_only };
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            clip = incoming.recv() => match clip {
                Some(c) => { ctx.handle(&c.dto, c.apply, Some(&c.peer)); }
                None => return,
            },
        }
    }
}

enum Outcome {
    /// Connection worked for a while and then ended
    Ended,
    Failed(String),
    AuthFailed,
    /// The device's group (and so its key) changed
    NewKey(Key, String),
}

/// Direct-only mode has no server connection, so this is the one thing it still asks the server: is this device still
/// allowed, and is it still in the same group? One small authenticated request (it carries no clip data) at start, again
/// every hour, and a retry after a minute while the server cannot be reached. A rejected token ends the session like it does
/// in normal mode, and a changed group key replaces the key. Without it a revoked device would keep syncing on the network.
pub async fn run_control_check(p: Params, tx: mpsc::UnboundedSender<Event>, mut stop: watch::Receiver<bool>) {
    loop {
        // an answer that arrives after this session was stopped (sign-out, another account, key change) must not act on it
        let answer = tokio::select! {
            r = api::fetch_group_key_for(&p) => r,
            _ = stop.changed() => return,
        };
        if *stop.borrow() {
            return;
        }
        let wait = match answer {
            Ok((key, name)) if key != p.key => {
                let _ = tx.send(Event::KeyChanged { key, group_name: name });
                return;
            }
            Ok((_, name)) => {
                let _ = tx.send(Event::Verified);
                let _ = tx.send(Event::Group(name));
                CONTROL_EVERY
            }
            Err(ApiError::Unauthorized) => {
                let _ = tx.send(Event::Status(Status::AuthFailed));
                return;
            }
            Err(_) => {
                let _ = tx.send(Event::CheckFailed);
                CONTROL_RETRY
            }
        };
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = stop.changed() => return,
        }
    }
}

const CONTROL_EVERY: Duration = Duration::from_secs(3600);
const CONTROL_RETRY: Duration = Duration::from_secs(60);

/// Runs until `stop` becomes true (or the token is rejected).
pub async fn run(p: Params, sink: Arc<dyn ClipSink>, tx: mpsc::UnboundedSender<Event>, shared: SharedState, mut stop: watch::Receiver<bool>) {
    let ctx = Ctx { p, sink, tx, shared, lan: None, direct_only: false };
    let mut attempt = 0u32;
    loop {
        if *stop.borrow() {
            return;
        }
        ctx.emit(Event::Status(Status::Connecting));
        let outcome = tokio::select! {
            o = connect_once(&ctx, &mut attempt) => o,
            _ = stop.changed() => return,
        };
        match outcome {
            Outcome::AuthFailed => {
                ctx.emit(Event::Status(Status::AuthFailed));
                return;
            }
            Outcome::NewKey(key, group_name) => {
                ctx.emit(Event::KeyChanged { key, group_name });
                return;
            }
            Outcome::Ended => {}
            Outcome::Failed(msg) => ctx.emit(Event::Status(Status::Reconnecting(msg))),
        }
        let wait = backoff(attempt);
        attempt += 1;
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = stop.changed() => return,
        }
    }
}

async fn connect_once(ctx: &Ctx, attempt: &mut u32) -> Outcome {
    let url = ws_url(&ctx.p.server_url);
    let (mut ws, _) = match tokio_tungstenite::connect_async(url.as_str()).await {
        Ok(v) => v,
        Err(e) => return Outcome::Failed(e.to_string()),
    };
    let auth = serde_json::json!({"type": "auth", "token": ctx.p.token}).to_string();
    if ws.send(Message::text(auth)).await.is_err() {
        return Outcome::Failed("connection lost".into());
    }

    // wait for {"type":"ready"}; the server closes the socket on a bad token
    let ready = tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(msg) = ws.next().await {
            match msg {
                Ok(Message::Text(t)) if t.contains("\"ready\"") => return true,
                Ok(Message::Close(_)) | Err(_) => return false,
                _ => {}
            }
        }
        false
    })
    .await
    .unwrap_or(false);

    if !ready {
        // distinguish "bad token" from "server is down"
        return match api::list_clips(&ctx.p.server_url, &ctx.p.token, 1).await {
            Err(ApiError::Unauthorized) => Outcome::AuthFailed,
            Err(e) => Outcome::Failed(e.to_string()),
            Ok(_) => Outcome::Failed("server closed the connection".into()),
        };
    }

    *attempt = 0;
    ctx.emit(Event::Status(Status::Connected));

    // Moved to another group while we were offline? Then everything below would be decrypted with the wrong key.
    match api::fetch_group_key_for(&ctx.p).await {
        Ok((key, name)) if key != ctx.p.key => return Outcome::NewKey(key, name),
        Ok((_, name)) => ctx.emit(Event::Group(name)),
        Err(ApiError::Unauthorized) => return Outcome::AuthFailed,
        Err(_) => {}
    }

    // Catch up: history for the menu; on a *re*connect also apply the newest unseen clip.
    // Clips that arrive over the socket in the meantime are deduplicated by id.
    match api::list_clips(&ctx.p.server_url, &ctx.p.token, HISTORY).await {
        Ok(clips) => {
            let reconnect = std::mem::replace(&mut ctx.shared.lock().unwrap().connected_before, true);
            for (i, dto) in clips.iter().enumerate().rev() {
                let is_newest = i == 0;
                ctx.handle(dto, reconnect && is_newest, None);
            }
        }
        Err(ApiError::Unauthorized) => return Outcome::AuthFailed,
        Err(e) => ctx.emit(Event::Notice(format!("Could not load history: {e}"))),
    }

    let mut ping = tokio::time::interval(PING_EVERY);
    ping.tick().await;
    loop {
        tokio::select! {
            _ = ping.tick() => {
                if ws.send(Message::text(r#"{"type":"ping"}"#)).await.is_err() {
                    return Outcome::Failed("connection lost".into());
                }
            }
            msg = tokio::time::timeout(SILENCE_LIMIT, ws.next()) => {
                match msg {
                    Err(_) => return Outcome::Failed("no data from server".into()),
                    Ok(None) | Ok(Some(Err(_))) | Ok(Some(Ok(Message::Close(_)))) => return Outcome::Ended,
                    Ok(Some(Ok(Message::Text(t)))) => {
                        if handle_text(ctx, &t) {
                            return match api::fetch_group_key_for(&ctx.p).await {
                                Ok((key, name)) => Outcome::NewKey(key, name),
                                Err(ApiError::Unauthorized) => Outcome::AuthFailed,
                                Err(e) => Outcome::Failed(e.to_string()),
                            };
                        }
                    }
                    Ok(Some(Ok(_))) => {} // protocol ping/pong are answered by the library
                }
            }
        }
    }
}

/// @return true if the server says this device moved to another group
fn handle_text(ctx: &Ctx, text: &str) -> bool {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else { return false };
    match v["type"].as_str() {
        Some("clip") => {
            if let Ok(dto) = serde_json::from_value::<ClipDto>(v["clip"].clone()) {
                ctx.handle(&dto, true, None);
            }
        }
        Some("deleted") => {
            if let Some(id) = v["id"].as_str() {
                ctx.emit(Event::Deleted(id.to_string()));
            }
        }
        Some("group_changed") => return true,
        _ => {}
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_and_caps() {
        let s: Vec<u64> = (0..8).map(|a| backoff(a).as_secs()).collect();
        assert_eq!(s, vec![1, 2, 4, 8, 16, 30, 30, 30]);
    }

    #[test]
    fn dedupe_ids() {
        let mut s = Shared::default();
        assert!(s.mark("a"));
        assert!(!s.mark("a"));
        assert!(s.mark("b"));
    }
}
