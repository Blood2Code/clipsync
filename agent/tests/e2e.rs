//! End-to-end test against a running ClipSync server. Skipped unless CLIPSYNC_E2E_SERVER is set, e.g.
//!   CLIPSYNC_E2E_SERVER=http://localhost:18080 cargo test --test e2e -- --nocapture
//! The server must have registration enabled.

use clipsync_agent::auth;
use clipsync_agent::crypto;
use clipsync_agent::sync::{self, ClipSink, Event, Params, Status};
use serde_json::json;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, watch};

#[derive(Default)]
struct Recorder(Mutex<Vec<String>>);
impl ClipSink for Recorder {
    fn set_text(&self, text: &str) -> Result<(), String> {
        self.0.lock().unwrap().push(text.to_string());
        Ok(())
    }
}

async fn post_clip(server: &str, token: &str, key: &crypto::Key, text: &str) {
    let res = reqwest::Client::new()
        .post(format!("{server}/api/clips"))
        .bearer_auth(token)
        .json(&json!({
            "id": uuid::Uuid::new_v4().to_string(),
            "payload": crypto::encrypt(key, text),
            "createdAt": chrono::Utc::now().to_rfc3339(),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status().as_u16(), 201);
}

/// A fresh account with a "mac" and a "phone" device that signed in with the password only (like the real apps).
async fn account(server: &str, prefix: &str) -> (auth::SignedIn, auth::SignedIn) {
    let user = format!("{prefix}{}", &uuid::Uuid::new_v4().simple().to_string()[..10]);
    let pass = "e2e-password-12345";
    auth::register(server, &user, pass, "registered").await.unwrap();
    let mac = auth::sign_in(server, &user, pass, "test mac").await.unwrap();
    let phone = auth::sign_in(server, &user, pass, "test phone").await.unwrap();
    assert_eq!(mac.group_key, phone.group_key, "devices of one group must derive the same key from the password alone");
    (mac, phone)
}

async fn wait_for<F: Fn(&Event) -> bool>(rx: &mut mpsc::UnboundedReceiver<Event>, f: F) -> Event {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let e = rx.recv().await.expect("event channel closed");
            if f(&e) {
                return e;
            }
        }
    })
    .await
    .expect("timed out waiting for event")
}

#[tokio::test]
async fn receives_clips_and_catches_up_after_reconnect() {
    let Ok(server) = std::env::var("CLIPSYNC_E2E_SERVER") else {
        eprintln!("CLIPSYNC_E2E_SERVER not set, skipping");
        return;
    };
    let c = reqwest::Client::new();
    let (mac, phone) = account(&server, "e2e").await;
    let (mac_token, phone_token, key) = (mac.token.clone(), phone.token.clone(), mac.group_key);

    let sink = Arc::new(Recorder::default());
    let shared = sync::new_shared();
    let params = Params { server_url: server.clone(), token: mac_token.clone(), key, account_key: mac.account_key, max_clip_bytes: 1000 };

    // 1) live delivery
    let (tx, mut rx) = mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = watch::channel(false);
    let h = tokio::spawn(sync::run(params.clone(), sink.clone(), tx, shared.clone(), stop_rx));
    wait_for(&mut rx, |e| matches!(e, Event::Status(Status::Connected))).await;
    wait_for(&mut rx, |e| matches!(e, Event::Group(_))).await; // startup done: what follows is live
    tokio::time::sleep(Duration::from_millis(500)).await; // the initial history fetch also runs now
    post_clip(&server, &phone_token, &key, "Salom 🚀 live").await;
    wait_for(&mut rx, |e| matches!(e, Event::Clip { applied: true, .. })).await;
    assert_eq!(sink.0.lock().unwrap().as_slice(), ["Salom 🚀 live"]);

    // over the size limit: skipped with a notice, clipboard untouched
    post_clip(&server, &phone_token, &key, &"x".repeat(1500)).await;
    wait_for(&mut rx, |e| matches!(e, Event::Notice(m) if m.contains("limit"))).await;
    assert_eq!(sink.0.lock().unwrap().len(), 1);

    // 2) go offline (pause), clips arrive meanwhile, resume -> newest one is applied
    stop_tx.send(true).unwrap();
    h.await.unwrap();
    post_clip(&server, &phone_token, &key, "while offline 1").await;
    post_clip(&server, &phone_token, &key, "while offline 2").await;
    let (tx, mut rx) = mpsc::unbounded_channel();
    let (_stop_tx2, stop_rx2) = watch::channel(false);
    tokio::spawn(sync::run(params.clone(), sink.clone(), tx, shared.clone(), stop_rx2));
    wait_for(&mut rx, |e| matches!(e, Event::Clip { applied: true, .. })).await;
    assert_eq!(sink.0.lock().unwrap().last().unwrap(), "while offline 2");

    // 3) revoked token -> AuthFailed, no retry loop
    let devices: serde_json::Value = c.get(format!("{server}/api/devices")).bearer_auth(&phone_token).send().await.unwrap().json().await.unwrap();
    let mac_id = devices.as_array().unwrap().iter().find(|d| d["name"] == "test mac").unwrap()["id"].as_str().unwrap().to_string();
    c.delete(format!("{server}/api/devices/{mac_id}")).bearer_auth(&phone_token).send().await.unwrap();
    wait_for(&mut rx, |e| matches!(e, Event::Status(Status::AuthFailed))).await;
}

/// Acceptance check for stage 2: after a clip arrives, the *real* system pasteboard holds the right text,
/// i.e. ⌘V pastes it. Needs a macOS GUI session and CLIPSYNC_E2E_SERVER.
#[tokio::test]
async fn clip_lands_on_the_real_pasteboard() {
    let Ok(server) = std::env::var("CLIPSYNC_E2E_SERVER") else { return };
    if std::env::var("CLIPSYNC_E2E_PASTEBOARD").is_err() {
        eprintln!("CLIPSYNC_E2E_PASTEBOARD not set, skipping (it overwrites your clipboard)");
        return;
    }
    let (mac_s, phone_s) = account(&server, "pb").await;
    let (mac, phone, key) = (mac_s.token.clone(), phone_s.token.clone(), mac_s.group_key);

    let (tx, mut rx) = mpsc::unbounded_channel();
    let (_stop, stop_rx) = watch::channel(false);
    let params = Params { server_url: server.clone(), token: mac, key, account_key: mac_s.account_key, max_clip_bytes: 1_000_000 };
    tokio::spawn(sync::run(params, Arc::new(clipsync_agent::pasteboard::Pasteboard), tx, sync::new_shared(), stop_rx));
    wait_for(&mut rx, |e| matches!(e, Event::Status(Status::Connected))).await;

    let text = "Salom, ⌘V! o'g'il 日本語 🚀\nsecond line";
    post_clip(&server, &phone, &key, text).await;
    wait_for(&mut rx, |e| matches!(e, Event::Clip { applied: true, .. })).await;

    let out = std::process::Command::new("pbpaste").output().unwrap();
    assert_eq!(String::from_utf8(out.stdout).unwrap(), text);
}

/// Mac → phone with the real pasteboard: what the user copies is sent encrypted; what this agent wrote itself
/// (a clip that came from the phone) is not sent back. Overwrites your clipboard, hence the extra opt-in.
#[tokio::test]
async fn mac_copy_is_sent_and_own_writes_are_not_echoed() {
    let Ok(server) = std::env::var("CLIPSYNC_E2E_SERVER") else { return };
    if std::env::var("CLIPSYNC_E2E_PASTEBOARD").is_err() {
        return;
    }
    use clipsync_agent::sync::ClipSink;
    use clipsync_agent::watch::{self as mac_watch, SystemBoard};

    let c = reqwest::Client::new();
    let (mac_s, phone_s) = account(&server, "mw").await;
    let (mac, phone, key) = (mac_s.token.clone(), phone_s.token.clone(), mac_s.group_key);

    let (tx, mut rx) = mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = watch::channel(false);
    let params = mac_watch::Params { server_url: server.clone(), token: mac, key, max_clip_bytes: 1_000_000, lan: None, lan_only: false };
    let h = tokio::spawn(mac_watch::run(Arc::new(SystemBoard), params, tx, stop_rx));
    tokio::time::sleep(Duration::from_millis(1000)).await;

    async fn latest(c: &reqwest::Client, server: &str, token: &str) -> Vec<serde_json::Value> {
        c.get(format!("{server}/api/clips")).bearer_auth(token).send().await.unwrap().json().await.unwrap()
    }

    // 1) a normal copy on the Mac reaches the server, encrypted, and the phone's key decrypts it
    let text = "Mac → phone: salom 🚀\nline 2";
    let mut child = std::process::Command::new("pbcopy").stdin(std::process::Stdio::piped()).spawn().unwrap();
    std::io::Write::write_all(child.stdin.as_mut().unwrap(), text.as_bytes()).unwrap();
    child.wait().unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let clips = latest(&c, &server, &phone).await;
    assert_eq!(clips.len(), 1, "the copy should have been sent once");
    let payload = clips[0]["payload"].as_str().unwrap();
    assert!(!payload.contains("salom"), "server must only see ciphertext");
    assert_eq!(crypto::decrypt(&key, payload).unwrap(), text);

    // 2) a clip written by the agent itself (as if it came from the phone) is NOT sent back
    clipsync_agent::pasteboard::Pasteboard.set_text("came from the phone").unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(latest(&c, &server, &phone).await.len(), 1, "own write must not be echoed");

    stop_tx.send(true).unwrap();
    h.await.unwrap();
    while rx.try_recv().is_ok() {}
}

/// Moving this Mac to another group from the web page: the agent is told, fetches the new key and reports it.
#[tokio::test]
async fn moving_the_mac_to_another_group_changes_its_key() {
    let Ok(server) = std::env::var("CLIPSYNC_E2E_SERVER") else { return };
    let c = reqwest::Client::new();
    let (mac, phone) = account(&server, "mg").await;

    let (tx, mut rx) = mpsc::unbounded_channel();
    let (_stop, stop_rx) = watch::channel(false);
    let params = Params { server_url: server.clone(), token: mac.token.clone(), key: mac.group_key, account_key: mac.account_key, max_clip_bytes: 1_000_000 };
    let h = tokio::spawn(sync::run(params, Arc::new(Recorder::default()), tx, sync::new_shared(), stop_rx));
    wait_for(&mut rx, |e| matches!(e, Event::Status(Status::Connected))).await;
    wait_for(&mut rx, |e| matches!(e, Event::Group(n) if n == "Default")).await;

    // the phone (any device of the account) creates a group with a fresh key and moves the Mac there
    let work_key = crypto::generate_key();
    let wrapped = clipsync_agent::account::wrap_key(&phone.account_key, &work_key);
    let created: serde_json::Value = c.post(format!("{server}/api/groups")).bearer_auth(&phone.token)
        .json(&json!({"name": "Work", "wrappedKey": wrapped})).send().await.unwrap().json().await.unwrap();
    let devices: serde_json::Value = c.get(format!("{server}/api/devices")).bearer_auth(&phone.token).send().await.unwrap().json().await.unwrap();
    let mac_id = devices.as_array().unwrap().iter().find(|d| d["name"] == "test mac").unwrap()["id"].as_str().unwrap().to_string();
    let r = c.put(format!("{server}/api/devices/{mac_id}/group")).bearer_auth(&phone.token)
        .json(&json!({"groupId": created["id"]})).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200);

    match wait_for(&mut rx, |e| matches!(e, Event::KeyChanged { .. })).await {
        Event::KeyChanged { key, group_name } => {
            assert_eq!(key, work_key);
            assert_eq!(group_name, "Work");
        }
        _ => unreachable!(),
    }
    h.await.unwrap(); // the loop ends so the app can restart syncing with the new key
}

/// A pasteboard stand-in that holds one image and counts down changes.
struct ImageBoard(image::RgbaImage);
impl clipsync_agent::watch::Board for ImageBoard {
    fn change_count(&self) -> i64 {
        // starts at 1, then 2: the watcher ignores what is there when it starts and sends the "new" copy
        static N: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if n < 3 { 1 } else { 2 }
    }
    fn snapshot(&self) -> clipsync_agent::watch::Snapshot {
        clipsync_agent::watch::Snapshot { types: vec!["public.png".into()], text: None, has_image: true, files: vec![] }
    }
    fn read_image(&self) -> Option<image::RgbaImage> {
        Some(self.0.clone())
    }
}

#[derive(Default)]
struct ImageRecorder(Mutex<Vec<image::RgbaImage>>);
impl ClipSink for ImageRecorder {
    fn set_text(&self, _: &str) -> Result<(), String> {
        Ok(())
    }
    fn set_image(&self, img: &image::RgbaImage) -> Result<(), String> {
        self.0.lock().unwrap().push(img.clone());
        Ok(())
    }
}

#[tokio::test]
async fn an_image_copied_on_one_mac_arrives_pixel_for_pixel_on_another() {
    let Ok(server) = std::env::var("CLIPSYNC_E2E_SERVER") else { return };
    let (a, b) = account(&server, "img").await;
    // a "screenshot": flat colour areas, with transparency
    let img = image::RgbaImage::from_fn(900, 600, |x, y| image::Rgba([(x / 100 * 25) as u8, (y / 75 * 30) as u8, 180, if x < 20 { 128 } else { 255 }]));

    // receiver: the second device
    let sink = Arc::new(ImageRecorder::default());
    let (rtx, mut rrx) = mpsc::unbounded_channel();
    let (rstop_tx, rstop_rx) = watch::channel(false);
    let rparams = Params { server_url: server.clone(), token: b.token.clone(), key: b.group_key, account_key: b.account_key, max_clip_bytes: 1_000_000 };
    let rh = tokio::spawn(sync::run(rparams, sink.clone(), rtx, sync::new_shared(), rstop_rx));
    wait_for(&mut rrx, |e| matches!(e, Event::Status(Status::Connected))).await;
    wait_for(&mut rrx, |e| matches!(e, Event::Group(_))).await;
    tokio::time::sleep(Duration::from_millis(500)).await;

    // sender: the first device, watching a fake pasteboard
    let (tx, mut srx) = mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = watch::channel(false);
    let params = clipsync_agent::watch::Params { server_url: server.clone(), token: a.token.clone(), key: a.group_key, max_clip_bytes: 1_000_000, lan: None, lan_only: false };
    let h = tokio::spawn(clipsync_agent::watch::run(Arc::new(ImageBoard(img.clone())), params, tx, stop_rx));

    wait_for(&mut rrx, |e| matches!(e, Event::Clip { applied: true, .. })).await;
    let got = sink.0.lock().unwrap().clone();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].as_raw(), img.as_raw(), "lossless: every pixel must match");

    // the server only ever held ciphertext: the clip list shows an announcement, the blob is not a WebP
    let clips: Vec<serde_json::Value> = reqwest::Client::new().get(format!("{server}/api/clips")).bearer_auth(&b.token).send().await.unwrap().json().await.unwrap();
    assert_eq!(clips.len(), 1);
    assert!(!clips[0]["payload"].as_str().unwrap().contains("clipsync:image"));
    while srx.try_recv().is_ok() {}

    stop_tx.send(true).unwrap();
    rstop_tx.send(true).unwrap();
    h.await.unwrap();
    rh.await.unwrap();
}

struct FileBoard(Vec<std::path::PathBuf>);
impl clipsync_agent::watch::Board for FileBoard {
    fn change_count(&self) -> i64 {
        static N: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);
        if N.fetch_add(1, std::sync::atomic::Ordering::SeqCst) < 3 { 1 } else { 2 }
    }
    fn snapshot(&self) -> clipsync_agent::watch::Snapshot {
        // like a file manager: the names as text, plus the files themselves
        clipsync_agent::watch::Snapshot { types: vec![], text: Some("report.pdf".into()), has_image: false, files: self.0.clone() }
    }
}

#[derive(Default)]
struct FileRecorder(Mutex<Vec<std::path::PathBuf>>);
impl ClipSink for FileRecorder {
    fn set_text(&self, _: &str) -> Result<(), String> {
        Ok(())
    }
    fn set_files(&self, paths: &[std::path::PathBuf]) -> Result<(), String> {
        self.0.lock().unwrap().extend_from_slice(paths);
        Ok(())
    }
}

#[tokio::test]
async fn a_copied_file_is_saved_safely_on_the_other_device() {
    let Ok(server) = std::env::var("CLIPSYNC_E2E_SERVER") else { return };
    let home = std::env::temp_dir().join(format!("clipsync-e2e-home-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&home).unwrap();
    std::env::set_var("HOME", &home); // received files go to $HOME/Downloads/ClipSync
    let (a, b) = account(&server, "file").await;

    // a file with a hostile name, bigger than one encryption chunk
    let src = home.join("src");
    std::fs::create_dir_all(&src).unwrap();
    let sent = src.join("run me.exe");
    let content: Vec<u8> = (0..200_000u32).map(|i| (i * 7 % 251) as u8).collect();
    std::fs::write(&sent, &content).unwrap();

    let sink = Arc::new(FileRecorder::default());
    let (rtx, mut rrx) = mpsc::unbounded_channel();
    let (rstop_tx, rstop_rx) = watch::channel(false);
    let rparams = Params { server_url: server.clone(), token: b.token.clone(), key: b.group_key, account_key: b.account_key, max_clip_bytes: 1_000_000 };
    let rh = tokio::spawn(sync::run(rparams, sink.clone(), rtx, sync::new_shared(), rstop_rx));
    wait_for(&mut rrx, |e| matches!(e, Event::Status(Status::Connected))).await;
    wait_for(&mut rrx, |e| matches!(e, Event::Group(_))).await;
    tokio::time::sleep(Duration::from_millis(500)).await;

    let (tx, mut srx) = mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = watch::channel(false);
    let params = clipsync_agent::watch::Params { server_url: server.clone(), token: a.token.clone(), key: a.group_key, max_clip_bytes: 1_000_000, lan: None, lan_only: false };
    let h = tokio::spawn(clipsync_agent::watch::run(Arc::new(FileBoard(vec![sent.clone(), src.clone()])), params, tx, stop_rx));

    wait_for(&mut rrx, |e| matches!(e, Event::Clip { applied: true, .. })).await;
    let saved = sink.0.lock().unwrap().clone();
    assert_eq!(saved.len(), 1);
    assert_eq!(saved[0].file_name().unwrap(), "run me.exe.download", "runnable files lose their power");
    assert!(saved[0].starts_with(home.join("Downloads/ClipSync")));
    assert_eq!(std::fs::read(&saved[0]).unwrap(), content);
    // the folder was refused with a notice, not sent
    wait_for(&mut srx, |e| matches!(e, Event::Notice(m) if m.contains("folders"))).await;

    stop_tx.send(true).unwrap();
    rstop_tx.send(true).unwrap();
    h.await.unwrap();
    rh.await.unwrap();
    let _ = std::fs::remove_dir_all(&home);
}
