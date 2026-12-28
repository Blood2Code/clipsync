//! Same-network sync with no server at all: the "server" address below points at nothing.
//! Runs without any setup (loopback only): `cargo test --test lan`.

use clipsync_agent::lan::{Config, Lan, LanClip};
use clipsync_agent::sync::{self, ClipSink, Event, Params};
use clipsync_agent::watch::{self, Board, Snapshot};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, watch as tokio_watch};

const DEAD_SERVER: &str = "http://127.0.0.1:9";

#[derive(Default)]
struct Recorder(Mutex<Vec<String>>);
impl ClipSink for Recorder {
    fn set_text(&self, text: &str) -> Result<(), String> {
        self.0.lock().unwrap().push(text.to_string());
        Ok(())
    }
}

/// A clipboard we control from the test.
struct FakeBoard {
    count: AtomicI64,
    text: Mutex<String>,
}
impl Board for FakeBoard {
    fn change_count(&self) -> i64 {
        self.count.load(Ordering::SeqCst)
    }
    fn snapshot(&self) -> Snapshot {
        Snapshot { types: vec!["public.utf8-plain-text".into()], text: Some(self.text.lock().unwrap().clone()), has_image: false, files: vec![] }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_copy_reaches_the_other_device_while_the_server_is_unreachable() {
    let key = clipsync_agent::crypto::generate_key();

    // device B (receiver)
    let (lan_tx_b, lan_rx_b) = mpsc::unbounded_channel::<LanClip>();
    let b = Arc::new(Lan::start(Config { group_key: key, device_id: "bbbb".into() }, lan_tx_b, false).await.unwrap());
    let sink = Arc::new(Recorder::default());
    let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<Event>();
    let (stop_tx, stop_rx) = tokio_watch::channel(false);
    let params_b = Params { server_url: DEAD_SERVER.into(), token: "none".into(), key, account_key: [0; 32], max_clip_bytes: 1_000_000 };
    tokio::spawn(sync::run_lan(params_b, sink.clone(), ev_tx, sync::new_shared(), lan_rx_b, b.clone(), false, stop_rx.clone()));

    // device A (sender): its watcher sees the copy and sends it over the network
    let (lan_tx_a, _unused) = mpsc::unbounded_channel::<LanClip>();
    let a = Arc::new(Lan::start(Config { group_key: key, device_id: "aaaa".into() }, lan_tx_a, false).await.unwrap());
    a.connect(SocketAddr::from(([127, 0, 0, 1], b.port))).await.unwrap();

    let board = Arc::new(FakeBoard { count: AtomicI64::new(1), text: Mutex::new(String::new()) });
    let (wtx, _wrx) = mpsc::unbounded_channel::<Event>();
    let params_a = watch::Params { server_url: DEAD_SERVER.into(), token: "none".into(), key, max_clip_bytes: 1_000_000, lan: Some(a.clone()), lan_only: false };
    tokio::spawn(watch::run(board.clone(), params_a, wtx, stop_rx));
    tokio::time::sleep(Duration::from_millis(600)).await;

    *board.text.lock().unwrap() = "salom from the same Wi-Fi 🚀".into();
    board.count.store(2, Ordering::SeqCst);

    for _ in 0..50 {
        if !sink.0.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(sink.0.lock().unwrap().as_slice(), ["salom from the same Wi-Fi 🚀"], "arrived once, without any server");
    while let Ok(e) = ev_rx.try_recv() {
        assert!(!matches!(e, Event::Notice(_)), "no error notices: {e:?}");
    }
    let _ = stop_tx.send(true);
}

/// "Directly on this network" means the server is never contacted: a listener that stands in for it sees no connection,
/// the clip still arrives, and the sender reports it for the page on this computer.
#[tokio::test(flavor = "multi_thread")]
async fn lan_only_never_touches_the_server_and_reports_what_was_sent() {
    let fake_server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_url = format!("http://{}", fake_server.local_addr().unwrap());
    let contacted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let c = contacted.clone();
    tokio::spawn(async move {
        loop {
            if fake_server.accept().await.is_ok() {
                c.fetch_add(1, Ordering::SeqCst);
            }
        }
    });
    let key = clipsync_agent::crypto::generate_key();
    let (lan_tx_b, lan_rx_b) = mpsc::unbounded_channel::<LanClip>();
    let b = Arc::new(Lan::start(Config { group_key: key, device_id: "bbbb".into() }, lan_tx_b, false).await.unwrap());
    let sink = Arc::new(Recorder::default());
    let (ev_tx, _ev_rx) = mpsc::unbounded_channel::<Event>();
    let (stop_tx, stop_rx) = tokio_watch::channel(false);
    let params_b = Params { server_url: DEAD_SERVER.into(), token: "none".into(), key, account_key: [0; 32], max_clip_bytes: 1_000_000 };
    tokio::spawn(sync::run_lan(params_b, sink.clone(), ev_tx, sync::new_shared(), lan_rx_b, b.clone(), false, stop_rx.clone()));

    let (lan_tx_a, _unused) = mpsc::unbounded_channel::<LanClip>();
    let a = Arc::new(Lan::start(Config { group_key: key, device_id: "aaaa".into() }, lan_tx_a, false).await.unwrap());
    a.connect(SocketAddr::from(([127, 0, 0, 1], b.port))).await.unwrap();
    let board = Arc::new(FakeBoard { count: AtomicI64::new(1), text: Mutex::new(String::new()) });
    let (wtx, mut wrx) = mpsc::unbounded_channel::<Event>();
    let params_a = watch::Params { server_url: server_url.clone(), token: "tok".into(), key, max_clip_bytes: 1_000_000, lan: Some(a.clone()), lan_only: true };
    tokio::spawn(watch::run(board.clone(), params_a, wtx, stop_rx));
    tokio::time::sleep(Duration::from_millis(600)).await;
    *board.text.lock().unwrap() = "only on the Wi-Fi".into();
    board.count.store(2, Ordering::SeqCst);
    for _ in 0..50 {
        if !sink.0.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(sink.0.lock().unwrap().as_slice(), ["only on the Wi-Fi"]);
    let mut sent = None;
    while let Ok(e) = wrx.try_recv() {
        if let Event::Sent(item) = e {
            sent = Some(item.text);
        }
    }
    assert_eq!(sent.as_deref(), Some("only on the Wi-Fi"));
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(contacted.load(Ordering::SeqCst), 0, "the server was never contacted");
    let _ = stop_tx.send(true);
}

/// Fail closed: if direct sync is switched on but did not start, a copy is not sent to the server instead.
#[tokio::test(flavor = "multi_thread")]
async fn lan_only_without_a_running_network_node_sends_nothing_anywhere() {
    let fake_server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_url = format!("http://{}", fake_server.local_addr().unwrap());
    let contacted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let c = contacted.clone();
    tokio::spawn(async move {
        loop {
            if fake_server.accept().await.is_ok() {
                c.fetch_add(1, Ordering::SeqCst);
            }
        }
    });
    let key = clipsync_agent::crypto::generate_key();
    let (stop_tx, stop_rx) = tokio_watch::channel(false);
    let board = Arc::new(FakeBoard { count: AtomicI64::new(1), text: Mutex::new(String::new()) });
    let (wtx, mut wrx) = mpsc::unbounded_channel::<Event>();
    let params = watch::Params { server_url, token: "tok".into(), key, max_clip_bytes: 1_000_000, lan: None, lan_only: true };
    tokio::spawn(watch::run(board.clone(), params, wtx, stop_rx));
    tokio::time::sleep(Duration::from_millis(600)).await;
    *board.text.lock().unwrap() = "private".into();
    board.count.store(2, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(contacted.load(Ordering::SeqCst), 0, "nothing went to the server");
    let mut told = false;
    while let Ok(e) = wrx.try_recv() {
        told |= matches!(e, Event::Notice(n) if n.contains("not running"));
    }
    assert!(told, "the user is told why nothing was sent");
    let _ = stop_tx.send(true);
}

/// Direct-only mode still checks, with one small request, that the device is not revoked: a rejected token ends the session,
/// and an unreachable server is reported as a failed check and tried again later.
#[tokio::test(flavor = "multi_thread")]
async fn the_control_check_ends_a_revoked_device_and_tolerates_an_offline_server() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", server.local_addr().unwrap());
    let seen_auth = Arc::new(Mutex::new(String::new()));
    let sa = seen_auth.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = server.accept().await {
            let mut buf = vec![0u8; 4096];
            let n = s.read(&mut buf).await.unwrap_or(0);
            *sa.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).to_string();
            let _ = s.write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
        }
    });
    let key = clipsync_agent::crypto::generate_key();
    let p = Params { server_url: url, token: "revoked-token".into(), key, account_key: [0; 32], max_clip_bytes: 1_000_000 };
    let (tx, mut rx) = mpsc::unbounded_channel::<Event>();
    let (_stop_tx, stop_rx) = tokio_watch::channel(false);
    sync::run_control_check(p, tx, stop_rx).await; // returns by itself after a rejection
    let first = rx.try_recv().expect("an event");
    assert!(matches!(first, Event::Status(sync::Status::AuthFailed)), "{first:?}");
    let request = seen_auth.lock().unwrap().clone();
    assert!(request.starts_with("GET /api/me") && request.contains("revoked-token"), "one authenticated request to /api/me: {request}");
    let line = request.lines().next().unwrap_or("");
    assert!(!line.contains("/api/clips") && !line.contains("/api/blobs"), "no clip data is requested: {line}");

    // an unreachable server: nothing happens, and it stops when asked
    let dead = Params { server_url: "http://127.0.0.1:9".into(), token: "t".into(), key, account_key: [0; 32], max_clip_bytes: 1_000_000 };
    let (tx2, mut rx2) = mpsc::unbounded_channel::<Event>();
    let (stop_tx2, stop_rx2) = tokio_watch::channel(false);
    let task = tokio::spawn(sync::run_control_check(dead, tx2, stop_rx2));
    tokio::time::sleep(Duration::from_millis(800)).await;
    // an unreachable server is reported as a failed check (the app decides what the 24 hour limit means), never as a rejection
    let mut failed = false;
    while let Ok(e) = rx2.try_recv() {
        assert!(matches!(e, Event::CheckFailed), "only CheckFailed while the server cannot be reached: {e:?}");
        failed = true;
    }
    assert!(failed, "the failed check is reported");
    let _ = stop_tx2.send(true);
    tokio::time::timeout(Duration::from_secs(2), task).await.expect("stops when asked").unwrap();
}
