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
    tokio::spawn(sync::run_lan(params_b, sink.clone(), ev_tx, sync::new_shared(), lan_rx_b, b.clone(), stop_rx.clone()));

    // device A (sender): its watcher sees the copy and sends it over the network
    let (lan_tx_a, _unused) = mpsc::unbounded_channel::<LanClip>();
    let a = Arc::new(Lan::start(Config { group_key: key, device_id: "aaaa".into() }, lan_tx_a, false).await.unwrap());
    a.connect(SocketAddr::from(([127, 0, 0, 1], b.port))).await.unwrap();

    let board = Arc::new(FakeBoard { count: AtomicI64::new(1), text: Mutex::new(String::new()) });
    let (wtx, _wrx) = mpsc::unbounded_channel::<Event>();
    let params_a = watch::Params { server_url: DEAD_SERVER.into(), token: "none".into(), key, max_clip_bytes: 1_000_000, lan: Some(a.clone()) };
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
