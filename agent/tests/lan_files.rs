//! A file over the server's 25 MB limit still reaches a device on the same network, with no server at all.
//! Own test binary because it points HOME at a temporary folder (received files are saved under ~/Downloads).

use clipsync_agent::lan::{Config, Lan, LanClip};
use clipsync_agent::sync::{self, ClipSink, Event, Params};
use clipsync_agent::watch::{self, Board, Snapshot};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, watch as tokio_watch};

const DEAD_SERVER: &str = "http://127.0.0.1:9";

#[derive(Default)]
struct Recorder(Mutex<Vec<PathBuf>>);
impl ClipSink for Recorder {
    fn set_text(&self, _: &str) -> Result<(), String> {
        Ok(())
    }
    fn set_files(&self, paths: &[PathBuf]) -> Result<(), String> {
        self.0.lock().unwrap().extend(paths.iter().cloned());
        Ok(())
    }
}

struct FileBoard {
    count: AtomicI64,
    files: Mutex<Vec<PathBuf>>,
}
impl Board for FileBoard {
    fn change_count(&self) -> i64 {
        self.count.load(Ordering::SeqCst)
    }
    fn snapshot(&self) -> Snapshot {
        Snapshot { types: vec!["public.file-url".into()], text: None, has_image: false, files: self.files.lock().unwrap().clone() }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_40_mb_file_travels_over_the_network_without_a_server_and_a_60_mb_one_is_refused() {
    let tmp = std::env::temp_dir().join(format!("clipsync-lanfiles-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    std::env::set_var("HOME", &tmp);
    let key = clipsync_agent::crypto::generate_key();

    let (lan_tx_b, lan_rx_b) = mpsc::unbounded_channel::<LanClip>();
    let b = Arc::new(Lan::start(Config { group_key: key, device_id: "bbbb".into() }, lan_tx_b, false).await.unwrap());
    let sink = Arc::new(Recorder::default());
    let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<Event>();
    let (stop_tx, stop_rx) = tokio_watch::channel(false);
    let params_b = Params { server_url: DEAD_SERVER.into(), token: "none".into(), key, account_key: [0; 32], max_clip_bytes: 1_000_000 };
    tokio::spawn(sync::run_lan(params_b, sink.clone(), ev_tx, sync::new_shared(), lan_rx_b, b.clone(), stop_rx.clone()));

    let (lan_tx_a, _unused) = mpsc::unbounded_channel::<LanClip>();
    let a = Arc::new(Lan::start(Config { group_key: key, device_id: "aaaa".into() }, lan_tx_a, false).await.unwrap());
    a.connect(SocketAddr::from(([127, 0, 0, 1], b.port))).await.unwrap();

    let big: Vec<u8> = (0..40 * 1024 * 1024).map(|i: usize| (i * 7 % 255) as u8).collect();
    let src = tmp.join("source");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("report.bin"), &big).unwrap();
    std::fs::write(src.join("too-big.bin"), vec![1u8; 60 * 1024 * 1024]).unwrap();

    let board = Arc::new(FileBoard { count: AtomicI64::new(1), files: Mutex::new(vec![]) });
    let (wtx, mut wrx) = mpsc::unbounded_channel::<Event>();
    let params_a = watch::Params { server_url: DEAD_SERVER.into(), token: "none".into(), key, max_clip_bytes: 1_000_000, lan: Some(a.clone()), lan_only: false };
    tokio::spawn(watch::run(board.clone(), params_a, wtx, stop_rx));
    tokio::time::sleep(Duration::from_millis(600)).await;

    *board.files.lock().unwrap() = vec![src.join("report.bin"), src.join("too-big.bin")];
    board.count.store(2, Ordering::SeqCst);

    for _ in 0..300 {
        if !sink.0.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let got = sink.0.lock().unwrap().clone();
    assert_eq!(got.len(), 1, "only the 40 MB file arrived: {got:?}");
    assert_eq!(std::fs::read(&got[0]).unwrap(), big, "the bytes are identical");
    assert!(got[0].starts_with(tmp.join("Downloads").join("ClipSync")));
    // the sender was told why the 60 MB file stayed behind
    let mut said = false;
    while let Ok(e) = wrx.try_recv() {
        if let Event::Notice(n) = e {
            said |= n.contains("too-big.bin") && n.contains("50 MB");
        }
    }
    assert!(said, "the sender gets a notice about the 60 MB file");
    while let Ok(e) = ev_rx.try_recv() {
        if let Event::Notice(n) = e {
            assert!(n.starts_with("Received"), "unexpected notice on the receiver: {n}");
        }
    }
    let _ = stop_tx.send(true);
    let _ = std::fs::remove_dir_all(&tmp);
}
