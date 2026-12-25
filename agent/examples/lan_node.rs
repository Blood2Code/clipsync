//! A same-network node for trying other clients (the Android app, tests) against the real agent code.
//!   cargo run --example lan_node -- <group key as 64 hex chars> [--discover]
//! Prints `PORT <n>` once it listens, prints every clip it receives (decrypted), and sends a fresh clip every 2 seconds
//! while at least one device is connected. It also offers a 30 MB blob (id 11111111-...) and, when a clip says
//! `fetch-me:<blob id>`, fetches that blob from the sender and prints `FETCHED <id> <bytes>`. Without --discover it does not advertise on mDNS.

use clipsync_agent::api::ClipDto;
use clipsync_agent::lan::{Config, Lan, LanClip};
use std::time::Duration;

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let hex = args.get(1).expect("usage: lan_node <64 hex chars> [--discover]");
    let key: [u8; 32] = (0..32).map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap()).collect::<Vec<_>>().try_into().unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<LanClip>();
    let lan = Lan::start(Config { group_key: key, device_id: "rust-node".into() }, tx, args.iter().any(|a| a == "--discover")).await.unwrap();
    println!("PORT {}", lan.port);
    // plaintext[i] = (i*7+3) mod 256, the pattern of tests/vectors/blob.json
    let plain: Vec<u8> = (0..30 * 1024 * 1024usize).map(|i| ((i * 7 + 3) % 256) as u8).collect();
    lan.offer_blob("11111111-1111-1111-1111-111111111111", std::sync::Arc::new(clipsync_agent::blob::seal(&key, "11111111-1111-1111-1111-111111111111", &plain)));
    let mut n = 0u32;
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    loop {
        tokio::select! {
            Some(c) = rx.recv() => {
                let text = clipsync_agent::crypto::decrypt(&key, &c.dto.payload).unwrap_or_else(|_| "<could not decrypt>".into());
                println!("GOT {} apply={} {}", c.dto.id, c.apply, text);
                if let Some(id) = text.strip_prefix("fetch-me:") {
                    match lan.fetch_blob(&c.peer, id, clipsync_agent::lan::sealed_len(50 * 1024 * 1024)).await {
                        Ok(b) => match clipsync_agent::blob::open(&key, id, &b) {
                            Ok(p) => println!("FETCHED {id} {} ok={}", p.len(), p.iter().enumerate().all(|(i, x)| *x == ((i * 7 + 3) % 256) as u8)),
                            Err(e) => println!("FETCH-FAILED {id} {e}"),
                        },
                        Err(e) => println!("FETCH-FAILED {id} {e}"),
                    }
                }
            }
            _ = tick.tick() => {
                if lan.peer_count() > 0 {
                    n += 1;
                    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
                    lan.broadcast(&ClipDto { id: format!("rust-{n}"), payload: clipsync_agent::crypto::encrypt(&key, &format!("from the agent #{n}")), created_at: now });
                    println!("SENT rust-{n}");
                }
            }
        }
    }
}
