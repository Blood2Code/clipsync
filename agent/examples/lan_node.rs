//! A same-network node for trying other clients (the Android app, tests) against the real agent code.
//!   cargo run --example lan_node -- <group key as 64 hex chars> [--discover]
//! Prints `PORT <n>` once it listens, prints every clip it receives (decrypted), and sends a fresh clip every 2 seconds
//! while at least one device is connected. Without --discover it does not advertise on mDNS.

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
    let mut n = 0u32;
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    loop {
        tokio::select! {
            Some(c) = rx.recv() => {
                let text = clipsync_agent::crypto::decrypt(&key, &c.dto.payload).unwrap_or_else(|_| "<could not decrypt>".into());
                println!("GOT {} apply={} {}", c.dto.id, c.apply, text);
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
