//! ClipSync Mac agent core: crypto, config, server API and the sync loop.
//! The tray UI lives in `main.rs`; everything here is testable without a GUI.

pub mod api;
pub mod config;
pub mod crypto;
pub mod pairing;
pub mod pasteboard;
pub mod sync;
pub mod watch;
