//! ClipSync Mac agent core: crypto, config, server API and the sync loop.
//! The tray UI lives in `main.rs`; everything here is testable without a GUI.

pub mod account;
pub mod api;
pub mod auth;
pub mod blob;
pub mod config;
pub mod crypto;
pub mod deeplink;
pub mod history;
pub mod image;
pub mod lan;
pub mod local;
pub mod pairing;
pub mod platform;
pub mod pasteboard;
pub mod sync;
pub mod watch;
