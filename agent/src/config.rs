//! Non-secret settings, stored as JSON in the user's config directory (macOS: ~/Library/Application Support/ClipSync,
//! Windows: %APPDATA%\ClipSync, Linux: ~/.config/clipsync). The device token and the keys live in the OS secret store, never here.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Direct sync stops when the server has not confirmed this device for this long.
pub const LAN_MAX_OFFLINE_SECS: u64 = 24 * 3600;

/// How far a confirmation may lie in the future before the clock is not trusted.
const CLOCK_SKEW_SECS: u64 = 300;

/// Direct sync needs a recent answer from the server. No answer yet (0), one that is too old, and one that lies in the
/// future (the clock was set back) all count as expired, so the only way back is a real answer from the server.
pub fn lan_check_expired(last_verified: u64, now: u64) -> bool {
    last_verified == 0 || last_verified > now.saturating_add(CLOCK_SKEW_SECS) || now.saturating_sub(last_verified) > LAN_MAX_OFFLINE_SECS
}

pub const DEFAULT_MAX_CLIP_BYTES: usize = 1_048_576;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(default)]
pub struct Config {
    pub server_url: String,
    pub username: String,
    pub max_clip_bytes: usize,
    pub paused: bool,
    pub autostart: bool,
    pub autostart_initialized: bool,
    /// Mac → phone: send what you copy on this Mac to your other devices. Off until the user enables it.
    pub send_mac_clipboard: bool,
    /// The one-time question "share this computer's clipboard?" has been answered (the answer is `send_mac_clipboard`).
    pub share_asked: bool,
    /// Sync directly with your other devices on the same network, without the server on the path.
    /// Off until the user enables it: it opens a listening port while the app runs.
    pub lan_sync: bool,
    /// Unix seconds of the last time the server answered the direct-only account check (0 = never). Only that answer writes
    /// it; direct sync needs it to be recent (`LAN_MAX_OFFLINE_SECS`). Not a secret; a modified app can change it (see docs/protocol.md).
    pub last_verified: u64,
    /// Keep a clipboard history on this computer (in memory only, no account needed).
    pub history_enabled: bool,
    /// macOS: holding Command and Control together opens the history.
    pub history_hotkey: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            server_url: String::new(),
            username: String::new(),
            max_clip_bytes: DEFAULT_MAX_CLIP_BYTES,
            paused: false,
            autostart: false, // asked once after the first sign-in, never switched on silently
            autostart_initialized: false,
            send_mac_clipboard: false,
            share_asked: false,
            lan_sync: false,
            last_verified: 0,
            history_enabled: true,
            history_hotkey: true,
        }
    }
}

pub fn data_dir() -> PathBuf {
    if let Ok(p) = std::env::var("CLIPSYNC_HOME") {
        return PathBuf::from(p);
    }
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
        PathBuf::from(home).join("Library/Application Support/ClipSync")
    }
    #[cfg(windows)]
    {
        PathBuf::from(std::env::var("APPDATA").unwrap_or_else(|_| ".".into())).join("ClipSync")
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".into())).join(".config"))
            .join("clipsync")
    }
}

impl Config {
    pub fn path() -> PathBuf {
        data_dir().join("config.json")
    }

    pub fn load() -> Config {
        std::fs::read_to_string(Self::path())
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) -> std::io::Result<()> {
        let path = Self::path();
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(path, serde_json::to_string_pretty(self).unwrap())
    }
}

/// Accepts https:// anywhere and http:// only for loopback (local testing). Parsed with a real URL parser; no user
/// name, password, query, fragment, path, spaces or control characters. Returns the origin without trailing slash.
/// Tests that point CLIPSYNC_HOME (a process-wide variable) at their own folder take this lock, so they cannot interfere.
#[cfg(test)]
pub static TEST_HOME_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub fn normalize_server_url(input: &str) -> Result<String, String> {
    let s = input.trim();
    if s.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("the URL contains spaces or control characters".into());
    }
    let u = reqwest::Url::parse(s).map_err(|_| "URL must start with https:// (or http://localhost for local tests)".to_string())?;
    let host = u.host_str().filter(|h| !h.is_empty()).ok_or("URL has no host")?;
    if !u.username().is_empty() || u.password().is_some() || u.query().is_some() || u.fragment().is_some() || !matches!(u.path(), "" | "/") {
        return Err("the URL must be just the server address, e.g. https://clipboard.example.com".into());
    }
    match u.scheme() {
        "https" => {}
        "http" if matches!(host, "localhost" | "127.0.0.1" | "[::1]") => {}
        "http" => return Err("plain http is only allowed for localhost; use https://".into()),
        _ => return Err("URL must start with https://".into()),
    }
    Ok(u.origin().ascii_serialization())
}

/// What to show a person for a server: the parsed host (punycode for look-alike letters) and port.
pub fn display_host(server_url: &str) -> String {
    reqwest::Url::parse(server_url)
        .ok()
        .map(|u| match (u.host_str(), u.port()) {
            (Some(h), Some(p)) => format!("{h}:{p}"),
            (Some(h), None) => h.to_string(),
            _ => "?".into(),
        })
        .unwrap_or_else(|| "?".into())
}

/// http(s)://host -> ws(s)://host/ws
pub fn ws_url(server_url: &str) -> String {
    let base = server_url.trim_end_matches('/');
    let swapped = if let Some(r) = base.strip_prefix("https://") {
        format!("wss://{r}")
    } else if let Some(r) = base.strip_prefix("http://") {
        format!("ws://{r}")
    } else {
        base.to_string()
    };
    format!("{swapped}/ws")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_rules() {
        assert_eq!(normalize_server_url(" https://clip.example.com/ ").unwrap(), "https://clip.example.com");
        assert_eq!(normalize_server_url("http://localhost:8080").unwrap(), "http://localhost:8080");
        assert!(normalize_server_url("http://clip.example.com").is_err());
        assert!(normalize_server_url("clip.example.com").is_err());
        assert!(normalize_server_url("ftp://x").is_err());
        assert!(normalize_server_url("https://").is_err());
        assert!(normalize_server_url("https://good.example@evil.example").is_err());
        assert!(normalize_server_url("https://a.example/path?x=1").is_err());
        assert!(normalize_server_url("https://a.example\nb").is_err());
        assert_eq!(display_host("https://a.example:8443"), "a.example:8443");
    }

    #[test]
    fn websocket_url() {
        assert_eq!(ws_url("https://a.b"), "wss://a.b/ws");
        assert_eq!(ws_url("http://localhost:8080/"), "ws://localhost:8080/ws");
    }

    #[test]
    fn config_roundtrip_and_defaults() {
        let _env = crate::config::TEST_HOME_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("clipsync-test-{}", uuid::Uuid::new_v4()));
        std::env::set_var("CLIPSYNC_HOME", &dir);
        assert_eq!(Config::load(), Config::default());
        let c = Config { server_url: "https://x".into(), max_clip_bytes: 5, ..Config::default() };
        c.save().unwrap();
        assert_eq!(Config::load(), c);
        // unknown / missing fields fall back to defaults
        std::fs::write(Config::path(), r#"{"server_url":"https://y"}"#).unwrap();
        assert_eq!(Config::load().max_clip_bytes, DEFAULT_MAX_CLIP_BYTES);
        std::fs::remove_dir_all(dir).ok();
    }
}

#[cfg(test)]
mod offline_limit_tests {
    use super::*;

    #[test]
    fn direct_sync_stops_after_24_hours_without_the_server() {
        let day = LAN_MAX_OFFLINE_SECS;
        assert!(lan_check_expired(0, 10 * day), "never confirmed: direct sync waits for the first answer");
        assert!(!lan_check_expired(1000, 1000 + day), "exactly 24 hours is still fine");
        assert!(lan_check_expired(1000, 1000 + day + 1));
        assert!(!lan_check_expired(1000 + 200, 1000), "a little clock skew is tolerated");
        assert!(lan_check_expired(1000 + 301, 1000), "a confirmation from the future means the clock was set back: ask the server again");
    }
}
