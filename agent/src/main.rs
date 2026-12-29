//! ClipSync tray agent for macOS, Windows and Linux. OS-specific parts live in `platform`.
#![cfg_attr(windows, windows_subsystem = "windows")]

use clipsync_agent::api;
use clipsync_agent::config::{self, Config};
use clipsync_agent::auth;
use clipsync_agent::crypto::Key;
use clipsync_agent::history::{self, History};
use clipsync_agent::lan::{self, Lan};
use clipsync_agent::local;
use clipsync_agent::pairing;
use clipsync_agent::pasteboard::Pasteboard;
use clipsync_agent::platform::{self, notify, open, prompt, set_autostart};
use clipsync_agent::watch::{self as mac_watch, SystemBoard};
use clipsync_agent::sync::{self, ClipItem, ClipSink, Event, Params, SharedState, Status};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;
use tao::event::{Event as TaoEvent, StartCause};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
#[cfg(target_os = "macos")]
use tao::platform::macos::{ActivationPolicy, EventLoopExtMacOS};
use tokio::runtime::Runtime;
use tokio::sync::{mpsc, watch};
use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

const KEYCHAIN_SERVICE: &str = "ClipSync";
const HISTORY_SHOWN: usize = 10;

// ---------------------------------------------------------------- secrets (the OS secret store)

fn entry(name: &str) -> Option<keyring::Entry> {
    keyring::Entry::new(KEYCHAIN_SERVICE, name).ok()
}

fn load_token() -> Option<String> {
    entry("device-token")?.get_password().ok()
}

fn load_key() -> Option<Key> {
    entry("encryption-key")?.get_secret().ok()?.try_into().ok()
}

/// The account key wraps every group key and is what a pairing QR carries.
fn load_account_key() -> Option<Key> {
    entry("account-key")?.get_secret().ok()?.try_into().ok()
}

fn store_secret(name: &str, secret: &[u8]) -> Result<(), String> {
    entry(name).ok_or("keychain unavailable")?.set_secret(secret).map_err(|e| e.to_string())
}

fn store_credentials(token: &str, account_key: &Key, group_key: &Key) -> Result<(), String> {
    entry("device-token").ok_or("keychain unavailable")?.set_password(token).map_err(|e| e.to_string())?;
    store_secret("account-key", account_key)?;
    store_secret("encryption-key", group_key) // the key of the group this computer is in
}

fn clear_credentials() {
    for n in ["device-token", "account-key", "encryption-key"] {
        if let Some(e) = entry(n) {
            let _ = e.delete_credential();
        }
    }
}

fn make_icon() -> Icon {
    // 36x36 clipboard glyph, black on transparent (used as a template image so macOS tints it)
    const N: u32 = 36;
    let mut px = vec![0u8; (N * N * 4) as usize];
    let mut set = |x: u32, y: u32| {
        let i = ((y * N + x) * 4) as usize;
        px[i..i + 4].copy_from_slice(&[0, 0, 0, 255]);
    };
    for y in 6..32 {
        for x in 8..28 {
            let border = x < 10 || x >= 26 || y < 8 || y >= 30;
            let lines = (14..=22).contains(&x) && matches!(y, 16 | 17 | 21 | 22 | 26 | 27) || (11..=24).contains(&x) && matches!(y, 16 | 17 | 21 | 22 | 26 | 27);
            let clip = (13..23).contains(&x) && y < 12;
            if border || lines || clip {
                set(x, y);
            }
        }
    }
    for y in 3..9 {
        for x in 14..22 {
            set(x, y);
        }
    }
    Icon::from_rgba(px, N, N).expect("icon")
}

// ---------------------------------------------------------------- app

enum UserEvent {
    Menu(MenuEvent),
    Sync(Event),
    LoggedIn { token: String, account_key: Key, group_key: Key, group_name: String, server_url: String, username: String },
    DeepLink(String),
    Info(String),
    ShareAnswer(bool),
    AutostartAnswer(bool),
    ServerUrl(String),
    MaxClip(usize),
    HistoryAdd(String),
    /// macOS: Command and Control were held together
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    ShowHistory,
}

/// Menu and Submenu both take items; this lets one function fill either.
trait HistoryMenu {
    fn add(&self, item: &dyn tray_icon::menu::IsMenuItem) -> tray_icon::menu::Result<()>;
}
impl HistoryMenu for Menu {
    fn add(&self, item: &dyn tray_icon::menu::IsMenuItem) -> tray_icon::menu::Result<()> { self.append(item) }
}
impl HistoryMenu for Submenu {
    fn add(&self, item: &dyn tray_icon::menu::IsMenuItem) -> tray_icon::menu::Result<()> { self.append(item) }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

struct App {
    rt: Runtime,
    proxy: EventLoopProxy<UserEvent>,
    cfg: Config,
    token: Option<String>,
    account_key: Option<Key>,
    key: Option<Key>,
    group_name: String,
    status: Status,
    history: VecDeque<ClipItem>,
    /// What was copied on this computer (memory only, no account needed)
    local_history: History,
    history_stop: Option<watch::Sender<bool>>,
    shared: SharedState,
    stop: Option<watch::Sender<bool>>,
    watch_stop: Option<watch::Sender<bool>>,
    lan: Option<Arc<Lan>>,
    /// clips shown on the page on this computer (only while syncing directly on the network)
    local_clips: local::Store,
    local_port: Option<u16>,
    local_access: Arc<local::Access>,
    tray: Option<TrayIcon>,
    qr_dir: Option<PathBuf>,
    /// started by a clipsync:// link: do not also open the password form
    link_pending: bool,
}

impl App {
    fn signed_in(&self) -> bool {
        self.token.is_some() && self.key.is_some() && self.account_key.is_some()
    }

    fn start_sync(&mut self) {
        self.stop_sync();
        if self.cfg.paused || !self.signed_in() || self.cfg.server_url.is_empty() {
            return;
        }
        let params = Params {
            server_url: self.cfg.server_url.clone(),
            token: self.token.clone().unwrap(),
            key: self.key.unwrap(),
            account_key: self.account_key.unwrap(),
            max_clip_bytes: self.cfg.max_clip_bytes,
        };
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (stop_tx, stop_rx) = watch::channel(false);
        let proxy = self.proxy.clone();
        self.rt.spawn(async move {
            while let Some(e) = rx.recv().await {
                if proxy.send_event(UserEvent::Sync(e)).is_err() {
                    break;
                }
            }
        });
        let now = unix_now();
        // no recent answer from the server (never, 24 hours ago, or the clock was set back): no direct sync until there is one.
        // Switching the mode off and on does not help: only the server's answer sets the time (the check retries every minute)
        let expired = self.cfg.lan_sync && config::lan_check_expired(self.cfg.last_verified, now);
        if self.cfg.lan_sync && !expired {
            let (lan_tx, lan_rx) = mpsc::unbounded_channel();
            let lan_cfg = lan::Config { group_key: self.key.unwrap(), device_id: uuid::Uuid::new_v4().simple().to_string() };
            match self.rt.block_on(Lan::start(lan_cfg, lan_tx, true)) {
                Ok(l) => {
                    // a deletion a peer tells us about also leaves the menu history
                    let (del_tx, mut del_rx) = mpsc::unbounded_channel::<String>();
                    l.on_deleted(del_tx);
                    let proxy = self.proxy.clone();
                    self.rt.spawn(async move {
                        while let Some(id) = del_rx.recv().await {
                            if proxy.send_event(UserEvent::Sync(Event::Deleted(id))).is_err() { break; }
                        }
                    });
                    let l = Arc::new(l);
                    self.lan = Some(l.clone());
                    // a new session secret every time the page server starts; nothing about it is written to disk
                    self.local_access = local::Access::new();
                    self.local_port = self.rt.block_on(local::serve(self.local_clips.clone(), self.local_access.clone(), stop_rx.clone())).ok();
                    self.rt.spawn(sync::run_lan(params.clone(), Arc::new(Pasteboard), tx.clone(), self.shared.clone(), lan_rx, l, self.cfg.lan_sync, stop_rx.clone()));
                }
                Err(e) => notify(&format!("Could not start syncing on this network: {e}")),
            }
        }
        // direct-only mode: once the network node runs, this device does not connect to the server at all
        // (no WebSocket, no pings); if the node could not start we stay on the server so the device is not silent
        let direct_only = self.cfg.lan_sync && (self.lan.is_some() || expired);
        if direct_only {
            // the only request left: "am I still allowed, and still in the same group?" (see the function's comment)
            self.rt.spawn(sync::run_control_check(params, tx, stop_rx));
        } else {
            self.rt.spawn(sync::run(params, Arc::new(Pasteboard), tx, self.shared.clone(), stop_rx));
        }
        self.stop = Some(stop_tx);
        self.status = if expired { Status::DirectPaused } else if direct_only { Status::Direct } else { Status::Connecting };
        self.start_watch();
    }

    /// Computer → other devices: only while the user has turned it on, and never while paused or signed out.
    /// (Re)starts the local clipboard history: works without an account and without the network.
    fn start_history(&mut self) {
        if let Some(s) = self.history_stop.take() {
            let _ = s.send(true);
        }
        #[cfg(target_os = "macos")]
        history::hotkey::set_enabled(self.cfg.history_enabled && self.cfg.history_hotkey);
        if !self.cfg.history_enabled {
            return;
        }
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (stop_tx, stop_rx) = watch::channel(false);
        let proxy = self.proxy.clone();
        self.rt.spawn(async move {
            while let Some(text) = rx.recv().await {
                if proxy.send_event(UserEvent::HistoryAdd(text)).is_err() {
                    break;
                }
            }
        });
        self.rt.spawn(history::watch_board(Arc::new(SystemBoard), tx, stop_rx));
        self.history_stop = Some(stop_tx);
    }

    fn history_menu_items(&self, menu: &dyn HistoryMenu, shown: usize) {
        if self.local_history.is_empty() {
            let _ = menu.add(&MenuItem::with_id("none", if self.cfg.history_enabled { "(nothing copied yet)" } else { "(history is off, see Settings)" }, false, None));
        }
        for (id, t) in self.local_history.iter().take(shown) {
            let _ = menu.add(&MenuItem::with_id(format!("hist:{id}"), history::menu_line(t, 60), true, None));
        }
    }

    fn start_watch(&mut self) {
        self.stop_watch();
        if !self.cfg.send_mac_clipboard || self.cfg.paused || !self.signed_in() || self.cfg.server_url.is_empty() {
            return;
        }
        let params = mac_watch::Params {
            server_url: self.cfg.server_url.clone(),
            token: self.token.clone().unwrap(),
            key: self.key.unwrap(),
            max_clip_bytes: self.cfg.max_clip_bytes,
            lan: self.lan.clone(),
            // directly on the network means just that: nothing goes through the server
            lan_only: self.cfg.lan_sync,
        };
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (stop_tx, stop_rx) = watch::channel(false);
        let proxy = self.proxy.clone();
        self.rt.spawn(async move {
            while let Some(e) = rx.recv().await {
                if proxy.send_event(UserEvent::Sync(e)).is_err() {
                    break;
                }
            }
        });
        self.rt.spawn(mac_watch::run(Arc::new(SystemBoard), params, tx, stop_rx));
        self.watch_stop = Some(stop_tx);
    }

    fn stop_watch(&mut self) {
        if let Some(s) = self.watch_stop.take() {
            let _ = s.send(true);
        }
    }

    fn stop_sync(&mut self) {
        self.stop_watch();
        if let Some(l) = self.lan.take() {
            l.stop();
        }
        self.local_port = None;
        if let Some(s) = self.stop.take() {
            let _ = s.send(true);
        }
    }

    fn status_line(&self) -> String {
        if !self.signed_in() {
            return "○ Not signed in".into();
        }
        if self.cfg.paused {
            return "⏸ Paused".into();
        }
        match &self.status {
            Status::Connecting => "◌ Connecting…".into(),
            Status::Connected if self.group_name.is_empty() => format!("● Connected as {}", self.cfg.username),
            Status::Connected => format!("● Connected as {} · group {}", self.cfg.username, self.group_name),
            Status::Direct => "● Direct on this network only (server not used)".into(),
            Status::DirectPaused => "⚠ Direct sync paused: waiting for the server to confirm this device (needed every 24 hours)".into(),
            Status::Reconnecting(why) => format!("◌ Reconnecting… ({})", why.chars().take(40).collect::<String>()),
            Status::AuthFailed => "⚠ Signed out by server, sign in again".into(),
        }
    }

    fn build_menu(&self) -> Menu {
        let menu = Menu::new();
        let item = |id: &str, text: &str, enabled: bool| MenuItem::with_id(id, text, enabled, None);
        let _ = menu.append(&item("status", &self.status_line(), false));
        let _ = menu.append(&PredefinedMenuItem::separator());

        let hist = Submenu::new("Clipboard history (this computer only)", true);
        self.history_menu_items(&hist, 15);
        if !self.local_history.is_empty() {
            let _ = hist.append(&PredefinedMenuItem::separator());
            let _ = hist.append(&item("hist_clear", "Clear history", true));
        }
        let _ = menu.append(&hist);

        if self.signed_in() {
            let recent = Submenu::new("Recent clips", true);
            if self.history.is_empty() {
                let _ = recent.append(&item("none", "(nothing yet)", false));
            }
            for (i, c) in self.history.iter().take(HISTORY_SHOWN).enumerate() {
                let mut line: String = c.text.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(48).collect();
                if line.is_empty() {
                    line = "(blank)".into();
                }
                let _ = recent.append(&item(&format!("clip:{i}"), &line, true));
            }
            let _ = menu.append(&recent);
            let _ = menu.append(&item("files", "Open received files folder", true));
            let _ = menu.append(&PredefinedMenuItem::separator());
            let _ = menu.append(&CheckMenuItem::with_id("sendmac", "Share this computer's clipboard", true, self.cfg.send_mac_clipboard, None));
            let _ = menu.append(&CheckMenuItem::with_id("pause", "Pause syncing", true, self.cfg.paused, None));
            let _ = menu.append(&PredefinedMenuItem::separator());
            if self.local_port.is_some() {
                let _ = menu.append(&item("localpage", "Open local page (this computer only)", true));
            }
            let _ = menu.append(&item("web", "Open web", true));
            let _ = menu.append(&item("qr", "Pair phone (show QR)…", true));
        } else {
            let _ = menu.append(&item("browser", "Sign in with browser…", true));
            let _ = menu.append(&item("login", "Sign in with password…", true));
        }

        let _ = menu.append(&PredefinedMenuItem::separator());
        let settings = Submenu::new("Settings", true);
        let _ = settings.append(&item("server", &format!("Server: {}", if self.cfg.server_url.is_empty() { "not set" } else { &self.cfg.server_url }), true));
        let _ = settings.append(&item("maxsize", &format!("Max clip size: {} KB", self.cfg.max_clip_bytes / 1024), true));
        let _ = settings.append(&item("files", &format!("Received files: {}", platform::downloads_dir().display()), true));
        let _ = settings.append(&CheckMenuItem::with_id("hist_on", "Keep a clipboard history on this computer (memory only, no account needed)", true, self.cfg.history_enabled, None));
        #[cfg(target_os = "macos")]
        let _ = settings.append(&CheckMenuItem::with_id("hist_key", "Open the history by holding ⌘ and ⌃ together", self.cfg.history_enabled, self.cfg.history_hotkey, None));
        let _ = settings.append(&CheckMenuItem::with_id("autostart", "Launch at login", true, self.cfg.autostart, None));
        let _ = settings.append(&CheckMenuItem::with_id("lan", "Sync directly on this network only (opens a port, nothing goes to the server)", true, self.cfg.lan_sync, None));
        if self.signed_in() {
            let _ = settings.append(&PredefinedMenuItem::separator());
            let _ = settings.append(&item("signout", &format!("Sign out (removes keys from the {})", platform::SECRET_STORE), true));
        }
        let _ = menu.append(&settings);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&item("quit", "Quit ClipSync", true));
        menu
    }

    fn refresh(&self) {
        if let Some(t) = &self.tray {
            t.set_menu(Some(Box::new(self.build_menu())));
            t.set_tooltip(Some(self.status_line())).ok();
        }
    }

    fn save_cfg(&self) {
        if let Err(e) = self.cfg.save() {
            notify(&format!("Could not save settings: {e}"));
        }
    }

    fn login_flow(&self) {
        let proxy = self.proxy.clone();
        let handle = self.rt.handle().clone();
        let (server, user) = (self.cfg.server_url.clone(), self.cfg.username.clone());
        std::thread::spawn(move || {
            let info = |m: &str| { let _ = proxy.send_event(UserEvent::Info(m.to_string())); };
            let (url, username, password) = match platform::login_form(&server, &user) {
                Some(Some(t)) => t,
                Some(None) => return, // cancelled
                None => {
                    let Some(url) = prompt("Server URL (https://…)", &server, false) else { return };
                    let Some(username) = prompt("Username", &user, false) else { return };
                    let Some(password) = prompt("Password", "", true) else { return };
                    (url, username, password)
                }
            };
            let url = match config::normalize_server_url(&url) { Ok(u) => u, Err(e) => return info(&e) };
            let device = platform::device_name();
            // the password is turned into keys right here (about a second); only a derived value reaches the server
            match handle.block_on(auth::sign_in(&url, username.trim(), &password, &device)) {
                Ok(s) => match store_credentials(&s.token, &s.account_key, &s.group_key) {
                    Ok(()) => {
                        let _ = proxy.send_event(UserEvent::LoggedIn {
                            token: s.token, account_key: s.account_key, group_key: s.group_key, group_name: s.group_name,
                            server_url: url, username: username.trim().to_string(),
                        });
                    }
                    Err(e) => info(&format!("Could not save to the {}: {e}", platform::SECRET_STORE)),
                },
                Err(e) => info(&format!("Sign-in failed: {e}")),
            }
        });
    }

    /// A `clipsync://pair?...` link from the web page. Anything on the internet can make the browser open such a link,
    /// so the user is asked first, naming the server; "No" and any failure change nothing.
    fn deep_link_flow(&self, url: String) {
        let (server, code, account_key) = match pairing::parse_pair_uri(&url) {
            Ok(t) => t,
            Err(e) => return notify(&format!("Sign-in link rejected: {e}")),
        };
        let proxy = self.proxy.clone();
        let handle = self.rt.handle().clone();
        let replacing = self.signed_in();
        std::thread::spawn(move || {
            let host = config::display_host(&server);
            let question = format!(
                "Sign in this computer to ClipSync on {host}?{}\n\nOnly continue if you just clicked \"Connect desktop app\" on that site.",
                if replacing { "\n\nThis replaces the account it is signed in to now." } else { "" }
            );
            if !platform::confirm(&question) {
                return;
            }
            let device = platform::device_name();
            match handle.block_on(auth::pair(&server, &code, account_key, &device)) {
                Ok((s, username)) => match store_credentials(&s.token, &s.account_key, &s.group_key) {
                    Ok(()) => {
                        let _ = proxy.send_event(UserEvent::LoggedIn {
                            token: s.token, account_key: s.account_key, group_key: s.group_key, group_name: s.group_name,
                            server_url: server, username,
                        });
                    }
                    Err(e) => { let _ = proxy.send_event(UserEvent::Info(format!("Could not save to the {}: {e}", platform::SECRET_STORE))); }
                },
                Err(e) => { let _ = proxy.send_event(UserEvent::Info(format!("Sign-in failed: {e}"))); }
            }
        });
    }

    fn show_qr(&mut self) {
        let (Some(token), Some(key)) = (self.token.clone(), self.account_key) else { return };
        let server = self.cfg.server_url.clone();
        let proxy = self.proxy.clone();
        let handle = self.rt.handle().clone();
        let dir = std::env::temp_dir().join(format!("clipsync-qr-{}", uuid::Uuid::new_v4()));
        self.qr_dir = Some(dir.clone());
        std::thread::spawn(move || {
            let result = (|| -> Result<PathBuf, String> {
                let code = handle.block_on(api::pair_start(&server, &token)).map_err(|e| e.to_string())?;
                let uri = pairing::pair_uri(&server, &code, &key);
                let qr = qrcode::QrCode::new(uri.as_bytes()).map_err(|e| e.to_string())?;
                let img = qr.render::<image::Luma<u8>>().min_dimensions(420, 420).quiet_zone(true).build();
                create_private_dir(&dir)?;
                let path = dir.join("pair.png");
                img.save(&path).map_err(|e| e.to_string())?;
                Ok(path)
            })();
            match result {
                Ok(path) => {
                    open(&path.to_string_lossy());
                    // the QR holds the account key: it must not linger on disk. The code itself expires in 5 minutes.
                    std::thread::sleep(std::time::Duration::from_secs(300));
                    let _ = std::fs::remove_dir_all(&dir);
                }
                Err(e) => { let _ = proxy.send_event(UserEvent::Info(format!("Could not create QR: {e}"))); }
            }
        });
    }

    fn cleanup(&self) {
        if let Some(d) = &self.qr_dir {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    fn on_menu(&mut self, id: &str, cf: &mut ControlFlow) {
        match id {
            "quit" => { self.stop_sync(); self.cleanup(); *cf = ControlFlow::Exit; }
            "login" => self.login_flow(),
            "browser" => {
                let server = if self.cfg.server_url.is_empty() { "https://clipboard.joinlab.uz".to_string() } else { self.cfg.server_url.clone() };
                open(&format!("{server}/?connect=desktop"));
            }
            "pause" => {
                self.cfg.paused = !self.cfg.paused;
                self.save_cfg();
                if self.cfg.paused { self.stop_sync(); } else { self.start_sync(); }
            }
            "lan" => {
                self.cfg.lan_sync = !self.cfg.lan_sync;
                self.save_cfg();
                self.start_sync();
            }
            "sendmac" => {
                self.cfg.send_mac_clipboard = !self.cfg.send_mac_clipboard;
                self.save_cfg();
                self.start_watch();
            }
            "localpage" => {
                if let Some(port) = self.local_port {
                    // not as a command-line argument: other users of this computer can read those
                    match local::launcher_file(&config::data_dir(), &self.local_access.open_url(port)) {
                        Ok(file) => {
                            open(&file.to_string_lossy());
                            self.rt.spawn(async move {
                                tokio::time::sleep(std::time::Duration::from_secs(90)).await;
                                let _ = std::fs::remove_file(file);
                            });
                        }
                        Err(e) => notify(&format!("Could not open the local page: {e}")),
                    }
                }
            }
            "web" => open(&self.cfg.server_url),
            "files" => {
                let dir = platform::downloads_dir();
                let _ = std::fs::create_dir_all(&dir);
                open(&dir.to_string_lossy());
            }
            "qr" => self.show_qr(),
            "server" => {
                let proxy = self.proxy.clone();
                let current = self.cfg.server_url.clone();
                std::thread::spawn(move || {
                    let Some(v) = prompt("Server URL (https://…). You will need to sign in again.", &current, false) else { return };
                    match config::normalize_server_url(&v) {
                        Ok(u) => { let _ = proxy.send_event(UserEvent::ServerUrl(u)); }
                        Err(e) => { let _ = proxy.send_event(UserEvent::Info(e)); }
                    }
                });
            }
            "maxsize" => {
                let proxy = self.proxy.clone();
                let current = (self.cfg.max_clip_bytes / 1024).to_string();
                std::thread::spawn(move || {
                    let Some(v) = prompt("Maximum clip size in KB (the server may have a lower limit)", &current, false) else { return };
                    match v.trim().parse::<usize>() {
                        Ok(kb) if kb >= 1 => { let _ = proxy.send_event(UserEvent::MaxClip(kb * 1024)); }
                        _ => { let _ = proxy.send_event(UserEvent::Info("Enter a whole number of KB, e.g. 1024".into())); }
                    }
                });
            }
            "autostart" => {
                let want = !self.cfg.autostart;
                match set_autostart(want) {
                    Ok(()) => { self.cfg.autostart = want; self.save_cfg(); }
                    Err(e) => notify(&format!("Could not change launch at login: {e}")),
                }
            }
            "hist_on" => {
                self.cfg.history_enabled = !self.cfg.history_enabled;
                if !self.cfg.history_enabled { self.local_history.clear(); }
                self.save_cfg();
                self.start_history();
            }
            "hist_key" => {
                self.cfg.history_hotkey = !self.cfg.history_hotkey;
                self.save_cfg();
                self.start_history();
            }
            "hist_clear" => self.local_history.clear(),
            "signout" => {
                self.stop_sync();
                clear_credentials();
                self.token = None;
                self.key = None;
                self.account_key = None;
                self.history.clear();
                    self.local_clips.clear();
                self.shared = sync::new_shared();
            }
            other => {
                if let Some(id) = other.strip_prefix("hist:").and_then(|n| n.parse::<u64>().ok()) {
                    // by id, not by position: the list may have changed since the menu was shown
                    if let Some(t) = self.local_history.get(id).map(str::to_string) {
                        if let Err(e) = Pasteboard.set_text(&t) { notify(&format!("Could not copy: {e}")); }
                    }
                } else if let Some(i) = other.strip_prefix("clip:").and_then(|n| n.parse::<usize>().ok()) {
                    if let Some(c) = self.history.get(i) {
                        if let Err(e) = Pasteboard.set_text(&c.text) { notify(&format!("Could not copy: {e}")); }
                    }
                }
            }
        }
        self.refresh();
    }

    fn on_event(&mut self, ev: UserEvent, cf: &mut ControlFlow) {
        match ev {
            UserEvent::Menu(e) => { let id = e.id.0.clone(); self.on_menu(&id, cf); return; }
            UserEvent::Sync(Event::Status(s)) => {
                if s == Status::AuthFailed {
                    notify("This computer was signed out by the server. Sign in again from the menu.");
                    // the server no longer trusts this device: it must not keep syncing with the others on the network
                    // either, and must not start again after a restart. Same as "Sign out".
                    self.stop_sync();
                    clear_credentials();
                    self.token = None;
                    self.key = None;
                    self.account_key = None;
                    self.history.clear();
                    self.local_clips.clear();
                    self.shared = sync::new_shared();
                }
                self.status = s;
            }
            UserEvent::HistoryAdd(text) => {
                if self.cfg.history_enabled && self.local_history.push(&text) {
                    self.refresh();
                }
                return;
            }
            UserEvent::ShowHistory => {
                #[cfg(target_os = "macos")]
                if self.cfg.history_enabled {
                    let menu = Menu::new();
                    self.history_menu_items(&menu, 20);
                    popup_at_pointer(&menu);
                }
                return;
            }
            UserEvent::Sync(Event::Verified) => {
                self.cfg.last_verified = unix_now();
                self.save_cfg();
                // it was paused for being offline too long: the server answered, so start again
                if self.status == Status::DirectPaused {
                    self.start_sync();
                    self.refresh();
                }
            }
            UserEvent::Sync(Event::CheckFailed) => {
                if self.lan.is_some() && config::lan_check_expired(self.cfg.last_verified, unix_now()) {
                    notify("Direct sync is paused: the server has not confirmed this device in the last 24 hours. It resumes when the server is reachable.");
                    self.start_sync();
                    self.refresh();
                }
            }
            UserEvent::Sync(Event::Sent(item)) => {
                self.local_clips.push(local::Entry { id: item.id, text: item.text, created_at: item.created_at, incoming: false });
            }
            UserEvent::Sync(Event::Clip { item, .. }) => {
                self.local_clips.push(local::Entry { id: item.id.clone(), text: item.text.clone(), created_at: item.created_at.clone(), incoming: true });
                if !self.history.iter().any(|c| c.id == item.id) {
                    self.history.push_front(item);
                    self.history.truncate(HISTORY_SHOWN);
                }
            }
            UserEvent::Sync(Event::Deleted(id)) => {
                self.history.retain(|c| c.id != id);
                self.local_clips.remove(&id);
                if let Some(l) = &self.lan { l.forget(&id); }
            }
            UserEvent::Sync(Event::Notice(m)) | UserEvent::Info(m) => notify(&m),
            UserEvent::Sync(Event::Group(name)) => self.group_name = name,
            UserEvent::Sync(Event::KeyChanged { key, group_name }) => {
                // this computer was moved to another group: its clips are encrypted with that group's key
                if let Err(e) = store_secret("encryption-key", &key) { notify(&format!("Could not save to the {}: {e}", platform::SECRET_STORE)); }
                self.key = Some(key);
                self.group_name = group_name.clone();
                self.history.clear();
                    self.local_clips.clear();
                self.shared = sync::new_shared();
                notify(&format!("This computer is now in the group \"{group_name}\"."));
                self.start_sync();
            }
            UserEvent::LoggedIn { token, account_key, group_key, group_name, server_url, username } => {
                self.token = Some(token);
                self.account_key = Some(account_key);
                self.key = Some(group_key);
                self.group_name = group_name;
                if self.cfg.server_url != server_url || self.cfg.username != username {
                    // a different account: the earlier answer about sharing this computer's clipboard does not carry over
                    self.cfg.share_asked = false;
                    self.cfg.send_mac_clipboard = false;
                    self.history.clear();
                    self.local_clips.clear();
                }
                self.cfg.server_url = server_url;
                self.cfg.username = username;
                self.save_cfg();
                self.shared = sync::new_shared();
                self.start_sync();
                let ask_autostart = !self.cfg.autostart_initialized;
                let ask_share = !self.cfg.share_asked;
                if ask_autostart || ask_share {
                    // asked once, in their own thread (the dialogs block); only an explicit Yes turns anything on
                    let proxy = self.proxy.clone();
                    std::thread::spawn(move || {
                        if ask_autostart {
                            let yes = platform::confirm("Start ClipSync automatically when you log in to this computer?\n\nIt runs quietly in the menu bar. You can change this any time in the tray menu.");
                            let _ = proxy.send_event(UserEvent::AutostartAnswer(yes));
                        }
                        if ask_share {
                            let yes = platform::confirm("Share what you copy on this computer with your other devices?\n\nText, images and copied files are encrypted here and sent to your devices. Items from password managers are never sent. You can change this any time in the tray menu.");
                            let _ = proxy.send_event(UserEvent::ShareAnswer(yes));
                        }
                    });
                }
            }
            UserEvent::DeepLink(url) => self.deep_link_flow(url),
            UserEvent::AutostartAnswer(yes) => {
                self.cfg.autostart_initialized = true;
                self.cfg.autostart = yes;
                if let Err(e) = set_autostart(yes) { notify(&format!("Could not change launch at login: {e}")); }
                self.save_cfg();
            }
            UserEvent::ShareAnswer(yes) => {
                self.cfg.share_asked = true;
                self.cfg.send_mac_clipboard = yes;
                self.save_cfg();
                self.start_watch();
            }
            UserEvent::ServerUrl(u) => {
                if u != self.cfg.server_url {
                    self.stop_sync();
                    clear_credentials();
                    self.token = None;
                    self.key = None;
                    self.account_key = None;
                    self.history.clear();
                    self.local_clips.clear();
                    self.cfg.server_url = u;
                    // another server means another account: ask again about sharing this computer's clipboard
                    self.cfg.share_asked = false;
                    self.cfg.send_mac_clipboard = false;
                    self.save_cfg();
                    self.login_flow();
                }
            }
            UserEvent::MaxClip(n) => { self.cfg.max_clip_bytes = n; self.save_cfg(); self.start_sync(); }
        }
        self.refresh();
    }
}

fn create_private_dir(dir: &PathBuf) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(|e| e.to_string())
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string()) // the per-user temp directory is already private
    }
}

/// Shows a menu at the mouse pointer (macOS). Returns when the menu is closed; a click arrives as a normal menu event.
#[cfg(target_os = "macos")]
fn popup_at_pointer(menu: &Menu) {
    use objc2_app_kit::{NSEvent, NSMenu};
    use tray_icon::menu::ContextMenu;
    if objc2::MainThreadMarker::new().is_none() {
        return;
    }
    // SAFETY: the pointer is the live NSMenu owned by `menu`, which outlives this call
    let ns = unsafe { &*(menu.ns_menu() as *const NSMenu) };
    let at = NSEvent::mouseLocation();
    ns.popUpMenuPositioningItem_atLocation_inView(None, at, None);
}

fn main() {
    // a clipsync:// link (the OS starts a second copy for it): give it to the running copy and leave
    let pending_link = clipsync_agent::deeplink::url_from_args(std::env::args());
    let link_pending = pending_link.is_some();
    if let Some(url) = &pending_link {
        if clipsync_agent::deeplink::forward(url) {
            return;
        }
    }
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(2).build().expect("tokio runtime");
    #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
    let mut event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    #[cfg(target_os = "macos")]
    event_loop.set_activation_policy(ActivationPolicy::Accessory); // menu bar only, no Dock icon
    let proxy = event_loop.create_proxy();

    clipsync_agent::deeplink::register();
    {
        // keep "launch at login" pointing at the copy that is running now (the app may have moved since it was switched on)
        let c = Config::load();
        if c.autostart && c.autostart_initialized { let _ = set_autostart(true); }
    }
    {
        let link_proxy = proxy.clone();
        clipsync_agent::deeplink::listen(move |url| { let _ = link_proxy.send_event(UserEvent::DeepLink(url)); });
    }
    if let Some(url) = pending_link {
        let _ = proxy.send_event(UserEvent::DeepLink(url));
    }

    #[cfg(target_os = "macos")]
    {
        let hk = proxy.clone();
        history::hotkey::start(move || { let _ = hk.send_event(UserEvent::ShowHistory); });
    }

    let menu_proxy = proxy.clone();
    MenuEvent::set_event_handler(Some(Arc::new(move |e| { let _ = menu_proxy.send_event(UserEvent::Menu(e)); })));

    let mut app = App {
        rt,
        proxy,
        cfg: Config::load(),
        token: load_token(),
        account_key: load_account_key(),
        key: load_key(),
        group_name: String::new(),
        status: Status::Connecting,
        history: VecDeque::new(),
        local_history: History::default(),
        history_stop: None,
        local_clips: local::Store::default(),
        local_port: None,
        local_access: local::Access::new(),
        shared: sync::new_shared(),
        stop: None,
        watch_stop: None,
        lan: None,
        tray: None,
        qr_dir: None,
        link_pending,
    };

    event_loop.run(move |event, _, cf| {
        *cf = ControlFlow::Wait;
        match event {
            TaoEvent::NewEvents(StartCause::Init) => {
                let builder = TrayIconBuilder::new().with_menu(Box::new(app.build_menu())).with_tooltip("ClipSync");
                #[cfg(target_os = "macos")]
                let builder = builder.with_icon_templated(make_icon());
                #[cfg(not(target_os = "macos"))]
                let builder = builder.with_icon(make_icon());
                app.tray = builder
                    .build()
                    .map_err(|e| eprintln!("tray error: {e}"))
                    .ok();
                app.start_history();
                if app.signed_in() { app.start_sync(); } else if !app.link_pending { app.login_flow(); }
                app.refresh();
            }
            TaoEvent::UserEvent(ev) => app.on_event(ev, cf),
            _ => {}
        }
    });
}
