//! Linux (X11 and Wayland): content-hash change detection, zenity/kdialog prompts, XDG autostart.
//!
//! There is no clipboard change counter on Linux, so the watcher compares what is on the clipboard with what it saw last.
//! Password managers mark secrets with the `x-kde-passwordManagerHint` target; reading the list of targets needs
//! `wl-paste` (Wayland) or `xclip` (X11). Without one of them private clips cannot be recognised, so the agent
//! sends nothing (it fails closed) and tells the user which package to install. Receiving still works.

use crate::watch::{Board, Snapshot};
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Mutex;

pub const KIND: &str = "linux";
pub const SECRET_STORE: &str = "Secret Service (GNOME Keyring / KWallet)";
pub const DEVICE_LABEL: &str = "Linux PC";

#[derive(Default)]
struct Seen {
    hash: u64,
    count: i64,
}

static SEEN: Mutex<Seen> = Mutex::new(Seen { hash: 0, count: 0 });

/// The clipboard's advertised formats (MIME types). None if neither wl-paste nor xclip is installed: then secrets
/// cannot be told from ordinary text, and the caller must fail closed.
fn targets() -> Option<Vec<String>> {
    let out = if std::env::var_os("WAYLAND_DISPLAY").is_some() {
        Command::new("wl-paste").arg("--list-types").output()
    } else {
        Command::new("xclip").args(["-selection", "clipboard", "-o", "-t", "TARGETS"]).output()
    };
    match out {
        Ok(o) if o.status.success() => Some(String::from_utf8_lossy(&o.stdout).lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect()),
        // a non-zero exit only means "empty clipboard" if the tool says so; any other failure is "cannot tell"
        Ok(o) if is_empty_clipboard_message(&String::from_utf8_lossy(&o.stderr)) => Some(Vec::new()),
        Ok(_) | Err(_) => None,
    }
}

fn is_empty_clipboard_message(stderr: &str) -> bool {
    let s = stderr.to_lowercase();
    s.contains("nothing is copied") || s.contains("no selection") || s.contains("target targets not available") || s.contains("error: target")
}

fn text() -> Option<String> {
    arboard::Clipboard::new().ok().and_then(|mut c| c.get_text().ok())
}

pub struct SystemBoard;

impl Board for SystemBoard {
    /// Bumps a counter whenever the clipboard's content differs from the last time it was looked at.
    fn change_count(&self) -> i64 {
        let text = text();
        let mut h = DefaultHasher::new();
        match &text {
            Some(t) => t.hash(&mut h),
            None => targets().unwrap_or_default().hash(&mut h), // an image (or nothing): its list of formats is what we can compare cheaply
        }
        let hash = h.finish();
        let mut seen = SEEN.lock().unwrap();
        if seen.hash != hash {
            seen.hash = hash;
            seen.count += 1;
        }
        seen.count
    }

    fn snapshot(&self) -> Snapshot {
        // Fail closed: without the helper there is no way to see a password manager's "secret" marker,
        // so everything counts as private and nothing leaves this computer.
        let Some(mut types) = targets() else {
            static TOLD: std::sync::Once = std::sync::Once::new();
            TOLD.call_once(|| notify("To send this computer's clipboard, install wl-clipboard (Wayland) or xclip (X11): ClipSync needs it to skip passwords."));
            return Snapshot { types: vec![crate::watch::UNVERIFIABLE.to_string()], text: None, has_image: false, files: Vec::new() };
        };
        let has_image = types.iter().any(|t| t == "image/png");
        let text = text();
        // the clipboard may have changed between the two reads: look at the formats once more
        // (and a clipboard that holds text must advertise at least one format: an empty list next to text is not believable)
        if targets().as_ref() != Some(&types) || (text.is_some() && types.is_empty()) {
            types.push(crate::watch::UNVERIFIABLE.to_string());
        }
        Snapshot { text, types, has_image, files: super::read_clipboard_files() }
    }

    fn read_image(&self) -> Option<image::RgbaImage> {
        super::read_clipboard_image()
    }
}

fn run_prompt(program: &str, args: &[&str]) -> Option<Option<String>> {
    match Command::new(program).args(args).output() {
        Ok(o) => Some(o.status.success().then(|| String::from_utf8_lossy(&o.stdout).trim_end_matches('\n').to_string())),
        Err(_) => None, // not installed: try the next one
    }
}

pub fn prompt(message: &str, default: &str, hidden: bool) -> Option<String> {
    let zenity: Vec<&str> = if hidden {
        vec!["--entry", "--title=ClipSync", "--hide-text", "--text", message]
    } else {
        vec!["--entry", "--title=ClipSync", "--text", message, "--entry-text", default]
    };
    if let Some(r) = run_prompt("zenity", &zenity) {
        return r;
    }
    let kdialog: Vec<&str> = if hidden { vec!["--title", "ClipSync", "--password", message] } else { vec!["--title", "ClipSync", "--inputbox", message, default] };
    if let Some(r) = run_prompt("kdialog", &kdialog) {
        return r;
    }
    notify("Install zenity (or kdialog) so ClipSync can ask for your username and password.");
    None
}

pub fn notify(message: &str) {
    let _ = notify_rust::Notification::new().summary("ClipSync").body(message).show();
}

pub fn open(target: &str) {
    let _ = Command::new("xdg-open").arg(target).status();
}

fn autostart_path() -> PathBuf {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(std::env::var("HOME").unwrap_or_default()).join(".config"));
    base.join("autostart/clipsync.desktop")
}

pub fn set_autostart(on: bool) -> Result<(), String> {
    let path = autostart_path();
    if !on {
        return match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.to_string()),
        };
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    // Exec needs quoting for spaces; backslash and quote are escaped as the Desktop Entry spec asks
    let quoted = exe.to_string_lossy().replace('\\', "\\\\").replace('"', "\\\"");
    let entry = format!("[Desktop Entry]\nType=Application\nName=ClipSync\nExec=\"{quoted}\"\nX-GNOME-Autostart-enabled=true\nTerminal=false\n");
    std::fs::create_dir_all(path.parent().unwrap()).map_err(|e| e.to_string())?;
    std::fs::write(path, entry).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_known_messages_count_as_an_empty_clipboard() {
        assert!(is_empty_clipboard_message("Nothing is copied\n"));
        assert!(is_empty_clipboard_message("Error: target TARGETS not available"));
        assert!(!is_empty_clipboard_message("Failed to connect to a Wayland server"));
        assert!(!is_empty_clipboard_message(""));
    }
}

pub fn login_form(server: &str, user: &str) -> Option<Option<(String, String, String)>> {
    let out = Command::new("zenity")
        .args(["--forms", "--title=ClipSync", "--text=Sign in to ClipSync", "--separator=\n", "--add-entry=Server (https://…)", "--add-entry=Username", "--add-password=Password"])
        .output()
        .ok()?;
    let _ = (server, user); // zenity forms cannot be prefilled
    if !out.status.success() {
        return Some(None);
    }
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let mut lines = text.split('\n');
    let (s, u, p) = (lines.next()?.to_string(), lines.next()?.to_string(), lines.next()?.to_string());
    Some(Some((s, u, p)))
}

/// A blocking yes/no question. Anything but an explicit "Yes" (cancel, closed, no dialog tool) is false.
pub fn confirm(message: &str) -> bool {
    let ok = |program: &str, args: &[&str]| Command::new(program).args(args).status().ok().map(|s| s.success());
    ok("zenity", &["--question", "--no-markup", "--title=ClipSync", "--ok-label=Yes", "--cancel-label=No", "--text", message])
        .or_else(|| ok("kdialog", &["--title", "ClipSync", "--yesno", message]))
        .unwrap_or(false)
}
