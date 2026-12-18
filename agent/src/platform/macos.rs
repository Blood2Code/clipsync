//! macOS: NSPasteboard, osascript dialogs, LaunchAgent.

use crate::watch::{Board, Snapshot};
use std::path::PathBuf;
use std::process::Command;

pub const KIND: &str = "mac";
pub const SECRET_STORE: &str = "Keychain";
pub const DEVICE_LABEL: &str = "Mac";
const LAUNCH_AGENT_LABEL: &str = "com.clipsync.agent";

/// The real NSPasteboard.
pub struct SystemBoard;

impl Board for SystemBoard {
    fn change_count(&self) -> i64 {
        use objc2_app_kit::NSPasteboard;
        NSPasteboard::generalPasteboard().changeCount() as i64
    }

    fn snapshot(&self) -> Snapshot {
        use objc2_app_kit::{NSPasteboard, NSPasteboardTypeString};
        let pb = NSPasteboard::generalPasteboard();
        let types: Vec<String> = pb.types().map(|a| a.iter().map(|t| t.to_string()).collect()).unwrap_or_default();
        let text = pb.stringForType(unsafe { NSPasteboardTypeString }).map(|s| s.to_string());
        let has_image = types.iter().any(|t| t == "public.png" || t == "public.tiff");
        Snapshot { types, text, has_image, files: super::read_clipboard_files() }
    }

    fn read_image(&self) -> Option<image::RgbaImage> {
        super::read_clipboard_image()
    }
}

/// Native text prompt. Values are passed as argv so quotes in them can never break the script.
pub fn prompt(message: &str, default: &str, hidden: bool) -> Option<String> {
    let hidden = if hidden { "with hidden answer" } else { "" };
    let out = Command::new("osascript")
        .args([
            "-e", "on run argv",
            "-e", &format!("text returned of (display dialog (item 1 of argv) default answer (item 2 of argv) {hidden} with title \"ClipSync\" buttons {{\"Cancel\", \"OK\"}} default button \"OK\")"),
            "-e", "end run",
            message, default,
        ])
        .output()
        .ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim_end_matches('\n').to_string())
}

pub fn notify(message: &str) {
    let _ = Command::new("osascript")
        .args(["-e", "on run argv", "-e", "display notification (item 1 of argv) with title \"ClipSync\"", "-e", "end run", message])
        .status();
}

pub fn open(target: &str) {
    let _ = Command::new("open").arg(target).status();
}

fn launch_agent_path() -> PathBuf {
    PathBuf::from(std::env::var("HOME").unwrap_or_default()).join("Library/LaunchAgents").join(format!("{LAUNCH_AGENT_LABEL}.plist"))
}

pub fn set_autostart(on: bool) -> Result<(), String> {
    let path = launch_agent_path();
    if !on {
        return match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.to_string()),
        };
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let xml = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    let plist = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>\n<key>Label</key><string>{LAUNCH_AGENT_LABEL}</string>\n<key>ProgramArguments</key><array><string>{}</string></array>\n<key>RunAtLoad</key><true/>\n</dict></plist>\n",
        xml(&exe.to_string_lossy())
    );
    std::fs::create_dir_all(path.parent().unwrap()).map_err(|e| e.to_string())?;
    std::fs::write(path, plist).map_err(|e| e.to_string())
}

pub fn login_form(_server: &str, _user: &str) -> Option<Option<(String, String, String)>> {
    None // osascript dialogs have a single field: asked one after the other
}

/// A blocking yes/no question. Anything but an explicit "Yes" (cancel, closed, error) is false.
pub fn confirm(message: &str) -> bool {
    Command::new("osascript")
        .args([
            "-e", "on run argv",
            "-e", "button returned of (display dialog (item 1 of argv) with title \"ClipSync\" buttons {\"No\", \"Yes\"} default button \"No\" cancel button \"No\")",
            "-e", "end run",
            message,
        ])
        .output()
        .map(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "Yes")
        .unwrap_or(false)
}
