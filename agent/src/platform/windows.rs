//! Windows: clipboard sequence number, PowerShell dialogs, Run-key autostart.

use crate::watch::{Board, Snapshot};

use std::os::windows::process::CommandExt;
use std::process::Command;
use windows_sys::Win32::System::DataExchange::{GetClipboardSequenceNumber, IsClipboardFormatAvailable, RegisterClipboardFormatW};

pub const KIND: &str = "windows";
pub const SECRET_STORE: &str = "Credential Manager";
pub const DEVICE_LABEL: &str = "Windows PC";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const CF_UNICODETEXT: u32 = 13;
const CF_BITMAP: u32 = 2;
const CF_DIB: u32 = 8;
const CF_DIBV5: u32 = 17;

/// Formats that password managers and Windows itself use to say "do not record this". Any of them present means private.
/// (1Password, KeePass, Bitwarden and others set the first two; the third keeps a copy out of Windows' clipboard history.)
const PRIVATE_FORMATS: [&str; 2] = ["ExcludeClipboardContentFromMonitorProcessing", "Clipboard Viewer Ignore"];
/// These carry a DWORD: 1 = fine, 0 = keep out of history / the cloud. Present with 0 or an unreadable value counts as private.
const FLAG_FORMATS: [&str; 2] = ["CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"];

/// The DWORD behind a registered clipboard format, if it can be read.
fn dword(format: u32) -> Option<u32> {
    use windows_sys::Win32::System::DataExchange::{CloseClipboard, GetClipboardData, OpenClipboard};
    use windows_sys::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};
    unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return None;
        }
        let mut value = None;
        let handle = GetClipboardData(format);
        if !handle.is_null() && GlobalSize(handle) >= 4 {
            let p = GlobalLock(handle) as *const u32;
            if !p.is_null() {
                value = Some(p.read_unaligned());
                GlobalUnlock(handle);
            }
        }
        CloseClipboard();
        value
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn available(format: u32) -> bool {
    unsafe { IsClipboardFormatAvailable(format) != 0 }
}

/// The system clipboard. The sequence number changes on every write, from any program.
pub struct SystemBoard;

impl Board for SystemBoard {
    fn change_count(&self) -> i64 {
        unsafe { GetClipboardSequenceNumber() as i64 }
    }

    fn snapshot(&self) -> Snapshot {
        let mut types = Vec::new();
        for name in PRIVATE_FORMATS {
            let id = unsafe { RegisterClipboardFormatW(wide(name).as_ptr()) };
            if id != 0 && available(id) {
                types.push(crate::watch::PRIVATE_TYPES[0].to_string()); // reported as the same "private" marker
            }
        }
        for name in FLAG_FORMATS {
            let id = unsafe { RegisterClipboardFormatW(wide(name).as_ptr()) };
            if id != 0 && available(id) && dword(id) != Some(1) {
                types.push(crate::watch::PRIVATE_TYPES[0].to_string());
            }
        }
        let text = if available(CF_UNICODETEXT) { arboard::Clipboard::new().ok().and_then(|mut c| c.get_text().ok()) } else { None };
        let has_image = available(CF_DIB) || available(CF_DIBV5) || available(CF_BITMAP);
        Snapshot { types, text, has_image, files: super::read_clipboard_files() }
    }

    fn read_image(&self) -> Option<image::RgbaImage> {
        super::read_clipboard_image()
    }
}

/// A small WinForms dialog, because a console-free text prompt with a masked password field does not exist otherwise.
/// Message and default travel in environment variables, never inside the script text.
pub fn prompt(message: &str, default: &str, hidden: bool) -> Option<String> {
    const SCRIPT: &str = r#"
Add-Type -AssemblyName System.Windows.Forms
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$f = New-Object System.Windows.Forms.Form
$f.Text = 'ClipSync'; $f.Width = 420; $f.Height = 170; $f.StartPosition = 'CenterScreen'; $f.TopMost = $true
$f.FormBorderStyle = 'FixedDialog'; $f.MaximizeBox = $false; $f.MinimizeBox = $false
$l = New-Object System.Windows.Forms.Label; $l.Text = $env:CS_MSG; $l.Left = 12; $l.Top = 12; $l.Width = 380
$t = New-Object System.Windows.Forms.TextBox; $t.Text = $env:CS_DEFAULT; $t.Left = 12; $t.Top = 40; $t.Width = 380
if ($env:CS_HIDDEN -eq '1') { $t.UseSystemPasswordChar = $true }
$ok = New-Object System.Windows.Forms.Button; $ok.Text = 'OK'; $ok.Left = 232; $ok.Top = 80; $ok.DialogResult = 'OK'
$c = New-Object System.Windows.Forms.Button; $c.Text = 'Cancel'; $c.Left = 317; $c.Top = 80; $c.DialogResult = 'Cancel'
$f.AcceptButton = $ok; $f.CancelButton = $c
$f.Controls.AddRange(@($l, $t, $ok, $c))
$f.Add_Shown({ $f.Activate(); $t.Focus() })
if ($f.ShowDialog() -eq 'OK') { [Console]::Out.Write($t.Text) } else { exit 1 }
"#;
    let out = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-STA", "-ExecutionPolicy", "Bypass", "-Command", SCRIPT])
        .env("CS_MSG", message)
        .env("CS_DEFAULT", default)
        .env("CS_HIDDEN", if hidden { "1" } else { "0" })
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim_end_matches(['\r', '\n']).to_string())
}

pub fn notify(message: &str) {
    let _ = notify_rust::Notification::new().summary("ClipSync").body(message).show();
}

pub fn open(target: &str) {
    // FileProtocolHandler opens URLs in the browser and files in their default app, without going through cmd's quoting
    let _ = Command::new("rundll32").args(["url.dll,FileProtocolHandler", target]).creation_flags(CREATE_NO_WINDOW).status();
}

pub fn set_autostart(on: bool) -> Result<(), String> {
    const KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
    let mut cmd = Command::new("reg");
    if on {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        cmd.args(["add", KEY, "/v", "ClipSync", "/t", "REG_SZ", "/d", &format!("\"{}\"", exe.display()), "/f"]);
    } else {
        cmd.args(["delete", KEY, "/v", "ClipSync", "/f"]);
    }
    let out = cmd.creation_flags(CREATE_NO_WINDOW).output().map_err(|e| e.to_string())?;
    // deleting a value that is not there is fine
    if out.status.success() || !on { Ok(()) } else { Err(String::from_utf8_lossy(&out.stderr).trim().to_string()) }
}

pub fn login_form(server: &str, user: &str) -> Option<Option<(String, String, String)>> {
    const SCRIPT: &str = r#"
Add-Type -AssemblyName System.Windows.Forms
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$f = New-Object System.Windows.Forms.Form
$f.Text = 'ClipSync - sign in'; $f.Width = 420; $f.Height = 280; $f.StartPosition = 'CenterScreen'; $f.TopMost = $true
$f.FormBorderStyle = 'FixedDialog'; $f.MaximizeBox = $false; $f.MinimizeBox = $false
function Row($label, $top, $text, $hidden) {
  $l = New-Object System.Windows.Forms.Label; $l.Text = $label; $l.Left = 12; $l.Top = $top; $l.Width = 380
  $t = New-Object System.Windows.Forms.TextBox; $t.Text = $text; $t.Left = 12; $t.Top = $top + 20; $t.Width = 380
  if ($hidden) { $t.UseSystemPasswordChar = $true }
  $f.Controls.AddRange(@($l, $t)); return $t
}
$s = Row 'Server (https://...)' 12 $env:CS_SERVER $false
$u = Row 'Username' 66 $env:CS_USER $false
$p = Row 'Password' 120 '' $true
$ok = New-Object System.Windows.Forms.Button; $ok.Text = 'Sign in'; $ok.Left = 232; $ok.Top = 180; $ok.DialogResult = 'OK'
$c = New-Object System.Windows.Forms.Button; $c.Text = 'Cancel'; $c.Left = 317; $c.Top = 180; $c.DialogResult = 'Cancel'
$f.AcceptButton = $ok; $f.CancelButton = $c; $f.Controls.AddRange(@($ok, $c))
$f.Add_Shown({ $f.Activate(); if ($u.Text -eq '') { $u.Focus() } else { $p.Focus() } })
if ($f.ShowDialog() -eq 'OK') { [Console]::Out.Write($s.Text + "`n" + $u.Text + "`n" + $p.Text) } else { exit 1 }
"#;
    let out = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-STA", "-ExecutionPolicy", "Bypass", "-Command", SCRIPT])
        .env("CS_SERVER", server)
        .env("CS_USER", user)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    if !out.status.success() {
        return Some(None);
    }
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let mut lines = text.split('\n').map(|l| l.trim_end_matches('\r').to_string());
    Some(Some((lines.next()?, lines.next()?, lines.next()?)))
}

/// A blocking yes/no question. Anything but an explicit "Yes" (closed, error) is false.
pub fn confirm(message: &str) -> bool {
    const SCRIPT: &str = r#"
Add-Type -AssemblyName System.Windows.Forms
$r = [System.Windows.Forms.MessageBox]::Show($env:CS_MSG, 'ClipSync', 'YesNo', 'Question', 'Button2', 'DefaultDesktopOnly')
if ($r -eq 'Yes') { exit 0 } else { exit 1 }
"#;
    Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-STA", "-ExecutionPolicy", "Bypass", "-Command", SCRIPT])
        .env("CS_MSG", message)
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}
