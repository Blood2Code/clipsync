//! Everything that differs between operating systems lives here: the clipboard watcher's view of the system clipboard,
//! native prompts and notifications, opening files and URLs, launch-at-login. The rest of the agent is shared.

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
use macos as imp;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as imp;

#[cfg(all(unix, not(target_os = "macos")))]
mod linux;
#[cfg(all(unix, not(target_os = "macos")))]
use linux as imp;

pub use imp::{confirm, notify, open, prompt, set_autostart, SystemBoard};


/// The device kind the server records ("mac", "windows", "linux").
pub const KIND: &str = imp::KIND;
/// What the OS calls its secret store, for messages.
pub const SECRET_STORE: &str = imp::SECRET_STORE;
/// A readable name for the device list ("Mac (alice)").
pub fn device_name() -> String {
    let user = std::env::var("USER").or_else(|_| std::env::var("USERNAME")).unwrap_or_default();
    format!("{} ({user})", imp::DEVICE_LABEL)
}

/// The image on the system clipboard as RGBA, if there is one.
pub(crate) fn read_clipboard_image() -> Option<image::RgbaImage> {
    let img = arboard::Clipboard::new().ok()?.get_image().ok()?;
    image::RgbaImage::from_raw(img.width as u32, img.height as u32, img.bytes.into_owned())
}

/// Files copied in the file manager (Finder, Explorer, Nautilus...), as paths. Empty if the clipboard holds no files.
pub(crate) fn read_clipboard_files() -> Vec<std::path::PathBuf> {
    arboard::Clipboard::new().ok().and_then(|mut c| c.get().file_list().ok()).unwrap_or_default()
}

/// Where received files are saved: ~/Downloads/ClipSync.
pub fn downloads_dir() -> std::path::PathBuf {
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).map(std::path::PathBuf::from).unwrap_or_else(|| ".".into());
    home.join("Downloads").join("ClipSync")
}

/// Mark a received file as coming from the internet: Gatekeeper (macOS) and SmartScreen / Protected View (Windows) then warn
/// before it runs. Linux has no such mark.
pub(crate) fn mark_untrusted(path: &std::path::Path) -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        let value = format!("0081;{:x};ClipSync;", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0));
        let st = std::process::Command::new("/usr/bin/xattr").args(["-w", "com.apple.quarantine", &value]).arg(path).status()?;
        if !st.success() {
            return Err(std::io::Error::other("xattr failed"));
        }
    }
    #[cfg(windows)]
    {
        let mut ads = path.as_os_str().to_owned();
        ads.push(":Zone.Identifier");
        std::fs::write(ads, "[ZoneTransfer]\r\nZoneId=3\r\n")?;
    }
    let _ = path;
    Ok(())
}

/// All three sign-in fields in one window (server, username, password) where the OS has an easy way to show one
/// (Windows form, zenity). `None` = not available here: the caller asks field by field with [`prompt`].
pub fn login_form(server: &str, user: &str) -> Option<Option<(String, String, String)>> {
    imp::login_form(server, user)
}
