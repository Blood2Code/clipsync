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

pub use imp::{notify, open, prompt, set_autostart, SystemBoard};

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
