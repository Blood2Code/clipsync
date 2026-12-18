//! The system clipboard as a sync sink: whatever lands here is what ⌘V / Ctrl+V pastes.

use crate::sync::ClipSink;
use crate::watch::{Board, SystemBoard};
use std::sync::atomic::{AtomicI64, Ordering};

/// changeCount right after the last write made by this agent. The watcher ignores that change,
/// otherwise a clip from the phone would be sent straight back (an endless ping-pong).
static OWN_CHANGE: AtomicI64 = AtomicI64::new(-1);

pub fn own_change_count() -> i64 {
    OWN_CHANGE.load(Ordering::SeqCst)
}

pub struct Pasteboard;

/// Runs [f] with a clipboard handle. On X11 and Wayland the program that last wrote the clipboard serves its content
/// to whoever pastes, so the handle must outlive the write: one is kept for the life of the process there.
fn with_clipboard<T>(f: impl FnOnce(&mut arboard::Clipboard) -> Result<T, arboard::Error>) -> Result<T, String> {
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        static KEPT: std::sync::Mutex<Option<arboard::Clipboard>> = std::sync::Mutex::new(None);
        let mut guard = KEPT.lock().map_err(|_| "clipboard lock poisoned".to_string())?;
        if guard.is_none() {
            *guard = Some(arboard::Clipboard::new().map_err(|e| e.to_string())?);
        }
        f(guard.as_mut().expect("just set")).map_err(|e| e.to_string())
    }
    #[cfg(not(all(unix, not(target_os = "macos"))))]
    {
        let mut c = arboard::Clipboard::new().map_err(|e| e.to_string())?;
        f(&mut c).map_err(|e| e.to_string())
    }
}

impl ClipSink for Pasteboard {
    fn set_text(&self, text: &str) -> Result<(), String> {
        with_clipboard(|c| c.set_text(text.to_string()))?;
        OWN_CHANGE.store(SystemBoard.change_count(), Ordering::SeqCst);
        Ok(())
    }

    fn set_files(&self, paths: &[std::path::PathBuf]) -> Result<(), String> {
        with_clipboard(|c| c.set().file_list(paths))?;
        OWN_CHANGE.store(SystemBoard.change_count(), Ordering::SeqCst);
        Ok(())
    }

    fn set_image(&self, img: &image::RgbaImage) -> Result<(), String> {
        let data = arboard::ImageData { width: img.width() as usize, height: img.height() as usize, bytes: std::borrow::Cow::Borrowed(img.as_raw()) };
        with_clipboard(|c| c.set_image(data))?;
        OWN_CHANGE.store(SystemBoard.change_count(), Ordering::SeqCst);
        Ok(())
    }
}
