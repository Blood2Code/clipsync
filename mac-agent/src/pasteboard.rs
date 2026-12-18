//! The system pasteboard (NSPasteboard on macOS) as a sync sink: whatever lands here is what ⌘V pastes.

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

impl ClipSink for Pasteboard {
    fn set_text(&self, text: &str) -> Result<(), String> {
        arboard::Clipboard::new().and_then(|mut c| c.set_text(text.to_string())).map_err(|e| e.to_string())?;
        OWN_CHANGE.store(SystemBoard.change_count(), Ordering::SeqCst);
        Ok(())
    }

    fn set_image(&self, img: &image::RgbaImage) -> Result<(), String> {
        let data = arboard::ImageData { width: img.width() as usize, height: img.height() as usize, bytes: std::borrow::Cow::Borrowed(img.as_raw()) };
        arboard::Clipboard::new().and_then(|mut c| c.set_image(data)).map_err(|e| e.to_string())?;
        OWN_CHANGE.store(SystemBoard.change_count(), Ordering::SeqCst);
        Ok(())
    }
}
