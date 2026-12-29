//! A clipboard history that lives only on this computer. It needs no account and no network: the text you copy is kept in
//! memory (never written to disk, never sent anywhere, gone when the app quits) so that you can copy an earlier one again.
//!
//! Never recorded: items password managers mark as concealed, transient or auto-generated (the same list the sync watcher
//! uses), copies of files, images, blank text and very long text. On Linux without `wl-paste`/`xclip` the kind of a clip
//! cannot be told, so nothing is recorded.
//!
//! On macOS, holding Command and Control together for a moment opens the history at the mouse pointer ([`Chord`]).

use crate::pasteboard::own_change_count;
use crate::watch::{still_same, Board, Snapshot, PRIVATE_TYPES};
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, watch};

pub const MAX_ENTRIES: usize = 50;
/// Longer text is not kept (a copied file's contents or a log dump would only crowd the list out).
pub const MAX_ENTRY_BYTES: usize = 100 * 1024;
const POLL_EVERY: Duration = Duration::from_millis(500);
const SETTLE: Duration = Duration::from_millis(150);

#[derive(Default)]
pub struct History {
    /// (id, text), newest first. An id is never reused, so a menu that was built earlier cannot pick the wrong entry.
    items: VecDeque<(u64, String)>,
    next_id: u64,
}

impl History {
    /// Newest first. Copying the same text again moves it to the front instead of listing it twice.
    pub fn push(&mut self, text: &str) -> bool {
        if text.trim().is_empty() || text.len() > MAX_ENTRY_BYTES {
            return false;
        }
        self.items.retain(|(_, t)| t != text);
        self.next_id += 1;
        self.items.push_front((self.next_id, text.to_string()));
        self.items.truncate(MAX_ENTRIES);
        true
    }

    /// The entry with this id, if it is still in the list.
    pub fn get(&self, id: u64) -> Option<&str> {
        self.items.iter().find(|(i, _)| *i == id).map(|(_, t)| t.as_str())
    }

    /// (id, text), newest first.
    pub fn iter(&self) -> impl Iterator<Item = (u64, &str)> {
        self.items.iter().map(|(i, t)| (*i, t.as_str()))
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn clear(&mut self) {
        self.items.clear();
    }
}

/// The text of a clipboard snapshot that belongs in the history, if any.
pub fn recordable(snap: &Snapshot) -> Option<String> {
    if snap.types.iter().any(|t| PRIVATE_TYPES.contains(&t.as_str())) || !snap.files.is_empty() {
        return None;
    }
    let text = snap.text.as_deref()?;
    (!text.trim().is_empty() && text.len() <= MAX_ENTRY_BYTES).then(|| text.to_string())
}

/// One line for a menu: whitespace squeezed, cut to `max` characters.
pub fn menu_line(text: &str, max: usize) -> String {
    let squeezed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut line: String = squeezed.chars().take(max).collect();
    if squeezed.chars().count() > max {
        line.push('…');
    }
    if line.is_empty() { "(blank)".into() } else { line }
}

/// Watches the clipboard and sends every new recordable text. Stops when `stop` turns true.
pub async fn watch_board(board: Arc<dyn Board>, tx: mpsc::UnboundedSender<String>, mut stop: watch::Receiver<bool>) {
    let mut last = i64::MIN;
    let mut tick = tokio::time::interval(POLL_EVERY);
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            _ = tick.tick() => {}
        }
        if *stop.borrow() {
            return;
        }
        let cc = board.change_count();
        if cc == last {
            continue;
        }
        // give the program that wrote it a moment to add its markers (a password manager adds "concealed" after the text)
        tokio::time::sleep(SETTLE).await;
        let snap = board.snapshot();
        // changed again meanwhile: look at the new content on the next poll
        if board.change_count() != cc {
            continue;
        }
        last = cc;
        // what this app wrote itself (a clip from another device, or an entry picked from this list) is not a copy made
        // here: a clip the other side deleted or the account's sign-out must not live on in this list
        if cc == own_change_count() {
            continue;
        }
        if !still_same(board.as_ref(), cc) {
            continue;
        }
        if let Some(text) = recordable(&snap) {
            if tx.send(text).is_err() {
                return;
            }
        }
    }
}

/// Detects "Command and Control held together for a moment, with no other key". Pure, so it can be tested without a keyboard.
/// Typing a shortcut such as Command+Control+Space presses another key within a moment and never fires.
#[derive(Default)]
pub struct Chord {
    since: Option<u64>,
    spoiled: bool,
    fired: bool,
}

pub const HOLD_MS: u64 = 220;

impl Chord {
    /// `exact`: Command and Control are down and no other modifier is. `other_key`: some other key is down.
    /// Returns true once per press.
    pub fn update(&mut self, now_ms: u64, exact: bool, other_key: bool) -> bool {
        if !exact {
            *self = Chord::default();
            return false;
        }
        let since = *self.since.get_or_insert(now_ms);
        if other_key {
            self.spoiled = true;
        }
        if !self.spoiled && !self.fired && now_ms.saturating_sub(since) >= HOLD_MS {
            self.fired = true;
            return true;
        }
        false
    }
}

#[cfg(target_os = "macos")]
pub mod hotkey {
    //! Reads the keyboard state with CoreGraphics' state queries. Unlike an event tap this needs no Accessibility or
    //! Input Monitoring permission and sees no keystrokes: it only asks which keys are down right now.
    use super::Chord;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    #[link(name = "CoreGraphics", kind = "framework")]
    extern "C" {
        fn CGEventSourceFlagsState(state_id: i32) -> u64;
        fn CGEventSourceKeyState(state_id: i32, key: u16) -> bool;
    }

    const COMBINED_SESSION: i32 = 0;
    const CMD: u64 = 0x0010_0000;
    const CTRL: u64 = 0x0004_0000;
    const SHIFT: u64 = 0x0002_0000;
    const OPT: u64 = 0x0008_0000;
    /// key codes of the modifier keys themselves (Command, Shift, Caps Lock, Option, Control, Fn)
    const MODIFIER_KEYS: [u16; 11] = [54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 179];

    static ENABLED: AtomicBool = AtomicBool::new(true);

    pub fn set_enabled(on: bool) {
        ENABLED.store(on, Ordering::SeqCst);
    }

    /// Starts the polling thread; `on_chord` is called (from that thread) each time the chord is held.
    pub fn start(on_chord: impl Fn() + Send + 'static) {
        std::thread::spawn(move || {
            let t0 = Instant::now();
            let mut chord = Chord::default();
            loop {
                std::thread::sleep(Duration::from_millis(30));
                if !ENABLED.load(Ordering::SeqCst) {
                    chord = Chord::default();
                    continue;
                }
                // SAFETY: plain state queries, no pointers
                let flags = unsafe { CGEventSourceFlagsState(COMBINED_SESSION) };
                let exact = flags & (CMD | CTRL | SHIFT | OPT) == CMD | CTRL;
                let other = exact
                    && (0u16..128).any(|k| !MODIFIER_KEYS.contains(&k) && unsafe { CGEventSourceKeyState(COMBINED_SESSION, k) });
                if chord.update(t0.elapsed().as_millis() as u64, exact, other) {
                    on_chord();
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newest_first_without_duplicates_and_bounded() {
        let mut h = History::default();
        assert!(h.push("one"));
        assert!(h.push("two"));
        assert!(h.push("one"), "copying it again moves it to the front");
        assert_eq!(h.iter().map(|(_, t)| t).collect::<Vec<_>>(), ["one", "two"]);
        for i in 0..80 {
            h.push(&format!("item {i}"));
        }
        assert_eq!(h.len(), MAX_ENTRIES);
        assert_eq!(h.iter().next().map(|(_, t)| t), Some("item 79"));
        h.clear();
        assert!(h.is_empty());
    }

    #[test]
    fn an_id_always_names_the_same_text_or_nothing() {
        let mut h = History::default();
        h.push("a");
        let a = h.iter().next().unwrap().0;
        h.push("b");
        assert_eq!(h.get(a), Some("a"), "new entries do not shift it");
        h.push("a"); // copied again: a new entry replaces the old one
        assert_eq!(h.get(a), None, "the old id is gone, never reassigned to something else");
        h.clear();
        h.push("c");
        assert_eq!(h.get(a), None);
    }

    #[test]
    fn blank_and_oversized_text_is_not_kept() {
        let mut h = History::default();
        assert!(!h.push(""));
        assert!(!h.push("  \n\t "));
        assert!(!h.push(&"x".repeat(MAX_ENTRY_BYTES + 1)));
        assert!(h.push(&"x".repeat(MAX_ENTRY_BYTES)));
    }

    #[test]
    fn secrets_files_and_unverifiable_clips_are_never_recorded() {
        let plain = Snapshot { types: vec!["public.utf8-plain-text".into()], text: Some("hello".into()), ..Default::default() };
        assert_eq!(recordable(&plain).as_deref(), Some("hello"));
        for private in PRIVATE_TYPES {
            let s = Snapshot { types: vec![private.into()], text: Some("hunter2".into()), ..Default::default() };
            assert!(recordable(&s).is_none(), "{private}");
        }
        let files = Snapshot { text: Some("a.txt".into()), files: vec!["/tmp/a.txt".into()], ..Default::default() };
        assert!(recordable(&files).is_none());
        assert!(recordable(&Snapshot::default()).is_none());
    }

    #[test]
    fn menu_lines_are_one_short_line() {
        assert_eq!(menu_line("a\n  b\tc", 10), "a b c");
        assert_eq!(menu_line("abcdefghij", 4), "abcd…");
        assert_eq!(menu_line("  \n ", 10), "(blank)");
    }

    #[test]
    fn the_chord_fires_once_after_a_short_hold() {
        let mut c = Chord::default();
        assert!(!c.update(0, true, false));
        assert!(!c.update(HOLD_MS - 1, true, false));
        assert!(c.update(HOLD_MS, true, false));
        assert!(!c.update(HOLD_MS + 500, true, false), "once per press");
        assert!(!c.update(HOLD_MS + 600, false, false));
        assert!(!c.update(1000, true, false));
        assert!(c.update(1000 + HOLD_MS, true, false), "and again after releasing");
    }

    #[test]
    fn another_key_or_modifier_cancels_the_chord() {
        let mut c = Chord::default();
        c.update(0, true, false);
        c.update(50, true, true); // Command+Control+Space: a shortcut, not the history
        assert!(!c.update(HOLD_MS + 100, true, false));
        let mut c = Chord::default();
        c.update(0, true, false);
        c.update(100, false, false); // Shift or Option joined: no longer exactly Command+Control
        assert!(!c.update(HOLD_MS + 100, true, false));
    }

    struct Fake(std::sync::Mutex<(i64, Snapshot)>);
    impl Board for Fake {
        fn change_count(&self) -> i64 {
            self.0.lock().unwrap().0
        }
        fn snapshot(&self) -> Snapshot {
            self.0.lock().unwrap().1.clone()
        }
    }

    #[tokio::test]
    async fn the_watcher_reports_copies_and_skips_secrets() {
        let board = Arc::new(Fake(std::sync::Mutex::new((1, Snapshot { text: Some("first".into()), ..Default::default() }))));
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (stop_tx, stop_rx) = watch::channel(false);
        let task = tokio::spawn(watch_board(board.clone(), tx, stop_rx));
        assert_eq!(tokio::time::timeout(Duration::from_secs(3), rx.recv()).await.unwrap().as_deref(), Some("first"), "what is on the clipboard at start is kept");
        *board.0.lock().unwrap() = (2, Snapshot { types: vec!["org.nspasteboard.ConcealedType".into()], text: Some("hunter2".into()), ..Default::default() });
        *board.0.lock().unwrap() = (3, Snapshot { text: Some("second".into()), ..Default::default() });
        assert_eq!(tokio::time::timeout(Duration::from_secs(3), rx.recv()).await.unwrap().as_deref(), Some("second"), "the secret in between was never reported");
        stop_tx.send(true).unwrap();
        task.await.unwrap();
    }
}
