# ClipSync Mac agent

Menu bar app (Rust). It keeps a WebSocket to the server, decrypts every new clip and writes it to the system
pasteboard, so `⌘V` pastes it. No keyboard hooks are involved.

## Build and run

```bash
# Rust toolchain: https://rustup.rs
cd mac-agent
cargo build --release
./target/release/clipsync-agent
```

First start asks for server URL, username and password (native dialogs), then:

- creates a random 32-byte encryption key and stores it, with the device token, in the **macOS Keychain**
  (service `ClipSync`). Neither is written to the config file or logs.
- enables launch at login (turn it off in *Settings*).

Settings are in `~/Library/Application Support/ClipSync/config.json` (server URL, username, limits; no secrets).

## Menu

| Item | What it does |
|---|---|
| status line | connected / connecting / reconnecting / signed out by server |
| Pause | stops syncing; on resume the newest clip you missed is applied |
| Recent clips | last 10, click to copy again |
| Send my Mac clipboard to phone | **Mac → phone.** Off by default. When on, text you copy on the Mac is encrypted and sent to your phone(s). Not sent: items password managers mark as concealed/transient, what the agent wrote itself (so a clip from the phone is never bounced back), blank or non-text clips |
| Open web | opens `<server>/#k=<key>`; the page stores the key and removes it from the address bar |
| Pair phone (show QR) | one-time code (5 min) + key + server URL, shown as a QR image; the file is deleted after 5 minutes and on quit |
| Settings | server URL, max clip size (default 1 MB), launch at login, sign out |

QR content: `clipsync://pair?s=<server>&c=<one-time code>&k=<key base64url>`.

## Behaviour

- Reconnects automatically with backoff (1, 2, 4 ... 30 s). After a *re*connect it fetches history and applies the
  newest clip it has not seen. At first start it only fills the menu and does not touch your clipboard.
- A clip over the size limit or one that cannot be decrypted is skipped with a notification.
- If the server revokes this device (401) the agent stops retrying and asks you to sign in again.
- `http://` is accepted only for `localhost`; everything else must be `https://`.

## Tests

```bash
cargo test                      # crypto (shared vectors in ../tests/vectors), config, URL rules, backoff
# end-to-end against a running server (registration must be enabled):
CLIPSYNC_E2E_SERVER=http://localhost:8080 cargo test --test e2e
# also check the real pasteboard in both directions (overwrites your clipboard!):
CLIPSYNC_E2E_SERVER=http://localhost:8080 CLIPSYNC_E2E_PASTEBOARD=1 cargo test --test e2e
```

The first run of an unsigned binary may make Keychain ask for permission. Choose "Always Allow".
