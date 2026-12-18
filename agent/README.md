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

- turns your password into keys on this Mac (Argon2id, see the root README) and stores the device token, the account key and your group's key in the **macOS Keychain**. The password itself is never stored or sent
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
| Open web | opens the server's page; sign in there with your username and password |
| Pair phone (show QR) | one-time code (5 min) + account key + server URL, shown as a QR image (the phone joins this Mac's group); the file is deleted after 5 minutes and on quit |
| Settings | server URL, max clip size (default 1 MB), launch at login, sign out |

QR content: `clipsync://pair?s=<server>&c=<one-time code>&k=<account key base64url>`.

If you move this Mac to another group on the web page, the agent is told, fetches the new group key and shows a notification. The menu status line shows the group name.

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


## Windows and Linux

One codebase, three platforms; the OS-specific parts are in `src/platform/`.

| | macOS | Windows | Linux |
|---|---|---|---|
| Secrets (token, keys) | Keychain | Credential Manager | Secret Service (GNOME Keyring / KWallet) |
| Config | `~/Library/Application Support/ClipSync` | `%APPDATA%\ClipSync` | `~/.config/clipsync` |
| Sign-in dialog | osascript | small PowerShell form (password masked) | `zenity` or `kdialog` |
| Launch at login | LaunchAgent | `HKCU\...\Run` | `~/.config/autostart` |
| Clipboard changes | pasteboard change count | clipboard sequence number | content comparison |
| Skips password-manager copies | yes (nspasteboard.org types) | yes (`ExcludeClipboardContentFromMonitorProcessing` and friends) | yes, needs `wl-clipboard` (Wayland) or `xclip` (X11); without it nothing is sent |

Linux needs a tray: GNOME shows it only with the AppIndicator extension. Build deps on Debian/Ubuntu:
`libgtk-3-dev libayatana-appindicator3-dev libxdo-dev`. CI builds all three (`.github/workflows/agent.yml`); tag `agent-vX.Y.Z`
to publish binaries as a GitHub release. Windows and Linux builds are unit-tested in CI but have not been run on real desktops yet.

## Linux note

GNOME hides tray icons by default. Install the "AppIndicator and KStatusNotifierItem Support" extension
(`gnome-shell-extension-appindicator`) or ClipSync will run without a visible icon. KDE, XFCE, Cinnamon and MATE show it as is.
The one-window sign-in form needs `zenity`; with only `kdialog` the three questions are asked one after the other (as on macOS).
