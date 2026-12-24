# ClipSync Keyboard (fork of HeliBoard)

This is a fork of [HeliBoard](https://github.com/HeliBorg/HeliBoard) (base commit `10638635`, 2026-11-15).
HeliBoard is licensed **GPL-3.0** (see `LICENSE`, `LICENSE-Apache-2.0`, `LICENSE-CC-BY-SA-4.0`); those files are unchanged and
this fork is distributed under the same terms. All ClipSync additions are GPL-3.0-only too.

It adds one thing: when you copy text, the keyboard encrypts it and sends it to your Mac through your ClipSync server,
so no "Share" tap is needed. Everything else is stock HeliBoard.

## What changed compared with upstream

| Change | Where |
|---|---|
| New name `ClipSync Keyboard`, `applicationId` `com.clipsync.keyboard` | `app/build.gradle.kts`, `donottranslate.xml` |
| Content-provider authorities renamed so it can be installed next to HeliBoard | `values/clip_provider.xml`, `values/gesture_data.xml` |
| `INTERNET`, `ACCESS_NETWORK_STATE`, `CAMERA` (only for scanning the pairing QR) | `AndroidManifest.xml` |
| `minSdk` 21 → 26 (Keystore AES-GCM, `java.util.Base64`, WorkManager) | `app/build.gradle.kts` |
| Hook on clipboard change | `latin/ClipboardHistoryManager.kt` (one call) |
| Hook, settings screen | `clipsync/ClipSyncBridge.kt`, `clipsync/ClipSyncActivity.kt`, entry "ClipSync" in main settings |
| Shared keys/encryption/queue code | `../android-core` |

## Behaviour

- **Off by default.** Turn it on in *HeliBoard settings → ClipSync* after pairing.
- Sign in with your ClipSync username and password (Settings → ClipSync). Scanning a pairing QR (Mac agent menu or web page) is an optional shortcut.
- This one app also receives clips from the Mac (switch "Receive clips from the Mac"), has the share-sheet / text-selection "Send to Mac" entries and a Quick Settings tile, and follows the device into another group when you move it on the web page.
- **Never sent:** text from password fields, anything copied in incognito mode (also when the app asks for no personalised
  learning), clips flagged `EXTRA_IS_SENSITIVE` (password managers), non-text clips, empty text.
  The rules live in `android-core/.../ClipPolicy.kt` and are unit tested.
- **Sync directly on this network** (off by default, Settings → ClipSync, needs "Receive from other devices"): the phone also
  finds your Mac on the same Wi-Fi (mDNS) and exchanges clips with it without the server; the server stays for sign-in, files
  and when no Mac is on the network. The Mac agent needs the same switch on. Android 17+ asks for access to devices on the local
  network. It uses its own small WebSocket client on a plain socket because Android blocks cleartext for the HTTP stacks and
  allowing it would weaken the HTTPS-only rule. Test against the real agent code with `scripts/lan-interop.sh`.
- A clip that the ClipSync phone app just received from the Mac carries a marker and is never sent back (no ping-pong).
- A double callback for one copy is sent once (2 s window).
- **What you type is never sent and never logged.** Only the clipboard is read, and only on a clipboard-change callback.
- Clips are encrypted (AES-256-GCM) before they are queued; offline copies are delivered later by WorkManager.
  Token and key are sealed with the Android Keystore.
- HTTPS only (plain HTTP just for localhost / emulator).

## Build

Needs JDK 21, Android SDK platform 37 and NDK `28.0.13004108` (HeliBoard's native dictionary code).

```bash
cd android-keyboard
echo "sdk.dir=$HOME/Library/Android/sdk" > local.properties
gradle assembleDebugNoMinify          # or ./gradlew if the wrapper can download Gradle
# app/build/outputs/apk/debugNoMinify/ClipSyncKeyboard_*-debugNoMinify.apk  (debug-signed, installable)
```

The first build compiles the native library for four ABIs and takes a few minutes.
After installing: enable the keyboard in Android settings, select it, then open its settings → *ClipSync*.

## Tests

```bash
cd android && ./gradlew :clipsync-core:testDebugUnitTest   # includes the ClipPolicy rules
```
