# ClipSync for iPhone

Native SwiftUI app: sign in (password, UzDevid-free for now, or a pairing QR), Home with the recent clips,
send the clipboard or a file, Settings, a **Share extension** (Share → ClipSync from Safari, Photos, Files…) and a
**Shortcuts action** "Send Clipboard" (Back Tap, Action Button, Siri).

iOS does not let any app watch the clipboard in the background, so sending is always something you do: the button,
Share, the Shortcuts action, or the prompt when the app opens. Receiving works while the app is open (pull to refresh).

## Layout
- `ClipSyncCore/` Swift package, no UI. Crypto, account keys, blob format, file-name rules, API, sync.
  Checked against `tests/vectors/*.json`, the same files the web page, the Mac agent and Android use.
- `App/`, `ShareExtension/` the app and the extension. `project.yml` is the XcodeGen description.

## Build
```
brew install xcodegen
cd ios && xcodegen && open ClipSync.xcodeproj
```
1. Pick your **Team** for both targets (Signing & Capabilities). Bundle ids are `uz.joinlab.clipsync` and `uz.joinlab.clipsync.share`;
   change them to your own if they are taken.
2. The app and the extension need the same **App Group** (`group.uz.joinlab.clipsync`) and **Keychain Sharing** group
   (`uz.joinlab.clipsync.shared`). The entitlement files already list them; Xcode registers them when you select a team.
3. Run on an iPhone or on the simulator (the camera QR scan needs a real phone; sign in with the password on the simulator).

## Tests
`cd ios/ClipSyncCore && swift test`. After changing `tests/vectors`, copy them: `cp ../../tests/vectors/*.json Tests/ClipSyncCoreTests/vectors/`.
CI (`.github/workflows/ios.yml`) runs the tests and an unsigned simulator build on every push to `ios/`.

## Known limits
- Devices register as kind `other` (the server has no `ios` kind yet).
- Text and files up to 25 MB; no offline queue (a failed send shows the error, send again).
- Argon2id is written in plain Swift (`Argon.swift`, no native dependency). It matches the master keys in `tests/vectors/account.json` and takes about 0.2 s on a Mac.
- No App Store setup: for TestFlight you need the Apple Developer Program.

## Install on an iPhone with a free Apple ID (valid 7 days)
1. Download the `ClipSync-unsigned-ipa` artifact from the latest `ios` run on GitHub Actions and unzip it.
2. Install [Sideloadly](https://sideloadly.io) (or AltStore), plug the iPhone in, drag in `ClipSync-unsigned.ipa`, enter your Apple ID.
3. On the iPhone: Settings → General → VPN & Device Management → trust your Apple ID. Re-install after 7 days.

A free Apple ID cannot use App Groups, so the app keeps its settings in the Keychain. Sharing the sign-in with the
Share extension needs the shared Keychain group, which a re-signed free build may lose: if Share → ClipSync says
"open ClipSync and sign in", that is the cause. The app itself, the Shortcuts action and file sending work either way.
A paid account (TestFlight) has no such limit.
