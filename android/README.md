# ClipSync Android

Sends text to your Mac (through the ClipSync server, end-to-end encrypted). Kotlin, minSdk 26, target/compile 36.
Android 10+ forbids reading the clipboard in the background, so the app never tries: you send explicitly.

## Ways to send

1. **Text selection menu:** select text, choose **Macga yuborish** (`ACTION_PROCESS_TEXT`).
2. **Share menu:** Share → ClipSync.
3. **Quick Settings tile:** add the "Macga yuborish" tile; tapping it opens a transparent activity that waits for
   window focus, reads the clipboard once and sends it. Clips flagged `EXTRA_IS_SENSITIVE` (passwords) are not sent.
   The "Clipboard'ni hozir yuborish" button in the app does the same.

## Receiving from the Mac (Mac → phone)

Switch **Mac'dan clip qabul qilish** on (off by default). A foreground service keeps one WebSocket to your server and
puts every clip from the Mac on this phone's clipboard. It restarts after a reboot or an app update, and reconnects
at once when the network returns. The clip it writes is marked (`com.clipsync.RECEIVED`), so the ClipSync keyboard
does not send it back to the Mac.

On Xiaomi/Samsung/etc. exclude the app from battery optimisation (button in the app), otherwise the system may stop the
service. The persistent notification is required by Android for this kind of service (channel importance is minimal).

## Pairing

On the Mac: menu → *Pair phone (show QR)*. In the app: *QR skanerlash va ulash*. The QR holds the server URL, a
one-time code (5 min) and the encryption key. The app swaps the code for its own device token; the key never goes
to the server.

## Offline queue and security

- Every clip is encrypted (AES-256-GCM, `base64(nonce||ciphertext||tag)`) **before** it is queued. The queue is a
  file per clip in app-private storage plus a WorkManager job, so only ciphertext is ever on disk. Delivery starts
  as soon as there is a network; retries back off exponentially (gives up after 20 attempts or 24 h).
- The device token and the key are sealed with a non-exportable AES key in the **Android Keystore**; SharedPreferences
  only hold `base64(iv||ciphertext)`. Backups are disabled for the app.
- HTTPS only; plain HTTP is allowed only for `localhost`, `127.0.0.1` and `10.0.2.2` (emulator).
- Settings: server URL, max clip size (default 700 KB so the base64 payload fits the server's 1 MiB default), pause.
  An oversized clip gets a clear message before anything is sent.

## Build

Needs JDK 17+ and the Android SDK (`local.properties` with `sdk.dir=...`, git-ignored).

```bash
cd android
./gradlew testDebugUnitTest assembleDebug      # app/build/outputs/apk/debug/app-debug.apk
./gradlew assembleRelease                      # unsigned; sign it before distributing
```

Install: `adb install -r app/build/outputs/apk/debug/app-debug.apk`, or copy the APK to the phone and allow
"install unknown apps".

## Tests

```bash
./gradlew testDebugUnitTest        # crypto against ../tests/vectors, QR parsing, URL rules
# real server: pairing, send, duplicate id, one-time code, oversized clip, revoked device
CLIPSYNC_E2E_SERVER=https://your.server ./gradlew testDebugUnitTest
```
