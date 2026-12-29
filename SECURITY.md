# Security

What ClipSync protects, how, and, just as important, what it does not. This file describes the code as it is. Where
something has not been tested or audited, it says so. For the protocol details see [`docs/protocol.md`](docs/protocol.md)
and the "Security model" section of the [README](README.md).

**Summary.** Clips are encrypted on your devices with a key the server never sees. The server relays ciphertext. In
"directly on this network" mode clips do not go to the server at all; they travel between your devices on the same
network, encrypted. This is not a promise of 100% security: see [Limits](#limits-read-this).

## 1. Keys

- Your password never leaves the device. Each client turns it into keys (Argon2id, then HKDF). The server receives only a
  derived `authKey` and stores a BCrypt of it.
- The **account key** and the **group key** are random 256-bit keys, stored on the server only *wrapped* (encrypted) with
  keys the server does not have. Clips and files are AES-256-GCM under the group key. Details and test vectors: README and `tests/vectors/`.
- Keys on a device live in the **macOS Keychain** (Mac agent) and in the **Android Keystore** (phone).
- Because the password is also the key, a weak password can be guessed offline by someone who obtains a copy of the server
  database (Argon2id makes each guess expensive, not impossible). Use a long password.

## 2. Talking to the server

| | |
|---|---|
| Transport | **HTTPS/WSS only.** The Mac agent and the Android app refuse a plain `http://` server address (only `localhost`, `127.0.0.1` and the Android emulator's `10.0.2.2` are allowed, for local testing). The Android manifest declares no cleartext exception. |
| Login | The password is not sent. The `authKey` goes over TLS. |
| Session | Every device has its own random, revocable token. The server stores only its SHA-256. |
| Pairing | A one-time code (single use, 5 minutes; only its hash is stored). The QR also contains the **account key**, so the QR is a secret: do not photograph or share it. The agent deletes the QR file after 5 minutes and on quit. |

A person on the same Wi-Fi who intercepts this traffic sees TLS. They cannot read or modify it, and cannot reuse a login or a
session. They can cut the connection.

## 3. "Directly on this network" mode

Enabled by the "Sync directly on this network" setting on both devices.

**Nothing is sent to the server while it is on:** no text, no images, no files, no history requests, no WebSocket. The one
thing a device still asks the server is a small authenticated `GET /api/me` (no clip data) at start, every hour and when the
network returns, to learn whether it was revoked or moved to another group. If the server has not answered for 24 hours (or never
since the mode was switched on), direct sync pauses until it answers. If direct sync cannot start, nothing is sent to the server
instead (the Mac shows a notice; the phone refuses the send with the reason).

How devices find and trust each other:

1. **Discovery:** mDNS. The advertised tag is derived from the group key (HKDF) and reveals nothing about it.
2. **Handshake:** each side proves it holds the group key with an HMAC over fresh random nonces; the key itself never goes
   over the network. The side that dials does not trust the listener until it has proved the key.
3. **Per-connection keys:** one key per direction, bound to both nonces and both device ids. Every frame carries a counter and
   a MAC, so frames cannot be forged, replayed (not in another connection, not in this one) or reordered.
4. **Content:** clip text is AES-256-GCM under the group key, exactly as on the server path. Images and files are the same
   encrypted blobs ("CSB1") that the server would store: the blob id is part of the encryption, so a swapped or cut-off blob
   fails to open. Blobs are sent in sealed, paced, size-limited frames (files up to 50 MB; over 25 MB they exist only on the sending device).
5. **Safety limits:** clips with implausible times are refused, deleted clips cannot be brought back, the number of connections and
   half-open handshakes is capped, and a peer that sends nothing authentic for 75 seconds is dropped.

Why capturing the handshake does not help an attacker: it uses fresh nonces per connection (nothing to replay), and the handshake key
comes from a random 256-bit key, not from a password, so there is nothing to guess offline.

### What a person on your Wi-Fi can see in this mode
The transport is plain `ws://`. The *content* is encrypted, but the frame envelope is only authenticated, not encrypted. An
observer can see that ClipSync devices exist, their IP addresses, the sizes and timing of messages, clip ids and timestamps, blob
ids and sizes, device ids, and that deletions happened. They cannot read clips, files or names, and cannot forge, modify or
replay frames. They can block the connection (a denial of service).

## 4. The page on this computer

The Mac agent can show what is being synced in a page at `http://127.0.0.1:<port>/`, only while direct mode is on.

- It listens on the loopback address only, so no other device can reach it.
- It is opened from the menu with a one-time code (valid 60 seconds) that is handed over through a private (0600) redirect file,
  not on a command line. The code is exchanged for a page that holds a session secret in its own memory and sends it as a request
  header. There is no cookie (cookies are shared by every port of `127.0.0.1`). A new page replaces the previous session; a session lasts 8 hours.
- A web page on another site cannot read it: it cannot add the header without a CORS preflight, which is never allowed, and the
  `Host` header must be ours (this stops DNS rebinding). Clip text is inserted with `textContent`, never as HTML.
- The list is kept in memory (up to 100 items) and disappears when the app quits; nothing is written to disk.

## 4b. Clipboard history on this computer

The Mac and Linux apps keep a list of what you copied (up to 50 texts) so you can copy an earlier one again. It works without an
account and without the network and is **never sent anywhere**: it lives in memory only, is not written to disk, and is gone when
the app quits ("Clear history" empties it at once; the setting in the menu turns it off).

- Not recorded: anything a password manager marks as concealed, transient or auto-generated (the same list the sync watcher uses),
  copied files, images, blank text, text over 100 KB, and anything the app wrote to the clipboard itself (a clip from another device, or an entry you picked from the list), so a clip deleted elsewhere or removed by signing out does not live on in the list. On Linux without `wl-paste` or `xclip` the kind of a clip cannot be
  told, so nothing is recorded.
- It is **not** a vault: text that no password manager marked (a password you typed and copied by hand, a token from a terminal)
  is recorded like any other text, and anyone who can use your unlocked computer can open the list.
- On macOS, holding Command and Control together for a moment opens the list at the pointer. This reads which modifier keys
  are down with CoreGraphics' state queries; it needs no Accessibility or Input Monitoring permission and sees no keystrokes.

## 5. What is stored where

| Where | What |
|---|---|
| Server | Account name, device list, ciphertext clips and blobs (kept up to 24 hours, quotas apply), when devices are online and their IP addresses. Not: your password, keys it can use, or any plaintext. |
| Server, in direct mode | Nothing new from clips. Clips sent *before* the mode was switched on stay up to 24 hours. A phone's offline queue from before switching it on may still be delivered. The device appears online only for the hourly check. |
| Mac | Keys and token in the Keychain; settings in `~/Library/Application Support/ClipSync` (no secrets); **received files on disk** in `~/Downloads/ClipSync`; menu history, the page's list and the sender's blob cache (about 1 hour) in memory only. |
| Phone | Keys and token in the Android Keystore; received files saved to Downloads. The keyboard the app is based on may keep its own clipboard history on the phone; that part was not reviewed for this file. |

## 6. Limits (read this)

- **Not audited.** The LAN protocol is our own design (HMAC handshake, per-connection keys), not TLS or Noise. It has many
  automated tests (including a run between the real Mac code and the phone code, and tests with hostile peers), but **no
  independent security review**.
- **The group key is everything.** A device that has it can read everything of that group; a device with malware can read the
  clipboard directly regardless of encryption.
- **Removing a device, and what it keeps.** A removed device loses its server token at once. It still holds the *old* group key, so
  on its own that would let it keep joining direct sync. That is why the web page **replaces the group key** whenever you remove
  a device (and offers to when you move one to another group; there is also a "New key" button per group): a fresh random key is
  wrapped with the account key, the server swaps it in and deletes the group's old clips and files (they were encrypted with the old
  key), and the remaining devices fetch the new key by themselves. A device that never receives the new key cannot complete the
  direct-sync handshake, however its app was modified. Limits of this: (a) a device in direct-only mode learns about the new key at its
  next hourly check, so until then it still uses the old key and a removed device could still talk to it; use "New key" and then wait or
  reopen the app to speed this up; (b) the removed device can still read whatever it already received or copied before it was removed;
  (c) it needs the account key (which only a signed-in browser has), so a key can only be replaced from the web page; (d) a
  removed device that also knows your password (or holds the account key and gets a new pairing code) can sign in again as a
  new device: replacing the group key does not change the password or the account key, and changing those is not implemented.
- **Groups are enforced by the server, not by cryptography.** All devices of one account know the account key; moving a device to
  another group changes what it receives but does not rotate keys.
- **A network that inspects TLS** (for example a company proxy with its own root certificate) can see the HTTPS traffic of
  devices that trust that certificate, including the device token. Clip content stays encrypted, but the token would let that
  network act as the device until it is revoked. Direct mode does not use the server for clips, which avoids this for clips.
- **Metadata.** The server sees who is online and from where. Direct mode keeps clip traffic off the server but not the hourly check.
- **A stolen unlocked device or token** lets its holder act as that device until it is revoked.
- **Files you receive are saved to disk** with a safe name and marked as downloaded from the internet; open them with the same
  care as any download.
- **Denial of service** on the same network (blocking or flooding) is possible and is not defended against beyond the caps above.

## 7. Reporting a problem

Please report vulnerabilities privately to the repository owner on GitHub (`Blood2Code/clipsync`) instead of opening a public issue, and
include what you did and what you saw. There is no bug bounty.
