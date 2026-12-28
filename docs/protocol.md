# ClipSync wire protocol, v2

Everything below is what the SDKs do. Use it to build a client in another language. The reference implementations are
[`web/src`](../web/src) (TypeScript), [`android-core`](../android-core) (Kotlin), [`ios/ClipSyncCore`](../ios/ClipSyncCore)
(Swift) and [`agent/src`](../agent/src) (Rust). All of them reproduce the vectors in [`tests/vectors`](../tests/vectors):
**make your code pass those before talking to a server.**

Base URL: `https://<server>`. JSON bodies, UTF-8. Authenticated calls send `Authorization: Bearer <token>`.
Errors: HTTP status plus `{"error": "<code>", "message": "<text safe to show>"}`.

## 1. Keys

```
password --NFKC--> Argon2id(salt, m=65536 KiB, t=3, p=1, 32 bytes) --> masterKey
authKey = base64url(HKDF-SHA256(ikm = masterKey, salt = 32 zero bytes, info = "clipsync/v2/auth"))   # sent to the server
kek     =            HKDF-SHA256(ikm = masterKey, salt = 32 zero bytes, info = "clipsync/v2/kek")    # never leaves the device
accountKey  : 32 random bytes, created at registration; stored on the server as  wrap(kek, accountKey)
groupKey    : 32 random bytes per group;                stored on the server as  wrap(accountKey, groupKey)
wrap(k, x) = base64( nonce(12) || AES-256-GCM(k, nonce, x) || tag(16) )          # standard base64, no AAD
```

- `base64url` = RFC 4648 §5 **without padding**; `base64` = standard with padding.
- HKDF outputs one block (32 bytes). The server tells you the Argon2 parameters at `prelogin`; refuse values weaker than
  the defaults above (a hostile server could otherwise make passwords cheap to guess) and absurdly large ones.
- Vectors: `tests/vectors/account.json` (password → masterKey → authKey/kek → wrapped keys).

## 2. Encrypting a clip

`payload = base64( nonce(12) || AES-256-GCM(groupKey, nonce, utf8(text)) || tag(16) )`, a fresh random nonce each time.
Vectors: `tests/vectors/crypto.json`.

Images and files are still clips whose **text** announces a blob:

- image: `clipsync:image:v1:{"blob":"<uuid>","mime":"image/webp|jpeg|png|gif","w":int,"h":int,"size":int,"thumb":"<base64>"?,"thumbMime":"..."?}` (size ≤ 10 MiB)
- file: `clipsync:file:v1:{"blob":"<uuid>","name":"...","mime":"...","size":int}` (size ≤ 25 MiB through the server; up to 50 MiB when the blob travels directly, see section 5)

Parse leniently, validate strictly (`blob` is a UUID, sizes are in range). A client that does not know these prefixes simply shows the line.
**`name` is untrusted**: pass it through the safe-name rules (`tests/vectors/filename.json`) before using it as a file name.

### Blob format "CSB1"
```
blob  = "CSB1" || salt(16) || chunk_0 || ... || chunk_n
key   = HKDF-SHA256(ikm = groupKey, salt = salt, info = "clipsync/v2/blob")
chunk = AES-256-GCM(key, nonce, aad = lowercase blob id as ASCII, plaintext up to 65536 bytes) -> ciphertext || tag(16)
nonce = 3 zero bytes || 8-byte big-endian chunk index || 1 byte (1 for the last chunk, else 0)
```
The last-chunk flag makes a cut-off blob fail to decrypt; the blob id as AAD stops the server swapping blobs between clips.
An empty file is one chunk of length 0. Vectors: `tests/vectors/blob.json`.

## 3. HTTP API

### Accounts and devices
| Call | Body → Response |
|---|---|
| `GET /api/auth/prelogin?username=` | → `{salt, kdf:"argon2id", memoryKiB, iterations, parallelism}` (an unknown name gets a stable fake salt) |
| `POST /api/auth/register` | `{username[3-64, a-z0-9._-], salt(16 bytes, base64url), authKey, wrappedAccountKey, groupName?, wrappedGroupKey, deviceName, kind}` → `201 {token, deviceId, groupId}` |
| `POST /api/auth/login` | `{username, authKey, deviceName, kind}` → `{token, deviceId, groupId}` |
| `GET /api/me` | → `{username, deviceId, wrappedAccountKey, group:{id, name, wrappedKey}}` |
| `POST /api/groups/{id}/rotate` | body `{wrappedKey}`: a fresh group key wrapped with the account key (same format as when a group is created). The server stores it, deletes the group's clips and blobs (encrypted with the old key) and sends `group_changed` to the group's connected devices, which fetch `/api/me` and unwrap the new key. Done by the web page after a device is removed or moved away. |
| `POST /api/pair/start` | → `{code, expiresAt}` (single use, 5 min). Build `clipsync://pair?s=<server>&c=<code>&k=<accountKey base64url>` |
| `POST /api/pair/claim` (no auth) | `{code, deviceName, kind}` → `{token, deviceId, groupId}` |
| `GET /api/devices` · `PATCH /api/devices/{id}` `{name}` · `DELETE /api/devices/{id}` · `PUT /api/devices/{id}/group` `{groupId}` | device list: `{id, name, kind, groupId, createdAt, lastSeenAt}` |
| `GET /api/groups` · `POST /api/groups` `{name, wrappedKey}` · `PATCH /api/groups/{id}` · `DELETE /api/groups/{id}` | |

`kind` is one of `mac|android|web|windows|linux|other`; **use `other`** for a new integration. Registration may be disabled by
the server (`403 registration_disabled`). Wrong credentials: `401 bad_credentials`. Sign-in endpoints are rate limited (`429 rate_limited`).

### Clips and blobs
| Call | Notes |
|---|---|
| `POST /api/clips` | `{id (uuid you choose), payload, createdAt (ISO-8601), groupId?}` → `201 {id, duplicate:false}`; `200` with `duplicate:true` if the id was already stored, so a retry is safe. `409 wrong_group` if this device moved to another group: refetch `/api/me`. |
| `GET /api/clips?limit=50` | newest first: `[{id, payload, createdAt, deviceId}]` for the device's group |
| `DELETE /api/clips/{id}` | |
| `PUT /api/blobs/{uuid}` | `Content-Type: application/octet-stream`, the CSB1 bytes as the body. Upload **before** posting the announcing clip. `201`, or `200 duplicate`. `413 blob_too_large` / `quota_exceeded`, `429 too_many_uploads`. |
| `GET /api/blobs/{uuid}` | the CSB1 bytes. `404` after expiry. |
| `DELETE /api/blobs/{uuid}` | |

Clips and blobs are kept for 24 hours (the server's `RETENTION`), and the history holds the newest 50 clips.

## 4. Live updates (WebSocket)

Connect to `wss://<server>/ws`. First frame **from you**: `{"type":"auth","token":"<token>"}`. Then the server sends:

| Frame | Meaning |
|---|---|
| `{"type":"ready"}` | authenticated. Fetch `GET /api/clips` now: it also covers anything missed while offline |
| `{"type":"clip","clip":{id, payload, createdAt, deviceId}}` | a clip from another device of the group (never an echo of your own) |
| `{"type":"deleted","id":"<uuid>"}` | a clip was removed |
| `{"type":"group_changed","groupId":"<uuid>"}` | this device was moved to another group: `GET /api/me`, unwrap the new group key, refetch the history |

Send `{"type":"ping"}` about every 25 seconds. Reconnect with exponential backoff (1 s doubling up to 30 s); on a `401`-like close
(the token was revoked) stop and sign in again.

## 5. Same-network sync (optional)

Devices of one group on the same network can exchange clips directly. The reference clients offer this as a mode in which **nothing is sent to the server and the device does not connect to it at all** (no WebSocket, no blob or history requests) while it is on, except for one small authenticated `GET /api/me` at start, every hour and when the network returns, so that a revoked device or a device moved to another group notices and stops. Direct sync needs a recent answer: none yet, one older than 24 hours, or one that lies in the future (the clock was set back) pauses it until the server answers (it keeps trying every minute); switching the mode off and on does not reset this. That limit is enforced by the client, so a modified client can ignore it: what really cuts a removed device off is replacing the group key (`POST /api/groups/{id}/rotate`, see the endpoint table), which a device that never got the new key cannot follow (clips reach only devices connected on the network, plus devices that connect within the hour, via the catch-up list); the Mac agent also serves a read-only page on `127.0.0.1` with a secret in its address to show them ([`agent/src/local.rs`](../agent/src/local.rs)). The server is still needed to sign in and pair, for
the web page, and as the fallback; nothing here replaces it. Clips are the same encrypted `payload` strings as above, so
a client that already encrypts and decrypts clips only needs a new transport. Reference: [`agent/src/lan.rs`](../agent/src/lan.rs).
Text clips travel directly. Images and files are announced directly too, and their blobs are fetched straight from the device that sent the clip (below); the server is the fallback for blobs it can hold (images up to 10 MiB, files up to 25 MiB). **Files between 25 and 50 MiB exist only on the sending device and travel only on the same network.**

**Discovery (mDNS / DNS-SD).** Advertise and browse `_clipsync._tcp.local.` with TXT records
`t` = `base64url(HKDF-SHA256(groupKey, salt = 32 zero bytes, info = "clipsync/v2/lan-id")[0..9])` (same for all devices of the
group, reveals nothing about the key), `d` = your device id for this run (`[A-Za-z0-9-]{1,64}`, random), `v` = `1`.
Ignore services whose `t` differs and your own `d`. **Between two devices that both listen, the one with the smaller `d`
(string comparison) dials**; the other only listens. A device that cannot listen (a phone) does not advertise and always dials
the devices it discovers. If both dial anyway, keep the connection opened by the smaller id.

**Transport.** Plain WebSocket (`ws://ip:port/`), text frames of JSON, at most 2 MiB each. The payloads are encrypted; the
handshake below proves both sides hold the group key.

**Handshake.** `lanKey = HKDF-SHA256(groupKey, salt = 32 zero bytes, info = "clipsync/v2/lan-auth")`.
`mac(label, a, b, c, d) = base64url(HMAC-SHA256(lanKey, label || for each part: uint32_be(len) || part))`.

| From | Frame |
|---|---|
| listener | `{"type":"hello","v":1,"nonce":SN,"id":LID}` (SN: 16 random bytes, base64url) |
| dialer | `{"type":"auth","nonce":CN,"id":DID,"mac":mac("clipsync-lan-client", SN, CN, DID, LID)}` |
| listener | `{"type":"ready","mac":mac("clipsync-lan-server", SN, CN, DID, LID)}` |

Each side verifies the other's MAC in constant time and closes on a mismatch, a wrong `v`, an invalid id, or no answer within
5 seconds. Allow only a few half-open connections at once.

**Session keys and frame sealing.** From the nonces and ids derive one key per direction:
`salt = SN || "|" || CN`, `d2l = HKDF-SHA256(lanKey, salt, info = "clipsync/v2/lan-session/d2l/" + DID + "/" + LID)`,
`l2d` the same with `l2d`. The dialer seals with `d2l` and opens with `l2d`; the listener the reverse. **Every frame after the
handshake** is sent as `{"n":counter,"d":"<the JSON frame below, as a string>","m":base64url(HMAC-SHA256(key, "clipsync-lan-frame" ||
uint32_be(len) || counter as decimal text || uint32_be(len) || d))}`, with the counter starting at 0 and rising by one per frame in
each direction. The receiver requires exactly the next counter and a valid MAC and **closes the connection otherwise**. That
stops a relay from forging, replaying or reordering frames, including replaying a captured clip under a new id.

**After the handshake.** Right away each side sends `{"type":"recent","clips":[ClipDto, ...],"deleted":["<clip id>", ...]}` (its last 10 clips, newest first;
`ClipDto` is `{id, payload, createdAt}` as in section 3; and the ids of up to 50 recently deleted clips), so a device that was asleep
catches up. Apply the `deleted` ids first. Then:
`{"type":"clip","clip":ClipDto}` for every new clip, `{"type":"deleted","id":"<clip id>"}` when a clip is deleted
(forget it, never offer it again, ignore a later resend of it, and pass the frame on once), `{"type":"ping"}` every 25 s. Close the
connection after 75 s **without an authentic frame from the peer** (your own pings do not count), if a send takes over 10 s, or if
the peer stops reading and its outgoing queue overflows. Hand out only clips from the last hour in the catch-up list, judged by the clip's own `createdAt`.
**Refuse** a clip whose `createdAt` cannot be parsed, is older than 24 hours or is more than 5 minutes in the future, and keep the
ids of the last 500 clips you saw so that forgetting an old clip does not make it acceptable again. If a peer sends a clip you know
was deleted, drop it and answer with the `deleted` frame. Keep deleted ids for the whole run of the app, also across turning
same-network sync off and on.
Deduplicate by clip id (the server may deliver the same clip too). Of a `recent` list, write only the newest to the clipboard,
and only if it is under 60 seconds old; show the rest in the history.

**A dialer treats the listener as untrusted.** The mDNS tag is visible to everyone on the network, so a stranger can advertise it
and make a phone dial them. Until the listener has proved it holds the group key, accept only small messages (the reference client
allows 4 KiB), refuse JSON nested more than 16 deep before parsing it (a recursive parser can overflow the stack), put an absolute
deadline of 10 s on connect, upgrade and handshake together, and never let a parse error escape the connection's thread.
Never write to a socket from the thread that decides whether to drop it, and give each peer a bounded outgoing queue.

**What the network can do.** An attacker on the same Wi-Fi can see that a device exists and open a connection, but gets
nothing before the handshake; cannot read clips (AES-GCM under the group key) and cannot forge, replay or reorder frames
(session MAC and counter). They can still cut the connection or delay traffic.

**Blobs over the network.** The announcement clip is the same `clipsync:image:v1:` / `clipsync:file:v1:` text as always (a file's `size` may be up to 50 MiB). The sender keeps the sealed blob (the exact CSB1 bytes it would upload) for an hour (at most ~120 MiB in all, newest kept). The receiver asks the device that sent the clip, inside the authenticated session:
- `{"type":"blob_get","id":"<blob uuid>"}` → `{"type":"blob_head","id":...,"size":<sealed length>}` and then `{"type":"blob_data","id":...,"i":0,"d":"<standard base64>"}`, `i` = 1, 2, ... with 192 KiB of raw bytes per frame until `size` bytes were sent; or `{"type":"blob_none","id":...}` if it does not have it.
- The receiver accepts a `blob_*` frame only from the device it asked and only while it waits for that id; it refuses a `size` above the limit it expects (`size + 20 + (size / 65536 + 1) * 16` for the announced plain size), requires `i` to count up from 0 with no gaps and the byte total to equal `size`, and gives up after 10 s without an answer or 20 s without a chunk. A second `blob_get` for an id replaces the first answer; stale chunks that arrive before the new `blob_head` are skipped.
- The sender sends one blob frame per turn so pings, clips and deletions are never held back, serves at most 4 blobs per device at once, and never lets a transfer fill the queue that clips use.
- Nothing needs to be trusted beyond what the session already proves: the blob is end-to-end encrypted with the group key and the blob id as AAD, so the receiver decrypts it exactly as one from the server, and a wrong or swapped blob fails to open.

**Revoked devices.** The handshake proves possession of the group key, not that the server still trusts the device. A device
that was removed from the account keeps the group key it already had, so until the group key is rotated (`POST /api/groups/{id}/rotate`) it could still talk to
devices on the same network. The web page rotates it after every removal. A client must stop same-network sync **and forget its credentials**
when the server rejects its token, and it must replace its group key when `/api/me` returns a different one (the reference clients restart direct sync with it).

## 6. Checklist for a new client

1. Pass every file in `tests/vectors` (crypto, account, blob, filename).
2. Refuse weaker-than-default Argon2 parameters and non-https servers (except localhost).
3. Never log or persist the password, the keys or the token in plain text.
4. Treat every decrypted string as untrusted input (file names, announced sizes, URLs).
5. Retry `POST /api/clips` and `PUT /api/blobs/{id}` safely: the ids make them idempotent.
