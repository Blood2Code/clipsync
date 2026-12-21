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
- file: `clipsync:file:v1:{"blob":"<uuid>","name":"...","mime":"...","size":int}` (size ≤ 25 MiB)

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

## 5. Checklist for a new client

1. Pass every file in `tests/vectors` (crypto, account, blob, filename).
2. Refuse weaker-than-default Argon2 parameters and non-https servers (except localhost).
3. Never log or persist the password, the keys or the token in plain text.
4. Treat every decrypted string as untrusted input (file names, announced sizes, URLs).
5. Retry `POST /api/clips` and `PUT /api/blobs/{id}` safely: the ids make them idempotent.
