# ClipSync

Text copied on one of your devices shows up on the others: Android phone, Mac (`⌘V` pastes it) and a web page.
Everything is end-to-end encrypted: the server only relays and stores ciphertext and never sees a key or your password.
Devices are grouped: devices in the same **group** share one clipboard, devices in different groups do not.

| Folder | Stack | Status |
|---|---|---|
| `server/` | Java 21, Spring Boot 4, PostgreSQL, Flyway | ✅ stage 1 |
| `web/` | HTML + TypeScript (served by the server) | ✅ stage 1 |
| `agent/` | Rust tray app for macOS, Windows and Linux, see [agent/README.md](agent/README.md) | ✅ (Windows and Linux: built and unit-tested in CI, not yet tried on real machines) |
| `android-keyboard/` | The Android app: a HeliBoard keyboard fork with ClipSync built in, see [android-keyboard/CLIPSYNC.md](android-keyboard/CLIPSYNC.md) | ✅ stages 3-4 |
| `android-core/` | shared Android library: keys, crypto, API, offline queue, send rules | ✅ |
| `tests/vectors/` | shared crypto test vectors (AES-GCM clips, password → keys, image blobs) | ✅ |

## Features

- Phone → Mac and web: share menu, text-selection menu, Quick Settings tile, or the keyboard (automatic).
- Mac → phone: Mac agent menu "Send my Mac clipboard to phone" + the phone's "Receive clips from the Mac" switch. Both off by default.
- Sign in on every device with the same username and password. QR pairing is an optional shortcut.
- The web page lists your devices and groups; move a device to another group with one click.
- Images (up to 10 MB): copy an image on the Mac or the phone, or paste/drop one on the web page; it appears on the others.
  PNG screenshots are re-encoded as lossless WebP, photos stay JPEG/WebP, and a 240 px preview arrives first. The bytes travel
  as one raw encrypted blob (no base64, no JSON) over a separate endpoint; see `tests/vectors/blob.json` for the format.
- Windows and Linux use the same agent as the Mac; ready-made binaries come from the GitHub Actions run (artifacts) or from a release tagged `agent-v*`.
- Files (up to 25 MB; up to 50 MB straight between devices on the same Wi-Fi): copy a file in Finder / Explorer / the file manager and it arrives on your other devices; share any file to ClipSync on
  Android; drop one on the web page. Received files are saved (never opened) under a safe name: `~/Downloads/ClipSync` on computers,
  `Downloads/ClipSync` on Android, a download on the web. Runnable types (`.exe`, `.sh`, `.dmg`, ...) get `.download` appended. The name rules are
  in `scripts/gen-filename-vectors.mjs` / `tests/vectors/filename.json` and are identical on every client. Folders are not sent (zip them first).

## Clipboard history (Mac and Linux apps)

The desktop app keeps a local history of what you copied (50 texts, memory only, no account needed, nothing leaves the computer).
Open it from the menu bar icon, or on a Mac by holding **⌘ and ⌃** together for a moment. Password-manager items are skipped.
See [SECURITY.md](SECURITY.md) for exactly what is and is not recorded.

## Security model

For a plain-language summary of what is protected, what is not and how to report a problem, see [SECURITY.md](SECURITY.md).

**Keys.** Your password never leaves the device. Each client turns it into keys:

```
password --NFKC--> Argon2id (64 MiB, 3 passes, salt from the server) --> master key
master key --HKDF--> authKey   sent to the server as the "password" (the server BCrypts it again)
master key --HKDF--> kek       stays on the device; unwraps the account key
account key  (random, made at registration) is stored on the server wrapped with the kek
group key    (random, one per group)        is stored on the server wrapped with the account key
```

So the server holds only ciphertext it cannot open. A device that knows the password derives the kek, unwraps the account
key, then unwraps the key of its group. Clips are AES-256-GCM encrypted with the group key; `payload = base64(nonce || ciphertext || tag)`.
The exact steps and test data are in `scripts/gen-account-vectors.mjs` and `tests/vectors/account.json`; the web page, the
Mac agent and Android all reproduce them byte for byte.

- **Images and other blobs ("CSB1").** `blob = "CSB1" || salt(16) || chunks`; the key is `HKDF(group key, salt, "clipsync/v2/blob")`, each
  64 KiB chunk is AES-256-GCM with a counter nonce plus a "last chunk" flag, and the blob id is authenticated as associated data.
  So a cut-off, reordered or swapped blob (another image, or one announced under a different id) fails to decrypt instead of showing the wrong picture.
  An image clip is an ordinary encrypted text clip (`clipsync:image:v1:{json}`) holding the blob id, size, type and a small preview.
- **Received file names are untrusted.** They cannot pick a folder, hide a file, imitate a Windows device name, use invisible or right-to-left characters, or look runnable.
- **Your password is also your key.** If you forget it, old clips cannot be recovered. Use at least 12 characters: whoever gets
  a copy of the server database could guess passwords offline (Argon2id makes each guess expensive, not impossible).
- **Clients refuse weak settings.** A server that asks for cheaper Argon2 parameters than the built-in minimum is rejected.
- **Groups are enforced by the server, not by cryptography.** All devices of one account know the account key. The server
  only hands a device the wrapped key of its *own* group and only routes clips inside a group. Moving a device to another
  group changes what it receives, it does not rotate keys.
- **Device tokens.** Every device has its own revocable random token; only its SHA-256 is stored.
- **QR pairing (optional).** A signed-in device calls `POST /api/pair/start` for a one-time code (5 min) and shows it in a QR together
  with the account key. The new device swaps the code for its own token and joins the group of the device that started pairing.
  The key never reaches the server. The QR holds a secret: do not share a screenshot.
- **Web:** the account key is kept in `localStorage` after you sign in. Strict CSP (`script-src 'self' 'wasm-unsafe-eval'`; the
  WebAssembly permission is for Argon2id).
- **Rate limit:** login / register / prelogin / pair-claim are limited per client IP (10 per 15 min, in memory). Behind a proxy set `FORWARD_HEADERS_STRATEGY=framework`.
- **HTTPS:** in production run behind a TLS-terminating proxy (Caddy, nginx, ...). WebCrypto only works on HTTPS or `localhost`, and the WebSocket must be `wss://`.
- **Upgrading from v1** (one shared key): v1 devices get 401 and accounts made before the upgrade cannot sign in again.
  Create a new account (or delete the old one, see "Upgrade notes").

## Run with Docker

```bash
cp .env.example .env        # set DB_PASSWORD
docker compose up --build   # http://localhost:8080
```

## Run locally without Docker

You need Java 21, Maven, Node 22+ and a PostgreSQL database.

```bash
(cd web && npm install && npm run build)          # compiles TS into web/public/js
cd server
DB_URL=jdbc:postgresql://localhost:5432/clipsync DB_USER=clipsync DB_PASSWORD=... mvn spring-boot:run
```

Open http://localhost:8080 (`localhost` counts as a secure context, so WebCrypto works over plain HTTP there).

## Configuration (env)

| Variable | Default | Meaning |
|---|---|---|
| `DB_URL`, `DB_USER`, `DB_PASSWORD` | local Postgres | database connection |
| `PORT` | 8080 | HTTP port |
| `REGISTRATION_ENABLED` | true | set `false` after creating your account |
| `MAX_PAYLOAD_BYTES` | 1048576 | max size of one clip (bytes of encrypted base64) |
| `HISTORY_LIMIT` | 50 | newest clips kept per user |
| `RETENTION` | 24h | clips older than this are deleted |
| `PAIR_CODE_TTL` | 5m | pairing code lifetime |
| `AUTH_ATTEMPTS`, `AUTH_WINDOW` | 10, 15m | login/register/prelogin/claim rate limit |
| `BLOB_DIR`, `MAX_BLOB_BYTES`, `GROUP_BLOB_QUOTA_BYTES`, `USER_BLOB_QUOTA_BYTES` | `blobs`, 25 MiB + overhead, 256 MiB, 512 MiB | where encrypted images live (docker: the `blobs` volume), largest one (images are capped at 10 MiB and files at 25 MiB by the clients), per-group and per-account totals |
| `SALT_PEPPER` | random per start | keeps the fake salt for unknown usernames stable, so usernames cannot be probed. docker compose requires it; never change it later |
| `FORWARD_HEADERS_STRATEGY` | none | `framework` behind a reverse proxy |

## API

All JSON. Authenticated calls send `Authorization: Bearer <device token>`. Errors look like `{"error":"code","message":"..."}`.

| Call | Notes |
|---|---|
| `GET /api/auth/prelogin?username=` | no auth. `{salt,kdf,memoryKiB,iterations,parallelism}`; unknown users get a stable fake salt |
| `POST /api/auth/register` `{username,salt,authKey,wrappedAccountKey,groupName?,wrappedGroupKey,deviceName,kind}` | 403 when closed. Creates the account, its first group and device. Returns `{token,deviceId,groupId}` |
| `POST /api/auth/login` `{username,authKey,deviceName,kind}` | `kind`: `mac`/`android`/`web`/`windows`/`linux`/`other`. Returns `{token,deviceId,groupId}` |
| `GET /api/me` | auth. `{username,deviceId,kind,salt,wrappedAccountKey,group:{id,name,wrappedKey}}`: only the device's own group key |
| `GET/POST /api/groups`, `PATCH/DELETE /api/groups/{id}` | list (ids, names, member devices; never keys), create `{name,wrappedKey}`, rename, delete (must be empty, never the last) |
| `GET /api/devices`, `PATCH /api/devices/{id}` `{name}`, `DELETE /api/devices/{id}` | revoking drops the token and its WebSocket |
| `PUT /api/devices/{id}/group` `{groupId}` | move a device to another group; it is told over its WebSocket |
| `POST /api/pair/start` | auth. Returns `{code,expiresAt}` |
| `POST /api/pair/claim` `{code,deviceName,kind}` | no auth. One-time. Returns `{token,deviceId,groupId}` |
| `POST /api/clips` `{id(UUID),payload,createdAt,groupId?}` | 201 new, 200 duplicate id, 413 too large, 409 `wrong_group` if `groupId` is not the device's group (stale key) |
| `PUT /api/blobs/{id}` (raw `application/octet-stream`), `GET`, `DELETE` | encrypted image bytes, group-scoped. 413 `blob_too_large` / `quota_exceeded`, 429 `too_many_uploads` (4 at once per account). Removed after `RETENTION` |
| `GET /api/clips?limit=50`, `DELETE /api/clips/{id}` | the device's group only, newest first |
| `WS /ws` | see below |

**WebSocket:** connect, then the first frame must be `{"type":"auth","token":"..."}` (within 5 s; the token is not in the URL so it stays out of access logs). Server replies `{"type":"ready"}`, then pushes `{"type":"clip","clip":{...}}` (only clips of the device's group; not echoed to the sender), `{"type":"deleted","id":"..."}` and `{"type":"group_changed","groupId":"..."}` (the device was moved: fetch `/api/me` and switch to the new key). Send `{"type":"ping"}` and get `{"type":"pong"}`; the server also sends protocol pings every 25 s. Clients reconnect with backoff and refetch `GET /api/clips?limit=1`.

## Tests

```bash
cd server && mvn test              # integration tests on H2 (PostgreSQL mode), no Docker needed
cd web && npm test                 # builds TS, checks the shared crypto vectors with WebCrypto
node scripts/gen-vectors.mjs           # regenerate tests/vectors/crypto.json (test data only)
node scripts/gen-account-vectors.mjs   # regenerate tests/vectors/account.json (Argon2id/HKDF/wrapping)

# end-to-end against a running server (registration must be enabled; they create throw-away accounts):
CLIPSYNC_E2E_SERVER=http://localhost:8080 npm test                                   # in web/
CLIPSYNC_E2E_SERVER=http://localhost:8080 cargo test                                 # in agent/
CLIPSYNC_E2E_SERVER=http://localhost:8080 gradle :clipsync-core:testDebugUnitTest    # in android-keyboard/
```

Migrations are plain SQL that works on both PostgreSQL and H2, so tests run without a database server. Verify on a real PostgreSQL via `docker compose up` before deploying.

## Not secrets

`.env`, keys and tokens are git-ignored. Nothing secret is logged: tokens and passwords never appear in log output, and clip payloads are not logged.

## Upgrade notes

Moving a v1 deployment (one shared key) to v2 runs migration `V2__groups_and_account_keys.sql`. It adds columns and tables and
deletes nothing, but old accounts have no password-derived keys, so their devices get 401 and they cannot sign in again.
To remove such an account (and its devices and clips) and free its username:

```sql
DELETE FROM users WHERE wrapped_account_key IS NULL;   -- accounts made before v2
```
