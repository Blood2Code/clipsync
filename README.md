# ClipSync

Text copied on your Android phone shows up in your Mac clipboard (`⌘V` pastes it) and on a web page.
Everything is end-to-end encrypted: the server only relays and stores ciphertext and never sees the key.

| Folder | Stack | Status |
|---|---|---|
| `server/` | Java 21, Spring Boot 4, PostgreSQL, Flyway | ✅ stage 1 |
| `web/` | HTML + TypeScript (served by the server) | ✅ stage 1 |
| `mac-agent/` | Rust menu-bar app, see [mac-agent/README.md](mac-agent/README.md) | ✅ stage 2 |
| `android/` | Kotlin app, see [android/README.md](android/README.md) | ✅ stage 3 (APK builds; not yet tried on a phone) |
| `android-keyboard/` | HeliBoard fork, see [android-keyboard/CLIPSYNC.md](android-keyboard/CLIPSYNC.md) | stage 4 (builds; not yet tried on a phone) |
| `android-core/` | shared Android library: crypto, pairing, API, offline queue, send rules | ✅ |
| `tests/vectors/` | shared AES-GCM test vectors | ✅ |

## Features

- Phone → Mac and web: share menu, text-selection menu, Quick Settings tile, or the keyboard (automatic).
- Mac → phone: Mac agent menu "Send my Mac clipboard to phone" + phone app "Mac'dan clip qabul qilish". Both off by default.
- Still to do (stage 5): images and files.

## Security model

- **Auth:** username + password (BCrypt). Every device gets its own revocable random token; only its SHA-256 is stored.
- **Pairing:** a logged-in device calls `POST /api/pair/start` and gets a one-time code (5 min). A new device swaps it for its own token via `POST /api/pair/claim`. The encryption key travels in the QR/URL fragment only, never to the server.
- **Encryption:** AES-256-GCM, fresh random 12-byte nonce per message, `payload = base64(nonce || ciphertext || tag)`. Same format in every client; see `tests/vectors/crypto.json`.
- **Web:** the key arrives as `#k=<base64url>`, is saved in `localStorage` and removed from the address bar. The page has a strict CSP (`script-src 'self'`).
- **Rate limit:** login / register / pair-claim are limited per client IP (10 per 15 min, in memory). Behind a proxy set `FORWARD_HEADERS_STRATEGY=framework`.
- **HTTPS:** in production run behind a TLS-terminating proxy (Caddy, nginx, ...). WebCrypto only works on HTTPS or `localhost`, and the WebSocket must be `wss://`.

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
| `AUTH_ATTEMPTS`, `AUTH_WINDOW` | 10, 15m | login/register/claim rate limit |
| `FORWARD_HEADERS_STRATEGY` | none | `framework` behind a reverse proxy |

## API

All JSON. Authenticated calls send `Authorization: Bearer <device token>`. Errors look like `{"error":"code","message":"..."}`.

| Call | Notes |
|---|---|
| `POST /api/auth/register` `{username,password}` | 403 when registration is closed. Password 10-72 chars |
| `POST /api/auth/login` `{username,password,deviceName,kind}` | `kind`: `mac`/`android`/`web`/`other`. Returns `{token,deviceId}` |
| `POST /api/pair/start` | auth. Returns `{code,expiresAt}` |
| `POST /api/pair/claim` `{code,deviceName,kind}` | no auth. One-time. Returns `{token,deviceId}` |
| `GET /api/devices`, `DELETE /api/devices/{id}` | revoking drops the token and its WebSocket |
| `POST /api/clips` `{id(UUID),payload,createdAt}` | 201 new, 200 duplicate id (not stored twice), 413 too large |
| `GET /api/clips?limit=50`, `DELETE /api/clips/{id}` | newest first |
| `WS /ws` | see below |

**WebSocket:** connect, then the first frame must be `{"type":"auth","token":"..."}` (within 5 s; the token is not in the URL so it stays out of access logs). Server replies `{"type":"ready"}`, then pushes `{"type":"clip","clip":{...}}` (not echoed to the sending device) and `{"type":"deleted","id":"..."}`. Send `{"type":"ping"}` and get `{"type":"pong"}`; the server also sends protocol pings every 25 s. Clients reconnect with backoff and refetch `GET /api/clips?limit=1`.

## Try stage 1 by hand

```bash
S=http://localhost:8080
curl -XPOST $S/api/auth/register -H 'Content-Type: application/json' -d '{"username":"me","password":"a-long-password"}'
TOKEN=$(curl -s -XPOST $S/api/auth/login -H 'Content-Type: application/json' \
  -d '{"username":"me","password":"a-long-password","deviceName":"curl","kind":"other"}' | jq -r .token)

KEY=$(node scripts/new-key.mjs)                     # stands in for the Mac agent's key
curl -XPOST $S/api/clips -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d "$(node scripts/encrypt-clip.mjs $KEY 'hello from curl')"

echo "$S/#k=$KEY"                                   # open this URL, sign in: the clip is decrypted in the browser
```

## Tests

```bash
cd server && mvn test              # integration tests on H2 (PostgreSQL mode), no Docker needed
cd web && npm test                 # builds TS, checks the shared crypto vectors with WebCrypto
node scripts/gen-vectors.mjs       # regenerate tests/vectors/crypto.json (test data only)
```

Migrations are plain SQL that works on both PostgreSQL and H2, so tests run without a database server. Verify on a real PostgreSQL via `docker compose up` before deploying.

## Not secrets

`.env`, keys and tokens are git-ignored. Nothing secret is logged: tokens and passwords never appear in log output, and clip payloads are not logged.
