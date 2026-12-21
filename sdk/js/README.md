# @clipsync/sdk

Send and receive end-to-end encrypted ClipSync clips (text, images, files up to 25 MB) from your own app.
Works in browsers, Node 20+, Deno and Bun. Read [Building on ClipSync](../../docs/README.md) first: the server cannot read
clips, so your app holds the keys.

```bash
npm install @clipsync/sdk hash-wasm      # hash-wasm does Argon2id for password sign-in (not needed with pairing)
```

```ts
import { ClipSync } from '@clipsync/sdk';

// Join an account with a pairing link (profile page QR, or createPairingUri() on another device). No password involved.
const clip = await ClipSync.pair('clipsync://pair?s=...&c=...&k=...', 'My CRM plugin');

await clip.sendText('order #4821 shipped');
await clip.sendFile(bytes, { name: 'invoice.pdf', mime: 'application/pdf' });

const sub = clip.subscribe({
  onClip: async (c) => {
    if (c.content.kind === 'text') console.log(c.content.text);
    if (c.content.kind === 'file') save(ClipSync.safeFileName(c), await clip.download(c));
  },
  onState: (s) => console.log('connection:', s),
});
// sub.close() to stop
```

## Sessions

`clip.toSession()` returns what you need to continue later (token + keys). **It is a secret**: store it in a keychain or
encrypted store, never in logs or plain config. Resume with `ClipSync.fromSession(session)`.
If the token stops working (`error.unauthorized`), the device was removed: pair or sign in again.

## API

| | |
|---|---|
| `ClipSync.pair(uri, deviceName)` | join with a pairing link |
| `ClipSync.signIn({server, username, password, deviceName})` | join with the password (about 1 s of hashing) |
| `ClipSync.register({...})` | create an account |
| `ClipSync.fromSession(session)` / `toSession()` | persist |
| `sendText(text)` / `sendFile(bytes, {name, mime})` | send; returns the clip id |
| `recent(limit)` / `download(clip)` | history / file bytes |
| `subscribe({onClip, onDeleted, onState, onError})` | live updates, reconnects by itself |
| `createPairingUri()` | let another device join (valid 5 min, single use) |
| `refreshGroup()` / `signOut()` | |

On Node 20 there is no global `WebSocket`: pass the `ws` package, `ClipSync.pair(uri, name, { WebSocket })`.
Servers must be `https://` (plain `http://` only for localhost).

## Develop

`src/core` is copied from `web/src` (`npm run sync-core`), so the SDK shares one crypto implementation with the web page.
`npm test` checks every shared vector; set `CLIPSYNC_E2E_SERVER=http://localhost:8080` to also run the end-to-end flow
against a local server (never a production one).
