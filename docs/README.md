# Building on ClipSync

ClipSync syncs a clipboard (text, images, files up to 25 MB) between devices, end-to-end encrypted. Your app can join an
account as one more **device**: it sends clips, receives them live, and shares the account's history.

| You want | Read |
|---|---|
| to add ClipSync to a JavaScript / TypeScript app (browser, Node, Deno, Bun) | [`sdk/js`](../sdk/js/README.md) |
| to add it to an iOS / macOS app | Swift package [`ios/ClipSyncCore`](../ios/ClipSyncCore) (crypto, API client and sync, no UI) |
| to add it to an Android / JVM app | [`android-core`](../android-core) (Kotlin library, no UI) |
| any other language (Go, Python, Rust, C#, ...) | [`protocol.md`](protocol.md): the whole wire format, with test vectors to check your code |

## The one thing to understand: the server cannot read clips

Clips are encrypted on the device before they are sent and decrypted on the device that receives them. The server stores
only ciphertext. So an integration is never "call an API with an API key": **to read or write clips your code needs the
account's encryption keys**, which come from the user's password or from a pairing link. This has consequences:

- A **server-side bot** that reads clips works, but it holds the keys. Run it only for accounts whose owner agrees, and
  store its [`Session`](../sdk/js/README.md#sessions) like a password.
- There are **no webhooks that carry clip text**: the server has nothing readable to send. Use the live socket
  (`subscribe`) from a process that holds the keys.
- Revoking an integration = removing its device on the profile page. Its token stops working immediately. It already
  knows the keys it was given, so if an integration was compromised, change the account (new account, new keys).

## How an integration joins an account

1. **Pairing link (recommended).** The user opens their profile page, or your code calls `createPairingUri()` from a device
   that is already signed in. The link `clipsync://pair?s=<server>&c=<one-time code>&k=<account key>` is single-use and
   expires in 5 minutes. Your app claims it and becomes a new device. No password is typed into your app.
2. **Password.** Your app asks for username and password and derives the keys itself (Argon2id, 64 MiB). Only do this in a
   client the user already trusts with the password.

## Be a good citizen

- Name your device clearly (`deviceName`): users see it in their device list and decide what to remove.
- Never save a received file under the name the sender gave it: use `safeName()` (the SDKs ship it).
- Respect the limits: text 512 KiB, files 25 MB, 24 hours retention, a storage quota per account, and rate limits on
  sign-in. A `429` means slow down.
- Ask before sharing what the user copies (the desktop apps do). Never send items from password managers.
