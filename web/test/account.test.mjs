import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as hashwasm from 'hash-wasm';

globalThis.hashwasm = hashwasm; // in the browser this comes from /vendor/argon2.umd.min.js

const { deriveKeys, unwrapKey, wrapKey, newAccount, MIN_PASSWORD_LENGTH } = await import('../public/js/account.js');
const { importRaw, decrypt, encrypt } = await import('../public/js/crypto.js');

const v = JSON.parse(readFileSync(new URL('../../tests/vectors/account.json', import.meta.url), 'utf8'));
const hex = (b) => Buffer.from(b).toString('hex');

test('reproduces every shared password -> key vector (Argon2id, HKDF, NFKC)', async () => {
  for (const c of v.vectors) {
    const d = await deriveKeys(c.password, v.saltBase64Url, v.kdf);
    assert.equal(hex(d.masterKey), c.masterKeyHex, c.name + ' master key');
    assert.equal(d.authKey, c.authKey, c.name + ' auth key');
    // the kek is not extractable, so prove it by unwrapping the shared wrapped account key
    const account = await unwrapKey(d.kek, c.wrappedAccountKey);
    assert.equal(hex(account), v.accountKeyHex, c.name + ' account key');
  }
});

test('unwraps the shared group key with the account key', async () => {
  const account = await importRaw(Buffer.from(v.accountKeyHex, 'hex'));
  assert.equal(hex(await unwrapKey(account, v.wrappedGroupKey)), v.groupKeyHex);
});

test('a wrong password cannot unwrap the account key', async () => {
  const d = await deriveKeys('not the password at all', v.saltBase64Url, v.kdf);
  await assert.rejects(() => unwrapKey(d.kek, v.vectors[0].wrappedAccountKey));
});

test('composed and decomposed unicode passwords are the same password', async () => {
  const a = await deriveKeys('café ①', v.saltBase64Url, v.kdf);
  const b = await deriveKeys('café 1', v.saltBase64Url, v.kdf);
  assert.equal(a.authKey, b.authKey);
});

test('a new account round-trips: the password gets back the same keys, a clip encrypts and decrypts', async () => {
  const pw = 'a long enough password!';
  const acc = await newAccount(pw);
  assert.equal(Buffer.from(acc.body.salt, 'base64url').length, 16);
  assert.equal(Buffer.from(acc.body.authKey, 'base64url').length, 32);
  assert.equal(Buffer.from(acc.body.wrappedAccountKey, 'base64').length, 60);
  assert.equal(Buffer.from(acc.body.wrappedGroupKey, 'base64').length, 60);

  const d = await deriveKeys(pw, acc.body.salt);
  assert.equal(d.authKey, acc.body.authKey);
  const accountKey = await unwrapKey(d.kek, acc.body.wrappedAccountKey);
  assert.equal(hex(accountKey), hex(acc.accountKey));
  const groupKey = await unwrapKey(await importRaw(accountKey), acc.body.wrappedGroupKey);
  assert.equal(hex(groupKey), hex(acc.groupKey));

  const k = await importRaw(groupKey);
  assert.equal(await decrypt(k, await encrypt(k, 'salom 🚀')), 'salom 🚀');
});

test('wrapping uses a fresh nonce each time', async () => {
  const w = await importRaw(Buffer.alloc(32, 9));
  const k = Buffer.alloc(32, 3);
  assert.notEqual(await wrapKey(w, new Uint8Array(k)), await wrapKey(w, new Uint8Array(k)));
});

test('minimum password length', () => assert.equal(MIN_PASSWORD_LENGTH, 12));
