import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { decrypt, encrypt, importKey } from '../public/js/crypto.js';

const v = JSON.parse(readFileSync(new URL('../../tests/vectors/crypto.json', import.meta.url), 'utf8'));

test('decrypts every shared test vector', async () => {
  const key = await importKey(v.keyBase64Url);
  for (const c of v.vectors) assert.equal(await decrypt(key, c.payload), c.plaintext, c.name);
});

test('rejects invalid payloads', async () => {
  const key = await importKey(v.keyBase64Url);
  for (const c of v.invalid) await assert.rejects(() => decrypt(key, c.payload), c.name);
});

test('encrypt/decrypt round trip with unique nonces', async () => {
  const key = await importKey(v.keyBase64Url);
  const a = await encrypt(key, 'same text');
  const b = await encrypt(key, 'same text');
  assert.notEqual(a, b);
  assert.equal(await decrypt(key, a), 'same text');
  assert.equal(Buffer.from(a, 'base64').length, 12 + 9 + 16);
});

test('rejects keys of the wrong size', async () => {
  await assert.rejects(() => importKey('c2hvcnQ'), /32 bytes/);
});

test('wrong key cannot decrypt', async () => {
  const other = await importKey(Buffer.alloc(32, 7).toString('base64url'));
  await assert.rejects(() => decrypt(other, v.vectors[0].payload));
});
