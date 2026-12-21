// The SDK's crypto is the web page's crypto: it must reproduce every shared vector (tests/vectors).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as hashwasm from 'hash-wasm';
import { importKey, decrypt } from '../dist/core/crypto.js';
import { deriveKeys, unwrapKey } from '../dist/core/account.js';
import { openBlob, safeName } from '../dist/core/blob.js';
import { normalizeServer, ClipSync } from '../dist/index.js';

globalThis.hashwasm = hashwasm;
const vec = (n) => JSON.parse(readFileSync(new URL(`../../../tests/vectors/${n}.json`, import.meta.url), 'utf8'));
const hex = (h) => Uint8Array.from(h.match(/../g).map((b) => parseInt(b, 16)));

test('crypto vectors', async () => {
  const v = vec('crypto');
  const key = await importKey(v.keyBase64Url);
  for (const c of v.vectors) assert.equal(await decrypt(key, c.payload), c.plaintext, c.name);
  for (const c of v.invalid) await assert.rejects(() => decrypt(key, c.payload), c.name);
});

test('account vectors: password -> auth key and kek -> account key', async () => {
  const v = vec('account');
  for (const c of v.vectors) {
    const d = await deriveKeys(c.password, v.saltBase64Url, v.kdf.memoryKiB ? { memoryKiB: v.kdf.memoryKiB, iterations: v.kdf.iterations, parallelism: v.kdf.parallelism } : undefined);
    assert.equal(d.authKey, c.authKey, c.name);
    assert.ok((await unwrapKey(d.kek, c.wrappedAccountKey)).length === 32, c.name);
  }
});

test('blob and file name vectors', async () => {
  const b = vec('blob');
  const key = hex(b.groupKeyHex);
  let checked = 0;
  for (const c of b.vectors) {
    if (!c.blobHex) continue; // large vectors are pinned by hash only
    const plain = Uint8Array.from({ length: c.plaintextLength }, (_, i) => (i * 7 + 3) % 256);
    assert.deepEqual(await openBlob(key, b.blobId, hex(c.blobHex)), plain, c.name);
    checked++;
  }
  assert.ok(checked >= 2);
  for (const c of vec('filename').vectors) assert.equal(safeName(c.input), c.expected, JSON.stringify(c.input));
});

test('server addresses: https anywhere, http only for localhost', () => {
  assert.equal(normalizeServer('https://clipboard.joinlab.uz/'), 'https://clipboard.joinlab.uz');
  assert.equal(normalizeServer('http://localhost:8080'), 'http://localhost:8080');
  assert.throws(() => normalizeServer('http://example.com'), /https/);
  assert.throws(() => normalizeServer('ftp://x'), /https/);
  assert.throws(() => normalizeServer('not a url'), /valid URL/);
});

test('a pairing link from a stranger is refused when it is not a ClipSync link', async () => {
  await assert.rejects(() => ClipSync.pair('https://evil.example/pair?x=1', 'dev'), /not a ClipSync pairing link/);
});
