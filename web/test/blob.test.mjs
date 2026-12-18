import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { sealBlobWithSalt, sealBlob, openBlob, encodeImageMeta, parseImageMeta } from '../public/js/blob.js';

const v = JSON.parse(readFileSync(new URL('../../tests/vectors/blob.json', import.meta.url), 'utf8'));
const hex = (s) => new Uint8Array(Buffer.from(s, 'hex'));
const pattern = (len) => Uint8Array.from({ length: len }, (_, i) => (i * 7 + 3) % 256);
const sha = (b) => createHash('sha256').update(b).digest('hex');
const key = hex(v.groupKeyHex);

test('produces the shared blob vectors byte for byte', async () => {
  for (const c of v.vectors) {
    const blob = await sealBlobWithSalt(key, v.blobId, pattern(c.plaintextLength), hex(v.saltHex));
    assert.equal(blob.length, c.blobLength, c.name);
    assert.equal(sha(blob), c.blobSha256, c.name);
    if (c.blobHex) assert.equal(Buffer.from(blob).toString('hex'), c.blobHex, c.name);
  }
});

test('opens every shared vector', async () => {
  for (const c of v.vectors) {
    const blob = await sealBlobWithSalt(key, v.blobId, pattern(c.plaintextLength), hex(v.saltHex));
    assert.equal(sha(await openBlob(key, v.blobId, blob)), c.plaintextSha256, c.name);
  }
});

test('truncation, reordering, tampering and the wrong key are all rejected', async () => {
  const blob = await sealBlob(key, v.blobId, pattern(150000));
  const full = 65536 + 16;
  await assert.rejects(() => openBlob(key, v.blobId, blob.slice(0, blob.length - full)), 'last chunk missing');
  await assert.rejects(() => openBlob(key, v.blobId, blob.slice(0, 20 + full)), 'only the first chunk');
  const swapped = blob.slice();
  swapped.set(blob.slice(20 + full, 20 + 2 * full), 20);
  swapped.set(blob.slice(20, 20 + full), 20 + full);
  await assert.rejects(() => openBlob(key, v.blobId, swapped), 'chunks reordered');
  const flipped = blob.slice();
  flipped[100] ^= 1;
  await assert.rejects(() => openBlob(key, v.blobId, flipped), 'bit flipped');
  await assert.rejects(() => openBlob(hex('00'.repeat(32)), v.blobId, blob), 'wrong key');
  await assert.rejects(() => openBlob(key, v.blobId, new Uint8Array(40)), 'not a blob');
  await assert.rejects(() => openBlob(key, '00000000-0000-0000-0000-000000000000', blob), 'a blob announced under another id');
});

test('two seals of the same data differ (fresh salt)', async () => {
  const a = await sealBlob(key, v.blobId, pattern(100));
  const b = await sealBlob(key, v.blobId, pattern(100));
  assert.notEqual(sha(a), sha(b));
});

test('image meta round trip and validation', () => {
  const m = { blob: '123e4567-e89b-12d3-a456-426614174000', mime: 'image/webp', w: 800, h: 600, size: 12345 };
  assert.deepEqual(parseImageMeta(encodeImageMeta(m)), m);
  assert.equal(parseImageMeta('hello'), null);
  assert.equal(parseImageMeta('clipsync:image:v1:{"blob":"../x","mime":"image/webp","w":1,"h":1,"size":1}'), null);
  assert.equal(parseImageMeta('clipsync:image:v1:{"blob":"123e4567-e89b-12d3-a456-426614174000","mime":"text/html","w":1,"h":1,"size":1}'), null);
  assert.equal(parseImageMeta('clipsync:image:v1:not json'), null);
});
