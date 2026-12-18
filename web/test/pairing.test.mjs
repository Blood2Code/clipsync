import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyB64Url, importKey } from '../public/js/crypto.js';
import { pairUri } from '../public/js/pairing.js';

test('pairing URI matches the format the Mac agent and Android parse', () => {
  const key = generateKeyB64Url();
  const u = pairUri('https://clipboard.joinlab.uz', 'abc_DEF-123', key);
  assert.equal(u, `clipsync://pair?s=https%3A%2F%2Fclipboard.joinlab.uz&c=abc_DEF-123&k=${key}`);
});

test('generated keys are valid 32-byte keys and unique', async () => {
  const a = generateKeyB64Url();
  const b = generateKeyB64Url();
  assert.notEqual(a, b);
  assert.match(a, /^[A-Za-z0-9_-]{43}$/);
  await importKey(a);
});
