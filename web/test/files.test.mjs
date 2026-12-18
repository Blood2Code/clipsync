import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { safeName, encodeFileMeta, parseFileMeta } from '../public/js/blob.js';

const v = JSON.parse(readFileSync(new URL('../../tests/vectors/filename.json', import.meta.url), 'utf8'));

test('safeName reproduces every shared vector', () => {
  for (const c of v.vectors) assert.equal(safeName(c.input), c.expected, JSON.stringify(c.input));
});

test('file meta round trip and validation', () => {
  const m = { blob: '123e4567-e89b-12d3-a456-426614174000', name: 'a.pdf', mime: 'application/pdf', size: 1234 };
  assert.deepEqual(parseFileMeta(encodeFileMeta(m)), m);
  assert.equal(parseFileMeta('hello'), null);
  assert.equal(parseFileMeta(encodeFileMeta({ ...m, size: 26 * 1024 * 1024 })), null);
  assert.equal(parseFileMeta(encodeFileMeta({ ...m, blob: '../x' })), null);
  assert.equal(parseFileMeta('clipsync:file:v1:{nope'), null);
});
