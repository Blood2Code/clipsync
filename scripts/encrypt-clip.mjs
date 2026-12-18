#!/usr/bin/env node
// Dev helper: encrypt text the same way the clients do and print the JSON body for POST /api/clips.
//   node scripts/encrypt-clip.mjs <key-base64url> "text to send"
import { createCipheriv, randomBytes, randomUUID } from 'node:crypto';

const [keyB64, ...rest] = process.argv.slice(2);
const text = rest.join(' ');
if (!keyB64 || !text) {
  console.error('usage: encrypt-clip.mjs <key-base64url> <text>');
  process.exit(2);
}
const key = Buffer.from(keyB64, 'base64url');
if (key.length !== 32) {
  console.error('key must be 32 bytes (base64url)');
  process.exit(2);
}
const nonce = randomBytes(12);
const c = createCipheriv('aes-256-gcm', key, nonce);
const ct = Buffer.concat([c.update(text, 'utf8'), c.final()]);
const payload = Buffer.concat([nonce, ct, c.getAuthTag()]).toString('base64');
console.log(JSON.stringify({ id: randomUUID(), payload, createdAt: new Date().toISOString() }));
