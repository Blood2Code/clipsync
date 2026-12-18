// Regenerates tests/vectors/crypto.json. Deterministic: fixed keys and nonces (TEST DATA ONLY, never reuse a nonce for real).
import { createCipheriv } from 'node:crypto';
import { writeFileSync } from 'node:fs';

const key = Buffer.from(Array.from({ length: 32 }, (_, i) => i)); // 00 01 02 ... 1f
const cases = [
  { name: 'ascii', nonceByte: 0xa0, plaintext: 'hello clipboard' },
  { name: 'unicode', nonceByte: 0xb1, plaintext: "Salom, dunyo! O'zbekcha: o'g'il, ğüşiöç, 日本語, 🚀" },
  { name: 'multiline', nonceByte: 0xc2, plaintext: 'line 1\nline 2\r\n\ttabbed "quotes" \\ backslash' },
  { name: 'single-char', nonceByte: 0xd3, plaintext: 'x' },
];

const vectors = cases.map(({ name, nonceByte, plaintext }) => {
  const nonce = Buffer.alloc(12, nonceByte);
  const c = createCipheriv('aes-256-gcm', key, nonce);
  const ct = Buffer.concat([c.update(plaintext, 'utf8'), c.final()]);
  const tag = c.getAuthTag();
  return { name, nonceHex: nonce.toString('hex'), plaintext, payload: Buffer.concat([nonce, ct, tag]).toString('base64') };
});

const out = {
  description: 'AES-256-GCM, no AAD. payload = standard base64(nonce(12) || ciphertext || tag(16)). Shared by server, web, mac-agent and android tests.',
  keyHex: key.toString('hex'),
  keyBase64Url: key.toString('base64url'),
  vectors,
  invalid: [
    { name: 'tampered-tag', payload: flipLastByte(vectors[0].payload) },
    { name: 'too-short', payload: Buffer.alloc(20).toString('base64') },
    { name: 'not-base64', payload: '***not base64***' },
  ],
};

function flipLastByte(b64) {
  const b = Buffer.from(b64, 'base64');
  b[b.length - 1] ^= 0x01;
  return b.toString('base64');
}

writeFileSync(new URL('../tests/vectors/crypto.json', import.meta.url), JSON.stringify(out, null, 2) + '\n');
console.log('wrote tests/vectors/crypto.json');
