// Test vectors for the encrypted blob format "CSB1" (images, later files). Written with Node's own crypto, independently
// of every client; the web page, the Mac agent and Android must reproduce them byte for byte.
//
//   blob   = "CSB1" || salt(16) || chunk_0 || ... || chunk_n
//   key    = HKDF-SHA256(ikm = group key, salt = salt, info = "clipsync/v2/blob") -> 32 bytes
//   chunk  = AES-256-GCM(key, nonce, aad, plaintext slice of up to 65536 bytes) -> ciphertext || tag(16)
//   aad    = the blob id as lowercase ASCII text (xxxxxxxx-xxxx-...): a blob cannot be passed off as another clip's image
//   nonce  = 11-byte big-endian chunk counter (from 0) || final flag (0x01 on the last chunk, else 0x00)
//   The last chunk holds 1..65536 plaintext bytes (an empty file is one empty final chunk), so a cut-off or reordered
//   blob fails authentication instead of decoding to a shorter image.
import { createCipheriv, hkdfSync, createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';

const CHUNK = 65536;
const groupKey = Buffer.from(Array.from({ length: 32 }, (_, i) => 0x40 + i));
const salt = Buffer.from(Array.from({ length: 16 }, (_, i) => 0xa0 + i));
const blobId = '123e4567-e89b-12d3-a456-426614174000';

function seal(plain) {
  const key = Buffer.from(hkdfSync('sha256', groupKey, salt, 'clipsync/v2/blob', 32));
  const parts = [Buffer.from('CSB1'), salt];
  const n = Math.max(1, Math.ceil(plain.length / CHUNK));
  for (let i = 0; i < n; i++) {
    const nonce = Buffer.alloc(12);
    nonce.writeBigUInt64BE(BigInt(i), 3);
    nonce[11] = i === n - 1 ? 1 : 0;
    const c = createCipheriv('aes-256-gcm', key, nonce);
    c.setAAD(Buffer.from(blobId, 'ascii'));
    parts.push(Buffer.concat([c.update(plain.subarray(i * CHUNK, (i + 1) * CHUNK)), c.final(), c.getAuthTag()]));
  }
  return Buffer.concat(parts);
}

const pattern = (len) => Buffer.from(Array.from({ length: len }, (_, i) => (i * 7 + 3) % 256));
const cases = [['empty', 0], ['small', 100], ['exactly-one-chunk', CHUNK], ['one-chunk-plus-one', CHUNK + 1], ['three-chunks', 150000]];
const vectors = cases.map(([name, len]) => {
  const plain = pattern(len);
  const blob = seal(plain);
  return { name, plaintextLength: len, plaintextSha256: createHash('sha256').update(plain).digest('hex'),
    blobLength: blob.length, blobSha256: createHash('sha256').update(blob).digest('hex'),
    // small cases carry the whole blob so a client can be debugged byte by byte
    blobHex: len <= 100 ? blob.toString('hex') : undefined };
});
writeFileSync(new URL('../tests/vectors/blob.json', import.meta.url), JSON.stringify({
  note: 'plaintext[i] = (i*7+3) mod 256', groupKeyHex: groupKey.toString('hex'), saltHex: salt.toString('hex'), blobId, chunkSize: CHUNK, vectors }, null, 2) + '\n');
console.log('wrote tests/vectors/blob.json');
