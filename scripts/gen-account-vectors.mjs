// Regenerates tests/vectors/account.json: the password -> keys derivation every client must reproduce exactly.
// TEST DATA ONLY: fixed salt, keys and nonces.
//
//   password --NFKC--> UTF-8 --Argon2id(m=64 MiB, t=3, p=1, salt)--> masterKey (32 bytes)
//   authKey = HKDF-SHA256(masterKey, salt=none, info="clipsync/v2/auth", 32)   sent to the server (as base64url)
//   kek     = HKDF-SHA256(masterKey, salt=none, info="clipsync/v2/kek",  32)   never leaves the client
//   wrappedAccountKey = base64( nonce || AES-256-GCM(kek, accountKey) || tag )
//   wrappedGroupKey   = base64( nonce || AES-256-GCM(accountKey, groupKey) || tag )
import { argon2Sync, createCipheriv, hkdfSync } from 'node:crypto';
import { writeFileSync } from 'node:fs';

const params = { memoryKiB: 65536, iterations: 3, parallelism: 1 };
const salt = Buffer.from(Array.from({ length: 16 }, (_, i) => i)); // 00 01 02 ... 0f
const accountKey = Buffer.from(Array.from({ length: 32 }, (_, i) => 0x20 + i));
const groupKey = Buffer.from(Array.from({ length: 32 }, (_, i) => 0x40 + i));

const hkdf = (ikm, info) => Buffer.from(hkdfSync('sha256', ikm, Buffer.alloc(0), info, 32));

function wrap(key, plain, nonceByte) {
  const nonce = Buffer.alloc(12, nonceByte);
  const c = createCipheriv('aes-256-gcm', key, nonce);
  const ct = Buffer.concat([c.update(plain), c.final()]);
  return Buffer.concat([nonce, ct, c.getAuthTag()]).toString('base64');
}

const passwords = [
  { name: 'ascii', password: 'correct horse battery staple' },
  // NFKC turns the circled one into "1" and the ligature into "fi": clients must normalise before hashing
  { name: 'unicode-nfkc', password: 'pässwörd ① ﬁ — O‘zbekiston 🚀' },
];

const vectors = passwords.map(({ name, password }, i) => {
  const normalized = password.normalize('NFKC');
  const mk = Buffer.from(argon2Sync('argon2id', {
    message: Buffer.from(normalized, 'utf8'), nonce: salt, parallelism: params.parallelism,
    tagLength: 32, memory: params.memoryKiB, passes: params.iterations,
  }));
  const kek = hkdf(mk, 'clipsync/v2/kek');
  return {
    name,
    password,
    normalizedPassword: normalized,
    masterKeyHex: mk.toString('hex'),
    authKey: hkdf(mk, 'clipsync/v2/auth').toString('base64url'),
    kekHex: kek.toString('hex'),
    wrappedAccountKey: wrap(kek, accountKey, 0xe4 + i),
  };
});

const out = {
  description: 'Account key derivation (v2). See scripts/gen-account-vectors.mjs for the exact steps.',
  kdf: { algorithm: 'argon2id', ...params, outputBytes: 32 },
  saltHex: salt.toString('hex'),
  saltBase64Url: salt.toString('base64url'),
  hkdfInfo: { auth: 'clipsync/v2/auth', kek: 'clipsync/v2/kek' },
  accountKeyHex: accountKey.toString('hex'),
  groupKeyHex: groupKey.toString('hex'),
  wrappedGroupKey: wrap(accountKey, groupKey, 0xf5),
  vectors,
};

writeFileSync(new URL('../tests/vectors/account.json', import.meta.url), JSON.stringify(out, null, 2) + '\n');
console.log('wrote tests/vectors/account.json');
