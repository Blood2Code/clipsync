// Account keys (v2). The password never leaves the browser:
//   password --NFKC--> Argon2id --> masterKey --HKDF--> authKey (proves identity to the server)
//                                            \--HKDF--> kek     (unwraps the account key; stays here)
//   accountKey (random) is stored on the server wrapped with kek; each group key is wrapped with accountKey.
// tests/vectors/account.json pins every step; the Mac agent and Android reproduce the same bytes.
import { b64urlToBytes, bytesToB64Url, decryptBytes, encryptBytes, importRaw } from './crypto.js';

interface Argon2 {
  argon2id(o: {
    password: string | Uint8Array; salt: Uint8Array; parallelism: number; iterations: number;
    memorySize: number; hashLength: number; outputType: 'binary';
  }): Promise<Uint8Array>;
}
// loaded from /vendor/argon2.umd.min.js (browser) or hash-wasm (tests)
const argon2 = (): Argon2 => (globalThis as unknown as { hashwasm: Argon2 }).hashwasm;

export interface Kdf { memoryKiB: number; iterations: number; parallelism: number }

export const DEFAULT_KDF: Kdf = { memoryKiB: 65536, iterations: 3, parallelism: 1 };
export const MIN_PASSWORD_LENGTH = 12;

export interface DerivedKeys { masterKey: Uint8Array<ArrayBuffer>; authKey: string; kek: CryptoKey }

async function hkdf(master: Uint8Array<ArrayBuffer>, info: string): Promise<Uint8Array<ArrayBuffer>> {
  const base = await crypto.subtle.importKey('raw', master, 'HKDF', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: new TextEncoder().encode(info) }, base, 256);
  return new Uint8Array(bits);
}

/** A server asking for cheaper hashing than ours would make the password easier to guess; absurd values would hang the tab. */
export function checkKdf(kdf: Kdf): void {
  const ints = [kdf.memoryKiB, kdf.iterations, kdf.parallelism].every(Number.isInteger);
  if (!ints || kdf.memoryKiB < DEFAULT_KDF.memoryKiB || kdf.iterations < DEFAULT_KDF.iterations) {
    throw new Error('The server asked for weaker password hashing than this page allows');
  }
  if (kdf.memoryKiB > 1_048_576 || kdf.iterations > 20 || kdf.parallelism < 1 || kdf.parallelism > 8) {
    throw new Error('The server asked for unreasonable password hashing settings');
  }
}

export async function deriveKeys(password: string, saltB64Url: string, kdf: Kdf = DEFAULT_KDF): Promise<DerivedKeys> {
  checkKdf(kdf);
  if (b64urlToBytes(saltB64Url).length !== 16) throw new Error('The server sent an invalid salt');
  const master = new Uint8Array(await argon2().argon2id({
    password: new TextEncoder().encode(password.normalize('NFKC')),
    salt: b64urlToBytes(saltB64Url),
    parallelism: kdf.parallelism, iterations: kdf.iterations, memorySize: kdf.memoryKiB, hashLength: 32, outputType: 'binary',
  }));
  return {
    masterKey: master,
    authKey: bytesToB64Url(await hkdf(master, 'clipsync/v2/auth')),
    kek: await importRaw(await hkdf(master, 'clipsync/v2/kek')),
  };
}

export const randomKey = (): Uint8Array<ArrayBuffer> => crypto.getRandomValues(new Uint8Array(32));
export const randomSalt = (): string => bytesToB64Url(crypto.getRandomValues(new Uint8Array(16)));

/** wrappedKey = base64(nonce || AES-GCM(wrapper, key) || tag) */
export async function wrapKey(wrapper: CryptoKey, key: Uint8Array<ArrayBuffer>): Promise<string> {
  return encryptBytes(wrapper, key);
}

export async function unwrapKey(wrapper: CryptoKey, wrapped: string): Promise<Uint8Array<ArrayBuffer>> {
  return decryptBytes(wrapper, wrapped);
}

/** Everything a brand-new account sends to /api/auth/register (besides the username and device). */
export async function newAccount(password: string, groupName = 'Default') {
  const salt = randomSalt();
  const { authKey, kek } = await deriveKeys(password, salt);
  const accountKey = randomKey();
  const groupKey = randomKey();
  const accountKeyCrypto = await importRaw(accountKey);
  return {
    accountKey,
    groupKey,
    body: {
      salt, authKey, groupName,
      wrappedAccountKey: await wrapKey(kek, accountKey),
      wrappedGroupKey: await wrapKey(accountKeyCrypto, groupKey),
    },
  };
}
