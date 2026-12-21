// AES-256-GCM, fresh random 12-byte nonce per message.
// Wire format: standard base64( nonce(12) || ciphertext || tag(16) ). The server never sees the key.

const NONCE_LEN = 12;
const TAG_LEN = 16;

export function b64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function bytesToB64(bytes: Uint8Array): string {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

export function b64urlToBytes(b64url: string): Uint8Array<ArrayBuffer> {
  const b64 = b64url.replace(/-/g, '+').replace(/_/g, '/');
  return b64ToBytes(b64 + '='.repeat((4 - (b64.length % 4)) % 4));
}

/** Parses a base64url 32-byte key; throws a readable error if it is not one. */
export async function importKey(keyB64url: string): Promise<CryptoKey> {
  let raw: Uint8Array<ArrayBuffer>;
  try {
    raw = b64urlToBytes(keyB64url.trim());
  } catch {
    throw new Error('Key is not valid base64url');
  }
  if (raw.length !== 32) throw new Error(`Key must be 32 bytes, got ${raw.length}`);
  return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

/** AES-256-GCM over raw bytes (also used to wrap keys). Output: base64( nonce || ciphertext || tag ). */
export async function encryptBytes(key: CryptoKey, plain: Uint8Array<ArrayBuffer>): Promise<string> {
  const nonce = crypto.getRandomValues(new Uint8Array(NONCE_LEN));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, key, plain));
  const out = new Uint8Array(NONCE_LEN + ct.length);
  out.set(nonce, 0);
  out.set(ct, NONCE_LEN);
  return bytesToB64(out);
}

export async function decryptBytes(key: CryptoKey, payload: string): Promise<Uint8Array<ArrayBuffer>> {
  const raw = b64ToBytes(payload);
  if (raw.length < NONCE_LEN + TAG_LEN) throw new Error('payload too short');
  return new Uint8Array(await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: raw.slice(0, NONCE_LEN) },
    key,
    raw.slice(NONCE_LEN),
  ));
}

export async function encrypt(key: CryptoKey, text: string): Promise<string> {
  return encryptBytes(key, new TextEncoder().encode(text));
}

export async function decrypt(key: CryptoKey, payload: string): Promise<string> {
  return new TextDecoder('utf-8', { fatal: true }).decode(await decryptBytes(key, payload));
}

/** An AES-256-GCM key from 32 raw bytes. Not extractable: the bytes stay wherever the caller keeps them. */
export async function importRaw(raw: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
  if (raw.length !== 32) throw new Error(`Key must be 32 bytes, got ${raw.length}`);
  return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

export function bytesToB64Url(bytes: Uint8Array): string {
  return bytesToB64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** New random 32-byte key as base64url (same encoding the Mac agent and Android use). */
export function generateKeyB64Url(): string {
  return bytesToB64Url(crypto.getRandomValues(new Uint8Array(32)));
}
