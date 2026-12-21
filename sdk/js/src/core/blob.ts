// Encrypted blob format "CSB1" (images now, files later). See scripts/gen-blob-vectors.mjs for the exact definition:
//   blob  = "CSB1" || salt(16) || chunk_0 || ... || chunk_n
//   key   = HKDF-SHA256(group key, salt, "clipsync/v2/blob")
//   chunk = AES-256-GCM(key, nonce = 11-byte big-endian counter || final flag, aad = blob id as lowercase text, up to 64 KiB) -> ciphertext || tag
// Chunks keep memory flat and let a client stream; the final flag makes truncation fail authentication.

const MAGIC = [0x43, 0x53, 0x42, 0x31]; // "CSB1"
const SALT_LEN = 16;
const HEADER = MAGIC.length + SALT_LEN;
export const CHUNK = 65536;
const TAG = 16;

/** The blob id binds the ciphertext to the clip that announces it, so a server cannot swap in another image. */
function aad(blobId: string): Uint8Array<ArrayBuffer> {
  return new TextEncoder().encode(blobId.toLowerCase());
}

async function blobKey(groupKey: Uint8Array<ArrayBuffer>, salt: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
  const base = await crypto.subtle.importKey('raw', groupKey, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: new TextEncoder().encode('clipsync/v2/blob') },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

function nonce(index: number, final: boolean): Uint8Array<ArrayBuffer> {
  const n = new Uint8Array(12);
  new DataView(n.buffer).setUint32(7, index, false); // bytes 3..10 hold the 8-byte counter; its high half stays 0
  n[11] = final ? 1 : 0;
  return n;
}

export async function sealBlob(groupKey: Uint8Array<ArrayBuffer>, blobId: string, plain: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  return sealBlobWithSalt(groupKey, blobId, plain, crypto.getRandomValues(new Uint8Array(SALT_LEN)));
}

export async function sealBlobWithSalt(groupKey: Uint8Array<ArrayBuffer>, blobId: string, plain: Uint8Array<ArrayBuffer>, salt: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  const key = await blobKey(groupKey, salt);
  const count = Math.max(1, Math.ceil(plain.length / CHUNK));
  const out = new Uint8Array(HEADER + plain.length + count * TAG);
  out.set(MAGIC, 0);
  out.set(salt, MAGIC.length);
  let pos = HEADER;
  for (let i = 0; i < count; i++) {
    const ct = new Uint8Array(await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: nonce(i, i === count - 1), additionalData: aad(blobId) }, key, plain.subarray(i * CHUNK, (i + 1) * CHUNK)));
    out.set(ct, pos);
    pos += ct.length;
  }
  return out;
}

export async function openBlob(groupKey: Uint8Array<ArrayBuffer>, blobId: string, blob: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  if (blob.length < HEADER + TAG || MAGIC.some((b, i) => blob[i] !== b)) throw new Error('not an encrypted blob');
  const key = await blobKey(groupKey, blob.slice(MAGIC.length, HEADER));
  const body = blob.length - HEADER;
  const full = CHUNK + TAG;
  const count = Math.max(1, Math.ceil(body / full));
  const parts: Uint8Array<ArrayBuffer>[] = [];
  let total = 0;
  for (let i = 0; i < count; i++) {
    const start = HEADER + i * full;
    const slice = blob.subarray(start, Math.min(start + full, blob.length));
    const plain = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce(i, i === count - 1), additionalData: aad(blobId) }, key, slice));
    parts.push(plain);
    total += plain.length;
  }
  const out = new Uint8Array(total);
  let pos = 0;
  for (const p of parts) { out.set(p, pos); pos += p.length; }
  return out;
}

// ---- the clip that announces an image ----
// An image clip is an ordinary encrypted text clip whose text is this prefix followed by JSON. The server cannot tell it
// from text; clients that do not know images just show the line.
export const IMAGE_PREFIX = 'clipsync:image:v1:';

export interface ImageMeta {
  blob: string;   // blob id (UUID)
  mime: string;   // of the decrypted bytes: image/webp, image/jpeg, image/png
  w: number;
  h: number;
  size: number;   // decrypted bytes
  thumb?: string; // tiny preview, base64 of a webp/jpeg; shown before the full image arrives
  thumbMime?: string;
}

export function encodeImageMeta(m: ImageMeta): string {
  return IMAGE_PREFIX + JSON.stringify(m);
}

export function parseImageMeta(text: string): ImageMeta | null {
  if (!text.startsWith(IMAGE_PREFIX)) return null;
  try {
    const m = JSON.parse(text.slice(IMAGE_PREFIX.length));
    const ok = typeof m.blob === 'string' && /^[0-9a-f-]{36}$/i.test(m.blob) && m.size >= 0 && m.size <= 10 * 1024 * 1024 && typeof m.mime === 'string'
      && /^image\/(webp|jpeg|png|gif)$/.test(m.mime) && Number.isInteger(m.w) && Number.isInteger(m.h) && Number.isInteger(m.size);
    return ok ? m as ImageMeta : null;
  } catch {
    return null;
  }
}

// ---- files: same blob, announced by "clipsync:file:v1:{json}" ----
export const FILE_PREFIX = 'clipsync:file:v1:';
export const MAX_FILE_BYTES = 25 * 1024 * 1024;

export interface FileMeta {
  blob: string;
  name: string; // as the sender called it: untrusted, always pass through safeName() before using it as a file name
  mime: string;
  size: number;
}

export function encodeFileMeta(m: FileMeta): string {
  return FILE_PREFIX + JSON.stringify(m);
}

export function parseFileMeta(text: string): FileMeta | null {
  if (!text.startsWith(FILE_PREFIX)) return null;
  try {
    const m = JSON.parse(text.slice(FILE_PREFIX.length));
    const ok = typeof m.blob === 'string' && /^[0-9a-f-]{36}$/i.test(m.blob) && typeof m.name === 'string' && m.name.length <= 1000
      && typeof m.mime === 'string' && m.mime.length <= 200 && Number.isInteger(m.size) && m.size >= 0 && m.size <= MAX_FILE_BYTES;
    return ok ? m as FileMeta : null;
  } catch {
    return null;
  }
}

const RUNNABLE = new Set(['exe', 'bat', 'cmd', 'com', 'scr', 'msi', 'msp', 'mst', 'ps1', 'ps1xml', 'psm1', 'psd1', 'vbs', 'vbe', 'js', 'jse',
  'jar', 'app', 'command', 'sh', 'bash', 'zsh', 'csh', 'desktop', 'lnk', 'url', 'scf', 'pif', 'msc', 'wsh', 'ws', 'wsf', 'wsc', 'hta', 'cpl',
  'dll', 'sys', 'inf', 'reg', 'chm', 'dmg', 'pkg', 'mpkg', 'apk', 'ipa', 'deb', 'rpm', 'iso', 'img', 'vhd', 'vhdx', 'xll', 'xlam', 'docm',
  'xlsm', 'pptm', 'terminal', 'workflow', 'webloc', 'fileloc', 'mobileconfig', 'appimage', 'run', 'action', 'gadget', 'scpt', 'scptd',
  'applescript', 'py', 'pyw']);
const DEVICE = /^(con|prn|aux|nul|(com|lpt)[1-9\u00b9\u00b2\u00b3])$/i;
// Unicode "Cf" code points plus line/paragraph separators, spelled out so no client needs a Unicode database
const FORMAT: [number, number][] = [[0xad, 0xad], [0x600, 0x605], [0x61c, 0x61c], [0x6dd, 0x6dd], [0x70f, 0x70f], [0x8e2, 0x8e2], [0x180e, 0x180e],
  [0x200b, 0x200f], [0x2028, 0x202e], [0x2060, 0x2064], [0x2066, 0x206f], [0xfeff, 0xfeff], [0xfff9, 0xfffb], [0x110bd, 0x110bd],
  [0x1bca0, 0x1bca3], [0x1d173, 0x1d17a], [0xe0001, 0xe0001], [0xe0020, 0xe007f]];
const TRIM: [number, number][] = [[0x20, 0x20], [0x2e, 0x2e], [0xa0, 0xa0], [0x1680, 0x1680], [0x2000, 0x200a], [0x202f, 0x202f], [0x205f, 0x205f], [0x3000, 0x3000]];
const inRanges = (cp: number, ranges: [number, number][]) => ranges.some(([lo, hi]) => cp >= lo && cp <= hi);

/** A received file name made safe to save under. Defined by tests/vectors/filename.json (see scripts/gen-filename-vectors.mjs). */
export function safeName(input: string): string {
  const enc = new TextEncoder();
  let s = [...input].map((c) => {
    const cp = c.codePointAt(0)!;
    return /[\\/:*?"<>|]/.test(c) || cp < 0x20 || (cp >= 0x7f && cp <= 0x9f) || inRanges(cp, FORMAT) ? '_' : c;
  }).join('');
  if (enc.encode(s).length > 120) {
    const dot = s.lastIndexOf('.');
    const ext = dot > 0 && enc.encode(s.slice(dot)).length <= 16 ? s.slice(dot) : '';
    const base = [...(ext ? s.slice(0, dot) : s)];
    while (base.length && enc.encode(base.join('') + ext).length > 120) base.pop();
    s = base.join('') + ext;
  }
  const chars = [...s];
  while (chars.length && inRanges(chars[0].codePointAt(0)!, TRIM)) chars.shift();
  while (chars.length && inRanges(chars[chars.length - 1].codePointAt(0)!, TRIM)) chars.pop();
  s = chars.join('');
  const base0 = [...s.split('.')[0]];
  while (base0.length && inRanges(base0[base0.length - 1].codePointAt(0)!, TRIM)) base0.pop();
  if (DEVICE.test(base0.join(''))) s = '_' + s;
  if (s === '') s = 'file';
  const dot = s.lastIndexOf('.');
  if (dot > 0 && RUNNABLE.has(s.slice(dot + 1).toLowerCase())) s += '.download';
  return s;
}
