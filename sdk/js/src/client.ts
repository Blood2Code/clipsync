// The ClipSync client: the only thing an integrating app needs to import.
// Everything that touches a key happens here, on the caller's machine. The server only ever sees ciphertext.
import { b64urlToBytes, bytesToB64Url, decrypt, encrypt, importRaw } from './core/crypto.js';
import { deriveKeys, newAccount, unwrapKey } from './core/account.js';
import {
  MAX_FILE_BYTES, encodeFileMeta, openBlob, parseFileMeta, parseImageMeta, safeName, sealBlob,
  type FileMeta, type ImageMeta,
} from './core/blob.js';
import { pairUri } from './core/pairing.js';

/** An error from the server or from a check made before calling it. `status` is the HTTP status (0 if the network failed). */
export class ClipSyncError extends Error {
  constructor(message: string, readonly status = 0, readonly code = '') {
    super(message);
    this.name = 'ClipSyncError';
  }
  /** True when the token is no longer valid (device removed, signed out): sign in again. */
  get unauthorized(): boolean { return this.status === 401; }
}

/** What to store to stay signed in. It holds secrets (the token and the keys): keep it in a keychain or an encrypted store. */
export interface Session {
  server: string;
  token: string;
  deviceId: string;
  groupId: string;
  /** base64url, 32 bytes */
  accountKey: string;
  /** base64url, 32 bytes: the key of the group this device is in */
  groupKey: string;
}

export type ClipContent =
  | { kind: 'text'; text: string }
  | { kind: 'image'; meta: ImageMeta }
  | { kind: 'file'; meta: FileMeta };

export interface Clip {
  id: string;
  createdAt: Date;
  /** The device that sent it, or null if that device was removed. */
  deviceId: string | null;
  content: ClipContent;
}

export interface Options {
  /** Defaults to globalThis.fetch. */
  fetch?: typeof fetch;
  /** Defaults to globalThis.WebSocket (browsers, Node 22+, Deno, Bun). Pass the `ws` package on Node 20. */
  WebSocket?: typeof WebSocket;
}

export interface SignInOptions extends Options {
  server: string;
  username: string;
  password: string;
  /** Shown in the device list on the web page. */
  deviceName: string;
}

export interface RegisterOptions extends SignInOptions {
  /** Name of the first group (default "Default"). */
  groupName?: string;
}

export type ConnectionState = 'connecting' | 'live' | 'reconnecting' | 'closed';

export interface Subscription {
  /** Stops receiving and closes the socket. */
  close(): void;
}

export interface SubscribeHandlers {
  onClip: (clip: Clip) => void;
  onDeleted?: (clipId: string) => void;
  onState?: (state: ConnectionState) => void;
  /** A payload that could not be decrypted or understood (wrong key, tampered data). It is skipped. */
  onError?: (error: Error) => void;
}

const MAX_TEXT_BYTES = 512 * 1024;
const PLATFORM = 'other'; // the server knows mac|android|web|windows|linux|other

/** https everywhere; plain http only for a server on this machine (testing). Returns the URL without a trailing slash. */
export function normalizeServer(input: string): string {
  const s = input.trim().replace(/\/+$/, '');
  let u: URL;
  try { u = new URL(s); } catch { throw new ClipSyncError('The server address is not a valid URL'); }
  if (u.protocol === 'https:') return s;
  if (u.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname)) return s;
  throw new ClipSyncError('Use an https:// server address (http:// is only allowed for localhost)');
}

/** Password hashing needs Argon2id, which WebCrypto does not have: it comes from the optional peer package hash-wasm. */
async function ensureArgon2(): Promise<void> {
  const g = globalThis as unknown as { hashwasm?: unknown };
  if (g.hashwasm) return;
  try {
    g.hashwasm = await import('hash-wasm');
  } catch {
    throw new ClipSyncError('Password sign-in needs the "hash-wasm" package: npm install hash-wasm (or set globalThis.hashwasm yourself)');
  }
}

interface Group { groupId: string; groupKey: Uint8Array<ArrayBuffer> }

export class ClipSync {
  private readonly fetchFn: typeof fetch;
  private readonly WebSocketCtor: typeof WebSocket | undefined;
  private groupKeyBytes: Uint8Array<ArrayBuffer>;
  private groupKeyCrypto: CryptoKey | null = null;
  private groupId: string;
  private readonly accountKeyBytes: Uint8Array<ArrayBuffer>;
  readonly server: string;
  readonly deviceId: string;
  private token: string;

  private constructor(s: Session, o: Options) {
    this.server = normalizeServer(s.server);
    this.token = s.token;
    this.deviceId = s.deviceId;
    this.groupId = s.groupId;
    this.accountKeyBytes = b64urlToBytes(s.accountKey);
    this.groupKeyBytes = b64urlToBytes(s.groupKey);
    if (this.accountKeyBytes.length !== 32 || this.groupKeyBytes.length !== 32) throw new ClipSyncError('The session keys are invalid');
    this.fetchFn = o.fetch ?? globalThis.fetch.bind(globalThis);
    this.WebSocketCtor = o.WebSocket ?? (globalThis as { WebSocket?: typeof WebSocket }).WebSocket;
  }

  // ---- creating a client ----

  /** Signs in with username and password (the password makes the keys on this machine and is never sent). Takes a second or two. */
  static async signIn(o: SignInOptions): Promise<ClipSync> {
    await ensureArgon2();
    const server = normalizeServer(o.server);
    const f = o.fetch ?? globalThis.fetch.bind(globalThis);
    const pre = await call(f, server, 'GET', `/api/auth/prelogin?username=${encodeURIComponent(o.username)}`);
    const { authKey, kek } = await deriveKeys(o.password, pre.salt, { memoryKiB: pre.memoryKiB, iterations: pre.iterations, parallelism: pre.parallelism });
    const login = await call(f, server, 'POST', '/api/auth/login', undefined, { username: o.username, authKey, deviceName: o.deviceName, kind: PLATFORM });
    return ClipSync.fromToken(server, login.token, login.deviceId, kek, o);
  }

  /** Creates a new account and signs in as its first device. The password should be long (12+ characters): it is the encryption key. */
  static async register(o: RegisterOptions): Promise<ClipSync> {
    await ensureArgon2();
    const server = normalizeServer(o.server);
    const f = o.fetch ?? globalThis.fetch.bind(globalThis);
    const acc = await newAccount(o.password, o.groupName ?? 'Default');
    const res = await call(f, server, 'POST', '/api/auth/register', undefined, { username: o.username, ...acc.body, deviceName: o.deviceName, kind: PLATFORM });
    return new ClipSync({
      server, token: res.token, deviceId: res.deviceId, groupId: res.groupId,
      accountKey: bytesToB64Url(acc.accountKey), groupKey: bytesToB64Url(acc.groupKey),
    }, o);
  }

  /**
   * Joins an existing account with a pairing link made by another device ({@link createPairingUri}, or the QR on the
   * profile page: `clipsync://pair?s=…&c=…&k=…`). No password is typed. The link is single-use and expires in 5 minutes.
   */
  static async pair(uri: string, deviceName: string, o: Options = {}): Promise<ClipSync> {
    const u = new URL(uri.trim());
    if (u.protocol !== 'clipsync:' || u.hostname !== 'pair') throw new ClipSyncError('This is not a ClipSync pairing link');
    const server = normalizeServer(u.searchParams.get('s') ?? '');
    const code = u.searchParams.get('c');
    const key = u.searchParams.get('k');
    if (!code || !key) throw new ClipSyncError('The pairing link is incomplete');
    const accountKey = b64urlToBytes(key);
    if (accountKey.length !== 32) throw new ClipSyncError('The pairing link has an invalid key');
    const f = o.fetch ?? globalThis.fetch.bind(globalThis);
    const claim = await call(f, server, 'POST', '/api/pair/claim', undefined, { code, deviceName, kind: PLATFORM });
    return ClipSync.fromToken(server, claim.token, claim.deviceId, null, o, accountKey);
  }

  /** Continues a stored session. Call {@link refreshGroup} afterwards if the device may have been moved to another group. */
  static fromSession(session: Session, o: Options = {}): ClipSync { return new ClipSync(session, o); }

  private static async fromToken(server: string, token: string, deviceId: string, kek: CryptoKey | null, o: Options, accountKeyIn?: Uint8Array<ArrayBuffer>): Promise<ClipSync> {
    const f = o.fetch ?? globalThis.fetch.bind(globalThis);
    const me = await call(f, server, 'GET', '/api/me', token);
    let accountKey = accountKeyIn;
    try {
      if (!accountKey) accountKey = await unwrapKey(kek!, me.wrappedAccountKey);
      const groupKey = await unwrapKey(await importRaw(accountKey), me.group.wrappedKey);
      return new ClipSync({
        server, token, deviceId, groupId: me.group.id,
        accountKey: bytesToB64Url(accountKey), groupKey: bytesToB64Url(groupKey),
      }, o);
    } catch (e) {
      if (e instanceof ClipSyncError) throw e;
      throw new ClipSyncError('Could not unlock the keys: wrong password or a pairing link from another account');
    }
  }

  /** Everything needed to come back later. Contains secrets. */
  toSession(): Session {
    return {
      server: this.server, token: this.token, deviceId: this.deviceId, groupId: this.groupId,
      accountKey: bytesToB64Url(this.accountKeyBytes), groupKey: bytesToB64Url(this.groupKeyBytes),
    };
  }

  // ---- sending ----

  /** Encrypts and sends text (up to 512 KiB). */
  async sendText(text: string): Promise<string> {
    if (!text) throw new ClipSyncError('There is nothing to send');
    if (new TextEncoder().encode(text).length > MAX_TEXT_BYTES) throw new ClipSyncError('The text is too large (limit 512 KiB)');
    return this.postClip(text);
  }

  /** Encrypts and sends a file or image (up to 25 MB). Returns the id of the clip that announces it. */
  async sendFile(data: Uint8Array, info: { name: string; mime?: string }): Promise<string> {
    if (data.length > MAX_FILE_BYTES) throw new ClipSyncError('Files up to 25 MB can be sent');
    const blobId = crypto.randomUUID();
    const sealed = await sealBlob(this.groupKeyBytes, blobId, new Uint8Array(data));
    const put = await this.fetchFn(`${this.server}/api/blobs/${blobId}`, {
      method: 'PUT', headers: { Authorization: `Bearer ${this.token}`, 'Content-Type': 'application/octet-stream' }, body: sealed,
    }).catch((e: unknown) => { throw new ClipSyncError(`Cannot reach the server: ${(e as Error).message}`); });
    if (!put.ok) throw await failure(put);
    const meta: FileMeta = { blob: blobId, name: info.name, mime: info.mime ?? 'application/octet-stream', size: data.length };
    return this.postClip(encodeFileMeta(meta));
  }

  private async postClip(text: string): Promise<string> {
    const id = crypto.randomUUID();
    await call(this.fetchFn, this.server, 'POST', '/api/clips', this.token, {
      id, payload: await encrypt(await this.groupKey(), text), createdAt: new Date().toISOString(), groupId: this.groupId,
    });
    return id;
  }

  // ---- reading ----

  /** The newest clips of this device's group, newest first. Clips that cannot be decrypted are left out. */
  async recent(limit = 50): Promise<Clip[]> {
    const list = await call(this.fetchFn, this.server, 'GET', `/api/clips?limit=${Math.max(1, Math.min(limit, 200))}`, this.token) as ServerClip[];
    const out: Clip[] = [];
    for (const c of list) {
      try { out.push(await this.open(c)); } catch { /* another key or damaged: skip */ }
    }
    return out;
  }

  /** Downloads and decrypts the bytes of an image or file clip. */
  async download(clip: Clip): Promise<Uint8Array> {
    if (clip.content.kind === 'text') throw new ClipSyncError('Text clips have no file to download');
    const blobId = clip.content.meta.blob;
    const res = await this.fetchFn(`${this.server}/api/blobs/${blobId}`, { headers: { Authorization: `Bearer ${this.token}` } })
      .catch((e: unknown) => { throw new ClipSyncError(`Cannot reach the server: ${(e as Error).message}`); });
    if (res.status === 404) throw new ClipSyncError('The file expired and was removed from the server', 404);
    if (!res.ok) throw await failure(res);
    // never trust the server with memory: stop reading past the largest blob a clip can announce
    const limit = MAX_FILE_BYTES + 1024 + 64 * 1024;
    if (Number(res.headers.get('content-length') ?? 0) > limit) throw new ClipSyncError('The file is larger than expected');
    const chunks: Uint8Array[] = [];
    let total = 0;
    const reader = res.body?.getReader();
    if (!reader) throw new ClipSyncError('The server sent no data');
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > limit) { await reader.cancel(); throw new ClipSyncError('The file is larger than expected'); }
      chunks.push(value);
    }
    const all = new Uint8Array(total);
    let pos = 0;
    for (const c of chunks) { all.set(c, pos); pos += c.length; }
    return openBlob(this.groupKeyBytes, blobId, all);
  }

  /** The file name of a file clip made safe to save under (never use the sender's name as it is). */
  static safeFileName(clip: Clip): string {
    return clip.content.kind === 'file' ? safeName(clip.content.meta.name) : '';
  }

  /** Live clips from the other devices of the group. Reconnects by itself; call `.close()` on the result to stop. */
  subscribe(h: SubscribeHandlers): Subscription {
    const WS = this.WebSocketCtor;
    if (!WS) throw new ClipSyncError('No WebSocket available: pass one in the options (the "ws" package on Node 20)');
    let closed = false;
    let socket: WebSocket | null = null;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let ping: ReturnType<typeof setInterval> | undefined;
    let retry = 0;

    const connect = () => {
      h.onState?.(retry === 0 ? 'connecting' : 'reconnecting');
      const ws = new WS(`${this.server.replace(/^http/, 'ws')}/ws`);
      socket = ws;
      ws.onopen = () => ws.send(JSON.stringify({ type: 'auth', token: this.token }));
      ws.onmessage = async (ev: MessageEvent) => {
        let msg: { type: string; clip?: ServerClip; id?: string };
        try { msg = JSON.parse(String(ev.data)); } catch { return; }
        if (msg.type === 'ready') {
          retry = 0;
          h.onState?.('live');
          clearInterval(ping);
          ping = setInterval(() => ws.readyState === 1 && ws.send('{"type":"ping"}'), 25_000);
        } else if (msg.type === 'clip' && msg.clip) {
          try { h.onClip(await this.open(msg.clip)); } catch (e) { h.onError?.(e as Error); }
        } else if (msg.type === 'deleted' && msg.id) {
          h.onDeleted?.(msg.id);
        } else if (msg.type === 'group_changed') {
          try { await this.refreshGroup(); } catch (e) { h.onError?.(e as Error); }
        }
      };
      ws.onclose = () => {
        clearInterval(ping);
        if (closed || socket !== ws) return;
        h.onState?.('reconnecting');
        timer = setTimeout(connect, Math.min(30_000, 1000 * 2 ** retry++));
      };
    };
    connect();
    return {
      close: () => {
        closed = true;
        clearTimeout(timer);
        clearInterval(ping);
        socket?.close();
        h.onState?.('closed');
      },
    };
  }

  // ---- account ----

  /** A single-use link (valid 5 minutes) that signs another device into this account. Treat it as a secret: it carries the account key. */
  async createPairingUri(): Promise<{ uri: string; expiresAt: Date }> {
    const r = await call(this.fetchFn, this.server, 'POST', '/api/pair/start', this.token);
    return { uri: pairUri(this.server, r.code, bytesToB64Url(this.accountKeyBytes)), expiresAt: new Date(r.expiresAt) };
  }

  /** Fetches the key of the group this device is in now (it can be moved to another group from the web page). */
  async refreshGroup(): Promise<Group> {
    const me = await call(this.fetchFn, this.server, 'GET', '/api/me', this.token);
    this.groupKeyBytes = await unwrapKey(await importRaw(this.accountKeyBytes), me.group.wrappedKey);
    this.groupKeyCrypto = null;
    this.groupId = me.group.id;
    return { groupId: this.groupId, groupKey: this.groupKeyBytes };
  }

  /** Removes this device from the account. The session is no longer valid. */
  async signOut(): Promise<void> {
    await call(this.fetchFn, this.server, 'DELETE', `/api/devices/${this.deviceId}`, this.token);
  }

  // ---- internals ----

  private async groupKey(): Promise<CryptoKey> {
    return this.groupKeyCrypto ??= await importRaw(this.groupKeyBytes);
  }

  private async open(c: ServerClip): Promise<Clip> {
    const text = await decrypt(await this.groupKey(), c.payload);
    const file = parseFileMeta(text);
    const image = file ? null : parseImageMeta(text);
    const content: ClipContent = file ? { kind: 'file', meta: file } : image ? { kind: 'image', meta: image } : { kind: 'text', text };
    return { id: c.id, createdAt: new Date(c.createdAt), deviceId: c.deviceId ?? null, content };
  }
}

interface ServerClip { id: string; payload: string; createdAt: string; deviceId?: string | null }

async function failure(res: Response): Promise<ClipSyncError> {
  let body: { error?: string; message?: string } = {};
  try { body = await res.json(); } catch { /* not JSON */ }
  return new ClipSyncError(body.message ?? `The server answered HTTP ${res.status}`, res.status, body.error ?? '');
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
async function call(f: typeof fetch, server: string, method: string, path: string, token?: string, body?: unknown): Promise<any> {
  let res: Response;
  try {
    res = await f(server + path, {
      method,
      headers: { Accept: 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}), ...(body ? { 'Content-Type': 'application/json' } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
  } catch (e) {
    throw new ClipSyncError(`Cannot reach the server: ${(e as Error).message}`);
  }
  if (!res.ok) throw await failure(res);
  const text = await res.text();
  return text ? JSON.parse(text) : null;
}
