import { decrypt, encrypt, bytesToB64Url, b64urlToBytes, importRaw } from './crypto.js';
import { MIN_PASSWORD_LENGTH, deriveKeys, newAccount, randomKey, unwrapKey, wrapKey, type Kdf } from './account.js';
import { pairUri } from './pairing.js';
import { renderDownloads } from './downloads.js';
import { renderDevelopers } from './developers.js';
import { MAX_FILE_BYTES, encodeFileMeta, encodeImageMeta, openBlob, parseFileMeta, parseImageMeta, safeName, sealBlob, type FileMeta, type ImageMeta } from './blob.js';
import { prepareImage, toPng } from './image.js';
// @ts-expect-error vendored ES module without type declarations
import { qrcode as makeQr } from '../vendor/qrcode.mjs';

interface ClipDto { id: string; payload: string; createdAt: string; deviceId: string | null }
interface DeviceDto { id: string; name: string; kind: string; groupId: string; lastSeenAt: string | null }
interface GroupDto { id: string; name: string; deviceIds: string[] }
interface Me {
  username: string; deviceId: string; kind: string; salt: string; wrappedAccountKey: string;
  group: { id: string; name: string; wrappedKey: string };
}

const LS_TOKEN = 'clipsync.token';
const LS_ACCOUNT_KEY = 'clipsync.accountKey'; // base64url, the key that wraps every group key
const MAX_ROWS = 50;

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const input = (id: string) => $<HTMLInputElement>(id);

let token: string | null = localStorage.getItem(LS_TOKEN);
let accountKeyBytes: Uint8Array<ArrayBuffer> | null = null;
let groupKey: CryptoKey | null = null;
let groupKeyBytes: Uint8Array<ArrayBuffer> | null = null;
let me: Me | null = null;
let socket: WebSocket | null = null;
let retry = 0;
let pingTimer: number | undefined;
let signingUp = false;

// ---- API ----
async function api(method: string, path: string, body?: unknown): Promise<Response> {
  const headers: Record<string, string> = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  if (res.status === 401 && token) logout();
  return res;
}

async function errorText(res: Response): Promise<string> {
  try { return (await res.json()).message ?? `HTTP ${res.status}`; } catch { return `HTTP ${res.status}`; }
}

// ---- UI helpers ----
function showError(msg: string): void {
  const el = $('error');
  el.textContent = msg;
  el.hidden = !msg;
}

function busy(msg: string): void {
  const el = $('busy');
  el.textContent = msg;
  el.hidden = !msg;
}

function setStatus(text: string, ok: boolean): void {
  const el = $('status');
  el.textContent = text;
  el.className = ok ? 'ok' : 'bad';
}

/** Two signed-in pages share one document: "/" (the clips) and "/profile" (account, devices, groups). */
function onProfile(): boolean { return location.pathname === '/profile'; }
function onDownload(): boolean { return location.pathname === '/download'; }
function onDevelopers(): boolean { return location.pathname === '/developers'; }

function render(): void {
  const loggedIn = !!token;
  const dev = onDevelopers();
  const dl = onDownload() || dev; // these pages are open to everyone, signed in or not
  $('login').hidden = loggedIn || dl;
  $('guide').hidden = loggedIn || dl; // the guide belongs to the landing page
  $('download').hidden = !onDownload();
  $('developers').hidden = !dev;
  $('main').hidden = !loggedIn || dl || onProfile();
  $('profile').hidden = !loggedIn || dl || !onProfile();
  $('navGuide').hidden = loggedIn;
  $('navClips').hidden = !loggedIn;
  $('navProfile').hidden = !loggedIn;
  $('navClips').classList.toggle('current', loggedIn && !dl && !onProfile());
  $('navProfile').classList.toggle('current', loggedIn && !dl && onProfile());
  $('navDownload').classList.toggle('current', onDownload());
  $('navDevelopers').classList.toggle('current', dev);
  if (!loggedIn || dl || !onProfile()) hideQr();
}

/** In-page navigation for the two links, so the socket and the unlocked keys stay put. */
function go(path: string): void {
  if (location.pathname !== path) history.pushState(null, '', path);
  render();
}

function el<K extends keyof HTMLElementTagNameMap>(tag: K, props: Partial<HTMLElementTagNameMap[K]> = {}, ...kids: (Node | string)[]): HTMLElementTagNameMap[K] {
  const e = Object.assign(document.createElement(tag), props);
  e.append(...kids);
  return e;
}

// ---- keys ----
/** Reads /api/me and unwraps this device's group key. Returns false if the account key is missing. */
async function loadIdentity(): Promise<boolean> {
  const res = await api('GET', '/api/me');
  if (!res.ok) { showError(await errorText(res)); return false; }
  me = await res.json() as Me;
  $('who').textContent = me.username;
  $('myGroup').textContent = me.group.name;
  const stored = localStorage.getItem(LS_ACCOUNT_KEY);
  if (!stored) { groupKey = null; showError('This browser has no key. Sign out and sign in with your password.'); return false; }
  accountKeyBytes = b64urlToBytes(stored);
  try {
    groupKeyBytes = await unwrapKey(await importRaw(accountKeyBytes), me.group.wrappedKey);
    groupKey = await importRaw(groupKeyBytes);
    return true;
  } catch {
    groupKey = null;
  groupKeyBytes = null;
    groupKeyBytes = null;
    showError('Cannot unlock this group. Sign out and sign in again.');
    return false;
  }
}

// ---- clips ----
async function addClip(clip: ClipDto, prepend: boolean): Promise<void> {
  const list = $('list');
  if (document.getElementById('c-' + clip.id)) return;
  const li = el('li');
  li.id = 'c-' + clip.id;

  const text = el('pre');
  let plain: string | null = null;
  if (!groupKey) {
    text.textContent = '🔒 key missing';
  } else {
    try { plain = await decrypt(groupKey, clip.payload); text.textContent = plain; }
    catch { text.textContent = '⚠ cannot decrypt'; li.classList.add('broken'); }
  }
  const image = plain === null ? null : parseImageMeta(plain);
  const file = plain === null || image ? null : parseFileMeta(plain);

  const meta = el('time', { textContent: new Date(clip.createdAt).toLocaleString() });
  const copy = el('button', { textContent: image ? 'Copy image' : 'Copy', disabled: li.classList.contains('broken') || !groupKey });
  if (file) copy.hidden = true; // a file cannot be copied to the clipboard from a web page: Save it instead
  const flash = (label: string) => { copy.textContent = label; setTimeout(() => (copy.textContent = image ? 'Copy image' : 'Copy'), 1200); };
  const view = el('div');
  const extra: HTMLElement[] = [];
  if (image) {
    text.hidden = true;
    const img = el('img', { className: 'clip-img', alt: 'image', loading: 'lazy' });
    if (image.thumb) img.src = `data:${image.thumbMime ?? 'image/jpeg'};base64,${image.thumb}`;
    view.append(img);
    let full: Blob | null = null;
    const fetchFull = async (): Promise<Blob> => {
      if (full) return full;
      const res = await api('GET', `/api/blobs/${image.blob}`);
      if (!res.ok) throw new Error(res.status === 404 ? 'The image expired and was removed from the server' : await errorText(res));
      const bytes = await openBlob(groupKeyBytes!, image.blob, new Uint8Array(await res.arrayBuffer()));
      full = new Blob([bytes], { type: image.mime });
      return full;
    };
    const guard = async (btn: HTMLButtonElement, label: string, work: () => Promise<void>) => {
      btn.disabled = true; btn.textContent = '…';
      try { await work(); } catch (e) { showError(e instanceof Error ? e.message : String(e)); }
      btn.disabled = false; btn.textContent = label;
    };
    const open = el('button', { textContent: 'Open', className: 'secondary' });
    open.addEventListener('click', () => guard(open, 'Open', async () => { img.src = URL.createObjectURL(await fetchFull()); }));
    const save = el('button', { textContent: 'Save', className: 'secondary' });
    save.addEventListener('click', () => guard(save, 'Save', async () => {
      const a = el('a', { href: URL.createObjectURL(await fetchFull()), download: `clipsync-${clip.id.slice(0, 8)}.${image.mime.split('/')[1]}` });
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 10_000);
    }));
    copy.addEventListener('click', () => guard(copy, 'Copy image', async () => {
      const png = await toPng(await fetchFull());
      await navigator.clipboard.write([new ClipboardItem({ 'image/png': png })]);
      flash('Copied ✓');
    }));
    extra.push(open, save);
  } else if (file) {
    text.textContent = `📎 ${safeName(file.name)} (${formatSize(file.size)})`;
    const save = el('button', { textContent: 'Save' });
    save.addEventListener('click', async () => {
      save.disabled = true; save.textContent = '…';
      try {
        const res = await api('GET', `/api/blobs/${file.blob}`);
        if (!res.ok) throw new Error(res.status === 404 ? 'The file expired and was removed from the server' : await errorText(res));
        const bytes = await openBlob(groupKeyBytes!, file.blob, new Uint8Array(await res.arrayBuffer()));
        // always saved as a download under a safe name; never opened by this page
        const a = el('a', { href: URL.createObjectURL(new Blob([bytes], { type: 'application/octet-stream' })), download: safeName(file.name) });
        a.click();
        setTimeout(() => URL.revokeObjectURL(a.href), 10_000);
      } catch (e) { showError(e instanceof Error ? e.message : String(e)); }
      save.disabled = false; save.textContent = 'Save';
    });
    extra.push(save);
  } else {
    copy.addEventListener('click', async () => {
      await navigator.clipboard.writeText(text.textContent ?? '');
      flash('Copied ✓');
    });
  }
  const del = el('button', { textContent: 'Delete', className: 'secondary' });
  del.addEventListener('click', async () => {
    if ((await api('DELETE', `/api/clips/${clip.id}`)).ok) {
      li.remove();
      const blobId = image?.blob ?? file?.blob;
      if (blobId) void api('DELETE', `/api/blobs/${blobId}`);
    }
  });

  li.append(text, view, el('div', { className: 'row' }, meta, copy, ...extra, del));
  if (prepend) list.prepend(li); else list.append(li);
  while (list.children.length > MAX_ROWS) list.lastElementChild?.remove();
}

async function loadHistory(): Promise<void> {
  const res = await api('GET', '/api/clips?limit=50');
  if (!res.ok) return showError(await errorText(res));
  const clips: ClipDto[] = await res.json();
  $('list').replaceChildren();
  for (const c of clips) await addClip(c, false);
  $('empty').hidden = clips.length > 0;
}

// ---- sending images ----
function formatSize(n: number): string {
  return n < 1024 * 1024 ? `${Math.max(1, Math.round(n / 1024))} KB` : `${(n / 1024 / 1024).toFixed(1)} MB`;
}

/** Images get compressed and a preview; any other file goes as it is (up to 25 MB). */
async function sendAny(file: File | Blob): Promise<void> {
  if (file.type.startsWith('image/') && /^image\/(png|jpeg|webp|gif)$/.test(file.type)) return sendImage(file);
  return sendFile(file);
}

async function sendFile(file: File | Blob): Promise<void> {
  if (!groupKeyBytes || !groupKey || !me) return showError('Sign in first');
  if (file.size > MAX_FILE_BYTES) return showError('This file is larger than 25 MB');
  const bar = $<HTMLProgressElement>('up');
  try {
    bar.hidden = false; bar.removeAttribute('value');
    const meta: FileMeta = { blob: crypto.randomUUID(), name: file instanceof File ? file.name : 'file', mime: file.type || 'application/octet-stream', size: file.size };
    const blob = await sealBlob(groupKeyBytes, meta.blob, new Uint8Array(await file.arrayBuffer()));
    await upload(`/api/blobs/${meta.blob}`, blob, (f) => { bar.value = f; });
    const payload = await encrypt(groupKey, encodeFileMeta(meta));
    const res = await api('POST', '/api/clips', { id: crypto.randomUUID(), payload, createdAt: new Date().toISOString(), groupId: me.group.id });
    if (!res.ok) throw new Error(await errorText(res));
    await loadHistory();
  } catch (e) {
    showError(e instanceof Error ? e.message : String(e));
  } finally {
    bar.hidden = true;
  }
}

async function sendImage(file: Blob): Promise<void> {
  if (!groupKeyBytes || !groupKey || !me) return showError('Sign in first');
  const bar = $<HTMLProgressElement>('up');
  try {
    bar.hidden = false; bar.removeAttribute('value'); // indeterminate: prepare + encrypt
    const prepared = await prepareImage(file);
    const meta: ImageMeta = { blob: crypto.randomUUID(), ...prepared.meta };
    const blob = await sealBlob(groupKeyBytes, meta.blob, prepared.bytes);
    await upload(`/api/blobs/${meta.blob}`, blob, (f) => { bar.value = f; });
    const payload = await encrypt(groupKey, encodeImageMeta(meta));
    const res = await api('POST', '/api/clips', { id: crypto.randomUUID(), payload, createdAt: new Date().toISOString(), groupId: me.group.id });
    if (!res.ok) throw new Error(await errorText(res));
    await loadHistory();
  } catch (e) {
    showError(e instanceof Error ? e.message : String(e));
  } finally {
    bar.hidden = true;
  }
}

/** fetch() cannot report upload progress, XHR can. The body goes out as raw bytes: no base64, no JSON. */
function upload(path: string, body: Uint8Array<ArrayBuffer>, progress: (fraction: number) => void): Promise<void> {
  return new Promise((resolve, reject) => {
    const x = new XMLHttpRequest();
    x.open('PUT', path);
    x.setRequestHeader('Authorization', `Bearer ${token}`);
    x.setRequestHeader('Content-Type', 'application/octet-stream');
    x.upload.onprogress = (e) => { if (e.lengthComputable) progress(e.loaded / e.total); };
    x.onload = () => {
      if (x.status < 300) return resolve();
      let msg = `Upload failed (HTTP ${x.status})`;
      try { msg = JSON.parse(x.responseText).message ?? msg; } catch { /* keep default */ }
      reject(new Error(msg));
    };
    x.onerror = () => reject(new Error('Network error while uploading'));
    x.send(body);
  });
}

function setupDrop(): void {
  const drop = $('drop');
  const pick = input('pick');
  const first = (list: FileList | DataTransferItemList | null | undefined): Blob | null => {
    if (!list) return null;
    for (const it of Array.from(list as ArrayLike<File | DataTransferItem>)) {
      const f = it instanceof File ? it : (it as DataTransferItem).kind === 'file' ? (it as DataTransferItem).getAsFile() : null;
      if (f) return f;
    }
    return null;
  };
  pick.addEventListener('change', () => { const f = first(pick.files); pick.value = ''; if (f) void sendAny(f); });
  drop.addEventListener('dragover', (e) => { e.preventDefault(); drop.classList.add('over'); });
  drop.addEventListener('dragleave', () => drop.classList.remove('over'));
  drop.addEventListener('drop', (e) => { e.preventDefault(); drop.classList.remove('over'); const f = first(e.dataTransfer?.files); if (f) void sendAny(f); });
  document.addEventListener('paste', (e) => {
    if ((e.target as HTMLElement | null)?.closest('input, textarea')) return;
    const f = first(e.clipboardData?.items);
    if (f) { e.preventDefault(); void sendAny(f); }
  });
}

// ---- devices and groups ----
/**
 * Replaces a group's key: a fresh random key wrapped with the account key. The server drops the group's old clips,
 * the remaining devices fetch the new key by themselves, and a device that was removed or moved away (and so still has
 * the old key) can no longer take part in the group's direct sync. Returns whether it worked.
 */
async function rotateGroupKey(groupId: string): Promise<boolean> {
  if (!accountKeyBytes) { showError('Sign in with your password on this browser first.'); return false; }
  const wrappedKey = await wrapKey(await importRaw(accountKeyBytes), randomKey());
  const res = await api('POST', `/api/groups/${groupId}/rotate`, { wrappedKey });
  if (!res.ok) { showError(await errorText(res)); return false; }
  await refreshIdentityAndLists();
  await loadHistory();
  return true;
}

async function loadDevicesAndGroups(): Promise<void> {
  const [dr, gr] = await Promise.all([api('GET', '/api/devices'), api('GET', '/api/groups')]);
  if (!dr.ok || !gr.ok) return;
  const devices: DeviceDto[] = await dr.json();
  const groups: GroupDto[] = await gr.json();

  const dl = $('devices');
  dl.replaceChildren();
  dl.className = 'cards';
  for (const d of devices) {
    const mine = d.id === me?.deviceId;
    const select = el('select', { ariaLabel: `Group of ${d.name}` });
    for (const g of groups) select.append(el('option', { value: g.id, textContent: g.name, selected: g.id === d.groupId }));
    select.addEventListener('change', async () => {
      const res = await api('PUT', `/api/devices/${d.id}/group`, { groupId: select.value });
      if (!res.ok) showError(await errorText(res));
      // the moved device still knows the old group's key: replace it, unless that group is now empty
      else if (select.value !== d.groupId && groups.some((g) => g.id === d.groupId && g.deviceIds.some((x) => x !== d.id))
               && confirm(`Replace the key of the group ${d.name} left? Its old clips are removed. Recommended.`)) {
        await rotateGroupKey(d.groupId);
      }
      await loadDevicesAndGroups();
    });
    const rename = el('button', { textContent: 'Rename', className: 'secondary' });
    rename.addEventListener('click', async () => {
      const name = prompt('Device name', d.name)?.trim();
      if (!name) return;
      const res = await api('PATCH', `/api/devices/${d.id}`, { name });
      if (!res.ok) showError(await errorText(res));
      await loadDevicesAndGroups();
    });
    const remove = el('button', { textContent: mine ? 'Sign out' : 'Remove', className: 'secondary' });
    remove.addEventListener('click', async () => {
      if (!mine && !confirm(`Remove ${d.name}? It will have to sign in again.`)) return;
      const res = await api('DELETE', `/api/devices/${d.id}`);
      if (mine) logout();
      else if (res.ok) {
        // the removed device still has the group key: replace it so it cannot take part in the group any more
        const others = groups.some((g) => g.id === d.groupId && g.deviceIds.some((x) => x !== d.id));
        if (others) await rotateGroupKey(d.groupId);
        await loadDevicesAndGroups();
      }
    });
    const seen = d.lastSeenAt ? `last seen ${new Date(d.lastSeenAt).toLocaleString()}` : 'never connected';
    dl.append(el('li', {},
      el('span', { className: 'grow' }, el('b', { textContent: d.name }), ` `, el('span', { className: 'badge', textContent: d.kind }),
        mine ? el('span', { className: 'badge', textContent: 'this browser' }) : '', el('br'), el('span', { className: 'hint', textContent: seen })),
      select, rename, remove));
  }

  const gl = $('groups');
  gl.replaceChildren();
  gl.className = 'cards';
  for (const g of groups) {
    const count = g.deviceIds.length;
    const rename = el('button', { textContent: 'Rename', className: 'secondary' });
    rename.addEventListener('click', async () => {
      const name = prompt('Group name', g.name)?.trim();
      if (!name) return;
      const res = await api('PATCH', `/api/groups/${g.id}`, { name });
      if (!res.ok) showError(await errorText(res));
      await refreshIdentityAndLists();
    });
    const rotate = el('button', { textContent: 'New key', className: 'secondary' });
    rotate.title = 'Replace the encryption key of this group (old clips are removed)';
    rotate.addEventListener('click', async () => {
      if (!confirm(`Replace the encryption key of "${g.name}"? Its current clips and files are removed. Devices in the group switch to the new key by themselves.`)) return;
      await rotateGroupKey(g.id);
    });
    const del = el('button', { textContent: 'Delete', className: 'secondary', disabled: count > 0 || groups.length <= 1 });
    del.title = count > 0 ? 'Move its devices to another group first' : '';
    del.addEventListener('click', async () => {
      if (!confirm(`Delete group "${g.name}"?`)) return;
      const res = await api('DELETE', `/api/groups/${g.id}`);
      if (!res.ok) showError(await errorText(res));
      await loadDevicesAndGroups();
    });
    gl.append(el('li', {}, el('span', { className: 'grow' }, el('b', { textContent: g.name }), ` · ${count} device${count === 1 ? '' : 's'}`), rename, rotate, del));
  }
}

async function refreshIdentityAndLists(): Promise<void> {
  await loadIdentity();
  await loadDevicesAndGroups();
}

// ---- live updates over WebSocket ----
function connect(): void {
  if (!token) return;
  const proto = location.protocol === 'https:' ? 'wss' : 'ws';
  const ws = new WebSocket(`${proto}://${location.host}/ws`);
  socket = ws;
  ws.onopen = () => ws.send(JSON.stringify({ type: 'auth', token }));
  ws.onmessage = async (ev) => {
    const msg = JSON.parse(ev.data as string);
    if (msg.type === 'ready') {
      retry = 0;
      setStatus('live', true);
      window.clearInterval(pingTimer);
      pingTimer = window.setInterval(() => ws.readyState === WebSocket.OPEN && ws.send('{"type":"ping"}'), 25_000);
      await loadHistory(); // also catches anything missed while disconnected
    } else if (msg.type === 'clip') {
      await addClip(msg.clip as ClipDto, true);
      $('empty').hidden = true;
    } else if (msg.type === 'deleted') {
      document.getElementById('c-' + msg.id)?.remove();
    } else if (msg.type === 'group_changed') {
      // this browser was moved to another group from some other device: take its key and show its clips
      await refreshIdentityAndLists();
      await loadHistory();
    }
  };
  ws.onclose = () => {
    window.clearInterval(pingTimer);
    if (socket !== ws || !token) return;
    setStatus('reconnecting…', false);
    const delay = Math.min(30_000, 1000 * 2 ** retry++);
    window.setTimeout(connect, delay);
  };
}

// ---- pairing QR ----
let qrTimer: number | undefined;

function hideQr(): void {
  window.clearTimeout(qrTimer);
  $('qrWrap').hidden = true;
  const c = $<HTMLCanvasElement>('qr');
  c.getContext('2d')?.clearRect(0, 0, c.width, c.height);
}

function drawQr(text: string): void {
  const qr = makeQr(0, 'M');
  qr.addData(text);
  qr.make();
  const n: number = qr.getModuleCount();
  const canvas = $<HTMLCanvasElement>('qr');
  const ctx = canvas.getContext('2d')!;
  const cell = Math.floor(canvas.width / n);
  const offset = Math.floor((canvas.width - cell * n) / 2);
  ctx.fillStyle = '#fff';
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.fillStyle = '#000';
  for (let r = 0; r < n; r++) {
    for (let c = 0; c < n; c++) {
      if (qr.isDark(r, c)) ctx.fillRect(offset + c * cell, offset + r * cell, cell, cell);
    }
  }
}

/** Opens clipsync://pair?... : the desktop app (if installed) asks the user and signs in. Same one-time code and key as the QR. */
async function connectDesktop(): Promise<void> {
  showError('');
  const key = localStorage.getItem(LS_ACCOUNT_KEY);
  if (!key) return showError('Sign in with your password on this browser first.');
  const res = await api('POST', '/api/pair/start');
  if (!res.ok) return showError(await errorText(res));
  const { code } = await res.json();
  location.href = pairUri(location.origin, code, key);
  $('qrInfo').textContent = 'If nothing happened, install and start the ClipSync desktop app once, then press the button again. The link is one-time and valid for 5 minutes.';
  $('qrWrap').hidden = false;
  hideQrCanvasOnly();
}

function hideQrCanvasOnly(): void {
  const c = $<HTMLCanvasElement>('qr');
  c.getContext('2d')?.clearRect(0, 0, c.width, c.height);
}

async function showPairingQr(): Promise<void> {
  showError('');
  const key = localStorage.getItem(LS_ACCOUNT_KEY);
  if (!key) return showError('Sign in with your password on this browser first.');
  const res = await api('POST', '/api/pair/start');
  if (!res.ok) return showError(await errorText(res));
  const { code, expiresAt } = await res.json();
  drawQr(pairUri(location.origin, code, key));
  $('qrWrap').hidden = false;
  const ms = Math.max(0, new Date(expiresAt).getTime() - Date.now());
  $('qrInfo').textContent = 'Scan this in the ClipSync app. One-time, valid for 5 minutes. It contains your account key: do not share a screenshot. The new device joins this device\'s group.';
  window.clearTimeout(qrTimer);
  qrTimer = window.setTimeout(hideQr, ms);
}

// ---- sign in / create account ----
async function prelogin(username: string): Promise<{ salt: string } & Kdf> {
  const res = await api('GET', `/api/auth/prelogin?username=${encodeURIComponent(username)}`);
  if (!res.ok) throw new Error(await errorText(res));
  const j = await res.json();
  return { salt: j.salt, memoryKiB: j.memoryKiB, iterations: j.iterations, parallelism: j.parallelism };
}

async function completeLogin(tok: string, accountKey: Uint8Array<ArrayBuffer>): Promise<void> {
  token = tok;
  localStorage.setItem(LS_TOKEN, tok);
  localStorage.setItem(LS_ACCOUNT_KEY, bytesToB64Url(accountKey));
  render();
  await refreshIdentityAndLists();
  connect();
  offerDesktop();
}

// ---- "Sign in with browser" from the desktop app: it opens /?connect=desktop ----
const LS_CONNECT = 'clipsync.connect';

/** Remembers the request (it must survive the sign-in and the UzDevid ID redirect) and cleans the address bar. */
function rememberDesktopRequest(): void {
  if (new URLSearchParams(location.search).get('connect') !== 'desktop') return;
  sessionStorage.setItem(LS_CONNECT, '1');
  history.replaceState(null, '', location.pathname);
}

/** Once signed in, asks for one click: browsers only open another application from a click, not on their own. */
function offerDesktop(): void {
  if (!token || sessionStorage.getItem(LS_CONNECT) !== '1') return;
  $('desktopOffer').hidden = false;
}

// ---- UzDevid ID (SSO): it says who you are; the encryption secret is still chosen and kept by you ----
let sso: { ticket: string; linked: boolean; username: string } | null = null;
const LS_SSO_STATE = 'clipsync.sso.state';

async function startSso(): Promise<void> {
  showError('');
  const res = await api('GET', '/api/auth/sso/start');
  if (!res.ok) return showError(await errorText(res));
  const { url, state } = await res.json();
  sessionStorage.setItem(LS_SSO_STATE, state);
  location.href = url;
}

/** Back from UzDevid ID at /auth-callback?code=...&state=... */
async function finishSso(): Promise<void> {
  const q = new URLSearchParams(location.search);
  history.replaceState(null, '', '/');
  const state = q.get('state');
  const code = q.get('code');
  const expected = sessionStorage.getItem(LS_SSO_STATE);
  sessionStorage.removeItem(LS_SSO_STATE);
  if (!code || !state || state !== expected) return showError('The UzDevid ID sign-in could not be verified. Please try again.');
  busy('Checking with UzDevid ID…');
  try {
    const res = await api('POST', '/api/auth/sso/exchange', { code, state });
    if (!res.ok) return showError(await errorText(res));
    const j = await res.json();
    sso = { ticket: j.ticket, linked: j.linked, username: j.username ?? '' };
    $('ssoBtn').hidden = true;
    $('tabIn').hidden = true;
    $('tabUp').hidden = true;
    if (sso.linked) {
      input('username').value = sso.username;
      input('username').readOnly = true;
      setMode(false);
      $('ssoNote').textContent = `Signed in with UzDevid ID. Enter your ClipSync secret (the one you chose the first time).`;
    } else {
      input('username').closest('label')!.hidden = true;
      input('username').required = false;
      setMode(true);
      $('pwHint').hidden = false;
      $('submit').textContent = 'Set secret and continue';
      $('ssoNote').textContent = 'Choose a secret for encrypting your clips (at least 12 characters). It is never sent to the server. If you forget it your old clips cannot be recovered, and UzDevid ID cannot reset it.';
    }
    $('ssoNote').hidden = false;
  } finally {
    busy('');
  }
}

async function submitLogin(): Promise<void> {
  showError('');
  const username = input('username').value.trim();
  const password = input('password').value;
  if (signingUp) {
    if (password.length < MIN_PASSWORD_LENGTH) return showError(`Use at least ${MIN_PASSWORD_LENGTH} characters.`);
    if (password !== input('password2').value) return showError('The two passwords differ.');
  }
  $('submit').setAttribute('disabled', '');
  busy('Deriving your key… (a second or two)');
  try {
    if (signingUp) {
      const acc = await newAccount(password);
      const res = sso
        ? await api('POST', '/api/auth/sso/register', { ticket: sso.ticket, ...acc.body, deviceName: 'Web browser', kind: 'web' })
        : await api('POST', '/api/auth/register', { username, ...acc.body, deviceName: 'Web browser', kind: 'web' });
      if (!res.ok) return showError(await errorText(res));
      await completeLogin((await res.json()).token, acc.accountKey);
    } else {
      const pre = await prelogin(username);
      const { authKey, kek } = await deriveKeys(password, pre.salt, pre);
      const res = await api('POST', '/api/auth/login', { username, authKey, deviceName: 'Web browser', kind: 'web' });
      if (!res.ok) return showError(await errorText(res));
      const tok: string = (await res.json()).token;
      token = tok;
      const meRes = await api('GET', '/api/me');
      if (!meRes.ok) return showError(await errorText(meRes));
      const m = await meRes.json() as Me;
      let accountKey: Uint8Array<ArrayBuffer>;
      try { accountKey = await unwrapKey(kek, m.wrappedAccountKey); }
      catch { token = null; return showError('Could not unlock your keys with this password.'); }
      await completeLogin(tok, accountKey);
    }
    input('password').value = '';
    input('password2').value = '';
  } catch (e) {
    showError((e as Error).message);
  } finally {
    busy('');
    $('submit').removeAttribute('disabled');
  }
}

function setMode(up: boolean): void {
  signingUp = up;
  $('tabIn').classList.toggle('active', !up);
  $('tabUp').classList.toggle('active', up);
  $('confirmRow').hidden = !up;
  $('pwHint').hidden = !up;
  $('submit').textContent = up ? 'Create account' : 'Sign in';
  input('password').autocomplete = up ? 'new-password' : 'current-password';
  showError('');
}

function logout(): void {
  token = null;
  accountKeyBytes = null;
  groupKey = null;
  me = null;
  localStorage.removeItem(LS_TOKEN);
  localStorage.removeItem(LS_ACCOUNT_KEY);
  socket?.close();
  socket = null;
  $('list').replaceChildren();
  setStatus('offline', false);
  render();
}

async function init(): Promise<void> {
  localStorage.removeItem('clipsync.key'); // v1: a single shared key, no longer used

  setupDrop();
  $('loginForm').addEventListener('submit', (e) => { e.preventDefault(); void submitLogin(); });
  $('tabIn').addEventListener('click', () => setMode(false));
  $('ssoBtn').addEventListener('click', () => { void startSso(); });
  void api('GET', '/api/auth/sso/config').then(async (r) => { if (r.ok && (await r.json()).enabled) $('ssoBtn').hidden = false; });
  if (location.pathname === '/auth-callback') void finishSso();
  $('tabUp').addEventListener('click', () => setMode(true));
  $('pairBtn').addEventListener('click', () => { void showPairingQr(); });
  $('desktopBtn').addEventListener('click', () => { void connectDesktop(); });
  $('logout').addEventListener('click', () => { void api('DELETE', `/api/devices/${me?.deviceId}`).finally(logout); });

  $('groupForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    showError('');
    if (!accountKeyBytes) return showError('Sign in with your password on this browser first.');
    const name = input('groupName').value.trim();
    // a fresh random key for the new group, wrapped with the account key; the server cannot read it
    const wrappedKey = await wrapKey(await importRaw(accountKeyBytes), randomKey());
    const res = await api('POST', '/api/groups', { name, wrappedKey });
    if (!res.ok) return showError(await errorText(res));
    input('groupName').value = '';
    await loadDevicesAndGroups();
  });

  $('desktopOfferBtn').addEventListener('click', () => {
    sessionStorage.removeItem(LS_CONNECT);
    $('desktopOffer').hidden = true;
    void connectDesktop();
  });
  $('desktopOfferSkip').addEventListener('click', () => {
    sessionStorage.removeItem(LS_CONNECT);
    $('desktopOffer').hidden = true;
  });

  renderDownloads($('download'));
  renderDevelopers($('developers'));
  for (const [id, path] of [['navClips', '/'], ['navProfile', '/profile'], ['navDownload', '/download'], ['navDevelopers', '/developers']] as const) {
    $(id).addEventListener('click', (e) => { e.preventDefault(); go(path); });
  }
  window.addEventListener('popstate', render);

  rememberDesktopRequest();
  render();
  if (token) {
    if (await loadIdentity()) await loadDevicesAndGroups();
    connect();
    offerDesktop();
  }
}

void init();
