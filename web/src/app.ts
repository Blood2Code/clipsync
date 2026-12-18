import { decrypt, bytesToB64Url, b64urlToBytes, importRaw } from './crypto.js';
import { MIN_PASSWORD_LENGTH, deriveKeys, newAccount, randomKey, unwrapKey, wrapKey, type Kdf } from './account.js';
import { pairUri } from './pairing.js';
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

function render(): void {
  const loggedIn = !!token;
  $('login').hidden = loggedIn;
  $('main').hidden = !loggedIn;
  if (!loggedIn) hideQr();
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
    groupKey = await importRaw(await unwrapKey(await importRaw(accountKeyBytes), me.group.wrappedKey));
    return true;
  } catch {
    groupKey = null;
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
  if (!groupKey) {
    text.textContent = '🔒 key missing';
  } else {
    try { text.textContent = await decrypt(groupKey, clip.payload); }
    catch { text.textContent = '⚠ cannot decrypt'; li.classList.add('broken'); }
  }

  const meta = el('time', { textContent: new Date(clip.createdAt).toLocaleString() });
  const copy = el('button', { textContent: 'Copy', disabled: li.classList.contains('broken') || !groupKey });
  copy.addEventListener('click', async () => {
    await navigator.clipboard.writeText(text.textContent ?? '');
    copy.textContent = 'Copied ✓';
    setTimeout(() => (copy.textContent = 'Copy'), 1200);
  });
  const del = el('button', { textContent: 'Delete', className: 'secondary' });
  del.addEventListener('click', async () => {
    if ((await api('DELETE', `/api/clips/${clip.id}`)).ok) li.remove();
  });

  li.append(text, el('div', { className: 'row' }, meta, copy, del));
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

// ---- devices and groups ----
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
      if (mine) logout(); else if (res.ok) await loadDevicesAndGroups();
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
    const del = el('button', { textContent: 'Delete', className: 'secondary', disabled: count > 0 || groups.length <= 1 });
    del.title = count > 0 ? 'Move its devices to another group first' : '';
    del.addEventListener('click', async () => {
      if (!confirm(`Delete group "${g.name}"?`)) return;
      const res = await api('DELETE', `/api/groups/${g.id}`);
      if (!res.ok) showError(await errorText(res));
      await loadDevicesAndGroups();
    });
    gl.append(el('li', {}, el('span', { className: 'grow' }, el('b', { textContent: g.name }), ` · ${count} device${count === 1 ? '' : 's'}`), rename, del));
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
      const res = await api('POST', '/api/auth/register', { username, ...acc.body, deviceName: 'Web browser', kind: 'web' });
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

  $('loginForm').addEventListener('submit', (e) => { e.preventDefault(); void submitLogin(); });
  $('tabIn').addEventListener('click', () => setMode(false));
  $('tabUp').addEventListener('click', () => setMode(true));
  $('pairBtn').addEventListener('click', () => { void showPairingQr(); });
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

  render();
  if (token) {
    if (await loadIdentity()) await loadDevicesAndGroups();
    connect();
  }
}

void init();
