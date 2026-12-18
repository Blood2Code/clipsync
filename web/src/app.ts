import { decrypt, generateKeyB64Url, importKey } from './crypto.js';
import { pairUri } from './pairing.js';
// @ts-expect-error vendored ES module without type declarations
import { qrcode as makeQr } from '../vendor/qrcode.mjs';

interface ClipDto { id: string; payload: string; createdAt: string; deviceId: string | null }

const LS_TOKEN = 'clipsync.token';
const LS_KEY = 'clipsync.key';
const MAX_ROWS = 50;

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;

let token: string | null = localStorage.getItem(LS_TOKEN);
let cryptoKey: CryptoKey | null = null;
let socket: WebSocket | null = null;
let retry = 0;
let pingTimer: number | undefined;

// ---- key hand-off: #k=<base64url> is stored, then removed from the address bar ----
async function adoptKeyFromFragment(): Promise<void> {
  const m = /(?:^#|&)k=([A-Za-z0-9_-]+)/.exec(location.hash);
  if (!m) return;
  history.replaceState(null, '', location.pathname + location.search);
  try {
    await importKey(m[1]);
    localStorage.setItem(LS_KEY, m[1]);
  } catch (e) {
    showError((e as Error).message);
  }
}

async function loadKey(): Promise<void> {
  const stored = localStorage.getItem(LS_KEY);
  cryptoKey = null;
  if (stored) {
    try { cryptoKey = await importKey(stored); } catch { localStorage.removeItem(LS_KEY); }
  }
}

// ---- API ----
async function api(method: string, path: string, body?: unknown): Promise<Response> {
  const headers: Record<string, string> = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  if (res.status === 401 && token) { logout(); }
  return res;
}

async function errorText(res: Response): Promise<string> {
  try { return (await res.json()).message ?? `HTTP ${res.status}`; } catch { return `HTTP ${res.status}`; }
}

// ---- UI ----
function showError(msg: string): void {
  const el = $('error');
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
  $('keyBox').hidden = !loggedIn || !!cryptoKey;
  $('pairBox').hidden = !loggedIn || !cryptoKey;
  if (!cryptoKey) hideQr();
}

async function addClip(clip: ClipDto, prepend: boolean): Promise<void> {
  const list = $('list');
  if (document.getElementById('c-' + clip.id)) return;
  const li = document.createElement('li');
  li.id = 'c-' + clip.id;

  const text = document.createElement('pre');
  if (!cryptoKey) {
    text.textContent = '🔒 key missing';
  } else {
    try { text.textContent = await decrypt(cryptoKey, clip.payload); }
    catch { text.textContent = '⚠ cannot decrypt (wrong key?)'; li.classList.add('broken'); }
  }

  const meta = document.createElement('time');
  meta.textContent = new Date(clip.createdAt).toLocaleString();

  const copy = document.createElement('button');
  copy.textContent = 'Copy';
  copy.disabled = li.classList.contains('broken') || !cryptoKey;
  copy.addEventListener('click', async () => {
    await navigator.clipboard.writeText(text.textContent ?? '');
    copy.textContent = 'Copied ✓';
    setTimeout(() => (copy.textContent = 'Copy'), 1200);
  });

  const del = document.createElement('button');
  del.textContent = 'Delete';
  del.className = 'secondary';
  del.addEventListener('click', async () => {
    const res = await api('DELETE', `/api/clips/${clip.id}`);
    if (res.ok) li.remove();
  });

  const row = document.createElement('div');
  row.className = 'row';
  row.append(meta, copy, del);
  li.append(text, row);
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
  const key = localStorage.getItem(LS_KEY);
  if (!key) return;
  const res = await api('POST', '/api/pair/start');
  if (!res.ok) return showError(await errorText(res));
  const { code, expiresAt } = await res.json();
  drawQr(pairUri(location.origin, code, key));
  $('qrWrap').hidden = false;
  const ms = Math.max(0, new Date(expiresAt).getTime() - Date.now());
  $('qrInfo').textContent = 'In the phone app tap "QR skanerlash va ulash" and scan this. One-time, valid for 5 minutes; it contains the key, do not share a screenshot.';
  window.clearTimeout(qrTimer);
  qrTimer = window.setTimeout(hideQr, ms);
}

function logout(): void {
  token = null;
  localStorage.removeItem(LS_TOKEN);
  socket?.close();
  socket = null;
  $('list').replaceChildren();
  render();
}

async function init(): Promise<void> {
  await adoptKeyFromFragment();
  await loadKey();

  $('loginForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    showError('');
    const res = await api('POST', '/api/auth/login', {
      username: ($('username') as HTMLInputElement).value.trim(),
      password: ($('password') as HTMLInputElement).value,
      deviceName: 'Web browser',
      kind: 'web',
    });
    if (!res.ok) return showError(await errorText(res));
    token = (await res.json()).token;
    localStorage.setItem(LS_TOKEN, token!);
    ($('password') as HTMLInputElement).value = '';
    render();
    connect();
  });

  $('keyForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    showError('');
    const v = ($('keyInput') as HTMLInputElement).value.trim();
    try {
      await importKey(v);
      localStorage.setItem(LS_KEY, v);
      ($('keyInput') as HTMLInputElement).value = '';
      await loadKey();
      render();
      await loadHistory();
    } catch (err) { showError((err as Error).message); }
  });

  $('pairBtn').addEventListener('click', () => { void showPairingQr(); });
  $('copyKey').addEventListener('click', async () => {
    const k = localStorage.getItem(LS_KEY);
    if (k) { await navigator.clipboard.writeText(k); $('copyKey').textContent = 'Key copied ✓'; setTimeout(() => ($('copyKey').textContent = 'Copy key (for the Mac agent)'), 1500); }
  });
  $('genKey').addEventListener('click', async () => {
    showError('');
    localStorage.setItem(LS_KEY, generateKeyB64Url());
    await loadKey();
    render();
    await loadHistory();
  });

  $('logout').addEventListener('click', () => { logout(); });
  $('forgetKey').addEventListener('click', async () => {
    localStorage.removeItem(LS_KEY);
    await loadKey();
    render();
    await loadHistory();
  });

  render();
  if (token) connect();
}

void init();
