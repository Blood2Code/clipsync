// The operator console. Talks only to /api/admin; the token lives in this tab's sessionStorage and nowhere else.
const KEY = 'clipsync.admin';
const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;

interface UserRow { id: string; username: string; createdAt: string; sso: boolean; devices: number; lastSeenAt: string | null; blobBytes: number }

let token = sessionStorage.getItem(KEY);

async function api(method: string, path: string, body?: unknown): Promise<Response> {
  const r = await fetch('/api/admin' + path, {
    method,
    headers: { ...(token ? { Authorization: 'Bearer ' + token } : {}), ...(body ? { 'Content-Type': 'application/json' } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (r.status === 401 && token) { signOutLocal(); }
  return r;
}

function signOutLocal(): void {
  token = null;
  sessionStorage.removeItem(KEY);
  show();
}

function show(): void {
  $('signin').hidden = !!token;
  $('panel').hidden = !token;
  $('out').hidden = !token;
  if (token) void load();
}

const day = (s: string | null) => (s ? new Date(s).toLocaleString() : 'never');
const mb = (n: number) => (n < 1024 * 1024 ? Math.ceil(n / 1024) + ' KB' : (n / 1024 / 1024).toFixed(1) + ' MB');

async function load(): Promise<void> {
  const [s, u] = await Promise.all([api('GET', '/stats'), api('GET', '/users?q=' + encodeURIComponent($<HTMLInputElement>('q').value))]);
  if (!s.ok || !u.ok) return;
  const st = await s.json() as Record<string, number>;
  const tiles: [string, string][] = [
    ['Accounts', String(st.users)], ['New this week', String(st.usersLastWeek)], ['Devices', String(st.devices)],
    ['Active devices (24h)', String(st.activeDevices24h)], ['Clips stored', String(st.clips)], ['Files stored', `${st.blobs} · ${mb(st.blobBytes ?? 0)}`],
  ];
  $('stats').replaceChildren(...tiles.map(([k, v]) => {
    const d = document.createElement('div'); d.className = 'card stat';
    const b = document.createElement('b'); b.textContent = v;
    const l = document.createElement('span'); l.textContent = k;
    d.append(b, l); return d;
  }));
  const rows = await u.json() as UserRow[];
  $('count').textContent = rows.length + ' shown';
  $('rows').replaceChildren(...rows.map((r) => {
    const tr = document.createElement('tr');
    const cells = [r.username + (r.sso ? '  · SSO' : ''), day(r.createdAt), String(r.devices), day(r.lastSeenAt), mb(r.blobBytes)];
    for (const c of cells) { const td = document.createElement('td'); td.textContent = c; tr.append(td); }
    const td = document.createElement('td');
    const del = document.createElement('button');
    del.className = 'btn alt'; del.type = 'button'; del.textContent = 'Delete';
    del.addEventListener('click', async () => {
      if (!window.confirm(`Delete "${r.username}" with all their devices, clips and files? This cannot be undone.`)) return;
      const x = await api('DELETE', '/users/' + r.id);
      if (x.ok) void load(); else window.alert('Could not delete (HTTP ' + x.status + ')');
    });
    td.append(del); tr.append(td);
    return tr;
  }));
}

$('form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const err = $('err');
  err.hidden = true;
  const r = await api('POST', '/login', { username: $<HTMLInputElement>('u').value, password: $<HTMLInputElement>('p').value });
  const j = await r.json().catch(() => ({})) as { token?: string; message?: string };
  if (!r.ok || !j.token) { err.textContent = r.status === 404 ? 'Admin is not enabled on this server.' : (j.message ?? 'Could not sign in'); err.hidden = false; return; }
  token = j.token;
  sessionStorage.setItem(KEY, token);
  $<HTMLInputElement>('p').value = '';
  show();
});

$('out').addEventListener('click', async (e) => {
  e.preventDefault();
  await api('POST', '/logout').catch(() => undefined);
  signOutLocal();
});

let timer: number | undefined;
$('q').addEventListener('input', () => { window.clearTimeout(timer); timer = window.setTimeout(() => void load(), 250); });

show();
