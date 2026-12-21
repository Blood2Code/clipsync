// The developers page: pick a language, copy the commands and the starter code, follow the links. No sign-in needed.
const REPO = 'https://github.com/Blood2Code/clipsync';
const TREE = REPO + '/tree/main/';

interface Lang { id: string; name: string; get: { label: string; cmd: string }[]; code: string; links: [string, string][] }

const LANGS: Lang[] = [
  {
    id: 'js', name: 'JavaScript / TypeScript',
    get: [
      { label: 'Copy the SDK into your project', cmd: 'npx degit Blood2Code/clipsync/sdk/js clipsync-sdk && cd clipsync-sdk && npm install && npm run build' },
      { label: 'Password sign-in also needs', cmd: 'npm install hash-wasm' },
    ],
    code: `import { ClipSync } from './clipsync-sdk/dist/index.js';

// Join an account with a pairing link (QR on the profile page). No password.
const clip = await ClipSync.pair('clipsync://pair?s=…&c=…&k=…', 'My app');

await clip.sendText('order #4821 shipped');
await clip.sendFile(bytes, { name: 'invoice.pdf', mime: 'application/pdf' });

clip.subscribe({
  onClip: async (c) => {
    if (c.content.kind === 'text') console.log(c.content.text);
    if (c.content.kind === 'file') save(ClipSync.safeFileName(c), await clip.download(c));
  },
});`,
    links: [['SDK source and README', TREE + 'sdk/js']],
  },
  {
    id: 'kotlin', name: 'Kotlin / Java / Android',
    get: [
      { label: 'Get the repository', cmd: 'git clone --depth 1 ' + REPO + '.git' },
      { label: 'Build and test the SDK (JDK 17)', cmd: 'cd clipsync/sdk/kotlin && gradle build' },
    ],
    code: `import com.clipsync.sdk.*

// Blocking calls: on Android run them off the main thread.
val clip = ClipSync.pair("clipsync://pair?s=…&c=…&k=…", "My app")

clip.sendText("order #4821 shipped")
clip.sendFile(bytes, "invoice.pdf", "application/pdf")

clip.subscribe(object : ClipListener {
    override fun onClip(clip: Clip) {
        when (val c = clip.content) {
            is Content.Text -> println(c.text)
            is Content.File -> save(ClipSync.safeFileName(clip), client.download(clip))
            else -> {}
        }
    }
})`,
    links: [['SDK source', TREE + 'sdk/kotlin'], ['Android library used by the app', TREE + 'android-core']],
  },
  {
    id: 'swift', name: 'Swift (iOS / macOS)',
    get: [
      { label: 'Get the repository', cmd: 'git clone --depth 1 ' + REPO + '.git' },
      { label: 'Then in Xcode', cmd: 'File ▸ Add Package Dependencies ▸ Add Local… ▸ clipsync/ios/ClipSyncCore' },
    ],
    code: `import ClipSyncCore

let link = try ClipSyncClient.parsePairing("clipsync://pair?s=…&c=…&k=…")
// show link.host to the user and ask before continuing: the link carries the account key
let clip = try await ClipSyncClient.pair(link, deviceName: "My app")

try await clip.sendText("order #4821 shipped")
try await clip.sendFile(data, name: "invoice.pdf", mime: "application/pdf")

for await event in clip.events() {
    if case .clip(let c) = event, case .text(let t) = c.content { print(t) }
}`,
    links: [['Swift package', TREE + 'ios/ClipSyncCore']],
  },
  {
    id: 'other', name: 'Any other language',
    get: [{ label: 'Read the wire protocol', cmd: REPO + '/blob/main/docs/protocol.md' }],
    code: `# Plain HTTPS + one WebSocket. The crypto is AES-256-GCM, Argon2id and HKDF-SHA256.
# Check your code against the shared test vectors before talking to a server:
#   ${REPO}/tree/main/tests/vectors

GET  /api/auth/prelogin?username=…        # salt and hashing settings
POST /api/auth/login | /api/pair/claim    # -> token
POST /api/clips   {id, payload, createdAt, groupId}   # payload = base64(nonce‖ciphertext‖tag)
GET  /api/clips?limit=50
wss://clipboard.joinlab.uz/ws             # send {"type":"auth","token":…}, receive clips live`,
    links: [['Protocol reference', REPO + '/blob/main/docs/protocol.md'], ['Test vectors', TREE + 'tests/vectors']],
  },
];

function h<K extends keyof HTMLElementTagNameMap>(tag: K, cls?: string | null, ...kids: (Node | string)[]): HTMLElementTagNameMap[K] {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  e.append(...kids);
  return e;
}

function a(text: string, href: string): HTMLAnchorElement {
  const x = h('a', null, text);
  x.href = href;
  x.rel = 'noopener';
  return x;
}

function codeBlock(text: string): HTMLElement {
  const copy = h('button', 'btn alt copy', 'Copy');
  copy.type = 'button';
  copy.addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(text); copy.textContent = 'Copied'; } catch { copy.textContent = 'Press Ctrl+C'; }
    window.setTimeout(() => { copy.textContent = 'Copy'; }, 1500);
  });
  return h('div', 'code', copy, h('pre', null, h('code', null, text)));
}

export function renderDevelopers(root: HTMLElement): void {
  root.replaceChildren();
  const hero = h('div', 'dl-hero');
  hero.append(h('h2', 'g-title', 'Build on ClipSync'));
  hero.append(h('p', 'g-sub', 'Let your own app send and receive clips, images and files. Free and open: your app joins an account as one more device.'));
  root.append(hero);

  root.append(h('div', 'card dev-note', h('b', null, 'How it works. '),
    'Everything is end-to-end encrypted, so the server cannot read clips: your code holds the keys, which it gets from a pairing link (a QR on your ',
    a('profile page', '/profile'), ') or from the account password. The SDKs do all the cryptography. ',
    a('Read the full explanation', REPO + '/blob/main/docs/README.md'), '.'));

  const tabs = h('div', 'tabs');
  const panel = h('div', 'card dev-panel');
  const show = (l: Lang) => {
    for (const t of tabs.children) t.classList.toggle('current', (t as HTMLElement).dataset.id === l.id);
    panel.replaceChildren(h('h4', null, '1. Get it'));
    for (const g of l.get) panel.append(h('p', 'dl-meta', g.label), codeBlock(g.cmd));
    panel.append(h('h4', null, '2. Use it'), codeBlock(l.code), h('p', 'dl-foot', ...l.links.flatMap(([t, u], i): (Node | string)[] => [...(i ? [' · '] : []), a(t, u)])));
  };
  for (const l of LANGS) {
    const t = h('button', 'tab', l.name);
    t.type = 'button';
    t.dataset.id = l.id;
    t.addEventListener('click', () => show(l));
    tabs.append(t);
  }
  root.append(tabs, panel);
  show(LANGS[0]!);

  root.append(h('h3', 'g-h', 'Good to know'));
  const tips = h('ul', 'dev-tips');
  for (const t of [
    'Name your device clearly: users see it in their device list and decide what to remove.',
    'Limits: text 512 KiB, files 25 MB, clips kept for 24 hours. Sign-in is rate limited (HTTP 429: slow down).',
    'Never save a received file under the sender’s name: use safeFileName (every SDK has it).',
    'Revoke an integration by removing its device on the profile page: its token stops working at once.',
    'Treat the session (token and keys) like a password: keep it in a keychain, never in logs.',
  ]) tips.append(h('li', null, t));
  root.append(tips, h('p', 'dl-foot', 'Questions or a language we do not cover yet? Open an issue on ', a('GitHub', REPO + '/issues'), '.'));
}
