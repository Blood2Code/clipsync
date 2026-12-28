// The download page: one card per platform, the visitor's own platform first and highlighted.
// Files live in the latest GitHub release; the names are stable (no version in them) so these links never go stale.
const BASE = 'https://github.com/Blood2Code/clipsync/releases/latest/download/';

export type Platform = 'mac' | 'windows' | 'linux' | 'android' | 'ios';

interface FileLink { label: string; file: string; size: string; note?: string }
interface Entry { id: Platform; name: string; requires: string; files: FileLink[]; steps: string[] }

export const DOWNLOADS: Entry[] = [
  {
    id: 'mac', name: 'Mac', requires: 'macOS 12 or newer, Apple silicon',
    files: [{ label: 'Download for Mac', file: 'ClipSync.dmg', size: '7.2 MB' }],
    steps: [
      'Open the file and drag ClipSync to Applications.',
      'Right-click ClipSync and choose Open the first time (it is not notarized by Apple yet).',
      'Click the icon in the menu bar and choose “Sign in with browser”.',
    ],
  },
  {
    id: 'windows', name: 'Windows', requires: 'Windows 10 or 11, 64-bit',
    files: [
      { label: 'Download installer', file: 'ClipSync-Setup.exe', size: '6.4 MB', note: 'Installs for your user, no administrator rights' },
      { label: 'Portable .exe', file: 'clipsync-agent.exe', size: '16.5 MB', note: 'Run it from anywhere, nothing is installed' },
    ],
    steps: [
      'Run the installer. If SmartScreen warns you, press “More info”, then “Run anyway”.',
      'ClipSync starts and shows an icon near the clock.',
      'Click it and choose “Sign in with browser”.',
    ],
  },
  {
    id: 'linux', name: 'Linux', requires: 'x86-64, a desktop with a system tray',
    files: [
      { label: 'Download .deb', file: 'ClipSync-linux-amd64.deb', size: '6.5 MB', note: 'Debian, Ubuntu, Mint and friends' },
      { label: 'Generic .tar.gz', file: 'clipsync-agent-linux-x64.tar.gz', size: '9.8 MB', note: 'Any other distribution' },
    ],
    steps: [
      'Install the package (sudo apt install ./ClipSync-linux-amd64.deb) or unpack the archive and run clipsync-agent.',
      'On GNOME, install the “AppIndicator” extension so the tray icon shows.',
      'Choose “Sign in with browser” from the tray menu.',
    ],
  },
  {
    id: 'android', name: 'Android', requires: 'Android 8 or newer',
    files: [{ label: 'Download APK', file: 'ClipSync.apk', size: '23 MB' }],
    steps: [
      'Open the file and allow installing from this source when asked.',
      'Sign in, or scan the pairing code from “Pair phone” on your profile page.',
      'Incoming clips copy themselves. To send, use the button in the app or notification, or the Quick Settings tile.',
    ],
  },
  {
    id: 'ios', name: 'iPhone', requires: 'iOS 16 or newer. Early test build',
    files: [{ label: 'Test build (.ipa)', file: 'ClipSync-ios-unsigned.ipa', size: '0.4 MB', note: 'Sign it with your own Apple ID using Sideloadly or AltStore; valid for 7 days' }],
    steps: [
      'Easiest for now: open this site in Safari, sign in, then Share → Add to Home Screen.',
      'Or install the test build with Sideloadly or AltStore and trust your Apple ID in Settings → General → VPN & Device Management.',
      'Send with the Share sheet (Share → ClipSync) or the “Send Clipboard” shortcut.',
    ],
  },
];

export function detectPlatform(ua: string = navigator.userAgent): Platform | null {
  if (/android/i.test(ua)) return 'android';
  if (/iphone|ipad|ipod/i.test(ua)) return 'ios';
  if (/windows/i.test(ua)) return 'windows';
  if (/mac os x|macintosh/i.test(ua)) return 'mac';
  if (/linux|x11|cros/i.test(ua)) return 'linux';
  return null;
}

function h<K extends keyof HTMLElementTagNameMap>(tag: K, cls: string | null, ...kids: (Node | string)[]): HTMLElementTagNameMap[K] {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  e.append(...kids);
  return e;
}

function link(f: FileLink, primary: boolean): HTMLElement {
  const a = h('a', primary ? 'btn' : 'btn alt', f.label);
  a.href = BASE + f.file;
  a.rel = 'noopener';
  const wrap = h('div', 'dl-file', a, h('span', 'dl-meta', f.size + (f.note ? ' · ' + f.note : '')));
  return wrap;
}

/** Fills `root` with the hero for the visitor's platform and a card for every platform. */
export function renderDownloads(root: HTMLElement): void {
  const mine = detectPlatform();
  const entry = DOWNLOADS.find((d) => d.id === mine);
  root.replaceChildren();

  const hero = h('div', 'dl-hero');
  hero.append(h('h2', 'g-title', entry ? `Get ClipSync for ${entry.name}` : 'Get ClipSync'));
  hero.append(h('p', 'g-sub', 'Free. Your clips are encrypted on your device; the server never sees them.'));
  if (entry) {
    hero.append(link(entry.files[0]!, true));
    hero.append(h('p', 'dl-meta', entry.requires));
  }
  root.append(hero);

  const grid = h('div', 'platforms');
  const ordered = entry ? [entry, ...DOWNLOADS.filter((d) => d !== entry)] : DOWNLOADS;
  for (const d of ordered) {
    const card = h('article', 'card plat' + (d === entry ? ' mine' : ''));
    card.id = 'dl-' + d.id;
    card.append(h('h4', null, d.name + (d === entry ? '  · your device' : '')));
    card.append(h('p', 'dl-meta', d.requires));
    for (const [i, f] of d.files.entries()) card.append(link(f, i === 0));
    const steps = h('ol', null);
    for (const s of d.steps) steps.append(h('li', null, s));
    card.append(steps);
    grid.append(card);
  }
  root.append(grid);

  const checks = h('a', null, 'SHA256SUMS.txt');
  checks.href = BASE + 'SHA256SUMS.txt';
  checks.rel = 'noopener';
  const all = h('a', null, 'all releases');
  all.href = 'https://github.com/Blood2Code/clipsync/releases';
  all.rel = 'noopener';
  root.append(h('p', 'dl-foot', 'These builds are not code-signed yet, so your system will ask you to confirm the first start. You can check a file against ', checks, '. Older versions: ', all, '. New to ClipSync? Read the ', Object.assign(h('a', null, 'guide'), { href: '/#guide' }), '.'));
}
