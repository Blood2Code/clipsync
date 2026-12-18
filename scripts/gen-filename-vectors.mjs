// Test vectors for turning a file name that arrived from another device into a safe local file name.
// A received name is untrusted text: it must never choose a folder, never hide a file, never be a Windows device name,
// and never be directly runnable. The web page, the desktop agent and Android must agree on every case.
//
//   1. each of  \ / : * ? " < > |  , every control character (U+0000-U+001F, U+007F-U+009F) and every invisible format or
//      line/paragraph separator code point (see FORMAT below: soft hyphen, zero-width characters, bidi overrides such as
//      U+202E, BOM, ...) becomes "_"
//   2. if longer than 120 UTF-8 bytes: the base is cut at a character boundary so that base + extension fit; the extension
//      (from the last dot) is kept only if it is at most 16 bytes, else the whole name is treated as base
//   3. leading and trailing spaces, dots and Unicode spaces (U+00A0, U+1680, U+2000-U+200A, U+202F, U+205F, U+3000) are removed
//      ("..", ".bashrc" -> "bashrc"; Windows drops trailing dots and spaces anyway)
//   4. if the base name (before the first dot, trailing spaces ignored) is a Windows device name (CON PRN AUX NUL COM1-9 LPT1-9, any case), prefix "_"
//   5. an empty result becomes "file"
//   6. if the extension (after the last dot, lower-cased) is in the RUNNABLE list, ".download" is appended: the file is kept,
//      it just does not run when double-clicked. The list is a denylist of things that run, install or configure when opened;
//      it is not a guarantee, which is why receiving never opens a file.
import { writeFileSync } from 'node:fs';

const RUNNABLE = new Set(['exe', 'bat', 'cmd', 'com', 'scr', 'msi', 'msp', 'mst', 'ps1', 'ps1xml', 'psm1', 'psd1', 'vbs', 'vbe', 'js', 'jse',
  'jar', 'app', 'command', 'sh', 'bash', 'zsh', 'csh', 'desktop', 'lnk', 'url', 'scf', 'pif', 'msc', 'wsh', 'ws', 'wsf', 'wsc', 'hta', 'cpl',
  'dll', 'sys', 'inf', 'reg', 'chm', 'dmg', 'pkg', 'mpkg', 'apk', 'ipa', 'deb', 'rpm', 'iso', 'img', 'vhd', 'vhdx', 'xll', 'xlam', 'docm',
  'xlsm', 'pptm', 'terminal', 'workflow', 'webloc', 'fileloc', 'mobileconfig', 'appimage', 'run', 'action', 'gadget', 'scpt', 'scptd',
  'applescript', 'py', 'pyw']);
const DEVICE = /^(con|prn|aux|nul|(com|lpt)[1-9\u00b9\u00b2\u00b3])$/i;
const MAX = 120;
const MAX_EXT = 16;
const enc = new TextEncoder();

// Unicode "Cf" (format) code points plus the line and paragraph separators, spelled out so no client needs a Unicode database
const FORMAT = [[0xad, 0xad], [0x600, 0x605], [0x61c, 0x61c], [0x6dd, 0x6dd], [0x70f, 0x70f], [0x8e2, 0x8e2], [0x180e, 0x180e],
  [0x200b, 0x200f], [0x2028, 0x202e], [0x2060, 0x2064], [0x2066, 0x206f], [0xfeff, 0xfeff], [0xfff9, 0xfffb], [0x110bd, 0x110bd],
  [0x1bca0, 0x1bca3], [0x1d173, 0x1d17a], [0xe0001, 0xe0001], [0xe0020, 0xe007f]];
const TRIM = [[0x20, 0x20], [0x2e, 0x2e], [0xa0, 0xa0], [0x1680, 0x1680], [0x2000, 0x200a], [0x202f, 0x202f], [0x205f, 0x205f], [0x3000, 0x3000]];
const inRanges = (cp, ranges) => ranges.some(([lo, hi]) => cp >= lo && cp <= hi);

export function safeName(input) {
  let chars = [...input].map((c) => {
    const cp = c.codePointAt(0);
    return /[\\/:*?"<>|]/.test(c) || cp < 0x20 || (cp >= 0x7f && cp <= 0x9f) || inRanges(cp, FORMAT) ? '_' : c;
  });
  let s = chars.join('');
  if (enc.encode(s).length > MAX) {
    const dot = s.lastIndexOf('.');
    const ext = dot > 0 && enc.encode(s.slice(dot)).length <= MAX_EXT ? s.slice(dot) : '';
    const base = [...(ext ? s.slice(0, dot) : s)];
    while (base.length && enc.encode(base.join('') + ext).length > MAX) base.pop();
    s = base.join('') + ext;
  }
  chars = [...s];
  while (chars.length && inRanges(chars[0].codePointAt(0), TRIM)) chars.shift();
  while (chars.length && inRanges(chars[chars.length - 1].codePointAt(0), TRIM)) chars.pop();
  s = chars.join('');
  const base0 = [...s.split('.')[0]];
  while (base0.length && inRanges(base0[base0.length - 1].codePointAt(0), TRIM)) base0.pop();
  if (DEVICE.test(base0.join(''))) s = '_' + s;
  if (s === '') s = 'file';
  const dot = s.lastIndexOf('.');
  if (dot > 0 && RUNNABLE.has(s.slice(dot + 1).toLowerCase())) s += '.download';
  return s;
}

const inputs = [
  'report.pdf', 'photo 1.JPG', '../../etc/passwd', '..\\..\\Windows\\system32\\cmd.exe', '/absolute/path.txt', 'C:\\Users\\x\\a.doc',
  '.bashrc', '...', '  spaced name.txt  ', 'trailing dot.', 'a:b*c?d"e<f>g|h.txt', 'tab\tand\nnewline.txt', 'nul.txt', 'CON', 'com1', 'LPT9.log',
  'conn.txt', 'setup.exe', 'Run Me.BAT', 'script.sh', 'archive.tar.gz', 'noextension', '', '   ', 'привет мир.txt', '日本語のファイル.pdf',
  'emoji 🚀.png', 'x'.repeat(200) + '.pdf', 'é'.repeat(100) + '.txt', '🚀'.repeat(60), 'a.exe.txt', 'a.txt.exe', '.exe', 'name.EXE.',
  // invisible and look-alike tricks
  'invoice\u202Efdp.exe', 'a\u200Bb.txt', '\u202Egpj.exe', 'x\u0085y.txt', 'name\u00A0', '\u00A0\u3000hidden.txt', 'bom\uFEFF.sh',
  // long extensions and device names that only appear after cutting
  'doc.' + 'e'.repeat(200), 'a'.repeat(115) + '.exe', 'con' + ' '.repeat(130) + 'x', 'nul' + ' '.repeat(130) + '.txt', 'a'.repeat(117) + '.sh',
  'COM\u00b9.txt', 'lpt\u00b2.log', 'tool.py', 'a.pif', 'a.rpm', 'a.wsh', 'setup.MSI', 'photo.iso', 'macro.docm', 'readme.md',
];
const vectors = inputs.map((input) => ({ input, expected: safeName(input) }));
for (const v of vectors) {
  if (enc.encode(v.expected).length > MAX + 10) throw new Error('too long: ' + v.input);
  if (/[\\/:*?"<>|\x00-\x1f\x7f-\x9f\u202a-\u202e\u200b-\u200f\ufeff]/.test(v.expected)) throw new Error('unsafe: ' + v.input);
}
if (process.argv[1] === new URL(import.meta.url).pathname) {
  writeFileSync(new URL('../tests/vectors/filename.json', import.meta.url), JSON.stringify({ maxBytes: MAX, vectors }, null, 2) + '\n');
  console.log('wrote tests/vectors/filename.json,', vectors.length, 'cases');
}
