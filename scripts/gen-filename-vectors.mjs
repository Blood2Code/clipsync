// Test vectors for turning a file name that arrived from another device into a safe local file name.
// A received name is untrusted text: it must never choose a folder, never hide a file, never be a Windows device name,
// and never be directly runnable. The web page, the desktop agent and Android must agree on every case.
//
//   1. each of  \ / : * ? " < > |  and every control character (U+0000-U+001F, U+007F) becomes "_"
//   2. leading and trailing spaces and dots are removed ("..", ".bashrc" -> "bashrc"; Windows drops trailing dots anyway)
//   3. if the base name (before the first dot) is a Windows device name (CON PRN AUX NUL COM1-9 LPT1-9, any case), prefix "_"
//   4. an empty result becomes "file"
//   5. at most 120 UTF-8 bytes: the base is cut at a character boundary, the extension (last dot onwards) is kept
//   6. if the extension is in the runnable list, ".download" is appended (the file is kept, it just does not run when opened)
import { writeFileSync } from 'node:fs';

const RUNNABLE = new Set(['exe', 'bat', 'cmd', 'com', 'scr', 'msi', 'ps1', 'vbs', 'vbe', 'js', 'jse', 'jar', 'app', 'command', 'sh',
  'desktop', 'lnk', 'dmg', 'pkg', 'apk', 'reg', 'hta', 'cpl', 'dll', 'wsf', 'appimage', 'run']);
const DEVICE = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])$/i;
const MAX = 120;
const enc = new TextEncoder();

export function safeName(input) {
  let s = [...input].map((c) => (/[\\/:*?"<>|]/.test(c) || c.codePointAt(0) < 0x20 || c.codePointAt(0) === 0x7f ? '_' : c)).join('');
  s = s.replace(/^[ .]+/, '').replace(/[ .]+$/, '');
  if (DEVICE.test(s.split('.')[0])) s = '_' + s;
  if (s === '') s = 'file';
  if (enc.encode(s).length > MAX) {
    const dot = s.lastIndexOf('.');
    const ext = dot > 0 ? s.slice(dot) : '';
    let base = [...(dot > 0 ? s.slice(0, dot) : s)];
    while (base.length && enc.encode(base.join('') + ext).length > MAX) base.pop();
    s = base.join('') + ext;
  }
  const dot = s.lastIndexOf('.');
  if (dot > 0 && RUNNABLE.has(s.slice(dot + 1).toLowerCase())) s += '.download';
  return s;
}

const inputs = [
  'report.pdf', 'photo 1.JPG', '../../etc/passwd', '..\\..\\Windows\\system32\\cmd.exe', '/absolute/path.txt', 'C:\\Users\\x\\a.doc',
  '.bashrc', '...', '  spaced name.txt  ', 'trailing dot.', 'a:b*c?d"e<f>g|h.txt', 'tab\tand\nnewline.txt', 'nul.txt', 'CON', 'com1', 'LPT9.log',
  'conn.txt', 'setup.exe', 'Run Me.BAT', 'script.sh', 'archive.tar.gz', 'noextension', '', '   ', 'привет мир.txt', '日本語のファイル.pdf',
  'emoji 🚀.png', 'x'.repeat(200) + '.pdf', 'é'.repeat(100) + '.txt', '🚀'.repeat(60), 'a.exe.txt', 'a.txt.exe', '.exe', 'name.EXE.',
];
const vectors = inputs.map((input) => ({ input, expected: safeName(input) }));
for (const v of vectors) {
  if (enc.encode(v.expected).length > MAX + '.download'.length) throw new Error('too long: ' + v.input);
  if (/[\\/:*?"<>|\x00-\x1f\x7f]/.test(v.expected)) throw new Error('unsafe: ' + v.input);
}
if (process.argv[1] === new URL(import.meta.url).pathname) {
  writeFileSync(new URL('../tests/vectors/filename.json', import.meta.url), JSON.stringify({ maxBytes: MAX, vectors }, null, 2) + '\n');
  console.log('wrote tests/vectors/filename.json,', vectors.length, 'cases');
}
