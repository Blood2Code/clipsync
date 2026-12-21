// End to end against a real server (skipped unless CLIPSYNC_E2E_SERVER is set):
//   CLIPSYNC_E2E_SERVER=http://localhost:8080 npm test
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ClipSync } from '../dist/index.js';

const server = process.env.CLIPSYNC_E2E_SERVER;
const rnd = () => Math.random().toString(36).slice(2, 10);
const until = async (cond, ms = 8000) => { const t = Date.now(); while (!cond()) { if (Date.now() - t > ms) throw new Error('timeout'); await new Promise((r) => setTimeout(r, 50)); } };

test('register, second device by password, text, file, live updates, pairing, sign out', { skip: !server }, async () => {
  const username = 'sdk' + rnd();
  const password = 'a long sdk test password 123';

  const a = await ClipSync.register({ server, username, password, deviceName: 'SDK A' });
  const b = await ClipSync.signIn({ server, username, password, deviceName: 'SDK B' });

  // live: B listens, A sends
  const got = [];
  const states = [];
  const sub = b.subscribe({ onClip: (c) => got.push(c), onState: (s) => states.push(s) });
  await until(() => states.includes('live'));

  await a.sendText('hello from A');
  await until(() => got.length === 1);
  assert.deepEqual(got[0].content, { kind: 'text', text: 'hello from A' });
  assert.equal(got[0].deviceId !== null, true);

  // files: encrypted before upload, the same bytes come back
  const bytes = Uint8Array.from({ length: 70_000 }, (_, i) => (i * 31) % 256);
  await a.sendFile(bytes, { name: '../../evil.sh', mime: 'application/x-sh' });
  await until(() => got.length === 2);
  assert.equal(got[1].content.kind, 'file');
  assert.equal(ClipSync.safeFileName(got[1]), '_.._evil.sh.download'); // the sender's name is never trusted
  assert.deepEqual(await b.download(got[1]), bytes);

  // history decrypts too, newest first
  const recent = await b.recent(10);
  assert.equal(recent[0].content.kind, 'file');
  assert.equal(recent[1].content.text, 'hello from A');
  sub.close();

  // pairing: a third device joins without a password and reads the same history
  const { uri } = await a.createPairingUri();
  const c = await ClipSync.pair(uri, 'SDK C');
  assert.equal((await c.recent(10)).length, 2);
  await assert.rejects(() => ClipSync.pair(uri, 'SDK C again'), /./, 'the link is single-use');

  // a stored session continues
  const again = ClipSync.fromSession(JSON.parse(JSON.stringify(c.toSession())));
  await again.sendText('from a restored session');
  assert.equal((await a.recent(1))[0].content.text, 'from a restored session');

  // a wrong password is refused, a removed device loses access
  await assert.rejects(() => ClipSync.signIn({ server, username, password: 'wrong wrong wrong 1234', deviceName: 'X' }), (e) => e.status === 401 || e.status === 403 || e.status === 400);
  await c.signOut();
  await assert.rejects(() => c.recent(1), (e) => e.unauthorized);
});
