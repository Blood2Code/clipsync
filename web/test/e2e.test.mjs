// End-to-end against a real server (skipped unless CLIPSYNC_E2E_SERVER is set), using the same modules as the page:
//   CLIPSYNC_E2E_SERVER=http://localhost:8080 npm test
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as hashwasm from 'hash-wasm';

globalThis.hashwasm = hashwasm;
const server = process.env.CLIPSYNC_E2E_SERVER;
const { deriveKeys, newAccount, unwrapKey, wrapKey, randomKey } = await import('../public/js/account.js');
const { importRaw, encrypt, decrypt } = await import('../public/js/crypto.js');

const call = async (method, path, token, body) => {
  const r = await fetch(server + path, {
    method,
    headers: { ...(token ? { Authorization: 'Bearer ' + token } : {}), ...(body ? { 'Content-Type': 'application/json' } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await r.text();
  return { status: r.status, body: text ? JSON.parse(text) : null };
};

async function signIn(username, password, kind) {
  const pre = (await call('GET', `/api/auth/prelogin?username=${username}`)).body;
  const { authKey, kek } = await deriveKeys(password, pre.salt, pre);
  const login = await call('POST', '/api/auth/login', null, { username, authKey, deviceName: kind + ' test', kind });
  assert.equal(login.status, 200, JSON.stringify(login.body));
  const me = (await call('GET', '/api/me', login.body.token)).body;
  const accountKey = await unwrapKey(kek, me.wrappedAccountKey);
  const groupKey = await importRaw(await unwrapKey(await importRaw(accountKey), me.group.wrappedKey));
  return { token: login.body.token, me, accountKey, groupKey };
}

test('two devices sign in with the password alone and read each other\'s clips', { skip: !server }, async () => {
  const username = 'e2e' + Math.random().toString(36).slice(2, 10);
  const password = 'a long e2e password 12345';
  const acc = await newAccount(password);
  const reg = await call('POST', '/api/auth/register', null, { username, ...acc.body, deviceName: 'Web', kind: 'web' });
  assert.equal(reg.status, 201, JSON.stringify(reg.body));

  const a = await signIn(username, password, 'windows');
  const b = await signIn(username, password, 'linux');
  assert.equal(a.me.group.id, b.me.group.id);

  const plain = "Windows → Linux: salom 🚀\nline 2";
  const id = crypto.randomUUID();
  const post = await call('POST', '/api/clips', a.token, { id, payload: await encrypt(a.groupKey, plain), createdAt: new Date().toISOString() });
  assert.equal(post.status, 201);
  const list = (await call('GET', '/api/clips', b.token)).body;
  assert.equal(list.length, 1);
  assert.ok(!list[0].payload.includes('salom'));
  assert.equal(await decrypt(b.groupKey, list[0].payload), plain);

  // a wrong password is refused and cannot unwrap anything
  const pre = (await call('GET', `/api/auth/prelogin?username=${username}`)).body;
  const wrong = await deriveKeys('some other password!', pre.salt, pre);
  assert.equal((await call('POST', '/api/auth/login', null, { username, authKey: wrong.authKey, deviceName: 'x', kind: 'web' })).status, 401);
});

test('a second group has its own key; a device moved there cannot read the first group', { skip: !server }, async () => {
  const username = 'e2g' + Math.random().toString(36).slice(2, 10);
  const password = 'another long password 12345';
  const acc = await newAccount(password);
  await call('POST', '/api/auth/register', null, { username, ...acc.body, deviceName: 'Web', kind: 'web' });
  const a = await signIn(username, password, 'mac');
  const b = await signIn(username, password, 'android');

  const newGroupKey = randomKey();
  const created = await call('POST', '/api/groups', a.token, { name: 'Work', wrappedKey: await wrapKey(await importRaw(a.accountKey), newGroupKey) });
  assert.equal(created.status, 201);
  assert.equal((await call('PUT', `/api/devices/${b.me.deviceId}/group`, a.token, { groupId: created.body.id })).status, 200);

  const me = (await call('GET', '/api/me', b.token)).body;
  assert.equal(me.group.name, 'Work');
  const workKey = await importRaw(await unwrapKey(await importRaw(b.accountKey), me.group.wrappedKey));

  await call('POST', '/api/clips', a.token, { id: crypto.randomUUID(), payload: await encrypt(a.groupKey, 'home secret'), createdAt: new Date().toISOString() });
  assert.equal((await call('GET', '/api/clips', b.token)).body.length, 0);
  await call('POST', '/api/clips', b.token, { id: crypto.randomUUID(), payload: await encrypt(workKey, 'work only'), createdAt: new Date().toISOString() });
  assert.equal((await call('GET', '/api/clips', a.token)).body.length, 1);
  const stillHome = (await call('GET', '/api/clips', a.token)).body;
  assert.equal(await decrypt(a.groupKey, stillHome[0].payload), 'home secret');
});
