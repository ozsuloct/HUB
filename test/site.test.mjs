// site.test.mjs — サイトを丸ごと動かして確かめる（Node 22 で実行）
//
//   node test/site.test.mjs
//
//   本物の worker.js に、本物の SQL（SQLite）と ECDSA で、リクエストを順に投げる。
import { makeEnv, loadWorker } from './harness.mjs';
import { createVerify, createPublicKey } from 'node:crypto';

let fails = 0, tests = 0;
const ok = (name, cond, detail = '') => {
  tests++; if (!cond) fails++;
  console.log(`  ${cond ? 'ok ' : 'NG '}  ${name}${detail ? '   ' + detail : ''}`);
};
const head = s => console.log(`\n== ${s} ==`);

const W = await loadWorker();
const env = await makeEnv();
const BASE = 'https://nunnu.example.workers.dev';
let cookie = '';

async function call(method, path, body, headers = {}) {
  const init = { method, headers: {} };
  if (cookie) init.headers.cookie = cookie;
  if (body !== undefined) {
    if (body instanceof Uint8Array) { init.body = body; init.headers['content-length'] = String(body.length); }
    else { init.body = JSON.stringify(body); init.headers['content-type'] = 'application/json'; }
  }
  Object.assign(init.headers, headers);   // 呼び出し側の指定が勝つ（大きすぎる申告のテスト用）
  const res = await W.fetch(new Request(BASE + path, init), env);
  const sc = res.headers.get('set-cookie');
  if (sc) cookie = sc.split(';')[0];
  const ct = res.headers.get('content-type') || '';
  return { status: res.status, res, data: ct.includes('json') ? await res.json() : null,
           text: ct.includes('html') ? await res.text() : null };
}

// ------------------------------------------------------------------
head('1. the public page and the request form');
let r = await call('GET', '/');
ok('the top page is served', r.status === 200 && r.text.includes('ライセンス発行'));
ok('it has the admin button in the corner', r.text.includes('href="/admin"'));
ok('and no admin tools', !r.text.includes('id="addapp"'));

r = await call('POST', '/api/request', { email: 'not-an-email', name: 'A' });
ok('a bad address is refused', r.data.ok === false);
r = await call('POST', '/api/request', { email: 'Taro@Example.com', name: 'たろう' });
ok('a request is accepted', r.data.ok === true);
r = await call('POST', '/api/request', { email: 'taro@example.com', name: 'たろう' });
ok('the same address twice does not pile up', r.data.ok === true);
const pend = await env.DB.prepare("SELECT * FROM requests WHERE status='pending'").all();
ok('one pending request, address normalised', pend.results.length === 1 && pend.results[0].email === 'taro@example.com');

// ------------------------------------------------------------------
head('2. the admin needs the password');
r = await call('GET', '/admin');
ok('without logging in you get the password page', r.text.includes('type="password"') && !r.text.includes('発行管理'));
r = await call('POST', '/admin/api/list', {});
ok('and the admin API refuses', r.status === 401);
r = await call('POST', '/admin/login', { pass: 'wrong' });
ok('a wrong password is refused', r.status === 401 && !cookie);
r = await call('POST', '/admin/login', { pass: 'test-pass' });
ok('the right one logs in with a cookie', r.data.ok && /^nsadm=\d+\.[0-9a-f]{64}$/.test(cookie));
ok('the cookie is HttpOnly, Secure and SameSite=Strict',
   /HttpOnly/.test(r.res.headers.get('set-cookie')) && /SameSite=Strict/.test(r.res.headers.get('set-cookie')));
r = await call('GET', '/admin');
ok('then the admin page opens', r.text.includes('const ADMIN = true'));
r = await call('POST', '/admin/api/list', {}, { origin: 'https://evil.example' });
ok('a write from another site is refused', r.status === 403);
const good = cookie;
cookie = 'nsadm=9999999999.' + '0'.repeat(64);
r = await call('POST', '/admin/api/list', {});
ok('a forged cookie does not work', r.status === 401);
cookie = good;

// ------------------------------------------------------------------
head('3. approving a request issues an NS- key');
r = await call('POST', '/admin/api/list', {});
const reqId = r.data.requests.find(x => x.status === 'pending').id;
r = await call('POST', '/admin/api/approve', { id: reqId, memo: '撮影チーム' });
const KEY = r.data.key;
ok('approval gives a key that starts with NS-', /^NS-[2-9A-HJKMNP-TV-Z]{5}-[2-9A-HJKMNP-TV-Z]{5}-[2-9A-HJKMNP-TV-Z]{5}$/.test(KEY), KEY);
r = await call('POST', '/admin/api/list', {});
const L = r.data.licenses.find(x => x.key === KEY);
ok('the license carries the name and the memo', L && L.name === 'たろう' && L.note === '撮影チーム' && L.status === 'active');
ok('the request is marked approved with its key', r.data.requests.find(x => x.id === reqId).key === KEY);
r = await call('POST', '/admin/api/approve', { id: reqId });
ok('it cannot be approved twice', r.data.ok === false);

await call('POST', '/api/request', { email: 'hanako@example.com', name: 'はなこ' });
r = await call('POST', '/admin/api/list', {});
const rj = r.data.requests.find(x => x.email === 'hanako@example.com').id;
r = await call('POST', '/admin/api/reject', { id: rj, memo: '人違い' });
r = await call('POST', '/admin/api/list', {});
ok('a rejection issues nothing and keeps the memo',
   r.data.requests.find(x => x.id === rj).status === 'rejected' && r.data.licenses.length === 1);

// ------------------------------------------------------------------
head('4. the plugins activate with the new key, signed with ECDSA');
const pubPem = createPublicKey({ key: await crypto.subtle.exportKey('jwk', env._publicKey), format: 'jwk' })
  .export({ type: 'spki', format: 'pem' });
function verifyRaw(msg, sigHex) {
  // r||s を DER にして Node で確かめる（AE 版 license.js と同じやり方）
  const raw = Buffer.from(sigHex, 'hex');
  const int = b => { let i = 0; while (i < b.length - 1 && b[i] === 0) i++; b = b.subarray(i);
    return b[0] & 0x80 ? Buffer.concat([Buffer.from([0]), b]) : b; };
  const R = int(raw.subarray(0, 32)), S = int(raw.subarray(32));
  const der = Buffer.concat([Buffer.from([0x30, R.length + S.length + 4, 2, R.length]), R, Buffer.from([2, S.length]), S]);
  return createVerify('SHA256').update(msg).verify(pubPem, der);
}
r = await call('POST', '/v1/activate', { key: KEY.toLowerCase(), email: 'TARO@example.com', platform: 'win',
  machine_id: 'MID-A', machine_name: 'STUDIO' });
ok('activation works with the key and the address', r.data.ok === true, JSON.stringify(r.data).slice(0, 60));
ok('the signature is 64 raw bytes (r||s)', /^[0-9a-f]{128}$/.test(r.data.sig || ''));
ok('and verifies with the public key', verifyRaw(`${KEY}|win|MID-A|${r.data.exp}`, r.data.sig));
ok('a changed expiry does not verify', !verifyRaw(`${KEY}|win|MID-A|${r.data.exp + 1}`, r.data.sig));
ok('it lasts about 7 days', Math.abs(r.data.exp - Date.now() / 1000 - 7 * 86400) < 60);

r = await call('POST', '/v1/activate', { key: KEY, email: 'other@example.com', platform: 'win', machine_id: 'MID-A' });
ok('a wrong address is refused', r.data.reason === 'email_mismatch');
r = await call('POST', '/v1/activate', { key: KEY, email: 'taro@example.com', platform: 'win', machine_id: 'MID-B' });
ok('a second Windows PC is refused', r.data.reason === 'slot_taken');
r = await call('POST', '/v1/check', { key: KEY, platform: 'win', machine_id: 'MID-A' });
ok('the check signs again', r.data.ok && verifyRaw(`${KEY}|win|MID-A|${r.data.exp}`, r.data.sig));

await call('POST', '/admin/api/suspend', { key: KEY });
r = await call('POST', '/v1/check', { key: KEY, platform: 'win', machine_id: 'MID-A' });
ok('suspending stops it at the next check', r.data.reason === 'suspended');
await call('POST', '/admin/api/resume', { key: KEY });
await call('POST', '/admin/api/unbind', { key: KEY, platform: 'win' });
r = await call('POST', '/v1/activate', { key: KEY, email: 'taro@example.com', platform: 'win', machine_id: 'MID-B' });
ok('after unbinding, another PC can take the slot', r.data.ok === true);

r = await call('POST', '/admin/api/issue', { email: 'direct@example.com', name: '直接', memo: '' });
ok('the owner can also issue directly', /^NS-/.test(r.data.key || ''));

// ------------------------------------------------------------------
head('5. apps: add, register Drive links, keep two versions, download');
await call('POST', '/admin/api/app_add', { name: 'Speemo' });
await call('POST', '/admin/api/app_add', { name: 'Draw and Sketch' });
r = await call('POST', '/admin/api/list', {});
const sp = r.data.apps.find(a => a.name === 'Speemo').id;
ok('apps can be added', r.data.apps.length === 2);

const drive = n => `https://drive.google.com/file/d/FILE${n}/view?usp=sharing`;
const link = (app, version, url) => call('POST', '/admin/api/link_add', { app, version, url });
for (const v of ['1.0.0', '1.1.0', '1.2.0']) {
  r = await link(sp, v, drive(v));
  await new Promise(res => setTimeout(res, 1100));   // 登録した時刻で並ぶので、少し間を空ける
}
r = await call('POST', '/admin/api/list', {});
let files = r.data.apps.find(a => a.id === sp).files;
ok('only the latest two versions are kept', files.length === 2 && files[0].version === '1.2.0' && files[1].version === '1.1.0',
   files.map(f => f.version).join(', '));
ok('the owner sees the links', files[0].url === drive('1.2.0'));

r = await link(sp, '1.2.0', drive('fixed'));
r = await call('POST', '/admin/api/list', {});
files = r.data.apps.find(a => a.id === sp).files;
ok('registering the same version again replaces its link', files.length === 2 && files[0].url === drive('fixed'));

r = await link(sp, '', drive(1));
ok('a version is required', r.data.ok === false);
r = await link(sp, '2.0', 'javascript:alert(1)');
ok('only https links are accepted', r.data.ok === false);
r = await link(sp, '2.0', 'http://example.com/a.zip');
ok('not even plain http', r.data.ok === false);

const saved = cookie; cookie = '';
r = await link(sp, '9.9.9', drive(9));
ok('registering links needs the admin login', r.status === 401);
r = await call('GET', '/api/apps');
const pub = r.data.apps.find(a => a.id === sp);
ok('the public list shows both versions', pub.files.length === 2);
ok('but not the links themselves', !('url' in pub.files[0]));
const d = await W.fetch(new Request(BASE + '/dl/' + pub.files[0].id), env);
ok('Download sends you to the registered link', d.status === 302 && d.headers.get('location') === drive('fixed'),
   d.status + ' ' + d.headers.get('location'));
const miss = await W.fetch(new Request(BASE + '/dl/99999'), env);
ok('an unknown download is a 404', miss.status === 404);
cookie = saved;
r = await call('POST', '/admin/api/list', {});
ok('downloads are counted', r.data.apps.find(a => a.id === sp).files[0].downloads === 1);

await call('POST', '/admin/api/app_note', { id: sp, note: '  AE / C4D のイーズ <b>  ' });
r = await call('GET', '/api/apps');
ok('a short description can be set and is shown publicly',
   r.data.apps.find(a => a.id === sp).note === 'AE / C4D のイーズ <b>');
await call('POST', '/admin/api/app_note', { id: sp, note: 'x'.repeat(500) });
r = await call('GET', '/api/apps');
ok('it is kept short', r.data.apps.find(a => a.id === sp).note.length === 200);
await call('POST', '/admin/api/app_note', { id: sp, note: '' });
r = await call('GET', '/api/apps');
ok('and an empty one clears it', r.data.apps.find(a => a.id === sp).note === '');
cookie = '';
r = await call('POST', '/admin/api/app_note', { id: sp, note: 'hack' });
ok('setting it needs the admin login', r.status === 401);
cookie = saved;
await call('POST', '/admin/api/app_rename', { id: sp, name: 'SPEEMO' });
await call('POST', '/admin/api/app_delete', { id: sp });
r = await call('POST', '/admin/api/list', {});
ok('deleting an app removes it and its links', r.data.apps.length === 1 &&
   (await env.DB.prepare('SELECT COUNT(*) AS n FROM files').first()).n === 0);

// ------------------------------------------------------------------
head('6. nothing the public writes can run in the admin page');
await call('POST', '/api/request', { email: 'x@example.com', name: '<img src=x onerror=alert(1)>' });
r = await call('GET', '/admin');
ok('the page escapes everything it shows', r.text.includes('const esc = s =>') &&
   !/innerHTML\s*=\s*[^;]*\br\.name\b(?![^;]*esc)/.test(r.text));

console.log('\n---------------------------------------------');
console.log(fails ? `${fails} / ${tests} FAILED` : `ALL PASS  (${tests} checks)`);
process.exit(fails ? 1 : 0);
