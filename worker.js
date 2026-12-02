// ===================================================================
//  nunnu — ライセンスと配布のサイト（Cloudflare Worker 1 枚）
// ===================================================================
//
//   1 つのサイトで全部やる。
//     ユーザー   /           ライセンスの申請 + アプリのダウンロード
//     オーナー   /admin      申請の承認 / 拒否、ライセンス管理、zip のアップロード
//     プラグイン /v1/...     アクティベートと照合（Draw and Sketch / Speemo ほか）
//
//   つなぐもの（setup.ps1 が全部やる）
//     DB          D1 データベース（台帳）
//     FILES       R2 バケット（配布する zip）
//     ADMIN_PASS  管理画面のパスワード
//     SIGN_KEY    応答に署名する «秘密鍵»（ECDSA P-256 の JWK）
//
//   ★署名は公開鍵方式。秘密鍵はこの Worker の中にしか無い。
//     プラグインに入っているのは «確かめる» ための公開鍵だけなので、
//     プラグインのコードを公開しても、署名（＝ライセンスの控え）は作れない。
//
//   ★«完全に破れない» ものではない。
//     プラグインのコードを書き換えれば照合そのものは外せる。
//     目的は «誰に許可したかの台帳» と «止めたいときに止められる» こと。
// ===================================================================

const OFFLINE_GRACE_SEC = 7 * 24 * 60 * 60;    // 署名の有効期限（＝オフラインで使える日数）
const KEEP_VERSIONS = 2;                        // アプリごとに残す版（最新と 1 つ前）
const STORAGE_CAP = 9.5 * 1024 ** 3;            // R2 の無料枠 10GB を超えないように
const MAX_UPLOAD = 95 * 1024 ** 2;              // Worker が受け取れる本文は 100MB まで
const ADMIN_TTL = 12 * 60 * 60;                 // 管理画面のログインが続く時間
const KEY_ALPHABET = '23456789ABCDEFGHJKMNPQRSTVWXYZ';   // 読み間違えやすい I L O U 0 1 を外す

// -------------------------------------------------------------------
//  小道具
// -------------------------------------------------------------------
const now = () => Math.floor(Date.now() / 1000);

const json = (obj, status = 200, headers = {}) =>
  new Response(JSON.stringify(obj), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', ...headers },
  });

const html = (body, status = 200, headers = {}) =>
  new Response(body, {
    status,
    headers: { 'content-type': 'text/html; charset=utf-8', ...headers },
  });

const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');

function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

function makeKey() {
  const r = new Uint8Array(15);
  crypto.getRandomValues(r);
  const part = i => [...r.slice(i * 5, i * 5 + 5)]
    .map(b => KEY_ALPHABET[b % KEY_ALPHABET.length]).join('');
  return `NS-${part(0)}-${part(1)}-${part(2)}`;
}

const normKey = s => String(s || '').trim().toUpperCase();
const normEmail = s => String(s || '').trim().toLowerCase();
const isEmail = s => /^[^\s@]{1,64}@[^\s@]{1,190}\.[^\s@]{2,24}$/.test(s);

async function logEvent(env, key, kind, detail) {
  try {
    await env.DB.prepare('INSERT INTO events (at, key, kind, detail) VALUES (?, ?, ?, ?)')
      .bind(now(), key || null, kind, detail || null).run();
  } catch (e) { /* 記録に失敗しても本筋は止めない */ }
}

// -------------------------------------------------------------------
//  署名（ECDSA P-256 / SHA-256）
// -------------------------------------------------------------------
//   返す署名は r||s の 64 バイトを 16 進にしたもの（128 文字）。
//   プラグイン側（BCrypt / Node / Python）はこの形をそのまま確かめる
let signKeyCache = null;

async function signKey(env) {
  if (!signKeyCache) {
    const jwk = JSON.parse(env.SIGN_KEY);
    signKeyCache = await crypto.subtle.importKey(
      'jwk', jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  }
  return signKeyCache;
}

async function signedOk(env, key, platform, mid) {
  const exp = now() + OFFLINE_GRACE_SEC;
  const msg = `${key}|${platform}|${mid}|${exp}`;
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' },
    await signKey(env), new TextEncoder().encode(msg));
  return { ok: true, exp, sig: hex(sig) };
}

// -------------------------------------------------------------------
//  プラグインが呼ぶ API
// -------------------------------------------------------------------

//   初回のアクティベート  body: { key, email, platform, machine_id, machine_name }
async function apiActivate(req, env) {
  let b;
  try { b = await req.json(); } catch { return json({ ok: false, reason: 'bad_request' }, 400); }

  const key = normKey(b.key);
  const email = normEmail(b.email);
  const platform = String(b.platform || '').trim().toLowerCase();
  const mid = String(b.machine_id || '').trim();
  const mname = String(b.machine_name || '').slice(0, 80);

  if (!key || !email || !mid) return json({ ok: false, reason: 'missing_fields' }, 400);
  if (platform !== 'win' && platform !== 'mac') return json({ ok: false, reason: 'bad_platform' }, 400);

  const lic = await env.DB.prepare('SELECT * FROM licenses WHERE key = ?').bind(key).first();
  if (!lic) {
    await logEvent(env, key, 'denied', 'no such key');
    return json({ ok: false, reason: 'unknown_key' });
  }
  //   キーだけが漏れても «誰のものか» が合わないと通らない
  if (lic.email.toLowerCase() !== email) {
    await logEvent(env, key, 'denied', 'email mismatch');
    return json({ ok: false, reason: 'email_mismatch' });
  }
  if (lic.status !== 'active') {
    await logEvent(env, key, 'denied', 'suspended');
    return json({ ok: false, reason: 'suspended' });
  }

  //   UNIQUE(key, platform) が «Win 1 台 / Mac 1 台» の正体
  const slot = await env.DB.prepare('SELECT * FROM machines WHERE key = ? AND platform = ?')
    .bind(key, platform).first();
  if (slot && slot.machine_id !== mid) {
    await logEvent(env, key, 'denied', `slot taken (${platform})`);
    return json({ ok: false, reason: 'slot_taken', registered: slot.name || '' });
  }

  const t = now();
  if (slot) {
    await env.DB.prepare('UPDATE machines SET last_seen = ?, name = ? WHERE id = ?')
      .bind(t, mname, slot.id).run();
  } else {
    await env.DB.prepare('INSERT INTO machines (key, platform, machine_id, name, first_seen, last_seen) ' +
      'VALUES (?, ?, ?, ?, ?, ?)').bind(key, platform, mid, mname, t, t).run();
  }
  await env.DB.prepare('UPDATE licenses SET last_seen = ? WHERE key = ?').bind(t, key).run();
  await logEvent(env, key, 'activate', `${platform} ${mname}`);
  return json(await signedOk(env, key, platform, mid));
}

//   2 回目以降の照合  body: { key, platform, machine_id }
async function apiCheck(req, env) {
  let b;
  try { b = await req.json(); } catch { return json({ ok: false, reason: 'bad_request' }, 400); }

  const key = normKey(b.key);
  const platform = String(b.platform || '').trim().toLowerCase();
  const mid = String(b.machine_id || '').trim();
  if (!key || !mid) return json({ ok: false, reason: 'missing_fields' }, 400);

  const lic = await env.DB.prepare('SELECT * FROM licenses WHERE key = ?').bind(key).first();
  if (!lic) return json({ ok: false, reason: 'unknown_key' });
  if (lic.status !== 'active') {
    await logEvent(env, key, 'denied', 'suspended');
    return json({ ok: false, reason: 'suspended' });
  }
  const slot = await env.DB.prepare('SELECT * FROM machines WHERE key = ? AND platform = ?')
    .bind(key, platform).first();
  if (!slot) return json({ ok: false, reason: 'not_registered' });
  if (slot.machine_id !== mid) {
    await logEvent(env, key, 'denied', 'machine mismatch');
    return json({ ok: false, reason: 'machine_mismatch' });
  }

  const t = now();
  await env.DB.prepare('UPDATE machines SET last_seen = ? WHERE id = ?').bind(t, slot.id).run();
  await env.DB.prepare('UPDATE licenses SET last_seen = ? WHERE key = ?').bind(t, key).run();
  return json(await signedOk(env, key, platform, mid));
}

// -------------------------------------------------------------------
//  ユーザー向け
// -------------------------------------------------------------------

//   アプリの一覧（各アプリの最新 2 版）。ページの下半分と、
//   プラグインの «新しい版があります» の確認に使う
async function listApps(env, withAll) {
  const apps = (await env.DB.prepare('SELECT * FROM apps ORDER BY sort, id').all()).results || [];
  const files = (await env.DB.prepare('SELECT * FROM files ORDER BY uploaded_at DESC, id DESC').all()).results || [];
  return apps.map(a => {
    const fs = files.filter(f => f.app_id === a.id);
    return {
      id: a.id, name: a.name, note: a.note || '',
      files: (withAll ? fs : fs.slice(0, KEEP_VERSIONS)).map(f => ({
        id: f.id, version: f.version, filename: f.filename, size: f.size, uploaded_at: f.uploaded_at,
      })),
    };
  });
}

//   ライセンスの申請  body: { email, name }
async function apiRequest(req, env) {
  let b;
  try { b = await req.json(); } catch { return json({ ok: false, msg: '送信できませんでした' }, 400); }
  const email = normEmail(b.email);
  const name = String(b.name || '').trim().slice(0, 60);
  if (!isEmail(email)) return json({ ok: false, msg: 'メールアドレスを確かめてください' });
  if (!name) return json({ ok: false, msg: '名前を入れてください' });

  //   同じアドレスで申請中のものがあれば重ねない
  const dup = await env.DB.prepare("SELECT id FROM requests WHERE email = ? AND status = 'pending'")
    .bind(email).first();
  if (dup) return json({ ok: true, msg: '申請を受け付けています。承認されたらお知らせします' });

  //   いたずらで台帳が埋まらないように
  const cnt = await env.DB.prepare("SELECT COUNT(*) AS n FROM requests WHERE status = 'pending'").first();
  if (cnt && cnt.n >= 300) return json({ ok: false, msg: 'ただいま申請を受け付けていません' });

  await env.DB.prepare("INSERT INTO requests (email, name, created_at, status) VALUES (?, ?, ?, 'pending')")
    .bind(email, name, now()).run();
  await logEvent(env, null, 'request', `${name} <${email}>`);
  return json({ ok: true, msg: '申請しました。承認されたらお知らせします' });
}

//   ダウンロード（だれでも。使えるかどうかはライセンスで決まる）
async function download(env, id) {
  const f = await env.DB.prepare('SELECT * FROM files WHERE id = ?').bind(id).first();
  if (!f) return new Response('見つかりません', { status: 404 });
  const obj = await env.FILES.get(f.r2_key);
  if (!obj) return new Response('見つかりません', { status: 404 });
  await env.DB.prepare('UPDATE files SET downloads = downloads + 1 WHERE id = ?').bind(id).run();
  return new Response(obj.body, {
    headers: {
      'content-type': 'application/zip',
      'content-length': String(f.size),
      'content-disposition': `attachment; filename*=UTF-8''${encodeURIComponent(f.filename)}`,
      'cache-control': 'no-store',
    },
  });
}

// -------------------------------------------------------------------
//  管理画面のログイン（クッキー）
// -------------------------------------------------------------------
//   中身は «期限.署名»。署名は ADMIN_PASS を鍵にした HMAC なので、
//   パスワードを変えれば全部のログインが切れる
async function adminMac(env, msg) {
  const k = await crypto.subtle.importKey('raw', new TextEncoder().encode(env.ADMIN_PASS),
    { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return hex(await crypto.subtle.sign('HMAC', k, new TextEncoder().encode(msg)));
}

async function isAdmin(req, env) {
  if (!env.ADMIN_PASS) return false;
  const c = req.headers.get('cookie') || '';
  const m = /(?:^|;\s*)nsadm=(\d+)\.([0-9a-f]{64})/.exec(c);
  if (!m || Number(m[1]) < now()) return false;
  return safeEqual(m[2], await adminMac(env, 'adm|' + m[1]));
}

async function adminLogin(req, env) {
  const b = await req.json().catch(() => ({}));
  if (!env.ADMIN_PASS || !safeEqual(String(b.pass || ''), env.ADMIN_PASS)) {
    await logEvent(env, null, 'admin', 'login failed');
    return json({ ok: false, msg: 'パスワードが違います' }, 401);
  }
  const exp = now() + ADMIN_TTL;
  const v = `${exp}.${await adminMac(env, 'adm|' + exp)}`;
  return json({ ok: true }, 200, {
    'set-cookie': `nsadm=${v}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${ADMIN_TTL}`,
  });
}

const logoutCookie = { 'set-cookie': 'nsadm=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0' };

// -------------------------------------------------------------------
//  管理画面の API
// -------------------------------------------------------------------
async function deleteFile(env, f) {
  try { await env.FILES.delete(f.r2_key); } catch (e) {}
  await env.DB.prepare('DELETE FROM files WHERE id = ?').bind(f.id).run();
}

//   最新 KEEP_VERSIONS 版より古いものを消す
async function prune(env, appId) {
  const fs = (await env.DB.prepare('SELECT * FROM files WHERE app_id = ? ORDER BY uploaded_at DESC, id DESC')
    .bind(appId).all()).results || [];
  for (const f of fs.slice(KEEP_VERSIONS)) await deleteFile(env, f);
  return Math.max(0, fs.length - KEEP_VERSIONS);
}

async function storageUsed(env) {
  const r = await env.DB.prepare('SELECT COALESCE(SUM(size), 0) AS n FROM files').first();
  return r ? r.n : 0;
}

//   zip のアップロード。本文がそのままファイル（multipart にしない。
//   大きいファイルでも Worker が丸ごと抱え込まずに R2 へ流せる）
async function adminUpload(req, env, url) {
  const appId = Number(url.searchParams.get('app'));
  const version = String(url.searchParams.get('version') || '').trim().slice(0, 40);
  const filename = String(url.searchParams.get('filename') || '').trim().slice(0, 120)
    .replace(/[\\/:*?"<>|]/g, '_');
  const size = Number(req.headers.get('content-length') || 0);

  const app = await env.DB.prepare('SELECT * FROM apps WHERE id = ?').bind(appId).first();
  if (!app) return json({ ok: false, msg: 'アプリが見つかりません' }, 400);
  if (!version) return json({ ok: false, msg: 'バージョンを入れてください' }, 400);
  if (!filename) return json({ ok: false, msg: 'ファイル名がありません' }, 400);
  if (!(size > 0)) return json({ ok: false, msg: 'ファイルが空です' }, 400);
  if (size > MAX_UPLOAD) return json({ ok: false, msg: '1 ファイル 95MB までです' }, 413);

  //   同じ版を上げ直したら置き換える
  const same = await env.DB.prepare('SELECT * FROM files WHERE app_id = ? AND version = ?')
    .bind(appId, version).first();
  const freed = same ? same.size : 0;
  if ((await storageUsed(env)) - freed + size > STORAGE_CAP) {
    return json({ ok: false, msg: '保存容量（10GB の無料枠）を超えるので上げられません' }, 413);
  }

  const r2key = `apps/${appId}/${now()}-${crypto.randomUUID()}/${filename}`;
  await env.FILES.put(r2key, req.body, { httpMetadata: { contentType: 'application/zip' } });
  if (same) await deleteFile(env, same);

  await env.DB.prepare('INSERT INTO files (app_id, version, filename, r2_key, size, uploaded_at, downloads) ' +
    'VALUES (?, ?, ?, ?, ?, ?, 0)').bind(appId, version, filename, r2key, size, now()).run();
  const removed = await prune(env, appId);
  await logEvent(env, null, 'admin', `upload ${app.name} ${version} (${size} bytes)`);
  return json({ ok: true, removed });
}

async function adminApi(req, env, action) {
  const t = now();

  if (action === 'list') {
    const q = s => env.DB.prepare(s).all().then(r => r.results || []);
    return json({
      requests: await q('SELECT * FROM requests ORDER BY (status = \'pending\') DESC, created_at DESC LIMIT 200'),
      licenses: await q('SELECT * FROM licenses ORDER BY created_at DESC'),
      machines: await q('SELECT * FROM machines'),
      apps: await listApps(env, true),
      used: await storageUsed(env), cap: STORAGE_CAP,
    });
  }

  const b = await req.json().catch(() => ({}));

  // ---- 申請 ----
  if (action === 'approve' || action === 'reject') {
    const r = await env.DB.prepare('SELECT * FROM requests WHERE id = ?').bind(Number(b.id)).first();
    if (!r) return json({ ok: false, msg: '申請が見つかりません' }, 400);
    if (r.status !== 'pending') return json({ ok: false, msg: 'もう処理済みです' }, 400);
    const memo = String(b.memo || '').trim().slice(0, 200);
    if (action === 'reject') {
      await env.DB.prepare("UPDATE requests SET status = 'rejected', memo = ?, decided_at = ? WHERE id = ?")
        .bind(memo, t, r.id).run();
      await logEvent(env, null, 'admin', `rejected ${r.email}`);
      return json({ ok: true });
    }
    const key = makeKey();
    await env.DB.prepare("INSERT INTO licenses (key, email, name, note, status, created_at) VALUES (?, ?, ?, ?, 'active', ?)")
      .bind(key, r.email, r.name, memo, t).run();
    await env.DB.prepare("UPDATE requests SET status = 'approved', memo = ?, key = ?, decided_at = ? WHERE id = ?")
      .bind(memo, key, t, r.id).run();
    await logEvent(env, key, 'admin', `approved ${r.email}`);
    return json({ ok: true, key });
  }
  if (action === 'request_delete') {
    await env.DB.prepare('DELETE FROM requests WHERE id = ?').bind(Number(b.id)).run();
    return json({ ok: true });
  }

  // ---- ライセンス ----
  if (action === 'issue') {
    //   申請を通さずに直接発行（手渡しの相手が決まっているとき）
    const email = normEmail(b.email);
    if (!isEmail(email)) return json({ ok: false, msg: 'メールアドレスを確かめてください' }, 400);
    const key = makeKey();
    await env.DB.prepare("INSERT INTO licenses (key, email, name, note, status, created_at) VALUES (?, ?, ?, ?, 'active', ?)")
      .bind(key, email, String(b.name || '').trim().slice(0, 60), String(b.memo || '').trim().slice(0, 200), t).run();
    await logEvent(env, key, 'admin', `issued for ${email}`);
    return json({ ok: true, key });
  }

  // ---- アプリ ----
  if (action === 'app_add') {
    const name = String(b.name || '').trim().slice(0, 60);
    if (!name) return json({ ok: false, msg: '名前を入れてください' }, 400);
    const mx = await env.DB.prepare('SELECT COALESCE(MAX(sort), 0) AS n FROM apps').first();
    await env.DB.prepare('INSERT INTO apps (name, sort, created_at) VALUES (?, ?, ?)')
      .bind(name, (mx ? mx.n : 0) + 1, t).run();
    return json({ ok: true });
  }
  if (action === 'app_rename') {
    const name = String(b.name || '').trim().slice(0, 60);
    if (!name) return json({ ok: false, msg: '名前を入れてください' }, 400);
    await env.DB.prepare('UPDATE apps SET name = ? WHERE id = ?').bind(name, Number(b.id)).run();
    return json({ ok: true });
  }
  if (action === 'app_delete') {
    const id = Number(b.id);
    const fs = (await env.DB.prepare('SELECT * FROM files WHERE app_id = ?').bind(id).all()).results || [];
    for (const f of fs) await deleteFile(env, f);
    await env.DB.prepare('DELETE FROM apps WHERE id = ?').bind(id).run();
    await logEvent(env, null, 'admin', `app deleted ${id}`);
    return json({ ok: true });
  }
  if (action === 'file_delete') {
    const f = await env.DB.prepare('SELECT * FROM files WHERE id = ?').bind(Number(b.id)).first();
    if (f) await deleteFile(env, f);
    return json({ ok: true });
  }

  // ---- キー単位の操作 ----
  const key = normKey(b.key);
  if (!key) return json({ ok: false, msg: 'key required' }, 400);

  if (action === 'suspend' || action === 'resume') {
    const st = (action === 'suspend') ? 'suspended' : 'active';
    await env.DB.prepare('UPDATE licenses SET status = ? WHERE key = ?').bind(st, key).run();
    await logEvent(env, key, 'admin', st);
    return json({ ok: true });
  }
  if (action === 'note') {
    await env.DB.prepare('UPDATE licenses SET note = ? WHERE key = ?')
      .bind(String(b.note || '').trim().slice(0, 200), key).run();
    return json({ ok: true });
  }
  if (action === 'unbind') {
    const platform = String(b.platform || '').trim().toLowerCase();
    if (platform) {
      await env.DB.prepare('DELETE FROM machines WHERE key = ? AND platform = ?').bind(key, platform).run();
    } else {
      await env.DB.prepare('DELETE FROM machines WHERE key = ?').bind(key).run();
    }
    await logEvent(env, key, 'admin', `unbind ${platform || 'all'}`);
    return json({ ok: true });
  }
  if (action === 'delete') {
    await env.DB.prepare('DELETE FROM machines WHERE key = ?').bind(key).run();
    await env.DB.prepare('DELETE FROM licenses WHERE key = ?').bind(key).run();
    await logEvent(env, key, 'admin', 'deleted');
    return json({ ok: true });
  }
  return json({ ok: false, msg: 'unknown action' }, 400);
}

// -------------------------------------------------------------------
//  入口
// -------------------------------------------------------------------
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const path = url.pathname;
    const POST = req.method === 'POST';

    //   ---- プラグイン ----
    if (POST && path === '/v1/activate') return apiActivate(req, env);
    if (POST && path === '/v1/check') return apiCheck(req, env);
    if (path === '/v1/ping') return json({ ok: true, t: now() });

    //   ---- ユーザー ----
    if (path === '/' || path === '/index.html') return html(page(false));
    if (path === '/api/apps') return json({ apps: await listApps(env, false) });
    if (POST && path === '/api/request') return apiRequest(req, env);
    const dl = /^\/dl\/(\d+)$/.exec(path);
    if (dl) return download(env, Number(dl[1]));

    //   ---- オーナー ----
    if (POST && path === '/admin/login') return adminLogin(req, env);
    if (path === '/admin/logout') {
      return new Response(null, { status: 302, headers: { location: '/', ...logoutCookie } });
    }
    if (path === '/admin' || path.startsWith('/admin/')) {
      if (!env.ADMIN_PASS) return new Response('ADMIN_PASS が未設定です', { status: 500 });
      const ok = await isAdmin(req, env);
      if (path === '/admin' || path === '/admin/') return html(ok ? page(true) : loginPage());
      if (!ok) return json({ ok: false, msg: 'ログインしてください' }, 401);
      //   クッキーは SameSite=Strict。さらに書き込みは同じサイトからのものだけ受ける
      const origin = req.headers.get('origin');
      if (POST && origin && origin !== url.origin) return json({ ok: false, msg: 'forbidden' }, 403);
      if (POST && path === '/admin/upload') return adminUpload(req, env, url);
      if (POST && path.startsWith('/admin/api/')) return adminApi(req, env, path.slice('/admin/api/'.length));
    }
    return new Response('Not found', { status: 404 });
  },
};

// ===================================================================
//  画面（ユーザーとオーナーで同じ骨組み。オーナーは中身が管理用になる）
// ===================================================================
const STYLE = `
  :root { color-scheme: dark; --bg:#000; --fg:#fff; --dim:#8a8a8a; --line:#2e2e2e; --hi:#ff5a3c; }
  * { box-sizing: border-box; }
  html, body { margin: 0; background: var(--bg); color: var(--fg); }
  body { font: 14px/1.6 "Helvetica Neue", Helvetica, Arial, "Hiragino Sans", "Noto Sans JP", sans-serif;
         -webkit-font-smoothing: antialiased; }
  a { color: inherit; }
  header { display: flex; align-items: center; justify-content: space-between; padding: 22px 40px; }
  .brand { font-weight: 700; letter-spacing: .32em; font-size: 13px; }
  .btn { display: inline-flex; align-items: center; gap: 8px; padding: 7px 16px; color: var(--fg);
         background: transparent; border: 1px solid var(--fg); font: inherit; font-size: 11px;
         letter-spacing: .16em; text-transform: uppercase; text-decoration: none; cursor: pointer;
         transition: background .15s, color .15s; }
  .btn:hover { background: var(--fg); color: var(--bg); }
  .btn.ghost { border-color: #555; color: #bbb; }
  .btn.ghost:hover { background: #222; color: var(--fg); }
  .btn.hot { border-color: var(--hi); color: var(--hi); }
  .btn.hot:hover { background: var(--hi); color: #000; }
  .btn:disabled { opacity: .35; pointer-events: none; }
  .rule { border-top: 1px solid var(--line); }
  section { display: grid; grid-template-columns: 220px 1fr; gap: 24px; padding: 34px 40px 40px; }
  .label { color: var(--dim); font-size: 10px; letter-spacing: .24em; text-transform: uppercase; padding-top: 6px; }
  h1 { margin: 0 0 22px; font-size: 26px; font-weight: 500; letter-spacing: .02em; }
  .fields { display: grid; grid-template-columns: 1fr 1fr auto; gap: 28px; align-items: end; max-width: 860px; }
  .field input, .in { width: 100%; padding: 8px 0; color: var(--fg); background: transparent; border: 0;
         border-bottom: 1px solid #555; font: inherit; font-size: 15px; outline: none; }
  .field input:focus, .in:focus { border-bottom-color: var(--fg); }
  .field span { display: block; margin-top: 6px; color: var(--dim); font-size: 10px; letter-spacing: .2em; }
  .msg { min-height: 20px; margin-top: 16px; color: var(--dim); font-size: 12px; }
  .msg.ok { color: var(--fg); } .msg.err { color: var(--hi); }
  .apphead { padding: 18px 40px; color: var(--dim); font-size: 10px; letter-spacing: .24em; }
  .app { display: grid; grid-template-columns: 220px 1fr auto; gap: 24px; padding: 26px 40px 44px;
         border-top: 1px solid var(--line); min-height: 168px; }
  .date { display: flex; align-items: baseline; gap: 10px; font-size: 15px; font-weight: 600; }
  .date i { font-style: normal; color: #555; font-size: 9px; font-weight: 700; letter-spacing: .08em; }
  .date b { min-width: 18px; font-weight: 600; }
  .name { font-size: 21px; font-weight: 500; text-transform: uppercase; letter-spacing: .01em; }
  .name[contenteditable="true"] { outline: none; border-bottom: 1px dashed #444; }
  .note { margin-top: 6px; color: var(--dim); font-size: 12px; }
  .files { display: flex; flex-direction: column; gap: 10px; align-items: flex-end; }
  .file { display: flex; align-items: center; gap: 14px; }
  .file .meta { color: var(--dim); font-size: 11px; text-align: right; }
  .file .meta b { color: var(--fg); font-weight: 600; font-size: 12px; letter-spacing: .04em; }
  .dl { width: 150px; justify-content: space-between; }
  .empty { color: #555; font-size: 12px; }
  .up { display: flex; gap: 10px; align-items: center; margin-top: 6px; }
  .up .in { width: 110px; font-size: 13px; }
  .up input[type=file] { color: var(--dim); font-size: 11px; max-width: 200px; }
  .x { width: 26px; height: 26px; padding: 0; justify-content: center; }
  .tools { display: flex; gap: 10px; padding: 22px 40px 60px; border-top: 1px solid var(--line); align-items: center; }
  .tools .in { width: 260px; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th { text-align: left; color: var(--dim); font-size: 10px; font-weight: 600; letter-spacing: .16em;
       padding: 6px 10px 6px 0; border-bottom: 1px solid var(--line); text-transform: uppercase; }
  td { padding: 12px 10px 12px 0; border-bottom: 1px solid #1a1a1a; vertical-align: top; }
  td .in { font-size: 13px; padding: 4px 0; }
  code { font: 13px/1 "SFMono-Regular", Consolas, monospace; letter-spacing: .04em; }
  .pill { font-size: 10px; letter-spacing: .14em; padding: 2px 8px; border: 1px solid #444; color: var(--dim); }
  .pill.on { border-color: var(--fg); color: var(--fg); } .pill.off { border-color: var(--hi); color: var(--hi); }
  .sub { color: var(--dim); font-size: 11px; }
  .keybox { margin-top: 14px; padding: 14px 16px; border: 1px solid var(--fg); display: none; }
  .keybox.on { display: flex; gap: 16px; align-items: center; }
  .keybox code { font-size: 17px; }
  .usage { margin-left: auto; color: var(--dim); font-size: 11px; letter-spacing: .1em; }
  details summary { cursor: pointer; color: var(--dim); font-size: 11px; letter-spacing: .16em; margin: 26px 0 8px; }
  @media (max-width: 760px) {
    header, section, .app, .apphead, .tools { padding-left: 18px; padding-right: 18px; }
    section, .app { grid-template-columns: 1fr; }
    .fields { grid-template-columns: 1fr; }
    .files { align-items: stretch; }
  }`;

function loginPage() {
  return `<!doctype html><html lang="ja"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>nunnu — admin</title>
<style>${STYLE}</style></head><body>
<header><a class="brand" href="/" style="text-decoration:none">NUNNU</a><a class="btn ghost" href="/">Back</a></header>
<div class="rule"></div>
<section><div class="label">Admin</div><div>
  <h1>管理画面</h1>
  <div class="fields" style="grid-template-columns:1fr auto;max-width:520px">
    <label class="field"><input type="password" id="pass" autocomplete="current-password"><span>PASSWORD</span></label>
    <button class="btn" id="go">Enter</button>
  </div>
  <div class="msg" id="msg"></div>
</div></section>
<script>
async function go() {
  const r = await fetch('/admin/login', { method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ pass: document.getElementById('pass').value }) });
  const d = await r.json().catch(() => ({}));
  if (d.ok) { location.reload(); return; }
  const m = document.getElementById('msg'); m.textContent = d.msg || 'ログインできませんでした'; m.className = 'msg err';
}
document.getElementById('go').onclick = go;
document.getElementById('pass').onkeydown = e => { if (e.key === 'Enter') go(); };
document.getElementById('pass').focus();
</script></body></html>`;
}

function page(admin) {
  return `<!doctype html><html lang="ja"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>nunnu${admin ? ' — admin' : ''}</title><style>${STYLE}</style></head><body>
<header>
  <a class="brand" href="/" style="text-decoration:none">NUNNU</a>
  ${admin ? '<span><a class="btn ghost" href="/">Site</a> <a class="btn" href="/admin/logout">Logout</a></span>'
          : '<a class="btn" href="/admin">Admin</a>'}
</header>
<div class="rule"></div>
<section>
  <div class="label">License</div>
  <div id="lic"></div>
</section>
<div class="apphead rule">APP</div>
<div id="apps"></div>
${admin ? '<div class="tools"><input class="in" id="newapp" placeholder="アプリ名"><button class="btn" id="addapp">+ Add</button><span class="usage" id="usage"></span></div>' : ''}
<script>
const ADMIN = ${admin ? 'true' : 'false'};
const $ = id => document.getElementById(id);
const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c =>
  ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const ymd = t => { const d = new Date(t * 1000); const p = n => String(n).padStart(2, '0');
  return [p(d.getFullYear() % 100), p(d.getMonth() + 1), p(d.getDate())]; };
const when = t => t ? new Date(t * 1000).toLocaleString('ja-JP') : '—';
const mb = n => n >= 1073741824 ? (n / 1073741824).toFixed(2) + ' GB' : (n / 1048576).toFixed(1) + ' MB';
function say(el, text, cls) { el.textContent = text || ''; el.className = 'msg' + (cls ? ' ' + cls : ''); }

async function post(path, body) {
  const r = await fetch(path, { method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body || {}) });
  if (r.status === 401 && ADMIN) { location.reload(); return {}; }
  return r.json().catch(() => ({}));
}
const api = (a, b) => post('/admin/api/' + a, b);

function dateHtml(t) {
  if (!t) return '<div class="date"><i>YY</i><b>--</b><i>MM</i><b>--</b><i>DD</i><b>--</b></div>';
  const [y, m, d] = ymd(t);
  return '<div class="date"><i>YY</i><b>' + y + '</b><i>MM</i><b>' + m + '</b><i>DD</i><b>' + d + '</b></div>';
}

// ------------------------------------------------------------------
//  上：ライセンス（ユーザー = 申請 / オーナー = 発行管理）
// ------------------------------------------------------------------
function userLicense() {
  $('lic').innerHTML =
    '<h1>ライセンス発行</h1>' +
    '<div class="fields">' +
      '<label class="field"><input id="email" type="email" autocomplete="email"><span>MAIL</span></label>' +
      '<label class="field"><input id="name" autocomplete="name"><span>NAME</span></label>' +
      '<button class="btn" id="send">申請</button>' +
    '</div><div class="msg" id="lmsg"></div>';
  $('send').onclick = async () => {
    $('send').disabled = true;
    const d = await post('/api/request', { email: $('email').value, name: $('name').value });
    $('send').disabled = false;
    say($('lmsg'), d.msg || '送信できませんでした', d.ok ? 'ok' : 'err');
    if (d.ok) { $('email').value = ''; $('name').value = ''; }
  };
}

let DATA = null;

function adminLicense() {
  const pend = DATA.requests.filter(r => r.status === 'pending');
  const done = DATA.requests.filter(r => r.status !== 'pending');
  const byKey = {};
  for (const m of DATA.machines) (byKey[m.key] = byKey[m.key] || []).push(m);

  let h = '<h1>発行管理</h1>';
  h += '<table><tr><th>申請日</th><th>名前</th><th>メール</th><th>メモ</th><th></th></tr>';
  if (!pend.length) h += '<tr><td colspan="5" class="sub">申請はありません</td></tr>';
  for (const r of pend) {
    h += '<tr><td class="sub">' + when(r.created_at) + '</td><td>' + esc(r.name) + '</td><td>' + esc(r.email) +
      '</td><td><input class="in" id="memo' + r.id + '" placeholder="任意"></td>' +
      '<td style="white-space:nowrap"><button class="btn" data-ap="' + r.id + '">承認</button> ' +
      '<button class="btn ghost" data-rj="' + r.id + '">拒否</button></td></tr>';
  }
  h += '</table><div class="keybox" id="keybox"><span class="sub">発行しました</span><code id="newkey"></code>' +
       '<button class="btn ghost" id="copykey">Copy</button><span class="sub">このキーとメールアドレスを本人に渡してください</span></div>' +
       '<div class="msg" id="lmsg"></div>';

  h += '<details open><summary>LICENSES (' + DATA.licenses.length + ')</summary><table>' +
       '<tr><th>キー</th><th>名前 / メール</th><th>メモ</th><th>状態</th><th>PC</th><th></th></tr>';
  for (const L of DATA.licenses) {
    const on = L.status === 'active';
    const ms = (byKey[L.key] || []).map(m => '<div class="sub">' + esc(m.platform.toUpperCase()) + ' ' +
      esc(m.name || '') + ' · ' + when(m.last_seen) + ' <button class="btn ghost x" title="登録解除" data-ub="' +
      esc(L.key) + '|' + esc(m.platform) + '">×</button></div>').join('') || '<span class="sub">—</span>';
    h += '<tr><td><code>' + esc(L.key) + '</code><div class="sub">' + when(L.created_at) + '</div></td>' +
      '<td>' + esc(L.name || '') + '<div class="sub">' + esc(L.email) + '</div></td>' +
      '<td><input class="in" data-note="' + esc(L.key) + '" value="' + esc(L.note || '') + '"></td>' +
      '<td><span class="pill ' + (on ? 'on' : 'off') + '">' + (on ? 'ACTIVE' : 'STOPPED') + '</span>' +
      '<div class="sub">' + when(L.last_seen) + '</div></td><td>' + ms + '</td>' +
      '<td style="white-space:nowrap"><button class="btn ghost" data-tg="' + esc(L.key) + '|' + on + '">' +
      (on ? '停止' : '再開') + '</button> <button class="btn hot" data-del="' + esc(L.key) + '">削除</button></td></tr>';
  }
  h += '</table></details>';

  if (done.length) {
    h += '<details><summary>HISTORY (' + done.length + ')</summary><table>' +
         '<tr><th>申請日</th><th>名前</th><th>メール</th><th>結果</th><th>メモ</th><th></th></tr>';
    for (const r of done) {
      h += '<tr><td class="sub">' + when(r.created_at) + '</td><td>' + esc(r.name) + '</td><td>' + esc(r.email) +
        '</td><td>' + (r.status === 'approved' ? '承認 <code>' + esc(r.key || '') + '</code>' : '拒否') +
        '</td><td class="sub">' + esc(r.memo || '') + '</td><td><button class="btn ghost x" data-rd="' + r.id +
        '">×</button></td></tr>';
    }
    h += '</table></details>';
  }
  $('lic').innerHTML = h;

  $('lic').onclick = async e => {
    const t = e.target.closest('button');
    if (!t) return;
    const d = t.dataset;
    if (d.ap) {
      const r = await api('approve', { id: d.ap, memo: $('memo' + d.ap).value });
      if (r.ok) { await load(); $('newkey').textContent = r.key; $('keybox').classList.add('on'); }
      else say($('lmsg'), r.msg, 'err');
    } else if (d.rj) {
      if (!confirm('この申請を拒否します')) return;
      await api('reject', { id: d.rj, memo: $('memo' + d.rj).value }); load();
    } else if (d.rd) { await api('request_delete', { id: d.rd }); load(); }
    else if (d.ub) {
      const [k, p] = d.ub.split('|');
      if (!confirm(p.toUpperCase() + ' の登録を解除します。次に起動したとき、もう一度アクティベートが要ります')) return;
      await api('unbind', { key: k, platform: p }); load();
    } else if (d.tg) { const [k, on] = d.tg.split('|'); await api(on === 'true' ? 'suspend' : 'resume', { key: k }); load(); }
    else if (d.del) {
      if (!confirm('このライセンスを完全に削除します。元に戻せません')) return;
      await api('delete', { key: d.del }); load();
    } else if (t.id === 'copykey') { navigator.clipboard.writeText($('newkey').textContent); t.textContent = 'Copied'; }
  };
  $('lic').onchange = e => {
    const k = e.target.dataset && e.target.dataset.note;
    if (k) api('note', { key: k, note: e.target.value });
  };
}

// ------------------------------------------------------------------
//  下：アプリ（ユーザー = ダウンロード / オーナー = アップロード管理）
// ------------------------------------------------------------------
function appsHtml(apps) {
  if (!apps.length) return '<div class="app"><div></div><div class="empty">' +
    (ADMIN ? '下の + Add でアプリを足してください' : 'まだありません') + '</div><div></div></div>';
  return apps.map(a => {
    const latest = a.files[0];
    let right = '';
    if (ADMIN) {
      right = a.files.map(f => '<div class="file"><div class="meta"><b>v' + esc(f.version) + '</b><br>' +
        esc(f.filename) + ' · ' + mb(f.size) + ' · ' + when(f.uploaded_at) + '</div>' +
        '<a class="btn ghost x" href="/dl/' + f.id + '" title="ダウンロード">↓</a>' +
        '<button class="btn hot x" data-fd="' + f.id + '" title="この版を消す">×</button></div>').join('') +
        '<div class="up"><input class="in" placeholder="version" id="ver' + a.id + '">' +
        '<input type="file" accept=".zip,application/zip" id="file' + a.id + '">' +
        '<button class="btn" data-up="' + a.id + '">Upload</button></div>' +
        '<div class="sub" id="upmsg' + a.id + '">最新と 1 つ前の 2 版を残し、それより古い版は自動で消えます</div>';
    } else {
      right = a.files.length ? a.files.map((f, i) => '<div class="file"><div class="meta"><b>v' + esc(f.version) +
        '</b>' + (i === 0 ? '' : ' <span>(1 つ前)</span>') + '<br>' + mb(f.size) + '</div>' +
        '<a class="btn dl" href="/dl/' + f.id + '"><span>Download</span><span>↓</span></a></div>').join('')
        : '<div class="empty">準備中</div>';
    }
    return '<div class="app"><div>' + dateHtml(latest && latest.uploaded_at) +
      (ADMIN ? '<button class="btn ghost x" style="margin-top:22px" data-ad="' + a.id + '" title="アプリを消す">−</button>' : '') +
      '</div><div><div class="name"' + (ADMIN ? ' contenteditable="true" data-rn="' + a.id + '"' : '') + '>' +
      esc(a.name) + '</div>' + (a.note ? '<div class="note">' + esc(a.note) + '</div>' : '') +
      '</div><div class="files">' + right + '</div></div>';
  }).join('');
}

function upload(id) {
  const f = $('file' + id).files[0], v = $('ver' + id).value.trim(), m = $('upmsg' + id);
  if (!v) { m.textContent = 'バージョンを入れてください'; return; }
  if (!f) { m.textContent = 'zip を選んでください'; return; }
  const x = new XMLHttpRequest();
  x.open('POST', '/admin/upload?app=' + id + '&version=' + encodeURIComponent(v) +
    '&filename=' + encodeURIComponent(f.name));
  x.upload.onprogress = e => { if (e.lengthComputable) m.textContent = 'アップロード中 ' + Math.round(e.loaded / e.total * 100) + '%'; };
  x.onload = () => {
    let d = {}; try { d = JSON.parse(x.responseText); } catch (e) {}
    if (d.ok) load(); else m.textContent = d.msg || ('失敗しました (' + x.status + ')');
  };
  x.onerror = () => { m.textContent = '送れませんでした'; };
  x.send(f);
}

async function load() {
  if (!ADMIN) {
    const d = await fetch('/api/apps').then(r => r.json()).catch(() => ({ apps: [] }));
    $('apps').innerHTML = appsHtml(d.apps || []);
    return;
  }
  DATA = await api('list');
  if (!DATA.apps) return;
  adminLicense();
  $('apps').innerHTML = appsHtml(DATA.apps);
  $('usage').textContent = 'STORAGE ' + mb(DATA.used) + ' / ' + mb(DATA.cap);
}

if (ADMIN) {
  $('apps').onclick = async e => {
    const t = e.target.closest('button');
    if (!t) return;
    if (t.dataset.up) upload(t.dataset.up);
    else if (t.dataset.fd) { if (confirm('この版を消します')) { await api('file_delete', { id: t.dataset.fd }); load(); } }
    else if (t.dataset.ad) {
      if (!confirm('このアプリと、上げてある zip をすべて消します')) return;
      await api('app_delete', { id: t.dataset.ad }); load();
    }
  };
  $('apps').addEventListener('blur', async e => {
    const id = e.target.dataset && e.target.dataset.rn;
    if (id) await api('app_rename', { id, name: e.target.textContent.trim() });
  }, true);
  $('addapp').onclick = async () => {
    const n = $('newapp').value.trim();
    if (!n) return;
    await api('app_add', { name: n }); $('newapp').value = ''; load();
  };
} else {
  userLicense();
}
load();
</script></body></html>`;
}
