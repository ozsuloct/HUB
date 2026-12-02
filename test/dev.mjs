// dev.mjs — サイトを手元で開いて見た目を確かめる（Node 22）
//
//   node test/dev.mjs [port]      → http://localhost:8820
//   管理画面のパスワードは «dev»。中身はメモリ上なので、止めると消える。
import http from 'node:http';
import { makeEnv, loadWorker } from './harness.mjs';

const port = Number(process.argv[2] || 8820);
const W = await loadWorker();
const env = await makeEnv({ ADMIN_PASS: 'dev' });

// 見本のデータ
const t = Math.floor(Date.now() / 1000);
const q = (sql, ...a) => env.DB.prepare(sql).bind(...a).run();
await q("INSERT INTO apps (name, note, sort, created_at) VALUES ('Speemo', 'After Effects / Cinema 4D のイーズ', 1, ?)", t);
await q("INSERT INTO apps (name, note, sort, created_at) VALUES ('Draw and Sketch', 'After Effects のドローイングエフェクト', 2, ?)", t);
await q("INSERT INTO apps (name, sort, created_at) VALUES ('N_keys', 3, ?)", t);
const put = async (app, v, name, size, at) => {
  const key = `apps/${app}/${at}/${name}`;
  await env.FILES.put(key, new Uint8Array(Buffer.from('PK' + 'x'.repeat(64))));
  await q('INSERT INTO files (app_id, version, filename, r2_key, size, uploaded_at, downloads) VALUES (?, ?, ?, ?, ?, ?, 0)',
    app, v, name, key, size, at);
};
await put(1, '1.2.0', 'speemo_1.2.0.zip', 412000, t - 86400);
await put(1, '1.1.0', 'speemo_1.1.0.zip', 398000, t - 86400 * 40);
await put(2, '0.9.3', 'DrawAndSketch_0.9.3.zip', 8400000, t - 86400 * 5);
await q("INSERT INTO requests (email, name, created_at, status) VALUES ('taro@example.com', 'たろう', ?, 'pending')", t - 3600);
await q("INSERT INTO requests (email, name, created_at, status) VALUES ('hanako@example.com', 'はなこ', ?, 'pending')", t - 600);

http.createServer(async (req, res) => {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const body = chunks.length ? Buffer.concat(chunks) : undefined;
  const headers = { ...req.headers };
  const r = await W.fetch(new Request(`http://localhost:${port}${req.url}`, {
    method: req.method, headers, body: (req.method === 'GET' || req.method === 'HEAD') ? undefined : body,
  }), env);
  const h = {};
  r.headers.forEach((v, k) => { h[k] = v; });
  // 手元は http なので Secure を外す（本番の Worker は https）
  if (h['set-cookie']) h['set-cookie'] = h['set-cookie'].replace('; Secure', '');
  res.writeHead(r.status, h);
  res.end(Buffer.from(await r.arrayBuffer()));
}).listen(port, () => console.log(`nunnu dev: http://localhost:${port}  (admin password: dev)`));
