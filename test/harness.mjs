// harness.mjs — worker.js を Cloudflare の外（Node 22）で動かすための器。
//
//   D1  → node:sqlite（同じ SQLite なので SQL はそのまま通る）
//   R2  → メモリ上の Map
//   秘密 → テスト用に毎回作る ECDSA の鍵 / 仮のパスワード
//
//   test/site.test.mjs と test/dev.mjs の両方から使う。
import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { dirname, join } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
export const ROOT = join(here, '..');

class Stmt {
  constructor(db, sql) { this.db = db; this.sql = sql; this.args = []; }
  bind(...a) { this.args = a; return this; }
  async first() { return this.db.prepare(this.sql).get(...this.args) ?? null; }
  async all() { return { results: this.db.prepare(this.sql).all(...this.args) }; }
  async run() { const r = this.db.prepare(this.sql).run(...this.args); return { success: true, meta: r }; }
}

export function makeD1() {
  const db = new DatabaseSync(':memory:');
  const schema = readFileSync(join(ROOT, 'schema.sql'), 'utf8')
    .split('\n').map(l => l.replace(/--.*$/, '')).join('\n');
  db.exec(schema);
  return { prepare: sql => new Stmt(db, sql), _db: db };
}

export function makeR2() {
  const m = new Map();
  return {
    _m: m,
    async put(key, body) {
      const buf = body instanceof ReadableStream ? Buffer.from(await new Response(body).arrayBuffer())
        : Buffer.from(body instanceof ArrayBuffer ? new Uint8Array(body) : body);
      m.set(key, buf);
    },
    async get(key) {
      const b = m.get(key);
      return b ? { body: new Blob([b]).stream() } : null;
    },
    async delete(key) { m.delete(key); },
  };
}

export async function makeEnv(extra = {}) {
  const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const jwk = await crypto.subtle.exportKey('jwk', kp.privateKey);
  return {
    DB: makeD1(), FILES: makeR2(), ADMIN_PASS: 'test-pass',
    SIGN_KEY: JSON.stringify(jwk), _publicKey: kp.publicKey, ...extra,
  };
}

export async function loadWorker() {
  // 毎回新しく読み込む（署名鍵のキャッシュを持ち越さないように）
  const url = pathToFileURL(join(ROOT, 'worker.js')).href + '?t=' + Date.now() + Math.random();
  return (await import(url)).default;
}
