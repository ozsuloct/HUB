-- ===================================================================
--  nunnu — 台帳（Cloudflare D1 / SQLite）
-- ===================================================================
--   setup.ps1 が 1 文ずつ流す。何度流しても壊れない（IF NOT EXISTS）。
--   身内向けで数十人の想定。D1 の無料枠（5GB / 1 日 500 万行読み）で桁違いに足りる。

-- ライセンス 1 件 = 1 人。どのプラグインも同じキーで使える
CREATE TABLE IF NOT EXISTS licenses (
  key         TEXT PRIMARY KEY,   -- NS-XXXXX-XXXXX-XXXXX
  email       TEXT NOT NULL,      -- 本人確認（アクティベートのときに照合する）
  name        TEXT,               -- 申請のときの名前（オーナーが見分ける用）
  note        TEXT,               -- オーナーのメモ
  status      TEXT NOT NULL,      -- 'active' | 'suspended'
  created_at  INTEGER NOT NULL,
  last_seen   INTEGER
);

-- 登録済みの PC。UNIQUE(key, platform) が «Win 1 台 / Mac 1 台» の正体
CREATE TABLE IF NOT EXISTS machines (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  key         TEXT NOT NULL,
  platform    TEXT NOT NULL,      -- 'win' | 'mac'
  machine_id  TEXT NOT NULL,      -- PC の指紋（ハッシュ済み）
  name        TEXT,
  first_seen  INTEGER NOT NULL,
  last_seen   INTEGER NOT NULL,
  UNIQUE(key, platform)
);

-- サイトからのライセンス申請。オーナーが承認するとキーが発行される
CREATE TABLE IF NOT EXISTS requests (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  email       TEXT NOT NULL,
  name        TEXT NOT NULL,
  created_at  INTEGER NOT NULL,
  status      TEXT NOT NULL,      -- 'pending' | 'approved' | 'rejected'
  memo        TEXT,
  key         TEXT,               -- 承認で発行したキー
  decided_at  INTEGER
);

-- 配布するアプリ（サイトの下半分の 1 行 = 1 アプリ）
CREATE TABLE IF NOT EXISTS apps (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  name        TEXT NOT NULL,
  note        TEXT,
  sort        INTEGER NOT NULL DEFAULT 0,
  created_at  INTEGER NOT NULL
);

-- 上げた zip（本体は R2）。アプリごとに最新 2 版だけ残す
CREATE TABLE IF NOT EXISTS files (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  app_id      INTEGER NOT NULL,
  version     TEXT NOT NULL,
  filename    TEXT NOT NULL,
  r2_key      TEXT NOT NULL,
  size        INTEGER NOT NULL,
  uploaded_at INTEGER NOT NULL,
  downloads   INTEGER NOT NULL DEFAULT 0
);

-- 何が起きたかの記録。問い合わせが来たときに辿れる
CREATE TABLE IF NOT EXISTS events (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  at          INTEGER NOT NULL,
  key         TEXT,
  kind        TEXT NOT NULL,
  detail      TEXT
);

CREATE INDEX IF NOT EXISTS idx_machines_key ON machines(key);
CREATE INDEX IF NOT EXISTS idx_files_app    ON files(app_id);
CREATE INDEX IF NOT EXISTS idx_requests_st  ON requests(status);
CREATE INDEX IF NOT EXISTS idx_events_at    ON events(at);
