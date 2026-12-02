# nunnu — ライセンスと配布のサイト

nunnu のプラグイン（Draw and Sketch / Speemo …）のライセンス申請・発行と、
配布用の zip のダウンロードを 1 つのサイトでまとめて扱います。
Cloudflare の無料枠だけで動きます（Workers / D1。クレジットカードの登録は要りません）。
zip そのものは Google ドライブなどに置き、サイトにはその共有リンクを登録します。

```
nunnu.kotja061530556.workers.dev
├─ /         ユーザー   上：ライセンス申請（メール・名前） / 下：アプリ一覧とダウンロード
├─ /admin    オーナー   上：申請の承認・拒否、ライセンス管理 / 下：配布リンクの登録
└─ /v1/...   プラグイン アクティベートと照合
```

## 使い方（オーナー）

| すること | どこで |
|---|---|
| 申請を承認する | /admin の «発行管理»。メモ（任意）を書いて **承認** → `NS-XXXXX-XXXXX-XXXXX` が出るので、メールアドレスと一緒に本人へ手渡し |
| 申請を断る | 同じ行の **拒否**（メモは残ります） |
| 申請なしで発行する | （API の `issue`。必要なら画面に足します） |
| ライセンスを止める / 再開する | LICENSES の **停止 / 再開**。次の照合（1 時間以内）で止まります |
| PC の登録を外す | PC 欄の **×**（入れ替えのとき）。キー 1 本で Windows 1 台 / Mac 1 台 |
| アプリを増やす / 消す | 一番下の **+ Add** / 各行の **−** |
| アプリ名を変える | 名前をクリックして書き換え |
| 新しい版を配る | zip を Google ドライブに上げて共有リンクを取り、各行の右で version とリンクを入れて **Add** |

- アプリごとに **最新と 1 つ前の 2 版だけ** 残します。3 つ目を登録すると一番古い版はサイトから外れます
  （ドライブのファイルは消えないので、要らなければドライブ側で消してください）。
  同じ version を登録し直すとリンクの差し替えです。
- ユーザーが Download を押すと、登録したリンクに飛びます（回数は管理画面に出ます）。
  リンクそのものはユーザー向けのページには出しません。
- ドライブの共有設定は **「リンクを知っている全員」が「閲覧者」** にしてください。
  そうしないと、ユーザーはファイルを開けません。
- ダウンロードは誰でもできます。使えるかどうかはライセンスで決まります。

## ライセンスの仕組み

- キーは `NS-` で始まり、**全プラグイン共通**。どれか 1 つでアクティベートすれば、
  同じ PC では全プラグインで使えます（控え `%APPDATA%\nunnu\license.dat` を共有）。
- アクティベートにはキーとメールアドレスの両方が要ります（キーだけ漏れても通らない）。
- PC は `sha256("nunnu/" + MachineGuid)` で見分けます。
- サーバは «通った» という事実に **ECDSA P-256** で署名して返し、プラグインは
  公開鍵でそれを確かめます。一度通れば 7 日間はオフラインでも動きます。
- **秘密鍵は Worker の中（`SIGN_KEY`）にしか無い**ので、プラグインのコードを公開しても
  署名（＝ライセンスの控え）は作れません。プラグインに入っているのは公開鍵だけです。

| どこ | 公開鍵 |
|---|---|
| Draw and Sketch | `DrawAndSketch/DSLicense.h` の `DS_LICENSE_PUB_X` / `PUB_Y` |
| Speemo AE | `AE/com.speemo.velograph/js/license.js` の `PUB_X` / `PUB_Y` |
| Speemo C4D | `c4d/speemo_lib/speemo_license.py` の `PUB_X` / `PUB_Y` |

> 鍵ではなく «台帳と台数制限» です。プラグインのコードを書き換えれば照合そのものは
> 外せます。知っている範囲の人に配る用途で、«誰に許可したか» と «止めたいときに止める» を
> 確実にするためのものです。

## 作る / 更新する

```powershell
.\setup.ps1 -Token "<APIトークン>" -AdminPass "<管理画面のパスワード>"
```

- トークンの権限: Account の **Workers Scripts : Edit / D1 : Edit**
- `worker.js` を直したときも同じコマンドで更新できます（台帳と登録したリンクはそのまま）。

### 秘密鍵

`%USERPROFILE%\.nunnu\sign_key.jwk`（P-256 の JWK）。setup.ps1 がここから読んで
Worker の秘密（`SIGN_KEY`）に入れます。

- **リポジトリに入れない**（`.gitignore` 済み。リポジトリの外に置いてあります）
- **控えを安全な場所に**。無くすと、全プラグインの公開鍵を差し替えて配り直すことになります

### 鍵を作り直すとき

1. 新しい鍵を作る（Node 15 以上）:
   `node -e "const c=require('crypto');const {privateKey}=c.generateKeyPairSync('ec',{namedCurve:'prime256v1'});console.log(JSON.stringify(privateKey.export({format:'jwk'})))" > %USERPROFILE%\.nunnu\sign_key.jwk`
2. `node test/make_vectors.mjs` で公開鍵（`PUB_X` / `PUB_Y`）を表示し、上の表の 3 か所を差し替える
3. `setup.ps1` で Worker を更新し、プラグインを配り直す（古い版では照合が通らなくなります）

## テスト

Node 22 以上で（Adobe の Creative Cloud に入っている node.exe でも動きます）。

```powershell
node test/site.test.mjs      # サイト全体（D1 は SQLite で代用）
node test/dev.mjs            # http://localhost:8820 で画面を確認（管理画面のパスワードは dev）
node test/make_vectors.mjs   # 本物の鍵で署名した見本 → 各プラグインのテストが使う
```

`vectors.json` は本物の鍵で署名していますが、存在しないキー・期限切れの文に対する署名なので、
ライセンスとしては使えません（公開して問題ありません）。
