# =====================================================================
#  nunnu — ライセンスと配布のサイトを «一発で» 作る / 更新する
# =====================================================================
#
#   Cloudflare の API を叩いて、
#     ① D1 データベース（台帳）を作る
#     ② 表を作る（何度流しても壊れない）
#     ③ R2 バケット（配布する zip の置き場）を作る
#     ④ Worker（サイト本体）を置き、D1・R2・パスワード・秘密鍵をつなぐ
#     ⑤ 公開して、生きているか確かめる
#   までを全部やります。worker.js を直したときも、同じコマンドで更新できます。
#
#   使い方:
#     .\setup.ps1 -Token "<APIトークン>" -AdminPass "<管理画面のパスワード>"
#
#   トークンに要る権限（Account の 3 つ）:
#     Workers Scripts : Edit / D1 : Edit / Workers R2 Storage : Edit
#
#   ★R2 はアカウントで一度だけ «有効にする» 操作が要ります（ダッシュボードの R2 を開く）。
#     無料枠（10GB）でも支払い方法の登録を求められることがあります。
#   ★署名の秘密鍵は %USERPROFILE%\.nunnu\sign_key.jwk から読みます。
#     リポジトリには絶対に入れないこと。無くすと全プラグインの公開鍵を差し替えることになるので、
#     安全な場所に控えを取っておいてください。
# =====================================================================

param(
    [Parameter(Mandatory = $true)][string] $Token,
    [Parameter(Mandatory = $true)][string] $AdminPass,
    [string] $AccountId = "",
    [string] $WorkerName = "nunnu",
    [string] $DbName = "nunnu",
    [string] $Bucket = "nunnu-files",
    [string] $KeyFile = (Join-Path $env:USERPROFILE ".nunnu\sign_key.jwk"),
    # プラグインに埋め込んである接続先。違っていたら最後に知らせる
    [string] $ExpectedHost = "https://nunnu.kotja061530556.workers.dev"
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$API = "https://api.cloudflare.com/client/v4"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path

function Say($msg)  { Write-Host "  $msg" }
function Step($msg) { Write-Host ""; Write-Host "=== $msg ===" -ForegroundColor Cyan }
function Die($msg)  { Write-Host ""; Write-Host "!! $msg" -ForegroundColor Red; exit 1 }

function CF($method, $path, $body) {
    $uri = "$API$path"
    $headers = @{ "Authorization" = "Bearer $Token" }
    try {
        if ($null -eq $body) {
            return Invoke-RestMethod -Method $method -Uri $uri -Headers $headers
        }
        #   PowerShell 5.1 は本文を UTF-8 で送らないので、自分でバイトにして渡す
        $json = $body | ConvertTo-Json -Depth 20 -Compress
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
        return Invoke-RestMethod -Method $method -Uri $uri -Headers $headers `
               -ContentType "application/json; charset=utf-8" -Body $bytes
    } catch {
        $detail = ""
        if ($_.ErrorDetails -and $_.ErrorDetails.Message) { $detail = $_.ErrorDetails.Message }
        if ($detail -eq "") { $detail = $_.Exception.Message }
        $hint = ""
        if ($detail -match "7403|9109|10000|Authentication|Unauthorized|not authorized|permission") {
            $hint = @"

  たぶん «トークンの権限不足» です。次の 3 つが入っているか確かめてください:
      Account / Workers Scripts    / Edit
      Account / D1                 / Edit
      Account / Workers R2 Storage / Edit
  作り直す場合: https://dash.cloudflare.com/profile/api-tokens → Create Token → Custom
"@
        }
        if ($path -match "/r2/" -and $detail -match "10042|not enabled|enable R2") {
            $hint = @"

  このアカウントで R2 がまだ有効になっていません。
  https://dash.cloudflare.com/$AccountId/r2 を開いて有効にしてから、もう一度流してください。
"@
        }
        Die "$method $path に失敗しました`n`n  Cloudflare の返事:`n$detail$hint"
    }
}

function CFTry($method, $path) {
    try {
        return Invoke-RestMethod -Method $method -Uri "$API$path" -Headers @{ "Authorization" = "Bearer $Token" }
    } catch { return $null }
}

# =====================================================================
Step "秘密鍵を読んでいます"
if (-not (Test-Path $KeyFile)) {
    Die @"
署名の秘密鍵がありません: $KeyFile

  この鍵と対になる公開鍵が、全プラグイン（Draw and Sketch / Speemo）に入っています。
  控えから戻してください。どうしても無ければ作り直せますが、そのときは
  全プラグインの公開鍵（DS_LICENSE_PUB_X/Y, license.js, speemo_license.py）の差し替えと
  配り直しが要ります（README の «鍵を作り直すとき»）。
"@
}
$signKey = (Get-Content $KeyFile -Raw -Encoding UTF8).Trim()
try { $jwk = $signKey | ConvertFrom-Json } catch { Die "秘密鍵のファイルが壊れています: $KeyFile" }
if ($jwk.kty -ne "EC" -or $jwk.crv -ne "P-256" -or -not $jwk.d) { Die "P-256 の秘密鍵ではありません: $KeyFile" }
Say "OK（中身は表示しません）"

# ---------------------------------------------------------------------
Step "トークンとアカウントを確かめています"
$v = CF GET "/user/tokens/verify" $null
if (-not $v.success) { Die "トークンが有効ではありません" }
if ($AccountId -eq "") {
    $acc = CF GET "/accounts" $null
    if (-not $acc.result -or $acc.result.Count -eq 0) { Die "アカウントが見つかりません。-AccountId で指定してください" }
    $AccountId = $acc.result[0].id
}
Say "アカウント: $AccountId"

# ---------------------------------------------------------------------
Step "D1 データベースを用意しています"
$dbId = ""
foreach ($d in (CF GET "/accounts/$AccountId/d1/database" $null).result) {
    if ($d.name -eq $DbName) { $dbId = $d.uuid; break }
}
if ($dbId -eq "") {
    $dbId = (CF POST "/accounts/$AccountId/d1/database" @{ name = $DbName }).result.uuid
    Say "作りました: $DbName"
} else {
    Say "すでにありました: $DbName"
}

Step "表を作っています"
$schema = Get-Content (Join-Path $here "schema.sql") -Raw -Encoding UTF8
$sqlOnly = ($schema -split "`n" | ForEach-Object {
    $i = $_.IndexOf("--"); if ($i -ge 0) { $_.Substring(0, $i) } else { $_ }
}) -join "`n"
$n = 0
foreach ($sql in ($sqlOnly -split ";" | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" })) {
    CF POST "/accounts/$AccountId/d1/database/$dbId/query" @{ sql = ($sql + ";") } | Out-Null
    $n++
}
Say "$n 文を流しました"

# ---------------------------------------------------------------------
Step "R2 バケットを用意しています"
$have = $false
$bl = CF GET "/accounts/$AccountId/r2/buckets" $null
foreach ($b in $bl.result.buckets) { if ($b.name -eq $Bucket) { $have = $true } }
if ($have) { Say "すでにありました: $Bucket" }
else { CF POST "/accounts/$AccountId/r2/buckets" @{ name = $Bucket } | Out-Null; Say "作りました: $Bucket" }

# ---------------------------------------------------------------------
Step "Worker を置いています"
$metadata = @{
    main_module        = "worker.js"
    compatibility_date = "2024-11-01"
    bindings           = @(
        @{ type = "d1";          name = "DB";         id = $dbId },
        @{ type = "r2_bucket";   name = "FILES";      bucket_name = $Bucket },
        @{ type = "secret_text"; name = "ADMIN_PASS"; text = $AdminPass },
        @{ type = "secret_text"; name = "SIGN_KEY";   text = $signKey }
    )
} | ConvertTo-Json -Depth 20 -Compress
$metaFile = Join-Path $env:TEMP "nunnu_meta.json"
[System.IO.File]::WriteAllText($metaFile, $metadata, (New-Object System.Text.UTF8Encoding $false))
$curl = "$env:SystemRoot\System32\curl.exe"
$up = & $curl -s -X PUT "$API/accounts/$AccountId/workers/scripts/$WorkerName" `
    -H "Authorization: Bearer $Token" `
    -F "metadata=@$metaFile;type=application/json" `
    -F "worker.js=@$(Join-Path $here 'worker.js');type=application/javascript+module"
Remove-Item $metaFile -ErrorAction SilentlyContinue   # 秘密が入っているので残さない
$upJson = $null; try { $upJson = $up | ConvertFrom-Json } catch {}
if ($null -eq $upJson -or -not $upJson.success) { Die "Worker を置けませんでした`n$up" }
Say "置きました: $WorkerName"

# ---------------------------------------------------------------------
Step "公開しています"
$sub = CFTry GET "/accounts/$AccountId/workers/subdomain"
$subName = $null
if ($sub -and $sub.success) { $subName = $sub.result.subdomain }
if (-not $subName) {
    Write-Host ""
    Write-Host "  workers.dev のサブドメインがまだありません。" -ForegroundColor Yellow
    Write-Host "  https://dash.cloudflare.com/$AccountId/workers/workers-and-pages を一度開いてから、もう一度流してください。"
    exit 0
}
CF POST "/accounts/$AccountId/workers/scripts/$WorkerName/subdomain" @{ enabled = $true; previews_enabled = $false } | Out-Null
$base = "https://$WorkerName.$subName.workers.dev"
Say $base

Step "生きているか確かめています"
$ok = $false
for ($i = 0; $i -lt 10; $i++) {
    Start-Sleep -Seconds 2
    try { if ((Invoke-RestMethod -Uri "$base/v1/ping" -TimeoutSec 10).ok) { $ok = $true; break } } catch {}
    Say "まだ反映されていません… ($($i + 1)/10)"
}
if ($ok) { Say "返事がありました" } else { Say "数分待ってから $base を開いてみてください" }

# =====================================================================
Write-Host ""
Write-Host "=== できました ===" -ForegroundColor Green
Write-Host ""
Write-Host "  サイト      $base"
Write-Host "  管理画面    $base/admin   （パスワードは -AdminPass のもの）"
Write-Host ""
if ($base -ne $ExpectedHost) {
    Write-Host "  ★プラグインに入っている接続先と違います:" -ForegroundColor Yellow
    Write-Host "      プラグイン  $ExpectedHost"
    Write-Host "      サイト      $base"
    Write-Host "    DSLicense.h の DS_LICENSE_HOST / license.js / speemo_license.py の HOST を"
    Write-Host "    $base に直してください。"
    Write-Host ""
}
Write-Host "  ★使い終わった API トークンは Cloudflare 側で削除してください。" -ForegroundColor Yellow
Write-Host ""
