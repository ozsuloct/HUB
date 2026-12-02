// make_vectors.mjs — プラグイン側の «署名の確かめ方» を試すための見本を作る
//
//   node test/make_vectors.mjs
//
//   ~/.nunnu/sign_key.jwk（本物の秘密鍵）で、テスト用の文に署名する。
//   どれも «存在しないキー・存在しない PC・とっくに切れた期限» なので、
//   これ自体はライセンスとして使えない。公開しても困らない。
//
//   出来た vectors.json を各プラグインのテストが読み、
//   AE（Node）・C4D（Python）・Draw and Sketch（C++ / BCrypt）の 3 つが
//   同じ答えを出すことを確かめる。
import { readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const jwk = JSON.parse(readFileSync(join(homedir(), '.nunnu', 'sign_key.jwk'), 'utf8'));
const key = await crypto.subtle.importKey('jwk', jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
const hex = b => Buffer.from(b).toString('hex');
const sign = async m => hex(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, new TextEncoder().encode(m)));

const pub = { x: Buffer.from(jwk.x, 'base64url').toString('hex'), y: Buffer.from(jwk.y, 'base64url').toString('hex') };
const out = { pub, good: [], bad: [] };
for (let i = 0; i < 12; i++) {
  const msg = `NS-TEST${i}-AAAAA-BBBBB|${i % 2 ? 'mac' : 'win'}|${'ab'.repeat(32)}|${1000000000 + i}`;
  out.good.push({ msg, sig: await sign(msg) });
}
const g = out.good[0];
const flip = (s, i) => s.slice(0, i) + ((parseInt(s[i], 16) ^ 1).toString(16)) + s.slice(i + 1);
out.bad.push({ why: 'one bit of r flipped', msg: g.msg, sig: flip(g.sig, 10) });
out.bad.push({ why: 'one bit of s flipped', msg: g.msg, sig: flip(g.sig, 100) });
out.bad.push({ why: 'expiry changed', msg: g.msg.replace(/\d+$/, '9999999999'), sig: g.sig });
out.bad.push({ why: 'another message', msg: out.good[1].msg, sig: g.sig });
out.bad.push({ why: 'r = 0', msg: g.msg, sig: '0'.repeat(64) + g.sig.slice(64) });
out.bad.push({ why: 'too short', msg: g.msg, sig: g.sig.slice(0, 126) });
out.bad.push({ why: 'not hex', msg: g.msg, sig: 'zz' + g.sig.slice(2) });

const here = dirname(fileURLToPath(import.meta.url));
writeFileSync(join(here, 'vectors.json'), JSON.stringify(out, null, 1));
console.log('vectors.json', out.good.length, 'good', out.bad.length, 'bad');
console.log('PUB_X=' + pub.x);
console.log('PUB_Y=' + pub.y);
