// Web Push: opt-in, signed, only to real push services, no content, quiet housekeeping.
// Boots its own relay on :14760 from an isolated copy.
import { mkdirSync, mkdtempSync, cpSync, symlinkSync, writeFileSync, readFileSync, rmSync, statSync, existsSync } from 'fs';
import { tmpdir } from 'os'; import { join, dirname } from 'path'; import { fileURLToPath } from 'url'; import { spawn } from 'child_process';
import crypto from 'crypto';
import { deriveAgentIdentity } from './agent-identity.js';
import { deriveMlDsaKeypair, signRaw, signRequestPQ, b64encode } from '../webapp/public/xchat-pq-crypto.js';
const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..'), PORT = 14760, BASE = `http://127.0.0.1:${PORT}`;
let pass = 0, fail = 0; const t = (n, c, x = '') => { c ? (pass++, console.log('  ✓', n)) : (fail++, console.log('  ✗', n, x)); };
const dir = mkdtempSync(join(tmpdir(), 'push-')); mkdirSync(join(dir, 'webapp')); mkdirSync(join(dir, 'data'));
// The relay under test records its outgoing push requests instead of sending them.
const src = readFileSync(join(ROOT, 'webapp/server.js'), 'utf8'), a = 'async function proxyFetch(url, {';
if (!src.includes(a)) throw new Error('proxyFetch moved');
writeFileSync(join(dir, 'webapp/server.js'), src.replace(a, `async function proxyFetch(url, o = {}) { if (/googleapis|mozilla|apple/.test(url)) { console.log('PUSHED ' + JSON.stringify({ url, h: o.headers, body: o.reqBody ?? null, method: o.method })); return { statusCode: /gone/.test(url) ? 410 : 201, body: Buffer.alloc(0) }; } return realProxyFetch(url, o); }\nasync function realProxyFetch(url, {`));
symlinkSync(join(ROOT, 'webapp/public'), join(dir, 'webapp/public')); cpSync(join(ROOT, 'tools/site-pq'), join(dir, 'tools/site-pq'), { recursive: true });
cpSync(join(ROOT, 'package.json'), join(dir, 'package.json')); symlinkSync(join(ROOT, 'node_modules'), join(dir, 'node_modules'));
const mk = () => { const id = deriveAgentIdentity(new Uint8Array(crypto.randomBytes(32))); return { ...id, dsa: deriveMlDsaKeypair(id.signPrivKey), dsaPub: b64encode(deriveMlDsaKeypair(id.signPrivKey).mlDsaPubKey) }; };
const sk = (id) => { deriveMlDsaKeypair(id.signPrivKey); return deriveMlDsaKeypair(id.signPrivKey).mlDsaSecretKey; };
const A = mk(), B = mk();
writeFileSync(join(dir, 'data/identities.json'), JSON.stringify(Object.fromEntries([A, B].map((i) => [i.contactIdB58, { mlKemPubKey: i.mlKemPubKeyB64, signPubKey: i.signPubKeyB64, mlDsaPubKey: i.dsaPub, relayDomain: null }]))));
let log = '', p;
const boot = async () => { p = spawn(process.execPath, ['webapp/server.js'], { cwd: dir, env: { PATH: process.env.PATH, HOME: dir, PORT: String(PORT), HTTPS_PORT: String(PORT + 1), TLS_CERT: dir + '/n', TLS_KEY: dir + '/n', RELAY_DOMAIN: 'x.invalid', REQUIRE_ONCHAIN_REGISTRATION: 'false', KNOWN_RELAYS: '', BOOTSTRAP_RELAYS: '', IPFS_API_URL: '', API_RATE_LIMIT_PER_MIN: '5000' } });
    p.stdout.on('data', (x) => { log += x; }); p.stderr.on('data', (x) => { log += x; });
    for (let i = 0; i < 100; i++) { try { if ((await fetch(BASE + '/api/relay/info')).ok) return; } catch {} await new Promise((r) => setTimeout(r, 150)); } throw new Error(log.slice(-800)); };
const pushes = () => [...log.matchAll(/PUSHED (.*)/g)].map((m) => JSON.parse(m[1]));
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const FCM = 'https://fcm.googleapis.com/fcm/send/abc';
const req = async (id, op, endpoint, o = {}) => { const ts = o.ts ?? Math.floor(Date.now() / 1000), pur = o.purpose || `push-${op}`; const m = new TextEncoder().encode(`${pur}:${id.contactIdB58}:${ts}:${o.signed || endpoint}`);
    const r = await fetch(`${BASE}/api/push/${op}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ contactId: id.contactIdB58, timestamp: ts, endpoint, sig: b64encode(signRaw((o.by || id).signPrivKey, m)), ...(o.no2 ? {} : { sig2: signRequestPQ(sk(o.by || id), pur, m) }) }) }); return r.status; };
const msg = (to, extra = {}) => fetch(BASE + '/api/relay', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ to, type: 'pq_message', id: crypto.randomUUID(), from: 'x', kemCt: 'SECRETKEM', blob: 'SECRETBLOB', matchTag: 'a', timestamp: Date.now(), ...extra }) }).then((r) => r.json());
try {
    await boot();
    console.log('[1] who may subscribe');
    t('nobody subscribed: no push', (await msg(A.contactIdB58)).queued && (await wait(100), pushes().length === 0));
    for (const e of ['http://fcm.googleapis.com/x', 'https://127.0.0.1/x', 'https://evil.com/x', 'https://fcm.googleapis.com.evil.com/x', 'https://fcm.googleapis.com:8443/x', 'https://u:p@fcm.googleapis.com/x', 'https://evilpush.apple.com/x', 'x'])
        t(`refuses ${e}`, await req(A, 'subscribe', e) === 400);
    t('someone else cannot subscribe for me', await req(A, 'subscribe', FCM, { by: B }) === 401);
    t('Ed25519 alone is refused', await req(A, 'subscribe', FCM, { no2: true }) === 401);
    t('old request refused', await req(A, 'subscribe', FCM, { ts: Math.floor(Date.now() / 1000) - 500 }) === 401);
    t('signature is bound to the address', await req(A, 'subscribe', FCM, { signed: FCM + 'z' }) === 401);
    t('an unsubscribe signature cannot subscribe', await req(A, 'subscribe', FCM, { purpose: 'push-unsubscribe' }) === 401);
    { const st = await req(A, 'subscribe', FCM); t('the owner can', st === 200, st + ' ' + log.slice(-300)); }
    console.log('[2] what is sent');
    const key = (await (await fetch(BASE + '/api/push/key')).json()).key;
    t('key is an uncompressed P-256 point', Buffer.from(key, 'base64url').length === 65 && Buffer.from(key, 'base64url')[0] === 4);
    await msg(A.contactIdB58, { quiet: true }); await wait(100); t('housekeeping does not wake anyone', pushes().length === 0);
    await msg(A.contactIdB58); await wait(150); const [s] = pushes();
    t('a queued message does', pushes().length === 1 && s.method === 'POST' && s.url === FCM);
    t('empty: no body, nothing about the message', s.body === null && s.h['Content-Length'] === '0' && !/SECRET/.test(JSON.stringify(s)) && !JSON.stringify(s).includes(A.contactIdB58));
    const [, jwt, k] = s.h.Authorization.match(/^vapid t=(.+), k=(.+)$/), [h, c, g] = jwt.split('.'), kb = Buffer.from(k, 'base64url');
    const pub = crypto.createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: kb.subarray(1, 33).toString('base64url'), y: kb.subarray(33).toString('base64url') }, format: 'jwk' });
    const claims = JSON.parse(Buffer.from(c, 'base64url'));
    t('valid VAPID token', k === key && crypto.verify('sha256', Buffer.from(`${h}.${c}`), { key: pub, dsaEncoding: 'ieee-p1363' }, Buffer.from(g, 'base64url')) && claims.aud === 'https://fcm.googleapis.com' && claims.exp - Date.now() / 1000 < 86400);
    await msg(A.contactIdB58); await wait(100); t('a burst is one push', pushes().length === 1);
    { const s = readFileSync(join(ROOT, 'webapp/server.js'), 'utf8'), gaps = s.match(/const PUSH_GAPS_MS = .*/)[0], i = s.indexOf('function notifyByPush('), body = s.slice(i, s.indexOf('\n}\n', i) + 3);
      let now = 1e12, n = 0; const push = new Function('pushSubs', 'pushLast', 'PUSH_MAX_IDS', 'wsClientsByContact', 'vapidHeader', 'proxyFetch', 'Date', `${gaps}\n${body}\nreturn notifyByPush;`)(new Map([['A', ['https://x/y']]]), new Map(), 9, new Map(), () => 'x', async () => { n++; return { statusCode: 201 }; }, class extends Date { static now() { return now; } });
      for (let s2 = 0; s2 < 8 * 3600; s2 += 5) { push('A'); now += 5000; } t('a stranger writing all night: about one an hour, not thousands', n >= 5 && n < 15, n); }
    console.log('[3] one browser, one account; cleanup; restart');
    t('B signs in on the same browser', await req(B, 'subscribe', FCM) === 200);
    await wait(900); let d = JSON.parse(readFileSync(join(dir, 'data/push.json'))); t('A no longer wakes it', !d[A.contactIdB58] && d[B.contactIdB58].length === 1);
    t('files are owner-only', (statSync(join(dir, 'data/push.json')).mode & 0o77) === 0 && (statSync(join(dir, 'data/push-vapid.json')).mode & 0o77) === 0);
    for (let i = 0; i < 7; i++) await req(A, 'subscribe', `https://updates.push.services.mozilla.com/${i}`);
    p.kill('SIGINT'); await new Promise((r) => p.once('exit', r)); d = JSON.parse(readFileSync(join(dir, 'data/push.json')));
    t('at most 5 devices, saved on shutdown', d[A.contactIdB58].length === 5);
    log = ''; await boot(); t('key survives a restart', (await (await fetch(BASE + '/api/push/key')).json()).key === key);
    await msg(A.contactIdB58); await wait(150); t('subscriptions survive a restart', pushes().length === 5);
    t('unsubscribe', await req(B, 'unsubscribe', FCM) === 200); await msg(B.contactIdB58); await wait(100); t('…stops it', pushes().length === 5);
    await req(B, 'subscribe', 'https://web.push.apple.com/gone'); await msg(B.contactIdB58); await wait(1000);
    t('a dead subscription is dropped', !JSON.parse(readFileSync(join(dir, 'data/push.json')))[B.contactIdB58]);
    t('no push address or account in the log', !log.replace(/PUSHED .*/g, '').includes(A.contactIdB58) && !/services\.mozilla\.com\/\d/.test(log.replace(/PUSHED .*/g, '')));
} finally { p.kill('SIGKILL'); await wait(300); rmSync(dir, { recursive: true, force: true }); }
console.log(`\n${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
