// Relay side of "Keep forever on X1": /forever/<address>/, linking a name, and serving the name
// from the chain when IPFS is gone. Needs VAULT_VALIDATOR=http://127.0.0.1:<port>
// (local validator cloning X1 Vault's mainnet program and accounts); skips without it.
import web3 from '@solana/web3.js'; import crypto from 'crypto'; import http from 'http';
import { mkdirSync, mkdtempSync, cpSync, symlinkSync, writeFileSync, rmSync } from 'fs';
import { tmpdir } from 'os'; import { join, dirname } from 'path'; import { fileURLToPath } from 'url'; import { spawn } from 'child_process';
import { deriveAgentIdentity } from './agent-identity.js';
import { signRaw, signManifestHybrid, deriveMlDsaKeypair, b64encode } from '../webapp/public/xchat-pq-crypto.js';
import * as V from '../webapp/public/x1-vault.js';
const url = process.env.VAULT_VALIDATOR;
if (!url) { console.log('SKIPPED (set VAULT_VALIDATOR)\n0 passed, 0 failed'); process.exit(0); }
if (!/^http:\/\/(127\.0\.0\.1|localhost):/.test(url)) throw new Error('VAULT_VALIDATOR must be a local validator');
const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..'), PORT = 14770, BASE = `http://127.0.0.1:${PORT}`;
let pass = 0, fail = 0; const t = (n, c, x = '') => { c ? (pass++, console.log('  ✓', n)) : (fail++, console.log('  ✗', n, x)); };
const B = (s) => new TextEncoder().encode(s), sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
const rpc = V.makeRpc(url), conn = new web3.Connection(url, 'confirmed'), wallet = web3.Keypair.generate();
const me = deriveAgentIdentity(new Uint8Array(crypto.randomBytes(32)));
const stranger = deriveAgentIdentity(new Uint8Array(crypto.randomBytes(32)));
function site(html, tamper, by = me, edOnly = false) {
    const f = new Map([['index.html', B(html)], ['js/a.js', B('console.log(1)')]]);
    const m = { version: 1, domain: 'quiz.x1', files: Object.fromEntries([...f].map(([k, v]) => [k, sha(v)])), created_at: Math.floor(Date.now() / 1000), sig_pubkey: b64encode(by.signPubKey), sig: null };
    if (edOnly) { m.sig = b64encode(signRaw(by.signPrivKey, B(JSON.stringify(Object.fromEntries(Object.keys(m).filter((k) => k !== 'sig').sort().map((k) => [k, m[k]])))))); }
    else { if (by !== me) { m.contact_id = by.contactIdB58; m.ml_dsa_pubkey = b64encode(deriveMlDsaKeypair(by.signPrivKey).mlDsaPubKey); } signManifestHybrid(m, by.signPrivKey); } tamper?.(f, m);
    f.set('manifest.json', B(JSON.stringify(m, null, 2))); return f;
}
async function store(files, mime) {
    const bytes = files instanceof Uint8Array ? files : await V.zipSite(files), w = web3.Keypair.generate(), q = await V.quoteVaultFile({ size: bytes.length, rpc, web3 });
    await conn.requestAirdrop(w.publicKey, q.total); for (let i = 0; i < 40 && !(await conn.getBalance(w.publicKey)); i++) await new Promise((r) => setTimeout(r, 400));
    return (await V.writeVaultFile({ bytes, ...(mime ? { mime } : {}), writer: w, finalOwner: wallet.publicKey, rpc, web3 })).address;
}
await conn.requestAirdrop(wallet.publicKey, 1e9);
const v1 = site('<h1>one</h1>'), v2 = site('<h1>two</h1>');
const [a1, a2, aBadFile, aBadSig, aText, aEdOnly, aStranger] = await Promise.all([store(v1), store(v2), store(site('<h1>x</h1>', (f) => f.set('js/a.js', B('evil')))), store(site('<h1>y</h1>', (_, m) => { m.domain = 'other.x1'; })), store(B('hello ' + Math.random()), 'text/plain'), store(site('<h1>ed</h1>', null, me, true)), store(site('<h1>who</h1>', null, stranger))]);
// fake IPFS node holding version 1 under one CID
const CID = 'QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG'; let ipfsUp = true;
const ipfs = http.createServer((q, s) => { const u = new URL(q.url, 'http://x'), arg = u.searchParams.get('arg') || ''; const d = ipfsUp && u.pathname.endsWith('/cat') && arg.startsWith(CID + '/') && v1.get(arg.slice(CID.length + 1)); if (!d) { s.statusCode = 500; return s.end('{}'); } s.end(Buffer.from(d)); }).listen(14775, '127.0.0.1');
const dir = mkdtempSync(join(tmpdir(), 'fv-')); mkdirSync(join(dir, 'webapp')); mkdirSync(join(dir, 'data'));
cpSync(join(ROOT, 'webapp/server.js'), join(dir, 'webapp/server.js')); symlinkSync(join(ROOT, 'webapp/public'), join(dir, 'webapp/public'));
cpSync(join(ROOT, 'tools/site-pq'), join(dir, 'tools/site-pq'), { recursive: true }); cpSync(join(ROOT, 'package.json'), join(dir, 'package.json')); symlinkSync(join(ROOT, 'node_modules'), join(dir, 'node_modules'));
writeFileSync(join(dir, 'data/sites.json'), JSON.stringify({ 'quiz.x1': { cid: CID, sigPubkey: b64encode(me.signPubKey), mlDsaPubKey: b64encode(deriveMlDsaKeypair(me.signPrivKey).mlDsaPubKey), ts: 1 } }));
let log = '', p; const boot = async (env = {}) => { p = spawn(process.execPath, ['webapp/server.js'], { cwd: dir, env: { PATH: process.env.PATH, HOME: dir, PORT: String(PORT), HTTPS_PORT: String(PORT + 1), TLS_CERT: dir + '/n', TLS_KEY: dir + '/n', RELAY_DOMAIN: 'x.invalid', KNOWN_RELAYS: '', BOOTSTRAP_RELAYS: '', IPFS_API_URL: 'http://127.0.0.1:14775', IPFS_GATEWAY: 'https://ipfs.invalid', RPC_UPSTREAM: url, API_RATE_LIMIT_PER_MIN: '5000', ...env } });
    p.stdout.on('data', (x) => { log += x; }); p.stderr.on('data', (x) => { log += x; });
    for (let i = 0; i < 100; i++) { try { if ((await fetch(BASE + '/api/relay/info')).ok) return; } catch {} await new Promise((r) => setTimeout(r, 150)); } throw new Error(log.slice(-800)); };
const stop = () => new Promise((r) => { p.once('exit', r); p.kill('SIGINT'); });
const get = async (path) => { const r = await fetch(BASE + path, { redirect: 'manual' }); return { s: r.status, b: await r.text(), h: r.headers }; };
const link = async (domain, address) => (await fetch(BASE + '/api/site-forever', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ domain, address }) })).status;
try {
    await boot(); let r;
    console.log('[1] reading a site from the chain');
    r = await get(`/forever/${a1}/`); t('index page', r.s === 200 && r.b === '<h1>one</h1>' && /text\/html/.test(r.h.get('content-type')), r.s + r.b.slice(0, 200));
    t('sandboxed, never same-origin', /^sandbox /.test(r.h.get('content-security-policy')) && !/allow-same-origin/.test(r.h.get('content-security-policy')));
    r = await get(`/forever/${a1}/js/a.js`); t('other files, right type, sandboxed', r.b === 'console.log(1)' && /javascript/.test(r.h.get('content-type')) && /^sandbox /.test(r.h.get('content-security-policy')));
    r = await get(`/forever/${a1}`); t('adds the trailing slash', r.s === 302 && r.h.get('location') === `/forever/${a1}/`);
    t('missing file', (await get(`/forever/${a1}/nope`)).s === 404); t('path tricks', [400, 404].includes((await get(`/forever/${a1}/..%2f..%2fetc%2fpasswd`)).s));
    t('not an address', (await get('/forever/hello/')).s === 400); t('address with nothing', (await get(`/forever/${wallet.publicKey}/`)).s === 404);
    console.log('[2] only signed Kryptark sites');
    r = await get(`/forever/${aBadFile}/`); t('a file the signature does not cover', r.s === 404 && /signed list/.test(r.b), r.b);
    r = await get(`/forever/${aBadSig}/`); t('a changed manifest', r.s === 404 && /not a signed website/.test(r.b), r.b);
    r = await get(`/forever/${aText}/`); t('any other X1 Vault file', r.s === 404 && /not a website/.test(r.b), r.b);
    r = await get(`/forever/${aEdOnly}/`); t('only an Ed25519 signature', r.s === 404 && /ml_dsa_sig|ML-DSA|post-quantum/i.test(r.b), r.b);
    r = await get(`/forever/${aStranger}/`); t('a post-quantum key nothing on X1 ties to the publisher', r.s === 404 && /post-quantum/.test(r.b), r.b);
    console.log('[3] a name and its on-chain copy');
    t('the name works from IPFS', /one/.test((await get('/quiz.x1')).b));
    t('another version is refused', await link('quiz.x1', a2) === 409); t('unknown name refused', await link('nobody.x1', a1) === 404); t('a bad archive is refused', await link('quiz.x1', aBadSig) === 400);
    t('the current version is accepted', await link('quiz.x1', a1) === 200);
    await stop(); ipfsUp = false; await boot();
    r = await get('/quiz.x1'); t('IPFS gone, after a restart: the name still works', r.s === 200 && /one/.test(r.b) && r.h.get('x-x1-sig-status') === 'verified', r.s + r.b.slice(0, 300));
    t('its other files too', (await get('/quiz.x1/js/a.js')).b === 'console.log(1)');
    await stop(); await boot({ FOREVER_HIDDEN: a1 }); t('an operator can stop showing one', (await get(`/forever/${a1}/`)).s === 404 && (await get(`/forever/${a2}/`)).s === 200);
} finally { p.kill('SIGKILL'); ipfs.close(); await new Promise((r) => setTimeout(r, 200)); rmSync(dir, { recursive: true, force: true }); }
console.log(`\n${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
