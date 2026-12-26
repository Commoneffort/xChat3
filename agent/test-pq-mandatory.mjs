// Accounts stored before post-quantum keys existed: someone holding only the classical key must not
// get in; the owner's current app must. Boots its own relay on :14780 with a stand-in X1 node.
import { mkdirSync, mkdtempSync, cpSync, symlinkSync, writeFileSync, rmSync } from 'fs';
import { tmpdir } from 'os'; import { join, dirname } from 'path'; import { fileURLToPath } from 'url'; import { spawn } from 'child_process';
import http from 'http'; import crypto from 'crypto'; import WS from 'ws';
import { deriveAgentIdentity } from './agent-identity.js';
import { deriveMlDsaKeypair, signRaw, signRegistrationPQ, signRequestPQ, signAuthChallengePQ, buildAuthChallengeDigest, b64encode, b64decode } from '../webapp/public/xchat-pq-crypto.js';
const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..'), PORT = 14780, BASE = `http://127.0.0.1:${PORT}`, enc = (s) => new TextEncoder().encode(s);
let pass = 0, fail = 0; const t = (n, c, x = '') => { c ? (pass++, console.log('  ✓', n)) : (fail++, console.log('  ✗', n, x)); };
const dir = mkdtempSync(join(tmpdir(), 'pqm-')); mkdirSync(join(dir, 'webapp')); mkdirSync(join(dir, 'data'));
cpSync(join(ROOT, 'webapp/server.js'), join(dir, 'webapp/server.js')); symlinkSync(join(ROOT, 'webapp/public'), join(dir, 'webapp/public')); cpSync(join(ROOT, 'tools/site-pq'), join(dir, 'tools/site-pq'), { recursive: true });
cpSync(join(ROOT, 'package.json'), join(dir, 'package.json')); symlinkSync(join(ROOT, 'node_modules'), join(dir, 'node_modules'));
const mk = () => { const i = deriveAgentIdentity(new Uint8Array(crypto.randomBytes(32))), d = deriveMlDsaKeypair(i.signPrivKey); return { ...i, sk: d.mlDsaSecretKey, pub: b64encode(d.mlDsaPubKey) }; };
const A = mk(), other = mk();
writeFileSync(join(dir, 'data/identities.json'), JSON.stringify({ [A.contactIdB58]: { mlKemPubKey: A.mlKemPubKeyB64, signPubKey: A.signPubKeyB64, relayDomain: null } }));
const rk = crypto.generateKeyPairSync('ed25519'), relayPub = rk.publicKey.export({ type: 'spki', format: 'der' }).slice(12).toString('base64');   // a relay first started under another name
writeFileSync(join(dir, 'data/relay-identity.json'), JSON.stringify({ privateKey: rk.privateKey.export({ type: 'pkcs8', format: 'der' }).slice(16).toString('base64'), publicKey: relayPub, domain: '192.0.2.1:9443' }));
let down = false;   // stand-in X1 node: nothing committed, or unreachable
const node = http.createServer(async (q, s) => { let b = ''; for await (const c of q) b += c; if (down) { s.statusCode = 500; return s.end('{}'); } const j = JSON.parse(b), one = (r) => ({ jsonrpc: '2.0', id: r.id, result: { context: { slot: 1 }, value: r.method === 'getMultipleAccounts' ? r.params[0].map(() => null) : null } }); s.setHeader('content-type', 'application/json'); s.end(JSON.stringify(Array.isArray(j) ? j.map(one) : one(j))); }).listen(14785, '127.0.0.1');
let log = ''; const p = spawn(process.execPath, ['webapp/server.js'], { cwd: dir, env: { PATH: process.env.PATH, HOME: dir, PORT: String(PORT), HTTPS_PORT: String(PORT + 1), TLS_CERT: dir + '/n', TLS_KEY: dir + '/n', RELAY_DOMAIN: 'x.invalid', REQUIRE_ONCHAIN_REGISTRATION: 'false', KNOWN_RELAYS: '', BOOTSTRAP_RELAYS: '', IPFS_API_URL: '', RPC_UPSTREAM: 'http://127.0.0.1:14785', API_RATE_LIMIT_PER_MIN: '5000' } });
p.stdout.on('data', (x) => { log += x; }); p.stderr.on('data', (x) => { log += x; });
const login = (make) => new Promise((done) => { const ws = new WS(`${BASE.replace('http', 'ws')}/ws?contactId=${A.contactIdB58}`), to = setTimeout(() => { ws.close(); done('timeout'); }, 8000);
    ws.on('message', (raw) => { const m = JSON.parse(raw); if (m.type === 'auth_challenge') { const n = b64decode(m.nonce); ws.send(JSON.stringify({ type: 'auth_response', sig: b64encode(signRaw(A.signPrivKey, buildAuthChallengeDigest(n))), ...make(n) })); } else if (m.type === 'auth_success') { clearTimeout(to); ws.close(); done('in'); } });
    ws.on('close', () => { clearTimeout(to); done('refused'); }); ws.on('error', () => {}); });
const post = async (path, body) => (await fetch(BASE + path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })).status;
const hint = (sig2) => { const cid = 'bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi', m = enc(`archive-hint:${A.contactIdB58}:${other.contactIdB58}:${cid}:1`); return post('/api/archive-hint', { from: A.contactIdB58, contactId: other.contactIdB58, cid, seq: 1, sig: b64encode(signRaw(A.signPrivKey, m)), ...(sig2 ? { sig2: signRequestPQ(A.sk, 'archive-hint', m) } : {}) }); };
try {
    for (let i = 0; i < 100; i++) { try { if ((await fetch(BASE + '/api/relay/info')).ok) break; } catch {} await new Promise((r) => setTimeout(r, 150)); }
    { const i = await (await fetch(BASE + '/api/relay/info')).json(); t('the relay gives its configured name, not the one from its first run, and keeps its key', i.domain === 'x.invalid' && i.publicKey === relayPub, i.domain); }
    t('Ed25519 alone cannot sign in', await login(() => ({})) === 'refused');
    t('…nor with a post-quantum signature but no key', await login((n) => ({ sig2: signAuthChallengePQ(A.sk, n) })) === 'refused');
    t('…nor with a key it cannot prove', await login((n) => ({ mlDsaPubKey: A.pub, sig2: signAuthChallengePQ(other.sk, n) })) === 'refused');
    t('Ed25519 alone cannot make a signed request', await hint(false) === 401);
    t('Ed25519 alone cannot refresh the registration', await post('/api/identity', { contactId: A.contactIdB58, mlKemPubKey: A.mlKemPubKeyB64, signPubKey: A.signPubKeyB64, sig: b64encode(signRaw(A.signPrivKey, enc(`${A.contactIdB58}:${A.mlKemPubKeyB64}:${A.signPubKeyB64}`))) }) === 403);
    { const r = await login((n) => ({ mlDsaPubKey: A.pub, sig2: signAuthChallengePQ(A.sk, n) })); t('the current app signs in', r === 'in', r + log.slice(-300)); }
    const three = `${A.contactIdB58}:${A.mlKemPubKeyB64}:${A.signPubKeyB64}`, ext = enc(`${three}:${A.pub}`);
    t('…and registers its key', await post('/api/identity', { contactId: A.contactIdB58, mlKemPubKey: A.mlKemPubKeyB64, signPubKey: A.signPubKeyB64, sig: b64encode(signRaw(A.signPrivKey, enc(three))), mlDsaPubKey: A.pub, mlDsaBindSig: b64encode(signRaw(A.signPrivKey, ext)), mlDsaSig: signRegistrationPQ(A.sk, ext) }) === 200);
    t('…after which its requests work', await hint(true) === 200); down = true;
    t('…and Ed25519 alone still cannot sign in', await login(() => ({})) === 'refused');
} finally { p.kill('SIGKILL'); node.close(); await new Promise((r) => setTimeout(r, 200)); rmSync(dir, { recursive: true, force: true }); }
console.log(`\n${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
