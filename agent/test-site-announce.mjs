// Who may point a published .x1 name at a site, and in what order. Boots a throwaway relay with
// its own data folder; no network. SERVER=<path> runs the checks against another server.js.
import { mkdirSync, mkdtempSync, cpSync, symlinkSync, writeFileSync, readFileSync, rmSync } from 'fs';
import { join, dirname } from 'path'; import { fileURLToPath } from 'url'; import { spawn } from 'child_process'; import { createServer } from 'http'; import { tmpdir } from 'os';
import { ed25519 } from '@noble/curves/ed25519';
import { deriveAgentIdentity } from './agent-identity.js';
import { deriveMlDsaKeypair, signRequestPQ, b64encode, b58encode } from '../webapp/public/xchat-pq-crypto.js';
const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
let pass = 0, fail = 0;
const ok = (c, m) => { c ? pass++ : fail++; console.log((c ? '  ✓ ' : '  ✗ ') + m); };
const enc = (s) => new TextEncoder().encode(s), now = () => Math.floor(Date.now() / 1000);
const alice = deriveAgentIdentity(new Uint8Array(32).fill(1)), mallory = deriveAgentIdentity(new Uint8Array(32).fill(2)), away = deriveAgentIdentity(new Uint8Array(32).fill(3));
const pq = (id) => deriveMlDsaKeypair(id.signPrivKey);
const reg = (id) => ({ mlKemPubKey: id.mlKemPubKeyB64, signPubKey: id.signPubKeyB64, mlDsaPubKey: b64encode(pq(id).mlDsaPubKey), relayDomain: 'x.invalid' });
const cid = (c) => 'Qm' + c.repeat(44);

const dir = mkdtempSync(join(process.env.SCRATCH || tmpdir(), 'announce-'));
mkdirSync(join(dir, 'webapp')); mkdirSync(join(dir, 'data'));
cpSync(process.env.SERVER || join(ROOT, 'webapp/server.js'), join(dir, 'webapp/server.js'));
symlinkSync(join(ROOT, 'webapp/public'), join(dir, 'webapp/public')); cpSync(join(ROOT, 'tools/site-pq'), join(dir, 'tools/site-pq'), { recursive: true });
cpSync(join(ROOT, 'package.json'), join(dir, 'package.json')); symlinkSync(join(ROOT, 'node_modules'), join(dir, 'node_modules'));
const data = (n, v) => writeFileSync(join(dir, 'data', n), JSON.stringify(v)), saved = (n) => JSON.parse(readFileSync(join(dir, 'data', n), 'utf8'));
data('identities.json', { [alice.contactIdB58]: reg(alice), [mallory.contactIdB58]: reg(mallory) });
data('names.json', { 'alice.x1': { contactId: alice.contactIdB58, claimedAt: 1 }, 'away.x1': { contactId: away.contactIdB58, claimedAt: 1, peerSource: 'peer.example' } });
data('sites.json', { 'away.x1': { cid: cid('z'), sigPubkey: away.signPubKeyB64 } });
data('archive-hints.json', { [`${alice.contactIdB58}:${mallory.contactIdB58}`]: { cid: cid('h'), seq: 5, ts: 1 } });
// A chain on which nobody has committed a post-quantum key.
const rpc = createServer((q, s) => { let b = ''; q.on('data', (d) => b += d).on('end', () => { const { id, method, params } = JSON.parse(b || '{}');
    s.end(JSON.stringify({ jsonrpc: '2.0', id, result: { value: method === 'getMultipleAccounts' ? params[0].map(() => null) : null } })); }); });
await new Promise((r) => rpc.listen(0, '127.0.0.1', r)); const RPC = `http://127.0.0.1:${rpc.address().port}`;
const PORT = 14730, B = `http://127.0.0.1:${PORT}`;
let out = '';
const p = spawn(process.execPath, [join(dir, 'webapp/server.js')], { cwd: dir, env: { PATH: process.env.PATH, HOME: dir, PORT: String(PORT), HTTPS_PORT: String(PORT + 1), TLS_CERT: join(dir, 'no'), TLS_KEY: join(dir, 'no2'), RELAY_DOMAIN: 'x.invalid',
    REQUIRE_ONCHAIN_REGISTRATION: 'false', KNOWN_RELAYS: '', BOOTSTRAP_RELAYS: '', IPFS_API_URL: '', API_RATE_LIMIT_PER_MIN: '5000', RPC_UPSTREAM: RPC, X1_MAINNET_RPC: RPC } });
p.stdout.on('data', (d) => out += d); p.stderr.on('data', (d) => out += d);
const done = (code) => { p.kill(); rmSync(dir, { recursive: true, force: true }); process.exit(code); };
let up = false; for (let i = 0; i < 100 && !up; i++) { up = await fetch(B + '/api/relay/info').then((r) => r.ok, () => false); if (!up) await new Promise((r) => setTimeout(r, 150)); }
if (!up) { console.log('  ✗ the test relay did not start\n' + out.slice(-600)); done(1); }
let ip = 0; // each request from its own address: the announce limit is not what is tested
const post = async (path, body) => { const r = await fetch(B + path, { method: 'POST', headers: { 'content-type': 'application/json', 'x-real-ip': `198.51.100.${++ip}` }, body: JSON.stringify(body) }); return { status: r.status, ...(await r.json().catch(() => ({}))) }; };
const announce = (id, domain, c, ts = now(), extra = {}) => { const m = enc(`site-announce:v1:${domain}:${c}:${ts}`);
    return post('/api/relay/site-announce', { domain, cid: c, manifestHash: '0'.repeat(64), timestamp: now(), announceTimestamp: ts, sigPubkey: id.signPubKeyB64,
        announceSig: b64encode(ed25519.sign(m, id.signPrivKey)), announceSig2: signRequestPQ(pq(id).mlDsaSecretKey, 'site-announce', m), ...extra }); };
const live = async (d) => { await new Promise((r) => setTimeout(r, 900)); return saved('sites.json')[d]?.cid; };

console.log('\n[1] only the owner moves a name');
let r = await announce(alice, 'alice.x1', cid('a')); ok(r.status === 200 && await live('alice.x1') === cid('a'), 'the owner publishes');
r = await post('/api/relay/site-announce', { domain: 'alice.x1', cid: cid('b'), manifestHash: '0'.repeat(64), timestamp: now(), replicated: true });
ok(r.status === 400 && await live('alice.x1') === cid('a'), 'an unsigned "replicated" notice is refused (it used to take over any name)');
r = await announce(mallory, 'alice.x1', cid('b')); ok(r.status === 403, 'someone else\'s signature is refused');
r = await announce(mallory, 'away.x1', cid('b')); ok(r.status === 503 && await live('away.x1') === cid('z'), 'a name synced from a peer: refused when the owner\'s key can\'t be looked up');

console.log('\n[2] an old announcement can\'t bring an old version back');
const t = now(); await announce(alice, 'alice.x1', cid('c'), t + 5);
r = await announce(alice, 'alice.x1', cid('a'), t + 1); ok(r.status === 409, 'older than the live version: refused');
r = await announce(alice, 'alice.x1', cid('d'), t - 4000); ok(r.status === 400, 'signed over an hour ago and sent directly: refused');
r = await announce(alice, 'alice.x1', cid('d'), t + 90000); ok(r.status === 400, 'dated in the future: refused');
r = await announce(alice, 'alice.x1', cid('c'), t + 5); ok(r.duplicate, 'the same announcement twice is a duplicate');
ok(await live('alice.x1') === cid('c') && saved('sites.json')['alice.x1'].ts === t + 5, 'the newest one stays, with its time');

console.log('\n[3] "ok" means it was stored');
await post('/api/relay/site-announce', { cid: cid('e'), manifestHash: '0'.repeat(64), timestamp: now() });
await announce(alice, 'alice.x1', cid('e'), t + 6); ok(await live('alice.x1') === cid('e'), 'uploading without a name first, then with it');
await announce(alice, 'alice.x1', cid('c'), t + 7); ok(await live('alice.x1') === cid('c'), 'going back to the previous version');
r = await announce(alice, 'alice.x1', cid('f'), t + 8, { fromRelay: 'relay.invalid', senderPubkey: 'AAAA', relaySig: 'AAAA' });
r = await announce(alice, 'alice.x1', cid('f'), t + 8); ok(!r.duplicate && await live('alice.x1') === cid('f'), 'a copy with a broken relay signature does not block the real one');

console.log('\n[4] backup hints');
const hint = async (id, c, seq, extra = {}) => { const m = enc(`archive-hint:${alice.contactIdB58}:${id}:${c}:${seq}`); return post('/api/archive-hint', { from: alice.contactIdB58, contactId: id, cid: c, seq, sig: b64encode(ed25519.sign(m, alice.signPrivKey)), sig2: signRequestPQ(pq(alice).mlDsaSecretKey, 'archive-hint', m), ...extra }); };
const opaque = b58encode(new Uint8Array(32).fill(9)), old = mallory.contactIdB58, keys = async () => { await new Promise((r) => setTimeout(r, 900)); return Object.keys(saved('archive-hints.json')); };
r = await hint(opaque, cid('g'), 3, { replaces: old }); ok(r.ok && r.replaced === false && (await keys()).length === 2, 'the old entry stays while it is the newer one');
r = await hint(opaque, cid('g'), 6, { replaces: old }); const k = await keys();
ok(r.replaced === true && k.length === 1 && k[0].endsWith(opaque), 'then it is deleted, and the file no longer names the contact');
r = await hint(opaque, cid('g'), 6, { replaces: old }); ok(r.skipped && r.replaced, 'repeating it is harmless');
ok((await hint(opaque, cid('g'), 2 ** 60)).status === 400, 'a number JavaScript can\'t count past is refused');

console.log(`\n${pass} passed, ${fail} failed`); done(fail ? 1 : 0);
