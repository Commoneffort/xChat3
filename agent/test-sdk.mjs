// The developer SDK (sdk/kryptark-sdk.mjs). Offline: bundle is current, input checks, key rules.
// With PQ_VALIDATOR=http://127.0.0.1:<port> (local validator running xchat_pq_v2): two new
// identities register on chain, exchange messages through a real relay, and a hostile relay is refused.
import { mkdirSync, mkdtempSync, cpSync, symlinkSync, readFileSync, rmSync } from 'fs';
import { tmpdir } from 'os'; import { join, dirname } from 'path'; import { fileURLToPath } from 'url'; import { spawn, execFileSync } from 'child_process'; import http from 'http';
const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..'), url = process.env.PQ_VALIDATOR;
let pass = 0, fail = 0; const t = (n, c, x = '') => { c ? (pass++, console.log('  ✓', n)) : (fail++, console.log('  ✗', n, x)); };
const no = async (f) => { try { await f(); return ''; } catch (e) { return e.message; } }, wait = (ms) => new Promise((r) => setTimeout(r, ms));
const dir = mkdtempSync(join(tmpdir(), 'sdk-'));
console.log('[1] offline');
execFileSync('bash', ['tools/sdk/build.sh', join(dir, 'b.mjs')], { cwd: ROOT });
t('committed bundle is current (tools/sdk/build.sh)', readFileSync(join(dir, 'b.mjs'), 'utf8') === readFileSync(join(ROOT, 'sdk/kryptark-sdk.mjs'), 'utf8'));
const S = await import('../sdk/kryptark-sdk.mjs');
const seedA = S.newSeed(), A = new S.Kryptark({ seed: seedA, relay: 'http://e2e.localtest.me:14790', name: 'Shop' });
t('same seed, same ID', new S.Kryptark({ seed: seedA }).id === A.id && S.newSeed() !== S.newSeed());
{ const { deriveAgentIdentity } = await import('./agent-identity.js'); const { b64decode } = await import('../webapp/public/xchat-pq-crypto.js'); t('same ID as the agent runtime and kchat', deriveAgentIdentity(b64decode(seedA)).contactIdB58 === A.id); }
t('bad seed refused', /32 bytes/.test(await no(() => new S.Kryptark({ seed: 'AAAA' })))); t('plain http relay refused', /https/.test(await no(() => new S.Kryptark({ seed: seedA, relay: 'http://example.com' }))));
t('app commands refused', /command/.test(await no(() => A.send(A.id, '__PAYMENT_CONFIRM__:{}')))); t('empty and huge refused', /characters/.test(await no(() => A.send(A.id, ''))) && /characters/.test(await no(() => A.send(A.id, 'x'.repeat(100001)))));
t('not an ID', /not a Kryptark ID/.test(await no(() => A.send('hello', 'x'))));
t('the seed is not readable from the object', !JSON.stringify(A).includes(seedA) && !Object.keys(A).length);
if (url) {
    if (!/^http:\/\/(127\.0\.0\.1|localhost):/.test(url)) throw new Error('PQ_VALIDATOR must be local');
    const { default: web3 } = await import('@solana/web3.js'); const { deriveAgentIdentity } = await import('./agent-identity.js'); const { b64decode } = await import('../webapp/public/xchat-pq-crypto.js');
    const conn = new web3.Connection(url, 'confirmed');
    mkdirSync(join(dir, 'webapp')); mkdirSync(join(dir, 'data')); cpSync(join(ROOT, 'webapp/server.js'), join(dir, 'webapp/server.js')); symlinkSync(join(ROOT, 'webapp/public'), join(dir, 'webapp/public'));
    cpSync(join(ROOT, 'tools/site-pq'), join(dir, 'tools/site-pq'), { recursive: true }); cpSync(join(ROOT, 'package.json'), join(dir, 'package.json')); symlinkSync(join(ROOT, 'node_modules'), join(dir, 'node_modules'));
    let log = ''; const p = spawn(process.execPath, ['webapp/server.js'], { cwd: dir, env: { PATH: process.env.PATH, HOME: dir, PORT: '14790', HTTPS_PORT: '14791', TLS_CERT: dir + '/n', TLS_KEY: dir + '/n', RELAY_DOMAIN: 'e2e.localtest.me:14790', KNOWN_RELAYS: '', BOOTSTRAP_RELAYS: '', IPFS_API_URL: '', RPC_UPSTREAM: url, REQUIRE_ONCHAIN_REGISTRATION: 'true', API_RATE_LIMIT_PER_MIN: '5000' } });
    p.stdout.on('data', (x) => { log += x; }); p.stderr.on('data', (x) => { log += x; });
    const quiet = console.log; let evil;
    try {
        for (let i = 0; i < 100; i++) { try { if ((await fetch('http://127.0.0.1:14790/api/relay/info')).ok) break; } catch {} await wait(150); }
        console.log('[2] real relay, real program');
        const seedB = S.newSeed(), relay = 'http://e2e.localtest.me:14790', B = new S.Kryptark({ seed: seedB, relay }), mem = { v: null, get() { return this.v; }, set(s) { this.v = s; } };
        { const e = await no(() => A.send(B.id, 'hi')); t('sending to someone unregistered fails clearly', /known to the relay/.test(e), e); } t('connect before register fails clearly', /register\(\) first/.test(await no(() => B.connect())));
        for (const s of [seedA, seedB]) await conn.requestAirdrop(web3.Keypair.fromSeed(deriveAgentIdentity(b64decode(s)).identityFeePayerSeed.slice(0, 32)).publicKey, 5e8);
        await wait(1500); console.log = () => {}; const [ra, rb] = await Promise.all([A.register(), B.register()]); console.log = quiet;
        t('register: relay + keys on chain + post-quantum key', ra.ok && ra.onChain && ra.postQuantum && rb.ok && rb.onChain && rb.postQuantum, JSON.stringify([ra, rb]));
        const queued = await A.send(B.id, 'while you were away'); t('offline recipient: queued', queued.queued && !queued.delivered, JSON.stringify(queued));
        const got = []; let B2 = new S.Kryptark({ seed: seedB, relay, storage: mem }); B2.onMessage((m) => { got.push(m); if (m.text === 'ping') return m.reply('pong'); });
        const back = []; A.onMessage((m) => back.push(m)); await A.connect(); await B2.connect(); await wait(1200);
        t('delivered after connecting; the name intro is not shown as a message', got.length === 1 && got[0].text === 'while you were away' && got[0].from === A.id && got[0].postQuantum === true, JSON.stringify(got));
        const r = await A.send(B.id, 'ping'); await wait(800); t('live message confirmed by their app, reply arrives', r.delivered && back[0]?.text === 'pong' && back[0].from === B.id, JSON.stringify([r, back]));
        // replay: same envelope again, live and after a restart
        const of = globalThis.fetch; let env; globalThis.fetch = (u, i) => { if (String(u).endsWith('/api/relay') && i?.body?.includes('pq_message')) env = i.body; return of(u, i); }; await A.send(B.id, 'pay 5'); globalThis.fetch = of; await wait(400);
        const again = () => fetch(relay + '/api/relay', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: env }); await again(); await wait(500);
        t('replayed envelope ignored', got.filter((m) => m.text === 'pay 5').length === 1); B2.close(); await wait(300);
        B2 = new S.Kryptark({ seed: seedB, relay, storage: mem }); B2.onMessage((m) => got.push(m)); await B2.connect(); await again(); await wait(600); t('…also after a restart (storage)', got.filter((m) => m.text === 'pay 5').length === 1, got.length);
        t('damaged storage is an error, not a silent reset', /JSON/.test(await no(() => new S.Kryptark({ seed: seedB, relay, storage: { get: () => '{oops', set() {} } }).connect())));
        const warn = console.warn; let w = ''; console.warn = (...a) => { w += a.join(' '); }; const B3 = new S.Kryptark({ seed: seedB, relay }); await B3.connect(); await wait(1500); console.warn = warn;
        t('a second program with the same seed: the first stops, no endless fight', B3.connected && !B2.connected && /somewhere else/.test(w), w); B3.close();
        console.log('[3] hostile relay');
        const M = deriveAgentIdentity(b64decode(S.newSeed())); let mode = 'swap';
        evil = http.createServer(async (q, s) => { let b = ''; for await (const c of q) b += c; const f = await fetch(relay + q.url, q.method === 'POST' ? { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: b } : {}); let d = await f.json();
            if (q.url.startsWith('/api/identity/contact/')) { const { b64encode } = await import('../webapp/public/xchat-pq-crypto.js'); if (mode === 'swap') d = { ...d, mlKemPubKey: b64encode(M.mlKemPubKey), signPubKey: b64encode(M.signPubKey) }; else delete d.mlDsaPubKey; } if (mode === 'rpc' && q.url === '/api/rpc') { s.statusCode = 500; d = {}; } s.end(JSON.stringify(d)); }).listen(14792, '127.0.0.1'); await wait(100);
        const viaEvil = () => new S.Kryptark({ seed: seedA, relay: 'http://e2e.localtest.me:14792' }).send(B.id, 'secret');
        t('substituted keys refused', /do not match X1/.test(await no(viaEvil))); mode = 'strip'; t('withheld post-quantum key refused', /post-quantum/.test(await no(viaEvil))); mode = 'rpc'; t('unreadable chain refused', !!(await no(viaEvil)));
        A.close();
    } catch (e) { console.log = quiet; console.log(log.slice(-1500)); t('finished', false, e.stack); } finally { evil?.close(); p.kill('SIGINT'); await wait(300); }
} else console.log('[2] SKIPPED live part (set PQ_VALIDATOR)');
rmSync(dir, { recursive: true, force: true }); console.log(`\n${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
