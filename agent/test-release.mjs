// Release fingerprints: the list covers the whole app, tampering is found, the extension's verdicts.
// With PQ_VALIDATOR=http://127.0.0.1:<port> also records releases with the real program.
import { createHash } from 'crypto'; import { readFileSync } from 'fs';
import web3 from '@solana/web3.js';
import { makeRelease, publish, releaseFiles, signRelease } from '../tools/release/release.mjs';
import { parseRelease, compareFiles, checkPage, verifyReleaseSig, readReleaseRecord, rpcOver, collectFromPage, RELEASE_ACCOUNT } from '../x1-extension/release-check.js';
let pass = 0, fail = 0; const t = (n, c, x = '') => { c ? (pass++, console.log('  ✓', n)) : (fail++, console.log('  ✗', n, x)); };
const no = async (f) => { try { await f(); return ''; } catch (e) { return e.message; } }, sha = (s) => createHash('sha256').update(s).digest('hex');
const text = makeRelease(), rel = parseRelease(text), n = Object.keys(rel.files).length;
console.log('[1] the list');
t('service worker, app, crypto and call worker are in it', ['/sw.js', '/index.html', '/xchat.js', '/xchat-pq-crypto.js', '/vendor/@noble/post-quantum/ml-kem.js', '/xchat-call-e2ee-worker.js', '/x1-vault.js'].every((f) => rel.files[f]) && n > 60, n);
t('commented-out entries are not', !releaseFiles("const PRECACHE = [\n '/a.js',\n // '/b.js',\n];").includes('/b.js'));
t('committed release.json is current (tools/release/release.mjs make)', readFileSync(new URL('../webapp/public/release.json', import.meta.url), 'utf8') === text);
t('not cached by the app itself', /pathname === '\/release\.json' \|\| url\.pathname === '\/release\.sig\.json'/.test(readFileSync(new URL('../webapp/public/sw.js', import.meta.url), 'utf8')));
for (const [name, f] of [['odd path', (r) => { r.files['/../x'] = 'a'.repeat(64); }], ['bad hash', (r) => { r.files['/xchat.js'] = 'x'; }], ['app file left out', (r) => { delete r.files['/xchat.js']; }], ['other app', (r) => { r.app = 'x'; }]]) { const r = JSON.parse(text); f(r); t('refused: ' + name, !!await no(() => parseRelease(JSON.stringify(r)))); }
console.log('[2] verdicts');
const rec = Buffer.alloc(154); rec.writeBigUInt64LE(3n, 40); Buffer.from(sha(text), 'hex').copy(rec, 48); const lab = 'release:' + rel.version; rec[80] = lab.length; rec.write(lab, 81); rec.writeBigInt64LE(1n, 145);
const chain = (o = {}) => async () => ({ value: { owner: 'F3ydfNgdM89BK5hDh7amVmt8AAGQSYCX1afb3EWZKGh8', data: [rec.toString('base64')], ...o } });
const relKey = web3.Keypair.generate(), signed = signRelease(Buffer.from(text), relKey), other = signRelease(Buffer.from(text), web3.Keypair.generate());
const page = (o = {}) => async (fn, [paths]) => { if (fn !== collectFromPage) throw new Error('?'); return { list: text, sig: o.sig !== undefined ? o.sig : signed.text, served: { ...rel.files }, stored: { ...rel.files }, ...(o.list !== undefined ? { list: o.list } : {}), ...(paths && o.f ? { [o.f]: { ...rel.files, '/xchat.js': o.v } } : {}) }; };
const v = async (o, rpc = chain(), account = 'A', pqKey = signed.pqKey) => (await checkPage({ run: page(o), rpc, account, pqKey, sha256: sha })).state;
t('all equal → ok', await v() === 'ok'); t('one file changed → bad', await v({ f: 'served', v: 'f'.repeat(64) }) === 'bad'); t('a file missing → bad', await v({ f: 'served', v: null }) === 'bad');
t('list changed to match the changed files → bad', await v({ list: text.replace('"v": 1', '"v":  1') }) === 'bad'); t('no list → bad', await v({ list: null }) === 'bad'); t('old copy in the browser → warning', await v({ f: 'stored', v: 'f'.repeat(64) }) === 'warn');
t('post-quantum signature missing, malformed, or by another key → bad', await v({ sig: null }) === 'bad' && await v({ sig: '{}' }) === 'bad' && await v({ sig: other.text }) === 'bad');
t('…or over another list', !await verifyReleaseSig(Buffer.from(text + ' '), signed.text, signed.pqKey, sha)); t('no pinned post-quantum key → never "ok"', await v({}, chain(), 'A', '') === 'none');
t('nothing recorded → never "ok"', await v({}, chain(), '') === 'none' && await v({}, async () => ({ value: null })) === 'none');
t('unreadable chain throws', !!await no(() => v({}, async () => { throw new Error('down'); })) && !!await no(() => v({}, async () => null)) && !!await no(() => v({}, chain({ owner: 'x' }))));
t('withdrawn record → none', await (async () => { const z = Buffer.from(rec); z[80] = 0; return v({}, chain({ data: [z.toString('base64')] })); })() === 'none');
t('popup reads X1 itself, not the site', /rpcOver\('https:\/\/rpc\.mainnet\.x1\.xyz'\)/.test(readFileSync(new URL('../x1-extension/popup/popup.js', import.meta.url), 'utf8')));
const url = process.env.PQ_VALIDATOR;
if (url) {
    console.log('[3] on chain'); if (!/^http:\/\/(127\.0\.0\.1|localhost):/.test(url)) throw new Error('PQ_VALIDATOR must be local');
    const conn = new web3.Connection(url, 'confirmed'), key = web3.Keypair.generate(), rpc = rpcOver(url);
    await conn.requestAirdrop(key.publicKey, 1e9); for (let i = 0; i < 40 && !await conn.getBalance(key.publicKey); i++) await new Promise((r) => setTimeout(r, 300));
    const a = await publish({ key, bytes: Buffer.from(text), rpc }), got = await readReleaseRecord(a.account, rpc); t('recorded and read back', got.hash === sha(text) && got.seq === 1 && got.label === rel.version.replace('kryptark-', ''), JSON.stringify(got));
    t('cost under 0.004 XNT', 1e9 - await conn.getBalance(key.publicKey) < 4e6); t('same release again costs nothing', (await publish({ key, bytes: Buffer.from(text), rpc })).already);
    const next = text.replace(rel.version, 'kryptark-next'); t('next release replaces it', (await publish({ key, bytes: Buffer.from(next), rpc })).seq === 2 && (await readReleaseRecord(a.account, rpc)).label === 'next');
} else console.log('[3] SKIPPED (set PQ_VALIDATOR)');
console.log(`\n${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
