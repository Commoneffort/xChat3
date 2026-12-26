// "Keep forever on X1": zip format, hostile archives, and (with VAULT_VALIDATOR=<rpc url>, a local
// validator cloning X1 Vault's mainnet program and its accounts) the full on-chain flow.
import web3 from '@solana/web3.js';
import { randomBytes } from 'crypto';
import { execFileSync } from 'child_process';
import { writeFileSync, mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import * as V from '../webapp/public/x1-vault.js';
let pass = 0, fail = 0;
const t = (n, c, x = '') => { c ? (pass++, console.log('  ✓', n, x)) : (fail++, console.log('  ✗', n, x)); };
const throws = async (f, re) => { try { await f(); return false; } catch (e) { return re ? re.test(e.message) : true; } };
const B = (s) => new TextEncoder().encode(s);

console.log('\n[1] archive');
const site = new Map([['index.html', B('<h1>hi</h1>'.repeat(300))], ['js/app.js', B('alert(1)')], ['empty.txt', B('')], ['manifest.json', B('{"files":{}}')], ['img.bin', new Uint8Array(randomBytes(3000))]]);
const zip = await V.zipSite(site), back = await V.unzipSite(zip);
t('round trip', back.size === 5 && [...site].every(([k, v]) => Buffer.compare(back.get(k), v) === 0));
t('deterministic', Buffer.compare(zip, await V.zipSite(new Map([...site].reverse()))) === 0);
const dir = mkdtempSync(join(tmpdir(), 'x1v-'));
try { writeFileSync(join(dir, 'a.zip'), zip); const out = execFileSync('python3', ['-I', '-c', 'import zipfile,sys;z=zipfile.ZipFile(sys.argv[1]);print(z.testzip(),len(z.namelist()))', join(dir, 'a.zip')]).toString().trim(); t('an ordinary zip tool opens it', out === 'None 5', out); } finally { rmSync(dir, { recursive: true }); }
for (const p of ['../x', '/etc/x', 'a/../b', 'a\\b', 'a//b', '', 'a\u0000']) t(`refuses the path ${JSON.stringify(p)}`, !V.safeSitePath(p));
t('refuses an archive holding ../', await throws(async () => V.unzipSite(await V.zipSite(new Map([['../x', B('a')]]))), /bad file name/));
const bomb = await V.zipSite(new Map([['b', new Uint8Array(3e6)]]));
{ const z = bomb.slice(), d = new DataView(z.buffer); const cd = d.getUint32(z.length - 6, true); d.setUint32(cd + 24, 10, true); t('declared size is enforced while unpacking', await throws(() => V.unzipSite(z), /larger than declared/)); }
t('total size limit', await throws(async () => V.unzipSite(await V.zipSite(new Map([['b', new Uint8Array(V.MAX_UNZIPPED_BYTES + 1)]]))), /too large/));
{ const z = zip.slice(); z[z.length >> 1] ^= 1; t('a flipped byte is caught', await throws(() => V.unzipSite(z))); }
t('junk is refused', await throws(() => V.unzipSite(new Uint8Array(randomBytes(500)))));

console.log('\n[2] writer key');
const h1 = V.contentHash(B('a')), h2 = V.contentHash(B('b')), sk = new Uint8Array(randomBytes(32));
t('same content, same key; other content, other key', Buffer.compare(V.deriveWriterSeed(sk, h1), V.deriveWriterSeed(sk, h1)) === 0 && Buffer.compare(V.deriveWriterSeed(sk, h1), V.deriveWriterSeed(sk, h2)) !== 0);

const url = process.env.VAULT_VALIDATOR;
if (!url) console.log('\n[3] on chain — SKIPPED (set VAULT_VALIDATOR=http://127.0.0.1:<port>)');
else {
    if (!/^http:\/\/(127\.0\.0\.1|localhost):/.test(url)) throw new Error('VAULT_VALIDATOR must be a local validator');
    console.log('\n[3] on chain (mainnet bytecode, local validator)');
    const rpc = V.makeRpc(url), wallet = web3.Keypair.generate(), key = new Uint8Array(randomBytes(32)), conn = new web3.Connection(url, 'confirmed');
    const settle = async (sig) => { for (let i = 0; i < 40; i++) { const s = (await conn.getSignatureStatuses([sig])).value[0]; if (s?.confirmationStatus && s.confirmationStatus !== 'processed') return s; await new Promise((r) => setTimeout(r, 500)); } throw new Error('unconfirmed'); };
    const give = async (to, n) => settle(await conn.requestAirdrop(to, n));
    await give(wallet.publicKey, 1e9);
    const data = await V.zipSite(new Map([['index.html', B('<h1>forever</h1>')], ['r.bin', new Uint8Array(randomBytes(+process.env.SIZE || 40_000))]]));
    const extraJson = JSON.stringify({ filename: 'quiz.x1.zip' });
    const q = await V.quoteVaultFile({ size: data.length, rpc, web3 });
    console.log('    quote', q.total / 1e9, 'XNT for', data.length, 'bytes;', q.transactions, 'transactions');
    const writer = web3.Keypair.fromSeed(V.deriveWriterSeed(key, V.contentHash(data)));
    await give(writer.publicKey, q.total);
    const before = await conn.getBalance(wallet.publicKey);
    // interrupted run: the connection dies after 25 sends
    let sent = 0; const flaky = async (m, p) => { if (m === 'sendTransaction' && ++sent > 25) throw new Error('custom program error: simulated crash'); return rpc(m, p); };
    t('an interrupted upload fails loudly', await throws(() => V.writeVaultFile({ bytes: data, extraJson, writer, finalOwner: wallet.publicKey, rpc: flaky, web3 })));
    const mid = await V.vaultUploadState({ bytes: data, writer, rpc, web3 });
    t('…and is seen as unfinished, ours', mid.file && !mid.sealed && mid.mine);
    t('an unfinished file is not readable', await throws(() => V.readVaultFile(mid.address, { rpc, web3 }), /never finished/));
    const t0 = Date.now(); let last = 0;
    const r = await V.writeVaultFile({ bytes: data, extraJson, writer, finalOwner: wallet.publicKey, rpc, web3, onProgress: (p) => { last = p; } });
    console.log('    finished in', ((Date.now() - t0) / 1000).toFixed(1), 's');
    t('resuming finishes it', last === 1 && !!r.address);
    const f = await V.readVaultFile(r.address, { rpc, web3 });
    t('read back byte for byte', Buffer.compare(f.bytes, data) === 0);
    t('the wallet owns the file', new web3.PublicKey(f.owner).equals(wallet.publicKey));
    t('name and type stored', f.mime === 'application/zip' && JSON.parse(f.extra).filename === 'quiz.x1.zip' && !f.encrypted);
    const got = (await conn.getBalance(wallet.publicKey)) - before, left = await conn.getBalance(writer.publicKey);
    console.log('    returned', got / 1e9, 'left', left, 'real cost', (q.total - got) / 1e9);
    t('the remainder came back', got > 0 && left === 0, `${got} ${left}`);
    t('quote covers it without being far off', (q.total - got) / q.total > 0.9);
    t('deposit and fee quoted to the lamport', Math.abs((await conn.getBalance(new web3.PublicKey(r.address))) + 0 - await rpc('getMinimumBalanceForRentExemption', [2540])) === 0);
    const again = await V.writeVaultFile({ bytes: data, extraJson, writer, finalOwner: wallet.publicKey, rpc, web3 }).catch((e) => e);
    t('running it again changes nothing', again.address === r.address, again.message || '');
    // refund of an unfinished one
    const d2 = new Uint8Array(randomBytes(25_000)), w2 = web3.Keypair.fromSeed(V.deriveWriterSeed(key, V.contentHash(d2)));
    const q2 = await V.quoteVaultFile({ size: d2.length, rpc, web3 }); await give(w2.publicKey, q2.total); sent = 0;
    await V.writeVaultFile({ bytes: d2, writer: w2, finalOwner: wallet.publicKey, rpc: flaky, web3 }).catch(() => {});
    const b2 = await conn.getBalance(wallet.publicKey); await V.refundVaultFile({ bytes: d2, writer: w2, to: wallet.publicKey, rpc, web3 });
    const ret = (await conn.getBalance(wallet.publicKey)) - b2;
    t('cancelling returns nearly everything', ret / q2.total > 0.9, `${(100 * ret / q2.total).toFixed(1)}%`);
    t('…and leaves nothing on chain', !(await V.vaultUploadState({ bytes: d2, writer: w2, rpc, web3 })).file);
    // hostile node
    const lie = async (m, p) => { const x = await rpc(m, p); if (m === 'getMultipleAccounts') { const b = Buffer.from(x.value[0].data[0], 'base64'); b[100] ^= 1; x.value[0].data[0] = b.toString('base64'); } return x; };
    t('a node that alters the bytes is caught', await throws(() => V.readVaultFile(r.address, { rpc: lie, web3 }), /do not match/));
    const own = async (m, p) => { const x = await rpc(m, p); if (m === 'getAccountInfo') x.value.owner = wallet.publicKey.toBase58(); return x; };
    t('an account of another program is refused', await throws(() => V.readVaultFile(r.address, { rpc: own, web3 }), /no X1 Vault file/));
    t('size limit', await throws(() => V.readVaultFile(r.address, { rpc, web3, maxBytes: 1000 }), /too large/));
    if (process.env.CU) { const sigs = await conn.getSignaturesForAddress(writer.publicKey, { limit: 200 }); const mx = {}; for (const s of sigs) { const x = await conn.getTransaction(s.signature, { maxSupportedTransactionVersion: 1, commitment: 'confirmed' }); const n = x.meta.logMessages.find((l) => /Instruction: (?!Transfer$)/.test(l))?.split(': ').pop(); mx[n] = Math.max(mx[n] || 0, x.meta.computeUnitsConsumed); } console.log('    max CU', mx); }
}
console.log(`\n${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
