#!/usr/bin/env node
/**
 * Release fingerprints: a list of SHA-256 hashes of every file the Kryptark app runs, whose own
 * hash is recorded on X1 by a release key. Anyone can then check that a server is handing out
 * the published app and not a changed one (x1-extension popup, or `check` below).
 *
 *   node tools/release/release.mjs make                     write webapp/public/release.json
 *   node tools/release/release.mjs publish --key K.json     sign it with ML-DSA-65 (release.sig.json)
 *                                                           and record it on X1 (~0.0035 XNT the first
 *                                                           time, almost nothing after; --payer P.json)
 *   node tools/release/release.mjs check https://kryptark.com [--account A --pq-key H]
 *
 * The record is xchat_pq_v2's signed, strictly increasing listing record (publish_listing) under
 * an ID derived from the release key; the ML-DSA key comes from the same seed. So nobody without the key can write it, and an old
 * release can't be put back. Run make + publish on EVERY change to the app's files, or the check
 * reports a difference.
 */
import { createHash } from 'crypto'; import { readFileSync, writeFileSync } from 'fs'; import { join, dirname } from 'path'; import { fileURLToPath } from 'url';
import web3 from '@solana/web3.js';
import { publisherIdFor } from '../site-pq/site-publisher-pq.mjs';
import { buildEd25519ProofIx, deriveSignKeyPDA, XCHAT_PQ_V2_PROGRAM_ID } from '../../agent/agent-anchor.js';
import { buildPublishListingIxs, deriveListingPDA } from '../../agent/agent-market.js';
import { deriveMlDsaKeypair, b64encode } from '../../webapp/public/xchat-pq-crypto.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { parseRelease, readReleaseRecord, compareFiles, rpcOver, verifyReleaseSig, RELEASE_ACCOUNT, RELEASE_PQ_KEY, RELEASE_PQ_DOMAIN } from '../../x1-extension/release-check.js';
const { Keypair, Transaction, TransactionInstruction, PublicKey, SystemProgram, ComputeBudgetProgram } = web3;
const PUB = join(dirname(fileURLToPath(import.meta.url)), '../../webapp/public'), OUT = join(PUB, 'release.json'), SIG = join(PUB, 'release.sig.json');
const sha = (b) => createHash('sha256').update(b).digest(), [, , cmd, ...rest] = process.argv;
const opt = (n) => { const i = rest.indexOf('--' + n); return i < 0 ? null : rest[i + 1]; }, RPC = opt('rpc') || 'https://rpc.mainnet.x1.xyz';
export const releaseIdFor = (edPub) => publisherIdFor(edPub, 'xchat-release-v1:');

/** Everything the installed app consists of: the service worker and all it pins. */
export function releaseFiles(sw = readFileSync(join(PUB, 'sw.js'), 'utf8')) {
    const list = sw.slice(sw.indexOf('const PRECACHE = ['), sw.indexOf('];', sw.indexOf('const PRECACHE = ['))).replace(/^\s*\/\/.*$/gm, '');
    return ['/sw.js', ...[...list.matchAll(/'(\/[^']+)'/g)].map((m) => m[1])].sort();
}
export function makeRelease() {
    const sw = readFileSync(join(PUB, 'sw.js'), 'utf8'), version = sw.match(/CACHE_VERSION = '([^']+)'/)[1];
    return JSON.stringify({ v: 1, app: 'kryptark', version, files: Object.fromEntries(releaseFiles(sw).map((f) => [f, sha(readFileSync(join(PUB, f))).toString('hex')])) }, null, 1) + '\n';
}
/** The release's ML-DSA-65 signature file, and the hash that identifies the signing key. */
export function signRelease(bytes, key) {
    const { mlDsaPubKey, mlDsaSecretKey } = deriveMlDsaKeypair(key.secretKey.slice(0, 32));
    const sig = ml_dsa65.sign(sha(Buffer.concat([Buffer.from(RELEASE_PQ_DOMAIN), bytes])), mlDsaSecretKey);
    return { text: JSON.stringify({ v: 1, alg: 'ML-DSA-65', mlDsaPubKey: b64encode(mlDsaPubKey), sig: b64encode(sig) }) + '\n', pqKey: sha(mlDsaPubKey).toString('hex') };
}
const loadKey = (f) => Keypair.fromSecretKey(Uint8Array.from(JSON.parse(readFileSync(f, 'utf8'))));

export async function publish({ key, payer = key, bytes, rpc }) {
    const rel = parseRelease(bytes), id = releaseIdFor(key.publicKey.toBytes()), account = deriveListingPDA(id).toBase58();
    const send = async (ixs) => {
        const { value } = await rpc('getLatestBlockhash', [{ commitment: 'confirmed' }]), tx = new Transaction({ feePayer: payer.publicKey, recentBlockhash: value.blockhash }).add(...ixs); tx.sign(payer);
        const sig = await rpc('sendTransaction', [tx.serialize().toString('base64'), { encoding: 'base64', preflightCommitment: 'confirmed' }]);
        for (let i = 0; i < 60; i++) { await new Promise((r) => setTimeout(r, 1000)); const s = (await rpc('getSignatureStatuses', [[sig]]).catch(() => null))?.value?.[0]; if (s?.err) throw new Error('failed on chain: ' + JSON.stringify(s.err)); if (s?.confirmationStatus && s.confirmationStatus !== 'processed') return sig; }
        throw new Error('not confirmed after 60 s: ' + sig);
    };
    const bind = deriveSignKeyPDA(id), have = (await rpc('getAccountInfo', [bind.toBase58(), { encoding: 'base64', commitment: 'confirmed' }]))?.value;
    if (have && !Buffer.from(have.data[0], 'base64').subarray(40, 72).equals(Buffer.from(key.publicKey.toBytes()))) throw new Error('this release ID is bound to another key; use a new release key');
    if (!have) await send([ComputeBudgetProgram.setComputeUnitLimit({ units: 60_000 }), buildEd25519ProofIx(key.secretKey.slice(0, 32), Buffer.concat([Buffer.from('xchat-sign-bind-v1:'), id])),
        new TransactionInstruction({ programId: new PublicKey(XCHAT_PQ_V2_PROGRAM_ID), data: Buffer.concat([sha('global:anchor_sign_key').subarray(0, 8), id, key.publicKey.toBytes()]),
            keys: [{ pubkey: payer.publicKey, isSigner: true, isWritable: true }, { pubkey: bind, isSigner: false, isWritable: true }, { pubkey: new PublicKey('Sysvar1nstructions1111111111111111111111111'), isSigner: false, isWritable: false }, { pubkey: SystemProgram.programId, isSigner: false, isWritable: false }] })]);
    const now = await readReleaseRecord(account, rpc), hash = sha(bytes);
    if (now && now.hash === hash.toString('hex')) return { account, already: true };
    const sig = await send(buildPublishListingIxs({ signPrivKey: key.secretKey.slice(0, 32), contactIdBytes: id, seq: (now?.seq || 0) + 1, hash, cid: 'release:' + rel.version, payer: payer.publicKey }));
    return { account, sig, seq: (now?.seq || 0) + 1 };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
    const rpc = rpcOver(RPC);
    if (cmd === 'make') { const b = makeRelease(); writeFileSync(OUT, b); console.log(`${OUT}\n${Object.keys(JSON.parse(b).files).length} files, sha256 ${sha(b).toString('hex')}`); }
    else if (cmd === 'publish') {
        const b = readFileSync(OUT); if (b.toString() !== makeRelease()) throw new Error('release.json is out of date: run make first');
        const key = loadKey(opt('key')), s = signRelease(b, key); writeFileSync(SIG, s.text);
        const r = await publish({ key, payer: opt('payer') ? loadKey(opt('payer')) : key, bytes: b, rpc });
        console.log(r.already ? 'Already published.' : 'Published: ' + r.sig, '\nRelease record:', r.account, r.account === RELEASE_ACCOUNT && s.pqKey === RELEASE_PQ_KEY ? '' : `\nIn x1-extension/release-check.js set RELEASE_ACCOUNT to this address and RELEASE_PQ_KEY to ${s.pqKey}`);
    } else if (cmd === 'check') {
        const base = new URL(rest[0]).origin, get = async (p) => new Uint8Array(await (await fetch(base + p, { cache: 'no-store' }).then((r) => { if (!r.ok) throw new Error(`${p}: HTTP ${r.status}`); return r; })).arrayBuffer());
        const list = await get('/release.json'), rec = await readReleaseRecord(opt('account') || RELEASE_ACCOUNT, rpc); if (!rec) throw new Error('no release recorded on X1');
        if (sha(list).toString('hex') !== rec.hash) { console.log(`DIFFERENT: ${base} does not serve the list recorded on X1 (${rec.label}).`); process.exit(2); }
        if (!await verifyReleaseSig(list, Buffer.from(await get('/release.sig.json').catch(() => [])).toString(), opt('pq-key') || RELEASE_PQ_KEY, async (x) => sha(x).toString('hex'))) { console.log(`DIFFERENT: the list is not signed with the post-quantum release key.`); process.exit(2); }
        const files = parseRelease(list).files, got = {}; await Promise.all(Object.keys(files).map(async (f) => { got[f] = await get(f).then((b) => sha(b).toString('hex'), () => null); }));
        const bad = compareFiles(files, got); console.log(bad.length ? 'DIFFERENT:\n  ' + bad.join('\n  ') : `OK: all ${Object.keys(files).length} files match ${rec.label}, recorded on X1 ${new Date(rec.at * 1000).toISOString()}`); process.exit(bad.length ? 2 : 0);
    } else console.log(readFileSync(fileURLToPath(import.meta.url), 'utf8').split('*/')[0]);
}
