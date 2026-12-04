/**
 * test-agent-pq-anchor-v2.mjs — the Node agent's possession-proven PQ commitment
 * (anchorAgentPqSigningKeyV2) against a REAL validator running xchat_pq_v2.
 *
 * Needs a local validator with the program loaded (use the dumped mainnet bytecode):
 *   solana program dump -u https://rpc.mainnet.x1.xyz F3ydfNgdM89BK5hDh7amVmt8AAGQSYCX1afb3EWZKGh8 prog.so
 *   solana-test-validator --reset --rpc-port 28899 --gossip-port 28001 \
 *       --dynamic-port-range 28010-28100 --bpf-program F3ydfNgdM89BK5hDh7amVmt8AAGQSYCX1afb3EWZKGh8 prog.so
 *   PQ_VALIDATOR=http://127.0.0.1:28899 node agent/test-agent-pq-anchor-v2.mjs
 * Without PQ_VALIDATOR it SKIPS (exit 0) and says so.
 */
import http from 'http';
import * as web3 from '@solana/web3.js';
import { Keypair, Connection, Transaction, TransactionInstruction, PublicKey, SystemProgram } from '@solana/web3.js';
import { sha256 } from '@noble/hashes/sha256';
import { randomBytes } from 'crypto';
import { anchorAgentPqSigningKeyV2, lookupPqSigningAnchor, derivePqSigningPDA } from './agent-anchor.js';
import { deriveMlDsaKeypair, mlDsaKeyHash } from '../webapp/public/xchat-pq-crypto.js';
import { anchorPqSigningKey, anchorSignKey } from '../webapp/public/xchat-pq-chain.js';
const V = process.env.PQ_VALIDATOR;
if (!V) { console.log('SKIPPED: set PQ_VALIDATOR to a local validator running xchat_pq_v2 (see header)'); process.exit(0); }
const _V = V, conn = new Connection(_V, 'confirmed');
const srv = http.createServer((q, r) => { let b = ''; q.on('data', (c) => b += c); q.on('end', async () => {
    const x = await fetch(V, { method: 'POST', headers: { 'content-type': 'application/json' }, body: b });
    r.writeHead(x.status, { 'content-type': 'application/json' }); r.end(await x.text()); }); }).listen(28555);
const apiBase = 'http://127.0.0.1:28555';
let pass = 0, fail = 0; const ok = (l, c) => { c ? pass++ : fail++; console.log((c ? '  ✓ ' : '  ✗ ') + l); };
const fund = async (pk) => conn.confirmTransaction(await conn.requestAirdrop(pk, 1e9), 'confirmed');
const agent = async () => {
    const signPrivKey = randomBytes(32), feeSeed = randomBytes(32), contactId = randomBytes(32);
    await fund(Keypair.fromSeed(feeSeed).publicKey);
    return { signPrivKey, feeSeed, contactId, hash: mlDsaKeyHash(deriveMlDsaKeypair(signPrivKey).mlDsaPubKey) };
};
const run = (a) => anchorAgentPqSigningKeyV2({ apiBase, identityFeePayerSeed: a.feeSeed, contactId: a.contactId, signPrivKey: a.signPrivKey, mlDsaKeyHash: a.hash });

console.log('[1] fresh agent');
const A = await agent(); const r1 = await run(A);
let l = await lookupPqSigningAnchor({ apiBase, contactId: A.contactId });
ok('anchored, reads back as v2 with our key hash', !r1.alreadyAnchored && r1.bindSig && l.found && l.version === 2 && Buffer.from(l.keyHash).equals(Buffer.from(A.hash)));
ok('second run is a no-op', (await run(A)).alreadyAnchored === true);

console.log('[2] agent with only a v1 commitment is upgraded');
const B = await agent(); const payer = Keypair.generate(); await fund(payer.publicKey);
await anchorPqSigningKey({ rpcUrl: V, keypair: payer, contactId: B.contactId, mlDsaKeyHash: B.hash, web3 });
l = await lookupPqSigningAnchor({ apiBase, contactId: B.contactId });
ok('before: v1 seen (version 1)', l.found && l.version === 1);
await run(B); l = await lookupPqSigningAnchor({ apiBase, contactId: B.contactId });
ok('after: v2', l.found && l.version === 2);

console.log('[3] squatter planted a v1 record with THEIR hash first');
const C = await agent();
await anchorPqSigningKey({ rpcUrl: V, keypair: payer, contactId: C.contactId, mlDsaKeyHash: new Uint8Array(32).fill(7), web3 });
await run(C); l = await lookupPqSigningAnchor({ apiBase, contactId: C.contactId });
ok('real agent still gets v2 with ITS key; squatter\'s v1 hash ignored', l.version === 2 && Buffer.from(l.keyHash).equals(Buffer.from(C.hash)));

console.log('[4] squatter bound the contactId to their own signing key first');
const D = await agent(); const sq = randomBytes(32);
await anchorSignKey({ rpcUrl: V, keypair: payer, contactId: D.contactId, signPrivKey: sq, web3 });
let err = ''; try { await run(D); } catch (e) { err = e.message; }
ok('refused with a clear message, nothing written', /DIFFERENT signing key/.test(err));
l = await lookupPqSigningAnchor({ apiBase, contactId: D.contactId });
ok('reader reports no commitment (binding present, v1 ignored)', !l.found && l.version === 2);

console.log('[5] unfunded fee payer');
const E = { ...(await agent()), feeSeed: randomBytes(32) }; err = '';
try { await anchorAgentPqSigningKeyV2({ apiBase: 'http://127.0.0.1:28555', identityFeePayerSeed: E.feeSeed, contactId: E.contactId, signPrivKey: E.signPrivKey, mlDsaKeyHash: E.hash }); } catch (e) { err = e.message; }
ok('fails with a "fund <address>" message', /unfunded — fund [1-9A-HJ-NP-Za-km-z]{32,44}/.test(err));
console.log(`\n${pass} passed, ${fail} failed`); srv.close(); process.exit(fail ? 1 : 0);
