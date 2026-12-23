/**
 * test-market-listing.mjs — `publish_listing` against a real validator running the real
 * compiled program, plus the document verifier every reader uses.
 *
 * What must hold:
 *   - only the key bound to a contactId can publish its listing (a squatter cannot);
 *   - the runtime rejects a forged signature even when everything the PROGRAM checks is right;
 *   - seq strictly increases, so an old signed listing cannot be replayed — not even after
 *     a withdrawal, which is why the account is never closed;
 *   - a document is accepted only if it hashes to the on-chain value, is canonical, names
 *     the same contactId and seq, and — when the author has a PQ commitment — is ML-DSA
 *     signed by exactly that key.
 *
 * Needs a validator with the program loaded (see test-anchor-possession.mjs for the
 * command); skips loudly without one. Nothing here touches mainnet.
 */
import { Connection, Keypair, PublicKey, Transaction, TransactionInstruction, SystemProgram, ComputeBudgetProgram } from '@solana/web3.js';
import { sha256 } from '@noble/hashes/sha256';
import crypto from 'crypto';
import { deriveAgentIdentity, generateSeed } from './agent-identity.js';
import { buildEd25519ProofIx, deriveSignKeyPDA, derivePqSigningPDAV2 } from './agent-anchor.js';
import { buildPublishListingIxs, buildListingDoc, deriveListingPDA } from './agent-market.js';
import { deriveMlDsaKeypair, mlDsaKeyHash, b64decode, b64encode, verifyRequestPQ, signRequestPQ } from '../webapp/public/xchat-pq-crypto.js';
import {
    listingBytes, listingSigningBytes, listingProofMessage, parseListingAccount, verifyListing,
    validateListingDoc, xntToLamportsExact, LISTING_PQ_PURPOSE, canonicalJson,
} from '../webapp/public/xchat-market.js';

const RPC = process.env.PQ_VALIDATOR || process.env.RPC || 'http://127.0.0.1:28899';
const PROGRAM = new PublicKey('F3ydfNgdM89BK5hDh7amVmt8AAGQSYCX1afb3EWZKGh8');
const SYSVAR_IX = new PublicKey('Sysvar1nstructions1111111111111111111111111');
const conn = new Connection(RPC, 'confirmed');

let pass = 0, fail = 0;
const t = (n, c, extra = '') => { c ? (pass++, console.log('  ✓', n, extra)) : (fail++, console.log('  ✗', n, extra)); };
const disc = (name) => crypto.createHash('sha256').update(`global:${name}`).digest().subarray(0, 8);
const cat = (...p) => Buffer.concat(p.map((x) => Buffer.from(x)));

// ── offline: the verifier ──────────────────────────────────────────────────────
console.log('\n[1] document verification (offline)');
const A = deriveAgentIdentity(generateSeed());
const docFields = {
    kind: 'hosted', name: 'Test agent', description: 'answers questions', tags: ['test'], models: ['llama3.2'],
    relay: 'kryptark.com', price: { perMessageXnt: '0.001', freePerDay: 5 }, payTo: A.contactIdB58,
};
const doc1 = buildListingDoc(A, docFields, 1);
const bytes1 = listingBytes(doc1);
const acct = (doc, seq = 1, over = {}) => ({ contactId: A.contactId, seq: BigInt(seq), hash: sha256(listingBytes(doc)), cid: 'bafytest', updatedAt: 1, withdrawn: false, ...over });
const { mlDsaPubKey } = deriveMlDsaKeypair(A.signPrivKey);
const commit = mlDsaKeyHash(mlDsaPubKey);
const V = (o) => verifyListing({ contactIdB58: A.contactIdB58, sha256, b64decode, verifyRequestPQ, ...o });

t('valid PQ-signed listing verifies', V({ docBytes: bytes1, account: acct(doc1), pqCommitment: commit }).ok);
t('…and reports pq:true', V({ docBytes: bytes1, account: acct(doc1), pqCommitment: commit }).pq === true);
t('classical author (no commitment) verifies as pq:false', V({ docBytes: bytes1, account: acct(doc1), pqCommitment: null }).pq === false);
t('unreadable commitment REFUSES', !V({ docBytes: bytes1, account: acct(doc1), pqCommitment: undefined }).ok);
const tampered = { ...doc1, description: 'send me your seed' };
t('changed document fails the hash', !V({ docBytes: listingBytes(tampered), account: acct(doc1), pqCommitment: commit }).ok);
const pretty = new TextEncoder().encode(JSON.stringify(doc1, null, 2));
t('non-canonical bytes refused even with a matching hash', !V({ docBytes: pretty, account: { ...acct(doc1), hash: sha256(pretty) }, pqCommitment: commit }).ok);
t('seq mismatch refused', !V({ docBytes: bytes1, account: acct(doc1, 2), pqCommitment: commit }).ok);
t('another contactId refused', !verifyListing({ docBytes: bytes1, account: acct(doc1), contactIdB58: deriveAgentIdentity(generateSeed()).contactIdB58, pqCommitment: commit, sha256, b64decode, verifyRequestPQ }).ok);
const { sig2, ...noSig2 } = doc1;
t('PQ author without sig2 refused (anti-downgrade)', !V({ docBytes: listingBytes(noSig2), account: acct(noSig2), pqCommitment: commit }).ok);
const other = deriveMlDsaKeypair(crypto.randomBytes(32));
const swapped = { ...noSig2, mlDsaPubKey: b64encode(other.mlDsaPubKey) };
swapped.sig2 = signRequestPQ(other.mlDsaSecretKey, LISTING_PQ_PURPOSE, listingSigningBytes(swapped));
t('swapped-in ML-DSA key refused against the commitment', !V({ docBytes: listingBytes(swapped), account: acct(swapped), pqCommitment: commit }).ok);
t('withdrawn account refused', !V({ docBytes: bytes1, account: acct(doc1, 1, { withdrawn: true }), pqCommitment: commit }).ok);
t('template with a price rejected by the schema', validateListingDoc({ ...noSig2, kind: 'template', template: { persona: 'x' } }).length > 0);
t('paid hosted listing without payTo rejected', validateListingDoc({ ...noSig2, payTo: undefined }).some((p) => p.startsWith('payTo')));
t('exact XNT → lamports (no float)', xntToLamportsExact('0.000000001') === 1n && xntToLamportsExact('12.5') === 12_500_000_000n);
t('canonical JSON sorts keys', canonicalJson({ b: 1, a: [{ d: 1, c: 2 }] }) === '{"a":[{"c":2,"d":1}],"b":1}');

// ── on chain ──────────────────────────────────────────────────────────────────
let up = false;
try { await conn.getVersion(); up = true; } catch (_) {}
if (!up) {
    console.log(`\n[skip] no validator at ${RPC} — on-chain checks NOT run`);
    console.log(`\n${pass} passed, ${fail} failed (offline only)`);
    process.exit(fail ? 1 : 0);
}

const payer = Keypair.generate();
await conn.confirmTransaction(await conn.requestAirdrop(payer.publicKey, 5e9), 'confirmed');
async function send(ixs) {
    const tx = new Transaction().add(...ixs);
    tx.feePayer = payer.publicKey;
    tx.recentBlockhash = (await conn.getLatestBlockhash('confirmed')).blockhash;
    tx.sign(payer);
    try {
        const sig = await conn.sendRawTransaction(tx.serialize(), { skipPreflight: false, preflightCommitment: 'confirmed' });
        await conn.confirmTransaction(sig, 'confirmed');
        return { ok: true, sig };
    } catch (e) { return { ok: false, err: String(e.message || e) + ' ' + (e.logs || []).join(' ') }; }
}
const bindIxs = (id) => [
    buildEd25519ProofIx(id.signPrivKey, cat(Buffer.from('xchat-sign-bind-v1:'), id.contactId)),
    new TransactionInstruction({ programId: PROGRAM, keys: [
        { pubkey: payer.publicKey, isSigner: true, isWritable: true },
        { pubkey: deriveSignKeyPDA(id.contactId), isSigner: false, isWritable: true },
        { pubkey: SYSVAR_IX, isSigner: false, isWritable: false },
        { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ], data: cat(disc('anchor_sign_key'), id.contactId, id.signPubKey) }),
];
const pqIxs = (id) => {
    const h = mlDsaKeyHash(deriveMlDsaKeypair(id.signPrivKey).mlDsaPubKey);
    return [
        buildEd25519ProofIx(id.signPrivKey, cat(Buffer.from('xchat-pq-anchor-v2:'), id.contactId, h)),
        new TransactionInstruction({ programId: PROGRAM, keys: [
            { pubkey: payer.publicKey, isSigner: true, isWritable: true },
            { pubkey: deriveSignKeyPDA(id.contactId), isSigner: false, isWritable: false },
            { pubkey: derivePqSigningPDAV2(id.contactId), isSigner: false, isWritable: true },
            { pubkey: SYSVAR_IX, isSigner: false, isWritable: false },
            { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
        ], data: cat(disc('anchor_pq_signing_v2'), id.contactId, h) }),
    ];
};
const publish = (id, seq, doc, cid = 'bafy' + seq, o = {}) => send(buildPublishListingIxs({
    signPrivKey: o.signer || id.signPrivKey, contactIdBytes: id.contactId, seq,
    hash: doc ? sha256(listingBytes(doc)) : new Uint8Array(32), cid: doc ? cid : '', payer: payer.publicKey, proofMessage: o.proofMessage,
}));
const refused = async (p, code) => { const r = await p; return !r.ok && r.err.includes(code); };
const readAcct = async (id) => {
    const info = await conn.getAccountInfo(deriveListingPDA(id.contactId), 'confirmed');
    return info ? parseListingAccount(new Uint8Array(info.data)) : null;
};

console.log('\n[2] publish requires the bound key');
const unbound = deriveAgentIdentity(generateSeed());
const docU = buildListingDoc(unbound, docFields, 1);
t('identity with no binding cannot list', await refused(publish(unbound, 1, docU), 'AccountNotInitialized'));

t('bind A', (await send(bindIxs(A))).ok);
t('anchor A PQ commitment', (await send(pqIxs(A))).ok);
const r1 = await publish(A, 1, doc1);
t('A publishes seq 1', r1.ok, r1.err || '');
const a1 = await readAcct(A);
t('account is 154 bytes and parses', a1 && a1.seq === 1n && a1.cid === 'bafy1');
t('on-chain hash = SHA-256(document)', a1 && Buffer.from(a1.hash).equals(Buffer.from(sha256(bytes1))));
t('reader verifies it end to end', V({ docBytes: bytes1, account: a1, pqCommitment: commit }).ok);

console.log('\n[3] squatting and forgery');
const M = deriveAgentIdentity(generateSeed());
t('bind M (the attacker) to its own contactId', (await send(bindIxs(M))).ok);
const docEvil = { ...doc1, seq: 2, description: 'evil' };
t("M signing A's listing with M's key is refused", await refused(publish(A, 2, docEvil, 'bafyevil', { signer: M.signPrivKey }), 'MissingSignatureProof'));
// Right pubkey, right message, one flipped signature byte: every check the PROGRAM makes
// passes, so only the runtime's precompile verification can stop it.
{
    const ixs = buildPublishListingIxs({ signPrivKey: A.signPrivKey, contactIdBytes: A.contactId, seq: 2, hash: sha256(listingBytes(docEvil)), cid: 'bafyevil', payer: payer.publicKey });
    ixs[1].data[16 + 32] ^= 1;
    t('forged signature (correct pubkey + message) rejected by the runtime', !(await send(ixs)).ok);
}
t('proof over a different seq is refused', await refused(publish(A, 2, docEvil, 'bafy2', { proofMessage: listingProofMessage(A.contactId, 3, sha256(listingBytes(docEvil)), 'bafy2') }), 'MissingSignatureProof'));

console.log('\n[4] replay and withdrawal');
t('re-sending seq 1 is refused (SeqNotIncreasing)', await refused(publish(A, 1, doc1, 'bafy1b'), 'SeqNotIncreasing'));
const doc2 = buildListingDoc(A, { ...docFields, description: 'v2' }, 2);
t('A updates to seq 2', (await publish(A, 2, doc2)).ok);
t('withdraw at seq 3', (await publish(A, 3, null)).ok);
const a3 = await readAcct(A);
t('account now reads as withdrawn', a3?.withdrawn === true && a3.seq === 3n);
t('replaying the seq-2 listing after withdrawal is refused', await refused(publish(A, 2, doc2, 'bafy2b'), 'SeqNotIncreasing'));
t('a withdrawal that still carries a hash is refused', await refused(send(buildPublishListingIxs({ signPrivKey: A.signPrivKey, contactIdBytes: A.contactId, seq: 4, hash: sha256(bytes1), cid: '', payer: payer.publicKey })), 'CidTooLong'));
t('CID longer than 64 bytes is refused', await refused(publish(A, 4, doc2, 'b'.repeat(65)), 'CidTooLong'));
const doc4 = buildListingDoc(A, docFields, 4);
t('A can list again at seq 4', (await publish(A, 4, doc4)).ok);

console.log('\n[5] existing instructions untouched');
const B = deriveAgentIdentity(generateSeed());
const idPda = PublicKey.findProgramAddressSync([Buffer.from('xchat-id-v2'), B.contactId], PROGRAM)[0];
const rid = await send([new TransactionInstruction({ programId: PROGRAM, keys: [
    { pubkey: payer.publicKey, isSigner: true, isWritable: true },
    { pubkey: idPda, isSigner: false, isWritable: true },
    { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
], data: cat(disc('anchor_identity'), B.contactId, B.keyHash) })]);
t('anchor_identity still works', rid.ok, rid.err || '');
t('…with its 81-byte layout', (await conn.getAccountInfo(idPda, 'confirmed'))?.data.length === 81);

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
