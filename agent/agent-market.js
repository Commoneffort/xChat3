/**
 * agent-market.js — publish to and read from the on-chain agent marketplace (Node).
 *
 * Shared by kchat and the Node agent. The format and verification rules live in
 * webapp/public/xchat-market.js so the browser and the relay apply the same ones.
 *
 * Publishing is one transaction (Ed25519 proof + publish_listing), paid by the identity's
 * disposable fee payer — the same address that paid its identity anchors, so it links
 * nothing new. A fresh identity funded by the faucet pool has enough left for it.
 */
import { Keypair, PublicKey, Transaction, TransactionInstruction, SystemProgram, ComputeBudgetProgram } from '@solana/web3.js';
import { sha256 } from '@noble/hashes/sha256';
import { httpRequest } from './agent-http.js';
import {
    XCHAT_PQ_V2_PROGRAM_ID, makeRpc, makeVerifyRpc, buildEd25519ProofIx, ensureFeePayerFunded,
    deriveSignKeyPDA, lookupPqSigningAnchor,
} from './agent-anchor.js';
import { b58encode, b58decode, b64encode, b64decode, deriveMlDsaKeypair, signRequestPQ, verifyRequestPQ } from '../webapp/public/xchat-pq-crypto.js';
import {
    LISTING_SEED, LISTING_ACCOUNT_SIZE, LISTING_PQ_PURPOSE, LISTING_VERSION,
    canonicalJson, listingBytes, listingSigningBytes, listingProofMessage,
    parseListingAccount, validateListingDoc, verifyListing,
} from '../webapp/public/xchat-market.js';

const IX_PUBLISH_LISTING = sha256(new TextEncoder().encode('global:publish_listing')).slice(0, 8);
const SYSVAR_IX = new PublicKey('Sysvar1nstructions1111111111111111111111111');
// Listing account (154 B) rent ≈ 1.96M lamports + one transaction's fees + payer rent floor.
export const LISTING_PUBLISH_LAMPORTS = 1_962_720 + 890_880 + 800_000;
const CU_PUBLISH_LISTING = 60_000;

export function deriveListingPDA(contactIdBytes) {
    return PublicKey.findProgramAddressSync([new TextEncoder().encode(LISTING_SEED), contactIdBytes], new PublicKey(XCHAT_PQ_V2_PROGRAM_ID))[0];
}

/** Read one listing account. Returns parseListingAccount() output or null. */
export async function readListingAccount({ apiBase, insecure, contactIdBytes }) {
    const rpc = makeVerifyRpc({ apiBase, insecure });
    const v = (await rpc('getAccountInfo', [deriveListingPDA(contactIdBytes).toBase58(), { encoding: 'base64', commitment: 'confirmed' }]))?.value;
    if (!v?.data) return null;
    return parseListingAccount(new Uint8Array(Buffer.from(v.data[0], 'base64')));
}

/** Build and PQ-sign a listing document for this identity. `fields` = everything but the
 *  identity/signature fields. */
export function buildListingDoc(identity, fields, seq) {
    const { mlDsaPubKey, mlDsaSecretKey } = deriveMlDsaKeypair(identity.signPrivKey);
    const doc = {
        ...fields,
        v: LISTING_VERSION,
        contactId: identity.contactIdB58,
        seq,
        updatedAt: Date.now(),
        mlDsaPubKey: b64encode(mlDsaPubKey),
    };
    // Drop undefined so canonical form is stable.
    for (const k of Object.keys(doc)) if (doc[k] === undefined) delete doc[k];
    const problems = validateListingDoc(doc);
    if (problems.length) throw new Error('listing invalid: ' + problems.join(', '));
    doc.sig2 = signRequestPQ(mlDsaSecretKey, LISTING_PQ_PURPOSE, listingSigningBytes(doc));
    return doc;
}

async function uploadDoc({ apiBase, insecure, bytes }) {
    const boundary = '----kryptark' + Date.now().toString(16);
    const body = Buffer.concat([
        Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="listing.json"\r\nContent-Type: application/json\r\n\r\n`),
        Buffer.from(bytes), Buffer.from(`\r\n--${boundary}--\r\n`),
    ]);
    const headers = { 'Content-Type': `multipart/form-data; boundary=${boundary}`, 'Content-Length': body.length };
    // vault.x1.xyz first (pins are not leased), then the relay's own node.
    const targets = [
        ['https://vault.x1.xyz/ipfs/api/v0/add?pin=true', false],
        [`${apiBase}/api/ipfs-add?pin=true`, insecure],
    ];
    for (const [url, ins] of targets) {
        try {
            const res = await httpRequest(url, { method: 'POST', headers, body, insecure: ins, timeout: 30000 });
            if (!res.ok) continue;
            const lines = res.text().trim().split('\n');
            const hash = JSON.parse(lines[lines.length - 1]).Hash;
            if (hash) return hash;
        } catch (_) {}
    }
    throw new Error('could not store the listing on IPFS (vault.x1.xyz and the relay both failed)');
}

/** Tell a relay about a listing so its market index shows it right away. Best effort —
 *  every relay also rebuilds its index from the chain. */
export async function announceListing({ apiBase, insecure, contactIdB58, bytes }) {
    const body = JSON.stringify({ contactId: contactIdB58, doc: Buffer.from(bytes).toString('utf8') });
    try {
        const res = await httpRequest(`${apiBase}/api/market/listing`, { method: 'POST', headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) }, body, insecure, timeout: 20000 });
        return res.ok;
    } catch (_) { return false; }
}

/** The three instructions of a publish: CU limit, Ed25519 proof, publish_listing.
 *  Exported so tests exercise the exact bytes the client sends. */
export function buildPublishListingIxs({ signPrivKey, contactIdBytes, seq, hash, cid, payer, proofMessage = null }) {
    const cidBytes = Buffer.from(cid || '', 'utf8');
    const data = Buffer.alloc(8 + 32 + 8 + 32 + 4 + cidBytes.length);
    let o = 0;
    Buffer.from(IX_PUBLISH_LISTING).copy(data, o); o += 8;
    Buffer.from(contactIdBytes).copy(data, o); o += 32;
    data.writeBigUInt64LE(BigInt(seq), o); o += 8;
    Buffer.from(hash).copy(data, o); o += 32;
    data.writeUInt32LE(cidBytes.length, o); o += 4;
    cidBytes.copy(data, o);
    return [
        ComputeBudgetProgram.setComputeUnitLimit({ units: CU_PUBLISH_LISTING }),
        buildEd25519ProofIx(signPrivKey, proofMessage || listingProofMessage(contactIdBytes, seq, hash, cid || '')),
        new TransactionInstruction({
            programId: new PublicKey(XCHAT_PQ_V2_PROGRAM_ID),
            keys: [
                { pubkey: payer, isSigner: true, isWritable: true },
                { pubkey: deriveSignKeyPDA(contactIdBytes), isSigner: false, isWritable: false },
                { pubkey: deriveListingPDA(contactIdBytes), isSigner: false, isWritable: true },
                { pubkey: SYSVAR_IX, isSigner: false, isWritable: false },
                { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
            ],
            data,
        }),
    ];
}

async function sendPublishTx({ apiBase, insecure, identity, seq, hash, cid, payerSeed }) {
    const rpc = makeRpc({ apiBase, insecure });
    const payer = Keypair.fromSeed((payerSeed || identity.identityFeePayerSeed).slice(0, 32));
    const funded = await ensureFeePayerFunded({ apiBase, insecure, feePayer: payer, rpc, minLamports: LISTING_PUBLISH_LAMPORTS, allowFaucet: false });
    if (!funded) {
        const e = new Error(`the listing fee payer needs ~${(LISTING_PUBLISH_LAMPORTS / 1e9).toFixed(4)} XNT — send it to ${payer.publicKey.toBase58()} and run the command again`);
        e.fundAddress = payer.publicKey.toBase58();
        throw e;
    }
    const { value } = await rpc('getLatestBlockhash', [{ commitment: 'finalized' }]);
    const tx = new Transaction({ feePayer: payer.publicKey, recentBlockhash: value.blockhash });
    for (const ix of buildPublishListingIxs({ signPrivKey: identity.signPrivKey, contactIdBytes: identity.contactId, seq, hash, cid, payer: payer.publicKey })) tx.add(ix);
    tx.sign(payer);
    const sig = await rpc('sendTransaction', [tx.serialize().toString('base64'), { encoding: 'base64', preflightCommitment: 'confirmed' }]);
    for (let i = 0; i < 30; i++) {
        await new Promise((r) => setTimeout(r, 2000));
        const st = (await rpc('getSignatureStatuses', [[sig]]).catch(() => null))?.value?.[0];
        if (st?.err) throw new Error(`listing transaction failed: ${JSON.stringify(st.err)}`);
        if (st && (st.confirmationStatus === 'confirmed' || st.confirmationStatus === 'finalized')) return sig;
    }
    throw new Error('listing transaction not confirmed after 60s');
}

/** Publish (or update) this identity's listing. Returns { sig, cid, seq, doc }. */
export async function publishListing({ apiBase, insecure = false, identity, fields, payerSeed = null }) {
    const prev = await readListingAccount({ apiBase, insecure, contactIdBytes: identity.contactId });
    const seq = prev ? Number(prev.seq) + 1 : 1;
    const doc = buildListingDoc(identity, fields, seq);
    const bytes = listingBytes(doc);
    if (bytes.length > 64 * 1024) throw new Error('listing is larger than 64 KB — shorten the knowledge or persona');
    const hash = sha256(bytes);
    const cid = await uploadDoc({ apiBase, insecure, bytes });
    const sig = await sendPublishTx({ apiBase, insecure, identity, seq, hash, cid, payerSeed });
    await announceListing({ apiBase, insecure, contactIdB58: identity.contactIdB58, bytes });
    return { sig, cid, seq, doc };
}

/** Withdraw this identity's listing (a new seq with no document). */
export async function withdrawListing({ apiBase, insecure = false, identity, payerSeed = null }) {
    const prev = await readListingAccount({ apiBase, insecure, contactIdBytes: identity.contactId });
    if (!prev || prev.withdrawn) return { already: true };
    const seq = Number(prev.seq) + 1;
    const sig = await sendPublishTx({ apiBase, insecure, identity, seq, hash: new Uint8Array(32), cid: '', payerSeed });
    return { sig, seq };
}

/** Fetch + verify one listing straight from the chain and IPFS — no relay trust. */
export async function fetchVerifiedListing({ apiBase, insecure = false, contactIdB58, docBytes = null }) {
    const contactIdBytes = b58decode(contactIdB58);
    const account = await readListingAccount({ apiBase, insecure, contactIdBytes });
    if (!account) return { ok: false, reason: 'no listing on chain' };
    if (account.withdrawn) return { ok: false, reason: 'withdrawn by its owner' };
    if (!docBytes) docBytes = await fetchDocBytes({ apiBase, insecure, contactIdB58, cid: account.cid });
    let pqCommitment;
    try {
        const pq = await lookupPqSigningAnchor({ apiBase, insecure, contactId: contactIdBytes });
        pqCommitment = pq.found && pq.version === 2 ? pq.keyHash : null;
    } catch (_) { pqCommitment = undefined; }
    return verifyListing({ docBytes, account, contactIdB58, pqCommitment, sha256, b64decode, verifyRequestPQ });
}

async function fetchDocBytes({ apiBase, insecure, contactIdB58, cid }) {
    const tries = [
        [`${apiBase}/api/market/doc/${contactIdB58}`, insecure, 'GET'],
        [`https://vault.x1.xyz/ipfs/api/v0/cat?arg=${encodeURIComponent(cid)}`, false, 'POST'],
        [`${apiBase}/ipfs/api/v0/cat?arg=${encodeURIComponent(cid)}`, insecure, 'POST'],
    ];
    for (const [url, ins, method] of tries) {
        try {
            const res = await httpRequest(url, { method, insecure: ins, timeout: 15000 });
            if (res.ok && res.buffer?.length) return new Uint8Array(res.buffer);
        } catch (_) {}
    }
    return null;
}

/** The relay's market index (already verified by the relay; re-verify anything you act on). */
export async function listMarket({ apiBase, insecure = false, q = '', kind = '' }) {
    const qs = new URLSearchParams({ ...(q ? { q } : {}), ...(kind ? { kind } : {}) }).toString();
    const res = await httpRequest(`${apiBase}/api/market${qs ? '?' + qs : ''}`, { insecure, timeout: 15000 });
    if (!res.ok) throw new Error(`market index answered ${res.status}`);
    return res.json().listings || [];
}

export { canonicalJson, listingBytes };
