/**
 * agent-anchor.js — On-chain anchoring of the agent's encrypted-memory CID chain.
 *
 * What goes on-chain: ONLY the latest IPFS CID (a hash of ciphertext) + a sequence
 * number, in the same xchat_pq_v2 MessageArchive PDA the human client already uses
 * for chat archives. The memory itself stays AES-256-GCM ciphertext on IPFS; the
 * chain holds a 34-byte pointer. This is deliberate — full memory on-chain would
 * cost rent per byte forever, be capped by the 1232-byte tx size, and permanently
 * publish the ciphertext to everyone. A CID anchor gives the same recoverability
 * (any host: chain → CID → IPFS → decrypt with seed) at a fixed ~fraction-of-a-cent
 * fee per anchor.
 *
 * PDA: ["xchat-msg", anchorSeed, contactId] — anchorSeed is the seed-derived
 * private value from deriveAgentIdentity() ('xchat-agent-anchor-v1'), so observers
 * cannot compute the PDA from the agent's public contactId. Fee payer is the
 * agent's OWN seed-derived wallet; the tx never references the owner's wallet.
 *
 * All RPC goes through the relay's /api/rpc privacy proxy via httpRequest, so this
 * works against a self-signed dev relay (insecure flag) and leaks no IP upstream.
 */

import { Keypair, PublicKey, Transaction, TransactionInstruction, SystemProgram, ComputeBudgetProgram } from '@solana/web3.js';

// X1 charges ~10 lamports per compute unit a transaction RESERVES; an unset limit reserves
// 200,000 per instruction (0.002-0.004 XNT per anchor). Limits are ~1.7x the most each
// instruction has used on mainnet — same values as xchat-pq-chain.js.
const cuLimit = (units) => ComputeBudgetProgram.setComputeUnitLimit({ units });
const CU_STORE_CID = 80_000, CU_ANCHOR_IDENTITY = 90_000, CU_ANCHOR_PQ = 70_000;
import { sha256 } from '@noble/hashes/sha256';
import { ed25519 } from '@noble/curves/ed25519';
import { httpRequest } from './agent-http.js';
import { b58encode, b58decode } from '../webapp/public/xchat-pq-crypto.js';

export const XCHAT_PQ_V2_PROGRAM_ID = 'F3ydfNgdM89BK5hDh7amVmt8AAGQSYCX1afb3EWZKGh8';
const IX_STORE_MESSAGE_CID = sha256(new TextEncoder().encode('global:store_message_cid')).slice(0, 8);
const IX_STORE_MESSAGE_CID_V2 = sha256(new TextEncoder().encode('global:store_message_cid_v2')).slice(0, 8);
// Must match ARCHIVE_PREFIX in programs/xchat_pq_v2/src/lib.rs byte for byte.
const ARCHIVE_PREFIX = new TextEncoder().encode('xchat-archive-v2:');
const SYSVAR_INSTRUCTIONS_PUBKEY = new PublicKey('Sysvar1nstructions1111111111111111111111111');
const ED25519_PROGRAM_PUBKEY = new PublicKey('Ed25519SigVerify111111111111111111111111111');

/**
 * Ed25519 precompile instruction proving `seed`'s key signed `message`. Hand-built rather
 * than via Ed25519Program.createInstructionWithPrivateKey because our keys are raw 32-byte
 * seeds, not Solana Keypairs, and that helper wants the 64-byte expanded form. All three
 * instruction-index fields are 0xFFFF ("this instruction"), which the program requires so
 * the offsets cannot point into another instruction it never inspects.
 * Byte-identical to buildEd25519ProofIx in xchat-pq-chain.js — the two runtimes must agree.
 */
export function buildEd25519ProofIx(seed, message) {
    const pub = ed25519.getPublicKey(seed);
    const sig = ed25519.sign(message, seed);
    const PK = 16, SIG = PK + 32, MSG = SIG + 64;
    const data = Buffer.alloc(MSG + message.length);
    data[0] = 1; data[1] = 0;
    data.writeUInt16LE(SIG, 2);  data.writeUInt16LE(0xffff, 4);
    data.writeUInt16LE(PK, 6);   data.writeUInt16LE(0xffff, 8);
    data.writeUInt16LE(MSG, 10); data.writeUInt16LE(message.length, 12); data.writeUInt16LE(0xffff, 14);
    Buffer.from(pub).copy(data, PK);
    Buffer.from(sig).copy(data, SIG);
    Buffer.from(message).copy(data, MSG);
    return new TransactionInstruction({ programId: ED25519_PROGRAM_PUBKEY, keys: [], data });
}
const IX_ANCHOR_IDENTITY = sha256(new TextEncoder().encode('global:anchor_identity')).slice(0, 8);
// v2 only — agents no longer write the unauthenticated v1 `anchor_pq_signing`.
const IX_ANCHOR_SIGN_KEY      = sha256(new TextEncoder().encode('global:anchor_sign_key')).slice(0, 8);
const IX_ANCHOR_PQ_SIGNING_V2 = sha256(new TextEncoder().encode('global:anchor_pq_signing_v2')).slice(0, 8);
// Must match SIGN_BIND_PREFIX / PQ_ANCHOR_PREFIX in programs/xchat_pq_v2/src/lib.rs byte for byte.
const SIGN_BIND_PREFIX = new TextEncoder().encode('xchat-sign-bind-v1:');
const PQ_ANCHOR_PREFIX = new TextEncoder().encode('xchat-pq-anchor-v2:');
// Memo text is identical to the browser/human path (xchat-pq-chain.js) so the two
// runtimes' PQ commitments are indistinguishable in an explorer.
const MEMO_PROGRAM = 'MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr';

// Same public user-faucet program the browser/human client uses to bootstrap a brand-new
// soft wallet (xchat-pq-chain.js buildUserFaucetTx) — reused here to fund the disposable
// anchor fee-payer, never via a transfer from the agent's own trading wallet.
const USER_FAUCET_PROGRAM_ID = 'stskNxdsPZ9ZgPYrfYaxZGT8325naiVKGfyM53oKTr2';
const USER_FAUCET_POOL_PUBKEY = '8jtn4YbNGaHYGBooaVJLMBzRw6ns6PQzN7qgR7q4bALU';
const IX_CLAIM_USER_AIRDROP = sha256(new TextEncoder().encode('global:claim_user_airdrop')).slice(0, 8);

export function deriveMemoryAnchorPDA(anchorSeed, contactId) {
    const [pda] = PublicKey.findProgramAddressSync(
        [new TextEncoder().encode('xchat-msg'), anchorSeed, contactId],
        new PublicKey(XCHAT_PQ_V2_PROGRAM_ID));
    return pda;
}

export function makeRpc({ apiBase, insecure, rpcUrl = null }) {
    return async function rpc(method, params = []) {
        const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method, params });
        const res = await httpRequest(rpcUrl || `${apiBase}/api/rpc`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) },
            body, insecure, timeout: 25000,
        });
        const data = res.json();
        if (data.error) throw new Error(data.error.message || JSON.stringify(data.error));
        return data.result;
    };
}

/**
 * RPC for the one-time, first-come-first-served writes (identity anchor, signing-key
 * binding, PQ commitment). Whoever lands one of these first owns the record forever, so they
 * must not pass through the relay's /api/rpc proxy: a hostile relay would see the contactId
 * and the transaction before it lands, and could hold ours back and land its own. They go to
 * the public X1 RPC instead (override: KRYPTARK_FIRST_WRITE_RPC=<url>, or =relay to use the proxy). A relay on this machine
 * (tests, local validator) is trusted and keeps using the proxy.
 */
export const PUBLIC_X1_RPC = 'https://rpc.mainnet.x1.xyz';
export function makeFirstWriteRpc({ apiBase, insecure }) {
    const override = process.env.KRYPTARK_FIRST_WRITE_RPC;
    if (override === 'relay') return makeRpc({ apiBase, insecure });
    if (override) return makeRpc({ apiBase, insecure, rpcUrl: override });
    let local = false;
    // localtest.me always resolves to 127.0.0.1 — the documented way to reach a local test
    // relay under a public-looking name (relays refuse private relayDomains).
    try { local = /^(localhost|127\.\d+\.\d+\.\d+|\[::1\]|(.+\.)?localtest\.me)$/i.test(new URL(apiBase).hostname); } catch (_) {}
    return local ? makeRpc({ apiBase, insecure }) : makeRpc({ apiBase, insecure: false, rpcUrl: PUBLIC_X1_RPC });
}

/**
 * RPC for reads that DECIDE something: contact keys, PQ commitments, listings, payments,
 * pool reserves before a swap. The relay's /api/rpc proxy is answered by the relay, so a
 * hostile relay could forge exactly the record meant to check it. These go to the public X1
 * RPC (override KRYPTARK_CHAIN_RPC=<url> for your own node, or =relay); a relay on this
 * machine (tests) keeps the proxy. Same routing as first writes.
 */
export function makeVerifyRpc({ apiBase, insecure }) {
    const o = process.env.KRYPTARK_CHAIN_RPC;
    if (o === 'relay') return makeRpc({ apiBase, insecure });
    if (o) return makeRpc({ apiBase, insecure, rpcUrl: o });
    return makeFirstWriteRpc({ apiBase, insecure });
}

/**
 * Read the current on-chain memory anchor. Returns { cid, seq, updatedAt } or null.
 */
export async function lookupMemoryAnchor({ apiBase, insecure = false, anchorSeed, contactId, archiveAuthSeed = null }) {
    const rpc = makeVerifyRpc({ apiBase, insecure });
    const decode = (v) => {
        if (!v?.data) return null;
        const raw = Buffer.from(v.data[0], 'base64');
        if (raw.length < 91) return null;
        return {
            cid: b58encode(new Uint8Array(raw.subarray(40, 74))),
            seq: Number(raw.readBigUInt64LE(74)),
            updatedAt: Number(raw.readBigInt64LE(82)),
        };
    };
    // PREFER v2: it is the only record that required a possession proof to write. v1 is
    // writable by anyone who has read a single past anchor transaction (anchorSeed travels
    // as plain instruction data), so it is a legacy fallback only.
    if (archiveAuthSeed) {
        // A failed read must throw, not fall through: anyone can rewrite v1, so answering with it
        // because v2 was unreachable could roll the agent back to an old policy and old grants.
        const pdaV2 = deriveMemoryAnchorPDAV2(ed25519.getPublicKey(archiveAuthSeed), contactId);
        const v2 = await rpc('getAccountInfo', [pdaV2.toBase58(), { encoding: 'base64', commitment: 'confirmed' }]);
        const got = decode(v2?.value);
        if (got) return { ...got, version: 2 };
    }
    const pda = deriveMemoryAnchorPDA(anchorSeed, contactId);
    const info = await rpc('getAccountInfo', [pda.toBase58(), { encoding: 'base64', commitment: 'confirmed' }]);
    const v = info?.value;
    if (!v?.data) return null;
    const raw = Buffer.from(v.data[0], 'base64');
    if (raw.length < 91) return null;
    // Layout: [8 disc][32 contact_id][34 cid][8 seq u64 LE][8 updated_at i64 LE][1 bump]
    return {
        cid: b58encode(new Uint8Array(raw.subarray(40, 74))),
        seq: Number(raw.readBigUInt64LE(74)),
        updatedAt: Number(raw.readBigInt64LE(82)),
    };
}

/**
 * Fund a disposable fee-payer keypair via the public user-faucet program — same rationale
 * and mechanism as xchat-pq-chain.js's ensureFeePayerFunded (browser client). One claim
 * per address, enforced by the on-chain program itself; safe to call every time before
 * anchoring.
 */
export async function ensureFeePayerFunded({ apiBase, insecure, feePayer, rpc, minLamports = 20000, allowFaucet = false }) {
    // A balance we could not READ is not a balance of zero — swallowing the error here made
    // an unreachable RPC indistinguishable from an empty account, so callers reported
    // "unfunded" and asked for money that would not have helped.
    let balance = 0;
    try { balance = (await rpc('getBalance', [feePayer.publicKey.toBase58(), { commitment: 'confirmed' }]))?.value || 0; }
    catch (e) { throw new Error(`could not reach the chain to check the fee payer balance: ${e.message}`); }
    if (balance >= minLamports) return true;
    // The faucet exists to bring an identity into existence. Memory anchoring is a
    // recurring cost and must not drain a shared, rate-limited pool that every new
    // signup depends on.
    if (!allowFaucet) return false;

    const infoRes = await httpRequest(`${apiBase}/api/relay/info`, { insecure, timeout: 10000 });
    const faucetPayer = infoRes.ok ? infoRes.json()?.faucetPayer : null;
    if (!faucetPayer) return false;

    const walletPk = feePayer.publicKey;
    const feePayerPk = new PublicKey(faucetPayer);
    const [userPda] = PublicKey.findProgramAddressSync(
        [new TextEncoder().encode('user'), walletPk.toBytes()],
        new PublicKey(USER_FAUCET_PROGRAM_ID));

    const data = Buffer.alloc(9);
    data.set(IX_CLAIM_USER_AIRDROP, 0);
    data[8] = 0; // parent = None
    const ix = new TransactionInstruction({
        programId: new PublicKey(USER_FAUCET_PROGRAM_ID),
        keys: [
            { pubkey: walletPk, isSigner: true, isWritable: true },
            { pubkey: userPda, isSigner: false, isWritable: true },
            { pubkey: new PublicKey(USER_FAUCET_POOL_PUBKEY), isSigner: false, isWritable: true },
            { pubkey: new PublicKey(USER_FAUCET_PROGRAM_ID), isSigner: false, isWritable: false },
            { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
        ],
        data,
    });
    const { value } = await rpc('getLatestBlockhash', [{ commitment: 'finalized' }]);
    const tx = new Transaction({ feePayer: feePayerPk, recentBlockhash: value.blockhash }).add(ix);
    tx.partialSign(feePayer);

    const body = JSON.stringify({ faucetTx: tx.serialize({ requireAllSignatures: false }).toString('base64') });
    const res = await httpRequest(`${apiBase}/api/faucet/claim`, {
        method: 'POST', headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) },
        body, insecure, timeout: 30000,
    });
    if (!res.ok) return false;
    // Funded means "covers what the caller needs", not "above zero". Returning true for
    // any positive balance let an underfunded payer go on to send a transaction that
    // failed on chain with "Insufficient funds for fee" — the agent keygen report that
    // the identity anchored but the ML-DSA anchor did not. The balance can also lag the
    // claim by a slot or two, so re-read briefly before giving up.
    for (let i = 0; i < 5; i++) {
        try { balance = (await rpc('getBalance', [feePayer.publicKey.toBase58(), { commitment: 'confirmed' }]))?.value || 0; } catch (_) {}
        if (balance >= minLamports) return true;
        await new Promise((r) => setTimeout(r, 1500));
    }
    return false;
}

/** Lamports one fresh agent identity needs for BOTH anchors: identity PDA (81 B),
 *  signing-key binding (81 B), ML-DSA v2 commitment (82 B), the payer's own
 *  rent-exemption, and fees. Funding this up front means one faucet claim covers
 *  everything — the faucet allows one claim per address. */
export const AGENT_REGISTRATION_LAMPORTS = 3 * 1_461_600 + 890_880 + 2_500_000; // ≈7.8M: fits the relay's 10M fallback

/**
 * Anchor the latest memory CID on-chain, signed by a disposable fee-payer derived from
 * anchorFeePayerSeed — NEVER the agent's trading wallet, which is deliberately publicly
 * disclosed for funding and would otherwise let anyone correlate every conversation this
 * agent has ever anchored (see deriveAgentAnchorFeePayerSeed's doc comment).
 * @returns {string} transaction signature
 */
export function deriveMemoryAnchorPDAV2(authPub, contactId) {
    const [pda] = PublicKey.findProgramAddressSync(
        [new TextEncoder().encode('xchat-msg-v2'), authPub, contactId],
        new PublicKey(XCHAT_PQ_V2_PROGRAM_ID));
    return pda;
}

/**
 * Anchor the agent's memory CID with a possession proof (v2).
 *
 * The agent's memory anchor used the SAME unauthenticated instruction as human archives:
 * `anchorSeed` travelled as plain instruction data, so from the first anchor onward anyone
 * who read that transaction could overwrite the pointer at a higher seq and destroy the
 * agent's durable memory. v2 locates the record by an archive key whose private half never
 * leaves the agent process, and every write carries a fresh Ed25519 proof binding this
 * exact (authPub, contactId, cid, seq).
 */
export async function anchorMemoryCid({ apiBase, insecure = false, anchorFeePayerSeed, archiveAuthSeed, anchorSeed, contactId, cid, seq }) {
    const rpc = makeRpc({ apiBase, insecure });
    const wallet = Keypair.fromSeed(anchorFeePayerSeed.slice(0, 32));
    // No allowFaucet: memory anchoring is recurring and must not drain the signup pool.
    const funded = await ensureFeePayerFunded({ apiBase, insecure, feePayer: wallet, rpc });
    if (!funded) throw new Error(`anchor fee payer unfunded — fund ${wallet.publicKey.toBase58()} from an UNLINKED source (not the agent's own trading wallet, which would link them on-chain)`);
    const authPub = ed25519.getPublicKey(archiveAuthSeed);
    const pda = deriveMemoryAnchorPDAV2(authPub, contactId);

    const cidBytes = b58decode(cid);
    if (cidBytes.length !== 34) throw new Error(`expected 34-byte CIDv0, got ${cidBytes.length}`);
    const data = Buffer.alloc(114);
    data.set(IX_STORE_MESSAGE_CID_V2, 0);
    data.set(authPub, 8);
    data.set(contactId, 40);
    data.set(cidBytes, 72);
    data.writeBigUInt64LE(BigInt(seq), 106);

    const msg = Buffer.alloc(ARCHIVE_PREFIX.length + 32 + 32 + 34 + 8);
    let o = 0;
    msg.set(ARCHIVE_PREFIX, o); o += ARCHIVE_PREFIX.length;
    msg.set(authPub, o);   o += 32;
    msg.set(contactId, o); o += 32;
    msg.set(cidBytes, o);  o += 34;
    msg.writeBigUInt64LE(BigInt(seq), o);

    const ix = new TransactionInstruction({
        programId: new PublicKey(XCHAT_PQ_V2_PROGRAM_ID),
        keys: [
            { pubkey: wallet.publicKey, isSigner: true,  isWritable: true },
            { pubkey: pda,              isSigner: false, isWritable: true },
            { pubkey: SYSVAR_INSTRUCTIONS_PUBKEY, isSigner: false, isWritable: false },
            { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
        ],
        data,
    });

    const { value } = await rpc('getLatestBlockhash', [{ commitment: 'finalized' }]);
    const tx = new Transaction({ feePayer: wallet.publicKey, recentBlockhash: value.blockhash })
        .add(cuLimit(CU_STORE_CID))
        .add(buildEd25519ProofIx(archiveAuthSeed, msg))
        .add(ix);
    tx.sign(wallet);
    const sig = await rpc('sendTransaction', [tx.serialize().toString('base64'), { encoding: 'base64', skipPreflight: false, preflightCommitment: 'confirmed' }]);

    // HTTP-polling confirm — no ws pubsub behind the proxy.
    for (let i = 0; i < 30; i++) {
        await new Promise((r) => setTimeout(r, 2000));
        const s = await rpc('getSignatureStatuses', [[sig]]).catch(() => null);
        const st = s?.value?.[0];
        if (st?.err) throw new Error(`anchor tx failed: ${JSON.stringify(st.err)}`);
        if (st && (st.confirmationStatus === 'confirmed' || st.confirmationStatus === 'finalized')) return sig;
    }
    throw new Error('anchor tx not confirmed after 60s');
}

export function deriveIdentityPDA(contactId) {
    const [pda] = PublicKey.findProgramAddressSync(
        [new TextEncoder().encode('xchat-id-v2'), contactId],
        new PublicKey(XCHAT_PQ_V2_PROGRAM_ID));
    return pda;
}

/** Read the current on-chain identity anchor. Returns { keyHash } or null if not anchored. */
export async function lookupIdentityAnchor({ apiBase, insecure = false, contactId }) {
    const rpc = makeVerifyRpc({ apiBase, insecure });
    const pda = deriveIdentityPDA(contactId);
    const info = await rpc('getAccountInfo', [pda.toBase58(), { encoding: 'base64', commitment: 'confirmed' }]);
    const v = info?.value;
    if (!v?.data) return null;
    const raw = Buffer.from(v.data[0], 'base64');
    if (raw.length < 72) return null;
    // Layout: [8 disc][32 contact_id][32 key_hash]
    return { keyHash: new Uint8Array(raw.subarray(40, 72)) };
}

/**
 * Anchor the agent's identity (contactId + key_hash) on-chain — REQUIRED before
 * POST /api/identity will succeed on any relay with REQUIRE_ONCHAIN_REGISTRATION=true
 * (the secure, recommended production setting). Agents never had this step before —
 * humans always did (xchatAnchorIdentity/registerIdentityV3 in xchat.js) — so a
 * brand-new agent identity had no on-chain PDA and registration was silently rejected
 * on any relay enforcing that check. Paid by a disposable, faucet-funded fee-payer
 * derived from identityFeePayerSeed — never the agent's real, publicly-disclosed
 * trading wallet, for the same reason every other disposable fee-payer here exists.
 * Best-effort: caller (registerAgentIdentity) proceeds with plain registration even if
 * this throws — same failure mode as before this fix on a relay that doesn't need it.
 * @returns {string} transaction signature
 */
export async function anchorAgentIdentity({ apiBase, insecure = false, identityFeePayerSeed, contactId, keyHash }) {
    const rpc = makeFirstWriteRpc({ apiBase, insecure });
    const wallet = Keypair.fromSeed(identityFeePayerSeed.slice(0, 32));
    // Identity creation is exactly what the faucet is for.
    // Ask for enough for the ML-DSA anchor that follows as well, so the single faucet
    // claim this address is allowed covers both transactions.
    const funded = await ensureFeePayerFunded({ apiBase, insecure, feePayer: wallet, rpc, minLamports: AGENT_REGISTRATION_LAMPORTS, allowFaucet: true });
    if (!funded) throw new Error(`identity anchor fee payer unfunded — fund ${wallet.publicKey.toBase58()} from an UNLINKED source (not the agent's own trading wallet, which would link them on-chain)`);
    const pda = deriveIdentityPDA(contactId);

    const data = Buffer.alloc(72);
    data.set(IX_ANCHOR_IDENTITY, 0);
    data.set(contactId, 8);
    data.set(keyHash, 40);

    const ix = new TransactionInstruction({
        programId: new PublicKey(XCHAT_PQ_V2_PROGRAM_ID),
        keys: [
            { pubkey: wallet.publicKey, isSigner: true,  isWritable: true },
            { pubkey: pda,              isSigner: false, isWritable: true },
            { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
        ],
        data,
    });

    const { value } = await rpc('getLatestBlockhash', [{ commitment: 'finalized' }]);
    const tx = new Transaction({ feePayer: wallet.publicKey, recentBlockhash: value.blockhash }).add(cuLimit(CU_ANCHOR_IDENTITY)).add(ix);
    tx.sign(wallet);
    const sig = await rpc('sendTransaction', [tx.serialize().toString('base64'), { encoding: 'base64', skipPreflight: false, preflightCommitment: 'confirmed' }]);

    for (let i = 0; i < 30; i++) {
        await new Promise((r) => setTimeout(r, 2000));
        const s = await rpc('getSignatureStatuses', [[sig]]).catch(() => null);
        const st = s?.value?.[0];
        if (st?.err) throw new Error(`identity anchor tx failed: ${JSON.stringify(st.err)}`);
        if (st && (st.confirmationStatus === 'confirmed' || st.confirmationStatus === 'finalized')) return sig;
    }
    throw new Error('identity anchor tx not confirmed after 60s');
}

// ── Post-quantum signing-key commitment ──────────────────────────────────────────
// Node-runtime port of xchat-pq-chain.js's lookupPqSigningAnchor/anchorPqSigningKey.
// This was missing entirely: the browser agent committed its ML-DSA-65 key on-chain,
// the Node agent never did — so a peer verifying an agent's PQ key against the chain
// (the check that makes a malicious relay unable to substitute a key it controls)
// found nothing for a Node agent and fell back to trust-on-first-use. Worse, an agent
// migrated browser→Node keeps the SAME contactId, so whether its PQ key was anchored
// depended purely on which runtime happened to register it first.

export function derivePqSigningPDA(contactId) {
    const [pda] = PublicKey.findProgramAddressSync(
        [new TextEncoder().encode('xchat-pq-sign'), contactId],
        new PublicKey(XCHAT_PQ_V2_PROGRAM_ID));
    return pda;
}

/**
 * Read the on-chain ML-DSA commitment for a contactId.
 * Layout: [8 disc][32 contact_id][32 ml_dsa_key_hash][1 scheme][8 anchored_at i64][1 bump]
 * @returns {{ found: boolean, keyHash: Uint8Array|null, anchoredAt: number|null }}
 */
export function deriveSignKeyPDA(contactId) {
    const [pda] = PublicKey.findProgramAddressSync(
        [new TextEncoder().encode('xchat-sign-v1'), contactId],
        new PublicKey(XCHAT_PQ_V2_PROGRAM_ID));
    return pda;
}
export function derivePqSigningPDAV2(contactId) {
    const [pda] = PublicKey.findProgramAddressSync(
        [new TextEncoder().encode('xchat-pq-sign-v2'), contactId],
        new PublicKey(XCHAT_PQ_V2_PROGRAM_ID));
    return pda;
}

export async function lookupPqSigningAnchor({ apiBase, insecure = false, contactId }) {
    const rpc = makeVerifyRpc({ apiBase, insecure });
    const info = await rpc('getMultipleAccounts', [[
        deriveSignKeyPDA(contactId).toBase58(),
        derivePqSigningPDAV2(contactId).toBase58(),
        derivePqSigningPDA(contactId).toBase58(),
    ], { encoding: 'base64', commitment: 'confirmed' }]);
    const vals = info?.value;
    // A malformed answer is "could not check", never "nothing to check" — reporting it as
    // no-commitment would let one bad RPC response switch the anti-downgrade rule off.
    if (!Array.isArray(vals) || vals.length !== 3) throw new Error('malformed RPC response for PQ signing anchor');
    const decode = (v) => {
        if (!v?.data) return null;
        const raw = Buffer.from(v.data[0], 'base64');
        return raw.length >= 81 ? raw : null;
    };
    const [bind, v2, v1] = vals.map(decode);
    const shape = (raw, version) => ({
        found: true,
        keyHash: new Uint8Array(raw.subarray(40, 72)),
        anchoredAt: Number(raw.readBigInt64LE(73)),
        version,
    });

    // v2 required an Ed25519 possession proof by the key bound to this contactId — the
    // only self-authenticating record. Prefer it.
    if (v2) return shape(v2, 2);
    // ANTI-DOWNGRADE: v1 is writable by anyone for any contactId, so once a binding exists
    // a v1 record is stale or planted. Report no commitment (TOFU) rather than trusting it.
    // Must stay identical to the browser client and the relay — all three gate the same
    // decision, and a runtime that still trusted v1 here would be the weak link.
    if (bind) return { found: false, keyHash: null, anchoredAt: null, version: 2 };
    if (v1) return shape(v1, 1);
    return { found: false, keyHash: null, anchoredAt: null, version: 0 };
}

/**
 * Commit this agent's ML-DSA key on-chain WITH a possession proof (v2): bind the agent's
 * Ed25519 signing key to its contactId (anchor_sign_key), then anchor SHA-256(mlDsaPubKey)
 * under ["xchat-pq-sign-v2", contactId] with an Ed25519 precompile signature by that bound
 * key (anchor_pq_signing_v2). Same two transactions as the human client's
 * anchorPqCommitment() in xchat.js.
 *
 * This replaces the agents' v1 path (anchor_pq_signing), which ANYONE could write first for
 * any contactId — a lockout today and impersonation once Ed25519 falls. Never falls back to
 * v1: an unauthenticated record is one updated readers ignore once a binding exists.
 *
 * Idempotent and resumable: each step reads its PDA first, so an agent that already has a v1
 * commitment, or a binding from a run that died between the two transactions, is upgraded.
 *
 * Paid by the disposable, faucet-funded identity fee payer — never the agent's publicly
 * disclosed trading wallet, which would link the two on-chain.
 * @returns {{ alreadyAnchored: boolean, pda: string, bindSig: string|null, sig: string|null }}
 */
export async function anchorAgentPqSigningKeyV2({ apiBase, insecure = false, identityFeePayerSeed, contactId, signPrivKey, mlDsaKeyHash }) {
    const rpc = makeFirstWriteRpc({ apiBase, insecure });
    const bindPda = deriveSignKeyPDA(contactId);
    const pqPda   = derivePqSigningPDAV2(contactId);
    const signPub = ed25519.getPublicKey(signPrivKey);
    const get = async (pda) => (await rpc('getAccountInfo', [pda.toBase58(), { encoding: 'base64', commitment: 'confirmed' }]))?.value || null;

    const [bindAcct, pqAcct] = [await get(bindPda), await get(pqPda)];
    if (bindAcct) {
        // XChatSignKey: [8 disc][32 contact_id][32 sign_pub][8 anchored_at][1 bump]
        const raw = Buffer.from(bindAcct.data[0], 'base64');
        if (!Buffer.from(raw.subarray(40, 72)).equals(Buffer.from(signPub))) {
            throw new Error('this contactId is bound on-chain to a DIFFERENT signing key — cannot anchor a v2 commitment');
        }
    }
    if (pqAcct) {
        // XChatPqKey: [8 disc][32 contact_id][32 ml_dsa_key_hash][1 scheme][8 anchored_at][1 bump]
        const raw = Buffer.from(pqAcct.data[0], 'base64');
        if (!Buffer.from(raw.subarray(40, 72)).equals(Buffer.from(mlDsaKeyHash))) {
            throw new Error('the v2 commitment for this contactId names a different ML-DSA key');
        }
        return { alreadyAnchored: true, pda: pqPda.toBase58(), bindSig: null, sig: null };
    }

    const wallet = Keypair.fromSeed(identityFeePayerSeed.slice(0, 32));
    // Up to two 81/82-byte PDAs (~1.46M each) + the payer's own rent-exemption (890,880) +
    // fees: up to two transactions at CU_ANCHOR_PQ (~0.7M lamports each on X1).
    const need = (bindAcct ? 0 : 1_461_600) + 1_461_600 + 890_880 + 1_500_000;
    const funded = await ensureFeePayerFunded({ apiBase, insecure, feePayer: wallet, rpc, minLamports: need, allowFaucet: true });
    if (!funded) {
        throw new Error(`PQ anchor fee payer unfunded — fund ${wallet.publicKey.toBase58()} with ~${(need / 1e9).toFixed(4)} XNT `
            + `from an UNLINKED source (not the agent's own trading wallet, which would link them on-chain)`);
    }

    const send = async (ixs) => {
        const { value } = await rpc('getLatestBlockhash', [{ commitment: 'finalized' }]);
        const tx = new Transaction({ feePayer: wallet.publicKey, recentBlockhash: value.blockhash }).add(cuLimit(CU_ANCHOR_PQ));
        for (const ix of ixs) tx.add(ix);
        tx.sign(wallet);
        const sig = await rpc('sendTransaction', [tx.serialize().toString('base64'), { encoding: 'base64', skipPreflight: false, preflightCommitment: 'confirmed' }]);
        for (let i = 0; i < 30; i++) {
            await new Promise((r) => setTimeout(r, 2000));
            const st = (await rpc('getSignatureStatuses', [[sig]]).catch(() => null))?.value?.[0];
            if (st?.err) throw new Error(`PQ anchor tx failed: ${JSON.stringify(st.err)}`);
            if (st && (st.confirmationStatus === 'confirmed' || st.confirmationStatus === 'finalized')) return sig;
        }
        throw new Error('PQ anchor tx not confirmed after 60s');
    };
    const program = new PublicKey(XCHAT_PQ_V2_PROGRAM_ID);
    const cat = (...parts) => Buffer.concat(parts.map((p) => Buffer.from(p)));

    let bindSig = null;
    if (!bindAcct) {
        bindSig = await send([
            buildEd25519ProofIx(signPrivKey, cat(SIGN_BIND_PREFIX, contactId)),
            new TransactionInstruction({
                programId: program,
                keys: [
                    { pubkey: wallet.publicKey,            isSigner: true,  isWritable: true  },
                    { pubkey: bindPda,                     isSigner: false, isWritable: true  },
                    { pubkey: SYSVAR_INSTRUCTIONS_PUBKEY,  isSigner: false, isWritable: false },
                    { pubkey: SystemProgram.programId,     isSigner: false, isWritable: false },
                ],
                data: cat(IX_ANCHOR_SIGN_KEY, contactId, signPub),
            }),
        ]);
    }
    const sig = await send([
        buildEd25519ProofIx(signPrivKey, cat(PQ_ANCHOR_PREFIX, contactId, mlDsaKeyHash)),
        new TransactionInstruction({
            programId: program,
            keys: [
                { pubkey: wallet.publicKey,            isSigner: true,  isWritable: true  },
                { pubkey: bindPda,                     isSigner: false, isWritable: false },
                { pubkey: pqPda,                       isSigner: false, isWritable: true  },
                { pubkey: SYSVAR_INSTRUCTIONS_PUBKEY,  isSigner: false, isWritable: false },
                { pubkey: SystemProgram.programId,     isSigner: false, isWritable: false },
            ],
            data: cat(IX_ANCHOR_PQ_SIGNING_V2, contactId, mlDsaKeyHash),
        }),
        new TransactionInstruction({
            programId: new PublicKey(MEMO_PROGRAM), keys: [],
            data: Buffer.from('Kryptark · Post-Quantum Signing Key · ML-DSA-65 (FIPS 204) commitment on X1', 'utf8'),
        }),
    ]);
    return { alreadyAnchored: false, pda: pqPda.toBase58(), bindSig, sig };
}

