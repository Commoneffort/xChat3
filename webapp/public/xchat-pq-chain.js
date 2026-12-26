/**
 * xchat-pq-chain.js — Kryptark PQ On-Chain Identity Anchor + Message Archive
 *
 * Program: F3ydfNgdM89BK5hDh7amVmt8AAGQSYCX1afb3EWZKGh8 (X1 mainnet, v2)
 * Instructions:
 *   anchor_identity   — PDA ["xchat-id-v2",  contact_id]
 *   store_message_cid — PDA ["xchat-msg",    pda_seed, contact_id]
 */

import { sha256 } from '@noble/hashes/sha256';
import { ed25519 } from '@noble/curves/ed25519';

/**
 * Confirm a transaction by HTTP polling (getSignatureStatus) instead of the WebSocket
 * onSignature subscription that connection.confirmTransaction() uses by default.
 *
 * Why: all RPC now flows through the relay's /api/rpc HTTP privacy proxy (so the RPC provider
 * never sees the user's IP). That proxy has no WebSocket pubsub endpoint — and web3.js derives
 * its ws URL as httpsPort+1, which is unreachable behind the relay's reverse proxy — so a
 * ws-based confirmTransaction would falsely time out even when the tx actually confirmed.
 * Polling uses only getSignatureStatus + getBlockHeight (both HTTP, both proxy-allowlisted) and
 * is also the more reliable path on mobile browsers (see anchorIdentityWithKeypair, which already
 * used this pattern). Behaviour matches confirmTransaction's blockhash strategy: resolve on
 * confirmed/finalized, throw on tx error, throw on block-height expiry.
 */
export async function confirmByPolling(connection, signature, lastValidBlockHeight, { timeoutMs = 90000, intervalMs = 2000 } = {}) {
    const start = Date.now();
    while (Date.now() - start < timeoutMs) {
        const { value } = await connection.getSignatureStatus(signature, { searchTransactionHistory: true });
        if (value) {
            if (value.err) throw new Error('Transaction failed on-chain: ' + JSON.stringify(value.err));
            if (value.confirmationStatus === 'confirmed' || value.confirmationStatus === 'finalized') return value;
        }
        if (lastValidBlockHeight) {
            const h = await connection.getBlockHeight('confirmed').catch(() => 0);
            if (h > lastValidBlockHeight) throw new Error('Transaction expired (block height exceeded) — please retry');
        }
        await new Promise(r => setTimeout(r, intervalMs));
    }
    throw new Error('Transaction confirmation timed out');
}

export const XCHAT_PQ_PROGRAM_ID    = 'EWNGaAyEVDWFGTa71qR54eJXRp6CoufuE4hfCkmKz2Jc'; // v1 legacy
export const XCHAT_PQ_V2_PROGRAM_ID = 'F3ydfNgdM89BK5hDh7amVmt8AAGQSYCX1afb3EWZKGh8'; // v2 active (mainnet)
export const X1_MAINNET_RPC      = 'https://rpc.mainnet.x1.xyz';
export const X1_MAINNET_WSS      = 'wss://rpc.mainnet.x1.xyz/';
export const X1_TESTNET_RPC      = 'https://rpc.testnet.x1.xyz'; // kept for local dev
export const X1_TESTNET_WSS      = 'wss://rpc.testnet.x1.xyz/';

// ── Official X1NS (mainnet) ───────────────────────────────────────────────────
// SPL Name Service — stores domain accounts; PDA derivation: sha256("SPL Name Service" + label)
export const SPL_NAME_SERVICE_ID = 'nameQyUhZQQgnirGbbJRR9ECWSdq1W7mMaNUZZTBvtq';
// X1NS Registrar — handles registration, pricing, primary domain, NFT tokenisation
export const X1NS_REGISTRAR_ID   = 'X1NS1M4Lh9zwpYe7Mi2RKyy7QWq7dRtqyr7KxsLyUn5';
// TLD root accounts (on-chain parent for each top-level domain)
export const X1_TLD_ROOTS = {
    x1:  '4NG35LXbtyamuoyjarMf5f78esyWxWhSDHxqbAU5yZTk',
    xnt: '6sHoWK6ht73Pb4y6yA7Sw8iP7DxS45gGp1fH3zWYn56V',
    xen: '3SUwpSz33AsyJwf6B48cKZuDTswuUEdUhcXszZrFWPqo',
};

// Anchor discriminators computed from SHA256("global:<instruction_name>")[0:8]
const TE = new TextEncoder();
function anchorDisc(name) { return sha256(TE.encode(`global:${name}`)).slice(0, 8); }

const IX_ANCHOR_IDENTITY   = anchorDisc('anchor_identity');
const IX_STORE_MESSAGE_CID = anchorDisc('store_message_cid');
const IX_ANCHOR_PQ_SIGNING = anchorDisc('anchor_pq_signing');
const IX_ANCHOR_SIGN_KEY      = anchorDisc('anchor_sign_key');
const IX_ANCHOR_PQ_SIGNING_V2 = anchorDisc('anchor_pq_signing_v2');

// Domain-separated proof messages. Must match SIGN_BIND_PREFIX / PQ_ANCHOR_PREFIX in
// programs/xchat_pq_v2/src/lib.rs byte for byte — a mismatch does not fail loudly, it
// just makes every proof unverifiable on chain.
const SIGN_BIND_PREFIX = TE.encode('xchat-sign-bind-v1:');
const PQ_ANCHOR_PREFIX = TE.encode('xchat-pq-anchor-v2:');

const ED25519_PROGRAM = 'Ed25519SigVerify111111111111111111111111111';
const SYSVAR_INSTRUCTIONS = 'Sysvar1nstructions1111111111111111111111111';

// Account discriminators (for reading account data)
const DISC_XCHAT_IDENTITY = new Uint8Array([52, 150, 233, 149, 123, 199, 177, 246]);

const SYSTEM_PROGRAM = '11111111111111111111111111111111';
const MEMO_PROGRAM   = 'MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr';

// ── PDA Derivation ────────────────────────────────────────────────────────────

/**
 * Derive the XChatIdentity PDA for a contactId (v2 program).
 * Seeds: ["xchat-id-v2", contact_id (32 bytes)]
 */
export function deriveIdentityPDA(contactId, web3) {
    const { PublicKey } = web3;
    const [pda] = PublicKey.findProgramAddressSync(
        [strToBytes('xchat-id-v2'), contactId],
        new PublicKey(XCHAT_PQ_V2_PROGRAM_ID)
    );
    return pda.toBase58();
}

// ── Identity Anchoring ────────────────────────────────────────────────────────

/**
 * Anchor a PQ identity on-chain. Stores contactId + key_hash (64 bytes total).
 * Instruction data: 8 + 32 (contact_id) + 32 (key_hash) = 72 bytes — fits in tx.
 *
 * @param {object} params
 * @param {string}     params.rpcUrl
 * @param {object}     params.wallet        - connected wallet provider
 * @param {string}     params.walletAddress
 * @param {Uint8Array} params.contactId     - 32 bytes = HKDF(signPrivKey, ∅, 'xchat-contact-id-v1')
 * @param {Uint8Array} params.keyHash       - 32 bytes = SHA-256(ml_kem_pubkey || sign_pubkey)
 * @param {object}     params.web3          - @solana/web3.js
 * @returns {string} transaction signature
 */
export async function anchorIdentity(params) {
    const { rpcUrl, wallet, walletAddress, contactId, keyHash, web3 } = params;
    const { Connection, PublicKey, Transaction, TransactionInstruction, SystemProgram } = web3;

    const connection = new Connection(rpcUrl, 'confirmed');
    const walletPk   = new PublicKey(walletAddress);
    const programPk  = new PublicKey(XCHAT_PQ_V2_PROGRAM_ID);
    const pdaAddress = deriveIdentityPDA(contactId, web3);
    const pdaPk      = new PublicKey(pdaAddress);

    // Instruction data: [8 disc][32 contact_id][32 key_hash] = 72 bytes
    const data = new Uint8Array(72);
    data.set(IX_ANCHOR_IDENTITY, 0);
    data.set(contactId, 8);
    data.set(keyHash,   40);

    const ix = new TransactionInstruction({
        programId: programPk,
        keys: [
            { pubkey: walletPk, isSigner: true,  isWritable: true  },
            { pubkey: pdaPk,    isSigner: false,  isWritable: true  },
            { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
        ],
        data,
    });

    // Memo instruction — visible in wallet popup and explorers
    const memoText = 'Kryptark · Post-Quantum Identity · ML-KEM-768 + ML-DSA-65 on X1';
    const memoIx = new TransactionInstruction({
        programId: new PublicKey(MEMO_PROGRAM),
        keys: [{ pubkey: walletPk, isSigner: true, isWritable: false }],
        data: new TextEncoder().encode(memoText),
    });

    const tx = new Transaction().add(ix).add(memoIx);
    const { blockhash, lastValidBlockHeight } = await connection.getLatestBlockhash('confirmed');
    tx.recentBlockhash = blockhash;
    tx.feePayer        = walletPk;

    const { signature } = await wallet.signAndSendTransaction(tx);
    await confirmByPolling(connection, signature, lastValidBlockHeight);
    return signature;
}

/**
 * Anchor identity using a raw Keypair (soft wallet / agent path).
 * Identical instruction set to anchorIdentity() but uses HTTP getSignatureStatus
 * polling instead of WebSocket confirmTransaction — reliable on mobile browsers
 * where WebSocket subscriptions are unreliable or silently drop.
 *
 * @param {{ rpcUrl, keypair, walletAddress, contactId: Uint8Array, keyHash: Uint8Array, web3 }}
 * @returns {string} transaction signature
 */
/**
 * Anchor the ML-DSA-65 public-key commitment on-chain (pre-quantum key continuity).
 *
 * Stores SHA-256(mlDsaPubKey) in a write-once PDA seeded ["xchat-pq-sign", contactId].
 * The VALUE is the timestamp: a commitment recorded now, authorised by an Ed25519
 * transaction while Ed25519 is still sound, provably predates any future break — which
 * is what lets a later protocol upgrade tell the real owner apart from someone who has
 * just cracked the Ed25519 key. It cannot be backdated, so it only has worth if done early.
 *
 * Signed by the same disposable, faucet-funded fee payer as the identity anchor, so the
 * user's real wallet never appears. Best-effort: a failure here must not block login.
 */
/**
 * Read the on-chain ML-DSA commitment for a contactId.
 * Account layout: [8 disc][32 contact_id][32 ml_dsa_key_hash][1 scheme][8 anchored_at][1 bump]
 *
 * @returns {{ found: boolean, keyHash: Uint8Array|null, anchoredAt: number|null }}
 */
export async function lookupPqSigningAnchor(contactIdBytes, { rpcUrl, web3 }) {
    const { Connection, PublicKey } = web3;
    const programPk = new PublicKey(XCHAT_PQ_V2_PROGRAM_ID);
    const conn = new Connection(rpcUrl, 'confirmed');

    const parse = (acc) => {
        if (!acc || acc.data.length < 81) return null;
        const d = new Uint8Array(acc.data);
        return {
            found: true,
            keyHash: d.slice(40, 72),
            anchoredAt: Number(new DataView(d.buffer, d.byteOffset).getBigInt64(73, true)),
        };
    };

    // Fetch the binding and both anchor generations together — one round trip, and the
    // downgrade decision needs all three to be consistent with each other.
    const [bindAcc, v2Acc, v1Acc] = await conn.getMultipleAccountsInfo([
        deriveSignKeyPDA(contactIdBytes, web3),
        derivePqSigningPDAV2(contactIdBytes, web3),
        PublicKey.findProgramAddressSync([TE.encode('xchat-pq-sign'), contactIdBytes], programPk)[0],
    ]);

    // v2 is authenticated: writing it required an Ed25519 proof by the key bound to this
    // contactId. Always prefer it.
    const v2 = parse(v2Acc);
    if (v2) return { ...v2, version: 2 };

    // THE ANTI-DOWNGRADE RULE. v1 is unauthenticated — anyone can write it for any
    // contactId. If this identity has bound a signing key, it is a v2-capable identity, so
    // a v1 record for it is either stale or planted by a squatter. Refusing to fall back is
    // what makes the possession proof worth anything; without it an attacker who cannot
    // write v2 simply writes v1 and gets believed anyway. Report "no commitment" so the
    // caller applies its normal TOFU path rather than trusting an unverifiable record.
    if (bindAcc && bindAcc.data.length >= 81) {
        return { found: false, keyHash: null, anchoredAt: null, version: 2, downgradeRefused: !!parse(v1Acc) };
    }

    // No binding — a legacy identity that predates v2. v1 is all there is.
    const v1 = parse(v1Acc);
    return v1 ? { ...v1, version: 1 } : { found: false, keyHash: null, anchoredAt: null, version: 0 };
}

// ── Possession-proof anchoring (v2) ───────────────────────────────────────────
//
// v1's anchor_pq_signing takes contact_id and the hash as plain arguments signed only by
// the disposable fee payer, so ANYONE could permanently anchor any hash under any
// not-yet-anchored contactId — a lockout today, full impersonation once Ed25519 falls.
// v2 requires an Ed25519 precompile signature by the key bound to that contactId via
// anchor_sign_key, which a squatter cannot produce.

export function deriveSignKeyPDA(contactId, web3) {
    const { PublicKey } = web3;
    return PublicKey.findProgramAddressSync(
        [TE.encode('xchat-sign-v1'), contactId], new PublicKey(XCHAT_PQ_V2_PROGRAM_ID))[0];
}
export function derivePqSigningPDAV2(contactId, web3) {
    const { PublicKey } = web3;
    return PublicKey.findProgramAddressSync(
        [TE.encode('xchat-pq-sign-v2'), contactId], new PublicKey(XCHAT_PQ_V2_PROGRAM_ID))[0];
}

/**
 * Build the Ed25519 precompile instruction proving `signPrivKey` signed `message`.
 *
 * Laid out by hand rather than via Ed25519Program.createInstructionWithPrivateKey because
 * the identity signing key is a raw 32-byte seed, not a Solana Keypair, and that helper
 * demands the 64-byte expanded form. The layout is the precompile's documented one:
 * num_signatures(1) padding(1) then seven u16 offsets, then pubkey, signature, message.
 * All three instruction-index fields are 0xFFFF ("this instruction") so every field lives
 * inside this instruction — the program requires exactly that, otherwise the offsets could
 * point into another instruction it never inspects.
 */
function buildEd25519ProofIx(signPrivKey, message, web3) {
    const { PublicKey, TransactionInstruction } = web3;
    const pub = ed25519.getPublicKey(signPrivKey);
    const sig = ed25519.sign(message, signPrivKey);

    const PK_OFF  = 16;
    const SIG_OFF = PK_OFF + 32;
    const MSG_OFF = SIG_OFF + 64;
    const data = new Uint8Array(MSG_OFF + message.length);
    const dv = new DataView(data.buffer);
    data[0] = 1;                       // one signature
    data[1] = 0;                       // padding
    dv.setUint16(2,  SIG_OFF, true);
    dv.setUint16(4,  0xffff,  true);   // signature lives in this instruction
    dv.setUint16(6,  PK_OFF,  true);
    dv.setUint16(8,  0xffff,  true);
    dv.setUint16(10, MSG_OFF, true);
    dv.setUint16(12, message.length, true);
    dv.setUint16(14, 0xffff,  true);
    data.set(pub, PK_OFF);
    data.set(sig, SIG_OFF);
    data.set(message, MSG_OFF);

    return new TransactionInstruction({
        programId: new PublicKey(ED25519_PROGRAM), keys: [], data,
    });
}

/**
 * Bind this identity's Ed25519 signing key to its contactId on-chain (write-once).
 * Must exist before anchorPqSigningKeyV2 can be used.
 *
 * Honest limit: this cannot stop someone claiming an UNUSED contactId first, because
 * contactId = HKDF(signPrivKey, …) is one-way and no program can check the correspondence.
 * What it does guarantee is that once bound, only the holder of that key can ever anchor
 * the contactId's post-quantum commitment.
 */
// X1 charges about 10 lamports per compute unit a transaction RESERVES, and an unset limit
// reserves 200,000 per instruction: 0.002-0.004 XNT for an anchor that uses ~10-50k CU.
// That overran every fee payer the faucet funds, so the last anchor of a sign-up failed
// with "Insufficient funds for fee". Limits are ~1.7x the most each instruction has used
// on mainnet; preflight simulation catches an overrun before anything is paid.
export const CU_ANCHOR_SIGN_KEY = 30_000;   // max seen 14,685
export const CU_ANCHOR_PQ       = 70_000;   // max seen 42,669 (incl. memo / precompile)
export const CU_ANCHOR_IDENTITY = 90_000;   // max seen 50,435 (incl. memo)
export const CU_STORE_CID       = 80_000;   // max seen 40,651 (incl. memo / precompile)

export async function anchorSignKey({ rpcUrl, keypair, contactId, signPrivKey, web3 }) {
    const { Connection, PublicKey, Transaction, TransactionInstruction, SystemProgram } = web3;
    const connection = new Connection(rpcUrl, 'confirmed');
    const programPk  = new PublicKey(XCHAT_PQ_V2_PROGRAM_ID);
    const pdaPk      = deriveSignKeyPDA(contactId, web3);

    const existing = await connection.getAccountInfo(pdaPk).catch(() => null);
    if (existing) return { alreadyAnchored: true, pda: pdaPk.toBase58(), sig: null };

    const signPub = ed25519.getPublicKey(signPrivKey);
    const data = new Uint8Array(8 + 32 + 32);
    data.set(IX_ANCHOR_SIGN_KEY, 0);
    data.set(contactId, 8);
    data.set(signPub, 40);

    const msg = new Uint8Array(SIGN_BIND_PREFIX.length + 32);
    msg.set(SIGN_BIND_PREFIX, 0);
    msg.set(contactId, SIGN_BIND_PREFIX.length);

    const ix = new TransactionInstruction({
        programId: programPk,
        keys: [
            { pubkey: keypair.publicKey,                 isSigner: true,  isWritable: true  },
            { pubkey: pdaPk,                             isSigner: false, isWritable: true  },
            { pubkey: new PublicKey(SYSVAR_INSTRUCTIONS), isSigner: false, isWritable: false },
            { pubkey: SystemProgram.programId,           isSigner: false, isWritable: false },
        ],
        data,
    });
    const { blockhash, lastValidBlockHeight } = await connection.getLatestBlockhash('confirmed');
    const tx = new Transaction({ feePayer: keypair.publicKey, recentBlockhash: blockhash })
        .add(web3.ComputeBudgetProgram.setComputeUnitLimit({ units: CU_ANCHOR_SIGN_KEY }))
        .add(buildEd25519ProofIx(signPrivKey, msg, web3))
        .add(ix);
    tx.sign(keypair);
    const sig = await connection.sendRawTransaction(tx.serialize(), { preflightCommitment: 'confirmed' });
    await confirmByPolling(connection, sig, lastValidBlockHeight);
    return { alreadyAnchored: false, pda: pdaPk.toBase58(), sig };
}

/** Anchor the ML-DSA commitment with a possession proof. Requires anchorSignKey first. */
export async function anchorPqSigningKeyV2({ rpcUrl, keypair, contactId, mlDsaKeyHash, signPrivKey, web3 }) {
    const { Connection, PublicKey, Transaction, TransactionInstruction, SystemProgram } = web3;
    const connection = new Connection(rpcUrl, 'confirmed');
    const programPk  = new PublicKey(XCHAT_PQ_V2_PROGRAM_ID);
    const pdaPk      = derivePqSigningPDAV2(contactId, web3);

    const existing = await connection.getAccountInfo(pdaPk).catch(() => null);
    if (existing) return { alreadyAnchored: true, pda: pdaPk.toBase58(), sig: null };

    const data = new Uint8Array(8 + 32 + 32);
    data.set(IX_ANCHOR_PQ_SIGNING_V2, 0);
    data.set(contactId, 8);
    data.set(mlDsaKeyHash, 40);

    const msg = new Uint8Array(PQ_ANCHOR_PREFIX.length + 64);
    msg.set(PQ_ANCHOR_PREFIX, 0);
    msg.set(contactId, PQ_ANCHOR_PREFIX.length);
    msg.set(mlDsaKeyHash, PQ_ANCHOR_PREFIX.length + 32);

    const ix = new TransactionInstruction({
        programId: programPk,
        keys: [
            { pubkey: keypair.publicKey,                  isSigner: true,  isWritable: true  },
            { pubkey: deriveSignKeyPDA(contactId, web3),  isSigner: false, isWritable: false },
            { pubkey: pdaPk,                              isSigner: false, isWritable: true  },
            { pubkey: new PublicKey(SYSVAR_INSTRUCTIONS), isSigner: false, isWritable: false },
            { pubkey: SystemProgram.programId,            isSigner: false, isWritable: false },
        ],
        data,
    });
    const { blockhash, lastValidBlockHeight } = await connection.getLatestBlockhash('confirmed');
    const tx = new Transaction({ feePayer: keypair.publicKey, recentBlockhash: blockhash })
        .add(web3.ComputeBudgetProgram.setComputeUnitLimit({ units: CU_ANCHOR_PQ }))
        .add(buildEd25519ProofIx(signPrivKey, msg, web3))
        .add(ix);
    tx.sign(keypair);
    const sig = await connection.sendRawTransaction(tx.serialize(), { preflightCommitment: 'confirmed' });
    await confirmByPolling(connection, sig, lastValidBlockHeight);
    return { alreadyAnchored: false, pda: pdaPk.toBase58(), sig };
}

export async function anchorPqSigningKey({ rpcUrl, keypair, contactId, mlDsaKeyHash, web3 }) {
    const { Connection, PublicKey, Transaction, TransactionInstruction, SystemProgram } = web3;
    const connection = new Connection(rpcUrl, 'confirmed');
    const programPk  = new PublicKey(XCHAT_PQ_V2_PROGRAM_ID);
    const [pdaPk]    = PublicKey.findProgramAddressSync(
        [TE.encode('xchat-pq-sign'), contactId], programPk);

    // Already anchored? Write-once, so a second call would fail with AlreadyAnchored.
    const existing = await connection.getAccountInfo(pdaPk).catch(() => null);
    if (existing) return { alreadyAnchored: true, pda: pdaPk.toBase58(), sig: null };

    // Ground truth immediately before sending: report the ACTUAL signer and balance.
    // "insufficient lamports 0" from the runtime never says which account is empty, which
    // made this failure impossible to diagnose from the client log alone.
    const bal = await connection.getBalance(keypair.publicKey, 'confirmed').catch(() => -1);
    console.log(`[PQ] anchor signer ${keypair.publicKey.toBase58()} balance ${bal} lamports (need >= 1461600 + fee)`);
    if (bal >= 0 && bal < 2_400_000) {
        throw new Error(`anchor signer ${keypair.publicKey.toBase58()} has ${bal} lamports — needs >= 2400000 (1461600 PDA rent + 890880 payer rent-exemption + fees)`);
    }

    const data = new Uint8Array(8 + 32 + 32);
    data.set(IX_ANCHOR_PQ_SIGNING, 0);
    data.set(contactId, 8);
    data.set(mlDsaKeyHash, 40);

    const ix = new TransactionInstruction({
        programId: programPk,
        keys: [
            { pubkey: keypair.publicKey,       isSigner: true,  isWritable: true  },
            { pubkey: pdaPk,                   isSigner: false, isWritable: true  },
            { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
        ],
        data,
    });
    // Human-readable memo, same convention as the identity anchor: the PDA itself only
    // holds a 32-byte hash, so without this an explorer shows an opaque instruction with
    // no indication of what was committed or under which scheme.
    const memoIx = new TransactionInstruction({
        programId: new PublicKey(MEMO_PROGRAM),
        keys: [],
        data: new TextEncoder().encode('Kryptark · Post-Quantum Signing Key · ML-DSA-65 (FIPS 204) commitment on X1'),
    });
    const { blockhash, lastValidBlockHeight } = await connection.getLatestBlockhash('confirmed');
    const tx = new Transaction({ feePayer: keypair.publicKey, recentBlockhash: blockhash })
        .add(web3.ComputeBudgetProgram.setComputeUnitLimit({ units: CU_ANCHOR_PQ })).add(ix).add(memoIx);
    tx.sign(keypair);
    const sig = await connection.sendRawTransaction(tx.serialize(), { preflightCommitment: 'confirmed' });
    await confirmByPolling(connection, sig, lastValidBlockHeight);
    return { alreadyAnchored: false, pda: pdaPk.toBase58(), sig };
}

export async function anchorIdentityWithKeypair({ rpcUrl, keypair, walletAddress, contactId, keyHash, web3 }) {
    const { Connection, PublicKey, Transaction, TransactionInstruction, SystemProgram } = web3;
    const connection = new Connection(rpcUrl, 'confirmed');
    const walletPk   = new PublicKey(walletAddress);
    const programPk  = new PublicKey(XCHAT_PQ_V2_PROGRAM_ID);
    const pdaAddress = deriveIdentityPDA(contactId, web3);
    const pdaPk      = new PublicKey(pdaAddress);

    const data = new Uint8Array(72);
    data.set(IX_ANCHOR_IDENTITY, 0);
    data.set(contactId, 8);
    data.set(keyHash,   40);

    const ix = new TransactionInstruction({
        programId: programPk,
        keys: [
            { pubkey: walletPk, isSigner: true,  isWritable: true  },
            { pubkey: pdaPk,    isSigner: false,  isWritable: true  },
            { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
        ],
        data,
    });

    const memoIx = new TransactionInstruction({
        programId: new PublicKey(MEMO_PROGRAM),
        keys: [{ pubkey: walletPk, isSigner: true, isWritable: false }],
        data: new TextEncoder().encode('Kryptark · Post-Quantum Identity · ML-KEM-768 + ML-DSA-65 on X1'),
    });

    const { blockhash, lastValidBlockHeight } = await connection.getLatestBlockhash('confirmed');
    const tx = new Transaction({ feePayer: walletPk, recentBlockhash: blockhash })
        .add(web3.ComputeBudgetProgram.setComputeUnitLimit({ units: CU_ANCHOR_IDENTITY })).add(ix).add(memoIx);
    tx.sign(keypair);

    const sig = await connection.sendRawTransaction(tx.serialize(), { preflightCommitment: 'confirmed' });

    // HTTP polling — no WebSocket, works reliably on mobile
    const deadline = Date.now() + 60_000;
    while (Date.now() < deadline) {
        const { value } = await connection.getSignatureStatus(sig, { searchTransactionHistory: true });
        if (value?.confirmationStatus === 'confirmed' || value?.confirmationStatus === 'finalized') return sig;
        if (value?.err) throw new Error('Anchor tx failed on-chain: ' + JSON.stringify(value.err));
        const blockHeight = await connection.getBlockHeight('confirmed').catch(() => 0);
        if (blockHeight > lastValidBlockHeight) throw new Error('Anchor tx expired — please retry');
        await new Promise(r => setTimeout(r, 3000));
    }
    throw new Error('Anchor tx not confirmed after 60s — please retry');
}

/**
 * Look up a contactId anchor on-chain (v2 program).
 * Returns { contactId, keyHash, anchoredAt } or null if not anchored.
 */
export async function lookupIdentityAnchor(contactIdB58, rpcUrl, web3) {
    const contactId  = b58decodeSimple(contactIdB58);
    const pdaAddress = deriveIdentityPDA(contactId, web3);

    const resp = await rpcCall(rpcUrl, 'getAccountInfo', [
        pdaAddress,
        { encoding: 'base64', commitment: 'confirmed' }
    ]);

    const info = resp?.result?.value;
    if (!info?.data) return null;

    const raw = base64ToBytes(info.data[0]);
    if (raw.length < 81) return null;

    // Layout: [8 disc][32 contact_id][32 key_hash][8 anchored_at][1 bump]
    return {
        contactId:  raw.slice(8, 40),
        keyHash:    raw.slice(40, 72),
        anchoredAt: Number(readI64LE(raw, 72)),
    };
}

// ── Message Archive ───────────────────────────────────────────────────────────

/**
 * Derive the MessageArchive PDA for a (pdaSeed, contactId) pair.
 * Seeds: ["xchat-msg", pdaSeed (32 bytes), contactId (32 bytes)]
 */
export function deriveMessageArchivePDA(pdaSeedBytes, contactIdBytes, web3) {
    const { PublicKey } = web3;
    const [pda] = PublicKey.findProgramAddressSync(
        [strToBytes('xchat-msg'), pdaSeedBytes, contactIdBytes],
        new PublicKey(XCHAT_PQ_V2_PROGRAM_ID)
    );
    return pda.toBase58();
}

/**
 * Store (or update) the latest IPFS CID for a conversation archive.
 *
 * @param {object} params
 * @param {string}     params.rpcUrl
 * @param {object}     params.wallet        - connected wallet provider
 * @param {string}     params.walletAddress
 * @param {Uint8Array} params.pdaSeed       - 32 bytes, private PDA seed
 * @param {Uint8Array} params.contactId     - 32 bytes, other party's contactId
 * @param {string}     params.cid           - IPFS CIDv0 string ("Qm...")
 * @param {number}     params.seq           - strictly increasing sequence number
 * @param {object}     params.web3          - @solana/web3.js
 * @returns {string} transaction signature
 */
export async function storeMessageCid(params) {
    const { rpcUrl, wallet, walletAddress, pdaSeed, contactId, cid, seq, web3 } = params;
    const { Connection, PublicKey, Transaction, TransactionInstruction, SystemProgram } = web3;

    const connection   = new Connection(rpcUrl, 'confirmed');
    const walletPk     = new PublicKey(walletAddress);
    const programPk    = new PublicKey(XCHAT_PQ_V2_PROGRAM_ID);
    const pdaAddress   = deriveMessageArchivePDA(pdaSeed, contactId, web3);
    const pdaPk        = new PublicKey(pdaAddress);

    // Encode CIDv0 string to 34 raw bytes
    const cidBytes = b58decodeSimple(cid);
    if (cidBytes.length !== 34) throw new Error(`Expected 34-byte CIDv0, got ${cidBytes.length}`);

    // Encode seq as u64 little-endian
    const seqBytes = new Uint8Array(8);
    new DataView(seqBytes.buffer).setBigUint64(0, BigInt(seq), true);

    // Instruction data: [8 disc][32 pda_seed][32 contact_id][34 cid][8 seq] = 114 bytes
    const data = new Uint8Array(114);
    data.set(IX_STORE_MESSAGE_CID, 0);
    data.set(pdaSeed,   8);
    data.set(contactId, 40);
    data.set(cidBytes,  72);
    data.set(seqBytes,  106);

    const ix = new TransactionInstruction({
        programId: programPk,
        keys: [
            { pubkey: walletPk, isSigner: true,  isWritable: true  },
            { pubkey: pdaPk,    isSigner: false,  isWritable: true  },
            { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
        ],
        data,
    });

    const tx = new Transaction().add(ix);
    const { blockhash, lastValidBlockHeight } = await connection.getLatestBlockhash('confirmed');
    tx.recentBlockhash = blockhash;
    tx.feePayer        = walletPk;

    const { signature } = await wallet.signAndSendTransaction(tx);
    await confirmByPolling(connection, signature, lastValidBlockHeight);
    return signature;
}

/**
 * storeMessageCid, but signed with a raw Keypair instead of a wallet provider —
 * used by agents (browser + Node), whose seed-derived wallet signs without any
 * popup. Same instruction layout and PDA as storeMessageCid; HTTP-polling confirm
 * (works through the /api/rpc proxy, no WebSocket needed).
 *
 * @param {object} params - { rpcUrl, keypair, pdaSeed, contactId, cid, seq, web3 }
 * @returns {string} transaction signature
 */
const IX_STORE_MESSAGE_CID_V2 = anchorDisc('store_message_cid_v2');
const ARCHIVE_PREFIX = TE.encode('xchat-archive-v2:');

/** PDA for the authenticated (v2) archive anchor. Located by the archive AUTH public key
 *  rather than the old opaque pdaSeed — same privacy, but the program can verify a
 *  signature against it. */
export function deriveMessageArchivePDAV2(authPub, contactId, web3) {
    const { PublicKey } = web3;
    return PublicKey.findProgramAddressSync(
        [TE.encode('xchat-msg-v2'), authPub, contactId],
        new PublicKey(XCHAT_PQ_V2_PROGRAM_ID))[0];
}

/**
 * Anchor an archive CID with a possession proof (v2). Used by humans for conversation
 * archives and by the browser agent for its encrypted memory — both wrote through the
 * unauthenticated v1 instruction before.
 *
 * v1 published `pdaSeed` in plain instruction data, so from the first anchor onward anyone
 * who read that transaction could overwrite the pointer at a higher `seq`. Here the archive
 * is located by `authPub`, whose private half never leaves the device, and every write
 * carries a fresh Ed25519 precompile signature binding this exact (authPub, contactId, cid,
 * seq) — so an old proof cannot be replayed to roll the pointer back either.
 *
 * @param {Uint8Array} params.archiveAuthSeed - 32-byte seed from deriveArchiveAuthSeed()
 */
export async function storeMessageCidV2({ rpcUrl, keypair, archiveAuthSeed, contactId, cid, seq, web3 }) {
    const { Connection, PublicKey, Transaction, TransactionInstruction, SystemProgram } = web3;
    const connection = new Connection(rpcUrl, 'confirmed');
    const programPk  = new PublicKey(XCHAT_PQ_V2_PROGRAM_ID);
    const authPub    = ed25519.getPublicKey(archiveAuthSeed);
    const pdaPk      = deriveMessageArchivePDAV2(authPub, contactId, web3);

    const cidBytes = b58decodeSimple(cid);
    if (cidBytes.length !== 34) throw new Error(`Expected 34-byte CIDv0, got ${cidBytes.length}`);
    const seqBytes = new Uint8Array(8);
    new DataView(seqBytes.buffer).setBigUint64(0, BigInt(seq), true);

    const data = new Uint8Array(114);
    data.set(IX_STORE_MESSAGE_CID_V2, 0);
    data.set(authPub,   8);
    data.set(contactId, 40);
    data.set(cidBytes,  72);
    data.set(seqBytes,  106);

    // Must match ARCHIVE_PREFIX + field order in the program byte for byte.
    const msg = new Uint8Array(ARCHIVE_PREFIX.length + 32 + 32 + 34 + 8);
    let o = 0;
    msg.set(ARCHIVE_PREFIX, o); o += ARCHIVE_PREFIX.length;
    msg.set(authPub, o);   o += 32;
    msg.set(contactId, o); o += 32;
    msg.set(cidBytes, o);  o += 34;
    msg.set(seqBytes, o);

    const ix = new TransactionInstruction({
        programId: programPk,
        keys: [
            { pubkey: keypair.publicKey,                  isSigner: true,  isWritable: true  },
            { pubkey: pdaPk,                              isSigner: false, isWritable: true  },
            { pubkey: new PublicKey(SYSVAR_INSTRUCTIONS), isSigner: false, isWritable: false },
            { pubkey: SystemProgram.programId,            isSigner: false, isWritable: false },
        ],
        data,
    });
    const { blockhash, lastValidBlockHeight } = await connection.getLatestBlockhash('confirmed');
    const tx = new Transaction({ feePayer: keypair.publicKey, recentBlockhash: blockhash })
        .add(web3.ComputeBudgetProgram.setComputeUnitLimit({ units: CU_STORE_CID }))
        .add(buildEd25519ProofIx(archiveAuthSeed, msg, web3))
        .add(ix);
    tx.sign(keypair);
    const sig = await connection.sendRawTransaction(tx.serialize(), { preflightCommitment: 'confirmed' });
    await confirmByPolling(connection, sig, lastValidBlockHeight);
    return { pda: pdaPk.toBase58(), sig };
}

export async function storeMessageCidWithKeypair(params) {
    const { rpcUrl, keypair, pdaSeed, contactId, cid, seq, web3 } = params;
    const { Connection, PublicKey, Transaction, TransactionInstruction, SystemProgram } = web3;

    const connection = new Connection(rpcUrl, 'confirmed');
    const walletPk   = keypair.publicKey;
    const programPk  = new PublicKey(XCHAT_PQ_V2_PROGRAM_ID);
    const pdaPk      = new PublicKey(deriveMessageArchivePDA(pdaSeed, contactId, web3));

    const cidBytes = b58decodeSimple(cid);
    if (cidBytes.length !== 34) throw new Error(`Expected 34-byte CIDv0, got ${cidBytes.length}`);
    const seqBytes = new Uint8Array(8);
    new DataView(seqBytes.buffer).setBigUint64(0, BigInt(seq), true);

    const data = new Uint8Array(114);
    data.set(IX_STORE_MESSAGE_CID, 0);
    data.set(pdaSeed,   8);
    data.set(contactId, 40);
    data.set(cidBytes,  72);
    data.set(seqBytes,  106);

    const ix = new TransactionInstruction({
        programId: programPk,
        keys: [
            { pubkey: walletPk, isSigner: true,  isWritable: true },
            { pubkey: pdaPk,    isSigner: false, isWritable: true },
            { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
        ],
        data,
    });

    const { blockhash, lastValidBlockHeight } = await connection.getLatestBlockhash('confirmed');
    // Memo policy: archive-CID anchors DO get one — the transaction already calls
    // xchat_pq_v2, so the program ID alone identifies it and a label adds clarity
    // without leaking anything new. PAYMENTS deliberately get NO memo: stealth
    // Tx1/Tx2 are plain SystemProgram transfers that must stay indistinguishable
    // from ordinary ones — a memo would tag them as Kryptark payments and destroy
    // the unlinkability the stealth-address design exists to provide.
    const memoIx = new TransactionInstruction({
        programId: new PublicKey(MEMO_PROGRAM), keys: [],
        data: new TextEncoder().encode('Kryptark · Encrypted Message Archive · AES-256-GCM + HKDF-SHA256 · IPFS CID on X1'),
    });
    const tx = new Transaction({ feePayer: walletPk, recentBlockhash: blockhash })
        .add(web3.ComputeBudgetProgram.setComputeUnitLimit({ units: CU_STORE_CID })).add(ix).add(memoIx);
    tx.sign(keypair);
    const sig = await connection.sendRawTransaction(tx.serialize(), { preflightCommitment: 'confirmed' });
    await confirmByPolling(connection, sig, lastValidBlockHeight);
    return sig;
}

/**
 * Look up a MessageArchive PDA on-chain.
 * Returns { contactId, cid, seq, updatedAt } or null if not found.
 *
 * @param {Uint8Array} pdaSeedBytes    - 32 bytes
 * @param {Uint8Array} contactIdBytes  - 32 bytes
 * @param {string}     rpcUrl
 * @param {object}     web3
 */
export async function lookupMessageArchive(pdaSeedBytes, contactIdBytes, rpcUrl, web3, archiveAuthPub = null) {
    // PREFER v2. It is the only self-authenticating record: writing it required an Ed25519
    // proof by the archive's own key, so nobody but the owner can have set it. v1 is
    // writable by anyone who has read a single past anchor transaction (pdaSeed travels in
    // the clear as instruction data), so it is trusted only as a legacy fallback — for
    // archives written before v2 existed, which is the only reason to keep reading it.
    // Reads need only the PUBLIC half, so the archive's private key never has to leave
    // xchat.js — same reason deriveConvKey is not imported into xchat-archive.js.
    if (archiveAuthPub) {
        // A failed read must throw, not fall through: v1 can be rewritten by others, so
        // answering with it because v2 was unreachable would serve a stale or planted pointer.
        const v2 = await rpcCall(rpcUrl, 'getAccountInfo', [
            deriveMessageArchivePDAV2(archiveAuthPub, contactIdBytes, web3).toBase58(),
            { encoding: 'base64', commitment: 'confirmed' },
        ]);
        const raw = parseAccountData(v2);
        if (raw?.length >= 91) {
            return {
                cid: b58encodeSimple(raw.slice(40, 74)),
                seq: Number(new DataView(raw.buffer, raw.byteOffset).getBigUint64(74, true)),
                version: 2,
            };
        }
    }
    if (!pdaSeedBytes) return null; // caller wants the authenticated record only

    const pdaAddress = deriveMessageArchivePDA(pdaSeedBytes, contactIdBytes, web3);

    const resp = await rpcCall(rpcUrl, 'getAccountInfo', [
        pdaAddress,
        { encoding: 'base64', commitment: 'confirmed' }
    ]);

    const info = resp?.result?.value;
    if (!info?.data) return null;

    const raw = base64ToBytes(info.data[0]);
    if (raw.length < 91) return null;

    // Layout: [8 disc][32 contact_id][34 cid][8 seq u64 LE][8 updated_at i64 LE][1 bump]
    const cidRaw = raw.slice(40, 74);
    return {
        contactId: raw.slice(8, 40),
        cid:       b58encodeSimple(cidRaw),  // → "Qm..." string
        seq:       Number(readU64LE(raw, 74)),
        updatedAt: Number(readI64LE(raw, 82)),
    };
}

// ── Phase 1 Program IDs ───────────────────────────────────────────────────────
// xchat_sovereign — single program for relay registry + X1NS + identity v3
// Deployed on X1 testnet 2026-03-13.
// PDA seeds:
//   Relay:    ["xchat-relay-v1",  sha256(relay_domain)]
//   X1NS:     ["x1ns-xchat-v1",   sha256(name)]
//   Identity: ["xchat-id-v3",     contact_id[32]]

export const XCHAT_SOVEREIGN_PROGRAM_ID      = 'DdyU28aFeSqUgiD3bLdck7Gzv7AvqpdgT9Yw1doiwWH8';
// Aliases — both point to the unified sovereign program
export const XCHAT_RELAY_REGISTRY_PROGRAM_ID = XCHAT_SOVEREIGN_PROGRAM_ID;
export const X1NS_XCHAT_PROGRAM_ID           = XCHAT_SOVEREIGN_PROGRAM_ID;

// ── Federation PDA Derivation ─────────────────────────────────────────────────

/**
 * Derive the Relay PDA for a relay domain.
 * Seeds: ["xchat-relay-v1", sha256(relay_domain_utf8)]
 * Requires XCHAT_RELAY_REGISTRY_PROGRAM_ID (Phase 1).
 */
export function deriveRelayPDA(relayDomain, web3) {
    if (!XCHAT_RELAY_REGISTRY_PROGRAM_ID)
        throw new Error('Relay registry program not yet deployed (Phase 1)');
    const { PublicKey } = web3;
    const [pda] = PublicKey.findProgramAddressSync(
        [strToBytes('xchat-relay-v1'), sha256(strToBytes(relayDomain))],
        new PublicKey(XCHAT_RELAY_REGISTRY_PROGRAM_ID)
    );
    return pda.toBase58();
}

/**
 * Derive the X1NS xChat PDA for a domain name.
 * Seeds: ["x1ns-xchat-v1", sha256(domain_name_utf8)]
 * Requires X1NS_XCHAT_PROGRAM_ID (Phase 1).
 */
export function deriveX1NsPDA(domainName, web3) {
    if (!X1NS_XCHAT_PROGRAM_ID)
        throw new Error('X1NS xchat program not yet deployed (Phase 1)');
    const { PublicKey } = web3;
    const [pda] = PublicKey.findProgramAddressSync(
        [strToBytes('x1ns-xchat-v1'), sha256(strToBytes(domainName))],
        new PublicKey(X1NS_XCHAT_PROGRAM_ID)
    );
    return pda.toBase58();
}

// ── Federation On-Chain Lookups ───────────────────────────────────────────────

/**
 * Look up a relay's URL and Ed25519 pubkey by domain name.
 * Phase 0: returns null (program not deployed).
 * Phase 1: reads on-chain Relay PDA.
 *
 * Account layout:
 *   [8]    discriminator
 *   [32]   owner_wallet
 *   [32]   relay_ed25519_pubkey   (raw bytes)
 *   [4+N]  relay_url              (u32-LE length + UTF-8)
 *   [4+N]  relay_domain
 *   [8]    registered_at          (i64 LE)
 *   [8]    updated_at             (i64 LE)
 *   [1]    version
 *
 * @returns {{ relayUrl, relayPubkey, domain, ownerWallet, registeredAt, updatedAt }} | null
 */
export async function lookupRelayByDomain(relayDomain, rpcUrl, web3) {
    if (!XCHAT_RELAY_REGISTRY_PROGRAM_ID) return null;
    let pdaAddress;
    try { pdaAddress = deriveRelayPDA(relayDomain, web3); } catch { return null; }

    const resp = await rpcCall(rpcUrl, 'getAccountInfo',
        [pdaAddress, { encoding: 'base64', commitment: 'confirmed' }]);
    const raw = parseAccountData(resp);
    if (!raw || raw.length < 8 + 32 + 32 + 4) return null;

    let off = 8; // skip discriminator
    const ownerWallet  = b58encodeSimple(raw.slice(off, off + 32)); off += 32;
    const relayPubkey  = raw.slice(off, off + 32);                  off += 32;

    const urlLen = readU32LE(raw, off); off += 4;
    if (urlLen > 256 || off + urlLen > raw.length) return null;
    const relayUrl = utf8(raw.slice(off, off + urlLen));             off += urlLen;

    const domLen = readU32LE(raw, off); off += 4;
    if (domLen > 128 || off + domLen > raw.length) return null;
    const domain = utf8(raw.slice(off, off + domLen));               off += domLen;

    const registeredAt = off + 8 <= raw.length ? Number(readI64LE(raw, off)) : null; off += 8;
    const updatedAt    = off + 8 <= raw.length ? Number(readI64LE(raw, off)) : null;

    return { relayUrl, relayPubkey, domain, ownerWallet, registeredAt, updatedAt };
}

/**
 * Resolve an X1 domain name to relay routing + website content.
 * Phase 0: returns null (program not deployed).
 * Phase 1: reads on-chain X1NS xChat PDA.
 *
 * Account layout (matches X1NsRecord in lib.rs):
 *   [8]    discriminator
 *   [32]   owner_wallet
 *   [4+N]  name                   (the resolved domain name string)
 *   [4+N]  relay_domain           (xchat relay routing domain)
 *   [4+N]  content_cid            (IPFS CIDv1 string, or "" if no website)
 *   [32]   content_sig_pubkey     (Ed25519 pubkey that signs the website manifest)
 *   [8]    registered_at          (i64 LE unix timestamp)
 *   [8]    updated_at             (i64 LE unix timestamp)
 *
 * @returns {{ name, relayDomain, contentCid, sigPubkey, ownerWallet, registeredAt, updatedAt }} | null
 */
export async function resolveX1Name(domainName, rpcUrl, web3) {
    if (!X1NS_XCHAT_PROGRAM_ID) return null;
    let pdaAddress;
    try { pdaAddress = deriveX1NsPDA(domainName, web3); } catch { return null; }

    const resp = await rpcCall(rpcUrl, 'getAccountInfo',
        [pdaAddress, { encoding: 'base64', commitment: 'confirmed' }]);
    const raw = parseAccountData(resp);
    if (!raw || raw.length < 8 + 32 + 4) return null;

    let off = 8; // skip discriminator
    const ownerWallet = b58encodeSimple(raw.slice(off, off + 32)); off += 32;

    // name field (stored in account since Phase 1)
    const nameLen = readU32LE(raw, off); off += 4;
    if (nameLen > 128 || off + nameLen > raw.length) return null;
    const name = utf8(raw.slice(off, off + nameLen));                off += nameLen;

    const relDomLen = readU32LE(raw, off); off += 4;
    if (relDomLen > 128 || off + relDomLen > raw.length) return null;
    const relayDomain = utf8(raw.slice(off, off + relDomLen));       off += relDomLen;

    const cidLen = readU32LE(raw, off); off += 4;
    if (cidLen > 128 || off + cidLen > raw.length) return null;
    const contentCid = utf8(raw.slice(off, off + cidLen));           off += cidLen;

    const sigPubkey    = off + 32 <= raw.length ? raw.slice(off, off + 32) : null; off += 32;
    const registeredAt = off +  8 <= raw.length ? Number(readI64LE(raw, off)) : null; off += 8;
    const updatedAt    = off +  8 <= raw.length ? Number(readI64LE(raw, off)) : null;

    return { name, relayDomain, contentCid, sigPubkey, ownerWallet, registeredAt, updatedAt };
}

/**
 * Look up the home relay domain AND Ed25519 pubkey for a contactId from the identity v3 PDA.
 *
 * The returned pubkey enables the full trust chain:
 *   blockchain PDA → relayPubkey → verify relay /api/relay/info → trust contact keys from relay
 *
 * Clients compare the returned pubkey against the live relay's /api/relay/info pubkey to detect:
 *   - DNS hijacking (relay domain points to wrong server)
 *   - Relay domain spoofing (attacker impersonating a relay)
 *
 * PDA seeds: ["xchat-id-v3", contact_id (32 bytes)]
 * Account layout (IdentityV3Record):
 *   [8]    discriminator
 *   [32]   owner_wallet
 *   [32]   contact_id
 *   [32]   key_hash
 *   [4+N]  home_relay_domain
 *   [32]   home_relay_ed25519_pubkey   (all-zeros = no pubkey binding, skip verification)
 *   [8]    registered_at (i64 LE)
 *   [8]    updated_at    (i64 LE)
 *
 * @param {Uint8Array} contactIdBytes  — raw 32-byte contact_id
 * @param {string}     rpcUrl
 * @param {object}     web3
 * @returns {{ domain: string, pubkey: Uint8Array|null }|null}
 *   null if not found / not registered.
 *   pubkey is null if the stored pubkey is all-zeros (no binding registered).
 */
export async function lookupHomeRelayInfo(contactIdBytes, rpcUrl, web3) {
    if (!XCHAT_SOVEREIGN_PROGRAM_ID) return null;
    const { PublicKey } = web3;
    let pdaAddress;
    try {
        const [pda] = PublicKey.findProgramAddressSync(
            [strToBytes('xchat-id-v3'), contactIdBytes],
            new PublicKey(XCHAT_SOVEREIGN_PROGRAM_ID)
        );
        pdaAddress = pda.toBase58();
    } catch { return null; }

    const resp = await rpcCall(rpcUrl, 'getAccountInfo',
        [pdaAddress, { encoding: 'base64', commitment: 'confirmed' }]);
    const raw = parseAccountData(resp);
    // 8 disc + 32 owner + 32 contact_id + 32 key_hash + 4 len_min = 108
    if (!raw || raw.length < 108) return null;

    let off = 8 + 32 + 32 + 32; // skip discriminator, owner, contact_id, key_hash
    const domLen = readU32LE(raw, off); off += 4;
    if (domLen === 0 || domLen > 64 || off + domLen > raw.length) return null;
    const domain = utf8(raw.slice(off, off + domLen));             off += domLen;
    if (!domain) return null;

    // Read relay pubkey — 32 bytes after the domain string
    let pubkey = null;
    if (off + 32 <= raw.length) {
        const pkBytes = raw.slice(off, off + 32);
        // All-zeros means no pubkey binding registered
        if (pkBytes.some(b => b !== 0)) pubkey = pkBytes;
    }

    return { domain, pubkey };
}

// ── Relay Registry v2 (pubkey-as-identity) ────────────────────────────────────

/**
 * Derive the RelayRecordV2 PDA for a relay's raw Ed25519 pubkey.
 * Seeds: ["xchat-relay-v1-pk", relay_pubkey (32 bytes)]
 *
 * @param {Uint8Array} relayPubkeyBytes  32-byte raw Ed25519 pubkey
 * @param {object}     web3
 * @returns {string} base58 PDA address
 */
export function deriveRelayPubkeyPDA(relayPubkeyBytes, web3) {
    const { PublicKey } = web3;
    const [pda] = PublicKey.findProgramAddressSync(
        [strToBytes('xchat-relay-v1-pk'), relayPubkeyBytes],
        new PublicKey(XCHAT_SOVEREIGN_PROGRAM_ID)
    );
    return pda.toBase58();
}

/**
 * Look up a relay's v2 on-chain registration by its Ed25519 pubkey.
 *
 * Account layout (RelayRecordV2, 192 bytes):
 *   [8]    discriminator
 *   [32]   relay_pubkey
 *   [32]   key_hash  = SHA-256(domain_utf8 || relay_pubkey)
 *   [4+N]  relay_domain  (u32-LE length + UTF-8, max 64 bytes)
 *   [8]    registered_at (i64 LE)
 *   [1]    version
 *   [1]    bump
 *
 * Client-side verifies key_hash = SHA-256(domain || relay_pubkey) before returning.
 * Returns null if not found, not parseable, or key_hash fails verification.
 *
 * @param {Uint8Array|string} relayPubkeyBytesOrB64  32-byte pubkey or base64 string
 * @param {string}            rpcUrl
 * @param {object}            web3
 * @returns {{ relayPubkey: Uint8Array, keyHash: Uint8Array, domain: string,
 *             registeredAt: number, version: number } | null}
 */
export async function lookupRelayRegistrationV2(relayPubkeyBytesOrB64, rpcUrl, web3) {
    const pubkeyBytes = typeof relayPubkeyBytesOrB64 === 'string'
        ? b64decode(relayPubkeyBytesOrB64)
        : relayPubkeyBytesOrB64;
    if (!pubkeyBytes || pubkeyBytes.length !== 32) return null;

    let pdaAddress;
    try { pdaAddress = deriveRelayPubkeyPDA(pubkeyBytes, web3); } catch { return null; }

    const resp = await rpcCall(rpcUrl, 'getAccountInfo',
        [pdaAddress, { encoding: 'base64', commitment: 'confirmed' }]);
    const raw = parseAccountData(resp);
    if (!raw || raw.length < 8 + 32 + 32 + 4) return null;

    let off = 8;
    const relayPubkey = raw.slice(off, off + 32); off += 32;
    const keyHash     = raw.slice(off, off + 32); off += 32;

    const domLen = readU32LE(raw, off); off += 4;
    if (domLen === 0 || domLen > 64 || off + domLen > raw.length) return null;
    const domain = utf8(raw.slice(off, off + domLen)); off += domLen;

    const registeredAt = off + 8 <= raw.length ? Number(readI64LE(raw, off)) : null; off += 8;
    const version      = off < raw.length ? raw[off] : 1;

    // Client-side verify key_hash = SHA-256(domain_bytes || relay_pubkey)
    // Rejects any tampered or fabricated PDA data.
    const domBytes  = strToBytes(domain);
    const preimage  = new Uint8Array(domBytes.length + 32);
    preimage.set(domBytes, 0);
    preimage.set(relayPubkey, domBytes.length);
    const expected = sha256(preimage);
    for (let i = 0; i < 32; i++) {
        if (expected[i] !== keyHash[i]) {
            console.warn('[Chain] lookupRelayRegistrationV2: key_hash mismatch — possible fabrication');
            return null;
        }
    }

    return { relayPubkey, keyHash, domain, registeredAt, version };
}

// Backward-compat alias — callers that only need the domain can still use this
export async function lookupHomeRelay(contactIdBytes, rpcUrl, web3) {
    const info = await lookupHomeRelayInfo(contactIdBytes, rpcUrl, web3);
    return info ? info.domain : null;
}

// ── Federation Write Instructions ─────────────────────────────────────────────

/**
 * Register this relay on-chain. Stores domain, URL, Ed25519 pubkey, owner.
 * Requires XCHAT_RELAY_REGISTRY_PROGRAM_ID (Phase 1).
 *
 * @param {{ rpcUrl, wallet, walletAddress, relayDomain, relayUrl, relayPubkey: Uint8Array, web3 }}
 * @returns {string} transaction signature
 */
export async function registerRelayOnChain({ rpcUrl, wallet, walletAddress, relayDomain, relayUrl, relayPubkey, web3 }) {
    const { Connection, PublicKey, TransactionInstruction, SystemProgram } = web3;
    const connection  = new Connection(rpcUrl, 'confirmed');
    const walletPk    = new PublicKey(walletAddress);
    const domBytes    = strToBytes(relayDomain);
    const domHash     = sha256(domBytes);
    const urlBytes    = strToBytes(relayUrl);
    const [pdaPk]     = PublicKey.findProgramAddressSync(
        [strToBytes('xchat-relay-v1'), domHash],
        new PublicKey(XCHAT_SOVEREIGN_PROGRAM_ID)
    );
    // Anchor Borsh layout: [8 disc][4+N domain][32 domain_hash][4+N relay_url][32 pubkey]
    const data = concatU8(
        anchorDisc('register_relay'),
        u32LE(domBytes.length), domBytes,
        domHash,
        u32LE(urlBytes.length), urlBytes,
        relayPubkey,
    );
    const ix = new TransactionInstruction({
        programId: new PublicKey(XCHAT_SOVEREIGN_PROGRAM_ID),
        keys: [
            { pubkey: pdaPk,                    isSigner: false, isWritable: true  },
            { pubkey: walletPk,                 isSigner: true,  isWritable: true  },
            { pubkey: SystemProgram.programId,  isSigner: false, isWritable: false },
        ],
        data,
    });
    return sendAndConfirm(connection, wallet, walletPk, [ix], web3);
}

/**
 * Register a new X1NS record (first time only — use updateX1NsRecord to change later).
 *
 * @param {{ rpcUrl, wallet, walletAddress, domainName, xchatRelayDomain,
 *           contentCid: string, contentSigPubkey: Uint8Array, web3 }}
 * @returns {string} transaction signature
 */
export async function registerX1NsRecord({ rpcUrl, wallet, walletAddress, domainName, xchatRelayDomain, contentCid, contentSigPubkey, web3 }) {
    const { Connection, PublicKey, TransactionInstruction, SystemProgram } = web3;
    const connection  = new Connection(rpcUrl, 'confirmed');
    const walletPk    = new PublicKey(walletAddress);
    const nameBytes   = strToBytes(domainName);
    const nameHash    = sha256(nameBytes);
    const relBytes    = strToBytes(xchatRelayDomain || '');
    const cidBytes    = strToBytes(contentCid || '');
    const [pdaPk]     = PublicKey.findProgramAddressSync(
        [strToBytes('x1ns-xchat-v1'), nameHash],
        new PublicKey(XCHAT_SOVEREIGN_PROGRAM_ID)
    );
    // Anchor Borsh layout: [8 disc][4+N name][32 name_hash][4+N relay_domain][4+N content_cid][32 sig_pubkey]
    const data = concatU8(
        anchorDisc('register_x1ns'),
        u32LE(nameBytes.length), nameBytes,
        nameHash,
        u32LE(relBytes.length), relBytes,
        u32LE(cidBytes.length), cidBytes,
        contentSigPubkey,
    );
    const ix = new TransactionInstruction({
        programId: new PublicKey(XCHAT_SOVEREIGN_PROGRAM_ID),
        keys: [
            { pubkey: pdaPk,                    isSigner: false, isWritable: true  },
            { pubkey: walletPk,                 isSigner: true,  isWritable: true  },
            { pubkey: SystemProgram.programId,  isSigner: false, isWritable: false },
        ],
        data,
    });
    return sendAndConfirm(connection, wallet, walletPk, [ix], web3);
}

/**
 * Update an existing X1NS record — change relay domain, content CID, or sig pubkey.
 * Only the original owner can update.
 *
 * @param {{ rpcUrl, wallet, walletAddress, domainName, xchatRelayDomain,
 *           contentCid: string, contentSigPubkey: Uint8Array, web3 }}
 * @returns {string} transaction signature
 */
export async function updateX1NsRecord({ rpcUrl, wallet, walletAddress, domainName, xchatRelayDomain, contentCid, contentSigPubkey, web3 }) {
    const { Connection, PublicKey, TransactionInstruction } = web3;
    const connection  = new Connection(rpcUrl, 'confirmed');
    const walletPk    = new PublicKey(walletAddress);
    const nameHash    = sha256(strToBytes(domainName));
    const relBytes    = strToBytes(xchatRelayDomain || '');
    const cidBytes    = strToBytes(contentCid || '');
    const [pdaPk]     = PublicKey.findProgramAddressSync(
        [strToBytes('x1ns-xchat-v1'), nameHash],
        new PublicKey(XCHAT_SOVEREIGN_PROGRAM_ID)
    );
    // Anchor Borsh layout: [8 disc][4+N relay_domain][4+N content_cid][32 sig_pubkey]
    const data = concatU8(
        anchorDisc('update_x1ns'),
        u32LE(relBytes.length), relBytes,
        u32LE(cidBytes.length), cidBytes,
        contentSigPubkey,
    );
    const ix = new TransactionInstruction({
        programId: new PublicKey(XCHAT_SOVEREIGN_PROGRAM_ID),
        keys: [
            { pubkey: pdaPk,    isSigner: false, isWritable: true },
            { pubkey: walletPk, isSigner: true,  isWritable: false },
        ],
        data,
    });
    return sendAndConfirm(connection, wallet, walletPk, [ix], web3);
}

/**
 * Register identity v3 on-chain — stores home relay domain + relay Ed25519 pubkey.
 *
 * The homeRelayPubkey creates the trust chain:
 *   blockchain PDA → relay pubkey → verify /api/relay/info → trust relay
 *
 * @param {{ rpcUrl, wallet, walletAddress, contactIdBytes: Uint8Array,
 *           keyHash: Uint8Array, homeRelayDomain: string,
 *           homeRelayPubkey: Uint8Array  (32 bytes; all-zeros = no binding), web3 }}
 * @returns {string} transaction signature
 */
export async function registerIdentityV3({ rpcUrl, wallet, walletAddress, contactIdBytes, keyHash, homeRelayDomain, homeRelayPubkey, web3 }) {
    const { Connection, PublicKey, TransactionInstruction, SystemProgram } = web3;
    const connection  = new Connection(rpcUrl, 'confirmed');
    const walletPk    = new PublicKey(walletAddress);
    const relBytes    = strToBytes(homeRelayDomain || '');
    const relPubkey   = homeRelayPubkey instanceof Uint8Array ? homeRelayPubkey : new Uint8Array(32);
    const [pdaPk]     = PublicKey.findProgramAddressSync(
        [strToBytes('xchat-id-v3'), contactIdBytes],
        new PublicKey(XCHAT_SOVEREIGN_PROGRAM_ID)
    );
    // Anchor Borsh layout: [8 disc][32 contact_id][32 key_hash][4+N home_relay_domain][32 home_relay_ed25519_pubkey]
    const data = concatU8(
        anchorDisc('register_identity_v3'),
        contactIdBytes,
        keyHash,
        u32LE(relBytes.length), relBytes,
        relPubkey,
    );
    const ix = new TransactionInstruction({
        programId: new PublicKey(XCHAT_SOVEREIGN_PROGRAM_ID),
        keys: [
            { pubkey: pdaPk,                    isSigner: false, isWritable: true  },
            { pubkey: walletPk,                 isSigner: true,  isWritable: true  },
            { pubkey: SystemProgram.programId,  isSigner: false, isWritable: false },
        ],
        data,
    });
    return sendAndConfirm(connection, wallet, walletPk, [ix], web3);
}

/**
 * Update an identity v3 record — key rotation, home relay change, or relay pubkey update.
 * All three fields are updated atomically. Only the original owner can update.
 *
 * @param {{ rpcUrl, wallet, walletAddress, contactIdBytes: Uint8Array,
 *           keyHash: Uint8Array, homeRelayDomain: string,
 *           homeRelayPubkey: Uint8Array  (32 bytes; all-zeros = remove binding), web3 }}
 * @returns {string} transaction signature
 */
export async function updateIdentityV3({ rpcUrl, wallet, walletAddress, contactIdBytes, keyHash, homeRelayDomain, homeRelayPubkey, web3 }) {
    const { Connection, PublicKey, TransactionInstruction } = web3;
    const connection = new Connection(rpcUrl, 'confirmed');
    const walletPk   = new PublicKey(walletAddress);
    const relBytes   = strToBytes(homeRelayDomain || '');
    const relPubkey  = homeRelayPubkey instanceof Uint8Array ? homeRelayPubkey : new Uint8Array(32);
    const [pdaPk]    = PublicKey.findProgramAddressSync(
        [strToBytes('xchat-id-v3'), contactIdBytes],
        new PublicKey(XCHAT_SOVEREIGN_PROGRAM_ID)
    );
    // Anchor Borsh layout: [8 disc][32 key_hash][4+N home_relay_domain][32 home_relay_ed25519_pubkey]
    const data = concatU8(
        anchorDisc('update_identity_v3'),
        keyHash,
        u32LE(relBytes.length), relBytes,
        relPubkey,
    );
    const ix = new TransactionInstruction({
        programId: new PublicKey(XCHAT_SOVEREIGN_PROGRAM_ID),
        keys: [
            { pubkey: pdaPk,    isSigner: false, isWritable: true },
            { pubkey: walletPk, isSigner: true,  isWritable: false },
        ],
        data,
    });
    return sendAndConfirm(connection, wallet, walletPk, [ix], web3);
}

// ── User Faucet (soft-wallet onboarding) ─────────────────────────────────────

export const USER_FAUCET_PROGRAM_ID  = 'stskNxdsPZ9ZgPYrfYaxZGT8325naiVKGfyM53oKTr2';
export const USER_FAUCET_POOL_PUBKEY = '8jtn4YbNGaHYGBooaVJLMBzRw6ns6PQzN7qgR7q4bALU';
// Anchor discriminator for claim_user_airdrop: sha256("global:claim_user_airdrop")[0:8]
const IX_CLAIM_USER_AIRDROP = anchorDisc('claim_user_airdrop');

/**
 * Build an unsigned claim_user_airdrop transaction.
 * feePayer = relayFeePayerB58 (relay covers the tx fee).
 * The caller must call tx.partialSign(walletKeypair) then serialize with
 * { requireAllSignatures: false } before sending to POST /api/faucet/claim.
 *
 * @param {string} [rpcUrl] — defaults to the direct public RPC (X1_MAINNET_RPC) for
 *   backward compat, but callers SHOULD pass `${API_BASE}/api/rpc` (the relay's own
 *   privacy proxy, which routes through RPC_UPSTREAM when the operator runs a local
 *   validator). Without this, this function's own getLatestBlockhash call goes straight
 *   to the public RPC from the BROWSER — bypassing the relay's proxy entirely — and can
 *   fail with a 429 under public-RPC load even when the relay itself has zero rate-limit
 *   issues, since the failure happens before the relay is ever involved. This is exactly
 *   what caused new soft-wallet signups (and agent memory anchoring, via
 *   ensureFeePayerFunded below) to intermittently fail with "Faucet transaction failed."
 */
export async function buildUserFaucetTx(walletPubkeyB58, relayFeePayerB58, web3, rpcUrl = X1_MAINNET_RPC) {
    const { Connection, PublicKey, Transaction, TransactionInstruction, SystemProgram } = web3;
    const connection = new Connection(rpcUrl, 'confirmed');

    const walletPk   = new PublicKey(walletPubkeyB58);
    const feePayerPk = new PublicKey(relayFeePayerB58);
    const programPk  = new PublicKey(USER_FAUCET_PROGRAM_ID);
    const poolPk     = new PublicKey(USER_FAUCET_POOL_PUBKEY);

    const [userPda] = PublicKey.findProgramAddressSync(
        [strToBytes('user'), walletPk.toBytes()],
        programPk
    );

    // Instruction data: [8 disc][1 option_tag=0 (parent=None)]
    const data = new Uint8Array(9);
    data.set(IX_CLAIM_USER_AIRDROP, 0);
    data[8] = 0; // parent = None

    const ix = new TransactionInstruction({
        programId: programPk,
        keys: [
            { pubkey: walletPk,                isSigner: true,  isWritable: true  }, // user
            { pubkey: userPda,                 isSigner: false, isWritable: true  }, // user_pda
            { pubkey: poolPk,                  isSigner: false, isWritable: true  }, // pool
            { pubkey: programPk,               isSigner: false, isWritable: false }, // parent_user (None → program_id placeholder)
            { pubkey: SystemProgram.programId, isSigner: false, isWritable: false }, // system_program
        ],
        data,
    });

    const { blockhash, lastValidBlockHeight } = await connection.getLatestBlockhash('confirmed');
    const tx = new Transaction({ feePayer: feePayerPk, recentBlockhash: blockhash }).add(ix);
    return { tx, blockhash, lastValidBlockHeight };
}

/**
 * Fund a disposable fee-payer keypair (deriveArchiveFeePayerSeed /
 * deriveAgentAnchorFeePayerSeed in xchat-pq-crypto.js) via the SAME public user-faucet
 * program any brand-new soft wallet bootstraps from — never a direct transfer from the
 * real wallet, which would recreate exactly the link this mechanism exists to avoid (see
 * deriveArchiveFeePayerSeed's doc comment). One claim per address, enforced by the
 * on-chain program itself; safe to call every time before anchoring — "already claimed"
 * just means it's already funded from an earlier call and this is a no-op.
 *
 * @returns {{ funded: boolean, balance: number, publicKeyB58: string, error?: string }}
 */
export async function ensureFeePayerFunded(feePayerKeypair, { rpcUrl, apiBase, web3, minLamports = 5_000_000, allowFaucet = false } = {}) {
    // Sizing matters more than it looks. Creating a rent-exempt PDA costs ~1_461_600,
    // BUT the payer is itself a 0-data system account that must retain ~890_880 to stay
    // rent-exempt — so it needs ~2_352_480 minimum just for ONE PDA, plus fees. Earlier
    // defaults of 20_000 and then 2_000_000 both looked sufficient and were not: the
    // runtime reports the shortfall as "Transfer: insufficient lamports 0", which names
    // neither the account nor the real reason. 5_000_000 covers the identity PDA, the
    // PQ-key PDA, and archive anchors with headroom.
    const { Connection } = web3;
    const connection = new Connection(rpcUrl, 'confirmed');
    const publicKeyB58 = feePayerKeypair.publicKey.toBase58();

    // "COULD NOT READ THE BALANCE" IS NOT "THE BALANCE IS ZERO".
    // This used to swallow the error and leave balance at 0, so an unreachable RPC was
    // indistinguishable from an empty account: the caller reported "fee payer unfunded"
    // and showed the user an address to send funds to — for an account that was already
    // funded. Sending more money would not have helped, because nothing was wrong with
    // the funding. Report the failure as what it is so callers can say so.
    let balance = 0, readOk = false;
    try {
        balance = await connection.getBalance(feePayerKeypair.publicKey, 'confirmed');
        readOk = true;
    } catch (e) {
        return { funded: false, balance: null, publicKeyB58, balanceUnknown: true,
                 error: `could not reach the blockchain to check the balance (${e.message})` };
    }
    if (balance >= minLamports) return { funded: true, balance, publicKeyB58 };

    // The faucet is for BRINGING AN IDENTITY INTO EXISTENCE, nothing else. Archive and
    // agent-memory anchoring are recurring costs that would drain a shared, rate-limited
    // pool everyone's first login depends on — one busy account could lock new users out
    // of signing up at all. Those payers spend what they have and otherwise report a
    // shortfall honestly, so the user can top up the (disposable, unlinkable) address.
    if (!allowFaucet) {
        return { funded: false, balance, publicKeyB58, needsTopUp: true,
                 error: `needs ~${(minLamports / 1e9).toFixed(4)} XNT` };
    }

    try {
        const info = await fetch(`${apiBase}/api/relay/info`, { signal: AbortSignal.timeout(5000) }).then(r => r.json());
        const faucetPayer = info.faucetPayer;
        if (!faucetPayer) return { funded: false, balance, publicKeyB58, error: 'Faucet not configured on this relay' };

        const { tx } = await buildUserFaucetTx(publicKeyB58, faucetPayer, web3, rpcUrl);
        tx.partialSign(feePayerKeypair);
        const faucetTxB64 = b64encode(tx.serialize({ requireAllSignatures: false }));

        const resp = await fetch(`${apiBase}/api/faucet/claim`, {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ faucetTx: faucetTxB64 }),
            signal: AbortSignal.timeout(60_000),
        });
        if (!resp.ok) {
            const err = await resp.json().catch(() => ({}));
            return { funded: false, balance, publicKeyB58, error: err.error || `Faucet error ${resp.status}` };
        }
        // The faucet transfer may not be visible at 'confirmed' the instant the relay
        // responds, so poll briefly rather than reading once and giving a wrong answer.
        for (let i = 0; i < 8; i++) {
            try { balance = await connection.getBalance(feePayerKeypair.publicKey, 'confirmed'); } catch (_) {}
            if (balance >= minLamports) break;
            await new Promise(r => setTimeout(r, 750));
        }
        // Must be >= what the caller needs, NOT merely > 0 — reporting success on a dust
        // balance is what let an unfunded anchor proceed and fail on-chain.
        return { funded: balance >= minLamports, balance, publicKeyB58,
                 error: balance >= minLamports ? undefined
                      : `funded only ${balance} lamports, need ${minLamports}` };
    } catch (e) {
        return { funded: false, balance, publicKeyB58, error: e.message };
    }
}

// ── Agent Airdrop + Self-Declaration ─────────────────────────────────────────

export const AIRDROP_PROGRAM_ID = '9zkypzFPQ2s3D5UqbYuixt3iXo5ig3ZNWLK1TrbNf5eR';

/**
 * Request an XNT airdrop for a new agent identity from the xchat airdrop program.
 * The agent signs the transaction directly (no wallet adapter popup).
 *
 * Prerequisite: the agent keypair must have a tiny amount of XNT to pay the
 * transaction fee. If starting from zero, obtain a seed amount from the airdrop
 * program's sponsor or an external faucet first.
 *
 * @param {{ publicKey: Uint8Array, secretKey: Uint8Array }} agentKeypair  Solana Keypair
 * @param {string} [rpcUrl]  defaults to X1_MAINNET_RPC
 * @returns {Promise<string>} transaction signature
 */
export async function requestAgentAirdrop(agentKeypair, rpcUrl) {
    // Self-hosted in the browser (vendor/solana-web3.iife.min.js via a <script> tag — never
    // a third-party CDN at runtime); real npm package fallback for a Node caller.
    let web3;
    if (typeof window !== 'undefined' && window.solanaWeb3) {
        web3 = window.solanaWeb3;
    } else {
        web3 = await import('@solana/web3.js');
    }
    const { Connection, PublicKey, Transaction, TransactionInstruction } = web3;

    const connection  = new Connection(rpcUrl || X1_MAINNET_RPC, 'confirmed');
    const agentPubkey = new PublicKey(agentKeypair.publicKey);
    const programPk   = new PublicKey(AIRDROP_PROGRAM_ID);

    // Anchor discriminator: sha256("global:airdrop")[0:8]
    const discriminator = anchorDisc('airdrop');

    const ix = new TransactionInstruction({
        programId: programPk,
        keys: [{ pubkey: agentPubkey, isSigner: true, isWritable: true }],
        data: discriminator,
    });

    const { blockhash, lastValidBlockHeight } = await connection.getLatestBlockhash('confirmed');
    const tx = new Transaction({ recentBlockhash: blockhash, feePayer: agentPubkey }).add(ix);
    tx.sign(agentKeypair);
    const signature = await connection.sendRawTransaction(tx.serialize(), { preflightCommitment: 'confirmed' });
    await confirmByPolling(connection, signature, lastValidBlockHeight);
    return signature;
}

/**
 * Declare self as an xchat agent in the relay's agent registry.
 * Must already be registered via POST /api/identity.
 *
 * Signing message: "agent-declare:<contactIdB58>:<type>"
 *
 * @param {string}     apiBase       relay base URL, e.g. "https://relay.x1.xyz"
 * @param {string}     contactIdB58  your contactId
 * @param {Uint8Array} signPrivKey   your Ed25519 signing private key
 * @param {{ type: string, description?: string, capabilities?: string[] }} meta
 *   type: 'assistant' | 'translator' | 'notifier' | 'bridge' | 'oracle' | 'moderator' | 'custom'
 */
// sig2: ML-DSA-65 companion, signRequestPQ(mlDsaSecretKey, 'agent-declare', msg) — REQUIRED by the
// relay once this identity has an ML-DSA key on file.
export async function declareAgent(apiBase, contactIdB58, signPrivKey, { type, description = '', capabilities = [], sig2 = null }) {
    const { ed25519 } = await import('@noble/curves/ed25519');
    const msg = new TextEncoder().encode(`agent-declare:${contactIdB58}:${type}`);
    const sig = ed25519.sign(msg, signPrivKey);
    const res = await fetch(`${apiBase}/api/agents/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            contactId:    contactIdB58,
            type,
            description,
            capabilities,
            sig: btoa(String.fromCharCode(...sig)),
            sig2,
        }),
    });
    if (!res.ok) throw new Error(`Agent declaration failed: ${(await res.json().catch(() => ({}))).error}`);
    return res.json();
}

/**
 * Remove self from the agent registry.
 * Signing message: "agent-undeclare:<contactIdB58>"
 */
// sig2: signRequestPQ(mlDsaSecretKey, 'agent-undeclare', msg)
export async function undeclareAgent(apiBase, contactIdB58, signPrivKey, sig2 = null) {
    const { ed25519 } = await import('@noble/curves/ed25519');
    const msg = new TextEncoder().encode(`agent-undeclare:${contactIdB58}`);
    const sig = ed25519.sign(msg, signPrivKey);
    const res = await fetch(`${apiBase}/api/agents/register`, {
        method: 'DELETE',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            contactId: contactIdB58,
            sig: btoa(String.fromCharCode(...sig)),
            sig2,
        }),
    });
    if (!res.ok) throw new Error(`Agent undeclaration failed: ${(await res.json().catch(() => ({}))).error}`);
    return res.json();
}

/**
 * Fetch the relay's agent bootstrap manifest.
 * @param {string} relayUrl  e.g. "https://relay.x1.xyz"
 */
export async function fetchAgentManifest(relayUrl) {
    const res = await fetch(`${relayUrl}/.well-known/xchat-agent.json`);
    if (!res.ok) throw new Error('Failed to fetch agent manifest');
    return res.json();
}

// ── Helpers ───────────────────────────────────────────────────────────────────

async function rpcCall(url, method, params) {
    const res = await fetch(url, {
        method:  'POST',
        headers: { 'Content-Type': 'application/json' },
        body:    JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    });
    // A busy or failing RPC must not read as "no such account": callers would take a registered
    // contact for an unregistered one, or an existing backup for none.
    const out = await res.json().catch(() => null);
    if (!out || out.error || !('result' in out)) throw new Error(`RPC ${method}: ${out?.error?.message || `HTTP ${res.status}`}`);
    return out;
}

// Extract and decode the data field from a getAccountInfo RPC response.
// Returns Uint8Array or null if the account does not exist.
function parseAccountData(resp) {
    const data = resp?.result?.value?.data;
    if (!data) return null;
    return base64ToBytes(data[0]);
}

// Send a transaction and confirm it.
async function sendAndConfirm(connection, wallet, feePayer, instructions, web3) {
    const { Transaction } = web3;
    const tx = new Transaction();
    for (const ix of instructions) tx.add(ix);
    const { blockhash, lastValidBlockHeight } = await connection.getLatestBlockhash('confirmed');
    tx.recentBlockhash = blockhash;
    tx.feePayer        = feePayer;
    const { signature } = await wallet.signAndSendTransaction(tx);
    await confirmByPolling(connection, signature, lastValidBlockHeight);
    return signature;
}

function strToBytes(s) { return new TextEncoder().encode(s); }

// UTF-8 decode a Uint8Array slice.
function utf8(bytes) { return new TextDecoder().decode(bytes); }

// Read a u32 little-endian at offset.
function readU32LE(buf, offset) {
    return (buf[offset] | (buf[offset+1] << 8) | (buf[offset+2] << 16) | (buf[offset+3] << 24)) >>> 0;
}

// Encode a number as 4-byte little-endian Uint8Array.
function u32LE(n) {
    const b = new Uint8Array(4);
    b[0] = n & 0xff; b[1] = (n >> 8) & 0xff; b[2] = (n >> 16) & 0xff; b[3] = (n >> 24) & 0xff;
    return b;
}

// Concatenate multiple Uint8Array / Array-like values into a single Uint8Array.
function concatU8(...parts) {
    const total = parts.reduce((s, p) => s + p.length, 0);
    const out   = new Uint8Array(total);
    let off = 0;
    for (const p of parts) { out.set(p, off); off += p.length; }
    return out;
}

function base64ToBytes(b64) {
    return new Uint8Array(atob(b64).split('').map(c => c.charCodeAt(0)));
}

export function b64encode(bytes) {
    let s = '';
    for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s);
}
export function b64decode(s)     { return new Uint8Array(atob(s).split('').map(c => c.charCodeAt(0))); }

function readI64LE(buf, offset) {
    const lo = BigInt(buf[offset] | (buf[offset+1]<<8) | (buf[offset+2]<<16) | (buf[offset+3]<<24));
    const hi = BigInt(buf[offset+4] | (buf[offset+5]<<8) | (buf[offset+6]<<16) | (buf[offset+7]<<24));
    return (hi << 32n) | lo;
}

function readU64LE(buf, offset) {
    const lo = BigInt(buf[offset] | (buf[offset+1]<<8) | (buf[offset+2]<<16) | (buf[offset+3]<<24));
    const hi = BigInt(buf[offset+4] | (buf[offset+5]<<8) | (buf[offset+6]<<16) | (buf[offset+7]<<24)) & 0xFFFFFFFFn;
    return (hi << 32n) | lo;
}

// Minimal base58 encoder for raw CIDv0 bytes → "Qm..." string
const B58A = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function b58encodeSimple(bytes) {
    let zeros = 0;
    for (const b of bytes) { if (b === 0) zeros++; else break; }
    const digits = [];
    for (const byte of bytes) {
        let carry = byte;
        for (let i = 0; i < digits.length; i++) {
            carry += digits[i] << 8; digits[i] = carry % 58; carry = Math.floor(carry / 58);
        }
        while (carry > 0) { digits.push(carry % 58); carry = Math.floor(carry / 58); }
    }
    let out = '1'.repeat(zeros);
    for (let i = digits.length - 1; i >= 0; i--) out += B58A[digits[i]];
    return out;
}

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function b58decodeSimple(s) {
    let zeros = 0;
    for (const c of s) { if (c === '1') zeros++; else break; }
    const bytes = [];
    for (const c of s) {
        const v = B58.indexOf(c);
        if (v < 0) throw new Error(`bad base58: ${c}`);
        let carry = v;
        for (let i = 0; i < bytes.length; i++) {
            carry += bytes[i] * 58; bytes[i] = carry & 0xff; carry >>= 8;
        }
        while (carry > 0) { bytes.push(carry & 0xff); carry >>= 8; }
    }
    const out = new Uint8Array(zeros + bytes.length);
    for (let i = 0; i < bytes.length; i++) out[zeros + bytes.length - 1 - i] = bytes[i];
    return out;
}

// ── Agent marketplace listings (publish_listing) ──────────────────────────────
// Format and verification rules: xchat-market.js (shared with the relay and kchat).
const IX_PUBLISH_LISTING = sha256(TE.encode('global:publish_listing')).slice(0, 8);
export const CU_PUBLISH_LISTING = 60_000;
export const LISTING_PUBLISH_LAMPORTS = 1_962_720 + 890_880 + 800_000;

export function deriveListingPDA(contactId, web3) {
    return web3.PublicKey.findProgramAddressSync([TE.encode('xchat-listing-v1'), contactId], new web3.PublicKey(XCHAT_PQ_V2_PROGRAM_ID))[0];
}

/** Raw listing account bytes, or null. */
export async function readListingAccountBytes(contactId, { rpcUrl, web3 }) {
    const conn = new web3.Connection(rpcUrl, 'confirmed');
    const acc = await conn.getAccountInfo(deriveListingPDA(contactId, web3));
    return acc ? new Uint8Array(acc.data) : null;
}

/**
 * Publish (seq, sha256(doc), cid) for `contactId`, proven by `signPrivKey` — the key bound to
 * that contactId by anchorSignKey. `proofMessage` is listingProofMessage() from xchat-market.js.
 * Pass an empty cid and a zero hash to withdraw.
 */
export async function publishListingWithKeys({ rpcUrl, keypair, contactId, signPrivKey, seq, hash, cid, proofMessage, web3 }) {
    const { Connection, PublicKey, Transaction, TransactionInstruction, SystemProgram } = web3;
    const connection = new Connection(rpcUrl, 'confirmed');
    const cidBytes = TE.encode(cid || '');
    const data = new Uint8Array(8 + 32 + 8 + 32 + 4 + cidBytes.length);
    const dv = new DataView(data.buffer);
    data.set(IX_PUBLISH_LISTING, 0);
    data.set(contactId, 8);
    dv.setBigUint64(40, BigInt(seq), true);
    data.set(hash, 48);
    dv.setUint32(80, cidBytes.length, true);
    data.set(cidBytes, 84);
    const ix = new TransactionInstruction({
        programId: new PublicKey(XCHAT_PQ_V2_PROGRAM_ID),
        keys: [
            { pubkey: keypair.publicKey,                  isSigner: true,  isWritable: true  },
            { pubkey: deriveSignKeyPDA(contactId, web3),  isSigner: false, isWritable: false },
            { pubkey: deriveListingPDA(contactId, web3),  isSigner: false, isWritable: true  },
            { pubkey: new PublicKey(SYSVAR_INSTRUCTIONS), isSigner: false, isWritable: false },
            { pubkey: SystemProgram.programId,            isSigner: false, isWritable: false },
        ],
        data,
    });
    const { blockhash, lastValidBlockHeight } = await connection.getLatestBlockhash('confirmed');
    const tx = new Transaction({ feePayer: keypair.publicKey, recentBlockhash: blockhash })
        .add(web3.ComputeBudgetProgram.setComputeUnitLimit({ units: CU_PUBLISH_LISTING }))
        .add(buildEd25519ProofIx(signPrivKey, proofMessage, web3))
        .add(ix);
    tx.sign(keypair);
    const sig = await connection.sendRawTransaction(tx.serialize(), { preflightCommitment: 'confirmed' });
    await confirmByPolling(connection, sig, lastValidBlockHeight);
    return sig;
}
