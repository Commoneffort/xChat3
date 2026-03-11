/**
 * xchat-pq-chain.js — xChat PQ On-Chain Identity Anchor + Message Archive
 *
 * Program: BBNojDoeeeMxzsRXQWzKBu6wR47Gw6BzwXnURBNpGduw (X1 testnet, v2)
 * Instructions:
 *   anchor_identity   — PDA ["xchat-id-v2",  contact_id]
 *   store_message_cid — PDA ["xchat-msg",    pda_seed, contact_id]
 */

import { sha256 } from '@noble/hashes/sha256';

export const XCHAT_PQ_PROGRAM_ID    = 'EWNGaAyEVDWFGTa71qR54eJXRp6CoufuE4hfCkmKz2Jc'; // v1 legacy
export const XCHAT_PQ_V2_PROGRAM_ID = 'BBNojDoeeeMxzsRXQWzKBu6wR47Gw6BzwXnURBNpGduw'; // v2 active
export const X1_TESTNET_RPC      = 'https://rpc.testnet.x1.xyz';
export const X1_TESTNET_WSS      = 'wss://rpc.testnet.x1.xyz/';

// Anchor discriminators computed from SHA256("global:<instruction_name>")[0:8]
const TE = new TextEncoder();
function anchorDisc(name) { return sha256(TE.encode(`global:${name}`)).slice(0, 8); }

const IX_ANCHOR_IDENTITY   = anchorDisc('anchor_identity');
const IX_STORE_MESSAGE_CID = anchorDisc('store_message_cid');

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
    const memoText = 'xChat · Post-Quantum Identity · ML-KEM-768 on X1';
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
    await connection.confirmTransaction({ signature, blockhash, lastValidBlockHeight }, 'confirmed');
    return signature;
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

    // Layout: [8 disc][32 stealth_id][32 key_hash][8 anchored_at][1 bump]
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
    await connection.confirmTransaction({ signature, blockhash, lastValidBlockHeight }, 'confirmed');
    return signature;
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
export async function lookupMessageArchive(pdaSeedBytes, contactIdBytes, rpcUrl, web3) {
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

// ── Helpers ───────────────────────────────────────────────────────────────────

async function rpcCall(url, method, params) {
    const res = await fetch(url, {
        method:  'POST',
        headers: { 'Content-Type': 'application/json' },
        body:    JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    });
    return res.json();
}

function strToBytes(s) { return new TextEncoder().encode(s); }

function base64ToBytes(b64) {
    return new Uint8Array(atob(b64).split('').map(c => c.charCodeAt(0)));
}

export function b64encode(bytes) { return btoa(String.fromCharCode(...bytes)); }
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
