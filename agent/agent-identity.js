/**
 * agent-identity.js — Self-custodial PQ identity for an xChat agent.
 *
 * An agent is a FIRST-CLASS xChat participant, not a relay plugin. It owns a
 * single 32-byte root seed from which every key is deterministically derived —
 * exactly the same HKDF derivation the browser client uses for a human identity
 * (see xchat-pq-crypto.js `deriveIdentity`). Whoever holds the seed *is* the
 * agent. Copy the seed + config to any host, point it at any relay, and the same
 * agent reappears — portable and not bound to one server.
 *
 * Why this matters for the project's constraints:
 *  - The relay only ever relays CIPHERTEXT. The agent decapsulates in-process
 *    with its own ML-KEM-768 secret key, which the relay never sees. A subpoena
 *    on the relay yields ciphertext only — the server can never read the agent's
 *    conversations.
 *  - Memory is encrypted under a seed-derived key (see agent-memory.js), so it is
 *    never stored anywhere (IPFS/on-chain/disk) in plaintext.
 *
 * Key sizes (ML-KEM-768): pub 1184 B, secret 2400 B, ciphertext 1088 B.
 */

import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { ed25519 }   from '@noble/curves/ed25519';
import { hkdf }      from '@noble/hashes/hkdf';
import { sha256 }    from '@noble/hashes/sha256';
import { randomBytes } from 'crypto';
import { deriveMlDsaKeypair, signRegistrationPQ, mlDsaKeyHash, signRequestPQ } from '../webapp/public/xchat-pq-crypto.js';
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'fs';
import { dirname }   from 'path';

import {
    deriveContactId, computeKeyHash, deriveAgentAnchorFeePayerSeed, deriveAgentIdentityFeePayerSeed,
    deriveAgentArchiveAuthSeed,
    b58encode, b64encode, b64decode,
} from '../webapp/public/xchat-pq-crypto.js';
import { httpRequest } from './agent-http.js';
import {
    anchorAgentIdentity, lookupIdentityAnchor,
    anchorAgentPqSigningKeyV2, lookupPqSigningAnchor,
} from './agent-anchor.js';

const TE = new TextEncoder();
const enc = (s) => TE.encode(s);

// Domain-separation strings — MUST match xchat-pq-crypto.js so an agent seed
// produces a wire-compatible identity indistinguishable from a human one.
const MLKEM_SEED_INFO = 'xchat-pq-v1-mlkem768';
const SIGN_SEED_INFO  = 'xchat-pq-v1-signing';
// Agent-only derivations (never collide with human-identity infos above):
const MEMORY_KEY_INFO = 'xchat-agent-memory-v1';
const ANCHOR_KEY_INFO = 'xchat-agent-anchor-v1';
const WALLET_SEED_INFO = 'xchat-agent-wallet-v1';

/**
 * Derive the full agent identity from a 32-byte root seed.
 * @param {Uint8Array} seed - 32-byte root secret (the ONE value that is the agent)
 * @returns {object} identity — keys + memory key + convenience encodings
 */
export function deriveAgentIdentity(seed) {
    // 32 bytes = native Node-agent seed. 64 bytes = a BROWSER agent's exported seed
    // (browser agents generate 64-byte seeds, the same shape as a wallet signature):
    // every HKDF below is length-agnostic and uses identical info strings to the
    // browser's deriveIdentity/deriveAgentWalletSeed, so importing an exported
    // browser-agent seed reproduces the same contactId, keys, and wallet here.
    if (!(seed instanceof Uint8Array) || (seed.length !== 32 && seed.length !== 64)) {
        throw new Error('agent seed must be exactly 32 bytes (or a 64-byte exported browser-agent seed)');
    }

    // ML-KEM-768 keypair (message key exchange — the PQ confidentiality layer)
    const mlKemSeed = hkdf(sha256, seed, new Uint8Array(0), enc(MLKEM_SEED_INFO), 64);
    const { publicKey: mlKemPubKey, secretKey: mlKemSecretKey } = ml_kem768.keygen(mlKemSeed);

    // Ed25519 signing keypair (identity signing + WS auth — documented classical gap)
    const signSeed    = hkdf(sha256, seed, new Uint8Array(0), enc(SIGN_SEED_INFO), 32);
    const signPrivKey = signSeed;
    const signPubKey  = ed25519.getPublicKey(signSeed);

    // Public routing identity + PDA seed — same derivation as human identities
    const { contactId, contactIdB58 } = deriveContactId(signSeed);

    // Symmetric key for encrypting the agent's memory at rest (IPFS/disk/on-chain).
    // Derived from the ROOT seed (not the signing seed) so memory decryption is
    // bound to full seed possession, never exposed by the signing subkey alone.
    const memoryKey = hkdf(sha256, seed, new Uint8Array(0), enc(MEMORY_KEY_INFO), 32);

    // Deterministic on-chain anchor seed (optional CID anchoring), never shared.
    const anchorSeed = hkdf(sha256, seed, new Uint8Array(0), enc(ANCHOR_KEY_INFO), 32);

    // The agent's OWN X1 wallet seed (32-byte Ed25519 seed for Keypair.fromSeed).
    // Separate from the chat signing key so the agent has a fundable on-chain address
    // the user tops up; used only if signing tools are explicitly enabled. Deterministic
    // from the seed → same wallet on any host. Never shared.
    const walletSeed = hkdf(sha256, seed, new Uint8Array(0), enc(WALLET_SEED_INFO), 32);

    // Disposable fee-payer for memory-anchor transactions ONLY — never the trading wallet
    // above. anchorSeed must appear as plain instruction data in every anchor transaction
    // (see deriveAgentAnchorFeePayerSeed's doc comment in xchat-pq-crypto.js), so signing
    // with the trading wallet — which is deliberately publicly disclosed for funding —
    // would let anyone who's seen that wallet correlate every conversation this agent has
    // ever anchored. This fee-payer is funded via the public user-faucet program instead,
    // never via a transfer from the trading wallet.
    const anchorFeePayerSeed = deriveAgentAnchorFeePayerSeed(seed);

    // Disposable fee-payer for the one-time on-chain IDENTITY anchor (distinct from
    // anchorFeePayerSeed above, which pays for recurring memory-CID anchors) — see
    // deriveAgentIdentityFeePayerSeed's doc comment in xchat-pq-crypto.js.
    const identityFeePayerSeed = deriveAgentIdentityFeePayerSeed(seed);
    // AUTHORISES memory-CID anchor writes. anchorSeed cannot: it is an opaque secret that
    // travels as plain instruction data, so it is public from the first anchor and any
    // reader of that transaction could overwrite the pointer. Verifying possession needs a
    // public key, so the archive gets its own keypair, published nowhere else.
    const archiveAuthSeed = deriveAgentArchiveAuthSeed(seed);

    const keyHash = computeKeyHash(mlKemPubKey, signPubKey);

    return {
        seed,
        mlKemPubKey, mlKemSecretKey,
        signPrivKey, signPubKey,
        contactId, contactIdB58,
        memoryKey, anchorSeed, walletSeed, anchorFeePayerSeed, identityFeePayerSeed, archiveAuthSeed,
        keyHash,
        mlKemPubKeyB64: b64encode(mlKemPubKey),
        signPubKeyB64:  b64encode(signPubKey),
        keyHashB58:     b58encode(keyHash),
    };
}

/**
 * Generate a brand-new random agent seed.
 * @returns {Uint8Array} 32 bytes of CSPRNG entropy
 */
export function generateSeed() {
    return new Uint8Array(randomBytes(32));
}

/**
 * Load an agent seed from a config/identity file, or create + persist a new one.
 * The seed file holds ONLY the base58 seed (+ relay hint) — the single secret
 * that must be protected. Everything else is re-derived on boot.
 *
 * @param {string} file - path to the seed file (JSON: { seed, relayUrl? })
 * @param {boolean} createIfMissing
 * @returns {{ seed: Uint8Array, relayUrl: string|null, file: string }}
 */
export function loadOrCreateSeed(file, createIfMissing = false) {
    if (existsSync(file)) {
        const raw = JSON.parse(readFileSync(file, 'utf8'));
        if (!raw.seed) throw new Error(`${file} has no "seed" field`);
        const seed = b64decode(raw.seed);
        if (seed.length !== 32 && seed.length !== 64) throw new Error(`seed in ${file} must decode to 32 bytes (or 64 for an exported browser-agent seed)`);
        return { seed, relayUrl: raw.relayUrl || null, file };
    }
    if (!createIfMissing) throw new Error(`seed file not found: ${file}`);
    const seed = generateSeed();
    const dir = dirname(file);
    if (dir && !existsSync(dir)) mkdirSync(dir, { recursive: true });
    writeFileSync(file, JSON.stringify({ seed: b64encode(seed) }, null, 2), { mode: 0o600 });
    return { seed, relayUrl: null, file };
}

/**
 * Register the agent's REAL keys on a relay so contacts can encrypt to it and
 * verify its signatures. Signed with Ed25519 over the canonical identity string
 * the relay verifies (`server.js` verifyEd25519).
 *
 * Unlike the old listener skeleton, this publishes the actual ML-KEM public key
 * (1184 B) — without it nobody could ever encapsulate a message to the agent.
 *
 * Before the POST: anchors the identity's key_hash on-chain if not already anchored
 * (best-effort, paid by a disposable faucet-funded fee-payer — never the agent's real
 * trading wallet). Required on any relay with REQUIRE_ONCHAIN_REGISTRATION=true (the
 * secure default) — without it, registration is silently rejected with no on-chain PDA
 * to verify against. Agents never had this step before; humans always did.
 *
 * @param {object} id  - identity from deriveAgentIdentity()
 * @param {string} apiBase - e.g. https://relay.example
 * @param {string} relayDomain - the agent's home relay domain (bare host:port)
 * @returns {Promise<boolean>} true on success
 */
/**
 * Signed "my home relay is X" (relay: verifyHomeClaim). Unsigned, any relay holding a copy of
 * the registration could replay it elsewhere with its own domain and receive the agent's mail.
 */
export function signHomeClaim(id, relayDomain, mlDsaSecretKey) {
    if (!relayDomain) return {};
    const homeTs = Math.floor(Date.now() / 1000);
    const msg = new TextEncoder().encode(`xchat-home-relay-v1:${id.contactIdB58}:${relayDomain}:${homeTs}`);
    return {
        relayDomain, homeTs,
        homeSig:  b64encode(ed25519.sign(msg, id.signPrivKey)),
        homeSig2: signRequestPQ(mlDsaSecretKey, 'home-relay', msg),
    };
}

export async function registerAgentIdentity(id, apiBase, relayDomain, { insecure = false } = {}) {
    const { mlDsaPubKey, mlDsaSecretKey } = deriveMlDsaKeypair(id.signPrivKey);
    try {
        const already = await lookupIdentityAnchor({ apiBase, insecure, contactId: id.contactId }).catch(() => null);
        // SECURITY (round-3 audit): "an anchor exists" is not the same as "the anchor
        // commits to OUR keys". This only tested existence, so an anchor whose key_hash
        // doesn't match this agent's actual keys was treated as done — and since relays
        // with REQUIRE_ONCHAIN_REGISTRATION=true verify the key_hash, registration would
        // then fail with no indication of why. Surface the mismatch explicitly rather
        // than silently proceeding into a confusing downstream rejection.
        if (already && b64encode(already.keyHash) !== b64encode(id.keyHash)) {
            console.warn('[Keygen] SECURITY: on-chain identity anchor for this contactId commits to DIFFERENT keys '
                + 'than this agent derived. Either the seed changed, or this contactId is anchored by someone else. '
                + 'Registration will be rejected by any relay enforcing on-chain verification.');
        }
        if (!already) {
            try {
                const sig = await anchorAgentIdentity({
                    apiBase, insecure,
                    identityFeePayerSeed: id.identityFeePayerSeed,
                    contactId: id.contactId, keyHash: id.keyHash,
                });
                console.log('[Keygen] identity anchored on-chain:', sig.slice(0, 12));
            } catch (e) {
                // anchor_identity is write-once on-chain — a concurrent first anchor (two
                // hosts booting the same seed at once) now hard-fails instead of harmlessly
                // re-writing identical data. Re-read before treating it as an error.
                const settled = await lookupIdentityAnchor({ apiBase, insecure, contactId: id.contactId }).catch(() => null);
                if (settled && b64encode(settled.keyHash) === b64encode(id.keyHash)) {
                    console.log('[Keygen] anchor race resolved — already anchored with our keys');
                } else throw e;
            }
        }
    } catch (e) {
        console.warn('[Keygen] identity anchor failed — registration may be rejected if this relay requires on-chain anchoring:', e.message);
    }

    // Post-quantum key continuity — the Node runtime had NO equivalent of this at all
    // until now, so peers verifying an agent's ML-DSA key against the chain found no
    // commitment and silently fell back to trust-on-first-use.
    //
    // Deliberately OUTSIDE the `if (!already)` identity-anchor branch above: an agent
    // registered before this existed (or first registered from the browser runtime,
    // which anchored its identity but nested its own PQ anchor inside the same
    // first-registration-only branch) already has an identity anchor and would
    // otherwise never get here. The PDA is write-once and checked before sending, so
    // running this on every registration is a cheap read once anchored.
    try {
        const pqExisting = await lookupPqSigningAnchor({ apiBase, insecure, contactId: id.contactId })
            .catch(() => null);
        const ourHash = mlDsaKeyHash(mlDsaPubKey);
        // Only a v2 commitment counts as done: a v1 record is unauthenticated, and readers
        // ignore it as soon as a binding exists — so a v1-only agent is UPGRADED here.
        if (pqExisting?.found && pqExisting.version === 2) {
            if (b64encode(pqExisting.keyHash) !== b64encode(ourHash)) {
                console.warn('[Keygen] SECURITY: on-chain ML-DSA commitment for this contactId does NOT match '
                    + 'the key this agent derived. Either the seed changed, or this contactId is anchored by '
                    + 'someone else. Peers that verify against the chain will REFUSE this agent\'s PQ key.');
            }
        } else {
            const pq = await anchorAgentPqSigningKeyV2({
                apiBase, insecure,
                identityFeePayerSeed: id.identityFeePayerSeed,
                contactId: id.contactId, signPrivKey: id.signPrivKey, mlDsaKeyHash: ourHash,
            });
            console.log(pq.alreadyAnchored
                ? `[Keygen] ML-DSA key already anchored on-chain (${pq.pda})`
                : `[Keygen] ML-DSA key anchored on-chain — PDA ${pq.pda} tx ${pq.sig.slice(0, 12)}`);
        }
    } catch (e) {
        // Never fatal: the identity itself is already usable, and a missing PQ commitment
        // degrades peers to TOFU rather than breaking anything.
        console.warn('[Keygen] on-chain ML-DSA anchor skipped:', e.message);
    }

    // `sig` keeps the ORIGINAL 3-field signing input so an agent still registers on an
    // un-upgraded relay. The ML-DSA key is bound by two extra fields old relays ignore:
    // mlDsaBindSig (Ed25519 over the extended message — stops a MITM swapping in their
    // own PQ key) and mlDsaSig (proof of possession of the ML-DSA secret key).
    const signMsg = enc(`${id.contactIdB58}:${id.mlKemPubKeyB64}:${id.signPubKeyB64}`);
    const sig = ed25519.sign(signMsg, id.signPrivKey);
    const mlDsaPubKeyB64 = b64encode(mlDsaPubKey);
    const extMsg = enc(`${id.contactIdB58}:${id.mlKemPubKeyB64}:${id.signPubKeyB64}:${mlDsaPubKeyB64}`);
    const body = JSON.stringify({
        contactId:    id.contactIdB58,
        mlKemPubKey:  id.mlKemPubKeyB64,
        signPubKey:   id.signPubKeyB64,
        sig:          b64encode(sig),
        mlDsaPubKey:  mlDsaPubKeyB64,
        mlDsaBindSig: b64encode(ed25519.sign(extMsg, id.signPrivKey)),
        mlDsaSig:     signRegistrationPQ(mlDsaSecretKey, extMsg),
        ...signHomeClaim(id, relayDomain, mlDsaSecretKey),
    });
    try {
        const res = await httpRequest(`${apiBase.replace(/\/$/, '')}/api/identity`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) },
            body,
            insecure,
        });
        return !!res && res.ok;
    } catch {
        return false;
    }
}
