/**
 * xchat-pq-crypto.js — Post-Quantum Crypto Layer for xChat
 *
 * Provides stealth identity derivation, ML-KEM-768 key exchange,
 * per-message encryption and Ed25519 message authentication.
 *
 * All private keys are derived from a single wallet signature via HKDF-SHA256.
 * Nothing secret ever leaves the browser. No wallet interaction after initial sign.
 *
 * Key sizes (ML-KEM-768):
 *   Public key:    1184 bytes
 *   Secret key:    2400 bytes
 *   Ciphertext:    1088 bytes
 *   Shared secret:   32 bytes
 */

import { ml_kem768 }    from '@noble/post-quantum/ml-kem.js';
import { ml_dsa65 }     from '@noble/post-quantum/ml-dsa.js';
import { ed25519, x25519,
         edwardsToMontgomeryPriv,
         edwardsToMontgomeryPub }  from '@noble/curves/ed25519';
import { hkdf }         from '@noble/hashes/hkdf';
import { scrypt }       from '@noble/hashes/scrypt';
import { sha256 }       from '@noble/hashes/sha256';
import { hmac }         from '@noble/hashes/hmac';
import { gcm }          from '@noble/ciphers/aes';
import { randomBytes }  from '@noble/ciphers/webcrypto';

// ── Constants ─────────────────────────────────────────────────────────────────

export const XCHAT_PQ_VERSION   = 'xchat-pq-v1';
export const MLKEM_SEED_INFO    = 'xchat-pq-v1-mlkem768';
export const SIGN_SEED_INFO     = 'xchat-pq-v1-signing';
export const MSG_INFO           = 'xchat-pq-v1-msg';
export const TAG_INFO           = 'xchat-pq-v1-tag';
export const FILE_INFO          = 'xchat-pq-v1-file';
export const IDENTITY_MSG       = 'Kryptark Post-Quantum Identity';
export const KEM_VARIANT        = 1;   // ML-KEM-768
export const MATCH_TAG_LEN      = 8;   // bytes — 64-bit tag, 1-in-2^64 false positive rate
export const PASSKEY_DIRECT_SEED_INFO = 'xchat-passkey-direct-identity-v1';

// ── Stealth Identity Derivation ───────────────────────────────────────────────

/**
 * Derive the full PQ identity from a wallet signature.
 * Call once at login; cache results in sessionStorage via saveIdentityToSession().
 *
 * @param {Uint8Array} walletSig - 64-byte ed25519 signature from wallet.sign(IDENTITY_MSG)
 * @returns {{ mlKemPubKey, mlKemSecretKey, signPrivKey, signPubKey, stealthId, stealthIdB58 }}
 */
export function deriveIdentity(walletSig, passphrase = '') {
    if (walletSig.length !== 64) throw new Error('wallet signature must be exactly 64 bytes');

    // ── Optional passphrase — the "25th word" ─────────────────────────────────
    // THE remaining classical gap for extension-wallet accounts: walletSig is a
    // DETERMINISTIC Ed25519 signature over a fixed, public string, so an attacker who
    // recovers the wallet's private key from its on-chain public key (Shor) can
    // recompute it exactly and re-derive this entire identity — ML-KEM secret key,
    // ML-DSA key, everything. No amount of post-quantum machinery downstream helps
    // when the seed itself is recomputable.
    //
    // Mixing in a passphrase the attacker does NOT have closes it. scrypt (not a bare
    // HKDF) because a human-chosen passphrase is low entropy: an attacker holding
    // walletSig can grind candidates offline, so each guess must be made expensive.
    // N=2^15/r=8 is ~32 MB and ~100 ms per attempt — negligible once at login,
    // brutal at scale. walletSig is the salt: high-entropy and unique per wallet, so
    // precomputation across users is impossible.
    //
    // Empty passphrase reproduces the previous derivation BYTE FOR BYTE, so existing
    // identities are completely unaffected and this stays purely opt-in.
    if (passphrase) {
        walletSig = scrypt(enc(String(passphrase).normalize('NFKC')), walletSig,
                           { N: 2 ** 15, r: 8, p: 1, dkLen: 64 });
    }

    // ML-KEM-768 keygen requires 64 bytes of entropy
    const mlKemSeed = hkdf(sha256, walletSig, new Uint8Array(0), enc(MLKEM_SEED_INFO), 64);
    const { publicKey: mlKemPubKey, secretKey: mlKemSecretKey } = ml_kem768.keygen(mlKemSeed);

    // Ed25519 signing keypair from 32-byte seed
    const signSeed    = hkdf(sha256, walletSig, new Uint8Array(0), enc(SIGN_SEED_INFO), 32);
    const signPrivKey = signSeed;
    const signPubKey  = ed25519.getPublicKey(signSeed);

    // stealthId = SHA-256(ml_kem_pubkey) — kept for message signing recipient binding only
    // Never shared externally; not used for routing or identity display.
    const stealthId    = sha256(mlKemPubKey);
    const stealthIdB58 = b58encode(stealthId);

    // contactId = HKDF(signPrivKey, ∅, CONTACT_ID_INFO) — the public, shareable identity.
    // Wallet-unlinkable: requires wallet private key to derive. Safe to share publicly.
    const { contactId, contactIdB58 } = deriveContactId(signSeed);

    // pdaSeed = HKDF(signPrivKey, ∅, PDA_SEED_INFO) — private PDA seed for on-chain anchor.
    // Never shared. Breaks the contactId → PDA → fee-payer on-chain lookup attack.
    // External observers cannot compute pdaSeed from contactId — different HKDF derivation.
    const { pdaSeed, pdaSeedB58 } = derivePdaSeed(signSeed);

    return { mlKemPubKey, mlKemSecretKey, signPrivKey, signPubKey,
             stealthId, stealthIdB58,
             contactId, contactIdB58,
             pdaSeed, pdaSeedB58 };
}

/**
 * Derive the wallet-unlinkable contactId from the signing key seed.
 * contactId = HKDF-SHA256(ikm=signPrivKey, salt=∅, info='xchat-contact-id-v1', len=32)
 *
 * Properties:
 * - Deterministic: same wallet → same contactId, always recoverable
 * - Wallet-unlinkable: requires wallet private key — external observers cannot derive it
 * - Safe to share: no financial history is recoverable from contactId alone
 *
 * @param {Uint8Array} signPrivKey - 32-byte Ed25519 seed (from deriveIdentity)
 * @returns {{ contactId: Uint8Array(32), contactIdB58: string }}
 */
export function deriveContactId(signPrivKey) {
    const contactId    = hkdf(sha256, signPrivKey, new Uint8Array(0), enc(CONTACT_ID_INFO), 32);
    const contactIdB58 = b58encode(contactId);
    return { contactId, contactIdB58 };
}

/**
 * Derive the private PDA seed used as the on-chain identity anchor seed.
 * Never shared externally — breaks the contactId → PDA → fee-payer chain-analysis attack.
 * Unlike contactId (which is public), pdaSeed is only known to the key owner.
 *
 * pdaSeed = HKDF-SHA256(ikm=signPrivKey, salt=∅, info='xchat-pda-seed-v1', len=32)
 *
 * @param {Uint8Array} signPrivKey - 32-byte Ed25519 seed
 * @returns {{ pdaSeed: Uint8Array(32), pdaSeedB58: string }}
 */
export function derivePdaSeed(signPrivKey) {
    const pdaSeed    = hkdf(sha256, signPrivKey, new Uint8Array(0), enc(PDA_SEED_INFO), 32);
    const pdaSeedB58 = b58encode(pdaSeed);
    return { pdaSeed, pdaSeedB58 };
}

/**
 * Derive AES-256 key for encrypting localStorage data at rest.
 * Derived from signPrivKey so only the key owner can read their own stored data.
 * storageKey = HKDF-SHA256(ikm=signPrivKey, salt=∅, info='xchat-storage-v1', len=32)
 */
export function deriveStorageKey(signPrivKey) {
    return hkdf(sha256, signPrivKey, new Uint8Array(0), enc(STORAGE_INFO), 32);
}

/**
 * Derive a deterministic 32-byte identity seed directly from a WebAuthn PRF extension output —
 * the "sign up with Face ID / Fingerprint" path (no separately generated, separately stored
 * seed at all). Domain-separated from every other use of a passkey's PRF output via its own
 * info string, so if this credential is ever also used for a different purpose the two derived
 * secrets can't collide or be confused for one another.
 *
 * Same PRF salt + same credential always reproduces the same seed — that's what makes this
 * portable across devices for credentials that sync via iCloud Keychain / Google Password
 * Manager (same origin only — see the RP-ID caveat in the passkey security-model notes),
 * unlike the older passkeyProtectSeed() flow, which just encrypts an independently-generated
 * seed and stores the ciphertext in this one browser's localStorage.
 *
 * @param {Uint8Array} prfOutput - 32-byte PRF extension result from a WebAuthn assertion
 * @returns {Uint8Array(32)}
 */
export function derivePasskeySeed(prfOutput) {
    return hkdf(sha256, prfOutput, new Uint8Array(0), enc(PASSKEY_DIRECT_SEED_INFO), 32);
}

/**
 * Derive an agent's own X1 wallet seed from its identity seed — same info string as
 * the Node runtime (agent-identity.js), so the derivation is consistent everywhere.
 * The resulting keypair lives only in the agent process/tab; it is never shown to
 * the LLM and never leaves the machine.
 *
 * @param {Uint8Array} seed - agent identity seed (32 or 64 bytes)
 * @returns {Uint8Array(32)} ed25519 keypair seed for the agent's wallet
 */
export function deriveAgentWalletSeed(seed) {
    return hkdf(sha256, seed, new Uint8Array(0), enc('xchat-agent-wallet-v1'), 32);
}

/**
 * Derive an agent's on-chain memory-anchor PDA seed from its identity seed — same
 * info string as the Node runtime's `anchorSeed` (agent-identity.js), so browser and
 * Node agents holding the same seed anchor to the same PDA. Never shared; external
 * observers cannot link the anchor PDA to the agent's contactId without this value.
 *
 * @param {Uint8Array} seed - agent identity seed (32 or 64 bytes)
 * @returns {Uint8Array(32)}
 */
export function deriveAgentAnchorSeed(seed) {
    return hkdf(sha256, seed, new Uint8Array(0), enc('xchat-agent-anchor-v1'), 32);
}

/**
 * Derive a dedicated, disposable keypair used ONLY to sign/pay archive-anchor
 * transactions (store_message_cid) — never the user's real wallet.
 *
 * Why this exists: store_message_cid must pass pdaSeed as plain instruction data, so any
 * archive-anchor transaction makes pdaSeed a permanent public part of that transaction.
 * If the REAL wallet signed it, an observer learns {real wallet} <-> {pdaSeed}, and since
 * pdaSeed is one stable value per identity, that one observation lets them cluster every
 * other conversation that identity ever anchors. Signing instead with this derived,
 * disposable keypair — funded via the same public user-faucet program any brand-new
 * soft-wallet uses (never via a direct, traceable transfer from the real wallet) — means
 * the fee payer visible on every anchor transaction is indistinguishable from any other
 * faucet-bootstrapped address, breaking that link. pdaSeed itself is unchanged (still the
 * PDA-locating value, still needed to find the archive); only WHO PAYS for writing it
 * changes.
 *
 * feePayerSeed = HKDF-SHA256(ikm=signPrivKey, salt=∅, info='xchat-archive-feepayer-v1', len=32)
 *
 * @param {Uint8Array} signPrivKey - 32-byte Ed25519 seed
 * @returns {Uint8Array(32)}
 */
export function deriveArchiveFeePayerSeed(signPrivKey) {
    return hkdf(sha256, signPrivKey, new Uint8Array(0), enc('xchat-archive-feepayer-v1'), 32);
}

/**
 * Disposable, faucet-funded fee-payer for the CORE identity anchor (anchor_identity,
 * the mandatory-at-first-login transaction that stores contactId + key_hash on-chain) —
 * found missing in the round-3 audit and the single highest-impact privacy fix in this
 * codebase's history. anchor_identity's instruction data carries the plain contactId at
 * a fixed offset, and the PDA ["xchat-id-v2", contactId] is derivable by anyone from a
 * bare contactId (the relay itself does this, and so does everyone you've ever shared
 * your contactId with — which is everyone you talk to). Signing that transaction with
 * the REAL wallet — which is what every previous version of this code did, for both
 * wallet-extension and soft-wallet accounts — means a single getSignaturesForAddress
 * call on the PDA reveals the fee-payer, i.e. the real wallet, for ANY known contactId.
 * Since on-chain registration is mandatory (REQUIRE_ONCHAIN_REGISTRATION=true by
 * default), this affected every single account, always, with no opt-out — the exact
 * property ("wallet is fee payer but not in PDA data") CLAUDE.md already documented as
 * required was violated by the seed's own most-used code path. Same disposable-fee-payer
 * rationale and mechanism as every other one in this file, just applied to the anchor
 * that was somehow missed: fund via the public faucet, never a traceable transfer from
 * the real wallet.
 *
 * @param {Uint8Array} signPrivKey - 32-byte Ed25519 seed
 * @returns {Uint8Array(32)}
 */
export function deriveCoreIdentityFeePayerSeed(signPrivKey) {
    return hkdf(sha256, signPrivKey, new Uint8Array(0), enc('xchat-core-identity-feepayer-v1'), 32);
}

/**
 * Agent-runtime equivalent of deriveArchiveFeePayerSeed above, for the agent's own
 * memory-anchor transactions — same rationale (anchorSeed must appear in plain instruction
 * data, so don't sign with the agent's real, publicly-disclosed trading wallet). Derived
 * from the agent's root seed (like deriveAgentAnchorSeed/deriveAgentWalletSeed), not from
 * the trading wallet — identical in both the Node and browser runtimes.
 *
 * @param {Uint8Array} seed - agent identity seed (32 or 64 bytes)
 * @returns {Uint8Array(32)}
 */
/**
 * Ed25519 keypair seed that AUTHORISES writes to a human's archive-CID anchor.
 *
 * v1's `store_message_cid` located the archive by `pdaSeed`, an opaque secret passed as
 * plain instruction data — so from the first anchor onward it was public on chain, and
 * anyone who read that transaction could overwrite the archive pointer at a higher `seq`.
 * A seed cannot fix that: verifying possession needs a PUBLIC KEY.
 *
 * Proving with the identity signing key would have worked cryptographically and leaked
 * badly: an Ed25519 precompile publishes the signing key, and the program would also need
 * the owner's contactId to find their key binding — together publishing "identity A
 * archives a conversation with identity B", i.e. the social graph the pdaSeed design exists
 * to hide. So the archive gets its OWN keypair, derived here, published nowhere else. Its
 * public half takes over the PDA-locating role pdaSeed played: equally opaque to an
 * observer, and additionally verifiable.
 *
 * @param {Uint8Array} signPrivKey - 32-byte Ed25519 seed
 * @returns {Uint8Array(32)}
 */
export function deriveArchiveAuthSeed(signPrivKey) {
    return hkdf(sha256, signPrivKey, new Uint8Array(0), enc('xchat-archive-auth-v1'), 32);
}

/**
 * Agent-runtime counterpart of deriveArchiveAuthSeed — authorises writes to an agent's
 * MEMORY-CID anchor, which used the very same vulnerable v1 instruction. Derived from the
 * agent's root seed (like deriveAgentAnchorSeed) so browser and Node agents holding the
 * same seed authorise the same archive.
 *
 * @param {Uint8Array} seed - agent identity seed (32 or 64 bytes)
 * @returns {Uint8Array(32)}
 */
export function deriveAgentArchiveAuthSeed(seed) {
    return hkdf(sha256, seed, new Uint8Array(0), enc('xchat-agent-archive-auth-v1'), 32);
}

export function deriveAgentAnchorFeePayerSeed(seed) {
    return hkdf(sha256, seed, new Uint8Array(0), enc('xchat-agent-anchor-feepayer-v1'), 32);
}

/**
 * Disposable, faucet-funded fee-payer for an AGENT's own on-chain IDENTITY anchor —
 * distinct from deriveAgentAnchorFeePayerSeed above, which pays for MEMORY-CID anchor
 * transactions, not the one-time identity/key_hash anchor every agent needs before a
 * relay with REQUIRE_ONCHAIN_REGISTRATION=true will accept it (agents had no anchoring
 * step at all until this was added — a brand-new agent identity has no on-chain PDA,
 * so POST /api/identity was silently rejected on any relay enforcing that check; humans
 * always had this step via xchatAnchorIdentity/registerIdentityV3, agents never did).
 * Same rationale as every other disposable fee-payer here: never sign with the agent's
 * real, publicly-disclosed trading wallet for a transaction whose instruction data must
 * contain identity-linking material.
 *
 * @param {Uint8Array} seed - agent identity seed (32 or 64 bytes)
 * @returns {Uint8Array(32)}
 */
export function deriveAgentIdentityFeePayerSeed(seed) {
    return hkdf(sha256, seed, new Uint8Array(0), enc('xchat-agent-identity-feepayer-v1'), 32);
}

/**
 * Encrypt a string value for localStorage storage.
 * Returns base64(iv || ciphertext).
 */
export function encryptForStorage(storageKey, plaintext) {
    const iv  = randomBytes(12);
    const ct  = gcm(storageKey, iv).encrypt(enc(plaintext));
    const out = new Uint8Array(12 + ct.length);
    out.set(iv, 0);
    out.set(ct, 12);
    return b64encode(out);
}

/**
 * Decrypt a value previously encrypted by encryptForStorage.
 * Returns plaintext string or null on failure.
 */
export function decryptFromStorage(storageKey, ciphertext) {
    try {
        const raw = b64decode(ciphertext);
        if (raw.length < 28) return null;
        const plain = gcm(storageKey, raw.slice(0, 12)).decrypt(raw.slice(12));
        return dec(plain);
    } catch { return null; }
}

/**
 * Compute SHA-256(mlKemPubKey || signPubKey) — a tamper-evident commitment to both keys.
 * Included in the shared identity bundle so contacts can verify relay-served keys
 * and detect any relay MITM key substitution attack.
 */
export function computeKeyHash(mlKemPubKey, signPubKey) {
    const combined = new Uint8Array(mlKemPubKey.length + signPubKey.length);
    combined.set(mlKemPubKey, 0);
    combined.set(signPubKey, mlKemPubKey.length);
    return sha256(combined);
}

// ── ML-KEM Key Exchange ───────────────────────────────────────────────────────

/**
 * Sender: encapsulate to recipient's ML-KEM-768 public key.
 * Returns a fresh (per-message) shared secret + KEM ciphertext for the recipient.
 * NOTE: this is per-message key *freshness* (fresh KEM ciphertext + shared secret each
 * message → semantic security + ciphertext unlinkability), NOT forward secrecy. Decapsulation
 * only ever needs the recipient's long-term ML-KEM secret key (re-derived from their one seed),
 * so seed compromise retroactively decrypts every captured past message. Real forward secrecy
 * would require an ephemeral ratchet with per-message key deletion. See CLAUDE.md "Identity Key
 * Security Model".
 *
 * @param {Uint8Array} recipientMlKemPubKey - 1184 bytes
 * @returns {{ kemCt: Uint8Array(1088), sharedSecret: Uint8Array(32) }}
 */
export function xchatEncapsulate(recipientMlKemPubKey) {
    const { cipherText: kemCt, sharedSecret } = ml_kem768.encapsulate(recipientMlKemPubKey);
    return { kemCt, sharedSecret };
}

/**
 * Receiver: decapsulate to recover the shared secret.
 * Always returns 32 bytes. If kemCt was not intended for us the result is
 * pseudorandom — detected cheaply via match_tag check before fetching IPFS.
 *
 * @param {Uint8Array} kemCt          - 1088 bytes
 * @param {Uint8Array} mlKemSecretKey - 2400 bytes
 * @returns {Uint8Array} 32-byte shared secret
 */
export function xchatDecapsulate(kemCt, mlKemSecretKey) {
    return ml_kem768.decapsulate(kemCt, mlKemSecretKey);
}

// ── Call media key exchange (PQ frame encryption) ─────────────────────────────
//
// WebRTC protects media with DTLS-SRTP, whose key exchange is classical ECDHE — recorded
// call traffic is harvest-now-decrypt-later. Calls therefore ALSO encrypt every media frame
// (audio, video, screen share) under keys from this exchange:
//   offerer:  fresh ML-KEM-768 keypair per peer connection, public key in the signed offer
//   answerer: encapsulates to it, ciphertext in the signed answer
// Ephemeral on BOTH sides, unlike message encryption: the secret key is wiped when the
// exchange completes, so a later identity-seed compromise does not decrypt recorded calls.
// Authenticity comes from the hybrid Ed25519 + ML-DSA-65 signature on the signals carrying
// these values — a relay can neither substitute nor strip them.

export const CALL_KEX_PUB_LEN = 1184;
export const CALL_KEX_CT_LEN  = 1088;

/** @returns {{ publicKey: Uint8Array(1184), secretKey: Uint8Array(2400) }} — fresh randomness. */
export function callKemKeygen() {
    return ml_kem768.keygen();
}

/**
 * Two direction keys bound to the whole transcript (both KEM values, the call, and who is
 * offerer/answerer), so a key from one call or one pair can never be replayed into another.
 * @returns {{ offererToAnswerer: Uint8Array(32), answererToOfferer: Uint8Array(32) }}
 */
export function deriveCallMediaKeys(sharedSecret, ephPub, kemCt, callId, offererId, answererId) {
    if (ephPub.length !== CALL_KEX_PUB_LEN || kemCt.length !== CALL_KEX_CT_LEN) throw new Error('bad call KEM sizes');
    const t = new Uint8Array(ephPub.length + kemCt.length);
    t.set(ephPub, 0); t.set(kemCt, ephPub.length);
    const info = new TextEncoder().encode(`xchat-call-media-v1|${callId}|${offererId}|${answererId}`);
    const okm = hkdf(sha256, sharedSecret, sha256(t), info, 64);
    return { offererToAnswerer: okm.slice(0, 32), answererToOfferer: okm.slice(32, 64) };
}

// ── Match Tag ─────────────────────────────────────────────────────────────────

/**
 * Compute an 8-byte tag for fast announcement scanning without fetching IPFS.
 * 64-bit tag space gives a ~zero false positive rate at any realistic scale.
 *
 * @param {Uint8Array} sharedSecret - 32 bytes
 * @returns {Uint8Array} 8-byte tag
 */
export function computeMatchTag(sharedSecret) {
    return hmac(sha256, sharedSecret, enc(TAG_INFO)).slice(0, MATCH_TAG_LEN);
}

/** Constant-time equality for two Uint8Arrays */
export function tagsEqual(a, b) {
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
    return diff === 0;
}

// ── Message Encryption ────────────────────────────────────────────────────────

function deriveMsgKey(sharedSecret) {
    return hkdf(sha256, sharedSecret, new Uint8Array(0), enc(MSG_INFO), 32);
}

/**
 * Encrypt a message payload with AES-256-GCM.
 * The shared secret is domain-separated into a message key via HKDF.
 *
 * @param {Uint8Array} sharedSecret - 32 bytes from xchatEncapsulate()
 * @param {object}     payload      - { from, type, content, timestamp, replyTo?, sig? }
 * @returns {Uint8Array} iv(12) || ciphertext — ready to upload to IPFS
 */
export function encryptPayload(sharedSecret, payload) {
    const msgKey    = deriveMsgKey(sharedSecret);
    const iv        = randomBytes(12);
    const plaintext = enc(JSON.stringify(payload));
    const ct        = gcm(msgKey, iv).encrypt(plaintext);
    const blob      = new Uint8Array(12 + ct.length);
    blob.set(iv, 0);
    blob.set(ct, 12);
    return blob;
}

/**
 * Decrypt a message blob fetched from IPFS.
 *
 * @param {Uint8Array} sharedSecret - 32 bytes from xchatDecapsulate()
 * @param {Uint8Array} blob         - iv(12) || ciphertext from encryptPayload()
 * @returns {object} parsed payload
 * @throws on AES-GCM auth tag mismatch (wrong key)
 */
export function decryptPayload(sharedSecret, blob) {
    if (blob.length < 28) throw new Error('xchat blob too short');
    const msgKey = deriveMsgKey(sharedSecret);
    const iv     = blob.slice(0, 12);
    const ct     = blob.slice(12);
    const plain  = gcm(msgKey, iv).decrypt(ct);
    return JSON.parse(dec(plain));
}

// ── File Encryption ───────────────────────────────────────────────────────────

/**
 * Derive AES-256 file key from ML-KEM shared secret.
 * Domain-separated from message key via HKDF so the same shared secret
 * can safely produce distinct keys for messages and file attachments.
 *
 * @param {Uint8Array} sharedSecret - 32 bytes
 * @returns {Uint8Array} 32-byte AES key
 */
export function deriveFileKey(sharedSecret) {
    return hkdf(sha256, sharedSecret, new Uint8Array(0), enc(FILE_INFO), 32);
}

// ── Message Authentication ────────────────────────────────────────────────────

/**
 * Sign message content so the recipient can verify sender identity.
 * The signature is embedded inside the encrypted payload, invisible to the server.
 *
 * Signed data: SHA-256(content_bytes || timestamp_u64_be || recipient_stealth_id)
 *
 * @param {Uint8Array} signPrivKey        - Ed25519 private key (32 bytes)
 * @param {string}     content
 * @param {number}     timestamp          - unix ms
 * @param {Uint8Array} recipientStealthId - 32 bytes
 * @returns {string} base64-encoded 64-byte signature
 */
export function signContent(signPrivKey, content, timestamp, recipientStealthId) {
    const digest = buildSignDigest(content, timestamp, recipientStealthId);
    return b64encode(ed25519.sign(digest, signPrivKey));
}

/**
 * Verify an Ed25519 signature from a decrypted payload.
 *
 * @param {Uint8Array} signPubKey
 * @param {string}     sigB64
 * @param {string}     content
 * @param {number}     timestamp
 * @param {Uint8Array} recipientStealthId
 * @returns {boolean}
 */
export function verifyContent(signPubKey, sigB64, content, timestamp, recipientStealthId) {
    try {
        const sig    = b64decode(sigB64);
        const digest = buildSignDigest(content, timestamp, recipientStealthId);
        return ed25519.verify(sig, digest, signPubKey);
    } catch {
        return false;
    }
}

function buildSignDigest(content, timestamp, recipientStealthId) {
    // HARD TYPE CHECK — this is the recipient/group binding, and losing it silently is
    // the worst failure this file could have.
    //
    // `buf.set(x, off)` accepts any array-like. A base58 STRING is array-like, so passing
    // one does not throw: each character coerces to NaN -> 0, the 32-byte binding slot
    // stays zeroed, and every signature becomes bound to nobody. Two messages to different
    // recipients would then produce identical digests, making a signature captured for one
    // recipient replayable at another — with sign and verify agreeing perfectly, so no
    // test that only checks "correct input verifies" would ever notice.
    //
    // All six current call sites correctly pass Uint8Array(32) (b58decode(...) or
    // identity.contactId, which deriveIdentity returns as bytes and session-restore
    // b64decodes back to bytes). This guard exists so a future refactor that passes
    // `contactIdB58` instead fails loudly and immediately rather than quietly disabling
    // the binding for everyone.
    if (!(recipientStealthId instanceof Uint8Array) || recipientStealthId.length !== 32) {
        throw new TypeError(
            'buildSignDigest: bindId must be a 32-byte Uint8Array (recipient contactId or ' +
            `groupId), got ${recipientStealthId instanceof Uint8Array
                ? `Uint8Array(${recipientStealthId.length})` : typeof recipientStealthId}`);
    }
    const cb  = enc(content);
    const ts  = new Uint8Array(8);
    new DataView(ts.buffer).setBigUint64(0, BigInt(timestamp), false);
    const buf = new Uint8Array(cb.length + 8 + 32);
    buf.set(cb, 0);
    buf.set(ts, cb.length);
    buf.set(recipientStealthId, cb.length + 8);
    return sha256(buf);
}

// ── ML-DSA-65 Message Authentication (post-quantum) ───────────────────────────
//
// Ed25519 (above) is quantum-vulnerable at the application layer. ML-DSA-65
// (FIPS 204, NIST category 3 — matched to ML-KEM-768's level) runs ALONGSIDE it,
// never instead of it: a message carries both `sig` (Ed25519) and `sig2` (ML-DSA).
//
// Why hybrid rather than replacement:
//   - The on-chain key_hash = SHA-256(ml_kem_pub || sign_pub) is WRITE-ONCE
//     (xchat_pq_v2 AlreadyAnchored, deployed 2026-07-27). Every already-anchored
//     identity's commitment covers the Ed25519 key only and can never be rewritten,
//     so Ed25519 cannot simply be swapped out under existing identities.
//   - A partially-upgraded network never splits: old clients ignore the extra
//     field, new clients still accept messages that lack it.
//
// The ML-DSA keypair derives from the SAME root seed via a distinct HKDF info, so
// contactId / pdaSeed / storageKey / payment keys are all untouched and every
// existing identity, recovery key and passkey keeps working unchanged.

export const MLDSA_SEED_INFO  = 'xchat-pq-v2-mldsa65';
export const MLDSA_MSG_DOMAIN = 'xchat-mldsa-msg-v1';
// Distinct domain tags per PURPOSE. Every place the ML-DSA key signs something gets
// its own tag, so a signature produced for one purpose can never be replayed as a
// signature for another — the generalised fix for the blind-signing-oracle class of
// bug the round-3 audit found between WS auth and message content on the Ed25519 key.
export const MLDSA_AUTH_DOMAIN = 'xchat-mldsa-wsauth-v1';
export const MLDSA_REG_DOMAIN  = 'xchat-mldsa-register-v1';

export const MLDSA_PUBKEY_LEN = 1952;
export const MLDSA_SIG_LEN    = 3309;

// Single-entry cache: ML-DSA keygen is ~2ms, but message signing calls this on
// every send. Keyed by the seed so a re-login with a different identity cannot
// return the previous identity's key. Holds one entry — the active identity.
let _mlDsaCache = null;

/**
 * Derive the ML-DSA-65 keypair from the Ed25519 signing seed.
 *
 * mlDsaSeed = HKDF-SHA256(ikm=signPrivKey, salt=∅, info='xchat-pq-v2-mldsa65', len=32)
 *
 * Deterministic: the same seed reproduces the same keypair on any device, forever
 * — same recovery property the rest of the identity already has. Deliberately NOT
 * folded into deriveIdentity()'s return value or the sessionStorage blob, so that
 * neither shape changes and every existing call site is unaffected.
 *
 * @param {Uint8Array} signPrivKey - 32-byte Ed25519 seed (from deriveIdentity)
 * @returns {{ mlDsaPubKey: Uint8Array(1952), mlDsaSecretKey: Uint8Array(4032) }}
 */
export function deriveMlDsaKeypair(signPrivKey) {
    if (!(signPrivKey instanceof Uint8Array) || signPrivKey.length !== 32) {
        throw new Error('deriveMlDsaKeypair: signPrivKey must be 32 bytes');
    }
    const tag = b64encode(sha256(signPrivKey));
    if (_mlDsaCache && _mlDsaCache.tag === tag) return _mlDsaCache.keys;

    const seed = hkdf(sha256, signPrivKey, new Uint8Array(0), enc(MLDSA_SEED_INFO), 32);
    const { publicKey, secretKey } = ml_dsa65.keygen(seed);
    const keys = { mlDsaPubKey: publicKey, mlDsaSecretKey: secretKey };
    _mlDsaCache = { tag, keys };
    return keys;
}

/** Drop the cached ML-DSA keypair — call on logout alongside clearXChatPQSession(). */
export function clearMlDsaCache() { _mlDsaCache = null; }

/**
 * SHA-256 commitment to an ML-DSA public key — the value a future on-chain
 * write-once anchor stores, mirroring how key_hash commits to the Ed25519 key.
 */
export function mlDsaKeyHash(mlDsaPubKey) { return sha256(mlDsaPubKey); }

/**
 * Domain-separated digest for ML-DSA message signatures.
 *
 * SECURITY: this is deliberately NOT the raw buildSignDigest() output. The
 * round-3 audit found a Critical blind-signing oracle where the relay could feed
 * a chosen buildSignDigest() value in as a WS auth "nonce" and have the client
 * sign it with the message-signing key. Prefixing a purpose tag here means an
 * ML-DSA signature produced for message content can never be replayed as an
 * ML-DSA signature for any other purpose added later (WS auth, receipts,
 * manifests) — each gets its own domain tag.
 */
function buildPqSignDigest(content, timestamp, bindId) {
    const dom  = enc(MLDSA_MSG_DOMAIN);
    const base = buildSignDigest(content, timestamp, bindId);
    const buf  = new Uint8Array(dom.length + base.length);
    buf.set(dom, 0);
    buf.set(base, dom.length);
    return sha256(buf);
}

/**
 * Sign message content with ML-DSA-65. Companion to signContent().
 *
 * @param {Uint8Array} mlDsaSecretKey - 4032 bytes (from deriveMlDsaKeypair)
 * @param {string}     content
 * @param {number}     timestamp      - unix ms
 * @param {Uint8Array} bindId         - recipient contactId (1:1) or groupId (group)
 * @returns {string} base64-encoded 3309-byte signature
 */
export function signContentPQ(mlDsaSecretKey, content, timestamp, bindId) {
    return b64encode(ml_dsa65.sign(buildPqSignDigest(content, timestamp, bindId), mlDsaSecretKey));
}

/**
 * Verify an ML-DSA-65 content signature.
 * @returns {boolean}
 */
export function verifyContentPQ(mlDsaPubKey, sigB64, content, timestamp, bindId) {
    try {
        if (!mlDsaPubKey || mlDsaPubKey.length !== MLDSA_PUBKEY_LEN) return false;
        const sig = b64decode(sigB64);
        if (sig.length !== MLDSA_SIG_LEN) return false;
        return ml_dsa65.verify(sig, buildPqSignDigest(content, timestamp, bindId), mlDsaPubKey);
    } catch {
        return false;
    }
}

/** Domain-separated ML-DSA digest for an arbitrary purpose tag over raw bytes. */
export function buildPqPurposeDigest(domain, bytes) {
    const d   = enc(domain);
    const buf = new Uint8Array(d.length + bytes.length);
    buf.set(d, 0);
    buf.set(bytes, d.length);
    return sha256(buf);
}

/** ML-DSA-65 companion signature for the WS auth challenge. Pairs with signRaw(). */
export function signAuthChallengePQ(mlDsaSecretKey, nonce) {
    return b64encode(ml_dsa65.sign(buildPqPurposeDigest(MLDSA_AUTH_DOMAIN, nonce), mlDsaSecretKey));
}

/** ML-DSA-65 companion signature for relay identity registration. */
export function signRegistrationPQ(mlDsaSecretKey, regMsgBytes) {
    return b64encode(ml_dsa65.sign(buildPqPurposeDigest(MLDSA_REG_DOMAIN, regMsgBytes), mlDsaSecretKey));
}

// ── Call-signal attestation ───────────────────────────────────────────────────
//
// Call setup was the last authentication path still on Ed25519 alone, and it is not a
// low-stakes one: WebRTC media is DTLS-SRTP encrypted, but the DTLS FINGERPRINT travels
// inside the SDP. Anyone who can forge a signal substitutes their own fingerprint and
// becomes a man-in-the-middle on the call's audio and video. Its own domain tag, so a call
// signature can never be replayed as a message, receipt, WS auth or registration signature.
/**
 * ML-DSA-65 companion for identity-authenticated relay requests (archive hints, name
 * claims, relayDomain updates, agent registry/billing/web-fetch, published-site manifests).
 * The relay REQUIRES it once the identity has an ML-DSA key on file (requirePqSig in
 * server.js). `purpose` is part of the domain tag, followed by a NUL, so a signature made
 * for one request type can never be replayed as another — and the prefix is distinct from
 * every other ML-DSA domain in this module.
 */
export const MLDSA_REQ_DOMAIN_PREFIX = 'xchat-mldsa-req-v1:';
export function signRequestPQ(mlDsaSecretKey, purpose, bytes) {
    return b64encode(ml_dsa65.sign(buildPqPurposeDigest(`${MLDSA_REQ_DOMAIN_PREFIX}${purpose}\0`, bytes), mlDsaSecretKey));
}
export function verifyRequestPQ(mlDsaPubKey, purpose, bytes, sigB64) {
    try {
        if (!mlDsaPubKey || mlDsaPubKey.length !== MLDSA_PUBKEY_LEN || !sigB64) return false;
        const sig = b64decode(sigB64);
        if (sig.length !== MLDSA_SIG_LEN) return false;
        return ml_dsa65.verify(sig, buildPqPurposeDigest(`${MLDSA_REQ_DOMAIN_PREFIX}${purpose}\0`, bytes), mlDsaPubKey);
    } catch { return false; }
}

/**
 * Sign a published-site manifest with BOTH keys, in place. Order is load-bearing:
 *   1. ml_dsa_sig = ML-DSA over the manifest minus `sig` and `ml_dsa_sig`
 *   2. sig        = Ed25519 over the manifest minus `sig` — which INCLUDES ml_dsa_sig
 * Step 2 keeps every pre-existing verifier (browser extension, bootstrap resolver, older
 * relays) working unchanged: they canonicalise "everything except sig" and still get a
 * valid Ed25519 signature. Relays that know the owner's ML-DSA key additionally require (1).
 * Must match manifestPqCanonical() in server.js.
 */
export function manifestCanonical(manifest, { omitPq = false } = {}) {
    const { sig: _a, ...rest0 } = manifest;
    const rest = { ...rest0 };
    if (omitPq) delete rest.ml_dsa_sig;
    return enc(JSON.stringify(Object.fromEntries(Object.keys(rest).sort().map(k => [k, rest[k]]))));
}
export function signManifestHybrid(manifest, signPrivKey) {
    const { mlDsaSecretKey } = deriveMlDsaKeypair(signPrivKey);
    delete manifest.sig; delete manifest.ml_dsa_sig;
    manifest.ml_dsa_sig = signRequestPQ(mlDsaSecretKey, 'site-manifest', manifestCanonical(manifest, { omitPq: true }));
    manifest.sig = b64encode(ed25519.sign(manifestCanonical(manifest), signPrivKey));
    return manifest;
}

export const MLDSA_SIGNAL_DOMAIN = 'xchat-mldsa-signal-v1';

/** ML-DSA-65 signature over raw call-signal bytes. Companion to signRaw(). */
export function signRawPQ(mlDsaSecretKey, bytes) {
    return b64encode(ml_dsa65.sign(buildPqPurposeDigest(MLDSA_SIGNAL_DOMAIN, bytes), mlDsaSecretKey));
}

/** Verify an ML-DSA-65 call-signal signature. False on any malformed input, never throws. */
export function verifyRawPQ(mlDsaPubKey, bytes, sigB64) {
    try {
        if (!mlDsaPubKey || mlDsaPubKey.length !== MLDSA_PUBKEY_LEN || !sigB64) return false;
        const sig = b64decode(sigB64);
        if (sig.length !== MLDSA_SIG_LEN) return false;
        return ml_dsa65.verify(sig, buildPqPurposeDigest(MLDSA_SIGNAL_DOMAIN, bytes), mlDsaPubKey);
    } catch { return false; }
}

// ── Payment-receipt attestation ───────────────────────────────────────────────
//
// A downloadable receipt is the artifact in this whole protocol with the LONGEST useful
// life: its entire point is that someone can verify it later — potentially years later, in
// a dispute, to a third party who was never in the conversation. That makes an
// Ed25519-only attestation the weakest link in the document, not the strongest: an
// adversary who records a receipt today and breaks Ed25519 later can forge a different one
// bearing the same identity, and nothing in the file would contradict it.
//
// So receipts are signed hybrid, exactly like messages and WS auth: `sig` (Ed25519) plus
// `sigPq` (ML-DSA-65). Both must verify. Its own domain tag keeps a receipt signature from
// ever being replayable as a message, a WS auth response, or a registration.
export const MLDSA_RECEIPT_DOMAIN = 'xchat-mldsa-receipt-v1';

/** ML-DSA-65 companion to signReceipt(). Signs the same SHA-256(JSON) digest, domain-tagged. */
export function signReceiptPQ(mlDsaSecretKey, receiptObj) {
    const digest = sha256(enc(JSON.stringify(receiptObj)));
    return b64encode(ml_dsa65.sign(buildPqPurposeDigest(MLDSA_RECEIPT_DOMAIN, digest), mlDsaSecretKey));
}

/** Verify a receipt's ML-DSA-65 attestation. Field order must match signing exactly. */
export function verifyReceiptPQ(mlDsaPubKey, sigB64, receiptObj) {
    try {
        if (!mlDsaPubKey || mlDsaPubKey.length !== MLDSA_PUBKEY_LEN) return false;
        const sig = b64decode(sigB64);
        if (sig.length !== MLDSA_SIG_LEN) return false;
        const digest = sha256(enc(JSON.stringify(receiptObj)));
        return ml_dsa65.verify(sig, buildPqPurposeDigest(MLDSA_RECEIPT_DOMAIN, digest), mlDsaPubKey);
    } catch { return false; }
}

/**
 * Hybrid verification — the single decision point for whether a message is authentic.
 *
 * Rules, in order:
 *   1. Ed25519 must ALWAYS verify. Failure is fatal, exactly as before.
 *   2. If the sender's ML-DSA public key is known, `sig2` is REQUIRED and must
 *      verify. This is the anti-downgrade rule: without it, an attacker who broke
 *      Ed25519 could simply strip sig2 and be indistinguishable from a legacy
 *      client. Knowing the key means the sender has proven they can produce sig2.
 *   3. If the sender's ML-DSA key is NOT known, Ed25519 alone is accepted — this
 *      is what keeps a partially-upgraded network working.
 *
 * @param {object} keys    - { signPubKey, mlDsaPubKey? }
 * @param {object} payload - decrypted payload; reads .sig and .sig2
 * @returns {{ ok: boolean, pq: boolean, reason: string }}
 */
export function verifyContentHybrid(keys, payload, content, timestamp, bindId) {
    if (!payload || !payload.sig) return { ok: false, pq: false, reason: 'missing-sig' };

    if (!verifyContent(keys.signPubKey, payload.sig, content, timestamp, bindId)) {
        return { ok: false, pq: false, reason: 'ed25519-failed' };
    }

    const known = keys.mlDsaPubKey && keys.mlDsaPubKey.length === MLDSA_PUBKEY_LEN;
    // No exceptions for "old clients": every client has signed with ML-DSA since 2026-08. Callers
    // must obtain the key first (relay answer, vetted against the chain); without one, refuse.
    if (!known) return { ok: false, pq: false, reason: 'no-pq-key' };

    if (!payload.sig2) return { ok: false, pq: false, reason: 'pq-sig-stripped' };
    if (!verifyContentPQ(keys.mlDsaPubKey, payload.sig2, content, timestamp, bindId)) {
        return { ok: false, pq: false, reason: 'mldsa-failed' };
    }
    return { ok: true, pq: true, reason: 'hybrid-ok' };
}

// ── Payment Receipt Encryption ────────────────────────────────────────────────

export const RECEIPT_INFO    = 'xchat-payment-receipt-v1';
export const CONTACT_ID_INFO = 'xchat-contact-id-v1';
export const PDA_SEED_INFO   = 'xchat-pda-seed-v1';
export const STORAGE_INFO    = 'xchat-storage-v1';
export const CONV_KEY_INFO   = 'xchat-conv-v1';

/**
 * Derive a deterministic per-payment AES-256 key.
 * HKDF-SHA256(ikm=signPrivKey, salt=utf8(txSig), info=RECEIPT_INFO)
 * Unique per (identity × transaction). Re-derivable any time the wallet is connected.
 *
 * @param {Uint8Array} signPrivKey - 32-byte Ed25519 seed
 * @param {string}     txSig      - Solana transaction signature string
 * @returns {Uint8Array} 32-byte AES-256 key
 */
export function derivePaymentKey(signPrivKey, txSig) {
    return hkdf(sha256, signPrivKey, enc(txSig), enc(RECEIPT_INFO), 32);
}

/**
 * Encrypt a payment receipt object with AES-256-GCM.
 * Field order in receiptObj must be deterministic (caller controls this).
 *
 * @param {Uint8Array} paymentKey - 32 bytes from derivePaymentKey()
 * @param {object}     receiptObj - plain JS object
 * @returns {{ iv: Uint8Array(12), ct: Uint8Array }}
 */
export function encryptReceipt(paymentKey, receiptObj) {
    const iv = randomBytes(12);
    const pt = enc(JSON.stringify(receiptObj));
    const ct = gcm(paymentKey, iv).encrypt(pt);
    return { iv, ct };
}

/**
 * Decrypt a payment receipt blob.
 *
 * @param {Uint8Array} paymentKey
 * @param {Uint8Array} iv  - 12 bytes
 * @param {Uint8Array} ct  - ciphertext
 * @returns {object}
 */
export function decryptReceipt(paymentKey, iv, ct) {
    const pt = gcm(paymentKey, iv).decrypt(ct);
    return JSON.parse(dec(pt));
}

/**
 * Sign a receipt object with Ed25519.
 * Signed data: SHA-256(utf8(JSON.stringify(receiptObj)))
 * Field order must match exactly between sign and verify.
 *
 * @param {Uint8Array} signPrivKey - 32-byte Ed25519 seed
 * @param {object}     receiptObj
 * @returns {Uint8Array} 64-byte signature
 */
export function signReceipt(signPrivKey, receiptObj) {
    const digest = sha256(enc(JSON.stringify(receiptObj)));
    return ed25519.sign(digest, signPrivKey);
}

/**
 * Sign raw bytes directly with Ed25519 — used for WS challenge-response.
 * @param {Uint8Array} bytes
 * @param {Uint8Array} signPrivKey
 * @returns {Uint8Array} 64-byte signature
 */
export function signRaw(signPrivKey, bytes) {
    return ed25519.sign(bytes, signPrivKey);
}

/**
 * Counterpart to signRaw — verify raw signed bytes against a peer's Ed25519 public key.
 * Used by the recipient-side call-signal check (see window.xchat.verifyPeerSignal): the
 * relay verifying a signal proves nothing against a malicious relay, so the recipient
 * must verify it themselves against locally pinned, on-chain-checked keys.
 * @returns {boolean} false on any malformed input rather than throwing.
 */
export function verifyRaw(signPubKey, bytes, sig) {
    try {
        if (!signPubKey || signPubKey.length !== 32 || !sig || sig.length !== 64) return false;
        return ed25519.verify(sig, bytes, signPubKey);
    } catch { return false; }
}

/**
 * Domain-separated digest for WS challenge-response auth (auth_challenge/auth_response).
 *
 * SECURITY (round-3 audit, Critical): the server-supplied nonce must NEVER be signed
 * raw. signContent()'s buildSignDigest() also produces a bare 32-byte SHA-256 digest
 * signed via the same Ed25519 key — since the relay itself generates the "random"
 * nonce, a malicious relay can substitute SHA256(content||timestamp||recipientStealthId)
 * for content of its own choosing and get the victim's client to unknowingly sign a
 * forged message during ordinary login (a signing-oracle attack). Prefixing with a
 * purpose-unique domain string before hashing makes the signed digest space disjoint
 * from every other signing purpose in the app, for any nonce a relay could send.
 * Must byte-for-byte match buildAuthChallengeDigest() in server.js.
 * @param {Uint8Array} nonce - the raw nonce bytes from the auth_challenge message
 * @returns {Uint8Array(32)}
 */
export function buildAuthChallengeDigest(nonce) {
    const prefix = enc('xchat-ws-auth-v1');
    const buf = new Uint8Array(prefix.length + nonce.length);
    buf.set(prefix, 0);
    buf.set(nonce, prefix.length);
    return sha256(buf);
}

// ── Conversation Key (IPFS archive encryption) ────────────────────────────────

/**
 * Derive the archive encryption key for a conversation (v2 — post-quantum).
 *
 * Each party derives their OWN archive key independently; the archive is
 * self-owned (you only ever decrypt batches you wrote yourself).  No DH or
 * KEM is needed — the key is a pure HKDF of the owner's identity key with
 * the contact's public key as a conversation-differentiating salt:
 *
 *   convKeyV2 = HKDF-SHA256(
 *     ikm  = mySignPrivKey,          // 32 bytes — identity entropy
 *     salt = theirSignPubKey,        // 32 bytes — per-conversation differentiator
 *     info = 'xchat-archive-v2',
 *     len  = 32
 *   )
 *
 * Properties:
 * - Post-quantum: no discrete-log assumption; only HKDF-SHA256 preimage hardness
 *   (128-bit PQ security against Grover — well above practical attack threshold)
 * - Deterministic: recoverable on any device given the identity keypair
 * - Asymmetric: A.convKeyV2(B) ≠ B.convKeyV2(A) — intentional; each party
 *   only ever decrypts their own batches (looked up via their own on-chain anchor)
 * - Per-conversation: different theirSignPubKey → different key
 *
 * @param {Uint8Array} mySignPrivKey    - 32-byte Ed25519 seed (local party)
 * @param {Uint8Array} theirSignPubKey  - 32-byte Ed25519 public key (remote party)
 * @returns {Uint8Array} 32-byte AES-256 key
 */
export function deriveConvKeyV2(mySignPrivKey, theirSignPubKey) {
    return hkdf(sha256, mySignPrivKey, theirSignPubKey, enc('xchat-archive-v2'), 32);
}

/**
 * Encrypt a message batch object for IPFS storage.
 * Returns a binary blob: iv(12) || AES-256-GCM-ciphertext.
 *
 * @param {Uint8Array} convKey   - 32-byte key from deriveConvKey()
 * @param {object}     batchObj  - { v, from, contact, seq, prev_cid, archived_at, msgs }
 * @returns {Uint8Array}
 */
export function encryptBatch(convKey, batchObj) {
    const iv  = randomBytes(12);
    const ct  = gcm(convKey, iv).encrypt(enc(JSON.stringify(batchObj)));
    const out = new Uint8Array(12 + ct.length);
    out.set(iv, 0); out.set(ct, 12);
    return out;
}

/**
 * Decrypt a message batch fetched from IPFS.
 *
 * @param {Uint8Array} convKey        - 32-byte key from deriveConvKey()
 * @param {Uint8Array} encryptedBlob  - iv(12) || ciphertext
 * @returns {object} parsed batch
 * @throws on AES-GCM auth failure (wrong key or tampered data)
 */
export function decryptBatch(convKey, encryptedBlob) {
    if (encryptedBlob.length < 28) throw new Error('batch blob too short');
    const plain = gcm(convKey, encryptedBlob.slice(0, 12)).decrypt(encryptedBlob.slice(12));
    return JSON.parse(dec(plain));
}

// ── Stealth Address Payments ──────────────────────────────────────────────────

export const STEALTH_INFO = 'xchat-stealth-v1';

// v1 SENDER removed: new payments use deriveStealthAddressV2 (ML-KEM). The v1 claim below
// stays so payments already sent to an X25519 stealth address can still be swept.

/**
 * Recipient: recover the stealth seed to claim funds from a stealth address.
 * The stealthSeed is the 32-byte seed for a Solana Keypair.fromSeed().
 *
 * @param {Uint8Array} ownSignPrivKey - recipient's 32-byte Ed25519 signing key seed
 * @param {Uint8Array} ephX25519Pub  - 32-byte ephemeral X25519 public key from sender
 * @returns {{ stealthPubKey: Uint8Array(32), stealthSeed: Uint8Array(32) }}
 *   stealthPubKey — the address where funds were sent (verify on-chain)
 *   stealthSeed   — seed for Keypair.fromSeed() to sign the claim transaction
 */
export function claimStealthAddress(ownSignPrivKey, ephX25519Pub) {
    const ownX25519Priv = edwardsToMontgomeryPriv(ownSignPrivKey);
    const ss            = x25519.getSharedSecret(ownX25519Priv, ephX25519Pub);
    const stealthSeed   = hkdf(sha256, ss, ephX25519Pub, enc(STEALTH_INFO), 32);
    const stealthPubKey = ed25519.getPublicKey(stealthSeed);
    return { stealthPubKey, stealthSeed };
}

// ── Stealth Address Payments v2 (post-quantum) ────────────────────────────────
//
// v1 above derives the one-time address from X25519 between an ephemeral key and the
// recipient's X25519 key, which is CONVERTED FROM THEIR PUBLIC Ed25519 SIGNING KEY. Anyone
// able to recover that scalar (a 25519 break) can recompute every stealth seed ever sent to
// them and sweep the funds or link the payments. v1 survived only because the ephemeral key
// travels inside an ML-KEM-encrypted message.
//
// v2 removes the curve entirely: the shared secret comes from ML-KEM-768 encapsulation to
// the recipient's KEM key. The KEM ciphertext (1088 B) rides in the payment confirmation
// message, which is itself ML-KEM + AES-GCM encrypted. Only the holder of the recipient's
// ML-KEM secret key can derive the stealth seed. (The resulting address is still an Ed25519
// account -- that is the chain's signature scheme and cannot be changed by this app -- so
// claim, i.e. sweep, promptly.)

export const STEALTH_INFO_V2 = 'xchat-stealth-v2';

function _stealthSeedV2(sharedSecret, kemCt) {
    return hkdf(sha256, sharedSecret, sha256(kemCt), enc(STEALTH_INFO_V2), 32);
}

/**
 * Sender: derive a one-time stealth address for the recipient from their ML-KEM-768 key.
 * @param {Uint8Array} recipientMlKemPubKey - 1184 bytes
 * @returns {{ stealthPubKey: Uint8Array(32), stealthKemCt: Uint8Array(1088) }}
 */
export function deriveStealthAddressV2(recipientMlKemPubKey) {
    if (!(recipientMlKemPubKey instanceof Uint8Array) || recipientMlKemPubKey.length !== 1184)
        throw new Error('Recipient has no valid ML-KEM-768 public key');
    const { kemCt, sharedSecret } = xchatEncapsulate(recipientMlKemPubKey);
    const stealthSeed = _stealthSeedV2(sharedSecret, kemCt);
    return { stealthPubKey: ed25519.getPublicKey(stealthSeed), stealthKemCt: kemCt };
}

/**
 * Recipient: recover the v2 stealth seed. A KEM ciphertext not meant for us decapsulates
 * to a pseudorandom secret (ML-KEM implicit rejection), so callers MUST compare the
 * returned stealthPubKey against the advertised address -- claimStealthPayment does.
 * @param {Uint8Array} ownMlKemSecretKey - 2400 bytes
 * @param {Uint8Array} stealthKemCt      - 1088 bytes
 */
export function claimStealthAddressV2(ownMlKemSecretKey, stealthKemCt) {
    if (!(stealthKemCt instanceof Uint8Array) || stealthKemCt.length !== 1088)
        throw new Error('Invalid stealth KEM ciphertext length');
    const ss          = xchatDecapsulate(stealthKemCt, ownMlKemSecretKey);
    const stealthSeed = _stealthSeedV2(ss, stealthKemCt);
    return { stealthPubKey: ed25519.getPublicKey(stealthSeed), stealthSeed };
}

// ── Stealth ID Utilities ──────────────────────────────────────────────────────

/** Parse a stealthId from base58 string to Uint8Array(32) */
export function parseStealthId(b58) {
    const bytes = b58decode(b58);
    if (bytes.length !== 32) throw new Error('invalid xChat stealth ID');
    return bytes;
}

// ── Session Storage ───────────────────────────────────────────────────────────

const XCHAT_SESSION_KEY = 'xchat-pq-identity';

/**
 * Persist derived identity to sessionStorage (cleared on tab close).
 * The wallet signature stays in localStorage so the same keys are reproduced
 * deterministically without re-signing on every page refresh.
 */
export function saveIdentityToSession(identity) {
    sessionStorage.setItem(XCHAT_SESSION_KEY, JSON.stringify({
        mlKemPubKey:    b64encode(identity.mlKemPubKey),
        mlKemSecretKey: b64encode(identity.mlKemSecretKey),
        signPrivKey:    b64encode(identity.signPrivKey),
        signPubKey:     b64encode(identity.signPubKey),
        stealthId:      b64encode(identity.stealthId),
        stealthIdB58:   identity.stealthIdB58,
        contactId:      b64encode(identity.contactId),
        contactIdB58:   identity.contactIdB58,
        pdaSeed:        b64encode(identity.pdaSeed),
        pdaSeedB58:     identity.pdaSeedB58,
    }));
}

/** Load identity from sessionStorage. Returns null if absent or corrupt. */
export function loadIdentityFromSession() {
    const raw = sessionStorage.getItem(XCHAT_SESSION_KEY);
    if (!raw) return null;
    try {
        const d = JSON.parse(raw);
        // contactId required — old sessions without it force re-derive
        if (!d.contactId) return null;
        // Re-derive pdaSeed if missing from old session (seamless upgrade)
        const signPrivKey = b64decode(d.signPrivKey);
        let pdaSeed    = d.pdaSeed    ? b64decode(d.pdaSeed) : null;
        let pdaSeedB58 = d.pdaSeedB58 || null;
        if (!pdaSeed) {
            const derived = derivePdaSeed(signPrivKey);
            pdaSeed    = derived.pdaSeed;
            pdaSeedB58 = derived.pdaSeedB58;
        }
        return {
            mlKemPubKey:    b64decode(d.mlKemPubKey),
            mlKemSecretKey: b64decode(d.mlKemSecretKey),
            signPrivKey,
            signPubKey:     b64decode(d.signPubKey),
            stealthId:      b64decode(d.stealthId),
            stealthIdB58:   d.stealthIdB58,
            contactId:      b64decode(d.contactId),
            contactIdB58:   d.contactIdB58,
            pdaSeed,
            pdaSeedB58,
        };
    } catch {
        return null;
    }
}

export function clearXChatPQSession() {
    sessionStorage.removeItem(XCHAT_SESSION_KEY);
}

// ── Encoding Utilities ────────────────────────────────────────────────────────

const TE = new TextEncoder();
const TD = new TextDecoder();
function enc(s) { return TE.encode(s); }
function dec(b) { return TD.decode(b); }

export function b64encode(bytes) {
    // Avoid spread operator — fails with RangeError on arrays larger than ~65k bytes
    let s = '';
    for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s);
}
export function b64decode(s) {
    return new Uint8Array(atob(s).split('').map(c => c.charCodeAt(0)));
}

const B58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

export function b58encode(bytes) {
    if (!bytes.length) return '';
    let zeros = 0;
    for (const b of bytes) { if (b === 0) zeros++; else break; }
    const digits = [];
    for (const byte of bytes) {
        let carry = byte;
        for (let i = 0; i < digits.length; i++) {
            carry += digits[i] << 8;
            digits[i] = carry % 58;
            carry = Math.floor(carry / 58);
        }
        while (carry > 0) { digits.push(carry % 58); carry = Math.floor(carry / 58); }
    }
    let out = '1'.repeat(zeros);
    for (let i = digits.length - 1; i >= 0; i--) out += B58_ALPHABET[digits[i]];
    return out;
}

export function b58decode(s) {
    if (!s.length) return new Uint8Array(0);
    let zeros = 0;
    for (const c of s) { if (c === '1') zeros++; else break; }
    const bytes = [];
    for (const c of s) {
        const v = B58_ALPHABET.indexOf(c);
        if (v < 0) throw new Error(`invalid base58 char: ${c}`);
        let carry = v;
        for (let i = 0; i < bytes.length; i++) {
            carry += bytes[i] * 58;
            bytes[i] = carry & 0xff;
            carry >>= 8;
        }
        while (carry > 0) { bytes.push(carry & 0xff); carry >>= 8; }
    }
    const out = new Uint8Array(zeros + bytes.length);
    for (let i = 0; i < bytes.length; i++) out[zeros + bytes.length - 1 - i] = bytes[i];
    return out;
}
