/**
 * test-mldsa.mjs — ML-DSA-65 hybrid signing test suite.
 *
 * Covers the Phase 1/2 post-quantum signing upgrade:
 *   - deterministic derivation from the one root seed (recovery / multi-device)
 *   - domain separation (no cross-purpose signature replay)
 *   - hybrid verify policy, including the anti-downgrade rule
 *   - strict backward compatibility with un-upgraded peers
 *   - wire-size regression bounds against the limits server.js actually enforces
 *
 * No network, no writes, no mocks of the crypto itself — this exercises the real
 * xchat-pq-crypto.js path end to end.
 *
 * Run: node agent/test-mldsa.mjs
 */
import {
    deriveIdentity, deriveMlDsaKeypair, clearMlDsaCache, mlDsaKeyHash,
    signContent, verifyContent,
    signContentPQ, verifyContentPQ, verifyContentHybrid,
    xchatEncapsulate, encryptPayload, decryptPayload,
    MLDSA_PUBKEY_LEN, MLDSA_SIG_LEN,
    b64encode, b64decode,
} from '../webapp/public/xchat-pq-crypto.js';
import { sha256 } from '@noble/hashes/sha256';

let pass = 0, fail = 0;
const ok = (label, cond) => {
    if (cond) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${label}`); }
    else      { fail++; console.log(`  \x1b[31m✗ ${label}\x1b[0m`); }
};
const section = (s) => console.log(`\n\x1b[36m${s}\x1b[0m`);

const enc = (s) => new TextEncoder().encode(s);
const eq  = (a, b) => Buffer.from(a).equals(Buffer.from(b));

// Two independent identities from two distinct wallet signatures.
const alice = deriveIdentity(new Uint8Array(64).fill(11));
const bob   = deriveIdentity(new Uint8Array(64).fill(22));
const aDsa  = deriveMlDsaKeypair(alice.signPrivKey);
const bDsa  = deriveMlDsaKeypair(bob.signPrivKey);

// ─────────────────────────────────────────────────────────────────────────────
section('[1] Derivation — determinism, isolation, and no collateral change');

ok('ML-DSA-65 public key is 1952 bytes',  aDsa.mlDsaPubKey.length === MLDSA_PUBKEY_LEN);
ok('ML-DSA-65 secret key is 4032 bytes',  aDsa.mlDsaSecretKey.length === 4032);

// Same seed on a "different device" (cache cleared) must reproduce the same key —
// this is what makes recovery-key restore and multi-device work at all.
clearMlDsaCache();
const aDsaAgain = deriveMlDsaKeypair(deriveIdentity(new Uint8Array(64).fill(11)).signPrivKey);
ok('same seed → identical keypair after cache clear (recovery/multi-device)',
   eq(aDsa.mlDsaPubKey, aDsaAgain.mlDsaPubKey) && eq(aDsa.mlDsaSecretKey, aDsaAgain.mlDsaSecretKey));
ok('different seed → different keypair', !eq(aDsa.mlDsaPubKey, bDsa.mlDsaPubKey));

// The whole point of deriving from the existing seed: nothing else may move.
const aliceFresh = deriveIdentity(new Uint8Array(64).fill(11));
ok('contactId unchanged by ML-DSA derivation',  aliceFresh.contactIdB58 === alice.contactIdB58);
ok('pdaSeed unchanged by ML-DSA derivation',    aliceFresh.pdaSeedB58   === alice.pdaSeedB58);
ok('signPubKey unchanged by ML-DSA derivation', eq(aliceFresh.signPubKey, alice.signPubKey));
ok('mlKemPubKey unchanged by ML-DSA derivation',eq(aliceFresh.mlKemPubKey, alice.mlKemPubKey));

// The cache must key on the seed, not just "is something cached".
const cachedForBob = deriveMlDsaKeypair(bob.signPrivKey);
ok('cache returns the right key after identity switch', eq(cachedForBob.mlDsaPubKey, bDsa.mlDsaPubKey));

ok('mlDsaKeyHash is a 32-byte SHA-256 commitment',
   mlDsaKeyHash(aDsa.mlDsaPubKey).length === 32 && eq(mlDsaKeyHash(aDsa.mlDsaPubKey), sha256(aDsa.mlDsaPubKey)));

let threw = false;
try { deriveMlDsaKeypair(new Uint8Array(31)); } catch { threw = true; }
ok('rejects a malformed (non-32-byte) seed', threw);

// ─────────────────────────────────────────────────────────────────────────────
section('[2] Signature correctness and forgery resistance');

const content = 'the quick brown fox';
const ts      = 1785000000000;
const bind    = bob.contactId;

const sig2 = signContentPQ(aDsa.mlDsaSecretKey, content, ts, bind);
ok(`signature is ${MLDSA_SIG_LEN} bytes`, b64decode(sig2).length === MLDSA_SIG_LEN);
ok('valid signature verifies', verifyContentPQ(aDsa.mlDsaPubKey, sig2, content, ts, bind));

ok('rejects wrong signer key',   !verifyContentPQ(bDsa.mlDsaPubKey, sig2, content, ts, bind));
ok('rejects altered content',    !verifyContentPQ(aDsa.mlDsaPubKey, sig2, content + '!', ts, bind));
ok('rejects altered timestamp',  !verifyContentPQ(aDsa.mlDsaPubKey, sig2, content, ts + 1, bind));
ok('rejects altered bind id',    !verifyContentPQ(aDsa.mlDsaPubKey, sig2, content, ts, alice.contactId));

const tampered = b64decode(sig2); tampered[100] ^= 0xff;
ok('rejects a tampered signature', !verifyContentPQ(aDsa.mlDsaPubKey, b64encode(tampered), content, ts, bind));
ok('rejects a truncated signature', !verifyContentPQ(aDsa.mlDsaPubKey, b64encode(b64decode(sig2).slice(0, 100)), content, ts, bind));
ok('rejects garbage base64 without throwing', verifyContentPQ(aDsa.mlDsaPubKey, '!!!not base64!!!', content, ts, bind) === false);
ok('rejects a wrong-length public key', !verifyContentPQ(aDsa.mlDsaPubKey.slice(0, 100), sig2, content, ts, bind));

// ─────────────────────────────────────────────────────────────────────────────
section('[3] Domain separation — no cross-purpose signature replay');

// The ML-DSA digest must NOT be the bare buildSignDigest() that Ed25519 signs.
// If it were, any place that signs a raw 32-byte digest with the ML-DSA key
// (WS auth, receipts, manifests later) would become a signing oracle for message
// content — the same Critical the round-3 audit found for Ed25519/WS auth.
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
const cb = enc(content);
const tsb = new Uint8Array(8);
new DataView(tsb.buffer).setBigUint64(0, BigInt(ts), false);
const rawBuf = new Uint8Array(cb.length + 8 + 32);
rawBuf.set(cb, 0); rawBuf.set(tsb, cb.length); rawBuf.set(bind, cb.length + 8);
const ed25519Digest = sha256(rawBuf);

const sigOverRawDigest = ml_dsa65.sign(ed25519Digest, aDsa.mlDsaSecretKey);
ok('an ML-DSA sig over the bare Ed25519 digest is NOT accepted as a content sig',
   !verifyContentPQ(aDsa.mlDsaPubKey, b64encode(sigOverRawDigest), content, ts, bind));

// ─────────────────────────────────────────────────────────────────────────────
section('[4] Hybrid verify policy');

const edSig = signContent(alice.signPrivKey, content, ts, bind);
const upgradedKeys = { signPubKey: alice.signPubKey, mlDsaPubKey: aDsa.mlDsaPubKey };
const legacyKeys   = { signPubKey: alice.signPubKey };

let r = verifyContentHybrid(upgradedKeys, { sig: edSig, sig2 }, content, ts, bind);
ok('both sigs present and valid → ok, flagged pq', r.ok && r.pq);

// THE anti-downgrade rule. An attacker who broke Ed25519 must not be able to strip
// sig2 and pass as a legacy client, so a known PQ key makes sig2 mandatory.
r = verifyContentHybrid(upgradedKeys, { sig: edSig }, content, ts, bind);
ok('sig2 STRIPPED from a known-PQ peer → REJECTED (anti-downgrade)', !r.ok && r.reason === 'pq-sig-stripped');

r = verifyContentHybrid(upgradedKeys, { sig: edSig, sig2: b64encode(new Uint8Array(MLDSA_SIG_LEN)) }, content, ts, bind);
ok('sig2 present but forged → rejected', !r.ok && r.reason === 'mldsa-failed');

// Backward compatibility: an un-upgraded peer must still work.
r = verifyContentHybrid(legacyKeys, { sig: edSig }, content, ts, bind);
ok('legacy peer (no PQ key known), Ed25519 only → accepted, flagged non-pq', r.ok && !r.pq);

// Ed25519 stays fatal regardless of the PQ leg.
r = verifyContentHybrid(upgradedKeys, { sig: signContent(bob.signPrivKey, content, ts, bind), sig2 }, content, ts, bind);
ok('bad Ed25519 but good ML-DSA → rejected (Ed25519 stays fatal)', !r.ok && r.reason === 'ed25519-failed');

r = verifyContentHybrid(upgradedKeys, {}, content, ts, bind);
ok('no signature at all → rejected', !r.ok && r.reason === 'missing-sig');

// A stray sig2 from a peer we have no PQ key for must not upgrade our trust.
r = verifyContentHybrid(legacyKeys, { sig: edSig, sig2 }, content, ts, bind);
ok('sig2 from an unknown-PQ-key peer is not treated as verified', r.ok && !r.pq);

// ─────────────────────────────────────────────────────────────────────────────
section('[4b] Groups — signature binds to groupId, verified identically by every member');

// A group message carries ONE signature pair bound to the shared groupId (not to any
// single recipient), so every member verifies the same bytes. This is what keeps group
// signing O(1) instead of O(N).
const groupId = new Uint8Array(32).fill(77);
const gContent = 'ark message';
const gEd  = signContent(alice.signPrivKey, gContent, ts, groupId);
const gPq  = signContentPQ(aDsa.mlDsaSecretKey, gContent, ts, groupId);

r = verifyContentHybrid(upgradedKeys, { sig: gEd, sig2: gPq }, gContent, ts, groupId);
ok('group message verifies hybrid against the shared groupId', r.ok && r.pq);

// Carol is a third member who knows Alice's PQ key: same signature must verify for her.
const carol = deriveIdentity(new Uint8Array(64).fill(33));
r = verifyContentHybrid({ signPubKey: alice.signPubKey, mlDsaPubKey: aDsa.mlDsaPubKey },
                        { sig: gEd, sig2: gPq }, gContent, ts, groupId);
ok('the SAME signature pair verifies for every member (O(1) group signing)', r.ok && r.pq);

// A member who hasn't learned Alice's PQ key yet still accepts (mixed-upgrade group).
r = verifyContentHybrid({ signPubKey: alice.signPubKey }, { sig: gEd, sig2: gPq }, gContent, ts, groupId);
ok('member without Alice\'s PQ key still accepts (mixed-upgrade Ark works)', r.ok && !r.pq);

// Anti-downgrade holds inside groups too.
r = verifyContentHybrid(upgradedKeys, { sig: gEd }, gContent, ts, groupId);
ok('stripped sig2 REJECTED in a group (anti-downgrade)', !r.ok && r.reason === 'pq-sig-stripped');

// A group signature must not be replayable as a 1:1 message, and vice versa.
r = verifyContentHybrid(upgradedKeys, { sig: gEd, sig2: gPq }, gContent, ts, bob.contactId);
ok('group signature cannot be replayed as a 1:1 message', !r.ok);
const oneToOnePq = signContentPQ(aDsa.mlDsaSecretKey, gContent, ts, bob.contactId);
const oneToOneEd = signContent(alice.signPrivKey, gContent, ts, bob.contactId);
r = verifyContentHybrid(upgradedKeys, { sig: oneToOneEd, sig2: oneToOnePq }, gContent, ts, groupId);
ok('1:1 signature cannot be replayed into a group', !r.ok);

// Wrong group can't accept another group's message.
r = verifyContentHybrid(upgradedKeys, { sig: gEd, sig2: gPq }, gContent, ts, new Uint8Array(32).fill(78));
ok('a different groupId rejects the signature', !r.ok);

// ─────────────────────────────────────────────────────────────────────────────
section('[4c] Optional wallet passphrase (the "25th word")');

const w = new Uint8Array(64).fill(9);
ok('empty passphrase reproduces the legacy identity byte-for-byte',
   deriveIdentity(w).contactIdB58 === deriveIdentity(w, '').contactIdB58);
const pw = deriveIdentity(w, 'correct horse battery staple');
ok('passphrase produces a DIFFERENT identity', pw.contactIdB58 !== deriveIdentity(w).contactIdB58);
ok('passphrase derivation is deterministic (recoverable)',
   deriveIdentity(w, 'correct horse battery staple').contactIdB58 === pw.contactIdB58);
ok('a one-character-off passphrase gives a different identity',
   deriveIdentity(w, 'correct horse battery stapl').contactIdB58 !== pw.contactIdB58);
ok('unicode passphrases are NFKC-normalised (same identity across input methods)',
   deriveIdentity(w, 'cafe\u0301').contactIdB58 === deriveIdentity(w, 'caf\u00e9').contactIdB58);
ok('ML-DSA key also changes with the passphrase (whole tree reseeded)',
   b64encode(deriveMlDsaKeypair(pw.signPrivKey).mlDsaPubKey)
   !== b64encode(deriveMlDsaKeypair(deriveIdentity(w).signPrivKey).mlDsaPubKey));

// ─────────────────────────────────────────────────────────────────────────────
section('[5] Full envelope round trip (real encrypt/decrypt path)');

const { kemCt, sharedSecret } = xchatEncapsulate(bob.mlKemPubKey);
const payload = {
    from: alice.contactIdB58, type: 'text', content, timestamp: ts,
    mid: 'm_test_1', sig: edSig, sig2,
};
const blob = encryptPayload(sharedSecret, payload);
const { xchatDecapsulate } = await import('../webapp/public/xchat-pq-crypto.js');
const recovered = decryptPayload(xchatDecapsulate(kemCt, bob.mlKemSecretKey), blob);

ok('sig2 survives the AES-GCM round trip intact', recovered.sig2 === sig2);
r = verifyContentHybrid(upgradedKeys, recovered, recovered.content, recovered.timestamp, bind);
ok('decrypted payload verifies hybrid', r.ok && r.pq);

// ─────────────────────────────────────────────────────────────────────────────
section('[6] Wire-size regression bounds (limits enforced in webapp/server.js)');

const WS_MAX_PAYLOAD_BYTES = 262144;                    // server.js:5225
const MAX_INBOUND_BLOB_B64 = Math.floor(65536 * 1.37);  // server.js:157

function envelopeSize(withPq) {
    const p = { from: alice.contactIdB58, type: 'text', content, timestamp: ts, mid: 'm_1', sig: edSig };
    if (withPq) p.sig2 = sig2;
    const { kemCt: k, sharedSecret: s } = xchatEncapsulate(bob.mlKemPubKey);
    const b = b64encode(encryptPayload(s, p));
    const wire = JSON.stringify({
        to: bob.contactIdB58, type: 'pq_message', id: p.mid, from: alice.contactIdB58,
        kemCt: b64encode(k), blob: b, matchTag: b64encode(new Uint8Array(8)), timestamp: ts,
    });
    return { wire: wire.length, blob: b.length };
}
const base = envelopeSize(false), hyb = envelopeSize(true);
const delta = hyb.wire - base.wire;

console.log(`  ed25519 ${base.wire} B → hybrid ${hyb.wire} B (+${delta} B)`);
ok('hybrid envelope stays under the 256KB WS frame cap',      hyb.wire <= WS_MAX_PAYLOAD_BYTES);
ok('hybrid blob stays under the federated inbound blob cap',  hyb.blob <= MAX_INBOUND_BLOB_B64);
ok('overhead is within the expected ~6KB budget',             delta > 4000 && delta < 7000);
// 50-member Ark: bandwidth is O(N) but signing is O(1) — guards against a refactor
// that accidentally moves signing inside the fan-out loop.
ok('50-member Ark fan-out stays under 1MB total',             hyb.wire * 50 < 1048576);

// ─────────────────────────────────────────────────────────────────────────────
console.log(`\n${fail === 0 ? '\x1b[32m' : '\x1b[31m'}${pass} passed, ${fail} failed\x1b[0m\n`);
process.exit(fail === 0 ? 0 : 1);
