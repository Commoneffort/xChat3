/**
 * Phase 3 end-to-end: hybrid registration + hybrid WS auth against a REAL relay.
 * Proves the client's and server's ML-DSA digest constructions agree byte-for-byte,
 * and that the anti-downgrade rules actually fire over the wire.
 */
import { deriveIdentity, deriveMlDsaKeypair, signRaw, buildAuthChallengeDigest,
         signAuthChallengePQ, signRegistrationPQ, b64encode, b64decode }
    from '../webapp/public/xchat-pq-crypto.js';
import WS from 'ws';

const BASE = process.env.BASE || 'http://localhost:4713';
let pass = 0, fail = 0;
const ok = (l, c) => { c ? pass++ : fail++; console.log(`  ${c ? '\x1b[32m✓\x1b[0m' : '\x1b[31m✗'} ${l}${c ? '' : '\x1b[0m'}`); };

function mk(fill) {
    const id = deriveIdentity(new Uint8Array(64).fill(fill));
    const dsa = deriveMlDsaKeypair(id.signPrivKey);
    return { id, dsa };
}
function body(id, dsa, { omitPq = false, wrongPqSig = false, pqKeyFrom = null, badBind = false } = {}) {
    const mlKem = b64encode(id.mlKemPubKey), sign = b64encode(id.signPubKey);
    const pub = b64encode(pqKeyFrom ? pqKeyFrom.mlDsaPubKey : dsa.mlDsaPubKey);
    const msg = new TextEncoder().encode(`${id.contactIdB58}:${mlKem}:${sign}`);
    const ext = new TextEncoder().encode(`${id.contactIdB58}:${mlKem}:${sign}:${pub}`);
    const b = { contactId: id.contactIdB58, mlKemPubKey: mlKem, signPubKey: sign,
                sig: b64encode(signRaw(id.signPrivKey, msg)) };
    if (!omitPq) {
        b.mlDsaPubKey = pub;
        b.mlDsaBindSig = b64encode(signRaw(id.signPrivKey, badBind ? msg : ext));
        b.mlDsaSig = wrongPqSig ? b64encode(new Uint8Array(3309))
                                : signRegistrationPQ((pqKeyFrom||dsa).mlDsaSecretKey, ext);
    }
    return b;
}

const post = (b) => fetch(`${BASE}/api/identity`, { method: 'POST',
    headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(b) });

// ── Registration ─────────────────────────────────────────────────────────────
const A = mk(41);
ok('hybrid registration accepted (client/server digests agree)', (await post(body(A.id, A.dsa))).status === 200);

const B = mk(42);
ok('registration WITHOUT a PQ key still accepted (legacy client)',
   (await post(body(B.id, B.dsa, { omitPq: true }))).status === 200);

const C = mk(43);
ok('registration with a FORGED ML-DSA sig rejected (proof-of-possession enforced)',
   (await post(body(C.id, C.dsa, { wrongPqSig: true }))).status === 401);

// Registering someone else's PQ public key must fail — otherwise you could lock them out.
const D = mk(44);
// A MITM can replay the victim's legitimate `sig` (it's in the intercepted request) but
// cannot forge mlDsaBindSig, which requires the victim's Ed25519 SECRET key.
ok("MITM cannot attach a foreign PQ key (needs victim's Ed25519 key to bind it)",
   (await post(body(D.id, D.dsa, { pqKeyFrom: mk(45).dsa, badBind: true }))).status === 401);

// Downgrade: A already has a PQ key on file; re-registering without it must not remove it.
ok('re-registering WITHOUT the PQ key does not strip it (no downgrade)',
   (await post(body(A.id, A.dsa, { omitPq: true }))).status === 200);
const swapped = await post(body(A.id, A.dsa, { pqKeyFrom: mk(46).dsa }));
ok('cannot swap an identity to a different ML-DSA key', swapped.status === 401 || swapped.status === 409);

const E = mk(47);
const legacyOnly = { ...body(E.id, E.dsa) };
delete legacyOnly.mlDsaPubKey; delete legacyOnly.mlDsaBindSig; delete legacyOnly.mlDsaSig;
ok('an upgraded client\'s `sig` still verifies under the OLD 3-field rule (old relays OK)',
   (await post(legacyOnly)).status === 200);

const F = mk(48);
ok('MITM swapping in a foreign PQ key is rejected (binding signature)',
   (await post(body(F.id, F.dsa, { pqKeyFrom: mk(49).dsa, badBind: true }))).status === 401);
ok('forged binding signature rejected',
   (await post(body(mk(50).id, mk(50).dsa, { badBind: true }))).status === 401);

// ── WS auth ──────────────────────────────────────────────────────────────────
function auth(who, { omitSig2 = false, badSig2 = false } = {}) {
    return new Promise((resolve) => {
        const ws = new WS(`${BASE.replace('http', 'ws')}/ws?contactId=${who.id.contactIdB58}`);
        const done = (r) => { try { ws.close(); } catch {} resolve(r); };
        const t = setTimeout(() => done('timeout'), 8000);
        ws.on('message', (raw) => {
            const m = JSON.parse(raw);
            if (m.type === 'auth_challenge') {
                const nonce = b64decode(m.nonce);
                const out = { type: 'auth_response', sig: b64encode(signRaw(who.id.signPrivKey, buildAuthChallengeDigest(nonce))) };
                if (!omitSig2) out.sig2 = badSig2 ? b64encode(new Uint8Array(3309))
                                                  : signAuthChallengePQ(who.dsa.mlDsaSecretKey, nonce);
                ws.send(JSON.stringify(out));
            } else if (m.type === 'auth_success') { clearTimeout(t); done('success'); }
        });
        ws.on('close', () => { clearTimeout(t); resolve('closed'); });
        ws.on('error', () => { clearTimeout(t); resolve('error'); });
    });
}

ok('hybrid WS auth succeeds (ML-DSA challenge digest matches server)', await auth(A) === 'success');
ok('WS auth REJECTED when sig2 omitted by a PQ-registered identity (anti-downgrade)',
   await auth(A, { omitSig2: true }) === 'closed');
ok('WS auth REJECTED with a forged sig2', await auth(A, { badSig2: true }) === 'closed');
ok('legacy identity (no PQ key on file) still authenticates Ed25519-only',
   await auth(B, { omitSig2: true }) === 'success');

console.log(`\n${fail === 0 ? '\x1b[32m' : '\x1b[31m'}${pass} passed, ${fail} failed\x1b[0m\n`);
process.exit(fail ? 1 : 0);
