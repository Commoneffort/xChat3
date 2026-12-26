/**
 * test-turn-credentials.mjs — TURN credentials are issued only to a registered identity that
 * signs a fresh, purpose-bound request (Ed25519, plus ML-DSA once the identity has a PQ key).
 * Anonymous issuance let anyone use coturn as a free media relay.
 *
 * Needs a THROWAWAY relay with REQUIRE_ONCHAIN_REGISTRATION=false and TURN configured, e.g.
 *   REQUIRE_ONCHAIN_REGISTRATION=false TURN_SECRET=t TURN_DOMAIN=turn.test PORT=29420 ...
 *   BASE=http://127.0.0.1:29420 node agent/test-turn-credentials.mjs
 */
import { ed25519 } from '@noble/curves/ed25519';
import crypto from 'crypto';
import {
    deriveIdentity, b58encode, b64encode, deriveMlDsaKeypair, signRegistrationPQ, signRequestPQ,
} from '../webapp/public/xchat-pq-crypto.js';

const BASE = process.env.BASE;
if (!BASE) { console.log('SKIP — set BASE=<throwaway relay URL>'); process.exit(0); }
let pass = 0, fail = 0;
const ok = (l, c, x = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${l}`); } else { fail++; console.log(`  \x1b[31m✗ ${l}\x1b[0m ${x}`); } };
const enc = (s) => new TextEncoder().encode(s);
const post = async (path, body) => {
    const r = await fetch(`${BASE}${path}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    return { status: r.status, body: await r.json().catch(() => null) };
};
function makeIdentity(withPq) {
    const id = deriveIdentity(crypto.randomBytes(64));
    const contactId = b58encode(id.contactId);
    const mlKemB64 = b64encode(id.mlKemPubKey), signB64 = b64encode(id.signPubKey);
    const body = { contactId, mlKemPubKey: mlKemB64, signPubKey: signB64,
                   sig: b64encode(ed25519.sign(enc(`${contactId}:${mlKemB64}:${signB64}`), id.signPrivKey)) };
    const pq = deriveMlDsaKeypair(id.signPrivKey);
    if (withPq) {
        const mlDsaB64 = b64encode(pq.mlDsaPubKey);
        const ext = enc(`${contactId}:${mlKemB64}:${signB64}:${mlDsaB64}`);
        Object.assign(body, { mlDsaPubKey: mlDsaB64, mlDsaBindSig: b64encode(ed25519.sign(ext, id.signPrivKey)),
                              mlDsaSig: signRegistrationPQ(pq.mlDsaSecretKey, ext) });
    }
    return { id, contactId, body, sk: pq.mlDsaSecretKey };
}
const request = (X, { ts = Math.floor(Date.now() / 1000), pq = true, signer = X, purpose = 'turn-credentials' } = {}) => {
    const msg = enc(`turn-credentials:${X.contactId}:${ts}`);
    return { contactId: X.contactId, timestamp: ts, sig: b64encode(ed25519.sign(msg, signer.id.signPrivKey)),
             sig2: pq ? signRequestPQ(signer.sk, purpose, msg) : null };
};

const A = makeIdentity(true), L = makeIdentity(false), M = makeIdentity(true);
for (const X of [A, M]) ok('identity registered', (await post('/api/identity', X.body)).status === 200);
ok('identity without a PQ key refused', (await post('/api/identity', L.body)).status === 403);

console.log('\n[1] anonymous callers get nothing');
{
    const g = await fetch(`${BASE}/api/turn-credentials`).then((r) => r.json());
    ok('legacy anonymous GET → no TURN servers', Array.isArray(g.urls) && g.urls.length === 0 && !g.credential);
    ok('POST without fields → 400', (await post('/api/turn-credentials', {})).status === 400);
    ok('unregistered contactId → 403', (await post('/api/turn-credentials', { ...request(makeIdentity(true)) })).status === 403);
}

console.log('\n[2] a registered identity gets working credentials');
{
    const r = await post('/api/turn-credentials', request(A));
    ok('PQ identity with both signatures → 200', r.status === 200, JSON.stringify(r.body));
    const { username, credential, urls } = r.body || {};
    ok('returns TURN urls', Array.isArray(urls) && urls.length > 0);
    const expect = crypto.createHmac('sha1', process.env.TURN_SECRET || 't').update(username || '').digest('base64');
    ok('credential is the coturn REST HMAC of the username', credential === expect);
    ok('…and gets no TURN credentials', (await post('/api/turn-credentials', request(L, { pq: false }))).status === 403);
}

console.log('\n[3] forgeries and replays are refused');
ok('signed by a different identity → 401', (await post('/api/turn-credentials', request(A, { signer: M }))).status === 401);
ok('PQ identity without sig2 → 401', (await post('/api/turn-credentials', request(A, { pq: false }))).status === 401);
ok('sig2 bound to another purpose → 401', (await post('/api/turn-credentials', request(A, { purpose: 'claim-name' }))).status === 401);
ok('stale timestamp (10 min old) → 401', (await post('/api/turn-credentials', request(A, { ts: Math.floor(Date.now() / 1000) - 600 }))).status === 401);
{
    const good = request(A);
    ok('tampered timestamp breaks the signature → 401', (await post('/api/turn-credentials', { ...good, timestamp: good.timestamp + 1 })).status === 401);
}

console.log('\n[4] per-identity budget');
{
    let last = 0;
    for (let i = 0; i < 22; i++) last = (await post('/api/turn-credentials', request(M))).status;
    ok('the 21st+ request in an hour from one identity → 429', last === 429);
}

console.log(`\n${pass} passed, ${fail} failed`);
if (fail) process.exit(1);
