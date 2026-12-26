/**
 * test-pq-relay-requests.mjs — live-relay half of the full PQ upgrade.
 *
 * Every identity-authenticated relay request must carry an ML-DSA-65 companion (`sig2`)
 * once the identity has a PQ key on file, and that companion must be bound to its purpose.
 * Identities WITHOUT a PQ key keep the Ed25519-only path (rollout).
 *
 * Needs a THROWAWAY relay with REQUIRE_ONCHAIN_REGISTRATION=false (synthetic identities
 * have no on-chain anchor):   BASE=http://127.0.0.1:29410 node agent/test-pq-relay-requests.mjs
 */
import { ed25519 } from '@noble/curves/ed25519';
import {
    deriveIdentity, b58encode, b64encode, deriveMlDsaKeypair, signRegistrationPQ, signRequestPQ,
} from '../webapp/public/xchat-pq-crypto.js';

const BASE = process.env.BASE;
if (!BASE) { console.log('SKIP — set BASE=<throwaway relay URL>'); process.exit(0); }

let pass = 0, fail = 0;
const ok = (label, cond, extra = '') => {
    if (cond) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${label}`); }
    else      { fail++; console.log(`  \x1b[31m✗ ${label}\x1b[0m ${extra}`); }
};
const enc = (s) => new TextEncoder().encode(s);
const post = async (path, body, method = 'POST', headers = {}) => {
    const r = await fetch(`${BASE}${path}`, { method, headers: { 'Content-Type': 'application/json', ...headers },
                                               body: body ? JSON.stringify(body) : undefined });
    let j = null; try { j = await r.json(); } catch {}
    return { status: r.status, body: j };
};

function makeIdentity(fill, withPq) {
    const id = deriveIdentity(new Uint8Array(64).fill(fill).map((v, i) => (v + i * 7 + Date.now()) & 255));
    const contactId = b58encode(id.contactId);
    const mlKemB64 = b64encode(id.mlKemPubKey), signB64 = b64encode(id.signPubKey);
    const regMsg = enc(`${contactId}:${mlKemB64}:${signB64}`);
    const body = { contactId, mlKemPubKey: mlKemB64, signPubKey: signB64, sig: b64encode(ed25519.sign(regMsg, id.signPrivKey)) };
    const pq = deriveMlDsaKeypair(id.signPrivKey);
    if (withPq) {
        const mlDsaB64 = b64encode(pq.mlDsaPubKey);
        const ext = enc(`${contactId}:${mlKemB64}:${signB64}:${mlDsaB64}`);
        Object.assign(body, { mlDsaPubKey: mlDsaB64, mlDsaBindSig: b64encode(ed25519.sign(ext, id.signPrivKey)),
                              mlDsaSig: signRegistrationPQ(pq.mlDsaSecretKey, ext) });
    }
    return { id, contactId, body, sk: pq.mlDsaSecretKey };
}

console.log(`\n[setup] registering synthetic identities on ${BASE}`);
const A = makeIdentity(11, true);
const L = makeIdentity(77, false);
const peer = makeIdentity(99, true);
for (const [n, x] of [['PQ', A], ['peer', peer]]) {
    const r = await post('/api/identity', x.body);
    ok(`${n} identity registered`, r.status === 200, JSON.stringify(r.body));
}

ok('registration without a PQ key refused', (await post('/api/identity', L.body)).status === 403);

console.log('\n[0] agent registry (first: it shares a 5/min per-IP budget with every earlier request)');
{
    const dm = enc(`agent-declare:${A.contactId}:assistant`);
    const db = { contactId: A.contactId, type: 'assistant', sig: b64encode(ed25519.sign(dm, A.id.signPrivKey)) };
    ok('agent declare without sig2 → refused', (await post('/api/agents/register', db)).status === 403);
    ok('agent declare with sig2 → accepted',
       (await post('/api/agents/register', { ...db, sig2: signRequestPQ(A.sk, 'agent-declare', dm) })).status === 200);

}

console.log('\n[1] archive-hint POST');
{
    const cid = 'bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi';
    const mk = (who, seq) => {
        const msg = enc(`archive-hint:${who.contactId}:${peer.contactId}:${cid}:${seq}`);
        return { msg, body: { from: who.contactId, contactId: peer.contactId, cid, seq,
                              sig: b64encode(ed25519.sign(msg, who.id.signPrivKey)) } };
    };
    let t = mk(A, 1);
    ok('PQ identity, Ed25519 only → refused', (await post('/api/archive-hint', t.body)).status === 401);
    ok('PQ identity, sig2 for a DIFFERENT purpose → refused',
       (await post('/api/archive-hint', { ...t.body, sig2: signRequestPQ(A.sk, 'claim-name', t.msg) })).status === 401);
    const r = await post('/api/archive-hint', { ...t.body, sig2: signRequestPQ(A.sk, 'archive-hint', t.msg) });
    ok('PQ identity, valid sig2 → accepted', r.status === 200, JSON.stringify(r.body));
    t = mk(L, 1);
    ok('identity without a PQ key → refused', (await post('/api/archive-hint', t.body)).status !== 200);
}

console.log('\n[2] archive-hint read (sig2 in a header)');
{
    const ts = Math.floor(Date.now() / 1000);
    const msg = enc(`archive-hint-read:${A.contactId}:${peer.contactId}:${ts}`);
    const url = `/api/archive-hint/${A.contactId}/${peer.contactId}?ts=${ts}&sig=${encodeURIComponent(b64encode(ed25519.sign(msg, A.id.signPrivKey)))}`;
    ok('no X-Xchat-Sig2 header → refused', (await post(url, null, 'GET')).status === 401);
    const r = await post(url, null, 'GET', { 'X-Xchat-Sig2': signRequestPQ(A.sk, 'archive-hint-read', msg) });
    ok('valid header → hint returned', r.status === 200 && r.body?.seq === 1, JSON.stringify(r.body));
}

console.log('\n[3] identity/update, agent registry, web-fetch, call signal');
{
    const ts = Math.floor(Date.now() / 1000);
    const msg = enc(`${A.contactId}:example.org:${ts}`);
    const b = { contactId: A.contactId, relayDomain: 'example.org', timestamp: ts, sig: b64encode(ed25519.sign(msg, A.id.signPrivKey)) };
    ok('identity/update without sig2 → refused (cannot re-point a PQ identity classically)',
       (await post('/api/identity/update', b)).status === 401);
    ok('identity/update with sig2 → accepted',
       (await post('/api/identity/update', { ...b, sig2: signRequestPQ(A.sk, 'identity-update', msg) })).status === 200);

    const url = 'https://example.com/';
    const fm = enc(`agent-web-fetch:${A.contactId}:${url}:${ts}`);
    const fr = await post('/api/agent/web-fetch', { from: A.contactId, url, timestamp: ts, sig: b64encode(ed25519.sign(fm, A.id.signPrivKey)) });
    ok('web-fetch without sig2 → refused before any fetch happens', fr.status === 401, JSON.stringify(fr.body));

    const sm = enc(`call-signal:${A.contactId}:${peer.contactId}:${ts}`);
    const sr = await post('/api/signal', { from: A.contactId, to: peer.contactId, timestamp: ts,
                                           sig: b64encode(ed25519.sign(sm, A.id.signPrivKey)),
                                           signal: { text: '{"sdp":"v=0"}' } });
    ok('call signal from a PQ identity without payload-bound sigs → refused at the relay', sr.status === 401, JSON.stringify(sr.body));
}

console.log(`\n${pass} passed, ${fail} failed`);
if (fail) process.exit(1);
