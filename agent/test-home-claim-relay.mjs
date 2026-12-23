// Signed home-relay claims (server.js verifyHomeClaim). Needs a THROWAWAY relay with
// REQUIRE_ONCHAIN_REGISTRATION=false:  BASE=<url> node agent/test-home-claim-relay.mjs
// Optional RESTART_CMD: a shell command that restarts that relay (checks persistence).
import { randomBytes } from 'crypto';
import { execSync } from 'child_process';
import { deriveAgentIdentity, signHomeClaim } from './agent-identity.js';
import { deriveMlDsaKeypair, signRegistrationPQ, signRequestPQ, b64encode } from '../webapp/public/xchat-pq-crypto.js';
import { ed25519 } from '@noble/curves/ed25519';
const BASE = process.env.BASE;
if (!BASE) { console.log('SKIP — set BASE to a throwaway relay'); process.exit(0); }
let pass = 0, fail = 0;
const ok = (c, m) => { c ? pass++ : fail++; console.log((c ? '  ✓ ' : '  ✗ ') + m); };
const enc = (s) => new TextEncoder().encode(s);
const post = async (path, body) => { const r = await fetch(BASE + path, { method: 'POST', headers: { 'content-type': 'application/json', connection: 'close' }, body: JSON.stringify(body) }); return r.status; };
const home = async (cid) => (await (await fetch(`${BASE}/api/identity/contact/${cid}`, { headers: { connection: 'close' } })).json());
const info = await (await fetch(`${BASE}/api/relay/info`)).json();
const SELF = info.domain;

function regBody(id, claim) {
    const { mlDsaPubKey, mlDsaSecretKey } = deriveMlDsaKeypair(id.signPrivKey);
    const pq = b64encode(mlDsaPubKey);
    const ext = enc(`${id.contactIdB58}:${id.mlKemPubKeyB64}:${id.signPubKeyB64}:${pq}`);
    return { contactId: id.contactIdB58, mlKemPubKey: id.mlKemPubKeyB64, signPubKey: id.signPubKeyB64,
             sig: b64encode(ed25519.sign(enc(`${id.contactIdB58}:${id.mlKemPubKeyB64}:${id.signPubKeyB64}`), id.signPrivKey)),
             mlDsaPubKey: pq, mlDsaBindSig: b64encode(ed25519.sign(ext, id.signPrivKey)), mlDsaSig: signRegistrationPQ(mlDsaSecretKey, ext), ...claim };
}
const claimAt = (id, domain, ts) => {
    const sk = deriveMlDsaKeypair(id.signPrivKey).mlDsaSecretKey;
    const msg = enc(`xchat-home-relay-v1:${id.contactIdB58}:${domain}:${ts}`);
    return { relayDomain: domain, homeTs: ts, homeSig: b64encode(ed25519.sign(msg, id.signPrivKey)), homeSig2: signRequestPQ(sk, 'home-relay', msg) };
};
const now = () => Math.floor(Date.now() / 1000);

console.log('\n[1] a signed registration');
const A = deriveAgentIdentity(randomBytes(32));
const signed = regBody(A, signHomeClaim(A, SELF, deriveMlDsaKeypair(A.signPrivKey).mlDsaSecretKey));
ok(await post('/api/identity', signed) === 200, 'registers');
let h = await home(A.contactIdB58);
ok(h.relayDomain === SELF && h.homeSig && h.homeSig2 && h.homeTs === signed.homeTs, 'served with the claim so peers can verify it');

console.log('\n[2] replays by someone holding that body');
const stripped = { ...signed, relayDomain: 'evil.example' }; delete stripped.homeTs; delete stripped.homeSig; delete stripped.homeSig2;
ok(await post('/api/identity', stripped) === 200, 'stripped replay is accepted as a key refresh…');
ok((await home(A.contactIdB58)).relayDomain === SELF, '  …but does NOT move the user to evil.example');
ok(await post('/api/identity', { ...signed, relayDomain: 'evil.example' }) === 200 && (await home(A.contactIdB58)).relayDomain === SELF,
   'domain swapped under the original signature: ignored');
ok(await post('/api/identity', regBody(A, claimAt(A, 'old.example', signed.homeTs - 100))) === 200 && (await home(A.contactIdB58)).relayDomain === SELF,
   'an OLDER genuine claim (a relay the user left) cannot win');
const noPq = claimAt(A, 'nopq.example', now() + 1); delete noPq.homeSig2;
await post('/api/identity', regBody(A, noPq));
ok((await home(A.contactIdB58)).relayDomain === SELF, 'claim without the ML-DSA half is refused for a PQ identity');
const future = claimAt(A, 'future.example', now() + 3600);
await post('/api/identity', regBody(A, future));
ok((await home(A.contactIdB58)).relayDomain === SELF, 'a claim dated in the future (to beat later ones) is refused');

console.log('\n[3] the user really moves');
await new Promise((r) => setTimeout(r, 1100));
const moved = claimAt(A, 'newhome.example', now());
ok(await post('/api/identity', regBody(A, moved)) === 200 && (await home(A.contactIdB58)).relayDomain === 'newhome.example', 'a newer signed claim wins');
await new Promise((r) => setTimeout(r, 1100));
const ts = now();
const updMsg = enc(`${A.contactIdB58}:${SELF}:${ts}`);
const upd = { contactId: A.contactIdB58, relayDomain: SELF, timestamp: ts, sig: b64encode(ed25519.sign(updMsg, A.signPrivKey)),
              sig2: signRequestPQ(deriveMlDsaKeypair(A.signPrivKey).mlDsaSecretKey, 'identity-update', updMsg), ...claimAt(A, SELF, ts) };
ok(await post('/api/identity/update', upd) === 200 && (h = await home(A.contactIdB58)).relayDomain === SELF && h.homeTs === ts, '/api/identity/update carries a signed claim too');
const oldUpdClaim = claimAt(A, 'newhome.example', moved.homeTs);
await post('/api/identity', regBody(A, oldUpdClaim));
ok((await home(A.contactIdB58)).relayDomain === SELF, '  …and the claim it replaced cannot be replayed back');

console.log('\n[4] older clients (no claim) keep working');
const B = deriveAgentIdentity(randomBytes(32));
ok(await post('/api/identity', regBody(B, { relayDomain: 'legacyhome.example' })) === 200 && (await home(B.contactIdB58)).relayDomain === 'legacyhome.example',
   'an unsigned claim still fills in an unknown home');
ok(!(await home(B.contactIdB58)).homeSig, '  …and is served as unsigned');

if (process.env.RESTART_CMD) {
    console.log('\n[5] restart');
    execSync(process.env.RESTART_CMD, { stdio: 'ignore' });
    for (let i = 0; i < 60; i++) { try { if ((await fetch(`${BASE}/api/relay/info`)).ok) break; } catch {} await new Promise((r) => setTimeout(r, 500)); }
    h = await home(A.contactIdB58);
    ok(h.relayDomain === SELF && h.homeSig && h.homeTs === ts, 'the claim survives a restart');
    await post('/api/identity', stripped);
    ok((await home(A.contactIdB58)).relayDomain === SELF, '  …and still blocks the stripped replay');
}
console.log(`\n${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
