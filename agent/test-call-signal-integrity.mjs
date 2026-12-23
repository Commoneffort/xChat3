/**
 * test-call-signal-integrity.mjs — call-signal tampering, end to end.
 *
 * THE VULNERABILITY THIS CLOSES: `/api/signal` signed only `from:to:timestamp`, so the
 * signal PAYLOAD was unauthenticated, and the relay never forwarded the signature to the
 * recipient at all. WebRTC media is DTLS-SRTP encrypted, but the DTLS FINGERPRINT travels
 * inside the SDP — so a relay able to rewrite unauthenticated SDP substitutes its own
 * fingerprint and becomes a silent man-in-the-middle on the call's audio and video.
 *
 * The fix is `sigV2`, which covers SHA-256 of the exact payload and is forwarded to the
 * recipient so THEY verify it against a locally pinned, on-chain-checked key. Relay-side
 * verification proves nothing against the relay itself; only the end-to-end check does.
 *
 * Verifies both halves: the relay rejects a bad v2, and the recipient-side check catches
 * a payload swapped by a relay that never validated it in the first place.
 *
 * Live-relay section needs: BASE=<url> node agent/test-call-signal-integrity.mjs
 * Runs the offline crypto half regardless.
 */
import { ed25519 } from '@noble/curves/ed25519';
import { createHash } from 'crypto';
import { deriveIdentity, signRaw, verifyRaw, b64encode }
    from '../webapp/public/xchat-pq-crypto.js';

let pass = 0, fail = 0;
const t = (n, c, extra = '') => { c ? (pass++, console.log('  ✓', n, extra)) : (fail++, console.log('  ✗', n, extra)); };
const enc = (s) => new TextEncoder().encode(s);
const sha256Hex = (s) => createHash('sha256').update(s, 'utf8').digest('hex');

const alice = deriveIdentity(new Uint8Array(64).fill(11));
const mallory = deriveIdentity(new Uint8Array(64).fill(66));
const BOB = 'BobContactId1111111111111111111111111111111';

// Exactly what sendSignal builds.
const buildV2 = (from, to, ts, wireText, priv) =>
    b64encode(signRaw(priv, enc(`call-signal-v2:${from}:${to}:${ts}:${sha256Hex(wireText)}`)));
// Exactly what verifyIncomingSignal checks.
const checkV2 = (from, to, ts, wireText, sigB64, pub) =>
    verifyRaw(pub, enc(`call-signal-v2:${from}:${to}:${ts}:${sha256Hex(wireText)}`),
        Uint8Array.from(atob(sigB64), (c) => c.charCodeAt(0)));

const HONEST_SDP = '__CALL__:{"type":"call-offer","sdp":"v=0\\r\\na=fingerprint:sha-256 AA:BB:CC"}';
const MITM_SDP = '__CALL__:{"type":"call-offer","sdp":"v=0\\r\\na=fingerprint:sha-256 EV:IL:99"}';

console.log('\n[1] verifyRaw basics');
{
    const m = enc('hello');
    const sig = signRaw(alice.signPrivKey, m);
    t('valid signature verifies', verifyRaw(alice.signPubKey, m, sig));
    t('wrong key rejected', !verifyRaw(mallory.signPubKey, m, sig));
    t('altered message rejected', !verifyRaw(alice.signPubKey, enc('hello!'), sig));
    t('truncated signature rejected without throwing', verifyRaw(alice.signPubKey, m, sig.slice(0, 30)) === false);
    t('wrong-length key rejected without throwing', verifyRaw(alice.signPubKey.slice(0, 10), m, sig) === false);
    t('garbage rejected without throwing', verifyRaw(null, m, null) === false);
}

console.log('\n[2] The MITM: relay rewrites the SDP fingerprint');
{
    const ts = Math.floor(Date.now() / 1000);
    const sig = buildV2(alice.contactIdB58, BOB, ts, HONEST_SDP, alice.signPrivKey);
    t('honest signal verifies', checkV2(alice.contactIdB58, BOB, ts, HONEST_SDP, sig, alice.signPubKey));
    t('SWAPPED DTLS fingerprint is CAUGHT',
        !checkV2(alice.contactIdB58, BOB, ts, MITM_SDP, sig, alice.signPubKey));
    t('relay cannot re-sign it (has no private key)',
        !checkV2(alice.contactIdB58, BOB, ts, MITM_SDP,
            buildV2(alice.contactIdB58, BOB, ts, MITM_SDP, mallory.signPrivKey), alice.signPubKey));
}

console.log('\n[3] Binding covers sender, recipient and time — not just the body');
{
    const ts = Math.floor(Date.now() / 1000);
    const sig = buildV2(alice.contactIdB58, BOB, ts, HONEST_SDP, alice.signPrivKey);
    t('replay to a DIFFERENT recipient fails',
        !checkV2(alice.contactIdB58, 'CarolContactId111111111111111111111111111', ts, HONEST_SDP, sig, alice.signPubKey));
    t('claiming a different sender fails',
        !checkV2(mallory.contactIdB58, BOB, ts, HONEST_SDP, sig, alice.signPubKey));
    t('altered timestamp fails', !checkV2(alice.contactIdB58, BOB, ts + 1, HONEST_SDP, sig, alice.signPubKey));
    t('v1 signature cannot stand in for v2',
        !checkV2(alice.contactIdB58, BOB, ts, HONEST_SDP,
            b64encode(signRaw(alice.signPrivKey, enc(`call-signal:${alice.contactIdB58}:${BOB}:${ts}`))),
            alice.signPubKey));
}

console.log('\n[3b] Anti-downgrade by pinning (relay strips sigV2)');
{
    // Lift the real pinning helpers out of xchat-calls.js rather than re-implementing them.
    const { readFileSync } = await import('fs');
    const src = readFileSync(new URL('../webapp/public/xchat-calls.js', import.meta.url), 'utf8');
    const store = new Map();
    globalThis.localStorage = {
        getItem: (k) => (store.has(k) ? store.get(k) : null),
        setItem: (k, v) => store.set(k, String(v)),
    };
    const cut = (name) => {
        const i = src.indexOf(`function ${name}`);
        let d = 0; const j = src.indexOf('{', i);
        for (let k = j; k < src.length; k++) {
            if (src[k] === '{') d++;
            else if (src[k] === '}' && --d === 0) return src.slice(i, k + 1);
        }
    };
    const key = src.match(/const SIGNED_CALLERS_KEY = '[^']+';/)[0];
    const api = new Function('localStorage', `${key}\nlet _signedCallers=null;\n`
        + `${cut('_loadSignedCallers')}\n${cut('peerHasSignedBefore')}\n${cut('rememberPeerSigned')}\n`
        + 'return {peerHasSignedBefore, rememberPeerSigned};')(globalThis.localStorage);

    t('an unknown peer is not yet pinned', api.peerHasSignedBefore('PeerA') === false);
    api.rememberPeerSigned('PeerA');
    t('pinned after one verified signed signal', api.peerHasSignedBefore('PeerA') === true);
    t('pin persists across a reload', (() => {
        const again = new Function('localStorage', `${key}\nlet _signedCallers=null;\n`
            + `${cut('_loadSignedCallers')}\n${cut('peerHasSignedBefore')}\n`
            + 'return {peerHasSignedBefore};')(globalThis.localStorage);
        return again.peerHasSignedBefore('PeerA') === true;
    })());
    t('other peers are unaffected', api.peerHasSignedBefore('PeerB') === false);
    t('pinning is idempotent', (() => { api.rememberPeerSigned('PeerA'); 
        return JSON.parse(store.get('xchat-signed-callers')).filter((x) => x === 'PeerA').length === 1; })());
}

if (process.env.BASE) {
    console.log('\n[4] Live relay: rejects a v2 that does not match the payload');
    const BASE = process.env.BASE;
    const { deriveMlDsaKeypair, signRegistrationPQ } = await import('../webapp/public/xchat-pq-crypto.js');
    const id = { ...alice, mlKemPubKeyB64: b64encode(alice.mlKemPubKey), signPubKeyB64: b64encode(alice.signPubKey) };
    const { mlDsaPubKey, mlDsaSecretKey } = deriveMlDsaKeypair(id.signPrivKey);
    const pq = b64encode(mlDsaPubKey);
    const three = enc(`${id.contactIdB58}:${id.mlKemPubKeyB64}:${id.signPubKeyB64}`);
    const ext = enc(`${id.contactIdB58}:${id.mlKemPubKeyB64}:${id.signPubKeyB64}:${pq}`);
    await fetch(`${BASE}/api/identity`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            contactId: id.contactIdB58, mlKemPubKey: id.mlKemPubKeyB64, signPubKey: id.signPubKeyB64,
            sig: b64encode(ed25519.sign(three, id.signPrivKey)), mlDsaPubKey: pq,
            mlDsaBindSig: b64encode(ed25519.sign(ext, id.signPrivKey)),
            mlDsaSig: signRegistrationPQ(mlDsaSecretKey, ext), relayDomain: 'relay.example.com',
        }),
    });
    const post = async (body) => {
        const r = await fetch(`${BASE}/api/signal`, {
            method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
        });
        return { status: r.status, body: await r.json().catch(() => null) };
    };
    const ts = Math.floor(Date.now() / 1000);
    const mk = (text, v2text) => ({
        from: id.contactIdB58, to: BOB, timestamp: ts,
        signal: { type: 'call-offer', callId: 'c1', text },
        sig: b64encode(signRaw(id.signPrivKey, enc(`call-signal:${id.contactIdB58}:${BOB}:${ts}`))),
        sigV2: buildV2(id.contactIdB58, BOB, ts, v2text ?? text, id.signPrivKey),
    });
    const good = await post(mk(HONEST_SDP));
    t('honest signal accepted', good.status === 200, `(${good.status})`);
    const tampered = await post(mk(MITM_SDP, HONEST_SDP));   // body swapped, sig still for the honest body
    t('relay REJECTS a payload/signature mismatch', tampered.status === 401,
        `(${tampered.status} ${tampered.body?.error || ''})`);
    const noV2 = await post({ ...mk(HONEST_SDP), sigV2: undefined });
    t('signal without v2 still accepted (rollout compatibility)', noV2.status === 200, `(${noV2.status})`);
} else {
    console.log('\n[4] Live relay section skipped (set BASE=<url> to run it)');
}

// ── [5] Post-quantum call-signal attestation ─────────────────────────────────
// Call setup was the last authentication path still on Ed25519 alone, and forging a signal
// is a media MITM: the DTLS fingerprint travels inside the SDP.
{
    console.log('\n[5] ML-DSA call-signal attestation');
    const { deriveMlDsaKeypair, signRawPQ, verifyRawPQ, signContentPQ, verifyContentPQ }
        = await import('../webapp/public/xchat-pq-crypto.js');
    const nodeCrypto = (await import('crypto')).default;
    const { readFileSync: rf } = await import('fs');

    const priv = new Uint8Array(nodeCrypto.randomBytes(32));
    const { mlDsaPubKey, mlDsaSecretKey } = deriveMlDsaKeypair(priv);
    const msg = new TextEncoder().encode('call-signal-v2:alice:bob:1754500000:abcd');
    const sig = signRawPQ(mlDsaSecretKey, msg);

    t('a call signal can be ML-DSA signed', typeof sig === 'string' && sig.length > 100);
    t('  ...and it verifies', verifyRawPQ(mlDsaPubKey, msg, sig));
    t('a tampered payload breaks it',
      !verifyRawPQ(mlDsaPubKey, new TextEncoder().encode('call-signal-v2:alice:bob:1754500000:BEEF'), sig));
    t('another identity cannot verify as us',
      !verifyRawPQ(deriveMlDsaKeypair(new Uint8Array(nodeCrypto.randomBytes(32))).mlDsaPubKey, msg, sig));
    t('a garbage signature is rejected rather than thrown on', !verifyRawPQ(mlDsaPubKey, msg, 'not-base64!!'));

    const bind = new Uint8Array(32).fill(3);
    t('a message signature does not verify as a call signal',
      !verifyRawPQ(mlDsaPubKey, msg, signContentPQ(mlDsaSecretKey, 'hi', 1, bind)));
    t('a call-signal signature does not verify as a message',
      !verifyContentPQ(mlDsaPubKey, sig, 'hi', 1, bind));

    const calls = rf(new URL('../webapp/public/xchat-calls.js', import.meta.url), 'utf8');
    t('the sender attaches sigV3', /sigV3 = await window\.xchat\?\.signNoncePQ/.test(calls));
    t('  ...over the SAME payload-bound message as sigV2', /const v2Msg = enc\.encode\(/.test(calls));
    t('the recipient verifies it', /verifyPeerSignalPQ/.test(calls));
    // Section [6] proves the BEHAVIOUR by execution. Source checks for the December 2026
    // post-quantum rule: once the peer's ML-DSA key is KNOWN (vetted against the on-chain
    // v2 commitment), a missing or invalid ML-DSA signature is refused on every signal.
    // The older rule tolerated a bad PQ signature from any peer this device had not yet seen
    // sign, which on a fresh device meant every peer -- that leniency is gone by design.
    const pqGate = calls.slice(calls.indexOf("const knowsPqKey"), calls.indexOf("if (res === 'no-key')"));
    t('the PQ gate exists', pqGate.length > 0);
    t('  ...keys on the KNOWN ML-DSA key, with the device pin as an extra signal',
      /if \(knowsPqKey \|\| peerHasSignedPQBefore\(fromAddress\)\)/.test(pqGate));
    t('  ...and refuses inside that branch',
      /if \(knowsPqKey[^{]*\{[\s\S]*?return false;/.test(pqGate));
    t('anti-downgrade: a peer that signed PQ before cannot revert to unsigned',
      /peerHasSignedPQBefore\(fromAddress\)\)\s*\{[\s\S]{0,600}return false/.test(pqGate));
    t('the PQ pin is stored separately from the Ed25519 pin', /xchat-signed-callers-pq/.test(calls));

    const server = rf(new URL('../webapp/server.js', import.meta.url), 'utf8');
    t('the relay forwards sigV3 (the end-to-end check is the one that matters)',
      /call_signal', from, signal, sigV2, sigV3, timestamp/.test(server));
}

// ── [6] verifyIncomingSignal, EXECUTED ───────────────────────────────────────
// Section [5] asserts on source text. That is not enough and it cost a real outage: the
// PQ block referenced a `bytes` binding scoped inside the try above it, so every incoming
// signal threw ReferenceError, verifyIncomingSignal rejected, the caller's await never
// produced a verdict, and ALL call signals were dropped — calls simply never connected.
// Every regex in [5] still passed. So this section RUNS the real function.
{
    console.log('\n[6] verifyIncomingSignal executed against stubbed peers');
    const nodeCrypto = (await import('crypto')).default;
    const { readFileSync: rf } = await import('fs');
    const callsSrc = rf(new URL('../webapp/public/xchat-calls.js', import.meta.url), 'utf8');

    const lift = (name) => {
        let i = callsSrc.indexOf(`function ${name}(`);
        if (i === -1) throw new Error(`not found: ${name}`);
        if (callsSrc.slice(Math.max(0, i - 6), i) === 'async ') i -= 6;
        const open = callsSrc.indexOf('(', i);
        let d = 0, j = -1;
        for (let k = open; k < callsSrc.length; k++) {
            if (callsSrc[k] === '(') d++;
            else if (callsSrc[k] === ')' && --d === 0) { j = callsSrc.indexOf('{', k); break; }
        }
        d = 0;
        for (let k = j; k < callsSrc.length; k++) {
            if (callsSrc[k] === '{') d++;
            else if (callsSrc[k] === '}' && --d === 0) return callsSrc.slice(i, k + 1);
        }
        throw new Error('unbalanced');
    };

    const store = new Map();
    const fakeLocalStorage = { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, v) };
    let toasts = [];
    const AsyncFn = Object.getPrototypeOf(async function () {}).constructor;
    const build = (edRes, pqRes) => new AsyncFn(
        'window', 'localStorage', 'console', 'showCallToast', 'sha256Hex',
        `${lift('peerHasSignedPQBefore')}\n${lift('rememberPeerSignedPQ')}
         ${lift('_loadSignedCallers')}\nlet _signedCallers = null;
         ${lift('peerHasSignedBefore')}\n${lift('rememberPeerSigned')}
         const SIGNED_CALLERS_KEY='xchat-signed-callers';
         const SIGNED_CALLERS_PQ_KEY='xchat-signed-callers-pq';
         let _signedCallersPQ = null;
         ${lift('verifyIncomingSignal')}
         return verifyIncomingSignal;`)(
        { xchat: { getMyContactId: () => 'me', verifyPeerSignal: () => edRes, verifyPeerSignalPQ: () => pqRes } },
        fakeLocalStorage, { warn() {}, error() {}, log() {} }, (m) => toasts.push(m),
        async (x) => nodeCrypto.createHash('sha256').update(x).digest('hex'));

    const now = () => Math.floor(Date.now() / 1000);
    const SDP = 'XCHAT_CALL:{"type":"offer","sdp":"v=0"}';

    let threw = null, accepted = null;
    try { accepted = await (await build('ok', 'ok'))('peerA', SDP, 'sigv2', now(), 'sigv3'); }
    catch (e) { threw = e; }
    t('a fully signed signal does not throw', !threw, threw ? String(threw.message) : '');
    t('  ...and is accepted', accepted === true);

    t('a valid Ed25519 signal with no sigV3 still works (partial upgrade)',
      await (await build('ok', 'no-key'))('peerB', SDP, 'sigv2', now(), undefined) === true);

    // A PQ signature that does not verify is only evidence of tampering AFTER the peer has
    // produced a valid one. Before that it is version skew, and refusing makes every call
    // to an un-upgraded contact fail with a security error they cannot act on.
    t('an unverifiable PQ signature from a never-PQ-signed peer is TOLERATED',
      await (await build('ok', 'bad'))('peerC', SDP, 'sigv2', now(), 'sigv3') === true);

    toasts = [];
    const pinned = await build('ok', 'ok');
    t('a peer that signs PQ correctly is pinned',
      await pinned('peerC2', SDP, 'sigv2', now(), 'sigv3') === true);
    t('  ...and a LATER bad PQ signature from them is refused as tampering',
      await (await build('ok', 'bad'))('peerC2', SDP, 'sigv2', now(), 'sigv3') === false);
    t('  ...with a reason the user sees', toasts.some((m) => /post-quantum/i.test(m)));

    t('a PQ-signed peer is pinned',
      await (await build('ok', 'ok'))('peerD', SDP, 'sigv2', now(), 'sigv3') === true);
    t('  ...and a later UNSIGNED SDP from them is refused (anti-downgrade)',
      await (await build('ok', 'no-key'))('peerD', SDP, 'sigv2', now(), undefined) === false);

    t('a tampered payload is still refused by the Ed25519 layer',
      await (await build('bad', 'ok'))('peerE', SDP, 'sigv2', now(), 'sigv3') === false);
    t('a stale timestamp is refused',
      await (await build('ok', 'ok'))('peerF', SDP, 'sigv2', now() - 600, 'sigv3') === false);

    // `from` is not authenticated by /api/relay, so an unsigned signal can claim to be anyone.
    const HANGUP = 'XCHAT_CALL:{"type":"call-end","callId":"c1"}';
    t('an UNSIGNED SDP from a never-seen peer is refused (caller-ID spoof / first-call MITM)',
      await (await build('ok', 'ok'))('peerG', SDP, null, now(), null) === false);
    t('an UNSIGNED non-SDP signal (hang-up, invite, ICE) is refused',
      await (await build('ok', 'ok'))('peerH', HANGUP, null, now(), null) === false);
    t('a signal from someone who is not a contact (no key to check) is refused',
      await (await build('no-key', 'no-key'))('stranger', SDP, 'sigv2', now(), 'sigv3') === false);
}

// ── [7] the window.xchat bridge, end to end ──────────────────────────────────
// Sections [5] and [6] both missed a live outage: signNoncePQ wrapped signRawPQ's ALREADY
// base64 output in b64encode again, so the verifier's single b64decode produced base64
// text instead of a 3309-byte signature and every legitimate peer was refused with
// "ML-DSA signature FAILED". [5] matched source text; [6] stubbed the bridge out entirely.
// Testing a primitive in isolation says nothing about the wiring around it — so this
// section signs exactly the way the app signs and verifies exactly the way it verifies.
{
    console.log('\n[7] sign -> verify through the real bridge functions');
    const { readFileSync: rf } = await import('fs');
    const nodeCrypto = (await import('crypto')).default;
    const appSrc = rf(new URL('../webapp/public/xchat.js', import.meta.url), 'utf8');
    const cryptoMod = await import('../webapp/public/xchat-pq-crypto.js');

    // Lift the two bridge methods verbatim from their object literal.
    const lift = (name) => {
        const i = appSrc.indexOf(`${name}(`);
        if (i === -1) throw new Error(`not found: ${name}`);
        const j = appSrc.indexOf('{', i);
        let d = 0;
        for (let k = j; k < appSrc.length; k++) {
            if (appSrc[k] === '{') d++;
            else if (appSrc[k] === '}' && --d === 0) return appSrc.slice(j + 1, k);
        }
        throw new Error('unbalanced');
    };

    const signPrivKey = new Uint8Array(nodeCrypto.randomBytes(32));
    const { mlDsaPubKey } = cryptoMod.deriveMlDsaKeypair(signPrivKey);
    const state = { pqIdentity: { signPrivKey }, contacts: new Map([['peer', { mlDsaPubKey }]]) };

    const AsyncFn = Object.getPrototypeOf(async function () {}).constructor;
    const doSign = new AsyncFn('state', 'deriveMlDsaKeypair', 'signRawPQ', 'b64encode', 'bytes',
        lift('async signNoncePQ'))
        .bind(null, state, cryptoMod.deriveMlDsaKeypair, cryptoMod.signRawPQ, cryptoMod.b64encode);
    const doVerify = new Function('state', 'safeMlDsaPub', 'verifyRawPQ', 'fromContactId', 'messageBytes', 'sigB64',
        lift('verifyPeerSignalPQ'))
        .bind(null, state, (v) => v, cryptoMod.verifyRawPQ);

    const msg = new TextEncoder().encode('call-signal-v2:alice:bob:1754500000:deadbeef');
    const sig = await doSign(msg);

    t('the bridge produces a single-encoded 3309-byte signature',
      cryptoMod.b64decode(sig).length === 3309, `${cryptoMod.b64decode(sig).length} bytes`);
    t('sign -> verify round-trips through the bridge', doVerify('peer', msg, sig) === 'ok');
    t('a tampered message is refused',
      doVerify('peer', new TextEncoder().encode('call-signal-v2:alice:bob:1754500000:BEEF'), sig) === 'bad');
    t('an unknown peer reports no-key rather than failing closed on a real one',
      doVerify('stranger', msg, sig) === 'no-key');
}

console.log(`\n${pass} passed, ${fail} failed\n`);
process.exit(fail ? 1 : 0);
