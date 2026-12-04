/**
 * test-call-media-e2ee.mjs — post-quantum frame encryption for calls (audio, video, screen).
 *
 * Offline. Runs the REAL worker (webapp/public/xchat-call-e2ee-worker.js) against simulated
 * encoded frames, the REAL key exchange from xchat-pq-crypto.js, and checks the ordering
 * rules in xchat-calls.js that were found by running in Chromium (not by reading):
 *   - a sender transform attached after the encoder starts is BYPASSED (frames go out clear),
 *     so every connection is armed after addTrack and before the offer/answer is applied;
 *   - frames are DROPPED while keys are pending, never sent in the clear.
 * Full media path verified separately in headless Chromium (two RTCPeerConnections, fake
 * camera/mic, replaceTrack screen share).
 */
import { readFileSync } from 'fs';
import { webcrypto } from 'crypto';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { callKemKeygen, deriveCallMediaKeys, CALL_KEX_PUB_LEN, CALL_KEX_CT_LEN }
    from '../webapp/public/xchat-pq-crypto.js';

let pass = 0, fail = 0;
const ok = (label, cond, extra = '') => {
    if (cond) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${label}`); }
    else      { fail++; console.log(`  \x1b[31m✗ ${label}\x1b[0m ${extra}`); }
};
const eq = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);

// ── load the real worker with a fake `self` ───────────────────────────────────
const workerSrc = readFileSync(new URL('../webapp/public/xchat-call-e2ee-worker.js', import.meta.url), 'utf8');
const posted = [];
const self = { postMessage: (m) => posted.push(m) };
new Function('self', 'crypto', workerSrc)(self, webcrypto);
const send = (msg) => self.onmessage({ data: msg });

/** Push frames through one transform the way RTCRtpScriptTransform does; collect output. */
async function run(options, frames) {
    const out = [];
    const readable = new ReadableStream({ start(c) { frames.forEach((f) => c.enqueue(f)); c.close(); } });
    const writable = new WritableStream({ write(f) { out.push(f); } });
    self.onrtctransform({ transformer: { options, readable, writable } });
    await new Promise((r) => setTimeout(r, 50));
    for (let i = 0; i < 40 && out.length === 0 && frames.length && options.__expect !== 0; i++) await new Promise((r) => setTimeout(r, 10));
    return out;
}
const frame = (bytes, type) => ({ data: new Uint8Array(bytes).buffer, ...(type ? { type } : {}) });
const bytes = (f) => new Uint8Array(f.data);
const rnd = (n) => webcrypto.getRandomValues(new Uint8Array(n));

console.log('\n[1] key exchange');
const { publicKey, secretKey } = callKemKeygen();
const { cipherText: kemCt, sharedSecret: ssA } = ml_kem768.encapsulate(publicKey);
const ssO = ml_kem768.decapsulate(kemCt, secretKey);
const kA = deriveCallMediaKeys(ssA, publicKey, kemCt, 'call-1', 'alice', 'bob');
const kO = deriveCallMediaKeys(ssO, publicKey, kemCt, 'call-1', 'alice', 'bob');
ok('ML-KEM-768 sizes match the wire constants', publicKey.length === CALL_KEX_PUB_LEN && kemCt.length === CALL_KEX_CT_LEN);
ok('offerer and answerer derive the same keys', eq(kA.offererToAnswerer, kO.offererToAnswerer) && eq(kA.answererToOfferer, kO.answererToOfferer));
ok('the two directions use different keys', !eq(kA.offererToAnswerer, kA.answererToOfferer));
ok('keys are bound to the call id', !eq(deriveCallMediaKeys(ssA, publicKey, kemCt, 'call-2', 'alice', 'bob').offererToAnswerer, kA.offererToAnswerer));
ok('keys are bound to who offered (roles cannot be swapped)',
   !eq(deriveCallMediaKeys(ssA, publicKey, kemCt, 'call-1', 'bob', 'alice').offererToAnswerer, kA.offererToAnswerer));
ok('every exchange is fresh (two keygens never share a key)', !eq(callKemKeygen().publicKey, publicKey));
let threw = false; try { deriveCallMediaKeys(ssA, publicKey.slice(1), kemCt, 'c', 'a', 'b'); } catch { threw = true; }
ok('malformed KEM values are refused', threw);

console.log('\n[2] frame encryption round trip');
const KEY = kA.offererToAnswerer;
send({ type: 'keys', id: 'c1', send: KEY, recv: KEY });
const video = [frame([0x10, 1, 2, 3, 4, 5, 6, 7, 8, 9, ...rnd(400)], 'key'), frame([0x31, 1, 2, ...rnd(200)], 'delta')];
const audio = [frame([0xFC, ...rnd(60)])];
const encV = await run({ dir: 'send', kind: 'video', id: 'c1', label: 'x' }, video.map((f) => ({ ...f, data: f.data.slice(0) })));
const encA = await run({ dir: 'send', kind: 'audio', id: 'c1', label: 'x' }, audio.map((f) => ({ ...f, data: f.data.slice(0) })));
ok('video frames are encrypted (payload changed, header kept)',
   encV.length === 2 && !eq(bytes(encV[0]).slice(10, 40), bytes(video[0]).slice(10, 40)) && eq(bytes(encV[0]).slice(0, 10), bytes(video[0]).slice(0, 10)));
ok('VP8 keyframe keeps 10 clear bytes, delta 3, Opus 1',
   bytes(encV[0]).at(-2) === 10 && bytes(encV[1]).at(-2) === 3 && bytes(encA[0]).at(-2) === 1);
ok('ciphertext carries tag + IV + trailer (30 bytes overhead)', bytes(encV[0]).length === bytes(video[0]).length + 30);
const decV = await run({ dir: 'recv', kind: 'video', id: 'c1', label: 'x' }, encV);
const decA = await run({ dir: 'recv', kind: 'audio', id: 'c1', label: 'x' }, encA);
ok('decrypts back to the exact original frames',
   decV.length === 2 && eq(bytes(decV[0]), bytes(video[0])) && eq(bytes(decV[1]), bytes(video[1])) && eq(bytes(decA[0]), bytes(audio[0])));
const encTwice = await run({ dir: 'send', kind: 'audio', id: 'c1', label: 'x' }, [frame(bytes(audio[0])), frame(bytes(audio[0]))]);
ok('identical frames encrypt differently (fresh IV per frame)', !eq(bytes(encTwice[0]), bytes(encTwice[1])));

console.log('\n[3] tampering and wrong keys are dropped, never decoded');
const tamperedHdr = new Uint8Array(bytes(encV[0])); tamperedHdr[2] ^= 1;    // clear header is AAD
const tamperedBody = new Uint8Array(bytes(encV[0])); tamperedBody[50] ^= 1;
const tamperedN = new Uint8Array(bytes(encV[0])); tamperedN[tamperedN.length - 2] = 3;
const tamperOut = await run({ dir: 'recv', kind: 'video', id: 'c1', label: 't', __expect: 0 },
    [frame(tamperedHdr, 'key'), frame(tamperedBody, 'key'), frame(tamperedN, 'key')]);
ok('altering the clear header, the body, or the header length → dropped', tamperOut.length === 0);
send({ type: 'keys', id: 'wrong', send: rnd(32), recv: rnd(32) });
ok('a different key → dropped', (await run({ dir: 'recv', kind: 'video', id: 'wrong', label: 'w', __expect: 0 }, [frame(bytes(encV[0]), 'key')])).length === 0);
ok('a CLEAR frame injected at a keyed receiver → dropped',
   (await run({ dir: 'recv', kind: 'video', id: 'c1', label: 'c', __expect: 0 }, [frame(bytes(video[0]), 'key')])).length === 0);
for (let i = 0; i < 30; i++) await run({ dir: 'recv', kind: 'audio', id: 'wrong', label: 'noisy', __expect: 0 }, [frame(bytes(encA[0]))]);
ok('repeated failures are reported to the page (so the user is warned)',
   posted.some((m) => m.type === 'decrypt-failures' && m.label === 'noisy'));

console.log('\n[4] lifecycle: pending, clear, close');
ok('PENDING sender sends nothing — never clear before keys',
   (await run({ dir: 'send', kind: 'video', id: 'never-keyed', label: 'p', __expect: 0 }, [frame(bytes(video[0]), 'key')])).length === 0);
ok('PENDING receiver decodes nothing',
   (await run({ dir: 'recv', kind: 'video', id: 'never-keyed', label: 'p', __expect: 0 }, [frame(bytes(video[0]), 'key')])).length === 0);
send({ type: 'clear', id: 'legacy' });
const leg = await run({ dir: 'send', kind: 'video', id: 'legacy', label: 'l' }, [frame(bytes(video[0]), 'key')]);
ok('clear mode (provably legacy peer) passes frames unchanged', leg.length === 1 && eq(bytes(leg[0]), bytes(video[0])));
send({ type: 'close', id: 'c1' });
ok('closing a connection forgets its keys (back to dropping)',
   (await run({ dir: 'send', kind: 'audio', id: 'c1', label: 'x', __expect: 0 }, [frame(bytes(audio[0]))])).length === 0);

console.log('\n[5] xchat-calls.js wiring (ordering rules found by running in Chromium)');
const calls = readFileSync(new URL('../webapp/public/xchat-calls.js', import.meta.url), 'utf8');
const body = (sig) => { const i = calls.indexOf(sig); if (i < 0) return ''; let d = 0, j = calls.indexOf('{', i);
    for (let k = j; k < calls.length; k++) { if (calls[k] === '{') d++; else if (calls[k] === '}' && --d === 0) return calls.slice(i, k + 1); } return ''; };
const before = (src, a, b) => { const i = src.indexOf(a), j = src.indexOf(b); return i >= 0 && j >= 0 && i < j; };
const startCall = body('window.startCall');
const answer = body('window.answerCall');
const ensureG = body('async function ensureGroupPeerConnection');
const offerG = body('async function initiateGroupOfferTo');
ok('1:1 caller arms before createOffer and sends mediaKex',
   before(startCall, 'armMediaE2ee(', 'createOffer(') && startCall.includes('mediaKex: callState.mediaKex.ephPub'));
ok('1:1 answerer arms BEFORE applying the offer (else the encoder bypasses the transform)',
   before(answer, 'armMediaE2ee(', "setRemoteDescription({ type: 'offer'"));
ok('1:1 answerer returns mediaKexCt only when encryption is on, otherwise goes clear',
   answer.includes('mediaKexCt: kexA.kemCt') && answer.includes('setMediaClear(callState.pc)'));
ok('group connections arm right after addTrack', before(ensureG, 'addTrack(', 'armMediaE2ee('));
ok('group offers arm before createOffer and carry mediaKex',
   before(offerG, 'armMediaE2ee(', 'createOffer(') && offerG.includes('mediaKex: entry.mediaKex.ephPub'));
ok('screen share in a voice call arms the new transceiver before renegotiating',
   before(body('async function startScreenShare'), 'armMediaE2ee(', 'createOffer('));
const outcome = body('function applyKexOutcome');
ok('unusable exchange from an encrypting peer stays BLOCKED, never falls back to clear',
   outcome.includes("return 'blocked'") && before(outcome, "setMediaClear(pc); return 'clear'", "return 'blocked'"));
ok('every pc.close() releases the worker keys',
   (calls.match(/\.pc\.close\(\)/g) || []).length === (calls.match(/releaseMediaE2ee\([^)]*\);\s*\n\s*[\w.]*pc\.close\(\)/g) || []).length);
const sw = readFileSync(new URL('../webapp/public/sw.js', import.meta.url), 'utf8');
ok('the worker is pinned by the service worker', sw.includes("'/xchat-call-e2ee-worker.js'"));
const bridge = readFileSync(new URL('../webapp/public/xchat.js', import.meta.url), 'utf8');
ok('ephemeral secret stays inside xchat.js (bridge returns only public values)',
   /callKexOffer\(\)[\s\S]{0,400}return \{ handle, ephPub/.test(bridge) && !/return \{[^}]*secretKey/.test(body('callKexOffer()')));

console.log(`\n${pass} passed, ${fail} failed`);
if (fail) process.exit(1);
