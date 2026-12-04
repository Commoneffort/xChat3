/**
 * xchat-call-e2ee-worker.js — per-frame encryption for call media (audio, video, screen).
 *
 * Runs as the worker behind RTCRtpScriptTransform. Every encoded frame leaving an
 * RTCRtpSender is AES-256-GCM encrypted under a key from an ephemeral ML-KEM-768 exchange
 * carried in hybrid-signed call signals (see deriveCallMediaKeys). DTLS-SRTP still wraps
 * the result, but it is no longer what keeps the media confidential: recorded SRTP traffic
 * stays unreadable even after its classical ECDHE handshake is broken.
 *
 * Lifecycle, per peer connection (`id`):
 *   pending → transforms are attached BEFORE negotiation (Chrome only routes a sender's
 *             frames through a transform that exists when its encoder starts), so frames
 *             arrive before keys exist. They are DROPPED: nothing leaves in the clear
 *             while the exchange is in flight.
 *   keys    → encrypt / decrypt.
 *   clear   → the peer provably does not support frame encryption (no exchange in its
 *             signed offer/answer). Frames pass through; the page warns the user.
 *
 * Screen sharing needs nothing extra: replaceTrack() swaps the track on an EXISTING sender,
 * and the transform belongs to the sender, not the track.
 *
 * Frame layout:  [hdr (n bytes, clear)] [AES-GCM ciphertext + 16-byte tag] [12-byte IV] [n] [0xE2]
 * The first n bytes stay readable because the RTP packetiser/depacketiser reads them (VP8
 * keyframe 10, delta 3; Opus TOC 1). They are authenticated as AAD, so they cannot be
 * altered — only frame type/size is visible, which SRTP already reveals via packet sizes.
 * IVs are 96-bit random per frame: no counter state to keep consistent across senders that
 * share a key, and at ~80 frames/s the 2^32 random-IV bound is more than a year of calling.
 */
'use strict';

const MAGIC = 0xE2;
const IV_LEN = 12;
const TAG_LEN = 16;

/** id → { state: 'keys'|'clear', send?: Promise<CryptoKey>, recv?: Promise<CryptoKey> } */
const conns = new Map();

const importKey = (raw, usage) => crypto.subtle.importKey('raw', raw, 'AES-GCM', false, [usage]);

self.onmessage = ({ data }) => {
    if (!data || typeof data.id !== 'string') return;
    if (data.type === 'keys') {
        conns.set(data.id, { state: 'keys', send: importKey(data.send, 'encrypt'), recv: importKey(data.recv, 'decrypt') });
    } else if (data.type === 'clear') {
        conns.set(data.id, { state: 'clear' });
    } else if (data.type === 'close') {
        conns.delete(data.id);
    }
};

function clearHeaderLen(kind, frame) {
    if (kind === 'audio') return 1;
    return frame.type === 'key' ? 10 : 3;
}

const failCounts = new Map();
function reportFailure(label) {
    const n = (failCounts.get(label) || 0) + 1;
    failCounts.set(label, n);
    // Tell the page once early, then rarely — enough to warn the user, not a message storm.
    if (n === 25 || n % 500 === 0) self.postMessage({ type: 'decrypt-failures', label, count: n });
}

function aadFor(hdr, n) {
    const aad = new Uint8Array(n + 1);
    aad.set(hdr, 0);
    aad[n] = MAGIC;
    return aad;
}

async function encryptFrame(frame, data, key, kind) {
    const n = Math.min(clearHeaderLen(kind, frame), data.length);
    const hdr = data.subarray(0, n);
    const iv = crypto.getRandomValues(new Uint8Array(IV_LEN));
    const ct = new Uint8Array(await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv, additionalData: aadFor(hdr, n) }, key, data.subarray(n)));
    const out = new Uint8Array(n + ct.length + IV_LEN + 2);
    out.set(hdr, 0);
    out.set(ct, n);
    out.set(iv, n + ct.length);
    out[out.length - 2] = n;
    out[out.length - 1] = MAGIC;
    frame.data = out.buffer;
}

/** @returns {Promise<boolean>} false = not a valid frame under this key (drop it). */
async function decryptFrame(frame, data, key) {
    if (data.length < TAG_LEN + IV_LEN + 2 || data[data.length - 1] !== MAGIC) return false;
    const n = data[data.length - 2];
    if (n > data.length - (TAG_LEN + IV_LEN + 2)) return false;
    const hdr = data.subarray(0, n);
    const iv = data.subarray(data.length - 2 - IV_LEN, data.length - 2);
    const ct = data.subarray(n, data.length - 2 - IV_LEN);
    let pt;
    try {
        pt = new Uint8Array(await crypto.subtle.decrypt(
            { name: 'AES-GCM', iv, additionalData: aadFor(hdr, n) }, key, ct));
    } catch { return false; }
    const out = new Uint8Array(n + pt.length);
    out.set(hdr, 0);
    out.set(pt, n);
    frame.data = out.buffer;
    return true;
}

function makeTransform({ dir, kind, id, label }) {
    let reportedOk = false;
    return new TransformStream({
        async transform(frame, controller) {
            const c = conns.get(id);
            if (!c) return;                                   // pending: drop, never send clear
            if (c.state === 'clear') { controller.enqueue(frame); return; }
            const data = new Uint8Array(frame.data);
            if (data.length === 0) { controller.enqueue(frame); return; }
            if (dir === 'send') {
                await encryptFrame(frame, data, await c.send, kind);
                controller.enqueue(frame);
                return;
            }
            // Anything that is not a valid frame under the agreed key is DROPPED, never
            // handed to the decoder: neither the peer nor a relay can inject clear media.
            if (!(await decryptFrame(frame, data, await c.recv))) { reportFailure(label); return; }
            controller.enqueue(frame);
            if (!reportedOk) { reportedOk = true; self.postMessage({ type: 'decrypt-ok', id, label, kind }); }
        },
    });
}

self.onrtctransform = (event) => {
    const t = event.transformer;
    t.readable.pipeThrough(makeTransform(t.options)).pipeTo(t.writable)
        .catch((e) => self.postMessage({ type: 'transform-error', dir: t.options?.dir, label: t.options?.label,
                                         error: String(e?.message || e) }));
};
