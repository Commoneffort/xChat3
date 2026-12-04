// xChat Voice & Video Calls
// Architecture: Theo (@xxen_bot) for xChat / X1 ecosystem
// Signaling: encrypted through existing X25519 SSE channel
// Media: WebRTC DTLS-SRTP (built-in E2E for media streams)
// STUN: Google public STUN + self-hosted TURN (coturn) via /api/turn-credentials —
// TURN kicks in when direct/STUN connectivity fails (symmetric NAT).
// ============================================================================

const CALL_SIGNAL_PREFIX = 'XCHAT_CALL:';
const CALL_STUN_SERVERS = [
    { urls: 'stun:stun.l.google.com:19302' },
    { urls: 'stun:stun1.l.google.com:19302' },
];

// ── Call IP-privacy modes ───────────────────────────────────────────────────
// 'balanced': prefer the self-hosted TURN (coturn also serves STUN), and contact Google's
//   public STUN ONLY when the relay has no TURN configured — so a TURN-equipped relay never
//   leaks the user's IP to Google during candidate gathering.
// 'relay': maximum privacy — iceTransportPolicy:'relay' forces ALL media through the self-hosted
//   TURN. Nobody on the call ever learns another participant's real IP (only the TURN server's),
//   and no STUN (Google or otherwise) is contacted at all. Requires the relay to have TURN configured.
//
// Default differs by call shape: a 1:1 call exposes your IP to exactly one other peer under
// 'balanced' (unchanged, still the default there). A GROUP call is a full mesh — every
// participant opens a direct RTCPeerConnection to every other one — so under 'balanced' your
// IP would be exposed to all N-1 peers, not one, scaling with group size. Since nobody has
// ever explicitly chosen a mode here before (no UI wires this up yet — see FAQ note), the
// auto default for a NEW/unset preference is 'relay' for group calls and 'balanced' for 1:1;
// an explicit choice via setCallPrivacyMode (once surfaced in UI) always wins for both.
function getCallPrivacyMode(isGroup = false) {
    let raw = null;
    try { raw = localStorage.getItem('xchat-call-privacy'); } catch { /* ignore */ }
    if (raw === 'relay' || raw === 'balanced') return raw; // explicit preference, either call type
    return isGroup ? 'relay' : 'balanced'; // no preference set — group-aware auto default
}
window.getCallPrivacyMode = getCallPrivacyMode;
window.setCallPrivacyMode = function (mode) {
    try { localStorage.setItem('xchat-call-privacy', mode === 'relay' ? 'relay' : 'balanced'); } catch (_) {}
};

// Derive a self-hosted STUN entry (stun:host:port) from the coturn TURN URLs so the browser
// can gather server-reflexive (public-IP) candidates WITHOUT contacting Google — coturn serves
// STUN on the same host:port as TURN. This keeps connectivity strong (host + srflx + relay
// candidates) while still never leaking the IP to a third party.
function _selfHostedStunFrom(turnServers) {
    const stunUrls = [];
    for (const s of turnServers) {
        const urls = Array.isArray(s.urls) ? s.urls : [s.urls];
        for (const u of urls) {
            const m = /^turns?:([^?]+)/.exec(u);
            if (m) { const stun = 'stun:' + m[1]; if (!stunUrls.includes(stun)) stunUrls.push(stun); }
        }
    }
    return stunUrls.length ? [{ urls: stunUrls }] : [];
}

// Build the RTCConfiguration for a new peer connection, honoring the privacy mode above.
// `isGroup` picks the right auto-default (see getCallPrivacyMode's doc comment) when the
// user hasn't set an explicit preference; it changes nothing when they have.
async function getIceConfig(isGroup = false) {
    const turn = await getTurnServers(); // self-hosted; [] if the relay has no TURN
    if (turn.length) {
        if (getCallPrivacyMode(isGroup) === 'relay') {
            // Max privacy: force media through the self-hosted TURN; hide every participant's IP.
            return { iceServers: turn, iceTransportPolicy: 'relay' };
        }
        // Balanced: self-hosted STUN (srflx) + self-hosted TURN (relay). No Google, full candidate
        // diversity — this is what keeps calls connecting reliably without a third-party STUN leak.
        return { iceServers: [..._selfHostedStunFrom(turn), ...turn] };
    }
    // Relay has no TURN configured. Relay-only mode is impossible; use public STUN so calls still
    // work (a relay operator who wants zero third-party STUN should configure coturn — see TURN_SECRET).
    if (getCallPrivacyMode(isGroup) === 'relay') {
        const msg = isGroup
            ? 'Relay-only calling needs a TURN server on this relay — group call IPs will be visible to other participants'
            : 'Relay-only calling needs a TURN server on this relay — using public STUN';
        try { window.showToast?.(msg, 'warning'); } catch (_) {}
    }
    return { iceServers: CALL_STUN_SERVERS };
}

// Cached TURN credentials from the connected relay's coturn instance (self-hosted —
// see /api/turn-credentials). Relays without TURN configured return { urls: [] },
// so calls simply fall back to STUN-only, same as before this existed.
let _turnServersCache = null; // { servers: [...], expiresAt }
async function getTurnServers() {
    if (_turnServersCache && Date.now() < _turnServersCache.expiresAt) return _turnServersCache.servers;
    try {
        // Credentials are issued only against a signed request from our registered identity
        // (the relay refuses anonymous callers — that made coturn a free relay for anyone).
        const contactId = window.xchat?.getMyContactId();
        if (!contactId) return [];
        const timestamp = Math.floor(Date.now() / 1000);
        const msg = new TextEncoder().encode(`turn-credentials:${contactId}:${timestamp}`);
        const sigBytes = await window.xchat.signNonce(msg);
        let sig2 = null;
        try { sig2 = window.xchat.signRequestPQ('turn-credentials', msg); } catch (_) {}
        const res = await fetch(`${window.API_BASE || ''}/api/turn-credentials`, {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ contactId, timestamp, sig: btoa(String.fromCharCode(...sigBytes)), sig2 }),
            signal: AbortSignal.timeout(5000),
        });
        if (!res.ok) return [];
        const { urls, username, credential, ttl } = await res.json();
        if (!Array.isArray(urls) || urls.length === 0) return [];
        const servers = [{ urls, username, credential }];
        // Refresh a bit before actual expiry to avoid using a stale credential mid-call.
        _turnServersCache = { servers, expiresAt: Date.now() + Math.max((ttl || 0) - 60, 60) * 1000 };
        return servers;
    } catch (_) {
        return [];
    }
}

// Call state machine
const callState = {
    status: 'idle',          // idle | outgoing | incoming | active
    peerId: null,            // wallet address of the other party
    peerName: null,          // display name
    isVideo: false,          // voice vs video
    localStream: null,       // MediaStream from getUserMedia
    remoteStream: null,      // MediaStream from peer
    pc: null,                // RTCPeerConnection
    callId: null,            // unique call identifier
    startTime: null,         // Date when call was connected
    timerInterval: null,     // setInterval for duration display
    ringtoneInterval: null,  // setInterval for ringtone
    muted: false,
    videoOff: false,
    speakerOff: false,
    _pendingIceCandidates: [], // ICE candidates received before PC is ready (callee ring phase)
};

// ============================================================================
// RINGTONE (Web Audio API — no external files needed)
// ============================================================================

let _audioCtx = null;

function getAudioCtx() {
    if (!_audioCtx || _audioCtx.state === 'closed') {
        _audioCtx = new (window.AudioContext || window.webkitAudioContext)();
    }
    // Browsers create the AudioContext 'suspended' until a user gesture, and it can also get
    // auto-suspended when the tab backgrounds. Without this resume(), an INCOMING ringtone was
    // silently scheduled into a suspended context and never actually made a sound — the "I need
    // a ring sound" report. resume() is a no-op if already running; the promise is ignored.
    if (_audioCtx.state === 'suspended') { _audioCtx.resume().catch(() => {}); }
    return _audioCtx;
}

// Prime/unlock the audio context on the user's first interaction so an incoming-call ringtone
// can play even before they've clicked anything call-related. Registered once at load.
function _installAudioUnlock() {
    const unlock = () => { try { getAudioCtx(); } catch (_) {} };
    for (const ev of ['click', 'touchstart', 'keydown']) {
        window.addEventListener(ev, unlock, { once: false, passive: true });
    }
}
try { _installAudioUnlock(); } catch (_) {}

function playRingtone(outgoing = false) {
    stopRingtone();
    // Outgoing: classic phone ring pattern (2 tones)
    // Incoming: single repeating tone
    const pattern = outgoing
        ? [{ f: 480, t: 0.4 }, { f: 0, t: 0.2 }, { f: 480, t: 0.4 }, { f: 0, t: 1.2 }]
        : [{ f: 660, t: 0.3 }, { f: 0, t: 0.1 }, { f: 660, t: 0.3 }, { f: 0, t: 0.8 }];
    let i = 0;
    const tick = () => {
        const ctx = getAudioCtx();
        const step = pattern[i % pattern.length];
        if (step.f > 0) {
            const osc = ctx.createOscillator();
            const gain = ctx.createGain();
            osc.connect(gain);
            gain.connect(ctx.destination);
            osc.frequency.value = step.f;
            osc.type = 'sine';
            gain.gain.setValueAtTime(0.18, ctx.currentTime);
            gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + step.t);
            osc.start(ctx.currentTime);
            osc.stop(ctx.currentTime + step.t);
        }
        i++;
    };
    tick();
    callState.ringtoneInterval = setInterval(tick, pattern.reduce((s, p) => s + p.t, 0) * 1000);
}

function stopRingtone() {
    if (callState.ringtoneInterval) {
        clearInterval(callState.ringtoneInterval);
        callState.ringtoneInterval = null;
    }
}

function playCallTone(freq = 880, duration = 0.15) {
    try {
        const ctx = getAudioCtx();
        const osc = ctx.createOscillator();
        const gain = ctx.createGain();
        osc.connect(gain);
        gain.connect(ctx.destination);
        osc.frequency.value = freq;
        osc.type = 'sine';
        gain.gain.setValueAtTime(0.2, ctx.currentTime);
        gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + duration);
        osc.start(ctx.currentTime);
        osc.stop(ctx.currentTime + duration);
    } catch (_) {}
}

// ============================================================================
// SIGNAL SENDING
// Signals are X25519-encrypted then POSTed to /api/signal — a dedicated
// lightweight endpoint that pushes via SSE but never stores in message history.
// Prefix XCHAT_CALL: is embedded in the ciphertext so only xChat clients
// that hold the session key can read it; the server sees opaque bytes.
// ============================================================================

async function sendSignal(toAddress, payload) {
    const myId = window.xchat?.getMyContactId() || window.state?.pqIdentity?.contactIdB58 || window.state?.wallet;
    if (!myId) return;

    // Build wire payload — prefix identifies this as a call signal
    const wireText = CALL_SIGNAL_PREFIX + JSON.stringify({ ...payload, from: myId });

    // Sign the signal with our Ed25519 identity key.
    //
    // TWO signatures, and the second is the one that matters:
    //   sig   (v1) covers from:to:timestamp only. The relay checks it — that stops a
    //         third party spoofing call invitations, but proves NOTHING against the relay
    //         itself, which is the party we actually have to defend against.
    //   sigV2 additionally covers a SHA-256 of the exact signal payload, and is forwarded
    //         to the recipient so THEY can verify it against our pinned, on-chain-checked
    //         key. This is what closes relay MITM.
    //
    // Why that matters more than "SDP isn't sensitive": WebRTC media is DTLS-SRTP
    // encrypted, but the DTLS FINGERPRINT is carried inside the SDP. A relay that can
    // rewrite unauthenticated SDP swaps in its own fingerprint and silently becomes a
    // man-in-the-middle on the call's audio and video. Binding the signature to the
    // payload is what prevents that; v1 alone did not.
    const timestamp = Math.floor(Date.now() / 1000);
    let sig = null, sigV2 = null, sigV3 = null;
    try {
        const enc = new TextEncoder();
        const sigBytes = await window.xchat?.signNonce(enc.encode(`call-signal:${myId}:${toAddress}:${timestamp}`));
        if (sigBytes) sig = btoa(String.fromCharCode(...sigBytes));
        const bodyHash = await sha256Hex(wireText);
        const v2Msg = enc.encode(`call-signal-v2:${myId}:${toAddress}:${timestamp}:${bodyHash}`);
        const v2Bytes = await window.xchat?.signNonce(v2Msg);
        if (v2Bytes) sigV2 = btoa(String.fromCharCode(...v2Bytes));
        // Post-quantum companion over the SAME payload-bound message. Ed25519 alone is not
        // enough here: the DTLS fingerprint rides inside the SDP, so forging a signal is a
        // media MITM, and that is precisely what an adversary who breaks Ed25519 gets.
        sigV3 = await window.xchat?.signNoncePQ?.(v2Msg) || null;
    } catch (e) {
        console.warn('[Call] Could not sign signal:', e.message);
    }

    fetch(`${window.API_BASE || ''}/api/signal`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            from: myId, to: toAddress,
            signal: { type: payload.type, callId: payload.callId, text: wireText },
            sig, sigV2, sigV3, timestamp,
        }),
    }).catch(e => console.warn('[Call] Signal send failed:', e.message));
}

async function sha256Hex(text) {
    const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
    return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Recipient-side integrity check for an incoming call signal.
 *
 * Returns true if the signal may be acted on. Refuses SDP-bearing signals (offer/answer/
 * renegotiate) that fail verification, because those are the ones carrying the DTLS
 * fingerprint — a forged one is a media MITM. ICE candidates alone cannot redirect media
 * to an eavesdropper who does not also control the DTLS handshake, so a missing signature
 * there is logged rather than fatal.
 *
 * A peer we have no pinned key for (or an older client that sends no sigV2) is currently
 * allowed through with a loud warning, matching how the ML-DSA rollout handled unknown
 * peers. Flip `REQUIRE_SIGNED_CALL_SIGNALS` to true once clients have updated.
 */
// Anti-downgrade by PINNING, not by a global switch.
//
// A single REQUIRE flag forces a bad choice: leave it off and a relay can strip sigV2 to
// disable the protection at will; turn it on and every un-upgraded peer becomes uncallable.
// Pinning avoids both. The FIRST time a peer sends a payload-bound signature we remember
// it (per contactId, persisted), and from then on an unsigned SDP signal from them is
// REFUSED. A relay cannot walk a peer back to unsigned once we have seen them signed,
// which is the actual downgrade attack — and peers who genuinely have not upgraded keep
// working until they do, at which point they are protected automatically and permanently.
//
// Same shape as the ML-DSA anti-downgrade rule in the message path.
const SIGNED_CALLERS_KEY = 'xchat-signed-callers';
function _loadSignedCallers() {
    try { return new Set(JSON.parse(localStorage.getItem(SIGNED_CALLERS_KEY) || '[]')); }
    catch { return new Set(); }
}
let _signedCallers = null;
function peerHasSignedBefore(id) {
    if (!_signedCallers) _signedCallers = _loadSignedCallers();
    return _signedCallers.has(id);
}
function rememberPeerSigned(id) {
    if (!_signedCallers) _signedCallers = _loadSignedCallers();
    if (_signedCallers.has(id)) return;
    _signedCallers.add(id);
    try { localStorage.setItem(SIGNED_CALLERS_KEY, JSON.stringify([..._signedCallers].slice(-500))); } catch (_) {}
}
const SIGNED_CALLERS_PQ_KEY = 'xchat-signed-callers-pq';
let _signedCallersPQ = null;
function peerHasSignedPQBefore(id) {
    if (!_signedCallersPQ) {
        try { _signedCallersPQ = new Set(JSON.parse(localStorage.getItem(SIGNED_CALLERS_PQ_KEY) || '[]')); }
        catch { _signedCallersPQ = new Set(); }
    }
    return _signedCallersPQ.has(id);
}
function rememberPeerSignedPQ(id) {
    if (!peerHasSignedPQBefore(id)) {
        _signedCallersPQ.add(id);
        try { localStorage.setItem(SIGNED_CALLERS_PQ_KEY, JSON.stringify([..._signedCallersPQ].slice(-500))); } catch (_) {}
    }
}

async function verifyIncomingSignal(fromAddress, wireText, sigV2, timestamp, sigV3) {
    const carriesSdp = typeof wireText === 'string' && wireText.includes('"sdp"');
    if (!sigV2 || typeof timestamp !== 'number') {
        // If this peer has EVER sent a signed signal, an unsigned one is a downgrade
        // attempt — a relay stripping the field — not an old client. Refuse it.
        if (carriesSdp && peerHasSignedBefore(fromAddress)) {
            console.error(`[Call] SECURITY: ${String(fromAddress).slice(0, 8)} has signed call signals before, `
                + `but this SDP arrived UNSIGNED — that is a downgrade attack. REFUSED.`);
            showCallToast('Call refused — signature was stripped in transit (possible relay tampering)');
            return false;
        }
        console.warn(`[Call] SECURITY: signal from ${String(fromAddress).slice(0, 8)} carries no payload-bound `
            + `signature — an old client, or a relay that stripped it. Cannot rule out tampering.`);
        return true;
    }
    if (Math.abs(Math.floor(Date.now() / 1000) - timestamp) > 120) {
        console.error('[Call] SECURITY: signal timestamp outside the replay window — REFUSED');
        return false;
    }
    // `signedBytes` is declared OUT here on purpose: the post-quantum check below verifies
    // the SAME bytes, and having it scoped inside the try left it undefined there — every
    // incoming signal threw ReferenceError, verifyIncomingSignal rejected, and the caller's
    // await never produced a verdict, so ALL call signals were dropped and calls simply
    // never connected.
    let res = 'bad';
    let signedBytes = null;
    try {
        const bodyHash = await sha256Hex(wireText);
        const myId = window.xchat?.getMyContactId();
        signedBytes = new TextEncoder().encode(`call-signal-v2:${fromAddress}:${myId}:${timestamp}:${bodyHash}`);
        res = window.xchat?.verifyPeerSignal(fromAddress, signedBytes, sigV2) || 'bad';
    } catch (e) {
        console.warn('[Call] signal verification error:', e.message);
        res = 'bad';
    }
    if (res === 'ok') {
        rememberPeerSigned(fromAddress);   // from now on, unsigned SDP from them is refused
        // POST-QUANTUM RULE (same as the message path): once we know this peer's ML-DSA key
        // -- pinned on their contact, itself verified against the on-chain v2 commitment by
        // vetPeerPqKey() -- a valid ML-DSA signature is REQUIRED on every signal. Ed25519
        // alone proves nothing against an adversary who has broken Ed25519, and the SDP
        // carries the DTLS fingerprint, so accepting it would hand that adversary a MITM
        // on the call. Peers whose PQ key we do not know yet are accepted on Ed25519 (the
        // only way a partially-upgraded network stays callable) and flagged as such.
        //
        // This replaces a per-device "has signed PQ before" pin, which accepted a missing
        // or failing ML-DSA signature from any peer this particular device had not yet
        // seen sign -- i.e. on every new device, for every peer, forever until first call.
        const knowsPqKey = !!window.xchat?.peerHasPqKey?.(fromAddress);
        const pqRes = (sigV3 && signedBytes)
            ? (window.xchat?.verifyPeerSignalPQ?.(fromAddress, signedBytes, sigV3) || 'bad')
            : 'absent';
        if (pqRes === 'ok') { rememberPeerSignedPQ(fromAddress); return true; }
        if (knowsPqKey || peerHasSignedPQBefore(fromAddress)) {
            console.error(`[Call] SECURITY: ${String(fromAddress).slice(0, 8)} has a known ML-DSA key, `
                + `but this signal's post-quantum signature is ${pqRes === 'absent' ? 'MISSING' : 'INVALID'} — REFUSED.`);
            showCallToast(pqRes === 'absent'
                ? 'Call refused — post-quantum signature missing (stripped in transit, or the caller must update the app)'
                : 'Call refused — post-quantum signature failed (tampering, or the caller must update the app)');
            return false;
        }
        console.warn(`[Call] ${String(fromAddress).slice(0, 8)} has no known ML-DSA key — accepted on Ed25519 `
            + `only. This call setup is NOT post-quantum authenticated.`);
        return true;
    }
    if (res === 'no-key') {
        console.warn(`[Call] No pinned key for ${String(fromAddress).slice(0, 8)} — cannot verify this signal.`);
        return true;
    }
    // 'bad' — the payload does not match what the sender signed. Someone altered it.
    console.error(`[Call] SECURITY: signal from ${String(fromAddress).slice(0, 8)} FAILED verification — `
        + `the payload was altered in transit. This is what a relay MITM looks like. REFUSED.`);
    showCallToast('Call signal failed verification — refusing (possible relay tampering)');
    return false;
}
window.verifyIncomingSignal = verifyIncomingSignal;

// ============================================================================
// CALL INITIATION
// ============================================================================

// getUserMedia rejects for several distinct reasons that all used to show the same
// "Camera/mic permission denied" toast, making a real permission block indistinguishable
// from "no camera present" or "camera already in use by another app" — see the [Call]
// console.error logged alongside this for the raw DOMException name/message too.
function describeMediaError(e) {
    switch (e.name) {
        case 'NotAllowedError':
        case 'PermissionDeniedError':
            return 'Camera/mic permission denied — check your browser\'s site settings';
        case 'NotFoundError':
        case 'DevicesNotFoundError':
            return 'No camera/microphone found on this device';
        case 'NotReadableError':
        case 'TrackStartError':
            return 'Camera/mic already in use by another app';
        case 'OverconstrainedError':
            return 'Camera does not support the requested settings';
        default:
            return `Could not access camera/mic (${e.name || e.message || 'unknown error'})`;
    }
}

window.startCall = async function(isVideo = false) {
    const peerId = window.state?.activeChat;
    if (!peerId || peerId === 'VAULT' || peerId === 'STARRED' || peerId === 'DEMO') return;
    if (isInAnyCall()) { showCallToast('Already in a call'); return; }

    callState.peerId = peerId;
    callState.peerName = window.shortenAddress?.(peerId) || peerId.slice(0,8);
    callState.isVideo = isVideo;
    callState.callId = generateCallId();
    callState.status = 'outgoing';
    callState.isOfferer = true;   // caller drives ICE-restart renegotiation (see attemptIceRestart)
    callState._restarting = false;

    // Get user media
    try {
        callState.localStream = await navigator.mediaDevices.getUserMedia({
            audio: { echoCancellation: true, noiseSuppression: true, sampleRate: 48000 },
            video: isVideo ? { width: { ideal: 1280 }, height: { ideal: 720 }, facingMode: 'user' } : false,
        });
    } catch (e) {
        callState.status = 'idle';
        console.error('[Call] getUserMedia failed:', e.name, e.message);
        showCallToast(describeMediaError(e));
        return;
    }

    showOutgoingCallUI();
    playRingtone(true);

    // Create RTCPeerConnection
    callState.pc = await createPeerConnection(peerId);

    // Add local tracks
    callState.localStream.getTracks().forEach(track => callState.pc.addTrack(track, callState.localStream));

    // Attach local video preview if video call
    if (isVideo) attachLocalVideo(callState.localStream);

    // Create offer
    // Arm BEFORE the offer: frames are dropped until the signed answer delivers keys.
    callState.mediaKex = armMediaE2ee(callState.pc, callState.peerName) ? beginMediaKex() : null;
    const offer = await callState.pc.createOffer({ offerToReceiveAudio: true, offerToReceiveVideo: isVideo });
    await callState.pc.setLocalDescription(offer);

    // Send call-offer signal
    await sendSignal(peerId, {
        type: 'call-offer',
        callId: callState.callId,
        isVideo,
        sdp: offer.sdp,
        ...(callState.mediaKex ? { mediaKex: callState.mediaKex.ephPub } : {}),
        from: window.state?.pqIdentity?.contactIdB58 || window.state.wallet,
        fromName: window.shortenAddress?.(window.state.wallet) || window.state.wallet.slice(0,8),
    });

    // Write a durable "Started a call" line into the chat (both parties). Unlike the call
    // signals above (best-effort /api/signal), this goes over the reliable message path so it
    // reliably appears in history even if the call itself never connects (= a missed-call record).
    _sendCallEventNote('started');

    // Timeout after 60s with no answer — capture callId at call-start to guard against racing
    const outgoingCallId = callState.callId;
    setTimeout(() => {
        if (callState.status === 'outgoing' && callState.callId === outgoingCallId) {
            endCall('no-answer');
        }
    }, 60000);
};

// ============================================================================
// INCOMING CALL HANDLER
// ============================================================================

function handleIncomingCall(signal, fromAddress) {
    if (!signal.sdp || typeof signal.sdp !== 'string' || !signal.callId) return;
    if (isInAnyCall()) {
        // Already in a call (1:1 or group) — send busy
        sendSignal(fromAddress, { type: 'call-reject', callId: signal.callId, reason: 'busy' });
        return;
    }

    callState.status = 'incoming';
    callState.isOfferer = false;  // answerer responds to renegotiation, doesn't drive it
    callState._restarting = false;
    callState.peerId = fromAddress;
    callState.peerName = window.shortenAddress?.(fromAddress) || fromAddress.slice(0,8);
    callState.isVideo = !!signal.isVideo;
    callState.callId = signal.callId;
    callState._pendingOffer = signal.sdp;
    callState._pendingMediaKex = typeof signal.mediaKex === 'string' ? signal.mediaKex : null;

    stopRingtone();
    playRingtone(false);
    showIncomingCallUI(signal);
}

window.answerCall = async function() {
    if (callState.status !== 'incoming') return;
    stopRingtone();

    // Get user media
    try {
        callState.localStream = await navigator.mediaDevices.getUserMedia({
            audio: { echoCancellation: true, noiseSuppression: true, sampleRate: 48000 },
            video: callState.isVideo ? { width: { ideal: 1280 }, height: { ideal: 720 }, facingMode: 'user' } : false,
        });
    } catch (e) {
        callState.status = 'idle';
        hideCallUI();
        console.error('[Call] getUserMedia failed:', e.name, e.message);
        showCallToast(describeMediaError(e));
        return;
    }

    callState.pc = await createPeerConnection(callState.peerId);
    callState.localStream.getTracks().forEach(t => callState.pc.addTrack(t, callState.localStream));
    // Arm BEFORE applying the offer: on the answerer the encoder exists as soon as the offer
    // is applied, and a transform attached after that is bypassed — frames would go out clear.
    armMediaE2ee(callState.pc, callState.peerName);

    if (callState.isVideo) attachLocalVideo(callState.localStream);

    // Set remote offer
    await callState.pc.setRemoteDescription({ type: 'offer', sdp: callState._pendingOffer });
    delete callState._pendingOffer;

    // Apply any ICE candidates that arrived during the ring phase (before PC existed)
    for (const c of callState._pendingIceCandidates) {
        await callState.pc.addIceCandidate(new RTCIceCandidate(c)).catch(e =>
            console.warn('[Call] Buffered ICE candidate failed:', e.message));
    }
    callState._pendingIceCandidates = [];

    // Post-quantum media keys — derived before the answer exists, attached before media flows.
    const myIdA = window.xchat?.getMyContactId?.();
    const kexA = answerMediaKex(callState._pendingMediaKex, callState.callId, callState.peerId, myIdA);
    delete callState._pendingMediaKex;
    const armedA = armMediaE2ee(callState.pc, callState.peerName);
    const mediaE2eeOn = !!kexA && armedA && setMediaKeys(callState.pc, kexA.keys.send, kexA.keys.recv);
    if (!mediaE2eeOn) setMediaClear(callState.pc);   // their signed offer carried no exchange

    // Create answer
    const answer = await callState.pc.createAnswer();
    await callState.pc.setLocalDescription(answer);

    callState.status = 'active';
    callState.startTime = Date.now();
    startCallTimer();

    await sendSignal(callState.peerId, {
        type: 'call-answer',
        callId: callState.callId,
        sdp: answer.sdp,
        ...(mediaE2eeOn ? { mediaKexCt: kexA.kemCt } : {}),
    });
    callState.mediaE2ee = mediaE2eeOn;
    reportMediaE2ee(mediaE2eeOn, callState.peerName);

    showActiveCallUI();
    playCallTone(880, 0.1);
    _sendCallEventNote('joined'); // "Joined the call" — both parties see the call was answered
};

// Record a 1:1 call event as a durable chat message (reliable path, unlike call signals).
// Group calls emit their own events from the group-call functions, so this is 1:1-only.
function _sendCallEventNote(event) {
    const peer = callState.peerId;
    if (!peer) return;
    try {
        window.xchat?.sendCallEventMessage(peer, `__CALL_EVENT__:${JSON.stringify({ event, isVideo: callState.isVideo })}`);
    } catch (_) {}
}

window.rejectCall = function() {
    if (callState.status !== 'incoming') return;
    stopRingtone();
    sendSignal(callState.peerId, { type: 'call-reject', callId: callState.callId, reason: 'rejected' });
    resetCallState();
    hideCallUI();
};

// ============================================================================
// WEBRTC PEER CONNECTION
// ============================================================================

// Mobile-resilient ICE restart (1:1). Mobile networks constantly hand off (WiFi↔cellular, cell
// tower changes) and the browser suspends the page when it backgrounds — both drop the connection
// to 'disconnected'/'failed'. A bare pc.restartIce() does nothing without renegotiation, so we do
// it explicitly: the OFFERER re-offers with {iceRestart:true} over a 'call-renegotiate' signal;
// the answerer replies with 'call-renegotiate-answer'. New candidates flow over the normal
// call-ice path (same callId). This is what stops the "freezes after a while then disconnects on
// mobile" — the call now heals across a network change instead of dying.
async function attemptIceRestart(reason) {
    const pc = callState.pc;
    if (!pc || callState.status !== 'active') return;
    if (callState._restarting) return;         // one restart in flight at a time
    if (!callState.isOfferer) {                // only the offerer drives renegotiation
        try { pc.restartIce(); } catch (_) {}  // answerer just refreshes local ICE creds
        return;
    }
    callState._restarting = true;
    try {
        console.log('[Call] ICE restart (', reason, ')');
        const offer = await pc.createOffer({ iceRestart: true });
        await pc.setLocalDescription(offer);
        await sendSignal(callState.peerId, { type: 'call-renegotiate', callId: callState.callId, sdp: offer.sdp });
    } catch (e) {
        console.warn('[Call] ICE restart failed:', e.message);
    } finally {
        // Allow another attempt after a short backoff if it didn't recover.
        setTimeout(() => { callState._restarting = false; }, 4000);
    }
}

// Recover calls when the device comes back online or the tab returns to the foreground —
// the two moments a mobile connection most often needs a nudge. Registered once at load.
function _installCallRecoveryListeners() {
    const nudge = () => {
        if (callState.status === 'active' && callState.pc &&
            (callState.pc.connectionState === 'disconnected' || callState.pc.connectionState === 'failed' ||
             callState.pc.iceConnectionState === 'disconnected' || callState.pc.iceConnectionState === 'failed')) {
            attemptIceRestart('network/visibility');
        }
    };
    window.addEventListener('online', nudge, { passive: true });
    document.addEventListener('visibilitychange', () => { if (!document.hidden) nudge(); }, { passive: true });
}
try { _installCallRecoveryListeners(); } catch (_) {}

// ============================================================================
// POST-QUANTUM MEDIA ENCRYPTION (audio, video, screen share)
// ============================================================================
// DTLS-SRTP alone is classical (ECDHE), so recorded call media is harvest-now-decrypt-later.
// Every peer connection therefore runs its own ephemeral ML-KEM-768 exchange inside the
// hybrid-signed offer/answer (`mediaKex` / `mediaKexCt`) and encrypts each encoded frame
// with AES-256-GCM in xchat-call-e2ee-worker.js via RTCRtpScriptTransform.
//
// Negotiation is all-or-nothing per connection: keys are only attached once BOTH sides
// have shown support (offer carries mediaKex AND answer carries mediaKexCt), so an old
// client still gets a working call — flagged as classical-only — instead of silence.
// A relay cannot strip either field: both ride inside the payload the signals' Ed25519 +
// ML-DSA signatures cover.
//
// Transforms belong to the RTCRtpSender, and screen sharing swaps tracks on existing
// senders with replaceTrack(), so shared screens are encrypted with no extra work. The
// one case that ADDS a transceiver (screen share from a 1:1 voice call) re-attaches after
// renegotiation.
const MEDIA_E2EE_SUPPORTED = typeof window.RTCRtpScriptTransform === 'function'
    && typeof window.RTCRtpSender === 'function';
let _mediaE2eeWorker = null;
const _mediaE2eeWarned = new Set();

function mediaE2eeWorker() {
    if (_mediaE2eeWorker) return _mediaE2eeWorker;
    _mediaE2eeWorker = new Worker('xchat-call-e2ee-worker.js?v=20261203c', { name: 'xchat-call-e2ee' });
    _mediaE2eeWorker.onmessage = ({ data }) => {
        if (window.__mediaE2eeDebug) window.__mediaE2eeDebug.push(data);
        if (data?.type === 'transform-error') {
            console.error(`[Call] media encryption pipeline (${data.dir}, ${data.label}) failed: ${data.error}`);
        } else if (data?.type === 'decrypt-failures' && !_mediaE2eeWarned.has(data.label)) {
            _mediaE2eeWarned.add(data.label);
            console.warn(`[Call] ${data.count} media frames from ${data.label} failed decryption — dropped`);
            showCallToast('Some call media could not be decrypted and was dropped (keys mismatch or tampering)');
        }
    };
    return _mediaE2eeWorker;
}

// Encrypted payloads break codecs whose packetiser parses the bitstream (H.264 NAL units),
// and Opus RED wraps frames in a way the transform would scramble. Pin VP8 + Opus.
function preferMediaE2eeCodecs(pc) {
    if (!MEDIA_E2EE_SUPPORTED || !pc?.getTransceivers) return;
    for (const t of pc.getTransceivers()) {
        const kind = t.receiver?.track?.kind;
        if (!kind || typeof t.setCodecPreferences !== 'function' || t.stopped) continue;
        const caps = window.RTCRtpReceiver?.getCapabilities?.(kind)?.codecs || [];
        const keep = kind === 'video'
            ? caps.filter((c) => /^video\/(vp8|rtx)$/i.test(c.mimeType))
            : caps.filter((c) => /^audio\/(opus|telephone-event)$/i.test(c.mimeType));
        if (!keep.some((c) => /vp8|opus/i.test(c.mimeType))) continue;
        try { t.setCodecPreferences(keep); } catch (e) { console.warn('[Call] setCodecPreferences failed:', e.message); }
    }
}

/**
 * Attach transforms to every transceiver that lacks one, in the PENDING state (frames
 * dropped until keys or 'clear' arrive). Must run BEFORE createOffer/createAnswer and after
 * addTrack — Chrome routes a sender through its transform only if it exists when the
 * encoder starts. Idempotent; also pins the codecs encryption is compatible with.
 */
function armMediaE2ee(pc, label) {
    if (!MEDIA_E2EE_SUPPORTED || !pc?.getTransceivers) return false;
    if (!pc._xE2eeId) {
        pc._xE2eeId = Math.random().toString(36).slice(2) + Date.now().toString(36);
        pc._xE2eeLabel = label || 'peer';
    }
    preferMediaE2eeCodecs(pc);
    const w = mediaE2eeWorker();
    for (const t of pc.getTransceivers()) {
        const kind = t.receiver?.track?.kind;
        if (!kind || t.stopped) continue;
        const opts = { kind, id: pc._xE2eeId, label: pc._xE2eeLabel };
        try {
            if (!t.sender.transform)   t.sender.transform   = new RTCRtpScriptTransform(w, { ...opts, dir: 'send' });
            if (!t.receiver.transform) t.receiver.transform = new RTCRtpScriptTransform(w, { ...opts, dir: 'recv' });
        } catch (e) { console.warn('[Call] arming media encryption failed:', e.message); }
    }
    return true;
}

/** Keys agreed — start encrypting/decrypting on this connection. Re-keying is the same call. */
function setMediaKeys(pc, send, recv) {
    if (!MEDIA_E2EE_SUPPORTED || !pc?._xE2eeId || !send || !recv) return false;
    mediaE2eeWorker().postMessage({ type: 'keys', id: pc._xE2eeId, send, recv });
    pc._xMediaE2ee = true;
    return true;
}

/** Forget this connection's keys in the worker. pc.close() fires no state event, so every
 *  close site calls this explicitly. */
function releaseMediaE2ee(pc) {
    if (pc?._xE2eeId && _mediaE2eeWorker) _mediaE2eeWorker.postMessage({ type: 'close', id: pc._xE2eeId });
}

/** The peer provably cannot encrypt frames (no exchange in its SIGNED signal): pass through. */
function setMediaClear(pc) {
    if (pc?._xE2eeId) mediaE2eeWorker().postMessage({ type: 'clear', id: pc._xE2eeId });
    if (pc) pc._xMediaE2ee = false;
}

/** Offerer side: start an exchange if this browser can encrypt frames. */
function beginMediaKex() {
    if (!MEDIA_E2EE_SUPPORTED || !window.xchat?.callKexOffer) return null;
    try { return window.xchat.callKexOffer(); } catch (e) { console.warn('[Call] media key exchange unavailable:', e.message); return null; }
}

/** Answerer side: returns { kemCt, keys:{send,recv} } or null if the offer carried no exchange. */
function answerMediaKex(mediaKex, callId, offererId, answererId) {
    if (!mediaKex || typeof mediaKex !== 'string' || !MEDIA_E2EE_SUPPORTED || !window.xchat?.callKexAnswer) return null;
    try {
        const r = window.xchat.callKexAnswer(mediaKex, callId, offererId, answererId);
        return { kemCt: r.kemCt, keys: { send: r.answererToOfferer, recv: r.offererToAnswerer } };
    } catch (e) { console.warn('[Call] media key exchange (answer) failed:', e.message); return null; }
}

/** Offerer side, on the answer: returns {send,recv} or null. Always consumes the handle. */
function completeMediaKex(kex, mediaKexCt, callId, offererId, answererId) {
    if (!kex) return null;
    if (!mediaKexCt || typeof mediaKexCt !== 'string') { window.xchat?.callKexDrop?.(kex.handle); return null; }
    try {
        const r = window.xchat.callKexComplete(kex.handle, mediaKexCt, callId, offererId, answererId);
        return { send: r.offererToAnswerer, recv: r.answererToOfferer };
    } catch (e) { console.warn('[Call] media key exchange (complete) failed:', e.message); return null; }
}

/**
 * Offerer, on the answer. Three outcomes, deliberately treated differently:
 *   keys        → encrypting (already set by the caller)
 *   no ct at all → the peer's SIGNED answer shows it cannot encrypt: pass media in the clear
 *   ct present but unusable → the peer IS encrypting and we cannot read it. Stay pending
 *                 (silence) rather than fall back: falling back would make our own media
 *                 clear on a connection the peer believes is protected.
 */
function applyKexOutcome(pc, offered, mediaKexCt, keys) {
    if (keys) return 'keys';
    if (!offered || !mediaKexCt) { setMediaClear(pc); return 'clear'; }
    console.error('[Call] SECURITY: the peer sent a media key exchange that could not be completed — media stays blocked');
    showCallToast('Call media could not be secured — no audio/video will be sent. Hang up and try again.');
    return 'blocked';
}

function reportMediaE2ee(ok, who) {
    if (ok) {
        console.log(`[Call] media with ${who} is end-to-end encrypted (ML-KEM-768 + AES-256-GCM per frame)`);
        return;
    }
    const why = MEDIA_E2EE_SUPPORTED ? 'their app does not support it yet' : 'this browser cannot encrypt call frames';
    console.warn(`[Call] media with ${who} is protected by DTLS-SRTP only (classical) — ${why}`);
    showCallToast(`Call with ${who}: not post-quantum encrypted — ${why}`);
}
window.__mediaE2ee = { supported: MEDIA_E2EE_SUPPORTED, armMediaE2ee, setMediaKeys, setMediaClear };

async function createPeerConnection(peerId) {
    const pc = new RTCPeerConnection(await getIceConfig(false));

    pc.onicecandidate = ({ candidate }) => {
        if (candidate) {
            sendSignal(peerId, {
                type: 'call-ice',
                callId: callState.callId,
                candidate: candidate.toJSON(),
            });
        }
    };

    pc.onconnectionstatechange = () => {
        console.log('[Call] Connection state:', pc.connectionState);
        if (pc.connectionState === 'connected') {
            // Clear any pending disconnect timeout — connection recovered
            if (callState._disconnectTimeout) {
                clearTimeout(callState._disconnectTimeout);
                callState._disconnectTimeout = null;
            }
            if (callState.status !== 'active') {
                callState.status = 'active';
                callState.startTime = Date.now();
                startCallTimer();
                showActiveCallUI();
                playCallTone(880, 0.1);
            }
        } else if (pc.connectionState === 'failed') {
            // Try one ICE restart before giving up — 'failed' on mobile is often a recoverable
            // network handoff, not a real hangup.
            attemptIceRestart('connection-failed');
            if (callState._disconnectTimeout) clearTimeout(callState._disconnectTimeout);
            callState._disconnectTimeout = setTimeout(() => {
                if (callState.pc && (callState.pc.connectionState === 'failed' || callState.pc.connectionState === 'disconnected')) {
                    endCall('connection-lost');
                }
            }, 15000);
        } else if (pc.connectionState === 'disconnected') {
            // 'disconnected' is transient — WebRTC can recover on its own or via an ICE restart.
            // Attempt an active restart immediately, and give a generous grace window (mobile
            // network handoffs + backgrounding routinely exceed 8s) before treating it as a drop.
            attemptIceRestart('disconnected');
            if (callState._disconnectTimeout) clearTimeout(callState._disconnectTimeout);
            callState._disconnectTimeout = setTimeout(() => {
                if (callState.pc && callState.pc.connectionState === 'disconnected') {
                    endCall('connection-lost');
                }
            }, 25000);
        }
    };

    pc.ontrack = ({ streams }) => {
        if (!streams || !streams[0]) return;
        callState.remoteStream = streams[0];
        attachRemoteAudio(streams[0]);
        if (callState.isVideo) attachRemoteVideo(streams[0]);
    };

    pc.oniceconnectionstatechange = () => {
        if (pc.iceConnectionState === 'failed' || pc.iceConnectionState === 'disconnected') {
            attemptIceRestart('ice-' + pc.iceConnectionState);
        }
    };

    return pc;
}

// ============================================================================
// SIGNAL PROCESSING (called from xchat-remote.js SSE handler)
// ============================================================================

window.processCallSignal = async function(signal, fromAddress) {
    console.log('[Call] Signal:', signal.type, 'from', fromAddress.slice(0,8));

    if (typeof signal.type === 'string' && signal.type.startsWith('group-call-')) {
        await handleGroupCallSignal(signal, fromAddress);
        return;
    }

    switch (signal.type) {
        case 'call-offer':
            handleIncomingCall(signal, fromAddress);
            break;

        case 'call-answer':
            if (callState.status !== 'outgoing' || signal.callId !== callState.callId) return;
            stopRingtone();
            {
                const offered = !!callState.mediaKex;
                const keys = completeMediaKex(callState.mediaKex, signal.mediaKexCt, callState.callId,
                                              window.xchat?.getMyContactId?.(), callState.peerId);
                callState.mediaKex = null;
                callState.mediaE2ee = !!keys && setMediaKeys(callState.pc, keys.send, keys.recv);
                callState._kexOutcome = applyKexOutcome(callState.pc, offered, signal.mediaKexCt, keys);
            }
            await callState.pc.setRemoteDescription({ type: 'answer', sdp: signal.sdp });
            armMediaE2ee(callState.pc);
            if (callState._kexOutcome !== 'blocked') reportMediaE2ee(callState.mediaE2ee, callState.peerName);
            // Connection will establish via ICE — onconnectionstatechange fires active UI
            break;

        // ── Mid-call ICE restart (mobile recovery) ──────────────────────────────
        // A re-offer from the OTHER party (they hit a network change). Answer it in place —
        // this is renegotiation of an EXISTING call, not a new incoming call.
        case 'call-renegotiate':
            if (signal.callId !== callState.callId || !callState.pc) return;
            try {
                await callState.pc.setRemoteDescription({ type: 'offer', sdp: signal.sdp });
                armMediaE2ee(callState.pc);   // a transceiver added mid-call (screen share)
                const ans = await callState.pc.createAnswer();
                await callState.pc.setLocalDescription(ans);
                await sendSignal(callState.peerId, { type: 'call-renegotiate-answer', callId: callState.callId, sdp: ans.sdp });
            } catch (e) { console.warn('[Call] renegotiate answer failed:', e.message); }
            break;

        case 'call-renegotiate-answer':
            if (signal.callId !== callState.callId || !callState.pc) return;
            try { await callState.pc.setRemoteDescription({ type: 'answer', sdp: signal.sdp }); armMediaE2ee(callState.pc); }
            catch (e) { console.warn('[Call] renegotiate setRemote failed:', e.message); }
            break;

        case 'call-ice': {
            if (signal.callId !== callState.callId) return;
            const cand = signal.candidate;
            if (!cand || typeof cand !== 'object') return;
            // Validate expected ICE candidate fields — reject anything with unexpected types
            if (cand.candidate !== undefined && typeof cand.candidate !== 'string') return;
            if (cand.sdpMid !== undefined && cand.sdpMid !== null && typeof cand.sdpMid !== 'string') return;
            if (cand.sdpMLineIndex !== undefined && cand.sdpMLineIndex !== null && typeof cand.sdpMLineIndex !== 'number') return;
            if (!callState.pc) {
                // Callee hasn't answered yet — buffer until setRemoteDescription is called
                callState._pendingIceCandidates.push(cand);
                return;
            }
            try {
                await callState.pc.addIceCandidate(new RTCIceCandidate(cand));
            } catch (e) {
                console.warn('[Call] ICE add failed:', e.message);
            }
            break;
        }

        case 'call-reject':
            if (callState.status !== 'outgoing' || signal.callId !== callState.callId) return;
            stopRingtone();
            const reason = signal.reason === 'busy' ? 'Busy' : 'Call declined';
            showCallToast(reason);
            endCall('rejected');
            break;

        case 'call-end':
            if (signal.callId !== callState.callId) return;
            endCall('remote-hung-up');
            break;
    }
};

// ============================================================================
// HANG UP
// ============================================================================

window.endCall = function(reason = 'local') {
    stopRingtone();
    stopCallTimer();

    if (callState.pc) {
        callState.pc.onicecandidate = null;
        callState.pc.ontrack = null;
        callState.pc.onconnectionstatechange = null;
        releaseMediaE2ee(callState.pc);
        callState.pc.close();
        callState.pc = null;
    }

    if (callState.localStream) {
        callState.localStream.getTracks().forEach(t => t.stop());
        callState.localStream = null;
    }

    callState.remoteStream = null;

    // Detach media elements
    const remoteAudio = document.getElementById('callRemoteAudio');
    if (remoteAudio) { remoteAudio.srcObject = null; }
    const localVideo = document.getElementById('callLocalVideo');
    if (localVideo) { localVideo.srcObject = null; localVideo.style.display = 'none'; }
    const remoteVideo = document.getElementById('callRemoteVideo');
    if (remoteVideo) { remoteVideo.srcObject = null; }

    // Notify peer if we're hanging up (not if they already hung up)
    if (callState.peerId && reason !== 'remote-hung-up' && reason !== 'rejected' && reason !== 'no-answer') {
        sendSignal(callState.peerId, { type: 'call-end', callId: callState.callId });
    }

    const wasActive = callState.status === 'active';
    const duration = wasActive && callState.startTime ? Math.floor((Date.now() - callState.startTime) / 1000) : null;

    resetCallState();
    hideCallUI();

    // Show end reason / duration
    if (reason === 'remote-hung-up') showCallToast('Call ended');
    else if (reason === 'no-answer') showCallToast('No answer');
    else if (reason === 'connection-lost') showCallToast('Call disconnected');
    else if (reason === 'rejected') showCallToast('Call declined');
    else if (duration !== null) showCallToast(`Call ended · ${formatCallDuration(duration)}`);

    playCallTone(440, 0.2);
};

function resetCallState() {
    // Stop any screen capture first: its tracks are independent of localStream and would
    // otherwise survive the call, leaving the browser's screen-sharing indicator on.
    if (screenShareState.active) { try { stopScreenShare('call-ended'); } catch (_) {} }

    if (callState._disconnectTimeout) {
        clearTimeout(callState._disconnectTimeout);
        callState._disconnectTimeout = null;
    }
    callState.status = 'idle';
    if (callState.mediaKex) { window.xchat?.callKexDrop?.(callState.mediaKex.handle); callState.mediaKex = null; }
    callState.mediaE2ee = false;
    callState._pendingMediaKex = null;
    callState.peerId = null;
    callState.peerName = null;
    callState.isVideo = false;
    callState.localStream = null;
    callState.remoteStream = null;
    callState.pc = null;
    callState.callId = null;
    callState.startTime = null;
    callState.muted = false;
    callState.videoOff = false;
    callState.speakerOff = false;
    callState._pendingIceCandidates = [];
    delete callState._pendingOffer;
}

// ============================================================================
// CALL CONTROLS
// ============================================================================

window.toggleMute = function() {
    if (!callState.localStream) return;
    callState.muted = !callState.muted;
    callState.localStream.getAudioTracks().forEach(t => { t.enabled = !callState.muted; });
    const btn = document.getElementById('callMuteBtn');
    if (btn) {
        btn.classList.toggle('active', callState.muted);
        btn.title = callState.muted ? 'Unmute' : 'Mute';
        btn.innerHTML = callState.muted
            ? `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="1" y1="1" x2="23" y2="23"/><path d="M9 9v3a3 3 0 005.12 2.12M15 9.34V4a3 3 0 00-5.94-.6"/><path d="M17 16.95A7 7 0 015 12v-2m14 0v2a7 7 0 01-.11 1.23M12 19v4M8 23h8"/></svg>`
            : `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 1a3 3 0 00-3 3v8a3 3 0 006 0V4a3 3 0 00-3-3z"/><path d="M19 10v2a7 7 0 01-14 0v-2M12 19v4M8 23h8"/></svg>`;
    }
};

window.toggleVideo = function() {
    if (!callState.localStream || !callState.isVideo) return;
    callState.videoOff = !callState.videoOff;
    callState.localStream.getVideoTracks().forEach(t => { t.enabled = !callState.videoOff; });
    const btn = document.getElementById('callVideoBtn');
    if (btn) {
        btn.classList.toggle('active', callState.videoOff);
        btn.title = callState.videoOff ? 'Turn on camera' : 'Turn off camera';
        btn.innerHTML = callState.videoOff
            ? `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="1" y1="1" x2="23" y2="23"/><path d="M15 10l4.553-2.069A1 1 0 0121 8.82v6.36a1 1 0 01-1.447.894L15 14M3 8a2 2 0 00-2 2v4a2 2 0 002 2h10a2 2 0 002-2v-4a2 2 0 00-2-2H3z"/></svg>`
            : `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M15 10l4.553-2.069A1 1 0 0121 8.82v6.36a1 1 0 01-1.447.894L15 14M3 8a2 2 0 00-2 2v4a2 2 0 002 2h10a2 2 0 002-2v-4a2 2 0 00-2-2H3z"/></svg>`;
    }
    // Show/hide local video
    const localVideo = document.getElementById('callLocalVideo');
    if (localVideo) localVideo.style.display = callState.videoOff ? 'none' : 'block';
};

// ── Screen sharing ──────────────────────────────────────────────────────────────
// Replaces the outgoing VIDEO track with a display-capture track via
// RTCRtpSender.replaceTrack(). replaceTrack swaps the media on an already-negotiated
// sender WITHOUT triggering renegotiation, so in a video call (1:1 or group mesh) this
// is a single local operation with no signalling and nothing for the far side to handle —
// their existing <video> element simply starts showing the screen.
//
// A VOICE call has no video transceiver to swap, so the track has to be ADDED, which does
// require renegotiation. That path exists for 1:1 (`call-renegotiate`, built for mobile
// ICE restarts) and is reused here. It does NOT exist for group calls — adding it is a
// real protocol addition across the mesh — so screen sharing from a group VOICE call is
// refused with a clear reason rather than half-working.
//
// Screen AUDIO is deliberately not captured: adding an audio track needs renegotiation
// even in a video call, and browser support for system-audio capture is inconsistent
// (Chrome tab-audio only, Firefox none on Linux). Video only, honestly.
const screenShareState = { active: false, stream: null, cameraTrack: null, addedToVoiceCall: false };

function _screenIsGroup() { return groupCallState.status === 'active'; }

// Every peer connection currently in the call — one for 1:1, N for a group mesh.
function _screenPeerConnections() {
    if (_screenIsGroup()) return [...groupCallState.peers.values()].map((p) => p.pc).filter(Boolean);
    return callState.pc ? [callState.pc] : [];
}

// Senders that are actually transmitting video right now. A voice call has none.
function _screenVideoSenders() {
    return _screenPeerConnections()
        .flatMap((pc) => pc.getSenders().filter((sn) => sn.track && sn.track.kind === 'video'));
}

window.toggleScreenShare = async function () {
    if (screenShareState.active) return stopScreenShare('user');
    return startScreenShare();
};

async function startScreenShare() {
    if (!navigator.mediaDevices?.getDisplayMedia) {
        showCallToast('Screen sharing is not supported in this browser (most mobile browsers cannot do it)');
        return;
    }
    const isGroup = _screenIsGroup();
    if (!isGroup && callState.status !== 'active') { showCallToast('Screen sharing needs an active call'); return; }

    const senders = _screenVideoSenders();
    const isVoiceOnly = senders.length === 0;
    if (isVoiceOnly && isGroup) {
        showCallToast('Start the Ark call with video to share your screen');
        return;
    }

    let stream;
    try {
        stream = await navigator.mediaDevices.getDisplayMedia({
            video: { frameRate: { ideal: 15, max: 30 } },   // 15fps is plenty for a desk/IDE and far cheaper to encode
            audio: false,
        });
    } catch (e) {
        // The user cancelling the picker is not an error worth shouting about.
        if (e.name !== 'NotAllowedError' && e.name !== 'AbortError') {
            console.warn('[Screen] getDisplayMedia failed:', e.name, e.message);
            showCallToast(`Could not start screen sharing: ${e.message || e.name}`);
        }
        return;
    }
    const screenTrack = stream.getVideoTracks()[0];
    if (!screenTrack) { stream.getTracks().forEach((t) => t.stop()); return; }

    screenShareState.stream = stream;
    screenShareState.addedToVoiceCall = false;

    try {
        if (isVoiceOnly) {
            // 1:1 voice call — no video transceiver exists, so add one and renegotiate.
            callState.pc.addTrack(screenTrack, stream);
            screenShareState.addedToVoiceCall = true;
            // The new transceiver must be encrypted like the rest of the call, BEFORE any
            // frame is sent on it.
            armMediaE2ee(callState.pc);
            const offer = await callState.pc.createOffer();
            await callState.pc.setLocalDescription(offer);
            await sendSignal(callState.peerId, { type: 'call-renegotiate', callId: callState.callId, sdp: offer.sdp });
        } else {
            // Remember the camera track so it can be restored when sharing stops. Taken from
            // a sender rather than from localStream, so it is the track actually on the wire.
            screenShareState.cameraTrack = senders[0].track;
            await Promise.all(senders.map((sn) => sn.replaceTrack(screenTrack)));
        }
    } catch (e) {
        console.warn('[Screen] failed to attach screen track:', e.message);
        showCallToast('Could not share the screen — ' + e.message);
        stream.getTracks().forEach((t) => t.stop());
        screenShareState.stream = null;
        return;
    }

    screenShareState.active = true;
    // The browser's own "Stop sharing" control ends the track without touching our UI —
    // without this the app would keep claiming it is sharing a now-dead track.
    screenTrack.addEventListener('ended', () => { stopScreenShare('track-ended'); });
    // Show yourself what you are sharing, so you can tell at a glance.
    if (!isGroup) attachLocalVideo(stream);
    updateScreenShareButtons();
    showCallToast('Sharing your screen');
}

async function stopScreenShare(reason = 'user') {
    if (!screenShareState.active) return;
    const senders = _screenPeerConnections()
        .flatMap((pc) => pc.getSenders().filter((sn) => sn.track && sn.track.kind === 'video'));
    try {
        if (screenShareState.addedToVoiceCall) {
            // Remove the transceiver we added for a voice call and renegotiate back down.
            for (const pc of _screenPeerConnections()) {
                for (const sn of pc.getSenders()) {
                    if (sn.track && sn.track.kind === 'video') pc.removeTrack(sn);
                }
            }
            if (callState.pc && callState.status === 'active') {
                const offer = await callState.pc.createOffer();
                await callState.pc.setLocalDescription(offer);
                await sendSignal(callState.peerId, { type: 'call-renegotiate', callId: callState.callId, sdp: offer.sdp });
            }
        } else if (screenShareState.cameraTrack) {
            // Put the camera back on every peer connection.
            const cam = screenShareState.cameraTrack;
            const live = cam.readyState === 'live' ? cam : null;
            await Promise.all(senders.map((sn) => sn.replaceTrack(live).catch(() => {})));
        }
    } catch (e) {
        console.warn('[Screen] stop failed:', e.message);
    }

    screenShareState.stream?.getTracks().forEach((t) => t.stop());
    screenShareState.stream = null;
    screenShareState.active = false;
    screenShareState.addedToVoiceCall = false;
    screenShareState.cameraTrack = null;

    // Restore the local preview to the camera.
    if (!_screenIsGroup() && callState.localStream && callState.isVideo) attachLocalVideo(callState.localStream);
    // The camera is back on the senders but still carrying the screen-share encoding
    // parameters (full resolution, low framerate) — retune to the right tier for the call.
    applyAdaptiveVideoQuality('screen share ended').catch(() => {});
    updateScreenShareButtons();
    if (reason !== 'call-ended') showCallToast('Stopped sharing your screen');
}
window.stopScreenShare = stopScreenShare;

function updateScreenShareButtons() {
    // getDisplayMedia is absent on iOS Safari and most mobile browsers — showing a button
    // that can only ever fail is worse than not offering it.
    const supported = !!navigator.mediaDevices?.getDisplayMedia;
    const inGroup = _screenIsGroup();
    const inCall = inGroup || callState.status === 'active';
    for (const [id, show] of [
        ['callScreenBtn', supported && inCall && !inGroup],
        ['groupCallScreenBtn', supported && inGroup && groupCallState.isVideo],
    ]) {
        const btn = document.getElementById(id);
        if (!btn) continue;
        btn.style.display = show ? 'flex' : 'none';
        btn.classList.toggle('active', screenShareState.active);
        btn.title = screenShareState.active ? 'Stop sharing your screen' : 'Share screen';
    }
}
window.updateScreenShareButtons = updateScreenShareButtons;

window.toggleSpeaker = function() {
    callState.speakerOff = !callState.speakerOff;
    const remoteAudio = document.getElementById('callRemoteAudio');
    if (remoteAudio) remoteAudio.muted = callState.speakerOff;
    const btn = document.getElementById('callSpeakerBtn');
    if (btn) {
        btn.classList.toggle('active', callState.speakerOff);
        btn.title = callState.speakerOff ? 'Unmute speaker' : 'Mute speaker';
    }
};

// ============================================================================
// MEDIA ATTACHMENT
// ============================================================================

// Some browsers' autoplay policy can silently block non-muted <video>/<audio> playback
// even after a genuine user gesture (Answer/Join click) if enough async time — offer/
// answer/ICE negotiation, which can take a few seconds — passed since that click. The
// previous code's `.play().catch(() => {})` swallowed this rejection completely, which
// is exactly "sometimes I can't see the other person, just black" — srcObject was
// attached correctly, playback just silently never started. Workaround: start muted
// (autoplay for muted media is reliably allowed everywhere), play, then unmute
// immediately after — unmuting an already-playing element doesn't need another gesture.
// If .play() is still rejected, retry on the next real click/touch anywhere on the page.
const _pendingMediaPlays = new Set();

function playMediaRobust(el, { startMuted = false } = {}) {
    if (!el) return;
    const wasMuted = el.muted;
    if (startMuted) el.muted = true;
    el.play().then(() => {
        if (startMuted && !wasMuted) el.muted = false;
        _pendingMediaPlays.delete(el);
    }).catch(e => {
        console.warn('[Call] Media play() blocked, will retry on next interaction:', e.name, e.message);
        _pendingMediaPlays.add(el);
    });
}

function retryBlockedMediaPlays() {
    for (const el of [..._pendingMediaPlays]) {
        el.play().then(() => { el.muted = false; _pendingMediaPlays.delete(el); }).catch(() => {});
    }
}
document.addEventListener('click', retryBlockedMediaPlays);
document.addEventListener('touchstart', retryBlockedMediaPlays);

function attachLocalVideo(stream) {
    const vid = document.getElementById('callLocalVideo');
    if (vid) {
        vid.srcObject = stream;
        vid.style.display = 'block';
        playMediaRobust(vid); // already muted in HTML — no autoplay-policy issue expected
    }
}

function attachRemoteVideo(stream) {
    const vid = document.getElementById('callRemoteVideo');
    if (vid) { vid.srcObject = stream; playMediaRobust(vid, { startMuted: true }); }
}

function attachRemoteAudio(stream) {
    const audio = document.getElementById('callRemoteAudio');
    if (audio) { audio.srcObject = stream; playMediaRobust(audio, { startMuted: true }); }
}

// ============================================================================
// TIMER
// ============================================================================

function startCallTimer() {
    stopCallTimer();
    callState.timerInterval = setInterval(() => {
        const el = document.getElementById('callTimer');
        if (el && callState.startTime) {
            el.textContent = formatCallDuration(Math.floor((Date.now() - callState.startTime) / 1000));
        }
    }, 1000);
}

function stopCallTimer() {
    if (callState.timerInterval) { clearInterval(callState.timerInterval); callState.timerInterval = null; }
}

function formatCallDuration(secs) {
    const h = Math.floor(secs / 3600);
    const m = Math.floor((secs % 3600) / 60).toString().padStart(2, '0');
    const s = (secs % 60).toString().padStart(2, '0');
    return h > 0 ? `${h}:${m}:${s}` : `${m}:${s}`;
}

// ============================================================================
// UI — INCOMING CALL
// ============================================================================

function showIncomingCallUI(signal) {
    const overlay = document.getElementById('callIncomingOverlay');
    if (!overlay) return;
    const name = document.getElementById('callIncomingName');
    const type = document.getElementById('callIncomingType');
    if (name) name.textContent = callState.peerName;
    if (type) type.textContent = signal.isVideo ? 'Incoming video call' : 'Incoming voice call';
    overlay.classList.remove('call-hidden');
    overlay.classList.add('call-visible');
}

function showOutgoingCallUI() {
    const overlay = document.getElementById('callOutgoingOverlay');
    if (!overlay) return;
    const name = document.getElementById('callOutgoingName');
    const type = document.getElementById('callOutgoingType');
    if (name) name.textContent = callState.peerName;
    if (type) type.textContent = callState.isVideo ? 'Video call...' : 'Calling...';
    overlay.classList.remove('call-hidden');
    overlay.classList.add('call-visible');
}

function showActiveCallUI() {
    // Hide ringing overlays
    document.getElementById('callIncomingOverlay')?.classList.remove('call-visible');
    document.getElementById('callIncomingOverlay')?.classList.add('call-hidden');
    document.getElementById('callOutgoingOverlay')?.classList.remove('call-visible');
    document.getElementById('callOutgoingOverlay')?.classList.add('call-hidden');

    const bar = document.getElementById('callActiveBar');
    if (!bar) return;
    const name = document.getElementById('callActiveName');
    if (name) name.textContent = callState.peerName;

    if (callState.isVideo) {
        // Fullscreen video mode: CSS handles layout; just flag it and show video area
        bar.classList.add('call-video-mode');
        const videoArea = document.getElementById('callVideoArea');
        if (videoArea) videoArea.style.display = 'block';
        const videoBtn = document.getElementById('callVideoBtn');
        if (videoBtn) videoBtn.style.display = 'flex';
    } else {
        bar.classList.remove('call-video-mode');
        const videoArea = document.getElementById('callVideoArea');
        if (videoArea) videoArea.style.display = 'none';
        const videoBtn = document.getElementById('callVideoBtn');
        if (videoBtn) videoBtn.style.display = 'none';
    }

    bar.classList.remove('call-hidden', 'call-minimized');
    bar.classList.add('call-visible');
    updateScreenShareButtons();
}

function hideCallUI() {
    document.getElementById('callIncomingOverlay')?.classList.add('call-hidden');
    document.getElementById('callIncomingOverlay')?.classList.remove('call-visible');
    document.getElementById('callOutgoingOverlay')?.classList.add('call-hidden');
    document.getElementById('callOutgoingOverlay')?.classList.remove('call-visible');
    const bar = document.getElementById('callActiveBar');
    if (bar) {
        bar.classList.add('call-hidden');
        bar.classList.remove('call-visible', 'call-video-mode', 'call-minimized');
    }
}

// Minimize a fullscreen video call to a small floating corner widget so the sidebar, plus
// menu, and chat underneath stay usable/clickable — the widget only occupies its own corner,
// it doesn't cover the rest of the viewport the way the fullscreen bar does. Tapping the
// video/tile area (not the control buttons) while minimized restores fullscreen. Reset on
// every new call so it never starts minimized.
window.toggleCallMinimize = function() {
    const bar = document.getElementById('callActiveBar');
    if (!bar) return;
    const minimized = bar.classList.toggle('call-minimized');
    // #callLocalVideo is a separate floating PiP element (not nested in #callActiveBar) that
    // would otherwise visually collide with the new minimized corner widget, since both sit
    // bottom-right — the minimized widget already shows the remote video small, so just hide
    // the local PiP while minimized rather than repositioning two floating boxes around each other.
    const localVideo = document.getElementById('callLocalVideo');
    if (localVideo && callState.isVideo) localVideo.style.display = minimized ? 'none' : 'block';
};
window.toggleGroupCallMinimize = function() {
    document.getElementById('groupCallActiveBar')?.classList.toggle('call-minimized');
};
document.addEventListener('click', (e) => {
    if (e.target.closest('#callVideoArea') && document.getElementById('callActiveBar')?.classList.contains('call-minimized')) {
        window.toggleCallMinimize();
    }
    if (e.target.closest('#groupCallTilesArea') && document.getElementById('groupCallActiveBar')?.classList.contains('call-minimized')) {
        window.toggleGroupCallMinimize();
    }
});

// ============================================================================
// HELPERS
// ============================================================================

function generateCallId() {
    const bytes = crypto.getRandomValues(new Uint8Array(8));
    return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

function showCallToast(msg) {
    if (window.showToast) window.showToast(msg, 'info');
    else console.log('[Call]', msg);
}

function isInAnyCall() {
    return callState.status !== 'idle' || groupCallState.status !== 'idle';
}

// Dispatch a plus-menu voice/video click to the right call type — the same two menu
// items are used for both 1:1 and group chats now.
window.dispatchCallClick = function(isVideo) {
    const active = window.state?.activeChat;
    if (active && window.isGroupKey?.(active)) window.startGroupCall(isVideo);
    else window.startCall(isVideo);
};

// ============================================================================
// GROUP CALLS (mesh) — added 2026-07-06
// ============================================================================
//
// Same signaling transport (/api/signal) and TURN/STUN setup as the 1:1 calls above, just
// fanned out to every group member and tracking N peer connections instead of one. Mesh,
// not an SFU: every participant connects directly to every other participant — reasonable
// for small groups (roughly up to 5-6 active participants; CPU/bandwidth scales with N per
// participant). An SFU (media-relay server) would scale further but needs a whole new
// server-side component this app doesn't have — out of scope unless groups turn out to
// regularly run larger than that.
//
// Discovery protocol (how a late joiner learns about people who joined before them):
//   1. Starting a call: fan out `group-call-invite` to every group member.
//   2. Becoming active (the starter, or anyone who accepts): fan out `group-call-join` to
//      every OTHER group member — once per callId.
//   3. On receiving `group-call-join` for a call I'm also active in, from someone I don't
//      have a peer connection to yet: echo MY OWN `group-call-join` directly back to them
//      (not re-fanned to the whole group — just a targeted reply), then apply a tie-break
//      (lexicographically smaller contactId sends the offer) to decide who initiates the
//      actual WebRTC connection. This way a late joiner learns about every existing
//      participant one at a time (each echoes back individually) without O(N²) fan-out.

const groupCallState = {
    status: 'idle',         // idle | ringing | active
    groupKey: null,         // state.contacts key, e.g. 'group:<id>'
    groupId: null,
    groupName: null,
    callId: null,
    isVideo: false,
    notYetJoined: false,    // true if this device hasn't accepted the group's chat invite yet
    localStream: null,
    muted: false,
    videoOff: false,
    startTime: null,
    timerInterval: null,
    inviterId: null,
    peers: new Map(),       // contactId -> { pc, name, connected, disconnectTimeout }
    greeted: new Set(),     // contactIds we've already echoed a join back to, this call
    pendingIce: new Map(),  // contactId -> [candidate, ...] buffered before that peer's pc exists
};

async function fanOutGroupSignal(groupKey, payload, extraExclude = []) {
    const group = window.state?.contacts?.get(groupKey);
    if (!group || group.type !== 'group') return;
    const myId = window.xchat?.getMyContactId();
    const exclude = new Set([myId, ...extraExclude]);
    const targets = group.members.filter(cid => !exclude.has(cid));
    await Promise.allSettled(targets.map(cid => sendSignal(cid, payload)));
}

async function announceGroupCallJoin() {
    await fanOutGroupSignal(groupCallState.groupKey, {
        type: 'group-call-join',
        callId: groupCallState.callId,
        groupId: groupCallState.groupId,
    });
}

// Called from addGroupMember (xchat.js) right after a new member is added. The original
// group-call-invite fan-out at call-start only reached members who existed then — someone
// added mid-call would otherwise never learn a call is happening at all. Only rings them if
// *this device* is actually the one currently in that group's call; if some other member did
// the adding, the new person still won't be rung (acceptance/call-membership state isn't
// synced between devices — see the same limitation noted for group-call gating above).
window.inviteNewMemberToActiveGroupCall = async function(groupKey, newMemberContactId) {
    if (groupCallState.status !== 'active' || groupCallState.groupKey !== groupKey) return;
    await sendSignal(newMemberContactId, {
        type: 'group-call-invite',
        callId: groupCallState.callId,
        groupId: groupCallState.groupId,
        groupName: groupCallState.groupName,
        isVideo: groupCallState.isVideo,
    });
};

window.startGroupCall = async function(isVideo = false) {
    const groupKey = window.state?.activeChat;
    if (!groupKey || !window.isGroupKey?.(groupKey)) return;
    if (isInAnyCall()) { showCallToast('Already in a call'); return; }

    const group = window.state.contacts.get(groupKey);
    if (!group || group.type !== 'group') return;

    groupCallState.groupKey = groupKey;
    groupCallState.groupId = group.groupId;
    groupCallState.groupName = group.name;
    groupCallState.callId = generateCallId();
    groupCallState.isVideo = isVideo;
    groupCallState.inviterId = window.xchat?.getMyContactId();

    try {
        groupCallState.localStream = await navigator.mediaDevices.getUserMedia({
            audio: { echoCancellation: true, noiseSuppression: true, sampleRate: 48000 },
            video: isVideo ? { width: { ideal: 1280 }, height: { ideal: 720 }, facingMode: 'user' } : false,
        });
    } catch (e) {
        console.error('[Call] getUserMedia failed:', e.name, e.message);
        showCallToast(describeMediaError(e));
        resetGroupCallState();
        return;
    }

    groupCallState.status = 'active';
    groupCallState.startTime = Date.now();
    showGroupCallActiveUI();
    startGroupCallTimer();
    renderGroupCallTiles();

    window.xchat?.sendCallEventMessage(groupKey, `__CALL_EVENT__:${JSON.stringify({ event: 'started', isVideo })}`);

    await fanOutGroupSignal(groupKey, {
        type: 'group-call-invite',
        callId: groupCallState.callId,
        groupId: group.groupId,
        groupName: group.name,
        isVideo,
    });
    await announceGroupCallJoin();
};

function handleGroupCallInvite(signal, fromAddress) {
    if (!signal.callId || !signal.groupId) return;
    if (isInAnyCall()) return; // busy — no explicit busy-signal for group invites yet, just ignore
    if (window.state?.declinedGroupIds?.has(signal.groupId)) return; // already told this group no

    groupCallState.status = 'ringing';
    groupCallState.groupKey = `group:${signal.groupId}`;
    groupCallState.groupId = signal.groupId;
    groupCallState.groupName = signal.groupName || 'Group';
    groupCallState.callId = signal.callId;
    groupCallState.isVideo = !!signal.isVideo;
    groupCallState.inviterId = fromAddress;
    // The call-invite signal (fast, /api/signal, never queued) can arrive before the group
    // chat invite message (slower, /api/relay with delivery-ack+retry) or before the user has
    // gotten around to accepting it — this is a real race, not a bug in one path or the other.
    // Track it so the incoming-call UI can be honest about it instead of ringing as if this
    // were an ordinary group the user has already joined.
    groupCallState.notYetJoined = window.state?.contacts?.get(groupCallState.groupKey)?.type !== 'group';

    stopRingtone();
    playRingtone(false);
    showGroupCallIncomingUI();
}

// "Decline & leave this group" from an incoming call for a group the user hasn't joined yet.
// Stops the ringing call AND makes sure the group itself (invite, buffered messages, any
// future call) is discarded too — whether or not the invite message has arrived yet.
window.declineGroupCallAndGroup = function() {
    const groupId = groupCallState.groupId;
    stopRingtone();
    resetGroupCallState();
    hideGroupCallUI();
    if (groupId) window.declineGroupId?.(groupId);
    showCallToast('Declined group');
};

window.answerGroupCall = async function() {
    if (groupCallState.status !== 'ringing') return;
    stopRingtone();

    // Joining a call for a group whose invite hasn't been accepted yet (or hasn't even
    // arrived yet — see the race noted in handleGroupCallInvite) should also join the group
    // chat itself, best-effort, so the sidebar/messages aren't left in limbo after the call.
    // If the invite message genuinely hasn't arrived yet, this is a harmless no-op — it'll
    // show up in Group Invites normally once it does.
    if (groupCallState.notYetJoined && groupCallState.groupId) {
        await window.acceptGroupInvite?.(groupCallState.groupId);
    }

    try {
        groupCallState.localStream = await navigator.mediaDevices.getUserMedia({
            audio: { echoCancellation: true, noiseSuppression: true, sampleRate: 48000 },
            video: groupCallState.isVideo ? { width: { ideal: 1280 }, height: { ideal: 720 }, facingMode: 'user' } : false,
        });
    } catch (e) {
        console.error('[Call] getUserMedia failed:', e.name, e.message);
        showCallToast(describeMediaError(e));
        resetGroupCallState();
        hideGroupCallUI();
        return;
    }

    groupCallState.status = 'active';
    groupCallState.startTime = Date.now();
    showGroupCallActiveUI();
    startGroupCallTimer();
    renderGroupCallTiles();

    window.xchat?.sendCallEventMessage(groupCallState.groupKey, `__CALL_EVENT__:${JSON.stringify({ event: 'joined', isVideo: groupCallState.isVideo })}`);

    await announceGroupCallJoin();
};

window.declineGroupCall = function() {
    if (groupCallState.status !== 'ringing') return;
    stopRingtone();
    resetGroupCallState();
    hideGroupCallUI();
};

window.leaveGroupCall = function() {
    if (groupCallState.status !== 'active' && groupCallState.status !== 'ringing') return;
    stopRingtone();
    stopGroupCallTimer();

    const { groupKey, callId, groupId, peers } = groupCallState;
    for (const [, entry] of peers) {
        if (entry.disconnectTimeout) clearTimeout(entry.disconnectTimeout);
        if (entry.pc) {
            entry.pc.onicecandidate = null; entry.pc.ontrack = null; entry.pc.onconnectionstatechange = null;
            releaseMediaE2ee(entry.pc);
            entry.pc.close();
        }
    }
    if (groupCallState.localStream) groupCallState.localStream.getTracks().forEach(t => t.stop());

    if (groupKey && callId) {
        fanOutGroupSignal(groupKey, { type: 'group-call-leave', callId, groupId }).catch(() => {});
    }

    if (groupCallState.status === 'active' && groupKey) {
        window.xchat?.sendCallEventMessage(groupKey, `__CALL_EVENT__:${JSON.stringify({ event: 'left', isVideo: groupCallState.isVideo })}`);
    }

    resetGroupCallState();
    hideGroupCallUI();
    showCallToast('Left group call');
};

function resetGroupCallState() {
    // Same reasoning as resetCallState: screen capture outlives the call otherwise.
    if (screenShareState.active) { try { stopScreenShare('call-ended'); } catch (_) {} }

    if (groupCallState.timerInterval) clearInterval(groupCallState.timerInterval);
    for (const [, entry] of groupCallState.peers) {
        if (entry.disconnectTimeout) clearTimeout(entry.disconnectTimeout);
        if (entry.mediaKex) { window.xchat?.callKexDrop?.(entry.mediaKex.handle); entry.mediaKex = null; }
    }
    groupCallState.status = 'idle';
    groupCallState.groupKey = null;
    groupCallState.groupId = null;
    groupCallState.groupName = null;
    groupCallState.callId = null;
    groupCallState.isVideo = false;
    groupCallState.localStream = null;
    groupCallState.muted = false;
    groupCallState.videoOff = false;
    groupCallState.startTime = null;
    groupCallState.timerInterval = null;
    groupCallState.inviterId = null;
    groupCallState.notYetJoined = false;
    groupCallState.peers = new Map();
    groupCallState.greeted = new Set();
    groupCallState.pendingIce = new Map();
}

// ── Adaptive video quality for mesh calls ───────────────────────────────────────
// In a mesh EVERY participant uploads one stream per peer, so uplink is (N-1) x bitrate.
// At 720p/1.2 Mbps that is ~8.7 Mbps for eight people — past what most home connections
// and virtually all mobile links can sustain, which is the real reason mesh calls fall
// apart, not anything in the signalling.
//
// Scaling the encoder down as the call grows keeps total uplink roughly flat instead of
// linear: eight people at 180p costs ~1.3 Mbps instead of 8.7. Applied via RTCRtpSender
// encoding parameters, which take effect WITHOUT renegotiation, so it can be re-applied
// every time someone joins or leaves with no signalling and no interruption.
//
// Screen share is deliberately exempt: legible text is the entire point of sharing a
// screen, and downscaling it to 180p makes it useless. It stays at full resolution and
// a low frame rate, which is the right trade for mostly-static content.
const VIDEO_TIERS = [
    { upTo: 2,        maxBitrate: 1_200_000, scaleDownBy: 1,   label: '720p' },
    { upTo: 4,        maxBitrate:   600_000, scaleDownBy: 1.5, label: '480p' },
    { upTo: 8,        maxBitrate:   300_000, scaleDownBy: 2.5, label: '288p' },
    { upTo: 16,       maxBitrate:   150_000, scaleDownBy: 4,   label: '180p' },
    { upTo: Infinity, maxBitrate:    80_000, scaleDownBy: 6,   label: '120p' },
];
function videoTierFor(participants) {
    return VIDEO_TIERS.find((t) => participants <= t.upTo) || VIDEO_TIERS[VIDEO_TIERS.length - 1];
}

// Beyond this many participants, video is more likely to wreck the call than help it —
// tell people plainly rather than letting it degrade into stutter and dropped audio.
const MESH_VIDEO_SOFT_CAP = 16;

/**
 * Re-apply the right encoder settings to every outgoing video sender.
 * Safe to call repeatedly; a no-op when nothing is sending video.
 */
async function applyAdaptiveVideoQuality(reason = '') {
    // Screen share must keep its resolution — see the note above.
    if (screenShareState.active) return;
    const isGroup = groupCallState.status === 'active';
    const participants = isGroup ? groupCallState.peers.size + 1 : 2;
    const tier = videoTierFor(participants);
    const pcs = isGroup
        ? [...groupCallState.peers.values()].map((p) => p.pc).filter(Boolean)
        : (callState.pc ? [callState.pc] : []);

    let applied = 0;
    for (const pc of pcs) {
        for (const sender of pc.getSenders()) {
            if (!sender.track || sender.track.kind !== 'video') continue;
            try {
                const params = sender.getParameters();
                if (!params.encodings || !params.encodings.length) params.encodings = [{}];
                for (const e of params.encodings) {
                    e.maxBitrate = tier.maxBitrate;
                    e.scaleResolutionDownBy = tier.scaleDownBy;
                    e.maxFramerate = participants > 8 ? 15 : 30;
                }
                await sender.setParameters(params);   // no renegotiation needed
                applied++;
            } catch (e) {
                // Older browsers reject some encoding fields — degrade to whatever they accept
                // rather than losing the video track entirely.
                console.warn('[Call] could not apply video tier:', e.message);
            }
        }
    }
    if (applied) {
        console.log(`[Call] video tier ${tier.label} @ ${(tier.maxBitrate / 1000) | 0}kbps `
            + `for ${participants} participant(s)${reason ? ' (' + reason + ')' : ''}`);
    }
    return tier;
}
window.applyAdaptiveVideoQuality = applyAdaptiveVideoQuality;

async function ensureGroupPeerConnection(peerId) {
    const existing = groupCallState.peers.get(peerId);
    if (existing?.pc) return existing.pc;

    const pc = new RTCPeerConnection(await getIceConfig(true));
    const contact = window.state?.contacts?.get(peerId);
    const name = contact?.x1nsName || window.shortenAddress?.(peerId) || peerId.slice(0, 8);

    const entry = { pc, name, connected: false, disconnectTimeout: null };
    groupCallState.peers.set(peerId, entry);

    if (groupCallState.localStream) {
        groupCallState.localStream.getTracks().forEach(t => pc.addTrack(t, groupCallState.localStream));
        armMediaE2ee(pc, name);   // before any offer/answer touches this connection — see answerCall
        // The call just got bigger: retune EVERY sender, not only this new one, so uplink
        // stays roughly flat as people join. No renegotiation, so this is invisible.
        applyAdaptiveVideoQuality('peer joined').catch(() => {});
    }

    pc.onicecandidate = ({ candidate }) => {
        if (candidate) {
            sendSignal(peerId, {
                type: 'group-call-ice', callId: groupCallState.callId, groupId: groupCallState.groupId,
                candidate: candidate.toJSON(),
            });
        }
    };

    pc.ontrack = ({ streams }) => {
        if (!streams || !streams[0]) return;
        entry.connected = true;
        attachGroupTileStream(peerId, streams[0]);
        renderGroupCallTiles();
    };

    pc.onconnectionstatechange = () => {
        console.log('[Call] Group peer', peerId.slice(0, 8), 'state:', pc.connectionState);
        if (pc.connectionState === 'connected') {
            if (entry.disconnectTimeout) { clearTimeout(entry.disconnectTimeout); entry.disconnectTimeout = null; }
            entry.connected = true;
            renderGroupCallTiles();
        } else if (pc.connectionState === 'failed') {
            removeGroupPeer(peerId, 'connection-lost');
        } else if (pc.connectionState === 'disconnected') {
            entry.disconnectTimeout = setTimeout(() => {
                if (groupCallState.peers.get(peerId)?.pc?.connectionState === 'disconnected') {
                    removeGroupPeer(peerId, 'connection-lost');
                }
            }, 8000);
        }
    };

    pc.oniceconnectionstatechange = () => {
        if (pc.iceConnectionState === 'failed') pc.restartIce();
    };

    renderGroupCallTiles();
    return pc;
}

async function initiateGroupOfferTo(peerId) {
    const pc = await ensureGroupPeerConnection(peerId);
    const entry = groupCallState.peers.get(peerId);
    const armedG = armMediaE2ee(pc, entry?.name);
    if (entry && armedG) { if (entry.mediaKex) window.xchat?.callKexDrop?.(entry.mediaKex.handle); entry.mediaKex = beginMediaKex(); }
    const offer = await pc.createOffer({ offerToReceiveAudio: true, offerToReceiveVideo: groupCallState.isVideo });
    await pc.setLocalDescription(offer);
    await sendSignal(peerId, {
        type: 'group-call-offer', callId: groupCallState.callId, groupId: groupCallState.groupId, sdp: offer.sdp,
        ...(entry?.mediaKex ? { mediaKex: entry.mediaKex.ephPub } : {}),
    });
}

async function flushPendingGroupIce(peerId) {
    const buf = groupCallState.pendingIce.get(peerId);
    if (!buf?.length) return;
    groupCallState.pendingIce.delete(peerId);
    const entry = groupCallState.peers.get(peerId);
    if (!entry?.pc) return;
    for (const cand of buf) {
        try { await entry.pc.addIceCandidate(new RTCIceCandidate(cand)); }
        catch (e) { console.warn('[Call] Buffered group ICE failed:', e.message); }
    }
}

function removeGroupPeer(peerId, reason) {
    const entry = groupCallState.peers.get(peerId);
    if (!entry) return;
    if (entry.disconnectTimeout) clearTimeout(entry.disconnectTimeout);
    if (entry.mediaKex) { window.xchat?.callKexDrop?.(entry.mediaKex.handle); entry.mediaKex = null; }
    if (entry.pc) {
        entry.pc.onicecandidate = null; entry.pc.ontrack = null; entry.pc.onconnectionstatechange = null;
        releaseMediaE2ee(entry.pc);
        entry.pc.close();
    }
    groupCallState.peers.delete(peerId);
    // Call shrank — everyone can afford more bitrate again.
    applyAdaptiveVideoQuality('peer left').catch(() => {});
    groupCallState.greeted.delete(peerId); // allow re-greeting if they rejoin this same call
    renderGroupCallTiles();
    if (groupCallState.status === 'active') showCallToast(`${entry.name} left the call`);
}

async function handleGroupCallSignal(signal, fromAddress) {
    switch (signal.type) {
        case 'group-call-invite':
            handleGroupCallInvite(signal, fromAddress);
            break;

        case 'group-call-join': {
            if (groupCallState.status !== 'active' || signal.callId !== groupCallState.callId) return;
            if (groupCallState.peers.has(fromAddress)) return; // already connected/connecting
            const myId = window.xchat?.getMyContactId();

            if (!groupCallState.greeted.has(fromAddress)) {
                groupCallState.greeted.add(fromAddress);
                sendSignal(fromAddress, {
                    type: 'group-call-join', callId: groupCallState.callId, groupId: groupCallState.groupId,
                });
            }

            await ensureGroupPeerConnection(fromAddress);
            if (myId && myId < fromAddress) await initiateGroupOfferTo(fromAddress);
            break;
        }

        case 'group-call-offer': {
            if (groupCallState.status !== 'active' || signal.callId !== groupCallState.callId) return;
            const pc = await ensureGroupPeerConnection(fromAddress);
            await pc.setRemoteDescription({ type: 'offer', sdp: signal.sdp });
            await flushPendingGroupIce(fromAddress);
            const gEntry = groupCallState.peers.get(fromAddress);
            const gKex = answerMediaKex(signal.mediaKex, groupCallState.callId, fromAddress, window.xchat?.getMyContactId?.());
            const gArmed = armMediaE2ee(pc, gEntry?.name || fromAddress.slice(0, 8));
            const gOn = !!gKex && gArmed && setMediaKeys(pc, gKex.keys.send, gKex.keys.recv);
            if (!gOn) setMediaClear(pc);
            const answer = await pc.createAnswer();
            await pc.setLocalDescription(answer);
            await sendSignal(fromAddress, {
                type: 'group-call-answer', callId: groupCallState.callId, groupId: groupCallState.groupId, sdp: answer.sdp,
                ...(gOn ? { mediaKexCt: gKex.kemCt } : {}),
            });
            if (gEntry) gEntry.mediaE2ee = gOn;
            reportMediaE2ee(gOn, gEntry?.name || fromAddress.slice(0, 8));
            break;
        }

        case 'group-call-answer': {
            if (groupCallState.status !== 'active' || signal.callId !== groupCallState.callId) return;
            const entry = groupCallState.peers.get(fromAddress);
            if (!entry?.pc) return;
            {
                const offered = !!entry.mediaKex;
                const keys = completeMediaKex(entry.mediaKex, signal.mediaKexCt, groupCallState.callId,
                                              window.xchat?.getMyContactId?.(), fromAddress);
                entry.mediaKex = null;
                entry.mediaE2ee = !!keys && setMediaKeys(entry.pc, keys.send, keys.recv);
                entry._kexOutcome = applyKexOutcome(entry.pc, offered, signal.mediaKexCt, keys);
            }
            await entry.pc.setRemoteDescription({ type: 'answer', sdp: signal.sdp });
            armMediaE2ee(entry.pc);
            if (entry._kexOutcome !== 'blocked') reportMediaE2ee(entry.mediaE2ee, entry.name);
            await flushPendingGroupIce(fromAddress);
            break;
        }

        case 'group-call-ice': {
            if (signal.callId !== groupCallState.callId) return;
            const cand = signal.candidate;
            if (!cand || typeof cand !== 'object') return;
            if (cand.candidate !== undefined && typeof cand.candidate !== 'string') return;
            if (cand.sdpMid !== undefined && cand.sdpMid !== null && typeof cand.sdpMid !== 'string') return;
            if (cand.sdpMLineIndex !== undefined && cand.sdpMLineIndex !== null && typeof cand.sdpMLineIndex !== 'number') return;
            const entry = groupCallState.peers.get(fromAddress);
            if (!entry?.pc) {
                const buf = groupCallState.pendingIce.get(fromAddress) || [];
                buf.push(cand);
                groupCallState.pendingIce.set(fromAddress, buf);
                return;
            }
            try { await entry.pc.addIceCandidate(new RTCIceCandidate(cand)); }
            catch (e) { console.warn('[Call] Group ICE add failed:', e.message); }
            break;
        }

        case 'group-call-leave':
            if (signal.callId !== groupCallState.callId) return;
            removeGroupPeer(fromAddress, 'left');
            break;
    }
}

window.toggleGroupMute = function() {
    if (!groupCallState.localStream) return;
    groupCallState.muted = !groupCallState.muted;
    groupCallState.localStream.getAudioTracks().forEach(t => { t.enabled = !groupCallState.muted; });
    const btn = document.getElementById('groupCallMuteBtn');
    if (btn) {
        btn.classList.toggle('active', groupCallState.muted);
        btn.title = groupCallState.muted ? 'Unmute' : 'Mute';
        btn.innerHTML = groupCallState.muted
            ? `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="1" y1="1" x2="23" y2="23"/><path d="M9 9v3a3 3 0 005.12 2.12M15 9.34V4a3 3 0 00-5.94-.6"/><path d="M17 16.95A7 7 0 015 12v-2m14 0v2a7 7 0 01-.11 1.23M12 19v4M8 23h8"/></svg>`
            : `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 1a3 3 0 00-3 3v8a3 3 0 006 0V4a3 3 0 00-3-3z"/><path d="M19 10v2a7 7 0 01-14 0v-2M12 19v4M8 23h8"/></svg>`;
    }
};

window.toggleGroupVideo = function() {
    if (!groupCallState.localStream || !groupCallState.isVideo) return;
    groupCallState.videoOff = !groupCallState.videoOff;
    groupCallState.localStream.getVideoTracks().forEach(t => { t.enabled = !groupCallState.videoOff; });
    const btn = document.getElementById('groupCallVideoBtn');
    if (btn) {
        btn.classList.toggle('active', groupCallState.videoOff);
        btn.title = groupCallState.videoOff ? 'Turn on camera' : 'Turn off camera';
    }
    const selfTile = document.querySelector('.group-call-tile[data-peer="__self__"] video');
    if (selfTile) selfTile.style.display = groupCallState.videoOff ? 'none' : 'block';
};

function startGroupCallTimer() {
    stopGroupCallTimer();
    groupCallState.timerInterval = setInterval(() => {
        const el = document.getElementById('groupCallTimer');
        if (el && groupCallState.startTime) {
            el.textContent = formatCallDuration(Math.floor((Date.now() - groupCallState.startTime) / 1000));
        }
    }, 1000);
}
function stopGroupCallTimer() {
    if (groupCallState.timerInterval) { clearInterval(groupCallState.timerInterval); groupCallState.timerInterval = null; }
}

function escapeHtmlLocal(s) {
    if (window.escapeHtml) return window.escapeHtml(s);
    return String(s).replace(/[&<>"']/g, c => ({ '&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;' }[c]));
}

function showGroupCallIncomingUI() {
    const overlay = document.getElementById('groupCallIncomingOverlay');
    if (!overlay) return;
    const name = document.getElementById('groupCallIncomingName');
    const type = document.getElementById('groupCallIncomingType');
    if (name) name.textContent = groupCallState.groupName;
    if (type) type.textContent = groupCallState.isVideo ? 'Incoming group video call' : 'Incoming group voice call';
    document.getElementById('groupCallNotJoinedNotice')?.classList.toggle('hidden', !groupCallState.notYetJoined);
    document.getElementById('groupCallDeclineGroupBtn')?.classList.toggle('hidden', !groupCallState.notYetJoined);
    overlay.classList.remove('call-hidden');
    overlay.classList.add('call-visible');
}

function showGroupCallActiveUI() {
    document.getElementById('groupCallIncomingOverlay')?.classList.remove('call-visible');
    document.getElementById('groupCallIncomingOverlay')?.classList.add('call-hidden');
    const bar = document.getElementById('groupCallActiveBar');
    if (!bar) return;
    const name = document.getElementById('groupCallActiveName');
    if (name) name.textContent = groupCallState.groupName;
    const videoBtn = document.getElementById('groupCallVideoBtn');
    if (videoBtn) videoBtn.style.display = groupCallState.isVideo ? 'flex' : 'none';
    bar.classList.remove('call-hidden', 'call-minimized');
    bar.classList.add('call-visible');
    updateScreenShareButtons();
    applyAdaptiveVideoQuality('call UI shown').catch(() => {});
    // Be honest at the point it starts to matter rather than letting the call quietly
    // stutter itself to death. Mesh uplink is (N-1) x bitrate — see VIDEO_TIERS.
    if (groupCallState.isVideo && groupCallState.peers.size + 1 > MESH_VIDEO_SOFT_CAP) {
        showCallToast(`Large call (${groupCallState.peers.size + 1}) — video quality is reduced. `
            + `Turning cameras off will make it much more stable.`);
    }
}

function hideGroupCallUI() {
    document.getElementById('groupCallIncomingOverlay')?.classList.add('call-hidden');
    document.getElementById('groupCallIncomingOverlay')?.classList.remove('call-visible');
    const bar = document.getElementById('groupCallActiveBar');
    if (bar) { bar.classList.add('call-hidden'); bar.classList.remove('call-visible', 'call-minimized'); }
    const tiles = document.getElementById('groupCallTiles');
    if (tiles) tiles.innerHTML = '';
}

function renderGroupCallTiles() {
    const container = document.getElementById('groupCallTiles');
    if (!container) return;
    const countEl = document.getElementById('groupCallParticipantCount');
    if (countEl) countEl.textContent = `${groupCallState.peers.size + 1} in call`;

    const wantedIds = new Set(['__self__', ...groupCallState.peers.keys()]);
    for (const el of container.querySelectorAll('[data-peer]')) {
        if (!wantedIds.has(el.dataset.peer)) el.remove();
    }

    if (!container.querySelector('[data-peer="__self__"]')) {
        const tile = document.createElement('div');
        tile.className = 'group-call-tile';
        tile.dataset.peer = '__self__';
        tile.innerHTML = groupCallState.isVideo
            ? `<video autoplay muted playsinline></video><div class="gct-name">You</div>`
            : `<div class="gct-avatar">YOU</div><div class="gct-name">You</div>`;
        container.appendChild(tile);
        if (groupCallState.isVideo && groupCallState.localStream) {
            tile.querySelector('video').srcObject = groupCallState.localStream;
        }
    }

    for (const [peerId, entry] of groupCallState.peers) {
        let tile = container.querySelector(`[data-peer="${CSS.escape(peerId)}"]`);
        if (!tile) {
            tile = document.createElement('div');
            tile.className = 'group-call-tile';
            tile.dataset.peer = peerId;
            tile.innerHTML = groupCallState.isVideo
                ? `<video autoplay playsinline></video><div class="gct-name">${escapeHtmlLocal(entry.name)}</div>`
                : `<div class="gct-avatar">${escapeHtmlLocal(entry.name.slice(0, 2).toUpperCase())}</div><div class="gct-name">${escapeHtmlLocal(entry.name)}</div>`;
            container.appendChild(tile);
        }
        tile.classList.toggle('gct-connecting', !entry.connected);
    }
}

function attachGroupTileStream(peerId, stream) {
    const tile = document.querySelector(`.group-call-tile[data-peer="${CSS.escape(peerId)}"]`);
    if (!tile) return;
    const vid = tile.querySelector('video');
    if (vid) { vid.srcObject = stream; playMediaRobust(vid, { startMuted: true }); }
}

// ============================================================================
// INJECT CALL BUTTONS INTO CHAT HEADER
// Called by xchat-remote.js selectChat after updating the header.
// ============================================================================

window.injectCallButtons = function(address) {
    if (!address || address === 'VAULT' || address === 'STARRED' || address === 'DEMO') return;
    const actions = document.querySelector('.chat-header-actions');
    if (!actions) return;
    // Avoid duplicate injection
    if (actions.querySelector('.call-btn')) return;

    const voiceBtn = document.createElement('button');
    voiceBtn.className = 'call-btn';
    voiceBtn.title = 'Voice call';
    voiceBtn.innerHTML = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 16.92v3a2 2 0 01-2.18 2 19.79 19.79 0 01-8.63-3.07A19.5 19.5 0 013.07 9.81a19.79 19.79 0 01-3.07-8.67A2 2 0 012 0h3a2 2 0 012 1.72 12.84 12.84 0 00.7 2.81 2 2 0 01-.45 2.11L6.11 7.5a16 16 0 006.39 6.39l1.85-1.85a2 2 0 012.11-.45 12.84 12.84 0 002.81.7A2 2 0 0122 13.88v3.04z"/></svg>`;
    voiceBtn.addEventListener('click', () => window.startCall(false));

    const videoBtn = document.createElement('button');
    videoBtn.className = 'call-btn';
    videoBtn.title = 'Video call';
    videoBtn.innerHTML = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M23 19a2 2 0 01-2 2H3a2 2 0 01-2-2V8a2 2 0 012-2h4l2-3h6l2 3h4a2 2 0 012 2z"/><circle cx="12" cy="13" r="4"/></svg>`;
    videoBtn.addEventListener('click', () => window.startCall(true));

    // Insert before the first existing button
    actions.insertBefore(videoBtn, actions.firstChild);
    actions.insertBefore(voiceBtn, actions.firstChild);
};

// ============================================================================
// HOOK INTO xchat-remote.js SSE HANDLER
// Intercepts decrypted messages with the XCHAT_CALL: prefix before they
// are displayed as chat messages.
// ============================================================================

window._xchatCallSignalPrefix = CALL_SIGNAL_PREFIX;

// This is called by the patched processIncomingMessage in xchat-remote.js
window.tryHandleCallSignal = function(content, fromAddress) {
    if (!content.startsWith(CALL_SIGNAL_PREFIX)) return false;
    try {
        const payload = JSON.parse(content.slice(CALL_SIGNAL_PREFIX.length));
        window.processCallSignal(payload, fromAddress);
    } catch (e) {
        console.warn('[Call] Bad signal JSON:', e.message);
    }
    return true; // consumed — do not display as chat message
};

console.log('[xChat Calls] Voice & video call module loaded');
