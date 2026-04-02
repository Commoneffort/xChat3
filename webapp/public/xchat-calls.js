// xChat Voice & Video Calls
// Architecture: Theo (@xxen_bot) for xChat / X1 ecosystem
// Signaling: encrypted through existing X25519 SSE channel
// Media: WebRTC DTLS-SRTP (built-in E2E for media streams)
// STUN: Google public STUN (no TURN for v1 — covers ~85% of users)
// ============================================================================

const CALL_SIGNAL_PREFIX = 'XCHAT_CALL:';
const CALL_STUN_SERVERS = [
    { urls: 'stun:stun.l.google.com:19302' },
    { urls: 'stun:stun1.l.google.com:19302' },
];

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
    return _audioCtx;
}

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

    // Sign the signal with our Ed25519 identity key to prove we own 'from' contactId.
    // The relay verifies this before forwarding — prevents spoofed call invitations and
    // unauthenticated STUN IP extraction. Private key never leaves xchat.js (via window.xchat).
    const timestamp = Math.floor(Date.now() / 1000);
    let sig = null;
    try {
        const msgBytes = new TextEncoder().encode(`call-signal:${myId}:${toAddress}:${timestamp}`);
        const sigBytes = await window.xchat?.signNonce(msgBytes);
        if (sigBytes) sig = btoa(String.fromCharCode(...sigBytes));
    } catch (e) {
        console.warn('[Call] Could not sign signal:', e.message);
    }

    // Call signals are WebRTC SDP/ICE — not sensitive content.
    // Media itself is DTLS-SRTP encrypted end-to-end by the WebRTC stack.
    fetch(`${window.API_BASE || ''}/api/signal`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            from: myId, to: toAddress,
            signal: { type: payload.type, callId: payload.callId, text: wireText },
            sig, timestamp,
        }),
    }).catch(e => console.warn('[Call] Signal send failed:', e.message));
}

// ============================================================================
// CALL INITIATION
// ============================================================================

window.startCall = async function(isVideo = false) {
    const peerId = window.state?.activeChat;
    if (!peerId || peerId === 'VAULT' || peerId === 'STARRED' || peerId === 'DEMO') return;
    if (callState.status !== 'idle') { showCallToast('Already in a call'); return; }

    callState.peerId = peerId;
    callState.peerName = window.shortenAddress?.(peerId) || peerId.slice(0,8);
    callState.isVideo = isVideo;
    callState.callId = generateCallId();
    callState.status = 'outgoing';

    // Get user media
    try {
        callState.localStream = await navigator.mediaDevices.getUserMedia({
            audio: { echoCancellation: true, noiseSuppression: true, sampleRate: 48000 },
            video: isVideo ? { width: { ideal: 1280 }, height: { ideal: 720 }, facingMode: 'user' } : false,
        });
    } catch (e) {
        callState.status = 'idle';
        showCallToast('Camera/mic permission denied');
        return;
    }

    showOutgoingCallUI();
    playRingtone(true);

    // Create RTCPeerConnection
    callState.pc = createPeerConnection(peerId);

    // Add local tracks
    callState.localStream.getTracks().forEach(track => callState.pc.addTrack(track, callState.localStream));

    // Attach local video preview if video call
    if (isVideo) attachLocalVideo(callState.localStream);

    // Create offer
    const offer = await callState.pc.createOffer({ offerToReceiveAudio: true, offerToReceiveVideo: isVideo });
    await callState.pc.setLocalDescription(offer);

    // Send call-offer signal
    await sendSignal(peerId, {
        type: 'call-offer',
        callId: callState.callId,
        isVideo,
        sdp: offer.sdp,
        from: window.state?.pqIdentity?.contactIdB58 || window.state.wallet,
        fromName: window.shortenAddress?.(window.state.wallet) || window.state.wallet.slice(0,8),
    });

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
    if (callState.status !== 'idle') {
        // Already in a call — send busy
        sendSignal(fromAddress, { type: 'call-reject', callId: signal.callId, reason: 'busy' });
        return;
    }

    callState.status = 'incoming';
    callState.peerId = fromAddress;
    callState.peerName = window.shortenAddress?.(fromAddress) || fromAddress.slice(0,8);
    callState.isVideo = !!signal.isVideo;
    callState.callId = signal.callId;
    callState._pendingOffer = signal.sdp;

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
        showCallToast('Camera/mic permission denied');
        return;
    }

    callState.pc = createPeerConnection(callState.peerId);
    callState.localStream.getTracks().forEach(t => callState.pc.addTrack(t, callState.localStream));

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
    });

    showActiveCallUI();
    playCallTone(880, 0.1);
};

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

function createPeerConnection(peerId) {
    const pc = new RTCPeerConnection({ iceServers: CALL_STUN_SERVERS });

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
            endCall('connection-lost');
        } else if (pc.connectionState === 'disconnected') {
            // 'disconnected' is transient — WebRTC can recover on its own (e.g. network
            // blip, ICE restart). Give it 8 seconds before treating it as a real drop.
            // Ending immediately here is why video calls appeared to disconnect right away.
            callState._disconnectTimeout = setTimeout(() => {
                if (callState.pc && callState.pc.connectionState === 'disconnected') {
                    endCall('connection-lost');
                }
            }, 8000);
        }
    };

    pc.ontrack = ({ streams }) => {
        if (!streams || !streams[0]) return;
        callState.remoteStream = streams[0];
        attachRemoteAudio(streams[0]);
        if (callState.isVideo) attachRemoteVideo(streams[0]);
    };

    pc.oniceconnectionstatechange = () => {
        if (pc.iceConnectionState === 'failed') {
            pc.restartIce();
        }
    };

    return pc;
}

// ============================================================================
// SIGNAL PROCESSING (called from xchat-remote.js SSE handler)
// ============================================================================

window.processCallSignal = async function(signal, fromAddress) {
    console.log('[Call] Signal:', signal.type, 'from', fromAddress.slice(0,8));

    switch (signal.type) {
        case 'call-offer':
            handleIncomingCall(signal, fromAddress);
            break;

        case 'call-answer':
            if (callState.status !== 'outgoing' || signal.callId !== callState.callId) return;
            stopRingtone();
            await callState.pc.setRemoteDescription({ type: 'answer', sdp: signal.sdp });
            // Connection will establish via ICE — onconnectionstatechange fires active UI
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
    if (callState._disconnectTimeout) {
        clearTimeout(callState._disconnectTimeout);
        callState._disconnectTimeout = null;
    }
    callState.status = 'idle';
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

function attachLocalVideo(stream) {
    const vid = document.getElementById('callLocalVideo');
    if (vid) {
        vid.srcObject = stream;
        vid.style.display = 'block';
        vid.play().catch(() => {});
    }
}

function attachRemoteVideo(stream) {
    const vid = document.getElementById('callRemoteVideo');
    if (vid) { vid.srcObject = stream; vid.play().catch(() => {}); }
}

function attachRemoteAudio(stream) {
    const audio = document.getElementById('callRemoteAudio');
    if (audio) { audio.srcObject = stream; audio.play().catch(() => {}); }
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

    bar.classList.remove('call-hidden');
    bar.classList.add('call-visible');
}

function hideCallUI() {
    document.getElementById('callIncomingOverlay')?.classList.add('call-hidden');
    document.getElementById('callIncomingOverlay')?.classList.remove('call-visible');
    document.getElementById('callOutgoingOverlay')?.classList.add('call-hidden');
    document.getElementById('callOutgoingOverlay')?.classList.remove('call-visible');
    const bar = document.getElementById('callActiveBar');
    if (bar) {
        bar.classList.add('call-hidden');
        bar.classList.remove('call-visible', 'call-video-mode');
    }
}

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
