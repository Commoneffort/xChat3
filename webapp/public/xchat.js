// xChat PQ — Post-Quantum Encrypted Chat
// ML-KEM-768 key exchange, per-message forward secrecy, no server key storage.

import {
    deriveIdentity, xchatEncapsulate, xchatDecapsulate,
    computeMatchTag, tagsEqual,
    encryptPayload, decryptPayload,
    saveIdentityToSession, loadIdentityFromSession, clearXChatPQSession,
    signContent, verifyContent,
    derivePaymentKey, encryptReceipt, decryptReceipt, signReceipt,
    deriveStealthAddress, claimStealthAddress,
    b64encode, b64decode, b58encode, b58decode,
    IDENTITY_MSG, KEM_VARIANT,
} from './xchat-pq-crypto.js';
import { anchorIdentity, lookupIdentityAnchor } from './xchat-pq-chain.js';
import {
    encryptAndUpload, fetchAndDecrypt,
    encryptAndUploadBookmark, fetchAndDecryptBookmark,
    downloadFile as ipfsDownloadFile,
} from './ipfs-upload.js';
import { edwardsToMontgomeryPriv, edwardsToMontgomeryPub } from '@noble/curves/ed25519';

// ============================================================================
// CONSTANTS
// ============================================================================

const SIGN_MESSAGE = IDENTITY_MSG; // 'xChat PQ v1 — identity'
const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const X1_TESTNET_RPC  = 'https://rpc.testnet.x1.xyz';
const X1_TESTNET_WSS  = 'wss://rpc.testnet.x1.xyz';

// Badge row shown in the chat header to surface the PQ crypto stack
const PQ_STATUS_HTML = `\
<span class="pq-badge" data-tooltip="Post-quantum key encapsulation&#10;ML-KEM-768 (CRYSTALS-Kyber, NIST PQC)&#10;Each message: fresh KEM encapsulation&#10;→ ephemeral shared secret&#10;Relay never sees plaintext.">🔐 ML-KEM-768</span> \
<span class="pq-badge" data-tooltip="Ed25519 message signatures&#10;Keys derived from wallet signature via HKDF&#10;Proves message authenticity without&#10;exposing your wallet key.">✍ Ed25519</span> \
<span class="pq-badge" data-tooltip="AES-256-GCM payload encryption&#10;Key = KEM-derived shared secret&#10;New key per message, never reused.">🛡 AES-256-GCM</span>`;

// Lazy-load @solana/web3.js (needed for PDA derivation + on-chain registration)
// Use esm.sh with pinned version — esm.run lacks required browser polyfills.
const SOLANA_WEB3_CDN = 'https://esm.sh/@solana/web3.js@1.95.3';
let _web3Promise = null;
async function getWeb3() {
    if (window.solanaWeb3) return window.solanaWeb3;
    if (!_web3Promise) {
        _web3Promise = import(SOLANA_WEB3_CDN).then(m => {
            window.solanaWeb3 = m;
            return m;
        }).catch(e => {
            _web3Promise = null;
            throw e;
        });
    }
    return _web3Promise;
}
const DEMO_ADDRESS = 'DEMO';
const DEMO_DELAY_BASE = 2400; // base ms between messages (3x slower)
const DEMO_DELAY_RANDOM = () => 1000 + Math.random() * 4000; // 1-5 seconds random delay
const STREAM_CHUNK_SIZE = 120; // bytes
const STREAM_TTL_MS = 2 * 60 * 1000; // 2 minutes

// Demo conversation messages - educational walkthrough
const DEMO_MESSAGES = [
    { direction: 'received', content: 'Welcome to X1 Encrypted Chat! Want to learn how it works?' },
    { direction: 'sent', content: 'Yes! How does the encryption actually work?' },
    { direction: 'received', content: 'Great question! When you sign in, your wallet signature is used to derive an X25519 encryption keypair using HKDF-SHA256' },
    { direction: 'sent', content: 'So my wallet creates my encryption keys? That\'s clever!' },
    { direction: 'received', content: 'Exactly! Your private encryption key never leaves your device. Only the public key is shared with the server' },
    { direction: 'sent', content: 'What happens when I send a message to someone?' },
    { direction: 'received', content: 'Your client performs ECDH (Elliptic Curve Diffie-Hellman) with the recipient\'s public key to create a shared secret' },
    { direction: 'sent', content: 'And that shared secret encrypts the message?' },
    { direction: 'received', content: 'Yes! Messages are encrypted with AES-256-GCM using that shared secret. Each message has a unique nonce for additional security' },
    { direction: 'sent', content: 'Can the server read our messages?' },
    { direction: 'received', content: 'No! The server only sees encrypted ciphertext. Without your private keys, messages are completely unreadable - even to us' },
    { direction: 'sent', content: 'What about metadata? Can anyone see who I\'m talking to?' },
    { direction: 'received', content: 'The server knows sender/recipient addresses for routing, but message content is fully encrypted end-to-end' },
    { direction: 'sent', content: 'This seems perfect for business use cases!' },
    { direction: 'received', content: 'Absolutely! You can use it for transaction invoicing - send payment requests with encrypted details only the payer can see' },
    { direction: 'sent', content: 'And confirmations too? Like receipts for completed transactions?' },
    { direction: 'received', content: 'Yes! Transaction confirmations, order details, contracts - all securely encrypted between wallet holders' },
    { direction: 'sent', content: 'I notice the checkmarks - single when sent, double when read?' },
    { direction: 'received', content: 'Exactly like Telegram! Single ✓ means delivered, double ✓✓ means the recipient has read it' },
    { direction: 'sent', content: 'This is amazing. Secure wallet-to-wallet messaging on X1! 🔐' },
    { direction: 'received', content: 'Try it out! Click "New Chat" and enter any X1 wallet address to start a secure conversation' },
];

const API_BASE = (() => {
    const path = window.location.pathname;
    const match = path.match(/^\/([^\/]+)/);
    return match ? `/${match[1]}` : '';
})();

// ============================================================================
// STATE
// ============================================================================

const state = {
    wallet: null,
    walletProvider: null,
    pqIdentity: null,         // { mlKemPubKey, mlKemSecretKey, signPrivKey, signPubKey, stealthId, stealthIdB58 }
    contacts: new Map(),      // address -> { mlKemPubKey, signPubKey, stealthIdB58, lastMessage, unread }
    messages: new Map(),      // address -> [messages]
    activeChat: null,
    relayWs: null,            // WebSocket connection to relay server
    seenMessageIds: (() => { try { const r = sessionStorage.getItem('xchat-seen-ids'); return r ? new Set(JSON.parse(r)) : new Set(); } catch { return new Set(); } })(),
    historyLoaded: false,
    pendingContacts: new Map(), // address -> Promise (prevent race conditions)
    lastSyncTimestamp: 0,
    readMessageIds: new Set(),
    replyTo: null,            // { id, content, direction } — message being quoted
    paidRequestIds: new Set(),
    cancelledRequestIds: new Set(),
    vaultBookmarks: new Map(),
    reactions: new Map(),
    claimedStealthTxs: new Set(),
    claimSigs: new Map(),          // originalTxSig → claimTxSig (for recipient receipts)
    pinnedMessages: new Map(),
    pinnedIndex: new Map(),
    selectedMessages: new Set(),
    editingMsg: null,
    ctxMsgId: null,
    ctxMsgDirection: null,
    starredMessages: new Map(),
    linkPreview: null,
};

// ============================================================================
// LINK PREVIEW
// ============================================================================

const URL_REGEX = /https?:\/\/[^\s<>"']+/i;
const TRACKING_PARAMS = ['utm_source','utm_medium','utm_campaign','utm_term','utm_content',
    'fbclid','gclid','gclsrc','dclid','msclkid','twclid','mc_eid','ref','igshid','_hsenc','_hsmi','mkt_tok'];

function cleanUrl(rawUrl) {
    try {
        const u = new URL(rawUrl);
        for (const p of TRACKING_PARAMS) u.searchParams.delete(p);
        return u.toString();
    } catch { return rawUrl; }
}

let _linkPreviewTimer = null;

function scheduleUrlPreview(text) {
    clearTimeout(_linkPreviewTimer);
    const match = text.match(URL_REGEX);
    if (!match) { clearLinkPreviewBar(); return; }
    const url = match[0];
    _linkPreviewTimer = setTimeout(() => fetchAndShowPreview(url), 600);
}

async function fetchAndShowPreview(url) {
    const clean = cleanUrl(url);
    try {
        const res = await fetch(`${API_BASE}/api/og?url=${encodeURIComponent(clean)}`);
        if (!res.ok) return;
        const data = await res.json();
        if (!data.title && !data.description) return;
        state.linkPreview = { url: clean, ...data };
        renderLinkPreviewBar();
    } catch (_) {}
}

function renderLinkPreviewBar() {
    let bar = document.getElementById('linkPreviewBar');
    if (!state.linkPreview) { if (bar) bar.remove(); return; }
    const inputArea = document.getElementById('replyBar')?.parentElement ||
                      document.querySelector('.chat-input-container');
    if (!inputArea) return;
    if (!bar) {
        bar = document.createElement('div');
        bar.id = 'linkPreviewBar';
        bar.style.cssText = 'display:flex;align-items:flex-start;gap:10px;padding:8px 12px;' +
            'background:rgba(255,255,255,0.05);border-left:3px solid var(--accent,#7c3aed);' +
            'border-radius:4px 4px 0 0;font-size:12px;';
        inputArea.insertBefore(bar, inputArea.firstChild);
    }
    const lp = state.linkPreview;
    const img = lp.image ? `<img src="${escapeHtml(lp.image)}" style="width:48px;height:48px;object-fit:cover;border-radius:6px;flex-shrink:0;" onerror="this.remove()">` : '';
    bar.innerHTML = `
        ${img}
        <div style="flex:1;min-width:0;overflow:hidden;">
            <div style="color:var(--accent,#7c3aed);font-size:10px;font-weight:600;margin-bottom:2px;opacity:0.8;">${escapeHtml(lp.siteName || new URL(lp.url).hostname)}</div>
            <div style="color:var(--text-primary);font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${escapeHtml(lp.title || '')}</div>
            ${lp.description ? `<div style="color:var(--text-muted);overflow:hidden;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;">${escapeHtml(lp.description)}</div>` : ''}
        </div>
        <button onclick="clearLinkPreviewBar()" style="background:none;border:none;color:var(--text-muted);cursor:pointer;font-size:16px;line-height:1;padding:0 0 0 4px;">✕</button>
    `;
}

function clearLinkPreviewBar() {
    state.linkPreview = null;
    const bar = document.getElementById('linkPreviewBar');
    if (bar) bar.remove();
}
window.clearLinkPreviewBar = clearLinkPreviewBar;
window.scheduleUrlPreview = scheduleUrlPreview;

// ============================================================================
// READ MESSAGE TRACKING (localStorage persistence)
// ============================================================================

function getReadMessagesKey() {
    return state.wallet ? `xchat_read_${state.wallet}` : null;
}

function loadReadMessages() {
    const key = getReadMessagesKey();
    if (!key) return;

    try {
        const stored = localStorage.getItem(key);
        if (stored) {
            const ids = JSON.parse(stored);
            state.readMessageIds = new Set(ids);
            console.log(`[Read] Loaded ${state.readMessageIds.size} read message IDs`);
        }
    } catch (e) {
        console.error('[Read] Failed to load read messages:', e);
        state.readMessageIds = new Set();
    }
}

function saveReadMessages() {
    const key = getReadMessagesKey();
    if (!key) return;

    try {
        // Keep only the last 10000 message IDs to prevent unbounded growth
        const ids = [...state.readMessageIds].slice(-10000);
        localStorage.setItem(key, JSON.stringify(ids));
    } catch (e) {
        console.error('[Read] Failed to save read messages:', e);
    }
}

function markMessageAsRead(messageId) {
    if (!messageId) return;
    state.readMessageIds.add(messageId);
}

function markChatMessagesAsRead(contactAddress) {
    const messages = state.messages.get(contactAddress) || [];
    let marked = 0;
    for (const msg of messages) {
        if (msg.id && !state.readMessageIds.has(msg.id)) {
            state.readMessageIds.add(msg.id);
            marked++;
        }
    }
    if (marked > 0) {
        saveReadMessages();
    }
}

function isMessageRead(messageId) {
    return state.readMessageIds.has(messageId);
}

// ============================================================================
// STARRED MESSAGES (localStorage persistence)
// ============================================================================

function getStarredKey() {
    return state.wallet ? `xchat_starred_${state.wallet}` : null;
}

function loadStarredMessages() {
    const key = getStarredKey();
    if (!key) return;
    try {
        const stored = localStorage.getItem(key);
        if (stored) {
            const entries = JSON.parse(stored);
            state.starredMessages = new Map(entries);
        }
    } catch (e) { state.starredMessages = new Map(); }
}

function saveStarredMessages() {
    const key = getStarredKey();
    if (!key) return;
    try {
        localStorage.setItem(key, JSON.stringify([...state.starredMessages]));
    } catch (e) {}
}

// ============================================================================
// PINNED MESSAGES (localStorage persistence)
// ============================================================================

function getPinnedKey() {
    return state.wallet ? `xchat_pinned_${state.wallet}` : null;
}

function loadPinnedMessages() {
    const key = getPinnedKey();
    if (!key) return;
    try {
        const stored = localStorage.getItem(key);
        if (stored) {
            const entries = JSON.parse(stored); // [[addr, [{id,content},...]], ...]
            state.pinnedMessages = new Map(entries);
        }
    } catch (e) { state.pinnedMessages = new Map(); }
}

function savePinnedMessages() {
    const key = getPinnedKey();
    if (!key) return;
    try {
        localStorage.setItem(key, JSON.stringify([...state.pinnedMessages]));
    } catch (e) {}
}

// ============================================================================
// BASE58 ENCODING
// ============================================================================

function base58Encode(bytes) {
    if (bytes.length === 0) return '';
    let zeros = 0;
    for (const byte of bytes) {
        if (byte === 0) zeros++;
        else break;
    }
    const digits = [];
    for (const byte of bytes) {
        let carry = byte;
        for (let i = 0; i < digits.length; i++) {
            carry += digits[i] << 8;
            digits[i] = carry % 58;
            carry = Math.floor(carry / 58);
        }
        while (carry > 0) {
            digits.push(carry % 58);
            carry = Math.floor(carry / 58);
        }
    }
    let result = '1'.repeat(zeros);
    for (let i = digits.length - 1; i >= 0; i--) {
        result += BASE58_ALPHABET[digits[i]];
    }
    return result;
}

function base58Decode(str) {
    if (str.length === 0) return new Uint8Array(0);
    const BASE58_MAP = new Map();
    for (let i = 0; i < BASE58_ALPHABET.length; i++) {
        BASE58_MAP.set(BASE58_ALPHABET[i], i);
    }
    let zeros = 0;
    for (const char of str) {
        if (char === '1') zeros++;
        else break;
    }
    const bytes = [];
    for (const char of str) {
        const value = BASE58_MAP.get(char);
        if (value === undefined) throw new Error(`Invalid base58: ${char}`);
        let carry = value;
        for (let i = 0; i < bytes.length; i++) {
            carry += bytes[i] * 58;
            bytes[i] = carry & 0xff;
            carry >>= 8;
        }
        while (carry > 0) {
            bytes.push(carry & 0xff);
            carry >>= 8;
        }
    }
    const result = new Uint8Array(zeros + bytes.length);
    for (let i = 0; i < bytes.length; i++) {
        result[zeros + bytes.length - 1 - i] = bytes[i];
    }
    return result;
}

function bytesToHex(bytes) {
    return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

// ============================================================================
// CRYPTO
// ============================================================================

// PQ crypto helpers — thin wrappers kept for call signal compat
function xchatEncryptForRelay(sharedSecret, plaintext) {
    return encryptPayload(sharedSecret, { content: new TextDecoder().decode(plaintext) });
}
function xchatDecryptFromRelay(sharedSecret, blob) {
    return new TextEncoder().encode(decryptPayload(sharedSecret, blob).content);
}

// ============================================================================
// API
// ============================================================================

// ─── PQ key registration and lookup ───────────────────────────────────────────

async function xchatRegisterKey(wallet, identity, provider) {
    // ML-KEM-768 public keys are 1184 bytes. Solana's max transaction size is
    // 1232 bytes total — not enough to store the full key on-chain in one tx.
    // Key distribution uses the relay (persisted to disk). On-chain stores only
    // a 32-byte stealthId commitment for censorship-resistant identity anchoring.
    await relayAnnounceIdentity(wallet, identity.stealthIdB58, identity);
    await xchatAnchorIdentity(wallet, identity, provider);
    return true;
}

// On-chain identity anchor: stores stealthId + SHA-256(mlKemPubKey||signPubKey).
// Instruction data is only 72 bytes — well within Solana's 1232-byte tx limit.
// Full ML-KEM keys (1184 bytes) stay relay-side; this is a tamper-evident proof.
async function xchatAnchorIdentity(wallet, identity, provider) {
    const web3 = await getWeb3();
    // Compute key_hash = SHA-256(ml_kem_pubkey || sign_pubkey)
    const { sha256 } = await import('@noble/hashes/sha256');
    const combined = new Uint8Array(identity.mlKemPubKey.length + identity.signPubKey.length);
    combined.set(identity.mlKemPubKey, 0);
    combined.set(identity.signPubKey, identity.mlKemPubKey.length);
    const keyHash = sha256(combined);

    // Check if already anchored with same key hash.
    // If the RPC lookup fails (network error), return false to signal "couldn't verify" —
    // this avoids blocking returning users when the RPC is temporarily unavailable.
    try {
        const existing = await lookupIdentityAnchor(identity.stealthIdB58, X1_TESTNET_RPC, web3);
        if (existing && b64encode(existing.keyHash) === b64encode(keyHash)) {
            console.log('[Anchor] Identity already on-chain');
            return true;
        }
    } catch (_) {
        console.warn('[Anchor] RPC lookup failed — skipping anchor, allowing login');
        return false;
    }

    // Not yet registered — anchor is required. Throws on failure (e.g. insufficient XNT).
    await anchorIdentity({
        rpcUrl:        X1_TESTNET_RPC,
        wallet:        provider,
        walletAddress: wallet,
        stealthId:     identity.stealthId,
        keyHash,
        web3,
    });
    console.log('[Anchor] Identity anchored on-chain');
    showToast('PQ identity anchored on-chain ✓', 'success');
    return true;
}

async function relayAnnounceIdentity(wallet, stealthId, identity) {
    try {
        const body = { wallet, stealthId };
        if (identity?.mlKemPubKey) body.mlKemPubKey = b64encode(identity.mlKemPubKey);
        if (identity?.signPubKey)  body.signPubKey  = b64encode(identity.signPubKey);
        await fetch(`${API_BASE}/api/identity`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body),
        });
    } catch (_) {}
}

// Get a contact's ML-KEM pubkey by their wallet address.
// Primary: relay (ephemeral, populated on connect). Fallback: on-chain PDA.
async function lookupContactKey(address) {
    try {
        // Step 1: wallet → identity via relay (fast, no web3 needed)
        const res = await fetch(`${API_BASE}/api/identity/${encodeURIComponent(address)}`);
        const data = await res.json();
        if (!data.stealthId) { console.log('[Lookup] No stealthId for', address.slice(0,8)); return null; }

        // Step 2a: relay already has the key — use it directly
        if (data.mlKemPubKey && data.signPubKey) {
            console.log('[Lookup] Key from relay for', address.slice(0,8));
            return {
                mlKemPubKey: b64decode(data.mlKemPubKey),
                signPubKey:  b64decode(data.signPubKey),
                stealthIdB58: data.stealthId,
            };
        }

        // Relay has stealthId but no key — contact hasn't connected to this server session yet.
        // Full ML-KEM keys are relay-only (too large for on-chain). Contact must reconnect.
        console.log('[Lookup] No key for stealthId', data.stealthId.slice(0,8), '— contact offline or not yet registered');
        return null;
    } catch (e) {
        console.error('[Lookup] Failed:', e.message);
        return null;
    }
}

// Send a PQ-encrypted message to a contact via relay, and optionally post on-chain.
async function xchatSendMessage(from, to, content, opts = {}) {
    const contact = state.contacts.get(to);
    if (!contact?.mlKemPubKey) return null;

    const { kemCt, sharedSecret } = xchatEncapsulate(contact.mlKemPubKey);
    const matchTag = computeMatchTag(sharedSecret);

    const payload = {
        from: state.pqIdentity?.stealthIdB58 || from,
        type: opts.type || 'text',
        content,
        timestamp: Date.now(),
        replyTo: opts.replyTo || undefined,
        linkPreview: opts.linkPreview || undefined,
    };
    if (state.pqIdentity) {
        const recipStealthId = contact.stealthId instanceof Uint8Array
            ? contact.stealthId
            : contact.stealthIdB58 ? b58decode(contact.stealthIdB58) : new Uint8Array(32);
        payload.sig = signContent(state.pqIdentity.signPrivKey, content, payload.timestamp, recipStealthId);
    }

    const blob = encryptPayload(sharedSecret, payload);
    const msgId = Date.now().toString(36) + Math.random().toString(36).slice(2);

    // Send via relay
    const relayRes = await fetch(`${API_BASE}/api/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            to,
            type: 'pq_message',
            id: msgId,
            from,
            kemCt: b64encode(kemCt),
            blob: b64encode(blob),
            matchTag: b64encode(matchTag),
            timestamp: payload.timestamp,
        }),
    });

    const relayData = await relayRes.json().catch(() => ({}));
    if (relayData.delivered === false && !relayData.queued) {
        // Not delivered and not queued (e.g. queue full) — true failure
        showToast('Recipient is offline — message not delivered', 'warning');
        return null;
    }

    return msgId;
}

async function sendReadReceipts(contactAddress) {
    if (!state.wallet) return;
    const messages = state.messages.get(contactAddress) || [];
    const unreadIds = messages
        .filter(m => m.direction === 'received' && !m.readAt)
        .map(m => m.id);

    if (unreadIds.length === 0) return;

    // Mark locally and notify peer via relay
    const now = Date.now();
    for (const msg of messages) {
        if (unreadIds.includes(msg.id)) msg.readAt = now;
    }
    try {
        await fetch(`${API_BASE}/api/relay`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ to: contactAddress, type: 'read_receipt', messageIds: unreadIds, readAt: now }),
        });
    } catch (_) {}
}

// Update message read status from SSE event
function updateMessageReadStatus(messageId, readAt) {
    // Find and update the message in any conversation
    for (const [address, messages] of state.messages) {
        for (const msg of messages) {
            if (msg.id === messageId) {
                msg.readAt = readAt;
                msg.read = true;
                // If this is the active chat, update the checkmark
                if (state.activeChat === address) {
                    const statusEl = document.querySelector(`.message-status[data-msg-id="${messageId}"]`);
                    if (statusEl) {
                        statusEl.classList.remove('sent');
                        statusEl.classList.add('read');
                        statusEl.innerHTML = `<svg viewBox="0 0 20 12" style="overflow:visible"><path fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" d="M1 6l4 4 8-8"/><path fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" d="M9 10l8-8"/></svg>`;
                    }
                }
                return;
            }
        }
    }
}

// ============================================================================
// CONTACT MANAGEMENT
// ============================================================================

async function getOrCreateContact(address) {
    if (state.contacts.has(address)) return state.contacts.get(address);

    if (state.pendingContacts.has(address)) {
        await state.pendingContacts.get(address);
        return state.contacts.get(address);
    }

    const promise = (async () => {
        // Retry up to 3 times with 2s delay — contact may still be connecting
        let keys = null;
        for (let attempt = 0; attempt < 3 && !keys; attempt++) {
            if (attempt > 0) await new Promise(r => setTimeout(r, 2000));
            keys = await lookupContactKey(address);
        }
        if (!keys) {
            console.log('[Contact] Key not found for:', address?.slice(0,8));
            showToast('Contact not found — they need to connect to xChat first', 'warning');
            return null;
        }
        const contact = { mlKemPubKey: keys.mlKemPubKey, signPubKey: keys.signPubKey, stealthIdB58: keys.stealthIdB58, lastMessage: null, unread: 0 };
        state.contacts.set(address, contact);
        persistContact(address, contact);
        if (!state.messages.has(address)) state.messages.set(address, loadPersistedMessages(address));
        return contact;
    })();

    state.pendingContacts.set(address, promise);
    const result = await promise;
    state.pendingContacts.delete(address);
    return result;
}

function getAvatarClass(address) {
    const num = address.charCodeAt(0) % 6 + 1;
    return `avatar-${num}`;
}

function getAvatarLetters(address) {
    // Return first 2 characters of the address
    if (!address || address.length < 2) return address?.charAt(0)?.toUpperCase() || '?';
    return address.slice(0, 2).toUpperCase();
}

const ADDRESS_NAMES = {
    '3MKtPR7rfkDRPsDqUQY1zs3DgQZePBqPUvmH6njtCkno': 'Theo Prime',
};

function shortenAddress(addr) {
    if (!addr || addr.length <= 12) return addr || '-';
    if (ADDRESS_NAMES[addr]) return ADDRESS_NAMES[addr];
    return `${addr.slice(0, 6)}...${addr.slice(-4)}`;
}

// ============================================================================
// MESSAGE HANDLING
// ============================================================================

// Process an incoming PQ message from the relay or on-chain.
// msg: { id, from, kemCt, blob, matchTag, timestamp }
async function processIncomingMessage(msg) {
    // Validate msg.id format: UUID-like or base58/hex up to 128 chars
    if (!msg.id || typeof msg.id !== 'string' || msg.id.length > 128 || !/^[a-zA-Z0-9_\-]+$/.test(msg.id)) return null;
    if (state.seenMessageIds.has(msg.id)) return null;
    state.seenMessageIds.add(msg.id);
    persistSeenId(msg.id);

    if (!state.pqIdentity) return null;

    try {
        const contactAddress = msg.from; // wallet address of sender

        // ML-KEM decapsulate using our secret key
        const kemCt = b64decode(msg.kemCt);
        const blob  = b64decode(msg.blob);
        const matchTag = b64decode(msg.matchTag);

        const sharedSecret = xchatDecapsulate(kemCt, state.pqIdentity.mlKemSecretKey);
        const expectedTag  = computeMatchTag(sharedSecret);

        if (!tagsEqual(expectedTag, matchTag)) {
            // Not intended for us (should not happen on relay since routing is by wallet)
            console.log('[Process] match_tag mismatch for msg', msg.id);
            return null;
        }

        let payload;
        try {
            payload = decryptPayload(sharedSecret, blob);
        } catch (e) {
            console.warn('[Process] AES-GCM failed for msg', msg.id, e.message);
            return {
                id: msg.id, from: msg.from, to: state.wallet,
                content: '[Decryption failed]', timestamp: msg.timestamp,
                direction: 'received', contactAddress, readAt: null, decryptFailed: true,
            };
        }

        const content = payload.content || '';

        // Ensure contact is registered locally
        await getOrCreateContact(contactAddress);

        // ── Ed25519 signature verification ─────────────────────────────────────
        // Verify if the contact has a known signPubKey and the message has a sig.
        // Unsigned messages (older messages, pre-identity) pass through silently.
        // NOTE: non-fatal — log only. Messages signed with wrong recipientStealthId
        // (a transitional bug now fixed in xchatSendMessage) still reach the user.
        if (payload.sig) {
            const contact = state.contacts.get(contactAddress);
            const senderPubKey = contact?.signPubKey;
            const recipientStealthId = state.pqIdentity.stealthId;
            if (senderPubKey) {
                const valid = verifyContent(senderPubKey, payload.sig, content, payload.timestamp, recipientStealthId);
                if (!valid) {
                    console.warn('[Process] Ed25519 signature mismatch for msg', msg.id, 'from', contactAddress.slice(0, 8));
                }
            }
        }

        // ── Call signals ───────────────────────────────────────────────────────
        if (window.tryHandleCallSignal?.(content, contactAddress)) return null;

        // ── Special payloads ───────────────────────────────────────────────────
        if (content.startsWith('__PAYMENT_CANCEL__:')) {
            try {
                const cancel = JSON.parse(content.slice(19));
                if (cancel.requestId) state.cancelledRequestIds.add(cancel.requestId);
            } catch (_) {}
            // Fall through — still stored as a chat bubble
        }
        if (content.startsWith('__REACTION__:')) {
            try {
                const { targetId, emoji } = JSON.parse(content.slice(13));
                applyReaction(targetId, emoji, contactAddress);
                persistReactions();
                if (state.activeChat === contactAddress) renderMessages();
            } catch (_) {}
            return null;
        }
        if (content.startsWith('__EDIT__:')) {
            try {
                const { id: targetId, content: newContent } = JSON.parse(content.slice(9));
                for (const msgs of state.messages.values()) {
                    const m = msgs.find(m => m.id === targetId);
                    if (m) { m.content = newContent; m.text = newContent; m.edited = true; break; }
                }
                if (state.activeChat === contactAddress) renderMessages();
            } catch (_) {}
            return null;
        }

        return {
            id: msg.id,
            from: msg.from,
            to: state.wallet,
            content,
            replyTo: payload.replyTo || null,
            linkPreview: payload.linkPreview || null,
            timestamp: msg.timestamp,
            direction: 'received',
            contactAddress,
            readAt: null,
        };
    } catch (e) {
        console.error('[Process] Unexpected error:', e);
        return null;
    }
}

// ============================================================================
// WEBSOCKET RELAY CONNECTION
// ============================================================================

function connectRelay() {
    if (state.relayWs) return;
    if (!state.wallet) return;

    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    const url = `${proto}//${location.host}/ws?wallet=${encodeURIComponent(state.wallet)}`;
    console.log('[Relay] Connecting to:', url);

    const ws = new WebSocket(url);

    ws.onopen = () => {
        console.log('[Relay] Connected');
        state.relayWs = ws;
        updateConnectionStatus(true);
        // No history replay — relay is ephemeral
        state.historyLoaded = true;
        updateContactsList();
        renderMessages();
    };

    ws.onmessage = async (event) => {
        try {
            const data = JSON.parse(event.data);

            if (data.type === 'connected') {
                updateConnectionStatus(true);
            } else if (data.type === 'pq_message') {
                const decrypted = await processIncomingMessage(data);
                if (decrypted) {
                    hideTypingIndicator(decrypted.contactAddress);
                    addMessageToChat(decrypted.contactAddress, decrypted);
                    if (decrypted.timestamp > state.lastSyncTimestamp) state.lastSyncTimestamp = decrypted.timestamp;
                    const contact = state.contacts.get(decrypted.contactAddress);
                    if (contact) {
                        contact.lastMessage = decrypted;
                        if (state.activeChat !== decrypted.contactAddress && !isMessageRead(decrypted.id)) contact.unread++;
                        if (state.activeChat === decrypted.contactAddress) {
                            markMessageAsRead(decrypted.id);
                            saveReadMessages();
                        }
                    }
                    updateContactsList();
                    if (state.activeChat === decrypted.contactAddress) {
                        renderMessages();
                        if (document.hasFocus()) sendReadReceipts(decrypted.contactAddress);
                    }
                    showNewMessageToast();
                }
            } else if (data.type === 'call_signal') {
                if (data.from && data.signal?.text) {
                    window.tryHandleCallSignal?.(data.signal.text, data.from);
                }
            } else if (data.type === 'typing') {
                showTypingIndicator(data.from);
            } else if (data.type === 'read_receipt') {
                if (Array.isArray(data.messageIds)) {
                    for (const id of data.messageIds) updateMessageReadStatus(id, data.readAt);
                }
            } else if (data.type === 'message_deleted') {
                for (const [addr, msgs] of state.messages) {
                    const idx = msgs.findIndex(m => m.id === data.id);
                    if (idx !== -1) { msgs.splice(idx, 1); if (state.activeChat === addr) renderMessages(); break; }
                }
            } else if (data.type === 'conversation_cleared') {
                const from = data.from;
                if (from && state.contacts.has(from)) {
                    _removeContact(from);
                    showToast('Contact removed the conversation', 'info');
                }
            }
        } catch (e) {
            console.error('[Relay] Parse error:', e);
        }
    };

    ws.onerror = () => updateConnectionStatus(false);

    ws.onclose = () => {
        updateConnectionStatus(false);
        if (state.relayWs === ws) state.relayWs = null;
        console.log('[Relay] Disconnected, reconnecting in 3s...');
        setTimeout(() => { if (state.wallet && !state.relayWs) connectRelay(); }, 3000);
    };
}

function disconnectRelay() {
    if (state.relayWs) {
        state.relayWs.close();
        state.relayWs = null;
    }
    state.historyLoaded = false;
}

// Keep old names as aliases so legacy call sites work
function connectSSE()    { connectRelay(); }
function disconnectSSE() { disconnectRelay(); }

function updateConnectionStatus(online) {
    const status = document.getElementById('connectionStatus');
    if (online) {
        status.innerHTML = '<span class="status-dot online"></span><span>Live</span>';
    } else {
        status.innerHTML = '<span class="status-dot"></span><span>Reconnecting...</span>';
    }
}

// ============================================================================
// UI FUNCTIONS
// ============================================================================

// Rate limiting for new message toasts
const messageToastState = {
    recentToasts: [],      // Timestamps of recent "new message" toasts
    pendingCount: 0,       // Count of messages since last toast
    batchTimeout: null,    // Timeout for showing batched toast
};

function showNewMessageToast() {
    const now = Date.now();
    const TOAST_WINDOW = 5000;  // 5 second window
    const MAX_TOASTS = 3;

    // Clean up old timestamps
    messageToastState.recentToasts = messageToastState.recentToasts.filter(t => now - t < TOAST_WINDOW);

    if (messageToastState.recentToasts.length < MAX_TOASTS) {
        // Under limit - show individual toast
        messageToastState.recentToasts.push(now);
        showToast('New message received!', 'success');
    } else {
        // Over limit - batch them
        messageToastState.pendingCount++;

        // Clear existing batch timeout
        if (messageToastState.batchTimeout) {
            clearTimeout(messageToastState.batchTimeout);
        }

        // Show batched toast after a short delay
        messageToastState.batchTimeout = setTimeout(() => {
            if (messageToastState.pendingCount > 0) {
                showToast(`${messageToastState.pendingCount}+ new messages`, 'success');
                messageToastState.pendingCount = 0;
                messageToastState.recentToasts.push(Date.now());
            }
        }, 1000);
    }
}

function showToast(message, type = 'info') {
    const container = document.getElementById('toastContainer');
    const toast = document.createElement('div');
    toast.className = `toast ${type}`;
    toast.textContent = message;
    container.appendChild(toast);
    setTimeout(() => {
        toast.style.opacity = '0';
        toast.style.transform = 'translateX(100%)';
        setTimeout(() => toast.remove(), 300);
    }, 3000);
}

// Extract a short human-readable preview from raw message content.
// Content can be plain text, a JSON payload (file/reply/linkPreview), or a special marker.
function getMessagePreview(content) {
    if (!content) return 'No messages yet';
    if (content.startsWith('__PAYMENT_REQUEST__:'))  return '💸 Payment request';
    if (content.startsWith('__PAYMENT_CONFIRM__:'))  return '✅ Payment sent';
    if (content.startsWith('__PAYMENT_CANCEL__:'))   return '❌ Payment cancelled';
    if (content.startsWith('__REACTION__:') || content.startsWith('__EDIT__:')) return '';
    if (content.startsWith('{')) {
        try {
            const p = JSON.parse(content);
            if (p.text) return p.text;
            if (p.file) return `📎 ${p.file.name || 'File'}`;
            if (p.replyTo) return p.text || 'Reply';
        } catch (_) {}
    }
    return content;
}

function updateContactsList() {
    try {
        const list = document.getElementById('contactsList');
        if (!list) return;

        let html = '';

        // Vault button — always above Demo
        html += `
            <div class="vault-sidebar-btn" onclick="openVaultPanel()">
                <div class="vault-sidebar-icon">
                    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                        <rect x="3" y="11" width="18" height="11" rx="2" ry="2"/>
                        <path d="M7 11V7a5 5 0 0 1 10 0v4"/>
                        <circle cx="12" cy="16" r="1" fill="currentColor"/>
                    </svg>
                </div>
                <div class="vault-sidebar-label">My Vault</div>
                <div class="vault-sidebar-tag">IPFS</div>
            </div>
        `;

        // Starred button — below vault
        const starCount = state.starredMessages.size;
        html += `
            <div class="starred-sidebar-btn" onclick="openStarredPanel()">
                <div class="starred-sidebar-icon">
                    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                        <polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/>
                    </svg>
                </div>
                <div class="starred-sidebar-label">Starred</div>
                ${starCount > 0 ? `<div class="starred-sidebar-count">${starCount}</div>` : ''}
            </div>
        `;

        // Always show Demo contact first
        const isDemoActive = state.activeChat === DEMO_ADDRESS;
        html += `
            <div class="contact-item ${isDemoActive ? 'active' : ''}" onclick="selectDemo()">
                <div class="contact-avatar" style="background: linear-gradient(135deg, #8b5cf6, #6366f1);">Demo</div>
                <div class="contact-info">
                    <div class="contact-name">Demo Conversation</div>
                    <div class="contact-preview">See how encrypted chat works</div>
                </div>
                <div class="contact-meta">
                    <div class="contact-time"></div>
                </div>
            </div>
        `;

        if (state.contacts.size === 0) {
            list.innerHTML = html;
            return;
        }

        // Sort contacts by last message time
        const sorted = [...state.contacts.entries()].sort((a, b) => {
            const timeA = a[1].lastMessage?.timestamp || 0;
            const timeB = b[1].lastMessage?.timestamp || 0;
            return timeB - timeA;
        });

        for (const [address, contact] of sorted) {
            if (!address || !contact) continue;

            const isActive = state.activeChat === address;
            const preview = contact._typing ? 'typing...' : getMessagePreview(contact.lastMessage?.content);
            const time = contact.lastMessage ? formatTime(contact.lastMessage.timestamp) : '';

            // Escape the address for onclick to prevent injection
            const escapedAddress = address.replace(/'/g, "\\'");

            html += `
                <div class="contact-item ${isActive ? 'active' : ''}" onclick="selectChat('${escapedAddress}')">
                    <div class="contact-avatar ${getAvatarClass(address)}">${getAvatarLetters(address)}</div>
                    <div class="contact-info">
                        <div class="contact-name">${shortenAddress(address)}</div>
                        <div class="contact-preview ${contact._streaming ? 'streaming' : ''}">${escapeHtml(preview.slice(0, 30))}${preview.length > 30 ? '...' : ''}</div>
                    </div>
                    <div class="contact-meta">
                        <div class="contact-time">${time}</div>
                        ${contact.unread > 0 ? `<div class="contact-unread">${contact.unread}</div>` : ''}
                    </div>
                </div>
            `;
        }
        list.innerHTML = html;
    } catch (e) {
        console.error('[updateContactsList] Error:', e);
    }
}

function formatTime(timestamp) {
    const date = new Date(timestamp);
    const now = new Date();
    const diff = now - date;

    if (diff < 24 * 60 * 60 * 1000) {
        return date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    } else if (diff < 7 * 24 * 60 * 60 * 1000) {
        return date.toLocaleDateString([], { weekday: 'short' });
    } else {
        return date.toLocaleDateString([], { month: 'short', day: 'numeric' });
    }
}

function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

/** Only allow http(s) URLs in href/src attributes — blocks javascript: and data: URIs. */
function safeUrl(url) {
    try {
        const u = new URL(url);
        return (u.protocol === 'https:' || u.protocol === 'http:') ? url : '#';
    } catch { return '#'; }
}

const SEEN_IDS_KEY = 'xchat-seen-ids';
function loadSeenIds() {
    try {
        const raw = sessionStorage.getItem(SEEN_IDS_KEY);
        return raw ? new Set(JSON.parse(raw)) : new Set();
    } catch { return new Set(); }
}
function persistSeenId(id) {
    try {
        const arr = [...state.seenMessageIds];
        // Cap at 2000 to bound storage; keep newest
        const trimmed = arr.length > 2000 ? arr.slice(-2000) : arr;
        sessionStorage.setItem(SEEN_IDS_KEY, JSON.stringify(trimmed));
    } catch {}
}

/**
 * Render markdown-formatted text to HTML.
 * Handles: bold, italic, code blocks, inline code, lists, headings, line breaks.
 */
function renderMarkdown(text) {
    // Escape HTML first
    let html = escapeHtml(text);

    // Code blocks (```...```)
    html = html.replace(/```(\w*)\n?([\s\S]*?)```/g, '<pre><code>$2</code></pre>');

    // Inline code (`...`)
    html = html.replace(/`([^`]+)`/g, '<code>$1</code>');

    // Bold (**...**)
    html = html.replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>');

    // Italic (*...*)
    html = html.replace(/\*(.+?)\*/g, '<em>$1</em>');

    // Split into lines for block-level processing
    const lines = html.split('\n');
    const result = [];
    let inList = false;
    let lastWasBreak = false;

    for (const line of lines) {
        const trimmed = line.trim();

        // Horizontal rule (--- or ***)
        if (/^[-*_]{3,}$/.test(trimmed)) {
            if (inList) { result.push('</ul>'); inList = false; }
            result.push('<hr style="border:none;border-top:1px solid rgba(255,255,255,0.1);margin:6px 0">');
            lastWasBreak = true;
        }
        // Headings
        else if (trimmed.startsWith('### ')) {
            if (inList) { result.push('</ul>'); inList = false; }
            result.push(`<strong>${trimmed.slice(4)}</strong>`);
            lastWasBreak = false;
        } else if (trimmed.startsWith('## ')) {
            if (inList) { result.push('</ul>'); inList = false; }
            result.push(`<strong>${trimmed.slice(3)}</strong>`);
            lastWasBreak = false;
        } else if (trimmed.startsWith('# ')) {
            if (inList) { result.push('</ul>'); inList = false; }
            result.push(`<strong>${trimmed.slice(2)}</strong>`);
            lastWasBreak = false;
        }
        // List items (- or * with space, but not italic like *word*)
        else if (/^[-] /.test(trimmed) || /^\* /.test(trimmed)) {
            if (!inList) { result.push('<ul>'); inList = true; }
            result.push(`<li>${trimmed.slice(2)}</li>`);
            lastWasBreak = false;
        }
        // Numbered list items (1. 2. etc)
        else if (/^\d+\.\s/.test(trimmed)) {
            if (!inList) { result.push('<ol>'); inList = 'ol'; }
            result.push(`<li>${trimmed.replace(/^\d+\.\s/, '')}</li>`);
            lastWasBreak = false;
        }
        // Empty line — collapse consecutive blanks into one break
        else if (trimmed === '') {
            if (inList) { result.push(inList === 'ol' ? '</ol>' : '</ul>'); inList = false; lastWasBreak = true; }
            if (!lastWasBreak) { result.push('<div style="height:0.6em"></div>'); lastWasBreak = true; }
        }
        // Regular text
        else {
            if (inList) { result.push(inList === 'ol' ? '</ol>' : '</ul>'); inList = false; }
            result.push(line);
            lastWasBreak = false;
        }
    }
    if (inList) result.push(inList === 'ol' ? '</ol>' : '</ul>');

    return result.join('');
}

const MSG_STORAGE_MAX        = 200; // messages per conversation kept in localStorage

// All storage keys are scoped to state.wallet to prevent data leakage between accounts.
function contactStorageKey(address) {
    return `xchat-contact-${state.wallet}-${address}`;
}
function msgStorageKey(address) {
    return `xchat-msgs-${state.wallet}-${address}`;
}
function contactStoragePrefix() {
    return `xchat-contact-${state.wallet}-`;
}

function persistContact(address, contact) {
    if (!state.wallet) return;
    try {
        const storable = {
            mlKemPubKey: b64encode(contact.mlKemPubKey),
            signPubKey:  b64encode(contact.signPubKey),
            stealthIdB58: contact.stealthIdB58,
        };
        localStorage.setItem(contactStorageKey(address), JSON.stringify(storable));
    } catch (_) {}
}

function loadPersistedContacts() {
    if (!state.wallet) return;
    const prefix = contactStoragePrefix();
    try {
        for (let i = 0; i < localStorage.length; i++) {
            const key = localStorage.key(i);
            if (!key?.startsWith(prefix)) continue;
            const address = key.slice(prefix.length);
            if (state.contacts.has(address)) continue;
            const raw = localStorage.getItem(key);
            if (!raw) continue;
            const saved = JSON.parse(raw);
            if (!saved?.mlKemPubKey) continue;
            const toU8 = v => typeof v === 'string' ? b64decode(v) : new Uint8Array(Object.values(v));
            if (!state.messages.has(address)) state.messages.set(address, loadPersistedMessages(address));
            const msgs = state.messages.get(address);
            const lastMessage = msgs?.length ? msgs[msgs.length - 1] : null;
            state.contacts.set(address, {
                mlKemPubKey: toU8(saved.mlKemPubKey),
                signPubKey:  toU8(saved.signPubKey),
                stealthIdB58: saved.stealthIdB58,
                lastMessage,
                unread: 0,
            });
        }
    } catch (_) {}
}

function persistMessages(address) {
    try {
        const msgs = state.messages.get(address) || [];
        // Only persist non-streaming messages; trim to last MAX
        const storable = msgs.filter(m => !m.is_streaming_placeholder && !m.streaming)
                             .slice(-MSG_STORAGE_MAX);
        localStorage.setItem(msgStorageKey(address), JSON.stringify(storable));
    } catch (_) {}
}

function loadPersistedMessages(address) {
    try {
        const raw = localStorage.getItem(msgStorageKey(address));
        if (!raw) return [];
        return JSON.parse(raw);
    } catch (_) { return []; }
}

function reactionsStorageKey() {
    return `xchat-reactions-${state.wallet}`;
}

/**
 * Attach an encrypted receipt blob to a payment conf object (mutates conf).
 * Receipt fields are in deterministic order for stable JSON signing.
 * No-op if pqIdentity is unavailable.
 */
function attachPaymentReceipt(conf) {
    if (!state.pqIdentity || !conf.txSignature || conf.txSignature === 'pending') return;
    try {
        const receiptObj = {
            txSignature: conf.txSignature,
            amount:      conf.amount,
            memo:        conf.memo || '',
            fromWallet:  conf.fromWallet || '',
            toWallet:    conf.toWallet || '',
            paidAt:      conf.paidAt,
            explorerUrl: conf.explorerUrl,
        };
        const paymentKey = derivePaymentKey(state.pqIdentity.signPrivKey, conf.txSignature);
        const { iv, ct } = encryptReceipt(paymentKey, receiptObj);
        const sig = signReceipt(state.pqIdentity.signPrivKey, receiptObj);
        conf.receiptIv  = b64encode(iv);
        conf.receiptCt  = b64encode(ct);
        conf.receiptSig = b64encode(sig);
        conf.receiptPub = b64encode(state.pqIdentity.signPubKey);
    } catch (e) {
        console.warn('[Receipt] Failed to attach encrypted receipt:', e);
    }
}

function persistReactions() {
    if (!state.wallet) return;
    try {
        const obj = {};
        for (const [msgId, emojiMap] of state.reactions) {
            obj[msgId] = {};
            for (const [emoji, senders] of emojiMap) {
                obj[msgId][emoji] = [...senders];
            }
        }
        localStorage.setItem(reactionsStorageKey(), JSON.stringify(obj));
    } catch (_) {}
}

function loadPersistedReactions() {
    if (!state.wallet) return;
    try {
        const raw = localStorage.getItem(reactionsStorageKey());
        if (!raw) return;
        const obj = JSON.parse(raw);
        for (const [msgId, emojiMap] of Object.entries(obj)) {
            const m = new Map();
            for (const [emoji, senders] of Object.entries(emojiMap)) {
                m.set(emoji, new Set(senders));
            }
            state.reactions.set(msgId, m);
        }
    } catch (_) {}
}

function persistClaimedStealth() {
    if (!state.wallet) return;
    try {
        localStorage.setItem(`xchat-stealth-claimed-${state.wallet}`, JSON.stringify([...state.claimedStealthTxs]));
    } catch (_) {}
}

function loadClaimedStealth() {
    if (!state.wallet) return;
    try {
        const raw = localStorage.getItem(`xchat-stealth-claimed-${state.wallet}`);
        if (raw) JSON.parse(raw).forEach(id => state.claimedStealthTxs.add(id));
    } catch (_) {}
}

function persistClaimSigs() {
    if (!state.wallet) return;
    try {
        const obj = {};
        for (const [k, v] of state.claimSigs) obj[k] = v;
        localStorage.setItem(`xchat-claim-sigs-${state.wallet}`, JSON.stringify(obj));
    } catch (_) {}
}

function loadClaimSigs() {
    if (!state.wallet) return;
    try {
        const raw = localStorage.getItem(`xchat-claim-sigs-${state.wallet}`);
        if (raw) {
            const obj = JSON.parse(raw);
            for (const [k, v] of Object.entries(obj)) state.claimSigs.set(k, v);
        }
    } catch (_) {}
}

function addMessageToChat(address, message) {
    if (!state.messages.has(address)) {
        state.messages.set(address, loadPersistedMessages(address));
    }
    state.messages.get(address).push(message);
    if (!message.is_streaming_placeholder && !message.streaming) {
        persistMessages(address);
    }
}

function ensureStreamPlaceholder(contactAddress, streamId) {
    const messages = state.messages.get(contactAddress) || [];
    const existing = messages.find(m => m.stream_id === streamId && m.is_streaming_placeholder);
    if (existing) return existing;

    const placeholder = {
        id: `stream-${streamId}`,
        stream_id: streamId,
        from: null,
        to: null,
        content: '',
        timestamp: Date.now(),
        direction: 'received',
        is_streaming_placeholder: true,
        streaming: true,
    };
    addMessageToChat(contactAddress, placeholder);
    return placeholder;
}

function updateStreamingPlaceholder(contactAddress, streamId, content, isFinal) {
    const messages = state.messages.get(contactAddress) || [];
    const placeholder = messages.find(m => m.stream_id === streamId && m.is_streaming_placeholder);
    if (!placeholder) return;
    placeholder.content = content;
    placeholder.streaming = !isFinal;
    if (isFinal) {
        placeholder.is_streaming_placeholder = false;
    }
}

function pruneExpiredStreams() {
    // No-op: streaming is removed in PQ mode (whole blobs sent per message)
}


// ============================================================================
// REPLY-TO (quote a message)
// ============================================================================

window.setReplyTo = function(msgId, msgContent, msgDirection) {
    state.replyTo = { id: msgId, content: msgContent, direction: msgDirection };
    renderReplyBar();
};

// Reads from data-* attributes — avoids JS-string injection in ondblclick handlers
window.handleMsgDblClick = function(el) {
    window.setReplyTo(el.dataset.msgId, el.dataset.text || '', el.dataset.direction);
};

window.clearReplyTo = function() {
    state.replyTo = null;
    renderReplyBar();
};

function renderReplyBar() {
    let bar = document.getElementById('replyBar');
    if (!state.replyTo) {
        if (bar) bar.remove();
        return;
    }
    if (!bar) {
        // Insert above the input area
        const inputArea = document.getElementById('inputArea') ||
                          document.querySelector('.input-area') ||
                          document.querySelector('.chat-input-container');
        if (!inputArea) return;
        bar = document.createElement('div');
        bar.id = 'replyBar';
        bar.style.cssText = 'display:flex;align-items:center;gap:8px;padding:6px 12px;' +
            'background:rgba(255,255,255,0.05);border-left:3px solid var(--accent,#7c3aed);' +
            'border-radius:4px 4px 0 0;font-size:13px;color:var(--text-muted,#aaa);';
        inputArea.insertBefore(bar, inputArea.firstChild);
    }
    const preview = (state.replyTo.content || '').replace(/<[^>]+>/g, '').slice(0, 80);
    bar.innerHTML = `
        <div style="flex:1;overflow:hidden;white-space:nowrap;text-overflow:ellipsis;">
            <span style="color:var(--accent,#7c3aed);font-weight:600;">Replying to </span>${escapeHtml(preview)}${preview.length >= 80 ? '…' : ''}
        </div>
        <button onclick="clearReplyTo()" style="background:none;border:none;color:var(--text-muted,#aaa);cursor:pointer;font-size:16px;padding:0 4px;">&times;</button>
    `;
}

// ============================================================================
// PAYMENT MESSAGE RENDERING
// ============================================================================

// Shared inline styles for payment cards — bypasses CSS caching
const PAY_CARD_BASE = `border-radius:0;padding:18px 20px;min-width:220px;max-width:320px;`;
const PAY_CARD         = PAY_CARD_BASE + `background:rgba(0,255,255,0.1);border:1px solid rgba(0,255,255,0.55);`;
const PAY_CARD_CONFIRM = PAY_CARD_BASE + `background:rgba(255,255,255,0.08);border:1px solid rgba(255,255,255,0.3);`;
const PAY_CARD_CANCEL  = PAY_CARD_BASE + `background:rgba(239,68,68,0.13);border:1px solid rgba(239,68,68,0.45);`;
const PAY_HDR_REQUEST = `font-size:13px;font-weight:700;text-transform:uppercase;letter-spacing:1px;color:#00ffff;margin-bottom:12px;`;
const PAY_HDR_SENT    = `font-size:13px;font-weight:700;text-transform:uppercase;letter-spacing:1px;color:rgba(255,255,255,0.7);margin-bottom:12px;`;
const PAY_HDR_RECV    = `font-size:13px;font-weight:700;text-transform:uppercase;letter-spacing:1px;color:#00ffff;margin-bottom:12px;`;
const PAY_HDR_CANCEL  = `font-size:13px;font-weight:700;text-transform:uppercase;letter-spacing:1px;color:rgba(248,113,113,0.9);margin-bottom:12px;`;
const PAY_AMOUNT  = `font-size:32px;font-weight:700;color:#ffffff;margin-bottom:6px;font-family:'SF Mono',Monaco,monospace;letter-spacing:-0.5px;`;
const PAY_MEMO    = `font-size:16px;color:rgba(255,255,255,0.7);margin-bottom:6px;`;
const PAY_EXPIRES = `font-size:13px;color:rgba(255,255,255,0.5);margin-bottom:16px;`;
const PAY_TIME    = `font-size:12px;color:rgba(255,255,255,0.45);margin-top:12px;`;
const PAY_ACTIONS = `display:flex;gap:8px;`;
const BTN_PAY    = `padding:8px 20px;border-radius:0;font-size:14px;font-weight:700;cursor:pointer;background:#00ffff;border:none;color:#000000;`;
const BTN_CANCEL = `padding:8px 20px;border-radius:0;font-size:14px;font-weight:600;cursor:pointer;background:rgba(239,68,68,0.1);border:1px solid rgba(239,68,68,0.45);color:#f87171;`;

function renderMessageContent(content, isSent, fulfilledIds = new Set(), time = '', cancelledIds = new Set()) {
    const timeHtml = time ? `<div style="${PAY_TIME}">${time}</div>` : '';
    if (content.startsWith('__PAYMENT_REQUEST__:')) {
        try {
            const req = JSON.parse(content.slice(20));
            const xntRaw = BigInt(req.amount);
            const xntWhole = (xntRaw / 1_000_000_000n).toString();
            const xntFrac = (xntRaw % 1_000_000_000n).toString().padStart(9, '0').replace(/0+$/, '');
            const xnt = xntFrac ? `${xntWhole}.${xntFrac} XNT` : `${xntWhole} XNT`;
            const expired = Date.now() > req.expiresAt;
            const fulfilled = fulfilledIds.has(req.id);
            const cancelled = cancelledIds.has(req.id);
            const memoSafe = escapeHtml(req.memo || '');
            let actionHtml = '';
            if (fulfilled) {
                actionHtml = `<span style="font-size:14px;font-weight:700;color:#00ffff;">Paid</span>`;
            } else if (cancelled) {
                actionHtml = `<span style="font-size:14px;font-weight:700;color:#f87171;">Cancelled</span>`;
            } else if (!isSent && !expired) {
                actionHtml = `<button style="${BTN_PAY}" data-req-id="${escapeHtml(req.id)}" data-recip="${escapeHtml(req.recipientAddress||'')}" data-amount="${escapeHtml(req.amount)}" data-memo="${escapeHtml(req.memo||'')}" onclick="confirmPayment(this.dataset.reqId,this.dataset.recip,this.dataset.amount,this.dataset.memo)">Pay ${xnt}</button>`;
            } else if (isSent && !fulfilled && !cancelled) {
                actionHtml = `<button style="${BTN_CANCEL}" data-req-id="${escapeHtml(req.id)}" onclick="cancelPayment(this.dataset.reqId)">Cancel</button>`;
            }
            const statusLine = fulfilled
                ? `<div style="${PAY_EXPIRES}color:#00ffff;">Fulfilled</div>`
                : cancelled
                ? `<div style="${PAY_EXPIRES}color:#f87171;">Cancelled</div>`
                : `<div style="${PAY_EXPIRES}">${expired ? 'Expired' : 'Expires ' + new Date(req.expiresAt).toLocaleDateString()}</div>`;
            return `<div style="${PAY_CARD}">
        <div style="${PAY_HDR_REQUEST}">Payment Request</div>
        <div style="${PAY_AMOUNT}">${xnt}</div>
        <div style="${PAY_MEMO}">${memoSafe}</div>
        ${statusLine}
        <div style="${PAY_ACTIONS}">${actionHtml}</div>
        ${timeHtml}
      </div>`;
        } catch(e) { return escapeHtml(content); }
    }
    if (content.startsWith('__PAYMENT_CONFIRM__:')) {
        try {
            const conf = JSON.parse(content.slice(20));
            const xntRaw = BigInt(conf.amount);
            const xntWhole = (xntRaw / 1_000_000_000n).toString();
            const xntFrac = (xntRaw % 1_000_000_000n).toString().padStart(9, '0').replace(/0+$/, '');
            const xnt = xntFrac ? `${xntWhole}.${xntFrac} XNT` : `${xntWhole} XNT`;
            const explorerUrl = conf.explorerUrl || `https://explorer.testnet.x1.xyz/tx/${conf.txSignature}`;
            const txLink = conf.txSignature && conf.txSignature !== 'pending'
                ? `<a href="${safeUrl(explorerUrl)}" target="_blank" style="color:rgba(255,255,255,0.5);font-size:13px;word-break:break-all;">View on Explorer ↗</a>`
                : '<span style="color:rgba(255,255,255,0.4);font-size:13px;">TX pending</span>';
            const hdr = isSent ? PAY_HDR_SENT : PAY_HDR_RECV;
            const label = isSent ? 'Payment Sent' : 'Payment Received';
            const memoLine = conf.memo ? `<div style="${PAY_MEMO}">${escapeHtml(conf.memo)}</div>` : '';
            const paidLine = `<div style="font-size:13px;color:rgba(255,255,255,0.55);margin-top:2px;">Paid ${new Date(conf.paidAt).toLocaleString()}</div>`;
            const RBTN = 'background:transparent;border:1px solid rgba(0,255,255,0.4);color:#00ffff;font-size:11px;padding:3px 8px;cursor:pointer;border-radius:0;margin-top:5px;margin-right:4px;';
            const confB64 = btoa(JSON.stringify(conf));
            // Sent: always show Proof of Payment + Full Disclosure
            const receiptBtns = isSent ? `
                <button onclick="downloadPaymentReceipt('payment','${confB64}')" style="${RBTN}">⬇ Proof of Payment</button>
                <button onclick="downloadPaymentReceipt('full','${confB64}')" style="${RBTN}">⬇ Full Disclosure</button>` : '';
            // Received: show Proof of Receipt + Full Disclosure only after claim (claimSig available)
            const receivedClaimSig = !isSent && state.claimSigs.get(conf.txSignature);
            const receivedReceiptBtns = (!isSent && receivedClaimSig) ? `
                <button onclick="downloadPaymentReceipt('receipt','${confB64}')" style="${RBTN}">⬇ Proof of Receipt</button>
                <button onclick="downloadPaymentReceipt('full','${confB64}')" style="${RBTN}">⬇ Full Disclosure</button>` : '';
            const claimBtn = (!isSent && conf.stealthEphPub && !state.claimedStealthTxs.has(conf.txSignature))
                ? `<button onclick="claimStealthPayment(this)" data-conf="${confB64}" style="background:#00ffff;border:none;color:#000;font-size:12px;padding:4px 10px;cursor:pointer;border-radius:0;margin-top:6px;font-weight:700;">⬇ Claim to Wallet</button>`
                : (!isSent && conf.stealthEphPub && state.claimedStealthTxs.has(conf.txSignature))
                    ? `<span style="color:rgba(0,255,255,0.6);font-size:12px;margin-top:6px;display:inline-block;">✓ Claimed</span>`
                    : '';
            return `<div style="${PAY_CARD_CONFIRM}">
        <div style="${hdr}">${label}</div>
        <div style="${PAY_AMOUNT}">${xnt}</div>
        ${memoLine}
        ${paidLine}
        <div style="${PAY_ACTIONS}">${txLink}${receiptBtns}${receivedReceiptBtns}${claimBtn}</div>
        ${timeHtml}
      </div>`;
        } catch(e) { return escapeHtml(content); }
    }
    if (content.startsWith('__PAYMENT_CANCEL__:')) {
        return `<div style="${PAY_CARD_CANCEL}">
        <div style="${PAY_HDR_CANCEL}">Payment Cancelled</div>
        ${timeHtml}
      </div>`;
    }
    return null; // null = use default rendering
}

function renderMessages() {
    try {
        const container = document.getElementById('messagesContainer');
        if (!container) return;

        if (!state.activeChat) {
            container.innerHTML = '';
            return;
        }

        // Save scroll position when user is selecting messages so the view doesn't jump
        const isSelecting = state.selectedMessages.size > 0;
        const savedScrollTop = isSelecting ? container.scrollTop : null;

        const messages = (state.messages.get(state.activeChat) || [])
            .slice()
            .sort((a, b) => (a.timestamp || 0) - (b.timestamp || 0));

        // Pinned banner
        renderPinnedBanner();

        // Collect fulfilled request IDs: any PAYMENT_CONFIRM message marks its requestId as paid
        const fulfilledIds = new Set(state.paidRequestIds);
        const cancelledIds = new Set();
        for (const msg of messages) {
            if (msg.content?.startsWith('__PAYMENT_CONFIRM__:')) {
                try {
                    const conf = JSON.parse(msg.content.slice(20));
                    if (conf.requestId) fulfilledIds.add(conf.requestId);
                } catch (_) {}
            }
            if (msg.content?.startsWith('__PAYMENT_CANCEL__:')) {
                try {
                    const cancel = JSON.parse(msg.content.slice(19));
                    if (cancel.requestId) {
                        cancelledIds.add(cancel.requestId);
                        state.cancelledRequestIds.add(cancel.requestId); // keep state in sync
                    }
                } catch (_) {}
            }
        }

        if (messages.length === 0) {
            container.innerHTML = `
                <div style="flex: 1; display: flex; align-items: center; justify-content: center; color: var(--text-muted);">
                    <p>No messages yet. Say hello!</p>
                </div>
            `;
            return;
        }

        let html = '';
        let lastDate = null;

        for (const msg of messages) {
            if (!msg) continue;

            const timestamp = msg.timestamp || Date.now();
            const msgDate = new Date(timestamp).toDateString();
            if (msgDate !== lastDate) {
                lastDate = msgDate;
                const dateStr = formatDateDivider(timestamp);
                html += `<div class="message-date-divider"><span>${dateStr}</span></div>`;
            }

            const time = new Date(timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
            const direction = msg.direction || 'received';
            
            // Parse message content - may contain file data
            let textContent = '';
            let fileData = msg.file || null;
            let msgLinkPreview = msg.linkPreview || null;

            if (msg.content) {
                try {
                    const parsed = JSON.parse(msg.content);
                    if (parsed && typeof parsed === 'object') {
                        textContent = parsed.text || '';
                        fileData = parsed.file || fileData;
                        msgLinkPreview = parsed.linkPreview || msgLinkPreview;
                    } else {
                        textContent = msg.content;
                    }
                } catch (e) {
                    // Not JSON, treat as plain text
                    textContent = msg.content;
                }
            }
            
            // Use msg.text if available (for locally created messages)
            if (msg.text) {
                textContent = msg.text;
            }

            // Checkmarks for sent messages: single = sent, double = read
            let statusHtml = '';
            if (direction === 'sent') {
                const isRead = msg.readAt || msg.read;
                const statusClass = isRead ? 'read' : 'sent';
                const checkmark = isRead
                    ? `<svg viewBox="0 0 20 12" style="overflow:visible"><path fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" d="M1 6l4 4 8-8"/><path fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" d="M9 10l8-8"/></svg>`  // Double checkmark
                    : `<svg viewBox="0 0 14 12"><path fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" d="M1 6l4 4 8-8"/></svg>`;  // Single checkmark
                statusHtml = `<span class="message-status ${statusClass}" data-msg-id="${msg.id}">${checkmark}</span>`;
            }

            const streamingClass = msg.streaming ? ' streaming' : '';
            const streamingDots = msg.streaming ? '<span class="streaming-dots"><span>.</span><span>.</span><span>.</span></span>' : '';

            // Build file attachment HTML if present
            let fileHtml = '';
            if (fileData) {
                if (fileData.type === 'xchat-file-v1') {
                    // IPFS-pinned E2E encrypted file
                    const otherParty = direction === 'sent' ? (msg.to || state.activeChat) : (msg.from || state.activeChat);
                    window._ipfsAttachments = window._ipfsAttachments || new Map();
                    window._ipfsAttachments.set(msg.id, { attachment: fileData, contactAddress: otherParty });
                    fileHtml = renderIpfsFileAttachment(fileData, msg.id);
                } else if (fileData.fileId) {
                    // Legacy server-side ephemeral file (fallback for old messages)
                    fileHtml = renderFileAttachment(fileData, direction);
                }
            }

            // Build text content HTML
            let textHtml = '';
            // Broken/undecryptable messages get a compact dismissible placeholder
            if (msg.decryptFailed) {
                textHtml = `<div class="decrypt-failed-placeholder">🔒 Unreadable message &nbsp;<button class="decrypt-dismiss-btn" onclick="dismissBrokenMessage('${msg.id}',event)" title="Delete this message">✕ Dismiss</button></div>`;
                html += `
                    <div class="message ${direction}" data-msg-id="${msg.id}">
                        <div class="message-content">${textHtml}</div>
                        <div class="message-meta"><span class="message-time">${time}</span></div>
                    </div>`;
                continue;
            }
            const paymentHtml = textContent ? renderMessageContent(textContent, direction === 'sent', fulfilledIds, time, cancelledIds) : null;
            const isPaymentMsg = paymentHtml !== null;
            if (isPaymentMsg) {
                textHtml = paymentHtml;
            } else if (textContent) {
                textHtml = renderMarkdown(textContent);
            }

            // Build quoted/reply block if this message references another
            let quoteHtml = '';
            if (msg.replyTo && msg.replyTo.content) {
                const rawReply = msg.replyTo.content || '';
                const qDecoded = getMessagePreview(rawReply) || rawReply.slice(0, 100);
                const qPreview = escapeHtml(qDecoded.slice(0, 100));
                quoteHtml = `<div style="font-size:12px;line-height:1.4;color:#e0e0e0;background:rgba(255,255,255,0.12);border-left:2px solid rgba(255,255,255,0.4);border-radius:4px;padding:4px 8px;margin-bottom:2px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;cursor:pointer;" onclick="scrollToMessage('${msg.replyTo.id}')">${qPreview}${qDecoded.length > 100 ? '…' : ''}</div>`;
            }

            // Build link preview card
            let linkPreviewHtml = '';
            if (msgLinkPreview && msgLinkPreview.title) {
                const lp = msgLinkPreview;
                let host = '';
                try { host = new URL(lp.url).hostname; } catch(_) { host = lp.siteName || ''; }
                const lpImg = lp.image
                    ? `<img src="${escapeHtml(lp.image)}" style="width:100%;max-height:140px;object-fit:cover;border-radius:6px 6px 0 0;display:block;" onerror="this.remove()">`
                    : '';
                const lpDesc = lp.description
                    ? `<div style="font-size:12px;color:rgba(255,255,255,0.55);margin-top:3px;overflow:hidden;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;">${escapeHtml(lp.description)}</div>`
                    : '';
                linkPreviewHtml = `
                    <a href="${safeUrl(lp.url)}" target="_blank" rel="noopener noreferrer" style="display:block;text-decoration:none;margin-top:4px;border-radius:8px;overflow:hidden;border:1px solid rgba(255,255,255,0.15);background:rgba(0,0,0,0.25);">
                        ${lpImg}
                        <div style="padding:8px 10px;">
                            <div style="font-size:10px;color:var(--accent,#7c3aed);font-weight:600;margin-bottom:2px;opacity:0.9;">${escapeHtml(lp.siteName || host)}</div>
                            <div style="font-size:13px;font-weight:600;color:#fff;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${escapeHtml(lp.title)}</div>
                            ${lpDesc}
                            <div style="font-size:10px;color:rgba(255,255,255,0.3);margin-top:4px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${escapeHtml(lp.url)}</div>
                        </div>
                    </a>`;
            }

            // Encode content for data attributes (HTML-safe — no JS string injection)
            const dataText = escapeHtml(textContent || '');

            // Reaction badges
            const rxMap = state.reactions.get(msg.id);
            let reactionsHtml = '';
            if (rxMap && rxMap.size > 0) {
                const badges = [];
                for (const [emoji, senders] of rxMap) {
                    const mine = senders.has(state.wallet);
                    const count = senders.size > 1 ? ` ${senders.size}` : '';
                    badges.push(`<span class="reaction-badge${mine ? ' mine' : ''}" data-msg-id="${escapeHtml(msg.id)}" data-emoji="${escapeHtml(emoji)}" onclick="toggleReaction(this.dataset.msgId,this.dataset.emoji)">${escapeHtml(emoji)}${count}</span>`);
                }
                reactionsHtml = `<div class="message-reactions">${badges.join('')}</div>`;
            }

            // Selection checkbox
            const isSelected = state.selectedMessages.has(msg.id);
            const checkHtml = state.selectedMessages.size > 0
                ? `<div class="msg-checkbox${isSelected ? ' checked' : ''}" data-msg-id="${escapeHtml(msg.id)}" onclick="toggleSelectMsg(this.dataset.msgId)"></div>`
                : '';

            // Pin indicator
            const isPinned = state.pinnedMessages.get(state.activeChat)?.id === msg.id;
            const pinHtml = isPinned ? `<span class="msg-pin-icon" title="Pinned">📌</span>` : '';

            const payBubbleStyle = isPaymentMsg
                ? 'style="background:transparent!important;padding:0!important;border-radius:0!important;box-shadow:none!important;"'
                : '';
            html += `
                <div class="message ${direction}${streamingClass}${isSelected ? ' selected' : ''}${isPaymentMsg ? ' payment-msg' : ''}" ${payBubbleStyle}
                     data-msg-id="${escapeHtml(msg.id)}" data-direction="${escapeHtml(direction)}" data-text="${dataText}"
                     oncontextmenu="showMsgCtxMenu(event,this.dataset.msgId,this.dataset.direction)"
                     ondblclick="handleMsgDblClick(this)">
                    ${checkHtml}
                    <div class="message-body">
                        ${pinHtml}
                        ${quoteHtml}
                        ${fileHtml}
                        ${textHtml ? `<div class="message-content">${textHtml}${streamingDots}</div>` : ''}
                        ${linkPreviewHtml}
                        ${isPaymentMsg ? '' : `<div class="message-meta">
                            ${msg.edited ? `<span style="font-size:10px;color:var(--text-muted);opacity:0.7">edited</span>` : ''}
                            <span class="message-time">${time}</span>
                            ${statusHtml}
                        </div>`}
                        ${reactionsHtml}
                    </div>
                </div>
            `;
        }

        container.innerHTML = html;

        // Sync selection bar
        const selBar = document.getElementById('selectionBar');
        const selCount = document.getElementById('selectionCount');
        if (selBar) {
            if (state.selectedMessages.size > 0) {
                selBar.classList.add('visible');
                selCount.textContent = `${state.selectedMessages.size} selected`;
            } else {
                selBar.classList.remove('visible');
            }
        }

        // Restore scroll position when selecting; otherwise scroll to bottom
        requestAnimationFrame(() => {
            if (savedScrollTop !== null) {
                container.scrollTop = savedScrollTop;
            } else {
                container.scrollTop = container.scrollHeight;
            }
        });
    } catch (e) {
        console.error('[renderMessages] Error:', e);
    }
}

function formatDateDivider(timestamp) {
    const date = new Date(timestamp);
    const now = new Date();
    const diff = now - date;

    if (date.toDateString() === now.toDateString()) {
        return 'Today';
    } else if (diff < 2 * 24 * 60 * 60 * 1000) {
        return 'Yesterday';
    } else {
        return date.toLocaleDateString([], { month: 'long', day: 'numeric', year: 'numeric' });
    }
}

// ============================================================================
// MESSAGE CONTEXT MENU — reactions, reply, copy, edit, pin, select, forward,
//                        delete-for-me, delete-for-both
// ============================================================================

function findMsgById(msgId) {
    for (const msgs of state.messages.values()) {
        const m = msgs.find(m => m.id === msgId);
        if (m) return m;
    }
    return null;
}

window.scrollToMessage = function(msgId) {
    const el = document.querySelector(`[data-msg-id="${CSS.escape(msgId)}"]`);
    if (!el) return;
    el.scrollIntoView({ behavior: 'smooth', block: 'center' });
    el.classList.add('msg-highlight');
    setTimeout(() => el.classList.remove('msg-highlight'), 1800);
};

// Show the context menu
window.showMsgCtxMenu = function(event, msgId, direction) {
    event.preventDefault();
    event.stopPropagation();

    state.ctxMsgId = msgId;
    state.ctxMsgDirection = direction;

    const menu = document.getElementById('msgContextMenu');
    const msg = findMsgById(msgId);
    const textContent = (() => {
        if (!msg?.content) return '';
        try { const p = JSON.parse(msg.content); return p.text || ''; } catch { return msg.content; }
    })();
    const isPayment = textContent.startsWith('__PAYMENT_') || textContent.startsWith('__REACTION__') || textContent.startsWith('__EDIT__');
    const hasText = !!textContent && !isPayment;

    // Edit: only sent plain-text messages
    document.getElementById('ctxEdit').style.display = (direction === 'sent' && hasText) ? 'flex' : 'none';
    // Delete for both: only sent messages
    document.getElementById('ctxDeleteBoth').style.display = direction === 'sent' ? 'flex' : 'none';
    // Copy: only when there's text
    document.getElementById('ctxCopy').style.display = hasText ? 'flex' : 'none';

    // Pin label
    const pinnedList = state.pinnedMessages.get(state.activeChat) || [];
    const alreadyPinned = pinnedList.some(p => p.id === msgId);
    document.getElementById('ctxPinLabel').textContent = alreadyPinned ? 'Unpin' : 'Pin';

    // Star label
    document.getElementById('ctxStarLabel').textContent = state.starredMessages.has(msgId) ? 'Unstar' : 'Star';

    // Position
    const W = menu.offsetWidth || 200, H = menu.offsetHeight || 340;
    let x = event.clientX, y = event.clientY;
    if (x + W > window.innerWidth - 8) x = window.innerWidth - W - 8;
    if (y + H > window.innerHeight - 8) y = window.innerHeight - H - 8;
    menu.style.left = x + 'px';
    menu.style.top = y + 'px';
    menu.style.display = 'block';
};

function hideMsgCtxMenu() {
    document.getElementById('msgContextMenu').style.display = 'none';
    state.ctxMsgId = null;
}
window.hideMsgCtxMenu = hideMsgCtxMenu;

// Scroll to a message by ID and flash it
window.scrollToMessage = function(id) {
    const el = document.querySelector(`[data-msg-id="${id}"]`);
    if (!el) return;
    el.scrollIntoView({ behavior: 'smooth', block: 'center' });
    el.classList.remove('msg-highlight');
    void el.offsetWidth; // force reflow to restart animation
    el.classList.add('msg-highlight');
    setTimeout(() => el.classList.remove('msg-highlight'), 1500);
};

// ── Emoji picker ─────────────────────────────────────────────────────────────
const EMOJI_LIST = [
    '😀','😂','😊','😍','🥰','😘','😎','😢','😭','😡',
    '🤔','🤣','😅','😬','🙄','😴','😈','👻','💀','🤖',
    '👍','👎','👌','🤞','✌️','🤙','👏','🙏','💪','🤝',
    '❤️','🧡','💛','💚','💙','💜','🖤','💕','💯','🔥',
    '⭐','✨','🎉','🚀','💡','💰','🎁','🌹','🍕','☕',
    '🎮','🏆','🌍','🌙','🌈','❄️','💎','🔑','🎵','🐱',
];

window.toggleEmojiPicker = function() {
    const picker = document.getElementById('emojiPicker');
    if (!picker) return;
    if (picker.style.display !== 'none') {
        picker.style.display = 'none';
        return;
    }
    if (!picker.dataset.built) {
        picker.innerHTML = EMOJI_LIST.map(e =>
            `<button onclick="insertEmoji('${e}')" title="${e}">${e}</button>`
        ).join('');
        picker.dataset.built = '1';
    }
    picker.style.display = 'grid';
};

window.insertEmoji = function(emoji) {
    const textarea = document.getElementById('messageInput');
    if (!textarea) return;
    const start = textarea.selectionStart;
    const end = textarea.selectionEnd;
    textarea.value = textarea.value.slice(0, start) + emoji + textarea.value.slice(end);
    textarea.selectionStart = textarea.selectionEnd = start + emoji.length;
    textarea.focus();
    textarea.dispatchEvent(new Event('input'));
};

// Close emoji picker on outside click
document.addEventListener('click', (e) => {
    const picker = document.getElementById('emojiPicker');
    const btn = document.getElementById('emojiBtn');
    if (picker && btn && picker.style.display !== 'none'
        && !picker.contains(e.target) && !btn.contains(e.target)) {
        picker.style.display = 'none';
    }
});

// Close on outside click / Escape
document.addEventListener('click', (e) => {
    if (!document.getElementById('msgContextMenu')?.contains(e.target)) hideMsgCtxMenu();
});
document.addEventListener('keydown', (e) => { if (e.key === 'Escape') { hideMsgCtxMenu(); cancelEditMessage(); clearSelection(); } });

// ── Reaction ────────────────────────────────────────────────────────────────

window.ctxDoReaction = function(emoji) {
    const msgId = state.ctxMsgId;
    if (!msgId || !state.activeChat || !state.wallet) return;
    // Optimistic local update
    applyReaction(msgId, emoji, state.wallet);
    renderMessages();
    // Send as encrypted message (processed by receiver in processIncomingMessage)
    const payload = `__REACTION__:${JSON.stringify({ targetId: msgId, emoji })}`;
    const input = document.getElementById('messageInput');
    const prev = input.value;
    input.value = payload;
    sendMessage().then(() => { input.value = prev; });
}

window.toggleReaction = function(msgId, emoji) {
    if (!state.wallet) return;
    const rxMap = state.reactions.get(msgId);
    const senders = rxMap?.get(emoji);
    if (senders?.has(state.wallet)) {
        // Already reacted — remove (send removal)
        senders.delete(state.wallet);
        if (senders.size === 0) rxMap.delete(emoji);
        if (rxMap?.size === 0) state.reactions.delete(msgId);
    } else {
        applyReaction(msgId, emoji, state.wallet);
    }
    persistReactions();
    renderMessages();
    // Send reaction toggle message
    const payload = `__REACTION__:${JSON.stringify({ targetId: msgId, emoji })}`;
    const input = document.getElementById('messageInput');
    const prev = input.value;
    input.value = payload;
    sendMessage().then(() => { input.value = prev; });
};

function applyReaction(msgId, emoji, from) {
    if (!state.reactions.has(msgId)) state.reactions.set(msgId, new Map());
    const rxMap = state.reactions.get(msgId);
    if (!rxMap.has(emoji)) rxMap.set(emoji, new Set());
    rxMap.get(emoji).add(from);
}

// ── Reply ────────────────────────────────────────────────────────────────────

window.ctxDoReply = function() {
    const msg = findMsgById(state.ctxMsgId);
    if (!msg) return;
    const text = (() => { try { const p = JSON.parse(msg.content); return p.text || msg.content; } catch { return msg.content || ''; } })();
    setReplyTo(msg.id, text, msg.direction);
    document.getElementById('messageInput')?.focus();
}

// ── Copy ─────────────────────────────────────────────────────────────────────

window.ctxDoCopy = function() {
    const msg = findMsgById(state.ctxMsgId);
    if (!msg) return;
    const text = (() => { try { const p = JSON.parse(msg.content); return p.text || msg.content; } catch { return msg.content || ''; } })();
    navigator.clipboard.writeText(text).then(() => showToast('Copied', 'success'));
}

// ── Edit ─────────────────────────────────────────────────────────────────────

window.ctxDoEdit = function() {
    const msg = findMsgById(state.ctxMsgId);
    if (!msg) return;
    const text = (() => { try { const p = JSON.parse(msg.content); return p.text || msg.content; } catch { return msg.content || ''; } })();
    startEditingMessage(msg.id, text);
}

function startEditingMessage(msgId, content) {
    state.editingMsg = { id: msgId, content };
    renderEditBar();
    const input = document.getElementById('messageInput');
    input.value = content;
    input.focus();
    input.selectionStart = input.selectionEnd = input.value.length;
}

window.cancelEditMessage = function() {
    if (!state.editingMsg) return;
    state.editingMsg = null;
    renderEditBar();
    document.getElementById('messageInput').value = '';
};

function renderEditBar() {
    let bar = document.getElementById('editBar');
    if (!state.editingMsg) {
        if (bar) bar.remove();
        return;
    }
    if (!bar) {
        const inputArea = document.getElementById('inputArea') ||
                          document.querySelector('.input-area') ||
                          document.querySelector('.chat-input-container');
        if (!inputArea) return;
        bar = document.createElement('div');
        bar.id = 'editBar';
        bar.style.cssText = 'display:flex;align-items:center;gap:8px;padding:6px 12px;' +
            'background:rgba(255,255,255,0.05);border-left:3px solid var(--blue,#3b82f6);' +
            'border-radius:4px 4px 0 0;font-size:13px;color:var(--text-muted,#aaa);';
        inputArea.insertBefore(bar, inputArea.firstChild);
    }
    const preview = (state.editingMsg.content || '').slice(0, 60);
    bar.innerHTML = `
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="var(--blue,#3b82f6)" stroke-width="2"><path d="M11 4H4a2 2 0 00-2 2v14a2 2 0 002 2h14a2 2 0 002-2v-7"/><path d="M18.5 2.5a2.121 2.121 0 013 3L12 15l-4 1 1-4 9.5-9.5z"/></svg>
        <div style="flex:1;overflow:hidden;white-space:nowrap;text-overflow:ellipsis;">
            <span style="color:var(--blue,#3b82f6);font-weight:600;">Editing&nbsp;</span>${escapeHtml(preview)}${preview.length >= 60 ? '…' : ''}
        </div>
        <button onclick="cancelEditMessage()" style="background:none;border:none;color:var(--text-muted,#aaa);cursor:pointer;font-size:16px;padding:0 4px;">&times;</button>
    `;
}

// ── Pin ───────────────────────────────────────────────────────────────────────

window.ctxDoPin = function() {
    const msgId = state.ctxMsgId;
    const addr = state.activeChat;
    if (!addr) return;
    let list = state.pinnedMessages.get(addr) || [];
    const existingIdx = list.findIndex(p => p.id === msgId);
    if (existingIdx !== -1) {
        list.splice(existingIdx, 1);
        if (list.length === 0) state.pinnedMessages.delete(addr);
        else state.pinnedMessages.set(addr, list);
        const idx = state.pinnedIndex.get(addr) || 0;
        state.pinnedIndex.set(addr, Math.min(idx, list.length - 1));
        showToast('Unpinned', 'info');
    } else {
        const msg = findMsgById(msgId);
        // Store raw content so banner can render smart preview
        list = [...list, { id: msgId, content: msg?.content || '' }];
        state.pinnedMessages.set(addr, list);
        state.pinnedIndex.set(addr, list.length - 1);
        showToast('Message pinned', 'success');
    }
    savePinnedMessages();
    renderPinnedBanner();
    renderMessages();
}

// Called from the ✕ button on the banner — unpins the currently shown pin
window.unpinMessage = function() {
    const addr = state.activeChat;
    const list = state.pinnedMessages.get(addr);
    if (!list?.length) return;
    const idx = state.pinnedIndex.get(addr) || 0;
    list.splice(idx, 1);
    if (list.length === 0) state.pinnedMessages.delete(addr);
    else state.pinnedMessages.set(addr, list);
    state.pinnedIndex.set(addr, Math.max(0, idx - 1));
    savePinnedMessages();
    renderPinnedBanner();
    renderMessages();
};

window.cyclePinnedUp = function() {
    const addr = state.activeChat;
    const list = state.pinnedMessages.get(addr);
    if (!list?.length) return;
    const cur = state.pinnedIndex.get(addr) || 0;
    state.pinnedIndex.set(addr, (cur + 1) % list.length);
    renderPinnedBanner();
};

window.cyclePinnedDown = function() {
    const addr = state.activeChat;
    const list = state.pinnedMessages.get(addr);
    if (!list?.length) return;
    const cur = state.pinnedIndex.get(addr) || 0;
    state.pinnedIndex.set(addr, (cur - 1 + list.length) % list.length);
    renderPinnedBanner();
};

function pinnedContentPreview(raw) {
    if (!raw) return 'Message';
    let parsed = null;
    try { parsed = JSON.parse(raw); } catch (_) {}
    const inner = parsed?.text ?? raw;

    if (inner.startsWith('__PAYMENT_REQUEST__:')) {
        try {
            const req = JSON.parse(inner.slice(20));
            const xntRaw = BigInt(req.amount);
            const xnt = (xntRaw / 1_000_000_000n).toString() + ' XNT';
            return `Payment Request · ${xnt}`;
        } catch (_) { return 'Payment Request'; }
    }
    if (inner.startsWith('__PAYMENT_CONFIRM__:')) return 'Payment Sent/Received';
    if (inner.startsWith('__PAYMENT_CANCEL__:')) return 'Payment Cancelled';

    if (parsed?.file) {
        const f = parsed.file;
        const mime = (f.mimeType || '').toLowerCase();
        const icon = mime.startsWith('image/') ? '🖼' : mime.startsWith('video/') ? '🎬' : '📎';
        return `${icon} ${f.originalName || 'File'}`;
    }

    return escapeHtml(inner.replace(/<[^>]+>/g, '').slice(0, 80));
}

function renderPinnedBanner() {
    const banner = document.getElementById('pinnedBanner');
    if (!banner) return;
    const addr = state.activeChat;
    const list = state.pinnedMessages.get(addr) || [];
    if (list.length === 0) { banner.classList.remove('visible'); return; }
    const idx = state.pinnedIndex.get(addr) || 0;
    const pin = list[idx];
    banner.classList.add('visible');
    const navHtml = list.length > 1
        ? `<div style="display:flex;flex-direction:column;gap:1px;flex-shrink:0;">
               <button onclick="cyclePinnedUp()" class="pin-nav-btn" title="Previous pin">▲</button>
               <button onclick="cyclePinnedDown()" class="pin-nav-btn" title="Next pin">▼</button>
           </div>
           <span class="pinned-counter">${idx + 1}/${list.length}</span>`
        : '';
    const pinPreview = pinnedContentPreview(pin.content);
    banner.innerHTML = `
        <svg class="pinned-icon" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="12" y1="17" x2="12" y2="22"/><path d="M5 17h14v-1.76a2 2 0 00-1.11-1.79l-1.78-.9A2 2 0 0115 10.76V6h1a2 2 0 000-4H8a2 2 0 000 4h1v4.76a2 2 0 01-1.11 1.79l-1.78.9A2 2 0 005 15.24z"/></svg>
        <div style="flex:1;min-width:0;cursor:pointer;" onclick="scrollToMessage('${pin.id}')">
            <div class="pinned-label">Pinned message</div>
            <div class="pinned-text">${pinPreview}</div>
        </div>
        ${navHtml}
        <button id="pinnedClose" onclick="unpinMessage()" title="Unpin">✕</button>
    `;
}

// ── Select ────────────────────────────────────────────────────────────────────

window.ctxDoSelect = function() {
    toggleSelectMsg(state.ctxMsgId);
}

window.toggleSelectMsg = function(msgId) {
    if (state.selectedMessages.has(msgId)) {
        state.selectedMessages.delete(msgId);
    } else {
        state.selectedMessages.add(msgId);
    }
    renderMessages();
};

window.clearSelection = function() {
    state.selectedMessages.clear();
    renderMessages();
};

window.deleteSelectedMessages = async function() {
    if (state.selectedMessages.size === 0) return;
    for (const msgId of [...state.selectedMessages]) {
        // Delete from local state
        for (const [addr, msgs] of state.messages) {
            const idx = msgs.findIndex(m => m.id === msgId);
            if (idx !== -1) { msgs.splice(idx, 1); break; }
        }
        // Relay-only: no server storage. Notify peer of deletion via relay.
        const msg = findMsgById(msgId);
        if (msg?.direction === 'sent' && state.activeChat) {
            fetch(`${API_BASE}/api/relay`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ to: state.activeChat, type: 'message_deleted', id: msgId }),
            }).catch(() => {});
        }
    }
    state.selectedMessages.clear();
    renderMessages();
    showToast('Messages deleted', 'success');
};

// ── Forward ───────────────────────────────────────────────────────────────────

window.ctxDoForward = function() {
    const msg = findMsgById(state.ctxMsgId);
    if (!msg) return;
    const text = (() => { try { const p = JSON.parse(msg.content); return p.text || msg.content; } catch { return msg.content || ''; } })();
    if (!text) { showToast('Nothing to forward', 'info'); return; }

    // Store text in state so onclick doesn't need to encode it
    state._forwardContent = text;

    // Populate contact list in the forward modal
    const list = document.getElementById('forwardContactList');
    if (!list) return;
    const contacts = [...state.contacts.entries()].sort((a, b) => {
        return (b[1].lastMessage?.timestamp || 0) - (a[1].lastMessage?.timestamp || 0);
    });
    if (contacts.length === 0) {
        list.innerHTML = '<div style="text-align:center;color:var(--text-muted);padding:16px;font-size:13px;">No contacts yet</div>';
    } else {
        list.innerHTML = contacts.map(([addr, c]) => `
            <div onclick="pickForwardContact('${escapeHtml(addr)}')"
                 style="display:flex;align-items:center;gap:10px;padding:8px 12px;border-radius:8px;cursor:pointer;transition:background 0.12s;"
                 onmouseover="this.style.background='var(--bg-hover)'" onmouseout="this.style.background=''">
                <div class="contact-avatar ${getAvatarClass(addr)}" style="width:32px;height:32px;font-size:12px;">${getAvatarLetters(addr)}</div>
                <span style="font-size:13px;">${shortenAddress(addr)}</span>
            </div>
        `).join('');
    }
    document.getElementById('forwardModal').classList.remove('hidden');
};

window.pickForwardContact = function(address) {
    closeForwardModal();
    doForwardTo(address, state._forwardContent || '');
    state._forwardContent = null;
};

window.doForwardTo = function(address, text) {
    selectChat(address);
    setTimeout(() => {
        const input = document.getElementById('messageInput');
        if (input) { input.value = text; input.focus(); }
    }, 100);
};

window.closeForwardModal = function() {
    document.getElementById('forwardModal').classList.add('hidden');
};

// ── Star / Unstar ──────────────────────────────────────────────────────────────

window.ctxDoStar = function() {
    const msgId = state.ctxMsgId;
    const msg = findMsgById(msgId);
    if (!msg) return;
    if (state.starredMessages.has(msgId)) {
        state.starredMessages.delete(msgId);
        showToast('Unstarred', 'info');
    } else {
        state.starredMessages.set(msgId, {
            id: msgId,
            content: msg.content,   // store raw content for proper rendering
            direction: msg.direction,
            contactAddress: state.activeChat,
            timestamp: msg.timestamp,
            from: msg.from,
        });
        showToast('Message starred', 'success');
    }
    saveStarredMessages();
    updateContactsList();
};

// ── Starred panel ──────────────────────────────────────────────────────────────

window.openStarredPanel = function() {
    renderStarredPanel();
    document.getElementById('starredOverlay').classList.remove('hidden');
};

window.closeStarredPanel = function() {
    document.getElementById('starredOverlay').classList.add('hidden');
};

function starredContentPreview(raw) {
    if (!raw) return '<em style="color:var(--text-muted)">Empty message</em>';

    // Try JSON wrapper first (file or reply messages)
    let parsed = null;
    try { parsed = JSON.parse(raw); } catch (_) {}

    // Pull inner text from JSON payload
    const innerText = parsed?.text || null;
    const rawText = innerText !== null ? innerText : raw;

    // Payment request
    if (rawText.startsWith('__PAYMENT_REQUEST__:')) {
        try {
            const req = JSON.parse(rawText.slice(20));
            const xntRaw = BigInt(req.amount);
            const xntWhole = (xntRaw / 1_000_000_000n).toString();
            const xntFrac = (xntRaw % 1_000_000_000n).toString().padStart(9, '0').replace(/0+$/, '');
            const xnt = xntFrac ? `${xntWhole}.${xntFrac} XNT` : `${xntWhole} XNT`;
            return `<span style="color:#4ade80;font-weight:600;">Payment Request</span> · ${xnt}` +
                   (req.memo ? ` · <span style="color:var(--text-muted)">${escapeHtml(req.memo)}</span>` : '');
        } catch (_) {}
    }

    // Payment confirm
    if (rawText.startsWith('__PAYMENT_CONFIRM__:')) {
        try {
            const conf = JSON.parse(rawText.slice(20));
            const xntRaw = BigInt(conf.amount);
            const xntWhole = (xntRaw / 1_000_000_000n).toString();
            const xntFrac = (xntRaw % 1_000_000_000n).toString().padStart(9, '0').replace(/0+$/, '');
            const xnt = xntFrac ? `${xntWhole}.${xntFrac} XNT` : `${xntWhole} XNT`;
            return `<span style="color:rgba(255,255,255,0.6);font-weight:600;">Payment Sent</span> · ${xnt}`;
        } catch (_) {}
    }

    // Payment cancel
    if (rawText.startsWith('__PAYMENT_CANCEL__:')) {
        return `<span style="color:#f87171;font-weight:600;">Payment Cancelled</span>`;
    }

    // File attachment (JSON payload with file key)
    if (parsed?.file) {
        const f = parsed.file;
        const name = escapeHtml(f.originalName || 'File');
        const mime = (f.mimeType || '').toLowerCase();
        const icon = mime.startsWith('image/') ? '🖼' : mime.startsWith('video/') ? '🎬' : mime.startsWith('audio/') ? '🎵' : '📎';
        const extra = innerText ? ` · ${escapeHtml(innerText.slice(0, 80))}` : '';
        return `${icon} <span style="font-weight:600;">${name}</span>${extra}`;
    }

    // Plain text
    return escapeHtml(rawText.slice(0, 300));
}

function renderStarredPanel() {
    const body = document.getElementById('starredBody');
    if (!body) return;
    const items = [...state.starredMessages.values()].sort((a, b) => (b.timestamp || 0) - (a.timestamp || 0));
    if (items.length === 0) {
        body.innerHTML = '<div style="text-align:center;color:var(--text-muted);padding:32px 16px;font-size:13px;">No starred messages yet.<br>Right-click any message and choose Star.</div>';
        return;
    }
    body.innerHTML = items.map(item => {
        const time = item.timestamp ? new Date(item.timestamp).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) : '';
        const contact = item.contactAddress ? shortenAddress(item.contactAddress) : '';
        const preview = starredContentPreview(item.content);
        const safeMsgId = escapeHtml(item.id);
        const safeAddr = escapeHtml(item.contactAddress || '');
        return `
        <div class="starred-item">
            <div class="starred-item-meta">
                <span class="starred-item-contact">${contact}</span>
                <span class="starred-item-time">${time}</span>
            </div>
            <div class="starred-item-content">${preview}</div>
            <div class="starred-item-actions">
                <button class="starred-action-btn" onclick="starredForward('${safeMsgId}','${safeAddr}')">Forward</button>
                <button class="starred-action-btn starred-unstar-btn" onclick="starredRemove('${safeMsgId}')">Unstar</button>
            </div>
        </div>`;
    }).join('');
}

window.starredForward = function(msgId, contactAddress) {
    const item = state.starredMessages.get(msgId);
    if (!item) return;
    // Extract plain text from raw content for forwarding
    const forwardText = (() => {
        try {
            const p = JSON.parse(item.content);
            return p.text || '';
        } catch { return item.content || ''; }
    })();
    if (!forwardText || forwardText.startsWith('__PAYMENT_') || forwardText.startsWith('__REACTION__')) {
        showToast('This message type cannot be forwarded', 'info');
        return;
    }
    closeStarredPanel();
    state._forwardContent = forwardText;
    const list = document.getElementById('forwardContactList');
    if (!list) return;
    const contacts = [...state.contacts.entries()].sort((a, b) => (b[1].lastMessage?.timestamp || 0) - (a[1].lastMessage?.timestamp || 0));
    if (contacts.length === 0) {
        list.innerHTML = '<div style="text-align:center;color:var(--text-muted);padding:16px;font-size:13px;">No contacts yet</div>';
    } else {
        list.innerHTML = contacts.map(([addr, c]) => `
            <div onclick="pickForwardContact('${escapeHtml(addr)}')"
                 style="display:flex;align-items:center;gap:10px;padding:8px 12px;border-radius:8px;cursor:pointer;transition:background 0.12s;"
                 onmouseover="this.style.background='var(--bg-hover)'" onmouseout="this.style.background=''">
                <div class="contact-avatar ${getAvatarClass(addr)}" style="width:32px;height:32px;font-size:12px;">${getAvatarLetters(addr)}</div>
                <span style="font-size:13px;">${shortenAddress(addr)}</span>
            </div>
        `).join('');
    }
    document.getElementById('forwardModal').classList.remove('hidden');
};

window.starredRemove = function(msgId) {
    state.starredMessages.delete(msgId);
    saveStarredMessages();
    updateContactsList();
    renderStarredPanel();
};

// ── Delete for me ─────────────────────────────────────────────────────────────

window.ctxDoDeleteForMe = function() {
    const msgId = state.ctxMsgId;
    for (const [, msgs] of state.messages) {
        const idx = msgs.findIndex(m => m.id === msgId);
        if (idx !== -1) { msgs.splice(idx, 1); renderMessages(); break; }
    }
}

// ── Delete for both ───────────────────────────────────────────────────────────

window.ctxDoDeleteForBoth = async function() {
    const msgId = state.ctxMsgId;
    // Remove locally and notify peer
    for (const [, msgs] of state.messages) {
        const idx = msgs.findIndex(m => m.id === msgId);
        if (idx !== -1) { msgs.splice(idx, 1); renderMessages(); break; }
    }
    if (state.activeChat) {
        fetch(`${API_BASE}/api/relay`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ to: state.activeChat, type: 'message_deleted', id: msgId }),
        }).catch(() => {});
    }
}

// ============================================================================
// TYPING INDICATOR
// ============================================================================

const typingTimers = new Map(); // address -> timeout ID

function showTypingIndicator(fromAddress) {
    // Clear existing timer for this sender
    if (typingTimers.has(fromAddress)) {
        clearTimeout(typingTimers.get(fromAddress));
    }

    // Auto-hide after 15 seconds (agent responses can take a while)
    typingTimers.set(fromAddress, setTimeout(() => {
        hideTypingIndicator(fromAddress);
    }, 15000));

    // Update chat status if this is the active chat
    if (state.activeChat === fromAddress) {
        const chatStatus = document.getElementById('chatStatus');
        if (chatStatus) {
            chatStatus.innerHTML = '<span class="typing-status">typing<span class="typing-dots"><span>.</span><span>.</span><span>.</span></span></span>';
        }
    }

    // Update contact preview
    const contact = state.contacts.get(fromAddress);
    if (contact) {
        contact._typing = true;
        updateContactsList();
    }
}

function hideTypingIndicator(fromAddress) {
    typingTimers.delete(fromAddress);

    const contact = state.contacts.get(fromAddress);
    if (contact) {
        contact._typing = false;
    }

    if (state.activeChat === fromAddress) {
        const chatStatus = document.getElementById('chatStatus');
        if (chatStatus) {
            chatStatus.innerHTML = PQ_STATUS_HTML;
        }
    }

    updateContactsList();
}

// ============================================================================
// CHAT SELECTION
// ============================================================================

window.selectChat = function(address) {
    try {
        state.activeChat = address;

        // Clear unread and mark messages as read
        const contact = state.contacts.get(address);
        if (contact) {
            contact.unread = 0;
        }
        markChatMessagesAsRead(address);

        // Update UI - ensure elements exist
        const noChat = document.getElementById('noChat');
        const chatView = document.getElementById('chatView');

        if (noChat) noChat.classList.add('hidden');
        if (chatView) chatView.classList.remove('hidden');

        const avatar = document.getElementById('chatAvatar');
        if (avatar) {
            avatar.textContent = getAvatarLetters(address);
            avatar.className = `avatar ${getAvatarClass(address)}`;
            avatar.style.background = '';  // Reset if coming from demo
        }

        const chatName = document.getElementById('chatName');
        if (chatName) {
            const contact = state.contacts.get(address);
            chatName.textContent = shortenAddress(address);
            const stealthTip = contact?.stealthIdB58
                ? `Wallet: ${address}\nStealth ID (SHA-256 of ML-KEM pubkey): ${contact.stealthIdB58}`
                : `Wallet: ${address}`;
            chatName.title = stealthTip;
        }

        const chatStatus = document.getElementById('chatStatus');
        if (chatStatus) chatStatus.innerHTML = PQ_STATUS_HTML;

        updateContactsList();
        renderMessages();

        // Inject voice/video call buttons into header
        window.injectCallButtons?.(address);

        // Send read receipts for unread messages in this chat
        sendReadReceipts(address);

        const messageInput = document.getElementById('messageInput');
        if (messageInput) {
            messageInput.disabled = false;
            messageInput.placeholder = 'Type a message...';
            messageInput.focus();
        }

        // Show the pay button when a real chat is selected
        const payBtn = document.getElementById('payBtn');
        if (payBtn) payBtn.style.display = 'flex';
    } catch (e) {
        console.error('[selectChat] Error:', e);
    }
};

window.selectDemo = async function() {
    state.activeChat = DEMO_ADDRESS;
    // Hide pay button in demo mode
    const payBtnDemo = document.getElementById('payBtn');
    if (payBtnDemo) payBtnDemo.style.display = 'none';

    // Update UI
    const noChat = document.getElementById('noChat');
    const chatView = document.getElementById('chatView');

    if (noChat) noChat.classList.add('hidden');
    if (chatView) chatView.classList.remove('hidden');

    const avatar = document.getElementById('chatAvatar');
    if (avatar) {
        avatar.textContent = 'Demo';
        avatar.className = 'avatar';
        avatar.style.background = 'linear-gradient(135deg, #8b5cf6, #6366f1)';
    }

    const chatName = document.getElementById('chatName');
    if (chatName) chatName.textContent = 'Demo Conversation';

    const chatStatus = document.getElementById('chatStatus');
    if (chatStatus) chatStatus.textContent = 'See how encrypted chat works';

    updateContactsList();

    // Clear messages container and run demo
    const container = document.getElementById('messagesContainer');
    if (container) container.innerHTML = '';

    // Initialize demo messages array
    state.messages.set(DEMO_ADDRESS, []);

    // Display messages one by one with animation
    const baseTime = Date.now() - (DEMO_MESSAGES.length * 3000);
    for (let i = 0; i < DEMO_MESSAGES.length; i++) {
        // Random delay between messages (1-5 seconds)
        const delay = DEMO_DELAY_BASE + DEMO_DELAY_RANDOM();
        await new Promise(resolve => setTimeout(resolve, delay));

        if (state.activeChat !== DEMO_ADDRESS) return; // User switched away

        const msg = {
            id: `demo-${i}`,
            ...DEMO_MESSAGES[i],
            timestamp: baseTime + (i * 3000),
            readAt: DEMO_MESSAGES[i].direction === 'received' ? Date.now() : (i < DEMO_MESSAGES.length - 1 ? Date.now() : null),
        };
        state.messages.get(DEMO_ADDRESS).push(msg);
        renderMessages();
    }

    // Disable input for demo
    const messageInput = document.getElementById('messageInput');
    if (messageInput) {
        messageInput.placeholder = 'Demo mode - start a real chat to send messages';
        messageInput.disabled = true;
    }
};

window.copyAddress = function() {
    if (state.activeChat) {
        navigator.clipboard.writeText(state.activeChat);
        showToast('Address copied!', 'success');
    }
};

window.copyWalletAddress = function() {
    if (state.wallet) {
        navigator.clipboard.writeText(state.wallet);
        showToast('Your address copied!', 'success');
    }
};

function updateWalletDisplay() {
    const badgeEl = document.getElementById('walletBadge');
    const textEl = document.getElementById('walletAddressText');
    const avatarEl = document.getElementById('walletAvatar');
    if (!badgeEl || !textEl) return;

    if (state.wallet) {
        textEl.textContent = state.wallet.slice(0, 5);
        if (avatarEl) avatarEl.textContent = state.wallet.slice(0, 2).toUpperCase();
        // Show stealth ID (PQ identity) if available
        const stealthEl = document.getElementById('walletStealthText');
        if (stealthEl) {
            const sid = state.pqIdentity?.stealthIdB58;
            if (sid) {
                stealthEl.textContent = `🔐 ${sid.slice(0, 10)}…`;
                stealthEl.style.cursor = 'pointer';
                stealthEl.dataset.tooltip = `Your Stealth ID (SHA-256 of ML-KEM-768 pubkey)\nUnlinkable to your wallet without the key.\n\nFull ID:\n${sid}\n\nClick to copy`;
                stealthEl.onclick = () => navigator.clipboard?.writeText(sid).then(() => showToast('Stealth ID copied', 'success'));
            } else {
                stealthEl.textContent = '';
            }
        }
        badgeEl.classList.add('visible');
    } else {
        badgeEl.classList.remove('visible');
    }
}

window.openDeleteConvModal = function() {
    if (!state.activeChat) return;
    document.getElementById('deleteConvModal').classList.remove('hidden');
};

window.closeDeleteConvModal = function() {
    document.getElementById('deleteConvModal').classList.add('hidden');
};

function _removeContact(address) {
    if (!address) return;
    // Remove from in-memory state
    state.messages.delete(address);
    state.contacts.delete(address);
    state.pinnedMessages.delete(address);
    savePinnedMessages();
    // Wipe from localStorage
    localStorage.removeItem(contactStorageKey(address));
    localStorage.removeItem(msgStorageKey(address));
    // Navigate away if this was the active chat
    if (state.activeChat === address) {
        state.activeChat = null;
        const next = state.contacts.keys().next().value;
        if (next) window.selectChat(next);
    }
    updateContactsList();
    renderMessages();
}

window.deleteForMe = function() {
    const address = state.activeChat;
    window.closeDeleteConvModal();
    _removeContact(address);
    showToast('Contact and conversation removed', 'success');
};

window.deleteForBoth = function() {
    const address = state.activeChat;
    window.closeDeleteConvModal();
    if (address) {
        fetch(`${API_BASE}/api/relay`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ to: address, type: 'conversation_cleared', from: state.wallet }),
        }).catch(() => {});
    }
    _removeContact(address);
    showToast('Contact and conversation removed for both', 'success');
};

window.deleteConversation = async function() {
    window.openDeleteConvModal();
};

// ============================================================================
// NEW CHAT MODAL
// ============================================================================

window.openNewChatModal = function() {
    document.getElementById('newChatModal').classList.remove('hidden');
    document.getElementById('newChatAddress').value = '';
    document.getElementById('newChatAddress').focus();
};

window.closeNewChatModal = function() {
    document.getElementById('newChatModal').classList.add('hidden');
};

// ============================================================================
// PAYMENT MODAL
// ============================================================================

window.openPaymentModal = function() {
    if (!state.activeChat) {
        showToast('Select a chat first', 'error');
        return;
    }
    const recipientEl = document.getElementById('paymentRecipient');
    if (recipientEl) recipientEl.textContent = state.activeChat;
    document.getElementById('paymentAmount').value = '';
    document.getElementById('paymentMemo').value = '';
    // Always reset to Request tab
    switchPayTab('request');
    document.getElementById('paymentModal').classList.remove('hidden');
    document.getElementById('paymentAmount').focus();
};

window.closePaymentModal = function() {
    document.getElementById('paymentModal').classList.add('hidden');
};

window.switchPayTab = function(tab) {
    const btn = document.getElementById('paymentActionBtn');
    document.getElementById('tabRequest').classList.toggle('active', tab === 'request');
    document.getElementById('tabSend').classList.toggle('active', tab === 'send');
    if (tab === 'send') {
        btn.textContent = 'Send Now';
        btn.onclick = sendDirectPayment;
        btn.classList.add('send-mode');
    } else {
        btn.textContent = 'Send Request';
        btn.onclick = sendPaymentRequest;
        btn.classList.remove('send-mode');
    }
};

window.sendPaymentRequest = async function() {
    const amountXnt = parseFloat(document.getElementById('paymentAmount').value);
    if (!amountXnt || amountXnt <= 0) {
        showToast('Enter a valid amount', 'error');
        return;
    }
    const memo = document.getElementById('paymentMemo').value.trim() || 'Payment request';
    const lamports = BigInt(Math.round(amountXnt * 1_000_000_000));
    const req = {
        id: crypto.randomUUID(),
        amount: lamports.toString(),
        token: 'XNT',
        memo,
        expiresAt: Date.now() + 24 * 60 * 60 * 1000,
        recipientAddress: state.wallet,
        requestedAt: Date.now()
    };
    const msgContent = '__PAYMENT_REQUEST__:' + JSON.stringify(req);
    const input = document.getElementById('messageInput');
    input.value = msgContent;
    closePaymentModal();
    await sendMessage();
};

window.sendDirectPayment = async function() {
    const amountXnt = parseFloat(document.getElementById('paymentAmount').value);
    if (!amountXnt || amountXnt <= 0) {
        showToast('Enter a valid amount', 'error');
        return;
    }
    const memo = document.getElementById('paymentMemo').value.trim();
    const recipient = state.activeChat;
    if (!recipient) {
        showToast('Select a chat first', 'error');
        return;
    }
    closePaymentModal();
    await sendDirectXNT(recipient, amountXnt, memo);
};

// Poll for transaction confirmation — works better on slow testnets than blockheight strategy.
async function confirmWithPolling(connection, signature, { timeout = 120000, interval = 4000 } = {}) {
    const deadline = Date.now() + timeout;
    while (Date.now() < deadline) {
        const { value } = await connection.getSignatureStatus(signature, { searchTransactionHistory: true });
        if (value?.confirmationStatus === 'confirmed' || value?.confirmationStatus === 'finalized') return value;
        if (value?.err) throw new Error('Transaction failed: ' + JSON.stringify(value.err));
        await new Promise(r => setTimeout(r, interval));
    }
    throw new Error(`Transaction not confirmed after ${timeout/1000}s. TX: ${signature}`);
}

async function sendDirectXNT(recipientAddress, amountXnt, memo) {
    try {
        if (!state.wallet || !state.walletProvider) {
            showToast('Wallet not connected', 'error');
            return;
        }

        // Load contact early — need signPubKey to derive stealth address before tx
        const existingContact = state.contacts.get(recipientAddress) || await getOrCreateContact(recipientAddress);
        if (!existingContact) {
            showToast('Recipient not found — they need to connect first', 'error');
            return;
        }

        // Derive one-time stealth address — recipient's real wallet never appears on-chain
        const { stealthPubKey, ephX25519Pub } = deriveStealthAddress(existingContact.signPubKey);
        const stealthAddress = b58encode(stealthPubKey);

        showToast('Preparing transaction...', 'info');

        const { Connection, PublicKey, SystemProgram, Transaction } =
            await import('https://esm.sh/@solana/web3.js@1.95.3');

        const connection = new Connection(X1_TESTNET_RPC, 'confirmed');
        const fromPubkey = new PublicKey(state.wallet);
        const toPubkey   = new PublicKey(stealthAddress);   // ← stealth, not real wallet
        const lamports = Math.round(amountXnt * 1_000_000_000);

        // Pre-flight balance check — wallet simulation will fail if insufficient
        const balance = await connection.getBalance(fromPubkey);
        const FEE_RESERVE = 5000; // ~typical network fee in lamports
        if (balance < lamports + FEE_RESERVE) {
            const have = (balance / 1_000_000_000).toFixed(4);
            showToast(`Insufficient balance: ${have} XNT available`, 'error');
            return;
        }

        const transaction = new Transaction().add(
            SystemProgram.transfer({ fromPubkey, toPubkey, lamports })
        );

        const { blockhash, lastValidBlockHeight } = await connection.getLatestBlockhash('confirmed');
        transaction.recentBlockhash = blockhash;
        transaction.feePayer = fromPubkey;

        showToast('Approve in your wallet...', 'info');
        const { signature: txSig } = await state.walletProvider.signAndSendTransaction(
            transaction, { preflightCommitment: 'confirmed' }
        );

        showToast('Confirming...', 'info');
        await confirmWithPolling(connection, txSig);

        // Guard: if wallet state was disrupted during signing, skip message send
        // but still tell the user the TX went through
        if (!state.wallet || !state.activeChat) {
            showToast(`Sent ${amountXnt} XNT! (Chat notification failed — session interrupted)`, 'info');
            return;
        }

        console.log(`[Pay] Sending confirm to ${recipientAddress.slice(0,8)} | activeChat=${state.activeChat?.slice(0,8)}`);

        const conf = {
            txSignature: txSig,
            amount: BigInt(Math.round(amountXnt * 1_000_000_000)).toString(),
            memo: memo || '',
            fromWallet: state.wallet,
            toWallet: stealthAddress,
            stealthEphPub: b64encode(ephX25519Pub),
            paidAt: Date.now(),
            explorerUrl: `https://explorer.testnet.x1.xyz/tx/${txSig}`
        };
        attachPaymentReceipt(conf);
        const input = document.getElementById('messageInput');
        input.value = '__PAYMENT_CONFIRM__:' + JSON.stringify(conf);
        await sendMessage();

        showToast(`Sent ${amountXnt} XNT!`, 'success');
    } catch (e) {
        console.error('[Pay] Direct payment failed:', e);
        if (e.message?.includes('User rejected') || e.message?.includes('User cancelled') || e.code === 4001) {
            showToast('Payment cancelled', 'info');
        } else if (e.message?.includes('not confirmed after')) {
            showToast('TX submitted but not yet confirmed — check explorer', 'info');
        } else {
            showToast('Payment failed: ' + (e.message || 'Unknown error'), 'error');
        }
    }
}

window.confirmPayment = async function(requestId, recipientAddress, amountStr, memo) {
    try {
        if (!state.wallet || !state.walletProvider) {
            showToast('Wallet not connected', 'error');
            return;
        }

        // Guard against paying a cancelled request
        if (state.cancelledRequestIds.has(requestId)) {
            showToast('This payment request has been cancelled', 'info');
            renderMessages();
            return;
        }
        // Guard against double-payment (user clicks Pay button twice)
        if (state.paidRequestIds.has(requestId)) {
            showToast('This request has already been paid', 'info');
            return;
        }
        state.paidRequestIds.add(requestId);
        renderMessages(); // immediately disable the Pay button

        // Load contact early for stealth address derivation
        const existingKey = state.contacts.get(recipientAddress) || await getOrCreateContact(recipientAddress);
        if (!existingKey) {
            showToast('Recipient key not found', 'error');
            state.paidRequestIds.delete(requestId);
            return;
        }
        const { stealthPubKey: sPub, ephX25519Pub: sEph } = deriveStealthAddress(existingKey.signPubKey);
        const stealthAddress = b58encode(sPub);

        showToast('Preparing transaction...', 'info');

        // Build the transfer transaction using @solana/web3.js
        const { Connection, PublicKey, SystemProgram, Transaction } =
            await import('https://esm.sh/@solana/web3.js@1.95.3');

        const connection = new Connection(X1_TESTNET_RPC, 'confirmed');
        const fromPubkey = new PublicKey(state.wallet);
        const toPubkey   = new PublicKey(stealthAddress);
        const lamportsBig = BigInt(amountStr);
        if (lamportsBig > BigInt(Number.MAX_SAFE_INTEGER)) {
            showToast('Payment amount too large', 'error');
            state.paidRequestIds.delete(requestId);
            return;
        }
        const lamports = Number(lamportsBig);

        // Pre-flight balance check — wallet simulation will fail if insufficient
        const balance = await connection.getBalance(fromPubkey);
        const FEE_RESERVE = 5000; // ~typical network fee in lamports
        if (balance < lamports + FEE_RESERVE) {
            const have = (balance / 1_000_000_000).toFixed(4);
            showToast(`Insufficient balance: ${have} XNT available`, 'error');
            return;
        }

        const transaction = new Transaction().add(
            SystemProgram.transfer({
                fromPubkey,
                toPubkey,
                lamports,
            })
        );

        const { blockhash, lastValidBlockHeight } = await connection.getLatestBlockhash('confirmed');
        transaction.recentBlockhash = blockhash;
        transaction.feePayer = fromPubkey;

        showToast('Approve in your wallet...', 'info');
        const { signature: txSig } = await state.walletProvider.signAndSendTransaction(
            transaction, { preflightCommitment: 'confirmed' }
        );

        showToast('Confirming...', 'info');
        await confirmWithPolling(connection, txSig);

        if (!state.wallet || !state.activeChat) {
            showToast(`Paid! TX: ${txSig.slice(0, 8)}... (Chat notification failed — session interrupted)`, 'info');
            return;
        }

        // Send confirmation message with real tx signature
        const conf = {
            requestId,
            txSignature: txSig,
            amount: amountStr,
            memo: memo || '',
            fromWallet: state.wallet,
            toWallet: stealthAddress,
            stealthEphPub: b64encode(sEph),
            paidAt: Date.now(),
            explorerUrl: `https://explorer.testnet.x1.xyz/tx/${txSig}`
        };
        attachPaymentReceipt(conf);
        const msgContent = '__PAYMENT_CONFIRM__:' + JSON.stringify(conf);
        const input = document.getElementById('messageInput');
        input.value = msgContent;
        await sendMessage();

        showToast(`Paid! TX: ${txSig.slice(0, 8)}...`, 'success');

    } catch (e) {
        // On failure, un-mark so the user can retry
        state.paidRequestIds.delete(requestId);
        renderMessages();
        console.error('Payment failed:', e);
        if (e.message?.includes('not confirmed after')) {
            showToast('TX submitted but not yet confirmed — check explorer', 'info');
        } else {
            showToast('Payment failed: ' + (e.message || e), 'error');
        }
    }
};

window.downloadPaymentReceipt = function(mode, confB64) {
    let conf;
    try { conf = JSON.parse(atob(confB64)); } catch(e) { return; }

    // ── Determine direction first (needed to pick the right verification path) ─
    // We need fromWallet before receiptObj is available, so read conf directly.
    const isSenderView = !!(conf.fromWallet && conf.fromWallet === state.wallet);
    const tx2Sig = state.claimSigs?.get(conf.txSignature) || null;
    const tx2Url = tx2Sig ? `https://explorer.testnet.x1.xyz/tx/${tx2Sig}` : null;

    // ── Verification section ──────────────────────────────────────────────────
    // Sender: decrypt own receipt blob (keyed to their signPrivKey × Tx1).
    // Recipient: create a fresh signed attestation keyed to their signPrivKey × Tx2.
    let receiptObj = null;
    let verificationSection = '';

    if (isSenderView && conf.receiptCt && conf.receiptIv && state.pqIdentity) {
        // Sender can decrypt their own receipt blob
        try {
            const paymentKey = derivePaymentKey(state.pqIdentity.signPrivKey, conf.txSignature);
            const iv = b64decode(conf.receiptIv);
            const ct = b64decode(conf.receiptCt);
            receiptObj = decryptReceipt(paymentKey, iv, ct);
            const keyHex = Array.from(paymentKey).map(b => b.toString(16).padStart(2,'0')).join('');
            const ivHex  = Array.from(iv).map(b => b.toString(16).padStart(2,'0')).join('');
            verificationSection = `
<h2 class="section-hdr">Independent Verification (Sender Attestation)</h2>
<p class="note">Signed by the sender's identity key. Decrypt the blob and verify the Ed25519 signature to confirm the sender created this receipt.</p>
<div class="row"><span class="label">AES-256-GCM Key</span><span class="value mono">${keyHex}</span></div>
<div class="row"><span class="label">IV</span><span class="value mono">${ivHex}</span></div>
<div class="row"><span class="label">Ciphertext (base64)</span><span class="value mono">${conf.receiptCt}</span></div>
<div class="row"><span class="label">Ed25519 Signature</span><span class="value mono">${conf.receiptSig || '\u2014'}</span></div>
<div class="row"><span class="label">Signing Public Key</span><span class="value mono">${conf.receiptPub || '\u2014'}</span></div>
<p class="note" style="margin-top:12px;">Decrypt: AES-256-GCM(key, iv, ciphertext) &rarr; receipt JSON &bull; Verify: Ed25519(sha256(json), sig, pubkey)</p>`;
        } catch(e) { console.warn('[Receipt] Sender decryption failed:', e); }
    } else if (!isSenderView && state.pqIdentity && tx2Sig) {
        // Recipient: generate own signed attestation keyed to Tx2 (claim transaction)
        try {
            const recReceiptObj = {
                role: 'recipient',
                txSignature:      conf.txSignature,
                claimTxSignature: tx2Sig,
                amount:           conf.amount,
                memo:             conf.memo || '',
                fromWallet:       conf.fromWallet || '',
                toWallet:         state.wallet,
                paidAt:           conf.paidAt,
            };
            const claimKey = derivePaymentKey(state.pqIdentity.signPrivKey, tx2Sig);
            const { iv, ct } = encryptReceipt(claimKey, recReceiptObj);
            const sig = signReceipt(state.pqIdentity.signPrivKey, recReceiptObj);
            const keyHex = Array.from(claimKey).map(b => b.toString(16).padStart(2,'0')).join('');
            const ivHex  = Array.from(iv).map(b => b.toString(16).padStart(2,'0')).join('');
            const ctB64  = b64encode(ct);
            const sigB64 = b64encode(sig);
            const pubB64 = b64encode(state.pqIdentity.signPubKey);
            verificationSection = `
<h2 class="section-hdr">Independent Verification (Recipient Attestation)</h2>
<p class="note">Signed by the recipient's identity key, keyed to the claim transaction (Tx 2). Decrypt the blob and verify the Ed25519 signature to confirm the recipient attests to receiving these funds.</p>
<div class="row"><span class="label">AES-256-GCM Key</span><span class="value mono">${keyHex}</span></div>
<div class="row"><span class="label">IV</span><span class="value mono">${ivHex}</span></div>
<div class="row"><span class="label">Ciphertext (base64)</span><span class="value mono">${ctB64}</span></div>
<div class="row"><span class="label">Ed25519 Signature</span><span class="value mono">${sigB64}</span></div>
<div class="row"><span class="label">Signing Public Key</span><span class="value mono">${pubB64}</span></div>
<p class="note" style="margin-top:12px;">Key derived from: HKDF-SHA256(recipientSignPrivKey, claimTxSig, "xchat-payment-receipt-v1") &bull; Verify: Ed25519(sha256(json), sig, pubkey)</p>`;
        } catch(e) { console.warn('[Receipt] Recipient attestation failed:', e); }
    }

    // ── Shared fields ────────────────────────────────────────────────────────
    const r = receiptObj || conf;
    const xntRaw = BigInt(r.amount || conf.amount || '0');
    const xntWhole = (xntRaw / 1_000_000_000n).toString();
    const xntFrac  = (xntRaw % 1_000_000_000n).toString().padStart(9,'0').replace(/0+$/,'');
    const xnt      = xntFrac ? `${xntWhole}.${xntFrac}` : xntWhole;
    const paidDate = new Date(r.paidAt || conf.paidAt).toLocaleString();
    const memo     = escapeHtml(r.memo || conf.memo || '\u2014');
    const tx1Sig   = conf.txSignature || '\u2014';
    const tx1Url   = conf.explorerUrl || `https://explorer.testnet.x1.xyz/tx/${tx1Sig}`;
    const senderWallet    = r.fromWallet || conf.fromWallet || state.wallet || '\u2014';
    // Recipient's real wallet is only known from recipient's device (state.wallet = recipient).
    // Sender only knows the stealth address — recipient real wallet never in conf by design.
    const recipientWallet = isSenderView ? null : (state.wallet || '\u2014');

    // ── Mode-specific content ─────────────────────────────────────────────────
    let title, badge, privacyNote, bodyRows;

    if (mode === 'payment') {
        // Sender's view — proves they paid; hides recipient identity
        title = 'Proof of Payment';
        badge = receiptObj ? '<span class="badge">&#x2713; Cryptographically verified</span>' : '';
        privacyNote = '<p class="privacy-note">Recipient identity withheld. The on-chain transaction shows the payment amount sent to a stealth address — the recipient\'s wallet is not disclosed in this receipt.</p>';
        bodyRows = `
<div class="row"><span class="label">Date</span><span class="value">${paidDate}</span></div>
<div class="row"><span class="label">Amount</span><span class="value cyan">${xnt} XNT</span></div>
<div class="row"><span class="label">Memo / Purpose</span><span class="value">${memo}</span></div>
<div class="row"><span class="label">Payer Wallet</span><span class="value mono">${escapeHtml(senderWallet)}</span></div>
<div class="row"><span class="label">Recipient</span><span class="value muted">[withheld]</span></div>
<div class="row explorer"><span class="label">Payment TX</span><span class="value"><a href="${tx1Url}" target="_blank">${tx1Sig}</a></span></div>`;
    } else if (mode === 'receipt') {
        // Recipient's view — proves they received; hides sender identity
        title = 'Proof of Receipt';
        badge = tx2Sig ? '<span class="badge">&#x2713; Claim transaction confirmed</span>' : '';
        privacyNote = '<p class="privacy-note">Sender identity withheld. The on-chain claim transaction confirms receipt of funds into the recipient\'s wallet.</p>';
        bodyRows = `
<div class="row"><span class="label">Date</span><span class="value">${paidDate}</span></div>
<div class="row"><span class="label">Amount</span><span class="value cyan">${xnt} XNT</span></div>
<div class="row"><span class="label">Memo / Purpose</span><span class="value">${memo}</span></div>
<div class="row"><span class="label">Sender</span><span class="value muted">[withheld]</span></div>
<div class="row"><span class="label">Recipient Wallet</span><span class="value mono">${escapeHtml(recipientWallet || state.wallet || '\u2014')}</span></div>
${tx2Sig ? `<div class="row explorer"><span class="label">Claim TX</span><span class="value"><a href="${tx2Url}" target="_blank">${tx2Sig}</a></span></div>` : ''}`;
    } else {
        // Full disclosure — both parties, both transactions
        title = 'Full Payment Receipt';
        badge = receiptObj ? '<span class="badge warn">&#x26A0; Full Disclosure — contains identifying information</span>' : '<span class="badge warn">&#x26A0; Full Disclosure — contains identifying information</span>';
        privacyNote = '<p class="privacy-note warn">This receipt discloses the identities of both parties and links both on-chain transactions. Share only with trusted parties (auditors, legal counsel, counterparties).</p>';
        bodyRows = `
<div class="row"><span class="label">Date</span><span class="value">${paidDate}</span></div>
<div class="row"><span class="label">Amount</span><span class="value cyan">${xnt} XNT</span></div>
<div class="row"><span class="label">Memo / Purpose</span><span class="value">${memo}</span></div>
<div class="row"><span class="label">Sender Wallet</span><span class="value mono">${escapeHtml(senderWallet)}</span></div>
<div class="row"><span class="label">Recipient Wallet</span><span class="value">${recipientWallet ? `<span class="mono">${escapeHtml(recipientWallet)}</span>` : '<span class="muted">[not available from sender\'s device — generate Full Disclosure on recipient\'s device for complete receipt]</span>'}</span></div>
<div class="row explorer"><span class="label">Payment TX (Tx 1)</span><span class="value"><a href="${tx1Url}" target="_blank">${tx1Sig}</a></span></div>
${tx2Sig ? `<div class="row explorer"><span class="label">Claim TX (Tx 2)</span><span class="value"><a href="${tx2Url}" target="_blank">${tx2Sig}</a></span></div>` : '<div class="row"><span class="label">Claim TX (Tx 2)</span><span class="value muted">[not available — generate Full Disclosure on recipient\'s device after claiming]</span></div>'}`;
    }

    const html = `<!DOCTYPE html><html><head><meta charset="utf-8">
<title>xChat — ${title}</title>
<style>
  body{font-family:monospace;background:#000;color:#fff;padding:40px;max-width:680px;margin:0 auto}
  h1{color:#00ffff;border-bottom:2px solid #00ffff;padding-bottom:12px;font-size:22px;margin-bottom:6px}
  .subtitle{color:rgba(255,255,255,0.4);font-size:12px;margin-bottom:24px}
  .section-hdr{color:#00ffff;margin-top:40px;font-size:15px;border-bottom:1px solid rgba(0,255,255,0.3);padding-bottom:8px}
  .row{display:flex;justify-content:space-between;align-items:flex-start;padding:8px 0;border-bottom:1px solid rgba(255,255,255,0.08);gap:16px}
  .label{color:rgba(255,255,255,0.45);font-size:13px;white-space:nowrap;flex-shrink:0}
  .value{color:#fff;font-size:13px;text-align:right;word-break:break-all}
  .cyan{color:#00ffff}
  .muted{color:rgba(255,255,255,0.3);font-style:italic}
  .mono{font-size:11px;color:rgba(0,255,255,0.8)}
  .explorer a{color:#00ffff;font-size:12px;word-break:break-all}
  .badge{display:inline-block;background:rgba(0,255,255,0.12);color:#00ffff;font-size:11px;padding:3px 10px;margin-bottom:16px}
  .badge.warn{background:rgba(255,160,0,0.12);color:#ffa000}
  .privacy-note{font-size:12px;color:rgba(0,255,255,0.55);border-left:2px solid rgba(0,255,255,0.3);padding-left:12px;margin:16px 0}
  .privacy-note.warn{color:rgba(255,160,0,0.7);border-color:rgba(255,160,0,0.4)}
  .note{font-size:11px;color:rgba(255,255,255,0.35)}
  .footer{margin-top:40px;font-size:11px;color:rgba(255,255,255,0.2);text-align:center;border-top:1px solid rgba(255,255,255,0.08);padding-top:16px}
  @media print{
    body{background:#fff;color:#000}
    h1{color:#006699;border-color:#006699}
    .section-hdr{color:#006699;border-color:#aac}
    .cyan{color:#006699} .muted{color:#999}
    .mono{color:#336699} .badge{background:#e0f0ff;color:#336699}
    .badge.warn{background:#fff4e0;color:#996600}
    .privacy-note{color:#336699;border-color:#aac}
    .privacy-note.warn{color:#996600;border-color:#ffc}
    .explorer a{color:#336699} .note{color:#999}
  }
</style></head><body>
<h1>xChat — ${title}</h1>
<div class="subtitle">xChat PQ &bull; X1 Testnet &bull; Post-Quantum Encrypted Payments</div>
${badge}
${privacyNote}
${bodyRows}
${verificationSection}
<div class="footer">Generated ${new Date().toLocaleString()} &bull; This receipt was generated privately on your device. No third party was contacted.</div>
</body></html>`;

    const blob = new Blob([html], { type: 'text/html' });
    const url  = URL.createObjectURL(blob);
    const a    = document.createElement('a');
    a.href = url;
    a.download = `xchat-${mode}-receipt-${tx1Sig.slice(0,8)}.html`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 10000);
};

window.claimStealthPayment = async function(btn) {
    btn.disabled = true;
    btn.textContent = 'Claiming…';
    let conf;
    try { conf = JSON.parse(atob(btn.dataset.conf)); } catch(e) { btn.disabled = false; btn.textContent = '⬇ Claim to Wallet'; return; }

    try {
        if (!state.pqIdentity || !state.wallet) {
            showToast('Wallet not connected', 'error');
            btn.disabled = false; btn.textContent = '⬇ Claim to Wallet';
            return;
        }

        const ephX25519Pub = b64decode(conf.stealthEphPub);
        if (ephX25519Pub.length !== 32) throw new Error('Invalid stealth ephemeral key length');
        const { stealthPubKey, stealthSeed } = claimStealthAddress(state.pqIdentity.signPrivKey, ephX25519Pub);

        const { Connection, PublicKey, Keypair, SystemProgram, Transaction } =
            await import('https://esm.sh/@solana/web3.js@1.95.3');

        const connection     = new Connection(X1_TESTNET_RPC, 'confirmed');
        const stealthKeypair = Keypair.fromSeed(stealthSeed);

        const balance = await connection.getBalance(stealthKeypair.publicKey);
        if (balance === 0) {
            showToast('Nothing to claim — already swept or zero balance', 'info');
            btn.disabled = false; btn.textContent = '⬇ Claim to Wallet';
            return;
        }

        // Build tx with placeholder amount to measure the actual fee
        const destPubKey = new PublicKey(state.wallet);
        const { blockhash, lastValidBlockHeight } = await connection.getLatestBlockhash('confirmed');
        const probeTx = new Transaction().add(
            SystemProgram.transfer({ fromPubkey: stealthKeypair.publicKey, toPubkey: destPubKey, lamports: 1 })
        );
        probeTx.recentBlockhash = blockhash;
        probeTx.feePayer = stealthKeypair.publicKey;
        const feeResult = await connection.getFeeForMessage(probeTx.compileMessage(), 'confirmed');
        const actualFee = feeResult?.value ?? 5000;

        if (balance <= actualFee) {
            showToast('Nothing to claim — already swept or zero balance', 'info');
            btn.disabled = false; btn.textContent = '⬇ Claim to Wallet';
            return;
        }

        const tx = new Transaction().add(
            SystemProgram.transfer({
                fromPubkey: stealthKeypair.publicKey,
                toPubkey:   destPubKey,
                lamports:   balance - actualFee,  // exact sweep — stealth account ends at 0
            })
        );
        tx.recentBlockhash = blockhash;
        tx.lastValidBlockHeight = lastValidBlockHeight;
        tx.feePayer = stealthKeypair.publicKey;
        tx.sign(stealthKeypair);   // signed directly — no wallet popup

        showToast('Claiming payment...', 'info');
        const claimSig = await connection.sendRawTransaction(tx.serialize(), { preflightCommitment: 'confirmed' });
        await confirmWithPolling(connection, claimSig);

        state.claimedStealthTxs.add(conf.txSignature);
        persistClaimedStealth();
        state.claimSigs.set(conf.txSignature, claimSig);
        persistClaimSigs();
        showToast('Payment claimed!', 'success');
        renderMessages();

    } catch (e) {
        console.error('[Stealth] Claim failed:', e);
        showToast('Claim failed: ' + (e.message || e), 'error');
        btn.disabled = false;
        btn.textContent = '⬇ Claim to Wallet';
    }
};

window.cancelPayment = async function(requestId) {
    state.cancelledRequestIds.add(requestId); // immediately block payment on sender side
    renderMessages();
    const cancel = {
        requestId,
        reason: 'Cancelled by sender',
        cancelledAt: Date.now()
    };
    const msgContent = '__PAYMENT_CANCEL__:' + JSON.stringify(cancel);
    const input = document.getElementById('messageInput');
    input.value = msgContent;
    await sendMessage();
};

// Delete a single broken/undecryptable message from local view and server
window.dismissBrokenMessage = async function(msgId, event) {
    event?.stopPropagation();
    // Remove from local state
    for (const [addr, msgs] of state.messages) {
        const idx = msgs.findIndex(m => m.id === msgId);
        if (idx !== -1) {
            msgs.splice(idx, 1);
            renderMessages();
            break;
        }
    }
    // Local-only delete — relay stores nothing, so nothing to delete server-side
};

// ============================================================================
// VAULT (IPFS private file storage)
// ============================================================================

window.openVaultPanel = async function() {
    if (!state.wallet || !state.pqIdentity) {
        showToast('Connect wallet first', 'error');
        return;
    }
    document.getElementById('vaultOverlay').classList.remove('hidden');
    await loadVaultFiles();
};

window.closeVaultPanel = function() {
    document.getElementById('vaultOverlay').classList.add('hidden');
};

async function loadVaultFiles() {
    const body = document.getElementById('vaultBody');
    body.innerHTML = '<div class="vault-empty">Loading…</div>';
    try {
        const raw = localStorage.getItem(`xchat-vault-${state.wallet}`);
        const bookmarks = raw ? JSON.parse(raw) : [];
        state.vaultBookmarks.clear();
        bookmarks.forEach(bm => state.vaultBookmarks.set(bm.id, bm));
        if (bookmarks.length === 0) {
            body.innerHTML = '<div class="vault-empty">No files yet.<br>Upload a file to store it privately on IPFS.</div>';
            return;
        }
        body.innerHTML = bookmarks.map(renderVaultFile).join('');
    } catch (e) {
        console.error('[Vault] Load failed:', e);
        body.innerHTML = '<div class="vault-empty">Failed to load files.</div>';
    }
}

function renderVaultFile(bm) {
    const size = formatFileSize(bm.file_size);
    const date = new Date(bm.timestamp).toLocaleDateString([], { month: 'short', day: 'numeric', year: 'numeric' });
    const isImg = isImageMimeType(bm.mime_type);
    const iconSvg = isImg
        ? `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="8.5" cy="8.5" r="1.5"/><path d="M21 15l-5-5L5 21"/></svg>`
        : `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8z"/><path d="M14 2v6h6"/></svg>`;
    const cidShort = bm.cid ? bm.cid.slice(0, 14) + '…' : '';
    return `
        <div class="vault-file-item">
            <div class="vault-file-icon">${iconSvg}</div>
            <div class="vault-file-info">
                <div class="vault-file-name">${escapeHtml(bm.filename)}</div>
                <div class="vault-file-meta">${size} · ${date}</div>
                ${bm.cid ? `<div class="vault-file-cid" data-tooltip="IPFS CID (click to copy):\n${bm.cid}" onclick="navigator.clipboard?.writeText('${escapeHtml(bm.cid)}').then(()=>showToast('CID copied','success'))" style="cursor:pointer">📌 ${cidShort}</div>` : ''}
            </div>
            <div class="vault-file-actions">
                <button class="vault-action-btn" data-tooltip="Decrypt & download" onclick="vaultDownload('${bm.id}')">
                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>
                </button>
                <button class="vault-action-btn vault-delete-btn" data-tooltip="Remove from vault" onclick="vaultDelete('${bm.id}')">
                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 01-2 2H8a2 2 0 01-2-2L5 6"/><path d="M10 11v6M14 11v6"/><path d="M9 6V4a1 1 0 011-1h4a1 1 0 011 1v2"/></svg>
                </button>
            </div>
        </div>
    `;
}

window.vaultDownload = async function(id) {
    const bm = state.vaultBookmarks.get(id);
    if (!bm) return;
    try {
        showToast('Fetching from IPFS…', 'info');
        const bookmark = { type: 'xchat-bookmark-v1', cid: bm.cid, name: bm.filename, mime: bm.mime_type, iv: bm.iv };
        const { bytes, name, mime } = await fetchAndDecryptBookmark(bookmark, state.pqIdentity.signPrivKey);
        ipfsDownloadFile(bytes, name, mime);
        showToast('File downloaded!', 'success');
    } catch (e) {
        console.error('[Vault] Download failed:', e);
        showToast('Download failed: ' + e.message, 'error');
    }
};

window.vaultDelete = async function(id) {
    state.vaultBookmarks.delete(id);
    const remaining = Array.from(state.vaultBookmarks.values());
    localStorage.setItem(`xchat-vault-${state.wallet}`, JSON.stringify(remaining));
    await loadVaultFiles();
    showToast('File removed from vault', 'success');
};

window.vaultUpload = async function(event) {
    const file = event.target.files[0];
    event.target.value = '';
    if (!file) return;
    if (!state.pqIdentity) { showToast('Wallet not connected', 'error'); return; }

    const body = document.getElementById('vaultBody');
    const progressEl = document.createElement('div');
    progressEl.className = 'vault-progress';
    progressEl.textContent = 'Preparing…';
    body.prepend(progressEl);

    try {
        const payload = await encryptAndUploadBookmark(file, state.pqIdentity.signPrivKey, ({ pct, msg }) => {
            progressEl.textContent = `${msg} (${pct}%)`;
        });

        const id = Date.now().toString(36) + Math.random().toString(36).slice(2);
        const bm = { id, cid: payload.cid, filename: payload.name, mime_type: payload.mime, file_size: payload.size, iv: payload.iv, timestamp: Date.now() };
        state.vaultBookmarks.set(id, bm);
        localStorage.setItem(`xchat-vault-${state.wallet}`, JSON.stringify(Array.from(state.vaultBookmarks.values())));
        showToast('Saved to vault!', 'success');
        await loadVaultFiles();
    } catch (e) {
        console.error('[Vault] Upload failed:', e);
        showToast('Upload failed: ' + e.message, 'error');
        progressEl.remove();
    }
};

window.startNewChat = async function() {
    const address = document.getElementById('newChatAddress').value.trim();
    if (!address) {
        showToast('Enter an address', 'error');
        return;
    }

    const contact = await getOrCreateContact(address);
    if (!contact) {
        showToast('User not registered. They need to connect first.', 'error');
        return;
    }

    closeNewChatModal();
    updateContactsList();
    selectChat(address);
};

// ============================================================================
// FILE UPLOAD
// ============================================================================

const fileState = {
    selectedFile: null,
    uploading: false,
};

function formatFileSize(bytes) {
    if (bytes < 1024) return bytes + ' B';
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
    return (bytes / (1024 * 1024)).toFixed(1) + ' MB';
}

window.triggerFileUpload = function() {
    if (fileState.uploading) return;
    document.getElementById('fileInput').click();
};

window.handleFileSelect = function(event) {
    const file = event.target.files[0];
    if (!file) return;

    // Check file size (50MB max)
    if (file.size > 50 * 1024 * 1024) {
        showToast('File too large. Max size is 50MB.', 'error');
        event.target.value = '';
        return;
    }

    fileState.selectedFile = file;

    // Show preview bar
    const previewBar = document.getElementById('filePreviewBar');
    const previewName = document.getElementById('filePreviewName');
    const previewSize = document.getElementById('filePreviewSize');

    previewName.textContent = file.name;
    previewSize.textContent = formatFileSize(file.size);
    previewBar.classList.add('visible');
};

window.clearFileSelection = function() {
    fileState.selectedFile = null;
    document.getElementById('fileInput').value = '';
    document.getElementById('filePreviewBar').classList.remove('visible');
};

// Encrypt file with X25519 shared key and upload to IPFS via vault.x1.xyz.
// Returns { type:'xchat-file-v1', cid, name, mime, size, iv } — embed in message.
async function uploadFile(file) {
    const progressBar  = document.getElementById('uploadProgress');
    const progressFill = document.getElementById('uploadProgressFill');
    const progressText = document.getElementById('uploadProgressText');

    fileState.uploading = true;
    progressBar.classList.add('visible');
    progressFill.style.width = '0%';
    progressText.textContent = 'Preparing…';

    try {
        const contact = state.contacts.get(state.activeChat);
        if (!contact?.signPubKey) throw new Error('Contact key not available');

        // Derive X25519 keys from Ed25519 signing keys (standard Edwards→Montgomery conversion)
        const ourX25519Priv  = edwardsToMontgomeryPriv(state.pqIdentity.signPrivKey);
        const theirX25519Pub = edwardsToMontgomeryPub(contact.signPubKey);

        const attachment = await encryptAndUpload(file, ourX25519Priv, theirX25519Pub, ({ pct, msg: m }) => {
            progressFill.style.width = pct + '%';
            progressText.textContent = m;
        });

        fileState.uploading = false;
        progressBar.classList.remove('visible');
        return attachment; // { type:'xchat-file-v1', cid, name, mime, size, iv }
    } catch (e) {
        fileState.uploading = false;
        progressBar.classList.remove('visible');
        throw e;
    }
}

function isImageMimeType(mimeType) {
    return mimeType && mimeType.startsWith('image/');
}

// Render an IPFS-pinned E2E encrypted file card with CID and decrypt-on-demand.
function renderIpfsFileAttachment(attachment, msgId) {
    const { cid, name, mime, size } = attachment;
    const isImage = mime?.startsWith('image/');
    const icon = isImage ? '🖼' : mime?.startsWith('video/') ? '🎬' : mime?.startsWith('audio/') ? '🎵' : '📎';
    const safeId = escapeHtml(msgId);
    const cidShort = cid.slice(0, 14) + '…';
    return `
        <div class="ipfs-file-card">
            <div class="ipfs-file-info">
                <span class="ipfs-file-icon">${icon}</span>
                <div class="ipfs-file-meta">
                    <div class="ipfs-file-name">${escapeHtml(name)}</div>
                    <div class="ipfs-file-detail">${formatFileSize(size)}</div>
                </div>
            </div>
            <span class="ipfs-cid" data-tooltip="IPFS CID (click to copy):\n${escapeHtml(cid)}" onclick="navigator.clipboard?.writeText('${escapeHtml(cid)}').then(()=>showToast('CID copied','success'))" style="cursor:pointer">📌 ${cidShort}</span>
            <button class="ipfs-download-btn" onclick="xchatDownloadIpfsFile('${safeId}')">
                ${isImage ? '🖼 Decrypt &amp; View' : '⬇ Decrypt &amp; Download'}
            </button>
        </div>`;
}

window.xchatDownloadIpfsFile = async function(msgId) {
    const entry = window._ipfsAttachments?.get(msgId);
    if (!entry) { showToast('Attachment not found', 'error'); return; }
    const { attachment, contactAddress } = entry;

    const contact = state.contacts.get(contactAddress);
    if (!contact?.signPubKey) { showToast('Contact key not available', 'error'); return; }

    const btn = document.querySelector(`[onclick="xchatDownloadIpfsFile('${msgId}')"]`);
    if (btn) { btn.textContent = 'Decrypting…'; btn.disabled = true; }

    try {
        const ourPriv  = edwardsToMontgomeryPriv(state.pqIdentity.signPrivKey);
        const theirPub = edwardsToMontgomeryPub(contact.signPubKey);
        const { bytes, name, mime } = await fetchAndDecrypt(attachment, ourPriv, theirPub);

        if (mime?.startsWith('image/') || mime?.startsWith('video/')) {
            // Show inline
            const blob = new Blob([bytes], { type: mime });
            const url  = URL.createObjectURL(blob);
            const container = btn?.closest('.ipfs-file-card');
            if (container) {
                const el = mime.startsWith('image/')
                    ? `<img src="${url}" style="display:block;width:100%;height:auto;border-radius:0;margin-top:10px;cursor:pointer;" onclick="window.open('${url}')">`
                    : `<video src="${url}" controls style="display:block;width:100%;max-width:100%;border-radius:0;margin-top:10px;"></video>`;
                container.insertAdjacentHTML('beforeend', el);
                btn.remove();
            }
        } else {
            ipfsDownloadFile(bytes, name, mime);
            if (btn) { btn.textContent = 'Downloaded'; }
        }
        showToast('File decrypted', 'success');
    } catch (e) {
        console.error('[IPFS] Decrypt failed:', e);
        showToast('Decrypt failed: ' + e.message, 'error');
        if (btn) { btn.textContent = 'Retry'; btn.disabled = false; }
    }
};

function renderFileAttachment(fileData, direction) {
    const { fileId, originalName, mimeType, size } = fileData;
    const fileUrl = `${API_BASE}/api/download/${fileId}`;

    if (isImageMimeType(mimeType)) {
        return `
            <a href="${fileUrl}" target="_blank" rel="noopener">
                <img src="${fileUrl}" alt="${escapeHtml(originalName)}" class="message-file-image" 
                     onerror="this.style.display='none'; this.nextElementSibling.style.display='flex';">
                <div class="message-file" style="display: none;">
                    <div class="message-file-icon">
                        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                            <rect x="3" y="3" width="18" height="18" rx="2" ry="2"/>
                            <circle cx="8.5" cy="8.5" r="1.5"/>
                            <path d="M21 15l-5-5L5 21"/>
                        </svg>
                    </div>
                    <div class="message-file-info">
                        <div class="message-file-name">${escapeHtml(originalName)}</div>
                        <div class="message-file-size">${formatFileSize(size)}</div>
                    </div>
                </div>
            </a>
        `;
    }

    // Generic file attachment
    return `
        <a href="${fileUrl}" target="_blank" rel="noopener" class="message-file">
            <div class="message-file-icon">
                <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <path d="M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8z"/>
                    <path d="M14 2v6h6M16 13H8M16 17H8M10 9H8"/>
                </svg>
            </div>
            <div class="message-file-info">
                <div class="message-file-name">${escapeHtml(originalName)}</div>
                <div class="message-file-size">${formatFileSize(size)}</div>
            </div>
        </a>
    `;
}

// ============================================================================
// SEND MESSAGE
// ============================================================================

window.sendMessage = async function() {
    const input = document.getElementById('messageInput');
    let content = input.value.trim();
    const hasFile = fileState.selectedFile !== null;

    if (!content && !hasFile) return;
    if (!state.activeChat) return;

    // Edit mode — update the original message and send an __EDIT__ notification
    if (state.editingMsg && content && !hasFile) {
        const { id: editId } = state.editingMsg;
        // Update locally
        for (const msgs of state.messages.values()) {
            const m = msgs.find(m => m.id === editId);
            if (m) { m.content = content; m.text = content; m.edited = true; break; }
        }
        state.editingMsg = null;
        renderEditBar();
        input.value = '';
        input.style.height = 'auto';
        renderMessages();
        // Notify peer
        const notifyPayload = `__EDIT__:${JSON.stringify({ id: editId, content })}`;
        input.value = notifyPayload;
        await sendMessage(); // recurse once with the notification
        return;
    }

    const contact = state.contacts.get(state.activeChat);
    if (!contact) {
        showToast('Contact not found', 'error');
        return;
    }

    try {
        // Handle file upload first if present
        let fileData = null;
        if (hasFile) {
            try {
                fileData = await uploadFile(fileState.selectedFile); // { type:'xchat-file-v1', cid, name, mime, size, iv }
                clearFileSelection();
            } catch (e) {
                showToast('File upload failed', 'error');
                return;
            }
        }

        // Build message content - include file metadata if present
        let messagePayload = {};
        if (fileData) {
            messagePayload.file = fileData;
        }
        if (content) {
            messagePayload.text = content;
        }
        // Attach reply context if user double-clicked a message
        if (state.replyTo) {
            messagePayload.replyTo = { id: state.replyTo.id, content: state.replyTo.content };
        }
        // Attach link preview if one was fetched
        if (state.linkPreview) {
            messagePayload.linkPreview = state.linkPreview;
        }
        const hasReplyOrFile = fileData || state.replyTo || state.linkPreview;

        const finalContent = hasReplyOrFile ? JSON.stringify(messagePayload) : content;

        // PQ-encrypt and send via relay
        const messageId = await xchatSendMessage(state.wallet, state.activeChat, finalContent, {
            replyTo: state.replyTo ? { id: state.replyTo.id, content: state.replyTo.content } : undefined,
            linkPreview: state.linkPreview || undefined,
        });

        if (!messageId) {
            showToast('Failed to send', 'error');
            return;
        }

        const message = {
            id: messageId,
            from: state.wallet,
            to: state.activeChat,
            content: finalContent,
            timestamp: Date.now(),
            direction: 'sent',
            file: fileData,
            text: content,
            replyTo: state.replyTo ? { id: state.replyTo.id, content: state.replyTo.content } : undefined,
            linkPreview: state.linkPreview || undefined,
        };

        const isSpecial = finalContent.startsWith('__REACTION__:') || finalContent.startsWith('__EDIT__:');
        if (!isSpecial) {
            addMessageToChat(state.activeChat, message);
            contact.lastMessage = { ...message, content: content || (fileData ? `📎 ${fileData.name || fileData.originalName || 'file'}` : '') };
        }

        input.value = '';
        input.style.height = 'auto';
        clearReplyTo();
        clearLinkPreviewBar();
        updateContactsList();
        renderMessages();

    } catch (e) {
        console.error('Send failed:', e);
        showToast('Send failed', 'error');
    }
};

window.handleKeyDown = function(event) {
    if (event.key === 'Enter' && !event.shiftKey) {
        event.preventDefault();
        sendMessage();
    }
};

// ── Floating tooltip for data-tooltip elements ───────────────────────────────
// body has overflow:hidden so CSS ::after tooltips get clipped; use JS instead.
function initTooltip() {
    const tip = document.getElementById('xchatTooltip');
    if (!tip) return;
    let hideTimer = null;

    document.addEventListener('mouseover', (e) => {
        const el = e.target.closest('[data-tooltip]');
        if (!el) return;
        clearTimeout(hideTimer);
        tip.textContent = el.dataset.tooltip;
        tip.classList.add('visible');
        const r = el.getBoundingClientRect();
        const tw = Math.min(240, window.innerWidth - 20);
        let left = r.left + r.width / 2 - tw / 2;
        left = Math.max(8, Math.min(left, window.innerWidth - tw - 8));
        const top = r.bottom + 7;
        tip.style.cssText = `left:${left}px;top:${top}px;width:${tw}px`;
    });

    document.addEventListener('mouseout', (e) => {
        if (!e.target.closest('[data-tooltip]')) return;
        hideTimer = setTimeout(() => tip.classList.remove('visible'), 100);
    });
}
if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initTooltip);
} else {
    initTooltip();
}

// Auto-resize textarea
function initTextareaResize() {
    const textarea = document.getElementById('messageInput');
    if (textarea) {
        textarea.addEventListener('input', function() {
            this.style.height = 'auto';
            this.style.height = Math.min(this.scrollHeight, 120) + 'px';
        });
    }
}
if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initTextareaResize);
} else {
    initTextareaResize();
}

// ============================================================================
// WALLET CONNECTION
// ============================================================================

function updateConnectOverlay(state, walletAddress = null) {
    const messageEl = document.getElementById('connectMessage');
    const walletInfoEl = document.getElementById('connectedWalletInfo');
    const walletAddrEl = document.getElementById('connectedWalletAddr');
    const connectBtn = document.getElementById('connectBtn');

    if (!messageEl || !connectBtn) return;

    if (state === 'sign' && walletAddress) {
        // Wallet connected, needs signature
        messageEl.textContent = 'Sign the message in your wallet to create an encrypted session';
        if (walletInfoEl) walletInfoEl.style.display = 'block';
        if (walletAddrEl) walletAddrEl.textContent = `${walletAddress.slice(0, 4)}...${walletAddress.slice(-4)}`;
        connectBtn.textContent = 'Waiting for signature...';
        connectBtn.disabled = true;
        connectBtn.style.opacity = '0.7';
    } else {
        // Reset to initial state
        messageEl.textContent = 'Connect your wallet to start secure, end-to-end encrypted messaging';
        if (walletInfoEl) walletInfoEl.style.display = 'none';
        connectBtn.textContent = 'Connect Wallet';
        connectBtn.disabled = false;
        connectBtn.style.opacity = '1';
    }
}

window.connectWallet = async function() {
    try {
        // Check if wallet is already available
        let provider = window.x1Wallet || window.x1 || window.x1_wallet || window.backpack ||
                       window.phantom?.solana || window.solana;

        // If not found, wait for wallet initialization events (up to 3 seconds)
        if (!provider) {
            provider = await new Promise((resolve, reject) => {
                const timeout = setTimeout(() => {
                    // Final check before giving up
                    const p = window.x1Wallet || window.x1 || window.x1_wallet || window.backpack ||
                              window.phantom?.solana || window.solana;
                    if (p) resolve(p);
                    else reject(new Error('timeout'));
                }, 3000);

                const onInit = () => {
                    clearTimeout(timeout);
                    const p = window.x1Wallet || window.x1 || window.x1_wallet || window.backpack ||
                              window.phantom?.solana || window.solana;
                    if (p) resolve(p);
                };
                window.addEventListener('x1Wallet#initialized', onInit, { once: true });
                window.addEventListener('solana#initialized', onInit, { once: true });
            }).catch(() => null);
        }

        if (!provider) {
            showToast('No wallet found. Please install X1 Wallet or Phantom.', 'error');
            return;
        }

        // Always call connect() to ensure wallet is fully connected
        // (publicKey may exist from previous session but wallet disconnected internally)
        console.log('[Connect] Requesting wallet connection...');
        const resp = await provider.connect();
        const walletAddress = resp.publicKey.toString();
        state.wallet = walletAddress;
        state.walletProvider = provider;
        localStorage.setItem('x1msg-wallet', walletAddress);
        loadReadMessages();
        loadStarredMessages();
        loadPinnedMessages();

        // Check for cached signature — stored in sessionStorage (cleared on tab close)
        // so key material never persists beyond the browser session.
        const cacheKey = `x1msg-sig-${walletAddress}`;
        let signatureBytes = null;
        const cached = sessionStorage.getItem(cacheKey);

        if (cached) {
            signatureBytes = base58Decode(cached);
            state.authSig = cached;
        } else {
            // Update overlay to show wallet connected, needs signature
            updateConnectOverlay('sign', walletAddress);

            const message = new TextEncoder().encode(SIGN_MESSAGE);
            const { signature } = await provider.signMessage(message, 'utf8');
            signatureBytes = signature;
            sessionStorage.setItem(cacheKey, base58Encode(signature));
            state.authSig = base58Encode(signature);
            // Wait for wallet popup to fully close before next signature request
            await new Promise(r => setTimeout(r, 500));
        }

        const identity = deriveIdentity(signatureBytes);
        state.pqIdentity = identity;
        saveIdentityToSession(identity);

        // Announce to relay first (must complete before connectSSE so contacts can find us immediately)
        await relayAnnounceIdentity(walletAddress, identity.stealthIdB58, identity);
        // On-chain registration is required for new users.
        // Returns false if RPC is unreachable (non-blocking). Throws if unregistered and anchor fails.
        try {
            await xchatRegisterKey(walletAddress, identity, provider);
        } catch (e) {
            const isUserRejection = e.message?.includes('User rejected') || e.message?.includes('user rejected') || e.code === 4001;
            if (!isUserRejection) {
                showToast(`Cannot connect: on-chain registration required. ${e.message}`, 'error');
            }
            updateConnectOverlay('reset');
            return;
        }

        document.getElementById('connectOverlay').classList.add('hidden');
        document.getElementById('disconnectBtn')?.classList.remove('hidden');
        updateWalletDisplay();
        loadPersistedContacts();
        loadPersistedReactions();
        loadClaimedStealth();
        loadClaimSigs();
        updateContactsList();
        connectSSE();
        attachWalletListeners(provider);
        showToast('Connected!', 'success');

    } catch (e) {
        // Reset overlay to initial state
        updateConnectOverlay('reset');

        // Check if user rejected/cancelled the request
        const isUserRejection = e.message?.includes('User rejected') ||
                                e.message?.includes('User cancelled') ||
                                e.message?.includes('user rejected') ||
                                e.code === 4001; // Standard wallet rejection code

        if (isUserRejection) {
            console.log('[Connect] User cancelled');
            if (state.wallet && !state.pqIdentity) {
                state.wallet = null;
                state.walletProvider = null;
                localStorage.removeItem('x1msg-wallet');
            }
        } else {
            console.error('Connect failed:', e);
            showToast('Connection failed', 'error');
        }
    }
};

// ── Wallet account-change detection ───────────────────────────────────────────

let _walletPollTimer = null;

function attachWalletListeners(provider) {
    // Event-based (works on most wallets)
    provider?.on?.('accountChanged', (newPubkey) => {
        if (!newPubkey) return;
        const newAddr = newPubkey.toString?.() ?? null;
        if (newAddr && newAddr !== state.wallet) {
            showToast('Wallet address changed — logged out', 'info');
            disconnectWallet();
        }
    });
    provider?.on?.('accountsChanged', (accounts) => {
        if (!Array.isArray(accounts) || accounts.length === 0) return;
        const newAddr = accounts[0];
        if (newAddr && newAddr !== state.wallet) {
            showToast('Wallet address changed — logged out', 'info');
            disconnectWallet();
        }
    });

    // Polling fallback — some wallet extensions don't fire events reliably
    clearInterval(_walletPollTimer);
    _walletPollTimer = setInterval(() => {
        if (!state.wallet) { clearInterval(_walletPollTimer); return; }
        const p = state.walletProvider || window.x1Wallet || window.x1 || window.backpack || window.phantom?.solana || window.solana;
        if (!p?.publicKey) return;
        const current = p.publicKey.toString?.();
        if (current && current !== state.wallet) {
            clearInterval(_walletPollTimer);
            showToast('Wallet address changed — logged out', 'info');
            disconnectWallet();
        }
    }, 2000);
}

window.disconnectWallet = function() {
    clearInterval(_walletPollTimer);
    // Disconnect SSE
    disconnectSSE();

    // Clear state
    state.wallet = null;
    state.walletProvider = null;
    state.pqIdentity = null;
    state.contacts.clear();
    state.messages.clear();
    state.activeChat = null;
    state.seenMessageIds.clear();
    sessionStorage.removeItem(SEEN_IDS_KEY);
    state.historyLoaded = false;
    state.pendingContacts.clear();
    state.readMessageIds.clear();
    state.reactions.clear();
    state.claimedStealthTxs.clear();
    state.claimSigs.clear();
    clearXChatPQSession();

    // Clear wallet address from localStorage and sig from sessionStorage
    const cachedWallet = localStorage.getItem('x1msg-wallet');
    if (cachedWallet) {
        localStorage.removeItem('x1msg-wallet');
        sessionStorage.removeItem(`x1msg-sig-${cachedWallet}`);
    }

    // Reset UI
    document.getElementById('connectOverlay').classList.remove('hidden');
    document.getElementById('disconnectBtn')?.classList.add('hidden');
    document.getElementById('noChat').classList.remove('hidden');
    document.getElementById('chatView').classList.add('hidden');
    document.getElementById('contactsList').innerHTML = '';
    updateConnectionStatus(false);
    updateWalletDisplay();

    showToast('Disconnected', 'info');
};

// ============================================================================
// AUTO-RECONNECT
// ============================================================================

async function tryAutoReconnect() {
    const cachedWallet = localStorage.getItem('x1msg-wallet');
    if (!cachedWallet) return;

    const cacheKey = `x1msg-sig-${cachedWallet}`;
    const cachedSig = sessionStorage.getItem(cacheKey);
    if (!cachedSig) return;

    try {
        const signatureBytes = base58Decode(cachedSig);
        const identity = deriveIdentity(signatureBytes);

        const provider = window.x1Wallet || window.x1 || window.x1_wallet || window.backpack ||
                         window.phantom?.solana || window.solana;

        if (provider?.publicKey) {
            const currentAddr = provider.publicKey.toString();
            if (currentAddr !== cachedWallet) {
                console.log('[Auto] Wallet account changed, clearing cached session');
                localStorage.removeItem('x1msg-wallet');
                sessionStorage.removeItem(cacheKey);
                return;
            }
        }

        state.wallet = cachedWallet;
        state.pqIdentity = identity;
        state.walletProvider = provider;
        saveIdentityToSession(identity);
        // Announce to relay before connecting WebSocket so contacts can find us immediately
        await relayAnnounceIdentity(cachedWallet, identity.stealthIdB58, identity);
        loadReadMessages();
        loadStarredMessages();
        loadPinnedMessages();

        document.getElementById('connectOverlay').classList.add('hidden');
        document.getElementById('disconnectBtn')?.classList.remove('hidden');
        updateWalletDisplay();
        loadPersistedContacts();
        loadPersistedReactions();
        loadClaimedStealth();
        loadClaimSigs();
        updateContactsList();
        connectSSE();
        attachWalletListeners(provider);
        console.log('[Auto] Restored session:', cachedWallet);

    } catch (e) {
        console.log('[Auto] Restore failed:', e.message);
        localStorage.removeItem('x1msg-wallet');
    }
}

// ============================================================================
// INIT
// ============================================================================

document.addEventListener('DOMContentLoaded', () => {
    console.log('X1 Chat initialized');
    updateContactsList();  // Show demo contact immediately
    // Wait longer for wallet extensions to inject their providers
    const attemptReconnect = () => {
        const hasWallet = window.x1Wallet || window.x1 || window.x1_wallet || window.backpack ||
                          window.phantom?.solana || window.solana;
        if (hasWallet) {
            tryAutoReconnect();
        } else {
            // Listen for wallet init events as fallback
            const onInit = () => tryAutoReconnect();
            window.addEventListener('x1Wallet#initialized', onInit, { once: true });
            window.addEventListener('solana#initialized', onInit, { once: true });
            // Final fallback after 2 seconds
            setTimeout(tryAutoReconnect, 2000);
        }
    };
    setTimeout(attemptReconnect, 500);

    // Send read receipts when user focuses the window/tab
    document.addEventListener('visibilitychange', () => {
        if (document.visibilityState === 'visible' && state.activeChat) {
            sendReadReceipts(state.activeChat);
        }
    });

    window.addEventListener('focus', () => {
        if (state.activeChat) {
            sendReadReceipts(state.activeChat);
        }
    });
});

// Debug
window.chatState = state;

// Expose helpers needed by xchat-calls.js
window.state = state;
window._xchatBase58Encode = base58Encode;
window.API_BASE = API_BASE;
window.getOrCreateContact = getOrCreateContact;
window.shortenAddress = shortenAddress;
window.showToast = showToast;
