// xChat PQ — Post-Quantum Encrypted Chat
// ML-KEM-768 key exchange, per-message forward secrecy, no server key storage.

import {
    deriveIdentity, deriveContactId, derivePdaSeed,
    deriveStorageKey, encryptForStorage, decryptFromStorage, computeKeyHash,
    xchatEncapsulate, xchatDecapsulate,
    computeMatchTag, tagsEqual,
    encryptPayload, decryptPayload,
    saveIdentityToSession, loadIdentityFromSession, clearXChatPQSession,
    signContent, verifyContent,
    derivePaymentKey, encryptReceipt, decryptReceipt, signReceipt, signRaw,
    deriveStealthAddress, claimStealthAddress,
    deriveConvKeyV2,
    b64encode, b64decode, b58encode, b58decode,
    IDENTITY_MSG, KEM_VARIANT,
} from './xchat-pq-crypto.js';
import { anchorIdentity, lookupIdentityAnchor, deriveIdentityPDA,
         lookupRelayByDomain, resolveX1Name, lookupHomeRelayInfo,
         registerIdentityV3, X1_MAINNET_RPC,
         buildUserFaucetTx, anchorIdentityWithKeypair } from './xchat-pq-chain.js';
import { initArchive, stopArchive, archiveAllPending, archiveConversation, tryRestoreFromIPFS, anchorPendingCids } from './xchat-archive.js';
import {
    encryptAndUpload, fetchAndDecrypt,
    encryptAndUploadV3, fetchAndDecryptV3,
    encryptAndUploadBookmark, fetchAndDecryptBookmark,
    downloadFile as ipfsDownloadFile,
} from './ipfs-upload.js';
import { edwardsToMontgomeryPriv, edwardsToMontgomeryPub } from '@noble/curves/ed25519';

// ============================================================================
// CONSTANTS
// ============================================================================

const SIGN_MESSAGE = IDENTITY_MSG; // 'xChat PQ v1 — identity'
const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
// X1_MAINNET_RPC imported from xchat-pq-chain.js — https://rpc.mainnet.x1.xyz

// ── Known relay bootstrap list (Phase 5 federation) ─────────────────────────
// These are well-known relays for initial peer discovery.
// Authoritative list is on-chain (xchat-relay-v1 PDAs); this list is a fallback
// when the RPC is unreachable or a new client hasn't yet synced from chain.
// Privacy note: contactId@relay routing uses on-chain lookupHomeRelay() — this
// list is only for displaying relay options in the settings UI.
const KNOWN_RELAYS = [
    { domain: 'kryptark.com',        url: 'https://kryptark.com',         name: 'Kryptark (production)' },
    { domain: '193.34.212.186:9443', url: 'https://193.34.212.186:9443',  name: 'xChat Dev Relay' },
];

// Score a relay from its /api/relay/info response.
// Higher = better. Weights: uptime (log), load penalty (clients, queue), federation richness.
function scoreRelay(info) {
    return (
        Math.log((info.uptimeSeconds || 0) + 1)
        - (info.connectedClients || 0) * 0.01
        - (info.queueDepth       || 0) * 0.2
        + (info.gossipPeers      || 0)
    );
}

// Fetch /api/relay/info from every known relay concurrently (3s timeout each).
// Returns array sorted best-first: [{ url, name, domain, score, info }]
async function fetchRelayScores() {
    const results = await Promise.allSettled(
        KNOWN_RELAYS.map(async r => {
            const res = await fetch(`${r.url}/api/relay/info`,
                { signal: AbortSignal.timeout(3000) });
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            const info = await res.json();
            return { ...r, info, score: scoreRelay(info) };
        })
    );
    return results
        .filter(r => r.status === 'fulfilled')
        .map(r => r.value)
        .sort((a, b) => b.score - a.score);
}

// Badge row shown in the chat header to surface the PQ crypto stack
const PQ_STATUS_HTML = `\
<span class="pq-badge pq-badge-desktop" data-tooltip="Post-quantum key encapsulation&#10;ML-KEM-768 (CRYSTALS-Kyber, NIST PQC)&#10;Each message: fresh KEM encapsulation&#10;→ ephemeral shared secret&#10;Relay never sees plaintext.">🔐 ML-KEM-768</span> \
<span class="pq-badge pq-badge-desktop" data-tooltip="Ed25519 message signatures&#10;Keys derived from wallet signature via HKDF&#10;Proves message authenticity without&#10;exposing your wallet key.">✍ Ed25519</span> \
<span class="pq-badge pq-badge-desktop" data-tooltip="AES-256-GCM payload encryption&#10;Key = KEM-derived shared secret&#10;New key per message, never reused.">🛡 AES-256-GCM</span> \
<span class="pq-badge pq-badge-desktop" data-tooltip="Key derivation via HKDF-SHA256&#10;One wallet signature → ML-KEM keypair + Ed25519 keypair&#10;contactId = HKDF(signPrivKey, 'xchat-contact-id-v1')&#10;Wallet address never derivable from public keys.">⛓ HKDF-SHA256</span> \
<span class="pq-badge pq-badge-desktop" data-tooltip="Stealth Address Payments&#10;Sender → one-time StealthAddr (Tx1) → Recipient (Tx2)&#10;Two unlinked on-chain transactions&#10;Recipient's real wallet never appears in Tx1.">👻 Stealth Payments</span> \
<span class="pq-badge pq-badge-desktop" data-tooltip="IPFS Message Archive&#10;History encrypted with X25519-ECDH + AES-256-GCM&#10;Linked-list CID chain anchored on X1 blockchain&#10;IPFS node sees only opaque ciphertext.">🗄 IPFS Archive</span> \
<span class="pq-badge pq-badge-desktop" data-tooltip="Sovereign Identity&#10;Identity derived from wallet signature — never stored on server&#10;contactId is wallet-unlinkable: no correlation without your key&#10;You own your identity. No account. No email.">👁 Sovereign Identity</span> \
<span class="pq-badge pq-badge-mobile-lock" data-tooltip="End-to-end encrypted&#10;&#10;🔐 ML-KEM-768 — post-quantum KEM&#10;✍ Ed25519 — message signatures&#10;🛡 AES-256-GCM — payload encryption&#10;⛓ HKDF-SHA256 — key derivation&#10;👻 Stealth Payments — on-chain unlinkability&#10;🗄 IPFS Archive — encrypted history&#10;👁 Sovereign Identity — wallet-unlinkable">🔒</span>`;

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

// API_BASE: absolute URL of the relay this client talks to.
// Defaults to the same origin that served the page (sub-path aware).
// Override: store a full relay URL in localStorage under 'xchat-relay-url'.
// Must be `let` so relay failover can switch it at runtime without a page reload.
let API_BASE = (() => {
    const stored = localStorage.getItem('xchat-relay-url');
    if (stored) {
        try { return new URL(stored).origin; } catch (_) {}
    }
    const path = window.location.pathname;
    const match = path.match(/^\/([^\/]+)/);
    return match ? `/${match[1]}` : '';
})();

// Switch the active relay at runtime (used by failover).
// Updates API_BASE, the stored preference, and the window.API_BASE export.
function setActiveRelay(absoluteUrl) {
    try {
        const origin = new URL(absoluteUrl).origin;
        API_BASE = origin;
        localStorage.setItem('xchat-relay-url', origin);
        window.API_BASE = origin;
    } catch (_) {}
}

// ============================================================================
// STATE
// ============================================================================

const state = {
    wallet: null,
    walletProvider: null,   // browser wallet adapter (extension)
    walletKeypair:  null,   // Solana Keypair for agent / headless mode (alternative to walletProvider)
    pqIdentity: null,         // { mlKemPubKey, mlKemSecretKey, signPrivKey, signPubKey, stealthId, stealthIdB58 (internal/signing), contactId, contactIdB58 (public/shareable) }
    contacts: new Map(),      // address -> { mlKemPubKey, signPubKey, contactIdB58, lastMessage, unread }
    messages: new Map(),      // address -> [messages]
    activeChat: null,
    relayWs: null,            // WebSocket connection to relay server
    seenMessageIds: new Set(), // loaded from encrypted localStorage after wallet connect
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
    x1nsName: null,  // own claimed X1NS name (e.g. 'alice.x1') — loaded from encrypted localStorage
};

// ============================================================================
// LINK PREVIEW
// ============================================================================

const URL_REGEX = /https?:\/\/[^\s<>"']+/i;
const URL_REGEX_G = /https?:\/\/[^\s<>"']+/gi;

// Cache: url → { title, description, image, siteName } | null (failed)
const _ogCache = new Map();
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
    const img = lp.image ? `<img src="${API_BASE}/api/proxy?url=${encodeURIComponent(lp.image)}" style="width:48px;height:48px;object-fit:cover;border-radius:6px;flex-shrink:0;" onerror="this.remove()">` : '';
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
// ============================================================================
// ENCRYPTED LOCALSTORAGE HELPERS
// ============================================================================
// All sensitive data is AES-256-GCM encrypted before writing to localStorage.
// Key = HKDF(signPrivKey, ∅, 'xchat-storage-v1') — derived from session identity.
// Cold localStorage read (no active session) yields only ciphertext — unreadable.

function getStorageKey() {
    return state.pqIdentity ? deriveStorageKey(state.pqIdentity.signPrivKey) : null;
}

// Encrypt and write to localStorage. Silently no-ops if identity not available.
// Expose to xchat-archive.js (separate module, needs encrypted storage access)
window.lsSet = (key, data) => lsSet(key, data);
window.lsGet = (key, fb)   => lsGet(key, fb);

function lsSet(key, data) {
    const sk = getStorageKey();
    if (!sk) return;
    try {
        localStorage.setItem(key, encryptForStorage(sk, JSON.stringify(data)));
    } catch (_) {}
}

// Read and decrypt from localStorage. Handles migration from old plaintext format.
function lsGet(key, fallback = null) {
    const raw = localStorage.getItem(key);
    if (!raw) return fallback;
    const sk = getStorageKey();
    if (!sk) return fallback;
    // Try decrypt (new encrypted format)
    const decrypted = decryptFromStorage(sk, raw);
    if (decrypted !== null) {
        try { return JSON.parse(decrypted); } catch { return fallback; }
    }
    // Migration: old plaintext JSON — re-encrypt and save
    try {
        const parsed = JSON.parse(raw);
        localStorage.setItem(key, encryptForStorage(sk, JSON.stringify(parsed)));
        return parsed;
    } catch { return fallback; }
}

// ============================================================================
// READ MESSAGE TRACKING (localStorage persistence)
// ============================================================================

function getReadMessagesKey() {
    return state.wallet ? `xchat_read_${state.wallet}` : null;
}

function loadReadMessages() {
    const key = getReadMessagesKey();
    if (!key) return;
    const ids = lsGet(key, []);
    state.readMessageIds = new Set(ids);
}

function saveReadMessages() {
    const key = getReadMessagesKey();
    if (!key) return;
    lsSet(key, [...state.readMessageIds].slice(-10000));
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
    const entries = lsGet(key, []);
    state.starredMessages = new Map(entries);
}

function saveStarredMessages() {
    const key = getStarredKey();
    if (!key) return;
    lsSet(key, [...state.starredMessages]);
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
    const entries = lsGet(key, []);
    state.pinnedMessages = new Map(entries);
}

function savePinnedMessages() {
    const key = getPinnedKey();
    if (!key) return;
    lsSet(key, [...state.pinnedMessages]);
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
    // a 32-byte contactId commitment for censorship-resistant identity anchoring.
    // contactId is wallet-unlinkable — derived from signPrivKey, not from wallet address.

    // Announce first — may be rejected by relay if REQUIRE_ONCHAIN_REGISTRATION=true and
    // PDA not yet created (new user). Error is silently swallowed; we re-announce after anchor.
    await relayAnnounceIdentity(identity.contactIdB58, identity);

    const anchored = await xchatAnchorIdentity(wallet, identity, provider);

    // For new users: first announce may have been rejected (no PDA yet). Re-announce now that
    // the PDA exists, so the relay can verify and store the identity.
    if (anchored === true) {
        await relayAnnounceIdentity(identity.contactIdB58, identity);
    }

    // NOTE: xchatAnchorIdentityV3 is intentionally NOT called here.
    // The v3 PDA uses contactId as the public PDA seed, which would link
    // wallet → contactId on-chain — breaking the core privacy property
    // that messages and payments are unlinkable from the fee payer.
    // Federation routing uses contactId@relay.domain address format instead.
    return true;
}

// Register the public v3 identity PDA: contactId + keyHash + homeRelay + relayPubkey.
// Unlike v2 (which uses private pdaSeed), v3 is publicly queryable by contactId.
// This enables other relays to look up your home relay for federated message delivery.
async function xchatAnchorIdentityV3(wallet, identity, provider) {
    const web3 = await getWeb3();
    const { sha256 } = await import('@noble/hashes/sha256');

    const combined = new Uint8Array(identity.mlKemPubKey.length + identity.signPubKey.length);
    combined.set(identity.mlKemPubKey, 0);
    combined.set(identity.signPubKey, identity.mlKemPubKey.length);
    const keyHash = sha256(combined);

    const contactIdBytes = b58decode(identity.contactIdB58);
    const relayInfo      = await getRelayInfo();
    const homeRelayDomain  = relayInfo.domain  || '';
    const homeRelayPubkey  = relayInfo.pubkey instanceof Uint8Array ? relayInfo.pubkey : new Uint8Array(32);

    // Check if already registered with matching data — avoid unnecessary tx.
    try {
        const existing = await lookupHomeRelayInfo(contactIdBytes, X1_MAINNET_RPC, web3);
        if (existing?.domain === homeRelayDomain) {
            console.log('[Anchor v3] Identity v3 already on-chain');
            return;
        }
    } catch (_) {}

    await registerIdentityV3({
        rpcUrl:           X1_MAINNET_RPC,
        wallet:           provider,
        walletAddress:    wallet,
        contactIdBytes,
        keyHash,
        homeRelayDomain,
        homeRelayPubkey,
        web3,
    });
    console.log('[Anchor v3] Identity v3 anchored:', homeRelayDomain,
        homeRelayPubkey.some(b => b !== 0) ? '+ relay pubkey ✓' : '(no relay pubkey)');
}

// On-chain identity anchor: stores contactId + SHA-256(mlKemPubKey||signPubKey) in v2 program.
// PDA seeds: ["xchat-id-v2", contactId (32 bytes)] — matches relay's xchatPdaAddress() derivation.
// Full ML-KEM keys (1184 bytes) stay relay-side; this is a tamper-evident key-hash proof.
async function xchatAnchorIdentity(wallet, identity, provider) {
    const web3 = await getWeb3();
    // Compute key_hash = SHA-256(ml_kem_pubkey || sign_pubkey)
    const { sha256 } = await import('@noble/hashes/sha256');
    const combined = new Uint8Array(identity.mlKemPubKey.length + identity.signPubKey.length);
    combined.set(identity.mlKemPubKey, 0);
    combined.set(identity.signPubKey, identity.mlKemPubKey.length);
    const keyHash = sha256(combined);

    const contactIdBytes = b58decode(identity.contactIdB58);

    // Check if already anchored. Allow login if PDA exists (any keyHash) — prevents re-anchor
    // loops after IDENTITY_MSG migrations where the on-chain program rejects duplicate inits.
    // If the RPC lookup fails (network error), return false — non-blocking for returning users.
    let existingPda = null;
    try {
        existingPda = await lookupIdentityAnchor(identity.contactIdB58, X1_MAINNET_RPC, web3);
        if (existingPda) {
            if (b64encode(existingPda.keyHash) === b64encode(keyHash)) {
                console.log('[Anchor] Identity already on-chain with matching keyHash');
            } else {
                console.warn('[Anchor] PDA exists but keyHash mismatch — keys rotated, login allowed');
            }
            return true;
        }
    } catch (_) {
        console.warn('[Anchor] RPC lookup failed — skipping anchor, allowing login');
        return false;
    }

    // No PDA yet — anchor is required. Throws on failure (e.g. insufficient XNT).
    if (!provider) {
        // Soft wallet path: use HTTP polling instead of WebSocket confirmTransaction.
        // WebSocket subscriptions are unreliable on mobile and cause 60-90s hangs.
        if (!state.walletKeypair) throw new Error('On-chain identity not yet confirmed. Please wait a moment and retry.');
        await anchorIdentityWithKeypair({
            rpcUrl:        X1_MAINNET_RPC,
            keypair:       state.walletKeypair,
            walletAddress: wallet,
            contactId:     contactIdBytes,
            keyHash,
            web3,
        });
        console.log('[Anchor] Identity anchored on-chain (keypair path)');
        showToast('PQ identity anchored on-chain ✓', 'success');
        return true;
    }
    await anchorIdentity({
        rpcUrl:        X1_MAINNET_RPC,
        wallet:        provider,
        walletAddress: wallet,
        contactId:     contactIdBytes,
        keyHash,
        web3,
    });
    console.log('[Anchor] Identity anchored on-chain');
    showToast('PQ identity anchored on-chain ✓', 'success');
    return true;
}

// Cache for this relay's info (fetched once from /api/relay/info).
// Used to include relayDomain+pubkey in identity announcements and v3 PDA registration.
let _relayInfoCache = null;
async function getRelayInfo() {
    if (_relayInfoCache !== null) return _relayInfoCache;
    try {
        const res = await fetch(`${API_BASE}/api/relay/info`);
        if (res.ok) {
            const info = await res.json();
            _relayInfoCache = {
                domain: info.domain || '',
                pubkey: info.publicKey ? b64decode(info.publicKey) : null,
            };
        }
    } catch (_) {}
    if (!_relayInfoCache) _relayInfoCache = { domain: '', pubkey: null };
    return _relayInfoCache;
}
async function getRelayDomain() {
    return (await getRelayInfo()).domain;
}

async function relayAnnounceIdentity(contactId, identity) {
    try {
        const mlKemPubKeyB64 = b64encode(identity.mlKemPubKey);
        const signPubKeyB64  = b64encode(identity.signPubKey);
        // Sign registration payload — proves ownership of signPrivKey without sending wallet
        const regMsg = new TextEncoder().encode(`${contactId}:${mlKemPubKeyB64}:${signPubKeyB64}`);
        const sig = await signRaw(identity.signPrivKey, regMsg);
        const body = { contactId, mlKemPubKey: mlKemPubKeyB64, signPubKey: signPubKeyB64, sig: b64encode(sig) };
        // Include home relay domain so federated relays can route to us when offline.
        const relayDomain = await getRelayDomain();
        if (relayDomain) body.relayDomain = relayDomain;
        await fetch(`${API_BASE}/api/identity`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body),
        });
    } catch (_) {}
}

// Look up a contact's keys from a specific remote relay by domain.
// Phase 1: uses lookupRelayByDomain() to get the authoritative relay URL from the on-chain PDA.
// Falls back to direct https://<relayDomain> construction if on-chain lookup fails.
//
// Security: keys fetched from a remote relay are UNTRUSTED until the caller
// verifies keyHash against the on-chain identity PDA (same as local relay keys).
// This function does not perform that verification — callers must do it.
async function lookupContactOnRemoteRelay(contactId, relayDomain) {
    // Phase 1: look up authoritative relay URL from on-chain PDA.
    let relayUrl = `https://${relayDomain}`;
    try {
        const record = await lookupRelayByDomain(relayDomain, X1_MAINNET_RPC, await getWeb3());
        if (record?.relayUrl) relayUrl = record.relayUrl;
    } catch (_) { /* fall back to direct construction */ }
    try {
        const res = await fetch(
            `${relayUrl}/api/identity/contact/${encodeURIComponent(contactId)}`,
            { signal: AbortSignal.timeout(8000) }
        );
        if (!res.ok) return null;
        const data = await res.json();
        if (!data?.mlKemPubKey || !data?.signPubKey) return null;
        return data;
    } catch (_) { return null; }
}

// Look up a contact's keys by their xchat contactId (base58-encoded 32 bytes).
// Uses the /api/identity/contact/:contactId endpoint — intentionally returns NO wallet address.
async function lookupContactKey(contactId) {
    try {
        const res = await fetch(`${API_BASE}/api/identity/contact/${encodeURIComponent(contactId)}`);
        if (!res.ok) { console.log('[Lookup] Not found for contactId', contactId?.slice(0,8)); return null; }
        const data = await res.json();
        if (data.mlKemPubKey && data.signPubKey) {
            if (data.source === 'remote') {
                // Keys came from a peer relay — not on-chain verified by the local relay.
                // Return them with a flag so startNewChat can require on-chain verification
                // before using them. Do NOT silently trust without verification.
                console.warn('[Lookup] Keys from remote relay for', contactId?.slice(0,8), '— on-chain verification required');
                return {
                    mlKemPubKey:  b64decode(data.mlKemPubKey),
                    signPubKey:   b64decode(data.signPubKey),
                    contactIdB58: data.contactId || contactId,
                    relayDomain:  data.relayDomain || null,
                    requiresOnChainVerification: true,
                };
            }
            console.log('[Lookup] Keys found for contactId', contactId?.slice(0,8));
            return {
                mlKemPubKey:  b64decode(data.mlKemPubKey),
                signPubKey:   b64decode(data.signPubKey),
                contactIdB58: data.contactId || contactId,
            };
        }
        console.log('[Lookup] No keys for contactId', contactId?.slice(0,8), '— contact not yet registered');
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

    const msgId = Date.now().toString(36) + Math.random().toString(36).slice(2);
    const payload = {
        from: state.pqIdentity?.contactIdB58 || from,
        type: opts.type || 'text',
        content,
        timestamp: Date.now(),
        mid: msgId,  // inner authenticated ID — relay can't replay blob with a new outer id
        replyTo: opts.replyTo || undefined,
        linkPreview: opts.linkPreview || undefined,
    };
    if (state.pqIdentity) {
        // Use recipient's contactId as binding — uniquely identifies recipient, known to both parties
        const recipContactId = contact.contactId instanceof Uint8Array
            ? contact.contactId
            : contact.contactIdB58 ? b58decode(contact.contactIdB58) : new Uint8Array(32);
        payload.sig = signContent(state.pqIdentity.signPrivKey, content, payload.timestamp, recipContactId);
    }

    const blob = encryptPayload(sharedSecret, payload);
    // msgId already declared above (also placed inside payload as payload.mid for replay prevention)

    // Send via relay
    const relayRes = await fetch(`${API_BASE}/api/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            to,
            type: 'pq_message',
            id: msgId,
            from: state.pqIdentity?.contactIdB58 || from,
            kemCt: b64encode(kemCt),
            blob: b64encode(blob),
            matchTag: b64encode(matchTag),
            timestamp: payload.timestamp,
            // Hint to relay: forward to this domain if recipient not local.
            // Needed when the client fetched keys directly (e.g. bob@relayB address format)
            // and the relay's remoteKeyCache was never populated.
            ...(contact.relayDomain ? { toRelay: contact.relayDomain } : {}),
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
            showToast('Contact not found — they need to connect to Kryptark first', 'warning');
            return null;
        }
        // Key change detection: if we've seen this contact before with a different keyHash,
        // warn loudly — the relay may be serving substituted keys.
        const existing = state.contacts.get(address);
        if (existing?.keyHash) {
            const freshHash = b64encode(computeKeyHash(b64decode(keys.mlKemPubKey), b64decode(keys.signPubKey)));
            if (freshHash !== existing.keyHash) {
                console.error('[SECURITY] Key mismatch for contact', address.slice(0,8), '— relay may be substituting keys!');
                showToast('⚠️ Contact key changed unexpectedly — possible relay attack!', 'error');
                state.pendingContacts.delete(address);
                return null;
            }
        }
        const contact = { mlKemPubKey: keys.mlKemPubKey, signPubKey: keys.signPubKey, contactIdB58: keys.contactIdB58, lastMessage: null, unread: 0 };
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
        let contactAddress = msg.from; // outer routing address (wallet or contactId)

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

        // Use contactId from encrypted payload as contact key — wallet-unlinkable
        if (payload.from) contactAddress = payload.from;

        // Inner replay protection: payload.mid is inside the AES-GCM authenticated blob.
        // The relay cannot change it without breaking decryption.
        // Reject if we've already processed this mid — prevents relay from re-delivering
        // the same encrypted blob under a new outer msg.id.
        if (payload.mid && state.seenMessageIds.has('mid:' + payload.mid)) {
            console.warn('[Process] Duplicate inner mid — relay replay rejected', payload.mid);
            return null;
        }
        if (payload.mid) {
            state.seenMessageIds.add('mid:' + payload.mid);
            persistSeenId('mid:' + payload.mid);
        }

        const content = payload.content || '';

        // Ensure contact is registered locally
        await getOrCreateContact(contactAddress);

        // ── Ed25519 signature verification — ENFORCED ──────────────────────────
        // All pq_message payloads MUST carry a valid Ed25519 signature.
        // Unsigned messages are dropped — the transition grace window is closed.
        const contact = state.contacts.get(contactAddress);
        const senderPubKey = contact?.signPubKey;
        if (!payload.sig) {
            console.warn('[Process] Unsigned message dropped', msg.id, 'from', contactAddress.slice(0, 8));
            return null;
        }
        // Fail-closed: if signPubKey is unavailable (relay returned no keys, contact unknown),
        // drop the message — never accept without verification.
        if (!senderPubKey) {
            console.warn('[Process] No signPubKey for sender — dropping', msg.id, 'from', contactAddress.slice(0, 8));
            return null;
        }
        const recipientContactId = state.pqIdentity.contactId;
        const valid = verifyContent(senderPubKey, payload.sig, content, payload.timestamp, recipientContactId);
        if (!valid) {
            console.error('[Process] Ed25519 signature INVALID — dropping msg', msg.id, 'from', contactAddress.slice(0, 8));
            return null;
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
                // Only allow edits of messages in this specific conversation (not cross-conversation)
                const msgs = state.messages.get(contactAddress) || [];
                const m = msgs.find(m => m.id === targetId);
                if (m) { m.content = newContent; m.text = newContent; m.edited = true; }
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
// X1NS NAME INTEGRATION
// ============================================================================
//
// Users can voluntarily link an X1NS domain name (alice.x1, bob.xnt, carol.xen)
// to their xchat contactId, making them discoverable by name instead of only by
// their full contactId bundle.
//
// PRIVACY NOTICE — enforced in the UI:
//   Linking a name is an explicit, opt-in, irreversible disclosure.
//   Anyone who knows your name can find your contactId on any relay that knows it.
//   Your X1NS registration wallet becomes linkable to your xchat identity.
//   For maximum privacy, use a dedicated wallet for xchat + X1NS (not your main wallet).
//   Your messages remain end-to-end encrypted regardless of this disclosure.

const X1NS_TLDS = ['x1', 'xnt', 'xen'];
const X1NS_NAME_RE = /^[a-z0-9][a-z0-9-]*\.(x1|xnt|xen)$/i;

function isX1nsName(str) {
    return X1NS_NAME_RE.test(str?.trim() || '');
}

// Load user's own X1NS name from encrypted localStorage (after identity is set).
function loadX1nsName() {
    if (!state.pqIdentity) return;
    const key = `xchat-x1ns-name-${state.pqIdentity.contactIdB58}`;
    state.x1nsName = lsGet(key) || null;
    if (state.x1nsName) updateWalletDisplay();
}

function saveX1nsName(name) {
    if (!state.pqIdentity) return;
    const key = `xchat-x1ns-name-${state.pqIdentity.contactIdB58}`;
    state.x1nsName = name || null;
    if (name) lsSet(key, name);
    else localStorage.removeItem(key);
    updateWalletDisplay();
}

// Resolve an X1NS name to a contactId + keys via the relay's resolve-name endpoint.
// The relay proxies the X1NS API for privacy. Returns null if not found.
async function resolveX1nsNameToContactId(name) {
    try {
        const res = await fetch(`${API_BASE}/api/identity/resolve-name/${encodeURIComponent(name.toLowerCase())}`,
            { signal: AbortSignal.timeout(8000) });
        if (!res.ok) return null;
        const data = await res.json();
        if (!data.contactId) return null;
        return data; // { name, contactId, mlKemPubKey, signPubKey, relayDomain, claimedAt }
    } catch (_) { return null; }
}

// Check X1NS name availability through the relay privacy proxy.
// Returns { available: bool } or null on error.
async function checkX1nsAvailability(name) {
    try {
        const res = await fetch(`${API_BASE}/api/x1ns/available/${encodeURIComponent(name.toLowerCase())}`,
            { signal: AbortSignal.timeout(8000) });
        if (!res.ok) return null;
        return await res.json();
    } catch (_) { return null; }
}

// Full name claim flow: signs with both xchat key and Solana wallet, submits to relay.
// Relay verifies X1NS ownership via X1NS API then stores name → contactId.
async function submitX1nsClaim(name) {
    if (!state.pqIdentity || !state.wallet || !state.walletProvider) {
        showToast('Connect your wallet first', 'error'); return;
    }
    const normName  = name.toLowerCase().trim();
    const contactId = state.pqIdentity.contactIdB58;
    const timestamp = Math.floor(Date.now() / 1000);
    const claimMsg  = new TextEncoder().encode(`kryptark-name-claim:v1:${normName}:${contactId}:${timestamp}`);

    // Sign with xchat Ed25519 signPrivKey (proves contactId ownership)
    const xchatSigBytes = await signRaw(state.pqIdentity.signPrivKey, claimMsg);

    // Sign with Solana wallet (proves X1NS domain ownership — wallet controls domain)
    let walletSigBytes;
    try {
        const result = await state.walletProvider.signMessage(claimMsg);
        walletSigBytes = result?.signature || result; // Phantom returns { signature }, others return bytes
        if (!(walletSigBytes instanceof Uint8Array)) walletSigBytes = new Uint8Array(walletSigBytes);
    } catch (e) {
        showToast('Wallet signature cancelled', 'warning'); return;
    }

    // walletPubkey: 32 raw bytes of wallet Ed25519 public key (base58 → bytes → base64)
    const walletPubBytes = b58decode(state.wallet);
    if (!walletPubBytes || walletPubBytes.length !== 32) {
        showToast('Could not decode wallet public key', 'error'); return;
    }

    const btn = document.getElementById('x1nsClaimConfirmBtn');
    const statusEl = document.getElementById('x1nsNameStatus');
    if (btn) btn.disabled = true;
    if (statusEl) statusEl.textContent = 'Verifying with X1NS…';

    try {
        const res = await fetch(`${API_BASE}/api/identity/claim-name`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                name:         normName,
                contactId,
                walletPubkey: b64encode(walletPubBytes),
                xchatSig:     b64encode(xchatSigBytes),
                walletSig:    b64encode(walletSigBytes),
                timestamp,
            }),
            signal: AbortSignal.timeout(12000),
        });
        const data = await res.json();
        if (!res.ok) {
            if (statusEl) { statusEl.textContent = data.error || 'Claim failed'; statusEl.style.color = '#ff6666'; }
            if (btn) { btn.disabled = false; btn.style.opacity = '1'; btn.style.cursor = 'pointer'; }
            return;
        }
        if (statusEl) statusEl.style.color = '';
        saveX1nsName(normName);
        closeX1nsModal();
        showToast(`Name ${normName} linked to your Kryptark identity`, 'success');
        updateContactsList();
    } catch (e) {
        if (statusEl) { statusEl.textContent = 'Network error — try again'; statusEl.style.color = '#ff6666'; }
        if (btn) { btn.disabled = false; btn.style.opacity = '1'; btn.style.cursor = 'pointer'; }
    }
}

window.openX1nsModal = function() {
    if (!state.wallet) { showToast('Connect your wallet first', 'error'); return; }
    document.getElementById('x1nsModal').classList.remove('hidden');
    document.getElementById('x1nsNameInput').value = state.x1nsName || '';
    const _ns = document.getElementById('x1nsNameStatus');
    if (_ns) { _ns.textContent = ''; _ns.style.color = ''; }
    document.getElementById('x1nsAvailBadge').textContent = '';
    const confirmBtn = document.getElementById('x1nsClaimConfirmBtn');
    if (confirmBtn) { confirmBtn.disabled = true; confirmBtn.style.opacity = '0.4'; confirmBtn.style.cursor = 'not-allowed'; }
    document.getElementById('x1nsConsent1').checked = false;
    document.getElementById('x1nsConsent2').checked = false;
    const inputSection = document.getElementById('x1nsInputSection');
    if (inputSection) { inputSection.style.opacity = '0.35'; inputSection.style.pointerEvents = 'none'; }
};

window.closeX1nsModal = function() {
    document.getElementById('x1nsModal').classList.add('hidden');
};

window.onX1nsNameInput = function() {
    const val = document.getElementById('x1nsNameInput').value.trim().toLowerCase();
    const statusEl = document.getElementById('x1nsNameStatus');
    const availBadge = document.getElementById('x1nsAvailBadge');
    statusEl.textContent = '';
    if (availBadge) availBadge.textContent = '';
    _updateX1nsConfirmBtn();
    if (!val) return;
    if (!isX1nsName(val)) {
        statusEl.textContent = 'Format: alice.x1, bob.xnt, or carol.xen';
        statusEl.style.color = '#ff6666';
        return;
    }
    if (availBadge) { availBadge.textContent = '…'; availBadge.style.color = '#aaa'; }
    checkX1nsAvailability(val).then(result => {
        if (!result) { if (availBadge) { availBadge.textContent = 'lookup failed'; availBadge.style.color = '#ff6666'; } return; }
        if (result.available === false || result.available === 'false') {
            if (availBadge) { availBadge.textContent = 'taken'; availBadge.style.color = '#ffaa44'; }
            statusEl.textContent = `${val} is taken — register it at x1ns.xyz, then come back to link it`;
            statusEl.style.color = '#ffaa44';
        } else {
            if (availBadge) { availBadge.textContent = 'available'; availBadge.style.color = '#00ffcc'; }
            statusEl.textContent = `${val} is available — register it at x1ns.xyz first, then link here`;
            statusEl.style.color = '#00ffcc';
        }
        _updateX1nsConfirmBtn();
    });
};

function _updateX1nsConfirmBtn() {
    const c1 = document.getElementById('x1nsConsent1')?.checked;
    const c2 = document.getElementById('x1nsConsent2')?.checked;
    const val = document.getElementById('x1nsNameInput')?.value.trim().toLowerCase();
    const ready = c1 && c2 && val && isX1nsName(val);
    const btn = document.getElementById('x1nsClaimConfirmBtn');
    if (btn) {
        btn.disabled = !ready;
        btn.style.opacity = ready ? '1' : '0.4';
        btn.style.cursor  = ready ? 'pointer' : 'not-allowed';
    }
}

window.onX1nsConfirmChange = function() {
    const c1 = document.getElementById('x1nsConsent1').checked;
    const c2 = document.getElementById('x1nsConsent2').checked;
    const inputSection = document.getElementById('x1nsInputSection');
    if (inputSection) {
        inputSection.style.opacity      = (c1 && c2) ? '1' : '0.35';
        inputSection.style.pointerEvents = (c1 && c2) ? 'auto' : 'none';
    }
    _updateX1nsConfirmBtn();
};

window.doX1nsClaim = async function() {
    const name = document.getElementById('x1nsNameInput').value.trim().toLowerCase();
    if (!isX1nsName(name)) { showToast('Invalid name format', 'error'); return; }
    await submitX1nsClaim(name);
};

// ============================================================================
// WEBSOCKET RELAY CONNECTION
// ============================================================================

function connectRelay() {
    if (state.relayWs) return;
    if (!state.wallet) return;

    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    const cid = state.pqIdentity?.contactIdB58;
    if (!cid) {
        console.error('[Relay] Cannot connect: contactId not ready. Identity must be derived before connecting.');
        return;
    }
    // WS URL: use stored relay URL if set (cross-relay UI support), else same-origin sub-path
    const storedRelay = localStorage.getItem('xchat-relay-url');
    let url;
    if (storedRelay) {
        try {
            const ru = new URL(storedRelay);
            const wsp = ru.protocol === 'https:' ? 'wss:' : 'ws:';
            url = `${wsp}//${ru.host}/ws?contactId=${encodeURIComponent(cid)}`;
        } catch (_) {
            const basePath = location.pathname.replace(/\/[^/]*$/, '');
            url = `${proto}//${location.host}${basePath}/ws?contactId=${encodeURIComponent(cid)}`;
        }
    } else {
        const basePath = location.pathname.replace(/\/[^/]*$/, ''); // '' at root, '/xchat_owl' at sub-path
        url = `${proto}//${location.host}${basePath}/ws?contactId=${encodeURIComponent(cid)}`;
    }
    console.log('[Relay] Connecting to:', url);

    const ws = new WebSocket(url);

    ws.onopen = () => {
        console.log('[Relay] Connected — awaiting auth challenge');
        // Do not set state.relayWs yet — wait for auth_success from server
    };

    ws.onmessage = async (event) => {
        try {
            const data = JSON.parse(event.data);

            if (data.type === 'auth_challenge') {
                // Ignore challenges after auth is already complete — prevents chosen-message oracle
                if (ws._authComplete) {
                    console.warn('[Relay] auth_challenge received after auth_success — ignoring');
                    return;
                }
                // Server sent a 32-byte nonce — sign it with Ed25519 signPrivKey
                const nonce = b64decode(data.nonce);
                const sig = signRaw(state.pqIdentity.signPrivKey, nonce);
                ws.send(JSON.stringify({ type: 'auth_response', sig: b64encode(sig) }));
                return;

            } else if (data.type === 'auth_success') {
                // Auth verified — now register as live connection
                ws._authComplete = true;
                state.relayWs = ws;
                updateConnectionStatus(true);
                state.historyLoaded = true;
                updateContactsList();
                renderMessages();
                console.log('[Relay] Auth OK — connection live');
                return;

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
            } else if (data.type === 'message_deleted' || data.type === 'conversation_cleared') {
                // Dropped — these relay-level plaintext frames are unauthenticated.
                // Delete/clear actions must travel inside PQ-encrypted pq_message payloads.
            }
        } catch (e) {
            console.error('[Relay] Parse error:', e);
        }
    };

    ws.onerror = () => updateConnectionStatus(false);

    ws.onclose = () => {
        updateConnectionStatus(false);
        if (state.relayWs === ws) state.relayWs = null;

        if (!state.wallet) return; // intentional logout — don't reconnect

        // Track failure timestamps for failover decision
        const now = Date.now();
        state._relayFailures = (state._relayFailures || []).filter(t => now - t < 30_000);
        state._relayFailures.push(now);

        if (state._relayFailures.length >= 2) {
            // Two failures within 30 seconds — relay likely down, try failover
            console.log('[Relay] Repeated disconnect — attempting failover...');
            performRelayFailover();
        } else {
            console.log('[Relay] Disconnected — reconnecting in 3s...');
            setTimeout(() => { if (state.wallet && !state.relayWs) connectRelay(); }, 3000);
        }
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

function showToast(message, type = 'info', duration = 3000) {
    const container = document.getElementById('toastContainer');
    const toast = document.createElement('div');
    toast.className = `toast ${type}`;
    toast.textContent = message;
    container.appendChild(toast);
    setTimeout(() => {
        toast.style.opacity = '0';
        toast.style.transform = 'translateX(100%)';
        setTimeout(() => toast.remove(), 300);
    }, duration);
}

// Like showToast but accepts trusted static HTML (e.g. install-link prompts).
// NEVER pass user-supplied or relay-supplied strings here.
function showToastHtml(html, type = 'info', duration = 3000) {
    const container = document.getElementById('toastContainer');
    const toast = document.createElement('div');
    toast.className = `toast ${type}`;
    toast.innerHTML = html; // safe: only called with hardcoded literal strings
    container.appendChild(toast);
    setTimeout(() => {
        toast.style.opacity = '0';
        toast.style.transform = 'translateX(100%)';
        setTimeout(() => toast.remove(), 300);
    }, duration);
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
        const vaultTooltip = `My Vault — personal encrypted file storage\n\nFiles are encrypted with your identity key before upload.\nOnly you can decrypt them.\n\nPowered by IPFS (InterPlanetary File System):\n• Decentralized — no single server hosts your files\n• Permanent — content-addressed by cryptographic hash\n• Private — ciphertext only; the network never sees plaintext\n• Self-sovereign — your files, your keys`;
        html += `
            <div class="vault-sidebar-btn" onclick="openVaultPanel()" data-tooltip="${vaultTooltip}">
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

        // Web Launcher button — below vault
        html += `
            <div class="vault-sidebar-btn" onclick="openWebLauncherPanel()" data-tooltip="Web Launcher — publish a static website to IPFS&#10;&#10;Drop your site folder, sign the manifest with your xchat key,&#10;upload to IPFS, and get your DNS records.&#10;&#10;Files are publicly accessible by CID.&#10;Signed manifests are tamper-proof and verifiable.">
                <div class="vault-sidebar-icon">
                    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                        <circle cx="12" cy="12" r="10"/>
                        <line x1="2" y1="12" x2="22" y2="12"/>
                        <path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/>
                    </svg>
                </div>
                <div class="vault-sidebar-label">Web Launcher</div>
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

        // Section divider: CONTACTS (icon-only on mobile)
        html += `<div class="contacts-section-label">
            <svg class="contacts-label-icon" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>
            <span class="contacts-label-text">CONTACTS</span>
        </div>`;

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
                        <div class="contact-name">${contact.x1nsName ? escapeHtml(contact.x1nsName) : shortenAddress(address)}</div>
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
    if (text == null) return '';
    const div = document.createElement('div');
    div.textContent = text;
    // div.innerHTML escapes <, >, &, " but NOT ' — escape it explicitly
    // so escapeHtml output is safe inside both double- and single-quoted HTML attributes
    return div.innerHTML.replace(/'/g, '&#39;');
}

/** Only allow http(s) URLs in href/src attributes — blocks javascript: and data: URIs.
 *  Returns the serialized URL from the URL parser (normalised, no injected attributes).
 *  Safe for use in both double- and single-quoted HTML attributes.
 */
function safeUrl(url) {
    try {
        const u = new URL(url);
        if (u.protocol !== 'https:' && u.protocol !== 'http:') return '#';
        return u.toString().replace(/'/g, '%27').replace(/"/g, '%22');
    } catch { return '#'; }
}

function seenIdsKey() { return `xchat-seen-ids-${state.wallet}`; }
function loadSeenIds() {
    if (!state.wallet) return new Set();
    const arr = lsGet(seenIdsKey(), []);
    return new Set(arr);
}
function persistSeenId(id) {
    if (!state.wallet) return;
    const arr = [...state.seenMessageIds];
    // Cap at 5000 to bound storage; keep newest (larger cap shrinks replay window)
    lsSet(seenIdsKey(), arr.length > 5000 ? arr.slice(-5000) : arr);
}

/**
 * Render markdown-formatted text to HTML.
 * Handles: bold, italic, code blocks, inline code, lists, headings, line breaks.
 */
function linkifyHtml(html) {
    // Replace URLs with clickable links (after HTML escaping, so no < > in URLs)
    return html.replace(URL_REGEX_G, url => {
        // Strip trailing punctuation that's unlikely part of the URL
        const trail = url.match(/[.,;:!?)'"\]]+$/)?.[0] || '';
        const clean = trail ? url.slice(0, -trail.length) : url;
        const display = clean.length > 60 ? clean.slice(0, 57) + '…' : clean;
        return `<a href="${escapeHtml(safeUrl(clean))}" target="_blank" rel="noopener noreferrer" class="msg-link">${escapeHtml(display)}</a>${trail}`;
    });
}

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

    return linkifyHtml(result.join(''));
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
    lsSet(contactStorageKey(address), {
        mlKemPubKey:  b64encode(contact.mlKemPubKey),
        signPubKey:   b64encode(contact.signPubKey),
        contactIdB58: contact.contactIdB58 || null,
        keyHash:      contact.keyHash || null,
        x1nsName:     contact.x1nsName || null,
    });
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
            const saved = lsGet(key);
            if (!saved) continue;
            if (!saved?.mlKemPubKey) continue;
            // Skip old wallet-keyed contacts (no contactIdB58) — they're incompatible with contactId routing
            if (!saved.contactIdB58) continue;
            const toU8 = v => typeof v === 'string' ? b64decode(v) : new Uint8Array(Object.values(v));
            const mlKem = toU8(saved.mlKemPubKey);
            const sign  = toU8(saved.signPubKey);
            // Re-verify keyHash to detect any localStorage tampering / key substitution
            if (saved.keyHash) {
                const computed = b64encode(computeKeyHash(mlKem, sign));
                if (computed !== saved.keyHash) {
                    console.warn(`[loadPersistedContacts] keyHash mismatch for ${address.slice(0,8)} — skipping contact`);
                    continue;
                }
            }
            if (!state.messages.has(address)) state.messages.set(address, loadPersistedMessages(address));
            const msgs = state.messages.get(address);
            const lastMessage = msgs?.length ? msgs[msgs.length - 1] : null;
            state.contacts.set(address, {
                mlKemPubKey:  mlKem,
                signPubKey:   sign,
                contactIdB58: saved.contactIdB58 || null,
                keyHash:      saved.keyHash || null,
                x1nsName:     saved.x1nsName || null,
                lastMessage,
                unread: 0,
            });
        }
    } catch (_) {}
}

function persistMessages(address) {
    const msgs = state.messages.get(address) || [];
    const storable = msgs.filter(m => !m.is_streaming_placeholder && !m.streaming)
                         .slice(-MSG_STORAGE_MAX);
    lsSet(msgStorageKey(address), storable);
}

function loadPersistedMessages(address) {
    return lsGet(msgStorageKey(address), []);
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
            txSignature:   conf.txSignature,
            amount:        conf.amount,
            memo:          conf.memo || '',
            fromContactId: conf.fromContactId || '',
            stealthAddress: conf.stealthAddress || conf.toWallet || '',
            paidAt:        conf.paidAt,
            explorerUrl:   conf.explorerUrl,
        };
        const paymentKey = derivePaymentKey(state.pqIdentity.signPrivKey, conf.txSignature);
        const { iv, ct } = encryptReceipt(paymentKey, receiptObj);
        const sig = signReceipt(state.pqIdentity.signPrivKey, receiptObj);
        conf.receiptIv  = b64encode(iv);
        conf.receiptCt  = b64encode(ct);
        conf.receiptSig = b64encode(sig);
        // receiptPub intentionally omitted — recipient uses contact.signPubKey they already hold
    } catch (e) {
        console.warn('[Receipt] Failed to attach encrypted receipt:', e);
    }
}

function persistReactions() {
    if (!state.wallet) return;
    const obj = {};
    for (const [msgId, emojiMap] of state.reactions) {
        obj[msgId] = {};
        for (const [emoji, senders] of emojiMap) obj[msgId][emoji] = [...senders];
    }
    lsSet(reactionsStorageKey(), obj);
}

function loadPersistedReactions() {
    if (!state.wallet) return;
    const obj = lsGet(reactionsStorageKey(), {});
    for (const [msgId, emojiMap] of Object.entries(obj)) {
        const m = new Map();
        for (const [emoji, senders] of Object.entries(emojiMap)) m.set(emoji, new Set(senders));
        state.reactions.set(msgId, m);
    }
}

function persistClaimedStealth() {
    if (!state.wallet) return;
    lsSet(`xchat-stealth-claimed-${state.wallet}`, [...state.claimedStealthTxs]);
}

function loadClaimedStealth() {
    if (!state.wallet) return;
    lsGet(`xchat-stealth-claimed-${state.wallet}`, []).forEach(id => state.claimedStealthTxs.add(id));
}

function persistClaimSigs() {
    if (!state.wallet) return;
    const obj = {};
    for (const [k, v] of state.claimSigs) obj[k] = v;
    lsSet(`xchat-claim-sigs-${state.wallet}`, obj);
}

function loadClaimSigs() {
    if (!state.wallet) return;
    const obj = lsGet(`xchat-claim-sigs-${state.wallet}`, {});
    for (const [k, v] of Object.entries(obj)) state.claimSigs.set(k, v);
}

const BATCH_MSG_THRESHOLD = 50;

function addMessageToChat(address, message) {
    if (!state.messages.has(address)) {
        state.messages.set(address, loadPersistedMessages(address));
    }
    const msgs = state.messages.get(address);
    msgs.push(message);
    if (!message.is_streaming_placeholder && !message.streaming) {
        persistMessages(address);
        // Trigger mid-session archive if batch threshold reached
        if (msgs.length % BATCH_MSG_THRESHOLD === 0) {
            archiveConversation(address, { silent: true }).catch(e =>
                console.warn('[Archive] Mid-session archive failed:', e.message)
            );
        }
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

// Shared inline styles for payment cards — glassmorphism / frosted-glass aesthetic
const _GLASS_BASE = [
    'position:relative',
    'padding:20px 22px',
    'min-width:230px',
    'max-width:330px',
    'border-radius:14px',
    'backdrop-filter:blur(18px) saturate(160%)',
    '-webkit-backdrop-filter:blur(18px) saturate(160%)',
    'overflow:hidden',
].join(';') + ';';

const PAY_CARD = _GLASS_BASE + [
    'background:linear-gradient(135deg,rgba(0,255,255,0.13) 0%,rgba(0,18,24,0.72) 100%)',
    'border:1px solid rgba(0,255,255,0.38)',
    'box-shadow:0 8px 32px rgba(0,255,255,0.12),0 2px 8px rgba(0,0,0,0.55),inset 0 1px 0 rgba(0,255,255,0.22)',
].join(';') + ';';

const PAY_CARD_CONFIRM = _GLASS_BASE + [
    'background:linear-gradient(135deg,rgba(255,255,255,0.1) 0%,rgba(0,8,16,0.72) 100%)',
    'border:1px solid rgba(255,255,255,0.18)',
    'box-shadow:0 8px 32px rgba(0,0,0,0.45),0 2px 8px rgba(0,0,0,0.55),inset 0 1px 0 rgba(255,255,255,0.12)',
].join(';') + ';';

const PAY_CARD_CANCEL = _GLASS_BASE + [
    'background:linear-gradient(135deg,rgba(239,68,68,0.16) 0%,rgba(20,0,0,0.72) 100%)',
    'border:1px solid rgba(239,68,68,0.38)',
    'box-shadow:0 8px 32px rgba(239,68,68,0.1),0 2px 8px rgba(0,0,0,0.55),inset 0 1px 0 rgba(239,68,68,0.18)',
].join(';') + ';';

const PAY_HDR_REQUEST = `font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:2px;color:rgba(0,255,255,0.8);margin-bottom:14px;`;
const PAY_HDR_SENT    = `font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:2px;color:rgba(255,255,255,0.55);margin-bottom:14px;`;
const PAY_HDR_RECV    = `font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:2px;color:rgba(0,255,255,0.8);margin-bottom:14px;`;
const PAY_HDR_CANCEL  = `font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:2px;color:rgba(248,113,113,0.85);margin-bottom:14px;`;
const PAY_AMOUNT  = `font-size:34px;font-weight:700;color:#ffffff;margin-bottom:6px;font-family:'SF Mono',Monaco,monospace;letter-spacing:-1px;text-shadow:0 0 24px rgba(0,255,255,0.45),0 0 8px rgba(0,255,255,0.2);`;
const PAY_MEMO    = `font-size:15px;color:rgba(255,255,255,0.65);margin-bottom:6px;`;
const PAY_EXPIRES = `font-size:12px;color:rgba(255,255,255,0.4);margin-bottom:16px;`;
const PAY_TIME    = `font-size:11px;color:rgba(255,255,255,0.35);margin-top:14px;border-top:1px solid rgba(255,255,255,0.08);padding-top:10px;`;
const PAY_ACTIONS = `display:flex;gap:8px;flex-wrap:wrap;`;
const BTN_PAY    = `padding:9px 22px;font-size:13px;cursor:pointer;background:linear-gradient(135deg,#00ffff,#00cccc);border:none;letter-spacing:0.3px;`;
const BTN_CANCEL = `padding:9px 22px;border-radius:8px;font-size:14px;font-weight:600;cursor:pointer;background:rgba(239,68,68,0.1);border:1px solid rgba(239,68,68,0.4);color:#f87171;backdrop-filter:blur(4px);`;
const PAY_FOOTER      = `display:flex;align-items:stretch;margin:14px -22px -20px;border-top:1px solid rgba(255,255,255,0.08);overflow:hidden;`;
const BTN_FOOTER_BASE = `flex:1;min-width:0;background:transparent;border:none;color:rgba(0,255,255,0.72);font-size:12px;padding:7px 4px;cursor:pointer;letter-spacing:0.2px;text-align:center;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;`;
const BTN_FOOTER      = BTN_FOOTER_BASE + `border-right:1px solid rgba(255,255,255,0.08);`;
const BTN_FOOTER_LAST = BTN_FOOTER_BASE;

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
                actionHtml = `<button style="${BTN_PAY}" data-req-id="${escapeHtml(req.id)}" data-recip="${escapeHtml(req.recipientContactId || req.recipientAddress || '')}" data-amount="${escapeHtml(req.amount)}" data-memo="${escapeHtml(req.memo||'')}" onclick="confirmPayment(this.dataset.reqId,this.dataset.recip,this.dataset.amount,this.dataset.memo)">Pay ${xnt}</button>`;
            } else if (isSent && !fulfilled && !cancelled) {
                actionHtml = `<button style="${BTN_CANCEL}" data-req-id="${escapeHtml(req.id)}" onclick="cancelPayment(this.dataset.reqId)">Cancel</button>`;
            }
            const statusLine = fulfilled
                ? `<div style="${PAY_EXPIRES}color:#00ffff;">Fulfilled</div>`
                : cancelled
                ? `<div style="${PAY_EXPIRES}color:#f87171;">Cancelled</div>`
                : `<div style="${PAY_EXPIRES}">${expired ? 'Expired' : 'Expires ' + new Date(req.expiresAt).toLocaleDateString()}</div>`;
            return `<div style="${PAY_CARD}">
        <div style="position:absolute;top:0;left:0;right:0;height:1px;background:linear-gradient(90deg,transparent,rgba(0,255,255,0.5),transparent);"></div>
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
            const explorerUrl = conf.explorerUrl || `https://explorer.x1.xyz/tx/${conf.txSignature}`;
            const hdr = isSent ? PAY_HDR_SENT : PAY_HDR_RECV;
            const label = isSent ? 'Payment Sent' : 'Payment Received';
            const memoLine = conf.memo ? `<div style="${PAY_MEMO}">${escapeHtml(conf.memo)}</div>` : '';
            const paidLine = `<div style="font-size:13px;color:rgba(255,255,255,0.55);margin-top:2px;">Paid ${new Date(conf.paidAt).toLocaleString()}</div>`;
            const confB64 = btoa(JSON.stringify(conf));
            // Received: show receipt buttons only after claim (claimSig available)
            const receivedClaimSig = !isSent && state.claimSigs.get(conf.txSignature);
            const claimBtn = (!isSent && conf.stealthEphPub && !state.claimedStealthTxs.has(conf.txSignature))
                ? `<div style="margin-top:10px;"><button onclick="claimStealthPayment(this)" data-conf="${confB64}" style="background:linear-gradient(135deg,#00ffff,#00cccc);border:none;color:#000;font-size:13px;padding:7px 18px;cursor:pointer;border-radius:8px;font-weight:700;box-shadow:0 0 14px rgba(0,255,255,0.35);letter-spacing:0.3px;width:100%;">⬇ Claim to Wallet</button></div>`
                : (!isSent && conf.stealthEphPub && state.claimedStealthTxs.has(conf.txSignature))
                    ? `<div style="margin-top:8px;color:rgba(0,255,255,0.6);font-size:12px;">✓ Claimed</div>`
                    : '';
            // Footer bar: explorer + receipt download buttons
            const footerItems = [];
            if (conf.txSignature && conf.txSignature !== 'pending') {
                footerItems.push(`<button data-explorer-url="${escapeHtml(safeUrl(explorerUrl))}" onclick="window.open(this.dataset.explorerUrl,'_blank')" style="${BTN_FOOTER}">↗ Explorer</button>`);
            }
            if (isSent) {
                footerItems.push(`<button data-mode="payment" data-conf="${confB64}" onclick="downloadPaymentReceipt(this.dataset.mode,this.dataset.conf)" style="${BTN_FOOTER}">⬇ Proof</button>`);
                footerItems.push(`<button data-mode="full" data-conf="${confB64}" onclick="downloadPaymentReceipt(this.dataset.mode,this.dataset.conf)" style="${BTN_FOOTER_LAST}">⬇ Full</button>`);
            } else if (receivedClaimSig) {
                footerItems.push(`<button data-mode="receipt" data-conf="${confB64}" onclick="downloadPaymentReceipt(this.dataset.mode,this.dataset.conf)" style="${BTN_FOOTER}">⬇ Receipt</button>`);
                footerItems.push(`<button data-mode="full" data-conf="${confB64}" onclick="downloadPaymentReceipt(this.dataset.mode,this.dataset.conf)" style="${BTN_FOOTER_LAST}">⬇ Full</button>`);
            } else if (footerItems.length > 0) {
                // Make last existing item use BTN_FOOTER_LAST (no right border)
                footerItems[footerItems.length - 1] = footerItems[footerItems.length - 1].replace(BTN_FOOTER, BTN_FOOTER_LAST);
            }
            const footerHtml = footerItems.length > 0
                ? `<div style="${PAY_FOOTER}">${footerItems.join('')}</div>`
                : '';
            const shimmerColor = isSent ? 'rgba(255,255,255,0.3)' : 'rgba(0,255,255,0.4)';
            return `<div style="${PAY_CARD_CONFIRM}">
        <div style="position:absolute;top:0;left:0;right:0;height:1px;background:linear-gradient(90deg,transparent,${shimmerColor},transparent);"></div>
        <div style="${hdr}">${label}</div>
        <div style="${PAY_AMOUNT}">${xnt}</div>
        ${memoLine}
        ${paidLine}
        ${claimBtn}
        ${timeHtml}
        ${footerHtml}
      </div>`;
        } catch(e) { return escapeHtml(content); }
    }
    if (content.startsWith('__PAYMENT_CANCEL__:')) {
        return `<div style="${PAY_CARD_CANCEL}">
        <div style="position:absolute;top:0;left:0;right:0;height:1px;background:linear-gradient(90deg,transparent,rgba(239,68,68,0.5),transparent);"></div>
        <div style="${PAY_HDR_CANCEL}">Payment Cancelled</div>
        ${timeHtml}
      </div>`;
    }
    return null; // null = use default rendering
}


function buildLinkPreviewHtml(lp, fallbackUrl) {
    if (!lp?.title) return '';
    const url = lp.url || fallbackUrl || '';
    let host = '';
    try { host = new URL(url).hostname; } catch(_) { host = lp.siteName || ''; }
    const lpImg = lp.image
        ? `<img src="${API_BASE}/api/proxy?url=${encodeURIComponent(lp.image)}" style="width:100%;max-height:140px;object-fit:cover;display:block;" onerror="this.remove()">`
        : '';
    const lpDesc = lp.description
        ? `<div style="font-size:12px;color:rgba(255,255,255,0.55);margin-top:3px;overflow:hidden;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;">${escapeHtml(lp.description)}</div>`
        : '';
    return `<a href="${safeUrl(url)}" target="_blank" rel="noopener noreferrer" style="display:block;text-decoration:none;margin-top:6px;overflow:hidden;border:1px solid rgba(0,255,255,0.28);background:linear-gradient(135deg,rgba(0,255,255,0.06) 0%,rgba(0,8,16,0.7) 100%);backdrop-filter:blur(12px) saturate(140%);-webkit-backdrop-filter:blur(12px) saturate(140%);box-shadow:0 4px 16px rgba(0,255,255,0.06),0 2px 8px rgba(0,0,0,0.4);">
        ${lpImg}
        <div style="padding:8px 10px;">
            <div style="font-size:10px;color:#00ffff;font-weight:600;margin-bottom:2px;opacity:0.85;">${escapeHtml(lp.siteName || host)}</div>
            <div style="font-size:13px;font-weight:600;color:#fff;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${escapeHtml(lp.title)}</div>
            ${lpDesc}
            <div style="font-size:10px;color:rgba(255,255,255,0.3);margin-top:4px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${escapeHtml(url)}</div>
        </div>
    </a>`;
}

function renderMessages() {
    try {
        const container = document.getElementById('messagesContainer');
        if (!container) return;

        if (!state.activeChat) {
            container.innerHTML = '';
            return;
        }

        // Preserve scroll position when user is not at the very bottom (reading history,
        // reacting to a message, etc.) — only auto-scroll when already pinned to bottom.
        const isSelecting = state.selectedMessages.size > 0;
        const distFromBottom = container.scrollHeight - container.scrollTop - container.clientHeight;
        const isAtBottom = distFromBottom < 80;
        const savedScrollTop = (isSelecting || !isAtBottom) ? container.scrollTop : null;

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
                if (fileData.type?.startsWith('xchat-file-v')) {
                    // IPFS-pinned E2E encrypted file (v1/v2 X25519 or v3 ML-KEM-768)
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
            // Auto-preview: detect URL in text for messages without attached preview
            let autoPreviewUrl = null;
            if (!msgLinkPreview && textContent && !isPaymentMsg) {
                const urlMatch = textContent.match(URL_REGEX);
                if (urlMatch) autoPreviewUrl = cleanUrl(urlMatch[0]);
            }

            let linkPreviewHtml = '';
            if (msgLinkPreview && msgLinkPreview.title) {
                linkPreviewHtml = buildLinkPreviewHtml(msgLinkPreview, msgLinkPreview.url);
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

            // If auto-preview URL is cached already, inject inline; otherwise leave placeholder
            if (autoPreviewUrl) {
                const cached = _ogCache.get(autoPreviewUrl);
                if (cached) {
                    linkPreviewHtml = buildLinkPreviewHtml(cached, autoPreviewUrl);
                    autoPreviewUrl = null; // no need for placeholder
                }
            }

            const payBubbleStyle = isPaymentMsg
                ? 'style="background:transparent!important;padding:0!important;border-radius:0!important;box-shadow:none!important;"'
                : '';
            const autoPreviewAttr = autoPreviewUrl ? ` data-preview-url="${escapeHtml(autoPreviewUrl)}"` : '';
            html += `
                <div class="message ${direction}${streamingClass}${isSelected ? ' selected' : ''}${isPaymentMsg ? ' payment-msg' : ''}" ${payBubbleStyle}
                     data-msg-id="${escapeHtml(msg.id)}" data-direction="${escapeHtml(direction)}" data-text="${dataText}"${autoPreviewAttr}
                     oncontextmenu="showMsgCtxMenu(event,this.dataset.msgId,this.dataset.direction)"
                     ondblclick="handleMsgDblClick(this)">
                    ${checkHtml}
                    <div class="message-body">
                        ${pinHtml}
                        ${quoteHtml}
                        ${fileHtml}
                        ${textHtml ? `<div class="message-content">${textHtml}${streamingDots}</div>` : ''}
                        ${linkPreviewHtml}
                        ${autoPreviewUrl ? `<div class="auto-link-preview" data-url="${escapeHtml(autoPreviewUrl)}"></div>` : ''}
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

        // Fetch link previews for messages that don't have one attached
        container.querySelectorAll('.auto-link-preview[data-url]').forEach(placeholder => {
            const url = placeholder.dataset.url;
            if (!url) return;
            if (_ogCache.has(url)) {
                const cached = _ogCache.get(url);
                if (cached) placeholder.innerHTML = buildLinkPreviewHtml(cached, url);
                return;
            }
            _ogCache.set(url, null); // mark as in-flight to avoid duplicate fetches
            fetch(`${API_BASE}/api/og?url=${encodeURIComponent(url)}`)
                .then(r => r.ok ? r.json() : null)
                .then(data => {
                    if (data?.title) {
                        _ogCache.set(url, data);
                        // Inject into all placeholders for this URL (there could be multiple)
                        document.querySelectorAll(`.auto-link-preview[data-url="${CSS.escape(url)}"]`).forEach(el => {
                            el.innerHTML = buildLinkPreviewHtml(data, url);
                        });
                    }
                })
                .catch(() => {});
        });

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
    if (state._forwardMessages) {
        // Multi-message forward
        const msgs = state._forwardMessages;
        state._forwardMessages = null;
        clearSelection();
        selectChat(address);
        // Send each message in sequence with a small delay so ordering is preserved
        let delay = 100;
        for (const text of msgs) {
            setTimeout(() => {
                const input = document.getElementById('messageInput');
                if (!input) return;
                input.value = text;
                sendMessage();
            }, delay);
            delay += 150;
        }
    } else {
        doForwardTo(address, state._forwardContent || '');
        state._forwardContent = null;
    }
};

window.forwardSelectedMessages = function() {
    if (state.selectedMessages.size === 0) return;
    const msgs = state.messages.get(state.activeChat) || [];
    const selected = [...state.selectedMessages];
    let skipped = 0;
    const texts = [];
    for (const m of msgs) {
        if (!selected.includes(m.id)) continue;
        const raw = m.content || '';
        // Skip non-text types
        if (raw.startsWith('__PAYMENT_') || raw.startsWith('__REACTION__') || raw.startsWith('__EDIT__')) { skipped++; continue; }
        // Parse JSON payloads — only forward the text part; skip if it's a file-only message
        try {
            const p = JSON.parse(raw);
            if (p.file || p.type?.startsWith('xchat-file-v')) { skipped++; continue; } // file attachment — can't forward
            if (p.text) { texts.push(p.text); continue; }
        } catch(_) {}
        // Plain text
        if (raw) texts.push(raw);
    }
    if (texts.length === 0) {
        showToast(skipped > 0 ? 'Files and payments can\'t be forwarded' : 'Nothing to forward', 'info');
        return;
    }
    if (skipped > 0) showToast(`${skipped} item(s) skipped — files and payments can't be forwarded`, 'info');
    state._forwardMessages = texts;
    // Reuse the same contact picker modal
    const list = document.getElementById('forwardContactList');
    if (!list) return;
    const contacts = [...state.contacts.entries()].sort((a, b) =>
        (b[1].lastMessage?.timestamp || 0) - (a[1].lastMessage?.timestamp || 0));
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
        <div class="starred-item" style="cursor:pointer;" onclick="navigateToStarred('${safeMsgId}','${safeAddr}')" title="Click to jump to message">
            <div class="starred-item-meta">
                <span class="starred-item-contact">${contact}</span>
                <span class="starred-item-time">${time}</span>
            </div>
            <div class="starred-item-content">${preview}</div>
            <div class="starred-item-actions">
                <button class="starred-action-btn" onclick="event.stopPropagation();starredForward('${safeMsgId}','${safeAddr}')">Forward</button>
                <button class="starred-action-btn starred-unstar-btn" onclick="event.stopPropagation();starredRemove('${safeMsgId}')">Unstar</button>
            </div>
        </div>`;
    }).join('');
}

window.navigateToStarred = function(msgId, contactAddress) {
    closeStarredPanel();
    if (!contactAddress) return;
    const doScroll = () => {
        const el = document.querySelector(`[data-msg-id="${CSS.escape(msgId)}"]`);
        if (el) {
            el.scrollIntoView({ behavior: 'smooth', block: 'center' });
            el.classList.remove('msg-highlight');
            void el.offsetWidth;
            el.classList.add('msg-highlight');
            setTimeout(() => el.classList.remove('msg-highlight'), 1800);
        }
    };
    if (state.activeChat === contactAddress) {
        doScroll();
    } else {
        window.selectChat(contactAddress);
        // Wait for renderMessages to populate DOM
        setTimeout(doScroll, 300);
    }
};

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

        // On mobile: collapse contacts panel so the chat view is visible
        if (window.innerWidth <= 768) {
            const panel = document.getElementById('contactsPanel');
            const sidebar = document.getElementById('sidebar');
            const navContacts = document.getElementById('navContacts');
            if (panel && !panel.classList.contains('collapsed')) {
                panel.classList.add('collapsed');
                if (sidebar) sidebar.classList.remove('contacts-open');
                if (navContacts) navContacts.classList.remove('active');
            }
        }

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
            chatName.textContent = contact?.x1nsName || shortenAddress(address);
            // address is now the contactId — show full ID as tooltip
            chatName.title = contact?.x1nsName
                ? `${contact.x1nsName} — Kryptark ID: ${address}`
                : `Kryptark ID: ${address}`;
        }

        const chatStatus = document.getElementById('chatStatus');
        if (chatStatus) chatStatus.innerHTML = PQ_STATUS_HTML;

        updateContactsList();
        renderMessages();

        // If no messages in localStorage, try to restore from IPFS archive
        const existingMsgs = state.messages.get(address);
        if (!existingMsgs || existingMsgs.length === 0) {
            tryRestoreFromIPFS(address).then(restored => {
                if (restored.length > 0) {
                    state.messages.set(address, restored);
                    if (state.activeChat === address) renderMessages();
                    console.log(`[selectChat] Restored ${restored.length} messages from IPFS for ${address.slice(0, 8)}`);
                }
            }).catch(e => console.warn('[selectChat] IPFS restore error:', e.message));
        }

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

// ── Compact Kryptark ID format ────────────────────────────────────────────────
// Format: "kryptark1:<base58(contactId_32 || keyHash_32)>"  (~96 chars total)
// keyHash = SHA-256(mlKemPubKey || signPubKey) — verifies relay-served keys.
// signPubKey is intentionally omitted — it is redundant once keyHash is present.
// Legacy "xchat1:" prefix is also accepted for backward compatibility.
function encodeXchatId(contactIdB58, mlKemPubKey, signPubKey) {
    const contactIdBytes = b58decode(contactIdB58);
    const keyHashBytes   = computeKeyHash(mlKemPubKey, signPubKey);
    const combined       = new Uint8Array(64);
    combined.set(contactIdBytes, 0);
    combined.set(keyHashBytes,  32);
    return 'kryptark1:' + b58encode(combined);
}

function decodeXchatId(str) {
    // Accept both new kryptark1: and legacy xchat1: prefix
    let payload = null;
    if (str.startsWith('kryptark1:')) payload = str.slice(10);
    else if (str.startsWith('xchat1:'))   payload = str.slice(7);
    if (!payload) return null;
    try {
        const bytes = b58decode(payload);
        if (bytes.length !== 64) return null;
        return {
            contactId: b58encode(bytes.slice(0, 32)),
            keyHash:   b64encode(bytes.slice(32)),
        };
    } catch { return null; }
}

window.copyXchatId = function() {
    const cid = state.pqIdentity?.contactIdB58;
    if (cid) {
        const compact = encodeXchatId(cid, state.pqIdentity.mlKemPubKey, state.pqIdentity.signPubKey);
        navigator.clipboard?.writeText(compact).then(() => showToast('Kryptark ID copied', 'success'));
    } else if (state.wallet) {
        navigator.clipboard.writeText(state.wallet);
        showToast('Wallet address copied (Kryptark ID not ready)', 'info');
    }
};

window.toggleQrPanel = function() {
    const cid = state.pqIdentity?.contactIdB58;
    if (!cid) { showToast('Kryptark ID not ready — connect wallet first', 'error'); return; }

    const panel  = document.getElementById('walletQrPanel');
    const canvas = document.getElementById('qrCanvas');
    const label  = document.getElementById('qrLabel');
    if (!panel || !canvas || !label) return;

    const isOpen = panel.classList.toggle('open');
    if (isOpen) {
        const compact = encodeXchatId(cid, state.pqIdentity.mlKemPubKey, state.pqIdentity.signPubKey);
        label.textContent = compact;
        if (window.renderQr) window.renderQr(canvas, compact);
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
        // Show contactId (shareable xchat identity) if available
        const stealthEl = document.getElementById('walletStealthText');
        if (stealthEl) {
            const cid = state.pqIdentity?.contactIdB58;
            if (cid) {
                const displayName = state.x1nsName ? `⬡ ${state.x1nsName}` : `⬡ ${cid.slice(0, 10)}…`;
                stealthEl.textContent = displayName;
                stealthEl.style.cursor = 'pointer';
                stealthEl.dataset.tooltip = state.x1nsName
                    ? `Your X1NS name: ${state.x1nsName}\nYour Kryptark ID — share this to be contacted.\nWallet-unlinkable: no one can derive your wallet from this.\n\nFull Kryptark ID:\n${cid}\n\nClick to copy Kryptark ID bundle`
                    : `Your Kryptark ID — share this to be contacted.\nWallet-unlinkable: no one can derive your wallet from this.\n\nFull Kryptark ID:\n${cid}\n\nClick to copy`;
                stealthEl.onclick = async (e) => {
                    e.stopPropagation(); // prevent walletBadge onclick (copyWalletAddress)
                    const relayDomain = await getRelayDomain();
                    // keyHash = SHA-256(mlKemPubKey || signPubKey) — lets recipient verify
                    // the relay returned the correct keys (same protection as compact format).
                    const keyHash = b64encode(computeKeyHash(
                        state.pqIdentity.mlKemPubKey, state.pqIdentity.signPubKey));
                    const bundle = JSON.stringify({
                        contactId:  cid,
                        signPubKey: b64encode(state.pqIdentity.signPubKey),
                        keyHash,
                        ...(relayDomain ? { relayDomain } : {}),
                    }, null, 2);
                    navigator.clipboard?.writeText(bundle).then(() => showToast('Kryptark ID copied', 'success'));
                };
            } else {
                stealthEl.textContent = '';
            }
        }
        badgeEl.classList.add('visible');
        // Show X1NS claim button once wallet is connected
        const x1nsBtn = document.getElementById('x1nsClaimBtn');
        if (x1nsBtn) {
            x1nsBtn.classList.remove('hidden');
            const lbl = document.getElementById('x1nsClaimBtnLabel');
            if (lbl) {
                if (state.x1nsName) {
                    lbl.textContent = `⬡ ${state.x1nsName}`;
                    x1nsBtn.classList.add('x1ns-active');
                } else {
                    lbl.textContent = 'Get X1NS Name';
                    x1nsBtn.classList.remove('x1ns-active');
                }
            }
        }
    } else {
        badgeEl.classList.remove('visible');
        document.getElementById('x1nsClaimBtn')?.classList.add('hidden');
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
            body: JSON.stringify({ to: address, type: 'conversation_cleared', from: state.pqIdentity?.contactIdB58 || state.wallet }),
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
        recipientContactId: state.pqIdentity?.contactIdB58 || null,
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
        if (!state.wallet || (!state.walletProvider && !state.walletKeypair)) {
            showToastHtml('To send payments, install the <a href="https://chromewebstore.google.com/detail/x1-wallet/kcfmcpdmlchhbikbogddmgopmjbflnae" target="_blank" style="color:#00ffff">X1 Wallet</a>', 'error', 6000);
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

        const connection = new Connection(X1_MAINNET_RPC, 'confirmed');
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

        let txSig;
        if (state.walletProvider) {
            showToast('Approve in your wallet...', 'info');
            ({ signature: txSig } = await state.walletProvider.signAndSendTransaction(
                transaction, { preflightCommitment: 'confirmed' }
            ));
        } else {
            // Agent / headless mode — sign directly, no popup
            transaction.sign(state.walletKeypair);
            txSig = await connection.sendRawTransaction(
                transaction.serialize(), { preflightCommitment: 'confirmed' }
            );
        }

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
            fromContactId: state.pqIdentity?.contactIdB58 || null,
            stealthAddress,
            stealthEphPub: b64encode(ephX25519Pub),
            paidAt: Date.now(),
            explorerUrl: `https://explorer.x1.xyz/tx/${txSig}`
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
        if (!state.wallet || (!state.walletProvider && !state.walletKeypair)) {
            showToastHtml('To send payments, install the <a href="https://chromewebstore.google.com/detail/x1-wallet/kcfmcpdmlchhbikbogddmgopmjbflnae" target="_blank" style="color:#00ffff">X1 Wallet</a>', 'error', 6000);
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

        const connection = new Connection(X1_MAINNET_RPC, 'confirmed');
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
            state.paidRequestIds.delete(requestId);
            renderMessages();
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

        let txSig;
        if (state.walletProvider) {
            showToast('Approve in your wallet...', 'info');
            ({ signature: txSig } = await state.walletProvider.signAndSendTransaction(
                transaction, { preflightCommitment: 'confirmed' }
            ));
        } else {
            // Agent / headless mode — sign directly, no popup
            transaction.sign(state.walletKeypair);
            txSig = await connection.sendRawTransaction(
                transaction.serialize(), { preflightCommitment: 'confirmed' }
            );
        }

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
            fromContactId: state.pqIdentity?.contactIdB58 || null,
            stealthAddress,
            stealthEphPub: b64encode(sEph),
            paidAt: Date.now(),
            explorerUrl: `https://explorer.x1.xyz/tx/${txSig}`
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
    // Check fromContactId (new) or fromWallet (legacy receipts) to determine sender view.
    const isSenderView = !!(
        (conf.fromContactId && conf.fromContactId === state.pqIdentity?.contactIdB58) ||
        (conf.fromWallet    && conf.fromWallet    === state.wallet)
    );
    const tx2Sig = state.claimSigs?.get(conf.txSignature) || null;
    const tx2Url = tx2Sig ? safeUrl(`https://explorer.x1.xyz/tx/${tx2Sig}`) : null;

    // ── Verification section ──────────────────────────────────────────────────
    // Sender: decrypt own receipt blob (keyed to their signPrivKey × Tx1).
    // Recipient: create a fresh signed attestation keyed to their signPrivKey × Tx2.
    let receiptObj = null;
    let verificationSection = '';

    if (isSenderView && conf.receiptCt && conf.receiptIv && state.pqIdentity) {
        // Sender decrypts their own receipt blob — key is HKDF(signPrivKey, Tx1sig)
        try {
            const paymentKey = derivePaymentKey(state.pqIdentity.signPrivKey, conf.txSignature);
            const iv = b64decode(conf.receiptIv);
            const ct = b64decode(conf.receiptCt);
            receiptObj = decryptReceipt(paymentKey, iv, ct);
            const keyHex = Array.from(paymentKey).map(b => b.toString(16).padStart(2,'0')).join('');
            const ivHex  = Array.from(iv).map(b => b.toString(16).padStart(2,'0')).join('');
            // signPubKey for verification is the sender's own key (local — not from conf)
            const pubB64 = b64encode(state.pqIdentity.signPubKey);
            verificationSection = `
<h2 class="section-hdr">Independent Verification (Sender Attestation)</h2>
<p class="note">Signed by the sender's identity key. Decrypt the blob and verify the Ed25519 signature to confirm the sender created this receipt. The signing key is your own Kryptark identity key — never transmitted in this receipt.</p>
<div class="row"><span class="label">AES-256-GCM Key</span><span class="value mono">${keyHex}</span></div>
<div class="row"><span class="label">IV</span><span class="value mono">${ivHex}</span></div>
<div class="row"><span class="label">Ciphertext (base64)</span><span class="value mono">${conf.receiptCt}</span></div>
<div class="row"><span class="label">Ed25519 Signature</span><span class="value mono">${conf.receiptSig || '\u2014'}</span></div>
<div class="row"><span class="label">Signing Public Key</span><span class="value mono">${pubB64}</span></div>
<p class="note" style="margin-top:12px;">Key: HKDF-SHA256(senderSignPrivKey, txSig, "xchat-payment-receipt-v1") &bull; Verify: Ed25519(sha256(json), sig, pubkey)</p>`;
        } catch(e) { console.warn('[Receipt] Sender decryption failed:', e); }
    } else if (!isSenderView && state.pqIdentity && tx2Sig) {
        // Recipient generates a fresh signed attestation keyed to Tx2 (claim tx)
        // toWallet here is the recipient's own wallet — only generated locally, never transmitted
        try {
            const recReceiptObj = {
                role:             'recipient',
                txSignature:      conf.txSignature,
                claimTxSignature: tx2Sig,
                amount:           conf.amount,
                memo:             conf.memo || '',
                fromContactId:    conf.fromContactId || '',
                recipientWallet:  state.wallet,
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
<p class="note">Signed by the recipient's identity key, keyed to the claim transaction (Tx 2). The signing key is your own Kryptark identity key — never transmitted.</p>
<div class="row"><span class="label">AES-256-GCM Key</span><span class="value mono">${keyHex}</span></div>
<div class="row"><span class="label">IV</span><span class="value mono">${ivHex}</span></div>
<div class="row"><span class="label">Ciphertext (base64)</span><span class="value mono">${ctB64}</span></div>
<div class="row"><span class="label">Ed25519 Signature</span><span class="value mono">${sigB64}</span></div>
<div class="row"><span class="label">Signing Public Key</span><span class="value mono">${pubB64}</span></div>
<p class="note" style="margin-top:12px;">Key: HKDF-SHA256(recipientSignPrivKey, claimTxSig, "xchat-payment-receipt-v1") &bull; Verify: Ed25519(sha256(json), sig, pubkey)</p>`;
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
    const tx1Url   = safeUrl(conf.explorerUrl || `https://explorer.x1.xyz/tx/${tx1Sig}`);
    // Sender identity: contactId is what travels in conf (wallet-unlinkable).
    // The sender's actual wallet is only known locally (state.wallet on sender's device).
    const senderContactId = r.fromContactId || conf.fromContactId || '\u2014';
    const senderWallet    = isSenderView ? (state.wallet || '\u2014') : null; // only known on sender's device
    // Recipient's real wallet is only known on recipient's device (never in conf by design).
    const recipientWallet = isSenderView ? null : (state.wallet || '\u2014');
    // stealthAddress: one-time ephemeral address — not linkable to either party's real wallet
    const stealthAddr = escapeHtml(conf.stealthAddress || conf.toWallet || '\u2014');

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
<div class="row"><span class="label">Payer Wallet</span><span class="value mono">${escapeHtml(senderWallet || '\u2014')}</span></div>
<div class="row"><span class="label">Payer Kryptark ID</span><span class="value mono">${escapeHtml(senderContactId)}</span></div>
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
        // Tx1 links sender's real wallet on-chain — only include it when the viewer IS the sender
        // (they already know their own wallet). Recipient's Full Disclosure omits Tx1 to avoid leaking
        // sender's wallet via the explorer, and shows the stealth address instead.
        bodyRows = `
<div class="row"><span class="label">Date</span><span class="value">${paidDate}</span></div>
<div class="row"><span class="label">Amount</span><span class="value cyan">${xnt} XNT</span></div>
<div class="row"><span class="label">Memo / Purpose</span><span class="value">${memo}</span></div>
<div class="row"><span class="label">Sender Kryptark ID</span><span class="value mono">${escapeHtml(senderContactId)}</span></div>
<div class="row"><span class="label">Sender Wallet</span><span class="value">${senderWallet ? `<span class="mono">${escapeHtml(senderWallet)}</span>` : '<span class="muted">[only visible on sender\'s device]</span>'}</span></div>
<div class="row"><span class="label">Stealth Address</span><span class="value mono">${stealthAddr}</span></div>
<div class="row"><span class="label">Recipient Wallet</span><span class="value">${recipientWallet ? `<span class="mono">${escapeHtml(recipientWallet)}</span>` : '<span class="muted">[only visible on recipient\'s device]</span>'}</span></div>
${isSenderView ? `<div class="row explorer"><span class="label">Payment TX (Tx 1)</span><span class="value"><a href="${tx1Url}" target="_blank">${tx1Sig}</a></span></div>` : '<div class="row"><span class="label">Payment TX (Tx 1)</span><span class="value muted">[only visible on sender\'s device]</span></div>'}
${tx2Sig ? `<div class="row explorer"><span class="label">Claim TX (Tx 2)</span><span class="value"><a href="${tx2Url}" target="_blank">${tx2Sig}</a></span></div>` : '<div class="row"><span class="label">Claim TX (Tx 2)</span><span class="value muted">[generate on recipient\'s device after claiming]</span></div>'}`;
    }

    const html = `<!DOCTYPE html><html><head><meta charset="utf-8">
<title>Kryptark — ${title}</title>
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
<h1>Kryptark — ${title}</h1>
<div class="subtitle">Kryptark &bull; X1 Mainnet &bull; Post-Quantum Encrypted Payments</div>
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
    a.download = `kryptark-${mode}-receipt-${tx1Sig.slice(0,8)}.html`;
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
        if (conf.stealthAddress && b58encode(stealthPubKey) !== conf.stealthAddress) {
            throw new Error('Stealth address mismatch — this payment was not sent to your identity');
        }

        const { Connection, PublicKey, Keypair, SystemProgram, Transaction } =
            await import('https://esm.sh/@solana/web3.js@1.95.3');

        const connection     = new Connection(X1_MAINNET_RPC, 'confirmed');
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

// ============================================================================
// WEB LAUNCHER — browser-based IPFS site publisher
// ============================================================================

const wlState = {
    files:      new Map(),   // path → { data: Uint8Array, size }
    publishing: false,
};

window.openWebLauncherPanel = function() {
    if (!state.wallet || !state.pqIdentity) { showToast('Connect wallet first', 'error'); return; }
    const domainInput = document.getElementById('wlDomainInput');
    if (domainInput && state.x1nsName && !domainInput.value) domainInput.value = state.x1nsName;
    document.getElementById('webLauncherOverlay').classList.remove('hidden');
    wlRenderFileList();
};

window.closeWebLauncherPanel = function() {
    document.getElementById('webLauncherOverlay').classList.add('hidden');
};

function wlRenderFileList() {
    const listEl   = document.getElementById('wlFileList');
    const publishBtn = document.getElementById('wlPublishBtn');
    if (!listEl) return;
    if (wlState.files.size === 0) {
        listEl.innerHTML = '<div class="wl-empty">No files added yet</div>';
        if (publishBtn) publishBtn.disabled = true;
        return;
    }
    const hasIndex = wlState.files.has('index.html');
    let html = '';
    for (const [path, { size }] of [...wlState.files.entries()].sort((a,b)=>a[0].localeCompare(b[0]))) {
        html += `<div class="wl-file-row">
            <span class="wl-file-path">${escapeHtml(path)}</span>
            <span class="wl-file-size">${formatFileSize(size)}</span>
            <button class="wl-file-remove" data-path="${escapeHtml(path)}" onclick="wlRemoveFile(this.dataset.path)" title="Remove">×</button>
        </div>`;
    }
    if (!hasIndex) html += `<div class="wl-warn">⚠ index.html not found — required entry point</div>`;
    listEl.innerHTML = html;
    if (publishBtn) publishBtn.disabled = !hasIndex || wlState.publishing;
}

window.wlRemoveFile = function(path) {
    wlState.files.delete(path);
    wlRenderFileList();
};

window.wlHandleDrop = async function(e) {
    e.preventDefault();
    document.getElementById('wlDropZone')?.classList.remove('wl-drop-hover');
    const items = [...(e.dataTransfer?.items || [])];
    const entries = items.map(i => i.webkitGetAsEntry?.()).filter(Boolean);
    if (entries.length) {
        for (const entry of entries) await _wlReadEntry(entry, '');
    } else {
        await _wlAddFiles([...(e.dataTransfer?.files || [])]);
    }
    wlRenderFileList();
};

window.wlHandleDragOver = function(e) {
    e.preventDefault();
    document.getElementById('wlDropZone')?.classList.add('wl-drop-hover');
};

window.wlHandleDragLeave = function() {
    document.getElementById('wlDropZone')?.classList.remove('wl-drop-hover');
};

async function _wlReadEntry(entry, prefix) {
    if (entry.isFile) {
        const file = await new Promise((res, rej) => entry.file(res, rej));
        if (entry.name === 'manifest.json' || entry.name.startsWith('.')) return;
        const data = new Uint8Array(await file.arrayBuffer());
        const path = prefix ? `${prefix}/${entry.name}` : entry.name;
        wlState.files.set(path, { size: data.length, data });
    } else if (entry.isDirectory) {
        // strip top-level folder name for root drops
        const newPrefix = prefix ? `${prefix}/${entry.name}` : '';
        const reader = entry.createReader();
        // readEntries returns max 100 at a time — loop until empty
        while (true) {
            const batch = await new Promise((res, rej) => reader.readEntries(res, rej));
            if (!batch.length) break;
            for (const child of batch) await _wlReadEntry(child, newPrefix);
        }
    }
}

async function _wlAddFiles(files) {
    for (const file of files) {
        if (file.name === 'manifest.json' || file.name.startsWith('.')) continue;
        let path = file.webkitRelativePath || file.name;
        if (file.webkitRelativePath) {
            const parts = path.split('/');
            path = parts.slice(1).join('/') || file.name;
        }
        if (!path) continue;
        const data = new Uint8Array(await file.arrayBuffer());
        wlState.files.set(path, { size: file.size, data });
    }
}

window.wlHandleFileInput = async function(e) {
    await _wlAddFiles([...(e.target.files || [])]);
    e.target.value = '';
    wlRenderFileList();
};

window.wlHandleFolderInput = async function(e) {
    await _wlAddFiles([...(e.target.files || [])]);
    e.target.value = '';
    wlRenderFileList();
};

window.wlClearFiles = function() {
    wlState.files.clear();
    document.getElementById('wlResult').innerHTML = '';
    document.getElementById('wlLog').innerHTML = '';
    document.getElementById('wlLog').style.display = 'none';
    wlRenderFileList();
};

function _wlLog(msg, color) {
    const el = document.getElementById('wlLog');
    if (!el) return;
    const line = document.createElement('div');
    line.textContent = msg;
    if (color) line.style.color = color;
    el.appendChild(line);
    el.scrollTop = el.scrollHeight;
}

function _wlCanonicalize(manifest) {
    const { sig: _, ...rest } = manifest;
    const sorted = Object.fromEntries(Object.keys(rest).sort().map(k => [k, rest[k]]));
    return new TextEncoder().encode(JSON.stringify(sorted));
}

window.wlCopy = function(btn) {
    navigator.clipboard.writeText(btn.dataset.copy).then(() => showToast('Copied', 'success'));
};

window.wlPublish = async function() {
    if (!state.pqIdentity) { showToast('Connect wallet first', 'error'); return; }
    if (!wlState.files.has('index.html')) { showToast('index.html is required', 'error'); return; }
    if (wlState.publishing) return;
    wlState.publishing = true;

    const publishBtn = document.getElementById('wlPublishBtn');
    if (publishBtn) publishBtn.disabled = true;
    const logEl = document.getElementById('wlLog');
    if (logEl) { logEl.innerHTML = ''; logEl.style.display = 'block'; }
    document.getElementById('wlResult').innerHTML = '';

    const domain      = document.getElementById('wlDomainInput')?.value.trim().toLowerCase() || null;
    const sigPubkeyB64 = b64encode(state.pqIdentity.signPubKey);

    try {
        // 1. Hash all files
        _wlLog(`Hashing ${wlState.files.size} files…`);
        const fileHashes = {};
        for (const [path, { data }] of wlState.files) {
            const hashBuf = await crypto.subtle.digest('SHA-256', data);
            fileHashes[path] = [...new Uint8Array(hashBuf)].map(b => b.toString(16).padStart(2,'0')).join('');
            _wlLog(`  ${fileHashes[path].slice(0,12)}…  ${path}`);
        }

        // 2. Build + sign manifest
        const manifest = {
            version:    1,
            domain:     domain || null,
            files:      fileHashes,
            created_at: Math.floor(Date.now() / 1000),
            sig_pubkey: sigPubkeyB64,
            sig:        null,
        };
        _wlLog('Signing manifest with Kryptark Ed25519 key…');
        const sigBytes  = await signRaw(state.pqIdentity.signPrivKey, _wlCanonicalize(manifest));
        manifest.sig    = b64encode(sigBytes);
        _wlLog(`  sig: ${manifest.sig.slice(0,20)}…`, '#00ffcc');

        const manifestJson = JSON.stringify(manifest, null, 2);

        // 3. Upload to IPFS
        _wlLog(`Uploading to IPFS…`);
        const fd = new FormData();
        for (const [path, { data }] of wlState.files) {
            fd.append('file', new Blob([data], { type: 'application/octet-stream' }), path);
        }
        fd.append('file', new Blob([manifestJson], { type: 'application/octet-stream' }), 'manifest.json');

        const upRes = await fetch('https://vault.x1.xyz/ipfs/api/v0/add?pin=true&wrap-with-directory=true', {
            method: 'POST', body: fd, signal: AbortSignal.timeout(120000),
        });
        if (!upRes.ok) throw new Error(`IPFS upload failed: ${upRes.status} ${await upRes.text()}`);

        const entries = (await upRes.text()).trim().split('\n').filter(Boolean).map(l => JSON.parse(l));
        for (const e of entries) _wlLog(`  ${e.Hash}  ${e.Name || '(root)'}`, e.Name === '' ? '#00ffcc' : null);

        const dirEntry = entries.find(e => e.Name === '');
        if (!dirEntry) throw new Error('IPFS did not return a directory CID');
        const cid = dirEntry.Hash;

        // 4. Announce to relay
        _wlLog('Announcing to relay network…');
        const mHashBuf  = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(manifestJson));
        const mHashHex  = [...new Uint8Array(mHashBuf)].map(b => b.toString(16).padStart(2,'0')).join('');
        const annTimestamp = Math.floor(Date.now()/1000);
        // Sign the announce to prove domain ownership (required for .x1 domains)
        let announceSig = null;
        if (domain) {
            const announceMsg = new TextEncoder().encode(`site-announce:v1:${domain}:${cid}:${annTimestamp}`);
            announceSig = b64encode(await signRaw(state.pqIdentity.signPrivKey, announceMsg));
        }
        try {
            const annRes = await fetch(`${API_BASE}/api/relay/site-announce`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ domain, cid, manifestHash: mHashHex, sigPubkey: sigPubkeyB64, announceSig, timestamp: annTimestamp }),
                signal: AbortSignal.timeout(10000),
            });
            _wlLog(annRes.ok ? '  Relay announced — gossip replication started' : `  Relay: ${annRes.status} (site still published)`,
                   annRes.ok ? '#00ffcc' : '#ffaa44');
        } catch { _wlLog('  Relay unreachable — site still published on IPFS', '#ffaa44'); }

        // 5. Render result
        _wlRenderResult(cid, domain, sigPubkeyB64);
        _wlLog('\nDone.', '#00ffff');

    } catch (e) {
        _wlLog(`\nError: ${e.message}`, '#ff6666');
    } finally {
        wlState.publishing = false;
        if (publishBtn) {
            publishBtn.disabled = !wlState.files.has('index.html');
        }
    }
};

function _wlRenderResult(cid, domain, sigPubkeyB64) {
    const el = document.getElementById('wlResult');
    if (!el) return;
    const dnsDomain  = escapeHtml(domain || 'yourname.x1');
    const safeCid    = escapeHtml(cid);
    const dnslink    = `dnslink=/ipfs/${cid}`;
    const safeDns    = escapeHtml(`_dnslink.${domain || 'yourname.x1'}  TXT  "${dnslink}"`);
    const safePubKey = escapeHtml(`${domain || 'yourname.x1'}  TXT  "_x1pubkey=ed25519:${sigPubkeyB64}"`);
    // Relay CDN serves with correct Content-Type (getMime) — use this for preview
    const previewUrl = `${API_BASE}/api/content/${cid}/index.html`;
    const siteUrl    = domain ? `${API_BASE}/${encodeURIComponent(domain)}` : previewUrl;
    const safeSiteUrl = escapeHtml(siteUrl);

    const websiteSection = domain ? `
            <div class="wl-result-label" style="margin-top:10px;">Website</div>
            <div style="font-size:13px;word-break:break-all;">
                <a href="${safeSiteUrl}" target="_blank" rel="noopener noreferrer" class="msg-link">${escapeHtml(siteUrl)}</a>
            </div>` : '';

    el.innerHTML = `
        <div class="wl-result-box">
            <div class="wl-result-title">✓ Published</div>
            ${websiteSection}

            <div class="wl-result-label" style="margin-top:10px;">Directory CID</div>
            <div class="wl-result-row">
                <code class="wl-result-code">${safeCid}</code>
                <button class="wl-copy-btn" data-copy="${safeCid}" onclick="wlCopy(this)">Copy</button>
            </div>

            <div class="wl-result-label" style="margin-top:10px;">DNS TXT records</div>
            <div class="wl-result-row" style="margin-bottom:4px;">
                <code class="wl-result-code wl-result-small">${safeDns}</code>
                <button class="wl-copy-btn" data-copy="${escapeHtml(dnslink)}" onclick="wlCopy(this)">Copy</button>
            </div>
            <div class="wl-result-row">
                <code class="wl-result-code wl-result-small">${safePubKey}</code>
                <button class="wl-copy-btn" data-copy="${escapeHtml(sigPubkeyB64)}" onclick="wlCopy(this)">Copy</button>
            </div>

            <div class="wl-result-label" style="margin-top:10px;">CDN preview</div>
            <div style="font-size:11px;word-break:break-all;">
                <a href="${escapeHtml(previewUrl)}" target="_blank" rel="noopener noreferrer" class="msg-link">${escapeHtml(previewUrl)}</a>
            </div>
        </div>`;
}

async function loadVaultFiles() {
    const body = document.getElementById('vaultBody');
    body.innerHTML = '<div class="vault-empty">Loading…</div>';
    try {
        const bookmarks = lsGet(`xchat-vault-${state.wallet}`, []);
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
    lsSet(`xchat-vault-${state.wallet}`, remaining);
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
        lsSet(`xchat-vault-${state.wallet}`, Array.from(state.vaultBookmarks.values()));
        showToast('Saved to vault!', 'success');
        await loadVaultFiles();
    } catch (e) {
        console.error('[Vault] Upload failed:', e);
        showToast('Upload failed: ' + e.message, 'error');
        progressEl.remove();
    }
};

window.startNewChat = async function() {
    const input = document.getElementById('newChatAddress').value.trim();
    if (!input) {
        showToast('Enter a Kryptark ID or paste an identity bundle', 'error');
        return;
    }

    let contactId = null;
    let bundleKeyHash = null;
    let keys = null;
    let remoteRelayDomain = null;

    const trimmed = input.trim();

    // ── X1NS name: alice.x1 / bob.xnt / carol.xen ────────────────────────────
    // Resolves via relay /api/identity/resolve-name — relay proxies X1NS for privacy.
    let resolvedX1nsName = null;
    if (isX1nsName(trimmed)) {
        showToast(`Resolving ${trimmed}…`, 'info');
        const resolved = await resolveX1nsNameToContactId(trimmed.toLowerCase());
        if (!resolved?.contactId) {
            showToast(`"${trimmed}" not linked to a Kryptark identity — they need to claim it in Kryptark first`, 'error');
            return;
        }
        contactId        = resolved.contactId;
        resolvedX1nsName = trimmed.toLowerCase();
        if (resolved.mlKemPubKey && resolved.signPubKey && !resolved.source) {
            // Keys from LOCAL namesMap — this relay verified them at registration.
            // Safe to use directly; relayDomain drives federation routing.
            keys = {
                mlKemPubKey:  b64decode(resolved.mlKemPubKey),
                signPubKey:   b64decode(resolved.signPubKey),
                contactIdB58: resolved.contactId,
                relayDomain:  resolved.relayDomain || null,
            };
            if (resolved.relayDomain) remoteRelayDomain = resolved.relayDomain;
        }
        // source === 'remote': keys came from a federation peer relay — do NOT use
        // directly. Fall through to lookupContactKey, which returns
        // requiresOnChainVerification: true and triggers PDA key_hash check.
    }

    // ── Compact format: xchat1:<base58(contactId_32 || keyHash_32)> ──────────
    if (!contactId && (trimmed.startsWith('kryptark1:') || trimmed.startsWith('xchat1:'))) {
        const decoded = decodeXchatId(trimmed);
        if (decoded) {
            contactId    = decoded.contactId;
            bundleKeyHash = decoded.keyHash;
        }
    }

    // ── Legacy JSON bundle: { contactId, keyHash?, signPubKey? } ─────────────
    if (!contactId && trimmed.startsWith('{')) {
        try {
            const bundle = JSON.parse(trimmed);
            if (bundle.contactId) {
                contactId     = bundle.contactId;
                if (bundle.keyHash)     bundleKeyHash     = bundle.keyHash;
                if (bundle.relayDomain) remoteRelayDomain = bundle.relayDomain;
            }
        } catch (_) {}
    }

    // ── Federated address: contactId@relay.domain ─────────────────────────────
    // Format: <base58 contactId>@<relay domain>
    // e.g.  4ujSuLzV...@relay.vero.x1
    // The relay domain is used to fetch the contact's keys from the remote relay.
    // Phase 1: relay URL resolved from on-chain PDA via lookupRelayByDomain().
    // Phase 0: relay domain used directly as HTTPS host.
    if (!contactId && trimmed.includes('@') && !trimmed.startsWith('{')) {
        const atIdx = trimmed.lastIndexOf('@');
        const maybeCid   = trimmed.slice(0, atIdx).trim();
        const maybeDomain = trimmed.slice(atIdx + 1).trim();
        // Validate: contactId must be base58, domain must be hostname-like (allow host:port)
        const _atPort = maybeDomain.includes(':') ? parseInt(maybeDomain.split(':').pop(), 10) : null;
        if (/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(maybeCid) &&
            /^[a-zA-Z0-9._-]+(:\d{1,5})?$/.test(maybeDomain) &&
            maybeDomain.length >= 3 && maybeDomain.length <= 128 &&
            (_atPort === null || (_atPort >= 1 && _atPort <= 65535))) {
            contactId         = maybeCid;
            remoteRelayDomain = maybeDomain;
        }
    }

    // ── Bare contactId ────────────────────────────────────────────────────────
    if (!contactId) contactId = trimmed;

    // Resolve keys: remote relay first (if federated address), then own relay.
    // Note: direct browser fetch to remoteRelayDomain may fail if it uses a
    // self-signed cert. We always fall through to the own relay's federation
    // lookup as a server-side proxy (rejectUnauthorized:false on relay-to-relay).
    if (!keys && remoteRelayDomain) {
        keys = await lookupContactOnRemoteRelay(contactId, remoteRelayDomain);
    }
    if (!keys) keys = await lookupContactKey(contactId);

    // If the local relay sourced keys from a remote peer (CRIT-2 mitigation):
    // the server flags these with requiresOnChainVerification. We must verify
    // keyHash against the on-chain PDA before using them — UNLESS the caller
    // supplied a bundleKeyHash (from copying the contact's full xchat ID bundle),
    // in which case the keyHash check below is sufficient and we trust the keys.
    if (keys?.requiresOnChainVerification) {
        if (bundleKeyHash) {
            console.log('[Federation] Remote-sourced keys — will verify via bundleKeyHash');
        } else {
            const relayHint = keys.relayDomain;
            console.warn('[Federation] Remote-sourced keys require on-chain verification for', contactId.slice(0,8));
            keys = null; // fall through to on-chain verification path below
            // Shortcut: use the relay domain hint returned by federation to fetch keys
            // directly from the contact's home relay, then verify against the v2 on-chain
            // key_hash (SHA-256(mlKemPub||signPub) stored in the xchat-id-v2 PDA).
            // This path handles users who have not yet done v3 identity registration.
            if (relayHint && !remoteRelayDomain) {
                remoteRelayDomain = relayHint;
                const directKeys = await lookupContactOnRemoteRelay(contactId, relayHint);
                if (directKeys) {
                    console.log(`[Federation] Direct home relay lookup: ${relayHint}`);
                    try {
                        const web3 = await getWeb3();
                        if (web3) {
                            const anchor = await lookupIdentityAnchor(contactId, X1_MAINNET_RPC, web3);
                            if (anchor?.keyHash) {
                                const mlKemB = typeof directKeys.mlKemPubKey === 'string'
                                    ? b64decode(directKeys.mlKemPubKey) : directKeys.mlKemPubKey;
                                const signB  = typeof directKeys.signPubKey  === 'string'
                                    ? b64decode(directKeys.signPubKey)  : directKeys.signPubKey;
                                const computed = computeKeyHash(mlKemB, signB);
                                if (anchor.keyHash.every((b, i) => b === computed[i])) {
                                    console.log('[Federation] v2 on-chain key_hash verified ✓');
                                    keys = directKeys;
                                } else {
                                    showToast('On-chain key mismatch — possible MITM attack', 'error');
                                    console.error('[startNewChat] v2 keyHash mismatch for', contactId.slice(0,8));
                                    remoteRelayDomain = null;
                                    return;
                                }
                            } else {
                                // No v2 PDA found — this contact has not completed on-chain registration.
                                // Reject: every legitimate xchat user and agent must anchor on-chain.
                                showToast('Contact has no on-chain identity — they must complete xchat registration first', 'error');
                                console.warn('[Federation] No v2 on-chain record for', contactId.slice(0,8), '— rejecting (on-chain registration required)');
                                remoteRelayDomain = null;
                            }
                        }
                    } catch (_) {
                        // X1 RPC unreachable — accept keys but flag as unverified.
                        // This is a pragmatic fallback: blocking all cross-relay contacts when
                        // the RPC is down would be worse than the risk of an unverified relay response.
                        console.warn('[Federation] Could not verify v2 key_hash (X1 RPC error) — proceeding with relay-sourced keys');
                        showToast('Warning: could not verify on-chain identity (X1 RPC unavailable)', 'warning');
                        keys = directKeys;
                    }
                }
            }
        }
    }

    // Phase 1 federation: if not found locally and no explicit relay provided,
    // look up the contact's home relay from the on-chain identity v3 PDA.
    // Also verify the relay's Ed25519 pubkey against the on-chain binding to detect
    // DNS hijacking and relay domain spoofing before trusting any keys from it.
    if (!keys && !remoteRelayDomain) {
        try {
            const cidBytes = b58decode(contactId);
            const web3 = await getWeb3();
            if (cidBytes?.length === 32 && web3) {
                const homeRelayInfo = await lookupHomeRelayInfo(cidBytes, X1_MAINNET_RPC, web3);
                if (homeRelayInfo?.domain) {
                    const { domain, pubkey: onChainPubkey } = homeRelayInfo;

                    // Relay pubkey verification — only when a pubkey was registered on-chain.
                    // Trust chain: blockchain PDA → relay pubkey → relay-served keys.
                    if (onChainPubkey) {
                        try {
                            const infoRes = await fetch(`https://${domain}/api/relay/info`,
                                { signal: AbortSignal.timeout(6000) });
                            if (infoRes.ok) {
                                const info = await infoRes.json();
                                const livePubkey = info.publicKey ? b64decode(info.publicKey) : null;
                                if (!livePubkey || livePubkey.length !== 32 ||
                                    !onChainPubkey.every((b, i) => b === livePubkey[i])) {
                                    showToast(`Relay pubkey mismatch for ${domain} — possible DNS hijack`, 'error');
                                    console.error('[Federation] Relay pubkey mismatch!',
                                        'on-chain:', b64encode(onChainPubkey),
                                        'live:', info.publicKey);
                                    return; // abort — do not trust this relay
                                }
                                console.log(`[Federation] Relay pubkey verified for ${domain}`);
                            }
                        } catch (e) {
                            // Can't verify — warn but still proceed (relay may be temporarily unreachable)
                            console.warn(`[Federation] Could not verify relay pubkey for ${domain}:`, e.message);
                            showToast(`Warning: could not verify relay identity for ${domain}`, 'warning');
                        }
                    }

                    remoteRelayDomain = domain;
                    keys = await lookupContactOnRemoteRelay(contactId, domain);
                    if (keys) console.log(`[Federation] Found contact on home relay: ${domain}`);
                }
            }
        } catch (_) { /* on-chain lookup optional — not fatal */ }
    }

    if (!keys) {
        showToast('User not found — they need to register on Kryptark first', 'error');
        return;
    }

    // ── keyHash verification (MITM protection) ──────────────────────────────
    // If the bundle included a keyHash, verify relay-served keys match the commitment.
    // This prevents a malicious relay from substituting its own KEM key.
    if (bundleKeyHash) {
        const relayMlKem = typeof keys.mlKemPubKey === 'string'
            ? b64decode(keys.mlKemPubKey) : keys.mlKemPubKey;
        const relaySign  = typeof keys.signPubKey === 'string'
            ? b64decode(keys.signPubKey)  : keys.signPubKey;
        const computed = b64encode(computeKeyHash(relayMlKem, relaySign));
        if (computed !== bundleKeyHash) {
            showToast('Key mismatch — relay may be tampering with keys. Contact not added.', 'error');
            console.error('[startNewChat] keyHash mismatch! bundle:', bundleKeyHash, 'relay:', computed);
            return;
        }
    }

    // Prevent chatting with yourself
    if (contactId === state.pqIdentity?.contactIdB58) {
        showToast('That is your own Kryptark ID', 'info');
        return;
    }

    if (!state.contacts.has(contactId)) {
        const contact = {
            mlKemPubKey:  keys.mlKemPubKey,
            signPubKey:   keys.signPubKey,
            contactIdB58: contactId,
            relayDomain:  remoteRelayDomain || null, // null = same relay as us
            x1nsName:     resolvedX1nsName || keys.x1nsName || null,
            lastMessage:  null,
            unread:       0,
        };
        state.contacts.set(contactId, contact);
        persistContact(contactId, contact);
        if (!state.messages.has(contactId)) state.messages.set(contactId, loadPersistedMessages(contactId));
    }

    closeNewChatModal();
    updateContactsList();
    selectChat(contactId);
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

// Encrypt a file and upload to IPFS.
// Uses ML-KEM-768 (v3) when the contact has an mlKemPubKey; falls back to
// X25519 (v1/v2) for legacy contacts that were registered before PQ keys were required.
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

        let attachment;
        if (contact.mlKemPubKey) {
            // v3: ML-KEM-768 — post-quantum file key exchange
            attachment = await encryptAndUploadV3(file, contact.mlKemPubKey, ({ pct, msg: m }) => {
                progressFill.style.width = pct + '%';
                progressText.textContent = m;
            });
        } else {
            // v1/v2 fallback: X25519 ECDH (legacy contacts without ML-KEM key on record)
            const ourX25519Priv  = edwardsToMontgomeryPriv(state.pqIdentity.signPrivKey);
            const theirX25519Pub = edwardsToMontgomeryPub(contact.signPubKey);
            attachment = await encryptAndUpload(file, ourX25519Priv, theirX25519Pub, ({ pct, msg: m }) => {
                progressFill.style.width = pct + '%';
                progressText.textContent = m;
            });
        }

        fileState.uploading = false;
        progressBar.classList.remove('visible');
        return attachment;
    } catch (e) {
        fileState.uploading = false;
        progressBar.classList.remove('visible');
        throw e;
    }
}

function isImageMimeType(mimeType) {
    return mimeType && mimeType.startsWith('image/');
}

// Render an IPFS-pinned E2E encrypted file attachment inline in the chat bubble.
function renderIpfsFileAttachment(attachment, msgId) {
    const { name, mime, size } = attachment;
    // Single-blob files have a top-level cid; chunked files (v2/v3) have cid only on each chunk.
    const cid      = attachment.cid || attachment.chunks?.[0]?.cid || '';
    const isChunked = !attachment.cid && Array.isArray(attachment.chunks);
    const isV3     = attachment.type === 'xchat-file-v3';
    const isImage  = mime?.startsWith('image/');
    const icon     = isImage ? '🖼' : mime?.startsWith('video/') ? '🎬' : mime?.startsWith('audio/') ? '🎵' : '📎';
    const safeId   = escapeHtml(msgId);
    const cidShort = cid ? cid.slice(0, 16) + '…' : '(chunked)';
    const encNote  = isV3 ? 'ML-KEM-768 (post-quantum)' : 'X25519 ECDH (classical)';
    const cidTooltip = cid
        ? `IPFS Content Identifier (CID)\n\nEncrypted with AES-256-GCM · Key exchange: ${encNote}\n\nFull CID:\n${escapeHtml(cid)}\n\nClick to copy.`
        : `Chunked IPFS file (${attachment.chunks?.length} parts) · Key exchange: ${encNote}`;
    const isViewable = (isImage && mime !== 'image/svg+xml') || mime?.startsWith('video/') || mime?.startsWith('audio/');
    const btnLabel = isImage ? '🖼 Decrypt &amp; View' : mime?.startsWith('video/') ? '🎬 Decrypt &amp; View' : '⬇ Decrypt &amp; Download';
    return `
        <div class="ipfs-inline-file">
            <div class="ipfs-file-name">${icon} ${escapeHtml(name)} <span class="ipfs-file-detail">(${formatFileSize(size)})</span></div>
            <span class="ipfs-cid" data-tooltip="${cidTooltip}" onclick="${cid ? `navigator.clipboard?.writeText('${escapeHtml(cid)}').then(()=>showToast('CID copied','success'))` : ''}" style="${cid ? 'cursor:pointer' : ''}">📌 ${cidShort}</span>
            <button class="ipfs-download-btn" data-ipfs-id="${safeId}" onclick="xchatDownloadIpfsFile('${safeId}')">
                ${btnLabel}
            </button>
        </div>`;
}

window.xchatDownloadIpfsFile = async function(msgId) {
    const entry = window._ipfsAttachments?.get(msgId);
    if (!entry) { showToast('Attachment not found', 'error'); return; }
    const { attachment, contactAddress } = entry;

    const contact = state.contacts.get(contactAddress);
    if (!contact?.signPubKey) { showToast('Contact key not available', 'error'); return; }

    const btn = document.querySelector(`[data-ipfs-id="${CSS.escape(msgId)}"]`);
    if (btn) { btn.textContent = 'Decrypting…'; btn.disabled = true; }

    try {
        let bytes, name, mime;
        if (attachment.type === 'xchat-file-v3') {
            // ML-KEM-768: use our secret key to decapsulate the KEM ciphertext
            if (!state.pqIdentity?.mlKemSecretKey)
                throw new Error('ML-KEM secret key not available — please reconnect');
            ({ bytes, name, mime } = await fetchAndDecryptV3(attachment, state.pqIdentity.mlKemSecretKey));
        } else {
            // v1/v2: X25519 ECDH
            const ourPriv  = edwardsToMontgomeryPriv(state.pqIdentity.signPrivKey);
            const theirPub = edwardsToMontgomeryPub(contact.signPubKey);
            ({ bytes, name, mime } = await fetchAndDecrypt(attachment, ourPriv, theirPub));
        }

        if (mime?.startsWith('image/') || mime?.startsWith('video/')) {
            // Show inline
            const blob = new Blob([bytes], { type: mime });
            const url  = URL.createObjectURL(blob);
            const container = btn?.closest('.ipfs-inline-file') || btn?.closest('.ipfs-file-card');
            if (container) {
                const el = mime.startsWith('image/')
                    ? `<img src="${url}" style="display:block;width:100%;height:auto;border-radius:6px;margin-top:8px;cursor:pointer;" onclick="window.open('${url}')">`
                    : `<video src="${url}" controls style="display:block;width:100%;max-width:100%;border-radius:6px;margin-top:8px;"></video>`;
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

// ── Soft Wallet (no-extension onboarding) ─────────────────────────────────────

const SOFT_SEED_KEY   = 'xchat-softwallet-seed';  // localStorage: base58-encoded 32-byte seed (plaintext fallback)
const SOFT_FLAG_KEY   = 'x1msg-softwallet';        // localStorage: '1' when soft wallet active
const PASSKEY_CRED_KEY = 'xchat-passkey-credid';  // localStorage: base64 WebAuthn credential ID
const PASSKEY_SEED_KEY = 'xchat-passkey-seed';    // localStorage: JSON { iv, ct } — seed encrypted with PRF key

// Returns true if a WebAuthn-protected seed exists.
function hasPasskey() {
    return !!(localStorage.getItem(PASSKEY_CRED_KEY) && localStorage.getItem(PASSKEY_SEED_KEY));
}

// Create a WebAuthn credential and use its PRF output to encrypt+store the seed.
// Deletes the plaintext seed on success. Non-fatal — if the authenticator doesn't
// support the PRF extension this returns false and plaintext seed is kept.
async function passkeyProtectSeed(seed) {
    if (!window.PublicKeyCredential) return false;
    try {
        const prfSalt = new Uint8Array(32); // fixed salt — deterministic per credential
        const cred = await navigator.credentials.create({
            publicKey: {
                challenge: crypto.getRandomValues(new Uint8Array(32)),
                rp: { name: 'Kryptark', id: location.hostname },
                user: {
                    id: crypto.getRandomValues(new Uint8Array(16)),
                    name: 'kryptark-account',
                    displayName: 'Kryptark'
                },
                pubKeyCredParams: [
                    { type: 'public-key', alg: -7 },  // ES256
                    { type: 'public-key', alg: -257 }, // RS256 fallback
                ],
                authenticatorSelection: {
                    residentKey: 'required',
                    requireResidentKey: true,
                    userVerification: 'required',
                },
                extensions: { prf: { eval: { first: prfSalt } } },
                timeout: 120000,
            }
        });
        if (!cred) return false;
        const extResults = cred.getClientExtensionResults();
        // PRF output may come with create() (Chrome) or need a get() (Safari)
        let prfKey = extResults?.prf?.results?.first
            ? new Uint8Array(extResults.prf.results.first)
            : null;
        if (!extResults?.prf?.enabled && !prfKey) return false; // PRF not supported
        if (!prfKey) {
            // Need a separate get() to obtain the first PRF output
            prfKey = await _passkeyGetPRF(new Uint8Array(cred.rawId));
        }
        // AES-256-GCM encrypt the seed
        const aesKey = await crypto.subtle.importKey('raw', prfKey, { name: 'AES-GCM' }, false, ['encrypt']);
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, seed);
        localStorage.setItem(PASSKEY_CRED_KEY, b64encode(new Uint8Array(cred.rawId)));
        localStorage.setItem(PASSKEY_SEED_KEY, JSON.stringify({ iv: b64encode(iv), ct: b64encode(new Uint8Array(ct)) }));
        localStorage.removeItem(SOFT_SEED_KEY); // plaintext seed no longer needed
        return true;
    } catch (e) {
        console.warn('[Passkey] Protection failed:', e.message);
        return false;
    }
}

// Trigger a WebAuthn assertion and use the PRF output to decrypt the stored seed.
// Returns the 32-byte seed Uint8Array, or throws if auth fails.
async function passkeyDecryptSeed() {
    const credIdB64 = localStorage.getItem(PASSKEY_CRED_KEY);
    const encJson   = localStorage.getItem(PASSKEY_SEED_KEY);
    if (!credIdB64 || !encJson) throw new Error('No passkey credential stored');
    const credId = b64decode(credIdB64);
    const prfKey = await _passkeyGetPRF(credId);
    const enc = JSON.parse(encJson);
    const aesKey = await crypto.subtle.importKey('raw', prfKey, { name: 'AES-GCM' }, false, ['decrypt']);
    const seed = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: b64decode(enc.iv) }, aesKey, b64decode(enc.ct)
    );
    return new Uint8Array(seed);
}

// Internal: get PRF output via WebAuthn assertion.
async function _passkeyGetPRF(credId) {
    const assertion = await navigator.credentials.get({
        publicKey: {
            challenge: crypto.getRandomValues(new Uint8Array(32)),
            rpId: location.hostname,
            allowCredentials: [{ type: 'public-key', id: credId }],
            extensions: { prf: { eval: { first: new Uint8Array(32) } } },
            userVerification: 'required',
            timeout: 120000,
        }
    });
    const prfKey = assertion?.getClientExtensionResults()?.prf?.results?.first;
    if (!prfKey) throw new Error('Authenticator did not return a PRF result — try your recovery key instead');
    return new Uint8Array(prfKey);
}

// Sign in with stored passkey (triggered by "Sign in" button in overlay).
window.passkeyLogin = async function() {
    const btn = document.getElementById('passkeyLoginBtn');
    if (btn) { btn.disabled = true; btn.textContent = 'Waiting for biometric…'; }
    try {
        const seed = await passkeyDecryptSeed();
        const { ed25519 } = await import('@noble/curves/ed25519');
        const web3 = await getWeb3();
        const keypair = web3.Keypair.fromSeed(seed);
        const walletAddress = keypair.publicKey.toBase58();
        const cachedWallet = localStorage.getItem('x1msg-wallet');
        if (cachedWallet && walletAddress !== cachedWallet) {
            throw new Error('Passkey does not match the stored account');
        }
        const msgBytes = new TextEncoder().encode(SIGN_MESSAGE);
        const sigBytes = ed25519.sign(msgBytes, seed);
        const identity = deriveIdentity(sigBytes);
        state.wallet        = walletAddress;
        state.walletKeypair = keypair;
        state.walletProvider = null;
        state.pqIdentity    = identity;
        saveIdentityToSession(identity);
        localStorage.setItem('x1msg-wallet', walletAddress);
        await relayAnnounceIdentity(identity.contactIdB58, identity);
        _completeSoftWalletLogin();
        connectSSE();
        initArchive();
        anchorPendingCids().catch(() => {});
    } catch (e) {
        console.error('[Passkey] Login failed:', e.message);
        showToast(e.message.includes('PRF') || e.message.includes('biometric')
            ? 'Biometric auth failed — use your recovery key to sign in'
            : 'Sign in failed: ' + e.message, 'error', 5000);
        if (btn) { btn.disabled = false; btn.textContent = '🔑 Sign in with Face ID / Fingerprint'; }
    }
};

// Import account from recovery key (base58 seed). Used on new device or after passkey loss.
window.importRecoveryKey = async function() {
    const input = document.getElementById('recoveryKeyInput');
    const raw = input?.value?.trim();
    if (!raw) return;
    let seed;
    try { seed = b58decode(raw); } catch { showToast('Invalid recovery key', 'error'); return; }
    if (seed.length !== 32) { showToast('Recovery key must be 32 bytes', 'error'); return; }
    const btn = document.getElementById('recoveryImportBtn');
    if (btn) { btn.disabled = true; btn.textContent = 'Importing…'; }
    try {
        const { ed25519 } = await import('@noble/curves/ed25519');
        const web3 = await getWeb3();
        const keypair = web3.Keypair.fromSeed(seed);
        const walletAddress = keypair.publicKey.toBase58();
        localStorage.setItem(SOFT_SEED_KEY, raw);
        localStorage.setItem('x1msg-wallet', walletAddress);
        const msgBytes = new TextEncoder().encode(SIGN_MESSAGE);
        const sigBytes = ed25519.sign(msgBytes, seed);
        const identity = deriveIdentity(sigBytes);
        state.wallet        = walletAddress;
        state.walletKeypair = keypair;
        state.walletProvider = null;
        state.pqIdentity    = identity;
        saveIdentityToSession(identity);
        await relayAnnounceIdentity(identity.contactIdB58, identity);
        // Offer passkey protection on this new device
        document.getElementById('recoveryPanel')?.style && (document.getElementById('recoveryPanel').style.display = 'none');
        document.getElementById('connectOptions').style.display = 'none';
        const passkeyOffer = document.getElementById('passkeyOfferPanel');
        if (passkeyOffer) {
            passkeyOffer.style.display = 'block';
            passkeyOffer.dataset.seed = raw; // temporarily keep for passkeyOfferAccept
        } else {
            _completeSoftWalletLogin();
            connectSSE(); initArchive(); anchorPendingCids().catch(() => {});
        }
    } catch (e) {
        showToast('Import failed: ' + e.message, 'error');
        if (btn) { btn.disabled = false; btn.textContent = 'Import'; }
    }
};

// Called from passkeyOfferPanel "Protect" button after recovery import.
window.passkeyOfferAccept = async function() {
    const panel = document.getElementById('passkeyOfferPanel');
    const seedB58 = panel?.dataset?.seed;
    if (!seedB58) return;
    delete panel.dataset.seed;
    const seed = b58decode(seedB58);
    const btn = document.getElementById('passkeyOfferBtn');
    if (btn) { btn.disabled = true; btn.textContent = 'Setting up…'; }
    const ok = await passkeyProtectSeed(seed);
    if (ok) showToast('Account protected with biometrics ✓', 'success');
    else    showToast('Biometric setup skipped — using recovery key', 'info');
    _completeSoftWalletLogin();
    connectSSE(); initArchive(); anchorPendingCids().catch(() => {});
};

window.passkeyOfferSkip = function() {
    document.getElementById('passkeyOfferPanel').style.display = 'none';
    _completeSoftWalletLogin();
    connectSSE(); initArchive(); anchorPendingCids().catch(() => {});
};

function getSoftWalletSeed() {
    const raw = localStorage.getItem(SOFT_SEED_KEY);
    return raw ? b58decode(raw) : null;
}

// Derive the soft wallet keypair (Solana Keypair) from stored seed.
async function getSoftWalletKeypair() {
    const seed = getSoftWalletSeed();
    if (!seed) return null;
    const web3 = await getWeb3();
    return web3.Keypair.fromSeed(seed);
}

// Export the soft wallet's 64-byte Solana private key as base58 (importable into Phantom etc.)
window.exportSoftWalletKey = async function() {
    const kp = await getSoftWalletKeypair();
    if (!kp) return;
    const b58key = b58encode(kp.secretKey);
    await navigator.clipboard.writeText(b58key).catch(() => {});
    showToast('Private key copied to clipboard', 'success');
};

// Copy just the 32-byte seed (recovery key — shorter, same security)
window.copySoftWalletSeed = function() {
    const raw = localStorage.getItem(SOFT_SEED_KEY);
    if (!raw) return;
    navigator.clipboard.writeText(raw).catch(() => {});
    showToast('Recovery key copied', 'success');
};

// Full soft-wallet onboarding: generate keypair, show seed UI, claim faucet, register on-chain.
window.connectSoftWallet = async function() {
    // If account is passkey-protected, route to biometric login instead.
    if (hasPasskey() && !localStorage.getItem(SOFT_SEED_KEY)) {
        await window.passkeyLogin();
        return;
    }

    // If a plaintext seed already exists (e.g. after logout), resume the same account silently.
    const existingSeed = getSoftWalletSeed();
    if (existingSeed) {
        try {
            const { ed25519 } = await import('@noble/curves/ed25519');
            const web3 = await getWeb3();
            const keypair = web3.Keypair.fromSeed(existingSeed);
            const walletAddress = keypair.publicKey.toBase58();
            const msgBytes = new TextEncoder().encode(SIGN_MESSAGE);
            const sigBytes = ed25519.sign(msgBytes, existingSeed);
            const identity = deriveIdentity(sigBytes);
            state.wallet        = walletAddress;
            state.walletKeypair = keypair;
            state.walletProvider = null;
            state.pqIdentity    = identity;
            saveIdentityToSession(identity);
            localStorage.setItem('x1msg-wallet', walletAddress);
            await relayAnnounceIdentity(identity.contactIdB58, identity);
            _completeSoftWalletLogin();
            connectSSE();
            initArchive();
            anchorPendingCids().catch(() => {});
            return;
        } catch (e) {
            console.warn('[SoftWallet] Resume failed, proceeding to new account setup:', e.message);
            // Fall through to new account creation
        }
    }

    const { ed25519 } = await import('@noble/curves/ed25519');
    const web3 = await getWeb3();
    const { Keypair } = web3;

    // Generate fresh 32-byte seed
    const seed = crypto.getRandomValues(new Uint8Array(32));
    const keypair = Keypair.fromSeed(seed);
    const walletAddress = keypair.publicKey.toBase58();
    const seedB58 = b58encode(seed);

    // Show seed UI and hide the main connect options
    const setupEl   = document.getElementById('softWalletSetup');
    const optionsEl = document.getElementById('connectOptions');
    const seedEl    = document.getElementById('softWalletSeedDisplay');
    const addrEl    = document.getElementById('softWalletAddr');
    if (setupEl) {
        if (seedEl) seedEl.textContent = seedB58;
        if (addrEl) addrEl.textContent = walletAddress;
        if (optionsEl) optionsEl.style.display = 'none';
        setupEl.style.display = 'block';
        const continueBtn = document.getElementById('softWalletContinueBtn');
        const check = document.getElementById('softWalletConfirmCheck');
        if (continueBtn) continueBtn.disabled = true;
        if (check) check.checked = false;
    }
    // Store seed (needed across the async flow; user has been warned by UI before reaching here)
    // SOFT_FLAG_KEY is NOT set yet — only set after successful on-chain registration to prevent
    // auto-reconnect loops if the user closes the tab mid-setup.
    localStorage.setItem(SOFT_SEED_KEY, seedB58);
    localStorage.setItem('x1msg-wallet', walletAddress);
};

// Called when user clicks "Create Account" after confirming seed saved.
window.finishSoftWalletConnect = async function() {
    const btn = document.getElementById('softWalletContinueBtn');
    if (btn) { btn.disabled = true; btn.textContent = 'Creating account…'; }

    try {
        const { ed25519 } = await import('@noble/curves/ed25519');
        const { sha256 }  = await import('@noble/hashes/sha256');
        const web3 = await getWeb3();

        const seed    = getSoftWalletSeed();
        const keypair = web3.Keypair.fromSeed(seed);
        const walletAddress = keypair.publicKey.toBase58();

        // Derive xchat identity: sign IDENTITY_MSG with soft wallet key (same HKDF path as extension wallet)
        const msgBytes = new TextEncoder().encode(SIGN_MESSAGE);
        const sigBytes = ed25519.sign(msgBytes, seed);
        const identity = deriveIdentity(sigBytes);

        state.wallet        = walletAddress;
        state.walletKeypair = keypair;
        state.walletProvider = null;
        state.pqIdentity    = identity;
        saveIdentityToSession(identity);

        // Fetch relay feePayer pubkey
        let faucetPayer = null;
        try {
            const info = await fetch(`${API_BASE}/api/relay/info`, { signal: AbortSignal.timeout(5000) })
                             .then(r => r.json());
            faucetPayer = info.faucetPayer || null;
        } catch (_) {}

        if (faucetPayer) {
            if (btn) btn.textContent = 'Funding wallet…';
            try {
                // Relay is feePayer for the faucet tx only (user has zero balance).
                // Pool pays user PDA rent + transfers 0.04 XNT to user via invoke_signed.
                // After this confirms the user self-funds all subsequent txs (anchor, etc).
                const { tx: fTx } = await buildUserFaucetTx(walletAddress, faucetPayer, web3);
                fTx.partialSign(keypair);
                const faucetTxB64 = b64encode(fTx.serialize({ requireAllSignatures: false }));

                if (btn) btn.textContent = 'Confirming funding…';
                const resp = await fetch(`${API_BASE}/api/faucet/claim`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ faucetTx: faucetTxB64 }),
                    signal: AbortSignal.timeout(60_000),
                });
                if (!resp.ok) {
                    const err = await resp.json().catch(() => ({}));
                    throw new Error(err.error || `Faucet error ${resp.status}`);
                }
                // User now has ~0.04 XNT — anchor identity tx will use user as feePayer
            } catch (e) {
                console.warn('[SoftWallet] Faucet error:', e.message);
                showToast(`Faucet warning: ${e.message}`, 'warning');
                // Non-fatal — if user already had XNT the anchor will still succeed
            }
        } else {
            console.warn('[SoftWallet] No faucetPayer configured on this relay');
        }

        // Announce to relay + verify on-chain anchor (relay checks PDA)
        if (btn) btn.textContent = 'Connecting…';
        await relayAnnounceIdentity(identity.contactIdB58, identity);
        try {
            await xchatRegisterKey(walletAddress, identity, null);
        } catch (e) {
            // Anchor may need more time — don't clear state, let user retry
            showToast(`Registration pending: ${e.message} — try refreshing in a moment.`, 'warning');
            if (btn) { btn.disabled = false; btn.textContent = 'Retry'; }
            return;
        }

        // Offer passkey protection — non-blocking, doesn't affect identity
        const setupEl = document.getElementById('softWalletSetup');
        if (setupEl) setupEl.style.display = 'none';
        const passkeyOffer = document.getElementById('passkeyOfferPanel');
        if (passkeyOffer && window.PublicKeyCredential) {
            passkeyOffer.style.display = 'block';
            passkeyOffer.dataset.seed = b58encode(seed);
        } else {
            _completeSoftWalletLogin();
        }

    } catch (e) {
        console.error('[SoftWallet] Connect failed:', e);
        showToast('Account creation failed: ' + e.message, 'error');
        if (btn) { btn.disabled = false; btn.textContent = 'Create Account'; }
    }
};

function _clearSoftWalletState() {
    localStorage.removeItem(SOFT_SEED_KEY);
    localStorage.removeItem(PASSKEY_CRED_KEY);
    localStorage.removeItem(PASSKEY_SEED_KEY);
    localStorage.removeItem('x1msg-wallet');
    localStorage.removeItem(SOFT_FLAG_KEY);
    state.wallet = null; state.walletKeypair = null; state.pqIdentity = null;
}

function _completeSoftWalletLogin() {
    localStorage.setItem(SOFT_FLAG_KEY, '1'); // set only after successful on-chain registration
    document.getElementById('connectOverlay').classList.add('hidden');
    document.getElementById('disconnectBtn')?.classList.remove('hidden');
    updateWalletDisplay();
    loadReadMessages(); loadStarredMessages(); loadPinnedMessages();
    loadPersistedContacts();
    state.seenMessageIds = loadSeenIds();
    loadPersistedReactions(); loadClaimedStealth(); loadClaimSigs(); loadX1nsName();
    updateContactsList();
    connectSSE();
    initArchive();
    anchorPendingCids().catch(e => console.warn('[Archive] Login anchor check failed:', e.message));
    showToast('Account created!', 'success');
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
            // Show Chrome Web Store link for X1 Wallet in the connect overlay
            const msgEl = document.getElementById('connectMessage');
            const btnEl = document.getElementById('connectBtn');
            if (msgEl) msgEl.innerHTML = 'X1 Wallet extension not detected. <a href="https://chromewebstore.google.com/detail/x1-wallet/kcfmcpdmlchhbikbogddmgopmjbflnae" target="_blank" rel="noopener" style="color:#00ffff">Get X1 Wallet</a> or use the no-wallet option below.';
            if (btnEl) { btnEl.textContent = 'Retry'; btnEl.disabled = false; btnEl.style.opacity = '1'; }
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

        // Never store the raw wallet signature — it allows full key re-derivation.
        // Instead, check for an already-derived session identity (stored post-derivation).
        // If none exists, prompt wallet to sign once, derive keys, then discard the signature.
        let signatureBytes = null;
        // Remove any old cached-signature entries from previous versions
        sessionStorage.removeItem(`x1msg-sig-${walletAddress}`);

        const existingSession = loadIdentityFromSession();
        if (existingSession) {
            // Keys already derived this session — no need to sign again
            signatureBytes = null; // not needed; identity loaded below
            state.pqIdentity = existingSession;
        } else {
            // Update overlay to show wallet connected, needs signature
            updateConnectOverlay('sign', walletAddress);

            const message = new TextEncoder().encode(SIGN_MESSAGE);
            const { signature } = await provider.signMessage(message, 'utf8');
            signatureBytes = signature;
            // Raw signature intentionally NOT stored — see security note line 5108.
            // Wait for wallet popup to fully close before next signature request
            await new Promise(r => setTimeout(r, 500));
        }

        if (signatureBytes) {
            // Fresh sign — derive and cache (signature itself is NOT stored)
            const identity = deriveIdentity(signatureBytes);
            state.pqIdentity = identity;
            saveIdentityToSession(identity);
        }
        const identity = state.pqIdentity;

        // Announce to relay first (must complete before connectSSE so contacts can find us immediately)
        await relayAnnounceIdentity(identity.contactIdB58, identity);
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
        // All lsGet calls require state.pqIdentity — must come after identity is set
        loadReadMessages();
        loadStarredMessages();
        loadPinnedMessages();
        loadPersistedContacts();
        state.seenMessageIds = loadSeenIds();
        loadPersistedReactions();
        loadClaimedStealth();
        loadClaimSigs();
        loadX1nsName();
        updateContactsList();
        connectSSE();
        attachWalletListeners(provider);
        initArchive();
        anchorPendingCids().catch(e => console.warn('[Archive] Login anchor check failed:', e.message));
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

window.disconnectWallet = async function() {
    clearInterval(_walletPollTimer);
    // Final archive before disconnect (best-effort)
    try { await archiveAllPending(true); } catch (_) {}
    stopArchive();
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
    // seenMessageIds are wallet-scoped in encrypted localStorage — no cleanup needed on logout
    state.historyLoaded = false;
    state.pendingContacts.clear();
    state.readMessageIds.clear();
    state.reactions.clear();
    state.claimedStealthTxs.clear();
    state.claimSigs.clear();
    clearXChatPQSession();

    // Clear wallet address from localStorage and sig from sessionStorage.
    // For soft wallets: keep x1msg-wallet so tryAutoReconnect can restore the same
    // account after logout — the seed already persists in SOFT_SEED_KEY.
    const cachedWallet = localStorage.getItem('x1msg-wallet');
    const isSoftWallet = !!localStorage.getItem(SOFT_SEED_KEY);
    if (cachedWallet) {
        if (!isSoftWallet) localStorage.removeItem('x1msg-wallet');
        sessionStorage.removeItem(`x1msg-sig-${cachedWallet}`);
    }
    // Clear soft wallet active flag (seed kept so same account is restored on next login)
    localStorage.removeItem(SOFT_FLAG_KEY);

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

    // Passkey-protected account: seed is encrypted; need user gesture to decrypt.
    // Show the "Sign in" button in the overlay — login happens on tap.
    if (hasPasskey() && !localStorage.getItem(SOFT_SEED_KEY)) {
        const btn = document.getElementById('passkeyLoginBtn');
        if (btn) {
            btn.style.display = 'block';
            // Hide the generic "Continue without wallet" option so user doesn't create a new account
            const optionsEl = document.getElementById('connectOptions');
            if (optionsEl) {
                optionsEl.querySelectorAll('.connect-btn').forEach(b => {
                    if (b.id !== 'passkeyLoginBtn') b.style.display = 'none';
                });
                const divider = optionsEl.querySelector('.connect-divider');
                if (divider) divider.style.display = 'none';
            }
        }
        return;
    }

    // Soft wallet auto-restore.
    // Also restore when SOFT_FLAG_KEY is absent but seed exists — covers the case where
    // registration partially failed (no faucet on relay) so SOFT_FLAG_KEY was never set,
    // but the user's keypair is valid and they should be able to use the app.
    const hasSoftSeed = !!localStorage.getItem(SOFT_SEED_KEY);
    if (localStorage.getItem(SOFT_FLAG_KEY) === '1' || hasSoftSeed) {
        const seed = getSoftWalletSeed();
        if (!seed) { localStorage.removeItem(SOFT_FLAG_KEY); localStorage.removeItem(SOFT_SEED_KEY); return; }
        try {
            const { ed25519 } = await import('@noble/curves/ed25519');
            const web3   = await getWeb3();
            const keypair = web3.Keypair.fromSeed(seed);
            const walletAddress = keypair.publicKey.toBase58();
            if (walletAddress !== cachedWallet) {
                _clearSoftWalletState();
                return;
            }
            const msgBytes = new TextEncoder().encode(SIGN_MESSAGE);
            const sigBytes = ed25519.sign(msgBytes, seed);
            const identity = deriveIdentity(sigBytes);
            state.wallet        = walletAddress;
            state.walletKeypair = keypair;
            state.walletProvider = null;
            state.pqIdentity    = identity;
            saveIdentityToSession(identity);
            await relayAnnounceIdentity(identity.contactIdB58, identity);
            loadReadMessages(); loadStarredMessages(); loadPinnedMessages();
            document.getElementById('connectOverlay').classList.add('hidden');
            document.getElementById('disconnectBtn')?.classList.remove('hidden');
            updateWalletDisplay();
            loadPersistedContacts();
            state.seenMessageIds = loadSeenIds();
            loadPersistedReactions(); loadClaimedStealth(); loadClaimSigs(); loadX1nsName();
            updateContactsList();
            connectSSE();
            initArchive();
            anchorPendingCids().catch(e => console.warn('[Archive] Login anchor check failed:', e.message));
            console.log('[Auto] Soft wallet session restored:', walletAddress);
        } catch (e) {
            console.log('[Auto] Soft wallet restore failed:', e.message);
        }
        return;
    }

    // Always remove any legacy raw-signature entries written by older app versions.
    // The raw signature must never persist — keys are re-derived from the session identity instead.
    sessionStorage.removeItem(`x1msg-sig-${cachedWallet}`);

    // Use the already-derived session identity (saved post-derivation, no raw sig stored).
    const identity = loadIdentityFromSession();
    if (!identity) return;

    try {
        const provider = window.x1Wallet || window.x1 || window.x1_wallet || window.backpack ||
                         window.phantom?.solana || window.solana;

        // Re-establish the wallet connection so signAndSendTransaction works.
        // onlyIfTrusted: true reconnects silently if site is already approved — no popup.
        if (provider) {
            try {
                const resp = await provider.connect({ onlyIfTrusted: true });
                const currentAddr = (resp?.publicKey || provider.publicKey)?.toString();
                if (currentAddr && currentAddr !== cachedWallet) {
                    console.log('[Auto] Wallet account changed, clearing cached session');
                    localStorage.removeItem('x1msg-wallet');
                    return;
                }
            } catch (e) {
                // connect() rejected = user has not approved this site, or wallet locked
                console.log('[Auto] Silent reconnect rejected:', e.message);
                return;
            }
        }

        state.wallet = cachedWallet;
        state.pqIdentity = identity;
        state.walletProvider = provider;
        // Announce to relay before connecting WebSocket so contacts can find us immediately
        await relayAnnounceIdentity(identity.contactIdB58, identity);
        loadReadMessages();
        loadStarredMessages();
        loadPinnedMessages();

        document.getElementById('connectOverlay').classList.add('hidden');
        document.getElementById('disconnectBtn')?.classList.remove('hidden');
        updateWalletDisplay();
        loadPersistedContacts();
        state.seenMessageIds = loadSeenIds();
        loadPersistedReactions();
        loadClaimedStealth();
        loadClaimSigs();
        loadX1nsName();
        updateContactsList();
        connectSSE();
        attachWalletListeners(provider);
        initArchive();
        anchorPendingCids().catch(e => console.warn('[Archive] Login anchor check failed:', e.message));
        console.log('[Auto] Restored session:', cachedWallet);

    } catch (e) {
        console.log('[Auto] Restore failed:', e.message);
        localStorage.removeItem('x1msg-wallet');
    }
}

// ============================================================================
// INIT
// ============================================================================

// ─── Relay URL selector + scoring ────────────────────────────────────────────

// Notify a relay (via identity/update) that this user now lives on newRelayDomain.
// Called when the user switches relays so old relay can forward queued messages.
async function announceRelayMigration(targetRelayBase, newRelayDomain) {
    if (!state.pqIdentity) return;
    const cid = state.pqIdentity.contactIdB58;
    const ts  = Math.floor(Date.now() / 1000);
    const msg = new TextEncoder().encode(`${cid}:${newRelayDomain}:${ts}`);
    const sig = await signRaw(state.pqIdentity.signPrivKey, msg);
    try {
        await fetch(`${targetRelayBase}/api/identity/update`, {
            method:  'POST',
            headers: { 'Content-Type': 'application/json' },
            body:    JSON.stringify({ contactId: cid, relayDomain: newRelayDomain, timestamp: ts, sig: b64encode(sig) }),
            signal:  AbortSignal.timeout(5000),
        });
    } catch (_) { /* non-fatal — federation will route eventually */ }
}

// Relay failover: find the best available relay, switch to it, re-register, reconnect.
async function performRelayFailover() {
    if (!state.wallet) return;
    console.log('[Relay] Failover: scoring known relays...');
    const scored = await fetchRelayScores();
    if (!scored.length) {
        console.warn('[Relay] Failover: no relays reachable — retrying same relay in 10s');
        setTimeout(() => { if (state.wallet && !state.relayWs) connectRelay(); }, 10_000);
        return;
    }
    const oldBase = API_BASE;
    const best    = scored[0];
    if (best.url === oldBase || best.url + '/' === oldBase + '/') {
        // Best relay IS the current one — it's back up, just reconnect
        setTimeout(() => { if (state.wallet && !state.relayWs) connectRelay(); }, 3000);
        return;
    }
    console.log(`[Relay] Failover: switching ${oldBase} → ${best.url} (score ${best.score.toFixed(1)})`);
    setActiveRelay(best.url);
    state._relayFailures = [];

    // Tell old relay where to forward our messages
    const newDomain = new URL(best.url).host;
    if (oldBase && !oldBase.startsWith('/')) announceRelayMigration(oldBase, newDomain).catch(() => {});

    // Re-register at new relay and reconnect
    if (state.pqIdentity) {
        await relayAnnounceIdentity(state.pqIdentity.contactIdB58, state.pqIdentity).catch(() => {});
    }
    connectRelay();
    showToast(`Switched to relay: ${best.name || best.url}`, 'info');
}

function initRelayInput() {
    const input = document.getElementById('relayUrlInput');
    const notice = document.getElementById('relayChangedNotice');
    if (!input) return;

    // Pre-fill with stored value or the serving origin
    input.value = localStorage.getItem('xchat-relay-url') || window.location.origin;

    input.addEventListener('change', () => {
        const val = input.value.trim();
        const isDefault = !val || val === window.location.origin;
        if (isDefault) {
            localStorage.removeItem('xchat-relay-url');
        } else {
            try {
                const u = new URL(val);
                if (u.protocol !== 'https:' && u.protocol !== 'http:') throw new Error('invalid protocol');
                localStorage.setItem('xchat-relay-url', u.origin);
            } catch (_) {
                input.style.borderColor = 'rgba(255,80,80,0.6)';
                return;
            }
        }
        input.style.borderColor = '';
        notice.style.display = 'block';
        setTimeout(() => window.location.reload(), 800);
    });

    // Async: fetch scores from known relays and show as clickable suggestions
    const sugEl = document.getElementById('relaySuggestions');
    if (sugEl) {
        fetchRelayScores().then(scored => {
            if (!scored.length) return;
            sugEl.innerHTML = scored.map(r => {
                const label = escapeHtml(r.name || r.domain);
                const score = r.score.toFixed(1);
                const clients = r.info?.connectedClients ?? '?';
                return `<button class="relay-suggestion-btn" data-relay-url="${escapeHtml(r.url)}">`
                    + `<span>${label}</span>`
                    + `<span class="relay-suggestion-score">${clients} clients · score ${score}</span>`
                    + `</button>`;
            }).join('');
            sugEl.addEventListener('click', e => {
                const btn = e.target.closest('.relay-suggestion-btn');
                if (!btn) return;
                input.value = btn.dataset.relayUrl;
                input.dispatchEvent(new Event('change'));
            });
        }).catch(() => {});
    }
}

document.addEventListener('DOMContentLoaded', () => {
    console.log('X1 Chat initialized');
    initRelayInput();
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

// ── Narrow cross-module interface (does NOT expose private keys) ──────────────
// xchat-archive.js and xchat-calls.js use this instead of accessing state directly.
window.xchat = Object.freeze({
    // Derive conversation archive key for a contact without exposing signPrivKey.
    // Uses deriveConvKeyV2 (HKDF-SHA256 only — post-quantum safe).
    getConvKey(theirSignPubKeyB64OrBytes) {
        if (!state.pqIdentity?.signPrivKey) return null;
        try {
            const key = typeof theirSignPubKeyB64OrBytes === 'string'
                ? b64decode(theirSignPubKeyB64OrBytes)
                : theirSignPubKeyB64OrBytes;
            return deriveConvKeyV2(state.pqIdentity.signPrivKey, key);
        } catch { return null; }
    },
    // Sign a raw byte array with the identity signing key (for call signal auth)
    async signNonce(bytes) {
        if (!state.pqIdentity?.signPrivKey) throw new Error('Not connected');
        return signRaw(state.pqIdentity.signPrivKey, bytes);
    },
    getMyContactId: () => state.pqIdentity?.contactIdB58 ?? null,
    getWallet:      () => state.wallet ?? null,
    getActiveChat:  () => state.activeChat ?? null,
});

// window.state is still needed by xchat-archive.js (pqIdentity.pdaSeed, walletProvider, messages, contacts)
// and xchat-calls.js (wallet, activeChat).
// Private key fields are blocked via Proxy to limit XSS blast radius.
// Full removal requires migrating both modules to use window.xchat exclusively.
window.state = new Proxy(state, {
    get(target, prop) {
        if (prop === 'pqIdentity' && target.pqIdentity) {
            return new Proxy(target.pqIdentity, {
                get(id, key) {
                    if (key === 'signPrivKey' || key === 'mlKemSecretKey') {
                        console.error('[Security] window.state.pqIdentity.' + String(key) +
                            ' is not accessible externally. Use window.xchat.getConvKey() instead.');
                        return undefined;
                    }
                    return id[key];
                },
                set(id, key, val) { id[key] = val; return true; },
            });
        }
        return target[prop];
    },
    set(target, prop, val) { target[prop] = val; return true; },
});
window._xchatBase58Encode = base58Encode;
window.API_BASE = API_BASE;
window.getOrCreateContact = getOrCreateContact;
window.shortenAddress = shortenAddress;
window.showToast = showToast;
