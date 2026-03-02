// X1 Encrypted Chat — xChat3
// Architecture & Cryptographic Design: ⓧ Owl of Atena 🦉 (@Owl_of_Atena)
// ML-KEM-768 post-quantum layer, X25519 key exchange, privacy-preserving
// link previews (OG data encrypted into payload), IP proxy for link clicks.
// Implementation: Theo (@xxen_bot) for xChat / X1 ecosystem
// Built on X1 blockchain — staging-vero.x1.xyz

import { x25519, ed25519 } from '@noble/curves/ed25519';
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';
import { gcm } from '@noble/ciphers/aes';
import { randomBytes } from '@noble/ciphers/webcrypto';
import { encryptAndUpload, fetchAndDecrypt, downloadFile, isFileAttachment, encryptAndUploadBookmark, fetchAndDecryptBookmark, encryptAndUploadLattice, fetchAndDecryptLattice } from './ipfs-upload.js';
import { HANDSHAKE_PROGRAM_ID, HANDSHAKE_TESTNET_RPC, handshakePDA } from './handshake-utils.js';

// ============================================================================
// CONSTANTS
// ============================================================================

const DOMAIN_SEPARATOR = 'x1-msg-v1';
const SIGN_MESSAGE = 'X1 Encrypted Messaging - Sign to generate your encryption keys';
const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const DEMO_ADDRESS = 'DEMO';
const DEMO_DELAY_BASE = 2400; // base ms between messages (3x slower)
const DEMO_DELAY_RANDOM = () => 1000 + Math.random() * 4000; // 1-5 seconds random delay
const STREAM_CHUNK_SIZE = 4096; // bytes — raised from 120 to avoid chunking normal messages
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
    privateKey: null,
    publicKey: null,
    sigPrivKey: null,         // Ed25519 signing key (derived from wallet signature)
    sigPubKey: null,          // Ed25519 verifying key (registered with server)
    contacts: new Map(),      // address -> { publicKey, sessionKey, lastMessage, unread }
    ratchets: new Map(),      // address -> { rootKey, sendChain, recvChain, sendN, recvN, skipped }
    peerSigKeys: new Map(),   // address -> Uint8Array(32) Ed25519 verify key
    messages: new Map(),      // address -> [messages]
    activeChat: null,
    sseConnection: null,
    seenMessageIds: new Set(),
    historyLoaded: false,     // Track if initial history has loaded
    pendingContacts: new Map(), // address -> Promise (prevent race conditions)
    lastSyncTimestamp: 0,     // Track last synced message timestamp for incremental sync
    readMessageIds: new Set(), // Track which messages have been read (persisted to localStorage)
    incomingStreams: new Map(), // stream_id -> { from, to, contactAddress, chunkTotal, receivedChunks, createdAt }
    bookmarks: [],              // Array of { id, cid, filename, mime_type, file_size, iv, timestamp }
};

// Per-wallet context cache — keyed by wallet address so switching wallets
// preserves each user's own conversation history within the same page session.
const walletStates = new Map();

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

function deriveX25519KeyPair(signature) {
    const privateKey = hkdf(sha256, signature, new Uint8Array(0),
        new TextEncoder().encode(DOMAIN_SEPARATOR + '-x25519'), 32);
    const publicKey = x25519.getPublicKey(privateKey);
    // Derive Ed25519 signing keypair from same signature (different domain)
    const sigPair = deriveSigningKeypair(signature);
    return { privateKey, publicKey, sigPrivKey: sigPair.privKey, sigPubKey: sigPair.pubKey };
}

function computeSharedSecret(ourPrivateKey, theirPublicKey) {
    const shared = x25519.getSharedSecret(ourPrivateKey, theirPublicKey);
    return hkdf(sha256, shared, new Uint8Array(0),
        new TextEncoder().encode(DOMAIN_SEPARATOR + '-session'), 32);
}

// ── Double Ratchet helpers ───────────────────────────────────────────────────
// KDF: HKDF-SHA256 with a domain label. Returns [output1(32), output2(32)]
function kdfRatchet(key, label) {
    const out = hkdf(sha256, key, new Uint8Array(32), new TextEncoder().encode(label), 64);
    return [out.slice(0, 32), out.slice(32, 64)];
}

// Initialise a symmetric ratchet for a conversation.
// Called once per contact when a sessionKey is first established.
// walletA < walletB alphabetically → A is "initiator" (sends first chain)
function initRatchet(sessionKey, ourWallet, theirWallet) {
    const [rootKey, chainSeed] = kdfRatchet(sessionKey, 'x1-ratchet-init-v1');
    const weAreInitiator = ourWallet.toLowerCase() < theirWallet.toLowerCase();
    const [sendChain, recvChain] = weAreInitiator
        ? kdfRatchet(chainSeed, 'x1-chain-init-v1')
        : [kdfRatchet(chainSeed, 'x1-chain-init-v1')[1], kdfRatchet(chainSeed, 'x1-chain-init-v1')[0]];
    return { rootKey, sendChain, recvChain, sendN: 0, recvN: 0, skipped: new Map() };
}

// Advance the send chain → returns { messageKey, nextChain }
function ratchetSend(chain) {
    const [messageKey, nextChain] = kdfRatchet(chain, 'x1-msg-key-v1');
    return { messageKey, nextChain };
}

// Advance the recv chain to message number N, storing skipped keys
function ratchetRecv(ratchet, msgN) {
    // If msgN is in skipped keys, use it directly
    if (ratchet.skipped.has(msgN)) {
        const messageKey = ratchet.skipped.get(msgN);
        ratchet.skipped.delete(msgN);
        return messageKey;
    }
    // Advance chain forward, caching skipped keys (max 50 look-ahead)
    let chain = ratchet.recvChain;
    let n = ratchet.recvN;
    const MAX_SKIP = 50;
    while (n < msgN && (msgN - n) <= MAX_SKIP) {
        const [mk, nextChain] = kdfRatchet(chain, 'x1-msg-key-v1');
        ratchet.skipped.set(n, mk);
        chain = nextChain;
        n++;
    }
    if (n !== msgN) {
        console.warn('[Ratchet] Message gap too large or out of order, falling back');
        return null;
    }
    const [messageKey, nextChain] = kdfRatchet(chain, 'x1-msg-key-v1');
    ratchet.recvChain = nextChain;
    ratchet.recvN = msgN + 1;
    return messageKey;
}

// Get or initialise ratchet for a contact
function getOrInitRatchet(contactAddress) {
    if (state.ratchets.has(contactAddress)) return state.ratchets.get(contactAddress);
    const contact = state.contacts.get(contactAddress);
    if (!contact?.sessionKey || !state.wallet) return null;
    const r = initRatchet(contact.sessionKey, state.wallet, contactAddress);
    state.ratchets.set(contactAddress, r);
    return r;
}

// ── Ed25519 message signing helpers ──────────────────────────────────────────
function deriveSigningKeypair(signature) {
    const seed = hkdf(sha256, signature, new Uint8Array(0),
        new TextEncoder().encode(DOMAIN_SEPARATOR + '-sign-v1'), 32);
    const privKey = seed;
    const pubKey  = ed25519.getPublicKey(privKey);
    return { privKey, pubKey };
}

function signCiphertext(ciphertext) {
    if (!state.sigPrivKey) return null;
    try { return ed25519.sign(ciphertext, state.sigPrivKey); }
    catch (e) { console.warn('[Sign] Failed:', e); return null; }
}

function verifyCiphertext(ciphertext, sig, senderAddress) {
    const pubKey = state.peerSigKeys.get(senderAddress);
    if (!pubKey || !sig) return null; // null = unverified (no key on file)
    try { return ed25519.verify(sig, ciphertext, pubKey); }
    catch (e) { return false; }
}

function encrypt(key, plaintext) {
    const nonce = randomBytes(12);
    const cipher = gcm(key, nonce);
    return { nonce, ciphertext: cipher.encrypt(plaintext) };
}

function generateStreamId() {
    return base58Encode(randomBytes(12)) + '-' + Date.now().toString(36);
}

function chunkBytes(bytes, size) {
    const chunks = [];
    for (let i = 0; i < bytes.length; i += size) {
        chunks.push(bytes.slice(i, i + size));
    }
    return chunks;
}

function decrypt(key, nonce, ciphertext) {
    return gcm(key, nonce).decrypt(ciphertext);
}

// ============================================================================
// API
// ============================================================================

async function registerPublicKey(address, publicKey, provider, existingSignatureBytes, sigPubKey = null) {
    const publicKeyB58 = base58Encode(publicKey);

    // First check if key is already registered
    try {
        const existingKey = await lookupPublicKey(address);
        if (existingKey && base58Encode(existingKey) === publicKeyB58) {
            console.log('[Register] Key already registered');
            return true;
        }
    } catch (e) {
        // Continue to registration
    }

    // Need to register - reuse existing signature to avoid second wallet popup
    try {
        let signatureB58;
        if (existingSignatureBytes) {
            console.log('[Register] Reusing existing signature for registration...');
            // Send raw base64 directly - avoid base58 encode/decode round-trip
            if (typeof existingSignatureBytes === 'string') {
                signatureB58 = existingSignatureBytes; // already base64
            } else {
                signatureB58 = btoa(String.fromCharCode(...existingSignatureBytes)); // Uint8Array -> base64
            }
        } else {
            const messageText = `X1 Messaging: Register encryption key ${publicKeyB58}`;
            const messageBytes = new TextEncoder().encode(messageText);
            console.log('[Register] Requesting signature for key registration...');
            const { signature } = await provider.signMessage(messageBytes, 'utf8');
            signatureB58 = base58Encode(signature);
        }

        const res = await fetch(`${API_BASE}/api/keys`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ address, x25519PublicKey: publicKeyB58, signature: signatureB58, reuseSign: !!existingSignatureBytes, sigPublicKey: sigPubKey ? base58Encode(sigPubKey) : undefined })
        });
        return res.ok;
    } catch (e) {
        const isUserRejection = e.message?.includes('User rejected') ||
                                e.message?.includes('user rejected') ||
                                e.code === 4001;
        if (isUserRejection) {
            console.log('[Register] User cancelled signature');
        } else {
            console.error('[Register] Failed:', e);
        }
        return false;
    }
}

async function lookupPublicKey(address) {
    try {
        const res = await fetch(`${API_BASE}/api/keys/${encodeURIComponent(address)}`);
        if (!res.ok) return null;
        const data = await res.json();
        // Cache peer's Ed25519 signing key for message verification
        if (data.sigPublicKey) {
            try { state.peerSigKeys.set(address, base58Decode(data.sigPublicKey)); } catch(_) {}
        }
        return base58Decode(data.x25519PublicKey);
    } catch (e) {
        console.error('Lookup key failed:', e);
        return null;
    }
}

async function sendMessageToServer(from, to, nonce, ciphertext, streamMeta = null, sig = null, msgN = null) {
    try {
        const payload = { from, to, nonce, ciphertext, sig: sig || undefined, msg_n: msgN ?? undefined };
        if (streamMeta) {
            payload.stream_id = streamMeta.stream_id;
            payload.chunk_index = streamMeta.chunk_index;
            payload.chunk_total = streamMeta.chunk_total;
            payload.is_final = streamMeta.is_final;
        }
        const res = await fetch(`${API_BASE}/api/messages`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });
        if (!res.ok) return null;
        const data = await res.json();
        return data.id;  // Return server-generated message ID
    } catch (e) {
        console.error('Send message failed:', e);
        return null;
    }
}

async function sendReadReceipts(contactAddress) {
    if (!state.wallet) return;

    // Get unread received messages from this contact
    const messages = state.messages.get(contactAddress) || [];
    const unreadIds = messages
        .filter(m => m.direction === 'received' && !m.readAt)
        .map(m => m.id);

    if (unreadIds.length === 0) return;

    try {
        const res = await fetch(`${API_BASE}/api/messages/read`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ reader: state.wallet, messageIds: unreadIds })
        });

        if (res.ok) {
            // Mark messages as read locally
            const now = Date.now();
            for (const msg of messages) {
                if (unreadIds.includes(msg.id)) {
                    msg.readAt = now;
                }
            }
            console.log(`[Read] Sent read receipts for ${unreadIds.length} messages`);
        }
    } catch (e) {
        console.error('Send read receipts failed:', e);
    }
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
    // Return existing contact — but recompute sessionKey if it was stripped on save
    if (state.contacts.has(address)) {
        const c = state.contacts.get(address);
        if (!c.sessionKey && c.publicKey && state.privateKey) {
            c.sessionKey = computeSharedSecret(state.privateKey, c.publicKey);
        }
        return c;
    }

    // Check if we're already fetching this contact (prevent race condition)
    if (state.pendingContacts.has(address)) {
        await state.pendingContacts.get(address);
        return state.contacts.get(address);
    }

    // Create a promise for this contact lookup
    const promise = (async () => {
        const publicKey = await lookupPublicKey(address);
        if (!publicKey) {
            console.log('[Contact] Key not found for:', address?.slice(0,8));
            return null;
        }

        const sessionKey = computeSharedSecret(state.privateKey, publicKey);
        const contact = { publicKey, sessionKey, lastMessage: null, unread: 0 };
        state.contacts.set(address, contact);
        if (!state.messages.has(address)) {
            state.messages.set(address, []);
        }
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

async function processIncomingMessage(msg) {
    if (state.seenMessageIds.has(msg.id)) {
        return null;
    }
    // Filter locally-deleted messages — don't re-add them from server history
    if (loadDeletedIds().has(msg.id)) {
        return null;
    }
    state.seenMessageIds.add(msg.id);

    try {
        // Determine if this is a sent or received message
        const isSent = msg.from === state.wallet;
        const contactAddress = isSent ? msg.to : msg.from;

        const contact = await getOrCreateContact(contactAddress);
        if (!contact) {
            console.log('[Process] Failed to get contact for:', contactAddress?.slice(0,8));
            return null;
        }

        const nonce = base58Decode(msg.nonce);
        const ciphertext = base58Decode(msg.ciphertext);
        const _ratchetR = getOrInitRatchet(contactAddress);
        let _decKey = contact.sessionKey;
        if (_ratchetR && msg.msgN != null) {
            const mk = ratchetRecv(_ratchetR, msg.msgN);
            if (mk) _decKey = mk;
        }
        // Verify signature if present
        const _verified = verifyCiphertext(ciphertext, msg.sig ? base58Decode(msg.sig) : null, contactAddress);
        if (_verified === false) console.warn('[Sig] Signature INVALID from', contactAddress.slice(0,8));
        const plaintext = decrypt(_decKey, nonce, ciphertext);
        const content = new TextDecoder().decode(plaintext);

        return {
            id: msg.id,
            from: msg.from,
            to: msg.to,
            content,
            timestamp: msg.timestamp,
            direction: isSent ? 'sent' : 'received',
            contactAddress,
            readAt: msg.readAt || null,
        };
    } catch (e) {
        console.error('Decrypt failed:', e);
        return null;
    }
}

async function processIncomingStreamChunk(data) {
    try {
        const { message } = data;
        if (!message || !message.stream_id) return null;

        const isSent = message.from === state.wallet;
        const contactAddress = isSent ? message.to : message.from;

        const contact = await getOrCreateContact(contactAddress);
        if (!contact) {
            console.log('[Stream] Failed to get contact for:', contactAddress?.slice(0,8));
            return null;
        }

        const nonce = base58Decode(message.nonce);
        const ciphertext = base58Decode(message.ciphertext);
        const plaintext = decrypt(contact.sessionKey, nonce, ciphertext);
        const content = new TextDecoder().decode(plaintext);

        // Initialize stream tracking
        if (!state.incomingStreams.has(message.stream_id)) {
            state.incomingStreams.set(message.stream_id, {
                from: message.from,
                to: message.to,
                contactAddress,
                chunkTotal: message.chunk_total,
                receivedChunks: new Map(),
                createdAt: Date.now(),
            });
        }

        const stream = state.incomingStreams.get(message.stream_id);
        stream.receivedChunks.set(message.chunk_index, content);
        // Update chunkTotal — final chunk has the authoritative total
        if (message.is_final && message.chunk_total) {
            stream.chunkTotal = message.chunk_total;
        } else if (message.chunk_total && message.chunk_total > stream.chunkTotal) {
            stream.chunkTotal = message.chunk_total;
        }

        // Reassemble in order from received chunks
        const ordered = [];
        const maxIdx = stream.receivedChunks.size;
        for (let i = 0; i < maxIdx; i++) {
            if (!stream.receivedChunks.has(i)) break;
            ordered.push(stream.receivedChunks.get(i));
        }
        const assembled = ordered.join('');

        // Ensure placeholder exists
        const placeholder = ensureStreamPlaceholder(contactAddress, message.stream_id);
        placeholder.from = message.from;
        placeholder.to = message.to;
        placeholder.timestamp = message.timestamp || Date.now();
        placeholder.direction = isSent ? 'sent' : 'received';

        const isFinal = !!message.is_final;
        updateStreamingPlaceholder(contactAddress, message.stream_id, assembled, isFinal);

        if (isFinal) {
            state.incomingStreams.delete(message.stream_id);
        }

        return {
            contactAddress,
            stream_id: message.stream_id,
            content: assembled,
            is_final: isFinal,
            direction: isSent ? 'sent' : 'received',
        };
    } catch (e) {
        console.error('[Stream] Decrypt failed:', e);
        return null;
    } finally {
        pruneExpiredStreams();
    }
}

// ============================================================================
// SSE CONNECTION
// ============================================================================

function connectSSE() {
    if (state.sseConnection) return;
    if (!state.wallet) return;

    // Use in-memory timestamp for incremental sync (within session only)
    // On page refresh, messages Map is empty so we need full sync (since=0)
    const hasLocalMessages = state.messages.size > 0;
    // Subtract 10s buffer to catch messages that arrived during connection drop
    // Duplicates are filtered by seenMessageIds
    const since = hasLocalMessages ? Math.max(0, state.lastSyncTimestamp - 10000) : 0;

    const url = `${API_BASE}/api/stream/${encodeURIComponent(state.wallet)}?since=${since}`;
    console.log('[SSE] Connecting to:', url, 'since:', since, 'hasLocalMessages:', hasLocalMessages);

    const eventSource = new EventSource(url);

    eventSource.onopen = () => {
        console.log('[SSE] Connection opened');
    };

    eventSource.onmessage = async (event) => {
        try {
            const data = JSON.parse(event.data);

            if (data.type?.startsWith('lattice_')) { await handleLatticeSSEEvent(data); return; }
            if (data.type === 'connected') {
                updateConnectionStatus(true);
                console.log(`[SSE] Connected, syncing ${data.messageCount ?? '?'} messages since ${data.since ?? 0}`);

                // For backward compatibility: if server doesn't send history_complete,
                // mark history as loaded after a delay
                if (data.messageCount === undefined) {
                    setTimeout(() => {
                        if (!state.historyLoaded) {
                            state.historyLoaded = true;
                            console.log('[SSE] History loaded (legacy mode). Contacts:', state.contacts.size);
                            saveReadMessages();
                            updateContactsList();
                            renderMessages();
                        }
                    }, 1500);
                }
            } else if (data.type === 'history_complete') {
                // History sync is complete, now safe to update UI
                state.historyLoaded = true;
                console.log('[SSE] History sync complete. Contacts:', state.contacts.size, 'Messages:', [...state.messages.values()].reduce((a, b) => a + b.length, 0));
                saveReadMessages(); // Persist any newly read messages (e.g., sent messages)
                updateContactsList();
                renderMessages();
            } else if (data.type === 'ping') {
                // Heartbeat
            } else if (data.type === 'message_deleted') {
                // Sender deleted a message — remove it from all chats
                const deletedId = data.id;
                saveDeletedId(deletedId);
                for (const [addr, msgs] of state.messages) {
                    const idx = msgs.findIndex(m => m.id === deletedId);
                    if (idx !== -1) {
                        msgs.splice(idx, 1);
                        if (state.activeChat === addr) renderMessages();
                        break;
                    }
                }
            } else if (data.type === 'typing') {
                showTypingIndicator(data.from);
            } else if (data.type === 'read_receipt') {
                // Someone read our message - update to double checkmark
                updateMessageReadStatus(data.messageId, data.readAt);
            } else if (data.type === 'stream_chunk') {
                const chunkInfo = await processIncomingStreamChunk(data);
                if (chunkInfo) {
                    if (chunkInfo.direction === 'received') {
                        hideTypingIndicator(chunkInfo.contactAddress);
                    }

                    // Update contact preview with streaming content
                    const contact = state.contacts.get(chunkInfo.contactAddress);
                    if (contact) {
                        contact.lastMessage = {
                            content: chunkInfo.content,
                            timestamp: Date.now(),
                        };
                        contact._streaming = !chunkInfo.is_final;
                    }

                    if (state.historyLoaded) {
                        updateContactsList();
                        if (state.activeChat === chunkInfo.contactAddress) {
                            renderMessages();
                        }
                        if (chunkInfo.direction === 'received' && chunkInfo.is_final) {
                            showNewMessageToast();
                        }
                    }
                }
            } else if (data.type === 'message') {
                const decrypted = await processIncomingMessage(data.message);
                if (decrypted) {
                    // Clear typing indicator when message arrives
                    if (decrypted.direction === 'received') {
                        hideTypingIndicator(decrypted.contactAddress);
                    }

                    addMessageToChat(decrypted.contactAddress, decrypted);

                    // Track latest timestamp for incremental sync on reconnect
                    if (data.message.timestamp > state.lastSyncTimestamp) {
                        state.lastSyncTimestamp = data.message.timestamp;
                    }

                    // Update contact
                    const contact = state.contacts.get(decrypted.contactAddress);
                    if (contact) {
                        contact.lastMessage = decrypted;
                        // Only increment unread for received messages not in active chat and not already read
                        if (decrypted.direction === 'received' &&
                            state.activeChat !== decrypted.contactAddress &&
                            !isMessageRead(decrypted.id)) {
                            contact.unread++;
                        }
                        // Mark as read if in active chat or if sent by us
                        if (state.activeChat === decrypted.contactAddress || decrypted.direction === 'sent') {
                            markMessageAsRead(decrypted.id);
                            if (state.historyLoaded) {
                                saveReadMessages(); // Save immediately for real-time messages
                            }
                        }
                    }

                    // Only update UI after history is loaded (avoid thrashing during initial load)
                    if (state.historyLoaded) {
                        updateContactsList();
                        if (state.activeChat === decrypted.contactAddress) {
                            renderMessages();
                            // Send read receipt immediately if viewing this chat and window is focused
                            if (decrypted.direction === 'received' && document.hasFocus()) {
                                sendReadReceipts(decrypted.contactAddress);
                            }
                        }
                        if (decrypted.direction === 'received') {
                            showNewMessageToast();
                        }
                    }
                }
            }
        } catch (e) {
            console.error('[SSE] Parse error:', e);
        }
    };

    eventSource.onerror = (e) => {
        updateConnectionStatus(false);

        // EventSource auto-reconnects, but if it closes completely, we need to handle it
        if (eventSource.readyState === EventSource.CLOSED) {
            console.log('[SSE] Connection closed, will attempt reconnect...');
            state.sseConnection = null;
            // Reconnect after a delay (with incremental sync)
            setTimeout(() => {
                if (state.wallet && !state.sseConnection) {
                    connectSSE();
                }
            }, 3000);
        }
    };

    state.sseConnection = eventSource;
}

function disconnectSSE() {
    if (state.sseConnection) {
        state.sseConnection.close();
        state.sseConnection = null;
    }
    state.historyLoaded = false;
}

// Snapshot the current chat context for a specific wallet address.
function saveWalletState(address) {
    if (!address) return;
    // Serialise ratchet chain keys (not secret keys — those are re-derived on login)
    const ratchetsSerial = {};
    for (const [addr, r] of state.ratchets) {
        ratchetsSerial[addr] = {
            sendChain: Array.from(r.sendChain), recvChain: Array.from(r.recvChain),
            rootKey: Array.from(r.rootKey), sendN: r.sendN, recvN: r.recvN,
            skipped: Array.from(r.skipped.entries()).map(([k,v]) => [k, Array.from(v)])
        };
    }
    // Strip sessionKey before saving — it's derived from privateKey which may change.
    // It gets recomputed lazily in getOrCreateContact().
    const contactsClean = new Map(
        [...state.contacts].map(([k, v]) => [k, { publicKey: v.publicKey, sessionKey: null, lastMessage: v.lastMessage, unread: v.unread }])
    );
    // Persist reactions: Map<msgId, Map<emoji, count>> → plain object
    const reactionsObj = {};
    messageReactions.forEach((emojiMap, msgId) => {
        reactionsObj[msgId] = Object.fromEntries(emojiMap);
    });
    walletStates.set(address, {
        contacts: contactsClean,
        messages: new Map([...state.messages].map(([k, v]) => [k, [...v]])),
        activeChat: state.activeChat,
        seenMessageIds: new Set(state.seenMessageIds),
        historyLoaded: state.historyLoaded,
        lastSyncTimestamp: state.lastSyncTimestamp,
        readMessageIds: new Set(state.readMessageIds),
        reactions: reactionsObj,
        ratchets: ratchetsSerial,
        // pendingContacts and incomingStreams are transient — don't restore them
    });
    // Also persist to localStorage so reactions survive full page reload
    try {
        localStorage.setItem(`x1msg-reactions-${address}`, JSON.stringify(reactionsObj));
    } catch (e) { /* quota exceeded — ignore */ }
}

// Restore a previously saved wallet context, or initialise a clean slate.
function loadWalletState(address) {
    const saved = walletStates.get(address);

    // Reactions are restored separately via restoreReactions()

    if (saved) {
        state.contacts       = saved.contacts;
        // Restore ratchet state
        if (saved.ratchets) {
            try {
                const parsed = JSON.parse(saved.ratchets);
                for (const [addr, r] of Object.entries(parsed)) {
                    state.ratchets.set(addr, {
                        sendChain: new Uint8Array(r.sendChain),
                        recvChain: new Uint8Array(r.recvChain),
                        rootKey:   new Uint8Array(r.rootKey),
                        sendN: r.sendN, recvN: r.recvN,
                        skipped: new Map((r.skipped || []).map(([k,v]) => [k, new Uint8Array(v)]))
                    });
                }
            } catch (_) {}
        }
        state.messages       = saved.messages;
        state.activeChat     = saved.activeChat;
        state.seenMessageIds = saved.seenMessageIds;
        state.historyLoaded  = saved.historyLoaded;
        state.lastSyncTimestamp = saved.lastSyncTimestamp;
        state.readMessageIds = saved.readMessageIds;
        state.pendingContacts = new Map();
        state.incomingStreams  = new Map();
        return true; // restored
    }
    // First time for this wallet — start fresh
    state.contacts        = new Map();
    state.ratchets        = new Map();
    state.peerSigKeys     = new Map();
    state.messages        = new Map();
    state.activeChat      = null;
    state.seenMessageIds  = new Set();
    state.historyLoaded   = false;
    state.lastSyncTimestamp = 0;
    state.readMessageIds  = new Set();
    state.pendingContacts = new Map();
    state.incomingStreams  = new Map();
    return false;
}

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

function updateContactsList() {
    try {
        const list = document.getElementById('contactsList');
        if (!list) return;

        let html = '';

        // Vault — always first
        const isVaultActive = state.activeChat === 'VAULT';
        const bmCount = state.bookmarks?.length || 0;
        html += `
            <div class="contact-item ${isVaultActive ? 'active' : ''}" onclick="selectBookmarks()">
                <div class="contact-avatar" style="background: linear-gradient(135deg, #7c3aed, #4c1d95); display:flex; align-items:center; justify-content:center;">
                    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
                </div>
                <div class="contact-info">
                    <div class="contact-name">🔒 Vault</div>
                    <div class="contact-preview">${bmCount > 0 ? bmCount + ' private file' + (bmCount > 1 ? 's' : '') : 'Your private files'}</div>
                </div>
                <div class="contact-meta"><div class="contact-time"></div></div>
            </div>
        `;

        // Demo — always second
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
            const preview = contact._typing ? 'typing...' : (contact.lastMessage?.content || 'No messages yet');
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

// Rewrite an external URL through the server-side privacy proxy.
// Proxy strips tracking params and forwards from the server IP —
// destination never sees the user's IP address.
function proxyUrl(url) {
    try {
        const u = new URL(url);
        if (!['http:', 'https:'].includes(u.protocol)) return url;
        return `${API_BASE}/api/proxy?url=${encodeURIComponent(url)}`;
    } catch {
        return url;
    }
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

    // Linkify URLs (after all other transforms)
    const joined = result.join('');
    const linkified = joined.replace(
        /(?<!["\'=])(https?:\/\/[^\s<>"']+)/g,
        (url) => `<a href="${url}" target="_blank" rel="noopener noreferrer" class="chat-link">${url}</a>`
    );
    return linkified;
}

// Fetch Open Graph preview — used both at send-time (sender's browser fetches,
// result is encrypted into the message payload) and for opt-in previews on received
// messages that pre-date this feature.
const _linkPreviewCache = new Map();
async function fetchLinkPreview(url) {
    if (_linkPreviewCache.has(url)) return _linkPreviewCache.get(url);
    try {
        // CORS proxy — only used for opt-in "load preview" button on old messages.
        // New messages embed OG data at send-time so receiver never needs this path.
        const res = await fetch(`https://api.allorigins.win/get?url=${encodeURIComponent(url)}`, { signal: AbortSignal.timeout(6000) });
        if (!res.ok) throw new Error('fetch failed');
        const data = await res.json();
        const html = data.contents || '';
        const doc = new DOMParser().parseFromString(html, 'text/html');
        const getMeta = (prop) =>
            doc.querySelector(`meta[property="${prop}"]`)?.content ||
            doc.querySelector(`meta[name="${prop}"]`)?.content || '';
        const preview = {
            title: getMeta('og:title') || doc.title || '',
            description: getMeta('og:description') || getMeta('description') || '',
            image: getMeta('og:image') || '',
            siteName: getMeta('og:site_name') || new URL(url).hostname,
        };
        _linkPreviewCache.set(url, preview);
        return preview;
    } catch {
        const fallback = { title: '', description: '', image: '', siteName: new URL(url).hostname };
        _linkPreviewCache.set(url, fallback);
        return fallback;
    }
}

// Fetch OG data directly from the URL at send-time (sender's browser, no proxy).
// Result is embedded inside the encrypted payload — server never sees it.
async function fetchOGForSend(url) {
    try {
        const res = await fetch(url, {
            signal: AbortSignal.timeout(5000),
            // No credentials, no cookies — pure read
            credentials: 'omit',
            mode: 'cors',
        });
        if (!res.ok) throw new Error('fetch failed');
        const html = await res.text();
        const doc = new DOMParser().parseFromString(html, 'text/html');
        const getMeta = (prop) =>
            doc.querySelector(`meta[property="${prop}"]`)?.content ||
            doc.querySelector(`meta[name="${prop}"]`)?.content || '';
        return {
            title: getMeta('og:title') || doc.title || '',
            description: getMeta('og:description') || getMeta('description') || '',
            image: getMeta('og:image') || '',
            siteName: getMeta('og:site_name') || new URL(url).hostname,
        };
    } catch {
        // CORS block or network error — return minimal stub with just hostname
        return { title: '', description: '', image: '', siteName: new URL(url).hostname };
    }
}

function addMessageToChat(address, message) {
    if (!state.messages.has(address)) {
        state.messages.set(address, []);
    }
    state.messages.get(address).push(message);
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
    const now = Date.now();
    for (const [streamId, stream] of state.incomingStreams.entries()) {
        if (now - stream.createdAt > STREAM_TTL_MS) {
            state.incomingStreams.delete(streamId);
        }
    }
}

function renderMessages() {
    try {
        const container = document.getElementById('messagesContainer');
        if (!container) return;

        if (!state.activeChat) {
            container.innerHTML = '';
            return;
        }

        const messages = state.messages.get(state.activeChat) || [];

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
            
            if (msg.content) {
                try {
                    const parsed = JSON.parse(msg.content);
                    if (parsed && typeof parsed === 'object') {
                        textContent = parsed.text || '';
                        fileData = parsed.file || fileData;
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
            if (fileData && (fileData.fileId || isFileAttachment(fileData))) {
                fileHtml = renderFileAttachment(fileData, direction, msg.from !== state.wallet ? msg.from : state.activeChat);
            }

            // Build text content HTML
            let textHtml = '';
            let linkPreviewId = '';
            let inlinePreviewHtml = '';
            if (textContent) {
                textHtml = renderMarkdown(textContent);
                // Rewrite all external hrefs through privacy proxy
                textHtml = textHtml.replace(/href="(https?:\/\/[^"]+)"/g, (_, u) => `href="${proxyUrl(u)}"`);
            }

            // Check for embedded OG data (privacy-preserving path — no fetch needed)
            let ogData = null;
            if (msg.content) {
                try {
                    const parsed = JSON.parse(msg.content);
                    if (parsed?.og) ogData = parsed.og;
                } catch (_) {}
            }

            if (ogData && (ogData.title || ogData.image)) {
                // Render inline — already decrypted, zero network request
                const ogUrl = textContent.match(/https?:\/\/[^\s]+/)?.[0] || '#';
                inlinePreviewHtml = `
                    <div class="link-preview-container">
                        <a href="${escapeHtml(proxyUrl(ogUrl))}" target="_blank" rel="noopener noreferrer" class="link-preview-card">
                            ${ogData.image ? `<img class="link-preview-img" src="${escapeHtml(ogData.image)}" alt="" onerror="this.style.display='none'">` : ''}
                            <div class="link-preview-text">
                                <div class="link-preview-site">${escapeHtml(ogData.siteName || '')}</div>
                                ${ogData.title ? `<div class="link-preview-title">${escapeHtml(ogData.title)}</div>` : ''}
                                ${ogData.description ? `<div class="link-preview-desc">${escapeHtml(ogData.description.slice(0, 120))}${ogData.description.length > 120 ? '\u2026' : ''}</div>` : ''}
                            </div>
                        </a>
                    </div>
                `;
            } else if (textContent) {
                // Fallback: opt-in button for old messages without embedded OG
                const urlMatch = textContent.match(/https?:\/\/[^\s]+/);
                if (urlMatch) {
                    linkPreviewId = 'lp-' + msg.id;
                }
            }

            html += `
                <div class="message ${direction}${streamingClass}" data-msg-id="${msg.id}">
                    ${fileHtml}
                    ${textHtml ? `<div class="message-content">${textHtml}${streamingDots}</div>` : ''}
                    ${inlinePreviewHtml}
                    ${linkPreviewId ? `<div id="${linkPreviewId}" class="link-preview-container"></div>` : ''}
                    <div class="message-meta">
                        <span class="message-time">${time}</span>
                        ${statusHtml}
                    </div>
                </div>
            `;
        }

        container.innerHTML = html;

        // Populate opt-in preview buttons (no auto-fetch — privacy preserving)
        for (const msg of messages) {
            if (!msg) continue;
            let textContent = msg.text || '';
            if (!textContent && msg.content) {
                try { const p = JSON.parse(msg.content); textContent = p?.text || ''; }
                catch { textContent = msg.content || ''; }
            }
            if (!textContent) continue;
            const urlMatch = textContent.match(/https?:\/\/[^\s]+/);
            if (!urlMatch) continue;
            const previewEl = document.getElementById('lp-' + msg.id);
            if (!previewEl || previewEl.dataset.loaded) continue;
            previewEl.dataset.loaded = '1';
            const url = urlMatch[0];
            // Show opt-in button — no network request yet
            previewEl.innerHTML = `
                <button class="link-preview-optin" data-url="${escapeHtml(url)}" title="Fetching this will reveal the URL to the destination server">
                    👁 Load preview <span class="link-preview-optin-domain">(${escapeHtml(new URL(url).hostname)})</span>
                </button>
            `;
            previewEl.querySelector('.link-preview-optin').addEventListener('click', function() {
                const btn = this;
                btn.textContent = 'Loading…';
                btn.disabled = true;
                fetchLinkPreview(url).then(p => {
                    if (!p.title && !p.image) {
                        previewEl.innerHTML = `<span class="link-preview-empty">No preview available</span>`;
                        return;
                    }
                    previewEl.innerHTML = `
                        <a href="${escapeHtml(proxyUrl(url))}" target="_blank" rel="noopener noreferrer" class="link-preview-card">
                            ${p.image ? `<img class="link-preview-img" src="${escapeHtml(p.image)}" alt="" onerror="this.style.display='none'">` : ''}
                            <div class="link-preview-text">
                                <div class="link-preview-site">${escapeHtml(p.siteName)}</div>
                                ${p.title ? `<div class="link-preview-title">${escapeHtml(p.title)}</div>` : ''}
                                ${p.description ? `<div class="link-preview-desc">${escapeHtml(p.description.slice(0, 120))}${p.description.length > 120 ? '\u2026' : ''}</div>` : ''}
                            </div>
                        </a>
                    `;
                }).catch(() => {
                    previewEl.innerHTML = `<span class="link-preview-empty">Preview failed</span>`;
                });
            });
        }

        // Re-render any existing reactions
        messageReactions.forEach((_, msgId) => renderReactions(msgId));

        // Attach right-click / long-press context menu to every message
        container.querySelectorAll('.message[data-msg-id]').forEach(el => {
            const msgId = el.dataset.msgId;
            const msgText = el.querySelector('.message-content')?.textContent?.trim() || '';

            const isSent = el.classList.contains('sent');

            // Right-click
            el.addEventListener('contextmenu', (e) => {
                e.preventDefault();
                showCtxMenu(el, msgId, msgText, isSent);
            });

            // Long-press for mobile
            let pressTimer;
            el.addEventListener('pointerdown', () => {
                pressTimer = setTimeout(() => showCtxMenu(el, msgId, msgText, isSent), 500);
            });
            el.addEventListener('pointerup', () => clearTimeout(pressTimer));
            el.addEventListener('pointermove', () => clearTimeout(pressTimer));
        });

        // Use requestAnimationFrame to ensure DOM is updated before scrolling
        requestAnimationFrame(() => {
            container.scrollTop = container.scrollHeight;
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
            chatStatus.textContent = 'End-to-end encrypted';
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
            chatName.innerHTML = `
                <span title="${address}" style="cursor:pointer;" onclick="copyAddress()">${shortenAddress(address)}</span>
                <button onclick="copyAddress()" title="Copy full address" style="background:none;border:none;cursor:pointer;padding:0 4px;color:var(--text-muted);vertical-align:middle;line-height:1;">
                    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                        <rect x="9" y="9" width="13" height="13" rx="2" ry="2"/>
                        <path d="M5 15H4a2 2 0 01-2-2V4a2 2 0 012-2h9a2 2 0 012 2v1"/>
                    </svg>
                </button>
            `;
        }

        const chatStatus = document.getElementById('chatStatus');
        if (chatStatus) chatStatus.textContent = 'End-to-end encrypted';

        updateContactsList();
        renderMessages();

        // Send read receipts for unread messages in this chat
        sendReadReceipts(address);

        const messageInput = document.getElementById('messageInput');
        if (messageInput) {
            messageInput.disabled = false;
            messageInput.placeholder = 'Type a message...';
            messageInput.focus();
        }
    _updateLatticeUI(address);
    // Restore standard header actions (copy + delete) when entering a real chat
    const headerActions = document.querySelector('.chat-header-actions');
    if (headerActions && !headerActions.querySelector('button[onclick*="copyAddress"]')) {
        headerActions.innerHTML = `
            <button onclick="copyAddress()" title="Copy address">
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <rect x="9" y="9" width="13" height="13" rx="2" ry="2"/>
                    <path d="M5 15H4a2 2 0 01-2-2V4a2 2 0 012-2h9a2 2 0 012 2v1"/>
                </svg>
            </button>
            <button onclick="openDeleteConvModal()" title="Delete conversation">
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <path d="M3 6h18M19 6v14a2 2 0 01-2 2H7a2 2 0 01-2-2V6m3 0V4a2 2 0 012-2h4a2 2 0 012 2v2"/>
                </svg>
            </button>`;
    }
    } catch (e) {
        console.error('[selectChat] Error:', e);
    }
};

window.selectDemo = async function() {
    state.activeChat = DEMO_ADDRESS;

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


// ============================================================================
// VAULT — private IPFS file vault
// ============================================================================

window.selectBookmarks = async function() {
    state.activeChat = 'VAULT';

    const noChat = document.getElementById('noChat');
    const chatView = document.getElementById('chatView');
    if (noChat) noChat.classList.add('hidden');
    if (chatView) chatView.classList.remove('hidden');

    const avatar = document.getElementById('chatAvatar');
    if (avatar) {
        avatar.innerHTML = `<svg width="22" height="22" viewBox="0 0 24 24" fill="currentColor" stroke="none"><path d="M19 21l-7-5-7 5V5a2 2 0 0 1 2-2h10a2 2 0 0 1 2 2z"/></svg>`;
        avatar.className = 'avatar';
        avatar.style.background = 'linear-gradient(135deg, #f59e0b, #d97706)';
    }

    const chatName = document.getElementById('chatName');
    if (chatName) chatName.textContent = '🔒 Vault';

    const chatStatus = document.getElementById('chatStatus');
    if (chatStatus) chatStatus.textContent = 'Private vault — only you can decrypt';

    // Swap header actions to show upload button instead of copy/delete
    const headerActions = document.querySelector('.chat-header-actions');
    if (headerActions) {
        headerActions.innerHTML = `
            <button onclick="triggerFileUpload()" title="Upload to vault">
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <path d="M21.44 11.05l-9.19 9.19a6 6 0 01-8.49-8.49l9.19-9.19a4 4 0 015.66 5.66l-9.2 9.19a2 2 0 01-2.83-2.83l8.49-8.48"/>
                </svg>
            </button>`;
    }

    updateContactsList();
    await loadBookmarks();
    renderBookmarksView();

    const messageInput = document.getElementById('messageInput');
    if (messageInput) {
        messageInput.placeholder = 'Upload a file to your private vault...';
        messageInput.disabled = false;
    }
};

async function loadBookmarks() {
    if (!state.wallet) return;
    try {
        const res = await fetch(`${API_BASE}/api/bookmarks/${encodeURIComponent(state.wallet)}`);
        if (res.ok) {
            const data = await res.json();
            state.bookmarks = data.bookmarks || [];
        }
    } catch (e) {
        console.warn('[Bookmarks] Load failed:', e.message);
        state.bookmarks = state.bookmarks || [];
    }
}

function renderBookmarksView() {
    const container = document.getElementById('messagesContainer');
    if (!container) return;

    const bookmarks = state.bookmarks || [];

    if (bookmarks.length === 0) {
        container.innerHTML = `
            <div style="flex:1;display:flex;flex-direction:column;align-items:center;justify-content:center;color:var(--text-muted);padding:40px;text-align:center;">
                <svg width="64" height="64" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" style="opacity:0.4;margin-bottom:16px;"><path d="M19 21l-7-5-7 5V5a2 2 0 0 1 2-2h10a2 2 0 0 1 2 2z"/></svg>
                <p style="font-size:16px;margin-bottom:8px;color:var(--text-primary);">No bookmarks yet</p>
                <p style="font-size:13px;opacity:0.6;">Click the paperclip above to upload.<br>Files are encrypted with your wallet key only.</p>
            </div>`;
        return;
    }

    let html = `<div style="padding:12px 16px;border-bottom:1px solid var(--border-color);font-size:12px;color:var(--text-muted);">
        ${bookmarks.length} private file${bookmarks.length > 1 ? 's' : ''} · self-encrypted · IPFS
    </div>`;

    for (const bm of bookmarks) {
        const date = new Date(bm.timestamp).toLocaleDateString([], { month: 'short', day: 'numeric' });
        const isImg   = bm.mime_type?.startsWith('image/');
        const isVideo = bm.mime_type?.startsWith('video/');
        const isAudio = bm.mime_type?.startsWith('audio/');
        const icon = isVideo
            ? `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="7" width="15" height="10" rx="2"/><path d="M17 9l5-3v12l-5-3V9z"/></svg>`
            : isImg
            ? `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="8.5" cy="8.5" r="1.5"/><path d="M21 15l-5-5L5 21"/></svg>`
            : isAudio
            ? `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M9 18V5l12-2v13"/><circle cx="6" cy="18" r="3"/><circle cx="18" cy="16" r="3"/></svg>`
            : `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8z"/><path d="M14 2v6h6"/></svg>`;

        html += `
            <div style="display:flex;align-items:center;padding:12px 16px;border-bottom:1px solid var(--border-color);">
                <div style="width:38px;height:38px;border-radius:8px;background:var(--bg-tertiary,#2a2a3a);display:flex;align-items:center;justify-content:center;color:var(--text-secondary);flex-shrink:0;">
                    ${icon}
                </div>
                <div style="flex:1;min-width:0;margin:0 10px;">
                    <div style="font-size:13px;font-weight:500;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${escapeHtml(bm.filename)}</div>
                    <div style="font-size:11px;color:var(--text-muted);margin-top:2px;">${formatFileSize(bm.file_size)} · ${date}</div>
                </div>
                <button onclick="downloadBookmark('${bm.id}')" title="Download" style="background:none;border:none;cursor:pointer;padding:6px;color:var(--text-secondary);">
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4M7 10l5 5 5-5M12 15V3"/></svg>
                </button>
                <button onclick="deleteBookmark('${bm.id}')" title="Delete" style="background:none;border:none;cursor:pointer;padding:6px;color:var(--text-muted);">
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 6h18M19 6v14a2 2 0 01-2 2H7a2 2 0 01-2-2V6m3 0V4a2 2 0 012-2h4a2 2 0 012 2v2"/></svg>
                </button>
            </div>`;
    }

    container.innerHTML = html;
}

window.downloadBookmark = async function(id) {
    const bm = (state.bookmarks || []).find(b => b.id === id);
    if (!bm || !state.privateKey) return;
    try {
        showToast('Decrypting…', 'info');
        const { bytes, name, mime } = await fetchAndDecryptBookmark(bm, state.privateKey);
        downloadFile(bytes, name, mime);
        showToast('Downloaded!', 'success');
    } catch (e) {
        console.error('[Bookmarks] Download failed:', e);
        showToast('Decrypt failed: ' + e.message, 'error');
    }
};

window.deleteBookmark = async function(id) {
    if (!state.wallet) return;
    if (!confirm('Delete this file from your vault?')) return;
    try {
        const res = await fetch(`${API_BASE}/api/bookmarks/${id}`, {
            method: 'DELETE',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ owner: state.wallet })
        });
        if (res.ok) {
            state.bookmarks = (state.bookmarks || []).filter(b => b.id !== id);
            renderBookmarksView();
            updateContactsList();
            showToast('Deleted', 'success');
        }
    } catch (e) {
        showToast('Delete failed', 'error');
    }
};

window.copyAddress = function() {
    if (state.activeChat) {
        navigator.clipboard.writeText(state.activeChat);
        showToast('Address copied!', 'success');
    }
};

// ── Message context menu (right-click or long-press) ─────────────────────────

const ctxMenu = {
    el: null,
    msgId: null,
    msgText: null,
    isSent: false,
};

function initContextMenu() {
    ctxMenu.el = document.getElementById('msgContextMenu');
    if (!ctxMenu.el) return;

    // Emoji reactions
    ctxMenu.el.querySelectorAll('.ctx-emoji').forEach(btn => {
        btn.addEventListener('click', () => {
            if (!ctxMenu.msgId) return;
            addReaction(ctxMenu.msgId, btn.dataset.emoji);
            hideCtxMenu();
        });
    });

    // Copy text
    document.getElementById('ctxCopy').addEventListener('click', () => {
        if (ctxMenu.msgText) {
            navigator.clipboard.writeText(ctxMenu.msgText);
            showToast('Copied!', 'success');
        }
        hideCtxMenu();
    });

    // Delete for me
    document.getElementById('ctxDelete').addEventListener('click', () => {
        if (ctxMenu.msgId) deleteMessage(ctxMenu.msgId, false);
        hideCtxMenu();
    });

    // Delete for both (sent messages only)
    const deleteBothEl = document.getElementById('ctxDeleteBoth');
    if (deleteBothEl) {
        deleteBothEl.addEventListener('click', () => {
            if (ctxMenu.msgId) deleteMessage(ctxMenu.msgId, true);
            hideCtxMenu();
        });
    }

    // Click outside → close
    document.addEventListener('click', (e) => {
        if (ctxMenu.el && !ctxMenu.el.contains(e.target)) hideCtxMenu();
    });
}

function showCtxMenu(msgEl, msgId, msgText, isSent) {
    if (!ctxMenu.el) return;
    ctxMenu.msgId = msgId;
    ctxMenu.msgText = msgText;
    ctxMenu.isSent = !!isSent;

    // Show "Delete for both" only on sent messages
    const deleteBothEl = document.getElementById('ctxDeleteBoth');
    if (deleteBothEl) deleteBothEl.style.display = isSent ? 'flex' : 'none';

    ctxMenu.el.style.display = 'block';

    // Use live getBoundingClientRect — correct even mid-scroll
    const msgRect = msgEl.getBoundingClientRect();
    const menuW = ctxMenu.el.offsetWidth || 170;
    const menuH = ctxMenu.el.offsetHeight || 120;
    const vw = window.innerWidth;
    const vh = window.innerHeight;

    // Show above the message by default, flip below if too close to top
    let top  = msgRect.top - menuH - 6;
    if (top < 8) top = msgRect.bottom + 6;

    // Align to message left, clamp to viewport
    let left = msgRect.left;
    left = Math.max(8, Math.min(left, vw - menuW - 8));

    // Clamp top too
    top = Math.max(8, Math.min(top, vh - menuH - 8));

    ctxMenu.el.style.top  = top  + 'px';
    ctxMenu.el.style.left = left + 'px';
}

function hideCtxMenu() {
    if (ctxMenu.el) ctxMenu.el.style.display = 'none';
    ctxMenu.msgId = null;
    ctxMenu.msgText = null;
}

// Reactions stored in memory + localStorage
const messageReactions = new Map(); // msgId → Map(emoji → count)

function persistReactions() {
    if (!state.wallet) return;
    const obj = {};
    messageReactions.forEach((emojiMap, msgId) => {
        if (emojiMap.size > 0) obj[msgId] = Object.fromEntries(emojiMap);
    });
    try {
        localStorage.setItem(`x1msg-reactions-${state.wallet}`, JSON.stringify(obj));
    } catch (e) { /* quota */ }
}

function restoreReactions(wallet) {
    messageReactions.clear();
    try {
        const raw = localStorage.getItem(`x1msg-reactions-${wallet}`);
        if (!raw) return;
        const obj = JSON.parse(raw);
        Object.entries(obj).forEach(([msgId, emojiMap]) => {
            messageReactions.set(msgId, new Map(
                Object.entries(emojiMap).map(([e, c]) => [e, Number(c)])
            ));
        });
    } catch (e) { /* corrupt data */ }
}

function addReaction(msgId, emoji) {
    if (!messageReactions.has(msgId)) messageReactions.set(msgId, new Map());
    const map = messageReactions.get(msgId);
    map.set(emoji, (map.get(emoji) || 0) + 1);
    renderReactions(msgId);
    persistReactions();
}

function renderReactions(msgId) {
    const msgEl = document.querySelector(`.message[data-msg-id="${msgId}"]`);
    if (!msgEl) return;
    let reactEl = msgEl.querySelector('.message-reactions');
    if (!reactEl) {
        reactEl = document.createElement('div');
        reactEl.className = 'message-reactions';
        msgEl.appendChild(reactEl);
    }
    const map = messageReactions.get(msgId) || new Map();
    reactEl.innerHTML = [...map.entries()]
        .map(([emoji, count]) => `<span class="reaction-badge" onclick="toggleReaction('${msgId}','${emoji}')">${emoji} ${count}</span>`)
        .join('');
}

window.toggleReaction = function(msgId, emoji) {
    const map = messageReactions.get(msgId);
    if (!map) return;
    const cur = map.get(emoji) || 0;
    if (cur <= 1) map.delete(emoji);
    else map.set(emoji, cur - 1);
    renderReactions(msgId);
    persistReactions();
};

function getDeletedMsgKey() {
    return state.wallet ? `x1msg-deleted-${state.wallet}` : null;
}

function loadDeletedIds() {
    const key = getDeletedMsgKey();
    if (!key) return new Set();
    try { return new Set(JSON.parse(localStorage.getItem(key) || '[]')); }
    catch (e) { return new Set(); }
}

function saveDeletedId(msgId) {
    const key = getDeletedMsgKey();
    if (!key) return;
    const ids = loadDeletedIds();
    ids.add(msgId);
    // Keep max 500 deleted IDs to avoid localStorage bloat
    const arr = [...ids].slice(-500);
    try { localStorage.setItem(key, JSON.stringify(arr)); } catch (e) {}
}

function deleteMessage(msgId, forBoth = false) {
    if (!state.activeChat) return;
    const msgs = state.messages.get(state.activeChat);
    if (!msgs) return;

    const msg = msgs.find(m => m.id === msgId);
    const isSender = msg && msg.direction === 'sent';

    // Remove locally immediately for snappy UI
    const idx = msgs.findIndex(m => m.id === msgId);
    if (idx !== -1) msgs.splice(idx, 1);
    saveDeletedId(msgId);
    renderMessages();
    showToast(forBoth ? 'Message deleted for both' : 'Message deleted', 'success');

    // Delete from server only if forBoth and we're the sender
    if (forBoth && isSender && state.wallet) {
        fetch(`${API_BASE}/api/messages/single/${msgId}`, {
            method: 'DELETE',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ senderAddress: state.wallet }),
        }).then(res => {
            if (!res.ok) res.json().then(d => console.warn('[Delete] Server error:', d.error));
        }).catch(e => console.warn('[Delete] Server delete failed:', e.message));
    }
}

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
        // Show first 5 characters only
        textEl.textContent = state.wallet.slice(0, 5);
        if (avatarEl) {
            avatarEl.textContent = state.wallet.slice(0, 2).toUpperCase();
        }
        badgeEl.classList.add('visible');
    } else {
        badgeEl.classList.remove('visible');
    }
}

// ============================================================================
// DELETE CONVERSATION - Modal + two modes
// ============================================================================

window.openDeleteConvModal = function() {
    if (!state.activeChat) return;
    document.getElementById('deleteConvModal').classList.remove('hidden');
};

window.closeDeleteConvModal = function() {
    document.getElementById('deleteConvModal').classList.add('hidden');
};

// Delete for me only — no server call, no signature needed
window.deleteForMe = function() {
    closeDeleteConvModal();
    if (!state.activeChat) return;
    const peer = state.activeChat;
    state.messages.delete(peer);
    const contact = state.contacts.get(peer);
    if (contact) { contact.lastMessage = null; contact.unread = 0; }
    state.activeChat = null;
    updateContactsList();
    renderMessages();
    showToast('Conversation cleared', 'success');
};

// Delete for both — signed server request scoped to this conversation
window.deleteForBoth = async function() {
    closeDeleteConvModal();
    if (!state.wallet || !state.activeChat) return;

    // Re-acquire provider if lost after auto-reconnect
    if (!state.walletProvider) {
        state.walletProvider = window.x1Wallet || window.x1 || window.x1_wallet ||
                               window.backpack || window.phantom?.solana || window.solana;
    }
    if (!state.walletProvider) {
        showToast('Wallet provider missing — please reconnect', 'error');
        return;
    }

    const peer = state.activeChat;

    try {
        const messageText = `X1 Messaging: Delete my message history`;
        const messageBytes = new TextEncoder().encode(messageText);
        showToast('Sign to confirm deletion...', 'info');

        let signatureBytes;
        try {
            const result = await state.walletProvider.signMessage(messageBytes, 'utf8');
            signatureBytes = result.signature || result;
            if (!(signatureBytes instanceof Uint8Array)) {
                signatureBytes = new Uint8Array(Object.values(signatureBytes));
            }
        } catch (e) {
            if (e.message?.includes('User rejected') || e.code === 4001) {
                showToast('Cancelled', 'info');
                return;
            }
            throw e;
        }

        const res = await fetch(`${API_BASE}/api/messages/${encodeURIComponent(state.wallet)}`, {
            method: 'DELETE',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ signature: base58Encode(signatureBytes), peer })
        });

        const data = await res.json().catch(() => ({}));

        if (res.ok) {
            state.messages.delete(peer);
            const contact = state.contacts.get(peer);
            if (contact) { contact.lastMessage = null; contact.unread = 0; }
            state.activeChat = null;
            updateContactsList();
            renderMessages();
            showToast(`Deleted ${data.deleted || 0} messages for both`, 'success');
        } else {
            console.error('[Delete] Server error:', data);
            showToast(`Delete failed: ${data.error || res.status}`, 'error');
        }
    } catch (e) {
        console.error('[Delete] Error:', e);
        showToast(`Delete failed: ${e.message}`, 'error');
    }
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

    // Ensure send button is enabled and textarea is focused for Enter-to-send
    const sendBtn = document.getElementById('sendBtn');
    if (sendBtn) sendBtn.disabled = false;
    const msgInput = document.getElementById('messageInput');
    if (msgInput) msgInput.focus();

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

// ── IPFS E2E File Upload ──────────────────────────────────────────────────────
// Encrypts with the X25519 shared secret (same key as messages).
// Recipient decrypts locally — IPFS sees only ciphertext.

async function uploadFile(file) {
    const progressBar  = document.getElementById('uploadProgress');
    const progressFill = document.getElementById('uploadProgressFill');
    const progressText = document.getElementById('uploadProgressText');
    const onProgress   = ({ pct, msg }) => {
        progressFill.style.width = pct + '%';
        progressText.textContent = msg;
    };

    if (!state.privateKey) {
        showToast('❌ Wallet not connected', 'error');
        throw new Error('Wallet not connected');
    }

    fileState.uploading = true;
    progressBar.classList.add('visible');
    progressFill.style.width = '0%';
    progressFill.style.background = '';

    // ── Bookmarks mode: self-encrypted vault ───────────────────────────────
    if (state.activeChat === 'VAULT') {
        try {
            progressText.textContent = 'Encrypting with your wallet key…';
            const result = await encryptAndUploadBookmark(file, state.privateKey, onProgress);

            // Persist to server
            const res = await fetch(`${API_BASE}/api/bookmarks`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    owner:     state.wallet,
                    cid:       result.cid,
                    filename:  file.name,
                    mime_type: file.type || 'application/octet-stream',
                    file_size: file.size,
                    iv:        result.iv,
                })
            });

            if (res.ok) {
                const saved = await res.json();
                const entry = { id: saved.id, cid: result.cid, filename: file.name, mime_type: file.type || 'application/octet-stream', file_size: file.size, iv: result.iv, timestamp: saved.timestamp || Date.now() };
                state.bookmarks = [entry, ...(state.bookmarks || [])];
                renderBookmarksView();
                updateContactsList();
            }

            fileState.uploading = false;
            progressFill.style.width = '100%';
            progressText.textContent = `✅ Saved to vault`;
            setTimeout(() => progressBar.classList.remove('visible'), 2500);
            return null; // no chat message to send

        } catch (e) {
            fileState.uploading = false;
            progressFill.style.background = '#e53e3e';
            progressText.textContent = `❌ Upload failed: ${e.message}`;
            setTimeout(() => { progressBar.classList.remove('visible'); progressFill.style.background = ''; }, 5000);
            throw e;
        }
    }

    // ── Chat mode: shared E2E file ─────────────────────────────────────────
    const contact = state.contacts.get(state.activeChat);
    const latticeSecret = state.latticeSessions?.get(state.activeChat);
    
    if (!contact?.publicKey && !latticeSecret) {
        fileState.uploading = false;
        progressBar.classList.remove('visible');
        showToast('❌ No encryption key found. Complete a handshake first.', 'error');
        throw new Error('No encryption key found');
    }

    try {
        progressText.textContent = 'Starting upload…';
        let attachment;
        
        if (contact?.publicKey) {
            // X25519 ECDH (backward compatible)
            attachment = await encryptAndUpload(file, state.privateKey, contact.publicKey, onProgress);
        } else {
            // Lattice session key (post-quantum)
            attachment = await encryptAndUploadLattice(file, latticeSecret, onProgress);
        }

        // Register with shared-files API so recipient sees it via SSE
        const pda = handshakePDA(state.wallet, state.activeChat, 1);
        fetch(`${API_BASE}/api/files`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                cid:            attachment.cid,
                filename:       file.name,
                senderWallet:   state.wallet,
                recipientWallet: state.activeChat,
                handshakePda:   pda,
                kemVariant:     1,
                fileSize:       file.size,
                mimeType:       file.type || 'application/octet-stream',
            })
        }).catch(() => {}); // fire-and-forget — message already has the CID

        fileState.uploading = false;
        progressFill.style.width = '100%';
        progressText.textContent = `✅ Uploaded — CID: ${attachment.cid}`;
        setTimeout(() => progressBar.classList.remove('visible'), 3000);
        return attachment; // xchat-file-v1 payload embedded in message

    } catch (e) {
        fileState.uploading = false;
        progressFill.style.background = '#e53e3e';
        progressText.textContent = `❌ Upload failed: ${e.message}`;
        console.error('[Upload] ❌ Failed:', e);
        setTimeout(() => { progressBar.classList.remove('visible'); progressFill.style.background = ''; }, 5000);
        throw e;
    }
}

function isImageMimeType(mimeType) {
    return mimeType && mimeType.startsWith('image/');
}

function renderFileAttachment(fileData, direction, contactAddress) {
    // Handle both old local-file shape and new xchat-file-v1 IPFS shape
    const isIPFS = isFileAttachment(fileData);
    const name   = isIPFS ? fileData.name : (fileData.originalName || 'file');
    const mime   = isIPFS ? fileData.mime : (fileData.mimeType || '');
    const size   = isIPFS ? fileData.size : (fileData.size || 0);
    const cid    = isIPFS ? fileData.cid  : null;

    // Legacy local files still use the old URL
    const fileUrl = isIPFS ? null : `${API_BASE}/api/files/${fileData.fileId}`;

    // Legacy local image preview (non-IPFS only — IPFS images need decrypt first)
    if (!isIPFS && isImageMimeType(mime)) {
        return `
            <a href="${fileUrl}" target="_blank" rel="noopener">
                <img src="${fileUrl}" alt="${escapeHtml(name)}" class="message-file-image" 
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
                        <div class="message-file-name">${escapeHtml(name)}</div>
                        <div class="message-file-size">${formatFileSize(size)}</div>
                    </div>
                </div>
            </a>
        `;
    }

    // ── IPFS E2E encrypted file ──────────────────────────────────────────────
    if (isIPFS) {
        const attachId = 'ipfs-' + cid.slice(0, 8);

        const isVideo = mime && mime.startsWith('video/');
        const isImg   = mime && mime.startsWith('image/');
        const isAudio = mime && mime.startsWith('audio/');
        const isPDF   = mime === 'application/pdf';
        const typeLabel = isVideo ? '🎬 video' : isImg ? '🖼 image' : isAudio ? '🎵 audio' : isPDF ? '📄 PDF' : '📎 file';

        const fileIconSvg = isVideo
            ? `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                <rect x="2" y="7" width="15" height="10" rx="2" ry="2"/>
                <path d="M17 9l5-3v12l-5-3V9z"/>
               </svg>`
            : isImg
            ? `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                <rect x="3" y="3" width="18" height="18" rx="2" ry="2"/>
                <circle cx="8.5" cy="8.5" r="1.5"/>
                <path d="M21 15l-5-5L5 21"/>
               </svg>`
            : isAudio
            ? `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                <path d="M9 18V5l12-2v13"/><circle cx="6" cy="18" r="3"/><circle cx="18" cy="16" r="3"/>
               </svg>`
            : `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                <path d="M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8z"/>
                <path d="M14 2v6h6"/>
               </svg>`;

        // Shared decrypt helper — returns {bytes, name, mime}
        async function decryptIPFSFile() {
            const contact = state.contacts.get(contactAddress || state.activeChat);
            const latticeSecret = state.latticeSessions?.get(contactAddress || state.activeChat);
            if (!contact?.publicKey && !latticeSecret) throw new Error('No encryption key available');
            if (fileData.kem && latticeSecret) {
                return fetchAndDecryptLattice(fileData, latticeSecret, () => {});
            } else if (contact?.publicKey) {
                return fetchAndDecrypt(fileData, state.privateKey, contact.publicKey, () => {});
            }
            throw new Error('No decryption key available');
        }

        // For images & videos: auto-decrypt and render inline
        if (isImg || isVideo) {
            setTimeout(() => {
                const container = document.getElementById(attachId);
                if (!container) return;
                const mediaEl = container.querySelector('.ipfs-inline-media');
                const spinner = container.querySelector('.ipfs-img-spinner');
                const dlBtn = container.querySelector('.ipfs-dl-btn');
                decryptIPFSFile().then(({ bytes, name: n, mime: m }) => {
                    const blob = new Blob([bytes], { type: m || mime });
                    const url = URL.createObjectURL(blob);
                    mediaEl.src = url;
                    mediaEl.style.display = 'block';
                    if (spinner) spinner.style.display = 'none';
                    if (dlBtn) dlBtn.onclick = () => downloadFile(bytes, n, m);
                }).catch(e => {
                    if (spinner) spinner.textContent = '⚠ Decrypt failed';
                    console.error('[IPFS media]', e);
                });
            }, 0);

            const mediaTag = isVideo
                ? `<video class="ipfs-inline-media ipfs-inline-video" style="display:none;" controls playsinline></video>`
                : `<img class="ipfs-inline-media message-file-image" style="display:none;" alt="${escapeHtml(name)}">`;

            return `
                <div id="${attachId}" class="ipfs-img-wrapper">
                    <div class="ipfs-img-spinner">🔐 Decrypting…</div>
                    ${mediaTag}
                    <div class="ipfs-img-meta">
                        <span>${escapeHtml(name)} · ${formatFileSize(size)} · ${typeLabel} · 🔐 E2E · IPFS</span>
                        <button class="ipfs-dl-btn" title="Save to downloads">⬇</button>
                    </div>
                </div>
            `;
        }

        // For non-images: click-to-download tile (same as before)
        setTimeout(() => {
            const el = document.getElementById(attachId);
            if (!el) return;
            el.addEventListener('click', async () => {
                el.style.opacity = '0.6';
                el.title = 'Decrypting…';
                try {
                    const { bytes, name: n, mime: m } = await decryptIPFSFile();
                    downloadFile(bytes, n, m);
                    el.style.opacity = '1';
                    el.title = 'Downloaded ✓';
                    const sizeEl = el.querySelector('.message-file-size');
                    if (sizeEl) sizeEl.textContent = '✓ Saved to downloads';
                } catch (e) {
                    showToast('Decrypt failed: ' + e.message, 'error');
                    el.style.opacity = '1';
                    el.title = 'Decrypt failed';
                }
            });
        }, 0);

        return `
            <div id="${attachId}" class="message-file" style="cursor:pointer;" title="Click to decrypt & download">
                <div class="message-file-icon">${fileIconSvg}</div>
                <div class="message-file-info">
                    <div class="message-file-name">${escapeHtml(name)}</div>
                    <div class="message-file-size">${formatFileSize(size)} · ${typeLabel} · 🔐 E2E · IPFS</div>
                </div>
            </div>
        `;
    }

    // ── Legacy local file (server no longer stores files) ───────────────────
    return `
        <div class="message-file" style="opacity:0.5;cursor:default;" title="This file was stored locally and is no longer available">
            <div class="message-file-icon">
                <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <path d="M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8z"/>
                    <path d="M14 2v6h6M16 13H8M16 17H8M10 9H8"/>
                </svg>
            </div>
            <div class="message-file-info">
                <div class="message-file-name">${escapeHtml(name)}</div>
                <div class="message-file-size">${formatFileSize(size)} · unavailable (pre-IPFS)</div>
            </div>
        </div>
    `;
}

// ============================================================================
// SEND MESSAGE
// ============================================================================

window.sendMessage = async function() {
    const input = document.getElementById('messageInput');
    let content = input.value.trim();
    const hasFile = fileState.selectedFile !== null;

    console.log('[send] content:', JSON.stringify(content), '| hasFile:', hasFile, '| fileObj:', fileState.selectedFile?.name ?? 'NULL');
    if (!content && !hasFile) { console.log('[send] BLOCKED — no content, no file'); return; }
    if (!state.activeChat) return;

    // ── Bookmarks: upload only, no message ──
    if (state.activeChat === 'VAULT') {
        if (hasFile) {
            try { await uploadFile(fileState.selectedFile); } catch(e) {}
            clearFileSelection();
        }
        if (input) input.value = '';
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
                // uploadFile returns a xchat-file-v1 IPFS attachment payload
                fileData = await uploadFile(fileState.selectedFile);
                clearFileSelection();
            } catch (e) {
                showToast('File upload failed', 'error');
                return;
            }
        }

        // Build message content
        // xchat-file-v1 payloads are self-describing; text is plain string for BC
        let messagePayload = {};
        if (fileData) {
            messagePayload.file = fileData;   // { type:'xchat-file-v1', cid, name, mime, size, iv }
        }
        if (content) {
            messagePayload.text = content;
        }

        // Privacy-preserving link preview: fetch OG at send-time, embed encrypted.
        // Receiver gets the card instantly with zero extra network requests.
        // Server only ever sees ciphertext — never the URL or OG data.
        if (content) {
            const urlMatch = content.match(/https?:\/\/[^\s]+/);
            if (urlMatch) {
                try {
                    const og = await fetchOGForSend(urlMatch[0]);
                    if (og.title || og.image) {
                        messagePayload.og = og;
                        // Force JSON payload when OG data is present
                        if (!messagePayload.text) messagePayload.text = content;
                    }
                } catch (_) { /* non-fatal — send without preview */ }
            }
        }

        // Backward-compat: pure text stays as plain string, not JSON
        // Use JSON when fileData or og preview is present
        const finalContent = (fileData || messagePayload.og) ? JSON.stringify(messagePayload) : content;
        // Post-quantum: wrap inner payload with ML-KEM-768 if session exists
        let _pqContent = finalContent;
        const _lSecret = state.latticeSessions?.get(state.activeChat);
        if (_lSecret) {
            try {
                const { iv, ct } = await _latticeEncrypt(_lSecret, new TextEncoder().encode(finalContent));
                _pqContent = LATTICE_MSG_PREFIX + _b2hex(iv) + ':' + _b2hex(ct);
            } catch(_le) { console.warn('[Lattice] Encrypt failed, using X25519 only'); }
        }
        const plaintext = new TextEncoder().encode(_pqContent);

        if (plaintext.length > STREAM_CHUNK_SIZE) {
            const streamId = generateStreamId();
            const chunks = chunkBytes(plaintext, STREAM_CHUNK_SIZE);
            const total = chunks.length;

            for (let i = 0; i < chunks.length; i++) {
                const { nonce, ciphertext } = encrypt(contact.sessionKey, chunks[i]);
                const isFinal = i === chunks.length - 1;

                await sendMessageToServer(
                    state.wallet,
                    state.activeChat,
                    base58Encode(nonce),
                    base58Encode(ciphertext),
                    {
                        stream_id: streamId,
                        chunk_index: i,
                        chunk_total: total,
                        is_final: isFinal,
                    }
                );
            }

            // Show full message locally
            const message = {
                id: `stream-${streamId}`,
                from: state.wallet,
                to: state.activeChat,
                content,
                timestamp: Date.now(),
                direction: 'sent',
                stream_id: streamId,
            };
            addMessageToChat(state.activeChat, message);
            contact.lastMessage = message;

            input.value = '';
            input.style.height = 'auto';
            updateContactsList();
            renderMessages();
            return;
        }

        // Double-ratchet: advance send chain for forward secrecy
        const ratchet = getOrInitRatchet(state.activeChat);
        let encKey, msgN;
        if (ratchet) {
            const { messageKey, nextChain } = ratchetSend(ratchet.sendChain);
            encKey = messageKey;
            msgN = ratchet.sendN;
            ratchet.sendChain = nextChain;
            ratchet.sendN++;
        } else {
            encKey = contact.sessionKey;
            msgN = null;
        }
        const { nonce, ciphertext } = encrypt(encKey, plaintext);
        // Sign the ciphertext bytes for message authentication
        const sigBytes = signCiphertext(ciphertext);

        const messageId = await sendMessageToServer(
            state.wallet,
            state.activeChat,
            base58Encode(nonce),
            base58Encode(ciphertext),
            null,
            sigBytes ? base58Encode(sigBytes) : null,
            msgN
        );

        if (!messageId) {
            showToast('Failed to send', 'error');
            return;
        }

        const message = {
            id: messageId,  // Use server-generated ID for read receipt matching
            from: state.wallet,
            to: state.activeChat,
            content: finalContent,
            timestamp: Date.now(),
            direction: 'sent',
            file: fileData,  // Include file data for rendering
            text: content,   // Include original text
        };

        addMessageToChat(state.activeChat, message);
        contact.lastMessage = { ...message, content: content || (fileData ? `📎 ${fileData.name || fileData.originalName || 'file'}` : '') };

        input.value = '';
        input.style.height = 'auto';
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

// Wire send button via mousedown (prevents blur-before-send race)
// Also removes the onclick attr to avoid double-fire
document.addEventListener('DOMContentLoaded', () => {
    const btn = document.getElementById('sendBtn');
    if (btn) {
        btn.removeAttribute('onclick');
        btn.addEventListener('mousedown', (e) => {
            e.preventDefault();
            console.log('[sendBtn] mousedown — fileState:', fileState.selectedFile?.name ?? 'NULL', '| content:', document.getElementById('messageInput')?.value?.trim() || '(empty)');
            sendMessage();
        });
    }
});


// Auto-resize textarea — show scrollbar only when multiline
document.addEventListener('DOMContentLoaded', () => {
    const textarea = document.getElementById('messageInput');
    if (textarea) {
        const resize = function() {
            this.style.height = 'auto';
            const newHeight = Math.min(this.scrollHeight, 120);
            this.style.height = newHeight + 'px';
            // Show scrollbar only when content exceeds max-height
            this.style.overflowY = this.scrollHeight > 120 ? 'auto' : 'hidden';
        };
        textarea.addEventListener('input', resize);
        // Also handle paste
        textarea.addEventListener('paste', function() {
            setTimeout(() => resize.call(this), 0);
        });
    }
});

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

        // If a different wallet was already active, save its context before switching
        if (state.wallet && state.wallet !== walletAddress) {
            saveWalletState(state.wallet);
            disconnectSSE();
        }

        state.wallet = walletAddress;
        state.walletProvider = provider;
        localStorage.setItem('x1msg-wallet', walletAddress);

        // Restore this wallet's context (or initialise a clean slate)
        loadWalletState(walletAddress);
        loadReadMessages();

        // Check for cached signature
        const cacheKey = `x1msg-sig-${walletAddress}`;
        let signatureBytes = null;
        const cached = localStorage.getItem(cacheKey);

        if (cached) {
            signatureBytes = base58Decode(cached);
        } else {
            // Update overlay to show wallet connected, needs signature
            updateConnectOverlay('sign', walletAddress);

            const message = new TextEncoder().encode(SIGN_MESSAGE);
            const { signature } = await provider.signMessage(message, 'utf8');
            // X1 Wallet may return base64 string or Uint8Array - normalize to Uint8Array
            if (typeof signature === 'string') {
                signatureBytes = Uint8Array.from(atob(signature), c => c.charCodeAt(0));
            } else {
                signatureBytes = signature;
            }
            localStorage.setItem(cacheKey, base58Encode(signatureBytes));
            // Wait for wallet popup to fully close before next signature request
            await new Promise(r => setTimeout(r, 500));
        }

        const keyPair = deriveX25519KeyPair(signatureBytes);
        state.privateKey = keyPair.privateKey;
        state.publicKey = keyPair.publicKey;
        state.sigPrivKey = keyPair.sigPrivKey;
        state.sigPubKey = keyPair.sigPubKey;

        showToast('Registering encryption key...', 'info');
        const registered = await registerPublicKey(walletAddress, keyPair.publicKey, provider, signatureBytes, keyPair.sigPubKey);
        if (!registered) {
            // Clean up partial state
            state.wallet = null;
            state.walletProvider = null;
            state.privateKey = null;
            state.publicKey = null;
            state.sigPrivKey = null;
            state.sigPubKey  = null;
            state.ratchets.clear();
            state.peerSigKeys.clear();
            localStorage.removeItem('x1msg-wallet');
            localStorage.removeItem(cacheKey);
            // Don't show error toast - registerPublicKey handles it for user rejection
            return;
        }

        document.getElementById('connectOverlay').classList.add('hidden');
        document.getElementById('disconnectBtn')?.classList.remove('hidden');
        updateWalletDisplay();
        restoreReactions(walletAddress);  // Restore after wallet fully confirmed
        connectSSE();
        showToast('Connected!', 'success');
        registerKemKey(state.wallet).catch(()=>{});
        checkPendingHandshakes().catch(()=>{});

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
            // Clean up partial state if wallet was set
            if (state.wallet && !state.privateKey) {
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

window.disconnectWallet = function() {
    // Save current wallet's context before tearing down
    if (state.wallet) {
        saveWalletState(state.wallet);
    }

    // Disconnect SSE
    disconnectSSE();

    // Clear active session state (context is preserved in walletStates)
    state.wallet = null;
    state.walletProvider = null;
    state.privateKey = null;
    state.publicKey = null;
    state.contacts.clear();
    state.messages.clear();
    state.activeChat = null;
    state.seenMessageIds.clear();
    state.historyLoaded = false;
    state.pendingContacts.clear();
    state.lastSyncTimestamp = 0;
    state.readMessageIds.clear();
    state.incomingStreams.clear();
    messageReactions.clear();

    // Clear localStorage
    const cachedWallet = localStorage.getItem('x1msg-wallet');
    if (cachedWallet) {
        localStorage.removeItem('x1msg-wallet');
        localStorage.removeItem(`x1msg-sig-${cachedWallet}`);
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
    const cachedSig = localStorage.getItem(cacheKey);
    if (!cachedSig) return;

    try {
        const signatureBytes = base58Decode(cachedSig);
        const keyPair = deriveX25519KeyPair(signatureBytes);

        const serverKey = await lookupPublicKey(cachedWallet);
        if (!serverKey) {
            localStorage.removeItem('x1msg-wallet');
            return;
        }

        const ourKeyB58 = base58Encode(keyPair.publicKey);
        const serverKeyB58 = base58Encode(serverKey);
        if (ourKeyB58 !== serverKeyB58) {
            localStorage.removeItem('x1msg-wallet');
            return;
        }

        state.wallet = cachedWallet;
        state.privateKey = keyPair.privateKey;
        state.publicKey = keyPair.publicKey;
        state.walletProvider = window.x1Wallet || window.x1 || window.x1_wallet || window.backpack ||
                               window.phantom?.solana || window.solana;

        // Restore any previously saved context for this wallet
        loadWalletState(cachedWallet);
        restoreReactions(cachedWallet);
        loadReadMessages();

        document.getElementById('connectOverlay').classList.add('hidden');
        document.getElementById('disconnectBtn')?.classList.remove('hidden');
        updateWalletDisplay();
        connectSSE();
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
    initContextMenu();     // Message right-click menu + emoji reactions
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

// LATTICE (ML-KEM-768) — POST-QUANTUM KEY EXCHANGE
// ============================================================================
// Wired into the existing xChat flow:
//   1. On connect — generate ML-KEM keypair, register KEM public key with server
//   2. On new chat — if peer has a KEM key, auto-initiate handshake
//   3. SSE — handle incoming handshake_request / completed / acknowledged events
//   4. On send — if lattice session active, encrypt with lattice key (AES-256-GCM)
//   5. On receive — if LATTICE_MSG prefix, decrypt with lattice key
// ============================================================================

const LATTICE_MSG_PREFIX = 'LATTICE_MSG:';
const LATTICE_FILE_PREFIX = 'LATTICE_FILE:';

// Extend state with lattice fields
Object.assign(state, {
    kemPrivateKey:    null,   // Uint8Array — ML-KEM-768 secret key (stays in memory)
    kemPublicKey:     null,   // Uint8Array — ML-KEM-768 public key (registered with server)
    latticeSessions:  new Map(), // address → Uint8Array(32) shared secret
    pendingHandshakes: new Map(), // handshakeId → { address, kemSecretKey }
});

// --------------------------------------------------------------------------
// KEM Crypto helpers (pure JS, same @noble/post-quantum used in lattice.ts)
// --------------------------------------------------------------------------

async function loadMlKem() {
    // Lazy-load @noble/post-quantum from CDN (or bundled)
    if (window._mlKem768) return window._mlKem768;
    // In the webapp we import it as a module script from the build
    // Fall back to dynamic import if running unbundled
    try {
        const mod = await import('https://esm.sh/@noble/post-quantum@0.2.0/ml-kem.js');
        window._mlKem768 = mod.ml_kem768;
        return window._mlKem768;
    } catch {
        console.warn('[Lattice] @noble/post-quantum not available — falling back to X25519 only');
        return null;
    }
}

async function latticeGenerateKeypair() {
    const mlKem = await loadMlKem();
    if (!mlKem) return null;
    return mlKem.keygen(); // { publicKey: Uint8Array(1184), secretKey: Uint8Array(2400) }
}

async function latticeEncapsulate(theirPublicKey) {
    const mlKem = await loadMlKem();
    if (!mlKem) return null;
    return mlKem.encapsulate(theirPublicKey); // { cipherText: Uint8Array(1088), sharedSecret: Uint8Array(32) }
}

async function latticeDecapsulate(ciphertext, ourSecretKey) {
    const mlKem = await loadMlKem();
    if (!mlKem) return null;
    return mlKem.decapsulate(ciphertext, ourSecretKey); // Uint8Array(32)
}

function bytesToHexStr(bytes) {
    return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}
function hexStrToBytes(hex) {
    const arr = new Uint8Array(hex.length / 2);
    for (let i = 0; i < arr.length; i++) arr[i] = parseInt(hex.slice(i*2, i*2+2), 16);
    return arr;
}

// AES-256-GCM via Web Crypto — for lattice-encrypted messages
async function latticeEncrypt(sharedSecret, plaintext) {
    const key = await crypto.subtle.importKey('raw', sharedSecret, { name: 'AES-GCM' }, false, ['encrypt']);
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, key, plaintext);
    return { nonce, ciphertext: new Uint8Array(ct) };
}

async function latticeDecrypt(sharedSecret, nonce, ciphertext) {
    const key = await crypto.subtle.importKey('raw', sharedSecret, { name: 'AES-GCM' }, false, ['decrypt']);
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce }, key, ciphertext));
}

// --------------------------------------------------------------------------
// Register KEM public key on connect
// --------------------------------------------------------------------------

async function registerKemKey(walletAddress) {
    const kp = await latticeGenerateKeypair();
    if (!kp) return; // noble/pq not available

    state.kemPrivateKey = kp.secretKey;
    state.kemPublicKey  = kp.publicKey;
    const kemPublicKeyHex = bytesToHexStr(kp.publicKey);

    // Cache in localStorage so we survive page refresh (only pub key, never secret)
    localStorage.setItem(`x1msg-kem-pub-${walletAddress}`, kemPublicKeyHex);

    try {
        await fetch(`${API_BASE}/api/lattice/keys`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ address: walletAddress, kemPublicKey: kemPublicKeyHex }),
        });
        console.log('[Lattice] KEM public key registered');
    } catch (e) {
        console.warn('[Lattice] KEM registration failed:', e.message);
    }
}

// --------------------------------------------------------------------------
// Initiate handshake with a new peer (called from startNewChat / selectChat)
// --------------------------------------------------------------------------

async function initiateLatticeHandshake(peerAddress) {
    if (!state.kemPublicKey || !state.wallet) return;
    if (state.latticeSessions.has(peerAddress)) return; // already have a session

    // Check if peer has a KEM public key
    try {
        const res = await fetch(`${API_BASE}/api/lattice/keys/${encodeURIComponent(peerAddress)}`);
        if (!res.ok) return; // peer not registered for lattice — use X25519 only
    } catch { return; }

    // Fetch responder KEM key, encapsulate, post correct handshake payload
    try {
        const kemRes = await fetch(`${API_BASE}/api/lattice/keys/${encodeURIComponent(peerAddress)}`);
        if (!kemRes.ok) return;
        const { kemPublicKey: responderKemHex } = await kemRes.json();
        const responderKemPub = hexStrToBytes(responderKemHex);
        const { ciphertext: encCT, sharedSecret } = await mlkem768.encapsulate(responderKemPub);
        const handshakeId = Date.now().toString(36) + Math.random().toString(36).slice(2);
        const res = await fetch(`${API_BASE}/api/lattice/handshake/initiate`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                id:              handshakeId,
                initiator:       state.wallet,
                responder:       peerAddress,
                encapsulatedKey: bytesToHexStr(encCT),
            }),
        });
        if (!res.ok) { console.warn('[Lattice] Initiate rejected:', await res.text()); return; }
        state.latticeSessions.set(peerAddress, sharedSecret);
        state.pendingHandshakes.set(handshakeId, { address: peerAddress, sharedSecret });
        console.log(`[Lattice] Handshake initiated with ${peerAddress.slice(0,8)} (id=${handshakeId})`);
    } catch (e) {
        console.warn('[Lattice] Initiate failed:', e.message);
    }
}

// --------------------------------------------------------------------------
// Respond to an incoming handshake request
// --------------------------------------------------------------------------

async function respondToLatticeHandshake(handshakeId, initiatorAddress, kemPublicKeyHex) {
    if (!state.wallet) return;

    try {
        const theirPublicKey = hexStrToBytes(kemPublicKeyHex);
        const result = await latticeEncapsulate(theirPublicKey);
        if (!result) return;

        const { cipherText, sharedSecret } = result;

        // Post ciphertext to server
        await fetch(`${API_BASE}/api/lattice/handshake/${handshakeId}/respond`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ responder: state.wallet, ciphertext: bytesToHexStr(cipherText) }),
        });

        // We now have our shared secret
        state.latticeSessions.set(initiatorAddress, sharedSecret);
        console.log(`[Lattice] ✅ Session established with ${initiatorAddress.slice(0,8)}`);
        updateChatSecurityBadge(initiatorAddress);
        showToast(`🔐 Quantum-safe session with ${initiatorAddress.slice(0,6)}...`, 'success');
    } catch (e) {
        console.warn('[Lattice] Respond failed:', e.message);
    }
}

// --------------------------------------------------------------------------
// Finalize: initiator fetches ciphertext and derives shared secret
// --------------------------------------------------------------------------

async function finalizeLatticeHandshake(handshakeId) {
    const pending = state.pendingHandshakes.get(handshakeId);
    if (!pending || !pending.kemSecretKey) return;

    try {
        const res = await fetch(`${API_BASE}/api/lattice/handshake/${handshakeId}`);
        const hs = await res.json();
        if (hs.status !== 'completed' || !hs.ciphertext) return;

        const ciphertext    = hexStrToBytes(hs.ciphertext);
        const sharedSecret  = await latticeDecapsulate(ciphertext, pending.kemSecretKey);
        if (!sharedSecret) return;

        state.latticeSessions.set(pending.address, sharedSecret);
        state.pendingHandshakes.delete(handshakeId);

        // Acknowledge on server
        await fetch(`${API_BASE}/api/lattice/handshake/${handshakeId}/acknowledge`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ initiator: state.wallet }),
        });

        console.log(`[Lattice] ✅ Session finalized with ${pending.address.slice(0,8)}`);
        updateChatSecurityBadge(pending.address);
        showToast(`🔐 Quantum-safe session with ${pending.address.slice(0,6)}...`, 'success');
    } catch (e) {
        console.warn('[Lattice] Finalize failed:', e.message);
    }
}

// --------------------------------------------------------------------------
// Check for pending handshakes on reconnect
// --------------------------------------------------------------------------

async function checkPendingHandshakes() {
    if (!state.wallet) return;
    try {
        const res = await fetch(`${API_BASE}/api/lattice/handshake/pending/${encodeURIComponent(state.wallet)}`);
        const data = await res.json();
        const pending = Array.isArray(data) ? data : (data.handshakes || []);
        for (const hs of pending) {
            await respondToLatticeHandshake(hs.id, hs.initiator, hs.kemPublicKey);
        }
    } catch (e) {
        console.warn('[Lattice] Pending check failed:', e.message);
    }
}

// --------------------------------------------------------------------------
// UI — security badge on chat header
// --------------------------------------------------------------------------

function updateChatSecurityBadge(address) {
    if (state.activeChat !== address) return;
    const chatStatus = document.getElementById('chatStatus');
    if (!chatStatus) return;
    if (state.latticeSessions.has(address)) {
        chatStatus.innerHTML = '🔐 Post-quantum encrypted (ML-KEM-768)';
        chatStatus.style.color = '#4ade80';
    } else {
        chatStatus.textContent = 'End-to-end encrypted';
        chatStatus.style.color = '';
    }
}

// --------------------------------------------------------------------------
// Lattice-aware send: encrypt with lattice key if session exists
// --------------------------------------------------------------------------

const _originalSendMessage = window.sendMessage;
window.sendMessage = async function() {
    const input = document.getElementById('messageInput');
    const content = input?.value?.trim();
    const hasFile = fileState.selectedFile !== null;

    // If no content at all, bail (file-only is handled by _originalSendMessage)
    if (!content && !hasFile) return;
    if (!state.activeChat) return;

    // If there's a file (with or without text), always delegate to original path
    // which handles file upload + optional text message together
    if (hasFile) return _originalSendMessage();

    const latticeSecret = state.latticeSessions.get(state.activeChat);
    if (!latticeSecret) {
        // No lattice session — use original X25519 path
        return _originalSendMessage();
    }

    const contact = state.contacts.get(state.activeChat);
    if (!contact) { showToast('Contact not found', 'error'); return; }

    try {
        const plaintext = new TextEncoder().encode(content);
        const { nonce, ciphertext } = await latticeEncrypt(latticeSecret, plaintext);

        // Wire format: LATTICE_MSG:<nonce_hex>:<ciphertext_hex>
        const payload = LATTICE_MSG_PREFIX + bytesToHexStr(nonce) + ':' + bytesToHexStr(ciphertext);

        // Re-encrypt the lattice payload with X25519 so the server sees only opaque bytes
        // (dual-layer: quantum-resistant inner, X25519 outer for transport)
        const outerBytes = new TextEncoder().encode(payload);
        const { nonce: outerNonce, ciphertext: outerCt } = encrypt(contact.sessionKey, outerBytes);

        const messageId = await sendMessageToServer(
            state.wallet, state.activeChat,
            base58Encode(outerNonce), base58Encode(outerCt)
        );
        if (!messageId) { showToast('Failed to send', 'error'); return; }

        const message = {
            id: messageId, from: state.wallet, to: state.activeChat,
            content, timestamp: Date.now(), direction: 'sent',
        };
        addMessageToChat(state.activeChat, message);
        contact.lastMessage = message;
        input.value = '';
        input.style.height = 'auto';
        updateContactsList();
        renderMessages();
    } catch (e) {
        console.error('[Lattice] Send failed:', e);
        showToast('Send failed', 'error');
    }
};

// --------------------------------------------------------------------------
// Lattice-aware receive: detect and unwrap LATTICE_MSG prefix
// --------------------------------------------------------------------------

const _originalProcessIncoming = processIncomingMessage;
window._latticeProcessIncoming = async function(msg) {
    const result = await _originalProcessIncoming(msg);
    if (!result) return result;

    if (!result.content.startsWith(LATTICE_MSG_PREFIX)) return result;

    // Inner content is lattice-encrypted — unwrap
    const latticeSecret = state.latticeSessions.get(result.contactAddress);
    if (!latticeSecret) {
        result.content = '[Encrypted — no lattice session yet]';
        return result;
    }

    try {
        const inner = result.content.slice(LATTICE_MSG_PREFIX.length);
        const [nonceHex, ctHex] = inner.split(':');
        const plaintext = await latticeDecrypt(latticeSecret, hexStrToBytes(nonceHex), hexStrToBytes(ctHex));
        result.content = new TextDecoder().decode(plaintext);
    } catch (e) {
        result.content = '[Lattice decrypt failed]';
    }
    return result;
};

// --------------------------------------------------------------------------
// SSE: handle lattice handshake events
// --------------------------------------------------------------------------

const _handleLatticeSSEEvent = async (data) => {
    if (data.type === 'lattice_handshake_request') {
        // Someone wants to establish a quantum-safe session with us
        const hs = await fetch(`${API_BASE}/api/lattice/handshake/${data.handshakeId}`)
            .then(r => r.json()).catch(() => null);
        if (hs) await respondToLatticeHandshake(data.handshakeId, hs.initiator, hs.kemPublicKey);

    } else if (data.type === 'lattice_handshake_completed') {
        // Our handshake was responded to — finalize
        await finalizeLatticeHandshake(data.handshakeId);

    } else if (data.type === 'lattice_handshake_acknowledged') {
        // Both sides confirmed — update badge if in this chat
        const pending = state.pendingHandshakes.get(data.handshakeId);
        if (pending) updateChatSecurityBadge(pending.address);
    }
};

// Patch connectSSE's eventSource.onmessage to route lattice events
const _originalConnectSSE = connectSSE;
window.connectSSE = connectSSE = function() {
    _originalConnectSSE();
    if (!state.sseConnection) return;
    const origOnMessage = state.sseConnection.onmessage;
    state.sseConnection.onmessage = async (event) => {
        const data = JSON.parse(event.data);
        if (data.type?.startsWith('lattice_')) {
            await _handleLatticeSSEEvent(data);
        } else {
            await origOnMessage(event);
        }
    };
};

// --------------------------------------------------------------------------
// Patch selectChat to trigger handshake when opening a conversation
// --------------------------------------------------------------------------

const _originalSelectChat = window.selectChat;

function _updateLatticeUI(address) {
    try {
        const hasLattice = address && state.latticeSessions && state.latticeSessions.has(address);
        // Update any lattice/PQ indicator in the chat header if present
        const indicator = document.getElementById('latticeIndicator');
        if (indicator) {
            indicator.title = hasLattice ? 'Post-quantum encrypted' : 'Standard E2E encrypted';
            indicator.classList.toggle('pq-active', !!hasLattice);
        }
    } catch (e) {
        // UI element may not exist — safe to ignore
    }
}

window.selectChat = async function(address) {
    _originalSelectChat(address);
    updateChatSecurityBadge(address);
    // Kick off handshake in background if we don't have a session yet
    if (!state.latticeSessions.has(address)) {
        initiateLatticeHandshake(address).catch(() => {});
    }
};

// --------------------------------------------------------------------------
// Patch connectWallet to register KEM key and check pending handshakes
// --------------------------------------------------------------------------

const _originalConnectWallet = window.connectWallet;
window.connectWallet = async function() {
    await _originalConnectWallet();
    if (state.wallet) {
        await registerKemKey(state.wallet);
        await checkPendingHandshakes();
    }
};

console.log('[Lattice] ML-KEM-768 post-quantum layer loaded');


// Debug
window.chatState = state;
