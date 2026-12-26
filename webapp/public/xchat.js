// xChat PQ — Post-Quantum Encrypted Chat
// ML-KEM-768 key exchange, fresh per-message key material, no server key storage.

import {
    deriveIdentity, deriveContactId, derivePdaSeed, derivePasskeySeed,
    deriveStorageKey, encryptForStorage, decryptFromStorage, computeKeyHash,
    xchatEncapsulate, xchatDecapsulate,
    computeMatchTag, tagsEqual,
    encryptPayload, decryptPayload,
    saveIdentityToSession, loadIdentityFromSession, clearXChatPQSession,
    signContent, verifyContent,
    deriveMlDsaKeypair, clearMlDsaCache, signContentPQ, verifyContentHybrid, mlDsaKeyHash,
    signAuthChallengePQ, signRegistrationPQ,
    MLDSA_PUBKEY_LEN,
    derivePaymentKey, encryptReceipt, decryptReceipt, signReceipt, signReceiptPQ, signRaw, verifyRaw, signRawPQ, verifyRawPQ, signRequestPQ, signManifestHybrid, manifestCanonical, verifyRequestPQ,
    deriveStealthAddressV2, claimStealthAddress, claimStealthAddressV2,
    deriveConvKeyV2, deriveArchiveFeePayerSeed, deriveArchiveAuthSeed, deriveCoreIdentityFeePayerSeed,
    buildAuthChallengeDigest,
    b64encode, b64decode, b58encode, b58decode,
    IDENTITY_MSG, KEM_VARIANT,
    callKemKeygen, deriveCallMediaKeys, CALL_KEX_PUB_LEN, CALL_KEX_CT_LEN,
} from './xchat-pq-crypto.js?v=20261227a';
import { hkdf }   from '@noble/hashes/hkdf';
import { sha256 as sha256Hash } from '@noble/hashes/sha256';
import { anchorIdentity, lookupIdentityAnchor, deriveIdentityPDA,
         lookupRelayByDomain, resolveX1Name, lookupHomeRelayInfo,
         registerIdentityV3, X1_MAINNET_RPC as X1_MAINNET_RPC_DIRECT,
         buildUserFaucetTx, anchorIdentityWithKeypair,
         storeMessageCidV2, ensureFeePayerFunded,
         anchorSignKey, anchorPqSigningKeyV2,
         lookupPqSigningAnchor } from './xchat-pq-chain.js?v=20261227a';
import { initArchive, stopArchive, archiveAllPending, archiveConversation, archiveBeforeRemoval, forgetArchive, needsRestore, tryRestoreFromIPFS, anchorPendingCids, feePayerNeedsFunding } from './xchat-archive.js?v=20261227c';
import { BrowserAgentManager, providerKey, AGENT_CHARACTERS, AGENT_PROVIDERS, canonicalPolicyJson, listProviderModels, fetchMarketIndex, verifyMarketListing } from './xchat-browser-agent.js?v=20261227d';
import { xntToLamportsExact } from './xchat-market.js?v=20261227a';   // same URL as the agent module imports, so one instance
import { initPush, notifyEnabled, notifySupported, enableNotify, disableNotify, syncPush, notifyIfHidden } from './xchat-push.js?v=20261226a';
import * as X1Vault from './x1-vault.js?v=20261227a';
import { openFaqPanel, closeFaqPanel, renderFaq } from './xchat-faq.js?v=20261227f';
import { CAPSULE_PREFIX, CAPSULE_REQUEST, CAPSULE_NONE, parseCapsule } from './xchat-agent-capsule.js?v=20261227a';
import {
    fetchAndDecrypt,
    encryptAndUploadV3, fetchAndDecryptV3, fetchAndDecryptV3WithKey,
    encryptAndUploadGroupFile, fetchAndDecryptGroupFile,
    encryptAndUploadBookmark, fetchAndDecryptBookmark,
    downloadFile as ipfsDownloadFile,
} from './ipfs-upload.js?v=20261227a';
import { ed25519, edwardsToMontgomeryPriv, edwardsToMontgomeryPub } from '@noble/curves/ed25519';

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
    // kryptark.com was removed from this list while it ran a ~4-month-old build with none
    // of the post-quantum work — failover onto it left clients in an auth loop, because
    // identities registered against current code simply did not exist there. Re-added
    // 2026-08-05: it now serves the same build as this file (verified by comparing the
    // ?v= of the assets it returns), so the original reason no longer applies.
    //
    // Leaving it out had a cost that only showed up later: it was the ONLY entry, so every
    // kryptark.com user had exactly one failover target — the dev relay — and no route
    // back, since a relay absent from this list can never win a failover comparison. A
    // single restart blip stranded them on someone else's box permanently.
    //
    // Port 443 (nginx, valid cert) — NOT :12443, which serves the relay's self-signed
    // cert directly and fails every fetch with ERR_CERT_AUTHORITY_INVALID. nginx proxies
    // 443 -> 12443, so this is the same relay with a cert browsers actually accept.
    { domain: 'kryptark.com',                   url: 'https://kryptark.com',                    name: 'Kryptark' },
    { domain: '193-34-212-186.sslip.io',        url: 'https://193-34-212-186.sslip.io',         name: 'xChat Dev Relay' },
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

// @solana/web3.js is self-hosted (webapp/public/vendor/solana-web3.iife.min.js, loaded via
// a plain <script> tag in <head> — never a third-party CDN at runtime). That tag executes
// synchronously before this module script runs, so window.solanaWeb3 is already set by the
// time any caller reaches here; this just waits out the rare case where the script is still
// mid-parse (slow disk/first paint race) instead of assuming it's instant.
let _web3Promise = null;
/**
 * Strip the `solana-client` header web3.js attaches to every RPC request.
 *
 * web3.js merges COMMON_HTTP_HEADERS ({'solana-client': ...}) LAST, so the `httpHeaders`
 * config option cannot remove it — only a custom `fetch` can. It carries no information we
 * need, and it turns every chain call into a CORS-preflighted request that any relay whose
 * proxy does not explicitly allow that header will reject.
 *
 * That is not theoretical: a relay fronted by an nginx block that injects its own
 * `Access-Control-Allow-Headers: Content-Type` overrides the backend's list, so a client
 * loaded from origin A talking to relay B gets EVERY /api/rpc call blocked at preflight.
 * The visible symptom is not a CORS message to the user — it is that on-chain identity
 * anchoring silently fails, the account is never anchored, and every peer then refuses its
 * messages (keys cannot be verified against the chain). One unset header on someone else's
 * proxy, and a new account looks connected while being unable to talk to anyone.
 *
 * Dropping it here makes the app work against any relay regardless of that relay's CORS
 * configuration, instead of depending on every operator getting one header list right.
 */
function _rpcFetchNoClientHeader(input, init) {
    if (init && init.headers) {
        const h = init.headers;
        if (typeof h.delete === 'function') h.delete('solana-client');       // Headers instance
        else if (Array.isArray(h)) init.headers = h.filter(([k]) => String(k).toLowerCase() !== 'solana-client');
        else { const c = { ...h }; for (const k of Object.keys(c)) if (k.toLowerCase() === 'solana-client') delete c[k]; init.headers = c; }
    }
    return fetch(input, init);
}

/**
 * Wrap web3.Connection so every instance the app creates — wherever it is constructed, in
 * this file or in the modules we hand `web3` to — uses that fetch. Patching the one loader
 * beats editing 20-odd `new Connection(...)` sites and cannot drift out of sync with them.
 */
function _patchWeb3Connection(w3) {
    if (!w3 || w3.__xchatFetchPatched) return w3;
    const Base = w3.Connection;
    if (typeof Base !== 'function') return w3;
    function PatchedConnection(endpoint, commitmentOrConfig) {
        const cfg = (commitmentOrConfig && typeof commitmentOrConfig === 'object')
            ? { ...commitmentOrConfig }
            : { commitment: commitmentOrConfig };
        if (!cfg.fetch) cfg.fetch = _rpcFetchNoClientHeader;
        return new Base(endpoint, cfg);
    }
    PatchedConnection.prototype = Base.prototype;
    try {
        Object.defineProperty(w3, 'Connection', { value: PatchedConnection, writable: true, configurable: true });
        Object.defineProperty(w3, '__xchatFetchPatched', { value: true, configurable: true });
    } catch { /* frozen module — call sites still work, just with the header */ }
    return w3;
}

async function getWeb3() {
    if (window.solanaWeb3) return _patchWeb3Connection(window.solanaWeb3);
    if (!_web3Promise) {
        _web3Promise = new Promise((resolve, reject) => {
            const deadline = Date.now() + 10000;
            const poll = () => {
                if (window.solanaWeb3) return resolve(_patchWeb3Connection(window.solanaWeb3));
                if (Date.now() > deadline) return reject(new Error('solana-web3 failed to load (vendor/solana-web3.iife.min.js missing or blocked)'));
                setTimeout(poll, 20);
            };
            poll();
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
    { direction: 'received', content: 'Welcome to Kryptark! Want a quick tour of how it works?' },
    { direction: 'sent', content: 'Yes! Where do my keys come from?' },
    { direction: 'received', content: 'One secret on your device: a wallet signature, a fingerprint/Face ID passkey, or a random seed. From it your device derives an ML-KEM-768 key for encryption and Ed25519 + ML-DSA-65 keys for signing. Your secret keys never leave your device.' },
    { direction: 'sent', content: 'Is my wallet address my identity?' },
    { direction: 'received', content: 'No. You get a KryptarkID, derived from your keys. Nothing links it to your wallet, so the people you chat with never learn your wallet address.' },
    { direction: 'sent', content: 'What happens when I send a message?' },
    { direction: 'received', content: 'Your device encrypts it to the recipient\'s ML-KEM-768 key with a fresh key exchange for every message, then seals it with AES-256-GCM and signs it with both Ed25519 and ML-DSA-65.' },
    { direction: 'sent', content: 'Why two signatures?' },
    { direction: 'received', content: 'ML-KEM and ML-DSA are post-quantum: built to hold up even against a future quantum computer. Ed25519 stays alongside as a proven classical layer, and a message must pass both.' },
    { direction: 'sent', content: 'Can the server read our messages?' },
    { direction: 'received', content: 'No. The relay only passes on ciphertext. It does see which KryptarkIDs talk to each other and when, because it has to deliver the messages.' },
    { direction: 'sent', content: 'How do I know a contact\'s keys are real?' },
    { direction: 'received', content: 'Every identity is anchored on the X1 blockchain, and your device checks a contact\'s keys against that record before trusting them. A relay can\'t slip in its own keys.' },
    { direction: 'sent', content: 'What if I lose my phone?' },
    { direction: 'received', content: 'Your one-to-one chats are backed up as encrypted batches on IPFS. Your wallet, passkey or recovery key restores the same identity on any device, and the history comes back with it.' },
    { direction: 'sent', content: 'What else can I do here?' },
    { direction: 'received', content: 'Create an Ark for a group, send private payments, publish a website, or run your own AI agents. Agents are full members with their own keys, and you can add them to an Ark.' },
    { direction: 'sent', content: 'How do I start?' },
    { direction: 'received', content: 'Sign in, then click "Add contact" and paste someone\'s KryptarkID. 🔐' },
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
    // Only treat the first path segment as a relay-prefix (e.g. /xchat2/, /xchat3/) when it's
    // a directory-style segment followed by a slash. A bare filename at the root — /index.html,
    // /xchat.html — must NOT be mistaken for a prefix, or every API call gets a bogus prefix.
    const match = path.match(/^\/([^\/.]+)\//);
    return match ? `/${match[1]}` : '';
})();

// IP-privacy: route ALL blockchain RPC through the relay's /api/rpc proxy instead of hitting
// rpc.mainnet.x1.xyz directly, so the RPC provider (and everything on that network path) never
// sees the user's IP — only the already-trusted relay does. The relay forwards to X1 mainnet
// (or its own local validator). `X1_MAINNET_RPC` keeps the same name it had as a direct-RPC
// constant, so every existing call site (identity anchor, X1NS lookups, payment Connections)
// transparently uses the proxy with no other change. web3.js Connection needs an ABSOLUTE URL,
// hence the origin handling for the ''/'/prefix' API_BASE forms. X1_MAINNET_RPC_DIRECT remains
// available as the un-proxied fallback (e.g. if a relay ever lacks the proxy endpoint).
function _rpcProxyUrl() {
    try {
        if (/^https?:\/\//.test(API_BASE)) return API_BASE + '/api/rpc';
        return window.location.origin + (API_BASE || '') + '/api/rpc';
    } catch (_) { return X1_MAINNET_RPC_DIRECT; }
}
let X1_MAINNET_RPC = _rpcProxyUrl();

// First-come-first-served on chain (anchor_identity, anchor_sign_key, anchor_pq_signing_v2):
// whoever lands a write for a contactId first owns that record forever. Sending these through
// the relay's /api/rpc proxy would show a hostile relay the contactId and the transaction
// BEFORE it lands, letting it withhold ours and land its own first — destroying the identity
// (anchor) or the PQ guarantee (binding). So these one-time writes go straight to the public
// X1 RPC. Cost: at sign-up, the X1 RPC operator sees this browser's IP next to a fee payer
// that is used for nothing else. Reads and every other transaction still use the proxy.
const FIRST_WRITE_RPC = X1_MAINNET_RPC_DIRECT;

// Chain reads that DECIDE something — a contact's keys, a PQ commitment, whether you are
// anchored, whether a payment happened — must not be answered by the relay: its /api/rpc
// proxy could forge exactly the record meant to check it (a fake key for a new contact plus a
// matching fake anchor = a silent man-in-the-middle). They go to the public X1 RPC. Cost: X1's
// RPC sees this browser's IP and which identities it looks up (results are cached). A relay
// on this machine (tests) keeps the proxy; localStorage 'xchat-chain-rpc' = <https url> (your
// own node) | 'relay' overrides.
function verifyRpcUrl() {
    try {
        const o = localStorage.getItem('xchat-chain-rpc');
        if (o === 'relay') return X1_MAINNET_RPC;
        if (o && /^https:\/\//.test(o)) return o;
        const host = new URL(X1_MAINNET_RPC, location.origin).hostname;
        if (/^(localhost|127\.\d+\.\d+\.\d+|\[::1\]|(.+\.)?localtest\.me)$/i.test(host)) return X1_MAINNET_RPC;
    } catch (_) {}
    return X1_MAINNET_RPC_DIRECT;
}

// Switch the active relay at runtime (used by failover).
// Updates API_BASE, the stored preference, and the window.API_BASE export.
function setActiveRelay(absoluteUrl) {
    try {
        const origin = new URL(absoluteUrl).origin;
        API_BASE = origin;
        localStorage.setItem('xchat-relay-url', origin);
        window.API_BASE = origin;
        X1_MAINNET_RPC = _rpcProxyUrl(); // keep RPC proxy pointed at the active relay
    } catch (_) {}
}

// Opt-in: route IPFS uploads (files, archives, published sites) through the connected relay's
// own IPFS node instead of vault.x1.xyz, hiding the user's IP from the shared gateway. Off by
// default — vault.x1.xyz stays the standard target, so relay operators are NOT required to run
// an IPFS node and the app's decentralised-storage behavior is unchanged unless a user opts in.
// Content is always AES-256-GCM ciphertext regardless, so no host ever sees plaintext.
window.setUploadViaRelay = function (on) {
    try { localStorage.setItem('xchat-upload-via-relay', on ? '1' : '0'); } catch (_) {}
};
window.getUploadViaRelay = function () {
    try { return localStorage.getItem('xchat-upload-via-relay') === '1'; } catch (_) { return false; }
};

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
    pendingGroupInvites: new Map(), // groupId -> { groupId, name, members, createdBy, receivedAt }
    pendingGroupMessages: new Map(), // groupId -> [message, ...] — buffered until the invite is accepted
    declinedGroupIds: new Set(), // groupIds explicitly rejected (e.g. via "Decline & leave group" on an incoming group call) — future invites/messages for these are silently discarded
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

const URL_REGEX = /https?:\/\/[^\s<>"'\u0000]+/i;
const URL_REGEX_G = /https?:\/\/[^\s<>"'\u0000]+/gi;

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

// ── Link previews are OFF by default, deliberately ──────────────────────────────
// Generating a preview means asking the relay to fetch the URL (/api/og). That hands the
// relay, in cleartext, a URL that was otherwise sealed inside an E2E-encrypted message —
// converting "the relay knows nothing about what you share" into "the relay has a log of
// every link in every conversation". The receive side was worse: it fetched on RENDER, so
// merely READING a message disclosed its links.
//
// With this off, previews still work end-to-end: the SENDER (if they opt in) embeds the
// preview in the encrypted payload, and recipients render that without ever contacting the
// relay. Opting in is a real disclosure to your relay, so it is a choice, not a default.
const LINK_PREVIEW_KEY = 'xchat-link-previews';
function linkPreviewsEnabled() {
    try { return localStorage.getItem(LINK_PREVIEW_KEY) === 'on'; } catch { return false; }
}
window.linkPreviewsEnabled = linkPreviewsEnabled;
window.setLinkPreviews = function (on) {
    try { localStorage.setItem(LINK_PREVIEW_KEY, on ? 'on' : 'off'); } catch (_) {}
    showToast(on
        ? 'Link previews ON — your relay will see URLs you share'
        : 'Link previews OFF — URLs stay inside the encrypted message', 'info');
    updateLinkPreviewMenuItem();
};
function updateLinkPreviewMenuItem() {
    const el = document.getElementById('linkPreviewItem');
    if (el) el.textContent = linkPreviewsEnabled() ? 'Link Previews: ON' : 'Link Previews: OFF';
}
window.updateLinkPreviewMenuItem = updateLinkPreviewMenuItem;

// ── Notifications (xchat-push.js) ────────────────────────────────────────────
initPush({
    contactId: () => state.pqIdentity?.contactIdB58 || null,
    api: () => API_BASE || location.origin,
    sign: (purpose, bytes) => ({ sig: b64encode(signRaw(state.pqIdentity.signPrivKey, bytes)),
                                 sig2: signRequestPQ(deriveMlDsaKeypair(state.pqIdentity.signPrivKey).mlDsaSecretKey, purpose, bytes) }),
});
window.updateNotifyMenuItem = function () {
    const el = document.getElementById('notifyItem');
    if (el) el.textContent = notifyEnabled() ? 'Notifications: ON' : 'Notifications: OFF';
};
window.toggleNotifications = async function () {
    if (notifyEnabled()) { await disableNotify(); showToast('Notifications off on this device', 'info'); }
    else {
        const r = await enableNotify();
        if (!r.ok) showToast(r.why, 'error', 9000);
        else if (r.closed) showToast('Notifications on. They only say "New message", never who or what. The browser\'s push service (Google, Apple, Mozilla or Microsoft) can see when this device is woken, not why.', 'success', 9000);
        else showToast('Notifications on while Kryptark is open. This browser or relay cannot wake it when it is closed.', 'info', 9000);
    }
    window.updateNotifyMenuItem();
};

async function fetchAndShowPreview(url) {
    if (!linkPreviewsEnabled()) return;   // never disclose the URL to the relay unless asked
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

    // Anchor FIRST, announce after. anchor_identity is first-come-first-served for any
    // contactId (the program cannot tell who owns one — see programs/xchat_pq_v2), so telling
    // a relay about a brand-new contactId before it is on chain would let a hostile relay
    // anchor it with a garbage key hash first, making the identity permanently unusable.
    // Returning users are already anchored, so this costs them nothing.
    await xchatAnchorIdentity(identity);
    await relayAnnounceIdentity(identity.contactIdB58, identity);

    // Best-effort redundancy: mirror the registration onto other known relays so
    // this contactId's keys are still discoverable if the home relay goes down.
    announceIdentityToBackupRelays(identity.contactIdB58, identity).catch(() => {});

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
//
// SECURITY (fixed in the round-3 audit): this transaction's instruction data carries the
// plain contactId, and the PDA is derivable by anyone from a bare contactId — which is the
// PUBLIC identity you share with everyone you talk to. Signing it with the real wallet (what
// every earlier version of this function did, for both the wallet-extension AND soft-wallet
// paths) meant a single getSignaturesForAddress call on the PDA revealed the real wallet for
// any known contactId — defeating the app's core "wallet never linked to chat identity"
// promise, for every account, unconditionally, since on-chain registration is mandatory.
// Fixed by signing with a disposable, faucet-funded fee-payer (deriveCoreIdentityFeePayerSeed)
// instead — same pattern as every other anchor in this codebase, unifying what used to be two
// different code paths (wallet-extension vs soft-wallet) into one, since neither needs the
// real wallet to pay for this anymore. `identity` must carry signPrivKey (state.pqIdentity
// does, always).
async function xchatAnchorIdentity(identity) {
    const web3 = await getWeb3();
    const keyHash = computeKeyHash(identity.mlKemPubKey, identity.signPubKey);
    const contactIdBytes = b58decode(identity.contactIdB58);

    // Check if already anchored. Allow login if PDA exists (any keyHash) — prevents re-anchor
    // loops after IDENTITY_MSG migrations where the on-chain program rejects duplicate inits.
    // If the RPC lookup fails (network error), return false — non-blocking for returning users.
    let existingPda = null;
    try {
        existingPda = await lookupIdentityAnchor(identity.contactIdB58, verifyRpcUrl(), web3);
        if (existingPda) {
            if (b64encode(existingPda.keyHash) === b64encode(keyHash)) {
                console.log('[Anchor] Identity already on-chain with matching keyHash');
            } else {
                // Keys never rotate in this protocol (one seed → one identity), so a different
                // hash means someone else anchored this contactId first. Every peer checks keys
                // against this record and will refuse ours. Login still works, but say so.
                console.error('[Anchor] the on-chain record for this contactId holds DIFFERENT keys');
                setTimeout(() => warnIdentityAnchorMismatch(), 0);
            }
            return true;
        }
    } catch (_) {
        console.warn('[Anchor] RPC lookup failed — skipping anchor, allowing login');
        return false;
    }

    // No PDA yet — anchor is required. Disposable fee-payer, funded via the public faucet
    // (never a traceable transfer from the real wallet) — same as archive/agent anchors.
    const feePayer = web3.Keypair.fromSeed(deriveCoreIdentityFeePayerSeed(identity.signPrivKey));
    // allowFaucet: identity anchoring is what the faucet exists for — an account cannot
    // come into existence without it. Recurring costs do not get to draw on that pool.
    const funded = await ensureFeePayerFunded(feePayer, { rpcUrl: X1_MAINNET_RPC, apiBase: API_BASE, web3, allowFaucet: true });
    if (!funded.funded) {
        throw new Error(`Identity anchor fee payer unfunded — fund ${feePayer.publicKey.toBase58()} from an UNLINKED source (sending from your own main wallet would link it to this identity on-chain) — ${funded.error || 'insufficient balance'}`);
    }
    try {
        await anchorIdentityWithKeypair({
            rpcUrl:        FIRST_WRITE_RPC,
            keypair:       feePayer,
            walletAddress: feePayer.publicKey.toBase58(),
            contactId:     contactIdBytes,
            keyHash,
            web3,
        });
        // Post-quantum key continuity: commit SHA-256(mlDsaPubKey) on-chain, timestamped
        // and write-once, while Ed25519 still holds. Best-effort — a failure here must
        // never block login, since the identity itself is already anchored above.
        try {
            await anchorPqCommitment(feePayer, contactIdBytes, identity.signPrivKey, web3);
        } catch (pqErr) {
            console.warn('[PQ] on-chain ML-DSA anchor skipped:', pqErr.message);
        }
    } catch (e) {
        // Name the EXACT address that needs funding. There are three distinct disposable
        // fee payers (core identity, archive, agent anchor) all derived from the same seed
        // but at different addresses — so "insufficient funds for fee" with no address is
        // actively misleading: it's easy to fund one and have a different one still short.
        if (/insufficient funds|Insufficient funds/i.test(e.message || '')) {
            const bal = await new web3.Connection(X1_MAINNET_RPC, 'confirmed')
                .getBalance(feePayer.publicKey).catch(() => null);
            throw new Error(`Identity anchor fee payer ${feePayer.publicKey.toBase58()} has `
                + `${bal === null ? 'unknown' : (bal / 1e9).toFixed(6)} XNT — needs ~0.0015 XNT. `
                + `Fund THAT address from an UNLINKED source (not your main wallet, which would `
                + `link it to this identity on-chain).`);
        }
        // anchor_identity is write-once on-chain (see programs/xchat_pq_v2 — it must be,
        // or anyone could overwrite anyone's key_hash, since the PDA is derivable from a
        // public contactId). That makes a first-login race a hard failure where it used
        // to be a harmless identical re-write: two devices/tabs signing in at the same
        // moment both see no anchor, both send, and the loser gets AlreadyAnchored — which
        // would otherwise block login entirely for a new user, since this function throws
        // on anchor failure by design. Re-read the chain before treating the error as
        // fatal: if an anchor now exists committing to OUR keys, the race was benign and
        // the identity is anchored exactly as intended.
        const settled = await lookupIdentityAnchor(identity.contactIdB58, verifyRpcUrl(), web3).catch(() => null);
        if (settled && b64encode(settled.keyHash) === b64encode(keyHash)) {
            console.log('[Anchor] Anchor race resolved — identity already anchored with our keys');
            return true;
        }
        throw e;
    }
    console.log('[Anchor] Identity anchored on-chain (disposable fee-payer)');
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
            // Surface the relay's own IPFS gateway so xchat-archive.js/ipfs-upload.js
            // can prefer this relay operator's pinned copy over vault.x1.xyz.
            if (info.ipfsGateway) state.ipfsGateway = info.ipfsGateway;
        }
    } catch (_) {}
    if (!_relayInfoCache) _relayInfoCache = { domain: '', pubkey: null };
    return _relayInfoCache;
}
async function getRelayDomain() {
    return (await getRelayInfo()).domain;
}

async function buildIdentityAnnounceBody(contactId, identity) {
    const mlKemPubKeyB64 = b64encode(identity.mlKemPubKey);
    const signPubKeyB64  = b64encode(identity.signPubKey);
    // Sign registration payload — proves ownership of signPrivKey without sending wallet.
    // The ML-DSA public key is BOUND INTO the signed message (not merely sent alongside),
    // so neither a relay nor a MITM can attach, swap, or strip it without breaking the
    // Ed25519 signature. mlDsaSig separately proves possession of the ML-DSA SECRET key,
    // so nobody can register someone else's PQ public key and lock them out.
    const { mlDsaPubKey, mlDsaSecretKey } = deriveMlDsaKeypair(identity.signPrivKey);
    const mlDsaPubKeyB64 = b64encode(mlDsaPubKey);

    // `sig` keeps the ORIGINAL 3-field signing input, unchanged. This matters: a new
    // client must still be able to register on an un-upgraded relay (kryptark.com, any
    // community relay), and announceIdentityToBackupRelays POSTs to every KNOWN_RELAYS
    // entry. Folding mlDsaPubKey into this message would make every old relay compute a
    // different digest and 401 the registration outright.
    const regMsg = new TextEncoder().encode(`${contactId}:${mlKemPubKeyB64}:${signPubKeyB64}`);
    const sig = await signRaw(identity.signPrivKey, regMsg);

    // The PQ key is bound by TWO extra signatures over an extended message that old
    // relays simply ignore:
    //   mlDsaBindSig — Ed25519 over the extended message. Without it, `sig` wouldn't
    //     cover mlDsaPubKey and a MITM could swap in THEIR PQ key (with a matching
    //     possession proof), locking the real owner out of WS auth forever.
    //   mlDsaSig     — proves possession of the ML-DSA secret key itself.
    const extMsg = new TextEncoder().encode(`${contactId}:${mlKemPubKeyB64}:${signPubKeyB64}:${mlDsaPubKeyB64}`);
    const body = {
        contactId, mlKemPubKey: mlKemPubKeyB64, signPubKey: signPubKeyB64, sig: b64encode(sig),
        mlDsaPubKey:   mlDsaPubKeyB64,
        mlDsaBindSig:  b64encode(await signRaw(identity.signPrivKey, extMsg)),
        mlDsaSig:      signRegistrationPQ(mlDsaSecretKey, extMsg),
    };
    // Include home relay domain so federated relays can route to us when offline — SIGNED,
    // so a relay holding a copy of this body cannot replay it elsewhere with its own domain
    // and have our mail delivered to it (server.js verifyHomeClaim).
    const relayDomain = await getRelayDomain();
    if (relayDomain) Object.assign(body, signHomeClaim(identity, contactId, relayDomain));
    return body;
}

/** `{relayDomain, homeTs, homeSig, homeSig2}` — this identity's signed "my home relay is X". */
function signHomeClaim(identity, contactId, relayDomain) {
    const homeTs = Math.floor(Date.now() / 1000);
    const msg = new TextEncoder().encode(`xchat-home-relay-v1:${contactId}:${relayDomain}:${homeTs}`);
    return {
        relayDomain, homeTs,
        homeSig:  b64encode(signRaw(identity.signPrivKey, msg)),
        homeSig2: signRequestPQ(deriveMlDsaKeypair(identity.signPrivKey).mlDsaSecretKey, 'home-relay', msg),
    };
}

// The passphrase is read straight off the connect screen and never persisted. We DO
// remember a boolean per wallet address ("this account uses a passphrase") so a returning
// user is shown the field instead of silently deriving a different, empty-passphrase
// identity and appearing to have lost their account — the single most likely way this
// feature could confuse someone.
const PASSPHRASE_FLAG_PREFIX = 'xchat-uses-passphrase-';
function walletUsesPassphrase(addr) {
    try { return localStorage.getItem(PASSPHRASE_FLAG_PREFIX + addr) === '1'; } catch { return false; }
}
function setWalletUsesPassphrase(addr, on) {
    try {
        if (on) localStorage.setItem(PASSPHRASE_FLAG_PREFIX + addr, '1');
        else localStorage.removeItem(PASSPHRASE_FLAG_PREFIX + addr);
    } catch {}
}
function getWalletPassphraseInput() {
    const el = document.getElementById('walletPassphrase');
    return el && !el.closest('.hidden') ? (el.value || '') : '';
}
// Reveal/hide what's being typed. A passphrase that can't be read back is far too easy
// to mistype — and a typo here doesn't error, it silently derives a DIFFERENT, empty
// account, which is the worst possible failure mode for this feature.
window.toggleWalletPassphraseVisible = function () {
    const inp = document.getElementById('walletPassphrase');
    const btn = document.getElementById('walletPassphraseEye');
    if (!inp) return;
    const show = inp.type === 'password';
    inp.type = show ? 'text' : 'password';
    if (btn) {
        btn.textContent = show ? 'Hide' : 'Show';
        btn.setAttribute('aria-label', show ? 'Hide passphrase' : 'Show passphrase');
        btn.title = btn.getAttribute('aria-label');
    }
    inp.focus();
};

// Live character count + a trailing-whitespace warning. Leading/trailing spaces are a
// common invisible cause of "my passphrase stopped working", and since the value is
// NFKC-normalised but NOT trimmed, a stray space really does produce a different identity.
window._passphraseEcho = function () {
    const inp = document.getElementById('walletPassphrase');
    const out = document.getElementById('walletPassphraseEcho');
    if (!inp || !out) return;
    const v = inp.value;
    if (!v) { out.textContent = ''; return; }
    const ws = v !== v.trim();
    out.textContent = `${v.length} character${v.length === 1 ? '' : 's'}`
        + (ws ? ' — warning: starts or ends with a space' : '');
    out.classList.toggle('warn', ws);
};

window.toggleWalletPassphrase = function () {
    const box = document.getElementById('walletPassphraseBox');
    const btn = document.getElementById('walletPassphraseToggle');
    if (!box) return;
    const showing = !box.classList.contains('hidden');
    box.classList.toggle('hidden', showing);
    if (btn) btn.textContent = showing ? 'Use a passphrase (advanced)' : 'Don\u2019t use a passphrase';
    const inp = document.getElementById('walletPassphrase');
    if (showing) {
        // Collapsing: clear it and re-mask, so a revealed passphrase is never left on screen.
        if (inp) { inp.value = ''; inp.type = 'password'; }
        const eye = document.getElementById('walletPassphraseEye');
        if (eye) eye.textContent = 'Show';
        window._passphraseEcho();
    } else if (inp) {
        inp.oninput = window._passphraseEcho;
        inp.focus();
    }
};

// Anchor the ML-DSA key on-chain if it isn't already. Safe to call on every login:
// the PDA is write-once and we check for it first, so a repeat call is a no-op read.
let _pqAnchorChecked = false;
async function catchUpPqAnchor() {
    if (_pqAnchorChecked || !state.pqIdentity) return;
    _pqAnchorChecked = true;
    try {
        // Session restore skips connectWallet entirely, so it never re-announces keys to
        // the relay NOR anchors the identity on-chain. Two real consequences seen live:
        //  - the relay lost this identity's mlDsaPubKey (a restart between debounced
        //    saves) and nothing ever re-sent it, so peers silently fell back to Ed25519;
        //  - the core identity anchor never existed, so agents — which fail closed
        //    without an on-chain anchor to verify keys against — refused to message this
        //    user at all ("no on-chain anchor … refusing unverified relay-supplied keys").
        // Re-announcing is idempotent and cheap, so do it on every restore.
        // Catch up the CORE IDENTITY anchor too, not just the PQ one, and do it BEFORE
        // announcing: an unanchored contactId must not reach a relay before the chain, or a
        // hostile relay could anchor it first (see xchatRegisterKey). xchatAnchorIdentity is
        // a no-op when the PDA already exists, so this is safe to call every time.
        try {
            await xchatAnchorIdentity(state.pqIdentity);
        } catch (e) {
            console.warn('[Anchor] identity catch-up failed:', e.message);
        }
        try { await relayAnnounceIdentity(state.pqIdentity.contactIdB58, state.pqIdentity); } catch (_) {}

        const web3 = await getWeb3();
        // Already done → stop here. Asking for funds first would claim from the shared faucet on
        // every login of an account whose fee payer has been used up.
        const have = await lookupPqSigningAnchor(state.pqIdentity.contactId, { rpcUrl: verifyRpcUrl(), web3 });
        if (have.found && have.version === 2) return;
        const feePayer = web3.Keypair.fromSeed(deriveCoreIdentityFeePayerSeed(state.pqIdentity.signPrivKey));
        // MUST fund first — the PDA needs ~0.00146 XNT rent and this disposable payer
        // starts empty. The fresh-login path funds it before anchoring; this catch-up
        // path skipped that, which is why the anchor failed with "insufficient lamports 0".
        // allowFaucet: identity anchoring is what the faucet exists for — an account
        // cannot come into existence without it. Recurring costs do not draw on that pool.
        const funded = await ensureFeePayerFunded(feePayer, { rpcUrl: X1_MAINNET_RPC, apiBase: API_BASE, web3, allowFaucet: true });
        if (!funded.funded) {
            console.warn(`[PQ] on-chain anchor deferred — fee payer ${feePayer.publicKey.toBase58()} `
                + `has ${(funded.balance || 0) / 1e9} XNT, needs 0.002 XNT — ${funded.error || ''}`);
            _pqAnchorChecked = false;   // allow a retry on the next login
            return;
        }
        await anchorPqCommitment(feePayer, state.pqIdentity.contactId,
                                 state.pqIdentity.signPrivKey, web3);
    } catch (e) {
        _pqAnchorChecked = false;   // transient (RPC/funding) — retry next login
        console.warn('[PQ] on-chain ML-DSA anchor skipped:', e.message);
    } finally {
        checkMyPqAnchor().catch(() => {});
    }
}

// ── Is MY post-quantum commitment on chain (v2, possession-proofed)? ─────────────────────
// Peers now refuse Ed25519-only messages from anyone with a PQ commitment and accept them
// from anyone without one — so an identity whose v2 anchor never landed is exactly as
// impersonable as before the PQ upgrade, and nothing told its owner. Surface it.
let _pqAnchorWarningShown = false;
async function checkMyPqAnchor() {
    if (!state.pqIdentity) return null;
    let res;
    try {
        res = await lookupPqSigningAnchor(state.pqIdentity.contactId, { rpcUrl: verifyRpcUrl(), web3: await getWeb3() });
    } catch { return null; }   // chain unreachable — do not cry wolf
    const ours = res.found && res.keyHash
        && b64encode(res.keyHash) === b64encode(mlDsaKeyHash(deriveMlDsaKeypair(state.pqIdentity.signPrivKey).mlDsaPubKey));
    if (res.found && res.version === 2 && ours) { _pqAnchorWarningShown = false; return true; }
    if (_pqAnchorWarningShown) return false;
    _pqAnchorWarningShown = true;
    const why = res.found && !ours
        ? 'The chain holds a post-quantum key for your identity that is <b>not yours</b>. Contact the relay operator.'
        : 'Your post-quantum signing key is not committed on X1 yet. Until it is, someone who can break '
          + 'classical (Ed25519) signatures could impersonate you.';
    showToastHtml(
        `<div style="line-height:1.6"><b>Post-quantum protection incomplete.</b><br>${why}<br>
           <button onclick="window.retryPqAnchor()" style="margin-top:8px;background:rgba(0,255,255,0.15);
             border:1px solid rgba(0,255,255,0.5);color:#00ffff;padding:4px 12px;cursor:pointer;
             font-family:inherit;font-size:12px;">Retry</button></div>`, 'error', 30000);
    return false;
}
window.checkMyPqAnchor = checkMyPqAnchor;
window.retryPqAnchor = async function () {
    _pqAnchorChecked = false; _pqAnchorWarningShown = false;
    showToast('Committing your post-quantum key on X1…', 'info');
    await catchUpPqAnchor();
    if (await checkMyPqAnchor()) showToast('Post-quantum key committed on X1', 'success');
};

/**
 * Anchor the ML-DSA commitment WITH a possession proof (v2).
 *
 * Two transactions, in order: bind this identity's Ed25519 signing key to its contactId,
 * then anchor the PQ commitment with a signature by that bound key. v1 could be written by
 * anyone for any not-yet-anchored contactId — a lockout today, impersonation after a
 * quantum break — and v2 refuses anything not signed by the bound key.
 *
 * Deliberately does NOT fall back to writing v1 on failure. A v1 record is unauthenticated,
 * updated readers ignore it once a binding exists, and planting one would only create a
 * record nobody should trust. Writing nothing leaves readers on their normal TOFU path,
 * which is exactly the pre-existing behaviour.
 *
 * Shared by the fresh-registration and login-catch-up paths so the two cannot drift.
 */
async function anchorPqCommitment(feePayer, contactIdBytes, signPrivKey, web3) {
    const { mlDsaPubKey } = deriveMlDsaKeypair(signPrivKey);
    const bind = await anchorSignKey({
        rpcUrl: FIRST_WRITE_RPC, keypair: feePayer,
        contactId: contactIdBytes, signPrivKey, web3,
    });
    console.log(bind.alreadyAnchored
        ? `[PQ] signing key already bound on-chain (${bind.pda})`
        : `[PQ] signing key bound on-chain — PDA ${bind.pda} tx ${bind.sig}`);
    const res = await anchorPqSigningKeyV2({
        rpcUrl: FIRST_WRITE_RPC, keypair: feePayer,
        contactId: contactIdBytes, mlDsaKeyHash: mlDsaKeyHash(mlDsaPubKey), signPrivKey, web3,
    });
    console.log(res.alreadyAnchored
        ? `[PQ] ML-DSA key already anchored on-chain (${res.pda})`
        : `[PQ] ML-DSA key anchored on-chain — PDA ${res.pda} tx ${res.sig}`);
    return res;
}

async function relayAnnounceIdentity(contactId, identity) {
    try {
        const body = await buildIdentityAnnounceBody(contactId, identity);
        await fetch(`${API_BASE}/api/identity`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body),
        });
    } catch (_) {}
}

// Best-effort: register the same identity on every other known relay so this
// contactId's public keys stay discoverable (via the server's federationKeyLookup
// fan-out) even if the home relay (API_BASE) goes down. The signed body still
// carries the TRUE home relay's domain — a backup relay stores it verbatim rather
// than stamping its own domain, so it never mistakenly claims to be home.
async function announceIdentityToBackupRelays(contactId, identity) {
    try {
        const body = await buildIdentityAnnounceBody(contactId, identity);
        const backups = KNOWN_RELAYS.filter(r => r.domain !== body.relayDomain);
        if (!backups.length) return;
        await Promise.allSettled(backups.map(r => fetch(`${r.url}/api/identity`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body),
            signal: AbortSignal.timeout(5000),
        })));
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
                    x1nsName:     data.x1nsName || null,
                    mlDsaPubKey:  data.mlDsaPubKey || null,
                    requiresOnChainVerification: true,
                };
            }
            console.log('[Lookup] Keys found for contactId', contactId?.slice(0,8));
            return {
                mlKemPubKey:  b64decode(data.mlKemPubKey),
                signPubKey:   b64decode(data.signPubKey),
                contactIdB58: data.contactId || contactId,
                // The relay already stores and serves the peer's ML-DSA key, but nothing
                // read it here — so a contact's PQ key was learned ONLY from their
                // __PQKEY__ control message. That message is sent on first contact and on
                // connect, so anyone who missed it (added offline, restored on a new
                // device, added from a bundle) stayed on Ed25519-only indefinitely, with
                // no way to notice. Carried here as an UNTRUSTED candidate: vetPeerPqKey
                // checks it against the on-chain commitment before it is ever adopted.
                mlDsaPubKey:  data.mlDsaPubKey || null,
                // If this contact has publicly claimed an X1NS name (name↔contactId is a
                // voluntary public link; wallet stays hidden), surface it so they show up under
                // that name for anyone who added them by raw contactId — "people see me under
                // my name". Purely opt-in: null unless they ran the claim-name flow.
                x1nsName:     data.x1nsName || null,
            };
        }
        console.log('[Lookup] No keys for contactId', contactId?.slice(0,8), '— contact not yet registered');
        return null;
    } catch (e) {
        console.error('[Lookup] Failed:', e.message);
        return null;
    }
}

/**
 * Vet a peer's ML-DSA-65 public key before it is adopted for hybrid verification.
 *
 * Every source of a peer PQ key is untrusted infrastructure: the relay serves it from
 * /api/identity/contact, a federated peer relay vouches for it, or the peer sends it in a
 * __PQKEY__ control message. The chain is the trust root — the ["xchat-pq-sign", contactId]
 * PDA is write-once, so a commitment that exists cannot be rewritten by whoever is serving
 * the key. If it exists and doesn't match, refuse; a relay must not be able to substitute a
 * PQ key it controls.
 *
 * No commitment yet (peer hasn't anchored) → trust-on-first-use, matching the deliberate,
 * temporary allowance documented for the rollout. Adoption is write-once at the caller.
 *
 * @returns {Promise<string|null>} the key (base64) if it may be adopted, else null
 */
async function vetPeerPqKey(contactId, keyB64) {
    if (!keyB64 || typeof keyB64 !== 'string') return null;
    let raw;
    try { raw = b64decode(keyB64); } catch { return null; }
    if (raw.length !== MLDSA_PUBKEY_LEN) {
        console.warn('[PQ] Ignoring ML-DSA key with wrong length', raw.length, 'for', contactId.slice(0, 8));
        return null;
    }
    // A LOOKUP FAILURE IS NOT A "NO COMMITMENT" ANSWER. These two outcomes used to share
    // one catch block and both fell through to TOFU, which handed a hostile relay a
    // one-line bypass: /api/rpc is proxied by that same relay, so it can answer the
    // identity-anchor query honestly (satisfying verifyContactKeysOnChain, which fails
    // closed) while erroring out only on the PQ-signing PDA — and then supply an ML-DSA
    // key of its own. That key becomes write-once-pinned locally, so the real peer's
    // genuine sig2 stops verifying from then on: a persistent, silent denial of service
    // against that contact, and a permanent loss of the post-quantum guarantee.
    //
    // lookupPqSigningAnchor returns { found:false } for a PDA that genuinely does not
    // exist and THROWS when the RPC call itself fails, so the two are distinguishable.
    // Refuse on failure (matching verifyContactKeysOnChain); keep TOFU only for the
    // definitive "not anchored yet" answer, which is the documented rollout allowance.
    let chain;
    try {
        const web3v = await getWeb3();
        chain = await lookupPqSigningAnchor(b58decode(contactId), { rpcUrl: verifyRpcUrl(), web3: web3v });
    } catch (e) {
        console.error('[PQ] REFUSING ML-DSA key for', contactId.slice(0, 8),
                      '— could not reach the blockchain to check its commitment:', e.message);
        return null;
    }
    if (chain.found) {
        if (b64encode(mlDsaKeyHash(raw)) !== b64encode(chain.keyHash)) {
            console.error('[PQ] REJECTED ML-DSA key for', contactId.slice(0, 8),
                          '— does NOT match the on-chain commitment. Possible relay key substitution.');
            return null;
        }
        console.log('[PQ] ML-DSA key VERIFIED on-chain for', contactId.slice(0, 8),
                    '(anchored', new Date(chain.anchoredAt * 1000).toISOString() + ')');
    } else {
        console.log('[PQ] no on-chain commitment yet for', contactId.slice(0, 8), '— accepting TOFU');
    }
    return keyB64;
}

/**
 * The sender's ML-DSA key when the contact has none stored: ask the relay, vet the answer against
 * the chain (vetPeerPqKey), store it. No key, a key that doesn't match the commitment, or an
 * unreadable chain → refuse: a message is never accepted on Ed25519 alone.
 * @returns {Promise<{status:'ok', key:string}|{status:'refuse', why:string}>}
 */
const _pqKeyMissingAt = new Map();   // contactId -> ms, so a flood costs no lookups. Shorter than the
                                    // sender's 6 s retry, which must get a fresh try after an RPC hiccup
async function requirePeerPqKey(contactId) {
    const why = 'no post-quantum key is available for this sender (they may need to update and sign in again)';
    if (Date.now() - (_pqKeyMissingAt.get(contactId) || 0) < 5000) return { status: 'refuse', why };
    const keys = await lookupContactKey(contactId).catch(() => null);
    const keyB64 = await vetPeerPqKey(contactId, keys?.mlDsaPubKey);
    if (!keyB64) {
        if (_pqKeyMissingAt.size > 2000) _pqKeyMissingAt.clear();
        _pqKeyMissingAt.set(contactId, Date.now());
        return { status: 'refuse', why };
    }
    const c = state.contacts.get(contactId);
    if (c && !c.mlDsaPubKey) { c.mlDsaPubKey = keyB64; persistContact(contactId, c); }
    return { status: 'ok', key: keyB64 };
}

// POST an already-encrypted envelope to /api/relay with proper failure detection and one
// retry-with-backoff on rate-limit (429). A bare fetch here previously only checked
// `body.delivered === false` — ANY non-2xx response with parseable JSON (e.g. a 429 rate
// limit error, which is exactly `{error:...}`, no `delivered` field at all) was silently
// treated as a successful send. That's the "not every message is delivered" bug: messages
// could vanish under rate limiting while the sender's UI still showed a normal sent
// checkmark. See CLAUDE.md "Group Chats" — group fan-out multiplies request volume, making
// this much easier to hit than it used to be.
async function relayPost(body, retriesLeft = 1) {
    let res;
    try {
        res = await fetch(`${API_BASE}/api/relay`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body),
        });
    } catch (e) {
        return { delivered: false, queued: false, networkError: true };
    }
    if (res.status === 429 && retriesLeft > 0) {
        await new Promise(r => setTimeout(r, 700 + Math.random() * 500));
        return relayPost(body, retriesLeft - 1);
    }
    if (!res.ok) {
        const errData = await res.json().catch(() => ({}));
        console.warn('[Relay] POST failed:', res.status, errData.error || '');
        return { delivered: false, queued: false, status: res.status };
    }
    const data = await res.json().catch(() => ({}));
    return { delivered: !!data.delivered, queued: !!data.queued };
}

// ── Delivery acknowledgment + retry ──────────────────────────────────────────
// The relay's "delivered:true" only means the recipient's WebSocket *looked* open at send
// time (readyState check), not that they actually received it — a silently-dead connection
// (see CLAUDE.md "WS heartbeat added") can still swallow a message even after the heartbeat
// fix, just in a smaller window. This closes that residual gap for real: the recipient's own
// client sends a tiny plaintext ack back over the same relay (no new server code needed — it
// flows through the existing generic non-pq_message live-or-nothing path, same as
// read_receipt/typing) the moment it actually decrypts+verifies a message. The sender waits
// briefly for that ack and, if it doesn't arrive, resends once — safe to duplicate, since the
// recipient's mid-based replay protection (processIncomingMessage) makes a harmless no-op out
// of a message that arrives twice.
const _pendingDeliveryAcks = new Map(); // outer msg id -> { timer, resolve }

function sendDeliveryAck(toContactId, ackForId) {
    if (!toContactId || !ackForId) return;
    fetch(`${API_BASE}/api/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ to: toContactId, type: 'delivery_ack', ackFor: ackForId }),
    }).catch(() => {}); // best-effort — the sender's own retry-on-timeout covers a lost ack too
}

function handleDeliveryAck(ackFor) {
    const pending = _pendingDeliveryAcks.get(ackFor);
    if (!pending) return;
    clearTimeout(pending.timer);
    _pendingDeliveryAcks.delete(ackFor);
    pending.resolve(true);
}

function waitForDeliveryAck(outerId, timeoutMs) {
    return new Promise((resolve) => {
        const timer = setTimeout(() => {
            _pendingDeliveryAcks.delete(outerId);
            resolve(false);
        }, timeoutMs);
        _pendingDeliveryAcks.set(outerId, { timer, resolve });
    });
}

// POST a pq_message envelope and confirm it actually arrived — not just that the socket
// looked open. Recipient offline (queued, not delivered live) is left alone: the durable
// queue already guarantees eventual delivery once they reconnect, no ack to wait for yet.
async function sendDurableEnvelope(body) {
    const first = await relayPost(body);
    if (!first.delivered) return first; // queued or genuinely failed — nothing more to do here

    const acked = await waitForDeliveryAck(body.id, 6000);
    if (acked) return first;

    console.warn('[Relay] No delivery ack within 6s for', body.id, '— retrying once');
    const second = await relayPost(body);
    if (second.delivered) {
        const acked2 = await waitForDeliveryAck(body.id, 6000);
        if (!acked2) console.warn('[Relay] Still no ack after retry for', body.id, '— may not have arrived');
    }
    return second;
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
        // Tells an agent this client understands memory capsules, so it never sends them to
        // an older client (which would show them as raw text). Inside the encrypted payload,
        // and only to agents.
        caps: isAgentContact(to) ? 'mem1' : undefined,
        // Code: which session this belongs to and which model answers it.
        session: opts.session, llm: opts.llm,
    };
    if (state.pqIdentity) {
        // Use recipient's contactId as binding — uniquely identifies recipient, known to both parties
        const recipContactId = contact.contactId instanceof Uint8Array
            ? contact.contactId
            : contact.contactIdB58 ? b58decode(contact.contactIdB58) : new Uint8Array(32);
        payload.sig = signContent(state.pqIdentity.signPrivKey, content, payload.timestamp, recipContactId);
        // ML-DSA-65 companion signature (post-quantum). Deliberately NOT wrapped in a
        // try/catch: silently falling back to Ed25519-only would produce exactly the
        // downgraded message that verifyContentHybrid() is built to reject, so a peer
        // who knows our PQ key would drop it. Fail loudly instead of failing silently.
        const { mlDsaSecretKey } = deriveMlDsaKeypair(state.pqIdentity.signPrivKey);
        payload.sig2 = signContentPQ(mlDsaSecretKey, content, payload.timestamp, recipContactId);
    }

    const blob = encryptPayload(sharedSecret, payload);
    // msgId already declared above (also placed inside payload as payload.mid for replay prevention)

    // Send via relay
    const result = await sendDurableEnvelope({
        to,
        type: 'pq_message',
        id: msgId,
        from: state.pqIdentity?.contactIdB58 || from,
        kemCt: b64encode(kemCt),
        blob: b64encode(blob),
        matchTag: b64encode(matchTag),
        timestamp: payload.timestamp,
        // Profile/key housekeeping: delivered as usual, but doesn't wake the recipient's phone.
        ...(/^__(NAME|AGENT|AVATAR|PQKEY|AGENT_MEMORY|AGENT_MEMORY_REQUEST)__:/.test(content) ? { quiet: true } : {}),
        // Hint to relay: forward to this domain if recipient not local.
        // Needed when the client fetched keys directly (e.g. bob@relayB address format)
        // and the relay's remoteKeyCache was never populated.
        ...(contact.relayDomain ? { toRelay: contact.relayDomain } : {}),
    });

    if (!result.delivered && !result.queued) {
        // silent: used for best-effort background sends (e.g. broadcasting an avatar
        // update to every contact) where a toast per failed/offline recipient would spam.
        if (!opts.silent) {
            const msg = result.networkError ? 'Network error — message not sent'
                : result.status === 429 ? 'Rate limited — message not sent, please slow down'
                : 'Recipient is offline — message not delivered';
            showToast(msg, 'warning');
        }
        return null;
    }

    return msgId;
}

// Send a PQ-encrypted message to every member of a group — pairwise fan-out, no shared
// group key. Each member gets their own KEM encapsulation + AES-GCM envelope, exactly like
// xchatSendMessage above, looped once per member. See PLAN.md "Group Chats" for rationale.
async function xchatSendGroupMessage(groupKey, content, opts = {}) {
    const group = state.contacts.get(groupKey);
    if (!group || group.type !== 'group') return null;
    if (!state.pqIdentity) return null;

    const groupIdBytes = b58decode(group.groupId);
    const msgId = Date.now().toString(36) + Math.random().toString(36).slice(2);
    const timestamp = Date.now();
    // Bound to the group, not any single recipient — every member's envelope carries the
    // same signature and verifies it identically using the shared groupId (public anyway).
    const sig = signContent(state.pqIdentity.signPrivKey, content, timestamp, groupIdBytes);
    // Both signatures are computed ONCE here, outside the fan-out map below — signing
    // cost stays O(1) in group size while only bandwidth is O(N). Moving either call
    // inside the map would make a 50-member Ark pay 50 ML-DSA signs per message.
    const { mlDsaSecretKey } = deriveMlDsaKeypair(state.pqIdentity.signPrivKey);
    const sig2 = signContentPQ(mlDsaSecretKey, content, timestamp, groupIdBytes);

    // Build one envelope per member. The crypto is unchanged and deliberately so: each
    // member still gets their OWN ML-KEM encapsulation and AES-GCM ciphertext — there is no
    // shared group key, so removing a member never requires re-keying (see CLAUDE.md).
    // Only the TRANSPORT is batched below.
    const envelopes = [];
    for (const memberContactId of group.members) {
        const contact = state.contacts.get(memberContactId);
        if (!contact?.mlKemPubKey) {
            console.warn('[Group] No keys cached for member', memberContactId.slice(0, 8), '— skipping');
            continue;
        }
        const { kemCt, sharedSecret } = xchatEncapsulate(contact.mlKemPubKey);
        const matchTag = computeMatchTag(sharedSecret);
        const payload = {
            from: state.pqIdentity.contactIdB58,
            type: opts.type || 'text',
            content,
            timestamp,
            mid: msgId, // same inner id for every member — each tracks their own seenMessageIds independently
            groupId: group.groupId,
            sig,
            sig2,
            replyTo: opts.replyTo || undefined,
            linkPreview: opts.linkPreview || undefined,
        };
        const blob = encryptPayload(sharedSecret, payload);
        envelopes.push({
            to: memberContactId,
            type: 'pq_message',
            id: msgId + '-' + memberContactId.slice(0, 8),
            from: state.pqIdentity.contactIdB58,
            kemCt: b64encode(kemCt),
            blob: b64encode(blob),
            matchTag: b64encode(matchTag),
            timestamp,
            ...(contact.relayDomain ? { toRelay: contact.relayDomain } : {}),
        });
    }
    if (!envelopes.length) return null;

    const anyDelivered = await sendEnvelopeFanOut(envelopes);
    return anyDelivered ? msgId : null;
}

// Deliver N envelopes, preferring one batched request over N separate ones.
//
// N separate POSTs is what made large Arks unreliable: each member cost a full round-trip
// AND a unit of the per-IP rate limit, so a big group could trip 429s mid-fan-out and lose
// messages to members at the end of the list. One request removes both problems. The relay
// charges the rate limiter per envelope, so this buys round-trips, never budget.
//
// Falls back to the per-member path automatically when the relay has no batch endpoint
// (404) — federation means you can be talking to a relay older than your client, and a
// hard dependency on a new endpoint would silently break group chat against those.
let _batchUnsupported = false;
async function sendEnvelopeFanOut(envelopes) {
    const BATCH_MAX = 64;   // must not exceed the relay's MAX_BATCH_ENVELOPES
    if (!_batchUnsupported && envelopes.length > 1) {
        try {
            let anyOk = false;
            for (let i = 0; i < envelopes.length; i += BATCH_MAX) {
                const chunk = envelopes.slice(i, i + BATCH_MAX);
                const res = await fetch(`${API_BASE}/api/relay/batch`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ envelopes: chunk }),
                });
                if (res.status === 404) { _batchUnsupported = true; break; }   // old relay — fall through
                if (!res.ok) throw new Error(`batch HTTP ${res.status}`);
                const data = await res.json();
                for (const r of data.results || []) {
                    if (r.delivered || r.queued) anyOk = true;
                    else console.warn('[Group] Send failed for member', String(r.to).slice(0, 8), r.error || '');
                }
            }
            if (!_batchUnsupported) return anyOk;
        } catch (e) {
            console.warn('[Group] Batch fan-out failed, falling back to per-member sends:', e.message);
        }
    }
    // Per-member path: also the durable path (ack + one retry), which the batch endpoint
    // does not do. Batched sends rely on the relay's own delivered/queued report.
    const results = await Promise.allSettled(envelopes.map(async (env) => {
        const r = await sendDurableEnvelope(env);
        if (!r.delivered && !r.queued) {
            console.warn('[Group] Send failed for member', String(env.to).slice(0, 8), r.status || r.networkError || '');
        }
        return r.delivered || r.queued;
    }));
    return results.some((r) => r.status === 'fulfilled' && r.value === true);
}

// Create a group and fan out an invite to every selected member (as a normal 1:1 message —
// see PLAN.md "Group Chats" Step 1). Members must already be resolvable contacts; unresolvable
// ones are skipped with a warning rather than blocking the whole group.
window.createGroup = async function(name, memberContactIds) {
    if (!state.pqIdentity) return;
    const trimmedName = name?.trim();
    if (!trimmedName || !memberContactIds?.length) {
        showToast('Ark needs a name and at least one member', 'error');
        return;
    }

    const groupId = b58encode(crypto.getRandomValues(new Uint8Array(32)));
    const groupKey = `group:${groupId}`;

    const resolvedMembers = [];
    for (const cid of memberContactIds) {
        const c = await getOrCreateContact(cid);
        if (c) resolvedMembers.push(cid);
        else showToast(`Could not resolve ${shortenAddress(cid)} — skipped`, 'warning');
    }
    if (resolvedMembers.length === 0) {
        showToast('No valid members to add', 'error');
        return;
    }

    const group = {
        type: 'group',
        groupId,
        name: trimmedName,
        members: resolvedMembers,
        createdBy: state.pqIdentity.contactIdB58,
        createdAt: Date.now(),
        lastMessage: null,
        unread: 0,
    };
    state.contacts.set(groupKey, group);
    persistGroup(groupKey, group);
    if (!state.messages.has(groupKey)) state.messages.set(groupKey, []);

    // The invite carries the FULL roster (including the creator) — each recipient must
    // derive their own "everyone besides me" list from this, not reuse the creator's own
    // members-minus-self list verbatim (that would omit the creator from every recipient's
    // own fan-out target, since the creator isn't in resolvedMembers at all).
    const fullRoster = [state.pqIdentity.contactIdB58, ...resolvedMembers];
    const invitePayload = `__GROUP_INVITE__:${JSON.stringify({
        groupId, name: trimmedName, members: fullRoster, createdBy: group.createdBy,
    })}`;
    // Fire invites concurrently, not one-at-a-time — and surface any failure instead of
    // only logging it, so a silently-skipped invite doesn't look like it worked.
    const inviteResults = await Promise.allSettled(
        resolvedMembers.map(cid => xchatSendMessage(state.wallet, cid, invitePayload).then(r => ({ cid, ok: !!r })))
    );
    for (const r of inviteResults) {
        if (r.status === 'rejected' || !r.value?.ok) {
            const cid = r.status === 'fulfilled' ? r.value.cid : null;
            console.warn('[Group] Invite send failed for', cid ? cid.slice(0, 8) : '(unknown)', r.reason?.message || '');
            showToast(`Invite may not have reached ${cid ? shortenAddress(cid) : 'a member'} — they may need to be re-invited`, 'warning');
        }
    }

    updateContactsList();
    selectChat(groupKey);
    showToast(`Group "${trimmedName}" created`, 'success');
};

// Accept a pending group invite — creates the local group entry and resolves every
// member's keys (needed for both sending and signature verification).
/** True if `cid` is in this Ark as we know it (members exclude ourselves; the creator counts). */
function _isArkMember(group, cid) {
    return !!cid && !!group && ((group.members || []).includes(cid) || group.createdBy === cid);
}
window.acceptGroupInvite = async function(groupId) {
    const invite = state.pendingGroupInvites.get(groupId);
    if (!invite) return;
    const groupKey = `group:${groupId}`;

    await Promise.allSettled(invite.members.map(cid => getOrCreateContact(cid)));

    const group = {
        type: 'group',
        groupId,
        name: invite.name,
        members: invite.members,
        createdBy: invite.createdBy,
        createdAt: invite.receivedAt || Date.now(),
        lastMessage: null,
        unread: 0,
    };
    state.contacts.set(groupKey, group);
    persistGroup(groupKey, group);
    if (!state.messages.has(groupKey)) state.messages.set(groupKey, loadPersistedMessages(groupKey));

    // Merge in any messages that arrived while this invite was sitting unaccepted — see
    // the buffering note in processIncomingMessage's group-routing block.
    const buffered = state.pendingGroupMessages.get(groupId);
    if (buffered?.length) {
        const msgs = state.messages.get(groupKey);
        // Control markers (__NAME__:, __AVATAR__:, __PQKEY__: …) are normally consumed and
        // discarded by processIncomingMessage BEFORE anything is stored. Buffered messages
        // bypass that path entirely and were being pushed straight into history, so an
        // agent that announced itself before its invite was accepted showed up as a chat
        // bubble reading "__NAME__:Rambo". Apply the same filter here, and honour the
        // markers so the name/avatar/PQ key still register.
        const chatOnly = [];
        for (const bm of buffered) {
            // Buffered before we knew the roster: keep only what members sent.
            if (!_isArkMember(group, bm.senderContactId || bm.from)) continue;
            const c = typeof bm.content === 'string' ? bm.content : '';
            if (c.startsWith('__NAME__:')) { setKnownName(bm.from || bm.senderContactId, c.slice('__NAME__:'.length)); continue; }
            if (c.startsWith('__AGENT__:')) { setKnownAgent(bm.from || bm.senderContactId); continue; }
            if (c.startsWith('__AVATAR__:')) {
                const url = c.slice('__AVATAR__:'.length);
                if (isValidAvatarDataUrl(url)) setKnownAvatar(bm.from || bm.senderContactId, url);
                continue;
            }
            if (c.startsWith('__')) continue;   // every other control marker
            chatOnly.push(bm);
        }
        msgs.push(...chatOnly);
        msgs.sort((a, b) => (a.timestamp || 0) - (b.timestamp || 0));
        persistMessages(groupKey);
        group.lastMessage = msgs[msgs.length - 1];
        state.pendingGroupMessages.delete(groupId);
        persistPendingGroupMessages();
    }

    state.pendingGroupInvites.delete(groupId);
    persistPendingGroupInvites();
    updatePendingInviteBadge();

    renderGroupInvitesList();
    updateContactsList();
    showToast(`Joined "${group.name}"`, 'success');
};

window.declineGroupInvite = function(groupId) {
    if (!state.pendingGroupInvites.has(groupId)) return;
    // Declining is purely local — the group's creator/other members never learn you declined
    // (acceptance/decline state is never sent back to anyone, see the call-invite gating
    // note above). Without blocklisting the groupId, any later roster-refresh broadcast for
    // this group (e.g. someone else being added — see addGroupMember) re-delivers the exact
    // same __GROUP_INVITE__ payload, which this client can't tell apart from a genuinely new
    // invite (it never accepted, so it has no local group record either way) — silently
    // re-populating pendingGroupInvites and popping the badge back up for an invite the user
    // already dismissed. window.declineGroupId (below) blocks that.
    window.declineGroupId(groupId);
};

window.openGroupInvitesModal = function() {
    document.getElementById('groupInvitesModal').classList.remove('hidden');
    renderGroupInvitesList();
};

window.closeGroupInvitesModal = function() {
    document.getElementById('groupInvitesModal').classList.add('hidden');
};

function renderGroupInvitesList() {
    const el = document.getElementById('groupInvitesList');
    if (!el) return;
    const invites = [...state.pendingGroupInvites.values()].sort((a, b) => b.receivedAt - a.receivedAt);
    if (invites.length === 0) {
        el.innerHTML = `<div style="font-size:12px;color:rgba(255,255,255,0.4);padding:8px 0;">No pending invites.</div>`;
        return;
    }
    el.innerHTML = invites.map(inv => {
        const creatorName = inv.createdBy ? shortenAddress(inv.createdBy) : 'someone';
        const waitingCount = state.pendingGroupMessages.get(inv.groupId)?.length || 0;
        return `
            <div class="group-invite-card">
                <div class="group-invite-name">👥 ${escapeHtml(inv.name)}</div>
                <div class="group-invite-meta">
                    <span>Invited by ${escapeHtml(creatorName)}</span>
                    <span class="dot"></span>
                    <span>${inv.members.length + 1} members</span>
                    ${waitingCount > 0 ? `<span class="dot"></span><span>${waitingCount} message${waitingCount > 1 ? 's' : ''} waiting</span>` : ''}
                </div>
                <div class="group-invite-actions">
                    <button class="confirm-btn" data-group-id="${escapeHtml(inv.groupId)}" onclick="acceptGroupInvite(this.dataset.groupId)">Accept</button>
                    <button class="cancel-btn" data-group-id="${escapeHtml(inv.groupId)}" onclick="declineGroupInvite(this.dataset.groupId)">Decline</button>
                </div>
            </div>
        `;
    }).join('');
}

// Leave a group — removes it locally and notifies remaining members so their own
// rosters stay in sync (no re-keying needed, see PLAN.md "Group Chats").
window.leaveGroup = async function(groupKey) {
    const group = state.contacts.get(groupKey);
    if (!group || group.type !== 'group') return;

    const leavePayload = `__GROUP_MEMBER_REMOVED__:${JSON.stringify({
        groupId: group.groupId, memberContactId: state.pqIdentity.contactIdB58,
    })}`;
    await Promise.allSettled(group.members.map(cid =>
        xchatSendMessage(state.wallet, cid, leavePayload)
            .catch(e => console.warn('[Group] Leave notice failed for', cid.slice(0, 8), e.message))
    ));

    state.contacts.delete(groupKey);
    state.messages.delete(groupKey);
    localStorage.removeItem(groupStorageKey(groupKey));
    localStorage.removeItem(msgStorageKey(groupKey));

    if (state.activeChat === groupKey) {
        state.activeChat = null;
        document.getElementById('noChat')?.classList.remove('hidden');
        document.getElementById('chatView')?.classList.add('hidden');
    }
    closeGroupMembersModal();
    updateContactsList();
    showToast(`Left "${group.name}"`, 'info');
};

// Add one member to an existing group. Notifies the new member with a full invite (same
// mechanism as group creation) and notifies existing members via __GROUP_MEMBER_ADDED__ —
// that control message's receive-side handling already existed (processIncomingMessage),
// it just never had a sender-side trigger until now.
window.addGroupMember = async function(groupKey, newMemberContactId) {
    const group = state.contacts.get(groupKey);
    if (!group || group.type !== 'group') return;
    if (group.members.includes(newMemberContactId)) {
        showToast('Already a member', 'info');
        return;
    }

    const resolved = await getOrCreateContact(newMemberContactId);
    if (!resolved) {
        showToast(`Could not resolve ${shortenAddress(newMemberContactId)}`, 'error');
        return;
    }

    group.members.push(newMemberContactId);
    persistGroup(groupKey, group);
    updateContactsList();

    const myId = state.pqIdentity.contactIdB58;
    const fullRoster = [myId, ...group.members];
    const invitePayload = `__GROUP_INVITE__:${JSON.stringify({
        groupId: group.groupId, name: group.name, members: fullRoster, createdBy: group.createdBy,
    })}`;
    const addedPayload = `__GROUP_MEMBER_ADDED__:${JSON.stringify({
        groupId: group.groupId, memberContactId: newMemberContactId,
    })}`;

    try { await xchatSendMessage(state.wallet, newMemberContactId, invitePayload); }
    catch (e) { console.warn('[Group] Add-member invite failed:', e.message); }

    const others = group.members.filter(cid => cid !== newMemberContactId);
    await Promise.allSettled(others.map(cid =>
        xchatSendMessage(state.wallet, cid, addedPayload)
            .catch(e => console.warn('[Group] Member-added notice failed for', cid.slice(0, 8), e.message))
    ));

    // If I'm currently on an active call for this group, ring the new member into it too —
    // otherwise they'd have no way to know a call is even happening (the original
    // group-call-invite fan-out only reached members who existed at call-start time; this
    // person wasn't one of them). Existing participants' mesh discovery (group-call-join
    // echo-back, xchat-calls.js) already handles them correctly once they join, since
    // group.members has been updated everywhere via the __GROUP_MEMBER_ADDED__ notice above —
    // this just closes the "how do they find out" gap.
    window.inviteNewMemberToActiveGroupCall?.(groupKey, newMemberContactId);

    if (state.activeChat === groupKey) openGroupMembersModal();
    showToast(`Added ${shortenAddress(newMemberContactId)} to "${group.name}"`, 'success');
};

window.openAddGroupMemberModal = function() {
    if (!_groupMembersModalKey) return;
    const group = state.contacts.get(_groupMembersModalKey);
    if (!group) return;

    const el = document.getElementById('addGroupMemberList');
    const eligible = [...state.contacts.entries()].filter(
        ([key, c]) => !isGroupKey(key) && key !== DEMO_ADDRESS && c && !group.members.includes(key)
    );
    if (eligible.length === 0) {
        el.innerHTML = `<div style="font-size:12px;color:rgba(255,255,255,0.4);padding:8px 0;">No eligible contacts — everyone you know is already in this Ark.</div>`;
    } else {
        el.innerHTML = eligible.map(([key, c]) => {
            const label = c.x1nsName ? escapeHtml(c.x1nsName) : escapeHtml(shortenAddress(key));
            return `
            <label class="group-member-row">
                <input type="checkbox" class="add-group-member-checkbox" value="${escapeHtml(key)}">
                <div class="gm-avatar">${gmAvatarHtml(key, c.x1nsName || key)}</div>
                <span class="gm-name">${label}</span>
            </label>`;
        }).join('');
    }
    document.getElementById('addGroupMemberModal').classList.remove('hidden');
};

window.closeAddGroupMemberModal = function() {
    document.getElementById('addGroupMemberModal').classList.add('hidden');
};

window.submitAddGroupMembers = async function() {
    const checked = [...document.querySelectorAll('.add-group-member-checkbox:checked')].map(el => el.value);
    if (checked.length === 0) { showToast('Select at least one contact', 'error'); return; }
    const groupKey = _groupMembersModalKey;
    closeAddGroupMemberModal();
    for (const cid of checked) await addGroupMember(groupKey, cid);
};

let _groupMembersModalKey = null;

window.openGroupMembersModal = function() {
    const groupKey = state.activeChat;
    const group = state.contacts.get(groupKey);
    if (!group || group.type !== 'group') return;
    _groupMembersModalKey = groupKey;

    document.getElementById('groupMembersModalTitle').textContent = group.name;
    try { renderArkInviteLinks(groupKey); } catch (e) { console.warn('[Ark] invite links', e); }
    const el = document.getElementById('groupMembersList');
    const myId = state.pqIdentity.contactIdB58;
    const memberRow = (label, contactId, avatarSeed, youTag) => `
        <div class="group-member-list-row">
            <div class="gm-avatar">${gmAvatarHtml(contactId, avatarSeed)}</div>
            <span class="gm-dot"></span>
            <span class="gm-id">${label}</span>
            ${youTag ? '<span class="gm-you-tag">You</span>' : ''}
        </div>`;
    const rows = [
        memberRow(escapeHtml(shortenAddress(myId)), myId, myId, true),
        ...group.members.map(cid => {
            const c = state.contacts.get(cid);
            const label = c?.x1nsName ? escapeHtml(c.x1nsName) : escapeHtml(shortenAddress(cid));
            return memberRow(label, cid, c?.x1nsName || cid, false);
        }),
    ];
    el.innerHTML = rows.join('');
    document.getElementById('groupMembersCount').textContent = `${group.members.length + 1} members`;
    document.getElementById('groupMembersLeaveBtn').setAttribute('onclick', `leaveGroup('${groupKey.replace(/'/g, "\\'")}')`);
    document.getElementById('groupMembersModal').classList.remove('hidden');
};

window.closeGroupMembersModal = function() {
    document.getElementById('groupMembersModal').classList.add('hidden');
};

// Right-click menu on a group's sidebar row — "Group info" / "Leave group".
let _groupCtxKey = null;
window.showGroupSidebarCtxMenu = function(event, groupKey) {
    event.preventDefault();
    event.stopPropagation();
    _groupCtxKey = groupKey;

    const menu = document.getElementById('groupSidebarCtxMenu');
    const W = menu.offsetWidth || 180, H = menu.offsetHeight || 90;
    let x = event.clientX, y = event.clientY;
    if (x + W > window.innerWidth - 8) x = window.innerWidth - W - 8;
    if (y + H > window.innerHeight - 8) y = window.innerHeight - H - 8;
    menu.style.left = x + 'px';
    menu.style.top = y + 'px';
    menu.style.display = 'block';
};

function hideGroupSidebarCtxMenu() {
    const menu = document.getElementById('groupSidebarCtxMenu');
    if (menu) menu.style.display = 'none';
}
window.hideGroupSidebarCtxMenu = hideGroupSidebarCtxMenu;

window.ctxDoGroupInfo = function() {
    if (!_groupCtxKey) return;
    if (state.activeChat !== _groupCtxKey) selectChat(_groupCtxKey);
    openGroupMembersModal();
};

window.ctxDoLeaveGroup = function() {
    if (!_groupCtxKey) return;
    leaveGroup(_groupCtxKey);
};

document.addEventListener('click', (e) => {
    if (!document.getElementById('groupSidebarCtxMenu')?.contains(e.target)) hideGroupSidebarCtxMenu();
});

// Right-click menu on a 1:1 contact's sidebar row — Copy address / Search / Delete.
let _contactCtxAddress = null;
window.showContactSidebarCtxMenu = function(event, address) {
    event.preventDefault();
    event.stopPropagation();
    _contactCtxAddress = address;

    const menu = document.getElementById('contactSidebarCtxMenu');
    const W = menu.offsetWidth || 180, H = menu.offsetHeight || 120;
    let x = event.clientX, y = event.clientY;
    if (x + W > window.innerWidth - 8) x = window.innerWidth - W - 8;
    if (y + H > window.innerHeight - 8) y = window.innerHeight - H - 8;
    menu.style.left = x + 'px';
    menu.style.top = y + 'px';
    menu.style.display = 'block';
};

function hideContactSidebarCtxMenu() {
    const menu = document.getElementById('contactSidebarCtxMenu');
    if (menu) menu.style.display = 'none';
}
window.hideContactSidebarCtxMenu = hideContactSidebarCtxMenu;

window.ctxDoCopyAddress = function() {
    if (!_contactCtxAddress) return;
    navigator.clipboard.writeText(_contactCtxAddress);
    showToast('Address copied!', 'success');
};

window.ctxDoSearchMessages = function() {
    if (!_contactCtxAddress) return;
    if (state.activeChat !== _contactCtxAddress) selectChat(_contactCtxAddress);
    toggleMessageSearchBar();
};

window.ctxDoDeleteConversation = function() {
    if (!_contactCtxAddress) return;
    if (state.activeChat !== _contactCtxAddress) selectChat(_contactCtxAddress);
    openDeleteConvModal();
};

document.addEventListener('click', (e) => {
    if (!document.getElementById('contactSidebarCtxMenu')?.contains(e.target)) hideContactSidebarCtxMenu();
});

async function sendReadReceipts(contactAddress) {
    if (!state.wallet) return;
    // Groups have no single recipient socket — `to` would be the local `group:<id>` key,
    // which isn't a contactId. That always failed, but silently; since /api/relay started
    // format-validating `to` it fails as a visible 400 on every group chat you open.
    // Per-member read receipts aren't implemented (see the Group Chats notes), so the
    // correct behaviour is simply not to send one.
    if (isGroupKey(contactAddress)) return;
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

/**
 * THE CHAIN IS THE TRUTH — verify a contact's keys against their on-chain anchor.
 *
 * A relay is untrusted infrastructure. Until now the browser client only did this for
 * keys that arrived via FEDERATION; keys served by your own home relay were trusted
 * outright. That was the gap: a malicious home relay could serve substituted keys for a
 * contact you had never spoken to and read the conversation from the very first message.
 * The `keyHash` TOFU pin only detects a key CHANGING later — it cannot help if the first
 * key you ever saw was already the attacker's. Both agent runtimes already fail closed
 * here; the browser client now matches them.
 *
 * FAILS CLOSED on mismatch, on a missing anchor, and on an unreachable chain. A hostile
 * relay proxies /api/rpc, so treating "RPC failed" as "probably fine" would hand it a
 * trivial way to disable the check — deny availability instead, loudly.
 *
 * @returns {Promise<{ok: boolean, reason: string}>}
 */
const _onChainKeyCache = new Map();   // contactId -> { ok, reason, at }
const ONCHAIN_KEY_TTL = 10 * 60 * 1000;

async function verifyContactKeysOnChain(contactId, mlKemPubKey, signPubKey) {
    const cached = _onChainKeyCache.get(contactId);
    if (cached && Date.now() - cached.at < ONCHAIN_KEY_TTL) return cached;

    let result;
    try {
        const web3 = await getWeb3();
        if (!web3) throw new Error('web3 unavailable');
        const anchor = await lookupIdentityAnchor(contactId, verifyRpcUrl(), web3);
        if (!anchor?.keyHash) {
            result = { ok: false, reason: 'no on-chain anchor — this identity has not been registered on X1' };
        } else {
            const asBytes = (v) => (v instanceof Uint8Array ? v : b64decode(v));
            const computed = computeKeyHash(asBytes(mlKemPubKey), asBytes(signPubKey));
            result = anchor.keyHash.every((b, i) => b === computed[i])
                ? { ok: true, reason: 'verified on-chain' }
                : { ok: false, reason: 'KEY MISMATCH — the relay served keys that do not match the blockchain' };
        }
    } catch (e) {
        result = { ok: false, reason: `could not reach the blockchain to verify (${e.message})` };
    }
    result.at = Date.now();
    // Only cache successes — a failure may be transient, and caching it would keep a
    // legitimate contact unusable for ten minutes after one RPC blip.
    if (result.ok) _onChainKeyCache.set(contactId, result);
    return result;
}
window.verifyContactKeysOnChain = verifyContactKeysOnChain;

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
        // Key change detection (TOFU): if we've seen this contact before with a different
        // keyHash, warn loudly — the relay may be serving substituted keys.
        //
        // SECURITY (round-3 audit, High): this check, and the matching re-verification in
        // loadPersistedContacts, were both DEAD CODE — the contact object constructed just
        // below never set a `keyHash` field at all, so `existing?.keyHash` was always
        // undefined, `persistContact` always wrote `keyHash: null`, and
        // loadPersistedContacts' `if (saved.keyHash)` guard never ran either. The entire
        // trust-on-first-use defense against a relay silently swapping a contact's keys
        // mid-conversation was therefore inert in every code path that used it. Computing
        // and storing it here is what actually arms both checks.
        const existing = state.contacts.get(address);
        // keys.* arrive as base64 strings from a relay lookup but as Uint8Array from the
        // local/cached paths. b64decode() on a Uint8Array throws InvalidCharacterError in
        // atob, which killed getOrCreateContact — and since processIncomingMessage awaits
        // it, every message from that contact was silently dropped.
        // THE CHAIN IS THE TRUTH. Verify before adopting, not after — TOFU pinning below
        // only catches a key that CHANGES, never a first key that was already forged.
        const chain = await verifyContactKeysOnChain(address, keys.mlKemPubKey, keys.signPubKey);
        if (!chain.ok) {
            console.error('[SECURITY] Refusing keys for', address.slice(0, 8), '—', chain.reason);
            showToast(`Cannot verify this contact against the blockchain — ${chain.reason}`, 'error');
            state.pendingContacts.delete(address);
            return null;
        }
        const asBytes = (v) => (v instanceof Uint8Array ? v : b64decode(v));
        const freshHash = b64encode(computeKeyHash(asBytes(keys.mlKemPubKey), asBytes(keys.signPubKey)));
        if (existing?.keyHash && freshHash !== existing.keyHash) {
            console.error('[SECURITY] Key mismatch for contact', address.slice(0,8), '— relay may be substituting keys!');
            showToast('⚠️ Contact key changed unexpectedly — possible relay attack!', 'error');
            state.pendingContacts.delete(address);
            return null;
        }
        // A contact's PQ key is write-once locally (same rule as __PQKEY__): keep whatever
        // we already pinned, and only adopt a relay-supplied one when there's nothing yet.
        const pqKey = existing?.mlDsaPubKey || await vetPeerPqKey(address, keys.mlDsaPubKey);
        const contact = { mlKemPubKey: keys.mlKemPubKey, signPubKey: keys.signPubKey, contactIdB58: keys.contactIdB58,
                           keyHash: freshHash, mlDsaPubKey: pqKey || null,
                           x1nsName: keys.x1nsName || existing?.x1nsName || null, lastMessage: null, unread: 0 };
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
    // NOTE: recording msg.id is deliberately deferred until after the match-tag check
    // below. POST /api/relay is unauthenticated by design, so anyone who knows your
    // contactId — i.e. everyone you have ever talked to — can push arbitrary envelopes at
    // you. Recording the outer id here, before anything proves the envelope was even
    // encrypted to you, let such a flood evict real entries from the 5000-entry cap,
    // including the `mid:` records that provide inner replay protection. That is a
    // remotely-triggerable way to re-open the replay window. The match tag cannot be
    // produced without the KEM shared secret, so gating on it means only envelopes
    // genuinely encapsulated to our public key can consume cache space.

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

        // Proven encapsulated to our key — only now does this envelope get to occupy a
        // slot in the bounded replay cache. See the note at the top of this function.
        state.seenMessageIds.add(msg.id);
        persistSeenId(msg.id);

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
        // The seen-id cache holds 5000 ids, so on its own it stops a replay only until the id
        // is evicted — after that a relay could deliver an old envelope again and its control
        // message would take effect again (an old Ark roster re-adding a removed member, an old
        // edit reverting text). Nothing legitimate arrives after the relay queue's 7-day TTL, so
        // a signed timestamp older than 8 days (or a day ahead) is refused. `mid` is required:
        // every client sets it, and without it there is no inner replay protection at all.
        if (typeof payload.mid !== 'string' || !payload.mid || payload.mid.length > 128) {
            console.warn('[Process] message without an inner mid — refused');
            return null;
        }
        const _sentAt = Number(payload.timestamp);
        if (!Number.isFinite(_sentAt) || _sentAt < Date.now() - 8 * 86400_000 || _sentAt > Date.now() + 86400_000) {
            console.warn('[Process] message timestamp outside the replay window — refused');
            return null;
        }
        if (state.seenMessageIds.has('mid:' + payload.mid)) {
            console.warn('[Process] Duplicate inner mid — relay replay rejected', payload.mid);
            return null;
        }
        state.seenMessageIds.add('mid:' + payload.mid);
        persistSeenId('mid:' + payload.mid);

        const content = payload.content || '';
        const isGroupMsg = !!payload.groupId;

        // Ensure the sender (payload.from == contactAddress here) is registered locally —
        // needed for both 1:1 and group messages, since group signature verification uses
        // the sender's own key record, not the group's (groups have no signing key).
        await getOrCreateContact(contactAddress);

        // ── Ed25519 signature verification — ENFORCED ──────────────────────────
        // All pq_message payloads MUST carry a valid Ed25519 signature.
        // Unsigned messages are dropped — the transition grace window is closed.
        const senderContact = state.contacts.get(contactAddress);
        const senderPubKey = senderContact?.signPubKey;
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
        // 1:1 messages bind to our own contactId (proves "sent to me"); group messages bind
        // to the shared groupId instead (proves "sent to this group") — see PLAN.md.
        const bindId = isGroupMsg ? b58decode(payload.groupId) : state.pqIdentity.contactId;

        // ── Hybrid Ed25519 + ML-DSA-65 verification ────────────────────────────
        // Both signatures are mandatory. A sender whose ML-DSA key we don't have is looked up
        // now, and refused if no valid key can be obtained.
        let senderMlDsaPub = safeMlDsaPub(senderContact?.mlDsaPubKey);
        if (!senderMlDsaPub) {
            const pq = await requirePeerPqKey(contactAddress);
            if (pq.status === 'refuse') {
                console.error('[Process] SECURITY: refusing Ed25519-only message from', contactAddress.slice(0, 8), '—', pq.why);
                return null;
            }
            senderMlDsaPub = safeMlDsaPub(pq.key);
        }
        const verdict = verifyContentHybrid(
            { signPubKey: senderPubKey, mlDsaPubKey: senderMlDsaPub },
            payload, content, payload.timestamp, bindId,
        );
        if (!verdict.ok) {
            console.error('[Process] Signature INVALID —', verdict.reason, '— dropping msg', msg.id, 'from', contactAddress.slice(0, 8));
            return null;
        }

        // Authenticity + integrity confirmed — tell the sender we actually got this envelope,
        // whatever it turns out to be (chat message, buffered group message, invite, control
        // message). Enables their delivery-confirmed retry (see sendDurableEnvelope).
        sendDeliveryAck(msg.from, msg.id);

        const senderContactId = contactAddress; // keep before contactAddress is remapped to the group key below

        // ── Group routing ──────────────────────────────────────────────────────
        // Route into the group's own conversation thread instead of a 1:1 thread with the
        // sender.
        if (isGroupMsg) {
            const groupKey = `group:${payload.groupId}`;
            const group = state.contacts.get(groupKey);
            if (state.declinedGroupIds.has(payload.groupId)) return null;
            if (!group || group.type !== 'group') {
                // Not a member yet. Buffer unconditionally rather than requiring a pending
                // invite to already exist for this groupId — the invite and this message are
                // two independent relay deliveries with no ordering guarantee between them,
                // so a message can legitimately arrive (and get processed) before its own
                // invite does, especially if the creator sends a message soon after creating
                // the group. Requiring pendingGroupInvites.has(...) first meant that race
                // silently dropped the message instead of buffering it — "works sometimes,
                // not others" depending on delivery timing, not a deterministic bug. Merged
                // into history whenever the invite is accepted, in whatever order everything
                // arrived (see acceptGroupInvite). Bounded so spamming bogus groupIds can't
                // grow this indefinitely — a real invite for a real group will always be
                // well under these caps.
                const MAX_PENDING_GROUPS = 20;
                const MAX_MSGS_PER_GROUP = 200;
                let buffered = state.pendingGroupMessages.get(payload.groupId);
                if (!buffered && state.pendingGroupMessages.size >= MAX_PENDING_GROUPS) {
                    console.warn('[Process] Too many pending unknown groups — dropping message for', payload.groupId);
                    return null;
                }
                buffered = buffered || [];
                if (buffered.length < MAX_MSGS_PER_GROUP) {
                    buffered.push({
                        id: msg.id,
                        from: msg.from,
                        to: state.wallet,
                        content,
                        replyTo: payload.replyTo || null,
                        linkPreview: payload.linkPreview || null,
                        // payload.timestamp (signed, verified above), NOT msg.timestamp — the
                        // outer envelope timestamp is unsigned and travels outside the Ed25519
                        // signature, so anyone re-wrapping an already-legitimately-decrypted
                        // payload (e.g. into a fresh envelope with a new mid, to dodge the
                        // seenMessageIds dedup) could otherwise pick an arbitrary "now" for
                        // display while replaying old, but genuinely signed, content.
                        timestamp: payload.timestamp,
                        direction: 'received',
                        senderContactId,
                        readAt: null,
                    });
                    state.pendingGroupMessages.set(payload.groupId, buffered);
                    persistPendingGroupMessages();
                }
                return null;
            }
            // SECURITY: an Ark message must come from someone in that Ark. The signature
            // proves who sent it, not that they belong here; without this anyone who learned
            // a groupId could post into it under any display name they chose.
            if (!_isArkMember(group, senderContactId) && !content.startsWith('__GROUP_INVITE__:')) {
                console.warn('[Group] Dropping a message in', payload.groupId, 'from a non-member');
                return null;
            }
            contactAddress = groupKey;
        }

        // ── Call signals ───────────────────────────────────────────────────────
        if (!isGroupMsg && window.tryHandleCallSignal?.(content, contactAddress)) return null;

        // ── Group membership control messages ──────────────────────────────────
        if (content.startsWith('__ARK_JOIN_REQUEST__:')) {
            try {
                const req = JSON.parse(content.slice('__ARK_JOIN_REQUEST__:'.length));
                if (req.token) handleArkJoinRequest(String(req.token), senderContactId);
            } catch (_) {}
            return null;   // never rendered as a chat bubble
        }
        if (content.startsWith('__GROUP_INVITE__:')) {
            try {
                const invite = JSON.parse(content.slice('__GROUP_INVITE__:'.length));
                if (invite.groupId && Array.isArray(invite.members) && !state.declinedGroupIds.has(invite.groupId)) {
                    const groupKey = `group:${invite.groupId}`;
                    // invite.members is the FULL roster (including the creator) — my own
                    // "everyone besides me" list is that roster minus my own contactId, not
                    // the roster as-is (which would omit whoever invited me).
                    const myContactId = state.pqIdentity.contactIdB58;
                    const myMembers = invite.members.filter(cid => cid !== myContactId);

                    const existing = state.contacts.get(groupKey);
                    if (existing?.type === 'group') {
                        // Already a member — this is a roster refresh, not a new invite.
                        // SECURITY: the same bar as __GROUP_MEMBER_ADDED__/REMOVED__ below.
                        // Without it, anyone who learned the groupId could send an "invite"
                        // naming themselves (and themselves as creator) and replace every
                        // member's roster, receiving the Ark's fan-out from then on.
                        if (!_isArkMember(existing, senderContactId)) {
                            console.warn('[Group] Ignoring roster refresh for', invite.groupId, '— sender is not a member');
                            return null;
                        }
                        // Only the creator may replace the roster; any other member may only add.
                        const isCreator = !!existing.createdBy && existing.createdBy === senderContactId;
                        const next = isCreator ? myMembers : [...new Set([...existing.members, ...myMembers])];
                        await Promise.allSettled(next.map(cid => getOrCreateContact(cid)));
                        existing.name = (isCreator && invite.name) || existing.name;
                        existing.members = next;
                        existing.createdBy = existing.createdBy || invite.createdBy;   // never re-assigned
                        persistGroup(groupKey, existing);
                        updateContactsList();
                    } else {
                        // New invite — hold for explicit accept/decline rather than
                        // auto-joining silently (see PLAN.md "Group Chats").
                        state.pendingGroupInvites.set(invite.groupId, {
                            groupId: invite.groupId,
                            name: invite.name || 'Ark',
                            members: myMembers,
                            createdBy: invite.createdBy || null,
                            receivedAt: Date.now(),
                        });
                        persistPendingGroupInvites();
                        updatePendingInviteBadge();
                        showToast(`New Ark invite: "${invite.name || 'Ark'}" — see Ark Invites`, 'info', 5000);
                    }
                }
            } catch (e) { console.warn('[Group] Invalid invite payload:', e.message); }
            return null;
        }
        if (content.startsWith('__GROUP_MEMBER_ADDED__:') || content.startsWith('__GROUP_MEMBER_REMOVED__:')) {
            const removed = content.startsWith('__GROUP_MEMBER_REMOVED__:');
            try {
                const prefixLen = removed ? '__GROUP_MEMBER_REMOVED__:'.length : '__GROUP_MEMBER_ADDED__:'.length;
                const { groupId, memberContactId } = JSON.parse(content.slice(prefixLen));
                const groupKey = `group:${groupId}`;
                const group = state.contacts.get(groupKey);
                if (group?.type === 'group' && memberContactId) {
                    // SECURITY (round-3 audit, High): roster mutations must come from
                    // someone actually IN the group. The envelope's Ed25519 signature
                    // proves WHO sent this, but nothing previously checked that they had
                    // any relationship to the group at all — so anyone who learned a
                    // groupId (it travels in every group message payload, and any current
                    // or former member has it) could inject an arbitrary contactId into
                    // every member's local roster and silently receive the group's entire
                    // future fan-out, or evict real members from each other's rosters.
                    // Membership here stays advisory/client-side by design (see the Group
                    // Chats notes in CLAUDE.md — there's no cryptographic membership
                    // enforcement), but "the sender must at least be a member" is the
                    // minimum bar and costs nothing.
                    const senderIsMember = senderContactId
                        && (group.members.includes(senderContactId) || group.createdBy === senderContactId);
                    if (!senderIsMember) {
                        console.warn('[Group] Ignoring roster change for', groupId,
                            '— sender', senderContactId?.slice(0, 8), 'is not a member of this group');
                        return null;
                    }
                    // A member may remove themselves (leaveGroup) or be removed by the
                    // creator; nobody else gets to evict a third party.
                    if (removed && memberContactId !== senderContactId && group.createdBy !== senderContactId) {
                        console.warn('[Group] Ignoring removal of', memberContactId?.slice(0, 8),
                            '— only the creator or the member themselves may remove them');
                        return null;
                    }
                    if (removed) {
                        group.members = group.members.filter(m => m !== memberContactId);
                    } else if (!group.members.includes(memberContactId)) {
                        await getOrCreateContact(memberContactId);
                        group.members.push(memberContactId);
                    }
                    persistGroup(groupKey, group);
                    updateContactsList();
                }
            } catch (e) { console.warn('[Group] Invalid membership payload:', e.message); }
            return null;
        }

        // ── Special payloads ───────────────────────────────────────────────────
        if (content.startsWith('__PAYMENT_CANCEL__:')) {
            try {
                const cancel = JSON.parse(content.slice(19));
                if (cancel.requestId) state.cancelledRequestIds.add(cancel.requestId);
            } catch (_) {}
            // Fall through — still stored as a chat bubble
        }
        if (content.startsWith('__AVATAR__:')) {
            try {
                const dataUrl = content.slice('__AVATAR__:'.length);
                if (isValidAvatarDataUrl(dataUrl)) {
                    // General cache keyed by the actual sender (works inside a group too,
                    // where contactAddress is the GROUP key, not the individual member) —
                    // used to render member avatars in group UI regardless of whether
                    // that member is also a direct 1:1 contact of yours.
                    setKnownAvatar(senderContactId, dataUrl);
                    // Also mirrors onto the sidebar contact entry for a direct 1:1 sender.
                    if (!isGroupMsg) {
                        const c = state.contacts.get(contactAddress);
                        if (c) { c.avatar = dataUrl; persistContact(contactAddress, c); }
                    }
                    updateContactsList();
                }
            } catch (_) {}
            return null;
        }
        if (content.startsWith('__NAME__:')) {
            try {
                // Chosen display name, broadcast mainly by agents (their name isn't derived
                // from an x1nsName the way a human's optionally is). Same sender-keyed cache
                // approach as __AVATAR__ above (state.knownNames, not per-contact storage) —
                // works for a name heard inside a group too, where contactAddress is the
                // group key rather than the individual member who sent it.
                setKnownName(senderContactId, content.slice('__NAME__:'.length));
                updateContactsList();
                if (state.activeChat === contactAddress) renderMessages();
            } catch (_) {}
            return null;
        }
        if (content.startsWith('__AGENT__:')) {
            if (setKnownAgent(senderContactId)) {
                updateContactsList();
                if (state.activeChat === contactAddress) renderMessages();
                // An agent just identified itself: the open chat (1:1 or Ark) may now get a panel.
                if (state.activeChat === contactAddress || state.activeChat === senderContactId) {
                    try { updateAgentPanelForChat(state.activeChat); } catch (_) {}
                }
            }
            return null;
        }
        // Memory you hold for an agent you talk to (see xchat-agent-capsule.js). 1:1 only.
        if (content === CAPSULE_REQUEST) {
            if (!isGroupMsg) answerCapsuleRequest(senderContactId);
            return null;
        }
        if (content.startsWith(CAPSULE_PREFIX)) {
            if (!isGroupMsg) storeAgentCapsule(senderContactId, content);
            return null;
        }
        if (content.startsWith('__PQKEY__:')) {
            try {
                // Peer exchange of the sender's ML-DSA-65 public key.
                //
                // This control message is itself Ed25519-verified above before we get
                // here, so the PQ key arrives authenticated by the sender's existing,
                // currently-unbroken signing key. That is the whole transitional trust
                // model: bind the PQ key NOW, while Ed25519 still holds.
                //
                // TRUST-ON-FIRST-USE, then IMMUTABLE. Once stored, a *different* key for
                // the same contact is refused, mirroring the write-once on-chain identity
                // anchor. Without this, an attacker who later broke Ed25519 could simply
                // send a fresh __PQKEY__ and replace the peer's real PQ key with their
                // own — re-opening the exact hole the PQ upgrade exists to close.
                // ON-CHAIN VERIFICATION (length check, chain check, TOFU fallback) lives in
                // vetPeerPqKey — shared with the relay-lookup adoption path in
                // getOrCreateContact/startNewChat so both can't drift apart.
                const keyB64 = await vetPeerPqKey(senderContactId, content.slice('__PQKEY__:'.length).trim());
                if (!keyB64) return null;
                const c = state.contacts.get(senderContactId);
                if (c) {
                    if (c.mlDsaPubKey && c.mlDsaPubKey !== keyB64) {
                        console.error('[PQ] REFUSED ML-DSA key change for', senderContactId.slice(0, 8),
                                      '— a contact\'s PQ key is write-once. Possible key-substitution attempt.');
                        return null;
                    }
                    if (!c.mlDsaPubKey) {
                        c.mlDsaPubKey = keyB64;
                        persistContact(senderContactId, c);
                        console.log('[PQ] Stored ML-DSA key for', senderContactId.slice(0, 8),
                                    '— messages from them now require a valid sig2');
                    }
                }
            } catch (_) {}
            return null;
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
                // A non-string here would be written straight into stored history; the cap
                // is generous (file cards are JSON and can be long) but bounded.
                if (typeof newContent !== 'string' || newContent.length > 100000) return null;
                // Scoped to this conversation — but that was the ONLY check, and it is not
                // enough. An edit rewrites stored message text, and the rewritten text is
                // never re-verified against anything: the original message's signature
                // covered the ORIGINAL content, and this control message's signature only
                // proves who sent the edit, not that they wrote what is being edited. So
                // any peer could rewrite ANY message in the thread — including the ones YOU
                // sent, in your own history — and inside an Ark any member could rewrite
                // any other member's words. That silently turns an end-to-end authenticated
                // transcript into an attacker-editable one, which is worse than having no
                // edit feature at all, because the UI still presents it as authentic.
                //
                // Only the AUTHOR may edit their own message. In a 1:1 thread every
                // 'received' message came from this contact. In a group, messages carry the
                // true sender in senderContactId, so require an exact match there.
                const msgs = state.messages.get(contactAddress) || [];
                const m = msgs.find(m => m.id === targetId);
                if (!m) return null;
                const isAuthor = m.direction === 'received'
                    && (!isGroupMsg || m.senderContactId === senderContactId);
                if (!isAuthor) {
                    console.warn('[Process] Refused edit of a message', senderContactId?.slice(0, 8),
                                 'did not author — possible transcript-tampering attempt');
                    return null;
                }
                m.content = newContent; m.text = newContent; m.edited = true;
                persistMessages(contactAddress);
                if (state.activeChat === contactAddress) renderMessages();
            } catch (_) {}
            return null;
        }

        // Which coding session this answers. The always-on (Node) runtime doesn't tag its
        // replies: they belong to whatever we last asked.
        let session;
        if (!isGroupMsg && _isCodeChat(contactAddress)) {
            const tag = typeof payload.session === 'string' && /^[a-z0-9]{4,20}$/.test(payload.session) ? payload.session
                : (state.messages.get(contactAddress) || []).findLast((m) => m.direction === 'sent')?.session;
            if (tag && tag !== 'main') session = tag;
        }

        return {
            id: msg.id,
            from: msg.from,
            to: state.wallet,
            content,
            session,
            replyTo: payload.replyTo || null,
            linkPreview: payload.linkPreview || null,
            // See the group-buffer branch above: use the SIGNED inner timestamp for display,
            // not the unsigned outer envelope one.
            timestamp: payload.timestamp,
            direction: 'received',
            contactAddress,
            senderContactId: isGroupMsg ? senderContactId : undefined,
            readAt: null,
        };
    } catch (e) {
        console.error('[Process] Unexpected error:', e);
        return null;
    }
}

// ============================================================================
// PROFILE PICTURE (peer-exchanged, not published anywhere central)
// ============================================================================
//
// Deliberately NOT stored on the relay or in /api/identity — that would make avatars
// fetchable by anyone who knows a contactId, a new public-PII surface this app doesn't
// have today. Instead your avatar rides along as an ordinary encrypted control message
// (`__AVATAR__:<data URL>`) to people you've actually exchanged messages with — same
// trust model, same transport, same "relay only ever sees ciphertext" guarantee as
// everything else. Nobody sees it who you haven't messaged.

const AVATAR_MAX_LEN = 60000; // ~44KB decoded — generous for a small square JPEG, bounded
const AVATAR_DATA_URL_RE = /^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/;

function isValidAvatarDataUrl(s) {
    return typeof s === 'string' && s.length > 0 && s.length <= AVATAR_MAX_LEN && AVATAR_DATA_URL_RE.test(s);
}

// Stylish default placeholder (no picture set) — a plain letter/glyph beats a blank
// circle or a cutesy emoji. Reused for your own profile, contacts, and agents.
function defaultAvatarIconHtml(size = '60%') {
    return `<svg width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="#00ffff" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" style="opacity:0.55;">
        <circle cx="12" cy="8" r="4"/><path d="M4 20c0-4 3.5-6 8-6s8 2 8 6"/>
    </svg>`;
}

// Small "this is an agent" mark — a plain glyph, not an emoji. Distinct from
// defaultAvatarIconHtml (a person, used for "no picture set") so an agent badge
// still reads as "agent" even next to a human contact who also has no picture.
function agentBadgeIconHtml() {
    return `<svg width="60%" height="60%" viewBox="0 0 24 24" fill="none" stroke="#00ffff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
        <rect x="4" y="8" width="16" height="12" rx="2"/><path d="M12 8V4"/><circle cx="12" cy="3" r="1" fill="#00ffff"/>
        <circle cx="9" cy="14" r="1.2" fill="#00ffff" stroke="none"/><circle cx="15" cy="14" r="1.2" fill="#00ffff" stroke="none"/>
    </svg>`;
}

function myAvatarKey() {
    return state.pqIdentity ? `xchat-my-avatar-${state.pqIdentity.contactIdB58}` : null;
}

function loadMyAvatar() {
    const key = myAvatarKey();
    if (!key) return;
    const saved = lsGet(key);
    state.myAvatar = isValidAvatarDataUrl(saved) ? saved : null;
    updateWalletDisplay();
}

function saveMyAvatar(dataUrl) {
    const key = myAvatarKey();
    if (!key || !isValidAvatarDataUrl(dataUrl)) return;
    state.myAvatar = dataUrl;
    lsSet(key, dataUrl);
    updateWalletDisplay();
    updateContactsList();
    renderProfileModal();
}

function clearMyAvatar() {
    const key = myAvatarKey();
    state.myAvatar = null;
    if (key) lsSet(key, null);
    updateWalletDisplay();
    renderProfileModal();
}

// The wallet badge itself is a deliberately minimal compact chip with no visible
// avatar circle (see `.wallet-badge-avatar { display:none }` on mobile and the hidden
// `#walletAvatar` ghost element kept only so old JS references don't throw) — so THIS
// modal, not the badge, is the one place your own picture is actually shown back to you.
window.openProfileModal = function () {
    if (!state.pqIdentity) { showToast('Connect first', 'warning'); return; }
    renderProfileModal();
    document.getElementById('profileModal')?.classList.remove('hidden');
};
window.closeProfileModal = function () {
    document.getElementById('profileModal')?.classList.add('hidden');
};
function renderProfileModal() {
    const preview = document.getElementById('profileAvatarPreview');
    const removeBtn = document.getElementById('profileRemoveBtn');
    if (preview) {
        preview.innerHTML = isValidAvatarDataUrl(state.myAvatar)
            ? `<img src="${state.myAvatar}" alt="" style="width:100%;height:100%;object-fit:cover;">`
            : defaultAvatarIconHtml();
    }
    if (removeBtn) removeBtn.classList.toggle('hidden', !isValidAvatarDataUrl(state.myAvatar));
}

// Resize/compress a picked image file down to a small square JPEG data URL, cropped
// to a centered square (cover-fit) so it renders cleanly in the round/square avatar slots.
function resizeAvatarFile(file, size = 128) {
    return new Promise((resolve, reject) => {
        if (!file.type.startsWith('image/')) { reject(new Error('Not an image file')); return; }
        const img = new Image();
        const url = URL.createObjectURL(file);
        img.onload = () => {
            URL.revokeObjectURL(url);
            try {
                const canvas = document.createElement('canvas');
                canvas.width = size; canvas.height = size;
                const ctx = canvas.getContext('2d');
                const scale = Math.max(size / img.width, size / img.height);
                const w = img.width * scale, h = img.height * scale;
                ctx.drawImage(img, (size - w) / 2, (size - h) / 2, w, h);
                resolve(canvas.toDataURL('image/jpeg', 0.75));
            } catch (e) { reject(e); }
        };
        img.onerror = () => { URL.revokeObjectURL(url); reject(new Error('Could not load image')); };
        img.src = url;
    });
}

window.openAvatarPicker = function () {
    if (!state.pqIdentity) { showToast('Connect first', 'warning'); return; }
    document.getElementById('avatarFileInput')?.click();
};

window.onAvatarFileSelected = async function (input) {
    const file = input.files?.[0];
    input.value = ''; // allow picking the same file again later
    if (!file) return;
    try {
        const dataUrl = await resizeAvatarFile(file, 128);
        if (!isValidAvatarDataUrl(dataUrl)) { showToast('Could not process that image — try a smaller/simpler one', 'error'); return; }
        saveMyAvatar(dataUrl);
        showToast('Profile picture saved', 'success');
        broadcastMyAvatar();
    } catch (e) {
        showToast('Failed to set profile picture: ' + e.message, 'error');
    }
};

window.removeMyAvatar = function () {
    clearMyAvatar();
    showToast('Profile picture removed (contacts who already have it locally aren\'t notified)', 'info');
};

// General contactId -> avatar cache, separate from state.contacts — a group member may
// share their picture without ever being a direct 1:1 contact of yours. Used to render
// group member avatars. Capped and persisted per-wallet.
const KNOWN_AVATARS_MAX = 500;
function knownAvatarsKey() { return state.wallet ? `xchat-known-avatars-${state.wallet}` : null; }
function loadKnownAvatars() {
    const key = knownAvatarsKey();
    if (!key) return;
    const saved = lsGet(key, {});
    state.knownAvatars = new Map(Object.entries(saved).filter(([, v]) => isValidAvatarDataUrl(v)));
}
// Renders a group-member-row avatar: known picture (yours or one they've shared) > letters.
function gmAvatarHtml(contactId, letterSeed) {
    const pic = contactId === state.pqIdentity?.contactIdB58 ? state.myAvatar : state.knownAvatars?.get(contactId);
    return isValidAvatarDataUrl(pic) ? `<img src="${pic}" alt="" style="width:100%;height:100%;object-fit:cover;">` : escapeHtml(getAvatarLetters(letterSeed));
}
function setKnownAvatar(contactId, dataUrl) {
    if (!contactId || !isValidAvatarDataUrl(dataUrl)) return;
    if (!state.knownAvatars) state.knownAvatars = new Map();
    state.knownAvatars.set(contactId, dataUrl);
    if (state.knownAvatars.size > KNOWN_AVATARS_MAX) {
        state.knownAvatars.delete(state.knownAvatars.keys().next().value);
    }
    const key = knownAvatarsKey();
    if (key) lsSet(key, Object.fromEntries(state.knownAvatars));
}

// contactId -> chosen display name, broadcast by agents via __NAME__: (humans already
// have an optional display name — their x1nsName — so this is primarily how an agent's
// name reaches people who haven't set an x1nsName-equivalent for it). Same cache shape
// and persistence pattern as knownAvatars.
const KNOWN_NAMES_MAX = 500;
function knownNamesKey() { return state.wallet ? `xchat-known-names-${state.wallet}` : null; }
function loadKnownNames() {
    const key = knownNamesKey();
    if (!key) return;
    const saved = lsGet(key, {});
    state.knownNames = new Map(Object.entries(saved).filter(([, v]) => typeof v === 'string' && v.length > 0 && v.length <= 60));
}
function setKnownName(contactId, name) {
    const trimmed = String(name || '').trim().slice(0, 60);
    if (!contactId || !trimmed) return;
    if (!state.knownNames) state.knownNames = new Map();
    state.knownNames.set(contactId, trimmed);
    if (state.knownNames.size > KNOWN_NAMES_MAX) {
        state.knownNames.delete(state.knownNames.keys().next().value);
    }
    const key = knownNamesKey();
    if (key) lsSet(key, Object.fromEntries(state.knownNames));
}
// contactIds that told us, in a signed message of their own (__AGENT__:), that they are an
// AI agent. Shown as a robot badge next to the name. It is the sender's own claim: the relay
// never sees it, so it can neither add nor remove the badge. A human claiming to be an
// agent gains nothing; an agent that never says so shows as an ordinary contact.
const KNOWN_AGENTS_MAX = 2000;
function knownAgentsKey() { return state.wallet ? `xchat-known-agents-${state.wallet}` : null; }
function loadKnownAgents() {
    const key = knownAgentsKey();
    const saved = key ? lsGet(key, []) : [];
    state.knownAgents = new Set(Array.isArray(saved) ? saved.filter((v) => typeof v === 'string' && v.length <= 64) : []);
}
function setKnownAgent(contactId) {
    if (!contactId || typeof contactId !== 'string' || contactId.length > 64) return false;
    if (!state.knownAgents) state.knownAgents = new Set();
    if (state.knownAgents.has(contactId)) return false;
    state.knownAgents.add(contactId);
    if (state.knownAgents.size > KNOWN_AGENTS_MAX) state.knownAgents.delete(state.knownAgents.values().next().value);
    const key = knownAgentsKey();
    if (key) lsSet(key, [...state.knownAgents]);
    return true;
}
function isAgentContact(contactId) {
    return !!contactId && (state.knownAgents?.has(contactId) || _myAgentContactIds().has(contactId));
}

// ── Memory you hold for agents (capsules) ───────────────────────────────────────
// An agent you talk to sends you its memory of your conversation; you keep the newest
// copy in your own encrypted storage and give it back when the agent has lost its own
// (new machine, wiped disk). It is MAC'd by the agent, so we can read it but not alter it.
const AGENT_CAPSULES_MAX = 20;
// Encrypted localStorage is shared with message history and lsSet swallows quota errors, so
// capsules get a hard budget — otherwise filling it would silently stop history from saving.
const AGENT_CAPSULES_MAX_CHARS = 400_000;
// Agents only send a capsule after answering us, and only an agent we wrote to may ask for
// one back: a stranger can't fill our storage or make our client answer them.
function _haveWrittenTo(contactId) {
    return (state.messages.get(contactId) || []).some((m) => m.direction === 'sent');
}
function agentCapsulesKey() { return state.wallet ? `xchat-agent-capsules-${state.wallet}` : null; }
function loadAgentCapsules() {
    const key = agentCapsulesKey();
    const saved = key ? lsGet(key, null) : null;
    return saved && typeof saved === 'object' ? saved : {};
}
function getAgentCapsule(agentId) {
    const text = loadAgentCapsules()[agentId];
    return text ? parseCapsule(text) : null;
}
function storeAgentCapsule(agentId, text) {
    const me = state.pqIdentity?.contactIdB58;
    const cap = parseCapsule(text);
    // Only the agent's own memory of a conversation with us.
    if (!cap || !me || cap.agent !== agentId || cap.user !== me || !_haveWrittenTo(agentId)) return;
    const key = agentCapsulesKey(); if (!key) return;
    const all = loadAgentCapsules();
    const old = all[agentId] ? parseCapsule(all[agentId]) : null;
    if (old && (cap.seq < old.seq || (cap.seq === old.seq && cap.at <= old.at))) {
        // A lower counter means the agent lost its memory and didn't get our copy (its wait
        // ran out). Keep ours and offer it again — it merges a late capsule — rather than
        // overwrite the fuller memory with the fresh one.
        if (cap.seq < old.seq) answerCapsuleRequest(agentId);
        return;
    }
    delete all[agentId];
    all[agentId] = text;   // newest last; the oldest are dropped first
    const ids = Object.keys(all);
    let chars = ids.reduce((n, k) => n + all[k].length, 0);
    while (ids.length > 1 && (ids.length > AGENT_CAPSULES_MAX || chars > AGENT_CAPSULES_MAX_CHARS)) {
        const k = ids.shift(); chars -= all[k].length; delete all[k];
    }
    lsSet(key, all);
    if (state.activeChat === agentId && _apChat === agentId) { try { renderAgentPanel(); } catch (_) {} }
}
const _capsuleAnsweredAt = new Map();
function answerCapsuleRequest(agentId) {
    const me = state.pqIdentity?.contactIdB58;
    if (!me || !_haveWrittenTo(agentId)) return;
    if (Date.now() - (_capsuleAnsweredAt.get(agentId) || 0) < 30_000) return;   // no ping-pong
    _capsuleAnsweredAt.set(agentId, Date.now());
    if (_capsuleAnsweredAt.size > 200) _capsuleAnsweredAt.delete(_capsuleAnsweredAt.keys().next().value);
    // Only ever the capsule that agent itself made, for this conversation.
    const text = loadAgentCapsules()[agentId];
    const reply = text && getAgentCapsule(agentId)?.agent === agentId ? text : CAPSULE_NONE;
    xchatSendMessage(me, agentId, reply, { type: 'text', silent: true }).catch(() => {});
}
window.apDownloadCapsule = function () {
    const text = loadAgentCapsules()[_apChat]; if (!text) return;
    const url = URL.createObjectURL(new Blob([text.slice(CAPSULE_PREFIX.length)], { type: 'application/json' }));
    const a = document.createElement('a'); a.href = url; a.download = `agent-memory-${_apChat.slice(0, 8)}.json`; a.click();
    setTimeout(() => URL.revokeObjectURL(url), 3000);
};
function _apRenderCapsule() {
    const cap = getAgentCapsule(_apChat);
    let h = `<div class="ap-section-note" style="margin-top:14px"><b>Memory you hold.</b> After it answers, this agent sends you what it remembers of this chat. You keep it on this device; if the agent's machine loses its memory, it asks you for this copy and carries on. You can read it but not change it.</div>`;
    if (!cap) return h + `<div class="ap-empty">Nothing yet. Agents updated before Dec 2026 don't send it.</div>`;
    h += `<div class="ap-item"><div class="ap-item-head"><span class="ap-item-title">Updated ${escapeHtml(new Date(cap.at).toLocaleString())}</span><button class="ap-mini" onclick="window.apDownloadCapsule()">Download</button></div>`;
    if (cap.summary) h += `<div class="ap-section-note" style="margin:4px 0">${escapeHtml(cap.summary)}</div>`;
    if (cap.facts.length) h += `<ul style="margin:4px 0 4px 16px;padding:0;font-size:12px">${cap.facts.map((f) => `<li>${escapeHtml(f)}</li>`).join('')}</ul>`;
    h += `<div class="ap-section-note" style="margin:4px 0 0">${cap.turns.length} recent message${cap.turns.length === 1 ? '' : 's'} included.</div></div>`;
    return h;
}
// Small inline robot icon placed right after an agent's name.
// ONE robot badge, after the name: for agents that say so (__AGENT__) and for your own agents
// (which you know are agents even before their marker arrives).
function agentNameBadgeHtml(contactId, mine = false) {
    return (mine || isAgentContact(contactId)) ? `<span class="agent-name-badge" title="AI agent">${agentBadgeIconHtml()}</span>` : '';
}

// Best display name for a contactId: a broadcast name (agents), then x1nsName (humans
// who opted in), then a shortened address as the last resort.
function bestDisplayName(contactId) {
    return state.knownNames?.get(contactId) || state.contacts.get(contactId)?.x1nsName || shortenAddress(contactId);
}

// Best-effort fan-out to every known 1:1 contact — silent (no toast) since some will
// routinely be offline; they'll still get it queued/on their next reconnect via the
// normal durable-send path, same as any other message.
function broadcastMyAvatar() {
    if (!state.myAvatar || !state.pqIdentity) return;
    const payload = '__AVATAR__:' + state.myAvatar;
    for (const [address] of state.contacts) {
        if (isGroupKey(address)) continue; // no shared identity to attach a 1:1 avatar to yet
        xchatSendMessage(state.pqIdentity.contactIdB58, address, payload, { type: 'text', silent: true }).catch(() => {});
    }
}

// Announce our ML-DSA-65 public key to a peer so they can start requiring `sig2`
// from us. Same peer-exchange convention as __AVATAR__/__NAME__ — deliberately NOT
// published to the relay or on-chain in this phase, so no server change and no
// mainnet program upgrade is needed for message signing to go post-quantum.
function pqKeyPayload() {
    if (!state.pqIdentity) return null;
    const { mlDsaPubKey } = deriveMlDsaKeypair(state.pqIdentity.signPrivKey);
    return '__PQKEY__:' + b64encode(mlDsaPubKey);
}

function sendPqKeyTo(address) {
    const payload = pqKeyPayload();
    if (!payload || isGroupKey(address)) return;
    xchatSendMessage(state.pqIdentity.contactIdB58, address, payload, { type: 'text', silent: true }).catch(() => {});
}

// Fan out once per connected session. Cheap relative to its value: it's ~2.6KB of
// key per contact, sent once, and it's what flips every subsequent message with
// that peer from "Ed25519 only" to "both signatures required".
let _pqKeyBroadcastDone = false;
function broadcastPqKey() {
    if (_pqKeyBroadcastDone || !state.pqIdentity) return;
    const payload = pqKeyPayload();
    if (!payload) return;
    _pqKeyBroadcastDone = true;
    for (const [address] of state.contacts) {
        if (isGroupKey(address)) continue;
        xchatSendMessage(state.pqIdentity.contactIdB58, address, payload, { type: 'text', silent: true }).catch(() => {});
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

// Sign with the wallet that HOLDS the name, which need not be the wallet this account signs in
// with (Face ID and no-wallet accounts have no extension wallet at all). Throws a message that
// is shown to the user as is.
async function _signWithNameHolder(name, message) {
    let owner = null;
    try {
        const r = await fetch(`${API_BASE}/api/x1ns/resolve/${encodeURIComponent(name)}`, { signal: AbortSignal.timeout(10000) });
        if (r.ok) { const d = await r.json(); owner = d.owner || d.address || null; }
    } catch (_) { /* the relay checks ownership again when the claim is submitted */ }
    const short = (a) => `${a.slice(0, 6)}…${a.slice(-4)}`;
    const signWith = async (provider) => {
        let r;
        try { r = await provider.signMessage(message, 'utf8'); } catch (_) { throw new Error('Wallet signature cancelled'); }
        const sig = r?.signature || r;
        return sig instanceof Uint8Array ? sig : new Uint8Array(sig);
    };
    if (state.walletProvider && (!owner || owner === state.wallet)) return { wallet: state.wallet, sig: await signWith(state.walletProvider) };
    if (!state.walletProvider && owner && owner === state.wallet) {   // name sent to this account's own built-in wallet
        const raw = localStorage.getItem(SOFT_SEED_KEY), seed = raw ? b58decode(raw) : null;
        if (seed?.length === 32) return { wallet: owner, sig: await signRaw(seed, message) };
    }
    const provider = window.x1Wallet || window.x1 || window.x1_wallet || window.backpack || window.phantom?.solana || window.solana;
    const held = owner ? `${name} is held by wallet ${short(owner)}.` : '';
    if (!provider) throw new Error(`${held} Open Kryptark in the browser where that wallet's extension is installed, then link it again.`.trim());
    let wallet;
    try { wallet = (await provider.connect()).publicKey.toString(); } catch (_) { throw new Error('Wallet connection cancelled'); }
    if (owner && wallet !== owner) throw new Error(`${held} Your extension is on ${short(wallet)}: switch it to the wallet holding the name and try again.`);
    return { wallet, sig: await signWith(provider) };
}

// Full name claim flow: signs with both xchat key and Solana wallet, submits to relay.
// Relay verifies X1NS ownership via X1NS API then stores name → contactId.
async function submitX1nsClaim(name) {
    if (!state.pqIdentity) { showToast('Sign in first', 'error'); return; }
    const normName  = name.toLowerCase().trim();
    const contactId = state.pqIdentity.contactIdB58;
    const timestamp = Math.floor(Date.now() / 1000);
    const claimMsg  = new TextEncoder().encode(`kryptark-name-claim:v1:${normName}:${contactId}:${timestamp}`);

    // Sign with xchat Ed25519 signPrivKey (proves contactId ownership)
    const xchatSigBytes = await signRaw(state.pqIdentity.signPrivKey, claimMsg);
    const xchatSig2 = signRequestPQ(deriveMlDsaKeypair(state.pqIdentity.signPrivKey).mlDsaSecretKey, 'claim-name', claimMsg);

    const btn = document.getElementById('x1nsClaimConfirmBtn');
    const statusEl = document.getElementById('x1nsNameStatus');
    if (btn) btn.disabled = true;
    if (statusEl) { statusEl.textContent = 'Approve the signature in the wallet that holds the name…'; statusEl.style.color = ''; }
    let walletPubBytes, walletSigBytes;
    try {
        const signed = await _signWithNameHolder(normName, claimMsg);
        walletSigBytes = signed.sig;
        walletPubBytes = b58decode(signed.wallet);
        if (walletPubBytes?.length !== 32) throw new Error('Could not decode wallet public key');
    } catch (e) {
        if (statusEl) { statusEl.textContent = e.message; statusEl.style.color = '#ff6666'; }
        if (btn) btn.disabled = false;
        return;
    }
    if (statusEl) statusEl.textContent = 'Verifying ownership on id.x1.xyz…';

    try {
        const res = await fetch(`${API_BASE}/api/identity/claim-name`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                name:         normName,
                contactId,
                walletPubkey: b64encode(walletPubBytes),
                xchatSig:     b64encode(xchatSigBytes),
                xchatSig2,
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
        if (_wlLinkingName === normName) {   // came from Publish: carry on where it stopped
            _wlLinkingName = null;
            window.openWebLauncherPanel();
            document.getElementById('wlDomainInput').value = normName;
            window.wlPublish();
        }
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

window.closeX1nsModal = function(cancelled) {
    if (cancelled) _wlLinkingName = null;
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
        statusEl.textContent = 'Format: alice.x1';
        statusEl.style.color = '#ff6666';
        return;
    }
    if (availBadge) { availBadge.textContent = '…'; availBadge.style.color = '#aaa'; }
    checkX1nsAvailability(val).then(result => {
        if (!result) { if (availBadge) { availBadge.textContent = 'lookup failed'; availBadge.style.color = '#ff6666'; } return; }
        // .x1 lives at id.x1.xyz (preferred registry); .xnt/.xen still at x1ns.xyz.
        const registry = result.registry || (val.endsWith('.x1') ? 'id.x1.xyz' : 'x1ns.xyz');
        if (result.available === false || result.available === 'false') {
            if (availBadge) { availBadge.textContent = 'registered'; availBadge.style.color = '#ffaa44'; }
            statusEl.textContent = `${val} is registered on ${registry} — if it is yours, link it below`;
            statusEl.style.color = '#ffaa44';
        } else {
            if (availBadge) { availBadge.textContent = 'available'; availBadge.style.color = '#00ffcc'; }
            statusEl.textContent = `${val} is available — register it at ${registry} first, then link here`;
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
    // GUARD BOTH STATES. state.relayWs is only assigned on auth_success (deliberately —
    // an unauthenticated socket must never be treated as live), which leaves a window
    // between `new WebSocket()` and auth completing where this function could be called
    // again and open a SECOND socket for the same contactId. Both then authenticate, and
    // the relay's one-connection-per-identity rule closes the first with
    // "1001 Replaced by new connection" — producing an endless connect/replace loop in a
    // single tab, during which messages are delivered into sockets that are about to die.
    // Observed in production as an owner never receiving Ark join requests.
    if (state.relayWs || state._relayConnecting) return;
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

    state._relayConnecting = true;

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
                // Server sent a 32-byte nonce — sign a domain-separated digest of it,
                // never the raw nonce (see buildAuthChallengeDigest doc comment: a
                // malicious relay could otherwise use this as a signing oracle for
                // forged message content).
                const nonce = b64decode(data.nonce);
                const sig = signRaw(state.pqIdentity.signPrivKey, buildAuthChallengeDigest(nonce));
                // ML-DSA companion signature. Its own domain tag (MLDSA_AUTH_DOMAIN), so
                // an auth signature can never be replayed as a message-content signature.
                const { mlDsaSecretKey } = deriveMlDsaKeypair(state.pqIdentity.signPrivKey);
                const sig2 = signAuthChallengePQ(mlDsaSecretKey, nonce);
                // The public key rides along so a relay holding an older entry without it can
                // check it against the on-chain commitment and adopt it.
                const mlDsaPubKey = b64encode(deriveMlDsaKeypair(state.pqIdentity.signPrivKey).mlDsaPubKey);
                ws.send(JSON.stringify({ type: 'auth_response', sig: b64encode(sig), sig2, mlDsaPubKey }));
                return;

            } else if (data.type === 'auth_success') {
                // Auth verified — now register as live connection
                ws._authComplete = true;
                syncSignedOutUi();
                state.relayWs = ws;
                state._relayConnecting = false;   // handshake finished; guard released
                updateConnectionStatus(true);
                state.historyLoaded = true;
                updateContactsList();
                renderMessages();
                console.log('[Relay] Auth OK — connection live');
                try { window.initBrowserAgents?.(); } catch (e) { console.warn('[Agent] init', e); }
                // An invite link opened before the identity was ready is stashed by
                // handleArkInviteLinkFromUrl; replay it here because EVERY login path
                // converges on auth_success — wiring individual paths missed the common one.
                replayPendingArkInvite().catch((e) => console.warn('[Ark] replay', e));
                // An unanchored identity is refused by every peer, so verify it is actually
                // on-chain rather than assuming registration succeeded.
                setTimeout(() => { checkMyIdentityAnchored().catch(() => {}); }, 4000);
                // Announce our ML-DSA key once per connected session so peers can begin
                // requiring sig2 from us. Deferred slightly so it never competes with the
                // queue flush that follows auth_success.
                setTimeout(() => { try { broadcastPqKey(); } catch (e) { console.warn('[PQ] key broadcast', e); } }, 2000);
                // Both login paths converge here, so this guarantees the on-chain PQ
                // commitment exists regardless of how the user got connected.
                setTimeout(() => { catchUpPqAnchor().catch(() => {}); }, 3000);
                // Push subscriptions belong to one relay and can be dropped by the browser.
                setTimeout(() => { syncPush().catch((e) => console.warn('[Push]', e.message)); }, 5000);
                return;

            } else if (data.type === 'pq_message') {
                const decrypted = await processIncomingMessage(data);
                if (decrypted) {
                    notifyIfHidden();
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
                    // No toast for a coding session's answer that is on screen already.
                    if (!(state.activeChat === decrypted.contactAddress && _isCodeChat(state.activeChat) && _sessionOf(decrypted) === _codeSid && !_agentsViewOpen())) showNewMessageToast();
                }
            } else if (data.type === 'call_signal') {
                if (data.from && data.signal?.text) {
                    // Verify END-TO-END before acting on it. The relay already checked the
                    // signature, but that is worthless against a malicious relay — and an
                    // altered SDP means a swapped DTLS fingerprint, i.e. a media MITM.
                    // See verifyIncomingSignal in xchat-calls.js.
                    (async () => {
                        const ok = window.verifyIncomingSignal
                            ? await window.verifyIncomingSignal(data.from, data.signal.text, data.sigV2, data.timestamp, data.sigV3)
                            : true;
                        if (ok) window.tryHandleCallSignal?.(data.signal.text, data.from);
                    })();
                }
            } else if (data.type === 'typing') {
                showTypingIndicator(data.from);
            } else if (data.type === 'read_receipt') {
                if (Array.isArray(data.messageIds)) {
                    for (const id of data.messageIds) updateMessageReadStatus(id, data.readAt);
                }
            } else if (data.type === 'delivery_ack') {
                if (data.ackFor) handleDeliveryAck(data.ackFor);
            } else if (data.type === 'message_deleted' || data.type === 'conversation_cleared') {
                // Dropped — these relay-level plaintext frames are unauthenticated.
                // Delete/clear actions must travel inside PQ-encrypted pq_message payloads.
            }
        } catch (e) {
            console.error('[Relay] Parse error:', e);
        }
    };

    // onerror is always followed by onclose per spec, but a stuck guard would deadlock
    // every future reconnect — strictly worse than the duplicate-socket bug it prevents.
    ws.onerror = () => { state._relayConnecting = false; updateConnectionStatus(false); };

    ws.onclose = (event) => {
        state._relayConnecting = false;   // release the guard or reconnects deadlock
        updateConnectionStatus(false);
        if (state.relayWs === ws) state.relayWs = null;

        if (!state.wallet) return; // intentional logout — don't reconnect

        // ── Displaced by another session ────────────────────────────────────────
        // The relay allows ONE live connection per identity: a second session
        // authenticating for the same contactId closes this one with 1001. Blindly
        // reconnecting turns that into a fight neither side wins — both sessions loop
        // forever, every message is delivered into a socket that is about to die, and
        // the rate limiter eventually starts refusing everything. Observed exactly that:
        // an Ark owner never received join requests because their socket never lived
        // long enough to be the live one.
        //
        // So stop, and say so. This is a real state the user can resolve (close the other
        // tab, or take over here) — an endless silent loop is not.
        if (event?.code === 1001 && /replaced/i.test(event?.reason || '')) {
            state._displacedCount = (state._displacedCount || 0) + 1;
            if (state._displacedCount >= 2) {
                console.warn('[Relay] This account is live in another session — not reconnecting.');
                showToastHtml(
                    `<div style="line-height:1.6"><b>This account is open somewhere else.</b><br>
                     Kryptark allows one live connection per identity, so messages are arriving
                     in that session, not this one. Close the other tab or device — or take over here.<br>
                     <button onclick="window.takeOverRelayConnection()" style="margin-top:8px;
                       background:rgba(0,255,255,0.15);border:1px solid rgba(0,255,255,0.5);color:#00ffff;
                       padding:4px 12px;cursor:pointer;font-family:inherit;font-size:12px;">Use here instead</button>
                     </div>`, 'error', 120000);   // long-lived: 0 would dismiss instantly
                updateConnectionStatus(false);
                return;   // deliberately no reconnect — that is what caused the loop
            }
        } else {
            state._displacedCount = 0;   // an unrelated drop is not a displacement fight
        }

        // Track failure timestamps for failover decision.
        // Was >=2 within 30s — too trigger-happy: a single ordinary server restart (deploying
        // a fix, `pm2 restart`) causes exactly one disconnect+reconnect blip, but if the
        // client's own reconnect attempt also happened to land during the brief restart
        // window, that's a second "failure" within the same 30s and failover fired anyway —
        // silently and permanently switching this client to a different relay (persisted in
        // localStorage['xchat-relay-url']) over what was really just a few seconds of restart
        // downtime. This was a real, repeat source of "why is my client talking to
        // kryptark.com" confusion this session. Requiring 3 within a tighter 20s window still
        // catches a genuinely down relay quickly, but a single restart blip no longer trips it.
        const now = Date.now();
        state._relayFailures = (state._relayFailures || []).filter(t => now - t < 20_000);
        state._relayFailures.push(now);

        if (state._relayFailures.length >= 3) {
            console.log(`[Relay] Repeated disconnect (code ${event?.code ?? '?'}`
                + `${event?.reason ? ' — ' + event.reason : ''}) — attempting failover...`);
            performRelayFailover();
        } else {
            console.log(`[Relay] Disconnected (code ${event?.code ?? '?'}${event?.reason ? ' — ' + event.reason : ''}${event?.wasClean ? ', clean' : ', unclean'}) — reconnecting in 3s...`);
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


// Reconnect after being displaced by another session. Deliberately manual: doing it
// automatically is precisely the loop this exists to stop. Whichever session the user
// picks wins, and the other one is told the same thing rather than silently fighting back.
window.takeOverRelayConnection = function () {
    state._displacedCount = 0;
    showToast('Reconnecting here — the other session will be disconnected', 'info');
    connectRelay();
};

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
    if (content.startsWith('__INVOICE__:'))          return '🧾 Invoice';
    if (content.startsWith('__REACTION__:') || content.startsWith('__EDIT__:')) return '';
    if (content.startsWith('__CALL_EVENT__:')) {
        try {
            const evt = JSON.parse(content.slice('__CALL_EVENT__:'.length));
            const icon = evt.isVideo ? '🎥' : '📞';
            const verbs = { started: 'Call started', joined: 'Joined the call', left: 'Left the call' };
            return `${icon} ${verbs[evt.event] || 'Call update'}`;
        } catch (_) { return '📞 Call update'; }
    }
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

// ── In-chat message search ───────────────────────────────────────────────────
// Client-side only: scans state.messages.get(state.activeChat) in memory — no
// eager loading of other contacts, no persisted index, nothing written to disk.

// Build comparable lowercase text for a message. Mirrors getMessagePreview's
// JSON-envelope unwrapping but skips marker-only messages (payments/reactions/
// edits aren't meaningful search targets).
function getSearchableText(message) {
    const content = message?.content;
    if (!content) return '';
    if (content.startsWith('__PAYMENT_') || content.startsWith('__REACTION__:') || content.startsWith('__EDIT__:')) return '';
    if (content.startsWith('{')) {
        try {
            const p = JSON.parse(content);
            const parts = [];
            if (p.text) parts.push(p.text);
            if (p.file?.name) parts.push(p.file.name);
            return parts.join(' ').toLowerCase();
        } catch (_) { return ''; }
    }
    return content.toLowerCase();
}

window.injectSearchButton = function(address) {
    if (!address || address === 'VAULT' || address === 'STARRED' || address === 'DEMO') return;
    const actions = document.querySelector('.chat-header-actions');
    if (!actions) return;
    if (actions.querySelector('.msg-search-btn')) return;

    const btn = document.createElement('button');
    btn.className = 'msg-search-btn';
    btn.title = 'Search in this chat';
    btn.innerHTML = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>`;
    btn.addEventListener('click', toggleMessageSearchBar);
    actions.appendChild(btn);
};

function ensureMessageSearchBar() {
    let bar = document.getElementById('msgSearchBar');
    if (bar) return bar;
    const chatView = document.getElementById('chatView');
    const messagesContainer = document.getElementById('messagesContainer');
    if (!chatView || !messagesContainer) return null;

    bar = document.createElement('div');
    bar.id = 'msgSearchBar';
    bar.className = 'msg-search-bar hidden';
    bar.innerHTML = `
        <div class="msg-search-input-row">
            <input type="text" id="msgSearchInput" placeholder="Search in this chat...">
            <button id="msgSearchClose" title="Close">✕</button>
        </div>
        <div class="msg-search-results" id="msgSearchResults"></div>
    `;
    chatView.insertBefore(bar, messagesContainer);

    document.getElementById('msgSearchClose').addEventListener('click', closeMessageSearchBar);

    let debounceTimer = null;
    const input = document.getElementById('msgSearchInput');
    input.addEventListener('input', function() {
        clearTimeout(debounceTimer);
        const q = this.value;
        debounceTimer = setTimeout(() => runMessageSearch(q), 150);
    });
    input.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeMessageSearchBar(); });

    // Event delegation for result clicks — data attribute + listener, not inline
    // onclick with interpolated message IDs (matches this codebase's XSS-safety
    // convention for anything derived from message content).
    document.getElementById('msgSearchResults').addEventListener('click', (e) => {
        const hit = e.target.closest('.msg-search-hit');
        if (hit?.dataset.msgSearchId) window.scrollToMessage(hit.dataset.msgSearchId);
    });

    return bar;
}

function toggleMessageSearchBar() {
    const bar = ensureMessageSearchBar();
    if (!bar) return;
    if (bar.classList.contains('hidden')) {
        bar.classList.remove('hidden');
        document.getElementById('msgSearchInput')?.focus();
    } else {
        closeMessageSearchBar();
    }
}

function closeMessageSearchBar() {
    const bar = document.getElementById('msgSearchBar');
    if (!bar) return;
    bar.classList.add('hidden');
    const input = document.getElementById('msgSearchInput');
    if (input) input.value = '';
    const results = document.getElementById('msgSearchResults');
    if (results) results.innerHTML = '';
}

function runMessageSearch(query) {
    const resultsEl = document.getElementById('msgSearchResults');
    if (!resultsEl) return;
    const q = query.trim().toLowerCase();
    if (!q) { resultsEl.innerHTML = ''; return; }
    const words = q.split(/\s+/).filter(Boolean);

    const msgs = _shownMessages(state.activeChat);
    const hits = [];
    for (const m of msgs) {
        const text = getSearchableText(m);
        if (!text) continue;
        if (words.every(w => text.includes(w))) hits.push(m);
    }
    hits.sort((a, b) => (b.timestamp || 0) - (a.timestamp || 0));
    const top = hits.slice(0, 20);

    if (top.length === 0) {
        resultsEl.innerHTML = `<div class="msg-search-empty">No matches</div>`;
        return;
    }
    resultsEl.innerHTML = top.map(m => {
        const text = getSearchableText(m);
        const snippet = escapeHtml(text.length > 80 ? text.slice(0, 77) + '...' : text);
        const time = escapeHtml(formatTime(m.timestamp || 0));
        return `<div class="msg-search-hit" data-msg-search-id="${escapeHtml(m.id)}">
            <div class="msg-search-snippet">${snippet}</div>
            <div class="msg-search-time">${time}</div>
        </div>`;
    }).join('');
}

function updateContactsList() {
    try {
        // Defensive re-sync every time the sidebar redraws (far more frequent than the
        // specific accept/decline/receive call sites) — closes off any path where the
        // "Group invites" badge could drift out of sync with the real pending count and
        // keep showing after the last invite was resolved.
        updatePendingInviteBadge();

        const list = document.getElementById('contactsList');
        if (!list) return;
        // Read the sidebar search box directly (rather than taking a param) so every
        // existing updateContactsList() call site — triggered on new messages, contact
        // changes, etc. — keeps respecting whatever the user currently has typed,
        // instead of the filter getting silently reset by an unrelated re-render.
        const filterQ = (document.getElementById('searchInput')?.value || '').trim().toLowerCase();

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

        const myAgentIds = _myAgentContactIds();
        for (const [address, contact] of sorted) {
            if (!address || !contact) continue;
            const isGroup = contact.type === 'group';
            if (filterQ) {
                const nameMatch = (isGroup ? contact.name : contact.x1nsName || '').toLowerCase().includes(filterQ);
                const addrMatch = address.toLowerCase().includes(filterQ);
                if (!nameMatch && !addrMatch) continue;
            }

            const isActive = state.activeChat === address;
            const preview = contact._typing ? 'typing...' : getMessagePreview(contact.lastMessage?.content);
            const time = contact.lastMessage ? formatTime(contact.lastMessage.timestamp) : '';

            // SECURITY (round-3 audit): a JS-string-escape (backslash before `'`) is NOT
            // HTML-attribute escaping — a `"` in address (e.g. a malicious groupId from an
            // accepted group invite, which has no charset validation) would still break out
            // of the onclick="..." attribute itself. Use escapeHtml + a data-* attribute
            // instead, matching the established safe pattern used elsewhere in this file.
            const escapedAddress = escapeHtml(address);

            const displayName = isGroup ? escapeHtml(contact.name) : escapeHtml(bestDisplayName(address));
            const avatarClass = isGroup ? 'avatar-group' : getAvatarClass(address);
            const avatarLetters = isGroup ? getAvatarLetters(contact.name) : getAvatarLetters(address);
            // Only marks agents YOU created/manage on this device — there's no protocol-level
            // "this contactId is an agent" flag yet, so someone else's agent still renders as
            // a normal contact (see the agent docs for why that's a bigger, separate change).
            const isMyAgent = !isGroup && myAgentIds.has(address);

            const ctxAttr = isGroup
                ? ` oncontextmenu="showGroupSidebarCtxMenu(event,this.dataset.addr)"`
                : ` oncontextmenu="showContactSidebarCtxMenu(event,this.dataset.addr)"`;
            html += `
                <div class="contact-item ${isActive ? 'active' : ''}" data-addr="${escapedAddress}" onclick="selectChat(this.dataset.addr)"${ctxAttr}>
                    <div class="contact-avatar ${avatarClass}">${contact.avatar ? `<img src="${contact.avatar}" alt="" style="width:100%;height:100%;object-fit:cover;">` : avatarLetters}</div>
                    <div class="contact-info">
                        <div class="contact-name">${isGroup ? '👥 ' : ''}${displayName}${isGroup ? '' : agentNameBadgeHtml(address, isMyAgent)}</div>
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
    // Explicit character-map replace — not a DOM textContent/innerHTML roundtrip.
    // That roundtrip only escapes &, <, > (WHATWG text-node serialization never
    // escapes " at all), so anything placed in a double-quoted HTML attribute
    // (the dominant pattern in this codebase — data-text="...", value="...", etc.)
    // could break out via a literal " in the source string. Escape all five
    // HTML/attribute-relevant characters explicitly so output is safe in both
    // text content and single- or double-quoted attribute context.
    return String(text)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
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

/** Explorer link for a transaction, built ONLY from a well-formed signature.
 *  Payment confirmations are sender-written, so a peer-supplied `explorerUrl` must never be
 *  used: safeUrl only filters schemes, and a look-alike "explorer" showing a fake confirmed
 *  transfer is exactly the lie the on-chain payment check exists to catch. */
function txExplorerUrl(sig) {
    return (typeof sig === 'string' && /^[1-9A-HJ-NP-Za-km-z]{64,90}$/.test(sig))
        ? `https://explorer.x1.xyz/tx/${sig}` : null;
}

function seenIdsKey() { return `xchat-seen-ids-${state.wallet}`; }
function loadSeenIds() {
    if (!state.wallet) return new Set();
    const arr = lsGet(seenIdsKey(), []);
    return new Set(arr);
}
const SEEN_IDS_MAX = 5000;
function persistSeenId(id) {
    if (!state.wallet) return;
    // Trim the in-memory Set too, not just the persisted copy. Previously only the
    // written array was capped, so the Set itself grew without bound for the life of the
    // tab while the two drifted apart — a reload silently forgot ids the running session
    // still considered seen. Set preserves insertion order, so dropping from the front
    // discards the oldest, matching the slice(-N) semantics this always intended.
    if (state.seenMessageIds.size > SEEN_IDS_MAX) {
        const overflow = state.seenMessageIds.size - SEEN_IDS_MAX;
        let i = 0;
        for (const k of state.seenMessageIds) {
            if (i++ >= overflow) break;
            state.seenMessageIds.delete(k);
        }
    }
    lsSet(seenIdsKey(), [...state.seenMessageIds]);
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
    // Escape HTML first. NUL is reserved for the code-block placeholders below, so a peer
    // can't forge one, and a URL can't run into one (linkify stops at NUL).
    let html = escapeHtml(String(text ?? '').replace(/\u0000/g, ''));

    // Code blocks (```...```). Pulled out first and put back at the end, so bold/italic and
    // the line-break pass below can't rewrite code (a `**` or `*` in code used to vanish).
    const blocks = [];
    html = html.replace(/```([\w+#.-]*)\n?([\s\S]*?)```/g, (_, lang, code) => {
        blocks.push(`<div class="code-block"><div class="code-bar"><span>${lang || 'code'}</span><span><button type="button" onclick="window.copyCodeBlock(this)">Copy</button><button type="button" onclick="window.saveCodeBlock(this)" data-lang="${lang}">Save</button></span></div><pre><code>${code.replace(/\n$/, '')}</code></pre></div>`);
        return `\u0000CB${blocks.length - 1}\u0000`;
    });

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

    return (linkifyHtml(result.join(''))).replace(/(?:<br>)?\u0000CB(\d+)\u0000(?:<br>)?/g, (_, n) => blocks[n] ?? "");
}

const MSG_STORAGE_MAX        = 200; // messages per conversation kept in localStorage
const CODE_STORAGE_CHARS     = 1_500_000; // all coding sessions together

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

// Decode a stored ML-DSA public key without ever throwing. b64decode() throws on
// malformed input, and both call sites sit inside broad try/catch blocks where a
// throw would do real damage: in loadPersistedContacts it would abort the whole
// loop and silently drop every remaining contact, and in processIncomingMessage it
// would permanently swallow that sender's messages. A corrupt entry must degrade to
// "treat as a legacy peer", never to data loss.
function safeMlDsaPub(v) {
    if (v instanceof Uint8Array) return v.length === MLDSA_PUBKEY_LEN ? v : null;
    if (typeof v !== 'string' || !v) return null;
    try {
        const raw = b64decode(v);
        return raw.length === MLDSA_PUBKEY_LEN ? raw : null;
    } catch { return null; }
}

function persistContact(address, contact) {
    if (!state.wallet) return;
    lsSet(contactStorageKey(address), {
        mlKemPubKey:  b64encode(contact.mlKemPubKey),
        signPubKey:   b64encode(contact.signPubKey),
        contactIdB58: contact.contactIdB58 || null,
        keyHash:      contact.keyHash || null,
        x1nsName:     contact.x1nsName || null,
        avatar:       contact.avatar || null,
        // Must persist: if this were dropped on reload, the contact would look like a
        // legacy peer again and verifyContentHybrid() would silently stop requiring
        // sig2 from them — quietly undoing the anti-downgrade guarantee.
        mlDsaPubKey:  typeof contact.mlDsaPubKey === 'string'
            ? contact.mlDsaPubKey
            : (contact.mlDsaPubKey ? b64encode(contact.mlDsaPubKey) : null),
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
                avatar:       isValidAvatarDataUrl(saved.avatar) ? saved.avatar : null,
                // Length-checked via a non-throwing decoder so a corrupted/truncated
                // entry degrades to "legacy peer" instead of aborting the load loop.
                mlDsaPubKey:  safeMlDsaPub(saved.mlDsaPubKey) ? saved.mlDsaPubKey : null,
                lastMessage,
                unread: 0,
            });
        }
    } catch (_) {}
}

// ── Groups ──────────────────────────────────────────────────────────────────
// A group is a state.contacts entry keyed by `group:${groupId}` instead of a contactId.
// See PLAN.md "Group Chats" for the full architecture (pairwise fan-out, no shared key).

function isGroupKey(key) {
    return typeof key === 'string' && key.startsWith('group:');
}

function groupStorageKey(groupKey) {
    return `xchat-group-${state.wallet}-${groupKey}`;
}
function groupStoragePrefix() {
    return `xchat-group-${state.wallet}-`;
}

function persistGroup(groupKey, group) {
    if (!state.wallet) return;
    lsSet(groupStorageKey(groupKey), {
        groupId:    group.groupId,
        name:       group.name,
        members:    group.members,
        createdBy:  group.createdBy,
        createdAt:  group.createdAt,
    });
}

function loadPersistedGroups() {
    if (!state.wallet) return;
    const prefix = groupStoragePrefix();
    try {
        for (let i = 0; i < localStorage.length; i++) {
            const key = localStorage.key(i);
            if (!key?.startsWith(prefix)) continue;
            const groupKey = key.slice(prefix.length);
            if (state.contacts.has(groupKey)) continue;
            const saved = lsGet(key);
            if (!saved?.groupId || !Array.isArray(saved.members)) continue;
            if (!state.messages.has(groupKey)) state.messages.set(groupKey, loadPersistedMessages(groupKey));
            const msgs = state.messages.get(groupKey);
            const lastMessage = msgs?.length ? msgs[msgs.length - 1] : null;
            state.contacts.set(groupKey, {
                type: 'group',
                groupId:   saved.groupId,
                name:      saved.name || 'Ark',
                members:   saved.members,
                createdBy: saved.createdBy || null,
                createdAt: saved.createdAt || Date.now(),
                lastMessage,
                unread: 0,
            });
        }
    } catch (_) {}
}

// ── Pending group invites ─────────────────────────────────────────────────────
// Receiving __GROUP_INVITE__: no longer auto-joins — it's held here until the user
// explicitly accepts or declines (see PLAN.md "Group Chats" — this closes the
// "added without any notice" gap).

function pendingInvitesKey() {
    return `xchat-pending-invites-${state.wallet}`;
}

function loadPendingGroupInvites() {
    if (!state.wallet) return;
    const saved = lsGet(pendingInvitesKey(), []);
    state.pendingGroupInvites = new Map((Array.isArray(saved) ? saved : []).map(inv => [inv.groupId, inv]));
    updatePendingInviteBadge();
}

function persistPendingGroupInvites() {
    if (!state.wallet) return;
    lsSet(pendingInvitesKey(), [...state.pendingGroupInvites.values()]);
}

function updatePendingInviteBadge() {
    const btn = document.getElementById('groupInvitesBtn');
    if (!btn) return;
    const count = state.pendingGroupInvites?.size || 0;
    btn.classList.toggle('hidden', count === 0);
    btn.classList.toggle('has-invites', count > 0); // pulsing glow while an invite is pending
    const badge = document.getElementById('groupInvitesCount');
    if (badge) badge.textContent = count;
}

// Messages for a group we've been invited to but not yet accepted arrive with nowhere to
// go — there's no local group record for processIncomingMessage to route them into. Without
// buffering, those messages are lost permanently the moment they're decrypted and dropped
// (the sender's copy of "delivered" was already true — the relay did its job; the loss
// happens client-side). Buffered here, keyed by groupId, and merged into history the moment
// the invite is accepted (see acceptGroupInvite). Declining discards the buffer too.
function pendingGroupMsgsKey() {
    return `xchat-pending-groupmsgs-${state.wallet}`;
}

function loadPendingGroupMessages() {
    if (!state.wallet) return;
    const saved = lsGet(pendingGroupMsgsKey(), {});
    state.pendingGroupMessages = new Map(Object.entries(saved && typeof saved === 'object' ? saved : {}));
}

function persistPendingGroupMessages() {
    if (!state.wallet) return;
    lsSet(pendingGroupMsgsKey(), Object.fromEntries(state.pendingGroupMessages));
}

// ── Declined groups ────────────────────────────────────────────────────────────
// A group can be rejected before its __GROUP_INVITE__ text message has even arrived —
// e.g. a "group-call-invite" WebRTC signal (sent over the separate, faster /api/signal
// path) can beat the invite message (sent over /api/relay with delivery-ack+retry) to the
// recipient's client. "Decline & leave group" on that incoming call needs somewhere to
// record the rejection so the invite/messages are discarded automatically once they do
// show up, instead of silently starting to buffer/prompt for a group the user already said no to.
function declinedGroupIdsKey() {
    return `xchat-declined-groups-${state.wallet}`;
}

function loadDeclinedGroupIds() {
    if (!state.wallet) return;
    const saved = lsGet(declinedGroupIdsKey(), []);
    state.declinedGroupIds = new Set(Array.isArray(saved) ? saved : []);
}

function persistDeclinedGroupIds() {
    if (!state.wallet) return;
    lsSet(declinedGroupIdsKey(), [...state.declinedGroupIds]);
}

window.declineGroupId = function(groupId) {
    if (!groupId) return;
    state.declinedGroupIds.add(groupId);
    persistDeclinedGroupIds();
    // Discard anything already pending for it too.
    state.pendingGroupInvites.delete(groupId);
    persistPendingGroupInvites();
    state.pendingGroupMessages.delete(groupId);
    persistPendingGroupMessages();
    updatePendingInviteBadge();
    renderGroupInvitesList();
};

function persistMessages(address) {
    const msgs = state.messages.get(address) || [];
    let storable = msgs.filter(m => !m.is_streaming_placeholder && !m.streaming);
    if (_isCodeChat(address)) {
        // The limit is per session, or a busy one would push the others out. The size budget
        // keeps whole source files from filling the browser's storage, where a failed write
        // would silently stop saving any history.
        const n = {}; let chars = 0;
        storable = storable.reverse().filter(m => (n[_sessionOf(m)] = (n[_sessionOf(m)] || 0) + 1) <= MSG_STORAGE_MAX
            && (chars += (m.content || '').length) <= CODE_STORAGE_CHARS).reverse();
    } else storable = storable.slice(-MSG_STORAGE_MAX);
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
// ── Incoming payment verification ─────────────────────────────────────────────
//
// A `__PAYMENT_CONFIRM__:` message is an ordinary chat message. Its signature proves WHO
// sent it — it proves nothing about whether the payment described actually happened. Every
// field (amount, txSignature, stealthAddress) is chosen by the sender, so a card rendered
// straight from it will state "Payment Received — 1000 XNT" for a transfer that never
// occurred. In the situations payments matter at all — trading, settling up, anything where
// one side acts on the other having paid — that is a claim the recipient's own client
// should not be making on an attacker's behalf.
//
// So the card only says "Received" once the chain agrees. Verification looks up the
// transaction and confirms the stealth address really gained at least the stated amount.
// A balance check would be wrong here: sweeping the stealth address (the normal, intended
// end state) empties it, which would make every genuinely claimed payment start reading as
// forged.
//
// Failing verification is NOT proof of fraud — the RPC may be unreachable, or the
// transaction may not have propagated yet — so an unverified card reads as "unconfirmed",
// never as "fake". Only a positive on-chain match promotes it.
const _payVerifyCache = new Map();   // txSignature -> 'pending' | 'ok' | 'unconfirmed'

function paymentVerifyState(conf) {
    if (!conf?.txSignature || conf.txSignature === 'pending') return 'unconfirmed';
    // A payment we already swept was necessarily real — we moved the funds ourselves.
    if (state.claimedStealthTxs.has(conf.txSignature)) return 'ok';
    const cached = _payVerifyCache.get(conf.txSignature);
    if (cached) return cached;
    _payVerifyCache.set(conf.txSignature, 'pending');   // set BEFORE the async call, so a
    verifyIncomingPayment(conf);                        // re-render cannot re-enter it
    return 'pending';
}

async function verifyIncomingPayment(conf) {
    let verdict = 'unconfirmed';
    try {
        const web3 = await getWeb3();
        const conn = new web3.Connection(verifyRpcUrl(), 'confirmed');
        const tx = await conn.getTransaction(conf.txSignature, {
            maxSupportedTransactionVersion: 1, commitment: 'confirmed',
        });
        if (tx && !tx.meta?.err && conf.stealthAddress) {
            const msg = tx.transaction.message;
            const keys = msg.getAccountKeys
                ? msg.getAccountKeys().staticAccountKeys
                : msg.accountKeys;
            const idx = keys.findIndex(k => k.toBase58() === conf.stealthAddress);
            if (idx >= 0) {
                const gained = BigInt(tx.meta.postBalances[idx]) - BigInt(tx.meta.preBalances[idx]);
                // >= rather than ===: the stealth address is fresh, but a sender paying
                // more than stated is not a reason to call a real payment fake.
                if (gained >= BigInt(conf.amount)) verdict = 'ok';
            }
        }
    } catch (_) { /* leave as unconfirmed — see the note above on why that is not "fake" */ }
    _payVerifyCache.set(conf.txSignature, verdict);
    renderMessages();
}

/**
 * Render the post-quantum half of a receipt attestation.
 *
 * Emits the ML-DSA-65 signature, the full public key (so the receipt stays verifiable
 * OFFLINE by someone who was never in the conversation — that is the whole point of a
 * receipt), and SHA-256 of that key, which is the value committed on-chain. The hash lets a
 * verifier confirm the key against the blockchain rather than taking the document's word
 * for it; the full key lets them verify without a chain lookup at all. Both are useful, and
 * neither is secret.
 *
 * Returns empty markup when no PQ signature is present, so a receipt regenerated from an
 * older stored payment simply shows its Ed25519 attestation instead of a broken row.
 */
function pqAttestationRows(sigPqB64) {
    if (!sigPqB64 || !state.pqIdentity) return { rows: '', note: '' };
    let pubB64 = '', hashHex = '';
    try {
        const { mlDsaPubKey } = deriveMlDsaKeypair(state.pqIdentity.signPrivKey);
        pubB64  = b64encode(mlDsaPubKey);
        hashHex = Array.from(mlDsaKeyHash(mlDsaPubKey)).map(b => b.toString(16).padStart(2, '0')).join('');
    } catch { return { rows: '', note: '' }; }
    return {
        rows: `
<div class="row"><span class="label">ML-DSA-65 Signature</span><span class="value mono">${escapeHtml(sigPqB64)}</span></div>
<div class="row"><span class="label">ML-DSA-65 Public Key</span><span class="value mono">${escapeHtml(pubB64)}</span></div>
<div class="row"><span class="label">ML-DSA Key Hash (on-chain)</span><span class="value mono">${escapeHtml(hashHex)}</span></div>`,
        note: '',
    };
}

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
        // Hybrid attestation. A receipt is the longest-lived artifact this protocol
        // produces — its entire purpose is being verifiable later, possibly to a third
        // party who was never in the conversation — so an Ed25519-only signature is the
        // weakest thing in the document, not the strongest. Both must verify.
        try {
            const { mlDsaSecretKey } = deriveMlDsaKeypair(state.pqIdentity.signPrivKey);
            conf.receiptSigPq = signReceiptPQ(mlDsaSecretKey, receiptObj);
        } catch (e) { console.warn('[Receipt] ML-DSA attestation skipped:', e.message); }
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
    if (_isCodeChat(address)) _codeOnMessage(message);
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
    if (content.startsWith('__CALL_EVENT__:')) {
        try {
            const evt = JSON.parse(content.slice('__CALL_EVENT__:'.length));
            const icon = evt.isVideo ? '🎥' : '📞';
            const verbs = { started: 'Started a call', joined: 'Joined the call', left: 'Left the call' };
            const text = verbs[evt.event] || 'Call update';
            return `<span style="color:rgba(255,255,255,0.6);font-style:italic;">${icon} ${escapeHtml(text)}</span>`;
        } catch (_) {}
    }
    if (content.startsWith('__INVOICE__:')) {
        try {
            const inv = JSON.parse(content.slice('__INVOICE__:'.length));
            const lam = BigInt(inv.lamports);
            const whole = (lam / 1_000_000_000n).toString();
            const frac = (lam % 1_000_000_000n).toString().padStart(9, '0').replace(/0+$/, '');
            const xnt = frac ? `${whole}.${frac}` : whole;
            const expired = Date.now() > Number(inv.expiresAt);
            const paid = _paidInvoices().has(String(inv.id));
            const btn = isSent || expired || paid ? ''
                : `<button class="confirm-btn" style="margin-top:8px;width:100%;" data-invoice="${escapeHtml(JSON.stringify(inv))}" onclick="window.payAgentInvoice(this)">Pay ${escapeHtml(xnt)} XNT</button>`;
            return `<div style="border:1px solid rgba(0,255,255,0.35);padding:12px;min-width:220px;">
                <div style="font-weight:800;">🧾 Invoice — ${escapeHtml(String(inv.messages))} messages</div>
                <div style="font-size:20px;font-weight:900;margin:4px 0;">${escapeHtml(xnt)} XNT</div>
                <div style="font-size:10px;color:rgba(255,255,255,0.5);line-height:1.5;">${paid ? 'Paid ✓' : expired ? 'Expired — send /buy again.' : 'A plain transfer from your wallet to the agent’s wallet. It is public on chain. The amount must be exact: it identifies your payment.'}</div>
                ${btn}${timeHtml}</div>`;
        } catch (_) {}
    }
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
            const explorerUrl = txExplorerUrl(conf.txSignature);
            const hdr = isSent ? PAY_HDR_SENT : PAY_HDR_RECV;
            // Only OUR OWN sent-payment card is self-evidently true; an incoming one is the
            // counterparty's unverified claim until the chain confirms it (see
            // paymentVerifyState). Saying "Received" before then would make this client
            // vouch for an attacker's assertion.
            const vstate = isSent ? 'ok' : paymentVerifyState(conf);
            const label = isSent ? 'Payment Sent'
                : vstate === 'ok'      ? 'Payment Received'
                : vstate === 'pending' ? 'Payment Received · checking…'
                                       : 'Payment claimed · unconfirmed';
            const unverifiedNote = (!isSent && vstate === 'unconfirmed')
                ? `<div style="font-size:12px;color:#f0b429;margin-top:4px;line-height:1.4;">Not found on-chain yet. Do not treat this as paid until it confirms.</div>`
                : '';
            const memoLine = conf.memo ? `<div style="${PAY_MEMO}">${escapeHtml(conf.memo)}</div>` : '';
            const paidLine = `<div style="font-size:13px;color:rgba(255,255,255,0.55);margin-top:2px;">Paid ${new Date(conf.paidAt).toLocaleString()}</div>`;
            const confB64 = btoa(JSON.stringify(conf));
            // Received: show receipt buttons only after claim (claimSig available)
            const receivedClaimSig = !isSent && state.claimSigs.get(conf.txSignature);
            const claimBtn = (!isSent && (conf.stealthKemCt || conf.stealthEphPub) && !state.claimedStealthTxs.has(conf.txSignature))
                ? `<div style="margin-top:10px;"><button onclick="claimStealthPayment(this)" data-conf="${confB64}" style="background:linear-gradient(135deg,#00ffff,#00cccc);border:none;color:#000;font-size:13px;padding:7px 18px;cursor:pointer;border-radius:8px;font-weight:700;box-shadow:0 0 14px rgba(0,255,255,0.35);letter-spacing:0.3px;width:100%;">⬇ Claim to Wallet</button></div>`
                : (!isSent && (conf.stealthKemCt || conf.stealthEphPub) && state.claimedStealthTxs.has(conf.txSignature))
                    ? `<div style="margin-top:8px;color:rgba(0,255,255,0.6);font-size:12px;">✓ Claimed</div>`
                    : '';
            // Footer bar: explorer + receipt download buttons
            const footerItems = [];
            if (explorerUrl) {
                footerItems.push(`<button data-explorer-url="${escapeHtml(safeUrl(explorerUrl))}" onclick="window.open(this.dataset.explorerUrl,'_blank','noopener')" style="${BTN_FOOTER}">↗ Explorer</button>`);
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
        ${unverifiedNote}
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
    if (_apTab === 'files' && _apChat && _apChat === state.activeChat) setTimeout(() => { try { renderAgentPanel(); } catch (_) {} }, 0);
    try {
        const container = document.getElementById('messagesContainer');
        if (!container) return;

        if (!state.activeChat) {
            container.innerHTML = _codeOn ? _codeEmptyHtml() : '';
            return;
        }

        // Preserve scroll position when user is not at the very bottom (reading history,
        // reacting to a message, etc.) — only auto-scroll when already pinned to bottom.
        const isSelecting = state.selectedMessages.size > 0;
        const distFromBottom = container.scrollHeight - container.scrollTop - container.clientHeight;
        const isAtBottom = distFromBottom < 80;
        const savedScrollTop = (isSelecting || !isAtBottom) ? container.scrollTop : null;

        const messages = _shownMessages(state.activeChat)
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

        const codeChat = _isCodeChat(state.activeChat);
        if (codeChat) _renderCodeSessions();
        if (messages.length === 0 && codeChat) { container.innerHTML = _codeEmptyHtml(); return; }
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

            // Group chats: label who sent each received message — unlike 1:1 where the
            // sender is always implicit. Own messages (direction 'sent') need no label.
            let senderHtml = '';
            if (direction === 'received' && msg.senderContactId && isGroupKey(state.activeChat)) {
                const senderName = escapeHtml(bestDisplayName(msg.senderContactId));
                const senderPic = state.knownAvatars?.get(msg.senderContactId);
                const senderAvatarHtml = isValidAvatarDataUrl(senderPic)
                    ? `<img src="${senderPic}" alt="" class="message-sender-avatar">`
                    : '';
                senderHtml = `<div class="message-sender">${senderAvatarHtml}${senderName}${agentNameBadgeHtml(msg.senderContactId)}</div>`;
            }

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
                // replyTo is copied from the decrypted payload but sits OUTSIDE the
                // Ed25519-signed content — treat msg.replyTo.id as fully untrusted.
                // Pass it via data-* + this.dataset (not interpolated into the inline
                // onclick JS string) — the codebase's standard pattern for exactly this
                // reason (see the explorer-button convention elsewhere in this file).
                quoteHtml = `<div style="font-size:12px;line-height:1.4;color:#e0e0e0;background:rgba(255,255,255,0.12);border-left:2px solid rgba(255,255,255,0.4);border-radius:4px;padding:4px 8px;margin-bottom:2px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;cursor:pointer;" data-reply-id="${escapeHtml(msg.replyTo.id)}" onclick="scrollToMessage(this.dataset.replyId)">${qPreview}${qDecoded.length > 100 ? '…' : ''}</div>`;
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
                        ${senderHtml}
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

        if (codeChat && _codeIsBusy(_codeSid)) html += '<div class="code-working" role="status">Working<span class="typing-dots"><span>.</span><span>.</span><span>.</span></span></div>';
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
            // Reading a message must never disclose its links to the relay. A preview the
            // SENDER attached travels inside the encrypted payload and is rendered from
            // there; this network fetch only ever runs if the user explicitly opted in.
            if (!linkPreviewsEnabled()) return;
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
    const el = document.querySelector(`[data-msg-id="${CSS.escape(id)}"]`);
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
        return `${icon} ${escapeHtml(f.originalName || 'File')}`;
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
        <div style="flex:1;min-width:0;cursor:pointer;" data-msg-id="${escapeHtml(pin.id)}" onclick="scrollToMessage(this.dataset.msgId)">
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
    _deleteMessages(state.selectedMessages);
    state.selectedMessages.clear();
    renderMessages();
    showToast('Messages deleted from this device', 'success');
};

/** Remove messages from this device, including the stored copy: without the save, a deleted
 *  message was back after a reload. */
function _deleteMessages(ids) {
    const gone = (m) => ids.has(m.id);
    for (const [addr, msgs] of state.messages) {
        if (!msgs.some(gone)) continue;
        archiveBeforeRemoval(addr, msgs, gone);
        state.messages.set(addr, msgs.filter((m) => !gone(m)));
        persistMessages(addr);
    }
}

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
    _deleteMessages(new Set([state.ctxMsgId]));
    renderMessages();
}

// ============================================================================
// TYPING INDICATOR
// ============================================================================

const typingTimers = new Map(); // address -> timeout ID

function showTypingIndicator(fromAddress) {
    if (_isCodeChat(fromAddress)) for (const sid of _codeBusy.keys()) _codeSetBusy(sid, 0);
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
        window.closeAgentsView();
        _codeOnSelect(address);

        // Right-hand agent panel: only for agents you manage on this device.
        try { updateAgentPanelForChat(address); } catch (e) { console.warn('[AgentPanel]', e); }

        // On mobile: collapse contacts panel so the chat view is visible
        if (window.innerWidth <= 768) window.openLeftPanel?.(null);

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

        const isGroup = isGroupKey(address);
        const groupContact = isGroup ? state.contacts.get(address) : null;

        const avatar = document.getElementById('chatAvatar');
        if (avatar) {
            avatar.textContent = isGroup ? getAvatarLetters(groupContact?.name || 'Ark') : getAvatarLetters(address);
            avatar.className = `avatar ${isGroup ? 'avatar-group' : getAvatarClass(address)}`;
            avatar.style.background = '';  // Reset if coming from demo
        }

        const chatName = document.getElementById('chatName');
        if (chatName) {
            if (isGroup) {
                const memberCount = groupContact?.members?.length || 0;
                chatName.textContent = groupContact?.name || 'Ark';
                chatName.title = `${memberCount + 1} members`;
            } else {
                const contact = state.contacts.get(address);
                chatName.textContent = contact?.x1nsName || shortenAddress(address);
                // address is now the contactId — show full ID as tooltip
                chatName.title = contact?.x1nsName
                    ? `${contact.x1nsName} — Kryptark ID: ${address}`
                    : `Kryptark ID: ${address}`;
            }
        }

        // Note: #chatStatus lives inside .chat-header, which is `display:none !important`
        // (legacy container kept only so JS references don't crash — see styles-additions.css).
        // Anything the user actually needs to see/click goes in the "+" plus-menu instead
        // (voice/video call items already live there; group info/leave is added below).
        const chatStatus = document.getElementById('chatStatus');
        if (chatStatus) chatStatus.innerHTML = isGroup ? '' : PQ_STATUS_HTML;

        // Plus-menu: voice/video call and payments all work for groups now — those items are
        // never hidden based on group status. window.dispatchCallClick (xchat-calls.js) routes to
        // startGroupCall vs startCall based on isGroupKey(state.activeChat). Payments'
        // openPaymentModal() shows a member picker for "Send" (a group has no wallet of its own);
        // "Request" already worked via the normal group fan-out. Group info/leave is also reachable
        // via right-click on the group's sidebar row, but that relies on a mobile long-press
        // triggering the native contextmenu event, which isn't reliable across browsers — so
        // "Group info" is duplicated here as a plain tap target for groups only.
        const plusGroupInfoItem = document.getElementById('plusGroupInfoItem');
        if (plusGroupInfoItem) plusGroupInfoItem.classList.toggle('hidden', !isGroup);

        updateContactsList();
        renderMessages();

        if (!isGroup) {
            // New device or empty history: load the encrypted backup
            // (group archives are not implemented yet — see PLAN.md "Group Chats" Step 5)
            if (needsRestore(address, !!state.messages.get(address)?.length)) {
                const me = state.pqIdentity?.contactIdB58;
                tryRestoreFromIPFS(address).then(restored => {
                    if (restored.length > 0 && state.pqIdentity?.contactIdB58 === me && state.contacts.has(address)) {
                        // Keep what is already here: a new device often gets a new message before
                        // the history has loaded.
                        const old = new Set(restored.map(m => m.id).filter(Boolean));
                        state.messages.set(address, [...restored, ...(state.messages.get(address) || []).filter(m => !old.has(m.id))]);
                        persistMessages(address);
                        if (state.activeChat === address) renderMessages();
                        console.log(`[selectChat] Restored ${restored.length} messages from IPFS for ${address.slice(0, 8)}`);
                    }
                }).catch(e => console.warn('[selectChat] IPFS restore error:', e.message));
            }

            // Inject voice/video call buttons into header — not supported for groups yet
            window.injectCallButtons?.(address);
            // Send read receipts for unread messages in this chat — per-member receipts
            // for groups are not implemented yet (see PLAN.md "Group Chats")
            sendReadReceipts(address);
        }
        window.injectSearchButton?.(address);
        closeMessageSearchBar();

        const messageInput = document.getElementById('messageInput');
        if (messageInput) {
            messageInput.disabled = false;
            messageInput.placeholder = 'Type a message...';
            messageInput.focus();
        }

        // Payments are wallet-to-wallet — hide for group chats
        const payBtn = document.getElementById('payBtn');
        if (payBtn) payBtn.style.display = isGroup ? 'none' : 'flex';
        _codeSyncBar();
    } catch (e) {
        console.error('[selectChat] Error:', e);
    }
};

window.selectDemo = async function() {
    state.activeChat = DEMO_ADDRESS;
    window.closeAgentsView();
    _codeLeave();
    // Hide pay button in demo mode
    const payBtnDemo = document.getElementById('payBtn');
    if (payBtnDemo) payBtnDemo.style.display = 'none';
    // Demo isn't a real contact (never added to state.contacts) — same crash risk as groups.
    document.getElementById('plusPaymentItem')?.classList.add('hidden');
    document.getElementById('plusGroupInfoItem')?.classList.add('hidden');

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
    syncSignedOutUi();
    const badgeEl = document.getElementById('walletBadge');
    const textEl = document.getElementById('walletAddressText');
    const avatarEl = document.getElementById('walletAvatar');
    // The actual VISIBLE avatar spot in the compact header badge — walletAvatar (above) sits
    // inside a hardcoded display:none wrapper and was never visible no matter what it's set
    // to, so setting a profile picture had no reflection anywhere in the app until reopening
    // the Profile Picture modal. This is the real fix for that.
    const avatarPicEl = document.getElementById('walletAvatarPic');
    if (!badgeEl || !textEl) return;

    if (state.wallet) {
        textEl.textContent = state.wallet.slice(0, 5);
        if (avatarEl) {
            if (isValidAvatarDataUrl(state.myAvatar)) {
                avatarEl.innerHTML = `<img src="${state.myAvatar}" alt="" style="width:100%;height:100%;object-fit:cover;">`;
            } else {
                avatarEl.textContent = state.wallet.slice(0, 2).toUpperCase();
            }
        }
        if (avatarPicEl) {
            const hasPic = isValidAvatarDataUrl(state.myAvatar);
            avatarPicEl.classList.toggle('hidden', !hasPic);
            avatarPicEl.innerHTML = hasPic ? `<img src="${state.myAvatar}" alt="">` : '';
        }
        // Show contactId (shareable xchat identity) if available
        const stealthEl = document.getElementById('walletStealthText');
        if (stealthEl) {
            const cid = state.pqIdentity?.contactIdB58;
            if (cid) {
                const displayName = state.x1nsName ? `⬡ ${state.x1nsName}` : `⬡ ${cid.slice(0, 10)}…`;
                stealthEl.textContent = displayName;
                stealthEl.style.cursor = 'pointer';
                stealthEl.dataset.tooltip = state.x1nsName
                    ? `Your X1 ID: ${state.x1nsName}\nYour Kryptark ID — share this to be contacted.\nWallet-unlinkable: no one can derive your wallet from this.\n\nFull Kryptark ID:\n${cid}\n\nClick to copy Kryptark ID bundle`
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
                    lbl.textContent = 'Get X1 ID';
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
    if (!isGroupKey(address)) forgetArchive(address);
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

window.openNewGroupModal = function() {
    document.getElementById('newGroupModal').classList.remove('hidden');
    document.getElementById('newGroupName').value = '';
    renderNewGroupMemberList();
    document.getElementById('newGroupName').focus();
};

window.closeNewGroupModal = function() {
    document.getElementById('newGroupModal').classList.add('hidden');
};

function renderNewGroupMemberList() {
    const el = document.getElementById('newGroupMemberList');
    if (!el) return;
    const entries = [...state.contacts.entries()].filter(([key, c]) => !isGroupKey(key) && key !== DEMO_ADDRESS && c);
    if (entries.length === 0) {
        el.innerHTML = `<div style="font-size:12px;color:rgba(255,255,255,0.4);padding:8px 0;">No contacts yet — start a 1:1 chat first.</div>`;
        return;
    }
    el.innerHTML = entries.map(([key, c]) => {
        const label = c.x1nsName ? escapeHtml(c.x1nsName) : escapeHtml(shortenAddress(key));
        return `
        <label class="group-member-row">
            <input type="checkbox" class="new-group-member-checkbox" value="${escapeHtml(key)}">
            <div class="gm-avatar">${gmAvatarHtml(key, c.x1nsName || key)}</div>
            <span class="gm-name">${label}</span>
        </label>
    `;
    }).join('');
}

window.submitNewGroup = async function() {
    const name = document.getElementById('newGroupName')?.value?.trim();
    const checked = [...document.querySelectorAll('.new-group-member-checkbox:checked')].map(el => el.value);
    if (!name) { showToast('Enter an Ark name', 'error'); return; }
    if (checked.length === 0) { showToast('Select at least one member', 'error'); return; }
    closeNewGroupModal();
    await createGroup(name, checked);
};

// ============================================================================
// PAYMENT MODAL
// ============================================================================

window.openPaymentModal = function() {
    if (!state.activeChat) {
        showToast('Select a chat first', 'error');
        return;
    }
    const isGroup = isGroupKey(state.activeChat);
    const recipientEl = document.getElementById('paymentRecipient');
    const pickerEl = document.getElementById('paymentGroupRecipientPicker');

    if (isGroup) {
        // A group has no wallet of its own — "Send" needs one specific member chosen.
        // "Request" already works as-is: it's just a normal message, fanned out to
        // everyone via the existing group send path, each member can pay independently.
        if (recipientEl) recipientEl.textContent = '';
        if (pickerEl) pickerEl.classList.remove('hidden');
        renderPaymentGroupRecipientList();
    } else {
        if (recipientEl) recipientEl.textContent = state.activeChat;
        if (pickerEl) pickerEl.classList.add('hidden');
    }

    document.getElementById('paymentAmount').value = '';
    document.getElementById('paymentMemo').value = '';
    // Always reset to Request tab
    switchPayTab('request');
    document.getElementById('paymentModal').classList.remove('hidden');
    document.getElementById('paymentAmount').focus();
};

function renderPaymentGroupRecipientList() {
    const group = state.contacts.get(state.activeChat);
    const el = document.getElementById('paymentGroupRecipientList');
    if (!el || !group) return;
    el.innerHTML = group.members.map((cid, i) => {
        const c = state.contacts.get(cid);
        const label = c?.x1nsName ? escapeHtml(c.x1nsName) : escapeHtml(shortenAddress(cid));
        return `
        <label class="group-member-row">
            <input type="radio" name="paymentGroupRecipient" value="${escapeHtml(cid)}" ${i === 0 ? 'checked' : ''} style="accent-color:#00ffff;width:15px;height:15px;">
            <div class="gm-avatar">${gmAvatarHtml(cid, c?.x1nsName || cid)}</div>
            <span class="gm-name">${label}</span>
        </label>`;
    }).join('');
}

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
    let recipient = state.activeChat;
    if (isGroupKey(recipient)) {
        const picked = document.querySelector('input[name="paymentGroupRecipient"]:checked');
        if (!picked) {
            showToast('Select a member to pay', 'error');
            return;
        }
        recipient = picked.value;
    }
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

/** Convert a user-entered XNT amount to lamports, refusing anything that cannot be
 *  represented exactly. parseFloat happily yields Infinity or a value whose ×1e9 exceeds
 *  Number.MAX_SAFE_INTEGER, at which point the number actually transferred stops matching
 *  the number displayed. The request-payment path already refused oversized amounts; the
 *  direct-send path did not, so the same guard belongs here. */
function xntToLamports(amountXnt) {
    if (!Number.isFinite(amountXnt) || amountXnt <= 0) return null;
    const lamports = Math.round(amountXnt * 1_000_000_000);
    if (!Number.isSafeInteger(lamports) || lamports <= 0) return null;
    return lamports;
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
        // v2: ML-KEM-768 stealth derivation (see deriveStealthAddressV2). No classical fallback --
        // a contact without an ML-KEM key cannot be paid until they update.
        if (!existingContact.mlKemPubKey) {
            showToast('This contact has no post-quantum key on record — ask them to update Kryptark first', 'error');
            return;
        }
        const { stealthPubKey, stealthKemCt } = deriveStealthAddressV2(existingContact.mlKemPubKey);
        const stealthAddress = b58encode(stealthPubKey);

        showToast('Preparing transaction...', 'info');

        const { Connection, PublicKey, SystemProgram, Transaction } = await getWeb3();

        const connection = new Connection(X1_MAINNET_RPC, 'confirmed');
        const fromPubkey = new PublicKey(state.wallet);
        const toPubkey   = new PublicKey(stealthAddress);   // ← stealth, not real wallet
        const lamports = xntToLamports(amountXnt);
        if (lamports === null) {
            showToast('Enter a valid amount', 'error');
            return;
        }

        // Pre-flight balance check — wallet simulation will fail if insufficient
        const balance = await connection.getBalance(fromPubkey);
        const FEE_RESERVE = 5000; // ~typical network fee in lamports
        if (balance < lamports + FEE_RESERVE) {
            const have = (balance / 1_000_000_000).toFixed(4);
            showToast(`Insufficient balance: ${have} XNT available. Fund your wallet: ${state.wallet}`, 'error', 8000);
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
            amount: BigInt(lamports).toString(),
            memo: memo || '',
            fromContactId: state.pqIdentity?.contactIdB58 || null,
            stealthAddress,
            stealthVersion: 2,
            stealthKemCt: b64encode(stealthKemCt),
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
        if (!existingKey.mlKemPubKey) {
            showToast('This contact has no post-quantum key on record — ask them to update Kryptark first', 'error');
            state.paidRequestIds.delete(requestId);
            return;
        }
        const { stealthPubKey: sPub, stealthKemCt: sKemCt } = deriveStealthAddressV2(existingKey.mlKemPubKey);
        const stealthAddress = b58encode(sPub);

        showToast('Preparing transaction...', 'info');

        // Build the transfer transaction using @solana/web3.js
        const { Connection, PublicKey, SystemProgram, Transaction } = await getWeb3();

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
            showToast(`Insufficient balance: ${have} XNT available. Fund your wallet: ${state.wallet}`, 'error', 8000);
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
            stealthVersion: 2,
            stealthKemCt: b64encode(sKemCt),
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
${pqAttestationRows(conf.receiptSigPq).rows}
<p class="note" style="margin-top:12px;">Key: HKDF-SHA256(senderSignPrivKey, txSig, "xchat-payment-receipt-v1")<br>Verify (BOTH must pass): Ed25519(sha256(json), sig, pubkey) &bull; ML-DSA-65(utf8("xchat-mldsa-receipt-v1") || sha256(json), sigPq, mlDsaPubKey)</p>`;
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
            let recSigPq = null;
            try {
                const { mlDsaSecretKey } = deriveMlDsaKeypair(state.pqIdentity.signPrivKey);
                recSigPq = signReceiptPQ(mlDsaSecretKey, recReceiptObj);
            } catch (e) { console.warn('[Receipt] ML-DSA attestation skipped:', e.message); }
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
${pqAttestationRows(recSigPq).rows}
<p class="note" style="margin-top:12px;">Key: HKDF-SHA256(recipientSignPrivKey, claimTxSig, "xchat-payment-receipt-v1")<br>Verify (BOTH must pass): Ed25519(sha256(json), sig, pubkey) &bull; ML-DSA-65(utf8("xchat-mldsa-receipt-v1") || sha256(json), sigPq, mlDsaPubKey)</p>`;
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
    const tx1Sig   = escapeHtml(conf.txSignature || '\u2014');
    const tx1Url   = txExplorerUrl(conf.txSignature) || '#';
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
<div class="subtitle">Kryptark &bull; X1 Mainnet &bull; Post-Quantum Encrypted Receipt &bull; hybrid Ed25519 + ML-DSA-65 attestation</div>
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

        let stealthPubKey, stealthSeed;
        if (conf.stealthKemCt) {
            // v2: ML-KEM-768 (post-quantum)
            if (!state.pqIdentity.mlKemSecretKey) throw new Error('ML-KEM secret key not available — please reconnect');
            ({ stealthPubKey, stealthSeed } = claimStealthAddressV2(state.pqIdentity.mlKemSecretKey, b64decode(conf.stealthKemCt)));
        } else {
            // v1: X25519 — CLAIM-ONLY, for payments sent before v2. Never produced any more.
            const ephX25519Pub = b64decode(conf.stealthEphPub);
            if (ephX25519Pub.length !== 32) throw new Error('Invalid stealth ephemeral key length');
            ({ stealthPubKey, stealthSeed } = claimStealthAddress(state.pqIdentity.signPrivKey, ephX25519Pub));
        }
        if (conf.stealthAddress && b58encode(stealthPubKey) !== conf.stealthAddress) {
            throw new Error('Stealth address mismatch — this payment was not sent to your identity');
        }

        const { Connection, PublicKey, Keypair, SystemProgram, Transaction } = await getWeb3();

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

// Set while Publish waits for its name to be linked in the X1 ID window.
let _wlLinkingName = null;

// "quiz" → "quiz.x1". Anything with a dot (x1, xnt, xen or a normal DNS domain) is kept.
function _wlDomain(raw) {
    const d = String(raw || '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '');
    return !d ? null : /^[a-z0-9][a-z0-9-]*$/.test(d) ? `${d}.x1` : d;
}

window.openWebLauncherPanel = function() {
    if (!state.wallet || !state.pqIdentity) { showToast('Connect wallet first', 'error'); return; }
    const domainInput = document.getElementById('wlDomainInput');
    if (domainInput && state.x1nsName && !domainInput.value) domainInput.value = state.x1nsName;
    document.getElementById('webLauncherOverlay').classList.remove('hidden');
    wlRenderFileList();
    wlRenderPublishedSites();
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
    if (!hasIndex) {
        const candidates = _wlIndexCandidates();
        if (candidates.length > 1) {
            html += `<div class="wl-warn">⚠ Multiple index.html found — choose your site root:</div>`;
            for (const c of candidates) {
                html += `<div class="wl-root-candidate" data-root="${escapeHtml(c)}" onclick="wlUseAsRoot(this.dataset.root)">${escapeHtml(c)}/</div>`;
            }
        } else if (candidates.length === 1) {
            html += `<div class="wl-warn">⚠ index.html not found at root — <span class="wl-root-candidate-inline" data-root="${escapeHtml(candidates[0])}" onclick="wlUseAsRoot(this.dataset.root)">use "${escapeHtml(candidates[0])}/" as root</span></div>`;
        } else {
            html += `<div class="wl-warn">⚠ index.html not found — required entry point</div>`;
        }
    }
    listEl.innerHTML = html;
    if (publishBtn) publishBtn.disabled = !hasIndex || wlState.publishing;
}

window.wlRemoveFile = function(path) {
    wlState.files.delete(path);
    wlRenderFileList();
};

// All subdirectories (not just the root) that contain an index.html — used both to
// auto-rebase when there's exactly one, and to offer a manual picker when ambiguous.
function _wlIndexCandidates() {
    return [...wlState.files.keys()]
        .filter(p => p.endsWith('/index.html'))
        .map(p => p.slice(0, -'/index.html'.length));
}

// Rebase every file's path relative to rootPrefix, dropping anything outside it.
// Handles the common "uploaded a project folder whose real site lives in a build
// output subfolder like dist/ or public/" case.
function _wlRebaseToRoot(rootPrefix) {
    const prefixWithSlash = rootPrefix + '/';
    const rebased = new Map();
    let dropped = 0;
    for (const [path, entry] of wlState.files) {
        if (path.startsWith(prefixWithSlash)) rebased.set(path.slice(prefixWithSlash.length), entry);
        else dropped++;
    }
    wlState.files = rebased;
    return dropped;
}

// If index.html isn't at the root, and there's exactly one subdirectory containing
// one, automatically treat that as the site root. If there are zero or multiple
// candidates, leave it alone — wlRenderFileList() surfaces the ambiguous case as a
// manual picker (wlUseAsRoot) instead of guessing.
function _wlAutoDetectRoot() {
    if (wlState.files.size === 0 || wlState.files.has('index.html')) return;
    const candidates = _wlIndexCandidates();
    if (candidates.length !== 1) return;
    const rootPrefix = candidates[0];
    const dropped = _wlRebaseToRoot(rootPrefix);
    showToast(dropped > 0
        ? `Using "${rootPrefix}/" as your site root — ${dropped} file(s) outside it were excluded`
        : `Using "${rootPrefix}/" as your site root`, 'info');
}

window.wlUseAsRoot = function(rootPrefix) {
    const dropped = _wlRebaseToRoot(rootPrefix);
    if (dropped) showToast(`${dropped} file(s) outside "${rootPrefix}/" were excluded`, 'info');
    wlRenderFileList();
};

window.wlHandleDrop = async function(e) {
    e.preventDefault();
    document.getElementById('wlDropZone')?.classList.remove('wl-drop-hover');
    const items = [...(e.dataTransfer?.items || [])];
    const entries = items.map(i => i.webkitGetAsEntry?.()).filter(Boolean);
    if (entries.length) {
        // Only strip a folder's own name when exactly one top-level item was dropped
        // and it's a directory (the common "dragged my whole project folder in" case).
        // If multiple items are dropped side-by-side, each keeps its own name as a
        // path segment — they're siblings at the site root, not one wrapping folder.
        const singleWrappingFolder = entries.length === 1 && entries[0].isDirectory;
        for (const entry of entries) {
            await _wlReadEntry(entry, '', singleWrappingFolder && entry.isDirectory);
        }
    } else {
        await _wlAddFiles([...(e.dataTransfer?.files || [])]);
    }
    _wlAutoDetectRoot();
    wlRenderFileList();
};

window.wlHandleDragOver = function(e) {
    e.preventDefault();
    document.getElementById('wlDropZone')?.classList.add('wl-drop-hover');
};

window.wlHandleDragLeave = function() {
    document.getElementById('wlDropZone')?.classList.remove('wl-drop-hover');
};

async function _wlReadEntry(entry, prefix, stripOwnName = false) {
    if (entry.isFile) {
        const file = await new Promise((res, rej) => entry.file(res, rej));
        if (entry.name === 'manifest.json' || entry.name.startsWith('.')) return;
        const data = new Uint8Array(await file.arrayBuffer());
        const path = prefix ? `${prefix}/${entry.name}` : entry.name;
        wlState.files.set(path, { size: data.length, data });
    } else if (entry.isDirectory) {
        // stripOwnName is only ever true for the single top-level wrapping folder
        // (see wlHandleDrop) — every deeper directory always accumulates its name
        // into the path, so nested structure like assets/img/logo.png is preserved.
        const newPrefix = stripOwnName ? prefix : (prefix ? `${prefix}/${entry.name}` : entry.name);
        const reader = entry.createReader();
        // readEntries returns max 100 at a time — loop until empty
        while (true) {
            const batch = await new Promise((res, rej) => reader.readEntries(res, rej));
            if (!batch.length) break;
            for (const child of batch) await _wlReadEntry(child, newPrefix, false);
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
    _wlAutoDetectRoot();
    wlRenderFileList();
};

window.wlHandleFolderInput = async function(e) {
    await _wlAddFiles([...(e.target.files || [])]);
    e.target.value = '';
    _wlAutoDetectRoot();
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

window.wlCopy = function(btn) {
    navigator.clipboard.writeText(btn.dataset.copy).then(() => showToast('Copied', 'success'));
};

// ── Published-sites history ──────────────────────────────────────────────────
// Local-first, same trust model as the rest of this app's local data (messages,
// contacts, seen-IDs): encrypted per-wallet localStorage via lsSet/lsGet. Only
// recovers sites published from this browser/device, not across devices —
// closing that would mean wiring up the already-built-but-unused on-chain
// registerX1NsRecord/updateX1NsRecord (xchat-pq-chain.js), a bigger change
// (wallet popup + tx fee per publish), not done here.
function publishedSitesKey() { return `xchat-published-sites-${state.wallet}`; }
function loadPublishedSites() { return lsGet(publishedSitesKey(), []); }
function savePublishedSite(domain, cid) {
    const list = loadPublishedSites();
    list.unshift({ domain: domain || null, cid, publishedAt: Date.now() });
    lsSet(publishedSitesKey(), list.slice(0, 100));
}

function wlRenderPublishedSites() {
    const el = document.getElementById('wlSitesList');
    if (!el) return;
    const sites = loadPublishedSites();
    if (sites.length === 0) { el.innerHTML = ''; return; }
    el.innerHTML = `<div class="wl-sites-label">Your published sites</div>` +
        sites.map(s => {
            // Same URL construction as _wlRenderResult's "Website"/"CDN preview" links.
            const url = s.domain ? `${API_BASE}/${encodeURIComponent(s.domain)}` : `${API_BASE}/api/content/${s.cid}/index.html`;
            const label = s.domain || `${s.cid.slice(0, 12)}…`;
            const date = new Date(s.publishedAt).toLocaleDateString();
            return `<div class="wl-site-row">
                <a href="${escapeHtml(url)}" target="_blank" rel="noopener noreferrer" class="wl-site-link">${escapeHtml(label)}</a>
                <span class="wl-site-date">${escapeHtml(date)}${s.forever
                    ? ` · <a href="${escapeHtml(_foreverUrl(s.forever))}" target="_blank" rel="noopener noreferrer" class="wl-site-link">on X1</a>`
                    : ` · <button style="${_fvBtn}padding:2px 8px;font-size:10px;" data-cid="${escapeHtml(s.cid)}" data-domain="${escapeHtml(s.domain || '')}" onclick="wlForever(this.dataset.cid, this.dataset.domain)">Keep on X1</button>`}</span>
            </div>`;
        }).join('');
}

// ── Keep forever on X1 (x1-vault.js) ─────────────────────────────────────────
// Optional copy of a published site on the X1 chain, through X1 Vault. IPFS stays the default.
const _foreverUrl = (addr) => `${API_BASE || location.origin}/forever/${addr}/`;
const _fvBtn = 'padding:7px 14px;cursor:pointer;font-family:inherit;font-size:12px;background:rgba(0,255,255,0.12);border:1px solid rgba(0,255,255,0.4);';
const _xnt = (lamports) => (Math.ceil(lamports / 1e6) / 1000).toFixed(3);
let _fv = null;          // { cid, domain, zip, writer, quote, web3 }
let _fvBusy = false;
window.addEventListener('beforeunload', (e) => { if (_fvBusy) e.preventDefault(); });

// The exact archive of a started upload is kept on this device: another browser version could
// compress the same files differently, and the upload could then not be continued.
function _fvDb(mode, fn) {
    return new Promise((yes, no) => {
        const o = indexedDB.open('kryptark-x1-vault', 1);
        o.onupgradeneeded = () => o.result.createObjectStore('pending');
        o.onerror = () => no(o.error);
        o.onsuccess = () => { const t = o.result.transaction('pending', mode), q = fn(t.objectStore('pending')); t.oncomplete = () => { o.result.close(); yes(q.result); }; t.onerror = () => no(t.error); };
    });
}
const _fvKey = (cid) => `${state.pqIdentity.contactIdB58}:${cid}`;

function _fvShow(html) { const el = document.getElementById('wlForever'); if (el) { el.innerHTML = html ? `<div class="wl-result-box">${html}</div>` : ''; el.scrollIntoView?.({ block: 'nearest' }); } }
const _fvText = (t, color = '#cdd1dc') => `<div style="font-size:12px;line-height:1.6;color:${color} !important;margin-top:8px;">${t}</div>`;

/** The site exactly as published: every file checked against OUR signed manifest, whoever served it. */
async function _fvLoadSite(cid) {
    const get = async (p) => {
        const r = await fetch(`${API_BASE}/api/content/${cid}/${p.split('/').map(encodeURIComponent).join('/')}`, { signal: AbortSignal.timeout(60000) });
        if (!r.ok) throw new Error(`could not load ${p} (${r.status})`);
        return new Uint8Array(await r.arrayBuffer());
    };
    const raw = await get('manifest.json'), manifest = JSON.parse(new TextDecoder().decode(raw));
    if (manifest.sig_pubkey !== b64encode(state.pqIdentity.signPubKey)) throw new Error('this site was not published by this account');
    const dsa = deriveMlDsaKeypair(state.pqIdentity.signPrivKey).mlDsaPubKey;
    if (!verifyRaw(state.pqIdentity.signPubKey, manifestCanonical(manifest), b64decode(manifest.sig || ''))
        || !verifyRequestPQ(dsa, 'site-manifest', manifestCanonical(manifest, { omitPq: true }), manifest.ml_dsa_sig)) throw new Error('the site\'s signature does not check out');
    const names = Object.keys(manifest.files || {});
    if (names.length > X1Vault.MAX_SITE_FILES) throw new Error(`more than ${X1Vault.MAX_SITE_FILES} files`);
    const files = new Map([['manifest.json', raw]]); let total = 0;
    for (const p of names) {
        if (!X1Vault.safeSitePath(p)) throw new Error(`unusable file name: ${p}`);
        const d = await get(p), h = [...sha256Hash(d)].map((b) => b.toString(16).padStart(2, '0')).join('');
        if (h !== manifest.files[p]) throw new Error(`${p} is not the file you published`);
        if ((total += d.length) > X1Vault.MAX_UNZIPPED_BYTES) throw new Error('the site is too large');
        files.set(p, d);
    }
    return files;
}
async function _fvOpen(cid, domain) {
    const saved = await _fvDb('readonly', (s) => s.get(_fvKey(cid))).catch(() => null);
    const zip = saved?.zip || await X1Vault.zipSite(await _fvLoadSite(cid)), web3 = await getWeb3();
    const writer = web3.Keypair.fromSeed(X1Vault.deriveWriterSeed(state.pqIdentity.signPrivKey, X1Vault.contentHash(zip)));
    return { cid, domain: domain || null, zip, web3, writer, started: !!saved, extraJson: JSON.stringify({ filename: `${(domain || 'site').replace(/[^\w.-]+/g, '-')}.zip` }) };
}
const _fvRead = () => X1Vault.makeRpc(verifyRpcUrl());                       // decisions: not through the relay
const _fvSend = () => X1Vault.makeRpc(X1_MAINNET_RPC, { minGapMs: 110 });   // hundreds of small writes: through it

window.wlForever = async function (cid, domain) {
    if (_fvBusy) { showToast('An upload to X1 is running', 'info'); return; }
    if (!state.pqIdentity || !state.wallet) { showToast('Connect wallet first', 'error'); return; }
    _fvBusy = true; _fvShow(_fvText('Preparing…'));
    try {
        const f = _fv = await _fvOpen(cid, domain);
        if (f.zip.length > X1Vault.MAX_SITE_BYTES) { _fvShow(_fvText(`This site is ${formatFileSize(f.zip.length)} compressed. The limit for keeping a site on X1 is 1 MB (images are usually what makes it large).`, '#ffaa44')); return; }
        const rpc = _fvRead();
        const st = await X1Vault.vaultUploadState({ bytes: f.zip, writer: f.writer, rpc, web3: f.web3 });
        if (st.sealed && !st.mine) {   // stored already; also returns anything left on the upload key
            const refunded = st.funds > 50_000 ? (await X1Vault.writeVaultFile({ bytes: f.zip, writer: f.writer, finalOwner: state.wallet, rpc: _fvSend(), readRpc: rpc, web3: f.web3 })).refunded : 0;
            await _fvDone(st.address, refunded); return;
        }
        f.quote = await X1Vault.quoteVaultFile({ size: f.zip.length, rpc, web3: f.web3 });
        f.funds = st.funds;
        if (st.file || st.funds > 0) { _fvPendingCard(); return; }
        const have = (await rpc('getBalance', [state.wallet, { commitment: 'confirmed' }])).value;
        const q = f.quote, enough = have >= q.total + 10_000, minutes = Math.max(1, Math.ceil(q.transactions / 400));
        _fvShow(`<div class="wl-result-title">Keep ${escapeHtml(domain || 'this site')} forever on X1</div>
            ${_fvText(`Stores this exact version (${formatFileSize(f.zip.length)}) on the X1 blockchain through X1 Vault. It then no longer depends on IPFS, on Kryptark, or on anyone keeping a server running.`)}
            ${_fvText(`<b>Price: ${_xnt(q.total)} XNT</b>, paid once (${_xnt(q.deposit)} storage deposit, ${_xnt(q.platform)} X1 Vault fee, the rest network fees). What isn't used comes back to your wallet. About ${minutes} minute${minutes > 1 ? 's' : ''}; keep this page open.`)}
            ${_fvText(`Before you pay:<br>• It is public and can never be deleted or changed, by you or anyone. A new version of the site needs a new payment.<br>• It publicly ties your wallet ${escapeHtml(shortenAddress(state.wallet))} to this site, and the site is signed by your Kryptark account. Anyone can then link the two.<br>• X1 Vault is another team's program, and that team can still change it.`, '#ffaa44')}
            ${enough ? '' : _fvText(`Your wallet has ${_xnt(have)} XNT. Add XNT to <span style="word-break:break-all;">${escapeHtml(state.wallet)}</span> first.`, '#ff6666')}
            <div style="margin-top:12px;display:flex;gap:8px;flex-wrap:wrap;">${enough ? `<button style="${_fvBtn}" onclick="wlForeverPay()">Pay ${_xnt(q.total)} XNT and keep it forever</button>` : ''}
            <button style="${_fvBtn}" onclick="wlForeverClose()">Not now</button></div>`);
    } catch (e) { console.warn('[X1 Vault]', e); _fvShow(_fvText(`Could not prepare it: ${escapeHtml(e.message)}`, '#ff6666')); }
    finally { _fvBusy = false; }
};
window.wlForeverClose = () => { if (!_fvBusy) { _fv = null; _fvShow(''); } };

function _fvPendingCard(error) {
    _fvShow(`<div class="wl-result-title">The upload to X1 is not finished</div>
        ${error ? _fvText(escapeHtml(error), '#ff6666') : ''}
        ${_fvText('Nothing is lost: your payment is held by a key only this account can recreate. Finish the upload, or cancel it and get the money back (minus the network fees already used).')}
        <div style="margin-top:12px;display:flex;gap:8px;flex-wrap:wrap;"><button style="${_fvBtn}" onclick="wlForeverPay()">Finish</button><button style="${_fvBtn}" onclick="wlForeverRefund()">Cancel and refund</button></div>`);
}
const _fvBar = (label, p) => _fvShow(`<div class="wl-result-title">${escapeHtml(label)}</div>
    <div style="height:6px;background:rgba(255,255,255,0.1);margin-top:12px;"><div id="fvBar" style="height:6px;width:${(p * 100).toFixed(0)}%;background:#00ffff;"></div></div>${_fvText('Keep this page open. If it closes, you can finish later from this list.')}`);

window.wlForeverPay = async function () {
    if (_fvBusy || !_fv?.quote) return;
    const f = _fv, web3 = f.web3; _fvBusy = true;
    let paid = f.started;
    try {
        const st = await X1Vault.vaultUploadState({ bytes: f.zip, writer: f.writer, rpc: _fvRead(), web3 });
        const need = st.file ? 0 : f.quote.total - st.funds;
        if (need > 0) {
            // Kept BEFORE paying: from here on the upload can always be finished or refunded.
            await _fvDb('readwrite', (s) => s.put({ cid: f.cid, domain: f.domain, zip: f.zip, at: Date.now() }, _fvKey(f.cid)));
            f.started = true;
            _fvShow(_fvText(state.walletProvider ? 'Approve the payment in your wallet…' : 'Paying…'));
            const { Connection, PublicKey, SystemProgram, Transaction, ComputeBudgetProgram } = web3, conn = new Connection(X1_MAINNET_RPC, 'confirmed'), from = new PublicKey(state.wallet);
            const tx = new Transaction().add(ComputeBudgetProgram.setComputeUnitLimit({ units: 3000 }), SystemProgram.transfer({ fromPubkey: from, toPubkey: f.writer.publicKey, lamports: need }));
            tx.recentBlockhash = (await conn.getLatestBlockhash('confirmed')).blockhash; tx.feePayer = from;
            let sig;
            if (state.walletProvider) ({ signature: sig } = await state.walletProvider.signAndSendTransaction(tx, { preflightCommitment: 'confirmed' }));
            else { tx.sign(state.walletKeypair); sig = await conn.sendRawTransaction(tx.serialize(), { preflightCommitment: 'confirmed' }); }
            paid = true;
            await confirmWithPolling(conn, sig);
        } else paid = true;
        _fvBar('Writing to X1…', 0);
        const r = await X1Vault.writeVaultFile({ bytes: f.zip, extraJson: f.extraJson, writer: f.writer, finalOwner: state.wallet, rpc: _fvSend(), readRpc: _fvRead(), web3,
            onProgress: (p) => { const b = document.getElementById('fvBar'); if (b) b.style.width = `${(p * 100).toFixed(0)}%`; } });
        _fvBar('Checking what was stored…', 1);
        await _fvDone(r.address, r.refunded);
    } catch (e) {
        console.warn('[X1 Vault]', e);
        const refused = /reject|cancel/i.test(e.message) || e.code === 4001;
        // Only the user's own refusal proves nothing was sent. After any other error the payment may
        // still arrive, so the archive stays here and the next visit reads the balance from X1.
        if (!paid && refused) { _fvDb('readwrite', (s) => s.delete(_fvKey(f.cid))).catch(() => {}); f.started = false; _fvShow(_fvText('Payment cancelled. Nothing was sent.', '#ffaa44')); }
        else if (!paid) _fvShow(_fvText(`The payment did not go through: ${escapeHtml(e.message)}. Before trying again, press "Keep on X1" once more: it checks whether anything arrived.`, '#ffaa44'));
        else _fvPendingCard(e.message);
    } finally { _fvBusy = false; }
};

window.wlForeverRefund = async function () {
    if (_fvBusy || !_fv) return;
    const f = _fv; _fvBusy = true; _fvBar('Cancelling and refunding…', 0.5);
    try {
        const { refunded } = await X1Vault.refundVaultFile({ bytes: f.zip, writer: f.writer, to: state.wallet, rpc: _fvSend(), readRpc: _fvRead(), web3: f.web3 });
        await _fvDb('readwrite', (s) => s.delete(_fvKey(f.cid)));
        _fv = null; _fvShow(_fvText(`Cancelled. ${_xnt(refunded)} XNT went back to your wallet.`)); wlRenderPublishedSites();
    } catch (e) { console.warn('[X1 Vault]', e); _fvPendingCard(e.message); }
    finally { _fvBusy = false; }
};

/** Read the stored copy back from a node that isn't our relay, compare, then record it. */
async function _fvDone(address, refunded = 0) {
    const f = _fv, back = await X1Vault.readVaultFile(address, { rpc: _fvRead(), web3: f.web3 });
    if (b64encode(X1Vault.contentHash(back.bytes)) !== b64encode(X1Vault.contentHash(f.zip))) throw new Error('the stored copy differs');
    lsSet(publishedSitesKey(), loadPublishedSites().map((s) => (s.cid === f.cid ? { ...s, forever: address } : s)));
    // Best effort: lets this relay use the copy when IPFS can't supply the site under its name.
    if (f.domain) fetch(`${API_BASE}/api/site-forever`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ domain: f.domain, address }) }).catch(() => {});
    await _fvDb('readwrite', (s) => s.delete(_fvKey(f.cid))).catch(() => {});
    const url = _foreverUrl(address), raw = `https://x1vault.com/raw/${address}`;
    const link = (u) => `<div style="font-size:12px;word-break:break-all;"><a href="${escapeHtml(u)}" target="_blank" rel="noopener noreferrer" class="msg-link">${escapeHtml(u)}</a></div>`;
    _fvShow(`<div class="wl-result-title">✓ Stored on X1, read back and checked</div>
        <div class="wl-result-label" style="margin-top:10px;">Open it</div>${link(url)}
        <div class="wl-result-label" style="margin-top:10px;">Without Kryptark (the whole site as a .zip)</div>${link(raw)}
        ${refunded ? _fvText(`${_xnt(refunded)} XNT unused, returned to your wallet.`) : ''}`);
    _fv = null; wlRenderPublishedSites();
}

window.wlPublish = async function() {
    if (!state.pqIdentity) { showToast('Connect wallet first', 'error'); return; }
    if (!wlState.files.has('index.html')) { showToast('index.html is required', 'error'); return; }
    if (!window.isSecureContext || !window.crypto?.subtle) {
        showToast('Web Crypto unavailable on this connection — some browsers (notably Firefox) disable it for self-signed HTTPS certs even after accepting the security exception. Try https://kryptark.com, or Chrome, on this relay.', 'error');
        return;
    }
    if (wlState.publishing) return;
    const domainEl = document.getElementById('wlDomainInput');
    const domain   = _wlDomain(domainEl?.value);
    if (domain && domainEl) domainEl.value = domain;
    // Relays only attach a site to an X1 ID name that is linked to the publisher's identity.
    // Check before uploading: this used to end in a "Published" screen with a dead link.
    if (domain && isX1nsName(domain)) {
        wlState.publishing = true;
        let linked;
        try { linked = await resolveX1nsNameToContactId(domain); } finally { wlState.publishing = false; }
        if (linked?.contactId !== state.pqIdentity.contactIdB58) {
            window.closeWebLauncherPanel();
            window.openX1nsModal();
            _wlLinkingName = domain;
            document.getElementById('x1nsNameInput').value = domain;
            window.onX1nsNameInput();
            showToast(`Link ${domain} to your account first. Your site publishes right after.`, 'info', 9000);
            return;
        }
    }
    wlState.publishing = true;

    const publishBtn = document.getElementById('wlPublishBtn');
    if (publishBtn) publishBtn.disabled = true;
    const logEl = document.getElementById('wlLog');
    if (logEl) { logEl.innerHTML = ''; logEl.style.display = 'block'; }
    document.getElementById('wlResult').innerHTML = '';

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
        _wlLog('Signing manifest (Ed25519 + ML-DSA-65)…');
        // A named site is public under this account anyway. Naming the account and its ML-DSA key
        // lets anyone check both signatures against X1, without asking a relay.
        if (domain) { manifest.contact_id = state.pqIdentity.contactIdB58; manifest.ml_dsa_pubkey = b64encode(deriveMlDsaKeypair(state.pqIdentity.signPrivKey).mlDsaPubKey); }
        signManifestHybrid(manifest, state.pqIdentity.signPrivKey);
        _wlLog(`  Ed25519 sig: ${manifest.sig.slice(0,20)}…`, '#00ffcc');
        _wlLog(`  ML-DSA-65 sig (post-quantum): ${String(manifest.ml_dsa_sig || '').slice(0,20)}…`, '#00ffcc');

        const manifestJson = JSON.stringify(manifest, null, 2);

        // 3. Upload to IPFS
        _wlLog(`Uploading to IPFS…`);
        const fd = new FormData();
        for (const [path, { data }] of wlState.files) {
            fd.append('file', new Blob([data], { type: 'application/octet-stream' }), path);
        }
        fd.append('file', new Blob([manifestJson], { type: 'application/octet-stream' }), 'manifest.json');

        // Default: publish to vault.x1.xyz (shared IPFS service — no local node required on the
        // relay). Opt-in 'xchat-upload-via-relay' routes through the relay's own IPFS node instead,
        // hiding the publisher's IP from vault (see window.setUploadViaRelay). Sites are
        // Ed25519-signed + public by design, so this is purely an IP-privacy choice for the author.
        let upRes;
        const _preferRelay = (() => { try { return localStorage.getItem('xchat-upload-via-relay') === '1'; } catch { return false; } })();
        const vaultUrl = 'https://vault.x1.xyz/ipfs/api/v0/add?pin=true&wrap-with-directory=true';
        if (_preferRelay) {
            try {
                _wlLog('  via relay (IP-private)…', '#00ffcc');
                upRes = await fetch(`${API_BASE}/api/ipfs-add?pin=true&wrap-with-directory=true`, {
                    method: 'POST', body: fd, signal: AbortSignal.timeout(120000),
                });
                if (!upRes.ok) throw new Error(`relay add ${upRes.status}`);
            } catch (_) {
                _wlLog('  relay upload unavailable — using vault.x1.xyz', '#ffaa44');
                upRes = await fetch(vaultUrl, { method: 'POST', body: fd, signal: AbortSignal.timeout(120000) });
            }
        } else {
            // Vault first, relay's own node if vault is down or refuses (it used to be the
            // only target, so a vault outage made publishing impossible).
            try {
                upRes = await fetch(vaultUrl, { method: 'POST', body: fd, signal: AbortSignal.timeout(60000) });
                if (!upRes.ok) throw new Error(`vault ${upRes.status}`);
            } catch (_) {
                _wlLog('  vault.x1.xyz unavailable — using this relay\'s IPFS node', '#ffaa44');
                upRes = await fetch(`${API_BASE}/api/ipfs-add?pin=true&wrap-with-directory=true`, {
                    method: 'POST', body: fd, signal: AbortSignal.timeout(120000),
                });
            }
        }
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
        let announceSig = null, announceSig2 = null;
        if (domain) {
            const announceMsg = new TextEncoder().encode(`site-announce:v1:${domain}:${cid}:${annTimestamp}`);
            announceSig = b64encode(await signRaw(state.pqIdentity.signPrivKey, announceMsg));
            announceSig2 = signRequestPQ(deriveMlDsaKeypair(state.pqIdentity.signPrivKey).mlDsaSecretKey, 'site-announce', announceMsg);
        }
        let announced = false, announceError = 'the relay could not be reached';
        try {
            const annRes = await fetch(`${API_BASE}/api/relay/site-announce`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ domain, cid, manifestHash: mHashHex, sigPubkey: sigPubkeyB64, announceSig, announceSig2, timestamp: annTimestamp }),
                signal: AbortSignal.timeout(10000),
            });
            announced = annRes.ok;
            if (!annRes.ok) announceError = (await annRes.json().catch(() => ({}))).error || `relay answered ${annRes.status}`;
            _wlLog(annRes.ok ? '  Relay announced — gossip replication started' : `  Relay refused: ${announceError}`,
                   annRes.ok ? '#00ffcc' : '#ffaa44');
        } catch { _wlLog('  Relay unreachable — site still published on IPFS', '#ffaa44'); }

        // 5. Render result
        const nameFailed = domain && !announced ? announceError : null;
        _wlRenderResult(cid, domain, sigPubkeyB64, nameFailed);
        savePublishedSite(nameFailed ? null : domain, cid);
        wlRenderPublishedSites();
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

function _wlRenderResult(cid, domain, sigPubkeyB64, nameFailed = null) {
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

    const websiteSection = nameFailed ? `
            <div style="margin-top:10px;font-size:12px;color:#ffaa44;">${dnsDomain} was not updated: ${escapeHtml(nameFailed)}. The files are on IPFS and open at the CDN preview link below. Press Publish to try the name again.</div>` : domain ? `
            <div class="wl-result-label" style="margin-top:10px;">Website</div>
            <div style="font-size:13px;word-break:break-all;">
                <a href="${safeSiteUrl}" target="_blank" rel="noopener noreferrer" class="msg-link">${escapeHtml(siteUrl)}</a>
            </div>` : '';

    el.innerHTML = `
        <div class="wl-result-box">
            <div class="wl-result-title">${nameFailed ? 'Uploaded, but the name was not updated' : '✓ Published'}</div>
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
            <div style="margin-top:12px;"><button style="${_fvBtn}" data-cid="${safeCid}" data-domain="${nameFailed ? '' : escapeHtml(domain || '')}" onclick="wlForever(this.dataset.cid, this.dataset.domain)">Keep forever on X1 (optional, paid)</button></div>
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
                ${bm.cid ? `<div class="vault-file-cid" data-tooltip="${escapeHtml('IPFS CID (click to copy):\n' + bm.cid)}" data-cid="${escapeHtml(bm.cid)}" onclick="navigator.clipboard?.writeText(this.dataset.cid).then(()=>showToast('CID copied','success'))" style="cursor:pointer">📌 ${cidShort}</div>` : ''}
            </div>
            <div class="vault-file-actions">
                <button class="vault-action-btn" data-tooltip="Decrypt & download" data-bm-id="${escapeHtml(bm.id)}" onclick="vaultDownload(this.dataset.bmId)">
                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>
                </button>
                <button class="vault-action-btn vault-delete-btn" data-tooltip="Remove from vault" data-bm-id="${escapeHtml(bm.id)}" onclick="vaultDelete(this.dataset.bmId)">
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
                            const anchor = await lookupIdentityAnchor(contactId, verifyRpcUrl(), web3);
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
                        // X1 RPC unreachable — do NOT fall back to trusting the relay-sourced
                        // keys. This lookup only runs once, when first resolving a brand-new
                        // cross-relay contact (already-known contacts use locally-cached,
                        // previously-verified keys and are unaffected) — so failing closed here
                        // blocks starting a chat with someone new during an RPC outage, not the
                        // whole app. The alternative (trusting keys served by whichever relay
                        // happens to answer, unverified) would let a compromised or MITM'd home
                        // relay substitute its own ML-KEM public key for a target contactId and
                        // fully intercept that conversation — exactly the "one compromised relay
                        // shouldn't compromise the app" property this on-chain check exists for.
                        console.warn('[Federation] Could not verify v2 key_hash (X1 RPC error) — refusing to trust unverified relay-sourced keys');
                        showToast('Could not verify this contact\'s identity on-chain (X1 RPC unavailable) — try again shortly', 'error');
                        remoteRelayDomain = null;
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
        // THE CHAIN IS THE TRUTH. The federated path above already checks this; keys served
        // by our OWN relay used to skip it entirely, which is exactly the case a hostile
        // home relay would exploit. Verify every path, fail closed.
        const chain = await verifyContactKeysOnChain(contactId, keys.mlKemPubKey, keys.signPubKey);
        if (!chain.ok) {
            console.error('[SECURITY] Refusing keys for', contactId.slice(0, 8), '—', chain.reason);
            showToast(`Cannot verify this contact against the blockchain — ${chain.reason}`, 'error');
            return;
        }
        const contact = {
            mlKemPubKey:  keys.mlKemPubKey,
            signPubKey:   keys.signPubKey,
            contactIdB58: contactId,
            // Pin the keys we verified above (on-chain key_hash and/or the bundle's own
            // keyHash commitment) so any LATER key substitution by a relay is caught by
            // getOrCreateContact's TOFU check and loadPersistedContacts' re-verification
            // — both of which were inert while this field went unset. See the round-3
            // audit note in getOrCreateContact.
            keyHash: b64encode(computeKeyHash(
                typeof keys.mlKemPubKey === 'string' ? b64decode(keys.mlKemPubKey) : keys.mlKemPubKey,
                typeof keys.signPubKey  === 'string' ? b64decode(keys.signPubKey)  : keys.signPubKey)),
            relayDomain:  remoteRelayDomain || null, // null = same relay as us
            // Adopt the peer's ML-DSA key at add-time when the relay (or their home relay)
            // already has it, instead of waiting for their next __PQKEY__ — which never
            // arrives if they're offline. On-chain-verified before adoption.
            mlDsaPubKey:  await vetPeerPqKey(contactId, keys.mlDsaPubKey),
            x1nsName:     resolvedX1nsName || keys.x1nsName || null,
            lastMessage:  null,
            unread:       0,
        };
        state.contacts.set(contactId, contact);
        persistContact(contactId, contact);
        if (!state.messages.has(contactId)) state.messages.set(contactId, loadPersistedMessages(contactId));
        // Share your profile picture (if set) the moment you add someone — silent, best-effort.
        if (state.myAvatar) {
            xchatSendMessage(state.pqIdentity?.contactIdB58, contactId, '__AVATAR__:' + state.myAvatar, { type: 'text', silent: true }).catch(() => {});
        }
        // Announce our ML-DSA key to a brand-new contact right away, so the very next
        // message they receive from us is already held to the hybrid standard.
        try { sendPqKeyTo(contactId); } catch (e) { console.warn('[PQ] key send', e); }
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
        let attachment;
        if (isGroupKey(state.activeChat)) {
            // Group files: no single recipient to KEM-wrap against — the fileKey travels
            // inside the message payload itself, already individually encrypted per member
            // by xchatSendGroupMessage. See ipfs-upload.js "Group file transfer (v3g)".
            attachment = await encryptAndUploadGroupFile(file, ({ pct, msg: m }) => {
                progressFill.style.width = pct + '%';
                progressText.textContent = m;
            });
            fileState.uploading = false;
            progressBar.classList.remove('visible');
            return attachment;
        }

        const contact = state.contacts.get(state.activeChat);
        if (!contact?.signPubKey) throw new Error('Contact key not available');

        // Files are only ever sent with the ML-KEM-768 (v3) key exchange. The old v1/v2
        // fallback derived a STATIC X25519 key from both parties' Ed25519 signing keys --
        // anyone who breaks Ed25519/X25519 from the public keys reads every such file, now or
        // from a recording. A contact with no ML-KEM key on record cannot receive files
        // until they update; that is the price of never sending a classical-only file.
        if (!contact.mlKemPubKey) {
            throw new Error('This contact has no post-quantum (ML-KEM) key on record — ask them to update '
                + 'Kryptark and sign in again before sending files.');
        }
        attachment = await encryptAndUploadV3(file, contact.mlKemPubKey, ({ pct, msg: m }) => {
            progressFill.style.width = pct + '%';
            progressText.textContent = m;
        });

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
    const isV3g    = attachment.type === 'xchat-file-v3g';
    const isImage  = mime?.startsWith('image/');
    const icon     = isImage ? '🖼' : mime?.startsWith('video/') ? '🎬' : mime?.startsWith('audio/') ? '🎵' : '📎';
    const safeId   = escapeHtml(msgId);
    const cidShort = cid ? cid.slice(0, 16) + '…' : '(chunked)';
    const encNote  = isV3g ? 'ML-KEM-768 (post-quantum, Ark envelope)' : isV3 ? 'ML-KEM-768 (post-quantum)' : 'X25519 ECDH (classical)';
    const cidTooltip = cid
        ? `IPFS Content Identifier (CID)\n\nEncrypted with AES-256-GCM · Key exchange: ${encNote}\n\nFull CID:\n${escapeHtml(cid)}\n\nClick to copy.`
        : `Chunked IPFS file (${attachment.chunks?.length} parts) · Key exchange: ${encNote}`;
    const isViewable = (isImage && mime !== 'image/svg+xml') || mime?.startsWith('video/') || mime?.startsWith('audio/');
    const btnLabel = isImage ? '🖼 Decrypt &amp; View' : mime?.startsWith('video/') ? '🎬 Decrypt &amp; View' : '⬇ Decrypt &amp; Download';
    return `
        <div class="ipfs-inline-file">
            <div class="ipfs-file-name">${icon} ${escapeHtml(name)} <span class="ipfs-file-detail">(${formatFileSize(size)})</span></div>
            <span class="ipfs-cid" data-tooltip="${cidTooltip}" data-cid="${escapeHtml(cid)}" onclick="${cid ? `navigator.clipboard?.writeText(this.dataset.cid).then(()=>showToast('CID copied','success'))` : ''}" style="${cid ? 'cursor:pointer' : ''}">📌 ${cidShort}</span>
            <button class="ipfs-download-btn" data-ipfs-id="${safeId}" onclick="xchatDownloadIpfsFile('${safeId}')">
                ${btnLabel}
            </button>
        </div>`;
}

window.xchatDownloadIpfsFile = async function(msgId) {
    const entry = window._ipfsAttachments?.get(msgId);
    if (!entry) { showToast('Attachment not found', 'error'); return; }
    const { attachment, contactAddress } = entry;

    // Group files carry their key inside the (already per-member-encrypted) attachment
    // itself — no contact/signPubKey lookup needed, unlike the 1:1 paths below.
    const isGroupFile = attachment.type === 'xchat-file-v3g';
    const contact = isGroupFile ? null : state.contacts.get(contactAddress);
    if (!isGroupFile && !contact?.signPubKey) { showToast('Contact key not available', 'error'); return; }

    const btn = document.querySelector(`[data-ipfs-id="${CSS.escape(msgId)}"]`);
    if (btn) { btn.textContent = 'Decrypting…'; btn.disabled = true; }

    try {
        let bytes, name, mime;
        if (isGroupFile) {
            ({ bytes, name, mime } = await fetchAndDecryptGroupFile(attachment));
        } else if (attachment.type === 'xchat-file-v3' && attachment.senderFileKey) {
            // Our own sent file — the KEM ciphertext only decapsulates with the
            // RECIPIENT's secret key, so use the cached key from upload time instead.
            ({ bytes, name, mime } = await fetchAndDecryptV3WithKey(attachment));
        } else if (attachment.type === 'xchat-file-v3') {
            // ML-KEM-768: use our secret key to decapsulate the KEM ciphertext
            if (!state.pqIdentity?.mlKemSecretKey)
                throw new Error('ML-KEM secret key not available — please reconnect');
            ({ bytes, name, mime } = await fetchAndDecryptV3(attachment, state.pqIdentity.mlKemSecretKey));
        } else {
            // v1/v2: X25519 ECDH. RECEIVE-ONLY, kept so files already in a user's history
            // still open. Nothing sends this format any more (see uploadFile); these files
            // were never post-quantum and are labelled as such in the UI.
            console.warn('[File] Opening a legacy v1/v2 file (X25519, not post-quantum protected)');
            const ourPriv  = edwardsToMontgomeryPriv(state.pqIdentity.signPrivKey);
            const theirPub = edwardsToMontgomeryPub(contact.signPubKey);
            ({ bytes, name, mime } = await fetchAndDecrypt(attachment, ourPriv, theirPub));
        }

        // The MIME type is whatever the SENDER wrote inside the file. A blob: URL carries this
        // page's origin, so anything a browser renders as a document (SVG, HTML, XML) would run
        // its scripts as the app and could read the session keys. Inline-display only formats
        // that cannot carry script; everything else downloads as inert bytes.
        const INLINE_SAFE = /^(image\/(png|jpeg|gif|webp|avif|bmp)|video\/(mp4|webm|ogg))$/;
        if (INLINE_SAFE.test(String(mime || '').trim().toLowerCase())) {
            mime = String(mime).trim().toLowerCase();
            // Show inline
            const blob = new Blob([bytes], { type: mime });
            const url  = URL.createObjectURL(blob);
            const container = btn?.closest('.ipfs-inline-file') || btn?.closest('.ipfs-file-card');
            if (container) {
                const el = mime.startsWith('image/')
                    ? `<img src="${url}" style="display:block;width:100%;height:auto;border-radius:6px;margin-top:8px;cursor:pointer;" onclick="window.open('${url}','_blank','noopener')">`
                    : `<video src="${url}" controls style="display:block;width:100%;max-width:100%;border-radius:6px;margin-top:8px;"></video>`;
                container.insertAdjacentHTML('beforeend', el);
                btn.remove();
            }
        } else {
            ipfsDownloadFile(bytes, name, 'application/octet-stream');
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
    if (_codeOn && !(await _codePrepareSend())) return;
    // The chat can be switched while this is sending: stay with the one it was written in.
    const chat = state.activeChat;
    if (!chat) return;
    const codeSid = _isCodeChat(chat) ? _codeSid : null;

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

    const contact = state.contacts.get(chat);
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

        // Two variants, not one: `localContent` (stored as msg.content, re-parsed by
        // renderMessages() every time it draws this bubble) keeps senderFileKey so we can
        // decrypt our OWN sent file later. `wireContent` — what's actually encrypted and
        // POSTed to the relay — must never carry it. These used to be the same string,
        // which meant the stripped wire copy silently clobbered the sender's own key on
        // every re-render (renderMessages() prefers content parsed from msg.content over
        // msg.file — see the `fileData = parsed.file || fileData` line there).
        let wireContent = content;
        let localContent = content;
        if (hasReplyOrFile) {
            localContent = JSON.stringify(messagePayload);
            if (messagePayload.file) {
                const { senderFileKey, ...strippedFile } = messagePayload.file;
                wireContent = JSON.stringify({ ...messagePayload, file: strippedFile });
            } else {
                wireContent = localContent;
            }
        }

        // PQ-encrypt and send via relay — group chats fan out pairwise to every member,
        // everything else about this function is identical either way (see PLAN.md).
        const sendOpts = {
            replyTo: state.replyTo ? { id: state.replyTo.id, content: state.replyTo.content } : undefined,
            linkPreview: state.linkPreview || undefined,
            ...(codeSid ? { session: codeSid, llm: { ..._codePick } } : {}),
        };
        const asks = codeSid && !wireContent.startsWith('__');
        if (asks) _codeSetBusy(codeSid, 1);
        const messageId = isGroupKey(chat)
            ? await xchatSendGroupMessage(chat, wireContent, sendOpts)
            : await xchatSendMessage(state.wallet, chat, wireContent, sendOpts);

        if (!messageId) {
            if (asks) _codeSetBusy(codeSid, -1);
            showToast('Failed to send', 'error');
            return;
        }

        const message = {
            id: messageId,
            from: state.wallet,
            to: chat,
            content: localContent,
            session: codeSid && codeSid !== 'main' ? codeSid : undefined,
            timestamp: Date.now(),
            direction: 'sent',
            file: fileData,
            text: content,
            replyTo: state.replyTo ? { id: state.replyTo.id, content: state.replyTo.content } : undefined,
            linkPreview: state.linkPreview || undefined,
        };

        const isSpecial = wireContent.startsWith('__REACTION__:') || wireContent.startsWith('__EDIT__:');
        if (!isSpecial) {
            addMessageToChat(chat, message);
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

// "Sign up directly with Face ID / Fingerprint" — a second, distinct account type from the
// wrap-an-existing-seed mechanism above. Here the identity seed IS the passkey's PRF output
// (via HKDF, see derivePasskeySeed in xchat-pq-crypto.js) — there's no independently-generated
// seed to wrap, and (after the one-time backup-confirmation step) no plaintext seed persisted
// in localStorage at all. PASSKEY_DIRECT_CRED_KEY is a pure UX convenience (skip the
// discoverable-credential picker on repeat visits from the same device) — it is NOT required
// for security or for cross-device login; signInWithPasskeyDirect() works without it by asking
// the platform for any matching resident credential.
const PASSKEY_DIRECT_CRED_KEY = 'xchat-passkey-direct-credid';
const PASSKEY_DIRECT_FLAG_KEY = 'xchat-passkey-direct';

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

// ── Passkey-direct signup/signin (identity derived straight from PRF output) ────────────
// See PASSKEY_DIRECT_CRED_KEY comment above for how this differs from the wrap-a-generated-
// seed mechanism further up this file.

// "Sign up with Face ID / Fingerprint" — no wallet, no separately generated seed shown first.
window.signUpWithPasskeyDirect = async function() {
    if (!window.PublicKeyCredential) { showToast('This browser does not support passkeys', 'error'); return; }
    const btn = document.getElementById('passkeyDirectSignupBtn');
    if (btn) { btn.disabled = true; btn.textContent = 'Follow your device prompt…'; }
    try {
        const prfSalt = new Uint8Array(32);
        const cred = await navigator.credentials.create({
            publicKey: {
                challenge: crypto.getRandomValues(new Uint8Array(32)),
                rp: { name: 'Kryptark', id: location.hostname },
                user: {
                    id: crypto.getRandomValues(new Uint8Array(16)),
                    name: 'kryptark-account',
                    displayName: 'Kryptark',
                },
                pubKeyCredParams: [
                    { type: 'public-key', alg: -7 },
                    { type: 'public-key', alg: -257 },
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
        if (!cred) throw new Error('Passkey creation cancelled');
        const extResults = cred.getClientExtensionResults();
        let prfOutput = extResults?.prf?.results?.first ? new Uint8Array(extResults.prf.results.first) : null;
        if (!extResults?.prf?.enabled && !prfOutput) {
            throw new Error('This device doesn\'t support the passkey feature (PRF) this needs — try "Continue without wallet" instead');
        }
        if (!prfOutput) prfOutput = await _passkeyGetPRF(new Uint8Array(cred.rawId));

        const seed = derivePasskeySeed(prfOutput);
        const web3 = await getWeb3();
        const keypair = web3.Keypair.fromSeed(seed);
        const walletAddress = keypair.publicKey.toBase58();
        const seedB58 = b58encode(seed);

        localStorage.setItem(PASSKEY_DIRECT_CRED_KEY, b64encode(new Uint8Array(cred.rawId)));
        window._passkeyDirectPending = true;

        // Same one-time seed-backup confirmation + "Create Account" (faucet + on-chain
        // registration) flow as regular soft-wallet signup — finishSoftWalletConnect's
        // completion branch checks window._passkeyDirectPending to skip the redundant
        // passkey-wrap offer and clear the plaintext seed once confirmed (see there).
        _showSoftWalletSetupPanel(seedB58, walletAddress);
    } catch (e) {
        console.error('[Passkey] Direct signup failed:', e.message);
        showToast('Passkey sign-up failed: ' + e.message, 'error');
    } finally {
        if (btn) { btn.disabled = false; btn.textContent = 'Sign up with Face ID / Fingerprint'; }
    }
};

// "Sign in with Face ID / Fingerprint" for an existing passkey-direct account — including on a
// device that's never opened this site before. No allowCredentials restriction: this asks the
// platform for any resident credential matching this origin, so a credential synced in via
// iCloud Keychain / Google Password Manager from a different device is discoverable here too
// (same origin only — a passkey made on kryptark.com won't show up on a different hostname).
// Shared by signInWithPasskeyDirect and passkeyDirectSignUpOrIn (combined button) — completes
// login given an already-obtained WebAuthn assertion, so the combined flow doesn't need to
// prompt for biometrics twice.
async function _finishPasskeyDirectSignIn(assertion) {
    const prfOutput = assertion?.getClientExtensionResults()?.prf?.results?.first;
    if (!prfOutput) throw new Error('No PRF result from this authenticator — try your recovery key instead');

    const seed = derivePasskeySeed(new Uint8Array(prfOutput));
    const { ed25519 } = await import('@noble/curves/ed25519');
    const web3 = await getWeb3();
    const keypair = web3.Keypair.fromSeed(seed);
    const walletAddress = keypair.publicKey.toBase58();
    const msgBytes = new TextEncoder().encode(SIGN_MESSAGE);
    const sigBytes = ed25519.sign(msgBytes, seed);
    const identity = deriveIdentity(sigBytes);

    state.wallet         = walletAddress;
    state.walletKeypair  = keypair;
    state.walletProvider = null;
    state.pqIdentity     = identity;
    saveIdentityToSession(identity);
    localStorage.setItem(PASSKEY_DIRECT_CRED_KEY, b64encode(new Uint8Array(assertion.rawId)));
    localStorage.setItem(PASSKEY_DIRECT_FLAG_KEY, '1');
    localStorage.setItem('x1msg-wallet', walletAddress);
    // Deliberately never written to localStorage: the seed is re-derived fresh from a
    // live biometric assertion every sign-in, same as the wrap-based passkey flow above —
    // that's the whole point of this mechanism (nothing persisted at rest to leak).

    await relayAnnounceIdentity(identity.contactIdB58, identity);
    _completeSoftWalletLogin('Signed in ✓');
}

window.signInWithPasskeyDirect = async function() {
    if (!window.PublicKeyCredential) { showToast('This browser does not support passkeys', 'error'); return; }
    const btn = document.getElementById('passkeyDirectLoginBtn');
    if (btn) { btn.disabled = true; btn.textContent = 'Follow your device prompt…'; }
    try {
        const cachedCredIdB64 = localStorage.getItem(PASSKEY_DIRECT_CRED_KEY);
        const assertion = await navigator.credentials.get({
            publicKey: {
                challenge: crypto.getRandomValues(new Uint8Array(32)),
                rpId: location.hostname,
                // If we already know this device's credential, ask for it directly (skips the
                // account picker); otherwise leave it open so the platform can surface any
                // matching resident credential, including ones synced from another device.
                ...(cachedCredIdB64 ? { allowCredentials: [{ type: 'public-key', id: b64decode(cachedCredIdB64) }] } : {}),
                extensions: { prf: { eval: { first: new Uint8Array(32) } } },
                userVerification: 'required',
                timeout: 120000,
            }
        });
        await _finishPasskeyDirectSignIn(assertion);
    } catch (e) {
        console.error('[Passkey] Direct sign-in failed:', e.message);
        showToast('Sign-in failed: ' + e.message, 'error');
    } finally {
        if (btn) { btn.disabled = false; btn.textContent = 'Sign in with Face ID / Fingerprint'; }
    }
};

// Single combined entry point for the connect screen — replaces having both a "Sign up with
// Face ID" button AND a separate "already have an account? sign in" link always visible at
// once (confusing next to the wrap-based passkeyLoginBtn/passkeyDirectLoginBtn quick-return
// buttons that can also appear — reported as "three Face ID buttons"). Tries to discover an
// existing resident credential for this origin first (the actual cross-device sign-in case —
// e.g. a credential synced in via iCloud Keychain/Google Password Manager from another
// device); if none is found or the user cancels that prompt, falls back to creating a new one.
window.passkeyDirectSignUpOrIn = async function() {
    if (!window.PublicKeyCredential) { showToast('This browser does not support passkeys', 'error'); return; }
    const btn = document.getElementById('passkeyDirectSignupBtn');
    if (btn) { btn.disabled = true; btn.textContent = 'Checking this device…'; }
    try {
        const assertion = await navigator.credentials.get({
            publicKey: {
                challenge: crypto.getRandomValues(new Uint8Array(32)),
                rpId: location.hostname,
                extensions: { prf: { eval: { first: new Uint8Array(32) } } },
                userVerification: 'required',
                timeout: 15000,
            }
        }).catch(() => null);

        const prfOutput = assertion?.getClientExtensionResults()?.prf?.results?.first;
        if (assertion && prfOutput) {
            if (btn) btn.textContent = 'Signing in…';
            await _finishPasskeyDirectSignIn(assertion);
            return;
        }
        // No existing credential for this origin (or it didn't support PRF) — create a new one.
        if (btn) btn.textContent = 'Follow your device prompt…';
        await window.signUpWithPasskeyDirect();
    } catch (e) {
        console.error('[Passkey] Sign up/in failed:', e.message);
        showToast('Passkey sign-up/sign-in failed: ' + e.message, 'error');
    } finally {
        if (btn) { btn.disabled = false; btn.textContent = 'Sign up / Sign in with Face ID / Fingerprint'; }
    }
};

// ── Connect screen: single source of truth for what's shown ────────────────────
// Replaces the earlier approach of toggling individual buttons' display style ad hoc from
// several different places (tryAutoReconnect, page-load feature-detection, etc.) — that
// fragility is exactly what let a device with an existing passkey account still show all 5
// buttons at once (reported directly by a user testing on mobile). This renders the whole
// #connectPrimary area fresh from current device/account state every time, so there's only
// ever one code path deciding what's visible.
//
// Three cases:
//   A) This device already has a passkey account (either mechanism) → ONE button, nothing else
//      in the way. Everything else (Connect Wallet, Continue without wallet, recovery key)
//      moves behind a small key icon for the rare "my fingerprint isn't working" case.
//   B) No local account, but the device has an actual platform authenticator (Face ID/Touch
//      ID/Windows Hello/Android biometrics) — checked via
//      PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable(), NOT just "does
//      this browser implement the WebAuthn API" — offer Connect Wallet + Sign up with
//      Face ID as the two headline paths.
//   C) No local account, no platform authenticator (the typical desktop case) — classic
//      Connect Wallet + Continue without wallet, no Face ID/Fingerprint mentioned anywhere,
//      since there's no hardware to back it.
// ============================================================================
// BROWSE FIRST, SIGN IN ON ACTION
// ============================================================================
// The app opens signed out with the sign-in screen hidden, so people can look around
// before committing. Any action that needs an identity opens sign-in instead of running.
//
// One gate, at the entry point: a capture-phase click listener runs before every inline
// onclick and stops it while signed out, unless the handler is on the browse allow-list.
// Gating each function separately would miss new buttons; this way a new button is
// gated by default and must be ALLOWED explicitly.
// Returning users are unaffected: tryAutoReconnect still resumes them silently on load.
const SIGNED_OUT_ALLOWED = new RegExp([
    String.raw`^\s*(window\.)?(openFaqPanel|renderFaq|openSelfHostPanel|copySelfHostCmd|toggleContactsPanel`,
    String.raw`|selectDemo|openSignIn|toggleMoreConnectOptions|toggleWalletPassphrase|toggleWalletPassphraseVisible`,
    String.raw`|installApp|copyCodeBlock|saveCodeBlock|openCodeWorkspace|codeNewSession|codeToggleSessions|codeTogglePicker|codeClosePicker|_modelMenuPick|openAgentsView|marketSetKind|marketLoad)\b`,
    String.raw`|^\s*if\s*\(event\.target===this\)`,      // backdrop click closes a panel
    String.raw`|^\s*(window\.)?close[A-Z]\w*\(`,         // any close*()
    String.raw`|^\s*hide\w*\(`,
].join(''));
const SIGN_IN_REASONS = [
    [/openNewChatModal|startNewChat/,                 'add a contact'],
    [/NewGroup|GroupInvites|GroupMember|Group\w*Modal/, 'create or join an Ark'],
    [/openVaultPanel/,                                'use your vault'],
    [/agentsMine/,                                    'see your agents'],
    [/marketListYours/,                               'list an agent'],
    [/marketUse/,                                     'use this agent'],
    [/openWebLauncherPanel|wlPublish/,                'publish a website'],
    [/openStarredPanel/,                              'see your starred messages'],
    [/Agent|agentWizard/,                             'create an AI agent'],
    [/Call|answerCall/,                               'make calls'],
    [/Payment/,                                       'send payments'],
    [/X1ns/i,                                         'link your X1 ID'],
    [/sendMessage|togglePlusMenu|triggerFileUpload|toggleEmojiPicker/, 'send messages'],
];
const SIGN_IN_DEFAULT_MSG = 'Connect your wallet to start secure, end-to-end encrypted messaging';
let _signInReturnFocus = null;

function isSignedIn() { return !!state.pqIdentity; }

/** body.signed-out drives the header "Sign in" button and the welcome hint. */
function syncSignedOutUi() {
    document.body?.classList.toggle('signed-out', !isSignedIn());
}

window.openSignIn = function (reason) {
    const overlay = document.getElementById('connectOverlay');
    if (!overlay) return;
    const msg = document.getElementById('connectMessage');
    if (msg) {
        msg.textContent = reason ? `Sign in to ${reason}.` : SIGN_IN_DEFAULT_MSG;
        msg.classList.toggle('signin-reason', !!reason);
    }
    _signInReturnFocus = document.activeElement;
    overlay.classList.remove('hidden');
};

window.closeSignIn = function () {
    // Never close mid-signup: the recovery-key backup and the passkey offer belong to an
    // account being created, and walking away from them leaves it half set up.
    const midSetup = ['softWalletSetup', 'passkeyOfferPanel']
        .some((id) => { const el = document.getElementById(id); return el && el.style.display && el.style.display !== 'none'; });
    if (midSetup) return;
    document.getElementById('connectOverlay')?.classList.add('hidden');
    try { _signInReturnFocus?.focus?.(); } catch (_) {}
};

function signInReasonFor(code) {
    for (const [re, label] of SIGN_IN_REASONS) if (re.test(code)) return label;
    return null;
}

document.addEventListener('click', (e) => {
    if (isSignedIn()) return;
    const el = e.target?.closest?.('[onclick]');
    if (!el) return;
    // The sign-in dialog itself, and the read-only panels, always work.
    if (el.closest('#connectOverlay, #faqOverlay, #selfHostOverlay')) return;
    const code = el.getAttribute('onclick') || '';
    if (SIGNED_OUT_ALLOWED.test(code)) return;
    e.preventDefault();
    e.stopPropagation();   // capture phase: the element's own onclick never runs
    window.openSignIn(signInReasonFor(code));
}, true);

// Typing a message is an action too (Enter sends without any click).
document.addEventListener('focusin', (e) => {
    if (isSignedIn() || e.target?.id !== 'messageInput') return;
    e.target.blur();
    window.openSignIn('send messages');
}, true);

document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape') return;
    const overlay = document.getElementById('connectOverlay');
    if (overlay && !overlay.classList.contains('hidden') && !isSignedIn()) window.closeSignIn();
});

async function renderConnectScreen() {
    const primaryEl = document.getElementById('connectPrimary');
    const moreBtn   = document.getElementById('moreConnectOptionsBtn');
    const morePanel = document.getElementById('moreConnectOptionsPanel');
    if (!primaryEl || !moreBtn || !morePanel) return;

    const recoveryLinkHtml = `<a href="#" style="display:block;margin-top:14px;font-size:11px;color:rgba(255,255,255,0.4);text-decoration:underline;cursor:pointer;" onclick="event.preventDefault();document.getElementById('moreConnectOptionsPanel').classList.add('hidden');document.getElementById('recoveryPanel').style.display='block';document.getElementById('connectOptions').style.display='none';">Restore from recovery key</a>`;

    const cachedWallet    = localStorage.getItem('x1msg-wallet');
    const isDirectAccount = !!cachedWallet && localStorage.getItem(PASSKEY_DIRECT_FLAG_KEY) === '1' && !localStorage.getItem(SOFT_SEED_KEY);
    const isWrapAccount   = !!cachedWallet && hasPasskey() && !localStorage.getItem(SOFT_SEED_KEY);

    if (isDirectAccount || isWrapAccount) {
        const fn = isDirectAccount ? 'signInWithPasskeyDirect' : 'passkeyLogin';
        const btnId = isDirectAccount ? 'passkeyDirectLoginBtn' : 'passkeyLoginBtn';
        primaryEl.innerHTML = `<button class="connect-btn" id="${btnId}" style="background:transparent;border:1px solid rgba(0,255,255,0.6);color:#00ffff;font-weight:600;" onclick="${fn}()">Sign in with Face ID / Fingerprint</button>`;
        morePanel.innerHTML =
            `<button class="connect-btn" id="connectBtn" onclick="connectWallet()">Connect Wallet</button>` +
            `<button class="connect-btn" style="margin-top:10px;background:transparent;border:1px solid rgba(0,255,255,0.35);color:#00ffff;font-weight:400;" onclick="connectSoftWallet()">Continue without wallet</button>` +
            recoveryLinkHtml;
        moreBtn.classList.remove('hidden');
        return;
    }

    const hasPlatformAuth = !!(window.PublicKeyCredential &&
        await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable?.().catch(() => false));

    if (hasPlatformAuth) {
        primaryEl.innerHTML =
            `<button class="connect-btn" id="connectBtn" onclick="connectWallet()">Connect Wallet</button>` +
            `<button class="connect-btn" id="passkeyDirectSignupBtn" style="margin-top:10px;background:transparent;border:1px solid rgba(0,255,255,0.35);color:#00ffff;font-weight:400;" onclick="passkeyDirectSignUpOrIn()">Sign up with Face ID / Fingerprint</button>`;
        morePanel.innerHTML =
            `<button class="connect-btn" onclick="connectSoftWallet()">Continue without wallet</button>` +
            recoveryLinkHtml;
        moreBtn.classList.remove('hidden');
    } else {
        primaryEl.innerHTML =
            `<button class="connect-btn" id="connectBtn" onclick="connectWallet()">Connect Wallet</button>` +
            `<button class="connect-btn" style="margin-top:10px;background:transparent;border:1px solid rgba(0,255,255,0.35);color:#00ffff;font-weight:400;" onclick="connectSoftWallet()">Continue without wallet</button>` +
            recoveryLinkHtml;
        moreBtn.classList.add('hidden');
        morePanel.classList.add('hidden');
        morePanel.innerHTML = '';
    }
}

window.toggleMoreConnectOptions = function() {
    document.getElementById('moreConnectOptionsPanel')?.classList.toggle('hidden');
};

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
        if (btn) { btn.disabled = false; btn.textContent = 'Sign in with Face ID / Fingerprint'; }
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

// Enable Face ID / Fingerprint later, from the wallet menu, for anyone who skipped the
// one-time offer at signup (or imported a recovery key without accepting it then) — there was
// previously no way to turn this on after that first prompt. Only possible for soft-wallet
// accounts: the plaintext seed (SOFT_SEED_KEY) has to still be on disk to wrap it, which is
// never the case for an extension-wallet account (the wallet holds the key, this app never
// sees it) or one that's already passkey-protected (its plaintext seed was deleted on success).
window.updateEnablePasskeyMenuItem = function() {
    const item = document.getElementById('enablePasskeyItem');
    if (!item) return;
    const eligible = !!window.PublicKeyCredential && !hasPasskey() && !!localStorage.getItem(SOFT_SEED_KEY);
    item.classList.toggle('hidden', !eligible);
};

// On-chain archive backup only actually gets ATTEMPTED at login (anchorPendingCids) or
// logout (archiveAllPending(true)) — funding the fee-payer address doesn't retry anything
// by itself, which reads as "I funded it and it's still not working." Shown only after
// warnFeePayerUnfunded() has actually fired this session (feePayerNeedsFunding()), so it
// doesn't clutter the menu for accounts that never hit the unfunded case.
window.updateRetryArchiveBackupMenuItem = function() {
    const item = document.getElementById('retryArchiveBackupItem');
    if (!item) return;
    // Only meaningful when the feature is on AND it actually hit a funding wall.
    item.classList.toggle('hidden', !(isOnChainArchiveEnabled() && feePayerNeedsFunding()));
};

// ── On-chain archive backup: opt-in ──────────────────────────────────────────
//
// Reinstates a switch that existed once and was removed when the disposable fee-payer
// work made anchoring cheap in privacy terms. That reasoning held only while the faucet
// funded the payer. It no longer does, so the switch has to come back — see the long note
// in anchorArchiveCid for why the DEFAULT is the security-relevant part.
const ONCHAIN_ARCHIVE_KEY = 'xchat-onchain-archive';

function isOnChainArchiveEnabled() {
    try { return localStorage.getItem(ONCHAIN_ARCHIVE_KEY) === '1'; } catch { return false; }
}
window.isOnChainArchiveEnabled = isOnChainArchiveEnabled;

window.setOnChainArchiveAnchor = function (enabled) {
    try {
        if (enabled) localStorage.setItem(ONCHAIN_ARCHIVE_KEY, '1');
        else localStorage.removeItem(ONCHAIN_ARCHIVE_KEY);
    } catch (_) {}
    window.updateOnChainArchiveMenuItem?.();
    window.updateRetryArchiveBackupMenuItem?.();
    if (enabled) {
        const addr = window.xchat?.getArchiveFeePayerAddress?.();
        showToastHtml(
            `<div>On-chain archive backup enabled.</div>`
            + `<div style="margin-top:6px;font-size:0.85em;opacity:0.9">It needs a small XNT balance at`
            + ` <code style="user-select:all;word-break:break-all">${escapeHtml(addr || '')}</code>.`
            + ` <b>Fund it from an unlinked source</b> — a transfer from your own wallet publicly and`
            + ` permanently links that wallet to your chat backups.</div>`,
            'info', 20000);
    } else {
        showToast('On-chain archive backup off — messages still back up to IPFS', 'info', 5000);
    }
};

window.updateOnChainArchiveMenuItem = function () {
    const item = document.getElementById('onchainArchiveItem');
    if (!item) return;
    item.textContent = isOnChainArchiveEnabled()
        ? 'On-Chain Archive Backup: ON'
        : 'On-Chain Archive Backup: OFF';
};

window.retryArchiveBackup = async function() {
    // Asking to retry is an explicit opt back IN, so clear any earlier "don't ask again"
    // — otherwise a user who dismissed the prompt, funded the address, then chose Retry
    // would never be told if it was still short.
    try {
        const addr = window.xchat?.getArchiveFeePayerAddress?.();
        if (addr) localStorage.removeItem(`xchat-archive-funding-dismissed-${addr}`);
    } catch (_) {}
    showToast('Retrying on-chain archive backup…', 'info', 4000);
    try {
        await anchorPendingCids();
        showToast('Archive backup retried — check the wallet menu again if it\'s still unfunded', 'success');
    } catch (e) {
        showToast('Retry failed: ' + (e.message || 'unknown error'), 'error');
    }
    window.updateRetryArchiveBackupMenuItem?.();
};

window.enablePasskeyForCurrentAccount = async function() {
    if (hasPasskey()) { showToast('Face ID / Fingerprint is already enabled', 'info'); return; }
    if (!window.PublicKeyCredential) { showToast('This browser does not support passkeys', 'error'); return; }
    const seed = getSoftWalletSeed();
    if (!seed) {
        showToast('Not available for this account (wallet-extension accounts have no local key to protect)', 'error');
        return;
    }
    closeWalletDropdown();
    showToast('Follow your device\'s Face ID / Fingerprint prompt…', 'info', 5000);
    const ok = await passkeyProtectSeed(seed);
    if (ok) {
        showToast('Face ID / Fingerprint enabled for this device ✓', 'success');
        window.updateEnablePasskeyMenuItem();
    } else {
        showToast('Setup failed or not supported on this device — you can try again anytime', 'error');
    }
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
            _completeSoftWalletLogin('Welcome back ✓');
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

    _showSoftWalletSetupPanel(seedB58, walletAddress);
};

// Shared by both the regular ("Continue without wallet") and passkey-direct signup paths —
// same one-time "back this up now" safety net either way, since even a passkey-derived
// account still needs an escape hatch if the device/credential is ever lost or its platform
// sync isn't available.
function _showSoftWalletSetupPanel(seedB58, walletAddress) {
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
}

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
                const { tx: fTx } = await buildUserFaucetTx(walletAddress, faucetPayer, web3, X1_MAINNET_RPC);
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

        // Anchor on chain, then announce to the relay (xchatRegisterKey does both, in that order)
        if (btn) btn.textContent = 'Connecting…';
        try {
            await xchatRegisterKey(walletAddress, identity, null);
        } catch (e) {
            // Anchor may need more time — don't clear state, let user retry
            showToast(`Registration pending: ${e.message} — try refreshing in a moment.`, 'warning');
            if (btn) { btn.disabled = false; btn.textContent = 'Retry'; }
            return;
        }

        const setupEl = document.getElementById('softWalletSetup');
        if (setupEl) setupEl.style.display = 'none';

        if (window._passkeyDirectPending) {
            // Already derived straight from this device's passkey — offering to additionally
            // wrap it in a *second* passkey-encrypted copy (the older passkeyProtectSeed flow)
            // would be redundant. Seed has been shown once for backup already (above); no
            // reason to keep the plaintext copy in localStorage beyond that one confirmation.
            window._passkeyDirectPending = false;
            localStorage.removeItem(SOFT_SEED_KEY);
            localStorage.setItem(PASSKEY_DIRECT_FLAG_KEY, '1');
            _completeSoftWalletLogin();
        } else {
            // Offer passkey protection — non-blocking, doesn't affect identity
            const passkeyOffer = document.getElementById('passkeyOfferPanel');
            if (passkeyOffer && window.PublicKeyCredential) {
                passkeyOffer.style.display = 'block';
                passkeyOffer.dataset.seed = b58encode(seed);
            } else {
                _completeSoftWalletLogin();
            }
        }

    } catch (e) {
        console.error('[SoftWallet] Connect failed:', e);
        showToast('Account creation failed: ' + e.message, 'error');
        if (btn) { btn.disabled = false; btn.textContent = 'Create Account'; }
    }
};

// Cyan dot-matrix reveal — plays once over the chat UI right after a successful login
// (fresh connect, soft-wallet, passkey, or recovery-key sign-in). Not played on silent
// auto-reconnect (tryAutoReconnect) — that would fire on every page load for an
// already-authenticated user, which would be noisy rather than a "login" moment.
function playLoginRevealEffect() {
    const canvas = document.getElementById('loginRevealCanvas');
    if (!canvas) return;
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const dpr = window.devicePixelRatio || 1;
    const w = window.innerWidth, h = window.innerHeight;
    canvas.width = w * dpr;
    canvas.height = h * dpr;
    canvas.style.width = w + 'px';
    canvas.style.height = h + 'px';
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    const spacing = 28;
    const cols = Math.ceil(w / spacing) + 1;
    const rows = Math.ceil(h / spacing) + 1;
    const cx = w / 2, cy = h / 2;
    const maxDist = Math.hypot(cx, cy);
    const sweepMs = 2000;
    const fadeMs = 450;
    const colors = ['0,255,255', '255,255,255'];
    const start = performance.now();
    canvas.classList.add('active');

    function frame(now) {
        const t = now - start;
        ctx.clearRect(0, 0, w, h);
        const sweep = Math.min(t / sweepMs, 1);
        const frontDist = sweep * maxDist * 1.15;
        for (let iy = 0; iy < rows; iy++) {
            for (let ix = 0; ix < cols; ix++) {
                const x = ix * spacing;
                const y = iy * spacing;
                const d = Math.hypot(x - cx, y - cy);
                const delta = frontDist - d;
                if (delta < -40) continue;
                let o;
                if (delta < 0) o = 1 + delta / 40;
                else o = Math.max(0, 1 - delta / 160);
                if (o <= 0.02) continue;
                const flicker = 0.6 + 0.4 * Math.sin(x * 0.6 + y * 0.6 + t * 0.01);
                const color = colors[(ix + iy) % 2];
                ctx.fillStyle = `rgba(${color},${(o * flicker * 0.9).toFixed(3)})`;
                ctx.beginPath();
                ctx.arc(x, y, 1.6, 0, Math.PI * 2);
                ctx.fill();
            }
        }
        if (t < sweepMs + fadeMs) {
            requestAnimationFrame(frame);
        } else {
            canvas.classList.remove('active');
            setTimeout(() => ctx.clearRect(0, 0, w, h), 400);
        }
    }
    requestAnimationFrame(frame);
}

function _clearSoftWalletState() {
    localStorage.removeItem(SOFT_SEED_KEY);
    localStorage.removeItem(PASSKEY_CRED_KEY);
    localStorage.removeItem(PASSKEY_SEED_KEY);
    localStorage.removeItem('x1msg-wallet');
    localStorage.removeItem(SOFT_FLAG_KEY);
    state.wallet = null; state.walletKeypair = null; state.pqIdentity = null;
}

function _completeSoftWalletLogin(toastMsg = 'Account created!') {
    localStorage.setItem(SOFT_FLAG_KEY, '1'); // set only after successful on-chain registration
    document.getElementById('connectOverlay').classList.add('hidden');
    playLoginRevealEffect();
    document.getElementById('disconnectBtn')?.classList.remove('hidden');
    updateWalletDisplay();
    loadReadMessages(); loadStarredMessages(); loadPinnedMessages();
    loadPersistedContacts();
    loadPersistedGroups();
    loadPendingGroupInvites();
    loadPendingGroupMessages();
    loadDeclinedGroupIds();
    state.seenMessageIds = loadSeenIds();
    loadPersistedReactions(); loadClaimedStealth(); loadClaimSigs(); loadX1nsName(); loadMyAvatar(); loadKnownAvatars(); loadKnownNames(); loadKnownAgents();
    updateContactsList();
    connectSSE();
    initArchive();
    anchorPendingCids().catch(e => console.warn('[Archive] Login anchor check failed:', e.message));
    showToast(toastMsg, 'success');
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
            // A returning passphrase user must be shown the field BEFORE they sign —
            // otherwise they'd silently derive the empty-passphrase identity and appear
            // to have lost their account.
            if (walletUsesPassphrase(walletAddress)) {
                const box = document.getElementById('walletPassphraseBox');
                if (box?.classList.contains('hidden')) window.toggleWalletPassphrase();
            }
            updateConnectOverlay('sign', walletAddress);

            const message = new TextEncoder().encode(SIGN_MESSAGE);
            const { signature } = await provider.signMessage(message, 'utf8');
            signatureBytes = signature;
            // Raw signature intentionally NOT stored — see security note line 5108.
            // Wait for wallet popup to fully close before next signature request
            await new Promise(r => setTimeout(r, 500));
        }

        if (signatureBytes) {
            // Fresh sign — derive and cache (signature itself is NOT stored).
            // An optional passphrase (the "25th word") is mixed in via scrypt — see
            // deriveIdentity(). It is NEVER stored anywhere: it is typed at each login
            // and exists only as a local variable for the duration of this call.
            const _pp = getWalletPassphraseInput();
            const identity = deriveIdentity(signatureBytes, _pp);
            state.pqIdentity = identity;
            saveIdentityToSession(identity);
            // Record ONLY that this wallet uses a passphrase — never the value itself.
            // NEVER clear it: a returning user whose field happened to be empty this
            // attempt would otherwise derive the empty-passphrase identity AND lose the
            // hint that prompts them next time, silently orphaning their real account.
            // Once set, only an explicit account reset should remove it.
            if (_pp) setWalletUsesPassphrase(walletAddress, true);
            const _ppEl = document.getElementById('walletPassphrase');
            if (_ppEl) _ppEl.value = '';   // don't leave it sitting in the DOM
        }
        const identity = state.pqIdentity;

        // xchatRegisterKey anchors on chain and THEN announces to the relay — before connectSSE,
        // so contacts can find us immediately. On-chain registration is required for new users.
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
        playLoginRevealEffect();
        document.getElementById('disconnectBtn')?.classList.remove('hidden');
        updateWalletDisplay();
        // All lsGet calls require state.pqIdentity — must come after identity is set
        loadReadMessages();
        loadStarredMessages();
        loadPinnedMessages();
        loadPersistedContacts();
        loadPersistedGroups();
        loadPendingGroupInvites();
        loadPendingGroupMessages();
        loadDeclinedGroupIds();
        state.seenMessageIds = loadSeenIds();
        loadPersistedReactions();
        loadClaimedStealth();
        loadClaimSigs();
        loadX1nsName();
        loadMyAvatar();
        loadKnownAvatars();
        loadKnownNames(); loadKnownAgents();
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
    await disableNotify();   // needs the identity key, so before it is cleared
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
    _codeReset();
    state.seenMessageIds.clear();
    // seenMessageIds are wallet-scoped in encrypted localStorage — no cleanup needed on logout
    state.historyLoaded = false;
    state.pendingContacts.clear();
    state.readMessageIds.clear();
    state.reactions.clear();
    state.claimedStealthTxs.clear();
    state.claimSigs.clear();
    clearXChatPQSession();
    clearMlDsaCache();          // ML-DSA secret key is cached in-module, not in sessionStorage
    _pqKeyBroadcastDone = false; // re-announce on the next login (possibly a different identity)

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

    // Passkey accounts (either mechanism) can't silently resume — decrypting/re-deriving the
    // seed needs a live biometric gesture. renderConnectScreen() (called separately, on
    // DOMContentLoaded) already renders the one correct "Sign in with Face ID / Fingerprint"
    // button for this exact case from the same localStorage flags — nothing further to do
    // here. (Previously this function *also* toggled individual button visibility ad hoc,
    // which is exactly what let stale/leftover button state from an earlier design linger —
    // see "connect-screen redesign" below.)
    const isDirectAccount = localStorage.getItem(PASSKEY_DIRECT_FLAG_KEY) === '1' && !localStorage.getItem(SOFT_SEED_KEY);
    const isWrapAccount    = hasPasskey() && !localStorage.getItem(SOFT_SEED_KEY);
    if (isDirectAccount || isWrapAccount) return;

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
            loadPersistedGroups();
            loadPendingGroupInvites();
            loadPendingGroupMessages();
            loadDeclinedGroupIds();
            state.seenMessageIds = loadSeenIds();
            loadPersistedReactions(); loadClaimedStealth(); loadClaimSigs(); loadX1nsName(); loadMyAvatar(); loadKnownAvatars(); loadKnownNames(); loadKnownAgents();
            updateContactsList();
            connectSSE();
            initArchive();
            anchorPendingCids().catch(e => console.warn('[Archive] Login anchor check failed:', e.message));
            console.log('[Auto] Soft wallet session restored:', walletAddress);
            // Catch-up: a restored session skips the full login path, so an identity
            // created BEFORE the on-chain PQ anchor existed would never get one. Same
            // pattern as anchorPendingCids — fire once, best-effort, never block login.
            catchUpPqAnchor().catch(() => {});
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
        loadPersistedGroups();
        loadPendingGroupInvites();
        loadPendingGroupMessages();
        loadDeclinedGroupIds();
        state.seenMessageIds = loadSeenIds();
        loadPersistedReactions();
        loadClaimedStealth();
        loadClaimSigs();
        loadX1nsName();
        loadMyAvatar();
        loadKnownAvatars();
        loadKnownNames(); loadKnownAgents();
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
            body:    JSON.stringify({ contactId: cid, relayDomain: newRelayDomain, timestamp: ts, sig: b64encode(sig),
                                      sig2: signRequestPQ(deriveMlDsaKeypair(state.pqIdentity.signPrivKey).mlDsaSecretKey, 'identity-update', msg),
                                      ...signHomeClaim(state.pqIdentity, cid, newRelayDomain) }),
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
    renderConnectScreen();
    syncSignedOutUi();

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

    // Sidebar contact filter — live-filters the CONTACTS section as you type
    document.getElementById('searchInput')?.addEventListener('input', () => updateContactsList());
});

// Ephemeral ML-KEM secrets for in-flight call key exchanges, keyed by an opaque handle.
// Kept in this closure so the secret key is never reachable from window.
const _callKex = new Map();
function _wipeCallKex(handle) {
    const e = _callKex.get(handle);
    if (e) { e.secretKey.fill(0); _callKex.delete(handle); }
}

// ── Narrow cross-module interface (does NOT expose private keys) ──────────────
// xchat-archive.js and xchat-calls.js use this instead of accessing state directly.
window.xchat = Object.freeze({
    // ── Call media key exchange (see deriveCallMediaKeys in xchat-pq-crypto.js) ──
    /** Offerer: fresh ML-KEM-768 keypair. Returns only the PUBLIC key + an opaque handle. */
    callKexOffer() {
        const { publicKey, secretKey } = callKemKeygen();
        const handle = b64encode(crypto.getRandomValues(new Uint8Array(16)));
        _callKex.set(handle, { publicKey, secretKey });
        // A handle whose answer never arrives must not keep its secret forever.
        setTimeout(() => _wipeCallKex(handle), 10 * 60 * 1000);
        return { handle, ephPub: b64encode(publicKey) };
    },
    /** Answerer: encapsulate to the offerer's ephemeral key. Returns the ciphertext to send
     *  back and this connection's two direction keys. */
    callKexAnswer(ephPubB64, callId, offererId, answererId) {
        const ephPub = b64decode(ephPubB64);
        if (ephPub.length !== CALL_KEX_PUB_LEN) throw new Error('bad call KEM public key');
        const { kemCt, sharedSecret } = xchatEncapsulate(ephPub);
        const keys = deriveCallMediaKeys(sharedSecret, ephPub, kemCt, callId, offererId, answererId);
        sharedSecret.fill(0);
        return { kemCt: b64encode(kemCt), ...keys };
    },
    /** Offerer: decapsulate the answer and wipe the ephemeral secret (single use). */
    callKexComplete(handle, kemCtB64, callId, offererId, answererId) {
        const e = _callKex.get(handle);
        if (!e) throw new Error('unknown or expired call key exchange');
        try {
            const kemCt = b64decode(kemCtB64);
            if (kemCt.length !== CALL_KEX_CT_LEN) throw new Error('bad call KEM ciphertext');
            const ss = xchatDecapsulate(kemCt, e.secretKey);
            const keys = deriveCallMediaKeys(ss, e.publicKey, kemCt, callId, offererId, answererId);
            ss.fill(0);
            return keys;
        } finally { _wipeCallKex(handle); }
    },
    callKexDrop(handle) { if (handle) _wipeCallKex(handle); },

    // PUBLIC half of the archive-authorisation key, for reading v2 archive anchors.
    // Deliberately the public key only: xchat-archive.js needs it to derive the v2 PDA,
    // and handing it the seed would put a signing secret on window for the same reason
    // signPrivKey is kept out of here.
    getArchiveAuthPub() {
        if (!state.pqIdentity?.signPrivKey) return null;
        try { return ed25519.getPublicKey(deriveArchiveAuthSeed(state.pqIdentity.signPrivKey)); }
        catch { return null; }
    },
    /** Opaque id a conversation's backup is filed under, on the relay and on chain. Only this
     *  identity can derive it, so neither place shows who the conversation is with. */
    getArchiveConvId(contactIdB58) {
        return hkdf(sha256Hash, state.pqIdentity.signPrivKey, b58decode(contactIdB58), new TextEncoder().encode('xchat-archive-conv-id-v1'), 32);
    },
    chainRpcUrl: () => verifyRpcUrl(),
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
    /** ML-DSA-65 companion for an identity-authenticated relay request (see signRequestPQ). */
    signRequestPQ(purpose, bytes) {
        if (!state.pqIdentity?.signPrivKey) throw new Error('Not connected');
        return signRequestPQ(deriveMlDsaKeypair(state.pqIdentity.signPrivKey).mlDsaSecretKey, purpose, bytes);
    },
    async signNonce(bytes) {
        if (!state.pqIdentity?.signPrivKey) throw new Error('Not connected');
        return signRaw(state.pqIdentity.signPrivKey, bytes);
    },
    /**
     * Verify a call signal actually came from `fromContactId` AND was not altered in
     * transit. This is the check that matters: the RELAY already verifies signals it
     * forwards, but that proves nothing against a malicious relay — it is the party we
     * are defending against. Only the recipient verifying, against keys pinned locally
     * and checked on-chain, closes that.
     *
     * Why it matters more than it looks: WebRTC media is DTLS-SRTP encrypted, but the
     * DTLS FINGERPRINT travels inside the SDP. A relay able to rewrite unauthenticated
     * SDP substitutes its own fingerprint and becomes a full man-in-the-middle on the
     * call's audio and video. Binding the signature to the payload is what prevents it.
     *
     * @returns {'ok'|'no-key'|'bad'} — 'no-key' means we have no pinned key for them
     *          (can't verify, caller decides), 'bad' means verification FAILED.
     */
    verifyPeerSignal(fromContactId, messageBytes, sigB64) {
        try {
            const c = state.contacts.get(fromContactId);
            const pub = c?.signPubKey;
            if (!pub) return 'no-key';
            const pubBytes = typeof pub === 'string' ? b64decode(pub) : pub;
            return verifyRaw(pubBytes, messageBytes, b64decode(sigB64)) ? 'ok' : 'bad';
        } catch { return 'bad'; }
    },
    /**
     * ML-DSA-65 companion to signNonce, for call signals.
     *
     * Call setup was the last authentication path still relying on Ed25519 alone, and it
     * is not a low-stakes one: WebRTC media is DTLS-SRTP encrypted, but the DTLS
     * FINGERPRINT travels inside the SDP, so anyone who can forge a signal can substitute
     * their own fingerprint and become a man-in-the-middle on call audio and video. An
     * adversary who breaks Ed25519 gets exactly that unless the signal is also PQ-signed.
     */
    async signNoncePQ(bytes) {
        if (!state.pqIdentity?.signPrivKey) throw new Error('Not connected');
        const { mlDsaSecretKey } = deriveMlDsaKeypair(state.pqIdentity.signPrivKey);
        // signRawPQ ALREADY returns base64. Wrapping it in b64encode again produced a
        // double-encoded string, so the verifier's single b64decode yielded base64 text
        // instead of a 3309-byte signature and every check failed — legitimate peers were
        // refused with "ML-DSA signature FAILED". Note the asymmetry with signNonce
        // directly above, which returns raw bytes and IS encoded by its caller.
        return signRawPQ(mlDsaSecretKey, bytes);
    },
    /** Recipient-side ML-DSA verification. 'no-key' when we have not learned the peer's
     *  PQ key yet, which keeps a partially-upgraded network working. */
    /** True when we hold a (vetted) ML-DSA public key for this peer. Call-signal and other
     *  signature checks REQUIRE a valid ML-DSA signature from such a peer. */
    /** Make sure this contact's vetted ML-DSA key is stored; false if there is none. */
    async ensurePeerPqKey(contactId) {
        try {
            const c = state.contacts.get(contactId);
            if (!c) return false;
            return !!safeMlDsaPub(c.mlDsaPubKey) || (await requirePeerPqKey(contactId)).status === 'ok';
        } catch { return false; }
    },
    verifyPeerSignalPQ(fromContactId, messageBytes, sigB64) {
        try {
            const c = state.contacts.get(fromContactId);
            const pq = safeMlDsaPub(c?.mlDsaPubKey);
            if (!pq) return 'no-key';
            return verifyRawPQ(pq, messageBytes, sigB64) ? 'ok' : 'bad';
        } catch { return 'bad'; }
    },
    getMyContactId: () => state.pqIdentity?.contactIdB58 ?? null,
    getWallet:      () => state.wallet ?? null,
    getActiveChat:  () => state.activeChat ?? null,
    // Anchor a message-archive CID on-chain using a disposable, faucet-funded fee-payer
    // derived from signPrivKey (see deriveArchiveFeePayerSeed in xchat-pq-crypto.js for
    // why) — never the real wallet, so the anchor tx's signer can't be correlated back to
    // it. The derived keypair never leaves this closure.
    // Returns { sig, unfunded, error } — NOT just a bare signature/null — so the caller
    // (xchat-archive.js) can tell "fee payer genuinely needs funding" apart from "funded
    // fine, but the anchor transaction itself failed for some other reason" (RPC error,
    // expired blockhash, etc.). Both used to collapse into a single null return, which made
    // every anchor failure show the SAME "needs funding" toast even when funding wasn't the
    // actual problem — misleading for a user who already funded the address correctly.
    // `contactId` is the opaque getArchiveConvId(), never the partner's own ID.
    async anchorArchiveCid({ contactId, cid, seq }) {
        if (!state.pqIdentity?.signPrivKey) return { sig: null, unfunded: false, error: 'not connected' };
        // OFF BY DEFAULT, and the default is the security decision.
        //
        // This payer is not faucet-funded (the faucet is reserved for identity creation), so
        // leaving it on by default meant prompting every user for money — and the obvious way
        // to comply is a transfer from their own wallet, which publicly ties that wallet to
        // the archive. (Anchors written before 2026-12-27 also name the partner's contactId;
        // since then they carry an opaque id.) A warning telling people not to take the
        // easiest available path is a weak defence; not creating the incentive is a strong
        // one.
        //
        // Nothing is lost by default: archives still go to IPFS, and cross-device recovery
        // already works through the relay-backed CID hint. The on-chain anchor is the
        // censorship-resistant fallback for "my relay disappeared" — genuinely worth having,
        // and worth choosing deliberately rather than defaulting people into deanonymising
        // themselves to get it.
        if (!isOnChainArchiveEnabled()) {
            return { sig: null, unfunded: false, disabled: true, error: 'on-chain archive backup is off' };
        }
        const web3 = window.solanaWeb3;
        if (!web3) return { sig: null, unfunded: false, error: 'web3 not loaded' };
        try {
            const feePayer = web3.Keypair.fromSeed(deriveArchiveFeePayerSeed(state.pqIdentity.signPrivKey));
            // X1_MAINNET_RPC (not a naive `${API_BASE}/api/rpc` template) — web3.js's
            // Connection requires an ABSOLUTE URL with a protocol, but API_BASE is often ''
            // (root-path visits with no relay override) or a bare '/prefix', neither of
            // which start with http(s):. X1_MAINNET_RPC already resolves this correctly
            // (see _rpcProxyUrl's doc comment above) and is what every other Connection in
            // this file uses — this was the one place still building its own, and it broke
            // with "Endpoint URL must start with `http:` or `https:`" for exactly the
            // common case of visiting the site at its own root URL.
            const rpcUrl = X1_MAINNET_RPC;
            // No allowFaucet: the faucet is reserved for bringing an identity into
            // existence. Archive anchoring is a recurring cost and must not drain a
            // shared, rate-limited pool that every new user's first login depends on.
            const funded = await ensureFeePayerFunded(feePayer, { rpcUrl, apiBase: API_BASE, web3 });
            if (!funded.funded) {
                // A balance we could not READ is not a balance of zero. Telling the user to
                // send funds when the chain was simply unreachable is worse than useless —
                // they top up an already-funded address and the anchor still fails.
                if (funded.balanceUnknown) {
                    console.warn('[Archive] Skipping on-chain anchor — could not reach the chain:', funded.error);
                    return { sig: null, unfunded: false, error: funded.error };
                }
                console.warn('[Archive] Fee payer needs funding — skipping on-chain anchor:', funded.error || 'insufficient balance');
                return { sig: null, unfunded: true, error: funded.error || 'insufficient balance' };
            }
            // v2: authenticated. v1 published pdaSeed as plain instruction data, so from the
            // first anchor onward anyone who read that transaction could overwrite this
            // pointer at a higher seq and destroy cross-device history recovery. v2 locates
            // the archive by a key whose private half never leaves this device and demands a
            // fresh proof binding this exact (cid, seq).
            const r = await storeMessageCidV2({
                rpcUrl, keypair: feePayer,
                archiveAuthSeed: deriveArchiveAuthSeed(state.pqIdentity.signPrivKey),
                contactId, cid, seq, web3,
            });
            return { sig: r.sig, unfunded: false, error: null };
        } catch (e) {
            console.warn('[Archive] anchorArchiveCid failed:', e.message);
            return { sig: null, unfunded: false, error: e.message };
        }
    },
    // Public key of the archive fee-payer — safe to expose (it's not the real wallet, and
    // only ever holds a small faucet-sized balance). Used to show the user where to send
    // funds if they want on-chain archive backup and the public faucet grant runs low.
    getArchiveFeePayerAddress() {
        if (!state.pqIdentity?.signPrivKey || !window.solanaWeb3) return null;
        try {
            return window.solanaWeb3.Keypair.fromSeed(deriveArchiveFeePayerSeed(state.pqIdentity.signPrivKey)).publicKey.toBase58();
        } catch { return null; }
    },
    // Send a lightweight system-style message into a 1:1 or group conversation — used by
    // xchat-calls.js for "call started/joined/left" chat-history entries (__CALL_EVENT__:).
    // Fire-and-forget from the caller's perspective; failures are logged, not surfaced,
    // since a missing "call started" note shouldn't block the call itself.
    async sendCallEventMessage(chatKey, contentString) {
        if (!state.pqIdentity || !chatKey) return;
        try {
            const msgId = isGroupKey(chatKey)
                ? await xchatSendGroupMessage(chatKey, contentString)
                : await xchatSendMessage(state.wallet, chatKey, contentString);
            if (!msgId) return;
            const message = {
                id: msgId, from: state.wallet, to: chatKey, content: contentString,
                timestamp: Date.now(), direction: 'sent', text: contentString,
            };
            addMessageToChat(chatKey, message);
            if (state.activeChat === chatKey) renderMessages();
            updateContactsList();
        } catch (e) {
            console.warn('[Call] sendCallEventMessage failed:', e.message);
        }
    },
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
window.showToastHtml = showToastHtml; // xchat-archive.js needs this — was never exported, so warnFeePayerUnfunded()'s toast silently never showed
window.isGroupKey = isGroupKey; // xchat-calls.js (separate script) needs this for group calls
window.escapeHtml = escapeHtml;
// FAQ panel (xchat-faq.js) — inline onclick handlers in index.html need these globals.
window.openFaqPanel = openFaqPanel;

const _CODE_EXT = { js: 'js', javascript: 'js', ts: 'ts', typescript: 'ts', tsx: 'tsx', jsx: 'jsx', py: 'py', python: 'py', rust: 'rs', rs: 'rs',
    go: 'go', sh: 'sh', bash: 'sh', shell: 'sh', html: 'html', css: 'css', json: 'json', yaml: 'yml', yml: 'yml', sql: 'sql', java: 'java',
    c: 'c', cpp: 'cpp', 'c++': 'cpp', cs: 'cs', php: 'php', rb: 'rb', ruby: 'rb', swift: 'swift', kotlin: 'kt', md: 'md', toml: 'toml', sol: 'sol' };
window.copyCodeBlock = function (btn) {
    const code = btn.closest('.code-block')?.querySelector('code')?.textContent || '';
    navigator.clipboard?.writeText(code).then(() => { btn.textContent = 'Copied'; setTimeout(() => { btn.textContent = 'Copy'; }, 1500); });
};
window.saveCodeBlock = function (btn) {
    const code = btn.closest('.code-block')?.querySelector('code')?.textContent || '';
    const ext = _CODE_EXT[String(btn.dataset.lang || '').toLowerCase()] || 'txt';
    // Always a plain-text download: never rendered, so saving HTML can't run it as this app.
    const url = URL.createObjectURL(new Blob([code], { type: 'application/octet-stream' }));
    const a = document.createElement('a'); a.href = url; a.download = `snippet.${ext}`; a.click();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
};
window.closeFaqPanel = closeFaqPanel;
window.renderFaq = renderFaq;

// ─────────────────────────────────────────────────────────────────────────────
// Browser AI Agents — zero-install agents that run in this tab (see
// xchat-browser-agent.js). Private + PQ-encrypted; the relay never sees plaintext
// or the agent seed. Configs (incl. API key) are stored encrypted under the user's
// own storage key. Heavy tools live in the Node agent (agent/README.md).
// ─────────────────────────────────────────────────────────────────────────────
let _agentManager = null;
let _agentsStarted = false;

function _userStorageKey() {
    // Encrypt agent configs under the logged-in user's identity key — only they can read them.
    return state.pqIdentity ? deriveStorageKey(state.pqIdentity.signPrivKey) : null;
}

function _getAgentManager() {
    if (!_agentManager) {
        _agentManager = new BrowserAgentManager({
            apiBase: API_BASE,
            getUserStorageKey: _userStorageKey,
            // The creating user is the agent's owner: absolute wallet authority,
            // verified per-message by Ed25519 signature (never by chat text).
            getOwnerContactId: () => state.pqIdentity?.contactIdB58 || '',
            onChange: () => { if (_agentsViewOpen()) renderAgentsList(); },
            log: (m) => console.log('[Agent]', m),
        });
    }
    return _agentManager;
}

// Contacts that are agents YOU created/manage on this device (sidebar 🤖 badge).
// Purely local — there's no protocol flag marking a contactId as an agent, so
// someone else's agent still renders as an ordinary contact.
function _myAgentContactIds() {
    try { return new Set(_getAgentManager().list().map((a) => a.contactId)); }
    catch { return new Set(); }
}

// ── Identity-anchor health ──────────────────────────────────────────────────────
// An identity that is not anchored on X1 is INVISIBLE to everyone else: peers verify
// contact keys against the chain and fail closed, so an unanchored account can sign in,
// look completely normal, and have every message it sends refused by the recipient with
// nothing shown to either side.
//
// Anchoring is best-effort (it needs a faucet-funded disposable payer), so it can fail for
// reasons the user cannot see — an exhausted faucet, an unreachable chain. Registration
// used to return success regardless and the login catch-up only console.warn'd, which is
// why a broken signup was indistinguishable from a working one. Surface it loudly and
// give a way to retry.
let _anchorWarningShown = false;

async function checkMyIdentityAnchored({ quiet = false } = {}) {
    if (!state.pqIdentity) return null;
    try {
        const web3 = await getWeb3();
        const anchor = await lookupIdentityAnchor(state.pqIdentity.contactIdB58, verifyRpcUrl(), web3);
        const ok = !!anchor?.keyHash;
        if (ok) {
            const mine = computeKeyHash(state.pqIdentity.mlKemPubKey, state.pqIdentity.signPubKey);
            if (b64encode(anchor.keyHash) !== b64encode(mine)) { if (!quiet) warnIdentityAnchorMismatch(); return false; }
            _anchorWarningShown = false; return true;
        }
        if (!quiet) warnIdentityNotAnchored();
        return false;
    } catch (e) {
        console.warn('[Anchor] could not check identity anchor:', e.message);
        return null;   // chain unreachable — do not cry wolf
    }
}
window.checkMyIdentityAnchored = checkMyIdentityAnchored;

let _anchorMismatchShown = false;
function warnIdentityAnchorMismatch() {
    if (_anchorMismatchShown) return;
    _anchorMismatchShown = true;
    showToastHtml(
        `<div style="line-height:1.6">
           <b>This account's ID was registered on X1 by someone else, with different keys.</b><br>
           Other people check your keys against that record, so they will refuse your messages.
           It cannot be repaired — the record is permanent. Create a new account, and if you
           were using a relay you don't run yourself, consider using a different one.
         </div>`, 'error', 60000);
}

function warnIdentityNotAnchored() {
    if (_anchorWarningShown) return;
    _anchorWarningShown = true;
    showToastHtml(
        `<div style="line-height:1.6">
           <b>Your identity is not registered on X1 yet.</b><br>
           Until it is, other people cannot verify you — messages you send will be refused
           by the recipient, and Ark join requests will be rejected.<br>
           <button onclick="window.retryIdentityAnchor()" style="margin-top:8px;background:rgba(0,255,255,0.15);
             border:1px solid rgba(0,255,255,0.5);color:#00ffff;padding:4px 12px;cursor:pointer;
             font-family:inherit;font-size:12px;">Retry registration</button>
         </div>`, 'error', 30000);
}

window.retryIdentityAnchor = async function () {
    showToast('Registering your identity on X1…', 'info');
    try {
        await xchatAnchorIdentity(state.pqIdentity);
    } catch (e) {
        // Name the actual blocker. "Insufficient funds" here means the DISPOSABLE payer,
        // not the user's own wallet — funding their wallet does not help, and saying so
        // saves a long confusing detour.
        const msg = /insufficient|unfunded|fund /i.test(e.message || '')
            ? 'Registration needs a tiny on-chain fee that is normally covered automatically. '
              + 'That automatic funding is unavailable right now — this is a relay-side issue, not your wallet. '
              + 'Try again shortly, or ask the relay operator.'
            : e.message;
        showToastHtml(`<div style="line-height:1.6"><b>Registration failed.</b><br>${escapeHtml(msg)}</div>`, 'error', 20000);
        return false;
    }
    const ok = await checkMyIdentityAnchored({ quiet: true });
    if (ok) {
        _anchorWarningShown = false;
        showToast('Registered on X1 — others can verify you now', 'success');
        try { await relayAnnounceIdentity(state.pqIdentity.contactIdB58, state.pqIdentity); } catch (_) {}
    } else {
        showToast('Still not registered — try again in a moment', 'error');
    }
    return ok;
};

// ============================================================================
// ARK INVITE LINKS
// ============================================================================
// A link is a capability to REQUEST, never a capability to join.
//
// Why it cannot be auto-join: an Ark invite carries the FULL member roster (pairwise
// fan-out means you need every member's contactId to send to the group). A link that
// admitted its holder would therefore hand the complete membership list to anyone who
// found it. Encryption does not help — the disclosure happens after joining, by design.
//
// So the link carries an opaque random token plus the creator's contactId, and nothing
// else. No groupId, no name, no roster. Clicking it sends an ordinary encrypted 1:1
// join request to the creator, who approves or ignores it. Only on approval does the
// existing addGroupMember() path run and share the roster.
//
// The token is NOT derived from the groupId — the mapping exists only in the creator's
// own client — so a leaked link does not even reveal which Ark it belongs to.
//
// The link uses a HASH FRAGMENT (#j=...), which browsers never send in the HTTP request.
// The origin serving the app therefore never sees the token or who is being contacted,
// even in its access logs.
//
// No relay involvement anywhere: a relay-hosted link store would hand the relay group
// structure, which is exactly what this architecture exists to avoid.
const INVITE_TOKEN_BYTES = 16;

function _groupInviteTokens(group) {
    if (!Array.isArray(group.inviteTokens)) group.inviteTokens = [];
    return group.inviteTokens;
}

/** Creator-only: mint a link token for an Ark. */
window.createArkInviteLink = function (groupKey, { maxUses = 0, expiresInDays = 0 } = {}) {
    const group = state.contacts.get(groupKey);
    if (!group || group.type !== 'group') return null;
    if (group.createdBy !== state.pqIdentity?.contactIdB58) {
        showToast('Only the Ark creator can make invite links', 'error');
        return null;
    }
    const raw = crypto.getRandomValues(new Uint8Array(INVITE_TOKEN_BYTES));
    const token = b58encode(raw);
    _groupInviteTokens(group).push({
        token,
        createdAt: Date.now(),
        expiresAt: expiresInDays > 0 ? Date.now() + expiresInDays * 86400000 : 0,
        maxUses: Math.max(0, Number(maxUses) || 0),   // 0 = unlimited
        uses: 0,
        revoked: false,
    });
    persistGroup(groupKey, group);
    // Fragment, not query — never transmitted to the server.
    return `${location.origin}/index.html#j=${token}.${state.pqIdentity.contactIdB58}`;
};

window.listArkInviteLinks = function (groupKey) {
    const group = state.contacts.get(groupKey);
    if (!group || group.type !== 'group') return [];
    return _groupInviteTokens(group).map((t) => ({ ...t }));
};

window.revokeArkInviteLink = function (groupKey, token) {
    const group = state.contacts.get(groupKey);
    if (!group || group.type !== 'group') return false;
    const t = _groupInviteTokens(group).find((x) => x.token === token);
    if (!t) return false;
    t.revoked = true;
    persistGroup(groupKey, group);
    showToast('Invite link revoked', 'success');
    updateContactsList();
    return true;
};

/** Resolve a token to one of MY Arks. Only the creator holds this mapping. */
function _findArkByInviteToken(token) {
    for (const [key, c] of state.contacts) {
        if (!isGroupKey(key) || c?.type !== 'group') continue;
        const t = (c.inviteTokens || []).find((x) => x.token === token);
        if (t) return { groupKey: key, group: c, tok: t };
    }
    return null;
}

function _inviteTokenUsable(tok) {
    if (!tok || tok.revoked) return 'this invite link has been revoked';
    if (tok.expiresAt && Date.now() > tok.expiresAt) return 'this invite link has expired';
    if (tok.maxUses && tok.uses >= tok.maxUses) return 'this invite link has already been used';
    return null;
}

// ── Joiner side ─────────────────────────────────────────────────────────────
// Parses #j=<token>.<creatorContactId> on load and sends the request.
async function handleArkInviteLinkFromUrl() {
    if (location.hash && location.hash.startsWith('#j=')) console.log('[Ark] invite link detected');
    const m = (location.hash || '').match(/^#j=([1-9A-HJ-NP-Za-km-z]{20,32})\.([1-9A-HJ-NP-Za-km-z]{32,44})$/);
    if (!m) {
        if (location.hash.startsWith('#j=')) {
            console.warn('[Ark] invite link is malformed — ignoring');
            showToast('That invite link looks malformed', 'error');
        }
        return;
    }
    const [, token, creatorId] = m;
    // Clear it immediately so the token isn't left in the address bar or in history.
    history.replaceState(null, '', location.pathname + location.search);
    if (!state.pqIdentity) {
        // Normal on page load: the identity is restored asynchronously afterwards.
        // auth_success replays this.
        console.log('[Ark] not signed in yet — invite stashed until login completes');
        state._pendingArkInvite = { token, creatorId };
        // A returning user is resumed silently within a couple of seconds; anyone still
        // signed out after that needs to sign in for the invite to go anywhere.
        setTimeout(() => {
            if (!isSignedIn() && state._pendingArkInvite) window.openSignIn('ask to join this Ark');
        }, 3000);
        return;
    }
    if (creatorId === state.pqIdentity.contactIdB58) { showToast('That is your own invite link', 'info'); return; }

    if (!confirm('Request to join an Ark?\n\nThis sends a join request to the person who created '
        + 'the link. They must approve it before you are added, and before you can see who else is in it.')) return;

    // Resolving the creator goes through the normal contact path, so their keys are
    // verified against the blockchain exactly like any other contact.
    const contact = await getOrCreateContact(creatorId);
    if (!contact) { showToast('Could not verify the link creator — request not sent', 'error'); return; }
    const ok = await xchatSendMessage(state.pqIdentity.contactIdB58, creatorId,
        '__ARK_JOIN_REQUEST__:' + JSON.stringify({ token }), { type: 'text', silent: true });
    showToast(ok ? 'Request sent — waiting for approval' : 'Could not send the request', ok ? 'success' : 'error');
}
window.handleArkInviteLinkFromUrl = handleArkInviteLinkFromUrl;

// ── Creator side ────────────────────────────────────────────────────────────
// Approval is CREATOR-ONLY. Enforced twice over: only the creator's client holds the
// token->Ark mapping at all, and createdBy is re-checked before adding anyone.
async function handleArkJoinRequest(token, fromContactId) {
    const found = _findArkByInviteToken(token);
    if (!found) return;                     // not our token — stay silent, no enumeration oracle
    const { groupKey, group, tok } = found;
    if (group.createdBy !== state.pqIdentity?.contactIdB58) return;

    const problem = _inviteTokenUsable(tok);
    if (problem) {
        console.log('[Ark] join request refused —', problem);
        return;                             // silent: a revoked link should reveal nothing
    }
    if (group.members.includes(fromContactId)) return;

    const who = bestDisplayName(fromContactId);
    if (!confirm(`Approve join request for "${group.name}"?\n\n${who}\n\n`
        + 'Approving shares the Ark\'s member list with them.')) {
        showToast('Join request ignored', 'info');
        return;
    }
    tok.uses = (tok.uses || 0) + 1;
    persistGroup(groupKey, group);
    await window.addGroupMember(groupKey, fromContactId);   // existing path, unchanged
    showToast(`${who} added to ${group.name}`, 'success');
}
window.handleArkJoinRequest = handleArkJoinRequest;

// Invite-link UI inside the Ark info modal. Creator-only: everyone else sees nothing,
// because only the creator can mint or approve.
function renderArkInviteLinks(groupKey) {
    const el = document.getElementById('arkInviteLinkSection');
    if (!el) return;
    const group = state.contacts.get(groupKey);
    const amCreator = group && group.createdBy === state.pqIdentity?.contactIdB58;
    if (!amCreator) { el.innerHTML = ''; return; }

    const links = window.listArkInviteLinks(groupKey).filter((t) => !t.revoked);
    let h = `<div class="agents-section-head" style="margin-top:14px">Invite link</div>
      <div class="ap-section-note">Anyone with the link can <b>ask</b> to join — you approve each
      request. Nobody sees the member list until you approve. The link does not reveal which Ark
      it is for.</div>`;
    if (!links.length) {
        h += `<button class="ap-add-btn" onclick="arkMakeInviteLink()">Create invite link</button>`;
    } else {
        for (const t of links) {
            const url = `${location.origin}/index.html#j=${t.token}.${state.pqIdentity.contactIdB58}`;
            const used = t.maxUses ? `${t.uses}/${t.maxUses} used` : `${t.uses} used`;
            h += `<div class="ap-item">
                <div class="sh-cmd" style="font-size:11px;padding:8px">${escapeHtml(url)}</div>
                <div class="ap-item-meta">${used}${t.expiresAt ? ' · expires ' + formatTime(t.expiresAt) : ''}</div>
                <div class="ap-form-actions" style="margin-top:8px">
                  <button onclick="arkCopyInviteLink('${t.token}')">Copy</button>
                  <button class="ghost" onclick="arkRevokeInviteLink('${t.token}')">Revoke</button>
                </div>
              </div>`;
        }
        h += `<button class="ap-add-btn" onclick="arkMakeInviteLink()">Create another link</button>`;
    }
    el.innerHTML = h;
}
window.renderArkInviteLinks = renderArkInviteLinks;

window.arkMakeInviteLink = function () {
    const url = window.createArkInviteLink(_groupMembersModalKey);
    if (!url) return;
    renderArkInviteLinks(_groupMembersModalKey);
    navigator.clipboard?.writeText(url).then(
        () => showToast('Invite link created and copied', 'success'),
        () => showToast('Invite link created', 'success'));
};
window.arkCopyInviteLink = function (token) {
    const url = `${location.origin}/index.html#j=${token}.${state.pqIdentity.contactIdB58}`;
    navigator.clipboard?.writeText(url).then(
        () => showToast('Link copied', 'success'),
        () => showToast('Copy failed — select it manually', 'error'));
};
window.arkRevokeInviteLink = function (token) {
    if (!confirm('Revoke this link? Anyone still holding it will no longer be able to request to join.')) return;
    window.revokeArkInviteLink(_groupMembersModalKey, token);
    renderArkInviteLinks(_groupMembersModalKey);
};

// Replay an invite link that was clicked before sign-in. Called from every path that
// completes a login, so the request is not silently lost.
async function replayPendingArkInvite() {
    const pend = state._pendingArkInvite;
    if (!pend || !state.pqIdentity) return;
    state._pendingArkInvite = null;
    if (pend.creatorId === state.pqIdentity.contactIdB58) {
        showToast('That is your own invite link — send it to someone else', 'info');
        return;
    }
    if (!confirm('You opened an Ark invite link before signing in.\n\nSend the join request now?')) return;
    const contact = await getOrCreateContact(pend.creatorId);
    if (!contact) { showToast('Could not verify the link creator — request not sent', 'error'); return; }
    const ok = await xchatSendMessage(state.pqIdentity.contactIdB58, pend.creatorId,
        '__ARK_JOIN_REQUEST__:' + JSON.stringify({ token: pend.token }), { type: 'text', silent: true });
    showToast(ok ? 'Request sent — waiting for approval' : 'Could not send the request', ok ? 'success' : 'error');
}
window.replayPendingArkInvite = replayPendingArkInvite;

// ============================================================================
// PWA — pin the app code to this origin
// ============================================================================
// See sw.js for the full reasoning. Short version: the protocol treats relays as hostile,
// but a relay that serves you the APP owns your client outright — encryption cannot help
// against a backdoored client. Installing makes the app run from its own pinned copy, so
// relays go back to being dumb pipes for ciphertext.
//
// Registered on whatever origin the page was loaded from, because that is the only origin
// a service worker CAN control. That is exactly why the install UI names the origin: the
// guarantee is "this code, from this origin, from now on" — worth nothing if you installed
// from somewhere you shouldn't have.
let _pwaInstallPrompt = null;

function initPwa() {
    if (!('serviceWorker' in navigator)) return;
    // Only meaningful over HTTPS (or localhost) — a downgraded origin can be rewritten in
    // transit, which would defeat the entire point of pinning.
    if (location.protocol !== 'https:' && location.hostname !== 'localhost') {
        console.warn('[PWA] insecure origin — not registering (pinning would be meaningless over plain HTTP)');
        return;
    }
    navigator.serviceWorker.register('/sw.js', { scope: '/' })
        .then((reg) => {
            console.log('[PWA] app code pinned to', location.origin);
            reg.addEventListener('updatefound', () => {
                const sw = reg.installing;
                sw?.addEventListener('statechange', () => {
                    // controller present => this is an UPDATE, not a first install.
                    if (sw.state === 'installed' && navigator.serviceWorker.controller) {
                        showToastHtml(`<div style="line-height:1.6">A new version of Kryptark has been downloaded.
                            <button onclick="location.reload()" style="margin-left:8px;background:rgba(0,255,255,0.15);
                            border:1px solid rgba(0,255,255,0.5);color:#00ffff;padding:3px 10px;cursor:pointer;
                            font-family:inherit;font-size:12px;">Reload</button></div>`, 'info', 20000);
                    }
                });
            });
        })
        .catch((e) => console.warn('[PWA] registration failed:', e.message));

    window.addEventListener('beforeinstallprompt', (e) => {
        e.preventDefault();
        _pwaInstallPrompt = e;
        window.__pwaPromptFired = true;   // observable for tests / diagnostics
        updateInstallMenuItem();
    });
    window.addEventListener('appinstalled', () => {
        _pwaInstallPrompt = null;
        updateInstallMenuItem();
        showToast('Installed — the app now runs from its own pinned copy', 'success');
    });
    updateInstallMenuItem();
}

function isPwaInstalled() {
    return window.matchMedia?.('(display-mode: standalone)').matches
        || window.navigator.standalone === true;
}
window.isPwaInstalled = isPwaInstalled;

function updateInstallMenuItem() {
    const el = document.getElementById('installAppItem');
    if (!el) return;
    // Hidden when already installed, or when the browser has not offered a prompt
    // (Firefox desktop, and iOS Safari, which requires the manual Share > Add to Home Screen).
    const canOffer = !!_pwaInstallPrompt && !isPwaInstalled();
    el.classList.toggle('hidden', !canOffer);
}
window.updateInstallMenuItem = updateInstallMenuItem;

window.installApp = async function () {
    if (isPwaInstalled()) { showToast('Kryptark is already installed', 'info'); return; }
    if (!_pwaInstallPrompt) {
        // iOS Safari never fires beforeinstallprompt — tell people the manual route
        // rather than leaving a dead button.
        showToastHtml(`<div style="line-height:1.6"><b>Install from this browser's menu</b><br>
            iPhone/iPad: Share → Add to Home Screen.<br>Desktop: the install icon in the address bar.</div>`,
            'info', 15000);
        return;
    }
    // Name the origin. Installing pins THIS code — that is only a good thing if the origin
    // deserves it, and the user is the only one who can judge that.
    if (!confirm(`Install Kryptark from ${location.origin}?\n\n`
        + `This pins the app's code to this origin, so relays you connect to later cannot `
        + `change the app. Only install from an origin you trust.`)) return;
    _pwaInstallPrompt.prompt();
    const { outcome } = await _pwaInstallPrompt.userChoice;
    console.log('[PWA] install', outcome);
    _pwaInstallPrompt = null;
    updateInstallMenuItem();
};

// NOT inside the readyState check above. This file is a MODULE, so it executes only after
// the document has been parsed — readyState is already 'interactive'/'complete' and the
// 'loading' branch never runs. Anything registered there is silently dead code, which is
// exactly how the service worker ended up never registering.
(function bootDeferred() {
    const run = () => {
        try { renderFaq(''); } catch (_) {}   // in the page from the start, so its links are visible to search engines
        try { initPwa(); } catch (e) { console.warn('[PWA] init failed:', e); }
        try { handleArkInviteLinkFromUrl(); } catch (e) { console.warn('[Ark] invite link', e); }
        try { updateLinkPreviewMenuItem(); } catch (_) {}
    };
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', run);
    else run();
    // Pasting a second invite link into an already-open tab changes only the fragment, which
    // does not reload the page — without this the new invite was silently ignored.
    window.addEventListener('hashchange', () => {
        if (!location.hash.startsWith('#j=')) return;
        try { handleArkInviteLinkFromUrl(); } catch (e) { console.warn('[Ark] invite link', e); }
    });
})();

// ============================================================================
// RUN YOUR OWN RELAY (self-hosting panel)
// ============================================================================
// Deliberately written for someone who has never run a server. The security argument
// comes FIRST, because "you can run it yourself" is the entire reason the zero-trust
// design matters — if nobody ever does, "any relay could be hostile" is just a warning
// with no remedy attached.
const SELF_HOST_ONELINER =
    'curl -s https://raw.githubusercontent.com/Commoneffort/xChat3/master/install.sh | sudo WITH_IPFS=1 WITH_TURN=1 bash';

window.openSelfHostPanel = function () {
    const body = document.getElementById('selfHostBody');
    if (body) body.innerHTML = _selfHostHtml();
    document.getElementById('selfHostOverlay')?.classList.remove('hidden');
};
window.closeSelfHostPanel = function () {
    document.getElementById('selfHostOverlay')?.classList.add('hidden');
};
window.copySelfHostCmd = function () {
    navigator.clipboard?.writeText(SELF_HOST_ONELINER).then(
        () => showToast('Command copied — paste it into your server’s terminal', 'success'),
        () => showToast('Copy failed — select the text manually', 'error'));
};

function _selfHostHtml() {
    return `
    <div class="sh-lead">
      <p><b>A relay passes messages along. It cannot read them.</b> Not your messages, not your
      Arks, not your calls, not your files. That is enforced by maths, not by trust — everything
      is encrypted on your device before it ever reaches a relay, and only the person you are
      talking to holds the key to open it.</p>
      <p>So why run one? Because a relay still sees the <i>outside</i> of the envelope: that
      someone contacted someone, and when. The more independent relays exist, the less any single
      operator can see, and the harder the network is to switch off. Running one is how you stop
      depending on somebody else’s goodwill.</p>
    </div>

    <div class="agents-section-head">What you need</div>
    <ul class="sh-list">
      <li>A cheap Linux server running Debian or Ubuntu (a $5/month VPS is plenty)</li>
      <li>Root access &mdash; that is the <code>sudo</code> in the command below</li>
      <li>A domain name you own. People&rsquo;s browsers only connect to a relay with a real
          certificate, and a certificate needs a domain. The installer gets one for free.</li>
      <li>About five minutes</li>
    </ul>

    <div class="agents-section-head">Step 1 &mdash; point a name at your server</div>
    <p class="sh-note">Pick a name for the relay, for example <code>relay.yoursite.com</code>. It
      can be a sub-name of a domain whose website lives somewhere else; only this one name goes
      to the relay. Where you bought the domain (Namecheap, Cloudflare, GoDaddy&hellip;), open its
      DNS settings and add a record:</p>
    <ul class="sh-list">
      <li>Type <b>A</b>, Host <b>relay</b>, Value <b>your server&rsquo;s IP address</b></li>
    </ul>
    <p class="sh-note">Wait a few minutes for it to take effect. You can check from any computer
      with <code>ping relay.yoursite.com</code>; it should show your server&rsquo;s IP. Port 80 on the
      server must be reachable for the certificate (a website already running on it is fine).</p>

    <div class="agents-section-head">Step 2 &mdash; run one command on the server</div>
    <div class="sh-cmd-wrap">
      <code class="sh-cmd" id="shCmd">${escapeHtml(SELF_HOST_ONELINER)}</code>
      <button class="ap-add-btn" style="margin:8px 0 0" onclick="copySelfHostCmd()">Copy command</button>
    </div>
    <p class="sh-note"><b>It asks for your relay&rsquo;s name</b> &mdash; type the name from step 1
      (e.g. <code>relay.yoursite.com</code>) and press Enter. No domain yet? Press Enter to skip;
      the relay still works between other relays, and you add the name later by running the same
      command again. Installing from a script with no keyboard? Put the name in the command:
      <code>&hellip; | sudo DOMAIN=relay.yoursite.com WITH_IPFS=1 WITH_TURN=1 bash</code></p>
    <p class="sh-note">That installs all three pieces and wires them together for you:</p>
    <ul class="sh-list">
      <li><b>The relay</b> — passes encrypted messages between people.</li>
      <li><b>An IPFS node</b> — stores encrypted files and chat backups, so they don’t depend on
          anyone else’s storage. Optional; without it the app uses a public store.</li>
      <li><b>coturn</b> — helps calls connect through home routers, and carries the call when a
          direct connection isn’t possible. It only forwards; call audio and video stay encrypted
          end to end and it cannot listen in. It is set up so it can’t be used to reach anything
          else on your server. Optional; without it calls use public helpers.</li>
    </ul>
    <p class="sh-note">Want only the relay? Drop the two flags:
      <code>curl -s &hellip;/install.sh | sudo bash</code></p>

    <div class="agents-section-head">When it finishes</div>
    <ol class="sh-list">
      <li>It prints your relay address, e.g. <code>https://relay.yoursite.com:9443</code>. That is
          what you share with people: they paste it into the relay setting in the app.</li>
      <li>It prints two wallet addresses to fund with XNT on X1:
        <ul>
          <li>about 0.1 XNT for the tiny fees of new people signing up through your relay;</li>
          <li>0.004 XNT, once, for your relay to record its post-quantum key on chain, so
              other relays can check it is really yours. Restart afterwards:
              <code>systemctl restart xchat-relay</code></li>
        </ul></li>
      <li>Check it is alive:
          <code>curl -s https://relay.yoursite.com:9443/api/relay/info</code> (your own name).
          It should show
          <code>"mlDsaOnChain": "anchored"</code> once the second address is funded.</li>
      <li>Back up <code>/opt/xchat-relay/data/relay-identity.json</code>. It is your relay’s
          identity, and its post-quantum key on chain can never be replaced.</li>
    </ol>
    <p class="sh-note">Updating later: run the same install command again. It updates the code
      and keeps your keys and settings.</p>

    <div class="agents-section-head">The part worth understanding</div>
    <div class="sh-warn">
      <p><b>Kryptark assumes every relay is hostile — including this one.</b> That is not
      pessimism, it is the design. Your app verifies who it is talking to against the X1
      blockchain, not against whatever a relay claims. Messages are signed, so a relay cannot
      forge or alter one. Call setup is signed too, so a relay cannot slip itself into the
      middle of a call. A relay that misbehaves gets caught by your own device, not by a
      moderator.</p>
      <p><b>The one thing to be careful about:</b> if you open the app <i>from</i> someone’s
      relay, you are also running their copy of the app code. Encryption cannot protect you from
      a booby-trapped app. So open Kryptark from an address you trust — or from your own relay
      once you run one — and use other relays for carrying messages.</p>
    </div>`;
}
// ============================================================================
// AGENT PANEL (right column)
// ============================================================================
// Shown only when the active conversation is an agent YOU manage on THIS device.
// Everything it displays comes from that agent's own encrypted memory, decrypted
// locally via BrowserAgentManager.peek() — nothing here is fetched from the relay,
// and no other party's agent is inspectable.
//
// SCOPE LIMIT, stated because it's easy to assume otherwise: this reads the BROWSER
// agent's memory. An agent you've migrated to the Node runtime keeps its own memory on
// that machine, and this panel cannot see it live — the browser only holds whatever the
// local copy had when it last ran. The panel says so rather than showing stale data as
// if it were current. Reading a Node agent's state here would mean fetching its latest
// IPFS memory snapshot via the on-chain anchor and decrypting with the seed (possible —
// the browser has the seed — but read-only, minutes stale, and it would need a
// conflict story before allowing edits). Deliberately not attempted here.
let _apTab = 'knowledge';
let _apAgentId = null;   // set only for a browser agent managed on THIS device (all tabs)
// The panel can also open where we hold no agent config: an agent run elsewhere (on its
// owner's machine, in Node, from another device) or an Ark that contains agents. Files are
// rebuilt from OUR chat history, so that tab works for any agent; the other tabs read the
// agent's own memory, which only exists for agents managed here.
let _apChat = null;       // the conversation the panel belongs to (contactId or group key)
let _apMode = null;       // 'mine' | 'remote' | 'ark'
let _apArkAgents = [];    // agent contactIds in the open Ark (excluding us)
let _apFormOpen = false;
let _apEditId = null;
let _apExpanded = new Set();

function _apOwnerId() { return state.pqIdentity?.contactIdB58 || ''; }

function _apAgent() {
    if (!_apAgentId) return null;
    try { return _getAgentManager().peek(_apAgentId); } catch { return null; }
}

window.toggleAgentPanel = function (open) {
    const panel = document.getElementById('agentPanel');
    const handle = document.getElementById('agentPanelHandle');
    if (!panel) return;
    const applicable = !!_apChat;
    panel.classList.toggle('open', !!open && applicable);
    // The handle is the only way back once closed, so it must never be visible for a
    // non-agent chat (nothing to open) nor while the panel is already open.
    if (handle) handle.classList.toggle('hidden', !applicable || !!open);
    try { lsSet('xchat-agent-panel-open', !!open); } catch (_) {}
    if (open && applicable) renderAgentPanel();
};

window.agentPanelTab = function (tab) {
    _apTab = tab;
    _apFormOpen = false;
    _apEditId = null;
    document.querySelectorAll('#apTabs .ap-tab').forEach((b) => {
        b.classList.toggle('active', b.dataset.aptab === tab);
    });
    renderAgentPanel();
};

// Called from selectChat: decide whether this conversation gets a panel at all.
function updateAgentPanelForChat(address) {
    const panel = document.getElementById('agentPanel');
    const handle = document.getElementById('agentPanelHandle');
    if (!panel) return;
    const me = _apOwnerId();
    let mode = null, arkAgents = [];
    if (isGroupKey(address)) {
        const g = state.contacts.get(address);
        arkAgents = [...new Set([...(g?.members || []), g?.createdBy].filter(Boolean))]
            .filter((id) => id !== me && isAgentContact(id));
        // Our own agents first: folder names are taken in this order, so a member that copies
        // our agent's name can't take its folder.
        const mine = _myAgentContactIds();
        arkAgents.sort((a, b) => mine.has(b) - mine.has(a));
        if (arkAgents.length) mode = 'ark';
    } else if (_myAgentContactIds().has(address)) mode = 'mine';
    else if (isAgentContact(address)) mode = 'remote';

    const changed = _apChat !== address;
    _apChat = mode ? address : null;
    _apMode = mode;
    _apArkAgents = arkAgents;
    _apAgentId = mode === 'mine' ? address : null;
    // Only the Files tab works without the agent's own memory.
    document.querySelectorAll('#apTabs .ap-tab').forEach((b) => {
        b.classList.toggle('hidden', mode !== 'mine' && b.dataset.aptab !== 'files');
    });
    if (!mode) {
        panel.classList.remove('open');
        if (handle) handle.classList.add('hidden');
        return;
    }
    if (changed) { _apExpanded = new Set(); _apOpenFile = null; }
    if (mode !== 'mine' || address === _codeAgentId()) window.agentPanelTab('files');
    // A clean coding session has nothing to show there yet.
    if (_isCodeChat(address) && !_projectFiles(address).size) {
        panel.classList.remove('open');
        handle?.classList.remove('hidden');
        return;
    }
    let wantOpen = true;
    try { wantOpen = lsGet('xchat-agent-panel-open', true) !== false; } catch (_) {}
    // Never auto-open on a phone — it would cover the conversation the user just tapped.
    if (window.innerWidth <= 768) wantOpen = false;
    window.toggleAgentPanel(wantOpen);
    if (!wantOpen && handle) handle.classList.remove('hidden');
}

function _apSetHead(name, sub, avatar) {
    const nameEl = document.getElementById('apName');
    const subEl = document.getElementById('apSub');
    const avEl = document.getElementById('apAvatar');
    if (nameEl) nameEl.textContent = name;
    if (subEl) subEl.textContent = sub;
    if (avEl) {
        if (avatar && isValidAvatarDataUrl(avatar)) {
            avEl.style.backgroundImage = `url("${avatar}")`;
            avEl.textContent = '';
        } else {
            avEl.style.backgroundImage = '';
            avEl.textContent = (name || 'A').slice(0, 1).toUpperCase();
        }
    }
}

// Ark / remote agents: Files only, plus who the agents are and where they run.
function _apRenderShared(body) {
    const mine = _myAgentContactIds();
    if (_apMode === 'ark') {
        const g = state.contacts.get(_apChat);
        _apSetHead(g?.name || 'Ark', `${_apArkAgents.length} agent${_apArkAgents.length === 1 ? '' : 's'} in this Ark`, null);
    } else {
        _apSetHead(bestDisplayName(_apChat), 'runs on its owner\'s machine', state.knownAvatars?.get(_apChat));
    }
    let h = '';
    if (_apMode === 'ark') {
        h += `<div class="ap-section-note">Agents in this Ark. Files each one writes here appear below, in a folder named after it.</div>`;
        for (const id of _apArkAgents) {
            const managed = mine.has(id);
            h += `<div class="ap-item"><div class="ap-item-head"><span class="ap-item-title">${escapeHtml(bestDisplayName(id))}</span>`
               + (managed ? `<button class="ap-mini" onclick="agentManage('${escapeHtml(id)}')">Manage</button>` : `<span class="ap-section-note" style="margin:0">not on this device</span>`)
               + `</div></div>`;
        }
    } else {
        h += `<div class="ap-warn">Whoever runs this agent can read this conversation: their machine decrypts your messages to answer them. Don't send it anything you wouldn't tell its operator.</div>`;
        h += `<div class="ap-section-note">Its knowledge, directives and memory live with its operator. The files it sent you are rebuilt from your own chat history and stay with you.</div>`;
    }
    body.innerHTML = h + _apRenderFiles() + (_apMode === 'remote' ? _apRenderCapsule() : '');
}

function renderAgentPanel() {
    const body = document.getElementById('agentPanelBody');
    if (!body || !_apChat) return;
    if (_apMode !== 'mine') return _apRenderShared(body);
    const agent = _apAgent();
    const cfg = _getAgentManager().list().find((c) => c.contactId === _apAgentId);
    if (!agent || !cfg) { body.innerHTML = '<div class="ap-empty">Agent not available.</div>'; return; }

    const nameEl = document.getElementById('apName');
    const subEl = document.getElementById('apSub');
    const avEl = document.getElementById('apAvatar');
    if (nameEl) nameEl.textContent = cfg.name || 'Agent';
    if (subEl) {
        const running = !!_getAgentManager().get(_apAgentId)?.running;
        subEl.textContent = `${running ? '● running' : '○ stopped'} · ${cfg.character || 'sage'}`;
    }
    if (avEl) {
        if (cfg.avatar && isValidAvatarDataUrl(cfg.avatar)) {
            avEl.style.backgroundImage = `url("${cfg.avatar}")`;
            avEl.textContent = '';
        } else {
            avEl.style.backgroundImage = '';
            avEl.textContent = (cfg.name || 'A').slice(0, 1).toUpperCase();
        }
    }

    if (_apTab === 'files')      body.innerHTML = _apRenderFiles();
    else if (_apTab === 'knowledge')  body.innerHTML = _apRenderKnowledge(agent);
    else if (_apTab === 'directives') body.innerHTML = _apRenderDirectives(agent);
    else if (_apTab === 'memory') body.innerHTML = _apRenderMemory(agent, cfg);
    else body.innerHTML = _apRenderActivity(agent);
}
window.renderAgentPanel = renderAgentPanel;

function _apRenderKnowledge(agent) {
    const entries = agent.knowledge.list();
    const { chars, dropped } = agent.knowledge.compose();
    const pct = Math.min(100, Math.round((chars / 12000) * 100));
    let h = `<div class="ap-section-note">Reference material this agent always knows. Included in its `
          + `prompt in full, so keep entries short and focused. Stored encrypted with its memory and `
          + `carried to the Node runtime with the seed.</div>`;
    h += `<div class="ap-meter">
            <div class="ap-meter-bar"><div class="ap-meter-fill ${dropped.length ? 'over' : ''}" style="width:${pct}%"></div></div>
            <div class="ap-meter-label ${dropped.length ? 'over' : ''}">${chars.toLocaleString()} / 12,000 characters used${dropped.length ? ` — ${dropped.length} entry(ies) over budget and NOT in the prompt` : ''}</div>
          </div>`;
    if (dropped.length) {
        h += `<div class="ap-warn">Over budget — these are stored but the agent cannot see them: `
           + `${dropped.map(escapeHtml).join(', ')}. Disable or shorten another entry to make room.</div>`;
    }
    if (_apFormOpen) {
        const ed = _apEditId ? entries.find((e) => e.id === _apEditId) : null;
        h += `<div class="ap-form">
                <input id="apKbTitle" placeholder="Title, e.g. Deployment runbook" maxlength="80" value="${ed ? escapeHtml(ed.title) : ''}">
                <textarea id="apKbContent" placeholder="The material itself…" maxlength="8000">${ed ? escapeHtml(ed.content) : ''}</textarea>
                <div class="ap-form-actions">
                  <button onclick="apKbSave()">${ed ? 'Save' : 'Add'}</button>
                  <button class="ghost" onclick="apCancelForm()">Cancel</button>
                </div>
              </div>`;
    } else {
        h += `<button class="ap-add-btn" onclick="apOpenForm()">+ Add knowledge</button>`;
    }
    if (!entries.length) {
        h += `<div class="ap-empty">No knowledge yet.<br>Add project notes, terminology, or procedures to specialise this agent.</div>`;
        return h;
    }
    for (const e of entries) {
        const on = e.enabled !== false;
        const exp = _apExpanded.has(e.id);
        h += `<div class="ap-item ${on ? '' : 'disabled'}">
                <div class="ap-item-head">
                  <div class="ap-item-title">${escapeHtml(e.title)}</div>
                  <button class="ap-icon-btn ${on ? 'on' : ''}" onclick="apKbToggle('${e.id}')" data-tooltip="${on ? 'In use — click to disable' : 'Disabled — click to enable'}">
                    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="${on ? 'M20 6 9 17l-5-5' : 'M18 6 6 18M6 6l12 12'}"/></svg>
                  </button>
                  <button class="ap-icon-btn" onclick="apKbEdit('${e.id}')" data-tooltip="Edit">
                    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 20h9M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z"/></svg>
                  </button>
                  <button class="ap-icon-btn danger" onclick="apKbDelete('${e.id}')" data-tooltip="Delete">
                    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 6h18M8 6V4h8v2M19 6l-1 14H6L5 6"/></svg>
                  </button>
                </div>
                <div class="ap-item-body ${exp ? 'expanded' : ''}" onclick="apToggleExpand('${e.id}')">${escapeHtml(e.content)}</div>
                <div class="ap-item-meta">${e.content.length.toLocaleString()} chars${on ? '' : ' · disabled'}</div>
              </div>`;
    }
    return h;
}

function _apRenderDirectives(agent) {
    const list = agent.directives.list();
    const running = agent.directives.runningTasks();
    let h = `<div class="ap-section-note">Standing instructions that change how this agent behaves. `
          + `These are guidance to the model — <b>not</b> enforced limits. Spending caps and trading rules `
          + `are separate and enforced in code (Manage → Policy).</div>`;
    if (_apFormOpen) {
        const ed = _apEditId ? list.find((d) => d.id === _apEditId) : null;
        h += `<div class="ap-form">
                <textarea id="apDirText" placeholder="One clear rule, e.g. Always reply in Spanish." maxlength="500">${ed ? escapeHtml(ed.text) : ''}</textarea>
                <div class="ap-form-actions">
                  <button onclick="apDirSave()">${ed ? 'Save' : 'Add'}</button>
                  <button class="ghost" onclick="apCancelForm()">Cancel</button>
                </div>
              </div>`;
    } else {
        h += `<button class="ap-add-btn" onclick="apOpenForm()">+ Add directive</button>`;
    }
    if (!list.length) {
        h += `<div class="ap-empty">No standing instructions.</div>`;
    } else {
        for (const d of list) {
            const on = d.enabled !== false;
            h += `<div class="ap-item ${on ? '' : 'disabled'}">
                    <div class="ap-item-head">
                      <div class="ap-item-title" style="font-weight:400;white-space:normal">${escapeHtml(d.text)}</div>
                      <button class="ap-icon-btn ${on ? 'on' : ''}" onclick="apDirToggle('${d.id}')" data-tooltip="${on ? 'Active — click to pause' : 'Paused — click to activate'}">
                        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="${on ? 'M20 6 9 17l-5-5' : 'M18 6 6 18M6 6l12 12'}"/></svg>
                      </button>
                      <button class="ap-icon-btn" onclick="apDirEdit('${d.id}')" data-tooltip="Edit">
                        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 20h9M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z"/></svg>
                      </button>
                      <button class="ap-icon-btn danger" onclick="apDirDelete('${d.id}')" data-tooltip="Delete">
                        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 6h18M8 6V4h8v2M19 6l-1 14H6L5 6"/></svg>
                      </button>
                    </div>
                  </div>`;
        }
    }
    // "What is it actually doing right now" — the whole point of this tab.
    h += `<div class="agents-section-head" style="margin-top:16px">Running tasks</div>`;
    if (!running.supported) {
        h += `<div class="ap-warn">${escapeHtml(running.reason)}</div>`;
    } else if (!running.tasks.length) {
        h += `<div class="ap-empty">Nothing scheduled. This agent only acts when someone messages it.</div>`;
    } else {
        for (const t of running.tasks) {
            const every = Math.round(t.intervalMs / 3600000);
            h += `<div class="ap-task">
                    <div class="ap-task-name">${escapeHtml(t.label)}</div>
                    <div class="ap-task-meta">every ${every}h · next ${t.nextRunAt ? formatTime(t.nextRunAt) : '—'} · ${t.runCount} run(s)</div>
                    ${t.lastResult ? `<div class="ap-task-meta ap-task-result ${t.lastOk ? 'ok' : 'fail'}">last: ${escapeHtml(String(t.lastResult).slice(0, 120))}</div>` : ''}
                  </div>`;
        }
    }
    return h;
}

function _apRenderMemory(agent, cfg) {
    const mem = agent._mem || {};
    const convs = Object.entries(mem.conversations || {});
    const facts = [];
    for (const [, c] of convs) if (Array.isArray(c.longTerm)) facts.push(...c.longTerm);
    const meta = mem.__meta || {};
    let h = `<div class="ap-section-note">Everything the agent remembers, encrypted with its own key. `
          + `Snapshotted to IPFS as ciphertext and anchored on-chain as a CID pointer, so it survives `
          + `a new device with nothing but the seed.</div>`;
    h += `<div class="agents-section-head">Durable state</div>`;
    h += `<div class="ap-item"><div class="ap-item-meta" style="font-size:10.5px;line-height:1.7">
            Conversations remembered: <b>${convs.length}</b><br>
            Durable facts learned: <b>${facts.length}</b><br>
            Knowledge entries: <b>${agent.knowledge.list().length}</b><br>
            Standing directives: <b>${agent.directives.list().length}</b><br>
            Last snapshot CID: ${meta.latestCid ? `<b>${escapeHtml(String(meta.latestCid).slice(0, 14))}…</b>` : '<b>none yet</b>'}<br>
            Last on-chain anchor: ${meta.lastAnchorAt ? `<b>${formatTime(meta.lastAnchorAt)}</b>` : '<b>not anchored yet</b>'}
          </div></div>`;
    if (facts.length) {
        h += `<div class="agents-section-head" style="margin-top:14px">Facts it has learned</div>`;
        for (const f of facts.slice(0, 25)) {
            h += `<div class="ap-item"><div class="ap-item-body expanded" style="font-size:11px">${escapeHtml(String(f))}</div></div>`;
        }
    }
    h += `<button class="ap-add-btn" style="margin-top:12px" onclick="agentManage('${_apAgentId}')">Open full management panel</button>`;
    return h;
}

// ── Files: the project an agent has written, rebuilt from its own replies ─────────
// A file is a fenced code block whose line above names a relative path. The latest block for a
// path wins. Paths come from model output, so they are cleaned (no absolute paths, no "..",
// a safe character set) before they reach the tree or a zip.
const _FILE_PATH = /^[\w@+.-]+(?:\/[\w@+.-]+)*\.[\w-]{1,12}$|^(?:Dockerfile|Makefile|Procfile|README|LICENSE)$|^[\w@+.-]+(?:\/[\w@+.-]+)*\/(?:Dockerfile|Makefile)$/;
function _cleanFilePath(raw) {
    let p = String(raw || '').trim().replace(/^[*_`"'\s]+|[*_`"':\s]+$/g, '').replace(/^(?:file|path|filename)\s*[:=]\s*/i, '').replace(/^`|`$/g, '').trim();
    p = p.replace(/^\.\//, '').replace(/\\/g, '/');
    if (!p || p.length > 160 || p.startsWith('/') || p.split('/').some((seg) => seg === '..' || seg === '.' || !seg)) return null;
    return _FILE_PATH.test(p) ? p : null;
}
// In an Ark, only files from members that are agents count, each under a folder named after
// the agent so two agents writing the same path don't overwrite each other.
function _apFiles() {
    if (_apMode !== 'ark') return _projectFiles(_apChat);
    const prefixes = new Map();
    for (const id of _apArkAgents) {
        let base = (bestDisplayName(id) || id.slice(0, 8)).replace(/[^\w.-]+/g, '-').replace(/^[.-]+/, '').slice(0, 40) || id.slice(0, 8);
        while ([...prefixes.values()].includes(base)) base += '-' + id.slice(0, 4);
        prefixes.set(id, base);
    }
    return _projectFiles(_apChat, prefixes);
}
function _projectFiles(address, senderPrefixes = null) {
    const files = new Map();
    for (const m of _shownMessages(address)) {
        if (m.direction !== 'received' || typeof m.content !== 'string' || !m.content.includes('```')) continue;
        const prefix = senderPrefixes ? senderPrefixes.get(m.senderContactId) : '';
        if (senderPrefixes && !prefix) continue;
        const re = /```([\w+#.-]*)[^\n]*\n([\s\S]*?)```/g;
        let mm;
        while ((mm = re.exec(m.content))) {
            const before = m.content.slice(0, mm.index).replace(/\s+$/, '');
            const lastLine = before.slice(before.lastIndexOf('\n') + 1);
            const inline = lastLine.match(/`([^`\n]+)`\s*:?\s*$/);
            let path = _cleanFilePath(inline ? inline[1] : lastLine);
            let code = mm[2];
            if (!path) {   // fallback: a "// path: x" / "# file: x" first line inside the block
                const first = code.split('\n', 1)[0].match(/^\s*(?:\/\/|#|--|<!--)\s*(?:file|path)?\s*:?\s*([\w@+./-]+\.[\w-]+)\s*(?:-->)?\s*$/i);
                if (first) path = _cleanFilePath(first[1]);
            }
            if (path) files.set(prefix ? `${prefix}/${path}` : path, { lang: mm[1], code: code.replace(/\n$/, ''), at: m.timestamp || 0 });
        }
    }
    return files;
}
let _apOpenFile = null;
function _apRenderFiles() {
    const files = _apFiles();
    let h = `<div class="ap-section-note">Files ${_apMode === 'ark' ? 'the agents have' : 'this agent has'} written in this chat. When it sends a file again, the newest version replaces the old one. They stay on this device; download them to run them.</div>`;
    if (!files.size) return h + `<div class="ap-empty">No files yet.<br>Ask it to build something, e.g. “a Python CLI that renames photos by date”.</div>`;
    const projects = _splitProjects(files), many = projects.length > 1;
    if (projects.some((p) => p.entry)) h += `<div class="ap-section-note" style="margin-top:0;">Preview runs the page sandboxed, cut off from your account. Scripts loaded from other sites (CDNs) only work once it's published.</div>`;
    else h += `<div class="ap-section-note" style="margin-top:0;">Preview and Publish appear when the project has an HTML page (e.g. <code>index.html</code>).</div>`;
    for (const p of projects) {
        const dir = `data-dir="${escapeHtml(p.dir)}"`, n = p.files.size;
        if (many) h += `<div class="agents-section-head" style="margin-top:14px">${escapeHtml(p.dir || (p.entry ? 'Main project' : 'Other files'))}</div>`;
        h += `<div class="ap-files-actions"><button ${dir} onclick="window.apDownloadProject(this.dataset.dir)">Download .zip</button>`
           + (p.entry ? `<button data-page="${escapeHtml(p.entry)}" onclick="window.apPreviewProject(this.dataset.page)">Preview</button><button ${dir} onclick="window.apPublishProject(this.dataset.dir)">Publish</button>` : '')
           + `<span>${n} file${n === 1 ? '' : 's'}</span></div>`
           + _apTreeHtml([...p.files.keys()], p.dir);
    }
    if (many) h += `<div class="ap-files-actions" style="margin-top:14px"><button onclick="window.apDownloadProject()">Download everything</button><span>${files.size} files</span></div>`;
    const f = _apOpenFile && files.get(_apOpenFile);
    if (f) h += `<div class="code-block ap-file-view"><div class="code-bar"><span>${escapeHtml(_apOpenFile)}</span><span>${/\.html?$/i.test(_apOpenFile) ? `<button type="button" data-page="${escapeHtml(_apOpenFile)}" onclick="window.apPreviewProject(this.dataset.page)">Preview</button>` : ''}<button type="button" onclick="window.copyCodeBlock(this)">Copy</button></span></div><pre><code>${escapeHtml(f.code)}</code></pre></div>`;
    return h;
}
// Tree of one project: folders first, then files, alphabetical. `dir` is left off the labels.
function _apTreeHtml(paths, dir) {
    const root = {};
    for (const p of paths.sort()) { let n = root; const parts = (dir ? p.slice(dir.length + 1) : p).split('/'); parts.slice(0, -1).forEach((d) => { n = n[d + '/'] = n[d + '/'] || {}; }); n[parts.at(-1)] = p; }
    const walk = (node, depth) => Object.keys(node).sort((a, b) => (b.endsWith('/') - a.endsWith('/')) || a.localeCompare(b)).map((k) => {
        const pad = `style="padding-left:${8 + depth * 14}px"`;
        if (k.endsWith('/')) return `<div class="ap-tree-dir" ${pad}>▾ ${escapeHtml(k)}</div>` + walk(node[k], depth + 1);
        const p = node[k];
        return `<div class="ap-tree-file${p === _apOpenFile ? ' sel' : ''}" ${pad} data-path="${escapeHtml(p)}" onclick="window.apOpenFile(this.dataset.path)">${escapeHtml(k)}</div>`;
    }).join('');
    return `<div class="ap-tree">${walk(root, 0)}</div>`;
}
// The page a project opens on: the shallowest index.html, else the shallowest HTML page.
function _projectEntryHtml(files) {
    const pages = [...files.keys()].filter((p) => p.endsWith('.html')).sort((a, b) => a.split('/').length - b.split('/').length);
    return pages.find((p) => /(^|\/)index\.html$/.test(p)) || pages[0] || null;
}
// One chat can hold several projects ("now make another game" → guess/index.html next to the
// first index.html). A folder with its own HTML page is a separate project, unless it is really
// part of the site around it: that site's web files mention the folder, or its pages load
// files (CSS, JS, …) from outside it. A folder holding the only HTML in the chat is not split
// off, so app.py + templates/index.html stays together.
function _splitProjects(files) {
    const paths = [...files.keys()], web = /\.(?:html?|css|m?js)$/i;
    const inside = (p, d) => p.startsWith(d + '/');
    const pages = paths.filter((p) => p.endsWith('.html'));
    const dirs = [...new Set(pages.filter((p) => p.includes('/')).map((p) => p.slice(0, p.lastIndexOf('/'))))]
        .sort((a, b) => a.split('/').length - b.split('/').length || a.localeCompare(b));
    const own = [];
    const ownerOf = (p) => own.filter((d) => inside(p, d)).sort((a, b) => b.length - a.length)[0] || '';
    for (const d of dirs) {
        if (pages.every((p) => inside(p, d))) continue;
        const owner = ownerOf(d + '/x');
        const leaf = d.slice(d.lastIndexOf('/') + 1).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const mention = new RegExp(`(?:^|["'\`(/=\\s])${leaf}/`);
        const linked = paths.some((p) => web.test(p) && !inside(p, d) && ownerOf(p) === owner && !dirs.some((e) => inside(p, e) && !inside(d, e)) && mention.test(files.get(p).code));
        const borrows = paths.some((p) => web.test(p) && inside(p, d) && [...files.get(p).code.matchAll(/["'`(](\.\.\/[^"'`)\s?#]+)/g)]
            .some((m) => { const t = _resolveRel(p, m[1]); return t && files.has(t) && !inside(t, d) && !t.endsWith('.html'); }));
        if (!linked && !borrows) own.push(d);
    }
    return ['', ...own].map((dir) => {
        const mine = new Map([...files].filter(([p]) => ownerOf(p) === dir));
        return { dir, files: mine, entry: _projectEntryHtml(mine) };
    }).filter((p) => p.files.size);
}
// Live preview. The page is written by a model, so it never runs as this app: a sandboxed
// srcdoc iframe WITHOUT allow-same-origin gets an opaque origin — no access to this app's
// storage, keys or cookies, no top navigation, no popups. Local CSS/JS files are inlined
// because an opaque document can't fetch them; external scripts are blocked by the app's CSP.
function _resolveRel(base, rel) {
    if (/^(?:[a-z]+:|\/\/|#|data:)/i.test(rel)) return null;
    const parts = base.split('/').slice(0, -1);
    for (const seg of rel.replace(/^\//, '').split('/')) { if (seg === '..') parts.pop(); else if (seg && seg !== '.') parts.push(seg); }
    return parts.join('/');
}
function _buildPreviewDoc(files, entry) {
    let html = files.get(entry)?.code || '';
    const get = (rel) => { const p = _resolveRel(entry, rel.split(/[?#]/)[0]); return p && files.has(p) ? files.get(p).code : null; };
    html = html.replace(/<link\b[^>]*\bhref\s*=\s*["']([^"']+)["'][^>]*>/gi, (tag, href) => {
        if (!/rel\s*=\s*["']?stylesheet/i.test(tag)) return tag;
        const css = get(href); return css == null ? tag : `<style>/* ${href.replace(/\*\//g, '')} */\n${css.replace(/<\/style/gi, '<\\/style')}\n</style>`;
    });
    html = html.replace(/<script\b([^>]*)\bsrc\s*=\s*["']([^"']+)["']([^>]*)>\s*<\/script>/gi, (tag, a, src, b) => {
        const js = get(src); if (js == null) return tag;
        const mod = /type\s*=\s*["']module["']/i.test(a + b) ? ' type="module"' : '';
        return `<script${mod}>\n${js.replace(/<\/script/gi, '<\\/script')}\n</script>`;
    });
    return html;
}
let _apPreviewPage = null;
window.apPreviewProject = function (page) {
    const files = _apFiles(), entry = page || _apPreviewPage; if (!files.has(entry)) return;
    _apPreviewPage = entry;   // Reload re-runs the same page
    let ov = document.getElementById('projectPreview');
    if (!ov) {
        ov = document.createElement('div'); ov.id = 'projectPreview'; ov.className = 'project-preview';
        ov.innerHTML = `<div class="pp-bar"><span id="ppTitle"></span><span><button onclick="window.apPreviewProject()">Reload</button><button onclick="window.closeProjectPreview()">Close</button></span></div><iframe id="ppFrame" sandbox="allow-scripts allow-forms allow-modals" referrerpolicy="no-referrer"></iframe>`;
        document.body.appendChild(ov);
    }
    document.getElementById('ppTitle').textContent = `Preview · ${entry} · sandboxed, can't reach your account`;
    document.getElementById('ppFrame').srcdoc = _buildPreviewDoc(files, entry);
    ov.classList.remove('hidden');
};
window.closeProjectPreview = function () {
    const ov = document.getElementById('projectPreview'); if (!ov) return;
    ov.classList.add('hidden'); const f = document.getElementById('ppFrame'); if (f) f.srcdoc = '';
};
// Publish: hand the project to the Web Launcher, which signs, uploads to IPFS and announces it.
window.apPublishProject = function (dir) {
    const { files, entry } = _splitProjects(_apFiles()).find((p) => p.dir === dir) || {}; if (!entry) return;
    const prefix = entry.includes('/') ? entry.slice(0, entry.lastIndexOf('/') + 1) : '';   // site root = the entry page's folder
    const enc = new TextEncoder();
    wlState.files = new Map();
    for (const [p, f] of files) {
        if (prefix && !p.startsWith(prefix)) continue;
        const data = enc.encode(f.code + '\n');
        wlState.files.set(p.slice(prefix.length), { size: data.length, data });
    }
    if (!wlState.files.has('index.html')) {   // a single page not named index.html becomes the index
        const only = entry.slice(prefix.length); const d = wlState.files.get(only);
        if (d) { wlState.files.delete(only); wlState.files.set('index.html', d); }
    }
    window.openWebLauncherPanel();
    showToast(`${wlState.files.size} file${wlState.files.size === 1 ? '' : 's'} loaded into the Web Launcher. Check them, then Publish.`, 'info', 7000);
};
window.apOpenFile = function (p) { _apOpenFile = _apOpenFile === p ? null : p; renderAgentPanel(); };
// Minimal store-only .zip (no compression): small, dependency-free, and opened by every OS.
const _CRC_TABLE = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
function _crc32(b) { let c = 0xFFFFFFFF; for (let i = 0; i < b.length; i++) c = _CRC_TABLE[(c ^ b[i]) & 0xFF] ^ (c >>> 8); return (c ^ 0xFFFFFFFF) >>> 0; }
function _zipFiles(entries) {
    const enc = new TextEncoder(), parts = [], central = [];
    let off = 0;
    const u16 = (v) => [v & 255, (v >>> 8) & 255], u32 = (v) => [v & 255, (v >>> 8) & 255, (v >>> 16) & 255, (v >>> 24) & 255];
    for (const [name, text] of entries) {
        const nb = enc.encode(name), db = enc.encode(text), crc = _crc32(db);
        const common = [...u16(20), ...u16(0x0800), ...u16(0), ...u16(0), ...u16(0x21), ...u32(crc), ...u32(db.length), ...u32(db.length), ...u16(nb.length), ...u16(0)];
        const local = new Uint8Array([...u32(0x04034b50), ...common]);
        parts.push(local, nb, db);
        central.push(new Uint8Array([...u32(0x02014b50), ...u16(20), ...common, ...u16(0), ...u16(0), ...u16(0), ...u32(0), ...u32(off)]), nb);
        off += local.length + nb.length + db.length;
    }
    const csize = central.reduce((a, b) => a + b.length, 0);
    const end = new Uint8Array([...u32(0x06054b50), ...u16(0), ...u16(0), ...u16(entries.length), ...u16(entries.length), ...u32(csize), ...u32(off), ...u16(0)]);
    return new Blob([...parts, ...central, end], { type: 'application/zip' });
}
// One project by its folder ('' = the main one), or every file when called with no argument.
window.apDownloadProject = function (dir) {
    const all = _apFiles();
    const files = dir === undefined ? all : _splitProjects(all).find((p) => p.dir === dir)?.files; if (!files?.size) return;
    const strip = dir ? dir.length + 1 : 0;
    const name = ((dir ? dir.slice(dir.lastIndexOf('/') + 1) : _apMode === 'ark' ? state.contacts.get(_apChat)?.name : bestDisplayName(_apChat)) || 'project').replace(/[^\w-]+/g, '-').toLowerCase();
    const url = URL.createObjectURL(_zipFiles([...files].map(([p, f]) => [`${name}/${p.slice(strip)}`, f.code + '\n'])));
    const a = document.createElement('a'); a.href = url; a.download = `${name}.zip`; a.click();
    setTimeout(() => URL.revokeObjectURL(url), 3000);
};

function _apRenderActivity(agent) {
    const convs = Object.entries(agent._mem?.conversations || {});
    let h = `<div class="ap-section-note">Recent conversations this agent has had, newest first. `
          + `Read from its local encrypted memory — never from the relay.</div>`;
    if (!convs.length) return h + `<div class="ap-empty">No activity yet.</div>`;
    for (const [key, c] of convs.slice(-8).reverse()) {
        const turns = c.turns || [];
        h += `<div class="ap-item">
                <div class="ap-item-head"><div class="ap-item-title">${escapeHtml(c.label || key.slice(0, 18))}</div></div>
                <div class="ap-item-meta">${turns.length} turn(s)${c.summary ? ' · consolidated' : ''}</div>`;
        if (c.summary) h += `<div class="ap-item-body" style="margin-top:5px">${escapeHtml(c.summary)}</div>`;
        for (const t of turns.slice(-3)) {
            h += `<div class="ap-item-meta" style="margin-top:5px;color:rgba(255,255,255,0.5)">
                    <b>${escapeHtml(t.name || t.role)}:</b> ${escapeHtml(String(t.content).slice(0, 140))}
                  </div>`;
        }
        h += `</div>`;
    }
    return h;
}

// ── Panel actions ───────────────────────────────────────────────────────────
// All mutations go through the SAME owner-checked methods the chat tools use, passing
// our own contactId — so if you are somehow not the owner of this agent, the panel gets
// refused exactly like a stranger asking in chat would. No UI-only authority.
window.apOpenForm = function () { _apFormOpen = true; _apEditId = null; renderAgentPanel(); };
window.apCancelForm = function () { _apFormOpen = false; _apEditId = null; renderAgentPanel(); };
window.apToggleExpand = function (id) {
    if (_apExpanded.has(id)) _apExpanded.delete(id); else _apExpanded.add(id);
    renderAgentPanel();
};

function _apRun(fn, okMsg) {
    const agent = _apAgent();
    if (!agent) return;
    try {
        fn(agent);
        _apFormOpen = false;
        _apEditId = null;
        renderAgentPanel();
        if (okMsg) showToast(okMsg, 'success');
    } catch (e) {
        showToast(e.message || 'Failed', 'error');
    }
}

window.apKbSave = function () {
    const title = document.getElementById('apKbTitle')?.value || '';
    const content = document.getElementById('apKbContent')?.value || '';
    const id = _apEditId;
    _apRun((a) => (id ? a.knowledge.update(_apOwnerId(), id, { title, content })
                      : a.knowledge.add(_apOwnerId(), { title, content })),
           id ? 'Knowledge updated' : 'Knowledge added');
};
window.apKbEdit = function (id) { _apEditId = id; _apFormOpen = true; renderAgentPanel(); };
window.apKbToggle = function (id) {
    _apRun((a) => {
        const e = a.knowledge.list().find((x) => x.id === id);
        a.knowledge.update(_apOwnerId(), id, { enabled: !(e.enabled !== false) });
    });
};
window.apKbDelete = function (id) {
    if (!confirm('Delete this knowledge entry? The agent will stop knowing it.')) return;
    _apRun((a) => a.knowledge.remove(_apOwnerId(), id), 'Deleted');
};

window.apDirSave = function () {
    const text = document.getElementById('apDirText')?.value || '';
    const id = _apEditId;
    _apRun((a) => (id ? a.directives.update(_apOwnerId(), id, { text })
                      : a.directives.add(_apOwnerId(), { text })),
           id ? 'Directive updated' : 'Directive added');
};
window.apDirEdit = function (id) { _apEditId = id; _apFormOpen = true; renderAgentPanel(); };
window.apDirToggle = function (id) {
    _apRun((a) => {
        const d = a.directives.list().find((x) => x.id === id);
        a.directives.update(_apOwnerId(), id, { enabled: !(d.enabled !== false) });
    });
};
window.apDirDelete = function (id) {
    if (!confirm('Delete this directive?')) return;
    _apRun((a) => a.directives.remove(_apOwnerId(), id), 'Deleted');
};

// Called from the relay auth_success handler — starts any saved agents once logged in.
window.initBrowserAgents = function () {
    if (_agentsStarted || !state.pqIdentity) return;
    _agentsStarted = true;
    try { _getAgentManager().startAll(); } catch (e) { console.warn('[Agent] startAll failed', e); }
};

// ── Local model setup: is it installed, running, and allowing this site? ─────────
// A model on the person's own computer is the free, private choice, but three different
// things stop the browser reaching it and they need different fixes:
//   down     nothing answers on the port (not installed, or not started)
//   blocked  it answers, but refuses this site (Ollama without OLLAMA_ORIGINS, LM Studio
//            without "Enable CORS"). A normal request fails exactly like "down", so a second
//            no-cors request tells them apart: it succeeds whenever anything answers at all.
//   denied   the browser itself is refusing local-network access for this site.
//   ask      the browser hasn't been given that permission yet, so we can't tell.
function _userOs() {
    const p = `${navigator.userAgentData?.platform || ''} ${navigator.platform || ''} ${navigator.userAgent || ''}`.toLowerCase();
    if (/android|iphone|ipad|ipod/.test(p)) return 'mobile';
    if (/win/.test(p)) return 'windows';
    if (/mac/.test(p)) return 'mac';
    return 'linux';
}
async function _localNetworkPermission() {
    for (const name of ['local-network-access', 'loopback-network']) {
        try { return (await navigator.permissions.query({ name })).state; } catch { /* unknown name in this browser */ }
    }
    return 'unknown';
}
async function probeLocalRuntime(provider, baseUrl = '') {
    const prov = (AGENT_PROVIDERS || {})[provider] || {};
    const base = (baseUrl || prov.base || '').replace(/\/$/, '');
    // A long timeout only matters while the browser's "allow local network" prompt is open;
    // a closed port fails immediately.
    const timed = (ms) => { const c = new AbortController(); setTimeout(() => c.abort(), ms); return c.signal; };
    try {
        const res = await fetch(base + '/models', { signal: timed(15000) });
        if (res.ok) {
            const d = await res.json().catch(() => ({}));
            return { state: 'ok', models: (d.data || d.models || []).map((m) => m.id || m.name).filter(Boolean) };
        }
        return { state: 'blocked', status: res.status };
    } catch { /* fall through */ }
    const perm = await _localNetworkPermission();
    if (perm === 'denied') return { state: 'denied' };
    try {
        await fetch(base.replace(/\/v1$/, '') + '/', { mode: 'no-cors', signal: timed(4000) });
        return { state: 'blocked' };
    } catch {
        // Chrome refuses every local request until the person allows "local network access"
        // for this site, so without that answer a running model looks exactly like none.
        return { state: perm === 'prompt' ? 'ask' : 'down' };
    }
}

const SUGGESTED_LOCAL_MODEL = 'llama3.2';   // the 3B one; also the Ollama provider's default
function _ollamaAllowCmd(os, origin) {
    if (os === 'linux') return `sudo mkdir -p /etc/systemd/system/ollama.service.d && printf '[Service]\\nEnvironment="OLLAMA_ORIGINS=${origin}"\\n' | sudo tee /etc/systemd/system/ollama.service.d/kryptark.conf >/dev/null && sudo systemctl daemon-reload && sudo systemctl restart ollama`;
    if (os === 'mac') return `launchctl setenv OLLAMA_ORIGINS "${origin}"`;
    return `setx OLLAMA_ORIGINS "${origin}"`;
}
/** Steps for one runtime on one OS. `only` limits them to what the current state needs. */
function _localSetupSteps(provider, os, only) {
    const origin = location.origin;
    const S = (title, cmd, note) => ({ title, cmd, note, key: title });
    if (provider === 'ollama') {
        const install = os === 'linux' ? S('Install Ollama', 'curl -fsSL https://ollama.com/install.sh | sh', 'It starts in the background by itself.')
            : os === 'mac' ? S('Install Ollama', 'brew install --cask ollama', 'Or download it from ollama.com/download, then open it once.')
            : S('Install Ollama', 'winget install Ollama.Ollama', 'Or download it from ollama.com/download.');
        const allow = S('Let this site use it', _ollamaAllowCmd(os, origin),
            os === 'linux' ? 'Ollama blocks websites unless you allow them. This allows only this site, and restarts Ollama.'
            : os === 'mac' ? 'Then quit Ollama from the menu bar and open it again.'
            : 'Run in a terminal, then quit Ollama from the system tray and start it again.');
        const pull = S('Download a model', `ollama pull ${SUGGESTED_LOCAL_MODEL}`, 'About 2 GB, runs well on most laptops. Bigger models answer better but slower.');
        return only === 'allow' ? [allow] : only === 'model' ? [pull] : [install, allow, pull];
    }
    if (provider === 'lmstudio') {
        const install = S('Install LM Studio', null, 'Download it from lmstudio.ai and open it.');
        const model = S('Download a model', null, 'In the Discover tab, pick a small one (3B–8B), e.g. Qwen2.5 3B Instruct.');
        const allow = S('Start the server with CORS on', 'lms server start --cors', 'Or in the Developer tab: start the server and turn on "Enable CORS". That setting is what lets this site reach it.');
        return only === 'allow' ? [allow] : only === 'model' ? [model] : [install, model, allow];
    }
    // llama.cpp
    const install = S('Install llama.cpp', os === 'windows' ? 'winget install llama.cpp' : 'brew install llama.cpp',
        os === 'linux' ? 'Homebrew works on Linux too, or download a release from github.com/ggml-org/llama.cpp.' : 'Or download a release from github.com/ggml-org/llama.cpp.');
    const run = S('Start it with a model', 'llama-server -hf ggml-org/gemma-3-1b-it-GGUF --port 8080', 'Downloads a small model the first time. Keep this terminal open while you chat.');
    return only === 'model' || only === 'allow' ? [run] : [install, run];
}

/** The setup card shown in the wizard and in Manage. `prefix` keeps element ids apart. */
function renderLocalSetupCard(prefix, provider, probe, os) {
    const prov = (AGENT_PROVIDERS || {})[provider] || {};
    const name = (prov.label || provider).replace(/ \(.*/, '');
    const port = (prov.base || '').match(/:(\d+)/)?.[1] || '';
    const recheck = `<button type="button" class="wiz-back local-recheck" onclick="window.localSetupRecheck('${prefix}')">Check again</button>`;
    if (os === 'mobile') {
        return `<div class="wiz-hint warn">${escapeHtml(name)} runs on a desktop or laptop, not on a phone. Here, pick a cloud provider instead, or run the model on your computer and use the computer's agent from there.</div>`;
    }
    let head, only, cls = 'warn';
    const st = probe?.state;
    if (!probe) { cls = ''; head = `Checking for ${escapeHtml(name)} on this computer…`; }
    else if (st === 'ok' && probe.models?.length) {
        return `<div class="wiz-hint ok">Connected to ${escapeHtml(name)} on this computer: ${probe.models.length} model${probe.models.length === 1 ? '' : 's'} ready. Free, and nothing leaves your machine.<br><span>Small models (3B–8B) answer in seconds; bigger ones can take minutes on a laptop.</span></div>`;
    }
    else if (st === 'ok') { head = `${escapeHtml(name)} is running but has no models yet.`; only = 'model'; }
    else if (st === 'blocked') { head = `${escapeHtml(name)} is running, but it isn't allowing this site yet.`; only = 'allow'; }
    else if (st === 'denied') {
        return `<div class="wiz-hint warn">Your browser is blocking this site from reaching programs on your computer.<br><span>Click the icon left of the address bar → Site settings → <b>Local network access</b> → Allow, then reload the page.</span><div style="margin-top:8px;">${recheck}</div></div>`;
    }
    else if (st === 'ask') {
        head = `Your browser needs your OK before this site can reach ${escapeHtml(name)} on your computer. Click <b>Check again</b> and choose <b>Allow</b> when the browser asks.<br><span>No question shown? Click the icon left of the address bar → Site settings → Local network access → Allow. Not installed yet? Set it up first:</span>`;
    }
    else { head = `${escapeHtml(name)} isn't running on this computer${port ? ` (nothing answers on port ${port})` : ''}. Set it up once:`; }
    const steps = probe ? _localSetupSteps(provider, os, only) : [];
    const osTabs = ['linux', 'mac', 'windows'].map((o) =>
        `<button type="button" class="local-os${o === os ? ' sel' : ''}" onclick="window.localSetupOs('${prefix}','${o}')">${{ linux: 'Linux', mac: 'macOS', windows: 'Windows' }[o]}</button>`).join('');
    const stepsHtml = steps.map((s, i) => `
        <div class="local-step">
            <div class="local-step-t"><b>${steps.length > 1 ? `${i + 1}. ` : ''}${escapeHtml(s.title)}</b></div>
            ${s.cmd ? `<div class="local-cmd"><pre>${escapeHtml(s.cmd)}</pre><button type="button" onclick="window.localSetupCopy(this)">Copy</button></div>` : ''}
            ${s.note ? `<div class="local-step-n">${escapeHtml(s.note)}</div>` : ''}
        </div>`).join('');
    return `<div class="wiz-hint ${cls} local-setup">
        <div>${head}</div>
        ${probe && steps.some((x) => x.cmd) && !(provider === 'lmstudio' && only) ? `<div class="local-os-row">${osTabs}</div>` : ''}
        ${stepsHtml}
        ${probe ? `<div class="local-foot">${recheck}<span>This page checks again by itself every few seconds. If the browser asks to allow access to your local network, click Allow.</span></div>` : ''}
    </div>`;
}

// Per-prefix state: which provider/endpoint the card is about, the chosen OS, a poll timer.
const _localSetup = {};
window.localSetupCopy = function (btn) {
    const text = btn.previousElementSibling?.textContent || '';
    navigator.clipboard?.writeText(text).then(() => { btn.textContent = 'Copied'; setTimeout(() => { btn.textContent = 'Copy'; }, 1500); })
        .catch(() => showToast('Select the command and copy it by hand', 'warning'));
};
window.localSetupOs = function (prefix, os) {
    const s = _localSetup[prefix]; if (!s) return;
    s.os = os;
    const el = document.getElementById(s.mountId);
    if (el) el.innerHTML = renderLocalSetupCard(prefix, s.provider, s.probe, s.os);
};
window.localSetupRecheck = (prefix) => _localSetup[prefix]?.run(true);
/** Show the setup card for a local provider in `mountId`, and keep checking until it
 *  connects or the card goes away. `onConnected(models)` refreshes the model list. */
function startLocalSetup(prefix, mountId, provider, baseUrl, onConnected) {
    stopLocalSetup(prefix);
    const s = _localSetup[prefix] = { provider, baseUrl, mountId, os: _userOs(), probe: null, timer: null, busy: false };
    const draw = () => { const el = document.getElementById(mountId); if (el) { el.style.display = 'block'; el.innerHTML = renderLocalSetupCard(prefix, provider, s.probe, s.os); } return !!el; };
    s.run = async (manual = false) => {
        if (s.busy || _localSetup[prefix] !== s) return;
        const el = document.getElementById(mountId);
        if (!el) return stopLocalSetup(prefix);          // its panel was closed / re-rendered
        if (!el.offsetParent && !manual) return;          // not on screen right now: don't probe
        s.busy = true;
        if (manual) { s.probe = null; draw(); }
        const prev = s.probe?.state, prevN = s.probe?.models?.length || 0;
        try { s.probe = await probeLocalRuntime(provider, baseUrl); } finally { s.busy = false; }
        if (_localSetup[prefix] !== s) return;
        const changed = manual || prev !== s.probe.state || prevN !== (s.probe.models?.length || 0);
        if (changed) draw();
        if (s.probe.state === 'ok' && s.probe.models?.length) {
            clearInterval(s.timer); s.timer = null;
            if (changed) onConnected?.(s.probe.models);
        }
    };
    draw();
    if (s.os === 'mobile') return;
    s.run();
    s.timer = setInterval(() => s.run(), 5000);
}
function stopLocalSetup(prefix) {
    const s = _localSetup[prefix];
    if (s?.timer) clearInterval(s.timer);
    delete _localSetup[prefix];
}
function renderAgentsList() {
    const el = document.getElementById('agentsList');
    if (!el) return;
    const mgr = _getAgentManager();
    const list = mgr.list();
    const countEl = document.getElementById('agentsCount');
    if (countEl) countEl.textContent = list.length || '';
    if (!list.length) { el.innerHTML = '<div style="font-size:12px;color:rgba(255,255,255,0.4);padding:8px 0;">No agents yet. <button type="button" class="confirm-btn" onclick="window.agentWizardOpen()">Create an agent</button></div>'; return; }
    el.innerHTML = list.map((a) => {
        const running = mgr.isRunning(a.contactId);
        const short = a.contactId.slice(0, 8) + '…' + a.contactId.slice(-6);
        const avatarInner = isValidAvatarDataUrl(a.avatar)
            ? `<img src="${a.avatar}" alt="" style="width:100%;height:100%;object-fit:cover;">`
            : defaultAvatarIconHtml();
        const btn = (label, onclick, extra = '') => `<button onclick="${onclick}" style="font-size:10px;padding:4px 9px;background:#000;color:#00ffff;border:1px solid rgba(0,255,255,0.3);cursor:pointer;${extra}">${label}</button>`;
        return `<div style="padding:10px;border:1px solid rgba(0,255,255,0.15);margin-bottom:8px;background:rgba(0,255,255,0.02);">
            <div style="display:flex;align-items:center;gap:10px;">
                <div style="width:42px;height:42px;border-radius:50%;overflow:hidden;flex-shrink:0;display:flex;align-items:center;justify-content:center;background:linear-gradient(135deg,#0a3a3a,#001414);border:1px solid rgba(0,255,255,0.3);">${avatarInner}</div>
                <div style="min-width:0;flex:1;">
                    <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
                        <span style="font-size:13px;color:#fff;font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:140px;">${escapeHtml(a.name)}</span>
                        <span style="width:6px;height:6px;border-radius:50%;background:${running ? '#00ff88' : 'rgba(255,255,255,0.3)'};flex-shrink:0;"></span>
                        <span style="font-size:9px;color:${running ? '#00ff88' : 'rgba(255,255,255,0.4)'};flex-shrink:0;">${running ? 'Online' : 'Offline'}</span>
                        ${a.allowSigning ? '<span style="font-size:9px;color:#00ffff;border:1px solid rgba(0,255,255,0.35);padding:1px 5px;flex-shrink:0;">Trading</span>' : ''}
                    </div>
                    <div style="font-size:10px;color:rgba(255,255,255,0.45);font-family:monospace;margin-top:3px;">${escapeHtml(short)}</div>
                </div>
            </div>
            <div style="display:flex;gap:5px;justify-content:flex-end;margin-top:8px;">
                ${btn('Manage', `window.agentManage('${a.contactId}')`)}
                ${btn('Copy ID', `window.agentCopyId('${a.contactId}')`)}
                ${btn(running ? 'Stop' : 'Start', `window.agentToggle('${a.contactId}')`, 'color:#fff;')}
                ${btn('Delete', `window.agentDelete('${a.contactId}')`, 'color:#ff5566;border-color:rgba(255,85,102,0.4);')}
            </div>
        </div>`;
    }).join('');
}

window.agentCopyId = function (contactId) {
    navigator.clipboard?.writeText(contactId).then(() => showToast('Agent ID copied — share it or add the agent to an Ark', 'success')).catch(() => {});
};
window.agentToggle = function (contactId) {
    const mgr = _getAgentManager();
    if (mgr.isRunning(contactId)) mgr.stop(contactId);
    else mgr.startOne(contactId).catch((e) => showToast('Start failed: ' + e.message, 'error'));
    renderAgentsList();
};
// Deleting removes the agent's key, and a marketplace listing can only ever be withdrawn with
// that key — so a listed agent is withdrawn FIRST, or it would stay listed for good.
window.agentDelete = async function (contactId) {
    const mgr = _getAgentManager();
    const agent = mgr.get(contactId) || mgr.peek(contactId);
    let listed = null;
    try { listed = agent ? await agent.isListed() : false; } catch (e) { listed = null; }
    if (listed === null) {
        if (!confirm('Could not check whether this agent is listed in the marketplace (the chain did not answer).\n\nIf it is, deleting it now leaves the listing up forever, because only this agent\'s key can withdraw it. Delete anyway?')) return;
    } else if (listed) {
        if (!confirm('This agent is listed in the marketplace. Withdraw the listing and delete the agent?\n\nIts identity and memory on this device are removed.')) return;
        try {
            showToast('Withdrawing the listing…', 'info');
            await agent.publishListing(null);
        } catch (e) {
            if (e.fundAddress) showToastHtml(`Withdrawing needs a tiny fee. Send ~0.001 XNT to this agent's fee address, then delete again:<br><code style="user-select:all;word-break:break-all;">${escapeHtml(e.fundAddress)}</code>`, 'info', 30000);
            else showToast('Could not withdraw the listing, so the agent was NOT deleted: ' + e.message, 'error', 9000);
            return;
        }
    } else if (!confirm('Delete this agent? Its identity and memory on this device are removed.')) return;
    // Its chat stays readable as an ordinary contact; Code starts a new agent next time.
    if (contactId === _codeAgentId()) { try { localStorage.removeItem(_codeAgentKey()); } catch (_) {} }
    mgr.remove(contactId);
    renderAgentsList();
    if (listed) showToast('Listing withdrawn and agent deleted', 'success');
};

// Durably enable/disable browser auto-start — see BrowserAgentManager.setAutoStart's doc
// comment for why this exists (a plain stop() doesn't survive the next page reconnect).
window.agentToggleAutoStart = async function (contactId, enable) {
    try {
        await _getAgentManager().setAutoStart(contactId, enable === true || enable === 'true');
        showToast(enable === true || enable === 'true' ? 'Browser auto-start re-enabled' : 'Browser auto-start disabled — safe to run this agent on Node now', 'success');
    } catch (e) {
        showToast('Failed: ' + e.message, 'error');
    }
    renderAgentManage();
    renderAgentsList();
};

// ── Agent management panel ────────────────────────────────────────────────────
// Everything shown here is read locally from the agent's encrypted state (grants,
// policy, ledger, memory metadata) — nothing is fetched from the relay except the
// wallet balance via the /api/rpc proxy. Owner actions (grant/revoke/policy) go
// through the same permission methods the chat tools use, so a non-owner viewing
// another user's agent config simply gets refusals.
let _agentManageId = null;

window.agentManage = function (contactId) {
    _agentManageId = contactId;
    renderAgentManage();
    document.getElementById('agentManageModal')?.classList.remove('hidden');
};
window.closeAgentManageModal = function () {
    document.getElementById('agentManageModal')?.classList.add('hidden');
    _agentManageId = null;
};

function _fmtTs(ts) { return ts ? new Date(ts).toLocaleString() : '—'; }
function _shortId(id, n = 10) { return id ? escapeHtml(id.slice(0, n)) + '…' : '—'; }

function renderAgentManage() {
    const body = document.getElementById('agentManageBody');
    if (!body || !_agentManageId) return;
    const mgr = _getAgentManager();
    const agent = mgr.peek(_agentManageId);
    const cfg = mgr.list().find((c) => c.contactId === _agentManageId);
    if (!agent || !cfg) { body.innerHTML = '<div style="color:#ff5566;">Agent not found.</div>'; return; }
    const running = mgr.isRunning(_agentManageId);
    const meta = agent._meta;
    const pol = agent.policy.policy;
    const grants = agent.permissions.listGrants();
    const ledger = agent.permissions.ledger(10).slice().reverse();
    const title = document.getElementById('agentManageTitle');
    if (title) title.textContent = cfg.name;

    const row = (k, v) => `<div style="display:flex;justify-content:space-between;gap:10px;padding:3px 0;font-size:12px;"><span style="color:rgba(255,255,255,0.5);">${k}</span><span style="text-align:right;word-break:break-all;">${v}</span></div>`;
    const section = (t, inner) => `<div style="border:1px solid rgba(0,255,255,0.15);padding:10px;margin-bottom:10px;"><div style="font-size:11px;color:#00ffff;letter-spacing:0.05em;margin-bottom:6px;">${t}</div>${inner}</div>`;
    const btnStyle = 'font-size:10px;padding:4px 8px;background:#000;color:#00ffff;border:1px solid rgba(0,255,255,0.3);cursor:pointer;';
    const inStyle = 'width:100%;margin-bottom:5px;padding:6px;background:#000;color:#fff;border:1px solid rgba(0,255,255,0.25);font-size:12px;box-sizing:border-box;';

    const mgAvatarInner = isValidAvatarDataUrl(cfg.avatar) ? `<img src="${cfg.avatar}" alt="" style="width:100%;height:100%;object-fit:cover;">` : defaultAvatarIconHtml();
    let html = section('IDENTITY',
        `<div style="display:flex;align-items:center;gap:12px;margin-bottom:8px;">
            <div style="width:56px;height:56px;border-radius:50%;overflow:hidden;flex-shrink:0;display:flex;align-items:center;justify-content:center;background:linear-gradient(135deg,#0a3a3a,#001414);border:1px solid rgba(0,255,255,0.3);">${mgAvatarInner}</div>
            <div style="display:flex;gap:5px;flex-wrap:wrap;">
                <button onclick="window.agentPickAvatar()" style="${btnStyle}">Change Picture</button>
                ${isValidAvatarDataUrl(cfg.avatar) ? `<button onclick="window.agentRemoveAvatar()" style="${btnStyle}color:#ff5566;border-color:rgba(255,85,102,0.4);">Remove</button>` : ''}
            </div>
        </div>`
        + row('Status', running ? '<span style="color:#00ff88;">● online</span>' : '<span style="color:rgba(255,255,255,0.4);">● offline</span>')
        + row('Contact ID', _shortId(cfg.contactId, 16))
        + row('Character / Provider', `${escapeHtml(AGENT_CHARACTERS[cfg.character]?.label || cfg.character)} / ${escapeHtml(AGENT_PROVIDERS[cfg.provider]?.label || cfg.provider)}`)
        + row('Owner', _shortId(cfg.owner, 16) + (cfg.owner === state.pqIdentity?.contactIdB58 ? ' <span style="color:#00ff88;">(you)</span>' : ''))
    );

    const charOpts = Object.entries(AGENT_CHARACTERS).map(([k, v]) => `<option value="${k}"${k === cfg.character ? ' selected' : ''}>${v.label}</option>`).join('');
    const provOpts = Object.entries(AGENT_PROVIDERS).map(([k, v]) => `<option value="${k}"${k === cfg.provider ? ' selected' : ''}>${v.label}</option>`).join('');
    html += section('SETTINGS',
        `<label style="font-size:10px;color:rgba(255,255,255,0.4);">Name</label>
        <input type="text" id="agentMgName" value="${escapeHtml(cfg.name)}" style="${inStyle}">
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:5px;">
            <div><label style="font-size:10px;color:rgba(255,255,255,0.4);">Character</label><select id="agentMgCharacter" style="${inStyle}">${charOpts}</select></div>
            <select id="agentMgProvider" style="display:none;" onchange="window.agentMgListModels('${escapeHtml(_agentManageId)}', true)">${provOpts}</select>
        </div>
        <label style="font-size:10px;color:rgba(255,255,255,0.4);">Model — open a provider to see all its models</label>
        ${_agentManageId === _codeAgentId() ? '<div style="font-size:11px;color:rgba(255,255,255,0.6);line-height:1.5;margin-bottom:6px;">In Code, each session uses the model picked under the message box. The one here answers this agent\'s other chats.</div>' : ''}
        ${_modelMenuHtml('agentMg')}
        ${_modelPickerHtml('agentMg', cfg.model || '', inStyle + ';display:none')}
        <div id="agentMgLocalSetup" style="display:none;"></div>
        <div style="font-size:10px;color:rgba(255,255,255,0.35);">Tip: you can also switch from chat — send your agent <code>/models</code>, <code>/model &lt;name&gt;</code> or <code>/provider ollama</code>.</div>
        <label style="font-size:10px;color:rgba(255,255,255,0.4);">Custom base URL (self-hosted / local model — overrides provider)</label>
        <input type="text" id="agentMgBaseUrl" value="${escapeHtml(cfg.baseUrl || '')}" placeholder="e.g. http://localhost:11434/v1 (Ollama)" style="${inStyle}">
        <label style="font-size:10px;color:rgba(255,255,255,0.4);">API key (blank = keep current key)</label>
        <input type="password" id="agentMgApiKey" value="" placeholder="•••••••• (unchanged)" style="${inStyle}" oninput="window._modelPickerDebounce(() => window.agentMgListModels('${escapeHtml(_agentManageId)}'))">
        <label style="font-size:10px;color:rgba(255,255,255,0.4);">Persona / extra instructions</label>
        <textarea id="agentMgPersona" rows="2" style="${inStyle}resize:vertical;">${escapeHtml(cfg.persona || '')}</textarea>
        <label style="font-size:10px;color:rgba(255,255,255,0.4);">Group reply mode</label>
        <select id="agentMgGroupReply" style="${inStyle}">
            <option value="mention"${cfg.groupReplyMode !== 'all' ? ' selected' : ''}>Only when @mentioned</option>
            <option value="all"${cfg.groupReplyMode === 'all' ? ' selected' : ''}>Every message</option>
        </select>
        <label style="display:flex;align-items:flex-start;gap:8px;font-size:11px;margin:6px 0;">
            <input type="checkbox" id="agentMgUseTools" ${(cfg.useTools ?? !AGENT_PROVIDERS[cfg.provider]?.keyless) ? 'checked' : ''} style="width:auto;margin:2px 0 0 0;">
            <span>Let the model use tools (X1 lookups, web pages, wallet)
              <span style="display:block;color:rgba(255,255,255,0.45);font-size:10px;line-height:1.5;">On by default for cloud models. Off by default for local ones: the tool list makes a home-computer model several times slower.</span></span>
        </label>
        <label style="font-size:11px;display:flex;align-items:center;gap:6px;margin:6px 0;">
            <input type="checkbox" id="agentMgAllowSigning" ${cfg.allowSigning ? 'checked' : ''}> Enable wallet & trading (signing)
          </label>
          <label style="display:flex;align-items:flex-start;gap:8px;font-size:11px;margin-top:6px;">
            <input type="checkbox" id="agentMgAllowPublicDms" ${cfg.allowPublicDms ? 'checked' : ''} style="width:auto;margin:2px 0 0 0;">
            <span>Allow anyone to DM this agent
              <span style="display:block;color:rgba(255,255,255,0.45);font-size:10px;line-height:1.5;">
                Off by default. Anyone who learns its KryptarkID could message it and
                <strong>spend your LLM credits</strong>. Ark members can always talk to it in a shared Ark.
              </span>
            </span>
        </label>
        <input type="number" id="agentMgMaxTx" value="${Number(cfg.maxXntPerTx || 1)}" placeholder="Global cap for granted members (XNT/tx)" style="${inStyle}">
        <div style="text-align:right;"><button onclick="window.agentSaveSettings()" style="${btnStyle}">Save settings</button></div>
        <div style="font-size:10px;color:rgba(255,255,255,0.35);margin-top:4px;">Identity (contactId, wallet, owner) is fixed by the seed and can\'t be changed here. Saving restarts the agent if it\'s currently running.</div>`);

    html += section('WALLET & TRADING',
        row('Signing', cfg.allowSigning ? '<span style="color:#00ffff;">enabled — wallet &amp; trading</span>' : 'disabled')
        + row('Wallet', `<span id="agentMgWallet">${agent.walletAddress ? escapeHtml(agent.walletAddress) : 'deriving…'}</span>`)
        + row('Balance', '<span id="agentMgBalance">…</span>')
        + row('Global cap (granted members)', `${Number(cfg.maxXntPerTx || 1)} XNT/tx`)
    );

    const grantRows = grants.length ? grants.map((g) =>
        `<div style="display:flex;justify-content:space-between;align-items:center;gap:6px;font-size:11px;padding:3px 0;border-top:1px solid rgba(255,255,255,0.06);">
            <span style="font-family:monospace;">${_shortId(g.contactId, 12)}</span>
            <span>${g.perTxMax} XNT/tx · ${g.dailyMax}/day · used ${g.spentToday}</span>
            <button data-contact-id="${escapeHtml(g.contactId)}" onclick="window.agentRevokeSpend(this.dataset.contactId)" style="${btnStyle}color:#ff5566;border-color:rgba(255,85,102,0.4);">Revoke</button>
        </div>`).join('') : '<div style="font-size:11px;color:rgba(255,255,255,0.4);">No grants — only the owner can spend.</div>';
    html += section('SPEND PERMISSIONS', grantRows
        + `<div style="margin-top:8px;">
            <input type="text" id="agentMgGrantId" placeholder="Member contactId" style="${inStyle}">
            <div style="display:flex;gap:5px;">
                <input type="number" id="agentMgGrantPerTx" placeholder="XNT per tx" style="${inStyle}margin-bottom:0;">
                <input type="number" id="agentMgGrantDaily" placeholder="XNT per day" style="${inStyle}margin-bottom:0;">
                <button onclick="window.agentGrantSpend()" style="${btnStyle}white-space:nowrap;">Grant</button>
            </div>
        </div>`);

    const ledgerRows = ledger.length ? ledger.map((l) =>
        `<div style="font-size:10px;font-family:monospace;padding:2px 0;color:rgba(255,255,255,0.65);border-top:1px solid rgba(255,255,255,0.06);">
            ${escapeHtml(new Date(l.ts).toLocaleString())} · ${escapeHtml(l.kind || 'transfer')} · ${l.amount} XNT · by ${_shortId(l.by, 8)}
        </div>`).join('') : '<div style="font-size:11px;color:rgba(255,255,255,0.4);">No transfers or swaps yet.</div>';
    html += section('LEDGER (last 10)', ledgerRows);

    html += section('TRADING POLICY <span style="color:rgba(255,255,255,0.4);font-size:10px;">— enforced by the runtime, binds everyone incl. the owner</span>',
        `<div style="display:grid;grid-template-columns:1fr 1fr;gap:5px;">
            <input type="number" id="agentMgPolSlip" placeholder="Max slippage (bps)" value="${pol?.maxSlippageBps ?? ''}" style="${inStyle}">
            <input type="number" id="agentMgPolImpact" placeholder="Max price impact (bps)" value="${pol?.maxPriceImpactBps ?? ''}" style="${inStyle}">
            <input type="number" id="agentMgPolPos" placeholder="Max position (% of balance)" value="${pol?.maxPositionPct ?? ''}" style="${inStyle}">
            <input type="number" id="agentMgPolPerTx" placeholder="Max XNT per tx" value="${pol?.maxPerTxXnt ?? ''}" style="${inStyle}">
        </div>
        <input type="number" id="agentMgPolConfirm" placeholder="Require owner 'confirm' above (XNT)" value="${pol?.confirmAboveXnt ?? ''}" style="${inStyle}">
        <input type="text" id="agentMgPolAllowed" placeholder="Allowed mints (comma-separated; empty = all)" value="${escapeHtml((pol?.allowedMints || []).join(', '))}" style="${inStyle}">
        <input type="text" id="agentMgPolDenied" placeholder="Denied mints (comma-separated)" value="${escapeHtml((pol?.deniedMints || []).join(', '))}" style="${inStyle}">
        <textarea id="agentMgPolRules" placeholder="Advisory rules, one per line (followed by the AI, not runtime-guaranteed — put hard limits in the fields above)" rows="3" style="${inStyle}resize:vertical;">${escapeHtml((pol?.rules || []).join('\n'))}</textarea>
        <div style="display:flex;gap:5px;justify-content:space-between;align-items:center;">
            <span style="font-size:10px;color:rgba(255,255,255,0.4);">${pol ? `set ${_fmtTs(pol.setAt)}${pol.ownerSig ? ' · signed ✓' : ''}` : 'no policy set'}</span>
            <span style="display:flex;gap:5px;">
                ${pol ? `<button onclick="window.agentClearPolicy()" style="${btnStyle}color:#ff5566;border-color:rgba(255,85,102,0.4);">Clear</button>` : ''}
                <button onclick="window.agentSavePolicy()" style="${btnStyle}">Save & sign policy</button>
            </span>
        </div>`);

    const _convLabel = (k) => k.startsWith('group:') ? `Group ${_shortId(k.slice(6), 8)}` : _shortId(k, 10);
    // No per-turn timestamp is stored (browser agent memory keeps it minimal), so this
    // is ordered by conversation-creation order, most recent last → reversed here. A
    // rough "recent" approximation, not a precise recency sort.
    const convEntries = Object.entries(agent._mem?.conversations || {}).slice(-8).reverse();
    const activityHtml = convEntries.length ? convEntries.map(([convKey, c]) => {
        const turns = (c.turns || []).slice(-3);
        const turnsHtml = turns.map((t) => `<div style="font-size:10px;padding:2px 0;color:${t.role === 'assistant' ? '#00ffff' : 'rgba(255,255,255,0.6)'};"><b>${escapeHtml(t.name || t.role)}:</b> ${escapeHtml((t.content || '').slice(0, 160))}</div>`).join('');
        return `<div style="border-top:1px solid rgba(255,255,255,0.08);padding:6px 0 4px;">
            <div style="font-size:11px;color:#fff;margin-bottom:3px;">${_convLabel(convKey)} <span style="color:rgba(255,255,255,0.35);">(${(c.turns || []).length} turns${c.summary ? ', summarized' : ''})</span></div>
            ${c.summary ? `<div style="font-size:10px;color:rgba(255,255,255,0.5);font-style:italic;margin-bottom:3px;">${escapeHtml(c.summary.slice(0, 220))}</div>` : ''}
            ${turnsHtml || '<div style="font-size:10px;color:rgba(255,255,255,0.35);">(only a summary remains — older turns were consolidated)</div>'}
        </div>`;
    }).join('') : '<div style="font-size:11px;color:rgba(255,255,255,0.4);">No conversations recorded yet.</div>';
    html += section('ACTIVITY <span style="color:rgba(255,255,255,0.4);font-size:10px;">— recent turns per conversation, read locally from its own encrypted memory</span>',
        activityHtml);

    html += section('DURABLE MEMORY',
        row('Latest IPFS snapshot', meta.latestCid ? _shortId(meta.latestCid, 16) + ` (seq ${meta.seq})` : 'none yet')
        + row('Last on-chain anchor', meta.lastAnchoredCid ? _fmtTs(meta.lastAnchorAt) : 'never')
        + `<div style="font-size:10px;color:rgba(255,255,255,0.4);margin:4px 0 8px;">Snapshots are AES-256-GCM ciphertext on IPFS; the chain stores only the latest CID pointer (anchor fee paid by the agent's wallet). A funded wallet + anchor = memory recoverable on any device from the seed alone.</div>`
        + `<button onclick="window.agentSnapshotNow()" style="${btnStyle}">Snapshot & anchor now</button>`);

    const bill = cfg.billing || {};
    const hostedNow = !!cfg.billing;
    html += section('LIST IN THE MARKETPLACE',
        `<div class="mg-list-kinds">
            <label><input type="radio" name="agentMgListKind" value="hosted" ${hostedNow ? 'checked' : ''} onchange="window.agentMgListKindChanged()"> <b>People chat with this agent</b><span>It answers them on your model; you can charge per message.</span></label>
            <label><input type="radio" name="agentMgListKind" value="template" ${hostedNow ? '' : 'checked'} onchange="window.agentMgListKindChanged()"> <b>Share it as a free template</b><span>Others copy its personality, directives and knowledge and run it on their own model.</span></label>
        </div>
        <div id="agentMgPriceBox" style="${hostedNow ? '' : 'display:none;'}">
            <div style="display:grid;grid-template-columns:1fr 1fr;gap:6px;">
                <div><label style="font-size:10px;color:rgba(255,255,255,0.4);">Price per message (XNT, 0 = free)</label><input type="text" id="agentMgPrice" inputmode="decimal" value="${escapeHtml(String(bill.pricePerMessageXnt ?? '0'))}" style="${inStyle}"></div>
                <div><label style="font-size:10px;color:rgba(255,255,255,0.4);">Free messages per person per day</label><input type="number" id="agentMgFree" min="0" max="10000" value="${escapeHtml(String(bill.freeMessagesPerDay ?? 5))}" style="${inStyle}"></div>
            </div>
            <label style="font-size:10px;color:rgba(255,255,255,0.4);">Payments go to (blank = this agent's own wallet)</label>
            <input type="text" id="agentMgPayTo" value="${escapeHtml(bill.payTo || '')}" placeholder="X1 wallet address" style="${inStyle}">
            <div style="font-size:10.5px;color:#ffcc80;line-height:1.45;margin-top:4px;">It only answers while it is running: in this tab, or always-on (below). People pay with a plain XNT transfer after <code>/buy</code>; there is no escrow, refunds are your call. You and Ark members are never charged.</div>
        </div>
        <input type="text" id="agentMgListDesc" maxlength="600" placeholder="What does this agent do? (shown in the marketplace)" style="${inStyle};margin-top:8px;">
        <input type="text" id="agentMgListTags" maxlength="200" placeholder="Tags, comma-separated (e.g. trading, research)" style="${inStyle};margin-top:6px;">
        <div style="font-size:10.5px;color:rgba(255,255,255,0.45);margin-top:4px;">Memory, keys, wallet and conversations are never included. Listing is signed (Ed25519 + ML-DSA-65) and recorded on X1 (~0.004 XNT rent, once).</div>
        <div style="display:flex;gap:6px;margin-top:8px;">
            <button id="agentMgPublish" onclick="window.agentPublishListing(false)" style="${btnStyle}">List in the marketplace</button>
            <button id="agentMgUnpublish" onclick="window.agentPublishListing(true)" style="${btnStyle}">Withdraw listing</button>
        </div>`);

    html += section('RUN ALWAYS-ON <span style="color:rgba(255,255,255,0.4);font-size:10px;">— the actual fix for "can\'t trade in the browser effectively"</span>',
        `<div style="font-size:11px;color:rgba(255,255,255,0.6);line-height:1.5;margin-bottom:8px;">
            This browser agent stops the moment the tab closes — no scheduled trades, no DCA, nothing while
            you're away. The Node agent is the same agent (same seed → same identity, wallet, and memory),
            running as a real background process on your own machine${cfg.allowSigning ? ', with scheduling and the full toolbelt' : ''}.
            One button below builds the exact commands — no manual JSON editing, no reading docs.
        </div>
        ${!cfg.allowSigning ? `<div style="font-size:10.5px;color:#ffaa33;background:rgba(255,170,51,0.06);border:1px solid rgba(255,170,51,0.3);padding:6px 8px;margin-bottom:8px;line-height:1.5;">
            Wallet &amp; trading is currently OFF for this agent — the generated Node agent will start with NO
            scheduling, DCA, or trading tools at all (they're only registered when signing is enabled, since
            scheduling trades without the ability to trade is meaningless). Turn on "Enable wallet &amp; trading"
            in Settings above first if you want DCA/scheduling on the Node agent.
        </div>` : ''}
        <div style="font-size:11px;padding:6px 8px;margin-bottom:8px;display:flex;justify-content:space-between;align-items:center;gap:8px;border:1px solid ${cfg.disabled ? 'rgba(255,170,51,0.3)' : 'rgba(0,255,255,0.15)'};background:${cfg.disabled ? 'rgba(255,170,51,0.06)' : 'transparent'};">
            <span style="color:${cfg.disabled ? '#ffaa33' : 'rgba(255,255,255,0.6)'};">Browser auto-start: <b>${cfg.disabled ? 'OFF — will not reconnect from this browser' : 'ON'}</b></span>
            <button onclick="window.agentToggleAutoStart('${cfg.contactId}', ${cfg.disabled ? 'true' : 'false'})" style="${btnStyle}">${cfg.disabled ? 'Re-enable' : 'Disable (moving to Node)'}</button>
        </div>
        <div id="agentMgNodeScriptReveal" style="display:none;margin-bottom:8px;">
            <div style="font-size:10.5px;color:#ffaa33;background:rgba(255,170,51,0.06);border:1px solid rgba(255,170,51,0.3);padding:6px 8px;margin-bottom:6px;line-height:1.5;">
                A plain stop isn't enough — the browser agent restarts itself every time this app reconnects
                (page reload, network blip, etc.), silently stealing the connection back from the Node agent
                since the relay only holds one live connection per identity. Use "Disable" above first — that's
                the one that actually sticks. Needs Node.js + git installed.
            </div>
            <textarea id="agentMgNodeScriptText" readonly rows="10" style="width:100%;font-family:monospace;font-size:10px;background:#000;color:#00ff88;border:1px solid rgba(0,255,136,0.3);padding:8px;box-sizing:border-box;resize:vertical;" onclick="this.select()"></textarea>
            <div style="text-align:right;margin-top:5px;"><button onclick="window.agentCopyNodeScript()" style="${btnStyle}">Copy to clipboard</button></div>
        </div>
        <button onclick="window.agentNodeScript()" style="${btnStyle}">Generate setup command</button>`);

    html += section('SEED (danger zone)',
        `<div style="font-size:11px;color:rgba(255,255,255,0.6);line-height:1.5;margin-bottom:8px;">
            The seed IS the agent: identity, wallet, and memory key derive from it, and there is no rotation —
            anyone holding it controls the agent and its funds permanently. Export it only to back the agent up
            or to migrate it to the always-on Node runtime (same seed → same agent).
        </div>
        <div id="agentMgSeedReveal" style="display:none;font-family:monospace;font-size:10px;word-break:break-all;background:rgba(255,85,102,0.08);border:1px solid rgba(255,85,102,0.35);padding:8px;margin-bottom:8px;"></div>
        <button onclick="window.agentExportSeed()" style="${btnStyle}color:#ff5566;border-color:rgba(255,85,102,0.4);">Reveal seed</button>`);

    body.innerHTML = html;
    window.agentMgListModels(_agentManageId);

    // Async fills: wallet address + balance via the RPC privacy proxy.
    (async () => {
        try {
            await agent._wallet();
            const wEl = document.getElementById('agentMgWallet');
            if (wEl && agent.walletAddress) wEl.textContent = agent.walletAddress;
            const r = await fetch(`${API_BASE}/api/rpc`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'getBalance', params: [agent.walletAddress] }) });
            const d = await r.json();
            const bEl = document.getElementById('agentMgBalance');
            if (bEl) bEl.textContent = `${((d.result?.value ?? 0) / 1e9).toFixed(4)} XNT`;
        } catch { const bEl = document.getElementById('agentMgBalance'); if (bEl) bEl.textContent = 'unavailable'; }
    })();
}

window.agentPickAvatar = function () {
    document.getElementById('agentAvatarFileInput')?.click();
};
window.onAgentAvatarFileSelected = async function (input) {
    const file = input.files?.[0];
    input.value = '';
    if (!file || !_agentManageId) return;
    try {
        const dataUrl = await resizeAvatarFile(file, 128);
        if (!isValidAvatarDataUrl(dataUrl)) { showToast('Could not process that image — try a smaller/simpler one', 'error'); return; }
        await _getAgentManager().update(_agentManageId, { avatar: dataUrl });
        showToast('Agent picture saved', 'success');
        renderAgentManage();
        renderAgentsList();
    } catch (e) {
        showToast('Failed to set picture: ' + e.message, 'error');
    }
};
window.agentRemoveAvatar = async function () {
    if (!_agentManageId) return;
    await _getAgentManager().update(_agentManageId, { avatar: '' });
    renderAgentManage();
    renderAgentsList();
};

window.agentSaveSettings = async function () {
    try {
        await _getAgentManager().update(_agentManageId, {
            name: document.getElementById('agentMgName')?.value.trim(),
            character: document.getElementById('agentMgCharacter')?.value,
            provider: document.getElementById('agentMgProvider')?.value,
            model: document.getElementById('agentMgModel')?.value.trim(),
            baseUrl: document.getElementById('agentMgBaseUrl')?.value.trim(),
            apiKey: document.getElementById('agentMgApiKey')?.value.trim(),
            persona: document.getElementById('agentMgPersona')?.value.trim(),
            groupReplyMode: document.getElementById('agentMgGroupReply')?.value,
            allowSigning: !!document.getElementById('agentMgAllowSigning')?.checked,
            allowPublicDms: !!document.getElementById('agentMgAllowPublicDms')?.checked,
            maxXntPerTx: parseFloat(document.getElementById('agentMgMaxTx')?.value),
            useTools: (() => {
                const el = document.getElementById('agentMgUseTools'); if (!el) return undefined;
                const dflt = !(AGENT_PROVIDERS[document.getElementById('agentMgProvider')?.value] || {}).keyless;
                return el.checked === dflt ? null : el.checked;
            })(),
        });
        showToast('Agent settings saved', 'success');
        renderAgentManage();
        renderAgentsList();
    } catch (e) {
        showToast(e.message || 'Failed to save settings', 'error');
    }
};

window.agentGrantSpend = function () {
    const agent = _getAgentManager().peek(_agentManageId);
    if (!agent) return;
    try {
        agent.permissions.grant(state.pqIdentity?.contactIdB58, {
            contactId: document.getElementById('agentMgGrantId')?.value.trim(),
            perTxMax: parseFloat(document.getElementById('agentMgGrantPerTx')?.value),
            dailyMax: parseFloat(document.getElementById('agentMgGrantDaily')?.value),
        });
        showToast('Spending grant added', 'success');
        renderAgentManage();
    } catch (e) { showToast(e.message, 'error'); }
};
window.agentRevokeSpend = function (memberId) {
    const agent = _getAgentManager().peek(_agentManageId);
    if (!agent) return;
    try {
        agent.permissions.revoke(state.pqIdentity?.contactIdB58, memberId);
        showToast('Grant revoked', 'success');
        renderAgentManage();
    } catch (e) { showToast(e.message, 'error'); }
};

window.agentSavePolicy = function () {
    const agent = _getAgentManager().peek(_agentManageId);
    if (!agent) return;
    const v = (id) => document.getElementById(id)?.value.trim();
    try {
        const fields = {
            maxSlippageBps: v('agentMgPolSlip') || undefined,
            maxPriceImpactBps: v('agentMgPolImpact') || undefined,
            maxPositionPct: v('agentMgPolPos') || undefined,
            maxPerTxXnt: v('agentMgPolPerTx') || undefined,
            confirmAboveXnt: v('agentMgPolConfirm') || undefined,
            allowedMints: v('agentMgPolAllowed') ?? undefined,
            deniedMints: v('agentMgPolDenied') ?? undefined,
            rules: (document.getElementById('agentMgPolRules')?.value || '').split('\n').map((s) => s.trim()).filter(Boolean),
        };
        // Set first (canonicalises the fields), then attach the owner's detached
        // Ed25519 signature over the canonical JSON — a portable audit trail that
        // travels with the encrypted memory (incl. to a Node runtime).
        const p = agent.policy.set(state.pqIdentity?.contactIdB58, fields);
        if (p) {
            const sig = signRaw(state.pqIdentity.signPrivKey, new TextEncoder().encode(canonicalPolicyJson(p)));
            agent.policy.set(state.pqIdentity?.contactIdB58, { ownerSig: b64encode(sig) });
        }
        showToast('Policy saved & signed — enforced by the agent runtime', 'success');
        renderAgentManage();
    } catch (e) { showToast(e.message, 'error'); }
};
window.agentClearPolicy = function () {
    const agent = _getAgentManager().peek(_agentManageId);
    if (!agent) return;
    if (!confirm('Remove the trading policy? Only permission grants and global caps will apply.')) return;
    try {
        agent.policy.set(state.pqIdentity?.contactIdB58, { clear: true });
        showToast('Policy cleared', 'success');
        renderAgentManage();
    } catch (e) { showToast(e.message, 'error'); }
};

window.agentSnapshotNow = async function () {
    const agent = _getAgentManager().peek(_agentManageId);
    if (!agent) return;
    try {
        showToast('Snapshotting memory to IPFS…', 'info');
        await agent.snapshotMemory();
        try {
            await agent.anchorMemory({ force: true });
            showToast('Memory snapshotted & anchored on-chain ✓', 'success');
        } catch (e) {
            showToast('Snapshot on IPFS ✓ — anchor failed (fund the agent wallet): ' + e.message, 'warning');
        }
        renderAgentManage();
    } catch (e) { showToast('Snapshot failed: ' + e.message, 'error'); }
};

window.agentExportSeed = function () {
    const cfg = _getAgentManager().list().find((c) => c.contactId === _agentManageId);
    if (!cfg) return;
    if (!confirm('Reveal this agent\'s seed? Anyone who sees it controls the agent and its wallet permanently — there is no rotation. Continue?')) return;
    const el = document.getElementById('agentMgSeedReveal');
    if (!el) return;
    // b58 for human backup; the JSON line is a ready-made Node-runtime seed file
    // (agent/data/agent-seed.json) — same seed, same identity, same wallet there.
    const seedBytes = b64decode(cfg.seedB64);
    el.style.display = 'block';
    el.innerHTML = `<div style="margin-bottom:6px;"><b style="color:#ff6688;">Backup key (base58):</b><br>${escapeHtml(b58encode(seedBytes))}</div>
        <div><b style="color:#ff6688;">Node runtime seed file (save as data/agent-seed.json):</b><br>${escapeHtml(JSON.stringify({ seed: cfg.seedB64 }))}</div>`;
};

// Builds a copy-paste terminal command that stands up this exact agent (same seed →
// same identity/wallet/memory) as an always-on Node process — clones the repo, writes
// the seed + a prefilled config, installs deps, and runs it. Turns "read agent/README.md
// and hand-edit a JSON config" into "paste this, press enter."
function _buildNodeSetupScript(cfg) {
    const wsRelay = API_BASE.replace(/^http/, 'ws');
    // Bare-IP hosts in this project use a self-signed cert (see CLAUDE.md dev-relay notes);
    // a real domain (sslip.io or otherwise) is assumed to have a valid one. Best-effort —
    // the generated script's comment tells the user how to fix it if this guess is wrong.
    const looksInsecure = /^\d+\.\d+\.\d+\.\d+$/.test(location.hostname);
    const nodeConfig = {
        seedFile: 'data/agent-seed.json',
        relay: wsRelay,
        insecureTLS: looksInsecure,
        name: cfg.name,
        character: cfg.character,
        persona: cfg.persona || '',
        groupReplyMode: cfg.groupReplyMode || 'mention',
        owner: cfg.owner || '',
        // Carry the DM restriction across the migration. Omitting it silently reopened the
        // agent to public DMs on Node — the opposite of the browser default, and a direct
        // way for anyone holding the (public) contactId to burn the owner's LLM credits.
        allowPublicDms: !!cfg.allowPublicDms,
        // A listed agent keeps its price: without this, people who paid were refused after the move.
        ...(cfg.billing ? { billing: cfg.billing } : {}),
        llm: {
            provider: cfg.provider,
            apiKey: providerKey(cfg, cfg.provider), // never the key of a provider used earlier
            model: cfg.model || '',
            baseUrl: cfg.baseUrl || '',
            maxTokens: 700,
        },
        memory: { cacheFile: 'data/agent-memory.enc', maxTurns: 40, flushMs: 60000, useIPFS: true },
        tools: {
            x1: true,
            allowSigning: !!cfg.allowSigning,
            maxXntPerTx: Number(cfg.maxXntPerTx) > 0 ? Number(cfg.maxXntPerTx) : 1,
            allowCodeExec: false,
            execTimeoutMs: 15000,
            mcpServers: [],
        },
        verbose: false,
    };
    const seedFileLine = JSON.stringify({ seed: cfg.seedB64 });
    const configJson = JSON.stringify(nodeConfig, null, 2);
    return `mkdir -p xchat-node-agent && cd xchat-node-agent\n`
        + `git clone --depth 1 https://github.com/Commoneffort/xChat3.git . 2>/dev/null || git pull\n`
        + `mkdir -p data\n`
        + `cat > data/agent-seed.json <<'EOF'\n${seedFileLine}\nEOF\n`
        + `cat > agent/agent.config.json <<'EOF'\n${configJson}\nEOF\n`
        + `npm install\n`
        + `node agent/xchat-agent.js --config agent/agent.config.json`
        + (looksInsecure ? ' --insecure' : '')
        + `\n# If the relay uses a self-signed cert and this errors with a TLS failure, add --insecure to the line above.`;
}

window.agentNodeScript = function () {
    const cfg = _getAgentManager().list().find((c) => c.contactId === _agentManageId);
    if (!cfg) return;
    if (!confirm('This generates a setup command containing this agent\'s seed and LLM API key. Anyone who sees it controls the agent, its wallet, and your API key. Continue?')) return;
    const el = document.getElementById('agentMgNodeScriptReveal');
    const ta = document.getElementById('agentMgNodeScriptText');
    if (!el || !ta) return;
    ta.value = _buildNodeSetupScript(cfg);
    el.style.display = 'block';
};

window.agentCopyNodeScript = function () {
    const ta = document.getElementById('agentMgNodeScriptText');
    if (!ta || !ta.value) return;
    ta.select();
    navigator.clipboard?.writeText(ta.value).then(
        () => showToast('Setup command copied — paste it in a terminal', 'success'),
        () => showToast('Copy failed — select the text manually', 'error')
    );
};

// ── Guided agent creation ────────────────────────────────────────────────────
// Replaces the one-shot modal. Most people creating their first agent don't know
// what a "provider" is, that a public contactId means anyone can spend their
// credits, or that a browser agent dies with the tab — so each of those gets its
// own step with the consequence stated plainly rather than a dense form.
const _wiz = { step: 0, character: '', provider: '', dms: false, wallet: false };
const WIZ_STEPS = 5;

window.agentWizardOpen = function () {
    Object.assign(_wiz, { step: 0, character: '', provider: '', dms: false, wallet: false, fromTemplate: null, providerTouched: false });
    _agentsPage('create');
    ['wizName', 'wizApiKey', 'wizBaseUrl', 'wizMaxXnt', 'wizModel'].forEach((id) => {
        const el = document.getElementById(id); if (el) el.value = '';
    });
    _wizRenderCharacters();
    _wizRenderProviders();
    _wizShow(0);
    window.agentWizardProviderChange();
    // A model already on this computer is the free, private choice: preselect it. One that
    // is running but blocking this site counts too, since the card then shows the one fix.
    // Only when the browser already allows local access: otherwise this would pop Chrome's
    // permission question at someone about to pick a cloud model. Picking a local provider
    // asks instead.
    _localNetworkPermission().then((perm) => (perm === 'granted' || perm === 'unknown')
        ? Promise.all(['ollama', 'lmstudio', 'llamacpp'].map(async (k) => [k, await probeLocalRuntime(k).catch(() => ({ state: 'down' }))]))
        : [])
        .then((res) => {
            const pick = res.find(([, r]) => r.state === 'ok' && r.models?.length) || res.find(([, r]) => r.state === 'ok')
                || res.find(([, r]) => r.state === 'blocked');
            const sel = document.getElementById('wizProvider');
            if (!pick || !sel || _wiz.step > 2 || _wiz.providerTouched) return;
            sel.value = pick[0];
            window.agentWizardProviderChange();
        }).catch(() => {});
};
window.agentWizardCancel = () => window.agentsMine();   // stops the local-model checks too

function _wizShow(n) {
    _wiz.step = n;
    document.querySelectorAll('#agentWizard .wiz-step').forEach((el) => {
        el.classList.toggle('active', Number(el.dataset.step) === n);
    });
    const prog = document.getElementById('wizProgress');
    if (prog) {
        prog.innerHTML = Array.from({ length: WIZ_STEPS }, (_, i) =>
            `<div class="wiz-dot ${i < n ? 'done' : i === n ? 'current' : ''}"></div>`).join('');
    }
    if (n === WIZ_STEPS - 1) _wizRenderReview();
    if (n === 2) _localSetup.wiz?.run();   // the setup card only checks while it is on screen
    window.agentWizardValidate();
}
window.agentWizardBack = () => _wizShow(Math.max(0, _wiz.step - 1));
window.agentWizardNext = () => _wizShow(Math.min(WIZ_STEPS - 1, _wiz.step + 1));

function _wizRenderCharacters() {
    const box = document.getElementById('wizCharacters'); if (!box) return;
    box.innerHTML = Object.entries(AGENT_CHARACTERS || {}).map(([k, c]) =>
        `<div class="wiz-card" data-ch="${escapeHtml(k)}" onclick="window.agentWizardPickCharacter('${escapeHtml(k)}')">
           <div class="wiz-card-t">${escapeHtml(c.label || k)}</div>
           <div class="wiz-card-d">${escapeHtml(String(c.voice || '').split('.')[0])}</div>
         </div>`).join('');
}
window.agentWizardPickCharacter = function (k) {
    _wiz.character = k;
    document.querySelectorAll('#wizCharacters .wiz-card').forEach((el) =>
        el.classList.toggle('sel', el.dataset.ch === k));
    window.agentWizardValidate();
};

function _wizRenderProviders() {
    const sel = document.getElementById('wizProvider'); if (!sel) return;
    const opt = ([k, p]) => `<option value="${escapeHtml(k)}">${escapeHtml(p.label || k)}</option>`;
    const all = Object.entries(AGENT_PROVIDERS || {});
    sel.innerHTML = `<optgroup label="Cloud: needs an API key">${all.filter(([, p]) => !p.keyless).map(opt).join('')}</optgroup>`
        + `<optgroup label="Free: runs on your computer (one-time setup)">${all.filter(([, p]) => p.keyless).map(opt).join('')}</optgroup>`;
    _wiz.provider = sel.value;
    _renderModelMenu('wiz');
}
window.agentWizardProviderChange = function (byUser = false) {
    if (byUser) _wiz.providerTouched = true;
    _wiz.provider = document.getElementById('wizProvider')?.value || '';
    const prov = (AGENT_PROVIDERS || {})[_wiz.provider] || {};
    const key = document.getElementById('wizApiKey');
    _keyFollowsProvider(key, _wiz.provider);
    if (key) { key.style.display = prov.keyless ? 'none' : ''; key.placeholder = `${(prov.label || 'Provider').replace(/ \(.*/, '')} API key`; }
    const hint = document.getElementById('wizLocalHint');
    if (hint) hint.style.display = 'none';
    _renderModelMenu('wiz');
    window.agentWizardLoadModels();
    window.agentWizardValidate();
};

// ── Model menu: every provider as a collapsible section listing all its models ──────
// The provider <select> and model <select> stay as the state the save paths read; the menu
// drives them. A provider's section shows its known models until a key (or a running local
// runtime) lets us list what the account actually serves.
const _MODEL_MENU = {
    wiz:     { prov: 'wizProvider',     change: () => window.agentWizardProviderChange(true) },
    agentMg: { prov: 'agentMgProvider', change: () => window.agentMgListModels(_agentManageId, true) },
    code:    { prov: 'codeProvider',    change: () => window.codeProviderChange() },
};
const _liveModels = {};      // provider → models the endpoint itself listed
const _menuWanted = {};      // prefix → model picked in the menu, applied once the list loads
function _modelMenuHtml(prefix) { return `<div class="model-menu" id="${prefix}ModelMenu"></div>`; }
function _renderModelMenu(prefix) {
    const box = document.getElementById(prefix + 'ModelMenu'); if (!box) return;
    const cur = document.getElementById(_MODEL_MENU[prefix].prov)?.value || '';
    const sel = document.getElementById(prefix + 'ModelSel');
    const curModel = sel?.value === '__other' ? (document.getElementById(prefix + 'Model')?.value || '') : (sel?.value || '');
    const open = new Set([...box.querySelectorAll('details[open]')].map((d) => d.dataset.p));
    const section = ([k, p]) => {
        const live = _liveModels[k];
        const models = live || p.models || (p.model ? [p.model] : []);
        const tag = p.keyless ? 'free · on your computer' : live ? `${models.length} on your account` : 'needs a key';
        const items = models.map((m) => `<button type="button" class="mm-model${k === cur && m === curModel ? ' sel' : ''}" data-p="${escapeHtml(k)}" data-m="${escapeHtml(m)}" onclick="window._modelMenuPick('${prefix}', this.dataset.p, this.dataset.m)">${escapeHtml(m)}</button>`).join('');
        const empty = p.keyless && !live ? `<div class="mm-empty">Pick this to find the models installed on your computer.</div>` : '';
        return `<details class="mm-prov${k === cur ? ' cur' : ''}" data-p="${escapeHtml(k)}"${k === cur || open.has(k) ? ' open' : ''}>
            <summary><span>${escapeHtml((p.label || k).replace(/ \((local, free|key[^)]*)\)/, ''))}</span><span class="mm-tag">${escapeHtml(tag)}</span></summary>
            <div class="mm-list">${items}${empty}<button type="button" class="mm-model mm-other" data-p="${escapeHtml(k)}" onclick="window._modelMenuPick('${prefix}', this.dataset.p, '__other')">${p.keyless && !live ? 'Use ' + escapeHtml((p.label || k).replace(/ \(.*/, '')) : 'Other model…'}</button></div>
        </details>`;
    };
    const all = Object.entries(AGENT_PROVIDERS || {});
    box.innerHTML = `<div class="mm-group">Free — runs on your computer</div>${all.filter(([, p]) => p.keyless).map(section).join('')}
        <div class="mm-group">Cloud — your own API key</div>${all.filter(([, p]) => !p.keyless).map(section).join('')}`;
}
window._modelMenuPick = function (prefix, provider, model) {
    const cfg = _MODEL_MENU[prefix]; const provSel = document.getElementById(cfg.prov);
    if (!provSel) return;
    if (provSel.value !== provider) {
        provSel.value = provider;
        if (model !== '__other') _menuWanted[prefix] = model;
        cfg.change();               // reloads the list for that provider, then applies _menuWanted
    } else {
        const sel = document.getElementById(prefix + 'ModelSel');
        if (sel && model !== '__other' && ![...sel.options].some((o) => o.value === model)) sel.insertAdjacentHTML('afterbegin', `<option value="${escapeHtml(model)}">${escapeHtml(model)}</option>`);
        if (sel) sel.value = model;
        window._modelSelChanged(prefix);
    }
    if (model === '__other') setTimeout(() => { const s2 = document.getElementById(prefix + 'ModelSel'); if (s2) { s2.value = '__other'; window._modelSelChanged(prefix); } }, 0);
    _renderModelMenu(prefix);
    if (prefix === 'wiz') window.agentWizardValidate(); else if (prefix === 'code') _codePicked(provider, model);
};

// ── Model picker (wizard + Manage) ─────────────────────────────────────────────
// A real <select> filled from what the provider serves, with "Other" for a typed name.
// The chosen name always ends up in <prefix>Model, which is what the save paths read.
function _modelPickerHtml(prefix, current, style = '') {
    return `<select id="${prefix}ModelSel" style="${style}" onchange="window._modelSelChanged('${prefix}')">
            <option value="${escapeHtml(current)}">${escapeHtml(current || 'Loading models…')}</option></select>
        <input type="text" id="${prefix}Model" value="${escapeHtml(current)}" placeholder="Type the model name" autocomplete="off" style="${style};display:none;margin-top:6px;">
        <div id="${prefix}ModelNote" style="font-size:10.5px;color:rgba(255,255,255,0.45);margin-top:4px;line-height:1.45;"></div>`;
}
window._modelSelChanged = function (prefix) {
    const sel = document.getElementById(prefix + 'ModelSel');
    const inp = document.getElementById(prefix + 'Model');
    if (!sel || !inp) return;
    const other = sel.value === '__other';
    inp.style.display = other ? '' : 'none';
    if (other) { inp.value = ''; inp.focus(); } else inp.value = sel.value;
    _renderModelMenu(prefix);
};
let _modelPickerTimer = null;
window._modelPickerDebounce = function (fn) { clearTimeout(_modelPickerTimer); _modelPickerTimer = setTimeout(fn, 600); };

/** Fill a picker. Returns { ok, error }. A provider that can't be listed yet (no key) still
 *  shows its known models, so nobody has to type a model id from memory. */
async function _fillModelPicker(prefix, { provider, baseUrl, apiKey, current }) {
    const sel = document.getElementById(prefix + 'ModelSel');
    const note = document.getElementById(prefix + 'ModelNote');
    const prov = (AGENT_PROVIDERS || {})[provider] || {};
    if (!sel) return { ok: false };
    const name = (prov.label || provider).replace(/ \(.*/, '');
    let models = [], error = '', live = false;
    if (!prov.keyless && !apiKey && !baseUrl && prov.type !== 'anthropic') {
        models = prov.model ? [prov.model] : [];
        if (note) note.textContent = `Enter your ${name} API key above to see every model it offers.`;
    } else {
        sel.innerHTML = '<option>Loading models…</option>';
        try {
            models = await listProviderModels({ provider, baseUrl, apiKey });
            live = !!apiKey || prov.keyless || !!baseUrl;
            if (live && models.length) _liveModels[provider] = models.slice();
            if (note) note.textContent = models.length
                ? (live ? `${models.length} model${models.length === 1 ? '' : 's'} from ${name}.` : `Current ${name} models. Enter your key to load your account's full list.`)
                : (prov.keyless ? `${name} is running but has no models yet${provider === 'ollama' ? ' — download one first, e.g. ollama pull qwen2.5:7b' : ''}.` : `${name} listed no models.`);
        } catch (e) {
            error = e.message;
            models = prov.models ? prov.models.slice() : (prov.model ? [prov.model] : []);
            if (note) note.textContent = prov.keyless ? '' : `Couldn't load the list (${error}). Showing the usual choices.`;
        }
    }
    if (_menuWanted[prefix]) { current = _menuWanted[prefix]; delete _menuWanted[prefix]; }
    // A reload for the same provider (e.g. the key was just typed) keeps what was picked.
    else if (!current && sel.dataset.provider === provider) current = document.getElementById(prefix + 'Model')?.value.trim() || '';
    sel.dataset.provider = provider;
    const pick = current && models.includes(current) ? current
        : current ? current
        : (prov.model && models.includes(prov.model) ? prov.model : models[0] || '');
    const all = pick && !models.includes(pick) ? [pick, ...models] : models;
    sel.innerHTML = all.map((m) => `<option value="${escapeHtml(m)}"${m === pick ? ' selected' : ''}>${escapeHtml(m)}</option>`).join('')
        + '<option value="__other">Other — type a model name…</option>';
    if (!all.length) sel.value = '__other';
    window._modelSelChanged(prefix);
    return { ok: !error, error, models };
}

/** Wizard: fill the model list for the chosen provider. For local runtimes this is also the
 *  reachability check, so the hint says exactly what to fix. */
window.agentWizardLoadModels = async function () {
    const prov = (AGENT_PROVIDERS || {})[_wiz.provider] || {};
    const baseUrl = document.getElementById('wizBaseUrl')?.value.trim() || '';
    const apiKey = document.getElementById('wizApiKey')?.value.trim() || '';
    const hint = document.getElementById('wizLocalHint');
    const current = document.getElementById('wizModelSel')?.value === '__other' ? (document.getElementById('wizModel')?.value.trim() || '') : '';
    if (!prov.keyless) {
        stopLocalSetup('wiz');
        if (hint) { hint.style.display = 'none'; hint.className = 'wiz-hint'; }
        await _fillModelPicker('wiz', { provider: _wiz.provider, baseUrl, apiKey, current });
        return;
    }
    // Local runtime: the card checks it, explains the setup for this OS, and fills the model
    // list the moment it connects.
    const provider = _wiz.provider;
    if (hint) hint.className = '';
    startLocalSetup('wiz', 'wizLocalHint', provider, baseUrl, () => {
        if (_wiz.provider === provider) _fillModelPicker('wiz', { provider, baseUrl, apiKey: '', current: '' });
    });
    await _fillModelPicker('wiz', { provider, baseUrl, apiKey: '', current });
};

window.agentMgListModels = async function (contactId, providerChanged = false) {
    const agent = _getAgentManager().peek(contactId);
    const cfg = agent?.config; if (!cfg) return;
    const provider = document.getElementById('agentMgProvider')?.value || cfg.provider;
    const baseUrl = document.getElementById('agentMgBaseUrl')?.value.trim() || (provider === cfg.provider ? cfg.baseUrl : '');
    _keyFollowsProvider(document.getElementById('agentMgApiKey'), provider);
    const typedKey = document.getElementById('agentMgApiKey')?.value.trim();
    const apiKey = typedKey || (provider === (cfg.keyProvider || cfg.provider) ? cfg.apiKey : '');
    const current = providerChanged ? '' : (document.getElementById('agentMgModel')?.value.trim() || cfg.model || '');
    if (!(AGENT_PROVIDERS[provider] || {}).keyless) {
        stopLocalSetup('agentMg');
        const m = document.getElementById('agentMgLocalSetup'); if (m) m.style.display = 'none';
        await _fillModelPicker('agentMg', { provider, baseUrl, apiKey, current });
        return;
    }
    // Local runtime: same setup card as the wizard. Once connected, flag a configured model
    // that isn't downloaded — that is a silent agent too.
    const refill = async () => {
        const r = await _fillModelPicker('agentMg', { provider, baseUrl, apiKey: '', current });
        const note = document.getElementById('agentMgModelNote');
        if (r.ok && current && r.models?.length && !r.models.includes(current) && note) {
            note.innerHTML = `<span style="color:#ffcc80;">This agent is set to <b>${escapeHtml(current)}</b>, which isn't downloaded. Pick one from the list and Save, or download it first.</span>`;
        }
    };
    startLocalSetup('agentMg', 'agentMgLocalSetup', provider, baseUrl, refill);
    await refill();
};

window.agentWizardToggle = function (which) {
    _wiz[which] = !_wiz[which];
    const el = document.getElementById(which === 'dms' ? 'wizCardDms' : 'wizCardWallet');
    el?.classList.toggle('sel', _wiz[which]);
    const cap = document.getElementById('wizMaxXnt');
    if (cap) cap.style.display = _wiz.wallet ? 'block' : 'none';
};

window.agentWizardValidate = function () {
    const name = document.getElementById('wizName')?.value.trim();
    const key  = document.getElementById('wizApiKey')?.value.trim();
    const base = document.getElementById('wizBaseUrl')?.value.trim();
    const set = (id, ok) => { const b = document.getElementById(id); if (b) b.disabled = !ok; };
    set('wizNext0', !!name);
    set('wizNext1', !!_wiz.character);
    // A local endpoint needs no key — that's the whole point of self-hosting.
    set('wizNext2', !!(key || base || (AGENT_PROVIDERS || {})[_wiz.provider]?.keyless));
};

function _wizRenderReview() {
    const box = document.getElementById('wizReview'); if (!box) return;
    const row = (k, v) => `<div class="wiz-row"><span>${escapeHtml(k)}</span><span>${escapeHtml(String(v))}</span></div>`;
    const prov = (AGENT_PROVIDERS || {})[_wiz.provider];
    const ch = (AGENT_CHARACTERS || {})[_wiz.character];
    box.innerHTML =
        row('Name', document.getElementById('wizName')?.value.trim() || '—')
      + row('Personality', ch?.label || _wiz.character || '—')
      + row('Model', `${(prov?.label || _wiz.provider || '—').replace(/ \(.*/, '')} · ${document.getElementById('wizModel')?.value.trim() || prov?.model || 'default'}`)
      + (prov?.keyless && _localSetup.wiz?.probe?.state !== 'ok'
          ? row('Connection', 'Not connected yet: it will answer once the model is running (Back for setup steps)') : '')
      + row('Public DMs', _wiz.dms ? 'Anyone can DM' : 'Owner only')
      + row('Wallet & trading', _wiz.wallet ? 'Enabled' : 'Disabled')
      + row('Identity', 'ML-KEM-768 + ML-DSA-65, anchored on X1');
}

window.agentWizardSubmit = async function () {
    const btn = document.getElementById('wizCreate');
    const name = document.getElementById('wizName')?.value.trim();
    if (!name) { _wizShow(0); return; }
    if (btn) { btn.disabled = true; btn.textContent = 'Creating…'; }
    // A published template is a stranger's text that becomes this agent's standing
    // directives — and the agent obeys directives with the OWNER's authority. Start such an
    // agent with its wallet off, so nothing in it can move funds until the owner has read
    // its directives in Manage and turned the wallet on deliberately.
    const thirdParty = !!(_wiz.fromTemplate && !_wiz.fromBuiltIn);
    const signing = _wiz.wallet && !thirdParty;
    try {
        const { config } = await _getAgentManager().create({
            name,
            character: _wiz.character,
            provider: _wiz.provider,
            apiKey: document.getElementById('wizApiKey')?.value.trim() || '',
            baseUrl: document.getElementById('wizBaseUrl')?.value.trim() || '',
            model: document.getElementById('wizModel')?.value.trim() || '',
            allowSigning: signing,
            allowPublicDms: _wiz.dms,
            maxXntPerTx: Number(document.getElementById('wizMaxXnt')?.value) || 1,
        });
        await window._agentApplyTemplateAfterCreate?.(config.contactId);
        showToast(`${config.name} is online`, 'success');
        if (thirdParty && _wiz.wallet) showToast('Wallet & trading were left off because this agent came from someone else\'s template. Read its directives in Manage, then turn the wallet on there.', 'info', 10000);
        window.agentsMine();
    } catch (e) {
        showToast('Could not create agent: ' + e.message, 'error');
    } finally {
        if (btn) { btn.disabled = false; btn.textContent = 'Create Agent'; }
    }
};


// ── Agent marketplace (Agents modal) ────────────────────────────────────────────
let _marketCache = [];
function _paidInvoices() {
    try { return new Set(JSON.parse(localStorage.getItem('xchat-paid-invoices') || '[]')); } catch { return new Set(); }
}
function _markInvoicePaid(id) {
    const s = _paidInvoices(); s.add(String(id));
    try { localStorage.setItem('xchat-paid-invoices', JSON.stringify([...s].slice(-200))); } catch {}
}
function _priceText(l) {
    if (l.kind !== 'hosted') return 'Free template';
    const per = Number(l.price?.perMessageXnt || 0), free = l.price?.freePerDay || 0;
    if (!per) return 'Free';
    return `${l.price.perMessageXnt} XNT / message${free ? ` · ${free} free a day` : ''}`;
}

// ── The coding agent ────────────────────────────────────────────────────────────
// Ships with the app (no on-chain check). It writes, reviews and explains code in chat; running commands or editing files needs the always-on agent with OpenCode.
// One general coding agent: debugging, reviews, X1/Solana, frontend and shell are all part of
// the same job, and splitting them only made people choose before they could start.
// The file-path convention below is what the Files panel reads to build the project tree.
const CODE_PROJECT_RULE = 'When the user asks for a new, separate project (another game, another app), put all its files in a new folder of its own, for example `snake/index.html`, and keep it self-contained. '
    + 'The user has Download .zip, Preview and Publish buttons for each project in the Files panel beside this chat: point them there when they want a zip or to run a page, and never write a packaging script for it. ';
const CODE_AGENT = { starter: true, kind: 'template', name: 'Coder', tags: ['code'], models: [],
    description: 'Builds, debugs and reviews code in any language, and keeps the files it writes as a project.',
    template: { character: 'professional', knowledge: [],
        persona: 'You are a senior software engineer pairing with the user. You build features, debug errors, review code, write shell/DevOps steps, web frontends and X1/Solana (Anchor, web3.js) programs. '
            + 'Ask at most one or two questions, and only when the goal is genuinely ambiguous; otherwise build. '
            + 'FILES: every file you write goes in its own fenced code block with a language tag, and the line directly above the block is the file path in backticks, for example `src/main.py`. '
            + 'Always write the COMPLETE file, never a partial one: the user\'s project keeps the latest version of each path, so a partial file would replace the full one. '
            + 'Use the same path again when you change a file. Use relative paths only. '
            + CODE_PROJECT_RULE
            + 'After the files, say briefly how to run it and what to check. When debugging, state the cause before the fix. When reviewing, list problems most serious first. '
            + 'On X1: RPC https://rpc.mainnet.x1.xyz, fees are charged per reserved compute unit (always set a compute-unit limit), and the associated token program is ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL.',
        directives: ['Never leave placeholders like "rest of the code here": write the whole file.',
            'Point out security problems in the code you are given or write; escape untrusted input.',
            'Never ask for or handle private keys or seed phrases; use placeholders like ~/.config/solana/id.json.',
            'Warn before any command that deletes data, changes permissions broadly or exposes a service.'] } };

function _codeAgentKey() { return 'xchat-code-agent-' + (state.pqIdentity?.contactIdB58 || ''); }
function _codeAgentId() {
    try {
        const id = localStorage.getItem(_codeAgentKey());
        return id && (_getAgentManager().list() || []).some((a) => a.contactId === id) ? id : null;
    } catch (_) { return null; }
}
// ── Code: chat with the coding agent, in separate sessions ───────────────────────
// The Code icon opens a clean chat. The model is picked under the message box and can change
// between messages. One coding agent (one identity) serves every session: an identity per
// session would need an on-chain sign-up each time. What separates them is a session tag
// inside the encrypted message, which the agent uses to keep a memory per session, and which
// we store on each message. Messages from before sessions existed have no tag: 'main'.
let _codeOn = false;          // the main area is showing Code
let _codeSid = 'main';        // the session on screen
let _codePick = null;         // { provider, model } for the session on screen
let _codeSettingUp = false;   // creating the agent for the first message
const _codeKeys = {};         // provider → key typed before the agent exists; memory only
const _codeBusy = new Map();  // session → { n: answers still to come, at: last sign of life }
const _codeUnread = new Set();

/** The coding agent's chat. Cheap (one localStorage read): runs on every render. */
function _isCodeChat(address) {
    try { return !!address && !!state.pqIdentity && localStorage.getItem(_codeAgentKey()) === address; } catch { return false; }
}
const _sessionOf = (m) => m.session || 'main';
/** A conversation's messages as shown: for the coding agent, only the open session's. */
function _shownMessages(address) {
    const all = state.messages.get(address) || [];
    return _isCodeChat(address) ? all.filter((m) => _sessionOf(m) === _codeSid) : all;
}
function _codeSessions() {
    const by = new Map();
    for (const m of state.messages.get(_codeAgentId()) || []) {
        const id = _sessionOf(m), s = by.get(id) || { id, title: '', at: 0 };
        s.at = Math.max(s.at, m.timestamp || 0);
        if (!s.title && m.direction === 'sent') s.title = String(getMessagePreview(m.content) || '').replace(/\s+/g, ' ').trim().slice(0, 60);
        by.set(id, s);
    }
    return [...by.values()].sort((a, b) => b.at - a.at);
}
const _codeNewId = () => Array.from(crypto.getRandomValues(new Uint8Array(10)), (b) => (b % 36).toString(36)).join('');

// Which model each session uses. Not secret, but kept in the encrypted store like the rest.
const _codePicksKey = () => `xchat-code-picks-${state.wallet}`;
function _codePickFor(sid) {
    const saved = state.pqIdentity ? lsGet(_codePicksKey(), {}) : {};
    const cfg = _codeConfig();
    const p = saved[sid] || saved.last || (cfg ? { provider: cfg.provider, model: cfg.model } : null);
    return p && Object.hasOwn(AGENT_PROVIDERS, p.provider) ? { provider: p.provider, model: String(p.model || AGENT_PROVIDERS[p.provider].model || '') } : null;
}
function _codeSavePick() {
    if (!state.pqIdentity || !_codePick?.model) return;
    const live = new Set([..._codeSessions().map((s) => s.id), _codeSid]);
    const saved = Object.fromEntries(Object.entries(lsGet(_codePicksKey(), {})).filter(([k]) => live.has(k)));
    lsSet(_codePicksKey(), { ...saved, [_codeSid]: _codePick, last: _codePick });
}
function _codeConfig() {
    const id = state.pqIdentity ? _codeAgentId() : null;
    return id ? _getAgentManager().list().find((a) => a.contactId === id) || null : null;
}
function _codeHasKey(provider) {
    return !!((AGENT_PROVIDERS[provider] || {}).keyless || _codeKeys[provider] || providerKey(_codeConfig(), provider));
}

window.openCodeWorkspace = function () {
    const panel = document.getElementById('codePanel');
    const mobile = window.innerWidth <= 768;
    // Already here with the sessions hidden: the icon brings them back.
    if (_codeOn && !_agentsViewOpen() && panel?.classList.contains('collapsed')) { window.openLeftPanel('codePanel'); return; }
    window.closeAgentsView();
    _codeOpen(null);
    window.openLeftPanel?.(mobile ? null : 'codePanel');
};
/** Show a session, or a clean one when sid is null. */
function _codeOpen(sid) {
    const id = state.pqIdentity ? _codeAgentId() : null;
    const switching = !_codeOn || sid !== _codeSid;
    if (switching) { _codeClosePop(); _apOpenFile = null; _apExpanded = new Set(); }
    _codeSid = sid || _codeNewId();
    _codeUnread.delete(_codeSid);
    _codePick = _codePickFor(_codeSid) || _codePick;
    _codeOn = true;
    if (id && state.contacts.has(id)) window.selectChat(id);
    else _codeShowUnstarted();
}
/** No agent yet (or signed out): the same screen, without a conversation behind it. */
function _codeShowUnstarted() {
    state.activeChat = null;
    updateAgentPanelForChat(null);
    document.getElementById('noChat')?.classList.add('hidden');
    document.getElementById('chatView')?.classList.remove('hidden');
    updateContactsList();
    renderMessages();
    _codeSyncBar();
    const inp = document.getElementById('messageInput');
    if (inp) { inp.disabled = false; if (state.pqIdentity) inp.focus(); }
}
/** Called by selectChat: this is, or isn't, the coding agent's chat. */
function _codeOnSelect(address) {
    if (_isCodeChat(address)) {
        if (!_codeOn) {   // opened from the contact list: carry on with the latest session
            _codeSid = _codeSessions()[0]?.id || _codeNewId();
            _codeUnread.delete(_codeSid);
            _codePick = _codePickFor(_codeSid);
        }
        _codeOn = true;
    } else _codeLeave();
}
function _codeLeave() {
    if (!_codeOn) return;
    _codeOn = false;
    _codeClosePop();
    const inp = document.getElementById('messageInput'); if (inp) inp.placeholder = 'Type a message...';
    _codeSyncBar();
    if (!state.activeChat) {
        document.getElementById('noChat')?.classList.remove('hidden');
        document.getElementById('chatView')?.classList.add('hidden');
    }
}
/** Logout: nothing typed or picked may carry over to the next account. */
function _codeReset() {
    _codeLeave();
    for (const k of Object.keys(_codeKeys)) delete _codeKeys[k];
    const key = document.getElementById('codeApiKey'); if (key) key.value = '';
    _codeBusy.clear(); _codeUnread.clear();
    _codeSid = 'main'; _codePick = null;
    window.closeAgentsView();
    window.openLeftPanel?.(null);
}
window.codeNewSession = function () {
    _codeOpen(null);
    if (window.innerWidth <= 768) window.openLeftPanel(null);
};
window.codeOpenSession = function (sid) {
    _codeOpen(sid);
    if (window.innerWidth <= 768) window.openLeftPanel(null);
};
window.codeToggleSessions = function () {
    window.openLeftPanel(document.getElementById('codePanel')?.classList.contains('collapsed') ? 'codePanel' : null);
};
window.codeAgentSettings = function () { const id = _codeAgentId(); if (id) window.agentManage(id); };
window.codeDeleteSession = function (sid) {
    const id = _codeAgentId(); if (!id) return;
    if (!confirm('Delete this session?\n\nIts messages and files are removed from this device, and the agent forgets it. Encrypted backups already made are not deleted.')) return;
    const gone = (m) => _sessionOf(m) === sid;
    const msgs = state.messages.get(id) || [];
    archiveBeforeRemoval(id, msgs, gone);
    state.messages.set(id, msgs.filter((m) => !gone(m)));
    persistMessages(id);
    _getAgentManager().peek(id)?.forgetSession(state.pqIdentity.contactIdB58, sid);
    _codeBusy.delete(sid); _codeUnread.delete(sid);
    if (sid === _codeSid) _codeOpen(_codeSessions()[0]?.id || null);
    else _renderCodeSessions();
};

function _renderCodeSessions() {
    const box = document.getElementById('codeSessions'); if (!box) return;
    const list = state.pqIdentity ? _codeSessions() : [];
    document.getElementById('codeNewBtn')?.classList.toggle('active', _codeOn && !list.some((s) => s.id === _codeSid));
    document.getElementById('codeAgentSettings')?.classList.toggle('hidden', !state.pqIdentity || !_codeAgentId());
    box.innerHTML = list.map((s) => `<div class="code-session${_codeOn && s.id === _codeSid ? ' active' : ''}">
            <button type="button" class="code-session-open" data-sid="${escapeHtml(s.id)}" onclick="window.codeOpenSession(this.dataset.sid)">
                <span class="code-session-t">${_codeUnread.has(s.id) ? '<i class="code-dot"></i>' : ''}${escapeHtml(s.title || 'Untitled session')}</span>
                <span class="code-session-d">${_codeIsBusy(s.id) ? 'Working…' : escapeHtml(formatTime(s.at))}</span>
            </button>
            <button type="button" class="code-session-x" data-sid="${escapeHtml(s.id)}" onclick="window.codeDeleteSession(this.dataset.sid)" aria-label="Delete session" data-tooltip="Delete session">✕</button>
        </div>`).join('') || '<div class="side-empty">Your sessions will be listed here.</div>';
}

// ── Working indicator ──
// The agent sends a typing signal every 10 s while its model works. Silence for 45 s means
// it stopped (tab closed, connection lost), so the indicator goes away instead of lying.
const CODE_BUSY_MS = 45000;
function _codeIsBusy(sid) { return Date.now() - (_codeBusy.get(sid)?.at || 0) < CODE_BUSY_MS; }
/** change: +1 a message went out, -1 an answer came (or sending failed), 0 still working. */
function _codeSetBusy(sid, change) {
    const n = (_codeIsBusy(sid) ? _codeBusy.get(sid).n : 0) + change;
    if (n <= 0) { _codeBusy.delete(sid); return; }
    _codeBusy.set(sid, { n, at: Date.now() });
    setTimeout(() => { if (_codeBusy.has(sid) && !_codeIsBusy(sid)) { _codeBusy.delete(sid); _codeRefresh(); } }, CODE_BUSY_MS + 200);
}
function _codeRefresh() { if (_codeOn) renderMessages(); else _renderCodeSessions(); }
/** Every message stored for the coding agent, sent or received, passes here. */
function _codeOnMessage(message) {
    const sid = _sessionOf(message);
    if (message.direction === 'received') {
        _codeSetBusy(sid, -1);
        if (!_codeOn || sid !== _codeSid) _codeUnread.add(sid);
        // First files of a session: bring the Files panel in, unless it was closed by hand.
        else if (window.innerWidth > 768 && !_agentsViewOpen() && lsGet('xchat-agent-panel-open', true) !== false && _projectFiles(_codeAgentId()).size) window.toggleAgentPanel(true);
    }
    _renderCodeSessions();
}
function _codeEmptyHtml() {
    return `<div class="code-empty">
        <h2>${_codeSettingUp ? 'Setting up your coding agent…' : 'What should we build?'}</h2>
        <p>${_codeSettingUp ? 'It gets its own encrypted identity. This happens once and can take up to a minute.'
            : 'It writes, debugs and reviews code in any language. The files it writes appear beside this chat, ready to preview, download or publish.'}</p>
        <p class="code-empty-note">It can’t run commands or edit files on your computer. The model’s provider sees what you send; a local model keeps everything here.</p>
    </div>`;
}

// ── Model picker under the message box ──
function _codeProviderName(provider) { return String(AGENT_PROVIDERS[provider]?.label || provider).replace(/ \(.*/, ''); }
function _codeSyncBar() {
    document.getElementById('codeBar')?.classList.toggle('hidden', !_codeOn);
    const inp = document.getElementById('messageInput');
    if (inp && _codeOn) inp.placeholder = 'Describe a task…';
    const label = document.getElementById('codeModelLabel');
    if (label) label.textContent = _codePick?.model ? `${_codePick.model} · ${_codeProviderName(_codePick.provider)}` : 'Choose a model';
    document.getElementById('codeModelBtn')?.classList.toggle('needs', !_codePick?.model || !_codeHasKey(_codePick.provider));
    _renderCodeSessions();
    window.syncNavIcons?.();
}
window.codeTogglePicker = function () {
    if (document.getElementById('codePop')?.classList.contains('hidden')) _codeOpenPop(); else window.codeClosePicker();
};
function _codeOpenPop() {
    const pop = document.getElementById('codePop'), sel = document.getElementById('codeProvider');
    if (!pop || !sel) return;
    if (!sel.options.length) sel.innerHTML = Object.entries(AGENT_PROVIDERS || {}).map(([k, p]) => `<option value="${escapeHtml(k)}">${escapeHtml(p.label || k)}</option>`).join('');
    pop.classList.remove('hidden');
    document.getElementById('codeModelBtn')?.setAttribute('aria-expanded', 'true');
    sel.value = _codePick?.provider || 'anthropic';
    if (_codePick?.model) _menuWanted.code = _codePick.model;
    window.codeProviderChange();
}
/** Take over a typed key. It belongs to the provider it was typed for, whatever is picked now. */
function _codeTakeKey() {
    const el = document.getElementById('codeApiKey');
    const key = el?.value.trim(), provider = el?.dataset.provider;
    if (!key || !provider) return;
    el.value = '';
    const id = state.pqIdentity ? _codeAgentId() : null;
    if (id) _getAgentManager().setKey(id, provider, key); else _codeKeys[provider] = key;
}
function _codeClosePop() {
    const pop = document.getElementById('codePop');
    if (!pop || pop.classList.contains('hidden')) return;
    _codeTakeKey();
    stopLocalSetup('code');
    pop.classList.add('hidden');
    document.getElementById('codeModelBtn')?.setAttribute('aria-expanded', 'false');
}
window.codeClosePicker = function () { _codeClosePop(); _codeSyncBar(); };
/** A model was chosen in the menu. With nothing left to enter, the picker is done. */
function _codePicked(provider, model) {
    if (!model || model === '__other') return;
    _codePick = { provider, model };
    _codeSavePick();
    if (_codeHasKey(provider)) window.codeClosePicker();
    else { _codeSyncBar(); document.getElementById('codeApiKey')?.focus(); }
}
window.codeModelTyped = function () {
    const model = document.getElementById('codeModel')?.value.trim();
    if (!model) return;
    _codePick = { provider: document.getElementById('codeProvider').value, model };
    _codeSavePick(); _codeSyncBar();
};
// A key belongs to the provider it was typed for: switching provider clears it, or the next
// model-list request would send one company's key to another.
function _keyFollowsProvider(keyEl, provider) {
    if (!keyEl) return;
    if (keyEl.dataset.provider && keyEl.dataset.provider !== provider) keyEl.value = '';
    keyEl.dataset.provider = provider;
}
window.codeProviderChange = function () {
    const provider = document.getElementById('codeProvider')?.value || '';
    const prov = AGENT_PROVIDERS[provider] || {};
    const key = document.getElementById('codeApiKey');
    if (key?.dataset.provider && key.dataset.provider !== provider) _codeTakeKey();
    _keyFollowsProvider(key, provider);
    if (key) {
        key.style.display = prov.keyless ? 'none' : '';
        key.placeholder = _codeHasKey(provider) ? `${_codeProviderName(provider)} key saved. Type to replace it.` : `${_codeProviderName(provider)} API key`;
    }
    _renderModelMenu('code');
    window.codeLoadModels();
};
window.codeLoadModels = async function () {
    const provider = document.getElementById('codeProvider')?.value || '';
    const hint = document.getElementById('codeLocalHint');
    const fill = async (apiKey) => {
        await _fillModelPicker('code', { provider, baseUrl: '', apiKey, current: '' });
        // Nothing picked for this provider yet ("Use Ollama"): take the one the list settled on.
        const model = document.getElementById('codeModel')?.value.trim();
        const open = !document.getElementById('codePop')?.classList.contains('hidden');
        if (open && model && document.getElementById('codeProvider')?.value === provider && _codePick?.provider !== provider && _liveModels[provider]) {
            _codePick = { provider, model }; _codeSavePick(); _codeSyncBar();
        }
    };
    if (!(AGENT_PROVIDERS[provider] || {}).keyless) {
        stopLocalSetup('code'); if (hint) hint.style.display = 'none';
        await fill(document.getElementById('codeApiKey')?.value.trim() || _codeKeys[provider] || providerKey(_codeConfig(), provider));
    } else {
        startLocalSetup('code', 'codeLocalHint', provider, '', () => {
            if (document.getElementById('codeProvider')?.value === provider) fill('');
        });
        await fill('');
    }
};
document.addEventListener('click', (e) => {
    const pop = document.getElementById('codePop');
    if (!pop || pop.classList.contains('hidden')) return;
    // The menu re-renders while it is being clicked, so a detached target was inside it.
    if (!document.contains(e.target) || e.target.closest('#codePop, #codeModelBtn, #sendBtn')) return;
    window.codeClosePicker();
});

/** Before a message goes out from Code: a model, its key, and an agent that is running.
 *  Returns false when the person has something to do first. */
async function _codePrepareSend() {
    if (_codeSettingUp) return false;
    _codeClosePop();
    if (!_codePick?.model || !_codeHasKey(_codePick.provider)) {
        showToast(_codePick?.model ? `Enter your ${_codeProviderName(_codePick.provider)} API key first. It stays encrypted on this device.` : 'Choose a model first', 'info');
        _codeOpenPop();
        return false;
    }
    const mgr = _getAgentManager();
    const sid = _codeSid, { provider, model } = _codePick;
    let id = _codeAgentId();
    try {
        if (!id) {
            _codeSettingUp = true; renderMessages();
            const taken = new Set((mgr.list() || []).map((a) => a.name));
            let name = CODE_AGENT.name; for (let n = 2; taken.has(name); n++) name = `${CODE_AGENT.name} ${n}`;
            const { config } = await mgr.create({ name, character: CODE_AGENT.template.character, provider, model,
                apiKey: _codeKeys[provider] || '', allowSigning: false, allowPublicDms: false });
            id = config.contactId;
            try { localStorage.setItem(_codeAgentKey(), id); } catch (_) {}
            await _applyTemplate(id, CODE_AGENT);
        } else {
            const cfg = mgr.list().find((a) => a.contactId === id);
            // Agents created before CODE_PROJECT_RULE: add it, leaving any edits to the persona alone.
            const at = 'Use relative paths only. ';
            if (cfg.persona?.includes(at) && !cfg.persona.includes(CODE_PROJECT_RULE)) await mgr.update(id, { persona: cfg.persona.replace(at, () => at + CODE_PROJECT_RULE) });
            // Stopped earlier in this tab. Auto-start off means it runs elsewhere: leave it.
            if (!cfg.disabled && !mgr.isRunning(id)) await mgr.startOne(id);
            // Its sign-up didn't finish last time (faucet or network): try that again.
            else if (!state.contacts.has(id)) { _codeSettingUp = true; renderMessages(); await mgr.peek(id).register(); }
        }
        for (const [p, k] of Object.entries(_codeKeys)) { mgr.setKey(id, p, k); delete _codeKeys[p]; }
        const stillHere = () => _codeOn && _codeSid === sid && !_agentsViewOpen();
        if (!stillHere()) { showToast('Your coding agent is ready. Open Code to use it.', 'success', 6000); return false; }
        if (state.activeChat !== id) {
            if (state.contacts.has(id)) window.selectChat(id); else await _openChatWith(id);
        }
        if (!state.contacts.has(id)) { window.closeNewChatModal?.(); throw new Error('its identity is not registered on X1 yet. Wait a minute and send again.'); }
        _codeSavePick();
        return stillHere() && state.activeChat === id;
    } catch (e) {
        showToast('Could not start the coding agent: ' + e.message, 'error', 9000);
        return false;
    } finally {
        if (_codeSettingUp) { _codeSettingUp = false; renderMessages(); }
    }
}
async function _openChatWith(contactId) {
    const inp = document.getElementById('newChatAddress');
    if (inp) { inp.value = contactId; await window.startNewChat(); }
}

// ── Agents: the sidebar picks a page, the main area shows it ─────────────────────
const _agentsViewOpen = () => { const v = document.getElementById('agentsView'); return !!v && !v.classList.contains('hidden'); };
// The menu icon of whatever is in front is highlighted, one at a time: an open window first,
// then the Agents pages, the contact list, Code, and an ordinary chat (contacts).
const _NAV_WINDOWS = { navVault: 'vaultOverlay', navLauncher: 'webLauncherOverlay', navStarred: 'starredOverlay',
    navFaq: 'faqOverlay', navX1ns: 'x1nsModal', navSelfHost: 'selfHostOverlay' };
window.syncNavIcons = function () {
    const open = (id) => { const el = document.getElementById(id); return !!el && !el.classList.contains('hidden'); };
    const contacts = document.getElementById('contactsPanel');
    const on = Object.keys(_NAV_WINDOWS).find((nav) => open(_NAV_WINDOWS[nav]))
        || (_agentsViewOpen() ? 'navAgents' : contacts && !contacts.classList.contains('collapsed') ? 'navContacts'
            : _codeOn ? 'navCode' : open('chatView') ? 'navContacts' : null);
    document.querySelectorAll('.nav-icon').forEach((el) => {
        el.classList.toggle('active', el.id === on);
        if (el.id === on) el.setAttribute('aria-current', 'page'); else el.removeAttribute('aria-current');
    });
};
// Windows are opened and closed from many places (buttons, Esc, backdrop), so watch them
// instead of relying on each one to report.
document.addEventListener('DOMContentLoaded', () => {
    const seen = new MutationObserver(() => window.syncNavIcons());
    for (const id of [...Object.values(_NAV_WINDOWS), 'contactsPanel', 'chatView', 'agentsView']) {
        const el = document.getElementById(id); if (el) seen.observe(el, { attributes: true, attributeFilter: ['class'] });
    }
    window.syncNavIcons();
});
window.openAgentsView = function () {
    const panel = document.getElementById('agentsPanel');
    if (_agentsViewOpen()) {   // already here: the icon shows or hides the sidebar
        window.openLeftPanel(panel?.classList.contains('collapsed') ? 'agentsPanel' : null);
        return;
    }
    if (state.pqIdentity && (_getAgentManager().list() || []).length) window.agentsMine();
    else window.marketSetKind('');
    window.openLeftPanel('agentsPanel');
};
/** Show one page of the Agents area and mark it in the sidebar. */
function _agentsPage(page) {
    const view = document.getElementById('agentsView'); if (!view) return;
    const wasOpen = _agentsViewOpen();
    if (page !== 'create') stopLocalSetup('wiz');
    if (_codeOn) _codeClosePop();
    view.classList.remove('hidden');
    view.scrollTop = 0;
    view.querySelectorAll('.agents-page').forEach((el) => el.classList.toggle('active', el.dataset.av === page));
    document.querySelectorAll('#agentsPanel [data-av]').forEach((el) => el.classList.toggle('active',
        el.dataset.av === page && (page !== 'market' || el.dataset.kind === _marketKind)));
    // The right-hand panel belongs to the chat underneath.
    document.getElementById('agentPanel')?.classList.remove('open');
    document.getElementById('agentPanelHandle')?.classList.add('hidden');
    if (window.innerWidth <= 768) { if (wasOpen) window.openLeftPanel(null); }
    else window.openLeftPanel('agentsPanel');
    window.syncNavIcons();
}
window.closeAgentsView = function () {
    if (!_agentsViewOpen()) return;
    stopLocalSetup('wiz');
    document.getElementById('agentsView').classList.add('hidden');
    if (state.activeChat) updateAgentPanelForChat(state.activeChat);
    window.syncNavIcons();
};
window.agentsMine = function () { _agentsPage('mine'); renderAgentsList(); };

let _marketKind = '';
const _MARKET_PAGES = {
    '':       ['Agent marketplace', 'Agents other people have listed: chat with one, or copy a free template.'],
    template: ['Templates', 'Copied into an agent of your own and run on your own model. Free.'],
    hosted:   ['Hosted agents', 'These run on their owner’s computer, and the owner can read what you send them. You chat with them, free or for a price the owner sets.'],
};
window.marketSetKind = function (k) {
    _marketKind = _MARKET_PAGES[k] ? k : '';
    const [title, sub] = _MARKET_PAGES[_marketKind];
    const t = document.getElementById('marketTitle'), s = document.getElementById('marketSub');
    if (t) t.textContent = title;
    if (s) s.textContent = sub;
    _agentsPage('market');
    window.marketLoad();
};
// "List an agent": pick one of your agents and go straight to its listing settings.
window.marketListYours = function () {
    const box = document.getElementById('marketListPick'); if (!box) return;
    const mine = _getAgentManager().list() || [];
    _agentsPage('list');
    box.innerHTML = mine.length ? mine.map((a) => `<div class="market-card list-row"><b>${escapeHtml(a.name || 'Agent')}</b>
            <button type="button" class="confirm-btn" data-id="${escapeHtml(a.contactId)}" onclick="window.agentManageListing(this.dataset.id)">Set up listing</button></div>`).join('')
        : `<div class="market-empty">You need an agent first. <button type="button" class="confirm-btn" onclick="window.agentWizardOpen()">Create an agent</button></div>`;
};
window.agentManageListing = function (contactId) {
    window.agentManage(contactId);
    setTimeout(() => document.getElementById('agentMgListDesc')?.scrollIntoView({ behavior: 'smooth', block: 'center' }), 150);
};
function _marketCard(l, i) {
    const badge = _priceText(l);
    const kindLabel = l.kind === 'hosted' ? 'Hosted' : 'Template';
    const meta = [...(l.tags || []), ...(l.models || [])].join(' · ') + (l.pq ? ' · PQ-signed' : '');
    return `<div class="market-card">
            <div style="display:flex;justify-content:space-between;gap:8px;align-items:baseline;">
                <b>${escapeHtml(l.name || '')}</b>
                <span class="market-kind ${l.kind === 'hosted' ? 'hosted' : 'template'}">${kindLabel}</span>
            </div>
            <div style="font-size:11.5px;color:rgba(255,255,255,0.68);margin:5px 0;line-height:1.45;">${escapeHtml(l.description || '')}</div>
            <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
                <span style="font-size:10px;color:rgba(255,255,255,0.4);">${escapeHtml(badge)}${meta ? ' · ' + escapeHtml(meta) : ''}</span>
                <button class="confirm-btn" style="margin:0;white-space:nowrap;" onclick="window.marketUse(${i})">${l.kind === 'hosted' ? 'Chat' : 'Use template'}</button>
            </div>
        </div>`;
}
// One fetch covers all three sidebar entries for a minute, so moving between them is instant
// and doesn't use up the relay's request limit.
let _marketFetched = null;   // { q, at, list }
window.marketLoad = async function () {
    const box = document.getElementById('marketList'); if (!box) return;
    const q = (document.getElementById('marketQuery')?.value.trim() || '');
    if (_marketFetched?.q !== q || Date.now() - _marketFetched.at > 60000) {
        box.innerHTML = '<div class="market-empty">Loading…</div>';
        try {
            // `starter` is decided by us, never by the relay: a listing claiming it would skip
            // the on-chain check in marketUse.
            const list = (await fetchMarketIndex(API_BASE, { q, limit: 500 })).map(({ starter, ...l }) => l);
            if ((document.getElementById('marketQuery')?.value.trim() || '') !== q) return;   // a newer search is loading
            _marketFetched = { q, at: Date.now(), list };
        } catch (e) {
            box.innerHTML = `<div class="market-empty">The marketplace didn’t load (${escapeHtml(e.message)}). <button type="button" class="confirm-btn" onclick="window.marketLoad()">Try again</button></div>`;
            return;
        }
    }
    _marketCache = _marketFetched.list.filter((l) => !_marketKind || l.kind === _marketKind);
    box.innerHTML = _marketCache.map((l, i) => _marketCard(l, i)).join('')
        || `<div class="market-empty">${q ? 'Nothing matches that search.' : 'Nothing is listed here yet. Use <b>List an agent</b> to add yours.'}</div>`;
};
window.marketUse = async function (i) {
    const l = _marketCache[i]; if (!l) return;
    const builtIn = false;   // every listing comes from someone else: always verified on chain
    let doc;
    if (builtIn) doc = l; // shipped with the app, nothing to verify
    else {
        showToast('Checking the listing on chain…', 'info');
        let v;
        try { v = await verifyMarketListing(API_BASE, l.contactId); } catch (e) { v = { ok: false, reason: e.message }; }
        if (!v.ok) { showToast(`Not using this listing: ${v.reason}`, 'error', 7000); return; }
        doc = v.doc;
    }
    if (doc.kind === 'hosted') {
        if (!confirm(`Chat with ${doc.name}?\n\n`
            + `This agent runs on its operator's machine. To answer you it decrypts your messages there, `
            + `so the operator can read everything you send it (and its AI provider can too, unless it runs a local model).\n\n`
            + `Your copy of the chat, the files it sends you and its memory of you stay with you.\n\n`
            + `For full privacy, use an agent that runs on your own device (a template) instead.`)) return;
        const inp = document.getElementById('newChatAddress');
        if (inp) { inp.value = doc.contactId; await window.startNewChat(); }
        const free = doc.price?.freePerDay || 0, per = Number(doc.price?.perMessageXnt || 0);
        showToast(per ? `Chat with ${doc.name}: ${free ? free + ' free messages a day, then ' : ''}${doc.price.perMessageXnt} XNT each. Send /price or /buy 20.` : `Chat with ${doc.name} — free.`, 'info', 9000);
        return;
    }
    // Template: create our own agent from it. It runs on OUR model, so ask which one.
    window.agentWizardOpen();
    const nameEl = document.getElementById('wizName'); if (nameEl) nameEl.value = doc.name;
    window.agentWizardPickCharacter(AGENT_CHARACTERS[doc.template.character] ? doc.template.character : 'sage');
    _wiz.fromTemplate = doc;
    _wiz.fromBuiltIn = builtIn;
    _wizShow(2); // name and personality come from the template: go straight to the model
    window.agentWizardValidate();
    showToast(builtIn ? `Template "${doc.name}" loaded. Pick the model it should run on, then create.` : `Template "${doc.name}" verified. Pick the model it should run on, then create.`, 'success', 7000);
};
// After create: copy a verified template's persona, directives and knowledge into the agent.
async function _applyTemplate(contactId, doc) {
    const mgr = _getAgentManager();
    const agent = mgr.peek(contactId); if (!agent) return;
    const owner = agent.config.owner;
    if (doc.template.persona) await mgr.update(contactId, { persona: doc.template.persona });
    const a = mgr.peek(contactId);
    for (const t of doc.template.directives || []) { try { a.directives.add(owner, { text: t }); } catch (_) {} }
    for (const k of doc.template.knowledge || []) { try { a.knowledge.add(owner, { title: k.title, content: k.body }); } catch (_) {} }
    a._saveMemory?.();
}
window._agentApplyTemplateAfterCreate = async function (contactId) {
    const doc = _wiz.fromTemplate; _wiz.fromTemplate = null;
    if (doc) { try { await _applyTemplate(contactId, doc); } catch (e) { showToast('Template partly applied: ' + e.message, 'error'); } }
};

window.agentMgListKindChanged = function () {
    const hosted = document.querySelector('input[name=agentMgListKind]:checked')?.value === 'hosted';
    const box = document.getElementById('agentMgPriceBox'); if (box) box.style.display = hosted ? '' : 'none';
};
window.agentPublishListing = async function (withdraw = false) {
    let agent = _agentManageId && _getAgentManager().peek(_agentManageId); if (!agent) return;
    const btn = document.getElementById(withdraw ? 'agentMgUnpublish' : 'agentMgPublish');
    let fields = null;
    if (!withdraw) {
        const description = document.getElementById('agentMgListDesc')?.value.trim() || '';
        const tags = (document.getElementById('agentMgListTags')?.value || '').split(',');
        if (!description) { showToast('Describe what the agent does first', 'error'); return; }
        const hosted = document.querySelector('input[name=agentMgListKind]:checked')?.value === 'hosted';
        if (hosted) {
            const price = (document.getElementById('agentMgPrice')?.value || '0').trim();
            const free = parseInt(document.getElementById('agentMgFree')?.value || '0', 10) || 0;
            const payTo = (document.getElementById('agentMgPayTo')?.value || '').trim();
            if (!/^\d+(\.\d{1,9})?$/.test(price)) { showToast('Price must be a number of XNT, e.g. 0.01', 'error'); return; }
            if (payTo && !/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(payTo)) { showToast('That payout address is not a valid X1 address', 'error'); return; }
            const paid = Number(price) > 0;
            if (!confirm(`List "${agent.config.name}" for people to chat with?\n\n${paid ? `${price} XNT per message` : 'Free'}${free ? `, ${free} free message${free === 1 ? '' : 's'} per person per day` : ''}. Strangers will be able to message it, and every answer runs on YOUR model and key.`)) return;
            await _getAgentManager().update(agent.contactId, { billing: { pricePerMessageXnt: price, freeMessagesPerDay: free, ...(payTo ? { payTo } : {}) } });
            agent = _getAgentManager().get(agent.contactId) || _getAgentManager().peek(agent.contactId);
            let relay = '';
            try { relay = new URL(API_BASE || location.origin, location.origin).host; } catch (_) {}
            fields = await agent.hostedFields({ description, tags, relay });
        } else {
            fields = agent.templateFields({ description, tags });
            const nKb = fields.template.knowledge.length, nDir = fields.template.directives.length;
            if (!confirm(`Publish "${fields.name}" as a free public template?\n\nAnyone will be able to read and copy its personality, ${nDir} directive(s) and ${nKb} knowledge entr${nKb === 1 ? 'y' : 'ies'}. Its memory, keys, wallet and conversations are NOT included.`)) return;
            if (agent.config.billing) await _getAgentManager().update(agent.contactId, { billing: null });
        }
    }
    if (btn) { btn.disabled = true; btn.textContent = withdraw ? 'Withdrawing…' : 'Publishing…'; }
    try {
        const r = await agent.publishListing(fields);
        // Withdrawn = closed to strangers again (back to owner-only DMs unless set otherwise).
        if (withdraw && agent.config.billing) await _getAgentManager().update(agent.contactId, { billing: null });
        showToast(withdraw ? 'Listing withdrawn' : `Listed in the marketplace (version ${r.seq})`, 'success');
    } catch (e) {
        if (e.fundAddress) {
            showToastHtml(`Publishing needs a one-time ~0.004 XNT for on-chain rent. Send it to this agent's fee address (not your own wallet):<br><code style="user-select:all;word-break:break-all;">${escapeHtml(e.fundAddress)}</code>`, 'info', 30000);
        } else showToast('Could not publish: ' + e.message, 'error', 8000);
    } finally {
        if (btn) { btn.disabled = false; btn.textContent = withdraw ? 'Withdraw listing' : 'List in the marketplace'; }
    }
};

window.payAgentInvoice = async function (btn) {
    let inv;
    try { inv = JSON.parse(btn.dataset.invoice); } catch { return; }
    const agentId = state.activeChat;
    if (!agentId || isGroupKey(agentId)) { showToast('Invoices can only be paid in a direct chat with the agent', 'error'); return; }
    if (!state.wallet) { showToast('Connect a wallet first', 'error'); return; }
    if (Date.now() > Number(inv.expiresAt)) { showToast('This invoice expired — send /buy again', 'error'); return; }
    btn.disabled = true; btn.textContent = 'Checking…';
    try {
        // The invoice is written by the agent. Only pay the wallet its signed, on-chain
        // listing names, and never more than its listed price allows.
        const v = await verifyMarketListing(API_BASE, agentId);
        if (!v.ok) throw new Error(`this agent's listing could not be verified (${v.reason})`);
        if (v.doc.kind !== 'hosted' || v.doc.payTo !== inv.payTo) throw new Error('the invoice pays a wallet the listing does not name');
        const per = xntToLamportsExact(v.doc.price.perMessageXnt);   // exact, never via a float
        if (!Number.isSafeInteger(inv.messages) || inv.messages < 1) throw new Error('the invoice is malformed');
        const max = per * BigInt(inv.messages) + 1_000_000n;
        const lamports = BigInt(inv.lamports);
        if (lamports <= 0n || lamports > max) throw new Error('the invoice amount is higher than the listed price');
        if (lamports > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('amount too large');
        const amountXnt = Number(lamports) / 1e9;
        if (!confirm(`Pay ${amountXnt} XNT to ${v.doc.name} for ${inv.messages} messages?\n\nTo: ${inv.payTo}\nThis is a public transfer from your wallet.`)) { btn.disabled = false; btn.textContent = `Pay ${amountXnt} XNT`; return; }
        const { Connection, PublicKey, SystemProgram, Transaction } = await getWeb3();
        const connection = new Connection(X1_MAINNET_RPC, 'confirmed');
        const fromPubkey = new PublicKey(state.wallet);
        const tx = new Transaction().add(SystemProgram.transfer({ fromPubkey, toPubkey: new PublicKey(inv.payTo), lamports: Number(lamports) }));
        const { blockhash } = await connection.getLatestBlockhash('confirmed');
        tx.recentBlockhash = blockhash; tx.feePayer = fromPubkey;
        btn.textContent = 'Approve in wallet…';
        let sig;
        if (state.walletProvider) ({ signature: sig } = await state.walletProvider.signAndSendTransaction(tx, { preflightCommitment: 'confirmed' }));
        else { tx.sign(state.walletKeypair); sig = await connection.sendRawTransaction(tx.serialize(), { preflightCommitment: 'confirmed' }); }
        btn.textContent = 'Confirming…';
        await confirmWithPolling(connection, sig);
        _markInvoicePaid(inv.id);
        const input = document.getElementById('messageInput');
        input.value = `/paid ${sig}`;   // the signature lets the agent find it even among many transfers
        await sendMessage();
        btn.textContent = 'Paid ✓';
        showToast('Paid. The agent will credit your messages.', 'success');
    } catch (e) {
        btn.disabled = false; btn.textContent = 'Pay';
        showToast('Payment not sent: ' + (e.message || e), 'error', 8000);
    }
};
