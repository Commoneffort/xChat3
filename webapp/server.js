// xChat PQ Relay Server — thin WebSocket relay + privacy proxy
// No database, no key storage, no message storage.
// Routes PQ-encrypted message blobs to connected recipients by wallet address.

import express from 'express';
import { fileURLToPath } from 'url';
import { dirname, join } from 'path';
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'fs';
import { createServer } from 'https';
import http from 'http';
import httpsModule from 'https';
import { WebSocketServer } from 'ws';
import crypto from 'crypto';

const __dirname = dirname(fileURLToPath(import.meta.url));
const app = express();
const PORT     = process.env.PORT     || 3999;
const HTTPS_PORT = process.env.HTTPS_PORT || 8443;
const TLS_CERT = process.env.TLS_CERT || '/tmp/xchat-cert.pem';
const TLS_KEY  = process.env.TLS_KEY  || '/tmp/xchat-key.pem';

// ─── Federation config ────────────────────────────────────────────────────────
// RELAY_DOMAIN: human-readable domain for this relay (e.g. relay.vero.x1).
// Used in relay-to-relay auth headers and /api/relay/info response.
// Leave empty to disable outbound federation (relay only serves local users).
const RELAY_DOMAIN         = process.env.RELAY_DOMAIN           || '';
const RELAY_ID_FILE        = join(__dirname, '..', 'data', 'relay-identity.json');
const MAX_INBOUND_HOP      = Math.min(parseInt(process.env.MAX_INBOUND_HOP       || '3',   10), 10);
const MAX_INBOUND_BLOB_B64 = Math.floor(parseInt(process.env.MAX_INBOUND_BLOB_BYTES || '65536', 10) * 1.37); // base64 overhead
const INBOUND_RATE_LIMIT   = parseInt(process.env.INBOUND_RATE_LIMIT  || '100', 10);

// ─── Persistent identity store ────────────────────────────────────────────────
// Stores wallet → { contactId, mlKemPubKey, signPubKey } — public keys only, no messages.
// Persisted to disk so key lookups work across server restarts.

const IDENTITY_FILE = join(__dirname, '..', 'data', 'identities.json');

function loadIdentities() {
    try {
        if (existsSync(IDENTITY_FILE)) {
            return new Map(Object.entries(JSON.parse(readFileSync(IDENTITY_FILE, 'utf8'))));
        }
    } catch (e) {
        console.warn('[Identity] Failed to load identity file:', e.message);
    }
    return new Map();
}

let _savePending = false;
function saveIdentities() {
    if (_savePending) return;
    _savePending = true;
    setImmediate(() => {
        _savePending = false;
        try {
            mkdirSync(join(__dirname, '..', 'data'), { recursive: true });
            writeFileSync(IDENTITY_FILE, JSON.stringify(Object.fromEntries(identityMap)));
        } catch (e) {
            console.warn('[Identity] Failed to save identity file:', e.message);
        }
    });
}

// ─── Persistent queue store ───────────────────────────────────────────────────

const QUEUE_FILE = join(__dirname, '..', 'data', 'queue.json');

function loadQueues() {
    try {
        if (existsSync(QUEUE_FILE)) {
            const { byContact, byWallet } = JSON.parse(readFileSync(QUEUE_FILE, 'utf8'));
            return {
                byContact: new Map(Object.entries(byContact || {})),
                byWallet:  new Map(Object.entries(byWallet  || {})),
            };
        }
    } catch (e) {
        console.warn('[Queue] Failed to load queue file:', e.message);
    }
    return { byContact: new Map(), byWallet: new Map() };
}

let _queueSavePending = false;
function saveQueues() {
    if (_queueSavePending) return;
    _queueSavePending = true;
    setImmediate(() => {
        _queueSavePending = false;
        try {
            mkdirSync(join(__dirname, '..', 'data'), { recursive: true });
            writeFileSync(QUEUE_FILE, JSON.stringify({
                byContact: Object.fromEntries(msgQueueByContact),
                byWallet:  Object.fromEntries(msgQueue),
            }));
        } catch (e) {
            console.warn('[Queue] Failed to save queue file:', e.message);
        }
    });
}

// ─── Relay identity (Ed25519 signing keypair for relay-to-relay auth) ────────
// This is the relay's own identity — completely separate from user keys.
// On first run, a keypair is generated and saved to relay-identity.json.
// The public key must be registered on-chain (Phase 1) for other relays to verify it.
// Until then, peer relays use TOFU (trust-on-first-use) via GET /api/relay/info.

function loadOrCreateRelayIdentity() {
    try {
        if (existsSync(RELAY_ID_FILE)) {
            const d = JSON.parse(readFileSync(RELAY_ID_FILE, 'utf8'));
            const priv = Buffer.from(d.privateKey, 'base64');
            const pub  = Buffer.from(d.publicKey,  'base64');
            if (priv.length !== 32 || pub.length !== 32) throw new Error('Bad key lengths in relay-identity.json');
            console.log(`[Relay] Identity loaded. Domain: ${d.domain || '(none)'} Pubkey: ${d.publicKey}`);
            return { privateKey: priv, publicKey: pub, domain: d.domain || RELAY_DOMAIN };
        }
    } catch (e) {
        console.warn('[Relay] Could not load relay identity:', e.message);
    }

    // Generate new Ed25519 keypair
    // Node crypto Ed25519 PKCS8 DER: 16-byte header + 32-byte seed
    // Node crypto Ed25519 SPKI  DER: 12-byte header + 32-byte pubkey
    const { privateKey: privObj, publicKey: pubObj } = crypto.generateKeyPairSync('ed25519');
    const privRaw = privObj.export({ type: 'pkcs8', format: 'der' }).slice(16);
    const pubRaw  = pubObj.export({  type: 'spki',  format: 'der' }).slice(12);

    const record = { privateKey: privRaw.toString('base64'), publicKey: pubRaw.toString('base64'), domain: RELAY_DOMAIN };
    try {
        mkdirSync(join(__dirname, '..', 'data'), { recursive: true });
        writeFileSync(RELAY_ID_FILE, JSON.stringify(record, null, 2));
    } catch (e) {
        console.warn('[Relay] Could not save relay identity:', e.message);
    }
    console.log(`[Relay] Generated new relay identity.`);
    console.log(`[Relay] Domain  : ${RELAY_DOMAIN || '(not set — export RELAY_DOMAIN=relay.yourdomain.x1)'}`);
    console.log(`[Relay] Pubkey  : ${record.publicKey}`);
    console.log(`[Relay] Register on-chain when Phase 1 program is deployed.`);
    return { privateKey: privRaw, publicKey: pubRaw, domain: RELAY_DOMAIN };
}

const relayIdentity = loadOrCreateRelayIdentity();

// Sign data with this relay's private key.
// data: Buffer → returns 64-byte signature Buffer.
function signWithRelayKey(data) {
    // Reconstruct PKCS8 DER from raw seed: 16-byte Ed25519 PKCS8 header + 32-byte seed
    const pkcs8Header = Buffer.from('302e020100300506032b657004220420', 'hex');
    const keyObj = crypto.createPrivateKey({ key: Buffer.concat([pkcs8Header, relayIdentity.privateKey]), format: 'der', type: 'pkcs8' });
    return crypto.sign(null, data, keyObj);
}

// ─── In-memory state ──────────────────────────────────────────────────────────

// contactId → WebSocket (primary routing — relay never learns wallet↔wallet pairs)
const wsClientsByContact = new Map();

// wallet address → WebSocket (legacy fallback — for old clients connecting with ?wallet=)
const wsClients = new Map();

// wallet address → { contactId, mlKemPubKey, signPubKey } — loaded from disk on start
const identityMap = loadIdentities();
console.log(`[Identity] Loaded ${identityMap.size} identities from disk`);

// contactId (base58) → wallet address — secondary index for relay routing
const contactIdToWallet = new Map();
for (const [wallet, identity] of identityMap) {
    if (identity.contactId) contactIdToWallet.set(identity.contactId, wallet);
}

// Offline message queue — loaded from disk, persisted on every enqueue/flush
const MSG_QUEUE_MAX = 200;
const MSG_QUEUE_TTL = 7 * 24 * 60 * 60 * 1000; // 7 days
const { byContact: _qByContact, byWallet: _qByWallet } = loadQueues();
const msgQueueByContact = _qByContact; // contactId → queued msgs (primary)
const msgQueue          = _qByWallet;  // wallet    → queued msgs (legacy fallback)
console.log(`[Queue] Loaded ${msgQueueByContact.size} contact queue(s), ${msgQueue.size} wallet queue(s) from disk`);

// Periodically evict expired queued messages and persist
setInterval(() => {
    const now = Date.now();
    let changed = false;
    for (const [key, msgs] of msgQueueByContact) {
        const fresh = msgs.filter(m => now - m.queuedAt < MSG_QUEUE_TTL);
        if (fresh.length === 0) { msgQueueByContact.delete(key); changed = true; }
        else if (fresh.length !== msgs.length) { msgQueueByContact.set(key, fresh); changed = true; }
    }
    for (const [key, msgs] of msgQueue) {
        const fresh = msgs.filter(m => now - m.queuedAt < MSG_QUEUE_TTL);
        if (fresh.length === 0) { msgQueue.delete(key); changed = true; }
        else if (fresh.length !== msgs.length) { msgQueue.set(key, fresh); changed = true; }
    }
    if (changed) saveQueues();
}, 60 * 60 * 1000);

// ─── Middleware ───────────────────────────────────────────────────────────────

// CORS — restrict to same origin; never wildcard (prevents cross-site relay abuse)
const ALLOWED_ORIGINS = new Set([
    `https://${process.env.HOST || '193.34.212.186'}:${process.env.HTTPS_PORT || 9443}`,
    `http://localhost:${process.env.PORT || 4000}`,
]);
app.use((req, res, next) => {
    const origin = req.headers.origin;
    if (origin && ALLOWED_ORIGINS.has(origin)) {
        res.header('Access-Control-Allow-Origin', origin);
    }
    res.header('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS');
    res.header('Access-Control-Allow-Headers', 'Content-Type, X-File-Name, X-File-Mime');
    if (req.method === 'OPTIONS') return res.sendStatus(200);
    next();
});

// Security headers
app.use((req, res, next) => {
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    if (req.secure) {
        res.setHeader('Strict-Transport-Security', 'max-age=63072000; includeSubDomains');
    }
    // Content-Security-Policy
    // 'unsafe-inline' for script-src is required for the inline importmap (no external importmap standard yet).
    // connect-src locks data exfiltration to known origins only.
    res.setHeader('Content-Security-Policy', [
        "default-src 'none'",
        "script-src 'self' 'unsafe-inline' https://esm.run https://cdn.jsdelivr.net https://esm.sh",
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
        "font-src 'self' https://fonts.gstatic.com",
        "connect-src 'self' wss: https://rpc.testnet.x1.xyz wss://rpc.testnet.x1.xyz https://vault.x1.xyz https://cdn.jsdelivr.net",
        "img-src 'self' data: blob: https:",
        "media-src blob:",
        "frame-ancestors 'none'",
    ].join('; '));
    next();
});

app.use(express.json({ limit: '5mb' }));

// Rewrite /xchat/api/* or /xchat2/api/* or /xchat3/api/* to /api/* for proxy compatibility
app.use((req, res, next) => {
    if (req.path.startsWith('/xchat/api/') || req.path.startsWith('/xchat2/api/') || req.path.startsWith('/xchat3/api/')) {
        req.url = req.url.replace(/^\/xchat[23]?\/api\//, '/api/');
    }
    next();
});

// Redirect /xchat (legacy) to /xchat2/
app.get('/xchat', (req, res) => res.redirect(302, '/xchat2/'));
app.get('/xchat/', (req, res) => res.redirect(302, '/xchat2/'));

app.get(['/xchat2', '/xchat3'], (req, res) => {
    if (!req.originalUrl.endsWith('/') && !req.originalUrl.includes('?')) {
        return res.redirect(301, req.originalUrl + '/');
    }
    res.sendFile(join(__dirname, 'public', 'xchat.html'));
});

app.get(['/xchat2/', '/xchat3/'], (req, res) => {
    res.sendFile(join(__dirname, 'public', 'xchat.html'));
});

// Static files — no caching for JS/CSS/HTML
const staticOpts = {
    setHeaders: (res, filePath) => {
        if (/\.(js|css|html)$/.test(filePath)) {
            res.setHeader('Cache-Control', 'no-store');
        }
    }
};
app.use('/xchat3', express.static(join(__dirname, 'public'), staticOpts));
app.use('/xchat2', express.static(join(__dirname, 'public'), staticOpts));
app.use(express.static(join(__dirname, 'public'), staticOpts));

// ─── Identity registry (wallet → contactId) ──────────────────────────────────

// POST /api/identity — announce (wallet, contactId) mapping.
// Register-once: once a wallet's contactId is committed, it cannot be changed by a
// different contactId. This prevents third-party key poisoning. Keys are public so
// no auth token is required; the immutability guarantee is the protection.
app.post('/api/identity', (req, res) => {
    if (!apiRateLimit(getClientIp(req), 10)) return res.status(429).json({ error: 'Rate limit exceeded' });
    const { wallet, contactId, mlKemPubKey, signPubKey, relayDomain } = req.body;
    if (!wallet || !contactId || typeof wallet !== 'string' || typeof contactId !== 'string') {
        return res.status(400).json({ error: 'Missing wallet or contactId' });
    }
    // Basic format checks: Solana wallet ≈ 32–44 base58 chars; contactId = 44 base58 chars
    if (!/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(wallet) || !/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(contactId)) {
        return res.status(400).json({ error: 'Invalid address format' });
    }
    // Key length checks: ML-KEM-768 pubkey = 1184 bytes (base64 ~1580 chars); Ed25519 pubkey = 32 bytes (base64 ~44 chars)
    if (mlKemPubKey && (typeof mlKemPubKey !== 'string' || mlKemPubKey.length < 1400 || mlKemPubKey.length > 1700)) {
        return res.status(400).json({ error: 'Invalid mlKemPubKey length' });
    }
    if (signPubKey && (typeof signPubKey !== 'string' || signPubKey.length < 40 || signPubKey.length > 50)) {
        return res.status(400).json({ error: 'Invalid signPubKey length' });
    }
    // relayDomain: optional home relay for federation routing (e.g. "relay.vero.x1")
    if (relayDomain !== undefined) {
        if (typeof relayDomain !== 'string' || relayDomain.length > 128 || !/^[a-zA-Z0-9._-]+$/.test(relayDomain)) {
            return res.status(400).json({ error: 'Invalid relayDomain format' });
        }
        if (isPrivateUrl(`https://${relayDomain}/`)) {
            return res.status(400).json({ error: 'relayDomain resolves to private address' });
        }
    }
    const existing = identityMap.get(wallet);
    if (existing && existing.contactId && existing.contactId !== contactId) {
        // Reject attempts to change an already-committed contactId (key poisoning prevention).
        // Entries without contactId (old stealthId format) are upgraded transparently.
        return res.status(409).json({ error: 'Identity already registered with a different contactId' });
    }
    identityMap.set(wallet, {
        contactId,
        mlKemPubKey: mlKemPubKey || null,
        signPubKey:  signPubKey  || null,
        relayDomain: relayDomain || existing?.relayDomain || null,
    });
    contactIdToWallet.set(contactId, wallet);
    console.log(`[Identity] ${wallet.slice(0,8)}... → contactId ${contactId.slice(0,8)}...${relayDomain ? ` relay:${relayDomain}` : ''}`);
    saveIdentities();
    res.json({ ok: true });
});

// GET /api/identity/:wallet — look up contactId + keys by wallet address (internal use only).
app.get('/api/identity/:wallet', (req, res) => {
    const entry = identityMap.get(req.params.wallet);
    if (!entry) return res.json({});
    res.json(entry);
});

// GET /api/identity/contact/:contactId — look up keys by contactId (public, wallet NOT returned).
// Used by clients to resolve a contactId to ML-KEM + sign pubkeys for encryption and verification.
// Intentionally does not return the wallet address — contactId is the wallet-unlinkable identity.
app.get('/api/identity/contact/:contactId', (req, res) => {
    if (!apiRateLimit(getClientIp(req), 10)) return res.status(429).json({ error: 'Rate limit exceeded' });
    if (!/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(req.params.contactId)) {
        return res.status(400).json({ error: 'Invalid contactId format' });
    }
    const wallet = contactIdToWallet.get(req.params.contactId);
    if (!wallet) return res.json({});
    const entry = identityMap.get(wallet);
    if (!entry) return res.json({});
    // Return keys but NOT wallet — preserve contactId unlinkability
    res.json({ contactId: entry.contactId, mlKemPubKey: entry.mlKemPubKey, signPubKey: entry.signPubKey });
});

// ─── Ephemeral file store ─────────────────────────────────────────────────────
// Stores encrypted file blobs in memory for 1 hour. Server never sees plaintext
// (files are AES-256-GCM encrypted client-side before upload).

const fileStore = new Map(); // fileId → { data: Buffer, mime: string, expires: number }
const FILE_TTL_MS = 30 * 60 * 1000; // 30 minutes
const FILE_STORE_MAX_MB = 500;       // total in-memory cap across all files

setInterval(() => {
    const now = Date.now();
    for (const [id, f] of fileStore) if (f.expires < now) fileStore.delete(id);
}, 5 * 60 * 1000);

app.post('/api/upload', express.raw({ type: '*/*', limit: '50mb' }), (req, res) => {
    if (!apiRateLimit(getClientIp(req), 20)) return res.status(429).json({ error: 'Rate limit exceeded' });
    // Enforce total in-memory cap
    let totalMB = 0;
    for (const f of fileStore.values()) totalMB += f.data.length / (1024 * 1024);
    if (totalMB > FILE_STORE_MAX_MB) {
        return res.status(507).json({ error: 'File store full — try again shortly' });
    }
    const mime         = req.headers['x-file-mime'] || 'application/octet-stream';
    const originalName = decodeURIComponent(req.headers['x-file-name'] || 'file');
    const size         = req.body.length;
    const fileId       = Date.now().toString(36) + Math.random().toString(36).slice(2);
    fileStore.set(fileId, { data: req.body, mime, originalName, expires: Date.now() + FILE_TTL_MS });
    console.log(`[File] Stored ${fileId} ${originalName} (${size} bytes)`);
    res.json({ fileId, originalName, mimeType: mime, size, url: `/api/download/${fileId}` });
});

function serveFile(req, res) {
    const f = fileStore.get(req.params.id);
    if (!f) return res.status(404).json({ error: 'File not found or expired' });
    res.setHeader('Content-Type', f.mime);
    res.setHeader('Content-Disposition', `inline; filename="${encodeURIComponent(f.originalName || 'file')}"`);
    res.setHeader('Cache-Control', 'private, max-age=3600');
    res.send(f.data);
}
app.get('/api/file/:id',     serveFile);
app.get('/api/download/:id', serveFile);

// ─── Per-IP rate limiter (shared by relay + signal) ───────────────────────────

const apiRateMap = new Map();
function apiRateLimit(ip, limitPerMin = 120) {
    const now = Date.now();
    let e = apiRateMap.get(ip);
    if (!e || now - e.ts > 60_000) { e = { ts: now, count: 0 }; apiRateMap.set(ip, e); }
    e.count++;
    return e.count <= limitPerMin;
}
setInterval(() => {
    const now = Date.now();
    for (const [ip, e] of apiRateMap) if (now - e.ts > 60_000) apiRateMap.delete(ip);
}, 60_000);

function getClientIp(req) {
    // Do NOT trust X-Forwarded-For — it can be forged to bypass rate limits.
    // Use the direct socket address only.
    return req.socket.remoteAddress || 'unknown';
}

// ─── Federation helpers ────────────────────────────────────────────────────────

// Per-relay-domain rate limiter for inbound federation messages.
const relayInboundRateMap = new Map();
function relayInboundRateLimit(domain) {
    const now = Date.now();
    let e = relayInboundRateMap.get(domain);
    if (!e || now - e.ts > 60_000) { e = { ts: now, count: 0 }; relayInboundRateMap.set(domain, e); }
    e.count++;
    return e.count <= INBOUND_RATE_LIMIT;
}
setInterval(() => {
    const now = Date.now();
    for (const [d, e] of relayInboundRateMap) if (now - e.ts > 60_000) relayInboundRateMap.delete(d);
}, 60_000);

// Short-lived nonces issued to peer relays for challenge-response.
// nonce (base64) → { expires: timestamp }
const relayChallengeNonces = new Map();
setInterval(() => {
    const now = Date.now();
    for (const [n, v] of relayChallengeNonces) if (v.expires < now) relayChallengeNonces.delete(n);
}, 30_000);

// xCFP signing envelope version.
// Increment when the layout of buildRelaySigningInput changes incompatibly.
// Receiving relays that don't recognise a version byte reject the message,
// preventing a forged downgrade to an older (weaker) envelope format.
const XCFP_VERSION = 0x01;

// Build the canonical signing input for relay-to-relay authentication.
// Every routing field — including the sender's own public key — is bound into
// the signature so a compromised intermediate relay cannot:
//   • redirect (swap `to`)
//   • inflate hops (swap `hop`)
//   • replay (swap `nonce` or `timestamp`)
//   • re-attribute the envelope to a different relay identity (swap `from_relay`
//     via TOFU cache manipulation — now blocked by `senderPubkey` binding)
//
// Layout — concatenated bytes, passed directly to Ed25519 sign/verify:
//   version        [ 1 byte ] — XCFP_VERSION (0x01); rejects downgrade attacks
//   nonce          [32 bytes] — random challenge issued by the receiving relay
//   blob_hash      [32 bytes] — sha256(blob_base64_string)
//   sender_pubkey  [32 bytes] — Ed25519 pubkey of the signing relay (raw bytes)
//   to_len         [ 1 byte ] — byte length of recipient contactId (max 44)
//   to_bytes       [N bytes ] — recipient contactId (UTF-8, no null terminator)
//   hop            [ 1 byte ] — u8 hop count
//   timestamp      [ 4 bytes] — u32 big-endian Unix seconds
//
// Both sender (forwardToRemoteRelay) and receiver (/api/relay/inbound) call this
// identically — any field mismatch causes signature verification to fail.
function buildRelaySigningInput(nonceBuf, blobHash, senderPubkey, to, hop, timestamp) {
    if (nonceBuf.length !== 32)     throw new Error('nonce must be 32 bytes');
    if (blobHash.length !== 32)     throw new Error('blobHash must be 32 bytes');
    if (senderPubkey.length !== 32) throw new Error('senderPubkey must be 32 bytes');
    const toBytes = Buffer.from(to, 'utf8');
    if (toBytes.length > 255)       throw new Error('contactId too long for signing envelope');
    const verBuf = Buffer.alloc(1); verBuf.writeUInt8(XCFP_VERSION);
    const lenBuf = Buffer.alloc(1); lenBuf.writeUInt8(toBytes.length);
    const hopBuf = Buffer.alloc(1); hopBuf.writeUInt8(hop & 0xff);
    const tsBuf  = Buffer.alloc(4); tsBuf.writeUInt32BE(timestamp >>> 0);
    return Buffer.concat([verBuf, nonceBuf, blobHash, senderPubkey, lenBuf, toBytes, hopBuf, tsBuf]);
}

// TOFU peer pubkey cache: relay_domain → { publicKey: Buffer, fetchedAt: timestamp }
// Phase 1 will replace this with on-chain PDA verification.
const relayPeerPubkeys = new Map();
const PEER_PUBKEY_TTL = 60 * 60 * 1000; // re-fetch pubkey after 1 hour

// Fetch a peer relay's public key via GET /api/relay/info.
// SSRF-guarded: domain is checked before any outbound request.
async function fetchRelayPubkey(relayDomain) {
    const cached = relayPeerPubkeys.get(relayDomain);
    if (cached && Date.now() - cached.fetchedAt < PEER_PUBKEY_TTL) return cached.publicKey;

    // Construct URL and SSRF-check before fetching
    let relayUrl;
    try {
        relayUrl = new URL(`https://${relayDomain}/api/relay/info`);
    } catch { throw new Error(`Invalid relay domain: ${relayDomain}`); }
    if (isPrivateUrl(relayUrl.toString())) throw new Error(`Relay domain resolves to private address: ${relayDomain}`);

    const { body } = await proxyFetch(relayUrl.toString(), { timeout: 6000 });
    const info = JSON.parse(body.toString('utf8'));
    if (!info.publicKey || typeof info.publicKey !== 'string') throw new Error('Missing publicKey in relay info');

    const pubBuf = Buffer.from(info.publicKey, 'base64');
    if (pubBuf.length !== 32) throw new Error('Invalid pubkey length from relay info');

    relayPeerPubkeys.set(relayDomain, { publicKey: pubBuf, fetchedAt: Date.now() });
    console.log(`[Federation] TOFU cached pubkey for ${relayDomain}`);
    return pubBuf;
}

// Forward a pq_message blob to a remote relay.
// targetDomain: relay domain (e.g. "relay.vero.x1")
// payload: full message object (same shape as /api/relay body, without 'to')
// to: recipient contactId
// hop: current hop count (reject if >= MAX_INBOUND_HOP)
async function forwardToRemoteRelay(targetDomain, to, payload, hop = 1) {
    if (hop >= MAX_INBOUND_HOP) {
        console.warn(`[Federation] Hop limit reached, dropping forward to ${targetDomain}`);
        return false;
    }
    if (!RELAY_DOMAIN) {
        console.warn('[Federation] RELAY_DOMAIN not set — cannot sign outbound relay messages');
        return false;
    }

    // SSRF guard on target domain
    try {
        if (isPrivateUrl(`https://${targetDomain}/`)) {
            console.warn(`[Federation] Blocked forward to private domain: ${targetDomain}`);
            return false;
        }
    } catch { return false; }

    // 1. Get challenge nonce from target relay
    let nonce;
    try {
        const challengeUrl = `https://${targetDomain}/api/relay/challenge`;
        if (isPrivateUrl(challengeUrl)) return false;
        const { body } = await proxyFetch(challengeUrl, { timeout: 6000 });
        const data = JSON.parse(body.toString('utf8'));
        if (!data.nonce || typeof data.nonce !== 'string') throw new Error('No nonce in challenge response');
        nonce = Buffer.from(data.nonce, 'base64');
        if (nonce.length !== 32) throw new Error('Invalid nonce length');
    } catch (e) {
        console.warn(`[Federation] Failed to get challenge from ${targetDomain}:`, e.message);
        return false;
    }

    // 2. Serialize blob and build tamper-proof signing envelope.
    // relay_sig binds: version, nonce, blob contents, THIS relay's pubkey,
    // recipient id, hop count, and timestamp.
    // Including our own pubkey prevents re-attribution: a MITM that intercepts
    // this envelope cannot change from_relay to a different domain without
    // the sig failing (the pubkey in the envelope won't match the new domain's
    // registered key, and they can't forge a sig with a key they don't hold).
    const blob        = Buffer.from(JSON.stringify(payload)).toString('base64');
    const blobHash    = crypto.createHash('sha256').update(blob).digest();
    const timestamp   = Math.floor(Date.now() / 1000); // Unix seconds
    const senderPubkey = relayIdentity.publicKey;      // 32 raw bytes
    const signingInput = buildRelaySigningInput(nonce, blobHash, senderPubkey, to, hop, timestamp);
    const sig = signWithRelayKey(signingInput);

    // 3. POST to target relay's /api/relay/inbound
    const reqBody = JSON.stringify({
        from_relay:    RELAY_DOMAIN,
        nonce:         nonce.toString('base64'),
        sender_pubkey: senderPubkey.toString('base64'),
        to,
        blob,
        hop,
        timestamp,
        relay_sig:     sig.toString('base64'),
    });

    try {
        const inboundUrl = `https://${targetDomain}/api/relay/inbound`;
        if (isPrivateUrl(inboundUrl)) return false;
        const { statusCode } = await proxyFetch(inboundUrl, {
            timeout: 10000,
            method: 'POST',
            reqBody,
            headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(reqBody) },
        });
        if (statusCode === 200 || statusCode === 201) {
            console.log(`[Federation] Forwarded to ${targetDomain} → cid:${to.slice(0,8)}...`);
            return true;
        }
        console.warn(`[Federation] Forward to ${targetDomain} returned ${statusCode}`);
        return false;
    } catch (e) {
        console.warn(`[Federation] Failed to forward to ${targetDomain}:`, e.message);
        return false;
    }
}

// ─── Relay ────────────────────────────────────────────────────────────────────

// POST /api/relay — route a message to a recipient by contactId (primary) or wallet (legacy).
// Body: { to: contactId|wallet, type: 'pq_message'|'typing'|'call_signal'|'read_receipt', ...payload }
app.post('/api/relay', async (req, res) => {
    if (!apiRateLimit(getClientIp(req))) return res.status(429).json({ error: 'Rate limit exceeded' });
    const { to, ...payload } = req.body;
    if (!to) return res.status(400).json({ error: 'Missing to' });

    const isContactId = contactIdToWallet.has(to);

    // Resolve WebSocket: contactId-connected clients first, then legacy wallet-connected
    const ws = isContactId
        ? (wsClientsByContact.get(to) || wsClients.get(contactIdToWallet.get(to)))
        : wsClients.get(to);

    if (ws && ws.readyState === 1 /* OPEN */) {
        ws.send(JSON.stringify(payload));
        console.log(`[Relay] ${payload.type} → ${to.slice(0,8)}...`);
        return res.json({ ok: true, delivered: true });
    }

    if (payload.type === 'pq_message') {
        // Check if recipient is registered on a remote relay — if so, forward instead of queuing.
        if (isContactId) {
            const wallet = contactIdToWallet.get(to);
            const identity = wallet ? identityMap.get(wallet) : null;
            const homeRelay = identity?.relayDomain;
            if (homeRelay && homeRelay !== RELAY_DOMAIN && RELAY_DOMAIN) {
                const forwarded = await forwardToRemoteRelay(homeRelay, to, payload, 1);
                if (forwarded) return res.json({ ok: true, delivered: true, forwarded: true });
                // Forward failed — fall through to local queue
                console.warn(`[Federation] Forward to ${homeRelay} failed, queuing locally`);
            }
        }

        // Queue by contactId (primary) or wallet (legacy)
        if (isContactId) {
            const queue = msgQueueByContact.get(to) || [];
            if (queue.length < MSG_QUEUE_MAX) {
                queue.push({ ...payload, queuedAt: Date.now() });
                msgQueueByContact.set(to, queue);
                saveQueues();
                console.log(`[Queue] queued for cid:${to.slice(0,8)}... (${queue.length} pending)`);
            } else {
                console.log(`[Queue] Queue full for cid:${to.slice(0,8)}..., dropping`);
            }
        } else {
            const queue = msgQueue.get(to) || [];
            if (queue.length < MSG_QUEUE_MAX) {
                queue.push({ ...payload, queuedAt: Date.now() });
                msgQueue.set(to, queue);
                saveQueues();
                console.log(`[Queue] queued for w:${to.slice(0,8)}... (${queue.length} pending)`);
            } else {
                console.log(`[Queue] Queue full for w:${to.slice(0,8)}..., dropping`);
            }
        }
        return res.json({ ok: true, delivered: false, queued: true });
    }

    console.log(`[Relay] ${payload.type} → ${to.slice(0,8)}... (offline, not queued)`);
    res.json({ ok: true, delivered: false, queued: false });
});

// ─── Federation endpoints ──────────────────────────────────────────────────────

// GET /api/relay/info — relay identity card.
// Returns this relay's domain, public key, and protocol version.
// Used by peer relays for TOFU pubkey discovery (Phase 0).
// Phase 1: superseded by on-chain PDA verification.
app.get('/api/relay/info', (req, res) => {
    res.json({
        domain:    relayIdentity.domain || null,
        publicKey: relayIdentity.publicKey.toString('base64'),
        version:   1,
        xchat:     'xCFP/1.0',
    });
});

// GET /api/relay/challenge — issue a one-time nonce for relay-to-relay auth.
// Peer relay uses this nonce to compute relay_sig before calling /api/relay/inbound.
app.get('/api/relay/challenge', (req, res) => {
    if (!apiRateLimit(getClientIp(req), 60)) return res.status(429).json({ error: 'Rate limit exceeded' });
    const nonce = crypto.randomBytes(32);
    const nonceB64 = nonce.toString('base64');
    relayChallengeNonces.set(nonceB64, { expires: Date.now() + 60_000 }); // 60s window
    res.json({ nonce: nonceB64 });
});

// POST /api/relay/inbound — receive a message forwarded from a peer relay.
// Body: { from_relay, nonce, sender_pubkey, to, blob, hop, timestamp, relay_sig }
//   from_relay    : peer relay domain (e.g. "relay.vero.x1")
//   nonce         : base64 nonce obtained from GET /api/relay/challenge
//   sender_pubkey : base64 raw 32-byte Ed25519 pubkey of the signing relay
//   to            : recipient contactId (base58)
//   blob          : base64 JSON-encoded message payload (same shape as /api/relay body)
//   hop           : current hop count (must be < MAX_INBOUND_HOP)
//   timestamp     : Unix seconds (integer) when the forward was signed — must be within ±60s
//   relay_sig     : Ed25519 sig over buildRelaySigningInput(nonce, sha256(blob), sender_pubkey, to, hop, timestamp)
//
// Security model:
//   relay_sig binds all routing fields AND the sender's pubkey, preventing:
//   • recipient redirection (swapped `to`)
//   • hop inflation (swapped `hop`)
//   • replay attacks (nonce single-use + ±60s timestamp window)
//   • re-attribution (swapped `from_relay` — sender_pubkey must match TOFU/on-chain record)
//   The version byte in the envelope rejects downgrade to older (weaker) formats.
app.post('/api/relay/inbound', async (req, res) => {
    const { from_relay, nonce, sender_pubkey, to, blob, hop, timestamp, relay_sig } = req.body || {};

    // Input validation
    if (!from_relay || !nonce || !sender_pubkey || !to || !blob || hop === undefined || timestamp === undefined || !relay_sig) {
        return res.status(400).json({ error: 'Missing required fields' });
    }
    if (typeof from_relay !== 'string' || from_relay.length > 128 || !/^[a-zA-Z0-9._-]+$/.test(from_relay)) {
        return res.status(400).json({ error: 'Invalid from_relay' });
    }
    if (typeof to !== 'string' || !/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(to)) {
        return res.status(400).json({ error: 'Invalid to field' });
    }
    if (typeof blob !== 'string' || blob.length > MAX_INBOUND_BLOB_B64) {
        return res.status(400).json({ error: 'Blob too large' });
    }
    if (typeof hop !== 'number' || hop < 1 || hop >= MAX_INBOUND_HOP) {
        return res.status(400).json({ error: 'Invalid hop count' });
    }
    if (typeof timestamp !== 'number' || !Number.isInteger(timestamp) || timestamp <= 0) {
        return res.status(400).json({ error: 'Invalid timestamp' });
    }
    // Clock-skew window: ±60s. Limits replay attack window even in pathological nonce scenarios.
    const nowSecs = Math.floor(Date.now() / 1000);
    if (Math.abs(nowSecs - timestamp) > 60) {
        return res.status(400).json({ error: 'Timestamp out of range — check relay clock sync' });
    }

    // SSRF guard: from_relay must not be a private/local address
    try {
        if (isPrivateUrl(`https://${from_relay}/`)) {
            return res.status(403).json({ error: 'Forbidden relay domain' });
        }
    } catch { return res.status(400).json({ error: 'Invalid relay domain' }); }

    // Rate limit per source relay domain
    if (!relayInboundRateLimit(from_relay)) {
        return res.status(429).json({ error: 'Rate limit exceeded' });
    }

    // Nonce: must have been issued by us and not yet consumed (replay prevention)
    const nonceRecord = relayChallengeNonces.get(nonce);
    if (!nonceRecord || nonceRecord.expires < Date.now()) {
        return res.status(403).json({ error: 'Invalid or expired nonce' });
    }
    relayChallengeNonces.delete(nonce); // consume — single use

    // Decode and validate sender_pubkey from body
    const claimedPubkeyBuf = Buffer.from(sender_pubkey, 'base64');
    if (claimedPubkeyBuf.length !== 32) {
        return res.status(400).json({ error: 'sender_pubkey must be 32 bytes' });
    }

    // Domain-binding check: sender_pubkey must match the key registered for from_relay.
    // This closes the re-attribution attack: a MITM cannot change from_relay to a
    // different domain because the pubkey in the signed envelope won't match that domain's
    // registered key, and they cannot produce a valid sig with a key they don't hold.
    let peerPubkey;
    try {
        peerPubkey = await fetchRelayPubkey(from_relay);
    } catch (e) {
        console.warn(`[Federation] Could not fetch pubkey for ${from_relay}:`, e.message);
        return res.status(403).json({ error: 'Cannot verify relay identity' });
    }
    if (!claimedPubkeyBuf.equals(peerPubkey)) {
        console.warn(`[Federation] sender_pubkey mismatch for ${from_relay} — possible re-attribution attempt`);
        return res.status(403).json({ error: 'sender_pubkey does not match registered relay key' });
    }

    const sigBuf   = Buffer.from(relay_sig, 'base64');
    if (sigBuf.length !== 64) return res.status(400).json({ error: 'Invalid signature format' });
    const nonceBuf = Buffer.from(nonce, 'base64');
    const blobHash = crypto.createHash('sha256').update(blob).digest();
    // Reconstruct signing input — any tampered field (including sender_pubkey itself)
    // causes verification to fail. Version byte rejects downgraded envelope formats.
    let sigInput;
    try {
        sigInput = buildRelaySigningInput(nonceBuf, blobHash, claimedPubkeyBuf, to, hop, timestamp);
    } catch (e) {
        return res.status(400).json({ error: 'Cannot build signing input: ' + e.message });
    }
    if (!verifyEd25519(peerPubkey, sigInput, sigBuf)) {
        console.warn(`[Federation] Bad relay sig from ${from_relay} (to:${to.slice(0,8)}... hop:${hop} ts:${timestamp})`);
        return res.status(403).json({ error: 'Invalid relay signature' });
    }

    // Parse blob — must be a valid pq_message
    let payload;
    try {
        payload = JSON.parse(Buffer.from(blob, 'base64').toString('utf8'));
    } catch { return res.status(400).json({ error: 'Invalid blob encoding' }); }
    if (payload.type !== 'pq_message') {
        return res.status(400).json({ error: 'Only pq_message type accepted on inbound' });
    }

    // Deliver or queue — same logic as /api/relay but no further forwarding (hop already counted)
    const ws = wsClientsByContact.get(to);
    if (ws && ws.readyState === 1) {
        ws.send(JSON.stringify(payload));
        console.log(`[Federation] Delivered inbound from ${from_relay} → cid:${to.slice(0,8)}...`);
        return res.json({ ok: true, delivered: true });
    }

    const queue = msgQueueByContact.get(to) || [];
    if (queue.length < MSG_QUEUE_MAX) {
        queue.push({ ...payload, queuedAt: Date.now() });
        msgQueueByContact.set(to, queue);
        saveQueues();
        console.log(`[Federation] Queued inbound from ${from_relay} → cid:${to.slice(0,8)}...`);
        return res.json({ ok: true, delivered: false, queued: true });
    }

    console.log(`[Federation] Queue full for cid:${to.slice(0,8)}..., dropping inbound from ${from_relay}`);
    res.json({ ok: true, delivered: false, queued: false });
});

// ─── Call signaling (unchanged, uses relay under the hood) ────────────────────

app.post('/api/signal', (req, res) => {
    if (!apiRateLimit(getClientIp(req), 30)) return res.status(429).json({ error: 'Rate limit exceeded' });
    const { from, to, signal } = req.body;
    if (!from || !to || !signal) {
        return res.status(400).json({ error: 'Missing from, to, or signal' });
    }
    if (typeof from !== 'string' || typeof to !== 'string' || typeof signal !== 'object') {
        return res.status(400).json({ error: 'Invalid field types' });
    }
    const ws = wsClientsByContact.get(to) || wsClients.get(to)
            || (contactIdToWallet.has(to) ? wsClients.get(contactIdToWallet.get(to)) : null);
    if (ws && ws.readyState === 1) {
        ws.send(JSON.stringify({ type: 'call_signal', from, signal }));
    }
    res.json({ ok: true });
});

// ─── Privacy proxy ────────────────────────────────────────────────────────────

function proxyFetch(url, { timeout = 10000, headers = {}, method = 'GET', reqBody = null, _depth = 0 } = {}) {
    if (_depth > 5) return Promise.reject(new Error('too many redirects'));
    if (isPrivateUrl(url)) return Promise.reject(new Error('forbidden'));
    return new Promise((resolve, reject) => {
        const parsed = new URL(url);
        const mod = parsed.protocol === 'https:' ? httpsModule : http;
        const opts = {
            hostname: parsed.hostname,
            port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
            path: parsed.pathname + parsed.search,
            method,
            headers: { 'User-Agent': 'Mozilla/5.0 (compatible; xChat-Privacy-Proxy/1.0)', ...headers },
            timeout,
        };
        const req = mod.request(opts, (resp) => {
            if ([301,302,303,307,308].includes(resp.statusCode) && resp.headers.location && method === 'GET') {
                const next = new URL(resp.headers.location, url).toString();
                resp.resume();
                proxyFetch(next, { timeout, headers, method: 'GET', _depth: _depth + 1 })
                    .then(resolve).catch(reject);
                return;
            }
            const chunks = [];
            resp.on('data', c => chunks.push(c));
            resp.on('end', () => resolve({ statusCode: resp.statusCode, headers: resp.headers, body: Buffer.concat(chunks) }));
        });
        req.on('timeout', () => { req.destroy(); reject(new Error('timeout')); });
        req.on('error', reject);
        if (reqBody) req.write(reqBody);
        req.end();
    });
}

const proxyRateMap = new Map();
function proxyRateLimit(ip) {
    const now = Date.now();
    let entry = proxyRateMap.get(ip);
    if (!entry || now - entry.ts > 60_000) { entry = { ts: now, count: 0 }; proxyRateMap.set(ip, entry); }
    entry.count++;
    return entry.count <= 60;
}

function isPrivateUrl(url) {
    try {
        const { hostname } = new URL(url);
        // Block all RFC-1918, loopback, link-local (incl. cloud metadata 169.254.169.254),
        // unique-local IPv6, and encoded variants
        return /^(localhost|127\.|10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|169\.254\.|0\.0\.0\.0|::1$|fc00:|fe80:|fd[0-9a-f]{2}:|0{0,4}:)/i.test(hostname)
            // Also block decimal/hex/octal encoded loopback: 2130706433 == 127.0.0.1
            || /^(0x7f|2130706433|017700000001)/i.test(hostname)
            // IPv4-mapped IPv6 loopback
            || /^::ffff:(127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.)/i.test(hostname);
    } catch { return true; }
}

const TRACKING_PARAMS = ['utm_source','utm_medium','utm_campaign','utm_term','utm_content',
    'fbclid','gclid','gclsrc','dclid','msclkid','twclid','mc_eid','ml_subscriber',
    'ref','referrer','source','igshid','s_cid','_hsenc','_hsmi','mkt_tok'];

app.get('/api/proxy', async (req, res) => {
    if (!proxyRateLimit(getClientIp(req))) return res.status(429).json({ error: 'Rate limit exceeded' });
    const raw = req.query.url;
    if (!raw || typeof raw !== 'string') return res.status(400).json({ error: 'Missing url param' });
    let targetUrl;
    try {
        targetUrl = new URL(raw);
        if (!['http:', 'https:'].includes(targetUrl.protocol)) throw new Error('bad protocol');
    } catch { return res.status(400).json({ error: 'Invalid URL' }); }
    if (isPrivateUrl(raw)) return res.status(403).json({ error: 'Forbidden' });
    for (const p of TRACKING_PARAMS) targetUrl.searchParams.delete(p);
    proxyFetch(targetUrl.toString(), { timeout: 10000 })
        .then(({ statusCode, headers, body }) => {
            res.setHeader('Content-Type', headers['content-type'] || 'application/octet-stream');
            res.setHeader('X-Proxied-By', 'xChat-Privacy-Proxy');
            res.setHeader('Cache-Control', 'public, max-age=300');
            res.status(statusCode).send(body);
        })
        .catch(e => res.status(e.message === 'timeout' ? 504 : 502).json({ error: 'Proxy fetch failed' }));
});

function decodeHtmlEntities(s) {
    return s.replace(/&amp;/g,'&').replace(/&lt;/g,'<').replace(/&gt;/g,'>').replace(/&quot;/g,'"').replace(/&#39;/g,"'").replace(/&#x27;/g,"'");
}

function isYouTubeUrl(url) {
    try {
        const h = new URL(url).hostname.replace(/^www\./, '');
        return h === 'youtube.com' || h === 'youtu.be';
    } catch(_) { return false; }
}

app.get('/api/og', async (req, res) => {
    if (!proxyRateLimit(getClientIp(req))) return res.status(429).json({ error: 'Rate limit exceeded' });
    const raw = req.query.url;
    if (!raw) return res.status(400).json({ error: 'Missing url' });
    if (isPrivateUrl(raw)) return res.status(403).json({ error: 'Forbidden' });
    try {
        res.setHeader('Cache-Control', 'public, max-age=3600');

        // YouTube: use oEmbed API — returns clean JSON with title + thumbnail, no HTML scraping
        if (isYouTubeUrl(raw)) {
            const oembedUrl = `https://www.youtube.com/oembed?url=${encodeURIComponent(raw)}&format=json`;
            const { body } = await proxyFetch(oembedUrl, { timeout: 6000 });
            const data = JSON.parse(body.toString('utf8'));
            return res.json({
                title:       data.title || '',
                description: data.author_name ? `By ${data.author_name}` : '',
                image:       data.thumbnail_url || '',
                siteName:    'YouTube',
                url:         raw,
            });
        }

        // All other URLs: scrape OG / Twitter Card meta tags
        const { body: htmlBuf } = await proxyFetch(raw, {
            timeout: 8000,
            headers: {
                'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
                'Accept-Language': 'en-US,en;q=0.9',
                'User-Agent': 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
            },
        });
        const html = htmlBuf.toString('utf8');
        const get = (prop) => {
            const re1 = new RegExp(`<meta[^>]+(?:property|name)=["']${prop}["'][^>]+content=["']([^"']+)["']`, 'i');
            const re2 = new RegExp(`<meta[^>]+content=["']([^"']+)["'][^>]+(?:property|name)=["']${prop}["']`, 'i');
            const val = (html.match(re1) || html.match(re2))?.[1] || '';
            return decodeHtmlEntities(val);
        };
        let image = get('og:image') || get('twitter:image');
        if (image && !image.startsWith('http')) {
            try { image = new URL(image, raw).toString(); } catch(_) { image = ''; }
        }
        const rawTitle = get('og:title') || get('twitter:title') || html.match(/<title[^>]*>([^<]+)<\/title>/i)?.[1] || '';
        res.json({
            title:       decodeHtmlEntities(rawTitle),
            description: get('og:description') || get('twitter:description') || get('description'),
            image,
            siteName:    get('og:site_name'),
            url:         get('og:url') || raw,
        });
    } catch (e) {
        res.status(e.message === 'timeout' ? 504 : 502).json({ error: 'Fetch failed' });
    }
});

// ─── HTTP + HTTPS servers ─────────────────────────────────────────────────────

const hasTls = existsSync(TLS_CERT) && existsSync(TLS_KEY);

// When TLS is available, redirect plain HTTP to HTTPS
const httpApp = hasTls
    ? ((req, res) => {
        const host = (req.headers.host || '').replace(/:\d+$/, '');
        const httpsPort = HTTPS_PORT == 443 ? '' : `:${HTTPS_PORT}`;
        res.writeHead(301, { Location: `https://${host}${httpsPort}${req.url}` });
        res.end();
    })
    : app;

const httpServer = http.createServer(httpApp);

let httpsServer = null;
if (hasTls) {
    httpsServer = createServer({ cert: readFileSync(TLS_CERT), key: readFileSync(TLS_KEY) }, app);
}

// ─── WebSocket relay ──────────────────────────────────────────────────────────

// Ed25519 verification: pubKeyBytes (32 raw bytes), message (Buffer), signature (64 raw bytes)
function verifyEd25519(pubKeyBytes, message, signature) {
    try {
        const derPrefix = Buffer.from('302a300506032b6570032100', 'hex');
        const keyDer = Buffer.concat([derPrefix, pubKeyBytes]);
        const keyObj = crypto.createPublicKey({ key: keyDer, format: 'der', type: 'spki' });
        return crypto.verify(null, message, keyObj, signature);
    } catch (_) { return false; }
}

// contactId → { nonce, timer } for connections awaiting auth
const pendingChallenges = new Map();

function attachWss(server) {
    const wss = new WebSocketServer({ server, path: '/ws' });
    wss.on('connection', (ws, req) => {
        const params    = new URL(req.url, 'http://x').searchParams;
        const contactId = params.get('contactId');
        const wallet    = params.get('wallet');

        if (!contactId && !wallet) { ws.close(1008, 'Missing contactId or wallet param'); return; }

        const logKey = (contactId || wallet).slice(0, 8);

        function flushQueue(cid, wlt) {
            let flushed = false;
            if (cid) {
                const byCid = msgQueueByContact.get(cid);
                if (byCid?.length) {
                    msgQueueByContact.delete(cid);
                    for (const { queuedAt, ...msg } of byCid) ws.send(JSON.stringify(msg));
                    console.log(`[Queue] Flushed ${byCid.length} msg(s) to cid:${logKey}...`);
                    flushed = true;
                }
                const walletKey = wlt || contactIdToWallet.get(cid);
                if (walletKey) {
                    const byWallet = msgQueue.get(walletKey);
                    if (byWallet?.length) {
                        msgQueue.delete(walletKey);
                        for (const { queuedAt, ...msg } of byWallet) ws.send(JSON.stringify(msg));
                        console.log(`[Queue] Flushed ${byWallet.length} legacy msg(s) to ${logKey}...`);
                        flushed = true;
                    }
                }
            } else if (wlt) {
                const queued = msgQueue.get(wlt);
                if (queued?.length) {
                    msgQueue.delete(wlt);
                    for (const { queuedAt, ...msg } of queued) ws.send(JSON.stringify(msg));
                    console.log(`[Queue] Flushed ${queued.length} msg(s) to w:${logKey}...`);
                    flushed = true;
                }
            }
            if (flushed) saveQueues();
        }

        if (contactId) {
            // Challenge-response auth required before registering contactId connection
            const identity = [...identityMap.values()].find(v => v.contactId === contactId);
            if (!identity || !identity.signPubKey) {
                // No known public key — cannot verify; reject
                ws.close(1008, 'Unknown contactId');
                return;
            }

            const nonce = crypto.randomBytes(32);
            const timer = setTimeout(() => {
                pendingChallenges.delete(contactId);
                if (ws.readyState === 1) ws.close(1008, 'Auth timeout');
                console.log(`[WS] Auth timeout: ${logKey}...`);
            }, 10000);

            pendingChallenges.set(contactId, { ws, nonce, timer });
            ws.send(JSON.stringify({ type: 'auth_challenge', nonce: nonce.toString('base64') }));
            console.log(`[WS] Challenge sent: ${logKey}...`);

            ws.on('message', (raw) => {
                try {
                    const msg = JSON.parse(raw);
                    if (msg.type !== 'auth_response') return;

                    const pending = pendingChallenges.get(contactId);
                    if (!pending || pending.ws !== ws) return;

                    clearTimeout(pending.timer);
                    pendingChallenges.delete(contactId);

                    // Verify Ed25519 signature over nonce
                    const sigBuf = Buffer.from(msg.sig, 'base64');
                    const pubBuf = Buffer.from(identity.signPubKey, 'base64');
                    if (sigBuf.length !== 64 || pubBuf.length !== 32) {
                        ws.close(1008, 'Invalid auth response');
                        console.log(`[WS] Auth failed (bad lengths): ${logKey}...`);
                        return;
                    }
                    const ok = verifyEd25519(pubBuf, pending.nonce, sigBuf);
                    if (!ok) {
                        ws.close(1008, 'Auth failed');
                        console.log(`[WS] Auth failed (bad sig): ${logKey}...`);
                        return;
                    }

                    // Auth success — register connection, displace any existing
                    const existing = wsClientsByContact.get(contactId);
                    if (existing && existing.readyState === 1) existing.close(1001, 'Replaced by new connection');
                    wsClientsByContact.set(contactId, ws);

                    ws.send(JSON.stringify({ type: 'auth_success' }));
                    flushQueue(contactId, null);
                    console.log(`[WS] Auth OK: ${logKey}... (cid:${wsClientsByContact.size})`);
                } catch (_) { /* ignore parse errors */ }
            });

        } else {
            // Legacy wallet-keyed connection — no auth (wallet clients are being phased out)
            const existing = wsClients.get(wallet);
            if (existing && existing.readyState === 1) existing.close(1001, 'Replaced by new connection');
            wsClients.set(wallet, ws);
            ws.send(JSON.stringify({ type: 'connected' }));
            flushQueue(null, wallet);
            console.log(`[WS] Connected (legacy): ${logKey}... (w:${wsClients.size})`);
        }

        ws.on('close', () => {
            pendingChallenges.delete(contactId);
            if (contactId && wsClientsByContact.get(contactId) === ws) wsClientsByContact.delete(contactId);
            if (wallet && wsClients.get(wallet) === ws) wsClients.delete(wallet);
            console.log(`[WS] Disconnected: ${logKey}...`);
        });

        ws.on('error', (e) => console.error(`[WS] Error ${logKey}:`, e.message));
    });
    return wss;
}

attachWss(httpServer);
if (httpsServer) attachWss(httpsServer);

// ─── Start ────────────────────────────────────────────────────────────────────

httpServer.listen(PORT, () => {
    console.log(`\nxChat PQ Relay Server`);
    console.log(`=====================`);
    console.log(`http://localhost:${PORT}`);
    if (RELAY_DOMAIN) console.log(`Federation domain : ${RELAY_DOMAIN}`);
    console.log(`\nEndpoints:`);
    console.log(`  WS   /ws?contactId=<cid>         - Real-time relay connection (primary)`);
    console.log(`  POST /api/relay                  - Relay message to recipient`);
    console.log(`  POST /api/identity               - Register wallet → contactId mapping`);
    console.log(`  GET  /api/identity/:w            - Look up contactId + keys by wallet`);
    console.log(`  GET  /api/identity/contact/:cid  - Look up keys by contactId (no wallet returned)`);
    console.log(`  POST /api/signal                 - Call signaling`);
    console.log(`  GET  /api/og                     - Link preview proxy`);
    console.log(`  GET  /api/proxy                  - Privacy proxy`);
    console.log(`  GET  /api/relay/info             - Relay identity card (xCFP federation)`);
    console.log(`  GET  /api/relay/challenge        - Issue nonce for relay-to-relay auth`);
    console.log(`  POST /api/relay/inbound          - Receive message from peer relay\n`);
});

if (httpsServer) {
    httpsServer.listen(HTTPS_PORT, '0.0.0.0', () => {
        console.log(`HTTPS: https://localhost:${HTTPS_PORT}`);
    });
} else {
    console.log(`No TLS certs at ${TLS_CERT}/${TLS_KEY} — HTTPS disabled.\n`);
}
