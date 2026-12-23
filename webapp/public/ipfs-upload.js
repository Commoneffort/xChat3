// xChat IPFS File Transfer — True E2E Encryption
//
// Encryption model:
//   File is encrypted with the X25519 ECDH shared secret between sender and
//   recipient — the same key that encrypts xChat messages. The recipient can
//   decrypt without a wallet signature or vault login. IPFS is just storage.
//
// Flow (send):
//   1. Derive shared secret:  ECDH(senderPrivKey, recipientPubKey) → HKDF
//   2. Encrypt file:          AES-256-GCM(sharedSecret, randomIV, fileBytes)
//   3. Upload ciphertext:     POST to vault.x1.xyz/ipfs
//   4. Send CID in message:   { type:'file', cid, name, size, iv, tag }
//
// Flow (receive):
//   1. Derive shared secret:  ECDH(recipientPrivKey, senderPubKey) → HKDF
//   2. Fetch ciphertext:      GET vault.x1.xyz/ipfs/files/<cid>
//   3. Decrypt:               AES-256-GCM(sharedSecret, iv, ciphertext)
//   4. Offer download:        createObjectURL(decryptedBytes)
//
// The server (IPFS) sees only random-looking ciphertext. No key ever touches
// the server. Two people who share a conversation can decrypt; nobody else can.
//
// Built: 2026-02-25 | Theo (@xxen_bot)

import { x25519 } from '@noble/curves/ed25519';
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';
import { xchatEncapsulate, xchatDecapsulate } from './xchat-pq-crypto.js?v=20261203b';

// ── Constants ────────────────────────────────────────────────────────────────

const IPFS_API       = 'https://vault.x1.xyz/ipfs';
const DOMAIN_SEP     = 'x1-msg-v1';              // same as xchat.js
const FILE_LABEL     = 'x1-file-v1';             // sub-label for v1/v2 file encryption (X25519)
const FILE_LABEL_V3  = 'x1-file-v3';             // sub-label for v3 file key derivation (ML-KEM-768)
const MAX_FILE_BYTES = 50 * 1024 * 1024;         // 50 MB hard cap
const CHUNK_SIZE     =  5 * 1024 * 1024;         // 5 MB — files larger than this upload in chunks
// ML-KEM-768 sizes (from @noble/post-quantum)
const MLKEM_CT_BYTES = 1088;

// ── Shared-secret derivation (mirrors xchat.js computeSharedSecret) ──────────

function computeSharedSecret(ourPrivateKey, theirPublicKey) {
    const shared = x25519.getSharedSecret(ourPrivateKey, theirPublicKey);
    // Use a different label than messages so file keys are domain-separated
    return hkdf(sha256, shared, new Uint8Array(0),
        new TextEncoder().encode(DOMAIN_SEP + '-' + FILE_LABEL), 32);
}

// ── AES-256-GCM via WebCrypto (browser native — no extra deps) ───────────────

async function importAESKey(keyBytes) {
    return crypto.subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

async function aesEncrypt(keyBytes, plaintext) {
    const key = await importAESKey(keyBytes);
    const iv  = crypto.getRandomValues(new Uint8Array(12));
    const ct  = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plaintext);
    return { iv, ciphertext: new Uint8Array(ct) };
}

async function aesDecrypt(keyBytes, iv, ciphertext) {
    const key = await importAESKey(keyBytes);
    const pt  = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ciphertext);
    return new Uint8Array(pt);
}

// ── IPFS upload/download ──────────────────────────────────────────────────────

// Fallback gateway list for reads — vault.x1.xyz is still the sole upload target
// (replacing that is a bigger change, deferred), but if it's ever unreachable,
// reads can still succeed via a public gateway or the connected relay's own
// pinned copy (prepended at runtime by getRelayInfo(), see xchat.js).
const IPFS_GATEWAYS = ['https://vault.x1.xyz/ipfs', 'https://ipfs.io/ipfs', 'https://dweb.link/ipfs'];

function _currentGateways() {
    const relayGw = window.state?.ipfsGateway ? `${window.state.ipfsGateway}/ipfs` : null;
    return relayGw && !IPFS_GATEWAYS.includes(relayGw) ? [relayGw, ...IPFS_GATEWAYS] : IPFS_GATEWAYS;
}

// Best-effort: ask the connected relay to pin a CID we just uploaded to vault.x1.xyz.
// Fire-and-forget — a relay with no local IPFS daemon just no-ops.
function pinToRelay(cid) {
    fetch(`${window.API_BASE || ''}/api/pin`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ cid }),
    }).catch(() => {});
}

// Upload target: vault.x1.xyz by default (decentralized shared IPFS service; needs no local
// node on the relay). Users who prioritise IP-privacy over that can opt in to routing uploads
// through their relay's own IPFS node (localStorage 'xchat-upload-via-relay' = '1'), which hides
// their IP from vault. Either way the payload is already AES-256-GCM ciphertext — no host ever
// sees plaintext. See window.setUploadViaRelay in xchat.js.
const VAULT_TIMEOUT_MS = 20000;
function _preferRelayUpload() {
    try { return localStorage.getItem('xchat-upload-via-relay') === '1'; } catch { return false; }
}
async function _addToRelayIpfs(form) {
    const res = await fetch(`${window.API_BASE || ''}/api/ipfs-add?pin=true`, { method: 'POST', body: form });
    if (!res.ok) throw new Error(`relay add ${res.status}`);
    const last = (await res.text()).trim().split('\n').filter(Boolean).pop();
    const data = JSON.parse(last);
    const cid = data.Hash || data.cid || data.CID;
    if (!cid) throw new Error('relay add returned no CID');
    return cid;
}
async function _addToVault(form) {
    // No custom headers — vault.x1.xyz CORS policy only allows standard headers.
    // The filename is embedded in the FormData part itself (second arg to append).
    // Bounded: with no timeout a down vault hung every upload until the browser gave up.
    const res = await fetch(`${IPFS_API}/api/v0/add?pin=true`, { method: 'POST', body: form, signal: AbortSignal.timeout(VAULT_TIMEOUT_MS) });
    if (!res.ok) {
        const msg = await res.text().catch(() => res.statusText);
        throw new Error(`IPFS upload failed (${res.status}): ${msg}`);
    }
    const data = await res.json();
    const cid = data.Hash || data.cid || data.CID;
    if (!cid) throw new Error('IPFS returned no CID');
    return cid;
}
async function ipfsUpload(ciphertextBytes, filename) {
    const blob = new Blob([ciphertextBytes], { type: 'application/octet-stream' });
    const form = new FormData();
    form.append('file', blob, filename + '.enc');
    let cid;
    if (_preferRelayUpload()) {
        try { cid = await _addToRelayIpfs(form); }
        catch (_) { cid = await _addToVault(form); } // relay has no node / errored → vault
    } else {
        // Default: vault, falling back to the relay's own node. vault used to be the ONLY
        // target, so when it went down every file send failed outright.
        try { cid = await _addToVault(form); }
        catch (vaultErr) {
            try { cid = await _addToRelayIpfs(form); }
            catch (_) { throw vaultErr; }
        }
    }
    pinToRelay(cid);
    return cid;
}

async function ipfsFetch(cid) {
    let lastErr;
    for (const gateway of _currentGateways()) {
        try {
            // Kubo RPC API — cat is at /api/v0/cat?arg=<cid>
            // Per-gateway bound: a dead gateway (vault.x1.xyz has gone down) must cost seconds, not a hang.
            const res = await fetch(`${gateway}/api/v0/cat?arg=${encodeURIComponent(cid)}`, { method: 'POST', signal: AbortSignal.timeout(30000) });
            if (!res.ok) throw new Error(`IPFS fetch failed (${res.status})`);
            // Guard against malicious CIDs pointing to unbounded blobs — check Content-Length first
            const contentLength = parseInt(res.headers.get('content-length') || '0', 10);
            if (contentLength > MAX_FILE_BYTES) throw new Error(`IPFS file too large (${contentLength} bytes, max ${MAX_FILE_BYTES})`);
            const bytes = new Uint8Array(await res.arrayBuffer());
            if (bytes.byteLength > MAX_FILE_BYTES) throw new Error(`IPFS file too large (${bytes.byteLength} bytes, max ${MAX_FILE_BYTES})`);
            return bytes;
        } catch (e) {
            lastErr = e;
        }
    }
    throw lastErr || new Error(`IPFS fetch failed for ${cid}`);
}

// ── Base64 helpers (for embedding iv in message JSON) ────────────────────────

function toB64(bytes) {
    return btoa(String.fromCharCode(...bytes));
}

function fromB64(str) {
    return new Uint8Array(atob(str).split('').map(c => c.charCodeAt(0)));
}

// ── Public API ────────────────────────────────────────────────────────────────

// Per-chunk key derivation: derive a unique 32-byte key for each chunk index so
// that AES-GCM nonces never collide even if IVs are reused across chunks.
function deriveChunkKey(sharedSecret, chunkIndex) {
    const indexBytes = new Uint8Array(4);
    new DataView(indexBytes.buffer).setUint32(0, chunkIndex, false);
    return hkdf(sha256, sharedSecret, indexBytes,
        new TextEncoder().encode(DOMAIN_SEP + '-' + FILE_LABEL + '-chunk'), 32);
}

/**
 * Encrypt a File and upload it to IPFS.
 *
 * Files ≤ 5 MB: single-blob upload (xchat-file-v1 format, backward compat).
 * Files >  5 MB: chunked upload (xchat-file-v2 format). Each chunk is read from
 * disk with File.slice() so only one 5 MB slice is in browser memory at a time —
 * large files no longer OOM on low-memory devices.
 *
 * @param {File}       file            - Browser File object
 * @param {Uint8Array} ourPrivateKey   - Sender's X25519 private key
 * @param {Uint8Array} theirPublicKey  - Recipient's X25519 public key
 * @param {Function}   onProgress      - ({ pct, msg }) callback
 * @returns {Object} message attachment payload — embed this in the xChat message
 */
export async function encryptAndUpload(file, ourPrivateKey, theirPublicKey, onProgress = () => {}) {
    if (file.size > MAX_FILE_BYTES) {
        throw new Error(`File too large (${(file.size / 1024 / 1024).toFixed(1)} MB). Max 50 MB.`);
    }

    onProgress({ pct: 5, msg: 'Deriving shared key…' });
    const sharedSecret = computeSharedSecret(ourPrivateKey, theirPublicKey);

    // ── Small file: single-blob path (v1, backward compatible) ────────────────
    if (file.size <= CHUNK_SIZE) {
        onProgress({ pct: 15, msg: `Reading ${file.name}…` });
        const fileBytes = new Uint8Array(await file.arrayBuffer());

        onProgress({ pct: 35, msg: 'Encrypting…' });
        const { iv, ciphertext } = await aesEncrypt(sharedSecret, fileBytes);

        onProgress({ pct: 55, msg: 'Uploading to IPFS…' });
        const cid = await ipfsUpload(ciphertext, file.name);

        onProgress({ pct: 100, msg: 'Done!' });
        return {
            type: 'xchat-file-v1',
            cid,
            name: file.name,
            mime: file.type || 'application/octet-stream',
            size: file.size,
            iv:   toB64(iv),
        };
    }

    // ── Large file: chunked path (v2) ─────────────────────────────────────────
    // Only CHUNK_SIZE bytes in memory at a time — safe on mobile.
    const totalChunks = Math.ceil(file.size / CHUNK_SIZE);
    const chunks = [];

    for (let i = 0; i < totalChunks; i++) {
        const start     = i * CHUNK_SIZE;
        const end       = Math.min(start + CHUNK_SIZE, file.size);
        const chunkBlob = file.slice(start, end);                         // disk slice — no full load
        const chunkBytes = new Uint8Array(await chunkBlob.arrayBuffer()); // 5 MB max

        const chunkKey           = deriveChunkKey(sharedSecret, i);
        const { iv, ciphertext } = await aesEncrypt(chunkKey, chunkBytes);
        const cid                = await ipfsUpload(ciphertext, `${file.name}.chunk${i}`);

        chunks.push({ cid, iv: toB64(iv) });

        const pct = 10 + Math.round(85 * (i + 1) / totalChunks);
        onProgress({ pct, msg: `Uploading chunk ${i + 1}/${totalChunks}…` });
    }

    onProgress({ pct: 100, msg: 'Done!' });
    return {
        type:   'xchat-file-v2',
        chunks,
        name:   file.name,
        mime:   file.type || 'application/octet-stream',
        size:   file.size,
    };
}

/**
 * Fetch and decrypt a file attachment received in an xChat message.
 * Handles both xchat-file-v1 (single blob) and xchat-file-v2 (chunked).
 *
 * @param {Object}     attachment     - The xchat-file-v1 or xchat-file-v2 payload
 * @param {Uint8Array} ourPrivateKey  - Recipient's X25519 private key
 * @param {Uint8Array} theirPublicKey - Sender's X25519 public key
 * @param {Function}   onProgress     - ({ pct, msg }) callback
 * @returns {Object} { bytes: Uint8Array, name: string, mime: string }
 */
export async function fetchAndDecrypt(attachment, ourPrivateKey, theirPublicKey, onProgress = () => {}) {
    const { name, mime } = attachment;
    const sharedSecret = computeSharedSecret(ourPrivateKey, theirPublicKey);

    // ── v1: single blob ───────────────────────────────────────────────────────
    if (attachment.type === 'xchat-file-v1' || attachment.cid) {
        const { cid, iv: ivB64 } = attachment;

        onProgress({ pct: 10, msg: 'Fetching from IPFS…' });
        const ciphertext = await ipfsFetch(cid);

        onProgress({ pct: 60, msg: 'Decrypting…' });
        const plaintext = await aesDecrypt(sharedSecret, fromB64(ivB64), ciphertext);

        onProgress({ pct: 100, msg: 'Done!' });
        return { bytes: plaintext, name, mime };
    }

    // ── v2: chunked ───────────────────────────────────────────────────────────
    const { chunks } = attachment;
    if (!Array.isArray(chunks) || chunks.length === 0) throw new Error('Invalid v2 attachment: no chunks');

    const parts = [];
    for (let i = 0; i < chunks.length; i++) {
        const { cid, iv: ivB64 } = chunks[i];
        const pctFetch   = Math.round(5  + 55 * i / chunks.length);
        const pctDecrypt = Math.round(60 + 35 * (i + 1) / chunks.length);

        onProgress({ pct: pctFetch, msg: `Fetching chunk ${i + 1}/${chunks.length}…` });
        const ciphertext = await ipfsFetch(cid);

        onProgress({ pct: pctDecrypt, msg: `Decrypting chunk ${i + 1}/${chunks.length}…` });
        const chunkKey  = deriveChunkKey(sharedSecret, i);
        const plaintext = await aesDecrypt(chunkKey, fromB64(ivB64), ciphertext);
        parts.push(plaintext);
    }

    // Concatenate all decrypted chunks into a single Uint8Array
    const totalBytes = parts.reduce((n, p) => n + p.byteLength, 0);
    const result = new Uint8Array(totalBytes);
    let offset = 0;
    for (const part of parts) { result.set(part, offset); offset += part.byteLength; }

    onProgress({ pct: 100, msg: 'Done!' });
    return { bytes: result, name, mime };
}

/**
 * Trigger a browser download of decrypted file bytes.
 */
export function downloadFile(bytes, name, mime) {
    // Always inert: the type comes from the sender, and a same-origin blob: URL that a browser
    // decides to render (rather than save) would run as this app. See xchatDownloadIpfsFile.
    void mime;
    const blob = new Blob([bytes], { type: 'application/octet-stream' });
    const url  = URL.createObjectURL(blob);
    const a    = document.createElement('a');
    a.href     = url;
    a.download = name;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

// ── ML-KEM-768 file transfer (v3) ────────────────────────────────────────────
//
// Key exchange model:
//   Sender: xchatEncapsulate(recipientMlKemPubKey) → { kemCt (1088 B), sharedSecret (32 B) }
//           fileKey = HKDF(sharedSecret, 'x1-msg-v1-x1-file-v3')
//           Embeds base64(kemCt) in the attachment payload.
//
//   Receiver: xchatDecapsulate(kemCt, myMlKemSecretKey) → sharedSecret
//             Derives same fileKey, decrypts with AES-256-GCM.
//
// The 1088-byte KEM ciphertext is embedded in the message JSON (≈1.5 KB base64).
// Per-chunk keys for large files are derived from fileKey with a v3-specific label,
// domain-separated from v1/v2 chunk keys.

function deriveV3FileKey(sharedSecret) {
    return hkdf(sha256, sharedSecret, new Uint8Array(0),
        new TextEncoder().encode(DOMAIN_SEP + '-' + FILE_LABEL_V3), 32);
}

function deriveV3ChunkKey(fileKey, chunkIndex) {
    const indexBytes = new Uint8Array(4);
    new DataView(indexBytes.buffer).setUint32(0, chunkIndex, false);
    return hkdf(sha256, fileKey, indexBytes,
        new TextEncoder().encode(DOMAIN_SEP + '-' + FILE_LABEL_V3 + '-chunk'), 32);
}

/**
 * Encrypt a File with ML-KEM-768 key exchange and upload to IPFS.
 *
 * Files ≤ 5 MB: single-blob (xchat-file-v3 with cid + iv + kemCt).
 * Files >  5 MB: chunked (xchat-file-v3 with chunks[] + kemCt). One KEM
 * ciphertext covers all chunks — per-chunk AES keys derived from the fileKey.
 *
 * @param {File}       file                  - Browser File object
 * @param {Uint8Array} recipientMlKemPubKey  - Recipient's ML-KEM-768 public key (1184 bytes)
 * @param {Function}   onProgress            - ({ pct, msg }) callback
 * @returns {Object} xchat-file-v3 attachment payload
 */
export async function encryptAndUploadV3(file, recipientMlKemPubKey, onProgress = () => {}) {
    if (file.size > MAX_FILE_BYTES) {
        throw new Error(`File too large (${(file.size / 1024 / 1024).toFixed(1)} MB). Max 50 MB.`);
    }
    if (!(recipientMlKemPubKey instanceof Uint8Array) || recipientMlKemPubKey.length !== 1184) {
        throw new Error('recipientMlKemPubKey must be a 1184-byte Uint8Array');
    }

    onProgress({ pct: 5, msg: 'Encapsulating ML-KEM-768 key…' });
    const { kemCt, sharedSecret } = xchatEncapsulate(recipientMlKemPubKey);
    const fileKey  = deriveV3FileKey(sharedSecret);
    const kemCtB64 = toB64(kemCt);
    // The KEM ciphertext only decapsulates correctly with the RECIPIENT's secret key —
    // the sender has no way to re-derive fileKey from it later. senderFileKey caches the
    // plaintext key so the sender can view/download their own sent file. This field is
    // stripped before the attachment is transmitted (see xchat.js window.sendMessage) —
    // it only ever gets stored in the sender's own local message history.
    const senderFileKey = toB64(fileKey);

    // ── Small file: single-blob path ──────────────────────────────────────────
    if (file.size <= CHUNK_SIZE) {
        onProgress({ pct: 15, msg: `Reading ${file.name}…` });
        const fileBytes = new Uint8Array(await file.arrayBuffer());

        onProgress({ pct: 35, msg: 'Encrypting…' });
        const { iv, ciphertext } = await aesEncrypt(fileKey, fileBytes);

        onProgress({ pct: 55, msg: 'Uploading to IPFS…' });
        const cid = await ipfsUpload(ciphertext, file.name);

        onProgress({ pct: 100, msg: 'Done!' });
        return {
            type:  'xchat-file-v3',
            cid,
            name:  file.name,
            mime:  file.type || 'application/octet-stream',
            size:  file.size,
            iv:    toB64(iv),
            kemCt: kemCtB64,
            senderFileKey,
        };
    }

    // ── Large file: chunked path ──────────────────────────────────────────────
    const totalChunks = Math.ceil(file.size / CHUNK_SIZE);
    const chunks = [];

    for (let i = 0; i < totalChunks; i++) {
        const start      = i * CHUNK_SIZE;
        const end        = Math.min(start + CHUNK_SIZE, file.size);
        const chunkBlob  = file.slice(start, end);
        const chunkBytes = new Uint8Array(await chunkBlob.arrayBuffer());

        const chunkKey           = deriveV3ChunkKey(fileKey, i);
        const { iv, ciphertext } = await aesEncrypt(chunkKey, chunkBytes);
        const cid                = await ipfsUpload(ciphertext, `${file.name}.chunk${i}`);

        chunks.push({ cid, iv: toB64(iv) });

        const pct = 10 + Math.round(85 * (i + 1) / totalChunks);
        onProgress({ pct, msg: `Uploading chunk ${i + 1}/${totalChunks}…` });
    }

    onProgress({ pct: 100, msg: 'Done!' });
    return {
        type:  'xchat-file-v3',
        chunks,
        name:  file.name,
        mime:  file.type || 'application/octet-stream',
        size:  file.size,
        kemCt: kemCtB64,
        senderFileKey,
    };
}

/**
 * Fetch and decrypt a xchat-file-v3 attachment.
 *
 * @param {Object}     attachment        - xchat-file-v3 payload (cid+iv or chunks[], plus kemCt)
 * @param {Uint8Array} myMlKemSecretKey  - Recipient's ML-KEM-768 secret key (2400 bytes)
 * @param {Function}   onProgress        - ({ pct, msg }) callback
 * @returns {Object} { bytes: Uint8Array, name: string, mime: string }
 */
export async function fetchAndDecryptV3(attachment, myMlKemSecretKey, onProgress = () => {}) {
    const { kemCt: kemCtB64 } = attachment;

    if (!kemCtB64) throw new Error('Missing kemCt in v3 attachment');
    const kemCt = fromB64(kemCtB64);
    if (kemCt.length !== MLKEM_CT_BYTES)
        throw new Error(`Invalid KEM ciphertext length: expected ${MLKEM_CT_BYTES}, got ${kemCt.length}`);
    if (!(myMlKemSecretKey instanceof Uint8Array) || myMlKemSecretKey.length !== 2400)
        throw new Error('myMlKemSecretKey must be a 2400-byte Uint8Array');

    const sharedSecret = xchatDecapsulate(kemCt, myMlKemSecretKey);
    const fileKey      = deriveV3FileKey(sharedSecret);
    return decryptV3WithFileKey(attachment, fileKey, onProgress);
}

/**
 * Fetch and decrypt a xchat-file-v3 attachment using an already-known fileKey — for the
 * SENDER's own sent files. The KEM ciphertext (kemCt) only decapsulates correctly with the
 * RECIPIENT's secret key, so the sender has no way to re-derive the fileKey from it; instead
 * the sender's local copy of the attachment carries `senderFileKey` (cached at upload time,
 * stripped before transmission — see encryptAndUploadV3 and xchat.js window.sendMessage).
 *
 * @param {Object}     attachment  - xchat-file-v3 payload with a senderFileKey field
 * @param {Function}   onProgress  - ({ pct, msg }) callback
 * @returns {Object} { bytes: Uint8Array, name: string, mime: string }
 */
export async function fetchAndDecryptV3WithKey(attachment, onProgress = () => {}) {
    if (!attachment.senderFileKey) throw new Error('Missing senderFileKey — cannot decrypt own sent file');
    const fileKey = fromB64(attachment.senderFileKey);
    return decryptV3WithFileKey(attachment, fileKey, onProgress);
}

async function decryptV3WithFileKey(attachment, fileKey, onProgress) {
    const { name, mime } = attachment;

    // ── Single-blob path ──────────────────────────────────────────────────────
    if (attachment.cid) {
        const { cid, iv: ivB64 } = attachment;

        onProgress({ pct: 10, msg: 'Fetching from IPFS…' });
        const ciphertext = await ipfsFetch(cid);

        onProgress({ pct: 60, msg: 'Decrypting…' });
        const plaintext = await aesDecrypt(fileKey, fromB64(ivB64), ciphertext);

        onProgress({ pct: 100, msg: 'Done!' });
        return { bytes: plaintext, name, mime };
    }

    // ── Chunked path ──────────────────────────────────────────────────────────
    const { chunks } = attachment;
    if (!Array.isArray(chunks) || chunks.length === 0)
        throw new Error('Invalid v3 attachment: no cid and no chunks');

    const parts = [];
    for (let i = 0; i < chunks.length; i++) {
        const { cid, iv: ivB64 } = chunks[i];
        const pctFetch   = Math.round(5  + 55 * i / chunks.length);
        const pctDecrypt = Math.round(60 + 35 * (i + 1) / chunks.length);

        onProgress({ pct: pctFetch, msg: `Fetching chunk ${i + 1}/${chunks.length}…` });
        const ciphertext = await ipfsFetch(cid);

        onProgress({ pct: pctDecrypt, msg: `Decrypting chunk ${i + 1}/${chunks.length}…` });
        const chunkKey  = deriveV3ChunkKey(fileKey, i);
        const plaintext = await aesDecrypt(chunkKey, fromB64(ivB64), ciphertext);
        parts.push(plaintext);
    }

    const totalBytes = parts.reduce((n, p) => n + p.byteLength, 0);
    const result = new Uint8Array(totalBytes);
    let offset = 0;
    for (const part of parts) { result.set(part, offset); offset += part.byteLength; }

    onProgress({ pct: 100, msg: 'Done!' });
    return { bytes: result, name, mime };
}

/**
 * Check if a parsed message payload is an xchat-file attachment.
 */
export function isFileAttachment(payload) {
    if (!payload || !payload.name) return false;
    if (payload.type === 'xchat-file-v1') return !!(payload.cid);
    if (payload.type === 'xchat-file-v2') return Array.isArray(payload.chunks) && payload.chunks.length > 0;
    if (payload.type === 'xchat-file-v3') return !!(payload.cid) || Array.isArray(payload.chunks);
    if (payload.type === 'xchat-file-v3g') return !!(payload.cid) || Array.isArray(payload.chunks);
    return !!(payload.cid); // legacy: no type field
}

// ── Group file transfer (v3g) ────────────────────────────────────────────────
//
// Group messages are sent via pairwise fan-out — xchatSendGroupMessage already
// individually AES-GCM-encrypts the whole message payload (including this attachment
// object) once per group member. That means a file attachment for a group does NOT
// need its own per-recipient KEM wrap the way 1:1 v3 files do (one kemCt tied to one
// recipient's ML-KEM key) — the outer per-member envelope already provides that. So a
// group file just needs ONE random AES key, used to encrypt the file bytes ONCE (single
// IPFS upload/blob, no per-member duplication), with the raw key embedded directly in the
// attachment object. That key only ever travels inside an already individually-encrypted
// message payload, so it's exactly as protected as the rest of the message.

function deriveGroupChunkKey(fileKey, chunkIndex) {
    const indexBytes = new Uint8Array(4);
    new DataView(indexBytes.buffer).setUint32(0, chunkIndex, false);
    return hkdf(sha256, fileKey, indexBytes,
        new TextEncoder().encode(DOMAIN_SEP + '-' + FILE_LABEL_V3 + '-group-chunk'), 32);
}

/**
 * Encrypt a File for a group message and upload to IPFS — no per-recipient KEM wrap;
 * see the module-level comment above for why that's safe here.
 *
 * @param {File}     file        - Browser File object
 * @param {Function} onProgress  - ({ pct, msg }) callback
 * @returns {Object} xchat-file-v3g attachment payload (embeds the raw fileKey)
 */
export async function encryptAndUploadGroupFile(file, onProgress = () => {}) {
    if (file.size > MAX_FILE_BYTES) {
        throw new Error(`File too large (${(file.size / 1024 / 1024).toFixed(1)} MB). Max 50 MB.`);
    }

    const fileKey = crypto.getRandomValues(new Uint8Array(32));
    const fileKeyB64 = toB64(fileKey);

    if (file.size <= CHUNK_SIZE) {
        onProgress({ pct: 15, msg: `Reading ${file.name}…` });
        const fileBytes = new Uint8Array(await file.arrayBuffer());

        onProgress({ pct: 35, msg: 'Encrypting…' });
        const { iv, ciphertext } = await aesEncrypt(fileKey, fileBytes);

        onProgress({ pct: 55, msg: 'Uploading to IPFS…' });
        const cid = await ipfsUpload(ciphertext, file.name);

        onProgress({ pct: 100, msg: 'Done!' });
        return {
            type: 'xchat-file-v3g',
            cid,
            name: file.name,
            mime: file.type || 'application/octet-stream',
            size: file.size,
            iv: toB64(iv),
            fileKey: fileKeyB64,
        };
    }

    const totalChunks = Math.ceil(file.size / CHUNK_SIZE);
    const chunks = [];
    for (let i = 0; i < totalChunks; i++) {
        const start = i * CHUNK_SIZE;
        const end = Math.min(start + CHUNK_SIZE, file.size);
        const chunkBytes = new Uint8Array(await file.slice(start, end).arrayBuffer());

        const chunkKey = deriveGroupChunkKey(fileKey, i);
        const { iv, ciphertext } = await aesEncrypt(chunkKey, chunkBytes);
        const cid = await ipfsUpload(ciphertext, `${file.name}.chunk${i}`);
        chunks.push({ cid, iv: toB64(iv) });

        onProgress({ pct: 10 + Math.round(85 * (i + 1) / totalChunks), msg: `Uploading chunk ${i + 1}/${totalChunks}…` });
    }

    onProgress({ pct: 100, msg: 'Done!' });
    return {
        type: 'xchat-file-v3g',
        chunks,
        name: file.name,
        mime: file.type || 'application/octet-stream',
        size: file.size,
        fileKey: fileKeyB64,
    };
}

/**
 * Fetch and decrypt an xchat-file-v3g (group) attachment. No secret key needed — the
 * plaintext fileKey already travels inside the attachment object itself (safe, see above).
 *
 * @param {Object}   attachment  - xchat-file-v3g payload (cid+iv or chunks[], plus fileKey)
 * @param {Function} onProgress  - ({ pct, msg }) callback
 * @returns {Object} { bytes: Uint8Array, name: string, mime: string }
 */
export async function fetchAndDecryptGroupFile(attachment, onProgress = () => {}) {
    const { name, mime, fileKey: fileKeyB64 } = attachment;
    if (!fileKeyB64) throw new Error('Missing fileKey in group attachment');
    const fileKey = fromB64(fileKeyB64);

    if (attachment.cid) {
        const { cid, iv: ivB64 } = attachment;
        onProgress({ pct: 10, msg: 'Fetching from IPFS…' });
        const ciphertext = await ipfsFetch(cid);
        onProgress({ pct: 60, msg: 'Decrypting…' });
        const plaintext = await aesDecrypt(fileKey, fromB64(ivB64), ciphertext);
        onProgress({ pct: 100, msg: 'Done!' });
        return { bytes: plaintext, name, mime };
    }

    const { chunks } = attachment;
    if (!Array.isArray(chunks) || chunks.length === 0) throw new Error('Invalid v3g attachment: no cid and no chunks');

    const parts = [];
    for (let i = 0; i < chunks.length; i++) {
        const { cid, iv: ivB64 } = chunks[i];
        onProgress({ pct: Math.round(5 + 55 * i / chunks.length), msg: `Fetching chunk ${i + 1}/${chunks.length}…` });
        const ciphertext = await ipfsFetch(cid);
        onProgress({ pct: Math.round(60 + 35 * (i + 1) / chunks.length), msg: `Decrypting chunk ${i + 1}/${chunks.length}…` });
        const chunkKey = deriveGroupChunkKey(fileKey, i);
        const plaintext = await aesDecrypt(chunkKey, fromB64(ivB64), ciphertext);
        parts.push(plaintext);
    }

    const totalBytes = parts.reduce((n, p) => n + p.byteLength, 0);
    const result = new Uint8Array(totalBytes);
    let offset = 0;
    for (const part of parts) { result.set(part, offset); offset += part.byteLength; }

    onProgress({ pct: 100, msg: 'Done!' });
    return { bytes: result, name, mime };
}

// ── Bookmarks — Private vault (self-encrypted, only owner can decrypt) ────────
//
// Encryption model:
//   File is encrypted with a key derived from ONLY the owner's private key.
//   HKDF(privateKey, 'x1-bookmark-v1') — no recipient needed.
//   Nobody else can decrypt, not even someone with the CID.
//   This also means: if you lose your private key, the bookmark is gone.
//
//   ML-KEM is NOT used here (it's for key exchange, not self-encryption).
//   The self-derived AES key achieves the same post-quantum resistance:
//   HKDF-SHA256 is quantum-resistant by design (grover cuts security in half
//   but 256-bit keys → 128-bit post-quantum security = still unbreakable).
//
// Built: 2026-02-28 | Theo (@xxen_bot) | Architect: Owl of Atena

const BOOKMARK_LABEL = 'x1-bookmark-v1';

function computeSelfKey(ourPrivateKey) {
    // Self-derived key: HKDF(privKey, bookmark label) — no shared secret needed
    return hkdf(sha256, ourPrivateKey, new Uint8Array(0),
        new TextEncoder().encode(BOOKMARK_LABEL), 32);
}

/**
 * Encrypt a file with a self-derived key and upload to IPFS.
 * Only the owner (holder of the private key) can ever decrypt this.
 *
 * @param {File}       file           - Browser File object
 * @param {Uint8Array} ourPrivateKey  - Owner's X25519 private key
 * @param {Function}   onProgress     - ({ pct, msg }) callback
 * @returns {Object} bookmark entry payload — store this in /api/bookmarks
 */
export async function encryptAndUploadBookmark(file, ourPrivateKey, onProgress = () => {}) {
    if (file.size > MAX_FILE_BYTES) {
        throw new Error(`File too large (${(file.size / 1024 / 1024).toFixed(1)} MB). Max 50 MB.`);
    }

    onProgress({ pct: 5, msg: `Reading ${file.name}…` });
    const fileBytes = new Uint8Array(await file.arrayBuffer());

    onProgress({ pct: 20, msg: 'Deriving vault key…' });
    const selfKey = computeSelfKey(ourPrivateKey);

    onProgress({ pct: 35, msg: 'Encrypting…' });
    const { iv, ciphertext } = await aesEncrypt(selfKey, fileBytes);

    onProgress({ pct: 55, msg: 'Uploading to IPFS…' });
    const cid = await ipfsUpload(ciphertext, file.name);

    onProgress({ pct: 100, msg: 'Saved to vault!' });

    return {
        type:  'xchat-bookmark-v1',
        cid,
        name:  file.name,
        mime:  file.type || 'application/octet-stream',
        size:  file.size,
        iv:    toB64(iv),
    };
}

/**
 * Fetch and decrypt a bookmark from IPFS.
 *
 * @param {Object}     bookmark       - The xchat-bookmark-v1 payload
 * @param {Uint8Array} ourPrivateKey  - Owner's X25519 private key
 * @param {Function}   onProgress     - ({ pct, msg }) callback
 * @returns {Object} { bytes: Uint8Array, name: string, mime: string }
 */
export async function fetchAndDecryptBookmark(bookmark, ourPrivateKey, onProgress = () => {}) {
    const { cid, name, mime, iv: ivB64 } = bookmark;

    onProgress({ pct: 10, msg: 'Fetching from IPFS…' });
    const ciphertext = await ipfsFetch(cid);

    onProgress({ pct: 60, msg: 'Decrypting…' });
    const selfKey = computeSelfKey(ourPrivateKey);
    const iv      = fromB64(ivB64);
    const plain   = await aesDecrypt(selfKey, iv, ciphertext);

    onProgress({ pct: 100, msg: 'Done!' });

    return { bytes: plain, name, mime };
}

/**
 * Check if a payload is a bookmark entry.
 */
export function isBookmark(payload) {
    return payload && payload.type === 'xchat-bookmark-v1' && payload.cid && payload.name;
}
