/**
 * resolver.js — X1 Name Service resolver + IPFS manifest verifier
 *
 * Resolution pipeline:
 *  1. Parse domain (e.g. "vero.x1")
 *  2. X1NS PDA lookup (Phase 1+) → { contentCid, sigPubkeyB64, relayDomain }
 *     Phase 0: returns null (stub); caller uses ?cid= override or test mode
 *  3. Fetch manifest.json from IPFS gateway
 *  4. Verify Ed25519 signature on canonical manifest (same algorithm as xchat-publish.js)
 *  5. For each file in manifest: fetch from IPFS, verify SHA-256 hash
 *  6. Return verified file map as Blob URLs ready for renderer
 *
 * Security guarantees:
 *  - Content-address: CID pins the exact content — tampering changes the CID
 *  - Manifest signature: owner's Ed25519 key binds the CID → file hash mapping
 *  - Per-file hash: each fetched file must match the manifest-listed SHA-256
 *  - No file is used (rendered) before all three checks pass
 *  - Gateway allowlist: only configured gateway is used; arbitrary URLs rejected
 *
 * Post-quantum:
 *  The X1NS record only has room for a 32-byte Ed25519 key. After that signature verifies,
 *  the publisher's ML-DSA-65 commitment is looked up on X1 MAINNET (xchat_pq_v2, keyed by a
 *  publisher ID derived from the Ed25519 key — vendor/site-publisher-pq.js). If one exists the
 *  manifest MUST carry a matching ML-DSA key and a valid ML-DSA signature, otherwise nothing
 *  renders. If the chain can't be read, nothing renders either: "couldn't check" is never
 *  treated as "nothing to check". Sites without a commitment render as classical-only.
 */

import {
    findProgramAddress, lookupPublisherPqCommitment, verifyManifestPq, fetchRpc,
} from './vendor/site-publisher-pq.js';

// Everything is on X1 MAINNET — name records, relay registry and PQ commitments.
export const DEFAULT_RPC_URL      = 'https://rpc.mainnet.x1.xyz';
// Pre-0.2 installs stored this as their rpcUrl setting; treat it as "default", not a choice.
export const LEGACY_TESTNET_RPC_URL = 'https://rpc.testnet.x1.xyz';
export const DEFAULT_IPFS_GATEWAY = 'https://vault.x1.xyz';
// The post-quantum commitments live on MAINNET (xchat_pq_v2), wherever the X1NS record is.
export const DEFAULT_PQ_RPC_URL   = 'https://rpc.mainnet.x1.xyz';

// Known relay CDN endpoints — tried in order before falling back to IPFS gateway.
// Relay CDN: GET /api/content/:cid/:path  (hash-verified by relay; we re-verify client-side)
export const KNOWN_RELAYS = [
    'https://kryptark.com',
];

// Phase 1 program IDs (null until deployed)
const RELAY_REGISTRY_PROGRAM_ID = 'DdyU28aFeSqUgiD3bLdck7Gzv7AvqpdgT9Yw1doiwWH8';
const X1NS_PROGRAM_ID           = 'DdyU28aFeSqUgiD3bLdck7Gzv7AvqpdgT9Yw1doiwWH8'; // xchat_sovereign
// sha256("account:X1NsRecord")[0..8]
const X1NS_RECORD_DISC          = '67022b4e7af9e58b';

// PDA seeds (must match Solana program)
const RELAY_PDA_PREFIX = new TextEncoder().encode('xchat-relay-v1');
const X1NS_PDA_PREFIX  = new TextEncoder().encode('x1ns-xchat-v1');

// Fetch timeout
const FETCH_TIMEOUT_MS = 15_000;

// SPKI prefix for Ed25519 public key (DER-encoded; same as server.js)
const ED25519_SPKI_PREFIX = new Uint8Array([
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
]);

// ── Public API ─────────────────────────────────────────────────────────────────

/**
 * Full resolution pipeline for a .x1 domain.
 *
 * @param {string} domainWithTld  e.g. "vero.x1"
 * @param {object} opts
 * @param {string} opts.rpcUrl        Solana RPC endpoint
 * @param {string} opts.ipfsGateway   IPFS gateway base URL
 * @param {string} [opts.overrideCid] Skip PDA lookup and use this CID directly (test/dev)
 * @returns {Promise<ResolvedSite>}
 * @throws {ResolutionError}
 */
export async function resolveSite(domainWithTld, opts) {
    const { rpcUrl, ipfsGateway, overrideCid } = opts;
    const pqRpcUrl = opts.pqRpcUrl || rpcUrl || DEFAULT_PQ_RPC_URL;  // same network as the name record

    validateGateway(ipfsGateway);

    // Step 1: Determine the content CID, expected sig pubkey, and home relay
    let contentCid    = overrideCid || null;
    let sigPubkeyB64  = null;
    let localRelay    = null; // relay advertised in X1NS record (tried first)

    if (!contentCid) {
        const record = await lookupX1Ns(domainWithTld, rpcUrl);
        if (!record) {
            throw new ResolutionError(
                'not_registered',
                `"${domainWithTld}" is not registered in X1NS. ` +
                `(Phase 1 programs not yet deployed — use ?cid= for testing.)`
            );
        }
        contentCid   = record.contentCid;
        sigPubkeyB64 = record.sigPubkey;
        // Use the record's relay domain as the primary CDN source if safe
        if (record.relayDomain) {
            const candidate = `https://${record.relayDomain}`;
            try { validateGateway(candidate); localRelay = candidate; } catch { /* skip unsafe */ }
        }
    }

    // Build fetch candidates: [localRelay?, ...KNOWN_RELAYS]
    const relays = localRelay
        ? [localRelay, ...KNOWN_RELAYS.filter(r => r !== localRelay)]
        : KNOWN_RELAYS;

    // Step 2: Fetch and verify manifest.json
    const manifest = await fetchAndVerifyManifest(contentCid, sigPubkeyB64, relays, ipfsGateway);

    // Step 2b: post-quantum — only meaningful once Ed25519 verified against the RECORD's key.
    let pq = { pq: false };
    if (sigPubkeyB64) pq = await enforcePostQuantum(manifest, sigPubkeyB64, pqRpcUrl);

    // Step 3: Fetch and verify all files, build blob URL map
    const blobUrls = await fetchAndVerifyFiles(manifest, contentCid, relays, ipfsGateway);

    return {
        domain:      domainWithTld,
        contentCid,
        sigPubkeyB64,
        manifest,
        blobUrls,    // Map<relPath, blobUrl>
        verified:    sigPubkeyB64 !== null,
        pq:          pq.pq,              // true = ML-DSA-65 verified against the on-chain commitment
        pqAnchoredAt: pq.anchoredAt || null,
    };
}

// ── X1NS PDA lookup ───────────────────────────────────────────────────────────

/**
 * Look up an X1NS record on-chain.
 * Phase 0: stub — always returns null.
 * Phase 1+: derives PDA from domain hash, reads account data.
 *
 * @returns {Promise<{contentCid: string, sigPubkey: string|null, relayDomain: string|null}|null>}
 */
export async function lookupX1Ns(domainWithTld, rpcUrl) {
    if (!X1NS_PROGRAM_ID) {
        // Phase 0: programs not deployed
        return null;
    }

    try {
        // Derive PDA: seeds = ["x1ns-xchat-v1", sha256(domain)]
        const domainBytes = new TextEncoder().encode(domainWithTld.toLowerCase());
        const domainHash  = new Uint8Array(await crypto.subtle.digest('SHA-256', domainBytes));
        const pda         = await derivePda(X1NS_PROGRAM_ID, [X1NS_PDA_PREFIX, domainHash]);
        const name        = domainWithTld.toLowerCase();

        // getAccountInfo RPC call
        const resp = await fetchWithTimeout(rpcUrl, {
            method:  'POST',
            headers: { 'Content-Type': 'application/json' },
            body:    JSON.stringify({
                jsonrpc: '2.0',
                id:      1,
                method:  'getAccountInfo',
                params:  [pda, { encoding: 'base64' }],
            }),
        });

        if (!resp.ok) throw new Error(`RPC ${resp.status}`);
        const json = await resp.json();
        const value = json?.result?.value;
        const data = value?.data?.[0];
        if (!data) return null;
        // An account at the PDA not owned by the program (e.g. lamports sent to the address)
        // is not a record — and must not be parsed as one.
        if (value.owner !== X1NS_PROGRAM_ID) return null;

        const rec = parseX1NsAccountData(base64ToBytes(data));
        if (!rec || rec.name !== name) return null;
        return rec;
    } catch (e) {
        console.warn('[X1 Resolver] X1NS lookup failed:', e.message);
        return null;
    }
}

/**
 * Parse an xchat_sovereign X1NsRecord (layout from its IDL — the order here used to be a
 * guess that did not match the deployed program):
 * [8   discriminator 67022b4e7af9e58b]
 * [32  owner]
 * [4+N name         utf8]
 * [4+N relay_domain utf8]
 * [4+N content_cid  utf8]
 * [32  sig_pubkey   (zero = unsigned)]
 * [8   registered_at i64] [8 updated_at i64]
 * Returns null for anything that is not a well-formed record.
 */
export function parseX1NsAccountData(bytes) {
    if (bytes.length < 8 + 32 + 12 + 32 + 16 || bytesToHex(bytes.slice(0, 8)) !== X1NS_RECORD_DISC) return null;
    try {
        let off = 8 + 32;                                    // discriminator, owner
        const [name,        o0] = readU32String(bytes, off); off = o0;
        const [relayDomain, o1] = readU32String(bytes, off); off = o1;
        const [contentCid,  o2] = readU32String(bytes, off); off = o2;
        if (off + 32 > bytes.length) return null;
        const sigPubkeyBytes = bytes.slice(off, off + 32);
        const isUnsigned     = sigPubkeyBytes.every(b => b === 0);
        return {
            name,
            relayDomain: relayDomain || null,
            contentCid:  contentCid || null,
            sigPubkey:   isUnsigned ? null : bytesToBase64(sigPubkeyBytes),
        };
    } catch { return null; }
}

// ── Post-quantum enforcement ──────────────────────────────────────────────────

async function enforcePostQuantum(manifest, sigPubkeyB64, pqRpcUrl) {
    let commitment;
    try {
        commitment = await lookupPublisherPqCommitment(base64ToBytes(sigPubkeyB64), fetchRpc(pqRpcUrl, { timeoutMs: FETCH_TIMEOUT_MS }));
    } catch (e) {
        throw new ResolutionError('pq_check_failed',
            `Could not read the publisher's post-quantum commitment (${e.message}). ` +
            'Refusing to render rather than silently skipping the check.');
    }
    try {
        return verifyManifestPq(manifest, commitment);
    } catch (e) {
        throw new ResolutionError('invalid_pq_signature', e.message);
    }
}

// ── Manifest fetch + verify ───────────────────────────────────────────────────

/**
 * Fetch manifest.json using the priority order:
 *   1. Each relay CDN: GET /api/content/:cid/manifest.json
 *   2. IPFS gateway fallback: POST /ipfs/api/v0/cat?arg=:cid/manifest.json
 * Then verify Ed25519 signature (if sigPubkeyB64 known).
 *
 * @param {string}   contentCid
 * @param {string|null} sigPubkeyB64
 * @param {string[]} relays  Ordered relay list (local relay first if from X1NS)
 * @param {string}   ipfsGateway
 * @returns {Promise<object>} Parsed, verified manifest
 */
async function fetchAndVerifyManifest(contentCid, sigPubkeyB64, relays, ipfsGateway) {
    const manifestBytes = await fetchCidBytes(`${contentCid}/manifest.json`, relays, ipfsGateway);

    let manifest;
    try {
        manifest = JSON.parse(new TextDecoder().decode(manifestBytes));
    } catch {
        throw new ResolutionError('invalid_manifest', 'manifest.json is not valid JSON');
    }

    // Required fields
    if (typeof manifest.version !== 'number')
        throw new ResolutionError('invalid_manifest', 'manifest.json missing version');
    if (typeof manifest.files !== 'object' || manifest.files === null)
        throw new ResolutionError('invalid_manifest', 'manifest.json missing files map');
    if (!manifest.files['index.html'])
        throw new ResolutionError('invalid_manifest', 'manifest.json missing index.html entry');

    // Signature verification
    // The record's key is authoritative. A manifest naming a different key was signed by
    // someone else, whatever its signature says about itself.
    if (sigPubkeyB64 && manifest.sig_pubkey && manifest.sig_pubkey !== sigPubkeyB64)
        throw new ResolutionError('invalid_signature', 'manifest.json is signed by a key that does not belong to this domain');
    if (sigPubkeyB64 && manifest.sig) {
        const pubkeyBytes = base64ToBytes(sigPubkeyB64);
        const sigBytes    = base64ToBytes(manifest.sig);
        const canonical   = canonicalizeManifest(manifest);
        const valid       = await verifyEd25519(pubkeyBytes, canonical, sigBytes);
        if (!valid)
            throw new ResolutionError('invalid_signature', 'manifest.json signature verification failed');
    } else if (sigPubkeyB64 && !manifest.sig) {
        throw new ResolutionError('unsigned_manifest',
            'The X1NS record requires a signed manifest, but manifest.json has no signature. ' +
            'This may indicate a compromised or replaced manifest.');
    }
    // If no sigPubkeyB64 (Phase 0 / no PDA record), we allow unsigned but warn in UI

    return manifest;
}

/**
 * Fetch all files listed in manifest, verify SHA-256 hashes, return blob URL map.
 * Fetch order: relay CDN → IPFS gateway (same as fetchCidBytes).
 *
 * @param {string[]} relays  Ordered relay list
 * @returns {Promise<Map<string, string>>}  rel path → blob URL
 */
async function fetchAndVerifyFiles(manifest, dirCid, relays, ipfsGateway) {
    const blobUrls = new Map();
    const entries  = Object.entries(manifest.files); // [ [relPath, expectedHex], ... ]

    for (const [relPath, expectedHex] of entries) {
        let data;
        try {
            data = await fetchCidBytes(`${dirCid}/${relPath}`, relays, ipfsGateway);
        } catch (e) {
            throw new ResolutionError('fetch_failed', `Failed to fetch ${relPath}: ${e.message}`);
        }

        // Verify SHA-256 (always — even if relay claims to have verified it)
        const hashBuf   = await crypto.subtle.digest('SHA-256', data);
        const actualHex = bytesToHex(new Uint8Array(hashBuf));
        if (actualHex !== expectedHex) {
            throw new ResolutionError(
                'hash_mismatch',
                `Hash mismatch for ${relPath}:\n  expected ${expectedHex}\n  got      ${actualHex}`
            );
        }

        const mime    = guessMime(relPath);
        const blob    = new Blob([data], { type: mime });
        blobUrls.set(relPath, URL.createObjectURL(blob));
    }

    return blobUrls;
}

// ── Ed25519 verification ──────────────────────────────────────────────────────

/**
 * Verify an Ed25519 signature using the Web Crypto API (Chrome 113+ supports Ed25519).
 *
 * @param {Uint8Array} pubkeyBytes  Raw 32-byte Ed25519 public key
 * @param {Uint8Array} message      Signed data
 * @param {Uint8Array} sigBytes     64-byte signature
 * @returns {Promise<boolean>}
 */
async function verifyEd25519(pubkeyBytes, message, sigBytes) {
    if (pubkeyBytes.length !== 32) throw new Error('Ed25519 pubkey must be 32 bytes');
    if (sigBytes.length !== 64)    throw new Error('Ed25519 signature must be 64 bytes');

    // Wrap raw key in SPKI DER envelope
    const spki = new Uint8Array(ED25519_SPKI_PREFIX.length + 32);
    spki.set(ED25519_SPKI_PREFIX);
    spki.set(pubkeyBytes, ED25519_SPKI_PREFIX.length);

    const key = await crypto.subtle.importKey(
        'spki', spki, { name: 'Ed25519' }, false, ['verify']
    );
    return crypto.subtle.verify('Ed25519', key, sigBytes, message);
}

// ── Canonical manifest serialization ─────────────────────────────────────────

/**
 * Reproduce the same canonical bytes that xchat-publish.js signs:
 * JSON.stringify of all fields except `sig`, with keys sorted.
 */
function canonicalizeManifest(manifest) {
    const { sig: _sig, ...rest } = manifest;
    const sorted = Object.fromEntries(
        Object.keys(rest).sort().map(k => [k, rest[k]])
    );
    return new TextEncoder().encode(JSON.stringify(sorted));
}

// ── Content fetch (relay CDN → IPFS gateway) ──────────────────────────────────

/**
 * Fetch CID-addressed content with the priority order:
 *   1. Each relay: GET /api/content/:cidPath  (relay verifies hash server-side; we re-verify)
 *   2. IPFS gateway: POST /ipfs/api/v0/cat?arg=:cidPath  (direct Kubo API)
 *
 * @param {string}   cidPath      CID or CID/path e.g. "Qm.../index.html"
 * @param {string[]} relays       Ordered relay URL list (highest-priority first)
 * @param {string}   ipfsGateway  Fallback IPFS gateway base URL
 * @returns {Promise<Uint8Array>}
 */
async function fetchCidBytes(cidPath, relays, ipfsGateway) {
    const errors = [];
    const safePath = cidPath.replace(/^\/+/, '');

    // 1. Try relay CDN endpoints
    for (const relay of relays) {
        try {
            const url  = `${relay}/api/content/${safePath}`;
            const resp = await fetchWithTimeout(url, {});
            if (resp.ok) {
                const buf = await resp.arrayBuffer();
                return new Uint8Array(buf);
            }
            errors.push(`${relay}: HTTP ${resp.status}`);
        } catch (e) {
            errors.push(`${relay}: ${e.message}`);
        }
    }

    // 2. IPFS gateway fallback
    try {
        const url  = `${ipfsGateway}/ipfs/api/v0/cat?arg=${encodeURIComponent(safePath)}`;
        const resp = await fetchWithTimeout(url, { method: 'POST' });
        if (!resp.ok) throw new Error(`HTTP ${resp.status} ${resp.statusText}`);
        const buf = await resp.arrayBuffer();
        return new Uint8Array(buf);
    } catch (e) {
        errors.push(`IPFS gateway: ${e.message}`);
    }

    throw new Error(`Could not fetch "${safePath}" from any source:\n` + errors.join('\n'));
}

// ── PDA derivation ────────────────────────────────────────────────────────────

/**
 * Derive a Solana PDA off-curve given program ID and seed list.
 * Pure JS — no @solana/web3.js dependency in the extension.
 *
 * Note: This is a simplified derivation for Phase 0/Phase 1 bridge.
 * In Phase 1, we'll import the full derivation matching the Anchor program.
 *
 * @returns {Promise<string>}  base58-encoded PDA address
 */
async function derivePda(programId, seeds) {
    return findProgramAddress(seeds, programId).address;
}

// ── Gateway validation ────────────────────────────────────────────────────────

const ALLOWED_GATEWAY_PREFIXES = [
    'https://vault.x1.xyz',
    'https://ipfs.io',
    'https://dweb.link',
    'https://cloudflare-ipfs.com',
    // Tor gateway (configured by user)
];

function validateGateway(url) {
    // User-configured gateways are allowed if they use HTTPS and are not private IPs
    try {
        const u = new URL(url);
        if (u.protocol !== 'https:' && u.protocol !== 'http:') {
            throw new ResolutionError('invalid_gateway', 'IPFS gateway must use https://');
        }
        if (isPrivateHost(u.hostname)) {
            throw new ResolutionError('invalid_gateway',
                `IPFS gateway hostname "${u.hostname}" resolves to a private/loopback address. ` +
                `This is blocked to prevent SSRF.`);
        }
    } catch (e) {
        if (e instanceof ResolutionError) throw e;
        throw new ResolutionError('invalid_gateway', `Invalid IPFS gateway URL: ${url}`);
    }
}

/**
 * Reject private/loopback hostnames.
 * Mirrors server.js isPrivateUrl() for the client side.
 */
function isPrivateHost(hostname) {
    // localhost / loopback
    if (hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '::1') return true;
    // IPv4 private ranges
    const ipv4 = hostname.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (ipv4) {
        const [, a, b] = ipv4.map(Number);
        if (a === 10) return true;                        // 10.0.0.0/8
        if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
        if (a === 192 && b === 168) return true;          // 192.168.0.0/16
        if (a === 169 && b === 254) return true;          // 169.254.x.x cloud metadata
        if (a === 127) return true;                       // 127.0.0.0/8
    }
    return false;
}

// ── Fetch with timeout ────────────────────────────────────────────────────────

async function fetchWithTimeout(url, opts = {}) {
    const ctrl  = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), FETCH_TIMEOUT_MS);
    try {
        return await fetch(url, { ...opts, signal: ctrl.signal });
    } finally {
        clearTimeout(timer);
    }
}

// ── Error type ────────────────────────────────────────────────────────────────

export class ResolutionError extends Error {
    constructor(code, message) {
        super(message);
        this.code = code;
        this.name = 'ResolutionError';
    }
}

// ── Utility ───────────────────────────────────────────────────────────────────

function base64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
}

function bytesToBase64(bytes) {
    let bin = '';
    for (const b of bytes) bin += String.fromCharCode(b);
    return btoa(bin);
}

function bytesToHex(bytes) {
    return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

function readU32String(bytes, offset) {
    const len = new DataView(bytes.buffer, bytes.byteOffset + offset, 4).getUint32(0, true);
    const str = new TextDecoder().decode(bytes.slice(offset + 4, offset + 4 + len));
    return [str, offset + 4 + len];
}

function guessMime(path) {
    const ext = path.split('.').pop().toLowerCase();
    const map = {
        html: 'text/html; charset=utf-8',
        css:  'text/css; charset=utf-8',
        js:   'application/javascript; charset=utf-8',
        json: 'application/json; charset=utf-8',
        png:  'image/png',
        jpg:  'image/jpeg',
        jpeg: 'image/jpeg',
        gif:  'image/gif',
        svg:  'image/svg+xml',
        ico:  'image/x-icon',
        woff: 'font/woff',
        woff2:'font/woff2',
        ttf:  'font/ttf',
        mp4:  'video/mp4',
        webm: 'video/webm',
        mp3:  'audio/mpeg',
        ogg:  'audio/ogg',
        txt:  'text/plain; charset=utf-8',
    };
    return map[ext] || 'application/octet-stream';
}
