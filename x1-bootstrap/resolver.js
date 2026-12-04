/**
 * resolver.js — X1NS domain resolution pipeline.
 *
 * Pipeline:
 *   1. Read domain from window.X1_DOMAIN (set by index.html)
 *   2. Derive X1NS PDA from domain name
 *   3. Fetch X1NsRecord from X1 RPC
 *   4. Fetch manifest.json (relay CDN first, IPFS gateway fallback)
 *   5. Verify manifest signature
 *   6. Fetch index.html, verify hash
 *   7. Render in sandboxed iframe via blob URL
 */

import { verifyManifest, verifyFileHash } from './manifestVerifier.js';
// Post-quantum: publisher ML-DSA-65 commitments on X1 mainnet (bundled; see
// tools/site-pq/site-publisher-pq.mjs for the scheme and the verifier rules).
import { lookupPublisherPqCommitment, verifyManifestPq, fetchRpc, findProgramAddress } from './site-publisher-pq.js';

// ── SHA-256 via Web Crypto API — no external CDN dependency ───────────────────
// Replaces `import { sha256 } from 'https://esm.run/@noble/hashes/sha256'`
// Using Web Crypto eliminates CDN supply-chain risk for the most security-critical
// operation (file integrity verification). Web Crypto is available in all modern
// browsers and service workers.
async function sha256(data) {
    const bytes = data instanceof Uint8Array ? data : new TextEncoder().encode(data);
    const buf = await crypto.subtle.digest('SHA-256', bytes);
    return new Uint8Array(buf);
}

// ── Minimal base58 codec for Solana addresses ─────────────────────────────────
const _B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function _b58Encode(bytes) {
    let n = 0n;
    for (const b of bytes) n = (n << 8n) | BigInt(b);
    let s = '';
    while (n > 0n) { s = _B58[Number(n % 58n)] + s; n /= 58n; }
    for (const b of bytes) { if (b !== 0) break; s = '1' + s; }
    return s;
}
function _b58Decode(s) {
    let n = 0n;
    for (const c of s) { const i = _B58.indexOf(c); if (i < 0) throw new Error('Bad b58: ' + c); n = n * 58n + BigInt(i); }
    const bytes = [];
    while (n > 0n) { bytes.unshift(Number(n & 0xffn)); n >>= 8n; }
    for (const c of s) { if (c !== '1') break; bytes.unshift(0); }
    return new Uint8Array(bytes);
}

// ── Ed25519 on-curve check for PDA derivation ──────────────────────────────────
// PDA seeds must NOT land on the Ed25519 curve — this is the Solana PDA guarantee.
const _P  = (1n << 255n) - 19n;
const _ED_D = 37095705934669439343138083508754565189542113879843219016388785533085940283555n;
function _modpow(b, e, m) { let r = 1n; b %= m; for (; e > 0n; e >>= 1n) { if (e & 1n) r = r * b % m; b = b * b % m; } return r; }
function _isOnCurve(bytes) {
    let y = 0n;
    for (let i = 0; i < 32; i++) y |= BigInt(bytes[i]) << BigInt(8 * i);
    y &= (1n << 255n) - 1n;
    if (y >= _P) return false;
    const y2 = y * y % _P;
    const u  = (y2 - 1n + _P) % _P;
    const v  = (_ED_D * y2 + 1n) % _P;
    if (v === 0n) return u === 0n;
    const x2 = u * _modpow(v, _P - 2n, _P) % _P;
    if (x2 === 0n) return true;
    return _modpow(x2, (_P - 1n) / 2n, _P) === 1n;
}

// ── Solana PDA derivation — replaces PublicKey.findProgramAddressSync ──────────
// Implements the canonical Solana PDA algorithm using only Web Crypto + BigInt.
// Seeds are Uint8Array[]; programIdB58 is a base58 string.
async function _findProgramAddress(seeds, programIdB58) {
    const programIdBytes = _b58Decode(programIdB58);
    const prefix = new TextEncoder().encode('ProgramDerivedAddress');
    for (let nonce = 255; nonce >= 0; nonce--) {
        const parts = [];
        for (const s of seeds) for (const b of s) parts.push(b);
        parts.push(nonce);
        for (const b of programIdBytes) parts.push(b);
        const hash = await sha256(new Uint8Array([...prefix, ...parts]));
        if (!_isOnCurve(hash)) return _b58Encode(hash);
    }
    throw new Error('Could not find program address');
}

// ── Constants ──────────────────────────────────────────────────────────────────

const X1_RPC       = 'https://rpc.mainnet.x1.xyz';  // names, relay registry and PQ commitments are all on mainnet
// X1NS program ID — update when program is deployed
const PROGRAM_ID   = 'DdyU28aFeSqUgiD3bLdck7Gzv7AvqpdgT9Yw1doiwWH8';
const IPFS_GATEWAY = 'https://vault.x1.xyz';
// The relay serving this page is the natural CDN; the old hardcoded IP:9443 relay is gone.
const KNOWN_RELAYS = [location.origin];
// PQ commitments live in xchat_pq_v2 on MAINNET, wherever the X1NS record is.
const PQ_RPC       = 'https://rpc.mainnet.x1.xyz';
// sha256("account:X1NsRecord")[0..8]
const X1NS_RECORD_DISC = '67022b4e7af9e58b';

// ── UI helpers ─────────────────────────────────────────────────────────────────

function setStatus(msg) {
    const el = document.getElementById('status-text');
    if (el) el.textContent = msg;
    console.log('[x1 resolver]', msg);
}

function showError(title, message) {
    document.getElementById('status-panel').style.display = 'none';
    document.getElementById('unsigned-banner').style.display = 'none';
    const ep = document.getElementById('error-panel');
    if (ep) {
        ep.style.display = 'flex';
        const t = document.getElementById('error-title');
        const m = document.getElementById('error-message');
        if (t) t.textContent = title;
        if (m) m.textContent = message;
    }
}

function setTrustBadge(state, label) {
    const badge = document.getElementById('trust-badge');
    if (!badge) return;
    badge.className = 'trust-badge ' + state;
    badge.textContent = label;
    badge.style.display = 'inline-block';
}

function setDomainPill(domain) {
    const pill = document.getElementById('domain-pill');
    if (!pill) return;
    pill.textContent = domain;
    pill.style.display = 'inline-block';
}

function showFrame(blobUrl) {
    document.getElementById('status-panel').style.display = 'none';
    const frame = document.getElementById('site-frame');
    if (frame) {
        frame.src = blobUrl;
        frame.style.display = 'block';
    }
}

// ── PDA derivation ─────────────────────────────────────────────────────────────

/**
 * Derive the X1NS PDA for a domain name.
 * Seeds: ["x1ns-xchat-v1", sha256(domainName)]
 * Uses inline _findProgramAddress — no external dependencies.
 */
async function deriveX1NsPda(domainName) {
    const domainHash = await sha256(new TextEncoder().encode(domainName));
    // The local _findProgramAddress hashed 'ProgramDerivedAddress' FIRST; Solana hashes it
    // LAST (seeds ‖ bump ‖ programId ‖ "ProgramDerivedAddress"), so every lookup derived an
    // address that never exists. Use the shared, web3-parity-tested derivation instead.
    return findProgramAddress([new TextEncoder().encode('x1ns-xchat-v1'), domainHash], PROGRAM_ID).address;
}

// ── X1NsRecord account decoder ─────────────────────────────────────────────────

/**
 * Decode a serialized X1NsRecord account.
 *
 * Layout (Borsh-style, same as xchat-pq-chain.js):
 *   8  bytes  discriminator
 *   32 bytes  owner pubkey
 *   4  bytes  name length (u32 LE)
 *   N  bytes  name (UTF-8)
 *   4  bytes  relay_domain length
 *   N  bytes  relay_domain
 *   4  bytes  content_cid length
 *   N  bytes  content_cid
 *   32 bytes  sig_pubkey
 *   8  bytes  registered_at (i64 LE)
 *   8  bytes  updated_at (i64 LE)
 */
function decodeX1NsRecord(dataBytes) {
    const view = new DataView(dataBytes.buffer, dataBytes.byteOffset, dataBytes.byteLength);
    let offset = 8; // skip 8-byte discriminator

    // owner (32 bytes)
    const ownerBytes = dataBytes.slice(offset, offset + 32);
    offset += 32;

    function readString() {
        const len = view.getUint32(offset, true); // little-endian
        offset += 4;
        const str = new TextDecoder().decode(dataBytes.slice(offset, offset + len));
        offset += len;
        return str;
    }

    const name        = readString();
    const relayDomain = readString();
    const contentCid  = readString();

    // sig_pubkey (32 bytes)
    const sigPubkeyBytes = dataBytes.slice(offset, offset + 32);
    offset += 32;

    // registered_at + updated_at (8 bytes each, i64 LE — read as float for JS compat)
    const registeredAt = Number(view.getBigInt64(offset, true));
    offset += 8;
    const updatedAt    = Number(view.getBigInt64(offset, true));
    offset += 8;

    // Convert sig_pubkey to base64 for downstream use; all-zero means the record has no key.
    const sigPubkey = sigPubkeyBytes.every(b => b === 0) ? null : btoa(String.fromCharCode(...sigPubkeyBytes));

    // Convert owner to base58 (approximate — use hex for debugging)
    const ownerHex = Array.from(ownerBytes).map(b => b.toString(16).padStart(2, '0')).join('');

    return { name, relayDomain, contentCid, sigPubkey, registeredAt, updatedAt, ownerHex };
}

// ── X1 RPC: fetch account ──────────────────────────────────────────────────────

async function fetchX1NsRecord(pdaAddress, domain) {
    const body = JSON.stringify({
        jsonrpc: '2.0',
        id:      1,
        method:  'getAccountInfo',
        params:  [pdaAddress, { encoding: 'base64' }],
    });

    const res = await fetch(X1_RPC, {
        method:  'POST',
        headers: { 'Content-Type': 'application/json' },
        body,
    });
    if (!res.ok) throw new Error(`RPC request failed: ${res.status}`);

    const json = await res.json();
    if (json.error) throw new Error(`RPC error: ${json.error.message}`);

    const accountInfo = json.result?.value;
    if (!accountInfo) throw new Error('Domain not found on X1NS — account does not exist');
    if (!accountInfo.data || !accountInfo.data[0]) throw new Error('Account has no data');

    // Anyone can create a system-owned account at the PDA address by sending it lamports;
    // only an account owned by the program is a record.
    if (accountInfo.owner !== PROGRAM_ID) throw new Error('Account at the X1NS address is not owned by the X1NS program');

    const dataB64   = accountInfo.data[0];
    const dataBytes = Uint8Array.from(atob(dataB64), c => c.charCodeAt(0));

    if (dataBytes.length < 8 + 32 + 4 + 4 + 4 + 32 + 8 + 8) {
        throw new Error('X1NsRecord account data too short — may be corrupt or wrong program');
    }
    const disc = Array.from(dataBytes.slice(0, 8), b => b.toString(16).padStart(2, '0')).join('');
    if (disc !== X1NS_RECORD_DISC) throw new Error('Account is not an X1NsRecord');

    const rec = decodeX1NsRecord(dataBytes);
    if (rec.name !== domain) throw new Error(`Record is for "${rec.name}", not "${domain}"`);
    return rec;
}

// ── Manifest fetch ─────────────────────────────────────────────────────────────

/**
 * Fetch manifest.json for a directory CID.
 * Tries relay CDN endpoints first, then falls back to IPFS gateway.
 */
async function fetchManifest(dirCid) {
    const errors = [];

    // 1. Try each relay's CDN endpoint
    for (const relay of KNOWN_RELAYS) {
        try {
            const url = `${relay}/api/content/${dirCid}/manifest.json`;
            const res = await fetch(url, { signal: AbortSignal.timeout(8000) });
            if (res.ok) {
                const text = await res.text();
                return JSON.parse(text);
            }
            errors.push(`${relay}: HTTP ${res.status}`);
        } catch (e) {
            errors.push(`${relay}: ${e.message}`);
        }
    }

    // 2. IPFS gateway fallback
    try {
        const url = `${IPFS_GATEWAY}/ipfs/api/v0/cat?arg=${encodeURIComponent(dirCid)}/manifest.json`;
        const res = await fetch(url, {
            method: 'POST',
            signal: AbortSignal.timeout(12000),
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return await res.json();
    } catch (e) {
        errors.push(`IPFS gateway: ${e.message}`);
    }

    throw new Error('Could not fetch manifest.json from any source:\n' + errors.join('\n'));
}

// ── File fetch ─────────────────────────────────────────────────────────────────

/**
 * Fetch a file from a directory CID.
 * Tries relay CDN first, then IPFS gateway.
 * Returns Uint8Array.
 */
async function fetchFile(dirCid, relativePath) {
    const errors = [];
    const safePath = relativePath.replace(/^\/+/, '');

    // 1. Try relay CDN
    for (const relay of KNOWN_RELAYS) {
        try {
            const url = `${relay}/api/content/${dirCid}/${safePath}`;
            const res = await fetch(url, { signal: AbortSignal.timeout(10000) });
            if (res.ok) {
                const buf = await res.arrayBuffer();
                return new Uint8Array(buf);
            }
            errors.push(`${relay}: HTTP ${res.status}`);
        } catch (e) {
            errors.push(`${relay}: ${e.message}`);
        }
    }

    // 2. IPFS gateway fallback
    try {
        const arg = `${dirCid}/${safePath}`;
        const url = `${IPFS_GATEWAY}/ipfs/api/v0/cat?arg=${encodeURIComponent(arg)}`;
        const res = await fetch(url, {
            method: 'POST',
            signal: AbortSignal.timeout(15000),
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const buf = await res.arrayBuffer();
        return new Uint8Array(buf);
    } catch (e) {
        errors.push(`IPFS gateway: ${e.message}`);
    }

    throw new Error(`Could not fetch "${safePath}" from any source:\n` + errors.join('\n'));
}

// ── Site renderer ──────────────────────────────────────────────────────────────

/**
 * Fetch index.html, verify its hash, inject a <base> tag pointing to a
 * blob: URL won't resolve relative assets, so we inject a <base href> that
 * points back to a relay path so the sandboxed iframe can load sub-resources
 * via the service worker (cache-first for IPFS content).
 *
 * We use the first available relay as the base href. The service worker
 * intercepts /api/content/:cid/* fetches and serves from cache.
 */
async function renderSite(dirCid, manifest) {
    setStatus('Fetching index.html...');
    const indexBytes = await fetchFile(dirCid, 'index.html');

    setStatus('Verifying index.html hash...');
    await verifyFileHash(manifest, 'index.html', indexBytes);

    // Inject <base href> so relative sub-resources resolve via relay CDN
    // which the service worker will cache-first intercept.
    const baseHref = `${KNOWN_RELAYS[0]}/api/content/${dirCid}/`;

    let html = new TextDecoder('utf-8').decode(indexBytes);
    // Inject <base> as first element inside <head>; if no <head>, prepend it
    const baseTag = `<base href="${baseHref}">`;
    if (/<head[^>]*>/i.test(html)) {
        html = html.replace(/(<head[^>]*>)/i, `$1\n  ${baseTag}`);
    } else {
        html = baseTag + '\n' + html;
    }

    const blob    = new Blob([html], { type: 'text/html' });
    const blobUrl = URL.createObjectURL(blob);
    showFrame(blobUrl);
}

// ── Main entry point ───────────────────────────────────────────────────────────

export async function resolveDomain(domain) {
    setDomainPill(domain);
    setStatus(`Resolving ${domain}...`);

    // 1. Derive PDA
    let pdaAddress;
    try {
        setStatus('Deriving X1NS account address...');
        pdaAddress = await deriveX1NsPda(domain);
        console.log('[x1 resolver] PDA:', pdaAddress);
    } catch (e) {
        showError('PDA Derivation Error', e.message);
        return;
    }

    // 2. Fetch on-chain record
    let record;
    try {
        setStatus('Fetching X1NS record from X1 blockchain...');
        record = await fetchX1NsRecord(pdaAddress, domain);
        console.log('[x1 resolver] Record:', record);
    } catch (e) {
        showError('Domain Not Found', e.message);
        return;
    }

    const { contentCid } = record;
    if (!contentCid) {
        showError('No Content CID', `Domain "${domain}" is registered but has no content CID set.`);
        return;
    }

    // 3. Fetch manifest
    let manifest;
    try {
        setStatus(`Fetching manifest for CID ${contentCid.slice(0, 12)}...`);
        manifest = await fetchManifest(contentCid);
    } catch (e) {
        showError('Manifest Fetch Failed', e.message);
        return;
    }

    // 4. Verify manifest signature
    let verifyResult;
    try {
        setStatus('Verifying manifest signature...');
        verifyResult = await verifyManifest(manifest, record.sigPubkey);
    } catch (e) {
        // Signature present but invalid — do NOT render
        setTrustBadge('unverified', 'SIGNATURE INVALID');
        showError('Signature Verification Failed', e.message);
        return;
    }

    if (verifyResult.unsigned) {
        setTrustBadge('unsigned', 'UNSIGNED');
        const banner = document.getElementById('unsigned-banner');
        if (banner) banner.style.display = 'block';
        // Still render unsigned sites but show warning
    } else if (verifyResult.verified) {
        // Ed25519 checked out against the record's key. Now the post-quantum half: if the
        // publisher committed an ML-DSA key on chain, the manifest must be signed by it.
        // An unreadable chain is a refusal, not a pass.
        let pq;
        try {
            setStatus('Checking post-quantum signature...');
            const keyBytes = Uint8Array.from(atob(record.sigPubkey), c => c.charCodeAt(0));
            const commitment = await lookupPublisherPqCommitment(keyBytes, fetchRpc(PQ_RPC));
            pq = verifyManifestPq(manifest, commitment);
        } catch (e) {
            setTrustBadge('unverified', 'PQ CHECK FAILED');
            showError('Post-Quantum Verification Failed', e.message);
            return;
        }
        setTrustBadge('verified', pq.pq ? 'VERIFIED · POST-QUANTUM' : 'VERIFIED · CLASSICAL ONLY');
    }

    // 5. Render site
    try {
        await renderSite(contentCid, manifest);
    } catch (e) {
        showError('Render Error', e.message);
    }
}

// ── Auto-start ─────────────────────────────────────────────────────────────────

const domain = window.X1_DOMAIN;
if (!domain) {
    showError('No Domain', 'No domain specified in URL path. Use /x1/your-domain.x1');
} else {
    resolveDomain(domain).catch(err => {
        showError('Unexpected Error', err.message);
        console.error('[x1 resolver]', err);
    });
}
