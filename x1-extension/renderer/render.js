/**
 * render.js — X1 site renderer
 *
 * Loaded by render.html. Reads the ?x1url= query parameter, runs the full
 * resolution pipeline, and displays the verified site in the sandboxed iframe.
 *
 * Flow:
 *  1. Parse ?x1url= → extract domain
 *  2. Load settings (RPC URL, IPFS gateway) from chrome.storage
 *  3. Call resolveSite(domain, opts) → verified manifest + blob URLs
 *  4. Rewrite index.html asset references to blob URLs
 *  5. Render in sandboxed iframe via blob: URL
 *
 * Security:
 *  - Content is only rendered AFTER manifest signature + per-file hash verification
 *  - The iframe has `sandbox` attribute — no extension API access, no top navigation
 *  - Blob URLs are revoked after the iframe navigates away (cleanup)
 *  - URL rewriting is done with DOMParser on verified HTML bytes — no innerHTML hacks
 */

import { resolveSite, ResolutionError, DEFAULT_RPC_URL, LEGACY_TESTNET_RPC_URL, DEFAULT_IPFS_GATEWAY } from '../resolver.js';

// ── DOM refs ──────────────────────────────────────────────────────────────────

const domainPill  = document.getElementById('domain-pill');
const trustBadge  = document.getElementById('trust-badge');
const cidText     = document.getElementById('cid-text');
const statePanel  = document.getElementById('state-panel');
const spinner     = document.getElementById('spinner');
const statusText  = document.getElementById('status-text');
const errorBox    = document.getElementById('error-box');
const errorTitle  = document.getElementById('error-title');
const errorMsg    = document.getElementById('error-msg');
const retryBtn    = document.getElementById('retry-btn');
const warnBox     = document.getElementById('warn-box');
const warnText    = document.getElementById('warn-text');
const siteFrame   = document.getElementById('site-frame');

// ── Blob URL cleanup ──────────────────────────────────────────────────────────

let _activeBlobUrls = [];

function revokeAllBlobs() {
    for (const url of _activeBlobUrls) URL.revokeObjectURL(url);
    _activeBlobUrls = [];
}

// ── Entry point ───────────────────────────────────────────────────────────────

async function main() {
    const params   = new URLSearchParams(window.location.search);
    const rawX1Url = params.get('x1url') || '';
    const overrideCid = params.get('cid') || undefined; // dev/test override

    if (!rawX1Url) {
        showError('bad_request', 'No x1url parameter provided.');
        return;
    }

    // Parse domain from URL (e.g. "http://vero.x1/path" → "vero.x1")
    let domain;
    try {
        const u = new URL(rawX1Url);
        domain  = u.hostname; // e.g. "vero.x1"
    } catch {
        showError('bad_request', `Could not parse URL: ${rawX1Url}`);
        return;
    }

    domainPill.textContent = domain;
    document.title = `${domain} — X1 Resolver`;

    // Load settings
    const settings = await loadSettings();

    retryBtn.addEventListener('click', () => {
        revokeAllBlobs();
        showLoading();
        resolve(domain, settings, overrideCid);
    });

    showLoading();
    await resolve(domain, settings, overrideCid);
}

async function resolve(domain, settings, overrideCid) {
    setStatus('Resolving X1NS record…');

    try {
        const site = await resolveSite(domain, {
            rpcUrl:      settings.rpcUrl,
            ipfsGateway: settings.ipfsGateway,
            overrideCid,
        });

        setStatus('Verifying and fetching site content…');

        // Track blob URLs for cleanup
        _activeBlobUrls = Array.from(site.blobUrls.values());

        // Rewrite index.html asset references to blob URLs, then render
        const indexBlobUrl = site.blobUrls.get('index.html');
        if (!indexBlobUrl) throw new ResolutionError('missing_index', 'index.html not found in manifest');

        const rewrittenBlobUrl = await rewriteIndexHtml(indexBlobUrl, site.blobUrls);
        _activeBlobUrls.push(rewrittenBlobUrl);

        // Update UI trust state
        cidText.textContent = site.contentCid.slice(0, 20) + '…';

        if (!site.sigPubkeyB64) {
            // No signature (Phase 0 or unsigned manifest)
            setTrust('unsigned', '⚠ Unsigned');
            showWarn(
                'This site has no Ed25519 signature. ' +
                'Content integrity is guaranteed by the IPFS CID, but the manifest ' +
                'is not cryptographically bound to a wallet identity. Proceed with caution.'
            );
        } else if (site.pq) {
            setTrust('verified', '✓ Verified · post-quantum');
        } else {
            // Ed25519 verified, but the publisher has no ML-DSA commitment on chain — so a
            // future attacker who can break Ed25519 could forge it. Say so, don't overclaim.
            setTrust('verified', '✓ Verified · classical only');
        }

        // Render
        renderSite(rewrittenBlobUrl);

    } catch (e) {
        if (e instanceof ResolutionError) {
            showError(e.code, e.message);
        } else {
            showError('unexpected', e.message || String(e));
        }
    }
}

// ── HTML asset rewriting ──────────────────────────────────────────────────────

/**
 * Fetch the verified index.html blob, parse it, rewrite all local asset
 * references (src, href, url()) to blob URLs, return a new blob URL.
 *
 * Only local paths are rewritten (absolute https:// links pass through).
 * This prevents the sandboxed iframe from making any local/relative fetches
 * that bypass our hash verification.
 */
async function rewriteIndexHtml(indexBlobUrl, blobUrlMap) {
    const resp = await fetch(indexBlobUrl);
    const html = await resp.text();

    const parser = new DOMParser();
    const doc    = parser.parseFromString(html, 'text/html');

    // Rewrite <script src>, <link href>, <img src>, <source src>, <video src>
    const srcAttrs = [
        ['script',  'src'],
        ['link',    'href'],
        ['img',     'src'],
        ['source',  'src'],
        ['video',   'src'],
        ['audio',   'src'],
        ['iframe',  'src'],
    ];

    for (const [tag, attr] of srcAttrs) {
        for (const el of doc.querySelectorAll(`${tag}[${attr}]`)) {
            const val = el.getAttribute(attr);
            const rewritten = lookupBlobUrl(val, blobUrlMap);
            if (rewritten) el.setAttribute(attr, rewritten);
        }
    }

    // Rewrite inline <style> url() references
    for (const style of doc.querySelectorAll('style')) {
        style.textContent = rewriteCssUrls(style.textContent, blobUrlMap);
    }

    // Rewrite <link rel="stylesheet" href> already handled above via srcAttrs

    // Serialize back to HTML
    const rewritten = '<!DOCTYPE html>\n' + doc.documentElement.outerHTML;
    const blob      = new Blob([rewritten], { type: 'text/html; charset=utf-8' });
    return URL.createObjectURL(blob);
}

/**
 * Look up a relative path in the blob URL map.
 * Returns the blob URL if found, null if it's absolute or not in manifest.
 */
function lookupBlobUrl(path, blobUrlMap) {
    if (!path || path.startsWith('blob:') || path.startsWith('data:')) return null;
    // Leave absolute external URLs alone
    if (/^https?:\/\//i.test(path)) return null;
    // Strip leading /
    const rel = path.replace(/^\/+/, '');
    return blobUrlMap.get(rel) || null;
}

/**
 * Rewrite url('path') occurrences in CSS text.
 */
function rewriteCssUrls(css, blobUrlMap) {
    return css.replace(/url\(\s*(['"]?)([^)'"]+)\1\s*\)/g, (match, quote, path) => {
        const rewritten = lookupBlobUrl(path.trim(), blobUrlMap);
        return rewritten ? `url(${quote}${rewritten}${quote})` : match;
    });
}

// ── Render ────────────────────────────────────────────────────────────────────

function renderSite(blobUrl) {
    siteFrame.src = blobUrl;
    statePanel.classList.add('hidden');
    siteFrame.classList.add('visible');

    // Adjust iframe height to fill remaining space
    function resize() {
        const topbarH = document.getElementById('topbar').offsetHeight;
        const warnH   = warnBox.classList.contains('visible') ? warnBox.offsetHeight : 0;
        siteFrame.style.height = `${window.innerHeight - topbarH - warnH}px`;
    }
    window.addEventListener('resize', resize);
    resize();
}

// ── Settings ──────────────────────────────────────────────────────────────────

async function loadSettings() {
    return new Promise(resolve => {
        chrome.storage.local.get(
            ['rpcUrl', 'ipfsGateway', 'torProxy'],
            (items) => resolve({
                // A stored testnet URL is a stale pre-0.2 default (see service-worker.js).
                rpcUrl:      (items.rpcUrl && items.rpcUrl.replace(/\/+$/, '') !== LEGACY_TESTNET_RPC_URL) ? items.rpcUrl : DEFAULT_RPC_URL,
                ipfsGateway: items.ipfsGateway || DEFAULT_IPFS_GATEWAY,
                torProxy:    items.torProxy    || '',
            })
        );
    });
}

// ── UI helpers ────────────────────────────────────────────────────────────────

function showLoading() {
    statePanel.classList.remove('hidden');
    siteFrame.classList.remove('visible');
    spinner.style.display   = '';
    errorBox.classList.remove('visible');
}

function setStatus(msg) {
    statusText.textContent = msg;
}

function setTrust(state, label) {
    trustBadge.textContent = label;
    trustBadge.className   = `trust-badge ${state}`;
}

function showError(code, msg) {
    statePanel.classList.remove('hidden');
    siteFrame.classList.remove('visible');
    spinner.style.display = 'none';
    statusText.textContent = '';
    errorTitle.textContent = errorTitleFor(code);
    errorMsg.textContent   = msg;
    errorBox.classList.add('visible');
    setTrust('unverified', '✕ Error');
}

function showWarn(msg) {
    warnText.textContent = msg;
    warnBox.classList.add('visible');
}

function errorTitleFor(code) {
    const titles = {
        not_registered:    'Domain Not Found',
        invalid_manifest:  'Invalid Manifest',
        invalid_signature: 'Signature Verification Failed',
        unsigned_manifest: 'Missing Signature',
        invalid_pq_signature: 'Post-Quantum Signature Check Failed',
        pq_check_failed:   'Post-Quantum Check Unavailable',
        hash_mismatch:     'File Integrity Check Failed',
        fetch_failed:      'Fetch Error',
        invalid_gateway:   'Gateway Configuration Error',
        bad_request:       'Bad Request',
        unexpected:        'Unexpected Error',
    };
    return titles[code] || 'Resolution Failed';
}

// ── Run ───────────────────────────────────────────────────────────────────────

main().catch(e => showError('unexpected', e.message || String(e)));
