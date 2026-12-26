/**
 * popup.js — Extension popup logic
 */

import { checkPage, rpcOver } from '../release-check.js';

const domainInput = document.getElementById('domain-input');
const goBtn       = document.getElementById('go-btn');
const optionsLink = document.getElementById('options-link');
const dotRpc      = document.getElementById('dot-rpc');
const dotIpfs     = document.getElementById('dot-ipfs');
const dotPq       = document.getElementById('dot-pq');
const lblRpc      = document.getElementById('lbl-rpc');
const lblIpfs     = document.getElementById('lbl-ipfs');
const lblPq       = document.getElementById('lbl-pq');

// ── Navigate ──────────────────────────────────────────────────────────────────

goBtn.addEventListener('click', navigate);
domainInput.addEventListener('keydown', (e) => { if (e.key === 'Enter') navigate(); });

function navigate() {
    let val = domainInput.value.trim().toLowerCase();
    if (!val) return;

    // Normalize: accept "vero.x1" or "http://vero.x1"
    if (!val.includes('://')) val = `http://${val}`;
    if (!val.includes('.x1')) {
        if (!val.endsWith('.x1')) val = val.replace(/\/?$/, '') + '.x1';
    }

    try {
        new URL(val); // validate
    } catch {
        domainInput.style.borderColor = 'rgba(255,68,68,0.8)';
        return;
    }
    domainInput.style.borderColor = '';

    const extId     = chrome.runtime.id;
    const renderUrl = `chrome-extension://${extId}/renderer/render.html?x1url=${encodeURIComponent(val)}`;
    chrome.tabs.create({ url: renderUrl });
    window.close();
}

// ── Options ───────────────────────────────────────────────────────────────────

optionsLink.addEventListener('click', () => {
    chrome.runtime.openOptionsPage();
    window.close();
});

// ── Status checks ─────────────────────────────────────────────────────────────

async function checkStatus() {
    const settings = await getSettings();

    // PQ crypto: Web Crypto Ed25519 support check
    try {
        const testKey = new Uint8Array(32).fill(1);
        const spkiPfx = new Uint8Array([
            0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00
        ]);
        const spki = new Uint8Array(spkiPfx.length + 32);
        spki.set(spkiPfx); spki.set(testKey, spkiPfx.length);
        await crypto.subtle.importKey('spki', spki, { name: 'Ed25519' }, false, ['verify']);
        setDot(dotPq, lblPq, 'ok', 'Signatures: Ed25519 + ML-DSA-65 ✓');
    } catch {
        setDot(dotPq, lblPq, 'warn', 'Signatures: Ed25519 unsupported');
    }

    // RPC check
    checkEndpoint(
        settings.rpcUrl || 'https://rpc.mainnet.x1.xyz',
        { method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'getHealth' }) },
        (ok, label) => setDot(dotRpc, lblRpc, ok ? 'ok' : 'warn', `X1 RPC: ${label}`),
        3000
    );

    // IPFS check
    checkEndpoint(
        (settings.ipfsGateway || 'https://vault.x1.xyz') + '/ipfs/api/v0/version',
        { method: 'POST' },
        (ok, label) => setDot(dotIpfs, lblIpfs, ok ? 'ok' : 'warn', `IPFS Gateway: ${label}`),
        3000
    );
}

async function checkEndpoint(url, opts, cb, timeout) {
    try {
        const ctrl  = new AbortController();
        const timer = setTimeout(() => ctrl.abort(), timeout);
        const resp  = await fetch(url, { ...opts, signal: ctrl.signal });
        clearTimeout(timer);
        cb(resp.ok, resp.ok ? '✓ online' : `HTTP ${resp.status}`);
    } catch (e) {
        cb(false, e.name === 'AbortError' ? 'timeout' : 'offline');
    }
}

function setDot(dot, lbl, state, text) {
    dot.className = `status-dot dot-${state === 'ok' ? 'ok' : 'warn'}`;
    lbl.textContent = text;
}

function getSettings() {
    return new Promise(resolve => {
        chrome.storage.local.get(['rpcUrl', 'ipfsGateway'], resolve);
    });
}

checkStatus();

// ── Is this Kryptark genuine? ─────────────────────────────────────────────────
// The release record is always read from X1's public RPC, never through the site being checked.

const checkBtn = document.getElementById('check-btn'), checkOut = document.getElementById('check-out');
checkBtn.addEventListener('click', async () => {
    const say = (state, text) => { checkOut.style.color = { ok: '#00ff64', bad: '#ff6666', warn: '#ffaa00' }[state] || '#ccc'; checkOut.textContent = text; };
    checkBtn.disabled = true; say('', 'Checking…');
    try {
        const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
        const run = async (func, args) => (await chrome.scripting.executeScript({ target: { tabId: tab.id }, func, args }))[0].result;
        const sha256 = async (t) => [...new Uint8Array(await crypto.subtle.digest('SHA-256', typeof t === 'string' ? new TextEncoder().encode(t) : t))].map((b) => b.toString(16).padStart(2, '0')).join('');
        const r = await checkPage({ run, rpc: rpcOver('https://rpc.mainnet.x1.xyz'), sha256 });
        say(r.state, r.text + (r.files ? ' ' + r.files.slice(0, 5).join(', ') + (r.files.length > 5 ? '…' : '') : '') + (r.state === 'ok' ? ' This covers what the server sent for this check, just now.' : ''));
    } catch (e) { say('warn', 'Could not check: ' + e.message); }
    checkBtn.disabled = false;
});
