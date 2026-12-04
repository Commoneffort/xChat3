/**
 * options.js — Settings page logic
 */

const DEFAULTS = {
    rpcUrl:                  'https://rpc.mainnet.x1.xyz',
    ipfsGateway:             'https://vault.x1.xyz',
    torProxy:                '',
    relayRegistryProgramId:  '',
    x1nsProgramId:           '',
};

const rpcInput      = document.getElementById('rpc-url');
const ipfsInput     = document.getElementById('ipfs-gateway');
const torInput      = document.getElementById('tor-proxy');
const relayProgInput= document.getElementById('relay-program-id');
const x1nsProgInput = document.getElementById('x1ns-program-id');
const saveBtn       = document.getElementById('save-btn');
const resetBtn      = document.getElementById('reset-btn');
const saveMsg       = document.getElementById('save-msg');

// ── Load ──────────────────────────────────────────────────────────────────────

chrome.storage.local.get(Object.keys(DEFAULTS), (items) => {
    rpcInput.value       = items.rpcUrl                 || DEFAULTS.rpcUrl;
    ipfsInput.value      = items.ipfsGateway            || DEFAULTS.ipfsGateway;
    torInput.value       = items.torProxy               || '';
    relayProgInput.value = items.relayRegistryProgramId || '';
    x1nsProgInput.value  = items.x1nsProgramId          || '';
});

// ── Save ──────────────────────────────────────────────────────────────────────

saveBtn.addEventListener('click', () => {
    const rpcUrl      = rpcInput.value.trim()       || DEFAULTS.rpcUrl;
    const ipfsGateway = ipfsInput.value.trim()      || DEFAULTS.ipfsGateway;
    const torProxy    = torInput.value.trim();
    const relayProgId = relayProgInput.value.trim() || null;
    const x1nsProgId  = x1nsProgInput.value.trim()  || null;

    // Validate URLs
    for (const [label, url] of [['RPC URL', rpcUrl], ['IPFS Gateway', ipfsGateway]]) {
        try {
            const u = new URL(url);
            if (u.protocol !== 'https:' && u.protocol !== 'http:') {
                alert(`${label} must start with https:// or http://`);
                return;
            }
        } catch {
            alert(`${label} is not a valid URL: ${url}`);
            return;
        }
    }

    if (torProxy && !torProxy.startsWith('socks5://')) {
        alert('Tor proxy must be a socks5:// URL (e.g. socks5://127.0.0.1:9050)');
        return;
    }

    // Validate program IDs: must be base58, 32–44 chars, or empty
    const b58Re = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;
    if (relayProgId && !b58Re.test(relayProgId)) {
        alert('Relay Registry Program ID must be a valid base58 Solana address');
        return;
    }
    if (x1nsProgId && !b58Re.test(x1nsProgId)) {
        alert('X1NS Program ID must be a valid base58 Solana address');
        return;
    }

    chrome.storage.local.set({
        rpcUrl, ipfsGateway, torProxy,
        relayRegistryProgramId: relayProgId,
        x1nsProgramId: x1nsProgId,
    }, () => {
        saveMsg.classList.add('visible');
        setTimeout(() => saveMsg.classList.remove('visible'), 2000);
    });
});

// ── Reset ─────────────────────────────────────────────────────────────────────

resetBtn.addEventListener('click', () => {
    if (!confirm('Reset all settings to defaults?')) return;
    chrome.storage.local.set(DEFAULTS, () => {
        rpcInput.value       = DEFAULTS.rpcUrl;
        ipfsInput.value      = DEFAULTS.ipfsGateway;
        torInput.value       = '';
        relayProgInput.value = '';
        x1nsProgInput.value  = '';
        saveMsg.textContent  = '✓ Reset';
        saveMsg.classList.add('visible');
        setTimeout(() => { saveMsg.classList.remove('visible'); saveMsg.textContent = '✓ Saved'; }, 2000);
    });
});
