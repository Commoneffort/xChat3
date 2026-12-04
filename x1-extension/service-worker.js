/**
 * x1-extension — Service Worker (Background)
 *
 * Responsibilities:
 *  1. On install: register declarativeNetRequest dynamic rules to intercept .x1 navigations
 *     before DNS resolution fails, redirecting them to the renderer page.
 *  2. webNavigation fallback: catch any .x1 DNS errors that slip through (e.g. sub-frames,
 *     navigations that bypassed our redirect rule), and redirect to renderer.
 *  3. xchat:// protocol handler: intercept xchat:// links and open them in-app.
 *  4. Settings defaults: seed chrome.storage.local with default config on install.
 *
 * Security model:
 *  - All .x1 navigations are redirected to renderer/render.html, which performs
 *    X1NS PDA lookup → IPFS fetch → Ed25519 manifest verification → per-file SHA-256
 *    verification before rendering any content in a sandboxed iframe.
 *  - No network requests are made from the service worker itself for user navigations.
 *  - IPFS gateway and RPC URL are configurable via options page; defaults are used only
 *    if the user has not configured them.
 */

import { DEFAULT_RPC_URL, LEGACY_TESTNET_RPC_URL, DEFAULT_IPFS_GATEWAY } from './resolver.js';

// ── Constants ─────────────────────────────────────────────────────────────────

const DYNAMIC_RULE_ID_HTTP  = 1;
const DYNAMIC_RULE_ID_HTTPS = 2;

// Regex: matches http(s)://[anything].x1[/path][?query]
// Matches: vero.x1, relay.vero.x1, etc.
// Does NOT match: .xml, .xlsx, etc. (requires exact .x1 TLD)
const X1_DOMAIN_REGEX = '^https?://([a-zA-Z0-9][a-zA-Z0-9\\-]*(\\.[a-zA-Z0-9][a-zA-Z0-9\\-]*)*)\\.x1(:[0-9]+)?(/.*)?$';

// ── Install handler ───────────────────────────────────────────────────────────

chrome.runtime.onInstalled.addListener(async (details) => {
    // Seed default settings on fresh install
    if (details.reason === 'install') {
        await chrome.storage.local.set({
            rpcUrl:      DEFAULT_RPC_URL,
            ipfsGateway: DEFAULT_IPFS_GATEWAY,
            torProxy:    '',
            // Phase 1: when relay registry program is deployed, set this
            relayRegistryProgramId: null,
            x1nsProgramId:          null,
        });
    }

    // Migration: installs before 0.2 seeded rpcUrl with the TESTNET endpoint. That was a
    // default, not a user choice — move it to mainnet, where the names now live.
    if (details.reason === 'update') {
        const { rpcUrl } = await chrome.storage.local.get('rpcUrl');
        if (!rpcUrl || rpcUrl.replace(/\/+$/, '') === LEGACY_TESTNET_RPC_URL) {
            await chrome.storage.local.set({ rpcUrl: DEFAULT_RPC_URL });
        }
    }

    await registerInterceptRules();
    console.log('[X1 Resolver] installed, intercept rules registered');
});

// Re-register rules if the service worker restarts (Chrome can restart SW at any time)
chrome.runtime.onStartup.addListener(async () => {
    await registerInterceptRules();
});

// ── Dynamic declarativeNetRequest rules ──────────────────────────────────────

/**
 * Register (or update) dynamic rules to redirect .x1 navigations to our renderer
 * before DNS resolution is attempted. This is the primary intercept path.
 *
 * The redirect URL must include the extension ID, which is only known at runtime,
 * so we cannot use static rules from rules.json for this.
 */
async function registerInterceptRules() {
    const extId      = chrome.runtime.id;
    const renderBase = `chrome-extension://${extId}/renderer/render.html`;

    // Remove any stale rules from a previous version
    const existingRules = await chrome.declarativeNetRequest.getDynamicRules();
    const removeIds = existingRules.map(r => r.id);

    await chrome.declarativeNetRequest.updateDynamicRules({
        removeRuleIds: removeIds,
        addRules: [
            {
                id:       DYNAMIC_RULE_ID_HTTP,
                priority: 1,
                action: {
                    type: 'redirect',
                    redirect: {
                        // \0 = full match, \1 = first capture group (domain without .x1)
                        regexSubstitution: `${renderBase}?x1url=\\0`,
                    },
                },
                condition: {
                    regexFilter:   X1_DOMAIN_REGEX,
                    resourceTypes: ['main_frame'],
                },
            },
        ],
    });
}

// ── webNavigation fallback ────────────────────────────────────────────────────

/**
 * Fallback: intercept .x1 DNS failures that weren't caught by declarativeNetRequest
 * (e.g. sub-frames, direct chrome.tabs.update calls, certain navigation types).
 *
 * net::ERR_NAME_NOT_RESOLVED = -105
 * net::ERR_NAME_RESOLUTION_FAILED = -137
 */
chrome.webNavigation.onErrorOccurred.addListener(
    async (details) => {
        if (details.frameId !== 0) return; // top-level frame only
        if (!isX1Url(details.url))  return;

        const extId      = chrome.runtime.id;
        const renderBase = `chrome-extension://${extId}/renderer/render.html`;
        const redirectUrl = `${renderBase}?x1url=${encodeURIComponent(details.url)}`;

        try {
            await chrome.tabs.update(details.tabId, { url: redirectUrl });
        } catch (e) {
            console.error('[X1 Resolver] failed to redirect tab:', e);
        }
    },
    {
        url: [{ hostSuffix: '.x1' }, { hostEquals: 'x1' }],
    }
);

// ── xchat:// protocol handling ────────────────────────────────────────────────

/**
 * Intercept xchat:// links clicked in regular pages. Content script sends a message
 * to the service worker when it detects such a link click.
 *
 * xchat://contactId@relay.domain  → open xChat and start a conversation
 * xchat://contactId               → open xChat with the contactId pre-filled
 */
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (msg.type === 'xchat_link') {
        handleXchatLink(msg.href, sender.tab?.id).then(
            () => sendResponse({ ok: true }),
            (e) => sendResponse({ ok: false, error: e.message }),
        );
        return true; // async response
    }
    if (msg.type === 'get_settings') {
        chrome.storage.local.get(
            ['rpcUrl', 'ipfsGateway', 'torProxy', 'relayRegistryProgramId', 'x1nsProgramId'],
            sendResponse,
        );
        return true;
    }
});

async function handleXchatLink(href, sourceTabId) {
    // xchat://contactId[@relay.domain]
    const stripped = href.replace(/^xchat:\/\//, '').trim();
    if (!stripped) return;

    // Open the X1 / xChat app in a new tab or focus existing
    // For now: open the relay's index.html with the contactId pre-filled
    // Phase 2: use registered relay domain from X1NS to find the right app URL
    const xchatUrl = `https://x1.chat/#start:${encodeURIComponent(stripped)}`;

    // Prefer opening in the current tab's window
    const createProps = { url: xchatUrl };
    if (sourceTabId != null) {
        const srcTab = await chrome.tabs.get(sourceTabId).catch(() => null);
        if (srcTab) createProps.windowId = srcTab.windowId;
    }
    await chrome.tabs.create(createProps);
}

// ── Helpers ───────────────────────────────────────────────────────────────────

function isX1Url(urlString) {
    try {
        const url = new URL(urlString);
        return url.hostname.endsWith('.x1') || url.hostname === 'x1';
    } catch {
        return false;
    }
}
