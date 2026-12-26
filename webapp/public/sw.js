/**
 * sw.js — Kryptark service worker.
 *
 * WHY THIS EXISTS, AND WHY IT IS A SECURITY FEATURE, NOT A PERFORMANCE ONE:
 *
 * Kryptark's protocol treats every relay as hostile — keys are verified against the
 * blockchain, messages are signed, call setup is signed. All of that is void if the relay
 * hands you a modified copy of the APP, because the app is the trusted computing base: a
 * backdoored client can read messages before they are encrypted and exfiltrate keys
 * directly. No amount of protocol hardening fixes that.
 *
 * Once installed, this worker serves app code CACHE-FIRST from its own precache. The
 * running client therefore stops re-fetching its own code on every load, and a relay you
 * later connect to cannot substitute it. Relays become what they should be — dumb pipes
 * for ciphertext.
 *
 * THE HONEST LIMIT: a service worker is scoped to the ORIGIN it was installed from. This
 * converts "trust every relay you ever open the app from" into "trust one origin, once."
 * That is a large reduction, not elimination — install from an origin you actually trust
 * (kryptark.com, or your own relay). The install UI says exactly this.
 *
 * CACHING RULES, which are the whole security argument:
 *   - App code + vendored crypto  -> CACHE FIRST. The point. Never silently replaced.
 *   - /api/*, /ws, cross-origin   -> NETWORK ONLY, never cached. This is live per-relay
 *                                    data and user content; caching it would both break
 *                                    correctness and leave plaintext-adjacent data at rest.
 *   - Navigations                 -> cache-first on the app shell, network fallback.
 *
 * UPDATES: bump CACHE_VERSION. The browser re-fetches this file (at most every 24h, and on
 * navigation), the new worker precaches into a new cache, activates, and deletes the old
 * one. Users get updates without the relay being able to push code at will.
 */

const CACHE_VERSION = 'kryptark-v20261227f';

// Everything needed to run. Vendored crypto is included deliberately: pinning
// @noble/* means a relay cannot swap the library that does the encryption.
//
// THIS LIST MUST BE THE FULL TRANSITIVE MODULE CLOSURE, not just the entry points.
// It previously named six @noble files and stopped there — which left ml-kem.js (the
// key exchange), ml-dsa.js (the post-quantum signatures), ciphers/aes.js (the message
// encryption) and ciphers/webcrypto.js (randomBytes — every IV and every ephemeral
// key) unpinned, along with sha256/hmac/scrypt. Thirty-two modules in total were still
// fetched from the network on first use. An unpinned module is served by the relay, so
// the guarantee this whole file exists to provide did not actually hold for any of the
// primitives that matter: a hostile origin could ship a webcrypto.js whose randomBytes
// is predictable, and the runtime-caching branch in the fetch handler below would then
// pin THAT copy permanently.
//
// Regenerate after any import change by walking `from '...'` specifiers from
// /xchat.js through the importmap in index.html (including its `scopes`, which is why
// the @noble-v2 files appear here) — do not hand-edit entries in isolation.
const PRECACHE = [
    '/index.html',
    '/styles.css',
    '/styles-additions.css',
    '/xchat.js',
    '/xchat-pq-crypto.js',
    '/xchat-pq-chain.js',
    '/xchat-archive.js',
    '/xchat-push.js',
    '/x1-vault.js',
    '/vendor/@noble/hashes/blake3.js',
    '/vendor/@noble/hashes/_blake.js',
    '/vendor/@noble/hashes/blake2s.js',
    '/xchat-browser-agent.js',
    '/xchat-market.js',
    '/xchat-billing.js',
    '/xchat-agent-capsule.js',
    '/xchat-calls.js',
    '/xchat-call-e2ee-worker.js',
    '/xchat-faq.js',
    '/xchat-payments.js',
    '/xchat-qr.js',
    '/ipfs-upload.js',
    '/msg-animation.js',
    '/handshake-utils.js',
    '/manifest.json',
    '/icon-192.png',
    '/icon-512.png',
    '/favicon.svg',
    '/vendor/buffer.min.js',
    '/vendor/solana-web3.iife.min.js',

    // ── Post-quantum: ML-KEM-768 key exchange + ML-DSA-65 signatures ──────────
    '/vendor/@noble/post-quantum/ml-kem.js',
    '/vendor/@noble/post-quantum/ml-dsa.js',
    '/vendor/@noble/post-quantum/_crystals.js',
    '/vendor/@noble/post-quantum/utils.js',
    // Resolved through the importmap's /vendor/@noble/post-quantum/ scope.
    '/vendor/@noble-v2/hashes/sha3.js',
    '/vendor/@noble-v2/hashes/utils.js',
    '/vendor/@noble-v2/hashes/_u64.js',
    '/vendor/@noble-v2/curves/utils.js',
    '/vendor/@noble-v2/curves/abstract/fft.js',

    // ── Symmetric: AES-256-GCM and the CSPRNG behind every IV/ephemeral key ───
    '/vendor/@noble/ciphers/aes.js',
    '/vendor/@noble/ciphers/webcrypto.js',
    '/vendor/@noble/ciphers/crypto.js',
    '/vendor/@noble/ciphers/utils.js',
    '/vendor/@noble/ciphers/_assert.js',
    '/vendor/@noble/ciphers/_polyval.js',

    // ── Hashes / KDFs: HKDF, SHA-256/512, HMAC, scrypt (passphrase stretching) ─
    '/vendor/@noble/hashes/hkdf.js',
    '/vendor/@noble/hashes/hmac.js',
    '/vendor/@noble/hashes/sha256.js',
    '/vendor/@noble/hashes/sha512.js',
    '/vendor/@noble/hashes/scrypt.js',
    '/vendor/@noble/hashes/pbkdf2.js',
    '/vendor/@noble/hashes/crypto.js',
    '/vendor/@noble/hashes/utils.js',
    '/vendor/@noble/hashes/_assert.js',
    '/vendor/@noble/hashes/_md.js',
    '/vendor/@noble/hashes/_u64.js',

    // ── Ed25519 / X25519: identity signing and stealth-address derivation ─────
    '/vendor/@noble/curves/ed25519.js',
    '/vendor/@noble/curves/abstract/edwards.js',
    '/vendor/@noble/curves/abstract/montgomery.js',
    '/vendor/@noble/curves/abstract/weierstrass.js',
    '/vendor/@noble/curves/abstract/curve.js',
    '/vendor/@noble/curves/abstract/modular.js',
    '/vendor/@noble/curves/abstract/utils.js',
    '/vendor/@noble/curves/abstract/hash-to-curve.js',
];

// Never cached. Live relay data and user content — caching would break correctness and
// leave message-adjacent data sitting in a cache on disk.
function isNeverCached(url) {
    return url.pathname.startsWith('/api/')
        || url.pathname.startsWith('/ws')
        || url.pathname.startsWith('/x1dns/')
        || url.pathname.startsWith('/x1/')
        || url.pathname === '/release.json' || url.pathname === '/release.sig.json'         // must be the server's current list
        || url.pathname.startsWith('/forever/')      // published sites read from the chain
        // The /x1/ resolver's own scripts. The page that loads them is never cached, so
        // caching these pins nothing — it only freezes whatever verifier was served first
        // (which is how a fixed verifier would fail to reach installed clients).
        || url.pathname.startsWith('/x1-bootstrap/')
        || url.pathname.startsWith('/.well-known/')
        // The public landing page (served at /) is not app code and protects nothing by being
        // pinned; caching it cache-first only meant landing-page edits never reached anyone
        // who had once opened the app.
        || url.pathname === '/' || /^\/home\.(html|css|js)$/.test(url.pathname)
        // Published sites are served at root short-paths (/alice.x1, /alice.x1/page — see
        // the resolver in server.js). This is OTHER PEOPLE'S content, verified per-request
        // against its signed manifest. Caching it cache-first would pin a third party's
        // site on this device indefinitely, serve it again WITHOUT that verification, and
        // keep showing it after the author updated or withdrew it. Never cache it.
        || /^\/[a-z0-9][a-z0-9-]*\.(x1|xnt|xen)(\/|$)/i.test(url.pathname);
}

self.addEventListener('install', (event) => {
    event.waitUntil((async () => {
        const cache = await caches.open(CACHE_VERSION);
        // Add individually: one 404 in addAll() aborts the ENTIRE precache and the worker
        // silently never installs. A missing optional asset must not cost us the pinning.
        await Promise.all(PRECACHE.map(async (path) => {
            try {
                const res = await fetch(path, { cache: 'reload' });   // bypass HTTP cache on install
                if (res.ok) await cache.put(path, res);
                else console.warn('[SW] precache skipped', path, res.status);
            } catch (e) {
                console.warn('[SW] precache failed', path, e.message);
            }
        }));
        // Take over promptly so the first load after install is already pinned.
        await self.skipWaiting();
    })());
});

self.addEventListener('activate', (event) => {
    event.waitUntil((async () => {
        const keys = await caches.keys();
        await Promise.all(keys.filter((k) => k !== CACHE_VERSION).map((k) => caches.delete(k)));
        await self.clients.claim();
    })());
});

self.addEventListener('fetch', (event) => {
    const req = event.request;
    if (req.method !== 'GET') return;

    let url;
    try { url = new URL(req.url); } catch { return; }

    // Cross-origin (IPFS gateways, RPC, a federated relay) — always straight to network.
    // Caching another origin's responses here would be both wrong and a privacy problem.
    if (url.origin !== self.location.origin) return;
    if (isNeverCached(url)) return;

    event.respondWith((async () => {
        const cached = await caches.match(req, { ignoreSearch: true });
        // ignoreSearch so a bumped ?v= query still resolves to the pinned copy — otherwise
        // every version bump would fall through to the network and defeat the pinning.
        if (cached) return cached;

        try {
            const res = await fetch(req);
            // Only same-origin, successful, basic responses are worth keeping — and never
            // a /vendor/ module that PRECACHE forgot. Runtime-caching an unpinned crypto
            // file would take whatever the relay happened to serve on ONE load and pin it
            // permanently, turning an omission from this file's list into a silent, durable
            // compromise. Going to the network every time is no worse per load and leaves
            // the mistake visible instead of frozen in.
            const isUnpinnedVendor = url.pathname.startsWith('/vendor/');
            if (res && res.ok && res.type === 'basic' && !isUnpinnedVendor) {
                const copy = res.clone();
                caches.open(CACHE_VERSION).then((c) => c.put(req, copy)).catch(() => {});
            }
            return res;
        } catch (e) {
            // Offline: fall back to the app shell for navigations so the app still opens.
            if (req.mode === 'navigate') {
                const shell = await caches.match('/index.html');
                if (shell) return shell;
            }
            throw e;
        }
    })());
});

// Lets the page ask which build is pinned, for the version indicator.
// A push carries no content (see xchat-push.js): it only means "a message is waiting".
self.addEventListener('push', (event) => {
    event.waitUntil((async () => {
        const open = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
        if (open.some((c) => c.visibilityState === 'visible' && c.focused)) return;   // already looking at the app
        await self.registration.showNotification('Kryptark', { body: 'New message', tag: 'kryptark-message', renotify: true, icon: '/icon-192.png', badge: '/icon-192.png' });
    })());
});
self.addEventListener('notificationclick', (event) => {
    event.notification.close();
    event.waitUntil((async () => {
        const open = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
        const app = open.find((c) => /^\/(index|xchat)\.html$/.test(new URL(c.url).pathname));
        if (app) return app.focus();
        return self.clients.openWindow('/index.html');
    })());
});

self.addEventListener('message', (event) => {
    if (event.data === 'get-version') {
        event.source?.postMessage({ type: 'sw-version', version: CACHE_VERSION });
    }
});
