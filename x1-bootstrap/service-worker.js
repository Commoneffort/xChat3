/**
 * service-worker.js — Cache-first strategy for IPFS content.
 *
 * Cache name: x1-ipfs-v1
 * Cache key format: ipfs:<cid>/<filepath>
 *
 * Strategy:
 *   - IPFS content URLs (/api/content/:cid/* or *ipfs/api/v0/cat*): cache-first
 *   - Everything else: network-first
 *
 * Cache management:
 *   - Evict entries with accessedAt > 7 days on each fetch (best-effort)
 *   - Old caches from previous versions deleted on activate
 */

const CACHE_NAME   = 'x1-ipfs-v1';
const CACHE_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days

// ── Lifecycle ──────────────────────────────────────────────────────────────────

self.addEventListener('install', () => {
    // Activate immediately — don't wait for old tabs to close
    self.skipWaiting();
});

self.addEventListener('activate', (event) => {
    event.waitUntil((async () => {
        // Claim all open clients so the SW takes effect immediately
        await self.clients.claim();

        // Delete caches from old versions
        const cacheNames = await caches.keys();
        await Promise.all(
            cacheNames
                .filter(name => name !== CACHE_NAME)
                .map(name => caches.delete(name))
        );
    })());
});

// ── Fetch handler ──────────────────────────────────────────────────────────────

self.addEventListener('fetch', (event) => {
    const url = event.request.url;

    if (isIpfsContent(url)) {
        event.respondWith(cacheFirst(event.request));
    } else {
        event.respondWith(networkFirst(event.request));
    }
});

// ── URL classifier ─────────────────────────────────────────────────────────────

function isIpfsContent(url) {
    // Relay CDN endpoint: /api/content/:cid/*
    if (/\/api\/content\/[a-zA-Z0-9]{46,62}\//.test(url)) return true;
    // IPFS gateway cat endpoint
    if (url.includes('/ipfs/api/v0/cat')) return true;
    return false;
}

// ── Cache key builder ──────────────────────────────────────────────────────────

function buildCacheKey(url) {
    // Extract CID and filepath from /api/content/:cid/:filepath
    const m = url.match(/\/api\/content\/([a-zA-Z0-9]{46,62})\/(.+)/);
    if (m) return `ipfs:${m[1]}/${m[2]}`;
    // For IPFS gateway URLs, use the URL itself as key
    return url;
}

// ── Cache-first strategy ───────────────────────────────────────────────────────

async function cacheFirst(request) {
    const cache    = await caches.open(CACHE_NAME);
    const cacheKey = buildCacheKey(request.url);
    const cacheReq = new Request(cacheKey);

    const cached = await cache.match(cacheReq);
    if (cached) {
        // Async: evict stale entries (don't await — non-blocking)
        evictStaleEntries(cache).catch(() => {});
        return cached;
    }

    // Cache miss: fetch from network, store, return
    try {
        const response = await fetch(request);
        if (response.ok) {
            // Clone before consuming body
            const toCache = response.clone();
            // Store with metadata header for TTL tracking
            const headers = new Headers(toCache.headers);
            headers.set('x-cached-at', String(Date.now()));
            const body = await toCache.arrayBuffer();
            const cachedResponse = new Response(body, {
                status:     toCache.status,
                statusText: toCache.statusText,
                headers,
            });
            await cache.put(cacheReq, cachedResponse);
            evictStaleEntries(cache).catch(() => {});
        }
        return response;
    } catch (e) {
        return new Response('Network error: ' + e.message, { status: 502 });
    }
}

// ── Network-first strategy ─────────────────────────────────────────────────────

async function networkFirst(request) {
    try {
        return await fetch(request);
    } catch (e) {
        // Network failed — try cache as last resort
        const cache    = await caches.open(CACHE_NAME);
        const cacheKey = buildCacheKey(request.url);
        const cached   = await cache.match(new Request(cacheKey));
        if (cached) return cached;
        return new Response('Offline and no cached version available', { status: 503 });
    }
}

// ── Stale entry eviction ───────────────────────────────────────────────────────

async function evictStaleEntries(cache) {
    const keys  = await cache.keys();
    const cutoff = Date.now() - CACHE_TTL_MS;

    for (const req of keys) {
        try {
            const res = await cache.match(req);
            if (!res) continue;
            const cachedAt = parseInt(res.headers.get('x-cached-at') || '0', 10);
            if (cachedAt && cachedAt < cutoff) {
                await cache.delete(req);
            }
        } catch (_) {
            // Best-effort: ignore individual eviction errors
        }
    }
}
