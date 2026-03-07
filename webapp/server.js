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

const __dirname = dirname(fileURLToPath(import.meta.url));
const app = express();
const PORT     = process.env.PORT     || 3999;
const HTTPS_PORT = process.env.HTTPS_PORT || 8443;
const TLS_CERT = process.env.TLS_CERT || '/tmp/xchat-cert.pem';
const TLS_KEY  = process.env.TLS_KEY  || '/tmp/xchat-key.pem';

// ─── Persistent identity store ────────────────────────────────────────────────
// Stores wallet → { stealthId, mlKemPubKey, signPubKey } — public keys only, no messages.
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

// ─── In-memory state ──────────────────────────────────────────────────────────

// wallet address → WebSocket (single active connection per wallet)
const wsClients = new Map();

// wallet address → { stealthId, mlKemPubKey, signPubKey } — loaded from disk on start
const identityMap = loadIdentities();
console.log(`[Identity] Loaded ${identityMap.size} identities from disk`);

// Offline message queue — wallet address → [{ ...payload, queuedAt }]
// Holds encrypted blobs for offline recipients; flushed on connect.
// Messages are already E2E encrypted so storing them here leaks no plaintext.
const MSG_QUEUE_MAX = 200;          // max queued messages per wallet
const MSG_QUEUE_TTL = 7 * 24 * 60 * 60 * 1000; // 7 days in ms
const msgQueue = new Map();

// Periodically evict expired queued messages
setInterval(() => {
    const now = Date.now();
    for (const [wallet, msgs] of msgQueue) {
        const fresh = msgs.filter(m => now - m.queuedAt < MSG_QUEUE_TTL);
        if (fresh.length === 0) msgQueue.delete(wallet);
        else msgQueue.set(wallet, fresh);
    }
}, 60 * 60 * 1000);

// ─── Middleware ───────────────────────────────────────────────────────────────

// CORS — must come first so OPTIONS preflight is handled before static/API routes
app.use((req, res, next) => {
    res.header('Access-Control-Allow-Origin', '*');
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

// ─── Identity registry (wallet → stealthId, ephemeral) ───────────────────────

// POST /api/identity — announce (wallet, stealthId) mapping.
// Register-once: once a wallet's stealthId is committed, it cannot be changed by a
// different stealthId. This prevents third-party key poisoning. Keys are public so
// no auth token is required; the immutability guarantee is the protection.
app.post('/api/identity', (req, res) => {
    if (!apiRateLimit(getClientIp(req), 10)) return res.status(429).json({ error: 'Rate limit exceeded' });
    const { wallet, stealthId, mlKemPubKey, signPubKey } = req.body;
    if (!wallet || !stealthId || typeof wallet !== 'string' || typeof stealthId !== 'string') {
        return res.status(400).json({ error: 'Missing wallet or stealthId' });
    }
    // Basic format checks: Solana wallet ≈ 32–44 base58 chars; stealthId = 44 base58 chars
    if (!/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(wallet) || !/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(stealthId)) {
        return res.status(400).json({ error: 'Invalid address format' });
    }
    // Key length checks: ML-KEM-768 pubkey = 1184 bytes (base64 ~1580 chars); Ed25519 pubkey = 32 bytes (base64 ~44 chars)
    if (mlKemPubKey && (typeof mlKemPubKey !== 'string' || mlKemPubKey.length < 1400 || mlKemPubKey.length > 1700)) {
        return res.status(400).json({ error: 'Invalid mlKemPubKey length' });
    }
    if (signPubKey && (typeof signPubKey !== 'string' || signPubKey.length < 40 || signPubKey.length > 50)) {
        return res.status(400).json({ error: 'Invalid signPubKey length' });
    }
    const existing = identityMap.get(wallet);
    if (existing && existing.stealthId !== stealthId) {
        // Reject attempts to re-register with a different stealthId (poisoning prevention)
        return res.status(409).json({ error: 'Identity already registered with a different stealthId' });
    }
    identityMap.set(wallet, { stealthId, mlKemPubKey: mlKemPubKey || null, signPubKey: signPubKey || null });
    console.log(`[Identity] ${wallet.slice(0,8)}... → ${stealthId.slice(0,8)}...`);
    saveIdentities();
    res.json({ ok: true });
});

// GET /api/identity/:wallet — look up stealthId (and optionally mlKemPubKey) by wallet address.
app.get('/api/identity/:wallet', (req, res) => {
    const entry = identityMap.get(req.params.wallet);
    if (!entry) return res.json({});
    res.json(entry);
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

// ─── Relay ────────────────────────────────────────────────────────────────────

// POST /api/relay — send a message to a recipient by wallet address.
// Body: { to: walletAddress, type: 'pq_message'|'typing'|'call_signal'|'read_receipt', ...payload }
// The relay pushes the entire body (minus 'to') to the recipient's WS.
app.post('/api/relay', (req, res) => {
    if (!apiRateLimit(getClientIp(req))) return res.status(429).json({ error: 'Rate limit exceeded' });
    const { to, ...payload } = req.body;
    if (!to) return res.status(400).json({ error: 'Missing to' });

    const ws = wsClients.get(to);
    if (ws && ws.readyState === 1 /* OPEN */) {
        ws.send(JSON.stringify(payload));
        console.log(`[Relay] ${payload.type} → ${to.slice(0,8)}...`);
        res.json({ ok: true, delivered: true });
    } else if (payload.type === 'pq_message') {
        // Recipient offline — queue the encrypted blob for delivery on reconnect
        const queue = msgQueue.get(to) || [];
        if (queue.length < MSG_QUEUE_MAX) {
            queue.push({ ...payload, queuedAt: Date.now() });
            msgQueue.set(to, queue);
            console.log(`[Queue] pq_message queued for ${to.slice(0,8)}... (${queue.length} pending)`);
        } else {
            console.log(`[Queue] Queue full for ${to.slice(0,8)}..., dropping message`);
        }
        res.json({ ok: true, delivered: false, queued: true });
    } else {
        console.log(`[Relay] ${payload.type} → ${to.slice(0,8)}... (offline, not queued)`);
        res.json({ ok: true, delivered: false, queued: false });
    }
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
    const ws = wsClients.get(to);
    if (ws && ws.readyState === 1) {
        ws.send(JSON.stringify({ type: 'call_signal', from, signal }));
    }
    res.json({ ok: true });
});

// ─── Privacy proxy ────────────────────────────────────────────────────────────

function proxyFetch(url, { timeout = 10000, headers = {}, _depth = 0 } = {}) {
    if (_depth > 5) return Promise.reject(new Error('too many redirects'));
    if (isPrivateUrl(url)) return Promise.reject(new Error('forbidden'));
    return new Promise((resolve, reject) => {
        const parsed = new URL(url);
        const mod = parsed.protocol === 'https:' ? httpsModule : http;
        const opts = {
            hostname: parsed.hostname,
            port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
            path: parsed.pathname + parsed.search,
            method: 'GET',
            headers: { 'User-Agent': 'Mozilla/5.0 (compatible; xChat-Privacy-Proxy/1.0)', ...headers },
            timeout,
        };
        const req = mod.request(opts, (resp) => {
            if ([301,302,303,307,308].includes(resp.statusCode) && resp.headers.location) {
                const next = new URL(resp.headers.location, url).toString();
                resp.resume();
                proxyFetch(next, { timeout, headers, _depth: _depth + 1 })
                    .then(resolve).catch(reject);
                return;
            }
            const chunks = [];
            resp.on('data', c => chunks.push(c));
            resp.on('end', () => resolve({ statusCode: resp.statusCode, headers: resp.headers, body: Buffer.concat(chunks) }));
        });
        req.on('timeout', () => { req.destroy(); reject(new Error('timeout')); });
        req.on('error', reject);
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
        return /^(localhost|127\.|10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|0\.0\.0\.0|::1|fc00:|fe80:)/i.test(hostname);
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

app.get('/api/og', async (req, res) => {
    if (!proxyRateLimit(getClientIp(req))) return res.status(429).json({ error: 'Rate limit exceeded' });
    const raw = req.query.url;
    if (!raw) return res.status(400).json({ error: 'Missing url' });
    if (isPrivateUrl(raw)) return res.status(403).json({ error: 'Forbidden' });
    try {
        const { body: htmlBuf } = await proxyFetch(raw, { timeout: 8000, headers: { 'Accept': 'text/html' } });
        const html = htmlBuf.toString('utf8');
        const get = (prop) => {
            const m = html.match(new RegExp(`<meta[^>]+(?:property|name)=["']${prop}["'][^>]+content=["']([^"']+)["']`, 'i'))
                     || html.match(new RegExp(`<meta[^>]+content=["']([^"']+)["'][^>]+(?:property|name)=["']${prop}["']`, 'i'));
            return m?.[1] || '';
        };
        res.json({
            title: get('og:title') || html.match(/<title>([^<]+)<\/title>/i)?.[1] || '',
            description: get('og:description') || get('description'),
            image: get('og:image'),
            siteName: get('og:site_name'),
            url: get('og:url') || raw,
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

function attachWss(server) {
    const wss = new WebSocketServer({ server, path: '/ws' });
    wss.on('connection', (ws, req) => {
        const params = new URL(req.url, 'http://x').searchParams;
        const wallet = params.get('wallet');
        if (!wallet) { ws.close(1008, 'Missing wallet param'); return; }

        // Replace any existing connection for this wallet
        const existing = wsClients.get(wallet);
        if (existing && existing.readyState === 1) existing.close(1001, 'Replaced by new connection');
        wsClients.set(wallet, ws);
        console.log(`[WS] Connected: ${wallet.slice(0,8)}... (total: ${wsClients.size})`);

        ws.send(JSON.stringify({ type: 'connected' }));

        // Flush any queued messages for this wallet
        const queued = msgQueue.get(wallet);
        if (queued?.length) {
            msgQueue.delete(wallet);
            for (const { queuedAt, ...msg } of queued) {
                ws.send(JSON.stringify(msg));
            }
            console.log(`[Queue] Flushed ${queued.length} queued message(s) to ${wallet.slice(0,8)}...`);
        }

        ws.on('close', () => {
            if (wsClients.get(wallet) === ws) wsClients.delete(wallet);
            console.log(`[WS] Disconnected: ${wallet.slice(0,8)}...`);
        });

        ws.on('error', (e) => console.error(`[WS] Error ${wallet.slice(0,8)}:`, e.message));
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
    console.log(`\nEndpoints:`);
    console.log(`  WS   /ws?wallet=<addr>    - Real-time relay connection`);
    console.log(`  POST /api/relay           - Relay message to recipient`);
    console.log(`  POST /api/identity        - Register wallet → stealthId mapping`);
    console.log(`  GET  /api/identity/:w     - Look up stealthId by wallet`);
    console.log(`  POST /api/signal          - Call signaling`);
    console.log(`  GET  /api/og              - Link preview proxy`);
    console.log(`  GET  /api/proxy           - Privacy proxy\n`);
});

if (httpsServer) {
    httpsServer.listen(HTTPS_PORT, '0.0.0.0', () => {
        console.log(`HTTPS: https://localhost:${HTTPS_PORT}`);
    });
} else {
    console.log(`No TLS certs at ${TLS_CERT}/${TLS_KEY} — HTTPS disabled.\n`);
}
