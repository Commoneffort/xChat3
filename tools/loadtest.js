#!/usr/bin/env node
/**
 * Kryptark / xChat PQ — Load Test Suite
 *
 * Tests:
 *   ws-throughput      Local relay: N clients, measure msgs/sec + latency
 *   registration-storm Concurrent identity registrations
 *   queue-flood        Fill offline queue → connect → measure flush
 *   federation         Cross-relay message routing latency
 *   http-baseline      Simple HTTP endpoint throughput (no WS)
 *
 * Usage:
 *   node tools/loadtest.js --test ws-throughput --relay https://193.34.212.186:9443 --clients 20 --messages 200
 *   node tools/loadtest.js --test registration-storm --relay https://193.34.212.186:9443 --count 50
 *   node tools/loadtest.js --test queue-flood --relay https://193.34.212.186:9443
 *   node tools/loadtest.js --test federation --relay https://193.34.212.186:9443 --relay2 https://kryptark.com --clients 5 --messages 20
 *   node tools/loadtest.js --test http-baseline --relay https://193.34.212.186:9443 --count 200
 */

import { webcrypto } from 'crypto';
import https from 'https';
import http from 'http';
import { WebSocket } from 'ws';
import { ed25519 } from '@noble/curves/ed25519';
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';
import { ml_kem768 } from '../node_modules/@noble/post-quantum/ml-kem.js';

// ── CLI args ────────────────────────────────────────────────────────────────
const args = {};
for (let i = 2; i < process.argv.length; i++) {
    if (process.argv[i].startsWith('--')) {
        args[process.argv[i].slice(2)] = process.argv[i + 1] ?? true;
        i++;
    }
}

const TEST     = args.test     || 'ws-throughput';
const RELAY    = (args.relay   || 'https://193.34.212.186:9443').replace(/\/$/, '');
const RELAY2   = (args.relay2  || '').replace(/\/$/, '');
const CLIENTS  = parseInt(args.clients  || '10', 10);
const MESSAGES = parseInt(args.messages || '50',  10);
const COUNT    = parseInt(args.count    || '50',  10);
const VERBOSE  = args.verbose === 'true' || args.verbose === true;

// Ignore self-signed TLS certs (relay uses self-signed)
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

// Prevent mysterious exit-255 from unhandled promise rejections — surface them clearly
process.on('unhandledRejection', (reason) => {
    console.error('\n[loadtest] Unhandled rejection:', reason);
    process.exit(1);
});

// ── Helpers ─────────────────────────────────────────────────────────────────

const b64enc = b => Buffer.from(b).toString('base64');
const b64dec = s => Buffer.from(s, 'base64');

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function b58encode(bytes) {
    let n = BigInt('0x' + Buffer.from(bytes).toString('hex'));
    let result = '';
    while (n > 0n) {
        result = BASE58_ALPHABET[Number(n % 58n)] + result;
        n /= 58n;
    }
    for (const b of bytes) { if (b !== 0) break; result = '1' + result; }
    return result;
}

function deriveContactId(signPrivKey) {
    const derived = hkdf(sha256, signPrivKey, new Uint8Array(0), 'xchat-contact-id-v1', 32);
    return b58encode(derived);
}

function generateIdentity() {
    const signPrivKey = ed25519.utils.randomPrivateKey();
    const signPubKey  = ed25519.getPublicKey(signPrivKey);
    const { publicKey: mlKemPubKey, secretKey: mlKemPrivKey } = ml_kem768.keygen();
    const contactId   = deriveContactId(signPrivKey);
    return { signPrivKey, signPubKey, mlKemPubKey, mlKemPrivKey, contactId };
}

async function apiPost(relay, path, body) {
    const url = new URL(path, relay);
    return new Promise((resolve, reject) => {
        const data = JSON.stringify(body);
        const mod  = url.protocol === 'https:' ? https : http;
        const req  = mod.request({
            hostname: url.hostname,
            port:     url.port || (url.protocol === 'https:' ? 443 : 80),
            path:     url.pathname + url.search,
            method:   'POST',
            headers:  { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data) },
            rejectUnauthorized: false,
            timeout: 10000,
        }, res => {
            const chunks = [];
            res.on('data', c => chunks.push(c));
            res.on('end', () => {
                try { resolve({ status: res.statusCode, body: JSON.parse(Buffer.concat(chunks).toString()) }); }
                catch { resolve({ status: res.statusCode, body: {} }); }
            });
        });
        req.on('error', reject);
        req.on('timeout', () => { req.destroy(); reject(new Error('timeout')); });
        req.write(data);
        req.end();
    });
}

async function apiGet(relay, path) {
    const url = new URL(path, relay);
    return new Promise((resolve, reject) => {
        const mod = url.protocol === 'https:' ? https : http;
        const req = mod.request({
            hostname: url.hostname,
            port:     url.port || (url.protocol === 'https:' ? 443 : 80),
            path:     url.pathname + url.search,
            method:   'GET',
            rejectUnauthorized: false,
            timeout: 10000,
        }, res => {
            const chunks = [];
            res.on('data', c => chunks.push(c));
            res.on('end', () => {
                try { resolve({ status: res.statusCode, body: JSON.parse(Buffer.concat(chunks).toString()) }); }
                catch { resolve({ status: res.statusCode, body: {} }); }
            });
        });
        req.on('error', reject);
        req.on('timeout', () => { req.destroy(); reject(new Error('timeout')); });
        req.end();
    });
}

async function registerIdentity(relay, identity, retries = 5) {
    const { contactId, mlKemPubKey, signPubKey, signPrivKey } = identity;
    const mlKemPubKeyB64 = b64enc(mlKemPubKey);
    const signPubKeyB64  = b64enc(signPubKey);
    const sigInput = Buffer.from(`${contactId}:${mlKemPubKeyB64}:${signPubKeyB64}`, 'utf8');
    const sig      = ed25519.sign(sigInput, signPrivKey);
    const body = {
        contactId,
        mlKemPubKey: mlKemPubKeyB64,
        signPubKey:  signPubKeyB64,
        sig:         b64enc(sig),
        relayDomain: relay.replace(/^https?:\/\//, ''),
    };
    for (let attempt = 0; attempt < retries; attempt++) {
        const r = await apiPost(relay, '/api/identity', body);
        if (r.status === 429) {
            const wait = (attempt + 1) * 15000;
            if (VERBOSE) console.log(`  [429] Rate limited on ${relay} — waiting ${wait/1000}s...`);
            else process.stdout.write(`  [429] Rate limited, waiting ${wait/1000}s...\r`);
            await new Promise(r => setTimeout(r, wait));
            continue;
        }
        return r;
    }
    return { status: 429, body: { error: 'Rate limit — max retries exceeded' } };
}

function connectWs(relay, identity) {
    return new Promise((resolve, reject) => {
        const wsUrl = relay.replace(/^https/, 'wss').replace(/^http/, 'ws')
                          + `/ws?contactId=${identity.contactId}`;
        const ws = new WebSocket(wsUrl, { rejectUnauthorized: false });
        let resolved = false;

        const timeout = setTimeout(() => {
            if (!resolved) { ws.terminate(); reject(new Error('WS connect timeout')); }
        }, 10000);

        ws.on('open', () => { /* wait for auth_challenge */ });

        ws.on('message', async raw => {
            try {
                const msg = JSON.parse(raw.toString());
                if (msg.type === 'auth_challenge') {
                    const nonce = b64dec(msg.nonce);
                    const sig   = ed25519.sign(nonce, identity.signPrivKey);
                    ws.send(JSON.stringify({ type: 'auth_response', sig: b64enc(sig) }));
                } else if (msg.type === 'auth_success') {
                    clearTimeout(timeout);
                    resolved = true;
                    resolve(ws);
                }
            } catch (e) { /* ignore */ }
        });

        ws.on('error', err => { if (!resolved) { clearTimeout(timeout); reject(err); } });
        ws.on('close', (code) => {
            if (!resolved) { clearTimeout(timeout); reject(new Error(`WS closed: ${code}`)); }
        });
    });
}

// ── Metrics helpers ──────────────────────────────────────────────────────────

function percentile(sorted, p) {
    const idx = Math.ceil((p / 100) * sorted.length) - 1;
    return sorted[Math.max(0, idx)];
}

function printMetrics(label, latencies, errors, durationMs) {
    const sorted = [...latencies].sort((a, b) => a - b);
    const total  = latencies.length + errors;
    const tps    = latencies.length / (durationMs / 1000);
    console.log(`\n── ${label} ─────────────────────────────────`);
    console.log(`  Total:     ${total} (${latencies.length} ok, ${errors} errors)`);
    console.log(`  Throughput:${tps.toFixed(1)} ops/sec  (over ${(durationMs/1000).toFixed(1)}s)`);
    if (sorted.length) {
        console.log(`  Latency:   p50=${percentile(sorted,50)}ms  p95=${percentile(sorted,95)}ms  p99=${percentile(sorted,99)}ms  max=${sorted[sorted.length-1]}ms`);
    }
}

// ── Test: HTTP baseline ──────────────────────────────────────────────────────

async function testHttpBaseline() {
    console.log(`\n[http-baseline] ${COUNT} requests to ${RELAY}/api/relay/info`);
    const latencies = [], errors = [];
    const start = Date.now();
    const batch = 20; // concurrency

    for (let i = 0; i < COUNT; i += batch) {
        const chunk = Math.min(batch, COUNT - i);
        await Promise.all(Array.from({ length: chunk }, async () => {
            const t = Date.now();
            try {
                const r = await apiGet(RELAY, '/api/relay/info');
                if (r.status === 200) latencies.push(Date.now() - t);
                else errors.push(r.status);
            } catch { errors.push('err'); }
        }));
    }

    printMetrics('HTTP /api/relay/info', latencies, errors.length, Date.now() - start);
}

// ── Test: Registration storm ─────────────────────────────────────────────────

async function testRegistrationStorm() {
    console.log(`\n[registration-storm] ${COUNT} concurrent identity registrations on ${RELAY}`);
    console.log('  Generating identities (ML-KEM-768 keygen)...');
    const identities = Array.from({ length: COUNT }, generateIdentity);
    console.log(`  Done. Starting concurrent registrations...`);

    const latencies = [], errors = [];
    const start = Date.now();

    await Promise.all(identities.map(async id => {
        const t = Date.now();
        try {
            const r = await registerIdentity(RELAY, id);
            if (r.status === 200 || r.status === 201) latencies.push(Date.now() - t);
            else { errors.push(r.status); if (VERBOSE) console.log('  Error:', r.body); }
        } catch (e) { errors.push(e.message); }
    }));

    printMetrics('Identity Registration', latencies, errors.length, Date.now() - start);
}

// ── Test: WS throughput ──────────────────────────────────────────────────────

async function testWsThroughput() {
    console.log(`\n[ws-throughput] ${CLIENTS} clients × ${MESSAGES} messages on ${RELAY}`);

    // 1. Generate and register all identities
    console.log('  Generating identities...');
    const identities = Array.from({ length: CLIENTS }, generateIdentity);

    console.log('  Registering on relay...');
    const regResults = await Promise.all(identities.map(id => registerIdentity(RELAY, id)));
    const regFailed = regResults.filter(r => r.status !== 200 && r.status !== 201);
    if (regFailed.length) console.warn(`  WARNING: ${regFailed.length} registrations failed:`, regFailed.map(r => r.body?.error || r.status));

    // 2. Connect all WS clients
    console.log('  Connecting WebSockets...');
    const wsClients = [];
    const connStart = Date.now();
    const connResults = await Promise.allSettled(identities.map(id => connectWs(RELAY, id)));
    const connFailed  = connResults.filter(r => r.status === 'rejected').length;
    console.log(`  Connected: ${connResults.length - connFailed}/${CLIENTS} in ${Date.now() - connStart}ms${connFailed ? ` (${connFailed} failed)` : ''}`);

    for (let i = 0; i < connResults.length; i++) {
        if (connResults[i].status === 'fulfilled') wsClients.push({ ws: connResults[i].value, id: identities[i] });
    }

    if (wsClients.length < 2) { console.error('  Not enough connected clients to test. Aborting.'); return; }

    // 3. Pair up senders and receivers
    // Even-indexed clients send, odd-indexed receive (or last one loops back to first)
    const pendingDeliveries = new Map(); // msgId → { sentAt, resolve }
    let deliveryCount = 0, deliveryErrors = 0;
    const deliveryLatencies = [];

    // Set up receivers
    for (let i = 1; i < wsClients.length; i++) {
        wsClients[i].ws.on('message', raw => {
            try {
                const msg = JSON.parse(raw.toString());
                if (msg._loadtest_id && pendingDeliveries.has(msg._loadtest_id)) {
                    const { sentAt, resolve } = pendingDeliveries.get(msg._loadtest_id);
                    pendingDeliveries.delete(msg._loadtest_id);
                    deliveryLatencies.push(Date.now() - sentAt);
                    deliveryCount++;
                    resolve();
                }
            } catch { /* skip auth messages */ }
        });
    }

    // 4. Send messages
    console.log(`  Sending ${MESSAGES} messages per sender...`);
    const sendStart = Date.now();
    const totalMessages = Math.min(wsClients.length - 1, 8) * MESSAGES; // cap at 8 senders
    const sendPromises = [];

    for (let si = 0; si < Math.min(wsClients.length - 1, 8); si++) {
        const sender   = wsClients[si];
        const receiver = wsClients[(si + 1) % wsClients.length];

        for (let m = 0; m < MESSAGES; m++) {
            const msgId = `${si}-${m}-${Date.now()}`;
            const deliveryPromise = new Promise(resolve => {
                pendingDeliveries.set(msgId, { sentAt: Date.now(), resolve });
            });

            const t = Date.now();
            sendPromises.push(
                apiPost(RELAY, '/api/relay', {
                    to:           receiver.id.contactId,
                    type:         'pq_message',
                    _loadtest_id: msgId,
                    blob:         b64enc(Buffer.alloc(256, m)), // fake 256-byte encrypted blob
                }).then(r => {
                    if (r.status !== 200) {
                        deliveryErrors++;
                        pendingDeliveries.delete(msgId);
                    }
                }).catch(() => { deliveryErrors++; pendingDeliveries.delete(msgId); })
            );

            // Wait for delivery or timeout per message
            sendPromises.push(
                Promise.race([
                    deliveryPromise,
                    new Promise(r => setTimeout(r, 10000)), // 10s timeout per message
                ])
            );
        }
    }

    await Promise.all(sendPromises);

    // Wait a bit for any in-flight messages
    await new Promise(r => setTimeout(r, 1000));

    const totalDuration = Date.now() - sendStart;
    const undelivered   = pendingDeliveries.size;

    printMetrics(`WS Message Delivery (${wsClients.length} clients)`, deliveryLatencies, deliveryErrors + undelivered, totalDuration);
    console.log(`  Sent: ${totalMessages}  Delivered: ${deliveryCount}  Undelivered: ${undelivered}`);
    if (deliveryLatencies.length) {
        const avg = deliveryLatencies.reduce((a, b) => a + b, 0) / deliveryLatencies.length;
        console.log(`  Avg latency: ${avg.toFixed(1)}ms`);
    }

    // Cleanup
    for (const { ws } of wsClients) ws.terminate();
}

// ── Test: Queue flood + flush ─────────────────────────────────────────────────

async function testQueueFlood() {
    const QUEUE_FILL = 200; // MSG_QUEUE_MAX
    console.log(`\n[queue-flood] Fill offline queue (${QUEUE_FILL} messages) then flush on connect`);

    const sender   = generateIdentity();
    const receiver = generateIdentity();

    console.log('  Registering sender and receiver...');
    await Promise.all([
        registerIdentity(RELAY, sender),
        registerIdentity(RELAY, receiver),
    ]);

    // Send QUEUE_FILL messages to offline receiver
    console.log(`  Sending ${QUEUE_FILL} messages to offline receiver...`);
    const queueStart = Date.now();
    const results = await Promise.all(
        Array.from({ length: QUEUE_FILL }, (_, i) =>
            apiPost(RELAY, '/api/relay', {
                to:   receiver.contactId,
                type: 'pq_message',
                seq:  i,
                blob: b64enc(Buffer.alloc(128, i % 256)),
            })
        )
    );
    const queued   = results.filter(r => r.body?.queued).length;
    const queueMs  = Date.now() - queueStart;
    console.log(`  Queued: ${queued}/${QUEUE_FILL} in ${queueMs}ms (${(QUEUE_FILL/(queueMs/1000)).toFixed(0)} enqueues/sec)`);

    // Send one more — should be dropped (queue full)
    const overflowResult = await apiPost(RELAY, '/api/relay', {
        to: receiver.contactId, type: 'pq_message', seq: QUEUE_FILL,
        blob: b64enc(Buffer.alloc(128, 0)),
    });
    console.log(`  Message #${QUEUE_FILL+1} (overflow): ok=${overflowResult.body?.ok} queued=${overflowResult.body?.queued}`);

    // Now connect receiver and measure flush
    console.log('  Connecting receiver — measuring queue flush...');
    let flushed = 0;
    const flushStart = Date.now();

    await new Promise((resolve, reject) => {
        const wsUrl = RELAY.replace(/^https/, 'wss').replace(/^http/, 'ws')
                         + `/ws?contactId=${receiver.contactId}`;
        const ws = new WebSocket(wsUrl, { rejectUnauthorized: false });
        let authed = false;
        const timeout = setTimeout(() => { ws.terminate(); resolve(); }, 8000);

        ws.on('message', async raw => {
            try {
                const msg = JSON.parse(raw.toString());
                if (msg.type === 'auth_challenge') {
                    const sig = ed25519.sign(b64dec(msg.nonce), receiver.signPrivKey);
                    ws.send(JSON.stringify({ type: 'auth_response', sig: b64enc(sig) }));
                } else if (msg.type === 'auth_success') {
                    authed = true;
                    // Start counting from now
                } else if (authed && msg.type === 'pq_message') {
                    flushed++;
                    if (flushed >= queued) { clearTimeout(timeout); ws.terminate(); resolve(); }
                }
            } catch { /* skip */ }
        });
        ws.on('error', reject);
    });

    const flushMs = Date.now() - flushStart;
    console.log(`\n── Queue Flush ────────────────────────────────`);
    console.log(`  Queued:  ${queued} messages`);
    console.log(`  Flushed: ${flushed} messages in ${flushMs}ms`);
    console.log(`  Rate:    ${(flushed/(flushMs/1000)).toFixed(0)} msgs/sec flush speed`);
}

// ── Test: Federation routing ──────────────────────────────────────────────────

async function testFederation() {
    if (!RELAY2) {
        console.error('[federation] --relay2 is required for federation test');
        process.exit(1);
    }

    console.log(`\n[federation] ${CLIENTS} pairs across ${RELAY} ↔ ${RELAY2}, ${MESSAGES} messages each`);

    // Create pairs: sender on relay1, receiver on relay2
    console.log('  Generating identities...');
    const senders   = Array.from({ length: CLIENTS }, generateIdentity);
    const receivers = Array.from({ length: CLIENTS }, generateIdentity);

    console.log('  Registering on respective relays (sequential to avoid rate limits)...');
    for (const id of senders)   { const r = await registerIdentity(RELAY,  id); if (r.status !== 200 && r.status !== 201) console.warn(`  WARNING: sender reg failed: ${r.body?.error || r.status}`); }
    for (const id of receivers) { const r = await registerIdentity(RELAY2, id); if (r.status !== 200 && r.status !== 201) console.warn(`  WARNING: receiver reg failed: ${r.body?.error || r.status}`); }

    console.log('  Connecting receivers to relay2...');
    const receiverWs = await Promise.all(receivers.map(id => connectWs(RELAY2, id)));
    console.log(`  Connected ${receiverWs.length} receivers`);

    const deliveryLatencies = [];
    const pendingDeliveries = new Map();
    let errors = 0;

    receiverWs.forEach((ws, i) => {
        ws.on('message', raw => {
            try {
                const msg = JSON.parse(raw.toString());
                if (msg._fed_id && pendingDeliveries.has(msg._fed_id)) {
                    const { sentAt, resolve } = pendingDeliveries.get(msg._fed_id);
                    pendingDeliveries.delete(msg._fed_id);
                    deliveryLatencies.push(Date.now() - sentAt);
                    resolve();
                }
            } catch { /* skip */ }
        });
        ws.on('error', err => { if (VERBOSE) console.warn(`  [WS] receiver ${i} error: ${err.message}`); });
        ws.on('close', code => { if (VERBOSE) console.warn(`  [WS] receiver ${i} closed: ${code}`); });
    });

    console.log(`  Sending ${MESSAGES} messages per pair cross-relay...`);
    const start = Date.now();

    for (let m = 0; m < MESSAGES; m++) {
        await Promise.all(senders.map(async (sender, i) => {
            const receiver = receivers[i];
            const fedId    = `fed-${i}-${m}`;
            const delivered = new Promise(r => pendingDeliveries.set(fedId, { sentAt: Date.now(), resolve: r }));

            await apiPost(RELAY, '/api/relay', {
                to:      receiver.contactId,
                type:    'pq_message',
                _fed_id: fedId,
                blob:    b64enc(Buffer.alloc(256, m % 256)),
                toRelay: RELAY2.replace(/^https?:\/\//, ''),
            }).catch(() => { errors++; pendingDeliveries.delete(fedId); });

            await Promise.race([delivered, new Promise(r => setTimeout(r, 30000))]);
        }));
        if (VERBOSE && m % 10 === 0) process.stdout.write(`  msg ${m}/${MESSAGES}\r`);
    }

    await new Promise(r => setTimeout(r, 2000));
    const duration = Date.now() - start;

    printMetrics(`Federation ${RELAY.split('//')[1]} → ${RELAY2.split('//')[1]}`, deliveryLatencies, errors + pendingDeliveries.size, duration);

    // Compare local vs cross-relay
    console.log(`  Delivered: ${deliveryLatencies.length}/${CLIENTS * MESSAGES}`);
    if (deliveryLatencies.length) {
        const avg = deliveryLatencies.reduce((a, b) => a + b, 0) / deliveryLatencies.length;
        console.log(`  Avg federation latency: ${avg.toFixed(1)}ms`);
        console.log(`  (compare to local WS delivery which is typically 1-5ms on same server)`);
    }

    receiverWs.forEach(ws => ws.terminate());
}

// ── Runner ───────────────────────────────────────────────────────────────────

console.log(`\nKryptark Load Test — ${TEST.toUpperCase()}`);
console.log(`Relay: ${RELAY}${RELAY2 ? ' ↔ ' + RELAY2 : ''}`);
console.log(`Node.js ${process.version}\n`);

const tests = {
    'http-baseline':     testHttpBaseline,
    'registration-storm': testRegistrationStorm,
    'ws-throughput':     testWsThroughput,
    'queue-flood':       testQueueFlood,
    'federation':        testFederation,
};

if (!tests[TEST]) {
    console.error(`Unknown test: ${TEST}`);
    console.error(`Available: ${Object.keys(tests).join(', ')}`);
    process.exit(1);
}

tests[TEST]().then(() => {
    console.log('\nDone.');
    process.exit(0);
}).catch(e => {
    console.error('\nFatal:', e.message);
    process.exit(1);
});
