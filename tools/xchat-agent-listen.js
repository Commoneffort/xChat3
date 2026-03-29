#!/usr/bin/env node
/**
 * xchat-agent-listen.js — Persistent WebSocket listener for xchat agents.
 *
 * Connects to a relay, completes Ed25519 challenge-response auth, and
 * prints incoming messages. Works with any contactId + signPrivKey.
 *
 * Usage:
 *   node xchat-agent-listen.js --identity <file.json> [--relay wss://kryptark.com]
 *
 * Identity file format (JSON):
 *   {
 *     "contactId":    "<base58 contactId>",
 *     "signPrivKey":  "<base64-encoded 32-byte Ed25519 seed>",
 *     "relayUrl":     "wss://kryptark.com"   // optional, overridden by --relay
 *   }
 *
 * How to get your identity file:
 *   Option A — Export from browser after logging in to xchat:
 *     Run in browser console:
 *       const id = JSON.parse(sessionStorage.getItem('xchat-pq-identity'));
 *       const out = { contactId: id.contactIdB58, signPrivKey: btoa(String.fromCharCode(...id.signPrivKey)), relayUrl: 'wss://kryptark.com' };
 *       console.log(JSON.stringify(out));
 *
 *   Option B — Generate a fresh standalone agent identity (no wallet needed):
 *     node xchat-agent-listen.js --keygen --relay wss://kryptark.com
 *     (registers the new identity on the relay and saves agent-identity.json)
 */

import { ed25519 } from '@noble/curves/ed25519';
import { hkdf }    from '@noble/hashes/hkdf';
import { sha256 }  from '@noble/hashes/sha256';
import WebSocket   from 'ws';
import { readFileSync, writeFileSync, existsSync } from 'fs';
import { randomBytes } from 'crypto';
import https from 'https';

// ── CLI args ──────────────────────────────────────────────────────────────────
const args    = process.argv.slice(2);
const getArg  = (f) => { const i = args.indexOf(f); return i !== -1 ? args[i + 1] : null; };
const hasFlag = (f) => args.includes(f);

const identityFile = getArg('--identity') || 'data/agent-identity.json';
const relayArg     = getArg('--relay');
const doKeygen     = hasFlag('--keygen');
const verbose      = hasFlag('--verbose');

// ── Helpers ───────────────────────────────────────────────────────────────────
function b64enc(buf) { return Buffer.from(buf).toString('base64'); }
function b64dec(s)   { return new Uint8Array(Buffer.from(s, 'base64')); }

const B58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function b58enc(bytes) {
    let n = BigInt('0x' + Buffer.from(bytes).toString('hex'));
    let out = '';
    while (n > 0n) { out = B58_ALPHABET[Number(n % 58n)] + out; n /= 58n; }
    for (const b of bytes) { if (b !== 0) break; out = '1' + out; }
    return out;
}
function b58dec(s) {
    let n = 0n;
    for (const c of s) {
        const idx = B58_ALPHABET.indexOf(c);
        if (idx < 0) throw new Error(`Invalid base58 char: ${c}`);
        n = n * 58n + BigInt(idx);
    }
    const hex = n.toString(16).padStart(64, '0');
    return new Uint8Array(Buffer.from(hex, 'hex'));
}

// ── Key generation ────────────────────────────────────────────────────────────
async function keygen(relayUrl) {
    console.log('[Keygen] Generating fresh agent identity...');
    const seed         = randomBytes(32);
    const signPrivKey  = new Uint8Array(seed);
    const signPubKey   = ed25519.getPublicKey(signPrivKey);

    // contactId = HKDF(signPrivKey, empty, 'xchat-contact-id-v1', 32) → base58
    const contactIdBytes = hkdf(sha256, signPrivKey, new Uint8Array(0),
        new TextEncoder().encode('xchat-contact-id-v1'), 32);
    const contactId = b58enc(contactIdBytes);

    // mlKem placeholder — agent identity without ML-KEM keys cannot receive encrypted payloads
    // but can authenticate and receive plaintext/metadata frames.
    console.log('[Keygen] contactId:', contactId);
    console.log('[Keygen] signPubKey (base64):', b64enc(signPubKey));

    // Register on relay
    const wsBase  = relayUrl || 'wss://kryptark.com';
    const apiBase = wsBase.replace(/^wss?:\/\//, 'https://').replace(/\/ws.*$/, '');
    const regMsg  = Buffer.from(`${contactId}:${b64enc(new Uint8Array(1568))}:${b64enc(signPubKey)}`);
    const regSig  = ed25519.sign(regMsg, signPrivKey);

    try {
        const body = JSON.stringify({
            contactId,
            mlKemPubKey: b64enc(new Uint8Array(1568)),
            signPubKey:  b64enc(signPubKey),
            sig:         b64enc(regSig),
            relayDomain: wsBase.replace(/^wss?:\/\//, '').replace(/\/.*$/, ''),
        });
        const url = new URL(`${apiBase}/api/identity`);
        const res = await fetch(url.href, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body,
        }).catch(() => null);
        if (res?.ok) {
            console.log('[Keygen] ✓ Registered on', apiBase);
        } else {
            console.warn('[Keygen] Registration response:', res?.status, '— may need REQUIRE_ONCHAIN_REGISTRATION=false on relay');
        }
    } catch (e) {
        console.warn('[Keygen] Registration error:', e.message);
    }

    const out = { contactId, signPrivKey: b64enc(signPrivKey), relayUrl: wsBase };
    writeFileSync(identityFile, JSON.stringify(out, null, 2));
    console.log(`[Keygen] Identity saved to ${identityFile}`);
    return out;
}

// ── Load or generate identity ─────────────────────────────────────────────────
let identity;
if (doKeygen) {
    identity = await keygen(relayArg);
} else {
    if (!existsSync(identityFile)) {
        console.error(`Identity file not found: ${identityFile}`);
        console.error('');
        console.error('To create a new agent identity:');
        console.error('  node xchat-agent-listen.js --keygen --relay wss://kryptark.com');
        console.error('');
        console.error('To export your existing xchat identity from the browser, run in browser console:');
        console.error("  const id = JSON.parse(sessionStorage.getItem('xchat-pq-identity'));");
        console.error("  const out = { contactId: id.contactIdB58, signPrivKey: btoa(String.fromCharCode(...id.signPrivKey)), relayUrl: 'wss://kryptark.com' };");
        console.error('  console.log(JSON.stringify(out));');
        process.exit(1);
    }
    try {
        identity = JSON.parse(readFileSync(identityFile, 'utf8'));
    } catch (e) {
        console.error(`Cannot parse identity file ${identityFile}:`, e.message);
        process.exit(1);
    }
}

const { contactId, signPrivKey: signPrivKeyB64, relayUrl: identityRelayUrl } = identity;
if (!contactId || !signPrivKeyB64) {
    console.error('Identity file must contain contactId and signPrivKey');
    process.exit(1);
}

const signPrivKey = b64dec(signPrivKeyB64);
if (signPrivKey.length !== 32) {
    console.error(`signPrivKey must be 32 bytes (got ${signPrivKey.length}). Store the 32-byte seed, not the expanded key.`);
    process.exit(1);
}

// ── Build WS URL ──────────────────────────────────────────────────────────────
let relayBase = relayArg || identityRelayUrl || 'wss://kryptark.com';
relayBase = relayBase
    .replace(/^https:\/\//, 'wss://')
    .replace(/^http:\/\//, 'ws://')
    .replace(/\/ws(\?.*)?$/, '');   // strip any existing /ws path
const wsUrl = `${relayBase}/ws?contactId=${encodeURIComponent(contactId)}`;

// ── Connect ───────────────────────────────────────────────────────────────────
console.log(`[Listen] contactId : ${contactId}`);
console.log(`[Listen] relay     : ${relayBase}`);
console.log('');

let reconnectDelay = 2000;

function connect() {
    const ws = new WebSocket(wsUrl, {
        rejectUnauthorized: false,  // allow self-signed certs on dev relays
    });

    ws.on('open', () => {
        reconnectDelay = 2000;
        if (verbose) console.log('[Listen] WS open — waiting for auth challenge...');
    });

    ws.on('message', (data) => {
        let msg;
        try { msg = JSON.parse(data.toString()); } catch {
            console.log('[Listen] (raw)', data.toString());
            return;
        }

        if (msg.type === 'auth_challenge') {
            const nonce = b64dec(msg.nonce);
            const sig   = ed25519.sign(nonce, signPrivKey);
            ws.send(JSON.stringify({ type: 'auth_response', sig: b64enc(sig) }));
            if (verbose) console.log('[Listen] Sent auth_response');
            return;
        }

        if (msg.type === 'auth_success') {
            console.log('[Listen] ✓ Authenticated — inbox flushed, listening...\n');
            return;
        }

        if (msg.type === 'pq_message') {
            const ts   = msg.payload?.timestamp
                ? new Date(msg.payload.timestamp).toISOString()
                : new Date().toISOString();
            const from = msg.payload?.from || msg.from || '(unknown)';
            const matchTag = msg.matchTag ? ` tag:${msg.matchTag.slice(0,8)}` : '';

            console.log(`─── Message ${ts}${matchTag}`);
            console.log(`    from: ${from}`);
            if (msg.payload?.type) console.log(`    type: ${msg.payload.type}`);
            if (verbose) {
                console.log(`    kemCt (first 32B): ${(msg.kemCt || '').slice(0, 44)}...`);
                console.log(`    ct length: ${msg.ct?.length ?? 'n/a'}`);
            }
            console.log('    (payload encrypted — needs mlKemSecretKey to decrypt)');
            console.log('');
            return;
        }

        if (msg.type === 'typing') {
            if (verbose) console.log(`[typing] from ${(msg.from || '').slice(0, 8)}`);
            return;
        }

        if (msg.type === 'read_receipt') {
            if (verbose) console.log(`[read_receipt] msgId ${msg.msgId}`);
            return;
        }

        // Print anything else verbatim
        console.log('[Listen]', JSON.stringify(msg));
    });

    ws.on('close', (code, reason) => {
        const r = reason?.toString() || '';
        if (code === 1008 && r.includes('Unknown contactId')) {
            console.error('[Listen] ✗ Contact not registered on this relay. Register first:');
            console.error(`  curl -sk ${relayBase.replace('wss', 'https')}/api/identity -X POST \\`);
            console.error(`    -H 'Content-Type: application/json' \\`);
            console.error(`    -d '{ "contactId": "...", "mlKemPubKey": "...", "signPubKey": "...", "sig": "..." }'`);
            process.exit(1);
        }
        if (code === 1008 && r.includes('Auth')) {
            console.error('[Listen] ✗ Auth failed — signPrivKey does not match registered signPubKey');
            process.exit(1);
        }
        console.log(`[Listen] Connection closed (${code} ${r}) — reconnecting in ${reconnectDelay / 1000}s...`);
        setTimeout(connect, reconnectDelay);
        reconnectDelay = Math.min(reconnectDelay * 2, 30000);
    });

    ws.on('error', (e) => {
        if (verbose) console.error('[Listen] WS error:', e.message);
    });

    // Keep-alive ping every 25s (server idle timeout is typically 60s)
    const pingInterval = setInterval(() => {
        if (ws.readyState === WebSocket.OPEN) ws.ping();
    }, 25000);

    ws.on('close', () => clearInterval(pingInterval));
}

connect();

process.on('SIGINT', () => {
    console.log('\n[Listen] Shutting down.');
    process.exit(0);
});
