#!/usr/bin/env node
/**
 * xchat-agent.mjs — Headless xChat client for Theo's wallet
 * Mirrors xchat.js crypto exactly: ed25519 sign → HKDF → x25519 → AES-GCM
 *
 * Usage:
 *   node xchat-agent.mjs register          # Register/re-register x25519 pubkey
 *   node xchat-agent.mjs messages          # Fetch & decrypt pending messages
 *   node xchat-agent.mjs send <addr> <msg> # Send encrypted message
 *   node xchat-agent.mjs listen            # SSE listener (prints decrypted msgs)
 */

import { readFileSync } from 'fs';
import { x25519, ed25519 } from '@noble/curves/ed25519';
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';
import { gcm } from '@noble/ciphers/aes';
import { randomBytes } from '@noble/ciphers/webcrypto';

const DOMAIN_SEPARATOR = 'x1-msg-v1';
const XCHAT_BASE = 'https://staging-vero.x1.xyz/xchat3';
const WALLET_PATH = '/home/jack/xchat3/stanley-wallet.json';

// ─── base58 ────────────────────────────────────────────────────────────────
const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const ALPHA_MAP = Object.fromEntries([...ALPHABET].map((c, i) => [c, BigInt(i)]));

function base58Encode(bytes) {
    let n = BigInt('0x' + Buffer.from(bytes).toString('hex') || '0');
    let str = '';
    while (n > 0n) { str = ALPHABET[Number(n % 58n)] + str; n /= 58n; }
    for (const b of bytes) { if (b !== 0) break; str = '1' + str; }
    return str;
}

function base58Decode(str) {
    let n = 0n;
    for (const c of str) {
        const v = ALPHA_MAP[c];
        if (v === undefined) throw new Error(`Invalid base58 char: ${c}`);
        n = n * 58n + v;
    }
    const hex = n.toString(16).padStart(2, '0');
    const bytes = Buffer.from(hex.length % 2 ? '0' + hex : hex, 'hex');
    const leading = [...str].filter(c => c === '1').length;
    return new Uint8Array([...new Uint8Array(leading), ...bytes]);
}

// ─── Load wallet ───────────────────────────────────────────────────────────
const walletData = JSON.parse(readFileSync(WALLET_PATH));
const secretKeyBytes = new Uint8Array(walletData); // 64 bytes
const seed = secretKeyBytes.slice(0, 32);
const MY_ADDRESS = base58Encode(secretKeyBytes.slice(32));

function signMessage(messageText) {
    // Solana wallet message prefix (matches verifySolanaSignature on server)
    const rawBytes = new TextEncoder().encode(messageText);
    const prefix = new TextEncoder().encode('Solana Signed Message:
');
    const lenBytes = new TextEncoder().encode(String(rawBytes.length));
    const prefixed = new Uint8Array(prefix.length + lenBytes.length + rawBytes.length);
    prefixed.set(prefix, 0);
    prefixed.set(lenBytes, prefix.length);
    prefixed.set(rawBytes, prefix.length + lenBytes.length);
    return ed25519.sign(prefixed, seed);
}

// ─── Derive x25519 keypair from signature ──────────────────────────────────
function deriveX25519KeyPair(signature) {
    const privateKey = hkdf(sha256, signature, new Uint8Array(0),
        new TextEncoder().encode(DOMAIN_SEPARATOR + '-x25519'), 32);
    const publicKey = x25519.getPublicKey(privateKey);
    return { privateKey, publicKey };
}

function computeSharedSecret(ourPrivateKey, theirPublicKey) {
    const shared = x25519.getSharedSecret(ourPrivateKey, theirPublicKey);
    return hkdf(sha256, shared, new Uint8Array(0),
        new TextEncoder().encode(DOMAIN_SEPARATOR + '-session'), 32);
}

function encryptMsg(key, plaintext) {
    const nonce = randomBytes(12);
    const cipher = gcm(key, nonce);
    const ciphertext = cipher.encrypt(new TextEncoder().encode(plaintext));
    return { nonce, ciphertext };
}

function decryptMsg(key, nonce, ciphertext) {
    const cipher = gcm(key, nonce);
    const plaintext = cipher.decrypt(ciphertext);
    return new TextDecoder().decode(plaintext);
}

// ─── API helpers ───────────────────────────────────────────────────────────
async function apiGet(path) {
    const r = await fetch(`${XCHAT_BASE}${path}`);
    if (!r.ok) throw new Error(`GET ${path} → ${r.status}`);
    return r.json();
}

async function apiPost(path, body) {
    const r = await fetch(`${XCHAT_BASE}${path}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
    });
    if (!r.ok) {
        const t = await r.text();
        throw new Error(`POST ${path} → ${r.status}: ${t}`);
    }
    return r.json().catch(() => ({}));
}

async function getTheirX25519Key(address) {
    const data = await apiGet(`/api/keys/${address}`);
    if (!data.x25519PublicKey) throw new Error(`No x25519 key for ${address}`);
    return base58Decode(data.x25519PublicKey);
}

// ─── Commands ──────────────────────────────────────────────────────────────

async function cmdRegister() {
    // Derive x25519 keypair
    const regMsg = `X1 Messaging: Register encryption key placeholder`;
    // First derive a temp pubkey to use in the actual message (self-referential)
    // We'll do two-pass: sign a dummy, derive pubkey, sign real message
    const tempSig = signMessage('x1-msg-v1-init');
    const { publicKey: tempPub } = deriveX25519KeyPair(tempSig);
    const pubB58 = base58Encode(tempPub);

    const realMsg = `X1 Messaging: Register encryption key ${pubB58}`;
    const signature = signMessage(realMsg);
    const { privateKey, publicKey } = deriveX25519KeyPair(signature);
    const finalPubB58 = base58Encode(publicKey);

    // Sign again with the correct pubkey in message
    const finalMsg = `X1 Messaging: Register encryption key ${finalPubB58}`;
    const finalSig = signMessage(finalMsg);
    const { privateKey: finalPriv, publicKey: finalPub } = deriveX25519KeyPair(finalSig);
    const finalPubB58_2 = base58Encode(finalPub);

    console.log('My address:', MY_ADDRESS);
    console.log('x25519 pubkey:', finalPubB58_2);

    const result = await apiPost('/api/keys', {
        address: MY_ADDRESS,
        x25519PublicKey: finalPubB58_2,
        signature: base58Encode(finalSig),
        reuseSign: false,
    });
    console.log('Registration result:', result);

    // Save the private key for decryption
    const stateFile = '/tmp/xchat-agent-state.json';
    const { writeFileSync } = await import('fs');
    writeFileSync(stateFile, JSON.stringify({
        address: MY_ADDRESS,
        x25519PrivKey: Buffer.from(finalPriv).toString('hex'),
        x25519PubKey: finalPubB58_2,
        regMsg: finalMsg,
    }));
    console.log(`State saved to ${stateFile}`);
}

async function loadState() {
    const { readFileSync } = await import('fs');
    try {
        return JSON.parse(readFileSync('/tmp/xchat-agent-state.json'));
    } catch {
        // Derive from scratch using the registration message pattern
        // We need the exact same signature the server has stored
        // Check what pubkey is registered
        const data = await apiGet(`/api/keys/${MY_ADDRESS}`);
        const regPubB58 = data.x25519PublicKey;
        if (!regPubB58) throw new Error('Not registered. Run: node xchat-agent.mjs register');

        // Try to find the right sig by trying the pattern
        const testMsg = `X1 Messaging: Register encryption key ${regPubB58}`;
        const testSig = signMessage(testMsg);
        const { privateKey, publicKey } = deriveX25519KeyPair(testSig);
        const derivedPub = base58Encode(publicKey);

        if (derivedPub === regPubB58) {
            console.log('✓ Derived matching x25519 key from stored registration');
            return { address: MY_ADDRESS, x25519PrivKey: Buffer.from(privateKey).toString('hex'), x25519PubKey: regPubB58 };
        }

        throw new Error(`Key mismatch. Registered: ${regPubB58}, Derived: ${derivedPub}. Run register first.`);
    }
}

async function cmdMessages() {
    const state = await loadState();
    const myPriv = new Uint8Array(Buffer.from(state.x25519PrivKey, 'hex'));

    const data = await apiGet(`/api/messages/${MY_ADDRESS}?since=0`);
    if (!data.messages || data.messages.length === 0) {
        console.log('No messages.');
        return;
    }

    for (const msg of data.messages) {
        try {
            const contactAddr = msg.from === MY_ADDRESS ? msg.to : msg.from;
            const theirPub = await getTheirX25519Key(contactAddr);
            const sessionKey = computeSharedSecret(myPriv, theirPub);
            const nonce = base58Decode(msg.nonce);
            const ciphertext = base58Decode(msg.ciphertext);
            const plaintext = decryptMsg(sessionKey, nonce, ciphertext);
            const dir = msg.from === MY_ADDRESS ? '→' : '←';
            const time = new Date(msg.timestamp).toLocaleString();
            console.log(`[${time}] ${dir} ${contactAddr.slice(0,8)}...: ${plaintext}`);
        } catch (e) {
            console.log(`[DECRYPT FAIL] msg ${msg.id}: ${e.message}`);
        }
    }
}

async function cmdSend(toAddress, messageText) {
    const state = await loadState();
    const myPriv = new Uint8Array(Buffer.from(state.x25519PrivKey, 'hex'));
    const theirPub = await getTheirX25519Key(toAddress);
    const sessionKey = computeSharedSecret(myPriv, theirPub);
    const { nonce, ciphertext } = encryptMsg(sessionKey, messageText);

    await apiPost('/api/messages', {
        from: MY_ADDRESS,
        to: toAddress,
        nonce: base58Encode(nonce),
        ciphertext: base58Encode(ciphertext),
        signature: base58Encode(signMessage(`X1 Messaging: Send to ${toAddress}`)),
    });
    console.log(`✓ Sent to ${toAddress.slice(0,8)}...`);
}

// ─── Main ──────────────────────────────────────────────────────────────────
const [,, cmd, ...args] = process.argv;

switch (cmd) {
    case 'register': await cmdRegister(); break;
    case 'messages': await cmdMessages(); break;
    case 'send': await cmdSend(args[0], args.slice(1).join(' ')); break;
    default:
        console.log(`Usage: node xchat-agent.mjs <register|messages|send <addr> <msg>>`);
        console.log(`My address: ${MY_ADDRESS}`);
}
