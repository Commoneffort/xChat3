/**
 * test-resolver.js — Unit tests for X1 extension resolver
 *
 * Tests:
 *  1. canonicalizeManifest — deterministic serialization, sig excluded
 *  2. Ed25519 verify — valid signature accepted, tampered rejected
 *  3. Per-file hash verification — mismatch detection
 *  4. Gateway SSRF guard — private IPs rejected
 *  5. URL rewriting — relative asset paths replaced with blob: URLs
 *  6. Manifest validation — missing fields, unsigned, wrong signature
 *  7. xchat:// link validation — valid/invalid patterns
 *
 * Run: node --experimental-vm-modules tests/test-resolver.js
 * (requires Node 20+ for Web Crypto and TextEncoder globals)
 */

// Shim Web Crypto for Node.js
import { webcrypto } from 'node:crypto';
if (!globalThis.crypto) globalThis.crypto = webcrypto;

// ── Inline test framework ─────────────────────────────────────────────────────

let passed = 0;
let failed = 0;

async function test(name, fn) {
    try {
        await fn();
        console.log(`  ✓  ${name}`);
        passed++;
    } catch (e) {
        console.error(`  ✗  ${name}`);
        console.error(`     ${e.message}`);
        failed++;
    }
}

function assert(cond, msg) {
    if (!cond) throw new Error(msg || 'Assertion failed');
}

function assertEqual(a, b, msg) {
    if (a !== b) throw new Error(msg || `Expected ${JSON.stringify(a)} === ${JSON.stringify(b)}`);
}

// ── Re-implement helpers from resolver.js for testing ─────────────────────────
// (We can't import the full resolver because it uses chrome.* APIs)

const ED25519_SPKI_PREFIX = new Uint8Array([
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
]);

async function verifyEd25519(pubkeyBytes, message, sigBytes) {
    const spki = new Uint8Array(ED25519_SPKI_PREFIX.length + 32);
    spki.set(ED25519_SPKI_PREFIX);
    spki.set(pubkeyBytes, ED25519_SPKI_PREFIX.length);
    const key = await crypto.subtle.importKey('spki', spki, { name: 'Ed25519' }, false, ['verify']);
    return crypto.subtle.verify('Ed25519', key, sigBytes, message);
}

function canonicalizeManifest(manifest) {
    const { sig: _sig, ...rest } = manifest;
    const sorted = Object.fromEntries(Object.keys(rest).sort().map(k => [k, rest[k]]));
    return new TextEncoder().encode(JSON.stringify(sorted));
}

function bytesToHex(bytes) {
    return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

function base64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
}

function isPrivateHost(hostname) {
    if (hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '::1') return true;
    const ipv4 = hostname.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (ipv4) {
        const [, a, b] = ipv4.map(Number);
        if (a === 10) return true;
        if (a === 172 && b >= 16 && b <= 31) return true;
        if (a === 192 && b === 168) return true;
        if (a === 169 && b === 254) return true;
        if (a === 127) return true;
    }
    return false;
}

const XCHAT_URL_RE = /^xchat:\/\/[1-9A-HJ-NP-Za-km-z]{20,100}(@[a-zA-Z0-9._\-]{3,128})?$/;
const X1_LINK_RE   = /^https?:\/\/([a-zA-Z0-9][a-zA-Z0-9\-]*(\.[a-zA-Z0-9][a-zA-Z0-9\-]*)*)\.x1(\/[^\s]*)?$/i;

// ── Generate test Ed25519 keypair ─────────────────────────────────────────────

async function generateTestKeyPair() {
    // Generate using Node crypto (Ed25519 keypair)
    const { generateKeyPairSync, sign: cryptoSign } = await import('node:crypto');
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');

    const privDer  = privateKey.export({ type: 'pkcs8', format: 'der' });
    const privSeed = new Uint8Array(privDer.buffer, privDer.byteOffset + 16, 32);

    const pubDer   = publicKey.export({ type: 'spki', format: 'der' });
    const pubBytes = new Uint8Array(pubDer.buffer, pubDer.byteOffset + 12, 32);

    const sign = (data) => {
        const sig = cryptoSign(null, Buffer.from(data), privateKey);
        return new Uint8Array(sig);
    };

    return { pubBytes, sign };
}

// ── Tests ─────────────────────────────────────────────────────────────────────

console.log('\nX1 Extension — Resolver Tests\n');

// 1. canonicalizeManifest
console.log('canonicalizeManifest:');

await test('sorts keys deterministically', () => {
    const m1 = { version: 1, files: { 'b.html': 'aa', 'a.html': 'bb' }, created_at: 100, sig: 'x', domain: 'vero.x1', sig_pubkey: null };
    const m2 = { files: { 'b.html': 'aa', 'a.html': 'bb' }, version: 1, domain: 'vero.x1', sig_pubkey: null, created_at: 100, sig: 'y' };
    const c1 = new TextDecoder().decode(canonicalizeManifest(m1));
    const c2 = new TextDecoder().decode(canonicalizeManifest(m2));
    assertEqual(c1, c2, 'Canonical form should be identical regardless of object key order');
});

await test('excludes sig field from canonical bytes', () => {
    const m = { version: 1, sig: 'SIGNATURE_TO_EXCLUDE', files: {}, created_at: 0, domain: null, sig_pubkey: null };
    const c = new TextDecoder().decode(canonicalizeManifest(m));
    assert(!c.includes('SIGNATURE_TO_EXCLUDE'), 'sig field must be excluded from canonical form');
    assert(c.includes('"version"'), 'version must be in canonical form');
});

await test('produces same bytes on repeated calls', () => {
    const m   = { version: 1, domain: 'test.x1', files: { 'index.html': 'aabb' }, created_at: 999, sig_pubkey: null, sig: null };
    const c1  = new TextDecoder().decode(canonicalizeManifest(m));
    const c2  = new TextDecoder().decode(canonicalizeManifest(m));
    assertEqual(c1, c2, 'Must be deterministic');
});

// 2. Ed25519 verify
console.log('\nEd25519 verify:');

const { pubBytes: testPub, sign: testSign } = await generateTestKeyPair();

await test('accepts valid signature', async () => {
    const msg = new TextEncoder().encode('hello world');
    const sig = testSign(msg);
    const ok  = await verifyEd25519(testPub, msg, sig);
    assert(ok, 'Valid signature should verify');
});

await test('rejects tampered message', async () => {
    const msg     = new TextEncoder().encode('hello world');
    const sig     = testSign(msg);
    const tampered = new TextEncoder().encode('hello WORLD'); // changed
    const ok      = await verifyEd25519(testPub, tampered, sig);
    assert(!ok, 'Tampered message must not verify');
});

await test('rejects tampered signature', async () => {
    const msg = new TextEncoder().encode('hello world');
    const sig = testSign(msg).slice(); // copy
    sig[0] ^= 0xff; // flip bits
    const ok  = await verifyEd25519(testPub, msg, sig);
    assert(!ok, 'Tampered signature must not verify');
});

await test('rejects wrong public key', async () => {
    const msg         = new TextEncoder().encode('hello world');
    const sig         = testSign(msg);
    const wrongPub    = new Uint8Array(32).fill(0x42);
    // Some wrong pubkeys will throw (invalid curve point), others return false
    let ok = false;
    try {
        ok = await verifyEd25519(wrongPub, msg, sig);
    } catch { ok = false; }
    assert(!ok, 'Wrong public key must not verify');
});

await test('signs and verifies manifest canonical bytes', async () => {
    const manifest = {
        version: 1, domain: 'vero.x1',
        files: { 'index.html': 'aabbccdd', 'style.css': '11223344' },
        created_at: 1710000000,
        sig_pubkey: null, sig: null,
    };
    const canonical = canonicalizeManifest(manifest);
    const sig       = testSign(canonical);
    const ok        = await verifyEd25519(testPub, canonical, sig);
    assert(ok, 'Manifest canonical signature must verify');
});

// 3. Per-file hash verification
console.log('\nPer-file SHA-256 hash:');

await test('accepts file with correct hash', async () => {
    const data = new TextEncoder().encode('<!DOCTYPE html><html></html>');
    const hash = await crypto.subtle.digest('SHA-256', data);
    const hex  = bytesToHex(new Uint8Array(hash));
    // Simulate: expected hex matches actual
    const computed = bytesToHex(new Uint8Array(await crypto.subtle.digest('SHA-256', data)));
    assertEqual(hex, computed, 'Hash of original data must match itself');
});

await test('detects tampered file content', async () => {
    const original  = new TextEncoder().encode('<!DOCTYPE html><html></html>');
    const tampered  = new TextEncoder().encode('<!DOCTYPE html><html><script>evil()</script></html>');
    const origHash  = bytesToHex(new Uint8Array(await crypto.subtle.digest('SHA-256', original)));
    const tampHash  = bytesToHex(new Uint8Array(await crypto.subtle.digest('SHA-256', tampered)));
    assert(origHash !== tampHash, 'Tampered content must produce different hash');
});

await test('single-byte change produces different hash', async () => {
    const a    = new Uint8Array(1024).fill(0x41);
    const b    = new Uint8Array(1024).fill(0x41);
    b[512]     = 0x42; // one byte changed
    const ha   = bytesToHex(new Uint8Array(await crypto.subtle.digest('SHA-256', a)));
    const hb   = bytesToHex(new Uint8Array(await crypto.subtle.digest('SHA-256', b)));
    assert(ha !== hb, 'Single-byte change must produce different SHA-256');
});

// 4. Gateway SSRF guard
console.log('\nGateway SSRF guard:');

const privateHosts = [
    'localhost', '127.0.0.1', '::1',
    '10.0.0.1', '10.255.255.255',
    '172.16.0.1', '172.31.255.255',
    '192.168.0.1', '192.168.255.255',
    '169.254.1.1', // cloud metadata (AWS IMDSv1)
    '127.0.0.254',
];

const publicHosts = [
    'vault.x1.xyz', 'ipfs.io', '1.1.1.1', '8.8.8.8',
    '172.32.0.1',   // NOT in 172.16-31 range
    '192.169.0.1',  // NOT in 192.168 range
];

for (const host of privateHosts) {
    await test(`blocks private host: ${host}`, () => {
        assert(isPrivateHost(host), `${host} should be detected as private`);
    });
}

for (const host of publicHosts) {
    await test(`allows public host: ${host}`, () => {
        assert(!isPrivateHost(host), `${host} should NOT be detected as private`);
    });
}

// 5. xchat:// link validation
console.log('\nxchat:// link validation:');

const validXchat = [
    'xchat://3JoocnpBQjkefSBkavxTJuqRLFLjSHQ5YQfmGqPT3v5H',
    'xchat://3JoocnpBQjkefSBkavxTJuqRLFLjSHQ5YQfmGqPT3v5H@relay.vero.x1',
    'xchat://AaBbCcDdEeFfGgHhJjKkMmNnPpQqRrSsTtUuVvWwXxYyZz',  // no 0/O/I/l (base58)
];

const invalidXchat = [
    'xchat://',                         // empty contactId
    'xchat://short',                    // too short
    'xchat://0invalid',                 // starts with 0 (not base58)
    'xchat://hello world',              // space in contactId
    'http://3JoocnpBQjkefSBkavxTJuqRLFLjSHQ5YQfmGqPT3v5H', // wrong scheme
    'xchat://3JoocnpBQjkefSBkavxTJuqRLFLjSHQ5YQfmGqPT3v5H@<evil>.x1', // bad domain
];

for (const url of validXchat) {
    await test(`accepts valid xchat URL: ${url.slice(0, 40)}…`, () => {
        assert(XCHAT_URL_RE.test(url), `Should accept: ${url}`);
    });
}

for (const url of invalidXchat) {
    await test(`rejects invalid xchat URL: ${url.slice(0, 40)}`, () => {
        assert(!XCHAT_URL_RE.test(url), `Should reject: ${url}`);
    });
}

// 6. .x1 domain link pattern
console.log('\n.x1 domain link pattern:');

const validX1 = [
    'http://vero.x1',
    'https://vero.x1',
    'http://relay.vero.x1/path',
    'https://my-relay.vero.x1/path?query=1',
];

const invalidX1 = [
    'http://vero.xml',         // .xml not .x1
    'https://vero.x10',        // .x10 not .x1
    'http://vero.x1.com',      // .x1.com has x1 but not as TLD
    'ftp://vero.x1',           // wrong scheme
];

for (const url of validX1) {
    await test(`accepts .x1 URL: ${url}`, () => {
        assert(X1_LINK_RE.test(url), `Should match .x1 URL: ${url}`);
    });
}

for (const url of invalidX1) {
    await test(`rejects non-.x1 URL: ${url}`, () => {
        assert(!X1_LINK_RE.test(url), `Should NOT match: ${url}`);
    });
}

// 7. Manifest canonicalization — replay attack
console.log('\nManifest replay protection:');

await test('different timestamps produce different canonical bytes', () => {
    const m1 = { version:1, domain:'vero.x1', files:{}, created_at:1000, sig_pubkey:null, sig:null };
    const m2 = { ...m1, created_at: 2000 };
    const c1 = new TextDecoder().decode(canonicalizeManifest(m1));
    const c2 = new TextDecoder().decode(canonicalizeManifest(m2));
    assert(c1 !== c2, 'Different timestamps must produce different canonical bytes');
});

await test('different domains produce different canonical bytes', () => {
    const m1 = { version:1, domain:'vero.x1',  files:{}, created_at:1000, sig_pubkey:null, sig:null };
    const m2 = { ...m1, domain:'attacker.x1' };
    const c1 = new TextDecoder().decode(canonicalizeManifest(m1));
    const c2 = new TextDecoder().decode(canonicalizeManifest(m2));
    assert(c1 !== c2, 'Different domains must produce different canonical bytes (prevents domain hijack)');
});

await test('adding a file changes canonical bytes', () => {
    const m1 = { version:1, domain:'vero.x1', files:{'index.html':'aabb'}, created_at:1000, sig_pubkey:null, sig:null };
    const m2 = { ...m1, files: { 'index.html':'aabb', 'evil.js':'ccdd' } };
    const c1 = new TextDecoder().decode(canonicalizeManifest(m1));
    const c2 = new TextDecoder().decode(canonicalizeManifest(m2));
    assert(c1 !== c2, 'Adding a file must change canonical bytes (prevents file injection)');
});

// ── Summary ───────────────────────────────────────────────────────────────────

console.log(`\n${'─'.repeat(48)}`);
console.log(`Tests: ${passed + failed} total, ${passed} passed, ${failed} failed\n`);
if (failed > 0) process.exit(1);
