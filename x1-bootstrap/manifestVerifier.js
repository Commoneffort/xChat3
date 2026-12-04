/**
 * manifestVerifier.js — Verify manifest Ed25519 signature and per-file SHA-256 hashes.
 *
 * Uses Web Crypto API only — no external dependencies.
 * Ed25519 is supported in Chrome 113+, Firefox 130+, Safari 17+.
 */

// ── Base64 helpers ─────────────────────────────────────────────────────────────

function b64ToBytes(b64) {
    // Handle both standard and URL-safe base64
    const std = b64.replace(/-/g, '+').replace(/_/g, '/');
    const bin = atob(std);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
}

function hexToBytes(hex) {
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < hex.length; i += 2) out[i / 2] = parseInt(hex.slice(i, i + 2), 16);
    return out;
}

function bytesToHex(bytes) {
    return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

// ── Canonical JSON for signing ─────────────────────────────────────────────────
// Sort top-level keys, omit `sig` field.
// MUST match xchat-publish.js canonicalize() exactly.
export function canonicalize(manifest) {
    const { sig: _, ...rest } = manifest;
    const sorted = Object.fromEntries(Object.keys(rest).sort().map(k => [k, rest[k]]));
    return new TextEncoder().encode(JSON.stringify(sorted));
}

// ── Manifest Ed25519 verification ─────────────────────────────────────────────

/**
 * Verify a manifest's Ed25519 signature against the domain's AUTHORITATIVE key — the
 * `sig_pubkey` in its on-chain X1NS record — never against a key the manifest names itself.
 *
 * This used to verify against `manifest.sig_pubkey`, so whoever produced the manifest
 * supplied both the key and the signature: any substituted manifest, signed with the
 * attacker's own key, got a green VERIFIED badge on someone else's domain. Same defect the
 * relay gateway had (see verifyManifestSig in server.js), same fix.
 *
 * Returns { verified: true } on success, { verified: false, unsigned: true } when the
 * record has no signing key. Throws on any mismatch.
 */
export async function verifyManifest(manifest, authoritativeSigPubkey) {
    if (!manifest || typeof manifest !== 'object') throw new Error('Invalid manifest: not an object');

    // No key in the record: nothing to bind a signature to, so a self-declared key proves
    // only that someone signed something. Report unsigned rather than verified.
    if (!authoritativeSigPubkey) return { verified: false, unsigned: true };
    if (manifest.sig_pubkey && manifest.sig_pubkey !== authoritativeSigPubkey) {
        throw new Error('Manifest is signed by a key that does not belong to this domain');
    }
    if (!manifest.sig) {
        throw new Error('This domain requires a signed manifest, but manifest.json has no signature');
    }

    let pubKeyBytes;
    try {
        pubKeyBytes = b64ToBytes(authoritativeSigPubkey);
    } catch (e) {
        throw new Error('Manifest sig_pubkey is not valid base64: ' + e.message);
    }
    if (pubKeyBytes.length !== 32) {
        throw new Error(`Manifest sig_pubkey must be 32 bytes (Ed25519 raw public key), got ${pubKeyBytes.length}`);
    }

    let sigBytes;
    try {
        sigBytes = b64ToBytes(manifest.sig);
    } catch (e) {
        throw new Error('Manifest sig is not valid base64: ' + e.message);
    }
    if (sigBytes.length !== 64) {
        throw new Error(`Manifest sig must be 64 bytes (Ed25519 signature), got ${sigBytes.length}`);
    }

    // Import public key — Ed25519 raw format (32 bytes)
    let pubKey;
    try {
        pubKey = await crypto.subtle.importKey(
            'raw',
            pubKeyBytes,
            { name: 'Ed25519' },
            false,
            ['verify'],
        );
    } catch (e) {
        throw new Error('Failed to import Ed25519 public key: ' + e.message);
    }

    const canonical = canonicalize(manifest);

    let valid;
    try {
        valid = await crypto.subtle.verify('Ed25519', pubKey, sigBytes, canonical);
    } catch (e) {
        throw new Error('Ed25519 verify operation failed: ' + e.message);
    }

    if (!valid) {
        throw new Error('Manifest signature is invalid — content may have been tampered with');
    }

    return { verified: true };
}

// ── Per-file hash verification ─────────────────────────────────────────────────

/**
 * Verify a single file's SHA-256 hash against the manifest.
 * fileBytes: Uint8Array
 * relativePath: string (e.g. "index.html", "css/style.css")
 * Throws if hash is missing from manifest or does not match.
 */
export async function verifyFileHash(manifest, relativePath, fileBytes) {
    if (!manifest.files || typeof manifest.files !== 'object') {
        throw new Error('Manifest has no files map');
    }
    const expectedHex = manifest.files[relativePath];
    if (!expectedHex) {
        throw new Error(`File "${relativePath}" not listed in manifest`);
    }
    if (typeof expectedHex !== 'string' || !/^[0-9a-f]{64}$/.test(expectedHex)) {
        throw new Error(`Manifest entry for "${relativePath}" is not a valid SHA-256 hex string`);
    }

    const hashBuf = await crypto.subtle.digest('SHA-256', fileBytes);
    const actualHex = bytesToHex(new Uint8Array(hashBuf));

    if (actualHex !== expectedHex) {
        throw new Error(
            `Hash mismatch for "${relativePath}"\n` +
            `  expected: ${expectedHex}\n` +
            `  actual:   ${actualHex}`
        );
    }
}
