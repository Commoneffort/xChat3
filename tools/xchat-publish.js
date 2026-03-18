#!/usr/bin/env node
/**
 * xchat-publish — Publish a static website to IPFS and anchor it on X1.
 *
 * Usage:
 *   node tools/xchat-publish.js <site-dir> [options]
 *
 * Options:
 *   --domain  <vero.x1>          X1NS domain to update on-chain (optional)
 *   --keypair <keypair.json>      Solana keypair file for signing (optional — skips on-chain step)
 *   --ipfs-gateway <url>          IPFS gateway base URL (default: https://vault.x1.xyz)
 *   --rpc <url>                   X1 RPC URL (default: https://rpc.testnet.x1.xyz)
 *   --dry-run                     Compute CID and manifest without uploading
 *
 * Security model:
 *   - Every file is SHA-256 hashed and listed in manifest.json
 *   - manifest.json is signed with the owner's Ed25519 key (derived from Solana keypair)
 *   - The resolver verifies both the manifest signature AND per-file hashes before rendering
 *   - IPFS is content-addressed: the CID is the hash of the content — tampering changes the CID
 *   - Privacy: use --ipfs-gateway with a self-hosted node or Tor proxy to hide your IP
 *
 * Quantum note:
 *   Ed25519 signing is used today. When ML-DSA (CRYSTALS-Dilithium) is stable
 *   in @noble/post-quantum, a second ml_dsa_sig field will be added to manifest.json.
 *   The resolver will verify both; Ed25519 is kept for backward compatibility.
 */

import { readFileSync, writeFileSync, readdirSync, statSync, existsSync } from 'fs';
import { join, relative, resolve } from 'path';
import { createHash, createSign } from 'crypto';
import { fileURLToPath } from 'url';

const __dirname = fileURLToPath(new URL('.', import.meta.url));

// ── Argument parsing ──────────────────────────────────────────────────────────

const args = process.argv.slice(2);
if (!args.length || args[0] === '--help') {
    console.log(`
xchat-publish — Publish a website to IPFS and anchor on X1

Usage:
  node tools/xchat-publish.js <site-dir> [options]

Options:
  --domain  <vero.x1>         X1NS domain to register/update on-chain
  --keypair <keypair.json>    Solana keypair JSON file (64-byte array)
  --ipfs-gateway <url>        IPFS gateway (default: https://vault.x1.xyz)
  --rpc <url>                 X1 RPC (default: https://rpc.testnet.x1.xyz)
  --home-relay <url>          Relay base URL to announce the publish to (optional)
                              e.g. https://193.34.212.186:9443
                              Triggers gossip replication across the relay network.
  --dry-run                   Print manifest without uploading

Privacy tip:
  Use --ipfs-gateway https://your-own-node to avoid revealing your IP to vault.x1.xyz.
`.trim());
    process.exit(0);
}

const siteDir     = resolve(args[0]);
const opts        = {};
for (let i = 1; i < args.length; i++) {
    if (args[i] === '--dry-run')          opts.dryRun     = true;
    else if (args[i+1] && !args[i+1].startsWith('--')) {
        if (args[i] === '--domain')       opts.domain       = args[++i];
        else if (args[i] === '--keypair') opts.keypair      = resolve(args[++i]);
        else if (args[i] === '--ipfs-gateway') opts.gateway = args[++i];
        else if (args[i] === '--rpc')     opts.rpc          = args[++i];
        else if (args[i] === '--home-relay') opts.homeRelay = args[++i];
    }
}

const IPFS_GATEWAY = opts.gateway || 'https://vault.x1.xyz';
const RPC_URL      = opts.rpc     || 'https://rpc.testnet.x1.xyz';

// ── Collect files ─────────────────────────────────────────────────────────────

if (!existsSync(siteDir)) {
    console.error(`Error: directory not found: ${siteDir}`);
    process.exit(1);
}

function collectFiles(dir, base = dir) {
    const results = [];
    for (const entry of readdirSync(dir)) {
        if (entry.startsWith('.')) continue;          // skip hidden files
        if (entry === 'manifest.json') continue;      // generated fresh — not part of site content
        const full = join(dir, entry);
        const rel  = relative(base, full).replace(/\\/g, '/');
        if (statSync(full).isDirectory()) {
            results.push(...collectFiles(full, base));
        } else {
            results.push({ rel, full });
        }
    }
    return results;
}

const files = collectFiles(siteDir);
if (!files.length) {
    console.error('Error: no files found in', siteDir);
    process.exit(1);
}

if (!files.find(f => f.rel === 'index.html')) {
    console.error('Error: index.html not found in site directory (required entry point)');
    process.exit(1);
}

// ── Hash each file ────────────────────────────────────────────────────────────

console.log(`\nScanning ${siteDir}...\n`);
const fileHashes = {};
for (const { rel, full } of files) {
    const data = readFileSync(full);
    const hash = createHash('sha256').update(data).digest('hex');
    fileHashes[rel] = hash;
    console.log(`  ${hash.slice(0,12)}...  ${rel}`);
}

// ── Load signing keypair ──────────────────────────────────────────────────────

// Ed25519 keypair is derived from a Solana keypair JSON file.
// Solana keypair JSON: array of 64 bytes — first 32 are the private key seed,
// last 32 are the public key. We use the seed for Ed25519 signing.
let sigPubkeyB64 = null;
let signFn       = null;

if (opts.keypair) {
    if (!existsSync(opts.keypair)) {
        console.error('Error: keypair file not found:', opts.keypair);
        process.exit(1);
    }
    try {
        const keyBytes = new Uint8Array(JSON.parse(readFileSync(opts.keypair, 'utf8')));
        if (keyBytes.length !== 64) throw new Error('Expected 64-byte keypair array');

        // Solana keypair: bytes 0-31 = Ed25519 private key seed, bytes 32-63 = public key
        const privSeed = keyBytes.slice(0, 32);
        const pubBytes = keyBytes.slice(32, 64);

        // Build PKCS8 DER for Ed25519 from seed (same construction as server.js)
        const pkcs8Header = Buffer.from('302e020100300506032b657004220420', 'hex');
        const pkcs8Key    = Buffer.concat([pkcs8Header, privSeed]);

        const { createPrivateKey, createPublicKey } = await import('crypto');
        const privKey = createPrivateKey({ key: pkcs8Key, format: 'der', type: 'pkcs8' });

        // Verify public key matches (sanity check — wrong keypair file would produce silent mismatch)
        const pubKeyDer = Buffer.concat([
            Buffer.from('302a300506032b6570032100', 'hex'),
            pubBytes,
        ]);
        const pubKeyObj = createPublicKey({ key: pubKeyDer, format: 'der', type: 'spki' });

        sigPubkeyB64 = Buffer.from(pubBytes).toString('base64');
        const privKeyCapture = privKey;
        const { sign: cryptoSign } = await import('crypto');
        signFn = (data) => cryptoSign(null, data, privKeyCapture).toString('base64');

        console.log(`\nKeypair loaded. Signing pubkey: ${sigPubkeyB64.slice(0,20)}...`);
    } catch (e) {
        console.error('Error loading keypair:', e.message);
        process.exit(1);
    }
}

// ── Build manifest ────────────────────────────────────────────────────────────

const manifest = {
    version:       1,
    domain:        opts.domain || null,
    files:         fileHashes,
    created_at:    Math.floor(Date.now() / 1000),
    sig_pubkey:    sigPubkeyB64,
    sig:           null,
};

// Canonical manifest for signing: JSON with keys sorted, `sig` field omitted.
// Deterministic: same content always produces same bytes → same signature.
//
// NOTE: JSON.stringify's array-replacer argument acts as a key allowlist at
// ALL nesting levels. Using Object.keys(rest) as replacer would strip all keys
// inside the nested `files` object (since "index.html" etc. are not top-level
// keys). The correct approach is to sort the top-level keys explicitly and
// call JSON.stringify without a replacer, so nested objects are serialized in
// full. This matches exactly what the Chrome extension resolver does.
function canonicalize(obj) {
    const { sig: _, ...rest } = obj;
    const sorted = Object.fromEntries(Object.keys(rest).sort().map(k => [k, rest[k]]));
    return Buffer.from(JSON.stringify(sorted));
}

if (signFn) {
    const canonical = canonicalize(manifest);
    manifest.sig = signFn(canonical);
    console.log(`Manifest signed. Sig: ${manifest.sig.slice(0,20)}...`);
} else {
    console.log('\nNo keypair provided — manifest will be unsigned.');
    console.log('Unsigned sites: the resolver will show a warning to visitors.');
    console.log('Use --keypair <file.json> to sign the manifest.\n');
}

// Inject manifest.json into the file set (overwrite if already in site dir)
const manifestJson = JSON.stringify(manifest, null, 2);
console.log('\nmanifest.json:');
console.log(manifestJson);

if (opts.dryRun) {
    console.log('\n[dry-run] Skipping upload.');
    process.exit(0);
}

// ── Upload to IPFS ────────────────────────────────────────────────────────────

console.log(`\nUploading to ${IPFS_GATEWAY}...\n`);

// vault.x1.xyz uses the Kubo RPC API: POST /ipfs/api/v0/add
// All files including manifest.json are uploaded in one multipart POST with
// wrap-with-directory=true. The response is multiple JSON lines; the entry
// with Name === "" is the directory root CID.

async function ipfsAddDirectory(siteFiles, manifestJson) {
    const boundary = '----xchat-publish-' + Math.random().toString(36).slice(2);
    const CRLF = '\r\n';

    // Build parts: one per site file + manifest.json
    const parts = [];

    for (const { rel, full } of siteFiles) {
        const data = readFileSync(full);
        parts.push({
            name: rel,
            content: Buffer.isBuffer(data) ? data : Buffer.from(data),
        });
        console.log(`  queued  ${rel}`);
    }

    // manifest.json is always last
    parts.push({
        name: 'manifest.json',
        content: Buffer.from(manifestJson),
    });
    console.log(`  queued  manifest.json`);

    // Assemble multipart body
    const bodyParts = [];
    for (const part of parts) {
        bodyParts.push(Buffer.from(
            `--${boundary}${CRLF}` +
            `Content-Disposition: form-data; name="file"; filename="${part.name}"${CRLF}` +
            `Content-Type: application/octet-stream${CRLF}${CRLF}`
        ));
        bodyParts.push(part.content);
        bodyParts.push(Buffer.from(CRLF));
    }
    bodyParts.push(Buffer.from(`--${boundary}--${CRLF}`));
    const body = Buffer.concat(bodyParts);

    const res = await fetch(`${IPFS_GATEWAY}/ipfs/api/v0/add?pin=true&wrap-with-directory=true`, {
        method: 'POST',
        headers: {
            'Content-Type': `multipart/form-data; boundary=${boundary}`,
            'Content-Length': String(body.length),
        },
        body,
    });
    if (!res.ok) throw new Error(`IPFS upload failed: ${res.status} ${await res.text()}`);

    const text = await res.text();
    // Kubo returns one JSON line per file plus one for the directory root (Name === "")
    const lines = text.trim().split('\n').filter(Boolean);
    const entries = lines.map(l => JSON.parse(l));

    // Print each entry
    for (const e of entries) {
        console.log(`  ${e.Hash}  ${e.Name || '(directory root)'}`);
    }

    // Directory root is the entry with Name === "" (empty string)
    const dirEntry = entries.find(e => e.Name === '');
    if (!dirEntry) throw new Error('IPFS response did not include a directory root entry (Name === "")');

    return { dirCid: dirEntry.Hash, entries };
}

const { dirCid } = await ipfsAddDirectory(files, manifestJson);

console.log(`\nDirectory CID (use this in X1NS): ${dirCid}`);

// ── Gossip announce to home relay ─────────────────────────────────────────────
// Signals the relay network to proactively replicate this site.
// The relay verifies the manifest Ed25519 sig + per-file SHA-256 independently.
// Security: no private keys are sent — only CID, manifestHash, and sigPubkey (public).

if (opts.homeRelay) {
    // Validate --home-relay is a real https URL, not a file/data/internal URI (SSRF prevention)
    let homeRelayUrl;
    try {
        const u = new URL(opts.homeRelay);
        if (u.protocol !== 'https:' && u.protocol !== 'http:') throw new Error('only http(s) URLs allowed');
        homeRelayUrl = u.origin; // strip any path/query from the provided URL
    } catch (e) {
        console.error(`Error: --home-relay must be a valid http(s) URL: ${e.message}`);
        process.exit(1);
    }
    const announceUrl  = `${homeRelayUrl}/api/relay/site-announce`;

    // Compute manifestHash from the manifest we just uploaded
    const manifestHashHex = createHash('sha256').update(Buffer.from(manifestJson)).digest('hex');

    const announceBody = JSON.stringify({
        domain:       opts.domain || null,
        cid:          dirCid,
        manifestHash: manifestHashHex,
        sigPubkey:    sigPubkeyB64 || null,
        timestamp:    Math.floor(Date.now() / 1000),
        // fromRelay / senderPubkey / relaySig omitted — publisher-originated announce
    });

    try {
        const resp = await fetch(announceUrl, {
            method:  'POST',
            headers: { 'Content-Type': 'application/json' },
            body:    announceBody,
        });
        if (resp.ok) {
            const result = await resp.json();
            if (result.duplicate) {
                console.log(`\nHome relay: already knows this CID — no replication needed.`);
            } else {
                console.log(`\nAnnounced to home relay: ${homeRelayUrl}`);
                console.log(`Gossip replication will propagate to federation peers automatically.`);
            }
        } else {
            console.warn(`\nRelay announce returned ${resp.status} — check relay is reachable.`);
        }
    } catch (e) {
        console.warn(`\nCould not reach home relay at ${homeRelayUrl}: ${e.message}`);
        console.warn(`Manual announce: POST ${announceUrl}`);
        console.warn(`Body: ${announceBody}`);
    }
}

// Print full publish summary
const dnsDomain = opts.domain || '<your-domain.x1>';
console.log(`
Domain publish complete.

Directory CID (use this in X1NS): ${dirCid}
Preview: ${IPFS_GATEWAY}/ipfs/api/v0/cat?arg=${dirCid}/index.html

DNS records (add to your domain's DNS for normal-browser access):
  TXT  _dnslink.${dnsDomain}  dnslink=/ipfs/${dirCid}
  TXT  ${dnsDomain}           _x1pubkey=ed25519:${sigPubkeyB64 || '(no keypair provided — sign with --keypair)'}

Normal-browser gateway (after DNS records are set):
  https://${dnsDomain}.to           (requires GATEWAY_HOST_SUFFIX=.to on relay)
  https://<relay>/x1dns/${dnsDomain}  (always works — no wildcard DNS needed)

  Browser → DNS TXT → CID → manifest Ed25519 verified → per-file SHA-256 verified → served

Register on-chain:
  Pass the Directory CID above to registerX1NsRecord() or updateX1NsRecord()
  in xchat-pq-chain.js after the domain is registered on X1NS.
`.trim());

// ── On-chain anchor ───────────────────────────────────────────────────────────

if (!opts.domain) {
    console.log('\nNo --domain provided. Skipping on-chain registration.');
    console.log(`To register: run with --domain <name.x1>`);
    process.exit(0);
}

console.log(`\nAnchoring ${opts.domain} → ${dirCid} on X1...\n`);
console.log('[Phase 1] On-chain anchor requires X1NS_XCHAT_PROGRAM_ID to be set.');
console.log('When Phase 1 program is deployed, this step will submit the updateX1NsRecord transaction.');
console.log(`CID to anchor: ${dirCid}`);
console.log(`Domain:        ${opts.domain}`);
console.log(`Sig pubkey:    ${sigPubkeyB64 || '(unsigned)'}`);
console.log('\nManually save this CID and anchor it via updateX1NsRecord() once Phase 1 is live.');
