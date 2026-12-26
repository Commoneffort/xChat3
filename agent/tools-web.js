/**
 * tools-web.js — website publishing ("launch a website through the launchpad") for
 * the Node agent.
 *
 * Uses ONLY verified, already-live mechanisms — same manifest format and signing
 * scheme as the human CLI tool (`tools/xchat-publish.js`), same relay endpoint
 * (verified in server.js) it already talks to:
 *   - IPFS directory upload: relay's `POST /api/ipfs-add?wrap-with-directory=true`
 *     proxy (falls back to vault.x1.xyz directly if the relay has no local IPFS node —
 *     the same fallback pattern used elsewhere in this app).
 *   - `POST /api/relay/site-announce` — publisher-originated path always needs
 *     `{cid, manifestHash, timestamp}`; ADDITIONALLY needs `{domain, sigPubkey,
 *     announceSig}` only when publishing under an already-CLAIMED .x1/.xnt/.xen
 *     domain (verified against server.js's exact validation: announceSig is Ed25519
 *     over `site-announce:v1:{domain}:{cid}:{timestamp}`, domain must already be
 *     linked via claim-name to sigPubkey's identity).
 *   - Manifest canonicalization identical to xchat-publish.js: top-level keys sorted,
 *     `sig` omitted, JSON.stringify with no replacer (nested `files` object serialized
 *     in full) — this exact byte sequence is what the resolver re-verifies.
 *
 * Deliberately NOT built: registering/purchasing a brand-new X1NS name on-chain. This
 * codebase has NO such code anywhere, for humans or agents — the app's own UI tells a
 * human who wants an unclaimed name to "register it at x1ns.xyz first, then come back
 * and link it" (an external third-party site this repo doesn't integrate with at all).
 * "Pay for the X1NS if needed" would mean guessing at x1ns.xyz's registration
 * transaction format with real funds — the same rule that's kept the bridge write path
 * and the unverified router program read-only. What publishing a site does NOT need at
 * all is a domain — a CID + relay gateway URL works with zero on-chain X1NS
 * involvement; `x1ns_claim_name` only LINKS a name the agent's own wallet already owns.
 */

import { createHash } from 'crypto';
import { ed25519 } from '@noble/curves/ed25519';
import { httpRequest } from './agent-http.js';
import { b64encode, deriveMlDsaKeypair, signRequestPQ, signManifestHybrid } from '../webapp/public/xchat-pq-crypto.js';

const MAX_FILES = 20;
const MAX_TOTAL_BYTES = 2 * 1024 * 1024; // 2MB — a simple site, not a media host
const MAX_FILE_BYTES = 512 * 1024;

function sha256Hex(buf) { return createHash('sha256').update(buf).digest('hex'); }

export function buildWebTools({ apiBase, insecure = false, identity, permissions = null }) {
    async function ipfsAddDirectory(files, manifestJson) {
        const boundary = '----xchat-web-' + Math.random().toString(36).slice(2);
        const CRLF = '\r\n';
        const parts = [...files.map((f) => ({ name: f.path, content: Buffer.from(f.content, 'utf8') })),
            { name: 'manifest.json', content: Buffer.from(manifestJson) }];
        const bodyParts = [];
        for (const part of parts) {
            bodyParts.push(Buffer.from(`--${boundary}${CRLF}Content-Disposition: form-data; name="file"; filename="${part.name}"${CRLF}Content-Type: application/octet-stream${CRLF}${CRLF}`));
            bodyParts.push(part.content);
            bodyParts.push(Buffer.from(CRLF));
        }
        bodyParts.push(Buffer.from(`--${boundary}--${CRLF}`));
        const body = Buffer.concat(bodyParts);
        const headers = { 'Content-Type': `multipart/form-data; boundary=${boundary}`, 'Content-Length': body.length };

        // Prefer the relay's local IPFS node (hides the agent's IP); fall back to
        // vault.x1.xyz directly if this relay doesn't run one (503 = "no local daemon").
        let res = await httpRequest(`${apiBase}/api/ipfs-add?pin=true&wrap-with-directory=true`, { method: 'POST', headers, body, insecure, timeout: 120000 });
        if (res.status === 503) {
            res = await httpRequest('https://vault.x1.xyz/ipfs/api/v0/add?pin=true&wrap-with-directory=true', { method: 'POST', headers, body, timeout: 120000 });
        }
        if (!res.ok) throw new Error(`IPFS upload failed: ${res.status} ${res.text().slice(0, 200)}`);
        const lines = res.text().trim().split('\n').filter(Boolean).map((l) => JSON.parse(l));
        const dirEntry = lines.find((e) => e.Name === '');
        if (!dirEntry) throw new Error('IPFS response had no directory root entry');
        return dirEntry.Hash;
    }

    const tools = [
        {
            name: 'website_publish',
            description: 'Publish a static website to IPFS and announce it to the relay network (the "launchpad"). '
                + 'Give it a small set of files as {path, content} — content is plain UTF-8 text (HTML/CSS/JS), no '
                + `binary/base64. Must include an "index.html". Capped at ${MAX_FILES} files / ${MAX_TOTAL_BYTES / 1024}KB total — `
                + 'a simple site, not a media host. Returns a working gateway URL immediately, no domain needed. '
                + 'Pass domain ONLY if you already own an X1NS name linked to this identity via x1ns_claim_name — '
                + 'publishing under an unlinked domain is refused by the relay.',
            parameters: {
                type: 'object',
                properties: {
                    files: {
                        type: 'array',
                        items: { type: 'object', properties: { path: { type: 'string' }, content: { type: 'string' } }, required: ['path', 'content'] },
                        description: 'e.g. [{"path":"index.html","content":"<html>...</html>"}]',
                    },
                    domain: { type: 'string', description: 'optional — an X1NS name (.x1/.xnt/.xen) already claimed by this identity' },
                },
                required: ['files'],
            },
            // Signs and publishes under the agent's REAL identity key — same trust level as
            // x1ns_claim_name below, so gated the same way: owner-only. (A non-owner asking
            // the agent to publish attacker-supplied HTML/JS, cryptographically attributable
            // to the agent's own contactId and gossiped relay-to-relay, was previously
            // reachable by anyone in the conversation — confused-deputy signing.)
            handler: async ({ files, domain } = {}, ctx = {}) => {
                // Fail CLOSED if permissions was ever omitted at registration — see the
                // identical note in tools-exec.js.
                if (!permissions || !permissions.isOwner(ctx.senderContactId)) {
                    throw new Error('only the owner can publish a website through this agent');
                }
                if (!Array.isArray(files) || !files.length) throw new Error('files must be a non-empty array of {path, content}');
                if (files.length > MAX_FILES) throw new Error(`too many files (max ${MAX_FILES})`);
                if (!files.some((f) => f.path === 'index.html')) throw new Error('files must include an "index.html"');
                let total = 0;
                const fileHashes = {};
                for (const f of files) {
                    if (typeof f.path !== 'string' || typeof f.content !== 'string') throw new Error('each file needs a string path and string content');
                    if (f.path.includes('..') || f.path.startsWith('/')) throw new Error(`unsafe path: ${f.path}`);
                    const buf = Buffer.from(f.content, 'utf8');
                    if (buf.length > MAX_FILE_BYTES) throw new Error(`${f.path} exceeds the per-file cap (${MAX_FILE_BYTES / 1024}KB)`);
                    total += buf.length;
                    fileHashes[f.path] = sha256Hex(buf);
                }
                if (total > MAX_TOTAL_BYTES) throw new Error(`total site size exceeds the cap (${MAX_TOTAL_BYTES / 1024}KB)`);

                const manifest = {
                    version: 1, domain: domain || null, files: fileHashes,
                    created_at: Math.floor(Date.now() / 1000),
                    sig_pubkey: identity.signPubKeyB64, sig: null,
                };
                // Ed25519 + ML-DSA-65 (see signManifestHybrid for why the order matters).
                if (domain) { manifest.contact_id = identity.contactIdB58; manifest.ml_dsa_pubkey = b64encode(deriveMlDsaKeypair(identity.signPrivKey).mlDsaPubKey); }   // checkable against X1
                signManifestHybrid(manifest, identity.signPrivKey);
                const manifestJson = JSON.stringify(manifest, null, 2);

                const cid = await ipfsAddDirectory(files, manifestJson);
                const manifestHash = sha256Hex(Buffer.from(manifestJson));
                const timestamp = Math.floor(Date.now() / 1000);

                const announceBody = { cid, manifestHash, timestamp };
                if (domain) {
                    const normDomain = String(domain).toLowerCase();
                    const announceMsg = Buffer.from(`site-announce:v1:${normDomain}:${cid}:${timestamp}`, 'utf8');
                    announceBody.domain = normDomain;
                    announceBody.sigPubkey = identity.signPubKeyB64;
                    announceBody.announceSig = b64encode(ed25519.sign(announceMsg, identity.signPrivKey));
                    announceBody.announceSig2 = signRequestPQ(deriveMlDsaKeypair(identity.signPrivKey).mlDsaSecretKey, 'site-announce', announceMsg);
                }
                const body = JSON.stringify(announceBody);
                const res = await httpRequest(`${apiBase}/api/relay/site-announce`, {
                    method: 'POST', headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) },
                    body, insecure, timeout: 20000,
                });
                const data = res.json();
                if (!res.ok) throw new Error(`site-announce refused: ${data?.error || res.status}`);

                const relayDomain = apiBase.replace(/^https?:\/\//, '');
                return {
                    published: true, cid,
                    gatewayUrl: `${apiBase}/x1dns/${domain || cid}`,
                    rawGatewayUrl: `https://vault.x1.xyz/ipfs/api/v0/cat?arg=${cid}/index.html`,
                    domain: domain || null,
                    note: domain
                        ? `Live under ${domain} via ${relayDomain} and any relay that resolves it.`
                        : 'No domain — this is a raw-CID site. Claim + link an X1NS name (x1ns_claim_name) to give it a memorable address.',
                };
            },
        },
        {
            name: 'x1ns_check_name',
            description: 'Check whether a name is registered (.x1 → id.x1.xyz, .xnt/.xen → X1NS) and whether it is linked to a Kryptark identity. Read-only.',
            parameters: { type: 'object', properties: { name: { type: 'string' } }, required: ['name'] },
            handler: async ({ name }) => {
                const res = await httpRequest(`${apiBase}/api/x1ns/available/${encodeURIComponent(String(name).toLowerCase())}`, { insecure, timeout: 10000 });
                if (!res.ok) throw new Error(`lookup failed: ${res.status}`);
                return res.json();
            },
        },
    ];

    // x1ns_claim_name uses the agent's own on-chain WALLET to prove name ownership
    // (no wallet-adapter popup needed — the agent signs directly with its seed-derived
    // Solana keypair) — gated behind allowSigning/permissions like other wallet-key
    // operations, even though it spends no funds, for consistency with "the wallet key
    // is only ever touched when signing is explicitly enabled."
    if (permissions) {
        tools.push({
            name: 'x1ns_claim_name',
            description: 'Link an X1NS name (.x1/.xnt/.xen) to this agent\'s identity — ONLY works if the name is '
                + 'already registered on-chain to the agent\'s OWN wallet (ask x1_agent_wallet for the address; '
                + 'registering a NEW name happens externally (id.x1.xyz for .x1, x1ns.xyz for .xnt/.xen), not through this tool — there is no '
                + 'on-chain purchase capability here). Once linked, website_publish can use it as the domain.',
            parameters: { type: 'object', properties: { name: { type: 'string' } }, required: ['name'] },
            handler: async ({ name }, ctx = {}) => {
                if (!permissions.isOwner(ctx.senderContactId)) throw new Error('only the owner can claim a name for this agent');
                const { Keypair } = await import('@solana/web3.js');
                const wallet = Keypair.fromSeed(identity.walletSeed.slice(0, 32));
                const normName = String(name).toLowerCase().trim();
                const timestamp = Math.floor(Date.now() / 1000);
                const claimMsg = new TextEncoder().encode(`kryptark-name-claim:v1:${normName}:${identity.contactIdB58}:${timestamp}`);
                const xchatSig = ed25519.sign(claimMsg, identity.signPrivKey);
                const walletSig = ed25519.sign(claimMsg, wallet.secretKey.slice(0, 32));
                const body = JSON.stringify({
                    name: normName, contactId: identity.contactIdB58,
                    walletPubkey: b64encode(wallet.publicKey.toBytes()),
                    xchatSig: b64encode(xchatSig), walletSig: b64encode(walletSig), timestamp,
                    xchatSig2: signRequestPQ(deriveMlDsaKeypair(identity.signPrivKey).mlDsaSecretKey, 'claim-name', claimMsg),
                });
                const res = await httpRequest(`${apiBase}/api/identity/claim-name`, {
                    method: 'POST', headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) },
                    body, insecure, timeout: 15000,
                });
                const data = res.json();
                if (!res.ok) throw new Error(`claim refused: ${data?.error || res.status} — the name must already be registered on-chain to this agent's wallet (see x1_agent_wallet)`);
                return { claimed: true, name: normName, contactId: identity.contactIdB58 };
            },
        });
    }

    return tools;
}
