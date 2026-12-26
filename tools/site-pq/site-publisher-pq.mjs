/**
 * site-publisher-pq.mjs — post-quantum verification for sites signed by an Ed25519 key that
 * is NOT a Kryptark identity: `tools/xchat-publish.js` (Solana keypair), sites resolved by
 * the X1 browser extension and the x1-bootstrap resolver, and DNS-backed domains on a relay.
 *
 * THE PROBLEM. Those paths learn the publisher's key from a channel that only has room for
 * 32 bytes of Ed25519 (an X1NS record's `sig_pubkey`, or a DNS TXT `_x1pubkey=ed25519:`).
 * A manifest can carry its own ML-DSA public key, but on its own that proves nothing: an
 * attacker who can recover the Ed25519 scalar re-signs the manifest with a fresh ML-DSA key
 * of their own and every check passes.
 *
 * THE ANCHOR. The ML-DSA key must be pinned somewhere the attacker cannot write after the
 * fact. xchat_pq_v2 (mainnet) already has exactly that primitive, built for identities:
 *   anchor_sign_key(id, sign_pub)               write-once ["xchat-sign-v1", id], requires an
 *                                               Ed25519 precompile proof by sign_pub
 *   anchor_pq_signing_v2(id, sha256(mlDsaPub))  write-once ["xchat-pq-sign-v2", id], requires
 *                                               a precompile proof by the BOUND key
 * Here `id` is the PUBLISHER ID, derived from the Ed25519 key the verifier already trusts:
 *   publisherId = SHA-256("xchat-site-publisher-v1:" ‖ edPub)
 * so any verifier holding only the 32-byte key can find the commitment. Its value is the
 * timestamp: a commitment written while Ed25519 still holds provably predates any break.
 *
 * VERIFIER RULES (identical in every runtime — the weakest one decides):
 *   - The binding must name THIS edPub. Anyone can bind an unclaimed id to their own key
 *     (the program cannot relate the id to the key); such a squat is IGNORED, never obeyed.
 *     Obeying it would let a squatter plant an ML-DSA key the real publisher can't sign for.
 *   - Binding + v2 commitment present → the manifest MUST carry `ml_dsa_pubkey` hashing to
 *     the commitment and a valid `ml_dsa_sig`. Missing or wrong = refuse to render.
 *   - No commitment → Ed25519 only, reported as "classical", never as post-quantum.
 *   - RPC failure → THROW. "Could not check" must never read as "nothing to check", or an
 *     on-path party disables the rule by failing one request.
 *   - v1 (`xchat-pq-sign`) is never consulted for publishers: it is unauthenticated, and
 *     publisher IDs postdate v2, so a v1 record for one is planted by definition.
 *
 * Pure ESM, no Node or DOM APIs beyond atob/TextEncoder — bundled verbatim (esbuild) into
 * x1-extension/vendor/ and x1-bootstrap/ by tools/site-pq/build.sh.
 */
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { sha256 }   from '@noble/hashes/sha256';
import { ed25519 }  from '@noble/curves/ed25519';

export const XCHAT_PQ_V2_PROGRAM_ID   = 'F3ydfNgdM89BK5hDh7amVmt8AAGQSYCX1afb3EWZKGh8';
export const PUBLISHER_ID_DOMAIN      = 'xchat-site-publisher-v1:';
// Relays commit their ML-DSA key with the same two write-once instructions, under an ID
// derived from their Ed25519 relay key with a DIFFERENT prefix, so a relay commitment and a
// publisher commitment for the same Ed25519 key can never collide or be confused.
export const RELAY_PQ_ID_DOMAIN       = 'xchat-relay-pq-v1:';
// Same ML-DSA domain as signManifestHybrid()/server.js, so ONE manifest format serves both
// identity publishers and keypair publishers.
export const SITE_MANIFEST_PQ_DOMAIN  = 'xchat-mldsa-req-v1:site-manifest\0';
export const MLDSA_PUBKEY_LEN = 1952;
export const MLDSA_SIG_LEN    = 3309;
// sha256("account:XChatSignKey")[0..8], sha256("account:XChatPqKey")[0..8]
const DISC_SIGN_KEY = '345472794e574d24';
const DISC_PQ_KEY   = 'c1e52b8da52ebb77';

const TE = new TextEncoder();
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

export function b58encode(bytes) {
    let n = 0n;
    for (const b of bytes) n = (n << 8n) | BigInt(b);
    let s = '';
    while (n > 0n) { s = B58[Number(n % 58n)] + s; n /= 58n; }
    for (const b of bytes) { if (b !== 0) break; s = '1' + s; }
    return s;
}
export function b58decode(s) {
    let n = 0n;
    for (const c of s) { const i = B58.indexOf(c); if (i < 0) throw new Error('bad base58'); n = n * 58n + BigInt(i); }
    const out = [];
    while (n > 0n) { out.unshift(Number(n & 0xffn)); n >>= 8n; }
    for (const c of s) { if (c !== '1') break; out.unshift(0); }
    return new Uint8Array(out);
}
export function b64decode(s) {
    const bin = atob(String(s).replace(/-/g, '+').replace(/_/g, '/'));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
}
const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const eq = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);

function onCurve(bytes) {
    try { (ed25519.ExtendedPoint || ed25519.Point).fromHex(bytes); return true; } catch { return false; }
}
/** Solana findProgramAddressSync, without @solana/web3.js. */
export function findProgramAddress(seeds, programId) {
    const prog = typeof programId === 'string' ? b58decode(programId) : programId;
    const tail = TE.encode('ProgramDerivedAddress');
    for (let bump = 255; bump >= 0; bump--) {
        const parts = [...seeds, Uint8Array.of(bump), prog, tail];
        const buf = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
        let o = 0; for (const p of parts) { buf.set(p, o); o += p.length; }
        const h = sha256(buf);
        if (!onCurve(h)) return { address: b58encode(h), bump };
    }
    throw new Error('no viable PDA bump');
}

export function publisherIdFor(edPub, idDomain = PUBLISHER_ID_DOMAIN) {
    if (!(edPub instanceof Uint8Array) || edPub.length !== 32) throw new Error('publisher key must be 32 bytes');
    const d = TE.encode(idDomain);
    const buf = new Uint8Array(d.length + 32);
    buf.set(d, 0); buf.set(edPub, d.length);
    return sha256(buf);
}

export function publisherPdas(edPub, idDomain = PUBLISHER_ID_DOMAIN) {
    const publisherId = publisherIdFor(edPub, idDomain);
    return {
        publisherId,
        bindPda: findProgramAddress([TE.encode('xchat-sign-v1'),    publisherId], XCHAT_PQ_V2_PROGRAM_ID).address,
        pqPda:   findProgramAddress([TE.encode('xchat-pq-sign-v2'), publisherId], XCHAT_PQ_V2_PROGRAM_ID).address,
    };
}

/**
 * Interpret the two accounts. `bind`/`pq` are `{ owner: <base58>, data: Uint8Array }` or null.
 * @returns {{found:true, keyHash:Uint8Array, anchoredAt:number}
 *          |{found:false, squatted?:boolean, bound?:boolean}}
 */
export function parsePublisherCommitment(edPub, bind, pq, idDomain = PUBLISHER_ID_DOMAIN) {
    const publisherId = publisherIdFor(edPub, idDomain);
    const valid = (a, disc, minLen) => a && a.owner === XCHAT_PQ_V2_PROGRAM_ID
        && a.data.length >= minLen && hex(a.data.subarray(0, 8)) === disc;

    // Layout XChatSignKey: [8 disc][32 contact_id][32 sign_pub][8 anchored_at][1 bump]
    if (!valid(bind, DISC_SIGN_KEY, 81)) return { found: false };
    if (!eq(bind.data.subarray(8, 40), publisherId)) return { found: false };
    if (!eq(bind.data.subarray(40, 72), edPub)) return { found: false, squatted: true };

    // Layout XChatPqKey: [8 disc][32 contact_id][32 key_hash][1 scheme][8 anchored_at][1 bump]
    if (!valid(pq, DISC_PQ_KEY, 82)) return { found: false, bound: true };
    if (!eq(pq.data.subarray(8, 40), publisherId)) return { found: false, bound: true };
    const dv = new DataView(pq.data.buffer, pq.data.byteOffset, pq.data.byteLength);
    return { found: true, keyHash: pq.data.slice(40, 72), anchoredAt: Number(dv.getBigInt64(73, true)) };
}

/**
 * Look the commitment up on chain. `rpc(method, params)` returns the JSON-RPC `result` and
 * MUST throw on any failure — this function does not swallow errors, by design.
 */
export async function lookupPublisherPqCommitment(edPub, rpc, idDomain = PUBLISHER_ID_DOMAIN) {
    const { bindPda, pqPda } = publisherPdas(edPub, idDomain);
    const res = await rpc('getMultipleAccounts', [[bindPda, pqPda], { encoding: 'base64', commitment: 'confirmed' }]);
    const vals = res?.value;
    if (!Array.isArray(vals) || vals.length !== 2) throw new Error('malformed RPC response for publisher PQ commitment');
    const acct = (v) => (v && Array.isArray(v.data) ? { owner: v.owner, data: b64decode(v.data[0]) } : null);
    return parsePublisherCommitment(edPub, acct(vals[0]), acct(vals[1]), idDomain);
}

/** Relay ID / commitment: identical rules, relay-specific ID prefix. */
export const relayPqIdFor = (edPub) => publisherIdFor(edPub, RELAY_PQ_ID_DOMAIN);
export const lookupRelayPqCommitment = (edPub, rpc) => lookupPublisherPqCommitment(edPub, rpc, RELAY_PQ_ID_DOMAIN);

/** A fetch-based rpc() for browsers / extensions. Throws on transport or JSON-RPC errors. */
export function fetchRpc(url, { timeoutMs = 15000 } = {}) {
    return async (method, params) => {
        const ctl = new AbortController();
        const t = setTimeout(() => ctl.abort(), timeoutMs);
        try {
            const r = await fetch(url, {
                method: 'POST', headers: { 'Content-Type': 'application/json' }, signal: ctl.signal,
                body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
            });
            if (!r.ok) throw new Error(`RPC HTTP ${r.status}`);
            const j = await r.json();
            if (j.error) throw new Error(`RPC error: ${j.error.message || JSON.stringify(j.error)}`);
            return j.result;
        } finally { clearTimeout(t); }
    };
}

/** ML-DSA-65 over SHA-256(domain ‖ bytes), all as bytes / base64. False on anything malformed. */
export function verifyDetachedPq(domain, bytes, pubB64, sigB64) {
    try {
        const pub = b64decode(pubB64), sig = b64decode(sigB64), d = TE.encode(domain);
        if (pub.length !== MLDSA_PUBKEY_LEN || sig.length !== MLDSA_SIG_LEN) return false;
        const m = new Uint8Array(d.length + bytes.length); m.set(d, 0); m.set(bytes, d.length);
        return ml_dsa65.verify(sig, sha256(m), pub);
    } catch { return false; }
}

/** Bytes ML-DSA signs: manifest minus `sig` and `ml_dsa_sig`, top-level keys sorted. */
export function manifestPqCanonical(manifest) {
    const { sig: _a, ml_dsa_sig: _b, ...rest } = manifest;
    return TE.encode(JSON.stringify(Object.fromEntries(Object.keys(rest).sort().map((k) => [k, rest[k]]))));
}

/**
 * Enforce the commitment against a manifest whose Ed25519 signature the caller has ALREADY
 * verified against the authoritative key. Throws on any mismatch; returns
 * { pq: true, anchoredAt } or { pq: false } (no commitment — classical only).
 */
export function verifyManifestPq(manifest, commitment) {
    if (!commitment?.found) return { pq: false };
    if (typeof manifest.ml_dsa_pubkey !== 'string' || typeof manifest.ml_dsa_sig !== 'string') {
        throw new Error('The publisher has a post-quantum key on chain, but this manifest carries no '
            + 'post-quantum signature — it may have been re-signed by someone holding only the classical key');
    }
    let pub, sig;
    try { pub = b64decode(manifest.ml_dsa_pubkey); sig = b64decode(manifest.ml_dsa_sig); }
    catch { throw new Error('Manifest post-quantum fields are not valid base64'); }
    if (pub.length !== MLDSA_PUBKEY_LEN || sig.length !== MLDSA_SIG_LEN) {
        throw new Error('Manifest post-quantum key or signature has the wrong length');
    }
    if (!eq(sha256(pub), commitment.keyHash)) {
        throw new Error('Manifest post-quantum key does not match the publisher\'s on-chain commitment');
    }
    const d = TE.encode(SITE_MANIFEST_PQ_DOMAIN);
    const body = manifestPqCanonical(manifest);
    const msg = new Uint8Array(d.length + body.length);
    msg.set(d, 0); msg.set(body, d.length);
    let ok = false;
    try { ok = ml_dsa65.verify(sig, sha256(msg), pub); } catch { ok = false; }
    if (!ok) throw new Error('Manifest post-quantum signature (ML-DSA-65) is invalid');
    return { pq: true, anchoredAt: commitment.anchoredAt };
}
