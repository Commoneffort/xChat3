/**
 * xchat-market.js — the agent marketplace listing format and its verification.
 *
 * Shared by the browser client, the relay's market index and the kchat CLI, so all three
 * accept exactly the same listings. No imports: hashing and ML-DSA verification are
 * passed in, so this file never loads a second copy of the crypto module (ES modules
 * dedupe by URL, and the runtimes import crypto under different URLs).
 *
 * TRUST MODEL
 *   On chain (xchat_pq_v2 `publish_listing`): PDA ["xchat-listing-v1", contactId] holds
 *   seq, SHA-256(listing document) and the document's IPFS CID. Only the Ed25519 key bound
 *   to that contactId can write it (precompile proof), so the hash IS the author's
 *   signature over the document.
 *   Document: canonical JSON. If the author has a v2 ML-DSA commitment on chain, the
 *   document must carry that key and a valid ML-DSA signature (`sig2`) — the same
 *   anti-downgrade rule as everywhere else. With no commitment it verifies as
 *   classical-only, and every reader says so.
 *   Nobody else is trusted: a relay or IPFS gateway serving a document can omit
 *   listings, but any change to one fails the hash.
 */

export const LISTING_VERSION = 1;
export const LISTING_SEED = 'xchat-listing-v1';
export const LISTING_PROOF_PREFIX = 'xchat-listing-v1:';   // must match LISTING_PREFIX in lib.rs
export const LISTING_ACCOUNT_SIZE = 154;                     // must match XCHAT_LISTING_SIZE
export const LISTING_CID_MAX = 64;
export const LISTING_MAX_BYTES = 64 * 1024;
export const LISTING_PQ_PURPOSE = 'market-listing';
export const LISTING_KINDS = ['template', 'hosted'];

const B58 = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;
const DECIMAL = /^(0|[1-9]\d{0,8})(\.\d{1,9})?$/;
const str = (v, max) => typeof v === 'string' && v.length <= max;

/** Deterministic JSON: object keys sorted at every level, no whitespace. */
export function canonicalJson(v) {
    if (v === null || typeof v !== 'object') return JSON.stringify(v);
    if (Array.isArray(v)) return '[' + v.map(canonicalJson).join(',') + ']';
    return '{' + Object.keys(v).filter((k) => v[k] !== undefined).sort()
        .map((k) => JSON.stringify(k) + ':' + canonicalJson(v[k])).join(',') + '}';
}

const enc = (s) => new TextEncoder().encode(s);

/** Bytes the ML-DSA signature covers: the document without `sig2`. */
export function listingSigningBytes(doc) {
    const { sig2, ...rest } = doc;
    return enc(canonicalJson(rest));
}

/** Bytes that are stored on IPFS and hashed on chain: the whole canonical document. */
export function listingBytes(doc) { return enc(canonicalJson(doc)); }

/** The message the author's Ed25519 key signs in the publish_listing precompile proof. */
export function listingProofMessage(contactIdBytes, seq, hashBytes, cidStr) {
    const cid = enc(cidStr || '');
    const out = new Uint8Array(LISTING_PROOF_PREFIX.length + 32 + 8 + 32 + cid.length);
    let o = 0;
    out.set(enc(LISTING_PROOF_PREFIX), o); o += LISTING_PROOF_PREFIX.length;
    out.set(contactIdBytes, o); o += 32;
    new DataView(out.buffer).setBigUint64(o, BigInt(seq), true); o += 8;
    out.set(hashBytes, o); o += 32;
    out.set(cid, o);
    return out;
}

/** Decode an XChatListing account. Returns null if it isn't one. */
export function parseListingAccount(bytes) {
    if (!bytes || bytes.length !== LISTING_ACCOUNT_SIZE) return null;
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const cidLen = bytes[80];
    if (cidLen > LISTING_CID_MAX) return null;
    const hash = bytes.slice(48, 80);
    return {
        contactId: bytes.slice(8, 40),
        seq: dv.getBigUint64(40, true),
        hash,
        cid: new TextDecoder().decode(bytes.slice(81, 81 + cidLen)),
        updatedAt: Number(dv.getBigInt64(145, true)),
        withdrawn: cidLen === 0,
    };
}

/** Schema check. Returns a list of problems (empty = valid). */
export function validateListingDoc(doc) {
    const p = [];
    if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return ['not an object'];
    if (doc.v !== LISTING_VERSION) p.push('unsupported version');
    if (!LISTING_KINDS.includes(doc.kind)) p.push('kind must be template or hosted');
    if (!B58.test(doc.contactId || '')) p.push('contactId');
    if (!str(doc.name, 60) || !doc.name.trim()) p.push('name (1-60 chars)');
    if (!str(doc.description, 600)) p.push('description (≤600 chars)');
    if (!Array.isArray(doc.tags) || doc.tags.length > 8 || !doc.tags.every((t) => str(t, 24))) p.push('tags (≤8, ≤24 chars each)');
    if (!Array.isArray(doc.models) || doc.models.length > 8 || !doc.models.every((m) => str(m, 80))) p.push('models (≤8)');
    if (!Number.isSafeInteger(doc.seq) || doc.seq < 1) p.push('seq');
    if (!Number.isSafeInteger(doc.updatedAt)) p.push('updatedAt');
    if (doc.mlDsaPubKey !== undefined && !str(doc.mlDsaPubKey, 3000)) p.push('mlDsaPubKey');
    if (doc.kind === 'hosted') {
        if (!str(doc.relay || '', 120) || !doc.relay) p.push('relay (where the agent runs)');
        const pr = doc.price;
        if (!pr || typeof pr !== 'object' || !DECIMAL.test(String(pr.perMessageXnt)) || !Number.isSafeInteger(pr.freePerDay) || pr.freePerDay < 0 || pr.freePerDay > 10000) p.push('price {perMessageXnt, freePerDay}');
        else if (Number(pr.perMessageXnt) > 0 && !B58.test(doc.payTo || '')) p.push('payTo (wallet that receives payments)');
        if (doc.template !== undefined) p.push('hosted listings carry no template');
    } else if (doc.kind === 'template') {
        const t = doc.template;
        if (!t || typeof t !== 'object') p.push('template');
        else {
            if (!str(t.character || '', 32)) p.push('template.character');
            if (!str(t.persona || '', 4000)) p.push('template.persona (≤4000)');
            if (!Array.isArray(t.directives || []) || (t.directives || []).length > 30 || !(t.directives || []).every((d) => str(d, 500))) p.push('template.directives (≤30)');
            const kb = t.knowledge || [];
            if (!Array.isArray(kb) || kb.length > 10 || !kb.every((k) => k && str(k.title, 120) && str(k.body, 8000))) p.push('template.knowledge (≤10 entries)');
        }
        if (doc.price !== undefined || doc.payTo !== undefined) p.push('templates are free and carry no price');
    }
    return p;
}

/** Price per message in lamports (BigInt), exact — never through a float. */
export function xntToLamportsExact(dec) {
    const m = DECIMAL.exec(String(dec));
    if (!m) throw new Error('invalid XNT amount');
    const frac = (m[2] || '.').slice(1).padEnd(9, '0');
    return BigInt(m[1]) * 1_000_000_000n + BigInt(frac);
}

const eqBytes = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

/**
 * Verify a listing document against its on-chain account.
 * @param o.docBytes     raw bytes as fetched (IPFS or a relay cache)
 * @param o.account      parseListingAccount() result
 * @param o.contactIdB58 the contactId the account was found under
 * @param o.pqCommitment SHA-256 of the author's ML-DSA key from their v2 commitment, or
 *                       null if they definitively have none. Pass undefined only if the
 *                       caller could not read the chain — that REFUSES.
 * @param o.sha256, o.b64decode, o.verifyRequestPQ   injected primitives
 * @returns { ok, doc?, pq?, reason? }
 */
export function verifyListing({ docBytes, account, contactIdB58, pqCommitment, sha256, b64decode, verifyRequestPQ }) {
    if (!account) return { ok: false, reason: 'no listing on chain' };
    if (account.withdrawn) return { ok: false, reason: 'withdrawn by its owner' };
    if (pqCommitment === undefined) return { ok: false, reason: 'could not read the post-quantum commitment' };
    if (!docBytes || docBytes.length > LISTING_MAX_BYTES) return { ok: false, reason: 'document missing or too large' };
    if (!eqBytes(sha256(docBytes), account.hash)) return { ok: false, reason: 'document does not match the on-chain hash' };
    let doc;
    try { doc = JSON.parse(new TextDecoder().decode(docBytes)); } catch { return { ok: false, reason: 'not JSON' }; }
    // The hash covers the exact bytes; requiring them to BE canonical means one document
    // has one hash, so two readers can never disagree about what was signed.
    if (!eqBytes(listingBytes(doc), docBytes)) return { ok: false, reason: 'document is not canonical' };
    const problems = validateListingDoc(doc);
    if (problems.length) return { ok: false, reason: 'invalid: ' + problems.join(', ') };
    if (doc.contactId !== contactIdB58) return { ok: false, reason: 'document names a different contactId' };
    if (BigInt(doc.seq) !== account.seq) return { ok: false, reason: 'document seq does not match the chain' };

    if (pqCommitment) {
        if (!doc.mlDsaPubKey || !doc.sig2) return { ok: false, reason: 'author has a post-quantum key but the listing is not PQ-signed' };
        let pk;
        try { pk = b64decode(doc.mlDsaPubKey); } catch { return { ok: false, reason: 'bad mlDsaPubKey' }; }
        if (!eqBytes(sha256(pk), pqCommitment)) return { ok: false, reason: 'listing PQ key differs from the on-chain commitment' };
        if (!verifyRequestPQ(pk, LISTING_PQ_PURPOSE, listingSigningBytes(doc), doc.sig2)) return { ok: false, reason: 'post-quantum signature invalid' };
        return { ok: true, doc, pq: true, hashHex: hex(account.hash) };
    }
    return { ok: false, reason: 'author has no post-quantum key on X1' };
}
