/**
 * test-site-gateway.mjs — the "Ed25519 verified" badge must mean something.
 *
 * The x1dns gateway serves OTHER PEOPLE'S sites and stamps them verified or unsigned. Two
 * ways that badge was meaningless:
 *
 * 1. verifyManifestSig preferred the manifest's OWN sig_pubkey over the key bound to the
 *    domain, so whoever produced the manifest supplied both the key and the signature.
 *    "Verified" meant "internally consistent", not "published by the domain owner".
 *
 * 2. The content hash check was conditional on the manifest listing the file. A signed
 *    manifest that omitted index.html was served with a green badge and no integrity check
 *    at all — and the gateway trusts an external IPFS gateway for the bytes, which is
 *    exactly the party the hash exists to catch. Sub-resources were worse: if the manifest
 *    fetch failed, checking was skipped silently for every file.
 *
 * Lifts the real verifyManifestSig. No network.
 */
import { readFileSync } from 'fs';
import crypto from 'crypto';
import { ed25519 } from '@noble/curves/ed25519';

const src = readFileSync(new URL('../webapp/server.js', import.meta.url), 'utf8');
let pass = 0, fail = 0;
const t = (n, c, e = '') => { c ? (pass++, console.log('  ✓', n, e)) : (fail++, console.log('  ✗', n, e)); };

function cut(name) {
    const i = src.indexOf(`function ${name}(`);
    const j = src.indexOf('{', i);
    let d = 0;
    for (let k = j; k < src.length; k++) {
        if (src[k] === '{') d++; else if (src[k] === '}' && --d === 0) return src.slice(i, k + 1);
    }
    throw new Error('unbalanced');
}

const verifyEd25519 = (pub, msg, sig) => {
    try { return ed25519.verify(new Uint8Array(sig), new Uint8Array(msg), new Uint8Array(pub)); }
    catch { return false; }
};
const verifyManifestSig = new Function('verifyEd25519', 'Buffer',
    `${cut('verifyManifestSig')}return verifyManifestSig;`)(verifyEd25519, Buffer);

const sign = (priv, manifest) => {
    const { sig: _, ...rest } = manifest;
    const sorted = Object.fromEntries(Object.keys(rest).sort().map((k) => [k, rest[k]]));
    return Buffer.from(ed25519.sign(Buffer.from(JSON.stringify(sorted)), priv)).toString('base64');
};

const ownerPriv = crypto.randomBytes(32);
const ownerPub = Buffer.from(ed25519.getPublicKey(ownerPriv)).toString('base64');
const attackerPriv = crypto.randomBytes(32);
const attackerPub = Buffer.from(ed25519.getPublicKey(attackerPriv)).toString('base64');

console.log('\n[1] the badge is bound to the DOMAIN OWNER, not to the manifest');
{
    const good = { files: { 'index.html': 'aa' }, sig_pubkey: ownerPub };
    good.sig = sign(ownerPriv, good);
    t('the real owner verifies', verifyManifestSig(good, ownerPub).verified === true);

    // THE ATTACK: a self-consistent manifest signed by a key that is not the domain's.
    const forged = { files: { 'index.html': 'bb' }, sig_pubkey: attackerPub };
    forged.sig = sign(attackerPriv, forged);
    let threw = false;
    try { verifyManifestSig(forged, ownerPub); } catch { threw = true; }
    t('a manifest signed by a foreign key is REJECTED', threw,
      threw ? '' : '  <-- anyone could forge a verified badge');

    // Same forgery with the sig_pubkey field omitted: must not fall back to trusting it.
    // Throwing is the correct outcome — the caller turns it into a 403 refusal page.
    const forged2 = { files: { 'index.html': 'bb' } };
    forged2.sig = sign(attackerPriv, forged2);
    let verified2 = false, threw2 = false;
    try { verified2 = verifyManifestSig(forged2, ownerPub).verified === true; } catch { threw2 = true; }
    t('a signature by the wrong key never reads as verified', threw2 || !verified2);
}

console.log('\n[2] with no authoritative key, nothing is claimed');
{
    const selfSigned = { files: {}, sig_pubkey: attackerPub };
    selfSigned.sig = sign(attackerPriv, selfSigned);
    const r = verifyManifestSig(selfSigned, null);
    t('a self-signed manifest reads as UNSIGNED, not verified',
      r.unsigned === true && r.verified !== true);
}

console.log('\n[3] a verified badge covers every byte served');
{
    const idx = src.indexOf("app.get('/x1dns/:domain'");
    const root = src.slice(idx, src.indexOf("app.get('/x1dns/:domain/*'"));
    t('a signed manifest missing index.html is refused, not badged verified',
      /sigStatus === 'verified' && !expectedHash/.test(root));
    t('  ...with a reason naming the manifest, not a generic error',
      /Incomplete Manifest/.test(root));

    const sub = src.slice(src.indexOf("app.get('/x1dns/:domain/*'"), src.indexOf("app.get('/x1/:domain'"));
    t('a signed site refuses sub-resources the manifest does not cover',
      /pubkey && \(!manifest \|\| !manifest\.files\?\.\[filepath\]\)/.test(sub));
    t('  ...including when the manifest fetch failed entirely', /!manifest \|\|/.test(sub));
    t('unsigned sites are unaffected (they promise nothing)', /if \(pubkey && /.test(sub));
}

console.log('\n[4] third-party content stays in an opaque origin');
{
    const gw = src.slice(src.indexOf("app.get('/x1dns/:domain'"), src.indexOf("app.get('/x1/:domain'"));
    const sandboxes = (gw.match(/sandbox allow-scripts/g) || []).length;
    t('every serving path sets the sandbox CSP', sandboxes >= 3, `${sandboxes} paths`);
    // Check the DIRECTIVE, not the prose — a comment explaining that allow-same-origin is
    // deliberately omitted contains the string and made this assertion fail on correct code.
    const sandboxDirectives = gw.match(/sandbox allow-scripts[^"']*/g) || [];
    t('  ...and never grants allow-same-origin',
      sandboxDirectives.length > 0 && sandboxDirectives.every((d) => !d.includes('allow-same-origin')),
      'that would put third-party JS on the relay origin, with the app\'s localStorage');
    t('path traversal is rejected before any filesystem join',
      /filepath\.includes\('\.\.'\) \|\| filepath\.startsWith\('\/'\)/.test(gw));
}

console.log('\n[5] /api/content — the relay CDN serves third-party content too');
{
    // This route was missed while /x1dns/ was guarded at three separate points. It serves
    // arbitrary IPFS content by CID, unauthenticated, with getMime returning text/html —
    // so without a sandbox it renders at the RELAY ORIGIN, where the global CSP allows
    // 'unsafe-inline' script. Anyone can pin a file to IPFS, so the attack was simply:
    // publish evil.html, send someone /api/content/<cid>/evil.html, read their
    // localStorage (plaintext soft-wallet seed pre-passkey) and call /api/* as them.
    const cdn = src.slice(src.indexOf("app.get('/api/content/:cid/*'"),
                          src.indexOf("app.post('/api/relay/site-announce'"));
    const sends = (cdn.match(/return res\.send\(/g) || []).length;
    const sandboxes = (cdn.match(/sandbox allow-scripts/g) || []).length;
    t('every content-serving path in the CDN sets the sandbox CSP',
      sandboxes >= sends && sends > 0, `${sandboxes} sandbox / ${sends} send`);
    t('  ...and never grants allow-same-origin',
      !(cdn.match(/sandbox allow-scripts[^"']*/g) || []).some((d) => d.includes('allow-same-origin')));
    t('path traversal is still rejected',
      /filepath\.includes\('\.\.'\)/.test(cdn) && /startsWith\(resolvePath\(IPFS_CACHE_DIR\)/.test(cdn));
    t('the CID format is validated before any path join', /Invalid CID format/.test(cdn));
}

console.log('\n[keep] published sites outlive the 30-day pin leases');
{
    const a = src.indexOf('const pinLeases = new Map()'), b = src.indexOf('setTimeout(() => sweepPins()');
    const DAY = 86_400_000, calls = [], pinned = new Set(['live', 'old', 'file', 'peer']);
    const sizes = { vault: 5000, huge: 1e12 };
    const siteMap = new Map([['quiz.x1', { cid: 'live' }], ['new.x1', { cid: 'vault' }], ['big.x1', { cid: 'huge' }], ['far.x1', { cid: 'peer' }]]);
    const namesMap = new Map([['quiz.x1', {}], ['new.x1', {}], ['big.x1', {}], ['far.x1', { peerSource: 'other' }]]);
    const post = async (url) => {
        const cid = decodeURIComponent(url.match(/arg=([^&]+)/)?.[1] || '').replace('/ipfs/', '');
        const op = url.match(/v0\/([a-z/]+)/)[1]; calls.push(`${op} ${cid}`);
        if (op === 'pin/rm') pinned.delete(cid);
        if (op === 'pin/add') pinned.add(cid);
        if (op === 'pin/ls' && !pinned.has(cid)) return { statusCode: 500, body: Buffer.from('not pinned') };
        return { statusCode: 200, body: Buffer.from(JSON.stringify({ CumulativeSize: sizes[cid], RepoSize: 1 })) };
    };
    const M = new Function('siteMap', 'namesMap', 'ipfsDaemonPost', 'IPFS_API_URL', 'IPFS_PIN_TTL_MS', 'IPFS_MAX_PIN_BYTES', 'ipfsRepoFull', '_repoSizeCache', 'atomicWrite', 'PIN_LEASES_FILE', 'readFileSync', 'console',
        src.slice(a, b) + '; return { pinLeases, sweepPins };')(siteMap, namesMap, post, 'http://x', 30 * DAY, 64 * 1024 * 1024, async () => false, {}, async () => {}, '', () => '{}', { log() {} });
    for (const c of ['live', 'old', 'file', 'peer']) M.pinLeases.set(c, Date.now() - 1);
    await M.sweepPins();
    t('an expired lease on a live named site is renewed, not removed', pinned.has('live') && M.pinLeases.get('live') > Date.now() + 29 * DAY);
    t('a replaced version and ordinary files still expire', !pinned.has('old') && !pinned.has('file') && !M.pinLeases.has('old'));
    t('a site this node lacks (uploaded to vault) gets pinned', pinned.has('vault') && M.pinLeases.has('vault'));
    t('an oversized site is not pinned', !pinned.has('huge'));
    t('a name synced from another relay is not kept here', !pinned.has('peer'));
    siteMap.set('quiz.x1', { cid: 'vault' }); M.pinLeases.set('live', Date.now() - 1);
    await M.sweepPins();
    t('after a republish the old version expires', !pinned.has('live') && pinned.has('vault'));
}

console.log(`\n${pass}/${pass + fail} checks passed`);
process.exit(fail ? 1 : 0);
