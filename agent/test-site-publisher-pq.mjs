/**
 * test-site-publisher-pq.mjs — post-quantum signing for xchat-publish and PQ verification in
 * the X1 extension, the x1-bootstrap resolver and the relay gateway. Offline.
 *
 * Runs the REAL CLI (dry run, --manifest-out), the REAL shared verifier, and the REAL
 * committed browser bundles, so a stale bundle or a drifted runtime fails here.
 *
 * Optional live half: PQ_RPC=http://127.0.0.1:<port> against a validator running
 * xchat_pq_v2 checks a commitment made by the CLI (see test-site-publisher-pq-e2e.sh).
 */
import { execFileSync } from 'child_process';
import { mkdtempSync, writeFileSync, readFileSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { createHash } from 'crypto';
import { Keypair, PublicKey } from '@solana/web3.js';
import { ed25519 } from '@noble/curves/ed25519';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';

import * as S from '../tools/site-pq/site-publisher-pq.mjs';
import { deriveMlDsaKeypair, mlDsaKeyHash, signManifestHybrid, b64encode } from '../webapp/public/xchat-pq-crypto.js';
import { deriveSignKeyPDA, derivePqSigningPDAV2 } from './agent-anchor.js';

const ROOT = new URL('..', import.meta.url).pathname;
let pass = 0, fail = 0;
const ok = (label, cond, extra = '') => {
    if (cond) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${label}`); }
    else      { fail++; console.log(`  \x1b[31m✗ ${label}\x1b[0m ${extra}`); }
};
const throws = (fn, re) => { try { fn(); return false; } catch (e) { return re ? re.test(e.message) : true; } };
const athrows = async (fn, re) => { try { await fn(); return false; } catch (e) { return re ? re.test(e.message) : true; } };
const sha = (b) => new Uint8Array(createHash('sha256').update(b).digest());
const PROG = S.XCHAT_PQ_V2_PROGRAM_ID;

// ── Fixtures ──────────────────────────────────────────────────────────────────
const tmp = mkdtempSync(join(tmpdir(), 'site-pq-'));
const kp = Keypair.generate();
writeFileSync(join(tmp, 'kp.json'), JSON.stringify(Array.from(kp.secretKey)));
execFileSync('mkdir', ['-p', join(tmp, 'site/css')]);
writeFileSync(join(tmp, 'site/index.html'), '<h1>pq</h1>');
writeFileSync(join(tmp, 'site/css/a.css'), 'body{}');
execFileSync(process.execPath, [join(ROOT, 'tools/xchat-publish.js'), join(tmp, 'site'), '--keypair', join(tmp, 'kp.json'),
    '--dry-run', '--manifest-out', join(tmp, 'manifest.json')], { stdio: 'pipe' });
const manifest = JSON.parse(readFileSync(join(tmp, 'manifest.json'), 'utf8'));
const edSeed = kp.secretKey.slice(0, 32);
const edPub  = kp.publicKey.toBytes();
const myHash = mlDsaKeyHash(deriveMlDsaKeypair(edSeed).mlDsaPubKey);

const acct = (owner, parts) => {
    const data = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let o = 0; for (const p of parts) { data.set(p, o); o += p.length; }
    return { owner, data };
};
const disc = (n) => sha(new TextEncoder().encode('account:' + n)).slice(0, 8);
const i64 = (n) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigInt64(0, BigInt(n), true); return b; };
const pid = S.publisherIdFor(edPub);
const bindFor  = (signPub, id = pid, owner = PROG) => acct(owner, [disc('XChatSignKey'), id, signPub, i64(1), [254]]);
const pqFor    = (hash, id = pid, owner = PROG) => acct(owner, [disc('XChatPqKey'), id, hash, [1], i64(1796000000), [253]]);
const committed = { found: true, keyHash: myHash, anchoredAt: 1796000000 };

console.log('\n[1] the CLI signs both halves, and the Ed25519 half still satisfies old verifiers');
{
    ok('manifest carries ml_dsa_pubkey + ml_dsa_sig + sig',
        typeof manifest.ml_dsa_pubkey === 'string' && typeof manifest.ml_dsa_sig === 'string' && typeof manifest.sig === 'string');
    ok('ml_dsa_pubkey is the key derived from the keypair seed', manifest.ml_dsa_pubkey === b64encode(deriveMlDsaKeypair(edSeed).mlDsaPubKey));
    const { sig: _s, ...rest } = manifest;
    const legacyCanon = new TextEncoder().encode(JSON.stringify(Object.fromEntries(Object.keys(rest).sort().map((k) => [k, rest[k]]))));
    ok('Ed25519 sig verifies under the legacy "everything except sig" canonicalisation',
        ed25519.verify(Buffer.from(manifest.sig, 'base64'), legacyCanon, edPub));
    ok('…which covers ml_dsa_sig (stripping it breaks Ed25519)', (() => {
        const { sig: _a, ml_dsa_sig: _b, ...r } = manifest;
        const c = new TextEncoder().encode(JSON.stringify(Object.fromEntries(Object.keys(r).sort().map((k) => [k, r[k]]))));
        return !ed25519.verify(Buffer.from(manifest.sig, 'base64'), c, edPub);
    })());
    ok('same format as signManifestHybrid: an identity-signed manifest passes the same verifier', (() => {
        const m2 = { ...manifest }; delete m2.sig; delete m2.ml_dsa_sig;
        signManifestHybrid(m2, edSeed);
        return S.verifyManifestPq(m2, { found: true, keyHash: myHash }).pq === true;
    })());
}

console.log('\n[2] PDA + layout parity with the deployed program and the other runtimes');
{
    const web3Bind = PublicKey.findProgramAddressSync([Buffer.from('xchat-sign-v1'), pid], new PublicKey(PROG))[0].toBase58();
    const web3Pq   = PublicKey.findProgramAddressSync([Buffer.from('xchat-pq-sign-v2'), pid], new PublicKey(PROG))[0].toBase58();
    const p = S.publisherPdas(edPub);
    ok('binding PDA matches @solana/web3.js', p.bindPda === web3Bind);
    ok('commitment PDA matches @solana/web3.js', p.pqPda === web3Pq);
    ok('…and the Node agent\'s derivations', deriveSignKeyPDA(pid).toBase58() === p.bindPda && derivePqSigningPDAV2(pid).toBase58() === p.pqPda);
    ok('publisherId = SHA-256("xchat-site-publisher-v1:" ‖ edPub)',
        Buffer.from(pid).equals(Buffer.from(sha(Buffer.concat([Buffer.from('xchat-site-publisher-v1:'), Buffer.from(edPub)])))));
    const lib = readFileSync(join(ROOT, 'programs/xchat_pq_v2/src/lib.rs'), 'utf8');
    ok('program still has the two account structs this relies on', /pub struct XChatSignKey/.test(lib) && /pub struct XChatPqKey/.test(lib));
    ok('different keys → different publisher IDs', !Buffer.from(S.publisherIdFor(Keypair.generate().publicKey.toBytes())).equals(Buffer.from(pid)));
}

console.log('\n[3] commitment parsing — squats and foreign accounts are never obeyed');
{
    const other = Keypair.generate().publicKey.toBytes();
    ok('nothing on chain → classical', S.parsePublisherCommitment(edPub, null, null).found === false);
    ok('binding to SOMEONE ELSE\'S key → ignored, flagged squatted',
        (() => { const r = S.parsePublisherCommitment(edPub, bindFor(other), pqFor(sha(new Uint8Array([9])))); return !r.found && r.squatted; })());
    ok('binding owned by another program → ignored', S.parsePublisherCommitment(edPub, bindFor(edPub, pid, 'Fake111111111111111111111111111111111111111'), pqFor(myHash)).found === false);
    ok('binding for a different id → ignored', S.parsePublisherCommitment(edPub, bindFor(edPub, sha(new Uint8Array([1]))), pqFor(myHash)).found === false);
    ok('binding but no commitment yet → classical, bound', (() => { const r = S.parsePublisherCommitment(edPub, bindFor(edPub), null); return !r.found && r.bound; })());
    ok('commitment with a wrong discriminator → ignored', (() => {
        const bad = pqFor(myHash); bad.data[0] ^= 1; return !S.parsePublisherCommitment(edPub, bindFor(edPub), bad).found; })());
    const good = S.parsePublisherCommitment(edPub, bindFor(edPub), pqFor(myHash));
    ok('binding + commitment → found, with the hash and timestamp', good.found && Buffer.from(good.keyHash).equals(Buffer.from(myHash)) && good.anchoredAt === 1796000000);
}

console.log('\n[4] enforcement');
{
    ok('valid hybrid manifest + commitment → post-quantum', S.verifyManifestPq(manifest, committed).pq === true);
    ok('no commitment → classical only (never reported as PQ)', S.verifyManifestPq(manifest, { found: false }).pq === false);
    const stripped = { ...manifest }; delete stripped.ml_dsa_sig; delete stripped.ml_dsa_pubkey;
    ok('commitment exists but PQ fields stripped → REFUSED', throws(() => S.verifyManifestPq(stripped, committed), /no post-quantum signature/));

    // The attack this exists for: someone who recovered the Ed25519 scalar re-signs a
    // substituted manifest with a fresh ML-DSA key of their own. Both signatures are valid.
    const evil = { ...manifest, files: { 'index.html': 'f'.repeat(64) } };
    delete evil.sig; delete evil.ml_dsa_sig;
    const attackerSeed = new Uint8Array(32).fill(7);
    const atk = ml_dsa65.keygen(attackerSeed);
    evil.ml_dsa_pubkey = b64encode(atk.publicKey);
    signManifestHybrid(evil, edSeed);   // re-signs Ed25519 with the "broken" key…
    const d = new TextEncoder().encode(S.SITE_MANIFEST_PQ_DOMAIN), body = S.manifestPqCanonical(evil);
    const msg = new Uint8Array(d.length + body.length); msg.set(d); msg.set(body, d.length);
    evil.ml_dsa_sig = b64encode(ml_dsa65.sign(sha(msg), atk.secretKey));   // …and ML-DSA with its own key
    delete evil.sig; evil.sig = b64encode(ed25519.sign(new TextEncoder().encode(JSON.stringify(
        Object.fromEntries(Object.keys(evil).filter((k) => k !== 'sig').sort().map((k) => [k, evil[k]])))), edSeed));
    ok('attacker with the Ed25519 key + their own ML-DSA key → REFUSED (hash ≠ commitment)',
        throws(() => S.verifyManifestPq(evil, committed), /does not match/));
    ok('…while the same manifest would pass if nothing were committed (why the anchor matters)', S.verifyManifestPq(evil, { found: false }).pq === false);

    const tampered = { ...manifest, files: { ...manifest.files, 'index.html': '0'.repeat(64) } };
    ok('file list changed after signing → ML-DSA signature invalid', throws(() => S.verifyManifestPq(tampered, committed), /invalid/));
    const badSig = { ...manifest, ml_dsa_sig: manifest.ml_dsa_sig.replace(/^./, (c) => (c === 'A' ? 'B' : 'A')) };
    ok('one flipped ML-DSA byte → invalid', throws(() => S.verifyManifestPq(badSig, committed), /invalid/));
    ok('truncated key → refused', throws(() => S.verifyManifestPq({ ...manifest, ml_dsa_pubkey: manifest.ml_dsa_pubkey.slice(0, 100) }, committed), /wrong length/));
    ok('RPC failure propagates (lookup throws, never "no commitment")',
        await athrows(() => S.lookupPublisherPqCommitment(edPub, async () => { throw new Error('boom'); }), /boom/));
    ok('malformed RPC answer → throws', await athrows(() => S.lookupPublisherPqCommitment(edPub, async () => ({ value: [] })), /malformed/));
    const lookedUp = await S.lookupPublisherPqCommitment(edPub, async (m, p) => ({ value: [
        { owner: PROG, data: [Buffer.from(bindFor(edPub).data).toString('base64'), 'base64'] },
        { owner: PROG, data: [Buffer.from(pqFor(myHash).data).toString('base64'), 'base64'] }] }));
    ok('lookup asks for exactly the binding and commitment PDAs, decodes them', lookedUp.found && Buffer.from(lookedUp.keyHash).equals(Buffer.from(myHash)));
}

console.log('\n[5] the shipped browser bundles are current and behave identically');
{
    const built = join(tmp, 'b.js');
    execFileSync(join(ROOT, 'node_modules/.bin/esbuild'), [join(ROOT, 'tools/site-pq/site-publisher-pq.mjs'), '--bundle', '--format=esm',
        '--platform=browser', '--target=es2020', '--minify', '--legal-comments=inline',
        '--banner:js=// GENERATED by tools/site-pq/build.sh from tools/site-pq/site-publisher-pq.mjs — do not edit.',
        `--outfile=${built}`, '--log-level=warning'], { cwd: ROOT });
    const fresh = readFileSync(built);
    for (const f of ['x1-extension/vendor/site-publisher-pq.js', 'x1-bootstrap/site-publisher-pq.js']) {
        ok(`${f} matches a fresh build (run tools/site-pq/build.sh if not)`, fresh.equals(readFileSync(join(ROOT, f))));
        ok(`${f} has no bare imports (loads without an importmap)`, !/\bfrom\s*["'][^."'/]/.test(readFileSync(join(ROOT, f), 'utf8')));
    }
    const B = await import(join(ROOT, 'x1-bootstrap/site-publisher-pq.js'));
    ok('bundle: valid → PQ', B.verifyManifestPq(manifest, committed).pq === true);
    ok('bundle: stripped → refused', throws(() => B.verifyManifestPq(stripped(), committed)));
    ok('bundle: same PDAs as the source', B.publisherPdas(edPub).pqPda === S.publisherPdas(edPub).pqPda);
    function stripped() { const m = { ...manifest }; delete m.ml_dsa_sig; return m; }
}

console.log('\n[6] bootstrap: the manifest\'s own key is no longer trusted');
{
    const { verifyManifest } = await import(join(ROOT, 'x1-bootstrap/manifestVerifier.js'));
    const key = Buffer.from(edPub).toString('base64');
    ok('verifies against the record\'s key', (await verifyManifest(manifest, key)).verified === true);
    ok('no key in the record → unsigned, even though the manifest is signed', (await verifyManifest(manifest, null)).unsigned === true);
    const atk = Keypair.generate();
    const forged = { ...manifest, sig_pubkey: Buffer.from(atk.publicKey.toBytes()).toString('base64') };
    delete forged.sig;
    forged.sig = Buffer.from(ed25519.sign(new TextEncoder().encode(JSON.stringify(
        Object.fromEntries(Object.keys(forged).sort().map((k) => [k, forged[k]])))), atk.secretKey.slice(0, 32))).toString('base64');
    ok('substituted manifest self-signed by another key → REFUSED (was "VERIFIED")', await athrows(() => verifyManifest(forged, key), /does not belong/));
    const { sig_pubkey: _x, ...noKey } = forged;
    ok('…also when it omits sig_pubkey entirely', await athrows(() => verifyManifest(noKey, key), /invalid/));
    const { sig: _y, ...unsigned } = manifest;
    ok('record has a key but manifest is unsigned → refused', await athrows(() => verifyManifest(unsigned, key), /requires a signed manifest/));
}

console.log('\n[7] extension: real record layout, record key authoritative, PQ wired in');
{
    const R = await import(join(ROOT, 'x1-extension/resolver.js'));
    const str = (s) => { const b = Buffer.from(s); const l = Buffer.alloc(4); l.writeUInt32LE(b.length); return Buffer.concat([l, b]); };
    const rec = Buffer.concat([Buffer.from(disc('X1NsRecord')), Buffer.alloc(32, 3), str('vero.x1'), str('relay.example'), str('bafyabc'),
        Buffer.from(edPub), Buffer.alloc(16)]);
    const p = R.parseX1NsAccountData(new Uint8Array(rec));
    ok('parses the deployed program\'s layout (owner, name, relay, cid, key)',
        p && p.name === 'vero.x1' && p.relayDomain === 'relay.example' && p.contentCid === 'bafyabc' && p.sigPubkey === Buffer.from(edPub).toString('base64'));
    const wrong = Buffer.from(rec); wrong[0] ^= 1;
    ok('wrong discriminator → not a record', R.parseX1NsAccountData(new Uint8Array(wrong)) === null);
    const zero = Buffer.concat([rec.subarray(0, rec.length - 48), Buffer.alloc(48)]);
    ok('all-zero key → unsigned record', R.parseX1NsAccountData(new Uint8Array(zero)).sigPubkey === null);
    const src = readFileSync(join(ROOT, 'x1-extension/resolver.js'), 'utf8');
    ok('PQ enforced after Ed25519, only when the record has a key', /if \(sigPubkeyB64\) pq = await enforcePostQuantum/.test(src));
    ok('RPC failure is a refusal (pq_check_failed), not a pass', /pq_check_failed/.test(src));
    const mf = JSON.parse(readFileSync(join(ROOT, 'x1-extension/manifest.json'), 'utf8'));
    ok('extension CSP + host permissions allow the mainnet RPC',
        mf.content_security_policy.extension_pages.includes('https://rpc.mainnet.x1.xyz') && mf.host_permissions.includes('https://rpc.mainnet.x1.xyz/*'));
}

console.log('\n[8] relay gateway enforces the same rule');
{
    const src = readFileSync(join(ROOT, 'webapp/server.js'), 'utf8');
    const calls = src.match(/verifyManifestSig\(manifest, pubkey, siteMlDsaPubKey \|\| null\);\s*\n\s*(sigStatus[^\n]*\n\s*)?(if \([a-z.]+verified && !siteMlDsaPubKey\) await|sitePq = result\.verified && \(!!siteMlDsaPubKey \|\| \(await) enforcePublisherPq/g) || [];
    ok('a site without a post-quantum signature is never shown as fully verified', /const badgeColor  = sitePq \?/.test(src) && /classical signature only/.test(src));
    ok('both gateway routes check the publisher commitment after Ed25519', calls.length === 2, `found ${calls.length}`);
    ok('chain unreadable → 503, never served as verified', (src.match(/e\.code === 'rpc' \? 503 : 403/g) || []).length === 2);
    ok('uses the shared verifier, not a copy', /from '\.\.\/tools\/site-pq\/site-publisher-pq\.mjs'/.test(src));
}

if (process.env.PQ_RPC) {
    console.log(`\n[9] live: commitment made by the CLI, read back from ${process.env.PQ_RPC}`);
    const pub = new Uint8Array(Buffer.from(process.env.PQ_PUBLISHER_B64, 'base64'));
    const m = JSON.parse(readFileSync(process.env.PQ_MANIFEST, 'utf8'));
    const c = await S.lookupPublisherPqCommitment(pub, S.fetchRpc(process.env.PQ_RPC));
    ok('commitment found on chain', c.found === true);
    ok('published manifest verifies as post-quantum against it', S.verifyManifestPq(m, c).pq === true);
    const stripped = { ...m }; delete stripped.ml_dsa_sig;
    ok('…and the same manifest without ML-DSA is refused', throws(() => S.verifyManifestPq(stripped, c)));
}

rmSync(tmp, { recursive: true, force: true });
console.log(`\n${pass} passed, ${fail} failed`);
if (fail) process.exit(1);
