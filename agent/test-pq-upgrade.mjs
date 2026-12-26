/**
 * test-pq-upgrade.mjs — full post-quantum upgrade (December 2026).
 *
 * Threat model: assume the private scalar of ANY X25519 / Ed25519 / P-256 public key can be
 * recovered. Each section proves one classical-only path is gone or now also requires a
 * post-quantum primitive. Source-level assertions extract whole function bodies so they
 * don't break when logging is added.
 *
 * No network. Run: node agent/test-pq-upgrade.mjs
 */
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
    deriveIdentity, deriveStealthAddressV2, claimStealthAddressV2, claimStealthAddress,
    b58encode, b64encode, deriveMlDsaKeypair, signRequestPQ, verifyRequestPQ, signRawPQ, signManifestHybrid,
} from '../webapp/public/xchat-pq-crypto.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import crypto from 'node:crypto';
import { ed25519 } from '@noble/curves/ed25519';
const ed25519Verify = (sig, msg, pub) => ed25519.verify(sig, msg, pub);

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const src  = (p) => readFileSync(join(ROOT, p), 'utf8');

let pass = 0, fail = 0;
export const ok = (label, cond) => {
    if (cond) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${label}`); }
    else      { fail++; console.log(`  \x1b[31m✗ ${label}\x1b[0m`); }
};
const section = (s) => console.log(`\n\x1b[36m${s}\x1b[0m`);
const eq = (a, b) => Buffer.from(a).equals(Buffer.from(b));

/** Body of `function name(` / `name(` / `name = async function(` — brace-matched. */
function fnBody(text, signature) {
    const i = text.indexOf(signature);
    if (i < 0) return '';
    const open = text.indexOf('{', i);
    let depth = 0;
    for (let j = open; j < text.length; j++) {
        if (text[j] === '{') depth++;
        else if (text[j] === '}' && --depth === 0) return text.slice(open, j + 1);
    }
    return '';
}
/** Strip // line comments and block comments so assertions only see code. Safe for these
 *  files: neither contains a string literal holding comment markers in the bodies checked. */
const code = (s) => s.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:'"`])\/\/.*$/gm, '$1');

const alice = deriveIdentity(new Uint8Array(64).fill(31));
const bob   = deriveIdentity(new Uint8Array(64).fill(42));

// ─────────────────────────────────────────────────────────────────────────────
section('[1] Stealth payments v2 — ML-KEM-768, no curve');

const sv2 = deriveStealthAddressV2(bob.mlKemPubKey);
ok('KEM ciphertext is 1088 bytes', sv2.stealthKemCt.length === 1088);
const claimed = claimStealthAddressV2(bob.mlKemSecretKey, sv2.stealthKemCt);
ok('recipient recovers the same one-time address', eq(claimed.stealthPubKey, sv2.stealthPubKey));
const wrong = claimStealthAddressV2(alice.mlKemSecretKey, sv2.stealthKemCt);
ok('a different identity derives a DIFFERENT address (implicit rejection, caller detects mismatch)',
   !eq(wrong.stealthPubKey, sv2.stealthPubKey));
const sv2b = deriveStealthAddressV2(bob.mlKemPubKey);
ok('two payments to the same recipient are unlinkable (fresh address each time)',
   b58encode(sv2.stealthPubKey) !== b58encode(sv2b.stealthPubKey));
let threw = false;
try { deriveStealthAddressV2(bob.signPubKey); } catch { threw = true; }
ok('refuses a non-ML-KEM key (an Ed25519 key cannot be passed by mistake)', threw);
ok('v1 claim still exists for payments already sent', typeof claimStealthAddress === 'function');

const xchat = src('webapp/public/xchat.js');
const cryptoSrc = src('webapp/public/xchat-pq-crypto.js');
ok('crypto module no longer exports a v1 stealth SENDER', !/export function deriveStealthAddress\(/.test(cryptoSrc));
ok('xchat.js never derives a v1 stealth address', !/deriveStealthAddress\(/.test(code(xchat)));
ok('payment confirmations carry stealthKemCt, not stealthEphPub',
   (code(xchat).match(/stealthKemCt: b64encode/g) || []).length === 2
   && !/stealthEphPub:\s*b64encode/.test(code(xchat)));

// ─────────────────────────────────────────────────────────────────────────────
section('[2] Files — no classical send path');

const upload = code(fnBody(xchat, 'async function uploadFile('));
ok('uploadFile found', upload.length > 200);
ok('uploadFile never derives X25519 keys', !/edwardsToMontgomery|x25519/i.test(upload));
ok('uploadFile never calls the v1/v2 encryptor', !/encryptAndUpload\(/.test(upload));
ok('uploadFile refuses a contact without an ML-KEM key', /if \(!contact\.mlKemPubKey\)\s*\{\s*throw/.test(upload));
ok('crypto module no longer exports deriveConvKey (static X25519)', !/export function deriveConvKey\(/.test(cryptoSrc));

// ─────────────────────────────────────────────────────────────────────────────
section('[3] Call signals — ML-DSA always required');

const calls = src('webapp/public/xchat-calls.js');
const verify = code(fnBody(calls, 'async function verifyIncomingSignal('));
ok('verifyIncomingSignal found', verify.length > 200);
ok('the peer\'s key is fetched first when it is not stored', /await window\.xchat\?\.ensurePeerPqKey\?\.\(fromAddress\)/.test(verify));
ok('xchat.js exposes ensurePeerPqKey', /async ensurePeerPqKey\(contactId\)/.test(xchat));
ok('no remaining "treating as an un-upgraded client" acceptance of a bad PQ sig',
   !/un-upgraded client/.test(verify));

// Behavioural check: lift the real function and run it against stubs.
{
    const body = fnBody(calls, 'async function verifyIncomingSignal(');
    const toasts = [];
    const make = (knows, pqResult) => {
        const ctx = {
            window: { xchat: {
                getMyContactId: () => 'ME',
                verifyPeerSignal: () => 'ok',
                verifyPeerSignalPQ: () => pqResult,
                ensurePeerPqKey: async () => knows,
            } },
            sha256Hex: async () => 'h',
            showCallToast: (m) => toasts.push(m), TextEncoder, console: { warn() {}, error() {}, log() {} },
            Date, Math,
        };
        // eslint-disable-next-line no-new-func
        return new Function(...Object.keys(ctx), `return async function verifyIncomingSignal(fromAddress, wireText, sigV2, timestamp, sigV3) ${body}`)(...Object.values(ctx));
    };
    const now = Math.floor(Date.now() / 1000);
    const sdp = '{"sdp":"v=0"}';
    ok('known PQ key + valid ML-DSA → accepted', await make(true, 'ok')('P', sdp, 's', now, 'q') === true);
    ok('known PQ key + INVALID ML-DSA → refused', await make(true, 'bad')('P', sdp, 's', now, 'q') === false);
    ok('known PQ key + MISSING ML-DSA → refused (strip attack)', await make(true, 'ok')('P', sdp, 's', now, null) === false);
    ok('known PQ key + missing ML-DSA on a non-SDP signal → refused too', await make(true, 'ok')('P', '{"candidate":1}', 's', now, null) === false);
    ok('no PQ key obtainable → refused', await make(false, 'no-key')('P', sdp, 's', now, 'q') === false);
}

// ─────────────────────────────────────────────────────────────────────────────
section('[4] Messages — never accepted on Ed25519 alone');

const pi = code(fnBody(xchat, 'async function processIncomingMessage('));
ok('processIncomingMessage fetches the key when none is stored',
   /if \(!senderMlDsaPub\)\s*\{\s*const pq = await requirePeerPqKey\(/.test(pi));
ok('a refusal drops the message', /pq\.status === 'refuse'[\s\S]{0,200}return null;/.test(pi));
{   // the real function: only a vetted key gets through
    const run = async (relayKey, vet) => { const contacts = new Map([['P', {}]]); let lookups = 0;
        const f = new Function('state', 'lookupContactKey', 'vetPeerPqKey', 'persistContact', '_pqKeyMissingAt', `return async function requirePeerPqKey(contactId) ${fnBody(xchat, 'async function requirePeerPqKey(')}`)(
            { contacts }, async () => { lookups++; return { mlDsaPubKey: relayKey }; }, vet, () => {}, new Map());
        const r = [await f('P'), await f('P')]; return { s: r[0].status, stored: contacts.get('P').mlDsaPubKey, lookups }; };
    let r = await run('K', async (_, k) => k); ok('vetted key → stored and used', r.s === 'ok' && r.stored === 'K');
    r = await run('K', async () => null); ok('key that fails the chain check (or unreadable chain) → refused, not stored', r.s === 'refuse' && !r.stored);
    r = await run(undefined, async (_, k) => k || null); ok('relay has no key → refused; a flood costs one lookup', r.s === 'refuse' && r.lookups === 1);
    ok('vetPeerPqKey refuses when the chain cannot be read', /catch[\s\S]{0,900}return null/.test(code(fnBody(xchat, 'async function vetPeerPqKey('))));
}

const nodeAgent = src('agent/xchat-agent.js');
const gck = code(fnBody(nodeAgent, 'async function getContactKeys('));
ok('Node agent vets peer ML-DSA keys against the chain', /lookupPqSigningAnchor\(/.test(gck));
const bAgent = src('webapp/public/xchat-browser-agent.js');
const kf = code(fnBody(bAgent, 'async _keysFor('));
ok('browser agent vets peer ML-DSA keys against the chain', /lookupPqSigningAnchor\(/.test(kf));

// ─────────────────────────────────────────────────────────────────────────────
section('[5] Relay requests — ML-DSA companion required once a key is on file');

const server = src('webapp/server.js');
const lift = (name) => {
    const i = server.indexOf(`function ${name}(`);
    return server.slice(i, i + fnBody(server.slice(i), `function ${name}(`).length + server.slice(i).indexOf('{'));
};
const prefix = server.match(/const MLDSA_REQ_DOMAIN_PREFIX = '([^']+)'/)?.[1];
ok('relay and client use the same request-domain prefix',
   prefix && cryptoSrc.includes(`export const MLDSA_REQ_DOMAIN_PREFIX = '${prefix}'`));
// eslint-disable-next-line no-new-func
const requirePqSig = new Function('ml_dsa65', 'crypto', 'Buffer', 'MLDSA_PUBKEY_LEN', 'MLDSA_SIG_LEN', 'MLDSA_REQ_DOMAIN_PREFIX',
    `${lift('pqPurposeDigest')}\n${lift('verifyMlDsa')}\n${lift('requirePqSig')}\nreturn requirePqSig;`)
    (ml_dsa65, crypto, Buffer, 1952, 3309, prefix);
const ak = deriveMlDsaKeypair(alice.signPrivKey);
const withPq = { mlDsaPubKey: b64encode(ak.mlDsaPubKey) };
const msg = new TextEncoder().encode('archive-hint:A:B:cid:1');
const good = signRequestPQ(ak.mlDsaSecretKey, 'archive-hint', msg);
ok('client signature verifies on the relay (byte-identical digest)', requirePqSig(withPq, 'archive-hint', msg, good) === true);
ok('missing sig2 refused when the identity has a PQ key', requirePqSig(withPq, 'archive-hint', msg, undefined) === false);
ok('signature for another purpose refused (no cross-endpoint replay)',
   requirePqSig(withPq, 'claim-name', msg, good) === false);
ok('call-signal ML-DSA signature cannot stand in for a request signature',
   requirePqSig(withPq, 'archive-hint', msg, signRawPQ(ak.mlDsaSecretKey, msg)) === false);
ok('tampered body refused', requirePqSig(withPq, 'archive-hint', new TextEncoder().encode('archive-hint:A:B:cid:2'), good) === false);
ok('identity without a PQ key on file → refused', requirePqSig({}, 'archive-hint', msg, good) === false && requirePqSig(undefined, 'archive-hint', msg, good) === false);
ok('verifyRequestPQ agrees with the relay', verifyRequestPQ(ak.mlDsaPubKey, 'archive-hint', msg, good)
   && !verifyRequestPQ(ak.mlDsaPubKey, 'claim-name', msg, good));

const purposes = ['identity-update', 'archive-hint', 'archive-hint-read', 'claim-name', 'agent-declare',
                  'agent-undeclare', 'agent-topup', 'agent-llm', 'agent-web-fetch'];
// requirePqSigChain also refuses Ed25519-only when the stored entry lacks the key but the chain holds one.
for (const p of purposes) ok(`relay requires sig2 for "${p}"`, new RegExp(`await requirePqSigChain\\([^)]*'${p}'`).test(server));
ok('no endpoint still uses the stored-entry-only check', !/[^.\w]requirePqSig\((?!identity, purpose)/.test(server.replace(/function requirePqSig\(/, '')));
ok('relay refuses call signals without sigV2, and any without a valid ML-DSA sigV3',
   /\} else \{\s*return res\.status\(401\)\.json\(\{ error: '[^']*sigV2/.test(server) && /!fromIdentity\.mlDsaPubKey \|\| !verifyMlDsa\(fromIdentity\.mlDsaPubKey, 'xchat-mldsa-signal-v1'/.test(server));
ok('CORS allows the X-Xchat-Sig2 header', /Access-Control-Allow-Headers'[^)]*X-Xchat-Sig2/.test(server));

const archive = src('webapp/public/xchat-archive.js');
const callers = [
    ['browser: archive-hint POST',      archive, /signRequestPQ\('archive-hint', msg\)/],
    ['browser: archive-hint read',      archive, /'X-Xchat-Sig2': window\.xchat\.signRequestPQ\('archive-hint-read'/],
    ['browser: claim-name',             xchat,   /'claim-name', claimMsg\)/],
    ['browser: identity-update',        xchat,   /'identity-update', msg\)/],
    ['Node agent: web-fetch',           src('agent/tools-browse.js'), /'agent-web-fetch', fetchMsg\)/],
    ['Node agent: claim-name',          src('agent/tools-web.js'),    /'claim-name', claimMsg\)/],
    ['browser agent: web-fetch',        bAgent,  /'agent-web-fetch', fetchMsg\)/],
    ['browser agent: claim-name',       bAgent,  /'claim-name', claimMsg\)/],
];
for (const [label, text, re] of callers) ok(`${label} sends sig2`, re.test(code(text)));

// ─────────────────────────────────────────────────────────────────────────────
section('[6] Published sites — hybrid-signed manifests and announces');

// eslint-disable-next-line no-new-func
const serverFns = new Function('ml_dsa65', 'crypto', 'Buffer', 'MLDSA_PUBKEY_LEN', 'MLDSA_SIG_LEN', 'MLDSA_REQ_DOMAIN_PREFIX',
    ['pqPurposeDigest', 'verifyMlDsa', 'verifyEd25519', 'manifestPqCanonical', 'verifyManifestSig'].map(lift).join('\n')
    + '\nreturn { verifyManifestSig };')(ml_dsa65, crypto, Buffer, 1952, 3309, prefix);
const mk = () => signManifestHybrid({ version: 1, domain: 'alice.x1', files: { 'index.html': 'ab'.repeat(32) },
    created_at: 1, sig_pubkey: b64encode(alice.signPubKey), sig: null }, alice.signPrivKey);
const m = mk();
const edB64 = b64encode(alice.signPubKey), pqB64 = b64encode(ak.mlDsaPubKey);
ok('manifest carries both signatures', typeof m.sig === 'string' && m.ml_dsa_sig?.length > 4000);
// The canonical form every pre-existing verifier (extension, bootstrap, older relays) uses.
const legacyCanon = (() => { const { sig, ...r } = m; return Buffer.from(JSON.stringify(Object.fromEntries(Object.keys(r).sort().map(k => [k, r[k]])))); })();
ok('a LEGACY verifier (canonical = everything except sig) still accepts it',
   ed25519Verify(Buffer.from(m.sig, 'base64'), legacyCanon, alice.signPubKey));
ok('relay with the owner\'s ML-DSA key accepts it', serverFns.verifyManifestSig(m, edB64, pqB64).pq === true);
const stripped = { ...m }; delete stripped.ml_dsa_sig;
let refused = false; try { serverFns.verifyManifestSig(stripped, edB64, pqB64); } catch { refused = true; }
ok('ml_dsa_sig stripped → refused (and the Ed25519 sig breaks too, since it covered it)', refused);
const tampered = { ...mk(), files: { 'index.html': 'cd'.repeat(32) } };
refused = false; try { serverFns.verifyManifestSig(tampered, edB64, pqB64); } catch { refused = true; }
ok('tampered file hash → refused', refused);
ok('owner with no PQ key: Ed25519-only verification unchanged', serverFns.verifyManifestSig(m, edB64, null).verified === true);

ok('site-announce requires announceSig2 from a PQ owner',
   /!siteOwnerPqKey \|\| !verifyMlDsa\(siteOwnerPqKey, `\$\{MLDSA_REQ_DOMAIN_PREFIX\}site-announce/.test(server));
ok('the owner\'s PQ key is stored with the site and survives a restart',
   /siteMap\.set\(normKey, \{[^}]*mlDsaPubKey: siteOwnerPqKey/.test(server)
   && /mlDsaPubKey: entry\.mlDsaPubKey \|\| null,/.test(server));
ok('both gateway routes pass the owner\'s PQ key to verifyManifestSig',
   (server.match(/verifyManifestSig\(manifest, pubkey, siteMlDsaPubKey \|\| null\)/g) || []).length === 2);
ok('gossip forwards announceSig2 untouched', /announceSig2:\s+announceSig2 \|\| null/.test(server));
for (const [label, text] of [['web launcher', xchat], ['browser agent', bAgent], ['Node agent', src('agent/tools-web.js')]]) {
    const c = code(text);
    ok(`${label} signs manifests hybrid and announces with announceSig2`,
       /signManifestHybrid\(manifest,/.test(c) && /'site-announce', announceMsg\)/.test(c));
}

// ─────────────────────────────────────────────────────────────────────────────
section('[7] Relay-to-relay — ML-DSA relay key, pinned per peer');

const fpc = code(fnBody(server, 'async function fetchPqSigningCommitment('));
ok('chain read failure is reported as rpcError, never as "no commitment"',
   (fpc.match(/rpcError: true/g) || []).length === 3);
ok('federation lookup refuses on rpcError', /if \(pqChain\.rpcError\) throw/.test(server));
ok('requiredPqKeyFor refuses on rpcError', /if \(chain\.rpcError\) throw/.test(fnBody(server, 'async function requiredPqKeyFor(')));
// eslint-disable-next-line no-new-func
const verifyRelayPq = new Function('ml_dsa65', 'crypto', 'Buffer', 'MLDSA_RELAY_DOMAIN_PREFIX',
    lift('verifyRelayPq') + '\nreturn verifyRelayPq;')(ml_dsa65, crypto, Buffer, 'xchat-mldsa-relay-v1:');
{
    const kp = ml_dsa65.keygen(new Uint8Array(32).fill(5));
    const sign = (purpose, data) => Buffer.from(ml_dsa65.sign(crypto.createHash('sha256')
        .update(Buffer.concat([Buffer.from(`xchat-mldsa-relay-v1:${purpose}\0`), Buffer.from(data)])).digest(), kp.secretKey)).toString('base64');
    const pub = Buffer.from(kp.publicKey).toString('base64');
    const data = Buffer.from('name-sync-input');
    ok('relay PQ signature verifies for its purpose', verifyRelayPq(pub, 'name-sync', data, sign('name-sync', data)));
    ok('a name-sync signature cannot be replayed as a federation forward', !verifyRelayPq(pub, 'inbound', data, sign('name-sync', data)));
    ok('missing relay_sig2 refused', !verifyRelayPq(pub, 'name-sync', data, undefined));
}
const vpr = code(fnBody(server, 'async function verifyPeerRelayPQ('));
ok('a pinned peer key is always required (no downgrade after first contact)',
   /if \(relayPqPins\.has\(domain\)\)\s*\{[\s\S]*?recheckPinnedRelayPq\(domain\)/.test(vpr) && /return verifyRelayPq\(key,/.test(vpr)
   // a re-learn after a chain mismatch can only end in a key or a throw, never "no key"
   && /presents none/.test(code(fnBody(server, 'async function fetchRelayPqPubkey('))));
ok('a peer whose PQ key cannot be fetched/validated is refused, not downgraded', /catch \(e\)\s*\{[\s\S]*?return false;\s*\}/.test(vpr));
const fpp = code(fnBody(server, 'async function fetchRelayPqPubkey('));
ok('peer PQ key accepted only if its Ed25519 relay key signed it', /verifyEd25519\(edPub, bindMsg/.test(fpp));
ok('peer PQ key must prove possession', /verifyRelayPq\(info\.mlDsaPubKey, 'bind', bindMsg/.test(fpp));
for (const [purpose, where] of [['inbound', 'federation forward'], ['name-sync', 'X1NS name-sync'],
                                ['announce', 'site-announce gossip'], ['identity-contact', 'identity lookup']]) {
    ok(`${where}: relay signs AND verifies with ML-DSA ("${purpose}")`,
       new RegExp(`signWithRelayKeyPQ\\('${purpose}'`).test(server)
       && new RegExp(`verifyPeerRelayPQ\\([^)]*'${purpose}'`).test(server));
}
ok('relay info publishes the bound PQ key', /mlDsaPubKey:\s+relayPq\.pubB64/.test(server) && /mlDsaBind:\s+relayPqBindingSigs\(\)/.test(server));

export async function done() {
    console.log(`\n${pass} passed, ${fail} failed`);
    if (fail) process.exit(1);
}
if (import.meta.url === `file://${process.argv[1]}`) await done();
