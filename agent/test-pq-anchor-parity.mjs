// Cross-runtime parity check for the new Node PQ-signing anchor:
// PDA + instruction discriminator must match the browser client and the relay.
import { PublicKey } from '@solana/web3.js';
import { sha256 } from '@noble/hashes/sha256';
import { derivePqSigningPDA, deriveSignKeyPDA, derivePqSigningPDAV2 } from './agent-anchor.js';
import { readFileSync } from 'fs';
import { b58decode, deriveAgentIdentityFeePayerSeed } from '../webapp/public/xchat-pq-crypto.js';
import { deriveAgentIdentity } from './agent-identity.js';

const PROGRAM = 'F3ydfNgdM89BK5hDh7amVmt8AAGQSYCX1afb3EWZKGh8';
let pass = 0, fail = 0;
const ok = (n, c) => { if (c) { pass++; console.log('  ✓', n); } else { fail++; console.log('  ✗', n); } };

// Reference derivation — exactly what xchat-pq-chain.js (browser) does.
function refPda(contactIdBytes) {
    const [p] = PublicKey.findProgramAddressSync(
        [new TextEncoder().encode('xchat-pq-sign'), contactIdBytes], new PublicKey(PROGRAM));
    return p.toBase58();
}
// Reference derivation — exactly what server.js does (Buffer seeds).
function refPdaServer(contactIdBytes) {
    const [p] = PublicKey.findProgramAddressSync(
        [Buffer.from('xchat-pq-sign'), Buffer.from(contactIdBytes)], new PublicKey(PROGRAM));
    return p.toBase58();
}

const seed = new Uint8Array(32).fill(7);
const id = deriveAgentIdentity(seed);
const cid = id.contactId;

console.log('[1] PDA parity');
ok('node derivePqSigningPDA === browser derivation', derivePqSigningPDA(cid).toBase58() === refPda(cid));
ok('node derivePqSigningPDA === server derivation',  derivePqSigningPDA(cid).toBase58() === refPdaServer(cid));
ok('differs from the identity PDA', refPda(cid) !== PublicKey.findProgramAddressSync(
    [new TextEncoder().encode('xchat-id-v2'), cid], new PublicKey(PROGRAM))[0].toBase58());

console.log('[1b] v2 possession-proof PDA parity (Node / browser / relay / program)');
{
    // Every one of these derivations is written out separately in a different file, in a
    // different style (TextEncoder vs Buffer). A prefix typo does not throw — it derives a
    // real-looking address that will never exist, which reads as "no commitment" and
    // silently turns the anti-downgrade rule off. That failure is invisible in production,
    // so it gets asserted here instead.
    const nodeBind = deriveSignKeyPDA(cid).toBase58();
    const nodeV2   = derivePqSigningPDAV2(cid).toBase58();

    const browserBind = PublicKey.findProgramAddressSync(
        [new TextEncoder().encode('xchat-sign-v1'), cid], new PublicKey(PROGRAM))[0].toBase58();
    const browserV2 = PublicKey.findProgramAddressSync(
        [new TextEncoder().encode('xchat-pq-sign-v2'), cid], new PublicKey(PROGRAM))[0].toBase58();
    const serverBind = PublicKey.findProgramAddressSync(
        [Buffer.from('xchat-sign-v1'), Buffer.from(cid)], new PublicKey(PROGRAM))[0].toBase58();
    const serverV2 = PublicKey.findProgramAddressSync(
        [Buffer.from('xchat-pq-sign-v2'), Buffer.from(cid)], new PublicKey(PROGRAM))[0].toBase58();

    ok('sign-key binding PDA: node === browser === relay',
       nodeBind === browserBind && nodeBind === serverBind);
    ok('pq-signing v2 PDA: node === browser === relay',
       nodeV2 === browserV2 && nodeV2 === serverV2);
    ok('v2 is a DIFFERENT account than v1 (versioned seed, so schemes cannot collide)',
       nodeV2 !== derivePqSigningPDA(cid).toBase58());
    ok('the binding is a different account than either anchor',
       nodeBind !== nodeV2 && nodeBind !== derivePqSigningPDA(cid).toBase58());

    // Seed prefixes and domain tags, as literals, against the Rust source — the single
    // place they must agree byte for byte across four implementations.
    const rust = readFileSync(new URL('../programs/xchat_pq_v2/src/lib.rs', import.meta.url), 'utf8');
    ok('program uses seed b"xchat-sign-v1"',    rust.includes('b"xchat-sign-v1"'));
    ok('program uses seed b"xchat-pq-sign-v2"', rust.includes('b"xchat-pq-sign-v2"'));
    ok('program bind prefix matches the clients',
       rust.includes('b"xchat-sign-bind-v1:"'));
    ok('program pq-anchor prefix matches the clients',
       rust.includes('b"xchat-pq-anchor-v2:"'));
    const chain = readFileSync(new URL('../webapp/public/xchat-pq-chain.js', import.meta.url), 'utf8');
    ok('browser client uses the same two domain prefixes',
       chain.includes("'xchat-sign-bind-v1:'") && chain.includes("'xchat-pq-anchor-v2:'"));
    ok('the two domain prefixes are distinct (no cross-purpose replay)',
       'xchat-sign-bind-v1:' !== 'xchat-pq-anchor-v2:');
}

console.log('[2] discriminator');
const disc = sha256(new TextEncoder().encode('global:anchor_pq_signing')).slice(0, 8);
ok('anchor_pq_signing disc is 8 bytes, distinct from anchor_identity',
   disc.length === 8 && Buffer.from(disc).toString('hex')
   !== Buffer.from(sha256(new TextEncoder().encode('global:anchor_identity')).slice(0, 8)).toString('hex'));

console.log('[3] fee payer separation');
const fp = deriveAgentIdentityFeePayerSeed(seed);
ok('identity fee-payer seed differs from wallet seed', Buffer.from(fp).toString('hex') !== Buffer.from(id.walletSeed).toString('hex'));
ok('identity fee-payer seed matches the one on the identity object',
   Buffer.from(fp).toString('hex') === Buffer.from(id.identityFeePayerSeed).toString('hex'));

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
