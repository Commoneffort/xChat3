// Cross-runtime parity check for the new Node PQ-signing anchor:
// PDA + instruction discriminator must match the browser client and the relay.
import { PublicKey } from '@solana/web3.js';
import { sha256 } from '@noble/hashes/sha256';
import { derivePqSigningPDA } from './agent-anchor.js';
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
