/**
 * test-anchor-possession.mjs — the on-chain possession proof, exercised against a real
 * validator running the real compiled program.
 *
 * THE DEFECT THIS CLOSES. `anchor_pq_signing` (v1) takes contact_id and the key hash as
 * plain arguments, and its only signer is the disposable, faucet-funded fee payer, which
 * is deliberately unrelated to the identity. Nothing tied the caller to the contactId, so
 * combined with write-once, ANYONE could permanently anchor any hash under any
 * not-yet-anchored contactId. Today that is a lockout — peers verify against the chain and
 * fail closed, so the real owner's key mismatches and everyone refuses them. After a
 * quantum break it is full impersonation: the squatter holds an ML-DSA key the chain says
 * is yours.
 *
 * `anchor_sign_key` + `anchor_pq_signing_v2` fix it by requiring an Ed25519 precompile
 * signature from the identity's own signing key. The headline check here is [3]: the
 * squat that used to succeed must now fail.
 *
 * Needs a validator with the program loaded:
 *   solana-test-validator --reset --rpc-port 28899 --gossip-port 28001 \
 *     --dynamic-port-range 28010-28100 \
 *     --bpf-program F3ydfNgdM89BK5hDh7amVmt8AAGQSYCX1afb3EWZKGh8 target/deploy/xchat_pq_v2.so
 * Override the endpoint with RPC=... ; nothing here touches mainnet.
 */
import {
    Connection, Keypair, PublicKey, Transaction, TransactionInstruction,
    SystemProgram, Ed25519Program,
} from '@solana/web3.js';
import { ed25519 } from '@noble/curves/ed25519';
import crypto from 'crypto';

const RPC = process.env.RPC || 'http://127.0.0.1:28899';
const PROGRAM = new PublicKey('F3ydfNgdM89BK5hDh7amVmt8AAGQSYCX1afb3EWZKGh8');
const conn = new Connection(RPC, 'confirmed');

let pass = 0, fail = 0;
const t = (n, c, extra = '') => { c ? (pass++, console.log('  ✓', n, extra)) : (fail++, console.log('  ✗', n, extra)); };

const disc = (name) => crypto.createHash('sha256').update(`global:${name}`).digest().subarray(0, 8);
const SIGN_BIND_PREFIX = Buffer.from('xchat-sign-bind-v1:');
const PQ_ANCHOR_PREFIX = Buffer.from('xchat-pq-anchor-v2:');

const signKeyPda = (cid) =>
    PublicKey.findProgramAddressSync([Buffer.from('xchat-sign-v1'), cid], PROGRAM)[0];
const pqV2Pda = (cid) =>
    PublicKey.findProgramAddressSync([Buffer.from('xchat-pq-sign-v2'), cid], PROGRAM)[0];
const pqV1Pda = (cid) =>
    PublicKey.findProgramAddressSync([Buffer.from('xchat-pq-sign'), cid], PROGRAM)[0];
const idPda = (cid) =>
    PublicKey.findProgramAddressSync([Buffer.from('xchat-id-v2'), cid], PROGRAM)[0];

const SYSVAR_IX = new PublicKey('Sysvar1nstructions1111111111111111111111111');

/** An identity: a 32-byte Ed25519 signing seed plus a contactId that is NOT derivable
 *  from it — exactly the real protocol's shape (contactId = HKDF(signPrivKey, ...)). */
function makeIdentity() {
    const signPriv = crypto.randomBytes(32);
    return {
        signPriv,
        signPub: Buffer.from(ed25519.getPublicKey(signPriv)),
        contactId: crypto.randomBytes(32),
        mlDsaKeyHash: crypto.randomBytes(32),
    };
}

function bindIx(payer, cid, signPub) {
    const data = Buffer.concat([disc('anchor_sign_key'), cid, signPub]);
    return new TransactionInstruction({
        programId: PROGRAM,
        keys: [
            { pubkey: payer, isSigner: true, isWritable: true },
            { pubkey: signKeyPda(cid), isSigner: false, isWritable: true },
            { pubkey: SYSVAR_IX, isSigner: false, isWritable: false },
            { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
        ],
        data,
    });
}

function pqV2Ix(payer, cid, mlDsaKeyHash) {
    const data = Buffer.concat([disc('anchor_pq_signing_v2'), cid, mlDsaKeyHash]);
    return new TransactionInstruction({
        programId: PROGRAM,
        keys: [
            { pubkey: payer, isSigner: true, isWritable: true },
            { pubkey: signKeyPda(cid), isSigner: false, isWritable: false },
            { pubkey: pqV2Pda(cid), isSigner: false, isWritable: true },
            { pubkey: SYSVAR_IX, isSigner: false, isWritable: false },
            { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
        ],
        data,
    });
}

/** Ed25519 precompile instruction proving `priv` signed `message`.
 *  Signs with noble and attaches the public key — the same shape the real clients use,
 *  since the identity key is a raw 32-byte seed, never a Solana Keypair. */
function proofIx(priv, message) {
    const msg = Uint8Array.from(message);
    return Ed25519Program.createInstructionWithPublicKey({
        publicKey: ed25519.getPublicKey(priv),
        message: msg,
        signature: ed25519.sign(msg, priv),
    });
}

async function send(payer, ixs) {
    const tx = new Transaction().add(...ixs);
    tx.feePayer = payer.publicKey;
    tx.recentBlockhash = (await conn.getLatestBlockhash('confirmed')).blockhash;
    tx.sign(payer);
    try {
        const sig = await conn.sendRawTransaction(tx.serialize(), { skipPreflight: false });
        await conn.confirmTransaction(sig, 'confirmed');
        return { ok: true, sig };
    } catch (e) {
        return { ok: false, err: (e.message || String(e)) + ' ' + JSON.stringify(e.logs || []) };
    }
}

async function fundedPayer() {
    const kp = Keypair.generate();
    const sig = await conn.requestAirdrop(kp.publicKey, 2_000_000_000);
    await conn.confirmTransaction(sig, 'confirmed');
    return kp;
}

// ─────────────────────────────────────────────────────────────────────────────
// Skip rather than fail when no validator is running, so this can sit alongside the
// offline suites without breaking a plain "run everything" loop. The skip is deliberately
// loud: a silent pass here would look like coverage that does not exist.
const health = await conn.getVersion().catch(() => null);
if (!health) {
    console.log(`\n  SKIPPED — no validator at ${RPC}.`);
    console.log('  These checks exercise the compiled program; start one with the command in the file header.');
    process.exit(0);
}
const payer = await fundedPayer();

console.log('\n[1] anchor_sign_key requires a real possession proof');
{
    const me = makeIdentity();
    const bad = await send(payer, [bindIx(payer.publicKey, me.contactId, me.signPub)]);
    t('without any Ed25519 precompile instruction it is REFUSED', !bad.ok,
      bad.ok ? '(accepted!)' : '');

    // A proof by a DIFFERENT key than the one being bound.
    const other = makeIdentity();
    const msg = Buffer.concat([SIGN_BIND_PREFIX, me.contactId]);
    const wrongKey = await send(payer, [proofIx(other.signPriv, msg), bindIx(payer.publicKey, me.contactId, me.signPub)]);
    t('a proof signed by a DIFFERENT key is REFUSED', !wrongKey.ok);

    // A proof over a different contactId than the one being bound.
    const wrongMsg = await send(payer, [
        proofIx(me.signPriv, Buffer.concat([SIGN_BIND_PREFIX, other.contactId])),
        bindIx(payer.publicKey, me.contactId, me.signPub),
    ]);
    t('a proof over a DIFFERENT contactId is REFUSED', !wrongMsg.ok);

    const good = await send(payer, [proofIx(me.signPriv, msg), bindIx(payer.publicKey, me.contactId, me.signPub)]);
    t('a correct proof is ACCEPTED', good.ok, good.ok ? '' : good.err.slice(0, 160));

    const acc = await conn.getAccountInfo(signKeyPda(me.contactId));
    t('the bound key is stored verbatim',
      acc && Buffer.from(acc.data.subarray(40, 72)).equals(me.signPub));

    const again = await send(payer, [proofIx(me.signPriv, msg), bindIx(payer.publicKey, me.contactId, me.signPub)]);
    t('binding is write-once — a second bind is REFUSED', !again.ok);
}

console.log('\n[2] anchor_pq_signing_v2 requires the identity\'s own signature');
const victim = makeIdentity();
{
    const bindMsg = Buffer.concat([SIGN_BIND_PREFIX, victim.contactId]);
    await send(payer, [proofIx(victim.signPriv, bindMsg), bindIx(payer.publicKey, victim.contactId, victim.signPub)]);

    const noProof = await send(payer, [pqV2Ix(payer.publicKey, victim.contactId, victim.mlDsaKeyHash)]);
    t('without a proof it is REFUSED', !noProof.ok);

    // Signature over a DIFFERENT ml_dsa_key_hash than the one being written — proves the
    // hash is genuinely bound into the signed message, not just present in the tx.
    const swapped = await send(payer, [
        proofIx(victim.signPriv, Buffer.concat([PQ_ANCHOR_PREFIX, victim.contactId, crypto.randomBytes(32)])),
        pqV2Ix(payer.publicKey, victim.contactId, victim.mlDsaKeyHash),
    ]);
    t('a proof over a DIFFERENT key hash is REFUSED', !swapped.ok);

    // Cross-purpose replay: the bind signature reused as a PQ-anchor proof.
    const replay = await send(payer, [
        proofIx(victim.signPriv, bindMsg),
        pqV2Ix(payer.publicKey, victim.contactId, victim.mlDsaKeyHash),
    ]);
    t('the sign-bind signature cannot be replayed as a PQ proof (domain separation)', !replay.ok);
}

console.log('\n[3] THE ATTACK: a squatter cannot steal the PQ slot');
{
    const attacker = makeIdentity();
    // The attacker knows the victim's contactId — it is the PUBLIC routing identity,
    // shared with everyone they talk to — and wants the chain to record THEIR ML-DSA key.
    const attackerHash = crypto.randomBytes(32);
    const attackerPayer = await fundedPayer();

    const squat = await send(attackerPayer, [
        proofIx(attacker.signPriv, Buffer.concat([PQ_ANCHOR_PREFIX, victim.contactId, attackerHash])),
        pqV2Ix(attackerPayer.publicKey, victim.contactId, attackerHash),
    ]);
    t('a squatter signing with their OWN key is REFUSED', !squat.ok,
      squat.ok ? '  <-- IMPERSONATION POSSIBLE' : '');

    // And with no signature at all — the v1 shape, which used to be all that was needed.
    const squatBare = await send(attackerPayer, [pqV2Ix(attackerPayer.publicKey, victim.contactId, attackerHash)]);
    t('a squatter with no proof at all is REFUSED', !squatBare.ok);

    // The real owner still can.
    const owner = await send(payer, [
        proofIx(victim.signPriv, Buffer.concat([PQ_ANCHOR_PREFIX, victim.contactId, victim.mlDsaKeyHash])),
        pqV2Ix(payer.publicKey, victim.contactId, victim.mlDsaKeyHash),
    ]);
    t('the real owner CAN anchor', owner.ok, owner.ok ? '' : owner.err.slice(0, 200));

    const acc = await conn.getAccountInfo(pqV2Pda(victim.contactId));
    t('the chain records the OWNER\'s hash, not the attacker\'s',
      acc && Buffer.from(acc.data.subarray(40, 72)).equals(victim.mlDsaKeyHash));
    t('  …and the scheme byte is ML-DSA-65', acc && acc.data[72] === 1);

    const twice = await send(payer, [
        proofIx(victim.signPriv, Buffer.concat([PQ_ANCHOR_PREFIX, victim.contactId, victim.mlDsaKeyHash])),
        pqV2Ix(payer.publicKey, victim.contactId, victim.mlDsaKeyHash),
    ]);
    t('v2 is write-once — re-anchoring is REFUSED', !twice.ok);
}

console.log('\n[3b] CONTRAST: the same squat DOES succeed against v1 (the defect)');
{
    // Not a hypothetical. v1 takes contact_id and the hash as plain arguments with no link
    // to the identity, so an unrelated payer writes whatever it likes. This is why readers
    // must prefer v2 and refuse to fall back to v1 once a binding exists.
    const target = makeIdentity();
    const attackerPayer = await fundedPayer();
    const attackerHash = crypto.randomBytes(32);
    const squatV1 = await send(attackerPayer, [new TransactionInstruction({
        programId: PROGRAM,
        keys: [
            { pubkey: attackerPayer.publicKey, isSigner: true, isWritable: true },
            { pubkey: pqV1Pda(target.contactId), isSigner: false, isWritable: true },
            { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
        ],
        data: Buffer.concat([disc('anchor_pq_signing'), target.contactId, attackerHash]),
    })]);
    t('v1 accepts a squatter with no proof — the defect, reproduced', squatV1.ok,
      squatV1.ok ? '(this is why v2 exists)' : '(unexpected — v1 changed?)');
    const v1acc = await conn.getAccountInfo(pqV1Pda(target.contactId));
    t('  …and the chain now records the ATTACKER\'s hash for a victim who never acted',
      v1acc && Buffer.from(v1acc.data.subarray(40, 72)).equals(attackerHash));
}

console.log('\n[4] v2 cannot be used without a binding');
{
    const orphan = makeIdentity();
    const r = await send(payer, [
        proofIx(orphan.signPriv, Buffer.concat([PQ_ANCHOR_PREFIX, orphan.contactId, orphan.mlDsaKeyHash])),
        pqV2Ix(payer.publicKey, orphan.contactId, orphan.mlDsaKeyHash),
    ]);
    t('an unbound contactId cannot anchor v2 (falls back to legacy v1)', !r.ok);
}

console.log('\n[5] NO REGRESSION: the pre-existing instructions still work');
{
    const legacy = makeIdentity();
    const keyHash = crypto.randomBytes(32);

    const anchorIdIx = new TransactionInstruction({
        programId: PROGRAM,
        keys: [
            { pubkey: payer.publicKey, isSigner: true, isWritable: true },
            { pubkey: idPda(legacy.contactId), isSigner: false, isWritable: true },
            { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
        ],
        data: Buffer.concat([disc('anchor_identity'), legacy.contactId, keyHash]),
    });
    const a = await send(payer, [anchorIdIx]);
    t('anchor_identity still works, unchanged (3 accounts, no proof)', a.ok, a.ok ? '' : a.err.slice(0, 160));
    const idAcc = await conn.getAccountInfo(idPda(legacy.contactId));
    t('  …and its layout is untouched (81 bytes, key_hash at 40..72)',
      idAcc && idAcc.data.length === 81 && Buffer.from(idAcc.data.subarray(40, 72)).equals(keyHash),
      idAcc ? `len=${idAcc.data.length}` : '');
    t('  …still write-once', !(await send(payer, [anchorIdIx])).ok);

    const pqV1Ix = new TransactionInstruction({
        programId: PROGRAM,
        keys: [
            { pubkey: payer.publicKey, isSigner: true, isWritable: true },
            { pubkey: pqV1Pda(legacy.contactId), isSigner: false, isWritable: true },
            { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
        ],
        data: Buffer.concat([disc('anchor_pq_signing'), legacy.contactId, legacy.mlDsaKeyHash]),
    });
    const b = await send(payer, [pqV1Ix]);
    t('anchor_pq_signing v1 still works for legacy identities', b.ok, b.ok ? '' : b.err.slice(0, 160));
    t('  …and writes a DIFFERENT account than v2 (versioned seed prefix)',
      !pqV1Pda(legacy.contactId).equals(pqV2Pda(legacy.contactId)));

    const pdaSeed = crypto.randomBytes(32);
    const archivePda = PublicKey.findProgramAddressSync(
        [Buffer.from('xchat-msg'), pdaSeed, legacy.contactId], PROGRAM)[0];
    const cid = crypto.randomBytes(34);
    const seq = Buffer.alloc(8); seq.writeBigUInt64LE(1n);
    const storeIx = new TransactionInstruction({
        programId: PROGRAM,
        keys: [
            { pubkey: payer.publicKey, isSigner: true, isWritable: true },
            { pubkey: archivePda, isSigner: false, isWritable: true },
            { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
        ],
        data: Buffer.concat([disc('store_message_cid'), pdaSeed, legacy.contactId, cid, seq]),
    });
    const c = await send(payer, [storeIx]);
    t('store_message_cid still works', c.ok, c.ok ? '' : c.err.slice(0, 160));
}

console.log('\n[5b] THE LOAD-BEARING ASSUMPTION: the runtime verifies the precompile');
{
    // The program checks only WHICH key signed and WHAT message — it never verifies the
    // signature itself, because the Solana runtime verifies every Ed25519 precompile
    // instruction before any program runs and fails the whole transaction if one is bad.
    // If that were NOT enforced on this chain, the entire possession proof would be
    // worthless: an attacker would attach a precompile instruction carrying the victim's
    // public key, the correct message, and 64 bytes of garbage where the signature goes,
    // and the program would happily accept it. This asserts the assumption rather than
    // trusting it.
    const me = makeIdentity();
    const msg = Buffer.concat([SIGN_BIND_PREFIX, me.contactId]);

    const forged = proofIx(me.signPriv, msg);
    // Corrupt the signature bytes in place; pubkey and message stay correct, so every check
    // the PROGRAM performs still passes. Only the runtime can catch this.
    const SIG_OFF = 16 + 32;
    forged.data[SIG_OFF] ^= 0xff;
    const r = await send(payer, [forged, bindIx(payer.publicKey, me.contactId, me.signPub)]);
    t('a precompile instruction with a CORRUPTED signature is rejected', !r.ok,
      r.ok ? '  <-- THE RUNTIME IS NOT VERIFYING; the whole proof is void' : '');

    // A signature that is valid but by a key OTHER than the one named in the instruction.
    const other = makeIdentity();
    const mismatched = proofIx(me.signPriv, msg);
    Buffer.from(ed25519.getPublicKey(other.signPriv)).copy(mismatched.data, 16);
    const r2 = await send(payer, [mismatched, bindIx(payer.publicKey, me.contactId, other.signPub)]);
    t('a signature that does not match the named public key is rejected', !r2.ok);

    // And the account really was not created by either attempt.
    const acc = await conn.getAccountInfo(signKeyPda(me.contactId));
    t('  …and no binding was written by the forged attempts', acc === null);
}

console.log('\n[5c] ARCHIVE CID ANCHOR — the v1 defect, and v2 closing it');
{
    const chain = await import('../webapp/public/xchat-pq-chain.js');
    const web3mod = await import('@solana/web3.js');
    const { deriveArchiveAuthSeed } = await import('../webapp/public/xchat-pq-crypto.js');

    const p = await fundedPayer();
    const ownerSign  = crypto.randomBytes(32);
    const authSeed   = deriveArchiveAuthSeed(new Uint8Array(ownerSign));
    const partner    = crypto.randomBytes(32);
    const cid1 = 'QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG';
    const cid2 = 'QmTudJSaoKxtbEnTddJ9vh8hbN84ZLVvD5pNpUaSbxwGoa';

    const w = await chain.storeMessageCidV2({
        rpcUrl: RPC, keypair: p, archiveAuthSeed: authSeed, contactId: partner, cid: cid1, seq: 1, web3: web3mod });
    t('an owner can anchor an archive CID (v2)', !!w.sig);

    const authPub = ed25519.getPublicKey(authSeed);
    const read = await chain.lookupMessageArchive(crypto.randomBytes(32), partner, RPC, web3mod, authPub);
    t('  …and it reads back as v2', read?.version === 2 && read.cid === cid1, read?.cid || '');

    // THE ATTACK v1 allowed: overwrite someone else's archive pointer at a higher seq.
    // Under v2 the attacker holds no archive key, so no proof can be produced.
    const attackerSeed = crypto.randomBytes(32);
    let hijacked = false;
    try {
        await chain.storeMessageCidV2({ rpcUrl: RPC, keypair: p, archiveAuthSeed: attackerSeed,
            contactId: partner, cid: cid2, seq: 99, web3: web3mod });
        hijacked = true;
    } catch (_) {}
    // A different key derives a DIFFERENT PDA, so it cannot even address the victim's
    // record — belt and braces on top of the proof.
    const still = await chain.lookupMessageArchive(crypto.randomBytes(32), partner, RPC, web3mod, authPub);
    t('a foreign key cannot overwrite the archive pointer', still.cid === cid1,
      still.cid === cid1 ? '' : '  <-- HIJACKED');

    // Replay: an old, genuine proof must not roll the pointer backwards.
    const adv = await chain.storeMessageCidV2({
        rpcUrl: RPC, keypair: p, archiveAuthSeed: authSeed, contactId: partner, cid: cid2, seq: 2, web3: web3mod });
    t('the owner can advance the pointer', !!adv.sig);
    let rolledBack = false;
    try {
        await chain.storeMessageCidV2({ rpcUrl: RPC, keypair: p, archiveAuthSeed: authSeed,
            contactId: partner, cid: cid1, seq: 1, web3: web3mod });
        rolledBack = true;
    } catch (_) {}
    t('a stale seq is refused (no roll-back to an old CID)', !rolledBack);

    // v1 is still reachable for legacy archives, and still shows the defect.
    const legacySeed = crypto.randomBytes(32);
    const v1 = await chain.storeMessageCidWithKeypair({
        rpcUrl: RPC, keypair: p, pdaSeed: legacySeed, contactId: partner, cid: cid1, seq: 1, web3: web3mod });
    t('legacy v1 anchoring still works (old archives keep resolving)', !!v1);
    // Anyone who read that transaction now holds legacySeed and can overwrite it.
    const attackerPayer = await fundedPayer();
    const stolen = await chain.storeMessageCidWithKeypair({
        rpcUrl: RPC, keypair: attackerPayer, pdaSeed: legacySeed, contactId: partner, cid: cid2, seq: 2, web3: web3mod });
    t('v1 IS hijackable by anyone holding the leaked seed — the defect, reproduced', !!stolen);
}

console.log('\n[6] the REAL client functions, end to end');
{
    // Not a reimplementation — these are the functions xchat.js actually calls, so a
    // divergence between the test's idea of the instruction layout and the shipped
    // client's would show up here rather than in production.
    const web3 = await import('@solana/web3.js');
    const chain = await import('../webapp/public/xchat-pq-chain.js');

    const signPriv = crypto.randomBytes(32);
    const contactId = crypto.randomBytes(32);
    const hash = crypto.randomBytes(32);
    const p = await fundedPayer();

    const bind = await chain.anchorSignKey({ rpcUrl: RPC, keypair: p, contactId, signPrivKey: signPriv, web3 });
    t('anchorSignKey() from the shipped client works', !!bind.sig);

    const pre = await chain.lookupPqSigningAnchor(contactId, { rpcUrl: RPC, web3 });
    t('bound but not yet anchored reads as no-commitment (TOFU)', pre.found === false && pre.version === 2);

    const anc = await chain.anchorPqSigningKeyV2({
        rpcUrl: RPC, keypair: p, contactId, mlDsaKeyHash: hash, signPrivKey: signPriv, web3 });
    t('anchorPqSigningKeyV2() from the shipped client works', !!anc.sig);

    const post = await chain.lookupPqSigningAnchor(contactId, { rpcUrl: RPC, web3 });
    t('lookup returns the v2 record', post.found && post.version === 2
        && Buffer.from(post.keyHash).equals(hash));

    // Anti-downgrade, end to end: bind, let an attacker squat v1, confirm v1 is ignored.
    const cid2 = crypto.randomBytes(32), sp2 = crypto.randomBytes(32);
    await chain.anchorSignKey({ rpcUrl: RPC, keypair: p, contactId: cid2, signPrivKey: sp2, web3 });
    await chain.anchorPqSigningKey({ rpcUrl: RPC, keypair: p, contactId: cid2,
        mlDsaKeyHash: crypto.randomBytes(32), web3 });
    const down = await chain.lookupPqSigningAnchor(cid2, { rpcUrl: RPC, web3 });
    t('a bound identity with only a squatted v1 reads as no-commitment', down.found === false);
    t('  …and the refusal is reported, not silent', down.downgradeRefused === true);

    // Legacy identities keep working exactly as before.
    const cid3 = crypto.randomBytes(32), legacyHash = crypto.randomBytes(32);
    await chain.anchorPqSigningKey({ rpcUrl: RPC, keypair: p, contactId: cid3, mlDsaKeyHash: legacyHash, web3 });
    const leg = await chain.lookupPqSigningAnchor(cid3, { rpcUrl: RPC, web3 });
    t('an unbound legacy identity still resolves via v1', leg.found && leg.version === 1
        && Buffer.from(leg.keyHash).equals(legacyHash));
}

console.log(`\n${pass}/${pass + fail} checks passed`);
process.exit(fail ? 1 : 0);
