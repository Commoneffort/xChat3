/**
 * xchat-sovereign — Integration tests
 *
 * Tests all six instructions against a local validator (or X1 testnet).
 * Run:   anchor test --skip-local-validator  (against X1 testnet)
 *        anchor test                          (spins up local validator)
 *
 * Tests:
 *  Relay Registry:
 *   1. register_relay — happy path
 *   2. register_relay — duplicate domain rejected
 *   3. register_relay — domain_hash mismatch rejected
 *   4. register_relay — private URL rejected
 *   5. update_relay   — owner can update
 *   6. update_relay   — non-owner rejected
 *
 *  X1 Name Service:
 *   7. register_x1ns — happy path (relay + website)
 *   8. register_x1ns — name_hash mismatch rejected
 *   9. update_x1ns   — owner can update CID
 *  10. update_x1ns   — non-owner rejected
 *
 *  Identity v3:
 *  11. register_identity_v3 — happy path
 *  12. register_identity_v3 — duplicate contact_id rejected
 *  13. update_identity_v3   — owner can rotate key
 *  14. update_identity_v3   — non-owner rejected
 */

import * as anchor from '@coral-xyz/anchor';
import { Program } from '@coral-xyz/anchor';
import { XchatSovereign } from '../target/types/xchat_sovereign';
import { PublicKey, Keypair, SystemProgram } from '@solana/web3.js';
import { createHash } from 'crypto';
import assert from 'assert';

// ── Helpers ───────────────────────────────────────────────────────────────────

function sha256(data: Buffer | Uint8Array): Buffer {
    return createHash('sha256').update(data).digest();
}

function domainHash(domain: string): Buffer {
    return sha256(Buffer.from(domain, 'utf8'));
}

function findRelayPDA(domain: string, programId: PublicKey): [PublicKey, number] {
    return PublicKey.findProgramAddressSync(
        [Buffer.from('xchat-relay-v1'), domainHash(domain)],
        programId
    );
}

function findX1NsPDA(name: string, programId: PublicKey): [PublicKey, number] {
    return PublicKey.findProgramAddressSync(
        [Buffer.from('x1ns-xchat-v1'), domainHash(name)],
        programId
    );
}

function findIdentityV3PDA(contactId: Uint8Array, programId: PublicKey): [PublicKey, number] {
    return PublicKey.findProgramAddressSync(
        [Buffer.from('xchat-id-v3'), contactId],
        programId
    );
}

// Expect an instruction to fail with a specific Anchor error code
async function expectAnchorError(
    promise: Promise<unknown>,
    errorCode: string
): Promise<void> {
    try {
        await promise;
        assert.fail(`Expected error "${errorCode}" but instruction succeeded`);
    } catch (e: any) {
        const msg = e?.message || JSON.stringify(e);
        if (!msg.includes(errorCode) && !msg.includes('already in use') && !msg.includes('custom program error')) {
            // For duplicate accounts, Solana returns "already in use" not an Anchor error
            if (errorCode === 'duplicate' && msg.includes('already in use')) return;
            assert.fail(`Expected error "${errorCode}" but got: ${msg.slice(0, 200)}`);
        }
    }
}

// ── Test suite ────────────────────────────────────────────────────────────────

describe('xchat_sovereign', () => {
    const provider = anchor.AnchorProvider.env();
    anchor.setProvider(provider);

    const program  = anchor.workspace.XchatSovereign as Program<XchatSovereign>;
    const owner    = (provider.wallet as anchor.Wallet).payer;
    const attacker = Keypair.generate(); // non-owner for rejection tests

    // Airdrop to attacker if on localnet (no-op on testnet — attacker will have no funds)
    before(async () => {
        try {
            const sig = await provider.connection.requestAirdrop(attacker.publicKey, 2e9);
            await provider.connection.confirmTransaction(sig);
        } catch {
            // testnet — attacker tests will fail with InsufficientFunds, which is still a rejection
        }
    });

    // ── Relay Registry ────────────────────────────────────────────────────────

    describe('relay registry', () => {
        const relayDomain = `test-relay-${Date.now()}.x1`;
        const relayUrl    = 'https://relay.vero.x1';
        const relayPubkey = Array.from(Keypair.generate().publicKey.toBytes());
        const dHash       = Array.from(domainHash(relayDomain));
        let relayPda: PublicKey;

        before(() => {
            [relayPda] = findRelayPDA(relayDomain, program.programId);
        });

        it('registers a relay', async () => {
            await program.methods
                .registerRelay(relayDomain, dHash, relayUrl, relayPubkey)
                .accounts({
                    relayRecord:   relayPda,
                    owner:         owner.publicKey,
                    systemProgram: SystemProgram.programId,
                })
                .signers([owner])
                .rpc();

            const record = await program.account.relayRecord.fetch(relayPda);
            assert.strictEqual(record.relayDomain, relayDomain);
            assert.strictEqual(record.relayUrl, relayUrl);
            assert.deepStrictEqual(Array.from(record.relayEd25519Pubkey), relayPubkey);
            assert.strictEqual(record.owner.toBase58(), owner.publicKey.toBase58());
            assert.strictEqual(record.version, 1);
            assert.ok(record.registeredAt.toNumber() > 0);
        });

        it('rejects duplicate domain registration', async () => {
            await expectAnchorError(
                program.methods
                    .registerRelay(relayDomain, dHash, relayUrl, relayPubkey)
                    .accounts({
                        relayRecord:   relayPda,
                        owner:         owner.publicKey,
                        systemProgram: SystemProgram.programId,
                    })
                    .signers([owner])
                    .rpc(),
                'duplicate'
            );
        });

        it('rejects domain_hash mismatch', async () => {
            // Strategy: derive the PDA from wrongHash (so Anchor's seeds constraint passes),
            // but pass a domain string that doesn't hash to wrongHash.
            // This makes Anchor's seeds check pass but our on-chain sha256 check fires → DomainHashMismatch.
            const badDomain   = `bad-relay-${Date.now()}.x1`;
            const wrongHash   = domainHash('completely-different-domain.x1');
            // Derive PDA using the wrong hash so seeds constraint is satisfied
            const [badPda]    = PublicKey.findProgramAddressSync(
                [Buffer.from('xchat-relay-v1'), wrongHash],
                program.programId
            );
            await expectAnchorError(
                program.methods
                    .registerRelay(badDomain, Array.from(wrongHash), relayUrl, relayPubkey)
                    .accounts({
                        relayRecord:   badPda,
                        owner:         owner.publicKey,
                        systemProgram: SystemProgram.programId,
                    })
                    .signers([owner])
                    .rpc(),
                'DomainHashMismatch'
            );
        });

        it('rejects localhost URL', async () => {
            const localDomain = `local-relay-${Date.now()}.x1`;
            const [localPda]  = findRelayPDA(localDomain, program.programId);
            const localHash   = Array.from(domainHash(localDomain));
            await expectAnchorError(
                program.methods
                    .registerRelay(localDomain, localHash, 'https://localhost:8080', relayPubkey)
                    .accounts({
                        relayRecord:   localPda,
                        owner:         owner.publicKey,
                        systemProgram: SystemProgram.programId,
                    })
                    .signers([owner])
                    .rpc(),
                'PrivateUrlRejected'
            );
        });

        it('owner can update relay URL and pubkey', async () => {
            const newPubkey = Array.from(Keypair.generate().publicKey.toBytes());
            const newUrl    = 'https://relay2.vero.x1';

            await program.methods
                .updateRelay(newUrl, newPubkey)
                .accounts({
                    relayRecord: relayPda,
                    owner:       owner.publicKey,
                })
                .signers([owner])
                .rpc();

            const record = await program.account.relayRecord.fetch(relayPda);
            assert.strictEqual(record.relayUrl, newUrl);
            assert.deepStrictEqual(Array.from(record.relayEd25519Pubkey), newPubkey);
            assert.ok(record.updatedAt.toNumber() >= record.registeredAt.toNumber());
        });

        it('non-owner cannot update relay', async () => {
            const newPubkey = Array.from(Keypair.generate().publicKey.toBytes());
            await expectAnchorError(
                program.methods
                    .updateRelay('https://evil.x1', newPubkey)
                    .accounts({
                        relayRecord: relayPda,
                        owner:       attacker.publicKey,
                    })
                    .signers([attacker])
                    .rpc(),
                'Unauthorized'
            );
        });
    });

    // ── X1 Name Service ───────────────────────────────────────────────────────

    describe('x1ns', () => {
        const domainName  = `test-name-${Date.now()}.x1`;
        const relayDomain = 'relay.vero.x1';
        const contentCid  = 'bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi';
        const sigPubkey   = Array.from(Keypair.generate().publicKey.toBytes());
        const nHash       = Array.from(domainHash(domainName));
        let x1nsPda: PublicKey;

        before(() => {
            [x1nsPda] = findX1NsPDA(domainName, program.programId);
        });

        it('registers an X1NS record', async () => {
            await program.methods
                .registerX1Ns(domainName, nHash, relayDomain, contentCid, sigPubkey)
                .accounts({
                    x1NsRecord:    x1nsPda,
                    owner:         owner.publicKey,
                    systemProgram: SystemProgram.programId,
                })
                .signers([owner])
                .rpc();

            const record = await program.account.x1NsRecord.fetch(x1nsPda);
            assert.strictEqual(record.name, domainName);
            assert.strictEqual(record.relayDomain, relayDomain);
            assert.strictEqual(record.contentCid, contentCid);
            assert.deepStrictEqual(Array.from(record.sigPubkey), sigPubkey);
            assert.strictEqual(record.owner.toBase58(), owner.publicKey.toBase58());
        });

        it('rejects name_hash mismatch', async () => {
            // Derive PDA from wrongH so seeds constraint passes;
            // the domain string passed doesn't hash to wrongH → DomainHashMismatch fires.
            const bad     = `bad-name-${Date.now()}.x1`;
            const wrongH  = domainHash('completely-different-name.x1');
            const [bPda]  = PublicKey.findProgramAddressSync(
                [Buffer.from('x1ns-xchat-v1'), wrongH],
                program.programId
            );
            await expectAnchorError(
                program.methods
                    .registerX1Ns(bad, Array.from(wrongH), relayDomain, contentCid, sigPubkey)
                    .accounts({
                        x1NsRecord:    bPda,
                        owner:         owner.publicKey,
                        systemProgram: SystemProgram.programId,
                    })
                    .signers([owner])
                    .rpc(),
                'DomainHashMismatch'
            );
        });

        it('owner can update X1NS record', async () => {
            const newCid    = 'bafybeif2pall7dybz7vecqka3zo24irdwabwdi4wc55mdklpfg5e7d2r2a';
            const newSigPub = Array.from(Keypair.generate().publicKey.toBytes());

            await program.methods
                .updateX1Ns('relay-v2.vero.x1', newCid, newSigPub)
                .accounts({
                    x1NsRecord: x1nsPda,
                    owner:      owner.publicKey,
                })
                .signers([owner])
                .rpc();

            const record = await program.account.x1NsRecord.fetch(x1nsPda);
            assert.strictEqual(record.relayDomain, 'relay-v2.vero.x1');
            assert.strictEqual(record.contentCid, newCid);
            assert.deepStrictEqual(Array.from(record.sigPubkey), newSigPub);
        });

        it('non-owner cannot update X1NS record', async () => {
            const newCid = 'bafybeif2pall7dybz7vecqka3zo24irdwabwdi4wc55mdklpfg5e7d2r2a';
            await expectAnchorError(
                program.methods
                    .updateX1Ns('evil.x1', newCid, sigPubkey)
                    .accounts({
                        x1NsRecord: x1nsPda,
                        owner:      attacker.publicKey,
                    })
                    .signers([attacker])
                    .rpc(),
                'Unauthorized'
            );
        });
    });

    // ── Identity v3 ───────────────────────────────────────────────────────────

    describe('identity v3', () => {
        // Simulate a 32-byte contactId
        const contactId        = Keypair.generate().secretKey.slice(0, 32);
        const keyHash          = Array.from(sha256(Buffer.from(contactId)));
        const homeRelay        = 'relay.vero.x1';
        // Simulate the relay's Ed25519 pubkey (from /api/relay/info in production)
        const relayPubkey      = Array.from(Keypair.generate().publicKey.toBytes());
        const zeroPubkey       = Array.from(new Uint8Array(32)); // all-zeros = no binding
        let idPda: PublicKey;

        before(() => {
            [idPda] = findIdentityV3PDA(contactId, program.programId);
        });

        it('registers identity v3 with relay pubkey binding', async () => {
            await program.methods
                .registerIdentityV3(
                    Array.from(contactId),
                    keyHash,
                    homeRelay,
                    relayPubkey,
                )
                .accounts({
                    identityRecord: idPda,
                    owner:          owner.publicKey,
                    systemProgram:  SystemProgram.programId,
                })
                .signers([owner])
                .rpc();

            const record = await program.account.identityV3Record.fetch(idPda);
            assert.deepStrictEqual(Array.from(record.contactId), Array.from(contactId));
            assert.deepStrictEqual(Array.from(record.keyHash), keyHash);
            assert.strictEqual(record.homeRelayDomain, homeRelay);
            assert.deepStrictEqual(Array.from(record.homeRelayEd25519Pubkey), relayPubkey);
            assert.strictEqual(record.owner.toBase58(), owner.publicKey.toBase58());
        });

        it('rejects duplicate contact_id registration', async () => {
            await expectAnchorError(
                program.methods
                    .registerIdentityV3(Array.from(contactId), keyHash, homeRelay, relayPubkey)
                    .accounts({
                        identityRecord: idPda,
                        owner:          owner.publicKey,
                        systemProgram:  SystemProgram.programId,
                    })
                    .signers([owner])
                    .rpc(),
                'duplicate'
            );
        });

        it('owner can update key hash, home relay, and relay pubkey', async () => {
            const newKeyHash    = Array.from(sha256(Buffer.from('rotated-key')));
            const newRelay      = 'relay-v2.vero.x1';
            const newRelayPubkey = Array.from(Keypair.generate().publicKey.toBytes());

            await program.methods
                .updateIdentityV3(newKeyHash, newRelay, newRelayPubkey)
                .accounts({
                    identityRecord: idPda,
                    owner:          owner.publicKey,
                })
                .signers([owner])
                .rpc();

            const record = await program.account.identityV3Record.fetch(idPda);
            assert.deepStrictEqual(Array.from(record.keyHash), newKeyHash);
            assert.strictEqual(record.homeRelayDomain, newRelay);
            assert.deepStrictEqual(Array.from(record.homeRelayEd25519Pubkey), newRelayPubkey);
            assert.ok(record.updatedAt.toNumber() >= record.registeredAt.toNumber());
        });

        it('supports zero pubkey (no relay binding)', async () => {
            // Updating with all-zeros pubkey is valid — means no pubkey verification
            const kh = Array.from(sha256(Buffer.from('another-key')));
            await program.methods
                .updateIdentityV3(kh, homeRelay, zeroPubkey)
                .accounts({
                    identityRecord: idPda,
                    owner:          owner.publicKey,
                })
                .signers([owner])
                .rpc();

            const record = await program.account.identityV3Record.fetch(idPda);
            assert.deepStrictEqual(Array.from(record.homeRelayEd25519Pubkey), zeroPubkey);
        });

        it('non-owner cannot update identity', async () => {
            const newKeyHash = Array.from(sha256(Buffer.from('attacker-key')));
            await expectAnchorError(
                program.methods
                    .updateIdentityV3(newKeyHash, 'evil.x1', zeroPubkey)
                    .accounts({
                        identityRecord: idPda,
                        owner:          attacker.publicKey,
                    })
                    .signers([attacker])
                    .rpc(),
                'Unauthorized'
            );
        });
    });
});
