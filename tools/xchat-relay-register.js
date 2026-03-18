#!/usr/bin/env node
/**
 * xchat-relay-register.js — Register a relay on-chain (v2, pubkey-as-identity)
 *
 * PDA: ["xchat-relay-v1-pk", relay_pubkey[32]] — no owner/wallet stored.
 * The relay's Ed25519 keypair co-signs to prove ownership.
 * A separate fee-payer wallet pays the rent — it is NOT stored in the PDA,
 * keeping the operator's wallet unlinkable from the relay identity.
 *
 * Usage:
 *   node tools/xchat-relay-register.js \
 *     --relay-identity data/relay-identity.json \
 *     --fee-payer /path/to/funded-wallet.json \
 *     --domain relay.vero.x1 \
 *     [--rpc https://rpc.testnet.x1.xyz] \
 *     [--dry-run] \
 *     [--check]
 *
 * fee-payer JSON format: 64-byte array [privateKey(32) || publicKey(32)]
 *   Generate: solana-keygen new --outfile fee-payer.json
 *   Fund:     send ≥0.003 XNT to the address shown
 *
 * Privacy: the fee-payer address appears in the transaction record but is
 * never stored in the PDA data. Use any wallet — a fresh one is recommended.
 */

import { readFileSync, writeFileSync, existsSync } from 'fs';
import { createHash } from 'crypto';
import { parseArgs } from 'util';
import * as web3 from '@solana/web3.js';

const { Connection, PublicKey, Transaction, TransactionInstruction,
        SystemProgram, Keypair } = web3;

const XCHAT_SOVEREIGN_PROGRAM_ID = 'DdyU28aFeSqUgiD3bLdck7Gzv7AvqpdgT9Yw1doiwWH8';
const DEFAULT_RPC = 'https://rpc.testnet.x1.xyz';

// ── Anchor discriminator ──────────────────────────────────────────────────────

function sha256(data) {
    return createHash('sha256').update(data).digest();
}

function anchorDisc(name) {
    return sha256(Buffer.from(`global:${name}`)).slice(0, 8);
}

const IX_REGISTER_RELAY_V2 = anchorDisc('register_relay_v2');

// ── Borsh encoding helpers ────────────────────────────────────────────────────

function u32LE(n) {
    const b = Buffer.alloc(4);
    b.writeUInt32LE(n, 0);
    return b;
}

function concatBufs(...parts) {
    return Buffer.concat(parts.map(p => Buffer.isBuffer(p) ? p : Buffer.from(p)));
}

// ── Main ──────────────────────────────────────────────────────────────────────

const { values: args } = parseArgs({
    options: {
        'relay-identity': { type: 'string', default: 'data/relay-identity.json' },
        'fee-payer':       { type: 'string' },
        'domain':          { type: 'string' },
        'rpc':             { type: 'string', default: DEFAULT_RPC },
        'dry-run':         { type: 'boolean', default: false },
        'check':           { type: 'boolean', default: false },
    },
    strict: false,
});

async function main() {
    // ── Load relay identity ───────────────────────────────────────────────────
    const idPath = args['relay-identity'];
    if (!existsSync(idPath)) {
        console.error(`Relay identity file not found: ${idPath}`);
        process.exit(1);
    }
    const idJson = JSON.parse(readFileSync(idPath, 'utf8'));
    const relayPrivRaw = Buffer.from(idJson.privateKey, 'base64');
    const relayPubRaw  = Buffer.from(idJson.publicKey,  'base64');
    if (relayPrivRaw.length !== 32 || relayPubRaw.length !== 32) {
        console.error('Invalid relay identity: keys must be 32 bytes each (base64-encoded)');
        process.exit(1);
    }

    // Solana Keypair from raw Ed25519 seed: [seed(32) || pubkey(32)]
    const relayKeypair = Keypair.fromSecretKey(Buffer.concat([relayPrivRaw, relayPubRaw]));
    console.log(`Relay pubkey : ${relayKeypair.publicKey.toBase58()}`);

    // ── Domain ────────────────────────────────────────────────────────────────
    const domain = args['domain'] || idJson.domain;
    if (!domain || domain.length < 3) {
        console.error('Relay domain is required (--domain or "domain" field in relay-identity.json)');
        process.exit(1);
    }
    console.log(`Relay domain : ${domain}`);

    // ── Derive PDAs ───────────────────────────────────────────────────────────
    const programPk = new PublicKey(XCHAT_SOVEREIGN_PROGRAM_ID);

    const [v2Pda, v2Bump] = PublicKey.findProgramAddressSync(
        [Buffer.from('xchat-relay-v1-pk'), relayPubRaw],
        programPk
    );
    console.log(`v2 PDA       : ${v2Pda.toBase58()} (bump: ${v2Bump})`);

    const domHash = sha256(Buffer.from(domain, 'utf8'));
    const [v1Pda] = PublicKey.findProgramAddressSync(
        [Buffer.from('xchat-relay-v1'), domHash],
        programPk
    );
    console.log(`v1 PDA       : ${v1Pda.toBase58()} (domain-indexed)`);

    const rpcUrl = args['rpc'];
    const connection = new Connection(rpcUrl, 'confirmed');

    // ── Check-only mode ───────────────────────────────────────────────────────
    if (args['check']) {
        const [v1Info, v2Info] = await Promise.all([
            connection.getAccountInfo(v1Pda),
            connection.getAccountInfo(v2Pda),
        ]);
        console.log(`v1 registered: ${v1Info ? 'YES' : 'NO'}`);
        console.log(`v2 registered: ${v2Info ? 'YES' : 'NO'}`);
        process.exit(v2Info ? 0 : 1);
    }

    // ── Check if already registered ───────────────────────────────────────────
    const v2Info = await connection.getAccountInfo(v2Pda);
    if (v2Info) {
        console.log('\n✓ Relay already registered on-chain (v2). Nothing to do.');
        // Optionally write PDA address back to relay-identity.json
        if (!idJson.onChainPda) {
            idJson.onChainPda = v2Pda.toBase58();
            writeFileSync(idPath, JSON.stringify(idJson, null, 2));
            console.log('  Updated relay-identity.json with onChainPda field.');
        }
        process.exit(0);
    }

    // ── Load fee payer ────────────────────────────────────────────────────────
    if (!args['fee-payer'] && !args['dry-run']) {
        console.error('\nError: --fee-payer is required for registration.');
        console.error('This wallet pays the rent but is NOT stored on-chain.');
        console.error('Use any funded wallet — a fresh one is recommended for privacy.');
        console.error('\nGenerate a fresh fee-payer wallet:');
        console.error('  solana-keygen new --outfile fee-payer.json');
        console.error('  # Fund it with ≥0.003 XNT, then run this command again');
        process.exit(1);
    }

    let feePayerKeypair = relayKeypair; // default: relay pays for itself
    if (args['fee-payer']) {
        const fpRaw = JSON.parse(readFileSync(args['fee-payer'], 'utf8'));
        feePayerKeypair = Keypair.fromSecretKey(Uint8Array.from(fpRaw));
        console.log(`Fee payer    : ${feePayerKeypair.publicKey.toBase58()}`);
        if (feePayerKeypair.publicKey.equals(relayKeypair.publicKey)) {
            console.warn('  Note: fee-payer and relay signer are the same key (self-pay mode).');
            console.warn('  For maximum privacy, use a separate wallet as fee-payer.');
        }
    } else {
        console.log(`Fee payer    : ${relayKeypair.publicKey.toBase58()} (self-pay)`);
    }

    // ── Compute key_hash = SHA-256(domain_bytes || relay_pubkey) ─────────────
    const domBytes = Buffer.from(domain, 'utf8');
    const keyHash  = sha256(Buffer.concat([domBytes, relayPubRaw]));
    console.log(`key_hash     : ${keyHash.toString('hex')}`);

    // ── Build instruction ─────────────────────────────────────────────────────
    // Anchor Borsh: [8 disc][4+N domain][32 relay_pubkey][32 key_hash]
    const ixData = concatBufs(
        IX_REGISTER_RELAY_V2,
        u32LE(domBytes.length), domBytes,
        relayPubRaw,
        keyHash,
    );

    const ix = new TransactionInstruction({
        programId: programPk,
        keys: [
            { pubkey: v2Pda,                       isSigner: false, isWritable: true  },
            { pubkey: relayKeypair.publicKey,       isSigner: true,  isWritable: false }, // relay_signer
            { pubkey: feePayerKeypair.publicKey,   isSigner: true,  isWritable: true  }, // fee_payer
            { pubkey: SystemProgram.programId,     isSigner: false, isWritable: false },
        ],
        data: ixData,
    });

    // ── Dry-run ───────────────────────────────────────────────────────────────
    if (args['dry-run']) {
        console.log('\n[dry-run] Transaction NOT submitted.');
        console.log(`  PDA to create : ${v2Pda.toBase58()}`);
        console.log(`  relay_signer  : ${relayKeypair.publicKey.toBase58()}`);
        console.log(`  fee_payer     : ${feePayerKeypair.publicKey.toBase58()}`);
        console.log(`  domain        : ${domain}`);
        console.log(`  key_hash      : ${keyHash.toString('hex')}`);
        process.exit(0);
    }

    // ── Check fee-payer balance ───────────────────────────────────────────────
    const balance = await connection.getBalance(feePayerKeypair.publicKey);
    const rentMin = await connection.getMinimumBalanceForRentExemption(192);
    const needed  = rentMin + 10000; // rent + tx fee buffer
    console.log(`Fee-payer balance: ${balance} lamports (need ≥${needed})`);
    if (balance < needed) {
        console.error(`\nError: fee-payer wallet needs at least ${needed} lamports.`);
        console.error(`Fund ${feePayerKeypair.publicKey.toBase58()} with ≥${(needed / 1e9).toFixed(4)} XNT`);
        process.exit(1);
    }

    // ── Build and send transaction ────────────────────────────────────────────
    console.log('\nSubmitting transaction...');
    const tx = new Transaction().add(ix);
    const { blockhash, lastValidBlockHeight } = await connection.getLatestBlockhash('confirmed');
    tx.recentBlockhash  = blockhash;
    tx.feePayer         = feePayerKeypair.publicKey;

    // Both relay_signer and fee_payer must sign
    tx.sign(relayKeypair, feePayerKeypair);

    const rawTx = tx.serialize();
    const sig   = await connection.sendRawTransaction(rawTx, { skipPreflight: false });
    console.log(`Transaction  : ${sig}`);
    console.log('Confirming...');

    await connection.confirmTransaction({ signature: sig, blockhash, lastValidBlockHeight }, 'confirmed');
    console.log('\n✓ Relay registered on-chain (v2).');
    console.log(`  PDA     : ${v2Pda.toBase58()}`);
    console.log(`  Explorer: https://explorer.testnet.x1.xyz/tx/${sig}`);

    // Write PDA address to relay-identity.json
    idJson.onChainPda    = v2Pda.toBase58();
    idJson.registeredAt  = Math.floor(Date.now() / 1000);
    idJson.registrationTx = sig;
    writeFileSync(idPath, JSON.stringify(idJson, null, 2));
    console.log('\n  Updated relay-identity.json with onChainPda, registeredAt, registrationTx.');
    console.log('  The fee-payer wallet address is NOT recorded here.');
}

main().catch(e => { console.error('\nError:', e.message); process.exit(1); });
