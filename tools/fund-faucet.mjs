#!/usr/bin/env node
/**
 * fund-faucet.mjs — refill the user-faucet pool that pays for every Kryptark sign-up.
 *
 *   node tools/fund-faucet.mjs --keypair <funder.json> --amount <XNT>          # dry run (simulate)
 *   node tools/fund-faucet.mjs --keypair <funder.json> --amount <XNT> --send   # really send
 *   node tools/fund-faucet.mjs --status                                         # pool state only
 *
 * Do NOT fund the pool with a plain transfer. The program only hands out what its own
 * `balance` field says it holds, and only `fund_faucet` increases that field. A plain
 * transfer adds lamports the program never counts and can never pay out. Any wallet may
 * call fund_faucet; it does not have to be the pool authority.
 */
import { readFileSync } from 'fs';
import { Connection, Keypair, PublicKey, Transaction, TransactionInstruction, SystemProgram, ComputeBudgetProgram, LAMPORTS_PER_SOL } from '@solana/web3.js';

const PROGRAM = new PublicKey('stskNxdsPZ9ZgPYrfYaxZGT8325naiVKGfyM53oKTr2');
const POOL    = new PublicKey('8jtn4YbNGaHYGBooaVJLMBzRw6ns6PQzN7qgR7q4bALU'); // ["pool_v2", faucet authority]
const FUND_FAUCET = Buffer.from([85, 161, 40, 227, 85, 213, 44, 199]);

const args = process.argv.slice(2);
const arg = (f) => { const i = args.indexOf(f); return i >= 0 ? args[i + 1] : null; };
const conn = new Connection(arg('--rpc') || 'https://rpc.mainnet.x1.xyz', 'confirmed');

async function poolState() {
    const acct = await conn.getAccountInfo(POOL);
    if (!acct || !acct.owner.equals(PROGRAM)) throw new Error('pool account missing or not owned by the faucet program');
    const d = acct.data;
    let o = 40; o += 1 + (d[40] ? 32 : 0);                       // skip authority + Option<multisig>
    const u64 = () => { const v = d.readBigUInt64LE(o); o += 8; return v; };
    const balance = u64(), distributed = u64(); u64(); u64(); const pendingRef = u64(); const claim = u64();
    return { balance, distributed, pendingRef, claim, lamports: acct.lamports };
}
const xnt = (l) => (Number(l) / LAMPORTS_PER_SOL).toFixed(4);

const st = await poolState();
console.log(`Pool ${POOL.toBase58()}`);
console.log(`  available ${xnt(st.balance)} XNT  (enough for ${Number(st.balance / (st.claim || 1n))} sign-ups at ${xnt(st.claim)} XNT)`);
console.log(`  distributed so far ${xnt(st.distributed)} XNT`);
if (args.includes('--status')) process.exit(0);

const kpPath = arg('--keypair'), amount = parseFloat(arg('--amount'));
if (!kpPath || !(amount > 0) || amount > 1000) { console.error('usage: --keypair <funder.json> --amount <XNT, 0-1000> [--send]'); process.exit(1); }
const funder = Keypair.fromSecretKey(Uint8Array.from(JSON.parse(readFileSync(kpPath, 'utf8'))));
const lamports = BigInt(Math.round(amount * LAMPORTS_PER_SOL));
const data = Buffer.alloc(16); FUND_FAUCET.copy(data, 0); data.writeBigUInt64LE(lamports, 8);
const ix = new TransactionInstruction({
    programId: PROGRAM, data,
    keys: [
        { pubkey: funder.publicKey, isSigner: true, isWritable: true },
        { pubkey: POOL, isSigner: false, isWritable: true },
        { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ],
});
const { blockhash, lastValidBlockHeight } = await conn.getLatestBlockhash('confirmed');
const tx = new Transaction({ feePayer: funder.publicKey, recentBlockhash: blockhash })
    .add(ComputeBudgetProgram.setComputeUnitLimit({ units: 30_000 })).add(ix);
tx.sign(funder);
console.log(`Funder ${funder.publicKey.toBase58()} (balance ${xnt(await conn.getBalance(funder.publicKey))} XNT) → ${amount} XNT`);
const sim = await conn.simulateTransaction(tx);
if (sim.value.err) { console.error('Simulation failed:', JSON.stringify(sim.value.err), '\n' + (sim.value.logs || []).join('\n')); process.exit(1); }
console.log(`Simulation OK (${sim.value.unitsConsumed} CU).`);
if (!args.includes('--send')) { console.log('Dry run only. Add --send to fund the pool.'); process.exit(0); }
const sig = await conn.sendRawTransaction(tx.serialize(), { preflightCommitment: 'confirmed' });
await conn.confirmTransaction({ signature: sig, blockhash, lastValidBlockHeight }, 'confirmed');
const after = await poolState();
console.log(`Sent ${sig}\nPool now ${xnt(after.balance)} XNT available.`);
