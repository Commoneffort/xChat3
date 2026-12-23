/**
 * tools-xdex.js — XDEX (X1's CPMM AMM DEX) trading tools for the agent.
 *
 * Interface provenance: the swap_base_input discriminator, 13-account order, AMM
 * config address, and 637-byte pool layout are all VERIFIED against live mainnet
 * swaps (ported from the operator's own XDEX trading agent — a separate repo, not
 * production — and cross-checked with xdex-indexer's on-chain decoding). This is
 * not a guessed IDL.
 *
 * Reads (pools/quote/positions) are default-on with `tools.x1`. The swap itself is
 * gated exactly like x1_send_xnt: opt-in `tools.allowSigning`, agent's OWN
 * seed-derived wallet, and per-sender authorization via AgentPermissions checked in
 * the HANDLER against the Ed25519-verified sender — the model cannot bypass it.
 *
 * Spend accounting for swaps: a swap doesn't send funds away — the wallet keeps the
 * output — but an ungated swap tool would still let a group member churn the agent's
 * funds (slippage griefing, pumping their own illiquid token). So non-owner swaps
 * (a) are only allowed on pools with a native-XNT side, (b) count the XNT side of
 * the trade against the member's per-tx/daily budget, and (c) respect the global
 * per-tx cap. The owner can trade any pool, uncapped, still slippage/impact-guarded.
 */

import { makeRpc, makeVerifyRpc } from './agent-anchor.js';
import { Keypair, PublicKey, SystemProgram, Transaction, TransactionInstruction } from '@solana/web3.js';
import { httpRequest } from './agent-http.js';
import { assertNoWebTaint } from './tools-browse.js';

export const XDEX_PROGRAM_ID = new PublicKey('sEsYH97wqmfnkzHedjNcw3zyJdPvUmsa9AixhS4b4fN');
export const XDEX_AMM_CONFIG = new PublicKey('9Dpjw2pB5kXJr6ZTHiqzEMfJPic3om9jgNacnwpLCoaU');
const SWAP_BASE_INPUT_DISC = Buffer.from([0x8f, 0xbe, 0x5a, 0xda, 0xc4, 0x1e, 0x33, 0xde]);
const POOL_SIZE = 637;
// Pool account layout (verified on-chain — see header).
const L = { AUTHORITY: 8, VAULT_A: 72, VAULT_B: 104, LP_MINT: 136, TOKEN_A_MINT: 168, TOKEN_B_MINT: 200, TOKEN_A_PROGRAM: 232, TOKEN_B_PROGRAM: 264 };
const FEE_BPS = 300;

// No independent liquidity/reputation oracle exists for XDEX pools — reserves are read
// live from the pool's own on-chain vaults, which is real and unspoofable, but a pool
// with tiny absolute liquidity is trivially manipulable moment-to-moment (cheap to push
// to any ratio for a block or two), so its own price-impact math can look fine while the
// received token is a worthless/scam decoy. This hardcoded floor is a basic dust-pool
// sanity check, not a real reputation system — it's non-overridable downward; an owner
// policy (minPoolLiquidityXnt) can only raise it further. Only checkable when the pool
// has a native-XNT side, since that's the one denomination we have a real number for.
const MIN_POOL_XNT_LIQUIDITY = 5;

const NATIVE_MINT = new PublicKey('So11111111111111111111111111111111111111112');
const TOKEN_PROGRAM = new PublicKey('TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA');
const TOKEN_2022_PROGRAM = new PublicKey('TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb');
const ATA_PROGRAM = new PublicKey('ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL');
const LAMPORTS_PER_XNT = 1_000_000_000;

function ataFor(owner, mint, tokenProgram) {
    return PublicKey.findProgramAddressSync(
        [owner.toBuffer(), tokenProgram.toBuffer(), mint.toBuffer()], ATA_PROGRAM)[0];
}

function createAtaIdempotentIx(payer, ata, owner, mint, tokenProgram) {
    return new TransactionInstruction({
        programId: ATA_PROGRAM,
        keys: [
            { pubkey: payer, isSigner: true, isWritable: true },
            { pubkey: ata, isSigner: false, isWritable: true },
            { pubkey: owner, isSigner: false, isWritable: false },
            { pubkey: mint, isSigner: false, isWritable: false },
            { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
            { pubkey: tokenProgram, isSigner: false, isWritable: false },
        ],
        data: Buffer.from([1]), // CreateIdempotent
    });
}

function syncNativeIx(ata) {
    return new TransactionInstruction({
        programId: TOKEN_PROGRAM,
        keys: [{ pubkey: ata, isSigner: false, isWritable: true }],
        data: Buffer.from([17]), // SyncNative
    });
}

function closeAccountIx(ata, dest, owner) {
    return new TransactionInstruction({
        programId: TOKEN_PROGRAM,
        keys: [
            { pubkey: ata, isSigner: false, isWritable: true },
            { pubkey: dest, isSigner: false, isWritable: true },
            { pubkey: owner, isSigner: true, isWritable: false },
        ],
        data: Buffer.from([9]), // CloseAccount
    });
}

function decodePool(address, data) {
    if (data.length < 296) throw new Error(`not an XDEX pool (size ${data.length})`);
    const pk = (off) => new PublicKey(data.subarray(off, off + 32));
    return {
        address: new PublicKey(address),
        authority: pk(L.AUTHORITY),
        vaultA: pk(L.VAULT_A),
        vaultB: pk(L.VAULT_B),
        lpMint: pk(L.LP_MINT),
        tokenAMint: pk(L.TOKEN_A_MINT),
        tokenBMint: pk(L.TOKEN_B_MINT),
        tokenAProgram: pk(L.TOKEN_A_PROGRAM),
        tokenBProgram: pk(L.TOKEN_B_PROGRAM),
    };
}

/** The pool's native-XNT-side reserve in UI units, or null if neither side is native XNT. */
function nativeLiquidityXnt(pool) {
    if (pool.tokenAMint.equals(NATIVE_MINT)) return Number(pool.reserveA) / 10 ** pool.decimalsA;
    if (pool.tokenBMint.equals(NATIVE_MINT)) return Number(pool.reserveB) / 10 ** pool.decimalsB;
    return null;
}

/** Constant-product quote with fee — same math XDEX executes on-chain. */
function cpmmQuote(reserveIn, reserveOut, amountInRaw) {
    const afterFee = (amountInRaw * BigInt(10000 - FEE_BPS)) / 10000n;
    const newIn = reserveIn + afterFee;
    const out = reserveOut - (reserveIn * reserveOut) / newIn;
    const spot = (reserveOut * 1_000_000n) / reserveIn;
    const exec = afterFee > 0n ? (out * 1_000_000n) / afterFee : 0n;
    const priceImpactBps = spot > 0n ? Number(((spot - exec) * 10000n) / spot) : 0;
    return { out, priceImpactBps: Math.max(0, priceImpactBps) };
}

export function buildXdexTools({ apiBase, insecure = false, walletSeed, allowSigning = false, maxXntPerTx = 1, permissions = null, policy = null }) {
    const wallet = walletSeed ? Keypair.fromSeed(walletSeed.slice(0, 32)) : null;

    // Reads that decide something (balances, pool reserves, transactions) and sends go to the
    // public X1 RPC, never through the relay, which could forge them. Pool discovery is the
    // one exception (public RPCs may refuse program scans); every pool found is re-read here.
    const _verify = makeVerifyRpc({ apiBase, insecure });
    const _relay = makeRpc({ apiBase, insecure });
    async function rpc(method, params = []) {
        return (method === 'getProgramAccounts' ? _relay : _verify)(method, params);
    }

    async function fetchPool(poolAddress) {
        const info = await rpc('getAccountInfo', [String(poolAddress), { encoding: 'base64' }]);
        if (!info?.value) throw new Error(`pool not found: ${poolAddress}`);
        if (info.value.owner !== XDEX_PROGRAM_ID.toBase58()) throw new Error('account is not owned by the XDEX program');
        const pool = decodePool(poolAddress, Buffer.from(info.value.data[0], 'base64'));
        const [a, b] = await Promise.all([
            rpc('getTokenAccountBalance', [pool.vaultA.toBase58()]),
            rpc('getTokenAccountBalance', [pool.vaultB.toBase58()]),
        ]);
        pool.reserveA = BigInt(a?.value?.amount || '0');
        pool.reserveB = BigInt(b?.value?.amount || '0');
        pool.decimalsA = a?.value?.decimals ?? 9;
        pool.decimalsB = b?.value?.decimals ?? 9;
        if (pool.reserveA === 0n || pool.reserveB === 0n) throw new Error('pool has no liquidity');
        return pool;
    }

    /** Resolve direction + a quote for a UI-units amount. */
    function quoteFor(pool, inputMint, amountIn) {
        const inMint = new PublicKey(inputMint);
        let dir;
        if (inMint.equals(pool.tokenAMint)) dir = 'AtoB';
        else if (inMint.equals(pool.tokenBMint)) dir = 'BtoA';
        else throw new Error('inputMint is not one of this pool\'s two tokens');
        const decIn = dir === 'AtoB' ? pool.decimalsA : pool.decimalsB;
        const decOut = dir === 'AtoB' ? pool.decimalsB : pool.decimalsA;
        const reserveIn = dir === 'AtoB' ? pool.reserveA : pool.reserveB;
        const reserveOut = dir === 'AtoB' ? pool.reserveB : pool.reserveA;
        const amountInRaw = BigInt(Math.round(Number(amountIn) * 10 ** decIn));
        if (amountInRaw <= 0n) throw new Error('amountIn must be > 0');
        const { out, priceImpactBps } = cpmmQuote(reserveIn, reserveOut, amountInRaw);
        const outputMint = dir === 'AtoB' ? pool.tokenBMint : pool.tokenAMint;
        return {
            dir, amountInRaw, decIn, decOut, outRaw: out, priceImpactBps,
            outputMint,
            inputIsNative: inMint.equals(NATIVE_MINT),
            outputIsNative: outputMint.equals(NATIVE_MINT),
            amountOutUi: Number(out) / 10 ** decOut,
        };
    }

    // ── Route discovery (verified pools only — no third-party router program) ─────
    // "Routing" here = comparing the best DIRECT pool against a 2-hop path through
    // native XNT, both built from the same verified swap_base_input instruction.
    // The unverified on-chain router (7ZueT8o1…) is deliberately not used: it has no
    // published IDL/SDK, and guessing an interface with real funds is not acceptable
    // (same rule as the bridge write path).
    const NATIVE = NATIVE_MINT.toBase58();
    // USDC.x — X1's bridged USDC (verified mint, already known-good: see tools-bridge.js
    // BRIDGE_KNOWN_MINTS / knowledge/x1.md). A stablecoin pool ratio is a real USD price,
    // not a third-party oracle — no new trust assumption beyond "USDC.x holds its peg".
    const USDC_MINT = 'B69chRzqzDCmdB5WYB8NRu5Yv5ZA95ABiZcdzCgGm9Tq';

    async function poolsByMint(mint) {
        const base = { encoding: 'base64', filters: [{ dataSize: POOL_SIZE }] };
        const [asA, asB] = await Promise.all([
            rpc('getProgramAccounts', [XDEX_PROGRAM_ID.toBase58(), { ...base, filters: [...base.filters, { memcmp: { offset: L.TOKEN_A_MINT, bytes: mint } }] }]),
            rpc('getProgramAccounts', [XDEX_PROGRAM_ID.toBase58(), { ...base, filters: [...base.filters, { memcmp: { offset: L.TOKEN_B_MINT, bytes: mint } }] }]),
        ]);
        return [...(asA || []), ...(asB || [])].map(({ pubkey, account }) => decodePool(pubkey, Buffer.from(account.data[0], 'base64')));
    }
    const poolHas = (p, mint) => p.tokenAMint.toBase58() === mint || p.tokenBMint.toBase58() === mint;

    async function bestQuote(poolMetas, inputMint, amountIn) {
        let best = null;
        for (const meta of poolMetas.slice(0, 8)) {
            try {
                const p = await fetchPool(meta.address.toBase58());
                // Dust-pool floor applied at DISCOVERY time too, not just before executing a
                // swap — otherwise route selection could still pick a thin, easily-manipulated
                // pool just because its quote briefly looks best.
                const liq = nativeLiquidityXnt(p);
                if (liq !== null && liq < MIN_POOL_XNT_LIQUIDITY) continue;
                const q = quoteFor(p, inputMint, amountIn);
                if (!best || q.amountOutUi > best.q.amountOutUi) best = { p, q };
            } catch { /* empty pool / wrong account — skip */ }
        }
        return best;
    }

    /** Best direct pool vs best 2-hop (input→XNT→output) path for an amount. */
    async function computeRoute(inputMint, outputMint, amountIn) {
        new PublicKey(inputMint); new PublicKey(outputMint);
        if (inputMint === outputMint) throw new Error('inputMint and outputMint are the same token');
        if (!(Number(amountIn) > 0)) throw new Error('amountIn must be > 0');
        const inPools = await poolsByMint(inputMint);
        const directBest = await bestQuote(inPools.filter((p) => poolHas(p, outputMint)), inputMint, amountIn);
        let twoHop = null;
        if (inputMint !== NATIVE && outputMint !== NATIVE) {
            const leg1Best = await bestQuote(inPools.filter((p) => poolHas(p, NATIVE)), inputMint, amountIn);
            if (leg1Best) {
                const outPools = await poolsByMint(outputMint);
                const leg2Best = await bestQuote(outPools.filter((p) => poolHas(p, NATIVE)), NATIVE, leg1Best.q.amountOutUi);
                if (leg2Best) twoHop = { leg1: leg1Best, leg2: leg2Best, midXnt: leg1Best.q.amountOutUi };
            }
        }
        return { directBest, twoHop };
    }

    /** Execution price for `amountXnt` XNT against the best live XNT/USDC.x pool. */
    async function usdPerXnt(amountXnt = 1) {
        const pools = await poolsByMint(NATIVE);
        const usdcPools = pools.filter((p) => poolHas(p, USDC_MINT));
        if (!usdcPools.length) return null;
        const best = await bestQuote(usdcPools, NATIVE, amountXnt);
        if (!best) return null;
        return { usdPerXnt: best.q.amountOutUi / amountXnt, pool: best.p.address.toBase58(), priceImpactBps: best.q.priceImpactBps };
    }

    const tools = [
        {
            name: 'xdex_find_pools',
            description: 'Find XDEX liquidity pools, optionally filtered by a token mint address. Returns pool address + both token mints. Native XNT appears as the wrapped mint So11111111111111111111111111111111111111112.',
            parameters: { type: 'object', properties: { mint: { type: 'string', description: 'optional token mint to filter by' } } },
            handler: async ({ mint } = {}) => {
                const base = { encoding: 'base64', filters: [{ dataSize: POOL_SIZE }] };
                let accounts;
                if (mint) {
                    new PublicKey(mint);
                    const [asA, asB] = await Promise.all([
                        rpc('getProgramAccounts', [XDEX_PROGRAM_ID.toBase58(), { ...base, filters: [...base.filters, { memcmp: { offset: L.TOKEN_A_MINT, bytes: mint } }] }]),
                        rpc('getProgramAccounts', [XDEX_PROGRAM_ID.toBase58(), { ...base, filters: [...base.filters, { memcmp: { offset: L.TOKEN_B_MINT, bytes: mint } }] }]),
                    ]);
                    accounts = [...(asA || []), ...(asB || [])];
                } else {
                    accounts = await rpc('getProgramAccounts', [XDEX_PROGRAM_ID.toBase58(), base]) || [];
                }
                return accounts.slice(0, 25).map(({ pubkey, account }) => {
                    const p = decodePool(pubkey, Buffer.from(account.data[0], 'base64'));
                    return { pool: pubkey, tokenAMint: p.tokenAMint.toBase58(), tokenBMint: p.tokenBMint.toBase58() };
                });
            },
        },
        {
            name: 'xdex_quote',
            description: 'Get a swap quote from an XDEX pool: expected output, price, and price impact for a given input amount. Amounts are in UI units (whole tokens, not raw). Always quote before swapping.',
            parameters: {
                type: 'object',
                properties: {
                    pool: { type: 'string', description: 'XDEX pool address' },
                    inputMint: { type: 'string', description: 'mint you are selling (use So11111111111111111111111111111111111111112 for XNT)' },
                    amountIn: { type: 'number', description: 'input amount in UI units' },
                },
                required: ['pool', 'inputMint', 'amountIn'],
            },
            handler: async ({ pool, inputMint, amountIn }) => {
                const p = await fetchPool(pool);
                const q = quoteFor(p, inputMint, amountIn);
                const liq = nativeLiquidityXnt(p);
                return {
                    pool, inputMint, outputMint: q.outputMint.toBase58(),
                    amountIn: Number(amountIn), expectedOut: q.amountOutUi,
                    price: q.amountOutUi / Number(amountIn),
                    priceImpactBps: q.priceImpactBps, feeBps: FEE_BPS,
                    reserves: {
                        [p.tokenAMint.toBase58()]: Number(p.reserveA) / 10 ** p.decimalsA,
                        [p.tokenBMint.toBase58()]: Number(p.reserveB) / 10 ** p.decimalsB,
                    },
                    nativeLiquidityXnt: liq,
                    belowDustFloor: liq !== null && liq < MIN_POOL_XNT_LIQUIDITY,
                    note: liq !== null && liq < MIN_POOL_XNT_LIQUIDITY
                        ? `this pool's native-XNT liquidity (${liq.toFixed(3)} XNT) is below the ${MIN_POOL_XNT_LIQUIDITY} XNT dust-pool floor — xdex_swap will refuse it`
                        : undefined,
                };
            },
        },
        {
            name: 'xdex_route_quote',
            description: 'Find the best route between two tokens and quote it: compares the best DIRECT pool '
                + 'against a 2-hop path through native XNT (two verified XDEX swaps executed sequentially — no '
                + 'third-party router program). Reports expected output, price impact, and which route wins. '
                + 'Always call this before xdex_route_swap and report the numbers.',
            parameters: {
                type: 'object',
                properties: {
                    inputMint: { type: 'string', description: 'mint being sold (So111...112 for XNT)' },
                    outputMint: { type: 'string', description: 'mint being bought' },
                    amountIn: { type: 'number', description: 'input amount in UI units' },
                },
                required: ['inputMint', 'outputMint', 'amountIn'],
            },
            handler: async ({ inputMint, outputMint, amountIn }) => {
                const { directBest, twoHop } = await computeRoute(inputMint, outputMint, Number(amountIn));
                const direct = directBest ? {
                    pool: directBest.p.address.toBase58(),
                    expectedOut: directBest.q.amountOutUi,
                    priceImpactBps: directBest.q.priceImpactBps,
                } : null;
                const hop = twoHop ? {
                    leg1: { pool: twoHop.leg1.p.address.toBase58(), expectedXnt: twoHop.midXnt, priceImpactBps: twoHop.leg1.q.priceImpactBps },
                    leg2: { pool: twoHop.leg2.p.address.toBase58(), expectedOut: twoHop.leg2.q.amountOutUi, priceImpactBps: twoHop.leg2.q.priceImpactBps },
                    totalExpectedOut: twoHop.leg2.q.amountOutUi,
                    note: 'executed as two sequential verified swaps; leg 2 spends leg 1\'s guaranteed minimum, any surplus stays in the agent wallet as native XNT',
                } : null;
                if (!direct && !hop) return { route: null, note: 'no route found — no direct pool and no XNT-bridged path' };
                const best = (direct?.expectedOut ?? -1) >= (hop?.totalExpectedOut ?? -1) ? 'direct' : 'twoHopViaXnt';
                return { inputMint, outputMint, amountIn: Number(amountIn), direct, twoHopViaXnt: hop, best };
            },
        },
        {
            name: 'x1_price_usd',
            description: 'Current XNT price in USD, quoted live from the XNT/USDC.x pool on XDEX (X1\'s bridged '
                + 'USDC, mint B69ch…m9Tq — a stablecoin, so this pool ratio is a genuine USD price, not a '
                + 'third-party oracle). INFORMATIONAL ONLY: policy limits (maxPerTxXnt, confirmAboveXnt, '
                + 'maxPositionPct, etc.) are enforced in XNT, not USD — use this to explain amounts to the user '
                + 'in dollar terms, never to change what actually gets checked.',
            parameters: { type: 'object', properties: { amountXnt: { type: 'number', description: 'XNT amount to price (default 1; a larger amount reflects price impact)' } } },
            handler: async ({ amountXnt = 1 } = {}) => {
                const p = await usdPerXnt(Number(amountXnt) || 1);
                if (!p) return { available: false, note: 'no XNT/USDC.x pool found on XDEX right now' };
                return { available: true, usdPerXnt: p.usdPerXnt, pool: p.pool, priceImpactBps: p.priceImpactBps, source: 'XDEX XNT/USDC.x pool (on-chain, live)' };
            },
        },
    ];

    if (wallet) {
        tools.push({
            name: 'xdex_positions',
            description: "List the AGENT'S OWN token holdings on X1 (its trading positions): every SPL / Token-2022 balance plus native XNT.",
            parameters: { type: 'object', properties: {} },
            handler: async () => {
                const owner = wallet.publicKey.toBase58();
                const [native, spl, t22] = await Promise.all([
                    rpc('getBalance', [owner]),
                    rpc('getTokenAccountsByOwner', [owner, { programId: TOKEN_PROGRAM.toBase58() }, { encoding: 'jsonParsed' }]),
                    rpc('getTokenAccountsByOwner', [owner, { programId: TOKEN_2022_PROGRAM.toBase58() }, { encoding: 'jsonParsed' }]),
                ]);
                const positions = [];
                for (const acc of [...(spl?.value || []), ...(t22?.value || [])]) {
                    const info = acc?.account?.data?.parsed?.info;
                    if (!info) continue;
                    const ui = info.tokenAmount?.uiAmount || 0;
                    if (ui > 0) positions.push({ mint: info.mint, amount: ui });
                }
                return { wallet: owner, xnt: (native?.value ?? 0) / LAMPORTS_PER_XNT, tokens: positions };
            },
        });
    }

    if (wallet && allowSigning) {
        /**
         * The one place a swap is actually built and signed. `skipAuth`/`skipRecord`
         * exist ONLY for xdex_route_swap's internal legs (it authorizes + records the
         * route ONCE on the XNT notional) — they are never reachable from the model,
         * which can only call the registered tools below.
         */
        async function doSwap({ pool, inputMint, amountIn, slippageBps = 100, maxPriceImpactBps = 500 }, ctx = {}, { skipAuth = false, skipRecord = false } = {}) {
                // FIRST, before any pool read or signing. Applies to route legs too
                // (skipAuth only skips the permission re-check, never this) — see
                // tools-browse.js for why untrusted web content blocks spending.
                assertNoWebTaint(ctx, 'to swap');
                const p = await fetchPool(pool);
                const q = quoteFor(p, inputMint, amountIn);

                // Hardcoded dust-pool floor — applies to a caller-supplied `pool` address too,
                // not just pools discovered via xdex_route_quote (see the constant's doc
                // comment above). Route legs (skipAuth) already passed this check when the
                // route was picked via bestQuote, but re-checking here is cheap and closes any
                // gap if the pool's liquidity moved between quote and execution.
                const poolLiquidityXnt = nativeLiquidityXnt(p);
                if (poolLiquidityXnt !== null && poolLiquidityXnt < MIN_POOL_XNT_LIQUIDITY) {
                    throw new Error(`swap refused: this pool's native-XNT liquidity (${poolLiquidityXnt.toFixed(3)} XNT) is below the ${MIN_POOL_XNT_LIQUIDITY} XNT dust-pool floor — thin pools are trivially manipulable`);
                }

                // The XNT side of this trade, for budget accounting.
                const xntValue = q.inputIsNative ? Number(amountIn) : (q.outputIsNative ? q.amountOutUi : null);

                // Authorization FIRST (verified sender identity, never the model's claim) —
                // an unauthorized caller gets the permission refusal, not trade-quality errors.
                // reserveSpend (not checkSpend) atomically checks AND reserves against the
                // daily budget — see its doc comment in agent-permissions.js. skipAuth calls
                // (internal route legs) never reserve since xdex_route_swap already reserved
                // once for the whole route.
                let reserved = false;
                if (!skipAuth) {
                if (permissions) {
                    if (!permissions.isOwner(ctx.senderContactId)) {
                        if (!permissions.owner) throw new Error('swap refused: no owner configured — trading is disabled for everyone');
                        if (xntValue === null) {
                            throw new Error('swap refused: only the owner may trade pools without a native-XNT side');
                        }
                        const check = permissions.reserveSpend(ctx.senderContactId, xntValue);
                        if (!check.allowed) throw new Error(`swap refused: ${check.reason}`);
                        reserved = true;
                        if (xntValue > maxXntPerTx) {
                            permissions.releaseSpend(ctx.senderContactId, xntValue);
                            throw new Error(`XNT value ${xntValue} exceeds the agent's global cap of ${maxXntPerTx} XNT/tx`);
                        }
                    }
                } else {
                    if (xntValue === null || xntValue > maxXntPerTx) {
                        throw new Error(`swap refused: cap ${maxXntPerTx} XNT (no permission layer configured)`);
                    }
                }
                }
                // Idempotent by design: it clears `reserved` after releasing. Several paths
                // below release and then throw, and a future refactor that puts one of those
                // throws inside a catch which also releases would silently hand the member
                // back budget they never spent. Making a double call a no-op removes that
                // whole failure mode rather than relying on the control flow staying put.
                const releaseIfReserved = () => {
                    if (!reserved) return;
                    reserved = false;
                    permissions.releaseSpend(ctx.senderContactId, xntValue);
                };

                let slip = Math.min(Math.max(1, Number(slippageBps) | 0), 1000);
                let impactCap = Math.min(Math.max(10, Number(maxPriceImpactBps) | 0), 3000);
                // Owner-set policy binds everyone (owner included): mint lists, slippage/impact
                // clamps, position-size %, per-tx cap, confirm-above hold. Route legs skip this —
                // xdex_route_swap already checked the whole route.
                if (policy && !skipAuth) {
                    let walletXnt = null;
                    if (policy.policy?.maxPositionPct !== undefined) {
                        const bal = await rpc('getBalance', [wallet.publicKey.toBase58()]);
                        walletXnt = (bal?.value ?? 0) / LAMPORTS_PER_XNT;
                    }
                    // checkSwap throws directly on a hard policy violation (mint not allowed,
                    // per-tx cap, position %, or the new liquidity floor) — release the
                    // reservation before it propagates, or a refused trade would permanently
                    // count against the member's daily budget for funds that never moved.
                    let pc;
                    try {
                        pc = policy.checkSwap({
                            inputMint, outputMint: q.outputMint.toBase58(), xntValue,
                            slippageBps: slip, maxPriceImpactBps: impactCap,
                            walletXnt, nativeMint: NATIVE, nativeLiquidityXnt: poolLiquidityXnt,
                            confirmed: !!ctx.confirmedAction,
                        });
                    } catch (e) {
                        releaseIfReserved();
                        throw e;
                    }
                    if (pc.needsConfirmation) {
                        // Held, not failed — release now; the eventual agent_confirm_action
                        // re-dispatch reserves fresh.
                        releaseIfReserved();
                        // A scheduled run has no one to interactively confirm — holding it
                        // would just sit forever. Refuse loudly instead of hanging silently.
                        if (ctx.scheduled) throw new Error(`policy requires owner confirmation above ${policy.policy?.confirmAboveXnt} XNT — scheduled runs cannot be confirmed interactively; lower the per-run amount or raise the threshold`);
                        return policy.hold({ tool: 'xdex_swap', args: { pool: p.address.toBase58(), inputMint, amountIn, slippageBps: slip, maxPriceImpactBps: impactCap }, xntValue, requestedBy: ctx.senderContactId });
                    }
                    slip = pc.slippageBps; impactCap = pc.maxPriceImpactBps;
                }
                if (q.priceImpactBps > impactCap) {
                    releaseIfReserved();
                    throw new Error(`price impact ${q.priceImpactBps} bps exceeds the ${impactCap} bps cap — trade smaller or raise maxPriceImpactBps deliberately`);
                }

                let sig;
                try {
                    const minOut = (q.outRaw * BigInt(10000 - slip)) / 10000n;
                    const inMint = new PublicKey(inputMint);
                    const outMint = q.outputMint;
                    const inTokenProg = q.dir === 'AtoB' ? p.tokenAProgram : p.tokenBProgram;
                    const outTokenProg = q.dir === 'AtoB' ? p.tokenBProgram : p.tokenAProgram;
                    const inVault = q.dir === 'AtoB' ? p.vaultA : p.vaultB;
                    const outVault = q.dir === 'AtoB' ? p.vaultB : p.vaultA;
                    const userIn = ataFor(wallet.publicKey, inMint, inTokenProg);
                    const userOut = ataFor(wallet.publicKey, outMint, outTokenProg);
                    const [observation] = PublicKey.findProgramAddressSync(
                        [Buffer.from('observation'), p.address.toBuffer()], XDEX_PROGRAM_ID);

                    const tx = new Transaction();
                    tx.add(createAtaIdempotentIx(wallet.publicKey, userIn, wallet.publicKey, inMint, inTokenProg));
                    tx.add(createAtaIdempotentIx(wallet.publicKey, userOut, wallet.publicKey, outMint, outTokenProg));
                    if (q.inputIsNative) {
                        // Wrap exactly what the swap needs; the wXNT ATA is closed below, so
                        // nothing stays wrapped between trades.
                        tx.add(SystemProgram.transfer({ fromPubkey: wallet.publicKey, toPubkey: userIn, lamports: Number(q.amountInRaw) }));
                        tx.add(syncNativeIx(userIn));
                    }

                    const data = Buffer.alloc(24);
                    SWAP_BASE_INPUT_DISC.copy(data, 0);
                    data.writeBigUInt64LE(q.amountInRaw, 8);
                    data.writeBigUInt64LE(minOut, 16);
                    tx.add(new TransactionInstruction({
                        programId: XDEX_PROGRAM_ID,
                        keys: [
                            { pubkey: wallet.publicKey, isSigner: true, isWritable: true },
                            { pubkey: XDEX_AMM_CONFIG, isSigner: false, isWritable: false },
                            { pubkey: p.authority, isSigner: false, isWritable: false },
                            { pubkey: p.address, isSigner: false, isWritable: true },
                            { pubkey: userIn, isSigner: false, isWritable: true },
                            { pubkey: userOut, isSigner: false, isWritable: true },
                            { pubkey: inVault, isSigner: false, isWritable: true },
                            { pubkey: outVault, isSigner: false, isWritable: true },
                            { pubkey: inTokenProg, isSigner: false, isWritable: false },
                            { pubkey: outTokenProg, isSigner: false, isWritable: false },
                            { pubkey: inMint, isSigner: false, isWritable: false },
                            { pubkey: outMint, isSigner: false, isWritable: false },
                            { pubkey: observation, isSigner: false, isWritable: true },
                        ],
                        data,
                    }));
                    // Unwrap: close whichever side is wXNT so the wallet holds native XNT again
                    // (also reclaims the ATA rent).
                    if (q.inputIsNative) tx.add(closeAccountIx(userIn, wallet.publicKey, wallet.publicKey));
                    if (q.outputIsNative) tx.add(closeAccountIx(userOut, wallet.publicKey, wallet.publicKey));

                    const { value } = await rpc('getLatestBlockhash', [{ commitment: 'finalized' }]);
                    tx.recentBlockhash = value.blockhash;
                    tx.feePayer = wallet.publicKey;
                    tx.sign(wallet);
                    const raw = tx.serialize().toString('base64');
                    sig = await rpc('sendTransaction', [raw, { encoding: 'base64', skipPreflight: false }]);
                } catch (e) {
                    // Never actually sent — release the reservation. Once sendTransaction has
                    // returned successfully the budget stays spent regardless of what happens
                    // next (see the "Budget at SEND time" comment below), so this only covers
                    // pre-send failures (quote/build errors, RPC failures, etc.).
                    releaseIfReserved();
                    throw e;
                }

                // Budget at SEND time — a swap that lands after the poll times out must count.
                if (permissions && !skipRecord) {
                    permissions.recordSpend(ctx.senderContactId, { to: String(pool), amount: xntValue || 0, signature: sig, kind: 'swap' });
                }

                let status = null;
                for (let i = 0; i < 30; i++) {
                    await new Promise((r) => setTimeout(r, 2000));
                    const s = await rpc('getSignatureStatuses', [[sig]]);
                    status = s?.value?.[0];
                    if (status && (status.confirmationStatus === 'confirmed' || status.confirmationStatus === 'finalized')) break;
                    if (status?.err) throw new Error(`swap tx failed: ${JSON.stringify(status.err)}`);
                }
                return {
                    signature: sig, confirmed: !!status && !status.err,
                    pool: String(pool), inputMint, outputMint: outMint.toBase58(),
                    amountIn: Number(amountIn), expectedOut: q.amountOutUi,
                    minOut: Number(minOut) / 10 ** q.decOut,
                    priceImpactBps: q.priceImpactBps, slippageBps: slip,
                };
        }

        tools.push({
            name: 'xdex_swap',
            description: 'Execute a swap on XDEX from the AGENT\'S OWN wallet. Permission-gated by the runtime '
                + 'against the verified sender (owner: any pool, uncapped; granted members: only pools with a '
                + 'native-XNT side, and the XNT side of the trade counts against their limits) — you cannot '
                + 'override that, and the owner\'s policy (if set) binds everyone. Always call xdex_quote first '
                + 'and tell the person the expected output and price impact before swapping. Native XNT is '
                + 'wrapped/unwrapped automatically.',
            parameters: {
                type: 'object',
                properties: {
                    pool: { type: 'string', description: 'XDEX pool address' },
                    inputMint: { type: 'string', description: 'mint being sold (So111...112 for XNT)' },
                    amountIn: { type: 'number', description: 'input amount in UI units' },
                    slippageBps: { type: 'number', description: 'max slippage tolerance in bps (default 100 = 1%)' },
                    maxPriceImpactBps: { type: 'number', description: 'abort if quoted price impact exceeds this (default 500 = 5%)' },
                },
                required: ['pool', 'inputMint', 'amountIn'],
            },
            handler: (args, ctx = {}) => doSwap(args, ctx),
        });

        tools.push({
            name: 'xdex_route_swap',
            description: 'Swap between two tokens using the BEST route from xdex_route_quote: either the best '
                + 'direct pool, or two sequential verified swaps through native XNT when that pays more. Same '
                + 'permission gating as xdex_swap (2-hop routes count their XNT notional against the sender\'s '
                + 'budget once) and the owner\'s policy applies. Always xdex_route_quote first and report the numbers.',
            parameters: {
                type: 'object',
                properties: {
                    inputMint: { type: 'string' }, outputMint: { type: 'string' },
                    amountIn: { type: 'number', description: 'input amount in UI units' },
                    slippageBps: { type: 'number', description: 'per-leg slippage cap in bps (default 100)' },
                    maxPriceImpactBps: { type: 'number', description: 'per-leg price-impact cap (default 500)' },
                },
                required: ['inputMint', 'outputMint', 'amountIn'],
            },
            handler: async ({ inputMint, outputMint, amountIn, slippageBps = 100, maxPriceImpactBps = 500 }, ctx = {}) => {
                const { directBest, twoHop } = await computeRoute(inputMint, outputMint, Number(amountIn));
                const directOut = directBest?.q.amountOutUi ?? -1;
                const hopOut = twoHop?.leg2.q.amountOutUi ?? -1;
                if (directOut < 0 && hopOut < 0) throw new Error('no route found — no direct pool and no XNT-bridged path');
                if (directOut >= hopOut) {
                    // Direct wins → exactly a normal, fully-checked single swap.
                    return doSwap({ pool: directBest.p.address.toBase58(), inputMint, amountIn, slippageBps, maxPriceImpactBps }, ctx);
                }

                // 2-hop via native XNT: authorize + policy-check ONCE on the XNT notional.
                // reserveSpend (not checkSpend) atomically checks AND reserves — see the doc
                // comment in agent-permissions.js and the identical pattern in doSwap above.
                const midXnt = twoHop.midXnt;
                let reserved = false;
                if (permissions) {
                    if (!permissions.isOwner(ctx.senderContactId)) {
                        if (!permissions.owner) throw new Error('swap refused: no owner configured — trading is disabled for everyone');
                        const check = permissions.reserveSpend(ctx.senderContactId, midXnt);
                        if (!check.allowed) throw new Error(`swap refused: ${check.reason}`);
                        reserved = true;
                        if (midXnt > maxXntPerTx) {
                            permissions.releaseSpend(ctx.senderContactId, midXnt);
                            throw new Error(`XNT value ${midXnt} exceeds the agent's global cap of ${maxXntPerTx} XNT/tx`);
                        }
                    }
                } else if (midXnt > maxXntPerTx) {
                    throw new Error(`swap refused: cap ${maxXntPerTx} XNT (no permission layer configured)`);
                }
                // Idempotent, same reasoning as the single-swap helper above.
                const releaseIfReserved = () => {
                    if (!reserved) return;
                    reserved = false;
                    permissions.releaseSpend(ctx.senderContactId, midXnt);
                };
                let slip = Math.min(Math.max(1, Number(slippageBps) | 0), 1000);
                let impactCap = Math.min(Math.max(10, Number(maxPriceImpactBps) | 0), 3000);
                if (policy) {
                    let walletXnt = null;
                    if (policy.policy?.maxPositionPct !== undefined) {
                        const bal = await rpc('getBalance', [wallet.publicKey.toBase58()]);
                        walletXnt = (bal?.value ?? 0) / LAMPORTS_PER_XNT;
                    }
                    // Both legs already passed the dust-pool floor at route-discovery time
                    // (bestQuote filters it in computeRoute) — no single pool to attribute
                    // nativeLiquidityXnt to for a 2-hop route, so that check is skipped here.
                    let pc;
                    try {
                        pc = policy.checkSwap({
                            inputMint, outputMint, xntValue: midXnt,
                            slippageBps: slip, maxPriceImpactBps: impactCap,
                            walletXnt, nativeMint: NATIVE, confirmed: !!ctx.confirmedAction,
                        });
                    } catch (e) {
                        releaseIfReserved();
                        throw e;
                    }
                    if (pc.needsConfirmation) {
                        releaseIfReserved();
                        if (ctx.scheduled) throw new Error(`policy requires owner confirmation above ${policy.policy?.confirmAboveXnt} XNT — scheduled runs cannot be confirmed interactively; lower the per-run amount or raise the threshold`);
                        return policy.hold({ tool: 'xdex_route_swap', args: { inputMint, outputMint, amountIn, slippageBps: slip, maxPriceImpactBps: impactCap }, xntValue: midXnt, requestedBy: ctx.senderContactId });
                    }
                    slip = pc.slippageBps; impactCap = pc.maxPriceImpactBps;
                }

                // Leg 1: input → native XNT (auto-unwrapped). Leg 2 spends leg 1's GUARANTEED
                // minimum output — any surplus above minOut stays in the agent wallet as native
                // XNT rather than risking an overdraw. Legs are sequential txs, not atomic: if
                // leg 2 fails, the agent simply holds XNT (a safe intermediate, not a loss).
                let leg1, leg2;
                try {
                    leg1 = await doSwap({ pool: twoHop.leg1.p.address.toBase58(), inputMint, amountIn, slippageBps: slip, maxPriceImpactBps: impactCap }, ctx, { skipAuth: true, skipRecord: true });
                    leg2 = await doSwap({ pool: twoHop.leg2.p.address.toBase58(), inputMint: NATIVE, amountIn: leg1.minOut, slippageBps: slip, maxPriceImpactBps: impactCap }, ctx, { skipAuth: true, skipRecord: true });
                } catch (e) {
                    // Leg 1 failing pre-send means nothing was spent — release. Leg 1 having
                    // already sent (or leg 2 failing) is NOT released: leg 1's XNT is real and
                    // in the wallet either way (a safe intermediate per the comment above), so
                    // the reservation correctly stays spent rather than crediting back budget
                    // for funds that did leave the wrapped/traded side.
                    if (!leg1) releaseIfReserved();
                    throw e;
                }
                if (permissions) {
                    permissions.recordSpend(ctx.senderContactId, { to: `route ${inputMint.slice(0, 4)}…→XNT→${outputMint.slice(0, 4)}…`, amount: midXnt, signature: `${leg1.signature},${leg2.signature}`, kind: 'swap' });
                }
                return { route: '2-hop via native XNT', midXnt, leg1, leg2, totalExpectedOut: leg2.expectedOut };
            },
        });
    }

    return tools;
}
