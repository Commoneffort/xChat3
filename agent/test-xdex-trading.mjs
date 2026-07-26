/**
 * test-xdex-trading.mjs — Node agent XDEX/bridge tool tests against the LOCAL
 * validator (localhost:8899) via a tiny RPC shim (no relay needed). Reads are real
 * mainnet state; every write path is exercised only up to its refusal — no
 * transaction is ever sent (the test wallet is unfunded AND every swap call is
 * expected to be refused before signing).
 */
import http from 'http';

process.chdir(new URL('..', import.meta.url).pathname);
const { deriveAgentIdentity, generateSeed } = await import('./agent-identity.js');
const { AgentMemory } = await import('./agent-memory.js');
const { AgentPermissions } = await import('./agent-permissions.js');
const { buildXdexTools } = await import('./tools-xdex.js');
const { buildBridgeTools } = await import('./tools-bridge.js');

let pass = 0, fail = 0;
function t(name, cond, extra = '') {
    if (cond) { pass++; console.log(`  ✓ ${name}`); }
    else { fail++; console.log(`  ✗ ${name}${extra ? ' — ' + extra : ''}`); }
}

const NATIVE = 'So11111111111111111111111111111111111111112';
const OWNER = 'OwnerContactId11111111111111111111111111111';
const ALICE = 'AliceContactId11111111111111111111111111111';
const MALLORY = 'MalloryContactId111111111111111111111111111';

// RPC shim: forwards to the local validator so no relay/allowlist is involved.
const shim = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => body += c);
    req.on('end', async () => {
        try {
            const r = await fetch('http://localhost:8899', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body });
            res.setHeader('Content-Type', 'application/json');
            res.end(await r.text());
        } catch (e) { res.statusCode = 502; res.end(JSON.stringify({ error: e.message })); }
    });
});
await new Promise((r) => shim.listen(39873, r));
const apiBase = 'http://127.0.0.1:39873';

const seed = generateSeed();
const id = deriveAgentIdentity(seed);
const memory = new AgentMemory(id, { cacheFile: '/tmp/xdex-test-mem.enc' });
const permissions = new AgentPermissions({ owner: OWNER, memory });
permissions.grant(OWNER, { contactId: ALICE, perTxMax: 0.5, dailyMax: 1.0 });

const tools = buildXdexTools({ apiBase, walletSeed: id.walletSeed, allowSigning: true, maxXntPerTx: 1, permissions });
const bridgeTools = buildBridgeTools({ apiBase });
const call = async (name, args, ctx) => tools.find((x) => x.name === name).handler(args, ctx || {});

console.log('\n[1] Reads: pool discovery + quote (real mainnet state, local validator)');
const pools = await call('xdex_find_pools', { mint: NATIVE });
t('finds XNT pools', pools.length > 0);
// Pick the deepest pool so quote numbers are meaningful.
let deep = null, dust = null;
for (const p of pools.slice(0, 25)) {
    try {
        const q = await call('xdex_quote', { pool: p.pool, inputMint: NATIVE, amountIn: 1 });
        const r = q.reserves[NATIVE];
        if (!deep || r > deep.reserves[NATIVE]) deep = q;
        if (q.priceImpactBps > 3000 && !dust) dust = q;
    } catch { }
}
t('deep pool quote sane (impact < 100 bps for 1 XNT)', deep && deep.priceImpactBps < 100, deep ? `impact=${deep.priceImpactBps}` : 'none');
t('quote returns expected fields', deep && deep.expectedOut > 0 && deep.feeBps === 300);

console.log('\n[2] Swap authorization: every deny path fires BEFORE signing');
{
    let err = '';
    try { await call('xdex_swap', { pool: deep.pool, inputMint: NATIVE, amountIn: 0.1 }, { senderContactId: MALLORY }); }
    catch (e) { err = e.message; }
    t('ungranted member refused', /swap refused: sender has no spending permission/.test(err), err);

    err = '';
    try { await call('xdex_swap', { pool: deep.pool, inputMint: NATIVE, amountIn: 0.8 }, { senderContactId: ALICE }); }
    catch (e) { err = e.message; }
    t('granted member over per-tx limit refused', /per-transfer limit/.test(err), err);

    if (dust) {
        err = '';
        try { await call('xdex_swap', { pool: dust.pool, inputMint: NATIVE, amountIn: 1 }, { senderContactId: OWNER }); }
        catch (e) { err = e.message; }
        // A real thin pool now gets caught by one of two independent guards, whichever fires
        // first: the price-impact cap, OR the new dust-pool liquidity floor (the low absolute
        // liquidity is very likely WHY the impact is so high in the first place). Either is a
        // correct refusal for OWNER against a manipulable/illiquid pool — the invariant under
        // test is "still refused despite OWNER being otherwise uncapped," not which specific
        // guard phrase fires.
        t('price impact / dust-pool guard fires even for OWNER', /price impact .* exceeds|dust-pool floor/.test(err), err);
    } else {
        t('price impact / dust-pool guard fires even for OWNER (no dust pool found — skipped)', true);
    }

    // Non-XNT pool: find one, if it exists in the first page of pools.
    const all = await call('xdex_find_pools', {});
    const nonXnt = all.find((p) => p.tokenAMint !== NATIVE && p.tokenBMint !== NATIVE);
    if (nonXnt) {
        err = '';
        try { await call('xdex_swap', { pool: nonXnt.pool, inputMint: nonXnt.tokenAMint, amountIn: 0.001 }, { senderContactId: ALICE }); }
        catch (e) { err = e.message; }
        t('granted member refused on non-XNT pool', /only the owner may trade|no liquidity/.test(err), err);
    } else {
        t('granted member refused on non-XNT pool (none found — skipped)', true);
    }
}

console.log('\n[3] Positions (fresh unfunded wallet)');
{
    const pos = await call('xdex_positions', {});
    t('positions returns wallet + zero balances', pos.xnt === 0 && Array.isArray(pos.tokens));
}

console.log('\n[4] Bridge monitor (read-only, real chain data)');
{
    const act = await bridgeTools.find((x) => x.name === 'x1_bridge_activity').handler({ limit: 3 });
    t('bridge activity decodes transfers', Array.isArray(act) && act.length > 0 && ['X1→Solana', 'Solana→X1', 'unknown'].includes(act[0].direction), JSON.stringify(act[0] || {}));
    if (act.length) {
        const st = await bridgeTools.find((x) => x.name === 'x1_bridge_status').handler({ signature: act[0].signature });
        t('bridge status verifies a known transfer', st.direction === act[0].direction && st.success === act[0].success);
    }
}

shim.close();
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
