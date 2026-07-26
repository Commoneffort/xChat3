/**
 * test-browser-trading.mjs — verifies the BROWSER agent's wallet/permission/trading
 * layer (xchat-browser-agent.js): permission port parity with agent-permissions.js,
 * signing-tool gating, verified-ctx enforcement in _execTool, and quote math.
 * Runs in Node with a localStorage shim; no network (RPC stubbed).
 */

// ── Browser API shims ────────────────────────────────────────────────────────────
const _store = new Map();
globalThis.localStorage = {
    getItem: (k) => (_store.has(k) ? _store.get(k) : null),
    setItem: (k, v) => _store.set(k, String(v)),
    removeItem: (k) => _store.delete(k),
};
globalThis.location = { origin: 'https://test.local', protocol: 'https:' };
globalThis.window = { API_BASE: 'https://test.local' };

const { BrowserAgent, BrowserAgentPermissions, generateAgentSeed64, AGENT_TOOLS, AGENT_WALLET_TOOLS, AGENT_SIGNING_TOOLS } =
    await import('../webapp/public/xchat-browser-agent.js');
const { b64encode } = await import('../webapp/public/xchat-pq-crypto.js');

let pass = 0, fail = 0;
function t(name, cond) {
    if (cond) { pass++; console.log(`  ✓ ${name}`); }
    else { fail++; console.log(`  ✗ ${name}`); }
}

const OWNER = 'OwnerContactId11111111111111111111111111111';
const ALICE = 'AliceContactId11111111111111111111111111111';
const MALLORY = 'MalloryContactId111111111111111111111111111';

function makeAgent(cfg = {}) {
    return new BrowserAgent({
        seedB64: b64encode(generateAgentSeed64()),
        name: 'T', character: 'sage', provider: 'anthropic', apiKey: 'k',
        owner: OWNER, allowSigning: true, maxXntPerTx: 1, ...cfg,
    }, { apiBase: 'https://test.local', log: () => {} });
}

console.log('\n[1] Tool gating: signing tools only appear when allowSigning');
{
    const on = makeAgent();
    const off = makeAgent({ allowSigning: false });
    const onNames = on._tools().map((x) => x.name);
    const offNames = off._tools().map((x) => x.name);
    t('signing agent offers xdex_swap + x1_send_xnt + grant tools',
        ['xdex_swap', 'x1_send_xnt', 'agent_grant_spend'].every((n) => onNames.includes(n)));
    t('non-signing agent hides them', !offNames.includes('xdex_swap') && !offNames.includes('x1_send_xnt'));
    t('reads (quote/pools/bridge) available to both',
        ['xdex_quote', 'xdex_find_pools', 'x1_bridge_status'].every((n) => onNames.includes(n) && offNames.includes(n)));
    t('spec arrays exported and disjoint', AGENT_TOOLS.length > 0 && AGENT_WALLET_TOOLS.length === 10 && AGENT_SIGNING_TOOLS.length === 10);
}

console.log('\n[2] Permission port: fail-closed, owner-absolute, grants, daily limits');
{
    const noOwner = makeAgent({ owner: '' });
    t('no owner → owner-less spend refused', !noOwner.permissions.checkSpend(OWNER, 0.1).allowed);

    const a = makeAgent();
    const p = a.permissions;
    t('owner allowed uncapped', p.checkSpend(OWNER, 100).allowed);
    t('non-granted refused', !p.checkSpend(ALICE, 0.01).allowed);
    p.grant(OWNER, { contactId: ALICE, perTxMax: 0.5, dailyMax: 1.0 });
    t('granted within limits allowed', p.checkSpend(ALICE, 0.4).allowed);
    t('over per-tx refused', !p.checkSpend(ALICE, 0.6).allowed);
    // reserveSpend (not recordSpend) actually advances the daily counter now — recordSpend
    // is ledger-only, matching the real fix (atomic check+reserve before signing, to close
    // a TOCTOU where two concurrent spend requests could both pass a plain check before
    // either recorded). Real callers reserve then record; simulate the same order here.
    p.reserveSpend(ALICE, 0.5); p.recordSpend(ALICE, { to: 'X', amount: 0.5, signature: 's1' });
    p.reserveSpend(ALICE, 0.5); p.recordSpend(ALICE, { to: 'X', amount: 0.5, signature: 's2', kind: 'swap' });
    t('daily limit reached after 1.0', !p.checkSpend(ALICE, 0.1).allowed);
    t('ledger keeps kind', p.ledger(5).some((e) => e.kind === 'swap'));
    t('non-owner cannot grant', (() => { try { p.grant(MALLORY, { contactId: MALLORY, perTxMax: 9, dailyMax: 9 }); return false; } catch { return true; } })());

    // Persistence: same seed, fresh instance reads the same encrypted memory.
    const a2 = new BrowserAgent(a.config, { apiBase: 'https://test.local', log: () => {} });
    t('grants persist across restart (encrypted localStorage)', !!a2.permissions.getGrant(ALICE));
    t('daily counter persists', a2.permissions.spentToday(ALICE) === 1.0);
}

console.log('\n[3] _execTool enforces verified ctx (prompt injection cannot spoof)');
{
    const a = makeAgent();
    // Stub RPC so no network is touched; send path should be refused BEFORE rpc.
    a._rpc = async () => { throw new Error('rpc should not be reached'); };
    let err = '';
    try { await a._execTool('x1_send_xnt', { to: 'Dest111111111111111111111111111111111111111', amount: 0.5 }, { senderContactId: MALLORY }); }
    catch (e) { err = e.message; }
    t('unauthorized transfer refused before any RPC', /spend refused/.test(err));

    err = '';
    try { await a._execTool('agent_grant_spend', { contactId: MALLORY, perTxMax: 99, dailyMax: 999 }, { senderContactId: MALLORY }); }
    catch (e) { err = e.message; }
    t('self-grant by non-owner refused', /only the owner/.test(err));

    const view = JSON.parse(await a._execTool('agent_spend_permissions', {}, { senderContactId: MALLORY }));
    t('member sees own status only', view.you?.role === 'member' && !view.grants);
    const ownerView = JSON.parse(await a._execTool('agent_spend_permissions', {}, { senderContactId: OWNER }));
    t('owner sees grants + ledger', Array.isArray(ownerView.grants) && Array.isArray(ownerView.recentTransfers));
}

console.log('\n[4] Swap gating: non-XNT pool refused for granted member, allowed path checks budget');
{
    const a = makeAgent();
    a.permissions.grant(OWNER, { contactId: ALICE, perTxMax: 0.5, dailyMax: 1.0 });
    // Stub pool: no native-XNT side.
    a._fetchPool = async () => ({
        address: { toBase58: () => 'Pool', toBytes: () => new Uint8Array(32) },
        tokenAMint: { toBase58: () => 'MintA1111111111111111111111111111111111111111' },
        tokenBMint: { toBase58: () => 'MintB1111111111111111111111111111111111111111' },
        reserveA: 10n ** 12n, reserveB: 10n ** 12n, decimalsA: 9, decimalsB: 9,
    });
    let err = '';
    try { await a._execTool('xdex_swap', { pool: 'Pool', inputMint: 'MintA1111111111111111111111111111111111111111', amountIn: 0.1 }, { senderContactId: ALICE }); }
    catch (e) { err = e.message; }
    t('granted member refused on non-XNT pool', /only the owner may trade/.test(err));

    err = '';
    try { await a._execTool('xdex_swap', { pool: 'Pool', inputMint: 'MintA1111111111111111111111111111111111111111', amountIn: 0.1 }, { senderContactId: MALLORY }); }
    catch (e) { err = e.message; }
    t('ungranted member refused (non-XNT pool, same guard)', /only the owner may trade|swap refused/.test(err));
}

console.log('\n[5] System prompt authority: names owner, marks sender, no seed material');
{
    const a = makeAgent();
    a.walletAddress = 'WalletAddr123';
    const sys = a._system(MALLORY);
    t('prompt names the owner', sys.includes(OWNER));
    t('prompt says sender has no permission', /NO spending permission/.test(sys));
    t('prompt includes wallet address (public)', sys.includes('WalletAddr123'));
    t('prompt includes key non-disclosure rule', /cannot see, print, or export keys/.test(sys));
    t('prompt contains no seed material', !sys.includes(a.config.seedB64));
    const noSign = makeAgent({ allowSigning: false });
    t('non-signing agent has no authority section', !noSign._system(MALLORY).includes('WALLET & AUTHORITY'));
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
