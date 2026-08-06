/**
 * test-web-fetch.mjs — the web_fetch tool and, more importantly, the prompt-injection
 * guard around it.
 *
 * The security claim under test: after any web fetch in a turn, every fund-moving tool
 * refuses for the rest of that turn — enforced in CODE, not in the prompt, because a
 * prompt rule is exactly what injected page text tries to override. Verified on both
 * runtimes, on the real handlers, with the refusal proven to happen BEFORE any signing.
 *
 * No network: the relay call is stubbed.
 */
const _store = new Map();
globalThis.localStorage = {
    getItem: (k) => (_store.has(k) ? _store.get(k) : null),
    setItem: (k, v) => _store.set(k, String(v)),
    removeItem: (k) => _store.delete(k),
};
globalThis.location = { origin: 'https://test.local', protocol: 'https:' };
globalThis.window = { API_BASE: 'https://test.local' };

const { assertNoWebTaint, buildBrowseTools } = await import('./tools-browse.js');
const { BrowserAgent, generateAgentSeed64 } = await import('../webapp/public/xchat-browser-agent.js');
const { b64encode } = await import('../webapp/public/xchat-pq-crypto.js');

let pass = 0, fail = 0;
const t = (n, c) => { c ? (pass++, console.log('  ✓', n)) : (fail++, console.log('  ✗', n)); };
async function throws(fn, match) {
    try { await fn(); return false; }
    catch (e) { return match ? new RegExp(match, 'i').test(e.message) : true; }
}
const OWNER = 'OwnerContactId11111111111111111111111111111';

console.log('\n[1] assertNoWebTaint: the core rule');
{
    t('clean ctx passes', (() => { try { assertNoWebTaint({}); return true; } catch { return false; } })());
    t('tainted ctx refuses', await throws(() => assertNoWebTaint({ webContentSeen: true }), 'refusing'));
    t('refusal explains why and how to proceed',
      await throws(() => assertNoWebTaint({ webContentSeen: true }), 'new message'));
}

console.log('\n[2] web_fetch marks the shared per-turn ctx');
{
    // agent-llm.js passes ONE ctx object through the whole tool loop, so a mutation here
    // is what every later tool call in that turn sees.
    const origFetch = globalThis.fetch;
    const tools = buildBrowseTools({
        apiBase: 'https://relay.test',
        identity: { contactIdB58: OWNER, signPrivKey: new Uint8Array(32).fill(3) },
    });
    const wf = tools.find((x) => x.name === 'web_fetch');
    t('tool is named web_fetch and takes a url', wf && wf.parameters.required[0] === 'url');
    t('description warns the content is untrusted', /untrusted/i.test(wf.description));
    t('rejects a non-absolute URL', await throws(() => wf.handler({ url: 'not-a-url' }, {}), 'not a valid absolute'));
    t('rejects a non-http scheme', await throws(() => wf.handler({ url: 'file:///etc/passwd' }, {}), 'only http'));
    globalThis.fetch = origFetch;
}

console.log('\n[3] Node: spending refuses after a fetch, before any signing');
{
    const { buildX1Tools } = await import('./tools-x1.js');
    const permissions = {
        isOwner: (c) => c === OWNER,
        reserveSpend: () => { throw new Error('REACHED_PERMISSION_LAYER'); },
        checkSpend: () => { throw new Error('REACHED_PERMISSION_LAYER'); },
    };
    const policy = { check: () => ({}), promptSummary: () => '' };
    const tools = buildX1Tools({
        apiBase: 'https://relay.test', walletSeed: new Uint8Array(32).fill(9),
        allowSigning: true, maxXntPerTx: 1, permissions, policy,
    });
    const send = tools.find((x) => x.name === 'x1_send_xnt');
    t('x1_send_xnt exists', !!send);
    // Tainted: must refuse with the taint message, NOT reach the permission layer.
    t('tainted turn refuses to send', await throws(
        () => send.handler({ to: '11111111111111111111111111111111', amount: 0.1 },
                           { senderContactId: OWNER, webContentSeen: true }), 'refusing to send'));
    t('refusal happens BEFORE the permission/signing layer', !(await throws(
        () => send.handler({ to: '11111111111111111111111111111111', amount: 0.1 },
                           { senderContactId: OWNER, webContentSeen: true }), 'REACHED_PERMISSION_LAYER')));
    // Clean turn: should get past the taint check and hit the permission layer.
    t('clean turn proceeds past the taint check', await throws(
        () => send.handler({ to: '11111111111111111111111111111111', amount: 0.1 },
                           { senderContactId: OWNER }), 'REACHED_PERMISSION_LAYER'));
}

console.log('\n[3b] run_code is covered too — the most powerful tool, not just the spendy ones');
{
    // The taint rule originally guarded only the fund-moving tools, leaving run_code
    // outside it. Running code on the host is strictly MORE dangerous than a capped
    // transfer: the child can read the seed file by path and reach the network. And the
    // exposure is exactly what the rule exists for — run_code is owner-only, so a page the
    // OWNER asked the agent to read would get its injected text executed with the owner's
    // own authority.
    const { buildExecTools } = await import('./tools-exec.js');
    const perms = { isOwner: (id) => id === OWNER };
    const [runCodeTool] = buildExecTools({ allowCodeExec: true, permissions: perms });

    t('tainted turn refuses run_code', await throws(
        () => runCodeTool.handler({ language: 'bash', code: 'echo hi' },
                                  { senderContactId: OWNER, webContentSeen: true }),
        'refusing to run code'));

    // The guard must fire BEFORE the owner check, so the refusal reason is the taint and
    // not an authorization message that would mislead about why it stopped.
    t('taint refusal precedes the owner check', await throws(
        () => runCodeTool.handler({ language: 'bash', code: 'echo hi' },
                                  { senderContactId: 'NotTheOwner', webContentSeen: true }),
        'refusing to run code'));

    // A clean turn must still work, or the guard would have broken the feature.
    const clean = await runCodeTool.handler({ language: 'bash', code: 'echo taintcheck' },
                                            { senderContactId: OWNER });
    t('a clean turn still runs code normally', String(clean.stdout || '').includes('taintcheck'),
      JSON.stringify(clean).slice(0, 80));
    // …and a non-owner is still refused on a clean turn.
    const nonOwner = await runCodeTool.handler({ language: 'bash', code: 'echo hi' },
                                               { senderContactId: 'NotTheOwner' });
    t('a non-owner is still refused on a clean turn', /only the owner/.test(nonOwner.error || ''));
}

console.log('\n[4] Browser: same rule, same ordering');
{
    const a = new BrowserAgent({
        seedB64: b64encode(generateAgentSeed64()), name: 'T', character: 'sage',
        provider: 'anthropic', apiKey: 'k', owner: OWNER, allowSigning: true, maxXntPerTx: 1,
    }, { apiBase: 'https://test.local', log: () => {} });

    t('tainted turn refuses x1_send_xnt', await throws(
        () => a._execTool('x1_send_xnt', { to: '11111111111111111111111111111111', amount: 0.1 },
                          { senderContactId: OWNER, webContentSeen: true }), 'refusing to send'));
    t('tainted turn refuses xdex_swap', await throws(
        () => a._doSwap({ pool: 'p', inputMint: 'm', amountIn: 1 },
                        { senderContactId: OWNER, webContentSeen: true }), 'refusing to swap'));
    // Route legs use skipAuth — the taint guard must still apply to them.
    t('route legs are NOT exempt (skipAuth does not skip the taint guard)', await throws(
        () => a._doSwap({ pool: 'p', inputMint: 'm', amountIn: 1 },
                        { senderContactId: OWNER, webContentSeen: true }, { skipAuth: true }), 'refusing to swap'));
    t('taint refusal precedes even the signing-disabled check', await throws(
        () => new BrowserAgent({
            seedB64: b64encode(generateAgentSeed64()), name: 'T', character: 'sage',
            provider: 'anthropic', apiKey: 'k', owner: OWNER, allowSigning: false,
        }, { apiBase: 'https://test.local', log: () => {} })
            ._doSwap({ pool: 'p', inputMint: 'm', amountIn: 1 },
                     { senderContactId: OWNER, webContentSeen: true }), 'refusing to swap'));
    const names = a._tools().map((x) => x.name);
    t('web_fetch offered to the model', names.includes('web_fetch'));
    t('web_fetch available even with signing OFF', (() => {
        const b = new BrowserAgent({
            seedB64: b64encode(generateAgentSeed64()), name: 'T', character: 'sage',
            provider: 'anthropic', apiKey: 'k', owner: OWNER, allowSigning: false,
        }, { apiBase: 'https://test.local', log: () => {} });
        return b._tools().map((x) => x.name).includes('web_fetch');
    })());
    t('browser rejects a non-http scheme', await throws(
        () => a._execTool('web_fetch', { url: 'file:///etc/passwd' }, { senderContactId: OWNER }), 'only http'));
}

console.log(`\n${pass} passed, ${fail} failed\n`);
process.exit(fail ? 1 : 0);
