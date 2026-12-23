// Offline tests for the agent marketplace pieces that need no chain:
// billing (invoices, matching, quotas), model switching, the OpenCode bridge, GitHub
// workflow dispatch, the GitHub Actions templates, the browser agent's owner commands
// and its template export. Run: node agent/test-marketplace.mjs
import { AgentBilling, transfersExactly, formatLamports } from './agent-billing.js';
import { AgentLLM } from './agent-llm.js';
import { runOpenCode, dispatchWorkflow, canTriggerWorkflows, buildDevTools } from './tools-dev.js';
import { WORKFLOWS } from './kchat-workflows.js';
import { validateListingDoc, xntToLamportsExact } from '../webapp/public/xchat-market.js';
import { mkdtempSync, writeFileSync, chmodSync, readFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

let pass = 0, fail = 0;
const ok = (c, m) => { if (c) { pass++; console.log('  ✓', m); } else { fail++; console.log('  ✗', m); } };
const throwsLike = async (fn, re, m) => { try { await fn(); ok(false, m + ' (did not throw)'); } catch (e) { ok(re.test(e.message), m + (re.test(e.message) ? '' : ` (got: ${e.message})`)); } };

const PAY = 'GzgcCsQKz2k3nyhJ3w3dLj1h8yGfqYjHz6pD5WkW3ZqA';
const mem = () => ({ state: {}, touch() {}, saveLocal() {} });
const tx = (to, lamports, blockTime = Math.floor(Date.now() / 1000), inner = false) => {
    const ix = { program: 'system', parsed: { type: 'transfer', info: { destination: to, lamports: Number(lamports), source: 'Buyer111111111111111111111111111111111111' } } };
    return { blockTime, meta: { err: null, innerInstructions: inner ? [{ instructions: [ix] }] : [] }, transaction: { message: { instructions: inner ? [] : [ix] } } };
};

console.log('\n[1] billing: price parsing and invoices');
{
    ok(xntToLamportsExact('0.001') === 1_000_000n && xntToLamportsExact('1') === 1_000_000_000n, 'XNT → lamports is exact (no float)');
    ok(formatLamports(1_500_000_000n) === '1.5' && formatLamports(1n) === '0.000000001', 'formatLamports');
    let threw = false; try { new AgentBilling({ memory: mem(), cfg: { pricePerMessageXnt: '0.01' }, rpc: null }); } catch { threw = true; }
    ok(threw, 'a paid agent without payTo is refused');
    const b = new AgentBilling({ memory: mem(), cfg: { pricePerMessageXnt: '0.001', freeMessagesPerDay: 2, payTo: PAY }, rpc: null });
    const amounts = new Set();
    for (let i = 0; i < 200; i++) amounts.add(b.createInvoice('buyer' + i, 10).invoice.lamports);
    ok(amounts.size === 200, '200 open invoices all have different exact amounts');
    const inv = b.createInvoice('alice', 10).invoice;
    const base = 10_000_000n;
    ok(BigInt(inv.lamports) > base && BigInt(inv.lamports) < base + 1_000_000n, 'amount = N × price + a tag under 0.001 XNT');
    ok(Object.values(b._b.invoices).filter((i) => i.contactId === 'alice').length === 1, 'a new /buy replaces the buyer’s old invoice');
    ok(/Usage/.test(b.createInvoice('alice', 0).text) && /Usage/.test(b.createInvoice('alice', 'x').text) && /Usage/.test(b.createInvoice('alice', 100001).text), 'bad /buy counts are refused');
    const free = new AgentBilling({ memory: mem(), cfg: { pricePerMessageXnt: '0', freeMessagesPerDay: 1 }, rpc: null });
    ok(!free.createInvoice('x', 5).invoice, 'a free agent issues no invoices');
}

console.log('\n[2] billing: quota and credits');
{
    const b = new AgentBilling({ memory: mem(), cfg: { pricePerMessageXnt: '0.001', freeMessagesPerDay: 2, payTo: PAY }, rpc: null });
    ok(b.admit('bob').allow && b.admit('bob').allow, 'two free messages a day');
    const third = b.admit('bob');
    ok(!third.allow && /buy/.test(third.notice), 'third message refused with a /buy notice');
    ok(!b.admit('bob').allow && !b.admit('bob').notice, 'the notice is not repeated every message');
    ok(b.admit('carol').allow, 'quotas are per person');
    b._b.credits.bob = 1;
    ok(b.admit('bob').allow && !b.admit('bob').allow, 'one credit = one message');
}

console.log('\n[3] billing: /paid matches only the buyer’s own exact transfer');
{
    const txs = new Map();
    let sigs = [];
    // getSignaturesForAddress reports each signature's block time, as the real RPC does.
    const rpc = async (m, p) => m === 'getSignaturesForAddress' ? sigs.map((x) => ({ blockTime: txs.get(x.signature)?.blockTime, ...x })) : txs.get(p[0]) || null;
    const b = new AgentBilling({ memory: mem(), cfg: { pricePerMessageXnt: '0.001', freeMessagesPerDay: 0, payTo: PAY }, rpc });
    const a = b.createInvoice('alice', 5).invoice;
    const m = b.createInvoice('mallory', 5).invoice;
    ok(/no matching/i.test((await b.claim('alice')).text), 'nothing paid yet → no credit');
    txs.set('s-wrong', tx(PAY, BigInt(a.lamports) - 1n)); sigs = [{ signature: 's-wrong' }];
    ok(!(await b.claim('alice')).credited, 'one lamport short is not credited');
    txs.set('s-other', tx('Someone1111111111111111111111111111111111', a.lamports)); sigs = [{ signature: 's-other' }];
    ok(!(await b.claim('alice')).credited, 'the right amount to another address is not credited');
    txs.set('s-alice', tx(PAY, a.lamports)); sigs = [{ signature: 's-alice' }];
    ok(!(await b.claim('mallory')).credited, 'mallory cannot claim alice’s payment (amounts differ per invoice)');
    const r = await b.claim('alice');
    ok(r.credited === 5 && b.status('alice').credits === 5, 'alice’s exact payment credits alice');
    ok(/no open invoice/i.test((await b.claim('alice')).text), 'the invoice is closed after payment');
    const a2 = b.createInvoice('alice', 5).invoice;
    // A second invoice with (by construction) a different amount; replaying the old signature fails.
    txs.set('s-alice', tx(PAY, a2.lamports));
    ok(!(await b.claim('alice')).credited, 'a transaction is credited only once');
    txs.set('s-inner', tx(PAY, m.lamports, undefined, true)); sigs = [{ signature: 's-inner' }];
    ok((await b.claim('mallory')).credited === 5, 'a transfer inside an inner instruction counts');
    const old = b.createInvoice('dave', 1).invoice;
    txs.set('s-old', tx(PAY, old.lamports, Math.floor((old.createdAt - 3600_000) / 1000))); sigs = [{ signature: 's-old' }];
    ok(!(await b.claim('dave')).credited, 'a transfer from before the invoice existed is not credited');
    txs.set('s-fail', { ...tx(PAY, old.lamports), meta: { err: { x: 1 }, innerInstructions: [] } }); sigs = [{ signature: 's-fail' }];
    ok(!(await b.claim('dave')).credited, 'a failed transaction is not credited');
    ok(transfersExactly(tx(PAY, 7), PAY, '7') && !transfersExactly(tx(PAY, 7), PAY, '8'), 'transfersExactly compares exactly');
}

console.log('\n[3b] billing: an agent or model that was offline loses nobody\'s money');
{
    const txs = new Map();
    let sigs = [];
    const rpc = async (m, p) => m === 'getSignaturesForAddress'
        ? (p[1]?.before ? [] : sigs.map((x) => ({ blockTime: txs.get(x.signature)?.blockTime, ...x })))
        : txs.get(p[0]) || null;
    const b = new AgentBilling({ memory: mem(), cfg: { pricePerMessageXnt: '0.001', freeMessagesPerDay: 1, payTo: PAY }, rpc });

    const g = b.admit('bob');
    ok(g.allow && g.charged === 'free', 'admit says what it took');
    b.refund('bob', g.charged);
    ok(b.status('bob').freeLeft === 1, 'a free message is given back when the model did not answer');
    b._b.credits.bob = 2; b.admit('bob'); const c = b.admit('bob');
    ok(c.charged === 'credit' && b.status('bob').credits === 1, 'credits are spent one per message');
    b.refund('bob', c.charged);
    ok(b.status('bob').credits === 2, 'a paid credit is given back when the model did not answer');
    b.refund('bob', undefined);
    ok(b.status('bob').credits === 2, 'refund without a charge does nothing');

    // Paid on time, but /paid only reached the agent two days later (it was offline).
    const inv = b.createInvoice('erin', 3).invoice;
    txs.set('s-erin', tx(PAY, inv.lamports, Math.floor((inv.createdAt + 60_000) / 1000))); sigs = [{ signature: 's-erin' }];
    const realNow = Date.now;
    Date.now = () => realNow() + 2 * 86400e3;
    try { ok((await b.claim('erin')).credited === 3, 'a payment claimed days after the invoice expired is still credited'); }
    finally { Date.now = realNow; }

    // Paid, then asked for another invoice before claiming: the paid one must survive.
    const first = b.createInvoice('frank', 2).invoice;
    txs.set('s-frank', tx(PAY, first.lamports)); sigs = [{ signature: 's-frank' }];
    b.createInvoice('frank', 4);
    ok((await b.claim('frank')).credited === 2, 'a second /buy does not discard an invoice that was already paid');

    // A transfer made after the invoice's pay window closed is not credited.
    const late = b.createInvoice('gina', 1).invoice;
    txs.set('s-late', tx(PAY, late.lamports, Math.floor((late.expiresAt + 3600_000) / 1000))); sigs = [{ signature: 's-late' }];
    Date.now = () => realNow() + 3 * 3600e3;
    try { ok(!(await b.claim('gina')).credited, 'paying after the window closed is not credited'); }
    finally { Date.now = realNow; }

    // Many other transfers to the same address no longer push the buyer's payment out of view.
    const hid = b.createInvoice('hank', 1).invoice;
    sigs = [];
    for (let i = 0; i < 300; i++) { txs.set(`spam${i}`, tx(PAY, 1)); sigs.push({ signature: `spam${i}` }); }
    txs.set('s-hank', tx(PAY, hid.lamports)); sigs.push({ signature: 's-hank' });
    const sigH = '5'.repeat(88); txs.set(sigH, tx(PAY, hid.lamports));
    ok((await b.claim('hank', sigH)).credited === 1, 'a payment behind 300 other transfers is found via /paid <signature>');
    ok(!(await b.claim('hank', sigH)).credited, 'the same signature is never credited twice');
    const inv2 = b.createInvoice('ivy', 1).invoice;
    ok(!(await b.claim('ivy', sigH)).credited, "someone else's signature does not credit you (amount differs)");

    // At the per-buyer cap, /buy scans first: a paid-but-unclaimed invoice is credited, never dropped.
    sigs = [];
    const j0 = b.createInvoice('judy', 1).invoice;
    for (let i = 0; i < 4; i++) b.createInvoice('judy', 1);
    txs.set('s-judy', tx(PAY, j0.lamports)); sigs = [{ signature: 's-judy' }];
    const r6 = await b.buy('judy', 1);
    ok(b.status('judy').credits === 1 && !b._b.invoices[j0.id], 'at the cap, /buy credits the paid invoice instead of deleting it');
    ok(!!r6.invoice, '…which makes room for the new invoice');
    ok(/waiting/.test((await b.buy('judy', 1)).text), 'at the cap with nothing paid, /buy refuses while the others are still payable');
    ok(/waiting/.test(b.createInvoice('judy', 1).text), 'createInvoice alone never evicts at the cap');
    Date.now = () => realNow() + 2 * 3600e3;
    try { ok(!!(await b.buy('judy', 1)).invoice, 'once their pay windows closed (and no payment found), old ones make room'); }
    finally { Date.now = realNow; }

    // Strangers filling storage can't evict anyone: new invoices are refused instead.
    const full = new AgentBilling({ memory: mem(), cfg: { pricePerMessageXnt: '0.001', freeMessagesPerDay: 0, payTo: PAY }, rpc });
    const keep = full.createInvoice('kim', 1).invoice;
    for (let i = 0; i < 5000; i++) full._b.invoices['x' + i] = { id: 'x' + i, contactId: 'sybil' + i, messages: 1, lamports: String(10_000_000 + i), createdAt: realNow() - 7200e3, expiresAt: realNow() - 3600e3 };
    ok(/cannot take new invoices/.test(full.createInvoice('lee', 1).text), 'storage full → new invoices refused');
    ok(!!full._b.invoices[keep.id], '…and an existing buyer’s invoice is not evicted');

    // Two claims racing on the same payment credit it once (applyPayments re-checks).
    const race = b.createInvoice('mo', 2).invoice;
    txs.set('s-mo', tx(PAY, race.lamports)); sigs = [{ signature: 's-mo' }];
    const [f1, f2] = await Promise.all([b.findPayments('mo'), b.findPayments('mo')]);
    ok(f1.length === 1 && f2.length === 1, 'both concurrent lookups find the payment');
    ok(b.applyPayments('mo', f1) === 2 && b.applyPayments('mo', f2) === 0 && b.status('mo').credits === 2, '…but it is credited once');
    ok(b.applyPayments('nina', f1) === 0, 'a lookup result can’t be applied to another buyer');

    const n = readFileSync(new URL('./xchat-agent.js', import.meta.url), 'utf8');
    const k = readFileSync(new URL('./kchat.mjs', import.meta.url), 'utf8');
    ok(n.includes('billing.refund(senderContactId, charged)') && n.includes("return { sent: false, error: e.message };"), 'Node agent refunds when the model fails');
    ok(k.includes('billingFor(st).refund(ev.from, ev.charged)'), 'kchat answer refunds when the model fails');
    ok(!/s\.billing = mem\.state\.billing/.test(k) && /applyPayments\(from, found\)/.test(k), 'kchat never writes back a stale copy of the ledger');
    ok(n.includes('await billing.buy(senderContactId, arg)'), 'Node agent /buy scans before evicting');
}

console.log('\n[4] model switching');
{
    const llm = new AgentLLM({ provider: 'anthropic', apiKey: 'sk-ant-secret' });
    await throwsLike(() => llm.switchTo({ provider: 'openrouter' }), /API key/, 'switching to a keyed provider without its key is refused');
    ok(llm.provider === 'anthropic' && llm.apiKey === 'sk-ant-secret', '…and the previous setting is kept');
    const d = llm.switchTo({ provider: 'ollama' });
    ok(d.provider === 'ollama' && llm.baseUrl.startsWith('http://localhost:11434') && llm.configured, 'Ollama needs no key');
    ok(llm.apiKey === '', 'the Anthropic key is not carried to Ollama');
    llm.switchTo({ model: 'qwen2.5-coder' });
    ok(llm.model === 'qwen2.5-coder' && llm.provider === 'ollama', '/model changes only the model');
    await throwsLike(() => llm.switchTo({ provider: 'nope' }), /unknown provider/, 'unknown provider refused');
    const k = new AgentLLM({ provider: 'openai', apiKey: 'sk-o' });
    k.switchTo({ provider: 'openrouter', apiKey: 'sk-or' });
    ok(k.apiKey === 'sk-or' && k.baseUrl.includes('openrouter'), 'switching with the new provider’s own key works');
    const custom = new AgentLLM({ provider: 'openai', baseUrl: 'http://127.0.0.1:8080/v1' });
    ok(custom.configured, 'any provider pointed at localhost needs no key');
}

console.log('\n[5] OpenCode bridge');
{
    const dir = mkdtempSync(join(tmpdir(), 'oc-'));
    const bin = join(dir, 'fake-opencode');
    writeFileSync(bin, '#!/bin/sh\necho "args:$*"\necho "secret:${AGENT_API_KEY:-none}"\nprintf "\\033[31mred\\033[0m\\n"\n');
    chmodSync(bin, 0o755);
    process.env.AGENT_API_KEY = 'leak-me';
    const r = await runOpenCode('fix the bug; rm -rf /', { dir, cmd: bin, model: 'ollama/qwen' });
    ok(r.ok && r.output.includes('args:run --model ollama/qwen fix the bug; rm -rf /'), 'task passed as one argument, never through a shell');
    ok(r.output.includes('secret:none'), 'the agent’s environment (API keys) is not passed to OpenCode');
    ok(!/\x1b/.test(r.output) && r.output.includes('red'), 'terminal colour codes are stripped');
    const slow = join(dir, 'slow'); writeFileSync(slow, '#!/bin/sh\nsleep 5\n'); chmodSync(slow, 0o755);
    const p1 = runOpenCode('a', { dir, cmd: slow, timeoutMs: 800 });
    const p2 = await runOpenCode('b', { dir, cmd: slow });
    ok(/already working/.test(p2.output), 'one task at a time');
    ok(/stopped after/.test((await p1).output), 'a task past its time limit is stopped');
    ok(/not installed/.test((await runOpenCode('x', { dir, cmd: join(dir, 'missing') })).output), 'missing OpenCode explains itself');
    ok(/does not exist/.test((await runOpenCode('x', { dir: join(dir, 'nope') })).output), 'missing project directory refused');
    const [tool] = buildDevTools({ opencode: { dir, cmd: bin }, permissions: { isOwner: (id) => id === 'owner' } });
    await throwsLike(() => tool.handler({ task: 'x' }, { senderContactId: 'stranger' }), /only the owner/, 'code_task is owner-only');
    await throwsLike(() => tool.handler({ task: 'x' }, { senderContactId: 'owner', webContentSeen: true }), /web/i, 'code_task refused after reading a web page in the same turn');
    ok(buildDevTools({}).length === 0, 'no tool when OpenCode is not configured');
}

console.log('\n[6] GitHub workflow dispatch');
{
    const gh = { repo: 'team/app', workflows: ['deploy.yml'], allowed: ['member'], refs: ['main', 'staging'] };
    ok(canTriggerWorkflows(gh, 'owner', 'owner') && canTriggerWorkflows(gh, 'member', 'owner') && !canTriggerWorkflows(gh, 'x', 'owner'), 'owner + allow-list only');
    const calls = [];
    const fetchImpl = async (url, o = {}) => {
        calls.push({ url, o });
        if (url.endsWith('/dispatches')) return { status: 204, text: async () => '' };
        return { json: async () => ({ workflow_runs: [{ html_url: 'https://github.com/team/app/actions/runs/1' }] }) };
    };
    const t0 = Date.now();
    const out = await dispatchWorkflow(gh, 'deploy.yml', 'staging', { token: 't', fetchImpl });
    ok(out.includes('runs/1') && calls[0].url === 'https://api.github.com/repos/team/app/actions/workflows/deploy.yml/dispatches', 'dispatches the allow-listed workflow and returns the run link');
    ok(JSON.parse(calls[0].o.body).ref === 'staging' && calls[0].o.headers.authorization === 'Bearer t', 'ref and token sent');
    ok(Date.now() - t0 < 10000, 'returns promptly');
    await throwsLike(() => dispatchWorkflow(gh, 'other.yml', null, { token: 't', fetchImpl }), /allow-list/, 'a workflow not on the list is refused');
    await throwsLike(() => dispatchWorkflow(gh, 'deploy.yml', 'main; rm', { token: 't', fetchImpl }), /invalid branch/, 'a bad ref is refused');
    // A workflow runs as written on the ref it starts from, with the repo's secrets.
    await throwsLike(() => dispatchWorkflow(gh, 'deploy.yml', 'evil-branch', { token: 't', fetchImpl }), /not an allowed branch/, 'a branch not on the ref list is refused');
    await throwsLike(() => dispatchWorkflow({ ...gh, refs: [] }, 'deploy.yml', 'staging', { token: 't', fetchImpl }), /not an allowed branch/, 'with no ref list, only the default ref is allowed');
    ok(JSON.parse((await (async () => { calls.length = 0; await dispatchWorkflow({ ...gh, refs: [], ref: 'trunk' }, 'deploy.yml', null, { token: 't', fetchImpl }); return calls[0]; })()).o.body).ref === 'trunk', '…and that is the default ref given');
    for (const r of ['pull/5/head', 'refs/pull/5/head', 'refs/heads/main', 'a/../main']) {
        await throwsLike(() => dispatchWorkflow({ ...gh, refs: [r] }, 'deploy.yml', r, { token: 't', fetchImpl }), /invalid branch/, `"${r}" is refused even if listed`);
    }
    await throwsLike(() => dispatchWorkflow({ ...gh, repo: '../x' }, 'deploy.yml', null, { token: 't', fetchImpl }), /repo/, 'a bad repo is refused');
    await throwsLike(() => dispatchWorkflow(gh, 'deploy.yml', null, { token: '', fetchImpl }), /GITHUB_TOKEN/, 'no token → clear error');
    await throwsLike(() => dispatchWorkflow(gh, 'deploy.yml', null, { token: 't', fetchImpl: async () => ({ status: 404, text: async () => 'Not Found' }) }), /404/, 'GitHub errors are reported');
}

console.log('\n[7] GitHub Actions templates run on the team’s own GitHub');
{
    const sha = 'a'.repeat(64);
    for (const [k, w] of Object.entries(WORKFLOWS)) {
        const y = w.yaml('1.1.0', sha);
        const uses = [...y.matchAll(/uses:\s*(\S+)/g)].map((m) => m[1]);
        ok(uses.length && uses.every((u) => /^actions\/cache@[0-9a-f]{40}$/.test(u)), `${k}: references only actions/cache, pinned to a commit`);
        ok(y.includes(`kryptark-${k}-state-`), `${k}: its own cache, not shared with the other workflows`);
        ok(y.includes('https://kryptark.com/kchat/kchat-1.1.0.mjs') && y.includes(`${sha}  kchat.mjs" | sha256sum -c -`), `${k}: downloads a pinned version and checks its hash`);
        ok(y.includes(`secrets.KRYPTARK_${k.toUpperCase()}_ID`) && !/KRYPTARK_IDENTITY:[ \t]*["']?[A-Za-z0-9]/.test(y.replace(/\$\{\{[^}]+\}\}/g, '')), `${k}: identity comes from its own secret (no identity shared between workflows)`);
        ok(/anyone who can push a workflow/.test(y), `${k}: says who can take the bot over`);
        ok(!/pull_request_target/.test(y), `${k}: never runs on untrusted pull requests`);
    }
    ok(/actions: write/.test(WORKFLOWS.trigger.yaml('1.1.0', sha)) && /permissions: \{\}/.test(WORKFLOWS.notify.yaml('1.1.0', sha)), 'least privilege: only the trigger can start workflows');
    const nt = WORKFLOWS.notify.yaml('1.1.0', sha);
    ok(/head_repository\.full_name == github\.repository/.test(nt), 'notify ignores runs from forks (no PR spam into the Ark)');
    ok(/MSG: "\$\{\{ github\.event\.workflow_run/.test(nt) && !/run: .*\$\{\{ github\.event/.test(nt), 'event fields reach the shell only through env (no script injection)');
    const tr = WORKFLOWS.trigger.yaml('1.1.0', sha);
    ok(/--refs "\$REFS"/.test(tr) && /--ref "\$DEFAULT_REF"/.test(tr), 'trigger passes the ref allow-list and the default branch');
    const kc = readFileSync(new URL('./kchat.mjs', import.meta.url), 'utf8');
    ok(/RUN_MAX_AGE_MS/.test(kc) && /Date\.now\(\) - \(ev\.at \|\| 0\) <= RUN_MAX_AGE_MS/.test(kc), 'kchat dispatch ignores /run requests older than an hour');
    ok(/saveOwnerToIdentityFile\(flags\.owner\)/.test(kc) && /function withFileOwner/.test(kc), 'the owner is kept in identity.json (the file copied into CI)');
    const na = readFileSync(new URL('./xchat-agent.js', import.meta.url), 'utf8');
    ok(/async function ownerRunCommand\(args, say, sentAt\)[\s\S]{0,200}60 \* 60 \* 1000/.test(na), 'Node agent ignores stale /run too');
    const pub = readFileSync(new URL('../webapp/public/workflows/agent.yml', import.meta.url), 'utf8');
    const v = /kchat-([0-9.]+)\.mjs/.exec(pub)[1];
    const pinned = /"([0-9a-f]{64})  kchat\.mjs"/.exec(pub)[1];
    const bundled = readFileSync(new URL(`../webapp/public/kchat/kchat-${v}.mjs`, import.meta.url));
    const { createHash } = await import('crypto');
    ok(createHash('sha256').update(bundled).digest('hex') === pinned, 'published workflows pin the hash of the published versioned kchat');
}

console.log('\n[8] browser agent: owner model commands and template export');
{
    globalThis.localStorage = { _m: new Map(), getItem(k) { return this._m.get(k) ?? null; }, setItem(k, v) { this._m.set(k, String(v)); }, removeItem(k) { this._m.delete(k); } };
    globalThis.location = { origin: 'https://kryptark.com', hostname: 'kryptark.com' };
    globalThis.window = globalThis;
    const { BrowserAgent } = await import('../webapp/public/xchat-browser-agent.js');
    const { b64encode } = await import('../webapp/public/xchat-pq-crypto.js');
    const seed = new Uint8Array(64).fill(7);
    const a = new BrowserAgent({ seedB64: b64encode(seed), name: 'Sage', character: 'sage', provider: 'anthropic', apiKey: 'sk-ant', owner: 'OWNER' }, { apiBase: 'https://kryptark.com' });
    const patches = [];
    a.onConfigPatch = (p) => patches.push(p);
    ok(/Model:/.test(await a._ownerCommand('/status')), '/status');
    ok(/needs its API key/.test(await a._ownerCommand('/provider openrouter')), 'switching to another keyed provider asks for its key');
    ok(/Switched/.test(await a._ownerCommand('/provider ollama llama3.2')) && a.config.provider === 'ollama', '/provider ollama switches');
    ok(a._keyForCurrent() === '', 'the Anthropic key is not sent to Ollama');
    ok(/Switched/.test(await a._ownerCommand('/provider anthropic')) && a._keyForCurrent() === 'sk-ant', 'switching back restores the key for its own provider');
    ok(/Switched to qwen/.test(await a._ownerCommand('/model qwen')) && patches.some((p) => p.model === 'qwen'), '/model persists through the manager');
    a.directives.add('OWNER', { text: 'Answer in Spanish.' });
    a.knowledge.add('OWNER', { title: 'Fees', content: 'X1 fees are per compute unit.' });
    const f = a.templateFields({ description: 'Helps with X1', tags: ['x1', ' research '] });
    const doc = { ...f, v: 1, contactId: a.contactId, seq: 1, updatedAt: Date.now() };
    ok(validateListingDoc(doc).length === 0, 'exported template is a valid listing: ' + validateListingDoc(doc).join(', '));
    ok(f.template.knowledge[0].body === 'X1 fees are per compute unit.' && f.template.directives[0] === 'Answer in Spanish.', 'persona, directives and knowledge exported');
    const s = JSON.stringify(f);
    ok(!s.includes('sk-ant') && !s.includes(a.config.seedB64), 'no API key or seed in the listing');
}

console.log(`\n${pass}/${pass + fail} checks passed`);
process.exit(fail ? 1 : 0);
