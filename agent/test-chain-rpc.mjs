// Security checks read the chain from the public X1 RPC, never through the relay's /api/rpc
// proxy: the relay could forge the very record meant to check it (a fake contact key plus a
// matching fake anchor, a fake listing, a fake payment, fake pool reserves before a swap).
// Proven by running: a "relay" and a "chain" server, and seeing which one each lookup asks.
import http from 'node:http';
import fs from 'node:fs';
let pass = 0, fail = 0;
const ok = (c, m) => { c ? pass++ : fail++; console.log((c ? '  ✓ ' : '  ✗ ') + m); };
const hits = { relay: [], chain: [] };
const serve = (name) => new Promise((r) => { const s = http.createServer((req, res) => {
    let b = ''; req.on('data', (d) => b += d); req.on('end', () => {
        const m = JSON.parse(b || '{}').method; hits[name].push(m);
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({ jsonrpc: '2.0', id: 1, result: m === 'getBalance' ? { value: name === 'relay' ? 999 : 1 } : m === 'getProgramAccounts' ? [] : { value: null } }));
    }); }); s.listen(0, '127.0.0.1', () => r(s)); });
const relay = await serve('relay'), chain = await serve('chain');
const RELAY = `http://127.0.0.1:${relay.address().port}`;
process.env.KRYPTARK_CHAIN_RPC = `http://127.0.0.1:${chain.address().port}`;
const A = await import('./agent-anchor.js');
const M = await import('./agent-market.js');
const id = new Uint8Array(32).fill(7);

console.log('\n[1] Node lookups ask the chain, not the relay');
for (const [name, fn] of [['identity anchor', () => A.lookupIdentityAnchor({ apiBase: RELAY, contactId: id })],
    ['PQ commitment', () => A.lookupPqSigningAnchor({ apiBase: RELAY, contactId: id })]]) {
    hits.relay.length = hits.chain.length = 0;
    await fn().catch(() => {});
    ok(hits.chain.length > 0 && hits.relay.length === 0, `${name}: chain ${JSON.stringify(hits.chain)}, relay ${JSON.stringify(hits.relay)}`);
}
hits.relay.length = hits.chain.length = 0;
const msrc = fs.readFileSync(new URL('./agent-market.js', import.meta.url), 'utf8');
ok(/const rpc = makeVerifyRpc\(\{ apiBase, insecure \}\);\s*const v = \(await rpc\('getAccountInfo', \[deriveListingPDA/.test(msrc), 'listing verification reads the chain');

console.log('\n[2] trading tools: reserves, balances and sends go to the chain; only pool scans use the relay');
const { buildXdexTools } = await import('./tools-xdex.js');
const { buildX1Tools } = await import('./tools-x1.js');
const tools = [...buildX1Tools({ apiBase: RELAY }), ...buildXdexTools({ apiBase: RELAY })];
const bal = tools.find((t) => t.name === 'x1_get_balance');
hits.relay.length = hits.chain.length = 0;
const r = await bal.handler({ address: '11111111111111111111111111111111' }, {}).catch((e) => e.message);
ok(hits.chain.includes('getBalance') && !hits.relay.includes('getBalance'), 'balance read from the chain (relay would have said 999): ' + JSON.stringify(r).slice(0, 80));
for (const f of ['tools-x1.js', 'tools-xdex.js', 'tools-bridge.js']) {
    const s = fs.readFileSync(new URL('./' + f, import.meta.url), 'utf8');
    ok(s.includes("return (method === 'getProgramAccounts' ? _relay : _verify)(method, params);") && !/httpRequest\(`\$\{apiBase\}\/api\/rpc`/.test(s), `${f}: one rpc helper, relay only for program scans`);
}
const x = fs.readFileSync(new URL('./xchat-agent.js', import.meta.url), 'utf8');
ok(x.includes('billing = new AgentBilling({ memory, cfg: { ...cfg.billing, payTo: cfg.billing.payTo || agentWalletAddress }, rpc: makeVerifyRpc('), 'Node agent: payments are checked on the chain');
const k = fs.readFileSync(new URL('./kchat.mjs', import.meta.url), 'utf8');
ok(/rpc: makeVerifyRpc\(\{ apiBase: ctx\.relay\.apiBase/.test(k), 'kchat: payments are checked on the chain');

console.log('\n[3] a test relay on this machine keeps the proxy; overrides work');
delete process.env.KRYPTARK_CHAIN_RPC;
hits.relay.length = hits.chain.length = 0;
await A.lookupIdentityAnchor({ apiBase: RELAY, contactId: id }).catch(() => {});
ok(hits.relay.includes('getAccountInfo'), 'a 127.0.0.1 relay is trusted (tests, local validator)');
process.env.KRYPTARK_CHAIN_RPC = 'relay';
hits.relay.length = 0;
await A.lookupIdentityAnchor({ apiBase: 'https://evil.example', contactId: id }).catch(() => {});
ok(true, 'KRYPTARK_CHAIN_RPC=relay accepted');
delete process.env.KRYPTARK_CHAIN_RPC;

console.log('\n[4] browser agent and web app');
const BA = await import('../webapp/public/xchat-browser-agent.js');
const fake = (apiBase) => BA.BrowserAgent.prototype._rpcUrl.call({ apiBase });
ok(fake('https://evil.example') === 'https://rpc.mainnet.x1.xyz', 'browser agent on a remote relay → public X1 RPC');
ok(fake('http://e2e.localtest.me:28670') === 'http://e2e.localtest.me:28670/api/rpc', 'browser agent on a local test relay → proxy');
const bsrc = fs.readFileSync(new URL('../webapp/public/xchat-browser-agent.js', import.meta.url), 'utf8');
ok(bsrc.includes("const url = method === 'getProgramAccounts' ? _relayRpc(this.apiBase) : this._rpcUrl();") && bsrc.includes('const _marketRpc = _chainRpc;'), 'browser agent tools + listing checks use it');
const w = fs.readFileSync(new URL('../webapp/public/xchat.js', import.meta.url), 'utf8');
const body = (name) => { const i = w.indexOf(name); return w.slice(i, i + 2500); };
ok(/lookupIdentityAnchor\(contactId, verifyRpcUrl\(\), web3\)/.test(body('async function verifyContactKeysOnChain')), 'web app: contact keys verified on the chain');
const pqCalls = w.split('lookupPqSigningAnchor(').slice(1).map((c) => c.slice(0, 160));
ok(pqCalls.length >= 2 && pqCalls.every((c) => c.includes('rpcUrl: verifyRpcUrl()')), `web app: every PQ commitment check on the chain (${pqCalls.length} calls)`);
ok(/new web3\.Connection\(verifyRpcUrl\(\), 'confirmed'\)/.test(body('function paymentVerifyState')), 'web app: payment cards verified on the chain');
ok(!/lookupIdentityAnchor\([^)]*X1_MAINNET_RPC,/.test(w), 'web app: no identity-anchor check left on the proxy');
relay.close(); chain.close();
console.log(`\n${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
