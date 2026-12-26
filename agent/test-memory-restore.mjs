// An agent that starts while its memory backup is unreachable must not replace that backup with
// an empty one, in either runtime. No network. Usage: node agent/test-memory-restore.mjs
import fs from 'node:fs';
import { AgentMemory } from './agent-memory.js';
import { mergeMemory, RESTORE_GIVE_UP_MS } from '../webapp/public/xchat-agent-capsule.js';
import { BrowserAgent } from '../webapp/public/xchat-browser-agent.js';
import { encryptForStorage, decryptFromStorage, deriveStorageKey, deriveIdentity, encryptBatch, b64encode } from '../webapp/public/xchat-pq-crypto.js';
import { deriveAgentIdentity } from './agent-identity.js';
let pass = 0, fail = 0;
const ok = (c, m) => { c ? pass++ : fail++; console.log((c ? '  ✓ ' : '  ✗ ') + m); };
const read = (p) => fs.readFileSync(new URL(p, import.meta.url), 'utf8');
const turn = (t) => ({ role: 'user', name: 'x', content: t, ts: 1 }), texts = (c) => c.turns.map((t) => t.content).join();
console.warn = () => {};

console.log('\n[1] joining a recovered memory with the current one');
const rec = { conversations: { p: { turns: [turn('old')], summary: 's' } }, policy: { maxPerTxXnt: 1 }, billing: { credits: { u: 5 }, usedSigs: { a: 1 }, invoices: {} } };
const cur = { conversations: { p: { turns: [turn('new')] }, q: { turns: [turn('q')] } }, seenMids: { m: 1 }, billing: { credits: { u: 2 }, usedSigs: { b: 1 } } };
let m = mergeMemory(rec, cur, { append: true });
ok(texts(m.conversations.p) === 'old,new' && m.conversations.p.summary === 's' && m.conversations.q, 'turns since then are added after the old ones');
ok(m.policy.maxPerTxXnt === 1, 'the owner\'s trading policy comes back');
ok(m.billing.credits.u === 7 && m.billing.usedSigs.a && m.billing.usedSigs.b, 'credits add up and no payment can be claimed twice');
m = mergeMemory(rec, cur); ok(texts(m.conversations.p) === 'old' && m.billing.credits.u === 5, 'an older copy of the same memory adds nothing twice');

// ── Node ──
const seed = new Uint8Array(32).fill(4), id = deriveAgentIdentity(seed), ipfs = new Map();
const src = read('./xchat-agent.js'), fnSrc = src.slice(src.indexOf('async function syncMemoryFromChain('), src.indexOf('if (cfg.memory.anchorOnChain) await syncMemoryFromChain'));
const node = () => { const memory = new AgentMemory(id, { cacheFile: '/nonexistent/x', ipfsFetch: async (c) => { if (!ipfs.has(c)) throw new Error('unreachable'); return ipfs.get(c); } });
    const world = { anchor: null, down: false };
    const sync = new Function('memory', 'id', 'cfg', 'API_BASE', 'lookupMemoryAnchor', 'decryptFromStorage', 'deriveStorageKey', 'RESTORE_GIVE_UP_MS', 'console', `let restored, lastAnchoredCid = null, lastSyncTry = 0; ${fnSrc}; return syncMemoryFromChain;`)(
        memory, id, {}, '', async () => { if (world.down) throw new Error('rpc down'); return world.anchor; }, decryptFromStorage, deriveStorageKey, RESTORE_GIVE_UP_MS, { log() {}, warn() {} });
    return { memory, world, sync }; };
console.log('\n[2] Node agent');
const snap = encryptBatch(id.memoryKey, { ...new AgentMemory(id, {}).state, seq: 40, conversations: { p: { turns: [turn('old')] } }, policy: { x: 1 } });
let a = node(); a.world.down = true; await a.sync({ hadLocal: false });
ok(a.memory.state.unrestoredSince > 0, 'chain unreadable at first start: marked, not taken for "no backup"');
a.world.down = false; a.world.anchor = { cid: 'gone', seq: 40 }; a.memory.state.conversations.p = { turns: [turn('new')] };
ok(await a.sync({ hadLocal: false }) === false && a.memory.state.unrestoredSince, 'backup unreachable: still waiting');
ipfs.set('gone', snap); ok(await a.sync({ hadLocal: false }) && !a.memory.state.unrestoredSince, 'reachable again: restored');
ok(texts(a.memory.state.conversations.p) === 'old,new' && a.memory.state.policy.x === 1 && a.memory.state.seq === 40, 'with everything from both, and the numbering continued');
ok(/if \(memory\.state\.unrestoredSince\) \{[\s\S]{0,300}if \(!await syncMemoryFromChain/.test(src.slice(src.indexOf('async function maybeAnchorMemory'))), 'no anchoring while a backup is waiting');
a = node(); a.world.anchor = { cid: 'never', seq: 9 }; await a.sync({ hadLocal: false }); a.memory.state.unrestoredSince -= RESTORE_GIVE_UP_MS + 1;
ok(await a.sync({ hadLocal: false }) && a.memory.state.seq === 9, 'after 3 days it carries on, numbered after the lost one');
a = node(); a.memory.state.seq = 50; a.world.anchor = { cid: 'gone', seq: 40 }; await a.sync({ hadLocal: true }); ok(!a.memory.state.conversations.p, 'an older backup does not replace newer local memory');
ipfs.set('brow', new TextEncoder().encode(encryptForStorage(deriveStorageKey(id.signPrivKey), '{"v":"xchat-browser-agent-mem-v1"}')));
a = node(); a.world.anchor = { cid: 'brow', seq: 12 }; ok(await a.sync({ hadLocal: false }) && a.memory.state.seq === 12, 'a backup from the browser version: recognised, numbering continued');
const mem = node().memory; mem.state.seq = 3; mem.state.latest_seq = 2; ok(mem.latestSeq() === 2, 'the anchor carries the number of the snapshot it names');

// ── Browser ──
console.log('\n[3] browser agent');
const bSeed = new Uint8Array(64).fill(6), bid = deriveIdentity(bSeed), key = deriveStorageKey(bid.signPrivKey), store = {};
globalThis.localStorage = { getItem: (k) => store[k] ?? null, setItem: (k, v) => { store[k] = v; } };
const web3 = await import('@solana/web3.js');
const mk = (rpc, get) => { globalThis.fetch = async () => new Response(JSON.stringify(rpc()), { status: 200 });
    return Object.assign(Object.create(BrowserAgent.prototype), { config: { seedB64: b64encode(bSeed) }, identity: bid, contactId: bid.contactIdB58, memKey: key, _mem: { conversations: { p: { turns: [turn('new')] } }, groups: {} }, log() {}, _saveMemory() {}, _rpcUrl: () => 'https://rpc', _web3: async () => web3, _ipfsGet: get }); };
const rec91 = (seq) => { const d = new Uint8Array(91); d.set([0x12, 0x20], 40); new DataView(d.buffer).setBigUint64(74, BigInt(seq), true); return { jsonrpc: '2.0', id: 1, result: { value: { data: [b64encode(d), 'base64'] } } }; };
const bSnap = new TextEncoder().encode(encryptForStorage(key, JSON.stringify({ v: 'xchat-browser-agent-mem-v1', seq: 30, prev_cid: null, mem: { conversations: { p: { turns: [turn('old')] } }, groups: {}, policy: { x: 1 } } })));
let b = mk(() => ({ jsonrpc: '2.0', id: 1, error: { message: 'busy' } }), async () => bSnap); await b._tryRestoreMemory();
ok(b._meta.unrestoredSince > 0, 'chain unreadable: marked');
b = mk(() => rec91(30), async () => { throw new Error('unreachable'); }); await b._tryRestoreMemory(); b._meta.latestCid = 'QmMine';
ok(await b.anchorMemory({ force: true }).then(() => false, (e) => /not being overwritten/.test(e.message)), 'the pointer is not overwritten while the backup is unreachable');
b._ipfsGet = async () => bSnap; await b._tryRestoreMemory();
ok(texts(b._mem.conversations.p) === 'old,new' && b._mem.policy.x === 1 && b._meta.seq === 30 && !b._meta.unrestoredSince, 'reachable again: both memories, numbering continued');
b = mk(() => rec91(30), async () => encryptBatch(deriveAgentIdentity(bSeed).memoryKey, { v: 'xchat-agent-mem-v1' })); ok(await b._tryRestoreMemory() && b._meta.seq === 30, 'a backup from the Node version: recognised, numbering continued');

console.log(`\n${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
