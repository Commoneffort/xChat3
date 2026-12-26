// Code sessions: one agent, separate threads. A key only ever goes to its own provider, only
// the owner can open sessions or pick models, every message in a session is answered in order,
// and deleting or trimming history never makes the archive skip messages.
import fs from 'node:fs';
import { BrowserAgent, BrowserAgentManager, providerKey } from '../webapp/public/xchat-browser-agent.js';
let pass = 0, fail = 0;
const ok = (c, m) => { c ? pass++ : fail++; console.log((c ? '  ✓ ' : '  ✗ ') + m); };
const read = (p) => fs.readFileSync(new URL(p, import.meta.url), 'utf8');
const agentSrc = read('../webapp/public/xchat-browser-agent.js');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

console.log('\n[1] a key belongs to one provider');
const cfg = { provider: 'anthropic', apiKey: 'sk-ant', baseUrl: 'https://proxy.example/v1', model: 'claude-opus-5-6' };
ok(providerKey(cfg, 'anthropic') === 'sk-ant' && providerKey(cfg, 'openai') === '', 'the stored key is not offered to another provider');
ok(providerKey({ ...cfg, keys: { openai: 'sk-oai' } }, 'openai') === 'sk-oai', 'a key saved per provider is used for that provider');
ok(providerKey(cfg, 'constructor') === '' && providerKey({ ...cfg, keys: {} }, 'toString') === '', 'inherited property names give no key');
const A = Object.create(BrowserAgent.prototype); A.config = cfg;
const own = A._llm(null), other = A._llm({ provider: 'openai', model: 'm1' });
ok(own.apiKey === 'sk-ant' && own.base === 'https://proxy.example/v1', 'the agent\'s own model uses its key and endpoint');
ok(other.apiKey === '' && other.model === 'm1' && !other.base.includes('proxy.example'), 'another provider gets neither that key nor that custom endpoint');
const loops = agentSrc.slice(agentSrc.indexOf('async _anthropicToolLoop('), agentSrc.indexOf('async _llmFetch('));
ok(!loops.includes('_keyForCurrent') && !loops.includes('this.config.provider'), 'a call in progress keeps the provider and key it started with');

console.log('\n[2] changing provider in Manage');
const mgr = Object.create(BrowserAgentManager.prototype);
let list = [{ contactId: 'A', provider: 'anthropic', apiKey: 'sk-ant' }];
Object.assign(mgr, { agents: new Map(), _load: () => structuredClone(list), _persist: (l) => { list = l; }, onChange() {}, startOne: async () => {} });
await mgr.update('A', { provider: 'openai' });
ok(providerKey(list[0], 'openai') === '' && providerKey(list[0], 'anthropic') === 'sk-ant', 'switching without a new key does not hand the old key to the new provider');
mgr.setKey('A', 'openai', 'sk-oai');
ok(providerKey(list[0], 'openai') === 'sk-oai' && providerKey(list[0], 'anthropic') === 'sk-ant', 'setKey adds a key and leaves the others');
await mgr.update('A', { apiKey: 'sk-new' });
ok(providerKey(list[0], 'openai') === 'sk-new', 'replacing the key in Manage replaces the saved one');
let threw = false; try { mgr.setKey('A', '__proto__', 'x'); } catch { threw = true; } ok(threw, 'an unknown provider is refused');

console.log('\n[3] every message is answered, in order');
const mk = () => Object.assign(Object.create(BrowserAgent.prototype), { config: { ...cfg, name: 'C', owner: 'ME' }, _mem: { conversations: {} }, _lastReplyAt: new Map(), _sessionTail: new Map(), _replyStreak: new Map(), log() {}, _saveMemory() {}, _shouldRespond: () => true, _introduceTo: async () => {}, _maybeSendCapsule: async () => {} });
const B = mk(); const asked = [], sent = []; let running = 0, most = 0;
B._callLLM = async (k, f, c) => { running++; most = Math.max(most, running); asked.push(c); await sleep(5); running--; return 're:' + c; };
B._reply = async (k, t, o) => { sent.push([k, t, o.session]); };
// Runs the queue exactly as written in _onMessage.
const q = agentSrc.slice(agentSrc.indexOf('        const args = { convKey, from, content'), agentSrc.indexOf('    async _answer('));
const enqueue = new Function('convKey', 'from', 'content', 'session', `const isGroup=false,p={},pick=null,refund=()=>{},charged=null; return (async()=>{${q.slice(0, q.lastIndexOf('}'))}})();`);
await Promise.all([1, 2, 3, 4, 5, 6].map((n) => enqueue.call(B, 'ME#s1aa', 'ME', 'm' + n, 's1aa')));
ok(sent.map((x) => x[1]).join() === 're:m1,re:m2,re:m3,re:m4,re:m5,re:m6', 'six messages in a burst: six answers in order (was one, then silence after four)');
ok(most === 1 && B._sessionTail.size === 0, 'one model call at a time per session, and the queue empties');
ok(sent.every((x) => x[2] === 's1aa'), 'answers carry the session they belong to');
ok(B._mem.conversations['ME#s1aa'].turns.map((t) => t.role[0]).join('') === 'uauauauauaua', 'memory alternates question and answer');
running = most = 0; await Promise.all(['s2bb', 's3cc'].map((s) => enqueue.call(B, 'ME#' + s, 'ME', s, s)));
ok(most === 2, 'different sessions work at the same time');
B._callLLM = async () => { throw new Error('Anthropic rejected the API key (401). Check the key in Manage → Settings.'); };
await enqueue.call(B, 'ME#s1aa', 'ME', 'x', 's1aa'); B._callLLM = async () => 'fine'; await enqueue.call(B, 'ME#s1aa', 'ME', 'y', 's1aa');
ok(sent.at(-1)[1] === 'fine' && sent.at(-2)[1].includes('401'), 'a failed answer is reported and does not block the next');
const C = mk(); C._callLLM = async () => 'r'; const cs = []; C._reply = async (k, t) => cs.push(t);
for (let i = 0; i < 7; i++) { C._lastReplyAt.clear(); await enqueue.call(C, 'BOT', 'BOT', 'hi', null); }
ok(cs.length === 4, 'the loop guard still stops an endless exchange with another agent');

console.log('\n[4] only the owner opens sessions or picks models');
const om = agentSrc.slice(agentSrc.indexOf('const ownerDm ='), agentSrc.indexOf('// Owner model commands'));
const gate = new Function('isGroup', 'from', 'p', 'SESSION_ID', 'AGENT_PROVIDERS', om + '; return { session, pick };');
const G = (from, p, g = false) => gate.call({ config: { owner: 'ME' } }, g, from, p, /^[a-z0-9]{4,20}$/, { openai: {} });
ok(G('ME', { session: 'abcd', llm: { provider: 'openai', model: 'x' } }).pick?.model === 'x', 'the owner can');
const st = G('EVE', { session: 'abcd', llm: { provider: 'openai', model: 'x' } }); ok(!st.session && !st.pick, 'a stranger cannot');
ok(!G('ME', { session: 'abcd', llm: { provider: 'openai' } }, true).session, 'not from an Ark');
ok(!G('ME', { session: '../x#y' }).session && !G('ME', { llm: { provider: '__proto__' } }).pick, 'malformed session ids and providers are ignored');

console.log('\n[5] session memory');
const D = mk();
for (let i = 0; i < 8; i++) { D._record(`ME#ses${i}`, 'user', 'ME', 'x'.repeat(200_000)); D._mem.conversations[`ME#ses${i}`].at = i; }
ok(Object.keys(D._mem.conversations).length <= 6 && D._mem.conversations['ME#ses7'], 'oldest sessions are dropped past the budget, the current one is kept');
D.forgetSession('ME', 'ses7'); ok(!D._mem.conversations['ME#ses7'], 'deleting a session makes the agent forget it');

console.log('\n[6] backups');
const ar = read('../webapp/public/xchat-archive.js');
const lift = (s, sig) => { const i = s.indexOf(sig); let d = 0; for (let k = s.indexOf('{', s.indexOf(')', i)); k < s.length; k++) { if (s[k] === '{') d++; else if (s[k] === '}' && --d === 0) return s.slice(i, k + 1); } };
let arch = {};
const { start, removal } = new Function('loadArchiveState', '_patchConv', 'archiveStateKey', lift(ar, 'function _archiveStart(') + lift(ar, 'function archiveBeforeRemoval(') + ';return { start: _archiveStart, removal: archiveBeforeRemoval };')(() => arch, (_, id, p) => { Object.assign(arch[id], p); }, () => 'k');
const M = (ids) => ids.split('').map((id) => ({ id }));
ok(start({ lastArchivedIdx: 3, lastId: 'd' }, M('cdef')) === 2, 'after old messages are trimmed locally, new ones are still backed up');
ok(start({ lastArchivedIdx: 1 }, M('abcd')) === 2 && start({ lastArchivedIdx: 9 }, M('ab')) === 2, 'states from older versions still work');
arch = { X: { seq: 2, lastArchivedIdx: 3, lastId: 'd' } }; removal('X', M('abcdef'), (m) => 'bd'.includes(m.id));
ok(start(arch.X, M('acef')) === 2 && arch.X.lastId === 'c', 'after deleting a session, exactly the not-yet-backed-up messages remain to do');
arch = { X: { seq: 2, lastArchivedIdx: 1, lastId: 'b' } }; removal('X', M('abc'), (m) => 'ab'.includes(m.id));
ok(start(arch.X, M('c')) === 0, 'also when everything backed up was deleted');
ok(!/m\.time\b|m\.isSent/.test(ar) && /sent:\s+m\.direction === 'sent'/.test(ar), 'backups record the real time and direction of each message');

console.log(`\n${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
