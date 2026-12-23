// Replay bounds on incoming messages, in all four runtimes. A relay keeps every envelope it
// carries; the seen-`mid` record stops a replay only while it holds the id, and the agents
// used to keep it in memory only — a restart let a relay replay the owner's past week of
// instructions (spends included). Checks: mid required, signed timestamp within 8 days back /
// 1 day ahead, guard placed before anything acts on the message, agents persist seen ids.
import fs from 'node:fs';
let pass = 0, fail = 0;
const ok = (c, m) => { c ? pass++ : fail++; console.log((c ? '  ✓ ' : '  ✗ ') + m); };
const src = (p) => fs.readFileSync(new URL(p, import.meta.url), 'utf8');
const body = (s, sig) => {
    const i = s.indexOf(sig); if (i < 0) return '';
    let d = 0, j = s.indexOf('{\n', i);
    for (let k = j; k < s.length; k++) { if (s[k] === '{') d++; else if (s[k] === '}' && --d === 0) return s.slice(i, k + 1); }
    return '';
};
const before = (b, guard, later) => b.indexOf(guard) > 0 && b.indexOf(guard) < b.indexOf(later);

console.log('\n[1] web client');
const web = body(src('../webapp/public/xchat.js'), 'async function processIncomingMessage(');
ok(/typeof payload\.mid !== 'string' \|\| !payload\.mid/.test(web), 'mid is required');
ok(/_sentAt < Date\.now\(\) - 8 \* 86400_000 \|\| _sentAt > Date\.now\(\) \+ 86400_000/.test(web), '8-day / 1-day window on the signed timestamp');
for (const later of ['__GROUP_INVITE__', '__EDIT__', '__GROUP_MEMBER_REMOVED__'])
    ok(before(web, '_sentAt < Date.now()', later), `  …checked before ${later} is handled`);

console.log('\n[2] Node agent');
const na = src('./xchat-agent.js');
const hp = body(na, 'async function handlePqMessage(');
ok(/typeof payload\.mid !== 'string'/.test(hp) && /sentAt < Date\.now\(\) - MSG_MAX_AGE_MS/.test(hp), 'mid required + window');
ok(before(hp, 'rememberMid(payload.mid', 'respondInConversation(') || before(hp, 'rememberMid(payload.mid', 'llm.'), 'seen id recorded before the LLM/tools run');
ok(!/const seenMids = new Set\(\)/.test(na), 'no in-memory-only seen set');
// Execute the real functions against a fake memory, then "restart" by rebuilding them on the same state.
const lift = (name) => body(na, `function ${name}(`);
const mk = (state) => {
    let saves = 0;
    const memory = { state, touch() {}, saveLocal() { saves++; } };
    const fns = new Function('memory', 'log', `const MSG_MAX_AGE_MS = 8*24*3600_000; const SEEN_MIDS_CAP = 20000;\n${lift('seenMid')}\n${lift('rememberMid')}\nreturn { seenMid, rememberMid };`)(memory, () => {});
    return { ...fns, saves: () => saves };
};
const state = {};
let a = mk(state);
ok(!a.seenMid('m1'), 'unseen id is new');
a.rememberMid('m1', Date.now());
ok(a.seenMid('m1') && a.saves() === 1, 'recorded and saved to disk immediately');
a = mk(JSON.parse(JSON.stringify(state)));   // restart: memory reloaded from its saved state
ok(a.seenMid('m1'), 'still known after a restart → replay refused');
const big = { seenMids: {} };
for (let i = 0; i < 20005; i++) big.seenMids['x' + i] = Date.now() - (i < 10 ? 9 * 86400_000 : 0);
a = mk(big); a.rememberMid('new', Date.now());
ok(!big.seenMids.x0 && Object.keys(big.seenMids).length <= 20000 && big.seenMids.new, 'pruned by age, then capped');

console.log('\n[3] browser agent');
const ba = src('../webapp/public/xchat-browser-agent.js');
const bh = ba.slice(ba.indexOf("if (typeof p.mid !== 'string'"), ba.indexOf('const keys = await this._keysFor(from);'));
ok(bh.includes("this._mem.seenMids") && bh.includes('this._saveMemory()'), 'seen ids live in encrypted memory and are saved before acting');
ok(/sentAt < Date\.now\(\) - 8 \* 86400_000/.test(bh), 'window applied');

console.log('\n[4] kchat');
const kc = src('./kchat.mjs');
const kb = kc.slice(kc.indexOf('sendAck(msg.from, msg.id); // authentic'), kc.indexOf("return withState((s) => {\n        if (p.mid)"));
ok(/typeof p\.mid !== 'string'/.test(kb) && /sentAt < Date\.now\(\) - 8 \* 86400_000/.test(kb), 'mid required + window, before billing commands');
ok(fs.readFileSync(new URL('../webapp/public/kchat.mjs', import.meta.url), 'utf8').includes('timestamp outside the replay window'), 'shipped bundle contains it');
console.log(`\n${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
