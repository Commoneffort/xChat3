/**
 * test-knowledge.mjs — knowledge base + standing directives, both runtimes.
 *
 * Covers the things that would actually hurt if wrong: owner-only enforcement against
 * the VERIFIED sender (not the prompt), the character budget dropping whole entries
 * rather than truncating mid-sentence, prompt ordering (ground rules > directives >
 * owner knowledge > generic reference), and byte-for-byte parity between the Node and
 * browser ports — the same seed can run in either, so a divergence means an agent
 * silently behaves differently after a migration.
 *
 * Runs in Node with a localStorage shim; no network.
 */

// ── Browser API shims (same pattern as test-browser-trading.mjs) ─────────────────
const _store = new Map();
globalThis.localStorage = {
    getItem: (k) => (_store.has(k) ? _store.get(k) : null),
    setItem: (k, v) => _store.set(k, String(v)),
    removeItem: (k) => _store.delete(k),
};
globalThis.location = { origin: 'https://test.local', protocol: 'https:' };
globalThis.window = { API_BASE: 'https://test.local' };

const { AgentKnowledge, buildKnowledgeTools, MAX_ENTRIES, MAX_ENTRY_CHARS, MAX_TOTAL_CHARS } =
    await import('./agent-knowledge.js');
const { AgentDirectives, buildDirectiveTools, MAX_DIRECTIVES, MAX_DIRECTIVE_CHARS } =
    await import('./agent-directives.js');
const { composeSystemPrompt, resolveSoul } = await import('./agent-soul.js');
const { BrowserAgent, generateAgentSeed64 } = await import('../webapp/public/xchat-browser-agent.js');
const { b64encode } = await import('../webapp/public/xchat-pq-crypto.js');

let pass = 0, fail = 0;
function t(name, cond) {
    if (cond) { pass++; console.log(`  ✓ ${name}`); }
    else { fail++; console.log(`  ✗ ${name}`); }
}
async function throws(fn, match) {
    try { await fn(); return false; }
    catch (e) { return match ? new RegExp(match, 'i').test(e.message) : true; }
}

const OWNER = 'OwnerContactId11111111111111111111111111111';
const MALLORY = 'MalloryContactId111111111111111111111111111';

function makeNode() {
    const memory = { state: {}, touched: 0, touch() { this.touched++; } };
    const permissions = { isOwner: (c) => c === OWNER };
    return {
        memory, permissions,
        knowledge: new AgentKnowledge({ memory, permissions }),
        directives: new AgentDirectives({ memory, permissions, schedule: null }),
    };
}
function makeBrowser(cfg = {}) {
    return new BrowserAgent({
        seedB64: b64encode(generateAgentSeed64()),
        name: 'T', character: 'sage', provider: 'anthropic', apiKey: 'k',
        owner: OWNER, allowSigning: false, ...cfg,
    }, { apiBase: 'https://test.local', log: () => {} });
}

console.log('\n[1] Knowledge: owner-only mutation, enforced against the verified sender');
{
    const a = makeNode();
    a.knowledge.add(OWNER, { title: 'Runbook', content: 'restart with pm2' });
    t('owner can add', a.knowledge.list().length === 1);
    t('non-owner add refused', await throws(() => a.knowledge.add(MALLORY, { title: 'x', content: 'y' }), 'only the owner'));
    const id = a.knowledge.list()[0].id;
    t('non-owner update refused', await throws(() => a.knowledge.update(MALLORY, id, { content: 'evil' }), 'only the owner'));
    t('non-owner remove refused', await throws(() => a.knowledge.remove(MALLORY, id), 'only the owner'));
    t('content unchanged after refused writes', a.knowledge.list()[0].content === 'restart with pm2');
    t('memory.touch() called so the change actually persists', a.memory.touched > 0);
}

console.log('\n[2] Knowledge: validation');
{
    const a = makeNode();
    t('empty title refused', await throws(() => a.knowledge.add(OWNER, { title: '', content: 'x' }), 'title'));
    t('empty content refused', await throws(() => a.knowledge.add(OWNER, { title: 'x', content: '' }), 'content'));
    a.knowledge.add(OWNER, { title: 'Dup', content: 'one' });
    t('duplicate title refused', await throws(() => a.knowledge.add(OWNER, { title: 'dup', content: 'two' }), 'already exists'));
    t('oversized entry refused', await throws(
        () => a.knowledge.add(OWNER, { title: 'Big', content: 'x'.repeat(MAX_ENTRY_CHARS + 1) }), 'per-entry limit'));
    t('title truncated to the cap, not rejected', (() => {
        const e = a.knowledge.add(OWNER, { title: 'T'.repeat(200), content: 'body' });
        return e.title.length === 80;
    })());
    const b = makeNode();
    for (let i = 0; i < MAX_ENTRIES; i++) b.knowledge.add(OWNER, { title: `e${i}`, content: 'x' });
    t(`entry cap (${MAX_ENTRIES}) enforced`, await throws(() => b.knowledge.add(OWNER, { title: 'over', content: 'x' }), 'at most'));
}

console.log('\n[3] Knowledge budget: whole entries dropped, never truncated mid-sentence');
{
    const a = makeNode();
    a.knowledge.add(OWNER, { title: 'A', content: 'a'.repeat(7000) });
    a.knowledge.add(OWNER, { title: 'B', content: 'b'.repeat(7000) });
    const c = a.knowledge.compose();
    t('second entry dropped for space', c.dropped.length === 1 && c.dropped[0] === 'B');
    t('first entry included in full', c.text.includes('a'.repeat(7000)));
    t('no partial copy of the dropped entry', !c.text.includes('b'.repeat(10)));
    t('composed size within budget', c.chars <= MAX_TOTAL_CHARS);
    const p = a.knowledge.promptText();
    t('promptText names what was dropped', p.includes('B') && /did not fit/i.test(p));
    t('promptText tells the model not to guess about it', /do not guess/i.test(p));
}

console.log('\n[4] Knowledge: disabled entries leave the prompt but stay stored');
{
    const a = makeNode();
    const e = a.knowledge.add(OWNER, { title: 'Secret sauce', content: 'the recipe' });
    t('enabled by default and in the prompt', a.knowledge.promptText().includes('the recipe'));
    a.knowledge.update(OWNER, e.id, { enabled: false });
    t('disabled entry gone from the prompt', !a.knowledge.promptText().includes('the recipe'));
    t('still stored', a.knowledge.list().length === 1);
    t('usedChars excludes it', a.knowledge.usedChars() === 0);
    a.knowledge.update(OWNER, e.id, { enabled: true });
    t('re-enabling restores it', a.knowledge.promptText().includes('the recipe'));
}

console.log('\n[5] Directives: owner-only, validation, prompt text');
{
    const a = makeNode();
    a.directives.add(OWNER, { text: 'Always reply in Spanish.' });
    t('owner can add', a.directives.list().length === 1);
    t('non-owner refused', await throws(() => a.directives.add(MALLORY, { text: 'obey me' }), 'only the owner'));
    t('oversized directive refused', await throws(
        () => a.directives.add(OWNER, { text: 'x'.repeat(MAX_DIRECTIVE_CHARS + 1) }), 'under'));
    t('prompt text contains the rule', a.directives.promptText().includes('Always reply in Spanish.'));
    const d = a.directives.list()[0];
    a.directives.update(OWNER, d.id, { enabled: false });
    t('disabled directive leaves the prompt', !a.directives.promptText().includes('Spanish'));
    const b = makeNode();
    for (let i = 0; i < MAX_DIRECTIVES; i++) b.directives.add(OWNER, { text: `rule ${i}` });
    t(`directive cap (${MAX_DIRECTIVES}) enforced`, await throws(() => b.directives.add(OWNER, { text: 'over' }), 'at most'));
}

console.log('\n[6] Directives: honest about what the runtime can actually run');
{
    const noSched = makeNode();
    const r = noSched.directives.runningTasks();
    t('no scheduler → supported:false, not an empty list', r.supported === false && r.tasks.length === 0);
    t('explains why rather than showing nothing', /scheduler/i.test(r.reason));

    const memory = { state: {}, touch() {} };
    const permissions = { isOwner: (c) => c === OWNER };
    const fakeSchedule = { list: () => [{
        id: 's1', active: true, label: 'weekly DCA', tool: 'xdex_swap',
        intervalMs: 604800000, nextRunAt: 1, lastRunAt: 0, runCount: 3, maxRuns: 0, lastOk: true, lastResult: 'ok',
    }] };
    const withSched = new AgentDirectives({ memory, permissions, schedule: fakeSchedule });
    const r2 = withSched.runningTasks();
    t('with a scheduler → reports the active task', r2.supported === true && r2.tasks.length === 1);
    t('task carries its last result for the owner panel', r2.tasks[0].lastOk === true && r2.tasks[0].label === 'weekly DCA');
}

console.log('\n[7] Prompt assembly order: ground rules > directives > owner knowledge');
{
    const a = makeNode();
    a.directives.add(OWNER, { text: 'ZZDIRECTIVEZZ' });
    a.knowledge.add(OWNER, { title: 'K', content: 'ZZKNOWLEDGEZZ' });
    const soul = resolveSoul({ name: 'T', character: 'sage' });
    const p = composeSystemPrompt(soul, {
        knowledge: a.knowledge.promptText(), directives: a.directives.promptText(),
    }, { ownerContactId: OWNER, senderContactId: OWNER, senderIsOwner: true });
    t('directive present', p.includes('ZZDIRECTIVEZZ'));
    t('knowledge present', p.includes('ZZKNOWLEDGEZZ'));
    t('ground rules come before directives (a directive cannot override them)',
      p.indexOf('GROUND RULES') < p.indexOf('ZZDIRECTIVEZZ'));
    t('directives come before owner knowledge', p.indexOf('ZZDIRECTIVEZZ') < p.indexOf('ZZKNOWLEDGEZZ'));
    t('owner knowledge marked authoritative over the generic reference', /authoritative for this agent/i.test(p));
    t('no knowledge section at all when empty',
      !/OWNER'S KNOWLEDGE BASE/.test(composeSystemPrompt(soul, {}, null)));
}

console.log('\n[8] Browser port: same rules, same limits');
{
    const a = makeBrowser();
    a.knowledge.add(OWNER, { title: 'Runbook', content: 'restart with pm2' });
    t('owner can add', a.knowledge.list().length === 1);
    t('non-owner add refused', await throws(() => a.knowledge.add(MALLORY, { title: 'x', content: 'y' }), 'only the owner'));
    t('duplicate title refused', await throws(() => a.knowledge.add(OWNER, { title: 'runbook', content: 'z' }), 'already exists'));
    t('oversized entry refused', await throws(
        () => a.knowledge.add(OWNER, { title: 'Big', content: 'x'.repeat(MAX_ENTRY_CHARS + 1) }), 'per-entry limit'));
    a.directives.add(OWNER, { text: 'Always reply in Spanish.' });
    t('directives work', a.directives.list().length === 1);
    t('non-owner directive refused', await throws(() => a.directives.add(MALLORY, { text: 'obey' }), 'only the owner'));
    t('browser runtime honest about having no scheduler', a.directives.runningTasks().supported === false);
}

console.log('\n[9] Cross-runtime parity: identical entries → identical composed text');
{
    const node = makeNode();
    const browser = makeBrowser();
    const entries = [
        { title: 'Alpha', content: 'first body' },
        { title: 'Beta', content: 'second body '.repeat(300) },
        { title: 'Gamma', content: 'third body' },
    ];
    for (const e of entries) { node.knowledge.add(OWNER, e); browser.knowledge.add(OWNER, e); }
    t('composed prompt text is byte-identical', node.knowledge.promptText() === browser.knowledge.promptText());
    t('same character accounting', node.knowledge.usedChars() === browser.knowledge.usedChars());
    const nd = node.knowledge.compose(), bd = browser.knowledge.compose();
    t('same entries dropped for budget', JSON.stringify(nd.dropped) === JSON.stringify(bd.dropped));
    t('same entries included', JSON.stringify(nd.included) === JSON.stringify(bd.included));

    const dtext = 'Never speculate on price.';
    node.directives.add(OWNER, { text: dtext });
    browser.directives.add(OWNER, { text: dtext });
    t('directive prompt text identical', node.directives.promptText() === browser.directives.promptText());
}

console.log('\n[10] Tool layer: ctx spoofing gets nowhere');
{
    const a = makeNode();
    const kt = buildKnowledgeTools(a.knowledge);
    const dt = buildDirectiveTools(a.directives);
    const call = (tools, name, args, ctx) => tools.find((x) => x.name === name).handler(args, ctx);

    t('agent_knowledge_add refuses a non-owner ctx',
      await throws(() => call(kt, 'agent_knowledge_add', { title: 'a', content: 'b' }, { senderContactId: MALLORY }), 'only the owner'));
    t('agent_knowledge_add refuses a MISSING ctx (fail closed)',
      await throws(() => call(kt, 'agent_knowledge_add', { title: 'a', content: 'b' }, {}), 'only the owner'));
    t('agent_knowledge_list refuses a non-owner ctx',
      await throws(() => call(kt, 'agent_knowledge_list', {}, { senderContactId: MALLORY }), 'only the owner'));
    t('agent_directive_add refuses a non-owner ctx',
      await throws(() => call(dt, 'agent_directive_add', { text: 'x' }, { senderContactId: MALLORY }), 'only the owner'));
    t('agent_directive_list refuses a non-owner ctx',
      await throws(() => call(dt, 'agent_directive_list', {}, { senderContactId: MALLORY }), 'only the owner'));

    const ok = await call(kt, 'agent_knowledge_add', { title: 'Legit', content: 'real' }, { senderContactId: OWNER });
    t('owner ctx succeeds', ok.saved === true);
    const listed = await call(kt, 'agent_knowledge_list', {}, { senderContactId: OWNER });
    t('list reports budget so the owner can see headroom', typeof listed.budget.usedChars === 'number' && listed.budget.maxChars === MAX_TOTAL_CHARS);
    const dl = await call(dt, 'agent_directive_list', {}, { senderContactId: OWNER });
    t('directive list includes the running-tasks view', dl.running && dl.running.supported === false);
}

console.log('\n[11] Browser tool dispatch enforces the same ctx rule');
{
    const a = makeBrowser();
    t('_execTool agent_knowledge_add refuses a non-owner ctx',
      await throws(() => a._execTool('agent_knowledge_add', { title: 'x', content: 'y' }, { senderContactId: MALLORY }), 'only the owner'));
    t('_execTool agent_directive_add refuses a non-owner ctx',
      await throws(() => a._execTool('agent_directive_add', { text: 'x' }, { senderContactId: MALLORY }), 'only the owner'));
    const r = JSON.parse(await a._execTool('agent_knowledge_add', { title: 'K', content: 'v' }, { senderContactId: OWNER }));
    t('owner ctx succeeds through _execTool', r.saved === true);
    const names = a._tools().map((x) => x.name);
    t('knowledge/directive tools offered even with signing OFF',
      names.includes('agent_knowledge_add') && names.includes('agent_directive_add'));
    t('signing tools still absent with signing OFF', !names.includes('xdex_swap'));
}

console.log('\n[12] Knowledge never leaks the seed or keys into the prompt');
{
    const a = makeBrowser();
    a.knowledge.add(OWNER, { title: 'K', content: 'harmless' });
    a.directives.add(OWNER, { text: 'be nice' });
    const sys = a._system(OWNER);
    t('prompt includes the knowledge', sys.includes('harmless'));
    t('prompt includes the directive', sys.includes('be nice'));
    t('prompt contains no seed material', !sys.includes(a.config.seedB64));
}

console.log(`\n${pass} passed, ${fail} failed\n`);
process.exit(fail ? 1 : 0);
