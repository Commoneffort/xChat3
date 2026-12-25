/**
 * test-agent-badge.mjs — agents say they are agents (__AGENT__:1, signed + E2E like any
 * message) wherever they send their name, and the web app turns that into a robot badge
 * without ever showing the marker as a chat bubble. Also checks the local-model setup
 * card's OS-specific commands. No network.
 */
import { readFileSync } from 'node:fs';

const _store = new Map();
globalThis.localStorage = { getItem: (k) => (_store.has(k) ? _store.get(k) : null), setItem: (k, v) => _store.set(k, String(v)), removeItem: (k) => _store.delete(k) };
globalThis.location = { origin: 'https://kryptark.com', protocol: 'https:' };
globalThis.window = { API_BASE: 'https://test.local' };

const { BrowserAgent, generateAgentSeed64, AGENT_MARKER, explainLlmError } = await import('../webapp/public/xchat-browser-agent.js');
const { b64encode } = await import('../webapp/public/xchat-pq-crypto.js');

let pass = 0, fail = 0;
const t = (name, cond) => { if (cond) { pass++; console.log(`  ✓ ${name}`); } else { fail++; console.log(`  ✗ ${name}`); } };
const OWNER = 'OwnerContactId11111111111111111111111111111';
const BOB = 'BobContactId1111111111111111111111111111111';
const CAROL = 'CarolContactId111111111111111111111111111111';

console.log('\n[1] Browser agent sends the marker next to its name');
{
    const a = new BrowserAgent({ seedB64: b64encode(generateAgentSeed64()), name: 'Sage', character: 'sage', provider: 'ollama', owner: OWNER },
        { apiBase: 'https://test.local', log: () => {} });
    const sent = [];
    a._sendTo = async (to, content, groupId) => { sent.push({ to, content, groupId }); };
    await a._introduceTo(BOB);
    t('1:1 intro sends __NAME__ then __AGENT__', sent.map((s) => s.content).join('|') === '__NAME__:Sage|__AGENT__:1' && AGENT_MARKER === '__AGENT__:1');
    sent.length = 0;
    a._mem.groups = { g1: { members: [a.contactId, BOB, CAROL] } };
    await a._introduceTo('group:g1');
    t('Ark intro: every member gets the marker, with the groupId', sent.filter((s) => s.content === AGENT_MARKER && s.groupId === 'g1').map((s) => s.to).sort().join() === [BOB, CAROL].sort().join());
    t('Ark intro never sends to itself', !sent.some((s) => s.to === a.contactId));
    sent.length = 0;
    a._mem.conversations = { [BOB]: {} };
    await a.sendProfileUpdate();
    t('profile broadcast includes the marker for owner and contacts',
        [OWNER, BOB].every((c) => sent.some((s) => s.to === c && s.content === AGENT_MARKER)));
}

console.log('\n[2] Node agent and kchat send it too, and ignore it when received');
{
    const node = readFileSync(new URL('./xchat-agent.js', import.meta.url), 'utf8');
    const prof = node.slice(node.indexOf('async function sendProfileTo'), node.indexOf('async function broadcastProfile'));
    t('Node agent: sendProfileTo sends __AGENT__:1', prof.includes("'__AGENT__:1'"));
    t('Node agent: incoming __ markers never reach the model', /if \(content\.startsWith\('__'\)\) return;/.test(node));
    const k = readFileSync(new URL('./kchat.mjs', import.meta.url), 'utf8');
    const intro = k.slice(k.indexOf('async function introduce'), k.indexOf('async function resolveTarget'));
    t('kchat: introduce sends __AGENT__:1', intro.includes("'__AGENT__:1'"));
    t('kchat: received marker is consumed, not shown', /startsWith\('__AGENT__:'\)\) \{ c\.agent = true; return null; \}/.test(k));
    const bundle = readFileSync(new URL('../webapp/public/kchat.mjs', import.meta.url), 'utf8');
    t('kchat bundle is rebuilt with it', /["']__AGENT__:1["']/.test(bundle));
}

console.log('\n[3] Web app: marker → badge, never a bubble');
{
    const x = readFileSync(new URL('../webapp/public/xchat.js', import.meta.url), 'utf8');
    const i = x.indexOf("if (content.startsWith('__AGENT__:')) {");
    t('processIncomingMessage consumes __AGENT__: and returns null', i > 0 && /setKnownAgent\(senderContactId\)[\s\S]{0,600}return null;/.test(x.slice(i, i + 800)));
    t('…and only after the signature check (handled beside __NAME__)', i > x.indexOf("if (content.startsWith('__NAME__:')) {"));
    t('buffered Ark messages handle it', x.includes("if (c.startsWith('__AGENT__:')) { setKnownAgent(bm.from || bm.senderContactId); continue; }"));
    t('sidebar avatar has no second (corner) robot badge', !x.includes('class="agent-badge"'));
    t('sidebar name shows the badge', x.includes('${displayName}${isGroup ? \'\' : agentNameBadgeHtml(address, isMyAgent)}'));
    t('Ark sender label shows the badge', x.includes('${senderName}${agentNameBadgeHtml(msg.senderContactId)}'));
    t('known agents are loaded at every login path', (x.match(/loadKnownNames\(\); loadKnownAgents\(\);/g) || []).length === 4);
    t('the relay is not involved (no /api/agents lookup for badges)', !/agentNameBadgeHtml[\s\S]{0,400}\/api\/agents/.test(x));
}

console.log('\n[4] Local-model error text matches the OS');
{
    const setOs = (ua) => Object.defineProperty(globalThis, 'navigator', { value: { userAgent: ua, platform: '' }, configurable: true });
    setOs('Mozilla/5.0 (X11; Linux x86_64)');
    const lin = explainLlmError('ollama', 0);
    t('Linux: systemd override, not "ollama serve"', lin.includes('systemctl restart ollama') && lin.includes('OLLAMA_ORIGINS=https://kryptark.com') && !lin.includes('ollama serve'));
    setOs('Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0)');
    t('macOS: launchctl setenv', explainLlmError('ollama', 0).includes('launchctl setenv OLLAMA_ORIGINS'));
    setOs('Mozilla/5.0 (Windows NT 10.0; Win64; x64)');
    t('Windows: setx', explainLlmError('ollama', 0).includes('setx OLLAMA_ORIGINS'));
    t('every local error points to the setup card', ['ollama', 'lmstudio', 'llamacpp'].every((p) => explainLlmError(p, 0).includes('Manage → Settings')));
    t('LM Studio: CORS flag', explainLlmError('lmstudio', 0).includes('lms server start --cors'));
}

console.log('\n[5] Members added to an Ark later get the introduction too');
{
    const node = readFileSync(new URL('./xchat-agent.js', import.meta.url), 'utf8');
    const br = readFileSync(new URL('../webapp/public/xchat-browser-agent.js', import.meta.url), 'utf8');
    const body = (src, sig) => { const i = src.indexOf(sig); let d = 0; for (let k = src.indexOf('{', i); k < src.length; k++) { if (src[k] === '{') d++; else if (src[k] === '}' && !--d) return src.slice(i, k + 1); } return ''; };
    t('Node: __GROUP_MEMBER_ADDED__ introduces us to the new member', /if \(isNew\) introduceToArkMembers\(info\.groupId, \[info\.memberContactId\]\)/.test(body(node, 'function handleMemberChange(')));
    t('Node: a roster refresh introduces us to whoever it added', /introduceToArkMembers\(invite\.groupId, added\)/.test(body(node, 'function handleGroupInvite(')));
    t('Node: the introduction includes the agent marker', /__AGENT__:1/.test(body(node, 'async function sendProfileTo(')));
    t('browser: member added → introduced', /this\._introduceToArkMembers\(info\.groupId, \[info\.memberContactId\]\)/.test(body(br, '    _memberChange(content')));
    t('browser: roster refresh → introduced', /this\._introduceToArkMembers\(inv\.groupId, added\)/.test(body(br, '    _joinGroup(content, from)')));
    t('browser: the introduction includes the agent marker', /AGENT_MARKER/.test(body(br, '    _profileMessages()')));
}

console.log(`\n${pass}/${pass + fail} checks passed`);
process.exit(fail ? 1 : 0);
