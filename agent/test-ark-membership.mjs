/**
 * test-ark-membership.mjs — only members can speak in, or change, an Ark.
 *
 * A signature proves who sent a message, not that they belong to the Ark it names. Anyone
 * who learns a groupId (every current and former member has it) could otherwise:
 *   - send a "roster refresh" invite naming themselves, and receive the Ark's fan-out;
 *   - post into the Ark, or have an agent answer them there;
 *   - invite an owner-only agent into a fake Ark of their own, past its DM gate and billing.
 * Browser agent is exercised directly; the web client, Node agent and kchat by source. No network.
 */
import { readFileSync } from 'node:fs';

const _store = new Map();
globalThis.localStorage = { getItem: (k) => (_store.has(k) ? _store.get(k) : null), setItem: (k, v) => _store.set(k, String(v)), removeItem: (k) => _store.delete(k) };
globalThis.location = { origin: 'https://kryptark.com', protocol: 'https:' };
globalThis.window = { API_BASE: 'https://test.local' };

const { BrowserAgent, generateAgentSeed64 } = await import('../webapp/public/xchat-browser-agent.js');
const { b64encode } = await import('../webapp/public/xchat-pq-crypto.js');

let pass = 0, fail = 0;
const t = (name, cond) => { if (cond) { pass++; console.log(`  ✓ ${name}`); } else { fail++; console.log(`  ✗ ${name}`); } };
const OWNER = 'Qwner111111111111111111111111111111111111111';   // valid base58: no 0 O I l
const BOB = 'Bob11111111111111111111111111111111111111111';
const EVE = 'Eve11111111111111111111111111111111111111111';
const G = 'Group1111111111111111111111111111111111111111';
const invite = (members, extra = {}) => '__GROUP_INVITE__:' + JSON.stringify({ groupId: G, name: 'Team', members, ...extra });
const change = (member, removed) => (removed ? '__GROUP_MEMBER_REMOVED__:' : '__GROUP_MEMBER_ADDED__:') + JSON.stringify({ groupId: G, memberContactId: member });

const mk = (cfg = {}) => {
    const a = new BrowserAgent({ seedB64: b64encode(generateAgentSeed64()), name: 'Sage', character: 'sage', provider: 'ollama', owner: OWNER, ...cfg },
        { apiBase: 'https://test.local', log: () => {} });
    a._saveMemory = () => {};
    a._mem.groups = {};
    return a;
};

console.log('\n[1] Browser agent: joining');
{
    const a = mk();
    a._joinGroup(invite([a.contactId, EVE], { createdBy: EVE }), EVE);
    t('a stranger cannot pull an owner-only agent into their own Ark', !a._mem.groups[G]);
    a._joinGroup(invite([a.contactId, BOB]), OWNER);
    t('the owner can add it', !!a._mem.groups[G]);
    const b = mk();
    b._joinGroup(invite([b.contactId, EVE, OWNER], { createdBy: EVE }), EVE);
    t('listing the owner in a fake Ark does NOT let a stranger add it (the inviter writes the list)', !b._mem.groups[G]);
    const c = mk({ allowPublicDms: true });
    c._joinGroup(invite([c.contactId, EVE]), EVE);
    t('a public agent joins any Ark', !!c._mem.groups[G]);
    const pb = mk({ allowPublicDms: true, billing: { pricePerMessageXnt: '0.01', freeMessagesPerDay: 1 } });
    pb._joinGroup(invite([pb.contactId, EVE]), EVE);
    t('a public agent that charges does not (Ark messages are never billed)', !pb._mem.groups[G]);
    const d = mk();
    d._joinGroup(invite([BOB, OWNER]), OWNER);
    t('an invite that does not name the agent is ignored', !d._mem.groups[G]);
}

console.log('\n[2] Browser agent: roster changes');
{
    const a = mk();
    a._joinGroup(invite([a.contactId, OWNER, BOB], { createdBy: OWNER }), OWNER);
    a._joinGroup(invite([a.contactId, EVE], { createdBy: EVE }), EVE);
    t('a non-member cannot replace the roster', a._mem.groups[G].members.join() === [a.contactId, OWNER, BOB].join() && a._mem.groups[G].createdBy === OWNER);
    a._joinGroup(invite([a.contactId, BOB, EVE]), BOB);
    t('a member can add, but not evict', ['OWNER', 'BOB', 'EVE'].every((k) => a._mem.groups[G].members.includes({ OWNER, BOB, EVE }[k])));
    a._joinGroup(invite([a.contactId, OWNER]), OWNER);
    t('the creator can replace it', a._mem.groups[G].members.join() === [a.contactId, OWNER].join());
    a._memberChange(change(EVE, false), false, EVE);
    t('a non-member cannot add themselves', !a._mem.groups[G].members.includes(EVE));
    a._mem.groups[G].members.push(BOB);
    a._memberChange(change(OWNER, true), true, BOB);
    t('a member cannot remove someone else', a._mem.groups[G].members.includes(OWNER));
    a._memberChange(change(BOB, true), true, BOB);
    t('a member can remove themselves', !a._mem.groups[G].members.includes(BOB));
}

console.log('\n[3] Browser agent: messages and the pre-invite buffer');
{
    const a = mk();
    let calls = 0;
    a._callLLM = async () => { calls++; return 'hi'; };
    a._reply = async () => {};
    a._shouldRespond = () => true;
    a._pendingGroupMsgs.set(G, [{ from: EVE, content: 'from a stranger', timestamp: 1 }]);
    a._joinGroup(invite([a.contactId, OWNER, BOB]), OWNER);
    await new Promise((r) => setTimeout(r, 20));
    t('buffered messages from non-members are dropped, and get no reply', calls === 0);
    a._pendingGroupMsgs.set(G, [{ from: BOB, content: 'from a member', timestamp: 2 }]);
    await a._flushPendingGroupMsgs(G);
    t('buffered messages from members still get answered', calls === 1);
    const src = readFileSync(new URL('../webapp/public/xchat-browser-agent.js', import.meta.url), 'utf8');
    t('live Ark messages from non-members are ignored', /if \(isGroup && !_isArkMember\(this\._mem\.groups\[_safeMapKey\(p\.groupId\)\], from\)\)/.test(src));
}

console.log('\n[4] Web client');
{
    const x = readFileSync(new URL('../webapp/public/xchat.js', import.meta.url), 'utf8');
    const fn = x.slice(x.indexOf('function _isArkMember'), x.indexOf('window.acceptGroupInvite'));
    const isMember = new Function(fn + '; return _isArkMember;')();
    t('member check counts members and the creator, nobody else',
        isMember({ members: [BOB], createdBy: OWNER }, BOB) && isMember({ members: [BOB], createdBy: OWNER }, OWNER) && !isMember({ members: [BOB], createdBy: OWNER }, EVE) && !isMember(null, BOB));
    const refresh = x.slice(x.indexOf("if (existing?.type === 'group') {"), x.indexOf('// New invite — hold for explicit'));
    t('roster refresh requires a member', refresh.includes('if (!_isArkMember(existing, senderContactId))'));
    t('only the creator replaces it; others only add', /isCreator \? myMembers : \[\.\.\.new Set/.test(refresh));
    t('createdBy is never re-assigned', refresh.includes('existing.createdBy = existing.createdBy || invite.createdBy'));
    t('Ark messages from non-members are dropped', /if \(!_isArkMember\(group, senderContactId\) && !content\.startsWith\('__GROUP_INVITE__:'\)\)/.test(x));
    t('buffered messages are filtered on accept', x.includes('if (!_isArkMember(group, bm.senderContactId || bm.from)) continue;'));
}

console.log('\n[5] Node agent');
{
    const n = readFileSync(new URL('./xchat-agent.js', import.meta.url), 'utf8');
    const inv = n.slice(n.indexOf('function handleGroupInvite'), n.indexOf('async function flushPendingGroupMsgs'));
    t('roster refresh requires a member', inv.includes('if (!isArkMember(existing, fromContactId))'));
    t('Node: new Arks only on the owner\'s own invite (unless public with no billing)', inv.includes('const open = cfg.allowPublicDms && !billing;') && inv.includes("cfg.owner && fromContactId === cfg.owner)") && !inv.includes('members.includes(cfg.owner)'));
    t('member changes check the sender', /handleMemberChange\(content, (false|true), senderContactId\)/.test(n) && n.includes('if (!isArkMember(g, fromContactId)) return;'));
    t('live Ark messages from non-members are ignored', n.includes('if (isGroup && !isArkMember(memory.getGroup(payload.groupId), senderContactId))'));
    t('buffer flush keeps only members', n.includes('buf.filter((m) => isArkMember(g, m.from))'));
}

console.log('\n[6] kchat');
{
    const k = readFileSync(new URL('./kchat.mjs', import.meta.url), 'utf8');
    t('Ark messages need a joined Ark and a member', k.includes("if (!ark || ark.status !== 'joined' || !ark.members.includes(from)) return null;"));
    t('roster refresh of a joined Ark requires a member', k.includes('if (!existing.members.includes(from) && existing.createdBy !== from) return null;'));
    t('names cannot carry brackets that imitate [OWNER]', /c\.name = content\.slice\(9, 69\)\.replace\(\/\[[^\]]*\(\)\[\\\]/.test(k));
    const bundle = readFileSync(new URL('../webapp/public/kchat.mjs', import.meta.url), 'utf8');
    t('bundle is rebuilt with it', /ark\.status !== ["']joined["']/.test(bundle));
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
