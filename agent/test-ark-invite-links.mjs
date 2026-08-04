/**
 * test-ark-invite-links.mjs — Ark invite links, and the privacy properties that justify
 * their shape.
 *
 * An Ark invite carries the FULL member roster (pairwise fan-out needs every member's
 * contactId), so a link that admitted its holder would hand the membership list to anyone
 * who found it. The link is therefore a capability to REQUEST, never to join: it carries an
 * opaque token plus the creator's already-public contactId, and approval is creator-only.
 *
 * These checks lift the real functions out of xchat.js rather than testing a copy.
 * No network, no browser.
 */
import { readFileSync } from 'fs';

const src = readFileSync(new URL('../webapp/public/xchat.js', import.meta.url), 'utf8');

let pass = 0, fail = 0;
const t = (n, c, extra = '') => { c ? (pass++, console.log('  ✓', n, extra)) : (fail++, console.log('  ✗', n, extra)); };

// Find the BODY brace, not the first '{' after the name — a destructured default
// parameter like ({ maxUses = 0 } = {}) puts a brace inside the parameter list, and
// counting from there terminates the slice mid-signature.
function bodyStart(from) {
    const open = src.indexOf('(', from);
    let d = 0;
    for (let k = open; k < src.length; k++) {
        if (src[k] === '(') d++;
        else if (src[k] === ')' && --d === 0) return src.indexOf('{', k);
    }
    throw new Error('unbalanced parameter list');
}
function sliceBody(i) {
    const j = bodyStart(i);
    let d = 0;
    for (let k = j; k < src.length; k++) {
        if (src[k] === '{') d++;
        else if (src[k] === '}' && --d === 0) return src.slice(i, k + 1);
    }
    throw new Error('unbalanced body');
}
function cut(name, kind = 'function') {
    const i = src.indexOf(`${kind} ${name}`);
    if (i === -1) throw new Error(`not found: ${name}`);
    return sliceBody(i);
}
function cutAssigned(name) {
    const i = src.indexOf(`window.${name} = function`);
    if (i === -1) throw new Error(`not found: window.${name}`);
    // Terminator appended explicitly: `window.x = function(){}` is an assignment
    // expression and needs its `;` to stand alone.
    return sliceBody(i) + ';';
}

// ── Harness ────────────────────────────────────────────────────────────────────
const CREATOR = 'CreatorContactId11111111111111111111111111';
const OUTSIDER = 'OutsiderContactId1111111111111111111111111';
const JOINER = 'JoinerContactId111111111111111111111111111';

function makeEnv(myId = CREATOR) {
    const contacts = new Map();
    const state = { contacts, pqIdentity: { contactIdB58: myId } };
    const persisted = [];
    const sandbox = {
        state,
        crypto: { getRandomValues: (a) => { for (let i = 0; i < a.length; i++) a[i] = (i * 37 + 11) % 256; return a; } },
        b58encode: (u8) => [...u8].map((b) => 'abcdefghijkmnopqrstuvwxyz123456789ABCDEFGHJKLMNPQRSTUVWXYZ'[b % 58]).join(''),
        persistGroup: (k, g) => persisted.push(k),
        showToast: () => {},
        updateContactsList: () => {},
        isGroupKey: (k) => typeof k === 'string' && k.startsWith('group:'),
        location: { origin: 'https://kryptark.com' },
        INVITE_TOKEN_BYTES: 16,
    };
    const code = `
        ${cut('_groupInviteTokens')}
        ${cutAssigned('createArkInviteLink')}
        ${cutAssigned('listArkInviteLinks')}
        ${cutAssigned('revokeArkInviteLink')}
        ${cut('_findArkByInviteToken')}
        ${cut('_inviteTokenUsable')}
        return { createArkInviteLink: window.createArkInviteLink,
                 listArkInviteLinks: window.listArkInviteLinks,
                 revokeArkInviteLink: window.revokeArkInviteLink,
                 _findArkByInviteToken, _inviteTokenUsable };`;
    const args = Object.keys(sandbox);
    const api = new Function(...args, 'window', code)(...args.map((k) => sandbox[k]), {});
    return { api, state, contacts, persisted };
}

function addArk(contacts, { key = 'group:ark1', createdBy = CREATOR, members = [CREATOR] } = {}) {
    const g = { type: 'group', groupId: 'ark1', name: 'Test Ark', members, createdBy };
    contacts.set(key, g);
    return g;
}

console.log('\n[1] Only the creator can mint a link');
{
    const { api, contacts } = makeEnv(CREATOR);
    addArk(contacts);
    const url = api.createArkInviteLink('group:ark1');
    t('creator gets a link', typeof url === 'string' && url.includes('#j='));

    const other = makeEnv(OUTSIDER);
    addArk(other.contacts, { createdBy: CREATOR });
    t('non-creator is refused', other.api.createArkInviteLink('group:ark1') === null);
    t('no token was stored for the non-creator',
        (other.contacts.get('group:ark1').inviteTokens || []).length === 0);
}

console.log('\n[2] The link leaks nothing beyond an already-public identity');
{
    const { api, contacts } = makeEnv(CREATOR);
    const g = addArk(contacts, { members: [CREATOR, 'SecretMember1111111111111111111111111111111'] });
    const url = api.createArkInviteLink('group:ark1');
    t('link contains NO groupId', !url.includes(g.groupId));
    t('link contains NO Ark name', !url.toLowerCase().includes('test'));
    t('link contains NO member contactId', !url.includes('SecretMember1111111111111111111111111111111'));
    t('link contains the creator contactId (public routing id by design)', url.includes(CREATOR));
    t('token is carried in the HASH FRAGMENT, never sent to a server', url.includes('#j='));
    // REGRESSION GUARD: the link must point at the APP, not the site root. The root serves
    // the landing page, which never loads xchat.js, so a root link silently did nothing.
    t('link points at the app entry point, not the site root',
        url.split('#')[0] === 'https://kryptark.com/index.html');
    t('only a path precedes the fragment — no query string could carry the token to a server',
        !url.split('#')[0].includes('?'));
    const token = url.split('#j=')[1].split('.')[0];
    t('token is not derived from the groupId', !token.includes(g.groupId) && !g.groupId.includes(token));
}

console.log('\n[3] Token lifecycle: revoke, expiry, use limits');
{
    const { api, contacts } = makeEnv(CREATOR);
    addArk(contacts);
    const url = api.createArkInviteLink('group:ark1');
    const token = url.split('#j=')[1].split('.')[0];
    const found = api._findArkByInviteToken(token);
    t('creator can resolve their own token', !!found && found.groupKey === 'group:ark1');
    t('a fresh token is usable', api._inviteTokenUsable(found.tok) === null);

    api.revokeArkInviteLink('group:ark1', token);
    t('revoked token is refused', /revoked/i.test(api._inviteTokenUsable(found.tok) || ''));
    t('revoked link disappears from the active list',
        api.listArkInviteLinks('group:ark1').filter((x) => !x.revoked).length === 0);

    t('expired token refused', /expired/i.test(
        api._inviteTokenUsable({ revoked: false, expiresAt: Date.now() - 1000, maxUses: 0, uses: 0 }) || ''));
    t('used-up token refused', /already been used/i.test(
        api._inviteTokenUsable({ revoked: false, expiresAt: 0, maxUses: 1, uses: 1 }) || ''));
    t('unlimited-use token stays usable',
        api._inviteTokenUsable({ revoked: false, expiresAt: 0, maxUses: 0, uses: 99 }) === null);
    t('unexpired token stays usable',
        api._inviteTokenUsable({ revoked: false, expiresAt: Date.now() + 60000, maxUses: 0, uses: 0 }) === null);
}

console.log('\n[4] A token only resolves for the client that minted it');
{
    const creator = makeEnv(CREATOR);
    addArk(creator.contacts);
    const url = creator.api.createArkInviteLink('group:ark1');
    const token = url.split('#j=')[1].split('.')[0];

    // Someone else's client holds the same Ark but never held the token.
    const member = makeEnv(OUTSIDER);
    addArk(member.contacts, { createdBy: CREATOR, members: [CREATOR, OUTSIDER] });
    t('another member cannot resolve the token', member.api._findArkByInviteToken(token) === null);
    t('an unrelated token resolves to nothing', creator.api._findArkByInviteToken('zzzzNotARealToken') === null);
}

console.log('\n[5] Wire format and handler wiring (source-level)');
{
    // Extract whole function bodies rather than matching within a fixed character window —
    // a window silently breaks the moment a line is added, which reports a passing feature
    // as a failure (or worse, the reverse).
    const joinReq = cut('handleArkJoinRequest', 'async function');
    const fromUrl = cut('handleArkInviteLinkFromUrl', 'async function');
    t('join request is a control marker, never a chat bubble',
        src.includes("if (content.startsWith('__ARK_JOIN_REQUEST__:'))")
        && /__ARK_JOIN_REQUEST__[\s\S]{0,400}?return null;/.test(src));
    t('approval path re-checks createdBy',
        /group\.createdBy !== state\.pqIdentity/.test(joinReq));
    t('approval requires explicit confirmation before sharing the roster',
        /confirm\(/.test(joinReq));
    t('approval reuses the existing addGroupMember path',
        /window\.addGroupMember\(/.test(joinReq));
    t('an unknown token is answered with silence (no enumeration oracle)',
        /if \(!found\) return;/.test(joinReq));
    t('the URL fragment is cleared from history immediately',
        /history\.replaceState\(null, '', location\.pathname/.test(fromUrl));
    t('joiner resolves the creator through the on-chain-verified contact path',
        /getOrCreateContact\(creatorId\)/.test(fromUrl));
    // Regression guard for the bug this file did NOT catch: replay must hang off the one
    // point every login path converges on, not individual signup paths.
    t('replay is wired at auth_success (covers every login path)',
        /auth_success[\s\S]{0,900}?replayPendingArkInvite\(\)/.test(src));
    t('own-link case gives feedback rather than returning silently',
        /your own invite link/.test(cut('replayPendingArkInvite', 'async function')));
    t('no relay endpoint is involved in link resolution',
        !/\/api\/[a-z-]*(invite|join|link)/i.test(src));
}

console.log(`\n${pass} passed, ${fail} failed\n`);
process.exit(fail ? 1 : 0);
