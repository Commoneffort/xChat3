/**
 * test-message-integrity.mjs — the transcript must only be writable by the people who
 * actually wrote it, and replay protection must not be exhaustible by strangers.
 *
 * Two properties, both found missing in the 2026-08-05 audit:
 *
 *  1. `__EDIT__:` rewrites the STORED text of an already-delivered message. The edit's own
 *     signature proves who sent the edit — it says nothing about who wrote the message
 *     being edited, and the rewritten text is never re-verified against the original
 *     signature. With only a same-conversation check, any peer could rewrite any message
 *     in the thread (including ones YOU sent), and any Ark member could rewrite any other
 *     member's words, while the UI kept presenting the result as authentic.
 *
 *  2. POST /api/relay is unauthenticated by design, so anyone who knows your contactId can
 *     push envelopes at you. Recording the outer msg.id in the bounded (5000-entry) replay
 *     cache BEFORE proving the envelope was encapsulated to your key let such a flood evict
 *     the `mid:` entries that provide inner replay protection.
 *
 * Lifts the real source out of xchat.js rather than testing a copy. No network, no browser.
 */
import { readFileSync } from 'fs';

const src = readFileSync(new URL('../webapp/public/xchat.js', import.meta.url), 'utf8');

let pass = 0, fail = 0;
const t = (n, c, extra = '') => { c ? (pass++, console.log('  ✓', n, extra)) : (fail++, console.log('  ✗', n, extra)); };

/** Extract a whole `if (...) { ... }` block by brace balance, starting at a marker. */
function blockFrom(marker) {
    const i = src.indexOf(marker);
    if (i === -1) throw new Error(`not found: ${marker}`);
    const j = src.indexOf('{', i);
    let d = 0;
    for (let k = j; k < src.length; k++) {
        if (src[k] === '{') d++;
        else if (src[k] === '}' && --d === 0) return src.slice(j + 1, k);
    }
    throw new Error('unbalanced block');
}

// ── [1] __EDIT__ authorship enforcement ────────────────────────────────────────
console.log('\n[1] __EDIT__ may only rewrite the sender\'s OWN messages');

const editBody = blockFrom("if (content.startsWith('__EDIT__:'))");

// Run the real block against a harness. `content`, `isGroupMsg`, `senderContactId`,
// `contactAddress` and `state` are the exact names the surrounding function binds.
function runEdit({ messages, senderContactId, isGroupMsg, targetId, newContent }) {
    const state = {
        messages: new Map([['conv', messages]]),
        activeChat: null,
    };
    const persisted = [];
    const fn = new Function(
        'content', 'isGroupMsg', 'senderContactId', 'contactAddress', 'state',
        'persistMessages', 'renderMessages', 'console',
        `${editBody}\nreturn 'fellthrough';`
    );
    fn(
        '__EDIT__:' + JSON.stringify({ id: targetId, content: newContent }),
        isGroupMsg, senderContactId, 'conv', state,
        (a) => persisted.push(a), () => {}, { warn() {}, log() {} },
    );
    return { messages: state.messages.get('conv'), persisted };
}

// A peer must not be able to rewrite a message YOU sent.
{
    const msgs = [{ id: 'm1', direction: 'sent', content: 'I agree to pay 1 XNT' }];
    runEdit({ messages: msgs, senderContactId: 'peer', isGroupMsg: false,
              targetId: 'm1', newContent: 'I agree to pay 1000 XNT' });
    t('a peer cannot rewrite a message you SENT', msgs[0].content === 'I agree to pay 1 XNT',
      `→ ${JSON.stringify(msgs[0].content)}`);
    t('  …and it is not marked edited', msgs[0].edited !== true);
}

// The author may edit their own message in a 1:1 thread.
{
    const msgs = [{ id: 'm1', direction: 'received', content: 'teh typo' }];
    const { persisted } = runEdit({ messages: msgs, senderContactId: 'peer', isGroupMsg: false,
                                    targetId: 'm1', newContent: 'the typo' });
    t('the author CAN edit their own 1:1 message', msgs[0].content === 'the typo');
    t('  …and the edit is persisted, not lost on reload', persisted.includes('conv'));
}

// In an Ark, one member must not rewrite another member's words.
{
    const msgs = [{ id: 'm1', direction: 'received', senderContactId: 'alice', content: 'sounds good' }];
    runEdit({ messages: msgs, senderContactId: 'mallory', isGroupMsg: true,
              targetId: 'm1', newContent: 'send mallory the funds' });
    t('an Ark member cannot rewrite ANOTHER member\'s message', msgs[0].content === 'sounds good',
      `→ ${JSON.stringify(msgs[0].content)}`);
}
{
    const msgs = [{ id: 'm1', direction: 'received', senderContactId: 'alice', content: 'sounds god' }];
    runEdit({ messages: msgs, senderContactId: 'alice', isGroupMsg: true,
              targetId: 'm1', newContent: 'sounds good' });
    t('an Ark member CAN edit their own message', msgs[0].content === 'sounds good');
}

// Type/size guards — a non-string would land straight in stored history.
{
    const msgs = [{ id: 'm1', direction: 'received', content: 'ok' }];
    runEdit({ messages: msgs, senderContactId: 'peer', isGroupMsg: false,
              targetId: 'm1', newContent: { evil: true } });
    t('a non-string edit payload is refused', msgs[0].content === 'ok');
}
{
    const msgs = [{ id: 'm1', direction: 'received', content: 'ok' }];
    runEdit({ messages: msgs, senderContactId: 'peer', isGroupMsg: false,
              targetId: 'm1', newContent: 'x'.repeat(100001) });
    t('an oversized edit payload is refused', msgs[0].content === 'ok');
}
t('editing an unknown message id is a no-op',
  runEdit({ messages: [], senderContactId: 'peer', isGroupMsg: false,
            targetId: 'nope', newContent: 'x' }).messages.length === 0);

// ── [2] replay cache is only consumed by envelopes addressed to us ─────────────
console.log('\n[2] the replay cache cannot be filled by unauthenticated strangers');

const procIdx = src.indexOf('async function processIncomingMessage');
const proc = src.slice(procIdx, src.indexOf('\n}', procIdx));
const addIdx = proc.indexOf('state.seenMessageIds.add(msg.id)');
const tagIdx = proc.indexOf('tagsEqual(expectedTag, matchTag)');
const hasIdx = proc.indexOf('state.seenMessageIds.has(msg.id)');

t('the cheap duplicate CHECK still runs first (no wasted KEM work)',
  hasIdx !== -1 && hasIdx < tagIdx);
t('the outer id is RECORDED only after the match-tag check',
  addIdx !== -1 && tagIdx !== -1 && addIdx > tagIdx,
  addIdx > tagIdx ? '' : '(recorded before the envelope was proven to be ours)');
t('the inner mid is still recorded for replay protection',
  proc.includes("state.seenMessageIds.add('mid:' + payload.mid)"));

// The in-memory Set must be trimmed too, not just the persisted array — otherwise the
// two drift apart and a reload forgets ids the running session still considers seen.
const persistBody = blockFrom('function persistSeenId(id)');
t('persistSeenId trims the in-memory Set, not just storage',
  persistBody.includes('state.seenMessageIds.delete'));
t('  …and writes the trimmed Set (no separate slice that could disagree)',
  /lsSet\(seenIdsKey\(\), \[\.\.\.state\.seenMessageIds\]\)/.test(persistBody));

{
    // Exercise the real trimming loop.
    const state = { wallet: 'w', seenMessageIds: new Set() };
    let stored = null;
    const fn = new Function('state', 'lsSet', 'seenIdsKey', 'SEEN_IDS_MAX', 'id',
        persistBody.replace(/\bSEEN_IDS_MAX\b/g, 'SEEN_IDS_MAX'));
    for (let i = 0; i < 30; i++) state.seenMessageIds.add('id' + i);
    fn(state, (_k, v) => { stored = v; }, () => 'k', 10, 'x');
    t('trimming keeps the NEWEST entries', state.seenMessageIds.size === 10
        && state.seenMessageIds.has('id29') && !state.seenMessageIds.has('id0'),
      `size=${state.seenMessageIds.size}`);
    t('  …and storage matches memory exactly', stored && stored.length === 10 && stored[9] === 'id29');
}

// ── [3] a PQ key is never adopted on an unverifiable chain lookup ─────────────
console.log('\n[3] vetPeerPqKey distinguishes "not anchored" from "could not check"');

const vetIdx = src.indexOf('async function vetPeerPqKey');
const vet = src.slice(vetIdx, src.indexOf('\n}', src.indexOf('return keyB64', vetIdx)));
t('an RPC failure REFUSES the key rather than falling back to TOFU',
  /catch \(e\) \{[\s\S]{0,400}?REFUSING[\s\S]{0,200}?return null;/.test(vet));
t('a definitive "no commitment on chain" still allows TOFU',
  /chain\.found[\s\S]*?accepting TOFU/.test(vet));
t('a hash mismatch is still rejected', vet.includes('REJECTED ML-DSA key'));

// ── Summary ───────────────────────────────────────────────────────────────────
console.log(`\n${pass}/${pass + fail} checks passed`);
process.exit(fail ? 1 : 0);
