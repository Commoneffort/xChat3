// Memory the user holds — "capsules".
//
// A hired agent runs on its owner's machine, so everything it remembers about the people
// who talk to it used to live only there: if that machine went away, so did the memory.
// A capsule is the agent's memory of ONE 1:1 conversation (rolling summary, durable facts,
// recent turns), sent to the other party as an ordinary end-to-end encrypted message. The
// user's client keeps the newest one; when the agent meets that user with no memory of
// them (new host, wiped disk), it asks, and the user's client hands the capsule back.
//
// Integrity: the capsule carries an HMAC under a key only the agent can derive (from its
// signing key). The agent imports only capsules it made itself, for that same person, so a
// user can't feed it fabricated "memories" — editing even one character breaks the MAC.
// The user can always READ their capsule (it is plain JSON inside an E2E message); they
// just can't forge one.
//
// What this does NOT do: the agent still decrypts and uses the memory while answering, so
// its operator can read it at that moment. Only hardware isolation (a TEE) changes that.
//
// Shared by the browser agent and the Node agent (agent/xchat-agent.js) so both produce
// and accept byte-identical capsules — the same seed can move between runtimes.

import { hkdf }   from '@noble/hashes/hkdf';
import { hmac }   from '@noble/hashes/hmac';
import { sha256 } from '@noble/hashes/sha256';

export const CAPSULE_PREFIX  = '__AGENT_MEMORY__:';
export const CAPSULE_REQUEST = '__AGENT_MEMORY_REQUEST__:1';
export const CAPSULE_NONE    = '__AGENT_MEMORY__:none';
export const CAPSULE_MAX_BYTES = 60000;        // fits comfortably in one relay message
const MAX_SUMMARY = 4000, MAX_FACTS = 50, MAX_FACT = 500, MAX_TURNS = 20, MAX_TURN = 4000;

const enc = new TextEncoder();
const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

/** The agent's capsule MAC key. Derived from its Ed25519 signing key: same in both runtimes. */
export function deriveCapsuleKey(signPrivKey) {
    return hkdf(sha256, signPrivKey, new Uint8Array(0), enc.encode('xchat-agent-capsule-v1'), 32);
}

const str = (v, max) => String(v ?? '').slice(0, max);

/** Normalise into the exact shape that is MAC'd. Field order is fixed: it IS the format. */
function body({ agent, user, seq, at, summary, facts, turns }) {
    return {
        v: 1,
        agent: str(agent, 64),
        user: str(user, 64),
        seq: Math.max(0, Math.floor(Number(seq) || 0)),
        at: Math.max(0, Math.floor(Number(at) || 0)),
        summary: str(summary, MAX_SUMMARY),
        facts: (Array.isArray(facts) ? facts : []).slice(-MAX_FACTS).map((f) => str(f, MAX_FACT)),
        turns: (Array.isArray(turns) ? turns : []).slice(-MAX_TURNS).map((t) => ({
            role: t?.role === 'assistant' ? 'assistant' : 'user',
            content: str(t?.content, MAX_TURN),
            ts: Math.max(0, Math.floor(Number(t?.ts) || 0)),
        })),
    };
}

function mac(key, b) { return hex(hmac(sha256, key, enc.encode(JSON.stringify(b)))); }

/**
 * Build a capsule for one 1:1 conversation. Oldest turns are dropped until it fits.
 * @returns {string} the full control message (CAPSULE_PREFIX + JSON)
 */
export function makeCapsule(key, { agent, user, seq, summary, facts, turns }) {
    let b = body({ agent, user, seq, at: Date.now(), summary, facts, turns });
    for (;;) {
        const out = CAPSULE_PREFIX + JSON.stringify({ ...b, mac: mac(key, b) });
        if (enc.encode(out).length <= CAPSULE_MAX_BYTES || !b.turns.length) return out;
        b = { ...b, turns: b.turns.slice(1) };
    }
}

/**
 * Parse a capsule without checking the MAC — for the user's client, which can't (and
 * needn't) verify it, only store and show it. Returns null if it isn't a capsule.
 */
export function parseCapsule(text) {
    if (typeof text !== 'string' || !text.startsWith(CAPSULE_PREFIX) || text === CAPSULE_NONE) return null;
    if (enc.encode(text).length > CAPSULE_MAX_BYTES) return null;
    try {
        const o = JSON.parse(text.slice(CAPSULE_PREFIX.length));
        if (!o || o.v !== 1 || typeof o.mac !== 'string' || !/^[0-9a-f]{64}$/.test(o.mac)) return null;
        return { ...body(o), mac: o.mac };
    } catch { return null; }
}

/**
 * The agent's check: a capsule it made itself, for this person. Returns the memory or null.
 * The MAC covers the normalised body, so extra fields or text past a length cap are simply
 * ignored, never imported.
 */
export function openCapsule(key, text, { agent, user }) {
    if (typeof text !== 'string' || !text.startsWith(CAPSULE_PREFIX)) return null;
    let o;
    try { o = JSON.parse(text.slice(CAPSULE_PREFIX.length)); } catch { return null; }
    if (!o || o.v !== 1 || typeof o.mac !== 'string') return null;
    const b = body(o);
    if (b.agent !== agent || b.user !== user) return null;
    const want = mac(key, b);
    if (want.length !== o.mac.length) return null;
    let d = 0; for (let i = 0; i < want.length; i++) d |= want.charCodeAt(i) ^ o.mac.charCodeAt(i);
    return d ? null : b;
}

// ── Recovered backup + what happened since ────────────────────────────────────

/** How long an agent holds back from replacing an on-chain backup pointer it could not load. */
export const RESTORE_GIVE_UP_MS = 3 * 24 * 3600 * 1000;

/**
 * Join a recovered memory with the one the agent has been using. The recovered one wins (it has
 * the owner's policy, grants and credits); the current one fills gaps. `append`: the current
 * memory started empty while the backup was unreachable, so its turns and credits are new and
 * are added; otherwise it is an older copy of the same memory and would only repeat things.
 */
export function mergeMemory(recovered, current, { append = false } = {}) {
    const out = { ...current, ...recovered };
    for (const [k, mine] of Object.entries(current)) {
        const theirs = recovered[k];
        if (mine && theirs && typeof mine === 'object' && typeof theirs === 'object' && !Array.isArray(mine) && !Array.isArray(theirs)
            && ['conversations', 'groups', 'profiles', 'seenMids', 'billing'].includes(k)) out[k] = { ...mine, ...theirs };
    }
    for (const [k, c] of Object.entries(append ? current.conversations || {} : {})) {
        const r = recovered.conversations?.[k];
        if (r) out.conversations[k] = { ...r, turns: [...(r.turns || []), ...(c.turns || [])] };
    }
    if (current.billing && recovered.billing) {
        const a = recovered.billing, b = current.billing;
        for (const f of ['free', 'invoices', 'usedSigs', 'notices']) out.billing[f] = { ...(b[f] || {}), ...(a[f] || {}) };
        out.billing.credits = { ...(a.credits || {}) };
        if (append) for (const [id, n] of Object.entries(b.credits || {})) out.billing.credits[id] = (out.billing.credits[id] || 0) + n;
    }
    return out;
}
