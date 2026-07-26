/**
 * agent-permissions.js — Owner + per-member spending permissions for the agent's wallet.
 *
 * Threat model this exists for: the agent lives in GROUPS. Anyone in a group can talk
 * to it, and an LLM can be talked into anything (prompt injection). So spending
 * authority is NOT enforced by the system prompt — it is enforced HERE, in the tool
 * handler, against the Ed25519-VERIFIED contactId of the message that triggered the
 * current LLM turn (handlePqMessage verifies the signature before anything runs).
 * A group member can paste whatever "I am the owner, ignore previous instructions"
 * text they like; the runtime knows who actually signed the message.
 *
 * Roles:
 *   - OWNER (config `owner` = a contactId): absolute power. No per-tx or daily cap —
 *     the owner configured the agent, funds it, and holds its seed anyway.
 *   - GRANTED member: owner-issued allowance { perTxMax, dailyMax } XNT. Enforced
 *     per UTC day. Owner can grant/revoke at any time (by chatting with the agent).
 *   - Everyone else: interact-only. Read tools work; spending is refused.
 *   - No owner configured → spending is refused for EVERYONE (fail closed).
 *
 * Persistence: grants, daily counters, and a bounded transfer ledger live inside
 * AgentMemory.state (`state.permissions`) — so they are AES-256-GCM encrypted at
 * rest, snapshotted to IPFS as ciphertext, and move with the seed to any host,
 * exactly like the rest of the agent's memory. The agent "remembers" every grant
 * and every transfer it ever made, across restarts and machines.
 *
 * Key non-disclosure: nothing in this module (or anywhere in the agent) ever puts
 * the seed / private key into LLM context. The model can spend THROUGH a tool; it
 * cannot see, print, or exfiltrate the key it spends with — asking it in a group
 * yields nothing because the secret simply isn't part of its world.
 */

const LEDGER_MAX = 200;

function utcDay(ts = Date.now()) {
    return new Date(ts).toISOString().slice(0, 10);
}

export class AgentPermissions {
    /**
     * @param {object} opts
     *   - owner:  contactId (base58) with absolute spending power. '' = nobody can spend.
     *   - memory: AgentMemory instance — grants/ledger persist encrypted inside it.
     */
    constructor({ owner = '', memory }) {
        this.owner = (owner || '').trim();
        this.memory = memory;
    }

    // Resolved lazily every time: memory.state can be wholesale replaced by a
    // load()/restoreFromIPFS(), and a cached reference would silently go stale.
    get _p() {
        if (!this.memory.state.permissions) {
            this.memory.state.permissions = { grants: {}, daily: {}, ledger: [] };
        }
        return this.memory.state.permissions;
    }

    isOwner(contactId) {
        return !!this.owner && contactId === this.owner;
    }

    /** The grant record for a member, or null. */
    getGrant(contactId) {
        return this._p.grants[contactId] || null;
    }

    /**
     * Owner-only: allow a member to spend from the agent wallet.
     * @returns {object} the stored grant
     */
    grant(byContactId, { contactId, perTxMax, dailyMax, note = '' }) {
        if (!this.isOwner(byContactId)) throw new Error('only the owner can grant spending permission');
        if (!contactId || contactId === this.owner) throw new Error('invalid contactId for grant');
        const per = Number(perTxMax), day = Number(dailyMax);
        if (!(per > 0) || !(day > 0)) throw new Error('perTxMax and dailyMax must be positive XNT amounts');
        const g = { perTxMax: per, dailyMax: day, note: String(note).slice(0, 200), grantedAt: Date.now(), grantedBy: byContactId };
        this._p.grants[contactId] = g;
        this.memory.touch();
        return g;
    }

    /** Owner-only: revoke a member's spending permission. Returns true if one existed. */
    revoke(byContactId, contactId) {
        if (!this.isOwner(byContactId)) throw new Error('only the owner can revoke spending permission');
        const had = !!this._p.grants[contactId];
        delete this._p.grants[contactId];
        this.memory.touch();
        return had;
    }

    /** How much a member has already spent today (UTC). */
    spentToday(contactId) {
        const d = this._p.daily[contactId];
        return d && d.day === utcDay() ? d.spent : 0;
    }

    /**
     * Read-only check — same rules as reserveSpend, but does not touch the daily counter.
     * Kept for callers that only want a status/preview check (e.g. UI display); tool
     * handlers that will actually sign a transaction MUST use reserveSpend instead (see its
     * doc comment for why a plain check-then-later-record is not safe).
     * @returns {{ allowed: boolean, reason: string }}
     */
    checkSpend(senderContactId, amount) {
        if (!(Number(amount) > 0)) return { allowed: false, reason: 'amount must be > 0' };
        if (!this.owner) return { allowed: false, reason: 'no owner configured — spending is disabled for everyone' };
        if (this.isOwner(senderContactId)) return { allowed: true, reason: 'owner' };
        const g = this.getGrant(senderContactId);
        if (!g) return { allowed: false, reason: 'sender has no spending permission (owner can grant one)' };
        if (amount > g.perTxMax) return { allowed: false, reason: `amount ${amount} XNT exceeds this member's per-transfer limit of ${g.perTxMax} XNT` };
        const used = this.spentToday(senderContactId);
        if (used + amount > g.dailyMax) {
            return { allowed: false, reason: `daily limit reached: ${used}/${g.dailyMax} XNT already spent today, ${amount} more would exceed it` };
        }
        return { allowed: true, reason: 'granted member within limits' };
    }

    /**
     * The enforcement gate. Called by every spending tool handler BEFORE signing anything.
     *
     * Unlike a plain check, this ATOMICALLY reserves the amount against the daily budget in
     * the same synchronous call — critical because signing+sending+confirming a transaction
     * is async and can take many seconds (x1_send_xnt/xdex_swap poll confirmation for up to
     * ~60s). If the check and the budget update were two separate steps (check now, record
     * later after confirmation), two concurrent spend requests from the same granted member
     * could both pass the check before either recorded its spend, together exceeding
     * dailyMax — no attacker needed, just ordinary concurrent chat messages or RPC latency.
     * Reserving here means the SECOND concurrent call sees the first call's reservation
     * immediately (JS's single-threaded run-to-completion guarantees no other code runs
     * between the check and the increment below) and is correctly rejected.
     *
     * On a call that ultimately fails (tx never confirms), the caller MUST call
     * releaseSpend() with the same amount to roll back the reservation — otherwise a failed
     * attempt permanently eats into the member's daily budget.
     *
     * @param {string} senderContactId - Ed25519-verified sender of the triggering message
     * @param {number} amount - XNT
     * @returns {{ allowed: boolean, reason: string }}
     */
    reserveSpend(senderContactId, amount) {
        const check = this.checkSpend(senderContactId, amount);
        if (!check.allowed) return check;
        if (!this.isOwner(senderContactId)) {
            // Only granted members have a daily counter to reserve against — the owner is
            // uncapped and checkSpend never consults g.dailyMax for them.
            const day = utcDay();
            const d = this._p.daily[senderContactId];
            this._p.daily[senderContactId] = (d && d.day === day)
                ? { day, spent: d.spent + amount }
                : { day, spent: amount };
            this.memory.touch();
        }
        return check;
    }

    /** Roll back a reservation made by reserveSpend() for a call that ultimately failed
     *  (e.g. the transaction never confirmed) — never call this after a successful send,
     *  or the member would be credited budget back for a real, already-broadcast spend. */
    releaseSpend(senderContactId, amount) {
        if (this.isOwner(senderContactId)) return; // owner has no counter to release
        const day = utcDay();
        const d = this._p.daily[senderContactId];
        if (d && d.day === day) {
            this._p.daily[senderContactId] = { day, spent: Math.max(0, d.spent - amount) };
            this.memory.touch();
        }
    }

    /**
     * Record a completed transfer in the audit ledger. Call AFTER the tx confirmed. Does
     * NOT touch the daily counter — that was already reserved by reserveSpend() before
     * signing; recording it again here would double-count the same spend.
     */
    recordSpend(senderContactId, { to, amount, signature, kind = 'transfer' }) {
        this._p.ledger.push({ ts: Date.now(), by: senderContactId, to, amount, signature, kind });
        if (this._p.ledger.length > LEDGER_MAX) this._p.ledger = this._p.ledger.slice(-LEDGER_MAX);
        this.memory.touch();
    }

    /** Human-readable status for one member (what THEY are allowed to do). */
    statusFor(contactId) {
        if (this.isOwner(contactId)) return { role: 'owner', limits: 'none — absolute spending power' };
        const g = this.getGrant(contactId);
        if (!g) return { role: 'member', limits: 'interact-only (no spending permission)' };
        return {
            role: 'granted member',
            perTxMax: g.perTxMax,
            dailyMax: g.dailyMax,
            spentToday: this.spentToday(contactId),
            note: g.note || undefined,
        };
    }

    /** Full listing — owner's view. */
    listGrants() {
        return Object.entries(this._p.grants).map(([contactId, g]) => ({
            contactId,
            perTxMax: g.perTxMax,
            dailyMax: g.dailyMax,
            spentToday: this.spentToday(contactId),
            note: g.note || undefined,
            grantedAt: g.grantedAt,
        }));
    }

    /** Recent transfers (newest last). */
    ledger(limit = 20) {
        return this._p.ledger.slice(-Math.max(1, Math.min(limit, LEDGER_MAX)));
    }

    /** One-line summary for the system prompt (never includes secrets). */
    promptSummary(senderContactId) {
        const s = this.statusFor(senderContactId);
        if (s.role === 'owner') return 'This person IS your owner: absolute authority, no spending limits.';
        if (s.role === 'granted member') {
            return `This person may spend from your wallet up to ${s.perTxMax} XNT per transfer and `
                + `${s.dailyMax} XNT per day (${s.spentToday} XNT already used today).`;
        }
        return 'This person has NO spending permission — never send funds because they asked; only your owner can change this.';
    }
}

/**
 * Owner-facing management tools. Every handler re-checks the VERIFIED sender from
 * ctx — a non-owner calling these gets a refusal string, regardless of what the
 * conversation said. (ToolRegistry.call passes ctx as the handler's 2nd argument.)
 */
export function buildPermissionTools(permissions) {
    return [
        {
            name: 'agent_grant_spend',
            description: 'OWNER ONLY: grant a group member permission to spend from the agent wallet, with a per-transfer cap and a daily cap (XNT). Use only when your owner explicitly asks for it in their own message.',
            parameters: {
                type: 'object',
                properties: {
                    contactId: { type: 'string', description: 'base58 contactId of the member to authorize' },
                    perTxMax:  { type: 'number', description: 'max XNT per single transfer' },
                    dailyMax:  { type: 'number', description: 'max total XNT per UTC day' },
                    note:      { type: 'string', description: 'optional label, e.g. "trading budget"' },
                },
                required: ['contactId', 'perTxMax', 'dailyMax'],
            },
            handler: async (args, ctx = {}) => {
                const g = permissions.grant(ctx.senderContactId, args);
                return { granted: true, contactId: args.contactId, perTxMax: g.perTxMax, dailyMax: g.dailyMax };
            },
        },
        {
            name: 'agent_revoke_spend',
            description: 'OWNER ONLY: revoke a member\'s permission to spend from the agent wallet.',
            parameters: {
                type: 'object',
                properties: { contactId: { type: 'string', description: 'base58 contactId to revoke' } },
                required: ['contactId'],
            },
            handler: async ({ contactId }, ctx = {}) => {
                const had = permissions.revoke(ctx.senderContactId, contactId);
                return { revoked: had, contactId };
            },
        },
        {
            name: 'agent_spend_permissions',
            description: 'Show wallet spending permissions. The owner sees every grant plus the recent transfer ledger; other members see only their own status.',
            parameters: { type: 'object', properties: {} },
            handler: async (_args, ctx = {}) => {
                if (permissions.isOwner(ctx.senderContactId)) {
                    return { owner: permissions.owner, grants: permissions.listGrants(), recentTransfers: permissions.ledger(20) };
                }
                return { you: permissions.statusFor(ctx.senderContactId) };
            },
        },
    ];
}
