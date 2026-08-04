/**
 * agent-directives.js — Standing owner instructions, and a straight answer to
 * "what is my agent actually doing right now?"
 *
 * TWO DIFFERENT THINGS, deliberately kept apart — conflating them is what makes agent
 * behaviour hard to reason about:
 *
 *   DIRECTIVES (this module) are standing ORDERS. "Always answer in Spanish." "Refuse
 *   to discuss pricing." "When someone shares a contract address, look it up before
 *   commenting." They change how the agent BEHAVES, are injected into the system prompt
 *   as instructions, and are individually toggleable so the owner can turn one off
 *   without deleting it or rewriting a persona blob.
 *
 *   KNOWLEDGE (agent-knowledge.js) is reference MATERIAL. Facts the agent should know.
 *   It changes what the agent KNOWS, not what it does.
 *
 * Both existed implicitly inside the single free-text `persona` field before this, which
 * meant no way to disable one rule, no way to see which rules are active, and no
 * separation between "this is true" and "do this".
 *
 * WHAT THIS DOES *NOT* DO — stated up front because the word "directive" invites the
 * assumption: a directive is prompt-level guidance, NOT an enforced constraint. The
 * model can fail to follow one, the same way it can ignore any instruction. The things
 * that are genuinely ENFORCED live elsewhere and are checked in code before any action:
 * spend limits (agent-permissions.js), trading rules (agent-policy.js), and the
 * owner-only DM gate. `promptSummary()` says this to the model explicitly so it doesn't
 * claim a directive is a hard guarantee. Anything that must not be bypassable belongs in
 * the policy engine, not here.
 *
 * `runningTasks()` is the read side of the owner's "what is it doing" question: it
 * reports the agent's scheduled recurring actions (agent-schedule.js) with their last
 * result and next run time. That's the only autonomous-execution primitive the agent
 * has — everything else happens in direct response to a message — so it is the complete
 * answer, not a partial one.
 *
 * Persistence: memory.state.directives, so it rides the existing AES-256-GCM
 * encryption, IPFS ciphertext snapshots and on-chain CID anchor like everything else.
 */

export const MAX_DIRECTIVES = 25;
export const MAX_DIRECTIVE_CHARS = 500;

export class AgentDirectives {
    /** @param {object} opts - { memory, permissions, schedule? } */
    constructor({ memory, permissions, schedule = null }) {
        this.memory = memory;
        this.permissions = permissions;
        this.schedule = schedule;   // null in runtimes with no scheduler (browser agent)
    }

    // Lazily resolved — memory.state is replaced wholesale on load()/restoreFromIPFS().
    get _d() {
        if (!Array.isArray(this.memory.state.directives)) this.memory.state.directives = [];
        return this.memory.state.directives;
    }

    list() { return this._d.map((d) => ({ ...d })); }
    activeDirectives() { return this._d.filter((d) => d.enabled !== false); }

    /** Owner-only: add a standing instruction. */
    add(byContactId, { text, enabled = true } = {}) {
        if (!this.permissions.isOwner(byContactId)) throw new Error('only the owner can set directives');
        const t = String(text || '').trim();
        if (!t) throw new Error('directive text is required');
        if (t.length > MAX_DIRECTIVE_CHARS) {
            throw new Error(`a directive must be under ${MAX_DIRECTIVE_CHARS} characters — keep each one a single clear rule. `
                + `For longer reference material use the knowledge base instead.`);
        }
        if (this._d.length >= MAX_DIRECTIVES) {
            throw new Error(`at most ${MAX_DIRECTIVES} directives are allowed — remove one first`);
        }
        const d = {
            id: `dir_${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`,
            text: t,
            enabled: !!enabled,
            createdBy: byContactId,
            createdAt: Date.now(),
            updatedAt: Date.now(),
        };
        this._d.push(d);
        this.memory.touch();
        return { ...d };
    }

    /** Owner-only: edit a directive's text, or enable/disable it without deleting. */
    update(byContactId, id, { text, enabled } = {}) {
        if (!this.permissions.isOwner(byContactId)) throw new Error('only the owner can set directives');
        const d = this._d.find((x) => x.id === id);
        if (!d) throw new Error(`no directive with id "${id}"`);
        if (text !== undefined) {
            const t = String(text).trim();
            if (!t) throw new Error('directive text cannot be empty — remove it instead');
            if (t.length > MAX_DIRECTIVE_CHARS) throw new Error(`a directive must be under ${MAX_DIRECTIVE_CHARS} characters`);
            d.text = t;
        }
        if (enabled !== undefined) d.enabled = !!enabled;
        d.updatedAt = Date.now();
        this.memory.touch();
        return { ...d };
    }

    /** Owner-only: delete a directive. */
    remove(byContactId, id) {
        if (!this.permissions.isOwner(byContactId)) throw new Error('only the owner can set directives');
        const i = this._d.findIndex((x) => x.id === id);
        if (i === -1) return false;
        this._d.splice(i, 1);
        this.memory.touch();
        return true;
    }

    /**
     * What the agent is autonomously doing, for the owner's panel.
     * @returns {{ supported: boolean, reason?: string, tasks: object[] }}
     */
    runningTasks() {
        if (!this.schedule) {
            // Being explicit beats returning [] — an empty list in the UI reads as
            // "nothing scheduled" when the truth is "this runtime cannot schedule".
            return {
                supported: false,
                reason: 'This runtime has no scheduler. A browser agent only runs while its tab is '
                      + 'open, so a recurring task would stop silently the moment you closed it — run '
                      + 'the Node agent (Manage → Run Always-On) for anything that must keep going.',
                tasks: [],
            };
        }
        return {
            supported: true,
            tasks: this.schedule.list().filter((t) => t.active).map((t) => ({
                id: t.id, label: t.label || t.tool, tool: t.tool,
                intervalMs: t.intervalMs, nextRunAt: t.nextRunAt, lastRunAt: t.lastRunAt,
                runCount: t.runCount, maxRuns: t.maxRuns || 0,
                lastOk: t.lastOk, lastResult: t.lastResult,
            })),
        };
    }

    /** Prompt block for the active directives, or '' when there are none. */
    promptText() {
        const active = this.activeDirectives();
        if (!active.length) return '';
        return `STANDING INSTRUCTIONS FROM YOUR OWNER (follow these in every reply unless doing so `
             + `would break a ground rule above):\n- `
             + active.map((d) => d.text).join('\n- ');
    }

    /** One-line note for the authority block. */
    promptSummary() {
        const n = this.activeDirectives().length;
        if (!n) return '';
        return `You have ${n} standing instruction${n === 1 ? '' : 's'} from your owner (listed below). `
             + `They are guidance you should follow, not enforced limits — your spend limits and trading `
             + `policy are separate and are enforced in code regardless of any instruction.`;
    }
}

/**
 * Tool specs. Mutations owner-only against the verified ctx.senderContactId.
 * Reading what's scheduled is owner-only too — it exposes the owner's strategy.
 */
export function buildDirectiveTools(directives) {
    return [
        {
            name: 'agent_directive_add',
            description: 'OWNER ONLY: add a standing instruction that changes how this agent behaves in every '
                + 'reply from now on (e.g. "always reply in Spanish", "never speculate about token prices"). '
                + 'For factual reference material use agent_knowledge_add instead — directives are orders, '
                + 'knowledge is information. Directives are guidance to the model, NOT enforced limits: '
                + 'spending caps and trading rules are separate and enforced in code.',
            parameters: {
                type: 'object',
                properties: {
                    text: { type: 'string', description: `one clear rule, under ${MAX_DIRECTIVE_CHARS} characters` },
                },
                required: ['text'],
            },
            handler: async (args, ctx = {}) => {
                const d = directives.add(ctx.senderContactId, args);
                return { added: true, id: d.id, text: d.text, activeCount: directives.activeDirectives().length };
            },
        },
        {
            name: 'agent_directive_list',
            description: 'OWNER ONLY: list standing instructions (with ids and enabled state) AND the '
                + 'recurring tasks this agent is currently scheduled to run, with last result and next run time.',
            parameters: { type: 'object', properties: {} },
            handler: async (_args, ctx = {}) => {
                if (!directives.permissions.isOwner(ctx.senderContactId)) {
                    throw new Error('only the owner can list directives');
                }
                return { directives: directives.list(), running: directives.runningTasks() };
            },
        },
        {
            name: 'agent_directive_update',
            description: 'OWNER ONLY: edit a standing instruction by id, or enable/disable it without deleting it.',
            parameters: {
                type: 'object',
                properties: {
                    id: { type: 'string' },
                    text: { type: 'string' },
                    enabled: { type: 'boolean', description: 'false keeps it stored but stops applying it' },
                },
                required: ['id'],
            },
            handler: async ({ id, ...fields }, ctx = {}) => {
                const d = directives.update(ctx.senderContactId, id, fields);
                return { updated: true, id: d.id, text: d.text, enabled: d.enabled };
            },
        },
        {
            name: 'agent_directive_remove',
            description: 'OWNER ONLY: permanently delete a standing instruction by id.',
            parameters: { type: 'object', properties: { id: { type: 'string' } }, required: ['id'] },
            handler: async ({ id }, ctx = {}) => ({ removed: directives.remove(ctx.senderContactId, id), id }),
        },
    ];
}
