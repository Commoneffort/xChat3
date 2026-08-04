/**
 * agent-knowledge.js — Per-agent, owner-editable knowledge base.
 *
 * What this adds over `agent-soul.js`'s `loadKnowledgeBase()`: that one reads static
 * files from `agent/knowledge/*.md`, is identical for every agent on the machine, is
 * Node-only, and can only be changed by editing files on disk. This one is per-agent,
 * editable at runtime (from chat by the owner, or from the right-hand agent panel in
 * the browser), and — because it lives in `AgentMemory.state.knowledge` exactly like
 * `policy`/`permissions`/`schedule` already do — it is AES-256-GCM encrypted at rest,
 * snapshotted to IPFS as ciphertext, anchored on-chain as a CID, and therefore travels
 * with the seed. Move the seed to another host or migrate browser→Node and the agent's
 * knowledge comes with it, with no export step.
 *
 * The two coexist: the static X1 reference stays as the shared baseline, this is the
 * owner's own material layered on top.
 *
 * DELIBERATELY NOT RETRIEVAL. Entries are composed into the system prompt in full,
 * bounded by a character budget — no embeddings, no vector store, no chunk ranking.
 * That keeps it working with every provider including a self-hosted local model (which
 * may expose no embedding endpoint at all), and keeps behaviour predictable: what you
 * put in is what the model sees. The cost is that it doesn't scale past the budget —
 * `promptText()` is explicit about what it dropped rather than silently truncating, so
 * an over-budget knowledge base is visible instead of quietly degrading answers.
 *
 * PRIVACY NOTE, stated plainly because it's easy to get wrong: knowledge entries are
 * sent to the configured LLM provider as part of the system prompt on every turn, the
 * same as the persona and memory summary. They are encrypted at rest and in transit and
 * the relay never sees them, but a third-party provider does. Point `baseUrl` at a
 * local model if that matters for the material being stored.
 */

export const MAX_ENTRIES      = 30;
export const MAX_TITLE_CHARS  = 80;
export const MAX_ENTRY_CHARS  = 8000;
export const MAX_TOTAL_CHARS  = 12000;   // same budget as the static loadKnowledgeBase()

export class AgentKnowledge {
    /** @param {object} opts - { memory, permissions } */
    constructor({ memory, permissions }) {
        this.memory = memory;
        this.permissions = permissions;
    }

    // Resolved lazily on every access — memory.state is wholesale REPLACED by
    // load()/restoreFromIPFS(), so a reference cached in the constructor would
    // silently point at a dead object after a restore. Same reasoning as
    // AgentSchedule._s and AgentPermissions._p.
    get _k() {
        if (!Array.isArray(this.memory.state.knowledge)) this.memory.state.knowledge = [];
        return this.memory.state.knowledge;
    }

    list() { return this._k.map((e) => ({ ...e })); }

    /** Entries actually eligible for the prompt, in insertion order. */
    activeEntries() { return this._k.filter((e) => e.enabled !== false && e.content); }

    /** Total characters the enabled entries would contribute. */
    usedChars() { return this.activeEntries().reduce((n, e) => n + e.content.length, 0); }

    /**
     * Owner-only: add a knowledge entry.
     * Enforced against the cryptographically verified sender the runtime passes in —
     * never anything a message merely claims (see the ctx threading in xchat-agent.js).
     */
    add(byContactId, { title, content, enabled = true } = {}) {
        if (!this.permissions.isOwner(byContactId)) throw new Error('only the owner can edit the knowledge base');
        const t = String(title || '').trim();
        const c = String(content || '').trim();
        if (!t) throw new Error('title is required');
        if (!c) throw new Error('content is required');
        if (c.length > MAX_ENTRY_CHARS) {
            throw new Error(`content is ${c.length} characters — the per-entry limit is ${MAX_ENTRY_CHARS}. Split it into several entries.`);
        }
        if (this._k.length >= MAX_ENTRIES) {
            throw new Error(`at most ${MAX_ENTRIES} knowledge entries are allowed — remove one first`);
        }
        if (this._k.some((e) => e.title.toLowerCase() === t.toLowerCase())) {
            throw new Error(`an entry titled "${t}" already exists — update it instead of adding a duplicate`);
        }
        const entry = {
            id: `kb_${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`,
            title: t.slice(0, MAX_TITLE_CHARS),
            content: c,
            enabled: !!enabled,
            createdBy: byContactId,
            createdAt: Date.now(),
            updatedAt: Date.now(),
        };
        this._k.push(entry);
        this.memory.touch();
        return { ...entry };
    }

    /** Owner-only: change an entry's title, content, or enabled flag. */
    update(byContactId, id, { title, content, enabled } = {}) {
        if (!this.permissions.isOwner(byContactId)) throw new Error('only the owner can edit the knowledge base');
        const e = this._k.find((x) => x.id === id);
        if (!e) throw new Error(`no knowledge entry with id "${id}"`);
        if (title !== undefined) {
            const t = String(title).trim();
            if (!t) throw new Error('title cannot be empty');
            e.title = t.slice(0, MAX_TITLE_CHARS);
        }
        if (content !== undefined) {
            const c = String(content).trim();
            if (!c) throw new Error('content cannot be empty — remove the entry instead');
            if (c.length > MAX_ENTRY_CHARS) {
                throw new Error(`content is ${c.length} characters — the per-entry limit is ${MAX_ENTRY_CHARS}`);
            }
            e.content = c;
        }
        if (enabled !== undefined) e.enabled = !!enabled;
        e.updatedAt = Date.now();
        this.memory.touch();
        return { ...e };
    }

    /** Owner-only: delete an entry. Returns true if something was removed. */
    remove(byContactId, id) {
        if (!this.permissions.isOwner(byContactId)) throw new Error('only the owner can edit the knowledge base');
        const i = this._k.findIndex((x) => x.id === id);
        if (i === -1) return false;
        this._k.splice(i, 1);
        this.memory.touch();
        return true;
    }

    /**
     * Compose the enabled entries into prompt text, within MAX_TOTAL_CHARS.
     *
     * Over-budget entries are DROPPED WHOLE and named in a trailing note rather than
     * cut mid-sentence: half an entry is worse than none (the model treats the truncated
     * fragment as complete and answers confidently from it), and a silent drop would
     * make "why doesn't it know that?" impossible to diagnose. The note also appears in
     * the UI's budget meter.
     *
     * @returns {{ text: string, included: string[], dropped: string[], chars: number }}
     */
    compose(maxChars = MAX_TOTAL_CHARS) {
        const included = [], dropped = [];
        let out = '', used = 0;
        for (const e of this.activeEntries()) {
            const block = `\n\n### ${e.title}\n${e.content}`;
            if (used + block.length > maxChars) { dropped.push(e.title); continue; }
            out += block;
            used += block.length;
            included.push(e.title);
        }
        return { text: out.trim(), included, dropped, chars: used };
    }

    /** Prompt-ready string, or '' when there's nothing enabled. */
    promptText(maxChars = MAX_TOTAL_CHARS) {
        const { text, dropped } = this.compose(maxChars);
        if (!text) return '';
        return text + (dropped.length
            ? `\n\n(Note: ${dropped.length} further entr${dropped.length === 1 ? 'y' : 'ies'} `
              + `(${dropped.join(', ')}) did not fit the knowledge budget and are NOT available to you. `
              + `If asked about them, say the material is stored but not currently loaded — do not guess.)`
            : '');
    }

    /** One-line summary for the system prompt's authority block. */
    promptSummary() {
        const n = this.activeEntries().length;
        if (!n) return '';
        const { chars } = this.compose();
        return `Your owner has given you ${n} custom knowledge entr${n === 1 ? 'y' : 'ies'} `
             + `(${chars} chars) — treat that material as authoritative over your general training, `
             + `but still say so plainly when it doesn't cover what you were asked.`;
    }
}

/**
 * Tool specs. Mutations are owner-only, enforced inside AgentKnowledge against
 * ctx.senderContactId (the verified sender), not against anything the model asserts.
 *
 * `agent_knowledge_list` is owner-only too, for consistency with the other management
 * tools — though note that's a soft boundary by nature: the enabled entries are in the
 * system prompt, so their SUBSTANCE is reachable by anyone the agent talks to. Gating
 * the tool stops enumeration of exact stored records, not knowledge of the topics.
 */
export function buildKnowledgeTools(knowledge) {
    return [
        {
            name: 'agent_knowledge_add',
            description: 'OWNER ONLY: save a piece of reference material this agent should always know '
                + '(project notes, terminology, procedures, contact lists, style guides). Stored encrypted '
                + 'with the agent\'s memory and included in its system prompt from then on. Use short, '
                + 'focused entries with a clear title rather than one giant document — entries are included '
                + 'whole, up to a total budget, and an over-budget entry is dropped rather than truncated.',
            parameters: {
                type: 'object',
                properties: {
                    title: { type: 'string', description: 'short label, e.g. "Deployment runbook"' },
                    content: { type: 'string', description: `the material itself (max ${MAX_ENTRY_CHARS} characters)` },
                },
                required: ['title', 'content'],
            },
            handler: async (args, ctx = {}) => {
                const e = knowledge.add(ctx.senderContactId, args);
                return { saved: true, id: e.id, title: e.title, chars: e.content.length, totalChars: knowledge.usedChars() };
            },
        },
        {
            name: 'agent_knowledge_list',
            description: 'OWNER ONLY: list stored knowledge entries (titles, sizes, enabled state, ids) '
                + 'and how much of the knowledge budget is used.',
            parameters: { type: 'object', properties: {} },
            handler: async (_args, ctx = {}) => {
                if (!knowledge.permissions.isOwner(ctx.senderContactId)) {
                    throw new Error('only the owner can list the knowledge base');
                }
                const { included, dropped, chars } = knowledge.compose();
                return {
                    entries: knowledge.list().map((e) => ({
                        id: e.id, title: e.title, chars: e.content.length, enabled: e.enabled !== false, updatedAt: e.updatedAt,
                    })),
                    budget: { usedChars: chars, maxChars: MAX_TOTAL_CHARS, inPrompt: included, droppedForSpace: dropped },
                };
            },
        },
        {
            name: 'agent_knowledge_update',
            description: 'OWNER ONLY: edit a stored knowledge entry by id, or enable/disable it without deleting it.',
            parameters: {
                type: 'object',
                properties: {
                    id: { type: 'string' },
                    title: { type: 'string' },
                    content: { type: 'string' },
                    enabled: { type: 'boolean', description: 'false removes it from the prompt but keeps it stored' },
                },
                required: ['id'],
            },
            handler: async ({ id, ...fields }, ctx = {}) => {
                const e = knowledge.update(ctx.senderContactId, id, fields);
                return { updated: true, id: e.id, title: e.title, enabled: e.enabled, chars: e.content.length };
            },
        },
        {
            name: 'agent_knowledge_remove',
            description: 'OWNER ONLY: permanently delete a knowledge entry by id.',
            parameters: { type: 'object', properties: { id: { type: 'string' } }, required: ['id'] },
            handler: async ({ id }, ctx = {}) => ({ removed: knowledge.remove(ctx.senderContactId, id), id }),
        },
    ];
}
