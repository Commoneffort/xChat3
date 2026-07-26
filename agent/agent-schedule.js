/**
 * agent-schedule.js — Owner-only recurring scheduled actions (e.g. "DCA 10 XNT into
 * USDC.x every 7 days").
 *
 * Why this exists: an agent's LLM turn only runs in response to an incoming message —
 * there is no "wait for a schedule and act on its own" primitive without this. This
 * module gives the Node agent that primitive using the infrastructure it already has:
 * the heartbeat setInterval in xchat-agent.js checks `dueTasks()` and, when one is due,
 * dispatches it through the SAME ToolRegistry.call(tool, args, ctx) path a live chat
 * message would use — so a scheduled swap or transfer is checked against permissions
 * and policy exactly like an interactive one (see tools-xdex.js / tools-x1.js, which
 * special-case `ctx.scheduled` only to refuse rather than silently HOLD on a
 * confirm-above-threshold policy, since nobody is watching to type "confirm").
 *
 * Node-only, deliberately: a browser agent only runs while its tab is open, so a
 * "run every 7 days" schedule would silently stop the moment the tab closes — worse
 * than not offering it at all. The FAQ and browser agent point people here for
 * anything that needs to survive the browser being closed.
 *
 * Persistence: tasks live in AgentMemory.state.schedule — AES-256-GCM encrypted at
 * rest, IPFS-snapshotted as ciphertext, portable with the seed like everything else.
 *
 * This is deliberately NOT a general-purpose cron: only a small allow-list of
 * trading/transfer tools can be scheduled, with a 1-hour minimum interval and a cap
 * on the number of active tasks — enough for DCA / periodic rebalancing, not enough
 * to become an arbitrary automation platform running unbounded agent turns.
 */

const MAX_ACTIVE_TASKS = 20;
const MIN_INTERVAL_MS = 60 * 60 * 1000; // 1 hour floor
const SCHEDULABLE_TOOLS = new Set(['xdex_swap', 'xdex_route_swap', 'x1_send_xnt']);

export class AgentSchedule {
    /** @param {object} opts - { memory, permissions } */
    constructor({ memory, permissions }) {
        this.memory = memory;
        this.permissions = permissions;
    }

    // Resolved lazily every call — memory.state can be wholesale replaced by
    // load()/restoreFromIPFS(), and a cached reference would silently go stale.
    get _s() {
        if (!this.memory.state.schedule) this.memory.state.schedule = [];
        return this.memory.state.schedule;
    }

    list() { return this._s.slice(); }

    /**
     * Owner-only: schedule a tool to run repeatedly.
     * @returns {object} the stored task
     */
    add(byContactId, { tool, args, intervalMs, maxRuns, label = '' } = {}) {
        if (!this.permissions.isOwner(byContactId)) throw new Error('only the owner can schedule recurring actions');
        if (!SCHEDULABLE_TOOLS.has(tool)) {
            throw new Error(`"${tool}" cannot be scheduled — only ${[...SCHEDULABLE_TOOLS].join(', ')} are allowed`);
        }
        const interval = Number(intervalMs);
        if (!(interval >= MIN_INTERVAL_MS)) {
            throw new Error(`intervalMs must be at least ${MIN_INTERVAL_MS} (1 hour) — this is for periodic strategies like DCA, not a general-purpose cron`);
        }
        if (this._s.filter((t) => t.active).length >= MAX_ACTIVE_TASKS) {
            throw new Error(`at most ${MAX_ACTIVE_TASKS} active scheduled tasks are allowed — cancel one first`);
        }
        const task = {
            id: `sch_${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`,
            tool, args: args && typeof args === 'object' ? args : {},
            intervalMs: interval,
            maxRuns: maxRuns ? Math.max(1, Number(maxRuns)) : 0, // 0 = unlimited
            runCount: 0,
            label: String(label || '').slice(0, 100),
            active: true,
            createdBy: byContactId,
            createdAt: Date.now(),
            nextRunAt: Date.now() + interval,
            lastRunAt: 0,
            lastResult: '',
            lastOk: null,
        };
        this._s.push(task);
        this.memory.touch();
        return task;
    }

    /** Owner-only: stop a scheduled task (history is kept, not deleted). */
    cancel(byContactId, id) {
        if (!this.permissions.isOwner(byContactId)) throw new Error('only the owner can cancel scheduled actions');
        const t = this._s.find((x) => x.id === id);
        if (!t || !t.active) return false;
        t.active = false;
        this.memory.touch();
        return true;
    }

    /**
     * Tasks whose nextRunAt has passed — the runtime's cue to execute them.
     * Excludes tasks already in flight (see startRun/markRun): x1_send_xnt and
     * xdex swaps poll for confirmation for up to ~60s, the same order of magnitude
     * as the heartbeat interval, so without this a task still mid-execution on one
     * tick would look "due" again on the next tick and get dispatched a second time
     * concurrently — a real duplicate signed transaction, no attacker required, pure
     * ordinary RPC latency.
     */
    dueTasks(now = Date.now()) {
        return this._s.filter((t) => t.active && !t._running && t.nextRunAt <= now);
    }

    /** Mark a task as in-flight — call BEFORE dispatching it, synchronously, so a
     *  concurrent heartbeat tick can never observe it as due while it's running. */
    startRun(id) {
        const t = this._s.find((x) => x.id === id);
        if (t) t._running = true;
    }

    /**
     * Record the outcome of a run and advance the schedule. Called by the runtime
     * AFTER dispatching the task through the tool registry (success or failure — a
     * failed run still needs its nextRunAt advanced, or it would fire every heartbeat
     * tick forever). Always clears the in-flight flag, including on failure, so a
     * thrown error doesn't leave the task permanently stuck as "running" forever.
     */
    markRun(id, { ok, result } = {}) {
        const t = this._s.find((x) => x.id === id);
        if (!t) return;
        t._running = false;
        t.runCount += 1;
        t.lastRunAt = Date.now();
        t.lastOk = !!ok;
        t.lastResult = String(result ?? '').slice(0, 400);
        // From actual run time, not the missed schedule slot — avoids a pileup of
        // instant re-fires if the process was down for a while.
        t.nextRunAt = Date.now() + t.intervalMs;
        if (t.maxRuns && t.runCount >= t.maxRuns) t.active = false;
        this.memory.touch();
    }

    /** One line for the system prompt — presence only, detail lives in the tool. */
    promptSummary() {
        const active = this._s.filter((t) => t.active);
        if (!active.length) return null;
        return `Your owner has ${active.length} recurring scheduled action(s) configured (e.g. periodic DCA) — `
            + `these run automatically on a timer through the same policy/permission checks as a live request; `
            + `use agent_schedule_list if asked about them.`;
    }
}

/** Owner-facing scheduling tools. Handlers re-check the VERIFIED sender from ctx. */
export function buildScheduleTools(schedule) {
    return [
        {
            name: 'agent_schedule_add',
            description: 'OWNER ONLY: schedule a tool to run repeatedly on a fixed interval while you\'re away '
                + '(e.g. "swap 5 XNT for USDC.x every 7 days" = dollar-cost averaging). Minimum interval 1 hour. '
                + 'Only xdex_swap, xdex_route_swap, and x1_send_xnt can be scheduled. Every run is checked against '
                + 'the owner policy and permissions exactly like a live request — this does not raise any limit, '
                + 'it just runs the same checks on a timer. If a run would need an interactive "confirm" (policy '
                + 'confirmAboveXnt), it is refused rather than held, since no one is there to confirm it.',
            parameters: {
                type: 'object',
                properties: {
                    tool: { type: 'string', description: 'xdex_swap | xdex_route_swap | x1_send_xnt' },
                    args: { type: 'object', description: 'arguments for that tool, exactly as you would call it directly' },
                    intervalMs: { type: 'number', description: 'milliseconds between runs (minimum 3600000 = 1 hour; 86400000 = 1 day; 604800000 = 1 week)' },
                    maxRuns: { type: 'number', description: 'optional: auto-stop after this many runs (omit for unlimited)' },
                    label: { type: 'string', description: 'optional human label, e.g. "weekly XNT DCA"' },
                },
                required: ['tool', 'args', 'intervalMs'],
            },
            handler: async (args, ctx = {}) => {
                const t = schedule.add(ctx.senderContactId, args);
                return { scheduled: true, id: t.id, tool: t.tool, intervalMs: t.intervalMs, nextRunAt: t.nextRunAt, maxRuns: t.maxRuns || 'unlimited' };
            },
        },
        {
            name: 'agent_schedule_list',
            description: 'OWNER ONLY: list scheduled recurring actions, including last-run result and next run time.',
            parameters: { type: 'object', properties: {} },
            handler: async (_args, ctx = {}) => {
                if (!schedule.permissions.isOwner(ctx.senderContactId)) throw new Error('only the owner can view scheduled actions');
                return { tasks: schedule.list() };
            },
        },
        {
            name: 'agent_schedule_cancel',
            description: 'OWNER ONLY: cancel a scheduled recurring action by id (see agent_schedule_list for ids).',
            parameters: { type: 'object', properties: { id: { type: 'string' } }, required: ['id'] },
            handler: async ({ id }, ctx = {}) => {
                const ok = schedule.cancel(ctx.senderContactId, id);
                return { cancelled: ok, id };
            },
        },
    ];
}
