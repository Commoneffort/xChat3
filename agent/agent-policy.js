/**
 * agent-policy.js — Owner-signed trading/spending policy, enforced in the runtime.
 *
 * The owner sets a structured policy ("max slippage 0.5%, max position 5%, confirm
 * above 500 XNT, only these mints…") and EVERY proposed spend/swap is checked
 * against it in the tool handler BEFORE anything is signed — same enforcement point
 * and trust model as agent-permissions.js (Ed25519-verified sender, never the
 * prompt). Unlike per-member grants, the policy binds the agent GLOBALLY — it
 * applies to the owner too (it's the fat-finger guard, not an authority rule).
 *
 * Honesty split — two kinds of rule:
 *   ENFORCED (structured fields): maxSlippageBps, maxPriceImpactBps, maxPositionPct
 *   (single swap's XNT value as % of the agent's XNT balance), maxPerTxXnt,
 *   confirmAboveXnt (owner must reply with "confirm"), allowedMints / deniedMints.
 *   These are checked in code; the model cannot override them.
 *
 *   ADVISORY (rules[]: free text like "never trade memecoins"): injected into the
 *   system prompt as owner instructions. The LLM follows them, but they are NOT a
 *   cryptographic guarantee — anything that must be guaranteed belongs in the
 *   structured fields (e.g. express "no memecoins" as an allowedMints whitelist).
 *
 * Persistence: the policy lives in AgentMemory.state.policy — AES-256-GCM encrypted
 * at rest, IPFS-snapshotted as ciphertext, moves with the seed. When set from the
 * management panel the owner's client attaches a detached Ed25519 signature over the
 * canonical policy JSON (audit trail); when set via chat, authority comes from the
 * verified signature on the triggering message itself (recorded as setBy/setAt).
 *
 * Confirmation flow (confirmAboveXnt): an above-threshold action is HELD (10 min),
 * not executed; the agent tells the chat what it needs. Executing it requires a NEW
 * message from the owner whose own Ed25519-verified content contains the word
 * "confirm" — the runtime checks the verified sender AND the actual signed message
 * text (ctx.messageContent), so the model cannot fabricate a confirmation.
 */

const CONFIRM_TTL_MS = 10 * 60 * 1000;
// "confirm" must appear (anywhere — "ok CONFIRM it" is a normal reply, not just a bare
// "confirm"), but not be directly negated ("no, don't confirm that" must NOT release the
// hold). A plain \bconfirm\b substring match alone accepted any message merely mentioning
// the word, including an explicit refusal.
const CONFIRM_RE = /\bconfirm\b/i;
const CONFIRM_NEGATED_RE = /\b(?:don'?t|do\s+not|won'?t|will\s+not|never|not|no|cancel|stop)\b[\s,]*confirm/i;
function isRealConfirmation(text) {
    const s = String(text || '');
    return CONFIRM_RE.test(s) && !CONFIRM_NEGATED_RE.test(s);
}

export function canonicalPolicyJson(p) {
    // Stable field order → stable bytes → verifiable detached signature.
    const ordered = {};
    for (const k of ['v', 'maxSlippageBps', 'maxPriceImpactBps', 'maxPositionPct', 'maxPerTxXnt',
        'confirmAboveXnt', 'allowedMints', 'deniedMints', 'minPoolLiquidityXnt', 'rules', 'setBy', 'setAt']) {
        if (p[k] !== undefined && p[k] !== null) ordered[k] = p[k];
    }
    return JSON.stringify(ordered);
}

function num(v, { min = 0, max = Infinity } = {}) {
    if (v === undefined || v === null || v === '') return undefined;
    const n = Number(v);
    if (!Number.isFinite(n) || n < min || n > max) throw new Error(`invalid policy value: ${v}`);
    return n;
}
function mintList(v) {
    if (v === undefined || v === null) return undefined;
    const arr = Array.isArray(v) ? v : String(v).split(/[\s,]+/);
    return arr.map((m) => String(m).trim()).filter(Boolean).slice(0, 50);
}

export class AgentPolicy {
    /** @param {object} opts - { memory, permissions } */
    constructor({ memory, permissions }) {
        this.memory = memory;
        this.permissions = permissions;
        this._pending = null; // held above-threshold action (in-RAM; expires)
    }

    get policy() { return this.memory.state.policy || null; }

    /** Owner-only: merge the provided structured fields into the policy. */
    set(byContactId, fields = {}) {
        if (!this.permissions.isOwner(byContactId)) throw new Error('only the owner can set the policy');
        if (fields.clear) { delete this.memory.state.policy; this.memory.touch(); return null; }
        // Pure signature attach (the panel signs the canonical JSON AFTER the fields
        // are stored) — must not re-stamp setAt, or the signature would not verify.
        if (fields.ownerSig && Object.keys(fields).length === 1) {
            const cur = this.policy;
            if (!cur) throw new Error('no policy to sign');
            cur.ownerSig = String(fields.ownerSig);
            this.memory.touch();
            return cur;
        }
        const cur = this.policy || { v: 1 };
        const next = {
            ...cur,
            maxSlippageBps:    fields.maxSlippageBps    !== undefined ? num(fields.maxSlippageBps,    { min: 1, max: 10000 }) : cur.maxSlippageBps,
            maxPriceImpactBps: fields.maxPriceImpactBps !== undefined ? num(fields.maxPriceImpactBps, { min: 1, max: 10000 }) : cur.maxPriceImpactBps,
            maxPositionPct:    fields.maxPositionPct    !== undefined ? num(fields.maxPositionPct,    { min: 0.01, max: 100 }) : cur.maxPositionPct,
            maxPerTxXnt:       fields.maxPerTxXnt       !== undefined ? num(fields.maxPerTxXnt,       { min: 0 }) : cur.maxPerTxXnt,
            confirmAboveXnt:   fields.confirmAboveXnt   !== undefined ? num(fields.confirmAboveXnt,   { min: 0 }) : cur.confirmAboveXnt,
            allowedMints:      fields.allowedMints      !== undefined ? mintList(fields.allowedMints) : cur.allowedMints,
            deniedMints:       fields.deniedMints       !== undefined ? mintList(fields.deniedMints)  : cur.deniedMints,
            minPoolLiquidityXnt: fields.minPoolLiquidityXnt !== undefined ? num(fields.minPoolLiquidityXnt, { min: 0 }) : cur.minPoolLiquidityXnt,
            rules:             fields.rules             !== undefined
                ? (Array.isArray(fields.rules) ? fields.rules : [String(fields.rules)]).map((r) => String(r).slice(0, 300)).slice(0, 20)
                : cur.rules,
            setBy: byContactId,
            setAt: Date.now(),
        };
        if (fields.ownerSig) next.ownerSig = String(fields.ownerSig); // detached sig from the panel (audit)
        this.memory.state.policy = next;
        this.memory.touch();
        return next;
    }

    _mintAllowed(mint, nativeMint) {
        const p = this.policy;
        if (!p || !mint) return true;
        if (Array.isArray(p.deniedMints) && p.deniedMints.includes(mint)) return false;
        if (Array.isArray(p.allowedMints) && p.allowedMints.length > 0) {
            return mint === nativeMint || p.allowedMints.includes(mint);
        }
        return true;
    }

    /**
     * Check an XNT transfer against the policy. Throws on hard violation.
     * @returns {{ needsConfirmation: boolean }}
     */
    checkTransfer({ amountXnt, confirmed = false }) {
        const p = this.policy;
        if (!p) return { needsConfirmation: false };
        if (p.maxPerTxXnt !== undefined && amountXnt > p.maxPerTxXnt) {
            throw new Error(`policy: ${amountXnt} XNT exceeds the owner-set per-transaction limit of ${p.maxPerTxXnt} XNT (applies to everyone, including the owner)`);
        }
        return { needsConfirmation: !confirmed && p.confirmAboveXnt !== undefined && amountXnt > p.confirmAboveXnt };
    }

    /**
     * Check a swap against the policy. Throws on hard violation. May clamp slippage.
     * @returns {{ needsConfirmation: boolean, slippageBps: number, maxPriceImpactBps: number }}
     */
    checkSwap({ inputMint, outputMint, xntValue, slippageBps, maxPriceImpactBps, walletXnt, nativeMint, nativeLiquidityXnt, confirmed = false }) {
        const p = this.policy;
        let slip = slippageBps, impact = maxPriceImpactBps;
        if (!p) return { needsConfirmation: false, slippageBps: slip, maxPriceImpactBps: impact };
        if (!this._mintAllowed(inputMint, nativeMint)) throw new Error(`policy: mint ${inputMint} is not on the owner's allowed list`);
        if (!this._mintAllowed(outputMint, nativeMint)) throw new Error(`policy: mint ${outputMint} is not on the owner's allowed list`);
        // Owner can only RAISE the bar above the runtime's own hardcoded dust-pool floor
        // (enforced separately in tools-xdex.js / xchat-browser-agent.js regardless of
        // whether a policy is even set) — this field never lowers it.
        if (p.minPoolLiquidityXnt !== undefined && nativeLiquidityXnt !== null && nativeLiquidityXnt !== undefined && nativeLiquidityXnt < p.minPoolLiquidityXnt) {
            throw new Error(`policy: this pool's native-XNT liquidity (${nativeLiquidityXnt.toFixed(3)} XNT) is below the owner-set minimum of ${p.minPoolLiquidityXnt} XNT — thin pools are easy to manipulate`);
        }
        if (p.maxSlippageBps !== undefined) slip = Math.min(slip, p.maxSlippageBps);
        if (p.maxPriceImpactBps !== undefined) impact = Math.min(impact, p.maxPriceImpactBps);
        if (p.maxPerTxXnt !== undefined && xntValue !== null && xntValue > p.maxPerTxXnt) {
            throw new Error(`policy: XNT value ${xntValue} exceeds the owner-set per-transaction limit of ${p.maxPerTxXnt} XNT`);
        }
        if (p.maxPositionPct !== undefined && xntValue !== null && Number.isFinite(walletXnt) && walletXnt > 0) {
            const pct = (xntValue / walletXnt) * 100;
            if (pct > p.maxPositionPct) {
                throw new Error(`policy: this trade is ${pct.toFixed(1)}% of the agent's ${walletXnt.toFixed(3)} XNT balance — the owner capped position size at ${p.maxPositionPct}%`);
            }
        }
        return {
            needsConfirmation: !confirmed && p.confirmAboveXnt !== undefined && xntValue !== null && xntValue > p.confirmAboveXnt,
            slippageBps: slip, maxPriceImpactBps: impact,
        };
    }

    // ── Above-threshold confirmation hold ────────────────────────────────────────
    hold({ tool, args, xntValue, requestedBy }) {
        this._pending = { tool, args, xntValue, requestedBy, at: Date.now() };
        const p = this.policy;
        return `HELD FOR CONFIRMATION: this action moves ${xntValue} XNT, above the owner's `
            + `confirm-threshold of ${p?.confirmAboveXnt} XNT. Tell the chat the action is held; `
            + `the OWNER must send a new message containing the word "confirm" (within 10 minutes) to execute it.`;
    }

    /** Owner-only, checked against the verified sender AND their signed message text. */
    takeConfirmed(byContactId, messageContent) {
        if (!this.permissions.isOwner(byContactId)) throw new Error('only the owner can confirm a held action');
        if (!isRealConfirmation(messageContent)) {
            throw new Error('confirmation refused: the owner\'s own message must contain the word "confirm" (and not negate it, e.g. "don\'t confirm") — the runtime checks the signed message text, not the model\'s claim');
        }
        const pend = this._pending;
        if (!pend) throw new Error('nothing is held for confirmation');
        if (Date.now() - pend.at > CONFIRM_TTL_MS) { this._pending = null; throw new Error('the held action expired (10 min) — request it again'); }
        this._pending = null;
        return pend;
    }

    /** One paragraph for the system prompt: enforced limits + advisory rules. */
    promptSummary() {
        const p = this.policy;
        if (!p) return null;
        const lims = [];
        if (p.maxSlippageBps !== undefined) lims.push(`max slippage ${p.maxSlippageBps} bps`);
        if (p.maxPriceImpactBps !== undefined) lims.push(`max price impact ${p.maxPriceImpactBps} bps`);
        if (p.maxPositionPct !== undefined) lims.push(`max position ${p.maxPositionPct}% of your XNT balance per trade`);
        if (p.maxPerTxXnt !== undefined) lims.push(`max ${p.maxPerTxXnt} XNT per transaction (everyone, including the owner)`);
        if (p.confirmAboveXnt !== undefined) lims.push(`actions above ${p.confirmAboveXnt} XNT are held until the owner replies "confirm"`);
        if (Array.isArray(p.allowedMints) && p.allowedMints.length) lims.push(`trading restricted to ${p.allowedMints.length} owner-approved mints (+ native XNT)`);
        if (Array.isArray(p.deniedMints) && p.deniedMints.length) lims.push(`${p.deniedMints.length} mints are blocked`);
        if (p.minPoolLiquidityXnt !== undefined) lims.push(`pools must have at least ${p.minPoolLiquidityXnt} XNT of native-side liquidity`);
        let out = lims.length
            ? `Your owner set a TRADING POLICY, enforced by your runtime (you cannot override it): ${lims.join('; ')}. If a tool refuses on policy grounds, relay the refusal honestly.`
            : '';
        if (Array.isArray(p.rules) && p.rules.length) {
            out += `${out ? ' ' : ''}Additional owner rules you must follow (advisory — honour them strictly):\n- ${p.rules.join('\n- ')}`;
        }
        return out || null;
    }
}

/** Owner-facing policy tools. Handlers re-check the VERIFIED sender from ctx. */
export function buildPolicyTools(policy, getRegistry) {
    return [
        {
            name: 'agent_set_policy',
            description: 'OWNER ONLY: set or update the runtime-enforced trading policy. Structured fields are '
                + 'enforced in code (slippage/impact caps, position %, per-tx XNT cap, confirm-above threshold, '
                + 'mint allow/deny lists); free-text "rules" are advisory instructions you follow. Pass clear=true to wipe.',
            parameters: {
                type: 'object',
                properties: {
                    maxSlippageBps: { type: 'number' }, maxPriceImpactBps: { type: 'number' },
                    maxPositionPct: { type: 'number', description: 'max % of the agent XNT balance per trade' },
                    maxPerTxXnt: { type: 'number' }, confirmAboveXnt: { type: 'number' },
                    allowedMints: { type: 'array', items: { type: 'string' } },
                    deniedMints: { type: 'array', items: { type: 'string' } },
                    minPoolLiquidityXnt: { type: 'number', description: 'refuse swaps through pools whose native-XNT-side liquidity is below this (raises, never lowers, the runtime\'s own hardcoded dust-pool floor)' },
                    rules: { type: 'array', items: { type: 'string' }, description: 'free-text advisory rules' },
                    clear: { type: 'boolean' },
                },
            },
            handler: async (args, ctx = {}) => {
                const p = policy.set(ctx.senderContactId, args);
                return p ? { policySet: true, policy: p } : { policyCleared: true };
            },
        },
        {
            name: 'agent_get_policy',
            description: 'Show the owner-set trading policy (enforced limits + advisory rules). Anyone may view it.',
            parameters: { type: 'object', properties: {} },
            handler: async () => policy.policy ? { policy: policy.policy } : { policy: null, note: 'no policy set — only permission grants and global caps apply' },
        },
        {
            name: 'agent_confirm_action',
            description: 'Execute the action currently held for above-threshold confirmation. Only works when the '
                + 'OWNER\'s own current message contains the word "confirm" — the runtime verifies both; you cannot fake it.',
            parameters: { type: 'object', properties: {} },
            handler: async (_args, ctx = {}) => {
                const pend = policy.takeConfirmed(ctx.senderContactId, ctx.messageContent);
                const registry = getRegistry();
                // Re-dispatch as the ORIGINAL requester, not the confirming owner — otherwise
                // a granted (non-owner) member's held action would execute uncapped (as the
                // owner) once confirmed, silently discarding their perTx/daily budget and
                // misattributing the spend in the ledger. The owner's confirmation authorizes
                // release of the hold; it does not grant the requester the owner's spending power.
                return registry.call(pend.tool, pend.args, {
                    ...ctx,
                    senderContactId: pend.requestedBy,
                    confirmedBy: ctx.senderContactId,
                    confirmedAction: true,
                });
            },
        },
    ];
}
