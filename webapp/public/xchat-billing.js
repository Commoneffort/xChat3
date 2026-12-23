/**
 * xchat-billing.js — let strangers use a hosted agent, free within a quota or paid in XNT.
 * Shared by the browser agent and the Node agent (agent/agent-billing.js re-exports it),
 * so both charge, refund and verify payments identically.
 *
 * Off unless config `billing` is set. The owner decides everything: price per message
 * (0 = free), free messages per person per day, and where payments go (default: the
 * agent's own wallet). Ark members and the owner are never billed.
 *
 * PAYMENT WITHOUT A MEMO OR AN ESCROW
 *   `/buy N` creates an invoice for THIS sender: N × price plus a random tag of up to
 *   0.000999999 XNT, so every open invoice has a unique exact amount. The buyer sends a
 *   plain XNT transfer of exactly that amount to the pay-to address; `/paid` makes the
 *   agent read that address's recent transactions and credit the invoice whose amount
 *   matches. Credit goes to whoever OWNS the invoice, so watching the chain and racing to
 *   claim someone else's transfer gets nothing. Each transaction is used once.
 *   No memo means nothing on chain links the payment to a contactId; the agent's owner
 *   does see which wallet paid (unavoidable — it received the money). Both are stated to
 *   the buyer. Refunds are the owner's decision; there is no escrow.
 */
import { xntToLamportsExact } from './xchat-market.js?v=20261222b';

// Web Crypto exists in browsers and in Node ≥ 19 (globalThis.crypto).
const _rand = (n) => {   // uniform integer in [0, n), no modulo bias
    const a = new Uint32Array(1), lim = Math.floor(0x100000000 / n) * n;
    do { globalThis.crypto.getRandomValues(a); } while (a[0] >= lim);
    return a[0] % n;
};
const _hex = (bytes) => [...globalThis.crypto.getRandomValues(new Uint8Array(bytes))].map((b) => b.toString(16).padStart(2, '0')).join('');

const INVOICE_TTL_MS = 60 * 60 * 1000;      // pay within this (plus PAY_GRACE_MS)
const PAY_GRACE_MS = 15 * 60 * 1000;
// A paid invoice stays claimable this long after it expired, so a buyer whose /paid reached
// an agent that was offline (or whose model was down) still gets credited when it is back.
const CLAIM_WINDOW_MS = 7 * 24 * 3600 * 1000;
const USED_SIG_TTL_MS = 14 * 24 * 3600 * 1000;   // > CLAIM_WINDOW_MS: a transfer is never credited twice
const MAX_OPEN_INVOICES = 500;                   // unexpired, across all buyers
const MAX_KEPT_INVOICES = 5000;                  // including expired-but-claimable
const MAX_PER_BUYER = 5;
const SIG_PAGES = 5;                             // up to 5 × 1000 recent transactions scanned per /paid
const MAX_TX_FETCH = 60;
const MAX_BUY = 10_000;
const NOTICE_EVERY_MS = 60 * 60 * 1000;
const day = () => new Date().toISOString().slice(0, 10);
const fmt = (lamports) => {
    const s = BigInt(lamports).toString().padStart(10, '0');
    return (s.slice(0, -9) + '.' + s.slice(-9)).replace(/^0+(?=\d)/, '').replace(/\.?0+$/, '') || '0';
};

export class AgentBilling {
    /**
     * @param o.memory  AgentMemory (state persists encrypted, follows the seed)
     * @param o.cfg     { pricePerMessageXnt, freeMessagesPerDay, payTo }
     * @param o.rpc     async (method, params) => result
     */
    constructor({ memory, cfg, rpc }) {
        this.memory = memory;
        this.rpc = rpc;
        this.price = xntToLamportsExact(String(cfg.pricePerMessageXnt ?? '0'));
        this.freePerDay = Math.max(0, Math.min(10000, parseInt(cfg.freeMessagesPerDay ?? 0, 10) || 0));
        this.payTo = cfg.payTo;
        if (this.price > 0n && !/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(this.payTo || '')) throw new Error('billing.payTo must be a wallet address when the price is above 0');
    }
    get _b() {
        const s = this.memory.state;
        if (!s.billing) s.billing = { credits: {}, free: {}, invoices: {}, usedSigs: {}, notices: {}, earnedLamports: '0' };
        return s.billing;
    }
    _save() { this.memory.touch?.(); this.memory.saveLocal?.(); }
    get paid() { return this.price > 0n; }

    status(contactId) {
        const b = this._b;
        const f = b.free[contactId];
        const freeLeft = Math.max(0, this.freePerDay - (f?.day === day() ? f.used : 0));
        return { credits: b.credits[contactId] || 0, freeLeft };
    }

    priceText() {
        const parts = [];
        if (this.freePerDay) parts.push(`${this.freePerDay} free message${this.freePerDay === 1 ? '' : 's'} a day`);
        if (this.paid) parts.push(`then ${fmt(this.price)} XNT per message — send /buy <number of messages>`);
        return parts.join(', ') || 'no public access';
    }

    /**
     * Decide whether this sender's message may reach the model. Spends one free message or
     * one credit when it may. Returns { allow, charged?, notice? } — notice is sent at most
     * hourly. `charged` ('free' | 'credit') goes back to refund() if no answer is delivered.
     */
    admit(contactId) {
        const b = this._b;
        const st = this.status(contactId);
        if (st.freeLeft > 0) {
            const f = b.free[contactId]?.day === day() ? b.free[contactId] : { day: day(), used: 0 };
            f.used++; b.free[contactId] = f; this._save();
            return { allow: true, charged: 'free' };
        }
        if (st.credits > 0) {
            b.credits[contactId] = st.credits - 1;
            if (b.credits[contactId] === 0) delete b.credits[contactId];
            this._save();
            return { allow: true, charged: 'credit' };
        }
        const last = b.notices[contactId] || 0;
        if (Date.now() - last < NOTICE_EVERY_MS) return { allow: false };
        b.notices[contactId] = Date.now(); this._save();
        return { allow: false, notice: this.paid
            ? `You've used today's free messages. This agent costs ${fmt(this.price)} XNT per message. Send /buy <number> to get an invoice.`
            : 'You have used today\'s free messages for this agent. Try again tomorrow.' };
    }

    /** Give back what admit() took when the message got no answer (model down, timeout…). */
    refund(contactId, charged) {
        const b = this._b;
        if (charged === 'credit') b.credits[contactId] = (b.credits[contactId] || 0) + 1;
        else if (charged === 'free' && b.free[contactId]?.day === day() && b.free[contactId].used > 0) b.free[contactId].used--;
        else return;
        this._save();
    }

    /** `/buy N` → invoice. Returns { text, invoice }. */
    createInvoice(contactId, nRaw, opts = {}) {
        if (!this.paid) return { text: 'This agent is free — there is nothing to buy.' };
        const n = parseInt(nRaw, 10);
        if (!Number.isSafeInteger(n) || n < 1 || n > MAX_BUY) return { text: `Usage: /buy <1-${MAX_BUY}>` };
        const b = this._b;
        this._expire();
        const now = Date.now();
        if (Object.values(b.invoices).filter((i) => now <= i.expiresAt).length >= MAX_OPEN_INVOICES) return { text: 'Too many open invoices right now — try again in an hour.' };
        // Never evict to make room: a kept invoice may be paid and not yet claimed (the agent
        // was offline), and strangers can create invoices, so eviction would let them push a
        // real buyer's payment out. Full means no new invoices until old ones age out.
        if (Object.keys(b.invoices).length >= MAX_KEPT_INVOICES) return { text: 'This agent cannot take new invoices right now — try again later.' };
        // A buyer's earlier invoices are kept too. At the per-buyer cap, only invoices whose
        // pay window has CLOSED are dropped, and only after the caller ran a payment scan
        // (buy() does) — a paid one was credited and removed by that scan.
        const theirs = Object.values(b.invoices).filter((i) => i.contactId === contactId).sort((x, y) => x.createdAt - y.createdAt);
        if (theirs.length >= MAX_PER_BUYER) {
            const closed = theirs.filter((i) => now > i.expiresAt + PAY_GRACE_MS);
            if (!opts.scanned || theirs.length - closed.length >= MAX_PER_BUYER) {
                return { text: `You already have ${theirs.length} invoices waiting. Pay one and send /paid <signature>, or wait an hour.` };
            }
            while (theirs.length >= MAX_PER_BUYER && closed.length) { const old = closed.shift(); delete b.invoices[old.id]; theirs.splice(theirs.indexOf(old), 1); }
        }
        const taken = new Set(Object.values(b.invoices).map((i) => i.lamports));
        let lamports;
        do { lamports = (this.price * BigInt(n) + BigInt(1 + _rand(999_999))).toString(); } while (taken.has(lamports));
        const id = _hex(8);
        const invoice = { id, contactId, messages: n, lamports, payTo: this.payTo, createdAt: Date.now(), expiresAt: Date.now() + INVOICE_TTL_MS };
        b.invoices[id] = invoice; this._save();
        const amt = fmt(lamports);
        return {
            invoice,
            text: `Invoice for ${n} message${n === 1 ? '' : 's'}: send EXACTLY ${amt} XNT to\n${this.payTo}\n`
                + `within one hour, then send /paid. The odd amount is how the payment is matched to you — `
                + `pay a different amount and it can't be credited automatically. `
                + `The owner of this agent will see the wallet you pay from. Payments go straight to the owner; there is no escrow or automatic refund.`,
        };
    }

    _expire() {
        const b = this._b, now = Date.now();
        for (const [id, inv] of Object.entries(b.invoices)) if (now > inv.expiresAt + PAY_GRACE_MS + CLAIM_WINDOW_MS) delete b.invoices[id];
        for (const [sig, ts] of Object.entries(b.usedSigs)) if (now - ts > USED_SIG_TTL_MS) delete b.usedSigs[sig];
    }

    /** True when this buyer is at the per-buyer invoice cap (so /buy should scan first). */
    atCap(contactId) {
        return Object.values(this._b.invoices).filter((i) => i.contactId === contactId).length >= MAX_PER_BUYER;
    }

    /**
     * Read-only: find transactions that pay this sender's invoices. Touches no state, so a
     * caller that holds a lock around state can run it OUTSIDE the lock and then apply the
     * result inside it (applyPayments re-checks everything). With a signature hint (the web
     * app and kchat send one) that transaction is checked directly, so a flood of other
     * transfers to the same address can't hide it; otherwise recent ones are scanned.
     * Returns [{ sig, invoiceId }].
     */
    async findPayments(contactId, sigHint = null) {
        const b = this._b;
        const now = Date.now();
        const live = (i) => now <= i.expiresAt + PAY_GRACE_MS + CLAIM_WINDOW_MS;
        const mine = Object.values(b.invoices).filter((i) => i.contactId === contactId && live(i));
        if (!mine.length) return [];
        const oldest = Math.min(...mine.map((i) => i.createdAt)) - 60_000;
        const candidates = [];
        const hint = typeof sigHint === 'string' && /^[1-9A-HJ-NP-Za-km-z]{64,90}$/.test(sigHint) ? sigHint : null;
        if (hint && !b.usedSigs[hint]) candidates.push(hint);
        let before;
        for (let page = 0; page < SIG_PAGES && !hint; page++) {
            const sigs = await this.rpc('getSignaturesForAddress', [this.payTo, { limit: 1000, commitment: 'confirmed', ...(before ? { before } : {}) }]);
            if (!Array.isArray(sigs) || !sigs.length) break;
            for (const s of sigs) {
                if (s.err || b.usedSigs[s.signature] || !s.blockTime) continue;
                if (mine.some((inv) => inWindow(inv, s.blockTime * 1000))) candidates.push(s.signature);
            }
            before = sigs[sigs.length - 1].signature;
            const last = sigs[sigs.length - 1].blockTime;
            if (sigs.length < 1000 || (last && last * 1000 < oldest)) break;
        }
        const found = []; const usedInv = new Set();
        for (const sig of candidates.slice(0, MAX_TX_FETCH)) {
            const tx = await this.rpc('getTransaction', [sig, { encoding: 'jsonParsed', commitment: 'confirmed', maxSupportedTransactionVersion: 0 }]).catch(() => null);
            if (!tx || tx.meta?.err) continue;
            // No block time means we can't tell when it was paid — an old transfer could then
            // match a new invoice once its signature has left usedSigs. Skip it.
            if (!tx.blockTime) continue;
            const t = tx.blockTime * 1000;
            const inv = mine.find((i) => !usedInv.has(i.id) && inWindow(i, t) && transfersExactly(tx, this.payTo, i.lamports));
            if (!inv) continue;
            usedInv.add(inv.id);
            found.push({ sig, invoiceId: inv.id });
        }
        return found;
    }

    /**
     * Credit what findPayments found. Synchronous; re-checks that each signature is unused and
     * each invoice still exists and belongs to this sender, so a concurrent claim (or a stale
     * result) can never credit the same payment twice. Returns the number of messages credited.
     */
    applyPayments(contactId, found) {
        const b = this._b;
        let credited = 0;
        for (const { sig, invoiceId } of found || []) {
            const inv = b.invoices[invoiceId];
            if (!inv || inv.contactId !== contactId || b.usedSigs[sig]) continue;
            b.usedSigs[sig] = Date.now();
            b.credits[contactId] = (b.credits[contactId] || 0) + inv.messages;
            b.earnedLamports = (BigInt(b.earnedLamports || '0') + BigInt(inv.lamports)).toString();
            delete b.invoices[invoiceId];
            credited += inv.messages;
        }
        if (credited) this._save();
        return credited;
    }

    claimText(contactId, credited, hadInvoices) {
        if (credited) return `Payment found — ${credited} message${credited === 1 ? '' : 's'} added. You now have ${this._b.credits[contactId]}.`;
        if (!hadInvoices) return 'You have no open invoice. Send /buy <number> first.';
        return 'No matching payment yet. Transfers take a few seconds to confirm — send /paid again in a moment (add the transaction signature: /paid <signature>). The amount must be exact.';
    }

    /** `/paid [signature]` for a runtime whose state is not shared with another process. */
    async claim(contactId, sigHint = null) {
        this._expire();
        const had = Object.values(this._b.invoices).some((i) => i.contactId === contactId);
        const found = await this.findPayments(contactId, sigHint);
        const credited = this.applyPayments(contactId, found);
        return { text: this.claimText(contactId, credited, had), credited, signature: credited ? found[found.length - 1].sig : null };
    }

    /** `/buy N`: at the per-buyer cap, look for payments first so a paid invoice is never dropped. */
    async buy(contactId, nRaw) {
        if (this.paid && this.atCap(contactId)) {
            this._expire();
            this.applyPayments(contactId, await this.findPayments(contactId));
            return this.createInvoice(contactId, nRaw, { scanned: true });
        }
        return this.createInvoice(contactId, nRaw);
    }
}

// A payment counts only if it landed between its invoice's creation and expiry (+grace).
const inWindow = (inv, t) => t >= inv.createdAt - 60_000 && t <= inv.expiresAt + PAY_GRACE_MS;

/** True if `tx` (jsonParsed) contains a plain System transfer of exactly `lamports` to `to`. */
export function transfersExactly(tx, to, lamports) {
    const want = BigInt(lamports);
    const all = [...(tx.transaction?.message?.instructions || []), ...((tx.meta?.innerInstructions || []).flatMap((i) => i.instructions || []))];
    return all.some((ix) => ix.program === 'system' && ix.parsed?.type === 'transfer'
        && ix.parsed.info?.destination === to && BigInt(ix.parsed.info?.lamports ?? -1) === want);
}

export { fmt as formatLamports };
