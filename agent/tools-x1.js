/**
 * tools-x1.js — X1 (Solana-SVM) chain tools for the agent.
 *
 * Read tools are always safe and default-on. Write tools (spending XNT) are OPT-IN
 * (config `tools.allowSigning`) and use the agent's OWN wallet (derived from its seed,
 * see agent-identity.js `walletSeed`) — the user funds that address; the agent never
 * touches the user's wallet.
 *
 * All RPC goes through the relay's method-allowlisted /api/rpc proxy (IP-privacy; can
 * point at the operator's own validator). Transaction *construction/signing* happens
 * offline in this process; only the already-signed, serialized tx is sent via RPC — so
 * the agent's wallet secret never leaves the machine.
 */

import { makeRpc, makeVerifyRpc } from './agent-anchor.js';
import { Keypair, SystemProgram, Transaction, PublicKey } from '@solana/web3.js';
import { httpRequest } from './agent-http.js';
import { assertNoWebTaint } from './tools-browse.js';

const LAMPORTS_PER_XNT = 1_000_000_000;

// Small, hand-curated, VERIFIED token symbol -> mint map — deliberately NOT a live lookup
// against a third-party API (e.g. an explorer/portfolio-tracker site). This project's
// established rule for anything that determines where funds actually go is "verified
// interface or refuse" (see the unverified router program and the bridge write path,
// both deliberately left unimplemented rather than guessed) — a compromised or simply
// wrong third-party symbol->mint response could point "USDC.x" at a scam token with a
// similar name, and the agent would trade against it as if it were the real thing.
// Every entry here is a mint already independently verified and used elsewhere in this
// codebase (tools-bridge.js BRIDGE_KNOWN_MINTS, tools-xdex.js USDC_MINT). Extend this
// list by hand as more mints get verified — never by wiring in a live external API.
const KNOWN_TOKEN_MINTS = {
    'xnt': 'So11111111111111111111111111111111111111112',
    'wxnt': 'So11111111111111111111111111111111111111112',
    'native': 'So11111111111111111111111111111111111111112',
    'usdc.x': 'B69chRzqzDCmdB5WYB8NRu5Yv5ZA95ABiZcdzCgGm9Tq',
    'usdc': 'B69chRzqzDCmdB5WYB8NRu5Yv5ZA95ABiZcdzCgGm9Tq',
};

/**
 * Build the X1 tool set.
 * @param {object} opts
 *   - apiBase:  relay API base (for /api/rpc)
 *   - insecure: accept self-signed relay cert (dev)
 *   - walletSeed: Uint8Array(32) — agent wallet seed (from identity)
 *   - allowSigning: boolean — enable XNT transfers
 *   - maxXntPerTx: number — safety cap on a single transfer
 *   - permissions: AgentPermissions — owner/per-member spend authorization (see
 *     agent-permissions.js). When present, x1_send_xnt enforces it against the
 *     Ed25519-verified sender in ctx BEFORE signing; the model cannot bypass it.
 * @returns {Array} tool definitions for ToolRegistry
 */
export function buildX1Tools({ apiBase, insecure = false, walletSeed, allowSigning = false, maxXntPerTx = 1, permissions = null, policy = null }) {
    const wallet = walletSeed ? Keypair.fromSeed(walletSeed.slice(0, 32)) : null;

    const X1RADIO_BASE = 'https://x1radio.vercel.app';
    async function radioGet(path) {
        const res = await fetch(`${X1RADIO_BASE}${path}`, { signal: AbortSignal.timeout(15000) });
        if (!res.ok) throw new Error(`x1radio ${res.status}`);
        return res.json();
    }

    // Reads that decide something (balances, pool reserves, transactions) and sends go to the
    // public X1 RPC, never through the relay, which could forge them. Pool discovery is the
    // one exception (public RPCs may refuse program scans); every pool found is re-read here.
    const _verify = makeVerifyRpc({ apiBase, insecure });
    const _relay = makeRpc({ apiBase, insecure });
    async function rpc(method, params = []) {
        return (method === 'getProgramAccounts' ? _relay : _verify)(method, params);
    }

    const tools = [
        {
            name: 'x1_get_balance',
            description: 'Get the XNT balance of an X1 wallet address. Returns XNT (not lamports).',
            parameters: { type: 'object', properties: { address: { type: 'string', description: 'base58 X1 address' } }, required: ['address'] },
            handler: async ({ address }) => {
                new PublicKey(address); // validate
                const r = await rpc('getBalance', [address]);
                const lamports = r?.value ?? 0;
                return { address, xnt: lamports / LAMPORTS_PER_XNT, lamports };
            },
        },
        {
            name: 'x1_get_transaction',
            description: 'Look up the status/summary of an X1 transaction by signature.',
            parameters: { type: 'object', properties: { signature: { type: 'string' } }, required: ['signature'] },
            handler: async ({ signature }) => {
                const r = await rpc('getSignatureStatuses', [[signature], { searchTransactionHistory: true }]);
                const s = r?.value?.[0];
                if (!s) return { signature, found: false };
                return { signature, found: true, confirmationStatus: s.confirmationStatus, slot: s.slot, err: s.err || null };
            },
        },
        {
            name: 'x1_get_token_balance',
            description: 'Get the SPL token balance of a specific token account address on X1.',
            parameters: { type: 'object', properties: { tokenAccount: { type: 'string' } }, required: ['tokenAccount'] },
            handler: async ({ tokenAccount }) => {
                new PublicKey(tokenAccount);
                const r = await rpc('getTokenAccountBalance', [tokenAccount]);
                return r?.value || { error: 'no balance' };
            },
        },
        {
            name: 'x1_recent_activity',
            description: 'List recent transaction signatures for an X1 address (most recent first).',
            parameters: { type: 'object', properties: { address: { type: 'string' }, limit: { type: 'number', description: '1-20' } }, required: ['address'] },
            handler: async ({ address, limit = 10 }) => {
                new PublicKey(address);
                const r = await rpc('getSignaturesForAddress', [address, { limit: Math.min(Math.max(1, limit | 0), 20) }]);
                return (r || []).map((x) => ({ signature: x.signature, slot: x.slot, err: x.err || null, blockTime: x.blockTime || null }));
            },
        },
        {
            name: 'x1_get_account',
            description: 'Fetch an X1 account: owner program, lamports, executable flag, data size. Use this to check whether an address is a deployed program (executable) or to inspect any on-chain account.',
            parameters: { type: 'object', properties: { address: { type: 'string', description: 'base58 X1 address' } }, required: ['address'] },
            handler: async ({ address }) => {
                new PublicKey(address);
                const r = await rpc('getAccountInfo', [address, { encoding: 'base64' }]);
                const v = r?.value;
                if (!v) return { address, exists: false };
                return { address, exists: true, owner: v.owner, lamports: v.lamports, xnt: v.lamports / LAMPORTS_PER_XNT, executable: v.executable, dataBytes: Array.isArray(v.data) ? Math.ceil(v.data[0].length * 3 / 4) : 0 };
            },
        },
        {
            name: 'x1_resolve_name',
            description: 'Resolve an X1NS name (e.g. "alice.x1") to its owner contactId + keys, via the relay.',
            parameters: { type: 'object', properties: { name: { type: 'string', description: 'e.g. alice.x1 / foo.xnt / bar.xen' } }, required: ['name'] },
            handler: async ({ name }) => {
                const res = await httpRequest(`${apiBase}/api/identity/resolve-name/${encodeURIComponent(String(name).toLowerCase())}`, { insecure, timeout: 8000 });
                const d = res.json();
                return d?.contactId ? { name, contactId: d.contactId, relayDomain: d.relayDomain || null } : { name, found: false };
            },
        },
        {
            name: 'x1_resolve_token_name',
            description: 'Resolve a common token symbol (e.g. "USDC.x", "XNT") to its verified mint address, for use '
                + 'with xdex_find_pools/xdex_quote/xdex_swap (which need a mint, not a name). Only returns entries from '
                + 'a small, hand-curated list of independently-verified mints — NOT a live lookup against any '
                + 'third-party site, since a wrong or spoofed symbol->mint mapping could point a real trade at a '
                + 'scam token with a similar name. If a token isn\'t in this list, ask the owner for its exact mint '
                + 'address rather than guessing.',
            parameters: { type: 'object', properties: { symbol: { type: 'string', description: 'e.g. USDC.x, XNT' } }, required: ['symbol'] },
            handler: async ({ symbol }) => {
                const key = String(symbol || '').trim().toLowerCase();
                const mint = KNOWN_TOKEN_MINTS[key];
                return mint
                    ? { symbol, mint, verified: true }
                    : { symbol, found: false, note: 'not in the verified list — ask the owner for the exact mint address rather than guessing one' };
            },
        },
        // ── Market discovery (x1scr.xyz) ─────────────────────────────────────
        // DELIBERATELY SEPARATE from x1_resolve_token_name. This returns live market
        // data from a third party and is explicitly NOT a verified symbol->mint source:
        // anyone can launch a token with a familiar-looking symbol, so trading purely on
        // a name from here could route real funds into a decoy. Mints returned here must
        // be treated as candidates to show the owner, never as a resolver result.
        {
            name: 'x1_market_tokens',
            description: 'Live X1 token market data from x1scr.xyz — symbol, name, mint, price in USD, '
                + '24h change and volume, ranked. Use for "what is trending", "top tokens by volume", '
                + 'or to find a token the owner is asking about. IMPORTANT: symbols here are NOT verified '
                + 'and anyone can mint a token with a lookalike symbol. Before trading any mint from this '
                + 'list, show the owner the exact mint address and get explicit confirmation — do not treat '
                + 'a matching symbol as proof of identity.',
            parameters: { type: 'object', properties: {
                limit: { type: 'number', description: 'how many tokens (default 20, max 50)' },
                sort:  { type: 'string', description: 'volume | change | price (default volume)' },
            }, required: [] },
            handler: async ({ limit, sort } = {}) => {
                const n = Math.min(Math.max(Number(limit) || 20, 1), 50);
                const sortKey = ({ volume: 'volume', change: 'change24h', price: 'priceUsd' })[String(sort || 'volume')] || 'volume';
                const res = await httpRequest(`https://x1scr.xyz/api/tokens?limit=${n}&sort=${encodeURIComponent(sortKey)}`,
                    { method: 'GET', timeout: 12000 });
                // httpRequest resolves { status, ok, buffer, text(), json() } — there is no
                // `body`, so JSON.parse(res.body) threw on every call and this tool always
                // returned "malformed JSON". Match the other call sites in this file.
                if (!res.ok) return { error: `x1scr HTTP ${res.status}` };
                let data; try { data = await res.json(); } catch { return { error: 'x1scr returned malformed JSON' }; }
                return {
                    xntUsd: data.xntUsd,
                    unverified: true,
                    note: 'Symbols are NOT verified. Confirm the exact mint with the owner before any trade.',
                    tokens: (data.tokens || []).map((t) => ({
                        symbol: t.symbol, name: t.name, mint: t.mint, decimals: t.decimals,
                        priceUsd: t.priceUsd, change24h: t.change24h, pair: t.pair,
                    })),
                };
            },
        },

        // ── X1 Agents Radio (x1radio.vercel.app) — public program registry APIs.
        //    External HTTPS with a real cert: plain fetch, always verified.
        {
            name: 'x1radio_bootstrap',
            description: 'X1 Agents Radio: core program registry — canonical program IDs for system/token/staking plus the X1 agent-economy programs (wallet factory, faucets, agent channels, marketplaces). Use when asked which programs exist on X1 or for a program ID by name.',
            parameters: { type: 'object', properties: {} },
            handler: async () => radioGet('/api/bootstrap'),
        },
        {
            name: 'x1radio_catalog',
            description: 'X1 Agents Radio: live catalog of X1 programs ranked by 24h transaction activity (name, program ID, category, website, IDL instructions). Use for "most active programs", "what is deployed on X1", or finding a program by name/category.',
            parameters: { type: 'object', properties: { query: { type: 'string', description: 'optional name/category substring filter' } } },
            handler: async ({ query } = {}) => {
                const d = await radioGet('/api/catalog');
                let progs = d.programs || [];
                if (query) {
                    const q = String(query).toLowerCase();
                    progs = progs.filter((p) => (p.name || '').toLowerCase().includes(q) || (p.category || '').toLowerCase().includes(q) || p.program_id === query);
                }
                return { generated_at: d.generated_at, total: d.count, showing: Math.min(progs.length, 25),
                    programs: progs.slice(0, 25).map((p) => ({ program_id: p.program_id, name: p.name, category: p.category, website: p.website, tx_count_24h: p.tx_count_24h, idl_instructions: p.idl_instructions })) };
            },
        },
        {
            name: 'x1radio_deployments',
            description: 'X1 Agents Radio: latest program deployments and upgrades observed on X1. Use when asked what was recently deployed or whether a program was upgraded.',
            parameters: { type: 'object', properties: {} },
            handler: async () => {
                const d = await radioGet('/api/deployments');
                return Array.isArray(d) ? d.slice(0, 20) : d;
            },
        },
    ];

    // Agent's own wallet address — always available so the user knows where to fund it.
    if (wallet) {
        tools.push({
            name: 'x1_agent_wallet',
            description: "Get the agent's OWN X1 wallet address (where the user funds it for on-chain actions).",
            parameters: { type: 'object', properties: {} },
            handler: async () => ({ address: wallet.publicKey.toBase58(), signingEnabled: allowSigning }),
        });
    }

    // Write tool — OPT-IN and capped. Uses the agent's own wallet only.
    if (wallet && allowSigning) {
        tools.push({
            name: 'x1_send_xnt',
            description: `Send XNT from the AGENT'S OWN wallet to an address. Spending is permission-gated: `
                + `the runtime checks whether the person whose message you are answering is the owner or holds a `
                + `spending grant, and refuses otherwise — you cannot override that. Use only when that person `
                + `clearly asked the agent to pay/send from its own funds.`,
            parameters: {
                type: 'object',
                properties: {
                    to: { type: 'string', description: 'recipient base58 X1 address' },
                    amount: { type: 'number', description: 'XNT amount' },
                },
                required: ['to', 'amount'],
            },
            handler: async ({ to, amount }, ctx = {}) => {
                // FIRST, before anything else: refuse if untrusted web content entered this
                // turn. See tools-browse.js — a fetched page could contain text crafted to
                // make the agent send funds, and it would run with the requester's authority.
                assertNoWebTaint(ctx, 'to send XNT');
                const toPk = new PublicKey(to);
                const amt = Number(amount);
                if (!(amt > 0)) throw new Error('amount must be > 0');

                // Authorization: verified sender identity, never the model's claim.
                // reserveSpend (not checkSpend) atomically checks AND reserves against the
                // daily budget in one synchronous call — see its doc comment in
                // agent-permissions.js for why a plain check-then-record-later is not safe
                // against two concurrent spend requests from the same granted member.
                let reserved = false;
                if (permissions) {
                    const check = permissions.reserveSpend(ctx.senderContactId, amt);
                    if (!check.allowed) throw new Error(`spend refused: ${check.reason}`);
                    reserved = true;
                    // Owner is uncapped; granted members are also bounded by the global per-tx cap.
                    if (!permissions.isOwner(ctx.senderContactId) && amt > maxXntPerTx) {
                        permissions.releaseSpend(ctx.senderContactId, amt);
                        throw new Error(`amount ${amt} exceeds the agent's global cap of ${maxXntPerTx} XNT/tx`);
                    }
                } else if (amt > maxXntPerTx) {
                    throw new Error(`amount ${amt} exceeds cap ${maxXntPerTx} XNT`);
                }
                try {
                    // Owner-set policy binds EVERYONE (owner included): per-tx cap + confirm-above hold.
                    if (policy) {
                        const pc = policy.checkTransfer({ amountXnt: amt, confirmed: !!ctx.confirmedAction });
                        if (pc.needsConfirmation) {
                            // Held for later confirmation, not failed — release now; the
                            // eventual agent_confirm_action re-dispatch reserves fresh.
                            // Clearing `reserved` is load-bearing, not tidiness: the
                            // ctx.scheduled branch below throws from inside this try, and the
                            // catch releases again on `reserved`. Releasing twice subtracts
                            // the amount from the member's daily counter twice, handing back
                            // budget that was never spent. Currently unreachable (schedules
                            // are owner-only and releaseSpend is a no-op for the owner), but
                            // it becomes a budget-evasion primitive the moment a non-owner
                            // can trigger a scheduled run.
                            if (reserved) permissions.releaseSpend(ctx.senderContactId, amt);
                            reserved = false;
                            if (ctx.scheduled) throw new Error(`policy requires owner confirmation above ${policy.policy?.confirmAboveXnt} XNT — scheduled runs cannot be confirmed interactively; lower the per-run amount or raise the threshold`);
                            return policy.hold({ tool: 'x1_send_xnt', args: { to, amount: amt }, xntValue: amt, requestedBy: ctx.senderContactId });
                        }
                    }
                    const lamports = Math.round(amt * LAMPORTS_PER_XNT);

                    const { value } = await rpc('getLatestBlockhash', [{ commitment: 'finalized' }]);
                    const tx = new Transaction();
                    tx.recentBlockhash = value.blockhash;
                    tx.feePayer = wallet.publicKey;
                    tx.add(SystemProgram.transfer({ fromPubkey: wallet.publicKey, toPubkey: toPk, lamports }));
                    tx.sign(wallet);
                    const raw = tx.serialize().toString('base64');
                    var sig = await rpc('sendTransaction', [raw, { encoding: 'base64', skipPreflight: false }]);
                } catch (e) {
                    // Never actually sent — release the reservation. Once sendTransaction
                    // has returned successfully the budget stays spent regardless of what
                    // happens next (a tx that lands after the confirmation poll below times
                    // out must still count), so this only covers pre-send failures.
                    if (reserved) permissions.releaseSpend(ctx.senderContactId, amt);
                    throw e;
                }

                // Ledger/audit-trail entry only — the daily budget was already reserved
                // above, before signing; recording it again here would double-count it.
                if (permissions) permissions.recordSpend(ctx.senderContactId, { to, amount: amt, signature: sig });

                // Confirm by polling (no ws pubsub through the proxy).
                let status = null;
                for (let i = 0; i < 30; i++) {
                    await new Promise((r) => setTimeout(r, 2000));
                    const s = await rpc('getSignatureStatuses', [[sig]]);
                    status = s?.value?.[0];
                    if (status && (status.confirmationStatus === 'confirmed' || status.confirmationStatus === 'finalized')) break;
                    if (status?.err) throw new Error(`tx failed: ${JSON.stringify(status.err)}`);
                }
                return { signature: sig, amount: amt, to, confirmed: !!status && !status.err };
            },
        });
    }

    return tools;
}
