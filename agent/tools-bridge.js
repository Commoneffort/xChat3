/**
 * tools-bridge.js — X1 ↔ Solana native bridge MONITOR tools (read-only).
 *
 * Bridge program: 6JbPTuxVuoTgyQeXFb9MH8C8nUY8NBbLP1Lu4B13JfMD (X1 mainnet).
 * Two instruction shapes observed live on-chain (2026-07-10):
 *   - outbound (X1 → Solana), disc 1bc23977d7a5f796: user-signed; 24-byte data =
 *     disc(8) + nonce-ish u64(8) + amount u64(8). The user's Token-2022 balance
 *     (e.g. USDC.x) is burned minus a fee that moves to a custody account; delivery
 *     lands at the SAME address on Solana (no destination field anywhere in the tx).
 *   - inbound (Solana → X1), disc 91891e3ab4f969b5: bridge-validator-signed with 3
 *     Ed25519 signature-verify instructions; mints the wrapped asset to the recipient.
 *
 * WHY THERE IS NO WRITE TOOL: the outbound instruction references a per-deposit PDA
 * whose seed derivation is not derivable from public info (brute-forcing common seed
 * patterns against live txs found no match), and the nonce field's semantics are
 * unknown. Building deposits blind risks burning user funds with no delivery. Until
 * the bridge publishes an IDL/SDK, agents can WATCH and VERIFY bridge transfers and
 * walk a user through bridging in their own wallet — not initiate them.
 */

import { makeRpc, makeVerifyRpc } from './agent-anchor.js';
import { PublicKey } from '@solana/web3.js';
import bs58 from 'bs58';
import { httpRequest } from './agent-http.js';

const BRIDGE_PROGRAM_ID = '6JbPTuxVuoTgyQeXFb9MH8C8nUY8NBbLP1Lu4B13JfMD';
const OUTBOUND_DISC = '1bc23977d7a5f796';
const INBOUND_DISC = '91891e3ab4f969b5';
const KNOWN_MINTS = {
    B69chRzqzDCmdB5WYB8NRu5Yv5ZA95ABiZcdzCgGm9Tq: 'USDC.x',
};

export function buildBridgeTools({ apiBase, insecure = false }) {
    // Reads that decide something (balances, pool reserves, transactions) and sends go to the
    // public X1 RPC, never through the relay, which could forge them. Pool discovery is the
    // one exception (public RPCs may refuse program scans); every pool found is re-read here.
    const _verify = makeVerifyRpc({ apiBase, insecure });
    const _relay = makeRpc({ apiBase, insecure });
    async function rpc(method, params = []) {
        return (method === 'getProgramAccounts' ? _relay : _verify)(method, params);
    }

    /** Decode one bridge tx (json encoding) into a human-readable summary, or null. */
    function summarizeBridgeTx(tx, signature) {
        if (!tx?.transaction?.message) return null;
        const msg = tx.transaction.message;
        const keys = msg.accountKeys.map((k) => (typeof k === 'string' ? k : k.pubkey));
        for (const ix of msg.instructions) {
            const prog = keys[ix.programIdIndex] ?? ix.programId;
            if (prog !== BRIDGE_PROGRAM_ID) continue;
            let disc = '';
            try { disc = Buffer.from(bs58.decode(ix.data)).subarray(0, 8).toString('hex'); } catch { }
            const direction = disc === OUTBOUND_DISC ? 'X1→Solana' : disc === INBOUND_DISC ? 'Solana→X1' : 'unknown';
            // Amount + who, from token balance deltas (works for both directions).
            const deltas = [];
            for (const post of tx.meta?.postTokenBalances || []) {
                const pre = (tx.meta?.preTokenBalances || []).find((p) => p.accountIndex === post.accountIndex);
                const before = Number(pre?.uiTokenAmount?.uiAmount || 0);
                const after = Number(post.uiTokenAmount?.uiAmount || 0);
                if (before !== after) {
                    deltas.push({
                        owner: post.owner, mint: post.mint,
                        token: KNOWN_MINTS[post.mint] || post.mint,
                        change: after - before,
                    });
                }
            }
            return {
                signature, direction,
                success: !tx.meta?.err,
                blockTime: tx.blockTime || null,
                signer: keys[0],
                balanceChanges: deltas,
            };
        }
        return null;
    }

    return [
        {
            name: 'x1_bridge_activity',
            description: 'List recent X1↔Solana bridge transfers (both directions), decoded: direction, token, amount, who. Read-only monitor of the native bridge program.',
            parameters: { type: 'object', properties: { limit: { type: 'number', description: '1-10 transfers (default 5)' } } },
            handler: async ({ limit = 5 } = {}) => {
                const n = Math.min(Math.max(1, limit | 0), 10);
                const sigs = await rpc('getSignaturesForAddress', [BRIDGE_PROGRAM_ID, { limit: n * 2 }]);
                const out = [];
                for (const s of sigs || []) {
                    if (out.length >= n) break;
                    if (s.err) continue;
                    const tx = await rpc('getTransaction', [s.signature, { encoding: 'json', maxSupportedTransactionVersion: 0 }]);
                    const summary = tx && summarizeBridgeTx(tx, s.signature);
                    if (summary) out.push(summary);
                }
                return out;
            },
        },
        {
            name: 'x1_bridge_status',
            description: 'Verify a specific X1↔Solana bridge transaction by signature: whether it succeeded, direction, token and amount moved. Use when someone asks "did my bridge transfer go through?".',
            parameters: { type: 'object', properties: { signature: { type: 'string' } }, required: ['signature'] },
            handler: async ({ signature }) => {
                const tx = await rpc('getTransaction', [signature, { encoding: 'json', maxSupportedTransactionVersion: 0 }]);
                if (!tx) return { signature, found: false };
                const summary = summarizeBridgeTx(tx, signature);
                return summary || { signature, found: true, isBridgeTx: false, note: 'transaction exists but does not touch the bridge program' };
            },
        },
    ];
}
