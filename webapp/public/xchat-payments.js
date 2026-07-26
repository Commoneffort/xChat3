// xchat-payments.js — Inline XNT payment requests for xChat
// Triggered by /pay <amount> [memo] in the message box
// Payment flow: parse command → confirm modal → wallet transfer → encrypted xchat-pay-v1 message

// IP-privacy: route RPC through the active relay's /api/rpc proxy (same as xchat.js) so the
// user's IP is never exposed to the RPC provider. Computed at call time from window.API_BASE
// (set by xchat.js) so it tracks relay failover; falls back to direct RPC if unavailable.
function _payRpcUrl() {
    try {
        const base = window.API_BASE;
        if (typeof base === 'string') {
            if (/^https?:\/\//.test(base)) return base + '/api/rpc';
            return window.location.origin + (base || '') + '/api/rpc';
        }
    } catch (_) {}
    return 'https://rpc.mainnet.x1.xyz';
}
const LAMPORTS_PER_XNT = 1_000_000_000;

// ─── Message type tag ───────────────────────────────────────────────────────
export const XCHAT_PAY_TYPE = 'xchat-pay-v1';

// ─── Parse /pay command ─────────────────────────────────────────────────────
// Returns { amount, memo } or null if not a payment command
export function parsePayCommand(text) {
    const trimmed = text.trim();
    const match = trimmed.match(/^\/pay\s+(\d+(?:\.\d+)?)\s*(.*)?$/i);
    if (!match) return null;
    const amount = parseFloat(match[1]);
    if (isNaN(amount) || amount <= 0) return null;
    const memo = (match[2] || '').trim();
    return { amount, memo };
}

// ─── Build a xchat-pay-v1 payload (goes into the encrypted message) ─────────
export function buildPayPayload({ amount, memo, txSignature, fromWallet, toWallet }) {
    return JSON.stringify({
        type: XCHAT_PAY_TYPE,
        amount,           // XNT (float)
        memo,             // optional string
        txSignature,      // base58 tx signature
        fromWallet,
        toWallet,
        timestamp: Date.now(),
    });
}

// ─── Send XNT via wallet provider or raw keypair ────────────────────────────
// provider: wallet adapter (browser extension)
// keypair:  Solana Keypair object (agent / headless mode) — alternative to provider
// Returns signature string or throws
export async function sendXNT({ provider, keypair, fromWallet, toWallet, amountXnt }) {
    if (!provider && !keypair) throw new Error('sendXNT: provide either provider (wallet adapter) or keypair (agent mode)');

    // Self-hosted in the browser (vendor/solana-web3.iife.min.js, loaded via a <script> tag
    // — never a third-party CDN at runtime); real npm package fallback for a Node caller.
    let web3;
    if (typeof window !== 'undefined' && window.solanaWeb3) {
        web3 = window.solanaWeb3;
    } else {
        web3 = await import('@solana/web3.js');
    }
    const { Connection, PublicKey, SystemProgram, Transaction } = web3;

    const connection = new Connection(_payRpcUrl(), 'confirmed');

    const fromPubkey = new PublicKey(fromWallet);
    const toPubkey   = new PublicKey(toWallet);
    const lamports   = Math.round(amountXnt * LAMPORTS_PER_XNT);

    const { blockhash, lastValidBlockHeight } = await connection.getLatestBlockhash('confirmed');

    const tx = new Transaction({
        recentBlockhash: blockhash,
        feePayer: fromPubkey,
    }).add(
        SystemProgram.transfer({ fromPubkey, toPubkey, lamports })
    );

    let signature;
    if (provider) {
        // Browser wallet adapter path — extension prompts user to sign
        ({ signature } = await provider.signAndSendTransaction(tx));
    } else {
        // Agent / headless path — sign directly with raw keypair, no popup
        tx.sign(keypair);
        signature = await connection.sendRawTransaction(tx.serialize(), { preflightCommitment: 'confirmed' });
    }

    // HTTP-polling confirmation (not ws confirmTransaction): RPC now flows through the relay's
    // /api/rpc HTTP privacy proxy which has no ws pubsub endpoint. Polling uses getSignatureStatus
    // + getBlockHeight (both HTTP) so confirmation works through the proxy and never leaks IP.
    const _start = Date.now();
    while (Date.now() - _start < 90000) {
        const { value } = await connection.getSignatureStatus(signature, { searchTransactionHistory: true });
        if (value) {
            if (value.err) throw new Error('Payment failed on-chain: ' + JSON.stringify(value.err));
            if (value.confirmationStatus === 'confirmed' || value.confirmationStatus === 'finalized') return signature;
        }
        const h = await connection.getBlockHeight('confirmed').catch(() => 0);
        if (h > lastValidBlockHeight) throw new Error('Payment tx expired (block height exceeded) — please retry');
        await new Promise(r => setTimeout(r, 2000));
    }
    throw new Error('Payment confirmation timed out');
}

// ─── Payment confirmation modal ──────────────────────────────────────────────
// Returns promise that resolves to true (confirmed) or false (cancelled)
export function showPayModal({ amount, memo, toWallet }) {
    return new Promise((resolve) => {
        // Remove stale modal
        document.getElementById('xchatPayModal')?.remove();

        const short = `${toWallet.slice(0, 6)}…${toWallet.slice(-4)}`;
        const memoLine = memo ? `<div class="pay-modal-memo">"${escapeHtmlLocal(memo)}"</div>` : '';

        const modal = document.createElement('div');
        modal.id = 'xchatPayModal';
        modal.innerHTML = `
            <div class="pay-modal-overlay">
                <div class="pay-modal-box">
                    <div class="pay-modal-icon">💸</div>
                    <div class="pay-modal-title">Send Payment</div>
                    <div class="pay-modal-amount">${amount} XNT</div>
                    <div class="pay-modal-to">to <span class="pay-modal-addr">${short}</span></div>
                    ${memoLine}
                    <div class="pay-modal-actions">
                        <button class="pay-btn-cancel" id="payModalCancel">Cancel</button>
                        <button class="pay-btn-confirm" id="payModalConfirm">Confirm & Send</button>
                    </div>
                    <div class="pay-modal-note">Your wallet will prompt you to sign the transaction.</div>
                </div>
            </div>
        `;
        document.body.appendChild(modal);

        document.getElementById('payModalCancel').addEventListener('click', () => {
            modal.remove();
            resolve(false);
        });
        document.getElementById('payModalConfirm').addEventListener('click', () => {
            modal.remove();
            resolve(true);
        });

        // Click outside to cancel
        modal.querySelector('.pay-modal-overlay').addEventListener('click', (e) => {
            if (e.target === e.currentTarget) { modal.remove(); resolve(false); }
        });
    });
}

// ─── Render a xchat-pay-v1 message bubble (returns HTML string) ──────────────
export function renderPaymentBubble(payload, direction) {
    let data;
    try {
        data = typeof payload === 'string' ? JSON.parse(payload) : payload;
    } catch {
        return `<div class="message-content">[payment]</div>`;
    }

    const short = `${data.toWallet?.slice(0, 6)}…${data.toWallet?.slice(-4)}`;
    // Validate txSignature is base58 before embedding — prevents href attribute injection
    const safeSig = /^[1-9A-HJ-NP-Za-km-z]{80,100}$/.test(data.txSignature) ? data.txSignature : '';
    const memoHtml = data.memo
        ? `<div class="pay-bubble-memo">${escapeHtmlLocal(data.memo)}</div>`
        : '';
    const arrowLabel = direction === 'sent' ? 'Sent' : 'Received';
    const explorerBtn = safeSig
        ? `<a class="pay-bubble-link" data-explorer-sig="${safeSig}" href="#"
               onclick="window.open('https://explorer.x1.xyz/tx/'+this.dataset.explorerSig,'_blank','noopener');return false;">
               View on Explorer ↗
           </a>`
        : '';

    return `
        <div class="pay-bubble">
            <div class="pay-bubble-header">
                <span class="pay-bubble-icon">${direction === 'sent' ? '💸' : '💰'}</span>
                <span class="pay-bubble-label">${arrowLabel}</span>
            </div>
            <div class="pay-bubble-amount">${data.amount} XNT</div>
            ${memoHtml}
            ${explorerBtn}
        </div>
    `;
}

// ─── Inject CSS ───────────────────────────────────────────────────────────────
export function injectPaymentStyles() {
    if (document.getElementById('xchat-pay-styles')) return;
    const style = document.createElement('style');
    style.id = 'xchat-pay-styles';
    style.textContent = `
        /* ── Payment Modal ── */
        #xchatPayModal .pay-modal-overlay {
            position: fixed; inset: 0; z-index: 10000;
            background: rgba(0,0,0,0.7);
            display: flex; align-items: center; justify-content: center;
        }
        #xchatPayModal .pay-modal-box {
            background: var(--bg-secondary, #1e1e2e);
            border: 1px solid var(--border-color, #333);
            border-radius: 16px;
            padding: 28px 32px;
            min-width: 300px;
            text-align: center;
            display: flex; flex-direction: column; gap: 10px;
            box-shadow: 0 20px 60px rgba(0,0,0,0.5);
        }
        .pay-modal-icon { font-size: 40px; }
        .pay-modal-title { font-size: 18px; font-weight: 700; color: var(--text-primary, #fff); }
        .pay-modal-amount {
            font-size: 32px; font-weight: 800;
            color: var(--accent, #7c3aed);
            letter-spacing: -0.5px;
        }
        .pay-modal-to { font-size: 13px; color: var(--text-muted, #aaa); }
        .pay-modal-addr { font-family: monospace; color: var(--text-secondary, #ccc); }
        .pay-modal-memo { font-size: 13px; color: var(--text-muted, #aaa); font-style: italic; }
        .pay-modal-actions {
            display: flex; gap: 12px; margin-top: 8px; justify-content: center;
        }
        .pay-btn-cancel, .pay-btn-confirm {
            padding: 10px 22px; border-radius: 10px; border: none;
            cursor: pointer; font-size: 14px; font-weight: 600;
            transition: opacity 0.15s;
        }
        .pay-btn-cancel {
            background: var(--bg-tertiary, #2a2a3e);
            color: var(--text-secondary, #ccc);
        }
        .pay-btn-confirm {
            background: var(--accent, #7c3aed);
            color: #fff;
        }
        .pay-btn-cancel:hover { opacity: 0.8; }
        .pay-btn-confirm:hover { opacity: 0.85; }
        .pay-modal-note { font-size: 11px; color: var(--text-muted, #888); margin-top: 4px; }

        /* ── Payment Bubble ── */
        .pay-bubble {
            background: linear-gradient(135deg, rgba(124,58,237,0.18), rgba(124,58,237,0.06));
            border: 1px solid rgba(124,58,237,0.4);
            border-radius: 12px;
            padding: 12px 16px;
            min-width: 180px;
            display: flex; flex-direction: column; gap: 6px;
        }
        .pay-bubble-header {
            display: flex; align-items: center; gap: 6px;
            font-size: 11px; font-weight: 600;
            color: var(--text-muted, #aaa);
            text-transform: uppercase; letter-spacing: 0.5px;
        }
        .pay-bubble-icon { font-size: 16px; }
        .pay-bubble-amount {
            font-size: 24px; font-weight: 800;
            color: var(--accent, #7c3aed);
        }
        .pay-bubble-memo { font-size: 12px; color: var(--text-muted, #aaa); font-style: italic; }
        .pay-bubble-link {
            font-size: 11px; color: var(--accent, #7c3aed);
            text-decoration: none; margin-top: 2px;
        }
        .pay-bubble-link:hover { text-decoration: underline; }
    `;
    document.head.appendChild(style);
}

// ─── Local escape helper (avoid dep on xchat.js escapeHtml) ──────────────────
function escapeHtmlLocal(str) {
    return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}
