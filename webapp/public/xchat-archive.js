/**
 * xchat-archive.js — IPFS Message Archive + On-Chain CID Anchoring
 *
 * Architecture:
 *   - Each conversation is periodically encrypted and uploaded to IPFS as a batch.
 *   - Each batch embeds a `prev_cid` pointer → linked list of all history on IPFS.
 *   - The latest CID is anchored on-chain via store_message_cid (xchat_pq_v2).
 *   - Both parties derive the same convKey independently — no key sharing needed.
 *   - The relay and IPFS node see only ciphertext.
 *
 * Encryption (v2 — post-quantum):
 *   convKey = HKDF-SHA256(ikm=mySignPrivKey, salt=theirSignPubKey, info='xchat-archive-v2')
 *   Batch   = AES-256-GCM(convKey, batchJSON)
 *   No DH or KEM needed — each party only decrypts their own batches (self-owned archive).
 *   Classical v1 archives (X25519) will fail AES-GCM auth and be skipped on restore.
 *
 * Lifecycle:
 *   initArchive()        — called at login; starts 10-min periodic timer
 *   archiveAllPending()  — called on logout + by timer; archives all conversations with new messages
 *   tryRestoreFromIPFS() — called if localStorage is empty for a conversation
 *   stopArchive()        — called on disconnect; clears timer
 */

import { encryptBatch, decryptBatch, b58decode, b58encode, b64encode } from './xchat-pq-crypto.js?v=20261203b';
// deriveConvKey is NOT imported here — call window.xchat.getConvKey(theirSignPubKeyB64) instead.
// This keeps signPrivKey inside xchat.js and prevents it from leaking via window.state.
// On-chain anchoring goes through window.xchat.anchorArchiveCid() (xchat.js), which signs
// with a disposable, faucet-funded fee-payer derived from signPrivKey — never the real
// wallet — so the anchor transaction's signer can't be correlated back to it even though
// pdaSeed itself must appear in the transaction's instruction data. See
// deriveArchiveFeePayerSeed's doc comment in xchat-pq-crypto.js for the full rationale.
import { lookupMessageArchive } from './xchat-pq-chain.js?v=20261203b';

const IPFS_ADD_URL  = 'https://vault.x1.xyz/ipfs/api/v0/add?pin=true';
const ARCHIVE_INTERVAL_MS = 10 * 60 * 1000; // 10 minutes
const BATCH_MSG_THRESHOLD  = 50;             // also archive if batch reaches 50 msgs

let _archiveTimer = null;
let _feePayerWarned = false;

// True once this session has hit an unfunded-fee-payer anchor skip — used to show the
// "Retry On-Chain Archive Backup" wallet-dropdown item (xchat.js/index.html) so the user
// has a way to retry on demand after funding, instead of only at the next login/logout.
export function feePayerNeedsFunding() { return _feePayerWarned; }

// Base58, 32-44 chars — same pattern as the server's B58_RE. Defense in depth before this
// address is interpolated into HTML via showToastHtml (only ever called with this one
// validated, non-user-supplied value here — never pass arbitrary/relay-supplied text).
const B58_ADDR_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;

// Once per session: tell the user their archive fee-payer address ran out of funds (or the
// one-time public faucet claim didn't go through) so they know exactly what to top up.
// Not fatal — archiving stays IPFS-only until it's funded. Persistent + copy-to-clipboard
// (not a fast-auto-dismissing plain toast) — a 44-char address is hard to select and copy
// by hand before a short toast disappears.
/** Key for "the user has seen this and said no thanks". Scoped to the fee-payer address,
 *  which is identity-specific, so a different identity on the same browser still gets told
 *  once. */
function _archiveFundingDismissKey(addr) { return `xchat-archive-funding-dismissed-${addr}`; }

/** Called from the toast's OK button — a persistent "don't ask again", not just a close. */
window.dismissArchiveFundingPrompt = function (addr) {
    try { localStorage.setItem(_archiveFundingDismissKey(addr), '1'); } catch (_) {}
    window.updateRetryArchiveBackupMenuItem?.();
};

function warnFeePayerUnfunded() {
    if (_feePayerWarned) return;
    _feePayerWarned = true;
    window.updateRetryArchiveBackupMenuItem?.();
    const addr = window.xchat?.getArchiveFeePayerAddress?.();
    // On-chain archive backup is OPTIONAL — messages still archive to IPFS and the relay
    // hint without it. Since the faucet is reserved for identity creation, this payer only
    // ever has a balance if the user funds it deliberately, so an un-dismissable prompt
    // would nag on EVERY login forever for a feature they may simply not want. Once they
    // say OK, stop asking; the wallet menu's "Retry On-Chain Archive Backup" is the way
    // back in if they change their mind.
    try {
        if (addr && localStorage.getItem(_archiveFundingDismissKey(addr)) === '1') return;
    } catch (_) {}
    // SECURITY/PRIVACY (round-3 audit): the old copy just said "send a small amount of
    // XNT to <addr>", which most people will naturally do FROM THEIR OWN WALLET — and
    // that single transfer recreates exactly the link this disposable fee-payer exists
    // to break. The anchor transaction carries the private pdaSeed in its instruction
    // data, so once RealWallet → FeePayer is on-chain, anyone can walk RealWallet →
    // FeePayer → pdaSeed → every conversation that identity ever anchors. Say so plainly
    // instead of quietly steering people into it; archiving still works (IPFS + relay
    // hint) if they'd rather not fund it at all.
    const privacyNote = 'Use an unlinked source (exchange withdrawal, or a wallet not tied to this identity). '
        + 'Sending from your own main wallet links that wallet to this identity on-chain.';
    if (addr && B58_ADDR_RE.test(addr) && window.showToastHtml) {
        window.showToastHtml(
            `<div>On-chain archive backup needs funding — send a small amount of XNT to:</div>` +
            `<div style="display:flex;align-items:center;gap:8px;margin-top:6px">` +
            `<code style="user-select:all;word-break:break-all;font-size:0.85em">${addr}</code>` +
            `<button type="button" onclick="navigator.clipboard.writeText('${addr}').then(()=>window.showToast?.('Address copied','success',2000))" style="flex-shrink:0">Copy</button>` +
            `<button type="button" onclick="window.dismissArchiveFundingPrompt('${addr}');this.closest('.toast').remove()" style="flex-shrink:0">OK, don't ask again</button>` +
            `</div>` +
            `<div style="margin-top:6px;font-size:0.8em;opacity:0.85">⚠ ${privacyNote} ` +
            `Skipping this is fine — your messages still back up to IPFS either way, and you can turn it on later from the wallet menu.</div>`,
            'warning', 30000,
        );
    } else if (addr && window.showToast) {
        window.showToast(`On-chain archive backup needs funding — send a small amount of XNT to ${addr}. ${privacyNote}`, 'warning', 12000);
    }
}

let _archiveErrorWarned = false;

// Distinct from warnFeePayerUnfunded — fires when the fee payer IS funded (or funding
// isn't even the problem) but the anchor transaction itself still failed for some other
// reason (RPC error, expired blockhash, etc.). Previously every anchorArchiveCid failure
// collapsed into the SAME "needs funding" toast regardless of cause, which was actively
// misleading for a user who had already funded the address correctly.
function warnArchiveAnchorFailed(error) {
    if (_archiveErrorWarned) return;
    _archiveErrorWarned = true;
    if (window.showToast) {
        window.showToast(`On-chain archive backup failed: ${error || 'unknown error'} — will retry automatically`, 'warning', 10000);
    }
}

// ── Public API ────────────────────────────────────────────────────────────────

export function initArchive() {
    stopArchive();
    _archiveTimer = setInterval(archiveAllPending, ARCHIVE_INTERVAL_MS);
    console.log('[Archive] Periodic archiving started (10 min interval)');
}

export function stopArchive() {
    if (_archiveTimer) { clearInterval(_archiveTimer); _archiveTimer = null; }
}

/**
 * At login, anchor any locally-stored CIDs that are ahead of the on-chain anchor.
 * This catches the "battery died / force-quit" case where IPFS uploads happened
 * but the on-chain anchor was never written.
 *
 * Called once after identity is ready, while the user is already signing (wallet active).
 */
export async function anchorPendingCids() {
    const state = window.state;
    if (!state?.pqIdentity || !state?.wallet) return;
    const web3 = window.solanaWeb3;
    if (!web3) return;

    let archState = loadArchiveState();
    let contactIds = Object.keys(archState);

    // Fallback: localStorage was wiped (cookie clear / new device) without a prior
    // clean logout, so there's nothing local to anchor from. Ask the relay for the
    // last hint posted after each periodic archive upload — this can't recover
    // anything the relay never saw, but it closes the gap between the last clean
    // logout anchor and the last periodic archive on a fresh device.
    if (contactIds.length === 0 && state.contacts?.size) {
        archState = await fetchArchiveHintsFromRelay([...state.contacts.keys()]);
        contactIds = Object.keys(archState);
    }
    if (contactIds.length === 0) return;

    let anchored = 0;
    for (const contactId of contactIds) {
        const local = archState[contactId];
        if (!local?.lastCid || !local?.seq) continue;

        try {
            // Check what's currently on-chain (via the relay's RPC privacy proxy — never
            // a direct call to a third-party RPC, which would expose the user's IP to it)
            const onChain = await lookupMessageArchive(
                state.pqIdentity.pdaSeed,
                b58decode(contactId),
                `${window.API_BASE || ''}/api/rpc`,
                web3,
                // Prefer the authenticated v2 record; v1 is writable by anyone who read a
                // past anchor tx, so it is only a legacy fallback.
                window.xchat?.getArchiveAuthPub?.() || null
            );

            // Only anchor if local seq is ahead of on-chain
            if (onChain && onChain.seq >= local.seq) continue;

            const result = await window.xchat.anchorArchiveCid({
                pdaSeed:   state.pqIdentity.pdaSeed,
                contactId: b58decode(contactId),
                cid:       local.lastCid,
                seq:       local.seq,
            });
            if (!result?.sig) {
                // Off by choice is not a failure — no warning, no funding prompt.
                if (result?.disabled) continue;
                if (result?.unfunded) {
                    console.warn(`[Archive] Could not anchor pending CID for ${contactId.slice(0, 8)} — fee payer unfunded`);
                    warnFeePayerUnfunded();
                } else {
                    console.warn(`[Archive] Could not anchor pending CID for ${contactId.slice(0, 8)}:`, result?.error || 'unknown error');
                    warnArchiveAnchorFailed(result?.error);
                }
                continue;
            }
            console.log(`[Archive] Anchored pending CID on login: seq=${local.seq} for ${contactId.slice(0, 8)}`);
            anchored++;
        } catch (e) {
            console.warn(`[Archive] Login anchor failed for ${contactId.slice(0, 8)}:`, e.message);
        }
    }
    if (anchored > 0) console.log(`[Archive] Anchored ${anchored} pending CID(s) on login`);
}

// Query the relay-backed archive hint for each given contactId (best-effort, parallel).
// Returns a partial archive-state-shaped object: { [contactId]: { seq, lastCid } }.
async function fetchArchiveHintsFromRelay(contactIds) {
    const from = window.state?.pqIdentity?.contactIdB58;
    if (!from) return {};
    const result = {};
    await Promise.allSettled(contactIds.map(async (contactId) => {
        try {
            // Signed read — the relay must not answer this for anyone but the identity
            // that posted the hint (see the endpoint's own comment: an unauthenticated
            // read was a social-graph oracle, since contactIds are public).
            const ts  = Math.floor(Date.now() / 1000);
            const readMsg = new TextEncoder().encode(`archive-hint-read:${from}:${contactId}:${ts}`);
            const sig = b64encode(await window.xchat.signNonce(readMsg));
            const res = await fetch(`${window.API_BASE || ''}/api/archive-hint/${encodeURIComponent(from)}/${encodeURIComponent(contactId)}`
                + `?ts=${ts}&sig=${encodeURIComponent(sig)}`,
                // ML-DSA companion in a header — too large for a query string.
                { headers: { 'X-Xchat-Sig2': window.xchat.signRequestPQ('archive-hint-read', readMsg) } });
            if (!res.ok) return;
            const hint = await res.json();
            if (hint?.cid && typeof hint.seq === 'number') {
                result[contactId] = { seq: hint.seq, lastCid: hint.cid };
            }
        } catch (_) {}
    }));
    if (Object.keys(result).length > 0)
        console.log(`[Archive] Recovered ${Object.keys(result).length} archive hint(s) from relay`);
    return result;
}

/**
 * Archive all conversations that have messages since the last archive.
 * Skips silently if wallet or identity not ready, or if no pending messages.
 *
 * @param {boolean} anchorOnChain - if true, anchor each batch on-chain (logout path only)
 */
export async function archiveAllPending(anchorOnChain = false) {
    const state = window.state;
    if (!state?.pqIdentity || !state?.wallet) return;

    const contacts = [...state.contacts.keys()];
    let archived = 0;
    for (const contactId of contacts) {
        try {
            const did = await archiveConversation(contactId, { silent: true, anchorOnChain });
            if (did) archived++;
        } catch (e) {
            // Suppress periodic noise for contacts with incomplete keys (old format).
            // Still warn on logout path (anchorOnChain=true) since that's user-initiated.
            if (anchorOnChain || e.message !== 'Identity not ready for archive') {
                console.warn(`[Archive] Failed for ${contactId.slice(0, 8)}:`, e.message);
            }
        }
    }
    if (archived > 0) console.log(`[Archive] Archived ${archived} conversation(s)${anchorOnChain ? ' + anchored on-chain' : ' (IPFS only)'}`);
}

/**
 * Archive a single conversation to IPFS and optionally anchor the CID on-chain.
 *
 * @param {string}  contactId   - the other party's contactIdB58
 * @param {object}  opts
 * @param {boolean} opts.silent       - if true, skip when nothing to archive (no warning)
 * @param {boolean} opts.anchorOnChain - if true, anchor on-chain (triggers wallet popup); default false
 * @returns {boolean} true if archive was created, false if skipped
 */
export async function archiveConversation(contactId, opts = {}) {
    const state = window.state;
    if (!state?.pqIdentity || !state?.wallet) throw new Error('Not connected');

    const contact = state.contacts.get(contactId);
    if (!contact?.signPubKey) {
        if (!opts.silent) console.warn('[Archive] No signPubKey for', contactId.slice(0, 8));
        return false;
    }

    const messages = state.messages.get(contactId) || [];
    const archState = loadArchiveState();
    const conv = archState[contactId] || { seq: 0, lastCid: null, lastArchivedIdx: -1 };

    // Collect only messages since the last archived index
    const newMsgs = messages.slice(conv.lastArchivedIdx + 1);
    if (newMsgs.length === 0) return false;

    // Derive the shared conversation key (both parties compute the same key)
    const theirSignPubKey = typeof contact.signPubKey === 'string'
        ? b58decode(contact.signPubKey)
        : contact.signPubKey;
    // signPubKey stored as base64 in contact
    const theirKeyBytes = theirSignPubKey.length === 32
        ? theirSignPubKey
        : _b64DecodeKey(contact.signPubKey);

    const convKey = window.xchat.getConvKey(theirKeyBytes);
    if (!convKey) throw new Error('Identity not ready for archive');

    const seq = conv.seq + 1;
    const batchObj = {
        v:           1,
        from:        state.pqIdentity.contactIdB58,
        contact:     contactId,
        seq,
        prev_cid:    conv.lastCid || null,
        archived_at: Date.now(),
        msgs:        newMsgs.map(m => ({
            id:      m.id,
            ts:      m.time,
            content: m.content,
            type:    m.type || 'text',
            sent:    m.isSent,
            ...(m.replyTo ? { replyTo: m.replyTo } : {}),
        })),
    };

    // Encrypt and upload to IPFS
    const encrypted = encryptBatch(convKey, batchObj);
    const cid = await uploadToIPFS(encrypted);
    console.log(`[Archive] Uploaded batch seq=${seq} for ${contactId.slice(0, 8)} → ${cid}`);
    pinToRelay(cid);

    // Anchor on-chain only when explicitly requested (e.g. clean logout) — periodic/
    // threshold archives stay IPFS-only regardless, purely to bound how often an anchor tx
    // fires, not for privacy reasons (the fee payer is the disposable, unlinked one below,
    // not the real wallet — no wallet popup either way).
    if (opts.anchorOnChain) {
        const web3 = window.solanaWeb3;
        if (!web3) {
            console.warn('[Archive] web3 not available — skipping on-chain anchor');
        } else {
            const result = await window.xchat.anchorArchiveCid({
                pdaSeed:   state.pqIdentity.pdaSeed,
                contactId: b58decode(contactId),
                cid, seq,
            });
            if (result?.sig) {
                console.log(`[Archive] Anchored on-chain: seq=${seq} cid=${cid}`);
            } else if (result?.disabled) {
                // Off by choice — silent. IPFS + the relay hint still cover recovery.
            } else if (result?.unfunded) {
                console.warn(`[Archive] Could not anchor seq=${seq} on-chain — fee payer unfunded — stays IPFS-only for now`);
                warnFeePayerUnfunded();
            } else {
                console.warn(`[Archive] Could not anchor seq=${seq} on-chain:`, result?.error || 'unknown error', '— stays IPFS-only for now');
                warnArchiveAnchorFailed(result?.error);
            }
        }
    } else {
        console.log(`[Archive] IPFS-only batch seq=${seq} (on-chain anchor deferred to logout)`);
    }

    // Persist archive state
    archState[contactId] = {
        seq,
        lastCid:          cid,
        lastArchivedIdx:  conv.lastArchivedIdx + newMsgs.length,
    };
    saveArchiveState(archState);
    postArchiveHint(contactId, cid, seq);
    return true;
}

// Best-effort: tell the relay the latest CID for this conversation so a fresh
// device (or a cookie clear) can recover it via fetchArchiveHintsFromRelay() even
// if this batch is never anchored on-chain via a clean logout. Fire-and-forget —
// failure here must never block archiving.
// contactId here is the CONVERSATION PARTNER's contactId (the map key/lookup target), not
// the poster's own — the signature must be over BOTH identities and verified against the
// POSTER's own key (from), never the partner's, or every legitimate post 401s (two different
// people never share a signing key). See fetchArchiveHintsFromRelay's matching (from,
// contactId) GET path below.
async function postArchiveHint(contactId, cid, seq) {
    try {
        const from = window.state?.pqIdentity?.contactIdB58;
        if (!from) return;
        const msg = new TextEncoder().encode(`archive-hint:${from}:${contactId}:${cid}:${seq}`);
        const sig = b64encode(await window.xchat.signNonce(msg));
        await fetch(`${window.API_BASE || ''}/api/archive-hint`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ from, contactId, cid, seq, sig,
                                   sig2: window.xchat.signRequestPQ('archive-hint', msg) }),
        });
    } catch (_) {}
}

/**
 * Restore conversation history from IPFS by following the CID chain from the on-chain anchor.
 * Only called when localStorage has no messages for this conversation.
 *
 * @param {string} contactId - other party's contactIdB58
 * @returns {Array} restored messages, oldest first, or [] if nothing found
 */
export async function tryRestoreFromIPFS(contactId) {
    const state = window.state;
    if (!state?.pqIdentity || !state?.wallet) return [];

    const contact = state.contacts.get(contactId);
    if (!contact?.signPubKey) return [];

    const web3 = window.solanaWeb3;
    if (!web3) return [];

    // Look up the on-chain anchor
    let anchor;
    try {
        anchor = await lookupMessageArchive(
            state.pqIdentity.pdaSeed,
            b58decode(contactId),
            'https://rpc.mainnet.x1.xyz',
            web3,
            window.xchat?.getArchiveAuthPub?.() || null
        );
    } catch (e) {
        console.warn('[Archive] Chain lookup failed:', e.message);
        return [];
    }
    if (!anchor) return [];

    const theirKeyBytes = _b64DecodeKey(contact.signPubKey);
    const convKey = window.xchat.getConvKey(theirKeyBytes);
    if (!convKey) return [];

    // Follow the CID chain from latest → oldest
    const batches = [];
    let cid = anchor.cid;
    let safetyLimit = 500; // max 500 batches (~5000 msgs/batch = 500k msgs max)

    while (cid && safetyLimit-- > 0) {
        try {
            const encrypted = await fetchFromIPFS(cid);
            const batch = decryptBatch(convKey, encrypted);

            // ── Batch integrity checks (MED-7) ──────────────────────────────
            if (batch.v !== 1) {
                console.warn('[Archive] Unknown batch version', batch.v, '— stopping restore');
                break;
            }
            if (batch.contact !== contactId) {
                console.warn('[Archive] Batch contact mismatch — chain may be forged, stopping');
                break;
            }
            // from must be one of the two conversation parties
            const myId = window.xchat.getMyContactId();
            if (batch.from !== contactId && batch.from !== myId) {
                console.warn('[Archive] Batch from unknown party — stopping restore');
                break;
            }
            // seq must be strictly decreasing as we walk backward (batches prepended)
            if (batches.length > 0 && batch.seq >= batches[0].seq) {
                console.warn('[Archive] Batch seq out of order — chain may be forked, stopping');
                break;
            }
            // ── End integrity checks ──────────────────────────────────────────

            batches.unshift(batch); // prepend so oldest is first
            cid = batch.prev_cid || null;
        } catch (e) {
            console.warn(`[Archive] Failed to fetch/decrypt batch ${cid}:`, e.message);
            break;
        }
    }

    if (batches.length === 0) return [];

    // Flatten all batches → message array
    const msgs = [];
    for (const batch of batches) {
        for (const m of (batch.msgs || [])) {
            msgs.push({
                id:        m.id,
                timestamp: m.ts,
                content:   m.content,
                type:      m.type || 'text',
                direction: m.sent ? 'sent' : 'received',
                ...(m.replyTo ? { replyTo: m.replyTo } : {}),
            });
        }
    }

    // Update archive state so we don't re-archive what we just loaded
    const archState = loadArchiveState();
    archState[contactId] = {
        seq:             anchor.seq,
        lastCid:         anchor.cid,
        lastArchivedIdx: msgs.length - 1,
    };
    saveArchiveState(archState);

    console.log(`[Archive] Restored ${msgs.length} messages for ${contactId.slice(0, 8)} from IPFS`);
    return msgs;
}

// ── IPFS helpers ──────────────────────────────────────────────────────────────

// Fallback gateway list for reads — vault.x1.xyz is still the sole upload target
// (replacing that is a bigger change, deferred), but if it's ever unreachable,
// reads can still succeed via a public gateway or the connected relay's own
// pinned copy (prepended at runtime by getRelayInfo(), see xchat.js).
const IPFS_GATEWAYS = ['https://vault.x1.xyz', 'https://ipfs.io', 'https://dweb.link'];

function _currentGateways() {
    const relayGw = window.state?.ipfsGateway;
    return relayGw && !IPFS_GATEWAYS.includes(relayGw) ? [relayGw, ...IPFS_GATEWAYS] : IPFS_GATEWAYS;
}

// Best-effort: ask the connected relay to pin a CID we just uploaded to vault.x1.xyz.
// Fire-and-forget — a relay with no local IPFS daemon just no-ops.
function pinToRelay(cid) {
    fetch(`${window.API_BASE || ''}/api/pin`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ cid }),
    }).catch(() => {});
}

// Default upload target is vault.x1.xyz (shared IPFS service; no local node required on the
// relay). Opt-in 'xchat-upload-via-relay'=1 routes the (already AES-256-GCM-encrypted) archive
// batch through the relay's own IPFS node instead, hiding the user's IP from vault. Ciphertext
// only — no host ever sees plaintext either way.
async function _archiveAddViaRelay(form) {
    const res = await fetch(`${window.API_BASE || ''}/api/ipfs-add?pin=true`, { method: 'POST', body: form });
    if (!res.ok) throw new Error(`relay add ${res.status}`);
    const last = (await res.text()).trim().split('\n').filter(Boolean).pop();
    const json = JSON.parse(last);
    if (!json.Hash) throw new Error('relay add response missing Hash');
    return json.Hash;
}
async function _archiveAddViaVault(form) {
    const res = await fetch(IPFS_ADD_URL, { method: 'POST', body: form, signal: AbortSignal.timeout(20000) });
    if (!res.ok) throw new Error(`IPFS upload failed: ${res.status}`);
    const json = await res.json();
    if (!json.Hash) throw new Error('IPFS response missing Hash');
    return json.Hash; // CIDv0 string "Qm..."
}
async function uploadToIPFS(encryptedBytes) {
    const form = new FormData();
    form.append('file', new Blob([encryptedBytes], { type: 'application/octet-stream' }));
    let preferRelay = false;
    try { preferRelay = localStorage.getItem('xchat-upload-via-relay') === '1'; } catch (_) {}
    if (preferRelay) {
        try { return await _archiveAddViaRelay(form); }
        catch (_) { return await _archiveAddViaVault(form); }
    }
    // Default vault, then the relay's own node — vault was the only target, so an outage
    // there silently stopped every archive backup.
    try { return await _archiveAddViaVault(form); }
    catch (vaultErr) {
        try { return await _archiveAddViaRelay(form); }
        catch (_) { throw vaultErr; }
    }
}

async function fetchFromIPFS(cid) {
    const MAX_ARCHIVE_BYTES = 10 * 1024 * 1024; // 10 MB guard — prevents OOM from malicious/corrupt CIDs
    let lastErr;
    for (const gateway of _currentGateways()) {
        try {
            const res = await fetch(`${gateway}/ipfs/api/v0/cat?arg=${encodeURIComponent(cid)}`, { method: 'POST', signal: AbortSignal.timeout(20000) });
            if (!res.ok) throw new Error(`IPFS fetch failed: ${res.status} for ${cid}`);
            const cl = res.headers.get('content-length');
            if (cl && parseInt(cl, 10) > MAX_ARCHIVE_BYTES)
                throw new Error(`IPFS blob too large: ${cl} bytes (max ${MAX_ARCHIVE_BYTES})`);
            const buf = await res.arrayBuffer();
            if (buf.byteLength > MAX_ARCHIVE_BYTES)
                throw new Error(`IPFS blob too large: ${buf.byteLength} bytes (max ${MAX_ARCHIVE_BYTES})`);
            return new Uint8Array(buf);
        } catch (e) {
            lastErr = e;
        }
    }
    throw lastErr || new Error(`IPFS fetch failed for ${cid}`);
}

// ── Archive state (encrypted localStorage) ────────────────────────────────────
// { [contactId]: { seq, lastCid, lastArchivedIdx } }

function archiveStateKey() {
    return `xchat-archive-${window.state?.wallet}`;
}

function loadArchiveState() {
    if (!window.lsGet) return {};
    return window.lsGet(archiveStateKey(), {});
}

function saveArchiveState(s) {
    if (!window.lsSet) return;
    window.lsSet(archiveStateKey(), s);
}

// ── Key decoding helper ───────────────────────────────────────────────────────

function _b64DecodeKey(key) {
    if (key instanceof Uint8Array) return key;
    if (typeof key === 'string') {
        // base64-encoded
        return new Uint8Array(atob(key).split('').map(c => c.charCodeAt(0)));
    }
    throw new Error('Cannot decode key');
}
