/**
 * xchat-archive.js — IPFS Message Archive + On-Chain CID Anchoring
 *
 * Architecture:
 *   - Each conversation is periodically encrypted and uploaded to IPFS as a batch.
 *   - Each batch embeds a `prev_cid` pointer → linked list of all history on IPFS.
 *   - The newest CID is filed with the relay and, if the user turns that on, anchored on-chain
 *     (store_message_cid_v2, xchat_pq_v2). Both are filed under an opaque id only we can derive,
 *     so neither the relay's file nor the chain says who the conversation is with.
 *   - A pointer is only a claim (the chain's is signed with Ed25519, so not post-quantum): it
 *     counts when its batch decrypts with our key and carries the seq the pointer states.
 *   - Each party keeps its own archive under its own key; the other party cannot read it.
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
 *   tryRestoreFromIPFS() — called when a chat is opened and needsRestore() says so
 *   forgetArchive()      — called when the user deletes a conversation
 *   stopArchive()        — called on disconnect; clears timer
 */

import { encryptBatch, decryptBatch, b58decode, b58encode, b64encode } from './xchat-pq-crypto.js?v=20261227a';
// deriveConvKey is NOT imported here — call window.xchat.getConvKey(theirSignPubKeyB64) instead.
// This keeps signPrivKey inside xchat.js and prevents it from leaking via window.state.
// On-chain anchoring goes through window.xchat.anchorArchiveCid() (xchat.js), which signs
// with a disposable, faucet-funded fee-payer derived from signPrivKey — never the real
// wallet — so the anchor transaction's signer can't be correlated back to it. See
// deriveArchiveFeePayerSeed's doc comment in xchat-pq-crypto.js for the full rationale.
import { lookupMessageArchive } from './xchat-pq-chain.js?v=20261227a';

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
    // Most people would fund this from their own wallet, which ties that wallet to the archive
    // for good. Anchors no longer name the contact (opaque ids), but ones written before
    // 2026-12-27 do, so for those accounts the link still reaches their contacts.
    const privacyNote = 'Use an unlinked source (exchange withdrawal, or a wallet not tied to this identity). '
        + 'Sending from your own main wallet publicly links that wallet to your chat backups.';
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
 * At login: finish what a force-quit interrupted. Anchors batches that were uploaded but never
 * anchored (only if on-chain backup is on), retries deletions that could not be recorded, and
 * moves hints stored under a contact's ID to the opaque one.
 */
export async function anchorPendingCids() {
    if (!window.state?.pqIdentity || !window.state?.wallet) return;
    for (const contactId of Object.keys(loadArchiveState())) {
        try {
            const conv = loadArchiveState()[contactId];
            if (conv?.tomb) { await _writeTombstone(contactId); continue; }
            if (!conv?.lastCid || !conv.seq) continue;
            if (!conv.hinted) await postArchiveHint(contactId, conv.lastCid, conv.seq);
            await _withLock(contactId, () => _anchorHead(contactId));
        } catch (e) { console.warn(`[Archive] Login check failed for ${contactId.slice(0, 8)}:`, e.message); }
    }
}

/** Put this conversation's newest batch on chain, unless it is there already. */
async function _anchorHead(contactId) {
    const conv = loadArchiveState()[contactId];
    if (!conv?.lastCid || conv.anchoredSeq === conv.seq) return;
    if (!window.isOnChainArchiveEnabled?.() || !window.solanaWeb3) return;
    const key = archiveStateKey(), id = window.xchat.getArchiveConvId(contactId);
    const onChain = await lookupMessageArchive(null, id, window.xchat.chainRpcUrl(), window.solanaWeb3, window.xchat.getArchiveAuthPub());
    if (!onChain || onChain.seq < conv.seq) {
        const r = await window.xchat.anchorArchiveCid({ contactId: id, cid: conv.lastCid, seq: conv.seq });
        if (!r?.sig) {
            if (r?.disabled) return;
            console.warn(`[Archive] Could not anchor seq=${conv.seq} on-chain:`, r?.unfunded ? 'fee payer unfunded' : r?.error || 'unknown error');
            if (r?.unfunded) warnFeePayerUnfunded(); else warnArchiveAnchorFailed(r?.error);
            return;
        }
        console.log(`[Archive] Anchored on-chain: seq=${conv.seq}`);
    }
    _patchConv(key, contactId, { anchoredSeq: conv.seq });
}

/**
 * Archive all conversations that have messages since the last archive.
 * @param {boolean} anchorOnChain - also anchor each newest batch on-chain (logout path only)
 */
export async function archiveAllPending(anchorOnChain = false) {
    const state = window.state;
    if (!state?.pqIdentity || !state?.wallet) return;

    let archived = 0;
    for (const contactId of [...state.contacts.keys()]) {
        try {
            if (await archiveConversation(contactId, { silent: true, anchorOnChain })) archived++;
        } catch (e) {
            // Suppress periodic noise for contacts with incomplete keys (old format).
            // Still warn on logout path (anchorOnChain=true) since that's user-initiated.
            if (anchorOnChain || e.message !== 'Identity not ready for archive') {
                console.warn(`[Archive] Failed for ${contactId.slice(0, 8)}:`, e.message);
            }
        }
    }
    if (archived > 0) console.log(`[Archive] Archived ${archived} conversation(s)`);
}

/**
 * Archive a single conversation to IPFS and optionally anchor the CID on-chain.
 * One at a time per conversation, across tabs: two overlapping runs wrote the same seq twice.
 * @returns {boolean} true if a batch was created, false if skipped
 */
export async function archiveConversation(contactId, opts = {}) {
    const state = window.state;
    if (!state?.pqIdentity || !state?.wallet) throw new Error('Not connected');
    const contact = state.contacts.get(contactId);
    if (!contact?.signPubKey) {
        if (!opts.silent) console.warn('[Archive] No signPubKey for', contactId.slice(0, 8));
        return false;
    }
    const convKey = window.xchat.getConvKey(_b64DecodeKey(contact.signPubKey));
    if (!convKey) throw new Error('Identity not ready for archive');
    if (loadArchiveState()[contactId]?.tomb) await _writeTombstone(contactId); // deleted, then added again
    return _withLock(contactId, async () => {
        const did = await _archiveNew(contactId, convKey);
        // Also when nothing was new: the periodic run may have uploaded it all already.
        if (opts.anchorOnChain) await _anchorHead(contactId);
        return did;
    });
}

async function _archiveNew(contactId, convKey) {
    const state = window.state, key = archiveStateKey(), me = window.xchat.getMyContactId();
    if (!state.messages.get(contactId)?.length) return false;
    let conv = loadArchiveState()[contactId];
    // First backup from this device: continue the existing chain. Starting again at 1 would
    // cut off everything backed up before.
    if (!_isSettled(conv)) conv = await _resolveForWrite(key, contactId, convKey);

    // Read after the await above: messages may have arrived or been deleted meanwhile.
    const messages = state.messages.get(contactId) || [];
    const start = _archiveStart(conv, messages);
    const newMsgs = messages.slice(start).filter((m) => !m.streaming && !m.is_streaming_placeholder);
    if (newMsgs.length === 0) return false;

    const seq = conv.seq + 1;
    const cid = await _uploadBatch(convKey, {
        v:           1,
        from:        me,
        contact:     contactId,
        seq,
        prev_cid:    conv.lastCid || null,
        archived_at: Date.now(),
        msgs:        newMsgs.map(m => ({
            id:      m.id,
            ts:      m.timestamp,
            content: m.content,
            type:    m.type || 'text',
            sent:    m.direction === 'sent',
            ...(m.session ? { session: m.session } : {}),
            ...(m.replyTo ? { replyTo: m.replyTo } : {}),
        })),
    });
    // Signed out, or switched account, during the upload: this state belongs to the old account.
    if (window.xchat.getMyContactId() !== me) return false;

    // Messages (or the whole conversation) may have been deleted during the upload.
    const now = loadArchiveState()[contactId];
    if (now?.tomb) return false;
    const lastId = newMsgs[newMsgs.length - 1].id || null;
    const live = state.messages.get(contactId) || [];
    const at = lastId ? live.findIndex((m) => m.id === lastId) : -1;
    const kept = at >= 0 ? null : live.filter((m) => messages.indexOf(m) >= 0 && messages.indexOf(m) < start + newMsgs.length);
    _patchConv(key, contactId, {
        ...conv, ...(now || {}), unsettledSince: undefined,
        seq, lastCid: cid,
        lastId: kept ? kept[kept.length - 1]?.id || null : lastId,
        lastArchivedIdx: kept ? kept.length - 1 : at,
        hinted: false,
    });
    await postArchiveHint(contactId, cid, seq);
    return true;
}

async function _uploadBatch(convKey, batch) {
    const cid = await uploadToIPFS(encryptBatch(convKey, batch));
    console.log(`[Archive] Uploaded batch seq=${batch.seq} for ${batch.contact.slice(0, 8)} → ${cid}`);
    pinToRelay(cid);
    return cid;
}

/**
 * Tell the relay which batch is newest, so a new device can find it without the chain. Never
 * blocks archiving. Filed under the conversation's OPAQUE id: under the contact's ID, the
 * relay's hint file was a list of who talks to whom. `replaces` drops the entry an older
 * client stored that way.
 */
async function postArchiveHint(contactId, cid, seq) {
    try {
        const from = window.xchat.getMyContactId(), key = archiveStateKey();
        if (!from) return;
        const id = b58encode(window.xchat.getArchiveConvId(contactId));
        const msg = new TextEncoder().encode(`archive-hint:${from}:${id}:${cid}:${seq}`);
        const res = await fetch(`${window.API_BASE || ''}/api/archive-hint`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ from, contactId: id, cid, seq, replaces: contactId,
                                   sig: b64encode(await window.xchat.signNonce(msg)),
                                   sig2: window.xchat.signRequestPQ('archive-hint', msg) }),
            signal: AbortSignal.timeout(15000),
        });
        if (res.ok && (await res.json()).replaced && loadArchiveState()[contactId]?.seq === seq
            && window.xchat.getMyContactId() === from) _patchConv(key, contactId, { hinted: true });
    } catch (_) {}
}

/** The relay's hint for one id, or null if it has none. Throws if the relay can't say. */
async function _fetchHint(id) {
    const from = window.xchat.getMyContactId();
    const ts  = Math.floor(Date.now() / 1000);
    const readMsg = new TextEncoder().encode(`archive-hint-read:${from}:${id}:${ts}`);
    const sig = b64encode(await window.xchat.signNonce(readMsg));
    const res = await fetch(`${window.API_BASE || ''}/api/archive-hint/${from}/${id}?ts=${ts}&sig=${encodeURIComponent(sig)}`,
        // ML-DSA companion in a header — too large for a query string.
        { headers: { 'X-Xchat-Sig2': window.xchat.signRequestPQ('archive-hint-read', readMsg) }, signal: AbortSignal.timeout(15000) });
    if (res.status === 404) return null;
    if (!res.ok) throw new Error(`hint ${res.status}`);
    const h = await res.json();
    return h?.cid && Number.isSafeInteger(h.seq) && h.seq > 0 ? { cid: h.cid, seq: h.seq } : null;
}

// Real counters stay tiny. Without a bound, one forged pointer with a huge seq would use up the
// number space, and seq may only ever grow.
const MAX_SEQ = 1_000_000;

/**
 * Find the newest backup of a conversation. Pointers come from the relay (untrusted) and the
 * chain (written with Ed25519, so not post-quantum) and are only claims: one counts when the
 * batch it names decrypts with our key, is ours, is for this contact, and carries the seq the
 * pointer claims. That exposes a pointer moved to garbage or rolled back to an old batch,
 * whoever moved it.
 */
async function _resolveHead(contactId, convKey) {
    const id = window.xchat.getArchiveConvId(contactId), web3 = window.solanaWeb3;
    const chain = (cid, seed) => web3
        ? lookupMessageArchive(seed, cid, window.xchat.chainRpcUrl(), web3, window.xchat.getArchiveAuthPub())
        : Promise.reject(new Error('web3 not loaded'));
    const found = await Promise.allSettled([
        chain(id, null), chain(b58decode(contactId), window.state.pqIdentity.pdaSeed), // second: written before opaque ids
        _fetchHint(b58encode(id)), _fetchHint(contactId),
    ]);
    let unsure = found.some((r) => r.status === 'rejected');
    const heads = [], seen = new Set(), mine = loadArchiveState()[contactId];
    for (const h of [...found.map((r) => r.status === 'fulfilled' && r.value), { cid: mine?.lastCid, seq: mine?.seq }]) {
        if (h?.cid && h.seq > 0 && !seen.has(`${h.cid}:${h.seq}`)) { seen.add(`${h.cid}:${h.seq}`); heads.push(h); }
    }
    heads.sort((a, b) => b.seq - a.seq);
    for (const h of heads) {
        let blob;
        try { blob = await fetchFromIPFS(h.cid); } catch (_) { unsure = true; continue; }
        try {
            const batch = _openBatch(convKey, blob, contactId);
            if (batch.seq !== h.seq) throw new Error(`pointer says seq ${h.seq}, batch is seq ${batch.seq}`);
            return { cid: h.cid, seq: h.seq, batch, heads, unsure };
        } catch (e) {
            console.warn(`[Archive] Ignoring a backup pointer for ${contactId.slice(0, 8)} that fails its check:`, e.message);
        }
    }
    return { cid: null, seq: 0, batch: null, heads, unsure };
}

function _openBatch(convKey, blob, contactId) {
    const batch = decryptBatch(convKey, blob);
    if (batch.v !== 1) throw new Error(`unknown batch version ${batch.v}`);
    if (batch.contact !== contactId) throw new Error('batch belongs to another conversation');
    if (batch.from !== window.xchat.getMyContactId()) throw new Error('batch from someone else');
    return batch;
}

const RESOLVE_GIVE_UP_MS = 3 * 24 * 3600 * 1000;

async function _resolveForWrite(key, contactId, convKey) {
    const r = await _resolveHead(contactId, convKey);
    const cur = loadArchiveState()[contactId];
    if (_isSettled(cur)) return cur;
    if (r.unsure) {
        // Something could not be read, so an older backup may exist that we can't see. Try again
        // at the next run, but not forever: a pointer to a lost file would stop all backups.
        const since = cur?.unsettledSince || Date.now();
        if (Date.now() - since < RESOLVE_GIVE_UP_MS) {
            _patchConv(key, contactId, { seq: 0, lastCid: null, lastArchivedIdx: -1, unsettledSince: since });
            throw new Error('could not check for an earlier backup, will retry');
        }
    }
    const usable = r.heads.filter((h) => h.seq <= MAX_SEQ);
    return {
        seq: Math.max(r.seq, 0, ...usable.map((h) => h.seq)),
        lastCid: r.cid || usable[0]?.cid || null,
        lastArchivedIdx: -1,
        lastId: r.batch?.msgs?.[r.batch.msgs.length - 1]?.id || null,
        unrestored: r.heads.length > 0,   // opening the chat still loads the older messages
    };
}

const _restoreTried = new Set();

/** Should opening this chat look for a backup? At most once per conversation and session. */
export function needsRestore(contactId, hasMessages) {
    const conv = loadArchiveState()[contactId];
    if (_restoreTried.has(`${archiveStateKey()}:${contactId}`) || conv?.tomb) return false;
    if (!_isSettled(conv) || conv.unrestored) return true;
    // `pruned`: it is empty because the user deleted what was in it.
    return !hasMessages && !conv.pruned && !!conv.lastCid;
}

/**
 * Load a conversation's history by walking its batches from the newest one back.
 * @returns {Array} restored messages, oldest first, or [] if nothing found
 */
export async function tryRestoreFromIPFS(contactId) {
    const state = window.state;
    if (!state?.pqIdentity || !state?.wallet) return [];
    const contact = state.contacts.get(contactId);
    if (!contact?.signPubKey) return [];
    const convKey = window.xchat.getConvKey(_b64DecodeKey(contact.signPubKey));
    if (!convKey) return [];
    _restoreTried.add(`${archiveStateKey()}:${contactId}`);
    return _withLock(contactId, () => _restore(contactId, convKey));
}

async function _restore(contactId, convKey) {
    const key = archiveStateKey(), me = window.xchat.getMyContactId();
    const head = await _resolveHead(contactId, convKey);
    const batches = head.batch ? [head.batch] : [];
    let cid = head.batch?.prev_cid || null, complete = true;
    for (let left = 500; cid && left > 0; left--) {
        try {
            const batch = _openBatch(convKey, await fetchFromIPFS(cid), contactId);
            if (batch.seq >= batches[0].seq) throw new Error('batches out of order');
            batches.unshift(batch);
            cid = batch.prev_cid || null;
        } catch (e) {
            console.warn(`[Archive] Older history is missing from batch ${cid}:`, e.message);
            complete = false;
            break;
        }
    }
    if (window.xchat.getMyContactId() !== me) return [];
    const cur = loadArchiveState()[contactId];
    if (cur?.tomb) return [];   // deleted while we were loading

    const msgs = batches.flatMap((b) => (b.msgs || []).map((m) => ({
        id:        m.id,
        timestamp: m.ts,
        content:   m.content,
        type:      m.type || 'text',
        direction: m.sent ? 'sent' : 'received',
        ...(m.session ? { session: m.session } : {}),
        ...(m.replyTo ? { replyTo: m.replyTo } : {}),
    })));

    const unrestored = !complete || head.unsure || (!head.batch && head.heads.length > 0) || undefined;
    if (_isSettled(cur) && cur.seq >= head.seq) _patchConv(key, contactId, { unrestored });
    else if (head.batch) {
        // With `unsure`, a newer backup may exist: stay unsettled so the next one checks again.
        _patchConv(key, contactId, { seq: head.seq, lastCid: head.cid, lastArchivedIdx: msgs.length - 1,
            lastId: msgs[msgs.length - 1]?.id || null, unrestored, hinted: false,
            unsettledSince: head.unsure ? (cur?.unsettledSince || Date.now()) : undefined });
    } else if (!head.unsure && !head.heads.length) {
        _patchConv(key, contactId, { seq: 0, lastCid: null, lastArchivedIdx: -1, lastId: null, unsettledSince: undefined });
    }
    if (msgs.length) console.log(`[Archive] Restored ${msgs.length} messages for ${contactId.slice(0, 8)} from IPFS`);
    return msgs;
}

/**
 * The user deleted this conversation. IPFS files can't be recalled, so an empty batch becomes the
 * newest one, linked to nothing: otherwise adding the contact again, or signing in on another
 * device, brought the deleted messages back. Call BEFORE removing the contact.
 */
export function forgetArchive(contactId) {
    const signPubKey = window.state?.contacts?.get(contactId)?.signPubKey;
    if (!signPubKey || !window.state.pqIdentity) return;
    const tomb = typeof signPubKey === 'string' ? signPubKey : b64encode(signPubKey);
    const conv = loadArchiveState()[contactId];
    _patchConv(archiveStateKey(), contactId, { seq: 0, lastCid: null, ...conv, lastArchivedIdx: -1, lastId: null, tomb,
        ...(_isSettled(conv) ? {} : { unsettledSince: conv?.unsettledSince || Date.now() }) });
    _writeTombstone(contactId).catch((e) => console.warn('[Archive] Deletion not recorded yet, will retry at next login:', e.message));
}

async function _writeTombstone(contactId) {
    await _withLock(contactId, async () => {
        const key = archiveStateKey(), me = window.xchat.getMyContactId();
        let conv = loadArchiveState()[contactId];
        if (!conv?.tomb) return;
        const convKey = window.xchat.getConvKey(_b64DecodeKey(conv.tomb));
        if (!convKey) return;
        if (!_isSettled(conv)) conv = { ...conv, ...await _resolveForWrite(key, contactId, convKey) };
        const done = { lastArchivedIdx: -1, lastId: null, tomb: undefined, unsettledSince: undefined, unrestored: undefined, pruned: true };
        if (!conv.seq) { _patchConv(key, contactId, { seq: 0, lastCid: null, ...done }); return; } // never backed up
        const seq = conv.seq + 1;
        const cid = await _uploadBatch(convKey, { v: 1, from: me, contact: contactId, seq, prev_cid: null, archived_at: Date.now(), msgs: [] });
        if (window.xchat.getMyContactId() !== me) return;
        _patchConv(key, contactId, { seq, lastCid: cid, hinted: false, ...done });
        await postArchiveHint(contactId, cid, seq);
        await _anchorHead(contactId);
    });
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
    const res = await fetch(`${window.API_BASE || ''}/api/ipfs-add?pin=true`, { method: 'POST', body: form, signal: AbortSignal.timeout(60000) });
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
// { [contactId]: { seq, lastCid, lastArchivedIdx, lastId, anchoredSeq, hinted,
//   unsettledSince?, unrestored?, pruned?, tomb? } }

// Where the next batch starts. The message id is the reliable marker: local history is
// trimmed and sessions can be deleted, and a bare index then points past messages that were
// never backed up. States written before lastId existed fall back to the index.
function _archiveStart(conv, messages) {
    const at = conv.lastId ? messages.findIndex((m) => m.id === conv.lastId) : -1;
    return at >= 0 ? at + 1 : Math.min(conv.lastArchivedIdx + 1, messages.length);
}

/** Call BEFORE removing messages from a conversation, so what stays is still backed up. */
export function archiveBeforeRemoval(contactId, messages, isRemoved) {
    const conv = loadArchiveState()[contactId]; if (!conv) return;
    const kept = messages.slice(0, _archiveStart(conv, messages)).filter((m) => !isRemoved(m));
    _patchConv(archiveStateKey(), contactId, { lastArchivedIdx: kept.length - 1, lastId: kept[kept.length - 1]?.id || null, pruned: true });
}

/** Do we know where this conversation's backup chain ends? */
function _isSettled(conv) { return !!conv && !conv.unsettledSince; }

/** Change one conversation's entry, read fresh: uploads take seconds, and saving a copy loaded
 *  before one overwrote what other conversations (or tabs) had recorded meanwhile. */
function _patchConv(key, contactId, patch) {
    if (!window.lsGet || !window.lsSet || key !== archiveStateKey()) return;
    const all = window.lsGet(key, {});
    all[contactId] = { ...all[contactId], ...patch };
    for (const k of Object.keys(all[contactId])) if (all[contactId][k] === undefined) delete all[contactId][k];
    window.lsSet(key, all);
}

const _tails = new Map();
async function _withLock(contactId, fn) {
    const name = `xchat-archive:${window.state?.wallet}:${contactId}`;
    if (navigator.locks?.request) return navigator.locks.request(name, fn);
    const run = (_tails.get(name) || Promise.resolve()).catch(() => {}).then(fn);
    _tails.set(name, run);
    try { return await run; } finally { if (_tails.get(name) === run) _tails.delete(name); }
}

function archiveStateKey() {
    return `xchat-archive-${window.state?.wallet}`;
}

function loadArchiveState() {
    if (!window.lsGet) return {};
    return window.lsGet(archiveStateKey(), {});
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
