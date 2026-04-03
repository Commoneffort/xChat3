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

import { encryptBatch, decryptBatch, b58decode, b58encode, b64encode } from './xchat-pq-crypto.js';
// deriveConvKey is NOT imported here — call window.xchat.getConvKey(theirSignPubKeyB64) instead.
// This keeps signPrivKey inside xchat.js and prevents it from leaking via window.state.
import { storeMessageCid, lookupMessageArchive } from './xchat-pq-chain.js';

const IPFS_ADD_URL  = 'https://vault.x1.xyz/ipfs/api/v0/add?pin=true';
const IPFS_CAT_URL  = 'https://vault.x1.xyz/ipfs/api/v0/cat?arg=';
const ARCHIVE_INTERVAL_MS = 10 * 60 * 1000; // 10 minutes
const BATCH_MSG_THRESHOLD  = 50;             // also archive if batch reaches 50 msgs

let _archiveTimer = null;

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
    if (!web3 || !state.walletProvider) return;

    const archState = loadArchiveState();
    const contactIds = Object.keys(archState);
    if (contactIds.length === 0) return;

    let anchored = 0;
    for (const contactId of contactIds) {
        const local = archState[contactId];
        if (!local?.lastCid || !local?.seq) continue;

        try {
            // Check what's currently on-chain
            const onChain = await lookupMessageArchive(
                state.pqIdentity.pdaSeed,
                b58decode(contactId),
                'https://rpc.mainnet.x1.xyz',
                web3
            );

            // Only anchor if local seq is ahead of on-chain
            if (onChain && onChain.seq >= local.seq) continue;

            await storeMessageCid({
                rpcUrl:        'https://rpc.mainnet.x1.xyz',
                wallet:        state.walletProvider,
                walletAddress: state.wallet,
                pdaSeed:       state.pqIdentity.pdaSeed,
                contactId:     b58decode(contactId),
                cid:           local.lastCid,
                seq:           local.seq,
                web3,
            });
            console.log(`[Archive] Anchored pending CID on login: seq=${local.seq} for ${contactId.slice(0, 8)}`);
            anchored++;
        } catch (e) {
            console.warn(`[Archive] Login anchor failed for ${contactId.slice(0, 8)}:`, e.message);
        }
    }
    if (anchored > 0) console.log(`[Archive] Anchored ${anchored} pending CID(s) on login`);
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

    // Anchor on-chain only when explicitly requested (e.g. clean logout)
    // Periodic/threshold archives skip this to avoid wallet popup spam
    if (opts.anchorOnChain) {
        const web3 = window.solanaWeb3;
        if (!web3 || !state.walletProvider) {
            console.warn('[Archive] web3 not available — skipping on-chain anchor');
        } else {
            await storeMessageCid({
                rpcUrl:        'https://rpc.mainnet.x1.xyz',
                wallet:        state.walletProvider,
                walletAddress: state.wallet,
                pdaSeed:       state.pqIdentity.pdaSeed,
                contactId:     b58decode(contactId),
                cid,
                seq,
                web3,
            });
            console.log(`[Archive] Anchored on-chain: seq=${seq} cid=${cid}`);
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
    return true;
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
            web3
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
                id:      m.id,
                time:    m.ts,
                content: m.content,
                type:    m.type || 'text',
                isSent:  m.sent,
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

async function uploadToIPFS(encryptedBytes) {
    const form = new FormData();
    form.append('file', new Blob([encryptedBytes], { type: 'application/octet-stream' }));
    const res = await fetch(IPFS_ADD_URL, { method: 'POST', body: form });
    if (!res.ok) throw new Error(`IPFS upload failed: ${res.status}`);
    const json = await res.json();
    if (!json.Hash) throw new Error('IPFS response missing Hash');
    return json.Hash; // CIDv0 string "Qm..."
}

async function fetchFromIPFS(cid) {
    const MAX_ARCHIVE_BYTES = 10 * 1024 * 1024; // 10 MB guard — prevents OOM from malicious/corrupt CIDs
    const res = await fetch(IPFS_CAT_URL + encodeURIComponent(cid), { method: 'POST' });
    if (!res.ok) throw new Error(`IPFS fetch failed: ${res.status} for ${cid}`);
    const cl = res.headers.get('content-length');
    if (cl && parseInt(cl, 10) > MAX_ARCHIVE_BYTES)
        throw new Error(`IPFS blob too large: ${cl} bytes (max ${MAX_ARCHIVE_BYTES})`);
    const buf = await res.arrayBuffer();
    if (buf.byteLength > MAX_ARCHIVE_BYTES)
        throw new Error(`IPFS blob too large: ${buf.byteLength} bytes (max ${MAX_ARCHIVE_BYTES})`);
    return new Uint8Array(buf);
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
