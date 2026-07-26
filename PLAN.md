# Decentralized IPFS Pinning Plan

> **Status update (2026-07-04): Steps 1–4 below are implemented.** Kubo is running on
> 193.34.212.186 and wired via `IPFS_API_URL`; `/api/pin` exists; the client fallback
> gateway list is live in `xchat-archive.js`/`ipfs-upload.js`; `ipfsGateway` is surfaced
> in `/api/relay/info` (step 5). Client uploads still target `vault.x1.xyz` only — see
> "What This Does NOT Fix" below, still accurate. The archive CID hint section further
> down this file (message recovery gap) is also now implemented — see CLAUDE.md's
> message recovery table. Sections below are left as-written for historical reference.

## Current State

All IPFS operations are hardcoded to `vault.x1.xyz`:
- `xchat-archive.js:29-30` — message archive upload/fetch
- `ipfs-upload.js:32` — file upload/fetch
- `tools/xchat-publish.js:74` — website publish (has `--ipfs-gateway` override, but defaults to vault.x1.xyz)
- `webapp/server.js:71` — relay CDN and identity snapshots (configurable via `IPFS_GATEWAY` env, but not set)

`IPFS_API_URL` is not set on this server — relay does not pin locally.

Single point of failure: if vault.x1.xyz goes down permanently, all message history and files are lost.

---

## Step 1 — Install Kubo on this server (193.34.212.186)

This makes the relay a real IPFS node and the primary pin store.

```bash
wget https://dist.ipfs.tech/kubo/v0.28.0/kubo_v0.28.0_linux-amd64.tar.gz
tar -xzf kubo_v0.28.0_linux-amd64.tar.gz
sudo bash kubo/install.sh

# Init as the xchat user (or relay user)
ipfs init

# Configure to not expose API publicly — bind to localhost only
ipfs config Addresses.API /ip4/127.0.0.1/tcp/5001
ipfs config Addresses.Gateway /ip4/127.0.0.1/tcp/8080

# Start daemon (add systemd unit or run under pm2)
ipfs daemon
```

Systemd unit (recommended):
```bash
sudo tee /etc/systemd/system/ipfs.service > /dev/null <<EOF
[Unit]
Description=IPFS Daemon
After=network.target

[Service]
User=owlx1
ExecStart=/usr/local/bin/ipfs daemon
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl enable ipfs
sudo systemctl start ipfs
```

---

## Step 2 — Enable local pinning on the relay

Add to `relay.env`:
```bash
IPFS_API_URL=http://localhost:5001
IPFS_GATEWAY=https://vault.x1.xyz   # still used as read fallback
```

Restart:
```bash
pm2 restart ecosystem.config.cjs --update-env
```

**Effect:** The relay now pins every CID it serves via `/api/content/:cid/*` (websites) and uploads identity snapshots to the local daemon. vault.x1.xyz becomes a read fallback, not the sole custodian.

---

## Step 3 — Add `/api/pin` re-pin endpoint (server.js)

New endpoint: `POST /api/pin { cid }` — rate-limited, no auth required (CIDs are public by nature).

After a client uploads a message archive or file to vault.x1.xyz, it POSTs the CID to its home relay. The relay re-pins via `ipfsDaemonPost`.

```js
// In server.js — add after /api/signal
app.post('/api/pin', (req, res) => {
    if (!apiRateLimit(getClientIp(req))) return res.status(429).json({ error: 'Rate limit exceeded' });
    const { cid } = req.body || {};
    if (!cid || !/^[a-zA-Z0-9]{46,59}$/.test(cid)) return res.status(400).json({ error: 'Invalid CID' });
    if (!IPFS_API_URL) return res.json({ ok: true, pinned: false, reason: 'no local daemon' });
    ipfsDaemonPost(`${IPFS_API_URL}/api/v0/pin/add?arg=${encodeURIComponent(cid)}`)
        .catch(() => {});
    res.json({ ok: true, pinned: true });
});
```

In `xchat-archive.js` — after successful `uploadToIPFS(encrypted)`:
```js
fetch(`${getRelayBase()}/api/pin`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ cid }),
}).catch(() => {});  // fire-and-forget — pin failure is non-fatal
```

Same pattern in `ipfs-upload.js` after each `ipfsUpload()` call.

---

## Step 4 — Fallback gateway list on the client

Replace hardcoded constants in `xchat-archive.js` and `ipfs-upload.js` with an ordered list. On fetch, try all in parallel and take the first success.

```js
// xchat-archive.js
const IPFS_GATEWAYS = [
    'https://vault.x1.xyz',
    'https://ipfs.io',
    'https://dweb.link',
];

async function fetchFromIPFS(cid) {
    const results = await Promise.any(
        IPFS_GATEWAYS.map(gw =>
            fetch(`${gw}/ipfs/api/v0/cat?arg=${encodeURIComponent(cid)}`, { method: 'POST' })
                .then(r => { if (!r.ok) throw new Error(r.status); return r.arrayBuffer(); })
        )
    );
    return new Uint8Array(results);
}
```

For uploads: try vaults in sequence, use first success.

---

## Step 5 — Surface relay's IPFS gateway to the client (optional, relay-operator control)

Add `ipfsGateway` to `/api/relay/info` response. Client reads it at login and uses it as the primary gateway, allowing relay operators to fully control which IPFS node their users hit.

```js
// server.js — relay info endpoint
ipfsGateway: IPFS_GATEWAY_CDN,  // already a const — just expose it
```

```js
// xchat.js — at login, after fetchRelayInfo()
if (info.ipfsGateway) state.ipfsGateway = info.ipfsGateway;
```

---

## Execution Order

| Step | File(s) changed | Time estimate | Prerequisite |
|---|---|---|---|
| 1 | Server OS — install Kubo | ~15 min | None |
| 2 | `relay.env` | ~5 min | Step 1 |
| 3 | `server.js`, `xchat-archive.js`, `ipfs-upload.js` | ~1 hour | Step 2 |
| 4 | `xchat-archive.js`, `ipfs-upload.js` | ~1 hour | None (independent) |
| 5 | `server.js`, `xchat.js` | ~30 min | Step 2 |

Steps 1+2 alone make the relay a real pinning node for website content and identity snapshots.
Steps 3+4 close the gap for message archives and files.
Step 5 is optional polish.

---

## What This Does NOT Fix

- **Client uploads still go to vault.x1.xyz first** — Step 3 adds relay as a second pin, not a replacement upload target. Full replacement requires a relay upload proxy endpoint (larger change, deferred).
- **kryptark.com relay** — needs the same Kubo install + `IPFS_API_URL` set by Theo. Independent action required on that server.
- **X25519 vulnerability in archives** — IPFS archive encryption now uses HKDF-SHA256 (v2, PQ-safe). Files use ML-KEM-768 (v3). Legacy v1/v2 file transfers remain classical.

---

# Message Recovery Across Devices (Archive CID Hint)

## Problem

Cross-device recovery already works for **clean logout** — `disconnectWallet` calls
`archiveAllPending(true)` → uploads to IPFS → anchors CID on-chain → new device reads
on-chain PDA → follows CID chain → full history restored.

The gap: `anchorPendingCids()` at login reads from `loadArchiveState()` which is encrypted
localStorage (`xchat-archive-${wallet}`). If localStorage was cleared **without a prior
clean logout** (cookie clear, browser data wipe, new device after crash/force-quit), that
returns `{}` — nothing to anchor. Recovery only goes back to the last clean logout anchor.
IPFS has the batches but there is no pointer to them.

## Fee behaviour at login / logout

- **Login** — `anchorPendingCids()` fires a `storeMessageCid` on-chain tx **only if**
  there are unanchored CIDs in localStorage. Returning users with nothing pending: **no fee**.
- **Logout** — `archiveAllPending(true)` fires one `storeMessageCid` tx per conversation
  that has new messages since the last archive. No new messages: **no fee**. With new
  messages: one small tx fee per active conversation.
- The relay pays **nothing** — it stores only a string, no blockchain tx involved.

## Fix — Relay-backed CID hint store

After every IPFS upload the client POSTs the CID to its home relay (authenticated with
Ed25519 sig). The relay stores `contactId → { cid, seq }`. At login, `anchorPendingCids`
falls back to the relay hint when localStorage is empty, then anchors on-chain normally.

### Trust model
| What the relay sees | Sensitivity |
|---|---|
| `contactId` | Already known — it's the routing identity |
| Latest archive CID (a hash) | Reveals you have an archive; content unreadable |
| `seq` count | Reveals archive frequency only |
| Message content | Never — AES-256-GCM encrypted, key never leaves client |
| Who you talked to | Never — not embedded in the CID |

The relay can cause you to restore an older snapshot (stale hint) but **cannot read
messages or impersonate you**. Ed25519 sig on the POST prevents any third party from
poisoning your hint. This is within the relay's existing trust boundary (it already holds
your encrypted message queue and public keys).

### Changes required

**`server.js` — two new endpoints**

```js
// POST /api/archive-hint  { contactId, cid, seq, sig }
// sig = Ed25519Sign(signPrivKey, `archive-hint:${contactId}:${cid}:${seq}`)
// Stored in-memory Map (persisted to data/archive-hints.json, same dirty-flag pattern)
app.post('/api/archive-hint', (req, res) => {
    if (!apiRateLimit(getClientIp(req))) return res.status(429).json({ error: 'Rate limit' });
    const { contactId, cid, seq, sig } = req.body || {};
    if (!contactId || !cid || !sig) return res.status(400).json({ error: 'Missing fields' });
    if (!/^[a-zA-Z0-9]{46,59}$/.test(cid)) return res.status(400).json({ error: 'Invalid CID' });

    // Verify Ed25519 sig — look up signPubKey from identityMap
    const identity = identityMap.get(contactId);
    if (!identity) return res.status(404).json({ error: 'Unknown contactId' });
    const msg = Buffer.from(`archive-hint:${contactId}:${cid}:${seq}`);
    if (!verifyEd25519(identity.signPubKey, msg, sig))
        return res.status(403).json({ error: 'Invalid signature' });

    archiveHintMap.set(contactId, { cid, seq, ts: Date.now() });
    hintsDirty = true;
    res.json({ ok: true });
});

// GET /api/archive-hint/:contactId — only callable by the owner (same sig check)
// Simplification: no auth on GET — CID is not sensitive (content is encrypted)
app.get('/api/archive-hint/:contactId', (req, res) => {
    if (!apiRateLimit(getClientIp(req))) return res.status(429).json({ error: 'Rate limit' });
    const hint = archiveHintMap.get(req.params.contactId);
    if (!hint) return res.status(404).json({ error: 'No hint' });
    res.json(hint);
});
```

**`xchat-archive.js` — fire-and-forget POST after every IPFS upload**

```js
// After: const cid = await uploadToIPFS(encrypted);
async function postArchiveHint(contactId, cid, seq) {
    try {
        const msg = new TextEncoder().encode(`archive-hint:${contactId}:${cid}:${seq}`);
        const sig = b64encode(window.xchat.signMessage(msg)); // uses state.pqIdentity.signPrivKey
        await fetch(`${window.API_BASE}/api/archive-hint`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ contactId, cid, seq, sig }),
        });
    } catch (_) {} // fire-and-forget — never blocks archive
}
```

**`xchat-archive.js` — fallback in `anchorPendingCids`**

```js
// If loadArchiveState() returns {} (localStorage cleared), fetch hints from relay
export async function anchorPendingCids() {
    // ... existing checks ...
    let archState = loadArchiveState();

    // Fallback: if localStorage empty, ask relay for hints
    if (Object.keys(archState).length === 0) {
        archState = await fetchArchiveHintsFromRelay(); // GET /api/archive-hint/:contactId
        // for each known contactId in state.contacts
    }
    // ... rest of existing anchor logic unchanged ...
}
```

### Files changed
| File | Change |
|---|---|
| `webapp/server.js` | Add `archiveHintMap`, persistence to `data/archive-hints.json`, two endpoints |
| `webapp/public/xchat-archive.js` | `postArchiveHint()` after every upload; fallback in `anchorPendingCids` |

### What this achieves
- Cookie clear without logout → relay hint bridges the gap → anchored on-chain at next login
- New device after crash → same path
- Clean logout → unchanged (on-chain anchor already written, relay hint is redundant backup)
- Relay down → falls back to on-chain anchor, same as today — no regression
- No UX change, no extra wallet popups, no fee change

---

# Group Chats

## Architecture decision — pairwise fan-out, no shared group key

A group message is sent as N individually KEM-encapsulated + AES-GCM-encrypted envelopes,
one per member — exactly what `xchatSendMessage` (xchat.js:760) already does for a 1:1
message, just looped over the member list. There is no group symmetric key, no Megolm-style
key distribution, no ratchet.

**Why this over a shared group key:**
- Reuses the existing, already-audited crypto path (`xchatEncapsulate`, `computeMatchTag`,
  `signContent`, `encryptPayload`) and the existing relay/offline-queue/federation delivery
  (`POST /api/relay`, `pq_message`, 7-day TTL queue) completely unchanged. Zero new primitives,
  zero new server code required for v1.
- **Member removal is trivial.** A shared-key design (Signal/Matrix "megolm") requires
  re-keying and redistributing a new group key to every remaining member the moment someone
  is removed, or the removed member can still decrypt future messages. With pairwise fan-out
  there is no group key to leak — removing a member just means they stop being included in
  future fan-out. No rekey, no rotation problem.
- No single group-key compromise exposes the group's entire history — each message's
  confidentiality still rests on that specific pairwise KEM exchange.

**Tradeoffs, accepted for v1:**
- Cost scales O(N) in both client-side compute (N KEM encapsulations per message) and relay
  round-trips (N deliveries). Fine for realistic group sizes (dozens of members); this is not
  a broadcast/channel primitive for thousands of recipients.
- **Traffic-analysis caveat**: the relay sees N individual `pq_message` envelopes leave the
  same sender within the same second and could in principle correlate "these always travel
  together" into an inferred group structure, even though it can never read content or
  formally know a message is part of a "group" (there is no `groupId` visible outside the
  AES-GCM-authenticated payload). Not fixable without message batching/mixing — out of scope
  for v1, worth documenting alongside the repo's other honestly-flagged trust-model caveats.
- **Membership enforcement is soft/client-side only** — there is no on-chain group-authority
  program. A removed member's own client could retain stale local group state, and nothing
  cryptographically prevents them from still holding member keys — but they physically stop
  receiving new messages once every remaining member's client excludes them from fan-out.
  Same spirit as this repo's other documented trust-model limitations (recovery-key checksum
  gap, forward-secrecy correction) — flagged, not silently glossed over.

## Data model

No new file — group logic lives directly inside `xchat.js`, not a separate module. The reason:
group message sending needs the same privileged operations `xchatSendMessage` uses
(`state.pqIdentity.signPrivKey` for signing, KEM encapsulation) which are intentionally *not*
exposed to other modules — `window.state` is a `Proxy` that blocks `signPrivKey` /
`mlKemSecretKey` access specifically to limit XSS blast radius (xchat.js:6581). Adding a new
privileged `window.xchat.*` method just for groups would be a bigger security-relevant surface
change than keeping this code where the equivalent 1:1 logic already lives.

- A group is a `state.contacts` entry like any contact, keyed by `` `group:${groupIdB58}` ``
  instead of a contactId, with shape:
  ```js
  { type: 'group', groupId, name, members: [contactIdB58, ...], createdBy, createdAt, lastMessage, unread }
  ```
  `members` never includes yourself. Reusing `state.contacts`/`state.messages` means the
  entire existing sidebar, conversation-switching (`selectChat`), and message-storage
  (`persistMessages`/`loadPersistedMessages`, already generic over any string key) machinery
  works for groups with no changes.
- Persistence mirrors `contactStorageKey`/`persistContact`/`loadPersistedContacts` exactly:
  `` `xchat-group-${wallet}-${groupKey}` `` via the existing `lsSet`/`lsGet` encrypted
  localStorage helpers, enumerated by prefix scan at login the same way contacts are.
- Every group member must already be resolvable via `state.contacts.get(memberContactId)`
  (their own contactId key, with cached `mlKemPubKey`/`signPubKey`) — required anyway since
  fan-out needs each member's `mlKemPubKey` to encrypt to them. Group creation calls
  `getOrCreateContact()` on every selected member up front; the invite handler does the same
  for every member listed in an invite it receives, so a message's sender is always
  resolvable for signature verification even if the recipient never 1:1-chatted with them.

## Message envelope changes

Two additions to the existing payload shape (`xchat.js:768-776`):
- `payload.groupId` (base58 string) — present only on group messages, carried *inside* the
  AES-GCM-authenticated payload, so the relay never sees it in plaintext.
- Signature binding: `signContent(signPrivKey, content, timestamp, recipientStealthId)`
  (`xchat-pq-crypto.js:280`) takes any 32-byte value as the last argument. For a 1:1 message
  this is the recipient's own `contactId` (proves "sent to me specifically"). For a group
  message, every member's envelope is signed against the **same** `groupId` bytes instead —
  computed once per outgoing message, reused across every member's individually-encrypted
  copy. This is sound because confidentiality still comes from the per-member KEM shared
  secret (unique per envelope regardless); only the signed context changes, and `groupId` is
  a public identifier anyway. Verification mirrors this: `processIncomingMessage` uses
  `b58decode(payload.groupId)` as the bind value instead of `state.pqIdentity.contactId` when
  `payload.groupId` is present.

## Step 1 — Group creation + invite

`window.createGroup(name, memberContactIds)`:
1. Generate `groupId = b58encode(crypto.getRandomValues(new Uint8Array(32)))` — same shape as
   a contactId.
2. Resolve every member via `getOrCreateContact()` (skip + warn on any that fail).
3. Build the group object, `state.contacts.set('group:'+groupId, group)`, persist, open the
   new conversation.
4. Fan out `` `__GROUP_INVITE__:${JSON.stringify({groupId, name, members, createdBy})}` `` to
   every member via the **existing, unmodified** `xchatSendMessage()` 1:1 path — an invite is
   just a normal 1:1 message with a special-payload prefix, exactly like the existing
   `__REACTION__:`/`__EDIT__:`/`__PAYMENT_CANCEL__:` control-message convention
   (`xchat.js:1025-1051`). No new crypto path needed for invites at all.

Receiving an invite (handled in `processIncomingMessage`'s special-payload section, returns
`null` like the other control messages — never rendered as a chat bubble): parse, create/
update the local `group:` entry, `getOrCreateContact()` every listed member so their keys are
cached for future signature verification, persist, toast "Added to group X", refresh sidebar.

`__GROUP_MEMBER_ADDED__:` / `__GROUP_MEMBER_REMOVED__:` follow the identical pattern — fan out
a control message to remaining members, update the local `members` array, persist. No re-key
step for removal (see architecture rationale above).

## Step 2 — Sending a group message (fan-out)

New `xchatSendGroupMessage(groupKey, content, opts)` beside `xchatSendMessage` (same file,
same scope, same privileged access to `signPrivKey`). For each member: KEM-encapsulate to
their cached `mlKemPubKey`, build the payload (with `groupId` + the once-computed shared
`sig`), encrypt, `POST /api/relay` — the exact same request shape `xchatSendMessage` already
sends, just once per member instead of once per conversation. Zero server changes required:
the relay already handles `pq_message` delivery/queueing per-recipient and cannot tell a
group fan-out from N independent 1:1 sends.

`window.sendMessage()` (xchat.js:5370) gets exactly one new branch: if
`isGroupKey(state.activeChat)`, call `xchatSendGroupMessage` instead of `xchatSendMessage`.
Everything else in that function — local echo message construction, `addMessageToChat`,
`contact.lastMessage`, `updateContactsList`, `renderMessages` — is already generic over the
conversation key and needs no changes.

## Step 3 — Receiving a group message

`processIncomingMessage` (xchat.js:940): when decrypted `payload.groupId` is present, route
the message into the group's own conversation thread (`state.messages`/`state.contacts` key
`` `group:${groupId}` ``) instead of a 1:1 thread with the sender, and carry the sender's own
contactId on the returned message object (`senderContactId`) so the UI can label who sent it
— unlike 1:1 where the sender is always implicit. Signature verification looks up the
**sender's** `signPubKey` (`state.contacts.get(payload.from)`), not the group entry's (groups
have no signing key of their own — only individual members do).

If the group isn't known locally at all (never received the invite, or left), the message is
dropped with a warning — same fail-closed posture as the existing "no signPubKey for sender"
and "unsigned message" cases just above it in this function.

## Step 4 — UI

- Sidebar: a "New group" button next to the existing "Add contact" button
  (`.add-contact-btn`, index.html:2292), opening a `New Group` modal that mirrors the existing
  `#newChatModal` overlay pattern — group name input + a checkbox list of existing 1:1
  contacts (group members must already be resolvable contacts; start a 1:1 chat first if
  someone isn't listed yet).
- `updateContactsList()` (xchat.js:1651): group entries render with their stored `name` and a
  distinct avatar/icon instead of `shortenAddress()`/`getAvatarLetters()` (which would produce
  nonsense from a `group:...` key) — otherwise identical row markup, sort order, unread badge,
  and preview logic.
- `selectChat()` (xchat.js:3417): guard the 1:1-only side effects that don't make sense for a
  group key yet — `sendReadReceipts`, `injectCallButtons`/voice-video, and `tryRestoreFromIPFS`
  (see Step 5) are skipped for `isGroupKey(address)` for now.
- `renderMessages()` (xchat.js:2340): show the sender's name/contactId on each **received**
  bubble when the active chat is a group (skip for `direction === 'sent'` — your own messages
  are already visually distinct via bubble alignment).

## Step 5 — IPFS archive extension (deferred, not part of v1)

The existing per-conversation archive key is pairwise:
`` convKey = HKDF-SHA256(mySignPrivKey, theirSignPubKey, 'xchat-archive-v2') `` — there's no
single "other party" for a group. The natural extension, structurally identical to the
existing scheme, is a self-derived key salted by `groupId` instead of a counterpart's
`signPubKey` (`` HKDF-SHA256(mySignPrivKey, groupId, 'xchat-archive-group-v1') ``), with each
member archiving their own copy independently — and an archive PDA seeded
`` ["xchat-msg", pdaSeed, groupId] `` in place of `` ["xchat-msg", pdaSeed, contactId] ``,
identical shape, no new on-chain program needed. **Not implemented in v1** — group messages
are relay/localStorage-only until this lands; flagging the gap rather than half-building it.

## What this does NOT fix / explicitly defers

- Does not scale to large channels (O(N) fan-out cost) — realistic for small/medium groups only.
- No on-chain group-authority program — membership changes are soft/client-enforced, documented above.
- Relay-observable timing correlation across a group's fan-out sends — traffic-analysis caveat, not fixed.
- No IPFS archive / on-chain anchor for group conversations yet (Step 5) — relay-delivery + local storage only.
- No typing indicators or per-member read receipts for groups initially — multiplies signal traffic N-fold for limited value; can add later if wanted.
- No admin/permission model beyond "whoever fans out an add/remove message" — there is no cryptographic enforcement of who is allowed to change membership.

## Files changed
| File | Change |
|---|---|
| `webapp/public/xchat.js` | Group data model + persistence, `xchatSendGroupMessage`, `processIncomingMessage` group routing, `window.createGroup`, `window.sendMessage` branch, sidebar/selectChat/renderMessages group-awareness |
| `webapp/public/index.html` | "New group" button + modal, version bump |
| `webapp/server.js` | **No changes** — fan-out reuses `POST /api/relay` verbatim |
