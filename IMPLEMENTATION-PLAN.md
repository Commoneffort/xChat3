# xChat PQ — Implementation Plan
**Date:** 2026-03-09 (revised)
**Features:** Feature 0 (contactId) → Feature 1 (contactId routing) → Feature 2 (IPFS history)
**Order is mandatory:** Feature 0 is a prerequisite for Features 1 and 2.

---

## WHY contactId — Summary

`stealthId = SHA-256(ml_kem_pubkey)` is derived from a public key that the relay serves to anyone
who asks. Once someone has your mlKemPubKey, they can compute your stealthId and find your
on-chain registration fee-payer. That links your wallet to your identity.

`contactId = HKDF(signPrivKey, ∅, 'xchat-contact-id-v1', 32)` requires your wallet's **private
key** to derive. No external observer can compute contactId from your wallet address or any of
your public keys. The on-chain link (fee-payer → PDA containing contactId) still exists, but
contactId is opaque — no one can go backwards from contactId to wallet without your private key.

**What changes:**
- contactId replaces stealthId as the public, shareable, routable identifier
- stealthId is kept **internally only** as the recipient binding in message signatures
  (changing message signing would break all existing messages — not worth it)
- On-chain PDA changes from `["xchat-id", stealthId]` to `["xchat-id", contactId]`
- Users share contactId (not wallet, not stealthId) — wallet stays private

**Nothing breaks:**
- ML-KEM key exchange: unchanged
- Ed25519 signing/verification: unchanged (still uses stealthId as recipient binding internally)
- Stealth address payments: unchanged (uses signPubKey for ECDH, independent of contactId)
- Payment receipts: unchanged
- AES-GCM encryption: unchanged

---

## FEATURE 0: contactId Identity Overhaul

### Goal
Introduce `contactId` as the wallet-unlinkable public identity. Replace stealthId everywhere it
is exposed externally (relay routing, sharing, on-chain PDA, IPFS paths). Keep stealthId as an
internal message-signing binding only.

### Shareable identity bundle (the "xchat ID card")
```json
{
  "contactId":   "a3f9...",
  "signPubKey":  "b58encoded...",
  "mlKemPubKey": "b58encoded..."
}
```
No wallet. No stealthId. QR-codeable, linkable, NFC-tappable. Self-sovereign.

---

### Step F0-1 — On-chain program update (programs/xchat_pq/src/lib.rs)

**This is the only step that cannot be undone easily. Do it first.**

**F0-1.1** Rename `stealth_id` → `contact_id` throughout the file:
- `pub struct XChatIdentity { pub contact_id: [u8; 32], pub key_hash: [u8; 32], ... }`
- `pub fn anchor_identity(ctx, contact_id: [u8; 32], key_hash: [u8; 32])`
- `#[instruction(contact_id: [u8; 32])]`
- PDA seeds: `seeds = [b"xchat-id", contact_id.as_ref()]`
- Event: `XChatIdentityAnchored { contact_id, key_hash, ... }`

**F0-1.2** Update the doc comment at the top:
```
contactId = HKDF(signPrivKey, ∅, 'xchat-contact-id-v1', 32)  — 32 bytes, PDA seed
key_hash  = SHA-256(ml_kem_pubkey || sign_pubkey)             — 32 bytes, on-chain
Full keys = relay (GET /api/identity/contact/:contactId)
```

**F0-1.3** Redeploy to X1 testnet:
```bash
anchor build
anchor deploy --provider.cluster testnet
```
Update `XCHAT_PQ_PROGRAM_ID` in `xchat-pq-chain.js` with the new program ID if it changes.
(Anchor upgrade authority can do in-place upgrade; if using `anchor upgrade`, program ID stays.)

**F0-1.4** Update `IX_ANCHOR_IDENTITY` discriminator in `xchat-pq-chain.js` if instruction name
changes. The discriminator is `SHA256("global:anchor_identity")[0:8]` — same instruction name,
same discriminator. Only changes if the instruction is renamed.

---

### Step F0-2 — deriveContactId (xchat-pq-crypto.js)

**F0-2.1** Add constant after existing `RECEIPT_INFO` / `STEALTH_INFO`:
```js
export const CONTACT_ID_INFO = 'xchat-contact-id-v1';
```

**F0-2.2** Add new exported function after `deriveIdentity()`:
```js
export function deriveContactId(signPrivKey) {
    const id    = hkdf(sha256, signPrivKey, new Uint8Array(0), enc(CONTACT_ID_INFO), 32);
    const idB58 = b58encode(id);
    return { contactId: id, contactIdB58: idB58 };
}
```

**F0-2.3** Update `deriveIdentity()` to also derive contactId:
```js
const { contactId, contactIdB58 } = deriveContactId(signSeed);
return { mlKemPubKey, mlKemSecretKey, signPrivKey, signPubKey,
         stealthId, stealthIdB58,           // kept — used for message signing binding only
         contactId, contactIdB58 };         // new — used for routing, sharing, on-chain PDA
```

**F0-2.4** Update `saveIdentityToSession()` — add two fields:
```js
contactId:    b64encode(identity.contactId),
contactIdB58: identity.contactIdB58,
```

**F0-2.5** Update `loadIdentityFromSession()` — add two fields:
```js
contactId:    b64decode(d.contactId),
contactIdB58: d.contactIdB58,
```
Guard: if `!d.contactId`, return null (forces re-derive on old sessions — safe).

---

### Step F0-3 — xchat-pq-chain.js

**F0-3.1** Update `deriveIdentityPDA()` parameter name and comment:
```js
export function deriveIdentityPDA(contactId, web3) {   // was stealthId
    // seeds: ["xchat-id", contactId (32 bytes)]
    const [pda] = PublicKey.findProgramAddressSync(
        [strToBytes('xchat-id'), contactId],
        new PublicKey(XCHAT_PQ_PROGRAM_ID)
    );
    return pda.toBase58();
}
```

**F0-3.2** Update `anchorIdentity()` — parameter rename + send contactId:
```js
export async function anchorIdentity(params) {
    const { rpcUrl, wallet, walletAddress, contactId, keyHash, web3 } = params;
    ...
    const pdaAddress = deriveIdentityPDA(contactId, web3);
    ...
    data.set(contactId, 8);    // was stealthId
    data.set(keyHash,   40);
```

**F0-3.3** Update `lookupIdentityAnchor(contactIdB58, rpcUrl, web3)` parameter and comment.
Update the return object: `contact_id` field instead of `stealthId`:
```js
return {
    contactId:  raw.slice(8, 40),
    keyHash:    raw.slice(40, 72),
    anchoredAt: Number(readI64LE(raw, 72)),
};
```

---

### Step F0-4 — server.js

**F0-4.1** Add secondary index alongside `identityMap`:
```js
const contactIdToWallet = new Map();   // contactIdB58 → walletAddress
```

**F0-4.2** Populate at startup in `loadIdentities()` loop:
```js
for (const [wallet, identity] of identityMap) {
    if (identity.contactId) contactIdToWallet.set(identity.contactId, wallet);
}
```

**F0-4.3** Update `POST /api/identity` handler:
- Change accepted field from `stealthId` to `contactId`
- Format validation regex stays the same (base58, 32–44 chars)
- Poisoning prevention: check `existing.contactId !== contactId` (was stealthId check)
- Store: `identityMap.set(wallet, { contactId, mlKemPubKey, signPubKey })`
- Maintain index: `contactIdToWallet.set(contactId, wallet)`
- Log: `${wallet.slice(0,8)}... → contactId ${contactId.slice(0,8)}...`

**F0-4.4** Add reverse lookup endpoint after existing `GET /api/identity/:wallet`:
```js
app.get('/api/identity/contact/:contactId', (req, res) => {
    if (!apiRateLimit(getClientIp(req), 10)) return res.status(429).json({ error: 'Rate limit exceeded' });
    if (!/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(req.params.contactId)) {
        return res.status(400).json({ error: 'Invalid contactId format' });
    }
    const wallet = contactIdToWallet.get(req.params.contactId);
    if (!wallet) return res.json({});
    const entry = identityMap.get(wallet);
    if (!entry) return res.json({});
    // Return keys but NOT wallet — preserve sender privacy
    res.json({ contactId: entry.contactId, mlKemPubKey: entry.mlKemPubKey, signPubKey: entry.signPubKey });
});
```
Note: do NOT return the wallet in this endpoint. The whole point is contactId → keys without
exposing wallet. Wallet is only needed server-side for `GET /api/identity/:wallet` (legacy path).

**F0-4.5** Data migration of identities.json:
Existing records have `{ stealthId, mlKemPubKey, signPubKey }` — no contactId. Two options:
- **Option A (recommended):** On next client login, `relayAnnounceIdentity` posts the new contactId.
  Server accepts it and updates the record. No server-side migration needed. Old-format records
  coexist harmlessly until users re-login (contactId field will just be absent).
- **Option B:** Write a one-time migration script — but server cannot compute contactId
  (requires signPrivKey, which only the client has). Option A is the only viable approach.

---

### Step F0-5 — xchat.js

**F0-5.1** Update `state` object comment:
```js
pqIdentity: null,  // { mlKemPubKey, mlKemSecretKey, signPrivKey, signPubKey,
                   //   stealthId, stealthIdB58,    <- internal only (message signing)
                   //   contactId, contactIdB58 }   <- public identity
contacts: new Map(),  // address -> { mlKemPubKey, signPubKey, stealthIdB58, contactIdB58, ... }
```

**F0-5.2** Update `relayAnnounceIdentity()`:
```js
async function relayAnnounceIdentity(wallet, contactId, identity) {
    const body = { wallet, contactId,
                   mlKemPubKey: b64encode(identity.mlKemPubKey),
                   signPubKey:  b64encode(identity.signPubKey) };
    ...
}
```
Callers: `relayAnnounceIdentity(walletAddress, identity.contactIdB58, identity)` in both
`connectWallet()` and `tryAutoReconnect()`.

**F0-5.3** Update `xchatAnchorIdentity()`:
```js
await anchorIdentity({
    ...
    contactId: identity.contactId,    // was identity.stealthId
    keyHash,
    ...
});
```
And the pre-check: `const existing = await lookupIdentityAnchor(identity.contactIdB58, ...)`.
Check `existing.contactId` matches `identity.contactId` (was stealthId check).

**F0-5.4** Update `getOrCreateContact()` — the relay identity lookup:
```js
// After fetching GET /api/identity/:wallet:
if (!data.contactId) { console.log('[Lookup] No contactId for', address.slice(0,8)); return null; }
// When mlKemPubKey present:
const contact = {
    mlKemPubKey:  keys.mlKemPubKey,
    signPubKey:   keys.signPubKey,
    stealthIdB58: keys.stealthIdB58,   // keep for legacy verification
    contactIdB58: data.contactId,
    ...
};
```
Also update the "no key" log message: reference contactId instead of stealthId.

**F0-5.5** Message signing — NO CHANGE.
`signContent(signPrivKey, content, timestamp, recipStealthId)` and its recipient binding
remain stealthId-based. stealthId is still derived inside `deriveIdentity()` and is available
in `state.pqIdentity.stealthId`. stealthId just stops being public/shared.

**F0-5.6** Contact persistence — update `persistContact()` / `loadPersistedContacts()`:
Add `contactIdB58` to the persisted contact object alongside `stealthIdB58`. Both are simple
strings — no encoding issues.

**F0-5.7** Update UI tooltip (around line 2537):
```js
const tip = contact?.contactIdB58
    ? `xchat ID (share this to be contacted):\n${contact.contactIdB58}`
    : '';
```
Also update the stealthId display at `state.pqIdentity?.stealthIdB58` usage (~line 2658) to show
`contactIdB58` instead — the `#walletStealthText` element should show contactId, not stealthId.
Label: "xchat ID" (not "Stealth ID").

**F0-5.8** Add "Copy xchat ID" / "Share xchat ID" button near the wallet badge:
Show the identity bundle as copyable JSON:
```js
const bundle = JSON.stringify({
    contactId:   state.pqIdentity.contactIdB58,
    signPubKey:  b64encode(state.pqIdentity.signPubKey),
    mlKemPubKey: b64encode(state.pqIdentity.mlKemPubKey),
}, null, 2);
navigator.clipboard.writeText(bundle);
```
This is the user's "identity card" — what they share instead of a wallet address.

---

### Step F0-6 — Deployment

- Redeploy on-chain program first (Step F0-1)
- Bump version: `xchat.js?v=20260309a` in index.html and xchat.html
- `pm2 restart qchat-server`
- Verify: login → check `state.pqIdentity.contactIdB58` is set in browser console
- Verify: `POST /api/identity` body now contains `contactId` not `stealthId`
- Verify: `GET /api/identity/contact/:contactId` returns keys

---

## FEATURE 1: contactId Relay Routing

### Goal
Route WebSocket connections and messages by contactId instead of wallet address. The relay
currently logs wallet↔wallet communication pairs. After this change, the relay only sees
contactId pseudonyms — not linkable to wallet addresses.

**This is the renamed "StealthId routing" from the original plan. All steps are identical
except every occurrence of `stealthId` / `wsClientsByStealth` / `msgQueueByStealth` is
replaced with `contactId` / `wsClientsByContact` / `msgQueueByContact`.**

---

### Step F1-1 — Add contactId-keyed maps (server.js)

Add alongside existing `wsClients` and `msgQueue`:
```js
const wsClientsByContact = new Map();   // contactId → WebSocket
const msgQueueByContact  = new Map();   // contactId → [{ ...payload, queuedAt }]
```

Extend the hourly TTL eviction loop to also evict from `msgQueueByContact` using identical
TTL/max logic as `msgQueue`.

---

### Step F1-2 — Update WebSocket connection handler (server.js)

In `wss.on('connection')`, extract both params:
```js
const wallet    = params.get('wallet');
const contactId = params.get('contactId');
```

Routing logic:
- Valid `contactId` (base58, 32–44 chars) → contactId-mode
- Else valid `wallet` → legacy wallet-mode (keep working during transition)
- Neither → close `1008, 'Missing contactId or wallet'`

**contactId-mode:**
- Register: `wsClientsByContact.set(contactId, ws)`
- Cross-register in legacy `wsClients` keyed by wallet (looked up via `contactIdToWallet.get(contactId)`)
  during transition — allows old-client senders to reach new-client receivers
- Flush `msgQueueByContact.get(contactId)` on connect
- On close: `if (wsClientsByContact.get(contactId) === ws) wsClientsByContact.delete(contactId)`

**Legacy wallet-mode:** existing logic unchanged.

---

### Step F1-3 — Update POST /api/relay (server.js)

The `to` field will be either a contactId or wallet. Try contactId first:
```js
const ws = wsClientsByContact.get(to) || wsClients.get(to);
```

For offline queuing: if `contactIdToWallet.has(to)`, enqueue to `msgQueueByContact`;
otherwise enqueue to legacy `msgQueue`. Same TTL/max caps.

---

### Step F1-4 — Update POST /api/signal (server.js)

Apply dual-lookup: `wsClientsByContact.get(to) || wsClients.get(to)`

---

### Step F1-5 — Update connectRelay() (xchat.js)

```js
const contactId = state.pqIdentity?.contactIdB58;
const url = contactId
    ? `${proto}//${location.host}/ws?contactId=${encodeURIComponent(contactId)}`
    : `${proto}//${location.host}/ws?wallet=${encodeURIComponent(state.wallet)}`;
```

---

### Step F1-6 — Update xchatSendMessage() (xchat.js)

`to` field: prefer contact's contactId:
```js
const toAddress = contact.contactIdB58 || to;
```

`from` field:
```js
from: state.pqIdentity?.contactIdB58 || state.wallet
```

Apply same contactId preference to typing indicators, read receipts: `contact.contactIdB58 || walletAddress`.

---

### Step F1-7 — Add resolveContactIdToWallet() + update processIncomingMessage() (xchat.js)

**New function `resolveContactIdToWallet(fromField)`:**
- Iterate `state.contacts`: if any contact has `.contactIdB58 === fromField`, return that
  contact's wallet key
- If not found locally: fetch `GET /api/identity/contact/${fromField}`
- If response has wallet... wait — the endpoint does NOT return wallet (by design, F0-4.4).
  Instead: the response has `{ contactId, mlKemPubKey, signPubKey }`. Use mlKemPubKey to find
  the matching contact in state.contacts. If still not found, the message is from an unknown
  sender — show a "New contact" prompt and store the contactId.
- Fallback: return `fromField` as-is (unknown sender edge case, treated as address)

**In `processIncomingMessage()`, change:**
```js
const contactAddress = await resolveContactIdToWallet(msg.from);
```

---

### Step F1-8 — Update xchat-calls.js

In signal payloads:
- `from`: `state.pqIdentity?.contactIdB58 || state.wallet`
- `to`: `contact.contactIdB58 || contactAddress`

---

### Step F1-9 — Migration strategy

- Server changes (F1-1 to F1-4) are additive and backward-compatible
- Cross-registration in F1-2 lets old senders reach new receivers
- Dual-lookup in `/api/relay` handles mixed old/new clients
- Remove legacy wallet-mode after all clients have updated

---

### Step F1-10 — Deployment

- Bump version: `xchat.js?v=20260309b`
- `pm2 restart qchat-server`
- Update CLAUDE.md: relay routes by contactId, wallet never seen by relay
- Verify: WS connection URL uses `?contactId=` in browser Network tab
- Verify: `/api/relay` POST body `to` field is contactId (not wallet)

---

## FEATURE 2: IPFS Message History (Persistent Cross-Device)

### Goal
Persist all chat messages to IPFS. On any device: connect wallet → re-derive same keys →
recover full history. No seed phrase, no export/import, no manual backup.

**Compared to original plan: only change is `/xchat/{contactIdB58}` replaces
`/xchat/{stealthIdB58}` as the MFS root path. Everything else unchanged.**

### Key design decisions

**Key hierarchy:**
```
signPrivKey  (from wallet login — already available)
    │
    ▼  HKDF(signPrivKey, salt=∅, info='xchat-history-v1', len=32)
masterHistoryKey  (no contact needed — bootstrappable from wallet alone)
    │
    ├─▶ encrypts root file at /xchat/{contactIdB58} on IPFS MFS
    │
    └─▶ HKDF(masterHistoryKey, salt=∅, info=contactWallet+'-'+period+'-xchat-conv-chunk-v1')
            └─▶ per-chunk AES-256-GCM key (one per contact per 30-day window)
```

**Storage layout:**
- ONE IPFS MFS path per user: `/xchat/{contactIdB58}` — single encrypted root file
- All conversation chunks: content-addressed only (anonymous CIDs via `/api/v0/add`)
- Root padded to 4KB blocks before encryption — hides contact count from IPFS operator

**Root file (plaintext, before encryption + padding):**
```json
{
  "v": 1,
  "seq": 42,
  "conversations": [
    {
      "id": "base64(sha256(masterHistoryKey || utf8(contactWallet)))",
      "chunks": [
        { "period": "2026-01", "cid": "QmAbc..." },
        { "period": "2026-03", "cid": "QmGhi..." }
      ]
    }
  ]
}
```
- `id` = opaque hash — operator sees nothing; you re-derive from known contacts
- `seq` = logical sequence number, monotonically incrementing (no wall-clock dependency)
- No wallet addresses, no contactIds in plaintext root

**Sync triggers:**
- Debounced: 15 seconds after last new message
- Periodic: every 5 minutes
- On logout: final flush (5-second timeout)

**Load triggers:**
- On login: fetch root → load most recent chunk per known conversation
- On conversation open: load current chunk if not cached
- On scroll to top: lazy-load previous 30-day chunk

**Conflict resolution (multi-device):**
- Read-before-write on every root update
- Merge = union conversation IDs + union chunks by period
- `seq = max(local, remote) + 1`
- Retry on write failure after 30 seconds

**Padding spec:**
- Pad to `ceil(len / 4096) * 4096` bytes with zeros before encryption
- Strip trailing zeros after decryption
- Minimum 4096 bytes

---

### Step F2-1 — Add crypto primitives (xchat-pq-crypto.js)

**F2-1.1** `export function deriveHistoryKey(signPrivKey)`
```js
return hkdf(sha256, signPrivKey, new Uint8Array(0), enc(HISTORY_INFO), 32);
```

**F2-1.2** `export function deriveChunkKey(masterHistoryKey, contactWallet, period)`
```js
return hkdf(sha256, masterHistoryKey, new Uint8Array(0),
            enc(contactWallet + '-' + period + '-' + CHUNK_INFO), 32);
```

**F2-1.3** `export function deriveConversationId(masterHistoryKey, contactWallet)`
```js
const combined = new Uint8Array(masterHistoryKey.length + enc(contactWallet).length);
combined.set(masterHistoryKey);
combined.set(enc(contactWallet), masterHistoryKey.length);
return b64encode(sha256(combined));
```

**F2-1.4** Add constants:
```js
export const HISTORY_INFO = 'xchat-history-v1';
export const CHUNK_INFO   = 'xchat-conv-chunk-v1';
```

---

### Step F2-2 — Create xchat-history.js

New file `webapp/public/xchat-history.js`. Full module spec — see original plan above
(Steps 2.1–2.18 from the previous version). The ONLY change from the original:
- `MFS_ROOT = '/xchat/'` — root path built as `MFS_ROOT + _contactId`
- Module-level state: `let _contactId = null;` (was `_stealthId`)
- `initHistory(signPrivKey, contactIdB58)`: sets `_contactId = contactIdB58`
- All MFS read/write paths use `_contactId`

---

### Step F2-3 — Integrate into xchat.js

**F2-3.1** Import xchat-history.js module

**F2-3.2** In `connectWallet()`, after `saveIdentityToSession()`:
```js
setHistoryCallbacks({ getContacts: () => state.contacts, getMessages: () => state.messages, getOrCreateContact });
await initHistory(identity.signPrivKey, identity.contactIdB58);   // was stealthIdB58
_historyInitialized = true;
```

**F2-3.3** Load history after `loadPersistedContacts()`:
```js
try { await loadAllHistory(); }
catch (e) { console.warn('[History] Load failed:', e.message); }
```

**F2-3.4** Repeat in `tryAutoReconnect()`.

**F2-3.5** In `addMessageToChat()`, after `persistMessages()`:
```js
if (_historyInitialized) syncConversation(address);
```

**F2-3.6** On conversation open: trigger `loadConversation(contactWallet)`.

**F2-3.7** Scroll-to-top listener: trigger `loadOlderChunk(state.activeChat)`.

**F2-3.8** In `disconnectWallet()` (make async): flush before clearing session.

---

### Step F2-4 — index.html

Add history loading bar above `#messagesContainer`:
```html
<div id="historyLoadingBar" class="hidden"
     style="text-align:center;padding:6px;color:rgba(0,255,255,0.5);font-size:12px;letter-spacing:1px;">
  ↑ Loading older messages...
</div>
```

---

### Step F2-5 — Fallback if IPFS MFS unavailable

If `vault.x1.xyz` does not support `/api/v0/files/write` or `/api/v0/files/read`:
- `mfsWrite(path, bytes)`: upload via `ipfsAdd(bytes)` → store CID in localStorage as
  `xchat-history-root-${_contactId}`
- `mfsRead(path)`: read CID from localStorage, fetch via `ipfsCat(cid)`

**Verify MFS support first** (curl test against vault.x1.xyz) before implementing the main path.

---

### Step F2-6 — Deployment

- Bump version: `xchat.js?v=20260309c` (or next letter after F1)
- No server restart needed (pure frontend)
- Test on two devices: login same wallet → verify message history recovers
- Update CLAUDE.md with xchat-history.js in key files table

---

## Open Questions to Verify Before Coding

1. **Does vault.x1.xyz support IPFS MFS endpoints?**
   (`/api/v0/files/write`, `/api/v0/files/read`) — Test with curl before implementing F2.

2. **On-chain program upgrade vs redeploy?**
   If upgrade authority is set and the binary is upgradeable, `anchor upgrade` keeps the program ID.
   Otherwise a new deploy gives a new ID → must update `XCHAT_PQ_PROGRAM_ID` in xchat-pq-chain.js.

3. **What is the `msg.id` field?**
   Used in merge deduplication in F2. Verify every message object has a unique `.id`.
   If not, use `timestamp + contactWallet` as composite deduplication key.

4. **`disconnectWallet()` async safety:**
   Making it async for the logout flush. Verify no callers depend on synchronous return.

5. **resolveContactIdToWallet without wallet in response:**
   F1-7 describes this — the `/api/identity/contact/:contactId` endpoint intentionally does not
   return the wallet. The resolution uses mlKemPubKey matching. Verify this is sufficient to
   uniquely identify a contact in state.contacts (it is — mlKemPubKey is 1184 bytes, collision
   probability is negligible).

---

## Sequencing Summary

```
Feature 0 (contactId)              ~120 lines changed across 5 files + Rust redeploy
  programs/xchat_pq/src/lib.rs: F0-1  (Rust rename + redeploy)
  xchat-pq-crypto.js:           F0-2  (deriveContactId, deriveIdentity update)
  xchat-pq-chain.js:            F0-3  (PDA now uses contactId)
  server.js:                    F0-4  (contactId endpoint, contactIdToWallet index)
  xchat.js:                     F0-5  (identity flow, sharing, UI)
  Deploy → verify contactId flows end-to-end, sharing bundle works

Feature 1 (contactId routing)      ~120 lines changed
  server.js: F1-1 to F1-4
  xchat.js:  F1-5 to F1-7
  xchat-calls.js: F1-8
  Deploy → verify relay never sees wallet addresses, WS uses ?contactId=

Feature 2 (IPFS message history)   ~400 lines new
  xchat-pq-crypto.js: F2-1 (3 new functions)
  xchat-history.js:   F2-2 (new module, ~250 lines)
  xchat.js:           F2-3 (integration hooks)
  index.html:         F2-4 (loading bar)
  Deploy → test cross-device recovery
```

---

## What Cannot Break

| Component | Why safe |
|---|---|
| ML-KEM key exchange | mlKemPubKey/mlKemSecretKey unchanged |
| Ed25519 message signing | signPrivKey/signPubKey unchanged; stealthId binding unchanged |
| Message decryption | sharedSecret derivation unchanged |
| Stealth address payments | Uses signPubKey for ECDH — no stealthId/contactId involved |
| Payment receipts | Keyed to txSig × signPrivKey — unchanged |
| File encryption | Uses X25519 from Ed25519 keys — unchanged |

## What Needs a Transition Period

| Item | Risk | Mitigation |
|---|---|---|
| Existing relay registrations | Old records have stealthId, not contactId | Client re-registers on next login (automatic) |
| Contacts stored in localStorage | No contactIdB58 field | `getOrCreateContact()` re-fetches and updates on next send |
| On-chain PDAs with stealthId | Old PDA cannot be migrated | Old users lose on-chain anchor; they re-register with new program → new PDA with contactId |
| Message verification (stealthId binding) | Old messages: still verified with old stealthId binding | Keep stealthId in identity — backward compatible |

---

*Plan revised 2026-03-09. Feature 0 (contactId) is a new prerequisite — implement before routing
or IPFS. On-chain program redeployment is the only irreversible step; do it first in isolation.*
