# xChat PQ — Implementation Plan
**Date:** 2026-03-09
**Features:** StealthId Relay Routing + IPFS Message History
**Order:** Feature 1 first (stops active leak), Feature 2 second (persistence)

---

## FEATURE 1: StealthId Relay Routing

### Goal
Route WebSocket connections and messages by stealthId instead of wallet address. The relay currently logs which wallet addresses communicate with each other (social graph leak). After this change, the relay only sees stealthId pseudonyms — not linkable to wallet addresses without the private key.

### Background
`stealthId = SHA-256(ml_kem_pubkey)` base58. Already derived and stored in `state.pqIdentity.stealthIdB58`. Already on-chain in identity PDA. Need to use it for relay routing instead of wallet address.

---

### Step 1 — Add secondary index + reverse lookup endpoint (server.js)

**File:** `webapp/server.js`

**1.1** Add secondary index at the in-memory state block (near line 54):
```
const stealthIdToWallet = new Map();   // stealthIdB58 → walletAddress
```

**1.2** Populate it at startup in `loadIdentities()` (around line 60) by iterating `identityMap`:
```
for (const [wallet, identity] of identityMap) {
    if (identity.stealthId) stealthIdToWallet.set(identity.stealthId, wallet);
}
```

**1.3** Maintain it in `POST /api/identity` handler: after writing to `identityMap`, also set:
```
stealthIdToWallet.set(stealthId, wallet);
```

**1.4** Add new endpoint after the existing `GET /api/identity/:wallet` route (~line 173):
```
GET /api/identity/stealth/:stealthId
```
- Apply same rate limit: `apiRateLimit(getClientIp(req), 10)`
- Validate format: `/^[1-9A-HJ-NP-Za-km-z]{32,44}$/`
- Look up: `const wallet = stealthIdToWallet.get(req.params.stealthId)`
- If found: return `{ wallet, ...identityMap.get(wallet) }`
- If not found: return `{}` (same pattern as wallet lookup — do not leak existence)

---

### Step 2 — Add stealthId-keyed maps (server.js)

**File:** `webapp/server.js`, in-memory state block (lines 54–77)

Add alongside existing `wsClients` and `msgQueue`:
```
const wsClientsByStealth = new Map();   // stealthId → WebSocket
const msgQueueByStealth  = new Map();   // stealthId → [{ ...payload, queuedAt }]
```

Extend the hourly TTL eviction loop to also evict from `msgQueueByStealth` using identical TTL/max logic as `msgQueue`.

---

### Step 3 — Update WebSocket connection handler (server.js)

**File:** `webapp/server.js`, `attachWss()` function (~lines 414–447)

**3.1** In `wss.on('connection')`, extract both params:
```
const wallet    = params.get('wallet');
const stealthId = params.get('stealthId');
```

**3.2** Routing logic:
- If valid `stealthId` present (base58, 32–44 chars) → stealthId-mode
- Else if valid `wallet` present → legacy wallet-mode
- Neither → close socket with `1008, 'Missing stealthId or wallet'`

**3.3** stealthId-mode:
- Register: `wsClientsByStealth.set(stealthId, ws)`
- **Also** register in legacy `wsClients` keyed by wallet (looked up via `stealthIdToWallet.get(stealthId)`) during transition period — allows old-client senders to still reach new-client receivers
- Flush `msgQueueByStealth.get(stealthId)` on connect (same pattern as existing queue flush)
- On close: `if (wsClientsByStealth.get(stealthId) === ws) wsClientsByStealth.delete(stealthId)`

**3.4** Legacy wallet-mode: existing logic unchanged. Keep `wsClients` registrations working.

---

### Step 4 — Update POST /api/relay routing (server.js)

**File:** `webapp/server.js`, `POST /api/relay` (~lines 246–271)

**4.1** The `to` field will be either a stealthId or wallet address. Try stealthId first:
```
const ws = wsClientsByStealth.get(to) || wsClients.get(to);
```

**4.2** For offline queuing: if `stealthIdToWallet.has(to)`, enqueue to `msgQueueByStealth`; otherwise enqueue to legacy `msgQueue`. Apply same TTL/max caps.

---

### Step 5 — Update POST /api/signal (server.js)

**File:** `webapp/server.js`, `POST /api/signal` (~lines 275–289)

Apply same dual-lookup: `wsClientsByStealth.get(to) || wsClients.get(to)`

---

### Step 6 — Update connectRelay() (xchat.js)

**File:** `webapp/public/xchat.js`, `connectRelay()` (~line 770)

Change WebSocket URL at ~line 775 from:
```js
const url = `${proto}//${location.host}/ws?wallet=${encodeURIComponent(state.wallet)}`;
```
to:
```js
const stealthId = state.pqIdentity?.stealthIdB58;
const url = stealthId
    ? `${proto}//${location.host}/ws?stealthId=${encodeURIComponent(stealthId)}`
    : `${proto}//${location.host}/ws?wallet=${encodeURIComponent(state.wallet)}`;
```
Fallback ensures no silent failure if called before identity is ready.

---

### Step 7 — Update xchatSendMessage() (xchat.js)

**File:** `webapp/public/xchat.js`, `xchatSendMessage()` (~lines 495–544)

**7.1** `to` field in relay POST body: prefer contact's stealthId:
```js
const toAddress = contact.stealthIdB58 || to;
```
`contact.stealthIdB58` is already stored on every contact (populated in `getOrCreateContact()`).

**7.2** `from` field in relay POST body: change to stealthId:
```js
from: state.pqIdentity?.stealthIdB58 || state.wallet
```

**7.3** Apply same stealthId preference to `to` field everywhere in xchat.js that posts to `/api/relay` with a wallet address: typing indicators, read receipts. Pattern: `contact.stealthIdB58 || walletAddress`.

---

### Step 8 — Add resolveStealthToWallet() + update processIncomingMessage() (xchat.js)

**File:** `webapp/public/xchat.js`

**8.1** New function `resolveStealthToWallet(fromField)`:
- Iterate `state.contacts`: if any contact has `.stealthIdB58 === fromField`, return that contact's wallet key
- If not found locally: fetch `GET /api/identity/stealth/${fromField}` on the relay
- If response has `.wallet`, return it
- Fallback: return `fromField` as-is (unknown sender edge case)

**8.2** In `processIncomingMessage()` (~line 666), change:
```js
const contactAddress = msg.from;
```
to:
```js
const contactAddress = await resolveStealthToWallet(msg.from);
```

The rest of `processIncomingMessage()` uses `contactAddress` for contact keying — no other changes needed there.

---

### Step 9 — Update xchat-calls.js (low priority, after main routing is stable)

**File:** `webapp/public/xchat-calls.js`

In signal payloads:
- `from`: `state.pqIdentity?.stealthIdB58 || state.wallet`
- `to`: `contact.stealthIdB58 || contactAddress`

---

### Step 10 — Migration strategy

**10.1** Server changes (Steps 1–5) are additive and backward-compatible. Old `?wallet=` clients still work.

**10.2** The cross-registration in Step 3.3 (new clients also register in `wsClients` by wallet) allows old senders to reach new receivers. Remove this after all clients update.

**10.3** `POST /api/relay` dual-lookup handles mixed old/new clients transparently.

**10.4** Remove legacy wallet-mode WebSocket support in a future cleanup pass once all clients have updated.

---

### Step 11 — Deployment

- Bump version: `xchat.js?v=20260309a` in `index.html` and `xchat.html`
- `pm2 restart qchat-server`
- Update `CLAUDE.md`: move StealthId routing from "Next" to implemented
- Update `SECURITY-AUDIT` notes: relay metadata leak is now fixed
- Log both connection modes in server startup output

---

## FEATURE 2: IPFS Message History (Persistent Cross-Device)

### Goal
Persist all chat messages to IPFS. On any device: connect wallet → re-derive same keys → recover full history. No seed phrase, no export/import, no manual backup.

### Key design decisions

**Key hierarchy:**
```
signPrivKey  (from wallet login — already available)
    │
    ▼  HKDF(signPrivKey, salt=∅, info='xchat-history-v1', len=32)
masterHistoryKey  (no contact needed — bootstrappable from wallet alone)
    │
    ├─▶ encrypts root file at /xchat/{stealthIdB58} on IPFS MFS
    │
    └─▶ HKDF(masterHistoryKey, salt=∅, info=contactWallet+'-'+period, 'xchat-conv-chunk-v1')
            └─▶ per-chunk AES-256-GCM key (one per contact per 30-day window)
```

**Storage layout:**
- ONE IPFS MFS path per user: `/xchat/{stealthIdB58}` — single encrypted root file
- All conversation chunks: content-addressed only (no MFS paths) — uploaded via `/api/v0/add`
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
        { "period": "2026-02", "cid": "QmDef..." },
        { "period": "2026-03", "cid": "QmGhi..." }
      ]
    }
  ]
}
```
- `id` = opaque hash — operator sees nothing, you can re-derive from known contacts
- `seq` = logical sequence number, incremented on every write (no wall-clock dependency)
- No wallet addresses in plaintext anywhere in root file

**Chunk file (plaintext, before encryption — NOT padded):**
```json
{
  "contactWallet": "4p3nEE...",
  "period": "2026-03",
  "messages": [ ...message objects... ]
}
```

**Sync triggers:**
- Debounced: 15 seconds after last new message (resets on each new message)
- Periodic: every 5 minutes (setInterval)
- On logout: final flush before session clear (5-second timeout)

**Load triggers:**
- On login: fetch root → load most recent chunk per conversation → merge with localStorage
- On conversation open: load current chunk if not cached
- On scroll to top of loaded messages: lazy-load previous 30-day chunk

**Conflict resolution (multi-device):**
- Read-before-write on every root update
- Merge = union of all conversation IDs + union of all chunks by period
- Same (id, period) conflict: prefer local (just written) — add remote's unique chunks
- `seq = max(local, remote) + 1`
- Retry on write failure (reschedule after 30 seconds)

**Deletion (MVP):** local-only — document "deletion may reappear on other devices until all sync"

**Padding spec (agreed with Theo):**
- Pad plaintext to `ceil(len / 4096) * 4096` bytes with zero bytes BEFORE encryption
- Strip trailing zero bytes AFTER decryption
- Minimum size: 4096 bytes (one block even if content is tiny)

**Cold start on new device:**
- Root decrypts → conversation `id` fields are opaque hashes
- For each known contact in localStorage: re-derive `id` → match → load chunks
- For unknown contacts: chunk content reveals `contactWallet` once decrypted → add to contacts
- Contacts fully rebuild as chunks are opened / messages received

**Privacy threat model:**
- Fully hidden: message content, contact wallet addresses, conversation structure
- Partially hidden: contact count (within 4KB block boundary — rough range only)
- Residual leaks: upload timing, chunk sizes (message volume), CID fetch correlation
- Acceptable: at parity with or better than Signal's server-side metadata

---

### Step 1 — Add crypto primitives (xchat-pq-crypto.js)

**File:** `webapp/public/xchat-pq-crypto.js`

Add three new exported functions following the exact style of existing HKDF-based functions in the file:

**1.1** `export function deriveHistoryKey(signPrivKey)`
```
return hkdf(sha256, signPrivKey, new Uint8Array(0), enc(HISTORY_INFO), 32);
```

**1.2** `export function deriveChunkKey(masterHistoryKey, contactWallet, period)`
```
return hkdf(sha256, masterHistoryKey, new Uint8Array(0), enc(contactWallet + '-' + period + '-' + CHUNK_INFO), 32);
```
Note: pack contactWallet + period + domain separator into the info field since HKDF salt is unused here.

**1.3** `export function deriveConversationId(masterHistoryKey, contactWallet)`
```
const combined = new Uint8Array(masterHistoryKey.length + enc(contactWallet).length);
combined.set(masterHistoryKey);
combined.set(enc(contactWallet), masterHistoryKey.length);
return b64encode(sha256(combined));
```
Returns a base64 string — used as the opaque `id` in the root file.

**1.4** Add constants near the existing `RECEIPT_INFO` and `STEALTH_INFO`:
```
export const HISTORY_INFO = 'xchat-history-v1';
export const CHUNK_INFO   = 'xchat-conv-chunk-v1';
```

---

### Step 2 — Create xchat-history.js

**File:** `webapp/public/xchat-history.js` (new file)

#### 2.1 Imports
```js
import { deriveHistoryKey, deriveChunkKey, deriveConversationId } from './xchat-pq-crypto.js';
import { gcm } from 'https://esm.sh/@noble/ciphers@0.6.0/aes.js';
import { randomBytes } from 'https://esm.sh/@noble/ciphers@0.6.0/webcrypto.js';
import { sha256 } from 'https://esm.sh/@noble/hashes@1.4.0/sha256.js';
```
Use same version pinning as xchat-pq-crypto.js.

#### 2.2 Constants
```js
const IPFS_API        = 'https://vault.x1.xyz/ipfs';
const MFS_ROOT        = '/xchat/';
const ROOT_BLOCK_SIZE = 4096;
const SYNC_DEBOUNCE   = 15_000;   // ms
const SYNC_INTERVAL   = 5 * 60 * 1000;
const FLUSH_TIMEOUT   = 5_000;    // ms — max wait on logout
```

#### 2.3 Module-level state
```js
let _masterKey       = null;   // Uint8Array(32)
let _stealthId       = null;   // string (base58)
let _root            = null;   // { v, seq, conversations }
let _chunkCache      = new Map();   // 'wallet:period' → chunkObj
let _loadedPeriods   = new Map();   // wallet → Set<period>
let _dirty           = new Set();   // contactWallets with unsynced messages
let _debounceTimer   = null;
let _periodicTimer   = null;
let _initialized     = false;
let _historyCallbacks = {};     // { getContacts, getMessages, getOrCreateContact }
```

#### 2.4 IPFS low-level functions

**`async function ipfsAdd(bytes)`**
- `POST ${IPFS_API}/api/v0/add?pin=true` with FormData containing a Blob
- Returns CID string from `response.json().Hash`

**`async function ipfsCat(cid)`**
- `POST ${IPFS_API}/api/v0/cat?arg=${encodeURIComponent(cid)}`
- Returns `new Uint8Array(await res.arrayBuffer())`

**`async function mfsWrite(path, bytes)`**
- `POST ${IPFS_API}/api/v0/files/write?arg=${encodeURIComponent(path)}&create=true&truncate=true`
- Body: bytes directly
- If vault.x1.xyz returns 405/501 (MFS unsupported): fall back to storing CID in localStorage as `xchat-history-root-${_stealthId}`

**`async function mfsRead(path)`**
- `POST ${IPFS_API}/api/v0/files/read?arg=${encodeURIComponent(path)}`
- Returns `new Uint8Array(await res.arrayBuffer())`
- Throws `class HistoryNotFoundError extends Error {}` on 404/500

#### 2.5 Padding helpers

**`function padToBlock(plaintext)`**
```js
const target = Math.max(ROOT_BLOCK_SIZE, Math.ceil(plaintext.length / ROOT_BLOCK_SIZE) * ROOT_BLOCK_SIZE);
const out = new Uint8Array(target);
out.set(plaintext);
return out;
```

**`function unpad(bytes)`**
```js
let end = bytes.length;
while (end > 0 && bytes[end - 1] === 0) end--;
return bytes.slice(0, end);
```

#### 2.6 Encrypt/decrypt helpers

**`function encryptBlob(key, plaintextBytes)`**
```js
const iv  = randomBytes(12);
const ct  = gcm(key, iv).encrypt(plaintextBytes);
const out = new Uint8Array(12 + ct.length);
out.set(iv); out.set(ct, 12);
return out;
```

**`function decryptBlob(key, blob)`**
```js
const iv = blob.slice(0, 12);
const ct = blob.slice(12);
return gcm(key, iv).decrypt(ct);   // throws on auth tag failure
```

**`function encryptRoot(rootObj)`** — uses `_masterKey`, pads before encrypt
```js
const plain = new TextEncoder().encode(JSON.stringify(rootObj));
const padded = padToBlock(plain);
return encryptBlob(_masterKey, padded);
```

**`function decryptRoot(blob)`** — decrypts + unpads + parses
```js
const padded = decryptBlob(_masterKey, blob);
const plain  = unpad(padded);
return JSON.parse(new TextDecoder().decode(plain));
```

**`function encryptChunk(contactWallet, period, chunkObj)`**
```js
const key   = deriveChunkKey(_masterKey, contactWallet, period);
const plain = new TextEncoder().encode(JSON.stringify(chunkObj));
return encryptBlob(key, plain);
```

**`function decryptChunk(contactWallet, period, blob)`**
```js
const key   = deriveChunkKey(_masterKey, contactWallet, period);
const plain = decryptBlob(key, blob);
return JSON.parse(new TextDecoder().decode(plain));
```

#### 2.7 `export function setHistoryCallbacks(callbacks)`
```js
_historyCallbacks = callbacks;
// { getContacts: () => Map, getMessages: () => Map, getOrCreateContact: async fn }
```

#### 2.8 `export async function initHistory(signPrivKey, stealthIdB58)`
1. `_masterKey  = deriveHistoryKey(signPrivKey)`
2. `_stealthId  = stealthIdB58`
3. `_initialized = true`
4. `_periodicTimer = setInterval(flushAll, SYNC_INTERVAL)`

Does NOT load history — caller calls `loadAllHistory()` separately.

#### 2.9 `export async function loadAllHistory()`
1. Fetch root from MFS:
   ```js
   try {
       const blob = await mfsRead(MFS_ROOT + _stealthId);
       _root = decryptRoot(blob);
   } catch (e) {
       if (e instanceof HistoryNotFoundError) {
           _root = { v: 1, seq: 0, conversations: [] };
           return;  // no history yet
       }
       console.warn('[History] Root decrypt failed:', e.message);
       _root = { v: 1, seq: 0, conversations: [] };
       return;
   }
   ```

2. Resolve known contacts:
   ```js
   const contacts = _historyCallbacks.getContacts();
   for (const [wallet] of contacts) {
       const convId = deriveConversationId(_masterKey, wallet);
       const entry  = _root.conversations.find(c => c.id === convId);
       if (!entry || entry.chunks.length === 0) continue;
       const latest = [...entry.chunks].sort((a,b) => b.period.localeCompare(a.period))[0];
       await _loadAndMergeChunk(wallet, latest.period);
   }
   ```

3. Cold-start discovery — for any conversation entry in root whose id is NOT matched by known contacts:
   - Skip for now; will be resolved when `loadConversation()` is called or a message arrives
   - (Chunk content reveals `contactWallet` once decrypted — happens lazily)

#### 2.10 `export async function loadConversation(contactWallet)`
1. `const period = _currentPeriod()`
2. If `_chunkCache.has(contactWallet + ':' + period)` — return cached messages
3. `await _loadAndMergeChunk(contactWallet, period)`

#### 2.11 `export async function loadOlderChunk(contactWallet)`
1. Find conversation entry in `_root.conversations`
2. Get loaded periods for this contact: `_loadedPeriods.get(contactWallet) || new Set()`
3. Find the most recent period NOT yet loaded (sorted descending)
4. If none: return `[]` (all history loaded)
5. `return await _loadAndMergeChunk(contactWallet, olderPeriod)`

#### 2.12 `export function syncConversation(contactWallet)` (debounce trigger)
```js
_dirty.add(contactWallet);
clearTimeout(_debounceTimer);
_debounceTimer = setTimeout(_flushDirty, SYNC_DEBOUNCE);
```

#### 2.13 `async function _flushDirty()` (internal)
```js
for (const wallet of _dirty) {
    await _writeChunk(wallet, _currentPeriod()).catch(e => console.warn('[History] Chunk write failed:', e.message));
}
_dirty.clear();
await _writeRoot().catch(e => console.warn('[History] Root write failed:', e.message));
```

#### 2.14 `export async function flushAll()`
```js
const contacts = _historyCallbacks.getContacts();
for (const [wallet] of contacts) {
    await _writeChunk(wallet, _currentPeriod()).catch(e => console.warn('[History] Chunk write failed:', e.message));
}
await _writeRoot().catch(e => console.warn('[History] Root write failed:', e.message));
```

#### 2.15 `async function _writeChunk(contactWallet, period)` (internal)
1. Get messages: `const allMsgs = _historyCallbacks.getMessages().get(contactWallet) || []`
2. Filter to period: `msgs = allMsgs.filter(m => _msgPeriod(m) === period)` where `_msgPeriod(m) = new Date(m.timestamp).toISOString().slice(0,7)`
3. If `msgs.length === 0`: return (skip empty chunks)
4. `const chunkObj = { contactWallet, period, messages: msgs }`
5. `const blob = encryptChunk(contactWallet, period, chunkObj)`
6. `const cid  = await ipfsAdd(blob)`
7. Update `_chunkCache.set(contactWallet + ':' + period, chunkObj)`
8. Update `_root`: find/create conversation entry by `deriveConversationId(_masterKey, contactWallet)`, upsert `{ period, cid }` in `entry.chunks` (replace existing same-period entry if present)

#### 2.16 `async function _writeRoot()` (internal — read-merge-write)
1. `_root.seq++`
2. Try to read live root from MFS:
   ```js
   let liveRoot = null;
   try {
       const liveBlob = await mfsRead(MFS_ROOT + _stealthId);
       liveRoot = decryptRoot(liveBlob);
   } catch (_) {}
   ```
3. If `liveRoot && liveRoot.seq >= _root.seq - 1`:
   - Merge: for each conversation in `liveRoot.conversations`, if its `id` is not in `_root.conversations`, add it
   - For same-id entries: union chunks by period; keep local CID for periods we just wrote, add remote CIDs for periods we don't have
   - `_root.seq = Math.max(_root.seq, liveRoot.seq) + 1`
4. Encrypt + pad + write:
   ```js
   const blob = encryptRoot(_root);
   await mfsWrite(MFS_ROOT + _stealthId, blob);
   ```
5. On failure: `setTimeout(_writeRoot, 30_000)` — retry in 30 seconds

#### 2.17 `async function _loadAndMergeChunk(contactWallet, period)` (internal)
1. Cache key: `const key = contactWallet + ':' + period`
2. If cached: skip load, just merge
3. Find CID: `const entry = _root.conversations.find(c => c.id === deriveConversationId(_masterKey, contactWallet))`; find chunk with matching period
4. If no CID: `chunkObj = { contactWallet, period, messages: [] }`; skip IPFS fetch
5. Else: `const blob = await ipfsCat(cid)`; `chunkObj = decryptChunk(contactWallet, period, blob)`
6. Cache it: `_chunkCache.set(key, chunkObj)`
7. Track loaded: `_loadedPeriods.get(contactWallet)?.add(period) ?? _loadedPeriods.set(contactWallet, new Set([period]))`
8. Merge into state.messages:
   ```js
   const msgs     = _historyCallbacks.getMessages();
   const existing = msgs.get(contactWallet) || [];
   const existIds = new Set(existing.map(m => m.id));
   const toAdd    = chunkObj.messages.filter(m => !existIds.has(m.id));
   if (toAdd.length > 0) {
       const merged = [...existing, ...toAdd].sort((a,b) => a.timestamp - b.timestamp);
       msgs.set(contactWallet, merged);
   }
   ```
9. Return `chunkObj.messages`

#### 2.18 Helpers
```js
function _currentPeriod() { return new Date().toISOString().slice(0, 7); }
function _msgPeriod(msg)   { return new Date(msg.timestamp || Date.now()).toISOString().slice(0, 7); }
```

---

### Step 3 — Integrate into xchat.js

**File:** `webapp/public/xchat.js`

**3.1** Add import at top of file (after existing imports):
```js
import {
    initHistory, loadAllHistory, loadConversation,
    loadOlderChunk, syncConversation, flushAll as flushHistory,
    setHistoryCallbacks,
} from './xchat-history.js';
```

**3.2** Add `_historyInitialized = false` to module-level state.

**3.3** In `connectWallet()`, after `saveIdentityToSession(identity)` (~line 3916):
```js
setHistoryCallbacks({
    getContacts:        () => state.contacts,
    getMessages:        () => state.messages,
    getOrCreateContact,
});
await initHistory(identity.signPrivKey, identity.stealthIdB58);
_historyInitialized = true;
```

**3.4** In `connectWallet()`, after `loadPersistedContacts()` (~line 3938):
```js
try { await loadAllHistory(); }
catch (e) { console.warn('[History] Load failed, using localStorage only:', e.message); }
```

**3.5** Repeat 3.3 and 3.4 in `tryAutoReconnect()` at equivalent positions.

**3.6** In `addMessageToChat()` (~line 1335), after `persistMessages(address)`:
```js
if (_historyInitialized) syncConversation(address);
```

**3.7** Wherever `state.activeChat` is set on conversation open, add after:
```js
if (_historyInitialized) {
    loadConversation(contactWallet)
        .then(() => { if (state.activeChat === contactWallet) renderMessages(); })
        .catch(e => console.warn('[History] loadConversation failed:', e.message));
}
```

**3.8** Add scroll listener on `#messagesContainer` (or extend existing scroll handler):
```js
container.addEventListener('scroll', () => {
    if (container.scrollTop < 50 && !_historyLoadingOlder && _historyInitialized && state.activeChat) {
        _historyLoadingOlder = true;
        document.getElementById('historyLoadingBar')?.classList.remove('hidden');
        loadOlderChunk(state.activeChat)
            .then(msgs => {
                if (msgs?.length && state.activeChat) {
                    const savedHeight = container.scrollHeight;
                    renderMessages();
                    container.scrollTop += container.scrollHeight - savedHeight;
                }
            })
            .catch(e => console.warn('[History] loadOlderChunk failed:', e.message))
            .finally(() => {
                _historyLoadingOlder = false;
                document.getElementById('historyLoadingBar')?.classList.add('hidden');
            });
    }
});
```

Add `let _historyLoadingOlder = false;` to module-level state.

**3.9** In `disconnectWallet()`, make it `async`, at very beginning:
```js
try { await Promise.race([flushHistory(), new Promise(r => setTimeout(r, FLUSH_TIMEOUT))]); } catch (_) {}
```

**3.10** In disconnect cleanup, reset:
```js
_historyInitialized = false;
_historyLoadingOlder = false;
```

---

### Step 4 — index.html changes

**File:** `webapp/public/index.html`

**4.1** Add history loading bar element, just above `#messagesContainer`:
```html
<div id="historyLoadingBar" class="hidden"
     style="text-align:center;padding:6px;color:rgba(0,255,255,0.5);font-size:12px;letter-spacing:1px;">
  ↑ Loading older messages...
</div>
```

**4.2** No new `<script>` tag needed — xchat.js imports xchat-history.js as an ES module.

---

### Step 5 — styles-additions.css (optional polish)

Add to `styles-additions.css`:
```css
#historyLoadingBar {
    border-bottom: 1px solid rgba(0,255,255,0.15);
    background: rgba(0,255,255,0.04);
}
```

---

### Step 6 — Fallback if IPFS MFS is unavailable

If vault.x1.xyz does not support `/api/v0/files/write` or `/api/v0/files/read`:

- `mfsWrite(path, bytes)`: upload bytes via `ipfsAdd(bytes)` → store resulting CID in `localStorage` as `xchat-history-root-${_stealthId}`
- `mfsRead(path)`: read CID from localStorage, fetch via `ipfsCat(cid)`

This fallback means history is not cross-device (CID is in localStorage, not on IPFS MFS), but it provides persistence within the same browser. Document clearly: "Cross-device sync requires vault.x1.xyz MFS support."

Verify MFS support early in development by making a test write/read call in `initHistory()`. If it fails, set a `_mfsFallback = true` flag and use localStorage CID storage.

---

### Step 7 — Error handling summary

| Failure point | Behaviour |
|---|---|
| `mfsRead` on first login | `HistoryNotFoundError` → empty root, log info |
| `decryptRoot` fails | Log warn, use empty root — never crash login |
| `ipfsCat` fails | Log warn, chunk returns empty — localStorage messages still show |
| `ipfsAdd` fails | Log warn, dirty flag stays set, retried on next periodic sync |
| `_writeRoot` fails | Log warn, retry after 30s |
| IPFS fully offline | All operations degrade silently, localStorage-only mode |
| Logout flush timeout (>5s) | Abort, proceed with logout — next login will re-sync pending messages |

---

### Step 8 — Privacy threat model (document in xchat-history.js header)

```
PRIVACY MODEL — IPFS Message History
======================================
Fully protected:
  - Message content (AES-256-GCM, keys never leave device)
  - Contact wallet addresses (only inside encrypted chunks, never in plaintext root)
  - Conversation structure (root padded to 4KB blocks — contact count hidden within block range)

Partially protected:
  - Contact count: hidden within a 4KB block boundary. Fine-grained count visible
    once you cross a block boundary (~50-100 contacts per block at typical entry size).

Residual leaks (acceptable — documented, not fixable without mix networks):
  - Upload timing: sync events reveal when you are active
  - Chunk sizes: approximate message volume per 30-day window per contact
  - CID fetch correlation: if IPFS node logs IPs fetching CIDs, two parties fetching
    the same CID from different IPs could be correlated (they shared a conversation)
  - Root update frequency: frequent rewriters are visibly active users

Comparison: at parity with or better than Signal's server-side metadata exposure.
The storage operator (vault.x1.xyz) is not a single point of trust — content is
content-addressed and can be fetched from any IPFS gateway.
```

---

### Step 9 — Deployment

- Bump version: `xchat.js?v=20260309b` (or next letter after Feature 1)
- `xchat-history.js` served automatically from `webapp/public/` via existing `express.static`
- No server restart needed for pure frontend additions
- Test MFS support on vault.x1.xyz as first thing in implementation
- Update `CLAUDE.md`: add xchat-history.js to key files table, document key hierarchy

---

## Sequencing Summary

```
Feature 1 (StealthId routing)     ~150 lines changed
  server.js: Steps 1–5
  xchat.js:  Steps 6–8
  xchat-calls.js: Step 9 (low priority)
  Deploy → verify social graph leak is gone

Feature 2 (IPFS message history)  ~400 lines new
  xchat-pq-crypto.js: Step 1 (3 new functions)
  xchat-history.js:   Step 2 (new module, ~250 lines)
  xchat.js:           Step 3 (integration hooks)
  index.html:         Step 4 (loading bar)
  Deploy → test on two devices → verify cross-device recovery
```

---

## Open Questions to Verify Before Coding

1. **Does vault.x1.xyz support IPFS MFS endpoints?** (`/api/v0/files/write`, `/api/v0/files/read`)
   — Test with a curl call. If not supported, use the localStorage CID fallback from Step 6.

2. **What is the `msg.id` field?** Used in merge deduplication in `_loadAndMergeChunk`. Verify every message object has a unique `.id` field (or use `.timestamp + contactWallet` as composite key if not).

3. **Does `disconnectWallet()` need to be async?** Currently synchronous. Making it async for the flush timeout is a safe change but needs verification that no callers depend on synchronous behaviour.

4. **stealthIdB58 field name:** Verify `state.pqIdentity.stealthIdB58` is the correct field name (vs `stealthId`). Check `loadIdentityFromSession()` and `saveIdentityToSession()` in xchat-pq-crypto.js.
```

---

*Plan written 2026-03-09. Implements two features: StealthId relay routing (stops active social graph leak) followed by IPFS message history (cross-device persistence). Both features are independent and can be deployed separately.*
