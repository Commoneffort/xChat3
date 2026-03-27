# xChat PQ — Security Audit 2026-03-27

## Scope
Code changed on 2026-03-27:
- Async/atomic file writes (`server.js`)
- Federation nonce pre-warming and retry (`server.js`)
- Gossip fanout with ceil(sqrt(n)) (`server.js`)
- Identity portability via async IIFE in WS auth (`server.js`)
- Load balancing / `GET /api/relay/suggest` (`server.js`)
- IPFS identity snapshot / `GET /api/relay/identity-snapshot` (`server.js`)
- IPFS daemon support via `IPFS_API_URL` (`server.js`)
- Chunked file upload v2 format (`ipfs-upload.js`)

## Findings and Fixes

---

### [HIGH-1] WS send on closed socket — crash vector via portability async IIFE

**File:** `webapp/server.js` (WS auth handler, identity portability IIFE)

**Attack:** Any client connects with an unknown `contactId` from a relay with active federation peers. The async IIFE calls `federationKeyLookup`, which fans out HTTP requests to all active peers (takes up to 5s). During that window, the client closes the WebSocket. When the lookup returns, `ws.send()` is called on a `CLOSED` (readyState=3) socket — `ws` library throws synchronously. The IIFE had no `.catch()`, making this an unhandled promise rejection (crashes process on Node ≥15 with `--exit-on-unhandled-rejection`).

**Fix (applied):**
- Added `if (ws.readyState !== 1) return;` immediately before `ws.send()` at the challenge send site
- Added `.catch(e => console.warn(...))` to the IIFE invocation

---

### [HIGH-2] Unauthenticated WS triggers unbounded federation fan-out — amplified DoS

**File:** `webapp/server.js:federationKeyLookup`

**Attack:** Any internet client opens a WebSocket with an unknown `contactId`. If the relay has active peers, it fans out `GET /api/identity/contact/<contactId>` to every peer. No per-client rate limit on this path (only the per-IP WS connection limit of 20 applies). With 20 concurrent fakes × N peers, an attacker with a handful of IPs can saturate the relay's TCP pool. Unknown contactIds produce no cache entry — so every distinct fake contactId re-triggers the full fan-out.

**Fix (applied):**
- `federationKeyLookup` now caches negative (not-found) results in `remoteKeyCache` for 30 seconds: `{ notFound: true, expiresAt: ... }`
- Cache read at function entry returns `null` immediately for fresh negative entries, skipping the fan-out entirely
- Deduplication via `pendingFedLookups` was already in place — this adds the missing negative-result arm

---

### [HIGH-3] `publishIdentitySnapshot` published raw public keys to permanent public IPFS

**File:** `webapp/server.js:publishIdentitySnapshot`

**Attack/Privacy violation:** The original implementation serialized the full `identityMap` — including `mlKemPubKey`, `signPubKey`, and `relayDomain` for every registered user — to IPFS with `pin=true`. The CID was publicly accessible. This:
1. Enables bulk enumeration of all users on the relay
2. Creates permanent, content-addressed archival of the full key set (persists even after relay shuts down)
3. Enables retrospective correlation: adversaries can diff snapshots over time to track registration events

**Fix (applied):**
1. **Opt-in only:** feature now requires `IDENTITY_SNAPSHOT_ENABLED=true` in `relay.env`; disabled by default
2. **keyHash only:** snapshot now publishes `{ contactId, keyHash, relayDomain }` where `keyHash = SHA-256(mlKemPub || signPub)` — identical to what is already publicly recorded on-chain in each identity PDA. No raw public keys in the snapshot.
3. **Privacy preserved:** the snapshot adds zero new information beyond what the X1 blockchain already reveals; raw keys remain available only via the on-demand `GET /api/identity/contact/:id` endpoint

---

### [HIGH-4] Dead `Object.assign` in nonce retry — double signing, code correctness

**File:** `webapp/server.js:forwardToRemoteRelay` (retry loop, attempt=1 block)

**Issue:** Lines 1852–1853 called `Object.assign({ ... signWithRelayKey(si2) }, { ... signWithRelayKey(si2) })` — result discarded, throwaway object. `signWithRelayKey` was called 3 times total (si2 × 2 + sig2 × 1) when only 1 call was needed. Not a security vulnerability but wasted private key operations (side-channel relevance in constrained environments) and a clear refactoring mistake.

**Fix (applied):** Removed dead `Object.assign` and redundant `si2` variable. `sig2` is now derived in one call directly from `buildRelaySigningInput(nonce, blobHash, senderPubkey, to, hop, ts2)`.

---

### [MEDIUM-1] `IPFS_API_URL` localhost silently blocked by `proxyFetch`

**File:** `webapp/server.js` (CDN pin endpoint, `publishIdentitySnapshot`)

**Issue:** `IPFS_API_URL=http://localhost:5001` is the standard local IPFS daemon address. `proxyFetch` applies `isPrivateUrl` which blocks loopback addresses. This meant that operators who set `IPFS_API_URL` would find CDN pinning and identity snapshots silently failing — appearing to work (no error propagated) but doing nothing.

**Fix (applied):** Added `ipfsDaemonPost(url, { body, headers, timeout })` helper that uses raw `http.request`/`httpsModule.request` — bypasses `isPrivateUrl` since `IPFS_API_URL` is operator-configured, not user-supplied. CDN pin calls and snapshot uploads now use this helper when `IPFS_API_URL` is set.

---

### [MEDIUM-2] `/api/relay/suggest` leaks real-time peer load without authentication

**File:** `webapp/server.js:GET /api/relay/suggest`

**Issue:** Returns `{ relay: domain, connectedClients: N }` to any unauthenticated requester. In a small network (3 relays) this is a meaningful metadata signal — adversaries can poll to build a real-time activity map of which relays are busiest and when.

**Status:** Accepted risk. The `connectedClients` count is already exposed via `GET /api/relay/info` on each relay. `/api/relay/suggest` only reveals the *minimum* across known peers, not the full topology. Rate-limited at 30/min. No fix applied at this time; documented.

---

### [MEDIUM-3] Gossip fanout uses non-CSPRNG shuffle

**File:** `webapp/server.js:relayGossipPeers` (Fisher-Yates with `Math.random()`)

**Issue:** `Math.random()` (xoshiro128++ in V8) is not cryptographically secure. A sufficiently motivated attacker observing gossip timing might infer shuffle state over many cycles.

**Status:** No practical exploitability. The shuffle only selects which already-known peers receive gossip in a given window; bootstrap peers always receive gossip regardless. An attacker controlling a relay cannot force their domain into or out of the shuffle. No fix applied.

---

### [LOW-1] `isFileAttachment` — crafted `size` field not validated after decryption

**File:** `webapp/public/ipfs-upload.js`

**Issue:** The `size` field from the message attachment is displayed in the UI but not validated against the actual decrypted byte count. A sender could claim `size: 50000000` for a small file. UI confusion only — actual download bytes are bounded by `MAX_FILE_BYTES` in `ipfsFetch`.

**Status:** UI cosmetic issue. No action taken.

---

### [LOW-2] `deriveChunkKey` uses deterministic chunk index as HKDF salt

**File:** `webapp/public/ipfs-upload.js:deriveChunkKey`

**Issue raised:** Chunk index (0, 1, 2...) as HKDF salt has zero entropy.

**Assessment:** Not an issue. Per RFC 5869, when the IKM has full entropy (sharedSecret is 256-bit), a deterministic low-entropy salt is acceptable. The info string uniquely domain-separates each chunk key. No action needed.

---

## Summary

| Severity | Finding | Status |
|---|---|---|
| HIGH | WS send on closed socket (portability IIFE) | Fixed |
| HIGH | Unauthenticated WS → unbounded federation fan-out (DoS amplification) | Fixed |
| HIGH | Identity snapshot published raw keys to public IPFS | Fixed (opt-in + keyHash only) |
| HIGH | Dead Object.assign in retry path — triple signing | Fixed |
| MEDIUM | IPFS_API_URL localhost silently blocked by proxyFetch | Fixed (ipfsDaemonPost helper) |
| MEDIUM | /api/relay/suggest leaks peer load metrics | Accepted risk |
| MEDIUM | Gossip fanout non-CSPRNG shuffle | Accepted (no exploitability) |
| LOW | Crafted size field in v2 attachment not post-validated | Accepted (bounded by MAX_FILE_BYTES) |
| LOW | deriveChunkKey deterministic salt | Non-issue (cryptographically sound) |

All HIGH and MEDIUM-1 findings resolved. Core values verified intact:
- **Privacy**: snapshot opt-in + keyHash-only fix eliminates bulk key exposure; no wallet ever stored relay-side
- **E2E encryption**: unaffected — server still sees only ciphertext
- **Post-quantum resistance**: unaffected — ML-KEM-768 + Ed25519 unchanged
- **Decentralization**: gossip fanout and identity portability strengthen it
- **Self-custody**: keys derived client-side from wallet sig, never server-side
- **Security**: DoS amplification vector closed; crash vector closed; IPFS_API_URL path hardened
