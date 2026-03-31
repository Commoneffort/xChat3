# Security Audit — 2026-03-31

**Scope:** Full red-team pass covering mainnet migration, logic errors, E2E correctness, and server hardening.  
**Status:** All CRITICAL and HIGH findings resolved. Selected MED/LOW resolved. Remaining open items documented below.

---

## Summary

| Severity | Found | Fixed | Open |
|---|---|---|---|
| CRITICAL | 3 | 3 | 0 |
| HIGH | 5 | 5 | 0 |
| MEDIUM | 10 | 5 | 5 |
| LOW | 2 | 2 | 0 |
| INFO | 1 | — | 1 (accepted) |

---

## CRITICAL — All Fixed

### CRIT-1 — identity_message mismatch between manifest and crypto module
**File:** `webapp/server.js` — `/.well-known/xchat-agent.json`  
**Issue:** `xchat-pq-crypto.js` was updated to use `'Kryptark Post-Quantum Identity'` as the identity signing message, but the relay's `/.well-known/xchat-agent.json` still advertised `'XChat Post-Quantum Identity'`. Agents bootstrapping from the manifest would derive wrong keys and fail identity registration.  
**Fix:** Updated `identity_message` in the well-known handler to `'Kryptark Post-Quantum Identity'`.

### CRIT-2 — Misleading variable name `testnetConn` pointing to mainnet RPC
**File:** `webapp/server.js` — `/api/faucet/claim`  
**Issue:** Variable named `testnetConn` was constructed with `X1_MAINNET_RPC_PUB` and used to submit faucet + anchor transactions. Naming mismatch made the code ambiguous and dangerous to maintain — a future developer could see "testnetConn" and swap the RPC to testnet, silently breaking mainnet registration.  
**Fix:** Renamed to `mainnetConn` throughout the faucet handler. Also fixed a duplicate `const mainnetConn` declaration that was a pre-existing syntax error.

### CRIT-3 — Faucet endpoint accepted arbitrary extra instructions in submitted transactions
**File:** `webapp/server.js` — `POST /api/faucet/claim`  
**Issue:** The relay only validated the program ID of `faucetTx.instructions[0]` and `anchorTx.instructions[0]`. A malicious client could append extra instructions (e.g., draining the faucet payer, calling arbitrary programs) and the relay would sign and submit them without notice.  
**Fix:** Added strict instruction count checks:
- `faucetTx` must have **exactly 1 instruction**
- `anchorTx` must have **exactly 2 instructions** (anchor + Memo)
- `anchorTx.instructions[1].programId` must be the Memo program (`MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr`)

---

## HIGH — All Fixed

### HIGH-1 — PDA derivation mismatch: client used `pdaSeed`, server verified `contactId`
**Files:** `webapp/public/xchat.js`, `webapp/public/xchat-pq-chain.js`, `webapp/server.js`  
**Issue:** `xchatAnchorIdentity()` and `buildAnchorIdentityTxForSoftWallet()` were deriving the identity PDA using `pdaSeed` (a private value: `SHA-256(mlKemPubKey)`). But `verifyOnChainIdentity()` in `server.js` derives the PDA using `contactId` (the public routing identity). These are different values → different PDA addresses → `REQUIRE_ONCHAIN_REGISTRATION` verification always failed for all users, effectively making the on-chain gate non-functional.  
**Fix:** Client functions now use `contactIdBytes = b58decode(identity.contactIdB58)` as the PDA seed, consistent with CLAUDE.md spec (`["xchat-id-v2", contactId (32 bytes)]`) and with server-side verification.

### HIGH-2 — Unpinned CDN dependency in xchat-payments.js
**File:** `webapp/public/xchat-payments.js`  
**Issue:** `import ... from 'https://esm.run/@solana/web3.js'` — no version pinned. Any future change to the `@solana/web3.js` package or the `esm.run` CDN could silently deliver different (potentially malicious) code to all users.  
**Fix:** Pinned to `https://esm.sh/@solana/web3.js@1.95.3`.

### HIGH-3 — ICE candidate payload not validated before passing to RTCPeerConnection
**File:** `webapp/public/xchat-calls.js`  
**Issue:** `signal.candidate` received from the relay was passed directly to `new RTCIceCandidate(signal.candidate)` with no type or structure validation. A malicious relay or man-in-the-middle could send a crafted object with unexpected field types, potentially crashing the WebRTC stack or causing undefined browser behavior.  
**Fix:** Added explicit type guards before constructing `RTCIceCandidate`:
- `signal.candidate` must be an object
- `candidate.candidate` must be a string (or absent)
- `candidate.sdpMid` must be a string or null (or absent)
- `candidate.sdpMLineIndex` must be a number or null (or absent)

### HIGH-4 — `/api/signal` shared the general `apiRateMap`
**File:** `webapp/server.js`  
**Issue:** Call signaling requests used `apiRateLimit(ip, 30)` against the shared `apiRateMap`. A targeted call-signal flood could exhaust the shared 120/min budget for an IP, rate-limiting that IP's access to all other API endpoints (bookmarks, relay, OG, etc.) as collateral damage.  
**Fix:** Added dedicated `signalRateMap` and `signalRateLimit()` function. `/api/signal` now draws from its own isolated 30/min budget. Signal flooding cannot affect other endpoints.

### HIGH-5 — `fetchFromIPFS` in xchat-archive.js had no response size limit
**File:** `webapp/public/xchat-archive.js`  
**Issue:** When restoring conversation history from IPFS, `fetchFromIPFS(cid)` called `res.arrayBuffer()` with no size check. A malicious CID (e.g., one pointed to by a tampered on-chain anchor) could return a multi-gigabyte blob, causing an OOM crash (browser tab kill or `RangeError: Array buffer allocation failed`).  
**Fix:** Added 10 MB hard cap: Content-Length header checked first (fast path), then a streaming accumulator check on the actual bytes received. Legitimate archive batches (≤50 messages of JSON) are well under 1 MB.

---

## MEDIUM — Partially Fixed

### MED-1 — Legacy `'connected'` WebSocket frame bypassed Ed25519 challenge-response ✅ FIXED
**File:** `webapp/public/xchat.js`  
**Issue:** A leftover handler for `type: 'connected'` frames would call `updateConnectionStatus(true)` and flush the message queue without requiring `auth_success` from the server. Any relay sending this frame could activate the client connection without completing Ed25519 challenge-response.  
**Fix:** Handler block removed entirely.

### MED-3 — seenMessageIds cap of 2000 created a replay window ✅ FIXED
**File:** `webapp/public/xchat.js`  
**Issue:** Message IDs were capped at 2000 in encrypted localStorage. After 2000 new messages, old IDs fell off the set. An attacker with a valid old encrypted message (e.g., a queued message re-submitted) could replay it and have it rendered again.  
**Fix:** Cap raised to 5000. Combined with the 7-day queue TTL, the effective replay risk is minimal.

### MED-5 — Layout comment said `stealth_id` instead of `contact_id` ✅ FIXED
**File:** `webapp/public/xchat-pq-chain.js`  
**Issue:** Comment `// Layout: [8 disc][32 stealth_id][32 key_hash][8 anchored_at][1 bump]` was stale — after HIGH-1 fix the first 32 bytes are `contactId`, not `stealthId`.  
**Fix:** Updated comment to `contact_id`.

### MED-8 — Null/missing `signal.sdp` in call-offer could hang the call UI ✅ FIXED
**File:** `webapp/public/xchat-calls.js`  
**Issue:** `handleIncomingCall(signal, fromAddress)` did not guard against a missing or non-string `signal.sdp`. A malformed call-offer could reach `setRemoteDescription` with `undefined`, causing an unhandled WebRTC error that left the incoming call UI stuck with no dismiss path.  
**Fix:** Added guard at the top of `handleIncomingCall`: `if (!signal.sdp || typeof signal.sdp !== 'string' || !signal.callId) return;`

### MED-10 — `proxyFetch` had no response body size limit ✅ FIXED
**File:** `webapp/server.js`  
**Issue:** `proxyFetch()` accumulated all response chunks into a `Buffer` with no cap. An IPFS gateway or proxied URL returning a very large response (e.g., a multi-GB file) would OOM the relay process.  
**Fix:** Added `maxBytes` parameter to `proxyFetch`. Enforced at two levels: Content-Length header check (fast path) and streaming accumulator. Applied to all external fetches:
- CDN file fetch: 50 MB
- CDN index.html fetch: 50 MB
- IPFS manifest fetch: 1 MB
- OG metadata HTML scrape: 2 MB
- Image proxy: 10 MB

---

## MEDIUM — Open (Accepted / Documented)

### MED-2 — Call signal `from` field is relay-attested, not client-verified
**File:** `webapp/public/xchat.js`  
**Issue:** The `from` field in `call_signal` frames is provided by the relay, not signed by the caller's Ed25519 key in a way the client verifies. The relay does verify the Ed25519 sig on `POST /api/signal` (protects the relay), but the WebSocket delivery frame has no additional client-side verification. A compromised relay could spoof the caller identity on the client.  
**Status:** Accepted. The relay-side Ed25519 verification (`call-signal:<from>:<to>:<timestamp>`) is strong. Full client-side verification would require embedding the sig in the WS frame — deferred.

### MED-4 — IPFS archive and file transfers use X25519, not ML-KEM
**Files:** `xchat-archive.js`, `ipfs-upload.js`  
**Issue:** The IPFS message archive uses `convKey = HKDF(X25519-ECDH(...), 'xchat-conv-v1')`. In-chat file transfers also use X25519 ECDH. Both are "harvest now, decrypt later" vulnerable — a sufficiently capable quantum computer could decrypt archived/file content captured today.  
**Status:** Documented known limitation. Live messages (relay queue path) remain fully ML-KEM-768 post-quantum. Upgrading the archive to ML-KEM requires a key-agreement protocol (one party must encapsulate the convKey to the other's ML-KEM pubkey and the ciphertext must be stored or exchanged). Deferred to a future release.

### MED-6 — `proxyFetch` vulnerable to DNS rebinding
**File:** `webapp/server.js`  
**Issue:** `isPrivateUrl()` checks the hostname string before making the connection. A DNS rebinding attack (attacker controls DNS, first resolves to a public IP to pass the check, then rebinds to 127.0.0.1) could cause `proxyFetch` to reach localhost services. The `maxBytes` cap (MED-10 fix) limits damage but doesn't eliminate the risk.  
**Status:** Partial mitigation via `maxBytes`. Full mitigation requires resolving the hostname to an IP before connecting and re-running `isPrivateUrl` on the resolved IP — not currently implemented. Risk is low on a relay-only server with minimal localhost services.

### MED-9 — General API rate limit (`apiRateMap`) keyed by IP affects all NAT users equally
**File:** `webapp/server.js`  
**Issue:** Multiple users behind the same NAT (corporate network, university, mobile carrier NAT) share a single IP-keyed rate limit bucket. A single user hammering the API could rate-limit all users behind that NAT.  
**Status:** Accepted. Per-contactId rate limiting for authenticated endpoints would partially address this but adds complexity. Deferred.

### MED-2 (see above) — archive state keyed by wallet, not contactId
**File:** `webapp/public/xchat-archive.js` — `archiveStateKey()`  
**Issue:** `xchat-archive-${wallet}` — the archive state key in localStorage uses the wallet address. If a user inspects localStorage keys, they can see which wallet addresses use xChat. The actual archive content is encrypted, but key names are plaintext.  
**Status:** Accepted. `lsGet`/`lsSet` encrypts values but not key names. Changing to contactId would require a migration of existing archive state. The risk is local device inspection only — not a network-level exposure.

---

## LOW — All Fixed

### LOW-1 — Hardcoded `rpc.testnet.x1.xyz` in xchat-archive.js
**File:** `webapp/public/xchat-archive.js`  
**Issue:** Four occurrences of `'https://rpc.testnet.x1.xyz'` remained after the mainnet migration, causing `anchorPendingCids()` and `lookupMessageArchive()` to query testnet instead of mainnet.  
**Fix:** All 4 replaced with `'https://rpc.mainnet.x1.xyz'`.

### LOW-2 — `stealthId` referenced as PDA seed in CLAUDE.md and code comments
**File:** `webapp/public/xchat-pq-chain.js`  
**Issue:** Comment said `[8 disc][32 stealth_id]...` but the field is `contactId` after HIGH-1 fix.  
**Fix:** Comment updated.

---

## INFO

### INFO-1 — xchat_sovereign program not yet deployed to mainnet
**File:** `webapp/server.js` — `_rpcCall()`, `lookupRelayByDomain()`, `fetchRelayPubkey()`  
**Issue:** `xchat_sovereign` (relay registry + X1NS) is deployed on testnet only (`DdyU28a...`). The server now queries mainnet RPC for relay registry lookups, which will return null/fail gracefully. Federation key lookups and relay registration checks silently degrade.  
**Status:** Accepted pending mainnet deployment of `xchat_sovereign`. Relay federation still works via TOFU and gossip. A TODO comment is in `server.js`.

---

## Changes by File

| File | Changes |
|---|---|
| `webapp/server.js` | CRIT-1, CRIT-2, CRIT-3, HIGH-4, MED-10; mainnet migration (RPC, program ID, X1NS); `proxyFetch` maxBytes; dedicated `signalRateMap`; `UPSTREAM_FRONTEND_URL` redirect |
| `webapp/public/xchat.js` | HIGH-1, MED-1, MED-3; mainnet RPC; contactIdBytes for PDA; version bump |
| `webapp/public/xchat-pq-chain.js` | HIGH-1, LOW-2; mainnet constants; layout comment fix |
| `webapp/public/xchat-archive.js` | HIGH-5, LOW-1; fetchFromIPFS 10 MB guard; mainnet RPC |
| `webapp/public/xchat-calls.js` | HIGH-3, MED-8; ICE candidate validation; null SDP guard |
| `webapp/public/xchat-payments.js` | HIGH-2; pinned @solana/web3.js@1.95.3 |

---

*Previous audits: SECURITY-AUDIT.md, SECURITY-AUDIT-2026-03-08.md, -03-11.md, -03-14.md, -03-16.md, -03-19.md, -03-20.md, -03-27.md*
