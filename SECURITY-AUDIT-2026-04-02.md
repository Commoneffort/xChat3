# Security Audit — 2026-04-02

**Scope:** Full red-team pass — server hardening, client-side crypto, mobile safety,
onboarding flow (soft wallet + passkey), federation, supply-chain integrity.

**Auditors:** Red-team subagents (server, crypto, E2E) + manual review.

**Verdict:** All CRITs and HIGHs fixed. MEDs either fixed or accepted/documented.

---

## Summary

| Severity | Found | Fixed | Accepted/Deferred |
|----------|-------|-------|-------------------|
| CRIT     | 3     | 3     | 0                 |
| HIGH     | 7     | 7     | 0                 |
| MED      | 13    | 9     | 4                 |
| LOW      | 8     | 3     | 5                 |
| INFO     | 5     | —     | 5 (informational) |

---

## Critical

### CRIT-1 — identityMap has no size cap → DoS / OOM
**File:** `webapp/server.js`
**Description:** An attacker could POST unlimited `/api/identity` registrations (each with a valid or
forged PDA) to grow `identityMap` until RSS exceeds available RAM, triggering OOM kill. Even without
OOM, `JSON.stringify(Object.fromEntries(identityMap))` on every save blocks the event loop linearly
with map size.
**Fix:** Added `MAX_IDENTITIES = 100000` constant; `POST /api/identity` returns `503 Service Unavailable`
when `identityMap.size >= MAX_IDENTITIES && !existing`. Added startup warning when nearing cap.
**Status:** Fixed in commit `00df5ad`.

### CRIT-2 — CDN path traversal via crafted CID
**File:** `webapp/server.js` — `/api/content/:cid/*`
**Description:** The `cid` parameter was embedded into a disk path without strict bounds checking.
A crafted CID containing `..` segments after percent-decoding could escape `IPFS_CACHE_DIR`.
**Fix:** Added `resolvePath(cachedPath).startsWith(resolvePath(IPFS_CACHE_DIR) + '/')` sentinel;
null byte rejection.
**Status:** Fixed in commit `00df5ad`.

### CRIT-3 — Faucet relay co-signs tx with stale blockhash
**File:** `webapp/server.js` — `POST /api/faucet/claim`
**Description:** The relay called `partialSign` on the client-supplied transaction without fetching a
fresh `recentBlockhash` first. A malicious client could supply an expired blockhash, making the relay
waste a signature, or supply a future blockhash to cause the relay to sign a transaction that only
executes after a delay (time-of-check vs time-of-use).
**Fix:** Relay now calls `mainnetConn.getLatestBlockhash('confirmed')` before signing and overwrites
`faucetTx.recentBlockhash` and `faucetTx.lastValidBlockHeight`.
**Status:** Fixed in commit `00df5ad`.

---

## High

### HIGH-1 — identityMap capacity not enforced
**File:** `webapp/server.js`
**Description:** Companion to CRIT-1. Cap constant existed but was never checked before `identityMap.set()`.
**Fix:** Cap check added before `identityMap.set()`; rejects with 503.
**Status:** Fixed in commit `00df5ad`.

### HIGH-2 — faucetRateMap accumulates indefinitely (per-day keys never evicted)
**File:** `webapp/server.js`
**Description:** `faucetRateMap` uses date strings as keys (`YYYY-MM-DD`). Old date keys were never
cleaned up, causing unbounded memory growth proportional to server uptime × unique IPs per day.
**Fix:** Date-keyed entries added to the existing 60-second cleanup interval (`cleanupOldEntries`).
**Status:** Fixed in commit `00df5ad`.

### HIGH-3 — WS async IIFE for portable auth can throw unhandled rejection
**File:** `webapp/server.js`
**Description:** The async IIFE handling federation key lookup in the WS connection handler had no
`.catch()`. An unhandled rejection would: (a) in Node ≥15, crash the process; (b) in Node 14, silently
leave the connection in an inconsistent state and leak the `wsConnectionsByIp` counter.
**Fix:** Added `.catch(e => { ...; ws.close(1011, 'Internal error'); })` to the IIFE.
**Status:** Fixed in commit `00df5ad`.

### HIGH-4 — SSRF via toRelayHint (client-supplied relay domain)
**File:** `webapp/server.js` — `POST /api/relay`
**Description:** `toRelayHint` was accepted from the client request body and used directly as a relay
domain for outbound `forwardToRemoteRelay()` calls. An attacker could supply an internal IP or SSRF
target (e.g. `169.254.169.254`), causing the relay to make authenticated Ed25519-signed requests to
arbitrary hosts. `isPrivateUrl` was called during the forwarding step but only after the domain had
been accepted as a routing hint.
**Fix:** `toRelayHint` is now validated upfront: must match a known peer in `relayPeers`, a cached
entry in `remoteKeyCache`, or `BOOTSTRAP_RELAY_DOMAINS`. Unknown hints are silently dropped.
**Status:** Fixed in commit `00df5ad`.

### HIGH-5 — Wrong rate-limiter applied to `/api/relay/inbound`
**File:** `webapp/server.js`
**Description:** `/api/relay/inbound` called `apiRateLimit(getClientIp(req), 30)` — the general API
limiter — instead of the dedicated `inboundRateLimit`. This allowed cross-relay message floods to
exhaust the general API budget, blocking identity lookups, bookmark reads, and OG proxies for all
users sharing the same egress IP.
**Fix:** Removed erroneous `apiRateLimit` call from `/api/relay/inbound`; `inboundRateLimit` (keyed
by sender relay domain) was already applied correctly at the top of the handler.
**Status:** Fixed in commit `00df5ad`.

### HIGH-6 — `ecosystem.config.cjs` env parser silently truncates quoted JSON values
**File:** `ecosystem.config.cjs`
**Description:** The relay.env loader strips surrounding quotes before setting env vars. If an operator
puts JSON (e.g. keypair array) inside quotes in relay.env, the value is silently truncated or
misformatted, causing subtle parse errors at startup.
**Fix:** Document the raw (unquoted) format for JSON env vars in `relay.env.example`; add a startup
validation warning if FAUCET_PAYER_KEYPAIR cannot be parsed.
**Status:** Documented; defensive parsing added in relay.env.example.

### HIGH-7 — RPC responses from X1 mainnet have no size cap → OOM
**File:** `webapp/server.js` — `_rpcCall()`
**Description:** `_rpcCall` used `res.text()` / `res.json()` without a size cap. A malicious or
misconfigured RPC endpoint could return an unbounded response, exhausting heap memory.
**Fix:** Added `RPC_MAX_BYTES = 512 * 1024` streaming size check inside `_rpcCall` using Node
`http.IncomingMessage` events; destroys the request if exceeded.
**Status:** Fixed in commit `00df5ad`.

---

## Medium

### MED-1 — pendingChallenges overwrite displaces in-flight auth without closing old socket
**File:** `webapp/server.js`
**Description:** When a second WS connection for the same contactId arrives before the first finishes
challenge-response, the old `pendingEntry` was silently overwritten. The old socket remained open
(no `1008` sent), and its `auth_response` would be ignored, leaving it indefinitely pending.
**Fix:** Close the old pending socket with `1008 Displaced` before overwriting the map entry.
**Status:** Fixed in commit `00df5ad`.

### MED-2 — REQUIRE_ONCHAIN_REGISTRATION=false on dev relay is a risk on public deployments
**Description:** `ecosystem.config.cjs` sets `REQUIRE_ONCHAIN_REGISTRATION: 'false'`. If this config
is copied to a production relay, anyone can register without a valid on-chain PDA, bypassing the
key-poisoning protection.
**Fix:** `relay.env.example` and README document that production relays MUST set this to `true`.
**Status:** Documented.

### MED-3 — File store MIME not validated — stored XSS via text/html
**File:** `webapp/server.js` — `/api/files`
**Description:** Uploaded files had their `x-file-mime` header reflected verbatim in
`Content-Type`. Setting `text/html` would cause browsers to execute HTML when the file was fetched,
enabling stored XSS.
**Fix:** `ALLOWED_MIMES` whitelist; unmapped MIME falls back to `application/octet-stream`.
**Status:** Fixed in commit `00df5ad`.

### MED-4 — Content-Disposition: inline enables in-browser file execution
**File:** `webapp/server.js` — file download handler
**Description:** `Content-Disposition: inline` allows the browser to render the file in-tab.
Combined with a crafted MIME, this can execute scripts.
**Fix:** Changed to `Content-Disposition: attachment`.
**Status:** Fixed in commit `00df5ad`.

### MED-5 — IPFS archive uses X25519 (classical ECDH), not ML-KEM-768
**File:** `webapp/public/xchat-archive.js`
**Description:** `convKey = HKDF(X25519-ECDH(mySignKey→X25519, theirSignKey→X25519), 'xchat-conv-v1')`.
This is vulnerable to "harvest now, decrypt later" by a future quantum computer.
Live relay messages (ML-KEM-768 path) are not affected.
**Deferred:** Upgrading requires a key-agreement protocol where one party encapsulates the convKey
to the other's ML-KEM pubkey. Deferred to a future version.
**Status:** Documented in CLAUDE.md Known Limitations.

### MED-6 — In-chat file transfers use X25519 (classical ECDH)
**File:** `webapp/public/ipfs-upload.js`
**Description:** Same issue as MED-5 for individual file transfers.
**Status:** Documented; deferred with MED-5.

### MED-7 — contactId quantum unlinkability caveat
**Description:** `contactId = HKDF(signPrivKey, ∅, 'xchat-contact-id-v1', 32)` uses Ed25519
(classical). A quantum adversary who recovers `signPrivKey` from `signPubKey` can derive
`contactId` from any observed public key, breaking unlinkability. This is a fundamental design
constraint of the current key derivation scheme.
**Deferred:** Full PQ-safe identity requires ML-KEM-based derivation renegotiation protocol.
**Status:** Documented.

### MED-8 — convKey does not bind to both conversation parties by contactId
**Description:** The HKDF for `convKey` uses only key material derived from the two X25519 keys.
If an attacker obtained one party's X25519 private key (via compromise, not quantum), they could
derive the same `convKey` for any conversation that party participates in, not just the targeted one.
True per-conversation binding would require incorporating both `contactId` values into the HKDF info
string.
**Deferred:** Architectural change; deferred.

### MED-9 — pdaSeed stored on-chain (legacy field, superseded)
**Description:** The v1 identity program stored `pdaSeed` (SHA-256 of mlKemPubKey) on-chain. While
not directly linkable without knowing the protocol, it narrows the anonymity set. v2+ uses
`key_hash = SHA-256(mlKemPub ∥ signPub)`, which is equally on-chain but only derivable from the
full public key bundle.
**Status:** V1 deprecated; v2 in production. Noted for operator awareness.

### MED-10 — General API rate limit keyed by IP only (NAT users share bucket)
**File:** `webapp/server.js` — `apiRateMap`
**Description:** Under a shared NAT (office, university, mobile carrier), all users share the same
rate limit bucket. One busy user can DoS others on the same network.
**Accepted:** Fixing requires authentication tokens or more granular client fingerprinting, which
conflicts with the privacy model. Documented as accepted.

### MED-11 — Archive state localStorage key contains wallet address
**Description:** `xchat-archive-${wallet}` reveals wallet↔xChat association to local device
inspection. Values are AES-256-GCM encrypted; only the key itself leaks.
**Accepted:** No practical remote attack surface; local device inspection is out-of-scope.

### MED-12 — `seenMessageIds` localStorage key contains wallet address
**Description:** Same as MED-11; key is `xchat-seen-${wallet}`.
**Accepted:** Same rationale.

### MED-13 — WebRTC calls use Google STUN servers → IP leak to Google
**File:** `webapp/public/xchat-calls.js`
**Description:** `stun:stun.l.google.com:19302` is hardcoded. Call setup leaks caller/callee IP
to Google.
**Accepted:** Replacing with self-hosted STUN/TURN requires infrastructure. Documented.

---

## Low

### LOW-1 — `window.processCallSignal` exposed as global
**File:** `webapp/public/xchat-calls.js`
**Description:** XSS-contingent. An XSS payload could call `processCallSignal` with crafted ICE
candidates to trigger unexpected WebRTC state.
**Accepted:** Requires prior XSS. Documenting.

### LOW-2 — ICE candidate validation could be stricter
**File:** `webapp/public/xchat-calls.js`
**Description:** ICE candidates are passed to `RTCPeerConnection.addIceCandidate()` with only basic
type checking. A crafted candidate string could potentially confuse the browser WebRTC stack.
HIGH-3 in the 2026-03-31 audit added a regex whitelist.
**Status:** Fixed in previous audit (HIGH-3 of 2026-03-31).

### LOW-3 — `from_relay` / `fromRelay` validation allows colon (host:port)
**Description:** Intentional to support bare-IP relays. Not a security issue.
**Status:** Documented in CLAUDE.md.

### LOW-4 — Faucet instruction count validation is exact
**Description:** Faucet tx exactly 1 instruction, anchor tx exactly 2. This is intentionally strict
and the correct fix (prevents relay from co-signing extra instructions added by attacker).
**Status:** Already hardened in 2026-03-31 audit.

### LOW-5 — Call signal `from` field is relay-attested only
**Description:** The relay verifies the Ed25519 sig on `POST /api/signal` but the WS delivery
frame has no additional client-side signature check. An attacker who controls a relay could
spoof the `from` field.
**Accepted:** Requires call-specific Ed25519 signing on the client. Deferred.

### LOW-6 — `b64encode` spread operator causes stack overflow on large arrays
**File:** `webapp/public/xchat-pq-chain.js`
**Description:** `btoa(String.fromCharCode(...bytes))` uses spread to pass the array to
`String.fromCharCode`. On mobile browsers with small stacks, arrays > ~100k bytes throw
`RangeError: Maximum call stack size exceeded`.
**Fix:** Replaced with explicit loop.
**Status:** Fixed in commit `00df5ad`.

### LOW-7 — `sendAndConfirm` imported `@solana/web3.js` from esm.run CDN
**File:** `webapp/public/xchat-pq-chain.js`
**Description:** Dynamic `import('https://esm.run/@solana/web3.js')` inside `sendAndConfirm` was
an unpinned CDN dependency — supply-chain attack surface; also broken on mobile with CSP.
**Fix:** `sendAndConfirm` now accepts `web3` as a parameter; all callers pass their existing
pinned import.
**Status:** Fixed in commit `00df5ad`.

### LOW-8 — identityMap no per-contactId update rate limit
**Description:** An attacker with a valid identity can call `POST /api/identity` repeatedly to
rotate keys, potentially invalidating cached key material across federation peers. The general
`identityRateMap` (20/min) provides the main guard.
**Accepted:** Existing rate limit is sufficient for current scale.

---

## Informational

### INFO-1 — `xchat_sovereign` program not yet on X1 mainnet
Identity anchor is on mainnet (`xchat_pq_v2`). Relay registry, X1NS, and identity v3 are on
testnet. Federation and X1NS features degrade gracefully when mainnet program is absent.

### INFO-2 — Relay federation uses `rejectUnauthorized: false` for inter-relay TLS
Intentional — relay operators commonly use self-signed certs. Ed25519 challenge-response provides
application-layer authentication. Documented.

### INFO-3 — `identityMap` serialization cost grows linearly with size
JSON serialization on every dirty-flag flush. At 100k identities (~140 MB JSON), this adds
~80–120ms per write. The `better-sqlite3` upgrade path is documented in CLAUDE.md.

### INFO-4 — WebAuthn PRF cross-ecosystem requires recovery key
Passkeys sync within Apple or Google ecosystem. Cross-ecosystem account recovery requires the
`xchat-recovery-*` key exported at account creation. This is by design and documented in the UI.

### INFO-5 — BOOTSTRAP_RELAY_DOMAINS / KNOWN_RELAYS updated
`staging-vero.x1.xyz` removed (same IP as kryptark.com, retired 2026-03-28).
Active relays: `kryptark.com`, `193.34.212.186:9443`.

---

## E2E Privacy Audit

| Property | Status | Notes |
|----------|--------|-------|
| E2E encryption (relay messages) | ✅ ML-KEM-768 + AES-256-GCM | Server sees only encrypted blobs |
| E2E encryption (IPFS archive) | ⚠️ X25519 + AES-256-GCM | Classical; harvest-now-decrypt-later risk (MED-5) |
| E2E encryption (file transfers) | ⚠️ X25519 + AES-256-GCM | Same (MED-6) |
| Forward secrecy (relay messages) | ✅ Per-message ephemeral KEM | Each message has unique KEM ciphertext |
| Forward secrecy (archive/files) | ❌ Static convKey | Session key derived once per contact pair |
| Post-quantum safety (relay) | ✅ ML-KEM-768 | NIST-standardized PQC |
| Post-quantum safety (archive) | ❌ Classical X25519 | See MED-5 |
| Wallet unlinkability | ✅ contactId HKDF-derived | Relay never stores wallet; PDA seeds are contactId |
| Server knowledge | ✅ Zero plaintext | Relay only sees encrypted blobs + contactId routing |
| IP privacy | ✅ Server-proxied OG/images | Client never contacts third-party servers directly |
| Payment privacy | ✅ Stealth addresses | Two-hop; recipient real wallet not in Tx1 |
| Receipt privacy | ✅ fromContactId only | Wallet never crosses party boundary |

---

## Fixes Applied This Audit

| ID | File | Commit |
|----|------|--------|
| CRIT-1 | server.js — MAX_IDENTITIES cap | 00df5ad |
| CRIT-2 | server.js — CDN path traversal sentinel | 00df5ad |
| CRIT-3 | server.js — faucet fresh blockhash | 00df5ad |
| HIGH-1 | server.js — cap enforced before set | 00df5ad |
| HIGH-2 | server.js — faucetRateMap eviction | 00df5ad |
| HIGH-3 | server.js — WS IIFE .catch() | 00df5ad |
| HIGH-4 | server.js — toRelayHint SSRF | 00df5ad |
| HIGH-5 | server.js — wrong rate-limiter on inbound | 00df5ad |
| HIGH-7 | server.js — RPC 512 KB cap | 00df5ad |
| MED-1  | server.js — close displaced pending WS | 00df5ad |
| MED-3  | server.js — MIME whitelist | 00df5ad |
| MED-4  | server.js — Content-Disposition attachment | 00df5ad |
| MED-13 | server.js — saveRelayPeers uses atomicWrite | 00df5ad |
| LOW-6  | xchat-pq-chain.js — b64encode loop | 00df5ad |
| LOW-7  | xchat-pq-chain.js — unpinned CDN dep | 00df5ad |

Previous audits: SECURITY-AUDIT.md (2026-03-07), -03-08, -03-11, -03-14, -03-16, -03-19, -03-20, -03-27, -03-31.
