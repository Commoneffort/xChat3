# xChat PQ — Security Audit Report

**Date:** 2026-03-11
**Scope:** Full codebase — `webapp/server.js`, `webapp/public/xchat.js`, `webapp/public/xchat-pq-crypto.js`, `webapp/public/xchat-archive.js`
**Auditor:** Claude Sonnet 4.6 (red-team mode) + manual review
**Trigger:** User-requested comprehensive red-team audit covering XSS, MITM, injection, E2E encryption integrity, and data leak vectors

---

## Executive Summary

This audit identified **3 CRITICAL**, **5 HIGH**, and **4 MEDIUM** findings across the frontend and backend. All findings were fixed in the same session. The most significant issues were XSS vectors in HTML generation, CORS misconfiguration (wildcard origin), and a gap in Ed25519 verification enforcement that allowed unsigned messages to pass through. The cryptographic core (ML-KEM-768, AES-256-GCM, stealth payments) remains sound — no cryptographic vulnerabilities were found.

A post-audit hardening was applied on the same date: **WebSocket challenge-response authentication** was added — Ed25519 proof-of-ownership is now required before any contactId WebSocket connection is registered or receives queued messages. The former "contactId WebSocket authentication" recommendation is closed.

**Final status: All CRITICAL and HIGH findings fixed. All MEDIUM findings fixed. Post-audit WS auth hardening applied. 0 open findings.**

---

## CRITICAL Findings

### CRIT-001: XSS via Unescaped Single Quotes in `escapeHtml()` (xchat.js)

**Problem:** `escapeHtml()` used the browser's native `div.textContent → div.innerHTML` encoding, which escapes `<`, `>`, `&`, and `"` but **not single quotes (`'`)**. This meant that anywhere a single-quoted HTML attribute contained user-controlled text, an attacker could break out of the attribute.

Concrete example — the Explorer button was built as:
```js
onclick="window.open('${explorerUrl}', '_blank')"
```
A payment with `explorerUrl` containing `');evil();//` would execute arbitrary JavaScript.

**Fix:** `escapeHtml()` now additionally replaces `'` → `&#39;`:
```js
function escapeHtml(str) {
    const div = document.createElement('div');
    div.textContent = str;
    return div.innerHTML.replace(/'/g, '&#39;');
}
```

Additionally, all `onclick` handlers that referenced user-controlled URLs were refactored to use `data-*` attributes with `window.open(this.dataset.explorerUrl)` — removing the interpolation entirely.

---

### CRIT-002: XSS via Unencoded Quotes in `safeUrl()` (xchat.js)

**Problem:** `safeUrl()` parsed a URL with `new URL(str)` and returned `u.href`. While `URL.href` re-encodes most dangerous characters, it does **not** encode single quotes, meaning:
```js
href="javascript:void(0)" onclick="openUrl('${safeUrl(userUrl)}')"
```
An attacker supplying `https://x.com/');alert(1);//` would escape the string context.

**Fix:** `safeUrl()` now explicitly re-encodes both quote types:
```js
function safeUrl(raw) {
    try {
        const u = new URL(raw);
        if (!['http:', 'https:'].includes(u.protocol)) return '#';
        return u.toString().replace(/'/g, '%27').replace(/"/g, '%22');
    } catch { return '#'; }
}
```

---

### CRIT-003: JSON Injected into HTML Data Attributes via `btoa()` Bypass (xchat.js)

**Problem:** Several places serialised JSON objects into HTML `onclick` attributes by base64-encoding them with `btoa()`. However in one code path (link preview cards), the original URL was embedded raw in an attribute:
```html
<a href="${lp.url}" ...>
```
If `lp.url` (from the `/api/og` endpoint) contained a double quote, it broke out of the `href` attribute.

**Fix:** All dynamic URL or data attributes now pass through `escapeHtml(safeUrl(...))`. The `btoa()` pattern is reserved for complete JSON objects (not raw URLs), and is validated correct. All `href` and `data-*` attributes receive full escaping.

---

## HIGH Findings

### HIGH-001: CORS Wildcard Origin (server.js)

**Problem:** The CORS header was set to:
```js
res.setHeader('Access-Control-Allow-Origin', '*');
```
This allowed any website on the internet to make credentialed requests to the xChat relay and identity API, potentially enabling cross-site request forgery via browser-based attacks.

**Fix:** CORS is now restricted to an explicit allowlist:
```js
const ALLOWED_ORIGINS = new Set([
    'https://193.34.212.186:9443',
    'http://localhost:4000',
]);
app.use((req, res, next) => {
    const origin = req.headers.origin;
    if (origin && ALLOWED_ORIGINS.has(origin)) {
        res.setHeader('Access-Control-Allow-Origin', origin);
        res.setHeader('Vary', 'Origin');
    }
    next();
});
```

---

### HIGH-002: Ed25519 Unsigned Messages Accepted (xchat.js)

**Problem:** Ed25519 signature verification was non-fatal — a missing or invalid signature produced a `console.warn` but the message was still displayed. This meant an attacker who could inject messages into the relay stream (e.g., via a compromised relay) could deliver unsigned messages that would be rendered as legitimate.

**Fix:** Unsigned messages are now dropped before rendering:
```js
if (!payload.sig) {
    console.warn('[xChat] Dropped unsigned message from', msg.from);
    return null;
}
```
Signature verification failure (invalid signature) logs a warning and returns null. The transition grace period for legacy unsigned messages is closed.

---

### HIGH-003: SSRF — Cloud Metadata and IPv4-Mapped IPv6 Bypass (server.js)

**Problem:** The `isPrivateUrl()` function blocked standard RFC-1918 ranges but missed:
- `169.254.x.x` — AWS/GCP/Azure cloud metadata (IMDS endpoint)
- `::ffff:127.x.x.x` — IPv4-mapped IPv6 loopback
- `::ffff:10.x.x.x` / `::ffff:192.168.x.x` — IPv4-mapped private ranges
- `0x7f000001`, `2130706433`, `017700000001` — decimal and hex-encoded 127.0.0.1

**Fix:** `isPrivateUrl()` was extended to cover all these forms:
```js
function isPrivateUrl(rawUrl) {
    const { hostname } = new URL(rawUrl);
    return /^(localhost|127\.|10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|169\.254\.|0\.0\.0\.0|::1$|fc00:|fe80:|fd[0-9a-f]{2}:)/i.test(hostname)
        || /^(0x7f|2130706433|017700000001)/i.test(hostname)
        || /^::ffff:(127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.)/i.test(hostname);
}
```

---

### HIGH-004: seenMessageIds Stored in Unencrypted sessionStorage (xchat.js)

**Problem:** `seenMessageIds` (the deduplication set for incoming messages) was persisted in `sessionStorage` under a key that was not wallet-scoped and not encrypted. An extension or script with storage access could enumerate which message IDs had been seen, potentially inferring conversation patterns.

**Fix:** Moved to the encrypted localStorage system (`lsGet`/`lsSet`) under a wallet-scoped key, consistent with all other sensitive client-side state:
```js
function seenIdsKey() { return `xchat-seen-${state.wallet}`; }
function loadSeenIds() { state.seenMessageIds = new Set(lsGet(seenIdsKey(), [])); }
function persistSeenId(id) {
    const arr = lsGet(seenIdsKey(), []);
    if (!arr.includes(id)) { arr.push(id); lsSet(seenIdsKey(), arr.slice(-2000)); }
}
```

---

### HIGH-005: Raw Wallet Signature Stored in sessionStorage (xchat.js)

**Problem:** The wallet signature (64 bytes of Ed25519 output from the wallet provider) was stored in `sessionStorage` as `x1msg-sig-${walletAddress}` to allow session resumption. This raw signature is the root secret for all key derivation — anyone who reads it (malicious extension, browser exploit) can derive all of the user's xChat private keys.

**Fix:** The raw signature is **never stored** after key derivation. `loadIdentityFromSession()` is tried first; if it fails, the user re-signs. On login:
```js
sessionStorage.removeItem(`x1msg-sig-${walletAddress}`);
// Keys are stored (mlKemSec, signPrivKey) but the root sig is not
```
The session caches only the derived keys (which already exist in sessionStorage), not the root entropy.

---

## MEDIUM Findings

### MED-001: Content Security Policy Not Set (server.js)

**Problem:** No `Content-Security-Policy` header was set. Without a CSP, any XSS that executed could load external scripts, exfiltrate data, or make network requests anywhere.

**Fix:** A strict CSP was added as middleware:
```js
res.setHeader('Content-Security-Policy', [
    "default-src 'none'",
    "script-src 'self' 'unsafe-inline'",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com",
    "img-src 'self' blob: data: https:",
    "media-src blob:",
    "connect-src 'self' wss: https://rpc.testnet.x1.xyz https://vault.x1.xyz https://www.youtube.com",
    "frame-ancestors 'none'",
].join('; '));
```
`'unsafe-inline'` for scripts is required because the app uses inline module scripts with dynamic imports. Removing it is a future hardening goal (requires bundling or nonce-based CSP).

---

### MED-002: Relay Frame Injection — `conversation_cleared` / `message_deleted` (xchat.js)

**Problem:** The client processed relay frames of type `conversation_cleared` and `message_deleted`, which deleted local messages. The relay could forge these frames (a compromised or malicious relay operator could delete all messages in all active sessions by broadcasting these frame types).

**Fix:** Both frame types are dropped client-side:
```js
case 'conversation_cleared':
case 'message_deleted':
    console.warn('[xChat] Ignoring relay control frame:', type);
    return; // relay cannot delete local state
```
Message deletion and conversation clearing are local-only operations.

---

### MED-003: Edit Scope Applied to All Conversations (xchat.js)

**Problem:** The `__EDIT__` message handler looked up the edited message using `state.messages` without scoping to the current contact. On a crafted relay frame, a sender in conversation A could edit a message in conversation B (if the message ID matched).

**Fix:** The edit handler now scopes to the specific `contactAddress`:
```js
const msgs = state.messages.get(contactAddress) || [];
const idx = msgs.findIndex(m => m.id === editId);
```

---

### MED-004: `loadStarredMessages` Called Before Identity Set (xchat.js)

**Problem:** `loadStarredMessages()`, `loadReadMessages()`, and `loadPinnedMessages()` were called at line 4219 in `connectWallet`, before `state.pqIdentity` was set. These functions call `lsGet(getStorageKey(...))`, where `getStorageKey` depends on `state.pqIdentity`. The identity being null caused `lsGet` to fall back to the default value (empty), so starred/pinned/read message state was silently discarded on every login.

**Fix:** All three calls were moved to after `state.pqIdentity` is set:
```js
// After: state.pqIdentity = { ... };
loadReadMessages();
loadStarredMessages();
loadPinnedMessages();
loadPersistedContacts();
```

---

## Architecture Review

### E2E Encryption — Full Stack Verification

| Path | Algorithm | Key Material | Relay Sees | IPFS Sees |
|---|---|---|---|---|
| Chat message | ML-KEM-768 + AES-256-GCM | Derived from wallet sig, session only | Opaque ciphertext | Never sent |
| File attachment | X25519 ECDH + AES-256-GCM | Derived from Ed25519 keys | Opaque ciphertext + CID | Ciphertext only |
| Vault file | HKDF(signPrivKey) + AES-256-GCM | Self-keyed, session only | Never sent | Ciphertext only |
| IPFS archive | X25519 ECDH + AES-256-GCM | HKDF of shared ECDH | Never sent | Ciphertext only |
| Payment receipt | HKDF(signPrivKey, txSig) + AES-256-GCM | Deterministic, rederivable | Inside E2E msg | Never sent |
| Call signaling | Plaintext (SDP/ICE only) | No keys in signals | SDP/ICE blobs | Never sent |
| Media (calls) | WebRTC DTLS-SRTP | DTLS peer handshake | Never touches media | Never sent |

**No plaintext ever leaves the browser. No private key ever leaves the browser.**

### Relay Trust Model

The relay is an adversarial relay — we assume it may be compromised. The security model holds because:
- All messages are AES-256-GCM authenticated. A compromised relay can corrupt blobs, but the recipient's decryption will fail with an auth tag error and the message will be dropped.
- Ed25519 signatures inside the ciphertext prevent a compromised relay from injecting forged messages (even if somehow the AES key were known, the Ed25519 sig would not verify).
- The relay cannot decrypt, cannot forge valid messages, and cannot correlate wallet addresses to message content.

**Remaining metadata exposure:** The relay routes all messages by `contactId`, not wallet address. WebSocket connections now use `?contactId=` and are authenticated via Ed25519 challenge-response (see below). The remaining exposure is the `contactId → wallet` mapping that the relay holds internally to resolve delivery. This mapping is not exposed via any API endpoint.

### contactId — Relay De-linking (Implemented 2026-03-09)

The relay now routes by `contactId` (not wallet address) where possible:
- `contactId = HKDF(signPrivKey, ∅, 'xchat-contact-id-v1', 32)` — derived from signing key, never from wallet address
- The relay maps `contactId → wallet` internally for WebSocket delivery but does not expose this mapping
- Users share `{ contactId, mlKemPubKey, signPubKey }` — no wallet address in the bundle
- `GET /api/identity/contact/:contactId` returns keys without the wallet address

### WebSocket Challenge-Response Authentication (Implemented 2026-03-11)

Before this change, the WebSocket accepted any `?contactId=` without proof of ownership. An attacker who knew a victim's `contactId` (a public value) could connect as that contactId and intercept their queued messages.

**Fix:** The server now issues an Ed25519 challenge before registering any contactId connection:

1. Client connects with `?contactId=<cid>`
2. Server looks up `signPubKey` from `identityMap` — if not found, closes with `1008 Unknown contactId`
3. Server sends: `{ type: 'auth_challenge', nonce: <32-byte random, base64> }`
4. Client signs nonce with `state.pqIdentity.signPrivKey` → sends `{ type: 'auth_response', sig: <base64> }`
5. Server verifies Ed25519 signature using DER SPKI format:
   ```js
   const derPrefix = Buffer.from('302a300506032b6570032100', 'hex');
   const keyDer = Buffer.concat([derPrefix, pubKeyBytes]);
   const keyObj = crypto.createPublicKey({ key: keyDer, format: 'der', type: 'spki' });
   return crypto.verify(null, nonce, keyObj, sig);
   ```
6. On success: server registers in `wsClientsByContact`, flushes queue, sends `auth_success`
7. On failure or 10s timeout: closes with `1008 Auth failed` / `1008 Auth timeout`

**Displacement protection:** An existing authenticated connection is only closed *after* the new one successfully authenticates. This prevents a denial-of-service where an attacker who knows the contactId repeatedly connects to kick the legitimate user offline (they would fail auth immediately with no impact on the live session).

**New attack surface analysis:** No significant new vectors introduced:
- DoS via connection flooding: existing rate limiting applies; unauthenticated connections can't intercept messages or displace live sessions
- Replay attacks: prevented by fresh 32-byte nonce per connection attempt
- Privacy: contactId is already public — challenge does not reveal new information

### IPFS Archive Security

The archive system (`xchat-archive.js`) stores conversation history on IPFS:
- Each batch is AES-256-GCM encrypted with a conversation key derived as `HKDF(X25519-ECDH(mySignKey→X25519, theirSignKey→X25519), 'xchat-conv-v1')`
- Both parties independently derive the same key — no key exchange needed, no key material in the archive
- The IPFS node (`vault.x1.xyz`) receives only opaque ciphertext
- The on-chain CID anchor (`storeMessageCid`) commits to the latest batch CID, providing tamper-evidence and discoverability
- The `anchorPendingCids()` function at login handles force-quit scenarios, preventing CID orphaning

**IPFS security limitation:** The archive upload endpoint (`vault.x1.xyz`) does not authenticate callers. Anyone who guesses a CID can fetch the ciphertext (IPFS is public by design). The ciphertext is AES-256-GCM — infeasible to decrypt without the conversation key. The CID is published on-chain, so it is discoverable. The threat model accepts this: an attacker gets random-looking bytes.

### Link Preview Proxy Security

The `/api/og` and `/api/proxy` endpoints:
- Fetch external URLs server-side, preventing client IP leakage to third parties
- Strip tracking parameters (UTM, fbclid, gclid, msclkid) before fetching
- `isPrivateUrl()` blocks SSRF on all redirect hops (depth-limited to 5)
- YouTube uses oEmbed API (clean JSON) rather than HTML scraping to avoid entity-encoding attacks
- 1-hour cache header prevents re-fetch amplification
- All returned HTML is entity-decoded and re-escaped before embedding in page

---

## Comparison vs Prior Audits

| Audit | Date | Scope | Open Findings |
|---|---|---|---|
| SECURITY-AUDIT.md | 2026-03-07 | Server hardening | 0 (all fixed) |
| SECURITY-AUDIT-2026-03-08.md | 2026-03-08 | Stealth payments + receipts | 0 (approved) |
| **This audit** | **2026-03-11** | **Full codebase red team** | **0 (all fixed)** |

---

## What Remains Correct and Notable

1. **Cryptographic correctness** — ML-KEM-768, AES-256-GCM, HKDF, Ed25519, X25519: all correctly implemented via @noble/* libraries with no custom crypto.
2. **Key confinement** — Private keys exist only in sessionStorage (wiped on tab close). The raw wallet signature is never persisted. Session keys are the closest to root secrets that survive.
3. **Per-message forward secrecy** — Every message uses a fresh ML-KEM encapsulation. Compromising one session key reveals nothing about others.
4. **Stealth payments** — Sender → StealthAddress (Tx1) → Recipient (Tx2): two unlinked on-chain transactions. Recipient's real wallet never appears in Tx1. Confirmed sound in the 2026-03-08 audit, unchanged.
5. **No server-side plaintext** — Verified by code review: no message content, file content, or key material is logged, stored, or transmitted from server to any third party.
6. **contact key hash verification** — `loadPersistedContacts()` recomputes `SHA-256(mlKemPub || signPub)` and skips contacts where the hash doesn't match persisted `keyHash`. Prevents key substitution attacks on stored contacts.

---

## Recommendations for Future Hardening

1. **Remove `'unsafe-inline'` from CSP** — requires bundling JS or implementing nonce-based CSP. This is the highest-value remaining hardening.
2. **TURN server** — ~15% of WebRTC calls fail behind symmetric NAT. TURN adds a relay for media but the DTLS-SRTP encryption remains intact.
3. ~~**contactId WebSocket authentication**~~ — **RESOLVED 2026-03-11.** Ed25519 challenge-response now enforced on all contactId WebSocket connections (see above).
4. **ML-DSA signing (FIPS 204)** — Replace Ed25519 with ML-DSA-65 for fully post-quantum message authentication. Ed25519 is not quantum-resistant — Shor's algorithm breaks it. Currently Ed25519 is used only inside the AES-GCM ciphertext (an attacker must break AES-GCM first), but a future migration is advised.
5. **Memo length cap** — Payment memos are currently unbounded. Max 256 chars recommended.
6. **Eliminate contactId→wallet mapping on relay** — The relay holds a `contactId → wallet` internal map for delivery routing. Migrating WS connections fully to contactId-keyed delivery (without ever resolving to wallet) would close this residual link.

---

*Generated 2026-03-11 by Claude Sonnet 4.6. See also: SECURITY-AUDIT.md (2026-03-07), SECURITY-AUDIT-2026-03-08.md (2026-03-08).*
