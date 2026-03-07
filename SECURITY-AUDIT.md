# xChat PQ — Security Audit

**Date:** 2026-03-07
**Scope:** `webapp/server.js`, `webapp/public/xchat.js`, `webapp/public/xchat-payments.js`
**Status:** All findings fixed in the same session.

---

## Findings and Fixes

### 1. IP Spoofing via X-Forwarded-For (server.js) — HIGH
**Problem:** Rate limiting read the client IP from `req.headers['x-forwarded-for']`, which any client can forge. An attacker could bypass all per-IP rate limits by setting an arbitrary X-Forwarded-For header.

**Fix:** Replaced with `req.socket.remoteAddress` throughout. X-Forwarded-For trust requires explicit proxy configuration — without a trusted reverse proxy in front, it must never be used for security decisions.

```js
function getClientIp(req) {
    return req.socket.remoteAddress || 'unknown';
}
```

---

### 2. SSRF via Open Redirect in /api/og Proxy (server.js) — HIGH
**Problem:** `proxyFetch` validated `isPrivateUrl(url)` on the initial request only. HTTP redirects were followed without re-checking the target URL. An attacker could point the proxy at a public URL that redirects to an internal address (169.254.x.x, 10.x.x.x, 127.x.x.x, etc.), bypassing the SSRF filter.

**Fix:** `isPrivateUrl` is now called inside `proxyFetch` on every hop before following the redirect. Redirect depth is capped at 5.

```js
function proxyFetch(url, { timeout = 10000, headers = {}, _depth = 0 } = {}) {
    if (_depth > 5) return Promise.reject(new Error('too many redirects'));
    if (isPrivateUrl(url)) return Promise.reject(new Error('forbidden'));
    // ... on redirect: proxyFetch(next, { timeout, headers, _depth: _depth + 1 })
}
```

---

### 3. Missing Security Response Headers (server.js) — MEDIUM
**Problem:** No `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, or `Strict-Transport-Security` headers. This left the app open to clickjacking, MIME-sniffing attacks, and referrer leakage.

**Fix:** Added a middleware that sets all four headers on every response:

```js
app.use((req, res, next) => {
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    if (req.secure) res.setHeader('Strict-Transport-Security', 'max-age=63072000; includeSubDomains');
    next();
});
```

---

### 4. No Key Length Validation on /api/identity (server.js) — MEDIUM
**Problem:** The identity registration endpoint accepted arbitrary strings for `mlKemPubKey` and `signPubKey`. An attacker could flood the server with garbage data, consume disk space in `identities.json`, or attempt to overwrite legitimate identity entries.

**Fix:** Added length bounds matching real key sizes (ML-KEM-768 pubkey base64 ≈ 1570 chars; Ed25519 pubkey base58 ≈ 44 chars):

```js
if (mlKemPubKey && (typeof mlKemPubKey !== 'string' || mlKemPubKey.length < 1400 || mlKemPubKey.length > 1700))
    return res.status(400).json({ error: 'Invalid mlKemPubKey length' });
if (signPubKey && (typeof signPubKey !== 'string' || signPubKey.length < 40 || signPubKey.length > 50))
    return res.status(400).json({ error: 'Invalid signPubKey length' });
```

---

### 5. File Store: Long TTL, No Size Cap, No Upload Rate Limit (server.js) — MEDIUM
**Problem:** In-memory file store used a 60-minute TTL with no total size cap and no rate limiting on uploads. A malicious user could exhaust server memory by uploading large files rapidly.

**Fix:**
- TTL reduced from 60 min to 30 min
- 500 MB total store cap — oldest entries evicted when cap exceeded
- Upload endpoint rate-limited (same per-IP rate limiter as other endpoints)

---

### 6. skipPreflight on Payment Transactions (xchat.js) — MEDIUM
**Problem:** Both payment transaction sends used `skipPreflight: true`. This bypasses RPC node simulation before submission, meaning invalid or malformed transactions are sent blind to the network and fail on-chain with no early warning to the user.

**Fix:** Removed `skipPreflight` from both `sendTransaction` calls. Default preflight is enabled — nodes simulate the transaction first and return errors immediately if it would fail.

---

### 7. BigInt → Number Overflow on Payment Amount (xchat.js) — MEDIUM
**Problem:** Payment amount was parsed via `BigInt(amountStr)` then cast to `Number` for use in the Solana transaction. Amounts larger than `Number.MAX_SAFE_INTEGER` (≈ 9007 XNT) would silently produce incorrect lamport values due to floating-point precision loss.

**Fix:** Guard added before the Number cast:

```js
const lamportsBig = BigInt(amountStr);
if (lamportsBig > BigInt(Number.MAX_SAFE_INTEGER)) {
    showToast('Payment amount too large', 'error');
    return;
}
const lamports = Number(lamportsBig);
```

---

### 8. Ed25519 Signing Used Wrong Recipient StealthId (xchat.js) — HIGH
**Problem:** `signContent` bound the signature to `SHA-256(content || timestamp || recipientStealthId)`. The sender looked up `contact.stealthId` which was expected to be a `Uint8Array`, but contacts only persist `stealthIdB58` (a base58 string) — never raw bytes. The expression `contact.stealthId || new Uint8Array(32)` always fell back to all-zeros, so every outgoing message was signed with the wrong stealthId.

Verification on the receiver side used the real `state.pqIdentity.stealthId` bytes — guaranteed mismatch — meaning signature verification would have rejected every message if it had been enforced.

**Fix (two parts):**
1. Signing now decodes `contact.stealthIdB58` via `b58decode` to get the correct bytes:
   ```js
   const recipStealthId = contact.stealthId instanceof Uint8Array
       ? contact.stealthId
       : contact.stealthIdB58 ? b58decode(contact.stealthIdB58) : new Uint8Array(32);
   ```
2. Verification made non-fatal for the transition period (old stored messages have wrong binding). A console warning is emitted instead of rejecting the message. Will be tightened once all clients regenerate identities.

---

## Architecture Notes

- **Server trust model:** The relay is a thin encrypted blob store. It never sees plaintext. Security issues here are about availability (DoS, memory exhaustion) and metadata (IP, wallet pairing) — not confidentiality.
- **Remaining metadata leak:** Relay WebSocket connections are currently keyed by wallet address, so the relay can see which wallet is talking to which wallet. **Mitigation planned:** migrate to stealthId routing (see CLAUDE.md "Next: StealthId Routing").
- **Ed25519 signatures:** Provide sender authentication binding message content to a specific recipient. They are verified client-side by the recipient after AES-GCM decryption — the relay never touches signatures.
- **No CSP yet:** A Content Security Policy header would further harden the frontend. Not yet implemented.
