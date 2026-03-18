# X1 Sovereign Stack — Full Implementation Plan

> **Principles: privacy-first, quantum-resistant, self-custody, zero server trust, decentralized.**
> Every design decision below is evaluated against these five properties.

---

## What We Are Building

A four-layer sovereign internet stack, all anchored on the X1 blockchain:

| Layer | Analogue | What it replaces |
|---|---|---|
| **xChat Federation Protocol (xCFP)** | SMTP | Email servers |
| **X1 Name Service (X1NS)** | DNS + HTTPS | Domain registrars + certificate authorities |
| **IPFS Web Hosting** | HTTP servers | Web hosts, CDNs |
| **X1 Wallet Browser Resolver** | Browser DNS | OS resolver + browser TLS stack |

Taken together: a user with the X1 wallet extension can type `vero.x1` in Chrome, load a website
stored on IPFS with content signed by the owner's wallet, send an encrypted message to any
`contactId@relay.vero.x1` address, and pay in XNT — all without any centralized party being
able to censor, surveil, or impersonate.

---

## Layer 1 — xChat Federation Protocol (xCFP)

### Concept

xCFP is to wallet messaging what SMTP is to email. Each relay is an independent server that
can send and receive messages on behalf of its users. Relays discover each other via on-chain
PDA records. No relay can read messages. No relay is trusted.

### 1.1 Address Format

```
contactId@relay.vero.x1
```

- `contactId` — 32-byte HKDF-derived identity (base58, no wallet link)
- `relay.vero.x1` — X1 Name Service relay record

Bare `contactId` without a relay suffix → home relay is looked up on-chain from the identity PDA.

### 1.2 Relay Identity & On-Chain Registration

Each relay registers itself on-chain. New Solana program instruction: `register_relay`.

**PDA seeds:** `["xchat-relay-v1", sha256(relay_domain)]`

**On-chain account layout:**
```
[8  bytes] discriminator
[32 bytes] owner_wallet         — deployer wallet (fee payer, update authority)
[32 bytes] relay_ed25519_pubkey — relay's own Ed25519 signing key (NOT a user key)
[4+N bytes] relay_url           — https://relay.example.com  (max 128 bytes)
[4+N bytes] relay_domain        — relay.example.com          (max 64 bytes)
[8  bytes] registered_at        — unix timestamp (i64 LE)
[8  bytes] updated_at
[1  byte]  version              — protocol version byte (currently 1)
```

**Privacy:** relay_ed25519_pubkey is relay-specific, not linked to any user identity.
**Quantum note:** relay-to-relay auth uses Ed25519 today. Migration path to ML-DSA
(CRYSTALS-Dilithium) when noble-post-quantum stabilizes the signing variant.

### 1.3 Relay-to-Relay Message Forwarding

**Scenario:** Alice (on relay-A) sends to Bob (contactId@relay-B).

**Flow:**

```
Alice client
  └─ POST /api/relay on relay-A  { to: contactId, blob: <encrypted> }
      └─ relay-A: contactId not in local wsClientsByContact
          └─ lookup contactId PDA → get home relay URL
              └─ if homeRelay != self:
                  └─ POST homeRelay/api/relay/inbound  (relay-to-relay)
                      - mutual Ed25519 auth (challenge-response, same pattern as WS)
                      - message forwarded as-is (relay-A cannot decrypt it)
                      └─ relay-B delivers to Bob or queues
```

**New server endpoint:** `POST /api/relay/inbound`

Request body:
```json
{
  "from_relay": "relay.vero.x1",
  "to": "<contactId base58>",
  "blob": "<base64 encrypted message>",
  "hop": 1,
  "relay_sig": "<Ed25519 sig over sha256(from_relay||to||blob||hop) base64>"
}
```

**Validation on receiving relay:**
1. Verify `from_relay` is registered on-chain → get its `relay_ed25519_pubkey`
2. Verify `relay_sig` with that pubkey over `sha256(from_relay||to||blob||hop)`
3. Reject if `hop >= 3` (loop prevention)
4. Reject if blob > 64KB (storage exhaustion prevention)
5. SSRF guard: `from_relay` URL must pass `isPrivateUrl()` check before any outbound request
6. Rate limit: max 100 inbound messages/minute per source relay

**Relay-to-relay mutual auth (before forwarding):**

Relay-A wants to send to relay-B:
1. Relay-A: GET `relay-B/api/relay/challenge` → `{ nonce: <32 bytes base64> }`
2. Relay-A: POST `relay-B/api/relay/inbound` with `relay_sig` over `nonce||blob_hash`
3. Relay-B: verify sig against on-chain `relay_ed25519_pubkey` for `relay.vero.x1`

This prevents impersonation: a relay cannot claim to be another relay without its private key.

### 1.4 Home Relay Discovery

When a user registers their identity (`POST /api/identity`), they optionally include their
relay's domain. This gets written into their identity PDA alongside the key_hash.

**Updated identity PDA layout** (new `register_identity_v3` instruction):
```
[8  bytes] discriminator
[32 bytes] contact_id
[32 bytes] key_hash              — SHA-256(ml_kem_pubkey || sign_pubkey)
[4+N bytes] home_relay_domain    — optional, max 64 bytes
```

**Lookup flow for `contactId` without known relay:**
1. Derive identity PDA: seeds `["xchat-id-v2", contactId]`
2. Read `home_relay_domain` field
3. Derive relay PDA: seeds `["xchat-relay-v1", sha256(home_relay_domain)]`
4. Read `relay_url`
5. Forward message to that URL

**Privacy:** home relay domain is public on-chain. Users who want relay unlinkability
can use a shared public relay (no home_relay_domain in their PDA).

### 1.5 New server.js functions

```js
// server.js additions

const RELAY_PRIVATE_KEY_FILE = '../data/relay-identity.json';
// { privateKey: <base64 32 bytes>, publicKey: <base64 32 bytes>, domain: "relay.example.com" }

async function loadOrCreateRelayIdentity() { ... }
// Creates relay keypair on first run, saves to file, logs pubkey for on-chain registration

async function relayChallenge(targetRelayUrl) { ... }
// GET targetRelayUrl/api/relay/challenge → nonce

async function forwardToRemoteRelay(targetRelayUrl, payload) {
  // 1. Get challenge nonce
  // 2. Sign nonce||sha256(blob) with relay private key
  // 3. POST /api/relay/inbound with relay_sig
  // 4. SSRF check targetRelayUrl before fetch
  // 5. Retry once on 5xx; fail hard on 4xx
}

// New endpoints:
// GET  /api/relay/challenge  → { nonce: <base64> }   (no auth, challenge generation)
// POST /api/relay/inbound    → receive from another relay (with relay_sig verification)
// GET  /api/relay/info       → { domain, pubkey, version }  (relay identity card)
```

---

## Layer 2 — X1 Name Service (X1NS) Integration

### 2.1 What X1NS Provides

X1NS already exists as a service for human-readable names (e.g., `vero.x1`).
We need to extend the PDA records it manages to include xchat routing data.

**Proposed X1NS PDA extension record** (separate from xchat relay PDA above):

```
seeds: ["x1ns-xchat-v1", sha256(domain_name)]
data:
  [32 bytes] owner_wallet
  [4+N bytes] xchat_relay_domain   — e.g. "relay.vero.x1"
  [4+N bytes] content_cid          — IPFS CIDv1 of website root (max 64 bytes)
  [32 bytes]  content_sig_pubkey   — Ed25519 pubkey that signed the content manifest
  [8  bytes]  updated_at
```

This record links a human name to both a relay (for messaging) and a website (for browsing).

### 2.2 xchat-pq-chain.js additions

```js
// New functions in xchat-pq-chain.js

export async function resolveX1Name(domain) {
  // Derive PDA seeds: ["x1ns-xchat-v1", sha256(domain)]
  // Read: xchat_relay_domain, content_cid, content_sig_pubkey, updated_at
  // Returns: { relayDomain, contentCid, sigPubkey, updatedAt } or null
}

export async function registerRelayOnChain(relayDomain, relayEd25519Pubkey, wallet) {
  // Build register_relay instruction
  // PDA seeds: ["xchat-relay-v1", sha256(relayDomain)]
  // Signer: wallet (owner)
  // Returns tx signature
}

export async function updateX1NsRecord(domain, relayDomain, contentCid, contentSigPubkey, wallet) {
  // Build update x1ns-xchat record instruction
  // Owner wallet must sign
}

export async function lookupRelayByDomain(relayDomain) {
  // Derive relay PDA → read relay_url + relay_ed25519_pubkey
  // Returns: { relayUrl, relayPubkey } or null
}
```

### 2.3 Contact Address Resolution

`startNewChat` in xchat.js currently accepts contactId or JSON bundle.
After this change it will also accept `contactId@relay.vero.x1` format:

```js
async function resolveContactAddress(input) {
  // 1. If input matches base58 contactId only → existing flow
  // 2. If input matches JSON bundle → existing flow
  // 3. If input matches "name@relay.vero.x1":
  //    a. Resolve relay.vero.x1 → relay_url via lookupRelayByDomain()
  //    b. GET relay_url/api/identity/contact/<contactId> → keys
  //    c. Store contact with relay_url for routing
  // 4. If input matches "vero.x1" (no contactId prefix):
  //    a. resolveX1Name("vero.x1") → xchat_relay_domain
  //    b. Present relay's public directory (if relay exposes one)
}
```

---

## Layer 3 — IPFS Decentralized Web Hosting

### 3.1 Website Bundle Format

A website hosted on x1:// is a directory uploaded to IPFS. Root must contain:

```
/
├── index.html          — entry point
├── manifest.json       — content manifest + owner signature
└── assets/             — any files
```

**manifest.json format:**
```json
{
  "version": 1,
  "domain": "vero.x1",
  "owner_wallet": "<base58>",
  "owner_contact_id": "<base58>",
  "files": {
    "index.html": "<sha256 hex>",
    "assets/style.css": "<sha256 hex>"
  },
  "created_at": 1742000000,
  "sig_pubkey": "<base64 Ed25519 pubkey>",
  "sig": "<base64 Ed25519 sig over sha256(canonical_manifest_without_sig)>"
}
```

**Canonical manifest** = JSON.stringify with keys sorted, `sig` field omitted, then SHA-256.
Signature prevents content tampering at the IPFS layer.

**Quantum upgrade path:** When ML-DSA (Dilithium) is stable in `@noble/post-quantum`,
add `ml_dsa_sig` field alongside `sig`. The resolver verifies both; `sig` is kept for
backward compat during transition.

### 3.2 xchat-publish CLI Tool

New file: `tools/xchat-publish.js`

```
Usage:
  node tools/xchat-publish.js <site-dir> [--domain vero.x1] [--wallet <keypair.json>]

Actions:
  1. Read all files in <site-dir>
  2. Build manifest.json with SHA-256 hashes of each file
  3. Sign manifest with owner Ed25519 key (derived from wallet keypair)
  4. Upload directory to IPFS via vault.x1.xyz (same endpoint as xchat files)
  5. Print resulting CIDv1
  6. (optional) Submit on-chain updateX1NsRecord() tx to anchor the CID
```

**Privacy note:** The upload IP is visible to vault.x1.xyz. For operator privacy,
xchat-publish should support `--ipfs-gateway <url>` to route through a self-hosted
or Tor-proxied IPFS node.

### 3.3 Content Verification Pipeline

When the Chrome extension or any resolver fetches an x1:// website:

```
fetch CID from IPFS
  └─ read manifest.json
      └─ verify Ed25519 sig over canonical manifest
          └─ verify owner_wallet matches on-chain X1NS record
              └─ verify each file hash matches manifest
                  └─ render in sandboxed context
```

If any verification step fails: show warning page, do NOT render.

### 3.4 Encrypted Private Sites (optional)

Site owner can encrypt the entire bundle for a set of recipients:

```js
// Per-file encryption using xchat convKey derivation:
convKey = HKDF(X25519-ECDH(ownerSignKey→X25519, readerSignKey→X25519), 'x1-web-v1')
```

The manifest lists encrypted files with their IVs. Only whitelisted contactIds
(whose signPubKeys are listed in manifest.json) can derive the decryption key.
This enables private members-only websites with no password, no server — just keys.

---

## Layer 4 — X1 Wallet Chrome Extension as Resolver

### 4.1 Chrome Extension Architecture (Manifest V3)

```
x1-wallet-extension/
├── manifest.json          — MV3 manifest
├── service-worker.js      — background resolver (no DOM access)
├── resolver.js            — X1NS + IPFS resolution logic
├── renderer/
│   ├── render.html        — sandboxed rendering tab
│   └── render.js          — content pipeline: verify + inject HTML
├── content-script.js      — intercepts navigation in existing tabs
└── popup/                 — existing wallet UI (unchanged)
```

### 4.2 manifest.json (Manifest V3)

```json
{
  "manifest_version": 3,
  "name": "X1 Wallet",
  "permissions": [
    "webNavigation",
    "declarativeNetRequest",
    "storage",
    "tabs"
  ],
  "host_permissions": [
    "https://rpc.testnet.x1.xyz/*",
    "https://vault.x1.xyz/*"
  ],
  "background": {
    "service_worker": "service-worker.js",
    "type": "module"
  },
  "content_scripts": [{
    "matches": ["<all_urls>"],
    "js": ["content-script.js"],
    "run_at": "document_start"
  }],
  "declarative_net_request": {
    "rule_resources": [{
      "id": "x1_intercept",
      "enabled": true,
      "path": "rules.json"
    }]
  }
}
```

### 4.3 Navigation Interception

Two interception paths (belt-and-suspenders):

**Path A — declarativeNetRequest (preferred, fast):**
```json
// rules.json
[{
  "id": 1,
  "priority": 1,
  "action": {
    "type": "redirect",
    "redirect": {
      "extensionPath": "/renderer/render.html?domain=_DOMAIN_"
    }
  },
  "condition": {
    "regexFilter": "^https?://[a-zA-Z0-9-]+\\.x1/.*",
    "resourceTypes": ["main_frame"]
  }
}]
```

Note: `declarativeNetRequest` redirect to `extensionPath` with dynamic domain requires
service worker to dynamically register rules via `chrome.declarativeNetRequest.updateDynamicRules()`.

**Path B — webNavigation.onErrorOccurred (fallback for unregistered patterns):**
```js
// service-worker.js
chrome.webNavigation.onErrorOccurred.addListener((details) => {
  const url = new URL(details.url);
  if (url.hostname.endsWith('.x1') || details.url.startsWith('x1://')) {
    const encodedUrl = encodeURIComponent(details.url);
    chrome.tabs.update(details.tabId, {
      url: chrome.runtime.getURL(`/renderer/render.html?url=${encodedUrl}`)
    });
  }
}, { url: [{ hostSuffix: '.x1' }] });
```

### 4.4 Resolver Logic (service-worker.js / resolver.js)

```js
// resolver.js

const RPC_URL = 'https://rpc.testnet.x1.xyz';
const IPFS_GATEWAY = 'https://vault.x1.xyz/ipfs/api/v0/cat?arg=';
const X1NS_PROGRAM = '<X1NS_PROGRAM_ID>';   // existing X1NS program

export async function resolveX1Domain(domain) {
  // 1. Derive PDA: seeds ["x1ns-xchat-v1", sha256(domain)]
  const pda = await deriveX1NsPda(domain);

  // 2. Read account via JSON-RPC getAccountInfo
  const account = await rpcGetAccount(pda);
  if (!account) throw new Error(`Domain ${domain} not registered on X1`);

  // 3. Parse account data
  const { contentCid, xchatRelayDomain, sigPubkey, updatedAt } = parseX1NsRecord(account.data);

  return { contentCid, xchatRelayDomain, sigPubkey, updatedAt };
}

export async function fetchAndVerifyWebsite(contentCid, sigPubkey, domain) {
  // 1. Fetch manifest.json from IPFS
  const manifestRaw = await ipfsFetch(`${contentCid}/manifest.json`);
  const manifest = JSON.parse(manifestRaw);

  // 2. Verify domain matches
  if (manifest.domain !== domain) throw new Error('Domain mismatch in manifest');

  // 3. Verify sig_pubkey matches on-chain record
  if (manifest.sig_pubkey !== sigPubkey) throw new Error('Pubkey mismatch');

  // 4. Verify Ed25519 signature over canonical manifest
  const canonical = canonicalize(manifest);
  const valid = await verifyEd25519(sigPubkey, canonical, manifest.sig);
  if (!valid) throw new Error('Manifest signature invalid');

  // 5. Fetch index.html, verify SHA-256 against manifest
  const indexHtml = await ipfsFetch(`${contentCid}/index.html`);
  const expectedHash = manifest.files['index.html'];
  const actualHash = await sha256hex(indexHtml);
  if (actualHash !== expectedHash) throw new Error('Content hash mismatch');

  return { manifest, indexHtml };
}

async function ipfsFetch(path) {
  // POST to vault.x1.xyz/ipfs/api/v0/cat?arg=<path>
  // Returns ArrayBuffer
}
```

### 4.5 Sandboxed Rendering (render.html / render.js)

The resolved website renders in a sandboxed iframe with strict CSP.
The outer page (render.html) is the extension page — it has no access to wallet keys.
The iframe content is the resolved website — it has no access to extension APIs.

```html
<!-- renderer/render.html -->
<!DOCTYPE html>
<html>
<head>
  <meta http-equiv="Content-Security-Policy"
        content="default-src 'self'; script-src 'self'; frame-src 'none';">
  <title>X1 Web</title>
</head>
<body>
  <div id="x1-chrome">
    <!-- Address bar showing vero.x1 with verified ✓ badge -->
    <div id="x1-address-bar">
      <span id="x1-verified-badge">✓</span>
      <span id="x1-domain"></span>
      <span id="x1-updated-at"></span>
    </div>
    <div id="x1-error" style="display:none"></div>
  </div>

  <!-- The resolved website in a sandbox -->
  <iframe id="x1-frame"
    sandbox="allow-scripts allow-same-origin allow-forms"
    referrerpolicy="no-referrer"
    style="width:100%;height:calc(100vh - 40px);border:none;">
  </iframe>

  <script src="render.js"></script>
</body>
</html>
```

```js
// renderer/render.js

const params = new URLSearchParams(location.search);
const rawUrl = params.get('url') || '';
const domain = extractX1Domain(rawUrl);

(async () => {
  try {
    const { contentCid, sigPubkey, updatedAt } = await resolveX1Domain(domain);
    const { indexHtml } = await fetchAndVerifyWebsite(contentCid, sigPubkey, domain);

    // Inject into sandboxed iframe via srcdoc (never document.write)
    // Rewrite relative URLs to IPFS paths
    const rewritten = rewriteRelativeUrls(indexHtml, contentCid);
    document.getElementById('x1-frame').srcdoc = rewritten;
    document.getElementById('x1-domain').textContent = domain;
    document.getElementById('x1-updated-at').textContent =
      new Date(updatedAt * 1000).toLocaleDateString();

  } catch (err) {
    document.getElementById('x1-error').textContent = err.message;
    document.getElementById('x1-error').style.display = 'block';
    document.getElementById('x1-verified-badge').textContent = '✗';
  }
})();
```

### 4.6 xchat:// Protocol Handler

The extension also registers `xchat://` for deep links into the messaging app:

```js
// service-worker.js
chrome.webNavigation.onBeforeNavigate.addListener((details) => {
  if (details.url.startsWith('xchat://')) {
    const contactId = details.url.replace('xchat://', '');
    // Open xchat tab and trigger startNewChat(contactId)
    chrome.tabs.create({ url: `https://193.34.212.186:9443/?open=${contactId}` });
    // Note: productionize by making xchat URL configurable in extension settings
  }
});
```

---

## Security Model — End to End

### Threat Model

| Threat | Mitigation |
|---|---|
| Relay reads messages | E2E encryption: relay only sees ciphertext |
| Relay impersonates sender | Ed25519 signature on every message |
| Relay-to-relay impersonation | On-chain pubkey + challenge-response |
| Relay forwarding loops | hop counter ≤ 3 |
| Relay SSRF via relay_url | `isPrivateUrl()` on all outbound relay URLs |
| Storage exhaustion via inbound | 64KB max blob, 100 msg/min rate limit per source relay |
| DNS poisoning (x1:// sites) | On-chain PDA is authoritative — no DNS involved |
| IPFS content tampering | Ed25519 manifest signature + per-file SHA-256 verification |
| Phishing via fake x1 site | On-chain ownership check: sig_pubkey must match PDA owner |
| Extension XSS from rendered site | Sandboxed iframe + strict CSP on render.html |
| Wallet key extraction from site | Iframe sandbox: no access to extension APIs or wallet |
| Chrome extension supply chain | MV3 service worker, no remote code execution (no eval) |
| Quantum adversary (future) | ML-KEM-768 for message encryption today; ML-DSA overlay planned |
| Relay key compromise | Relay key rotation: new on-chain `update_relay` instruction |
| Identity → wallet correlation | contactId derived via HKDF from signPrivKey; wallet never in messages |

### Quantum Resistance Roadmap

| Component | Today | Upgrade Path |
|---|---|---|
| Message encryption | ML-KEM-768 | Stays — already PQ |
| Message signing | Ed25519 | Add ML-DSA-65 dual-sig when noble-post-quantum exports it |
| Relay-to-relay auth | Ed25519 | Same ML-DSA upgrade path |
| Website manifest signing | Ed25519 | ML-DSA overlay field in manifest.json |
| TLS (relay HTTPS) | TLS 1.3 (OS) | TLS 1.3 + Kyber when Let's Encrypt + OpenSSL ship it (2026+) |
| On-chain transactions | Ed25519 (Solana) | Solana network upgrade — not in our control |

**Implementation rule:** never roll new crypto primitives. Use `@noble/post-quantum`,
`@noble/curves`, `@noble/ciphers`. When upgrading, always keep backward-compat read path.

---

## Privacy Model

### What Each Party Sees

| Party | Sees | Does NOT see |
|---|---|---|
| Home relay | contactId, blob size, timestamp, recipient contactId | Message content, wallet address (after full contactId delivery) |
| Remote relay (federated) | Same as above | Who the sender is (knows only the forwarding relay) |
| IPFS node (vault.x1.xyz) | CID requested, requester IP | What the CID contains (ciphertext only for private sites) |
| X1 RPC | PDA reads (contactId, domain), wallet address on tx | Keys, message content |
| Chrome extension | Everything — it decrypts and renders | Nothing is hidden from the local extension |
| On-chain public | contactId, key_hash, relay_domain (optional), content_cid | Keys, messages, wallet↔identity link |

### Remaining Metadata Leaks (known, documented)

1. **Relay traffic analysis**: timing + blob size correlates to message events.
   Mitigation: cover traffic (dummy messages) — not yet implemented.
2. **IPFS fetch IP**: fetching `vero.x1` reveals IP to IPFS gateway.
   Mitigation: extension settings to route IPFS fetches through Tor or self-hosted node.
3. **RPC IP**: on-chain lookups reveal IP to RPC node.
   Mitigation: support local validator or Tor-proxied RPC in extension settings.

---

## Implementation Phases

### Phase 0 — Groundwork (server.js + xchat-pq-chain.js, no on-chain changes)
*Can be done now on existing infrastructure.*

- [ ] `loadOrCreateRelayIdentity()` in server.js — generate relay keypair, persist
- [ ] `GET /api/relay/info` — exposes relay pubkey + domain (used by peer relays for verification)
- [ ] `GET /api/relay/challenge` — nonce generation for relay-to-relay auth
- [ ] `POST /api/relay/inbound` — receive from remote relay with relay_sig verification
- [ ] `isPrivateUrl()` guard applied to all outbound relay forward URLs
- [ ] `forwardToRemoteRelay()` stub — reads relay_url from identity PDA; no-op if unreachable
- [ ] Relay domain configurable via env: `RELAY_DOMAIN=relay.vero.x1`

### Phase 1 — On-Chain Programs
*Requires Solana program development (Anchor or raw).*

- [ ] `register_relay` instruction — new program or extend existing xchat_pq_v2
- [ ] `update_relay` instruction — relay key rotation
- [ ] `xchat-id-v3` identity PDA with optional `home_relay_domain` field
- [ ] `x1ns-xchat-v1` PDA — link domain to relay + content_cid + sig_pubkey

### Phase 2 — Client-Side Resolution (xchat-pq-chain.js)
*Pure JS, no backend changes.*

- [ ] `resolveX1Name(domain)` — read x1ns-xchat PDA
- [ ] `lookupRelayByDomain(domain)` — read xchat-relay PDA
- [ ] `registerRelayOnChain(domain, pubkey, wallet)` — relay admin tool
- [ ] `updateX1NsRecord(domain, relayDomain, cid, sigPubkey, wallet)` — site publishing
- [ ] `resolveContactAddress(input)` in xchat.js — handle `id@relay.vero.x1` format

### Phase 3 — xchat-publish CLI Tool
*New file: tools/xchat-publish.js*

- [ ] Directory scanner + SHA-256 hasher
- [ ] manifest.json builder + Ed25519 signer
- [ ] IPFS upload via vault.x1.xyz (same API as xchat file uploads)
- [ ] On-chain anchor via `updateX1NsRecord()`
- [ ] `--dry-run` flag (preview CID without uploading)
- [ ] `--ipfs-gateway <url>` flag (privacy: route through self-hosted node)

### Phase 4 — Chrome Extension
*New repo: x1-wallet-extension (or extend existing X1 wallet).*

- [ ] Manifest V3 skeleton + service worker
- [ ] `resolver.js` — X1NS PDA reads + IPFS fetch + Ed25519 manifest verification
- [ ] `declarativeNetRequest` rules for `.x1` hostname pattern
- [ ] `webNavigation.onErrorOccurred` fallback handler
- [ ] `render.html` + `render.js` — sandboxed iframe + address bar UI
- [ ] `xchat://` protocol handler → open xchat with contact
- [ ] Extension settings page: custom RPC URL, custom IPFS gateway, Tor proxy
- [ ] `content-script.js` — linkify `vero.x1` style text in regular web pages

### Phase 5 — Federation Live
*Requires Phase 0 + Phase 1 + at least two relay operators.*

- [ ] Relay registry: maintain list of known relays (bootstrap list in xchat.js, on-chain authoritative)
- [ ] Test relay-to-relay message delivery end-to-end
- [ ] Cover traffic stub (optional, privacy improvement)
- [ ] Relay health monitoring: `GET /api/relay/info` → version + uptime + queue depth (no private data)

### Phase 6 — Multi-Hop Privacy Routing (Future)
*Onion-routing style. Only needed if relay-level traffic analysis becomes a threat model.*

Current federation uses 1-hop direct relay-to-relay forwarding. The hop field is signed to
prevent silent inflation, but a malicious relay can re-sign with hop=1, resetting the counter.
This is detectable (re-signing exposes the relay's registered keypair, creating an on-chain
attributable trail), and acceptable for flat federation where relays are known entities.

For stronger anonymity (sender relay ↔ recipient relay unlinkable), multi-hop routing needs:

- Hop count embedded **inside** each per-hop encrypted layer — no relay sees its position in the chain
- Onion-encrypted routing headers: sender wraps N layers, each relay unwraps one layer to find next hop
- Circuit IDs instead of contactIds in routing headers — contactId only appears in the innermost layer
- Post-quantum key encapsulation per hop: ML-KEM-768 per-hop shared secret for layer encryption

This is a significant protocol redesign and should only be undertaken if the threat model requires
it. Prerequisites: Phase 1 on-chain relay registry (need stable relay identity), Phase 5 live
federation with multiple relay operators, and a security audit of the onion design.

**Principle alignment:**
| Property | Status in Phase 5 | Status in Phase 6 |
|---|---|---|
| Privacy | Relay sees sender↔recipient relay pair | Neither relay sees full route |
| Quantum-resistance | ML-KEM-768 E2E (messages) | + ML-KEM-768 per-hop (routing headers) |
| Decentralization | Any relay can participate | Same, but routing is circuit-based |
| E2E encryption | Preserved — relay never sees plaintext | Preserved |
| Security | Relay re-signs to reset hop (detectable) | Cryptographically impossible to re-sign |

---

## Data Structures Summary

### New server.js env vars
```
RELAY_DOMAIN=relay.vero.x1        # this relay's human name
RELAY_PRIVATE_KEY=<base64>        # optional: override file-based key
MAX_INBOUND_HOP=3                 # loop prevention threshold
MAX_INBOUND_BLOB_BYTES=65536      # 64KB hard limit
INBOUND_RATE_LIMIT=100            # messages/minute per source relay
```

### New data files
```
data/relay-identity.json          # { privateKey, publicKey, domain }
data/queue.json                   # already implemented — persisted offline queue
data/identities.json              # already implemented — wallet → contactId + keys
```

### New on-chain programs / instructions
```
Program: xchat_pq_v3 (or extend v2)
  register_relay(relay_domain, relay_url, relay_ed25519_pubkey)
  update_relay(relay_domain, new_relay_url, new_relay_ed25519_pubkey)
  register_identity_v3(contact_id, key_hash, home_relay_domain?)
  update_x1ns_xchat(domain, xchat_relay_domain, content_cid, content_sig_pubkey)
```

---

## What This Becomes

When all four layers are live:

- **Users** share `contactId@vero.x1` as their address. Wallet never disclosed.
- **Anyone** can send a message to that address from any relay. Relays route it. End-to-end encrypted.
- **Websites** are published to IPFS, signed by the owner's wallet. No host needed.
- **Browsers** with the X1 wallet extension resolve `vero.x1` → IPFS content → verified render.
- **No company** can take down a website, censor a message, or surveil communications.
- **Quantum computers** cannot break the encryption (ML-KEM-768 today; ML-DSA overlay coming).

This is SMTP + HTTP + DNS + PKI replaced by a stack where every component is:
wallet-native, on-chain-anchored, end-to-end encrypted, and self-custodied.
