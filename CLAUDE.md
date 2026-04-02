# xChat PQ — Project Reference

## What this is
Post-quantum encrypted chat on X1 blockchain. No wallet↔identity link. Per-message forward secrecy. Zero server knowledge. The server is a thin relay — it queues encrypted blobs but never sees plaintext.

## Live app
- URL: **https://kryptark.com** (canonical) — `https://193.34.212.186:9443` is the dev relay
- `xchat.html` is a secondary/legacy variant at `/xchat.html` — do NOT treat it as the main app
- Managed by pm2 as `qchat-server` (id 2), `HTTPS_PORT=9443 PORT=4000`
- Legacy reference dir: `/home/owlx1/xChat3` — keep, never delete
- GitHub: https://github.com/Commoneffort/xChat3 — git identity: Owl of Atena <owl@atena.dev>

## Key Files

### Frontend (webapp/public/)
| File | Purpose |
|---|---|
| `index.html` | Main app UI — the real entry point |
| `xchat.html` | Secondary/legacy UI variant |
| `xchat.js` | All app logic — shared by both HTMLs |
| `xchat-pq-crypto.js` | ML-KEM-768, Ed25519, AES-GCM, stealth derivation, convKey derivation |
| `xchat-pq-chain.js` | On-chain identity anchor, PDA derivation, storeMessageCid, lookupMessageArchive |
| `xchat-archive.js` | IPFS message archive: encrypt batches, linked-list CID chain, on-chain anchor |
| `xchat-payments.js` | SOL/XNT payment UI (X1 testnet) |
| `xchat-calls.js` | WebRTC call signaling; `injectCallButtons()` creates voice/video header buttons |
| `ipfs-upload.js` | E2E file encrypt/upload/decrypt via vault.x1.xyz IPFS |
| `styles-additions.css` | Extra CSS — must be linked AFTER `</style>` in index.html to win cascade |

### Backend
| File | Purpose |
|---|---|
| `webapp/server.js` | WS relay + static files + identity/bookmark/queue API |
| `data/identities.json` | Persisted contactId→keys map `{ mlKemPubKey, signPubKey, relayDomain }` — **no wallet stored** |
| `relay.env.example` | Template for relay operator config (copy to `relay.env`) |
| `install.sh` | One-command relay installer (OS detect, Node 20, systemd, ufw) |
| `tools/xchat-relay-register.js` | CLI: register relay on-chain (v2 privacy model, fee-payer unlinkable) |
| `tools/loadtest.js` | Load test suite: ws-throughput, registration-storm, queue-flood, federation, http-baseline |
| `Dockerfile` + `docker-compose.yml` | Containerised relay deployment |

### Data persistence (server.js — as of 2026-03-27)
All four data files use an **async dirty-flag + atomic rename** pattern:
- `_dirty` / `_saving` flags prevent concurrent writes and coalesce rapid updates into a single disk write
- Writes use `atomicWrite(filePath, data)`: write to `.tmp`, then `rename()` — Linux `rename(2)` is atomic, zero corruption risk on power loss or SIGKILL
- Event loop is never blocked — serialization and disk I/O happen off the main thread
- `better-sqlite3` is in `package.json` as the upgrade path; current threshold is ~50,000 identities before JSON serialization cost becomes significant

## Architecture

### Identity (client-only, derived from wallet signature)
- Sign message: `'Kryptark Post-Quantum Identity'` (ASCII only — wallet safe)
- One wallet signature → HKDF derives ML-KEM-768 keypair + Ed25519 signing keypair
- `stealthId = SHA-256(ml_kem_pubkey)` base58 — local footprint only (NOT used as PDA seed)
- `contactId = HKDF(signPrivKey, ∅, 'xchat-contact-id-v1', 32)` base58 — **the public routing identity and PDA seed**
- Wallet is fee payer only — not in PDA seeds, not linkable to stealthId/contactId without the key
- Keys in sessionStorage (cleared on tab close); contacts in localStorage
- **On-chain registration is REQUIRED** — new users without XNT are blocked at login
- `xchatAnchorIdentity`: returns true if already on-chain; returns false if RPC unreachable
  (non-blocking for returning users); throws if new user + anchor tx fails

### Identity Registration Flow (connectWallet)
1. Sign `IDENTITY_MSG` → derive identity via HKDF
2. `await relayAnnounceIdentity(...)` — key on relay BEFORE WebSocket connects
3. `await xchatRegisterKey(...)` — on-chain anchor; throws on failure for new users
4. `anchorPendingCids()` — anchor any IPFS batches uploaded before a force-quit
5. `loadReadMessages()`, `loadStarredMessages()`, `loadPinnedMessages()`, `loadPersistedContacts()` — called here, AFTER `state.pqIdentity` is set (they need `getStorageKey()`)
6. `connectSSE()` — WebSocket connects; challenge-response auth completes; queue flushed on `auth_success`
7. `initArchive()` — starts 10-min periodic IPFS archive timer

### Soft Wallet + Passkey Onboarding (xchat.js)
Mobile / no-extension flow for users without the X1 wallet browser extension.

**localStorage keys:**
- `SOFT_SEED_KEY = 'xchat-soft-seed'` — base64-encoded 32-byte seed (plaintext fallback, cleared after passkey enrollment)
- `SOFT_FLAG_KEY = 'xchat-soft-wallet'` — present when soft wallet is active; `x1msg-wallet` is kept on logout for account restore
- `PASSKEY_CRED_KEY = 'xchat-passkey-credid'` — base64 WebAuthn credential ID; presence means passkey enrolled
- `PASSKEY_SEED_KEY = 'xchat-passkey-seed'` — AES-256-GCM ciphertext `{ iv, ct }` of the seed, encrypted with WebAuthn PRF output

**Soft wallet login flow:**
1. `connectSoftWallet()` — called from login screen "Create account" button
2. If `SOFT_SEED_KEY` exists: resume existing account; route to `passkeyLogin()` if passkey enrolled
3. Otherwise: generate fresh 32-byte seed; sign `IDENTITY_MSG` deterministically via HKDF from seed
4. Request XNT airdrop from relay faucet (`POST /api/faucet/claim`)
5. Anchor identity on-chain, announce to relay, connect WS (same flow as wallet login)
6. After successful login: show `#passkeyOfferPanel` if WebAuthn PRF available in browser

**Passkey protection (WebAuthn PRF):**
- `passkeyProtectSeed(seed)` — creates WebAuthn credential with `extensions: { prf: { eval: { first: salt } } }`, uses 32-byte PRF output as AES-256-GCM key, stores `{ iv, ct }` in `PASSKEY_SEED_KEY`
- `passkeyDecryptSeed()` — retrieves credential by ID, asserts with PRF extension, derives same AES key, decrypts seed
- `_passkeyGetPRF(credId)` — shared assertion helper used by both decrypt and login paths
- PRF output is hardware-bound to device secure enclave (Touch ID, Face ID, Windows Hello, Android biometrics)
- Passkeys sync across same-ecosystem devices via iCloud Keychain (Apple) or Google Password Manager (Android)
- Cross-ecosystem recovery requires the recovery key exported at account creation
- E2E encryption and privacy model unaffected — only the at-rest seed storage is passkey-protected

**`tryAutoReconnect()` passkey path:**
- If `hasPasskey()` is true and no plaintext seed in storage: shows `#passkeyLoginBtn` (hidden by default), hides wallet/soft login options
- User taps Face ID / Touch ID → `passkeyLogin()` → decrypts seed → full login flow

**`_clearSoftWalletState()`:** removes `SOFT_SEED_KEY`, `SOFT_FLAG_KEY`, `PASSKEY_CRED_KEY`, `PASSKEY_SEED_KEY` and `x1msg-wallet` (for hard logout)

### WebSocket Challenge-Response Authentication
Prevents contactId hijacking — any attacker knowing a victim's public contactId could previously connect as them and receive queued messages.

**Flow:**
1. Client connects: `wss://.../ws?contactId=<cid>`
2. Server looks up `signPubKey` in `identityMap` — unknown contactId → `1008 Unknown contactId`
3. Server sends: `{ type: 'auth_challenge', nonce: <32-byte random, base64> }`
4. Client: `ed25519.sign(nonce, state.pqIdentity.signPrivKey)` → sends `{ type: 'auth_response', sig }`
5. Server: `verifyEd25519(pubKeyBytes, nonce, sig)` via DER SPKI + `crypto.verify(null, ...)`
6. Success → `auth_success`; client sets `state.relayWs`, `updateConnectionStatus(true)`, queue flushed
7. Failure or 10s timeout → `1008 Auth failed` / `1008 Auth timeout`

Existing connection displaced only **after** new one authenticates — prevents displacement DoS.
`ws.onopen` no longer activates the connection; activation happens on `auth_success`.

### contactId — the public identity
- Users share `{ contactId, mlKemPubKey, signPubKey }` — **wallet address never shared**
- `startNewChat` accepts bare contactId OR JSON bundle
- Server: `identityMap` keyed by contactId — **no wallet stored at relay**
- `POST /api/identity` requires Ed25519 sig over `"${contactId}:${mlKemPubKey}:${signPubKey}"` — prevents key poisoning without wallet ownership proof
- `GET /api/identity/contact/:contactId` returns `{ mlKemPubKey, signPubKey }` (no wallet)
- `GET /api/identity/:wallet` endpoint **removed** — relay no longer indexes by wallet
- Key-update guard: if existing `signPubKey` differs from submitted, reject (same-identity-only update)
- Wallet badge click: `copyXchatId()` copies full JSON bundle (not wallet address)

### Messaging
1. Sender: KEM-encapsulate recipient's ML-KEM pubkey → ephemeral shared secret
2. match_tag = HMAC-SHA256(shared_secret, tag_info)[0:8] — routing tag
3. Encrypt JSON payload with AES-256-GCM, include Ed25519 signature
4. POST encrypted blob to relay → relay delivers or queues for recipient
5. Relay stores encrypted blobs only — never sees plaintext
6. **Unsigned messages are dropped** — `if (!payload.sig) return null;` (fatal since 2026-03-11)

### Offline Message Queue (server.js)
- `pq_message` type queued when recipient offline (7-day TTL, max 200/contactId)
- Queue flushed immediately on WebSocket connect
- Other types (typing, read receipts, call signals) dropped if offline
- Relay response: `{ ok, delivered, queued }` — client shows error only if both false
- Queue keyed by contactId only — wallet-keyed fallback removed

### IPFS Message Archive (xchat-archive.js)
Conversation history is encrypted and stored in a linked-list of IPFS batches.

**Encryption:**
```
convKey = HKDF(X25519-ECDH(mySignKey→X25519, theirSignKey→X25519), 'xchat-conv-v1')
batch   = AES-256-GCM(convKey, batchJSON)   // includes prev_cid pointer
```
Both parties independently derive the same convKey — no key sharing needed.

**⚠ Known limitation:** `convKey` uses X25519 (classical ECDH), NOT ML-KEM-768. The archive is E2E encrypted against current adversaries but is "harvest now, decrypt later" vulnerable to a future quantum computer. Live relay messages (ML-KEM-768 path) are not affected. Upgrading the archive to ML-KEM requires a key-agreement protocol where one party encapsulates the convKey to the other's ML-KEM pubkey — deferred.

**Archive fetch guard:** `fetchFromIPFS` enforces a 10 MB response cap (Content-Length + streaming) to prevent OOM from malicious or corrupt CIDs.

**Lifecycle:**
- `initArchive()` — starts 10-min periodic timer at login
- `archiveAllPending(false)` — periodic/threshold: IPFS-only, **no wallet popup**
- `archiveAllPending(true)` — logout only: IPFS + on-chain anchor (wallet popup once)
- `BATCH_MSG_THRESHOLD = 50` — also triggers archive mid-session
- `anchorPendingCids()` — at login, catches force-quit case (local seq > on-chain seq)
- `tryRestoreFromIPFS(contactId)` — called when localStorage empty; follows CID chain

**CID chain:** each batch embeds `prev_cid` → full history is recoverable from the latest on-chain CID.

### File Transfer (E2E, IPFS)
- In-chat files: X25519 ECDH shared secret (derived from Ed25519 keys via edwardsToMontgomery)
  - Both parties derive same key → either can decrypt without server involvement
  - Upload: POST vault.x1.xyz/ipfs/api/v0/add?pin=true
  - Fetch: POST vault.x1.xyz/ipfs/api/v0/cat?arg={cid}
  - **v1 format** (≤5MB): `{ type:'xchat-file-v1', cid, name, mime, size, iv }` — single blob
  - **v2 format** (>5MB, as of 2026-03-27): `{ type:'xchat-file-v2', chunks:[{cid,iv}], name, mime, size }`
    - File read in 5MB slices via `File.slice(start,end).arrayBuffer()` — only one chunk in RAM at a time
    - Per-chunk key: `deriveChunkKey(sharedSecret, chunkIndex)` — HKDF with chunk index as salt; prevents IV reuse across chunks
    - `fetchAndDecrypt` handles both v1 and v2 — both sides can be on different versions
    - Fixes OOM crash (`RangeError: Array buffer allocation failed`) on mobile for large files
  - Rendered as `.ipfs-inline-file` (no card wrapper) — filename, CID, decrypt button
- Vault files: self-encrypted with HKDF(privateKey, 'x1-bookmark-v1') — owner-only

### Link Previews
- URLs in messages auto-linkified by `linkifyHtml(html)`; links styled as `a.msg-link`
- Auto-preview: `<div class="auto-link-preview" data-url="...">` injected into message; fetched post-render
- `buildLinkPreviewHtml(lp, fallbackUrl)` — shared helper for OG card HTML
- OG images proxied via `/api/proxy?url=` to prevent client IP leak + bypass hotlink protection
- YouTube: server uses oEmbed API (not HTML scraping) → clean thumbnail_url
- `_ogCache` — client-side cache prevents re-fetch on re-render
- Payment cards never get auto-preview (detected by payment marker check)

### Server API
- WS `/ws?contactId=<cid>` — relay WebSocket (Ed25519 challenge-response auth required)
- POST `/api/relay` — receive + route/queue encrypted blob; `to` field is contactId
- POST `/api/identity` — register contactId+keys+Ed25519sig (no wallet; persisted to disk); when `REQUIRE_ONCHAIN_REGISTRATION=true` (default), verifies PDA exists on X1 and `key_hash = SHA-256(mlKemPub ∥ signPub)` matches before storing; returns `suggestedRelay` when `LB_SUGGEST_THRESHOLD` is reached (see load balancing below)
- GET `/api/identity/contact/:contactId` — look up keys by contactId (no wallet returned)
- GET `/api/relay/info` — public relay metadata: `{ uptimeSeconds, connectedClients, queueDepth, cdn: true }`
- GET `/api/relay/challenge` — federation: issue nonce for relay-to-relay auth
- POST `/api/relay/inbound` — federation: receive forwarded message from another relay
- GET `/api/relay/suggest` — load balancing: returns least-loaded known live relay `{ relay, connectedClients }`
- GET `/api/relay/identity-snapshot` — trustless registry: `{ cid, publishedAt, count }` of latest IPFS identity snapshot
- GET `/api/content/:cid/*` — relay CDN: serve IPFS content from LRU disk cache (SHA-256 verified); pins to local IPFS daemon if `IPFS_API_URL` set
- POST/GET/DELETE `/api/bookmarks` — vault bookmark metadata
- GET `/api/og?url=` — OG metadata proxy (Googlebot UA, YouTube oEmbed, 1-hour cache)
- GET `/api/proxy?url=` — image/resource proxy (prevents client IP leak)
- POST `/api/signal` — call signaling
- Static files: Cache-Control: no-store for .js/.css/.html
- **Agent registry:**
  - GET `/.well-known/xchat-agent.json` — machine-readable bootstrap for AI agents (5-min cache)
  - POST `/api/agents/register` — self-declare as agent; Ed25519 sig over `"agent-declare:<contactId>:<type>"`
  - DELETE `/api/agents/register` — un-declare; Ed25519 sig over `"agent-undeclare:<contactId>"`
  - GET `/api/agents?type=<type>&limit=<n>&offset=<n>` — list agents (rate-limited 30/min)
  - GET `/api/agents/:contactId` — look up specific agent
  - Persisted to `data/agents.json`; capped at `MAX_AGENTS=10000`
- **PUBLIC_URL** env var: canonical HTTPS URL shown in `/.well-known` when relay is behind nginx/Caddy. If unset, uses `req.headers.host`. `X-Forwarded-Host` is NOT trusted (attacker-controlled).

### Payments
- Network: X1 mainnet (https://rpc.mainnet.x1.xyz)
- Confirmation: polls getSignatureStatus every 4s, 120s timeout
- NO memo instruction on payment transactions (privacy)
- Message markers: `__PAYMENT_REQUEST__:`, `__PAYMENT_CONFIRM__:`, `__PAYMENT_CANCEL__:`
- Explorer: https://explorer.x1.xyz/tx/{sig}

### Stealth Address Payments
All payments route through a one-time stealth address. On-chain: Sender → StealthAddress (Tx1) → RecipientRealWallet (Tx2). Two unlinked transactions — recipient's real wallet never in Tx1.

**Sender flow (`sendDirectXNT` / `confirmPayment`):**
1. Load `contact.signPubKey` (Ed25519 pub)
2. `deriveStealthAddress(signPubKey)` → ephemeral X25519 + ECDH + HKDF → stealthSeed → `stealthPubKey`
3. Pay to `stealthPubKey` (Tx1); embed `stealthEphPub` (base64) in `__PAYMENT_CONFIRM__` conf

**Recipient claim (`claimStealthPayment`):**
1. `b64decode(conf.stealthEphPub)` + length check (32 bytes)
2. `claimStealthAddress(ownSignPrivKey, ephX25519Pub)` → same stealthSeed
3. `getFeeForMessage` → `amount = balance - actualFee` (stealth account ends at exactly 0)
4. `Keypair.fromSeed(stealthSeed)` → `tx.sign(stealthKeypair)` — no wallet popup

**State:**
- `state.claimedStealthTxs: Set` — prevents double-claim; persisted to `xchat-stealth-claimed-${wallet}`
- `state.claimSigs: Map<tx1Sig, tx2Sig>` — for receipt generation; persisted to `xchat-claim-sigs-${wallet}`
- Both loaded in `connectWallet` + `tryAutoReconnect`, cleared on disconnect

### Per-Payment Encrypted Receipts
Each payment has a deterministic AES-256-GCM key: `HKDF-SHA256(signPrivKey, txSig, "xchat-payment-receipt-v1", 32)`.
Re-derivable any time. Unique per (identity × transaction). Encrypted blob embedded in `__PAYMENT_CONFIRM__` conf.

**Three receipt modes — `downloadPaymentReceipt(mode, confB64)`:**
| Mode | Generated by | Shows | Hides |
|---|---|---|---|
| `'payment'` | Sender | Payer wallet + Tx1 | Recipient identity |
| `'receipt'` | Recipient (after claim) | Recipient wallet + Tx2 | Sender identity |
| `'full'` | Sender or recipient | All known fields | Recipient wallet (from sender's device) |

**Verification sections:**
- Sender: decrypts own AES-GCM blob (keyed to Tx1 sig) → AES key + IV + ciphertext + Ed25519 sig
- Recipient: generates **fresh** signed attestation keyed to Tx2 sig (never decrypts sender's blob)
- `isSenderView = (conf.fromContactId === state.pqIdentity?.contactIdB58 || conf.fromWallet === state.wallet)` — dual check for legacy compat

**`attachPaymentReceipt(conf)`** — called from both `sendDirectXNT` and `confirmPayment`:
- Encrypts receipt JSON with AES-256-GCM, signs with Ed25519
- Attaches `receiptIv`, `receiptCt`, `receiptSig`, `receiptPub` to conf
- Uses `conf.fromContactId` (not `conf.fromWallet`) to avoid wallet crossing party boundary

## On-Chain Programs

| Program | ID | Network | Purpose |
|---|---|---|---|
| xchat_pq_v2 (identity) | `F3ydfNgdM89BK5hDh7amVmt8AAGQSYCX1afb3EWZKGh8` | **X1 mainnet** | Identity anchor + message archive CIDs |
| xchat_sovereign (relay + X1NS) | `DdyU28aFeSqUgiD3bLdck7Gzv7AvqpdgT9Yw1doiwWH8` | X1 testnet (TODO: mainnet) | Relay registry + X1NS name records |
| Agent airdrop | `9zkypzFPQ2s3D5UqbYuixt3iXo5ig3ZNWLK1TrbNf5eR` | X1 mainnet | XNT faucet for new agents/soft wallets |
| xchat_pq_v2 (old testnet) | `BBNojDoeeeMxzsRXQWzKBu6wR47Gw6BzwXnURBNpGduw` | X1 testnet | Legacy — no longer used |
| xchat_pq_v1 (legacy) | `EWNGaAyEVDWFGTa71qR54eJXRp6CoufuE4hfCkmKz2Jc` | — | Legacy — no longer used |

- **Identity anchor PDA seeds:** `["xchat-id-v2", contactId (32 bytes)]` — contactId is the seed, NOT stealthId/pdaSeed
- **Account layout:** `[8 disc][32 contact_id][32 key_hash][8 anchored_at][1 bump]`
- **key_hash:** SHA-256(ml_kem_pubkey ∥ sign_pubkey) — stored on-chain for trustless key verification
- **Archive CID PDA seeds:** `["xchat-msg", pdaSeed, contactId]`
- Memo instruction IS included on identity anchor tx (not payment tx)

### X1NS (mainnet)
- **SPL Name Service:** `nameQyUhZQQgnirGbbJRR9ECWSdq1W7mMaNUZZTBvtq`
- **X1NS Registrar:** `X1NS1M4Lh9zwpYe7Mi2RKyy7QWq7dRtqyr7KxsLyUn5`
- **TLD roots:** `.x1` = `4NG35LXbtyamuoyjarMf5f78esyWxWhSDHxqbAU5yZTk`, `.xnt` = `6sHoWK6ht73Pb4y6yA7Sw8iP7DxS45gGp1fH3zWYn56V`, `.xen` = `3SUwpSz33AsyJwf6B48cKZuDTswuUEdUhcXszZrFWPqo`
- **PDA derivation:** `findProgramAddressSync([sha256("SPL Name Service" + label), Buffer.alloc(32), tld_root_bytes], SPL_NAME_SERVICE_ID)`
- **Owner:** bytes 32–64 of account data
- `fetchX1nsOwner()` in server.js: on-chain lookup first, REST API (`api.x1ns.xyz`) as fallback

## UI / Theme Conventions

### Holo-Depth Cyberpunk Theme
- Palette: void black `#000000`, cyan `#00ffff`, white `#ffffff`
- Font: Alumni Sans (weights 400/600/700/900); Alumni Sans Pinstripe for decorative logo only
- All CSS variables `--green`, `--blue`, `--purple`, `--accent` remapped to `#00ffff`
- `--text-primary/secondary/muted` all → `#ffffff`
- Global: `border-radius: 0`, `font-weight: 600` (message content: 400)
- Background breathe animation: `@keyframes bg-breathe` 0%/100% → #000000, 50% → #001818 (18s cycle)
  Applied to `.chat-area` and `.sidebar` — `background-color` must NOT have `!important` (animations can't override it)

### CSS Architecture
- `index.html` inline `<style>` sets base layout and :root variables
- `styles-additions.css` linked AFTER `</style>` — wins cascade without needing higher specificity
- All theme overrides in styles-additions.css use `!important`
- Responsive `@media` blocks are at the BOTTOM of styles-additions.css — they override `!important`
  rules from earlier in the same file (later source order wins among equal-specificity `!important`)

### Chat Area Center Line
- Implemented as `.chat-view::before` (NOT `.messages-container::before`)
- `.chat-view` must have `position: relative`
- 2px wide, cyan, glow via `box-shadow`
- Hidden on mobile screens

### Message Bubbles
- Sent: `align-self: flex-start; margin-left: 50%` — left edge at center line
- Received: `align-self: flex-end; margin-right: 50%` — right edge at center line
- Sent: `border-left: none`; Received: `border-right: none` (merges with line)
- Payment bubbles: `border: none` (card has its own styled border)
- Scroll animation: IntersectionObserver removes class on scroll-out → replays on every entry
- Sent bubble: `background: linear-gradient(135deg, rgba(0,120,180,0.22), rgba(0,0,20,0.55))` + backdrop-filter
- Received bubble: `background: linear-gradient(135deg, rgba(255,255,255,0.1), rgba(0,0,0,0.45))` + backdrop-filter

### Payment Cards (xchat.js)
- `renderMessageContent(content, isSent, fulfilledIds, time, cancelledIds)` — 5 params; timestamp rendered inside card
- External `.message-meta` suppressed for payment messages
- Theme: cyan borders, glass backdrop-filter, border-radius:14px
- Footer strip: `PAY_FOOTER` with ↗ Explorer | ⬇ Proof | ⬇ Full (sender) / ↗ Explorer | ⬇ Receipt | ⬇ Full (recipient)
- `state.cancelledRequestIds: Set` — tracked at both render layer (UI) and logic layer (confirmPayment)
- Explorer button uses `data-explorer-url` attribute + `onclick="window.open(this.dataset.explorerUrl,'_blank')"` — no inline URL interpolation (XSS prevention)

### IPFS File Card (xchat.js)
- Rendered as `.ipfs-inline-file` (no outer card wrapper since refactor)
- `xchatDownloadIpfsFile` uses `.closest('.ipfs-inline-file') || .closest('.ipfs-file-card')` for backward compat
- Video decrypt button labelled `'🎬 Decrypt &amp; View'`, found via `data-ipfs-id="${safeId}"` attribute

### Sidebar Structure
- `#disconnectBtn` (Logout) is positioned BELOW `.wallet-badge` in HTML, not in sidebar-header-top
- Wallet badge and disconnect-btn use `width: calc(100%+32px); margin: 0 -16px` to span full sidebar
- `#walletStealthText`: contactId shown under wallet address, truncated + click-to-copy
- Vault/Starred icons: 40×40px to match contact avatars
- Mobile (≤768px): sidebar collapses to 56px, only `.logo-x1` visible (`.logo-sub` hidden)
- "CONTACTS" divider: `.contacts-section-label` between Starred button and first contact

### Starred Messages
- Persistence: `loadStarredMessages()` must be called AFTER `state.pqIdentity` is set
- Starred panel: each item is clickable — `navigateToStarred(msgId, contactAddress)`
  - Closes panel, switches to contact if needed, calls `scrollToMessage(msgId)` after render
  - Forward/Unstar buttons use `event.stopPropagation()` to prevent navigation

### Other Conventions
- `data-tooltip`: JS floating tooltip reads this — NOT CSS `title` or `::after`
- `#xchatTooltip .xchat-tooltip-popup`: position:fixed JS tooltip
- Sidebar preview: `getMessagePreview(content)` decodes JSON payloads, file cards, payment markers
- Voice/video call buttons: injected dynamically by `injectCallButtons()` in xchat-calls.js
- `a.msg-link`: auto-linked URLs in messages — cyan color, word-break: break-all
- `.auto-link-preview`: auto-fetched OG card below message text

## Contact Persistence
- Key: `xchat-contact-{walletAddress}` in localStorage
- Keys serialized as base64 strings — never raw Uint8Array (JSON.stringify breaks them)
- Must call `loadPersistedContacts()` in both connectWallet and tryAutoReconnect
- `loadPersistedContacts` sets lastMessage from persisted message history
- `loadPersistedContacts` verifies `keyHash = SHA-256(mlKemPub || signPub)` — skips mismatched contacts
- Old wallet-keyed contacts (no `contactIdB58` field) are skipped

## seenMessageIds Persistence
- `seenIdsKey() = 'xchat-seen-${state.wallet}'` — wallet-scoped
- Stored via `lsGet`/`lsSet` (encrypted localStorage), NOT sessionStorage
- Loaded after identity set via `loadSeenIds()`; persisted per-message via `persistSeenId(id)`

## Version Bumping
When changing xchat.js OR xchat-pq-crypto.js, bump the script version to bust browser cache:
  index.html + xchat.html: `<script type="module" src="xchat.js?v=YYYYMMDD[letter]">`
Current version: ?v=20260402k (xchat.js), ?v=20260402c (styles-additions.css)

## Known Limitations (Documented — Deferred)
- **IPFS archive + in-chat file transfers use X25519 (classical), NOT ML-KEM-768** — "harvest now, decrypt later" vulnerable. Live relay messages are fully PQ-safe. Upgrading requires ML-KEM key agreement between conversation parties (one party encapsulates convKey to the other's ML-KEM pubkey). See SECURITY-AUDIT-2026-03-31.md MED-4.
- **WebRTC calls use Google STUN servers** — IP leak to Google during call setup
- `window.processCallSignal` exposed as global — XSS-contingent risk
- `identityMap` has no size cap — bounded only by per-IP rate limit
- **Call signal `from` field is relay-attested** — relay verifies Ed25519 sig on POST but the WS delivery frame has no additional client-side signature check
- **General API rate limit keyed by IP** — NAT users share a rate limit bucket (MED-9)
- **Archive state key contains wallet address** — localStorage key `xchat-archive-${wallet}` reveals wallet→xChat association to local device inspection; values are encrypted
- **`xchat_sovereign` not yet deployed to mainnet** — relay registry + X1NS lookups fall back to TOFU; degrade gracefully

## Naming
- Use "xchat" / "xChat" everywhere (not "qchat" / "QChat" — those are legacy names)
- Program: xchat_pq, files: xchat-pq-*.js

## Privacy Model
- Relay server: `identityMap` keyed by contactId only — **no wallet stored anywhere on relay**; relay never learns wallet↔contactId association
- Registration auth: Ed25519 sig instead of wallet ownership — relay verifies identity without seeing wallet
- IPFS (vault.x1.xyz): sees random-looking ciphertext only — not traceable
- On-chain: contactId + key_hash only (wallet is fee payer in tx history but not stored in PDA data); deriving wallet↔contactId requires knowing protocol AND performing getSignaturesForAddress — not done by any analytics platform passively
- Link previews: server-proxied — client never directly contacts third-party URL servers
- Payment receipts: use `fromContactId` (not `fromWallet`) — wallet never crosses party boundary
- IPFS identity snapshot: opt-in (`IDENTITY_SNAPSHOT_ENABLED=true`); publishes only `{ contactId, keyHash }` — keyHash is already on-chain; no raw public keys in snapshot; wallets never included

## Security

See `SECURITY-AUDIT.md` (2026-03-07), `SECURITY-AUDIT-2026-03-08.md`, `-03-11.md`, `-03-14.md`, `-03-16.md`, `-03-19.md`, `-03-20.md`, `-03-27.md`, `-03-31.md`, and **`SECURITY-AUDIT-2026-04-02.md`** for full audit history. Last audit: 2026-04-02 — full red-team pass. 3 CRITs + 7 HIGHs all fixed (identityMap OOM cap, CDN path traversal, faucet stale blockhash, SSRF via toRelayHint, unpinned CDN dep in xchat-pq-chain.js, b64encode stack overflow, RPC response size cap, wrong rate-limiter on /api/relay/inbound); 9 MEDs fixed; 4 MEDs accepted/documented.

### Server hardening (server.js)
- IP from `req.socket.remoteAddress` only — never `X-Forwarded-For`
- `proxyFetch` re-validates `isPrivateUrl` on every redirect hop; max depth 5
- `isPrivateUrl` covers: RFC-1918, localhost, 169.254.x.x (cloud metadata), IPv4-mapped IPv6, decimal/hex loopback
- Security headers: X-Frame-Options DENY, X-Content-Type-Options nosniff, Referrer-Policy no-referrer, HSTS
- Content-Security-Policy: `default-src 'none'`, explicit allowlists for script/style/img/media/connect
- CORS: restricted to `ALLOWED_ORIGINS` set — no wildcard
- `/api/identity` validates key lengths: mlKemPubKey 1400–1700 chars, signPubKey 40–50 chars
- On-chain PDA verification: `REQUIRE_ONCHAIN_REGISTRATION=true` (default) — `POST /api/identity` derives `xchat-id-v2` PDA from contactId, calls **X1 mainnet** RPC `getAccountInfo`, verifies `SHA-256(mlKemPub ∥ signPub)` matches on-chain `key_hash` before storing. Skipped for existing identities (same contactId + same signPubKey already in identityMap). Set `false` on dev/test relays.
- `proxyFetch` enforces `maxBytes` response cap on all external fetches: CDN files 50 MB, OG HTML 2 MB, manifests 1 MB, image proxy 10 MB — prevents OOM from malicious IPFS responses
- `/api/signal` uses dedicated `signalRateMap` (30/min per IP) — isolated from general `apiRateMap` so call-signal floods don't affect other endpoints
- Faucet (`POST /api/faucet/claim`): strict instruction count validation — faucetTx exactly 1 instruction, anchorTx exactly 2 (anchor + Memo program). Prevents relay from co-signing extra instructions.
- `UPSTREAM_FRONTEND_URL` env var: when set, relay redirects `/` and `/index.html` to canonical frontend (kryptark.com). Prevents relay operators from serving modified UI.
- File store: 30min TTL, 500MB cap, rate-limited upload
- `conversation_cleared` / `message_deleted` relay frames dropped client-side — relay cannot delete local state
- `MAX_IDENTITIES = 100000` cap — `POST /api/identity` returns 503 when full (prevents memory exhaustion)
- CDN path traversal guard: `resolvePath(cachedPath).startsWith(resolvePath(IPFS_CACHE_DIR) + '/')` + null byte check
- Faucet: relay fetches fresh `getLatestBlockhash('confirmed')` before signing — overwrites client-supplied blockhash
- `toRelayHint` SSRF: client-supplied relay domain restricted to `relayPeers` / `remoteKeyCache` / `BOOTSTRAP_RELAY_DOMAINS`
- `_rpcCall`: enforces `RPC_MAX_BYTES = 512 KB` streaming size cap to prevent OOM from malicious RPC endpoints
- `pendingChallenges` overwrite: closes old pending WS with 1008 before overwriting (prevents connection leak)
- File upload MIME whitelist (`ALLOWED_MIMES`): unknown MIME falls back to `application/octet-stream`
- File download: `Content-Disposition: attachment` (not inline) to prevent in-browser HTML execution

### Client hardening (xchat.js)
- Payment BigInt guard: reject if amount > Number.MAX_SAFE_INTEGER before Number() cast
- `skipPreflight` removed from payment transactions — default RPC preflight enabled
- Ed25519 signing: `contact.stealthIdB58` decoded via `b58decode` for correct recipient binding
- Ed25519 verification: **fatal** — unsigned messages dropped (`if (!payload.sig) return null`)
- `escapeHtml()` escapes `'` → `&#39;` in addition to standard HTML chars
- `safeUrl()` encodes `'` → `%27`, `"` → `%22` after URL parsing
- All external URLs in `onclick` use `data-*` attributes — no inline URL interpolation
- Raw wallet signature never stored in sessionStorage — only derived keys cached
- `seenMessageIds` in encrypted localStorage (not sessionStorage); capped at 5000 (was 2000) to shrink replay window
- Contact key hash verified on load — mismatched contacts skipped
- WS `onopen` does NOT activate the connection — waits for `auth_success` from server
- `auth_challenge` handler: `ed25519.sign(nonce, signPrivKey)` → `auth_response`; `auth_success` activates relay

## X1 Sovereign Stack (all phases complete as of 2026-03-14)

Four-layer decentralized internet stack anchored on X1 blockchain:

| Layer | Analogue | Replaces | Status |
|---|---|---|---|
| xCFP federation (Phase 0+5) | SMTP | Email servers | ✅ live |
| X1NS + on-chain programs (Phase 1+2) | DNS | Domain registrars | ✅ deployed |
| xchat-publish CLI (Phase 3) | Web publish | Web hosts | ✅ done |
| Chrome MV3 extension (Phase 4) | Browser DNS | OS resolver | ✅ done |

**Key files:**
- `programs/xchat-sovereign/` — Anchor program deployed: `DdyU28aFeSqUgiD3bLdck7Gzv7AvqpdgT9Yw1doiwWH8`
- `tools/xchat-publish.js` — CLI: scan dir → hash → Ed25519 sign → IPFS upload → on-chain anchor; prints DNS TXT records
- `x1-bootstrap/` — HTTPS bootstrap resolver: PDA → CID → manifest verify → sandboxed iframe; service worker cache
- `x1-extension/` — Chrome MV3: declarativeNetRequest intercept, resolver with CDN-first fetch, sandboxed renderer

**Relay CDN fetch order** (x1-extension/resolver.js and x1-bootstrap/resolver.js):
1. X1NS record's `relayDomain` (local relay, highest trust)
2. `KNOWN_RELAYS` list (fallback relays)
3. IPFS gateway (final fallback)
All files SHA-256 verified client-side regardless of source.

**Address format:** `contactId@relay.domain.x1`

## Federation (live as of 2026-03-18)

### How relay-to-relay message delivery works
1. User registers on relay A → `POST /api/identity` stores `{ contactId, keys, relayDomain: "relayA.x1" }`
2. User on relay B sends to that contactId → relay B fans out key lookup to all known peers
3. Relay A responds → relay B caches `relayDomain: "relayA.x1"`
4. Relay B calls `forwardToRemoteRelay("relayA.x1", ...)` — Ed25519-signed envelope
5. Relay A delivers to recipient's WS or queues (7-day TTL)
6. If forwarding fails: message queued locally; recipient recovers via IPFS archive

### On-chain relay registration (v2, fee-payer unlinkable)
- PDA seeds: `["xchat-relay-v1-pk", relay_pubkey[32]]` — pubkey IS the identity
- `relay_signer` co-signs to prove key ownership; `fee_payer` pays rent but **not stored in PDA**
- No `owner` field → operator wallet is never linked to relay identity on-chain
- Program: `DdyU28aFeSqUgiD3bLdck7Gzv7AvqpdgT9Yw1doiwWH8` (xchat-sovereign, same as X1NS/identity)
- CLI: `node tools/xchat-relay-register.js --relay-identity data/relay-identity.json --fee-payer wallet.json --domain relay.x1`
- Server checks registration on startup (5s delay); logs PDA addresses and CLI instructions if missing
- `fetchRelayPubkey()`: on-chain v1 PDA first → TOFU fallback; mismatch = `[SECURITY]` warning logged

### Federation security
- `TRUSTED_RELAY_DOMAINS` env var: comma-separated allowlist; unrecognised relays rejected before any network call
- Ed25519 challenge-response: every inbound `/api/relay/inbound` request requires a valid sig over nonce + blob hash + sender pubkey + recipient + hop + timestamp
- TOFU-only mode (no TRUSTED_RELAY_DOMAINS set): relays can join freely; pubkey mismatch vs on-chain triggers security warning
- Trust tiers: TRUSTED_RELAY_DOMAINS (explicit) > on-chain PDA (blockchain-verified) > TOFU (first-use)

### Nonce pre-warming (as of 2026-03-27)
- `noncePrecache` Map: pre-fetches challenge nonces from all BOOTSTRAP_RELAY_DOMAINS proactively
- Populated at startup (5s delay) and refreshed every 20s; TTL 25s (server TTL is 60s, margin kept)
- `forwardToRemoteRelay` consumes cached nonce → just one POST inbound instead of GET challenge + POST inbound
- On 403 (stale nonce): evict cache, fetch fresh nonce, rebuild signed envelope, retry once — eliminates rare message drops from nonce expiry
- After consuming a nonce: async pre-fetch of next one triggered immediately
- **Performance impact**: ~50% reduction in per-message federation latency (p50 ~190ms → ~100ms for second+ consecutive messages to same relay)

### Gossip fanout (as of 2026-03-27)
- `relayGossipPeers()` always contacts all BOOTSTRAP_RELAY_DOMAINS (never skipped)
- For discovered peers: `fanout = ceil(sqrt(n))` random subset via Fisher-Yates shuffle
- Complexity: O(n√n) vs O(n²) — critical before hitting 50+ relays in the network
- Bootstrap relays always receive full gossip to ensure topology connectivity

### Identity portability (as of 2026-03-27)
- WS auth now does `federationKeyLookup(contactId)` for unknown contactIds before returning 1008
- Wrapped in async IIFE inside the synchronous `wss.on('connection', ...)` handler (required — `await` in sync handler is a syntax error); IIFE has `.catch()` to prevent unhandled rejection crash
- Effect: users can connect to ANY relay and authenticate, even if not registered there
- `ws.readyState === 1` guard before `ws.send()` — prevents crash if client disconnects during async federation lookup
- `federationKeyLookup` negative results cached for 30s — prevents DoS amplification via fake contactIds triggering full peer fan-out

### Load balancing (as of 2026-03-27)
- `LB_SUGGEST_THRESHOLD` env var (default 500): when connected clients >= threshold, `POST /api/identity` response includes `suggestedRelay`
- Suggested relay: least-loaded known live peer with < 70% of current relay's load; verified via `/api/relay/info`
- `GET /api/relay/suggest` — direct endpoint returning least-loaded peer (used by client and tooling)
- Client-side handling of `suggestedRelay` is a future improvement — server-side logic is complete

### IPFS identity snapshot / trustless registry (as of 2026-03-27)
- `publishIdentitySnapshot()`: serializes identityMap to canonical JSON (keys sorted) → deterministic CID → POST to IPFS
- **Opt-in only**: `IDENTITY_SNAPSHOT_ENABLED=true` in relay.env — disabled by default (bulk publishing is a conscious operator trade-off)
- Runs 30s after boot, then every hour when enabled; CID stored in memory, exposed at `GET /api/relay/identity-snapshot`
- **Privacy-safe format**: snapshot publishes `{ contactId, keyHash, relayDomain }` only — `keyHash = SHA-256(mlKemPub ∥ signPub)` already on-chain in each identity PDA. Raw public keys intentionally excluded.
- **Verification**: any party can fetch CID → verify each `keyHash` against on-chain PDA — relay cannot silently substitute a user's public key
- Raw public keys remain available only via on-demand `GET /api/identity/contact/:id`

### IPFS daemon support (as of 2026-03-27)
- `IPFS_API_URL` env var (e.g. `http://localhost:5001`): when set, CDN content served from `/api/content/:cid/*` is pinned locally; identity snapshots upload to the local daemon
- Uses `ipfsDaemonPost()` helper (raw `http.request`) — bypasses `proxyFetch`'s `isPrivateUrl` guard because IPFS_API_URL is operator-configured, never user-supplied
- All calls are fire-and-forget (`.catch(() => {})`) — CDN serving never blocked by pin failure
- If `IPFS_API_URL` is not set, snapshot uploads go to `IPFS_GATEWAY_CDN` (vault.x1.xyz) via `proxyFetch`

### `KNOWN_RELAYS` / `BOOTSTRAP_RELAYS` env var
- Bare domain:port, no `https://` prefix — e.g. `KNOWN_RELAYS=staging-vero.x1.xyz`
- Governs initial peer seed list and federation key lookup fan-out
- Server strips `https://` defensively if accidentally included
- After first contact, peer list grows dynamically via gossip (`/api/relay/announce`, `/api/relay/peers`)

### Federation and reverse proxies
- Inter-relay calls use `rejectUnauthorized: false` — self-signed certs are accepted for relay-to-relay HTTPS
- If a relay is behind HAProxy/nginx/Caddy, the proxy **must** route `/api/` AND `/.well-known/` to the relay backend — proxying only `/.well-known/` leaves federation key lookups and inbound message delivery broken
- `X-Forwarded-Host` is NOT trusted by server.js — set `PUBLIC_URL` in relay.env instead

### Contact bundle (includes relayDomain)
- When a user copies their xchat ID from the sidebar, the bundle includes `relayDomain` and `keyHash`
- `startNewChat` extracts `relayDomain` and tries `lookupContactOnRemoteRelay` (direct browser fetch). If that fails (e.g. self-signed cert on target relay), falls through to own relay's federation lookup
- If `bundleKeyHash` is present, CRIT-2 discard is skipped — keyHash verification at `startNewChat` is equivalent protection
- `keyHash` verified against relay-served keys — prevents key substitution via a malicious `relayDomain`

### relayDomain stamping (server.js)
- `POST /api/identity` stamps `RELAY_DOMAIN` as default only for **brand-new** registrations (`!existing`) — never overwrites an existing entry's relayDomain with the local domain
- This prevents foreign contacts cached via federation lookup from being misidentified as local users
- `relayAnnounceIdentity` on the client always sends `relayDomain` via `getRelayDomain()`, so the default only applies to legacy clients
- `federationKeyLookup` returns `data.relayDomain || domain` — uses the identity record's home relay, NOT the peer that answered. Critical: without this, a cached peer answering first causes messages to route to the wrong relay (bug fixed 2026-03-26)

### Message routing (server.js)
- `homeRelay` resolved from: `identityMap.relayDomain` → `remoteKeyCache.relayDomain` → `toRelayHint` (client hint)
- If `homeRelay === RELAY_DOMAIN` (or missing) AND recipient is NOT connected via WebSocket: do a fresh `federationKeyLookup` before queuing — catches stale or wrongly-stamped relayDomain entries
- `from_relay` / `fromRelay` validation allows `host:port` format (colon permitted) — required for bare-IP relays like `193.34.212.186:9443`
- `INBOUND_RATE_LIMIT`: default 100/min is too low for production (= 1.67 msgs/sec cross-relay). Set to **6000** in production (`INBOUND_RATE_LIMIT=6000` in relay.env / ecosystem.config)

### Website pinning across relays
- Publishing via Web Launcher or `xchat-publish` CLI → home relay POSTs `site-announce` → gossips to all peers
- Each peer fetches and caches the full site IPFS content to local disk (10 GB cap, 7-day TTL)
- Served at `https://relay.x1.xyz/api/content/{cid}/index.html` with correct MIME types
