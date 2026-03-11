# xChat PQ — Project Reference

## What this is
Post-quantum encrypted chat on X1 blockchain. No wallet↔identity link. Per-message forward secrecy. Zero server knowledge. The server is a thin relay — it queues encrypted blobs but never sees plaintext.

## Live app
- URL: **https://193.34.212.186:9443** (serves `index.html`)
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
| `data/identities.json` | Persisted wallet→identity map (contactId, mlKemPubKey, signPubKey) |

## Architecture

### Identity (client-only, derived from wallet signature)
- Sign message: `'XChat Post-Quantum Identity'` (ASCII only — wallet safe)
- One wallet signature → HKDF derives ML-KEM-768 keypair + Ed25519 signing keypair
- `stealthId = SHA-256(ml_kem_pubkey)` base58 — used as PDA seed and on-chain footprint
- `contactId = HKDF(signPrivKey, ∅, 'xchat-contact-id-v1', 32)` base58 — **the public routing identity**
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
- Server: `contactIdToWallet` Map; `POST /api/identity` stores contactId
- `GET /api/identity/contact/:contactId` returns keys (NOT wallet address)
- Old stealthId-only entries in identities.json are upgraded on re-register
- 409 guard: `if (existing && existing.contactId && existing.contactId !== contactId)` prevents overwrite
- Wallet badge click: `copyXchatId()` copies full JSON bundle (not wallet address)

### Messaging
1. Sender: KEM-encapsulate recipient's ML-KEM pubkey → ephemeral shared secret
2. match_tag = HMAC-SHA256(shared_secret, tag_info)[0:8] — routing tag
3. Encrypt JSON payload with AES-256-GCM, include Ed25519 signature
4. POST encrypted blob to relay → relay delivers or queues for recipient
5. Relay stores encrypted blobs only — never sees plaintext
6. **Unsigned messages are dropped** — `if (!payload.sig) return null;` (fatal since 2026-03-11)

### Offline Message Queue (server.js)
- `pq_message` type queued when recipient offline (7-day TTL, max 200/wallet)
- Queue flushed immediately on WebSocket connect
- Other types (typing, read receipts, call signals) dropped if offline
- Relay response: `{ ok, delivered, queued }` — client shows error only if both false
- Primary queue keyed by contactId; legacy fallback by wallet

### IPFS Message Archive (xchat-archive.js)
Conversation history is encrypted and stored in a linked-list of IPFS batches.

**Encryption:**
```
convKey = HKDF(X25519-ECDH(mySignKey→X25519, theirSignKey→X25519), 'xchat-conv-v1')
batch   = AES-256-GCM(convKey, batchJSON)   // includes prev_cid pointer
```
Both parties independently derive the same convKey — no key sharing needed.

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
  - Payload embedded in message: `{ type:'xchat-file-v1', cid, name, mime, size, iv }`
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
- WS `/ws?contactId=<cid>` — relay WebSocket (primary, Ed25519 challenge-response auth required)
- WS `/ws?wallet=<addr>` — legacy relay WebSocket (no auth, phased out)
- POST `/api/relay` — receive + route/queue encrypted blob; `to` field is contactId
- POST `/api/identity` — register wallet→contactId+keys (persisted to disk)
- GET `/api/identity/:wallet` — look up identity by wallet
- GET `/api/identity/contact/:contactId` — look up keys by contactId (no wallet returned)
- POST/GET/DELETE `/api/bookmarks` — vault bookmark metadata
- GET `/api/og?url=` — OG metadata proxy (Googlebot UA, YouTube oEmbed, 1-hour cache)
- GET `/api/proxy?url=` — image/resource proxy (prevents client IP leak)
- POST `/api/signal` — call signaling
- Static files: Cache-Control: no-store for .js/.css/.html

### Payments
- Network: X1 testnet (https://rpc.testnet.x1.xyz)
- Confirmation: polls getSignatureStatus every 4s, 120s timeout
- NO memo instruction on payment transactions (privacy)
- Message markers: `__PAYMENT_REQUEST__:`, `__PAYMENT_CONFIRM__:`, `__PAYMENT_CANCEL__:`
- Explorer: https://explorer.testnet.x1.xyz/tx/{sig}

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

## On-Chain Program
- **Active program:** `BBNojDoeeeMxzsRXQWzKBu6wR47Gw6BzwXnURBNpGduw` (xchat_pq_v2, X1 testnet)
- **Legacy program (v1):** `EWNGaAyEVDWFGTa71qR54eJXRp6CoufuE4hfCkmKz2Jc` — no longer used
- Identity anchor PDA seeds: `["xchat-id-v2", contactId (32 bytes)]`
- Stores: contactId + key_hash = SHA-256(ml_kem_pubkey || sign_pubkey)
- Archive CID PDA seeds: `["xchat-msg", pdaSeed, contactId]`
- Memo instruction IS included on identity anchor tx (not payment tx)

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
Current version: ?v=20260311t

## Naming
- Use "xchat" / "xChat" everywhere (not "qchat" / "QChat" — those are legacy names)
- Program: xchat_pq, files: xchat-pq-*.js

## Privacy Model
- Relay server: routes by contactId (wallet no longer in message routing); still sees wallet address on WS connect
- IPFS (vault.x1.xyz): sees random-looking ciphertext only — not traceable
- On-chain: stealthId + key_hash only (no wallet link, no messages, no files) — not traceable
- Link previews: server-proxied — client never directly contacts third-party URL servers
- Payment receipts: use `fromContactId` (not `fromWallet`) — wallet never crosses party boundary

## Security

See `SECURITY-AUDIT.md` (2026-03-07), `SECURITY-AUDIT-2026-03-08.md` (2026-03-08), and `SECURITY-AUDIT-2026-03-11.md` (2026-03-11) for full audit history. All findings resolved.

### Server hardening (server.js)
- IP from `req.socket.remoteAddress` only — never `X-Forwarded-For`
- `proxyFetch` re-validates `isPrivateUrl` on every redirect hop; max depth 5
- `isPrivateUrl` covers: RFC-1918, localhost, 169.254.x.x (cloud metadata), IPv4-mapped IPv6, decimal/hex loopback
- Security headers: X-Frame-Options DENY, X-Content-Type-Options nosniff, Referrer-Policy no-referrer, HSTS
- Content-Security-Policy: `default-src 'none'`, explicit allowlists for script/style/img/media/connect
- CORS: restricted to `ALLOWED_ORIGINS` set — no wildcard
- `/api/identity` validates key lengths: mlKemPubKey 1400–1700 chars, signPubKey 40–50 chars
- File store: 30min TTL, 500MB cap, rate-limited upload
- `conversation_cleared` / `message_deleted` relay frames dropped client-side — relay cannot delete local state

### Client hardening (xchat.js)
- Payment BigInt guard: reject if amount > Number.MAX_SAFE_INTEGER before Number() cast
- `skipPreflight` removed from payment transactions — default RPC preflight enabled
- Ed25519 signing: `contact.stealthIdB58` decoded via `b58decode` for correct recipient binding
- Ed25519 verification: **fatal** — unsigned messages dropped (`if (!payload.sig) return null`)
- `escapeHtml()` escapes `'` → `&#39;` in addition to standard HTML chars
- `safeUrl()` encodes `'` → `%27`, `"` → `%22` after URL parsing
- All external URLs in `onclick` use `data-*` attributes — no inline URL interpolation
- Raw wallet signature never stored in sessionStorage — only derived keys cached
- `seenMessageIds` in encrypted localStorage (not sessionStorage)
- Contact key hash verified on load — mismatched contacts skipped
- WS `onopen` does NOT activate the connection — waits for `auth_success` from server
- `auth_challenge` handler: `ed25519.sign(nonce, signPrivKey)` → `auth_response`; `auth_success` activates relay

### Remaining known metadata leak
The relay holds a `contactId → wallet` internal mapping for delivery routing. The wallet address itself is no longer transmitted in message payloads, but the relay can still infer wallet↔contactId association from registration. WebSocket connections are now authenticated by contactId (not wallet). Full wallet unlinkability on the relay would require eliminating the internal `contactId → wallet` map and delivering exclusively to `wsClientsByContact`.

## Next: Full contactId Delivery (eliminate contactId→wallet map on relay)
Remove the internal `contactId → wallet` resolution on the server.
- Server: deliver all messages to `wsClientsByContact` only; drop `wsClients` (wallet-keyed) fallback
- Queue: `msgQueueByContact` only; remove `msgQueue` (wallet-keyed)
- POST `/api/relay`: `to` field is contactId; no wallet resolution needed
- POST `/api/identity`: wallet still stored for on-chain correlation if needed, but not used in routing
- Client: no changes needed (already sends `to: contactId`)
