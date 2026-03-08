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
| `xchat-pq-crypto.js` | ML-KEM-768, Ed25519, AES-GCM, stealth ID derivation |
| `xchat-pq-chain.js` | On-chain identity anchor, PDA derivation, Solana tx building |
| `xchat-payments.js` | SOL/XNT payment UI (X1 testnet) |
| `xchat-calls.js` | WebRTC call signaling; `injectCallButtons()` creates voice/video header buttons |
| `ipfs-upload.js` | E2E file encrypt/upload/decrypt via vault.x1.xyz IPFS |
| `styles-additions.css` | Extra CSS — must be linked AFTER `</style>` in index.html to win cascade |

### Backend
| File | Purpose |
|---|---|
| `webapp/server.js` | WS relay + static files + identity/bookmark/queue API |
| `data/identities.json` | Persisted wallet→identity map (mlKemPubKey, signPubKey, stealthId) |

## Architecture

### Identity (client-only, derived from wallet signature)
- Sign message: `'XChat Post-Quantum Identity'` (ASCII only — wallet safe)
- One wallet signature → HKDF derives ML-KEM-768 keypair + Ed25519 signing keypair
- `stealthId = SHA-256(ml_kem_pubkey)` base58 — the only on-chain footprint
- Wallet is fee payer only — not in PDA seeds, not linkable to stealthId without the key
- Keys in sessionStorage (cleared on tab close); contacts in localStorage
- **On-chain registration is REQUIRED** — new users without XNT are blocked at login
- `xchatAnchorIdentity`: returns true if already on-chain; returns false if RPC unreachable
  (non-blocking for returning users); throws if new user + anchor tx fails

### Identity Registration Flow (connectWallet)
1. Sign `IDENTITY_MSG` → derive identity via HKDF
2. `await relayAnnounceIdentity(...)` — key on relay BEFORE WebSocket connects
3. `await xchatRegisterKey(...)` — on-chain anchor; throws on failure for new users
4. `connectSSE()` — WebSocket connects; queue is flushed immediately on connect

### Messaging
1. Sender: KEM-encapsulate recipient's ML-KEM pubkey → ephemeral shared secret
2. match_tag = HMAC-SHA256(shared_secret, tag_info)[0:8] — routing tag
3. Encrypt JSON payload with AES-256-GCM, include Ed25519 signature
4. POST encrypted blob to relay → relay delivers or queues for recipient
5. Relay stores encrypted blobs only — never sees plaintext

### Offline Message Queue (server.js)
- `pq_message` type queued when recipient offline (7-day TTL, max 200/wallet)
- Queue flushed immediately on WebSocket connect
- Other types (typing, read receipts, call signals) dropped if offline
- Relay response: `{ ok, delivered, queued }` — client shows error only if both false

### File Transfer (E2E, IPFS)
- In-chat files: X25519 ECDH shared secret (derived from Ed25519 keys via edwardsToMontgomery)
  - Both parties derive same key → either can decrypt without server involvement
  - Upload: POST vault.x1.xyz/ipfs/api/v0/add?pin=true
  - Fetch: POST vault.x1.xyz/ipfs/api/v0/cat?arg={cid}
  - Payload embedded in message: { type:'xchat-file-v1', cid, name, mime, size, iv }
- Vault files: self-encrypted with HKDF(privateKey, 'x1-bookmark-v1') — owner-only
- Files vanish from chat UI on reload (relay queue is encrypted blobs only); IPFS CID is permanent

### Server API
- WS /ws?wallet=<addr> — relay WebSocket (TODO: migrate to ?stealthId=)
- POST /api/relay — receive + route/queue encrypted blob
- POST /api/identity — register wallet→stealthId+keys (persisted to disk)
- GET /api/identity/:wallet — look up identity by wallet
- POST/GET/DELETE /api/bookmarks — vault bookmark metadata
- GET /api/og — link preview proxy
- POST /api/signal — call signaling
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
- `isSenderView = (conf.fromWallet === state.wallet)` determines which path runs

**`attachPaymentReceipt(conf)`** — called from both `sendDirectXNT` and `confirmPayment`:
- Encrypts receipt JSON with AES-256-GCM, signs with Ed25519
- Attaches `receiptIv`, `receiptCt`, `receiptSig`, `receiptPub` to conf

## On-Chain Program
- Program ID: EWNGaAyEVDWFGTa71qR54eJXRp6CoufuE4hfCkmKz2Jc (X1 testnet)
- Identity anchor PDA seeds: ["xchat-id", stealthId (32 bytes)]
- Stores: stealthId + key_hash = SHA-256(ml_kem_pubkey || sign_pubkey)
- Memo instruction IS included on identity anchor tx (not payment tx)

## UI / Theme Conventions

### Holo-Depth Cyberpunk Theme
- Palette: void black `#000000`, cyan `#00ffff`, white `#ffffff`
- Font: Alumni Sans (weights 400/600/700/900); Alumni Sans Pinstripe for decorative logo only
- All CSS variables `--green`, `--blue`, `--purple`, `--accent` remapped to `#00ffff`
- `--text-primary/secondary/muted` all → `#ffffff`
- Global: `border-radius: 0`, `font-weight: 600` (message content: 400)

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

### Payment Cards (xchat.js)
- `renderMessageContent(content, isSent, fulfilledIds, time, cancelledIds)` — 5 params; timestamp rendered inside card
- External `.message-meta` suppressed for payment messages
- Theme: cyan borders, solid cyan pay button, border-radius 0
- `state.cancelledRequestIds: Set` — tracks cancelled request IDs; checked in `confirmPayment()` (logic guard) and in render (UI guard)

### IPFS File Card (xchat.js)
- `.ipfs-cid` must be a direct child of `.ipfs-file-card` (not inside .ipfs-file-meta)
  to achieve same width as `.ipfs-download-btn` via `width: 100%`

### Sidebar Structure
- `#disconnectBtn` (Logout) is positioned BELOW `.wallet-badge` in HTML, not in sidebar-header-top
- Wallet badge and disconnect-btn use `width: calc(100%+32px); margin: 0 -16px` to span full sidebar
- Vault/Starred icons: 40×40px to match contact avatars
- Mobile (≤768px): sidebar collapses to 56px, only `.logo-x1` visible (`.logo-sub` hidden)

### Other Conventions
- `data-tooltip`: JS floating tooltip reads this — NOT CSS `title` or `::after`
- `#xchatTooltip .xchat-tooltip-popup`: position:fixed JS tooltip
- `#walletStealthText`: stealth ID shown under wallet address, truncated + click-to-copy
- Sidebar preview: `getMessagePreview(content)` decodes JSON payloads, file cards, payment markers
- Voice/video call buttons: injected dynamically by `injectCallButtons()` in xchat-calls.js

## Contact Persistence
- Key: xchat-contact-{walletAddress} in localStorage
- Keys serialized as base64 strings — never raw Uint8Array (JSON.stringify breaks them)
- Must call loadPersistedContacts() in both connectWallet and tryAutoReconnect
- loadPersistedContacts sets lastMessage from persisted message history (not null)

## Version Bumping
When changing xchat.js OR xchat-pq-crypto.js, bump the script version to bust browser cache:
  index.html + xchat.html: `<script type="module" src="xchat.js?v=YYYYMMDD[letter]">`
Current version: ?v=20260308e

## Naming
- Use "xchat" / "xChat" everywhere (not "qchat" / "QChat" — those are legacy names)
- Program: xchat_pq, files: xchat-pq-*.js

## Privacy Model
- Relay server: sees encrypted blobs + wallet addresses in WS routing (TODO: migrate to stealthId routing)
- IPFS (vault.x1.xyz): sees random-looking ciphertext only — not traceable
- On-chain: stealthId + key_hash only (no wallet link, no messages, no files) — not traceable

## Security

See `SECURITY-AUDIT.md` for the server hardening audit (2026-03-07) and `SECURITY-AUDIT-2026-03-08.md` for the stealth payments + receipts audit (2026-03-08). All findings resolved.

### Server hardening (server.js)
- IP from `req.socket.remoteAddress` only — never `X-Forwarded-For` (forgeable)
- `proxyFetch` re-validates `isPrivateUrl` on every redirect hop; max depth 5
- Security headers middleware: X-Frame-Options DENY, X-Content-Type-Options nosniff, Referrer-Policy no-referrer, HSTS (HTTPS only)
- `/api/identity` validates key lengths: mlKemPubKey 1400–1700 chars, signPubKey 40–50 chars
- File store: 30min TTL, 500MB cap, rate-limited upload

### Client hardening (xchat.js)
- Payment BigInt guard: reject if amount > Number.MAX_SAFE_INTEGER before Number() cast
- `skipPreflight` removed from payment transactions — default RPC preflight enabled
- Ed25519 signing: `contact.stealthIdB58` decoded via `b58decode` for correct recipient binding
- Ed25519 verification: non-fatal (console warn) during transition; will be enforced after identity regeneration

### Remaining known metadata leak
Relay WebSocket connections are keyed by wallet address — relay can see wallet↔wallet communication pairs.
Mitigation: StealthId routing (planned, see section below).

### No CSP yet
A Content-Security-Policy header is not yet set. Planned for a future hardening pass.

## Next: StealthId Routing
Route relay WebSocket connections and messages by stealthId instead of wallet address.
This eliminates the last relay metadata leak (relay currently sees wallet↔wallet comms).
- Server: wsClients keyed by stealthId; WS URL ?stealthId=; msgQueue keyed by stealthId
- Add GET /api/identity/stealth/:stealthId reverse lookup endpoint
- Client: connectRelay → ?stealthId=; xchatSendMessage to=stealthId; from=stealthId
- processIncomingMessage: resolve msg.from (stealthId) → wallet via reverse lookup
