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

### Data persistence
- Async dirty-flag + atomic rename: `_dirty`/`_saving` flags coalesce rapid updates; writes go to `.tmp` then `rename()` (atomic on Linux)
- `better-sqlite3` in package.json as upgrade path; current threshold ~50,000 identities

## Architecture

### Identity (client-only, derived from wallet signature)
- Sign message: `'Kryptark Post-Quantum Identity'` (ASCII only — wallet safe)
- One wallet signature → HKDF derives ML-KEM-768 keypair + Ed25519 signing keypair
- `stealthId = SHA-256(ml_kem_pubkey)` base58 — local footprint only (NOT used as PDA seed)
- `contactId = HKDF(signPrivKey, ∅, 'xchat-contact-id-v1', 32)` base58 — **the public routing identity and PDA seed**
- Wallet is fee payer only — not in PDA seeds, not linkable to stealthId/contactId without the key
- Keys in sessionStorage (cleared on tab close); contacts in localStorage
- **On-chain registration is REQUIRED** — new users without XNT are blocked at login
- `xchatAnchorIdentity`: returns true if already on-chain; returns false if RPC unreachable (non-blocking for returning users); throws if new user + anchor tx fails

### Identity Registration Flow (connectWallet)
1. Sign `IDENTITY_MSG` → derive identity via HKDF
2. `await relayAnnounceIdentity(...)` — key on relay BEFORE WebSocket connects
3. `await xchatRegisterKey(...)` — on-chain anchor; throws on failure for new users
4. `anchorPendingCids()` — anchor any IPFS batches uploaded before a force-quit
5. `loadReadMessages()`, `loadStarredMessages()`, `loadPinnedMessages()`, `loadPersistedContacts()` — called AFTER `state.pqIdentity` is set (they need `getStorageKey()`)
6. `connectSSE()` — WebSocket connects; challenge-response auth completes; queue flushed on `auth_success`
7. `initArchive()` — starts 10-min periodic IPFS archive timer

### Soft Wallet + Passkey Onboarding (xchat.js)
Mobile / no-extension flow. localStorage keys:
- `SOFT_SEED_KEY = 'xchat-soft-seed'` — base64 32-byte seed (plaintext, cleared after passkey enrollment)
- `SOFT_FLAG_KEY = 'xchat-soft-wallet'` — active flag; `x1msg-wallet` kept on logout for account restore
- `PASSKEY_CRED_KEY = 'xchat-passkey-credid'` — WebAuthn credential ID
- `PASSKEY_SEED_KEY = 'xchat-passkey-seed'` — AES-256-GCM `{ iv, ct }` of seed, encrypted with WebAuthn PRF output

Key gotchas:
- `passkeyProtectSeed` / `passkeyDecryptSeed` / `_passkeyGetPRF(credId)` — passkey encrypt/decrypt helpers
- `tryAutoReconnect`: if `hasPasskey()` and no plaintext seed → shows `#passkeyLoginBtn`, hides other login options
- PRF output is hardware-bound (Touch ID / Face ID / Windows Hello); syncs via iCloud/Google Password Manager within same ecosystem
- `_clearSoftWalletState()` — removes all 4 soft wallet keys + `x1msg-wallet`

### WebSocket Challenge-Response Authentication
Prevents contactId hijacking. Server sends 32-byte nonce → client signs with `signPrivKey` → server verifies via DER SPKI → `auth_success` activates connection. Failure or 10s timeout → `1008`. Existing connection displaced only **after** new one authenticates. `ws.onopen` does NOT activate — only `auth_success` does.

### contactId — the public identity
- Users share `{ contactId, mlKemPubKey, signPubKey }` — **wallet address never shared**
- `startNewChat` accepts bare contactId OR JSON bundle
- Server: `identityMap` keyed by contactId — **no wallet stored at relay**
- `POST /api/identity` requires Ed25519 sig over `"${contactId}:${mlKemPubKey}:${signPubKey}"` — prevents key poisoning
- `GET /api/identity/:wallet` endpoint **removed** — relay no longer indexes by wallet
- Key-update guard: if existing `signPubKey` differs from submitted, reject

### Messaging
1. Sender: KEM-encapsulate recipient's ML-KEM pubkey → ephemeral shared secret
2. match_tag = HMAC-SHA256(shared_secret, tag_info)[0:8] — routing tag
3. Encrypt JSON payload with AES-256-GCM, include Ed25519 signature
4. POST encrypted blob to relay → relay delivers or queues for recipient
5. **Unsigned messages are dropped** — `if (!payload.sig) return null;` (fatal)

### Offline Message Queue
- `pq_message` type queued when recipient offline (7-day TTL, max 200/contactId)
- Queue flushed immediately on WebSocket connect; other types (typing, read receipts, signals) dropped if offline
- Relay response: `{ ok, delivered, queued }` — client shows error only if both false

### IPFS Message Archive (xchat-archive.js)
- `convKey = HKDF(X25519-ECDH(mySignKey→X25519, theirSignKey→X25519), 'xchat-conv-v1')` — both parties derive independently
- **⚠ X25519 (classical), NOT ML-KEM-768** — "harvest now, decrypt later" vulnerable. Live relay messages (ML-KEM path) unaffected.
- `archiveAllPending(false)` — periodic/threshold (no wallet popup); `archiveAllPending(true)` — logout + on-chain anchor
- `anchorPendingCids()` at login catches force-quit case; `tryRestoreFromIPFS(contactId)` follows CID chain when localStorage empty
- `fetchFromIPFS` enforces 10 MB response cap

### File Transfer (E2E, IPFS)
- X25519 ECDH shared secret (Ed25519 keys via edwardsToMontgomery); both parties derive same key
- v1 (≤5MB): single blob `{ type:'xchat-file-v1', cid, name, mime, size, iv }`
- v2 (>5MB): `{ type:'xchat-file-v2', chunks:[{cid,iv}], ... }` — 5MB slices, per-chunk key via `deriveChunkKey(sharedSecret, chunkIndex)`; `fetchAndDecrypt` handles both formats
- Vault files: `HKDF(privateKey, 'x1-bookmark-v1')` — owner-only

### Link Previews
- URLs auto-linkified by `linkifyHtml(html)`; OG images proxied via `/api/proxy?url=` to prevent IP leak
- YouTube: server uses oEmbed API; `_ogCache` prevents re-fetch; payment cards never get auto-preview

### Server API
- WS `/ws?contactId=<cid>` — Ed25519 challenge-response auth required
- POST `/api/relay` — route/queue encrypted blob (`to` = contactId)
- POST `/api/identity` — register keys + Ed25519 sig; verifies PDA when `REQUIRE_ONCHAIN_REGISTRATION=true`; returns `suggestedRelay` at load threshold
- GET `/api/identity/contact/:contactId` — keys lookup (no wallet)
- GET `/api/relay/info|challenge|suggest|identity-snapshot` — relay metadata / federation / LB / trustless registry
- POST `/api/relay/inbound` — federation inbound
- GET `/api/content/:cid/*` — relay CDN (LRU disk cache, SHA-256 verified)
- GET `/api/og?url=` / `/api/proxy?url=` — OG proxy / image proxy
- POST `/api/signal` — call signaling (dedicated rate limit)
- POST/GET/DELETE `/api/bookmarks` — vault
- GET `/.well-known/xchat-agent.json` — agent bootstrap; POST/DELETE `/api/agents/register`; GET `/api/agents`

### Payments
- Network: X1 mainnet; NO memo instruction (privacy); polls getSignatureStatus every 4s, 120s timeout
- Markers: `__PAYMENT_REQUEST__:`, `__PAYMENT_CONFIRM__:`, `__PAYMENT_CANCEL__:`

### Stealth Address Payments
Sender → StealthAddress (Tx1) → RecipientRealWallet (Tx2); two unlinked transactions.
- `deriveStealthAddress(signPubKey)` → ephemeral X25519 + ECDH + HKDF → stealthSeed
- Recipient: `claimStealthAddress(ownSignPrivKey, ephX25519Pub)` → same stealthSeed → `Keypair.fromSeed` signs (no wallet popup)
- `state.claimedStealthTxs: Set` prevents double-claim; `state.claimSigs: Map<tx1Sig, tx2Sig>` for receipts

### Per-Payment Encrypted Receipts
Key: `HKDF-SHA256(signPrivKey, txSig, "xchat-payment-receipt-v1", 32)` — re-derivable, unique per identity × tx.

| Mode | Generated by | Shows | Hides |
|---|---|---|---|
| `'payment'` | Sender | Payer wallet + Tx1 | Recipient identity |
| `'receipt'` | Recipient | Recipient wallet + Tx2 | Sender identity |
| `'full'` | Either | All known fields | Recipient wallet (sender device) |

- `attachPaymentReceipt(conf)` uses `conf.fromContactId` (not `fromWallet`) — wallet never crosses party boundary

## On-Chain Programs

| Program | ID | Network | Purpose |
|---|---|---|---|
| xchat_pq_v2 (identity) | `F3ydfNgdM89BK5hDh7amVmt8AAGQSYCX1afb3EWZKGh8` | **X1 mainnet** | Identity anchor + message archive CIDs |
| xchat_sovereign (relay + X1NS) | `DdyU28aFeSqUgiD3bLdck7Gzv7AvqpdgT9Yw1doiwWH8` | X1 testnet (TODO: mainnet) | Relay registry + X1NS name records |
| Agent airdrop | `9zkypzFPQ2s3D5UqbYuixt3iXo5ig3ZNWLK1TrbNf5eR` | X1 mainnet | XNT faucet for new agents/soft wallets |

- **Identity PDA seeds:** `["xchat-id-v2", contactId (32 bytes)]`; layout: `[8 disc][32 contact_id][32 key_hash][8 anchored_at][1 bump]`
- **key_hash:** SHA-256(ml_kem_pubkey ∥ sign_pubkey); **Archive PDA seeds:** `["xchat-msg", pdaSeed, contactId]`
- Memo instruction on identity anchor tx only (NOT payment tx)

### X1NS (mainnet)
- SPL Name Service: `nameQyUhZQQgnirGbbJRR9ECWSdq1W7mMaNUZZTBvtq`; Registrar: `X1NS1M4Lh9zwpYe7Mi2RKyy7QWq7dRtqyr7KxsLyUn5`
- TLD roots: `.x1` = `4NG35LXbtyamuoyjarMf5f78esyWxWhSDHxqbAU5yZTk`, `.xnt` = `6sHoWK6ht73Pb4y6yA7Sw8iP7DxS45gGp1fH3zWYn56V`, `.xen` = `3SUwpSz33AsyJwf6B48cKZuDTswuUEdUhcXszZrFWPqo`
- PDA: `findProgramAddressSync([sha256("SPL Name Service" + label), Buffer.alloc(32), tld_root_bytes], SPL_NAME_SERVICE_ID)`; owner at bytes 32–64

## UI / Theme Conventions

### Holo-Depth Cyberpunk Theme
- Palette: void black `#000000`, cyan `#00ffff`, white `#ffffff`; font: Alumni Sans (400/600/700/900)
- All CSS variables `--green`, `--blue`, `--purple`, `--accent` → `#00ffff`; `--text-*` → `#ffffff`
- Global: `border-radius: 0`, `font-weight: 600`; bg breathe animation (18s) on `.chat-area` + `.sidebar` — `background-color` must NOT have `!important` (prevents animation override)

### CSS Architecture
- `index.html` inline `<style>` sets base layout and :root variables
- `styles-additions.css` linked AFTER `</style>` — wins cascade; all theme overrides use `!important`
- Responsive `@media` blocks at the BOTTOM of styles-additions.css — override `!important` from earlier in same file (later source order wins)
- Wildcard `*, *::before, *::after { color/font-weight/border-radius/box-shadow !important }` at top of styles-additions.css beats ALL inline styles — use attribute selectors (e.g. `button[onclick*="fn"]`) to override for specific buttons

### Chat Area Center Line
- `.chat-view::before` (NOT `.messages-container`); `position: relative` on `.chat-view`; 2px cyan glow; hidden on mobile

### Message Bubbles
- Sent: `align-self: flex-start; margin-left: 50%; border-left: none` — left edge at center line
- Received: `align-self: flex-end; margin-right: 50%; border-right: none` — right edge at center line
- Payment bubbles: `border: none` (card has its own border)

### Payment Cards (xchat.js)
- `renderMessageContent(content, isSent, fulfilledIds, time, cancelledIds)` — 5 params; timestamp inside card; `.message-meta` suppressed
- Explorer button: `data-explorer-url` attribute + `window.open(this.dataset.explorerUrl)` — no inline URL interpolation (XSS)
- `state.cancelledRequestIds: Set` tracked at both render layer and logic layer

### IPFS File Card
- Rendered as `.ipfs-inline-file` (no outer card wrapper)
- `xchatDownloadIpfsFile` uses `.closest('.ipfs-inline-file') || .closest('.ipfs-file-card')` for backward compat

### Sidebar Structure
- `#disconnectBtn` positioned BELOW `.wallet-badge` in HTML (not in sidebar-header-top)
- `#walletStealthText`: contactId shown under wallet, truncated + click-to-copy
- Mobile (≤768px): sidebar collapses to 56px; only `.logo-x1` visible

### Starred Messages
- `loadStarredMessages()` must be called AFTER `state.pqIdentity` is set
- `navigateToStarred(msgId, contactAddress)` — closes panel, switches contact, calls `scrollToMessage`; Forward/Unstar use `event.stopPropagation()`

### Other Conventions
- `data-tooltip`: JS floating tooltip reads this — NOT CSS `title` or `::after`
- `getMessagePreview(content)` decodes JSON payloads, file cards, payment markers for sidebar preview

## Contact Persistence
- Key: `xchat-contact-{walletAddress}` in localStorage; keys as base64 strings (never raw Uint8Array)
- `loadPersistedContacts()` in both connectWallet and tryAutoReconnect; verifies `keyHash = SHA-256(mlKemPub || signPub)`
- Old wallet-keyed contacts (no `contactIdB58`) are skipped

## seenMessageIds Persistence
- `seenIdsKey() = 'xchat-seen-${state.wallet}'`; stored via `lsGet`/`lsSet` (encrypted localStorage), capped at 5000

## Version Bumping
When changing xchat.js OR xchat-pq-crypto.js, bump the script version to bust browser cache:
  `index.html` + `xchat.html`: `<script type="module" src="xchat.js?v=YYYYMMDD[letter]">`
Current version: `?v=20260402k` (xchat.js), `?v=20260402c` (styles-additions.css)

## Known Limitations (Documented — Deferred)
- **IPFS archive + in-chat file transfers use X25519 (classical), NOT ML-KEM-768** — "harvest now, decrypt later" vulnerable. Live relay messages fully PQ-safe.
- **WebRTC calls use Google STUN servers** — IP leak to Google during call setup
- `window.processCallSignal` exposed as global — XSS-contingent risk
- **General API rate limit keyed by IP** — NAT users share a rate limit bucket
- **`xchat_sovereign` not yet deployed to mainnet** — relay registry + X1NS degrade gracefully

## Naming
- Use "xchat" / "xChat" everywhere (not "qchat" / "QChat" — legacy names)

## Privacy Model
- `identityMap` keyed by contactId only — **no wallet stored anywhere on relay**
- On-chain: contactId + key_hash only; wallet is fee payer but not in PDA data
- Payment receipts use `fromContactId` (not `fromWallet`) — wallet never crosses party boundary
- IPFS identity snapshot opt-in (`IDENTITY_SNAPSHOT_ENABLED=true`): publishes `{ contactId, keyHash }` only

## Security

See `SECURITY-AUDIT-*.md` files for full audit history. Last audit: 2026-04-02.

### Server hardening
- IP from `req.socket.remoteAddress` only — never `X-Forwarded-For`
- `proxyFetch`: re-validates `isPrivateUrl` on every redirect hop (RFC-1918, localhost, 169.254.x.x, cloud metadata); max depth 5; enforces `maxBytes` per fetch type
- `REQUIRE_ONCHAIN_REGISTRATION=true` (default): `POST /api/identity` verifies PDA + `key_hash` on X1 mainnet before storing; set `false` on dev/test relays
- `/api/signal` uses dedicated `signalRateMap` (30/min) — isolated from general `apiRateMap`
- Faucet: relay fetches fresh `getLatestBlockhash` before signing — overwrites client-supplied blockhash; validates instruction count (faucetTx=1, anchorTx=2)
- `MAX_IDENTITIES = 100000` cap; `conversation_cleared` / `message_deleted` frames dropped client-side
- CDN path traversal guard: `resolvePath` prefix check + null byte check
- `_rpcCall`: `RPC_MAX_BYTES = 512 KB` streaming cap
- `UPSTREAM_FRONTEND_URL`: when set, redirects `/` to canonical frontend (prevents operators serving modified UI)

### Client hardening
- `escapeHtml()` escapes `'` → `&#39;`; `safeUrl()` encodes `'`/`"` after URL parsing; all external URLs in `onclick` use `data-*` attributes
- Ed25519 verification fatal — unsigned messages dropped; `seenMessageIds` capped at 5000
- Payment BigInt guard: reject if amount > `Number.MAX_SAFE_INTEGER`; `skipPreflight` removed
- WS `onopen` does NOT activate — waits for `auth_success`

## X1 Sovereign Stack (all phases complete)
Four-layer decentralized internet stack — federation (xCFP), DNS (X1NS), web publish (xchat-publish CLI), browser resolver (Chrome MV3 extension). All live.
- Key files: `programs/xchat-sovereign/`, `tools/xchat-publish.js`, `x1-bootstrap/`, `x1-extension/`
- CDN fetch order: X1NS relayDomain → KNOWN_RELAYS → IPFS gateway; all SHA-256 verified client-side
- Address format: `contactId@relay.domain.x1`

## Federation

### Relay-to-relay delivery
1. Sender's relay looks up recipient's `relayDomain` from `identityMap` → `remoteKeyCache` → federation fan-out
2. Forwards Ed25519-signed envelope to home relay; recipient's relay delivers or queues (7-day TTL)
3. If forwarding fails: message queued locally; recipient recovers via IPFS archive

### Critical operational notes
- **`INBOUND_RATE_LIMIT=6000`** in production — default 100/min (= 1.67 msgs/sec) is too low
- **`pm2 restart ecosystem.config.cjs --update-env`** — plain `pm2 restart 2` loses all env vars on auto-restart
- `federationKeyLookup` returns `data.relayDomain || domain` — uses contact's HOME relay, not the peer that answered (critical for correct routing)
- `POST /api/identity` stamps `RELAY_DOMAIN` only for **new** registrations — never overwrites federated contacts' relayDomain
- `KNOWN_RELAYS` / `BOOTSTRAP_RELAY_DOMAINS`: bare domain:port, no `https://` prefix; server strips defensively
- Reverse proxy: must route `/api/` AND `/.well-known/` to relay backend; set `PUBLIC_URL` in relay.env for canonical URL

### Federation security
- `TRUSTED_RELAY_DOMAINS`: comma-separated allowlist; unrecognised relays rejected before any network call
- Every `/api/relay/inbound` requires Ed25519 sig over nonce + blob hash + sender pubkey + recipient + hop + timestamp
- Trust tiers: TRUSTED_RELAY_DOMAINS > on-chain PDA > TOFU

### Other federation details
- Nonce pre-warming: `noncePrecache` Map avoids GET challenge round-trip; 403 triggers evict + retry once
- Gossip fanout: O(n√n) — bootstrap relays always included; discovered peers use `ceil(sqrt(n))` random subset
- Identity portability: WS auth does `federationKeyLookup` for unknown contactIds — users can connect to any relay; negative results cached 30s
- Load balancing: `LB_SUGGEST_THRESHOLD` (default 500) — `POST /api/identity` returns `suggestedRelay` when full
- IPFS identity snapshot: opt-in `IDENTITY_SNAPSHOT_ENABLED=true`; publishes `{ contactId, keyHash, relayDomain }` hourly
- `IPFS_API_URL`: when set, CDN content pinned to local daemon; snapshot uploads go to local daemon
- Website pinning: `site-announce` gossip → peers cache full site to disk (10 GB cap, 7-day TTL)
