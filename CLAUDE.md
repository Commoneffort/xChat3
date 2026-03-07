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
| `xchat-calls.js` | WebRTC call signaling |
| `ipfs-upload.js` | E2E file encrypt/upload/decrypt via vault.x1.xyz IPFS |
| `styles-additions.css` | Extra CSS (imported by index.html via link tag) |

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

## On-Chain Program
- Program ID: EWNGaAyEVDWFGTa71qR54eJXRp6CoufuE4hfCkmKz2Jc (X1 testnet)
- Identity anchor PDA seeds: ["xchat-id", stealthId (32 bytes)]
- Stores: stealthId + key_hash = SHA-256(ml_kem_pubkey || sign_pubkey)
- Memo instruction IS included on identity anchor tx (not payment tx)

## UI Conventions
- .pq-badge: purple pill (rgba(139,92,246)) for PQ tech indicators in chat header
- data-tooltip: JS floating tooltip reads this — NOT CSS title or ::after
- #xchatTooltip .xchat-tooltip-popup: position:fixed JS tooltip (overflow:hidden blocks CSS tooltips)
- #walletStealthText .wallet-badge-stealth: stealth ID shown under wallet address, truncated to 10 chars + click-to-copy
- .ipfs-file-card: purple-themed card for in-chat IPFS file attachments
- CSS must be kept in sync between index.html and xchat.html
- Sidebar preview uses `getMessagePreview(content)` — decodes JSON payloads, file cards, payment markers

## Contact Persistence
- Key: xchat-contact-{walletAddress} in localStorage
- Keys serialized as base64 strings — never raw Uint8Array (JSON.stringify breaks them)
- Must call loadPersistedContacts() in both connectWallet and tryAutoReconnect
- loadPersistedContacts sets lastMessage from persisted message history (not null)

## Version Bumping
When changing xchat.js OR xchat-pq-crypto.js, bump the script version to bust browser cache:
  index.html + xchat.html: `<script type="module" src="xchat.js?v=YYYYMMDD[letter]">`
Current version: ?v=20260306j

## Naming
- Use "xchat" / "xChat" everywhere (not "qchat" / "QChat" — those are legacy names)
- Program: xchat_pq, files: xchat-pq-*.js

## Privacy Model
- Relay server: sees encrypted blobs + wallet addresses in WS routing (TODO: migrate to stealthId routing)
- IPFS (vault.x1.xyz): sees random-looking ciphertext only — not traceable
- On-chain: stealthId + key_hash only (no wallet link, no messages, no files) — not traceable

## Next: StealthId Routing
Route relay WebSocket connections and messages by stealthId instead of wallet address.
This eliminates the last relay metadata leak (relay currently sees wallet↔wallet comms).
- Server: wsClients keyed by stealthId; WS URL ?stealthId=; msgQueue keyed by stealthId
- Add GET /api/identity/stealth/:stealthId reverse lookup endpoint
- Client: connectRelay → ?stealthId=; xchatSendMessage to=stealthId; from=stealthId
- processIncomingMessage: resolve msg.from (stealthId) → wallet via reverse lookup
