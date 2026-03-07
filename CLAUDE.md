# xChat PQ — Project Reference

## What this is
Post-quantum encrypted chat on X1 blockchain. No wallet↔identity link. Per-message forward secrecy. Zero server knowledge. The server is a thin relay — it stores nothing.

## Live app
- URL: **https://193.34.212.186:9443** (serves `index.html`)
- `xchat.html` is a secondary/legacy variant at `/xchat.html` — do NOT treat it as the main app
- Managed by pm2 as `qchat-server` (id 2), `HTTPS_PORT=9443 PORT=4000`
- Legacy reference dir: `/home/owlx1/xChat3` — keep, never delete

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
| `webapp/server.js` | Thin WS relay + static files + identity/bookmark API |

## Architecture

### Identity (client-only, derived from wallet signature)
- One wallet signature → HKDF derives ML-KEM-768 keypair + Ed25519 signing keypair
- `stealthId = SHA-256(ml_kem_pubkey)` base58 — the only on-chain footprint
- Wallet is fee payer only — not in PDA seeds, not linkable to stealthId without the key
- Keys in sessionStorage (cleared on tab close); contacts in localStorage

### Messaging
1. Sender: KEM-encapsulate recipient's ML-KEM pubkey → ephemeral shared secret
2. match_tag = HMAC-SHA256(shared_secret, tag_info)[0:8] — routing tag
3. Encrypt JSON payload with AES-256-GCM, include Ed25519 signature
4. POST encrypted blob to relay → relay pushes to recipient's WebSocket
5. Relay stores NOTHING — no history, no keys, no messages

### File Transfer (E2E, IPFS)
- In-chat files: X25519 ECDH shared secret (derived from Ed25519 keys via edwardsToMontgomery)
  - Both parties derive same key → either can decrypt without server involvement
  - Upload: POST vault.x1.xyz/ipfs/api/v0/add?pin=true
  - Fetch: POST vault.x1.xyz/ipfs/api/v0/cat?arg={cid}
  - Payload embedded in message: { type:'xchat-file-v1', cid, name, mime, size, iv }
- Vault files: self-encrypted with HKDF(privateKey, 'x1-bookmark-v1') — owner-only
- Files vanish from chat UI on reload (relay is ephemeral); IPFS CID is permanent

### Server API
- WS /ws?wallet=<addr> — relay WebSocket
- POST /api/relay — receive + route encrypted blob
- POST /api/identity — register wallet→stealthId mapping (in-memory)
- GET /api/identity/:wallet — look up stealthId
- POST/GET/DELETE /api/bookmarks — vault bookmark metadata
- GET /api/og — link preview proxy
- POST /api/signal — call signaling
- Static files: Cache-Control: no-store for .js/.css/.html

### Payments
- Network: X1 testnet (https://rpc.testnet.x1.xyz)
- Confirmation: polls getSignatureStatus every 4s, 120s timeout
- NO memo instruction on payment transactions (privacy)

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

## Contact Persistence
- Key: xchat-contact-{walletAddress} in localStorage
- Keys serialized as base64 strings — never raw Uint8Array (JSON.stringify breaks them)
- Must call loadPersistedContacts() in both connectWallet and tryAutoReconnect

## Version Bumping
When changing CSS/HTML, bump the script version to bust browser cache:
  index.html: <script type="module" src="xchat.js?v=YYYYMMDD[letter]">

## Naming
- Use "xchat" / "xChat" everywhere (not "qchat" / "QChat" — those are legacy names)
- Program: xchat_pq, files: xchat-pq-*.js

## Privacy Model
- Relay server: sees encrypted blobs + stealth IDs (not wallet addresses) — not traceable
- IPFS (vault.x1.xyz): sees random-looking ciphertext only — not traceable
- On-chain: stealthId + key_hash only (no wallet link, no messages, no files) — not traceable
