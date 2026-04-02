# xChat PQ ↔ Reticulum Bridge — Implementation Plan

> Execute after staging tests pass. All xChat changes follow existing code patterns.
> Status: PLAN ONLY — no code written yet.

---

## Architecture Overview

```
xChat user (browser)                Bridge daemon (Python)          Reticulum user (LoRa / TCP)
────────────────────────────────────────────────────────────────────────────────────────────
                                   ┌──────────────────────┐
xchat relay ←──── HTTPS/SSE ──────→│  bridge contactId    │
                                   │  (xChat identity)    │
                                   │                      │
                                   │  LXMRouter           │←──── Reticulum transport ────→ RNS node
                                   │  (Reticulum identity)│
                                   └──────────────────────┘
```

**Transport layer:** Reticulum X25519 (bridge↔Reticulum node) — bridge decrypts transport
**Payload layer:** xChat X25519 ECDH (sender→recipient, keyed to their xChat signKeys) — bridge cannot read
**Bridge role:** routing only — reads LXMF metadata (target contactId), forwards opaque encrypted blob

E2E is preserved at the payload layer. Bridge sees ciphertext, not plaintext.

---

## Encryption Paths

| Route | KEM | Post-quantum |
|---|---|---|
| xChat ↔ xChat | ML-KEM-768 | ✅ |
| xChat ↔ Reticulum | X25519 ECDH (edwardsToMontgomery) | ❌ classical only |
| Reticulum ↔ Reticulum (via bridge) | X25519 ECDH | ❌ classical only |

UI must clearly indicate X25519 path. No false PQ claims.

---

## Phase 0 — Crypto Foundation (`xchat-pq-crypto.js`)

**What:** Export X25519 derivation functions already used internally for IPFS file transfers and stealth payments. Add X25519-mode encrypt/decrypt for Reticulum messages.

**Files:** `webapp/public/xchat-pq-crypto.js`

### 0.1 — Export X25519 key derivation

Add two named exports (the underlying functions already exist — `edwardsToMontgomeryPriv` and `edwardsToMontgomeryPub` are imported at line 18):

```js
// After existing exports, add:
export function deriveX25519Priv(signPrivKey) {
    return edwardsToMontgomeryPriv(signPrivKey);
}

export function deriveX25519Pub(signPubKey) {
    return edwardsToMontgomeryPub(signPubKey);
}
```

### 0.2 — Add X25519-mode message encrypt/decrypt

These are for Reticulum-mode messages. Same AES-256-GCM as normal messages but keyed from X25519 ECDH instead of ML-KEM-768:

```js
export function encryptPayloadX25519(mySignPrivKey, theirSignPubKey, payload) {
    const myX25519Priv   = edwardsToMontgomeryPriv(mySignPrivKey);
    const theirX25519Pub = edwardsToMontgomeryPub(theirSignPubKey);
    const sharedSecret   = x25519.getSharedSecret(myX25519Priv, theirX25519Pub);
    const key = hkdf(sha256, sharedSecret, new Uint8Array(0), enc('xchat-reticulum-v1'), 32);
    return encryptWithKey(key, payload); // reuse existing AES-GCM helper
}

export function decryptPayloadX25519(mySignPrivKey, theirSignPubKey, blob) {
    const myX25519Priv   = edwardsToMontgomeryPriv(mySignPrivKey);
    const theirX25519Pub = edwardsToMontgomeryPub(theirSignPubKey);
    const sharedSecret   = x25519.getSharedSecret(myX25519Priv, theirX25519Pub);
    const key = hkdf(sha256, sharedSecret, new Uint8Array(0), enc('xchat-reticulum-v1'), 32);
    return decryptWithKey(key, blob); // reuse existing AES-GCM helper
}
```

> Note: `encryptWithKey` / `decryptWithKey` — extract the AES-GCM core from existing `encryptPayload` / `decryptPayload` into a shared helper, then call it from both. No logic change for normal messages.

**Version bump:** `xchat.js?v=` and `xchat-pq-crypto.js?v=`

---

## Phase 1 — Contact Type Extension (`xchat.js`)

**What:** Add `type: 'reticulum'` flag to contacts, route encryption through X25519 path for those contacts, show correct badge.

### 1.1 — Contact object extension

Contact objects gain an optional `type` field:

```js
// Normal xChat contact (unchanged):
{ mlKemPubKey, signPubKey, contactIdB58, lastMessage, unread }

// Reticulum contact:
{ mlKemPubKey: null, signPubKey, contactIdB58, lastMessage, unread,
  type: 'reticulum', reticulumAddr: '<32-hex-char RNS address>' }
```

`mlKemPubKey` is null for Reticulum contacts — they don't have one.

### 1.2 — `xchatSendMessage` routing

In `xchatSendMessage` (around line 697), before `xchatEncapsulate`:

```js
const contact = state.contacts.get(to);

if (contact.type === 'reticulum') {
    // X25519 path
    const blob = encryptPayloadX25519(
        state.pqIdentity.signPrivKey,
        b64decode(contact.signPubKey),
        payload
    );
    // POST to relay as normal — relay delivers to bridge's contactId
    // Add routing header: { reticulumAddr: contact.reticulumAddr }
    return postToRelay(blob, BRIDGE_CONTACT_ID, { reticulumAddr: contact.reticulumAddr });
}

// Normal ML-KEM path (unchanged below)
const { kemCt, sharedSecret } = xchatEncapsulate(contact.mlKemPubKey);
```

`BRIDGE_CONTACT_ID` is stored in localStorage when the user configures the bridge endpoint.

### 1.3 — Incoming message routing

In the WebSocket message handler, when a message arrives:

```js
if (payload.reticulumFrom) {
    // Message originated from Reticulum — decrypt with X25519
    const contact = state.contacts.get(payload.reticulumFrom); // keyed by reticulumAddr or virtual contactId
    const plain = decryptPayloadX25519(
        state.pqIdentity.signPrivKey,
        b64decode(contact.signPubKey),
        blob
    );
    // render as normal message
}
```

### 1.4 — `startNewChat` / add contact flow

Accept a new address format: `rns://<32-hex>` or a JSON bundle:

```json
{
  "type": "reticulum",
  "reticulumAddr": "a1b2c3d4e5f6...",
  "signPubKey": "<base64>",
  "contactIdB58": "<base58 virtual contactId assigned by bridge>"
}
```

`startNewChat` detects the `rns://` prefix or `type: 'reticulum'` in parsed JSON and creates a Reticulum contact.

### 1.5 — UI badge

In `PQ_STATUS_HTML` equivalent for Reticulum contacts:

```js
// Instead of ML-KEM-768 PQ badge:
const encBadge = contact.type === 'reticulum'
    ? `<span class="pq-badge x25519-badge" title="X25519 ECDH — classical encryption (not post-quantum)">X25519</span>`
    : `<span class="pq-badge">ML-KEM-768 PQ</span>`;
```

CSS: `.x25519-badge` uses amber/orange color to visually distinguish from cyan PQ badge. Add to `styles-additions.css`.

---

## Phase 2 — Python Bridge Daemon (`xchat-reticulum-bridge/`)

New directory at repo root. Entirely new code, does not modify server.js.

### File structure

```
xchat-reticulum-bridge/
├── bridge.py           # main daemon
├── identity.py         # key derivation + identity management
├── relay_client.py     # xChat relay HTTP + SSE client
├── nonce_manager.py    # Solana durable nonce accounts
├── config.py           # configuration loader
├── requirements.txt    # rns, lxmf, requests, base58, cryptography, solders
└── README.md           # setup guide
```

### 2.1 — `config.py`

```python
XCHAT_RELAY_URL   = os.environ['XCHAT_RELAY_URL']    # e.g. https://staging-vero.x1.xyz
BRIDGE_CONTACT_ID = os.environ['BRIDGE_CONTACT_ID']  # bridge's xChat contactId
BRIDGE_SIGN_KEY   = os.environ['BRIDGE_SIGN_KEY']    # bridge's Ed25519 signPrivKey (hex)
X1_RPC_URL        = os.environ.get('X1_RPC_URL', 'https://rpc.testnet.x1.xyz')
SOLANA_FEE_PAYER  = os.environ.get('SOLANA_FEE_PAYER')  # keypair path for durable nonce setup
```

### 2.2 — `identity.py`

```python
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

class BridgeIdentity:
    """
    Bridge holds:
    - Its own Ed25519 signPrivKey (for xChat relay auth)
    - Its own Reticulum identity (LXMRouter destination)
    - A mapping: reticulumAddr → { signPubKey, contactIdB58 }
    - A mapping: contactIdB58  → reticulumAddr
    """

    def load_or_create(path):
        # Load or generate bridge keypair
        # Derive contactId via HKDF (same derivation as xchat-pq-crypto.js)
        pass

    def register_reticulum_user(rns_addr, sign_pub_key_b64, contact_id_b58):
        # Store mapping both directions
        # Persist to bridge_identities.json
        pass
```

### 2.3 — `bridge.py` — main routing logic

```python
import RNS, LXMF

router = LXMF.LXMRouter(storagepath='./bridge_storage')
bridge_dest = RNS.Destination(bridge_identity, RNS.Destination.IN, RNS.Destination.SINGLE, 'xchat', 'bridge')

def lxmf_delivery(message):
    """Called by Reticulum when an LXMF message arrives."""
    fields = message.fields or {}

    # fields[0x01] = target xChat contactId (base58)
    # fields[0x02] = xChat-format encrypted blob (bytes)
    # fields[0x03] = sender's X25519 pubkey (for bridge to include in relay message)

    target_cid  = fields.get(0x01)
    xchat_blob  = fields.get(0x02)
    sender_pub  = fields.get(0x03)

    if not target_cid or not xchat_blob:
        return  # drop malformed

    # Bridge cannot decrypt xchat_blob — it's keyed to target's signKey
    # Just forward it to the relay
    relay_client.post_message(
        to=target_cid,
        blob=xchat_blob,
        metadata={ 'reticulumFrom': b58encode(message.source_hash) }
    )

def xchat_message_received(msg):
    """Called when relay delivers a message to bridge's contactId."""
    # msg contains: reticulumAddr (target), xchat_blob (encrypted for Reticulum user's X25519)
    rns_addr = msg.get('reticulumAddr')
    blob     = msg.get('blob')

    target = identity_map.get(rns_addr)
    if not target:
        return  # unknown Reticulum user

    lxm = LXMF.LXMessage(
        destination=RNS.Destination.hash_from_name_and_identity('xchat.bridge', target.rns_identity),
        source=bridge_dest,
        content='',  # empty — payload is in fields
        fields={ 0x02: blob }
    )
    router.handle_outbound(lxm)
```

### 2.4 — `relay_client.py`

```python
class RelayClient:
    def post_message(self, to, blob, metadata):
        # POST /api/relay with Ed25519-signed envelope
        # Same protocol as xChat relay messages
        pass

    def poll_messages(self):
        # GET /api/relay/queue?contactId=<bridge_cid>
        # Or use SSE if relay supports it
        pass

    def register_identity(self):
        # POST /api/identity with bridge's contactId + keys + Ed25519 sig
        pass
```

### 2.5 — LXMF field layout

| Field key | Content | Notes |
|---|---|---|
| `0x01` | target xChat contactId (UTF-8 base58) | Reticulum→xChat only |
| `0x02` | xChat encrypted blob (bytes) | both directions |
| `0x03` | sender X25519 pubkey (32 bytes) | Reticulum→xChat, for reply keying |
| `0x04` | sender virtual contactId (UTF-8 base58) | bridge-assigned, for xChat UI |

Total overhead: ~100 bytes of LXMF fields. A typical xChat message blob is 400–800 bytes. Fits in LXMF large-message delivery (fragmented automatically by Reticulum across multiple LoRa packets).

---

## Phase 3 — Durable Nonce Infrastructure (`xchat-pq-chain.js`)

**What:** Enable Reticulum-only users to initiate payments that settle when bridge reaches X1 RPC.

### 3.1 — `createDurableNonceAccount`

```js
export async function createDurableNonceAccount(payerKeypair, rpcUrl) {
    // Creates a nonce account funded by payer
    // Returns: { nonceAccount: PublicKey, nonce: string }
    // Nonce account authority = payer
    // Cost: ~0.0015 SOL rent
}
```

### 3.2 — `buildTransactionWithNonce`

```js
export async function buildTransactionWithNonce(nonceAccount, nonce, instructions) {
    // Builds a transaction using stored nonce instead of recent blockhash
    // Valid indefinitely (until nonce is advanced by broadcast)
    // Returns: Transaction (unsigned)
}
```

### 3.3 — `advanceNonce` (called by bridge after broadcast)

```js
export async function advanceNonce(nonceAccount, authorityKeypair, rpcUrl) {
    // Rotates the nonce so the account can be reused
}
```

### 3.4 — Integration with `sendDirectXNT`

In `xchat.js` `sendDirectXNT`, detect Reticulum contact:

```js
if (contact.type === 'reticulum' && state.walletKeypair) {
    // Build tx with durable nonce
    const { nonceAccount, nonce } = loadStoredNonce(); // from localStorage
    const tx = await buildTransactionWithNonce(nonceAccount, nonce, paymentInstructions);
    tx.sign(state.walletKeypair);
    const signedTxB64 = b64encode(tx.serialize());

    // Send signed tx blob to Reticulum user via bridge
    // They forward it when their bridge node reaches internet
    await xchatSendMessage(from, to, {
        type: 'xchat-deferred-payment-v1',
        signedTx: signedTxB64,
        amount: amountXnt,
        nonceAccount: nonceAccount.toBase58(),
    });
    showToast('Payment signed and sent — will settle when relay reaches X1 network', 'info');
}
```

UI shows a distinct "pending settlement" state for deferred payments.

---

## Phase 4 — Relay Extension (server.js)

**Minimal changes** — bridge uses the existing relay API. One small addition:

### 4.1 — Bridge registration flag

In `POST /api/identity`, accept an optional `isRelay: true` flag that marks the identity as a bridge. This allows:
- `GET /api/agents` to list bridges alongside agents
- `/.well-known/xchat-agent.json` to advertise bridge address

No security change — bridge still requires Ed25519 sig like any identity.

### 4.2 — Message metadata passthrough

In `POST /api/relay` and WebSocket delivery, pass through `reticulumFrom` and `reticulumAddr` fields in the message envelope so `xchat.js` can detect cross-protocol messages without inspecting the encrypted blob.

---

## Phase 5 — Docker / Deployment

### 5.1 — `docker-compose.yml` bridge service

```yaml
bridge:
  build: ./xchat-reticulum-bridge
  restart: unless-stopped
  environment:
    - XCHAT_RELAY_URL=${PUBLIC_URL:-http://relay:4000}
    - BRIDGE_SIGN_KEY=${BRIDGE_SIGN_KEY}
    - X1_RPC_URL=${X1_RPC_URL:-https://rpc.testnet.x1.xyz}
  volumes:
    - bridge-data:/app/bridge_storage
  depends_on:
    - relay
```

### 5.2 — `relay.env.example` additions

```bash
# ── Reticulum Bridge (optional) ────────────────────────────
# Set these to enable the xChat↔Reticulum bridge
# BRIDGE_SIGN_KEY=<hex Ed25519 private key for bridge identity>
# X1_RPC_URL=https://rpc.testnet.x1.xyz
```

### 5.3 — `install.sh` bridge option

Add `--with-bridge` flag that installs Python 3.11+, `pip install rns lxmf`, and starts the bridge as a second systemd service.

---

## Phase 6 — UI Polish (`styles-additions.css` + `xchat.js`)

### 6.1 — X25519 badge style

```css
.x25519-badge {
    background: linear-gradient(90deg, rgba(255,160,0,0.18), rgba(255,100,0,0.10));
    color: #ffb347;
    border: 1px solid rgba(255,160,0,0.35);
    /* same size/shape as existing .pq-badge */
}
```

### 6.2 — Reticulum contact avatar

Reticulum contacts show a radio wave icon (⊕ or custom SVG) instead of the default avatar initial. Add to `.contact-item[data-type="reticulum"] .contact-avatar::before`.

### 6.3 — Deferred payment UI

Payment card for `xchat-deferred-payment-v1` messages:
- Shows "PENDING SETTLEMENT" header in amber
- Shows amount + "Will settle when relay reaches X1 network"
- No explorer link until tx is broadcast (no sig yet)
- On receipt by bridge: bridge sends back a `xchat-payment-settled-v1` message with the tx sig → card updates to normal confirmed state

---

## Phase 7 — Testing Checklist

Before merging:

- [ ] xChat ↔ xChat message unaffected (ML-KEM path unchanged)
- [ ] xChat → Reticulum contact: X25519 badge shown, message encrypted, bridge routes
- [ ] Reticulum → xChat: bridge receives LXMF, forwards blob, xChat decrypts
- [ ] Bridge cannot decrypt payload (verify no private key present)
- [ ] `deriveX25519Priv` / `deriveX25519Pub` match outputs from `edwardsToMontgomeryPriv/Pub` (same functions)
- [ ] Durable nonce transaction is accepted by X1 testnet RPC
- [ ] Deferred payment UI shows correct pending/settled states
- [ ] Version bumped in index.html + xchat.html
- [ ] No wallet address appears in any Reticulum-side metadata
- [ ] LoRa test: message round-trip over actual LoRa hardware (if available)

---

## Dependency Map

```
Phase 0 (crypto exports)
  └─→ Phase 1 (xchat.js contact type + encryption routing)
        └─→ Phase 3 (durable nonce in sendDirectXNT)
        └─→ Phase 6 (UI polish)

Phase 2 (Python bridge daemon) — independent, can be built in parallel
  └─→ Phase 4 (relay extension — minimal, unblocking bridge registration)
  └─→ Phase 5 (Docker/deploy)

Phase 7 (testing) — requires all phases complete
```

Phases 0+1 are ~200 lines of JS. Phase 2 is ~500 lines of Python. Neither touches existing message crypto — they add a parallel code path.

---

## Open Questions (decide before execution)

1. **Bridge identity bootstrap:** Does the bridge generate its own keypair independently, or does the relay operator derive it from a seed phrase? Recommendation: generate independently (not wallet-linked) and store in `data/bridge-identity.json`.

2. **Reticulum user registration flow:** How does a Reticulum user tell the bridge their xChat target contactId? Options:
   - A: They announce it in an LXMF field when first contacting the bridge
   - B: xChat user shares a QR code containing both contactId + Reticulum address
   - Recommendation: B — user-initiated, no unsolicited registration

3. **Multi-bridge routing:** If two relays both run bridges, which bridge routes a given message? Options:
   - A: Each Reticulum user is registered to exactly one bridge (their "home bridge")
   - B: Federation — bridges gossip Reticulum↔contactId mappings to each other
   - Recommendation: A for v1, B as future work

4. **Payment settlement confirmation:** When bridge broadcasts a deferred tx, it needs to notify the xChat sender. Options:
   - A: Bridge sends a `xchat-payment-settled-v1` message via relay
   - B: xChat client polls `getSignatureStatus` when it gets connectivity
   - Recommendation: A — bridge does the confirmation work, matches existing payment card update pattern

---

*Plan version: 2026-03-19 — ready to execute after staging test sign-off*
