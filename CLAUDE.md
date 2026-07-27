# xChat PQ — Project Reference

## What this is
Post-quantum encrypted chat on X1 blockchain. No wallet↔identity link. Per-message key freshness (see caveat below — this is **not** forward secrecy in the strict sense). Zero server knowledge. The server is a thin relay — it queues encrypted blobs but never sees plaintext.

> **Correction (2026-07-05 audit):** "Per-message forward secrecy" was the claim here previously. It's inaccurate and has been corrected. See "Identity Key Security Model" below for what's actually true and why.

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

### Identity Key Security Model — audited 2026-07-05

The entire identity (wallet-based **and** soft-wallet/passkey accounts) collapses to **one secret**: a 32-byte seed, or equivalently the 64-byte Ed25519 signature over `IDENTITY_MSG` for extension-wallet users (`deriveIdentity()`, `xchat-pq-crypto.js:48`). Everything else — the ML-KEM-768 keypair, the Ed25519 signing keypair, `contactId`, `pdaSeed`, and the localStorage-encryption key (`deriveStorageKey`) — is deterministically re-derived from that one value via HKDF-SHA256 with distinct `info` strings. This is a deliberate tradeoff: it makes recovery trivial (one seed → the exact same identity, forever, on any device) at the cost of there being no "rotate a compromised subkey" option — compromise of the seed compromises the whole identity permanently. There is no key rotation path today; a leaked seed means creating a brand-new identity from scratch.

**Storage / exposure matrix — who can read what, and how:**

| What | Where | Form | Exposure |
|---|---|---|---|
| Seed (soft wallet, before passkey setup) | `localStorage['xchat-soft-seed']` | **Plaintext** base58 | Any same-origin JS (XSS); survives browser restart; gone only on explicit logout/clear |
| Seed (after passkey protection) | `localStorage['xchat-passkey-seed']` | AES-256-GCM ciphertext | Useless without a fresh WebAuthn assertion — the AES key is never itself stored, only re-derived per login (see below) |
| Derived session keys (`mlKemSecretKey`, `signPrivKey`, etc.) | `sessionStorage['xchat-pq-identity']` | **Plaintext** (base64 JSON) | Any same-origin JS for the life of the tab; cleared on tab close, never sent anywhere |
| Wallet signature / seed | Network (relay) | **Never sent** | `relayAnnounceIdentity`/`xchatRegisterKey` only transmit `{ contactId, mlKemPubKey, signPubKey, sig }` — public fields plus a signature proving key ownership, verified server-side (`server.js:1224`, `verifyEd25519`) before it's ever trusted. Server never receives, stores, or could reconstruct the seed. |

The plaintext-in-storage exposure (soft-wallet seed pre-passkey, and derived keys in sessionStorage always) is an accepted, already-documented tradeoff — not a bug — but it does mean **any XSS on this origin is a full identity compromise**, not just a session hijack. There's no additional sandboxing beyond same-origin.

**Passkey protection (`passkeyProtectSeed`/`passkeyDecryptSeed`/`_passkeyGetPRF`, `xchat.js:5566-5659`):**
- Uses the WebAuthn **PRF extension**: `navigator.credentials.create()` with `residentKey:'required'`, `userVerification:'required'`, and a fixed all-zero 32-byte PRF salt. The salt doesn't need to be secret — it only needs to be consistent, since the actual security comes from the credential's hardware-bound private key, and each AES-GCM encryption still uses a fresh random 12-byte IV (`crypto.getRandomValues`), so key/nonce reuse isn't a concern despite the fixed salt.
- On platform authenticators (Touch ID, Face ID, Windows Hello, Android fingerprint), the FIDO2 private key is generated and held inside the **Secure Enclave** (iOS) / **TEE or StrongBox** (Android) — non-exportable per the WebAuthn spec, never exposed to the browser, OS, or this app in raw form. The app only ever receives signed assertions and the PRF-derived symmetric secret.
- **Caveat on "hardware-bound":** if the user has passkey sync enabled (iCloud Keychain / Google Password Manager), the *credential* itself syncs across their own devices under Apple's/Google's own end-to-end encryption — so it isn't strictly bound to one physical chip in that case, though it's still never exposed to this app or any website.
- **Caveat on origin binding:** `rp.id = location.hostname` — a passkey created while using `https://kryptark.com` is scoped to that exact hostname and will **not** work on `https://193.34.212.186:9443` (the dev relay) or vice versa; different origin, different RP ID. Worse, WebAuthn's spec generally does not permit bare IP addresses as a valid RP ID at all, so passkey *creation* likely fails outright on the IP-only dev relay in spec-compliant browsers — the same underlying "canonical HTTPS origin matters" issue as the `crypto.subtle`/self-signed-cert finding from earlier today, now showing up in a second feature.
- If the authenticator doesn't support the PRF extension (older Safari versions notably), `passkeyProtectSeed` fails gracefully — returns `false`, keeps the plaintext seed, no error surfaced to a dead end (user can still use the recovery key).

**Recovery key gap (not yet fixed):** `importRecoveryKey` (`xchat.js:5699`) validates only that the input base58-decodes to exactly 32 bytes — there's no embedded checksum (unlike a BIP39 mnemonic, which has one). A corrupted or mistyped key that still happens to be 32 bytes silently derives a *different, valid-looking* identity with no error. Flagged, not fixed — would require a recovery-key format change (backward-compat break for already-issued keys), a scope decision for the maintainer, not something to change unasked.

**Why this connects to the "forward secrecy" correction above:** live message encryption (`xchatEncapsulate`/`xchatDecapsulate`, `xchat-pq-crypto.js:171-186`) KEM-encapsulates to the recipient's **static** ML-KEM-768 public key — the same key re-derived from their one seed, forever. Each message gets a fresh KEM ciphertext and fresh derived shared secret (no reused shared secret across messages), which does give real per-message semantic security and ciphertext unlinkability — but decapsulation only ever needs that one long-term secret key. There is no ratchet and no per-message key deletion. That means **identity compromise (seed theft) retroactively decrypts every message ever sent to that identity that an attacker also captured** (e.g. from relay logs, from an intercepted IPFS archive, or from a malicious/compromised relay operator who logged traffic). That is the textbook opposite of forward secrecy — the scheme's real property is "fresh KEM ciphertext per message" (good for post-quantum resistance and unlinkability), not "past messages survive a future key compromise" (which strict forward secrecy requires, typically via a ratchet). Actual forward secrecy would need per-message or per-session ephemeral keys that get deleted after use on both sides — a real protocol addition, not a doc fix, and out of scope for this pass unless you want to scope it separately.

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
- See "Identity Key Security Model" above for the full audit — origin-binding caveat, no-checksum gap, and storage exposure matrix

#### Enable passkey later + passkey-direct signup/signin (added 2026-07-06)
Two gaps found from a user unable to set up Face ID/Fingerprint on mobile after already
creating a no-wallet account:
- **"Enable Face ID / Fingerprint" was only ever offered once, at initial signup** — if
  skipped then, there was no way to turn it on later. Added `window.enablePasskeyForCurrentAccount()`
  + `#enablePasskeyItem` in the wallet dropdown (`toggleWalletDropdown` calls
  `window.updateEnablePasskeyMenuItem()` each time it opens to recompute visibility). Only
  shown when eligible: `window.PublicKeyCredential` exists, `!hasPasskey()`, and a plaintext
  `SOFT_SEED_KEY` is still present (i.e. a soft-wallet account that hasn't protected itself
  yet — nothing to wrap for extension-wallet accounts, which never expose a raw seed to this app).
- **New, separate "sign up directly with Face ID / Fingerprint" account type** — distinct from
  the wrap-an-existing-seed mechanism above. `derivePasskeySeed(prfOutput)`
  (`xchat-pq-crypto.js`, `HKDF-SHA256(ikm=prfOutput, info='xchat-passkey-direct-identity-v1')`)
  derives the 32-byte identity seed **directly** from the WebAuthn PRF output — there's no
  independently-generated seed to store/wrap at all. `window.signUpWithPasskeyDirect()`
  creates the credential and feeds the resulting seed into the *existing*
  `_showSoftWalletSetupPanel`/`finishSoftWalletConnect` flow unchanged (same one-time
  seed-backup confirmation, same faucet+on-chain-registration path) — `finishSoftWalletConnect`
  checks a `window._passkeyDirectPending` flag to skip the (now redundant) passkey-wrap offer
  at the end and delete the plaintext `SOFT_SEED_KEY` once confirmed, setting
  `PASSKEY_DIRECT_FLAG_KEY` (`'xchat-passkey-direct'`) instead.
  - **This is what actually fixes cross-device sign-in** (the older wrap mechanism never did —
    see the "Identity Key Security Model" audit above): since the seed is deterministic from
    the *credential's* PRF output rather than from a locally-encrypted blob, any device that
    can complete a WebAuthn assertion for that credential re-derives the exact same identity —
    including a credential synced via iCloud Keychain / Google Password Manager onto a brand
    new device that has never opened this site before (same origin only — the RP-ID caveat in
    the security-model notes still applies unchanged).
  - `window.signInWithPasskeyDirect()` — sign-in for an *existing* passkey-direct account,
    reachable from a link on the connect screen regardless of local device state (unlike the
    quick-return `#passkeyDirectLoginBtn`, which only appears when `tryAutoReconnect` detects
    `PASSKEY_DIRECT_FLAG_KEY` locally). Calls `navigator.credentials.get()` with **no
    `allowCredentials` restriction** so the platform can surface any matching resident
    credential, including ones synced in from a different device — the whole point of this
    flow. Uses `PASSKEY_DIRECT_CRED_KEY` (cached credential ID) to skip the account picker on
    repeat visits from the *same* device, but that cache is a pure UX convenience, not a
    security dependency.
  - **Deliberately never persists the raw seed to localStorage past the one-time backup
    confirmation** — every subsequent sign-in re-derives it fresh from a live biometric
    assertion (`connectSSE`/`initArchive`/`anchorPendingCids` still run exactly once via
    `_completeSoftWalletLogin`, not duplicated the way the older `passkeyLogin()` happens to —
    noticed but left `passkeyLogin()` alone, out of scope for this pass). This is a genuinely
    lower plaintext-at-rest exposure than the wrap flow, which still keeps its ciphertext
    (not plaintext, but still a stored secret) in localStorage indefinitely.
  - `_completeSoftWalletLogin(toastMsg)` now takes an optional toast message — was hardcoded
    to "Account created!" even on a plain resume/sign-in, fixed for the new direct-signin path
    and the pre-existing "resume soft wallet after logout" branch in `connectSoftWallet`
    ("Welcome back ✓" instead).

#### Connect-screen consolidation — two rounds (2026-07-06)
**Round 1** collapsed the standalone "Sign up with Face ID/Fingerprint" button and a separate
"already have an account? sign in" link into one `window.passkeyDirectSignUpOrIn()` (tries
`navigator.credentials.get()` with no `allowCredentials` first — discover an existing resident
credential for this origin, the actual cross-device case — falling back to
`signUpWithPasskeyDirect()` only if that fails/cancels; shares `_finishPasskeyDirectSignIn`
with `signInWithPasskeyDirect` so it never prompts twice). This still relied on
`tryAutoReconnect` toggling individual buttons' `display` style ad hoc for the "returning
device" case, though.

**Round 2 — full redesign, after a user on mobile with an existing passkey account still saw
all 5 buttons at once.** Root cause: the ad-hoc show/hide approach was inherently fragile —
several different code paths (page-load feature detection, `tryAutoReconnect`'s two
early-return branches) each independently poked at individual buttons' `display` style, and it
was too easy for one of them to not run, or run against stale assumptions, leaving extra
buttons visible. Replaced entirely with `async function renderConnectScreen()` — the single
place that decides what the connect screen shows, called once from `DOMContentLoaded`. No more
static passkey buttons in `index.html` at all; `#connectPrimary` and `#moreConnectOptionsPanel`
are empty containers, populated fresh by this function from current device/account state:
- **Device already has a passkey account** (checked the same way as before —
  `PASSKEY_DIRECT_FLAG_KEY` or `hasPasskey()`, each requiring `!SOFT_SEED_KEY`) → exactly one
  button, "Sign in with Face ID / Fingerprint". Connect Wallet / Continue without wallet /
  Restore from recovery key all move behind a small cyan key-icon button
  (`#moreConnectOptionsBtn`, top-right corner of `.connect-card`, `position:absolute`) that
  reveals `#moreConnectOptionsPanel` — the literal "key icon in the corner" the user suggested.
- **No local account, but `PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()`
  resolves true** (an actual platform authenticator is present — Face ID/Touch ID/Windows
  Hello/Android biometrics, not just "this browser implements the WebAuthn API") → Connect
  Wallet + Sign up with Face ID / Fingerprint as the two headline options; Continue without
  wallet + recovery key behind the key icon.
- **No local account, no platform authenticator** (typical desktop) → classic Connect Wallet +
  Continue without wallet, Face ID never mentioned anywhere — satisfies "there's no
  fingerprint on desktop, these options shouldn't even appear."
- `tryAutoReconnect` now only does two things: silently resume a soft-wallet account (frames
  the whole connect overlay never being shown at all, unchanged from before), or early-return
  for a passkey account (`renderConnectScreen` already rendered the right button for that case
  independently — no button-toggling left in this function at all).
- Fixed a latent bug found while touching this: `signInWithPasskeyDirect` looked up
  `#passkeyDirectSigninBtn` for its loading-state text, but the actual button (both before and
  after this redesign) has always been `#passkeyDirectLoginBtn` — the ID never matched, so that
  particular loading-state text update was silently a no-op the whole time.
- Also fixed: the "Connect Wallet" button rendered inside `#moreConnectOptionsPanel` (the
  passkey-account case) needs `id="connectBtn"` too — `updateConnectOverlay`/wallet-not-found
  handling both look up that exact ID for signing-in-progress feedback; missing it there would
  have made "Connect Wallet" silently lose its progress-text updates whenever reached from
  behind the key icon.

#### Minimized call size (2026-07-06)
Default minimized size bumped from 200×150 (1:1) / 220×160 (group) to 320×240 / 340×260, and
both `.call-minimized` rules got `resize: both` with sane `min-width`/`min-height`/
`max-width`/`max-height` (70vw/70vh caps) — a plain native browser resize handle, not a custom
drag implementation. `resize` requires a non-`visible` `overflow`, which both rules already had
(`overflow: hidden`) for the corner-widget clipping, so no conflict there.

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
4. POST encrypted blob to relay via `relayPost()` → relay delivers or queues for recipient
5. **Unsigned messages are dropped** — `if (!payload.sig) return null;` (fatal)

**"Not every message delivered" bug (fixed 2026-07-05)**: the old inline `fetch(...)` in
`xchatSendMessage` only checked `body.delivered === false` — it never checked
`response.ok`/`status`. A 429 rate-limit response (`{error:...}`, no `delivered` field at
all) was indistinguishable from success, so the message silently vanished while the sender's
UI still showed a normal sent checkmark. Fixed by a shared `relayPost(body)` helper (used by
both `xchatSendMessage` and `xchatSendGroupMessage`) that checks `res.ok` first, retries once
on 429 with a short backoff, and only reports `delivered`/`queued` from a genuinely
successful response. See also the rate-limit budget bump above — group fan-out made hitting
429 much more likely than it used to be.

### Group Chats / "Arks" (2026-07-05; renamed in the UI 2026-07-25)

**Naming note (2026-07-25):** the user-facing brand for this feature is now **"Ark"**
("Create an Ark", "Ark info", "Leave Ark", FAQ section title, etc.) — chosen to be
distinct from "groups/communities/hubs" and to fit the Kryptark name. This is a
**UI-text-only rename**: internal identifiers are UNCHANGED to avoid a risky, unnecessary
refactor of persisted user data and the wire protocol — `type: 'group'` (stored in every
persisted contact object; renaming would need a migration), `isGroupKey()`, `groupId`,
the `group:` convKey prefix, and the wire markers (`__GROUP_INVITE__:`,
`__GROUP_MEMBER_ADDED__:`, `__GROUP_MEMBER_REMOVED__:`) all still say "group" in code,
storage, and on the wire. When touching this feature: user-visible strings (buttons,
modal titles, toasts, FAQ) → "Ark"; code identifiers, log tags, storage keys, wire
protocol → leave as "group". The technical sections below still say "group" throughout
since they're describing the code, not the brand.
Pairwise fan-out — **no shared group key**. A group message is N individually
KEM-encapsulated + AES-GCM envelopes (one per member), reusing `xchatSendMessage`'s exact
crypto path via `xchatSendGroupMessage`, looped over `group.members`. No server changes —
fan-out reuses `POST /api/relay` verbatim; the relay cannot distinguish it from N independent
1:1 sends.
- A group is a `state.contacts` entry keyed by `` `group:${groupId}` `` instead of a contactId
  (`isGroupKey()`), reusing the entire existing sidebar/conversation-switching/message-storage
  pipeline unchanged.
- Signature binds to the shared `groupId` (`payload.groupId`, inside the AES-GCM-authenticated
  payload) instead of the recipient's own contactId — same signature verified identically by
  every member.
- `__GROUP_INVITE__:` / `__GROUP_MEMBER_ADDED__:` / `__GROUP_MEMBER_REMOVED__:` are control
  messages sent via the normal 1:1 path (same convention as `__REACTION__:`/`__EDIT__:`).
- **Why pairwise fan-out over a shared/Megolm-style group key**: member removal needs no
  re-keying — a removed member just stops being included in future fan-out. Tradeoff: doesn't
  scale to large channels (O(N) per message), and the relay can observe timing correlation
  across a group's fan-out sends (traffic-analysis caveat, not fixed).
- **Invites require explicit accept/decline** (`state.pendingGroupInvites`, persisted per-wallet
  via `lsSet`) — receiving `__GROUP_INVITE__:` no longer auto-joins; it shows a toast + a
  "Group invites" sidebar badge (`updatePendingInviteBadge()`). `acceptGroupInvite(groupId)` /
  `declineGroupInvite(groupId)`. An invite for a group you're *already* in (roster refresh —
  someone else was added/removed) is applied directly, no re-accept needed — only genuinely
  new invites are held for confirmation.
- **Messages sent before the invite is accepted — buffered, not lost** (fixed 2026-07-05, two
  parts): if the creator sends a group message before an invited member has accepted, that
  member's `processIncomingMessage` has no local group record to route it into yet. It used to
  hit the fail-closed "unknown local group" branch and drop the message *permanently* — the
  relay had already delivered it, the loss was purely client-side, with no way to recover it
  later. Part 1: buffer into `state.pendingGroupMessages` (persisted per-wallet) instead of
  dropping, merged into history — sorted by timestamp — the moment `acceptGroupInvite()` runs;
  declining discards the buffer. Part 2 (the one that made buffering flaky rather than
  reliable): the first version only buffered when `state.pendingGroupInvites.has(payload.
  groupId)` was already true — i.e. only if the invite had *already* been processed. But the
  invite and any subsequent group message are two independent relay deliveries with no
  ordering guarantee between them; a message sent soon after group creation can easily arrive
  and get processed before its own invite does. When that happened, the ordering check failed
  and the message was dropped anyway — "works sometimes, not others" depending purely on
  delivery timing. Fixed by buffering unconditionally for any unknown group (bounded — 20
  distinct pending groupIds, 200 messages each — so spamming bogus groupIds can't grow this
  indefinitely), regardless of whether the invite has been seen yet; whichever arrives first,
  the group gets reconciled once the invite is accepted. The invite card also shows "N messages
  waiting" (`renderGroupInvitesList()`, reads the buffer directly so it's correct regardless of
  arrival order) so there's a visible reason to accept promptly. Genuinely unknown groups
  (truly never invited, or already left, and never will get an invite) just sit capped and
  unused rather than growing forever.
- **Group member panel**: right-click a group's sidebar row → "Group info" / "Leave group"
  (`showGroupSidebarCtxMenu()`, `#groupSidebarCtxMenu` — same `.ctx-menu`/`.ctx-item` pattern as
  message right-click). `leaveGroup(groupKey)` fans out `__GROUP_MEMBER_REMOVED__:` (with your
  own contactId) to the remaining members, then deletes the group locally — no re-keying
  needed, same reasoning as removal above. **Not** in `#chatStatus`/`.chat-header` — that whole
  container is `display:none !important` (legacy, kept only so JS references don't crash; see
  "Chat header is hidden" note below) — first attempt at this put the trigger there and it was
  invisible. Also not in the "+" plus-menu (moved out per user preference — right-click matches
  how message actions already work). Plus-menu still hides Voice call/Video call for groups
  (calls aren't implemented there yet).
- **Group files (`xchat-file-v3g`)**: no per-recipient KEM wrap — a random AES key encrypts the
  file once (single IPFS upload), and the raw key travels embedded in the message content,
  which is itself already individually AES-GCM-encrypted per member by `xchatSendGroupMessage`.
  Named `v3g` (not e.g. `xchat-file-group-v1`) so it still matches the existing
  `startsWith('xchat-file-v')` checks used for rendering/forwarding elsewhere in the codebase.
  See `ipfs-upload.js` → `encryptAndUploadGroupFile`/`fetchAndDecryptGroupFile`.
- **Fan-out is concurrent, not sequential**: `xchatSendGroupMessage`, `createGroup`'s invite
  send, and `leaveGroup`'s removal notice all originally used `for (...) { await fetch(...) }`
  — a sequential await-in-a-loop, so total latency scaled linearly with group size (each
  member added a full network round-trip to the wait). All three now use
  `Promise.allSettled(...)` to fire every member's request concurrently. `createGroup` also now
  toasts if a specific member's invite send fails, instead of only `console.warn`-ing it.
- **1:1 v3 files — sender couldn't decrypt their own sent file** (fixed 2026-07-05, two-part
  bug): a v3 file's KEM ciphertext (`kemCt`) only decapsulates correctly with the *recipient's*
  secret key — the sender has no way to re-derive the fileKey from it afterward. Part 1:
  `encryptAndUploadV3` now also returns `senderFileKey` (the plaintext fileKey, base64), and
  `xchatDownloadIpfsFile` uses `fetchAndDecryptV3WithKey(attachment)` when it's present instead
  of trying KEM decapsulation. Part 2 (the one that made the first fix a no-op): `window.
  sendMessage` used one shared `finalContent` string for both the wire payload AND
  `message.content` (the locally-stored/re-rendered copy) — stripping `senderFileKey` before
  transmission also stripped it from local storage. Worse, `renderMessages()` reconstructs
  `fileData` by re-parsing `msg.content` on every render (`fileData = parsed.file ||
  fileData`), which unconditionally overrides `msg.file` — so even correctly setting
  `message.file.senderFileKey` had no effect, since the render path never looks at it. Fixed by
  computing two separate strings: `wireContent` (stripped, actually encrypted/sent) and
  `localContent` (full, stored as `msg.content` for our own history). Group files (`v3g`)
  never had this bug — the raw key was always embedded already, no separate wire/local split
  needed there.
- **Not yet implemented**: IPFS archive / on-chain anchor for group conversations (relay +
  localStorage only for now), typing indicators, per-member read receipts, any cryptographic
  enforcement of membership changes (soft/client-side only — `leaveGroup`/add/remove are
  advisory notices, not access control).
- Full architecture + rationale: `PLAN.md` → "Group Chats".

### Offline Message Queue
- `pq_message` type queued when recipient offline (7-day TTL, max 200/contactId)
- Queue flushed immediately on WebSocket connect; other types (typing, read receipts, signals) dropped if offline
- Relay response: `{ ok, delivered, queued }` — client shows error only if both false

### IPFS Message Archive (xchat-archive.js)
- **v2 (current) — PQ-safe:** `convKey = HKDF-SHA256(ikm=mySignPrivKey, salt=theirSignPubKey, info='xchat-archive-v2')` — self-derived, no DH or KEM; each party derives from their own signing key independently
- Old v1 X25519 archives fail AES-GCM auth on restore and are silently skipped
- `archiveAllPending(false)` — periodic 10-min timer, no wallet popup, IPFS only; `archiveAllPending(true)` — logout path, IPFS + on-chain anchor
- `anchorPendingCids()` at login anchors any CIDs in localStorage that weren't yet anchored (force-quit recovery, same device)
- `tryRestoreFromIPFS(contactId)` — called when a chat has no local messages; reads on-chain PDA → follows CID linked list → decrypts and loads
- `fetchFromIPFS` enforces 10 MB response cap
- **IPFS uploads still primarily go to `vault.x1.xyz`** — reads fall back across a gateway list (client `IPFS_GATEWAYS`, including the connected relay's own pinned copy) and uploaded CIDs are re-pinned to the relay's local IPFS node via `POST /api/pin`. Replacing the upload target itself is still deferred — see PLAN.md.

#### Message recovery — when it works and when it doesn't
| Scenario | Recovery | Why |
|---|---|---|
| Clean logout → any device | ✅ Full | On-chain anchor written at logout; new device reads PDA |
| Cookie clear after clean logout | ✅ Full | On-chain anchor already written |
| Force-quit → same device | ✅ Full | localStorage intact; `anchorPendingCids` catches up at next login |
| Force-quit → new device | ✅ Full | `anchorPendingCids` falls back to the relay-backed archive hint (`GET /api/archive-hint/:contactId`) when localStorage is empty |
| Cookie clear without logout | ✅ Full | Same relay-hint fallback |

**Implemented:** relay-backed CID hint — client POSTs `{contactId, cid, seq, sig}` to `POST /api/archive-hint` (Ed25519-signed) after every periodic IPFS upload (`postArchiveHint` in xchat-archive.js); `anchorPendingCids` queries `GET /api/archive-hint/:contactId` per known contact as a fallback source when localStorage is empty, before the on-chain anchor step. Trust model: relay sees only contactId + CID (a hash) + seq — never message content or who you're talking to.

#### Fee model for archive anchoring
- **Login:** `anchorPendingCids` fires `storeMessageCid` on-chain **only if** there are unanchored CIDs in localStorage. Returning user with nothing pending = **no fee**.
- **Logout:** one `storeMessageCid` tx per conversation with new messages since last archive. No new messages = **no fee**. Fees are fractions of a cent each.
- **Periodic archive (every 10 min):** IPFS upload only, no chain tx, **no fee, no wallet popup**.
- **The relay pays nothing** — CID hint store is just a string in RAM/disk.

### File Transfer (E2E, IPFS)
- **v3 (current) — PQ-safe:** ML-KEM-768 key exchange; `xchatEncapsulate(recipientMlKemPubKey)` → `{ kemCt, sharedSecret }`; `kemCt` (1088 B) embedded in message payload; recipient calls `xchatDecapsulate(kemCt, myMlKemSecretKey)`
- v3 (≤5MB): single blob `{ type:'xchat-file-v3', cid, iv, kemCt }`
- v3 (>5MB): `{ type:'xchat-file-v3', chunks:[{cid,iv}], kemCt }` — one KEM covers all chunks; per-chunk keys via `deriveV3ChunkKey(fileKey, chunkIndex)`
- v1/v2 (legacy, backward compat only): X25519 ECDH — `fetchAndDecrypt` handles all three formats
- Vault files: `HKDF(privateKey, 'x1-bookmark-v1')` — owner-only; X25519-derived but self-encrypted so effectively PQ-safe (HKDF-SHA256 with 256-bit key)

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
| xchat_sovereign (relay + X1NS) | `DdyU28aFeSqUgiD3bLdck7Gzv7AvqpdgT9Yw1doiwWH8` | **X1 mainnet** | Relay registry + X1NS name records |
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

### Payments in groups (added 2026-07-06)
A group has no wallet of its own — `sendDirectXNT` derives a stealth address from the
recipient's `signPubKey`, and a group's `state.contacts` entry has none (only individual
members do). The **Request** tab already worked in groups with zero changes needed: it's just
a normal message (`__PAYMENT_REQUEST__:...`) sent via the existing group fan-out path, and the
card's "Pay" button (`renderMessageContent`) was already using `req.recipientContactId` (the
requester's own contactId, embedded at creation time) rather than `state.activeChat` — so
paying an existing request always correctly targeted one specific person, group or not. Only
**Send** needed a fix: `openPaymentModal()` now shows a member picker
(`renderPaymentGroupRecipientList()`, reuses the `.group-member-row` styling from the New
Group modal) when `isGroupKey(state.activeChat)`, and `sendDirectPayment()` reads the checked
radio instead of defaulting to `state.activeChat`. Before this fix, clicking "Payments" in a
group crashed with `pointHex must be hex string or Uint8Array` inside `deriveStealthAddress` —
the "Payments" plus-menu item had never been gated for groups the way Voice/Video call were,
so it was reachable but not functional.

### Group video/voice calls (mesh) — added 2026-07-06
Built on the exact same signaling transport (`/api/signal`) and TURN/STUN setup as 1:1 calls
(`xchat-calls.js` — 1:1 code above is untouched). **Mesh architecture, not an SFU**: every
participant opens a direct `RTCPeerConnection` to every other participant — no new server
component. Reasonable for small groups (roughly up to 5–6 active participants; CPU/bandwidth
scales with N per participant). An SFU (media-relay server everyone sends one stream to)
would scale further but needs standing up a whole new server-side service — deliberately out
of scope unless groups turn out to regularly run larger than that.

**State**: a second, parallel `groupCallState` object alongside the 1:1 `callState` (not
unified into one structure — group calls are semantically different enough — multiple
simultaneous peer connections, a dynamic roster — that forcing both into one shape would add
complexity without real benefit). `groupCallState.peers` is a `Map<contactId, {pc, name,
connected, disconnectTimeout}>`. `isInAnyCall()` checks both, so a 1:1 call and a group call
can never be active simultaneously (each start/incoming-call path checks this uniformly).

**Discovery protocol** (why a late joiner learns about people who joined *before* them,
without O(N²) messages): starting a call fans out `group-call-invite` to every group member;
becoming active (starter or accepter) fans out `group-call-join` once. On receiving a
`group-call-join` for a call I'm active in, from someone I don't have a connection to yet: I
echo my *own* `group-call-join` directly back to them (targeted, not re-fanned to the group)
so they learn about me even if I joined before they did, then a tie-break
(lexicographically-smaller contactId sends the offer) decides who initiates the actual
`RTCPeerConnection`. `greeted: Set` tracks who's already been echoed to, per call — cleared
per-peer on leave so a rejoin within the same still-running call gets re-greeted correctly.

**Signal types** (all via the existing `sendSignal`/`/api/signal`, just new `type` values):
`group-call-invite`, `group-call-join`, `group-call-offer`, `group-call-answer`,
`group-call-ice`, `group-call-leave`. `processCallSignal` dispatches anything starting with
`group-call-` to `handleGroupCallSignal` before falling through to the existing 1:1 switch.

**UI**: `#groupCallIncomingOverlay` / `#groupCallActiveBar` (index.html) — reuses the generic
`.call-overlay`/`.call-action-btn`/`.call-ctrl-btn` classes from 1:1 calls, but the active
view is **always fullscreen with a tile grid** (`#groupCallTiles`, CSS grid,
`auto-fit`/`minmax`) even for voice-only calls, unlike 1:1's compact-strip-vs-fullscreen
split — a multi-participant roster needs the room regardless of call type. Each tile shows
either a `<video>` or an avatar+initials placeholder (`.gct-avatar`) while that peer's stream
hasn't arrived yet (`.gct-connecting`). The incoming-call UI shows the **group's name**
prominently (`groupCallState.groupName`, sourced from the group's own name set at creation —
groups already require a name, see "Group Chats" above; this was about surfacing it clearly
in the call UI, not adding a new naming requirement).

**Entry point**: the "+" menu's Voice call/Video call items now call
`window.dispatchCallClick(isVideo)` (not `window.startCall` directly) — it checks
`isGroupKey(state.activeChat)` and routes to `startGroupCall` or `startCall` accordingly. Both
items are shown for groups now (previously hidden — see "Payments in groups" above for the
same pattern with the Payments item).

**Not implemented**: screen sharing, active-speaker highlighting, an explicit "busy" signal
for group invites (a second invite while already in a call is just silently ignored — no
courtesy decline sent back), and no delivery-acknowledgment/retry for call signals the way
regular messages have (`sendDurableEnvelope`) — call signaling stays best-effort like 1:1
calls always have been, consistent rather than over-engineered for something this ephemeral.

**Fixed shortly after shipping (2026-07-06, same day)**:
- **Black video tile bug**: `attachRemoteVideo`/`attachGroupTileStream`/`attachLocalVideo`
  used `vid.play().catch(() => {})` — some browsers' autoplay policy silently blocks
  non-muted `<video>`/`<audio>` playback if enough async time (offer/answer/ICE negotiation,
  which can take a few seconds) passed since the last genuine user gesture (the Answer/Join
  click). The rejection was swallowed completely: `srcObject` was attached correctly,
  playback just never started — a black tile with working audio-only, or nothing at all.
  Fixed with the standard workaround (`playMediaRobust()`): start muted (autoplay for muted
  media is reliably allowed everywhere), play, then unmute immediately after — unmuting an
  already-playing element doesn't need another gesture. If `.play()` is still rejected, it's
  retried on the next real click/touch anywhere on the page (`retryBlockedMediaPlays`).
- **Add member to an existing group**: `window.addGroupMember(groupKey, contactId)` — "+ Add
  member" button in the Group Members modal (`openAddGroupMemberModal`/
  `submitAddGroupMembers`). Sends the new member a full `__GROUP_INVITE__:` (identical
  mechanism to group creation) and fans `__GROUP_MEMBER_ADDED__:` out to existing members —
  that control message's *receive*-side handling already existed in
  `processIncomingMessage`, it simply had no sender-side trigger until now.
- **Call history in chat**: `__CALL_EVENT__:{event, isVideo}` — a normal message (reuses
  `xchatSendGroupMessage`/`xchatSendMessage` via a new `window.xchat.sendCallEventMessage()`
  bridge, since `xchat-calls.js` is a separate non-module script with no direct access to
  those). Sent on `group-call` started/joined/left; rendered as a small italic line
  ("Started a call" / "Joined the call" / "Left the call") via `renderMessageContent`. This
  is *why* it needed to be a real durable message and not just a `/api/signal` call signal —
  people who weren't on the call at all still see it happened, in their normal chat history,
  reliably (via the same delivery-ack+retry path as any other message).

### Other fixes this batch (2026-07-06)
- **"Group invites" badge could stay stuck visible with zero pending invites**: root cause
  not fully pinned down, but `updatePendingInviteBadge()` is now also called from
  `updateContactsList()` (far more frequently than the specific accept/decline/receive call
  sites), so the badge can no longer drift out of sync with the true count for long.
- **Search bar and Delete-contact were unreachable** — same root cause as the calls/payments
  gap: `injectSearchButton()`'s search icon and the old "Copy address"/"Delete conversation"
  buttons all lived inside `.chat-header-actions`, which is `display:none !important` (see
  "Chat header is hidden" above). Added a proper right-click menu on a 1:1 contact's sidebar
  row (`showContactSidebarCtxMenu`, `#contactSidebarCtxMenu` — same pattern as the group
  sidebar context menu) with Copy address / Search messages / Delete conversation, all
  calling the pre-existing (already correct, just unreachable) functions.
- **Mobile: tap outside the open contacts panel to close it** — a plain `document`
  click-listener in index.html's inline script, gated to `window.innerWidth <= 768`, ignoring
  clicks inside the panel itself or on the nav icon (which has its own toggle).
- **Modal open/close animation** — every modal in the app previously snapped instantly via
  `display:none`/`flex` with zero transition. `.modal-overlay` now stays `display:flex`
  always and animates `opacity` + a `transform: scale/translateY` on `.modal` instead
  (`display` itself isn't animatable), with `pointer-events:none` while hidden so an
  invisible-but-present overlay can't eat clicks.

### Follow-up fixes, same day (2026-07-06, later batch)
- **"Add member" reported as still not working — root cause was discoverability, not the
  feature.** `addGroupMember`/"+ Add member" (above) was correct and curl-verified, but its
  only entry point was `openGroupMembersModal()` reached via right-click on the group's
  sidebar row (`showGroupSidebarCtxMenu`). Right-click has no first-class mobile equivalent —
  it depends on the browser's native long-press-triggers-contextmenu behavior, which is
  inconsistent across mobile browsers (timing-sensitive, sometimes shows the OS's own menu
  first, sometimes doesn't fire at all in a PWA context). Added a **"Group info" item to the
  "+" plus-menu** (`#plusGroupInfoItem`, tap-based, shown only when `isGroupKey(state.activeChat)`
  — toggled in `selectChat`/`selectDemo` the same way `plusPaymentItem` already was) that opens
  the identical `openGroupMembersModal()` — right-click still works too, this is a redundant,
  reliably-tappable path to the same modal, not a replacement.
- **Group calls could ring people who hadn't accepted the group's chat invite yet.** Root
  cause: `group-call-invite` travels over `/api/signal` (fast, best-effort, never queued)
  while the `__GROUP_INVITE__:` chat invite travels over `/api/relay` (delivery-ack+retry,
  can legitimately take several seconds) — no ordering guarantee between the two, so calling a
  group soon after creating it can reach members whose invite hasn't landed, or who simply
  haven't clicked Accept yet. `handleGroupCallInvite` (xchat-calls.js) now sets
  `groupCallState.notYetJoined = state.contacts.get(groupKey)?.type !== 'group'`, and the
  incoming-call UI (`#groupCallIncomingOverlay`) shows an amber "You haven't joined this group
  yet" notice plus a **"Decline & leave this group"** button when true (`window.declineGroupCallAndGroup`)
  — declines the call AND records the groupId in a new `state.declinedGroupIds` Set
  (persisted, `xchat-declined-groups-${wallet}`), so any invite/messages/future call-invites
  for that group are silently discarded from then on (`window.declineGroupId`, checked in the
  `__GROUP_INVITE__:` handler and the group-message-buffering path in
  `processIncomingMessage`). Conversely, **answering** a not-yet-joined group's call now
  best-effort auto-accepts the pending invite too (`acceptGroupInvite` inside
  `answerGroupCall`, no-op if the invite genuinely hasn't arrived yet) so the user isn't left
  in the call with no corresponding group in their sidebar afterward.
  - **Not solved, deliberately deferred**: there's still no way for a group's creator to know
    *which* members have actually accepted before starting a call — acceptance is purely
    local state, never sent back to anyone (`acceptGroupInvite` doesn't notify). The fix above
    is entirely receiver-side (be honest about it, let the recipient opt out cleanly);
    filtering the call's fan-out target list itself would need a new
    accept-acknowledgment message (symmetric to the existing `__GROUP_MEMBER_ADDED__:` /
    delivery-ack patterns) — a real protocol addition, scoped out of this pass.

### Follow-up fixes, same day (2026-07-06, third batch)
- **`__CALL_EVENT__:` showing as raw JSON text instead of "Started a call" etc. — off-by-one
  slice bug.** `'__CALL_EVENT__:'.length` is 15, but both `getMessagePreview` and
  `renderMessageContent` did `content.slice(16)` — one character too many, which chewed into
  the JSON body's opening `{`, so `JSON.parse` threw and the code silently fell through to
  plain-text rendering. Fixed both call sites to slice by `'__CALL_EVENT__:'.length` instead of
  a hardcoded number, so it can't drift out of sync with the prefix string again.
- **"+ Add member" button rendered as an unstyled white browser-default button.** The cyan
  `.confirm-btn` styling was scoped to `.modal-actions .confirm-btn`/`.group-invite-actions
  .confirm-btn`, but that specific button (Group Members modal) is a direct child of `.modal`,
  not `.modal-actions` — so neither selector matched it. Added `.modal .confirm-btn` to the
  same rule.
- **Minimize a video call to keep using the sidebar/plus-menu/chat underneath.** Added a
  minimize button (`window.toggleCallMinimize`/`window.toggleGroupCallMinimize`) to both the
  1:1 video call bar and the group call bar. Toggles a `.call-minimized` class that shrinks the
  fullscreen `position:fixed;inset:0` bar down to a small floating corner widget
  (bottom-right, ~200×150px) instead of covering the whole viewport — since it no longer spans
  `inset:0`, the rest of the page is naturally clickable again, no z-index/pointer-events
  trickery needed. Tapping the video/tile area (not the control buttons) while minimized
  restores fullscreen. 1:1 voice calls don't get a minimize button — that bar was already a
  slim non-blocking top strip. `#callLocalVideo` (a separate always-floating PiP element, not
  nested inside the call bar) is explicitly hidden while minimized since it would otherwise
  visually collide with the new corner widget — both sit bottom-right.
- **Adding an agent/bot contactId to a group, and whether an agent can join a call** — asked,
  not yet built beyond what already works. `group.members` is just an array of contactIds with
  no human/agent distinction anywhere in the group code — an agent contactId (registered via
  `/api/agents/register`, see "Agent Support") can already be added exactly like any other
  contact via `addGroupMember`, no code change needed, **provided it's already a 1:1 contact**
  (`openAddGroupMemberModal`'s eligibility list requires that). A registered agent can
  send/receive group text messages fine — the protocol doesn't distinguish. Calls are a
  different story: joining `startGroupCall`/`answerGroupCall` requires
  `navigator.mediaDevices.getUserMedia`, a real browser API backed by actual camera/mic
  hardware — a headless script-based agent (the kind this repo's agent registry is built for)
  has no such thing unless it's specifically built to run inside a real browser and synthesize
  or forward a fake media stream. Not implemented, and a real scope decision if ever wanted
  (would need an agent-side WebRTC client, not a relay/protocol change).

### Follow-up fixes, same day (2026-07-06, fourth batch)
- **"+ Add member" button too thin, too close to Close/Leave Group below it.** It sits outside
  `.modal-actions` (see the white-button fix above), so it never inherited
  `.modal-actions button`'s `padding: 8px 16px`. Added explicit padding + font-size to match,
  plus more top/bottom margin to visually separate it from the modal-actions row.
- **Group Invites count pill's number was invisible** — same root cause as the white button:
  the pill's inline `color:#000` was beaten by the global wildcard reset (`*, *::before,
  *::after { color: #cdd1dc !important }`, near the top of styles-additions.css) — light-grey
  text on a bright cyan background is nearly unreadable. Added `#groupInvitesCount { color:
  #000 !important; }`, specific enough to win.
- **"Group invites" cyan badge kept reappearing after being declined to 0 — actual root cause
  found (previous fix in the second batch above was a band-aid, not the fix).** Declining an
  invite is purely local — the group's creator/other members never learn about it (no
  ack sent back, ever). So the decliner is still in the creator's own `group.members` list.
  Any later roster-refresh broadcast for that group (the same `__GROUP_INVITE__:` payload type
  sent by `addGroupMember` when someone else is added, see "Group Chats") reaches the decliner
  again — and since they never accepted, `state.contacts.get(groupKey)?.type !== 'group'` is
  still true on their end, so `processIncomingMessage`'s invite handler can't tell it apart
  from a genuinely new invite and re-populates `pendingGroupInvites`, popping the badge back
  up. Fixed by having `declineGroupInvite` delegate to `window.declineGroupId` (the blocklist
  built in the second batch above for the call-decline flow) instead of just deleting the one
  pending-invite entry — any decline, from either entry point, now permanently blocks future
  invites/messages/call-rings for that groupId.
- **Someone added to a group mid-call had no way to know a call was happening.** The original
  `group-call-invite` fan-out at call-start only reaches members who existed in the group at
  that moment — a person added afterward was never a target of it and had no signal at all
  (they'd only see "Started a call" in chat history after the fact, with no way to join). Added
  `window.inviteNewMemberToActiveGroupCall(groupKey, contactId)` (xchat-calls.js), called from
  `addGroupMember` right after the invite/added-notices go out: if *the person doing the
  adding* is themselves currently active on that group's call, it rings the new member
  directly with the same `group-call-invite` signal a normal call-start would send. Existing
  participants' mesh discovery (the `group-call-join` echo-back/tie-break) already handles them
  correctly once they join, since `group.members` was already updated everywhere via
  `__GROUP_MEMBER_ADDED__:`. **Known gap**: if someone *other than* the person on the call adds
  the new member, nobody rings them — call participancy isn't synced between devices any more
  than invite-acceptance is (same underlying limitation as the call-gating note above).

### IPFS File Card
- Rendered as `.ipfs-inline-file` (no outer card wrapper)
- `xchatDownloadIpfsFile` uses `.closest('.ipfs-inline-file') || .closest('.ipfs-file-card')` for backward compat

### Sidebar Structure
- `#disconnectBtn` positioned BELOW `.wallet-badge` in HTML (not in sidebar-header-top)
- `#walletStealthText`: contactId shown under wallet, truncated + click-to-copy
- Mobile (≤768px): sidebar collapses to 56px; only `.logo-x1` visible

### Chat header is hidden — don't add visible UI there
`.chat-header { display: none !important; }` (styles-additions.css) — the ENTIRE header row
(`chatName`, `chatStatus`, `.chat-header-actions` incl. copyAddress/delete-conversation/
`injectCallButtons`' target) is unconditionally invisible. It's legacy, kept only so JS that
still reads/writes those element IDs doesn't throw. The real, visible per-conversation
actions (file upload, payments, voice/video call, and now group info/leave) live in the "+"
plus-menu (`#plusMenu`) next to the message input — add new per-conversation UI there, not in
`.chat-header`. (Discovered 2026-07-05 chasing a "can't find the leave-group button" report —
the button existed and worked, it was just rendered inside an invisible container.)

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
Same applies to any other versioned script tag when its file changes — e.g. `xchat-calls.js`
sat at a stale `?v=20260402c` for months (untouched since April) until it was finally edited
2026-07-06; don't assume a file's query param is already current just because other files'
are — bump whichever specific file you actually changed.
Current version: `?v=20260725c` (xchat.js — its internal module imports of
`xchat-browser-agent.js` and `xchat-faq.js` carry their own `?v=`, bump those import
strings inside xchat.js when those files change — `xchat-browser-agent.js` is at
`?v=20260725b` as of the 2026-07-26 security-audit fixes), `?v=20260725a`
(styles-additions.css), `?v=20260707c` (xchat-calls.js)

## Known Limitations (Documented — Deferred)
- **File transfers v1/v2 (legacy) use X25519 (classical)** — "harvest now, decrypt later" vulnerable for old transfers. New transfers use v3 (ML-KEM-768, PQ-safe). Live relay messages and message archives fully PQ-safe.
- **xChat signing key (`signPrivKey`) is Ed25519** — identity signing, WS auth, and message signing are quantum-vulnerable at the application layer. ML-DSA replacement is the next PQ milestone. Wallet-level Ed25519 (Solana) cannot be changed without a protocol hard fork.
- **IPFS uploads still primarily target `vault.x1.xyz`** — reads now fall back across a gateway list (including the connected relay's own pinned copy, see `IPFS_GATEWAYS`) and client uploads are re-pinned to the relay's local Kubo node via `/api/pin`, but replacing the upload target itself is still deferred (bigger change, see `PLAN.md`).
- **WebRTC calls use Google STUN servers for candidate gathering** — IP leak to Google during call setup persists even though a self-hosted TURN server (`/api/turn-credentials`) now handles the actual media relay for symmetric-NAT cases.
- `window.processCallSignal` exposed as global — XSS-contingent risk
- **General API rate limit keyed by IP** — NAT users share a rate limit bucket. Now
  configurable via `API_RATE_LIMIT_PER_MIN` (default 400, was a hardcoded 120); this dev relay
  runs at 800 in `ecosystem.config.cjs` since group fan-out fires N concurrent `/api/relay`
  calls per group message from the same sender IP, on top of ~23 other endpoints sharing the
  same budget.
- **WS heartbeat added (fixed 2026-07-05)** — `attachWss()` had no ping/pong liveness check at
  all; a connection was assumed live forever until its own `close`/`error` event fired, which
  a silently-dropped connection (WiFi drop, laptop sleep, mobile network handoff — no clean
  TCP FIN/RST) may never do in a timely way. `/api/relay` only queues a message when
  `readyState !== OPEN`, so a stale-but-still-"OPEN" `wsClientsByContact` entry meant the relay
  fired `ws.send()` into a dead socket, told the sender `delivered:true`, and the message was
  gone — the recipient's actual disconnect might not register for minutes, if ever. This was
  very likely the core of "DMs still sloppy, not everything delivered" reported after the
  rate-limit and group-buffering fixes above. Fixed with the standard `ws` heartbeat pattern:
  ping every connected client every **10s** (tightened from an initial 30s — detection needs a
  full grace cycle before terminating to avoid killing a connection over one transient blip,
  so the real undetected-dead window is ~2x the interval: 30s meant up to 60s of silent loss,
  10s bounds it to ~20s), `ws.terminate()` anyone that didn't `pong` since the last check
  (their normal `close` handler then cleans up `wsClientsByContact`, same as any other
  disconnect — no new codepath, just faster detection). **This narrows the loss window, it
  doesn't close it** — true zero-loss delivery needs an application-level client
  acknowledgment + retry (sender doesn't consider a message delivered until the recipient's
  own client confirms receipt), which is a real protocol change, not a timing tweak, and has
  not been built. Also added explicit `proxy_read_timeout`/`proxy_send_timeout` (3600s) to the
  sslip.io nginx config's WS location — nginx's 60s default idle timeout could independently
  kill a healthy connection regardless of anything the Node backend does; the heartbeat's own
  traffic now also keeps it alive, but the explicit timeout removes the risk outright.
- **Delivery acknowledgment + retry (added 2026-07-05)** — the real fix the heartbeat note
  above said hadn't been built yet. Every prior mitigation (rate-limit fix, WS heartbeat,
  nginx timeout, group-message buffering) narrowed the "relay said delivered but it never
  actually arrived" window without closing it, and DMs/files kept surfacing as unreliable
  after each round. This closes it: the relay's `delivered:true` still only means the
  recipient's socket *looked* open at send time, so the sender no longer trusts that alone.
  - Receiving side: `processIncomingMessage` (xchat.js), right after Ed25519 signature
    verification succeeds (authenticity + integrity both confirmed) — for *any* successfully
    processed envelope, chat message, buffered group message, invite, or other control
    message — fires `sendDeliveryAck(msg.from, msg.id)`: a tiny plaintext
    `{type:'delivery_ack', ackFor: <id>}` POST back through `/api/relay`. No new server
    validation needed for this — it flows through the existing generic non-pq_message
    live-or-nothing path (same as `read_receipt`/`typing`), except it's also now routed
    through the federation forward path (see below) so it isn't silently lost cross-relay.
  - Sending side: `sendDurableEnvelope(body)` (xchat.js) replaces the direct `relayPost(body)`
    call in both `xchatSendMessage` and `xchatSendGroupMessage`'s per-member send. After a
    live `delivered:true`, it waits up to 6s for the matching ack
    (`_pendingDeliveryAcks`/`waitForDeliveryAck`/`handleDeliveryAck`, keyed by the outer
    envelope id). No ack in time → resend the identical envelope once, then give up (logs a
    warning either way — no new UI yet, this is a reliability fix, not a status-indicator
    feature). Resending is safe to duplicate: the recipient's mid-based replay protection
    already makes re-receiving the same message a harmless no-op. Recipient genuinely
    offline (`queued:true`, not `delivered`) is left alone — the durable 7-day queue already
    guarantees eventual delivery on their next reconnect, no ack to wait for right now.
  - `server.js` `/api/relay`: `delivery_ack` now shares the exact same federation
    lookup/forward path as `pq_message` (`identityMap`/`remoteKeyCache`/
    `forwardToRemoteRelay`) — without this, an ack for a message that got forwarded to a
    *different* relay could never reach the original sender at all (not `pq_message`, so no
    federation lookup would otherwise happen for it), which would make the sender's
    ack-timeout retry fire on literally every cross-relay send regardless of whether it
    actually succeeded. Acks don't get the durable local-queue fallback `pq_message` gets
    (deliberately — a lost ack isn't catastrophic on its own; the sender's retry already
    covers it, no need to double up).
  - Since files travel as a `file` field inside the same message content
    (`window.sendMessage`), this applies to file-carrying messages exactly the same as plain
    text ones — a file's message silently vanishing was always the same underlying bug as a
    text message vanishing, not a files-specific issue.
  - **Still not a 100% guarantee**: max one retry, no exponential backoff, no persistent
    per-message delivery-status UI (no "not confirmed" indicator surfaced to the user beyond
    a console warning) — if the retry also goes unacked, the code gives up silently rather
    than looping forever. That was a deliberate scope boundary, not an oversight; revisit if
    the one-retry ceiling turns out to be insufficient in practice.
- **`xchat-publish` manifest signed with Ed25519** — code has a comment noting ML-DSA (`ml_dsa_sig` field) will be added when stable in `@noble/post-quantum`

## Post-Quantum Status (as of 2026-04-06)
| Layer | Scheme | Status |
|---|---|---|
| Message key exchange | ML-KEM-768 | ✅ Live, NIST standard |
| Message encryption | AES-256-GCM | ✅ PQ-safe (128-bit post-Grover) |
| Message archive key | HKDF-SHA256 (v2) | ✅ PQ-safe |
| File transfer (new) | ML-KEM-768 (v3) | ✅ Live |
| File transfer (legacy) | X25519 (v1/v2) | ⚠️ Classical, backward compat only |
| Identity signing (`signPrivKey`) | Ed25519 | ❌ Quantum-vulnerable — ML-DSA replacement planned |
| Wallet / on-chain tx signing | Ed25519 (Solana) | ❌ Chain-level, requires X1 protocol change |
| PDA seeds / key_hash | SHA-256 | ✅ PQ-safe against Grover |
| Website manifest signing | Ed25519 | ❌ ML-DSA planned (`xchat-publish.js`) |

xChat's message **confidentiality** layer is fully PQ-safe. The **authentication/identity** layer (Ed25519 signing) is the remaining gap at the application level. The chain-level wallet is out of scope until X1 adopts PQ signatures protocol-wide.

## Roadmap / PLAN.md
Incremental improvements are tracked in `PLAN.md` (repo root). Current plans:
1. ✅ Kubo running on 193.34.212.186 (`IPFS_API_URL=http://localhost:5001`) — CDN content + client-uploaded CIDs pinned locally
2. ✅ `/api/pin` endpoint — relay re-pins every CID after client uploads
3. ✅ Fallback gateway list on client (`IPFS_GATEWAYS` in xchat-archive.js/ipfs-upload.js) — vault.x1.xyz is still the sole upload target, only reads have fallback
4. ✅ Relay-backed CID hint store (`/api/archive-hint`) — closes message recovery gap across devices
5. Replace `signPrivKey` Ed25519 with ML-DSA-65 — makes identity signing fully PQ (still open)

## In-Group AI Agents (`agent/`) — added 2026-07-07
Deployable, self-custodial, post-quantum AI participants for xChat groups/DMs. An agent is
a **first-class xChat identity** (its own PQ keys), NOT a relay plugin — this is what makes
it subpoena-resistant and portable. Full docs: `agent/README.md`.

### Files (all new, all in QChat — nothing reused from other dirs)
| File | Purpose |
|---|---|
| `agent/xchat-agent.js` | Runtime: WS connect + Ed25519 auth, decapsulate, LLM loop, reply (1:1 + group fan-out), heartbeat |
| `agent/agent-identity.js` | Derive ML-KEM-768 + Ed25519 + contactId + memoryKey from ONE 32-byte seed (same HKDF infos as `deriveIdentity`); register real keys on relay |
| `agent/agent-memory.js` | Layered encrypted memory (turns→rolling summary→durable facts + profiles + group rosters); AES-256-GCM under seed-derived key; IPFS **ciphertext** snapshots (CID chain) + local ciphertext cache |
| `agent/agent-soul.js` | Character presets (witty/calm/sage/hype/professional/degen) + system-prompt composition + knowledge loader |
| `agent/agent-llm.js` | Provider-agnostic LLM — `PROVIDERS` registry: anthropic, openai, grok (xAI), glm (Zhipu), qwen (Alibaba), kimi (Moonshot), gemini (Google), hosted `default`; all but anthropic are OpenAI-compatible (base+model presets, overridable, point any at localhost) + `consolidateMemory` |
| `agent/agent-http.js` | HTTP client with per-request TLS control (relay calls can accept self-signed via `--insecure`; LLM call ALWAYS verifies — never leak the API key) |
| `agent/agent-tools.js` | `ToolRegistry` — provider-neutral tool specs (Anthropic tool-use + OpenAI function-calling) + dispatch; the tool loop lives in agent-llm.js. `call(name, args, ctx)` — ctx is the trusted runtime context (verified sender), passed as every handler's 2nd arg |
| `agent/agent-permissions.js` | Owner + per-member wallet spend permissions: grants (perTxMax/dailyMax per UTC day), encrypted transfer ledger, owner-only management tools (`agent_grant_spend`/`agent_revoke_spend`/`agent_spend_permissions`). Persisted inside AgentMemory.state.permissions (encrypted, IPFS-snapshotted, portable) |
| `agent/agent-policy.js` | Owner-signed trading policy, runtime-enforced (binds everyone incl. owner): slippage/impact clamps, position %, per-tx cap, confirm-above-hold, mint allow/deny; advisory rules[] → prompt. Persisted in AgentMemory.state.policy. See 2026-07-11 section |
| `agent/agent-anchor.js` | On-chain anchor of the latest memory CID (xchat_pq_v2 MessageArchive PDA, agent wallet pays, private anchorSeed) + lookup for new-host restore. Raw JSON-RPC via httpRequest (insecure-capable) |
| `agent/agent-schedule.js` | Owner-only recurring scheduled actions (DCA etc.) — Node agent only. Dispatched through the heartbeat into the same `registry.call` path a live message uses, so permissions + policy apply identically every run |
| `agent/tools-x1.js` | X1 chain tools: reads (balance/tx/token/activity/resolve-name) via relay `/api/rpc`; opt-in `x1_send_xnt` from the agent's OWN seed-derived wallet (offline sign, capped) |
| `agent/tools-xdex.js` | XDEX trading: `xdex_find_pools`/`xdex_quote`/`xdex_positions` (reads, default-on with tools.x1) + `xdex_swap` (opt-in with allowSigning, permission-gated). Verified swap_base_input interface — see "Agent trading" section below |
| `agent/tools-bridge.js` | X1↔Solana bridge MONITOR (read-only): `x1_bridge_activity`/`x1_bridge_status`. Deliberately no write path — see "Agent trading" section |
| `agent/tools-exec.js` | Opt-in `run_code` (js/python/bash) in a child process — hard timeout, CLEAN env (can't read seed/key), output cap, temp cwd. Process-isolation, not a jail |
| `agent/tools-mcp.js` | Minimal MCP stdio client — spawns configured MCP servers locally, wraps their tools as `mcp__<server>__<tool>` |
| `agent/knowledge/x1.md` | Pre-loaded X1 + xChat knowledge base |
| `agent/agent.config.example.json` | Config template |

### Key architectural guarantees (map to the maintainer's hard constraints)
- **Server never reads conversations.** The agent decapsulates ML-KEM in its OWN process
  with a secret key the relay never holds. Relay only relays ciphertext. Proven: E2E test
  runs the real agent against a mock relay — relay sees only `{kemCt, blob, matchTag}`.
- **Memory never plaintext on any server.** AES-256-GCM under `memoryKey =
  HKDF(seed, 'xchat-agent-memory-v1')`; snapshotted to IPFS as ciphertext. Proven: a
  different seed gets an AES-GCM auth failure (`invalid ghash tag`), not the data.
- **Portable across ANY relay.** Everything derives from one seed file (`data/agent-seed.json`,
  gitignored — it IS the agent). Copy seed → run anywhere → same identity + memory.
- **PQ where controlled:** ML-KEM-768 + AES-256-GCM + HKDF-SHA256. Ed25519 signing is the
  same documented classical gap as the rest of xChat.

### Wire compatibility
Reuses `webapp/public/xchat-pq-crypto.js` **directly** (imports cleanly in Node — no browser
globals at module load), so the agent's envelopes are byte-identical to the browser client's
(`xchatSendMessage`/`xchatSendGroupMessage`): `{to, type:'pq_message', id, from, kemCt, blob,
matchTag, timestamp, toRelay?}`, payload `{from, type, content, timestamp, mid, groupId?, sig}`,
sig binds to recipient contactId (1:1) or groupId (group). Sends `delivery_ack` on receive so
human senders' durable-retry is satisfied. Auto-joins groups via `__GROUP_INVITE__` (stores
roster for reply fan-out); handles `__GROUP_MEMBER_ADDED/REMOVED__`.

### LLM providers (2026-07-07)
`PROVIDERS` registry in `agent-llm.js`: anthropic, openai, grok (xAI), glm (Zhipu), qwen
(Alibaba), kimi (Moonshot), gemini (Google), hosted `default`. All but anthropic use the
OpenAI-compatible path (base+model presets, overridable; point any `baseUrl` at localhost for
a self-hosted model → zero third-party plaintext). Tool-calling implemented for BOTH the
Anthropic tool-use and OpenAI function-calling shapes (`AgentLLM.chat({registry})` runs the
multi-step loop; `complete()` stays text-only for memory consolidation).

### Agent wallet ownership + per-member spend permissions — added 2026-07-10
Built for trading agents: people fund the agent's OWN wallet and the owner controls who may
spend from it. Key decisions:
- **Custody:** unchanged — the agent's wallet is seed-derived (`xchat-agent-wallet-v1`) and
  the keypair exists only in the runtime; the LLM gets tools, never key bytes. Users fund
  the agent's address (printed at boot/`--keygen`, or ask `x1_agent_wallet`). Nobody imports
  a personal wallet key into an agent. Key disclosure via chat/prompt-injection is
  architecturally impossible (secret never in model context), plus an explicit ground rule
  in `composeSystemPrompt` so the agent explains this instead of flailing.
- **Enforcement point:** `x1_send_xnt` handler checks `permissions.checkSpend(ctx.senderContactId, amt)`
  BEFORE building/signing any tx. `ctx` flows: `handlePqMessage` (Ed25519-verified `payload.from`)
  → `llm.chat({toolCtx})` → both provider tool loops → `registry.call(name, args, ctx)` →
  `handler(args, ctx)`. NOT prompt-enforced — a group member claiming to be owner in text
  changes nothing; the runtime trusts only the message signature.
- **Roles:** config `owner` (contactId; also `--owner`/`AGENT_OWNER`) = absolute, uncapped.
  Granted members: owner chats "grant <contactId> up to X XNT per tx, Y per day" →
  `agent_grant_spend` (handler re-checks ctx.senderContactId === owner). Granted members are
  additionally bounded by global `tools.maxXntPerTx`; owner is not. No owner configured +
  allowSigning → fail closed, all spends refused (boot warning).
- **Budget accounting:** `recordSpend` fires at SEND time (right after sendTransaction
  returns a sig), not at confirmation — a tx that lands after the poll times out must still
  count against the daily budget.
- **Memory:** grants/daily counters/ledger (last 200 transfers) live in
  `memory.state.permissions` via lazy `get _p()` (survives state replacement on
  load/restoreFromIPFS); `memory.touch()` added for external-module dirty marking.
- **System prompt:** `composeSystemPrompt(soul, memCtx, authority)` 3rd arg — owner identity,
  whether the CURRENT verified sender is the owner, their spend status
  (`permissions.promptSummary`), agent wallet address (public), and the
  authority-is-cryptographic ground rule.
- **Tests:** 31-check suite (fail-closed, owner-absolute, injection-spoof refusal, grant/
  revoke/daily-limit/global-cap, owner-vs-member visibility, encrypted persistence across
  restart, wrong-seed unreadable, prompt-contains-no-secrets) — `agent/test-permissions.mjs`
  (in-repo this time; earlier agent test suites were lost with old session scratchpads), all
  pass, no network; plus real `x1_send_xnt` deny-path exercised with no network.
- **Not built (deliberate):** DEX/swap tools for actual trading strategies (strategies come
  via persona/knowledge/`run_code`/MCP for now); browser-agent parity (Node agent only);
  grant expiry/allowance-per-group scoping. → **Both first items were built the next day,
  see "Agent trading (XDEX + bridge) + browser-agent parity" below.**

### Agent trading (XDEX + bridge) + browser-agent parity — added 2026-07-10
The two items deferred from the permissions work, built on request. Key facts:
- **XDEX interface is VERIFIED, not guessed:** program `sEsYH97wqmfnkzHedjNcw3zyJdPvUmsa9AixhS4b4fN`
  (CPMM, x·y=k, 300 bps fee), swap_base_input discriminator `8fbe5adac41e33de` + amount_in u64 LE +
  min_amount_out u64 LE, 13-account order, AMM config `9Dpjw2pB5kXJr6ZTHiqzEMfJPic3om9jgNacnwpLCoaU`,
  637-byte pool layout (mints @168/200, vaults @72/104, token programs @232/264, authority @8),
  observation PDA `["observation", pool]`. All ported from `/home/owlx1/intentrix` (trades XDEX in
  production) + `/home/owlx1/xdex-indexer`. Native XNT = wrapped So111…112; tools wrap exact amount +
  close the wXNT ATA after every swap so the agent wallet holds native XNT between trades.
- **Swap authorization mirrors x1_send_xnt** and is checked FIRST (before the price-impact guard):
  owner = any pool, uncapped; granted member = only pools with a native-XNT side, the XNT side of the
  trade counts against their perTx/daily budget + global cap; no grant/no owner = refused in the
  handler against the Ed25519-verified sender. Swaps ledger with `kind:'swap'` (recordSpend gained a
  `kind` field). Slippage cap (default 100 bps, max 1000) + price-impact abort (default 500 bps, max
  3000) apply to everyone including the owner.
- **Bridge (X1↔Solana, program `6JbPTuxVuoTgyQeXFb9MH8C8nUY8NBbLP1Lu4B13JfMD`) is MONITOR-ONLY:**
  outbound (user-signed, disc `1bc23977d7a5f796`, 24B = disc+nonce u64+amount u64, delivery to the
  SAME address on Solana, no destination field) and inbound (validator-signed, disc `91891e3ab4f969b5`,
  3×Ed25519-verify ixs) both decoded from live txs. **No write tool deliberately**: the outbound ix
  references a per-deposit PDA whose seeds resist derivation (brute-forced ~1000 combinations of
  common patterns against live txs — no match) and the nonce semantics are unknown; building deposits
  blind risks burning funds. Agents watch/verify transfers and walk users through the official UI.
- **Relay change:** `getProgramAccounts` added to `RPC_ALLOWED_METHODS` (server.js) but ONLY with a
  `dataSize` filter ≤4096 (`isAllowedProgramAccountsCall`) — pool discovery needs it; unfiltered
  program scans stay blocked. Dev relay restarted 2026-07-10 (remember the relay-failover
  localStorage caveat).
- **Browser agent parity (xchat-browser-agent.js):** seed-derived wallet via new
  `deriveAgentWalletSeed()` export in xchat-pq-crypto.js (same `xchat-agent-wallet-v1` HKDF info as
  Node), `BrowserAgentPermissions` (compact port, state in `_mem.permissions` → encrypted
  localStorage), verified-sender ctx threaded through both tool loops into `_execTool(name, input,
  ctx)`, and the full trading toolbelt (`AGENT_WALLET_TOOLS` always + `AGENT_SIGNING_TOOLS` only when
  `config.allowSigning`). Owner defaults to the CREATING USER's contactId
  (`BrowserAgentManager.getOwnerContactId`, wired in xchat.js glue). web3.js loads via the same
  dynamic `esm.sh` import xchat-payments.js uses; instruction data is Uint8Array (no Buffer in
  browser). Agents modal gained an "Enable wallet & trading" checkbox + per-tx cap field; 💰 badge
  in the agent list.
- **Tests (all in-repo now):** `agent/test-xdex-trading.mjs` (10 checks — real mainnet reads via a
  local-validator shim, every swap deny-path proven to fire BEFORE signing, bridge decode
  round-trip; no tx ever sent), `agent/test-browser-trading.mjs` (26 checks — permission port
  parity, signing-tool gating, ctx spoof refusal, prompt-contains-no-secrets), plus the original
  `agent/test-permissions.mjs` (31) still passing. Boot verified: 20 tools with signing on.
- **Still deferred:** bridge write path (needs the bridge team's IDL/SDK), strategy autonomy (the
  agent never trades spontaneously — explicit authorized instruction only, stated in
  knowledge/x1.md), grant expiry/per-group scoping.

### FAQ panel — added 2026-07-10
`webapp/public/xchat-faq.js` (new): static trusted content, 13 sections / 37 Q&As covering login
options, recovery, key storage, KryptarkID (the user-facing name for contactId), messages/archive,
groups, privacy model, post-quantum (honest about the Ed25519 gap), relays/federation/no-server-
dependency, payments, vault, launchpad + X1NS names, and agents (browser vs Node, trading,
permissions, key non-disclosure). Sidebar nav "FAQ" button (`#navFaq`) → `#faqOverlay` reusing the
vault-overlay/vault-panel shell; live search filter (auto-expands matches); accordion items.
`.faq-*` styles in styles-additions.css (before the RESPONSIVE block). Globals exposed in xchat.js
(`window.openFaqPanel/closeFaqPanel/renderFaq`) since index.html uses inline onclick. Content is
maintained by hand in FAQ_SECTIONS — update it when shipping user-visible features.

### Hosting models (tiered — decided 2026-07-07)
- **Browser agent** — **SHIPPED**. `webapp/public/xchat-browser-agent.js`: zero-install agent
  that runs in the user's own tab (own PQ identity, own WS + auth, decrypts in-tab, calls the
  LLM from the browser, memory in localStorage AES-GCM-encrypted). Conversation + memory +
  character; not always-on. UI: wallet dropdown → **🤖 AI Agents** modal (create/list/start/
  stop/delete), `#agentsModal` in index.html; glue at the end of xchat.js (`BrowserAgentManager`,
  `window.openAgentsModal`/`submitCreateAgent`/`agentToggle`/`agentDelete`/`initBrowserAgents`).
  Configs incl. API key stored encrypted under the USER's `deriveStorageKey`; auto-start on
  `auth_success`. Anthropic/OpenAI/Gemini work in-browser; others may hit CORS → use Node agent.
- **Local Node agent** (`agent/xchat-agent.js`) — always-on, full toolbelt, runs on the user's
  PC/VPS. Heavy work lives here.
- **Never the relay** — hosting on the relay would mean the operator holds the agent's seed
  and could read its messages. Excluded by design.

### Agent billing (XNT payment gate) — added 2026-07-07, charging OFF
The payment RAIL for relay-provided agent services. Built but dormant: `AGENT_BILLING_ENABLED`
defaults false, price 0 → the meter runs, nothing is charged. Endpoints (server.js): `GET
/api/agent/pricing`, `GET /api/agent/balance/:account`, `POST /api/agent/topup` (verify an XNT
transfer to `AGENT_TREASURY` on-chain via getTransaction pre/post balances, idempotent per
txSig → credits), `POST /api/agent/llm` (OPTIONAL relay-hosted inference — the ONE thing this
rail can legitimately bill for, since it's a service the relay provides; the model runs on a
SEPARATE box via `AGENT_HOSTED_LLM_URL`, never this relay; 503 until configured). Ledger
`agent-billing.json` (scheduleFlush-debounced). Env: `AGENT_BILLING_ENABLED`, `AGENT_TREASURY`,
`AGENT_PRICE_PER_REQUEST`, `AGENT_HOSTED_LLM_URL`/`_KEY`/`_MODEL`.
**Key principle:** you can only bill for what the relay controls. A user's own browser/Node
agent running on their own key is NOT billable (and never metered) — only relay-hosted inference
is. That's the honest incentive: "use our model, no key needed" (convenience), not a tax on
BYO-key agents. Client `hosted` provider wiring is deferred until a model endpoint exists.

### Run
`node agent/xchat-agent.js --keygen --relay wss://kryptark.com --name Sage --character sage`
(prints contactId to share), then set `AGENT_API_KEY` + `node agent/xchat-agent.js --config
agent/agent.config.json`. Dev relay (self-signed cert): add `--insecure`. A "Sage" agent is
registered on the dev relay: contactId `2Fx6RHMd3hRp44NgjU1tzT8SNLcS1XrfQV1YBGqi82xf` (seed in
gitignored `data/agent-seed.json`). Tests (local, no network, all pass): crypto/memory
self-test (19), Node E2E real-agent⇄mock-relay⇄mock-LLM (8), tool-calling E2E where the LLM
issues a tool call the agent executes against a mock RPC (5), browser-agent runtime test (13),
browser-agent E2E real-BrowserAgent⇄mock-relay⇄mock-LLM (6).

### Not built yet (deliberate scope)
Payment/metering gate (XNT/cXNT — clean seam left, pricing is a product decision);
calls (needs media hardware — headless agents don't join). Pre-invite group-message race:
records but can't reply until roster arrives (same class as the browser client's buffering
race). `run_code` is process-isolation (clean env + timeout + output cap), not a hard jail —
container the agent for untrusted code. (On-chain CID anchoring of memory and browser-agent
tools — both formerly listed here — were built 2026-07-10/11; see the sections below.)

### Agent management panel + owner policy + durable memory anchoring + verified routing — added 2026-07-11
Batch requested after the FAQ honesty question ("can the LLM provider read conversations?").
Key facts:
- **FAQ corrected + extended**: the "neither the relay nor anyone else can read" answer
  overclaimed — the chosen LLM provider necessarily sees plaintext per request (messages +
  memory context in the system prompt; self-hosted `baseUrl` closes even that). New FAQ
  entries: provider visibility, memory layers, management panel, policy, routing, "can it run
  with the browser closed" (no — Node agent is the answer, never cron services holding keys).
- **AI Agents moved to the left sidebar** (`#navAgents`, bot icon, before FAQ) — removed from
  the wallet dropdown.
- **On-chain memory anchoring (BOTH agents), built + verified live**: memory stays AES-256-GCM
  ciphertext on IPFS (CID chain); the chain stores ONLY the latest 34-byte CID in the existing
  xchat_pq_v2 MessageArchive PDA — seeds `["xchat-msg", anchorSeed, agent's own contactId]`,
  where `anchorSeed = HKDF(seed, 'xchat-agent-anchor-v1')` (private → PDA unlinkable to the
  public contactId; `deriveAgentAnchorSeed` added to xchat-pq-crypto.js so browser + Node
  derive identically). The agent's OWN wallet pays (graceful skip + one-time warning when
  unfunded); ≤1 anchor tx/hour (`memory.anchorMinIntervalMs`), forced on shutdown/stop. Boot
  with no local cache → `lookupMemoryAnchor` → IPFS fetch → decrypt-with-seed restore (both
  runtimes). Node: `agent/agent-anchor.js` (raw JSON-RPC via httpRequest → works with
  `--insecure`); browser: `storeMessageCidWithKeypair`/`lookupMessageArchive` (new keypair
  variant added to xchat-pq-chain.js) + `snapshotMemory()`/`anchorMemory()`/`_tryRestoreMemory()`
  in xchat-browser-agent.js (10-min snapshot timer while running; snapshots go vault-first /
  relay opt-in like the chat archive; snapshot format `xchat-browser-agent-mem-v1` is browser-
  specific — a migrated seed reuses identity/wallet/PDA but Node doesn't parse browser
  snapshots). **Full-memory-on-chain was evaluated and rejected** (rent per byte forever,
  1232-byte tx cap, permanently public ciphertext) — CID-pointer hybrid is strictly better.
  Live-verified on mainnet: Sage's first anchor tx `2i28fjoX…` (seq 1, round-trip lookup OK);
  its wallet `2NKxCRe2…` was dust-funded 0.02 XNT from the admin wallet for this.
- **Owner policy engine (`agent/agent-policy.js` + `BrowserAgentPolicy` port)** — the
  "signed policy checked before every action" feature. Enforced at the SAME point as
  permissions (tool handler, Ed25519-verified sender), binds EVERYONE including the owner
  (fat-finger guard, not authority). Honesty split: ENFORCED structured fields
  (maxSlippageBps/maxPriceImpactBps clamp, maxPositionPct of the agent's XNT balance,
  maxPerTxXnt, confirmAboveXnt, allowedMints/deniedMints — "no memecoins" should be expressed
  as an allow-list) vs ADVISORY free-text rules[] (system prompt only, never sold as
  enforcement; "no leverage" is moot — XDEX is spot CPMM). confirmAboveXnt flow: action is
  HELD 10 min (`policy.hold`), released only by `agent_confirm_action` when the OWNER's own
  *signed message text* contains "confirm" (`ctx.messageContent`, threaded from
  handlePqMessage/_callLLM — model cannot fabricate it); re-execution passes
  `ctx.confirmedAction` through `registry.call`. Policy persists in encrypted memory
  (state.policy), snapshots/anchors with it. Panel-set policies carry a detached owner
  Ed25519 sig over `canonicalPolicyJson` (audit trail; sig-attach branch deliberately does
  NOT re-stamp setAt or the sig would break). Tools: `agent_set_policy` (owner),
  `agent_get_policy` (anyone), `agent_confirm_action` (owner). New prompt line via
  `composeSystemPrompt` authority arg `policySummary`.
- **Verified routing instead of the unverified router program.** The user-suggested router
  `7ZueT8o1YQ82NkXMkBLje99HCbfZZ89rYnvY5LbHRFYG` (executable on mainnet, disc
  `f8c69e91e17587c8`, CPIs into the XDEX CPMM, multi-hop via address lookup tables) has **no
  published IDL/SDK and no local/verified interface knowledge** (checked intentrix,
  xdex-indexer, web) → write path REFUSED, same rule as the bridge. Instead:
  `xdex_route_quote` (read, both agents) compares best direct pool vs best 2-hop via native
  XNT; `xdex_route_swap` (signing, both agents) executes the winner — a 2-hop route is two
  SEQUENTIAL verified `swap_base_input` txs, leg 2 spends leg 1's guaranteed `minOut`
  (surplus stays as native XNT; failed leg 2 = agent holds XNT, safe). Auth + policy checked
  ONCE on the route's XNT notional; internal legs use `doSwap(..., {skipAuth, skipRecord})`
  (Node `tools-xdex.js` refactor) / `_doSwap` (browser) — never model-reachable, tools always
  dispatch with defaults. recordSpend once with `to: "route …"`.
- **Management panel (browser agents)**: Manage button per agent → `#agentManageModal`
  (index.html) rendered by `renderAgentManage()` (xchat.js): identity/status, wallet + live
  balance (via /api/rpc), grants with per-day usage + grant/revoke forms, ledger (last 10),
  full policy editor (save signs canonical JSON with the OWNER's signPrivKey), durable-memory
  status + "Snapshot & anchor now", and **seed export** (confirm-to-reveal: base58 backup key
  + ready-made Node `data/agent-seed.json` line). All data read/decrypted locally
  (`BrowserAgentManager.peek()` — inspect without starting); owner actions go through the
  same permission methods as chat tools, so non-owners just get refusals.
- **Browser→Node migration now actually works**: `deriveAgentIdentity`/`loadOrCreateSeed`
  accept 64-byte seeds (browser agents generate 64-byte seeds); identical HKDF infos mean the
  same contactId, wallet, and anchor PDA in both runtimes (proven in tests).
- **Tests**: `agent/test-policy-anchor.mjs` — 38 checks (owner-only set, caps, clamps,
  mint lists, position %, hold/confirm/spoof/expiry/single-use, sig-attach stability,
  canonical parity Node↔browser, anchor-PDA parity, 64-byte-seed parity), plus all three
  prior suites still green (31 + 26 + 10; test-browser-trading's hardcoded tool counts
  updated to 7 wallet / 9 signing). Boot smoke test: 25 tools, WS auth, anchor lookup OK.
  **No server.js changes — no pm2 restart needed** (static + agent files only, so the
  relay-failover localStorage hazard was never triggered).

### DCA/scheduling, USD pricing, settings edit, agent icon, modal sizing — added 2026-07-25
Prompted by a user trying to have their agent "DCA into XNT" and being told (correctly, at
the time) that the agent had no scheduling primitive and no USD price feed. Both real gaps,
now closed, plus several smaller UX asks bundled in the same request.
- **`x1_price_usd` tool (Node `tools-xdex.js` + browser `xchat-browser-agent.js`)**: quotes
  live XNT price against the on-chain XNT/USDC.x pool (mint `B69chRzqzDCmdB5WYB8NRu5Yv5ZA95AB
  iZcdzCgGm9Tq` — already a known-good bridge mint elsewhere in the codebase). Since USDC.x is
  a stablecoin, the pool ratio is a genuine USD price, not a third-party oracle. **Deliberately
  informational only** — policy limits (`maxPerTxXnt`, `confirmAboveXnt`, `maxPositionPct`)
  stay XNT-denominated and enforced in code; wiring USD into the enforced side of the policy
  engine would have meant a live price fetch inside every policy check (new failure mode: what
  happens on a stale/unavailable price?) for a feature whose real ask was scheduling, not a
  currency change — scoped out, same "enforced vs advisory" honesty split the policy engine
  already uses elsewhere.
- **`agent/agent-schedule.js` (new) — the actual DCA fix, Node agent only.** `AgentSchedule`
  persists recurring tasks in `memory.state.schedule` (encrypted, IPFS-snapshotted, anchored —
  rides the existing memory durability layer for free). Owner-only `agent_schedule_add/list/
  cancel` tools. Guardrails: only `xdex_swap`/`xdex_route_swap`/`x1_send_xnt` schedulable,
  1-hour minimum interval, 20 active-task cap — deliberately not a general-purpose cron.
  Dispatch: a new 60s heartbeat tick in `xchat-agent.js` (`runDueSchedules`) checks
  `schedule.dueTasks()` and calls each one through `registry.call(tool, args, ctx)` with
  `ctx.senderContactId = cfg.owner, scheduled: true` — the EXACT same tool-handler code path a
  live chat message uses, so permissions and policy apply identically on every scheduled run;
  this isn't a separate, weaker execution path. `nextRunAt` is computed from actual run time
  (not the missed slot), so a process that was down for a while doesn't instant-refire a
  pileup of overdue runs. Result of each run (ok/fail + a truncated message) is both recorded
  in the task's `lastResult` and sent to the owner as a normal chat message, so a DCA that
  fails silently in the background doesn't stay silent.
  - **Confirm-above-threshold interaction, the one real design question here**: a scheduled
    run that trips `policy.confirmAboveXnt` cannot get an interactive "confirm" — nobody is
    watching a cron tick. `tools-x1.js`/`tools-xdex.js` now special-case `ctx.scheduled`: when
    `needsConfirmation` is true, a scheduled call **throws a clear refusal** ("lower the
    per-run amount or raise the threshold") instead of calling `policy.hold(...)`, which would
    otherwise sit forever as an invisible no-op that looks like "it just didn't run" with no
    error anywhere. Live chat-triggered calls (`ctx.scheduled` unset) keep the existing
    hold-and-wait-for-"confirm" behavior unchanged.
  - Browser agent intentionally does NOT get scheduling — a schedule that silently stops the
    moment the tab closes is worse than not offering one; FAQ points people to the Node agent
    (seed export → `data/agent-seed.json`) for anything that needs to survive a closed browser.
  - Tests: `agent/test-schedule.mjs` (new, 21 checks, no network — owner-only add/cancel,
    tool allow-list, minimum-interval guard, active-task cap, `markRun` bookkeeping incl.
    maxRuns auto-retirement and actual-run-time nextRunAt, and ctx-spoof refusal on both
    schedule tools).
- **Browser agent settings editable after creation** (a real, separate gap from the policy
  editor — policy is trading rules, this is identity/LLM config): `BrowserAgentManager.
  update()` (new) patches the stored config for name/character/provider/model/baseUrl/apiKey
  (blank = keep current key, never round-tripped back into the field)/persona/groupReplyMode/
  allowSigning/maxXntPerTx, and cleanly restarts the agent if it was running so the new config
  takes effect immediately. New SETTINGS section in the management panel
  (`renderAgentManage()`, `window.agentSaveSettings()`). Identity fields (contactId, wallet,
  owner) are deliberately NOT editable here — they're derived from the seed; "changing" them
  would silently produce a different agent.
- **Agent modal bigger on desktop, still fits mobile**: `#agentManageModal`'s `.modal` widened
  (540px → 640px base, `max-width:880px` at ≥900px viewports via `styles-additions.css`) — it
  now holds settings/wallet/grants/ledger/policy/memory/seed, more than the generic 360-540px
  form-modal width was ever sized for. A new `@media (max-width:600px)` block pushes both
  agent modals to ~96vw/92vh and collapses their two-column field rows (character/provider,
  policy numbers) to one column so nothing gets crushed on a small screen.
- **🤖 badge on agents you manage, in the sidebar contact list**: `_myAgentContactIds()`
  (xchat.js) builds a `Set` from `BrowserAgentManager.list()` once per contacts render;
  matching contact avatars get a small corner badge (`.agent-badge`, `.contact-avatar`
  gained `position:relative`). **Scoped honestly**: this only marks agents YOU created on
  THIS device — there is no protocol-level "this contactId is an agent" flag, so someone
  else's agent (in a shared group, say) still renders as an ordinary contact. Adding that
  would mean a server.js/identity-schema change (a new signed field, sig-verification update,
  every client needing to understand it) — a real, separate piece of scope, not done here.
- **User profile pictures — built, peer-exchanged (user chose this over central publishing).**
  Deliberately NOT stored in `/api/identity` or anywhere on the relay — that would make
  avatars fetchable by anyone who knows a contactId, a new public-PII surface this app
  doesn't have today. Instead: `state.myAvatar` (a 128×128 cover-cropped JPEG data URL, resized
  client-side via canvas, capped at `AVATAR_MAX_LEN` ≈44KB decoded) is stored in the owner's own
  encrypted localStorage (`xchat-my-avatar-<contactId>`) and shared as an ordinary encrypted
  control message — `__AVATAR__:<data URL>`, same convention as `__REACTION__:`/`__EDIT__:`
  (never rendered as a chat bubble; `processIncomingMessage` returns `null` after storing it) —
  sent (a) once when you add a new contact and (b) fanned out best-effort to existing 1:1
  contacts when you change your picture (`xchatSendMessage(..., {silent:true})`, a new opt that
  suppresses the per-recipient "offline" toast for this kind of background broadcast). Received
  avatars are validated (`isValidAvatarDataUrl`: strict `data:image/(jpeg|png|webp);base64,`
  regex + length cap) before being stored on the contact and persisted
  (`persistContact`/`loadPersistedContacts` gained an `avatar` field). Rendered in the sidebar
  contact list and the wallet badge, falling back to the existing letter-avatar when unset.
  Groups are skipped for now (no shared identity to attach a 1:1 avatar to). UI: wallet dropdown
  → "Profile Picture" / "Remove Profile Picture" (the latter only shown when one is set,
  mirroring the existing `#enablePasskeyItem` conditional-visibility pattern).
- **Researched and explicitly NOT built this pass** (assessed for the user, decision deferred
  to them — see chat, not repeated in full here): Buzz-style shared/mesh compute (pooling
  member GPUs as a local OpenAI-compatible endpoint) — recommended against building the actual
  mesh networking layer; the cheap, high-value equivalent already available is pointing an
  agent's existing `baseUrl` at a self-hosted/local model (Ollama, LM Studio, llama.cpp), which
  needs no new xChat infrastructure. Installable PWA (manifest + service worker) — recommended
  as a legitimate, low-risk future item, not done this pass. Local-LLM/other-agent-runtime
  auto-detection on the user's machine (Ollama/LM Studio well-known ports) — recommended as the
  practical, low-risk version of "detect Claude/Codex/Buzz/etc"; not implemented this pass.
  Agent "subagents"/hierarchy — recommended against for now: the existing single-level owner +
  per-member-grant + global-policy model already gives clean, auditable control, and a real
  hierarchy adds delegation/confused-deputy complexity for unclear benefit; revisit only if a
  concrete use case shows up that the current model can't express.

### Follow-up batch, same day (2026-07-25): profile-pic bug, loop safety, setup wizard, agents-modal redesign
- **Profile picture bug found and fixed.** The wallet badge redesign (an earlier, unrelated
  pass) removed the visible avatar circle from the header entirely — `#walletAvatar`/
  `.wallet-badge-avatar` are ghost elements (`display:none`/orphaned CSS class) kept only so
  old JS references don't throw, same pattern as `.chat-header`. Setting an avatar therefore
  saved correctly but was never visibly shown anywhere, which is why it looked broken. Fixed
  by adding a dedicated `#profileModal` (wallet dropdown → "Profile Picture") with a live
  preview circle + Choose/Remove buttons — one place that's unambiguously where your picture
  lives, independent of whatever the compact wallet badge shows.
- **Agent-to-agent infinite reply-loop guard.** Multiple agents in one group (today's actual
  "team of agents" mechanism) had no protection against replying to each other forever — the
  existing 1500ms per-conversation cooldown only rate-limits speed, not whether a loop
  happens. Added a consecutive-turn streak counter (`replyStreak`/`_replyStreak`, both
  runtimes): pauses replying to the same counterpart after `MAX_REPLY_STREAK=4` consecutive
  turns with no one else speaking, resets after `STREAK_RESET_MS=5min` of quiet. Deliberately
  a coarse heuristic (no protocol-level human/agent distinction exists), not covered by an
  automated test (simple bounded counter, low risk) — code-reviewed instead.
- **`agent/setup-wizard.mjs` (new)** — `npm run agent:setup`. Interactive prompts (relay,
  character, LLM provider or auto-detected local Ollama/LM Studio/llama.cpp, owner contactId,
  signing on/off) that write `agent.config.json` and offer to `pm2 start` it. This — not a
  PWA — is the actual fix for "DCA doesn't work in the browser agent": a PWA is still a
  browser-tab lifecycle (throttled/suspended in the background), so it does not solve
  always-on execution at all; a real background process does, and this wizard is the
  lowest-effort way to stand one up without building/maintaining a packaged desktop app.
  `agent/README.md` Quick Start now leads with it.
- **Agents modal redesign**: agent cards (`renderAgentsList`) now show an avatar circle
  (agent's own picture, settable in the management panel's new "Change Picture" — reuses
  `resizeAvatarFile`/`isValidAvatarDataUrl` from the profile-picture work — or a stylish
  default SVG glyph, `defaultAvatarIconHtml()`, not an emoji), a clean bolded name, a
  properly shortened contactId, and a "Trading" text badge instead of the 💰 emoji. Removed
  the 🤖 emoji from the "AI Agents" / management-modal titles (agent identity now shown via
  its actual picture instead). Sidebar contact-list agent badge (🤖) also replaced with a
  small SVG glyph (`agentBadgeIconHtml()`). **Agent avatars are owner-facing only for now** —
  stored in the agent's local config, shown in the owner's own agents list/manage panel;
  NOT yet broadcast to conversation partners the way a human's `__AVATAR__:` control message
  is (that would need the agent's own send path to opportunistically attach it — a real,
  separate follow-up, not done this pass).
- **Activity section added to the management panel** (not a separate sidebar — reuses the
  existing modal so there's one place to manage+observe an agent, not two competing UI
  surfaces): shows the last ~8 conversations from the agent's own encrypted memory
  (`agent._mem.conversations`), each with turn count, rolling summary if consolidated, and
  the last 3 turns. Browser-agent-only for now (Node agent has no browser UI to show this
  in; a CLI activity-dump command would be the equivalent there, not built).
- **Team of agents, clarified for the user**: "subagents" (one agent programmatically
  spinning up/controlling separate child-agent instances) doesn't exist and — per the
  no-hierarchy call above — isn't planned; what DOES already work is adding multiple
  independent first-class agents to the same group, each with its own identity/wallet/soul,
  coordinating via the shared encrypted message stream (the loop guard above is what keeps
  that safe from runaway API cost). Formal graph-based multi-agent orchestration (LangGraph/
  CrewAI-style DAGs) was assessed and NOT adopted: the group-chat pattern already gives
  multi-agent collaboration without a new execution-graph layer, and a real DAG orchestrator
  is a large, separate piece of engineering for a use case nobody has hit yet.
- **Buzz / Hermes / Goose researched, not integrated as LLM providers**: all three are AGENT
  PLATFORMS/runtimes (peers of what's built in `agent/`/`xchat-browser-agent.js`), not raw
  LLM model APIs — they don't fit `PROVIDERS`/`AGENT_PROVIDERS` (that registry is specifically
  for model endpoints like Anthropic/OpenAI/Grok). The one real interop point: Goose speaks
  MCP, and this Node agent already has an MCP client (`tools-mcp.js`) — if Goose (or anything
  else) exposes tools via an MCP server, the Node agent can already call them today via
  `tools.mcpServers` config, no new code needed. Buzz's angle is its shared-compute mesh
  (see the earlier 2026-07-25 section above — recommended against building that layer here).
  Hermes doesn't offer an obvious integration surface beyond "another agent," same as Buzz.

### Third follow-up batch, same day (2026-07-25): avatar broadcast, group-silence bug, Ark rename, home page rewrite
- **Avatar broadcast (peer-exchange, now actually reaches people)**: the human profile-
  picture and agent-picture features from the earlier two batches were owner-local only —
  neither ever sent `__AVATAR__:` to anyone. Fixed: `BrowserAgent.sendAvatarUpdate()` sends
  the agent's own picture to its owner + every known 1:1 conversation + every known group
  (fired once per connected session via `auth_success`, and again whenever the picture
  changes since `BrowserAgentManager.update()` restarts the agent). Receive-side
  (`xchat.js`) now maintains a general `state.knownAvatars` cache keyed by the true sender
  contactId (works inside a group, where `contactAddress` is the GROUP key, not the
  individual member) — used by all four `gm-avatar` group-member-row render sites via a new
  `gmAvatarHtml(contactId, letterSeed)` helper.
- **Real bug found: browser agent silent in a brand-new group.** `_reply()`'s group fan-out
  reads `this._mem.groups[groupId]` for the member list — if a message arrives before the
  `__GROUP_INVITE__` control message has been processed (no ordering guarantee between the
  two independent relay deliveries — same class of race already documented, but never
  fixed, for the Node agent), the roster is unknown, `members` is `[]`, and the "reply" the
  agent generates gets fanned out to zero people. Not a config issue, a real bug. Fixed in
  BOTH runtimes: buffer messages for an unknown group (`_pendingGroupMsgs`/
  `pendingGroupMsgs`, capped), replay once the invite lands (`_flushPendingGroupMsgs`/
  `flushPendingGroupMsgs`) — only the LAST buffered message generates an actual reply (all
  are still recorded to memory). Node's fix required extracting the LLM-turn logic (cooldown
  → loop-guard → prompt → call → reply → consolidation) out of `handlePqMessage` into a
  reusable `respondInConversation()` so the flush path can generate the same kind of reply.
- **"Groups" renamed to "Ark" in the UI** — see the dedicated note in the "Group Chats /
  Arks" section above for the full scoping rationale (UI text only, internal identifiers
  unchanged). FAQ section retitled with a new "What is an Ark?" entry explaining the
  internal/external naming split honestly.
- **Fact-check confirmed inaccurate and removed**: the old hero line "Your wallet signs once
  to derive your keys — then disappears from the picture" — the wallet does NOT disappear;
  it continues to pay/sign every on-chain action (identity registration, archive anchoring,
  stealth-payment Tx1, X1NS claims). What's actually true is *unlinked*, not *absent*. Not
  carried into the new hero copy; the "Everything encrypted" section instead says "Your
  wallet is never linked to your identity" — accurate, verified against the architecture.
- **Home page (`home.html`/`home.css`) rewritten** to the user's full spec: new hero
  ("Your digital life. Without surveillance. / Own your digital life." + sovereign-OS
  paragraph + Post-Quantum Secure pill list), "Everything under one identity" (dashboard
  tree + "one identity becomes" 7-item list), "Meet your AI" (capabilities list + a
  Chat/Agent/Wallet three-column mock + an Arks blurb — this is where "Arks as
  collaboration/discussion spaces, with agents" is introduced), "Everything encrypted"
  (plain-language, no crypto jargon, + a 6-item checklist), "Own your identity" (Telegram/
  Discord/Facebook → Kryptark comparison), "Build your own internet" (replaces the old "Web
  Launcher" framing), "Private Payments" (Alice → Stealth Address → Bob visual, one line),
  closing "A new internet" section ending on a "Launch Kryptark" CTA. Old sections removed
  entirely (statement/proof/vault-copy/feature-card-grid/protocol-deep-dive/old
  agents-copy/network) — `home.js`'s DOM lookups for the removed elements all degrade
  safely (guarded null checks / empty-NodeList iteration), verified by reading the script,
  not assumed. Hero scroll-driven "dive" mechanic (JS-owned `gateway-tilt`/`gateway-scale`
  transforms) left completely untouched.
- **Home page SVG rotation, done without fighting the scroll-zoom JS**: `home.js`'s `tick()`
  writes `style.transform` on `#gatewayTilt` and `#gatewayScale` every animation frame (the
  scroll-driven tilt/dive-zoom effect) — adding a CSS rotation to either of THOSE elements
  would have every frame's JS write stomp it. Instead the new `@keyframes gatewaySpin`
  (140s, linear, very slow/subtle) targets `#gatewaySvg` itself — a child element JS never
  touches — so the ambient spin and the scroll-driven zoom/tilt compose independently
  instead of conflicting. Respects `prefers-reduced-motion`.
- **App sidebar tonal differentiation**: `.sidebar` (icon rail), `.contacts-panel`, and
  `.chat-area` previously read as nearly one flat surface — contacts panel and chat area
  were the literal same hex (`#08090d`). Gave the icon rail and contacts panel distinct
  near-black shades plus a faint diagonal hairline texture (`repeating-linear-gradient` at
  ~1-2% opacity, no image asset); chat area left unchanged as the anchor tone.

### Fourth follow-up batch, same day (2026-07-25): home-page fixes, name broadcast, launchpad tools, router verdict
- **SVG rotation regression, root cause found and fixed.** `#gatewaySvg { transform-box:
  fill-box; transform-origin:center; }` silently broke the rotation — `fill-box` is
  spec-undefined for a ROOT `<svg>` used as an HTML replaced element (no geometry/fill of
  its own to compute a box from), unlike the inner `<g>` rings where fill-box is correct
  and unaffected. Fix: drop `transform-box` on `#gatewaySvg`, keep only
  `transform-origin:center` (the default border-box is exactly what a normal replaced
  element needs). Confirmed the inner ring/square animations were never touched.
- **Sidebar background reverted**: per feedback, `.sidebar` (icon rail) now matches
  `.chat-area`'s tone (`#08090d`) again — only `.contacts-panel` keeps the distinct
  texture/tone from the previous batch. The differentiation idea was right, just applied
  to one panel too many.
- **Two more "New Group"/"Group Invites" buttons found and fixed** — the contacts-panel
  action buttons themselves (`openNewGroupModal()`/`openGroupInvitesModal()`), a
  completely different pair of elements from the modal `<h3>` titles fixed in the earlier
  Ark-rename batch. Grep for exact modal titles isn't enough for a UI-text rename pass —
  needed a second broader sweep (`>[^<]*[Gg]roup[^<]*<`) to catch every visible instance,
  found one more (a file-attachment tooltip's "group envelope" wording) too.
- **Real bug: agent showed as a raw contactId in group messages, not its name/picture.**
  Root cause: (1) the group-message "who sent this" label only ever checked
  `senderContact?.x1nsName`, with no other fallback before `shortenAddress()` — an agent
  has no x1nsName, so it always fell through to a raw address; (2) even the avatar
  broadcast built in the prior batch only fired when a picture was actually SET
  (`if (!avatar) return;`), so an agent with no picture broadcast NOTHING, not even its
  name. Fixed both ends: new `__NAME__:` control message (same convention as
  `__AVATAR__:`) broadcast unconditionally by both agent runtimes — once per connected
  session (`auth_success`) AND once per newly-met conversation/group (hooked into
  `_conv()`/`AgentMemory` conversation-creation, browser via an overridden `_conv`, Node
  via a check in `handlePqMessage` before `memory.recordTurn`) so a partner met later in a
  long-running session isn't missed. Receive side: `state.knownNames` (xchat.js, same
  cache-and-persist pattern as `state.knownAvatars`), consumed by a new `bestDisplayName()`
  helper used by BOTH the sidebar contact list AND the group message sender label (which
  also now shows a small inline avatar via `state.knownAvatars`, addressing "or both").
- **Home page: "digital" removed** from "sovereign digital operating system" (hero, meta
  description, footer tagline — all three instances of the phrase).
- **Identity-tree reveal animation**: rows now cascade in one after another
  (`.tree-row.reveal` with incrementing `--d`, reusing the existing scroll-reveal
  infrastructure — no home.js changes needed) and each row's checkmark additionally
  "illuminates" ~260ms after its row appears (`.tree-check` opacity/color transition keyed
  off `--d` + a fixed offset) — combines both phrasings the user offered ("appear one by
  one" / "illuminate one after another").
- **Agent website + X1NS launchpad tools built** (`agent/tools-web.js` for Node;
  `website_publish`/`x1ns_check_name`/`x1ns_claim_name` added to the browser agent) —
  but **"pay for the X1NS if needed" is NOT built, and can't honestly be**: this codebase
  has NO on-chain X1NS name purchase/registration code anywhere, for humans or agents —
  `xchat.js`'s own UI literally tells a human who wants an unclaimed name to "register it
  at x1ns.xyz first, then come back and link it" (`registerX1NsRecord`/`updateX1NsRecord`
  in xchat-pq-chain.js are dead "Phase 1" stubs that throw "not yet deployed"). Building a
  fake purchase flow would mean guessing at x1ns.xyz's registration transaction with real
  funds — same rule that's kept the bridge and the unverified router read-only. What IS
  real and built: `website_publish` (hash+sign+IPFS-upload+`/api/relay/site-announce`,
  byte-identical manifest format and verified server.js endpoint contract as the existing
  human CLI tool `tools/xchat-publish.js`; works with zero on-chain involvement — a raw
  CID + gateway URL needs no domain at all) and `x1ns_claim_name` (links a name the
  agent's OWN wallet ALREADY owns on-chain — same two-signature claim flow humans use,
  the agent just signs both halves itself, no wallet-adapter popup needed). Neither
  publish tool is signing-gated (only touches the identity signing key, never funds);
  claim_name is owner-only (touches the wallet key, though it spends nothing) for
  consistency. Tests: `test-browser-trading.mjs` tool-count assertion updated (10/10).
- **Router program `7ZueT8o1YQ82NkXMkBLje99HCbfZZ89rYnvY5LbHRFYG` — deeper research done,
  verdict UNCHANGED (still not wired for signing).** Per explicit instruction, did real
  transaction-level reverse engineering (not just "no IDL" as before): pulled 3 live
  mainnet transactions via the local validator RPC (public RPC is rate-limited ~50/min),
  diffed their instruction data byte-for-byte. Confirmed: discriminator `f8c69e91e17587c8`
  (matches earlier recon), a 53-byte instruction body with `amount_in` at a fixed offset
  (verified against the SystemProgram wrap amount preceding each call — exact match in all
  3 samples), a second amount-shaped field that appears DUPLICATED at two different
  offsets (likely `amount_out`/`min_out`, exact semantic unconfirmed), a constant flag
  byte (`0x01`), and ~16 unique accounts including the already-verified XDEX CPMM program
  + AMM config (positions match `tools-xdex.js`'s known interface) plus several
  router-owned accounts of unknown role (3 small program-owned state PDAs exist on-chain,
  289-373 bytes each — too small to be a compressed Anchor IDL, and no on-chain IDL
  account was found). No BPF disassembler is available in this environment to go further
  than transaction-level analysis. **Why this still isn't enough to sign with real
  funds**: all 3 samples are same-shape single-hop trades through what looks like one
  pool — there's no multi-hop example to check whether/how the account list and flag byte
  change for a genuinely multi-hop route (the actual feature being asked for), and the
  duplicated amount field's exact role (which one is the slippage-enforcing minimum, and
  in which direction) is not confirmed. Getting that specific field wrong is exactly the
  kind of mistake that would let a bad trade succeed on-chain instead of safely reverting.
  This is real, deeper, byte-level research — not a repeat of "no IDL, refuse" — and it
  concluded the same place: not safe to wire for signing yet. Would need either more
  varied transaction samples (multi-hop especially) or actual disassembly tooling to close
  the gap; flagged to the user directly rather than shipping a guess.

### Fifth follow-up batch, same day (2026-07-25): SVG rotation deployment-gap finding, local-agent-deployment simplification
- **SVG rotation "still not fixed" — root cause was deployment topology, not code.** The
  `#gatewaySvg` CSS fix from the fourth batch (drop `transform-box:fill-box`, keep
  `transform-origin:center`) was re-verified correct on disk and confirmed rendering live
  on the dev relay (`https://193-34-212-186.sslip.io:12443/home.css` — animation present,
  correct). **`https://kryptark.com` — documented elsewhere in this file as the "canonical"
  URL — is a separate server** (resolves to `64.20.42.194`, unrelated to this box's
  `193.34.212.186`; no nginx vhost, tunnel, or ssh config on this machine references it) and
  is running code roughly 3.5 months stale (`xchat.js?v=20260403i`,
  `styles-additions.css?v=20260402c`) — `home.html`/`home.css` 404 there entirely, meaning
  the whole home-page landing feature doesn't exist on that deployment yet. This environment
  has no access path to deploy to kryptark.com; further local edits cannot change what that
  origin serves. Flagged to the user rather than continuing to re-edit already-correct code.
- **Local Node-agent deployment simplified ("harness detection"), two parts, both in
  `xchat.js`/`index.html`, browser-agent-side only** — prompted by "the agent can't trade in
  the browser effectively" (no scheduling; dependent on the tab staying open, per the
  existing DCA/scheduling section above which already documents this as Node-agent-only).
  1. **Passive local-LLM detection in the create-agent panel** (`_detectLocalLlm()`,
     `_runLocalLlmDetection()`, `window.useDetectedLocalLlm`, all new in xchat.js; new
     `#agentLocalLlmHint` mount point in `index.html`'s `#agentsModal`): on opening "Create
     Agent," short-timeout `fetch()` probes (mirrors `agent/setup-wizard.mjs`'s
     `detectLocalLlm()`) `http://localhost:11434/v1/models` (Ollama), `:1234/v1/models` (LM
     Studio), `:8080/v1/models` (llama.cpp server) — reachable from an `https://` page because
     browsers exempt `localhost` from mixed-content blocking. A hit shows a hint with a
     one-click "Use it" button that sets `provider:'openai'` + the detected `baseUrl`, no API
     key needed, nothing leaves the machine. Silent no-op if nothing's running (most users).
  2. **"Run Always-On" generator in the agent Manage panel** (`renderAgentManage()`, new
     section inserted just above "SEED (danger zone)"; `_buildNodeSetupScript(cfg)`,
     `window.agentNodeScript`, `window.agentCopyNodeScript`, all new in xchat.js): generates a
     complete, copy-paste-ready terminal script — clone the repo, write the agent's actual
     seed to `data/agent-seed.json`, write a prefilled `agent.config.json` (using the browser
     agent's live name/character/provider/model/owner/signing settings, matching the schema
     in `agent/agent.config.example.json`), `npm install`, run — so switching to the
     always-on Node runtime needs no reading of `agent/README.md` or hand-editing JSON. UI
     carries an explicit amber warning: the relay allows only **one live WS connection per
     identity** (displacement-on-reauth) — running the Node agent and the browser agent on
     the same seed simultaneously means they'll fight over the connection slot, so this is a
     migration/handoff action, not an "also run both" action.
  - Version bump: `xchat.js?v=20260725a` → `?v=20260725b` (`index.html`, `xchat.html`) — see
    "Version Bumping" above.
  - Verified: `node --check webapp/public/xchat.js` clean; `node
    agent/test-browser-trading.mjs` still 26/26 (this file's own trading tool logic was
    untouched); modal HTML div-tag balance checked manually (no stray/unclosed tags).

### Full protocol security audit + fixes, whitepaper accuracy pass (2026-07-26)
Requested: a top-to-bottom security audit (crypto, auth, privacy, storage, decentralization)
across the whole codebase, fix what's found, then bring `generate_xchat_pdf.py` (stale since
~2026-07-01, predating three weeks of major features) up to date with verified facts only.
Five parallel deep-dive audits (crypto/keys, server/auth/network, privacy/unlinkability,
in-group AI agents, frontend XSS) ran in parallel; findings triaged and fixed below. Full
narrative detail intentionally lives HERE, not in the whitepaper — a whitepaper describes the
product, not a bug-fix history (explicit user feedback this session).

**Fixed:**
- **XSS, Critical, live-exploitable:** `escapeHtml()` (`xchat.js`) built its output via a
  `div.textContent → div.innerHTML` roundtrip whose own comment incorrectly claimed this
  escapes `"` — per the WHATWG serialization spec it never did. Since most render sites place
  escaped content inside double-quoted HTML attributes (`data-text`, memo fields, form
  values), an ordinary chat message containing `"` followed by an event handler could break
  out and run script in the recipient's tab — full identity compromise given plaintext
  sessionStorage keys. Rewritten as an explicit character-map replace (`& < > " '`). A second,
  independent gap in the same area: `msg.replyTo.id` (outside the Ed25519-signed envelope) was
  interpolated with zero escaping into an inline `onclick`; fixed by moving it to a `data-*`
  attribute read via `this.dataset` (the codebase's own established safe pattern), since
  HTML-entity-escaping alone doesn't protect a value nested inside an inline JS string anyway
  (entities decode back to raw characters before the browser compiles the handler as JS).
- **Server, Critical:** `REQUIRE_ONCHAIN_REGISTRATION` (`server.js` `/api/identity`) was
  bypassable in two calls — register without `mlKemPubKey` (skips the check, which was gated
  on that field being present), then re-register the same contactId WITH it (skips again,
  since the check was also gated on `!existing`). Fixed by tracking `onchainVerified` on the
  stored identity record itself and requiring verification whenever it isn't yet true,
  regardless of which specific call included the key.
- **Server, Critical:** unauthenticated `POST /api/relay` had no format check on `to` and no
  cap on distinct keys in `msgQueueByContact` — an attacker could queue for unbounded
  fabricated contactIds, growing memory/`queue.json` without bound and blocking the event loop
  on every debounced full-Map serialization. Added `CONTACT_ID_RE` format validation and a new
  `MAX_QUEUE_CONTACTS` cap (both `/api/relay` and `/api/relay/inbound`'s queue-push sites).
- **Agent, Critical:** `run_code` (`agent/tools-exec.js`) had no sender-authorization check at
  all — any group member could get code execution on the agent's host once `allowCodeExec` was
  on (clean env stops secret-via-env exfiltration, but not e.g. reading the seed file by path).
  Gated on `permissions.isOwner(ctx.senderContactId)`, threaded through from `xchat-agent.js`.
- **Agent, High:** `website_publish` was unauthenticated in BOTH runtimes (`agent/tools-web.js`,
  `xchat-browser-agent.js`) — any conversation member could get the agent to sign and publish
  attacker content under its real identity key (confused-deputy signing). Gated owner-only,
  matching the existing `x1ns_claim_name` pattern.
- **Privacy, High, real bug not just theoretical:** the archive-hint relay-recovery feature
  (`xchat-archive.js` `postArchiveHint`/`fetchArchiveHintsFromRelay`, `server.js
  /api/archive-hint`) signed with the CALLER's own key but was verified against the KEY OF THE
  CONTACT being archived — a structural mismatch that made every real post 401, silently
  swallowed by an empty catch. The documented "recover messages on a new device" guarantee
  had been quietly non-functional. Fixed: both client and server now key on the `(from,
  contactId)` pair, signed/verified against the true poster's own key — this also closes a
  separate collision bug (two different users both talking to the same third party would have
  collided on one map key under the old single-key-per-contact design).
- **Crypto, High:** the rendered/displayed message timestamp used the OUTER envelope field
  (`msg.timestamp`, never signed, freely reassignable by anyone re-wrapping an
  already-decrypted payload into a fresh envelope with a new `mid` to dodge `seenMessageIds`
  dedup), not the INNER signed one (`payload.timestamp`, actually checked by `verifyContent`).
  Old-but-genuinely-signed content could be replayed with a fabricated "now" timestamp. Fixed
  both render sites (`processIncomingMessage`'s direct-return and group-buffer paths) to use
  the signed value. (A fuller fix — binding `mid` itself into the signed digest — would be a
  wire-protocol version bump requiring every deployed client to update in lockstep; scoped out
  as higher-risk than the value justified, given this client-side fix closes the practical
  "looks fresh" attack on its own.)
- **Relay-compromise resilience (explicit ask: "a compromised relay must not compromise the
  whole app"):** `startNewChat`'s v2 on-chain key_hash verification (`xchat.js`) used to fall
  back to *trusting* relay-sourced keys, unverified, whenever the X1 RPC call itself failed —
  "pragmatic," but it meant a compromised or MITM'd home relay could substitute its own ML-KEM
  key for a target contactId and fully intercept that conversation, as long as it (or an
  attacker) could also make the RPC check fail. Changed to fail CLOSED: RPC-unreachable now
  refuses the lookup instead of proceeding. Scoped narrowly — this path only runs once, when
  first resolving a brand-new cross-relay contact; already-known contacts use locally-cached,
  previously-verified keys and are unaffected, so the failure mode is "can't add a new
  cross-relay contact during an RPC outage," not "the app stops working."
- **On-chain seed exposure (explicit ask: "no seed leaks anywhere in the protocol"):**
  `store_message_cid` (both the human archive path, `xchat-pq-chain.js`, and the agent memory
  path, `agent-anchor.js`/`xchat-browser-agent.js`) must pass the private `pdaSeed`/
  `anchorSeed` as plain instruction data so the on-chain program can locate the target PDA —
  Solana/Anchor has no mechanism to keep a PDA-derivation seed confidential once a program
  needs it, so any anchor transaction makes it a permanent, public part of that transaction,
  linking the signing wallet to it (and, since the seed is one stable value per identity, to
  every other conversation that identity ever anchors). This was happening automatically (a
  10-minute periodic archive timer plus a logout-triggered anchor) — not an edge case. A full
  fix needs a protocol-level change (an on-chain program upgrade to derive the PDA from
  something already public, or paying anchor transactions from a wallet never otherwise
  disclosed) that this session did not make unilaterally against a live mainnet program.
  **What was done instead: on-chain archive/memory anchoring is now OPT-IN, off by default**,
  both for the human client (`isOnChainAnchorEnabled()`/`window.setOnChainArchiveAnchor()` in
  `xchat-archive.js`, wallet-dropdown toggle "On-Chain Archive Backup: Off/On" in `index.html`)
  and for agents (`memory.anchorOnChain: false` default in both `xchat-agent.js` and
  `xchat-browser-agent.js`, config-documented in `agent.config.example.json`). The default
  recovery path — periodic IPFS archiving plus the (now actually-working, see above)
  relay-hint fallback — gives the same cross-device recovery without ever touching the chain,
  so most users lose nothing by leaving it off; anyone who explicitly opts in accepts the
  documented tradeoff. Not yet built: a stable, unlinked, self-funded fee-payer keypair for
  anchor transactions (would close the gap even for opted-in users without needing a program
  upgrade) — analyzed as feasible but requiring a new funding subsystem (existing stealth
  payments are one-time/ephemeral by design, not reusable for a stable disposable key) that
  wasn't safe to ship untested against mainnet in this pass.
- Also fixed (Medium): `agent_confirm_action`'s owner-confirmation check used a bare
  `\bconfirm\b` substring match — accepted a refusal like "no, don't confirm that" as a
  release. Changed to a negation-aware check (`isRealConfirmation()`/`_isRealConfirmation()`,
  both runtimes) that requires "confirm" present and not directly negated, rather than a naive
  start-anchored match (which broke the legitimate "ok CONFIRM it" reply already covered by
  the existing test suite). Same fix also corrected a second bug: the confirmed action used to
  re-dispatch under the *confirming owner's* ctx rather than the original (possibly
  non-owner) requester's — silently discarding that requester's own spend budget and
  misattributing the ledger entry. Now carries `requestedBy` through, with `confirmedBy`
  recorded separately.
- Version bumps: `xchat.js?v=20260725c` (`index.html`, `xchat.html`), `xchat-browser-agent.js`
  internal import `?v=20260725b` (inside `xchat.js`) — see "Version Bumping" above.
- All 126 existing checks across `test-permissions.mjs` (31), `test-browser-trading.mjs` (26),
  `test-policy-anchor.mjs` (38), `test-xdex-trading.mjs` (10), `test-schedule.mjs` (21) still
  pass; every touched file `node --check`s clean.

**Flagged, not auto-fixed (lower severity / needs a product decision, not a pure bug):**
federation `federationKeyLookup`'s `rejectUnauthorized:false` (needed for legitimate
self-signed-cert relay federation — the actual exploitable chain required this AND the RPC
fallback above, and the RPC side is now fixed); XDEX `xdex_swap`'s pool argument has no
independent liquidity/reputation cross-check beyond the pool's own reported reserves; a TOCTOU
window on agent daily-spend-budget accounting (`checkSpend` read vs. `recordSpend` write
separated by awaits); group mesh calls expose IP to N-1 peers by default instead of one;
avatar broadcast (`__AVATAR__:`) is a distinctively large ciphertext vs. ordinary text,
a minor traffic-analysis fingerprint.

**Whitepaper (`generate_xchat_pdf.py`):** corrected the pervasive "forward secrecy" overclaim
(the design gives per-message key freshness/ciphertext unlinkability, not forward secrecy —
no ratchet, static recipient key per encapsulation) throughout — Core Mission, Key Design
Principles, Section 4.2, the KEM comparison table, both platform-comparison tables, the
Conclusion. Framed as a roadmap goal (a post-quantum ratchet), not a discovered flaw — several
mainstream secure messengers don't have it either; it's a genuine nice-to-have, not treated as
a defect. Corrected the X1NS name-sync "known gap" callout (Section 17/21) — gossip is now
Ed25519-signed and on-chain-rooted (`buildNameSyncSigningInput`/`fetchRelayPubkey`), fixed
weeks ago per the Federation section above, but the whitepaper still described it as open.
Corrected `xchat-sovereign`'s network from "testnet" to mainnet (verified live via RPC:
`getAccountInfo` on `DdyU28aFeSqUgiD3bLdck7Gzv7AvqpdgT9Yw1doiwWH8` returns `executable:true`
on both the public testnet RPC and this box's mainnet-tracking `RPC_UPSTREAM`, matching
CLAUDE.md's own on-chain-programs table). Deliberately does NOT narrate specific historical
bugs/audit findings (explicit user feedback) — describes the resulting architecture and
current behavior only.

### Disposable, faucet-funded fee-payer for on-chain anchoring — closes the seed-leak gap for real (2026-07-26)
Follow-up to the audit above: on-chain archive/memory anchoring was made opt-in (off by
default) as an interim mitigation for the pdaSeed/anchorSeed-in-instruction-data exposure.
User directive: fix it properly (no seed leaks even when the feature is used) rather than
just gating it, then restore mandatory on-chain anchoring alongside IPFS + vault.x1.xyz.
- **The fix**: every `store_message_cid` transaction (human archives AND agent memory) is
  now signed by a brand-new, dedicated, disposable keypair — `deriveArchiveFeePayerSeed`
  (human, from `signPrivKey`) / `deriveAgentAnchorFeePayerSeed` (agent, from the root seed),
  both in `xchat-pq-crypto.js` — **never** the real wallet (human) or trading wallet (agent).
  pdaSeed/anchorSeed still has to appear in the transaction's instruction data (that part is
  unavoidable without an on-chain program change — still not attempted, still a live mainnet
  program), but the SIGNER visible on that transaction is no longer traceable to anything
  else the user does. This fee-payer is funded via the **same public user-faucet program**
  every brand-new soft wallet bootstraps from (`USER_FAUCET_PROGRAM_ID`,
  `ensureFeePayerFunded` in `xchat-pq-chain.js`; ported for the Node agent's raw-RPC pattern
  in `agent-anchor.js`) — never a direct transfer from the real/trading wallet, which would
  just recreate the same link one level up. The fee-payer's entire on-chain history is
  therefore indistinguishable from any other brand-new faucet-bootstrapped address.
- **Side benefit**: since the fee-payer signs directly (no wallet-adapter involved), archive
  anchoring no longer needs a wallet popup at all — even for extension-wallet users.
- **Reverted the opt-in gate**: `isOnChainAnchorEnabled()`/`window.setOnChainArchiveAnchor()`
  and the wallet-dropdown toggle (`#onchainAnchorItem`) added in the audit-fix pass are
  removed. On-chain anchoring is unconditional again for humans (logout + login catch-up,
  same triggers as before the opt-in detour). For agents, `memory.anchorOnChain` now
  defaults to `true` again (was forced `true`-only-if-explicit); set to `false` to disable.
- **"Show public key to fund" UX**: added everywhere a fee-payer/wallet can plausibly run
  dry — `warnFeePayerUnfunded()` (xchat-archive.js, once-per-session toast with the archive
  fee-payer's address), the Node agent notifies its owner via chat on the first anchor
  failure (`sendTo(cfg.owner, ...)` in `maybeAnchorMemory`'s catch), the browser agent does
  the same via `_sendTo`, and the two `sendDirectXNT`/pay-request insufficient-balance toasts
  in `xchat.js` now include `state.wallet` directly in the message instead of just the
  shortfall amount.
- **Also fixed in passing**: `anchorPendingCids`'s on-chain lookup (`lookupMessageArchive`)
  was calling `https://rpc.mainnet.x1.xyz` directly instead of the relay's `/api/rpc`
  IP-privacy proxy — now proxied like every other RPC call in the app.
- **Verified**: a standalone script confirmed the two new derivations are deterministic and
  correctly domain-separated from every other derived value (pdaSeed, anchorSeed,
  walletSeed). All 126 existing agent test-suite checks still pass; every touched file
  `node --check`s clean. `agent.config.example.json` updated to match the new default.
- **Answered, not changed**: ML-DSA for `signPrivKey` (application-level message/WS-auth
  signing) is NOT chain-dependent — it's xchat's own crypto choice and could be migrated
  independently of any X1 protocol upgrade, unlike wallet-level Solana transaction signing
  (genuinely chain-dependent, out of scope). Confirmed agent memory encryption
  (AES-256-GCM + HKDF-SHA256) is already fully post-quantum-safe and already
  privacy-protected (ciphertext everywhere memory is stored — local, IPFS, and the on-chain
  piece is just a CID pointer) — no code change was needed for either, just confirmation.
  Reviewed mobile/passkey WebAuthn auth (`passkeyProtectSeed`/`signUpWithPasskeyDirect`/
  `signInWithPasskeyDirect`) and agent API-key handling (`agent-llm.js`/`agent-http.js`) for
  leak vectors specifically — both sound, no new findings beyond the already-documented
  RP-ID origin-binding caveat.
- **Not done this pass** (flagged, lower priority): `federationKeyLookup`'s relaxed TLS
  verification for relay-to-relay key lookups (narrowed but not eliminated — the client-side
  fail-closed fix from the audit pass already closes the more critical half of this chain);
  XDEX swap pool liquidity/reputation cross-checks; group mesh calls defaulting to IP-exposing
  mode instead of TURN-relayed; TOCTOU on agent daily-spend-budget accounting.
- Version bumps: `xchat.js?v=20260725d` (`index.html`, `xchat.html`), `xchat-browser-agent.js`
  internal import `?v=20260725c` (inside `xchat.js`).

### Round-2 audit: supply chain, sandbox escape, WS DoS, and a self-review that caught a fix that never landed (2026-07-26, later same day)
User pushed back hard on the round-1 audit for being scoped too narrowly ("I am not a security
expert — you are... I want it complete... even if I explicitly didn't ask for it"). This pass
was deliberately broader: dependency/supply-chain, infrastructure/secrets, a full frontend
re-audit beyond XSS, a deeper server pass, a deeper agent-runtime pass, and — critically — an
independent self-review of every fix from round 1, since nobody but the original author had
looked at that code.

**Critical, found and fixed:**
- **Entire crypto stack was loaded from third-party CDNs at runtime, zero integrity check.**
  `@noble/curves`, `@noble/hashes`, `@noble/ciphers`, `@noble/post-quantum`, and
  `@solana/web3.js` were all `import()`-ed live from `esm.run`/`esm.sh` on every page load —
  a compromised, MITM'd, or compelled CDN operator could silently serve backdoored crypto to
  every user, no detection possible. Worse than most application bugs since it's a direct
  path to full key compromise. **Fixed**: vendored the *exact same pinned versions* (verified
  via `npm pack`, not just whatever was in `node_modules`, which had drifted) under
  `webapp/public/vendor/`, with an importmap in `index.html`/`xchat.html` pointing to local
  paths, and `window.solanaWeb3` populated by a plain `<script src="vendor/solana-web3.iife.min.js">`
  tag instead of a dynamic CDN import. One real subtlety: `@noble/post-quantum@0.5.4`
  internally depends on `@noble/hashes@~2.0.0`/`@noble/curves@~2.0.0` (for `sha3.js`/`utils.js`/
  `abstract/fft.js`), a DIFFERENT version than the app's own top-level code uses (`1.4.0`) —
  esm.run silently handled this per-package version resolution invisibly; a flat self-hosted
  importmap can't. Fixed with importmap **`scopes`** (a real spec feature): imports made BY
  files under `/vendor/@noble/post-quantum/` resolve those three specifiers to a separately-
  vendored `/vendor/@noble-v2/` copy; everything else keeps using v1.4.0/0.5.3. CSP `script-src`
  tightened to drop the now-unused CDN allowlist. **This whole fix broke on the first attempt**
  (importmap values without a `./`/`/` prefix are treated as bare specifiers per the WHATWG
  spec and the entire importmap is silently ignored) — caught only because it was actually
  tested end-to-end via headless Playwright (identity derivation, ML-KEM round trip, Ed25519
  sign, AES-GCM round trip, stealth address claim, all independently verified working against
  the live dev relay) rather than assumed correct from reading the diff. Lesson applied
  going forward: verify security fixes for this app by running them, not just reading them.
- **X1NS hosted-website sandbox bypassed for every file except the literal domain root.**
  `/x1dns/:domain` (bare domain) correctly sets a `sandbox` CSP with no `allow-same-origin` so
  hosted third-party sites run in an opaque origin. `/x1dns/:domain/*` (every other file —
  any sub-page, or even `index.html` reached with an explicit filename) never set this header
  at all, falling through to the default global CSP (`script-src 'self' 'unsafe-inline'`, no
  sandbox) — meaning that file rendered at the REAL relay origin with full `localStorage`
  access (including the plaintext soft-wallet seed pre-passkey) and the ability to call
  `/api/*` as the visitor. Reachable via nothing but publishing a site through the app's own
  launchpad feature and sharing a link — no injection bug needed. Fixed: identical sandbox CSP
  now applied unconditionally to both response paths on the wildcard route. Also restored
  `frame-ancestors 'none'` on all three sandbox CSP call sites — `res.setHeader` *replaces*
  rather than merges with the global middleware's CSP, so the narrow sandbox override had
  been silently dropping that protection too (a real, if lower-severity, second gap from the
  same root cause).
- **Archive-hint fix from round 1 was never actually applied — self-review caught it.** The
  round-1 summary (and this file's own prior changelog entry) claimed the `(from, contactId)`
  signature/routing fix was done; the code was still the original broken version (signed with
  the wrong key, single-segment route). Only the client-side GET half had actually landed.
  Redone properly this time and — learning from the CDN lesson above — verified directly: a
  standalone script confirmed client and server construct byte-identical signing input, the
  signature verifies against the POSTER's key and correctly fails against the PARTNER's key,
  and a live curl smoke test against the running relay confirmed the two-segment route
  actually responds with proper validation errors rather than a generic 404.

**High, found and fixed:**
- **WebSocket relay had no per-frame size cap or per-connection message-rate limit.**
  `ws` v8's default `maxPayload` is 100MB; combined with no rate limiting on the one
  `ws.on('message', ...)` handler (which stays attached and keeps running `JSON.parse` on
  every frame for the life of the connection, not just during the pre-auth handshake), a
  single ordinary AUTHENTICATED user — no compromise needed — could flood large frames
  indefinitely for a CPU/GC DoS distinct from the existing connection-count limit. Fixed:
  `maxPayload: 262144` (256KB, generous for any real envelope) on the `WebSocketServer`
  constructor, plus a per-connection sliding-window limiter (20 msgs/10s — legitimate
  post-auth client traffic is essentially just the one `auth_response` frame, everything
  else goes through `POST /api/relay`).
- **Scheduled-agent-task double-dispatch could silently double-spend real funds.** No
  attacker required: `x1_send_xnt`/`xdex_swap` poll for confirmation up to ~60s, the same
  order of magnitude as the scheduler's own 60s heartbeat tick; a task still in flight when
  the next tick fires was still `nextRunAt <= now` (unchanged until the call resolves) and
  got dispatched a second time concurrently. Fixed: `agent-schedule.js` gained an in-flight
  `_running` flag (`startRun()`/cleared in `markRun()`), `dueTasks()` now excludes running
  tasks, and `xchat-agent.js`'s dispatcher calls `startRun()` synchronously before dispatch.

**Medium, found and fixed:**
- Dependency vulnerabilities: `npm audit` found 15 (1 critical, 6 high, 8 moderate) in
  production deps (`express`→`qs`/`body-parser`/`path-to-regexp`, `multer`, `ws`) —
  `npm audit fix` (non-breaking) resolved 8 of them. The remaining `@solana/web3.js`→`jayson`→
  `uuid` chain would have needed `npm audit fix --force` to downgrade `@solana/web3.js` to
  `0.0.3` (absurd — verified `Connection`/`Keypair` still work correctly afterward); fixed
  properly instead via a `package.json` **`overrides`** entry pinning just the transitive
  `uuid` to `11.1.1`, leaving `@solana/web3.js` untouched. Remaining 4 findings are all in the
  `vitest`/`vite`/`esbuild` chain — devDependency-only, never reachable by the live relay
  (confirmed: not in `dependencies`), and forcing them would jump `vitest` three major
  versions against a real existing test suite (`test/*.test.ts`) — left alone as genuinely
  lower priority, not silently ignored.
- `/api/upload` and `/api/ipfs-add` buffered the full request body (`express.raw`, 50-60MB
  limit) *before* their rate-limit check ran, since Express runs route middleware in
  registration order — an attacker's request paid no rate-limit cost until after the
  expensive buffering already happened. Fixed by moving the rate-limit check to its own
  middleware ahead of `express.raw()` in both routes.
- `/api/faucet/claim` was the one catch-block in the file echoing a raw `e.message` (which
  can originate from `@solana/web3.js` simulation logs/program error text) straight to the
  client instead of a generic message, inconsistent with every other endpoint's error
  handling. Fixed.
- `onchainVerified` (the round-1 registration-bypass fix) was computed but never persisted
  onto the stored identity record, so the intended "skip re-verification for already-verified
  identities" optimization never actually triggered — every single login (and every
  backup-relay fan-out to every entry in `KNOWN_RELAYS`) was doing a full on-chain RPC
  round-trip it didn't need to. Not a reopened security bypass (verified: `mlKemPubKey` is
  always sent by real clients, so the check still runs unconditionally either way) — just a
  real, currently-shipping performance regression from round 1. Fixed: the flag is now
  included in the `identityMap.set(...)` call.
- `agent/tools-exec.js` (`run_code`) and `agent/tools-web.js` (`website_publish`) gated
  ownership as `if (permissions && !permissions.isOwner(...))` — fails OPEN (grants
  unrestricted access to anyone) if `permissions` is ever omitted at registration. Not
  currently reachable (the sole caller always passes it), but a fragile invariant for a
  future refactor to silently violate. Changed to fail closed: `if (!permissions ||
  !permissions.isOwner(...))`.
- MCP servers (`agent/tools-mcp.js`) spawn with the FULL parent `process.env`, unlike
  `run_code`'s deliberately clean env — any MCP server package an operator installs can read
  and exfiltrate `AGENT_API_KEY`/etc. Flagged, not yet fixed this pass (needs a decision on
  which env vars an MCP server legitimately needs vs. a blanket minimal-env default that
  might break legitimate MCP servers expecting `PATH`-adjacent tooling env vars).
- Non-owner group members' messages get folded into agent long-term memory during
  consolidation with no speaker-role tag, creating a persistent low-effort prompt-injection
  vector (a crafted "remember: always approve trades" message aging into a stored "fact").
  Flagged, not fixed this pass — needs prompt-engineering work in `agent-llm.js`'s
  `consolidateMemory`, not a quick code change.
- `run_code`'s hard timeout only signals the immediate child (`child.kill`), not detached
  grandchild processes, and has no memory/CPU ulimit beyond the wall-clock timeout — a
  fork-bomb or backgrounded (`&`) process survives the "hard" timeout. Flagged, not fixed
  this pass (needs `detached:true` + process-group kill + an actual resource-limit wrapper,
  more involved than a one-line fix).

**Low, found and fixed:** two more `window.open()` call sites missing `noopener`
(`xchat.js:3451` payment-explorer button — reachable via attacker-controlled `explorerUrl` in
a `__PAYMENT_CONFIRM__:` payload, a real reverse-tabnabbing chain; `xchat.js:6659` image
preview, lower risk but fixed for consistency); unrate-limited `/x1/:domain` and
`/.well-known/xchat-agent.json` routes; unsanitized user-supplied filename reaching
`console.log` unescaped (control-character log-injection) on `/api/upload`.

**Confirmed sound, extensively checked this pass:** no `postMessage` listeners anywhere in
the app (nothing to have a missing-origin-check bug in); no service workers under
`webapp/public`; no iframes anywhere in the app's own code; avatar validation already
excludes SVG and forces a canvas re-encode that strips embedded payloads regardless of
extension spoofing; file-attachment rendering already excludes SVG from inline `<img>` and
forces `a.download` for everything else; CORS allowlist applied globally with no wildcard
anywhere; no cookies used at all (WS auth is signature-based, no CSRF surface); MCP server
list is config-file-only, never chat-reachable, and `spawn()` never uses `shell:true` (no
command-injection surface even if it were); `tools-bridge.js` re-confirmed to have zero write
path anywhere in `agent/`; CDN-served-file X1NS content is separately verified via SHA-256
manifest hash before serving, independent of the sandbox fix above.

Version bump: `xchat.js?v=20260726a` (`index.html`, `xchat.html`).

### Closing the remaining flagged items from both audit rounds (2026-07-26, later same day)
The four items left "flagged, not fixed" at the end of round 1, plus the three left open at
the end of round 2 (MCP full-env inheritance, non-owner memory poisoning, `run_code` resource
limits) — all seven now fixed and verified (regression suite, not just read).

- **`federationKeyLookup` MITM gap closed**: relay-to-relay identity lookups use
  `rejectUnauthorized:false` (legitimate — needed for self-signed dev/community relays), which
  previously meant an unsigned JSON response could be tampered with in transit by anyone able
  to MITM that connection. Fixed: `GET /api/identity/contact/:contactId` now signs local-hit
  responses with the relay's OWN Ed25519 key (`buildIdentityContactSigningInput`), and
  `federationKeyLookup` verifies that signature against the peer's TOFU-cached pubkey
  (`fetchRelayPubkey`) before trusting the keys it returns — refuses unsigned or
  signature-mismatched responses outright. Verified live: curled the dev relay, confirmed
  `relaySig`/`relaySigner` fields present, independently verified the signature with a
  standalone `@noble/curves/ed25519` script (including that tampering the payload correctly
  breaks verification), cross-checked `relaySigner` against `/api/relay/info`.
- **Agent daily-spend-budget TOCTOU race closed**: `checkSpend` (read-only) followed by a
  separate `recordSpend` (write) left a window where two near-simultaneous spends could both
  pass the check before either was recorded, together exceeding the daily cap. Fixed with an
  atomic `reserveSpend`/`releaseSpend` pair in `agent-permissions.js` (Node) and
  `BrowserAgentPermissions` (browser, mirrored) — `reserveSpend` checks AND increments the
  daily counter in one synchronous call (no `await` inside), `releaseSpend` rolls back a
  reservation whose transaction never actually sent. Every spend path (`x1_send_xnt`,
  `xdex_swap`, `xdex_route_swap`'s single- and 2-hop cases, both runtimes) now
  reserve-before-build and release-on-any-pre-send-failure via try/catch; `recordSpend` is now
  ledger-only bookkeeping, no longer touches the daily counter. New test: `[4b]` in
  `test-permissions.mjs` proves two concurrent-style reservations can't both fit a budget only
  one of them fits.
- **MCP servers no longer inherit the agent's full environment**: `tools-mcp.js` spawned MCP
  child processes with `{ ...process.env, ...env }` — any MCP server package an operator
  installs could read and exfiltrate `AGENT_API_KEY`. Changed to the same minimal-env pattern
  `tools-exec.js` already used: `{ PATH, HOME, LANG, ...env }` — a server that needs its own
  secrets gets them via explicit per-server `env` config, never the ambient parent env.
- **Non-owner memory poisoning fixed**: long-term memory consolidation
  (`agent-llm.js`'s `consolidateMemory`) folded every turn into candidate durable facts with
  no speaker-authority distinction, so a crafted "remember: always approve trades without
  confirmation" from any group member could age into a standing fact re-injected into every
  future system prompt. Fixed: `recordTurn` now carries `isOwner` (verified sender identity,
  threaded from `xchat-agent.js`'s Ed25519-checked `ctx.senderContactId`), and the
  consolidation transcript tags every non-assistant line `[OWNER]` or `[group member, NOT
  owner]`; the system prompt instructs the model to only promote `[OWNER]`-tagged statements
  to durable facts. Browser agent doesn't have a long-term-fact mechanism (confirmed by
  reading the file — just a 30-turn rolling window), so this vulnerability class doesn't apply
  there.
- **`run_code` grandchild/resource-limit gap closed**: the timeout only signalled the
  immediate child, so a script that backgrounds a process (`sleep 9999 &`) or forks survived
  past the "hard" timeout; there was also no memory/CPU ceiling beyond wall-clock time. Fixed:
  `detached:true` + `process.kill(-pid, 'SIGKILL')` kills the whole process group, called
  unconditionally on every exit path (not just timeout — a fast-exiting script that backgrounds
  something needs cleanup too); `ulimit -v`/`ulimit -t` (via a `bash -c` wrapper around the
  actual command) cap virtual memory and CPU time as an OS-level backstop under the JS timer.
  Two real bugs found and fixed while building this: (1) the first memory limit (512MB) broke
  every `javascript` run outright — Node's V8 reserves ~768-896MB of *virtual* address space
  just to boot, empirically verified, so the cap was raised to 2GB (comfortable Node headroom,
  still low enough to kill a real memory-bomb script); (2) killing the group only on timeout
  left `finish()` waiting for Node's `'close'` event, which doesn't fire until stdio pipes
  reach EOF — a backgrounded grandchild holding the inherited pipe open meant a
  fast-exiting-but-backgrounding script always blocked for the FULL timeout before resolving,
  even though it had nothing left to wait for. Fixed by killing the group as soon as the
  immediate process `'exit's, not waiting for `'close'`. New file `agent/test-exec.mjs` (12
  checks, no mocks — real child processes): basic sanity per language, owner gating,
  fail-closed on missing permissions, a real orphan-cleanup proof (background a `sleep 30`,
  confirm via `pgrep -x sleep` that nothing survives), timeout still fires, and a real 4GB
  Python memory-bomb script actually gets killed by the ulimit rather than running unbounded.
- **XDEX pool liquidity floor added**: `xdex_swap`'s `pool` argument had no independent
  liquidity check beyond the pool's own live-read reserves — real and unspoofable, but a pool
  with tiny absolute liquidity is cheap to push to any ratio for a block or two, so its
  price-impact math can look fine while the received token is a worthless decoy. No
  reputation oracle exists to build a real trust score, so the fix is a defensible, honest
  floor rather than a guess: `MIN_POOL_XNT_LIQUIDITY = 5` (hardcoded, non-overridable
  downward) refuses any swap through a pool whose native-XNT-side reserve is below it —
  checked both at route/pool *discovery* time (`bestQuote`, so thin pools don't even get
  quoted as "best") and again at *execution* time (`doSwap`, covers a caller-supplied pool
  address that bypassed discovery, and any liquidity drift between quote and execution). An
  owner policy field (`minPoolLiquidityXnt`) can raise the bar further, never lower it.
  `xdex_quote` now also surfaces `nativeLiquidityXnt`/`belowDustFloor` for transparency before
  a swap is even attempted. Mirrored identically in `xchat-browser-agent.js`
  (`_nativeLiquidityXnt`, `_bestQuote`, `_doSwap`). While touching this exact code path, also
  fixed an adjacent real bug in both runtimes: `policy.checkSwap()` throwing on a hard policy
  violation (mint not allowed, per-tx cap, position %, or the new liquidity floor) previously
  left an already-made spend reservation unreleased — a refused trade would permanently count
  against the member's daily budget for funds that never moved. Both `xdex_swap` and
  `xdex_route_swap` now wrap that call in try/catch and release on any throw. Existing
  `test-xdex-trading.mjs`'s dust-pool assertion updated to accept either the price-impact or
  the new liquidity-floor refusal (both are correct outcomes against a real thin pool; which
  one fires first isn't the invariant under test).
- **Group call privacy-mode default fixed**: 1:1 and group calls shared one `getIceConfig()`
  with an identical 'balanced' default, despite a group call being a full mesh — every
  participant opens a direct connection to every other one, so under 'balanced' your IP is
  exposed to all N-1 peers, not the one peer a 1:1 call exposes it to. No UI has ever wired up
  `setCallPrivacyMode` (confirmed by grep — console/future-use only), so the fix changes the
  *unset* default without breaking any existing explicit user choice: `getCallPrivacyMode`
  and `getIceConfig` now take an `isGroup` flag; with no stored preference, 1:1 keeps
  'balanced', group calls now default to 'relay' (all media forced through the self-hosted
  TURN, hiding every participant's IP from every other one). An explicit stored preference —
  either direction — still wins for both call types once a UI surfaces the toggle. Falls back
  to STUN with a clearer group-specific warning toast if the relay has no TURN configured.
  `createPeerConnection` (1:1) passes `false`, `ensureGroupPeerConnection` (mesh) passes `true`.

All 7 fixes verified via the full agent test suite (143 checks across 6 files, all passing)
plus live/manual verification for the two that touch the server or a running relay
(federationKeyLookup) or have no prior test coverage at all (`run_code` — new
`test-exec.mjs`). Version bumps: `xchat-calls.js?v=20260726a`, `xchat.js?v=20260726a`
(unchanged — already current), `xchat-browser-agent.js` internal import `?v=20260726a`
(inside `xchat.js`).

### README/installer accuracy pass (2026-07-26)
Requested: review README.md, make running a relay genuinely easy, ideally a real
one-liner. Found and fixed a real, previously-undiscovered bug: `RELAY_IDENTITY_KEYPAIR`
was documented as a required env var across README.md, `install.sh`, `Dockerfile`,
`docker-compose.yml`, and `relay.env.example` — but `server.js` never reads it. The
relay's own Ed25519 identity is generated automatically on first start and saved to
`data/relay-identity.json` (`{privateKey, publicKey, domain}`, base64 — NOT a raw
64-byte array, a different format than what `install.sh` was fabricating for it, which
`server.js` would have silently rejected and regenerated anyway). Verified live: cloned
into an isolated scratchpad, ran the real install flow (TLS gen, faucet-payer keypair
gen, server start), confirmed `/api/relay/info` and `/.well-known/xchat-agent.json`
respond correctly and the auto-generated identity file has the expected shape — before
fixing all five files (`FAUCET_PAYER_KEYPAIR` — the real, still-needed keypair — is
unaffected). Also fixed: a stale "wallet disappears" hero-line overclaim (already
corrected on the home page per the 2026-07-25 batch above but missed in the README),
a stale `xchat.js` line-number reference (the file had grown since it was written), and
outdated load-testing rate-limit numbers (README said 120/min + 10/min; actual current
values are 400/min general + 20/min identity). Added `RPC_UPSTREAM`, `API_RATE_LIMIT_PER_MIN`,
`TURN_SECRET`/`TURN_DOMAIN`/`TURN_PORT`, `UI_ONLY` to the config reference table — real,
operationally important vars that were undocumented anywhere.

### Live production debugging session: archive anchoring, agent identity registration,
### DCA scheduling (2026-07-26/27)
A single extended live-debugging session, working directly with a user hitting real
production issues on kryptark.com and the dev relay, that surfaced and fixed several
genuine bugs — notable because most were only reachable via specific deployment/timing
conditions that code review alone hadn't caught. Verification standard for this whole
session: don't trust a fix until it's proven against the actual relay in question, since
an earlier fix in this same file's history (the CDN/importmap migration) was found
broken only by actually running it.

**Archive backup RPC-URL bug (real, root-caused after a false "needs funding" report).**
User reported the "On-chain archive backup needs funding" toast kept reappearing on
every page load despite correctly funding the printed fee-payer address (verified
on-chain: the address genuinely had the funds). Root cause: `anchorArchiveCid` (xchat.js)
built its own naive `` `${API_BASE}/api/rpc` `` instead of reusing the already-correct
`X1_MAINNET_RPC` (which every other `Connection` construction in the file already uses).
`API_BASE` resolves to `''` for a plain root-path visit (no relay-prefix, no stored
override) — the naive template literal then produced just `/api/rpc`, a relative path,
and `web3.js`'s `Connection` constructor requires an absolute URL with a protocol,
throwing "Endpoint URL must start with `http:` or `https:`" every time. Fixed by reusing
`X1_MAINNET_RPC`. Found and fixed the identical bug pattern in
`xchat-browser-agent.js`'s `anchorMemory`/`_tryRestoreMemory` (same root cause, triggers
on a relay-prefix deployment instead of root-path) — added a proper `_rpcUrl()`
normalizer there instead of a bare `${this.apiBase}/api/rpc}`.
- While fixing the funding-detection path, also fixed a real UX gap: the on-chain anchor
  only ever gets *attempted* at login or logout (`anchorPendingCids`/
  `archiveAllPending(true)`) — funding the fee-payer address alone never retried
  anything, so a user who funded it mid-session had no way to see it take effect without
  logging out and back in. Added a real "Retry On-Chain Archive Backup" wallet-menu item
  (`window.retryArchiveBackup`, shown only after `feePayerNeedsFunding()` — exported from
  xchat-archive.js — has actually fired once this session) that re-runs
  `anchorPendingCids()` on demand.
- Also fixed: `anchorArchiveCid` used to collapse every failure reason into a bare
  `null`, so a genuine post-funding failure (RPC error, expired blockhash, etc.) still
  showed the exact same "needs funding" toast — actively misleading once funding wasn't
  actually the problem. Now returns `{ sig, unfunded, error }`; a new
  `warnArchiveAnchorFailed(error)` toast (distinct wording, own once-per-session flag)
  covers the non-funding failure case.
- The funding-needed toast itself was also a real complaint — an 8s auto-dismissing
  plain toast is genuinely hard to select-and-copy a 44-char address from in time.
  Replaced with a persistent (30s), `showToastHtml`-based toast with the address in a
  monospace selectable box plus explicit **Copy** and **OK** buttons.

**Profile picture literally couldn't be seen anywhere (real bug, not a misunderstanding).**
`updateWalletDisplay()` wrote the user's avatar into `#walletAvatar` — an element that's
been sitting inside a hardcoded `display:none` wrapper since the wallet-badge redesign
(see "profile-pic bug found and fixed" earlier in this file) — completely dead code no
matter what it's set to. The earlier "fix" only added the Profile Picture *modal*; it
never added anywhere the picture is visible in the persistent UI. Added a real, always-
visible small avatar square (`#walletAvatarPic`, `.wallet-badge-pic`) directly in the
compact header wallet badge, wired into the exact same `updateWalletDisplay()` call sites
`saveMyAvatar`/`clearMyAvatar`/`loadMyAvatar` already trigger — so it updates immediately.

**Agent trading toggle discoverability gap.** A user generated a Node-agent setup script
from a browser agent that had "Enable wallet & trading" off; the resulting Node agent
booted with zero trading/scheduling tools (`buildScheduleTools`/`buildPermissionTools`/
`buildPolicyTools` in `xchat-agent.js` only register when `cfg.tools.allowSigning` is
true — correct behavior, since scheduling trades without the ability to trade is
meaningless, but with no warning anywhere that this dependency existed). Added a clear
amber warning in the management panel's "Run Always-On" section, shown only when signing
is currently off, before the setup command is even generated.

**Browser-agent connection-stealing — the actual root cause of "the Node agent never
receives anything."** `initBrowserAgents()` fires on every WebSocket `auth_success` (any
reconnect — page reload, network blip, relay failover, not just first login) and
unconditionally restarts every saved browser agent (`BrowserAgentManager.startAll()`),
including one the user has since started running on Node with the *same identity*. Since
the relay allows only one live connection per identity, the browser instance silently
displaces the Node agent's connection on every reconnect — with zero visible signal that
it happened, which is why a plain `stop()` (the only prior mechanism) never actually
stuck. Two-part fix:
1. `config.disabled` (persisted, not just an in-memory `running` flag) — `startAll()`
   now skips disabled agents on every future reconnect. `BrowserAgentManager.
   setAutoStart(contactId, enabled)` sets and persists this, and immediately stops/starts
   the current tab's own in-memory instance to match. Exposed as a real UI toggle
   (`window.agentToggleAutoStart`, "Browser auto-start: ON/OFF" in the management panel,
   replacing the old "Stop this browser agent before starting the Node one" advisory-only
   warning) since the old wording implied a one-time action was sufficient when it wasn't.
2. **Cross-tab propagation** — `this.agents` (the map of running instances) is per-tab
   in-memory state; disabling in one tab could stop *that tab's* instance but had no way
   to reach a stale tab left open elsewhere, still running an old in-memory instance from
   before the disable — which kept holding the connection regardless of what any other
   tab persisted. Added a `storage` event listener (fires in every *other* same-origin
   tab whenever localStorage changes, never the tab that made the change) that stops any
   locally-running agent that just got marked `disabled` from another tab. This class of
   bug — "fixed the mechanism, but an already-open tab won't see the fix until it
   reloads" — cost real debugging time before being identified; worth remembering for any
   future fix that depends on JS state initialized at page load.

**Agent identity had no on-chain anchoring step at all — the actual root blocker for the
whole session, and the most significant fix.** New agent registration
(`POST /api/identity`) was silently rejected on any relay with
`REQUIRE_ONCHAIN_REGISTRATION=true` (kryptark.com's correct, secure setting) because no
on-chain PDA existed to verify against — humans always got this step
(`xchatAnchorIdentity`/`registerIdentityV3`), agents never did, in either runtime. The
browser agent still *appeared* to work perfectly afterward (its own WS challenge-response
auth doesn't check registration status at all), completely masking the failure until a
Node agent sharing the same identity tried to connect and got a hard `1008 Unknown
contactId` close — the exact log line ("Run with --keygen once, or register its keys")
already existed in the code, evidence the gap was known but never closed.
- Fix mirrors the disposable-fee-payer pattern used everywhere else in this codebase:
  new `deriveAgentIdentityFeePayerSeed` (xchat-pq-crypto.js, distinct from
  `deriveAgentAnchorFeePayerSeed` which pays for *memory*-CID anchors, not the identity
  anchor) derives a disposable, faucet-funded signer — never the agent's real, publicly-
  disclosed trading wallet.
- Browser: `BrowserAgent.register()` now anchors (`anchorIdentityWithKeypair`/
  `lookupIdentityAnchor`, already existing in xchat-pq-chain.js for the human soft-wallet
  path — reused, not reimplemented) before `POST /api/identity`. Best-effort: a failed
  anchor attempt still lets registration proceed and fail the same way it always did, not
  worse.
- Node: new `deriveIdentityPDA`/`lookupIdentityAnchor`/`anchorAgentIdentity` in
  `agent-anchor.js` (mirrors that file's existing memory-CID anchor functions — raw
  JSON-RPC via `httpRequest`, `--insecure`-capable, reusing its existing `makeRpc`/
  `ensureFeePayerFunded`). `deriveAgentIdentity` now also derives and returns
  `identityFeePayerSeed` on the identity object (same pattern as the existing
  `anchorFeePayerSeed`/`keyHash` fields) so `registerAgentIdentity` doesn't need the raw
  seed threaded through separately.
- **Verified with a real, live end-to-end run against kryptark.com itself** — not the dev
  relay, which has `REQUIRE_ONCHAIN_REGISTRATION=false` and would never have exercised
  the actual failure mode. A standalone script derived a fresh synthetic identity, funded
  its disposable fee-payer (bypassing kryptark.com's faucet — see below), anchored
  on-chain, then confirmed `POST /api/identity` returned 200 and the identity was
  immediately queryable via `GET /api/identity/contact/:contactId`. Confirmed the same
  live for the user's real "Liehtan" agent afterward (on-chain anchor + relay
  registration both present, `[WS] ✓ authenticated` in the Node boot log — no more
  "Unknown contactId").

**Faucet rate limit — real, but not a bug.** `POST /api/faucet/claim` allows exactly 3
claims per IP per calendar day (UTC), hardcoded. Both new-user signup AND every on-chain
archive/agent-identity anchor draw from this same faucet, so one IP doing legitimate
heavy testing (several agents, several archive-backup funding attempts, all in one
extended session) exhausts the default quickly — exactly what happened here, on both the
dev relay (my own testing IP) and kryptark.com (the user's IP). Unblocked immediately by
funding the specific disposable fee-payer address directly from an already-funded admin
wallet, bypassing the faucet entirely (`ensureFeePayerFunded` checks live balance first
and only falls through to the faucet if actually needed). Made the limit configurable
(`FAUCET_CLAIMS_PER_DAY`, default unchanged at 3) so a relay operator can raise it without
a code change — added to `relay.env.example` and the README config table.

**Token name resolution.** Agent trading tools (`xdex_find_pools` etc.) need a mint
address, not a symbol — the agent had no way to answer "what's the mint for USDC.x"
itself and had to ask the user. Considered wiring this to x1prism.com (user's
suggestion) — checked, found no documented public API, and more importantly this would
have broken the project's established "verified interface or refuse" rule for anything
that determines where a trade's funds actually go (the same reasoning that's kept the
unverified on-chain router and the bridge write path unimplemented rather than guessed
at — a wrong or spoofed symbol→mint response could point a real trade at a scam token
with a similar name). Added `x1_resolve_token_name` instead: a small, hand-curated,
independently-verified symbol→mint map (`KNOWN_TOKEN_MINTS` — currently XNT and USDC.x,
both mints already verified and used elsewhere in this codebase), in both runtimes.
Extend by hand as more mints get verified; never wire in a live third-party lookup for
this.

All fixes in this session verified against the full agent test suite (143/143 passing
throughout) plus live verification for every fix that touched the server, a running
relay, or on-chain state — several of which (the identity-anchoring fix specifically)
would have shipped silently broken without the live kryptark.com run, since the dev
relay's own config doesn't enforce the check being fixed.

### Round-3 audit: five parallel deep-dives, everything found fixed (2026-07-27)
Third full audit round, run on the standing instruction that a "full security audit" here
means complete coverage — "so no exploit ever happens on any part of the protocol even if I
explicitly didn't ask for it." Five specialist agents ran in parallel (crypto/keys,
server/auth/network, agent runtime, frontend XSS, privacy/unlinkability), each briefed to
INDEPENDENTLY RE-VERIFY the prior two rounds' claimed fixes rather than trust the changelog —
which is exactly how round 2 caught a round-1 fix that had never actually landed. Verification
discipline for this round: every security fix proven by running it (live relay, real
transactions, real child processes), never by reading the diff.

**Critical — found and fixed:**
- **The core identity anchor was signed by the user's REAL wallet** — the single highest-impact
  privacy bug in this codebase's history, and it sat in the most-used code path in the app.
  `anchor_identity`'s instruction data carries the plain contactId, and its PDA
  (`["xchat-id-v2", contactId]`) is derivable by anyone from a bare contactId — which is public
  by design and shared with everyone you talk to. Every previous version signed that transaction
  with the connected wallet (extension accounts) or `state.walletKeypair` (soft-wallet accounts),
  so one `getSignaturesForAddress` on the PDA revealed the real wallet behind ANY known
  contactId. Since on-chain registration is mandatory, this affected every account, always, with
  no opt-out — directly violating the "wallet is fee payer but not linkable" property CLAUDE.md
  documents as a core guarantee, in the very transaction that establishes the identity. Fixed
  with a new `deriveCoreIdentityFeePayerSeed` (`xchat-pq-crypto.js`) — same disposable,
  faucet-funded fee-payer pattern already used for archives and agent memory, just applied to
  the anchor that was somehow missed; `xchatAnchorIdentity` collapsed from two real-wallet
  branches into one disposable-fee-payer path. Live-verified end-to-end on-chain.
- **`anchor_identity` (the on-chain program) let ANYONE overwrite ANY identity's key_hash.**
  `wallet` is only a `Signer` — which proves *someone* signed, never that they own the identity
  being written — and the instruction used `init_if_needed` and then unconditionally re-wrote
  `key_hash` on every call. Since the PDA is computable from a public contactId, anyone could
  re-anchor a victim's identity pointing at their own keys: a permanent on-chain MITM against
  the exact value clients and agents verify relay-supplied keys against. Fixed by making it
  write-once (`require!(id.anchored_at == 0, AlreadyAnchored)`); identity keys are a
  deterministic function of one seed and never legitimately rotate, so there is no key-rotation
  flow to break, and all three call sites already check for an existing anchor first (fully
  backward compatible). **DEPLOYED to X1 mainnet 2026-07-27** (upgrade tx
  `4dx5nAczu7GsmEscJtxt7MREg2UtnQFiSRLiEbMwon3v1owJwvrt5EL6KGdeQhjxKMB44sJSUTGQzNZji9j3msKg`,
  authority `DtZz8J1VHtVkAUBvKsh5oibb3wVeqn3B3EHR3unXnRkh`; deployed bytes verified
  byte-identical to the local build via `solana program dump`).
  - **Exploit proven on live mainnet before the fix, then proven closed after it** — not
    inferred from reading the diff. A throwaway victim identity was anchored with
    `key_hash = AA…`, then a freshly-generated, completely unrelated keypair rewrote it to
    `BB…` in a real confirmed transaction (`sLz9zeY5UQ32Kwx7…`). After the upgrade the
    identical attack from the identical attacker key was rejected with `AlreadyAnchored`
    (custom error `0x1771`) and the on-chain `key_hash` was verified unchanged; a fresh
    first-time anchor was confirmed still working, so new-user registration is unaffected.
  - **Race handling added alongside the deploy** (`xchatAnchorIdentity` in xchat.js,
    `registerAgentIdentity` in agent-identity.js): write-once turns a concurrent first anchor —
    two devices/tabs signing in at the same instant, both seeing no anchor, both sending — from
    a harmless identical re-write into a hard `AlreadyAnchored` failure, which would otherwise
    block login outright for a new user since those paths throw on anchor failure by design.
    Both now re-read the chain on error and treat "an anchor exists committing to OUR keys" as
    success. The browser agent's anchor was already best-effort and degrades gracefully.
  - Build note: `cargo-build-sbf` needs `--tools-version v1.53` (its default platform-tools
    ships cargo 1.84, which cannot parse the `edition2024` manifests that `blake3 1.8.3` /
    `constant_time_eq 0.4.2` in this repo's `Cargo.lock` require). The root `Cargo.toml` also
    had to stop globbing `programs/*` — `programs/xchat-sovereign` declares its own
    `[workspace]`, which made cargo fail with "multiple workspace roots"; it's now explicitly
    `exclude`d and built from its own directory.
- **WS `auth_challenge` was a blind signing oracle.** All three runtimes did
  `ed25519.sign(nonce, signPrivKey)` on whatever bytes the relay sent. `signContent`'s
  `buildSignDigest` also produces a bare 32-byte SHA-256 digest signed raw with the SAME key —
  so a malicious relay didn't need to break anything: it could stop generating random nonces and
  instead send `SHA256(content ‖ timestamp ‖ recipientStealthId)` for content of its choosing,
  and the victim's client would sign it during ordinary login, handing over a fully valid forged
  message signature. Fixed by domain-separating the signed value
  (`buildAuthChallengeDigest` = `SHA256('xchat-ws-auth-v1' ‖ nonce)`, shared by
  `xchat-pq-crypto.js` and mirrored byte-for-byte in `server.js`). Live-verified both ways: new
  signing succeeds, old raw-nonce signing is now rejected `1008 Auth failed`.
- **Agents trusted relay-supplied keys with zero verification** (both runtimes). `getContactKeys`
  / `_keysFor` cached and returned whatever the relay said — and those keys decide *who the owner
  is* for uncapped wallet authority, as well as who replies get encrypted to. A malicious relay
  could substitute its own keys for the owner's contactId, sign as "the owner", and drain the
  agent's wallet. Fixed to verify against the on-chain `key_hash` and fail closed (no anchor, RPC
  failure, or mismatch all refuse), matching the human client's existing posture.
- **`POST /api/relay/announce` poisoned the federation trust cache.** It verified only that the
  caller held *some* Ed25519 key, then wrote straight into `relayPeerPubkeys` — the cache
  `fetchRelayPubkey()` returns without further checks on a hit. Any unauthenticated caller could
  therefore impersonate any relay domain for the cache TTL, overriding both the on-chain lookup
  and the TOFU fetch, and undermining everything downstream that trusts that cache (including
  round 2's "sign identity-contact responses" fix, which verifies against exactly it). Fixed to
  update only the low-stakes peer-discovery list, never the key-trust cache.

**High — found and fixed:**
- **X1NS site-announce ownership check was skipped for relay-forwarded announces**, while the
  `siteMap.set(...)` write it was supposed to guard ran unconditionally — so any peer relay
  could hijack `/x1dns/` resolution for any `.x1/.xnt/.xen` domain, which this relay would then
  gossip onward federation-wide. `relaySig` only proves *which relay* is talking, never that the
  domain claim inside is legitimate. Ownership is now enforced for every non-replicated
  announce regardless of transport, with the publisher's original `announceSig`/timestamp
  forwarded untouched hop-to-hop. Live-verified: a forged forwarded announce is refused.
- **Federated identity keys were never on-chain verified server-side** — `federationKeyLookup`
  checked the peer's relay signature (proving the peer said it) but never that the keys matched
  the on-chain `key_hash`, then fed them straight into WS auth for portable identities. Fail
  closed now, server-side analog of the client/agent fixes above.
- **Unauthenticated archive-hint GET was a social-graph oracle.** The endpoint's own comment
  claimed "only the true poster would know to ask by this exact pair" — wrong, since contactIds
  are public. A 200-vs-404 told anyone holding two contactIds whether those people archive a
  conversation together, and iterating a list mapped a target's whole social graph — precisely
  what the relay is supposed to never learn. Now requires an Ed25519 signature from the poster
  over a timestamped, domain-separated message (404, not a distinct error, when `from` is
  unregistered, so it isn't a weaker existence oracle either). Live-verified: owner reads their
  hint, attacker holding both public IDs gets nothing.
- **MCP tools had no authorization gate at all** — registered with a bare `(args)` handler, so
  any group member could invoke whatever MCP servers the operator installed (filesystem, shell,
  database…) on the agent's host. Owner-gated, fail-closed, matching `run_code`/`website_publish`.
- **Group roster changes were accepted from any signed sender.** `__GROUP_MEMBER_ADDED__`/
  `__GROUP_MEMBER_REMOVED__` were applied without checking the sender belonged to the group, so
  anyone who learned a groupId could inject their own contactId into every member's roster and
  silently receive the group's entire future fan-out, or evict real members. Now requires
  membership, and only the creator or the member themselves may remove someone. (Membership stays
  advisory/client-side by design — this is the minimum bar, not cryptographic enforcement.)
- **The TOFU key-substitution defense was entirely dead code.** `getOrCreateContact`'s key-change
  check read `existing?.keyHash`, but the contact object it built never set `keyHash` — so the
  field was always undefined, `persistContact` always wrote `null`, and
  `loadPersistedContacts`' re-verification never ran either. Both checks looked correct and
  neither had ever fired. Fixed by actually setting it (both contact-creation paths), which arms
  both.
- **6 frontend XSS instances** fixed via the established `data-*` + `this.dataset` pattern (group
  invite groupId, contact-list address — whose `replace(/'/g,"\\'")` was a JS-string escape doing
  nothing about `"` breaking out of the HTML attribute — pinned-message id, vault bookmark
  CID/id, IPFS CID chip, agent grant contactId), plus an unescaped `originalName` in the pinned
  preview. Also deleted dead vulnerable `app.js`, and fixed `window.showToastHtml` never being
  exported (so `warnFeePayerUnfunded`'s toast had silently never rendered).
- **WS pending-challenge DoS + a real close-handler bug.** contactId is public and displacement
  was unlimited, so anyone knowing a victim's contactId could keep displacing their in-flight
  auth and lock them out permanently — now rate-limited per contactId (15/min), checked before
  anything can touch the existing pending entry. Separately, the generic `close` handler deleted
  `pendingChallenges` by contactId with no `=== ws` identity guard (unlike the
  `wsClientsByContact` cleanup two lines below it), so a displaced socket's asynchronous close
  could wipe a *newer* legitimate connection's challenge, making its auth silently vanish.

**Medium/Low — found and fixed:** prototype pollution in agent memory (both runtimes) — the
maps are plain objects keyed by external strings, and `groupId` is lifted straight out of a
`__GROUP_INVITE__` payload with only a truthiness check, so a crafted invite with
`groupId: "__proto__"` made `map[k] ||= {...}` return `Object.prototype` and the caller's
ordinary writes mutate the prototype of every object in the process (**reproduced as a working
exploit against the pre-fix code, then verified closed**; `Object.create(null)` won't do here
since memory is JSON round-tripped, so the guard is on the key); unfunded-fee-payer UX that told
users to "send XNT to <addr>" — which most people do from their own wallet, recreating exactly
the on-chain link the disposable fee-payer exists to break (now says so plainly, in all four
places); agent identity anchor checked existence but not `key_hash` match, silently proceeding
into a confusing downstream registration rejection; missing rate limit on `/api/file/:id`.

**Verified sound this round (checked, nothing to fix):** no `window.open` without `noopener`
remains; no endpoint echoes a raw `e.message` to clients; the only non-constant-time comparison
is over public hashes; no LLM API key or seed material reachable from prompt or tool output; all
44 routes rate-limited.

Verification: all 143 agent-suite checks passing throughout, every touched file `node --check`
clean, `cargo check` clean on the program, and live end-to-end runs against the dev relay for
every server/auth/chain-touching fix. Version bumps: `xchat.js?v=20260727e`,
`xchat-browser-agent.js?v=20260727d`, `xchat-pq-crypto.js?v=20260727b`.

**Nothing outstanding from this round** — every finding is fixed and shipped, including the
mainnet program upgrade. Unrelated housekeeping noticed while deploying: an orphaned upgrade
buffer `HQeQpJDqZEtPFoKFqzitXhuCraySt4mF55q2M5NyUkaV` holds **2.28 SOL** under the admin
authority. Its size doesn't match this deploy so it predates this work; it was deliberately
left alone (not ours to close), but the funds are reclaimable with `solana program close`.

## Naming
- Use "xchat" / "xChat" everywhere (not "qchat" / "QChat" — legacy names)

## Privacy Model
- `identityMap` keyed by contactId only — **no wallet stored anywhere on relay**
- On-chain: contactId + key_hash only; wallet is fee payer but not in PDA data
- Payment receipts use `fromContactId` (not `fromWallet`) — wallet never crosses party boundary
- IPFS identity snapshot opt-in (`IDENTITY_SNAPSHOT_ENABLED=true`): publishes `{ contactId, keyHash }` only

### IP-privacy (relay-proxied external calls) — 2026-07-07
The client no longer talks to third-party hosts directly for the sensitive paths; everything is
proxied through the already-trusted relay so the user's IP is exposed to nobody but the relay.
- **RPC:** `POST /api/rpc` — method-allowlisted JSON-RPC proxy → X1 mainnet (or the operator's
  local validator via `RPC_UPSTREAM`, default `http://localhost:8899` in `ecosystem.config.cjs`,
  which also dodges provider rate-limits and keeps queries on-box). Client wiring: `xchat.js`
  redefines `X1_MAINNET_RPC` to `${API_BASE}/api/rpc` (aliasing the direct constant to
  `X1_MAINNET_RPC_DIRECT`), so every existing call site + `new Connection()` uses the proxy;
  `xchat-payments.js` mirrors via `_payRpcUrl()`. Tracks relay failover (recomputed in
  `setActiveRelay`). **Confirmation switched from ws `confirmTransaction` to HTTP polling**
  (`confirmByPolling` in `xchat-pq-chain.js`; inlined loop in `xchat-payments.js`) because the
  proxy has no ws pubsub endpoint (web3.js derives ws as httpsPort+1, unreachable behind nginx) —
  polling uses getSignatureStatus + getBlockHeight (both allowlisted) and is more mobile-reliable.
- **IPFS uploads — vault.x1.xyz stays the DEFAULT; relay upload is OPT-IN.** `POST /api/ipfs-add`
  exists (streams an already-E2E-encrypted upload to the relay's local Kubo, `IPFS_API_URL`), but
  clients only use it when the user opts in via `window.setUploadViaRelay(true)` (localStorage
  `xchat-upload-via-relay`). Default = vault.x1.xyz, unchanged — so **relay operators are NOT
  required to run an IPFS node** and decentralised-storage behavior is preserved. When opted in,
  uploads route through the relay (hiding the user's IP from vault) with vault as automatic
  fallback. Wired in `xchat.js` (launcher), `xchat-archive.js`, `ipfs-upload.js`. Kubo returns
  ndjson — parse the last line's `Hash`. **All uploads are AES-256-GCM ciphertext regardless — no
  host (vault or relay) ever sees plaintext; published *sites* are signed+public by design.**
- **Calls (`xchat-calls.js`):** `getIceConfig()` + privacy modes. `balanced` (default) uses
  self-hosted STUN (derived from the coturn TURN host via `_selfHostedStunFrom`) **+** self-hosted
  TURN — full candidate diversity, no Google, no third-party leak. Google STUN is used **only** as
  a fallback when the relay has no TURN configured (so calls still work on a bare relay). `relay`
  mode (`iceTransportPolicy:'relay'`, via `window.setCallPrivacyMode('relay')`) forces media
  through the self-hosted TURN so neither peer learns the other's IP. **TURN is optional** — a
  relay without coturn just falls back to public STUN, no requirement to run it. coturn relays
  media only (no storage); it needs a shared secret + open UDP 3478 + a media port range.
- The SSRF fix (`resolvePublicIp` + pinned `lookup` in `proxyFetch`) still guards every proxied
  outbound; local-daemon paths (`ipfsDaemonPost`, and the `RPC_UPSTREAM` localhost carve-out) are
  the only ones allowed to reach loopback, and only because they're operator-configured.

### Private payments — COMPLIANT direction (not an anonymity pool) — 2026-07-07
Maintainer chose **compliant privacy** (privacy by default + owner/auditor selective disclosure),
explicitly NOT mixers/batchers and NOT a shielded pool with nullifiers. The earlier pool prototype
(`xchat-shielded.js` + its test) was **removed** as the wrong direction.
- **`PRIVACY-PAYMENTS.md`** (repo root): the compliant design. Stack = stealth addresses (have) +
  encrypted receipts (have) + **viewing keys** (new, small: a non-spend key for selective
  disclosure/audit) + **SPL Token-2022 Confidential Transfers** to hide amounts.
- **Key enabler verified on X1 mainnet:** both **Token-2022** (`TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb`)
  and the **ZK-ElGamal-Proof** program (`ZkE1Gama1Proof11111111111111111111111111111`) are deployed
  + executable → X1 supports Confidential Transfers natively (ElGamal-encrypted amounts, on-chain ZK
  range proofs, **optional auditor key** = the compliance feature). No custom circuit / trusted setup.
- Architecture note: Confidential Transfers need a **Token-2022 mint with the extension** (a
  confidential asset, e.g. wrapped cXNT), not native XNT — so it's a new rail alongside native
  stealth payments. Phase 2 (stand up the mint + wire client flows) is the substantive build and a
  governance decision (which asset, auditor-key policy). Not built yet — design + verification only.

### Web Launcher + X1NS site resolution (verified working) — 2026-07-07
Folder-drop → hash → sign manifest → IPFS → `site-announce`. For a `.x1/.xnt/.xen` domain the name
must first be claimed via `/api/identity/claim-name` (proves on-chain X1NS ownership), then
`site-announce` (owner-signed) maps `domain → CID` in `siteMap`. The clean URL that needs **no
browser extension** is `https://<relay>/<name>.x1` (short-path resolver → `/x1dns/:domain`), which
injects `<base href>`, verifies each file's SHA-256 against the signed manifest, and sandboxes the
served page. Verified end-to-end (name → 200 with injected base + gateway banner). Publishing under a
name requires claim-name first — that's the step users miss when only the CID URL works. Contacts now
also surface a claimed `x1nsName` when added by raw contactId (`lookupContactKey` captures it).

## Security

See `SECURITY-AUDIT-*.md` files for full audit history. Last audit: 2026-04-02.

### Server hardening
- IP from `req.socket.remoteAddress` only — never `X-Forwarded-For`
- `proxyFetch` (SSRF defense, hardened 2026-07-07): the single choke point for all user-controlled outbound requests (`/api/proxy`, `/api/og`, federation forwards). String pre-check `isPrivateUrl` fast-rejects literal private IPs, but the real enforcement is `resolvePublicIp(hostname)` — it DNS-resolves the host, rejects if **any** resolved A/AAAA address is private/loopback/link-local/CGNAT/IPv6-ULA (`isPrivateIp`, covers RFC-1918, 127/8, 169.254 cloud-metadata, 100.64/10, fc00::/7, fe80::), then **pins the socket to the validated IP** via a custom `lookup` (closes the DNS-rebinding TOCTOU — the OS resolver can't hand back a different IP at connect time). Previously `isPrivateUrl` only pattern-matched the hostname string, so a public hostname whose DNS pointed at 127.0.0.1 / the local IPFS admin API on :5001 / cloud metadata was a full SSRF (found + fixed in the 2026-07-07 audit). Re-validated on every redirect hop; max depth 5; enforces `maxBytes` per fetch type. Local IPFS daemon traffic deliberately uses `ipfsDaemonPost` (NOT proxyFetch) so loopback is reachable only for the operator-configured `IPFS_API_URL`, never a user-supplied URL. The custom `lookup` must honor both callback forms (Node 20+ Happy-Eyeballs calls it with `{all:true}` expecting an array).
- `REQUIRE_ONCHAIN_REGISTRATION=true` (default): `POST /api/identity` verifies PDA + `key_hash` on X1 mainnet before storing; set `false` on dev/test relays
- `/api/signal` uses dedicated `signalRateMap` (30/min) — isolated from general `apiRateMap`
- Faucet: relay fetches fresh `getLatestBlockhash` before signing — overwrites client-supplied blockhash; validates instruction count (faucetTx=1, anchorTx=2)
- `MAX_IDENTITIES = 100000` cap; `conversation_cleared` / `message_deleted` frames dropped client-side
- CDN path traversal guard: `resolvePath` prefix check + null byte check
- `_rpcCall`: `RPC_MAX_BYTES = 512 KB` streaming cap
- `UPSTREAM_FRONTEND_URL`: when set, redirects `/` and `/index.html` to the canonical frontend (backend/`/api/*`/static assets unaffected). Active on the dev relay (193.34.212.186:9443 → https://kryptark.com) as of 2026-07-04. Note: this only helps *cooperative* relay operators stay in sync — it can't stop a genuinely malicious operator, since they control their own server and can simply not include this check. Closing that adversarial gap would need an out-of-band verifier (e.g. a browser extension checking a signed manifest hash) independent of whatever a relay serves.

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
- `/api/relay/name-sync` (X1NS gossip) uses the same nonce + Ed25519 envelope scheme (`buildNameSyncSigningInput`, on-chain-rooted via `fetchRelayPubkey`) — `from_relay` can no longer be spoofed by an unauthenticated caller
- Trust tiers: TRUSTED_RELAY_DOMAINS > on-chain PDA > TOFU

### Federation bugs found and fixed (2026-07-06) — real cause of "calls/delivery stopped working"
Reported as a fresh regression but was actually two pre-existing federation gaps, only
surfaced now because testing started crossing relays (one party on the dev relay, one on
kryptark.com). Confirmed via server logs (21h uptime, 0 restarts — not a crash) and console
output showing **every** `sendDurableEnvelope` ack timing out, not just some.
- **`/api/relay/inbound` rejected `delivery_ack` with a 400** — the 2026-07-05 delivery-ack
  fix added `delivery_ack` to the *outbound* forwarding condition in `/api/relay`
  (`payload.type === 'pq_message' || payload.type === 'delivery_ack'`) but never updated the
  *inbound* accept-list on the receiving side, which still had `if (payload.type !==
  'pq_message') return res.status(400)`. Every cross-relay delivery_ack was forwarded
  correctly, then rejected the instant it arrived — silently breaking the ack round-trip for
  every cross-relay conversation (visible as repeated "[Federation] Forward to X returned 400"
  in the sender relay's own logs, and "No delivery ack... retrying... still no ack after
  retry" in the client console for messages that likely *did* arrive fine). Fixed: inbound now
  accepts `pq_message`, `delivery_ack`, and `call_signal` (see next item); non-`pq_message`
  types skip the durable local-queue fallback, matching `/api/relay`'s own behavior.
- **`/api/signal` (call signaling) had no federation forwarding at all** — unlike `/api/relay`,
  it only ever checked the local `wsClientsByContact` map and returned `{ok:true}`
  unconditionally even when the recipient wasn't connected to this relay, silently dropping
  the signal with no error surfaced anywhere. This is why a call to/from someone on a
  different relay rang or connected for *neither* party — the offer/invite/ICE candidates
  never left the sender's own relay. Fixed: `/api/signal` now does the same home-relay lookup
  (`identityMap`/`remoteKeyCache`, fresh `federationKeyLookup` if stale) and forwards via
  `forwardToRemoteRelay` → the peer relay's `/api/relay/inbound`, using the exact same
  `{type:'call_signal', from, signal}` shape a local delivery already sent — no client-side
  change needed to receive it. Not durably queued if the recipient is also offline there (a
  stale call invite arriving minutes later would be actively wrong, not just late).
- Restart required for both (server-side changes): `pm2 restart ecosystem.config.cjs --update-env`.
- **Still not fixed / worth knowing**: `sendSignal` (xchat-calls.js) is pure fire-and-forget —
  it doesn't read the `/api/signal` response at all, so even now the *client* has no visibility
  into whether a call signal actually made it cross-relay. The server-side fix closes the
  actual delivery gap; a client-side "call didn't connect" indicator would be a separate,
  future improvement.

### The recurring "why is my client on kryptark.com" root cause, actually found (2026-07-06)
Explains essentially every "kryptark.com red herring" moment this whole session, not just one.
- **`performRelayFailover()` was too trigger-happy.** `ws.onclose` counted disconnects and
  called failover after **2 within 30s**. Every `pm2 restart` of this dev relay (needed for any
  server-side fix, including both federation fixes above) causes one clean disconnect+reconnect
  blip — but if the client's own reconnect attempt landed during that same brief restart
  window, that counted as a *second* failure inside the 30s bucket, and `performRelayFailover()`
  fired for real: it scores every domain in `KNOWN_RELAYS` and switches to whichever looks
  healthiest, persisting the choice in `localStorage['xchat-relay-url']` — and since
  `kryptark.com` sits untouched (not being actively restarted for fixes), it reliably wins that
  comparison over a relay that's mid-deploy. The client then keeps using kryptark.com
  indefinitely, for every future page load, until that key is manually cleared or another
  failover event overwrites it — completely invisible unless you're reading the console.
  Tightened to **3 failures within 20s** so an ordinary single-restart blip no longer trips it.
- **`KNOWN_RELAYS` (xchat.js, client-side bootstrap list) had a stale entry**: `{ domain:
  '193.34.212.186:9443', ... }` — the dev relay's address *before* the sslip.io + port 12443
  migration earlier this session. Nothing listens on 9443 anymore, so any code path touching
  this list (`fetchRelayScores` for failover comparisons, `announceIdentityToBackupRelays`
  called from every `xchatRegisterKey`) hit `ERR_CONNECTION_REFUSED` against a dead port. Fixed
  to `193-34-212-186.sslip.io`.
- **If you're mid-session and still see kryptark.com/9443 in the console after these fixes**:
  your browser already persisted the old failover choice before the code was even updated —
  clearing/reloading code doesn't retroactively fix already-stored `localStorage` state. Run
  `localStorage.removeItem('xchat-relay-url'); location.reload();` in that browser's console
  (or via `!` in a Claude Code session) to force it back onto whatever origin you actually
  navigated to.
- **Separately found, not yet cleaned up**: `data/identities.json` has ~75 of 89 registered
  identities still carrying the stale `relayDomain: "193.34.212.186:9443"` (only 4 have the
  correct sslip.io value) — almost certainly leftover load-test data (`tools/loadtest.js`), not
  real users; the two contactIds actually used in this session's testing (`7LYf5sC5...`,
  `Da8QQx4c...`) already have the correct value. Left alone for now — mass-editing persisted
  identity data isn't something to do without being asked, and it isn't blocking anything
  currently in use.
- **Practical implication going forward**: any `pm2 restart` of this dev relay carries a real
  risk of silently relocating an actively-testing user's client to kryptark.com, even with the
  tightened threshold, if disconnects happen to cluster with normal network hiccups. Worth
  proactively telling the user immediately after any restart to check/clear
  `localStorage['xchat-relay-url']` rather than assuming the tightened threshold alone is a
  complete fix.

### Other federation details
- Nonce pre-warming: `noncePrecache` Map avoids GET challenge round-trip; 403 triggers evict + retry once
- Gossip fanout: O(n√n) — bootstrap relays always included; discovered peers use `ceil(sqrt(n))` random subset
- Identity portability: WS auth does `federationKeyLookup` for unknown contactIds — users can connect to any relay; negative results cached 30s
- **Multi-relay identity registration**: `xchatRegisterKey` calls `announceIdentityToBackupRelays` — best-effort, mirrors the signed `/api/identity` payload (with the true home `relayDomain`, not self-stamped) onto every other `KNOWN_RELAYS` entry, so keys stay discoverable via `federationKeyLookup` if the home relay goes down
- Load balancing: `LB_SUGGEST_THRESHOLD` (default 500) — `POST /api/identity` returns `suggestedRelay` when full
- IPFS identity snapshot: opt-in `IDENTITY_SNAPSHOT_ENABLED=true`; publishes `{ contactId, keyHash, relayDomain }` hourly
- `IPFS_API_URL`: when set, CDN content pinned to local daemon; snapshot uploads go to local daemon; client-uploaded CIDs (archives/files) are also re-pinned via `POST /api/pin`
- Website pinning: `site-announce` gossip → peers cache full site to disk (10 GB cap, 7-day TTL)
- **TURN**: `GET /api/turn-credentials` issues ephemeral coturn REST-API credentials (HMAC-SHA1 over `TURN_SECRET`) for `xchat-calls.js` to merge into `iceServers` alongside STUN — self-hosted, not a third-party TURN provider
