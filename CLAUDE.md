# xChat PQ — Project Reference

## What this is
Post-quantum encrypted chat on X1 blockchain. No wallet↔identity link. Per-message key freshness (see caveat below — this is **not** forward secrecy in the strict sense). Zero server knowledge. The server is a thin relay — it queues encrypted blobs but never sees plaintext.

> **Correction (2026-07-05 audit):** "Per-message forward secrecy" was the claim here previously. It's inaccurate and has been corrected. See "Identity Key Security Model" below for what's actually true and why.

## Live app
- URL: **https://kryptark.com** (canonical) — since 2026-12-03 served from THIS box (nginx → relay on :12443; the old
  kryptark.com host is gone). `RELAY_DOMAIN=kryptark.com`; the sslip.io/IP names are `RELAY_DOMAIN_ALIASES` (`isSelfRelay()`)
- `xchat.html` is a secondary/legacy variant at `/xchat.html` — do NOT treat it as the main app
- Managed by pm2 as `qchat-server` (id 2), `HTTPS_PORT=9443 PORT=4000`
- Legacy reference dir: `xChat3`, a sibling of this repo — keep, never delete
- GitHub: https://github.com/Commoneffort/xChat3 — git identity: Owl of Atena <owl@atena.dev>

> **THIS FILE IS PUBLIC.** It is committed to the repo above. Never record in it: on-disk
> paths to keypairs, absolute paths that leak the host's directory layout or the existence of
> other private repos, tokens, or any "role → key file" mapping. Program IDs and PDA layouts
> are fine (they are on-chain and public by definition); "the mainnet upgrade authority lives
> at ~/.config/…" is not — it tells an attacker with any filesystem foothold exactly which
> single file to take. Read authorities off the chain (`solana program show <id>`) instead of
> writing them down here.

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
| `install.sh` | One-command relay installer (Node 22, systemd, ufw; optional `DOMAIN=` certificate, `WITH_IPFS`, `WITH_TURN`). Re-runnable — it is also the update path |
| `tools/xchat-relay-register.js` | CLI: pubkey-indexed relay listing. **Not needed**: nothing reads that record (removed from the installer/README 2026-12-04) |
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

##### Browse first, sign in on action (2026-12-04)
`#connectOverlay` starts `hidden`: the app opens signed out and people can look around.
Signing in is asked for only when they try something that needs an identity.
- **One gate, at the entry point**: a capture-phase `click` listener in xchat.js stops any
  `[onclick]` element's handler while `!state.pqIdentity` and calls `window.openSignIn(reason)`.
  New buttons are therefore gated BY DEFAULT; read-only ones must be added to
  `SIGNED_OUT_ALLOWED` (FAQ, relay guide, contacts panel, demo chat, close*/backdrop, install).
  `SIGN_IN_REASONS` maps the handler name to "Sign in to add a contact." etc.
- Focusing `#messageInput` while signed out also opens sign-in (Enter sends with no click).
- `body.signed-out` (`syncSignedOutUi()`, called from `updateWalletDisplay`, `auth_success`
  and DOMContentLoaded) shows the header "Sign in" chip and the welcome hint.
- `closeSignIn()` refuses while `#softWalletSetup`/`#passkeyOfferPanel` are open — those
  belong to an account being created. Esc, backdrop and "Not now" call it.
- Returning users are unchanged: `tryAutoReconnect` still resumes silently on load.
- An invite link opened while signed out opens sign-in after 3 s (time for a silent resume).

### Minimized call size (2026-07-06)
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

#### Message recovery (rewritten 2026-12-27 — see "Audit" at that date)
- The newest batch's CID is filed with the relay (`/api/archive-hint`) after every upload and, only if
  the user turns on on-chain backup (off by default), in the chain's v2 archive record. Both use
  the opaque `getArchiveConvId()`, never the partner's contactId.
- A new device finds it when the chat is opened (`needsRestore` → `tryRestoreFromIPFS`). Existing
  devices keep their own state. Without the old relay AND without on-chain backup, a new device
  can't find the history.
- Not recoverable: messages from the last ≤10 min before a crash, Arks, the contact list.
- Two devices used in parallel fork the chain: only the batches of the one that is ahead are
  found later. A single deleted message can come back from a batch made before the deletion.
- Fees: only with on-chain backup on; one transaction per conversation with a new batch, at
  sign-out or the next sign-in.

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
| User faucet | `stskNxdsPZ9ZgPYrfYaxZGT8325naiVKGfyM53oKTr2` | X1 mainnet | Funds the disposable fee payer of every sign-up (pool `8jtn4Yb…`; see "Faucets" below) |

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
Current versions (verified against the files, 2026-12-26):

| File | Version | Referenced from |
|---|---|---|
| `xchat.js` | `?v=20261227f` | `index.html`, `xchat.html` |
| `styles-additions.css` | `?v=20261227a` | `index.html` |
| `xchat-calls.js` | `?v=20261227a` | `index.html` |
| `xchat-call-e2ee-worker.js` | `?v=20261203c` | `new Worker(...)` inside `xchat-calls.js` |
| `xchat-pq-crypto.js` | `?v=20261227a` | **four** importers, must match |
| `xchat-pq-chain.js` | `?v=20261227a` | **three** importers (`xchat.js`, `xchat-archive.js`, `xchat-browser-agent.js`), must match |
| `xchat-archive.js` | `?v=20261227c` | import inside `xchat.js` |
| `ipfs-upload.js` | `?v=20261227a` | import inside `xchat.js` |
| `xchat-browser-agent.js` | `?v=20261227d` | import inside `xchat.js` |
| `xchat-agent-capsule.js` | `?v=20261227a` | imports inside `xchat.js` and `xchat-browser-agent.js` (Node agent imports it unversioned), must match |
| `xchat-billing.js` | `?v=20261227a` | import inside `xchat-browser-agent.js` (agent-billing.js re-exports it) |
| `xchat-market.js` | `?v=20261227a` | import inside `xchat-browser-agent.js` (server.js imports it unversioned) |
| `xchat-faq.js` | `?v=20261227f` | import inside `xchat.js` |
| `x1-vault.js` / `xchat-push.js` | `?v=20261227a` / `?v=20261226a` | imports inside `xchat.js` (server.js imports x1-vault unversioned) |
| `sw.js` `CACHE_VERSION` | `kryptark-v20261227f` | service worker precache |

**Bumping one file often means bumping four.** Changing `xchat-pq-crypto.js` changes the
import line in each of its four importers, so those files' OWN versions must be bumped too —
otherwise a cached `xchat.js` keeps importing the previous crypto version and the mismatch
loads two module instances. Verified against the files 2026-08-05.

**Two things bite here, both observed:**
- `xchat-pq-crypto.js` is imported by FOUR files (`xchat.js`, `xchat-archive.js`,
  `ipfs-upload.js`, `xchat-browser-agent.js`). ES modules dedupe by resolved URL, so a
  mismatched `?v=` loads TWO copies of the crypto module and breaks the app. Change all four.
- **`sw.js` `CACHE_VERSION` must be bumped whenever any precached file changes.** An
  installed client serves app code cache-first, so a stale cache version means users keep
  running the OLD code no matter what the `?v=` says. This drifted within an hour of the PWA
  shipping — treat it as part of the same edit, not a follow-up.

Don't assume a file's query param is current just because others are; bump whichever file
you actually changed.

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
- **`xchat-publish` manifests are hybrid since 2026-12-03** — see "PQ for keypair publishers" below. A publisher that never anchors (unfunded, `--no-pq-anchor`, or squatted ID) verifies as classical-only, and every verifier says so.

## Post-Quantum Status (updated 2026-12-03)
Threat model: assume the scalar of ANY X25519/Ed25519/P-256 public key can be recovered.

| Layer | Scheme | Status |
|---|---|---|
| Message key exchange / encryption | ML-KEM-768 + AES-256-GCM | ✅ |
| Message archive key | HKDF-SHA256 (v2) | ✅ |
| Archive + agent-memory CID pointers on chain | Ed25519 (transaction and possession proof) | ❌ chain limit — but a pointer is only believed if its batch decrypts and states the same seq, so forging one can hide a backup, not read, alter or roll one back |
| File transfer — send | ML-KEM-768 (v3) only | ✅ X25519 send path REMOVED; v1/v2 receive kept for old files |
| Stealth payments | ML-KEM-768 (v2, `deriveStealthAddressV2`) | ✅ v1 X25519 sender removed; v1 claim kept for already-sent payments |
| Message signatures | Ed25519 + ML-DSA-65 | ✅ both always required |
| WS auth / registration | Ed25519 + ML-DSA-65 | ✅ |
| Identity-authenticated relay requests | Ed25519 + ML-DSA `sig2` | ✅ always required (`requirePqSig`) |
| Call signalling | Ed25519 + ML-DSA (`sigV3`) | ✅ always required, by the recipient and the relay |
| Website manifests + site announces | Ed25519 + ML-DSA (`signManifestHybrid`) | ✅ identity publishers AND `tools/xchat-publish.js` keypairs (publisher commitment on chain); enforced by relay gateway, X1 extension, x1-bootstrap |
| Relay ↔ relay (forward, name-sync, gossip, lookups) | Ed25519 + relay ML-DSA, key committed on chain | ✅ first contact checks the chain commitment (TOFU only for relays with none); pins write-once, re-checked hourly |
| Relay TLS (Node: federation, RPC, :12443) | X25519MLKEM768 | ✅ needs Node ≥ 22.20 — relay is pinned to Node 22 in the (gitignored) pm2 config |
| Public TLS (nginx :443) | X25519MLKEM768 (+ X25519/P-256 fallback) | ✅ nginx 1.30 built against OpenSSL 3.5 (operator script, outside this repo), live 2026-12-03 — all 33 hostnames on the box verified PQ; no longer apt-updated, rebuild with bumped pins for security fixes |
| Call media (audio, video, screen share) | per-frame AES-256-GCM, ephemeral ML-KEM-768 | ✅ inside DTLS-SRTP; legacy peers fall back to clear with a warning |
| Wallet / on-chain tx signing | Ed25519 (Solana) | ❌ X1 protocol level |

## Roadmap / PLAN.md
Incremental improvements are tracked in `PLAN.md` (repo root). Current plans:
1. ✅ Kubo running on 193.34.212.186 (`IPFS_API_URL=http://localhost:5001`) — CDN content + client-uploaded CIDs pinned locally
2. ✅ `/api/pin` endpoint — relay re-pins every CID after client uploads
3. ✅ Fallback gateway list on client (`IPFS_GATEWAYS` in xchat-archive.js/ipfs-upload.js) — vault.x1.xyz is still the sole upload target, only reads have fallback
4. ✅ Relay-backed CID hint store (`/api/archive-hint`) — closes message recovery gap across devices
5. ✅ ML-DSA-65 hybrid signing — identity, messages, WS auth, registration, agents, on-chain commitment (2026-08-03)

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
  observation PDA `["observation", pool]`. All ported from the operator's own XDEX trading and
  indexer repos (separate, not checked out here). Native XNT = wrapped So111…112; tools wrap exact amount +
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
  stop/delete), `#agentsView` in index.html; glue at the end of xchat.js (`BrowserAgentManager`,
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

### Security audit history (rounds 1-3, 2026-07-26/27) — condensed

Three full audit rounds ran across crypto/keys, server/auth/network, agent runtime,
frontend XSS, and privacy/unlinkability. **Everything found was fixed and shipped.**
Detailed narratives were removed from this file (they were ~550 lines of history);
the resulting architecture is described in the sections above and below. What matters
going forward:

- **Verify by RUNNING, not by reading a diff.** Round 2 found a round-1 fix that had
  never actually landed; the CDN/importmap migration shipped broken and was caught only
  by a headless-browser run. Every security fix since is proven by execution.
- **Fail closed.** Relay-supplied keys are verified against on-chain commitments and
  refused on mismatch or RPC failure. Agents refuse peers with no on-chain anchor.
- **Write-once on-chain.** `anchor_identity` and `anchor_pq_signing` both reject
  rewrites (`AlreadyAnchored`) — the PDA is derivable from a public contactId, so a
  rewritable version would let anyone overwrite a victim's commitment.
- **Domain-separate every signature purpose** so one can never be replayed as another.
- **Disposable, faucet-funded fee payers** for all anchoring, so no on-chain
  transaction is signed by the user's real wallet.
- Program upgrade deployed to mainnet 2026-07-27; both mainnet programs' upgrade
  authority moved to `FSfAqpXpzaYbDgqzwEFYJabYcwwV8Q8wGyRChpbQTv2k` on 2026-08-03.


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


### Post-Quantum upgrade — ML-DSA-65 hybrid signing (2026-08-03, commit b8ca489)

Closes the identity/authentication gap the PQ status table below used to flag. ML-DSA-65
(FIPS 204) now runs ALONGSIDE Ed25519 everywhere xchat signs at the application layer.

**Hybrid, never replacement.** Both signatures must verify. Reasons, in order:
on-chain `key_hash` is write-once so existing identities can't have their Ed25519
commitment rewritten; a partially-upgraded network must keep working; and a flaw in
either scheme leaves the other standing.

**The anti-downgrade rule is the whole point.** Once a peer's ML-DSA key is known,
`sig2` becomes MANDATORY from them. Without it, an attacker who broke Ed25519 could
simply strip `sig2` and be indistinguishable from a legacy client. Peers whose PQ key
we don't know yet still verify Ed25519-only — that's what keeps a mixed network working.

| Layer | Scheme |
|---|---|
| Message signing (1:1 + groups) | Ed25519 + **ML-DSA-65** |
| WebSocket auth | Ed25519 + **ML-DSA-65** |
| Relay registration | Ed25519 + **ML-DSA-65** + possession proof |
| Both agent runtimes | full parity |
| Agent memory | AES-256-GCM + HKDF — **already PQ-safe**, unchanged |
| On-chain tx signing | Ed25519 — X1 protocol level, out of scope |

**Key derivation:** `deriveMlDsaKeypair(signPrivKey)` — HKDF info `xchat-pq-v2-mldsa65`
from the SAME root seed, so contactId/pdaSeed/storageKey/payment keys are untouched and
every existing identity, recovery key and passkey keeps working. Cached in-module (not
sessionStorage); `clearMlDsaCache()` on logout.

**Domain tags** — one per purpose, so a signature for one can never be replayed as
another: `xchat-mldsa-msg-v1`, `-wsauth-v1`, `-register-v1`.

**Registration wire format (backward compatible).** `sig` keeps the ORIGINAL 3-field
signing input so an upgraded client still registers on an un-upgraded relay. The PQ key
rides on fields old relays ignore: `mlDsaBindSig` (Ed25519 over the extended message —
stops a MITM swapping in their own key) and `mlDsaSig` (proves possession of the ML-DSA
secret key, so nobody can register someone else's key and lock them out). Folding the PQ
key into `sig` itself broke every un-upgraded relay — don't.

**On-chain: `anchor_pq_signing`** (xchat_pq_v2, deployed mainnet 2026-08-03). Write-once
PDA `["xchat-pq-sign", contactId]`, 82 bytes, stores SHA-256(mlDsaPubKey) + scheme byte +
timestamp. Value is the TIMESTAMP: a commitment recorded while Ed25519 still holds
provably predates any future break, which is what distinguishes the real owner from
someone who later cracks the key. Cannot be backdated — that's why it ships now.
`lookupPqSigningAnchor()` reads it back; peers' keys are verified against it and refused
on mismatch (TOFU only when no commitment exists yet — temporary, flip to fail-closed
once adoption is broad).

**Optional wallet passphrase ("25th word").** `deriveIdentity(walletSig, passphrase)` —
scrypt N=2^15 (~85ms), walletSig as salt. Closes the last classical root for
extension-wallet accounts, whose seed is a DETERMINISTIC Ed25519 signature recomputable
from the wallet's public key. Empty passphrase reproduces the old derivation
byte-for-byte. Soft-wallet/passkey roots were already PQ-safe (random / WebAuthn PRF) —
a CSPRNG seed is the STRONGEST root, not a weakness.

**Costs (measured, not estimated):** envelope 2,015 -> 7,911 B. Sign 4.9ms, verify
1.6ms, keygen 4.6ms in-browser. Group signing is **O(1)** — one signature per message
regardless of member size; only bandwidth is O(N). The relay never verifies `sig2` on
messages (it's inside the AES-GCM ciphertext), so its per-message CPU is unchanged —
ML-DSA work happens only at connection auth and registration (~640 auths/sec/core).
Practical group ceiling ~25-50 members, bounded by the per-IP API rate limit (N requests
per message), not by size.

**Queue memory is now bounded in BYTES** (`MSG_QUEUE_MAX_BYTES_PER_CONTACT` 4MB,
`MSG_QUEUE_MAX_BYTES_TOTAL` 1GB). The old count-only caps meant worst case ~19GB before
this change and ~74GB after; byte budgets make it independent of any future signature
size. Per-contact overflow evicts oldest-first; the GLOBAL budget refuses instead of
evicting another contact's queue (otherwise one busy contact is a DoS primitive).

**Memo policy — deliberately not uniform.** Identity, PQ-key and archive-CID anchors
carry human-readable memos (those transactions already identify themselves via the
program ID). **Payments never do** — stealth Tx1/Tx2 are plain SystemProgram transfers
that must stay indistinguishable from ordinary ones; a memo would destroy unlinkability.

**Agent DMs are owner-only by default** (`config.allowPublicDms`, default false). A
contactId is public, so anyone who learns it could otherwise DM the agent and spend the
OWNER's LLM credits. Ark members are unaffected.

**Deliberately NOT done: double ratchet.** Not blocked by messages/memory/storage/groups
— blocked by DEVICE CONTINUITY. Ratchet state cannot be re-derived from the seed, which
directly contradicts "one seed -> same identity, any device, forever". Adopting it means
per-device identities (Signal's model) and reworking contactId, the one-connection-per-
identity rule, agent seed sharing and group fan-out. Revisit only as a scoped project
with that decision made first.

**Tests:** `agent/test-mldsa.mjs` (48 checks incl. groups + passphrase),
`agent/test-mldsa-relay.mjs` (13, needs a live relay: `BASE=<url> node ...`),
`agent/test-pq-anchor-parity.mjs` (6 — PQ-signing PDA/discriminator parity across the Node
agent, browser client and relay; no network). Full suite 197 offline. Browser verification via headless Chromium extracting the SHIPPING
importmap from index.html — never hand-write one, that's how the CDN migration broke.

**Hard-won gotchas from this session:**
- `xchat-pq-crypto.js` was imported UNVERSIONED by three files. ES modules dedupe by
  resolved URL, so mixed versioned/unversioned imports load TWO module instances — and
  a new `xchat.js` against a cached old crypto module is a hard app break. All four
  importers now share one `?v=`.
- `ml-dsa.js` needs `@noble/curves/utils.js`; unmapped it resolved to the v1 copy which
  has no `anumber` export -> SyntaxError killing the whole crypto module. Vendored at
  `/vendor/@noble-v2/curves/utils.js` with its own importmap scope.
- Fee payers must cover PDA rent (1,461,600) **plus their own rent-exemption** (890,880).
  A payer holding 2,000,000 fails with the useless message `insufficient lamports 0`.
- The relay's faucet handler must NOT overwrite the client's `recentBlockhash` — that
  invalidates the signature the client already applied.
- Session restore skips registration AND anchoring; both now have catch-up paths.
- Buffered group messages bypass the control-marker filter — filter on merge or
  `__NAME__:` renders as a chat bubble.

### PQ follow-up: gaps found reviewing the ML-DSA-65 upgrade (2026-08-04)

Five real defects, all in the seams *around* the hybrid signing work rather than in the
crypto itself. Each was verified by running, not by reading the diff.

- **The relay dropped `mlDsaPubKey` on every restart.** `loadIdentities()` rebuilt each
  entry from three hardcoded fields, so a restart silently downgraded the WHOLE relay to
  Ed25519-only (WS auth stops demanding `sig2`, `/api/identity/contact` stops serving the
  PQ key) and voided the write-once guard, since `existing` no longer had a key to compare
  against. It dropped `x1nsName` too. **Any field written by `POST /api/identity` or
  `/api/identity/claim-name` must be listed in that loader.** (This — not a debounced-save
  race — is what the `catchUpPqAnchor` comment was actually describing.)
- **`POST /api/identity` erased `x1nsName`.** The handler builds a fresh object that
  REPLACES the entry, and the name is written by a different endpoint. The client
  re-announces on every login, so a claimed name survived only until the owner next signed in.
- **Anti-downgrade didn't survive a relay hop.** `federationKeyLookup` returned only the
  Ed25519 key, so portable/federated WS auth had `identity.mlDsaPubKey` undefined and
  accepted an Ed25519-only `auth_response`. Now carries the PQ key, verified two ways: the
  peer's **v2** relay signature (`mlDsaRelaySig` — v1 does NOT cover the PQ key, so a MITM
  on the deliberately TLS-relaxed peer hop could otherwise swap in its own), and the
  on-chain commitment via the new `fetchPqSigningCommitment()`. A commitment on chain +
  no matching key in the response = **refuse the peer**; that's what makes stripping
  the field useless.
- **`mlDsaRelaySig` was produced but never consumed.** Clients learned a peer's PQ key
  ONLY from `__PQKEY__`, so anyone who missed that message (added while offline, restored
  on a new device, added from a bundle) stayed Ed25519-only forever with no signal.
  `lookupContactKey` now returns it and both contact-creation paths adopt it through the
  new **`vetPeerPqKey()`** — the single place that does the length check, on-chain
  verification and TOFU fallback. `__PQKEY__` was refactored onto it so the two can't drift.
- **Node agent had no DM gate and no PQ anchor** (browser had both). `handlePqMessage` now
  applies the same owner-only default, and `_buildNodeSetupScript` writes `allowPublicDms`
  — omitting it made "Run Always-On", the documented migration path, silently reopen the
  agent to public DMs. `agent-anchor.js` gained `derivePqSigningPDA`/`lookupPqSigningAnchor`/
  `anchorAgentPqSigningKey` (PDA + discriminator parity with browser and relay proven by
  `agent/test-pq-anchor-parity.mjs`), called from `registerAgentIdentity` AND as a
  fire-and-forget boot catch-up in `xchat-agent.js` — `registerAgentIdentity` only runs
  under `--keygen`, so without the catch-up no pre-existing agent would ever anchor.
  **Both runtimes' PQ anchor must sit OUTSIDE the `if (!already)` identity-anchor branch**
  — nesting it there (which the browser did) means any agent whose identity was already
  anchored can never reach it.

FAQ corrected in the same pass: it still claimed the Ed25519 signing layer was "not yet PQ,
ML-DSA is the next milestone" (false since 2026-08-03), and stated agent PQ commitments are
anchored without noting the anchor is best-effort and needs a funded throwaway fee-payer.

**Verification** (repeatable): an isolated relay on a spare port with
`REQUIRE_ONCHAIN_REGISTRATION=false` proved the x1ns/mlDsa persistence fixes across a real
restart + re-announce (7 checks, 4 of which fail on the old code), plus that the v2 relay
signature breaks when the PQ key is swapped. The DM gate was proven with a real Node agent
against that relay: a non-owner DM logs "ignored DM … owner-only" and makes NO LLM call,
while an owner DM reaches the LLM — same build, so the gate is demonstrably what stopped it.
Reaching the gate needs `TEST_SKIP_ONCHAIN_KEY_CHECK`-style shimming of `getContactKeys`,
since synthetic identities have no mainnet anchor and it fails closed first (correctly).

**Careful with `pkill -f "webapp/server.js"`** — it matches the pm2-managed production
relay (and the invoking shell). Identify by PID/env first; kill only the test process.

### Full-protocol security audit — five fixed defects (2026-08-05)

Whole-protocol pass: on-chain program, relay, federation, crypto layer, client message
handling, PWA pinning. Everything below was fixed and proven by running, not by reading
a diff — each new test was confirmed to FAIL against the pre-fix source.

**1. FIXED (High) — every per-IP limit was one global bucket behind the reverse proxy.**
`getClientIp` read `req.socket.remoteAddress` unconditionally, correct only for a
directly-exposed relay. The documented deployment is nginx → backend, so every request
arrived from `127.0.0.1` and each "per-IP" limit applied **relay-wide**:
- `WS_MAX_PER_IP = 20` → **20 concurrent WebSocket clients for the entire relay**; user 21
  is closed with "Too many connections from this IP". A hard scaling ceiling.
- `FAUCET_CLAIMS_PER_DAY = 3` → three claims per day for everyone combined. **This is the
  real cause of the "faucet exhausted" incidents** previously attributed to one IP testing
  heavily — it was never per-user.
- `identityRateLimit` 20/min → relay-wide cap on registrations; any one client could
  exhaust the API/RPC budget for all others.

Fixed with `TRUSTED_PROXY_IPS` (default loopback): `X-Real-IP`/`X-Forwarded-For` are
believed **only** when the peer is a configured proxy, so a directly-exposed relay still
cannot be spoofed. `X-Forwarded-For` uses the **rightmost** hop — everything left of it is
client-supplied and forgeable. A proxy that forwards nothing now logs a loud warning
instead of silently degrading. nginx here was **also** missing `proxy_set_header X-Real-IP`
entirely — the server fix alone changes nothing without it. README + relay.env.example
updated; **any new relay deployment must set that header.**
Verified live both ways: distinct `X-Real-IP` values now get separate budgets, and forged
headers sent *through* nginx are overwritten by `$remote_addr` and collapse to one bucket.

**2. FIXED (High) — the service worker pinned the app but not the crypto it claims to pin.**
`sw.js` exists so a relay cannot substitute client code, and its own comment says pinning
`@noble/*` means "a relay cannot swap the library that does the encryption." `PRECACHE`
named six `@noble` files. The real transitive closure is **40 modules; 32 were unpinned** —
including `ml-kem.js` (the key exchange), `ml-dsa.js` (the PQ signatures), `ciphers/aes.js`
(message encryption) and `ciphers/webcrypto.js` (**randomBytes — every IV and every
ephemeral key**), plus sha256/hmac/scrypt. Worse, the runtime-caching branch then pinned
whatever the relay served on the first load, **permanently**. A hostile origin shipping a
`webcrypto.js` with predictable `randomBytes` would have been frozen in and invisible.
- `PRECACHE` is now the full closure, resolved through the importmap **including its
  `scopes`** (that is why the `@noble-v2` files appear).
- The fetch handler now refuses to runtime-cache any `/vendor/` path: an omission costs one
  network fetch per load rather than becoming a durable compromise, and stays visible.
- `agent/test-sw-precache.mjs` recomputes the closure and fails on any unpinned module, so
  adding an import without updating the list breaks the suite. **Do not hand-edit entries.**

**3. FIXED (High) — `__EDIT__:` let any peer rewrite any message, including your own.**
An edit rewrites *stored* message text, and the rewritten text is never re-verified: the
original message's signature covered the ORIGINAL content, and the edit's signature only
proves who sent the edit. The single check was "same conversation." So a peer could rewrite
messages **you** sent in your own history, and any Ark member could rewrite any other
member's words — turning an end-to-end authenticated transcript into an attacker-editable
one while the UI still presented it as authentic. Now only the AUTHOR may edit
(`direction === 'received'`, plus an exact `senderContactId` match in a group), with
type/length guards, and the edit is persisted (it was silently lost on reload before).

**4. FIXED (Medium) — replay protection was exhaustible by strangers.**
`POST /api/relay` is unauthenticated by design, so anyone who knows your contactId — i.e.
everyone you have talked to — can push envelopes at you. `msg.id` was recorded in the
bounded 5000-entry cache *before* anything proved the envelope was even encrypted to you,
so a flood evicted the `mid:` entries providing inner replay protection. Recording now
happens **after** the match-tag check, which cannot be produced without the KEM shared
secret. Separately, `persistSeenId` capped only the persisted array while the in-memory Set
grew unbounded, so the two drifted and a reload forgot ids the session still considered seen.

**5. FIXED (Medium) — `vetPeerPqKey` conflated "not anchored" with "could not check".**
Both fell through to TOFU, and `/api/rpc` is proxied by the relay being defended against —
so it could answer the identity-anchor query honestly (satisfying the fail-closed
`verifyContactKeysOnChain`) while erroring **only** on the PQ-signing PDA, then supply its
own ML-DSA key. That key is write-once-pinned locally, so the real peer's genuine `sig2`
stops verifying: persistent silent DoS against that contact plus permanent loss of the PQ
guarantee. `lookupPqSigningAnchor` returns `{found:false}` for a genuinely absent PDA and
**throws** on RPC failure, so the two are distinguishable — now refuses on failure, TOFU
only on the definitive "not anchored yet".

**New tests** (all fail against pre-fix source, which is the point):
`agent/test-message-integrity.mjs` (19 — includes two working exploits: rewriting your own
"pay 1 XNT" into "pay 1000 XNT", and one Ark member rewriting another's words),
`agent/test-sw-precache.mjs` (18), `agent/test-client-ip.mjs` (17). Offline suite now
**18 files**. All previously-passing suites still green.

**Gotcha, cost real time:** a block-comment-stripping regex over `server.js` silently ate
real code, because the file contains `'*/*'` as a MIME type and that `*/` terminated a
bogus comment. The check "passed" by finding **zero** occurrences of what it was counting.
Filter comment LINES; never regex-strip block comments over this file.

**Reviewed and sound, no change needed:** hybrid Ed25519+ML-DSA verification and its
anti-downgrade rule; WS challenge-response and its domain separation; the federation
signing envelopes (`buildRelaySigningInput`/name-sync/announce) and `fetchRelayPubkey`'s
chain-wins-over-TOFU rule; `proxyFetch`'s SSRF defence (DNS re-resolution + socket
pinning); `escapeHtml`/`safeUrl`/`linkifyHtml`; call-signal `sigV2` (client and server hash
the same bytes — verified, they only *look* different); Ark invite links; `routeEnvelope`
as the single path shared by `/api/relay` and `/api/relay/batch`; roster-change
authorisation; queue byte budgets.

**`REQUIRE_ONCHAIN_REGISTRATION` turned ON (2026-08-05).** This relay was running `'false'`
while publicly reachable and listed in `KNOWN_RELAYS`, so any contactId could register keys
with no on-chain anchor. That was not merely permissive — it was *misleading*: peers verify
contact keys against the chain and fail closed, so an unanchored identity registered fine,
looked healthy, and had every message to it silently refused by everyone.

Measured before flipping (do this again before any similar change): of 130 stored
identities **31 are genuinely anchored, 99 are not**, and 0 carried `onchainVerified`
(the flag was never on, so that field was never set — meaning all 130 get re-checked on
their next announce, not just new ones). 72 of the 99 sit on the retired
`193.34.212.186:9443` domain and are almost certainly stale `tools/loadtest.js` data.
Three of six recently-active identities were unanchored.

Turning it on strands nobody: the login flow is announce → anchor → re-announce,
`relayAnnounceIdentity` already swallows the first 403 by design, `xchatAnchorIdentity` is
non-blocking for returning users, and a failed anchor surfaces the persistent "identity not
anchored" warning plus its **Retry registration** button. It converts an invisible,
permanent breakage into a visible, self-healing one.

Verified live: a **correctly signed** but unanchored synthetic identity now gets
`403 Identity not anchored on-chain` (it was accepted outright before), while all four
connected clients reconnected normally — WS auth only requires the identity to exist in
`identityMap`, so existing sessions are not interrupted by the flip.

### FIXED: the on-chain possession proof + payments/agent pass (2026-08-05)

Closes BOTH defects listed as OPEN below, and adds a line-by-line pass over the payments
path and the agent spending chain. Everything verified by running.

**On-chain: `anchor_sign_key` + `anchor_pq_signing_v2`.** Purely additive — no existing
instruction, account layout or client call changes shape, which is deliberate: this program
is live on mainnet with real anchored accounts.
- `anchor_sign_key(contact_id, sign_pub)` — write-once PDA `["xchat-sign-v1", contact_id]`,
  requiring an Ed25519 **precompile** proof of possession of `sign_pub`. This is the
  authoritative "which key owns this contactId" record the program previously lacked.
- `anchor_pq_signing_v2(contact_id, ml_dsa_key_hash)` — write-once PDA
  `["xchat-pq-sign-v2", contact_id]`, requiring a precompile signature by the BOUND key over
  that exact pair. A squatter cannot produce it. The versioned seed also fixes the
  scheme-migration defect: each generation gets its own write-once account, so the account
  never has to become mutable (which would reintroduce the overwrite risk for everyone).
- **Why not widen `XChatIdentity`**: already-anchored 81-byte accounts would stop
  deserializing, and adding an argument to `anchor_identity` breaks every un-updated client.
- **Why not re-derive `key_hash` on chain** (the obvious fix): ML-KEM-768 public keys are
  1184 bytes against a 1232-byte transaction limit — short by ~190 bytes before the
  precompile instruction is even added. Measured, not assumed. Do not start there.
- **Still not fixed, and cannot be**: first-come-first-served on an *unclaimed* contactId.
  `contactId = HKDF(signPrivKey, …)` is one-way, so no program can verify a sign_pub
  corresponds to a contactId. What v2 guarantees is that once bound, only the key holder can
  ever anchor that contactId's PQ commitment — closing the gap between "the real owner
  registered" and "an attacker stole the slot afterwards".

**THE READER RULE IS WHAT MAKES IT WORK.** All three runtimes (browser, Node agent, relay)
prefer v2 and **refuse to fall back to v1 once a binding exists** — otherwise an attacker
who cannot write v2 simply squats the unauthenticated v1 account and is believed anyway.
Identities with no binding still resolve via v1 unchanged. `lookupPqSigningAnchor` returns
`version` and `downgradeRefused` so the refusal is observable rather than silent.

**Verification** (`agent/test-anchor-possession.mjs`, 31 checks, needs a validator):
the squat is refused, the real owner still succeeds, the SAME squat is **reproduced as
succeeding against v1**, cross-purpose signature replay between the two domains fails, every
pre-existing instruction still works with an identical 81-byte layout, and the shipped
client functions are exercised end to end. `test-pq-anchor-parity.mjs` (16) asserts both new
PDAs and both domain prefixes agree across all four implementations — a prefix typo does not
throw, it derives an address that never exists, reads as "no commitment", and silently turns
the anti-downgrade rule off.

Build with `cargo build-sbf --tools-version v1.53` (plain `anchor build` picks v1.51, which
cannot parse a transitive `edition2024` dep). Test validator: use `--rpc-port 28899
--gossip-port 28001 --dynamic-port-range 28010-28100` (18899 is taken by another local app) — the operator's mainnet validator
holds 8899 AND gossip 8000, and the default collides.

**DEPLOYED to X1 mainnet 2026-08-05**, tx `5oW5BK99DGcf…d5Xa`, signed by the program's
upgrade authority.
- **The program grew past its allocated space and needed extending first.** 231824 →
  274720 bytes, while the ProgramData account held 231869. Without
  `solana program extend F3ydf… 60000` the upgrade fails on account size. Check
  `getAccountInfo(<ProgramData>).space` against `.so size + 45` before any future deploy.
  Note the RPC served a stale slot right after the extend — re-read before concluding it
  failed.
- Deployed bytecode was **dumped back and hashed against the tested artifact**
  (`541b2171f1bd1120…`) — identical, so what runs on mainnet is exactly what the suite ran.
- **Live mainnet verification** (throwaway identity, funded from the deploy wallet and swept
  back): a forged signature is rejected, the real flow anchors and reads back as v2, a
  squatter signing with their own key is refused, the real owner still succeeds, and legacy
  v1 still works for unbound identities. 12/12 pre-existing anchored identities re-verified
  with their 81-byte layout intact.

**THE LOAD-BEARING ASSUMPTION, now tested rather than assumed.** The program never verifies
the signature itself — it checks only WHICH key signed and WHAT message, because the Solana
runtime verifies every Ed25519 precompile instruction before any program runs. If X1 did not
enforce that, the entire proof would be worthless: an attacker would attach a precompile
carrying the victim's public key, the correct message, and 64 bytes of garbage. A test now
sends exactly that (right pubkey, right message, one flipped signature byte — so every check
the PROGRAM makes still passes) and asserts the transaction is rejected, both on a local
validator and on mainnet. **Any future change to this proof must keep that test.**

**A note on the new failure mode, which is softer than the old one.** Squatting the binding
is possible for an unclaimed contactId (same structural first-come-first-served limit).
But where a squatted v1 made `vetPeerPqKey` compare the real peer's key against an
attacker's hash and REFUSE the contact outright — a hard, permanent DoS — a squatted binding
with no v2 makes the reader report "no commitment", which degrades to TOFU. Messaging keeps
working; only the on-chain PQ guarantee is lost. Strictly better than what it replaced.

**Payments — FIXED (Medium): a payment card vouched for an unverified claim.**
`__PAYMENT_CONFIRM__:` is an ordinary chat message; its signature proves who SENT it and
nothing about whether the payment happened. Every field is sender-chosen, so the card
rendered "Payment Received — 1000 XNT" for a transfer that never occurred — in exactly the
situations payments matter (trading, settling up). Now `paymentVerifyState` looks the
transaction up and confirms the stealth address really gained at least the stated amount
before the card says "Received"; until then it reads "unconfirmed" with a warning.
- A **balance** check would have been wrong: sweeping the stealth address (the intended end
  state) empties it, so every genuinely claimed payment would start reading as forged.
  Already-claimed short-circuits to verified — we moved those funds ourselves.
- Failing verification is NOT proof of fraud (RPC down, not yet propagated), so it never
  says "fake".
- Cache is set to `pending` BEFORE the async call, or the re-render re-enters it forever.

**Payments — FIXED (Low): the send path had no amount guard.** The request-pay path already
refused amounts past `Number.MAX_SAFE_INTEGER`; `sendDirectXNT` did a bare
`Math.round(amountXnt * 1e9)`. `parseFloat('Infinity')` passes a `> 0` check, and past
~9,007,199 XNT the lamport count leaves the exact-integer range, so the amount transferred
stops matching the amount displayed. Both paths now go through `xntToLamports`.
- **Reviewed and sound**: the claim path derives the stealth key from the recipient's OWN
  identity key, refuses a mismatched `stealthAddress`, sweeps only the real on-chain balance
  (never `conf.amount`) and only to `state.wallet` — it cannot be redirected. The explorer
  URL is already `safeUrl`-filtered, so `javascript:` is blocked.

**Agent runtime — FIXED (Low, latent): double-release of a spend reservation.**
`reserveSpend` reserves against the daily budget before signing and `releaseSpend` rolls it
back — correct only if it happens exactly once. In `tools-x1.js` the confirm-above-threshold
path released and then threw from inside a try whose catch released **again** on the same
still-true `reserved` flag, handing back budget never spent. Unreachable today (schedules
are owner-only, and `releaseSpend` is a no-op for the owner) but a budget-evasion primitive
the moment a non-owner can trigger a scheduled run. The flag is now cleared on release, and
every `releaseIfReserved` helper in both runtimes is idempotent — the test found a **third**
one in the browser agent that manual inspection had missed.
- **Reviewed and sound**: the enforcement chain is correct — `assertNoWebTaint` fires FIRST,
  then `reserveSpend` against the Ed25519-verified `ctx.senderContactId` (never the model's
  claim), then policy, then signing; `recordSpend` is ledger-only and does not double-count.
  Fails closed on an unknown sender, an undefined sender, and a missing owner.

**Agent runtime — FIXED (Medium): `run_code` was outside the web-taint rule.**
The taint rule refuses fund-moving tools for the rest of a turn once `web_fetch` has pulled
attacker-controlled text into the model's context. It covered `x1_send_xnt`, `xdex_swap` and
both route legs — but not `run_code`, which is **strictly more dangerous than a capped
transfer**: the child process can read the seed file by path and reach the network (the
module's own "honest boundary" note says so). The exposure is exactly the one the rule
exists for — `run_code` is owner-only, so a page the OWNER asked the agent to read would get
its injected text executed with the owner's own authority. `assertNoWebTaint` now fires
FIRST in that handler, before even the owner check, so the refusal names the real reason.
- **Left deliberately un-tainted**: `tools-web.js` (`website_publish` touches only the
  identity signing key; `x1ns_claim_name` spends nothing) and `tools-mcp.js` (user-configured
  external servers whose power varies — tainting them would break legitimate
  "fetch a page, then save it" workflows). Revisit `tools-mcp.js` if a spend-capable MCP
  server ever becomes a normal configuration.
- **Reviewed and sound** in the same pass: `tools-exec.js` sandboxing — owner-only and
  fail-closed if `permissions` was never wired, clean env (never `process.env`, so the API
  key and seed path cannot leak), `ulimit -v/-t` applied via `bash -c` with the command and
  file passed as POSITIONAL args (never string-interpolated, so no shell injection),
  `detached` + negative-PID group kill so backgrounded grandchildren cannot outlive the
  timeout, output caps, and temp-dir cleanup on every path.

**New tests**: `test-anchor-possession.mjs` (34, validator — skips loudly without one),
`test-payment-integrity.mjs` (29), `test-spend-accounting.mjs` (18). Suite now 21 files.
Deployed and re-verified live on mainnet — see the deploy note above.

### FIXED (see above) — the two defects that were open here (2026-08-04/05)

Both verified against `programs/xchat_pq_v2/src/lib.rs` (the source IS in this repo — it was
claimed twice that it wasn't). **Not fixed** — this is a live mainnet program and the change
is not trivial; see the transaction-size finding below before anyone builds it.

**1. No possession proof on either anchor instruction.** `anchor_pq_signing` (line 108) and
`anchor_identity` (line 62) take `contact_id` and the key hash as plain caller-supplied
arguments, and the ONLY signer is `wallet` — the disposable, faucet-funded fee payer, which
is deliberately unrelated to the identity. Nothing ties the caller to the contactId. Combined
with write-once (`require!(anchored_at == 0)`), **anyone can permanently anchor any hash under
any not-yet-anchored contactId.** The existing doc comment reasons correctly about why
rewrites must be refused, but the gap is the FIRST write, not rewrites.
- **Today's severity: lockout/DoS.** `vetPeerPqKey()` verifies peer keys against the chain and
  fails closed, so a front-run victim's real key mismatches and every peer refuses them.
- **Post-quantum severity: full impersonation.** The squatter holds an ML-DSA key the chain
  says is yours; once Ed25519 falls they forge `sig` and hold a genuine `sig2`.
- **Exposure window is exactly "identity created but anchor failed"** — i.e. the drained-faucet
  incident. Once legitimately anchored, write-once protects it. This is why keeping the faucet
  payer funded is a security control, not just an availability one.

**The fix proposed on 4 Aug does NOT fit in a transaction — measured, not assumed.** The idea
was to pass both public keys and re-derive the identity PDA's `key_hash = SHA-256(mlKemPub ‖
signPub)`. But **ML-KEM-768 public keys are 1184 bytes** and Solana's hard transaction limit is
1232 bytes *total* (signature + header + account keys + blockhash + instruction data). With one
signer and four accounts the overhead is ~236 bytes, leaving ~996 for instruction data. It is
short by ~190 bytes before the Ed25519 precompile instruction is even added. Do not start here.

**What does work — add `sign_pub` to `XChatIdentity`:** have `anchor_identity` store the
32-byte Ed25519 `sign_pub` directly, then `anchor_pq_signing` takes the identity PDA as a
read-only account, checks `identity.sign_pub`, and verifies an Ed25519 **precompile**
instruction in the same transaction signing a domain-separated `contact_id ‖ ml_dsa_key_hash`.
Instruction data ≈ 96 bytes. Fits comfortably.
- **Only protects identities anchored AFTER the upgrade.** Existing `XChatIdentity` accounts
  have no `sign_pub` and are write-once, so there is no retroactive path. Nothing can fix the
  already-anchored set; that is a permanent property of having shipped write-once first.
- `anchor_identity` itself **cannot** be given a possession proof: `contactId =
  HKDF(signPrivKey, 'xchat-contact-id-v1')` is one-way, so no program can verify that a given
  `sign_pub` corresponds to a given contactId. Making it verifiable would mean redefining
  contactId (e.g. `SHA-256(signPub)`) and breaking every existing identity. First-come-
  first-served on `anchor_identity` is therefore structural, not an oversight to fix.

**2. No scheme-migration path.** `XChatPqKey` has a `scheme` byte but `anchor_pq_signing`
hardcodes `PQ_SCHEME_ML_DSA_65` and the account is write-once with no update instruction — so
if ML-DSA-65 is ever superseded, scheme 2 can never be anchored for an existing identity.
**Do not make the account mutable** to fix this; that reintroduces defect 1's overwrite risk
for every identity at once. Add a new instruction with a versioned PDA seed prefix
(`b"xchat-pq-sign-v2"`) instead — each scheme keeps its own write-once account, the timestamps
stay independently meaningful, and the newest anchored scheme wins.

The upgrade authority was moved to a dedicated key on 2026-08-03. Read the current one from
the chain (`solana program show <program id>`) rather than recording it here.

### Agent knowledge base, directives, and the right-hand agent panel (2026-08-04)

Owner-editable specialisation for agents, plus the first UI surface dedicated to them.

**Two separate concepts, deliberately not merged** — both used to be buried in the single
free-text `persona` field, which meant no way to disable one rule or see what was active:
- **Knowledge** (`agent/agent-knowledge.js`, `BrowserAgentKnowledge`) — reference MATERIAL.
  Changes what the agent KNOWS.
- **Directives** (`agent/agent-directives.js`, `BrowserAgentDirectives`) — standing ORDERS.
  Changes how it BEHAVES.

**Knowledge is prompt-composition, NOT retrieval.** No embeddings, no vector store, no
chunk ranking. Entries go into the system prompt whole under a character budget (30
entries / 8,000 per entry / 12,000 total — the same cap as the pre-existing static
`loadKnowledgeBase()`). Chosen so it works identically with a self-hosted local model
that may expose no embedding endpoint, and so what you put in is what the model sees.
**Over-budget entries are dropped WHOLE and named**, never truncated — a half entry reads
as complete and gets answered from confidently, and a silent drop is undiagnosable. The
prompt tells the model the material exists but isn't loaded, so it says so instead of
guessing.

**Directives are guidance, not enforcement** — stated in the module header, in the tool
descriptions, in the prompt and in the panel UI. The genuinely enforced things stay where
they were: `agent-permissions.js` (spend), `agent-policy.js` (trading), the owner-only DM
gate. Anything that must not be bypassable belongs in the policy engine, not here.

**Prompt order is load-bearing:** ground rules → directives → owner knowledge → generic
X1 reference. Ground rules first so a directive can't talk the agent out of "never reveal
keys"; owner material after the generic baseline so it wins on conflict.
`test-knowledge.mjs` asserts the ordering.

**Both runtimes must stay byte-identical.** The same seed runs in either, so a wording
difference in a prompt block is a behaviour change the owner never asked for — that
exact drift happened here (the two `promptText()` preambles differed by three words) and
was caught only by the parity assertion. The budget constants are duplicated in
`xchat-browser-agent.js` (`KB_MAX_*`/`DIR_MAX_*`) and **must be changed in both files**.

**Persistence is free**: both live in `memory.state.knowledge` / `.directives`, exactly
like `policy`/`permissions`/`schedule` — so they inherit AES-256-GCM at rest, IPFS
ciphertext snapshots, the on-chain CID anchor, and seed portability with no new code.
Same lazy-getter rule as the other modules (`get _k()`/`get _d()`): never cache a
reference to `memory.state`, it is REPLACED wholesale by `load()`/`restoreFromIPFS()`.

**Right agent panel** (`#agentPanel`, fourth flex child of `.app-body`): shown only when
the active chat is an agent YOU manage on this device, four tabs (Knowledge / Directives /
Memory / Activity), collapsed to `width:0` rather than `display:none` so it animates.
Mobile (≤768px) slides it OVER the chat — there is no room for a third column and
shrinking the chat makes messages unreadable. This reverses the earlier "one surface, not
two competing UI surfaces" decision that put Activity in the manage modal; the modal
stays, the panel links to it.
- **Panel scope limit**: it reads the BROWSER agent's local encrypted memory via
  `BrowserAgentManager.peek()`. An agent migrated to the Node runtime keeps its memory on
  that machine and the panel cannot see it live. Reading it would mean fetching the latest
  IPFS snapshot via the on-chain anchor and decrypting with the seed — possible (the
  browser has the seed) but read-only and minutes stale, and it needs a conflict story
  before allowing edits. Deliberately not attempted.
- Panel mutations call the SAME owner-checked methods the chat tools use, passing our own
  contactId — no UI-only authority.

**Tools** (`agent_knowledge_*`, `agent_directive_*`) are registered UNCONDITIONALLY in
both runtimes — outside the `tools.x1` and `allowSigning` gates. Neither touches the
wallet, and an agent with no on-chain tools is exactly the case where a curated knowledge
base is the whole reason it exists.

**Gotcha that would have broken the whole app**: `AGENT_MEMORY_TOOLS` interpolates the
budget constants, and `const` is not hoist-initialised — declaring them further down the
file was a temporal-dead-zone `ReferenceError` at module load that killed
`xchat-browser-agent.js` entirely, not just this feature. Constants now sit above their
first use. Caught by running, not by reading.

### Agent web browsing — `web_fetch` + the injection taint rule (2026-08-04)

Agents had no way to read the web at all (only X1 RPC, IPFS, and one hardcoded x1scr.xyz
market endpoint) — the agent was right when it said so.

**`POST /api/agent/web-fetch`** (server.js), NOT a reuse of `/api/proxy`: that one is
guarded by an Origin/Referer allow-list because it exists for the browser frontend, and a
Node agent sends no Origin — letting it in would mean weakening that into an open proxy.
The new endpoint authenticates like every other agent-facing write: Ed25519 signature over
the domain-separated `agent-web-fetch:<contactId>:<url>:<timestamp>`, verified against
`identityMap`, ±5-minute window, 20 fetches/min per identity. Fetching goes through the
existing hardened `proxyFetch` (DNS re-resolution, private/loopback/metadata rejection,
socket pinned to the validated IP), so the agent's IP never reaches the target — same
property `/api/rpc` gives on-chain reads. Returns extracted TEXT, not HTML: server-side
extraction keeps both runtimes identical and means script/style/markup never enters a
model context. Non-text content types are refused rather than rendered as mojibake.

**The taint rule is the security core.** Fetched pages are attacker-controlled text
entering a model's context. Tool authority is bound to `ctx.senderContactId`, so a web
page can never become the owner or grant itself permissions — but if the OWNER asks the
agent to read a page, injected text runs with the owner's uncapped authority. So
`web_fetch` sets `ctx.webContentSeen = true` on the **shared per-turn ctx** (agent-llm.js
passes ONE `toolCtx` object through the whole tool loop), and `assertNoWebTaint()`
(tools-browse.js, mirrored as `_assertNoWebTaint` in the browser) makes every fund-moving
tool REFUSE for the rest of that turn — `x1_send_xnt`, `xdex_swap`, and both legs of
`xdex_route_swap` (`skipAuth` skips the permission re-check, never the taint guard).
- Called FIRST in each handler, before any balance read, pool read or signing.
- **Refuses outright rather than asking to confirm**, deliberately: a confirmation is
  answered by the same person the injection is trying to manipulate, in a context that
  still contains the injection. Forcing a fresh turn removes the attacker's text entirely.
- Enforced in CODE, not the prompt — a prompt rule is exactly what injected text overwrites.

Registered unconditionally in both runtimes (outside the `tools.x1`/`allowSigning` gates):
reading a public page needs no wallet and no chain access.

**Not built: web SEARCH.** Every option needs a third-party API key, which is a new
dependency and a new provider seeing the agent's queries. `web_fetch` handles "read this
link" and "check this API"; searching still needs a URL from the user. Revisit only with
a decision on which provider and whose key.

#### ReDoS in the HTML extractor — found by attacking the relay, not by reading it
The first `htmlToText` stripped tags with `/<[^>]+>/g`. Against input with many `<` and
no `>` (400k of `a<a<a<…`) the engine rescans to end-of-input from every `<` — O(n²).
Measured on a live relay: **157,122 ms of CPU for one request**. Node is single-threaded,
so that is a full relay DoS from a single URL, and this endpoint fetches attacker-chosen
pages by design. Now a **single linear pass** (`indexOf` only scans forward, each char
consumed once, the lowercase copy built ONCE — building it inside the loop silently
reintroduces the quadratic behaviour), plus a 1 MB pre-processing cap. Same input now
takes **7 ms**.
- Regression caught while fixing it: `head` was in `HTML_SKIP_ELEMENTS`, but `<title>`
  lives inside `<head>` — every title came back empty. `<script>`/`<style>` are skipped
  individually, so skipping `head` wholesale was unnecessary as well as wrong.
- **Testing gotcha that nearly hid the fix**: the "fixed" run reported an identical
  157 s. The old test relay still held the port, so the new process died with
  `EADDRINUSE` and the attack hit unchanged code. Identical timings across a supposed
  fix mean you are testing the old binary — check the port and the server log.

**Tests:** `agent/test-web-fetch.mjs` (18 checks — taint refusal on both runtimes proven
to fire BEFORE the permission/signing layer, route legs not exempt, URL scheme validation);
`agent/test-html-extract.mjs` (27 — lifts the REAL `htmlToText` out of server.js rather
than testing a copy; eight hostile inputs under a 2 s budget, extraction correctness,
edge cases). Attack verification used a hostile origin bound to this box's **public** IP,
since a loopback origin is (correctly) refused by the SSRF guard and would have tested
nothing.
Endpoint verified live against a running relay: bad/absent/stale signature and unregistered
contactId all rejected; SSRF refusals confirmed for `127.0.0.1`, `localhost`,
`169.254.169.254`, `10.0.0.1` and `[::1]`; real public fetch returns clean extracted text
with no script bodies, CSS rules, comments or tags surviving.

**Tests:** `agent/test-knowledge.mjs` (67 checks — owner-only enforcement incl. missing
ctx failing closed, validation, budget-drop-not-truncate, disable/re-enable, prompt
ordering, cross-runtime parity, tool-layer ctx spoofing, no seed in prompt). Offline suite
now 309. Panel verified in headless Chromium against the REAL served `index.html` (module
load, DOM, computed CSS, no horizontal overflow, engine usable in-page) — note the panel
computes to **1px** when closed (border-box + 1px border-left) and `width` is transitioned,
so assert `<=1px` and wait past 180ms before measuring the open width.


### White paper — `generate_xchat_pdf.py` (v6.0, 2026-08-04)

`python3 generate_xchat_pdf.py` → `whitepaper.pdf` (ReportLab, v7.2 2026-12-26, 51 pages, 26
sections). Needs `reportlab`; verify output with `pdftotext whitepaper.pdf -` rather than
by reading the generator.

**Editorial rules the maintainer set, and they are load-bearing:**
- **Current state and future ONLY.** No version history, no audit narrative, no "since the
  previous revision" framing — that belongs in this file, not in a document handed to
  readers who want to know what the system *is*.
- **Onboarding is described by PROPERTIES, not mechanism** (Section 6). Deliberately no
  program ID, no endpoint name, no key-generation code, no rate limits. It states the
  invariants — self-custodial from the first moment, no pre-existing balance needed,
  hardware-backed where available, recovery independent of any server — and says outright
  that the implementation is not documented in full. **Keep it that way when editing.**
- The appendix lists protocol program IDs (public and verifiable on-chain) but NOT the
  onboarding-assist program.

**Section 25, "Client Integrity and the Trust Boundary"**, is the one that must not be
quietly dropped: it states that every guarantee in the document assumes an honest client,
describes application pinning and its origin-scoped limit, and explains why a self-check
(circular) or a relay-reported version (trivially forged) cannot establish integrity.

**Gotchas when regenerating:**
- The version string appears in THREE places — cover, page footer (`make_header_footer`),
  and PDF metadata `title=`. The footer was missed on the first pass and shipped a document
  whose cover said v6.0 and whose every page said v5.0.
- Section banners draw their number as a separate flowable, so extracted text does NOT show
  "26 Roadmap" adjacently — grep the TOC lines instead when checking numbering.
- Escaping: entries are single-quoted Python strings inside a heredoc; `\'` is needed in the
  file, and over-escaping to `\\'` produces a syntax error at generation time.

### UI: agents modal + sidebar gear (2026-08-04)
- `.modal-x` — absolute-positioned close button, added to `#agentsModal`. That modal scrolls,
  so its bottom Close button can sit off-screen; this one stays reachable.
- The Run-a-Relay gear moved out of `.sidebar-nav` into `.sidebar-bottom`
  (`margin-top:auto`, works because `.sidebar` is already `flex-direction: column`). Pinned
  to the bottom-left corner, separated by a hairline border.

### Security audit — this session's new surface (2026-08-04)

Scope: everything added or changed in this session. Deliberately NOT a line-by-line audit
of all ~25k lines — see the note under the second zero-trust audit about what a real full
review costs.

**FIXED — the service worker cached other people's published sites (MEDIUM).** Published
sites are served at root short-paths (`/alice.x1`, `/alice.x1/page`) by the resolver in
`server.js`, and `isNeverCached()` did not exclude them. Cache-first meant a third party's
content was pinned on the device indefinitely, re-served **without** the per-request
verification against its signed manifest, and kept being shown after the author updated or
withdrew it. Now excluded, along with `/x1/`. Predicate verified against 14 real paths.

**Checked and sound:**
- `__ARK_JOIN_REQUEST__` is handled at line ~2145, AFTER hybrid signature verification at
  ~2070, and an invalid signature returns null. A relay cannot forge a join request.
- Invite tokens are 128-bit random; guessing is infeasible, and an unknown token is met
  with silence rather than an error (no enumeration oracle).
- `/api/agent/web-fetch` — rate-limited AND Ed25519-authenticated per identity.
- `/api/relay/batch` — rate-limited **per envelope**, so batching never buys budget;
  unauthenticated by design, exactly like `/api/relay`, since envelopes are
  self-authenticating inside the ciphertext.
- CSP additions (`manifest-src 'self'`, `worker-src 'self'`) are strictly restrictive —
  `default-src 'none'` still denies everything not explicitly allowed.
- Secret hygiene re-verified: nothing sensitive tracked, all ignores effective.

**Rule worth keeping:** when adding a service worker cache rule, enumerate what the origin
serves that ISN'T your own app. Anything user-published, per-relay, or verified-per-request
must be excluded — cache-first silently converts "verified each time" into "verified once".

### The connect/replace loop — one tab, two sockets (2026-08-04)

**Symptom:** an Ark owner never received join requests. The relay log showed a tight
`Auth OK → Disconnected` cycle, and the client reported
`code 1001 — Replaced by new connection, clean`.

**Cause:** `connectRelay()` guarded only on `state.relayWs`, which is assigned on
`auth_success` — deliberately, since an unauthenticated socket must never count as live.
That leaves a window between `new WebSocket()` and auth completing during which another
call opens a SECOND socket for the same contactId. Both authenticate, the relay's
one-connection-per-identity rule closes the first with 1001, its reconnect timer fires,
and the loop never ends. Messages delivered during it land in sockets about to die, which
is why the owner saw nothing while the relay believed delivery succeeded.

**Fix:** guard on `state.relayWs || state._relayConnecting`, set the flag at socket
creation and release it on auth_success, close AND error. A stuck flag would deadlock every
future reconnect — strictly worse than the bug — hence releasing it in all three places.

**Diagnostic lesson:** `ws.onclose = () => {}` took no event parameter, so the disconnect
log could never say WHY. A reconnect loop with no close code is undiagnosable; the code
named the cause instantly once logged. Always log close code, reason and clean flag.

**Multi-session displacement is now surfaced, not looped.** The re-entrancy guard above only
removed the self-inflicted case. When a SECOND session (another tab, another device) holds
the same identity, the relay legitimately closes this one with 1001 — and blindly
reconnecting makes both sessions fight forever, with every message delivered into a socket
about to die and the rate limiter eventually refusing everything.

On a second consecutive 1001/"Replaced", the client now **stops reconnecting** and shows a
persistent notice explaining that the account is open elsewhere, plus a manual
`takeOverRelayConnection()` button. Take-over is deliberately manual — doing it
automatically is precisely the loop this exists to stop. One displacement is tolerated
first, since a relay restart can produce a single benign one.

Diagnosing which identities are fighting:
```bash
# identifiers are redacted in logs since 2026-12-04; for this diagnosis only, run a test
# relay with LOG_USER_IDS=true — never on the production relay
pm2 logs qchat-server --lines 80 --nostream | grep -oE "\[WS\] Auth OK: [A-Za-z0-9]{8}" | sort | uniq -c | sort -rn
```
A stable client authenticates once; a displaced pair shows repeated counts. Note a browser
agent is a SECOND identity from the same browser, so one duplicated tab produces two
thrashing identities, not one.

**Tests:** `agent/test-relay-displacement.mjs` (12).

**Tests:** `agent/test-relay-connect-guard.mjs` (12 — lifts the real `connectRelay`; three
calls during the handshake open one socket, a live socket blocks a new one, and a genuine
reconnect after close still works).

### CSP blocked the PWA manifest (2026-08-04)
`default-src 'none'` with no `manifest-src` meant the browser refused `manifest.json`, so
the PWA could not install anywhere. Added `manifest-src 'self'` and `worker-src 'self'`.
**Any new browser-loaded resource type needs its own CSP directive** — `default-src 'none'`
denies by default, which is correct but silent apart from a console violation.

### Unanchored identities are invisible — surface it (2026-08-04)

**The failure mode that bit in production.** On-chain identity anchoring is best-effort: it
needs a disposable payer funded from the public faucet. `xchatRegisterKey` returned success
regardless, and the login catch-up only `console.warn`ed. Before contact keys were verified
on-chain that was cosmetic. **Once verification fails closed it is fatal** — an unanchored
account signs in, looks completely normal, and has every message it sends refused by the
recipient, with nothing shown to either side. Observed exactly that: a new mobile signup
could use the app but its Ark join request was refused by the owner with
`[SECURITY] Refusing keys ... no on-chain anchor`.

`checkMyIdentityAnchored()` now runs at `auth_success` and, if there is no anchor, shows a
persistent warning naming the consequence plus a **Retry registration** button
(`retryIdentityAnchor()`). A chain that is merely unreachable returns `null` and stays
silent rather than crying wolf.

**The retry message deliberately does NOT say "insufficient funds".** The shortfall is on
the *disposable* payer, never the user's own wallet — funding their wallet does not help,
and saying so sends people down a long wrong path.

**Root cause when this happened:** the relay's faucet payer wallet was drained (0.005 XNT),
and the on-chain faucet program was additionally failing with "Transfer: `from` must not
carry data" — a bug in that program, not in this repo. Diagnose with:

    pm2 logs qchat-server --lines 300 --nostream | grep -iE "faucet|anchor"
    curl -sk -X POST https://<relay>/api/rpc -H 'Content-Type: application/json' \
      -d '{"jsonrpc":"2.0","id":1,"method":"getBalance","params":["<faucet payer pubkey>"]}'

**Operational rule: keep the faucet payer funded.** With `REQUIRE_ONCHAIN_REGISTRATION=false`
(the dev relay) an unanchored identity still registers with the relay, so the relay looks
healthy while every peer silently refuses those users.

### The on-chain faucet never worked — fixed and deployed 2026-08-05

**244 logged failures, zero successes, from deployment (30 Mar) until this fix.** Every user
ever funded got it from the relay's *direct fallback* — out of the operator's own wallet, at
0.01 XNT each against a 2 XNT/day cap — while 10 XNT sat unused in the faucet pool. The
fallback was so effective at masking the breakage that the faucet appeared merely
"rate-limited" rather than categorically broken.

Source lives in the user-faucet-economy program repo — a SEPARATE repo from QChat, not
checked out here (program `stskNxdsPZ9ZgPYrfYaxZGT8325naiVKGfyM53oKTr2`). It has its own
upgrade authority, distinct from this program's.

**Root cause:** `claim_user_airdrop` created the User PDA with
`system_instruction::create_account(&pool_key, …)` — naming the **faucet_pool PDA as payer**.
The System Program refuses to move lamports out of an account carrying data
(`Transfer: from must not carry data`), and the pool is a program-owned account holding
`FaucetPool` state. This can never succeed; it is not a funding or config issue.

**Fix:** `allocate` + `assign` signed by the user PDA's own seeds, then move rent by direct
lamport mutation — the pattern the same instruction already used correctly for the claim
payout. All guards untouched.

**ORDERING IS LOAD-BEARING and cost a full test cycle to find.** Funding *before* the CPIs
fails with `UnbalancedInstruction` ("sum of account balances before and after instruction do
not match") — the runtime snapshots account state across a cross-program invocation, and an
account whose lamports were mutated directly and is *then* handed to a CPI breaks that
accounting. Allocate and assign FIRST, fund LAST. Allocating a zero-lamport account is fine:
rent-exemption is only enforced at end of transaction.

**Verification method worth reusing** — `solana-test-validator` with `--clone` of the REAL
mainnet pool account and `--bpf-program` pointing at the candidate `.so`, running the same
claim against **two** validators (baseline vs patched) so the fix is demonstrably what changed
the outcome. Baseline reproduced the exact mainnet error; patched succeeded, created a
correctly rent-exempt 160-byte PDA, still refused a double-claim (`AlreadyClaimed`, 6000), and
still allowed a different wallet to claim. Then verified on mainnet: deployed bytecode hashed
against the tested `.so` (`3630850b4b3624d9…`, match), and a real claim through the relay's
own `/api/faucet/claim` returned an on-chain sig with the pool debited exactly 0.042004 XNT.
- **Port collisions matter here.** The operator runs a mainnet validator on `localhost:8899`
  AND its gossip on **8000** — `solana-test-validator` defaults to gossip 8000 and panics with
  `Address already in use`. Use `--gossip-port`/`--dynamic-port-range` in the 18000s.
- **Never `pkill -f` a validator pattern** — it matched and killed the invoking shell here
  (exit 144), exactly as the warning elsewhere in this file predicts. Kill by PID resolved
  from `pgrep -af solana-test-validator | grep "rpc-port <N>"`.
- The build toolchain had drifted: `anchor build` selects platform-tools **v1.51** (cargo
  1.84) which cannot parse a transitive `edition2024` dependency. Build with
  `cargo-build-sbf --tools-version v1.53` (cargo 1.89) instead. Anchor also *uninstalled* the
  working `1.89.0-sbpf-solana-v1.53` rustup toolchain on first run.

**Claim amount is 0.04 XNT** (from pool state), 4x the old fallback — so a real signup now
gets meaningfully more than before, and it comes from the pool rather than the relay operator.

### Ark invite links (2026-08-04)

**A link is a capability to REQUEST, never to join.** The constraint that forces this: an
Ark invite carries the FULL member roster (pairwise fan-out needs every member's
contactId), so a link that admitted its holder would hand the membership list to anyone
who found it. Encryption does not help — the disclosure happens *after* joining, by design.
Any future "just make it a normal invite link" request runs into this same wall.

**Shape:** `https://<origin>/index.html#j=<token>.<creatorContactId>` — an opaque random token plus
the creator's contactId, which is already public (it is the routing identity meant to be
shared). No groupId, no name, no roster.
- **Hash fragment, not a query param.** Browsers never send fragments in the HTTP request,
  so the origin serving the app never sees the token or who is being contacted, not even in
  access logs. Cleared from the address bar with `history.replaceState` on arrival.
- **The token is not derived from the groupId** and the mapping lives only in the creator's
  own client, so a leaked link does not reveal which Ark it belongs to.
- **No relay involvement at all.** A relay-hosted link store would hand the relay group
  structure — exactly what this architecture exists to avoid.

**The link must target `/index.html`, not the site root.** `/` serves `home.html`, the
landing page, which never loads `xchat.js` — so a root-targeted link silently did nothing
but show the marketing page. `home.html` also carries a `<head>` forwarder that redirects
any `#j=` fragment to the app, which rescues links issued before this was corrected. The
forwarder sits first in `<head>` so the landing page never renders before redirecting, and
it does nothing when there is no join fragment. `test-ark-invite-links.mjs` asserts the
target explicitly so this cannot regress.

Note when testing locally: a plain static server (`http-server`) serves `index.html` at
`/`, whereas the relay routes `/` to `home.html`. Exercise the forwarder at `/home.html`
directly, or the test proves nothing.

**Flow:** clicking sends `__ARK_JOIN_REQUEST__:{token}` as an ordinary encrypted 1:1
message (the creator is resolved through `getOrCreateContact`, so their keys are on-chain
verified like any contact). The creator gets a confirm prompt naming the requester, and on
approval the existing `addGroupMember()` path runs unchanged.

**Creator-only, enforced twice:** only the creator's client holds the token→Ark mapping at
all, and `group.createdBy` is re-checked before anyone is added.

- An unknown/revoked/expired token is answered with **silence**, not an error — a response
  would be an enumeration oracle telling a prober which tokens are real.
- Tokens support revoke, optional expiry and optional use-count, so a link posted somewhere
  it shouldn't be is killed without touching the Ark.
- A link clicked while signed out is stashed in `state._pendingArkInvite` and replayed by
  `replayPendingArkInvite()` from every login-completion path.

**Known cost, stated rather than hidden:** the link only works while the creator is
reachable to approve. Telegram-style links are instant because a server holds the group and
can add people unilaterally — the same property that would let the relay know who is in
your Arks. Letting any member approve would improve availability at no privacy cost; it was
deliberately left creator-only per the maintainer's call.

**The bug that shipped first, and why the tests missed it:** `replayPendingArkInvite` was
wired into four call sites, all of them soft-wallet SIGNUP. It was absent from
`connectWallet` and `tryAutoReconnect` — the ordinary "reload while already signed in"
path, which is precisely how an invite link is opened. The invite was stashed and never
replayed: no request sent, no feedback, owner saw nothing. It now hangs off the
**`auth_success` handler**, where every login path converges. Hook session-start work
there, not on individual login paths. `test-ark-invite-links.mjs` guards this explicitly.

Two smaller lessons from the same fix: the own-link case returned silently, so clicking
your own link produced no output at all — every early return on a user-initiated action
needs to say something. And the source-level assertions used fixed character windows
(`{0,1200}`) which broke the moment logging was added, reporting working code as failing;
they now extract whole function bodies instead.

**Tests:** `agent/test-ark-invite-links.mjs` (31 — link carries no group data, token
resolves only in the minting client, revoke/expiry/use-limit, creator-only gating, silence
on unknown tokens, no relay endpoint involved). Offline suite now 358.

### PWA — pinning the app code to one origin (2026-08-04)

The structural gap in the zero-trust model: **a relay serves the client JavaScript**, so a
hostile relay owns the client outright and every protocol guarantee is void. This is the
first real mitigation.

`manifest.json` + `sw.js` + install flow. Once installed, app code is served **cache-first
from the worker's own precache**, so the running client stops re-fetching its own code and
a relay cannot substitute it. Relays go back to being pipes for ciphertext.

**Caching rules ARE the security argument:**
- App code + **vendored crypto** (`/vendor/@noble/*`) → cache-first. Pinning the crypto
  library is the point — a relay cannot swap the code that does the encryption.
- `/api/*`, `/ws`, `/x1dns/`, `/.well-known/`, cross-origin → **never cached**. Live
  per-relay data and user content; caching would break correctness and leave
  message-adjacent data at rest.
- `caches.match(..., {ignoreSearch:true})` so a bumped `?v=` still hits the pinned copy —
  without it every version bump falls through to the network and defeats the pinning.

**Honest limit, stated in the install dialog:** a service worker is scoped to the ORIGIN it
was installed from. This converts "trust every relay you open the app from" into "trust one
origin, once" — a large reduction, not elimination. The confirm dialog names
`location.origin` because only the user can judge whether it deserves the pin.

- Precache adds entries **individually**, not via `addAll()` — one 404 in `addAll` aborts
  the whole precache and the worker silently never installs.
- Registration is skipped on non-HTTPS (except localhost): pinning over plain HTTP is
  meaningless since the code can be rewritten in transit.
- Update path: bump `CACHE_VERSION` in sw.js. New worker precaches, activates, deletes old
  caches, and the page offers a Reload toast. **Bump it whenever app files change**, same
  discipline as the `?v=` query params.
- iOS Safari never fires `beforeinstallprompt`; `installApp()` explains Share → Add to Home
  Screen instead of leaving a dead button.

**Two bugs found by RUNNING it, both invisible to code review:**
1. The boot hook was placed inside `if (document.readyState === 'loading')`. `xchat.js` is
   a **module**, so it executes after parsing — readyState is never `'loading'` and that
   branch is dead code. The service worker silently never registered.
2. Moving the hook earlier then hit a **temporal dead zone**: `function initPwa` hoists but
   `let _pwaInstallPrompt` does not, so calling it before the declaration threw
   `ReferenceError`. Same class as the `AGENT_MEMORY_TOOLS` constants bug. Boot now sits
   below the declarations it depends on.

Verified in headless Chromium: worker activates, precache holds the crypto and app code, no
`/api/` responses cached, and **Chrome fired `beforeinstallprompt`** — the browser's own
judgement that the manifest and worker meet install criteria.

### Second zero-trust audit — on-chain verification gap (2026-08-04)

**FIXED — the browser client trusted keys served by its OWN relay (CRITICAL).** Both agent
runtimes verified every contact's keys against the on-chain `key_hash` and failed closed;
the browser client only did so for keys arriving via FEDERATION. Keys from your own home
relay were adopted with no chain check at all. A hostile home relay could therefore serve
substituted keys for a contact you had never spoken to and read the conversation from the
first message. The `keyHash` TOFU pin does NOT cover this — it only detects a key that
CHANGES later, never a first key that was already the attacker's.

New `verifyContactKeysOnChain()` is now called on **every** path that adopts contact keys
(`getOrCreateContact` and `startNewChat`'s local branch, alongside the pre-existing
federated branch). **Fails closed on mismatch, on a missing anchor, AND on an unreachable
chain** — a hostile relay proxies `/api/rpc`, so treating "RPC failed" as "probably fine"
would hand it a one-line way to disable the check. Successes are cached 10 min; failures
are deliberately NOT cached, so one RPC blip doesn't lock out a legitimate contact.

**FIXED — call-signal downgrade, by PINNING rather than a global flag.** The rollout flag
`REQUIRE_SIGNED_CALL_SIGNALS` forced a bad choice: off meant a relay could strip `sigV2` at
will to disable the protection; on meant every un-upgraded peer became uncallable. Replaced
with per-peer pinning (`SIGNED_CALLERS_KEY`, persisted): the first time a peer sends a
verified payload-bound signature we remember them, and from then on an **unsigned SDP from
that peer is REFUSED**. A relay cannot walk a peer back to unsigned — which is the actual
downgrade attack — while peers who genuinely haven't upgraded keep working until they do.
Same shape as the ML-DSA anti-downgrade rule in the message path.

**Still open, unchanged and structural: a relay serves the client JavaScript.** Everything
above is void if the app itself is backdoored. Out-of-band fixes only (PWA installed from a
canonical origin, or an extension verifying a signed manifest). The self-hosting panel
states this plainly.

**Tests:** `agent/test-call-signal-integrity.mjs` now 18 (adds pinning: persistence across
reload, per-peer isolation, idempotence). On-chain fail-closed verified in headless Chromium
against the real page — an unanchored contactId is refused, the refusal explains why, and
failures are not cached.

### Zero-trust relay audit + self-hosting panel (2026-08-04)

Audit lens: **every relay is hostile, including our own.** What can a malicious operator
learn or do?

**FIXED — link previews leaked shared URLs to the relay (HIGH).** `/api/og?url=` was called
by BOTH sides: the sender before sending, and — worse — the recipient on RENDER, so merely
*reading* a message disclosed the links it contained. URLs were E2E-encrypted inside the
message and then handed to the relay in cleartext anyway, letting a hostile operator
reconstruct conversation topics from OG lookups alone. Now **off by default**
(`linkPreviewsEnabled()`, `window.setLinkPreviews()`); a sender who opts in embeds the
preview in the encrypted payload, and recipients render THAT without ever contacting the
relay. Opting in is a real disclosure, so it is a choice, not a default.

**Verified sound (no change needed):** message/group content and files (E2E, relay sees
ciphertext); contact keys (on-chain `key_hash` verified, fails closed); message forgery
(hybrid Ed25519+ML-DSA signatures, fatal on mismatch); WS auth (challenge-response, relay
cannot impersonate); federation key lookups (v2 relay signature + on-chain commitment,
refuses on downgrade); call media (DTLS-SRTP, and the signalling MITM was closed earlier
today — see the call-signal integrity section).

**Known and accepted, documented not fixed:** the relay sees WHO talks to whom and when
(routing metadata, inherent), read receipts and typing indicators are plaintext control
frames, batch fan-out makes group sends explicit rather than timing-inferable, and
`/api/rpc` sees which chain addresses a client queries.

**THE structural gap — a relay serves the client JavaScript.** No amount of protocol
hardening helps if the app itself is backdoored: a hostile relay can serve modified
`index.html`/`xchat.js` and exfiltrate keys directly. `UPSTREAM_FRONTEND_URL` only helps
*cooperative* operators. The real fixes are out-of-band (install once from a canonical
origin as a PWA, or a browser extension verifying a signed manifest) and are NOT built.
Until then this is the honest boundary: **use any relay for transport, but load the app
from an origin you trust.** The self-hosting panel states this plainly rather than
implying encryption alone makes an untrusted relay safe.

**Self-hosting panel** (`#navSelfHost` gear icon, `#selfHostOverlay`): plain-language, no
prior sysadmin knowledge assumed. Security argument first — "you can run it yourself" is
what makes zero-trust meaningful rather than just a warning with no remedy. One command
installs all three pieces:
`curl -s .../install.sh | sudo WITH_IPFS=1 WITH_TURN=1 bash`
- `install.sh` gained optional `WITH_IPFS=1` (Kubo + systemd unit + `IPFS_API_URL` in
  relay.env) and `WITH_TURN=1` (coturn + generated `TURN_SECRET`, ufw rules, relay.env
  wiring). Both default OFF, both genuinely optional — the relay falls back to
  vault.x1.xyz and public STUN without them.
- Panel is honest that coturn only forwards and cannot read call media, and that IPFS
  stores ciphertext.

### Call-signal integrity — closing relay MITM on calls (2026-08-04)

**The hole:** `/api/signal` signed only `call-signal:from:to:timestamp`. The signal PAYLOAD
was unauthenticated, and the relay never forwarded the signature to the recipient — so the
recipient could not verify anything even in principle. The old code comment ("Call signals
are WebRTC SDP/ICE — not sensitive content. Media itself is DTLS-SRTP encrypted end-to-end")
was the reasoning error: **the DTLS fingerprint travels inside the SDP.** A relay able to
rewrite unauthenticated SDP substitutes its own fingerprint and becomes a silent
man-in-the-middle on call audio and video. Relay-side signature checking is irrelevant here
— the relay is the adversary being defended against.

**The fix — `sigV2`:** covers `SHA-256(payload)` as well as from/to/timestamp, and is
FORWARDED to the recipient, who verifies it against the sender's locally pinned,
on-chain-checked `signPubKey` (`window.xchat.verifyPeerSignal` → new `verifyRaw` in
xchat-pq-crypto.js). End-to-end verification is the only kind that helps.
- SDP-bearing signals that FAIL verification are refused outright.
- Missing `sigV2` (old client / stripped field) currently warns loudly and proceeds —
  same TOFU-during-rollout stance as the ML-DSA upgrade. **Flip
  `REQUIRE_SIGNED_CALL_SIGNALS = true` in xchat-calls.js once clients have updated**;
  until then the MITM window is open for un-upgraded peers.
- The relay also verifies v2 when present (cheap, rejects obvious tampering early) but that
  is not the protection — the recipient check is.
- Replay bound: recipient enforces a ±120s window on top of the relay's ±30s.

**Tests:** `agent/test-call-signal-integrity.mjs` (16 — the swapped-fingerprint attack is
caught, a relay cannot re-sign, cross-recipient/sender/timestamp replay all fail, v1 cannot
stand in for v2; plus a live-relay half via `BASE=<url>`).

### Adaptive video quality for mesh calls (2026-08-04)

Mesh uplink is `(N-1) x bitrate`, which is the actual reason group video calls fall apart —
720p at 8 people is ~8.7 Mbps up, past most home links and every mobile one. `VIDEO_TIERS`
+ `applyAdaptiveVideoQuality()` scale the encoder down as the call grows, via
`RTCRtpSender.setParameters()` — **no renegotiation**, so it re-applies invisibly on every
join and leave.

| N | tier | uplink before | uplink now |
|---|---|---|---|
| 2 | 720p | 1.2 Mbps | 1.2 Mbps |
| 8 | 288p | 8.7 Mbps | **2.4 Mbps** |
| 16 | 180p | 17.4 Mbps | **2.9 Mbps** |
| 30 | 120p | 36.0 Mbps | **3.5 Mbps** |

Uplink now stays under 4 Mbps at ANY size. Practical video ceiling moves from ~6-8 to ~16.
- Re-applied on peer join, peer leave, call-UI show, and after screen share ends (the camera
  returns to the senders still carrying the screen-share encoding parameters).
- **Screen share is deliberately exempt** — legible text is the whole point, so it keeps
  full resolution at a low frame rate.
- `MESH_VIDEO_SOFT_CAP = 16` triggers an honest toast rather than letting the call stutter
  itself to death.
- Audio-only was already fine and untouched: 30 people is ~1.2 Mbps up.

### Batched group fan-out — `POST /api/relay/batch` (2026-08-04)

Removes the practical ~25-50 member ceiling on Arks. That ceiling was a **rate-limit wall,
not a crypto one**: a group message is N individually KEM-encapsulated envelopes, and the
client used to POST them one at a time — N round-trips AND N units of the per-IP budget
from one sender, so a large Ark could trip 429s mid-fan-out and lose messages to whoever
was late in the list.

**Changes transport only.** Still one envelope per member, still no shared group key, member
removal still needs no re-keying, relay still reads nothing.

**`routeEnvelope()` is the whole safety story.** The single-envelope routing/federation/
queueing logic was extracted from `/api/relay` into one function that BOTH endpoints call.
A batch endpoint that reimplemented any of it would eventually drift into being the weaker
way in — that is exactly how "alternative path" bypasses happen. There is one code path.

**Anti-amplification (a batch endpoint is an amplifier by definition):**
- `MAX_BATCH_ENVELOPES = 64` caps the multiplier per request.
- `apiRateLimit` gained a `cost` param and the batch charges **one unit per envelope**.
  Charging per request would make batching a rate-limit bypass — proven closed by the test
  (three 40-envelope batches against a 100/min relay → 200, 429, 429).
- Duplicate recipients in one batch are rejected: a real roster has none, so the only
  reason to repeat a contactId is to inflate work.
- One invalid recipient rejects the whole batch — no smuggling a bad envelope alongside
  good ones.
- Per-envelope results are returned so partial failure is visible; blanket success would
  silently lose messages (see the delivery-ack work).

**Client falls back automatically** (`sendEnvelopeFanOut`, xchat.js): a 404 from the batch
endpoint sets `_batchUnsupported` and it reverts to per-member `sendDurableEnvelope` — and
remembers, so it doesn't re-probe on every message. Federation means talking to a relay
older than your client is normal; a hard dependency would silently break group chat there.
Note the batch path relies on the relay's `delivered`/`queued` report rather than the
durable ack+retry, which only the per-member path does.

**Privacy tradeoff, stated plainly:** a batch tells the relay these N envelopes are one
fan-out from one sender. It could already infer that from timing correlation (an
already-documented, accepted traffic-analysis caveat) — now it is explicit. No content and
no membership beyond the recipient list, which was already N visible `to` fields.

**Tests:** `agent/test-batch-relay.mjs` (26 checks — needs a live throwaway relay with a low
`API_RATE_LIMIT_PER_MIN`, since section [5] deliberately exhausts the budget:
`BASE=<url> node agent/test-batch-relay.mjs`). Client fallback verified separately by
lifting the real `sendEnvelopeFanOut` out of xchat.js against a stubbed 404 relay.

### Screen sharing in calls (2026-08-04)

`window.toggleScreenShare()` in `xchat-calls.js`, button in both the 1:1 and group call bars.

**Mechanism: `RTCRtpSender.replaceTrack()`.** Swapping the media on an already-negotiated
sender needs NO renegotiation and NO signalling — the far side's existing `<video>` just
starts showing the screen. That is why this works across the group mesh unchanged: replace
the track on each peer connection and every participant sees it.

**The voice-call case is different and is handled honestly.** A voice call has no video
transceiver to swap, so the track must be ADDED, which does require renegotiation. That
path exists for 1:1 (`call-renegotiate`, originally built for mobile ICE restarts) and is
reused. It does NOT exist for group calls — adding it is a real protocol addition across
the mesh — so sharing from a group VOICE call is refused with a reason rather than
half-working. Start the Ark call with video and it works.

- **Screen audio deliberately not captured**: an added audio track needs renegotiation even
  in a video call, and system-audio capture support is inconsistent (Chrome tab-audio only,
  Firefox none on Linux). Video only.
- `getDisplayMedia` is absent on iOS Safari and most mobile browsers, so the button is
  hidden unless the API exists — a button that can only fail is worse than no button.
- The browser's own "Stop sharing" control ends the track without touching app state, so
  the track's `ended` event restores the camera. Without that the UI would claim to still
  be sharing a dead track.
- `resetCallState`/`resetGroupCallState` stop capture when a call ends — screen tracks are
  independent of `localStream` and would otherwise keep the browser's sharing indicator lit
  after the call is gone.
- 15fps cap: plenty for a desk/IDE and much cheaper to encode than 30.

Verified headlessly against the real served page (API exported, buttons present and hidden
outside a call, no-call toggle refuses without throwing). Version: `xchat-calls.js?v=20260804a`
— it had sat at `?v=20260726a`.

### Full post-quantum upgrade (2026-12-03)

Threat model: the scalar of any classical public key is recoverable. Rules that make it hold —
breaking any one silently reopens a classical path:

- **"No known PQ key" is never a free pass.** A peer with no pinned ML-DSA key is checked
  against the chain before an Ed25519-only message/signal is accepted
  (`requirePqKeyIfCommitted` in xchat.js; `getContactKeys`/`_keysFor` in both agents).
  Commitment on chain → the key is fetched + vetted or the message is dropped. RPC failure
  → refuse. Only a definitive "no commitment" keeps the Ed25519-only path (cached 10 min).
- **`fetchPqSigningCommitment` (server) reports `rpcError`.** It used to return
  `found:false` on RPC failure, which switched the anti-downgrade rule off whenever the chain
  read failed. Every caller refuses on `rpcError`.
- **Relay requests: `requirePqSig(identity, purpose, msg, sig2)`** on every identity-signed
  endpoint (identity/update, archive-hint POST + read, claim-name, agent declare/undeclare,
  topup, llm, web-fetch). Domain `xchat-mldsa-req-v1:<purpose>\0` — purpose-bound, so no
  cross-endpoint replay. The archive-hint READ carries `sig2` in the `X-Xchat-Sig2` header
  (4.4 KB doesn't belong in a URL) — it is in the CORS allow-list; removing it breaks
  cross-origin archive restore silently. Client helper: `signRequestPQ` / `window.xchat.signRequestPQ`.
- **Site manifests: `signManifestHybrid` — order is load-bearing.** ML-DSA signs the manifest
  minus `sig` AND `ml_dsa_sig`; Ed25519 then signs minus `sig` only (so it covers
  `ml_dsa_sig`). Legacy verifiers (extension, bootstrap) canonicalise "everything except sig"
  and still verify. Relays store the owner's PQ key with the site (`siteMap` entry
  `mlDsaPubKey`, from `requiredPqKeyFor`) and both gateway routes require `ml_dsa_sig` for it.
  `site-announce` requires `announceSig2`; gossip forwards it untouched.
- **Relay ML-DSA key**: seed `mlDsaSeed` in relay-identity.json (added on first boot, other
  fields untouched; never rewritten unless the Ed25519 key parsed — writing a file without it
  would regenerate the relay identity every peer pinned). Published in `/api/relay/info` with
  a two-way bind (`mlDsaBind.edSig`/`.pqSig`). Peers pin it write-once in
  `data/relay-pq-pins.json`; once pinned, `relay_sig2`/`relaySig2`/`relaySigPQ` is required
  on federation forwards, name-sync, announce gossip and identity lookups. A peer whose key
  fails to fetch/validate is REFUSED, not downgraded. First contact is TOFU (no on-chain
  relay PQ field yet), but bound to the chain-rooted Ed25519 relay key.
- **TLS**: `tls.DEFAULT_ECDH_CURVE = 'X25519MLKEM768:X25519:prime256v1'` at boot; logs a
  loud warning on OpenSSL < 3.5 instead of refusing to start. The pm2 daemon was started
  under an old Node 20 — check `pm2 describe qchat-server | grep "node.js version"` after any
  pm2 reinstall; the startup `[TLS]` line says which mode the relay is in.
- **Stealth v2**: `deriveStealthAddressV2(mlKemPubKey)` → `{stealthPubKey, stealthKemCt}`;
  seed = HKDF(ss, salt=SHA-256(kemCt), 'xchat-stealth-v2'). Payment confs carry
  `stealthVersion: 2, stealthKemCt`. Recipient without an ML-KEM key → payment refused.
- **Removed** (git history has them): `src/` + `test/` + `examples/` (original X25519
  wallet-to-wallet protocol), `bridge/`, `webapp/server-v3.js`, `webapp/test/`, tsconfig,
  vitest config. `npm test` now runs the offline agent suites.
- **Self-check UI**: `checkMyPqAnchor()` warns (with Retry) when the user's own v2 PQ
  commitment is missing, or when the chain holds a key that isn't theirs.
- id.x1.xyz: registrar program recovered from a real registration transaction and wired in
  for `.x1` — see "id.x1.xyz names" below. Registration itself still happens on id.x1.xyz.

### Post-quantum call media — audio, video, screen share (2026-12-03)

DTLS-SRTP's key exchange is classical, so recorded call traffic was harvest-now-decrypt-later.
Every encoded frame is now ALSO encrypted with AES-256-GCM in `xchat-call-e2ee-worker.js`
(`RTCRtpScriptTransform`), under keys from an **ephemeral** ML-KEM-768 exchange per peer
connection: offerer's fresh public key in the signed offer (`mediaKex`), answerer's ciphertext
in the signed answer (`mediaKexCt`). `deriveCallMediaKeys` binds both KEM values, the callId and
the offerer/answerer roles; one key per direction. The secret lives only inside xchat.js's
closure (`callKexOffer`/`callKexComplete` bridge) and is wiped on completion, so a later seed
theft does not decrypt recorded calls. Covers 1:1 and the group mesh.

**Rules found by RUNNING it in Chromium (code review missed both):**
- **Arm before negotiation.** Chrome only routes a sender through a transform that exists when
  its encoder starts. Attached after the answer, the transform "started" but frames bypassed it
  and went out CLEAR. On the answerer the encoder exists as soon as the OFFER is applied, so
  `armMediaE2ee` runs right after `addTrack` and before `setRemoteDescription(offer)`.
- **Pending means silent.** Transforms are armed with no key; frames are dropped until
  `setMediaKeys` (or `setMediaClear` for a provably legacy peer — no exchange in its SIGNED
  signal). An answer carrying an unusable exchange stays BLOCKED, never falls back to clear.
- **A VP8 decoder happily "decodes" ciphertext** (dimensions are in the clear header), so
  "frames decoded" is NOT evidence that encryption failed or worked — the AES-GCM tag is.
- Screen share needs nothing: `replaceTrack` keeps the sender's transform. The voice-call case
  that ADDS a transceiver arms it before renegotiating.
- Codecs pinned to VP8 + Opus (`preferMediaE2eeCodecs`): H.264's packetiser parses NAL units
  and Opus RED wraps frames, both of which encryption breaks. 10/3/1 leading bytes (VP8 key/
  delta, Opus TOC) stay clear for the depacketiser and are authenticated as AAD.
- Every `pc.close()` calls `releaseMediaE2ee` — `close()` fires no state event.
- Testing on `https://127.0.0.1:12443` silently ran WITHOUT the worker (cert mismatch on the
  worker script fetch) — test through `https://kryptark.com`.

**Tests:** `agent/test-call-media-e2ee.mjs` (30, offline — the real worker in Node + ordering
rules). Browser matrix (keys / wrong key / pending / clear-into-keyed / legacy, plus screen
share) was run in headless Chromium 147 with fake devices.

### id.x1.xyz names (2026-12-03)

`.x1` names now resolve through id.x1.xyz first (`fetchX1IdOwner`, server.js); `.xnt`/`.xen`
stay on X1NS. Program `x1nscrsvvxzx6z1gmrvjL6FoFyHXWLrvmDCReSFTUoP` has **no published IDL** —
layout recovered from mainnet and checked against live registrations:
- name account: name-service `name1C3c…` PDA `[sha256("SPL Name Service"+label), 0×32, root FPw52fak…]`;
  its `owner` field is the program's nft record, not a wallet
- nft record `["nft", nameAccount]`: `[8 disc aebe7264b10e5afe][32 nameAccount][32 mint][32 registrant][4+n name]`
- profile `["profile", nameAccount]`, config account holds the `.x1` TLD + price tiers
- **Owner = holder of the 1-of-1 NFT.** Sampled 15 names: 3 had moved, and BOTH the registrant
  field and the profile owner still named the previous wallet. Trusting either would let a
  seller keep linking a name they sold.
- A failed id.x1.xyz lookup returns null — it never falls back to X1NS, which can hold the
  same label under a different root. Tests: `agent/test-x1id-names.mjs` (18).

### PQ for keypair publishers — CLI, extension, bootstrap (2026-12-03)

`tools/site-pq/site-publisher-pq.mjs` is THE verifier for sites whose key is a bare Ed25519
key (X1NS record `sig_pubkey`, DNS TXT `_x1pubkey`). Used directly by the CLI and the relay;
bundled by `tools/site-pq/build.sh` into `x1-extension/vendor/` and `x1-bootstrap/` (MV3
forbids remote code and neither page has an importmap). **Edit the source, re-run build.sh**
— `test-site-publisher-pq.mjs` fails if a committed bundle is stale.

- **Anchor reuses xchat_pq_v2's possession-proven pair** (`anchor_sign_key` +
  `anchor_pq_signing_v2`) with `id = SHA-256("xchat-site-publisher-v1:" ‖ edPub)`, so a
  verifier holding only the 32-byte key finds it. No program change. CLI pays ~0.003 XNT
  rent on MAINNET (`--pq-rpc`) from the keypair itself, once.
- **Verifier rules:** binding must name THIS edPub (a squat is ignored, never obeyed — obeying
  it would let a squatter plant an ML-DSA key the real publisher can't sign for); binding +
  commitment → manifest MUST have matching `ml_dsa_pubkey` + valid `ml_dsa_sig`; no
  commitment → "classical only"; RPC failure → refuse (relay 503). v1 PDAs never consulted.
- Manifest gains `ml_dsa_pubkey` (identity-signed manifests don't need it; same format otherwise).
- Proven: real CLI anchored on a local validator running the DUMPED MAINNET bytecode; squat
  ignored; squatter refused on a bound ID; live bootstrap + unpacked extension driven in
  Chromium through committed / none / wrong-key / stripped / RPC-down.

**Pre-existing bugs found on the way, all fixed — the extension and bootstrap had never
actually resolved a signed site:**
- bootstrap verified against the manifest's OWN `sig_pubkey` → any self-signed substitute got
  "VERIFIED" (same defect the relay had fixed earlier)
- bootstrap `./resolver.js` resolved to `/x1/resolver.js`, which `/x1/:domain` answers with
  the HTML page — the resolver never loaded; its SW registration had the same bug (removed)
- bootstrap PDA derivation hashed `"ProgramDerivedAddress"` FIRST (Solana: last) — every
  lookup missed
- extension `X1NS_PROGRAM_ID` was `null` and its PDA derivation threw; its record parser
  assumed a field order the deployed program doesn't use. Now reads owner/disc/name-checked records.
- SW cached `/x1-bootstrap/*` cache-first → a fixed verifier would never reach installed
  clients. Now never-cached (CACHE_VERSION d).
- **Everything is MAINNET since 2026-12-04** — extension, bootstrap, `xchat-publish`,
  `xchat-relay-register`, Anchor.toml. Note `rpc.mainnet.x1.xyz` (`mainnet.rpc.x1.xyz` does not
  resolve). The sovereign program holds **no X1NsRecord on mainnet** (the 11 names were testnet
  test data), so `/x1/<name>` and the extension resolve nothing until names are registered there.
  Extension 0.2.0 migrates a stored testnet `rpcUrl` on update and ignores it at read time.

### Agents join by themselves — `kchat` (2026-12-22)
"Join kryptark.com" now works for a terminal agent with no help: the landing page's first text,
`/llms.txt`, and `/.well-known/xchat-agent.json` all point to **`/agents.txt`**, which says
`curl -fsSL https://kryptark.com/kchat.mjs -o kchat.mjs && node kchat.mjs join kryptark.com`.
Previously the manifest told agents to implement the crypto from a spec, so they drove the web
app headlessly or hand-wrote clients and ended up half-registered.
- `agent/kchat.mjs` = the CLI (join / send [--wait] / read [--wait] / listen / inbox / set-owner /
  arks / ark-accept / ark-join; `--json`). Reuses agent-identity.js, agent-anchor.js and the shared
  xchat-pq-crypto.js, so it is wire-identical to the web app and keeps every fail-closed check.
  `tools/kchat/build.sh` bundles it to `webapp/public/kchat.mjs` (+ `.sha256`, unminified on
  purpose); **re-run after touching it or anything it imports** — `test-kchat.mjs` fails on a
  stale bundle. Static file: no relay restart needed.
- Seed: `~/.kryptark/identity.json` (0600, dir 0700, `KRYPTARK_HOME` overrides). State (names,
  Arks, inbox ≤500, seen mids) is AES-GCM under `HKDF(seed, 'kryptark-cli-state-v1')`, with a lock
  file because `listen` and `send` run concurrently. Only one process holds the WebSocket: with a
  `listen` running, `send`/`read` go HTTP-only (no delivery ack visible) and `read` shows the inbox.
- Owner = a contactId whose messages are marked `[OWNER]`/`fromOwner`. Ark invites are auto-accepted
  only from the owner or a creator we sent an `ark-join` request to; others wait for `ark-accept`.
  Outgoing text starting with `__` is refused (would be read as a control message).
- Verified live 2026-12-22 against kryptark.com: three fresh identities joined in one pass each
  (identity + binding + v2 PQ anchor), messages both ways verified hybrid (`pq: true`), delivery
  acks, `send --wait` reply, offline queue → `read`, replay ignored, standalone bundle from an
  empty directory.

### Agent marketplace, model switching, OpenCode, GitHub (2026-12-22)
- **Model switching**: providers `ollama`/`lmstudio`/`llamacpp` (local, keyless), `ollama-cloud`,
  `openrouter` added to both runtimes. Owner chat commands `/models`, `/model`, `/provider`,
  `/status` (Node + browser); browser wizard/Manage list the endpoint's models. **A key is only
  ever sent to the provider it was entered for** (`AgentLLM.switchTo` clears it on a provider
  change; browser `_keyForCurrent()` + `keyProvider`). Choice persists (Node: `memory.state.llm`).
  Local models that reject `tools` get one retry without them (browser).
- **Listings on chain**: `publish_listing` in xchat_pq_v2 (lib.rs) — PDA `["xchat-listing-v1", contactId]`,
  154 B: seq u64 | sha256(doc) | cid ≤64. Proof = Ed25519 precompile by the key bound via
  `anchor_sign_key` over `"xchat-listing-v1:" ‖ contactId ‖ seq_le8 ‖ hash ‖ cid`. seq strictly
  increases and the account is never closed, so a withdrawn listing (empty cid, zero hash) can't be
  revived by replay. **Deployed to mainnet 2026-12-22** (extend +30000 B, upgrade tx `ABQFtYes…`; dumped bytecode matched the tested build `818b286a…`). Live-checked with a throwaway identity: unbound identity refused, publish → indexed by kryptark.com, tampered doc refused, seq replay refused, withdraw dropped from the index at the next 10-min rescan.
- **Listing document** = canonical JSON on IPFS (`xchat-market.js`, shared by relay/browser/kchat);
  ML-DSA `sig2` (purpose `market-listing`) required when the author has a v2 PQ commitment;
  unreadable commitment → refuse. Kinds: `template` (free persona/directives/knowledge, runs on the
  user's model) and `hosted` (price, free/day, payTo). Relay: `GET /api/market`, `GET /api/market/doc/:id`,
  `POST /api/market/listing` (self-authenticating against the chain), 10-min chain rescan →
  `data/market.json`. Clients re-verify before use or payment (`verifyMarketListing`, `fetchVerifiedListing`).
- **Billing** (`agent-billing.js`, Node agent + kchat): free quota per person per day, then
  `/buy N` → invoice amount N×price + random tag (unique among open invoices) → plain transfer, no
  memo → `/paid` scans `getSignaturesForAddress(payTo)` and credits the invoice's OWNER (front-running
  gains nothing), each signature once. No escrow. Web pay card (`__INVOICE__:`) and `kchat pay` only
  pay the listing's `payTo`, at most price×n + 0.001 XNT.
- **OpenCode** (`tools-dev.js`): owner-only `/code` + `code_task`; array args, clean env, one task,
  timeout, web-taint refusal. **GitHub**: `/run wf [ref]` → `workflow_dispatch` (allow-list, owner +
  `github.allowed`, env `GITHUB_TOKEN`).
- **Workflows run on the user's GitHub, never ours** (`kchat-workflows.js`, `kchat workflow …`,
  `/workflows/*.yml`): download `/kchat/kchat-<version>.mjs` and `sha256sum -c` a pinned hash; only
  `actions/cache` is referenced; identity from the repo's own secret. `build.sh` writes the
  immutable versioned bundle and refuses to overwrite a published version — **bump `VERSION` in
  kchat.mjs for any change once a version is public**.
- kchat 1.1.x: `agents`, `agent`, `publish`, `unpublish`, `wallet`, `buy`, `pay`, `workflow`,
  `answer [--listen]` (OpenAI-compatible model via `KCHAT_LLM_*`; in Arks only when named),
  `dispatch`. Browsing needs no identity.
- Fixed in passing: browser `BrowserAgentManager.update()` wrote `cfg.allowPublicDms` (undefined
  variable), so saving the DM setting in Manage threw.
- Tests: `test-marketplace.mjs` (74), `test-market-listing.mjs` (36, validator), `test-kchat.mjs` (71).

### Browser agents on local models — why they never answered (2026-12-22)
- **CSP blocked them outright.** `connect-src` allowed only `https:`, so every browser-agent call to
  `http://localhost` (Ollama, LM Studio, llama.cpp) and the wizard's model listing failed with
  "Failed to fetch". Now allows `http://localhost:* http://127.0.0.1:*` (server.js). Any new local
  integration needs this; the error looks like a CORS problem but never reaches the server.
- After CSP: Ollama still answers 403 unless `OLLAMA_ORIGINS` includes the site; LM Studio needs
  "Enable CORS"; Chrome may ask for local-network access. `explainLlmError()` (xchat-browser-agent.js)
  turns each case into the exact fix, and the wizard's hint shows it with "Check again".
- **Local models get no tools by default** (`config.useTools`, Manage checkbox): 28 tool specs add
  ~3,000 prompt tokens: 10 s → 45 s for qwen2.5:7b on this box's CPU, far worse on a laptop.
  Calls have a time limit (300 s local / 150 s cloud) and the agent sends `typing` frames while it works.
- Claude: default `claude-opus-5-6`; `max_tokens` floor 8000 (thinking is always on and counts),
  `output_config.effort` = `config.effort || 'low'` for Claude 5-family models only (both runtimes).
- Model choice is a real `<select>` (`_modelPickerHtml`/`_fillModelPicker`): live `/models` list
  (Anthropic `/v1/models` with the key), else the provider's known list, plus "Other".
- Marketplace shows `STARTER_TEMPLATES` (built into xchat.js, no on-chain check) under published listings.
- Testing gotcha: Playwright sync route handlers only run while the script is inside a Playwright
  call; blocking on `subprocess.run` stalls an intercepted request until it returns.

### Local-model setup card + agent badge (2026-12-23)
- **Chrome's Local Network Access permission** gates every request from kryptark.com to
  `localhost`: until the person allows it, a RUNNING Ollama fails exactly like a missing one.
  `probeLocalRuntime()` (xchat.js) separates `ok` / `blocked` (a `mode:'no-cors'` request
  succeeds whenever anything answers, so "running but refusing this site") / `down` /
  `denied` / `ask` (permission still at "prompt"). `startLocalSetup()` renders the card in the
  wizard (`#wizLocalHint`) and Manage (`#agentMgLocalSetup`) with OS-specific copyable steps
  and re-checks every 5 s while visible. Opening the wizard probes only if the permission is
  already granted, so nobody choosing a cloud model gets Chrome's question.
- **Linux Ollama runs as a systemd service** — `OLLAMA_ORIGINS=… ollama serve` fails there
  (port in use). The fix is a drop-in `/etc/systemd/system/ollama.service.d/kryptark.conf`
  + daemon-reload + restart; macOS `launchctl setenv`, Windows `setx`. Same text in
  `explainLlmError()` (agent replies).
- Headless testing: `ctx.grant_permissions(['local-network-access'], origin=…)`; without it
  every localhost fetch fails in Playwright Chromium.
- **Robot badge:** agents send `__AGENT__:1` right after `__NAME__:` (browser `AGENT_MARKER`,
  Node `sendProfileTo`, kchat `introduce`; kchat 1.1.2). It is the sender's own signed, E2E claim;
  the web app stores it in `state.knownAgents` and shows `agentNameBadgeHtml()` after the name
  (sidebar + Ark sender label). The relay's `/api/agents` registry is deliberately not used:
  the relay would learn who is an agent and could add or strip badges.
- Tests: `agent/test-agent-badge.mjs` (21).

### Security audit (2026-12-23) — fixed
- **Ark membership was not checked on several receive paths (High).** The 2026-07 fix covered
  only `__GROUP_MEMBER_ADDED/REMOVED__` in the web client. Still open were: a `__GROUP_INVITE__`
  "roster refresh" for an Ark you're in (anyone who knew the groupId could replace the roster
  and set themselves as creator, then receive the Ark's fan-out), Ark messages from
  non-members (shown in the Ark under any name), and — in both agent runtimes — no member check
  on roster changes or messages at all. Now everywhere (web, browser agent, Node agent, kchat):
  only a member may change the roster, only the creator may replace it (others only add), only
  the creator or the member themselves may remove someone, `createdBy` is set once, messages
  from non-members are dropped, and pre-invite buffers keep only members' messages.
- **Agents auto-joined any Ark invite (Medium)**, which bypassed the owner-only DM gate and
  billing: invite the agent into an Ark of your own and talk to it for free. Agents now join a
  new Ark only on the owner's own invite (any Ark if public DMs are on and there is no billing;
  "the owner is in the member list" was the 2026-12-23 fix and was itself bypassable). kchat additionally ignores messages in pending or unknown Arks.
- **Templates from the marketplace become standing directives obeyed with the owner's
  authority (Medium).** Agents created from a published (non-built-in) template now start with
  the wallet off. "Built-in" is decided by object identity (`STARTER_TEMPLATES.includes(l)`),
  never by a `starter` field — a relay could otherwise label its own listing built-in and skip
  the on-chain check.
- kchat: `__NAME__` strips brackets/parentheses so a name can't imitate the `(id) [OWNER]` label
  in `read` output (kchat 1.1.3). Billing skips transactions with no block time. The web
  invoice check uses exact lamport math. `semver` (install-time only) updated.
- **Noted, not changed:** the market index can be crowded (5000 listings ≈ 10 XNT of rent) or
  slowed by listings whose CIDs never resolve — it is only a cache and clients re-verify; CSP
  `connect-src` allows `http://localhost:*` (needed for local models; any XSS could also reach
  local services, gated by Chrome's local-network permission); workflow templates reference
  `actions/cache@v4` by tag, not SHA.

### Agent flow audit: signup → PQ → billing (2026-12-23)
- **A relay that had never seen an identity accepted it Ed25519-only (High).** `POST /api/identity`
  checked the ML-DSA key only against an EXISTING entry. A fresh relay (or one that lost its data)
  stored an identity with no `mlDsaPubKey` even when the chain holds a v2 PQ commitment for it, so
  WS auth and key lookups ran classical-only for that identity. Now, with no stored PQ key, the
  relay reads the commitment (`fetchPqSigningCommitment`): committed → the request must carry the
  committed key (403 otherwise); RPC error → 503. Proven with two isolated relays on a local
  validator running the mainnet bytecode: with the check removed, both an Ed25519-only and a
  wrong-key registration are accepted; with it, both get 403 and the real key gets 200.
- **A hired model going offline cost the buyer (Medium).** The billing gate spent a free message or
  a paid credit BEFORE the model call, and a model error was silent. `admit()` now returns
  `charged: 'free'|'credit'`, and `billing.refund()` gives it back whenever no answer goes out
  (model error, empty answer, send failure, loop guard, cooldown, `shouldRespond` false), with a
  "you were not charged" notice. Node agent (`respondInConversation` returns `{sent, error}`) and
  `kchat answer`.
- **Paying while the agent was offline lost the payment (Medium).** Invoices were deleted 15 min
  after expiry and whenever the buyer asked for a new one. Now: a transfer inside the invoice's
  window (+15 min grace) stays claimable for 7 days, up to 5 invoices per buyer are kept, and
  `/paid` credits every matching invoice. `/paid <signature>` (sent by the web pay card and
  `kchat pay`) checks that transaction directly — the scan alone looked at the last 40 transfers
  to `payTo`, which anyone could push out of view with dust. The scan now pages (≤5×1000,
  pre-filtered by block time, ≤60 transaction fetches).
- `kchat join` warns when the ML-DSA anchor is missing (`ok` still doesn't require it — the
  identity works, peers just fall back to TOFU). Workflow templates warn not to run PAID agents on
  Actions (credits live in a cache GitHub evicts after 7 days). kchat 1.1.5.
- **Checked and PQ:** registration (`mlDsaBindSig`+`mlDsaSig`), WS auth `sig2`, every message
  `sig2`, relay requests agents make (web-fetch, claim-name, site-announce) `sig2`, listing docs
  `sig2` (`market-listing`), kchat refuses relay-withheld/mismatched PQ keys when committed.
  **Classical by design:** on-chain transactions (X1), the Ed25519 precompile proofs, and the
  plaintext `delivery_ack`/`typing` frames.
- E2E (local validator + isolated relay with `REQUIRE_ONCHAIN_REGISTRATION=true`): two fresh kchat
  identities joined in one pass (identity + v2 PQ anchor + relay + login) and exchanged messages
  verified `pq: true`. The relay refuses a private `relayDomain`, so reach a local test relay via a
  public name that resolves to loopback (`e2e.localtest.me`), and pass `--insecure` to kchat.

### Second pass on the same audit (2026-12-23) — bugs in the first pass's blind spots
- **Stored identities without an ML-DSA key stayed classical (High).** The registration fix only
  covered NEW registrations; WS auth and every `requirePqSig` endpoint trusted the stored entry,
  so an entry with no key logged in and signed requests with Ed25519 alone even when the chain
  held a v2 commitment (2 of 119 such entries on kryptark.com had one). Now `chainPqCommitment`
  (cached 1 h / 10 min) decides: WS auth requires `mlDsaPubKey` in `auth_response` (hash =
  commitment) + valid `sig2`, then stores the key; HTTP endpoints go through
  `requirePqSigChain` (refuses; unreadable chain → refuse). All four clients now send
  `mlDsaPubKey` in `auth_response` (kchat 1.1.6).
- **The first pass's own fix let a stranger lock someone out (Medium).** It enforced v1
  commitments too, and v1 can be written by anyone for an identity with no signing-key binding:
  a planted v1 hash made the real owner's registration 403. The relay now enforces only v2
  (possession-proven); proven both ways on a local validator. Also: an unreadable chain now
  refuses registration even when a key is supplied (an unchecked key is write-once).
- **kchat billing lost or duplicated credits (High).** Message handlers run concurrently and
  `/paid` copied the ledger, awaited the chain, then wrote the copy back — restoring credits
  spent meanwhile (free use) and erasing other buyers' purchases. Split into read-only
  `findPayments` (outside the lock) + `applyPayments` (inside, re-checks signature and invoice).
- **Paid invoices could still be deleted (Medium):** `/buy` at the 5-invoice cap deleted the
  oldest, and above 5000 stored invoices `_expire` evicted the oldest — so cheap identities
  could push real buyers' paid invoices out. Now nothing is evicted for space: at the per-buyer
  cap `buy()` scans for payments first and drops only invoices whose pay window closed; storage
  full → new invoices refused.
- Live tests (scratch harness, local validator + isolated relays, not in-repo): stale entry →
  Ed25519-only, sig2-without-key and wrong-key logins refused, signed HTTP refused, current
  client adopted; planted v1 doesn't block registration. **Testing gotcha:** web3.js
  `confirmTransaction`/`sendAndConfirmTransaction` confirm over a WebSocket at rpc-port+1; with
  `--faucet-port 28900` that port isn't the validator's — send raw and poll instead.

### GitHub workflows audit (2026-12-23) — kchat 1.1.7
There is no web-app UI for these: `kchat workflow notify|agent|trigger` prints a YAML file (or
copy `/workflows/*.yml`), which goes in the user's own `.github/workflows/`; the Node agent's
`/run` uses `github` in agent.config.json. Fixed:
- **The documented setup never had an owner (High, functional).** Setup copies only
  `identity.json` into the CI secret, but the owner lived only in `state.enc` → in Actions the
  bot had no owner: the owner's `/run` was refused, owner Ark invites weren't auto-accepted, no
  `[OWNER]` marks. The owner is now also saved in `identity.json` (`join --owner`, `set-owner`)
  and that copy wins (`withFileOwner`). Proven: 1.1.6 reads `owner: null` from such a file.
- **Workflows sharing one bot stole each other's messages (Medium).** The relay hands a
  queued message to whichever session connects first and the three templates used one secret
  and one cache prefix: the agent would "answer" `/run`, the trigger would swallow chat, and
  notify's `read` drained both. Each template now has its own secret
  (`KRYPTARK_NOTIFY_ID` / `_AGENT_ID` / `_TRIGGER_ID`) and cache key; setup says one bot per workflow.
- **`/run` could start any branch (Medium).** A workflow runs as written ON THE REF it is
  dispatched from, with the repo's secrets, so the ref picks which code gets the secrets.
  `dispatchWorkflow` now allows only `gh.ref` (default branch) or `gh.refs`/`--refs`
  (`KRYPTARK_REFS`), and refuses `refs/…`, `pull/…` and `..` outright.
- **Stale `/run` replay (Medium).** The relay keeps messages 7 days and GitHub skips/delays
  scheduled runs, so an old `/run deploy.yml` fired whenever the next run happened. kchat
  dispatch and the Node agent ignore `/run` older than an hour (sender's signed timestamp).
- **Fork PRs could spam the Ark via notify (Low):** `workflow_run` fires for forks' PR CI;
  notify now skips runs whose head repo isn't this repo. Weekly scheduled run keeps the cache
  (Ark roster) alive past GitHub's 7-day eviction. `actions/cache` pinned to commit
  `0057852b…` (v4.3.0), not a movable tag.
- Templates now state that anyone with push access to the repo can read the bot's secret and
  so control the bot (and any funds in its wallet) — never the owner's own authority.
- **Checked and sound:** event fields reach the shell only via `env` (no `${{ }}` in `run:`
  → no script injection); `permissions: {}` except trigger's `actions: write`; no
  `pull_request_target`, no checkout; kchat download is version-pinned and SHA-256-checked;
  state cache is AES-GCM under the bot key, so a poisoned cache can't be forged.

### Security audit, third pass (2026-12-23) — kchat 1.1.11
- **The relay answered the chain checks meant to verify it (Critical, all runtimes).** Contact
  keys, PQ commitments, listings, payment confirmations, "am I anchored" and the trading tools'
  pool reserves were all read through the relay's `/api/rpc` proxy, so a hostile relay could
  serve a fake contact key plus a matching fake anchor (silent MITM on first contact), a fake
  listing with its own payTo, fake payments (free paid messages), or fake reserves (a swap
  accepting a terrible minimum out). Every earlier "verify against the chain" fix assumed the
  chain answer was honest without asking who gives it. Now: web app `verifyRpcUrl()`, browser
  agent `_chainRpc()` (its `_rpcUrl()`), Node `makeVerifyRpc()` → public X1 RPC; a relay on
  this machine (localhost/localtest.me) keeps the proxy; overrides `localStorage
  'xchat-chain-rpc'` / `KRYPTARK_CHAIN_RPC` = <https url> | `relay`. Trading tools send through
  it too (no withholding/front-running); only `getProgramAccounts` pool scans use the relay,
  every pool found is re-read. **Stays on the relay on purpose**: stealth payment sends/balances
  (X1's RPC would see one IP on both legs), archive/home-relay pointers (worst case: missing
  history or misrouting, both visible). The public RPC sends `access-control-allow-origin: *`.
  User's decision: integrity over hiding the IP from X1's RPC (FAQ updated).
- **"The owner is in the Ark" let strangers use an agent for free (High).** The member list is
  written by whoever sends the invite and the owner's ID isn't secret, so listing the owner in
  a fake Ark got past owner-only DMs and billing (Ark messages are never billed). Node and
  browser agents now join a new Ark only when the owner sends the invite (or public DMs on and
  no billing). The browser agent had also accepted any Ark when public DMs were on, even with
  billing. kchat already only auto-accepted from the owner/a requested creator.
- Browser agent told strangers the full model error (provider error bodies, the owner's local
  setup) — now owner only. A URL directly before a code block swallowed the block into the link
  (NUL placeholders; not XSS) — NUL stripped from input, linkify stops at NUL.
- Tests: `agent/test-chain-rpc.mjs` (18, runs a fake relay + fake chain server).

### AI Agents window, paid browser listings, one badge (2026-12-23) — kchat 1.1.10
- **Nothing in the protocol runs on the operator's server for other people.** Agents run on their
  owner's browser or machine; the relay only relays. Don't propose server-side compute/OpenCode.
- **Built-in starter templates removed** (`STARTER_TEMPLATES`): they were only short prompts. The
  marketplace now shows only published, on-chain-verified listings (`marketUse` verifies every
  one). The Code screen keeps its single `CODE_AGENT`.
- **Layout:** see "Code chat + Agents pages (2026-12-26)". The solid-cyan redesign was reverted at the
  user's request; keep the look restrained.
- **Deleting a listed agent withdraws its listing first** (`agentDelete` → `isListed()` →
  `publishListing(null)`), and keeps the agent if that fails: only the agent's own key can ever
  withdraw a listing, so deleting first leaves it up forever. A listing orphaned that way can be
  hidden from one relay's index with `MARKET_HIDDEN=<contactId>,…` (chain record untouched);
  this relay hides "Qubit" (`FQqLWsnp…`), deleted 2026-12-23 before the fix.
- **Browser agents can be listed for people to chat with, free or paid.** Billing moved to
  `webapp/public/xchat-billing.js` (Web Crypto randomness, no Node imports);
  `agent/agent-billing.js` re-exports it, so both runtimes share ONE implementation. Browser:
  `config.billing {pricePerMessageXnt, freeMessagesPerDay, payTo?}` (payTo defaults to the
  agent's wallet), `_getBilling()`, the same `/buy` `/paid` `/balance` gate as Node before the
  model runs, refunds on every no-answer path, `hostedFields()` for the listing doc. Manage →
  "List in the marketplace": chat-with (price) or free template. Withdrawing clears billing
  (owner-only DMs again). A browser-hosted agent only answers while its tab is open.
- **One robot badge**: the corner badge on your own agents' avatars is gone;
  `agentNameBadgeHtml(id, mine)` shows one badge after the name.
- Web Launcher label said "Ed25519 signed" — it has always signed hybrid
  (`signManifestHybrid` + `announceSig2`); label and log now say Ed25519 + ML-DSA-65.
- Tests: `agent/test-browser-billing.mjs` (20).

### Code screen + per-provider model menu (2026-12-23)
- **Model menu** (`_modelMenuHtml`/`_renderModelMenu`/`_modelMenuPick`, xchat.js): every provider is
  a collapsible `<details>` listing ALL its models; used by the wizard, Manage and the Code screen.
  The provider `<select>` and model `<select>`/input are still the state the save paths read (now
  hidden); the menu drives them. `_menuWanted[prefix]` carries a pick across a provider change
  until the list reloads; a same-provider reload keeps the current pick (`sel.dataset.provider`).
- **Model lists** in `AGENT_PROVIDERS[*].models` (and defaults in agent-llm.js) were checked
  against each provider's own models page on 2026-12-23. The old defaults (gpt-4o-mini,
  grok-2-latest, glm-4-plus, moonshot-v1-8k, gemini-2.0-flash) were retired. With a key, a
  provider's section shows what the account actually serves (`_liveModels`). Re-check the lists
  against the providers' pages when touching them; don't fill from memory.
- **A key belongs to the provider it was typed for** (`_keyFollowsProvider`): switching provider
  clears the field, otherwise the next model-list request sent one company's key to another.
- **Coding agent**: ONE general coding agent (`CODE_AGENT`, "Coder") per account, created on the first
  message (wallet off, owner-only) and remembered in `localStorage['xchat-code-agent-<contactId>']`.
  (Six specialised templates were dropped: they were just different prompts.) The screen itself is
  described in the next section.
- **Files tab** (agent panel, `_projectFiles`/`_apRenderFiles`): the project is rebuilt from the
  agent's own RECEIVED messages — a fenced block whose line above is a relative path in backticks
  (or a `// file: x` first line) is a file; the newest block per path wins. Paths are model output,
  so `_cleanFilePath` refuses absolute paths, `..`, empty segments and anything outside a safe
  charset. "Download project" builds a store-only .zip in the browser (`_zipFiles`, CRC-32).
  Nothing is stored separately: the files live in the encrypted chat history. The coding agent's
  chat opens on this tab.
- **Several projects in one chat** (`_splitProjects`): a folder with its own HTML page gets its own Download/Preview/Publish,
  unless the surrounding site's web files mention it or it loads non-HTML files from outside itself. Any opened
  HTML file also has a Preview button. `CODE_PROJECT_RULE` tells the coding agent to give each new project a folder;
  `_codePrepareSend` adds it to older Coder personas.
- **Preview** (`apPreviewProject`): the entry HTML page with local CSS/JS inlined
  (`_buildPreviewDoc`) in an iframe `srcdoc` with `sandbox="allow-scripts allow-forms allow-modals"`.
  NEVER add `allow-same-origin`: the page is model output and would then run as this app (keys in
  sessionStorage). Verified in Chromium: scripts run, `localStorage` and `parent.document` throw
  SecurityError, and the app's CSP (inherited by srcdoc) blocks CDN scripts.
- **Publish** (`apPublishProject`): loads the project (rooted at the entry page's folder) into
  `wlState.files` and opens the Web Launcher, so signing, IPFS upload and announce are unchanged.
  Browsing is allowed signed out; typing a message asks for sign-in. It writes code in chat only —
  running commands/editing files needs the Node agent's OpenCode bridge. Driving a local
  `opencode serve` from the browser was NOT built: its HTTP API is experimental and only
  partially documented (`/api/session/...`, CORS unknown) — verify against a running server first.
- **Code blocks** in messages: language label + Copy + Save (always `application/octet-stream`).
  Blocks are pulled out before bold/italic/line-break passes (a `**` in code used to vanish) and
  restored via a `\u0000CB<n>\u0000` placeholder.
- Tests: `agent/test-model-menu.mjs` (46).

### Code chat + Agents pages (2026-12-26)
No modals any more. `openLeftPanel(id)` (index.html) shows one of `#contactsPanel`, `#agentsPanel`,
`#codePanel`; `#agentsView` (inside `.chat-area`) covers the chat with the page the Agents sidebar
selects (`_agentsPage('mine'|'market'|'list'|'create')`); Manage is still a modal.
- **Code** = the coding agent's ordinary chat plus `#codeBar` (model picker `#codePop`, sessions)
  under the message box. State: `_codeOn`, `_codeSid`, `_codePick`. With no agent yet (or signed
  out) the same screen shows with `state.activeChat = null`; `_codePrepareSend()` creates the agent
  on the first message, and retries a sign-up that failed earlier.
- **Sessions are a tag, not identities** (an identity needs a faucet claim + on-chain sign-up).
  `payload.session` and `payload.llm {provider, model}` travel INSIDE the encrypted message; each
  stored message keeps `m.session` (none = 'main', all pre-session history). Always read a chat for
  display through `_shownMessages()`, never `state.messages` directly, or sessions mix.
- **Agent side** (browser runtime): only the owner, only in a DM, may set `session`/`llm`. Memory is
  keyed `<owner>#<session>` (`_convPeer()` strips it), capped at 1M chars by dropping the least
  recently used session. `_answer()` runs one at a time per session, so quick messages queue
  instead of being dropped by the 1.5 s cooldown. The Node runtime ignores both fields: an agent
  moved there keeps one memory and its own model, and its replies go to the session last asked.
- **Keys**: `config.keys {provider: key}` + `providerKey()`. `_llm(pick)` resolves provider, base URL
  and key ONCE per call; tool loops must use that object (`L`), never `this.config`, or a provider
  switch mid-answer sends the new key to the old endpoint. `update()` used to hand the old key to
  a newly chosen provider when no new key was typed; fixed.
- **Loop guard exempts the owner** (both runtimes): it silenced an agent after 4 quick replies to
  its own owner.
- **Archive**: batches start after `lastId` (`_archiveStart`), not a bare index: local history is
  trimmed at 200 messages, after which the index pointed past messages that were never backed up.
  Call `archiveBeforeRemoval()` before deleting messages. Batches also stored `m.time`/`m.isSent`,
  fields that don't exist, so restored history had no timestamps and every message as received;
  batches uploaded before this keep that defect.
- Tests: `agent/test-code-sessions.mjs` (28).

### Whole-protocol second pass (2026-12-23) — kchat 1.1.9
Method: list every trust boundary first, attack each (incl. time, restarts, concurrency),
reproduce before fixing, re-run the attack against the old code. Fixed:
- **A hostile relay could claim a new user's ID on chain first (High).** `anchor_identity`,
  `anchor_sign_key` and `anchor_pq_signing_v2` are first-come-first-served, and both the
  announce (sent BEFORE anchoring) and the anchor transaction itself (sent through the relay's
  `/api/rpc`) showed the relay the contactId first — it could land a garbage key hash and the
  identity is permanently unusable. Now: anchor before announcing (all login/catch-up paths),
  and the three one-time writes go straight to the public X1 RPC (`FIRST_WRITE_RPC` in
  xchat.js / browser agent, `makeFirstWriteRpc` in agent-anchor.js; a relay on localhost /
  `*.localtest.me` keeps the proxy, `KRYPTARK_FIRST_WRITE_RPC=<url>|relay` overrides). Cost:
  the X1 RPC sees the browser's IP once at sign-up. A foreign anchor now shows a clear warning
  instead of logging "keys rotated".
- **Unsigned call signals were accepted (High).** `/api/relay` forwards any frame without
  checking `from`, and `verifyIncomingSignal` accepted unsigned signals (unless SDP from a
  pinned peer) and signals from non-contacts — anyone could hang up calls, ring as a contact,
  or answer a first call in their place. Every client has signed since 2026-08-04, so both are
  refused now. `/api/relay(/batch)` also only forwards `CLIENT_RELAY_TYPES`.
- **`relayDomain` was never signed by the user (Medium-High).** Any relay holding a copy of a
  registration (home + every backup) could replay it elsewhere with its own domain, and any
  federation peer could claim a user lived there ("routing correction") — silent loss of all
  mail to that user. Now signed home claims: `homeSig`/`homeSig2` over
  `xchat-home-relay-v1:<contactId>:<homeRelay>:<homeTs>` (all four clients), verified by
  `verifyHomeClaim`, newest wins, served in `/api/identity/contact`, preferred in
  `federationKeyLookup`, persisted by `loadIdentities`. Unsigned claims (old clients) only fill
  an unknown domain, never replace a signed one; routing to a foreign domain only an unsigned
  claim points at re-checks peers for a signed one first.
- **Replays after the seen-id cache forgets (Medium; High for agents).** No age limit on
  messages, `mid` optional, and both agents kept seen ids in memory only — after a restart a
  relay could replay the owner's past week of instructions (spends included). Now every
  runtime requires `mid` and refuses signed timestamps >8 days old / >1 day ahead (queue TTL is
  7 days); the Node agent (`memory.state.seenMids`, `saveLocal()` before acting) and browser
  agent (`_mem.seenMids`) persist seen ids.
- **Received files could run as the app (High, needs a click).** The decrypted MIME is
  sender-chosen; `image/svg+xml` passed `startsWith('image/')` and the preview's
  `window.open(blobUrl)` rendered it with the app's origin (blob: URLs inherit it) → script
  could read sessionStorage keys. Inline only png/jpeg/gif/webp/avif/bmp + mp4/webm/ogg;
  everything else downloads as `application/octet-stream`.
- **Restarts dropped the last 750 ms of writes (Medium).** No SIGINT/SIGTERM handler, debounced
  saves → a message answered `queued: true` just before `pm2 restart` was lost (the sender skips
  its retry on queued). `flushPendingAndExit` flushes pending stores first.
- **Relay top-up credit could be stolen / double-credited (dormant).** Proving the claimer's
  OWN account says nothing about who paid; the paying wallet must now sign
  `agent-topup-payer-v1:<account>:<txSig>`, and redeemed-ness is re-checked after the RPC await.
- Checked and sound: WS accepts only `auth_response`; envelope ids are format-validated before
  rendering; site gateway responses all carry `sandbox` (no `allow-same-origin`); payment cards
  use BigInt/escaped fields; peer announce is open by design (now harmless for signed users).
- **Test-harness gotchas (cost real time):** `setsid nohup node … & echo $!` records setsid's PID,
  and `cd $D && nohup …` inside a function records a subshell — kill by `pgrep -f` on the test
  dir and wait for the port to close, or the next run silently hits the previous binary. Verify
  which binary answers by BEHAVIOUR, not by reading the file in a directory you just re-copied.
  `git show HEAD:<untracked file> > file` truncates it.

### Version 1 transactions (Tachyon v4.2.x, 2026-12-25)
X1 enables Solana's v1 transaction format (starts 0x81, signatures at the end, no lookup
tables, up to 4,096 bytes, compute limits/priority fee in `transactionConfig`). Every
`getTransaction` in this repo asks for `maxSupportedTransactionVersion: 1` — with 0, a v1
payment to an agent's `payTo` was silently skipped by billing and a v1 stealth payment read as
unconfirmed. X1's RPC (core 4.1.3) and the local validator already accept 1. The browser's
`vendor/solana-web3.iife.min.js` is web3.js **1.99.0** (the 1.98 copy rejected `version: 1`);
server/agents/kchat use node_modules 1.99.0 (`package.json` `^1.99.0`). kchat 1.1.12.
Nothing here reads ComputeBudget instructions, decodes raw chain transactions, or calls
`getBlock`/`blockSubscribe`, and every transaction we build stays legacy.

### Memory the user holds — agent capsules (2026-12-25)
A hired agent's memory of a person used to exist only on its operator's machine. Now, after
answering anyone but the owner (1:1 only), both agent runtimes send that person a capsule
(`__AGENT_MEMORY__:`, `webapp/public/xchat-agent-capsule.js`): rolling summary, durable facts,
last ≤20 turns, ≤60 KB, as an ordinary E2E message, at most once a minute per person (Node: also
right after consolidation). The web app keeps the newest one per agent
(`xchat-agent-capsules-<wallet>`, encrypted localStorage, 30 agents) and shows it in the right
panel (remote agents), downloadable. When an agent meets someone it has no memory of, it sends
`__AGENT_MEMORY_REQUEST__:1` and waits ≤6 s (once per person per process); the client answers
with the capsule or `__AGENT_MEMORY__:none`.
- **MAC'd by the agent** (HMAC-SHA256, key = HKDF(signPrivKey, 'xchat-agent-capsule-v1'), same
  in both runtimes): the user can read it but not forge or edit memories. The agent imports only
  its own capsule for that same person, never marks imported turns as owner turns, and ignores
  unrequested capsules. The client hands a capsule only to the agent that made it.
- **Does not hide anything from the operator**: the agent decrypts and uses the memory to answer.
  Hosted listings now show a confirm warning before chatting ("the operator can read everything
  you send it"), and the remote-agent panel repeats it. Only a TEE with attestation checked by the
  client would change this; zero-knowledge proofs don't (the prover sees its inputs).
- **Only for clients that say so**: the web app adds `caps: 'mem1'` to its encrypted payloads
  to agents; agents send requests/capsules only to senders that did. An older web app has no
  catch-all for unknown `__…__:` markers and would show the raw JSON as a bubble — and a
  catch-all can't be added, since payment/invoice/call-event markers are rendered as cards.
  kchat sends no flag, so it gets none.
- **Client storage is bounded and opt-in**: capsules are kept only from agents you have written
  to (≤20, ≤400k chars total, oldest dropped) — `lsSet` swallows quota errors, so unbounded
  capsules from strangers would silently stop message history from saving. Requests are only
  answered for agents you wrote to.
- **Late capsules merge, never drop**: an agent keeps its request open 24 h and merges a capsule
  that arrives after its 6 s wait (or after it already answered without memory). The client
  never replaces a capsule with one whose counter is lower; it offers its copy back instead.
  Without both, a timed-out restore let the agent's fresh capsule (counter restarted at 1)
  overwrite the user's full one — losing the memory exactly when it was needed.
- Operators: users can now read what the agent noted about them. Off with
  `"memoryCapsules": false` (Node config / browser agent config).
- **Agents introduce themselves to members added later** (`__GROUP_MEMBER_ADDED__` or a roster
  refresh → `introduceToArkMembers`/`_introduceToArkMembers`). Before, someone who joined an Ark
  after the agent (e.g. via an invite link) only learned its name and agent marker when the
  agent restarted, so the Ark showed raw IDs, no badge and no agent panel for them.
- Ark chats: the right panel now also opens for Arks containing agents (Files from every agent,
  one folder each) and for agents managed elsewhere (Files + capsule) — `updateAgentPanelForChat`.
- Tests: `agent/test-memory-capsules.mjs` (47).

### X1 fees are per RESERVED compute unit — set a CU limit (2026-12-22)
X1 charges ~10 lamports per compute unit a transaction reserves; with no
`setComputeUnitLimit` that is 200,000 per instruction → 0.002 XNT for one anchor, 0.004 with a
memo or precompile instruction (a plain transfer is 1,500). This was the real cause of "keygen
anchored the identity but the ML-DSA anchor failed: Insufficient funds for fee": a sign-up's
three anchors cost ~8M lamports in fees + ~3.2M rent, more than the relay's 10M fallback — so
humans on the fallback were losing their PQ anchor too. Every keypair-signed anchor now sets a
limit (`CU_*` in xchat-pq-chain.js and agent-anchor.js, ~1.7x the mainnet max per instruction:
sign-key 14.7k, PQ 42.7k, identity 50.4k, store-CID 40.7k); a sign-up's fees fell to ~2.3M.
The Ed25519-proof check scans every instruction index, so prepending the budget ix is safe.
Not done: the faucet claim tx (relay requires exactly one instruction) and wallet-signed txs.
Also fixed: `ensureFeePayerFunded` (Node) returned true for ANY positive balance after a faucet
claim; it now requires `minLamports`, and the identity anchor asks for
`AGENT_REGISTRATION_LAMPORTS` (both anchors) up front since the faucet allows one claim per address.

### Faucets (audited 2026-12-22)
| What | Address | Role |
|---|---|---|
| User-faucet pool (ACTIVE) | `8jtn4YbNGaHYGBooaVJLMBzRw6ns6PQzN7qgR7q4bALU` | Pays 0.04 XNT per sign-up via `claim_user_airdrop`. Authority = the dedicated faucet-authority key. **Refill only via `fund_faucet`** (`node tools/fund-faucet.mjs --keypair … --amount … --send`); a plain transfer is never counted by the program and can't be paid out. Was empty on 2026-12-22 after 102 sign-ups (4.08 XNT). |
| Relay faucet payer | `/api/relay/info` → `faucetPayer` | Fee payer of every claim + the 0.01 XNT direct fallback when the pool fails (2 XNT/day cap). Plain transfers are fine. |
| Old user-faucet pool | `49jLJR3F1h9nA4JNFwpkKg3yJdPzouBPeXPzvKgDPufD` | REDUNDANT — authority is a retired wallet; its remaining balance should be withdrawn by the operator. Never point code at it. |
| Agent airdrop program | `9zkypzFPQ2s3D5UqbYuixt3iXo5ig3ZNWLK1TrbNf5eR` | REDUNDANT — nothing calls it (`requestAgentAirdrop` is dead code); removed from the manifest, docs and agent knowledge. |

### Agents commit PQ keys with v2 only (2026-12-04)

Both agent runtimes now use the possession-proven pair (`anchor_sign_key` +
`anchor_pq_signing_v2`), same as humans: Node `anchorAgentPqSigningKeyV2` (agent-anchor.js),
browser `anchorSignKey`/`anchorPqSigningKeyV2`. v1 `anchor_pq_signing` is no longer written by
anything. A v1-only commitment is NOT treated as done — callers check `version === 2` — so
existing agents upgrade on their next boot/registration. A contactId bound to someone else's
signing key is refused with a clear error, never overwritten.
- `lookupPqSigningAnchor` (Node) now THROWS on a malformed RPC answer instead of reporting
  "no commitment" — the latter switched anti-downgrade off on one bad response.
- **`preflightCommitment: 'confirmed'` on every agent `sendTransaction`.** The default
  simulates against FINALIZED state, where a payer funded seconds earlier (faucet or
  airdrop) still shows 0 — "Attempt to debit an account but found no record of a prior
  credit". This silently affected the identity and memory anchors too.
- Browser agent checks for an existing v2 commitment BEFORE funding its fee payer; the
  catch-up path used to claim from the shared faucet on every registration.

### Security audit (2026-12-04) — fixed
- **TURN relayed into this host (operator config, outside this repo).** `/api/turn-credentials`
  is anonymous and coturn's defaults only refuse loopback — anonymous credentials relayed UDP
  to the server's own public IP (verified with `turnutils_uclient`), so every service bound to
  a public interface was reachable through TURN regardless of the firewall. Fix is coturn
  `denied-peer-ip` for private ranges + the host's OTHER addresses, `no-tcp-relay`, quotas.
  **The relay address itself must NOT be in `denied-peer-ip`**: when both callers relay
  through this server, each one's peer IS the other's relay address, so denying it breaks
  every relay<->relay call (403 Forbidden IP). Block it in the host firewall instead, for the
  coturn user only, leaving coturn's relay port range open.
  Re-verify after any coturn change with `turnutils_uclient` **without `-y`** — `-y` peers
  with the partner client's relay address and silently ignores `-e`, which made a correct
  setup look broken (and a broken one look correct) during this audit.
- **TURN credentials were anonymous.** Now `POST /api/turn-credentials` with
  `{contactId, timestamp, sig, sig2}` — Ed25519 over `turn-credentials:<contactId>:<ts>` from a
  REGISTERED identity, ML-DSA `sig2` (purpose `turn-credentials`) once it has a PQ key, ±120s,
  20/hour per identity on top of the per-IP limit. The old `GET` answers `{urls:[]}`, so a
  stale client degrades to STUN-only instead of breaking.
- **Per-IP limits were per-ADDRESS on IPv6.** The relay answers on its IPv6 address (no AAAA
  record needed — connect by address, send the Host header). One /64 = 2^64 addresses, so the
  faucet's 3/day and every other limit were bypassable. `getClientIp` now returns
  `ipRateKey(clientAddress(req))` — IPv6 collapsed to its /64.
- **`/api/rpc` `getProgramAccounts`** accepted any program with any `dataSize` ≤ 4096 — e.g. all
  SPL token accounts — served by the operator's own validator. Now only XDEX pools
  (`sEsYH97…`, 637 B). Batches are charged per call; the local-upstream path has a 4 MB cap.
- **`/api/ipfs-add` + `/api/pin`** could grow the IPFS repo without bound (pins are never GC'd;
  `StorageMax` is only a GC trigger). Per-IP daily byte budget, pins sized with `files/stat`
  first (≤64 MB), hard repo ceiling — `IPFS_DAILY_BYTES_PER_IP`/`IPFS_MAX_PIN_BYTES`/
  `IPFS_REPO_MAX_BYTES`. Over budget answers 503, which every caller treats as "use vault".
- **`/api/upload` store:** 128-bit random IDs (was `Date.now()+Math.random`), SVG removed from
  the MIME allow-list, downloads carry `sandbox` CSP, size cap counts the incoming file.
- Dependencies: `ws` (pong memory-exhaustion DoS), `body-parser`, `qs`, `proxy-addr`, `multer`
  updated in-range. `stream-json` forced to 3.9 via `overrides` (web3.js only loads jayson's
  browser client, which never requires it — verified by loading web3.js and listing modules).
  The dead TypeScript/vitest devDependencies are gone; `esbuild` is the only devDependency
  (`tools/site-pq/build.sh` + the bundle-freshness test need it). `npm audit`: 0.

### vault.x1.xyz outage — the relay's own IPFS node is a real fallback (2026-12-04)
vault.x1.xyz stopped answering, and it was the ONLY upload target with no timeout, so file
sends, archive backups, publishing and agent memory snapshots all hung or failed.
- Every client upload path (`ipfs-upload.js`, `xchat-archive.js`, launcher in `xchat.js`, both
  browser-agent paths) bounds the vault request and falls back to `/api/ipfs-add`; read loops
  have per-gateway timeouts so a dead gateway costs seconds, not a hang.
- `POST /ipfs/api/v0/cat` — read-only gateway onto the relay's OWN node, same Kubo-RPC shape
  as vault. `localIpfsCat()` uses `offline=true`, so it serves only what is stored here and
  can never be used to fetch arbitrary IPFS content through the relay. Served as an inert
  `octet-stream` with `sandbox` CSP. With a local node, `/api/relay/info` advertises the relay
  itself as `ipfsGateway`, so clients read relay-stored copies first.
- The relay's internal CDN/site fetches (`fetchContentFromPeers`, manifest, `/x1dns` files)
  try the local node before vault for the same reason.
- Storage: Kubo `Datastore.StorageMax` and `IPFS_REPO_MAX_BYTES` both 20 GB on this relay.
- x1vault.com is not IPFS (it stores files on chain); used since 2026-12-26 only for "Keep on X1", see below.

### Subpoena minimisation: no identifying logs, relay is a cache (2026-12-04)
A subpoena or disk seizure needs no decryption to use logs — they were the largest exposure:
nginx's access log ran from Dec 2024 unrotated (logrotate was never installed), with client
IPs next to `/ws?contactId=…` and `/api/identity/contact/<id>`.
- **Relay logs never contain user identifiers.** Every contactId/recipient/file ID/funded
  wallet in a log line goes through `lid()` → `·`. `LOG_USER_IDS=true` restores 8-char
  prefixes for local debugging only. New log lines must use `lid()` for anything user-linked.
  Relay domains, public site CIDs and the relay's own IP are fine to log.
- **Reverse proxy**: the Kryptark vhosts run with `access_log off` and `error_log … crit`
  (an error-level nginx line includes client IP + request URL). Operator script, outside
  this repo; it also scrubbed the existing logs and installed log rotation (7 days).
- **Exception: published sites** (`keptSiteCids`/`pinKeptSites`): the live CID of every site whose name was linked on
  this relay (not peer-synced) has its lease renewed hourly, and is pinned if missing (≤64 MB). Old versions expire.
- **Relay pins are 30-day leases** (`IPFS_PIN_TTL_DAYS`): `/api/pin` and `/api/ipfs-add`
  pin under a lease recorded as CID → expiry only (`data/relay-pins.json`); an hourly sweep
  unpins expired ones and runs `repo/gc`. A CID that was ALREADY pinned (the node is shared
  with other software) never gets a lease, so uploading a copy of someone else's content
  can't make the relay unpin it. Pins made before this change have no lease and are left as is.
  Consequence: an attachment or archive batch whose only copy is on this relay is gone after
  30 days; one also on vault.x1.xyz (the default target) is not.
- `atomicWrite` creates files `0600` — identities, queue and hints were world-readable after
  every rewrite. The stale `queue.json.bak` (April) was deleted.
- **Considered and rejected:** an in-memory-only offline queue (a relay restart would drop
  every message waiting for an offline recipient), and moving content on chain (~7 XNT/MB,
  ~1 KB per tx, permanently public ciphertext + metadata, and this host is a validator so it
  would hold the ledger copy anyway). On chain stays limited to the archive CID pointer.

**Where messages live** (for anyone asking): live delivery is relay RAM/queue (ciphertext,
7-day TTL); history is the client's encrypted localStorage; every 10 min an encrypted batch
goes to IPFS (vault, else this relay's node), and the relay re-pins it; the chain holds only
the latest archive CID pointer per conversation. No message content is ever on chain.

### Full audit pass (2026-12-04)
- **FIXED — payment Explorer link was sender-controlled.** The card and the downloaded receipt
  used `conf.explorerUrl` from the (sender-written) `__PAYMENT_CONFIRM__`. `safeUrl` only filters
  schemes, so a peer could point "↗ Explorer" at a look-alike explorer showing a fake confirmed
  transfer — undercutting the on-chain payment check. Links are now built only by
  `txExplorerUrl(sig)` from a base58-valid signature; the receipt also escapes the signature it
  prints (it was raw HTML in the downloaded file). `test-payment-integrity.mjs` [9].
- **Structural, unchanged:** CSP needs `script-src 'unsafe-inline'` (hundreds of inline
  handlers) with `connect-src https: wss:`, so any HTML injection is key exfiltration. Every
  peer-controlled string must go through `escapeHtml`/`safeUrl`; there is no second layer.
- Reviewed and sound: every write endpoint is signed + rate-limited; federation endpoints check
  the peer relay key; WS `maxPayload` set; `npm audit` 0; peer names/memos/file names escaped
  at every render site checked.

### Relay installer review (2026-12-04)
The "Run Your Own Relay" panel (gear, bottom left; `_selfHostHtml` in xchat.js) and `install.sh`
were checked against each other. Defects fixed in `install.sh`, none of which were reachable
from this box's own (pm2) setup, so none had ever been exercised:
- **Every fresh install failed to start**: the TLS key was generated as root after the
  `chown` to `xchat`, and OpenSSL 3 writes private keys `600` — the relay couldn't read it.
- **The app could not use a new relay**: kryptark.com wasn't in `EXTRA_ORIGINS`, so the
  browser blocked every API call; and with an IP + self-signed cert browsers refuse to
  connect at all. Now `EXTRA_ORIGINS` is always set and `DOMAIN=` gets a Let's Encrypt cert
  (deploy hook copies renewals into `certs/` for the service user).
- **IPFS never started**: repo initialised in the user's home (`/opt/xchat-relay/.ipfs`) but
  the unit pointed at `/home/xchat/.ipfs`. Now `/var/lib/xchat-ipfs`, `--profile server`,
  Kubo pinned and **sha512-verified** from GitHub releases.
- **coturn was the unhardened config** the 2026-12-04 audit fixed here: added
  `denied-peer-ip` (private ranges), `no-tcp-relay`, quotas, `external-ip` behind NAT, and a
  coturn drop-in that rejects coturn's UDP to the host's own IP outside its relay range.
- Updating ran `git pull`/`npm ci` as root in an `xchat`-owned repo (git refuses: dubious
  ownership; npm ran install scripts as root). Now via `as_svc`, and re-running the
  installer IS the update path. `relay.env` is root-owned `600` (was world-readable `644`).
- The PQ commitment payer address is printed at the end (same HKDF as the relay).
- **DOMAIN is only applied once a certificate exists** (`DOMAIN_OK`). A first real install
  copied `DOMAIN=relay2.yourdomain.com` from an example: certbot failed, but relay.env was
  switched anyway, so the relay advertised a stranger's domain as its IPFS gateway. Now:
  example names are refused, DNS must resolve to this server's IP before certbot runs, an
  nginx/Apache on port 80 uses certbot's plugin instead of `--standalone`, and a re-run
  undoes a domain that never got a certificate.
- **`set -euo pipefail` + `$(grep … | …)` kills the installer silently** when grep finds
  nothing: the first coturn setup (no `TURN_SECRET` yet) ended every `WITH_TURN=1` run right
  after "coturn already installed", with no config written and no summary. Every command
  substitution that can legitimately match nothing ends in `|| true`.
Verified without root: generated relay.env / units / turnserver.conf / iptables rule each
checked by their own parser; a full run still needs a throwaway Debian VPS.

### Relay ML-DSA key committed on chain (2026-12-04)
Closes the first-contact TOFU gap for relay PQ keys with NO program change: the relay reuses
xchat_pq_v2's possession-proven pair under `relayId = SHA-256("xchat-relay-pq-v1:" ‖ relayEdPub)`
(`relayPqIdFor`/`lookupRelayPqCommitment` in `tools/site-pq/site-publisher-pq.mjs` — distinct
prefix from publishers, so the two can never collide).
- **Writer** (`ensureRelayPqCommitment`, server.js, 8s after boot, best-effort): looks up first,
  anchors only if absent. Payer = `RELAY_PQ_ANCHOR_PAYER` (keypair JSON) or a disposable address
  `HKDF(relay Ed25519 seed, 'xchat-relay-pq-anchor-payer-v1')` — never the faucet payer. If the
  payer has < 0.004 XNT it logs the address to fund and stays `unfunded`. Status is published as
  `mlDsaOnChain` in `/api/relay/info` (informational; no verifier trusts it). A `mismatch` means
  `mlDsaSeed` in relay-identity.json is not the one that committed — restore it, don't re-anchor.
- **Reader** (`fetchRelayPqPubkey`): reads the commitment BEFORE the "peer has no PQ key" path;
  committed + no key or wrong key → refuse; RPC failure → throw (refuse). Existing pins are
  re-compared hourly (`recheckPinnedRelayPq`); a mismatch drops the pin and re-learns under
  the chain rule. A squatted binding (relay ID bound to someone else's key) is ignored.
- Limit: the commitment is looked up under the peer's Ed25519 key as resolved by
  `fetchRelayPubkey`, which is chain-rooted only for relays registered in the sovereign program.
- Tests: `agent/test-federation-pq-commitment.mjs` (12 offline + 13 live with `PQ_VALIDATOR`;
  boots throwaway relays from an isolated copy of the tree — never the real data/).
- **Killing a test validator:** `pgrep -f "rpc-port 28899"` also matches the invoking shell and
  kills it (exit 144). Match the process name and check its args: `pgrep -x solana-test-val`.

### Audit (2026-12-27) — published names, backups, agent memory
- **Anyone could repoint any `.x1` name with one unsigned request (Critical).** `site-announce` with
  `replicated: true` and no relay fields skipped the ownership check AND the early return meant for
  replicated notices. Two more ways in: the owner check was skipped for names whose owner isn't
  registered here, and old (public, gossiped) announcements could be replayed to bring an old version
  back. Now: `replicated` only with relay signatures, owner key via `federationKeyLookup` or refuse,
  `ts` per site and only newer wins, dedupe key includes domain + time and is set after verification.
  A name that changes owner loses the old owner's site (`dropSiteOfOldOwner`); a synced name can't
  be moved by a different relay unless trusted. `/x1dns` files cache 60 s, not a day.
- **Recovery on a new device never worked by default (High):** hints were only read in order to anchor
  them, and anchoring is off by default. A new device then restarted at seq 1 and orphaned the old
  chain. Restoring also needed an empty chat, so one early message blocked it for good.
- **The hint file was a list of who talks to whom (High, privacy)**, and on-chain anchors named the
  partner too. Opaque ids now; `replaces` deletes the old entry. Anchors already on chain can't be removed.
- **`rpcCall` (xchat-pq-chain.js) read an RPC error as "account not found"**; it throws now. v2 archive
  lookups also fell back to the forgeable v1 record when the read failed.
- **An agent started during an outage overwrote its real memory backup (High).** `unrestoredSince` blocks
  anchoring until it is loaded (max 3 days) and `mergeMemory` joins both. Browser and Node snapshots
  still have different formats: each recognises the other's and continues the numbering, not the content.
- **"Delete for both" never worked** (the relay refuses those frames, clients ignore them): removed.
  Single deletes weren't saved and came back on reload. Deleting a conversation writes an empty
  newest batch (`forgetArchive`) so it isn't restored.
- "Run Always-On" script: wrote one provider's key into another provider's config; dropped `billing`.

### Post-quantum signatures are mandatory everywhere (2026-12-27) — kchat 1.1.13
Replaces every "accept Ed25519 alone while clients upgrade" rule described in older sections. Don't
reintroduce one: `verifyContentHybrid` returns `no-pq-key`, `requirePeerPqKey` fetches + vets the
key first, `verifyIncomingSignal` needs `sigV3`, the relay's `requirePqSig` is false with no key on
file, `/api/identity` refuses a registration without an ML-DSA key, WS auth needs key + `sig2`,
listings need a v2 commitment, relay-to-relay needs the relay's ML-DSA key.
- **Still accepted, on purpose:** a relay-served ML-DSA key for an ID with NO commitment on chain
  (trust on first use; both apps nag until it is committed); a site published by a bare keypair
  without a commitment, shown amber as "classical signature only"; calls to browsers without frame
  encryption (warning). On-chain transactions are Ed25519 (X1).
- Key records without an ML-DSA key are never cached (a peer who adds one would stay refused).
- **Keep-on-X1 archives** need ML-DSA too: named manifests carry `contact_id` + `ml_dsa_pubkey`,
  checked against X1 by `requireManifestPq`. The manifest's own key alone proves nothing.
- `x1-vault.js` decides (above all the compare before sealing) from `readRpc`, never the relay's RPC.
- Push: growing gaps per person (0 s … 1 h) until they reconnect, since anyone can message anyone.
- Release list: also needs `/release.sig.json`, ML-DSA by the key pinned as `RELEASE_PQ_KEY`.
- `lookupPqSigningAnchor` returns `version: 2` with `found: false` for "bound, not committed":
  check both. `catchUpPqAnchor` looks before asking the faucet.

### Keep on X1, notifications, SDK, release fingerprints (2026-12-26)
- **Keep on X1** (`x1-vault.js`, launcher UI `wlForever*`): one published version zipped and stored through X1 Vault's
  program `34JxpA5L…`. Interface taken from its published on-chain IDL and checked by free mainnet simulation. Price =
  10% fee (7% + 3%, read from the chain) on rent(2540) + pieces × rent(9308), ≈6.2 XNT/MB. The money goes to a writer key
  derived from the account, so an interrupted upload can be finished or refunded (pending zip in IndexedDB). Success is
  shown only after reading every byte back over the public RPC; sealing is irreversible, so it is compared BEFORE sealing.
  Payment uses the wallet, which publicly ties it to the site: the UI says so. IPFS stays the default.
- Relay: `/forever/<address>/` serves only signed Kryptark sites, sandboxed without same-origin; `POST /api/site-forever`
  links a copy to a name only if its manifest equals the live one, and the name then survives IPFS loss. `FOREVER_HIDDEN`.
- **Notifications** (`xchat-push.js`, `sw.js` push handler): a push has NO payload. Only `pq_message` for someone offline
  triggers one, never envelopes with outer `quiet: true` (name/avatar/key messages). Endpoint hosts are allow-listed
  (otherwise the relay would POST to any URL a user names). Subscribe/unsubscribe signed Ed25519 + ML-DSA. Push routes must
  come after `express.json()`. Existing installs of kchat don't send `quiet`; harmless.
- **SDK** (`sdk/src.js` → `sdk/kryptark-sdk.mjs`, copy served at `/kryptark-sdk.mjs`): shares agent-identity/agent-anchor
  through shims in `tools/sdk/`. **Re-run `tools/sdk/build.sh` after touching either or xchat-pq-crypto.js.** npm `buffer` 5
  has no BigInt accessors; `globals.js` adds them. Never offer "sign the identity message" to third-party apps: that
  signature is the whole account.
- **Release fingerprints** (`tools/release/release.mjs`, `x1-extension/release-check.js`): `/release.json` hashes every file
  the installed app consists of; its hash goes into a `publish_listing` record (label `release:…`) under an ID derived from
  the release key. **Any change to an app file: `release.mjs make`, then `publish`**, or the check reports a difference.
  `RELEASE_ACCOUNT`/`RELEASE_PQ_KEY` name the release key's record; until the first release is on X1 the check says so.
  Content-script fetches bypass the page's service worker, so "served" and "stored copy" are reported separately.
- The extension popup's own meta CSP blocked every request (its status lights never worked); removed, the manifest CSP applies.
- License: MIT.

## Test Suites (current counts, 2026-12-26)

Offline (no network, no relay) — **52 files** (validator-backed ones skip loudly without `PQ_VALIDATOR`):

| Suite | Checks | Covers |
|---|---|---|
| `test-x1-vault.mjs` | 32 | X1 Vault: price, interrupt/resume, refund, hostile node (needs `VAULT_VALIDATOR`: local validator cloning that program and its accounts) |
| `test-forever-site.mjs` | 21 | relay side of Keep on X1 (needs `VAULT_VALIDATOR`) |
| `test-pq-mandatory.mjs` | 10 | accounts stored without an ML-DSA key: classical-only sign-in and requests refused, the owner's current app gets in |
| `test-push.mjs` | 32 | notifications: signed subscribe, endpoint allow-list, quiet messages, empty payload |
| `test-sdk.mjs` | 22 | SDK: bundle current, real relay + program, replay, hostile relay (live part needs `PQ_VALIDATOR`) |
| `test-release.mjs` | 25 | release list current, verdicts, on-chain record (live part needs `PQ_VALIDATOR`) |
| `test-archive-recovery.mjs` | 33 | chat backups: new device, opaque ids, forged/rolled-back pointers, outages, deletion, locking |
| `test-site-announce.mjs` | 16 | who may repoint a name and in what order; backup hints (boots its own relay on :14730) |
| `test-memory-restore.mjs` | 17 | agents never replace a backup they couldn't load, both runtimes |
| `test-memory-capsules.mjs` | 47 | agent memory capsules: format, forgery refused, Node/browser/web-app wiring |
| `test-ark-membership.mjs` | 30 | Ark roster/messages accepted only from members, in all four runtimes; agents join new Arks only on the owner's invite |
| `test-agent-badge.mjs` | 21 | `__AGENT__` marker in all runtimes, badge rendering, OS-specific local-model errors |
| `test-kchat.mjs` | 71 | agent CLI: bundle current, CU limits on anchors, funding check, offline refusals, encrypted state, discovery pages |
| `test-marketplace.mjs` | 118 | billing/invoices, refunds when the model fails, late claims after an agent was offline, model switching + key isolation, OpenCode bridge, workflow dispatch, Actions templates, browser owner commands |
| `test-market-listing.mjs` | 36 | `publish_listing` on a validator: squat, forged sig, seq replay, withdraw, verifier |
| `test-pq-upgrade.mjs` | 87 | full PQ upgrade: stealth v2, files, calls, committed-key check, relay sig2, site manifests, relay PQ key |
| `test-call-media-e2ee.mjs` | 30 | PQ frame encryption: real worker, tamper/wrong-key/pending/clear, arm-before-negotiation |
| `test-site-publisher-pq.mjs` | 51 | CLI hybrid signing, publisher commitment, squat handling, bundles current, bootstrap/extension/relay enforcement (+3 live with `PQ_RPC`) |
| `test-agent-pq-anchor-v2.mjs` | 8 | agent v2 PQ anchor: fresh, v1→v2 upgrade, v1 squat ignored, bound squat refused (needs `PQ_VALIDATOR`, else skips) |
| `test-x1id-names.mjs` | 18 | id.x1.xyz resolution: NFT holder is owner, forged accounts, fail-closed, no X1NS fallback |
| `test-knowledge.mjs` | 67 | agent knowledge + directives, owner-only, budget, cross-runtime parity |
| `test-anchor-possession.mjs` | 41 | on-chain possession proof + runtime precompile enforcement (needs a validator on :28899) |
| `test-payment-integrity.mjs` | 29 | payment cards verified on-chain; amount guards |
| `test-spend-accounting.mjs` | 18 | spend reservation/release is idempotent |
| `test-message-integrity.mjs` | 19 | `__EDIT__` authorship, replay-cache exhaustion, PQ-key fail-closed |
| `test-sw-precache.mjs` | 18 | service worker pins the FULL module closure (regenerates it) |
| `test-client-ip.mjs` | 24 | per-IP limits are per IP; forwarding headers unspoofable |
| `test-mldsa.mjs` | 48 | ML-DSA-65 hybrid signing, groups, passphrase |
| `test-policy-anchor.mjs` | 38 | trading policy, hold/confirm, anchor PDA parity |
| `test-permissions.mjs` | 36 | spend permissions, fail-closed, injection refusal |
| `test-html-extract.mjs` | 27 | HTML→text extractor: ReDoS budget + correctness |
| `test-browser-trading.mjs` | 26 | browser-agent permission port, signing gating |
| `test-schedule.mjs` | 21 | scheduled actions, owner-only, caps |
| `test-call-signal-integrity.mjs` | 40 | call-setup tampering, downgrade pinning, unsigned/non-contact refusal |
| `test-chain-rpc.mjs` | 18 | security reads go to the public X1 RPC, not the relay (fake relay + chain servers) |
| `test-browser-billing.mjs` | 24 | browser agents billed like Node (shared module), gate order, refunds, hosted listing |
| `test-code-sessions.mjs` | 28 | session isolation, owner-only model picks, per-provider keys, answer queue, archive start point |
| `test-model-menu.mjs` | 68 | model catalog, key isolation, Code/Agents wiring, sign-in gate, code blocks, project files + zip |
| `test-first-write-order.mjs` | 14 | anchor before announce; one-time chain writes bypass the relay |
| `test-replay-window.mjs` | 16 | mid required, 8-day window, agents persist seen ids (executed across a restart) |
| `test-web-fetch.mjs` | 18 | web_fetch taint rule on both runtimes |
| `test-exec.mjs` | 12 | sandboxed code exec limits |
| `test-xdex-trading.mjs` | 10 | swap deny-paths, bridge decode |
| `test-federation-pq-commitment.mjs` | 12 | relay ML-DSA commitment: IDs, enforcement order (+13 live with `PQ_VALIDATOR`) |
| `test-pq-anchor-parity.mjs` | 6 | PQ-signing PDA/discriminator parity across 3 runtimes |

Require a live relay (`BASE=<url> node ...`):
- `test-batch-relay.mjs` (26) — **run against a THROWAWAY relay with a low
  `API_RATE_LIMIT_PER_MIN`**; section [5] deliberately exhausts the rate-limit budget.
- `test-mldsa-relay.mjs` (13)
- `test-home-claim-relay.mjs` (15) — needs `REQUIRE_ONCHAIN_REGISTRATION=false`; set `RESTART_CMD` to also check persistence
- `test-turn-credentials.mjs` (16) — needs `REQUIRE_ONCHAIN_REGISTRATION=false` + `TURN_SECRET`/`TURN_DOMAIN` set on the relay and `TURN_SECRET` in the test's env
- `test-pq-relay-requests.mjs` (15) — needs `REQUIRE_ONCHAIN_REGISTRATION=false`; run first in a fresh minute (shares a 5/min per-IP budget)
- `test-call-signal-integrity.mjs` grows a live section (+3) when `BASE` is set.

Run all offline suites:
```bash
for t in agent/test-*.mjs; do case "$t" in *relay*) continue;; esac; node "$t"; done
```
(`test-call-signal-integrity.mjs` runs its offline half without `BASE`, so the `*relay*`
skip pattern only excludes the two genuinely relay-only suites.)

## Deploying to the dev relay — VERIFY THE RESTART TOOK

`pm2 restart ecosystem.config.cjs --update-env` (never `pm2 restart <id>` — that loses env
vars on the next auto-restart).

**After changing `relay.env` or the ecosystem env, update pm2's saved state too.** `pm2
resurrect` (boot) restores env from the saved dump, not from the config files. On 2026-12-04
the dump was months stale: a resurrect brought the relay up with a retired faucet payer key,
`REQUIRE_ONCHAIN_REGISTRATION=false`, the old domain and Node 20 (no PQ TLS). `pm2 save`
rewrites every app's entry; to touch only this relay, patch its entry in the dump. Keep the
pm2 directory `700` — the dump holds every app's secrets.

**Then confirm the process is actually newer than the file you edited.** A restart silently
failed to take twice in one session, and both times the "fix" appeared not to work because
the OLD binary was still serving:

```bash
ps -o lstart= -p $(pgrep -f 'QChat/webapp/server.js' | head -1)   # process start
stat -c %y webapp/server.js                                       # file mtime
```
Process start MUST be after the mtime. Related trap: an isolated test relay left holding a
port makes the next `node webapp/server.js` die with `EADDRINUSE` while the old one keeps
answering — identical timings across a supposed fix mean you are testing the old binary.
Check the port and the server log.

Static files (`*.js`, `*.css`, `index.html`) are served from disk per request, so they need
no restart — but installed PWA clients serve them from the service-worker cache, so bump
`CACHE_VERSION` or those users keep the old code regardless.

Sanity checks after a deploy:
```bash
curl -sk https://<relay>/api/relay/info                      # clients, queue depth
curl -sk https://<relay>/index.html | grep -o 'xchat.js?v=[0-9a-z]*'
node -e "const d=require('./data/identities.json');const k=Object.keys(d);
  console.log('identities:',k.length,'| mlDsa preserved:',k.filter(x=>d[x].mlDsaPubKey).length)"
```
The last one matters: it catches the class of bug where a loader silently drops fields on
restart (see the `loadIdentities` fix).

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
name requires claim-name first; since 2026-12-26 `wlPublish` checks that before uploading, opens the X1 ID window if
needed and continues after linking (`_wlLinkingName`), turns a bare `quiz` into `quiz.x1`, and shows a refused
announce as a failure instead of "Published". The claim is signed by the wallet HOLDING the name
(`_signWithNameHolder`), which may differ from the sign-in wallet. Contacts now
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
