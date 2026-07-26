# Compliant Private Payments — Design & Roadmap

> **Direction set by the maintainer: compliant privacy, NOT an anonymity pool.**
> The goal is payments that are private from the public by default, while the transacting
> parties retain a decryptable record and can selectively disclose to a counterparty or auditor.
> That rules out mixers/batchers *and* shielded pools with nullifiers (the Tornado-Cash model),
> whose whole point is *unconditional, non-disclosable* anonymity — the thing regulators sanction.

## 1. What "compliant privacy" means here

| Property | Anonymity pool (rejected) | **Compliant privacy (this design)** |
|---|---|---|
| Hidden from the public | Yes | Yes |
| Link between parties severed at protocol level | Yes (irreversibly) | No — parties always retain provenance |
| Owner can prove source of funds / history | No (by design) | **Yes — that's the point** |
| Lawful selective disclosure to an auditor | Impossible | **Yes — viewing key / auditor key** |
| Regulatory posture | Sanctioned (OFAC, Tornado Cash) | Defensible — privacy *with* accountability |

The principle: **privacy by default, disclosure on the owner's terms.** No backdoor for a third
party to spy silently; instead the *user* (or a mint's designated auditor) holds keys that can
reveal specifics when they choose or are lawfully required to.

## 2. Where we are today

- **Stealth addresses** (`deriveStealthAddress` / `claimStealthAddress`, `xchat-pq-crypto.js`):
  each payment lands at a fresh one-time address only the recipient can claim → the recipient's
  main wallet never appears in the sender's transaction. ✅ Compliant recipient-privacy already.
- **Encrypted per-payment receipts** (`derivePaymentKey` / `encryptReceipt`): both parties hold a
  re-derivable, decryptable record of each payment. ✅ This *is* the selective-disclosure
  mechanism — a receipt can be handed to a counterparty or auditor to prove exactly one payment
  without exposing anything else.
- **IP privacy** (2026-07-07): RPC + confirmation now proxied through the relay; the RPC provider
  never sees the user's IP.

**What still leaks:** the *amount* is plaintext on-chain, and repeated stealth payments can be
correlated by amount + timing. Compliant privacy's remaining job is **hiding amounts** in a way
that still permits audit.

## 3. The compliant stack (recommended)

### 3.1 Amounts: SPL Token-2022 **Confidential Transfers** — and X1 already supports it

Verified on X1 mainnet (this validator): **Token-2022** (`TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb`)
and the **ZK-ElGamal-Proof program** (`ZkE1Gama1Proof11111111111111111111111111111`) are both
deployed and executable. That means X1 supports the **Confidential Transfer** extension natively —
no custom program, no custom circuit, no trusted setup.

How it gives compliant privacy:

- Balances and transfer amounts are **ElGamal-encrypted** on-chain; the public sees that a
  transfer happened but not for how much.
- Correctness (no negative balances, no value creation) is enforced by **ZK range proofs**
  verified on-chain by the ZK-ElGamal-Proof program.
- **Auditor key (the compliance feature):** a confidential mint can be configured with an
  optional global **auditor ElGamal pubkey**; every transfer additionally encrypts the amount to
  it, so a designated auditor can decrypt amounts. Regulator-friendly *by construction* — this is
  the OFAC-defensible alternative to a pool.
- Each account also holds its own decryption key, so the **owner can always disclose** their own
  amounts (source-of-funds proofs).

Requirement/architecture note: Confidential Transfers operate on a **Token-2022 mint with the
extension enabled**, not on native SOL/XNT. So this is a new payment rail — a confidential
Token-2022 asset (e.g. a wrapped cXNT, or a confidential stablecoin like a Token-2022 USDC.x) —
alongside the existing native-XNT stealth payments, not a modification of them.

### 3.2 Parties: stealth addresses (keep) + viewing keys (add)

- **Stealth** stays as the recipient-unlinkability layer (compliant, already shipped).
- **Viewing key** — a new, small primitive for *selective disclosure*: a key derived from the
  identity seed that can **decrypt a user's own payment records but cannot spend**. The user (or
  an accountant/auditor they choose) uses it to reconstruct history for taxes/audit without ever
  exposing spend authority. This is the compliant counterpart to a pool's (absent) audit path.
  Reuses the existing HKDF/receipt machinery — no new cryptographic assumptions.

### 3.3 Receipts: keep exactly as-is

The existing encrypted receipts (`'payment' | 'receipt' | 'full'` modes) are retained unchanged —
they are the per-payment selective-disclosure artifact and already never cross a wallet boundary
in cleartext.

## 4. Why this beats the pool for your goals

- **Compliant:** privacy is disclosable by the owner / a mint auditor; no severed-link anonymity
  set to get the protocol sanctioned.
- **No custom cryptography to audit:** Confidential Transfers + the ZK-ElGamal-Proof program are
  standard, audited Solana primitives already live on X1. We integrate; we don't invent a circuit.
- **Keeps receipts** (§3.3) and **keeps stealth** (§3.2) — nothing you have today is lost.
- **PQ note:** Token-2022 Confidential Transfers are ElGamal/curve-based (classical), like all
  on-chain Solana/X1 signatures. That's the same chain-level classical-crypto boundary xChat
  already documents for wallet signing — out of scope until X1 adopts PQ chain-wide. The xChat
  *application* layer (messages, files, receipts, viewing keys) stays PQ where we control it.

## 5. Roadmap

- **Phase 0 — done:** stealth addresses, encrypted receipts, IP-privacy (RPC/upload/calls).
- **Phase 1 — viewing keys (small, app-only):** derive a non-spend viewing key from the seed;
  add a "disclose this payment / export audit view" action over existing receipts. No chain change.
- **Phase 2 — confidential asset rail:** stand up a Token-2022 mint with the ConfidentialTransfer
  extension (decide the asset: wrapped cXNT vs a confidential stablecoin), configure the auditor
  key policy, and wire client flows: configure-account → deposit → confidential transfer →
  withdraw, using `@solana/spl-token`'s confidential-transfer helpers + the ZK-ElGamal-Proof
  program. Integrate stealth (send the confidential transfer to a stealth ATA) so both amount and
  recipient are hidden while remaining auditable. This is the substantive build; scope it with the
  asset-issuance and compliance-policy decisions, and test on X1 with small amounts first.
- **Phase 3 — UX:** confidential balance display (decrypted client-side), amount-hidden payment
  cards, and the audit/disclosure export.

## 6. Honest boundaries

- Confidential Transfers hide **amounts**, not the *existence* of a transfer or the participating
  token accounts; combined with stealth, the recipient identity is also hidden, but this is not a
  full-anonymity system — deliberately, because full non-disclosable anonymity is exactly what
  "compliant" excludes.
- Phase 2 needs a real decision on the **asset** (you can't confidential-transfer native XNT
  directly — it must be a Token-2022 mint) and on the **auditor-key policy** (who, if anyone,
  holds it). Those are governance/compliance decisions for the maintainer, not code.
- The earlier shielded-pool prototype (note commitments + nullifiers) has been **removed** — it
  was the wrong direction per this compliance requirement.
