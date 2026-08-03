/**
 * xchat_pq_v2 — xChat Post-Quantum Identity Anchor + Message Archive
 *
 * Instructions:
 *   anchor_identity   — store contactId + key_hash for PQ identity
 *   store_message_cid — store latest IPFS CID for a conversation's message archive
 *
 * Identity model:
 *   contactId = HKDF(signPrivKey, ∅, 'xchat-contact-id-v1', 32) — wallet-unlinkable
 *   key_hash  = SHA-256(ml_kem_pubkey || sign_pubkey)            — MITM protection
 *
 * Message archive model:
 *   pdaSeed   = HKDF(signPrivKey, ∅, 'xchat-pda-seed-v1', 32)   — private PDA seed
 *   cid       = raw CIDv0 bytes [u8; 34] — IPFS content address of encrypted batch
 *   seq       = strictly-increasing counter — replay protection
 *
 *   The IPFS batch is AES-256-GCM encrypted with a conversation key derived
 *   independently by both parties: HKDF(X25519-ECDH(mySignKey, theirSignKey), 'xchat-conv-v1')
 *   Neither key nor plaintext ever touches the chain or the relay.
 *
 * PDAs:
 *   Identity:     ["xchat-id-v2",  contact_id (32 bytes)]
 *   Msg archive:  ["xchat-msg",    pda_seed   (32 bytes), contact_id (32 bytes)]
 */

use anchor_lang::prelude::*;

declare_id!("F3ydfNgdM89BK5hDh7amVmt8AAGQSYCX1afb3EWZKGh8");

// ── Account sizes ─────────────────────────────────────────────────────────────
// discriminator(8) + contact_id(32) + key_hash(32) + anchored_at(8) + bump(1)
pub const XCHAT_IDENTITY_SIZE:    usize = 8 + 32 + 32 + 8 + 1; // 81
// discriminator(8) + contact_id(32) + cid(34) + seq(8) + updated_at(8) + bump(1)
pub const XCHAT_MSG_ARCHIVE_SIZE: usize = 8 + 32 + 34 + 8 + 8 + 1; // 91
// discriminator(8) + contact_id(32) + ml_dsa_key_hash(32) + scheme(1) + anchored_at(8) + bump(1)
pub const XCHAT_PQ_KEY_SIZE:      usize = 8 + 32 + 32 + 1 + 8 + 1; // 82
/// Scheme identifier, so a future PQ algorithm can be added without ambiguity about
/// what an existing commitment refers to.
pub const PQ_SCHEME_ML_DSA_65:    u8 = 1;

#[program]
pub mod xchat_pq_v2 {
    use super::*;

    /// Anchor a PQ identity on-chain. Stores contactId + key_hash (64 bytes).
    /// key_hash = SHA-256(ml_kem_pubkey || sign_pubkey) — tamper-evident key commitment.
    ///
    /// Write-once. `xchat_identity`'s PDA seeds are `["xchat-id-v2", contact_id]` and
    /// contact_id is PUBLIC (it's the routing identity every user shares to be
    /// contacted) — so the PDA is trivially computable by anyone, and `wallet` is only
    /// a `Signer`, not an authority check tied to this specific identity (by design:
    /// the wallet is deliberately unlinkable from the identity, see the module doc).
    /// Previously this instruction re-wrote key_hash unconditionally on every call via
    /// `init_if_needed`, so ANY signer could re-anchor an EXISTING contactId with a
    /// forged key_hash — a permanent on-chain MITM, since key_hash is exactly what
    /// clients/agents verify relay-supplied keys against before trusting them for
    /// encryption and sender authentication. An identity's keys are a deterministic
    /// function of one seed (HKDF from signPrivKey) and never legitimately change in
    /// this protocol — there is no key-rotation flow — so requiring the account be
    /// uninitialized is the correct model, not an owner-gated update (there is no
    /// on-chain "owner" to gate against without breaking wallet-unlinkability).
    pub fn anchor_identity(
        ctx:        Context<AnchorIdentity>,
        contact_id: [u8; 32],
        key_hash:   [u8; 32],
    ) -> Result<()> {
        let id = &mut ctx.accounts.xchat_identity;
        require!(id.anchored_at == 0, XChatError::AlreadyAnchored);
        id.contact_id  = contact_id;
        id.key_hash    = key_hash;
        id.anchored_at = Clock::get()?.unix_timestamp;
        id.bump        = ctx.bumps.xchat_identity;
        emit!(XChatIdentityAnchored { contact_id, key_hash, timestamp: id.anchored_at });
        Ok(())
    }

    /// Anchor a post-quantum (ML-DSA-65) signing key commitment for an identity.
    ///
    /// WHY THIS EXISTS — pre-quantum key continuity.
    ///
    /// Solana/X1 transactions are verified by validators using Ed25519. Nothing at the
    /// application layer can change that: attaching an ML-DSA signature to a memo would
    /// be inert, because the runtime never reads it — an attacker who breaks Ed25519
    /// simply omits the memo and their forged transaction is still valid. So this is NOT
    /// a way to make transactions post-quantum today.
    ///
    /// What it IS: a TIMESTAMPED, WRITE-ONCE commitment, authorised by an Ed25519
    /// transaction made while Ed25519 is still sound, saying "this identity's post-quantum
    /// signing key is X". After a cryptographically relevant quantum computer exists,
    /// every Ed25519 key becomes forgeable — but the ledger is immutable and ordered, so
    /// a commitment recorded at slot N provably predates the break. That is exactly what
    /// lets a future protocol upgrade (or any auditor) distinguish the real owner, who
    /// registered their PQ key years earlier, from an attacker who just recovered the
    /// Ed25519 key today. Registering early is the entire value; it cannot be done after
    /// the fact, which is why this ships now rather than when X1 adds PQ signatures.
    ///
    /// Stores a 32-byte SHA-256 of the 1952-byte ML-DSA public key rather than the key
    /// itself — same commitment model as `key_hash`, at ~1/60th the rent. Clients fetch
    /// the full key from a relay and verify it against this hash, so a malicious relay
    /// still cannot substitute one.
    ///
    /// Write-once for the same reason `anchor_identity` is: the PDA is computable by
    /// anyone from the public contact_id, `wallet` is only a Signer (the wallet is
    /// deliberately unlinkable from the identity), and the key is a deterministic
    /// function of one seed that never legitimately rotates. Allowing rewrites would let
    /// anyone overwrite a victim's commitment — destroying the very pre-break guarantee
    /// this instruction exists to create.
    pub fn anchor_pq_signing(
        ctx:             Context<AnchorPqSigning>,
        contact_id:      [u8; 32],
        ml_dsa_key_hash: [u8; 32],
    ) -> Result<()> {
        let k = &mut ctx.accounts.xchat_pq_key;
        require!(k.anchored_at == 0, XChatError::AlreadyAnchored);
        k.contact_id      = contact_id;
        k.ml_dsa_key_hash = ml_dsa_key_hash;
        k.scheme          = PQ_SCHEME_ML_DSA_65;
        k.anchored_at     = Clock::get()?.unix_timestamp;
        k.bump            = ctx.bumps.xchat_pq_key;
        emit!(XChatPqKeyAnchored { contact_id, ml_dsa_key_hash, scheme: k.scheme, timestamp: k.anchored_at });
        Ok(())
    }

    /// Store the latest IPFS CID for a conversation's encrypted message archive.
    ///
    /// The CID points to an AES-256-GCM encrypted batch of messages on IPFS.
    /// Each batch embeds a `prev_cid` pointer, forming a tamper-evident linked list.
    /// Only the two parties can decrypt — key is ECDH-derived offline.
    ///
    /// seq must be strictly increasing — prevents replay attacks.
    /// pda_seed is private (HKDF-derived from signPrivKey) — not in contact bundle.
    pub fn store_message_cid(
        ctx:        Context<StoreMessageCid>,
        _pda_seed:  [u8; 32],  // used in PDA seeds only; prefixed _ to silence unused warning
        contact_id: [u8; 32],
        cid:        [u8; 34],
        seq:        u64,
    ) -> Result<()> {
        let archive = &mut ctx.accounts.msg_archive;
        require!(seq > archive.seq, XChatError::SeqNotIncreasing);
        archive.contact_id = contact_id;
        archive.cid        = cid;
        archive.seq        = seq;
        archive.updated_at = Clock::get()?.unix_timestamp;
        archive.bump       = ctx.bumps.msg_archive;
        emit!(XChatCidStored { contact_id, seq, timestamp: archive.updated_at });
        Ok(())
    }
}

// ── Account contexts ──────────────────────────────────────────────────────────

#[derive(Accounts)]
#[instruction(contact_id: [u8; 32])]
pub struct AnchorPqSigning<'info> {
    /// Fee payer — NOT stored in the PDA, so no wallet-to-identity link on-chain.
    /// In practice this is the disposable, faucet-funded fee payer the clients derive,
    /// never the user's real wallet or an agent's trading wallet.
    #[account(mut)]
    pub wallet: Signer<'info>,

    #[account(
        init_if_needed,
        payer = wallet,
        space = XCHAT_PQ_KEY_SIZE,
        seeds = [b"xchat-pq-sign", contact_id.as_ref()],
        bump
    )]
    pub xchat_pq_key: Account<'info, XChatPqKey>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
#[instruction(contact_id: [u8; 32])]
pub struct AnchorIdentity<'info> {
    /// Fee payer — NOT stored in PDA, no wallet-to-identity link on-chain.
    #[account(mut)]
    pub wallet: Signer<'info>,

    #[account(
        init_if_needed,
        payer = wallet,
        space = XCHAT_IDENTITY_SIZE,
        seeds = [b"xchat-id-v2", contact_id.as_ref()],
        bump
    )]
    pub xchat_identity: Account<'info, XChatIdentity>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
#[instruction(pda_seed: [u8; 32], contact_id: [u8; 32])]
pub struct StoreMessageCid<'info> {
    /// Fee payer — stored as PDA seed (pda_seed), not as account data.
    /// pda_seed is wallet-unlinkable: HKDF(signPrivKey, 'xchat-pda-seed-v1').
    #[account(mut)]
    pub wallet: Signer<'info>,

    #[account(
        init_if_needed,
        payer = wallet,
        space = XCHAT_MSG_ARCHIVE_SIZE,
        seeds = [b"xchat-msg", pda_seed.as_ref(), contact_id.as_ref()],
        bump
    )]
    pub msg_archive: Account<'info, MessageArchive>,

    pub system_program: Program<'info, System>,
}

// ── Account data ──────────────────────────────────────────────────────────────

#[account]
pub struct XChatIdentity {
    pub contact_id:  [u8; 32],
    pub key_hash:    [u8; 32],
    pub anchored_at: i64,
    pub bump:        u8,
}

#[account]
pub struct MessageArchive {
    pub contact_id: [u8; 32],  // which conversation (other party's contactId)
    pub cid:        [u8; 34],  // latest IPFS CIDv0 raw bytes
    pub seq:        u64,       // strictly increasing — replay protection
    pub updated_at: i64,       // unix timestamp of last update
    pub bump:       u8,
}

// ── Events ────────────────────────────────────────────────────────────────────

#[event]
pub struct XChatIdentityAnchored {
    pub contact_id: [u8; 32],
    pub key_hash:   [u8; 32],
    pub timestamp:  i64,
}

#[account]
pub struct XChatPqKey {
    pub contact_id:      [u8; 32],
    /// SHA-256 of the 1952-byte ML-DSA-65 public key.
    pub ml_dsa_key_hash: [u8; 32],
    pub scheme:          u8,
    /// Unix seconds at anchoring. This timestamp IS the security property: it proves
    /// the commitment predates any future break of Ed25519.
    pub anchored_at:     i64,
    pub bump:            u8,
}

#[event]
pub struct XChatPqKeyAnchored {
    pub contact_id:      [u8; 32],
    pub ml_dsa_key_hash: [u8; 32],
    pub scheme:          u8,
    pub timestamp:       i64,
}

#[event]
pub struct XChatCidStored {
    pub contact_id: [u8; 32],
    pub seq:        u64,
    pub timestamp:  i64,
}

// ── Errors ────────────────────────────────────────────────────────────────────

#[error_code]
pub enum XChatError {
    #[msg("Sequence number must be strictly increasing")]
    SeqNotIncreasing,
    #[msg("Identity already anchored — key_hash is write-once and cannot be rotated")]
    AlreadyAnchored,
}
