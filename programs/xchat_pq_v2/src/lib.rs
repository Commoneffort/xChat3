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
use anchor_lang::solana_program::ed25519_program;
use anchor_lang::solana_program::sysvar::instructions::{
    load_instruction_at_checked, ID as INSTRUCTIONS_SYSVAR_ID,
};

declare_id!("F3ydfNgdM89BK5hDh7amVmt8AAGQSYCX1afb3EWZKGh8");

// ── Account sizes ─────────────────────────────────────────────────────────────
// discriminator(8) + contact_id(32) + key_hash(32) + anchored_at(8) + bump(1)
pub const XCHAT_IDENTITY_SIZE:    usize = 8 + 32 + 32 + 8 + 1; // 81
// discriminator(8) + contact_id(32) + cid(34) + seq(8) + updated_at(8) + bump(1)
pub const XCHAT_MSG_ARCHIVE_SIZE: usize = 8 + 32 + 34 + 8 + 8 + 1; // 91
// discriminator(8) + contact_id(32) + ml_dsa_key_hash(32) + scheme(1) + anchored_at(8) + bump(1)
pub const XCHAT_PQ_KEY_SIZE:      usize = 8 + 32 + 32 + 1 + 8 + 1; // 82
// discriminator(8) + contact_id(32) + sign_pub(32) + anchored_at(8) + bump(1)
pub const XCHAT_SIGN_KEY_SIZE:    usize = 8 + 32 + 32 + 8 + 1; // 81
/// Scheme identifier, so a future PQ algorithm can be added without ambiguity about
/// what an existing commitment refers to.
pub const PQ_SCHEME_ML_DSA_65:    u8 = 1;

// ── Domain-separated signing prefixes ─────────────────────────────────────────
// One per purpose, so a signature produced for one can never be replayed as the other,
// and neither can collide with anything else this identity key signs elsewhere in the
// protocol (WS auth and message content both sign a bare 32-byte digest; every other
// purpose has its own distinct ASCII prefix — see CLAUDE.md "Domain-separate every
// signature purpose").
pub const SIGN_BIND_PREFIX: &[u8] = b"xchat-sign-bind-v1:";
pub const PQ_ANCHOR_PREFIX: &[u8] = b"xchat-pq-anchor-v2:";
pub const ARCHIVE_PREFIX:   &[u8] = b"xchat-archive-v2:";
pub const LISTING_PREFIX:   &[u8] = b"xchat-listing-v1:";
/// Longest IPFS CID accepted for a marketplace listing (CIDv1 base32 is 59 chars).
pub const LISTING_CID_MAX: usize = 64;
// discriminator(8) + contact_id(32) + seq(8) + listing_hash(32) + cid_len(1) + cid(64) + updated_at(8) + bump(1)
pub const XCHAT_LISTING_SIZE: usize = 8 + 32 + 8 + 32 + 1 + LISTING_CID_MAX + 8 + 1; // 154

/// Header of an Ed25519 precompile instruction: num_signatures(1) + padding(1) + a
/// 14-byte offsets struct.
const ED25519_HEADER_LEN: usize = 16;
/// In the Ed25519 precompile's offsets struct, an instruction index of u16::MAX means
/// "this same instruction". Requiring it for all three fields forces the pubkey,
/// signature and message to live INSIDE the precompile instruction we are inspecting —
/// otherwise the offsets could point into a different instruction whose bytes we never
/// examine, and the check would verify nothing.
const IX_INDEX_CURRENT: u16 = u16::MAX;

/// Confirm the transaction contains an Ed25519 precompile instruction proving that
/// `expected_pubkey` signed exactly `expected_message`.
///
/// The Solana runtime verifies every Ed25519 precompile instruction in a transaction
/// before any program runs, and fails the whole transaction if one does not check out.
/// So the signature's VALIDITY is guaranteed by the runtime; what this function has to
/// establish is that the verified signature is over the message and by the key WE mean —
/// otherwise a caller could attach a precompile instruction for some unrelated key and
/// message and satisfy a naive "is there a precompile instruction?" test.
fn require_ed25519_proof(
    ix_sysvar: &AccountInfo,
    expected_pubkey: &[u8; 32],
    expected_message: &[u8],
) -> Result<()> {
    // Scan the whole instruction list rather than only earlier entries: precompiles are
    // verified by the runtime regardless of their position, so requiring a particular
    // ordering would reject otherwise-valid transactions for no security benefit.
    // Bounded so a pathological transaction cannot spin here.
    let mut i: usize = 0;
    while i < 32 {
        let ix = match load_instruction_at_checked(i, ix_sysvar) {
            Ok(ix) => ix,
            Err(_) => break, // past the end of the instruction list
        };
        if ix.program_id == ed25519_program::ID
            && ed25519_ix_proves(&ix.data, expected_pubkey, expected_message)
        {
            return Ok(());
        }
        i = i.saturating_add(1);
    }
    err!(XChatError::MissingSignatureProof)
}

/// True if this Ed25519 precompile instruction's data verifies exactly one signature,
/// by `pubkey`, over `message`, with every field held inside this same instruction.
fn ed25519_ix_proves(data: &[u8], pubkey: &[u8; 32], message: &[u8]) -> bool {
    if data.len() < ED25519_HEADER_LEN {
        return false;
    }
    // Exactly one signature. Allowing several would mean scanning them all; refusing is
    // simpler and nothing legitimate needs more than one here.
    if data[0] != 1 {
        return false;
    }
    let u16_at = |o: usize| -> u16 { u16::from_le_bytes([data[o], data[o + 1]]) };
    let sig_offset   = u16_at(2) as usize;
    let sig_ix_index = u16_at(4);
    let pk_offset    = u16_at(6) as usize;
    let pk_ix_index  = u16_at(8);
    let msg_offset   = u16_at(10) as usize;
    let msg_size     = u16_at(12) as usize;
    let msg_ix_index = u16_at(14);

    if sig_ix_index != IX_INDEX_CURRENT
        || pk_ix_index != IX_INDEX_CURRENT
        || msg_ix_index != IX_INDEX_CURRENT
    {
        return false;
    }
    // Every bounds check uses checked arithmetic: these offsets are fully attacker-
    // controlled, and a wrapping add would turn an out-of-range slice into a panic.
    let pk_end = match pk_offset.checked_add(32) { Some(v) => v, None => return false };
    let sig_end = match sig_offset.checked_add(64) { Some(v) => v, None => return false };
    let msg_end = match msg_offset.checked_add(msg_size) { Some(v) => v, None => return false };
    if pk_end > data.len() || sig_end > data.len() || msg_end > data.len() {
        return false;
    }
    if msg_size != message.len() {
        return false;
    }
    &data[pk_offset..pk_end] == pubkey.as_slice() && &data[msg_offset..msg_end] == message
}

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

    /// Bind an Ed25519 signing public key to a contactId — the missing link that makes a
    /// possession proof possible at all.
    ///
    /// THE PROBLEM THIS SOLVES. `anchor_pq_signing` (v1, above) takes contact_id and the
    /// key hash as plain caller-supplied arguments, and its only signer is the disposable,
    /// faucet-funded fee payer, which is deliberately unrelated to the identity. Nothing
    /// ties the caller to the contactId, so combined with write-once, ANYONE could
    /// permanently anchor any hash under any not-yet-anchored contactId. Today that is a
    /// lockout (peers verify against the chain and fail closed, so the real owner's key
    /// mismatches and everyone refuses them); after a quantum break it is full
    /// impersonation, because the squatter holds an ML-DSA key the chain says is yours.
    ///
    /// WHY A SEPARATE ACCOUNT rather than a `sign_pub` field on XChatIdentity: this
    /// program is live on mainnet with real users and real anchored accounts. Widening
    /// XChatIdentity changes its layout, so already-anchored 81-byte accounts would no
    /// longer deserialize, and adding an argument to `anchor_identity` would break every
    /// client that has not been updated. This instruction is purely additive: nothing
    /// existing changes shape or behaviour.
    ///
    /// WHY THE OBVIOUS FIX DOES NOT FIT — measured, not assumed. Re-deriving
    /// `key_hash = SHA-256(ml_kem_pub ‖ sign_pub)` inside the program would prove the
    /// binding against data already on chain, but ML-KEM-768 public keys are 1184 bytes
    /// and Solana's hard transaction limit is 1232 bytes TOTAL. With one signer and four
    /// accounts the overhead is ~236 bytes, leaving ~996 for instruction data — short by
    /// ~190 bytes before the Ed25519 precompile instruction is even added. Do not start
    /// there.
    ///
    /// WHAT THIS DOES NOT FIX, stated plainly: it cannot stop first-come-first-served on
    /// the contactId itself. `contactId = HKDF(signPrivKey, 'xchat-contact-id-v1')` is
    /// one-way, so NO program can verify that a given sign_pub corresponds to a given
    /// contactId — a squatter can always bind their own key to an unclaimed contactId.
    /// Making that verifiable would mean redefining contactId (e.g. SHA-256(signPub)) and
    /// breaking every existing identity. What this DOES guarantee is that once a
    /// contactId's signing key is bound, only the holder of that key can ever anchor its
    /// post-quantum commitment — which closes the gap between "the real owner registered
    /// successfully" and "an attacker stole the PQ slot afterwards". Since binding happens
    /// during normal registration, the exposure window shrinks to exactly the same
    /// "identity created but anchoring failed" case the identity anchor already has.
    ///
    /// Write-once, for the same reason everything else here is: the PDA is computable by
    /// anyone from the public contact_id, and a rewritable binding would let an attacker
    /// simply replace the key and re-open the hole this exists to close.
    pub fn anchor_sign_key(
        ctx:        Context<AnchorSignKey>,
        contact_id: [u8; 32],
        sign_pub:   [u8; 32],
    ) -> Result<()> {
        let k = &mut ctx.accounts.xchat_sign_key;
        require!(k.anchored_at == 0, XChatError::AlreadyAnchored);

        // Proof that whoever is writing this actually holds sign_pub's private key —
        // otherwise the binding could name a key the writer does not control (e.g. the
        // victim's real, publicly-known signing key), producing a state where the
        // recorded key and the recorded key_hash disagree about who the owner is.
        let mut msg = [0u8; 19 + 32];
        msg[..19].copy_from_slice(SIGN_BIND_PREFIX);
        msg[19..].copy_from_slice(&contact_id);
        require_ed25519_proof(&ctx.accounts.instructions_sysvar, &sign_pub, &msg)?;

        k.contact_id  = contact_id;
        k.sign_pub    = sign_pub;
        k.anchored_at = Clock::get()?.unix_timestamp;
        k.bump        = ctx.bumps.xchat_sign_key;
        emit!(XChatSignKeyAnchored { contact_id, sign_pub, timestamp: k.anchored_at });
        Ok(())
    }

    /// Anchor a post-quantum signing-key commitment, PROVEN to come from the identity's
    /// own signing key. The authenticated replacement for `anchor_pq_signing` (v1).
    ///
    /// Two things differ from v1, and both matter:
    ///
    ///   1. POSSESSION. The `xchat_sign_key` binding must already exist for this
    ///      contactId, and the transaction must carry an Ed25519 precompile signature by
    ///      that bound key over this exact (contact_id, ml_dsa_key_hash) pair. A squatter
    ///      cannot produce it without the identity's private signing key.
    ///
    ///   2. A VERSIONED SEED PREFIX. v1's account is write-once with a `scheme` byte that
    ///      is hardcoded, so if ML-DSA-65 is ever superseded there is no way to record
    ///      scheme 2 for an existing identity. Making the account mutable would reintroduce
    ///      the overwrite risk for every identity at once, so instead each scheme
    ///      generation gets its own write-once account under its own seed prefix. The
    ///      timestamps stay independently meaningful and the newest anchored scheme wins.
    ///
    /// READERS MUST PREFER v2 AND REFUSE TO FALL BACK once a binding exists — otherwise an
    /// attacker who cannot write v2 simply squats the unauthenticated v1 account and gets
    /// believed anyway. That is the same anti-downgrade rule the message path already
    /// applies to `sig2`, and it is what makes this fix effective rather than decorative.
    pub fn anchor_pq_signing_v2(
        ctx:             Context<AnchorPqSigningV2>,
        contact_id:      [u8; 32],
        ml_dsa_key_hash: [u8; 32],
    ) -> Result<()> {
        // The binding is a typed account under seeds derived from contact_id, so Anchor
        // has already proven it exists, belongs to this program, and is for THIS
        // contactId. Re-check the stored field anyway: it costs nothing and means a future
        // change to the account constraints cannot silently detach the two.
        let bound = &ctx.accounts.xchat_sign_key;
        require!(bound.contact_id == contact_id, XChatError::SignKeyMismatch);
        require!(bound.anchored_at != 0, XChatError::SignKeyNotAnchored);

        let k = &mut ctx.accounts.xchat_pq_key;
        require!(k.anchored_at == 0, XChatError::AlreadyAnchored);

        let mut msg = [0u8; 19 + 32 + 32];
        msg[..19].copy_from_slice(PQ_ANCHOR_PREFIX);
        msg[19..51].copy_from_slice(&contact_id);
        msg[51..].copy_from_slice(&ml_dsa_key_hash);
        require_ed25519_proof(&ctx.accounts.instructions_sysvar, &bound.sign_pub, &msg)?;

        k.contact_id      = contact_id;
        k.ml_dsa_key_hash = ml_dsa_key_hash;
        k.scheme          = PQ_SCHEME_ML_DSA_65;
        k.anchored_at     = Clock::get()?.unix_timestamp;
        k.bump            = ctx.bumps.xchat_pq_key;
        emit!(XChatPqKeyAnchored { contact_id, ml_dsa_key_hash, scheme: k.scheme, timestamp: k.anchored_at });
        Ok(())
    }

    /// Publish, update or withdraw this identity's public agent-marketplace listing.
    ///
    /// The account holds only a pointer: the SHA-256 of the listing document and the IPFS
    /// CID it lives at. Readers fetch the document, hash it, and accept it only on an exact
    /// match, so neither IPFS nor any relay that caches the document can alter a listing.
    ///
    /// AUTHORITY. Only the key bound to `contact_id` by `anchor_sign_key` can write, proven
    /// by an Ed25519 precompile signature over
    /// `"xchat-listing-v1:" ‖ contact_id ‖ seq(le8) ‖ listing_hash ‖ cid`.
    /// The fee payer is the usual disposable key and has no authority.
    ///
    /// REPLAY. `seq` must strictly increase and is inside the signed message, so an old
    /// signature can never roll a listing back to stale terms (an older, lower price, say).
    ///
    /// WITHDRAWAL is a write with an empty `cid` and a zero hash. The account is never
    /// closed on purpose: closing would reset `seq`, letting anyone who saw an earlier
    /// signed listing replay it and resurrect a listing its owner withdrew. The rent this
    /// keeps (about 0.002 XNT) is the price of that guarantee.
    pub fn publish_listing(
        ctx:          Context<PublishListing>,
        contact_id:   [u8; 32],
        seq:          u64,
        listing_hash: [u8; 32],
        cid:          Vec<u8>,
    ) -> Result<()> {
        require!(cid.len() <= LISTING_CID_MAX, XChatError::CidTooLong);
        // A withdrawal must be a clean one: no CID and no hash, so readers never see a
        // half-withdrawn listing that still points at a document.
        require!(!cid.is_empty() || listing_hash == [0u8; 32], XChatError::CidTooLong);

        let bound = &ctx.accounts.xchat_sign_key;
        require!(bound.contact_id == contact_id, XChatError::SignKeyMismatch);
        require!(bound.anchored_at != 0, XChatError::SignKeyNotAnchored);

        let l = &mut ctx.accounts.xchat_listing;
        require!(l.updated_at == 0 || seq > l.seq, XChatError::SeqNotIncreasing);

        let mut msg = Vec::with_capacity(17 + 32 + 8 + 32 + cid.len());
        msg.extend_from_slice(LISTING_PREFIX);
        msg.extend_from_slice(&contact_id);
        msg.extend_from_slice(&seq.to_le_bytes());
        msg.extend_from_slice(&listing_hash);
        msg.extend_from_slice(&cid);
        require_ed25519_proof(&ctx.accounts.instructions_sysvar, &bound.sign_pub, &msg)?;

        let mut buf = [0u8; LISTING_CID_MAX];
        buf[..cid.len()].copy_from_slice(&cid);
        l.contact_id   = contact_id;
        l.seq          = seq;
        l.listing_hash = listing_hash;
        l.cid_len      = cid.len() as u8;
        l.cid          = buf;
        l.updated_at   = Clock::get()?.unix_timestamp;
        l.bump         = ctx.bumps.xchat_listing;
        emit!(XChatListingPublished { contact_id, seq, withdrawn: cid.is_empty(), timestamp: l.updated_at });
        Ok(())
    }

    /// Store an archive CID, PROVEN to come from whoever owns the archive.
    /// The authenticated replacement for `store_message_cid`, used by humans for
    /// conversation archives and by agents for their encrypted memory alike.
    ///
    /// THE DEFECT IN v1. `store_message_cid` takes `pda_seed` as a plain instruction
    /// argument, so it is written into the transaction in the clear and is PUBLIC ON CHAIN
    /// FOREVER from the very first anchor. Its only check is `seq > archive.seq`, and its
    /// only signer is the disposable fee payer, which is deliberately unrelated to the
    /// owner. So anyone who reads a single past anchor transaction learns the seed and can
    /// then overwrite that archive pointer with any CID at any higher sequence number.
    /// They cannot READ the archive — the batch is AES-256-GCM under a key that never
    /// leaves the owner's device — but they can permanently destroy cross-device message
    /// history recovery, for humans and for agent memory alike.
    ///
    /// WHY `auth_pub` REPLACES `pda_seed`, and why the obvious fix would have leaked.
    /// A possession proof needs a PUBLIC KEY the program can check a signature against;
    /// `pda_seed` is an opaque secret and can never serve that role. The tempting fix —
    /// look up the owner's `xchat-sign-v1` binding and verify against their identity key —
    /// requires passing the OWNER's contactId in instruction data, next to the conversation
    /// partner's contactId that is already there. That would publish "identity A archives a
    /// conversation with identity B" on chain: the social graph, which is precisely what
    /// this program's PDA-seed design exists to hide. An Ed25519 precompile also publishes
    /// the signing key itself, so proving with the identity key would leak the same link by
    /// a second route.
    ///
    /// So the archive gets its own dedicated keypair, derived from the same root seed under
    /// a distinct HKDF info and published NOWHERE else. Its public half takes over the
    /// PDA-locating role `pda_seed` used to play — equally opaque, equally unlinkable, and
    /// additionally verifiable. Only the holder of the matching private key can ever write
    /// that archive, and an observer learns exactly what they learned before: an opaque
    /// value and a partner contactId.
    ///
    /// Not write-once, unlike the anchors above — an archive pointer is *meant* to advance.
    /// `seq` must strictly increase, and every write must carry a fresh proof binding this
    /// exact (auth_pub, contact_id, cid, seq), so an old proof cannot be replayed to roll
    /// the pointer back to a stale CID.
    pub fn store_message_cid_v2(
        ctx:        Context<StoreMessageCidV2>,
        auth_pub:   [u8; 32],
        contact_id: [u8; 32],
        cid:        [u8; 34],
        seq:        u64,
    ) -> Result<()> {
        let archive = &mut ctx.accounts.msg_archive;
        require!(seq > archive.seq, XChatError::SeqNotIncreasing);

        // Binds every field that determines what gets written. Without `seq` in here an
        // observer could replay an earlier proof; without `cid` they could swap the target.
        let mut msg = [0u8; 17 + 32 + 32 + 34 + 8];
        msg[..17].copy_from_slice(ARCHIVE_PREFIX);
        msg[17..49].copy_from_slice(&auth_pub);
        msg[49..81].copy_from_slice(&contact_id);
        msg[81..115].copy_from_slice(&cid);
        msg[115..].copy_from_slice(&seq.to_le_bytes());
        require_ed25519_proof(&ctx.accounts.instructions_sysvar, &auth_pub, &msg)?;

        archive.contact_id = contact_id;
        archive.cid        = cid;
        archive.seq        = seq;
        archive.updated_at = Clock::get()?.unix_timestamp;
        archive.bump       = ctx.bumps.msg_archive;
        emit!(XChatCidStored { contact_id, seq, timestamp: archive.updated_at });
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
#[instruction(contact_id: [u8; 32])]
pub struct AnchorSignKey<'info> {
    /// Fee payer — as everywhere else here, the disposable faucet-funded key, never the
    /// user's real wallet. It is NOT the authority: authority comes from the Ed25519
    /// precompile proof, which is what makes signing with a throwaway key safe.
    #[account(mut)]
    pub wallet: Signer<'info>,

    #[account(
        init_if_needed,
        payer = wallet,
        space = XCHAT_SIGN_KEY_SIZE,
        seeds = [b"xchat-sign-v1", contact_id.as_ref()],
        bump
    )]
    pub xchat_sign_key: Account<'info, XChatSignKey>,

    /// CHECK: address-constrained to the instructions sysvar; read only via
    /// load_instruction_at_checked, never deserialized as program data.
    #[account(address = INSTRUCTIONS_SYSVAR_ID)]
    pub instructions_sysvar: UncheckedAccount<'info>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
#[instruction(contact_id: [u8; 32])]
pub struct AnchorPqSigningV2<'info> {
    #[account(mut)]
    pub wallet: Signer<'info>,

    /// The binding proving which Ed25519 key owns this contactId. Read-only, and required
    /// to exist — an identity that never bound a key cannot use v2, which is precisely the
    /// legacy case that keeps v1 around.
    #[account(
        seeds = [b"xchat-sign-v1", contact_id.as_ref()],
        bump = xchat_sign_key.bump
    )]
    pub xchat_sign_key: Account<'info, XChatSignKey>,

    #[account(
        init_if_needed,
        payer = wallet,
        space = XCHAT_PQ_KEY_SIZE,
        seeds = [b"xchat-pq-sign-v2", contact_id.as_ref()],
        bump
    )]
    pub xchat_pq_key: Account<'info, XChatPqKey>,

    /// CHECK: address-constrained to the instructions sysvar; read only via
    /// load_instruction_at_checked, never deserialized as program data.
    #[account(address = INSTRUCTIONS_SYSVAR_ID)]
    pub instructions_sysvar: UncheckedAccount<'info>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
#[instruction(contact_id: [u8; 32])]
pub struct PublishListing<'info> {
    #[account(mut)]
    pub wallet: Signer<'info>,

    /// The key that owns this contactId. Required: an identity that never bound a key
    /// cannot list, because there would be nothing to check the proof against.
    #[account(
        seeds = [b"xchat-sign-v1", contact_id.as_ref()],
        bump = xchat_sign_key.bump
    )]
    pub xchat_sign_key: Account<'info, XChatSignKey>,

    #[account(
        init_if_needed,
        payer = wallet,
        space = XCHAT_LISTING_SIZE,
        seeds = [b"xchat-listing-v1", contact_id.as_ref()],
        bump
    )]
    pub xchat_listing: Account<'info, XChatListing>,

    /// CHECK: address-constrained to the instructions sysvar; read only via
    /// load_instruction_at_checked, never deserialized as program data.
    #[account(address = INSTRUCTIONS_SYSVAR_ID)]
    pub instructions_sysvar: UncheckedAccount<'info>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
#[instruction(auth_pub: [u8; 32], contact_id: [u8; 32])]
pub struct StoreMessageCidV2<'info> {
    /// Fee payer only — the disposable, faucet-funded key. Authority comes from the
    /// Ed25519 precompile proof, which is what makes paying with a throwaway key safe.
    #[account(mut)]
    pub wallet: Signer<'info>,

    /// Located by `auth_pub` rather than the old opaque `pda_seed`: same privacy (an
    /// opaque value derived from the owner's root seed, published nowhere else), but the
    /// program can verify a signature against it.
    #[account(
        init_if_needed,
        payer = wallet,
        space = XCHAT_MSG_ARCHIVE_SIZE,
        seeds = [b"xchat-msg-v2", auth_pub.as_ref(), contact_id.as_ref()],
        bump
    )]
    pub msg_archive: Account<'info, MessageArchive>,

    /// CHECK: address-constrained to the instructions sysvar; read only via
    /// load_instruction_at_checked, never deserialized as program data.
    #[account(address = INSTRUCTIONS_SYSVAR_ID)]
    pub instructions_sysvar: UncheckedAccount<'info>,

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

/// Binds an Ed25519 signing public key to a contactId. Write-once. This is the account
/// that gives `anchor_pq_signing_v2` something authoritative to check a possession proof
/// against — without it the program has no way to know which key owns a contactId.
#[account]
pub struct XChatSignKey {
    pub contact_id:  [u8; 32],
    pub sign_pub:    [u8; 32],
    pub anchored_at: i64,
    pub bump:        u8,
}

/// Public agent-marketplace listing pointer. See `publish_listing`.
#[account]
pub struct XChatListing {
    pub contact_id:   [u8; 32],
    pub seq:          u64,
    /// SHA-256 of the listing document; all zero when withdrawn.
    pub listing_hash: [u8; 32],
    pub cid_len:      u8,
    pub cid:          [u8; LISTING_CID_MAX],
    pub updated_at:   i64,
    pub bump:         u8,
}

#[event]
pub struct XChatListingPublished {
    pub contact_id: [u8; 32],
    pub seq:        u64,
    pub withdrawn:  bool,
    pub timestamp:  i64,
}

#[event]
pub struct XChatSignKeyAnchored {
    pub contact_id: [u8; 32],
    pub sign_pub:   [u8; 32],
    pub timestamp:  i64,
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
    #[msg("Transaction is missing a matching Ed25519 signature proof for this contactId")]
    MissingSignatureProof,
    #[msg("The bound signing key account is for a different contactId")]
    SignKeyMismatch,
    #[msg("No signing key is bound to this contactId — call anchor_sign_key first")]
    SignKeyNotAnchored,
    #[msg("Listing CID too long, or a withdrawal that still carries a hash")]
    CidTooLong,
}
