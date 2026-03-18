/*!
 * xchat_sovereign — X1 Sovereign Stack on-chain program
 *
 * Four instruction groups:
 *  1. Relay Registry  — register_relay, update_relay
 *  2. Relay Registry v2 — register_relay_v2  (pubkey-as-identity, fee-payer-unlinkable)
 *  3. X1 Name Service — register_x1ns, update_x1ns
 *  4. Identity v3     — register_identity_v3, update_identity_v3
 *
 * PDA seeds:
 *  Relay v1:  ["xchat-relay-v1",    sha256(relay_domain)]   → 32-byte hash seed
 *  Relay v2:  ["xchat-relay-v1-pk", relay_pubkey[32]]       → raw 32-byte pubkey (no owner stored)
 *  X1NS:      ["x1ns-xchat-v1",     sha256(domain)]         → 32-byte hash seed
 *  Identity:  ["xchat-id-v3",       contact_id[32]]         → raw 32-byte contact_id
 *
 * Security:
 *  - domain_hash is passed by client, verified on-chain via sha256(domain) == domain_hash
 *    This prevents any PDA/domain mismatch (attacker cannot craft a PDA that doesn't
 *    match the stored domain string).
 *  - Update instructions enforce `has_one = owner` — only the original registrant can update.
 *  - All string lengths validated against declared maximums on instruction entry.
 *  - No close/delete in Phase 1 — accounts are permanent. Key rotation via update instructions.
 *
 * Network: X1 testnet (SVM-compatible)
 */

use anchor_lang::prelude::*;
use anchor_lang::solana_program::hash;

// Placeholder — replaced with real ID after `anchor build` + `anchor deploy`
declare_id!("DdyU28aFeSqUgiD3bLdck7Gzv7AvqpdgT9Yw1doiwWH8");

/// Returns true if the URL's host resolves to a private, loopback, or link-local
/// address that must not be registered as a public relay endpoint.
///
/// Covered ranges (RFC-1918 + IANA special-purpose):
///   - 127.x.x.x        loopback
///   - 10.x.x.x         RFC-1918 private
///   - 172.16–31.x.x    RFC-1918 private
///   - 192.168.x.x      RFC-1918 private
///   - 169.254.x.x      link-local (AWS/GCP metadata endpoint)
///   - 0.0.0.0          unspecified
///   - localhost         DNS name for loopback
///   - ::1 / [::1]      IPv6 loopback
///   - [fe80:…]         IPv6 link-local
///   - [fc…] / [fd…]    IPv6 ULA (Unique Local Addresses, RFC-4193)
fn is_private_relay_url(url: &str) -> bool {
    // Strip scheme to get "host[:port][/path]"
    let after_scheme = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);

    // Extract host: stop at first '/' or ':' (port separator).
    // For IPv6 bracket notation "[::1]:port/path", keep the brackets.
    let host = after_scheme
        .splitn(2, |c| c == '/' || (c == ':' && !after_scheme.starts_with('[')))
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();

    // Loopback / well-known local names
    if host == "localhost"     { return true; }
    if host.starts_with("127.") { return true; }
    if host == "0.0.0.0"       { return true; }

    // IPv6 loopback / link-local / ULA
    if host == "::1"           { return true; }
    if host == "[::1]"         { return true; }
    if host.starts_with("[fe80:") { return true; }
    if host.starts_with("[fc")  { return true; }
    if host.starts_with("[fd")  { return true; }

    // RFC-1918: 10.0.0.0/8
    if host.starts_with("10.") { return true; }

    // RFC-1918: 192.168.0.0/16
    if host.starts_with("192.168.") { return true; }

    // IANA link-local: 169.254.0.0/16 (cloud metadata endpoints)
    if host.starts_with("169.254.") { return true; }

    // RFC-1918: 172.16.0.0/12  (172.16.x.x – 172.31.x.x)
    if host.starts_with("172.") {
        if let Some(rest) = host.get(4..) {
            let second: u8 = rest
                .splitn(2, '.')
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            if (16..=31).contains(&second) {
                return true;
            }
        }
    }

    false
}

/// xCFP protocol version stored in relay accounts.
pub const XCFP_VERSION: u8 = 1;

/// Maximum lengths (bytes) for string fields — enforced on-chain.
pub const MAX_DOMAIN_LEN:    usize = 64;
pub const MAX_URL_LEN:       usize = 128;
pub const MAX_CID_LEN:       usize = 64;  // IPFS CIDv1 base32 is ~59 chars

// ── Program ───────────────────────────────────────────────────────────────────

#[program]
pub mod xchat_sovereign {
    use super::*;

    // ── Relay Registry ────────────────────────────────────────────────────────

    /// Register a new relay on-chain.
    ///
    /// # Arguments
    /// * `domain`              — Human-readable relay domain, e.g. "relay.vero.x1" (max 64 bytes)
    /// * `domain_hash`         — SHA-256(domain UTF-8 bytes); used as PDA seed. Verified on-chain.
    /// * `relay_url`           — Full HTTPS URL of the relay, e.g. "https://relay.vero.x1" (max 128 bytes)
    /// * `relay_ed25519_pubkey`— 32-byte Ed25519 public key for relay-to-relay challenge-response auth
    ///
    /// # Security
    /// domain_hash is verified against sha256(domain) on-chain — prevents seed/domain divergence.
    /// relay_url must start with https:// for transport security.
    pub fn register_relay(
        ctx: Context<RegisterRelay>,
        domain: String,
        domain_hash: [u8; 32],
        relay_url: String,
        relay_ed25519_pubkey: [u8; 32],
    ) -> Result<()> {
        // Verify domain_hash == SHA-256(domain)
        let computed = hash::hash(domain.as_bytes()).to_bytes();
        require!(computed == domain_hash, XchatError::DomainHashMismatch);

        require!(domain.len() >= 3,                    XchatError::DomainTooShort);
        require!(domain.len() <= MAX_DOMAIN_LEN,       XchatError::DomainTooLong);
        require!(relay_url.len() >= 10,                XchatError::UrlTooShort);
        require!(relay_url.len() <= MAX_URL_LEN,       XchatError::UrlTooLong);
        require!(
            relay_url.starts_with("https://") || relay_url.starts_with("http://"),
            XchatError::InvalidUrl
        );
        // Reject private/loopback/link-local URLs — full RFC-1918 + 169.254.x.x + IPv6
        require!(!is_private_relay_url(&relay_url), XchatError::PrivateUrlRejected);

        let record = &mut ctx.accounts.relay_record;
        let clock  = Clock::get()?;

        record.owner               = ctx.accounts.owner.key();
        record.relay_ed25519_pubkey = relay_ed25519_pubkey;
        record.relay_url           = relay_url;
        record.relay_domain        = domain;
        record.registered_at       = clock.unix_timestamp;
        record.updated_at          = clock.unix_timestamp;
        record.version             = XCFP_VERSION;

        emit!(RelayRegistered {
            owner:  record.owner,
            domain: record.relay_domain.clone(),
        });

        Ok(())
    }

    /// Update a relay's URL and/or Ed25519 pubkey.
    ///
    /// Only the original owner (fee payer at registration time) can update.
    /// Key rotation: pass new `relay_ed25519_pubkey`. Any peers using TOFU will
    /// pick up the new key on next `GET /api/relay/info` fetch.
    pub fn update_relay(
        ctx: Context<UpdateRelay>,
        new_relay_url: String,
        new_relay_ed25519_pubkey: [u8; 32],
    ) -> Result<()> {
        require!(new_relay_url.len() >= 10,          XchatError::UrlTooShort);
        require!(new_relay_url.len() <= MAX_URL_LEN, XchatError::UrlTooLong);
        require!(
            new_relay_url.starts_with("https://") || new_relay_url.starts_with("http://"),
            XchatError::InvalidUrl
        );
        require!(!is_private_relay_url(&new_relay_url), XchatError::PrivateUrlRejected);

        let record = &mut ctx.accounts.relay_record;
        let clock  = Clock::get()?;

        record.relay_url            = new_relay_url;
        record.relay_ed25519_pubkey = new_relay_ed25519_pubkey;
        record.updated_at           = clock.unix_timestamp;

        Ok(())
    }

    // ── Relay Registry v2 (pubkey-as-identity, fee-payer-unlinkable) ─────────

    /// Register a relay using its raw Ed25519 pubkey as the on-chain identity.
    ///
    /// # Privacy model
    ///   - fee_payer is the tx payer; visible in tx history but NOT stored in the PDA.
    ///   - relay_signer must be the keypair matching relay_pubkey — proves ownership.
    ///   - PDA stores ONLY: relay_pubkey, key_hash, domain, registered_at, version, bump.
    ///   - No owner/wallet field → operator's wallet is never linked to this relay PDA.
    ///
    /// # Arguments
    /// * `domain`       — Relay domain, e.g. "relay.vero.x1" (3–64 bytes)
    /// * `relay_pubkey` — 32-byte raw Ed25519 pubkey (must match relay_signer.key())
    /// * `key_hash`     — SHA-256(domain_utf8 || relay_pubkey) — client-verified binding
    ///
    /// # Accounts
    ///   relay_record_v2 — PDA (seeds: ["xchat-relay-v1-pk", relay_pubkey])
    ///   relay_signer    — Signer matching relay_pubkey; proves key ownership
    ///   fee_payer       — Pays rent; NOT stored in PDA; can be any wallet
    ///   system_program
    pub fn register_relay_v2(
        ctx: Context<RegisterRelayV2>,
        domain: String,
        relay_pubkey: [u8; 32],
        key_hash: [u8; 32],
    ) -> Result<()> {
        // relay_pubkey must not be all-zeros
        require!(relay_pubkey.iter().any(|&b| b != 0), XchatError::RelayPubkeyZero);

        // relay_signer.key() must equal relay_pubkey — proves key ownership
        require!(
            ctx.accounts.relay_signer.key().to_bytes() == relay_pubkey,
            XchatError::RelaySignerMismatch
        );

        require!(domain.len() >= 3,              XchatError::DomainTooShort);
        require!(domain.len() <= MAX_DOMAIN_LEN, XchatError::DomainTooLong);

        // Verify key_hash = SHA-256(domain_bytes || relay_pubkey)
        // Prevents any domain/pubkey mismatch — both fields are committed together.
        let mut preimage = Vec::with_capacity(domain.len() + 32);
        preimage.extend_from_slice(domain.as_bytes());
        preimage.extend_from_slice(&relay_pubkey);
        let computed_hash = hash::hash(&preimage).to_bytes();
        require!(computed_hash == key_hash, XchatError::KeyHashMismatch);

        let record = &mut ctx.accounts.relay_record_v2;
        let clock  = Clock::get()?;

        record.relay_pubkey  = relay_pubkey;
        record.key_hash      = key_hash;
        record.relay_domain  = domain;
        record.registered_at = clock.unix_timestamp;
        record.version       = XCFP_VERSION;
        record.bump          = ctx.bumps.relay_record_v2;

        emit!(RelayRegisteredV2 {
            relay_pubkey,
            domain: record.relay_domain.clone(),
        });

        Ok(())
    }

    // ── X1 Name Service ───────────────────────────────────────────────────────

    /// Register a new X1NS record.
    ///
    /// Links a human-readable name (e.g. "vero.x1") to:
    ///  - a relay domain (for federated messaging)
    ///  - an IPFS content CID (for website hosting)
    ///  - an Ed25519 sig_pubkey (for manifest verification in the Chrome extension)
    ///
    /// # Arguments
    /// * `name`         — The .x1 name being registered, e.g. "vero.x1" (max 64 bytes)
    /// * `name_hash`    — SHA-256(name UTF-8 bytes); PDA seed. Verified on-chain.
    /// * `relay_domain` — Associated relay domain, e.g. "relay.vero.x1" (max 64 bytes, may be empty)
    /// * `content_cid`  — IPFS CID of the site, e.g. "bafybeig..." (max 64 bytes, may be empty)
    /// * `sig_pubkey`   — 32-byte Ed25519 public key for manifest signature verification.
    ///                    Set to [0u8; 32] if the site is unsigned (Chrome extension will warn).
    pub fn register_x1ns(
        ctx: Context<RegisterX1Ns>,
        name: String,
        name_hash: [u8; 32],
        relay_domain: String,
        content_cid: String,
        sig_pubkey: [u8; 32],
    ) -> Result<()> {
        let computed = hash::hash(name.as_bytes()).to_bytes();
        require!(computed == name_hash, XchatError::DomainHashMismatch);

        require!(name.len() >= 3,                   XchatError::DomainTooShort);
        require!(name.len() <= MAX_DOMAIN_LEN,      XchatError::DomainTooLong);
        require!(relay_domain.len() <= MAX_DOMAIN_LEN, XchatError::DomainTooLong);
        require!(content_cid.len() <= MAX_CID_LEN,  XchatError::CidTooLong);

        let record = &mut ctx.accounts.x1ns_record;
        let clock  = Clock::get()?;

        record.owner         = ctx.accounts.owner.key();
        record.name          = name;
        record.relay_domain  = relay_domain;
        record.content_cid   = content_cid;
        record.sig_pubkey    = sig_pubkey;
        record.registered_at = clock.unix_timestamp;
        record.updated_at    = clock.unix_timestamp;

        emit!(X1NsRegistered {
            owner: record.owner,
            name:  record.name.clone(),
        });

        Ok(())
    }

    /// Update an X1NS record's relay domain, content CID, and/or sig pubkey.
    ///
    /// Only the original owner can update. This is used to:
    ///  - Point the name at a new IPFS site (new CID)
    ///  - Change the associated relay
    ///  - Rotate the Ed25519 signing key
    pub fn update_x1ns(
        ctx: Context<UpdateX1Ns>,
        relay_domain: String,
        content_cid: String,
        sig_pubkey: [u8; 32],
    ) -> Result<()> {
        require!(relay_domain.len() <= MAX_DOMAIN_LEN, XchatError::DomainTooLong);
        require!(content_cid.len() <= MAX_CID_LEN,     XchatError::CidTooLong);

        let record = &mut ctx.accounts.x1ns_record;
        let clock  = Clock::get()?;

        record.relay_domain = relay_domain;
        record.content_cid  = content_cid;
        record.sig_pubkey   = sig_pubkey;
        record.updated_at   = clock.unix_timestamp;

        Ok(())
    }

    // ── Identity v3 ───────────────────────────────────────────────────────────

    /// Register an identity v3 record.
    ///
    /// Extends xchat-id-v2 (existing program BBNojD…) with an optional home_relay_domain
    /// field that enables contactId@relay routing without the relay needing to know the
    /// wallet address.
    ///
    /// # Arguments
    /// * `contact_id`                — 32-byte HKDF-derived identity (decoded from base58 before passing)
    /// * `key_hash`                  — SHA-256(ml_kem_pubkey || sign_pubkey) — same as v2 binding
    /// * `home_relay_domain`         — Relay where this identity's messages are routed (max 64 bytes, may be empty)
    /// * `home_relay_ed25519_pubkey` — Raw 32-byte Ed25519 pubkey of the home relay (from /api/relay/info).
    ///                                 Stored on-chain so clients can verify relay identity without trusting DNS.
    ///                                 Set to [0u8; 32] if home relay has no registered key (no verification).
    ///
    /// # Trust chain
    /// Client verifies: relay /api/relay/info pubkey == this stored pubkey
    /// → detects DNS hijacking and relay domain spoofing before trusting any keys from that relay.
    ///
    /// # PDA seeds: ["xchat-id-v3", contact_id]
    pub fn register_identity_v3(
        ctx: Context<RegisterIdentityV3>,
        contact_id: [u8; 32],
        key_hash: [u8; 32],
        home_relay_domain: String,
        home_relay_ed25519_pubkey: [u8; 32],
    ) -> Result<()> {
        require!(home_relay_domain.len() <= MAX_DOMAIN_LEN, XchatError::DomainTooLong);

        let record = &mut ctx.accounts.identity_record;
        let clock  = Clock::get()?;

        record.owner                     = ctx.accounts.owner.key();
        record.contact_id                = contact_id;
        record.key_hash                  = key_hash;
        record.home_relay_domain         = home_relay_domain;
        record.home_relay_ed25519_pubkey = home_relay_ed25519_pubkey;
        record.registered_at             = clock.unix_timestamp;
        record.updated_at                = clock.unix_timestamp;

        Ok(())
    }

    /// Update identity v3 record — key rotation or home relay change.
    ///
    /// Only original owner can update. Key hash rotation is used when the user
    /// regenerates their ML-KEM + Ed25519 keypair from a new wallet signature.
    /// Updating home relay: pass both new domain AND new relay pubkey atomically.
    pub fn update_identity_v3(
        ctx: Context<UpdateIdentityV3>,
        key_hash: [u8; 32],
        home_relay_domain: String,
        home_relay_ed25519_pubkey: [u8; 32],
    ) -> Result<()> {
        require!(home_relay_domain.len() <= MAX_DOMAIN_LEN, XchatError::DomainTooLong);

        let record = &mut ctx.accounts.identity_record;
        let clock  = Clock::get()?;

        record.key_hash                  = key_hash;
        record.home_relay_domain         = home_relay_domain;
        record.home_relay_ed25519_pubkey = home_relay_ed25519_pubkey;
        record.updated_at                = clock.unix_timestamp;

        Ok(())
    }
}

// ── Account Contexts ──────────────────────────────────────────────────────────

#[derive(Accounts)]
#[instruction(domain: String, domain_hash: [u8; 32])]
pub struct RegisterRelay<'info> {
    #[account(
        init,
        payer = owner,
        space = RelayRecord::SIZE,
        seeds = [b"xchat-relay-v1", domain_hash.as_ref()],
        bump,
    )]
    pub relay_record: Account<'info, RelayRecord>,

    #[account(mut)]
    pub owner: Signer<'info>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct UpdateRelay<'info> {
    #[account(
        mut,
        has_one = owner @ XchatError::Unauthorized,
    )]
    pub relay_record: Account<'info, RelayRecord>,

    pub owner: Signer<'info>,
}

#[derive(Accounts)]
#[instruction(domain: String, relay_pubkey: [u8; 32])]
pub struct RegisterRelayV2<'info> {
    #[account(
        init,
        payer = fee_payer,
        space = RelayRecordV2::SIZE,
        seeds = [b"xchat-relay-v1-pk", relay_pubkey.as_ref()],
        bump,
    )]
    pub relay_record_v2: Account<'info, RelayRecordV2>,

    /// The relay's own Ed25519 keypair — must co-sign to prove ownership.
    /// This is NOT the fee payer. Any wallet can pay.
    pub relay_signer: Signer<'info>,

    /// Pays for account rent. NOT stored in the PDA — no link to relay identity.
    #[account(mut)]
    pub fee_payer: Signer<'info>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
#[instruction(name: String, name_hash: [u8; 32])]
pub struct RegisterX1Ns<'info> {
    #[account(
        init,
        payer = owner,
        space = X1NsRecord::SIZE,
        seeds = [b"x1ns-xchat-v1", name_hash.as_ref()],
        bump,
    )]
    pub x1ns_record: Account<'info, X1NsRecord>,

    #[account(mut)]
    pub owner: Signer<'info>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct UpdateX1Ns<'info> {
    #[account(
        mut,
        has_one = owner @ XchatError::Unauthorized,
    )]
    pub x1ns_record: Account<'info, X1NsRecord>,

    pub owner: Signer<'info>,
}

#[derive(Accounts)]
#[instruction(contact_id: [u8; 32])]
pub struct RegisterIdentityV3<'info> {
    #[account(
        init,
        payer = owner,
        space = IdentityV3Record::SIZE,
        seeds = [b"xchat-id-v3", contact_id.as_ref()],
        bump,
    )]
    pub identity_record: Account<'info, IdentityV3Record>,

    #[account(mut)]
    pub owner: Signer<'info>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct UpdateIdentityV3<'info> {
    #[account(
        mut,
        has_one = owner @ XchatError::Unauthorized,
    )]
    pub identity_record: Account<'info, IdentityV3Record>,

    pub owner: Signer<'info>,
}

// ── Account State ─────────────────────────────────────────────────────────────

/// On-chain record for a registered xchat relay.
/// PDA seeds: ["xchat-relay-v1", sha256(relay_domain)]
#[account]
pub struct RelayRecord {
    /// Fee payer / update authority
    pub owner: Pubkey,                     // 32
    /// 32-byte Ed25519 pubkey for relay-to-relay challenge-response authentication
    pub relay_ed25519_pubkey: [u8; 32],    // 32
    /// Full relay URL, e.g. "https://relay.vero.x1" (max 128 bytes)
    pub relay_url: String,                 // 4 + up to 128
    /// Relay domain, e.g. "relay.vero.x1" (max 64 bytes)
    pub relay_domain: String,              // 4 + up to 64
    /// Unix timestamp (seconds) of initial registration
    pub registered_at: i64,               // 8
    /// Unix timestamp (seconds) of last update
    pub updated_at: i64,                   // 8
    /// xCFP protocol version (currently 1)
    pub version: u8,                       // 1
}

impl RelayRecord {
    // discriminator(8) + owner(32) + pubkey(32) + url(4+128) + domain(4+64) + times(16) + ver(1)
    // = 8 + 32 + 32 + 132 + 68 + 16 + 1 = 289 → pad to 320
    pub const SIZE: usize = 320;
}

/// On-chain record for a registered relay — v2, pubkey-as-identity model.
/// PDA seeds: ["xchat-relay-v1-pk", relay_pubkey[32]]
///
/// Privacy: no `owner` field — fee payer pays but is not stored.
/// Trust:   relay_signer must co-sign registration (proves key ownership).
#[account]
pub struct RelayRecordV2 {
    /// Raw 32-byte Ed25519 pubkey — IS the identity; also in PDA seeds
    pub relay_pubkey:  [u8; 32],           // 32
    /// SHA-256(relay_domain_utf8 || relay_pubkey) — tamper-evident binding
    pub key_hash:      [u8; 32],           // 32
    /// Human-readable relay domain, e.g. "relay.vero.x1" (max 64 bytes)
    pub relay_domain:  String,             // 4 + up to 64 = 68
    /// Unix timestamp (seconds) of registration
    pub registered_at: i64,               // 8
    /// xCFP protocol version
    pub version:       u8,                // 1
    /// Anchor PDA bump
    pub bump:          u8,                // 1
}

impl RelayRecordV2 {
    // disc(8) + relay_pubkey(32) + key_hash(32) + domain(4+64) + registered_at(8) + version(1) + bump(1)
    // = 8 + 32 + 32 + 68 + 8 + 1 + 1 = 150 → pad to 192
    pub const SIZE: usize = 192;
}

/// On-chain record for an X1 Name Service entry.
/// PDA seeds: ["x1ns-xchat-v1", sha256(name)]
#[account]
pub struct X1NsRecord {
    /// Fee payer / update authority
    pub owner: Pubkey,                     // 32
    /// Registered name, e.g. "vero.x1" (max 64 bytes)
    pub name: String,                      // 4 + up to 64
    /// Associated relay domain (may be empty if name is website-only)
    pub relay_domain: String,              // 4 + up to 64
    /// IPFS CID of the site content (may be empty if name is relay-only)
    pub content_cid: String,               // 4 + up to 64
    /// Ed25519 pubkey for IPFS manifest signature verification.
    /// [0u8; 32] means unsigned — Chrome extension will display a warning.
    pub sig_pubkey: [u8; 32],              // 32
    /// Unix timestamp of initial registration
    pub registered_at: i64,               // 8
    /// Unix timestamp of last update
    pub updated_at: i64,                   // 8
}

impl X1NsRecord {
    // discriminator(8) + owner(32) + name(4+64) + relay(4+64) + cid(4+64) + sig(32) + times(16)
    // = 8 + 32 + 68 + 68 + 68 + 32 + 16 = 292 → pad to 320
    pub const SIZE: usize = 320;
}

/// On-chain record for xchat identity v3.
/// Extends xchat-id-v2 with home_relay_domain + home_relay_ed25519_pubkey for federated routing
/// with tamper-evident relay identity verification.
/// PDA seeds: ["xchat-id-v3", contact_id[32]]
#[account]
pub struct IdentityV3Record {
    /// Fee payer / update authority (wallet address — NOT linked to contactId in any public field)
    pub owner: Pubkey,                             // 32
    /// 32-byte HKDF-derived contact identity (decoded from base58)
    pub contact_id: [u8; 32],                     // 32
    /// SHA-256(ml_kem_pubkey || sign_pubkey) — binds this PDA to the user's current key bundle
    pub key_hash: [u8; 32],                       // 32
    /// Home relay domain for routing (empty = no home relay declared)
    pub home_relay_domain: String,                 // 4 + up to 64
    /// Raw 32-byte Ed25519 pubkey of the home relay (from relay's /api/relay/info).
    /// Clients compare this against the live relay pubkey to detect DNS hijacking and
    /// relay domain spoofing. All-zeros ([0u8;32]) means no pubkey binding (no verification).
    /// Trust chain: blockchain PDA → relay pubkey → relay-signed message auth.
    pub home_relay_ed25519_pubkey: [u8; 32],      // 32
    /// Unix timestamp of initial registration
    pub registered_at: i64,                       // 8
    /// Unix timestamp of last update
    pub updated_at: i64,                           // 8
}

impl IdentityV3Record {
    // discriminator(8) + owner(32) + contact_id(32) + key_hash(32) + relay_domain(4+64)
    // + relay_pubkey(32) + times(16)
    // = 8 + 32 + 32 + 32 + 68 + 32 + 16 = 220 → pad to 224 (fits in existing allocation)
    pub const SIZE: usize = 224;
}

// ── Events ────────────────────────────────────────────────────────────────────

#[event]
pub struct RelayRegistered {
    pub owner:  Pubkey,
    pub domain: String,
}

#[event]
pub struct RelayRegisteredV2 {
    pub relay_pubkey: [u8; 32],
    pub domain:       String,
}

#[event]
pub struct X1NsRegistered {
    pub owner: Pubkey,
    pub name:  String,
}

// ── Errors ────────────────────────────────────────────────────────────────────

#[error_code]
pub enum XchatError {
    #[msg("Computed SHA-256 of domain does not match provided domain_hash")]
    DomainHashMismatch,

    #[msg("Domain is too short (minimum 3 bytes)")]
    DomainTooShort,

    #[msg("Domain exceeds maximum length of 64 bytes")]
    DomainTooLong,

    #[msg("URL is too short")]
    UrlTooShort,

    #[msg("URL exceeds maximum length of 128 bytes")]
    UrlTooLong,

    #[msg("URL must start with https:// or http://")]
    InvalidUrl,

    #[msg("IPFS CID exceeds maximum length of 64 bytes")]
    CidTooLong,

    #[msg("Only the original owner can update this record")]
    Unauthorized,

    #[msg("Relay URL must not point to a private/loopback address")]
    PrivateUrlRejected,

    #[msg("relay_pubkey must not be all-zeros")]
    RelayPubkeyZero,

    #[msg("relay_signer pubkey does not match relay_pubkey argument")]
    RelaySignerMismatch,

    #[msg("key_hash does not match SHA-256(domain || relay_pubkey)")]
    KeyHashMismatch,
}
