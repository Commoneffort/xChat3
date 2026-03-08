/**
 * xchat_pq — xChat Post-Quantum Identity Anchor
 *
 * DESIGN NOTE: ML-KEM-768 public keys are 1184 bytes. Solana's max transaction
 * size is 1232 bytes — storing full keys on-chain is impossible in one tx.
 * This program stores only a 32-byte tamper-evident key_hash on-chain.
 * Full keys are distributed via the xChat relay (persisted to disk).
 *
 * Identity model:
 *   stealthId = SHA-256(ml_kem_pubkey)               — 32 bytes, PDA seed
 *   key_hash  = SHA-256(ml_kem_pubkey || sign_pubkey) — 32 bytes, on-chain
 *   Full keys = relay (GET /api/identity/:wallet)
 *
 * PDA: ["xchat-id", stealth_id (32 bytes)]
 * Account size: 8 + 32 + 32 + 8 + 1 = 81 bytes (~0.001 SOL rent)
 */

use anchor_lang::prelude::*;

declare_id!("EWNGaAyEVDWFGTa71qR54eJXRp6CoufuE4hfCkmKz2Jc");

pub const XCHAT_IDENTITY_SIZE: usize = 8 + 32 + 32 + 8 + 1;

#[program]
pub mod xchat_pq {
    use super::*;

    /// Anchor a PQ identity. Stores a 32-byte key hash, not the full key.
    /// Can be called again to rotate keys (init_if_needed).
    pub fn anchor_identity(
        ctx:        Context<AnchorIdentity>,
        stealth_id: [u8; 32],
        key_hash:   [u8; 32],
    ) -> Result<()> {
        let id = &mut ctx.accounts.xchat_identity;
        id.stealth_id  = stealth_id;
        id.key_hash    = key_hash;
        id.anchored_at = Clock::get()?.unix_timestamp;
        id.bump        = ctx.bumps.xchat_identity;
        emit!(XChatIdentityAnchored { stealth_id, key_hash, timestamp: id.anchored_at });
        Ok(())
    }
}

#[derive(Accounts)]
#[instruction(stealth_id: [u8; 32])]
pub struct AnchorIdentity<'info> {
    /// Fee payer — NOT stored in PDA, no wallet-to-identity link on-chain.
    #[account(mut)]
    pub wallet: Signer<'info>,

    #[account(
        init_if_needed,
        payer = wallet,
        space = XCHAT_IDENTITY_SIZE,
        seeds = [b"xchat-id", stealth_id.as_ref()],
        bump
    )]
    pub xchat_identity: Account<'info, XChatIdentity>,

    pub system_program: Program<'info, System>,
}

#[account]
pub struct XChatIdentity {
    pub stealth_id:  [u8; 32],
    pub key_hash:    [u8; 32],
    pub anchored_at: i64,
    pub bump:        u8,
}

#[event]
pub struct XChatIdentityAnchored {
    pub stealth_id: [u8; 32],
    pub key_hash:   [u8; 32],
    pub timestamp:  i64,
}
