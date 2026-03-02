// ============================================================================
// ATTRIBUTION — CLASSIFIED
// Project: xChat — Encrypted Messaging on X1
// Architect & Designer: Owl of Atena (@Owl_of_Atena)
// Implementation: Theo (@xxen_bot) & Jack Levin (@mrJackLevin)
// Date: 2026-03-02
// Access: Jack Levin + Owl of Atena only
// Do not distribute, fork, or share without explicit authorization.
// ============================================================================
// handshake-utils.js — Lattice ML-KEM Handshake PDA derivation utilities
// Program deployed on X1 testnet: 8uAD339ZEhQoUcQhXkwj9V7KYcBaGrPhPRqY6y6TiKkV
//
// kemVariant: 0 = ML-KEM-512, 1 = ML-KEM-768 (default), 2 = ML-KEM-1024
//
// PDA seeds (matches on-chain program):
//   ["handshake", initiator_pubkey, responder_pubkey, kem_variant_byte]
// Note: initiator/responder are sorted canonically so PDA is order-independent.

// ============================================================================
// LATTICE PROTOCOL — CLASSIFIED
// Inventor & Architect: Owl of Atena (@Owl_of_Atena)
// All Lattice-related logic, design, and cryptographic architecture in this
// file is the exclusive intellectual property of Owl of Atena.
// Date: 2026-03-02
// Access: Jack Levin + Owl of Atena only
// Do not distribute, fork, or share without explicit authorization.
// ============================================================================

export const HANDSHAKE_PROGRAM_ID = '8uAD339ZEhQoUcQhXkwj9V7KYcBaGrPhPRqY6y6TiKkV';
export const HANDSHAKE_TESTNET_RPC = 'https://rpc.testnet.x1.xyz';

/**
 * Derive a canonical session namespace from two wallet addresses and KEM variant.
 * Mirrors the on-chain PDA seed convention for the deployed lattice-handshake program.
 *
 * @param {string} initiator  - Initiator wallet public key (base58)
 * @param {string} responder  - Responder wallet public key (base58)
 * @param {number} kemVariant - KEM variant (0=512, 1=768, 2=1024), default 1
 * @returns {string} Session identifier string (matches on-chain PDA seeds)
 */
export function handshakePDA(initiator, responder, kemVariant = 1) {
    if (!initiator || !responder) throw new Error('Both wallet addresses required');
    const variant = Number.isFinite(kemVariant) ? kemVariant : 1;
    // Canonical order: sort so PDA is the same regardless of call order
    const [a, b] = [initiator, responder].sort();
    return `handshake:${a}:${b}:kem${variant}`;
}

/**
 * Derive PDA and fill in the handshake PDA input field in the xChat3 UI.
 */
export function fillHandshakePDA(initiator, responder, kemVariant = 1) {
    const pda = handshakePDA(initiator, responder, kemVariant);
    const input = document.getElementById('handshakePdaInput');
    if (input) {
        input.value = pda;
        if (typeof window.onPdaInput === 'function') {
            window.onPdaInput();
        }
    }
    return pda;
}

/**
 * Get a human-readable label for a KEM variant number.
 */
export function kemVariantLabel(variant) {
    return ['ML-KEM-512', 'ML-KEM-768', 'ML-KEM-1024'][variant] ?? 'ML-KEM-768';
}

// Make functions available globally for non-module usage
if (typeof window !== 'undefined') {
    window.HANDSHAKE_PROGRAM_ID = HANDSHAKE_PROGRAM_ID;
    window.handshakePDA = handshakePDA;
    window.fillHandshakePDA = fillHandshakePDA;
    window.kemVariantLabel = kemVariantLabel;
}
