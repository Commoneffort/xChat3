/**
 * handshake.ts — on-chain ML-KEM lattice handshake logic for xChat3
 *
 * Mirrors the PDA derivation and account structure of the deployed
 * lattice-handshake program on X1 testnet.
 *
 * Program: 8uAD339ZEhQoUcQhXkwj9V7KYcBaGrPhPRqY6y6TiKkV
 */

import {
  HANDSHAKE_PROGRAM_ID,
  HANDSHAKE_SEED_PREFIX,
  KEM_VARIANT,
  type KemVariant,
} from './constants.js';

// ─── Types ────────────────────────────────────────────────────────────────────

export interface HandshakeState {
  initiator: string;
  responder: string;
  kemVariant: KemVariant;
  initiatorCiphertext: Uint8Array | null;
  responderCiphertext: Uint8Array | null;
  status: 'pending' | 'responded' | 'complete';
}

// ─── PDA Derivation ───────────────────────────────────────────────────────────

/**
 * Derive a canonical session key from two wallet addresses and KEM variant.
 * Wallets are sorted so the PDA is the same regardless of call order —
 * mirrors on-chain seed convention:
 *   ["handshake", sorted_a, sorted_b, kem_variant_byte]
 */
export function deriveHandshakeSessionKey(
  walletA: string,
  walletB: string,
  kemVariant: KemVariant = KEM_VARIANT.ML_KEM_768,
): string {
  if (!walletA || !walletB) throw new Error('Both wallet addresses required');
  const [a, b] = [walletA, walletB].sort();
  return `${HANDSHAKE_SEED_PREFIX}:${a}:${b}:kem${kemVariant}`;
}

/**
 * Derive the on-chain PDA address for a handshake account.
 * Requires @solana/web3.js PublicKey.findProgramAddressSync.
 *
 * @param walletA    - First wallet (order doesn't matter — sorted internally)
 * @param walletB    - Second wallet
 * @param kemVariant - KEM variant byte (default ML-KEM-768)
 * @param findPda    - PublicKey.findProgramAddressSync from @solana/web3.js
 * @returns [pdaAddress: string, bump: number]
 */
export function findHandshakePDA(
  walletA: string,
  walletB: string,
  kemVariant: KemVariant = KEM_VARIANT.ML_KEM_768,
  findPda: (seeds: Uint8Array[], programId: { toBytes(): Uint8Array }) => [{ toBase58(): string }, number],
  programPublicKey: { toBytes(): Uint8Array },
): [string, number] {
  const encoder = new TextEncoder();
  const [a, b] = [walletA, walletB].sort();

  // Decode base58 wallet addresses to bytes
  const aBytes = base58ToBytes(a);
  const bBytes = base58ToBytes(b);
  const variantByte = new Uint8Array([kemVariant]);

  const [pda, bump] = findPda(
    [encoder.encode(HANDSHAKE_SEED_PREFIX), aBytes, bBytes, variantByte],
    programPublicKey,
  );

  return [pda.toBase58(), bump];
}

// ─── Instruction Builders ─────────────────────────────────────────────────────

/**
 * Build the accounts object for an initiate_handshake instruction.
 */
export function buildInitiateAccounts(params: {
  initiator: string;
  responder: string;
  handshakePda: string;
  systemProgram?: string;
}) {
  return {
    initiator: params.initiator,
    responder: params.responder,
    handshakeAccount: params.handshakePda,
    systemProgram: params.systemProgram ?? '11111111111111111111111111111111',
  };
}

/**
 * Build the accounts object for a respond_handshake instruction.
 */
export function buildRespondAccounts(params: {
  responder: string;
  handshakePda: string;
}) {
  return {
    responder: params.responder,
    handshakeAccount: params.handshakePda,
  };
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

/** Minimal base58 → Uint8Array decoder (no external deps) */
function base58ToBytes(encoded: string): Uint8Array {
  const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  const bytes: number[] = [0];

  for (const char of encoded) {
    const value = ALPHABET.indexOf(char);
    if (value < 0) throw new Error(`Invalid base58 character: ${char}`);
    let carry = value;
    for (let i = 0; i < bytes.length; i++) {
      carry += bytes[i] * 58;
      bytes[i] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }

  // Leading '1's → leading zero bytes
  for (const char of encoded) {
    if (char !== '1') break;
    bytes.push(0);
  }

  return new Uint8Array(bytes.reverse());
}

export { HANDSHAKE_PROGRAM_ID };
