/**
 * constants.ts — xChat3 on-chain program addresses and network config
 *
 * Lattice ML-KEM handshake program deployed on X1 testnet.
 * PDA seeds: ["handshake", initiator_pubkey, responder_pubkey, kem_variant_byte]
 * Initiator/responder are sorted canonically so PDA is order-independent.
 */

// ─── Handshake Program ───────────────────────────────────────────────────────

/** ML-KEM lattice handshake program — X1 testnet */
export const HANDSHAKE_PROGRAM_ID = '8uAD339ZEhQoUcQhXkwj9V7KYcBaGrPhPRqY6y6TiKkV';

// ─── KEM Variants ─────────────────────────────────────────────────────────────

export const KEM_VARIANT = {
  ML_KEM_512:  0,
  ML_KEM_768:  1, // default
  ML_KEM_1024: 2,
} as const;

export type KemVariant = typeof KEM_VARIANT[keyof typeof KEM_VARIANT];

/** Human-readable labels for KEM variants */
export const KEM_VARIANT_LABEL: Record<KemVariant, string> = {
  [KEM_VARIANT.ML_KEM_512]:  'ML-KEM-512',
  [KEM_VARIANT.ML_KEM_768]:  'ML-KEM-768',
  [KEM_VARIANT.ML_KEM_1024]: 'ML-KEM-1024',
};

// ─── Network ──────────────────────────────────────────────────────────────────

export const RPC_ENDPOINTS = {
  X1_TESTNET:  'https://rpc.testnet.x1.xyz',
  X1_MAINNET:  'https://rpc.mainnet.x1.xyz',
} as const;

/** Default RPC for handshake operations */
export const DEFAULT_RPC = RPC_ENDPOINTS.X1_TESTNET;

// ─── PDA Seed Constants ───────────────────────────────────────────────────────

/** First seed prefix for handshake PDAs (matches on-chain program) */
export const HANDSHAKE_SEED_PREFIX = 'handshake';
