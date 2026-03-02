/**
 * Payment types for xChat E2E encrypted payment requests and confirmations.
 * Integrates invoice/payment flows as first-class encrypted message types.
 */

/**
 * A payment request (invoice) sent from recipient to payer via xChat.
 */
export interface PaymentRequest {
  /** UUID v4 - unique identifier for this payment request */
  id: string;
  /** Amount in lamports (XNT) or token base units */
  amount: bigint;
  /** 'XNT' for native token, or SPL token mint address */
  token: string;
  /** Human-readable description / memo */
  memo: string;
  /** Unix timestamp (ms) when this request expires */
  expiresAt: number;
  /** Wallet address that should receive the payment */
  recipientAddress: string;
  /** Unix timestamp (ms) when the request was created */
  requestedAt: number;
}

/**
 * Payment confirmation sent by the payer after executing the on-chain transaction.
 */
export interface PaymentConfirmation {
  /** References the PaymentRequest.id this confirms */
  requestId: string;
  /** On-chain transaction signature */
  txSignature: string;
  /** Actual amount paid (may differ from request amount) */
  amount: bigint;
  /** Unix timestamp (ms) when payment was executed */
  paidAt: number;
}

/**
 * Payment cancellation — either party can cancel/reject a pending request.
 */
export interface PaymentCancellation {
  /** References the PaymentRequest.id being cancelled */
  requestId: string;
  /** Optional human-readable reason */
  reason?: string;
  /** Unix timestamp (ms) when cancelled */
  cancelledAt: number;
}

/**
 * Lifecycle status of a payment request.
 */
export type PaymentStatus = 'pending' | 'confirmed' | 'cancelled' | 'expired';

/**
 * Full payment record stored locally, tracking the full lifecycle.
 */
export interface PaymentRecord {
  request: PaymentRequest;
  status: PaymentStatus;
  confirmation?: PaymentConfirmation;
  cancellation?: PaymentCancellation;
}
