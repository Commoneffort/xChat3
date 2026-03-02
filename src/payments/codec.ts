/**
 * Payment codec — serializes/deserializes payment types to/from Uint8Array.
 *
 * Uses JSON with TextEncoder/TextDecoder for simplicity and human-readability.
 * BigInt values are serialized as strings (e.g. "1000000") to survive JSON round-trips.
 */

import type {
  PaymentRequest,
  PaymentConfirmation,
  PaymentCancellation,
} from './types.js';

const encoder = new TextEncoder();
const decoder = new TextDecoder();

// ─── Internal wire format helpers ──────────────────────────────────────────

interface WirePaymentRequest {
  id: string;
  amount: string;       // bigint serialized as decimal string
  token: string;
  memo: string;
  expiresAt: number;
  recipientAddress: string;
  requestedAt: number;
}

interface WirePaymentConfirmation {
  requestId: string;
  txSignature: string;
  amount: string;       // bigint serialized as decimal string
  paidAt: number;
}

interface WirePaymentCancellation {
  requestId: string;
  reason?: string;
  cancelledAt: number;
}

// ─── Encode ────────────────────────────────────────────────────────────────

/**
 * Serialize a PaymentRequest to bytes.
 */
export function encodePaymentRequest(req: PaymentRequest): Uint8Array {
  const wire: WirePaymentRequest = {
    id: req.id,
    amount: req.amount.toString(),
    token: req.token,
    memo: req.memo,
    expiresAt: req.expiresAt,
    recipientAddress: req.recipientAddress,
    requestedAt: req.requestedAt,
  };
  return encoder.encode(JSON.stringify(wire));
}

/**
 * Serialize a PaymentConfirmation to bytes.
 */
export function encodePaymentConfirmation(conf: PaymentConfirmation): Uint8Array {
  const wire: WirePaymentConfirmation = {
    requestId: conf.requestId,
    txSignature: conf.txSignature,
    amount: conf.amount.toString(),
    paidAt: conf.paidAt,
  };
  return encoder.encode(JSON.stringify(wire));
}

/**
 * Serialize a PaymentCancellation to bytes.
 */
export function encodePaymentCancellation(cancel: PaymentCancellation): Uint8Array {
  const wire: WirePaymentCancellation = {
    requestId: cancel.requestId,
    reason: cancel.reason,
    cancelledAt: cancel.cancelledAt,
  };
  return encoder.encode(JSON.stringify(wire));
}

// ─── Decode ────────────────────────────────────────────────────────────────

/**
 * Deserialize a PaymentRequest from bytes.
 */
export function decodePaymentRequest(data: Uint8Array): PaymentRequest {
  const wire = JSON.parse(decoder.decode(data)) as WirePaymentRequest;

  if (!wire.id || !wire.amount || !wire.token || !wire.memo ||
      wire.expiresAt === undefined || !wire.recipientAddress ||
      wire.requestedAt === undefined) {
    throw new Error('Invalid PaymentRequest: missing required fields');
  }

  return {
    id: wire.id,
    amount: BigInt(wire.amount),
    token: wire.token,
    memo: wire.memo,
    expiresAt: wire.expiresAt,
    recipientAddress: wire.recipientAddress,
    requestedAt: wire.requestedAt,
  };
}

/**
 * Deserialize a PaymentConfirmation from bytes.
 */
export function decodePaymentConfirmation(data: Uint8Array): PaymentConfirmation {
  const wire = JSON.parse(decoder.decode(data)) as WirePaymentConfirmation;

  if (!wire.requestId || !wire.txSignature || !wire.amount ||
      wire.paidAt === undefined) {
    throw new Error('Invalid PaymentConfirmation: missing required fields');
  }

  return {
    requestId: wire.requestId,
    txSignature: wire.txSignature,
    amount: BigInt(wire.amount),
    paidAt: wire.paidAt,
  };
}

/**
 * Deserialize a PaymentCancellation from bytes.
 */
export function decodePaymentCancellation(data: Uint8Array): PaymentCancellation {
  const wire = JSON.parse(decoder.decode(data)) as WirePaymentCancellation;

  if (!wire.requestId || wire.cancelledAt === undefined) {
    throw new Error('Invalid PaymentCancellation: missing required fields');
  }

  return {
    requestId: wire.requestId,
    reason: wire.reason,
    cancelledAt: wire.cancelledAt,
  };
}
