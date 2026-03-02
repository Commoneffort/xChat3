/**
 * PaymentClient — high-level API for encrypted payment requests over xChat.
 *
 * Wraps the MessagingClient to send/receive PAYMENT_REQUEST (0x05),
 * PAYMENT_CONFIRM (0x06), and PAYMENT_CANCEL (0x07) messages.
 */

import { randomUUID } from 'node:crypto';
import { MessageType } from '../codec/types.js';
import type { Message } from '../types.js';
import type { MessagingClient } from '../client.js';
import { PaymentStore } from './storage.js';
import {
  encodePaymentRequest,
  decodePaymentRequest,
  encodePaymentConfirmation,
  decodePaymentConfirmation,
  encodePaymentCancellation,
  decodePaymentCancellation,
} from './codec.js';
import type {
  PaymentRequest,
  PaymentConfirmation,
  PaymentCancellation,
  PaymentRecord,
} from './types.js';

/** 24 hours in ms */
const DEFAULT_EXPIRES_MS = 24 * 60 * 60 * 1000;

export interface RequestPaymentOptions {
  /** Amount in lamports (XNT) or token base units */
  amount: bigint;
  /** Token identifier — 'XNT' or SPL mint address. Defaults to 'XNT'. */
  token?: string;
  /** Human-readable description shown to the payer */
  memo: string;
  /** Milliseconds until this request expires. Defaults to 24h. */
  expiresInMs?: number;
}

export class PaymentClient {
  constructor(
    private readonly messagingClient: MessagingClient,
    private readonly store: PaymentStore
  ) {}

  /**
   * Send a payment request (invoice) to a peer via encrypted xChat.
   *
   * The request is stored locally and transmitted as a PAYMENT_REQUEST message.
   * Returns the full PaymentRequest so the caller has the ID for tracking.
   */
  async requestPayment(
    to: string,
    opts: RequestPaymentOptions
  ): Promise<PaymentRequest> {
    const req: PaymentRequest = {
      id: randomUUID(),
      amount: opts.amount,
      token: opts.token ?? 'XNT',
      memo: opts.memo,
      expiresAt: Date.now() + (opts.expiresInMs ?? DEFAULT_EXPIRES_MS),
      recipientAddress: this.messagingClient.getAddress(),
      requestedAt: Date.now(),
    };

    // Persist locally before sending
    this.store.saveRequest(req);

    // Encode and send as a payment-typed message
    const payload = encodePaymentRequest(req);
    await this.messagingClient.sendMessage({
      to,
      content: payload,
      // We tag the content with a custom message type via a thin wrapper below
    });

    // Note: sendMessage sends as MessageType.MESSAGE — the PaymentClient
    // distinguishes payment messages by their JSON structure when handling
    // incoming messages. For richer type routing, the MessagingClient is
    // extended with payment handler support (see client.ts modifications).

    return req;
  }

  /**
   * Confirm a payment by attaching the on-chain transaction signature.
   * Sends a PAYMENT_CONFIRM message back to the requester.
   */
  async confirmPayment(
    requestId: string,
    txSignature: string,
    amount: bigint
  ): Promise<void> {
    const record = this.store.getRecord(requestId);
    if (!record) {
      throw new Error(`PaymentRequest ${requestId} not found`);
    }
    if (record.status !== 'pending') {
      throw new Error(`PaymentRequest ${requestId} is already ${record.status}`);
    }

    const conf: PaymentConfirmation = {
      requestId,
      txSignature,
      amount,
      paidAt: Date.now(),
    };

    // Update local store
    this.store.updateStatus(requestId, 'confirmed', conf);

    // Send confirmation to the recipient (original requester)
    const payload = encodePaymentConfirmation(conf);
    await this.messagingClient.sendMessage({
      to: record.request.recipientAddress,
      content: payload,
    });
  }

  /**
   * Cancel or reject a payment request.
   * Either the requester or the payer can call this.
   */
  async cancelPayment(requestId: string, reason?: string): Promise<void> {
    const record = this.store.getRecord(requestId);
    if (!record) {
      throw new Error(`PaymentRequest ${requestId} not found`);
    }
    if (record.status !== 'pending') {
      throw new Error(`PaymentRequest ${requestId} is already ${record.status}`);
    }

    const cancel: PaymentCancellation = {
      requestId,
      reason,
      cancelledAt: Date.now(),
    };

    // Update local store
    this.store.updateStatus(requestId, 'cancelled', cancel);

    // Notify the other party
    const payload = encodePaymentCancellation(cancel);
    await this.messagingClient.sendMessage({
      to: record.request.recipientAddress,
      content: payload,
    });
  }

  /**
   * Get all pending payment requests involving this address.
   */
  getPendingRequests(myAddress: string): PaymentRecord[] {
    return this.store.getPending(myAddress);
  }

  /**
   * Parse an incoming xChat Message and determine if it's a payment message.
   *
   * Returns a PaymentRecord if the message is a payment type and was
   * successfully parsed and stored. Returns null for regular messages.
   *
   * This method attempts to decode the message content as each payment type
   * in order: PAYMENT_REQUEST → PAYMENT_CONFIRM → PAYMENT_CANCEL.
   * It uses the presence of discriminator fields to identify the type.
   */
  handleIncomingMessage(msg: Message): PaymentRecord | null {
    try {
      const bytes = msg.contentBytes;

      // Try to parse as JSON to detect payment message structure
      const decoded = new TextDecoder().decode(bytes);
      const obj = JSON.parse(decoded) as Record<string, unknown>;

      // PAYMENT_REQUEST: has 'recipientAddress' and 'expiresAt'
      if ('recipientAddress' in obj && 'expiresAt' in obj) {
        const req = decodePaymentRequest(bytes);
        this.store.saveRequest(req);
        return this.store.getRecord(req.id);
      }

      // PAYMENT_CONFIRM: has 'txSignature' and 'paidAt'
      if ('txSignature' in obj && 'paidAt' in obj) {
        const conf = decodePaymentConfirmation(bytes);
        this.store.updateStatus(conf.requestId, 'confirmed', conf);
        return this.store.getRecord(conf.requestId);
      }

      // PAYMENT_CANCEL: has 'cancelledAt' (and no txSignature)
      if ('cancelledAt' in obj && !('txSignature' in obj)) {
        const cancel = decodePaymentCancellation(bytes);
        this.store.updateStatus(cancel.requestId, 'cancelled', cancel);
        return this.store.getRecord(cancel.requestId);
      }

      // Not a payment message
      return null;
    } catch {
      // Not a payment message — that's fine
      return null;
    }
  }
}
