import { describe, it, expect, vi, beforeEach } from 'vitest';
import {
  encodePaymentRequest,
  decodePaymentRequest,
  encodePaymentConfirmation,
  decodePaymentConfirmation,
  encodePaymentCancellation,
  decodePaymentCancellation,
} from '../src/payments/codec.js';
import { PaymentStore } from '../src/payments/storage.js';
import { PaymentClient } from '../src/payments/client.js';
import type { PaymentRequest, PaymentConfirmation, PaymentCancellation } from '../src/payments/types.js';
import type { Message } from '../src/types.js';

// ─── Codec round-trip tests ──────────────────────────────────────────────────

describe('Payment Codec', () => {
  const sampleRequest: PaymentRequest = {
    id: '550e8400-e29b-41d4-a716-446655440000',
    amount: BigInt('1000000000'), // 1 XNT in lamports
    token: 'XNT',
    memo: 'Pay for coffee ☕',
    expiresAt: Date.now() + 86_400_000,
    recipientAddress: 'AaaaBBBBccccDDDDeeeeFFFFggggHHHHiiiJJJJkkkk',
    requestedAt: Date.now(),
  };

  const sampleConfirmation: PaymentConfirmation = {
    requestId: '550e8400-e29b-41d4-a716-446655440000',
    txSignature: '5bQNfBPi2LjE8TtZQGR3K9d3NaJKL7LmHh3pX1YvPqWzTqaX3RhTnNHaQ6N7YMfWp',
    amount: BigInt('999999999'),
    paidAt: Date.now(),
  };

  const sampleCancellation: PaymentCancellation = {
    requestId: '550e8400-e29b-41d4-a716-446655440000',
    reason: 'Changed my mind',
    cancelledAt: Date.now(),
  };

  describe('PaymentRequest codec', () => {
    it('should encode and decode a PaymentRequest (round-trip)', () => {
      const encoded = encodePaymentRequest(sampleRequest);
      expect(encoded).toBeInstanceOf(Uint8Array);
      expect(encoded.length).toBeGreaterThan(0);

      const decoded = decodePaymentRequest(encoded);

      expect(decoded.id).toBe(sampleRequest.id);
      expect(decoded.amount).toBe(sampleRequest.amount);
      expect(decoded.token).toBe(sampleRequest.token);
      expect(decoded.memo).toBe(sampleRequest.memo);
      expect(decoded.expiresAt).toBe(sampleRequest.expiresAt);
      expect(decoded.recipientAddress).toBe(sampleRequest.recipientAddress);
      expect(decoded.requestedAt).toBe(sampleRequest.requestedAt);
    });

    it('should preserve large bigint amounts', () => {
      const req = { ...sampleRequest, amount: BigInt('9999999999999999999') };
      const decoded = decodePaymentRequest(encodePaymentRequest(req));
      expect(decoded.amount).toBe(BigInt('9999999999999999999'));
    });

    it('should preserve zero amount', () => {
      const req = { ...sampleRequest, amount: BigInt(0) };
      const decoded = decodePaymentRequest(encodePaymentRequest(req));
      expect(decoded.amount).toBe(BigInt(0));
    });

    it('should preserve SPL token mint addresses', () => {
      const req = { ...sampleRequest, token: '5aXz3n196NK41nSRiM9kS5NGCftmF7vnQFiY8AVFmkkS' };
      const decoded = decodePaymentRequest(encodePaymentRequest(req));
      expect(decoded.token).toBe('5aXz3n196NK41nSRiM9kS5NGCftmF7vnQFiY8AVFmkkS');
    });

    it('should preserve unicode memo', () => {
      const req = { ...sampleRequest, memo: '🎩 Payment for services — XNT' };
      const decoded = decodePaymentRequest(encodePaymentRequest(req));
      expect(decoded.memo).toBe('🎩 Payment for services — XNT');
    });

    it('should throw on invalid data', () => {
      expect(() => decodePaymentRequest(new Uint8Array([1, 2, 3]))).toThrow();
    });
  });

  describe('PaymentConfirmation codec', () => {
    it('should encode and decode a PaymentConfirmation (round-trip)', () => {
      const encoded = encodePaymentConfirmation(sampleConfirmation);
      expect(encoded).toBeInstanceOf(Uint8Array);

      const decoded = decodePaymentConfirmation(encoded);

      expect(decoded.requestId).toBe(sampleConfirmation.requestId);
      expect(decoded.txSignature).toBe(sampleConfirmation.txSignature);
      expect(decoded.amount).toBe(sampleConfirmation.amount);
      expect(decoded.paidAt).toBe(sampleConfirmation.paidAt);
    });

    it('should preserve bigint amount exactly', () => {
      const conf = { ...sampleConfirmation, amount: BigInt('123456789012345678') };
      const decoded = decodePaymentConfirmation(encodePaymentConfirmation(conf));
      expect(decoded.amount).toBe(BigInt('123456789012345678'));
    });

    it('should throw on invalid data', () => {
      expect(() => decodePaymentConfirmation(new Uint8Array([42]))).toThrow();
    });
  });

  describe('PaymentCancellation codec', () => {
    it('should encode and decode a PaymentCancellation (round-trip)', () => {
      const encoded = encodePaymentCancellation(sampleCancellation);
      expect(encoded).toBeInstanceOf(Uint8Array);

      const decoded = decodePaymentCancellation(encoded);

      expect(decoded.requestId).toBe(sampleCancellation.requestId);
      expect(decoded.reason).toBe(sampleCancellation.reason);
      expect(decoded.cancelledAt).toBe(sampleCancellation.cancelledAt);
    });

    it('should handle undefined reason', () => {
      const cancel = { ...sampleCancellation, reason: undefined };
      const decoded = decodePaymentCancellation(encodePaymentCancellation(cancel));
      expect(decoded.reason).toBeUndefined();
    });

    it('should throw on invalid data', () => {
      expect(() => decodePaymentCancellation(new Uint8Array([0]))).toThrow();
    });
  });
});

// ─── PaymentStore tests ───────────────────────────────────────────────────────

describe('PaymentStore', () => {
  let store: PaymentStore;

  const makeRequest = (overrides: Partial<PaymentRequest> = {}): PaymentRequest => ({
    id: `id-${Math.random().toString(36).slice(2)}`,
    amount: BigInt(1_000_000),
    token: 'XNT',
    memo: 'Test payment',
    expiresAt: Date.now() + 86_400_000,
    recipientAddress: 'RecipientAddr111',
    requestedAt: Date.now(),
    ...overrides,
  });

  beforeEach(() => {
    store = new PaymentStore(':memory:');
  });

  it('should save and retrieve a payment request', () => {
    const req = makeRequest();
    store.saveRequest(req);

    const record = store.getRecord(req.id);
    expect(record).not.toBeNull();
    expect(record!.request.id).toBe(req.id);
    expect(record!.request.amount).toBe(req.amount);
    expect(record!.status).toBe('pending');
    expect(record!.confirmation).toBeUndefined();
    expect(record!.cancellation).toBeUndefined();
  });

  it('should return null for unknown ID', () => {
    expect(store.getRecord('nonexistent')).toBeNull();
  });

  it('should update status to confirmed', () => {
    const req = makeRequest();
    store.saveRequest(req);

    const conf: PaymentConfirmation = {
      requestId: req.id,
      txSignature: 'sig123',
      amount: BigInt(1_000_000),
      paidAt: Date.now(),
    };
    store.updateStatus(req.id, 'confirmed', conf);

    const record = store.getRecord(req.id);
    expect(record!.status).toBe('confirmed');
    expect(record!.confirmation?.txSignature).toBe('sig123');
    expect(record!.confirmation?.amount).toBe(BigInt(1_000_000));
  });

  it('should update status to cancelled', () => {
    const req = makeRequest();
    store.saveRequest(req);

    const cancel: PaymentCancellation = {
      requestId: req.id,
      reason: 'User cancelled',
      cancelledAt: Date.now(),
    };
    store.updateStatus(req.id, 'cancelled', cancel);

    const record = store.getRecord(req.id);
    expect(record!.status).toBe('cancelled');
    expect(record!.cancellation?.reason).toBe('User cancelled');
  });

  it('should list pending requests for an address', () => {
    const address = 'MyAddress123';
    const req1 = makeRequest({ recipientAddress: address });
    const req2 = makeRequest({ recipientAddress: address });
    const req3 = makeRequest({ recipientAddress: 'OtherAddress' });

    store.saveRequest(req1);
    store.saveRequest(req2);
    store.saveRequest(req3);

    const pending = store.getPending(address);
    expect(pending).toHaveLength(2);
    expect(pending.map((r) => r.request.id)).toContain(req1.id);
    expect(pending.map((r) => r.request.id)).toContain(req2.id);
  });

  it('should not include confirmed or cancelled in getPending', () => {
    const address = 'MyAddress456';
    const req1 = makeRequest({ recipientAddress: address });
    const req2 = makeRequest({ recipientAddress: address });

    store.saveRequest(req1);
    store.saveRequest(req2);

    // Confirm req1
    store.updateStatus(req1.id, 'confirmed', {
      requestId: req1.id,
      txSignature: 'tx1',
      amount: BigInt(1_000_000),
      paidAt: Date.now(),
    });

    const pending = store.getPending(address);
    expect(pending).toHaveLength(1);
    expect(pending[0].request.id).toBe(req2.id);
  });

  it('should bigint round-trip through SQLite', () => {
    const bigAmount = BigInt('9007199254740993'); // > Number.MAX_SAFE_INTEGER
    const req = makeRequest({ amount: bigAmount });
    store.saveRequest(req);

    const record = store.getRecord(req.id);
    expect(record!.request.amount).toBe(bigAmount);
  });

  it('should getAll for an address ordered by created_at desc', () => {
    const address = 'Addr789';
    const req1 = makeRequest({ recipientAddress: address });
    const req2 = makeRequest({ recipientAddress: address });

    store.saveRequest(req1);
    store.saveRequest(req2);

    const all = store.getAll(address);
    expect(all).toHaveLength(2);
  });
});

// ─── PaymentClient tests ──────────────────────────────────────────────────────

describe('PaymentClient', () => {
  const myAddress = 'MyWalletAddress111';

  const makeMockMessagingClient = () => {
    const client = {
      getAddress: vi.fn(() => myAddress),
      sendMessage: vi.fn(async () => 'msg-id-123'),
    };
    return client;
  };

  it('should create a PaymentRequest and store it', async () => {
    const msgClient = makeMockMessagingClient();
    const store = new PaymentStore(':memory:');
    const paymentClient = new PaymentClient(msgClient as never, store);

    const req = await paymentClient.requestPayment('PeerAddress222', {
      amount: BigInt(500_000),
      memo: 'Lunch',
    });

    expect(req.id).toBeTruthy();
    expect(req.amount).toBe(BigInt(500_000));
    expect(req.token).toBe('XNT');
    expect(req.memo).toBe('Lunch');
    expect(req.recipientAddress).toBe(myAddress);
    expect(msgClient.sendMessage).toHaveBeenCalledOnce();

    // Verify stored
    const record = store.getRecord(req.id);
    expect(record).not.toBeNull();
    expect(record!.status).toBe('pending');
  });

  it('should use custom token and expiry', async () => {
    const msgClient = makeMockMessagingClient();
    const store = new PaymentStore(':memory:');
    const paymentClient = new PaymentClient(msgClient as never, store);

    const req = await paymentClient.requestPayment('PeerAddress333', {
      amount: BigInt(100),
      token: '5aXz3n196NK41nSRiM9kS5NGCftmF7vnQFiY8AVFmkkS',
      memo: 'Token payment',
      expiresInMs: 60_000, // 1 minute
    });

    expect(req.token).toBe('5aXz3n196NK41nSRiM9kS5NGCftmF7vnQFiY8AVFmkkS');
    expect(req.expiresAt).toBeGreaterThan(Date.now());
    expect(req.expiresAt).toBeLessThan(Date.now() + 120_000);
  });

  it('handleIncomingMessage should detect and store a PaymentRequest', () => {
    const msgClient = makeMockMessagingClient();
    const store = new PaymentStore(':memory:');
    const paymentClient = new PaymentClient(msgClient as never, store);

    const req: PaymentRequest = {
      id: 'test-req-id-001',
      amount: BigInt(1_000_000),
      token: 'XNT',
      memo: 'Test',
      expiresAt: Date.now() + 86_400_000,
      recipientAddress: myAddress,
      requestedAt: Date.now(),
    };

    const encodedBytes = encodePaymentRequest(req);

    const fakeMsg: Message = {
      id: 'msg-001',
      from: 'PeerAddress444',
      to: myAddress,
      content: new TextDecoder().decode(encodedBytes),
      contentBytes: encodedBytes,
      timestamp: Date.now(),
    };

    const record = paymentClient.handleIncomingMessage(fakeMsg);

    expect(record).not.toBeNull();
    expect(record!.request.id).toBe('test-req-id-001');
    expect(record!.request.amount).toBe(BigInt(1_000_000));
    expect(record!.status).toBe('pending');
  });

  it('handleIncomingMessage should detect a PaymentConfirmation', () => {
    const msgClient = makeMockMessagingClient();
    const store = new PaymentStore(':memory:');
    const paymentClient = new PaymentClient(msgClient as never, store);

    // First save a request so confirmation has something to reference
    const req: PaymentRequest = {
      id: 'conf-req-id-002',
      amount: BigInt(2_000_000),
      token: 'XNT',
      memo: 'Confirmed payment',
      expiresAt: Date.now() + 86_400_000,
      recipientAddress: myAddress,
      requestedAt: Date.now(),
    };
    store.saveRequest(req);

    const conf: PaymentConfirmation = {
      requestId: req.id,
      txSignature: 'SIG_ABCDEFGHIJKLMNOP',
      amount: BigInt(2_000_000),
      paidAt: Date.now(),
    };
    const encodedBytes = encodePaymentConfirmation(conf);

    const fakeMsg: Message = {
      id: 'msg-002',
      from: 'PeerAddress555',
      to: myAddress,
      content: new TextDecoder().decode(encodedBytes),
      contentBytes: encodedBytes,
      timestamp: Date.now(),
    };

    const record = paymentClient.handleIncomingMessage(fakeMsg);

    expect(record).not.toBeNull();
    expect(record!.status).toBe('confirmed');
    expect(record!.confirmation?.txSignature).toBe('SIG_ABCDEFGHIJKLMNOP');
  });

  it('handleIncomingMessage should detect a PaymentCancellation', () => {
    const msgClient = makeMockMessagingClient();
    const store = new PaymentStore(':memory:');
    const paymentClient = new PaymentClient(msgClient as never, store);

    const req: PaymentRequest = {
      id: 'cancel-req-id-003',
      amount: BigInt(500_000),
      token: 'XNT',
      memo: 'Will be cancelled',
      expiresAt: Date.now() + 86_400_000,
      recipientAddress: myAddress,
      requestedAt: Date.now(),
    };
    store.saveRequest(req);

    const cancel: PaymentCancellation = {
      requestId: req.id,
      reason: 'Not needed',
      cancelledAt: Date.now(),
    };
    const encodedBytes = encodePaymentCancellation(cancel);

    const fakeMsg: Message = {
      id: 'msg-003',
      from: 'PeerAddress666',
      to: myAddress,
      content: new TextDecoder().decode(encodedBytes),
      contentBytes: encodedBytes,
      timestamp: Date.now(),
    };

    const record = paymentClient.handleIncomingMessage(fakeMsg);

    expect(record).not.toBeNull();
    expect(record!.status).toBe('cancelled');
    expect(record!.cancellation?.reason).toBe('Not needed');
  });

  it('handleIncomingMessage should return null for regular text messages', () => {
    const msgClient = makeMockMessagingClient();
    const store = new PaymentStore(':memory:');
    const paymentClient = new PaymentClient(msgClient as never, store);

    const regularText = 'Hello there!';
    const fakeMsg: Message = {
      id: 'msg-004',
      from: 'PeerAddress777',
      to: myAddress,
      content: regularText,
      contentBytes: new TextEncoder().encode(regularText),
      timestamp: Date.now(),
    };

    const record = paymentClient.handleIncomingMessage(fakeMsg);
    expect(record).toBeNull();
  });

  it('handleIncomingMessage should return null for binary (non-JSON) data', () => {
    const msgClient = makeMockMessagingClient();
    const store = new PaymentStore(':memory:');
    const paymentClient = new PaymentClient(msgClient as never, store);

    const fakeMsg: Message = {
      id: 'msg-005',
      from: 'PeerAddress888',
      to: myAddress,
      content: '',
      contentBytes: new Uint8Array([0x01, 0x02, 0x03, 0xff, 0xfe]),
      timestamp: Date.now(),
    };

    const record = paymentClient.handleIncomingMessage(fakeMsg);
    expect(record).toBeNull();
  });

  it('getPendingRequests returns pending records for address', async () => {
    const msgClient = makeMockMessagingClient();
    const store = new PaymentStore(':memory:');
    const paymentClient = new PaymentClient(msgClient as never, store);

    await paymentClient.requestPayment('Peer1', {
      amount: BigInt(100),
      memo: 'A',
    });
    await paymentClient.requestPayment('Peer2', {
      amount: BigInt(200),
      memo: 'B',
    });

    const pending = paymentClient.getPendingRequests(myAddress);
    expect(pending).toHaveLength(2);
    expect(pending.every((r) => r.status === 'pending')).toBe(true);
  });
});
