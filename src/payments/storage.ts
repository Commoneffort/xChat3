/**
 * PaymentStore — SQLite-backed storage for payment records.
 * Follows the same better-sqlite3 pattern as SQLiteAdapter.
 */

import Database from 'better-sqlite3';
import type {
  PaymentRequest,
  PaymentConfirmation,
  PaymentCancellation,
  PaymentRecord,
  PaymentStatus,
} from './types.js';

export class PaymentStore {
  private db: Database.Database;

  constructor(dbPath: string = ':memory:') {
    this.db = new Database(dbPath);
    this.initialize();
  }

  private initialize(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS payments (
        id                TEXT PRIMARY KEY,
        request_json      TEXT NOT NULL,
        status            TEXT NOT NULL DEFAULT 'pending',
        confirmation_json TEXT,
        cancellation_json TEXT,
        created_at        INTEGER NOT NULL,
        updated_at        INTEGER NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_payments_status
        ON payments (status);

      CREATE INDEX IF NOT EXISTS idx_payments_recipient
        ON payments (
          json_extract(request_json, '$.recipientAddress'),
          created_at
        );
    `);
  }

  /**
   * Persist a new PaymentRequest with 'pending' status.
   */
  saveRequest(req: PaymentRequest): void {
    const now = Date.now();
    // Serialize bigint amount as string for JSON round-trip safety
    const reqJson = JSON.stringify({
      ...req,
      amount: req.amount.toString(),
    });

    const stmt = this.db.prepare(`
      INSERT INTO payments (id, request_json, status, created_at, updated_at)
      VALUES (?, ?, 'pending', ?, ?)
      ON CONFLICT(id) DO NOTHING
    `);
    stmt.run(req.id, reqJson, now, now);
  }

  /**
   * Retrieve a full PaymentRecord by request ID.
   */
  getRecord(id: string): PaymentRecord | null {
    const stmt = this.db.prepare(`
      SELECT id, request_json, status, confirmation_json, cancellation_json
      FROM payments
      WHERE id = ?
    `);
    const row = stmt.get(id) as DbRow | undefined;
    if (!row) return null;
    return rowToRecord(row);
  }

  /**
   * Update the status (and optionally attach confirmation or cancellation data).
   */
  updateStatus(
    id: string,
    status: PaymentStatus,
    data?: PaymentConfirmation | PaymentCancellation
  ): void {
    const now = Date.now();

    if (status === 'confirmed' && data && isConfirmation(data)) {
      const confJson = JSON.stringify({
        ...data,
        amount: data.amount.toString(),
      });
      this.db.prepare(`
        UPDATE payments
        SET status = 'confirmed', confirmation_json = ?, updated_at = ?
        WHERE id = ?
      `).run(confJson, now, id);

    } else if (status === 'cancelled' && data && isCancellation(data)) {
      const cancelJson = JSON.stringify(data);
      this.db.prepare(`
        UPDATE payments
        SET status = 'cancelled', cancellation_json = ?, updated_at = ?
        WHERE id = ?
      `).run(cancelJson, now, id);

    } else {
      // Generic status update (e.g. 'expired')
      this.db.prepare(`
        UPDATE payments
        SET status = ?, updated_at = ?
        WHERE id = ?
      `).run(status, now, id);
    }
  }

  /**
   * Get all pending payment records where address is either the
   * requester (recipientAddress) or where the record is pending.
   * Since the request is encrypted in the channel, "pending for address"
   * means the address is the intended recipient.
   */
  getPending(address: string): PaymentRecord[] {
    const stmt = this.db.prepare(`
      SELECT id, request_json, status, confirmation_json, cancellation_json
      FROM payments
      WHERE status = 'pending'
        AND json_extract(request_json, '$.recipientAddress') = ?
    `);
    const rows = stmt.all(address) as DbRow[];
    return rows.map(rowToRecord);
  }

  /**
   * Get all payment records where the address is involved (as recipient).
   */
  getAll(address: string): PaymentRecord[] {
    const stmt = this.db.prepare(`
      SELECT id, request_json, status, confirmation_json, cancellation_json
      FROM payments
      WHERE json_extract(request_json, '$.recipientAddress') = ?
      ORDER BY created_at DESC
    `);
    const rows = stmt.all(address) as DbRow[];
    return rows.map(rowToRecord);
  }

  /**
   * Mark expired requests (expiresAt < now and still pending).
   */
  expireOldRequests(): number {
    const now = Date.now();
    const result = this.db.prepare(`
      UPDATE payments
      SET status = 'expired', updated_at = ?
      WHERE status = 'pending'
        AND CAST(json_extract(request_json, '$.expiresAt') AS INTEGER) < ?
    `).run(now, now);
    return result.changes;
  }

  /**
   * Close the database connection.
   */
  close(): void {
    this.db.close();
  }
}

// ─── Internal helpers ───────────────────────────────────────────────────────

interface DbRow {
  id: string;
  request_json: string;
  status: string;
  confirmation_json: string | null;
  cancellation_json: string | null;
}

function rowToRecord(row: DbRow): PaymentRecord {
  // Deserialize request — amount was stored as string
  const reqRaw = JSON.parse(row.request_json) as Record<string, unknown>;
  const request: PaymentRequest = {
    id: reqRaw.id as string,
    amount: BigInt(reqRaw.amount as string),
    token: reqRaw.token as string,
    memo: reqRaw.memo as string,
    expiresAt: reqRaw.expiresAt as number,
    recipientAddress: reqRaw.recipientAddress as string,
    requestedAt: reqRaw.requestedAt as number,
  };

  const record: PaymentRecord = {
    request,
    status: row.status as PaymentStatus,
  };

  if (row.confirmation_json) {
    const confRaw = JSON.parse(row.confirmation_json) as Record<string, unknown>;
    record.confirmation = {
      requestId: confRaw.requestId as string,
      txSignature: confRaw.txSignature as string,
      amount: BigInt(confRaw.amount as string),
      paidAt: confRaw.paidAt as number,
    };
  }

  if (row.cancellation_json) {
    const cancelRaw = JSON.parse(row.cancellation_json) as Record<string, unknown>;
    record.cancellation = {
      requestId: cancelRaw.requestId as string,
      reason: cancelRaw.reason as string | undefined,
      cancelledAt: cancelRaw.cancelledAt as number,
    };
  }

  return record;
}

function isConfirmation(data: PaymentConfirmation | PaymentCancellation): data is PaymentConfirmation {
  return 'txSignature' in data;
}

function isCancellation(data: PaymentConfirmation | PaymentCancellation): data is PaymentCancellation {
  return 'cancelledAt' in data && !('txSignature' in data);
}
