import Database from 'better-sqlite3';
import { randomUUID } from 'crypto';
import type {
  StorageAdapter,
  StoredMessage,
  GetMessagesOptions,
  MessageCallback,
  Unsubscribe,
} from './types.js';

const DEFAULT_VAULT_BASE_URL = 'https://vault.x1.xyz/ipfs/api/v0';

/**
 * Options for constructing a VaultIPFSAdapter
 */
export interface VaultIPFSAdapterOptions {
  /**
   * Path to the SQLite database file used for the local CID index.
   * Defaults to ':memory:' (in-memory, not persisted across restarts).
   */
  dbPath?: string;

  /**
   * Base URL for the vault IPFS API.
   * Defaults to 'https://vault.x1.xyz/ipfs/api/v0'.
   */
  vaultBaseUrl?: string;
}

/**
 * IPFS storage adapter via vault.x1.xyz
 *
 * Messages are stored as JSON blobs on IPFS (pinned via vault).
 * A lightweight SQLite index maps message IDs → CIDs for fast retrieval.
 * The SQLite DB only holds metadata (id, cid, sender, recipient, created_at).
 * The actual encrypted payload lives exclusively on IPFS.
 *
 * Uses native fetch + FormData (requires Node 18+).
 */
export class VaultIPFSAdapter implements StorageAdapter {
  private db: Database.Database;
  private vaultBase: string;
  private watchers: Map<string, Set<MessageCallback>> = new Map();
  private pollInterval: ReturnType<typeof setInterval> | null = null;
  private lastPollTime: Map<string, number> = new Map();

  constructor(options: VaultIPFSAdapterOptions = {}) {
    const dbPath = options.dbPath ?? ':memory:';
    this.vaultBase = options.vaultBaseUrl ?? DEFAULT_VAULT_BASE_URL;

    this.db = new Database(dbPath);
    this.db.pragma('journal_mode = WAL');
    this.initialize();
  }

  private initialize(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS cid_index (
        id          TEXT PRIMARY KEY,
        cid         TEXT NOT NULL,
        sender      TEXT NOT NULL,
        recipient   TEXT NOT NULL,
        created_at  INTEGER NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_cid_recipient_time
        ON cid_index (recipient, created_at);

      CREATE INDEX IF NOT EXISTS idx_cid_sender_time
        ON cid_index (sender, created_at);
    `);
  }

  // ─── Vault helpers ──────────────────────────────────────────────────────────

  private async uploadToVault(payload: object, senderAddress: string): Promise<string> {
    const body = JSON.stringify(payload);
    const filename = randomUUID();

    const formData = new FormData();
    const blob = new Blob([body], { type: 'application/json' });
    formData.append('file', blob, filename);

    const response = await fetch(`${this.vaultBase}/add?pin=true`, {
      method: 'POST',
      headers: {
        'X-Pubkey': senderAddress,
        'X-Filename': filename,
      },
      body: formData,
    });

    if (!response.ok) {
      const text = await response.text().catch(() => '');
      throw new Error(`Vault upload failed (${response.status}): ${text}`);
    }

    const text = await response.text();
    const firstLine = text.trim().split('\n')[0];
    const result = JSON.parse(firstLine) as { Name: string; Hash: string; Size: string };

    if (!result.Hash) {
      throw new Error(`Vault upload returned no Hash: ${text}`);
    }

    return result.Hash;
  }

  private async fetchFromVault(cid: string): Promise<unknown> {
    const response = await fetch(`${this.vaultBase}/cat?arg=${encodeURIComponent(cid)}`, {
      method: 'POST',
    });

    if (!response.ok) {
      throw new Error(`Vault fetch failed for CID ${cid} (${response.status})`);
    }

    return response.json();
  }

  // ─── StorageAdapter ─────────────────────────────────────────────────────────

  async sendMessage(
    message: Omit<StoredMessage, 'createdAt'>
  ): Promise<StoredMessage> {
    const createdAt = Date.now();

    // Encode the binary payload as base64 for JSON transport
    const payloadB64 = Buffer.from(message.payload).toString('base64');

    const ipfsPayload = {
      id: message.id,
      sender: message.sender,
      recipient: message.recipient,
      payload: payloadB64,
      created_at: createdAt,
    };

    const cid = await this.uploadToVault(ipfsPayload, message.sender);

    this.db.prepare(`
      INSERT INTO cid_index (id, cid, sender, recipient, created_at)
      VALUES (?, ?, ?, ?, ?)
    `).run(message.id, cid, message.sender, message.recipient, createdAt);

    const stored: StoredMessage = { ...message, createdAt };
    this.notifyWatchers(message.recipient, stored);
    return stored;
  }

  async getMessages(options: GetMessagesOptions = {}): Promise<StoredMessage[]> {
    const conditions: string[] = [];
    const params: (string | number)[] = [];

    if (options.recipient) { conditions.push('recipient = ?'); params.push(options.recipient); }
    if (options.sender)    { conditions.push('sender = ?');    params.push(options.sender); }
    if (options.since !== undefined)  { conditions.push('created_at > ?'); params.push(options.since); }
    if (options.before !== undefined) { conditions.push('created_at < ?'); params.push(options.before); }

    const where = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
    const order = `ORDER BY created_at ${options.order === 'asc' ? 'ASC' : 'DESC'}`;
    const limit = options.limit ? `LIMIT ${options.limit}` : '';

    type IndexRow = { id: string; cid: string; sender: string; recipient: string; created_at: number };
    const rows = this.db.prepare(
      `SELECT id, cid, sender, recipient, created_at FROM cid_index ${where} ${order} ${limit}`
    ).all(...params) as IndexRow[];

    const results = await Promise.all(rows.map(async (row) => {
      try {
        const d = await this.fetchFromVault(row.cid) as {
          id: string; sender: string; recipient: string; payload: string; created_at: number;
        };
        return {
          id: d.id,
          sender: d.sender,
          recipient: d.recipient,
          payload: new Uint8Array(Buffer.from(d.payload, 'base64')),
          createdAt: d.created_at,
        } as StoredMessage;
      } catch (err) {
        console.error(`[VaultIPFS] Failed to fetch CID ${row.cid}:`, err);
        return null;
      }
    }));

    return results.filter((m): m is NonNullable<typeof m> => m !== null) as StoredMessage[];
  }

  async getMessage(id: string): Promise<StoredMessage | null> {
    type IndexRow = { id: string; cid: string; sender: string; recipient: string; created_at: number };
    const row = this.db.prepare(
      'SELECT id, cid, sender, recipient, created_at FROM cid_index WHERE id = ?'
    ).get(id) as IndexRow | undefined;

    if (!row) return null;

    try {
      const d = await this.fetchFromVault(row.cid) as {
        id: string; sender: string; recipient: string; payload: string; created_at: number;
      };
      return {
        id: d.id,
        sender: d.sender,
        recipient: d.recipient,
        payload: new Uint8Array(Buffer.from(d.payload, 'base64')),
        createdAt: d.created_at,
      };
    } catch (err) {
      console.error(`[VaultIPFS] Failed to fetch CID ${row.cid}:`, err);
      return null;
    }
  }

  watchInbox(recipient: string, callback: MessageCallback): Unsubscribe {
    if (!this.watchers.has(recipient)) {
      this.watchers.set(recipient, new Set());
    }
    this.watchers.get(recipient)!.add(callback);

    if (!this.lastPollTime.has(recipient)) {
      this.lastPollTime.set(recipient, Date.now());
    }

    this.startPolling();

    return () => {
      const callbacks = this.watchers.get(recipient);
      if (callbacks) {
        callbacks.delete(callback);
        if (callbacks.size === 0) {
          this.watchers.delete(recipient);
          this.lastPollTime.delete(recipient);
        }
      }
      if (this.watchers.size === 0) this.stopPolling();
    };
  }

  async deleteMessage(id: string): Promise<boolean> {
    // Remove from local index only — CID stays pinned on IPFS (immutable)
    const result = this.db.prepare('DELETE FROM cid_index WHERE id = ?').run(id);
    return result.changes > 0;
  }

  async close(): Promise<void> {
    this.stopPolling();
    this.db.close();
  }

  // ─── Polling internals ──────────────────────────────────────────────────────

  private notifyWatchers(recipient: string, message: StoredMessage): void {
    const callbacks = this.watchers.get(recipient);
    if (!callbacks) return;
    for (const cb of callbacks) {
      try { cb(message); } catch (e) { console.error('[VaultIPFS] Watcher error:', e); }
    }
  }

  private startPolling(): void {
    if (this.pollInterval) return;
    this.pollInterval = setInterval(() => this.pollForNewMessages(), 500);
  }

  private stopPolling(): void {
    if (this.pollInterval) {
      clearInterval(this.pollInterval);
      this.pollInterval = null;
    }
  }

  private pollForNewMessages(): void {
    for (const [recipient, callbacks] of this.watchers) {
      const since = this.lastPollTime.get(recipient) ?? Date.now();

      type IndexRow = { id: string; cid: string; sender: string; recipient: string; created_at: number };
      const rows = this.db.prepare(`
        SELECT id, cid, sender, recipient, created_at
        FROM cid_index
        WHERE recipient = ? AND created_at > ?
        ORDER BY created_at ASC
      `).all(recipient, since) as IndexRow[];

      for (const row of rows) {
        this.lastPollTime.set(recipient, row.created_at);

        this.fetchFromVault(row.cid)
          .then((data) => {
            const d = data as { id: string; sender: string; recipient: string; payload: string; created_at: number };
            const msg: StoredMessage = {
              id: d.id,
              sender: d.sender,
              recipient: d.recipient,
              payload: new Uint8Array(Buffer.from(d.payload, 'base64')),
              createdAt: d.created_at,
            };
            for (const cb of callbacks) {
              try { cb(msg); } catch (e) { console.error('[VaultIPFS] Poll cb error:', e); }
            }
          })
          .catch((err) => {
            console.error(`[VaultIPFS] Poll fetch failed CID ${row.cid}:`, err);
          });
      }
    }
  }
}
