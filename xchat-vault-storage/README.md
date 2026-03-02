# xchat-vault-storage

vault.x1.xyz IPFS storage adapter for xChat3.

Stores encrypted xChat3 messages as pinned JSON blobs on IPFS via the vault.x1.xyz gateway, with a lightweight local SQLite index mapping message IDs to CIDs for fast retrieval.

## Requirements

- Node.js 18+ (uses native `fetch`, `FormData`, and `Blob`)

## Install

```bash
npm install xchat-vault-storage
```

## Usage

```ts
import { VaultIPFSAdapter } from 'xchat-vault-storage';
import { MessagingClient } from 'xchat3'; // your xChat3 package

// Create the adapter
const storage = new VaultIPFSAdapter({
  dbPath: './xchat-index.db',        // SQLite CID index (persisted)
  vaultBaseUrl: 'https://vault.x1.xyz/ipfs/api/v0',  // default, can omit
});

// Pass it to xChat3's MessagingClient
const client = new MessagingClient({
  storage,
  // ...other xChat3 options
});

// Use the client normally
await client.sendMessage({
  recipient: '0xRecipientAddress...',
  content: 'Hello from xChat3!',
});

// Watch for new incoming messages
const unsubscribe = storage.watchInbox('0xMyAddress...', (msg) => {
  console.log('New message:', msg.id, 'from', msg.sender);
});

// Clean up when done
unsubscribe();
await storage.close();
```

## API

### `new VaultIPFSAdapter(options?)`

Creates a new adapter instance.

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `dbPath` | `string` | `':memory:'` | Path to the SQLite database file for the local CID index. Use `':memory:'` for ephemeral (non-persisted) storage. |
| `vaultBaseUrl` | `string` | `'https://vault.x1.xyz/ipfs/api/v0'` | Base URL for the vault IPFS API endpoint. |

### Methods (implements `StorageAdapter`)

| Method | Description |
|--------|-------------|
| `sendMessage(msg)` | Encrypts and uploads a message to IPFS, indexes the CID locally. Returns the stored message with `createdAt`. |
| `getMessages(options?)` | Query messages by sender, recipient, time range, limit, and order. Fetches payloads from IPFS. |
| `getMessage(id)` | Fetch a single message by ID. |
| `watchInbox(recipient, callback)` | Watch for new messages arriving in the local index. Returns an `Unsubscribe` function. |
| `deleteMessage(id)` | Removes a message from the local index (the IPFS pin remains — content is immutable). |
| `close()` | Stops polling and closes the SQLite connection. |

## How it works

1. **Send:** Message payload is base64-encoded and uploaded to IPFS via vault's `/add?pin=true` endpoint. The returned CID is stored in a local SQLite index alongside metadata.
2. **Receive:** The local SQLite index is queried for matching messages; payloads are fetched from IPFS by CID on demand.
3. **Watch:** A 500ms polling loop checks the local SQLite index for new rows matching watched recipient addresses and fires registered callbacks.

## Notes

- The local SQLite database is the **index only** — it holds no message content. Losing it means losing the ability to look up existing messages by ID, but the data still exists on IPFS.
- Message deletion only removes the local index entry; IPFS content is immutable and will remain pinned.
- Requires Node.js 18+ for native `fetch`, `FormData`, and `Blob`.

## License

MIT
