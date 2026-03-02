// Main export: the adapter implementation
export { VaultIPFSAdapter } from './vault-ipfs.js';
export type { VaultIPFSAdapterOptions } from './vault-ipfs.js';

// Re-export the StorageAdapter interface and related types
export type {
  StorageAdapter,
  StoredMessage,
  GetMessagesOptions,
  MessageCallback,
  Unsubscribe,
} from './types.js';
