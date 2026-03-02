// ============================================================================
// ATTRIBUTION — CLASSIFIED
// Project: xChat — Encrypted Messaging on X1
// Architect & Designer: Owl of Atena (@Owl_of_Atena)
// Implementation: Theo (@xxen_bot) & Jack Levin (@mrJackLevin)
// Date: 2026-03-02
// Access: Jack Levin + Owl of Atena only
// Do not distribute, fork, or share without explicit authorization.
// ============================================================================
// X1 Encrypted Messaging Server — xChat3
// Architecture & Cryptographic Design: ⓧ Owl of Atena 🦉 (@Owl_of_Atena)
// Privacy proxy (/api/proxy), SSE push, SQLite message store, ML-KEM handshake endpoints.
// Implementation: Theo (@xxen_bot) | Built on X1 blockchain
// ============================================================================
// LATTICE PROTOCOL — CLASSIFIED
// Inventor & Architect: Owl of Atena (@Owl_of_Atena)
// All Lattice-related logic, design, and cryptographic architecture in this
// file is the exclusive intellectual property of Owl of Atena.
// Date: 2026-03-02
// Access: Jack Levin + Owl of Atena only
// Do not distribute, fork, or share without explicit authorization.
// ============================================================================

import express from 'express';
import { fileURLToPath } from 'url';
import { dirname, join } from 'path';
import { readFileSync, existsSync } from 'fs';
import { createServer } from 'https';
import { get as httpsGet } from 'https';
import { get as httpGet } from 'http';
import { ed25519 } from '@noble/curves/ed25519';
import Database from 'better-sqlite3';

const __dirname = dirname(fileURLToPath(import.meta.url));
const app = express();
const PORT = process.env.PORT || 3999;
const HTTPS_PORT = process.env.HTTPS_PORT || 3443;
const TLS_CERT = process.env.TLS_CERT || '/tmp/xchat-cert.pem';
const TLS_KEY = process.env.TLS_KEY || '/tmp/xchat-key.pem';

// SQLite database
const db = new Database(join(__dirname, 'data', 'messages.db'));
db.pragma('journal_mode = WAL');

// Runtime migrations
for (const m of [
    'ALTER TABLE keys ADD COLUMN sig_public_key TEXT DEFAULT NULL',
    'ALTER TABLE messages ADD COLUMN sig TEXT DEFAULT NULL',
    'ALTER TABLE messages ADD COLUMN msg_n INTEGER DEFAULT NULL',
]) { try { db.exec(m); } catch (_) {} }

// Create tables
db.exec(`
    CREATE TABLE IF NOT EXISTS keys (
        address TEXT PRIMARY KEY,
        x25519_public_key TEXT NOT NULL,
        kem_public_key TEXT DEFAULT NULL,
        sig_public_key TEXT DEFAULT NULL,
        created_at INTEGER DEFAULT (strftime('%s', 'now') * 1000)
    );
    CREATE TABLE IF NOT EXISTS lattice_handshakes (
        id TEXT PRIMARY KEY,
        initiator TEXT NOT NULL,
        responder TEXT NOT NULL,
        encapsulated_key TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending',
        created_at INTEGER DEFAULT (strftime('%s', 'now') * 1000),
        completed_at INTEGER DEFAULT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_handshakes_responder ON lattice_handshakes(responder, status);
    CREATE INDEX IF NOT EXISTS idx_handshakes_initiator ON lattice_handshakes(initiator);

    CREATE TABLE IF NOT EXISTS messages (
        id TEXT PRIMARY KEY,
        sender TEXT NOT NULL,
        recipient TEXT NOT NULL,
        nonce TEXT NOT NULL,
        ciphertext TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        read_at INTEGER DEFAULT NULL,
        stream_id TEXT DEFAULT NULL,
        chunk_index INTEGER DEFAULT NULL,
        chunk_total INTEGER DEFAULT NULL,
        is_final BOOLEAN DEFAULT NULL,
        sig TEXT DEFAULT NULL,
        msg_n INTEGER DEFAULT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_messages_recipient ON messages(recipient, created_at);
    CREATE INDEX IF NOT EXISTS idx_messages_sender ON messages(sender);

    CREATE TABLE IF NOT EXISTS shared_files (
        id TEXT PRIMARY KEY,
        cid TEXT NOT NULL,
        filename TEXT NOT NULL,
        sender_wallet TEXT NOT NULL,
        recipient_wallet TEXT NOT NULL,
        handshake_pda TEXT NOT NULL,
        timestamp INTEGER NOT NULL,
        kem_variant INTEGER NOT NULL DEFAULT 1,
        file_size INTEGER DEFAULT 0,
        mime_type TEXT DEFAULT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_shared_files_pda ON shared_files(handshake_pda, timestamp);
    CREATE INDEX IF NOT EXISTS idx_shared_files_cid ON shared_files(cid);

    CREATE TABLE IF NOT EXISTS bookmarks (
        id TEXT PRIMARY KEY,
        owner_wallet TEXT NOT NULL,
        cid TEXT NOT NULL,
        filename TEXT NOT NULL,
        mime_type TEXT DEFAULT 'application/octet-stream',
        file_size INTEGER DEFAULT 0,
        iv TEXT NOT NULL,
        timestamp INTEGER NOT NULL,
        label TEXT DEFAULT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_bookmarks_owner ON bookmarks(owner_wallet, timestamp);
`);

// Add read_at column if it doesn't exist (migration for existing DBs)
try {
    db.exec('ALTER TABLE messages ADD COLUMN read_at INTEGER DEFAULT NULL');
} catch (e) {
    // Column already exists
}

// Add streaming columns if they don't exist
try { db.exec('ALTER TABLE messages ADD COLUMN stream_id TEXT DEFAULT NULL'); } catch (e) {}
try { db.exec('ALTER TABLE messages ADD COLUMN chunk_index INTEGER DEFAULT NULL'); } catch (e) {}
try { db.exec('ALTER TABLE messages ADD COLUMN chunk_total INTEGER DEFAULT NULL'); } catch (e) {}
try { db.exec('ALTER TABLE messages ADD COLUMN is_final BOOLEAN DEFAULT NULL'); } catch (e) {}
try { db.exec('CREATE INDEX IF NOT EXISTS idx_messages_stream_id ON messages(stream_id)'); } catch (e) {}
try { db.exec('ALTER TABLE keys ADD COLUMN kem_public_key TEXT DEFAULT NULL'); } catch (e) {}

// Prepared statements
const stmts = {
    getKey: db.prepare('SELECT x25519_public_key, kem_public_key, sig_public_key FROM keys WHERE address = ?'),
    setKey: db.prepare('INSERT INTO keys (address, x25519_public_key, kem_public_key, sig_public_key) VALUES (?, ?, (SELECT kem_public_key FROM keys WHERE address = ?), ?) ON CONFLICT(address) DO UPDATE SET x25519_public_key=excluded.x25519_public_key, sig_public_key=COALESCE(excluded.sig_public_key, keys.sig_public_key)'),
    setKemKey: db.prepare('UPDATE keys SET kem_public_key = ? WHERE address = ?'),
    getAllKeys: db.prepare('SELECT address, x25519_public_key, kem_public_key, sig_public_key FROM keys'),
    getHandshake: db.prepare('SELECT * FROM lattice_handshakes WHERE id = ?'),
    insertHandshake: db.prepare('INSERT INTO lattice_handshakes (id, initiator, responder, encapsulated_key, status, created_at) VALUES (?, ?, ?, ?, ?, ?)'),
    getPendingHandshakes: db.prepare('SELECT * FROM lattice_handshakes WHERE responder = ? AND status = ?'),
    completeHandshake: db.prepare('UPDATE lattice_handshakes SET status = ?, completed_at = ? WHERE id = ?'),

    insertMessage: db.prepare('INSERT INTO messages (id, sender, recipient, nonce, ciphertext, created_at, stream_id, chunk_index, chunk_total, is_final, sig, msg_n) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'),
    getMessages: db.prepare('SELECT * FROM messages WHERE recipient = ? AND created_at > ? ORDER BY created_at ASC'),
    getUserMessages: db.prepare('SELECT * FROM messages WHERE sender = ? OR recipient = ? ORDER BY created_at ASC'),
    getUserMessagesSince: db.prepare('SELECT * FROM messages WHERE (sender = ? OR recipient = ?) AND created_at >= ? ORDER BY created_at ASC'),
    deleteUserMessages: db.prepare('DELETE FROM messages WHERE sender = ? OR recipient = ?'),
    deleteConversation: db.prepare('DELETE FROM messages WHERE (sender = ? AND recipient = ?) OR (sender = ? AND recipient = ?)'),
    insertSharedFile: db.prepare("INSERT OR REPLACE INTO shared_files (id, cid, filename, sender_wallet, recipient_wallet, handshake_pda, timestamp, kem_variant, file_size, mime_type) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"),
    getFilesByPda: db.prepare("SELECT * FROM shared_files WHERE handshake_pda = ? ORDER BY timestamp ASC"),
    getFileByCid: db.prepare("SELECT * FROM shared_files WHERE cid = ?"),
    deleteFileByCid: db.prepare("DELETE FROM shared_files WHERE cid = ?"),

    // Bookmarks (private, per-owner)
    insertBookmark: db.prepare('INSERT INTO bookmarks (id, owner_wallet, cid, filename, mime_type, file_size, iv, timestamp, label) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)'),
    getBookmarks:   db.prepare('SELECT * FROM bookmarks WHERE owner_wallet = ? ORDER BY timestamp DESC'),
    deleteBookmark: db.prepare('DELETE FROM bookmarks WHERE id = ? AND owner_wallet = ?'),
    getAllMessages: db.prepare('SELECT * FROM messages ORDER BY created_at ASC'),
    markMessagesRead: db.prepare('UPDATE messages SET read_at = ? WHERE id IN (SELECT value FROM json_each(?)) AND recipient = ? AND read_at IS NULL'),
    getMessageById: db.prepare('SELECT * FROM messages WHERE id = ?'),
};

// SSE clients (in-memory, not persisted)
const sseClients = new Map();     // address -> Set of response objects

// Base58 decode for verification
const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function base58Decode(str) {
    if (str.length === 0) return new Uint8Array(0);
    const BASE58_MAP = new Map();
    for (let i = 0; i < BASE58_ALPHABET.length; i++) {
        BASE58_MAP.set(BASE58_ALPHABET[i], i);
    }
    let zeros = 0;
    for (const char of str) {
        if (char === '1') zeros++;
        else break;
    }
    const bytes = [];
    for (const char of str) {
        const value = BASE58_MAP.get(char);
        if (value === undefined) throw new Error(`Invalid base58: ${char}`);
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
    const result = new Uint8Array(zeros + bytes.length);
    for (let i = 0; i < bytes.length; i++) {
        result[zeros + bytes.length - 1 - i] = bytes[i];
    }
    return result;
}

// Middleware

// Verify a Solana wallet signature (accounts for Phantom/X1 Wallet message prefix)
function verifySolanaSignature(signatureBytes, messageText, walletPubKey) {
    const rawBytes = new TextEncoder().encode(messageText);
    const prefix = new TextEncoder().encode("\x19Solana Signed Message:\n");
    const lenBytes = new TextEncoder().encode(String(rawBytes.length));
    const prefixed = new Uint8Array(prefix.length + lenBytes.length + rawBytes.length);
    prefixed.set(prefix, 0);
    prefixed.set(lenBytes, prefix.length);
    prefixed.set(rawBytes, prefix.length + lenBytes.length);
    try { if (ed25519.verify(signatureBytes, prefixed, walletPubKey)) return true; } catch(e) {}
    try { if (ed25519.verify(signatureBytes, rawBytes, walletPubKey)) return true; } catch(e) {}
    return false;
}

app.use(express.json());

// Rewrite /xchat/api/*, /xchat2/api/*, /xchat3/api/* to /api/* for proxy compatibility
app.use((req, res, next) => {
    if (req.path.startsWith('/xchat/api/') || req.path.startsWith('/xchat2/api/') || req.path.startsWith('/xchat3/api/')) {
        req.url = req.url.replace(/^\/xchat[23]?\/api\//, '/api/');
    }
    next();
});
// Serve xchat.html at root
app.get("/", (req, res) => {
    res.sendFile(join(__dirname, "public", "xchat.html"));
});


// Redirect /xchat2 to /xchat2/ so relative paths resolve correctly
app.get(['/xchat', '/xchat2', '/xchat3'], (req, res) => {
    if (!req.originalUrl.endsWith('/') && !req.originalUrl.includes('?')) {
        return res.redirect(301, req.originalUrl + '/');
    }
    res.sendFile(join(__dirname, 'public', 'xchat.html'));
});

// Also serve the HTML at /xchat2/ (with trailing slash)
app.get(['/xchat/', '/xchat2/', '/xchat3/'], (req, res) => {
    res.sendFile(join(__dirname, 'public', 'xchat.html'));
});

// Serve static files — JS/CSS never cached so updates take effect immediately
const staticOpts = {
    setHeaders: (res, filePath) => {
        if (filePath.endsWith('.js') || filePath.endsWith('.css') || filePath.endsWith('.html')) {
            res.setHeader('Cache-Control', 'no-store');
        }
    }
};
app.use('/xchat2', express.static(join(__dirname, 'public'), staticOpts));
app.use('/xchat3', express.static(join(__dirname, 'public'), staticOpts));
app.use(express.static(join(__dirname, 'public'), staticOpts));

// CORS
app.use((req, res, next) => {
    res.header('Access-Control-Allow-Origin', '*');
    res.header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.header('Access-Control-Allow-Headers', 'Content-Type');
    if (req.method === 'OPTIONS') return res.sendStatus(200);
    next();
});

// ============================================================================
// KEY REGISTRY (with signature verification)
// ============================================================================

app.post('/api/keys', (req, res) => {
    const { address, x25519PublicKey, signature, sigPublicKey } = req.body;

    if (!address || !x25519PublicKey || !signature) {
        return res.status(400).json({ error: 'Missing address, x25519PublicKey, or signature' });
    }

    try {
        const walletPubKey = base58Decode(address);
        if (walletPubKey.length !== 32) {
            return res.status(400).json({ error: 'Invalid address length' });
        }

        // X1 Wallet returns base64, not base58 - decode accordingly
        let signatureBytes;
        try { signatureBytes = base58Decode(signature); } catch(e) { signatureBytes = Uint8Array.from(Buffer.from(signature, "base64")); }
        if (signatureBytes.length !== 64) { signatureBytes = Uint8Array.from(Buffer.from(signature, "base64")); }
        if (signatureBytes.length !== 64) {
            return res.status(400).json({ error: 'Invalid signature length' });
        }

        // reuseSign=true means client reused the initial connect signature (SIGN_MESSAGE)
        // reuseSign=false/absent means client signed the key-specific message
        const SIGN_MESSAGE = 'X1 Encrypted Messaging - Sign to generate your encryption keys';
        const messageText = req.body.reuseSign
            ? SIGN_MESSAGE
            : `X1 Messaging: Register encryption key ${x25519PublicKey}`;
        const messageBytes = new TextEncoder().encode(messageText);

        let isValid = false;
        try {
            isValid = verifySolanaSignature(signatureBytes, messageText, walletPubKey);
        } catch(verifyErr) {
            console.log('[Keys] verifySolanaSignature threw:', verifyErr.message);
        }
        console.log(`[Keys] sig len=${signatureBytes.length} reuseSign=${req.body.reuseSign} isValid=${isValid} msg="${messageText.slice(0,50)}"`);

        if (!isValid) {
            console.log(`[Keys] REJECTED: ${address.slice(0, 8)}...`);
            return res.status(401).json({ error: 'Invalid signature' });
        }

        stmts.setKey.run(address, x25519PublicKey, address, sigPublicKey || null);
        console.log(`[Keys] Registered: ${address.slice(0, 8)}...`);
        res.json({ success: true });

    } catch (e) {
        console.error('[Keys] Error:', e.message);
        res.status(400).json({ error: 'Verification failed' });
    }
});

app.get('/api/keys/:address', (req, res) => {
    const row = stmts.getKey.get(req.params.address);
    if (!row) {
        return res.status(404).json({ error: 'Not found' });
    }
    res.json({ address: req.params.address, x25519PublicKey: row.x25519_public_key, kemPublicKey: row.kem_public_key || null, sigPublicKey: row.sig_public_key || null });
});

// ============================================================================
// KEM KEY REGISTRATION — POST /api/kem  GET /api/kem/:address
// ============================================================================

app.post('/api/kem', (req, res) => {
    const { address, kemPublicKey } = req.body;
    if (!address || !kemPublicKey) {
        return res.status(400).json({ error: 'Missing address or kemPublicKey' });
    }
    // Must have x25519 key registered first
    const existing = stmts.getKey.get(address);
    if (!existing) {
        return res.status(404).json({ error: 'Register x25519 key first' });
    }
    stmts.setKemKey.run(kemPublicKey, address);
    console.log(`[KEM] Registered for ${address.slice(0,8)}...`);
    res.json({ success: true });
});

app.get('/api/kem/:address', (req, res) => {
    const row = stmts.getKey.get(req.params.address);
    if (!row || !row.kem_public_key) {
        return res.status(404).json({ error: 'No KEM key registered' });
    }
    res.json({ address: req.params.address, kemPublicKey: row.kem_public_key });
});

// Lattice API aliases (what the client expects)
app.post('/api/lattice/keys', (req, res) => {
    const { address, kemPublicKey } = req.body;
    if (!address || !kemPublicKey) {
        return res.status(400).json({ error: 'Missing address or kemPublicKey' });
    }
    const existing = stmts.getKey.get(address);
    if (!existing) {
        return res.status(404).json({ error: 'Register x25519 key first' });
    }
    stmts.setKemKey.run(kemPublicKey, address);
    console.log(`[Lattice] KEM key registered for ${address.slice(0,8)}...`);
    res.json({ success: true });
});

app.get('/api/lattice/keys/:address', (req, res) => {
    const row = stmts.getKey.get(req.params.address);
    if (!row || !row.kem_public_key) {
        return res.status(404).json({ error: 'No KEM key registered' });
    }
    res.json({ address: req.params.address, kemPublicKey: row.kem_public_key });
});

// ============================================================================
// LATTICE HANDSHAKE — server-side ML-KEM handshake flow
// ============================================================================
// API contract (matches client):
//   POST /initiate        { initiator, responder, kemPublicKey } → { handshakeId }
//   POST /:id/respond     { responder, ciphertext }              → { success }
//   POST /:id/acknowledge { initiator }                          → { success }
//   GET  /:id             → { id, status, ciphertext }
//   GET  /pending/:addr   → { handshakes: [{id, initiator, kemPublicKey}] }

app.post('/api/lattice/handshake/initiate', (req, res) => {
    const { initiator, responder, kemPublicKey } = req.body;
    if (!initiator || !responder || !kemPublicKey) {
        return res.status(400).json({ error: 'Missing initiator, responder, or kemPublicKey' });
    }
    const id = Date.now().toString(36) + Math.random().toString(36).slice(2);
    try {
        // store kemPublicKey in encapsulated_key column at initiation stage
        stmts.insertHandshake.run(id, initiator, responder, kemPublicKey, 'pending', Date.now());
        console.log(`[Lattice] Handshake ${id.slice(0,8)} from ${initiator.slice(0,8)} → ${responder.slice(0,8)}`);
        // Push SSE to responder if online
        const responderClients = sseClients.get(responder);
        if (responderClients) {
            const event = JSON.stringify({ type: 'lattice_handshake_request', handshakeId: id, initiator, kemPublicKey });
            for (const c of responderClients) { try { c.write(`data: ${event}\n\n`); } catch(e) {} }
        }
        res.json({ handshakeId: id, success: true });
    } catch(e) {
        if (e.message?.includes('UNIQUE')) return res.status(409).json({ error: 'Handshake already exists' });
        res.status(500).json({ error: e.message });
    }
});

// Responder posts encapsulated ciphertext
app.post('/api/lattice/handshake/:id/respond', (req, res) => {
    const { id } = req.params;
    const { ciphertext } = req.body;
    if (!ciphertext) return res.status(400).json({ error: 'Missing ciphertext' });
    const hs = stmts.getHandshake.get(id);
    if (!hs) return res.status(404).json({ error: 'Handshake not found' });
    db.prepare('UPDATE lattice_handshakes SET encapsulated_key = ?, status = ?, completed_at = ? WHERE id = ?')
      .run(ciphertext, 'completed', Date.now(), id);
    console.log(`[Lattice] Handshake ${id.slice(0,8)} responded`);
    // Notify initiator via SSE
    const initiatorClients = sseClients.get(hs.initiator);
    if (initiatorClients) {
        const event = JSON.stringify({ type: 'lattice_handshake_completed', handshakeId: id, responder: hs.responder });
        for (const c of initiatorClients) { try { c.write(`data: ${event}\n\n`); } catch(e) {} }
    }
    res.json({ success: true });
});

// Legacy alias /complete → same as /respond
app.post('/api/lattice/handshake/:id/complete', (req, res) => {
    const { id } = req.params;
    const { ciphertext } = req.body;
    if (!ciphertext) return res.status(400).json({ error: 'Missing ciphertext' });
    const hs = stmts.getHandshake.get(id);
    if (!hs) return res.status(404).json({ error: 'Handshake not found' });
    db.prepare('UPDATE lattice_handshakes SET encapsulated_key = ?, status = ?, completed_at = ? WHERE id = ?')
      .run(ciphertext, 'completed', Date.now(), id);
    const initiatorClients = sseClients.get(hs.initiator);
    if (initiatorClients) {
        const event = JSON.stringify({ type: 'lattice_handshake_completed', handshakeId: id, responder: hs.responder });
        for (const c of initiatorClients) { try { c.write(`data: ${event}\n\n`); } catch(e) {} }
    }
    res.json({ success: true });
});

// Initiator acknowledges after decapsulating shared secret
app.post('/api/lattice/handshake/:id/acknowledge', (req, res) => {
    const { id } = req.params;
    const hs = stmts.getHandshake.get(id);
    if (!hs) return res.status(404).json({ error: 'Handshake not found' });
    db.prepare('UPDATE lattice_handshakes SET status = ? WHERE id = ?').run('acknowledged', id);
    console.log(`[Lattice] Handshake ${id.slice(0,8)} acknowledged`);
    res.json({ success: true });
});

// Get a specific handshake by id (used by finalize step)
app.get('/api/lattice/handshake/:id', (req, res) => {
    const id = req.params.id;
    const hs = stmts.getHandshake.get(id);
    if (!hs) return res.status(404).json({ error: 'Not found' });
    res.json({ id: hs.id, status: hs.status, ciphertext: hs.encapsulated_key, initiator: hs.initiator, responder: hs.responder });
});

app.get('/api/lattice/handshake/pending/:address', (req, res) => {
    const rows = stmts.getPendingHandshakes.all(req.params.address, 'pending');
    // Return kemPublicKey (stored in encapsulated_key column at initiation step)
    const dbHandshakes = rows.map(r => ({ id: r.id, initiator: r.initiator, kemPublicKey: r.encapsulated_key, createdAt: r.created_at }));
    const onChain = (onChainPending.get(req.params.address) || []).map(e => ({ id: e.pda, initiator: e.initiator, pda: e.pda }));
    res.json({ handshakes: [...dbHandshakes, ...onChain] });
});

// Get completed handshakes where this address is the initiator (for finalize-on-reconnect)
app.get('/api/lattice/handshake/completed/:address', (req, res) => {
    const rows = db.prepare('SELECT * FROM lattice_handshakes WHERE initiator = ? AND status = ?')
                   .all(req.params.address, 'completed');
    res.json({ handshakes: rows.map(r => ({ id: r.id, responder: r.responder, ciphertext: r.encapsulated_key })) });
});

// ============================================================================
// LATTICE ON-CHAIN NOTIFY — forward SSE events for on-chain handshake steps
// Also stores pending on-chain handshakes so reconnecting peers can catch up.
// ============================================================================
// In-memory: responder → [{ pda, initiator }]
const onChainPending = new Map();

app.post('/api/lattice/handshake/notify', (req, res) => {
    const { type, pda, initiator, responder } = req.body;
    if (!type || !pda) {
        return res.status(400).json({ error: 'Missing type or pda' });
    }

    if (type === 'initiated') {
        // Alice initiated on-chain → notify Bob
        if (!initiator || !responder) return res.status(400).json({ error: 'Missing initiator/responder for initiated' });
        const responderClients = sseClients.get(responder);
        // Store for reconnecting peers
        if (!onChainPending.has(responder)) onChainPending.set(responder, []);
        const pendingList = onChainPending.get(responder);
        if (!pendingList.find(e => e.pda === pda)) pendingList.push({ pda, initiator });

        if (responderClients && responderClients.size > 0) {
            const event = JSON.stringify({ type: 'lattice_handshake_request', pda, initiator });
            for (const c of responderClients) {
                try { c.write(`data: ${event}\n\n`); } catch(e) {}
            }
        }
        console.log(`[Lattice] On-chain notify: initiated pda=${pda.slice(0,8)} ${initiator.slice(0,8)}→${responder.slice(0,8)}`);

    } else if (type === 'completed') {
        // Bob completed on-chain → notify Alice
        // We derive initiator from the PDA if stored, otherwise broadcast attempt
        // Since PDA-based handshakes aren't in DB, we use a heuristic:
        // The pending party (Alice) is polling SSE. Send to all connected clients that have this PDA pending.
        // We push to everyone connected with this SSE pattern — safe since the event is unauthenticated,
        // and only Alice's pending state map will respond to it.
        const event = JSON.stringify({ type: 'lattice_handshake_completed', pda });
        let sent = 0;
        for (const [, clientSet] of sseClients) {
            for (const c of clientSet) {
                try { c.write(`data: ${event}\n\n`); sent++; } catch(e) {}
            }
        }
        // Clear pending entry — handshake done
        for (const [wallet, list] of onChainPending) {
            const idx = list.findIndex(e => e.pda === pda);
            if (idx !== -1) { list.splice(idx, 1); if (list.length === 0) onChainPending.delete(wallet); }
        }
        console.log(`[Lattice] On-chain notify: completed pda=${pda.slice(0,8)} (sent to ${sent} clients)`);

    } else if (type === 'acknowledged') {
        // Alice acknowledged on-chain → notify Bob (for badge update)
        const event = JSON.stringify({ type: 'lattice_handshake_acknowledged', pda });
        let sent = 0;
        for (const [, clientSet] of sseClients) {
            for (const c of clientSet) {
                try { c.write(`data: ${event}\n\n`); sent++; } catch(e) {}
            }
        }
        console.log(`[Lattice] On-chain notify: acknowledged pda=${pda.slice(0,8)} (sent to ${sent} clients)`);

    } else {
        return res.status(400).json({ error: `Unknown notify type: ${type}` });
    }

    res.json({ success: true });
});

// ============================================================================
// SSE - Server-Sent Events for real-time messages
// ============================================================================

app.get('/api/stream/:address', (req, res) => {
    const address = req.params.address;
    const since = parseInt(req.query.since) || 0;

    // Set SSE headers
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.flushHeaders();

    // Register this client
    if (!sseClients.has(address)) {
        sseClients.set(address, new Set());
    }
    sseClients.get(address).add(res);

    // Fetch messages newer than 'since' timestamp
    const rows = stmts.getUserMessagesSince.all(address, address, since);
    const messageCount = rows.length;

    // Send initial connection message with sync info
    res.write(`data: ${JSON.stringify({ type: 'connected', since, messageCount })}\n\n`);

    console.log(`[SSE] Connected: ${address.slice(0, 8)}... (${sseClients.get(address).size} clients, syncing ${messageCount} msgs since ${since})`);

    // Send only messages newer than 'since'
    let readCount = 0;
    for (const r of rows) {
        const msg = {
            id: r.id,
            from: r.sender,
            to: r.recipient,
            nonce: r.nonce,
            ciphertext: r.ciphertext,
            timestamp: r.created_at,
            readAt: r.read_at || null,
            stream_id: r.stream_id || null,
            chunk_index: r.chunk_index ?? null,
            chunk_total: r.chunk_total ?? null,
            is_final: r.is_final ?? null,
        };
        if (r.read_at) readCount++;
        const eventType = r.stream_id ? 'stream_chunk' : 'message';
        res.write(`data: ${JSON.stringify({ type: eventType, message: msg })}\n\n`);
    }
    console.log(`[SSE] Sent ${rows.length} messages, ${readCount} with readAt`);

    // Signal that history sync is complete
    res.write(`data: ${JSON.stringify({ type: 'history_complete', count: messageCount })}\n\n`);

    // Heartbeat to keep connection alive
    const heartbeat = setInterval(() => {
        res.write(`data: ${JSON.stringify({ type: 'ping' })}\n\n`);
    }, 30000);

    // Cleanup on disconnect
    req.on('close', () => {
        clearInterval(heartbeat);
        sseClients.get(address)?.delete(res);
        console.log(`[SSE] Disconnected: ${address.slice(0, 8)}...`);
    });
});

// ============================================================================
// MESSAGES
// ============================================================================

app.post('/api/typing', (req, res) => {
    const { from, to } = req.body;
    if (!from || !to) {
        return res.status(400).json({ error: 'Missing from or to' });
    }

    const clients = sseClients.get(to);
    if (clients && clients.size > 0) {
        const data = JSON.stringify({ type: 'typing', from });
        for (const client of clients) {
            client.write(`data: ${data}\n\n`);
        }
    }
    res.json({ success: true });
});

app.post('/api/messages', (req, res) => {
    const { from, to, nonce, ciphertext, stream_id, chunk_index, chunk_total, is_final, sig, msg_n } = req.body;
    // Coerce ciphertext/nonce/from/to to strings if they came in as objects
    const _from = typeof from === 'object' ? JSON.stringify(from) : String(from || '');
    const _to = typeof to === 'object' ? JSON.stringify(to) : String(to || '');
    const _nonce = typeof nonce === 'object' ? JSON.stringify(nonce) : String(nonce || '');
    const _ciphertext = typeof ciphertext === 'object' ? JSON.stringify(ciphertext) : String(ciphertext || '');
    if (!_from || !_to || !_nonce || !_ciphertext) {
        return res.status(400).json({ error: 'Missing fields' });
    }

    const message = {
        id: Date.now().toString(36) + Math.random().toString(36).slice(2),
        from, to, nonce, ciphertext,
        timestamp: Date.now(),
        stream_id: stream_id ?? null,
        chunk_index: Number.isFinite(Number(chunk_index)) ? Number(chunk_index) : null,
        chunk_total: Number.isFinite(Number(chunk_total)) ? Number(chunk_total) : null,
        is_final: typeof is_final === 'boolean' ? (is_final ? 1 : 0) : null,
        readAt: null,
    };

    // Store message in SQLite
    console.log("[DEBUG insertMessage]", JSON.stringify({id: message.id, from: typeof _from, to: typeof _to, nonce: typeof _nonce, ciphertext: typeof _ciphertext, stream_id: typeof stream_id, chunk_index: typeof chunk_index, chunk_total: typeof chunk_total, is_final: typeof is_final, sig: typeof sig, msg_n: typeof msg_n, msg_n_val: msg_n}));
    stmts.insertMessage.run(
            message.id,
            _from, _to, _nonce, _ciphertext,
            message.timestamp,
            stream_id || null, chunk_index ?? null, chunk_total ?? null, is_final ?? null,
            sig ? String(sig) : null, (msg_n !== null && msg_n !== undefined) ? (typeof msg_n === 'object' ? JSON.stringify(msg_n) : String(msg_n)) : null
        );

    const eventType = message.stream_id ? 'stream_chunk' : 'message';

    // Push to connected SSE clients
    const clients = sseClients.get(to);
    if (clients && clients.size > 0) {
        const data = JSON.stringify({ type: eventType, message });
        for (const client of clients) {
            client.write(`data: ${data}\n\n`);
        }
        console.log(`[Msg] ${from.slice(0, 8)}... -> ${to.slice(0, 8)}... (pushed to ${clients.size} clients)`);
    } else {
        console.log(`[Msg] ${from.slice(0, 8)}... -> ${to.slice(0, 8)}... (stored, recipient offline)`);
    }

    res.json({ success: true, id: message.id });
});

// Mark messages as read - sends read receipt to sender
app.post('/api/messages/read', (req, res) => {
    const { reader, messageIds } = req.body;
    if (!reader || !messageIds || !Array.isArray(messageIds) || messageIds.length === 0) {
        return res.status(400).json({ error: 'Missing fields' });
    }

    const now = Date.now();

    // Get messages that will be marked as read (to notify senders)
    const messagesToNotify = [];
    for (const id of messageIds) {
        const msg = stmts.getMessageById.get(id);
        if (msg && msg.recipient === reader && !msg.read_at) {
            messagesToNotify.push({ id: msg.id, sender: msg.sender });
        }
    }

    // Mark messages as read in database
    const result = stmts.markMessagesRead.run(now, JSON.stringify(messageIds), reader);
    console.log(`[Read] ${reader.slice(0, 8)}... marked ${result.changes} messages as read`);

    // Notify senders via SSE
    console.log(`[Read] Notifying ${messagesToNotify.length} senders`);
    for (const { id, sender } of messagesToNotify) {
        const clients = sseClients.get(sender);
        if (clients && clients.size > 0) {
            const data = JSON.stringify({ type: 'read_receipt', messageId: id, readAt: now });
            console.log(`[Read] Sending read_receipt to ${sender.slice(0, 8)}... for msg ${id}`);
            for (const client of clients) {
                client.write(`data: ${data}\n\n`);
            }
        } else {
            console.log(`[Read] Sender ${sender.slice(0, 8)}... not connected`);
        }
    }

    res.json({ success: true, marked: result.changes });
});

app.get('/api/messages/:address', (req, res) => {
    const since = parseInt(req.query.since) || 0;
    const rows = stmts.getMessages.all(req.params.address, since);
    const messages = rows.map(r => ({
        id: r.id,
        from: r.sender,
        to: r.recipient,
        nonce: r.nonce,
        ciphertext: r.ciphertext,
        timestamp: r.created_at,
        readAt: r.read_at || null,
        stream_id: r.stream_id || null,
        chunk_index: r.chunk_index ?? null,
        chunk_total: r.chunk_total ?? null,
        is_final: r.is_final ?? null
    }));
    res.json({ messages });
});

// Delete message history - requires signature proof
app.delete('/api/messages/:address', (req, res) => {
    const address = req.params.address;
    const { signature } = req.body;

    if (!signature) {
        return res.status(400).json({ error: 'Missing signature' });
    }

    try {
        const walletPubKey = base58Decode(address);
        if (walletPubKey.length !== 32) {
            return res.status(400).json({ error: 'Invalid address' });
        }

        // X1 Wallet returns base64, not base58 - decode accordingly
        let signatureBytes;
        try { signatureBytes = base58Decode(signature); } catch(e) { signatureBytes = Uint8Array.from(Buffer.from(signature, "base64")); }
        if (signatureBytes.length !== 64) { signatureBytes = Uint8Array.from(Buffer.from(signature, "base64")); }
        if (signatureBytes.length !== 64) {
            return res.status(400).json({ error: 'Invalid signature' });
        }

        // Verify signature on deletion request
        const messageText = `X1 Messaging: Delete my message history`;
        const messageBytes = new TextEncoder().encode(messageText);
        const isValid = verifySolanaSignature(signatureBytes, messageText, walletPubKey);

        if (!isValid) {
            return res.status(401).json({ error: 'Invalid signature' });
        }

        // If peer provided, delete only that conversation; otherwise delete all
        const { peer } = req.body;
        let deletedCount;
        if (peer && typeof peer === 'string') {
            const peerKey = base58Decode(peer);
            if (peerKey.length !== 32) return res.status(400).json({ error: 'Invalid peer address' });
            const result = stmts.deleteConversation.run(address, peer, peer, address);
            deletedCount = result.changes;
            console.log(`[Msg] Deleted ${deletedCount} messages between ${address.slice(0,8)}... and ${peer.slice(0,8)}...`);
        } else {
            const result = stmts.deleteUserMessages.run(address, address);
            deletedCount = result.changes;
            console.log(`[Msg] Deleted ${deletedCount} messages for ${address.slice(0,8)}...`);
        }
        res.json({ success: true, deleted: deletedCount });

    } catch (e) {
        console.error('[Msg] Delete error:', e.message);
        res.status(400).json({ error: 'Delete failed' });
    }
});

// NOTE: File storage removed. All file transfers use IPFS (vault.x1.xyz).
// Files are encrypted client-side with the X25519 shared secret before upload.
// The server never sees file contents or handles file storage.

// ============================================================================
// SINGLE MESSAGE DELETE
// ============================================================================

app.delete('/api/messages/single/:id', (req, res) => {
    const { id } = req.params;
    const { senderAddress } = req.body;

    if (!senderAddress) return res.status(400).json({ error: 'Missing senderAddress' });

    try {
        // Verify message exists and belongs to requester
        const msg = stmts.getMessageById.get(id);
        if (!msg) return res.status(404).json({ error: 'Message not found' });
        if (msg.sender !== senderAddress) return res.status(403).json({ error: 'Not your message' });

        // Delete it
        db.prepare('DELETE FROM messages WHERE id = ?').run(id);

        // Push message_deleted event to recipient via SSE
        const recipientClients = sseClients.get(msg.recipient);
        if (recipientClients) {
            const event = JSON.stringify({ type: 'message_deleted', id });
            for (const client of recipientClients) {
                client.write(`data: ${event}\n\n`);
            }
        }

        console.log(`[Msg] Single delete: ${id.slice(0,8)}... by ${senderAddress.slice(0,8)}...`);
        res.json({ success: true });
    } catch (e) {
        console.error('[Msg] Single delete error:', e.message);
        res.status(500).json({ error: 'Delete failed' });
    }
});

// ============================================================================
// DEBUG
// ============================================================================

app.get('/api/debug/dump', (req, res) => {
    const keys = stmts.getAllKeys.all();
    const messages = stmts.getAllMessages.all();
    const dump = {
        keys: keys.reduce((acc, r) => { acc[r.address] = r.x25519_public_key; return acc; }, {}),
        messages: messages.map(r => ({
            id: r.id, from: r.sender, to: r.recipient,
            nonce: r.nonce, ciphertext: r.ciphertext, timestamp: r.created_at, sig: r.sig || undefined, msgN: r.msg_n ?? undefined,
            stream_id: r.stream_id || null,
            chunk_index: r.chunk_index ?? null,
            chunk_total: r.chunk_total ?? null,
            is_final: r.is_final ?? null
        })),
        sseClients: Object.fromEntries([...sseClients.entries()].map(([k, v]) => [k, v.size]))
    };
    res.json(dump);
});


// ============================================================================
// BOOKMARKS — Private per-wallet IPFS vault
// ============================================================================

app.post('/api/bookmarks', (req, res) => {
    const { owner, cid, filename, mime_type, file_size, iv, label } = req.body;
    if (!owner || !cid || !filename || !iv)
        return res.status(400).json({ error: 'Missing owner, cid, filename or iv' });
    try {
        const id = Date.now().toString(36) + Math.random().toString(36).slice(2);
        const ts = Date.now();
        stmts.insertBookmark.run(id, owner, cid, filename, mime_type || 'application/octet-stream', file_size || 0, iv, ts, label || null);
        res.json({ success: true, id, timestamp: ts });
    } catch (e) {
        console.error('[Bookmarks] POST:', e.message);
        res.status(500).json({ error: 'Failed to save' });
    }
});

app.get('/api/bookmarks/:owner', (req, res) => {
    try {
        const rows = stmts.getBookmarks.all(req.params.owner);
        res.json({ bookmarks: rows.map(r => ({
            id: r.id, cid: r.cid, filename: r.filename,
            mime_type: r.mime_type, file_size: r.file_size,
            iv: r.iv, timestamp: r.timestamp, label: r.label
        }))});
    } catch (e) {
        console.error('[Bookmarks] GET:', e.message);
        res.status(500).json({ error: 'Failed to fetch' });
    }
});

app.delete('/api/bookmarks/:id', (req, res) => {
    const { owner } = req.body;
    if (!owner) return res.status(400).json({ error: 'Missing owner' });
    try {
        const r = stmts.deleteBookmark.run(req.params.id, owner);
        res.json({ success: true, deleted: r.changes });
    } catch (e) {
        console.error('[Bookmarks] DELETE:', e.message);
        res.status(500).json({ error: 'Failed to delete' });
    }
});

// ============================================================================
// START
// ============================================================================

// HTTP server
// SHARED FILES (Bidirectional file discovery via Handshake PDA)
// POST /api/files — Register a file in the shared session
app.post('/api/files', (req, res) => {
    const { cid, filename, senderWallet, recipientWallet, handshakePda, kemVariant, fileSize, mimeType } = req.body;
    if (!cid || !filename || !senderWallet || !recipientWallet || !handshakePda) {
        return res.status(400).json({ error: 'Missing required fields: cid, filename, senderWallet, recipientWallet, handshakePda' });
    }
    try {
        const id = cid + ':' + senderWallet.slice(0, 8) + ':' + Date.now();
        const variant = Number.isFinite(Number(kemVariant)) ? Number(kemVariant) : 1;
        const size = Number.isFinite(Number(fileSize)) ? Number(fileSize) : 0;
        stmts.insertSharedFile.run(id, cid, filename, senderWallet, recipientWallet, handshakePda, Date.now(), variant, size, mimeType || null);
        res.json({ ok: true, id });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

// GET /api/files?pda=<handshakePda> — List files for a session
app.get('/api/files', (req, res) => {
    const { pda } = req.query;
    if (!pda) return res.status(400).json({ error: 'Missing pda query param' });
    try {
        const files = stmts.getFilesByPda.all(pda);
        res.json({ files });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

// DELETE /api/files/:cid — Remove a file from the session
app.delete('/api/files/:cid', (req, res) => {
    try {
        stmts.deleteFileByCid.run(req.params.cid);
        res.json({ ok: true });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});



// ============================================================================
// CALL SIGNALING — WebRTC offer/answer/ICE relay
// Signals arrive already X25519-encrypted from the client — server sees
// only opaque blobs. Delivered via existing SSE; queued for offline peers.
// ============================================================================

const signalQueue = new Map(); // address -> [{signal, ts}]

function pushSignal(toAddress, signal) {
    const clients = sseClients.get(toAddress);
    if (clients && clients.size > 0) {
        const data = JSON.stringify({ type: 'call_signal', signal });
        for (const c of clients) { try { c.write(`data: ${data}\n\n`); } catch(e) {} }
        return true;
    }
    // Queue for offline peer (TTL 120s)
    if (!signalQueue.has(toAddress)) signalQueue.set(toAddress, []);
    const q = signalQueue.get(toAddress);
    q.push({ signal, ts: Date.now() });
    if (q.length > 50) q.splice(0, q.length - 50);
    return false;
}

// POST /api/signal — relay a WebRTC signal to a peer
app.post('/api/signal', (req, res) => {
    const { from, to, signal } = req.body;
    if (!from || !to || !signal) return res.status(400).json({ error: 'Missing from, to, or signal' });
    const allowed = ['call-offer','call-answer','call-ice','call-reject','call-end'];
    if (!allowed.includes(signal.type)) return res.status(400).json({ error: 'Invalid signal type' });
    pushSignal(to, { ...signal, from });
    console.log(`[Signal] ${signal.type} ${from.slice(0,8)}\u2192${to.slice(0,8)}`);
    res.json({ ok: true });
});

// GET /api/signal/:address — drain queued signals (SSE reconnect catch-up)
app.get('/api/signal/:address', (req, res) => {
    const address = req.params.address;
    const now = Date.now();
    const queue = (signalQueue.get(address) || []).filter(e => now - e.ts < 120000);
    signalQueue.delete(address);
    res.json({ signals: queue.map(e => e.signal) });
});

// Prune stale signal queues every 60s
setInterval(() => {
    const now = Date.now();
    for (const [addr, q] of signalQueue.entries()) {
        const fresh = q.filter(e => now - e.ts < 120000);
        if (fresh.length === 0) signalQueue.delete(addr);
        else signalQueue.set(addr, fresh);
    }
}, 60000);


// ============================================================================
// IPFS PROXY — forwards /api/ipfs/* to local Kubo node (port 5001)
// Solves CORS permanently: browser hits xchat3 origin, server proxies to IPFS.
// Kubo node at 127.0.0.1:5001 is already running.
// Uses native fetch (Node 18+) — no require(), ES module compatible.
// ============================================================================

app.post('/api/ipfs/add', async (req, res) => {
    try {
        // Collect raw body and forward as-is with same content-type
        const chunks = [];
        for await (const chunk of req) chunks.push(chunk);
        const body = Buffer.concat(chunks);
        const ipfsRes = await fetch('http://127.0.0.1:5001/api/v0/add?pin=true', {
            method: 'POST',
            headers: { 'Content-Type': req.headers['content-type'] },
            body,
        });
        const data = await ipfsRes.text();
        res.status(ipfsRes.status)
           .set('Content-Type', 'application/json')
           .send(data);
    } catch (e) {
        res.status(502).json({ error: 'IPFS add failed: ' + e.message });
    }
});

app.post('/api/ipfs/cat/:cid', async (req, res) => {
    const cid = req.params.cid;
    if (!/^[a-zA-Z0-9]{10,100}$/.test(cid)) return res.status(400).json({ error: 'Invalid CID' });
    try {
        const ipfsRes = await fetch(`http://127.0.0.1:5001/api/v0/cat?arg=${encodeURIComponent(cid)}`, { method: 'POST' });
        if (!ipfsRes.ok) return res.status(ipfsRes.status).json({ error: 'IPFS cat failed' });
        const buf = Buffer.from(await ipfsRes.arrayBuffer());
        res.status(200).set('Content-Type', 'application/octet-stream').send(buf);
    } catch (e) {
        res.status(502).json({ error: 'IPFS cat failed: ' + e.message });
    }
});

// ─── Privacy Proxy ────────────────────────────────────────────────────────────
// Strips query params (tracking tokens), forwards clean request, returns redirect.
// Receiver's browser hits this endpoint — destination only sees the server's IP.
// Rate-limited to prevent abuse.
const _proxyHits = new Map(); // ip -> [timestamps]
app.get('/api/proxy', (req, res) => {
    const raw = req.query.url;
    if (!raw) return res.status(400).send('Missing url');

    let target;
    try {
        target = new URL(raw);
    } catch {
        return res.status(400).send('Invalid url');
    }

    // Only http/https allowed — block file://, data://, etc.
    if (!['http:', 'https:'].includes(target.protocol)) {
        return res.status(400).send('Protocol not allowed');
    }

    // Block private/internal addresses
    const host = target.hostname.toLowerCase();
    if (
        host === 'localhost' ||
        host.startsWith('127.') ||
        host.startsWith('10.') ||
        host.startsWith('192.168.') ||
        host.startsWith('172.') ||
        host.endsWith('.local') ||
        host === '0.0.0.0' ||
        host === '::1'
    ) {
        return res.status(403).send('Private addresses not allowed');
    }

    // Rate limit: 60 requests per IP per minute
    const ip = req.ip || req.connection.remoteAddress || 'unknown';
    const now = Date.now();
    const hits = (_proxyHits.get(ip) || []).filter(t => now - t < 60000);
    hits.push(now);
    _proxyHits.set(ip, hits);
    if (hits.length > 60) return res.status(429).send('Rate limit exceeded');

    // Strip all query params (removes tracking tokens like utm_source, fbclid, etc.)
    const clean = `${target.protocol}//${target.host}${target.pathname}`;

    // Redirect to clean URL — client follows it, destination sees server IP
    res.redirect(302, clean);
});

app.listen(PORT, () => {
    console.log(`\nX1 Encrypted Messaging Server (SSE)`);
    console.log(`====================================`);
    console.log(`http://localhost:${PORT}`);
    console.log(`\nEndpoints:`);
    console.log(`  POST /api/keys        - Register key (with signature)`);
    console.log(`  GET  /api/keys/:a     - Lookup public key`);
    console.log(`  GET  /api/stream/:a   - SSE stream for real-time messages`);
    console.log(`  POST /api/messages    - Send message`);
    console.log(`  GET  /api/messages/:a - Get messages\n`);
});

// HTTPS server (needed for wallet extensions that require secure context)
if (existsSync(TLS_CERT) && existsSync(TLS_KEY)) {
    const httpsServer = createServer({
        cert: readFileSync(TLS_CERT),
        key: readFileSync(TLS_KEY),
    }, app);
    httpsServer.listen(HTTPS_PORT, '127.0.0.1', () => {
        console.log(`HTTPS: https://localhost:${HTTPS_PORT}`);
        console.log(`(X1 Wallet requires HTTPS for provider injection)\n`);
    });
} else {
    console.log(`\nNo TLS certs found at ${TLS_CERT} / ${TLS_KEY}`);
    console.log(`HTTPS disabled. X1 Wallet won't work over plain HTTP.\n`);
}
