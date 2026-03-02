import nacl from 'tweetnacl';
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';
import { gcm } from '@noble/ciphers/aes';
import { ed25519 } from '@noble/curves/ed25519';
import { randomBytes } from 'crypto';
import http from 'http';

const API = 'http://localhost:3099';
const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

function b58encode(buf) {
  let n = 0n;
  for (const b of buf) n = n * 256n + BigInt(b);
  let s = '';
  while (n > 0n) { s = ALPHABET[Number(n % 58n)] + s; n /= 58n; }
  for (const b of buf) { if (b === 0) s = '1' + s; else break; }
  return s || '1';
}

function b58decode(str) {
  let n = 0n;
  for (const c of str) { const v = ALPHABET.indexOf(c); if (v < 0) throw new Error('bad b58'); n = n * 58n + BigInt(v); }
  const bytes = [];
  while (n > 0n) { bytes.unshift(Number(n & 0xffn)); n >>= 8n; }
  for (const c of str) { if (c === '1') bytes.unshift(0); else break; }
  return new Uint8Array(bytes);
}

async function fetchJson(path, opts = {}) {
  return new Promise((resolve, reject) => {
    const url = new URL(API + path);
    const req = http.request({ hostname: url.hostname, port: url.port, path: url.pathname + url.search, method: opts.method || 'GET', headers: { 'Content-Type': 'application/json' } }, res => {
      let d = ''; res.on('data', c => d += c); res.on('end', () => { try { resolve(JSON.parse(d)); } catch { resolve(d); } });
    });
    req.on('error', reject);
    if (opts.body) req.write(opts.body);
    req.end();
  });
}

function deriveKeys(seed) {
  const kp = nacl.sign.keyPair.fromSeed(seed);
  const address = b58encode(kp.publicKey);
  const sig = nacl.sign.detached(new TextEncoder().encode('X1 Encrypted Messaging - Sign to generate your encryption keys'), kp.secretKey);
  const x25519Seed = hkdf(sha256, sig, undefined, 'x1-msg-v1-x25519', 32);
  const x25519 = nacl.box.keyPair.fromSecretKey(x25519Seed);
  return { kp, address, x25519, x25519Seed };
}

async function register(keys) {
  const pubB58 = b58encode(keys.x25519.publicKey);
  const regMsg = `X1 Messaging: Register encryption key ${pubB58}`;
  const sig = nacl.sign.detached(new TextEncoder().encode(regMsg), keys.kp.secretKey);
  const r = await fetchJson('/api/keys', { method: 'POST', body: JSON.stringify({ address: keys.address, x25519PublicKey: pubB58, signature: b58encode(sig) }) });
  console.log(`  Register ${keys.address.slice(0,8)}: ${r.success ? 'OK' : JSON.stringify(r)}`);
}

function sessionKey(ourX25519Seed, theirX25519Pub) {
  const shared = nacl.scalarMult(ourX25519Seed, theirX25519Pub);
  return hkdf(sha256, shared, undefined, 'x1-msg-v1-session', 32);
}

function encrypt(key, plaintext) {
  const nonce = randomBytes(12);
  const cipher = gcm(key, nonce);
  const ct = cipher.encrypt(plaintext);
  return { nonce: b58encode(nonce), ciphertext: b58encode(ct) };
}

function decrypt(key, nonceB58, ctB58) {
  const nonce = b58decode(nonceB58);
  const ct = b58decode(ctB58);
  return gcm(key, nonce).decrypt(ct);
}

async function main() {
  console.log('=== xChat Streaming E2E Test ===\n');
  
  // Create sender and receiver
  const sender = deriveKeys(randomBytes(32));
  const receiver = deriveKeys(randomBytes(32));
  console.log(`Sender:   ${sender.address.slice(0,12)}...`);
  console.log(`Receiver: ${receiver.address.slice(0,12)}...\n`);
  
  await register(sender);
  await register(receiver);
  
  const sKey = sessionKey(sender.x25519Seed, receiver.x25519.publicKey);
  const rKey = sessionKey(receiver.x25519Seed, sender.x25519.publicKey);
  
  // Verify shared secrets match
  console.log(`  Shared secrets match: ${Buffer.from(sKey).equals(Buffer.from(rKey))}\n`);
  
  // Connect receiver to SSE
  const received = [];
  let sseReady = false;
  
  const ssePromise = new Promise((resolve) => {
    const url = new URL(`${API}/api/stream/${receiver.address}?since=${Date.now()}`);
    http.get({ hostname: url.hostname, port: url.port, path: url.pathname + url.search, headers: { Accept: 'text/event-stream' } }, res => {
      let buf = '';
      res.on('data', chunk => {
        buf += chunk.toString();
        const lines = buf.split('\n');
        buf = lines.pop() || '';
        for (const line of lines) {
          if (!line.startsWith('data:')) continue;
          try {
            const data = JSON.parse(line.slice(5).trim());
            if (data.type === 'connected') { sseReady = true; return; }
            if (data.type === 'stream_chunk' || data.type === 'message') {
              received.push(data);
              console.log(`  SSE event: type=${data.type} chunk_index=${data.message?.chunk_index ?? 'N/A'} is_final=${data.message?.is_final ?? 'N/A'} stream_id=${(data.message?.stream_id || 'none').slice(0,12)}`);
            }
          } catch {}
        }
      });
      // Timeout after 10s
      setTimeout(() => { res.destroy(); resolve(); }, 10000);
    });
  });
  
  // Wait for SSE ready
  while (!sseReady) await new Promise(r => setTimeout(r, 100));
  console.log('  SSE connected\n');
  
  // Send streaming message
  const plaintext = 'STREAMING TEST: The quick brown fox jumps over the lazy dog. '.repeat(5);
  const ptBytes = new TextEncoder().encode(plaintext);
  const CHUNK_SIZE = 120;
  const totalChunks = Math.ceil(ptBytes.length / CHUNK_SIZE);
  const streamId = b58encode(randomBytes(12)) + '-' + Date.now().toString(36);
  
  console.log(`Sending ${totalChunks} chunks (${ptBytes.length} bytes, stream_id=${streamId.slice(0,12)}...):\n`);
  
  for (let i = 0; i < totalChunks; i++) {
    const start = i * CHUNK_SIZE;
    const end = Math.min(start + CHUNK_SIZE, ptBytes.length);
    const chunkBytes = ptBytes.slice(start, end);
    const { nonce, ciphertext } = encrypt(sKey, chunkBytes);
    
    const r = await fetchJson('/api/messages', {
      method: 'POST',
      body: JSON.stringify({
        from: sender.address,
        to: receiver.address,
        nonce,
        ciphertext,
        stream_id: streamId,
        chunk_index: i,
        chunk_total: totalChunks,
        is_final: i === totalChunks - 1,
      }),
    });
    console.log(`  Sent chunk ${i}/${totalChunks-1}: ${r.success ? 'OK' : JSON.stringify(r)}`);
    await new Promise(r => setTimeout(r, 100));
  }
  
  // Wait for SSE to receive everything
  console.log('\nWaiting for SSE events...');
  await new Promise(r => setTimeout(r, 3000));
  
  // Analyze results
  console.log(`\n=== Results ===`);
  console.log(`Total SSE events received: ${received.length}`);
  
  const streamChunks = received.filter(e => e.type === 'stream_chunk');
  const messageEvents = received.filter(e => e.type === 'message');
  console.log(`  stream_chunk events: ${streamChunks.length}`);
  console.log(`  message events: ${messageEvents.length}`);
  
  if (streamChunks.length !== totalChunks) {
    console.log(`  FAIL: Expected ${totalChunks} stream_chunks, got ${streamChunks.length}`);
  }
  
  // Decrypt and reassemble
  const decrypted = new Map();
  for (const evt of streamChunks) {
    const msg = evt.message;
    const pt = decrypt(rKey, msg.nonce, msg.ciphertext);
    decrypted.set(msg.chunk_index, new TextDecoder().decode(pt));
    console.log(`  Chunk ${msg.chunk_index}: "${new TextDecoder().decode(pt).slice(0,40)}..." (${pt.length} bytes)`);
  }
  
  // Reassemble in order
  const assembled = [];
  for (let i = 0; i < totalChunks; i++) {
    if (!decrypted.has(i)) { console.log(`  FAIL: Missing chunk ${i}`); break; }
    assembled.push(decrypted.get(i));
  }
  const result = assembled.join('');
  
  console.log(`\nOriginal length: ${plaintext.length}`);
  console.log(`Assembled length: ${result.length}`);
  console.log(`Match: ${result === plaintext}`);
  
  // Check for duplicates
  const indices = streamChunks.map(e => e.message.chunk_index);
  const uniqueIndices = new Set(indices);
  console.log(`Duplicate chunks: ${indices.length !== uniqueIndices.size}`);
  
  // Check is_final
  const finals = streamChunks.filter(e => e.message.is_final);
  console.log(`is_final count: ${finals.length} (expected 1)`);
  
  const pass = result === plaintext && streamChunks.length === totalChunks && indices.length === uniqueIndices.size && finals.length === 1;
  console.log(`\n${pass ? '✅ PASS' : '❌ FAIL'}`);
  
  process.exit(pass ? 0 : 1);
}

main().catch(e => { console.error(e); process.exit(1); });
