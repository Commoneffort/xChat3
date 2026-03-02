import nacl from 'tweetnacl';
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';
import { gcm } from '@noble/ciphers/aes';
import { randomBytes } from 'crypto';
import http from 'http';

const API = 'http://localhost:3099';
const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

function b58encode(buf) {
  let n = 0n; for (const b of buf) n = n * 256n + BigInt(b);
  let s = ''; while (n > 0n) { s = ALPHABET[Number(n % 58n)] + s; n /= 58n; }
  for (const b of buf) { if (b === 0) s = '1' + s; else break; }
  return s || '1';
}
function b58decode(str) {
  let n = 0n; for (const c of str) { n = n * 58n + BigInt(ALPHABET.indexOf(c)); }
  const bytes = []; while (n > 0n) { bytes.unshift(Number(n & 0xffn)); n >>= 8n; }
  for (const c of str) { if (c === '1') bytes.unshift(0); else break; }
  return new Uint8Array(bytes);
}

async function fetchJson(path, opts = {}) {
  return new Promise((resolve, reject) => {
    const url = new URL(API + path);
    const req = http.request({ hostname: url.hostname, port: url.port, path: url.pathname + url.search, method: opts.method || 'GET', headers: { 'Content-Type': 'application/json' } }, res => {
      let d = ''; res.on('data', c => d += c); res.on('end', () => { try { resolve(JSON.parse(d)); } catch { resolve(d); } });
    });
    req.on('error', reject); if (opts.body) req.write(opts.body); req.end();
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
  await fetchJson('/api/keys', { method: 'POST', body: JSON.stringify({ address: keys.address, x25519PublicKey: pubB58, signature: b58encode(sig) }) });
}

function getSessionKey(ourX25519Seed, theirX25519Pub) {
  const shared = nacl.scalarMult(ourX25519Seed, theirX25519Pub);
  return hkdf(sha256, shared, undefined, 'x1-msg-v1-session', 32);
}

function encrypt(key, text) {
  const nonce = randomBytes(12);
  const ct = gcm(key, nonce).encrypt(new TextEncoder().encode(text));
  return { nonce: b58encode(nonce), ciphertext: b58encode(ct) };
}

function decrypt(key, nonceB58, ctB58) {
  return new TextDecoder().decode(gcm(key, b58decode(nonceB58)).decrypt(b58decode(ctB58)));
}

async function main() {
  console.log('=== xChat Streaming E2E Test v2 (plugin-like: unknown chunkTotal) ===\n');
  
  const sender = deriveKeys(randomBytes(32));
  const receiver = deriveKeys(randomBytes(32));
  await register(sender); await register(receiver);
  
  const sKey = getSessionKey(sender.x25519Seed, receiver.x25519.publicKey);
  const rKey = getSessionKey(receiver.x25519Seed, sender.x25519.publicKey);
  console.log(`Shared secrets match: ${Buffer.from(sKey).equals(Buffer.from(rKey))}`);
  
  // Connect receiver SSE
  const received = [];
  let sseReady = false;
  const ssePromise = new Promise((resolve) => {
    const url = new URL(`${API}/api/stream/${receiver.address}?since=${Date.now()}`);
    http.get({ hostname: url.hostname, port: url.port, path: url.pathname + url.search, headers: { Accept: 'text/event-stream' } }, res => {
      let buf = '';
      res.on('data', chunk => {
        buf += chunk.toString();
        const lines = buf.split('\n'); buf = lines.pop() || '';
        for (const line of lines) {
          if (!line.startsWith('data:')) continue;
          try {
            const data = JSON.parse(line.slice(5).trim());
            if (data.type === 'connected') { sseReady = true; return; }
            if (data.type === 'stream_chunk' || data.type === 'message') received.push(data);
          } catch {}
        }
      });
      setTimeout(() => { res.destroy(); resolve(); }, 15000);
    });
  });
  
  while (!sseReady) await new Promise(r => setTimeout(r, 50));
  console.log('SSE connected\n');
  
  // Simulate plugin behavior: send chunks with chunkTotal=999, final has correct total
  const plaintext = 'The quick brown fox jumps over the lazy dog. She planted a garden the year everything fell apart. Not because she believed in metaphors, but because dirt under her fingernails felt like the only honest thing left. Each morning she knelt in rows of tomatoes.';
  const CHUNK_SIZE = 120; // characters, not bytes
  const streamId = b58encode(randomBytes(12)) + '-' + Date.now().toString(36);
  
  let sentChars = 0;
  let chunkIdx = 0;
  const chunks = [];
  
  // Simulate onPartialReply calls - split into CHUNK_SIZE character chunks
  while (sentChars + CHUNK_SIZE <= plaintext.length) {
    const chunkText = plaintext.slice(sentChars, sentChars + CHUNK_SIZE);
    chunks.push({ text: chunkText, index: chunkIdx, isFinal: false });
    chunkIdx++;
    sentChars += CHUNK_SIZE;
  }
  
  // Final chunk with remaining text
  const remaining = plaintext.slice(sentChars);
  if (remaining.length > 0) {
    chunks.push({ text: remaining, index: chunkIdx, isFinal: true });
    chunkIdx++;
  }
  
  const totalChunks = chunks.length;
  console.log(`Sending ${totalChunks} chunks (${plaintext.length} chars):\n`);
  
  for (const chunk of chunks) {
    const { nonce, ciphertext } = encrypt(sKey, chunk.text);
    const r = await fetchJson('/api/messages', {
      method: 'POST',
      body: JSON.stringify({
        from: sender.address, to: receiver.address, nonce, ciphertext,
        stream_id: streamId,
        chunk_index: chunk.index,
        chunk_total: chunk.isFinal ? totalChunks : 999,  // plugin sends 999 for non-final
        is_final: chunk.isFinal,
      }),
    });
    console.log(`  Chunk ${chunk.index}: "${chunk.text.slice(0,40)}..." final=${chunk.isFinal} total=${chunk.isFinal ? totalChunks : 999} -> ${r.success ? 'OK' : JSON.stringify(r)}`);
    await new Promise(r => setTimeout(r, 100));
  }
  
  await new Promise(r => setTimeout(r, 3000));
  
  // Verify
  console.log(`\n=== Results ===`);
  const streamChunks = received.filter(e => e.type === 'stream_chunk');
  console.log(`stream_chunk events: ${streamChunks.length} (expected ${totalChunks})`);
  console.log(`message events: ${received.filter(e => e.type === 'message').length} (expected 0)`);
  
  // Decrypt + reassemble
  const decrypted = new Map();
  for (const evt of streamChunks) {
    const msg = evt.message;
    const pt = decrypt(rKey, msg.nonce, msg.ciphertext);
    decrypted.set(msg.chunk_index, pt);
  }
  
  const assembled = [];
  for (let i = 0; i < totalChunks; i++) {
    if (!decrypted.has(i)) { console.log(`Missing chunk ${i}`); break; }
    assembled.push(decrypted.get(i));
  }
  const result = assembled.join('');
  
  console.log(`\nOriginal:  "${plaintext.slice(0,60)}..." (${plaintext.length} chars)`);
  console.log(`Assembled: "${result.slice(0,60)}..." (${result.length} chars)`);
  console.log(`Match: ${result === plaintext}`);
  console.log(`No duplicates: ${streamChunks.length === new Set(streamChunks.map(e => e.message.chunk_index)).size}`);
  console.log(`Finals: ${streamChunks.filter(e => e.message.is_final).length} (expected 1)`);
  
  const pass = result === plaintext && streamChunks.length === totalChunks;
  console.log(`\n${pass ? '✅ PASS' : '❌ FAIL'}`);
  process.exit(pass ? 0 : 1);
}

main().catch(e => { console.error(e); process.exit(1); });
