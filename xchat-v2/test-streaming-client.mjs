import { ed25519, x25519 } from "@noble/curves/ed25519";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import { randomBytes } from "@noble/hashes/utils";
import { utf8ToBytes } from "@noble/hashes/utils";
import { gcm } from "@noble/ciphers/aes";

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const SIGN_MESSAGE = "X1 Encrypted Messaging - Sign to generate your encryption keys";

function base58encode(bytes) {
  let num = 0n;
  for (const b of bytes) num = (num << 8n) + BigInt(b);
  let str = "";
  while (num > 0n) {
    const rem = Number(num % 58n);
    str = BASE58_ALPHABET[rem] + str;
    num = num / 58n;
  }
  for (const b of bytes) {
    if (b === 0) str = "1" + str; else break;
  }
  return str || "1";
}

function base58decode(str) {
  let num = 0n;
  for (const c of str) {
    const idx = BASE58_ALPHABET.indexOf(c);
    if (idx === -1) throw new Error("invalid base58");
    num = num * 58n + BigInt(idx);
  }
  let bytes = [];
  while (num > 0n) {
    bytes.push(Number(num & 0xffn));
    num >>= 8n;
  }
  bytes = bytes.reverse();
  let pad = 0;
  for (const c of str) {
    if (c === "1") pad++; else break;
  }
  return Uint8Array.from([...Array(pad).fill(0), ...bytes]);
}

function hkdfDerive(ikm, info, len=32) {
  return hkdf(sha256, ikm, undefined, typeof info === "string" ? utf8ToBytes(info) : info, len);
}

function aesGcmEncrypt(key, nonce, plaintext) {
  const cipher = gcm(key, nonce);
  const ct = cipher.encrypt(plaintext);
  return ct; // includes auth tag
}

function aesGcmDecrypt(key, nonce, ciphertext) {
  const cipher = gcm(key, nonce);
  return cipher.decrypt(ciphertext);
}

async function fetchJson(url, opts={}) {
  const res = await fetch(url, { ...opts, headers: { "content-type":"application/json", ...(opts.headers||{}) } });
  const text = await res.text();
  let json;
  try { json = JSON.parse(text); } catch (e) { json = { _raw: text }; }
  if (!res.ok) throw new Error(`HTTP ${res.status}: ${text}`);
  return json;
}

async function main() {
  const server = "https://staging-vero.x1.xyz/xchat2";

  // Generate Ed25519 keypair
  const priv = ed25519.utils.randomPrivateKey();
  const pub = ed25519.getPublicKey(priv);
  const address = base58encode(pub);
  console.log("Address:", address);

  // Derive X25519 keys
  const sig = ed25519.sign(utf8ToBytes(SIGN_MESSAGE), priv);
  const seed = hkdfDerive(sig, "x1-msg-v1-x25519", 32);
  const xPriv = seed;
  const xPub = x25519.getPublicKey(xPriv);

  const xPubB58 = base58encode(xPub);
  const regMsg = `X1 Messaging: Register encryption key ${xPubB58}`;
  const regSig = ed25519.sign(utf8ToBytes(regMsg), priv);

  console.log("Registering key...");
  await fetchJson(`${server}/api/keys`, {
    method: "POST",
    body: JSON.stringify({ address, x25519PublicKey: xPubB58, signature: base58encode(regSig) })
  });

  // lookup Theo public x25519
  const theoAddr = "3MKtPR7rfkDRPsDqUQY1zs3DgQZePBqPUvmH6njtCkno";
  const keyResp = await fetchJson(`${server}/api/keys/${theoAddr}`);
  const theoX25519 = base58decode(keyResp?.x25519PublicKey);
  if (!theoX25519) throw new Error("Theo key not found");

  // derive session key
  const shared = x25519.getSharedSecret(xPriv, theoX25519);
  const sessionKey = hkdfDerive(shared, "x1-msg-v1-session", 32);

  // SSE stream
  console.log("Connecting SSE...");
  const sseUrl = `${server}/api/stream/${address}`;
  const sse = await fetch(sseUrl, { headers: { Accept: "text/event-stream" } });
  if (!sse.ok) throw new Error(`SSE connect failed ${sse.status}`);
  const reader = sse.body.getReader();
  let buffer = "";
  let lastChunkAt = null;

  (async () => {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += new TextDecoder().decode(value);
      let idx;
      while ((idx = buffer.indexOf("\n\n")) !== -1) {
        const chunk = buffer.slice(0, idx);
        buffer = buffer.slice(idx + 2);
        const line = chunk.split("\n").find(l => l.startsWith("data:"));
        if (!line) continue;
        const data = JSON.parse(line.replace(/^data:\s*/, ""));
        const now = Date.now();
        if (lastChunkAt) {
          console.log(`SSE event ${data.type} (+${now - lastChunkAt}ms)`);
        } else {
          console.log(`SSE event ${data.type}`);
        }
        lastChunkAt = now;
        console.log("SSE data:", JSON.stringify(data).slice(0,500));

        if (data?.message?.nonce && data?.message?.ciphertext) {
          try {
            const nonce = base58decode(data.message.nonce);
            const ciphertext = base58decode(data.message.ciphertext);
            const pt = aesGcmDecrypt(sessionKey, nonce, ciphertext);
            console.log("Decrypted:", new TextDecoder().decode(pt));
          } catch (e) {
            console.log("Decrypt error:", e.message);
          }
        }
      }
    }
  })();

  // send message to Theo
  const plaintext = "Write a haiku about the ocean, then explain what a haiku is and give two more examples.";
  const nonce = randomBytes(12);
  const ct = aesGcmEncrypt(sessionKey, nonce, utf8ToBytes(plaintext));

  const payload = {
    from: address,
    to: theoAddr,
    nonce: base58encode(nonce),
    ciphertext: base58encode(ct)
  };

  console.log("Sending message to Theo...");
  const resp = await fetchJson(`${server}/api/messages`, { method: "POST", body: JSON.stringify(payload) });
  console.log("Send resp:", resp);
}

main().catch(e => { console.error(e); process.exit(1); });
