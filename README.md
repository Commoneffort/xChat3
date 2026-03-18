# xChat PQ — Post-Quantum Encrypted Chat on X1

End-to-end encrypted messaging with post-quantum cryptography, running on the X1 blockchain. No account, no phone number, no server knowledge. Your wallet signs once to derive your keys — then disappears from the picture.

**Live app:** https://193.34.212.186:9443

---

## How it works

- **ML-KEM-768** (post-quantum KEM) for key encapsulation — quantum-resistant
- **Ed25519** for message signing and relay authentication
- **AES-256-GCM** for message encryption
- The relay server routes encrypted blobs. It never sees plaintext, never stores wallet addresses, never links your identity to your fee payer
- Message history backed up to IPFS, anchored on X1 blockchain — recoverable even if your relay goes down
- Payments route through stealth addresses — your real wallet never appears on-chain as recipient

---

## Run your own relay

Anyone can run a relay. Relays automatically federate with each other — messages route between relays transparently. Users on different relays can message each other without any extra steps.

### Option 1 — One-command installer (Linux, recommended)

```bash
curl -s https://raw.githubusercontent.com/Commoneffort/xChat3/master/install.sh | sudo bash
```

This will:
- Install Node.js 20 if needed
- Clone the repo to `/opt/xchat-relay`
- Generate a self-signed TLS certificate
- Create a `relay.env` config file
- Install and start a `systemd` service

After install, edit `/opt/xchat-relay/relay.env` and set your domain:

```bash
RELAY_DOMAIN=yourserver.example.com   # no https://, just the domain or IP:port
```

Then restart:
```bash
systemctl restart xchat-relay
```

---

### Option 2 — Docker

```bash
git clone https://github.com/Commoneffort/xChat3.git
cd xChat3
cp relay.env.example relay.env
# Edit relay.env — set RELAY_DOMAIN at minimum
docker compose up -d
```

---

### Option 3 — Manual (existing server / pm2)

If you're already running a server (e.g. already serving the previous version of the xchat website):

```bash
# 1. Pull latest
git pull origin master

# 2. Install dependencies (adds @solana/web3.js for relay registration CLI)
npm install

# 3. Configure
cp relay.env.example relay.env
nano relay.env   # set RELAY_DOMAIN and other values
```

**Minimum required config in `relay.env`:**
```bash
RELAY_DOMAIN=yourserver.example.com:9443   # bare domain:port, no https://
PORT=4000
HTTPS_PORT=9443
TLS_CERT=./certs/cert.pem
TLS_KEY=./certs/key.pem
KNOWN_RELAYS=193.34.212.186:9443           # bootstrap peer (the canonical relay)
EXTRA_ORIGINS=https://staging-vero.x1.xyz  # allow cross-origin from canonical UI
```

```bash
# 4. Restart
source relay.env
pm2 restart qchat-server   # or however you run it
```

---

### Option 4 — Relay-only mode (no web UI)

If you want to run a pure relay node without serving the xchat web app:

```bash
RELAY_MODE=true node webapp/server.js
```

Or set `RELAY_MODE=true` in your `relay.env`. In this mode, `/` returns a JSON status page instead of the app.

---

## After your relay is running

### Join the federation

Tell the canonical relay about your relay by opening an issue or contacting the maintainer. Once both relays have each other in their `KNOWN_RELAYS`, the gossip protocol handles the rest — no manual peer management needed.

Your relay's status endpoint: `https://yourserver:9443/api/relay/info`

### Register on-chain (optional but recommended)

On-chain registration proves your relay's Ed25519 pubkey without linking it to any wallet. The fee payer is not stored on-chain.

```bash
# Generate a funded fee-payer wallet (can be any wallet — use a fresh one for privacy)
# Then run:
node tools/xchat-relay-register.js \
  --relay-identity data/relay-identity.json \
  --fee-payer /path/to/funded-wallet.json \
  --domain yourserver.example.com:9443

# Dry-run first to preview:
node tools/xchat-relay-register.js --relay-identity data/relay-identity.json --domain yourserver.example.com:9443 --dry-run

# Check if already registered:
node tools/xchat-relay-register.js --relay-identity data/relay-identity.json --domain yourserver.example.com:9443 --check
```

The relay also checks and logs registration status automatically at startup.

---

## Update an existing relay

```bash
cd /opt/xchat-relay   # or wherever you installed it
git pull
npm install
systemctl restart xchat-relay   # or: pm2 restart qchat-server
```

## Revert to a previous version

```bash
git checkout v1.0-pre-federation   # last stable tag before federation
npm install
systemctl restart xchat-relay
```

---

## What the relay stores

| Data | Stored | Notes |
|---|---|---|
| Message content | Never | E2E encrypted, relay only sees ciphertext |
| Wallet addresses | Never | Not in relay database, not in PDA |
| contactId → keys | Yes | `data/identities.json` — public info (keys are public) |
| Message queue | Yes | `data/queue.json` — ciphertext blobs, 7-day TTL |
| Relay identity | Yes | `data/relay-identity.json` — **keep secret, gitignored** |
| IPFS cache | Yes | `data/cache/` — pinned site content, 10 GB cap |

---

## Configuration reference

Full list of env vars in [`relay.env.example`](relay.env.example).

| Variable | Required | Default | Description |
|---|---|---|---|
| `RELAY_DOMAIN` | Yes | — | Your relay's domain:port (bare, no https://) |
| `HTTPS_PORT` | Yes | 8443 | Public HTTPS port |
| `PORT` | Yes | 3999 | Internal HTTP port (localhost only) |
| `TLS_CERT` / `TLS_KEY` | Yes | auto-generated | TLS certificate paths |
| `KNOWN_RELAYS` | Recommended | — | Bootstrap peers (comma-separated domain:port) |
| `EXTRA_ORIGINS` | Recommended | — | CORS origins for cross-origin UI access |
| `RELAY_MODE` | No | false | Pure relay, no web UI |
| `TRUSTED_RELAY_DOMAINS` | No | — | Federation allowlist; empty = accept all |
| `IPFS_CACHE_MAX_BYTES` | No | 10 GB | Max IPFS CDN cache size |
| `IPFS_GATEWAY` | No | vault.x1.xyz | IPFS gateway for content fetch |

---

## Security

- All relay-to-relay messages signed with Ed25519; signature verified before delivery
- WS connections require Ed25519 challenge-response before receiving any messages
- `/api/proxy` and `/api/og` restricted to same-origin requests (no open proxy)
- Port 4000 (internal HTTP) bound to localhost only — not exposed externally
- See `SECURITY-AUDIT-2026-03-16.md` for the latest full red-team audit

---

## Developer reference

See [`CLAUDE.md`](CLAUDE.md) for full architecture, crypto details, UI conventions, and on-chain program documentation.

**On-chain programs (X1 testnet):**
- Identity + message archive: `BBNojDoeeeMxzsRXQWzKBu6wR47Gw6BzwXnURBNpGduw`
- Relay registry + X1NS + identity v3: `DdyU28aFeSqUgiD3bLdck7Gzv7AvqpdgT9Yw1doiwWH8`
