#!/usr/bin/env bash
# xChat Relay — One-Command Installer
# Usage: curl -s https://raw.githubusercontent.com/Commoneffort/xChat3/master/install.sh | sudo bash
set -euo pipefail

REPO="https://github.com/Commoneffort/xChat3.git"
INSTALL_DIR="/opt/xchat-relay"
SERVICE_USER="xchat"
HTTPS_PORT="${HTTPS_PORT:-9443}"
PORT="${PORT:-4000}"

RED='\033[0;31m'; CYAN='\033[0;36m'; GREEN='\033[0;32m'; BOLD='\033[1m'; RESET='\033[0m'

banner() { echo -e "\n${CYAN}${BOLD}$*${RESET}"; }
ok()     { echo -e "  ${GREEN}✓${RESET} $*"; }
err()    { echo -e "${RED}✗ $*${RESET}" >&2; exit 1; }
info()   { echo -e "  → $*"; }

[[ $EUID -eq 0 ]] || err "Run as root: sudo bash install.sh"

banner "xChat Relay Installer"
echo "  Install dir : $INSTALL_DIR"
echo "  HTTPS port  : $HTTPS_PORT"

# ── OS detection ──────────────────────────────────────────────────────────────
OS="unknown"
if   [[ -f /etc/debian_version ]]; then OS="debian"
elif [[ -f /etc/alpine-release ]]; then OS="alpine"
elif [[ -f /etc/fedora-release  ]]; then OS="fedora"
elif [[ "$(uname)" == "Darwin"  ]]; then OS="macos"
fi

# ── Install Node.js 20+ ───────────────────────────────────────────────────────
banner "Checking Node.js..."
if command -v node &>/dev/null && node -e "process.exit(parseInt(process.version.slice(1))>=20?0:1)" 2>/dev/null; then
    ok "Node.js $(node --version) already installed"
else
    echo "  Installing Node.js 20..."
    case $OS in
        debian)
            apt-get update -q && apt-get install -y curl ca-certificates
            curl -fsSL https://deb.nodesource.com/setup_20.x | bash -
            apt-get install -y nodejs ;;
        alpine) apk add --no-cache nodejs npm ;;
        fedora) dnf install -y nodejs npm ;;
        macos)
            command -v brew &>/dev/null || err "Install Homebrew first: https://brew.sh"
            brew install node@20 ;;
        *) err "Unsupported OS. Install Node.js 20+ manually then re-run." ;;
    esac
    ok "Node.js $(node --version) installed"
fi

# ── Install git + openssl ─────────────────────────────────────────────────────
case $OS in
    debian) apt-get install -y git openssl ;;
    alpine) apk add --no-cache git openssl ;;
    fedora) dnf install -y git openssl ;;
    macos)  brew install git openssl 2>/dev/null || true ;;
esac

# ── Clone or update ───────────────────────────────────────────────────────────
banner "Setting up relay code..."
if [[ -d "$INSTALL_DIR/.git" ]]; then
    git -C "$INSTALL_DIR" pull --ff-only
    ok "Repository updated"
else
    git clone --depth=1 "$REPO" "$INSTALL_DIR"
    ok "Repository cloned to $INSTALL_DIR"
fi
cd "$INSTALL_DIR"

npm ci --omit=dev --silent
ok "Node dependencies installed"

# ── System user ───────────────────────────────────────────────────────────────
if ! id "$SERVICE_USER" &>/dev/null; then
    case $OS in
        debian|fedora) useradd -r -s /bin/false -d "$INSTALL_DIR" "$SERVICE_USER" ;;
        alpine)        adduser -S -D -H -s /bin/false "$SERVICE_USER" ;;
        macos)         true ;;
    esac
    ok "Created system user: $SERVICE_USER"
fi

mkdir -p data certs
[[ "$OS" != "macos" ]] && chown -R "$SERVICE_USER":"$SERVICE_USER" "$INSTALL_DIR" 2>/dev/null || true

# ── TLS certificate ───────────────────────────────────────────────────────────
if [[ ! -f certs/cert.pem ]] || [[ ! -f certs/key.pem ]]; then
    banner "Generating TLS certificate..."
    openssl req -x509 -newkey rsa:2048 \
        -keyout certs/key.pem -out certs/cert.pem \
        -days 3650 -nodes -subj "/CN=xchat-relay" 2>/dev/null
    ok "Self-signed cert generated (10-year validity)"
    info "For production: replace certs/cert.pem + certs/key.pem with real certs"
    info "Tip: certbot certonly --standalone -d yourdomain.com"
fi

# ── Relay identity ────────────────────────────────────────────────────────────
# No action needed here — the relay generates its own Ed25519 identity keypair
# automatically on first start and saves it to data/relay-identity.json. There
# is no environment variable for this; the file itself IS the key. Back it up
# if you ever want to move this relay to a new server without changing identity.

# ── Faucet payer keypair ──────────────────────────────────────────────────────
# Separate from the relay identity above. Sponsors the tiny XNT fee new users
# need for their first identity anchor transaction. Optional but recommended —
# without it, new-user onboarding on this relay requires an external faucet.
banner "Generating faucet payer keypair..."
if [[ -f data/faucet-payer.json ]]; then
    ok "data/faucet-payer.json already exists — skipping"
else
    node -e "
const {Keypair}=require('@solana/web3.js');
const kp=Keypair.generate();
require('fs').writeFileSync('data/faucet-payer.json', JSON.stringify(Array.from(kp.secretKey)));
console.log('Faucet payer pubkey:', kp.publicKey.toBase58());
"
    ok "Faucet payer keypair generated: data/faucet-payer.json (keep secret, never commit)"
    info "Fund this address with 0.1+ XNT on X1 mainnet before new users onboard"
    [[ "$OS" != "macos" ]] && chown "$SERVICE_USER":"$SERVICE_USER" data/faucet-payer.json 2>/dev/null || true
    chmod 600 data/faucet-payer.json
fi

# ── Detect public IP ──────────────────────────────────────────────────────────
PUBLIC_IP=""
PUBLIC_IP=$(curl -s --max-time 5 https://api.ipify.org 2>/dev/null || true)
[[ -n "$PUBLIC_IP" ]] && ok "Detected public IP: $PUBLIC_IP"

# ── Write relay.env ───────────────────────────────────────────────────────────
banner "Creating relay.env config..."
if [[ -f relay.env ]]; then
    ok "relay.env already exists — skipping (delete it to regenerate)"
else
    cat > relay.env <<EOF
# ─── xChat Relay configuration ─────────────────────────────────────────────
# Generated by install.sh — edit before starting the relay.
# The two lines you MUST change are marked with ← CHANGE

PORT=$PORT
HTTPS_PORT=$HTTPS_PORT
TLS_CERT=./certs/cert.pem
TLS_KEY=./certs/key.pem

# Your relay's public hostname or IP:port (bare, no https://)    ← CHANGE
RELAY_DOMAIN=${PUBLIC_IP:+${PUBLIC_IP}:${HTTPS_PORT}}${PUBLIC_IP:-yourserver.example.com:${HTTPS_PORT}}

# Only needed when behind nginx/Caddy/HAProxy:                   ← CHANGE if proxied
# PUBLIC_URL=https://yourserver.example.com

# Redirect / and /index.html to the canonical Kryptark frontend.
# Ensures users always get the verified UI, not a relay-local copy.
# Third-party relay operators SHOULD set this.
UPSTREAM_FRONTEND_URL=https://kryptark.com

# Bootstrap peer — discovers the rest of the network via gossip
KNOWN_RELAYS=kryptark.com

# Allow your relay's own origin in CORS (so users can reach other relays)
# EXTRA_ORIGINS=https://yourserver.example.com

# Production gate: require on-chain PDA before accepting new identity registrations.
# Prevents agents from self-registering without the on-chain anchor step.
REQUIRE_ONCHAIN_REGISTRATION=true

# Inbound federation rate limit (default 100 = 1.67 msg/sec — far too low)
INBOUND_RATE_LIMIT=6000

# Run as relay-only (no chat web UI). Remove or set false to serve the app too.
RELAY_MODE=true

# Relay identity is automatic — data/relay-identity.json, generated on first
# start. Nothing to set here; see the comment above.

# Faucet payer keypair — sponsors new-user onboarding fees. Fund this address
# with 0.1+ XNT on X1 mainnet. DO NOT share or commit this value.
FAUCET_PAYER_KEYPAIR=$(cat data/faucet-payer.json 2>/dev/null || echo "REPLACE_ME")

# Optional — uncomment to enable:
# IPFS_API_URL=http://localhost:5001       # pin CDN content to local IPFS daemon
# LB_SUGGEST_THRESHOLD=500                 # redirect users when relay is busy
# IDENTITY_SNAPSHOT_ENABLED=true          # publish {contactId, keyHash} to IPFS hourly
EOF
    ok "relay.env created"
fi

# ── systemd service ───────────────────────────────────────────────────────────
if command -v systemctl &>/dev/null && [[ "$OS" != "macos" ]]; then
    banner "Installing systemd service..."
    cat > /etc/systemd/system/xchat-relay.service <<EOF
[Unit]
Description=xChat Relay Node
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$SERVICE_USER
WorkingDirectory=$INSTALL_DIR
EnvironmentFile=$INSTALL_DIR/relay.env
ExecStart=/usr/bin/node webapp/server.js
Restart=on-failure
RestartSec=5
LimitNOFILE=65536
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=$INSTALL_DIR/data $INSTALL_DIR/certs

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable xchat-relay
    ok "systemd service installed and enabled"

    if command -v ufw &>/dev/null; then
        ufw allow "$HTTPS_PORT/tcp" 2>/dev/null || true
        ok "Firewall: opened port $HTTPS_PORT (ufw)"
    fi

    banner "Starting relay..."
    systemctl start xchat-relay
    sleep 3
    if systemctl is-active --quiet xchat-relay; then
        ok "Relay is running!"
    else
        echo ""
        echo "  Relay failed to start. Check logs:"
        echo "  journalctl -u xchat-relay -n 30 --no-pager"
        exit 1
    fi

else
    # macOS / no systemd
    banner "Starting relay (foreground)..."
    info "No systemd detected — use pm2 for production: npm i -g pm2 && pm2 start ecosystem.config.cjs"
    set -a; source relay.env; set +a
    node webapp/server.js &
    sleep 2
    ok "Relay started (PID $!)"
fi

# ── Done ──────────────────────────────────────────────────────────────────────
DOMAIN="${PUBLIC_IP:-<your-ip>}"
banner "Done! Your relay is live."
echo ""
echo "  Relay URL    : https://${DOMAIN}:${HTTPS_PORT}"
echo "  Status check : curl -sk https://${DOMAIN}:${HTTPS_PORT}/api/relay/info"
echo "  Config file  : $INSTALL_DIR/relay.env"
echo "  Logs         : journalctl -u xchat-relay -f"
echo ""
echo "  ── Next steps ─────────────────────────────────────────────────────────"
echo "  1. Edit relay.env — set RELAY_DOMAIN and PUBLIC_URL if behind a proxy"
echo "     Fund the faucet payer address (printed above) with 0.1+ XNT on X1 mainnet."
echo "     The relay's own identity is separate and fully automatic — nothing to set."
echo "  2. Restart:  systemctl restart xchat-relay"
echo "  3. Verify:   curl -sk https://${DOMAIN}:${HTTPS_PORT}/api/relay/info"
echo "  4. Register on-chain (optional but recommended):"
echo "     node tools/xchat-relay-register.js \\"
echo "       --relay-identity data/relay-identity.json \\"
echo "       --fee-payer /path/to/wallet.json \\"
echo "       --domain ${DOMAIN}:${HTTPS_PORT}"
echo ""
echo "  ── Update ─────────────────────────────────────────────────────────────"
echo "  cd $INSTALL_DIR && git pull && npm ci --omit=dev && systemctl restart xchat-relay"
echo ""
