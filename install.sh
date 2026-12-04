#!/usr/bin/env bash
# xChat Relay — One-Command Installer
# Usage: curl -s https://raw.githubusercontent.com/Commoneffort/xChat3/master/install.sh | sudo bash
#   Everything (relay + IPFS + calls):
#     curl -s .../install.sh | sudo WITH_IPFS=1 WITH_TURN=1 bash
#   With a domain (needed for people's browsers to connect — gets a free certificate):
#     curl -s .../install.sh | sudo DOMAIN=relay.example.com WITH_IPFS=1 WITH_TURN=1 bash
# Safe to re-run: it updates the code and keeps your keys and relay.env.
set -euo pipefail

REPO="https://github.com/Commoneffort/xChat3.git"
INSTALL_DIR="/opt/xchat-relay"
SERVICE_USER="xchat"
HTTPS_PORT="${HTTPS_PORT:-9443}"
PORT="${PORT:-4000}"
DOMAIN="${DOMAIN:-}"
# The app people load. Its origin must be allowed to call this relay's API, or the app
# cannot use the relay at all (the browser blocks every request).
APP_ORIGIN="https://kryptark.com"
KUBO_VER="v0.43.2"
IPFS_REPO="/var/lib/xchat-ipfs"

RED='\033[0;31m'; CYAN='\033[0;36m'; GREEN='\033[0;32m'; YELLOW='\033[0;33m'; BOLD='\033[1m'; RESET='\033[0m'

banner() { echo -e "\n${CYAN}${BOLD}$*${RESET}"; }
ok()     { echo -e "  ${GREEN}✓${RESET} $*"; }
warn()   { echo -e "  ${YELLOW}!${RESET} $*"; }
err()    { echo -e "${RED}✗ $*${RESET}" >&2; exit 1; }
info()   { echo -e "  → $*"; }

[[ $EUID -eq 0 ]] || err "Run as root: sudo bash install.sh"
# No DOMAIN given: ask, if a person is at the keyboard. Under `curl ... | bash` stdin is
# the script itself, so read from the terminal directly. Unattended runs skip this.
if [[ -z "$DOMAIN" && -z "${NO_PROMPT:-}" ]] && { : </dev/tty; } 2>/dev/null; then
    echo ""
    echo "Domain for this relay (e.g. relay.yoursite.com)."
    echo "  Its DNS A record must already point at this server. Browsers only connect"
    echo "  to a relay with a real certificate, and that needs a domain."
    read -r -p "  Domain (press Enter to skip and use the IP for now): " DOMAIN </dev/tty || DOMAIN=""
    DOMAIN="${DOMAIN// /}"; DOMAIN="${DOMAIN#https://}"; DOMAIN="${DOMAIN#http://}"; DOMAIN="${DOMAIN%%/*}"; DOMAIN="${DOMAIN%%:*}"
fi
if [[ -n "$DOMAIN" ]] && ! [[ "$DOMAIN" =~ ^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$ ]]; then
    err "DOMAIN must be a plain hostname like relay.example.com (got: $DOMAIN)"
fi
# Example names from the instructions, copied literally. Several of them are real domains
# owned by someone else, so the relay would end up advertising a stranger's server.
if [[ -n "$DOMAIN" ]] && [[ "${DOMAIN,,}" =~ (^|\.)(example\.(com|org|net)|yourdomain\.[a-z]+|yoursite\.[a-z]+|your\.domain|domain\.com|mydomain\.[a-z]+)$ ]]; then
    err "DOMAIN=$DOMAIN is the example from the instructions. Use a domain you own, pointed at this server."
fi

banner "xChat Relay Installer"
echo "  Install dir : $INSTALL_DIR"
echo "  HTTPS port  : $HTTPS_PORT"
[[ -n "$DOMAIN" ]] && echo "  Domain      : $DOMAIN"

# ── OS detection ──────────────────────────────────────────────────────────────
OS="unknown"
if   [[ -f /etc/debian_version ]]; then OS="debian"
elif [[ -f /etc/alpine-release ]]; then OS="alpine"
elif [[ -f /etc/fedora-release  ]]; then OS="fedora"
elif [[ "$(uname)" == "Darwin"  ]]; then OS="macos"
fi

# Run a command as the relay's service user. The code, keys and data belong to that user;
# git refuses to operate on a repository owned by someone else, and npm must not run
# package install scripts as root.
as_svc() {
    if [[ "$OS" == "macos" ]]; then "$@"; return; fi
    if command -v runuser &>/dev/null; then
        runuser -u "$SERVICE_USER" -- env HOME="$INSTALL_DIR" "$@"
    else
        su -s /bin/sh "$SERVICE_USER" -c "cd '$INSTALL_DIR' && HOME='$INSTALL_DIR' $(printf '%q ' "$@")"
    fi
}

node_ok() { node -e "const [M,m]=process.versions.node.split('.').map(Number);process.exit(M>22||(M===22&&m>=20)?0:1)" 2>/dev/null; }

# ── Install Node.js 22.20+ (OpenSSL 3.5, post-quantum TLS) ────────────────────
banner "Checking Node.js..."
if command -v node &>/dev/null && node_ok; then
    ok "Node.js $(node --version) already installed"
else
    echo "  Installing Node.js 22..."
    case $OS in
        debian)
            apt-get update -q && apt-get install -y curl ca-certificates
            curl -fsSL https://deb.nodesource.com/setup_22.x | bash -   # 22.20+ bundles OpenSSL 3.5 → post-quantum TLS
            apt-get install -y nodejs ;;
        alpine) apk add --no-cache nodejs npm ;;
        fedora) dnf install -y nodejs npm ;;
        macos)
            command -v brew &>/dev/null || err "Install Homebrew first: https://brew.sh"
            brew install node@22 ;;
        *) err "Unsupported OS. Install Node.js 22.20+ manually then re-run." ;;
    esac
    ok "Node.js $(node --version) installed"
    node_ok || warn "Node $(node --version) is older than 22.20 — the relay works, but its TLS will not be post-quantum"
fi
NODE_BIN="$(command -v node)"

# ── Install git + openssl ─────────────────────────────────────────────────────
case $OS in
    debian) apt-get install -y git openssl ;;
    alpine) apk add --no-cache git openssl ;;
    fedora) dnf install -y git openssl ;;
    macos)  brew install git openssl 2>/dev/null || true ;;
esac

# ── System user ───────────────────────────────────────────────────────────────
if [[ "$OS" != "macos" ]] && ! id "$SERVICE_USER" &>/dev/null; then
    case $OS in
        debian|fedora) useradd -r -s /bin/false -d "$INSTALL_DIR" "$SERVICE_USER" ;;
        alpine)        adduser -S -D -H -h "$INSTALL_DIR" -s /bin/false "$SERVICE_USER" ;;
    esac
    ok "Created system user: $SERVICE_USER"
fi

# Ownership: everything belongs to the service user EXCEPT relay.env, which holds the
# faucet key and TURN secret and is read by systemd as root — the relay never needs to
# write it, so it stays root-owned and unreadable to anyone else.
fix_perms() {
    [[ "$OS" == "macos" ]] && return 0
    chown -R "$SERVICE_USER":"$SERVICE_USER" "$INSTALL_DIR"
    if [[ -f "$INSTALL_DIR/relay.env" ]]; then chown root:root "$INSTALL_DIR/relay.env"; chmod 600 "$INSTALL_DIR/relay.env"; fi
    [[ -d "$INSTALL_DIR/data" ]] && chmod 700 "$INSTALL_DIR/data"
    for f in "$INSTALL_DIR/certs/key.pem" "$INSTALL_DIR/data/faucet-payer.json" "$INSTALL_DIR/data/relay-identity.json"; do
        [[ -f "$f" ]] && chmod 600 "$f"
    done
    return 0
}

# ── Clone or update ───────────────────────────────────────────────────────────
banner "Setting up relay code..."
if [[ -d "$INSTALL_DIR/.git" ]]; then
    fix_perms
    as_svc git -C "$INSTALL_DIR" pull --ff-only
    ok "Repository updated"
else
    git clone --depth=1 "$REPO" "$INSTALL_DIR"
    ok "Repository cloned to $INSTALL_DIR"
fi
cd "$INSTALL_DIR"
mkdir -p data certs
fix_perms

as_svc npm ci --omit=dev --silent
ok "Node dependencies installed"

# ── TLS certificate ───────────────────────────────────────────────────────────
# Browsers only connect to a relay with a certificate they trust, which needs a domain.
# Without DOMAIN the relay still federates with other relays (they accept self-signed),
# but people cannot use it from the app.
PUBLIC_IP=$(curl -s4 --max-time 5 https://api.ipify.org 2>/dev/null || true)
DOMAIN_OK=0
[[ -n "$DOMAIN" && -s "/etc/letsencrypt/live/$DOMAIN/fullchain.pem" ]] && DOMAIN_OK=1
if [[ -n "$DOMAIN" ]]; then
    banner "Getting a certificate for $DOMAIN..."
    DNS_IPS=$(getent ahostsv4 "$DOMAIN" 2>/dev/null | awk '{print $1}' | sort -u | tr '\n' ' ' || true)
    if [[ -z "$DNS_IPS" ]]; then
        warn "$DOMAIN does not resolve yet. Add a DNS A record pointing at ${PUBLIC_IP:-this server}, wait a few minutes, then re-run."
    elif [[ -n "$PUBLIC_IP" && " $DNS_IPS" != *" $PUBLIC_IP "* ]]; then
        warn "$DOMAIN points at ${DNS_IPS% }, not this server (${PUBLIC_IP}). Fix its DNS A record, then re-run."
    elif [[ "$OS" == "debian" ]]; then
        apt-get install -y certbot >/dev/null
        command -v ufw &>/dev/null && ufw allow 80/tcp >/dev/null 2>&1 || true
        mkdir -p /etc/letsencrypt/renewal-hooks/deploy
        # Copies a renewed certificate to where the relay (running as $SERVICE_USER) can read it.
        cat > /etc/letsencrypt/renewal-hooks/deploy/xchat-relay.sh <<EOF
#!/bin/sh
case "\$RENEWED_LINEAGE" in */$DOMAIN) ;; *) exit 0 ;; esac
install -o $SERVICE_USER -g $SERVICE_USER -m 644 "\$RENEWED_LINEAGE/fullchain.pem" $INSTALL_DIR/certs/cert.pem
install -o $SERVICE_USER -g $SERVICE_USER -m 600 "\$RENEWED_LINEAGE/privkey.pem"   $INSTALL_DIR/certs/key.pem
systemctl restart xchat-relay 2>/dev/null || true
EOF
        chmod 755 /etc/letsencrypt/renewal-hooks/deploy/xchat-relay.sh
        # Let's Encrypt checks the domain over port 80. If a web server already holds it,
        # use certbot's plugin for that server instead of stopping it.
        PORT80=$(ss -ltnpH 'sport = :80' 2>/dev/null | grep -oE 'users:\(\("[^"]+' | head -1 | sed 's/.*"//' || true)
        CB_MODE=(--standalone)
        case "$PORT80" in
            "")        ;;
            nginx)     apt-get install -y python3-certbot-nginx  >/dev/null && CB_MODE=(--nginx) ;;
            apache2|httpd) apt-get install -y python3-certbot-apache >/dev/null && CB_MODE=(--apache) ;;
            *)         CB_MODE=() ;;
        esac
        if [[ ${#CB_MODE[@]} -eq 0 ]]; then
            warn "Port 80 is in use by '$PORT80'. Stop it while the certificate is issued, or get one for $DOMAIN yourself and put it in $INSTALL_DIR/certs/ (cert.pem, key.pem), then re-run."
        elif certbot certonly "${CB_MODE[@]}" --non-interactive --agree-tos --register-unsafely-without-email \
                --keep-until-expiring -d "$DOMAIN"; then
            RENEWED_LINEAGE="/etc/letsencrypt/live/$DOMAIN" /etc/letsencrypt/renewal-hooks/deploy/xchat-relay.sh
            DOMAIN_OK=1
            ok "Certificate installed for $DOMAIN (renews automatically)"
        else
            warn "Could not get a certificate for $DOMAIN. Check that port 80 is reachable from the internet, then re-run."
        fi
    else
        warn "Automatic certificates are set up on Debian/Ubuntu only. Put a certificate for $DOMAIN in $INSTALL_DIR/certs/ (cert.pem, key.pem)."
    fi
fi
if [[ ! -f certs/cert.pem ]] || [[ ! -f certs/key.pem ]]; then
    banner "Generating TLS certificate..."
    as_svc openssl req -x509 -newkey rsa:2048 \
        -keyout certs/key.pem -out certs/cert.pem \
        -days 3650 -nodes -subj "/CN=xchat-relay" 2>/dev/null
    ok "Self-signed cert generated (other relays accept it; browsers do not — re-run with DOMAIN=)"
fi

# ── Relay identity ────────────────────────────────────────────────────────────
# No action needed here — the relay generates its own identity (Ed25519 + ML-DSA-65)
# on first start and saves it to data/relay-identity.json. The file itself IS the key.
# Back it up: its post-quantum key is committed on chain, write-once.

# ── Faucet payer keypair ──────────────────────────────────────────────────────
# Separate from the relay identity above. Sponsors the tiny XNT fee new users
# need for their first identity anchor transaction. Optional but recommended —
# without it, new-user onboarding on this relay requires an external faucet.
banner "Generating faucet payer keypair..."
if [[ -f data/faucet-payer.json ]]; then
    ok "data/faucet-payer.json already exists — skipping"
else
    as_svc node -e "
const {Keypair}=require('@solana/web3.js');
const kp=Keypair.generate();
require('fs').writeFileSync('data/faucet-payer.json', JSON.stringify(Array.from(kp.secretKey)), {mode:0o600});
"
    ok "Faucet payer keypair generated: data/faucet-payer.json (keep secret, never commit)"
fi

# ── Detect public IP ──────────────────────────────────────────────────────────
[[ -n "$PUBLIC_IP" ]] && ok "Detected public IP: $PUBLIC_IP"
# Use the domain only if a certificate for it is in place; otherwise browsers refuse the
# relay anyway, and advertising a name that doesn't serve this relay breaks other relays.
if [[ "$DOMAIN_OK" == 1 ]]; then HOSTNAME_PUBLIC="$DOMAIN"; else HOSTNAME_PUBLIC="${PUBLIC_IP:-yourserver.example.com}"; fi

# Set KEY=value in relay.env, replacing an existing line or appending a new one.
set_env() {
    if grep -q "^$1=" relay.env; then
        local tmp; tmp=$(mktemp); awk -v k="$1" -v v="$2" 'index($0, k"=")==1 {print k"="v; next} {print}' relay.env > "$tmp"
        cat "$tmp" > relay.env; rm -f "$tmp"
    else
        echo "$1=$2" >> relay.env
    fi
}

# ── Write relay.env ───────────────────────────────────────────────────────────
banner "Creating relay.env config..."
if [[ -f relay.env ]]; then
    ok "relay.env already exists — keeping it (delete it to regenerate)"
    if [[ "$DOMAIN_OK" == 1 ]]; then
        set_env RELAY_DOMAIN "$DOMAIN:$HTTPS_PORT"
        set_env PUBLIC_URL "https://$DOMAIN:$HTTPS_PORT"
        ok "relay.env now uses $DOMAIN"
    elif [[ -n "$DOMAIN" ]] && grep -q "^PUBLIC_URL=https://$DOMAIN:" relay.env; then
        # An earlier run switched to this domain without a certificate. Undo it.
        sed -i '/^PUBLIC_URL=/d' relay.env
        [[ -n "$PUBLIC_IP" ]] && set_env RELAY_DOMAIN "${PUBLIC_IP}:$HTTPS_PORT"
        ok "relay.env back on ${PUBLIC_IP} until $DOMAIN has a certificate"
    fi
    if ! grep -q '^EXTRA_ORIGINS=' relay.env; then
        echo "EXTRA_ORIGINS=$APP_ORIGIN" >> relay.env
        ok "Added EXTRA_ORIGINS=$APP_ORIGIN (the app could not call this relay without it)"
    fi
else
    (umask 077; cat > relay.env <<EOF
# ─── xChat Relay configuration ─────────────────────────────────────────────
# Generated by install.sh. Restart after editing: systemctl restart xchat-relay

PORT=$PORT
HTTPS_PORT=$HTTPS_PORT
TLS_CERT=./certs/cert.pem
TLS_KEY=./certs/key.pem

# This relay's public name, bare host:port (no https://)
RELAY_DOMAIN=${HOSTNAME_PUBLIC}:${HTTPS_PORT}
$( [[ "$DOMAIN_OK" == 1 ]] && echo "PUBLIC_URL=https://${DOMAIN}:${HTTPS_PORT}" )

# Redirect / and /index.html to the canonical Kryptark frontend.
# Ensures users always get the verified UI, not a relay-local copy.
UPSTREAM_FRONTEND_URL=$APP_ORIGIN

# The app's origin must be allowed to call this relay, or the app cannot use it.
EXTRA_ORIGINS=$APP_ORIGIN

# Bootstrap peer — discovers the rest of the network via gossip
KNOWN_RELAYS=kryptark.com

# Production gate: require on-chain PDA before accepting new identity registrations.
REQUIRE_ONCHAIN_REGISTRATION=true

# Inbound federation rate limit (default 100 = 1.67 msg/sec — far too low)
INBOUND_RATE_LIMIT=6000

# Run as relay-only (no chat web UI). Remove or set false to serve the app too.
RELAY_MODE=true

# Faucet payer keypair — sponsors new-user onboarding fees. Fund this address
# with 0.1+ XNT on X1 mainnet. DO NOT share or commit this value.
FAUCET_PAYER_KEYPAIR=$(cat data/faucet-payer.json)

# Optional — uncomment to enable:
# LB_SUGGEST_THRESHOLD=500                 # redirect users when relay is busy
# RELAY_PQ_ANCHOR_PAYER=[...]             # pay the one-time PQ key record from this keypair
EOF
    )
    ok "relay.env created"
fi
fix_perms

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
ExecStart=$NODE_BIN webapp/server.js
Restart=on-failure
RestartSec=5
LimitNOFILE=65536
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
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
    systemctl restart xchat-relay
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

# ── Optional: IPFS (Kubo) ─────────────────────────────────────────────────────
# Both of the following are OPTIONAL. The relay works without either — it falls back to
# vault.x1.xyz for storage and to public STUN for call setup. They are worth adding
# because they remove those third parties from your users' paths.
if [[ "${WITH_IPFS:-}" == "1" ]]; then
    banner "Installing IPFS (Kubo $KUBO_VER)"
    if command -v ipfs &>/dev/null; then
        ok "ipfs already installed"
    else
        ARCH=$(uname -m); case "$ARCH" in x86_64) KARCH=amd64;; aarch64|arm64) KARCH=arm64;; *) KARCH="";; esac
        if [[ -z "$KARCH" ]]; then
            warn "Unsupported architecture $ARCH — skipping IPFS"
        else
            TMPD=$(mktemp -d)
            URL="https://github.com/ipfs/kubo/releases/download/${KUBO_VER}/kubo_${KUBO_VER}_linux-${KARCH}.tar.gz"
            if curl -fsSL -o "$TMPD/kubo.tar.gz" "$URL" && curl -fsSL -o "$TMPD/kubo.sha512" "$URL.sha512" \
               && echo "$(awk '{print $1}' "$TMPD/kubo.sha512")  $TMPD/kubo.tar.gz" | sha512sum -c - >/dev/null; then
                tar -xzf "$TMPD/kubo.tar.gz" -C "$TMPD" && (cd "$TMPD/kubo" && bash install.sh >/dev/null)
                ok "Kubo installed (checksum verified)"
            else
                warn "Kubo download or checksum check failed — skipping IPFS"
            fi
            rm -rf "$TMPD"
        fi
    fi
    if command -v ipfs &>/dev/null; then
        mkdir -p "$IPFS_REPO" && chown "$SERVICE_USER":"$SERVICE_USER" "$IPFS_REPO" && chmod 700 "$IPFS_REPO"
        # "server" profile: no local-network discovery (VPS providers flag scans of private
        # ranges), API and gateway on localhost only.
        [[ -f "$IPFS_REPO/config" ]] || as_svc env IPFS_PATH="$IPFS_REPO" ipfs init --profile server >/dev/null
        cat > /etc/systemd/system/ipfs.service <<EOF
[Unit]
Description=IPFS daemon (xChat relay content store)
After=network.target
[Service]
User=$SERVICE_USER
Environment=IPFS_PATH=$IPFS_REPO
ExecStart=$(command -v ipfs) daemon --enable-gc
Restart=on-failure
[Install]
WantedBy=multi-user.target
EOF
        systemctl daemon-reload && systemctl enable --now ipfs >/dev/null 2>&1 || true
        command -v ufw &>/dev/null && ufw allow 4001 >/dev/null 2>&1 || true
        grep -q '^IPFS_API_URL=' "$INSTALL_DIR/relay.env" 2>/dev/null \
            || echo 'IPFS_API_URL=http://localhost:5001' >> "$INSTALL_DIR/relay.env"
        if systemctl is-active --quiet ipfs; then ok "IPFS running; relay.env points at it"
        else warn "IPFS did not start — journalctl -u ipfs -n 30"; fi
    fi
fi

# ── Optional: coturn (TURN/STUN for calls) ────────────────────────────────────
if [[ "${WITH_TURN:-}" == "1" ]]; then
    banner "Installing coturn (calls)"
    if command -v turnserver &>/dev/null; then
        ok "coturn already installed"
    else
        (apt-get update -qq && apt-get install -y -qq coturn) >/dev/null 2>&1 \
            || warn "Could not auto-install coturn — install it manually and re-run with WITH_TURN=1"
    fi
    if command -v turnserver &>/dev/null; then
        TURN_SECRET_GEN=$(grep -s '^TURN_SECRET=' "$INSTALL_DIR/relay.env" | cut -d= -f2- || true)
        [[ -n "$TURN_SECRET_GEN" ]] || TURN_SECRET_GEN=$(head -c 32 /dev/urandom | base64 | tr -d '/+=' | head -c 40)
        LOCAL_IP=$(hostname -I 2>/dev/null | awk '{print $1}')
        TURN_HOST="${PUBLIC_IP:-$LOCAL_IP}"
        EXTERNAL=""
        [[ -n "$PUBLIC_IP" && -n "$LOCAL_IP" && "$PUBLIC_IP" != "$LOCAL_IP" ]] && EXTERNAL="external-ip=$PUBLIC_IP/$LOCAL_IP"
        (umask 027; cat > /etc/turnserver.conf <<EOF
listening-port=3478
fingerprint
use-auth-secret
static-auth-secret=$TURN_SECRET_GEN
realm=$TURN_HOST
$EXTERNAL
# Media relay only — coturn forwards encrypted media and can never read call content.
no-cli
no-tlsv1
no-tlsv1_1
min-port=49160
max-port=49200
# Never relay into this server's own network. Without these, anyone holding call
# credentials could use TURN to reach private addresses and local services.
no-tcp-relay
no-multicast-peers
denied-peer-ip=0.0.0.0-0.255.255.255
denied-peer-ip=10.0.0.0-10.255.255.255
denied-peer-ip=100.64.0.0-100.127.255.255
denied-peer-ip=127.0.0.0-127.255.255.255
denied-peer-ip=169.254.0.0-169.254.255.255
denied-peer-ip=172.16.0.0-172.31.255.255
denied-peer-ip=192.0.0.0-192.0.0.255
denied-peer-ip=192.168.0.0-192.168.255.255
denied-peer-ip=198.18.0.0-198.19.255.255
denied-peer-ip=224.0.0.0-255.255.255.255
denied-peer-ip=::1
denied-peer-ip=fc00::-fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff
denied-peer-ip=fe80::-febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff
user-quota=12
total-quota=1200
stale-nonce=600
EOF
        )
        chgrp turnserver /etc/turnserver.conf 2>/dev/null || true
        # This server's own public address can't go in denied-peer-ip: when both callers
        # relay through here, each one's peer IS the other's relay address on this IP.
        # Instead, block coturn from reaching anything else on this IP (e.g. a DNS or other
        # UDP service), re-applied every time coturn starts.
        if command -v iptables &>/dev/null && [[ -n "$PUBLIC_IP" ]] && id turnserver &>/dev/null; then
            RULE="OUTPUT -m owner --uid-owner turnserver -d $PUBLIC_IP -p udp -m multiport ! --dports 49160:49200 -j REJECT"
            mkdir -p /etc/systemd/system/coturn.service.d
            cat > /etc/systemd/system/coturn.service.d/xchat-self-guard.conf <<EOF
[Service]
ExecStartPre=-/bin/sh -c 'iptables -C $RULE 2>/dev/null || iptables -I $RULE'
EOF
            systemctl daemon-reload
        fi
        sed -i 's/^#TURNSERVER_ENABLED/TURNSERVER_ENABLED/' /etc/default/coturn 2>/dev/null || true
        grep -q '^TURNSERVER_ENABLED=1' /etc/default/coturn 2>/dev/null \
            || echo 'TURNSERVER_ENABLED=1' >> /etc/default/coturn 2>/dev/null || true
        systemctl enable coturn >/dev/null 2>&1 || true
        systemctl restart coturn >/dev/null 2>&1 || true
        for kv in "TURN_SECRET=$TURN_SECRET_GEN" "TURN_DOMAIN=$TURN_HOST" "TURN_PORT=3478"; do
            grep -q "^${kv%%=*}=" "$INSTALL_DIR/relay.env" 2>/dev/null || echo "$kv" >> "$INSTALL_DIR/relay.env"
        done
        if command -v ufw &>/dev/null; then
            ufw allow 3478/udp >/dev/null 2>&1 || true
            ufw allow 49160:49200/udp >/dev/null 2>&1 || true
        fi
        if systemctl is-active --quiet coturn; then ok "coturn running; relay.env has TURN_SECRET/TURN_DOMAIN/TURN_PORT"
        else warn "coturn did not start — journalctl -u coturn -n 30"; fi
    fi
fi
if [[ "${WITH_IPFS:-}${WITH_TURN:-}" != "" ]] && command -v systemctl &>/dev/null; then
    fix_perms; systemctl restart xchat-relay >/dev/null 2>&1 || true
fi

# ── Addresses to fund ─────────────────────────────────────────────────────────
# Both are derived from files on disk, so they print the same on every run.
for _ in $(seq 1 15); do [[ -f data/relay-identity.json ]] && break; sleep 1; done
FAUCET_ADDR=$(as_svc node -e "
const {Keypair}=require('@solana/web3.js');
console.log(Keypair.fromSecretKey(Uint8Array.from(JSON.parse(require('fs').readFileSync('data/faucet-payer.json','utf8')))).publicKey.toBase58());" 2>/dev/null || true)
PQ_ADDR=$(as_svc node -e "
const c=require('crypto');const {Keypair}=require('@solana/web3.js');
const id=JSON.parse(require('fs').readFileSync('data/relay-identity.json','utf8'));
const s=c.hkdfSync('sha256',Buffer.from(id.privateKey,'base64'),Buffer.alloc(0),Buffer.from('xchat-relay-pq-anchor-payer-v1'),32);
console.log(Keypair.fromSeed(new Uint8Array(s)).publicKey.toBase58());" 2>/dev/null || true)

# ── Done ──────────────────────────────────────────────────────────────────────
banner "Done! Your relay is live."
echo ""
echo "  Relay URL    : https://${HOSTNAME_PUBLIC}:${HTTPS_PORT}"
echo "  Status check : curl -sk https://${HOSTNAME_PUBLIC}:${HTTPS_PORT}/api/relay/info"
echo "  Config file  : $INSTALL_DIR/relay.env"
echo "  Logs         : journalctl -u xchat-relay -f"
echo ""
echo "  ── Fund two addresses (X1 mainnet) ────────────────────────────────────"
echo "  1. Faucet payer, 0.1+ XNT — pays tiny fees for people signing up here:"
echo "       ${FAUCET_ADDR:-see data/faucet-payer.json}"
echo "  2. Post-quantum key record, 0.004 XNT, once — then: systemctl restart xchat-relay"
echo "       ${PQ_ADDR:-printed in: journalctl -u xchat-relay | grep ML-DSA}"
echo "     The relay records its post-quantum key on chain so other relays can check it."
echo ""
echo "  ── Next steps ─────────────────────────────────────────────────────────"
if [[ "$DOMAIN_OK" != 1 ]]; then
    echo "  • People's browsers will not connect to a relay without a real certificate."
    echo "    Point a domain YOU OWN at this server (DNS A record -> ${PUBLIC_IP:-this server})"
    echo "    and re-run with DOMAIN=<that domain> — it gets"
    echo "    a free certificate and keeps your keys."
fi
echo "  • Back up $INSTALL_DIR/data/relay-identity.json — it is your relay's identity."
echo "  • Register on-chain (optional, recommended):"
echo "     cd $INSTALL_DIR && node tools/xchat-relay-register.js \\"
echo "       --relay-identity data/relay-identity.json \\"
echo "       --fee-payer /path/to/wallet.json \\"
echo "       --domain ${HOSTNAME_PUBLIC}:${HTTPS_PORT}"
echo ""
echo "  ── Update ─────────────────────────────────────────────────────────────"
echo "  Re-run the same install command. It updates the code and keeps your keys and settings."
echo ""
