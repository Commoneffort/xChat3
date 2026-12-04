# xChat Relay Node — Docker Image
#
# Build:   docker build -t xchat-relay .
# Run:     docker run -d -p 9443:9443 \
#            -e RELAY_DOMAIN=myrelay.example:9443 \
#            -e FAUCET_PAYER_KEYPAIR="[1,2,...,64]" \
#            -v relay-data:/app/data \
#            xchat-relay
# Compose: cp relay.env.example relay.env && docker compose up -d
#
# RELAY_DOMAIN is bare domain:port — no https:// prefix.
#
# Relay identity is automatic: generated on first start and saved to
# /app/data/relay-identity.json (persisted via the relay-data volume) — no
# env var for it. FAUCET_PAYER_KEYPAIR (optional, recommended) is a 64-byte
# JSON array that sponsors new-user onboarding fees:
#   docker run --rm xchat-relay node -e \
#   "const {Keypair}=require('@solana/web3.js'); console.log(JSON.stringify(Array.from(Keypair.generate().secretKey)))"

FROM node:22-alpine

# Install openssl for self-signed cert generation
RUN apk add --no-cache openssl

WORKDIR /app

# Install dependencies first (better layer caching)
COPY package*.json ./
RUN npm ci --omit=dev --silent

# Copy application source
COPY webapp/ ./webapp/
COPY x1-bootstrap/ ./x1-bootstrap/
COPY programs/ ./programs/
COPY tools/ ./tools/

# Create data and certs directories with correct ownership
RUN mkdir -p data certs && \
    # Generate self-signed cert — replaced at runtime by mounting real certs
    openssl req -x509 -newkey rsa:2048 \
        -keyout certs/key.pem -out certs/cert.pem \
        -days 3650 -nodes -subj "/CN=xchat-relay" 2>/dev/null && \
    # Run as non-root for security
    addgroup -S xchat && adduser -S -G xchat xchat && \
    chown -R xchat:xchat /app

USER xchat

# Relay HTTPS port
EXPOSE 9443
# Relay HTTP port (internal, redirect to HTTPS)
EXPOSE 4000

# Health check — relay info endpoint
HEALTHCHECK --interval=30s --timeout=10s --start-period=15s --retries=3 \
    CMD wget -qO- --no-check-certificate https://localhost:9443/api/relay/info | grep -q '"xchat"' || exit 1

# Default: relay mode (no chat UI)
# Override with: docker run ... node webapp/server.js (full mode)
CMD ["node", "webapp/server.js", "relay"]
