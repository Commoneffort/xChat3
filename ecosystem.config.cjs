module.exports = {
  apps: [
    {
      name: 'qchat-server',
      script: 'webapp/server.js',
      cwd: __dirname,
      env: {
        PORT: 4000,
        HTTPS_PORT: 9443,
        TLS_CERT: '/home/owlx1/QChat/certs/xchat-cert.pem',
        TLS_KEY:  '/home/owlx1/QChat/certs/xchat-key.pem',
        // ── Federation ──────────────────────────────────────────────────────
        // This relay's public identity (bare host:port, no https://)
        RELAY_DOMAIN:   '193.34.212.186:9443',
        // Master relay to federate with (bare domain, no https://)
        KNOWN_RELAYS:   'staging-vero.x1.xyz',
        // This relay's own canonical HTTPS URL (for /.well-known)
        PUBLIC_URL:     'https://193.34.212.186:9443',
        // Allow the canonical app origin to POST identities and use this relay
        EXTRA_ORIGINS:  'https://staging-vero.x1.xyz',
      },
      log_file: '/tmp/xchat-server.log',
      time: true,
    },
  ],
};
