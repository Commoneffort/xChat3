module.exports = {
  apps: [
    {
      name: 'xchat-server',
      script: 'webapp/server.js',
      cwd: __dirname,
      env: {
        PORT: 4000,
        HTTPS_PORT: 9443,
        TLS_CERT: './certs/xchat-cert.pem',
        TLS_KEY:  './certs/xchat-key.pem',
      },
      log_file: '/tmp/xchat-server.log',
      time: true,
    },
  ],
};
