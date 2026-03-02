# xChat3 Server with Double Ratchet + Message Signatures
# This is the server.js with added columns for sig, msg_n, sig_public_key
# and runtime migrations for backward compatibility

# Copy this to staging-vero.x1.xyz:/home/jack/xchat3/webapp/server.js
# Then run: pm2 restart xchat3-server

# Key changes:
# 1. keys table: +sig_public_key TEXT DEFAULT NULL
# 2. messages table: +sig TEXT DEFAULT NULL, msg_n INTEGER DEFAULT NULL  
# 3. Runtime ALTER TABLE migrations added (safe for existing DBs)
# 4. /api/keys POST: accepts sigPublicKey, stores it
# 5. /api/keys GET: returns sigPublicKey
# 6. /api/messages POST: accepts sig, msg_n
# 7. Messages query: returns sig, msgN

# See full patch in workspace memory for details
