# xChat PQ — Security Audit Report
**Date:** 2026-03-20
**Scope:** Federation layer — server.js (proxyFetch, federationKeyLookup, forwardToRemoteRelay, /api/identity, /api/identity/update), xchat.js (bundle copy, startNewChat, @domain:port parsing)
**Prior audits:** 2026-03-07, 2026-03-08, 2026-03-11, 2026-03-14, 2026-03-16, 2026-03-19 — all prior findings resolved.

## Summary

| Severity | Count | Status |
|---|---|---|
| HIGH | 2 | Fixed |
| MEDIUM | 2 | 1 Fixed, 1 Documented |
| LOW | 1 | Fixed |
| INFO | 2 | Documented |

---

## HIGH — Fixed

### HIGH-1: Self-Signed TLS Rejection Silently Blocked All Federation

**Impact:** Node.js `https.request` rejects self-signed certificates by default (`DEPTH_ZERO_SELF_SIGNED_CERT`). `proxyFetch` in server.js had no `rejectUnauthorized` option, causing every inter-relay federation call (key lookups, inbound forwarding, gossip) to fail with a TLS error. Relays appeared "alive" in the peer list (gossip still called `addOrUpdatePeer` before the request was made) but no actual data was exchanged.

**Fix:** Added `rejectUnauthorized` parameter to `proxyFetch` (default `true`). All inter-relay federation calls pass `rejectUnauthorized: false`:
- `federationKeyLookup`
- `forwardToRemoteRelay` — both challenge fetch and inbound POST
- Gossip: announce, info, peers

Cross-origin requests from `/api/og` and `/api/proxy` (user-initiated proxying) continue to use `rejectUnauthorized: true`.

---

### HIGH-2: CRIT-2 Mitigation Blocked Cross-Relay Contact Add

**Impact:** When a user added a contact from a different relay, the server returned `source: 'remote'` for the federation-sourced keys. The client CRIT-2 mitigation sets `requiresOnChainVerification: true` → nulls the keys → falls through to v3 on-chain lookup → lookup finds nothing → "user not found" error. Cross-relay contacts were impossible to add even when federation was working correctly.

**Fix:** The contact bundle (copied from sidebar) now includes `relayDomain`. `startNewChat` extracts `relayDomain` and uses `lookupContactOnRemoteRelay` to query the contact's home relay directly. This path never goes through the server-side federation key lookup, so the CRIT-2 flag is never set.

---

## MEDIUM

### MEDIUM-1: Port Range Not Validated in relayDomain (Fixed)

**Impact:** The regex `:\d{1,5}` in `/api/identity` and `/api/identity/update` accepts port numbers 0–99999. Ports > 65535 are invalid and could cause unexpected behavior in URL construction or federation routing.

**Fix:** Added explicit `parseInt(port) >= 1 && parseInt(port) <= 65535` check after regex match in both endpoints (server.js). Same fix applied in xchat.js `@domain:port` parsing.

---

### MEDIUM-2: Gossip Peer Status Misleading (Documented — by design)

**Impact:** `addOrUpdatePeer(domain, { lastSeen: Date.now() })` is called before the actual federation request in gossip announce/info/peers. If the subsequent `proxyFetch` fails (e.g. TLS error, network timeout), the peer is still marked as recently seen. The peer list shows peers as "alive" even when they are unreachable.

**Status:** Documented. Changing this would require restructuring the gossip flow. The impact is cosmetic (misleading logs) rather than a security risk — the peer list is not used as a trust signal.

---

## LOW — Fixed

### LOW-1: `/api/identity/update` Used Inconsistent relayDomain Regex

**Impact:** `/api/identity/update` used `[a-zA-Z0-9._:-]+` (loose — allows multiple colons, no length bounds) while `/api/identity` used the stricter `[a-zA-Z0-9._-]+(:\d{1,5})?` pattern. An attacker could supply a malformed relayDomain via the update endpoint that would pass validation but be rejected at registration.

**Fix:** Standardized `/api/identity/update` to use the same regex and length checks as `/api/identity` (3–128 chars, single `host:port` format, port 1–65535).

---

## INFO

### INFO-1: Contact Bundle Includes keyHash — Key Substitution Prevented

The contact bundle now includes `keyHash = SHA-256(mlKemPubKey || signPubKey)`. When `startNewChat` fetches keys from a remote relay using the bundle's `relayDomain`, the existing `bundleKeyHash` verification (line 4684 in xchat.js) runs automatically. A malicious relay cannot substitute different keys for the contactId without the hash check failing.

---

### INFO-2: TLS MITM on Gossip Pubkey Cache (Known Limitation)

Inter-relay TLS uses `rejectUnauthorized: false` for self-signed cert compatibility. A network-level attacker who can intercept traffic between two relays could serve a fraudulent pubkey during the TOFU exchange. This is mitigated by:
- On-chain pubkey registration (relay operators should run `xchat-relay-register.js`)
- `TRUSTED_RELAY_DOMAINS` allowlist for production deployments
- The `[SECURITY]` warning logged on pubkey mismatch vs on-chain PDA

Full resolution requires pinning all peer pubkeys to on-chain PDAs and rejecting unregistered relays. Out of scope for this session.

---

---

## Additional Findings (2026-03-20, post-federation testing)

### HIGH-3: `from_relay` / `fromRelay` Regex Rejected Bare-IP Relays (Fixed)

**Impact:** `/api/relay/inbound` and `/api/relay/site-announce` validated the sender domain against `^[a-zA-Z0-9._-]+$` — no colon allowed. Any relay identified by bare IP and port (e.g. `193.34.212.186:9443`) was rejected with HTTP 400 before signature verification. Inbound federation from IP-addressed relays was completely broken in both directions.

**Fix:** Updated both validators to `^[a-zA-Z0-9._-]+(:\d{1,5})?$` with explicit port range check `1–65535`, matching the pattern used in `/api/identity`.

---

### MEDIUM-3: relayDomain Auto-Stamp Overwrote Foreign Identities (Fixed)

**Impact:** `POST /api/identity` stamped `RELAY_DOMAIN` as the default `relayDomain` for any identity that didn't supply one — including existing entries with `relayDomain: null` that had been cached via federation key lookup. A backfill run to fix legacy null entries compounded this: it stamped all null-domain entries with the local relay's domain, including contacts registered on other relays. Result: the routing code saw `homeRelay === RELAY_DOMAIN` for remote contacts and queued instead of forwarding.

**Fix:** Auto-stamp only applies to brand-new registrations (`!existing`). Re-registrations of existing entries keep whatever relayDomain is already stored. Affected identities were corrected directly in `data/identities.json`.

---

### LOW-2: Routing Trusted Stale relayDomain Without Connectivity Check (Fixed)

**Impact:** If a contact's `relayDomain` in `identityMap` pointed to this relay but the contact was not connected via WebSocket, the message was queued locally with no attempt to verify the relayDomain was still accurate. A stale or incorrectly-stamped relayDomain would silently drop messages into the local queue indefinitely.

**Fix:** Added routing fallback: if `homeRelay === RELAY_DOMAIN` (or missing) AND the recipient has no active WebSocket connection, perform a fresh `federationKeyLookup` before queuing. If a peer returns a different relayDomain, forward there and update the cached entry.

---

## Deployment Notes

- Reverse proxies (HAProxy, nginx, Caddy) must route **both** `/api/` and `/.well-known/` to the relay backend. Proxying only `/.well-known/` leaves federation broken — key lookups and inbound message delivery use `/api/` paths.
- `X-Forwarded-Host` is not trusted by server.js. Operators behind a proxy must set `PUBLIC_URL` in relay.env.
- `pm2 reload ecosystem.config.cjs --update-env` — use `reload` (zero-downtime) not `restart` when updating env vars.
- Other relay operators should pull `webapp/server.js` to get the `from_relay` regex fix — without it their relay rejects inbound messages from IP:port relays.
