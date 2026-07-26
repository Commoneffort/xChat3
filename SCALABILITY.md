# Scalability — where the relay stands and how it grows

Honest assessment of what scales today, where the ceilings are, and the concrete path to
"many users, many messages." Measured on the dev relay (2026-07-07).

## What already scales well

- **Message routing is O(1) per message.** `/api/relay` does `wsClientsByContact.get(to)` (hash
  lookup) + one `JSON.stringify` + `ws.send`. No per-message disk write (live messages aren't
  persisted; only *offline* messages are queued). Measured request latency: **p50 = 4 ms**, p95 =
  20 ms. A single process routes many thousands of msgs/sec.
- **Rate limiting works and is per-IP.** A 300-request single-IP burst was correctly throttled
  (400/min general, 400/min signal, both configurable). This protects one relay from one abuser.
- **Horizontal scale is designed in via federation.** Users spread across many relays; relays
  forward messages relay-to-relay (`/api/relay/inbound`, Ed25519-authenticated). This is the
  decentralised scaling model: **don't grow one giant relay — run many, federated.** A user's IP
  is only ever exposed to their own relay, not to peer relays (see Privacy Model).

## The real ceilings (ranked)

### 1. Whole-file JSON persistence — the #1 per-relay ceiling
`identities.json`, `queue.json`, `names.json`, etc. are rewritten **in full on every change**
(`JSON.stringify(Object.fromEntries(map))` → atomic rename). Each identity is large (the ML-KEM-768
public key alone is ~1.5 KB base64), so:

| Identities | identities.json size | Cost per write |
|---|---|---|
| 90 (today) | ~157 KB | trivial |
| 10,000 | ~17 MB | noticeable event-loop stall |
| 100,000 (`MAX_IDENTITIES`) | ~170 MB | **serialization blocks the event loop for hundreds of ms per write** |

At scale this is the dominant bottleneck — a full 170 MB rebuild+write on every registration.

**Mitigation shipped today:** writes are now **debounced** (`PERSIST_DEBOUNCE_MS`, default 750 ms) so
a registration burst collapses into one flush per window instead of one-per-user. This buys
headroom (moderate thousands of identities) but does **not** remove the O(n) per-write cost.

**The real fix — SQLite (`better-sqlite3`, already a dependency):** replace the map+JSON store with
incremental row writes. `INSERT/UPDATE` one identity is O(1), not O(n), and reads stay in-memory
(load into the map at boot, or query on demand). This is the single highest-value scaling change
and is **specified but deliberately not rushed** — it's a data-model migration that must be done
with care (migrate existing `identities.json`, keep the in-memory read path, test against real
data) rather than hastily against a live store. Recommended as the next focused, tested piece of
work. Same treatment for `queue.json`.

### 2. Single Node process (single thread)
One process handles all WebSocket connections + HTTP on one core. Practical ceiling is roughly
tens of thousands of concurrent WS connections per process (memory + event-loop bound). Beyond that:

- **Preferred (decentralised): federation** — stand up more relays and let them federate. Each
  handles a subset of users; this is the model the app is built around and needs no shared state.
- **Alternative (one big logical relay): clustering + a shared backplane.** Run N worker processes
  (`pm2 -i`) behind a load balancer, but the in-memory `wsClientsByContact` is per-process, so a
  message for a user on worker B can't be routed from worker A without a shared pub/sub (Redis).
  This is a real change (Redis for presence + cross-worker routing) and trades away some of the
  zero-dependency simplicity. Only worth it if one operator must host a very large single relay
  rather than federating.

### 3. Offline message queue in memory + JSON
`msgQueueByContact` is in RAM (200 msgs/contact cap, 7-day TTL) and persisted via the same
whole-file rewrite. Folds into the SQLite migration (#1). Bounded, so not urgent.

### 4. Group calls are mesh (not the relay's problem, but a call-scale note)
1:1 and small group calls are peer-to-peer/mesh — each participant connects to every other. Fine to
~5–6 participants; CPU/bandwidth scale O(N) per participant. Large calls (a "room") would need an
**SFU** (a media-relay server everyone sends one stream to) — a separate service, out of scope
until group calls regularly run large. Signaling itself now scales (rate limit raised to 400/min —
a video call emits 30+ ICE candidates per side).

## What changed this session that helps scale/reliability

- **Signal rate limit 30 → 400/min** (configurable): a single video call exceeded the old cap and
  silently dropped ICE candidates — the root cause of calls not connecting. This is a scale fix
  (more concurrent calls per IP).
- **Persistence debounced** (#1 mitigation above).
- **Mobile call resilience**: explicit ICE-restart renegotiation + network/foreground recovery, so
  calls heal across mobile network handoffs instead of dying.
- **RPC via relay proxy → the operator's local validator** (`RPC_UPSTREAM`): removes third-party
  RPC rate-limit exposure and keeps queries on-box.

## Recommended roadmap for "many users, many messages"

1. **SQLite migration** for identities + queue (`better-sqlite3`, ready) — removes the O(n)
   per-write ceiling. Highest value; do it as a focused, tested change.
2. **Lean on federation** for horizontal scale — run additional relays and federate them; the
   protocol already routes across them. Document a simple "add a relay" runbook.
3. **Load-test with SQLite + multiple source IPs** to find the true per-relay connection ceiling
   (single-IP tests are (correctly) rate-limited, so they measure the limiter, not the server).
4. **If a single huge relay is ever required:** clustering + Redis presence/routing (§2).
5. **If large group calls are ever required:** an SFU (§4).

## Honest boundary

The debounce + rate-limit + call fixes are shipped and safe. The **SQLite migration is the change
that actually raises the per-relay user ceiling**, and it's specified here rather than done in this
pass — a live-data store migration is exactly the kind of thing to do carefully and test, not rush,
per the "don't break existing functionality" constraint.
