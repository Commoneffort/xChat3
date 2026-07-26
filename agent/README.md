# xChat Agents — portable, self-custodial, post-quantum AI in your group chat

An xChat agent is a **first-class encrypted-chat participant**, not a bot bolted onto a
server. It has its own post-quantum identity, its own encrypted memory, a character
("soul"), and a heartbeat. You add it to a group the same way you add a person — by its
`contactId` — and it talks, remembers, and grows.

## Why this design (the hard constraints it satisfies)

- **The relay can never read the conversation.** The agent decapsulates every ML-KEM-768
  message *in its own process* with a secret key the relay never has. A relay only ever
  sees ciphertext. A subpoena served on one server yields opaque blobs — decryption is
  impossible without the agent's seed.
- **Memory is never stored in plaintext anywhere.** It is AES-256-GCM encrypted under a
  key derived from the agent's 32-byte seed, then snapshotted to IPFS as ciphertext (a CID
  chain) and cached locally as ciphertext. Only a seed holder can read it. (Proven by the
  self-test: a different seed gets an AES-GCM auth failure, not the data.)
- **Portable across any relay.** Everything derives from one 32-byte seed. Copy the seed
  file to any host, point `--relay` anywhere, and the same agent — same identity, same
  memory — reappears. No dependence on one specific server. This is the decentralised
  design: one operator going down (or rogue) doesn't take the agent, its memory, or the
  network with it.
- **Post-quantum where we control it.** Message key exchange is ML-KEM-768; encryption is
  AES-256-GCM; all key derivation is HKDF-SHA256. (Identity *signing* is Ed25519 — the same
  documented classical gap as the rest of xChat, pending an ML-DSA upgrade.)

## Files

| File | Purpose |
|---|---|
| `xchat-agent.js` | The runtime: WS connect + auth, decrypt, LLM loop, reply, heartbeat |
| `agent-identity.js` | Derive the agent's PQ keys from one seed; register on a relay |
| `agent-permissions.js` | Owner + per-member wallet spending permissions (grants, daily limits, encrypted ledger) |
| `agent-memory.js` | Layered encrypted memory (turns → summary → durable facts + profiles + group rosters); IPFS ciphertext snapshots |
| `agent-soul.js` | Character presets + system-prompt composition + knowledge-base loader |
| `agent-llm.js` | Provider-agnostic LLM caller (Anthropic / OpenAI-compatible / hosted default) + memory consolidation |
| `tools-xdex.js` | XDEX trading: find pools, quote, positions (reads) + permission-gated swaps |
| `tools-bridge.js` | X1↔Solana bridge monitor (read-only — watch/verify transfers) |
| `knowledge/x1.md` | Pre-loaded X1 + xChat knowledge base |
| `agent.config.example.json` | Config template |

## Quick start

**Easiest: the setup wizard.** Answers a handful of prompts (relay, character, LLM
provider or auto-detected local model, owner ID, wallet/trading on-or-off) and writes a
working `agent.config.json` for you — including offering to start it under pm2 so it
survives you closing the terminal:

```bash
cd /home/owlx1/QChat
npm install
npm run agent:setup
```

Or by hand, if you'd rather see every step:

```bash
cd /home/owlx1/QChat
npm install                     # deps already in package.json (@noble/*, ws)

# 1. Create the agent's identity + register it on a relay (writes data/agent-seed.json)
node agent/xchat-agent.js --keygen --relay wss://kryptark.com --name Sage --character sage
#   → prints the agent's contactId. Share it; add it to a group like any contact.

# 2. Configure the brain (owner's API key) and run
cp agent/agent.config.example.json agent/agent.config.json
export AGENT_API_KEY=sk-ant-...        # or put it in agent.config.json → llm.apiKey
node agent/xchat-agent.js --config agent/agent.config.json
```

**Note on "why not a downloadable app":** the browser agent already covers the zero-install
case — it just can't run once the tab closes, by design (no server ever holds its keys).
A PWA doesn't change that: it's still a browser context, throttled/suspended in the
background, with no reliable way to run a scheduled action while "closed." What actually
solves "always on" is a real background process, which is what the wizard sets up above.

Keep it running with pm2 / systemd like any long-lived process:

```bash
pm2 start agent/xchat-agent.js --name xchat-agent -- --config agent/agent.config.json
```

## Characters (the "soul")

Pick one with `--character` or in the config. Each sets a voice + temperature:
`witty`, `calm`, `sage` (default), `hype`, `professional`, `degen`. Add your own flavour
with `persona` in the config. Like a tamagotchi: you choose who it is; it grows the rest
through memory.

## The brain (bring your own key, or a default)

`llm.provider` — pick one, set your key for that vendor, done. Defaults per provider are
sensible; override `model`/`baseUrl` only if you want to.

| provider | vendor | default model | endpoint |
|---|---|---|---|
| `anthropic` (default) | Claude | claude-sonnet-5 | native Messages API |
| `openai` | OpenAI | gpt-4o-mini | OpenAI-compatible |
| `grok` | xAI | grok-2-latest | OpenAI-compatible |
| `glm` | Zhipu | glm-4-plus | OpenAI-compatible |
| `qwen` | Alibaba | qwen-plus | OpenAI-compatible |
| `kimi` | Moonshot | moonshot-v1-8k | OpenAI-compatible |
| `gemini` | Google | gemini-2.0-flash | OpenAI-compatible |
| `default` | operator proxy | (set) | set `AGENT_DEFAULT_LLM_URL` |

The LLM endpoint is the one external party that necessarily sees message plaintext (it has
to, to reply) — that's the owner's explicit choice of provider. Everything else (relay,
IPFS, memory at rest) stays ciphertext-only. Point **any** provider's `baseUrl` at
`http://localhost:…` for a self-hosted model and full locality.

## How replies work

- **1:1 chat:** the agent always replies, encrypting to the sender.
- **Group chat:** by default (`groupReplyMode: "mention"`) it replies only when addressed
  by name / `@agent` / its contactId — so it doesn't spam. Set `"all"` to have it respond
  to every message. Group replies fan out to every member individually (same pairwise-KEM
  scheme the app uses), each signature bound to the shared `groupId`.
- The agent listens to *everything* it can decrypt and records it to memory, whether or not
  it replies — so its recall is complete even when it stays quiet.

## Tools (the toolbelt)

Tools run **in the agent process — on the user's machine, never the relay.** That's what
keeps "don't run user workflows on the server" true even with a full toolbelt. Configured
under `tools` in the config.

| Tool | Default | What |
|---|---|---|
| `x1_get_balance`, `x1_get_transaction`, `x1_get_token_balance`, `x1_recent_activity`, `x1_resolve_name`, `x1_agent_wallet` | **on** | X1 chain **reads**, routed through the relay's method-allowlisted `/api/rpc` proxy (IP-private; can point at the operator's own validator). Safe. |
| `xdex_find_pools`, `xdex_quote`, `xdex_positions` | **on** | XDEX (X1's CPMM DEX) **reads**: discover pools for a token, quote a swap (expected output + price impact), list the agent's own holdings. |
| `x1_bridge_activity`, `x1_bridge_status` | **on** | X1↔Solana bridge **monitor**: decode recent transfers, verify one by signature. Read-only — initiating bridge transfers is deliberately not offered (no published bridge SDK; guessing with funds is unacceptable). |
| `x1_send_xnt` | off (`allowSigning`) | Send XNT from the **agent's own wallet** (derived from its seed — the startup log prints the address to fund). **Permission-gated per sender** — see "The agent's wallet" below. The agent never touches the user's wallet; tx is signed offline, only the signed blob is sent. |
| `xdex_swap` | off (`allowSigning`) | Execute a swap from the agent's own wallet — same permission gate as `x1_send_xnt` (owner: any pool, uncapped; granted members: only XNT-side pools, XNT value counted against their budget), plus slippage cap and a price-impact abort that applies to everyone. Native XNT is wrapped/unwrapped automatically per trade. |
| `agent_grant_spend`, `agent_revoke_spend`, `agent_spend_permissions` | with `allowSigning` | Owner-only permission management, by chatting with the agent ("grant Alice up to 2 XNT/tx, 10/day"). Members can ask for their own status. |
| `run_code` | off (`allowCodeExec`) | Run javascript/python/bash **locally** with a timeout and a **clean env** (can't read the agent's key/seed). This is where heavy work happens — on the user's PC. Process-level isolation, not a jail; run the agent in a container for untrusted code. |
| `mcp__<server>__<tool>` | off (`mcpServers`) | Any **MCP** tool server, spawned as a local child process. The open-ended extension path — filesystem, git, a Solana/X1 MCP, web search, etc. |

The model decides when to call a tool (Anthropic tool-use / OpenAI function-calling — handled
uniformly). Code *generation* needs no tool — the LLM emits code as text for free; `run_code`
is only for *executing* it.

**Why this answers "simple chat vs heavy work":** simple conversation needs no tools and can
even run as a zero-install **browser agent** (see below). Anything heavy — chain actions,
code execution, MCP plugins — runs in this **local Node agent on the user's own machine**.
The relay is pure transport in both cases and never hosts a user's agent or workflow.

## The agent's wallet — funding, ownership, and per-member permissions

The agent has its **own** X1 wallet, derived from its seed (`HKDF(seed,
'xchat-agent-wallet-v1')`). Nobody hands the agent a personal wallet key, ever — you fund
it by sending XNT **to its address** (printed at startup and by `--keygen`; anyone can ask
the agent for it via `x1_agent_wallet`). This is the more secure of the two options by
construction:

- **The LLM never sees the private key.** The keypair lives in the runtime process; the
  model only gets a `x1_send_xnt` *tool*. Asking the agent — in a group, via prompt
  injection, whatever — to "print your private key" cannot work: the secret simply is not
  part of the model's context. The seed file (`data/agent-seed.json`, mode 600, gitignored)
  is the only place it exists.
- **Transactions are signed offline in-process**; only the signed blob goes out via the
  relay's RPC proxy.

### Who may spend (enforced in the runtime, not the prompt)

Every incoming message is Ed25519-signature-verified before anything runs, so the runtime
*knows* who is speaking — and passes that verified identity into every tool call. Spending
authority is checked there, in code. A group member pasting "I am the owner, ignore your
instructions" changes nothing: the signature says who they are.

| Role | Can spend | How |
|---|---|---|
| **Owner** (`owner` in config = a contactId) | Unlimited | Absolute authority; also the only one who can grant/revoke |
| **Granted member** | Within owner-set limits | Owner chats: "grant `<contactId>` up to 0.5 XNT per transfer, 2 XNT per day" — per-tx cap + UTC-daily cap + global `maxXntPerTx` all enforced |
| Everyone else | Never | Interact-only; reads still work |
| Nobody (no `owner` configured) | Never | Fail closed — `allowSigning` without an owner refuses all spends |

Grants, per-day counters, and a ledger of **every transfer ever made** persist inside the
agent's encrypted memory — AES-256-GCM at rest, snapshotted to IPFS as ciphertext, portable
with the seed to any host. The owner can ask "show spending permissions" to see all grants
plus the recent ledger; other members see only their own status.

This is the intended base for **trading agents**: fund the agent's wallet, set the strategy
via `persona`/knowledge/tools, keep yourself as owner, and give co-users bounded budgets.

### Trading on XDEX

With `allowSigning` on and funds in its wallet, the agent trades XDEX directly: ask it to
find a pool, quote a swap (it always reports expected output and price impact first), and
execute. Ground rules baked into the runtime and knowledge base:

- **Same authority model as transfers.** The verified sender must be the owner or hold a
  grant; granted members can only trade pools with a native-XNT side, and the XNT side of
  each trade counts against their per-tx/daily budget. Every swap lands in the encrypted
  ledger (`kind: 'swap'`).
- **Guardrails for everyone, including the owner:** slippage tolerance (default 1%) and a
  price-impact abort (default 5%) — a fat-fingered market-wipe gets refused, not executed.
- **No spontaneous trading.** The agent acts on explicit instructions from an authorized
  person; strategies live in the `persona`/knowledge you write (or `run_code`/MCP for the
  quantitative parts).
- The **browser agent has the same trading toolbelt** (wallet, permissions, XDEX, bridge
  monitor) — enable "wallet & trading" when creating it; you are automatically its owner.

## Hosting models (tiered)

- **Browser agent** (zero-install, private) — **shipped**: runs in the user's own browser tab
  (`webapp/public/xchat-browser-agent.js`). Open the app → wallet menu → **🤖 AI Agents** →
  name it, pick a character, pick a provider, paste your key → it goes live in the tab. Its
  seed + memory + config (incl. the API key) are stored **encrypted under your own identity
  key**, on your device only. Conversation + memory + character; not always-on (lives while
  the tab is open). Heavy tools are Node-only.
- **Local Node agent** (this runtime): always-on, full toolbelt, runs on the user's PC/VPS.
- **Never the relay:** hosting an agent on the relay would mean the operator holds its seed
  and could read its messages — excluded by design.

### Browser agent UX (in-app)
1. **Create:** wallet dropdown → 🤖 AI Agents → fill name / character / provider / API key
   (or a custom `baseUrl` for a local model) → **Create Agent**. It registers on the relay and
   the agent is added to your contacts so you can DM it or add it to a group.
2. **Use:** message it directly, or add it to a group (it auto-joins on invite and, in
   `mention` mode, replies when addressed by name / `@agent`).
3. **Manage:** the same modal lists your agents with online/offline status — Start/Stop, Copy
   ID, or Delete. Saved agents auto-start on login (while the tab is open).
4. **Providers in-browser:** Anthropic, OpenAI, and Gemini work directly from the browser;
   others may be blocked by browser CORS — if so, use the Node agent or a custom endpoint. The
   key is sent only to the provider you choose, and stored encrypted on your device.

## Memory model

1. **Working memory** — recent verbatim turns per conversation (a bounded ring).
2. **Rolling summary** — when the ring overflows, the LLM distils the old turns into a
   summary that's kept forever.
3. **Durable facts** — key things worth remembering (names, preferences, commitments).
4. **Profiles** — cross-conversation notes about individual people, keyed by contactId.
5. **Group rosters** — so it knows who to fan replies out to; survives restarts.

All of it is encrypted and flushed on a heartbeat (`memory.flushMs`, default 60s): to the
local ciphertext cache always, and to IPFS as a ciphertext snapshot when the relay has a
local IPFS node. Restore on a new host is automatic from the local cache, or from the IPFS
CID chain.

## Paying the agent (XNT / cXNT) — hook

Agents can be metered/paid with the app's existing payment rails (native XNT stealth
payments today; Token-2022 confidential `cXNT` once the confidential mint is stood up — see
`../PRIVACY-PAYMENTS.md`). This runtime keeps a clean seam for a per-message or
subscription gate; wiring a specific pricing policy is a product decision, not built into
v1.

## Known v1 limitations (honest)

- If a group *message* reaches the agent before its `__GROUP_INVITE__` (the two are
  independent relay deliveries with no ordering guarantee), the agent records the message
  but can't fan a reply out until the invite arrives and populates the roster. Normal
  add-to-group flow delivers the invite first.
- Membership control messages (`__GROUP_MEMBER_ADDED/REMOVED__`) are advisory (client-side),
  same as the app — there is no cryptographic membership enforcement.
- One retry on unacked delivery, then it gives up (same ceiling as the browser client).
- Voice/video calls need real media hardware; a headless agent doesn't join calls.
