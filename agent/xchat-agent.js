#!/usr/bin/env node
/**
 * xchat-agent.js — Autonomous, self-custodial AI agent for xChat groups.
 *
 * The agent is a first-class xChat participant with its own post-quantum identity,
 * its own encrypted memory, a "soul" (character), and a heartbeat. It:
 *   1. Connects to ANY relay over WebSocket and completes Ed25519 challenge-response auth.
 *   2. Decapsulates incoming ML-KEM-768 messages IN-PROCESS with its own secret key —
 *      the relay only ever relays ciphertext and can never read the conversation.
 *   3. Runs a provider-agnostic LLM loop (the owner's API key) to generate replies.
 *   4. Replies with the same wire-format the browser client uses (1:1 or group fan-out),
 *      so members see it as a normal encrypted message.
 *   5. Remembers people and conversations in layered memory that is AES-256-GCM encrypted
 *      under a seed-derived key and snapshotted to IPFS as CIPHERTEXT — never plaintext on
 *      any server. A subpoena on one host yields an opaque blob.
 *   6. Beats a heartbeat: periodic memory flush + liveness ping + reconnect with backoff.
 *
 * Portability: everything is derived from one 32-byte seed. Copy the seed file to any
 * host, point --relay anywhere, and the same agent — same identity, same memory (via the
 * IPFS CID chain) — reappears. No dependence on this exact server.
 *
 * Usage:
 *   node xchat-agent.js --keygen [--relay wss://relay.example]       # create identity + register
 *   node xchat-agent.js --config agent/agent.config.json            # run
 *
 * Config precedence: CLI flags > env > config file. See agent.config.example.json.
 */

import WebSocket from 'ws';
import { readFileSync, existsSync } from 'fs';
import { ed25519 } from '@noble/curves/ed25519';

import {
    xchatEncapsulate, xchatDecapsulate,
    computeMatchTag, tagsEqual,
    encryptPayload, decryptPayload,
    signContent, verifyContent, computeKeyHash, buildAuthChallengeDigest,
    deriveMlDsaKeypair, signContentPQ, verifyContentHybrid, signAuthChallengePQ,
    mlDsaKeyHash,
    b58decode, b64encode, b64decode,
    decryptFromStorage, deriveStorageKey,
} from '../webapp/public/xchat-pq-crypto.js';

import { deriveAgentIdentity, loadOrCreateSeed, registerAgentIdentity } from './agent-identity.js';
import { httpRequest } from './agent-http.js';
import { AgentMemory } from './agent-memory.js';
import { AgentLLM, consolidateMemory, PROVIDERS, keyFor } from './agent-llm.js';
import { resolveSoul, composeSystemPrompt, CHARACTERS, DEFAULT_CHARACTER } from './agent-soul.js';
import { ToolRegistry } from './agent-tools.js';
import { AgentPermissions, buildPermissionTools } from './agent-permissions.js';
import { AgentPolicy, buildPolicyTools } from './agent-policy.js';
import { AgentSchedule, buildScheduleTools } from './agent-schedule.js';
import { AgentKnowledge, buildKnowledgeTools } from './agent-knowledge.js';
import { AgentDirectives, buildDirectiveTools } from './agent-directives.js';
import {
    anchorMemoryCid, lookupMemoryAnchor, lookupIdentityAnchor,
    anchorAgentPqSigningKeyV2, lookupPqSigningAnchor,
} from './agent-anchor.js';
import { buildX1Tools } from './tools-x1.js';
import { buildXdexTools } from './tools-xdex.js';
import { buildBridgeTools } from './tools-bridge.js';
import { buildWebTools } from './tools-web.js';
import { buildBrowseTools } from './tools-browse.js';
import { buildExecTools } from './tools-exec.js';
import { AgentBilling } from './agent-billing.js';
import { publishListing, withdrawListing } from './agent-market.js';
import { makeRpc, makeVerifyRpc } from './agent-anchor.js';
import { buildDevTools, runOpenCode, canTriggerWorkflows, dispatchWorkflow } from './tools-dev.js';
import { connectMcpServers } from './tools-mcp.js';
import { CAPSULE_PREFIX, CAPSULE_REQUEST, deriveCapsuleKey, makeCapsule, openCapsule, RESTORE_GIVE_UP_MS } from '../webapp/public/xchat-agent-capsule.js';

// ── CLI / config ────────────────────────────────────────────────────────────────
const args    = process.argv.slice(2);
const getArg  = (f) => { const i = args.indexOf(f); return i !== -1 ? args[i + 1] : null; };
const hasFlag = (f) => args.includes(f);

const configPath = getArg('--config') || 'agent/agent.config.json';
let fileCfg = {};
if (existsSync(configPath)) {
    try { fileCfg = JSON.parse(readFileSync(configPath, 'utf8')); }
    catch (e) { console.error(`Cannot parse ${configPath}: ${e.message}`); process.exit(1); }
}

const cfg = {
    seedFile:   getArg('--seed')  || fileCfg.seedFile  || 'data/agent-seed.json',
    relay:      getArg('--relay') || fileCfg.relay     || process.env.AGENT_RELAY || 'wss://kryptark.com',
    name:       getArg('--name')  || fileCfg.name      || 'Agent',
    // The agent's OWNER: the contactId with absolute authority (spending, granting
    // other members limited spending). Verified per-message via Ed25519 signatures.
    // Without an owner, wallet spending is disabled for everyone (fail closed).
    owner:      getArg('--owner') || fileCfg.owner || process.env.AGENT_OWNER || '',
    character:  getArg('--character') || fileCfg.character || DEFAULT_CHARACTER,
    persona:    fileCfg.persona || '',
    groupReplyMode: fileCfg.groupReplyMode || 'mention',   // 'mention' | 'all'
    // Who may DM this agent directly. Default CLOSED (owner only): a contactId is public,
    // so otherwise anyone who learns it can burn the owner's LLM credits at will. Group
    // messages are never gated by this — group membership is already an explicit decision.
    allowPublicDms: !!fileCfg.allowPublicDms || hasFlag('--allow-public-dms'),
    // Send each person their own memory capsule (see xchat-agent-capsule.js). On by default.
    memoryCapsules: fileCfg.memoryCapsules !== false,
    llm: {
        provider:  getArg('--provider') || fileCfg.llm?.provider || process.env.AGENT_LLM_PROVIDER || 'anthropic',
        apiKey:    fileCfg.llm?.apiKey || process.env.AGENT_API_KEY || process.env.ANTHROPIC_API_KEY || process.env.OPENAI_API_KEY || '',
        model:     fileCfg.llm?.model || process.env.AGENT_LLM_MODEL || '',
        baseUrl:   fileCfg.llm?.baseUrl || process.env.AGENT_LLM_URL || process.env.AGENT_DEFAULT_LLM_URL || '',
        maxTokens: fileCfg.llm?.maxTokens || 700,
    },
    memory: {
        cacheFile: fileCfg.memory?.cacheFile || 'data/agent-memory.enc',
        maxTurns:  fileCfg.memory?.maxTurns || 40,
        flushMs:   fileCfg.memory?.flushMs || 60000,      // heartbeat memory flush interval
        useIPFS:   fileCfg.memory?.useIPFS !== false,     // snapshot to relay IPFS if available
        // Anchor the latest memory CID on-chain (xchat_pq_v2 MessageArchive PDA) so a new
        // host with nothing local can restore memory purely from the chain. On by default
        // whenever useIPFS is (there's nothing to anchor otherwise). Paid by a disposable
        // fee-payer derived from anchorFeePayerSeed and funded via the public user-faucet
        // program — NEVER the agent's trading wallet, which is deliberately publicly
        // disclosed for funding and would otherwise link every anchor transaction (and thus
        // every conversation this agent has ever anchored) back to one known address. Set
        // memory.anchorOnChain: false to disable entirely if desired.
        anchorOnChain:     fileCfg.memory?.anchorOnChain !== false && fileCfg.memory?.useIPFS !== false,
        anchorMinIntervalMs: fileCfg.memory?.anchorMinIntervalMs || 3600000, // ≤1 anchor tx/hour
    },
    tools: {
        x1:            fileCfg.tools?.x1 !== false,                 // X1 read tools: on by default
        allowSigning:  !!fileCfg.tools?.allowSigning,              // XNT transfers from agent wallet: opt-in
        maxXntPerTx:   fileCfg.tools?.maxXntPerTx || 1,            // safety cap per transfer
        allowCodeExec: !!fileCfg.tools?.allowCodeExec,             // local sandboxed code exec: opt-in
        execTimeoutMs: fileCfg.tools?.execTimeoutMs || 15000,
        mcpServers:    Array.isArray(fileCfg.tools?.mcpServers) ? fileCfg.tools.mcpServers : [],
        // OpenCode bridge (owner-only): { dir: "/path/to/project", model?: "provider/model", timeoutMs? }
        opencode:      fileCfg.tools?.opencode?.dir ? fileCfg.tools.opencode : null,
    },
    // GitHub workflow_dispatch from chat: { repo: "owner/name", workflows: ["deploy.yml"], allowed: [contactIds], ref?: "main" }
    // Token comes from env GITHUB_TOKEN on the machine running the agent (never the config file).
    github: fileCfg.github?.repo ? fileCfg.github : null,
    // Paid service (marketplace): { pricePerMessageXnt, freeMessagesPerDay, payTo? } — see agent-billing.js
    billing: fileCfg.billing || null,
    // Marketplace listing text for /publish: { description, tags: [] }
    listing: fileCfg.listing || {},
    // Accept self-signed relay certs (dev / self-hosted relays only). Off by default so
    // production (valid cert, e.g. kryptark.com) verifies TLS. LLM calls ALWAYS verify.
    insecureTLS: hasFlag('--insecure') || !!fileCfg.insecureTLS,
    verbose: hasFlag('--verbose') || !!fileCfg.verbose,
};

const doKeygen = hasFlag('--keygen');

// ── URL helpers ───────────────────────────────────────────────────────────────
function toApiBase(relay) {
    return relay.replace(/^wss:\/\//, 'https://').replace(/^ws:\/\//, 'http://').replace(/\/ws.*$/, '').replace(/\/$/, '');
}
function toWsUrl(relay, contactId) {
    let base = relay.replace(/^https:\/\//, 'wss://').replace(/^http:\/\//, 'ws://').replace(/\/ws(\?.*)?$/, '');
    return `${base}/ws?contactId=${encodeURIComponent(contactId)}`;
}
function toRelayDomain(relay) {
    return relay.replace(/^wss?:\/\//, '').replace(/^https?:\/\//, '').replace(/\/.*$/, '');
}

const API_BASE     = toApiBase(cfg.relay);
const RELAY_DOMAIN = toRelayDomain(cfg.relay);

// ── Boot identity ───────────────────────────────────────────────────────────────
const { seed } = loadOrCreateSeed(cfg.seedFile, doKeygen);
const id = deriveAgentIdentity(seed);

console.log('╔══════════════════════════════════════════════════════════════');
console.log(`║ xChat Agent "${cfg.name}"  (${CHARACTERS[cfg.character]?.label || cfg.character})`);
console.log(`║ contactId : ${id.contactIdB58}`);
console.log(`║ relay     : ${cfg.relay}`);
console.log('╚══════════════════════════════════════════════════════════════');

if (doKeygen) {
    console.log('[Keygen] Registering identity on relay...');
    const ok = await registerAgentIdentity(id, API_BASE, RELAY_DOMAIN, { insecure: cfg.insecureTLS });
    console.log(ok ? '[Keygen] ✓ Registered.' : '[Keygen] ⚠ Registration not confirmed (relay may require on-chain registration).');
    console.log(`[Keygen] Seed saved to ${cfg.seedFile} — this file IS the agent. Back it up; guard it.`);
    console.log('[Keygen] Share this contactId so people can add the agent to a group:');
    console.log('');
    console.log(`  ${id.contactIdB58}`);
    console.log('');
    console.log('Full contact bundle (contactId + keys):');
    console.log(JSON.stringify({ contactId: id.contactIdB58, mlKemPubKey: id.mlKemPubKeyB64, signPubKey: id.signPubKeyB64 }));
    {
        const { Keypair } = await import('@solana/web3.js');
        console.log('');
        console.log(`Agent wallet (fund this address with XNT for on-chain actions):`);
        console.log(`  ${Keypair.fromSeed(id.walletSeed.slice(0, 32)).publicKey.toBase58()}`);
        console.log('');
        console.log('To enable spending, set in the config:');
        console.log('  "owner": "<YOUR contactId>"        ← absolute authority (you)');
        console.log('  "tools": { "allowSigning": true }  ← then ask the agent to grant others limits');
    }
    process.exit(0);
}

// ── Wire up brain, soul, memory ───────────────────────────────────────────────
const llm  = new AgentLLM(cfg.llm);
if (!llm.configured) {
    console.error(`[Agent] No LLM configured. Set an API key (AGENT_API_KEY) or llm.apiKey in ${configPath},`);
    console.error(`[Agent] or provider "default" with a baseUrl. Provider: "${cfg.llm.provider}".`);
    process.exit(1);
}
const soul = resolveSoul({ name: cfg.name, character: cfg.character, persona: cfg.persona });

// IPFS uploader/fetcher — ciphertext in, CID out. Uses the relay's local Kubo via
// /api/ipfs-add if it has one; otherwise memory stays in the encrypted local cache.
async function ipfsUpload(bytes) {
    if (!cfg.memory.useIPFS) return null;
    const boundary = '----xchatAgentMem' + Math.random().toString(36).slice(2);
    const pre = Buffer.from(
        `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="mem"\r\n`
        + `Content-Type: application/octet-stream\r\n\r\n`);
    const post = Buffer.from(`\r\n--${boundary}--\r\n`);
    const body = Buffer.concat([pre, Buffer.from(bytes), post]);
    const res = await httpRequest(`${API_BASE}/api/ipfs-add?pin=true`, {
        method: 'POST',
        headers: { 'Content-Type': `multipart/form-data; boundary=${boundary}`, 'Content-Length': body.length },
        body, insecure: cfg.insecureTLS, timeout: 120000,
    });
    if (!res.ok) throw new Error(`ipfs-add ${res.status}`);
    const last = res.text().trim().split('\n').filter(Boolean).pop();
    const hash = last ? JSON.parse(last).Hash : null;
    if (!hash) throw new Error('no CID in ipfs-add response');
    return hash;
}
async function ipfsFetch(cid) {
    const res = await httpRequest(`${API_BASE}/api/content/${encodeURIComponent(cid)}`, { insecure: cfg.insecureTLS });
    if (!res.ok) throw new Error(`content ${res.status}`);
    return new Uint8Array(res.buffer);
}

const memory = new AgentMemory(id, {
    cacheFile:  cfg.memory.cacheFile,
    maxTurns:   cfg.memory.maxTurns,
    ipfsUpload: cfg.memory.useIPFS ? ipfsUpload : null,
    ipfsFetch,
});
let restored = memory.load();
if (restored) console.log('[Memory] Restored from encrypted local cache.');

/**
 * Compare our memory with the on-chain backup and take the backup if it is newer: a new host
 * with only the seed, or a host the agent has come back to. While a backup exists that we
 * could not load, `unrestoredSince` is set and maybeAnchorMemory() leaves its pointer alone.
 * Without that, an agent that booted during an outage started empty and later pointed the
 * chain at the empty memory, losing the real one.
 */
let lastAnchoredCid = null, lastSyncTry = 0;
async function syncMemoryFromChain({ hadLocal }) {
    lastSyncTry = Date.now();
    const since = memory.state.unrestoredSince;
    const settle = () => { delete memory.state.unrestoredSince; return true; };
    let anchor;
    try {
        anchor = await lookupMemoryAnchor({ apiBase: API_BASE, insecure: cfg.insecureTLS, anchorSeed: id.anchorSeed, archiveAuthSeed: id.archiveAuthSeed, contactId: id.contactId });
    } catch (e) {
        console.warn('[Memory] could not read the on-chain backup pointer:', e.message);
        if (!hadLocal) memory.state.unrestoredSince = since || Date.now();
        return false;
    }
    if (!anchor?.cid) return settle();
    if (anchor.cid === memory.latestCid()) { lastAnchoredCid = anchor.cid; return settle(); }
    if (hadLocal && anchor.seq <= memory.state.seq) return settle();
    if (await memory.restoreFromIPFS(anchor, { append: !hadLocal })) {
        lastAnchoredCid = anchor.cid; restored = true;
        console.log(`[Memory] Restored from on-chain anchor (seq ${anchor.seq}, CID ${anchor.cid.slice(0, 12)}…).`);
        return settle();
    }
    // A snapshot from the browser version of this agent is ours but in another format. Keep our
    // own memory and continue its numbering, or every anchor would be refused as out of date.
    const fromBrowser = memory.lastBlob && decryptFromStorage(deriveStorageKey(id.signPrivKey), Buffer.from(memory.lastBlob).toString('utf8').trim());
    if (fromBrowser || (since && Date.now() - since > RESTORE_GIVE_UP_MS)) {
        console.warn(fromBrowser ? '[Memory] The on-chain backup was made by the browser version of this agent, whose format this one cannot read. Starting from local memory.'
            : '[Memory] The on-chain backup has been unreachable for 3 days. Continuing without it.');
        memory.state.seq = Math.max(memory.state.seq, anchor.seq);
        return settle();
    }
    memory.state.unrestoredSince = since || Date.now();
    return false;
}
if (cfg.memory.anchorOnChain) await syncMemoryFromChain({ hadLocal: restored && !memory.state.unrestoredSince });
if (!restored) console.log('[Memory] Fresh memory.');

// Model chosen by the owner from chat (/model, /provider) survives restarts: it lives in
// the encrypted memory, so it also follows the seed to another host. Config stays the
// fallback if the saved choice can no longer work (e.g. its key was removed).
function apiKeyFor(provider) {
    return keyFor(provider, cfg.llm) || (provider === cfg.llm.provider ? cfg.llm.apiKey : '');
}
if (memory.state.llm?.provider) {
    try {
        const o = memory.state.llm;
        llm.switchTo({ provider: o.provider, model: o.model, baseUrl: o.baseUrl, apiKey: apiKeyFor(o.provider) });
        console.log(`[LLM] using owner-selected ${o.provider} / ${o.model}`);
    } catch (e) { console.warn('[LLM] saved model choice no longer works, using config:', e.message); }
}

// ── Permissions: owner + per-member spend grants, persisted encrypted in memory ──
const permissions = new AgentPermissions({ owner: cfg.owner, memory });
if (cfg.tools.allowSigning && !cfg.owner) {
    console.warn('[Perms] ⚠ signing is enabled but no `owner` is configured — spending is REFUSED for everyone.');
    console.warn('[Perms]   Set "owner": "<your contactId>" in the config (or --owner) to enable it.');
} else if (cfg.owner) {
    console.log(`[Perms] owner: ${cfg.owner.slice(0, 12)}… (absolute); others spend only via owner grants`);
}
if (cfg.allowPublicDms) {
    console.warn('[DMs] public DMs are ENABLED — anyone who learns this contactId can DM the agent and spend your LLM credits.');
} else if (!cfg.owner) {
    console.warn('[DMs] public DMs are off and no `owner` is set — ALL direct messages will be ignored.');
    console.warn('[DMs]   Set "owner": "<your contactId>" to talk to it 1:1, or "allowPublicDms": true to open it up.');
} else {
    console.log('[DMs] owner-only (set "allowPublicDms": true to let anyone DM this agent)');
}

// ── Owner policy: runtime-enforced trading rules, persisted encrypted in memory ──
const policy = new AgentPolicy({ memory, permissions });
if (policy.policy) console.log('[Policy] owner policy loaded:', canonicalPreview(policy.policy));
function canonicalPreview(p) {
    return Object.entries(p).filter(([k]) => !['v', 'setBy', 'setAt', 'ownerSig'].includes(k))
        .map(([k, v]) => `${k}=${Array.isArray(v) ? v.length + ' items' : v}`).join(' ');
}

// ── Scheduled recurring actions (owner-only; e.g. periodic DCA) ──────────────────
// Node-only capability — see agent-schedule.js header for why the browser agent
// deliberately doesn't offer this (it stops the moment the tab closes).
const schedule = new AgentSchedule({ memory, permissions });
if (schedule.list().filter((t) => t.active).length) {
    console.log(`[Schedule] ${schedule.list().filter((t) => t.active).length} active scheduled task(s) restored`);
}

// ── Owner knowledge base + standing directives ──────────────────────────────────
// Both persist in the same encrypted memory as everything above, so they survive a
// restart, snapshot to IPFS as ciphertext, and travel with the seed to another host.
const knowledge  = new AgentKnowledge({ memory, permissions });
const directives = new AgentDirectives({ memory, permissions, schedule });
{
    const k = knowledge.activeEntries().length, d = directives.activeDirectives().length;
    if (k) console.log(`[Knowledge] ${k} entr${k === 1 ? 'y' : 'ies'} active (${knowledge.usedChars()} chars)`);
    const over = knowledge.compose().dropped;
    if (over.length) console.warn(`[Knowledge] ⚠ over budget — NOT in the prompt: ${over.join(', ')}`);
    if (d) console.log(`[Directives] ${d} standing instruction${d === 1 ? '' : 's'} active`);
}

// ── Toolbelt (all runs in THIS process — on the user's machine, never the relay) ──
const registry = new ToolRegistry();
if (cfg.tools.x1) {
    registry.registerMany(buildX1Tools({
        apiBase: API_BASE, insecure: cfg.insecureTLS, walletSeed: id.walletSeed,
        allowSigning: cfg.tools.allowSigning, maxXntPerTx: cfg.tools.maxXntPerTx,
        permissions, policy,
    }));
    registry.registerMany(buildXdexTools({
        apiBase: API_BASE, insecure: cfg.insecureTLS, walletSeed: id.walletSeed,
        allowSigning: cfg.tools.allowSigning, maxXntPerTx: cfg.tools.maxXntPerTx,
        permissions, policy,
    }));
    registry.registerMany(buildBridgeTools({ apiBase: API_BASE, insecure: cfg.insecureTLS }));
    registry.registerMany(buildWebTools({ apiBase: API_BASE, insecure: cfg.insecureTLS, identity: id, permissions }));
    if (cfg.tools.allowSigning) {
        registry.registerMany(buildPermissionTools(permissions));
        registry.registerMany(buildPolicyTools(policy, () => registry));
        registry.registerMany(buildScheduleTools(schedule));
    }
}
// Knowledge + directives are registered UNCONDITIONALLY — outside the `cfg.tools.x1`
// and `allowSigning` gates above. Neither touches the wallet or the chain, and an agent
// with no on-chain tools at all is precisely the case where curated knowledge and
// standing instructions are the entire reason for running it. Mutations are still
// owner-only, enforced inside the modules against the verified sender.
registry.registerMany(buildBrowseTools({ apiBase: API_BASE, insecure: cfg.insecureTLS, identity: id }));
registry.registerMany(buildKnowledgeTools(knowledge));
registry.registerMany(buildDirectiveTools(directives));
registry.registerMany(buildExecTools({ allowCodeExec: cfg.tools.allowCodeExec, timeoutMs: cfg.tools.execTimeoutMs, permissions }));
registry.registerMany(buildDevTools({ opencode: cfg.tools.opencode, permissions }));
let mcpClients = [];
if (cfg.tools.mcpServers.length) {
    const { tools, clients } = await connectMcpServers(cfg.tools.mcpServers, { permissions });
    registry.registerMany(tools);
    mcpClients = clients;
}
console.log(`[Tools] ${registry.size} available: ${registry.names().join(', ') || '(none)'}`);

// The agent's own fundable wallet address (public). Derived from the seed in-process;
// the private key never enters LLM context and has no disclosure path from chat.
const { Keypair } = await import('@solana/web3.js');
const agentWalletAddress = Keypair.fromSeed(id.walletSeed.slice(0, 32)).publicKey.toBase58();

// Public access for strangers (marketplace). Payments go to the agent's own wallet unless
// billing.payTo says otherwise.
let billing = null;
if (cfg.billing) {
    try {
        billing = new AgentBilling({ memory, cfg: { ...cfg.billing, payTo: cfg.billing.payTo || agentWalletAddress }, rpc: makeVerifyRpc({ apiBase: API_BASE, insecure: cfg.insecureTLS }) });
        console.log(`[Billing] public DMs open: ${billing.priceText()}`);
    } catch (e) { console.error('[Billing] disabled —', e.message); }
}
console.log(`[Wallet] agent address: ${agentWalletAddress} (fund this for on-chain actions)`);
if (cfg.tools.allowSigning) {
    console.log(`[Wallet] signing ENABLED — owner uncapped, granted members ≤ ${cfg.tools.maxXntPerTx} XNT/tx + their grant limits`);
}

// ── Contact key cache (recipients we encrypt replies to) ────────────────────────
const contactKeys = new Map(); // contactId -> { mlKemPubKey:Uint8Array, signPubKey:Uint8Array, relayDomain }
// SECURITY (round-3 audit, Critical): a relay is untrusted infrastructure — every other
// runtime in this codebase (xchat.js's startNewChat v2 check) already refuses to trust
// relay-supplied keys without independently verifying them against the on-chain
// key_hash. This function never did that: it cached and returned whatever keys the
// relay handed back, no questions asked. Since these are the exact keys used both to
// verify a sender's Ed25519 signature (deciding who "the owner" is for uncapped wallet
// authority — see agent-permissions.js) AND to encrypt replies, a malicious or
// compromised relay could substitute its own keys for the owner's contactId, sign a
// message as "the owner", and drain the agent's wallet — or just read every reply the
// agent ever sends. Fixed to match the human client's fail-closed posture: no on-chain
// anchor, an RPC failure, or a key_hash mismatch all refuse the keys rather than trust
// them.
async function getContactKeys(contactId) {
    if (contactKeys.has(contactId)) return contactKeys.get(contactId);
    try {
        const res = await httpRequest(`${API_BASE}/api/identity/contact/${encodeURIComponent(contactId)}`, { insecure: cfg.insecureTLS });
        const data = res.json();
        if (data.mlKemPubKey && data.signPubKey) {
            const mlKemPubKey = b64decode(data.mlKemPubKey);
            const signPubKey  = b64decode(data.signPubKey);

            let anchor;
            try {
                anchor = await lookupIdentityAnchor({ apiBase: API_BASE, insecure: cfg.insecureTLS, contactId: b58decode(contactId) });
            } catch (e) {
                console.warn('[Keys] SECURITY: on-chain verification failed for', contactId.slice(0, 8), '— refusing unverified relay-supplied keys:', e.message);
                return null;
            }
            if (!anchor) {
                console.warn('[Keys] SECURITY: no on-chain anchor for', contactId.slice(0, 8), '— refusing unverified relay-supplied keys');
                return null;
            }
            const keyHash = computeKeyHash(mlKemPubKey, signPubKey);
            if (b64encode(keyHash) !== b64encode(anchor.keyHash)) {
                console.warn('[Keys] SECURITY: relay-supplied keys for', contactId.slice(0, 8), 'do NOT match on-chain key_hash — refusing (possible malicious/compromised relay)');
                return null;
            }

            // ML-DSA key: never trusted on the relay's word alone. Once set, verifyContentHybrid
            // REQUIRES a valid sig2 from this peer, so (a) a key the relay substituted would let
            // a relay that has broken Ed25519 forge messages, and (b) a key the relay WITHHELD
            // would silently downgrade the peer to Ed25519-only. Both are closed by checking the
            // on-chain PQ commitment: commitment present -> the relay's key must match it or the
            // peer is refused; no commitment (definitive) -> TOFU; RPC failure -> refuse.
            let mlDsaPubKey = (typeof data.mlDsaPubKey === 'string' && data.mlDsaPubKey)
                ? b64decode(data.mlDsaPubKey) : null;
            if (mlDsaPubKey && mlDsaPubKey.length !== 1952) mlDsaPubKey = null;
            let pq;
            try {
                pq = await lookupPqSigningAnchor({ apiBase: API_BASE, insecure: cfg.insecureTLS, contactId: b58decode(contactId) });
            } catch (e) {
                console.warn('[Keys] SECURITY: could not check the PQ commitment for', contactId.slice(0, 8), '— refusing:', e.message);
                return null;
            }
            if (pq.found) {
                if (!mlDsaPubKey || b64encode(mlDsaKeyHash(mlDsaPubKey)) !== b64encode(pq.keyHash)) {
                    console.warn('[Keys] SECURITY:', contactId.slice(0, 8), 'has an on-chain ML-DSA commitment but the relay',
                        mlDsaPubKey ? 'served a key that does NOT match it' : 'withheld the key', '— refusing');
                    return null;
                }
            }

            const rec = {
                mlKemPubKey,
                signPubKey,
                mlDsaPubKey,
                pqVerified: !!pq.found,
                relayDomain: data.relayDomain || null,
                x1nsName:    data.x1nsName || null,
            };
            if (mlDsaPubKey) contactKeys.set(contactId, rec);   // without one their messages are refused: look again next time
            return rec;
        }
    } catch (e) {
        if (cfg.verbose) console.warn('[Keys] lookup failed for', contactId.slice(0, 8), e.message);
    }
    return null;
}

// ── Replay protection + reply state ─────────────────────────────────────────────
// Replay bounds for incoming messages. A relay keeps every envelope it carries and can deliver
// it again later; the seen-`mid` record stops that only while it still holds the id. Nothing
// legitimate arrives after the relay queue's 7-day TTL, so a signed timestamp older than 8 days
// (or more than a day ahead) is a replay or a forgery. `mid` is required: every client sets it,
// and without it there is no inner replay protection at all.
const MSG_MAX_AGE_MS    = 8 * 24 * 3600_000;
const MSG_MAX_FUTURE_MS = 24 * 3600_000;
const SEEN_MIDS_CAP     = 20000;
// Seen ids live in the agent's ENCRYPTED memory and are saved before the message is acted on.
// In memory only, a restart forgot them, and a relay could replay the owner's instructions of
// the past week — spends included — to an agent that would carry them out again.
function seenMid(mid) { return !!memory.state.seenMids?.[mid]; }
function rememberMid(mid, ts) {
    const m = memory.state.seenMids || (memory.state.seenMids = {});
    m[mid] = ts;
    const keys = Object.keys(m);
    if (keys.length > SEEN_MIDS_CAP || Math.random() < 0.02) {
        const cutoff = Date.now() - MSG_MAX_AGE_MS;
        for (const k of keys) if (m[k] < cutoff) delete m[k];
        const left = Object.keys(m);
        if (left.length > SEEN_MIDS_CAP) for (const k of left.sort((a, b) => m[a] - m[b]).slice(0, left.length - SEEN_MIDS_CAP)) delete m[k];
    }
    memory.touch();
    try { memory.saveLocal(); } catch (e) { log(`could not save memory: ${e.message}`); }
}
const lastReplyAt = new Map(); // convKey -> ts (per-conversation cooldown, anti-loop)
const REPLY_COOLDOWN_MS = 1500;

// ── Memory the user holds (capsules) ─────────────────────────────────────────────
// After answering someone other than the owner, the agent sends them its memory of that
// conversation (MAC'd so it can only be handed back, not forged). When it later meets them
// with no memory — a new host, a wiped disk — it asks for it back before answering.
const capsuleKey = deriveCapsuleKey(id.signPrivKey);
const CAPSULE_MIN_INTERVAL_MS = 60_000;
const CAPSULE_WAIT_MS = 6000;
const capsuleSentAt = new Map();              // contactId -> ts
const capsuleAsked  = new Set();              // asked once per process lifetime
const capsuleWaits  = new Map();              // contactId -> resolve(text|null)
// Only clients that said so (payload.caps === 'mem1') get capsules: an older web app has no
// handler for them and would show the raw JSON as a message.
const capsuleCapable = new Set();

function wantsCapsules(contactId) { return cfg.memoryCapsules && !!contactId && contactId !== cfg.owner && capsuleCapable.has(contactId); }

async function maybeSendCapsule(contactId, { force = false } = {}) {
    if (!wantsCapsules(contactId) || !capsuleKey) return;
    if (!force && Date.now() - (capsuleSentAt.get(contactId) || 0) < CAPSULE_MIN_INTERVAL_MS) return;
    const c = memory.state.conversations?.[contactId];
    if (!c || (!c.turns?.length && !c.summary)) return;
    c.capsuleSeq = (c.capsuleSeq || 0) + 1;
    capsuleSentAt.set(contactId, Date.now());
    const text = makeCapsule(capsuleKey, {
        agent: id.contactIdB58, user: contactId, seq: c.capsuleSeq,
        summary: c.summary, facts: c.longTerm, turns: c.turns,
    });
    await sendTo(contactId, text, {}).catch((e) => { if (cfg.verbose) console.warn('[Capsule] send failed', e.message); });
}

/** First message from someone we have no memory of: ask for their capsule, wait briefly. */
const CAPSULE_PENDING_MS = 24 * 3600_000;
const capsulePending = new Map();             // contactId -> askedAt: we asked and got nothing yet

/** First message from someone we have no memory of: ask for their capsule, wait briefly. */
async function restoreCapsuleIfMissing(contactId) {
    if (!wantsCapsules(contactId) || !capsuleKey || capsuleAsked.has(contactId)) return;
    if (memory.state.conversations?.[contactId]) return;
    capsuleAsked.add(contactId);
    if (capsuleAsked.size > 5000) capsuleAsked.delete(capsuleAsked.values().next().value);
    capsulePending.set(contactId, Date.now());
    if (capsulePending.size > 5000) capsulePending.delete(capsulePending.keys().next().value);
    const reply = new Promise((resolve) => {
        capsuleWaits.set(contactId, resolve);
        setTimeout(() => resolve(null), CAPSULE_WAIT_MS);
    });
    await sendTo(contactId, CAPSULE_REQUEST, {}).catch(() => {});
    const text = await reply;
    capsuleWaits.delete(contactId);
    if (text) acceptCapsule(contactId, text);
}

/**
 * A capsule arrived from someone we asked. It may come late — after the wait ran out, or
 * after a second message was already answered without it — so it is MERGED, never dropped:
 * dropping it would let the next capsule we send (counter restarted) replace the user's
 * richer copy, losing the memory at exactly the moment it was needed.
 */
function acceptCapsule(contactId, text) {
    const askedAt = capsulePending.get(contactId);
    if (!askedAt || Date.now() - askedAt > CAPSULE_PENDING_MS) return;   // unrequested: ignored
    const cap = openCapsule(capsuleKey, text, { agent: id.contactIdB58, user: contactId });
    if (!cap) return;   // "none", forged, or for someone else
    capsulePending.delete(contactId);
    const name = memory.getProfile(contactId)?.name || contactId.slice(0, 8);
    const had = memory.state.conversations?.[contactId];
    const current = had ? had.turns : [];
    const conv = memory._conv(contactId);
    if (!conv.summary) memory.setSummary(contactId, cap.summary);
    memory.addLongTerm(contactId, cap.facts);
    // Imported turns are never owner turns, whatever the capsule says. They predate this
    // session's turns, so they go first.
    conv.turns = [
        ...cap.turns.map((t) => ({ role: t.role, name: t.role === 'assistant' ? cfg.name : name, content: t.content, ts: t.ts, isOwner: false })),
        ...current,
    ].slice(-memory.maxTurns);
    conv.capsuleSeq = Math.max(conv.capsuleSeq || 0, cap.seq);
    memory.touch();
    memory.saveLocal();
    console.log(`[Capsule] Restored memory of ${contactId.slice(0, 8)}… from their capsule (${cap.turns.length} turns${current.length ? `, merged with ${current.length} new` : ''})`);
}

// Agent-to-agent loop guard: nothing stops two auto-replying agents (e.g. both added to
// the same group, or two users' agents ending up in a 1:1) from replying to each other
// forever — the cooldown above only rate-limits how FAST that happens, not whether it
// happens. Track consecutive replies to the SAME counterpart with no one else speaking in
// between; pause (but keep listening/recording) once the streak gets long. A real gap
// resets it, so a normal chatty conversation partner is never permanently silenced.
const replyStreak = new Map(); // `${convKey}|${senderContactId}` -> { count, lastAt }
const MAX_REPLY_STREAK = 4;
const STREAK_RESET_MS = 5 * 60 * 1000;

// Messages for a group whose roster we don't know yet — see the buffering check in
// handlePqMessage and the flush in handleGroupInvite.
const pendingGroupMsgs = new Map(); // groupId -> [{from, name, content, timestamp}]
const _pendingAcks = new Map(); // outer id -> resolve

function newMsgId() { return Date.now().toString(36) + Math.random().toString(36).slice(2); }

function sendDeliveryAck(toContactId, ackForId) {
    if (!toContactId || !ackForId) return;
    const body = JSON.stringify({ to: toContactId, type: 'delivery_ack', ackFor: ackForId });
    httpRequest(`${API_BASE}/api/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) },
        body, insecure: cfg.insecureTLS,
    }).catch(() => {});
}

// Durable send: post the envelope, and if the socket looked open, wait briefly for the
// recipient's delivery ack; resend once if it doesn't come. Mirrors the browser client's
// sendDurableEnvelope so the agent is as reliable as a human sender.
async function relayPost(body) {
    try {
        const payload = JSON.stringify(body);
        const res = await httpRequest(`${API_BASE}/api/relay`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) },
            body: payload, insecure: cfg.insecureTLS,
        });
        if (!res.ok) return { delivered: false, queued: false, status: res.status };
        const d = res.json();
        return { delivered: !!d.delivered, queued: !!d.queued };
    } catch {
        return { delivered: false, queued: false, networkError: true };
    }
}
function waitForAck(id, ms) {
    return new Promise((resolve) => {
        const t = setTimeout(() => { _pendingAcks.delete(id); resolve(false); }, ms);
        _pendingAcks.set(id, () => { clearTimeout(t); _pendingAcks.delete(id); resolve(true); });
    });
}
async function sendDurable(body) {
    const first = await relayPost(body);
    if (!first.delivered) return first;
    if (await waitForAck(body.id, 6000)) return first;
    if (cfg.verbose) console.warn('[Send] no ack for', body.id, '— retrying once');
    return relayPost(body);
}

// Encrypt + send one message to one recipient (used for both 1:1 and each group member).
async function sendTo(recipientContactId, content, { groupId } = {}) {
    const keys = await getContactKeys(recipientContactId);
    if (!keys) { console.warn('[Send] no keys for', recipientContactId.slice(0, 8)); return false; }

    const { kemCt, sharedSecret } = xchatEncapsulate(keys.mlKemPubKey);
    const matchTag  = computeMatchTag(sharedSecret);
    const timestamp = Date.now();
    const mid       = newMsgId();

    // Signature binding: group → groupId bytes; 1:1 → recipient's contactId bytes
    const bindId = groupId ? b58decode(groupId) : b58decode(recipientContactId);
    const sig    = signContent(id.signPrivKey, content, timestamp, bindId);
    // ML-DSA-65 companion signature — see verifyContentHybrid for the anti-downgrade rule.
    const { mlDsaSecretKey } = deriveMlDsaKeypair(id.signPrivKey);
    const sig2   = signContentPQ(mlDsaSecretKey, content, timestamp, bindId);

    const payload = {
        from: id.contactIdB58, type: 'text', content, timestamp, mid,
        ...(groupId ? { groupId } : {}), sig, sig2,
    };
    const blob = encryptPayload(sharedSecret, payload);

    const envId = groupId ? `${mid}-${recipientContactId.slice(0, 8)}` : mid;
    const result = await sendDurable({
        to: recipientContactId, type: 'pq_message', id: envId,
        from: id.contactIdB58,
        kemCt: b64encode(kemCt), blob: b64encode(blob), matchTag: b64encode(matchTag),
        timestamp,
        ...(/^__(NAME|AGENT|AVATAR|PQKEY|AGENT_MEMORY|AGENT_MEMORY_REQUEST)__:/.test(content) ? { quiet: true } : {}),   // no phone notification
        ...(keys.relayDomain ? { toRelay: keys.relayDomain } : {}),
    });
    return result.delivered || result.queued;
}

// Reply to a conversation: 1:1 → the sender; group → fan out to every member but self.
async function reply(convKey, content, { groupId, senderContactId } = {}) {
    if (groupId) {
        const g = memory.getGroup(groupId);
        const members = (g?.members || []).filter((m) => m !== id.contactIdB58);
        await Promise.allSettled(members.map((m) => sendTo(m, content, { groupId })));
    } else {
        await sendTo(senderContactId, content, {});
    }
}

// ── Name broadcast (no avatar concept on the Node agent yet — name only) ─────────
// The Node agent has no x1nsName, so without this it shows as a raw contactId in a
// group member's "who sent this" label and in the sidebar. __NAME__: is the same
// control-message convention the browser agent and humans' x1nsName resolve through
// (xchat.js's state.knownNames) — no new receive-side handling needed anywhere.
async function sendProfileTo(contactId, groupId = null) {
    await sendTo(contactId, `__NAME__:${cfg.name.slice(0, 60)}`, groupId ? { groupId } : {});
    // Self-declared, signed like any message: clients show a robot badge next to the name.
    await sendTo(contactId, '__AGENT__:1', groupId ? { groupId } : {});
}
async function broadcastProfile() {
    const targets = new Set(Object.keys(memory.state.conversations || {}).filter((k) => !k.startsWith('group:')));
    if (cfg.owner) targets.add(cfg.owner);
    await Promise.allSettled([...targets].map((cid) => sendProfileTo(cid)));
    for (const [groupId, g] of Object.entries(memory.state.groups || {})) {
        const members = (g?.members || []).filter((m) => m !== id.contactIdB58);
        await Promise.allSettled(members.map((m) => sendProfileTo(m, groupId)));
    }
}
function introduceToArkMembers(groupId, memberIds) {
    const targets = (memberIds || []).filter((m) => m && m !== id.contactIdB58);
    if (!targets.length) return;
    Promise.allSettled(targets.map((m) => sendProfileTo(m, groupId)))
        .catch((e) => { if (cfg.verbose) console.warn('[Profile] introduce error', e.message); });
}
async function introduceTo(convKey) {
    if (convKey.startsWith('group:')) {
        const groupId = convKey.slice(6);
        const g = memory.getGroup(groupId);
        const members = (g?.members || []).filter((m) => m !== id.contactIdB58);
        await Promise.allSettled(members.map((m) => sendProfileTo(m, groupId)));
    } else {
        await sendProfileTo(convKey);
    }
}

// ── Should the agent respond to this message? ───────────────────────────────────
function shouldRespond(content, isGroup) {
    if (!content) return false;
    if (content.startsWith('__')) return false;    // control markers (invites, reactions, payments…)
    if (!isGroup) return true;                      // always answer a direct 1:1
    if (cfg.groupReplyMode === 'all') return true;
    // 'mention' mode: respond only when addressed by name / contactId / @mention
    const c = content.toLowerCase();
    return c.includes(cfg.name.toLowerCase())
        || c.includes(id.contactIdB58.toLowerCase())
        || c.includes('@agent')
        || c.includes('@' + cfg.name.toLowerCase());
}

// ── Core message handler ─────────────────────────────────────────────────────────
// ── Owner commands ──────────────────────────────────────────────────────────────
const OWNER_HELP = [
    '/status — current model and provider',
    '/models — models the current endpoint serves',
    '/model <name> — switch model',
    '/provider <name> [model] — switch provider (' + Object.keys(PROVIDERS).filter((k) => k !== 'default').join(', ') + ')',
    '/code <task> — hand a coding task to OpenCode (if enabled)',
    '/run <workflow> [ref] — trigger a GitHub workflow (if enabled)',
    '/publish [description] — list this agent in the public marketplace (on chain)',
    '/unpublish — withdraw the listing',
].join('\n');

async function ownerCodeCommand(task, say) {
    if (!cfg.tools.opencode) { await say('OpenCode is not enabled. Set tools.opencode.dir in agent.config.json to the project it may work in.'); return true; }
    await say('Working on it with OpenCode…');
    const r = await runOpenCode(task, cfg.tools.opencode);
    await say((r.ok ? '' : 'OpenCode failed:\n') + r.output);
    return true;
}

async function ownerRunCommand(args, say, sentAt) {
    // Queued while the agent was down (the relay keeps messages 7 days)? Don't deploy hours later.
    if (!(Date.now() - (sentAt || 0) <= 60 * 60 * 1000)) { await say('Ignored that /run — it is more than an hour old. Send it again.'); return true; }
    if (!cfg.github) { await say('Workflows are not enabled. Set github.repo and github.workflows in agent.config.json, and GITHUB_TOKEN in the environment.'); return true; }
    if (!args[0]) { await say('Usage: /run <workflow> [branch]\nAllowed: ' + cfg.github.workflows.join(', ')); return true; }
    await say(await dispatchWorkflow(cfg.github, args[0], args[1]));
    return true;
}

async function handleOwnerCommand(content, { isGroup, groupId, senderContactId, sentAt }) {
    const [cmd, ...rest] = content.trim().split(/\s+/);
    const say = (t) => reply(isGroup ? `group:${groupId}` : senderContactId, t, { groupId: isGroup ? groupId : undefined, senderContactId });
    const save = () => { memory.state.llm = { provider: llm.provider, model: llm.model, baseUrl: llm.baseUrl }; memory.touch?.(); memory.saveLocal(); };
    try {
        switch (cmd.toLowerCase()) {
            case '/help': await say(OWNER_HELP); return true;
            case '/status': { const d = llm.describe(); await say(`Model: ${d.model}\nProvider: ${d.label}\nEndpoint: ${d.baseUrl}`); return true; }
            case '/models': {
                const list = await llm.listModels();
                await say(list.length ? `Models on ${llm.provider}:\n` + list.slice(0, 60).join('\n') : 'The endpoint returned no models.');
                return true;
            }
            case '/model': {
                if (!rest[0]) { await say('Usage: /model <name>  (see /models)'); return true; }
                const d = llm.switchTo({ model: rest[0] }); save();
                await say(`Switched to ${d.model} on ${d.label}.`); return true;
            }
            case '/provider': {
                if (!rest[0]) { await say('Usage: /provider <name> [model]\n' + OWNER_HELP.split('\n')[3]); return true; }
                const p = rest[0].toLowerCase();
                const d = llm.switchTo({ provider: p, model: rest[1], apiKey: apiKeyFor(p) }); save();
                await say(`Switched to ${d.label}, model ${d.model}.`); return true;
            }
            case '/code': return await ownerCodeCommand(rest.join(' '), say);
            case '/publish': {
                if (!billing) { await say('Set a "billing" block in agent.config.json first (price and/or free messages per day) — without it strangers cannot use the agent, so a listing would only frustrate them.'); return true; }
                const description = rest.join(' ') || cfg.listing.description || '';
                if (!description) { await say('Usage: /publish <one-line description of what this agent does>'); return true; }
                await say('Publishing on chain…');
                const r = await publishListing({ apiBase: API_BASE, insecure: cfg.insecureTLS, identity: id, fields: {
                    kind: 'hosted', name: cfg.name.slice(0, 60), description: description.slice(0, 600),
                    tags: (cfg.listing.tags || []).slice(0, 8), models: [llm.model].filter(Boolean),
                    relay: RELAY_DOMAIN, price: { perMessageXnt: String(cfg.billing.pricePerMessageXnt ?? '0'), freePerDay: billing.freePerDay },
                    ...(billing.paid ? { payTo: billing.payTo } : {}),
                } });
                await say(`Listed (seq ${r.seq}). Anyone can now find it in the Agents marketplace or with: kchat agents`);
                return true;
            }
            case '/unpublish': {
                const r = await withdrawListing({ apiBase: API_BASE, insecure: cfg.insecureTLS, identity: id });
                await say(r.already ? 'This agent is not listed.' : 'Listing withdrawn.');
                return true;
            }
            case '/run':  return await ownerRunCommand(rest, say, sentAt);
            default: return false;   // not a command: let the model see it
        }
    } catch (e) { await say(`Could not do that: ${e.message}`); return true; }
}

async function handlePqMessage(msg) {
    // Decapsulate with OUR secret key — done here, in the agent, never on the relay.
    let sharedSecret;
    try {
        const kemCt = b64decode(msg.kemCt);
        sharedSecret = xchatDecapsulate(kemCt, id.mlKemSecretKey);
        const expected = computeMatchTag(sharedSecret);
        if (!tagsEqual(expected, b64decode(msg.matchTag))) return; // not for us
    } catch { return; }

    let payload;
    try { payload = decryptPayload(sharedSecret, b64decode(msg.blob)); }
    catch { return; }

    const senderContactId = payload.from;
    if (!senderContactId || senderContactId === id.contactIdB58) return; // ignore our own echoes

    // Inner replay protection (mid is inside the authenticated blob) — see MSG_MAX_AGE_MS.
    if (typeof payload.mid !== 'string' || !payload.mid || payload.mid.length > 128) return;
    const sentAt = Number(payload.timestamp);
    if (!Number.isFinite(sentAt) || sentAt < Date.now() - MSG_MAX_AGE_MS || sentAt > Date.now() + MSG_MAX_FUTURE_MS) {
        log(`Dropped a message from ${senderContactId.slice(0, 8)}…: timestamp outside the replay window`);
        return;
    }
    if (seenMid(payload.mid)) return;
    rememberMid(payload.mid, sentAt);

    // Verify Ed25519 signature — fail closed, exactly like the browser client.
    const senderKeys = await getContactKeys(senderContactId);
    if (!senderKeys?.signPubKey || !payload.sig) return;
    const isGroup = !!payload.groupId;
    const bindId  = isGroup ? b58decode(payload.groupId) : id.contactId;
    // Hybrid: Ed25519 always fatal; ML-DSA additionally REQUIRED once we know the
    // sender's PQ key, so a broken-Ed25519 attacker can't strip sig2 to get through.
    if (!verifyContentHybrid(senderKeys, payload, payload.content || '', payload.timestamp, bindId).ok) {
        console.warn('[Recv] signature invalid — dropping from', senderContactId.slice(0, 8));
        return;
    }

    // Authentic — ack it so the sender's durable-retry is satisfied.
    sendDeliveryAck(msg.from, msg.id);

    const content = payload.content || '';

    // Control messages — membership management, not conversation.
    if (content.startsWith('__GROUP_INVITE__:')) return handleGroupInvite(content, senderContactId);
    if (content.startsWith('__GROUP_MEMBER_ADDED__:'))   return handleMemberChange(content, false, senderContactId);
    if (content.startsWith('__GROUP_MEMBER_REMOVED__:')) return handleMemberChange(content, true, senderContactId);
    if (!isGroup && content.startsWith(CAPSULE_PREFIX)) {
        // Only ever an answer to our own request; an unrequested capsule is ignored.
        const waiter = capsuleWaits.get(senderContactId);
        if (waiter) waiter(content); else acceptCapsule(senderContactId, content);
        return;
    }
    if (content.startsWith('__')) return; // reactions/edits/payments/call events — ignore for now

    // ── Direct-message access control ────────────────────────────────────────────
    // Parity with the browser runtime (xchat-browser-agent.js). A contactId is public,
    // so ANYONE who learns this agent's ID can DM it, and every reply spends the OWNER's
    // LLM credits. Default is therefore closed: only the owner may DM. Ark/group messages
    // are unaffected — being in a group is already an explicit membership decision.
    //
    // Enforced against the Ed25519/ML-DSA-VERIFIED payload.from above, never against
    // anything the message text claims, so it can't be talked around by prompt injection.
    let charged = null;   // what billing took for this message; refunded if no answer is delivered
    if (!isGroup && senderContactId !== cfg.owner && billing) {
        // Public hosted agent: free quota and/or paid credits decide, not allowPublicDms.
        const say = (t) => sendTo(senderContactId, t, {});
        const [cmd, arg] = content.trim().split(/\s+/);
        const c = (cmd || '').toLowerCase();
        try {
            if (c === '/buy') {
                const r = await billing.buy(senderContactId, arg);
                await say(r.text);
                if (r.invoice) await sendTo(senderContactId, '__INVOICE__:' + JSON.stringify({ id: r.invoice.id, lamports: r.invoice.lamports, payTo: r.invoice.payTo, messages: r.invoice.messages, expiresAt: r.invoice.expiresAt }), {});
                return;
            }
            if (c === '/paid') { await say((await billing.claim(senderContactId, arg)).text); return; }
            if (c === '/balance' || c === '/price') {
                const st = billing.status(senderContactId);
                await say(`Pricing: ${billing.priceText()}.\nYou have ${st.credits} paid message${st.credits === 1 ? '' : 's'} and ${st.freeLeft} free left today.`);
                return;
            }
        } catch (e) { await say(`Could not do that: ${e.message}`); return; }
        const gate = billing.admit(senderContactId);
        if (!gate.allow) { if (gate.notice) await say(gate.notice); return; }
        charged = gate.charged;
    } else if (!isGroup && senderContactId !== cfg.owner && !cfg.allowPublicDms) {
        if (cfg.verbose) console.log(`[Recv] ignored DM from ${senderContactId.slice(0, 8)} — public DMs are off (owner-only)`);
        return;
    }

    // Owner slash-commands (/model, /provider, /code …) are handled by the runtime, never by
    // the model, and only for the signature-verified owner.
    if (cfg.owner && senderContactId === cfg.owner && content.startsWith('/')) {
        const handled = await handleOwnerCommand(content, { isGroup, groupId: payload.groupId, senderContactId, sentAt: payload.timestamp });
        if (handled) return;
    } else if (content.startsWith('/run') && canTriggerWorkflows(cfg.github, senderContactId, cfg.owner)) {
        // Allow-listed Ark members may trigger allow-listed workflows — nothing else.
        const say = (t) => reply(isGroup ? `group:${payload.groupId}` : senderContactId, t, { groupId: isGroup ? payload.groupId : undefined, senderContactId });
        try { await ownerRunCommand(content.trim().split(/\s+/).slice(1), say, payload.timestamp); } catch (e) { await say(`Could not do that: ${e.message}`); }
        return;
    }

    if (!isGroup && payload.caps === 'mem1') {
        capsuleCapable.add(senderContactId);
        if (capsuleCapable.size > 5000) capsuleCapable.delete(capsuleCapable.values().next().value);
    }
    if (!isGroup) await restoreCapsuleIfMissing(senderContactId);

    const convKey     = isGroup ? `group:${payload.groupId}` : senderContactId;
    const senderName  = senderKeys.x1nsName || (memory.getProfile(senderContactId)?.name) || senderContactId.slice(0, 8);
    memory.noteProfile(senderContactId, { name: senderName });

    // Roster not known yet for this group (the __GROUP_INVITE__ control message hasn't
    // arrived/been processed — no ordering guarantee between the two relay deliveries).
    // Buffer rather than let reply()'s fan-out silently send to zero people (memory.
    // getGroup would be null/empty-members → an attempted reply that reaches nobody,
    // indistinguishable from the agent just not talking). Replayed once the invite lands.
    if (isGroup && !(memory.getGroup(payload.groupId)?.members?.length)) {
        const buf = pendingGroupMsgs.get(payload.groupId) || [];
        buf.push({ from: senderContactId, name: senderName, content, timestamp: payload.timestamp });
        if (buf.length > 50) buf.shift();
        pendingGroupMsgs.set(payload.groupId, buf);
        if (pendingGroupMsgs.size > 20) pendingGroupMsgs.delete(pendingGroupMsgs.keys().next().value);
        return;
    }
    if (isGroup && !isArkMember(memory.getGroup(payload.groupId), senderContactId)) {
        if (cfg.verbose) console.log(`[Recv] ignored a message in ${payload.groupId.slice(0, 8)} from a non-member`);
        return;
    }

    // A conversation partner met after this session's one-shot broadcastProfile() (fired
    // on connect) would otherwise never learn the agent's name — it has no x1nsName, so
    // without this it shows as a raw contactId in a group member's "who sent this" label
    // and in the sidebar. Introduce ourselves the moment we start hearing from them.
    if (!memory.state.conversations?.[convKey]) {
        introduceTo(convKey).catch((e) => { if (cfg.verbose) console.warn('[Profile] introduce error', e.message); });
    }

    // Always record what we heard, even if we won't reply — memory is passive listening too.
    // isOwner tag threads through to consolidateMemory's authority check (see agent-memory.js).
    memory.recordTurn(convKey, 'user', senderName, content, permissions.isOwner(senderContactId));

    // A billed message that gets no answer is given back, and the buyer is told why —
    // otherwise a model outage silently eats paid credits.
    const refund = async (why) => {
        if (!charged) return;
        billing.refund(senderContactId, charged);
        charged = null;
        await sendTo(senderContactId, `${why} You were not charged for that message.`, {}).catch(() => {});
    };

    if (!shouldRespond(content, isGroup)) { memory.saveLocal(); await refund('I did not answer that message.'); return; }

    // Anti-loop cooldown per conversation.
    const now = Date.now();
    if (now - (lastReplyAt.get(convKey) || 0) < REPLY_COOLDOWN_MS) { await refund('That arrived too soon after your last message to answer — send it again in a moment.'); return; }
    lastReplyAt.set(convKey, now);

    const r = await respondInConversation({ convKey, senderContactId, senderName, isGroup, groupId: payload.groupId, content });
    if (r?.sent && !isGroup) maybeSendCapsule(senderContactId, { force: !!r.consolidated }).catch(() => {});
    if (!r?.sent) await refund(r?.error ? 'My AI model is unavailable right now, so I could not answer. Try again later.' : 'I could not answer that message.');
}

// Extracted from handlePqMessage so the pre-invite buffer flush (below) can generate the
// same kind of reply once a group's roster becomes known, not just live incoming messages.
async function respondInConversation({ convKey, senderContactId, senderName, isGroup, groupId, content }) {
    // Agent-to-agent loop guard (see replyStreak declaration above).
    const streakKey = `${convKey}|${senderContactId}`;
    // The owner is a person, not another agent: counting them silenced the agent after four
    // quick replies.
    const streak = cfg.owner && senderContactId === cfg.owner ? null : replyStreak.get(streakKey);
    if (streak && Date.now() - streak.lastAt < STREAK_RESET_MS) {
        if (streak.count >= MAX_REPLY_STREAK) {
            if (cfg.verbose) console.warn(`[Loop guard] pausing replies to ${senderContactId.slice(0, 8)} in ${convKey} — ${streak.count} consecutive turns, no one else has spoken`);
            memory.saveLocal();
            return { sent: false };
        }
    } else if (streak) {
        replyStreak.delete(streakKey); // long gap since the last exchange — treat as a fresh conversation
    }

    // Build context from memory + soul, call the LLM.
    // toolCtx carries the Ed25519-VERIFIED sender of this turn into every tool call —
    // permission-gated tools (spending, grants) enforce against it, not the prompt.
    const senderIsOwner = permissions.isOwner(senderContactId);
    // messageContent: the Ed25519-VERIFIED text of the triggering message — the
    // confirm-above-threshold flow checks it for the word "confirm" so the model
    // can't fabricate an owner confirmation.
    const toolCtx = { senderContactId, senderName, isOwner: senderIsOwner, groupId: groupId || null, messageContent: content };
    const memCtx = memory.getContext(convKey);
    const system = composeSystemPrompt(soul, {
        summary: memCtx.summary, longTerm: memCtx.longTerm, contextLabel: memCtx.contextLabel,
        knowledge: knowledge.promptText(),
        directives: directives.promptText(),
    }, {
        ownerContactId: cfg.owner || null,
        ownerName: cfg.owner ? (memory.getProfile(cfg.owner)?.name || null) : null,
        senderContactId, senderName, senderIsOwner,
        senderPermissions: cfg.tools.allowSigning ? permissions.promptSummary(senderContactId) : null,
        policySummary: cfg.tools.allowSigning ? policy.promptSummary() : null,
        scheduleSummary: cfg.tools.allowSigning ? schedule.promptSummary() : null,
        walletAddress: agentWalletAddress,
        signingEnabled: cfg.tools.allowSigning,
    });
    const messages = memCtx.recentTurns.map((t) => ({
        role: t.role === 'assistant' ? 'assistant' : 'user',
        content: t.role === 'assistant' ? t.content : `${t.name}: ${t.content}`,
    }));

    let answer;
    try {
        answer = await llm.chat({ system, messages, temperature: soul.temperature, registry, toolCtx });
    } catch (e) {
        console.error('[LLM]', e.message);
        return { sent: false, error: e.message };
    }
    if (!answer) return { sent: false };

    console.log(`[${isGroup ? 'group ' + groupId.slice(0, 6) : senderName}] ${senderName}: ${content.slice(0, 80)}`);
    console.log(`  ↳ ${answer.slice(0, 120)}`);

    memory.recordTurn(convKey, 'assistant', cfg.name, answer);
    try { await reply(convKey, answer, { groupId, senderContactId }); }
    catch (e) { console.error('[Reply]', e.message); return { sent: false, error: e.message }; }
    replyStreak.set(streakKey, { count: (replyStreak.get(streakKey)?.count || 0) + 1, lastAt: Date.now() });

    // Consolidate long-term memory when the ring overflows (rolling summary + durable facts).
    let consolidated = false;
    // The answer is already delivered, so a model failure here must not undo that.
    if (memory.needsSummary(convKey)) {
        try {
            const { summary, facts } = await consolidateMemory(llm, {
                priorSummary: memCtx.summary,
                overflowTurns: memory.overflowTurns(convKey),
                contextLabel: memCtx.contextLabel,
            });
            memory.setSummary(convKey, summary);
            memory.addLongTerm(convKey, facts);
            memory.trim(convKey);
            consolidated = true;
        } catch (e) { console.warn('[Memory] consolidation skipped:', e.message); }
    }
    memory.saveLocal();
    return { sent: true, consolidated };
}

// ── Group membership control handlers ────────────────────────────────────────────
/** A member of this Ark as we know it (the roster includes us; the creator counts). */
function isArkMember(g, cid) { return !!g && !!cid && (g.members.includes(cid) || g.createdBy === cid); }

function handleGroupInvite(content, fromContactId) {
    try {
        const invite = JSON.parse(content.slice('__GROUP_INVITE__:'.length));
        if (!invite.groupId || !Array.isArray(invite.members)) return;
        const members = invite.members.filter((m) => typeof m === 'string' && /^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(m)).slice(0, 256);
        if (!members.includes(id.contactIdB58)) return;
        const existing = memory.getGroup(invite.groupId);
        if (existing?.members?.length) {
            // Roster refresh: only from someone already in it. The creator may replace the
            // roster; anyone else may only add. Otherwise anyone who learned the groupId
            // could swap the roster and receive every reply the agent fans out.
            if (!isArkMember(existing, fromContactId)) { console.warn(`[Group] ignored a roster change for ${invite.groupId.slice(0, 8)} from a non-member`); return; }
            const next = existing.createdBy === fromContactId ? members : [...new Set([...existing.members, ...members])];
            const added = next.filter((m) => !existing.members.includes(m));
            memory.setGroup(invite.groupId, { members: next });
            memory.saveLocal();
            introduceToArkMembers(invite.groupId, added);
            return;
        }
        // A new Ark. Joining one opens a conversation that bypasses the DM gate and billing,
        // so accept it only when the OWNER sends the invite — unless this agent is deliberately
        // public (public DMs on, no billing). "The owner is in the member list" is not enough:
        // the list is written by whoever sends the invite, and the owner's ID is not secret.
        const open = cfg.allowPublicDms && !billing;
        if (!open && !(cfg.owner && fromContactId === cfg.owner)) {
            console.log(`[Group] declined an invite from ${fromContactId.slice(0, 8)}: only the owner can add this agent to an Ark`);
            pendingGroupMsgs.delete(invite.groupId);
            return;
        }
        memory.setGroup(invite.groupId, { name: invite.name || '', members, createdBy: invite.createdBy || fromContactId });
        console.log(`[Group] Joined "${invite.name || invite.groupId.slice(0, 8)}" `
            + `(${members.length} members, invited by ${fromContactId.slice(0, 8)})`);
        memory.saveLocal();
        flushPendingGroupMsgs(invite.groupId).catch((e) => { if (cfg.verbose) console.warn('[Group] flush pending msgs error:', e.message); });
    } catch (e) { if (cfg.verbose) console.warn('[Group] bad invite:', e.message); }
}

/** Catch up on messages that arrived before we knew this group's roster. Only the LAST
 *  one actually generates a reply (replying to every buffered message would be spammy);
 *  all of them are still recorded to memory. */
async function flushPendingGroupMsgs(groupId) {
    const buf = pendingGroupMsgs.get(groupId);
    if (!buf || !buf.length) return;
    pendingGroupMsgs.delete(groupId);
    const convKey = `group:${groupId}`;
    const g = memory.getGroup(groupId);
    const fromMembers = buf.filter((m) => isArkMember(g, m.from));   // buffered before we knew who belongs
    if (!fromMembers.length) return;
    for (const m of fromMembers) memory.recordTurn(convKey, 'user', m.name, m.content, permissions.isOwner(m.from));
    const last = fromMembers[fromMembers.length - 1];
    if (!shouldRespond(last.content, true)) { memory.saveLocal(); return; }
    const now = Date.now();
    if (now - (lastReplyAt.get(convKey) || 0) < REPLY_COOLDOWN_MS) { memory.saveLocal(); return; }
    lastReplyAt.set(convKey, now);
    await respondInConversation({ convKey, senderContactId: last.from, senderName: last.name, isGroup: true, groupId, content: last.content });
    console.log(`[Group] caught up on ${fromMembers.length} buffered message(s) in ${groupId.slice(0, 6)}`);
}
function handleMemberChange(content, removed, fromContactId) {
    try {
        const marker = removed ? '__GROUP_MEMBER_REMOVED__:' : '__GROUP_MEMBER_ADDED__:';
        const info = JSON.parse(content.slice(marker.length));
        if (!info.groupId || !info.memberContactId) return;
        const g = memory.getGroup(info.groupId);
        // Same rules as the web client: only a member may change the roster, and only the
        // creator or the member themselves may remove someone.
        if (!isArkMember(g, fromContactId)) return;
        if (removed && info.memberContactId !== fromContactId && g.createdBy !== fromContactId) return;
        const isNew = !removed && !g.members.includes(info.memberContactId);
        if (removed) memory.removeGroupMember(info.groupId, info.memberContactId);
        else         memory.addGroupMember(info.groupId, info.memberContactId);
        memory.saveLocal();
        // Someone added later (e.g. via an invite link) missed our introduction: without it
        // their client shows a raw ID instead of our name and doesn't know we're an agent.
        if (isNew) introduceToArkMembers(info.groupId, [info.memberContactId]);
    } catch { /* ignore malformed */ }
}

// ── WebSocket connection (heartbeat) ─────────────────────────────────────────────
let reconnectDelay = 2000;
let profileSentThisSession = false;
function connect() {
    // Verify TLS by default; only accept self-signed on an explicitly-insecure dev relay.
    const ws = new WebSocket(toWsUrl(cfg.relay, id.contactIdB58), { rejectUnauthorized: !cfg.insecureTLS });

    ws.on('open', () => { reconnectDelay = 2000; if (cfg.verbose) console.log('[WS] open'); });

    ws.on('message', (data) => {
        let msg; try { msg = JSON.parse(data.toString()); } catch { return; }
        switch (msg.type) {
            case 'auth_challenge': {
                // SECURITY (round-3 audit): sign a domain-separated digest of the
                // nonce, never the raw nonce — see buildAuthChallengeDigest's doc
                // comment (xchat-pq-crypto.js) for why signing it raw was a
                // signing-oracle vulnerability.
                const nonce = b64decode(msg.nonce);
                ws.send(JSON.stringify({
                    type: 'auth_response',
                    sig:  b64encode(ed25519.sign(buildAuthChallengeDigest(nonce), id.signPrivKey)),
                    sig2: signAuthChallengePQ(deriveMlDsaKeypair(id.signPrivKey).mlDsaSecretKey, nonce),
                    mlDsaPubKey: b64encode(deriveMlDsaKeypair(id.signPrivKey).mlDsaPubKey),
                }));
                break;
            }
            case 'auth_success':
                console.log('[WS] ✓ authenticated — listening for messages\n');
                if (!profileSentThisSession) {
                    profileSentThisSession = true;
                    broadcastProfile().catch((e) => { if (cfg.verbose) console.warn('[Profile] broadcast error', e.message); });
                }
                break;
            case 'pq_message':
                handlePqMessage(msg).catch((e) => console.error('[Handler]', e.message));
                break;
            case 'delivery_ack': {
                const r = _pendingAcks.get(msg.ackFor);
                if (r) r();
                break;
            }
            default: break; // typing / read_receipt / call_signal — ignored by the agent
        }
    });

    ws.on('close', (code, reason) => {
        const r = reason?.toString() || '';
        if (code === 1008 && /Unknown contactId/i.test(r)) {
            console.error('[WS] agent not registered on this relay. Run with --keygen once, or register its keys.');
            process.exit(1);
        }
        console.log(`[WS] closed (${code}) — reconnecting in ${reconnectDelay / 1000}s`);
        setTimeout(connect, reconnectDelay);
        reconnectDelay = Math.min(reconnectDelay * 2, 30000);
    });

    ws.on('error', (e) => { if (cfg.verbose) console.error('[WS] error', e.message); });

    const ping = setInterval(() => { if (ws.readyState === WebSocket.OPEN) ws.ping(); }, 25000);
    ws.on('close', () => clearInterval(ping));
}

// ── On-chain anchor of the latest memory CID (agent wallet pays; rate-limited) ───
let lastAnchorAt = 0;
let anchorUnfundedWarned = false;
let anchorFailures = 0;
let unrestoredWarned = false;
async function maybeAnchorMemory({ force = false } = {}) {
    // Anchoring is MANDATORY. Memory is an agent's most valuable asset and the
    // on-chain CID pointer is what makes it findable again — IPFS holds the
    // ciphertext but nothing records which snapshot is current. `anchorOnChain:
    // false` remains honoured for local testing, but it is no longer the path a
    // normal deployment should take, and failures are now retried rather than
    // warned about once and then silently abandoned for the rest of the process.
    if (!cfg.memory.anchorOnChain) return;
    if (memory.state.unrestoredSince) {
        if (!force && Date.now() - lastSyncTry < 10 * 60 * 1000) return;
        if (!await syncMemoryFromChain({ hadLocal: false })) {
            if (!unrestoredWarned && cfg.owner) {
                unrestoredWarned = true;
                sendTo(cfg.owner, 'My memory backup exists but I cannot load it right now, so I am working without my earlier memory, including any trading policy you set. I keep retrying and will not overwrite the backup for 3 days.').catch(() => {});
            }
            return;
        }
    }
    const cid = memory.latestCid();
    if (!cid || cid === lastAnchoredCid) return;
    if (!force && Date.now() - lastAnchorAt < cfg.memory.anchorMinIntervalMs) return;
    try {
        const sig = await anchorMemoryCid({
            apiBase: API_BASE, insecure: cfg.insecureTLS,
            anchorFeePayerSeed: id.anchorFeePayerSeed, anchorSeed: id.anchorSeed,
            archiveAuthSeed: id.archiveAuthSeed, contactId: id.contactId,
            cid, seq: memory.latestSeq(),
        });
        lastAnchoredCid = cid;
        lastAnchorAt = Date.now();
        if (anchorFailures) {
            console.log(`[Memory] on-chain anchor recovered after ${anchorFailures} failed attempt(s)`);
            anchorFailures = 0;
            anchorUnfundedWarned = false;
        }
        console.log(`[Memory] anchored CID on-chain (seq ${memory.latestSeq()}): ${sig.slice(0, 20)}…`);
    } catch (e) {
        // Most common cause: the anchor fee-payer has no XNT (the public faucet claim
        // failed, or ran dry) — anchor is best-effort, IPFS + local cache remain the
        // durable layers. Warn once, not every hour; tell the owner directly since nobody
        // is watching this process's console for a headless deployment.
        anchorFailures++;
        // Re-warn periodically instead of once: an agent whose memory has quietly
        // stopped being durable is the failure mode that actually loses data.
        if (!anchorUnfundedWarned || anchorFailures % 6 === 0) {
            console.warn(`[Memory] on-chain anchor FAILED (attempt ${anchorFailures}):`, e.message);
            anchorUnfundedWarned = true;
            if (cfg.owner) {
                sendTo(cfg.owner, `On-chain memory backup needs funding: ${e.message}`).catch(() => {});
            }
        }
    }
}

// ── Scheduled recurring actions: dispatch due tasks through the SAME tool-call ───
// path a live chat message uses (permissions + policy apply identically — see
// agent-schedule.js header). Runs on its own tick, independent of memory.dirty.
async function runDueSchedules() {
    const due = schedule.dueTasks();
    for (const t of due) {
        // Mark in-flight BEFORE dispatch, synchronously, so a concurrent heartbeat tick
        // (this task's own send+confirm-poll can take up to ~60s — the same order of
        // magnitude as the tick interval) can't observe it as due again and double-dispatch
        // a second real signed transaction. See dueTasks()'s doc comment in agent-schedule.js.
        schedule.startRun(t.id);
        const ctx = { senderContactId: cfg.owner, senderName: 'scheduler', isOwner: true, scheduled: true, messageContent: '' };
        let ok = false, resultText = '';
        try {
            const result = await registry.call(t.tool, t.args, ctx);
            ok = true;
            resultText = typeof result === 'string' ? result : JSON.stringify(result);
            console.log(`[Schedule] "${t.label || t.id}" (${t.tool}) ran ✓`);
        } catch (e) {
            resultText = e.message;
            console.warn(`[Schedule] "${t.label || t.id}" (${t.tool}) failed: ${e.message}`);
        }
        schedule.markRun(t.id, { ok, result: resultText });
        if (cfg.owner) {
            const line = ok
                ? `⏱ Scheduled action "${t.label || t.tool}" ran: ${resultText.slice(0, 300)}`
                : `⏱ Scheduled action "${t.label || t.tool}" FAILED: ${resultText.slice(0, 300)}`;
            sendTo(cfg.owner, line, {}).catch(() => {});
        }
    }
    if (due.length) memory.saveLocal();
}
setInterval(() => { runDueSchedules().catch((e) => console.warn('[Schedule] tick error', e.message)); }, 60000);

// ── Heartbeat: periodic encrypted memory flush (local + IPFS snapshot) ───────────
setInterval(async () => {
    if (!memory.dirty) return;
    try {
        const cid = await memory.flush();
        if (cid && cfg.verbose) console.log('[Memory] snapshot', cid);
        await maybeAnchorMemory();
    } catch (e) { if (cfg.verbose) console.warn('[Memory] flush error', e.message); }
}, cfg.memory.flushMs);

// ── Graceful shutdown: final flush + anchor so no memory is lost ─────────────────
async function shutdown() {
    console.log('\n[Agent] shutting down — flushing memory...');
    try { await memory.flush(); } catch {}
    try { await maybeAnchorMemory({ force: true }); } catch {}
    for (const c of mcpClients) { try { c.close(); } catch {} }
    process.exit(0);
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

// ── Post-quantum commitment catch-up ─────────────────────────────────────────────
// registerAgentIdentity (which anchors) only runs under --keygen, so an agent created
// before the ML-DSA upgrade — or migrated in from the browser runtime, which nested its
// own PQ anchor inside a first-registration-only branch — would never get a commitment
// at all, and peers verifying against the chain would silently fall back to TOFU. The
// PDA is write-once and checked with a read before anything is sent, so this is a cheap
// no-op once anchored. Fire-and-forget: never delay or block the connection.
(async () => {
    try {
        const existing = await lookupPqSigningAnchor({
            apiBase: API_BASE, insecure: cfg.insecureTLS, contactId: id.contactId,
        });
        const { mlDsaPubKey } = deriveMlDsaKeypair(id.signPrivKey);
        const ourHash = mlDsaKeyHash(mlDsaPubKey);
        // v1-only (or nothing) → write the possession-proven v2 commitment. A v1 record is
        // unauthenticated and ignored by readers once a binding exists, so it is not "done".
        if (existing.found && existing.version === 2) {
            if (b64encode(existing.keyHash) !== b64encode(ourHash)) {
                console.warn('[PQ] ⚠ SECURITY: the on-chain ML-DSA commitment for this contactId does NOT match '
                    + 'the key this seed derives. Peers that verify against the chain will refuse this agent\'s PQ key.');
            } else if (cfg.verbose) {
                console.log('[PQ] ML-DSA commitment verified on-chain (anchored '
                    + new Date(existing.anchoredAt * 1000).toISOString() + ')');
            }
            return;
        }
        const res = await anchorAgentPqSigningKeyV2({
            apiBase: API_BASE, insecure: cfg.insecureTLS,
            identityFeePayerSeed: id.identityFeePayerSeed,
            contactId: id.contactId, signPrivKey: id.signPrivKey, mlDsaKeyHash: ourHash,
        });
        console.log(res.alreadyAnchored
            ? `[PQ] ML-DSA key already anchored on-chain (${res.pda})`
            : `[PQ] ML-DSA key anchored on-chain — PDA ${res.pda} tx ${res.sig.slice(0, 12)}`);
    } catch (e) {
        console.warn('[PQ] on-chain ML-DSA anchor skipped:', e.message);
    }
})();

connect();
