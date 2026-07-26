#!/usr/bin/env node
/**
 * setup-wizard.mjs — interactive onboarding for the Node agent.
 *
 * Why this exists: the browser agent is zero-install but can never run when its tab is
 * closed — no schedule, no "while you're away" strategy, nothing. The Node agent is the
 * real answer to that, but until now getting one running meant hand-editing a JSON config
 * and remembering CLI flags. This wizard is the "simplest method" version of that —
 * answer a few prompts, get a running always-on agent — WITHOUT the scope of building and
 * maintaining a packaged cross-platform desktop app.
 *
 * Note on why this isn't a PWA: a PWA is still a browser tab under the hood (throttled /
 * suspended when not focused, no reliable way to sign a scheduled transaction while
 * closed) — it does not solve "run 24/7" at all, only "has an icon on your desktop." The
 * thing that actually solves 24/7 is a real background process, which is exactly what
 * this wizard sets up (via pm2, already used elsewhere in this project for the relay).
 *
 * Usage: node agent/setup-wizard.mjs
 */
import { createInterface } from 'readline/promises';
import { existsSync, writeFileSync, readFileSync } from 'fs';
import { execSync } from 'child_process';
import { fileURLToPath } from 'url';
import { dirname, join } from 'path';

import { deriveAgentIdentity, loadOrCreateSeed, registerAgentIdentity } from './agent-identity.js';
import { CHARACTERS } from './agent-soul.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = join(__dirname, '..');
const rl = createInterface({ input: process.stdin, output: process.stdout });

const ask = async (q, def = '') => {
    const a = (await rl.question(def ? `${q} [${def}]: ` : `${q}: `)).trim();
    return a || def;
};
const askYesNo = async (q, def = false) => {
    const a = (await rl.question(`${q} (y/n) [${def ? 'y' : 'n'}]: `)).trim().toLowerCase();
    if (!a) return def;
    return a === 'y' || a === 'yes';
};

const PROVIDERS = ['anthropic', 'openai', 'grok', 'glm', 'qwen', 'kimi', 'gemini', 'default'];

async function detectLocalLlm() {
    const candidates = [
        { name: 'Ollama', url: 'http://localhost:11434/v1/models', baseUrl: 'http://localhost:11434/v1' },
        { name: 'LM Studio', url: 'http://localhost:1234/v1/models', baseUrl: 'http://localhost:1234/v1' },
        { name: 'llama.cpp server', url: 'http://localhost:8080/v1/models', baseUrl: 'http://localhost:8080/v1' },
    ];
    const found = [];
    for (const c of candidates) {
        try {
            const ctrl = new AbortController();
            const t = setTimeout(() => ctrl.abort(), 800);
            const res = await fetch(c.url, { signal: ctrl.signal });
            clearTimeout(t);
            if (res.ok) found.push(c);
        } catch { /* not running / not reachable — fine, most people won't have one */ }
    }
    return found;
}

async function main() {
    console.log('\n╔══════════════════════════════════════════════════════════════');
    console.log('║ xChat Node Agent — Setup Wizard');
    console.log('║ Answer a few questions, get an always-on agent running.');
    console.log('╚══════════════════════════════════════════════════════════════\n');

    const seedFile = join(REPO_ROOT, 'data', 'agent-seed.json');
    const configFile = join(REPO_ROOT, 'agent', 'agent.config.json');

    if (existsSync(configFile)) {
        const overwrite = await askYesNo(`${configFile} already exists — overwrite it?`, false);
        if (!overwrite) { console.log('Keeping existing config. Run `node agent/xchat-agent.js --config agent/agent.config.json` to start it.'); rl.close(); return; }
    }

    const relay = await ask('Relay URL', 'wss://kryptark.com');
    const insecure = await askYesNo('Is this a dev relay with a self-signed cert (e.g. a bare IP address)?', /^wss?:\/\/\d/.test(relay) || relay.includes('localhost'));
    const name = await ask('Agent name', 'Agent');
    console.log(`Characters: ${Object.keys(CHARACTERS).join(', ')}`);
    let character = await ask('Character', 'sage');
    if (!CHARACTERS[character]) { console.log(`Unknown character "${character}", using "sage".`); character = 'sage'; }

    // ── Identity: reuse an existing seed or create one ──────────────────────────
    let id;
    if (existsSync(seedFile)) {
        console.log(`\nFound an existing seed at ${seedFile} — reusing it (same agent, same identity/memory).`);
        const { seed } = loadOrCreateSeed(seedFile, false);
        id = deriveAgentIdentity(seed);
    } else {
        console.log('\nCreating a new agent identity...');
        const { seed } = loadOrCreateSeed(seedFile, true);
        id = deriveAgentIdentity(seed);
        const apiBase = relay.replace(/^wss:\/\//, 'https://').replace(/^ws:\/\//, 'http://').replace(/\/ws.*$/, '').replace(/\/$/, '');
        const relayDomain = relay.replace(/^wss?:\/\//, '').replace(/^https?:\/\//, '').replace(/\/.*$/, '');
        console.log('Registering identity on the relay...');
        const ok = await registerAgentIdentity(id, apiBase, relayDomain, { insecure });
        console.log(ok ? '  ✓ Registered.' : '  ⚠ Not confirmed — the relay may require on-chain registration; it can also register on first connect.');
    }
    console.log(`Agent contactId: ${id.contactIdB58}`);

    // ── Brain ─────────────────────────────────────────────────────────────────
    const localLlms = await detectLocalLlm();
    let llm;
    if (localLlms.length) {
        console.log(`\nFound a local model server running: ${localLlms.map((l) => l.name).join(', ')}.`);
        const useLocal = await askYesNo('Use it? (no API key needed, nothing leaves this machine)', true);
        if (useLocal) {
            const pick = localLlms.length === 1 ? localLlms[0] : localLlms[Number(await ask(`Which one? (${localLlms.map((l, i) => `${i + 1}=${l.name}`).join(', ')})`, '1')) - 1] || localLlms[0];
            const model = await ask('Model name (as loaded in your local server)', '');
            llm = { provider: 'default', apiKey: '', model, baseUrl: pick.baseUrl };
        }
    }
    if (!llm) {
        console.log(`\nLLM providers: ${PROVIDERS.join(', ')}`);
        const provider = await ask('Provider', 'anthropic');
        const apiKey = provider === 'default' ? '' : await ask(`API key for ${provider} (leave blank to set AGENT_API_KEY env var instead)`, '');
        const baseUrl = provider === 'default' ? await ask('Model server base URL (e.g. http://localhost:11434/v1)', '') : '';
        const model = await ask('Model override (blank = provider default)', '');
        llm = { provider, apiKey, model, baseUrl };
    }

    // ── Owner / wallet ────────────────────────────────────────────────────────
    console.log('\nThe owner is YOUR Kryptark ID (wallet dropdown → "Kryptark ID" in the app) — whoever');
    console.log('this is has absolute control over the agent\'s wallet and can grant others limited spending.');
    const owner = await ask('Your Kryptark ID (contactId)', '');
    let allowSigning = false, maxXntPerTx = 1;
    if (owner) {
        allowSigning = await askYesNo('Enable wallet & trading (XDEX swaps, XNT transfers, scheduled DCA)?', false);
        if (allowSigning) maxXntPerTx = Number(await ask('Global per-transfer cap for GRANTED members, in XNT (you as owner are uncapped)', '1')) || 1;
    } else {
        console.log('No owner set — wallet spending stays disabled for everyone (safe default). You can add it to the config later.');
    }

    // ── Write config ──────────────────────────────────────────────────────────
    const config = {
        seedFile: 'data/agent-seed.json',
        relay, name, character, persona: '', groupReplyMode: 'mention',
        owner,
        llm,
        memory: { cacheFile: 'data/agent-memory.enc', maxTurns: 40, flushMs: 60000, useIPFS: true },
        tools: { x1: true, allowSigning, maxXntPerTx, allowCodeExec: false, execTimeoutMs: 15000, mcpServers: [] },
        insecureTLS: insecure,
        verbose: false,
    };
    writeFileSync(configFile, JSON.stringify(config, null, 2));
    console.log(`\n✓ Wrote ${configFile}`);

    // ── Always-on via pm2 ─────────────────────────────────────────────────────
    let hasPm2 = false;
    try { execSync('pm2 --version', { stdio: 'ignore' }); hasPm2 = true; } catch { /* not installed */ }
    console.log('\n── Running 24/7 ──────────────────────────────────────────────');
    if (!hasPm2) {
        console.log('pm2 keeps the agent running in the background and restarts it on crash/reboot.');
        console.log('  npm install -g pm2');
    }
    const pm2Cmd = `pm2 start agent/xchat-agent.js --name xchat-agent-${name.toLowerCase().replace(/[^a-z0-9]+/g, '-')} -- --config agent/agent.config.json`;
    if (hasPm2) {
        const startNow = await askYesNo('pm2 is installed — start the agent now?', true);
        if (startNow) {
            try {
                execSync(pm2Cmd, { cwd: REPO_ROOT, stdio: 'inherit' });
                console.log('\n✓ Agent started. `pm2 logs` to watch it, `pm2 save` to survive a reboot.');
            } catch (e) {
                console.log(`Could not auto-start (${e.message}). Run manually:\n  ${pm2Cmd}`);
            }
        } else {
            console.log(`Run when ready:\n  ${pm2Cmd}`);
        }
    } else {
        console.log(`Then:\n  ${pm2Cmd}`);
    }

    console.log('\n── Summary ────────────────────────────────────────────────────');
    console.log(`Agent contactId : ${id.contactIdB58}  (add it to a group/DM like any contact)`);
    if (allowSigning) {
        const { Keypair } = await import('@solana/web3.js');
        const wallet = Keypair.fromSeed(id.walletSeed.slice(0, 32)).publicKey.toBase58();
        console.log(`Agent wallet    : ${wallet}  (fund with XNT to enable trading)`);
        console.log('\nOnce it\'s running, DCA is one message away — as the owner, tell it something like:');
        console.log('  "swap 5 XNT for USDC.x every 7 days"');
        console.log('It will schedule that as a recurring action, checked against your policy on every run.');
    }
    console.log('\nDone.\n');
    rl.close();
}

main().catch((e) => { console.error(e); rl.close(); process.exit(1); });
