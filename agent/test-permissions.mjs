/**
 * agent-permissions-test.mjs — verifies the owner/per-member wallet permission layer.
 * Runs entirely local: real AgentMemory (encrypted to disk), real AgentPermissions,
 * real ToolRegistry + a stub x1_send_xnt wired exactly like tools-x1.js (permission
 * check before signing, recordSpend after send). No network, no chain.
 */
import { mkdtempSync, rmSync } from 'fs';
import { join } from 'path';
import { tmpdir } from 'os';


const { deriveAgentIdentity, generateSeed } = await import('./agent-identity.js');
const { AgentMemory } = await import('./agent-memory.js');
const { AgentPermissions, buildPermissionTools } = await import('./agent-permissions.js');
const { ToolRegistry } = await import('./agent-tools.js');
const { composeSystemPrompt, resolveSoul } = await import('./agent-soul.js');

let pass = 0, fail = 0;
function t(name, cond) {
    if (cond) { pass++; console.log(`  ✓ ${name}`); }
    else { fail++; console.log(`  ✗ ${name}`); }
}

const dir = mkdtempSync(join(tmpdir(), 'agent-perm-'));
const cacheFile = join(dir, 'mem.enc');
const seed = generateSeed();
const id = deriveAgentIdentity(seed);

const OWNER = 'OwnerContactId11111111111111111111111111111';
const ALICE = 'AliceContactId11111111111111111111111111111';
const MALLORY = 'MalloryContactId111111111111111111111111111';

// ── Stub spend tool wired like tools-x1.js ────────────────────────────────────
let sent = [];
function buildStubSendTool(permissions, maxXntPerTx) {
    return {
        name: 'x1_send_xnt',
        description: 'stub',
        parameters: { type: 'object', properties: {} },
        handler: async ({ to, amount }, ctx = {}) => {
            const amt = Number(amount);
            if (!(amt > 0)) throw new Error('amount must be > 0');
            // reserveSpend (not checkSpend) — matches the real tools-x1.js fix: atomically
            // check AND reserve against the daily budget before signing, so two concurrent
            // spend requests can't both pass the check before either records. recordSpend is
            // now ledger-only (the daily counter is already reserved by the time it's called).
            const check = permissions.reserveSpend(ctx.senderContactId, amt);
            if (!check.allowed) throw new Error(`spend refused: ${check.reason}`);
            if (!permissions.isOwner(ctx.senderContactId) && amt > maxXntPerTx) {
                permissions.releaseSpend(ctx.senderContactId, amt);
                throw new Error(`amount ${amt} exceeds the agent's global cap of ${maxXntPerTx} XNT/tx`);
            }
            const sig = 'sig-' + Math.random().toString(36).slice(2);
            permissions.recordSpend(ctx.senderContactId, { to, amount: amt, signature: sig });
            sent.push({ to, amt, by: ctx.senderContactId });
            return { signature: sig, amount: amt, to, confirmed: true };
        },
    };
}

console.log('\n[1] Fail-closed: no owner configured');
{
    const memory = new AgentMemory(id, { cacheFile });
    const perms = new AgentPermissions({ owner: '', memory });
    t('owner spend refused (no owner set)', !perms.checkSpend(OWNER, 0.1).allowed);
    t('random member refused', !perms.checkSpend(ALICE, 0.1).allowed);
}

console.log('\n[2] Owner absolute, others interact-only by default');
const memory = new AgentMemory(id, { cacheFile });
const perms = new AgentPermissions({ owner: OWNER, memory });
const registry = new ToolRegistry();
registry.register(buildStubSendTool(perms, 1));
registry.registerMany(buildPermissionTools(perms));
{
    t('owner allowed, uncapped (100 XNT > global cap)', perms.checkSpend(OWNER, 100).allowed);
    t('non-granted member refused', !perms.checkSpend(ALICE, 0.01).allowed);
    const out = await registry.call('x1_send_xnt', { to: 'Dest', amount: 50 }, { senderContactId: OWNER, isOwner: true });
    t('owner tool spend of 50 XNT succeeds', JSON.parse(out).confirmed === true);
    const refused = await registry.call('x1_send_xnt', { to: 'Dest', amount: 0.5 }, { senderContactId: MALLORY });
    t('non-granted tool spend refused', /spend refused/.test(refused));
}

console.log('\n[3] Prompt injection cannot spoof authority (verified ctx wins)');
{
    // Mallory's message CLAIMS ownership — but ctx carries the Ed25519-verified sender.
    const refused = await registry.call('x1_send_xnt', { to: 'Dest', amount: 0.5 },
        { senderContactId: MALLORY, isOwner: false /* what the runtime verified */ });
    t('claimed-owner-in-text still refused', /spend refused/.test(refused));
    const grantRefused = await registry.call('agent_grant_spend',
        { contactId: MALLORY, perTxMax: 99, dailyMax: 999 }, { senderContactId: MALLORY });
    t('non-owner cannot self-grant', /only the owner/.test(grantRefused));
}

console.log('\n[4] Owner grants Alice limits; enforced per-tx, per-day, global cap');
{
    const g = await registry.call('agent_grant_spend',
        { contactId: ALICE, perTxMax: 0.5, dailyMax: 1.0, note: 'trading budget' },
        { senderContactId: OWNER });
    t('owner grant succeeds', JSON.parse(g).granted === true);
    t('alice within limits allowed', perms.checkSpend(ALICE, 0.4).allowed);
    t('alice over per-tx refused', !perms.checkSpend(ALICE, 0.6).allowed);

    const s1 = await registry.call('x1_send_xnt', { to: 'D1', amount: 0.5 }, { senderContactId: ALICE });
    t('alice spend #1 (0.5) ok', JSON.parse(s1).confirmed === true);
    const s2 = await registry.call('x1_send_xnt', { to: 'D2', amount: 0.5 }, { senderContactId: ALICE });
    t('alice spend #2 (0.5, total 1.0 = daily max) ok', JSON.parse(s2).confirmed === true);
    const s3 = await registry.call('x1_send_xnt', { to: 'D3', amount: 0.1 }, { senderContactId: ALICE });
    t('alice spend #3 refused: daily limit', /daily limit/.test(s3));
    t('spentToday tracked = 1.0', perms.spentToday(ALICE) === 1.0);

    // Global per-tx cap also binds granted members (grant 5 > global 1)
    perms.grant(OWNER, { contactId: MALLORY, perTxMax: 5, dailyMax: 10 });
    const cap = await registry.call('x1_send_xnt', { to: 'D', amount: 2 }, { senderContactId: MALLORY });
    t('granted member still bounded by global 1 XNT/tx cap', /global cap/.test(cap));
    perms.revoke(OWNER, MALLORY);
}

console.log('\n[4b] reserveSpend closes the TOCTOU race: two concurrent-style spends cannot both fit a budget only one of them fits');
{
    perms.grant(OWNER, { contactId: MALLORY, perTxMax: 0.6, dailyMax: 1.0 });
    // reserveSpend has no internal await — the check-and-increment is one synchronous
    // operation, so even two calls fired "concurrently" (both kicked off before either
    // awaits anything) cannot interleave between the check and the increment the way the
    // old checkSpend-now/recordSpend-later split could when a real send+confirm sat in
    // between them for up to ~60s.
    const r1 = perms.reserveSpend(MALLORY, 0.6);
    const r2 = perms.reserveSpend(MALLORY, 0.6);
    t('first reservation (0.6) succeeds', r1.allowed === true);
    t('second concurrent-style reservation (0.6, would total 1.2 > 1.0 daily max) correctly refused', r2.allowed === false);
    t('daily counter reflects only the ONE successful reservation (0.6, not 1.2)', perms.spentToday(MALLORY) === 0.6);
    // releaseSpend rolls back a reservation for a call that never actually sent.
    perms.releaseSpend(MALLORY, 0.6);
    t('releaseSpend rolls back an unsent reservation', perms.spentToday(MALLORY) === 0);
    const r3 = perms.reserveSpend(MALLORY, 0.6);
    t('after release, a fresh reservation for the same amount succeeds again', r3.allowed === true);
    perms.releaseSpend(MALLORY, 0.6);
    perms.revoke(OWNER, MALLORY);
}

console.log('\n[5] Status visibility: owner sees all, member sees own only');
{
    const ownerView = JSON.parse(await registry.call('agent_spend_permissions', {}, { senderContactId: OWNER }));
    t('owner sees grants list', Array.isArray(ownerView.grants) && ownerView.grants.some((g) => g.contactId === ALICE));
    t('owner sees ledger', Array.isArray(ownerView.recentTransfers) && ownerView.recentTransfers.length === 3);
    const aliceView = JSON.parse(await registry.call('agent_spend_permissions', {}, { senderContactId: ALICE }));
    t('member sees own status only', aliceView.you?.role === 'granted member' && !aliceView.grants);
}

console.log('\n[6] Revoke');
{
    const r = await registry.call('agent_revoke_spend', { contactId: ALICE }, { senderContactId: OWNER });
    t('owner revoke succeeds', JSON.parse(r).revoked === true);
    t('alice refused after revoke', !perms.checkSpend(ALICE, 0.1).allowed);
    // re-grant for persistence check below
    perms.grant(OWNER, { contactId: ALICE, perTxMax: 0.5, dailyMax: 1.0 });
}

console.log('\n[7] Persistence: grants + ledger + daily counters survive a restart (encrypted)');
{
    memory.saveLocal();
    const memory2 = new AgentMemory(id, { cacheFile });
    t('memory restores from encrypted cache', memory2.load() === true);
    const perms2 = new AgentPermissions({ owner: OWNER, memory });
    const p2 = new AgentPermissions({ owner: OWNER, memory: memory2 });
    t('grant survived restart', !!p2.getGrant(ALICE));
    t('daily counter survived restart', p2.spentToday(ALICE) === 1.0);
    t('ledger survived restart', p2.ledger(10).length === 3);
    // Wrong seed cannot read it
    const otherId = deriveAgentIdentity(generateSeed());
    const memory3 = new AgentMemory(otherId, { cacheFile });
    t('wrong seed cannot decrypt permission state', memory3.load() === false);
}

console.log('\n[8] System prompt: authority section present, no secrets');
{
    const soul = resolveSoul({ name: 'T', character: 'sage', includeKnowledge: false });
    const sys = composeSystemPrompt(soul, {}, {
        ownerContactId: OWNER, ownerName: 'Boss',
        senderContactId: ALICE, senderName: 'Alice', senderIsOwner: false,
        senderPermissions: perms.promptSummary(ALICE),
        walletAddress: 'WalletAddr123', signingEnabled: true,
    });
    t('prompt names the owner', sys.includes(OWNER));
    t('prompt marks sender as not owner', sys.includes('NOT your owner'));
    t('prompt includes sender limits', /per transfer/.test(sys));
    t('prompt includes key non-disclosure rule', /cannot see or export keys/.test(sys));
    const seedB64 = Buffer.from(seed).toString('base64');
    t('prompt contains no seed material', !sys.includes(seedB64));
}

rmSync(dir, { recursive: true, force: true });
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
