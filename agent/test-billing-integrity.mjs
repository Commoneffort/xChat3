/**
 * test-billing-integrity.mjs — the payment rail must be correct before it is switched on.
 *
 * Three compounding defects lived in POST /api/agent/topup, all dormant only because
 * AGENT_BILLING_ENABLED defaults to false:
 *
 *   1. No proof the caller controlled `account`. Anyone could watch the chain for a payment
 *      to the treasury and call topup first with their OWN account, taking credit for
 *      someone else's money.
 *   2. Idempotency was checked PER ACCOUNT — billingAccount(account).redeemed — so the same
 *      transaction could be redeemed once by every distinct account, without limit.
 *   3. That per-account list was trimmed to the last 500 entries, so even for a single
 *      account an old signature eventually fell out and became redeemable again.
 *
 * POST /api/agent/llm had the same missing-auth problem: anyone knowing an account id (it
 * is a public contactId) could spend its credits.
 *
 * Source-level, plus the redemption ledger executed. No network.
 */
import { readFileSync } from 'fs';

const src = readFileSync(new URL('../webapp/server.js', import.meta.url), 'utf8');
let pass = 0, fail = 0;
const t = (n, c, e = '') => { c ? (pass++, console.log('  ✓', n, e)) : (fail++, console.log('  ✗', n, e)); };

const topup = src.slice(src.indexOf("app.post('/api/agent/topup'"), src.indexOf("app.post('/api/agent/llm'"));
const llm = src.slice(src.indexOf("app.post('/api/agent/llm'"), src.indexOf("app.post('/api/agent/llm'") + 4000);

console.log('\n[1] a top-up must be authorised by the account it credits');
{
    t('an Ed25519 signature is required', /verifyEd25519\(/.test(topup) && /sig required/.test(topup));
    t('  ...verified against the account\'s registered key',
      /identityMap\.get\(account\)/.test(topup));
    t('  ...over a domain-separated message binding account AND txSig',
      /agent-topup:\$\{account\}:\$\{txSig\}/.test(topup));
    t('an unregistered account cannot top up', /not a contactId registered on this relay/.test(topup));
    t('the signature is checked BEFORE the chain lookup',
      topup.indexOf('verifyEd25519') < topup.indexOf('getTransaction'));
}

console.log('\n[2] a treasury payment can be redeemed exactly once, globally');
{
    t('redemption is tracked globally, not per account', /function alreadyRedeemed\(/.test(src)
      && /agentBilling\.get\(REDEEMED_KEY\)/.test(src));
    t('  ...and topup consults the global ledger', /alreadyRedeemed\(txSig\)/.test(topup));
    t('  ...not the per-account list it used to', !/billingAccount\(account\)\.redeemed/.test(topup));
    t('the ledger is never trimmed (trimming re-opens replay)',
      !/redeemed\.slice\(-500\)/.test(topup) && /Never trimmed/.test(src));
    t('the reserved key cannot collide with a base58 account',
      /__redeemed__/.test(src) && "__redeemed__".length < 32);

    // Execute the real ledger helpers.
    const map = new Map();
    const fns = new Function('agentBilling', `
        const REDEEMED_KEY = '__redeemed__';
        ${src.slice(src.indexOf('function alreadyRedeemed('), src.indexOf('// POST /api/agent/topup'))}
        return { alreadyRedeemed, markRedeemed };`)(map);
    t('an unseen txSig is redeemable', fns.alreadyRedeemed('TX1') === false);
    fns.markRedeemed('TX1', 'accountA');
    t('  ...and once redeemed, is refused', fns.alreadyRedeemed('TX1') === true);
    t('  ...for a DIFFERENT account too (the double-credit bug)', fns.alreadyRedeemed('TX1') === true);
    t('an unrelated txSig is unaffected', fns.alreadyRedeemed('TX2') === false);
}

console.log('\n[3] hosted inference cannot be billed to someone else');
{
    t('an Ed25519 signature is required', /verifyEd25519\(/.test(llm));
    t('  ...over a domain-separated, timestamped message',
      /agent-llm:\$\{account\}:\$\{timestamp\}/.test(llm));
    t('  ...with a replay window', /timestamp out of ±5-minute window/.test(llm));
    t('the domains differ, so a top-up signature is not an inference authorisation',
      /agent-topup:/.test(topup) && /agent-llm:/.test(llm));
}

console.log('\n[4] no state-mutating endpoint is left unauthenticated');
{
    const routes = [...src.matchAll(/app\.(get|post|delete)\('([^']+)'/g)];
    const bounds = routes.map((m) => m.index).concat([src.length]);
    const unauth = [];
    routes.forEach((m, i) => {
        const body = src.slice(bounds[i], bounds[i + 1]);
        if (!/\bsave(Identities|Names|Sites|Queues|Agents|Billing|ArchiveHints|RelayPeers)\(/.test(body)) return;
        // No signature, by design: only accepts a copy identical to the version the name already shows.
        if (m[2] === '/api/site-forever' && /if \(kept !== \(await fetchManifestForCid\(site\.cid\)\)\.hash\) return/.test(body)) return;
        if (!/verifyEd25519|verifyMlDsa|fetchRelayPubkey|fetchX1nsOwner/.test(body)) {
            unauth.push(`${m[1].toUpperCase()} ${m[2]}`);
        }
    });
    t('every endpoint that writes persistent state verifies a signature',
      unauth.length === 0, unauth.join(', '));
}

console.log(`\n${pass}/${pass + fail} checks passed`);
process.exit(fail ? 1 : 0);
