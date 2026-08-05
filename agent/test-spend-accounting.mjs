/**
 * test-spend-accounting.mjs — releasing a spend reservation must be idempotent.
 *
 * reserveSpend() atomically reserves against a member's daily budget before anything is
 * signed; releaseSpend() rolls that back when the transaction never went out. The rollback
 * is only correct if it happens EXACTLY once. Release twice and the member is handed back
 * budget they never spent — the daily cap stops meaning anything.
 *
 * That is not hypothetical: in tools-x1.js the confirm-above-threshold path released the
 * reservation and then threw from inside a try whose catch released again on the same
 * still-true `reserved` flag. It is currently unreachable (schedules are owner-only and
 * releaseSpend is a no-op for the owner), but it becomes a budget-evasion primitive the
 * moment a non-owner can trigger a scheduled run — so the flag is cleared on release and
 * every helper is idempotent.
 *
 * No network.
 */
import { readFileSync } from 'fs';
import { AgentPermissions } from './agent-permissions.js';

let pass = 0, fail = 0;
const t = (n, c, extra = '') => { c ? (pass++, console.log('  ✓', n, extra)) : (fail++, console.log('  ✗', n, extra)); };

const OWNER = 'OwnerContactId1111111111111111111111111111';
const MEMBER = 'MemberContactId111111111111111111111111111';

function makePerms() {
    const memory = { state: {}, touch() {} };
    return new AgentPermissions({ memory, owner: OWNER });
}

console.log('\n[1] the accounting itself');
{
    const p = makePerms();
    p.grant(OWNER, { contactId: MEMBER, perTxMax: 10, dailyMax: 20 });

    t('a granted member within limits is allowed', p.reserveSpend(MEMBER, 10).allowed);
    t('  …and the reservation is visible immediately', p.spentToday(MEMBER) === 10);
    t('a second reservation that would exceed the daily cap is refused',
      !p.reserveSpend(MEMBER, 15).allowed);
    t('  …and the refused attempt did not consume budget', p.spentToday(MEMBER) === 10);

    p.releaseSpend(MEMBER, 10);
    t('releasing rolls the reservation back', p.spentToday(MEMBER) === 0);

    // The bug: a second release for the same reservation.
    p.releaseSpend(MEMBER, 10);
    t('a duplicate release cannot drive the counter negative', p.spentToday(MEMBER) === 0);
}

console.log('\n[2] a double release would break the daily cap (why this matters)');
{
    const p = makePerms();
    p.grant(OWNER, { contactId: MEMBER, perTxMax: 10, dailyMax: 10 });
    p.reserveSpend(MEMBER, 10);
    t('the member is now at their daily cap', !p.reserveSpend(MEMBER, 1).allowed);
    // One legitimate rollback.
    p.releaseSpend(MEMBER, 10);
    t('after a genuine rollback they can spend again', p.reserveSpend(MEMBER, 10).allowed);
    t('  …but only up to the cap, once', !p.reserveSpend(MEMBER, 1).allowed,
      'a second, spurious release here is what would reopen the budget');
}

console.log('\n[3] owner is uncapped and has no counter to corrupt');
{
    const p = makePerms();
    t('owner spends are allowed with no grant', p.reserveSpend(OWNER, 1e6).allowed);
    p.releaseSpend(OWNER, 1e6);
    p.releaseSpend(OWNER, 1e6);
    t('repeated owner releases are inert', p.spentToday(OWNER) === 0);
}

console.log('\n[4] fail-closed on a missing or unverified sender');
{
    const p = makePerms();
    t('an unknown sender is refused', !p.reserveSpend('SomeoneElse', 1).allowed);
    t('an undefined sender is refused (never treated as owner)',
      !p.reserveSpend(undefined, 1).allowed);
    const noOwner = new AgentPermissions({ memory: { state: {}, touch() {} }, owner: null });
    t('with no owner configured, spending is disabled for everyone',
      !noOwner.reserveSpend(OWNER, 1).allowed);
}

console.log('\n[5] the release sites clear the flag / are idempotent');
{
    const x1 = readFileSync(new URL('./tools-x1.js', import.meta.url), 'utf8');
    const send = x1.slice(x1.indexOf("name: 'x1_send_xnt'"), x1.indexOf("name: 'x1_send_xnt'") + 6000);
    t('tools-x1 clears `reserved` when releasing on the confirm-hold path',
      /releaseSpend\(ctx\.senderContactId, amt\);\s*\n\s*reserved = false;/.test(send),
      'otherwise the scheduled-run throw double-releases via the catch');

    const xdex = readFileSync(new URL('./tools-xdex.js', import.meta.url), 'utf8');
    const helpers = [...xdex.matchAll(/const releaseIfReserved = \(\) => \{([\s\S]{0,240}?)\};/g)];
    t('both xdex release helpers exist', helpers.length === 2, `found ${helpers.length}`);
    t('  …and both are idempotent',
      helpers.every((m) => /if \(!reserved\) return;/.test(m[1]) && /reserved = false;/.test(m[1])));

    const browser = readFileSync(new URL('../webapp/public/xchat-browser-agent.js', import.meta.url), 'utf8');
    const bHelpers = [...browser.matchAll(/const releaseIfReserved = \(\) => \{([\s\S]{0,240}?)\};/g)];
    t('all three browser-agent release helpers are idempotent too (runtime parity)',
      bHelpers.length === 3 && bHelpers.every((m) => /if \(!reserved\) return;/.test(m[1])),
      `found ${bHelpers.length}`);
}

console.log(`\n${pass}/${pass + fail} checks passed`);
process.exit(fail ? 1 : 0);
