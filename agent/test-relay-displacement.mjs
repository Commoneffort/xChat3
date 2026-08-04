/**
 * test-relay-displacement.mjs — being displaced by another session must STOP, not loop.
 *
 * The relay allows one live connection per identity; a second session authenticating for
 * the same contactId closes the first with 1001 "Replaced by new connection". Blindly
 * reconnecting turns that into a fight neither side wins: both sessions loop forever,
 * messages are delivered into sockets that are about to die, and the rate limiter starts
 * refusing everything. Observed in production as an Ark owner never receiving join
 * requests — their socket never lived long enough to be the live one.
 *
 * Lifts the real onclose handler out of xchat.js.
 */
import { readFileSync } from 'fs';
const src = readFileSync(new URL('../webapp/public/xchat.js', import.meta.url), 'utf8');
let pass = 0, fail = 0;
const t = (n, c, x = '') => { c ? (pass++, console.log('  ✓', n, x)) : (fail++, console.log('  ✗', n, x)); };

const i = src.indexOf('ws.onclose = (event) => {');
const j = src.indexOf('\n    };', i);
const body = src.slice(i, j);

console.log('\n[1] Displacement is recognised specifically');
t('matches close code 1001', /event\?\.code === 1001/.test(body));
t('also matches the reason, not just the code', /replaced/i.test(body));
t('an unrelated drop resets the counter', /_displacedCount = 0/.test(body));

console.log('\n[2] It stops reconnecting rather than fighting');
t('returns without scheduling a reconnect', /return;\s*\/\/ deliberately no reconnect/.test(body));
t('tolerates one displacement before giving up (a normal restart blip)',
    /_displacedCount >= 2/.test(body));

console.log('\n[3] The user is told, and given a way out');
t('explains the account is open elsewhere', /open somewhere else/i.test(body));
t('explains the consequence (messages go there)', /arriving\s*\n?\s*in that session|not this one/i.test(body));
t('offers an explicit take-over action', /takeOverRelayConnection/.test(body));
t('take-over is manual, never automatic',
    /Deliberately manual/.test(src) && /window\.takeOverRelayConnection = function/.test(src));
t('the notice is long-lived, not a 3s flash', /120000/.test(body));

console.log('\n[4] Ordering: displacement is handled before failover logic');
{
    const dispIdx = body.indexOf('_displacedCount');
    const failIdx = body.indexOf('_relayFailures');
    t('displacement check precedes failover accounting', dispIdx > -1 && failIdx > -1 && dispIdx < failIdx,
        `(disp@${dispIdx}, fail@${failIdx})`);
    t('so a displacement fight cannot trigger relay failover', dispIdx < failIdx);
}

console.log(`\n${pass} passed, ${fail} failed\n`);
process.exit(fail ? 1 : 0);
