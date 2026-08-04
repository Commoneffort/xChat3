/**
 * test-relay-connect-guard.mjs — one tab must never open two relay sockets.
 *
 * THE BUG THIS CLOSES: connectRelay() guarded only on state.relayWs, which is assigned on
 * auth_success rather than at socket creation (deliberately — an unauthenticated socket
 * must never count as live). That left a window between `new WebSocket()` and auth
 * completing in which a second call opened a SECOND socket for the same contactId. Both
 * authenticated, and the relay's one-connection-per-identity rule closed the first with
 * "1001 Replaced by new connection" — an endless connect/replace loop in a single tab,
 * during which delivered messages land in sockets that are about to die. Observed in
 * production as an Ark owner never receiving join requests.
 *
 * Lifts the real connectRelay out of xchat.js rather than testing a copy.
 */
import { readFileSync } from 'fs';
const src = readFileSync(new URL('../webapp/public/xchat.js', import.meta.url), 'utf8');

let pass = 0, fail = 0;
const t = (n, c, extra = '') => { c ? (pass++, console.log('  ✓', n, extra)) : (fail++, console.log('  ✗', n, extra)); };

function bodyOf(name) {
    const i = src.indexOf(`function ${name}`);
    if (i === -1) throw new Error(`not found: ${name}`);
    const j = src.indexOf('{', i);
    let d = 0;
    for (let k = j; k < src.length; k++) {
        if (src[k] === '{') d++;
        else if (src[k] === '}' && --d === 0) return src.slice(i, k + 1);
    }
    throw new Error('unbalanced');
}
const body = bodyOf('connectRelay');

console.log('\n[1] The guard covers the in-flight window, not just the live socket');
t('guards on state.relayWs', /state\.relayWs/.test(body.split('\n').slice(0, 15).join('\n')));
t('ALSO guards on an in-flight connection', /state\._relayConnecting/.test(body));
t('both are checked in the same early return',
    /if \(state\.relayWs \|\| state\._relayConnecting\) return;/.test(body));
t('the flag is set at socket creation, before any await',
    /state\._relayConnecting = true;[\s\S]{0,80}new WebSocket\(url\)/.test(body));

console.log('\n[2] The guard is always released — a stuck flag would deadlock reconnects');
t('released on close', /onclose[\s\S]{0,200}?_relayConnecting = false/.test(src));
t('released on error', /onerror[\s\S]{0,200}?_relayConnecting = false/.test(src));
t('released once authenticated', /auth_success[\s\S]{0,400}?_relayConnecting = false/.test(src));

console.log('\n[3] Behavioural: a second call during the handshake opens no second socket');
{
    let sockets = 0;
    const state = { wallet: 'w', pqIdentity: { contactIdB58: 'C'.repeat(43) }, relayWs: null, _relayConnecting: false };
    const sandbox = {
        state,
        location: { protocol: 'https:', host: 'relay.test', pathname: '/index.html' },
        localStorage: { getItem: () => null },
        WebSocket: function () { sockets++; this.close = () => {}; },
        console,
        updateConnectionStatus: () => {},
        setTimeout: () => {},
        // Anything the body touches after construction is a no-op for this test.
        showToast: () => {}, handleDeliveryAck: () => {}, renderMessages: () => {},
        updateContactsList: () => {},
    };
    const args = Object.keys(sandbox);
    const fn = new Function(...args, `${body}\nreturn connectRelay;`)(...args.map((k) => sandbox[k]));

    fn();
    t('first call opens exactly one socket', sockets === 1, `(${sockets})`);
    t('the in-flight flag is now set', state._relayConnecting === true);
    fn(); fn(); fn();
    t('further calls during the handshake open NO new sockets', sockets === 1, `(${sockets})`);

    // Simulate auth completing, then a genuine later reconnect.
    state.relayWs = {}; state._relayConnecting = false;
    fn();
    t('no new socket while one is live', sockets === 1, `(${sockets})`);
    state.relayWs = null;
    fn();
    t('a real reconnect after close still works', sockets === 2, `(${sockets})`);
}

console.log(`\n${pass} passed, ${fail} failed\n`);
process.exit(fail ? 1 : 0);
