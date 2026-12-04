/**
 * test-client-ip.mjs — per-IP limits must actually be per IP, and must not be spoofable.
 *
 * Every rate limit in the relay, plus WS_MAX_PER_IP, is keyed on the client address. The
 * relay used to read req.socket.remoteAddress unconditionally, which is correct only when
 * it is exposed directly. Behind the documented nginx deployment every request arrives
 * from 127.0.0.1, so those limits silently became ONE GLOBAL BUCKET:
 *
 *   - WS_MAX_PER_IP = 20        -> 20 concurrent WebSocket clients for the whole relay
 *   - FAUCET_CLAIMS_PER_DAY = 3 -> three faucet claims per day for everybody combined
 *   - identityRateLimit 20/min  -> relay-wide cap on new registrations
 *   - any one client could exhaust the API/RPC budget for all the others
 *
 * The fix must not swing the other way: blindly trusting X-Forwarded-For would let anyone
 * forge an address and bypass every limit. Headers are therefore believed only when the
 * peer is a configured trusted proxy.
 *
 * Lifts the real functions out of server.js. No network.
 */
import { readFileSync } from 'fs';

const src = readFileSync(new URL('../webapp/server.js', import.meta.url), 'utf8');

let pass = 0, fail = 0;
const t = (n, c, extra = '') => { c ? (pass++, console.log('  ✓', n, extra)) : (fail++, console.log('  ✗', n, extra)); };

function cut(name) {
    const i = src.indexOf(`function ${name}(`);
    if (i === -1) throw new Error(`not found: ${name}`);
    const j = src.indexOf('{', i);
    let d = 0;
    for (let k = j; k < src.length; k++) {
        if (src[k] === '{') d++;
        else if (src[k] === '}' && --d === 0) return src.slice(i, k + 1);
    }
    throw new Error('unbalanced body');
}

/** Build getClientIp with a chosen trusted-proxy set, using the REAL source. */
function build(trusted = ['127.0.0.1', '::1']) {
    const fn = new Function('TRUSTED_PROXY_IPS', 'console', `
        ${cut('canonIp')}
        ${cut('ipRateKey')}
        let _warnedNoProxyHeader = false;
        ${cut('getClientIp')}
        ${cut('clientAddress')}
        return { getClientIp, canonIp, ipRateKey, warned: () => _warnedNoProxyHeader };
    `);
    return fn(new Set(trusted), { warn() {}, log() {} });
}

const req = (remote, headers = {}) => ({ socket: { remoteAddress: remote }, headers });

console.log('\n[1] behind a trusted proxy, the real client is recovered');
{
    const { getClientIp } = build();
    t('X-Real-IP from loopback is honoured',
      getClientIp(req('127.0.0.1', { 'x-real-ip': '203.0.113.7' })) === '203.0.113.7');
    t('IPv6 loopback proxy is recognised too',
      getClientIp(req('::1', { 'x-real-ip': '203.0.113.7' })) === '203.0.113.7');
    t('an IPv4-mapped loopback peer (::ffff:127.0.0.1) is recognised',
      getClientIp(req('::ffff:127.0.0.1', { 'x-real-ip': '203.0.113.7' })) === '203.0.113.7');
    t('two clients behind one proxy get DIFFERENT keys (the whole point)',
      getClientIp(req('127.0.0.1', { 'x-real-ip': '203.0.113.7' }))
      !== getClientIp(req('127.0.0.1', { 'x-real-ip': '203.0.113.8' })));
}

console.log('\n[2] forged headers from a NON-proxy peer are ignored');
{
    const { getClientIp } = build();
    t('a direct client cannot forge X-Real-IP',
      getClientIp(req('198.51.100.5', { 'x-real-ip': '203.0.113.7' })) === '198.51.100.5');
    t('a direct client cannot forge X-Forwarded-For',
      getClientIp(req('198.51.100.5', { 'x-forwarded-for': '1.2.3.4' })) === '198.51.100.5');
    t('an untrusted IPv6 client cannot forge either',
      getClientIp(req('2001:db8::1', { 'x-real-ip': '203.0.113.7', 'x-forwarded-for': '1.2.3.4' }))
      === '2001:db8:0:0::/64');   // its own /64 bucket — never the forged header
}

console.log('\n[3] X-Forwarded-For uses the RIGHTMOST hop');
{
    const { getClientIp } = build();
    // Everything left of the last entry was supplied by the client and is forgeable; the
    // final hop is the one our own proxy appended.
    t('the last hop wins, not the client-controlled first',
      getClientIp(req('127.0.0.1', { 'x-forwarded-for': '1.2.3.4, 5.6.7.8, 203.0.113.7' }))
      === '203.0.113.7');
    t('a single-entry XFF still works',
      getClientIp(req('127.0.0.1', { 'x-forwarded-for': '203.0.113.7' })) === '203.0.113.7');
    t('X-Real-IP takes precedence over XFF when both are present',
      getClientIp(req('127.0.0.1', { 'x-real-ip': '203.0.113.9', 'x-forwarded-for': '1.2.3.4' }))
      === '203.0.113.9');
}

console.log('\n[4] degraded and misconfigured cases');
{
    const { getClientIp, warned } = build();
    t('a proxy sending no forwarding header falls back to the socket address',
      getClientIp(req('127.0.0.1', {})) === '127.0.0.1');
    t('  …and that misconfiguration is warned about, not silent', warned() === true);
    t('an empty header is ignored rather than used as a key',
      getClientIp(req('127.0.0.1', { 'x-real-ip': '   ' })) === '127.0.0.1');
}
{
    const { getClientIp } = build([]);   // TRUSTED_PROXY_IPS= (header trust disabled)
    t('with header trust disabled, even loopback headers are ignored',
      getClientIp(req('127.0.0.1', { 'x-real-ip': '203.0.113.7' })) === '127.0.0.1');
}

console.log('\n[5] the per-IP call sites actually use it');
{
    const wsIdx = src.indexOf('// Per-IP connection limit');
    const wsBlock = src.slice(wsIdx, wsIdx + 400);
    t('the WebSocket per-IP cap uses getClientIp', /const ip\s*=\s*getClientIp\(req\)/.test(wsBlock),
      'WS_MAX_PER_IP would otherwise cap the whole relay');
    const faucetIdx = src.indexOf("app.post('/api/faucet/claim'");
    const faucetBlock = src.slice(faucetIdx, faucetIdx + 700);
    t('the faucet per-day cap uses getClientIp', /const ip\s*=\s*getClientIp\(req\)/.test(faucetBlock),
      'FAUCET_CLAIMS_PER_DAY would otherwise be relay-wide');
    // Comments legitimately mention the old expression (they explain why it was wrong), so
    // count only lines that are actual code. Deliberately NOT a block-comment-stripping
    // regex: this file contains `'*/*'` as a MIME type, whose `*/` terminates a bogus
    // comment and silently eats real code — which is exactly how this check first
    // "passed" by finding zero occurrences, including the legitimate one.
    const codeLines = src.split('\n').filter((l) => !/^\s*(\/\/|\*|\/\*)/.test(l));
    const direct = codeLines.filter((l) => l.includes('req.socket.remoteAddress'));
    t('no per-IP limiter reads req.socket.remoteAddress directly any more',
      direct.length === 1, `only getClientIp itself should touch it (found ${direct.length})`);
}

console.log('\n[IPv6] one /64 is one client — rotating within it buys nothing');
{
    const { getClientIp, ipRateKey } = build();
    const k1 = getClientIp(req('127.0.0.1', { 'x-real-ip': '2001:db8:1:2::1' }));
    const k2 = getClientIp(req('127.0.0.1', { 'x-real-ip': '2001:db8:1:2:dead:beef:0:7' }));
    const k3 = getClientIp(req('127.0.0.1', { 'x-real-ip': '2001:db8:1:3::1' }));
    t('two addresses in the same /64 share a bucket', k1 === k2, k1);
    t('a different /64 is a different bucket', k1 !== k3);
    t('compressed and expanded forms agree', ipRateKey('2001:0db8:0001:0002:0000:0000:0000:0009') === k1);
    t('direct (unproxied) IPv6 peers are bucketed too', getClientIp(req('2001:db8:1:2::99')) === k1);
    t('IPv4 unchanged', getClientIp(req('127.0.0.1', { 'x-real-ip': '203.0.113.7' })) === '203.0.113.7');
    t('v4-mapped IPv6 collapses to the IPv4 address', getClientIp(req('::ffff:203.0.113.7')) === '203.0.113.7');
    t('garbage is not mistaken for IPv6', ipRateKey('not:an:address') === 'not:an:address');
}

console.log(`\n${pass}/${pass + fail} checks passed`);
process.exit(fail ? 1 : 0);
