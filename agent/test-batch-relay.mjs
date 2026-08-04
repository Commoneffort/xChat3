/**
 * test-batch-relay.mjs — POST /api/relay/batch: correctness, parity with the single
 * endpoint, and the anti-amplification limits.
 *
 * A batch endpoint is an amplification primitive by nature — one request, N deliveries —
 * so most of this file is about proving the limits hold: the per-request cap, duplicate
 * rejection, per-envelope rate-limit charging (so batching buys round-trips, never budget),
 * and that batch validation is never weaker than the single-envelope path.
 *
 * NEEDS A LIVE RELAY (it exercises real routing/queueing):
 *   BASE=http://127.0.0.1:4941 node agent/test-batch-relay.mjs
 * Run it against a THROWAWAY relay with a low API_RATE_LIMIT_PER_MIN — section [5]
 * deliberately exhausts the rate-limit budget for its client IP.
 */
const BASE = process.env.BASE || 'http://127.0.0.1:4941';
let pass = 0, fail = 0;
const t = (n, c, extra = '') => { c ? (pass++, console.log('  ✓', n, extra)) : (fail++, console.log('  ✗', n, extra)); };

const cid = (seed) => {
    // Valid base58, 43 chars, deterministic per seed.
    const A = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
    let s = '';
    for (let i = 0; i < 43; i++) s += A[(seed * 31 + i * 7) % A.length];
    return s;
};
const env = (to, extra = {}) => ({
    to, type: 'pq_message', id: 'm' + Math.random().toString(36).slice(2),
    from: cid(999), kemCt: 'AA', blob: 'BB', matchTag: 'CC', timestamp: Date.now(), ...extra,
});
const post = async (path, body) => {
    const r = await fetch(`${BASE}${path}`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
    });
    return { status: r.status, body: await r.json().catch(() => null) };
};

console.log('\n[1] Basic batch delivery');
{
    const r = await post('/api/relay/batch', { envelopes: [env(cid(1)), env(cid(2)), env(cid(3))] });
    t('accepts a batch', r.status === 200, `(${r.status})`);
    t('reports a per-envelope result for each', r.body?.results?.length === 3);
    t('offline recipients are queued, not falsely reported delivered',
        r.body.results.every((x) => x.delivered === false && x.queued === true));
    t('summary counts match', r.body.count === 3 && r.body.queued === 3 && r.body.failed === 0);
}

console.log('\n[2] Parity with the single endpoint (same code path)');
{
    const one = await post('/api/relay', env(cid(10)));
    const bat = await post('/api/relay/batch', { envelopes: [env(cid(11))] });
    t('single endpoint still works', one.status === 200 && one.body.queued === true);
    t('batch of one behaves identically',
        bat.body.results[0].queued === one.body.queued && bat.body.results[0].delivered === one.body.delivered);
}

console.log('\n[3] Amplification limits — the security core');
{
    const many = Array.from({ length: 65 }, (_, i) => env(cid(100 + i)));
    const r = await post('/api/relay/batch', { envelopes: many });
    t('rejects a batch over the 64-envelope cap', r.status === 400, `(${r.status})`);

    const dup = [env(cid(200)), env(cid(200))];
    const rd = await post('/api/relay/batch', { envelopes: dup });
    t('rejects duplicate recipients (work inflation)', rd.status === 400 && /[Dd]uplicate/.test(rd.body.error));

    t('rejects an empty batch', (await post('/api/relay/batch', { envelopes: [] })).status === 400);
    t('rejects a non-array', (await post('/api/relay/batch', { envelopes: 'nope' })).status === 400);
    t('rejects a missing body field', (await post('/api/relay/batch', {})).status === 400);
    t('rejects non-object envelopes', (await post('/api/relay/batch', { envelopes: ['x'] })).status === 400);
    t('rejects an array-as-envelope', (await post('/api/relay/batch', { envelopes: [[]] })).status === 400);
}

console.log('\n[4] Validation is NOT weaker than the single endpoint');
{
    const bad = [
        ['missing to', {}],
        ['non-string to', { to: 12345 }],
        ['bad base58 to', { to: '!!!!not-base58!!!!' }],
        ['too-short to', { to: 'abc' }],
        ['path-ish to', { to: '../../etc/passwd' }],
    ];
    for (const [label, e] of bad) {
        const single = await post('/api/relay', { ...env(cid(1)), ...e, to: e.to });
        const batch = await post('/api/relay/batch', { envelopes: [{ ...env(cid(1)), ...e, to: e.to }] });
        t(`${label}: single rejects`, single.status === 400, `(${single.status})`);
        t(`${label}: batch rejects too`, batch.status === 400, `(${batch.status})`);
    }
    // One bad envelope must not smuggle itself through alongside good ones.
    const mixed = await post('/api/relay/batch', { envelopes: [env(cid(300)), { ...env(cid(301)), to: 'BAD!!' }] });
    t('a batch containing one invalid recipient is rejected whole', mixed.status === 400);
}

console.log('\n[5] Rate limiting charges PER ENVELOPE, not per request');
{
    // Fresh relay window is 100/min for this test instance. Two 40-envelope batches = 80
    // units; a third should exceed the budget. If batching charged 1 unit each, three
    // batches would cost 3 and sail through — that is the bypass this proves is closed.
    const mk = (base) => Array.from({ length: 40 }, (_, i) => env(cid(base + i)));
    // Drain deliberately from a clean-ish state: the earlier tests used ~25 units.
    const a = await post('/api/relay/batch', { envelopes: mk(1000) });
    const b = await post('/api/relay/batch', { envelopes: mk(2000) });
    const c = await post('/api/relay/batch', { envelopes: mk(3000) });
    const statuses = [a.status, b.status, c.status];
    t('a later batch is rate-limited once the envelope budget is spent',
        statuses.includes(429), `(statuses: ${statuses.join(',')})`);
    t('the 429 is the batch endpoint refusing, not a crash',
        [a, b, c].filter((x) => x.status === 429).every((x) => /[Rr]ate limit/.test(x.body?.error || '')));
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
