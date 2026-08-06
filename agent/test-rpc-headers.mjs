/**
 * test-rpc-headers.mjs — chain calls must not depend on another relay's CORS config.
 *
 * web3.js attaches `solana-client` to every RPC request, merging it LAST so the
 * `httpHeaders` option cannot remove it — only a custom `fetch` can. The header carries
 * nothing we need, but it turns every chain call into a CORS-preflighted request that any
 * relay whose proxy does not explicitly allow that header will reject.
 *
 * That was a live outage, not a hypothesis: a relay fronted by an nginx block injecting
 * `Access-Control-Allow-Headers: Content-Type` overrides the backend's list, so a client
 * loaded from origin A talking to relay B had EVERY /api/rpc call blocked at preflight.
 * The symptom was not a CORS error the user could act on — on-chain identity anchoring
 * silently failed, the account was never anchored, and every peer then refused its messages
 * because the keys could not be verified against the chain. A new account looked connected
 * while being unable to talk to anyone.
 *
 * Lifts the real helpers out of xchat.js and exercises them against the real web3.js.
 */
import { readFileSync } from 'fs';
import * as web3 from '@solana/web3.js';

const src = readFileSync(new URL('../webapp/public/xchat.js', import.meta.url), 'utf8');
let pass = 0, fail = 0;
const t = (n, c, e = '') => { c ? (pass++, console.log('  ✓', n, e)) : (fail++, console.log('  ✗', n, e)); };

function cut(name) {
    const i = src.indexOf(`function ${name}(`);
    if (i === -1) throw new Error(`not found: ${name}`);
    const j = src.indexOf('{', i);
    let d = 0;
    for (let k = j; k < src.length; k++) {
        if (src[k] === '{') d++; else if (src[k] === '}' && --d === 0) return src.slice(i, k + 1);
    }
    throw new Error('unbalanced');
}

let seen = null;
const fakeFetch = (u, init) => { seen = init; return Promise.resolve({ ok: true, json: () => ({}) }); };
const { _rpcFetchNoClientHeader, _patchWeb3Connection } = new Function('fetch',
    `return (function(){${cut('_rpcFetchNoClientHeader')}\n${cut('_patchWeb3Connection')}
     return {_rpcFetchNoClientHeader,_patchWeb3Connection};})()`)(fakeFetch);

console.log('\n[1] stripped for every header shape web3.js may pass');
_rpcFetchNoClientHeader('u', { headers: { 'Content-Type': 'application/json', 'solana-client': 'js/x' } });
t('plain object', !Object.keys(seen.headers).some((k) => k.toLowerCase() === 'solana-client'));
t('  …and Content-Type is preserved', !!seen.headers['Content-Type']);
_rpcFetchNoClientHeader('u', { headers: [['content-type', 'application/json'], ['solana-client', 'js/x']] });
t('array of pairs', !seen.headers.some(([k]) => k.toLowerCase() === 'solana-client'));
const H = new Headers(); H.set('content-type', 'application/json'); H.set('solana-client', 'js/x');
_rpcFetchNoClientHeader('u', { headers: H });
t('Headers instance', !seen.headers.get('solana-client'));
_rpcFetchNoClientHeader('u', {});
_rpcFetchNoClientHeader('u');
t('missing headers / missing init does not throw', true);

console.log('\n[2] the patched Connection applies it, against the real web3.js');
const w3 = _patchWeb3Connection({ ...web3, Connection: web3.Connection });
t('module marked patched', w3.__xchatFetchPatched === true);
t('string commitment still works',
  new w3.Connection('https://example.invalid', 'confirmed').commitment === 'confirmed');
t('config object still works',
  new w3.Connection('https://example.invalid', { commitment: 'finalized' }).commitment === 'finalized');
t('instances are still real Connections',
  new w3.Connection('https://example.invalid', 'confirmed') instanceof web3.Connection);
t('patching twice is a no-op', _patchWeb3Connection(w3).__xchatFetchPatched === true);

console.log('\n[3] wired into the loader, so every call site benefits');
t('getWeb3 patches the cached module', /if \(window\.solanaWeb3\) return _patchWeb3Connection\(window\.solanaWeb3\)/.test(src));
t('  …and the polled resolve path too', /resolve\(_patchWeb3Connection\(window\.solanaWeb3\)\)/.test(src));

console.log(`\n${pass}/${pass + fail} checks passed`);
process.exit(fail ? 1 : 0);
