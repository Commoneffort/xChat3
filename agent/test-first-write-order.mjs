// A new contactId must reach the chain before any relay, and the one-time first-come writes
// (identity anchor, signing-key binding, PQ commitment) must not go through the relay's
// /api/rpc proxy — a hostile relay could otherwise land its own record first.
import fs from 'node:fs';
let pass = 0, fail = 0;
const ok = (c, m) => { if (c) { pass++; console.log('  ✓', m); } else { fail++; console.log('  ✗', m); } };
const body = (src, sig) => {
    const i = src.indexOf(sig); if (i < 0) return '';
    let d = 0, j = src.indexOf('{\n', i);
    for (let k = j; k < src.length; k++) { if (src[k] === '{') d++; else if (src[k] === '}' && --d === 0) return src.slice(i, k + 1); }
    return '';
};
const x = fs.readFileSync(new URL('../webapp/public/xchat.js', import.meta.url), 'utf8');
const reg = body(x, 'async function xchatRegisterKey(');
ok(reg.indexOf('xchatAnchorIdentity(') > 0 && reg.indexOf('xchatAnchorIdentity(') < reg.indexOf('relayAnnounceIdentity('), 'xchatRegisterKey anchors before announcing');
const cu = body(x, 'async function catchUpPqAnchor(');
ok(cu.indexOf('xchatAnchorIdentity(') < cu.indexOf('relayAnnounceIdentity('), 'login catch-up anchors before announcing');
for (const fn of ['window.finishSoftWalletConnect = async function', 'window.connectWallet = async function']) {
    const b = body(x, fn);
    ok(b.indexOf('xchatRegisterKey(') > 0 && (b.indexOf('relayAnnounceIdentity(') < 0 || b.indexOf('relayAnnounceIdentity(') > b.indexOf('xchatRegisterKey(')), `${fn.split(' ')[0]} has no announce before registration`);
}
ok(/const FIRST_WRITE_RPC = X1_MAINNET_RPC_DIRECT/.test(x), 'web: FIRST_WRITE_RPC is the public RPC');
const anc = body(x, 'async function xchatAnchorIdentity(');
ok(/anchorIdentityWithKeypair\(\{\s*rpcUrl:\s*FIRST_WRITE_RPC/.test(anc), 'web: identity anchor uses FIRST_WRITE_RPC');
const pq = body(x, 'async function anchorPqCommitment(');
ok((pq.match(/rpcUrl: FIRST_WRITE_RPC/g) || []).length === 2, 'web: binding + PQ anchor use FIRST_WRITE_RPC');
ok(/warnIdentityAnchorMismatch/.test(anc) && /warnIdentityAnchorMismatch/.test(body(x, 'async function checkMyIdentityAnchored(')), 'web: a foreign anchor is reported, not "keys rotated"');
const ba = fs.readFileSync(new URL('../webapp/public/xchat-browser-agent.js', import.meta.url), 'utf8');
const r = body(ba, '    async register(');
ok((r.match(/rpcUrl: FIRST_WRITE_RPC, keypair: feePayer/g) || []).length === 3, 'browser agent: three first writes bypass the relay');
ok(r.indexOf('anchorIdentityWithKeypair(') > 0 && r.indexOf('anchorIdentityWithKeypair(') < r.indexOf('/api/identity`'), 'browser agent anchors before announcing');
const { makeFirstWriteRpc, PUBLIC_X1_RPC } = await import('./agent-anchor.js');
const seen = [];
const http = await import('./agent-http.js');
ok(PUBLIC_X1_RPC === 'https://rpc.mainnet.x1.xyz', 'node: public RPC constant');
const aa = fs.readFileSync(new URL('./agent-anchor.js', import.meta.url), 'utf8');
for (const fn of ['export async function anchorAgentIdentity(', 'export async function anchorAgentPqSigningKeyV2(']) {
    ok(/const rpc = makeFirstWriteRpc\(/.test(body(aa, fn)), `node: ${fn.split('(')[0].split(' ').pop()} uses makeFirstWriteRpc`);
}
ok(/rpcUrl: PUBLIC_X1_RPC/.test(body(aa, 'export function makeFirstWriteRpc(')) && /local \? makeRpc\(\{ apiBase, insecure \}\)/.test(aa), 'node: remote relay → public RPC, local relay → proxy');
console.log(`\n${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
