/**
 * test-federation-pq-commitment.mjs — on-chain commitment to a relay's ML-DSA key.
 *
 * A relay commits SHA-256(mlDsaPubKey) through xchat_pq_v2's possession-proven pair
 * (anchor_sign_key + anchor_pq_signing_v2) under relayId = SHA-256("xchat-relay-pq-v1:" ‖
 * relayEdPub). Peers check it on first contact, so a relay's post-quantum key no longer
 * depends on trust-on-first-use.
 *
 * Offline half always runs. The live half boots a THROWAWAY relay from an isolated copy of
 * the tree (its own empty data/ — never the production one) against a local validator
 * running the dumped mainnet xchat_pq_v2 bytecode:
 *   solana program dump -u https://rpc.mainnet.x1.xyz F3ydfNgdM89BK5hDh7amVmt8AAGQSYCX1afb3EWZKGh8 prog.so
 *   solana-test-validator --reset --rpc-port 28899 --gossip-port 28001 \
 *       --dynamic-port-range 28010-28100 --bpf-program F3ydfNgdM89BK5hDh7amVmt8AAGQSYCX1afb3EWZKGh8 prog.so
 *   PQ_VALIDATOR=http://127.0.0.1:28899 node agent/test-federation-pq-commitment.mjs
 */
import { readFileSync, mkdirSync, cpSync, symlinkSync, writeFileSync, rmSync, existsSync } from 'fs';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';
import { spawn } from 'child_process';
import { tmpdir } from 'os';
import { randomBytes } from 'crypto';
import * as S from '../tools/site-pq/site-publisher-pq.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
let pass = 0, fail = 0;
const ok = (l, c) => { c ? pass++ : fail++; console.log((c ? '  ✓ ' : '  ✗ ') + l); };
const hex = (b) => Buffer.from(b).toString('hex');

// ── Offline ─────────────────────────────────────────────────────────────────────────────
console.log('[1] relay commitment IDs');
const edPub = new Uint8Array(randomBytes(32));
ok('relay ID differs from the publisher ID for the same key',
    hex(S.relayPqIdFor(edPub)) !== hex(S.publisherIdFor(edPub)));
ok('relay ID is deterministic', hex(S.relayPqIdFor(edPub)) === hex(S.relayPqIdFor(edPub)));
ok('relay ID = SHA-256("xchat-relay-pq-v1:" ‖ edPub)',
    hex(S.relayPqIdFor(edPub)) === hex(S.publisherIdFor(edPub, 'xchat-relay-pq-v1:')));
ok('publisher default unchanged', hex(S.publisherIdFor(edPub)) === hex(S.publisherIdFor(edPub, 'xchat-site-publisher-v1:')));
{
    const { deriveSignKeyPDA, derivePqSigningPDAV2 } = await import('../webapp/public/xchat-pq-chain.js');
    const web3 = await import('@solana/web3.js');
    const id = S.relayPqIdFor(edPub);
    const p = S.publisherPdas(edPub, S.RELAY_PQ_ID_DOMAIN);
    ok('PDAs match the writer (xchat-pq-chain.js)',
        p.bindPda === deriveSignKeyPDA(id, web3).toBase58() && p.pqPda === derivePqSigningPDAV2(id, web3).toBase58());
}
ok('lookup throws on RPC failure (never "nothing committed")',
    await S.lookupRelayPqCommitment(edPub, async () => { throw new Error('down'); }).then(() => false, () => true));

console.log('[2] relay enforcement order (server.js)');
const src = readFileSync(join(ROOT, 'webapp/server.js'), 'utf8');
const body = (name) => { const i = src.indexOf(`async function ${name}(`); return src.slice(i, src.indexOf('\n}\n', i)); };
const f = body('fetchRelayPqPubkey');
ok('first contact reads the chain before trusting "no key"',
    f.indexOf('lookupRelayPqCommitment') > 0 && f.indexOf('lookupRelayPqCommitment') < f.indexOf('relayPqNegative.set'));
ok('committed relay presenting no key is refused', /commitment\.found\) throw new Error\([^)]*presents none/.test(f));
ok('committed relay presenting another key is refused', /does not match its on-chain commitment/.test(f));
ok('chain check happens before the key is pinned', f.indexOf('lookupRelayPqCommitment') < f.indexOf('relayPqPins.set'));
const v = body('verifyPeerRelayPQ');
ok('existing pins are re-checked against the chain', v.includes('recheckPinnedRelayPq'));
ok('the relay anchors its own key at boot', /ensureRelayPqCommitment\(\)\.catch/.test(src));

// ── Live ────────────────────────────────────────────────────────────────────────────────
const V = process.env.PQ_VALIDATOR;
if (!V) {
    console.log('\nLIVE SKIPPED: set PQ_VALIDATOR to a local validator running xchat_pq_v2 (see header)');
    console.log(`\n${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
}
const web3 = await import('@solana/web3.js');
const { Keypair, Connection } = web3;
const conn = new Connection(V, 'confirmed');
const fund = async (pk, sol = 1) => conn.confirmTransaction(await conn.requestAirdrop(pk, sol * 1e9), 'confirmed');
const rpc = async (method, params) => {
    const r = await fetch(V, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) });
    const j = await r.json(); if (j.error) throw new Error(j.error.message); return j.result;
};

/** Isolated tree: copies of webapp/ + tools/site-pq, symlinked node_modules, empty data/. */
function makeTree(identity) {
    const dir = join(process.env.SCRATCH || tmpdir(), `relaypq-${randomBytes(4).toString('hex')}`);
    mkdirSync(join(dir, 'webapp'), { recursive: true });
    cpSync(join(ROOT, 'webapp/server.js'), join(dir, 'webapp/server.js'));
    cpSync(join(ROOT, 'webapp/public'), join(dir, 'webapp/public'), { recursive: true });
    cpSync(join(ROOT, 'tools/site-pq'), join(dir, 'tools/site-pq'), { recursive: true });
    cpSync(join(ROOT, 'package.json'), join(dir, 'package.json'));
    symlinkSync(join(ROOT, 'node_modules'), join(dir, 'node_modules'));
    mkdirSync(join(dir, 'data'));
    if (identity) writeFileSync(join(dir, 'data/relay-identity.json'), JSON.stringify(identity), { mode: 0o600 });
    return dir;
}
function bootRelay(dir, port, payer) {
    return new Promise((resolve, reject) => {
        let log = '';
        const p = spawn(process.execPath, [join(dir, 'webapp/server.js')], {
            cwd: dir, stdio: ['ignore', 'pipe', 'pipe'],
            env: { ...process.env, PORT: String(port), HTTPS_PORT: String(port + 1),
                TLS_CERT: join(dir, 'nocert.pem'), TLS_KEY: join(dir, 'nokey.pem'),
                RPC_UPSTREAM: V, X1_MAINNET_RPC: V, RELAY_DOMAIN: `relaypq-test-${port}.invalid`,
                REQUIRE_ONCHAIN_REGISTRATION: 'false', KNOWN_RELAYS: '', BOOTSTRAP_RELAYS: '',
                IPFS_API_URL: '', FAUCET_PAYER_KEYPAIR: '', RELAY_PQ_ANCHOR_PAYER: payer ? JSON.stringify(Array.from(payer.secretKey)) : '' },
        });
        const t = setTimeout(() => { p.kill(); reject(new Error('relay did not settle in 60s:\n' + log)); }, 60000);
        const on = (d) => {
            log += d;
            if (/PQ key commitment|ML-DSA relay key (commitment verified|committed on chain|not committed)|commitment ID was bound|DIFFERENT ML-DSA key/.test(log)) {
                clearTimeout(t); resolve({ p, log: () => log });
            }
        };
        p.stdout.on('data', on); p.stderr.on('data', on);
        p.on('exit', (c) => { clearTimeout(t); reject(new Error(`relay exited ${c}:\n${log}`)); });
    });
}
const info = async (port) => (await fetch(`http://127.0.0.1:${port}/api/relay/info`)).json();
const stop = (r) => { r.p.removeAllListeners('exit'); r.p.kill('SIGTERM'); };

console.log('[3] a relay commits its own ML-DSA key at boot');
const payer = Keypair.generate(); await fund(payer.publicKey);
const dirA = makeTree(null);
let A = await bootRelay(dirA, 28610, payer);
let idA = JSON.parse(readFileSync(join(dirA, 'data/relay-identity.json'), 'utf8'));
let edA = new Uint8Array(Buffer.from(idA.publicKey, 'base64'));
let infoA = await info(28610);
let cA = await S.lookupRelayPqCommitment(edA, rpc);
const myHashA = (await import('@noble/hashes/sha256')).sha256(Buffer.from(infoA.mlDsaPubKey, 'base64'));
ok('commitment is on chain and matches the relay\'s published ML-DSA key', cA.found && hex(cA.keyHash) === hex(myHashA));
ok('/api/relay/info reports it as anchored', infoA.mlDsaOnChain === 'anchored');
ok('log confirms verification', /commitment verified on chain/.test(A.log()));
stop(A);

console.log('[4] restart is a no-op (write-once, nothing re-sent)');
const balBefore = await conn.getBalance(payer.publicKey);
A = await bootRelay(dirA, 28620, payer);
ok('restart reads the existing commitment', /committed on chain \(/.test(A.log()) && !/Committed relay ML-DSA key:/.test(A.log()));
ok('restart spends nothing', (await conn.getBalance(payer.publicKey)) === balBefore);
stop(A);

console.log('[5] a relay whose seed changed is told the chain disagrees');
idA.mlDsaSeed = randomBytes(32).toString('base64');
writeFileSync(join(dirA, 'data/relay-identity.json'), JSON.stringify(idA), { mode: 0o600 });
A = await bootRelay(dirA, 28630, payer);
ok('mismatch reported loudly', /SECURITY: the chain commits a DIFFERENT ML-DSA key/.test(A.log()));
ok('/api/relay/info reports mismatch', (await info(28630)).mlDsaOnChain === 'mismatch');
stop(A);

console.log('[6] a squatter cannot plant a key for a relay');
// Squatter binds the relay ID to THEIR key before the relay ever anchors.
const { anchorSignKey, anchorPqSigningKeyV2 } = await import('../webapp/public/xchat-pq-chain.js');
const relaySeed = randomBytes(32);
const { ed25519 } = await import('@noble/curves/ed25519');
const edB = ed25519.getPublicKey(relaySeed);
const squatSeed = randomBytes(32), squatPayer = Keypair.generate(); await fund(squatPayer.publicKey);
const idB = S.relayPqIdFor(edB);
await anchorSignKey({ rpcUrl: V, keypair: squatPayer, contactId: idB, signPrivKey: squatSeed, web3 });
await anchorPqSigningKeyV2({ rpcUrl: V, keypair: squatPayer, contactId: idB, mlDsaKeyHash: new Uint8Array(32).fill(7), signPrivKey: squatSeed, web3 });
const cB = await S.lookupRelayPqCommitment(edB, rpc);
ok('verifiers ignore the squatted binding (no commitment is believed)', !cB.found && cB.squatted === true);
const dirB = makeTree({ privateKey: Buffer.from(relaySeed).toString('base64'), publicKey: Buffer.from(edB).toString('base64'), domain: 'x' });
const Bp = await bootRelay(dirB, 28640, payer);
ok('the relay reports the squat instead of anchoring', /commitment ID was bound on chain to another key/.test(Bp.log()));
ok('/api/relay/info reports squatted', (await info(28640)).mlDsaOnChain === 'squatted');
stop(Bp);

console.log('[7] unfunded payer: relay still runs, names the address to fund');
const dirC = makeTree(null);
const Cp = await bootRelay(dirC, 28650, null);
ok('runs without a funded payer and says so', (await info(28650)).mlDsaOnChain === 'unfunded');
ok('logs the address to fund', /Send ~0\.004 XNT to [1-9A-HJ-NP-Za-km-z]{32,44}/.test(Cp.log()));
ok('never falls back to the faucet payer', !/keypair: faucetPayerKeypair/.test(src.slice(src.indexOf('async function ensureRelayPqCommitment'))));
stop(Cp);

for (const d of [dirA, dirB, dirC]) if (existsSync(d)) rmSync(d, { recursive: true, force: true });
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
