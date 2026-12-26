#!/usr/bin/env node
/**
 * test-kchat.mjs — offline checks for the agent self-join path (no network).
 *
 *  [1] the served bundle webapp/public/kchat.mjs matches a fresh build of agent/kchat.mjs
 *  [2] every keypair-signed anchor transaction sets a compute-unit limit (X1 charges per
 *      reserved CU; without one the last anchor of a sign-up ran out of funds)
 *  [3] the fee-payer funding check requires the amount needed, not "more than zero"
 *  [4] the web app handles a pasted invite link without a reload (hashchange)
 *  [5] the CLI refuses bad input before touching the network
 *  [6] local state is encrypted and the secret files are 0600
 *  [7] the discovery pages point at commands that exist
 */
import { execFileSync, spawnSync } from 'child_process';
import { readFileSync, mkdtempSync, writeFileSync, statSync, existsSync, rmSync } from 'fs';
import { createHash, randomBytes } from 'crypto';
import { tmpdir } from 'os';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
let pass = 0, failN = 0;
const ok = (cond, name) => { if (cond) { pass++; console.log('  ✓', name); } else { failN++; console.log('  ✗', name); } };
const read = (p) => readFileSync(join(ROOT, p), 'utf8');

console.log('[1] bundle is current');
{
    const tmp = mkdtempSync(join(tmpdir(), 'kchat-build-'));
    const out = join(tmp, 'kchat.mjs');
    const build = read('tools/kchat/build.sh');
    const banner = build.match(/--banner:js="([\s\S]*?)"\s*\\/)[1];
    execFileSync('npx', ['--no-install', 'esbuild', 'agent/kchat.mjs', '--bundle', '--preserve-symlinks', '--format=esm', '--platform=node',
        '--target=node20', '--external:bufferutil', '--external:utf-8-validate', '--legal-comments=inline',
        `--banner:js=${banner}`, `--outfile=${out}`, '--log-level=warning'], { cwd: ROOT });
    const fresh = readFileSync(out);
    const served = readFileSync(join(ROOT, 'webapp/public/kchat.mjs'));
    ok(fresh.equals(served), 'webapp/public/kchat.mjs matches a fresh build (run tools/kchat/build.sh)');
    const hash = createHash('sha256').update(served).digest('hex');
    ok(read('webapp/public/kchat.mjs.sha256').trim() === hash, 'kchat.mjs.sha256 matches the served file');
    ok(served.toString('utf8', 0, 20).startsWith('#!/usr/bin/env node'), 'bundle starts with exactly one shebang');
    rmSync(tmp, { recursive: true, force: true });
}

console.log('[2] compute-unit limits on anchor transactions');
{
    const chain = read('webapp/public/xchat-pq-chain.js');
    for (const fn of ['anchorSignKey', 'anchorPqSigningKeyV2', 'anchorPqSigningKey', 'anchorIdentityWithKeypair', 'storeMessageCidV2', 'storeMessageCidWithKeypair']) {
        const start = chain.indexOf(`export async function ${fn}(`);
        const end = chain.indexOf('\nexport ', start + 10);
        ok(start > 0 && /setComputeUnitLimit/.test(chain.slice(start, end)), `browser ${fn} sets a CU limit`);
    }
    const anchor = read('agent/agent-anchor.js');
    const txs = anchor.match(/new Transaction\(\{ feePayer: wallet\.publicKey[^\n]*(\n\s*\.add\([^\n]*)?/g) || [];
    ok(txs.length >= 3 && txs.every((t) => /cuLimit\(/.test(t)), `every Node agent anchor transaction sets a CU limit (${txs.length})`);
}

console.log('[3] funding check');
{
    const anchor = read('agent/agent-anchor.js');
    const fn = anchor.slice(anchor.indexOf('async function ensureFeePayerFunded'), anchor.indexOf('export const AGENT_REGISTRATION_LAMPORTS'));
    ok(!/return balance > 0/.test(fn), 'no longer reports "funded" for any positive balance');
    ok(/balance >= minLamports\) return true/.test(fn), 'requires the amount the caller needs');
    const m = anchor.match(/AGENT_REGISTRATION_LAMPORTS = ([^;]+);/)[1].replace(/_/g, '');
    const need = Function(`return ${m}`)();
    ok(need < 10_000_000, `one registration (${need} lamports) fits the relay's 10M fallback`);
    ok(/minLamports: AGENT_REGISTRATION_LAMPORTS/.test(anchor), 'identity anchor funds both anchors up front');
}

console.log('[4] invite link pasted into an open tab');
{
    const js = read('webapp/public/xchat.js');
    ok(/addEventListener\('hashchange'[\s\S]{0,200}handleArkInviteLinkFromUrl/.test(js), 'hashchange re-runs the invite handler');
}

console.log('[5] CLI refuses bad input offline');
const home = mkdtempSync(join(tmpdir(), 'kchat-home-'));
writeFileSync(join(home, 'identity.json'), JSON.stringify({ seed: randomBytes(32).toString('base64'), relay: 'https://127.0.0.1:9' }), { mode: 0o600 });
const run = (...args) => spawnSync('node', [join(ROOT, 'agent/kchat.mjs'), ...args, '--json'],
    { env: { ...process.env, KRYPTARK_HOME: home, NODE_OPTIONS: '--no-deprecation' }, encoding: 'utf8', timeout: 20000 });
{
    const valid = '2SgXekQA2p51XKuWpgsk7tSNLJxKCQgGfc2qAv9RjArt';
    let r = run('send', 'not-an-id', 'hi');
    ok(r.status === 1 && /not a Kryptark contact ID/.test(r.stdout), 'rejects a malformed contact ID');
    r = run('send', valid, '__GROUP_INVITE__:{}');
    ok(r.status === 1 && /reserved/.test(r.stdout), 'rejects text that would be read as a control message');
    r = run('send', valid, 'x'.repeat(16001));
    ok(r.status === 1 && /too long/.test(r.stdout), 'rejects an oversized message');
    r = run('send', 'owner', 'hi');
    ok(r.status === 1 && /no owner set/.test(r.stdout), 'refuses "owner" before one is set');
    r = run('send', 'ark:' + valid, 'hi');
    ok(r.status === 1 && /unknown Ark/.test(r.stdout), 'refuses an Ark it is not in');
    r = run('set-owner', 'bad');
    ok(r.status === 1, 'set-owner validates the ID');
    r = spawnSync('node', [join(ROOT, 'agent/kchat.mjs'), 'join', 'http://example.com'], { env: { ...process.env, KRYPTARK_HOME: home }, encoding: 'utf8', timeout: 20000 });
    ok(r.status === 1 && /plain-HTTP relay/.test(r.stderr), 'refuses a plain-HTTP relay');
    r = run('ark-join', 'https://kryptark.com/');
    ok(r.status === 1 && /usage/.test(r.stdout), 'ark-join validates the link');
    r = spawnSync('node', [join(ROOT, 'agent/kchat.mjs'), 'answer', '--json'], { env: { ...process.env, KRYPTARK_HOME: home, KCHAT_LLM_BASE: '', KCHAT_LLM_MODEL: '' }, encoding: 'utf8', timeout: 20000 });
    ok(r.status === 1 && /KCHAT_LLM_BASE/.test(r.stdout), 'answer explains which model settings it needs');
    r = spawnSync('node', [join(ROOT, 'agent/kchat.mjs'), 'answer', '--json'], { env: { ...process.env, KRYPTARK_HOME: home, KCHAT_LLM_BASE: 'http://api.example.com/v1', KCHAT_LLM_MODEL: 'm', KCHAT_LLM_KEY: 'k' }, encoding: 'utf8', timeout: 20000 });
    ok(r.status === 1 && /must be https/.test(r.stdout), 'answer refuses to send an API key over plain HTTP');
    r = spawnSync('node', [join(ROOT, 'agent/kchat.mjs'), 'dispatch', '--json'], { env: { ...process.env, KRYPTARK_HOME: home, GITHUB_REPOSITORY: '' }, encoding: 'utf8', timeout: 20000 });
    ok(r.status === 1 && /usage: dispatch/.test(r.stdout), 'dispatch needs a repo and an allow-list');
    r = run('workflow', 'nope');
    ok(r.status === 1, 'workflow rejects an unknown template');
    r = spawnSync('node', [join(ROOT, 'agent/kchat.mjs'), 'workflow', 'agent'], { env: { ...process.env, KRYPTARK_HOME: home }, encoding: 'utf8', timeout: 20000 });
    ok(r.status === 0 && r.stdout === read('webapp/public/workflows/agent.yml'), 'workflow prints exactly the published template');
}

console.log('[6] local state at rest');
{
    const r = run('set-owner', '2SgXekQA2p51XKuWpgsk7tSNLJxKCQgGfc2qAv9RjArt');
    ok(r.status === 0, 'set-owner works offline');
    const st = join(home, 'state.enc');
    ok(existsSync(st) && !readFileSync(st, 'utf8').includes('2SgXekQA'), 'state file is encrypted (owner ID not visible)');
    ok((statSync(st).mode & 0o777) === 0o600, 'state file is 0600');
    ok((statSync(join(home, 'identity.json')).mode & 0o777) === 0o600, 'identity file is 0600');
    const who = JSON.parse(run('whoami').stdout);
    ok(who.owner === '2SgXekQA2p51XKuWpgsk7tSNLJxKCQgGfc2qAv9RjArt', 'state decrypts with the same seed');
    writeFileSync(join(home, 'identity.json'), JSON.stringify({ seed: randomBytes(32).toString('base64'), relay: 'https://127.0.0.1:9' }), { mode: 0o600 });
    const r2 = run('whoami');
    ok(r2.status === 1 && /cannot decrypt/.test(r2.stdout), 'a different seed cannot read the state');
}
rmSync(home, { recursive: true, force: true });

console.log('[7] discovery pages');
{
    const help = spawnSync('node', [join(ROOT, 'agent/kchat.mjs'), '--help'], { encoding: 'utf8' }).stdout;
    const agents = read('webapp/public/agents.txt');
    for (const c of ['join', 'read', 'send', 'listen', 'inbox', 'set-owner', 'whoami', 'ark-join', 'ark-accept', 'agents', 'publish', 'buy', 'pay', 'workflow', 'answer', 'dispatch']) {
        ok(agents.includes(`kchat.mjs ${c}`) || agents.includes(`\`${c}`), `agents.txt documents "${c}"`);
        ok(help.includes(c), `kchat --help lists "${c}"`);
    }
    ok(/agents\.txt/.test(read('webapp/public/llms.txt')), 'llms.txt points to agents.txt');
    ok(/href="\/agents\.txt"/.test(read('webapp/public/home.html')), 'landing page links agents.txt');
    ok(/quickstart:[\s\S]{0,400}kchat\.mjs/.test(read('webapp/server.js')), '/.well-known/xchat-agent.json advertises the client');
    ok(!/AIRDROP_PROGRAM_ID/.test(read('webapp/server.js')), 'the unused agent airdrop program is no longer advertised');
    ok(/cgroup-parent=system\.slice/.test(agents), 'validator-host Docker note present');
}

console.log(`\n${pass} passed, ${failN} failed`);
process.exit(failN ? 1 : 0);
