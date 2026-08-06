/**
 * test-fee-payer-funding.mjs — two rules about who pays for what, and how failures are
 * reported.
 *
 * 1. A BALANCE WE COULD NOT READ IS NOT A BALANCE OF ZERO. ensureFeePayerFunded used to
 *    swallow the getBalance error and leave the balance at 0, so an unreachable RPC was
 *    indistinguishable from an empty account. The caller then reported "fee payer
 *    unfunded" and showed the user an address to send funds to — for an account that was
 *    already funded. Sending more money could never have fixed it, because funding was
 *    never the problem.
 *
 * 2. THE FAUCET IS FOR BRINGING AN IDENTITY INTO EXISTENCE, NOTHING ELSE. Archive and
 *    agent-memory anchoring are recurring costs. Letting them draw on a shared,
 *    rate-limited pool means one busy account can exhaust the very thing every new user's
 *    first login depends on.
 *
 * Lifts the real source. No network.
 */
import { readFileSync } from 'fs';

let pass = 0, fail = 0;
const t = (n, c, e = '') => { c ? (pass++, console.log('  ✓', n, e)) : (fail++, console.log('  ✗', n, e)); };

const chain = readFileSync(new URL('../webapp/public/xchat-pq-chain.js', import.meta.url), 'utf8');
const app   = readFileSync(new URL('../webapp/public/xchat.js', import.meta.url), 'utf8');
const bagent = readFileSync(new URL('../webapp/public/xchat-browser-agent.js', import.meta.url), 'utf8');
const nagent = readFileSync(new URL('./agent-anchor.js', import.meta.url), 'utf8');

// Find the BODY brace, not the first '{' after the name — a destructured parameter with
// a default ({ web3, allowFaucet = false }) puts a brace inside the parameter list, and
// counting from there terminates the slice mid-signature.
function cut(src, name) {
    let i = src.indexOf(`function ${name}(`);
    if (i === -1) throw new Error(`not found: ${name}`);
    // Keep the `async` keyword — slicing from `function` alone drops it, and the body's
    // own `await`s then fail to parse.
    if (src.slice(Math.max(0, i - 6), i) === 'async ') i -= 6;
    const open = src.indexOf('(', i);
    let d = 0, j = -1;
    for (let k = open; k < src.length; k++) {
        if (src[k] === '(') d++;
        else if (src[k] === ')' && --d === 0) { j = src.indexOf('{', k); break; }
    }
    d = 0;
    for (let k = j; k < src.length; k++) {
        if (src[k] === '{') d++; else if (src[k] === '}' && --d === 0) return src.slice(i, k + 1);
    }
    throw new Error('unbalanced');
}

console.log('\n[1] an unreachable chain is reported as such, not as "unfunded"');
{
    const body = cut(chain, 'ensureFeePayerFunded');
    // The lifted body is `async function`, so wrap rather than inline it.
    const AsyncFn = Object.getPrototypeOf(async function () {}).constructor;
    const fn = new AsyncFn('web3', 'feePayerKeypair', 'opts', 'fetch', 'b64encode', 'buildUserFaucetTx',
        `${body}\nreturn ensureFeePayerFunded(feePayerKeypair, opts);`);
    const kp = { publicKey: { toBase58: () => 'FeePayer111' } };

    const throwingWeb3 = { Connection: function () { return { getBalance: async () => { throw new Error('Failed to fetch'); } }; } };
    const stub = () => { throw new Error('should not be reached'); };
    const r = await fn(throwingWeb3, kp, { rpcUrl: 'x', apiBase: 'y', web3: throwingWeb3 }, stub, stub, stub);
    t('funded:false when the balance cannot be read', r.funded === false);
    t('  …flagged as balanceUnknown, not as an empty account', r.balanceUnknown === true);
    t('  …balance is null rather than a misleading 0', r.balance === null);
    t('  …and the reason names the real cause', /could not reach the blockchain/i.test(r.error || ''));

    const richWeb3 = { Connection: function () { return { getBalance: async () => 9_000_000 }; } };
    const ok = await fn(richWeb3, kp, { rpcUrl: 'x', apiBase: 'y', web3: richWeb3 }, stub, stub, stub);
    t('a genuinely funded payer is still funded:true', ok.funded === true && ok.balance === 9_000_000);

    const poorWeb3 = { Connection: function () { return { getBalance: async () => 10 }; } };
    const poor = await fn(poorWeb3, kp, { rpcUrl: 'x', apiBase: 'y', web3: poorWeb3 }, stub, stub, stub);
    t('a genuinely empty payer asks for a top-up', poor.funded === false && poor.needsTopUp === true);
    t('  …and is NOT flagged balanceUnknown', !poor.balanceUnknown);
}

console.log('\n[2] the faucet is opt-in, and only identity creation opts in');
{
    t('ensureFeePayerFunded defaults allowFaucet to false', /allowFaucet = false/.test(chain));
    t('  …and returns early without claiming when it is false',
      /if \(!allowFaucet\) \{[\s\S]{0,320}needsTopUp: true/.test(chain));

    // Identity anchoring (and the PQ catch-up, which is part of establishing the identity).
    const idSites = (app.match(/ensureFeePayerFunded\([^)]*allowFaucet: true/g) || []).length;
    t('both identity paths in xchat.js opt in', idSites === 2, `found ${idSites}`);

    // The archive path must NOT.
    // Anchor on the METHOD, not the first textual mention — 'anchorArchiveCid' also
    // appears in comments thousands of lines earlier, and slicing from there silently
    // examines the wrong region and reports a pass (or fail) that means nothing.
    const archStart = app.indexOf('async anchorArchiveCid(');
    if (archStart === -1) throw new Error('anchorArchiveCid method not found');
    const archiveBlock = app.slice(archStart, archStart + 6000);
    t('the archive path does NOT opt in', !/ensureFeePayerFunded\([^)]*allowFaucet: true/.test(archiveBlock));
    t('  …and treats an unreadable balance separately from an empty one',
      /funded\.balanceUnknown/.test(archiveBlock));

    // Browser agent: memory anchoring no, identity yes.
    const memBlock = bagent.slice(bagent.indexOf('_anchorFeePayer()'), bagent.indexOf('_anchorFeePayer()') + 1500);
    t('browser-agent memory anchoring does NOT opt in',
      !/ensureFeePayerFunded\([^)]*allowFaucet: true/.test(memBlock));
    t('browser-agent identity anchoring DOES opt in',
      (bagent.match(/ensureFeePayerFunded\([^)]*allowFaucet: true/g) || []).length === 2);

    // Node agent.
    t('node agent gates the faucet behind allowFaucet', /if \(!allowFaucet\) return false;/.test(nagent));
    t('  …memory anchoring does not opt in',
      /No allowFaucet: memory anchoring is recurring/.test(nagent));
    t('  …identity anchoring does', (nagent.match(/allowFaucet: true/g) || []).length === 2);
    t('  …and an unreadable balance throws rather than reading as zero',
      /could not reach the chain to check the fee payer balance/.test(nagent));
}

console.log(`\n${pass}/${pass + fail} checks passed`);
process.exit(fail ? 1 : 0);
