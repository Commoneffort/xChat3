/**
 * test-archive-anchor-default.mjs — on-chain archive backup must be OFF unless chosen.
 *
 * An archive anchor publishes the conversation PARTNER's contactId in plain instruction
 * data. With a disposable, unlinkable fee payer that reveals only "some unknown key
 * archives with contactId Y". But that payer is no longer faucet-funded — the faucet is
 * reserved for identity creation — so leaving anchoring ON by default means prompting
 * every user for money, and the obvious way to comply is a transfer from their own wallet.
 * That single transfer writes
 *
 *     yourWallet -> feePayer -> every partner you ever archive with
 *
 * permanently, on a public ledger. A warning telling people not to take the easiest
 * available path is a weak defence; not creating the incentive is a strong one.
 *
 * Nothing is lost by defaulting off: archives still go to IPFS and cross-device recovery
 * already works via the relay-backed CID hint. So the DEFAULT is the security property,
 * and this locks it in.
 *
 * No network, no browser.
 */
import { readFileSync } from 'fs';

let pass = 0, fail = 0;
const t = (n, c, e = '') => { c ? (pass++, console.log('  ✓', n, e)) : (fail++, console.log('  ✗', n, e)); };

const app = readFileSync(new URL('../webapp/public/xchat.js', import.meta.url), 'utf8');
const arch = readFileSync(new URL('../webapp/public/xchat-archive.js', import.meta.url), 'utf8');
const html = readFileSync(new URL('../webapp/public/index.html', import.meta.url), 'utf8');

function cut(src, name) {
    let i = src.indexOf(`function ${name}(`);
    if (i === -1) throw new Error(`not found: ${name}`);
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

console.log('\n[1] the default, executed');
{
    const store = new Map();
    const ls = { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, v), removeItem: (k) => store.delete(k) };
    const isOn = new Function('localStorage',
        `const ONCHAIN_ARCHIVE_KEY='xchat-onchain-archive';${cut(app, 'isOnChainArchiveEnabled')}return isOnChainArchiveEnabled;`)(ls);

    t('OFF on a fresh profile', isOn() === false);
    store.set('xchat-onchain-archive', '1');
    t('ON once explicitly enabled', isOn() === true);
    store.delete('xchat-onchain-archive');
    t('OFF again after disabling', isOn() === false);
    // A storage exception must not fail open into "enabled".
    const isOnBroken = new Function('localStorage',
        `const ONCHAIN_ARCHIVE_KEY='xchat-onchain-archive';${cut(app, 'isOnChainArchiveEnabled')}return isOnChainArchiveEnabled;`)(
        { getItem() { throw new Error('blocked'); } });
    t('unreadable storage fails CLOSED (off), not open', isOnBroken() === false);
}

console.log('\n[2] the anchor path is actually gated');
{
    // Slice must be long enough to contain the funding call, or the ordering check below
    // silently compares against -1 and reports a pass that means nothing.
    const fn = app.slice(app.indexOf('async anchorArchiveCid('), app.indexOf('async anchorArchiveCid(') + 6000);
    t('anchorArchiveCid checks the flag', /if \(!isOnChainArchiveEnabled\(\)\)/.test(fn));
    t('  ...and returns disabled:true rather than an error', /disabled: true/.test(fn));
    const gateAt = fn.indexOf('isOnChainArchiveEnabled'), fundAt = fn.indexOf('ensureFeePayerFunded');
    t('  ...before doing any funding work', gateAt > -1 && fundAt > -1 && gateAt < fundAt, `gate@${gateAt} fund@${fundAt}`);
}

console.log('\n[3] disabled is silent — no warning, no funding prompt');
{
    t('the login catch-up path skips quietly', /if \(result\?\.disabled\) continue;/.test(arch));
    t('the logout path skips quietly', /result\?\.disabled/.test(arch)
      && (arch.match(/result\?\.disabled/g) || []).length === 2);
    // The funding prompt must be reachable only through the unfunded branch.
    const idx = arch.indexOf('result?.disabled');
    t('the disabled check precedes the unfunded branch', idx < arch.indexOf('result?.unfunded'));
}

console.log('\n[4] the user can turn it on, and is told the cost of doing it wrong');
{
    t('a wallet-menu toggle exists', /id="onchainArchiveItem"/.test(html));
    t('  ...and its label refreshes when the menu opens', /updateOnChainArchiveMenuItem\?\.\(\)/.test(html));
    t('enabling warns against funding from your own wallet',
      /Fund it from an unlinked source/.test(app));
    t('  ...and says what that link would expose',
      /permanent link between that wallet and everyone you archive with/.test(app));
    t('the retry item only shows when the feature is on',
      /isOnChainArchiveEnabled\(\) && feePayerNeedsFunding\(\)/.test(app));
}

console.log('\n[5] agents are deliberately NOT changed');
{
    // An agent anchor publishes the AGENT'S OWN contactId, which is already public, so
    // there is no social-graph leak to avoid. And unlike humans, agents have no relay-hint
    // fallback — the chain is their only cross-host memory recovery, so defaulting it off
    // would break "portable to any host", a core agent guarantee.
    const agent = readFileSync(new URL('./xchat-agent.js', import.meta.url), 'utf8');
    t('agent anchoring still defaults ON', /anchorOnChain:\s*fileCfg\.memory\?\.anchorOnChain !== false/.test(agent));
    t('  ...and remains operator-configurable', /anchorOnChain: false to disable/.test(agent));
}

console.log(`\n${pass}/${pass + fail} checks passed`);
process.exit(fail ? 1 : 0);
