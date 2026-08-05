/**
 * test-sw-precache.mjs — the service worker must pin EVERY module the app loads.
 *
 * sw.js exists to stop a relay serving modified client code: once installed it serves the
 * app cache-first from its own precache. That argument only holds for modules actually IN
 * the precache. Anything omitted is fetched from the relay at runtime — and the 2026-08-05
 * audit found the list named six @noble files and stopped there, leaving 32 modules
 * unpinned, among them ml-kem.js (the key exchange), ml-dsa.js (the PQ signatures),
 * ciphers/aes.js (message encryption) and ciphers/webcrypto.js (randomBytes — every IV and
 * every ephemeral key). The stated guarantee did not hold for any primitive that mattered.
 *
 * That gap is invisible by inspection: the app works perfectly either way. So this test
 * computes the real transitive closure from /xchat.js through the importmap in index.html
 * — including its `scopes`, which is how the @noble-v2 files get resolved — and fails if
 * anything reachable is missing. Adding an import without updating PRECACHE now breaks
 * the build instead of silently un-pinning crypto.
 *
 * No network, no browser.
 */
import { readFileSync, existsSync } from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const PUB = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'webapp', 'public');

let pass = 0, fail = 0;
const t = (n, c, extra = '') => { c ? (pass++, console.log('  ✓', n, extra)) : (fail++, console.log('  ✗', n, extra)); };

const html = readFileSync(path.join(PUB, 'index.html'), 'utf8');
const map = JSON.parse(html.match(/<script type="importmap">([\s\S]*?)<\/script>/)[1]);

/** Bare specifiers resolve through importmap `scopes` (longest matching prefix) then `imports`. */
function resolve(spec, fromPath) {
    let best = null, bestLen = -1;
    for (const [scope, imports] of Object.entries(map.scopes || {})) {
        if (fromPath.startsWith(scope) && scope.length > bestLen && imports[spec]) {
            best = imports[spec]; bestLen = scope.length;
        }
    }
    if (best) return best;
    if (map.imports[spec]) return map.imports[spec];
    if (spec.startsWith('/')) return spec;
    if (spec.startsWith('./') || spec.startsWith('../')) {
        return path.posix.normalize(path.posix.dirname(fromPath) + '/' + spec);
    }
    return null;   // bare + unmapped (e.g. @solana/web3.js, loaded via a <script> tag)
}

/** Strip comments so a commented-out `import ... from './aes.js'` is not counted. */
function stripComments(s) {
    return s.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^[^\S\n]*\/\/.*$/gm, '');
}

const seen = new Set(), missingOnDisk = new Set();
function walk(p) {
    p = p.split('?')[0];
    if (seen.has(p)) return;
    seen.add(p);
    const file = path.join(PUB, p);
    if (!existsSync(file)) { missingOnDisk.add(p); return; }
    const srcNoComments = stripComments(readFileSync(file, 'utf8'));
    const specs = new Set();
    for (const m of srcNoComments.matchAll(/\bfrom\s*['"]([^'"]+)['"]/g)) specs.add(m[1]);
    for (const m of srcNoComments.matchAll(/\bimport\s*\(\s*['"]([^'"]+)['"]\s*\)/g)) specs.add(m[1]);
    for (const m of srcNoComments.matchAll(/^\s*import\s+['"]([^'"]+)['"]/gm)) specs.add(m[1]);
    for (const s of specs) { const r = resolve(s, p); if (r) walk(r); }
}
walk('/xchat.js');

// PRECACHE entries are one quoted path per line — parse those lines directly rather than
// regexing the whole array literal, whose comments contain apostrophes.
const sw = readFileSync(path.join(PUB, 'sw.js'), 'utf8');
const precacheBlock = sw.slice(sw.indexOf('const PRECACHE = ['), sw.indexOf('\n];', sw.indexOf('const PRECACHE = [')));
const precache = [...precacheBlock.matchAll(/^\s+'(\/[^']+)',/gm)].map((m) => m[1]);
const pinned = new Set(precache);

console.log(`\n[1] every module reachable from /xchat.js is pinned (${seen.size} modules)`);
const unpinned = [...seen].filter((p) => !pinned.has(p)).sort();
t('no reachable module is left for the relay to serve', unpinned.length === 0,
  unpinned.length ? '\n      unpinned: ' + unpinned.join('\n      unpinned: ') : '');
t('every walked module exists on disk', missingOnDisk.size === 0,
  missingOnDisk.size ? [...missingOnDisk].join(', ') : '');

console.log('\n[2] the primitives the security argument names are pinned by name');
// Spelled out individually: a closure walk that silently stopped early would still pass
// check [1] above, because an unreachable module is also an unlisted one.
for (const critical of [
    '/vendor/@noble/post-quantum/ml-kem.js',
    '/vendor/@noble/post-quantum/ml-dsa.js',
    '/vendor/@noble/ciphers/aes.js',
    '/vendor/@noble/ciphers/webcrypto.js',
    '/vendor/@noble/hashes/hkdf.js',
    '/vendor/@noble/hashes/sha256.js',
    '/vendor/@noble/hashes/hmac.js',
    '/vendor/@noble/hashes/scrypt.js',
    '/vendor/@noble/curves/ed25519.js',
    '/xchat-pq-crypto.js',
]) {
    t(critical, pinned.has(critical));
}

console.log('\n[3] precache hygiene');
t('every precache entry exists on disk',
  precache.every((p) => existsSync(path.join(PUB, p))),
  precache.filter((p) => !existsSync(path.join(PUB, p))).join(', '));
t('no duplicate entries', new Set(precache).size === precache.length);
t('the closure walk actually reached the crypto module (guards against a broken walk)',
  seen.has('/xchat-pq-crypto.js') && seen.has('/vendor/@noble/post-quantum/ml-kem.js'));

console.log('\n[4] an unpinned /vendor module is never runtime-cached');
// Otherwise whatever the relay served on ONE load gets pinned permanently, turning an
// omission from PRECACHE into a silent, durable compromise instead of a visible bug.
t('the fetch handler refuses to cache unpinned /vendor paths',
  /isUnpinnedVendor/.test(sw) && /startsWith\('\/vendor\/'\)/.test(sw));
t('published third-party sites are still never cached', /\.\(x1\|xnt\|xen\)/.test(sw));
t('/api/ responses are still never cached', sw.includes("pathname.startsWith('/api/')"));

console.log(`\n${pass}/${pass + fail} checks passed`);
process.exit(fail ? 1 : 0);
