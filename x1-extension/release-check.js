/**
 * Is the Kryptark app a server hands out the published one? Compares its files with the release
 * recorded on X1 (written by tools/release/release.mjs). Used by the popup and the CLI.
 *
 * Two independent proofs, both required: the list's hash recorded on X1 (an Ed25519 key, the only
 * kind X1 has) and an ML-DSA-65 signature over the list by the key pinned below. So someone who
 * breaks Ed25519 can change the record, but still can't make a changed app pass as genuine.
 */
import { verifyDetachedPq, b64decode } from './vendor/site-publisher-pq.js';
// The release record's address on X1. Filled in when the first release is recorded; until then
// the check says so and never claims anything is genuine.
export const RELEASE_ACCOUNT = 'CYJTR29GSGHvfB65h1hWTbk5acg4PNN4YhgLocHiveQZ';
// SHA-256 (hex) of the release key's ML-DSA-65 public key. Filled in at the same time.
export const RELEASE_PQ_KEY = '73d3890e0f2f1f1bcb2895e193cb8791a04d97768ab022c4ee66ab849e3ea1a6';
export const RELEASE_PQ_DOMAIN = 'xchat-mldsa-release-v1\0';
const PROGRAM = 'F3ydfNgdM89BK5hDh7amVmt8AAGQSYCX1afb3EWZKGh8', LISTING_SIZE = 154;
const hex = (b) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');

export function rpcOver(url) {
    return async (method, params) => {
        const r = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }), signal: AbortSignal.timeout(15_000) });
        const j = await r.json(); if (!r.ok || j.error) throw new Error('X1 could not be read: ' + (j.error?.message || r.status)); return j.result;
    };
}
/** { seq, hash, label, at } or null when nothing is recorded. Throws when X1 can't be read. */
export async function readReleaseRecord(account, rpc) {
    if (!account) return null;
    const res = await rpc('getAccountInfo', [account, { encoding: 'base64', commitment: 'confirmed' }]);
    if (!res || !('value' in res)) throw new Error('X1 gave an unreadable answer');
    const v = res.value; if (!v) return null;
    const d = Uint8Array.from(atob(v.data[0]), (c) => c.charCodeAt(0));
    if (v.owner !== PROGRAM || d.length !== LISTING_SIZE) throw new Error('this address holds no release record');
    const dv = new DataView(d.buffer), n = d[80]; if (!n || n > 64) return null;   // withdrawn
    return { seq: Number(dv.getBigUint64(40, true)), hash: hex(d.subarray(48, 80)), label: new TextDecoder().decode(d.subarray(81, 81 + n)).replace(/^release:(kryptark-)?/, '').replace(/[^\w.-]/g, ''), at: Number(dv.getBigInt64(145, true)) };
}
export function parseRelease(bytes) {
    const r = JSON.parse(typeof bytes === 'string' ? bytes : new TextDecoder().decode(bytes));
    if (r?.v !== 1 || r.app !== 'kryptark' || !/^[\w.-]{1,50}$/.test(r.version) || !r.files || typeof r.files !== 'object') throw new Error('not a Kryptark release list');
    for (const [f, h] of Object.entries(r.files)) if (!/^\/[\w@./-]+$/.test(f) || f.includes('..') || !/^[0-9a-f]{64}$/.test(h)) throw new Error('bad entry in the release list');
    if (!r.files['/sw.js'] || !r.files['/index.html'] || !r.files['/xchat.js']) throw new Error('the release list is incomplete');
    return r;
}
/** Is `sigText` (/release.sig.json) the pinned release key's ML-DSA signature over the list? */
export async function verifyReleaseSig(listBytes, sigText, pqKey, sha256) {
    try {
        const s = JSON.parse(sigText);
        return !!pqKey && await sha256(b64decode(s.mlDsaPubKey)) === pqKey && verifyDetachedPq(RELEASE_PQ_DOMAIN, listBytes, s.mlDsaPubKey, s.sig);
    } catch { return false; }
}
/** Files whose hash is not the published one. */
export const compareFiles = (files, got) => Object.keys(files).filter((f) => got[f] !== files[f]);

/**
 * Runs INSIDE the page's tab (chrome.scripting), so it must be self-contained. Hashes what the
 * server sends to this browser and what the installed app has stored.
 */
export async function collectFromPage(paths) {
    const h = async (r) => [...new Uint8Array(await crypto.subtle.digest('SHA-256', await r.arrayBuffer()))].map((x) => x.toString(16).padStart(2, '0')).join('');
    const served = {}, stored = {}; let list = null, sig = null;
    try { const r = await fetch('/release.json', { cache: 'no-store' }); if (r.ok) list = await r.text(); } catch (_) {}
    try { const r = await fetch('/release.sig.json', { cache: 'no-store' }); if (r.ok) sig = await r.text(); } catch (_) {}
    if (paths) {
        const names = (await caches.keys()).filter((k) => k.startsWith('kryptark-'));
        await Promise.all(paths.map(async (p) => {
            served[p] = await fetch(p, { cache: 'no-store' }).then((r) => r.ok ? h(r) : null, () => null);
            const c = names.length && p !== '/sw.js' ? await caches.match(p, { ignoreSearch: true }) : null; if (c) stored[p] = await h(c);
        }));
        return { list, served, stored, installed: names };
    }
    return { list, sig };
}
/** @param run (func, args) => result of func in the page */
export async function checkPage({ run, rpc, account = RELEASE_ACCOUNT, pqKey = RELEASE_PQ_KEY, sha256 }) {
    if (!account || !pqKey) return { state: 'none', text: 'No Kryptark release has been recorded on X1 yet, so there is nothing to compare with.' };
    const rec = await readReleaseRecord(account, rpc); if (!rec) return { state: 'none', text: 'No Kryptark release is recorded on X1.' };
    const { list, sig } = await run(collectFromPage, [null]);
    if (!list) return { state: 'bad', text: 'This site offers no list of its files. It is not running the published Kryptark app, or runs an old one.' };
    if (await sha256(list) !== rec.hash) return { state: 'bad', text: `This site is not running the latest published app (${rec.label}). It may be out of date or changed. Don't sign in here until you know why.` };
    if (!await verifyReleaseSig(new TextEncoder().encode(list), sig, pqKey, sha256)) return { state: 'bad', text: 'The list of files is not signed with Kryptark\'s post-quantum release key. Don\'t sign in here until you know why.' };
    const files = parseRelease(list).files, got = await run(collectFromPage, [Object.keys(files)]);
    const served = compareFiles(files, got.served), stored = Object.keys(got.stored).filter((f) => got.stored[f] !== files[f]);
    if (served.length) return { state: 'bad', files: served, text: `${served.length} file${served.length > 1 ? 's differ' : ' differs'} from the published app. Don't sign in here.` };
    if (stored.length) return { state: 'warn', files: stored, text: 'The site is genuine, but your browser still holds another version. Reload the page and check again; if this stays, clear this site\'s data (save your recovery key first).' };
    return { state: 'ok', text: `Both signatures check out. All ${Object.keys(files).length} files match Kryptark ${rec.label}, recorded on X1 on ${new Date(rec.at * 1000).toISOString().slice(0, 10)}.` };
}
