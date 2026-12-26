// Chat history backups: a new device finds them, nobody else can read who they are with, and no
// pointer from the relay or the chain is believed before the batch behind it checks out.
// Runs the real xchat-archive.js against a fake relay, chain and IPFS. No network.
import * as web3Real from '@solana/web3.js';
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';
import { ed25519 } from '@noble/curves/ed25519';
import { deriveIdentity, encryptBatch, decryptBatch, b58encode, b58decode, b64encode, deriveConvKeyV2 as deriveConvKey } from '../webapp/public/xchat-pq-crypto.js';
import { deriveMessageArchivePDA, deriveMessageArchivePDAV2 } from '../webapp/public/xchat-pq-chain.js';
let pass = 0, fail = 0;
const ok = (c, m) => { c ? pass++ : fail++; console.log((c ? '  ✓ ' : '  ✗ ') + m); };
console.warn = () => {}; const log = console.log; console.log = (...a) => String(a[0]).startsWith('[Archive]') || log(...a);

const me = deriveIdentity(new Uint8Array(64).fill(7)), bob = deriveIdentity(new Uint8Array(64).fill(8));
const BOB = bob.contactIdB58, ME = me.contactIdB58;
const authPub = ed25519.getPublicKey(new Uint8Array(32).fill(3));
const convId = (c) => hkdf(sha256, me.signPrivKey, b58decode(c), new TextEncoder().encode('xchat-archive-conv-id-v1'), 32);
const convKey = deriveConvKey(me.signPrivKey, bob.signPubKey);

const net = { ipfs: new Map(), hints: new Map(), chain: new Map(), anchors: [], down: {} };
const cidOf = (bytes) => { const h = new Uint8Array(34); h.set([0x12, 0x20]); h.set(sha256(bytes), 2); return b58encode(h); };
const put = (bytes) => { const c = cidOf(bytes); net.ipfs.set(c, bytes); return c; };
const json = (o, status = 200) => new Response(JSON.stringify(o), { status });
globalThis.fetch = async (url, o = {}) => {
    url = String(url);
    if (url.startsWith('https://rpc')) {
        if (net.down.rpc) throw new Error('rpc down');
        if (net.down.rpcError) return json({ jsonrpc: '2.0', id: 1, error: { code: -32005, message: 'busy' } });
        const { params } = JSON.parse(o.body); const d = net.chain.get(params[0]);
        return json({ jsonrpc: '2.0', id: 1, result: { value: d ? { data: [b64encode(d), 'base64'] } : null } });
    }
    if (url.includes('/api/v0/add')) {
        if (net.down.upload) throw new Error('down');
        if (net.onUpload) await net.onUpload();
        return json({ Hash: put(new Uint8Array(await o.body.get('file').arrayBuffer())) });
    }
    if (url.includes('/api/v0/cat')) {
        const b = !net.down.ipfs && net.ipfs.get(new URL(url).searchParams.get('arg')); if (!b) return new Response('', { status: 500 });
        return new Response(b);
    }
    if (url.endsWith('/api/archive-hint')) {
        const b = JSON.parse(o.body), old = net.hints.get(b.contactId);
        if (!old || old.seq < b.seq) net.hints.set(b.contactId, { cid: b.cid, seq: b.seq });
        if (b.replaces) net.hints.delete(b.replaces);
        return json({ ok: true, replaced: true });
    }
    if (url.includes('/api/archive-hint/')) {
        if (net.down.relay) return json({}, 502);
        const h = net.hints.get(url.split('/').pop().split('?')[0]); return h ? json(h) : json({}, 404);
    }
    return json({});
};
const chainRecord = (id, cid, seq) => { const d = new Uint8Array(91); d.set(id, 8); d.set(b58decode(cid), 40); new DataView(d.buffer).setBigUint64(74, BigInt(seq), true); return d; };
const anchorV2 = (id, cid, seq) => net.chain.set(deriveMessageArchivePDAV2(authPub, id, web3Real).toBase58(), chainRecord(id, cid, seq));

let store, onChainOn = false;
globalThis.window = {
    API_BASE: '', solanaWeb3: web3Real, isOnChainArchiveEnabled: () => onChainOn,
    lsGet: (k, d) => structuredClone(store[k] ?? d), lsSet: (k, v) => { store[k] = structuredClone(v); },
    xchat: {
        getMyContactId: () => window.state.pqIdentity?.contactIdB58, getConvKey: (pub) => deriveConvKey(me.signPrivKey, pub),
        getArchiveConvId: convId, getArchiveAuthPub: () => authPub, chainRpcUrl: () => 'https://rpc.test',
        signNonce: async (m) => ed25519.sign(m, me.signPrivKey), signRequestPQ: () => 'x',
        anchorArchiveCid: async (a) => { net.anchors.push(a); anchorV2(a.contactId, a.cid, a.seq); return { sig: 's' }; },
    },
};
globalThis.localStorage = { getItem: () => null, setItem() {} };
let n = 0;
/** A browser with nothing stored. Each gets its own copy of the module, like a fresh page. */
async function device() {
    store = {}; window.state = { wallet: 'W', pqIdentity: me, contacts: new Map([[BOB, { signPubKey: b64encode(bob.signPubKey) }]]), messages: new Map([[BOB, []]]) };
    const s = store, st = window.state;
    const mod = await import(`../webapp/public/xchat-archive.js?dev=${++n}`);
    return { ...mod, use() { store = s; window.state = st; }, conv: () => s['xchat-archive-W']?.[BOB], state: st };
}
const msg = (id, t = 'received') => ({ id, timestamp: 1000 + n, content: 'c-' + id, type: 'text', direction: t });
const open = async (d) => { // what selectChat does
    if (!d.needsRestore(BOB, !!d.state.messages.get(BOB)?.length)) return null;
    const r = await d.tryRestoreFromIPFS(BOB), old = new Set(r.map((m) => m.id));
    d.state.messages.set(BOB, [...r, ...d.state.messages.get(BOB).filter((m) => !old.has(m.id))]); return r;
};
const ids = (d) => d.state.messages.get(BOB).map((m) => m.id).join();
const reset = () => { net.ipfs.clear(); net.hints.clear(); net.chain.clear(); net.anchors.length = 0; net.down = {}; net.onUpload = null; onChainOn = false; };
async function seeded() { reset(); const d = await device(); d.state.messages.set(BOB, [msg('a'), msg('b', 'sent')]); await d.archiveAllPending(); d.state.messages.get(BOB).push(msg('c')); await d.archiveAllPending(); return d; }

console.log('\n[1] a new device gets the history back without on-chain backup');
let a = await seeded();
ok(a.conv().seq === 2 && a.conv().hinted, 'two batches uploaded and filed with the relay');
ok(net.hints.size === 1 && !net.hints.has(BOB) && net.hints.has(b58encode(convId(BOB))), 'the relay file names an opaque id, not the contact');
ok(net.anchors.length === 0, 'nothing written on chain');
let b = await device(); await open(b);
ok(ids(b) === 'a,b,c' && b.state.messages.get(BOB)[1].direction === 'sent', 'the new device shows all messages in order');
b.state.messages.get(BOB).push(msg('d')); await b.archiveAllPending();
ok(b.conv().seq === 3 && decryptBatch(convKey, net.ipfs.get(b.conv().lastCid)).msgs.length === 1, 'and continues the same chain with only what is new');
ok(!b.needsRestore(BOB, true), 'no second lookup in the same session');

console.log('\n[2] a message that arrives before the history has loaded');
await seeded(); b = await device(); b.state.messages.set(BOB, [msg('new')]);
await b.archiveAllPending();
ok(b.conv().seq === 3 && b.needsRestore(BOB, true), 'is backed up as batch 3, not as a new batch 1');
await open(b); ok(ids(b) === 'a,b,c,new', 'does not hide the history or get lost');

console.log('\n[3] pointers are claims, not facts');
await seeded();
const junk = put(new Uint8Array(200).fill(9)); anchorV2(convId(BOB), junk, 999999999);
b = await device(); await open(b); ok(ids(b) === 'a,b,c', 'garbage with a huge number on chain: ignored, the real backup is used');
b.state.messages.get(BOB).push(msg('d')); await b.archiveAllPending(); ok(b.conv().seq === 3, '  and does not use up the number space');
await seeded(); const first = decryptBatch(convKey, net.ipfs.get(net.hints.get(b58encode(convId(BOB))).cid)).prev_cid;
anchorV2(convId(BOB), first, 50); b = await device(); await open(b);
ok(ids(b) === 'a,b,c', 'an old batch presented as newer (a rollback): ignored');
await seeded(); const carol = b58encode(new Uint8Array(32).fill(5));
const other = put(encryptBatch(convKey, { v: 1, from: ME, contact: carol, seq: 9, prev_cid: null, msgs: [msg('x')] }));
net.hints.set(b58encode(convId(BOB)), { cid: other, seq: 9 }); b = await device();
ok(!(await open(b)).some((m) => m.id === 'x'), 'a batch of another conversation is not shown here');

console.log('\n[4] when something is unreachable');
await seeded(); net.down.relay = true; b = await device(); b.state.messages.set(BOB, [msg('new')]); await b.archiveAllPending();
ok(net.ipfs.size === 2 && b.conv().unsettledSince, 'no backup is started while an earlier one may exist');
net.down.relay = false; await b.archiveAllPending(); ok(b.conv().seq === 3 && !b.conv().unsettledSince, 'it catches up once the relay answers');
await seeded(); net.down.relay = true; b = await device(); b.state.messages.set(BOB, [msg('new')]); await b.archiveAllPending();
const st = store['xchat-archive-W'][BOB]; st.unsettledSince -= 4 * 24 * 3600e3; await b.archiveAllPending();
ok(b.conv().seq === 1, 'after 3 days it backs up anyway');
await seeded(); net.down.ipfs = true; b = await device(); await open(b); net.down.ipfs = false;
const b2 = await device(); await open(b2); ok(ids(b2) === 'a,b,c', 'IPFS down once: the next session still restores');
reset(); net.chain.set(deriveMessageArchivePDA(me.pdaSeed, b58decode(BOB), web3Real) + '', chainRecord(b58decode(BOB), junk, 4)); net.down.rpcError = true;
b = await device(); b.state.messages.set(BOB, [msg('new')]); await b.archiveAllPending();
ok(b.conv().unsettledSince, 'an RPC error is not taken for "no backup"');

console.log('\n[5] history from before opaque ids');
reset(); const legacy = put(encryptBatch(convKey, { v: 1, from: ME, contact: BOB, seq: 7, prev_cid: null, msgs: [{ id: 'old', ts: 1, content: 'hi', sent: true }] }));
net.hints.set(BOB, { cid: legacy, seq: 7 }); b = await device(); await open(b); ok(ids(b) === 'old', 'is found under the contact id');
b.state.messages.get(BOB).push(msg('d')); await b.archiveAllPending();
ok(b.conv().seq === 8 && !net.hints.has(BOB), 'and its entry naming the contact is removed after the next backup');
reset(); net.hints.set(BOB, { cid: legacy, seq: 7 }); b = await device(); store['xchat-archive-W'] = { [BOB]: { seq: 7, lastCid: legacy, lastArchivedIdx: 0 } };
await b.anchorPendingCids(); ok(!net.hints.has(BOB) && net.hints.size === 1, 'signing in on an existing device moves it too');

console.log('\n[6] deleting');
a = await seeded(); a.forgetArchive(BOB); a.state.contacts.delete(BOB); await new Promise((r) => setTimeout(r, 50));
ok(!a.conv().tomb && a.conv().seq === 3, 'deleting a conversation is recorded as an empty newest batch');
b = await device(); await open(b); ok(ids(b) === '', 'so a new device does not bring it back');
b.state.messages.get(BOB).push(msg('fresh')); await b.archiveAllPending(); a = await device(); await open(a); ok(ids(a) === 'fresh', 'and messages after that are backed up as usual');
a = await seeded(); net.down.upload = true; a.forgetArchive(BOB); await new Promise((r) => setTimeout(r, 50));
ok(a.conv().tomb && !a.needsRestore(BOB, false), 'offline: remembered, and not restored meanwhile');
net.down.upload = false; await a.anchorPendingCids(); ok(!a.conv().tomb && a.conv().seq === 3, '  finished at the next sign-in');
a = await seeded(); a.archiveBeforeRemoval(BOB, a.state.messages.get(BOB), () => true); a.state.messages.set(BOB, []);
ok(!a.needsRestore(BOB, false), 'emptying a chat by hand does not trigger a restore');
a = await seeded(); a.state.messages.get(BOB).push(msg('d'), msg('e'));
net.onUpload = async () => { net.onUpload = null; const m = a.state.messages.get(BOB); a.archiveBeforeRemoval(BOB, m, (x) => x.id === 'e'); a.state.messages.set(BOB, m.filter((x) => x.id !== 'e').concat(msg('f'))); };
await a.archiveAllPending(); await a.archiveAllPending();
ok(decryptBatch(convKey, net.ipfs.get(a.conv().lastCid)).msgs.map((m) => m.id).join() === 'f', 'a delete during an upload neither skips nor repeats messages');

console.log('\n[7] one writer at a time, one account at a time');
a = await seeded(); a.state.messages.get(BOB).push(msg('d')); await Promise.all([a.archiveAllPending(), a.archiveAllPending(true), a.archiveAllPending()]);
ok(a.conv().seq === 3 && net.ipfs.size === 3, 'overlapping runs write one batch, not three');
a = await seeded(); a.state.messages.get(BOB).push(msg('d')); net.onUpload = async () => { window.state = { ...a.state, wallet: 'OTHER', pqIdentity: bob }; };
await a.archiveAllPending(); ok(!store['xchat-archive-OTHER'] && store['xchat-archive-W'][BOB].seq === 2, 'switching account during an upload writes nothing to the other account');

console.log('\n[8] on-chain backup, when switched on');
a = await seeded(); onChainOn = true; await a.archiveAllPending(true);
ok(net.anchors.length === 1 && net.anchors[0].seq === 2, 'signing out anchors a batch the timer had already uploaded');
ok(b58encode(net.anchors[0].contactId) !== BOB, 'the chain does not name the contact');
await a.archiveAllPending(true); await a.anchorPendingCids(); ok(net.anchors.length === 1, 'and it is not paid for twice');
net.hints.clear(); b = await device(); await open(b); ok(ids(b) === 'a,b,c', 'the chain alone is enough to recover');

console.log(`\n${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
