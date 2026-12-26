/**
 * x1-vault.js — keep a published site on the X1 chain itself, through the X1 Vault program
 * (x1vault.com, "x1_inscriptions"). Shared by the web app, the relay and the tests.
 *
 * Interface source: the IDL and docs X1 Vault publishes (x1vault.com/idl/x1_inscriptions.json,
 * x1vault.com/docs), exercised against the deployed mainnet bytecode on a local validator by
 * agent/test-x1-vault.mjs.
 *
 * WHAT IS STORED: one ordinary .zip per site (its files + the signed manifest.json), so it can
 * be read back without Kryptark: any X1 node, or x1vault.com/raw/<address>, gives a file every
 * computer opens. Public and permanent by design — only ever used for published sites, never
 * for chats, backups or attachments.
 *
 * WHO SIGNS: a throwaway "writer" key derived from the user's identity key and the content
 * hash. The wallet approves ONE transfer to it; it writes the pieces, hands the file to the
 * wallet and returns what is left. Being derived, it can be recreated after a crash, so an
 * interrupted upload can be finished or refunded.
 */
import { blake3 } from '@noble/hashes/blake3';
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';

export const VAULT_PROGRAM = '34JxpA5LRsuVfvTSDtT1omsuZj6mKmuVKhvd6cQj2VYb';
const CORE_PROGRAM = 'CoREENxT6tW1HoK8ypY1SxRMZTcVPm7R94rH4PZNhX7d';
export const CHUNK = 9216;
const CHUNK_HEADER = 49;               // disc 8 + inscription 32 + index 4 + size 4 + bump 1
const WRITE = 850;                     // bytes per write, so that each fits a transaction
export const MAX_SITE_BYTES = 1024 * 1024;       // stored (zipped) size
export const MAX_UNZIPPED_BYTES = 20 * 1024 * 1024;
export const MAX_SITE_FILES = 500;
export const SITE_MIME = 'application/zip';

const TE = new TextEncoder(), TD = new TextDecoder();
const enc = (s) => TE.encode(s);
const u16 = (v) => Uint8Array.of(v & 255, (v >>> 8) & 255);
const u32 = (v) => Uint8Array.of(v & 255, (v >>> 8) & 255, (v >>> 16) & 255, (v >>> 24) & 255);
const u64 = (v) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(v), true); return b; };
export function concat(...a) { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; }
const same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
const b64ToBytes = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
export const contentHash = (bytes) => blake3(bytes);

// ── .zip ────────────────────────────────────────────────────────────────────────
const CRC = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
function crc32(b) { let c = 0xFFFFFFFF; for (let i = 0; i < b.length; i++) c = CRC[(c ^ b[i]) & 255] ^ (c >>> 8); return (c ^ 0xFFFFFFFF) >>> 0; }

/** Stream through a Compression/DecompressionStream, stopping past `max` output bytes. */
async function pipe(bytes, stream, max = Infinity) {
    const w = stream.writable.getWriter();
    w.write(bytes).catch(() => {}); w.close().catch(() => {});
    const r = stream.readable.getReader(), parts = []; let n = 0;
    for (;;) {
        const { done, value } = await r.read();
        if (done) break;
        n += value.length;
        if (n > max) { r.cancel().catch(() => {}); throw new Error('content is larger than declared'); }
        parts.push(value);
    }
    return concat(...parts);
}

/** Map<path, Uint8Array> → .zip bytes. Fixed order and timestamps. */
export async function zipSite(files) {
    const parts = [], central = []; let off = 0;
    for (const path of [...files.keys()].sort()) {
        const data = files.get(path), name = enc(path), crc = crc32(data);
        const packed = data.length ? await pipe(data, new CompressionStream('deflate-raw')) : data;
        const method = packed.length < data.length ? 8 : 0, body = method ? packed : data;
        const common = concat(u16(20), u16(0x0800), u16(method), u16(0), u16(0x21), u32(crc), u32(body.length), u32(data.length), u16(name.length), u16(0));
        const local = concat(u32(0x04034b50), common, name);
        central.push(concat(u32(0x02014b50), u16(20), common, u16(0), u16(0), u16(0), u32(0), u32(off), name));
        parts.push(local, body); off += local.length + body.length;
    }
    const cd = concat(...central);
    return concat(...parts, cd, u32(0x06054b50), u16(0), u16(0), u16(files.size), u16(files.size), u32(cd.length), u32(off), u16(0));
}

/** A path from a stranger's archive: relative, no "..", no backslash or control characters. */
export function safeSitePath(p) {
    return typeof p === 'string' && p.length > 0 && p.length <= 300 && !/[\\\u0000-\u001f\u007f]/.test(p)
        && !p.startsWith('/') && p.split('/').every((s) => s && s !== '.' && s !== '..');
}

/** .zip bytes → Map<path, Uint8Array>. The archive is untrusted: every size is bounded and checked. */
export async function unzipSite(zip) {
    const v = new DataView(zip.buffer, zip.byteOffset, zip.byteLength);
    let e = zip.length - 22;
    while (e >= 0 && e > zip.length - 22 - 65536 && v.getUint32(e, true) !== 0x06054b50) e--;
    if (e < 0 || v.getUint32(e, true) !== 0x06054b50) throw new Error('not a zip archive');
    const count = v.getUint16(e + 10, true); let p = v.getUint32(e + 16, true), total = 0;
    if (!count || count > MAX_SITE_FILES + 1) throw new Error('too many files in the archive');
    const files = new Map();
    for (let i = 0; i < count; i++) {
        if (p + 46 > zip.length || v.getUint32(p, true) !== 0x02014b50) throw new Error('damaged archive');
        const method = v.getUint16(p + 10, true), crc = v.getUint32(p + 16, true), clen = v.getUint32(p + 20, true), size = v.getUint32(p + 24, true);
        const nlen = v.getUint16(p + 28, true), skip = v.getUint16(p + 30, true) + v.getUint16(p + 32, true), lo = v.getUint32(p + 42, true);
        const name = TD.decode(zip.subarray(p + 46, p + 46 + nlen)); p += 46 + nlen + skip;
        if (name.endsWith('/') && !size) continue;
        if (!safeSitePath(name) || files.has(name)) throw new Error('bad file name in the archive');
        if ((total += size) > MAX_UNZIPPED_BYTES) throw new Error('archive is too large');
        if (lo + 30 > zip.length || v.getUint32(lo, true) !== 0x04034b50) throw new Error('damaged archive');
        const at = lo + 30 + v.getUint16(lo + 26, true) + v.getUint16(lo + 28, true);
        if (at + clen > zip.length) throw new Error('damaged archive');
        const raw = zip.subarray(at, at + clen);
        let data;
        if (method === 0) data = raw.slice();
        else if (method === 8) data = await pipe(raw, new DecompressionStream('deflate-raw'), size);
        else throw new Error('unsupported compression');
        if (data.length !== size || crc32(data) !== crc) throw new Error('damaged file in the archive');
        files.set(name, data);
    }
    return files;
}

// ── addresses and account layouts ───────────────────────────────────────────────
function pdas(web3) {
    const { PublicKey } = web3, prog = new PublicKey(VAULT_PROGRAM);
    const f = (...s) => PublicKey.findProgramAddressSync(s, prog)[0];
    return {
        prog, core: new PublicKey(CORE_PROGRAM),
        inscription: (h) => f(enc('inscription'), h), chunk: (ins, i) => f(enc('chunk'), ins.toBytes(), u32(i)),
        counter: f(enc('inscription_counter')), stats: f(enc('global_inscription_stats')), config: f(enc('platform_config')), pool: f(enc('reward_pool')),
        vaultMeta: (o) => f(enc('vault_metadata'), o.toBytes()),
        asset: (ins) => f(enc('file_asset'), ins.toBytes()), assetCol: f(enc('file_asset_collection')), assetAuth: f(enc('file_asset_authority')),
    };
}
const disc = (hex) => Uint8Array.from(hex.match(/../g), (h) => parseInt(h, 16));
const DISC = {
    init: disc('cb342a531fa7d021'), create: disc('53e20fdb0913ba5a'), write: disc('5d8da70fd1858933'), seal: disc('66caaba31b9869f2'),
    transfer: disc('41b1d749352d632f'), closeChunk: disc('96b7d5c6004a0eaa'), closeFile: disc('be97f531f4a2e986'),
};
const accountDisc = (name) => sha256(enc(`account:${name}`)).slice(0, 8);

/** Decode an Inscription account. Throws unless it is one. */
export function decodeInscription(d) {
    if (d.length < 60 || !same(d.subarray(0, 8), accountDisc('Inscription'))) throw new Error('not an X1 Vault file');
    const v = new DataView(d.buffer, d.byteOffset, d.byteLength);
    let o = 9; const owner = d.slice(o, o + 32); o += 32;
    const ml = v.getUint32(o, true); o += 4; if (ml > 256) throw new Error('not an X1 Vault file');
    const mime = TD.decode(d.subarray(o, o + ml)); o += ml;
    const size = Number(v.getBigUint64(o, true)); o += 8;
    const hash = d.slice(o, o + 32); o += 32 + 8 + 1;
    o += d[o] ? 33 : 1;
    const chunkCount = v.getUint32(o, true); o += 4;
    const sealed = d[o++] === 1, encrypted = d[o++] === 1;
    let extra = null;
    if (d[o++]) { const n = v.getUint32(o, true); o += 4; if (n <= 4096) extra = TD.decode(d.subarray(o, o + n)); }
    return { owner, mime, size, hash, chunkCount, sealed, encrypted, extra };
}
function decodeConfig(d, web3) {
    if (!same(d.subarray(0, 8), accountDisc('PlatformConfig'))) throw new Error('X1 Vault settings could not be read');
    const v = new DataView(d.buffer, d.byteOffset, d.byteLength);
    return { feeRecipient: new web3.PublicKey(d.slice(8, 40)), feeBps: v.getUint16(73, true), rewardBps: v.getUint16(83, true), rewardActive: d[85] === 1 };
}

async function account(rpc, address) {
    const r = await rpc('getAccountInfo', [String(address), { encoding: 'base64', commitment: 'confirmed' }]);
    if (!r || !('value' in r)) throw new Error('unreadable answer from the X1 node');
    return r.value ? { owner: r.value.owner, lamports: r.value.lamports, data: b64ToBytes(r.value.data[0]) } : null;
}
async function accounts(rpc, addresses) {
    const out = [];
    for (let i = 0; i < addresses.length; i += 20) {
        const r = await rpc('getMultipleAccounts', [addresses.slice(i, i + 20).map(String), { encoding: 'base64', commitment: 'confirmed' }]);
        if (!Array.isArray(r?.value)) throw new Error('unreadable answer from the X1 node');
        for (const v of r.value) out.push(v ? { owner: v.owner, lamports: v.lamports, data: b64ToBytes(v.data[0]) } : null);
    }
    return out;
}

/**
 * Read a sealed file straight from the chain and verify it: right program, sealed, address
 * derived from the hash, bytes match the hash. `rpc(method, params)` returns the JSON-RPC result.
 */
export async function readVaultFile(address, { rpc, web3, maxBytes = MAX_SITE_BYTES }) {
    const P = pdas(web3), addr = new web3.PublicKey(address);
    const a = await account(rpc, addr);
    if (!a || a.owner !== VAULT_PROGRAM) throw Object.assign(new Error('no X1 Vault file at this address'), { code: 'absent' });
    const f = decodeInscription(a.data);
    if (!f.sealed) throw Object.assign(new Error('this upload was never finished'), { code: 'absent' });
    if (f.size > maxBytes || f.chunkCount !== Math.ceil(f.size / CHUNK)) throw Object.assign(new Error('file is too large'), { code: 'absent' });
    if (!P.inscription(f.hash).equals(addr)) throw new Error('address does not match the content hash');
    const got = await accounts(rpc, Array.from({ length: f.chunkCount }, (_, i) => P.chunk(addr, i)));
    const bytes = concat(...got.map((c) => {
        if (!c || c.owner !== VAULT_PROGRAM) throw new Error('a piece of the file is missing');
        const n = new DataView(c.data.buffer, c.data.byteOffset).getUint32(44, true);
        return c.data.subarray(CHUNK_HEADER, CHUNK_HEADER + n);
    })).subarray(0, f.size);
    if (bytes.length !== f.size || !same(blake3(bytes), f.hash)) throw new Error('the stored bytes do not match their hash');
    return { ...f, bytes };
}

// ── cost ────────────────────────────────────────────────────────────────────────
// X1 charges per RESERVED compute unit (10 lamports), so every transaction sets a limit.
// Limits are 1.7-2x what the mainnet program used in agent/test-x1-vault.mjs.
const CU = { init: 40_000, create: 25_000, write: 12_000, seal: 60_000, transfer: 30_000, close: 30_000 };
const TX_BASE = 5_000;                 // signature fee
const feeOf = (cu) => TX_BASE + cu * 10;
const SYSTEM_RENT_EXEMPT = 890_880;    // what an ordinary address must hold

// Account sizes the program allocates, whatever the file (read back from mainnet; a mainnet
// simulation of a whole upload matched this quote to the lamport, 2026-12-26). Its fees are a
// percentage of exactly this deposit.
const FILE_SPACE = 2540, PIECE_SPACE = 9308;

/** Price in lamports. `total` is what the wallet sends; what isn't used comes back. */
export async function quoteVaultFile({ size, rpc, web3 }) {
    const P = pdas(web3);
    const cfgAcc = await account(rpc, P.config);
    if (!cfgAcc || cfgAcc.owner !== VAULT_PROGRAM) throw new Error('X1 Vault is not available on this network');
    const cfg = decodeConfig(cfgAcc.data, web3);
    const rent = async (n) => { const r = await rpc('getMinimumBalanceForRentExemption', [n]); if (!Number.isSafeInteger(r) || r <= 0) throw new Error('unreadable answer from the X1 node'); return r; };
    const n = Math.ceil(size / CHUNK);
    const [rFile, rPiece] = await Promise.all([rent(FILE_SPACE), rent(PIECE_SPACE)]);
    const deposit = rFile + rPiece * n;
    const platform = Math.ceil(deposit * (cfg.feeBps + (cfg.rewardActive ? cfg.rewardBps : 0)) / 10_000);
    const writes = Math.ceil(size / WRITE) + n;
    const network = feeOf(CU.init) + n * feeOf(CU.create) + writes * feeOf(CU.write) + feeOf(CU.seal) + feeOf(CU.transfer) + 2 * TX_BASE;
    return { total: Math.ceil(deposit + platform + network * 1.05) + SYSTEM_RENT_EXEMPT, deposit, platform, network, pieces: n, transactions: writes + n + 4, cfg };
}

// ── writing ─────────────────────────────────────────────────────────────────────
/** The throwaway key for one upload. Same identity + same content = same key, so nothing is ever stranded. */
export function deriveWriterSeed(signPrivKey, hash) {
    return hkdf(sha256, signPrivKey, hash, enc('kryptark-x1vault-writer-v1'), 32);
}

function builder(web3, writer) {
    const { TransactionInstruction, PublicKey, SystemProgram } = web3, P = pdas(web3), w = writer.publicKey, sys = SystemProgram.programId;
    const buf = (b) => (typeof Buffer !== 'undefined' ? Buffer.from(b) : b);
    const ix = (keys, ...data) => new TransactionInstruction({ programId: P.prog, data: buf(concat(...data)),
        keys: keys.map(([k, f = '']) => ({ pubkey: k || P.prog, isSigner: f.includes('s'), isWritable: f.includes('w') })) });   // Anchor: program id = optional account left out
    const str = (s) => { const b = enc(s); return concat(u32(b.length), b); };
    return {
        P,
        init: (h, size, mime, extra, feeTo) => ix([[P.inscription(h), 'w'], [P.counter, 'w'], [P.stats, 'w'], [w, 'sw'], [P.config], [feeTo], [sys]],
            DISC.init, str(mime), u64(size), h, Uint8Array.of(0), extra ? concat(Uint8Array.of(1), str(extra)) : Uint8Array.of(0), Uint8Array.of(0)),
        create: (ins, i, n) => ix([[ins, 'w'], [P.chunk(ins, i), 'w'], [w, 'sw'], [sys]], DISC.create, u32(i), u32(n)),
        write: (ins, i, off, d) => ix([[ins], [P.chunk(ins, i), 'w'], [w, 's'], [null]], DISC.write, u32(i), u32(off), u32(d.length), d),
        seal: (ins, h, feeTo, reward) => ix([[ins, 'w'], [w], [w, 'sw'], [null], [null], [null], [P.config], [feeTo, 'w'], [P.stats, 'w'], reward ? [P.pool, 'w'] : [null], [null], [sys]], DISC.seal, h),
        transfer: (ins, to) => ix([[ins, 'w'], [w, 'sw'], [P.asset(ins), 'w'], [P.assetCol, 'w'], [P.assetAuth], [to], [P.core], [sys]], DISC.transfer, to.toBytes()),
        closeChunk: (ins, i) => ix([[ins, 'w'], [P.chunk(ins, i), 'w'], [w, 's'], [null], [w, 'w'], [P.vaultMeta(w), 'w'], [P.config]], DISC.closeChunk, u32(i)),
        closeFile: (ins) => ix([[ins, 'w'], [P.stats, 'w'], [w, 'sw']], DISC.closeFile),
        pay: (to, lamports) => SystemProgram.transfer({ fromPubkey: w, toPubkey: new PublicKey(to), lamports }),
    };
}

/** Signs, sends and confirms; re-signs on expiry. Every step here is safe to repeat. */
function sender({ rpc, web3, writer }) {
    const { Transaction, ComputeBudgetProgram } = web3;
    let bh = null, at = 0;
    const blockhash = async (fresh) => { if (fresh || !bh || Date.now() - at > 20_000) { bh = (await rpc('getLatestBlockhash', [{ commitment: 'confirmed' }])).value.blockhash; at = Date.now(); } return bh; };
    // One status poll for every transaction in flight, instead of one per transaction.
    const waiting = new Map(); let polling = false;
    const poll = async () => {
        if (polling) return; polling = true;
        while (waiting.size) {
            await new Promise((r) => setTimeout(r, 1000));
            const sigs = [...waiting.keys()].slice(0, 200);
            const st = await rpc('getSignatureStatuses', [sigs]).catch(() => null);
            sigs.forEach((s, i) => {
                const w = waiting.get(s), r = st?.value?.[i];
                if (!w) return;
                if (r?.err) { waiting.delete(s); w.no(Object.assign(new Error(`transaction failed: ${JSON.stringify(r.err)}`), { onChain: true })); }
                else if (r && ['confirmed', 'finalized'].includes(r.confirmationStatus)) { waiting.delete(s); w.yes(s); }
                else if (Date.now() > w.until) { waiting.delete(s); w.no(new Error('not confirmed in time')); }
            });
        }
        polling = false;
    };
    return async function send(ixs, cu, tries = 5) {
        let err;
        for (let t = 0; t < tries; t++) {
            try {
                const tx = new Transaction({ feePayer: writer.publicKey, recentBlockhash: await blockhash(t > 0) });
                if (cu) tx.add(ComputeBudgetProgram.setComputeUnitLimit({ units: cu }));
                tx.add(...ixs); tx.sign(writer);
                let bin = ''; for (const x of tx.serialize()) bin += String.fromCharCode(x);
                const sig = await rpc('sendTransaction', [btoa(bin), { encoding: 'base64', preflightCommitment: 'confirmed', maxRetries: 5 }]);
                return await new Promise((yes, no) => { waiting.set(sig, { yes, no, until: Date.now() + 45_000 }); poll(); });
            } catch (e) {
                err = e;
                if (e.onChain || /custom program error|insufficient|Error processing Instruction/i.test(e.message)) break;
                await new Promise((r) => setTimeout(r, 800 * (t + 1)));
            }
        }
        throw err;
    };
}

async function balance(rpc, key) { const r = await rpc('getBalance', [String(key), { commitment: 'confirmed' }]); if (!Number.isSafeInteger(r?.value)) throw new Error('unreadable answer from the X1 node'); return r.value; }
/** Send everything the writer holds to `to`. The address must end at exactly zero (a leftover below the
 *  rent minimum is refused by the chain), so the fee is asked for instead of assumed. */
async function sweep(B, send, rpc, web3, writer, to) {
    const { Transaction, ComputeBudgetProgram } = web3, CU_PAY = 1000;
    const left = await balance(rpc, writer.publicKey);
    if (left < 50_000) return 0;
    const { blockhash } = (await rpc('getLatestBlockhash', [{ commitment: 'confirmed' }])).value;
    const probe = new Transaction({ feePayer: writer.publicKey, recentBlockhash: blockhash }).add(ComputeBudgetProgram.setComputeUnitLimit({ units: CU_PAY }), B.pay(to, 1));
    let bin = ''; for (const x of probe.serializeMessage()) bin += String.fromCharCode(x);
    const fee = (await rpc('getFeeForMessage', [btoa(bin), { commitment: 'confirmed' }]))?.value;
    if (!Number.isSafeInteger(fee) || fee >= left) throw new Error('could not work out the network fee');
    await send([B.pay(to, left - fee)], CU_PAY);
    return left - fee;
}

/** Where an upload stands: { file, sealed, mine, pieces:[state], funds }. */
export async function vaultUploadState({ bytes, writer, rpc, web3 }) {
    const P = pdas(web3), ins = P.inscription(blake3(bytes));
    const [a, funds] = await Promise.all([account(rpc, ins), balance(rpc, writer.publicKey)]);
    if (!a) return { address: ins.toBase58(), file: null, sealed: false, mine: true, funds };
    const file = decodeInscription(a.data);
    return { address: ins.toBase58(), file, sealed: file.sealed, mine: same(file.owner, writer.publicKey.toBytes()), funds };
}

/**
 * Write `bytes` and hand the sealed file to `finalOwner`. `writer` must already hold the quoted
 * amount. Can be called again after any interruption: it continues from what is on the chain.
 */
export async function writeVaultFile(opts) {
    // A step that timed out may still have landed; starting over reads the chain and carries on.
    for (let t = 1; ; t++) {
        try { return await writeOnce(opts); }
        catch (e) { if (t >= 3 || e.fatal) throw e; await new Promise((r) => setTimeout(r, 2000)); }
    }
}
// `rpc` carries the many small writes and may be a relay's. `readRpc` answers everything a decision
// rests on (above all: is every piece right, before sealing, which can't be undone), so it should be
// a node the relay has no hand in.
async function writeOnce({ bytes, mime = SITE_MIME, extraJson = '', writer, finalOwner, rpc, readRpc = rpc, web3, onProgress = () => {}, parallel = 6 }) {
    const B = builder(web3, writer), { P } = B, send = sender({ rpc, web3, writer }), hash = blake3(bytes), ins = P.inscription(hash);
    const cfg = decodeConfig((await account(readRpc, P.config)).data, web3), n = Math.ceil(bytes.length / CHUNK), to = new web3.PublicKey(finalOwner);
    let st = await vaultUploadState({ bytes, writer, rpc: readRpc, web3 });
    if (st.file && !st.mine && !st.sealed) throw Object.assign(new Error('someone else has started an upload of exactly this content'), { fatal: true });
    if (!st.sealed) {
        if (!st.file) await send([B.init(hash, bytes.length, mime, extraJson, cfg.feeRecipient)], CU.init);
        const have = st.file ? await accounts(readRpc, Array.from({ length: n }, (_, i) => P.chunk(ins, i))) : Array(n).fill(null);
        const total = Math.ceil(bytes.length / WRITE) + n; let done = 0, next = 0;
        const step = (k = 1) => onProgress(Math.min(0.97, (done += k) / total));
        const piece = async (i) => {
            const want = bytes.subarray(i * CHUNK, Math.min(bytes.length, (i + 1) * CHUNK));
            if (!have[i]) await send([B.create(ins, i, want.length)], CU.create);
            step();
            const jobs = [];
            for (let off = 0; off < want.length; off += WRITE) {
                const d = want.subarray(off, off + WRITE);
                if (have[i] && same(have[i].data.subarray(CHUNK_HEADER + off, CHUNK_HEADER + off + d.length), d)) { step(); continue; }
                jobs.push(send([B.write(ins, i, off, d)], CU.write).then(() => step()));
            }
            await Promise.all(jobs);
        };
        await Promise.all(Array.from({ length: Math.min(parallel, n) }, async () => { while (next < n) await piece(next++); }));
        // The program does not check the bytes against the hash; a file sealed with a wrong
        // piece would be permanent and unreadable. So compare before sealing.
        // The reading node may be a moment behind the one that took the writes, hence the retries.
        for (let t = 1; ; t++) {
            const stored = await accounts(readRpc, Array.from({ length: n }, (_, i) => P.chunk(ins, i)));
            if (stored.every((c, i) => { const w = bytes.subarray(i * CHUNK, Math.min(bytes.length, (i + 1) * CHUNK)); return c?.owner === VAULT_PROGRAM && same(c.data.subarray(CHUNK_HEADER, CHUNK_HEADER + w.length), w); })) break;
            if (t >= 5) throw new Error('a piece was not stored correctly; press Finish to repair it');
            await new Promise((r) => setTimeout(r, 2000));
        }
        await send([B.seal(ins, hash, cfg.feeRecipient, cfg.rewardActive)], CU.seal);
        for (let t = 1; !(st = await vaultUploadState({ bytes, writer, rpc: readRpc, web3 })).sealed; t++) {
            if (t >= 5) throw new Error('the last step is not visible on X1 yet');
            await new Promise((r) => setTimeout(r, 2000));
        }
    }
    if (st.sealed && st.mine) await send([B.transfer(ins, to)], CU.transfer);
    let refunded = 0;                   // the file is safe by now; a failed refund can be retried
    for (let t = 1; t <= 3; t++) {
        try { refunded = await sweep(B, send, readRpc, web3, writer, to); break; }
        catch (e) { console.warn('[X1 Vault] refund failed:', e.message); if (t < 3) await new Promise((r) => setTimeout(r, 2000)); }
    }
    onProgress(1);
    return { address: ins.toBase58(), refunded };
}

/** Undo an unfinished upload: close the pieces and the file, send everything back to `to`. */
export async function refundVaultFile({ bytes, writer, to, rpc, readRpc = rpc, web3 }) {
    const B = builder(web3, writer), { P } = B, send = sender({ rpc, web3, writer }), ins = P.inscription(blake3(bytes)), dest = new web3.PublicKey(to);
    const st = await vaultUploadState({ bytes, writer, rpc: readRpc, web3 });
    if (st.sealed && st.mine) throw new Error('this upload is already finished and permanent');
    if (st.file && st.mine) {
        const n = Math.ceil(bytes.length / CHUNK), have = await accounts(readRpc, Array.from({ length: n }, (_, i) => P.chunk(ins, i)));
        for (let i = 0; i < n; i++) if (have[i]) await send([B.closeChunk(ins, i)], CU.close);
        await send([B.closeFile(ins)], CU.close);
        // Wait until the reading node shows it closed; sweeping an older balance would leave money behind.
        for (let t = 1; (await account(readRpc, ins)); t++) { if (t >= 8) throw new Error('the cancellation is not visible on X1 yet; try again in a moment'); await new Promise((r) => setTimeout(r, 1500)); }
    }
    for (let t = 1; ; t++) {   // the balance may still show the pieces as open
        try { return { refunded: await sweep(B, send, readRpc, web3, writer, dest) }; }
        catch (e) { if (t >= 3) throw e; await new Promise((r) => setTimeout(r, 2000)); }
    }
}

/** fetch-based JSON-RPC caller; retries rate limits and network errors. */
export function makeRpc(url, { minGapMs = 0 } = {}) {
    let slot = 0;
    return async function rpc(method, params) {
        let err;
        for (let t = 0; t < 6; t++) {
            const wait = Math.max(0, slot - Date.now()); slot = Math.max(slot, Date.now()) + minGapMs;
            if (wait) await new Promise((r) => setTimeout(r, wait));
            try {
                const res = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }), signal: AbortSignal.timeout(20_000) });
                if (res.status === 429 || res.status >= 500) throw Object.assign(new Error(`X1 node busy (${res.status})`), { again: true });
                const j = await res.json();
                if (j.error) throw new Error(j.error.message + (j.error.data?.logs ? ' | ' + j.error.data.logs.slice(-3).join(' | ') : ''));
                return j.result;
            } catch (e) {
                err = e;
                if (!e.again && !/fetch|network|timeout|abort/i.test(`${e.name} ${e.message}`)) throw e;
                await new Promise((r) => setTimeout(r, Math.min(8000, 700 * 2 ** t)));
            }
        }
        throw err;
    };
}
