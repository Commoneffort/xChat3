/**
 * test-x1id-names.mjs — id.x1.xyz name resolution in the relay (offline, stubbed RPC).
 *
 * Lifts the REAL fetchX1IdOwner / fetchX1nsOwner out of webapp/server.js. Interface was
 * recovered from mainnet (no IDL is published) and checked against live registrations:
 * sampling showed names whose NFT had moved while the record's registrant and the profile
 * owner still named the previous wallet — so ownership MUST come from the NFT holder.
 */
import { readFileSync } from 'fs';
import crypto from 'crypto';
import { PublicKey, Keypair } from '@solana/web3.js';

let pass = 0, fail = 0;
const ok = (label, cond, extra = '') => {
    if (cond) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${label}`); }
    else      { fail++; console.log(`  \x1b[31m✗ ${label}\x1b[0m ${extra}`); }
};

const src = readFileSync(new URL('../webapp/server.js', import.meta.url), 'utf8');
const consts = src.slice(src.indexOf('const X1ID_PROGRAM_ID'), src.indexOf('/** @returns {{found:false}'));
const fnX1 = src.slice(src.indexOf('async function fetchX1IdOwner('), src.indexOf('\nasync function fetchX1nsOwner('));
const fnNs = src.slice(src.indexOf('async function fetchX1nsOwner('), src.indexOf('\n}\n', src.indexOf('async function fetchX1nsOwner(')) + 2);

const NS = 'name1C3cdbLtDgaz3kirvaGnA4qAg8VwBHmh95u56yB';
const PROG = 'x1nscrsvvxzx6z1gmrvjL6FoFyHXWLrvmDCReSFTUoP';
const ROOT = new PublicKey('FPw52fakeqSUu64NrAQc9EmjLh2EXmQM9FvH1ry2mHCw');

function world(label, opt = {}) {
    const hash = crypto.createHash('sha256').update('SPL Name Service' + label).digest();
    const [nameAcct] = PublicKey.findProgramAddressSync([hash, Buffer.alloc(32), ROOT.toBuffer()], new PublicKey(NS));
    const [nftRec] = PublicKey.findProgramAddressSync([Buffer.from('nft'), nameAcct.toBuffer()], new PublicKey(PROG));
    const mint = Keypair.generate().publicKey, registrant = Keypair.generate().publicKey;
    const holder = opt.holder || registrant, holderAta = Keypair.generate().publicKey;
    const nad = Buffer.concat([ROOT.toBuffer(), (opt.nameOwner || nftRec).toBuffer(), Buffer.alloc(32)]);
    const nrd = Buffer.concat([Buffer.from(opt.disc || 'aebe7264b10e5afe', 'hex'), nameAcct.toBuffer(), mint.toBuffer(),
                               registrant.toBuffer(), Buffer.from([label.length + 3, 0, 0, 0]), Buffer.from(label + '.x1')]);
    const acct = (owner, data) => ({ owner, data: [data.toString('base64'), 'base64'] });
    return { registrant, holder, mint, rpc: async ({ method, params }) => {
        if (opt.rpcDown) return { statusCode: 503, body: Buffer.from('') };
        let result;
        if (method === 'getMultipleAccounts') result = { value: [
            opt.noName ? null : acct(opt.nameOwnerProgram || NS, nad),
            opt.noRecord ? null : acct(opt.recordProgram || PROG, nrd)] };
        else if (method === 'getAccountInfo' && params[0] === mint.toBase58())
            result = { value: { data: { parsed: { info: { supply: opt.supply || '1', decimals: 0 } } } } };
        else if (method === 'getTokenLargestAccounts')
            result = { value: [{ address: holderAta.toBase58(), amount: opt.holderAmount || '1' }] };
        else if (method === 'getAccountInfo' && params[0] === holderAta.toBase58())
            result = { value: { data: { parsed: { info: { mint: mint.toBase58(), owner: holder.toBase58(), tokenAmount: { amount: '1' } } } } } };
        return { statusCode: 200, body: Buffer.from(JSON.stringify({ result })) };
    } };
}

function load(rpc) {
    const warn = console.warn; console.warn = () => {};
    const f = new Function('PublicKey', 'crypto', 'Buffer', 'internalRpc', 'X1_TLD_ROOTS', 'proxyFetch', 'isPrivateUrl', 'X1NS_API',
        'b58decodeServer', '_b58Encode', 'SPL_NAME_SERVICE_ID',
        consts + fnX1 + '\n' + fnNs + '\nreturn { fetchX1IdOwner, fetchX1nsOwner };')(
        PublicKey, crypto, Buffer, rpc, {}, async () => { throw new Error('X1NS must not be consulted'); },
        () => false, 'https://x', () => Buffer.alloc(32), () => '', NS);
    return { ...f, restore: () => { console.warn = warn; } };
}

console.log('\n[1] ownership follows the NFT');
{
    const w = world('alice'); const f = load(w.rpc);
    const r = await f.fetchX1IdOwner('alice.x1');
    ok('a registered name resolves to the NFT holder', r.found && r.owner === w.holder.toBase58() && r.mint === w.mint.toBase58());
    ok('case-insensitive', (await f.fetchX1IdOwner('ALICE.x1')).owner === w.holder.toBase58());
    f.restore();
}
{
    const buyer = Keypair.generate().publicKey; const w = world('sold', { holder: buyer }); const f = load(w.rpc);
    const r = await f.fetchX1IdOwner('sold.x1');
    ok('a SOLD name resolves to the buyer, not the stale registrant', r.owner === buyer.toBase58() && r.owner !== w.registrant.toBase58());
    ok('claim-name path (fetchX1nsOwner) also returns the buyer', (await f.fetchX1nsOwner('sold.x1')) === buyer.toBase58());
    f.restore();
}

console.log('\n[2] forged or foreign accounts are not names');
for (const [label, opt] of [
    ['no name account', { noName: true }],
    ['name account not owned by the name service', { nameOwnerProgram: Keypair.generate().publicKey.toBase58() }],
    ['name not wrapped by the id.x1.xyz record', { nameOwner: Keypair.generate().publicKey }],
    ['record owned by another program', { recordProgram: Keypair.generate().publicKey.toBase58() }],
    ['no nft record', { noRecord: true }],
]) {
    const f = load(world('x', opt).rpc);
    ok(`${label} → not found`, (await f.fetchX1IdOwner('x.x1')).found === false); f.restore();
}
{ const f = load(world('x').rpc); ok('non-.x1 TLDs are not id.x1.xyz names', (await f.fetchX1IdOwner('x.xnt')).found === false); f.restore(); }

console.log('\n[3] anything ambiguous fails closed');
for (const [label, opt] of [
    ['wrong record discriminator', { disc: '0000000000000000' }],
    ['mint supply is not 1', { supply: '2' }],
    ['largest holder does not hold the token', { holderAmount: '0' }],
    ['RPC unavailable', { rpcDown: true }],
]) {
    const f = load(world('y', opt).rpc);
    let threw = false; try { await f.fetchX1IdOwner('y.x1'); } catch { threw = true; }
    ok(`${label} → throws`, threw);
    ok(`${label} → claim-name gets null, and X1NS is NOT consulted as a fallback`, (await f.fetchX1nsOwner('y.x1')) === null);
    f.restore();
}

console.log(`\n${pass} passed, ${fail} failed`);
if (fail) process.exit(1);
