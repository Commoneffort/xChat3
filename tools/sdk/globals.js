import { Buffer as B } from 'buffer/';
// buffer 5.x (what web3.js brings) predates the BigInt accessors Node has.
const dv = (b) => new DataView(b.buffer, b.byteOffset, b.byteLength), P = B.prototype;
P.readBigUInt64LE ??= function (o = 0) { return dv(this).getBigUint64(o, true); };
P.readBigInt64LE ??= function (o = 0) { return dv(this).getBigInt64(o, true); };
P.writeBigUInt64LE ??= function (v, o = 0) { dv(this).setBigUint64(o, v, true); return o + 8; };
export const Buffer = B;
export const process = globalThis.process?.versions?.node ? globalThis.process : { env: {}, browser: true };
