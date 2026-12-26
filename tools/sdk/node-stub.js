// Node modules agent-identity.js imports for its seed FILE helpers, which the SDK never calls.
const no = () => { throw new Error('not available in the SDK'); };
export const readFileSync = no, writeFileSync = no, existsSync = () => false, mkdirSync = no, dirname = no;
export const randomBytes = (n) => globalThis.crypto.getRandomValues(new Uint8Array(n));
