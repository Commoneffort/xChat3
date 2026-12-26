// Send one message. First run creates an identity and prints its seed.
//   node notify.mjs <Kryptark ID or name.x1> "text"
import { Kryptark, newSeed } from '../kryptark-sdk.mjs';
const [to, text] = process.argv.slice(2);
if (!to || !text) { console.log('usage: node notify.mjs <ID or name.x1> "text"'); process.exit(1); }
let seed = process.env.KRYPTARK_SEED;
if (!seed) { seed = newSeed(); console.error(`New identity. Keep this secret and set it next time:\n  export KRYPTARK_SEED=${seed}`); }
const me = new Kryptark({ seed, name: 'Notifier' });
if (!process.env.KRYPTARK_SEED) { const r = await me.register(); if (!r.ok) throw new Error('could not register: ' + JSON.stringify(r)); }
console.log(await me.send(to, text));
