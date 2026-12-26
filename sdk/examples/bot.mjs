// Answer messages. KRYPTARK_SEED=... node bot.mjs
import { Kryptark, fileStorage } from '../kryptark-sdk.mjs';
if (!process.env.KRYPTARK_SEED) { console.log('Run notify.mjs once to create a seed, then: KRYPTARK_SEED=... node bot.mjs'); process.exit(1); }
const bot = new Kryptark({ seed: process.env.KRYPTARK_SEED, name: 'Echo', storage: await fileStorage('./kryptark-seen.json') });
bot.onMessage((m) => m.reply(`You said: ${m.text.slice(0, 1000)}`));
await bot.register();
await bot.connect();
console.log('Online. Write to me at', bot.id);
