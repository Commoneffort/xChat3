# Kryptark SDK

Send and receive end-to-end encrypted, post-quantum messages from your own app. One file, no
dependencies, MIT license. Runs in Node 22+ and in browsers.

```js
import { Kryptark, newSeed, fileStorage } from './kryptark-sdk.mjs';

const seed = process.env.KRYPTARK_SEED;            // made once with newSeed(); keep it like a password
const me = new Kryptark({ seed, name: 'My shop', storage: await fileStorage('./kryptark-seen.json') });

await me.register();                               // once; puts your keys on X1. Free: a faucet pays
me.onMessage(async (m) => {
    console.log(m.from, m.text);
    await m.reply('Got it');
});
await me.connect();
await me.send('alice.x1', 'Your order has shipped');   // or a Kryptark ID
```

Get the file from this folder or from `https://kryptark.com/kryptark-sdk.mjs` and keep a copy in
your project. Don't import it from a URL at run time: this code holds your keys.

## What you get

| | |
|---|---|
| `newSeed()` | A new random identity (base64). Whoever has it is that identity. It can't be reset. |
| `new Kryptark({ seed, relay?, name?, storage? })` | `relay` defaults to `https://kryptark.com`; people on other relays are reached too. |
| `.id` | The public Kryptark ID to hand out. It reveals no wallet. |
| `.register()` | Creates the identity on X1 and registers it. `{ ok, onChain, postQuantum }`; `ok` only when both keys are on X1. Safe to repeat. |
| `.connect()` / `.close()` | Go online and stay online (reconnects by itself). |
| `.onMessage(fn)` | `{ id, from, text, at, postQuantum, reply(text) }` for each verified message. Both signatures (Ed25519 and ML-DSA-65) are required, so `postQuantum` is always true. |
| `.send(to, text)` | `{ id, delivered, queued }`. `delivered`: their app confirmed it (known while you are connected). `queued`: they are offline and get it within 7 days. |
| `.resolve('alice.x1')` | The Kryptark ID a name is linked to, or `null`. |
| `fileStorage(path)`, `browserStorage(key?)` | Remember which messages were already handled. |

Examples: [`examples/notify.mjs`](examples/notify.mjs) (send an alert),
[`examples/bot.mjs`](examples/bot.mjs) (answer messages).

## Read this before you ship

- **Give each running program its own seed.** Two programs with one seed take the connection from
  each other. The SDK stops the first one instead of fighting.
- **Never ask users for their seed, and never ask a wallet to sign the text
  `Kryptark Post-Quantum Identity`.** That signature *is* the user's Kryptark account: whoever has it
  can read all their messages. Give your app its own identity and let users write to it from the
  Kryptark app. (Wallet makers who want to build messaging in: that signature may never leave the
  wallet. Open an issue first.)
- **In a browser page, a seed belongs to that visitor** and any script on your page can read it. Don't
  put your shop's seed in a web page; keep it on your server.
- **Pass `storage` if messages trigger actions.** Without it, a dishonest relay could deliver a
  message from the last 8 days again after you restart.
- **Message text is untrusted input.** `from` is proven by signature, what it says isn't.
- **Names are looked up at the relay.** For payments or anything else that matters, show the ID and store it.
- People you write to see your app with the robot badge, because it is a program.

## What it checks for you

Every contact key is compared with the X1 chain, read from X1's own RPC and not through the
relay. Substituted keys, a withheld post-quantum key or an unreadable chain all stop the send.
Messages carry both an Ed25519 and an ML-DSA-65 signature. The relay sees who writes to whom and when,
never the content.

Not in this version: Arks (group chats), files, calls and message history. It isn't on npm yet.

Changing it: edit `src.js`, run `tools/sdk/build.sh`, run `node agent/test-sdk.mjs`.
