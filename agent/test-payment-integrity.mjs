/**
 * test-payment-integrity.mjs — a payment card must not vouch for an unverified claim, and
 * the amount sent must equal the amount shown.
 *
 * A `__PAYMENT_CONFIRM__:` message is an ordinary chat message. Its signature proves who
 * SENT it and nothing about whether the payment happened — every field is chosen by the
 * sender. Rendering "Payment Received — 1000 XNT" straight from it makes the recipient's
 * own client vouch for an attacker's assertion, in exactly the situations payments matter
 * (trading, settling up, anything where one side acts on the other having paid).
 *
 * Lifts the real functions out of xchat.js. No network, no browser.
 */
import { readFileSync } from 'fs';

const src = readFileSync(new URL('../webapp/public/xchat.js', import.meta.url), 'utf8');

let pass = 0, fail = 0;
const t = (n, c, extra = '') => { c ? (pass++, console.log('  ✓', n, extra)) : (fail++, console.log('  ✗', n, extra)); };

function cut(name) {
    const i = src.indexOf(`function ${name}(`);
    if (i === -1) throw new Error(`not found: ${name}`);
    const j = src.indexOf('{', i);
    let d = 0;
    for (let k = j; k < src.length; k++) {
        if (src[k] === '{') d++;
        else if (src[k] === '}' && --d === 0) return src.slice(i, k + 1);
    }
    throw new Error('unbalanced body');
}

console.log('\n[1] amount conversion refuses anything not exactly representable');
{
    const xntToLamports = new Function(`${cut('xntToLamports')}; return xntToLamports;`)();
    t('a normal amount converts exactly', xntToLamports(1.5) === 1_500_000_000);
    t('the smallest unit survives', xntToLamports(0.000000001) === 1);
    t('zero is refused', xntToLamports(0) === null);
    t('negative is refused', xntToLamports(-5) === null);
    t('NaN is refused (parseFloat of a non-number)', xntToLamports(NaN) === null);
    // parseFloat("Infinity") is Infinity and passes a bare `> 0` check, which is how it
    // reached the transfer builder before.
    t('Infinity is refused', xntToLamports(Infinity) === null);
    // Beyond ~9.007e6 XNT the lamport count leaves the exact-integer range, so the number
    // transferred stops matching the number displayed.
    t('an amount past the exact-integer range is refused',
      xntToLamports(10_000_000) === null, '10,000,000 XNT -> 1e16 lamports');
    t('just inside the range still works', Number.isSafeInteger(xntToLamports(9_000_000)));
}

console.log('\n[2] the send path uses the guard (not a raw multiply)');
{
    const send = cut('sendDirectXNT');
    t('sendDirectXNT converts via xntToLamports', /const lamports = xntToLamports\(amountXnt\)/.test(send));
    t('  …and bails out when it returns null', /lamports === null/.test(send));
    t('no raw Math.round(amountXnt * 1_000_000_000) remains in the send path',
      !/Math\.round\(amountXnt \* 1_000_000_000\)/.test(send));
    t('the confirm message reports the SAME lamports that were transferred',
      /amount: BigInt\(lamports\)\.toString\(\)/.test(send));
}

console.log('\n[3] an incoming payment is unverified until the chain agrees');
{
    const body = cut('paymentVerifyState');
    const calls = [];
    const mk = (claimed = [], cache = new Map()) => {
        const state = { claimedStealthTxs: new Set(claimed) };
        const fn = new Function('state', '_payVerifyCache', 'verifyIncomingPayment',
            `${body}; return paymentVerifyState;`);
        return fn(state, cache, (c) => calls.push(c.txSignature));
    };

    t('a fresh incoming payment starts as pending, never "received"',
      mk()({ txSignature: 'sig1', amount: '1', stealthAddress: 'a' }) === 'pending');
    t('  …and it kicks off exactly one verification', calls.length === 1);

    calls.length = 0;
    const cache = new Map();
    const f = mk([], cache);
    const conf = { txSignature: 'sig2', amount: '1', stealthAddress: 'a' };
    f(conf); f(conf); f(conf);
    t('repeated renders do not re-fire verification (no render loop)', calls.length === 1,
      `fired ${calls.length}x`);

    cache.set('sig3', 'ok');
    t('a chain-confirmed payment reads ok', mk([], cache)({ txSignature: 'sig3' }) === 'ok');
    cache.set('sig4', 'unconfirmed');
    t('a payment absent from the chain reads unconfirmed',
      mk([], cache)({ txSignature: 'sig4' }) === 'unconfirmed');

    // Sweeping the stealth address empties it, so a balance-based check would flip every
    // genuinely claimed payment back to "fake". Already-claimed must short-circuit to ok.
    t('an already-claimed payment stays verified after the sweep',
      mk(['sig5'])({ txSignature: 'sig5' }) === 'ok');
    t('a placeholder signature is never treated as verified',
      mk()({ txSignature: 'pending' }) === 'unconfirmed');
}

console.log('\n[4] the card label follows the verification state');
{
    // Anchor inside renderMessageContent first: '__PAYMENT_CONFIRM__:' also appears in
    // getMessagePreview and elsewhere, and a bare indexOf lands on the earliest of those —
    // slicing a region that contains none of the card markup, so every assertion below
    // would fail for the wrong reason.
    const rmc = src.indexOf('function renderMessageContent(');
    if (rmc === -1) throw new Error('renderMessageContent not found');
    const start = src.indexOf("if (content.startsWith('__PAYMENT_CONFIRM__:'))", rmc);
    const end = src.indexOf("if (content.startsWith('__PAYMENT_CANCEL__:'))", start);
    if (start === -1 || end === -1) throw new Error('payment-confirm card block not found');
    const render = src.slice(start, end);
    t('an outgoing card is not gated on verification (we know we sent it)',
      /isSent \? 'ok' : paymentVerifyState\(conf\)/.test(render));
    t('"Payment Received" appears only in the ok branch',
      /vstate === 'ok'\s*\?\s*'Payment Received'/.test(render));
    t('an unconfirmed card says so instead of claiming receipt',
      /'Payment claimed · unconfirmed'/.test(render));
    t('  …and carries a warning not to act on it', /unverifiedNote/.test(render)
      && /Do not treat this as paid/.test(render));
    t('the warning is actually rendered into the card', /\$\{unverifiedNote\}/.test(render));
    // Regression guard: the explorer link is attacker-supplied.
    t('the explorer URL is still passed through safeUrl (blocks javascript:)',
      /data-explorer-url="\$\{escapeHtml\(safeUrl\(explorerUrl\)\)\}"/.test(render));
}

console.log('\n[5] the claim path can only ever pay the user themselves');
{
    const claim = src.slice(src.indexOf('window.claimStealthPayment'),
                            src.indexOf('window.cancelPayment'));
    t('the stealth key is derived from OUR OWN identity key',
      /claimStealthAddress\(state\.pqIdentity\.signPrivKey, ephX25519Pub\)/.test(claim));
    t('a mismatched stealth address is refused',
      /Stealth address mismatch/.test(claim));
    t('the destination is our own wallet, never a value from the message',
      /new PublicKey\(state\.wallet\)/.test(claim) && !/conf\.(destination|to|recipient)/.test(claim));
    t('the swept amount comes from the real on-chain balance, not conf.amount',
      /balance - actualFee/.test(claim) && !/lamports:\s*BigInt\(conf\.amount\)/.test(claim));
}

console.log('\n[6] the receipt attestation is hybrid, not Ed25519-only');
{
    // A downloadable receipt is the longest-lived artifact this protocol produces: its
    // whole purpose is being verifiable later, possibly years later, to a third party who
    // was never in the conversation. That makes an Ed25519-only attestation the weakest
    // thing in the document — an adversary who keeps a receipt and later breaks Ed25519
    // could forge a different one bearing the same identity.
    const { deriveMlDsaKeypair, signReceipt, signReceiptPQ, verifyReceiptPQ, mlDsaKeyHash,
            b64decode, MLDSA_SIG_LEN, signContentPQ, verifyContentPQ }
        = await import('../webapp/public/xchat-pq-crypto.js');
    const crypto = (await import('crypto')).default;

    const signPriv = new Uint8Array(crypto.randomBytes(32));
    const { mlDsaPubKey, mlDsaSecretKey } = deriveMlDsaKeypair(signPriv);
    const receipt = { txSignature: 'abc', amount: '100000000', memo: 'test', paidAt: 1754500000000 };
    const pqSig = signReceiptPQ(mlDsaSecretKey, receipt);

    t('Ed25519 attestation still produced', signReceipt(signPriv, receipt).length === 64);
    t('ML-DSA-65 attestation produced', b64decode(pqSig).length === MLDSA_SIG_LEN);
    t('  …and verifies', verifyReceiptPQ(mlDsaPubKey, pqSig, receipt));
    t('a tampered amount breaks it', !verifyReceiptPQ(mlDsaPubKey, pqSig, { ...receipt, amount: '999' }));
    t('another identity cannot verify as us',
      !verifyReceiptPQ(deriveMlDsaKeypair(new Uint8Array(crypto.randomBytes(32))).mlDsaPubKey, pqSig, receipt));

    // Domain separation: a receipt signature must not be replayable as a message signature
    // or vice versa, or one signing purpose becomes an oracle for another.
    const bind = new Uint8Array(32).fill(9);
    t('a message signature does not verify as a receipt',
      !verifyReceiptPQ(mlDsaPubKey, signContentPQ(mlDsaSecretKey, 'hi', 1, bind), receipt));
    t('a receipt signature does not verify as a message',
      !verifyContentPQ(mlDsaPubKey, pqSig, 'hi', 1, bind));

    // The receipt prints the key hash so a verifier can check it against the chain.
    t('the printed key hash is the on-chain commitment value', mlDsaKeyHash(mlDsaPubKey).length === 32);

    const src2 = readFileSync(new URL('../webapp/public/xchat.js', import.meta.url), 'utf8');
    t('both attestation blocks emit the PQ rows',
      (src2.match(/pqAttestationRows\(/g) || []).length >= 3, 'helper + 2 call sites');
    t('the receipt header no longer claims Ed25519-only',
      /hybrid Ed25519 \+ ML-DSA-65 attestation/.test(src2) && !/\(Ed25519 attestation\)/.test(src2));
    t('the verify instructions say BOTH must pass', /BOTH must pass/.test(src2));
}

console.log('\n[9] the Explorer link never comes from the sender-written confirmation');
{
    const txExplorerUrl = new Function(`${cut('txExplorerUrl')}; return txExplorerUrl;`)();
    const sig = '5' + 'K'.repeat(86);
    t('a real signature yields the canonical explorer URL',
      txExplorerUrl(sig) === `https://explorer.x1.xyz/tx/${sig}`);
    t('a non-base58 / HTML "signature" yields no link',
      txExplorerUrl('<img src=x onerror=alert(1)>') === null && txExplorerUrl('pending') === null);
    t('a missing signature yields no link', txExplorerUrl(undefined) === null);

    const card = cut('renderMessageContent');
    t('the payment card ignores conf.explorerUrl',
      !/conf\.explorerUrl/.test(card) && /txExplorerUrl\(conf\.txSignature\)/.test(card));
    const rcpt = src.slice(src.indexOf('window.downloadPaymentReceipt = function('), src.indexOf('window.downloadPaymentReceipt = function(') + 12000);
    t('the receipt ignores conf.explorerUrl', !/conf\.explorerUrl/.test(rcpt));
    t('the receipt escapes the signature it prints',
      /tx1Sig\s*=\s*escapeHtml\(conf\.txSignature/.test(rcpt));
}

console.log(`\n${pass}/${pass + fail} checks passed`);
process.exit(fail ? 1 : 0);
