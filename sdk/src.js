/**
 * Kryptark SDK — send and receive end-to-end encrypted, post-quantum messages from any app.
 *
 * Works in Node 22+ and in browsers. The bundled file is sdk/kryptark-sdk.mjs (built by
 * tools/sdk/build.sh from this source). See sdk/README.md.
 *
 * It speaks exactly the protocol of the Kryptark app and shares its crypto code. Every key a
 * relay serves is checked against the X1 chain, read from X1's own RPC and not through the
 * relay; anything that doesn't match, or can't be checked, is refused.
 */
import { deriveAgentIdentity, generateSeed, registerAgentIdentity } from '../agent/agent-identity.js';
import { lookupIdentityAnchor, lookupPqSigningAnchor } from '../agent/agent-anchor.js';
import {
    xchatEncapsulate, xchatDecapsulate, computeMatchTag, tagsEqual, encryptPayload, decryptPayload,
    signContent, signContentPQ, verifyContentHybrid, deriveMlDsaKeypair, mlDsaKeyHash, computeKeyHash,
    buildAuthChallengeDigest, signAuthChallengePQ, signRaw, b64encode, b64decode, b58encode, b58decode,
} from '../webapp/public/xchat-pq-crypto.js';

export const VERSION = '0.1.0';
export const DEFAULT_RELAY = 'https://kryptark.com';
const ID_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;
const NAME_RE = /^[a-z0-9][a-z0-9-]*\.(x1|xnt|xen)$/i;
const MAX_TEXT = 100_000, SEEN_CAP = 5000, DAY = 86_400_000;

/** A new random identity seed. Whoever holds it IS the identity: store it like a password. */
export const newSeed = () => b64encode(generateSeed());

function relayUrls(relay) {
    const u = new URL(/^https?:\/\//.test(relay) ? relay : `https://${relay}`);
    if (u.protocol !== 'https:' && !/^(localhost|127\.0\.0\.1|(.+\.)?localtest\.me)$/.test(u.hostname)) throw new Error('The relay must use https');
    return { api: u.origin, domain: u.host, ws: `${u.protocol === 'https:' ? 'wss' : 'ws'}://${u.host}/ws` };
}

export class Kryptark {
    #id; #relay; #ws = null; #want = false; #retry = 0; #acks = new Map(); #keys = new Map(); #handlers = new Set(); #seen; #storage; #name; #jobs = Promise.resolve(); #greeted;

    /**
     * @param {object}  o
     * @param {string}  o.seed      from newSeed() (base64)
     * @param {string} [o.relay]    default https://kryptark.com
     * @param {string} [o.name]     shown to people you write to
     * @param {{get():Promise<string|null>|string|null, set(s:string):any}} [o.storage]
     *        remembers which messages were already handled. Without it, a relay could deliver a
     *        message from the last 8 days again after a restart. Give one if messages trigger actions.
     */
    constructor({ seed, relay = DEFAULT_RELAY, name = '', storage = null } = {}) {
        const raw = typeof seed === 'string' ? b64decode(seed) : seed;
        if (!(raw instanceof Uint8Array) || raw.length !== 32) throw new Error('seed must be 32 bytes (use newSeed())');
        this.#id = deriveAgentIdentity(raw);
        this.#relay = relayUrls(relay);
        this.#name = String(name).replace(/[\u0000-\u001f\u007f]/g, '').slice(0, 60);
        this.#storage = storage;
    }

    /** Your public Kryptark ID. Give this to people; it reveals no wallet. */
    get id() { return this.#id.contactIdB58; }
    get connected() { return this.#ws?.authed === true; }

    /**
     * Create the identity on X1 and register it with the relay. Needed once; repeating it is
     * harmless. A one-time faucet claim pays for it. Resolves to { ok, onChain, postQuantum };
     * ok only when the relay knows the identity AND both its keys are recorded on X1.
     */
    async register() {
        const ok = await registerAgentIdentity(this.#id, this.#relay.api, this.#relay.domain);
        const at = { apiBase: this.#relay.api, contactId: this.#id.contactId };
        const [a, pq] = await Promise.all([lookupIdentityAnchor(at), lookupPqSigningAnchor(at)]);
        const r = {
            onChain: !!a && b64encode(a.keyHash) === b64encode(this.#id.keyHash),
            postQuantum: pq.found && pq.version === 2 && b64encode(pq.keyHash) === b64encode(mlDsaKeyHash(deriveMlDsaKeypair(this.#id.signPrivKey).mlDsaPubKey)),
        };
        return { ok: !!ok && r.onChain && r.postQuantum, ...r };
    }

    /**
     * Look up an X1 name (alice.x1). NOTE: the name → ID answer comes from the relay. For
     * anything that matters, show the ID to the user or store it after the first contact.
     */
    async resolve(name) {
        if (!NAME_RE.test(name)) throw new Error('not an X1 name');
        const r = await fetch(`${this.#relay.api}/api/identity/resolve-name/${encodeURIComponent(name.toLowerCase())}`, { signal: AbortSignal.timeout(10_000) });
        if (r.status === 404) return null;
        if (!r.ok) throw new Error(`relay answered ${r.status}`);
        const { contactId } = await r.json();
        return ID_RE.test(contactId || '') ? contactId : null;
    }

    async #contact(id) {
        const hit = this.#keys.get(id);
        if (hit && Date.now() - hit.at < 10 * 60_000) return hit;
        const r = await fetch(`${this.#relay.api}/api/identity/contact/${encodeURIComponent(id)}`, { signal: AbortSignal.timeout(10_000) });
        if (!r.ok) throw new Error(`relay answered ${r.status}`);
        const d = await r.json();
        if (!d.mlKemPubKey || !d.signPubKey) throw new Error('nobody with this ID is known to the relay');
        const mlKemPubKey = b64decode(d.mlKemPubKey || ''), signPubKey = b64decode(d.signPubKey || '');
        const at = { apiBase: this.#relay.api, contactId: b58decode(id) };
        const [anchor, pq] = await Promise.all([lookupIdentityAnchor(at), lookupPqSigningAnchor(at)]);   // throws when the chain can't be read
        if (!anchor) throw new Error('this identity is not registered on X1; its keys cannot be checked');
        if (b64encode(computeKeyHash(mlKemPubKey, signPubKey)) !== b64encode(anchor.keyHash)) throw new Error('the relay served keys that do not match X1');
        let mlDsaPubKey = d.mlDsaPubKey ? b64decode(d.mlDsaPubKey) : null;
        if (mlDsaPubKey?.length !== 1952) mlDsaPubKey = null;
        if (pq.found && (!mlDsaPubKey || b64encode(mlDsaKeyHash(mlDsaPubKey)) !== b64encode(pq.keyHash))) throw new Error('the relay served a post-quantum key that does not match X1');
        const c = { mlKemPubKey, signPubKey, mlDsaPubKey, relayDomain: d.relayDomain || null, at: Date.now() };
        if (this.#keys.size > 2000) this.#keys.delete(this.#keys.keys().next().value);
        if (mlDsaPubKey) this.#keys.set(id, c);   // without one their messages are refused: look again next time
        return c;
    }

    /**
     * Send a message to a Kryptark ID or X1 name.
     * Resolves to { id, delivered, queued }: delivered = their app confirmed it (only known while
     * you are connected), queued = they are offline and get it when they return (up to 7 days).
     */
    async send(to, text) {
        text = String(text);
        if (!text || text.length > MAX_TEXT) throw new Error(`text must be 1 to ${MAX_TEXT} characters`);
        if (/^__[A-Z_]+__:/.test(text)) throw new Error('this text would be read as an app command');
        if (NAME_RE.test(to)) { const id = await this.resolve(to); if (!id) throw new Error(`${to} is not linked to a Kryptark account`); to = id; }
        if (!ID_RE.test(to)) throw new Error('not a Kryptark ID');
        if (to === this.id) throw new Error('cannot send to yourself');
        this.#greeted ??= new Set();
        if (this.#name && !this.#greeted.has(to)) { this.#greeted.add(to); await this.#sendRaw(to, `__NAME__:${this.#name}`, true).catch(() => {}); await this.#sendRaw(to, '__AGENT__:1', true).catch(() => {}); }
        return this.#sendRaw(to, text);
    }

    async #sendRaw(to, content, quiet = false) {
        const c = await this.#contact(to), me = this.#id;
        const { kemCt, sharedSecret } = xchatEncapsulate(c.mlKemPubKey);
        const timestamp = Date.now(), mid = timestamp.toString(36) + b58encode(crypto.getRandomValues(new Uint8Array(9))), bind = b58decode(to);
        const payload = { from: this.id, type: 'text', content, timestamp, mid,
            sig: signContent(me.signPrivKey, content, timestamp, bind),
            sig2: signContentPQ(deriveMlDsaKeypair(me.signPrivKey).mlDsaSecretKey, content, timestamp, bind) };
        const body = JSON.stringify({ to, type: 'pq_message', id: mid, from: this.id, kemCt: b64encode(kemCt), blob: b64encode(encryptPayload(sharedSecret, payload)),
            matchTag: b64encode(computeMatchTag(sharedSecret)), timestamp, ...(quiet ? { quiet: true } : {}), ...(c.relayDomain ? { toRelay: c.relayDomain } : {}) });
        const post = async () => {
            for (let t = 0; ; t++) {
                const r = await fetch(`${this.#relay.api}/api/relay`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body, signal: AbortSignal.timeout(20_000) });
                if (r.status === 429 && t < 3) { await new Promise((x) => setTimeout(x, 1000 * 2 ** t)); continue; }
                if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || `relay answered ${r.status}`);
                return r.json();
            }
        };
        // "delivered" from the relay only means their connection looked open. Their app's own
        // confirmation is what counts; without one, send the same message once more (they ignore
        // duplicates).
        const acked = () => new Promise((yes) => { const t = setTimeout(() => { this.#acks.delete(mid); yes(false); }, 6000); this.#acks.set(mid, () => { clearTimeout(t); this.#acks.delete(mid); yes(true); }); });
        let ack = this.connected ? acked() : null, r = await post();
        if (r.delivered && ack && !await ack) { ack = acked(); r = await post(); if (r.delivered) return { id: mid, delivered: await ack, queued: false }; }
        if (!r.delivered && !r.queued) throw new Error('the relay could not deliver or store the message');
        return { id: mid, delivered: !!r.delivered, queued: !!r.queued };
    }

    /**
     * Called with { id, from, text, at, postQuantum, reply(text) } for every verified direct
     * message. `from` is proven by an Ed25519 and an ML-DSA-65 signature; a message without both is
     * dropped (so postQuantum is always true). Treat `text` as untrusted input. Returns a
     * function that removes the handler. Ark (group) messages are not delivered by this version.
     */
    onMessage(fn) { this.#handlers.add(fn); return () => this.#handlers.delete(fn); }

    /** Go online: receive waiting and new messages, and reconnect by itself until close(). */
    async connect() {
        if (this.#want) return;
        if (!this.#seen) {
            let saved = []; const s = await this.#storage?.get();
            if (s) saved = JSON.parse(s);   // unreadable storage must not silently switch replay protection off
            this.#seen = new Set(saved);
            if (!this.#storage) console.warn('[Kryptark] no storage given: after a restart, messages from the last 8 days could be delivered again');
        }
        this.#want = true;
        try { await this.#open(); } catch (e) { this.#want = false; throw e; }
    }

    #open() {
        return new Promise((yes, no) => {
            const ws = new WebSocket(`${this.#relay.ws}?contactId=${encodeURIComponent(this.id)}`), key = this.#id.signPrivKey; this.#ws = ws; ws.authed = false;
            const timer = setTimeout(() => { if (!ws.authed) ws.close(); }, 15_000);
            ws.onmessage = ({ data }) => {
                let m; try { m = JSON.parse(data); } catch { return; }
                if (m.type === 'auth_challenge') {
                    const nonce = b64decode(m.nonce), dsa = deriveMlDsaKeypair(key);
                    ws.send(JSON.stringify({ type: 'auth_response', sig: b64encode(signRaw(key, buildAuthChallengeDigest(nonce))), sig2: signAuthChallengePQ(dsa.mlDsaSecretKey, nonce), mlDsaPubKey: b64encode(dsa.mlDsaPubKey) }));
                } else if (m.type === 'auth_success') { ws.authed = true; this.#retry = 0; clearTimeout(timer); yes(); }
                else if (m.type === 'delivery_ack') this.#acks.get(m.ackFor)?.();
                else if (m.type === 'pq_message') this.#jobs = this.#jobs.then(() => this.#receive(m)).catch((e) => console.warn('[Kryptark] dropped a message:', e.message));
            };
            ws.onclose = (e) => {
                clearTimeout(timer); const was = ws.authed; ws.authed = false;
                no(new Error(/unknown contactid/i.test(e.reason) ? 'not registered on this relay: call register() first' : `connection closed (${e.code}${e.reason ? ' ' + e.reason : ''})`));
                if (!this.#want || this.#ws !== ws) return;
                // Another program using the same seed took the connection. Taking it back would
                // start an endless fight in which both lose messages.
                if (was && e.code === 1001 && /replaced/i.test(e.reason)) { this.#want = false; console.warn('[Kryptark] this identity connected somewhere else; stopped here. Use one seed per running program.'); return; }
                if (was || this.#retry) setTimeout(() => { if (this.#want) this.#open().catch(() => {}); }, Math.min(60_000, 1000 * 2 ** this.#retry++));
            };
            ws.onerror = () => {};
        });
    }

    async #receive(m) {
        const me = this.#id, shared = xchatDecapsulate(b64decode(m.kemCt), me.mlKemSecretKey);
        if (!tagsEqual(computeMatchTag(shared), b64decode(m.matchTag))) return;
        const p = decryptPayload(shared, b64decode(m.blob)), from = p?.from;
        if (!ID_RE.test(from || '') || from === this.id) return;
        const c = await this.#contact(from), group = typeof p.groupId === 'string' ? p.groupId : null;
        const v = verifyContentHybrid(c, p, p.content || '', p.timestamp, group ? b58decode(group) : me.contactId);
        if (!v.ok) throw new Error(`signature check failed (${v.reason})`);
        if (typeof m.id === 'string') fetch(`${this.#relay.api}/api/relay`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ to: from, type: 'delivery_ack', ackFor: m.id }) }).catch(() => {});
        const at = Number(p.timestamp);
        if (typeof p.mid !== 'string' || !p.mid || p.mid.length > 128 || this.#seen.has(p.mid)) return;
        if (!Number.isFinite(at) || at < Date.now() - 8 * DAY || at > Date.now() + DAY) throw new Error('outside the replay window');
        this.#seen.add(p.mid);
        while (this.#seen.size > SEEN_CAP) this.#seen.delete(this.#seen.values().next().value);
        await this.#storage?.set(JSON.stringify([...this.#seen]));   // before acting on it
        const text = String(p.content || '');
        if (group || !text || /^__[A-Z_]+__:/.test(text)) return;     // Arks and app-internal messages
        const msg = { id: p.mid, from, text, at, postQuantum: v.pq, reply: (t) => this.send(from, t) };
        for (const h of this.#handlers) Promise.resolve().then(() => h(msg)).catch((e) => console.error('[Kryptark] your message handler failed:', e));
    }

    close() { this.#want = false; try { this.#ws?.close(1000); } catch (_) {} this.#ws = null; }
}

/** Storage in a file (Node). */
export async function fileStorage(path) {
    const fs = await import(/* node only */ 'node:fs/promises');
    return {
        get: async () => { try { return await fs.readFile(path, 'utf8'); } catch (e) { if (e.code === 'ENOENT') return null; throw e; } },
        set: async (s) => { await fs.writeFile(`${path}.tmp`, s, { mode: 0o600 }); await fs.rename(`${path}.tmp`, path); },
    };
}
/** Storage in the browser. */
export const browserStorage = (key = 'kryptark-sdk-seen') => ({ get: () => localStorage.getItem(key), set: (s) => localStorage.setItem(key, s) });
