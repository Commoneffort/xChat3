/**
 * xchat-push.js — "you have a message" notifications, for phones and desktops.
 *
 * Off until the user turns it on. Two parts:
 *  - app open but not in view: the page itself shows the notification;
 *  - app closed: the relay asks the browser's push service (run by Google, Mozilla, Apple or
 *    Microsoft) to wake the service worker, with an EMPTY push. No sender, no text, no count
 *    leaves the relay — it cannot read them anyway.
 * The notification always says the same thing; who wrote is only visible inside the app.
 */
const KEY = 'xchat-notify-';               // + contactId -> '1'
let ctx = null;                            // { contactId(), api(), sign(purpose, bytes) }
export function initPush(c) { ctx = c; }

export const notifySupported = () => 'Notification' in window && 'serviceWorker' in navigator;
const canPush = () => 'PushManager' in window;
export const notifyEnabled = () => {
    const id = ctx?.contactId(); if (!id || !notifySupported()) return false;
    return localStorage.getItem(KEY + id) === '1' && Notification.permission === 'granted';
};
const b64url = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
const same = (a, b) => a && b && a.length === b.length && a.every((x, i) => x === b[i]);

async function post(path, purpose, endpoint) {
    const contactId = ctx.contactId(), timestamp = Math.floor(Date.now() / 1000);
    const { sig, sig2 } = ctx.sign(purpose, new TextEncoder().encode(`${purpose}:${contactId}:${timestamp}:${endpoint}`));
    const r = await fetch(`${ctx.api()}/api/push/${path}`, { method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ contactId, timestamp, endpoint, sig, sig2 }), signal: AbortSignal.timeout(10_000) });
    if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || `relay answered ${r.status}`);
}

/** Make this device's subscription match the relay in use. Safe to call on every sign-in. */
export async function syncPush() {
    if (!notifyEnabled() || !canPush()) return false;
    const reg = await Promise.race([navigator.serviceWorker.ready, new Promise((_, no) => setTimeout(() => no(new Error('the app is not installed in this browser yet; reload and try again')), 10_000))]);
    const r = await fetch(`${ctx.api()}/api/push/key`, { signal: AbortSignal.timeout(10_000) });
    if (!r.ok) throw new Error('this relay does not offer notifications');
    const key = b64url((await r.json()).key);
    let sub = await reg.pushManager.getSubscription();
    if (sub && !same(new Uint8Array(sub.options.applicationServerKey || []), key)) { await sub.unsubscribe(); sub = null; }   // another relay's
    if (!sub) sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: key });
    await post('subscribe', 'push-subscribe', sub.endpoint);
    return true;
}

/** Turn on. Returns { ok, closed } (closed = also works while the app is closed) or { ok:false, why }. */
export async function enableNotify() {
    const ios = /iPad|iPhone|iPod/.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
    if (!notifySupported()) return { ok: false, why: ios ? 'On iPhone and iPad, first add Kryptark to your Home Screen (Share, then Add to Home Screen) and open it from there. Needs iOS 16.4 or newer.' : 'This browser does not support notifications.' };
    const p = await Notification.requestPermission();
    if (p !== 'granted') return { ok: false, why: p === 'denied' ? 'Notifications are blocked for this site. Allow them in your browser\'s site settings, then try again.' : 'Notifications were not allowed.' };
    localStorage.setItem(KEY + ctx.contactId(), '1');
    try { return { ok: true, closed: await syncPush() }; }
    catch (e) { console.warn('[Push]', e.message); return { ok: true, closed: false, why: e.message }; }
}

/** Turn off (also on logout): this device stops being woken for this account. */
export async function disableNotify() {
    const id = ctx?.contactId(); if (!id) return;
    const was = localStorage.getItem(KEY + id) === '1';
    localStorage.removeItem(KEY + id);
    if (!was || !notifySupported() || !canPush()) return;
    try {
        const sub = await (await navigator.serviceWorker.getRegistration())?.pushManager.getSubscription();
        if (!sub) return;
        await Promise.allSettled([post('unsubscribe', 'push-unsubscribe', sub.endpoint)]);
        await sub.unsubscribe();
    } catch (e) { console.warn('[Push] unsubscribe:', e.message); }
}

/** A message arrived while the app is open but not in view. */
export async function notifyIfHidden() {
    if (!document.hidden || !notifyEnabled()) return;
    try { (await navigator.serviceWorker.ready).showNotification('Kryptark', { body: 'New message', tag: 'kryptark-message', renotify: true, icon: '/icon-192.png', badge: '/icon-192.png' }); }
    catch (e) { console.warn('[Push] notification:', e.message); }
}
