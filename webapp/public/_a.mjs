/**
 * Headless verification of the agent panel against the REAL shipped index.html —
 * the CDN/importmap lesson in CLAUDE.md: never hand-write the module setup, load the
 * actual page so the real importmap and real script tags are exercised.
 *
 * Drives Chromium over the DevTools protocol directly (no playwright package needed).
 */
import { spawn } from 'child_process';
import { WebSocket } from 'ws';

const CHROME = process.env.HOME + '/.cache/ms-playwright/chromium-1217/chrome-linux64/chrome';
const URL = process.argv[2] || 'http://127.0.0.1:4930/index.html';

const proc = spawn(CHROME, [
    '--headless=new', '--remote-debugging-port=9223', '--no-sandbox',
    '--disable-gpu', '--disable-dev-shm-usage', 'about:blank',
], { stdio: ['ignore', 'pipe', 'pipe'] });

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let ws, id = 0;
const pending = new Map();
function send(method, params = {}, sessionId) {
    return new Promise((res, rej) => {
        const msg = { id: ++id, method, params };
        if (sessionId) msg.sessionId = sessionId;
        pending.set(msg.id, { res, rej });
        ws.send(JSON.stringify(msg));
    });
}

try {
    let target = null;
    for (let i = 0; i < 40 && !target; i++) {
        await sleep(300);
        try {
            const r = await fetch('http://127.0.0.1:9223/json/version');
            if (r.ok) target = (await r.json()).webSocketDebuggerUrl;
        } catch { /* not up yet */ }
    }
    if (!target) throw new Error('chrome devtools never came up');

    ws = new WebSocket(target);
    await new Promise((r) => ws.on('open', r));
    ws.on('message', (raw) => {
        const m = JSON.parse(raw);
        if (m.id && pending.has(m.id)) {
            const { res, rej } = pending.get(m.id);
            pending.delete(m.id);
            m.error ? rej(new Error(m.error.message)) : res(m.result);
        }
    });

    const { targetId } = await send('Target.createTarget', { url: 'about:blank' });
    const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });

    const logs = [];
    ws.on('message', (raw) => {
        const m = JSON.parse(raw);
        if (m.method === 'Runtime.consoleAPICalled') {
            logs.push((m.params.args || []).map((a) => a.value ?? a.description ?? '').join(' '));
        }
        if (m.method === 'Runtime.exceptionThrown') {
            logs.push('EXCEPTION: ' + (m.params.exceptionDetails?.exception?.description
                || m.params.exceptionDetails?.text || ''));
        }
    });
    await send('Runtime.enable', {}, sessionId);
    await send('Page.enable', {}, sessionId);
    await send('Page.navigate', { url: URL }, sessionId);
    await sleep(6000);

    const evalJs = async (expr) => {
        const r = await send('Runtime.evaluate', {
            expression: expr, returnByValue: true, awaitPromise: true,
        }, sessionId);
        if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || 'eval threw');
        return r.result.value;
    };

    let pass = 0, fail = 0;
    const t = (n, c) => { c ? (pass++, console.log('  ✓', n)) : (fail++, console.log('  ✗', n)); };

    console.log('\n[A] Page loads clean');
    const hardErrors = logs.filter((l) => /EXCEPTION|SyntaxError|Failed to resolve module|Cannot access|is not a function/i.test(l));
    t('no load exceptions', hardErrors.length === 0);
    if (hardErrors.length) hardErrors.slice(0,4).forEach((l)=>console.log('      '+l.slice(0,200)));

    console.log('\n[B] Link-preview leak closed by default');
    t('previews default OFF', await evalJs('window.linkPreviewsEnabled() === false'));
    t('toggle exposed', await evalJs('typeof window.setLinkPreviews === "function"'));
    t('turning on then off restores the safe default', await evalJs(
        '(()=>{window.setLinkPreviews(true);const on=window.linkPreviewsEnabled();'
        + 'window.setLinkPreviews(false);return on===true&&window.linkPreviewsEnabled()===false})()'));

    console.log('\n[C] Run-a-relay panel');
    t('gear nav button present', await evalJs('!!document.getElementById("navSelfHost")'));
    t('openSelfHostPanel exported', await evalJs('typeof window.openSelfHostPanel === "function"'));
    t('panel renders and is visible', await evalJs(
        '(()=>{window.openSelfHostPanel();const o=document.getElementById("selfHostOverlay");'
        + 'return !!o && !o.classList.contains("hidden") && document.getElementById("selfHostBody").innerHTML.length>500})()'));
    t('shows the one-liner install command', await evalJs(
        'document.getElementById("shCmd")?.textContent.includes("install.sh") === true'));
    t('command includes IPFS + TURN flags', await evalJs(
        'document.getElementById("shCmd")?.textContent.includes("WITH_IPFS=1") && document.getElementById("shCmd")?.textContent.includes("WITH_TURN=1")'));
    t('states relays cannot read messages', await evalJs(
        '/cannot read them/i.test(document.getElementById("selfHostBody").textContent)'));
    t('warns about loading the APP from an untrusted relay', await evalJs(
        '/booby-trapped app|running their copy of the app/i.test(document.getElementById("selfHostBody").textContent)'));
    t('closes cleanly', await evalJs(
        '(()=>{window.closeSelfHostPanel();return document.getElementById("selfHostOverlay").classList.contains("hidden")})()'));
    t('panel does not cause horizontal overflow', await evalJs(
        '(()=>{window.openSelfHostPanel();const o=document.documentElement.scrollWidth>document.documentElement.clientWidth;'
        + 'window.closeSelfHostPanel();return !o})()'));

    console.log(`\n${pass} passed, ${fail} failed`);
    process.exitCode = fail ? 1 : 0;
} catch (e) {
    console.error('harness error:', e.message);
    process.exitCode = 2;
} finally {
    try { ws?.close(); } catch {}
    proc.kill('SIGKILL');
}
