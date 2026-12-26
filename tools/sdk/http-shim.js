// agent/agent-http.js for the SDK bundle: same interface on top of fetch, so one file runs in
// Node and in browsers. (No `insecure` option: the SDK always verifies TLS.)
export async function httpRequest(url, { method = 'GET', headers = {}, body = null, timeout = 30000 } = {}) {
    const h = { ...headers }; delete h['Content-Length'];
    const r = await fetch(url, { method, headers: h, body, signal: AbortSignal.timeout(timeout) });
    const buffer = Buffer.from(await r.arrayBuffer());
    return { status: r.status, ok: r.ok, buffer, text: () => buffer.toString('utf8'), json: () => { try { return JSON.parse(buffer.toString('utf8')); } catch { return {}; } }, arrayBuffer: () => buffer.buffer.slice(buffer.byteOffset, buffer.byteOffset + buffer.byteLength) };
}
