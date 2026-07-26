/**
 * agent-http.js — minimal HTTP client with per-request TLS control.
 *
 * Node's global fetch() can't disable cert verification for a single request, and
 * disabling it globally (NODE_TLS_REJECT_UNAUTHORIZED=0) would also weaken the
 * owner's external LLM API call — unacceptable (a MITM could steal the API key).
 *
 * So relay traffic (which may hit a self-hosted relay with a self-signed cert)
 * goes through this helper with an explicit `insecure` flag, while the LLM call in
 * agent-llm.js keeps using verified global fetch. Verification is ON by default;
 * `insecure` is opt-in for dev/self-hosted relays (via --insecure / config).
 */

import http from 'http';
import https from 'https';

/**
 * @param {string} urlStr
 * @param {object} opts - { method, headers, body, insecure, timeout }
 * @returns {Promise<{status,ok,buffer,text(),json(),arrayBuffer()}>}
 */
export function httpRequest(urlStr, { method = 'GET', headers = {}, body = null, insecure = false, timeout = 30000 } = {}) {
    return new Promise((resolve, reject) => {
        let url;
        try { url = new URL(urlStr); } catch (e) { return reject(e); }
        const mod = url.protocol === 'https:' ? https : http;
        const reqOpts = { method, headers };
        if (url.protocol === 'https:') reqOpts.rejectUnauthorized = !insecure;

        const req = mod.request(url, reqOpts, (res) => {
            const chunks = [];
            res.on('data', (c) => chunks.push(c));
            res.on('end', () => {
                const buf = Buffer.concat(chunks);
                resolve({
                    status: res.statusCode,
                    ok: res.statusCode >= 200 && res.statusCode < 300,
                    buffer: buf,
                    text: () => buf.toString('utf8'),
                    json: () => { try { return JSON.parse(buf.toString('utf8')); } catch { return {}; } },
                    arrayBuffer: () => buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength),
                });
            });
        });
        req.on('error', reject);
        req.setTimeout(timeout, () => req.destroy(new Error('request timeout')));
        if (body) req.write(Buffer.isBuffer(body) ? body : Buffer.from(body));
        req.end();
    });
}
