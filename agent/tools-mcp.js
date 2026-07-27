/**
 * tools-mcp.js — Minimal MCP (Model Context Protocol) stdio client.
 *
 * Lets the agent use ANY MCP tool server the user configures — filesystem, git, a
 * Solana/X1 MCP, web search, whatever — as first-class agent tools. The MCP servers
 * are spawned as LOCAL child processes on the user's machine (never the relay), so
 * their capabilities and any state they touch stay entirely on the user's side. This
 * is the open-ended extension path for "the agent can do whatever it needs on the PC."
 *
 * Transport: MCP stdio = newline-delimited JSON-RPC 2.0 over the child's stdin/stdout.
 * We do the initialize handshake, list the server's tools, and wrap each one as a
 * ToolRegistry tool named `mcp__<server>__<tool>`.
 *
 * Opt-in: only runs when config `tools.mcpServers` is a non-empty array.
 */

import { spawn } from 'child_process';

class McpStdioClient {
    constructor(name, { command, args = [], env = {} }) {
        this.name = name;
        this.proc = spawn(command, args, {
            stdio: ['pipe', 'pipe', 'pipe'],
            // Minimal env by default — same rationale as tools-exec.js's run_code: an MCP
            // server is a third-party package the operator chose to install, effectively a
            // supply-chain dependency running with the agent's own process privileges. The
            // full parent env would otherwise hand it AGENT_API_KEY/ANTHROPIC_API_KEY/etc.
            // for free, with no isolation at all. Servers that genuinely need something
            // beyond PATH/HOME/LANG get it explicitly via this server's own `env` config
            // entry (already the intended mechanism for per-server config), not by blanket
            // inheritance from whatever happens to be in the agent's own environment.
            env: { PATH: process.env.PATH, HOME: process.env.HOME, LANG: process.env.LANG || 'C.UTF-8', ...env },
        });
        this._id = 0;
        this._pending = new Map();
        this._buf = '';
        this.proc.stdout.on('data', (d) => this._onData(d));
        this.proc.stderr.on('data', () => {}); // MCP servers log to stderr; ignore
        this.proc.on('exit', () => { for (const p of this._pending.values()) p.reject(new Error('MCP server exited')); this._pending.clear(); });
    }

    _onData(chunk) {
        this._buf += chunk.toString();
        let nl;
        while ((nl = this._buf.indexOf('\n')) >= 0) {
            const line = this._buf.slice(0, nl).trim();
            this._buf = this._buf.slice(nl + 1);
            if (!line) continue;
            let msg; try { msg = JSON.parse(line); } catch { continue; }
            if (msg.id != null && this._pending.has(msg.id)) {
                const p = this._pending.get(msg.id);
                this._pending.delete(msg.id);
                if (msg.error) p.reject(new Error(msg.error.message || 'MCP error'));
                else p.resolve(msg.result);
            }
        }
    }

    _send(obj) { this.proc.stdin.write(JSON.stringify(obj) + '\n'); }

    request(method, params, timeoutMs = 20000) {
        const id = ++this._id;
        return new Promise((resolve, reject) => {
            const timer = setTimeout(() => { this._pending.delete(id); reject(new Error(`MCP ${method} timeout`)); }, timeoutMs);
            this._pending.set(id, {
                resolve: (v) => { clearTimeout(timer); resolve(v); },
                reject:  (e) => { clearTimeout(timer); reject(e); },
            });
            this._send({ jsonrpc: '2.0', id, method, params });
        });
    }

    notify(method, params) { this._send({ jsonrpc: '2.0', method, params }); }

    async initialize() {
        await this.request('initialize', {
            protocolVersion: '2024-11-05',
            capabilities: {},
            clientInfo: { name: 'xchat-agent', version: '1.0' },
        });
        this.notify('notifications/initialized', {});
    }

    async listTools() {
        const r = await this.request('tools/list', {});
        return r?.tools || [];
    }

    async callTool(name, args) {
        const r = await this.request('tools/call', { name, arguments: args || {} });
        const text = (r?.content || []).map((c) => c.text || '').join('\n');
        return r?.isError ? `Error: ${text}` : (text || JSON.stringify(r));
    }

    close() { try { this.proc.kill(); } catch {} }
}

/**
 * Connect all configured MCP servers and return their tools (as ToolRegistry defs)
 * plus the clients (for shutdown). Failures are logged and skipped, never fatal.
 *
 * SECURITY (round-3 audit, High): MCP tools are OWNER-ONLY. An MCP server is an
 * arbitrary local process the operator chose to run on the agent's own host — a
 * filesystem server, a shell server, a database client, anything. Its tools were
 * previously registered with a bare `(args)` handler that never looked at ctx at all,
 * so ANY member of any group the agent is in could invoke them just by asking the
 * agent to — the exact confused-deputy hole already closed for `run_code`
 * (tools-exec.js) and `website_publish` (tools-web.js), which are strictly less
 * powerful than "whatever MCP servers the operator installed". Gated the same way,
 * fail-closed, against the Ed25519-verified sender.
 *
 * @param {Array} serverConfigs - [{ name, command, args?, env? }]
 * @param {object} opts - { permissions } — required for the owner gate; omitting it
 *                        makes every MCP tool refuse rather than silently open up.
 * @returns {Promise<{ tools, clients }>}
 */
export async function connectMcpServers(serverConfigs = [], { permissions = null } = {}) {
    const tools = [];
    const clients = [];
    for (const cfg of serverConfigs) {
        if (!cfg?.name || !cfg?.command) continue;
        try {
            const client = new McpStdioClient(cfg.name, cfg);
            await client.initialize();
            const mcpTools = await client.listTools();
            for (const t of mcpTools) {
                tools.push({
                    name: `mcp__${cfg.name}__${t.name}`,
                    description: `[MCP:${cfg.name}] ${t.description || t.name}`,
                    parameters: t.inputSchema || { type: 'object', properties: {} },
                    handler: (args, ctx = {}) => {
                        if (!permissions || !permissions.isOwner(ctx.senderContactId)) {
                            return Promise.resolve({ error: `only the owner can use MCP tools on this agent's host (mcp__${cfg.name}__${t.name})` });
                        }
                        return client.callTool(t.name, args);
                    },
                });
            }
            clients.push(client);
            console.log(`[MCP] ${cfg.name}: ${mcpTools.length} tool(s)`);
        } catch (e) {
            console.warn(`[MCP] ${cfg.name} failed: ${e.message}`);
        }
    }
    return { tools, clients };
}
