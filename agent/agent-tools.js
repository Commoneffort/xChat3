/**
 * agent-tools.js — Tool registry + agentic execution, provider-neutral.
 *
 * A tool is { name, description, parameters(JSON Schema), handler(args)->result }.
 * The registry exposes provider-shaped specs (Anthropic tool-use vs OpenAI function
 * calling) and a single `call()` dispatch. The actual multi-turn tool loop lives in
 * agent-llm.js (it's provider-specific), and calls back into `registry.call()`.
 *
 * IMPORTANT (privacy/decentralization): every tool here runs IN THE AGENT PROCESS —
 * i.e. on the user's own machine when they run the local Node agent. Nothing about
 * tools touches the relay except X1 RPC, which is deliberately routed through the
 * relay's method-allowlisted /api/rpc proxy for IP-privacy (and can point at the
 * operator's own validator). Code execution and MCP tools never involve the relay
 * at all. This is what keeps "don't run user workflows on the server" true even with
 * a full toolbelt.
 */

export class ToolRegistry {
    constructor() { this.tools = new Map(); }

    /**
     * @param {object} tool - { name, description, parameters, handler }
     *   parameters: JSON Schema object ({ type:'object', properties, required })
     *   handler: async (args) => any  (return value is stringified for the model)
     */
    register(tool) {
        if (!tool?.name || typeof tool.handler !== 'function') throw new Error('bad tool');
        this.tools.set(tool.name, {
            name: tool.name,
            description: tool.description || '',
            parameters: tool.parameters || { type: 'object', properties: {} },
            handler: tool.handler,
        });
        return this;
    }

    registerMany(tools) { for (const t of tools) this.register(t); return this; }

    get size() { return this.tools.size; }
    names() { return [...this.tools.keys()]; }

    /** Anthropic tool-use spec shape. */
    anthropicSpecs() {
        return [...this.tools.values()].map((t) => ({
            name: t.name, description: t.description, input_schema: t.parameters,
        }));
    }

    /** OpenAI function-calling spec shape. */
    openaiSpecs() {
        return [...this.tools.values()].map((t) => ({
            type: 'function',
            function: { name: t.name, description: t.description, parameters: t.parameters },
        }));
    }

    /**
     * Execute a tool by name. Never throws — errors come back as a string the model
     * can read and recover from. Results are normalised to a string.
     * @param {object} ctx - trusted runtime context (NOT model-controlled), e.g.
     *   { senderContactId, senderName, isOwner, groupId } — the Ed25519-verified
     *   identity of the message that triggered this LLM turn. Permission-sensitive
     *   tools enforce against this, never against anything the model claims.
     */
    async call(name, args, ctx = {}) {
        const tool = this.tools.get(name);
        if (!tool) return `Error: unknown tool "${name}"`;
        try {
            const out = await tool.handler(args || {}, ctx);
            if (out == null) return 'ok';
            return typeof out === 'string' ? out : JSON.stringify(out);
        } catch (e) {
            return `Error running ${name}: ${e.message}`;
        }
    }
}
