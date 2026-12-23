/**
 * tools-dev.js — developer bridges for the Node agent (both OPT-IN, both off by default).
 *
 *  OpenCode  (config tools.opencode: { dir, model?, timeoutMs?, cmd? })
 *    Hands a coding task to a local OpenCode install (`opencode run "<task>"`) inside ONE
 *    configured project directory and returns what it reports. OpenCode can edit files and
 *    run commands, so this is OWNER-ONLY, refused after web content entered the turn (same
 *    taint rule as fund-moving tools), one task at a time, with a hard timeout and a clean
 *    environment (the agent's seed path and LLM keys are never passed down).
 *
 *  GitHub    (config github: { repo: "owner/name", workflows: ["deploy.yml"], allowed: [contactIds] })
 *    `/run <workflow> [ref]` from the owner or an allow-listed member triggers a
 *    workflow_dispatch in the ARK'S OWN repository with THEIR token (env GITHUB_TOKEN, a
 *    fine-grained token with "Actions: write" on that one repo) and replies with the run
 *    link. Only workflows on the allow-list can be triggered.
 */
import { spawn } from 'child_process';
import { existsSync, statSync } from 'fs';
import { assertNoWebTaint } from './tools-browse.js';

const MAX_OUT = 12000;
let busy = false;

export function cleanEnv(extra = {}) {
    // Enough for OpenCode to find its own login (~/.local/share/opencode) and tools — and
    // nothing of the agent's: no AGENT_*, no ANTHROPIC/OPENAI keys, no seed path.
    const keep = ['HOME', 'PATH', 'USER', 'LANG', 'TERM', 'SHELL', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME'];
    const env = {};
    for (const k of keep) if (process.env[k]) env[k] = process.env[k];
    return { ...env, ...extra };
}

/** Run one OpenCode task. Resolves to { ok, output }. */
export function runOpenCode(task, oc) {
    if (!oc?.dir) return Promise.resolve({ ok: false, output: 'OpenCode is not enabled for this agent (config tools.opencode.dir).' });
    if (!existsSync(oc.dir) || !statSync(oc.dir).isDirectory()) return Promise.resolve({ ok: false, output: `project directory ${oc.dir} does not exist` });
    const t = String(task || '').trim();
    if (!t) return Promise.resolve({ ok: false, output: 'Usage: /code <what to do>' });
    if (t.length > 8000) return Promise.resolve({ ok: false, output: 'task too long (max 8000 characters)' });
    if (busy) return Promise.resolve({ ok: false, output: 'OpenCode is already working on a task — try again when it finishes.' });
    busy = true;
    const timeoutMs = Math.min(oc.timeoutMs || 600000, 3600000);
    // Arguments are an ARRAY — the task is never interpolated into a shell command line.
    const args = ['run', ...(oc.model ? ['--model', oc.model] : []), t];
    return new Promise((resolve) => {
        let out = '';
        let child;
        try {
            child = spawn(oc.cmd || 'opencode', args, { cwd: oc.dir, env: cleanEnv(oc.env || {}), detached: true, stdio: ['ignore', 'pipe', 'pipe'] });
        } catch (e) { busy = false; return resolve({ ok: false, output: `could not start OpenCode: ${e.message}` }); }
        const add = (b) => { if (out.length < MAX_OUT) out += b.toString(); };
        child.stdout.on('data', add); child.stderr.on('data', add);
        const killGroup = () => { try { process.kill(-child.pid, 'SIGKILL'); } catch { try { child.kill('SIGKILL'); } catch {} } };
        const timer = setTimeout(() => { out += `\n[stopped after ${Math.round(timeoutMs / 1000)}s]`; killGroup(); }, timeoutMs);
        child.on('error', (e) => { clearTimeout(timer); busy = false; resolve({ ok: false, output: e.code === 'ENOENT' ? 'OpenCode is not installed on this machine (https://opencode.ai).' : e.message }); });
        child.on('close', (code) => {
            clearTimeout(timer); busy = false;
            // Strip ANSI colour codes; chat is not a terminal.
            const clean = out.replace(/\x1b\[[0-9;?]*[A-Za-z]/g, '').trim().slice(0, MAX_OUT);
            resolve({ ok: code === 0, output: clean || `(OpenCode exited with code ${code} and no output)` });
        });
    });
}

export function buildDevTools({ opencode = null, permissions = null } = {}) {
    if (!opencode?.dir) return [];
    return [{
        name: 'code_task',
        description: 'Hand a programming task to OpenCode, a coding agent running on the owner\'s machine in the '
            + 'configured project. It can read and edit files and run commands there. Owner only. Returns what OpenCode '
            + 'reports. Use for real code changes; describe the task fully.',
        input_schema: { type: 'object', properties: { task: { type: 'string', description: 'What to build, fix or explain' } }, required: ['task'] },
        handler: async ({ task }, ctx = {}) => {
            assertNoWebTaint(ctx, 'to run a coding task');
            if (!permissions?.isOwner?.(ctx.senderContactId)) throw new Error('only the owner can run coding tasks');
            const r = await runOpenCode(task, opencode);
            return (r.ok ? '' : 'FAILED: ') + r.output;
        },
    }];
}

// ── GitHub workflow_dispatch ───────────────────────────────────────────────────
export function canTriggerWorkflows(gh, senderContactId, ownerContactId) {
    if (!gh?.repo || !Array.isArray(gh.workflows) || !gh.workflows.length) return false;
    return senderContactId === ownerContactId || (Array.isArray(gh.allowed) && gh.allowed.includes(senderContactId));
}

/** Trigger an allow-listed workflow. Returns a human-readable result line. */
export async function dispatchWorkflow(gh, workflow, ref, { token = process.env.GITHUB_TOKEN, fetchImpl = fetch } = {}) {
    if (!gh?.repo || !/^[A-Za-z0-9][A-Za-z0-9-]{0,38}\/[A-Za-z0-9._-]{1,100}$/.test(gh.repo) || /\/\.{1,2}$/.test(gh.repo)) throw new Error('github.repo is not set (owner/name)');
    if (!token) throw new Error('GITHUB_TOKEN is not set on the machine running this agent');
    const wf = String(workflow || '');
    if (!gh.workflows.includes(wf)) throw new Error(`"${wf}" is not on this agent's workflow allow-list (${gh.workflows.join(', ')})`);
    const def = String(gh.ref || 'main');
    const branch = String(ref || def);
    if (!/^[\w./-]{1,100}$/.test(branch) || /^(refs|pull)\//.test(branch) || branch.includes('..')) throw new Error('invalid branch or tag name');
    // A workflow runs as it is written ON THE REF it starts from, with this repo's secrets — so
    // the ref is what decides which code gets those secrets. Only the default ref, or refs the
    // operator listed, may be used; anyone allowed to type /run could otherwise pick any branch.
    const refs = Array.isArray(gh.refs) && gh.refs.length ? gh.refs : [def];
    if (!refs.includes(branch)) throw new Error(`"${branch}" is not an allowed branch/tag (${refs.join(', ')})`);
    const api = `https://api.github.com/repos/${gh.repo}/actions/workflows/${encodeURIComponent(wf)}`;
    const headers = { authorization: `Bearer ${token}`, accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28', 'user-agent': 'kryptark-agent' };
    const res = await fetchImpl(`${api}/dispatches`, { method: 'POST', headers: { ...headers, 'content-type': 'application/json' }, body: JSON.stringify({ ref: branch }) });
    if (res.status !== 204) throw new Error(`GitHub answered ${res.status}: ${(await res.text()).slice(0, 200)}`);
    // The dispatch API returns no run id; the newest run of this workflow is the one we made.
    await new Promise((r) => setTimeout(r, 3000));
    try {
        const runs = await (await fetchImpl(`${api}/runs?per_page=1&event=workflow_dispatch`, { headers })).json();
        const run = runs.workflow_runs?.[0];
        if (run?.html_url) return `Started ${wf} on ${branch}: ${run.html_url}`;
    } catch (_) {}
    return `Started ${wf} on ${branch}: https://github.com/${gh.repo}/actions`;
}
