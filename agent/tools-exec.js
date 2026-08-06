/**
 * tools-exec.js — Sandboxed local code execution for the agent (OPT-IN).
 *
 * Enabled only with config `tools.allowCodeExec: true`, and ONLY meaningful in the
 * local Node runtime (never the relay). This is where "let the agent do heavy work on
 * the user's PC" lives — the code runs on the user's machine, in a child process that:
 *   - has a HARD timeout (killed if it runs too long),
 *   - runs with a CLEAN, minimal env (NOT process.env) so it can't read the agent's
 *     API key, seed path, or any other secret in the parent,
 *   - runs in a dedicated temp working directory,
 *   - has its combined output capped.
 *
 * Honest boundary: this is process-level isolation, not a hard security sandbox. It does
 * NOT block network or filesystem access outside the workdir. For untrusted/hostile code,
 * run the whole agent inside a container (Docker) — then this child process is confined by
 * the container. The clean-env + timeout + output-cap stops the most common footguns
 * (secret exfiltration via env, runaway loops, output floods); it is not a jail.
 */

import { spawn } from 'child_process';
import { assertNoWebTaint } from './tools-browse.js';
import { mkdtempSync, writeFileSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

const RUNNERS = {
    javascript: { cmd: 'node',    ext: 'js', args: (f) => [f] },
    js:         { cmd: 'node',    ext: 'js', args: (f) => [f] },
    python:     { cmd: 'python3', ext: 'py', args: (f) => [f] },
    py:         { cmd: 'python3', ext: 'py', args: (f) => [f] },
    bash:       { cmd: 'bash',    ext: 'sh', args: (f) => [f] },
    sh:         { cmd: 'bash',    ext: 'sh', args: (f) => [f] },
};

export function buildExecTools({ allowCodeExec = false, timeoutMs = 15000, maxOutput = 20000, permissions = null } = {}) {
    if (!allowCodeExec) return [];

    return [{
        name: 'run_code',
        description: 'Run a short script LOCALLY on the machine hosting the agent and return its '
            + 'stdout/stderr. Supports javascript (node), python (python3), or bash. Use for '
            + 'computation, data wrangling, quick scripts. Has a timeout and runs with no access '
            + 'to the agent\'s secrets. Do NOT use for anything requiring persistent state. '
            + 'Owner-only.',
        parameters: {
            type: 'object',
            properties: {
                language: { type: 'string', enum: Object.keys(RUNNERS), description: 'javascript | python | bash' },
                code: { type: 'string', description: 'the source to run' },
            },
            required: ['language', 'code'],
        },
        // Code execution reaches the local filesystem/network (see the module-level
        // "honest boundary" note above) — the clean env only stops secret-via-env
        // exfiltration, not e.g. a non-owner reading the seed file by path. Gate on the
        // Ed25519-verified sender, same as every other host-privileged tool.
        handler: (args, ctx = {}) => {
            // FIRST, before the owner check even: refuse if untrusted web content entered
            // this turn. The taint rule originally covered only the fund-moving tools, which
            // left the single most powerful tool in the runtime outside it — running code on
            // the host is strictly MORE dangerous than a capped transfer, since the child can
            // read the seed file by path and reach the network (see the "honest boundary"
            // note at the top of this file). And the exposure is precisely the one the rule
            // exists for: this tool is owner-only, so a page the OWNER asked the agent to
            // read would have its injected text executed with the owner's own authority.
            //
            // Refusing outright rather than asking to confirm, for the same reason as
            // everywhere else: a confirmation is answered by the person the injection is
            // trying to manipulate, in a context that still contains the injection.
            assertNoWebTaint(ctx, 'to run code');
            // Fail CLOSED if permissions was ever omitted at registration — a future
            // refactor/test harness that forgets to wire it through must not silently grant
            // unrestricted host code execution to any sender by default.
            if (!permissions || !permissions.isOwner(ctx.senderContactId)) {
                return Promise.resolve({ error: 'only the owner can run code on this agent\'s host' });
            }
            return runCode(args, { timeoutMs, maxOutput });
        },
    }];
}

// Memory (virtual address space) and CPU-time ceilings enforced via the shell's own ulimit
// builtin (Linux/bash — this is not portable to environments without a POSIX shell, an
// accepted limitation for a Node-agent host). Deliberately generous defaults: this stops a
// runaway/fork-bomb/allocate-everything script from taking down the whole host before the
// wall-clock timeout below fires, it is not trying to be a tight sandbox.
// 2GB: Node's V8 alone reserves ~768-896MB of *virtual* address space just to boot
// (verified empirically — 512MB made every `javascript` run fail with "Fatal process
// out of memory: Failed to reserve virtual memory for CodeRange" before user code ever
// ran). 2GB leaves real headroom above that baseline while still stopping an actual
// unbounded allocation (a 4GB bytearray still hits MemoryError under this cap).
const EXEC_MEM_LIMIT_KB = 2097152; // 2GB virtual memory
const EXEC_CPU_LIMIT_PADDING_S = 5; // a few seconds above the wall-clock timeout, as a backstop

function runCode({ language, code }, { timeoutMs, maxOutput }) {
    const runner = RUNNERS[String(language).toLowerCase()];
    if (!runner) return Promise.resolve({ error: `unsupported language: ${language}` });

    return new Promise((resolve) => {
        const dir = mkdtempSync(join(tmpdir(), 'xchat-agent-exec-'));
        const file = join(dir, `main.${runner.ext}`);
        writeFileSync(file, code);

        let out = '', err = '', done = false;
        const finish = (result) => {
            if (done) return; done = true;
            clearTimeout(timer);
            // Unconditionally clean up the whole process group here too, not only on the
            // timeout/output-cap paths below — a script that backgrounds a long-running
            // process (`sleep 9999 &`) and then exits quickly itself would otherwise orphan
            // that backgrounded process with nothing left to ever kill it: the immediate
            // child's own `close` event fires before any timeout, so a kill only wired to the
            // timeout path never runs at all for this "fast exit, slow orphan" shape.
            killGroup();
            try { rmSync(dir, { recursive: true, force: true }); } catch {}
            resolve(result);
        };

        const cpuLimitS = Math.ceil(timeoutMs / 1000) + EXEC_CPU_LIMIT_PADDING_S;
        // Minimal, clean environment — NOT process.env. Prevents the child from reading
        // AGENT_API_KEY / the seed path / anything secret in the parent process.
        // detached:true makes the child its own process-group leader, so a timeout can kill
        // the WHOLE group (below) — not just the immediate child, which previously left any
        // grandchild the script spawned or backgrounded (e.g. `sleep 9999 &`) running past
        // the "hard" timeout. Wrapped in `bash -c ... exec "$0" "$@"` (runner.cmd/file passed
        // as positional args, never string-interpolated) purely to set ulimit before exec —
        // the actual command run is still exactly runner.cmd with runner.args(file).
        const child = spawn('bash', [
            '-c',
            `ulimit -v ${EXEC_MEM_LIMIT_KB}; ulimit -t ${cpuLimitS}; exec "$0" "$@"`,
            runner.cmd,
            ...runner.args(file),
        ], {
            cwd: dir,
            env: { PATH: process.env.PATH, HOME: dir, LANG: process.env.LANG || 'C.UTF-8' },
            stdio: ['ignore', 'pipe', 'pipe'],
            detached: true,
        });

        // Negative PID = kill the whole process group (the child + anything it spawned or
        // backgrounded within it), not just the immediate child.
        const killGroup = () => { try { process.kill(-child.pid, 'SIGKILL'); } catch { try { child.kill('SIGKILL'); } catch {} } };

        // Node's 'close' event (below) only fires once BOTH the process has exited AND its
        // stdio pipes have reached EOF. A script that backgrounds a long-running process
        // (`sleep 9999 &`) and exits immediately itself still leaves that grandchild holding
        // the inherited stdout/stderr pipe open — so 'close' would otherwise never fire until
        // the grandchild also dies (i.e. not until the timeout kills the whole group anyway),
        // even though the script we actually care about already finished. Killing the group
        // the moment the immediate process exits closes those inherited pipes right away, so
        // 'close' (and therefore finish()) fires promptly instead of stalling for the full
        // timeout on every script that happens to background something.
        child.on('exit', () => killGroup());

        const timer = setTimeout(() => {
            killGroup();
            finish({ timedOut: true, stdout: out.slice(0, maxOutput), stderr: err.slice(0, maxOutput) });
        }, timeoutMs);

        child.stdout.on('data', (d) => { out += d; if (out.length > maxOutput) { out = out.slice(0, maxOutput); killGroup(); } });
        child.stderr.on('data', (d) => { err += d; if (err.length > maxOutput) err = err.slice(0, maxOutput); });
        child.on('error', (e) => finish({ error: `spawn failed: ${e.message} (is ${runner.cmd} installed?)` }));
        child.on('close', (codeNum) => finish({ exitCode: codeNum, stdout: out.slice(0, maxOutput), stderr: err.slice(0, maxOutput) }));
    });
}
