/**
 * test-exec.mjs — real, no-mock regression test for tools-exec.js (run_code).
 *
 * Verifies:
 *   [1] basic sanity — js/python/bash still execute and return correct output
 *   [2] owner gating — non-owner sender is refused, no code runs
 *   [3] process-group cleanup — a script that backgrounds a long-running process and
 *       exits quickly itself does NOT orphan that process (the actual bug this pass fixed)
 *   [4] wall-clock timeout still fires and reports timedOut
 *   [5] ulimit memory cap actually kills a memory-bomb script rather than letting it
 *       run unbounded / take down the host
 *
 * Runs real child processes (bash/node/python3 required on PATH). No network.
 */

import { buildExecTools } from './tools-exec.js';
import { execSync } from 'child_process';

let passed = 0, failed = 0;
function t(label, cond) {
    if (cond) { passed++; console.log(`  ✓ ${label}`); }
    else { failed++; console.log(`  ✗ ${label}`); }
}

const OWNER = 'OwnerContact111';
const OWNER_PERMS = { isOwner: (cid) => cid === OWNER };

async function run(tools, args, ctx) {
    const tool = tools.find((x) => x.name === 'run_code');
    return tool.handler(args, ctx);
}

async function main() {
    console.log('[1] Basic sanity — each language actually runs');
    {
        const tools = buildExecTools({ allowCodeExec: true, timeoutMs: 5000, maxOutput: 20000, permissions: OWNER_PERMS });
        const js = await run(tools, { language: 'javascript', code: 'console.log(1+1)' }, { senderContactId: OWNER });
        t('javascript runs and returns correct stdout', js.stdout.trim() === '2' && js.exitCode === 0);

        const py = await run(tools, { language: 'python', code: 'print(2+2)' }, { senderContactId: OWNER });
        t('python runs and returns correct stdout', py.stdout.trim() === '4' && py.exitCode === 0);

        const sh = await run(tools, { language: 'bash', code: 'echo hello' }, { senderContactId: OWNER });
        t('bash runs and returns correct stdout', sh.stdout.trim() === 'hello' && sh.exitCode === 0);
    }

    console.log('\n[2] Owner gating — non-owner cannot run code');
    {
        const tools = buildExecTools({ allowCodeExec: true, timeoutMs: 5000, maxOutput: 20000, permissions: OWNER_PERMS });
        const res = await run(tools, { language: 'bash', code: 'echo should-not-run' }, { senderContactId: 'SomeoneElse' });
        t('non-owner refused with an error, no output field', !!res.error && res.stdout === undefined);

        const noPermTools = buildExecTools({ allowCodeExec: true, timeoutMs: 5000, maxOutput: 20000, permissions: null });
        const noPermRes = await run(noPermTools, { language: 'bash', code: 'echo should-not-run' }, { senderContactId: OWNER });
        t('permissions omitted at registration -> fails closed (no owner can run code)', !!noPermRes.error && noPermRes.stdout === undefined);
    }

    console.log('\n[3] Process-group cleanup — a backgrounded grandchild does not get orphaned');
    {
        const tools = buildExecTools({ allowCodeExec: true, timeoutMs: 3000, maxOutput: 20000, permissions: OWNER_PERMS });
        // Unique marker so we can find this exact process in the OS table and nothing else.
        const marker = `xchat_exec_orphan_test_${Date.now()}`;
        const code = `(sleep 30 & echo started) ; echo done-${marker}`;
        // Snapshot pre-existing sleep processes: other software on the host (restart loops,
        // cron) runs `sleep` too, and counting those made this check fail on busy machines.
        const sleepPids = () => { try { return new Set(execSync('pgrep -x sleep || true').toString().split(/\s+/).filter(Boolean)); } catch { return new Set(); } };
        const before = sleepPids();
        const res = await run(tools, { language: 'bash', code }, { senderContactId: OWNER });
        t('fast-exiting script that backgrounds sleep returns promptly', res.stdout.includes(`done-${marker}`));

        // Give the OS a brief moment to reflect process-table state, then check for survivors.
        await new Promise((r) => setTimeout(r, 500));
        let stillRunning = '';
        try {
            // -x matches the exact process NAME ("sleep"), not the full command line — using
            // -f/-af here would false-positive on this very pgrep invocation's own argv, which
            // literally contains the string "sleep 30".
            // Only NEW sleep processes count — but a pre-existing short sleep can exit and a
            // new unrelated one start in the window, so also require a 30s argument.
            stillRunning = [...sleepPids()].filter((pid) => !before.has(pid))
                .filter((pid) => { try { return execSync(`ps -o args= -p ${pid} || true`).toString().trim() === 'sleep 30'; } catch { return false; } })
                .join(' ');
        } catch { /* pgrep returning nonzero (no matches) is fine */ }
        t('no lingering "sleep" process survives after the tool call resolves', stillRunning === '');
    }

    console.log('\n[4] Wall-clock timeout still fires');
    {
        const tools = buildExecTools({ allowCodeExec: true, timeoutMs: 1000, maxOutput: 20000, permissions: OWNER_PERMS });
        const start = Date.now();
        const res = await run(tools, { language: 'bash', code: 'sleep 30' }, { senderContactId: OWNER });
        const elapsed = Date.now() - start;
        t('timedOut flag set', res.timedOut === true);
        t('resolved close to the configured timeout, not the full sleep duration', elapsed < 5000);
    }

    console.log('\n[5] ulimit memory cap kills a memory-bomb script');
    {
        const tools = buildExecTools({ allowCodeExec: true, timeoutMs: 10000, maxOutput: 20000, permissions: OWNER_PERMS });
        // Try to allocate ~4GB of memory in Python — should hit the 512MB ulimit -v ceiling
        // and die (MemoryError / killed), well before the 10s wall-clock timeout.
        const start = Date.now();
        const code = `
try:
    x = bytearray(4 * 1024 * 1024 * 1024)
    print("ALLOCATED-UNEXPECTEDLY")
except MemoryError:
    print("GOT-MEMORY-ERROR")
`;
        const res = await run(tools, { language: 'python', code }, { senderContactId: OWNER });
        const elapsed = Date.now() - start;
        t('did not hit the wall-clock timeout (ulimit killed it faster)', res.timedOut !== true);
        t('did not report the unbounded allocation succeeding', !String(res.stdout).includes('ALLOCATED-UNEXPECTEDLY'));
        t('resolved well before the 10s wall-clock timeout', elapsed < 8000);
    }

    console.log(`\n${passed} passed, ${failed} failed`);
    process.exit(failed > 0 ? 1 : 0);
}

main().catch((e) => { console.error('FATAL:', e); process.exit(1); });
