#!/usr/bin/env node
/**
 * test-schedule.mjs — unit tests for agent-schedule.js (owner-only recurring
 * actions / DCA). Pure logic, no network — permissions.isOwner + memory are the
 * only collaborators, both stubbed here the same way test-permissions.mjs stubs them.
 */
import { AgentSchedule, buildScheduleTools } from './agent-schedule.js';

let pass = 0, fail = 0;
function t(name, cond) {
    if (cond) { pass++; console.log(`  ✓ ${name}`); }
    else { fail++; console.log(`  ✗ ${name}`); }
}

function fakeMemory() {
    return { state: {}, touch() { this._touched = true; } };
}
function fakePermissions(owner) {
    return { isOwner: (id) => id === owner };
}

console.log('\n[1] Owner-only add/cancel');
{
    const memory = fakeMemory();
    const perms = fakePermissions('owner1');
    const sched = new AgentSchedule({ memory, permissions: perms });

    let threw = false;
    try { sched.add('alice', { tool: 'xdex_swap', args: {}, intervalMs: 3600000 }); } catch { threw = true; }
    t('non-owner cannot schedule', threw);

    const task = sched.add('owner1', { tool: 'xdex_swap', args: { inputMint: 'X', amountIn: 1 }, intervalMs: 3600000, label: 'weekly buy' });
    t('owner can schedule', !!task.id && task.active);
    t('memory marked dirty', memory._touched === true);

    threw = false;
    try { sched.cancel('alice', task.id); } catch { threw = true; }
    t('non-owner cannot cancel', threw);

    const ok = sched.cancel('owner1', task.id);
    t('owner can cancel', ok === true);
    t('cancelled task is inactive', sched.list().find((x) => x.id === task.id).active === false);
}

console.log('\n[2] Guardrails: tool allow-list, minimum interval, active-task cap');
{
    const memory = fakeMemory();
    const perms = fakePermissions('owner1');
    const sched = new AgentSchedule({ memory, permissions: perms });

    let threw = false;
    try { sched.add('owner1', { tool: 'run_code', args: {}, intervalMs: 3600000 }); } catch { threw = true; }
    t('non-schedulable tool refused', threw);

    threw = false;
    try { sched.add('owner1', { tool: 'x1_send_xnt', args: {}, intervalMs: 60000 }); } catch { threw = true; }
    t('sub-1-hour interval refused', threw);

    let capHit = false;
    for (let i = 0; i < 25; i++) {
        try { sched.add('owner1', { tool: 'x1_send_xnt', args: { to: 'x', amount: 1 }, intervalMs: 3600000 }); }
        catch { capHit = true; break; }
    }
    t('active-task cap enforced', capHit);
}

console.log('\n[3] Run bookkeeping: nextRunAt advances, maxRuns retires the task');
{
    const memory = fakeMemory();
    const perms = fakePermissions('owner1');
    const sched = new AgentSchedule({ memory, permissions: perms });
    const task = sched.add('owner1', { tool: 'x1_send_xnt', args: { to: 'x', amount: 1 }, intervalMs: 3600000, maxRuns: 2 });

    t('due immediately after nextRunAt in the past', sched.dueTasks(task.nextRunAt + 1).some((x) => x.id === task.id));
    t('not due before nextRunAt', !sched.dueTasks(task.nextRunAt - 1).some((x) => x.id === task.id));

    sched.markRun(task.id, { ok: true, result: 'swapped' });
    const after1 = sched.list().find((x) => x.id === task.id);
    // nextRunAt is computed from the ACTUAL run time (lastRunAt + interval), not the
    // missed schedule slot — avoids an instant-refire pileup after downtime.
    t('nextRunAt computed from actual run time, not the old slot', after1.nextRunAt === after1.lastRunAt + task.intervalMs);
    t('runCount incremented', after1.runCount === 1);
    t('still active after run 1 of 2', after1.active === true);

    sched.markRun(task.id, { ok: false, result: 'insufficient balance' });
    const after2 = sched.list().find((x) => x.id === task.id);
    t('runCount reflects both runs', after2.runCount === 2);
    t('maxRuns reached → auto-deactivated', after2.active === false);
    t('lastResult recorded', after2.lastResult === 'insufficient balance');
    t('lastOk reflects the failed run', after2.lastOk === false);
}

console.log('\n[4] Tool ctx enforcement (prompt injection cannot spoof the owner)');
{
    const memory = fakeMemory();
    const perms = fakePermissions('owner1');
    const sched = new AgentSchedule({ memory, permissions: perms });
    const tools = buildScheduleTools(sched);
    const addTool = tools.find((x) => x.name === 'agent_schedule_add');
    const listTool = tools.find((x) => x.name === 'agent_schedule_list');

    let threw = false;
    try { await addTool.handler({ tool: 'x1_send_xnt', args: { to: 'x', amount: 1 }, intervalMs: 3600000 }, { senderContactId: 'mallory' }); }
    catch { threw = true; }
    t('agent_schedule_add refuses a non-owner ctx regardless of args', threw);

    threw = false;
    try { await listTool.handler({}, { senderContactId: 'mallory' }); } catch { threw = true; }
    t('agent_schedule_list refuses a non-owner ctx', threw);

    const r = await addTool.handler({ tool: 'x1_send_xnt', args: { to: 'x', amount: 1 }, intervalMs: 3600000 }, { senderContactId: 'owner1' });
    t('owner ctx succeeds', r.scheduled === true);
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
