'use strict';
// A second process, on purpose.
//
// The persistence tests need a real restart and two real writers. A second object in the same
// process would prove nothing about a grants file or a shared chain, so this file is the process
// they start: it takes a command and a workspace, does one thing, and prints one JSON line.
//
//   node tests/fixtures/worker.js grant  <workspace> '<json spec>'
//   node tests/fixtures/worker.js grants <workspace>
//   node tests/fixtures/worker.js run    <workspace> '<json spec>'
//   node tests/fixtures/worker.js spend  <workspace> '<json spec>'   (waits for "go" on stdin)
//   node tests/fixtures/worker.js authorize <workspace> '<json spec>' (waits for "go" on stdin)
//   node tests/fixtures/worker.js append <workspace> <count>
//   node tests/fixtures/worker.js verify <workspace>
//   node tests/fixtures/worker.js queue-add   <workspace> '<json entry>'  (waits for "go" on stdin)
//   node tests/fixtures/worker.js approve     <workspace> <queue id>     (waits for "go" on stdin)
//   node tests/fixtures/worker.js sched-add   <workspace> '<json spec>'  (waits for "go" on stdin)
//   node tests/fixtures/worker.js sched-claim <workspace> <task id>      (waits for "go" on stdin)
//   node tests/fixtures/worker.js lock-fence <workspace>                 (waits for "go" on stdin)
//   node tests/fixtures/worker.js gw-issue   <workspace> '<json spec>'
//   node tests/fixtures/worker.js gw-exec    <workspace> '<json spec>'   (waits for "go" on stdin)
const { createAgent } = require('../../agent/agent');
const { createScriptedApproval } = require('../../agent/approval');
const { createLedger } = require('../../src/ledger');
const { createJournal, statePaths } = require('../../agent/persistence');
const { createQueue } = require('../../agent/queue');
const { createSchedule } = require('../../agent/schedule');
const path = require('path');
const { humanKeyOptions, signAuthorize, signGrantStanding } = require('../human');

const AUTHORITY = { kind: 'human', userId: 'user-wael' };
const command = process.argv[2];
const workspace = process.argv[3];
const payload = process.argv[4];

function print(value) {
  process.stdout.write(JSON.stringify(value) + '\n');
}

function codeOf(err) {
  const message = String(err && err.message ? err.message : err);
  const match = message.match(/\b([A-Z][A-Z0-9_]{3,})\b/);
  return match ? match[1] : 'ERROR';
}

// Every child that races another one loads its file first and then waits here, so all of them have
// the same picture of the file before any of them writes. That is the race, not an artefact of one
// process starting later than the other.
function waitForGo() {
  print({ ready: true, pid: process.pid });
  return new Promise((resolve) => {
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (chunk) => {
      if (String(chunk).indexOf('go') >= 0) resolve();
    });
    process.stdin.resume();
  });
}

function buildAgent(extra) {
  return createAgent(Object.assign({
    // No authorityFactory: this process is one of several on the same workspace, and the whole
    // point of these tests is that they all reach the one authority for it.
    userId: 'user-wael',
    workspace,
    out: () => {},
    approval: null,
    env: {},
    mode: 'scripted'
  }, humanKeyOptions(), extra || {}));
}

async function main() {
  if (command === 'grant') {
    const spec = JSON.parse(payload);
    const agent = buildAgent();
    const grant = await signGrantStanding(agent.horus.authority, {
      id: spec.id,
      capability: spec.capability,
      actions: spec.actions,
      params: spec.params || {},
      budget: spec.budget,
      expiresAt: new Date(Date.now() + (spec.days || 1) * 24 * 60 * 60 * 1000).toISOString(),
      authority: AUTHORITY
    });
    print({ grant });
    return;
  }

  if (command === 'grants') {
    const agent = buildAgent();
    print({ grants: await agent.horus.authority.listStandingGrants(), restored: (await agent.horus.authority.restored()).grants });
    return;
  }

  if (command === 'run') {
    const spec = JSON.parse(payload);
    const agent = buildAgent({ approval: createScriptedApproval({ answers: ['y', 'y', 'y', 'y'] }) });
    const result = await agent.run({
      request: spec.request,
      lang: 'en',
      authority: AUTHORITY,
      unattended: Boolean(spec.capability),
      capability: spec.capability || null
    });
    print({
      status: result.status,
      runId: result.runId,
      executed: result.executed,
      persisted: await agent.horus.ledger.verify()
    });
    return;
  }

  // One spend, at the moment the parent says go. The agent is built first and only then does the
  // worker wait, so every child has loaded the same grants file before any of them spends: that is
  // the race the test is about, and it is the race a person hits with two daemons.
  if (command === 'spend') {
    const spec = JSON.parse(payload);
    const agent = buildAgent();
    print({ ready: true, pid: process.pid });
    await new Promise((resolve) => {
      process.stdin.setEncoding('utf8');
      process.stdin.on('data', (chunk) => {
        if (String(chunk).indexOf('go') >= 0) resolve();
      });
      process.stdin.resume();
    });
    try {
      // No statement: this run is covered by a standing grant a human signed, and the kernel checks
      // that the grant carries that signature.
      const capsule = await agent.horus.authority.authorize({
        taskId: spec.taskId || ('task-' + process.pid),
        agentId: 'agent-1',
        steps: [{ action: 'email.send', params: { to: 'demo@example.com', subject: 's', body: 'b' } }],
        provenance: [{ action: 'email.send', marked: [], taintedDestinations: [] }],
        capability: spec.capability
      });
      print({ ok: true, capsuleId: capsule.id });
    } catch (err) {
      print({ ok: false, code: err.code || 'ERROR', message: String(err.message) });
    }
    // The wait above resumed stdin; close it so the process can end after the answer is written.
    process.stdin.destroy();
    return;
  }

  if (command === 'authorize') {
    // Two of these, on one workspace, with one single-use approval between them: exactly one may
    // turn it into a capsule. Both load the workspace first and wait, so neither starts late.
    const spec = JSON.parse(payload);
    const agent = buildAgent();
    print({ ready: true, pid: process.pid });
    await new Promise((resolve) => {
      process.stdin.setEncoding('utf8');
      process.stdin.on('data', (chunk) => {
        if (String(chunk).indexOf('go') >= 0) resolve();
      });
      process.stdin.resume();
    });
    try {
      const capsule = await signAuthorize(agent.horus.authority, {
        taskId: spec.taskId,
        agentId: 'agent-1',
        steps: [{ action: 'email.send', params: spec.params }],
        provenance: [{ action: 'email.send', marked: [], taintedDestinations: [] }]
      });
      print({ ok: true, capsuleId: capsule.id });
    } catch (err) {
      print({ ok: false, code: err.code || 'ERROR', message: String(err.message) });
    }
    process.stdin.destroy();
    return;
  }

  if (command === 'append') {
    const count = Number(payload);
    const paths = statePaths(workspace);
    const journal = createJournal({ file: paths.ledger, lock: paths.ledgerLock });
    const ledger = createLedger({ journal });
    for (let i = 0; i < count; i += 1) {
      ledger.append({ type: 'concurrency.probe', actor: 'worker-' + process.pid, data: { i } });
    }
    print({ length: ledger.length, corruption: ledger.corruption });
    return;
  }

  // Batch 1(f): a real second process writes a security incident into the shared chain, so the
  // AOCS test proves the monitor reads the file rather than this process's own view of it.
  if (command === 'incident') {
    const spec = JSON.parse(payload || '{}');
    const paths = statePaths(workspace);
    const journal = createJournal({ file: paths.ledger, lock: paths.ledgerLock });
    const ledger = createLedger({ journal });
    const event = ledger.append({
      type: 'security.incident',
      taskId: spec.taskId || 'task-incident',
      actor: 'execution-gateway',
      data: {
        incidentType: spec.incidentType || 'SCOPE_VIOLATION',
        action: spec.action || 'web.search',
        agentId: spec.agentId || 'agent-1'
      }
    });
    print({ ok: true, pid: process.pid, seq: event.seq, hash: event.hash });
    return;
  }

  if (command === 'verify') {
    const agent = buildAgent();
    print({ chain: await agent.horus.ledger.verify() });
    return;
  }

  // The queue, without building an agent: five of these start at once and each must keep its own
  // entry, so the child only needs the file and its lock.
  if (command === 'queue-add') {
    const entry = JSON.parse(payload);
    const queue = createQueue({ file: path.join(workspace, 'queue.json'), lock: path.join(workspace, 'queue.lock') });
    await waitForGo();
    try {
      const item = queue.add(entry);
      print({ ok: true, id: item.id });
    } catch (err) {
      print({ ok: false, code: codeOf(err), message: String(err && err.message ? err.message : err) });
    }
    process.stdin.destroy();
    return;
  }

  // The production approval path: the whole agent, the real queue file, and whatever the run does.
  if (command === 'approve') {
    const agent = buildAgent({ approval: createScriptedApproval({ answers: ['y', 'y', 'y', 'y'] }) });
    await waitForGo();
    try {
      const run = await agent.approveQueued(payload, { authority: AUTHORITY });
      print({ ok: true, status: run && run.status });
    } catch (err) {
      print({ ok: false, code: codeOf(err), message: String(err && err.message ? err.message : err) });
    }
    process.stdin.destroy();
    return;
  }

  // Hold the workspace lock and report whether it is still ours, before and after a pause the parent
  // uses to replace it underneath us. That is the fence the critical section relies on.
  // A capsule issued by this process, so two other processes can try to spend it at the same time.
  if (command === 'gw-issue') {
    const spec = JSON.parse(payload);
    const agent = buildAgent();
    const capsule = await signAuthorize(agent.horus.authority, {
      taskId: spec.taskId || 'task-gw',
      agentId: 'agent-1',
      steps: [{ action: 'web.search', params: { query: 'q' } }],
      maxUses: spec.maxUses || 1
    });
    print({ ok: true, capsule });
    return;
  }

  // One gateway execution, at the moment the parent says go. The agent is built first, so the
  // gateway has rebuilt its counters from the ledger before any of them runs anything.
  if (command === 'gw-exec') {
    const spec = JSON.parse(payload);
    const agent = buildAgent();
    await waitForGo();
    try {
      const result = await agent.horus.gateway.execute({
        capsule: spec.capsule,
        action: 'web.search',
        params: { query: 'q' },
        idempotencyKey: spec.key
      });
      print({ ok: result.ok === true, code: result.code || null, replayed: Boolean(result.replayed) });
    } catch (err) {
      print({ ok: false, code: codeOf(err), message: String(err && err.message ? err.message : err) });
    }
    process.stdin.destroy();
    return;
  }

  if (command === 'lock-fence') {
    const storage = require('../../agent/storage.node.js');
    const lockPath = path.join(workspace, 'state', 'state.lock');
    await waitForGo();
    let before = null;
    let after = null;
    storage.withLock(lockPath, (held) => {
      before = held && typeof held.stillHeld === 'function' ? held.stillHeld() : null;
      print({ inside: true, before });
      storage.sleepSync(600);
      after = held && typeof held.stillHeld === 'function' ? held.stillHeld() : null;
      print({ inside: false, after });
    });
    process.stdin.destroy();
    return;
  }

  if (command === 'sched-add') {
    const spec = JSON.parse(payload);
    const paths = statePaths(workspace);
    const schedule = createSchedule({ file: paths.schedule, lock: paths.stateLock });
    await waitForGo();
    try {
      const task = schedule.add(spec);
      print({ ok: true, id: task.id });
    } catch (err) {
      print({ ok: false, code: codeOf(err), message: String(err && err.message ? err.message : err) });
    }
    process.stdin.destroy();
    return;
  }

  if (command === 'sched-claim') {
    const paths = statePaths(workspace);
    const schedule = createSchedule({ file: paths.schedule, lock: paths.stateLock });
    await waitForGo();
    try {
      const task = schedule.claim(payload, { at: new Date().toISOString() });
      print({ ok: true, claimed: Boolean(task) });
    } catch (err) {
      // A refusal is a result, not a crash: the test can then say what happened instead of waiting.
      print({ ok: false, code: codeOf(err), message: String(err && err.message ? err.message : err) });
    }
    process.stdin.destroy();
    return;
  }

  throw new Error('unknown worker command: ' + command);
}

main().catch((err) => {
  process.stderr.write(String(err && err.stack ? err.stack : err) + '\n');
  process.exitCode = 1;
});
