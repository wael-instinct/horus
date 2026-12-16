'use strict';
// The daemon: the thing that makes a schedule real. It stays up, watches the schedule file, and
// runs a task at its time with nobody at the keyboard.
//
// Four rules it is built to keep, because each one is a way automation goes wrong:
//
//   1. It never blocks for a person. A scheduled run is unattended, so the agent queues anything
//      the standing grant does not cover and returns. There is no approval channel in this
//      process at all: no readline, no prompt, no waiting for input that will never come.
//   2. It says what it did. Every run gets a run id, a `schedule.run_started` and a
//      `schedule.run_finished` event in the persisted ledger, and one summary line on the console:
//      what ran, what queued, what failed.
//   3. A restart is not a reset. A task whose time passed while the daemon was down runs once on
//      the next start and says it was late. A task that was mid-run when the daemon died is
//      reported as interrupted and is NOT re-run, because a side effect may already have landed.
//   4. It records "running" before it runs, not after, so a crash leaves evidence instead of a
//      task that looks untouched.
//
// The honest limit, stated here as well as in the README: the daemon cannot approve anything. It
// holds no passphrase and no signer, so a step that needs an approval queues for a person, and what
// lets it act unattended is a standing grant the human signed once. "Unattended" means "the signed
// grant decided", not "someone was watching".
const port = require('../src/crypto-port');
const storage = require('./storage');
const { t } = require('./i18n');

function shownPath(file) {
  const rel = storage.relative(storage.cwd(), file);
  return rel && !rel.startsWith('..') ? rel : file;
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function createDaemon(opts) {
  const options = opts || {};
  const agent = options.agent;
  if (!agent) throw new Error('createDaemon: an agent is required');
  if (!agent.schedule) throw new Error('createDaemon: the agent has no schedule (persistence is off)');
  const out = options.out || ((line) => console.log(line));
  const lang = options.lang === 'ar' ? 'ar' : 'en';
  const tickMs = Math.max(100, Number(options.tickMs) || 5000);
  const now = options.now || (() => new Date());
  const startedAt = new Date(now());
  let stopped = false;
  let running = false;

  function stamp() {
    return new Date(now()).toISOString();
  }

  function authority() {
    return { kind: 'human', userId: agent.userId };
  }

  function ledger() {
    return agent.horus.ledger;
  }

  // Tasks the previous daemon left mid-run. Reported once, at start, never re-run.
  function reconcile() {
    const stranded = agent.schedule.interrupted();
    for (const task of stranded) {
      agent.schedule.mark(task.id, {
        status: 'interrupted',
        lastNote: 'the daemon stopped mid-run; not re-run because a side effect may have landed'
      });
      out(t(task.lang || lang, 'daemon_interrupted', { id: task.id, at: task.startedAt || '?' }));
      ledger().append({
        type: 'schedule.run_interrupted',
        taskId: null,
        actor: 'horus-daemon',
        data: { scheduleId: task.id, capability: task.capability, runId: task.runId || null, startedAt: task.startedAt || null }
      });
    }
    return stranded.length;
  }

  function summarise(task, result) {
    const rows = (result && result.results) || [];
    // The agent reports everything it ran across both planning stages; the rows are the last stage.
    // Prefer the full trace, and fall back to the rows when a run ended before it produced one.
    const ran = Array.isArray(result && result.executed) && result.executed.length > 0
      ? result.executed.slice()
      : rows.filter((row) => row.outcome && row.outcome.ok).map((row) => row.action);
    const failed = Array.isArray(result && result.failedSteps) && result.failedSteps.length > 0
      ? result.failedSteps.slice()
      : rows.filter((row) => !(row.outcome && row.outcome.ok)).map((row) => row.action);
    const queued = ((result && result.queued) || []).map((item) => item.id);
    return { ran, failed, queued, status: (result && result.status) || 'FAILED' };
  }

  async function runOne(task, late) {
    const runId = 'run-' + port.randomHex(4);
    const at = stamp();
    // Taken atomically, and recorded as running before the run: a crash leaves a task that says
    // "I was running", not "pending", and a second daemon cannot take the same task.
    const taken = agent.schedule.claim(task.id, { runId, at });
    if (!taken) return { skipped: true, runId: null };
    ledger().append({
      type: 'schedule.run_started',
      taskId: null,
      actor: 'horus-daemon',
      data: {
        scheduleId: task.id,
        capability: task.capability,
        runId,
        scheduledFor: task.runAt,
        startedAt: at,
        late: Boolean(late)
      }
    });
    out(t(task.lang || lang, 'daemon_run_started', {
      at,
      runId,
      id: task.id,
      capability: task.capability,
      late: late ? t(task.lang || lang, 'daemon_late_flag') : ''
    }));

    let result;
    try {
      result = await agent.run({
        request: task.request,
        lang: task.lang || lang,
        authority: authority(),
        unattended: true,
        capability: task.capability,
        mode: task.mode || undefined,
        to: task.to || undefined,
        query: task.query || undefined,
        runId
      });
    } catch (err) {
      result = { status: 'FAILED', code: 'DAEMON_ERROR', reason: String(err && err.message ? err.message : err), results: [] };
    }

    const summary = summarise(task, result);
    const chain = ledger().verify();
    const finishedAt = stamp();
    const note = summary.queued.length > 0
      ? 'queued ' + summary.queued.join(',') + ' for the owner'
      : (result && result.code ? String(result.code) : null);
    const settled = summary.status === 'COMPLETED' || summary.status === 'QUEUED' ? 'done' : 'failed';
    agent.schedule.mark(task.id, {
      status: settled,
      finishedAt,
      lastStatus: summary.status,
      lastNote: note
    });
    ledger().append({
      type: 'schedule.run_finished',
      taskId: null,
      actor: 'horus-daemon',
      data: {
        scheduleId: task.id,
        capability: task.capability,
        runId,
        status: summary.status,
        code: (result && result.code) || null,
        ran: summary.ran,
        failed: summary.failed,
        queued: summary.queued,
        late: Boolean(late),
        chain: { ok: chain.ok, length: chain.length, head: chain.head }
      }
    });
    out(t(task.lang || lang, 'daemon_run_summary', {
      ran: summary.ran.join(', ') || t(task.lang || lang, 'daemon_none'),
      queued: summary.queued.join(', ') || t(task.lang || lang, 'daemon_none'),
      failed: summary.failed.join(', ') || t(task.lang || lang, 'daemon_none'),
      status: summary.status,
      chain: t(task.lang || lang, chain.ok ? 'chain_ok' : 'chain_broken'),
      n: chain.length
    }));

    if (task.repeatDaily && settled === 'done') {
      const next = agent.schedule.rescheduleDaily(task.id, new Date(finishedAt));
      if (next) out(t(task.lang || lang, 'daemon_rescheduled', { id: task.id, at: next.runAt }));
    }
    return { runId, summary, chain };
  }

  // One pass: everything due right now, in the order it was registered.
  async function tick() {
    const at = stamp();
    const due = agent.schedule.due(at);
    const results = [];
    for (const task of due) {
      const late = new Date(task.runAt).getTime() < startedAt.getTime();
      if (late) out(t(task.lang || lang, 'daemon_late', { id: task.id, at: task.runAt }));
      results.push(await runOne(task, late));
    }
    return { at, due: due.length, results };
  }

  async function start() {
    running = true;
    stopped = false;
    reconcile();
    const chain = ledger().verify();
    out(t(lang, 'daemon_start', {
      dir: agent.state ? shownPath(agent.state.dir) : '-',
      tick: Math.round(tickMs / 1000),
      ok: t(lang, chain.ok ? 'chain_ok' : 'chain_broken'),
      n: chain.length,
      grants: (await agent.horus.authority.listStandingGrants()).length
    }));
    const pending = agent.schedule.list().filter((task) => task.status === 'pending').length;
    if (pending === 0) out(t(lang, 'daemon_nothing_scheduled'));
    while (!stopped) {
      await tick();
      if (stopped) break;
      await sleep(tickMs);
    }
    running = false;
    return { stopped: true };
  }

  function stop() {
    stopped = true;
  }

  return {
    tick,
    start,
    stop,
    reconcile,
    isRunning: () => running,
    tickMs,
    startedAt: () => new Date(startedAt.getTime())
  };
}

module.exports = { createDaemon };
