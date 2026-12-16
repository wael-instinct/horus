'use strict';
// The scheduler, tested as a scheduler: a task registered for a time, a daemon that stays up, and
// a run that happens with nobody at the keyboard.
//
// The three things that must never quietly change: a scheduled run only does what the standing
// grant covers, anything outside it queues instead of waiting for a person who is not there, and a
// task that was missed while the daemon was down runs once - not never, and not twice.
const a = require('./assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { createAgent } = require('../agent/agent');
const { createDaemon } = require('../agent/daemon');
const { createScriptedApproval } = require('../agent/approval');
const { parseWhen, parseDuration, nextDailyAt } = require('../agent/time');
const { humanKeyOptions, signGrantStanding } = require('./human');

const AUTHORITY = { kind: 'human', userId: 'user-wael' };
const EN_REQUEST = 'search for AI agent governance, write a report and email it to demo@example.com';

// The temp workspace is created and remembered by tests/tmp.js, which removes it on exit.
const tempWorkspace = require('./tmp').tempWorkspace;

// The approval channel answers NO. A scheduled run that consulted it would refuse, so "nothing was
// refused and nothing was asked" is a fact this rig can prove.
function makeRig() {
  const lines = [];
  const workspace = tempWorkspace();
  const approval = createScriptedApproval({ answers: ['n', 'n', 'n'] });
  const agent = createAgent(Object.assign({
    userId: 'user-wael',
    workspace,
    out: (line) => lines.push(String(line)),
    approval,
    env: {},
    mode: 'scripted'
  }, humanKeyOptions()));
  return { agent, lines, workspace, approval, text: () => lines.join('\n') };
}

function giveGrant(agent, id, actions, params) {
  // The grant is the authority's to record now: the agent holds no kernel to write it with.
  return signGrantStanding(agent.horus.authority, {
    id,
    capability: id,
    actions,
    params: params || {},
    budget: { maxUses: 10, perDay: 5 },
    expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString(),
    authority: AUTHORITY
  });
}

const SEND_SCOPE = { 'email.send': { to: { allow: ['demo@example.com'] }, subject: { any: true }, body: { any: true } } };

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitFor(predicate, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    if (predicate()) return true;
    if (Date.now() > deadline) return false;
    await sleep(50);
  }
}

function outboxCount(workspace) {
  const dir = path.join(workspace, 'outbox');
  return fs.existsSync(dir) ? fs.readdirSync(dir).length : 0;
}

module.exports = [
  {
    name: 'SCHEDULE - a task fires at its time with nobody at the keyboard, and says what it ran',
    fn: async () => {
      const rig = makeRig();
      await giveGrant(rig.agent, 'cap-all', ['web.search', 'files.write', 'email.send'], SEND_SCOPE);
      const runAt = new Date(Date.now() + 1200);
      const task = rig.agent.schedule.add({
        capability: 'cap-all',
        request: EN_REQUEST,
        lang: 'en',
        runAt: runAt.toISOString()
      });

      const daemon = createDaemon({ agent: rig.agent, out: (line) => rig.lines.push(String(line)), tickMs: 200 });
      const loop = daemon.start();
      const fired = await waitFor(() => (rig.agent.schedule.get(task.id) || {}).status === 'done', 10000);
      daemon.stop();
      await loop;
      a.ok(fired, 'the task reached a finished state: ' + JSON.stringify(rig.agent.schedule.get(task.id)));

      const settled = rig.agent.schedule.get(task.id);
      a.equal(settled.lastStatus, 'COMPLETED');
      a.ok(settled.startedAt, 'the run recorded when it started');
      a.ok(new Date(settled.startedAt).getTime() >= runAt.getTime(), 'it ran at its time, not before it');

      const events = (await rig.agent.horus.ledger.list());
      const started = events.filter((e) => e.type === 'schedule.run_started');
      a.equal(started.length, 1, 'one start, in the ledger');
      a.equal(started[0].data.scheduleId, task.id);
      a.equal(started[0].data.runId, settled.runId);
      const finished = events.filter((e) => e.type === 'schedule.run_finished');
      a.equal(finished.length, 1);
      a.equal(finished[0].data.runId, settled.runId);
      a.equal(finished[0].data.status, 'COMPLETED');
      a.equal(finished[0].data.ran.join(','), 'web.search,files.write,email.send');
      a.equal(finished[0].data.queued.length, 0);
      a.equal(finished[0].data.failed.length, 0);

      a.equal(rig.approval.seen.length, 0, 'a scheduled run never asks a person a question');
      a.equal(outboxCount(rig.workspace), 1, 'the send the grant covered actually happened');
      a.ok((await rig.agent.horus.ledger.verify()).ok, 'the persisted chain verifies after the scheduled run');
      a.ok(/ran: web\.search, files\.write, email\.send/.test(rig.text()), 'the console summary says what ran');
    }
  },
  {
    name: 'SCHEDULE - a scheduled run queues the step outside its grant instead of blocking',
    fn: async () => {
      const rig = makeRig();
      await giveGrant(rig.agent, 'cap-read', ['web.search', 'files.write']);   // no email.send
      const task = rig.agent.schedule.add({
        capability: 'cap-read',
        request: EN_REQUEST,
        lang: 'en',
        runAt: new Date(Date.now() - 1000).toISOString()
      });

      const daemon = createDaemon({ agent: rig.agent, out: (line) => rig.lines.push(String(line)), tickMs: 200 });
      const tick = await daemon.tick();
      a.equal(tick.due, 1);

      const settled = rig.agent.schedule.get(task.id);
      a.equal(settled.lastStatus, 'QUEUED', 'the run finished instead of waiting');
      const queue = rig.agent.listQueue();
      a.equal(queue.length, 1);
      a.equal(queue[0].steps.map((s) => s.action).join(','), 'email.send', 'exactly the uncovered step is waiting');
      // The trace travels with the entry, so the approval a person gives tomorrow runs a plan whose
      // values were traced today, and the kernel does not refuse it for having no trace.
      a.ok(Array.isArray(queue[0].provenance), 'the queued entry carries a provenance trace');
      a.equal(queue[0].provenance.length, queue[0].steps.length, 'one trace per queued step');
      a.deepStrictEqual(queue[0].provenance[0].taintedDestinations, [], 'and this one is not tainted');
      a.equal(outboxCount(rig.workspace), 0, 'silence is not approval: nothing was sent');
      a.equal(rig.approval.seen.length, 0, 'it did not ask, so it could not wait');

      const finished = (await rig.agent.horus.ledger.list()).find((e) => e.type === 'schedule.run_finished');
      a.ok(finished, 'the run is in the ledger');
      a.equal(finished.data.status, 'QUEUED');
      a.equal(finished.data.queued.length, 1);
      a.equal(finished.data.ran.join(','), 'web.search,files.write');
      a.ok(/queued: q-/.test(rig.text()), 'the summary says what queued');
      a.ok(/waiting for your approval/.test(rig.text()), 'and that it is waiting for him');
    }
  },
  {
    name: 'SCHEDULE - a task whose time passed while the daemon was down runs once on the next start, and says so',
    fn: async () => {
      const rig = makeRig();
      await giveGrant(rig.agent, 'cap-all', ['web.search', 'files.write', 'email.send'], SEND_SCOPE);
      const runAt = new Date(Date.now() - 60 * 1000).toISOString();
      const task = rig.agent.schedule.add({ capability: 'cap-all', request: EN_REQUEST, lang: 'en', runAt });

      a.equal((await rig.agent.horus.ledger.list()).filter((e) => e.type === 'schedule.run_started').length, 0,
        'nothing ran while there was no daemon');

      // the next start
      const daemon = createDaemon({ agent: rig.agent, out: (line) => rig.lines.push(String(line)), tickMs: 200 });
      await daemon.tick();
      a.equal(rig.agent.schedule.get(task.id).status, 'done');
      a.ok(/missed while the daemon was down/.test(rig.text()), 'it says the task was late');

      // and it is not run again on the next ticks
      await daemon.tick();
      await daemon.tick();
      const events = (await rig.agent.horus.ledger.list());
      a.equal(events.filter((e) => e.type === 'schedule.run_started').length, 1, 'exactly once');
      a.equal(events.filter((e) => e.type === 'schedule.run_finished').length, 1);
      a.equal(outboxCount(rig.workspace), 1, 'one send, not three');
      a.equal(rig.agent.schedule.claim(task.id, { runId: 'run-second-daemon' }), null,
        'a second daemon cannot take a task that has already run');
    }
  },
  {
    name: 'SCHEDULE - a run interrupted by a dead daemon is reported, never silently repeated',
    fn: async () => {
      const rig = makeRig();
      await giveGrant(rig.agent, 'cap-read', ['web.search']);
      const task = rig.agent.schedule.add({
        capability: 'cap-read',
        request: 'search for AI agent governance',
        lang: 'en',
        runAt: new Date(Date.now() - 1000).toISOString()
      });
      // what a daemon that died mid-run leaves behind
      rig.agent.schedule.mark(task.id, { status: 'running', startedAt: new Date().toISOString(), runId: 'run-dead' });

      const daemon = createDaemon({ agent: rig.agent, out: (line) => rig.lines.push(String(line)), tickMs: 200 });
      daemon.reconcile();
      const settled = rig.agent.schedule.get(task.id);
      a.equal(settled.status, 'interrupted');
      a.ok(/interrupted mid-run/.test(rig.text()), 'the console says what happened');
      a.equal((await rig.agent.horus.ledger.list()).filter((e) => e.type === 'schedule.run_started').length, 0,
        'it was not re-run: a side effect may already have landed');
      a.ok((await rig.agent.horus.ledger.list()).some((e) => e.type === 'schedule.run_interrupted' && e.data.runId === 'run-dead'));
    }
  },
  {
    name: 'SCHEDULE - register, list and remove survive the process, and a time is parsed rather than guessed',
    fn: async () => {
      const from = new Date('2026-12-13T05:00:00Z');
      a.equal(parseDuration('90s'), 90000);
      a.equal(parseDuration('2m'), 120000);
      a.equal(parseDuration('1h'), 3600000);
      a.equal(parseWhen({ in: '90s' }, from).getTime() - from.getTime(), 90000);
      const iso = parseWhen({ at: '2026-12-14T09:00:00' }, from);
      a.equal(iso.getHours(), 9);
      a.equal(iso.getMinutes(), 0);
      a.ok(nextDailyAt('04:00', from).getTime() > from.getTime(), 'a time already past today lands tomorrow');
      a.throws(() => parseWhen({}, from), 'SCHEDULE_INVALID');
      a.throws(() => parseWhen({ at: '21:00', in: '5m' }, from), 'SCHEDULE_INVALID');
      a.throws(() => parseWhen({ at: '25:99' }, from), 'SCHEDULE_INVALID');
      a.throws(() => parseDuration('soon'), 'SCHEDULE_INVALID');

      const rig = makeRig();
      a.throws(() => rig.agent.schedule.add({ request: 'no capability', runAt: new Date().toISOString() }), 'SCHEDULE_INVALID');
      a.throws(() => rig.agent.schedule.add({ capability: 'c', runAt: new Date().toISOString() }), 'SCHEDULE_INVALID');

      const task = rig.agent.schedule.add({
        capability: 'c',
        request: 'search for AI agent governance',
        lang: 'en',
        runAt: new Date(Date.now() + 60000).toISOString()
      });
      a.equal(rig.agent.schedule.list().length, 1);
      a.equal(rig.agent.schedule.get(task.id).status, 'pending');
      a.equal(rig.agent.schedule.due(new Date().toISOString()).length, 0, 'a future task is not due');

      // a second process sees the registration
      const reopened = createAgent(Object.assign({  userId: 'user-wael', workspace: rig.workspace, out: () => {}, approval: null, env: {}, mode: 'scripted' }, humanKeyOptions()));
      a.equal(reopened.schedule.list().length, 1);
      a.equal(reopened.schedule.list()[0].id, task.id);

      a.equal(rig.agent.schedule.remove(task.id).id, task.id);
      a.equal(rig.agent.schedule.list().length, 0);
      a.equal(reopened.schedule.list().length, 0, 'the removal is on disk too');
    }
  }
];
