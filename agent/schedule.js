'use strict';
// The schedule: which task runs when, in a JSON file that survives the process.
//
// A registered task is a capability, a request, and an instant. It is not an approval: the run it
// triggers still goes through the same kernel, under the same standing grant, and anything the
// grant does not cover still queues for a person. Registering a task can never widen what the
// agent is allowed to do, which is why this file holds no permissions at all.
const storage = require('./storage');
const port = require('../src/crypto-port');
const { createJsonState } = require('./persistence');
const { nextDailyAt } = require('./time');

const STATUSES = ['pending', 'running', 'done', 'failed', 'interrupted'];

function createSchedule(opts) {
  const options = opts || {};
  const now = options.now || (() => new Date());
  const state = createJsonState({
    file: options.file,
    lock: options.lock,
    what: 'the schedule file',
    empty: () => ({ version: 1, tasks: [] })
  });

  function tasks() {
    const parsed = state.read();
    if (!parsed || !Array.isArray(parsed.tasks)) throw new Error('STATE_CORRUPT: the schedule file has no tasks array');
    return parsed.tasks;
  }

  function list() {
    return tasks().slice();
  }

  function get(id) {
    return tasks().find((task) => task.id === id) || null;
  }

  function add(input) {
    const req = input || {};
    const capability = String(req.capability || '').trim();
    const request = String(req.request || '').trim();
    if (!capability) throw new Error('SCHEDULE_INVALID: a scheduled task needs --capability (the standing grant it runs under)');
    if (!request) throw new Error('SCHEDULE_INVALID: a scheduled task needs the request text');
    const runAt = new Date(req.runAt);
    if (!Number.isFinite(runAt.getTime())) throw new Error('SCHEDULE_INVALID: runAt is not a time');
    const task = {
      id: 'sch-' + port.randomHex(4),
      capability,
      request,
      lang: req.lang === 'ar' ? 'ar' : 'en',
      mode: req.mode || null,
      to: req.to || null,
      query: req.query || null,
      runAt: runAt.toISOString(),
      repeatDaily: req.repeatDaily || null,
      status: 'pending',
      attempts: 0,
      createdAt: new Date(now()).toISOString(),
      runId: null,
      startedAt: null,
      finishedAt: null,
      lastStatus: null,
      lastNote: null
    };
    state.update((current) => {
      current.tasks.push(task);
      return current;
    });
    return task;
  }

  function remove(id) {
    let removed = null;
    state.update((current) => {
      const index = current.tasks.findIndex((task) => task.id === id);
      if (index >= 0) {
        removed = current.tasks[index];
        current.tasks.splice(index, 1);
      }
      return current;
    });
    return removed;
  }

  // Everything that is due right now: pending, and its time has come.
  function due(at) {
    const instant = new Date(at || now()).getTime();
    return tasks().filter((task) => task.status === 'pending' && new Date(task.runAt).getTime() <= instant);
  }

  // Left 'running' by a daemon that died. Reported, never silently re-run: a side effect may
  // already have landed, and running it twice to be tidy is how a duplicate email happens.
  function interrupted() {
    return tasks().filter((task) => task.status === 'running');
  }

  function mark(id, patch) {
    let updated = null;
    state.update((current) => {
      const index = current.tasks.findIndex((task) => task.id === id);
      if (index >= 0) {
        current.tasks[index] = Object.assign({}, current.tasks[index], patch);
        updated = current.tasks[index];
      }
      return current;
    });
    return updated;
  }

  // Take a task for a run, atomically: re-read it under the lock, and only if it is still pending
  // and still due does it become 'running'. Two daemons on the same workspace therefore cannot
  // both fire the same task, and a task is never run twice because a tick overlapped a run.
  function claim(id, input) {
    const options = input || {};
    const instant = new Date(options.at || now()).getTime();
    let taken = null;
    state.update((current) => {
      const index = current.tasks.findIndex((task) => task.id === id);
      if (index < 0) return current;
      const task = current.tasks[index];
      if (task.status !== 'pending') return current;
      if (new Date(task.runAt).getTime() > instant) return current;
      current.tasks[index] = Object.assign({}, task, {
        status: 'running',
        runId: options.runId || null,
        startedAt: new Date(now()).toISOString(),
        attempts: (task.attempts || 0) + 1
      });
      taken = current.tasks[index];
      return current;
    });
    return taken;
  }

  // A daily task goes back to pending at its next occurrence, keeping the record of the last run.
  function rescheduleDaily(id, from) {
    const task = get(id);
    if (!task || !task.repeatDaily) return null;
    const next = nextDailyAt(task.repeatDaily, from || now());
    return mark(id, { status: 'pending', runAt: next.toISOString(), attempts: 0 });
  }

  return { file: state.file, list, get, add, remove, due, interrupted, mark, claim, rescheduleDaily, STATUSES };
}

module.exports = { createSchedule, STATUSES };
