'use strict';
// Two processes on one queue file, and two daemons on one schedule file.
//
// The grants file had the defect in Task A: read, check, act, write, with nothing between the check
// and the act. The queue and the schedule are the same shape in two other places.
//
// The queue had no lock at all: every write was a whole-file rewrite from a copy read a moment
// earlier, so two processes adding at once each wrote a list that was missing the other's entry,
// and two processes approving the same entry each saw it as pending and each ran it.
//
// The schedule does its read-modify-write under the workspace lock, but that lock was broken in a
// second way: two processes that both judge the same old lock abandoned both removed it, and one of
// them removed the lock the other had just taken. Two daemons then read the same pending task and
// both claimed it. The claim is a whole-file rewrite, so a real schedule file widens the window
// that the second removal has to land in; test 3 builds one on purpose.
//
// Every child here is a real node process, loads its file first, and only then waits for the parent
// to say "go", so all of them start from the same picture of the file.
const a = require('./assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { spawn } = require('child_process');

const ROOT = path.join(__dirname, '..');
const WORKER = path.join(__dirname, 'fixtures', 'worker.js');
const { ensureAuthority } = require('./daemon-rig');

// The temp workspace is created and remembered by tests/tmp.js, which removes it on exit.
const tempWorkspace = require('./tmp').tempWorkspace;

// One child, start to finish, for the setup steps that are not part of the race.
async function runWorker(args) {
  await ensureAuthority(args[1]);
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [WORKER].concat(args), { cwd: ROOT });
    let out = '';
    let err = '';
    child.stdout.on('data', (chunk) => { out += chunk; });
    child.stderr.on('data', (chunk) => { err += chunk; });
    child.on('error', reject);
    child.on('close', (code) => {
      const line = out.split('\n').filter((row) => row.trim().startsWith('{')).pop();
      resolve({ code, out, err, json: line ? JSON.parse(line) : null });
    });
    // The setup commands wait for "go" like the racers do, so one child can be run start to finish.
    child.stdin.end('go\n');
  });
}

// A child that loads its file, says ready, and waits for "go" before it writes.
async function racer(args) {
  await ensureAuthority(args[1]);
  const child = spawn(process.execPath, [WORKER].concat(args), { cwd: ROOT });
  const state = { ready: null, result: null, stderr: '' };
  const waiting = { ready: [], result: [] };
  let buffer = '';
  child.stdout.setEncoding('utf8');
  child.stdout.on('data', (chunk) => {
    buffer += chunk;
    let cut = buffer.indexOf('\n');
    while (cut >= 0) {
      const line = buffer.slice(0, cut).trim();
      buffer = buffer.slice(cut + 1);
      cut = buffer.indexOf('\n');
      if (!line.startsWith('{')) continue;
      const message = JSON.parse(line);
      if (message.ready) {
        state.ready = message;
        waiting.ready.splice(0).forEach((fn) => fn(message));
      } else {
        state.result = message;
        waiting.result.splice(0).forEach((fn) => fn(message));
      }
    }
  });
  child.stderr.setEncoding('utf8');
  child.stderr.on('data', (chunk) => { state.stderr += chunk; });
  const exit = new Promise((resolve) => child.on('close', (code) => resolve(code)));
  return {
    ready: () => (state.ready ? Promise.resolve(state.ready) : new Promise((resolve) => waiting.ready.push(resolve))),
    result: () => (state.result ? Promise.resolve(state.result) : new Promise((resolve) => waiting.result.push(resolve))),
    go: () => { child.stdin.write('go\n'); child.stdin.end(); },
    exit,
    stderr: () => state.stderr
  };
}

async function race(argsList) {
  const workers = [];
  for (const args of argsList) workers.push(await racer(args));
  // A child that never reports ready would hang the whole suite, so every wait has a deadline.
  // The timer stays referenced while the wait is open, so a child that dies without a result fails
  // the test instead of letting node exit quietly; and it is cleared as soon as the wait settles, so
  // a finished test does not sit on an open timer.
  const deadline = (promise, what) => {
    let timer = null;
    const guard = new Promise((resolve, reject) => {
      timer = setTimeout(() => reject(new Error('timeout waiting for ' + what)), 20000);
    });
    return Promise.race([promise, guard]).finally(() => { if (timer) clearTimeout(timer); });
  };
  await Promise.all(workers.map((w) => deadline(w.ready(), 'ready')));
  workers.forEach((w) => w.go());
  const results = await Promise.all(workers.map((w) => deadline(w.result(), 'result')));
  await Promise.all(workers.map((w) => deadline(w.exit, 'exit')));
  return { results, stderr: workers.map((w) => w.stderr()).join('') };
}

function readQueue(ws) {
  return JSON.parse(fs.readFileSync(path.join(ws, 'queue.json'), 'utf8'));
}

function scheduleTask(overrides) {
  return Object.assign({
    id: 'sch-target', capability: 'cap-y', request: 'send the report', lang: 'en',
    mode: null, to: null, query: null, runAt: new Date(Date.now() - 1000).toISOString(),
    repeatDaily: null, status: 'pending', attempts: 0, createdAt: new Date().toISOString(),
    runId: null, startedAt: null, finishedAt: null, lastStatus: null, lastNote: null
  }, overrides || {});
}

function writeSchedule(ws, tasks) {
  fs.mkdirSync(path.join(ws, 'state'), { recursive: true });
  fs.writeFileSync(path.join(ws, 'state', 'schedule.json'), JSON.stringify({ version: 1, tasks }, null, 2));
}

// An old lock left by a process that is gone: the state two daemons find after a crash, and the
// only situation in which either of them decides to break it.
function staleLock(ws) {
  const lockPath = path.join(ws, 'state', 'state.lock');
  // A real abandoned lock is a file whose content names the holder that died: its pid is not
  // running any more, and its age is past the window.
  fs.writeFileSync(lockPath, '999999-dead-holder');
  const when = new Date(Date.now() - 60000);
  fs.utimesSync(lockPath, when, when);
}

const SEND_STEP = { action: 'email.send', params: { to: 'demo@example.com', subject: 's', body: 'b' } };

module.exports = [
  {
    // The queue's decision is "look at the entry, run it, mark it done". Two processes approving the
    // same entry each see it pending and each run the whole task: one queued email, sent twice.
    name: 'QUEUE - two processes cannot both approve and run the same queued item',
    fn: async () => {
      const ws = tempWorkspace('q-approve');
      // One agent built alone first, so the workspace key exists before the race: the race is about
      // the queue, not about two processes creating a key at the same time.
      await runWorker(['grants', ws]);
      const added = await runWorker(['queue-add', ws, JSON.stringify({ request: 'send the report', steps: [SEND_STEP] })]);
      a.ok(added.json && added.json.id, 'the queue entry was created: ' + JSON.stringify(added));

      const { results, stderr } = await race([['approve', ws, added.json.id], ['approve', ws, added.json.id]]);
      a.equal(stderr, '', 'no child wrote to stderr: ' + stderr);
      const ran = results.filter((r) => r.ok === true);
      const lost = results.filter((r) => r.ok === false);
      a.equal(ran.length, 1, 'exactly one process may run the queued task; got ' + JSON.stringify(results));
      a.equal(lost.length, 1, 'and the other one stops');
      a.ok(/QUEUE_TAKEN/.test(String(lost[0].code) + ' ' + String(lost[0].message)),
        'the loser is told the entry was taken: ' + JSON.stringify(lost[0]));
      const file = readQueue(ws);
      a.equal(file.items.length, 1, 'the queue still holds one entry, not one per process');
      a.equal(file.items[0].status, 'approved', 'and it is recorded once: ' + JSON.stringify(file.items[0]));
    }
  },
  {
    // Without a lock, five adds each write their own list: the last write wins and the rest of the
    // entries are gone, even though every add reported success.
    name: 'QUEUE - five processes adding at once keep all five entries',
    fn: async () => {
      const ws = tempWorkspace('q-add');
      const list = [];
      for (let i = 0; i < 5; i += 1) list.push(['queue-add', ws, JSON.stringify({ request: 'send the report ' + i, steps: [] })]);
      const { results, stderr } = await race(list);
      a.equal(stderr, '', 'no child wrote to stderr: ' + stderr);
      a.equal(results.filter((r) => r.ok === true).length, 5, 'every add reported success: ' + JSON.stringify(results));
      const file = readQueue(ws);
      a.equal(file.items.length, 5, 'every entry that reported success is on the file: ' + JSON.stringify(file.items.map((i) => i.id)));
      a.equal(new Set(file.items.map((i) => i.id)).size, 5, 'and they are five different entries');
      a.equal(new Set(file.items.map((i) => i.request)).size, 5, 'one per process, none dropped');
    }
  },
  {
    // The decision is taken once, under the lock, before any work starts: a second caller that read
    // the same entry a moment earlier gets null instead of a second copy of the task.
    name: 'QUEUE - an entry is taken once, and the second take gets nothing',
    fn: async () => {
      const ws = tempWorkspace('q-take');
      const { createQueue } = require('../agent/queue');
      const queue = createQueue({ file: path.join(ws, 'queue.json'), lock: path.join(ws, 'queue.lock') });
      const item = queue.add({ request: 'send the report', steps: [SEND_STEP] });
      const first = queue.take(item.id, { status: 'approving' }, { expect: ['pending'] });
      const second = queue.take(item.id, { status: 'approving' }, { expect: ['pending'] });
      a.ok(first, 'the first caller takes it');
      a.equal(second, null, 'the second caller gets nothing');
      a.equal(queue.get(item.id).status, 'approving', 'the entry records the decision');
      const denied = queue.take(item.id, { status: 'denied' }, { expect: ['pending'] });
      a.equal(denied, null, 'an entry already being approved cannot be denied underneath it');
    }
  },
  {
    // Two daemons start together, find a lock left by the daemon that died, both judge it abandoned,
    // and both claim the same due task. The task then runs twice with nobody at the keyboard.
    // The schedule file is large on purpose: claiming rewrites the whole file, and that is the
    // window the second lock removal has to land in. A real schedule grows the same way.
    name: 'SCHEDULE - five daemons cannot both claim the same due task',
    fn: async () => {
      const ws = tempWorkspace('s-claim');
      const target = scheduleTask();
      const filler = [];
      for (let i = 0; i < 3000; i += 1) {
        filler.push(scheduleTask({ id: 'sch-f' + i, status: 'done', request: 'x'.repeat(120) }));
      }
      writeSchedule(ws, [target].concat(filler));
      staleLock(ws);

      const list = [];
      for (let i = 0; i < 5; i += 1) list.push(['sched-claim', ws, target.id]);
      const { results, stderr } = await race(list);
      const claimed = results.filter((r) => r.claimed === true);
      a.equal(claimed.length, 1, 'exactly one daemon may claim the task; got ' + JSON.stringify(results) + ' stderr: ' + stderr);
      const onFile = JSON.parse(fs.readFileSync(path.join(ws, 'state', 'schedule.json'), 'utf8')).tasks;
      const after = onFile.find((task) => task.id === target.id);
      a.equal(after.status, 'running', 'the file says one run started');
      a.equal(after.attempts, 1, 'and it was attempted once, not once per daemon');
    }
  },
  {
    // The fence under the lock, deterministically. A holder is inside the critical section; the lock
    // is replaced underneath it (which is what a break by another process amounts to); the holder must
    // see that the lock is no longer its own, and must not delete the lock that replaced it when it
    // leaves. Both halves matter: the first is what stops it writing, the second is what stops it
    // releasing somebody else's lock and letting a third process in beside them.
    name: 'LOCK - a holder whose lock was replaced sees it and does not release the new lock',
    fn: async () => {
      const ws = tempWorkspace('fence');
      const lockPath = path.join(ws, 'state', 'state.lock');
      const child = spawn(process.execPath, [WORKER, 'lock-fence', ws], { cwd: ROOT });
      const lines = [];
      const waiters = [];
      let buffer = '';
      child.stdout.setEncoding('utf8');
      child.stdout.on('data', (chunk) => {
        buffer += chunk;
        let cut = buffer.indexOf('\n');
        while (cut >= 0) {
          const line = buffer.slice(0, cut).trim();
          buffer = buffer.slice(cut + 1);
          cut = buffer.indexOf('\n');
          if (!line.startsWith('{')) continue;
          lines.push(JSON.parse(line));
          waiters.splice(0).forEach((fn) => fn());
        }
      });
      const until = (predicate, what) => new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('timeout waiting for ' + what + '; lines: ' + JSON.stringify(lines))), 15000);
        const check = () => {
          const found = lines.find(predicate);
          if (found) { clearTimeout(timer); return resolve(found); }
          waiters.push(check);
        };
        check();
      });
      child.stdin.end('go\n');
      const inside = await until((line) => line.inside === true, 'the holder to enter');
      a.equal(inside.before, true, 'the holder starts out holding the lock: ' + JSON.stringify(inside));
      fs.writeFileSync(lockPath, 'intruder-token');
      const left = await until((line) => line.inside === false, 'the holder to leave');
      a.equal(left.after, false, 'the holder sees that the lock is no longer its own: ' + JSON.stringify(left));
      await new Promise((resolve) => child.on('close', resolve));
      a.equal(fs.readFileSync(lockPath, 'utf8'), 'intruder-token', 'and it did not delete the lock that replaced its own');
    }
  },
  {
    // Registering is a read-modify-write too, and it goes through the same lock: a registration that
    // reported success must be on the file, even when five arrive at the same moment.
    // No abandoned lock in this one: five processes contending for a lock nobody has to break is
    // the ordinary case, and it must be exact every time. The abandoned-lock case has its own
    // deterministic test below, because a race that needs one process to land inside another's
    // microsecond window cannot be a reliable test.
    name: 'SCHEDULE - five processes registering at once keep all five registrations',
    fn: async () => {
      const ws = tempWorkspace('s-add');
      writeSchedule(ws, []);
      const list = [];
      for (let i = 0; i < 5; i += 1) {
        list.push(['sched-add', ws, JSON.stringify({ capability: 'cap-y', request: 'send the report ' + i, runAt: new Date(Date.now() + 60000).toISOString() })]);
      }
      const { results, stderr } = await race(list);
      a.equal(stderr, '', 'no child wrote to stderr: ' + stderr);
      a.equal(results.filter((r) => r.ok === true).length, 5, 'every registration reported success: ' + JSON.stringify(results));
      const tasks = JSON.parse(fs.readFileSync(path.join(ws, 'state', 'schedule.json'), 'utf8')).tasks;
      a.equal(tasks.length, 5, 'all five are on the file: ' + JSON.stringify(tasks.map((t) => t.id)));
      a.equal(new Set(tasks.map((t) => t.id)).size, 5, 'and they are five different tasks');
    }
  }
];
