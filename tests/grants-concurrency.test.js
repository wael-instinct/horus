'use strict';
// Two processes, one grants file, one grant, one use. Who wins?
//
// Every child is a real node process. Each one builds its agent first (which loads the grants file)
// and only then waits for the parent to say "go", so every child has the same picture of the file
// before any of them spends. That is the race two daemons hit, and it is the race a test that uses
// two objects in one process can never show.
const a = require('./assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { spawn } = require('child_process');
const { createGrantStore } = require('../agent/persistence');
const { createHarness } = require('./harness');
const { signAuthorize, signGrantStanding } = require('./human');
const { ensureAuthority } = require('./daemon-rig');

const ROOT = path.join(__dirname, '..');
const WORKER = path.join(__dirname, 'fixtures', 'worker.js');
const SEND = { to: 'demo@example.com', subject: 's', body: 'b' };

// The temp workspace is created and remembered by tests/tmp.js, which removes it on exit.
const tempWorkspace = require('./tmp').tempWorkspace;

async function runWorker(args, input) {
  // The children reach one authority, and it has to outlive them: the agent starts a daemon as its
  // own child, which dies with the first child to exit.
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
    if (input) child.stdin.end(input);
  });
}

function grant(workspace, spec) {
  return runWorker(['grant', workspace, JSON.stringify(Object.assign({
    id: 'g1', capability: 'cap-y', actions: ['email.send'],
    params: { 'email.send': { to: { allow: [SEND.to] }, subject: { any: true }, body: { any: true } } }
  }, spec))]);
}

// A child that loads the grants file, says ready, and waits for "go" before spending.
async function spender(workspace, capability) {
  await ensureAuthority(workspace);
  const child = spawn(process.execPath, [WORKER, 'spend', workspace, JSON.stringify({ capability })], { cwd: ROOT });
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

async function race(workspace, capability, count) {
  const workers = [];
  for (let i = 0; i < count; i += 1) workers.push(await spender(workspace, capability));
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

function usesOnFile(workspace) {
  const file = path.join(workspace, 'state', 'grants.json');
  const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
  return parsed.grants[0].uses.length;
}

function grantObject(overrides) {
  return Object.assign({
    id: 'g1', capability: 'cap-y', actions: ['email.send'],
    params: { 'email.send': { to: { allow: [SEND.to] }, subject: { any: true }, body: { any: true } } },
    budget: { maxUses: 1, perDay: null },
    expiresAt: new Date(Date.now() + 3600 * 1000).toISOString(),
    note: null, createdAt: new Date().toISOString(), revokedAt: null, uses: []
  }, overrides || {});
}

function storeAt(workspace, extraOptions) {
  const file = path.join(workspace, 'state', 'grants.json');
  fs.mkdirSync(path.dirname(file), { recursive: true });
  return createGrantStore(Object.assign({
    file, lock: path.join(workspace, 'state', 'state.lock'), staleMs: 200, maxWaitMs: 400
  }, extraOptions || {}));
}

function lockPathOf(store) {
  return store.lockFile;
}

function writeLock(store, holder, ageMs) {
  fs.writeFileSync(lockPathOf(store), JSON.stringify(holder));
  if (Number.isFinite(ageMs)) {
    const when = new Date(Date.now() - ageMs);
    fs.utimesSync(lockPathOf(store), when, when);
  }
}

function brokenLeftovers(store) {
  const dir = path.dirname(lockPathOf(store));
  return fs.readdirSync(dir).filter((name) => name.indexOf('.broken-') >= 0);
}

// A kernel with a real grants file behind it, so the spend path is the production one.
function kernelHarness(workspace, storeOptions) {
  const store = storeAt(workspace, storeOptions);
  const h = createHarness({ horus: { grantsStore: store } });
  signGrantStanding(h.horus.kernel, {
    id: 'g1', capability: 'cap-y', actions: ['email.send'],
    params: { 'email.send': { to: { allow: [SEND.to] }, subject: { any: true }, body: { any: true } } },
    budget: { maxUses: 5 }, expiresAt: new Date(Date.now() + 3600 * 1000).toISOString(),
    authority: { kind: 'human', userId: 'user-wael' }
  });
  return { h, store };
}

function authorizeOnce(h, taskId) {
  return signAuthorize(h.horus.kernel, {
    taskId: taskId || ('task-' + Math.random().toString(16).slice(2)),
    agentId: 'agent-1',
    steps: [{ action: 'email.send', params: SEND }],
    authority: { kind: 'human', userId: 'user-wael' },
    provenance: [{ action: 'email.send', marked: [], taintedDestinations: [] }],
    capability: 'cap-y'
  });
}

module.exports = [
  {
    // The defect the Phase 1 report found in the published tree: both children pass the capacity
    // check against their own copy of the file, and both spend the one use.
    name: 'GRANTS - two processes cannot both spend a grant with capacity 1',
    fn: async () => {
      const ws = tempWorkspace();
      const created = await grant(ws, { budget: { maxUses: 1 } });
      a.equal(created.json.grant.budget.maxUses, 1);

      const { results, stderr } = await race(ws, 'cap-y', 2);
      a.equal(stderr, '', 'no child wrote to stderr: ' + stderr);
      const spent = results.filter((r) => r.ok === true);
      const refused = results.filter((r) => r.ok === false);
      a.equal(spent.length, 1, 'exactly one of two concurrent spends may succeed; got ' + JSON.stringify(results));
      a.equal(refused.length, 1, 'and the other one is refused');
      a.equal(refused[0].code, 'APPROVAL_REQUIRED', 'the loser needs the human, it is not an error: ' + JSON.stringify(refused[0]));
      a.equal(usesOnFile(ws), 1, 'the grants file records one use, not one per process');
    }
  },
  {
    name: 'GRANTS - five processes racing for one use: exactly one spends',
    fn: async () => {
      const ws = tempWorkspace();
      await grant(ws, { budget: { maxUses: 1 } });
      const { results, stderr } = await race(ws, 'cap-y', 5);
      a.equal(stderr, '', 'no child wrote to stderr: ' + stderr);
      a.equal(results.length, 5);
      const spent = results.filter((r) => r.ok === true);
      a.equal(spent.length, 1, 'exactly one of five concurrent spends may succeed; got ' + JSON.stringify(results));
      a.equal(results.filter((r) => r.ok === false && r.code === 'APPROVAL_REQUIRED').length, 4, 'the other four need the human');
      a.equal(usesOnFile(ws), 1, 'the file records one use');
    }
  },
  {
    name: 'GRANTS - capacity 3 and five processes: exactly three spend',
    fn: async () => {
      const ws = tempWorkspace();
      await grant(ws, { budget: { maxUses: 3 } });
      const { results } = await race(ws, 'cap-y', 5);
      const spent = results.filter((r) => r.ok === true);
      a.equal(spent.length, 3, 'exactly three of five may spend a capacity of three; got ' + JSON.stringify(results));
      a.equal(usesOnFile(ws), 3, 'the file records three uses');
      const caps = spent.map((r) => r.capsuleId);
      a.equal(new Set(caps).size, 3, 'three different capsules, so three real spends');
    }
  },
  {
    // A lock left by a process that died is broken, and the spend goes through rather than failing
    // for ever on a machine that crashed once.
    name: 'GRANTS - a lock left by a dead process is broken and the spend goes through',
    fn: async () => {
      const ws = tempWorkspace();
      const { h, store } = kernelHarness(ws, { staleMs: 50, maxWaitMs: 2000 });
      writeLock(store, { pid: 999999, at: new Date(Date.now() - 60000).toISOString() }, 60000);
      a.ok(fs.existsSync(lockPathOf(store)), 'the stale lock is there before the spend');

      const capsule = authorizeOnce(h, 'task-dead');
      a.ok(capsule && capsule.id, 'the spend went through');
      a.equal(fs.existsSync(lockPathOf(store)), false, 'and the lock is gone afterwards');
      a.equal(brokenLeftovers(store).length, 0, 'the broken copy was cleaned up, not left beside the file');
      const grants = JSON.parse(fs.readFileSync(store.file, 'utf8')).grants;
      a.equal(grants[0].uses.length, 1, 'the use is on the file');
    }
  },
  {
    // The other half: a live holder is not dead, so the spend is refused, and the refusal is
    // recorded rather than swallowed.
    name: 'GRANTS - a lock held by a live process fails closed, and the refusal is in the ledger',
    fn: async () => {
      const ws = tempWorkspace();
      const { h, store } = kernelHarness(ws, { staleMs: 50, maxWaitMs: 200 });
      writeLock(store, { pid: process.pid, at: new Date().toISOString() }, 0);

      const refused = a.throws(() => authorizeOnce(h, 'task-live'), 'APPROVAL_REQUIRED');
      a.equal(refused.code, 'APPROVAL_REQUIRED', 'the step waits for the human instead of spending');
      const incidents = (await h.horus.ledger.list()).filter((e) => e.type === 'security.incident' && e.data.incidentType === 'GRANT_SPEND_REFUSED');
      a.equal(incidents.length, 1, 'the refusal is recorded as an incident');
      a.equal(incidents[0].data.code, 'LOCK_TIMEOUT', 'and it names the reason: ' + JSON.stringify(incidents[0].data));
      a.equal(incidents[0].data.action, 'email.send');

      const grants = JSON.parse(fs.readFileSync(store.file, 'utf8')).grants;
      a.equal(grants[0].uses.length, 0, 'nothing was spent');
      fs.unlinkSync(lockPathOf(store));
    }
  },
  {
    name: 'GRANTS - a throw inside the critical section still releases the lock',
    fn: async () => {
      const ws = tempWorkspace();
      const store = storeAt(ws);
      store.saveAll([grantObject({ budget: { maxUses: 2, perDay: null } })]);
      const outcome = store.spend(() => { throw new Error('boom inside the section'); });
      a.equal(outcome.ok, false, 'the spend reports the failure');
      a.equal(outcome.code, 'GRANTS_UNREADABLE', 'and says the grants could not be read: ' + outcome.code);
      a.ok(/boom inside the section/.test(outcome.reason), 'with the reason');
      a.equal(fs.existsSync(lockPathOf(store)), false, 'the lock is not left behind');
    }
  },
  {
    // pids are reused: an old lock whose pid now belongs to an unrelated live process would look
    // held for ever without an absolute bound.
    name: 'GRANTS - a lock whose pid was reused is broken at the absolute bound',
    fn: async () => {
      const ws = tempWorkspace();
      const { h, store } = kernelHarness(ws, { staleMs: 10, hardMaxMs: 100, maxWaitMs: 2000 });
      // A live pid, an old lock: only the absolute bound can save this one.
      writeLock(store, { pid: process.pid, at: new Date(Date.now() - 5000).toISOString() }, 5000);
      a.ok(fs.existsSync(lockPathOf(store)), 'the lock is there, held by a live pid, and older than the bound');

      const capsule = authorizeOnce(h, 'task-reused');
      a.ok(capsule && capsule.id, 'the spend went through at the absolute bound');
      a.equal(fs.existsSync(lockPathOf(store)), false, 'and the lock is gone');
    }
  },
  {
    // Two processes can decide at the same moment that the same lock is abandoned. Only one rename
    // can win, so only one of them breaks it, and the capacity still holds.
    name: 'GRANTS - two processes break the same stale lock at once, and one spend survives',
    fn: async () => {
      const ws = tempWorkspace();
      await grant(ws, { budget: { maxUses: 1 } });
      const lockFile = path.join(ws, 'state', 'grants.json.lock');
      fs.writeFileSync(lockFile, JSON.stringify({ pid: 999999, at: new Date(Date.now() - 60000).toISOString() }));
      const when = new Date(Date.now() - 60000);
      fs.utimesSync(lockFile, when, when);

      const { results, stderr } = await race(ws, 'cap-y', 2);
      a.equal(stderr, '', 'no child wrote to stderr: ' + stderr);
      a.equal(results.filter((r) => r.ok === true).length, 1, 'exactly one spends: ' + JSON.stringify(results));
      a.equal(usesOnFile(ws), 1, 'one use on the file');
      a.equal(fs.existsSync(lockFile), false, 'no lock is left behind');
      const leftovers = fs.readdirSync(path.join(ws, 'state')).filter((name) => name.indexOf('.broken-') >= 0);
      a.equal(leftovers.length, 0, 'and no broken copy is left either: ' + JSON.stringify(leftovers));
    }
  },
  {
    // The interleaving forced, not hoped for. A lock is judged abandoned; between that judgement and
    // the rename, another process takes the lock. The break must then see that what it moved is not
    // what it judged, put it back, and fail rather than run beside a live holder.
    //
    // The seam is a callback the production lock exposes for exactly this: onBeforeBreak.
    name: 'GRANTS - a break cannot steal a lock taken while the break was being decided',
    fn: async () => {
      const ws = tempWorkspace();
      const file = path.join(ws, 'state', 'grants.json');
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file, JSON.stringify({ version: 1, grants: [grantObject({ budget: { maxUses: 1, perDay: null } })] }));
      const lockFile = path.join(ws, 'state', 'grants.json.lock');
      fs.writeFileSync(lockFile, JSON.stringify({ pid: 999999, at: new Date(Date.now() - 60000).toISOString() }));
      const when = new Date(Date.now() - 60000);
      fs.utimesSync(lockFile, when, when);

      const intruder = JSON.stringify({ pid: process.pid, at: new Date().toISOString(), what: 'another process' });
      let hookCalls = 0;
      const store = createGrantStore({
        file, lock: path.join(ws, 'state', 'state.lock'), staleMs: 200, maxWaitMs: 300,
        onBeforeBreak: () => {
          hookCalls += 1;
          // Only the first call: the second break attempt (if any) must see a live lock and refuse.
          if (hookCalls === 1) fs.writeFileSync(lockFile, intruder);
        }
      });

      const result = store.spend((grants) => {
        grants[0].uses = (grants[0].uses || []).concat([{ at: new Date().toISOString() }]);
        return { ok: true, grants, grant: grants[0] };
      });
      a.equal(result.ok, false, 'the spend did not go through while another process held the lock: ' + JSON.stringify(result));
      a.ok(/LOCK_TIMEOUT|LOCK_LOST|LOCK_UNAVAILABLE/.test(String(result.code)), 'it failed closed: ' + JSON.stringify(result));
      a.equal(hookCalls >= 1, true, 'the seam was used: ' + hookCalls);
      a.equal(fs.readFileSync(lockFile, 'utf8'), intruder, 'the live lock the other process took is still there, unchanged');
      a.equal(usesOnFile(ws), 0, 'and nothing was spent');
    }
  },
  {
    // A revocation is a write of the whole grants file from one process's copy. If another process
    // read the file before that revocation and writes its own copy afterwards, the revocation must
    // not disappear underneath it - that is what "Revocation Wins" means for a file, not just for a
    // capsule.
    name: 'GRANTS - a revocation is not lost when another process writes the grants file after it',
    fn: async () => {
      const ws = tempWorkspace();
      const file = path.join(ws, 'state', 'grants.json');
      fs.mkdirSync(path.dirname(file), { recursive: true });
      const grant = grantObject({ budget: { maxUses: 5, perDay: null } });
      fs.writeFileSync(file, JSON.stringify({ version: 1, grants: [grant] }));

      // Process A reads the file.
      const reader = storeAt(ws, { staleMs: 200, maxWaitMs: 400 });
      const staleCopy = reader.load().slice();
      a.equal(staleCopy[0].revokedAt, null, 'A reads the grant before the revocation');

      // Process B revokes it and writes.
      const revoker = storeAt(ws, { staleMs: 200, maxWaitMs: 400 });
      const revoked = revoker.load().slice();
      revoked[0] = Object.assign({}, revoked[0], { revokedAt: new Date().toISOString() });
      const savedByB = revoker.saveAll(revoked);
      a.equal(savedByB.ok, true, 'the revocation was written: ' + JSON.stringify(savedByB));

      // Process A now writes its stale copy, exactly as a concurrent creation would.
      const savedByA = reader.saveAll(staleCopy);
      a.equal(savedByA.ok, true, 'A wrote: ' + JSON.stringify(savedByA));
      const onDisk = JSON.parse(fs.readFileSync(file, 'utf8')).grants[0];
      a.ok(onDisk.revokedAt, 'the revocation survived the later write: ' + JSON.stringify(onDisk));

      // And a grant another process created is not dropped by that later write.
      const creator = storeAt(ws, { staleMs: 200, maxWaitMs: 400 });
      const created = creator.load().slice();
      created.push(grantObject({ id: 'g2', capability: 'cap-y' }));
      creator.saveAll(created);
      reader.saveAll(staleCopy);
      const ids = JSON.parse(fs.readFileSync(file, 'utf8')).grants.map((g) => g.id).sort();
      a.equal(ids, ['g1', 'g2'], 'both grants are on the file: ' + JSON.stringify(ids));
    }
  },
  {
    // EPERM means the process exists and belongs to another user. Treating it as dead would break a
    // lock a live process is working inside.
    name: 'GRANTS - a pid owned by another user counts as alive',
    fn: async () => {
      const storage = require('../agent/storage.node.js');
      const init = storage.pidAlive(1);
      a.equal(init.alive, true, 'pid 1 is alive: ' + JSON.stringify(init));
      a.equal(init.known, true);
      // This sandbox runs as a normal user, so kill(1, 0) comes back EPERM. As root the same call
      // succeeds and the answer is the same; either way the answer is "alive", which is the point.
      if (init.note) a.ok(/EPERM/.test(init.note), 'the EPERM path is the one taken here: ' + init.note);
      const gone = storage.pidAlive(999999);
      a.equal(gone.alive, false, 'a pid nobody has is dead: ' + JSON.stringify(gone));
      a.equal(gone.known, true);
      const nonsense = storage.pidAlive('not-a-pid');
      a.equal(nonsense.alive, false, 'a value that is not a pid is not alive');
    }
  },
  {
    // The page store cannot see another tab, so its lock is only a single-context claim. That has to
    // be visible rather than silent.
    name: 'GRANTS - the browser port has a single-context lock and says so',
    fn: async () => {
      const browser = require('../agent/storage.browser.js');
      a.equal(browser.exclusiveLockSupport, 'single-context', 'the port declares what its lock is worth');
      const first = browser.createExclusive('/state/grants.json.lock', '{"pid":0}');
      a.equal(first.ok, true, 'the first claim succeeds');
      const second = browser.createExclusive('/state/grants.json.lock', '{"pid":0}');
      a.equal(second.ok, false, 'the second claim inside the same context is refused');
      a.equal(second.code, 'EEXIST');
      browser.rename('/state/grants.json.lock', '/state/grants.json.lock.broken-1');
      a.equal(browser.exists('/state/grants.json.lock'), false, 'rename moves it');
      a.equal(browser.exists('/state/grants.json.lock.broken-1'), true);
      browser.remove('/state/grants.json.lock.broken-1');
      const pid = browser.pidAlive(1);
      a.equal(pid.known, false, 'a page has no pids, and the port says it does not know rather than guessing');
    }
  },
{
    // The write has to be a temp file and a rename: a reader must see the old grants or the new
    // ones, never half of them. This forces the rename to fail and checks the file is untouched.
    name: 'GRANTS - a failed rename leaves the grants file as it was, not half written',
    fn: async () => {
      const ws = tempWorkspace();
      const store = storeAt(ws);
      store.saveAll([grantObject({ id: 'before', budget: { maxUses: 2, perDay: null } })]);
      const before = fs.readFileSync(store.file, 'utf8');
      a.ok(before.indexOf('before') >= 0, 'the old grant is on the file');

      const realRename = fs.renameSync;
      fs.renameSync = () => { const err = new Error('EIO: rename failed'); err.code = 'EIO'; throw err; };
      let threw = null;
      try {
        store.saveAll([grantObject({ id: 'after', budget: { maxUses: 2, perDay: null } })]);
      } catch (err) {
        threw = err;
      } finally {
        fs.renameSync = realRename;
      }

      a.ok(threw, 'the write reports the failure');
      a.equal(fs.readFileSync(store.file, 'utf8'), before, 'the file still holds exactly the old content');
      const leftovers = fs.readdirSync(path.dirname(store.file)).filter((name) => name.indexOf('.tmp-') >= 0);
      a.equal(leftovers.length, 0, 'and the temp file was cleaned up: ' + JSON.stringify(leftovers));
    }
  }
];
