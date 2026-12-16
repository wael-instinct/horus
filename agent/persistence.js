'use strict';
// Where HORUS keeps what has to survive the process.
//
// One obvious location, next to the workspace, and nothing else:
//
//   <workspace>/state/ledger.jsonl   the audit chain: one JSON event per line, one chain for
//                                    every run this workspace has ever done
//   <workspace>/state/grants.json    the standing grants, with scope, conditions, budget, spent
//                                    uses and expiry
//   <workspace>/state/schedule.json  the registered tasks and when they run
//   <workspace>/state/*.lock         a directory each, taken while a file is read-modify-written
//
// No database, no service, no dependency: a file, an atomic rename for a whole-file rewrite, and
// a single appended line for a ledger event. The defaults are `<workspace>/state`; `--workspace`
// moves the workspace, and the state moves with it.
//
// Two properties this module exists to hold:
//   1. The chain is one chain. A journal append re-reads the head from the file while holding the
//      lock, so two processes cannot both write "event 41" on top of the same "event 40".
//   2. A file that does not parse is an error, never an empty set. Losing a grants file must not
//      quietly turn a standing approval into "no grants" and it must not turn it into "all
//      grants" either; both are wrong, so the caller gets an exception and fails closed.
const storage = require('./storage');
const { GENESIS } = require('../src/ledger');

const STATE_DIR = 'state';

function statePaths(workspace) {
  const dir = storage.resolve(workspace, STATE_DIR);
  return {
    dir,
    ledger: storage.resolve(dir, 'ledger.jsonl'),
    grants: storage.resolve(dir, 'grants.json'),
    approvals: storage.resolve(dir, 'approvals.json'),
    gateway: storage.resolve(dir, 'gateway.json'),
    schedule: storage.resolve(dir, 'schedule.json'),
    clock: storage.resolve(dir, 'clock.json'),
    anchors: storage.resolve(dir, 'anchors'),
    nonces: storage.resolve(dir, 'nonces.json'),
    ledgerLock: storage.resolve(dir, 'ledger.lock'),
    stateLock: storage.resolve(dir, 'state.lock')
  };
}

function parseJsonFile(file, what) {
  const text = storage.readText(file);
  try {
    return JSON.parse(text);
  } catch (err) {
    throw new Error('STATE_CORRUPT: ' + what + ' at ' + file + ' is not JSON (' + String(err && err.message) + ')');
  }
}

// A whole-file JSON state: read it, hand it to a function, write the result back under a lock.
// Used for the grants and the schedule, which are small enough that a full rewrite is simpler and
// safer than a patch format.
// Clearing the state must not destroy the record. The ledger is moved aside into
// state/archive/<timestamp>.jsonl, the live file starts empty, and the caller writes a
// state.cleared event as the first event of the new chain carrying the old head. Both chains then
// verify on their own, and the link between them is a hash written into both directions: the old
// chain's last hash is inside the new chain's first event.
function rotateLedger(workspace) {
  const paths = statePaths(workspace);
  const result = { archivedTo: null, previousHead: null, events: 0 };
  if (!storage.exists(paths.ledger)) return result;
  const text = storage.readText(paths.ledger);
  const lines = text.split('\n').filter((line) => line.trim() !== '');
  result.events = lines.length;
  if (lines.length > 0) {
    let last = null;
    try {
      last = JSON.parse(lines[lines.length - 1]);
    } catch (err) {
      throw new Error('STATE_CORRUPT: the ledger cannot be archived because its last line is not JSON');
    }
    result.previousHead = last && last.hash ? last.hash : null;
  }
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const archiveDir = storage.resolve(paths.dir, 'archive');
  storage.mkdirp(archiveDir);
  const archivePath = storage.resolve(archiveDir, stamp + '.jsonl');
  // Copy, then empty the live file. The archive is written first so a crash between the two
  // leaves the chain duplicated rather than lost.
  storage.writeText(archivePath, text);
  // The checkpoint belongs to the chain it counted, so it goes with it. Left behind, it tells the
  // new chain it is shorter than the checkpoint and the fresh ledger refuses to append anything -
  // which is how clearing the state after a checkpoint used to leave a workspace that could not
  // record its own state.cleared event.
  const checkpointPath = paths.ledger + '.checkpoint.json';
  if (storage.exists(checkpointPath)) {
    storage.writeText(archivePath + '.checkpoint.json', storage.readText(checkpointPath));
    storage.remove(checkpointPath);
    result.archivedCheckpoint = storage.relative(workspace, archivePath + '.checkpoint.json');
  }
  storage.writeText(paths.ledger, '');
  result.archivedTo = storage.relative(workspace, archivePath);
  return result;
}

function createJsonState(opts) {
  const options = opts || {};
  const file = options.file;
  const lockPath = options.lock;
  const what = options.what || storage.basename(file);
  const empty = options.empty || (() => ({}));
  if (!file) throw new Error('createJsonState: file required');
  if (!lockPath) throw new Error('createJsonState: lock required');
  storage.mkdirp(storage.dirname(file));

  function read() {
    if (!storage.exists(file)) return empty();
    return parseJsonFile(file, what);
  }

  function write(value) {
    storage.writeTextAtomic(file, JSON.stringify(value, null, 2) + '\n');
    return value;
  }

  // read-modify-write, serialised across processes. The held lock is checked once more before the
  // write: if another process broke it and took the file, this caller is no longer the one inside
  // and it must not write on top of a decision it never saw.
  function update(mutator) {
    return storage.withLock(lockPath, (held) => {
      const next = mutator(read());
      if (held && typeof held.stillHeld === 'function' && !held.stillHeld()) {
        throw new Error('LOCK_LOST: ' + lockPath + ' was taken by another process before the write');
      }
      write(next);
      return next;
    });
  }

  return { file, read, write, update };
}

// The journal is the ledger's file. The ledger owns what an event is and how it hashes; this only
// knows how to keep one line per event and how to hand out the head under a lock.
function createJournal(opts) {
  const options = opts || {};
  const file = options.file;
  const lockPath = options.lock;
  if (!file) throw new Error('createJournal: file required');
  if (!lockPath) throw new Error('createJournal: lock required');
  storage.mkdirp(storage.dirname(file));

  function readAll() {
    if (!storage.exists(file)) return [];
    const text = storage.readText(file);
    const lines = text.split('\n');
    const events = [];
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i].trim();
      if (!line) continue;
      let event;
      try {
        event = JSON.parse(line);
      } catch (err) {
        throw new Error('STATE_CORRUPT: ledger line ' + (i + 1) + ' in ' + file + ' is not JSON');
      }
      events.push(event);
    }
    return events;
  }

  function head() {
    const events = readAll();
    if (events.length === 0) return { seq: 0, hash: GENESIS };
    const last = events[events.length - 1];
    return { seq: last.seq, hash: last.hash };
  }

  // The last line as it is on disk right now, without reading the rest of the file. The ledger
  // recomputes that line's hash from its own fields, which is what catches an edit to the newest
  // event while the process is running. A line too long for the tail window falls back to a full
  // read, so a big event is never mistaken for corruption; a damaged line still throws.
  function tail() {
    if (!storage.exists(file)) return { seq: 0, hash: GENESIS, event: null };
    let line = null;
    try {
      line = storage.readLastLine(file);
    } catch (err) {
      line = null;
    }
    if (!line) return { seq: 0, hash: GENESIS, event: null };
    let event;
    try {
      event = JSON.parse(line);
    } catch (err) {
      const rows = readAll();
      event = rows.length > 0 ? rows[rows.length - 1] : null;
      if (!event) return { seq: 0, hash: GENESIS, event: null };
    }
    return { seq: event.seq, hash: event.hash, event };
  }

  // makeEvent(seq, prevHash) -> the event to store. The head is read inside the lock, so the
  // sequence number and the previous hash always belong to the line that was actually last.
  function append(makeEvent) {
    return storage.withLock(lockPath, (held) => {
      const current = head();
      const event = makeEvent(current.seq + 1, current.hash);
      if (held && typeof held.stillHeld === 'function' && !held.stillHeld()) {
        throw new Error('LOCK_LOST: ' + lockPath + ' was taken by another process before the append');
      }
      storage.appendLine(file, JSON.stringify(event));
      return event;
    });
  }

  // The spill file: events that happened but could not be appended, written beside the ledger so
  // the next open can put them in the chain instead of losing them. One JSON line each, no hash -
  // an event that is not in the chain yet has no position to hash.
  function pendingFile() {
    return file + '.pending.jsonl';
  }

  function spill(payload) {
    storage.appendLine(pendingFile(), JSON.stringify(payload));
    return { ok: true, file: pendingFile() };
  }

  function readPending() {
    const target = pendingFile();
    if (!storage.exists(target)) return [];
    const text = storage.readText(target);
    const rows = [];
    const lines = text.split('\n');
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i].trim();
      if (!line) continue;
      try {
        rows.push(JSON.parse(line));
      } catch (err) {
        throw new Error('STATE_CORRUPT: the spill file ' + target + ' line ' + (i + 1) + ' is not JSON');
      }
    }
    return rows;
  }

  function clearPending() {
    const target = pendingFile();
    if (storage.exists(target)) storage.writeText(target, '');
  }

  // The spill file as raw lines, one per pending event, in the order they were written. Kept beside
  // readPending so a reconciler can remove exactly the lines it appended instead of emptying the
  // file, which would erase an event spilled while it was working.
  function readPendingRaw() {
    const target = pendingFile();
    if (!storage.exists(target)) return [];
    return storage.readText(target).split('\n').filter((line) => line.trim() !== '');
  }

  // Remove one line that has been appended, by content, from whatever the file holds now. A line
  // spilled while the reconciler was working is not touched: rewriting the file from the list read
  // at the start is exactly how that event used to be erased.
  function dropPending(line) {
    const target = pendingFile();
    if (!storage.exists(target)) return { ok: true, kept: 0 };
    const lines = storage.readText(target).split('\n').filter((one) => one.trim() !== '');
    const index = lines.indexOf(String(line));
    if (index >= 0) lines.splice(index, 1);
    if (lines.length === 0) {
      storage.remove(target);
      return { ok: true, kept: 0 };
    }
    storage.writeTextAtomic(target, lines.join('\n') + '\n');
    return { ok: true, kept: lines.length };
  }

  // The checkpoint: how far the chain had got, written by the owner when they say so. It is the
  // only thing that can tell a deleted tail from a chain that simply ends there, because a shorter
  // chain still verifies perfectly on its own.
  function checkpointFile() {
    return file + '.checkpoint.json';
  }

  function writeCheckpoint(value) {
    storage.writeTextAtomic(checkpointFile(), JSON.stringify(value, null, 2) + '\n');
    return { ok: true, file: checkpointFile() };
  }

  function readCheckpoint() {
    const target = checkpointFile();
    if (!storage.exists(target)) return null;
    const text = storage.readText(target);
    try {
      return JSON.parse(text);
    } catch (err) {
      throw new Error('STATE_CORRUPT: the checkpoint ' + target + ' is not JSON');
    }
  }

  return { file, readAll, head, tail, append, pendingFile, spill, readPending, readPendingRaw, dropPending, clearPending, checkpointFile, writeCheckpoint, readCheckpoint };
}

// The standing grants, as the kernel's own records. The kernel loads them at construction and
// saves the whole set after every change, so a grant created in one process is the same object in
// the next one: same scope, same conditions, same budget, same spent uses, same expiry.
// One exclusive lock, shared by everything that has to check and then act on a JSON file: the
// grants file and the gateway counters. It is a file whose content is the holder's token, created
// with link(2) so the content exists the instant the path does; a lock left by a dead process is
// broken by renaming it and comparing what moved with what was judged; a live holder's lock is put
// back rather than deleted; and every critical section checks that the lock is still its own before
// it writes.
function createExclusiveLock(opts) {
  const options = opts || {};
  const lockFile = options.lockFile;
  // Test-only seam: called with the lock path at the exact moment between the ownership judgement
  // and the rename that breaks the lock. Nothing in production sets it; the concurrency test uses it
  // to force the interleaving instead of hoping timing produces it.
  const onBeforeBreak = typeof options.onBeforeBreak === 'function' ? options.onBeforeBreak : null;
  const what = options.what || 'this file';
  const lockSupport = storage.exclusiveLockSupport || 'none';
  const staleMs = Number.isFinite(options.staleMs) ? options.staleMs : 30000;
  const hardMaxMs = Number.isFinite(options.hardMaxMs) ? options.hardMaxMs : 10 * 60 * 1000;
  const maxWaitMs = Number.isFinite(options.maxWaitMs) ? options.maxWaitMs : 5000;

  function readLockText() {
    try {
      return storage.readText(lockFile);
    } catch (err) {
      return null;
    }
  }

  function readLockHolder() {
    const text = readLockText();
    if (!text) return null;
    try {
      const parsed = JSON.parse(text);
      return parsed && typeof parsed === 'object' ? parsed : null;
    } catch (err) {
      return null;
    }
  }

  // A lock is abandoned when it is old AND the process that wrote it is not running.
  // Age alone is not enough: a live holder that is slow is not dead.
  // The pid alone is not enough either: pids are reused, so an old lock whose pid now belongs to an
  // unrelated process would look alive for ever. Hence the absolute bound, which wins over both.
  function abandonment(holder, ageMs) {
    if (ageMs === null) return { abandoned: false, reason: 'the lock is already gone' };
    if (ageMs >= hardMaxMs) return { abandoned: true, reason: 'older than the absolute bound of ' + hardMaxMs + 'ms' };
    if (ageMs < staleMs) return { abandoned: false, reason: 'younger than ' + staleMs + 'ms' };
    if (!holder || !holder.pid) return { abandoned: true, reason: 'old and the holder cannot be read' };
    if (typeof storage.pidAlive !== 'function') return { abandoned: false, reason: 'this runtime cannot tell whether a pid is alive' };
    const alive = storage.pidAlive(holder.pid);
    if (!alive || alive.known === false) return { abandoned: false, reason: 'cannot tell whether pid ' + holder.pid + ' is alive' };
    if (alive.alive) return { abandoned: false, reason: 'pid ' + holder.pid + ' is alive' };
    return { abandoned: true, reason: 'old and pid ' + holder.pid + ' is gone' };
  }

  // Breaking a lock is a rename to a unique name, never an unlink: two processes can decide at the
  // same moment that the same lock is abandoned, and rename is atomic, so exactly one of them wins
  // the move. The loser gets ENOENT and simply tries for the lock again.
  //
  // The move proves we took *a* lock, not that we took the one we judged abandoned. A lock created
  // after that judgement belongs to a live holder, and running beside it is the double spend this
  // section exists to prevent, so what moved is compared with what was judged: if they differ, the
  // live lock goes back and this caller retries.
  function breakLock(expectedText) {
    if (onBeforeBreak) onBeforeBreak({ lockFile, expectedText });
    const unique = lockFile + '.broken-' + storage.pid() + '-' + Date.now() + '-' + Math.random().toString(16).slice(2);
    try {
      storage.rename(lockFile, unique);
    } catch (err) {
      return { ok: false, reason: 'another process moved it first (' + String(err && err.code ? err.code : err) + ')' };
    }
    let movedText = null;
    try { movedText = storage.readText(unique); } catch (err) { movedText = null; }
    if (expectedText !== null && movedText !== null && movedText !== expectedText) {
      // Putting it back is a link, not a rename: a rename would replace whatever is at the path now,
      // including a lock another process has taken since the move. If the link fails the path is
      // taken, and the displaced holder's own guard is what stops it writing.
      try {
        storage.link(unique, lockFile);
        try { storage.remove(unique); } catch (err) { /* the link carried the content */ }
        return { ok: false, reason: 'the lock changed between the judgement and the break; it was put back' };
      } catch (err) {
        try { storage.remove(unique); } catch (ignored) { /* already gone */ }
        return { ok: false, reason: 'the lock changed under the break and could not be put back (' + String(err && err.code ? err.code : err) + ')' };
      }
    }
    try { storage.remove(unique); } catch (err) { /* the rename already took it out of the way */ }
    return { ok: true };
  }

  function withExclusive(fn) {
    const startedAt = Date.now();
    const token = JSON.stringify({ pid: storage.pid(), at: new Date().toISOString(), what });
    for (;;) {
      const attempt = storage.createExclusive(lockFile, token);
      if (attempt.ok) {
        // The fence. Between taking the lock and writing the file, another process may have judged
        // this lock abandoned and broken it. If the lock is no longer ours, this caller is not the
        // one inside any more, and it must neither write nor release somebody else's lock.
        const guard = () => readLockText() === token;
        try {
          return fn(guard);
        } finally {
          // Released in a finally: a throw inside the section cannot leave the lock behind.
          try { if (guard()) storage.remove(lockFile); } catch (err) { /* already gone */ }
        }
      }
      if (attempt.code !== 'EEXIST') {
        return { ok: false, code: 'LOCK_UNAVAILABLE', reason: attempt.reason || attempt.code, lockFile };
      }
      // mtimeMs is an absolute stamp, so the age is now minus it. Comparing the stamp itself to
      // staleMs would make every lock look ancient.
      const stamp = storage.mtimeMs(lockFile);
      const holderText = readLockText();
      const verdict = abandonment(readLockHolder(), stamp === null ? null : Date.now() - stamp);
      if (verdict.abandoned) {
        breakLock(holderText);
        continue;
      }
      if (Date.now() - startedAt > maxWaitMs) {
        return { ok: false, code: 'LOCK_TIMEOUT', reason: 'could not take ' + lockFile + ' within ' + maxWaitMs + 'ms (' + verdict.reason + ')', lockFile };
      }
      storage.sleepSync(2 + Math.floor(Math.random() * 6));
    }
  }

  return { withExclusive, lockFile, lockSupport };
}


// The gateway's counters, on disk: how many uses each capsule has spent, which nonces have been
// seen, and which idempotency keys have run. They are rebuilt from the ledger at construction,
// which covers a restart; this file covers the other case, two live processes on one workspace,
// where each process would otherwise rebuild its own copy at boot and share nothing afterwards.
function createGatewayStore(opts) {
  const options = opts || {};
  const now = options.now || (() => new Date());
  const state = createJsonState({
    file: options.file,
    lock: options.lock,
    what: 'the gateway counters file',
    empty: () => ({ version: 1, capsules: {}, nonces: {}, idempotency: {} })
  });
  const lock = createExclusiveLock({
    lockFile: options.exclusiveLock || (state.file + '.lock'),
    what: 'the gateway counters',
    staleMs: options.staleMs,
    maxWaitMs: options.maxWaitMs
  });

  function read() {
    const parsed = state.read();
    const shaped = parsed && typeof parsed === 'object' ? parsed : {};
    return {
      version: 1,
      capsules: shaped.capsules && typeof shaped.capsules === 'object' ? shaped.capsules : {},
      nonces: shaped.nonces && typeof shaped.nonces === 'object' ? shaped.nonces : {},
      idempotency: shaped.idempotency && typeof shaped.idempotency === 'object' ? shaped.idempotency : {}
    };
  }

  // One reservation, under the lock: re-read the counters from disk, decide, and record the use
  // before the caller runs anything. Two live processes therefore cannot both spend one use, and a
  // key that has already run is refused by the file rather than by one process's memory.
  function reserve(input) {
    const req = input || {};
    if (lock.lockSupport === 'none') return { ok: false, code: 'LOCK_UNAVAILABLE', reason: 'this runtime has no exclusive lock' };
    let result;
    try {
      result = lock.withExclusive((guard) => {
        const current = read();
        const seenNonce = current.nonces[req.nonce];
        if (seenNonce && seenNonce !== req.capsuleId) {
          return { ok: false, code: 'NONCE_REUSED', reason: 'nonce was already used by capsule ' + seenNonce };
        }
        if (current.idempotency[req.key]) {
          const prior = current.idempotency[req.key];
          // A key names one call. The same key with another action, another params set or another
          // capsule is not a replay of this call, and handing back the earlier result would report
          // an effect that never happened for these params.
          const mismatch = (prior.action && req.action && prior.action !== req.action) ? 'action'
            : (prior.paramsHash && req.paramsHash && prior.paramsHash !== req.paramsHash) ? 'params'
              : (prior.capsuleId && req.capsuleId && prior.capsuleId !== req.capsuleId) ? 'capsule' : null;
          if (mismatch) {
            return { ok: false, code: 'IDEMPOTENCY_KEY_REUSED', reason: 'idempotency key ' + req.key + ' was used for a different ' + mismatch };
          }
          return { ok: false, code: 'ALREADY_EXECUTED', prior };
        }
        const used = Number(current.capsules[req.capsuleId] || 0);
        if (used >= req.maxUses) {
          return { ok: false, code: 'MAX_USES_EXHAUSTED', reason: 'maxUses ' + req.maxUses + ' already used', uses: used };
        }
        const at = new Date(now()).toISOString();
        current.capsules[req.capsuleId] = used + 1;
        current.nonces[req.nonce] = req.capsuleId;
        current.idempotency[req.key] = {
          at, action: req.action || null, capsuleId: req.capsuleId,
          paramsHash: req.paramsHash || null
        };
        if (typeof guard === 'function' && !guard()) {
          return { ok: false, code: 'LOCK_LOST', reason: 'the gateway counters lock was taken by another process before the write' };
        }
        state.write(current);
        return { ok: true, uses: used + 1, at };
      });
    } catch (err) {
      return { ok: false, code: 'GATEWAY_COUNTERS_UNREADABLE', reason: String(err && err.message ? err.message : err) };
    }
    return result;
  }

  // The reservation is taken before the write-ahead intent, so a call that never got as far as
  // running has to give it back: a key consumed by a call that did not happen would answer the
  // retry with "already executed" about an effect that does not exist.
  function release(input) {
    const req = input || {};
    if (lock.lockSupport === 'none') return { ok: false, code: 'LOCK_UNAVAILABLE', reason: 'this runtime has no exclusive lock' };
    let result;
    try {
      result = lock.withExclusive((guard) => {
        const current = read();
        const used = Number(current.capsules[req.capsuleId] || 0);
        const next = Math.max(0, used - 1);
        if (next === 0) delete current.capsules[req.capsuleId]; else current.capsules[req.capsuleId] = next;
        if (req.key) delete current.idempotency[req.key];
        if (typeof guard === 'function' && !guard()) {
          return { ok: false, code: 'LOCK_LOST', reason: 'the gateway counters lock was taken by another process before the write' };
        }
        state.write(current);
        return { ok: true, uses: next };
      });
    } catch (err) {
      return { ok: false, code: 'GATEWAY_COUNTERS_UNREADABLE', reason: String(err && err.message ? err.message : err) };
    }
    return result;
  }

  return { file: state.file, lockFile: lock.lockFile, lockSupport: lock.lockSupport, read, reserve, release };
}

// Approvals, on disk. A direct approval lives in one process's memory otherwise, which means a
// second process on the same workspace either cannot see it or keeps its own copy of the use
// count - and a single-use approval that two processes can each spend once is not single use.
// consume() is one critical section on the file: lock, re-read, re-check, spend, write.
function createApprovalStore(opts) {
  const options = opts || {};
  const state = createJsonState({
    file: options.file,
    lock: options.lock,
    what: 'the approvals file',
    empty: () => ({ version: 1, approvals: [] })
  });
  const lock = createExclusiveLock({
    lockFile: options.exclusiveLock || (state.file + '.lock'),
    what: 'approvals',
    onBeforeBreak: options.onBeforeBreak,
    staleMs: options.staleMs,
    hardMaxMs: options.hardMaxMs,
    maxWaitMs: options.maxWaitMs
  });

  function load() {
    const parsed = state.read();
    if (!parsed || !Array.isArray(parsed.approvals)) {
      throw new Error('STATE_CORRUPT: the approvals file has no approvals array');
    }
    return parsed.approvals;
  }

  function save(approval) {
    if (lock.lockSupport === 'none') return { ok: false, code: 'LOCK_UNAVAILABLE', reason: 'this runtime has no exclusive lock' };
    let result;
    try {
      result = lock.withExclusive((guard) => {
        const current = load();
        const index = current.findIndex((row) => row && row.id === approval.id);
        if (index >= 0) current[index] = approval; else current.push(approval);
        if (typeof guard === 'function' && !guard()) {
          return { ok: false, code: 'LOCK_LOST', reason: 'the approvals lock was taken by another process before the write' };
        }
        state.write({ version: 1, approvals: current });
        return { ok: true };
      });
    } catch (err) {
      return { ok: false, code: 'APPROVALS_UNREADABLE', reason: String(err && err.message ? err.message : err) };
    }
    return result;
  }

  // Is this approval still available for this step? Read-only: nothing is spent.
  function peek(requirement) {
    let rows;
    try {
      rows = load();
    } catch (err) {
      return null;
    }
    const nowMs = new Date(requirement.now).getTime();
    for (const approval of rows) {
      if (!approval) continue;
      if (approval.taskId !== requirement.taskId) continue;
      if (approval.action !== requirement.action) continue;
      if (approval.riskLevel !== requirement.riskLevel) continue;
      if (requirement.requiredKind && approval.kind !== requirement.requiredKind) continue;
      if (approval.usedAt) continue;
      if (approval.expiresAt && nowMs >= new Date(approval.expiresAt).getTime()) continue;
      if (approval.paramsHash && approval.paramsHash !== requirement.paramsHash) continue;
      if ((approval.uses || 0) >= (approval.maxUses || 1)) continue;
      return approval;
    }
    return null;
  }

  function consume(requirement) {
    // lockHeld: the caller already holds the state lock and is spending the approvals and the grants
    // in one critical section. Taking it again here would deadlock against itself.
    if (requirement && requirement.lockHeld === true) {
      try {
        return consumeBody(load(), requirement, null);
      } catch (err) {
        return { ok: false, code: 'APPROVALS_UNREADABLE', reason: String(err && err.message ? err.message : err) };
      }
    }
    if (lock.lockSupport === 'none') return { ok: false, code: 'LOCK_UNAVAILABLE', reason: 'this runtime has no exclusive lock' };
    let result;
    try {
      result = lock.withExclusive((guard) => {
        const current = load();
        return consumeBody(current, requirement, guard);
      });
    } catch (err) {
      return { ok: false, code: 'APPROVALS_UNREADABLE', reason: String(err && err.message ? err.message : err) };
    }
    return result;
  }

  function consumeBody(current, requirement, guard) {
        const nowMs = new Date(requirement.now).getTime();
        const approval = current.find((row) => row && row.id === requirement.id);
        if (!approval) return { ok: false, code: 'APPROVAL_UNKNOWN' };
        if (approval.usedAt) return { ok: false, code: 'APPROVAL_SPENT' };
        if (approval.expiresAt && nowMs >= new Date(approval.expiresAt).getTime()) return { ok: false, code: 'APPROVAL_EXPIRED' };
        if ((approval.uses || 0) >= (approval.maxUses || 1)) return { ok: false, code: 'APPROVAL_SPENT' };
        approval.uses = (approval.uses || 0) + 1;
        if (approval.uses >= (approval.maxUses || 1)) approval.usedAt = new Date(requirement.now).toISOString();
        if (typeof guard === 'function' && !guard()) {
          return { ok: false, code: 'LOCK_LOST', reason: 'the approvals lock was taken by another process before the write; nothing was spent' };
        }
        state.write({ version: 1, approvals: current });
        return { ok: true, approval };
  }

  // Used by the state transaction to put the file back the way it was, under the lock it already
  // holds. Nothing else may call this: an ordinary write goes through save() or consume().
  function writeUnderLock(rows) {
    state.write({ version: 1, approvals: Array.isArray(rows) ? rows : [] });
    return { ok: true };
  }

  return { file: state.file, load, save, peek, consume, writeUnderLock, lockFile: lock.lockFile, lockSupport: lock.lockSupport };
}

function createGrantStore(opts) {
  const options = opts || {};
  const state = createJsonState({
    file: options.file,
    lock: options.lock,
    what: 'the grants file',
    empty: () => ({ version: 1, grants: [] })
  });

  // ---- the spend lock ------------------------------------------------------
  // Spending a grant is one critical section: lock, re-read the file, re-check capacity, spend,
  // write through a temp file and a rename, release. Without it two processes each pass the check
  // against their own copy and each spend the same use.
  const lock = createExclusiveLock({
    lockFile: options.exclusiveLock || (state.file + '.lock'),
    what: 'grants',
    onBeforeBreak: options.onBeforeBreak,
    staleMs: options.staleMs,
    hardMaxMs: options.hardMaxMs,
    maxWaitMs: options.maxWaitMs
  });
  const withExclusive = lock.withExclusive;
  const lockFile = lock.lockFile;
  const lockSupport = lock.lockSupport;

  function load() {
    const parsed = state.read();
    if (!parsed || !Array.isArray(parsed.grants)) {
      throw new Error('STATE_CORRUPT: the grants file has no grants array');
    }
    return parsed.grants;
  }

  // The whole set, written under the same lock the spend uses, and merged with what is already on
  // disk: a use another process recorded must not be lost because this process wrote an older copy
  // of the same grant.
  function saveAll(grants) {
    if (lockSupport === 'none') return state.write({ version: 1, savedAt: new Date().toISOString(), grants: grants });
    const held = withExclusive((guard) => {
      const onFile = load();
      const known = new Map(onFile.map((g) => [g && g.id, g]));
      const mine = new Set(grants.map((g) => g && g.id));
      const merged = grants.map((g) => {
        const disk = g ? known.get(g.id) : null;
        if (!disk) return g;
        const diskUses = Array.isArray(disk.uses) ? disk.uses : [];
        const myUses = Array.isArray(g.uses) ? g.uses : [];
        // A revocation on disk wins over a copy that was read before it: this process wrote its own
        // picture of the grant, and the other process's decision to revoke it is not in that picture.
        const revokedAt = disk.revokedAt || g.revokedAt || null;
        return Object.assign({}, g, {
          uses: diskUses.length > myUses.length ? diskUses.slice() : myUses,
          revokedAt
        });
      });
      // A grant another process created while this one was reading is kept, not dropped by the
      // whole-file write. Nothing here deletes a grant, so a union loses nothing.
      for (const disk of onFile) {
        if (!disk || !disk.id || mine.has(disk.id)) continue;
        merged.push(disk);
      }
      if (typeof guard === 'function' && !guard()) {
        return { ok: false, code: 'LOCK_LOST', reason: 'the grants lock was taken by another process before the write; nothing was saved', lockFile };
      }
      state.write({ version: 1, savedAt: new Date().toISOString(), grants: merged });
      return { ok: true, grants: merged };
    });
    return Object.assign({ lockMode: lockSupport, lockFile: lockFile }, held);
  }

  // The one place capacity is spent. The mutator gets the grants as they are on disk right now and
  // returns { ok: true, grants, grant } to write, or { ok: false, code } to leave the file alone.
  function spend(mutator, opts) {
    const spendOptions = opts || {};
    // lockHeld: the caller holds the state lock for a transaction that also spends an approval.
    if (spendOptions.lockHeld === true) {
      try {
        const onFile = load();
        const decision = mutator(onFile);
        if (!decision || decision.ok !== true) return decision || { ok: false, code: 'SPEND_FAILED' };
        state.write({ version: 1, savedAt: new Date().toISOString(), grants: decision.grants });
        return Object.assign({ lockMode: 'held', lockFile: lockFile }, decision);
      } catch (err) {
        return { ok: false, code: 'GRANTS_UNREADABLE', reason: String(err && err.message ? err.message : err), lockMode: 'held', lockFile: lockFile };
      }
    }
    if (lockSupport === 'none') return { ok: false, code: 'LOCK_UNAVAILABLE', reason: 'this runtime has no exclusive lock', lockMode: 'none' };
    let result;
    try {
      result = withExclusive((guard) => {
        const onFile = load();
        const decision = mutator(onFile);
        if (!decision || decision.ok !== true) return decision || { ok: false, code: 'SPEND_FAILED' };
        if (typeof guard === 'function' && !guard()) {
          return { ok: false, code: 'LOCK_LOST', reason: 'the grants lock was taken by another process before the write; nothing was spent', lockFile };
        }
        state.write({ version: 1, savedAt: new Date().toISOString(), grants: decision.grants });
        return decision;
      });
    } catch (err) {
      return { ok: false, code: 'GRANTS_UNREADABLE', reason: String(err && err.message ? err.message : err), lockMode: lockSupport, lockFile: lockFile };
    }
    return Object.assign({ lockMode: lockSupport, lockFile: lockFile }, result);
  }

  // Used by the state transaction to put the file back the way it was, under the lock it holds.
  function writeUnderLock(rows) {
    state.write({ version: 1, savedAt: new Date().toISOString(), grants: Array.isArray(rows) ? rows : [] });
    return { ok: true };
  }

  return { file: state.file, load, saveAll, spend, writeUnderLock, lockFile, lockSupport };
}

// The nonces of signed human statements. A nonce is spent once, ever: the file is what makes that
// true across a restart, and the lock is what makes it true across two processes.
function createNonceStore(opts) {
  const options = opts || {};
  const state = createJsonState({
    file: options.file,
    lock: options.lock,
    what: 'the nonce file',
    empty: () => ({ version: 1, nonces: [] })
  });
  const lock = createExclusiveLock({
    lockFile: options.exclusiveLock || (state.file + '.lock'),
    what: 'nonces',
    onBeforeBreak: options.onBeforeBreak,
    staleMs: options.staleMs,
    hardMaxMs: options.hardMaxMs,
    maxWaitMs: options.maxWaitMs
  });

  function load() {
    const parsed = state.read();
    if (!parsed || !Array.isArray(parsed.nonces)) throw new Error('STATE_CORRUPT: the nonce file has no nonces array');
    return parsed.nonces;
  }

  // A nonce expires with the statement it belongs to, so an expired entry is dropped rather than
  // kept forever: the file stays small and the check stays about live statements.
  function prune(rows, nowMs) {
    return rows.filter((row) => row && row.nonce && (!row.expiresAt || new Date(row.expiresAt).getTime() > nowMs));
  }

  function consumeBody(current, requirement) {
    const nowMs = new Date(requirement.now).getTime();
    const live = prune(current, nowMs);
    if (live.some((row) => row.nonce === requirement.nonce)) {
      return { ok: false, code: 'NONCE_REPLAYED', reason: 'this statement was already used' };
    }
    live.push({ nonce: requirement.nonce, usedAt: new Date(nowMs).toISOString(), expiresAt: requirement.expiresAt || null, taskId: requirement.taskId || null });
    state.write({ version: 1, nonces: live });
    return { ok: true };
  }

  function consume(requirement) {
    const req = requirement || {};
    if (!req.nonce) return { ok: false, code: 'NONCE_MISSING' };
    if (req.lockHeld === true) {
      try {
        return consumeBody(load(), req);
      } catch (err) {
        return { ok: false, code: 'NONCES_UNREADABLE', reason: String(err && err.message ? err.message : err) };
      }
    }
    if (lock.lockSupport === 'none') return { ok: false, code: 'LOCK_UNAVAILABLE', reason: 'this runtime has no exclusive lock' };
    try {
      return lock.withExclusive(() => consumeBody(load(), req));
    } catch (err) {
      return { ok: false, code: 'NONCES_UNREADABLE', reason: String(err && err.message ? err.message : err) };
    }
  }

  function writeUnderLock(rows) {
    state.write({ version: 1, nonces: Array.isArray(rows) ? rows : [] });
    return { ok: true };
  }

  return { file: state.file, load, consume, writeUnderLock, lockFile: lock.lockFile, lockSupport: lock.lockSupport };
}

// One lock, two files. The approvals and the grants are separate files with separate locks, so a plan
// that spends an approval and then fails to spend a grant used to leave the approval spent. This
// holds one lock across both, and the caller rolls both files back if a step fails.
function createStateTransaction(opts) {
  const options = opts || {};
  const lock = createExclusiveLock({
    lockFile: options.lockFile,
    what: options.what || 'the state transaction',
    staleMs: options.staleMs,
    hardMaxMs: options.hardMaxMs,
    maxWaitMs: options.maxWaitMs,
    onBeforeBreak: options.onBeforeBreak
  });
  function run(fn) {
    if (lock.lockSupport === 'none') {
      const err = new Error('TRANSACTION_LOCK_UNAVAILABLE: this runtime has no exclusive lock, so two files cannot be spent as one');
      err.code = 'TRANSACTION_LOCK_UNAVAILABLE';
      throw err;
    }
    return lock.withExclusive(() => fn());
  }
  return { run, lockFile: lock.lockFile, lockSupport: lock.lockSupport };
}

module.exports = {
  rotateLedger,
  createStateTransaction, createNonceStore, STATE_DIR, statePaths, createJsonState, createJournal, createGrantStore, createApprovalStore, createGatewayStore, createExclusiveLock, parseJsonFile };
