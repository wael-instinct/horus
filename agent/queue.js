'use strict';
// The approval queue: what an unattended run could not do on its own.
//
// It is a JSON file in the workspace, because it has to survive the process that filled it. The
// rule it enforces is the one the request asked for: silence is never approval. A queued step runs
// only when the human approves that exact entry, in front of the screen, and every approval or
// denial is recorded in both the queue file and the ledger.
//
// Every write is a read-modify-write under a lock, because two processes can hold this file at the
// same time: the daemon that fills the queue and the process where the person approves an entry.
// Without the lock, two adds each write a list that is missing the other's entry, and two approvals
// each see the same entry as pending and both run it. The decision is `take`, not `get` then
// `resolve`: the entry is re-read under the lock and only becomes 'approving' if it is still
// pending, so exactly one caller gets the work.
const storage = require('./storage');
const port = require('../src/crypto-port');
const { createJsonState } = require('./persistence');

function createQueue(opts) {
  const options = opts || {};
  const file = options.file;
  if (!file) throw new Error('createQueue: file required');
  const now = options.now || (() => new Date());
  const lock = options.lock || (file + '.lock');
  const state = createJsonState({
    file,
    lock,
    what: 'the queue file',
    empty: () => ({ items: [] })
  });

  function shape(parsed) {
    if (!parsed || !Array.isArray(parsed.items)) return { items: [] };
    return parsed;
  }

  function corruptState(backupPath) {
    const at = new Date(now()).toISOString();
    return {
      items: [],
      note: 'the previous queue file did not parse; it was replaced at ' + at,
      // Where the bytes that did not parse are kept. A corrupt queue may still hold approvals a
      // person gave, and overwriting it is how they would be lost with nothing to look at.
      corruptBackup: backupPath || null
    };
  }

  // Reading is not a decision, so it takes no lock. A file that does not parse is reported the same
  // way it always was: an empty queue with the reason written into it.
  function load() {
    if (!storage.exists(file)) return { items: [] };
    try {
      return shape(JSON.parse(storage.readText(file)));
    } catch (err) {
      return corruptState();
    }
  }

  // One read-modify-write under the lock. The mutator gets the current state and returns
  // { state, value }; the value is what the caller asked for (the new item, the patched item, null).
  function update(mutator) {
    let value = null;
    const run = () => state.update((current) => {
      const next = mutator(shape(current));
      value = next.value;
      return next.state;
    });
    try {
      run();
    } catch (err) {
      if (!/STATE_CORRUPT/.test(String(err && err.message ? err.message : err))) throw err;
      // A corrupt queue file is replaced once, with the note, and the operation runs on the empty
      // queue. The old bytes are copied aside first, and the replacement happens inside the lock:
      // two processes finding the same corrupt file must not each write their own empty queue over
      // the other, and neither may quietly delete what was there.
      storage.withLock(lock, () => {
        let backup = null;
        try {
          if (storage.exists(file)) {
            backup = file + '.corrupt-' + new Date(now()).toISOString().replace(/[:.]/g, '-');
            storage.writeText(backup, storage.readText(file));
          }
        } catch (err) {
          backup = null;
        }
        storage.writeTextAtomic(file, JSON.stringify(corruptState(backup), null, 2) + '\n');
      });
      run();
    }
    return value;
  }

  function add(entry) {
    const item = Object.assign({}, entry, {
      id: 'q-' + port.randomHex(4),
      status: 'pending',
      createdAt: new Date(now()).toISOString()
    });
    return update((current) => {
      current.items.push(item);
      return { state: current, value: item };
    });
  }

  function list(status) {
    return load().items.filter((item) => !status || item.status === status);
  }

  function get(id) {
    return load().items.find((item) => item.id === id) || null;
  }

  // An unconditional patch, kept for the ordinary single-process paths (recording a reason, a
  // failure). It is not a decision: it does not check the current status.
  function resolve(id, patch) {
    return update((current) => {
      const index = current.items.findIndex((item) => item.id === id);
      if (index < 0) return { state: current, value: null };
      current.items[index] = Object.assign({}, current.items[index], patch, {
        resolvedAt: new Date(now()).toISOString()
      });
      return { state: current, value: current.items[index] };
    });
  }

  // The decision. Under the lock, re-read the entry and take it only if it is still in one of the
  // states a decision may act on. A second caller that read the same entry a moment earlier gets
  // null here, which is what stops the same queued task running twice.
  function take(id, patch, opts) {
    const expect = (opts && opts.expect) || ['pending'];
    return update((current) => {
      const index = current.items.findIndex((item) => item.id === id);
      if (index < 0) return { state: current, value: null };
      const item = current.items[index];
      if (expect.indexOf(item.status) < 0) return { state: current, value: null };
      current.items[index] = Object.assign({}, item, patch, {
        takenAt: new Date(now()).toISOString()
      });
      return { state: current, value: current.items[index] };
    });
  }

  return { add, list, get, resolve, take, file, lockFile: lock };
}

module.exports = { createQueue };
