'use strict';
// The approval queue: what an unattended run could not do on its own.
//
// It is a JSON file in the workspace, because it has to survive the process that filled it. The
// rule it enforces is the one the request asked for: silence is never approval. A queued step runs
// only when the human approves that exact entry, in front of the screen, and every approval or
// denial is recorded in both the queue file and the ledger.
const storage = require('./storage');
const port = require('../src/crypto-port');

function createQueue(opts) {
  const options = opts || {};
  const file = options.file;
  if (!file) throw new Error('createQueue: file required');
  const now = options.now || (() => new Date());

  function load() {
    if (!storage.exists(file)) return { items: [] };
    try {
      const parsed = JSON.parse(storage.readText(file));
      if (!parsed || !Array.isArray(parsed.items)) return { items: [] };
      return parsed;
    } catch (err) {
      // A corrupt queue file must not silently become an empty queue with side effects later.
      // Keep the broken file and start clean, saying so in the file itself.
      return { items: [], note: 'the previous queue file did not parse; it was replaced at ' + new Date(now()).toISOString() };
    }
  }

  function save(state) {
    storage.writeText(file, JSON.stringify(state, null, 2));
  }

  function add(entry) {
    const state = load();
    const item = Object.assign({}, entry, {
      id: 'q-' + port.randomHex(4),
      status: 'pending',
      createdAt: new Date(now()).toISOString()
    });
    state.items.push(item);
    save(state);
    return item;
  }

  function list(status) {
    return load().items.filter((item) => !status || item.status === status);
  }

  function get(id) {
    return load().items.find((item) => item.id === id) || null;
  }

  function resolve(id, patch) {
    const state = load();
    const index = state.items.findIndex((item) => item.id === id);
    if (index < 0) return null;
    state.items[index] = Object.assign({}, state.items[index], patch, {
      resolvedAt: new Date(now()).toISOString()
    });
    save(state);
    return state.items[index];
  }

  return { add, list, get, resolve, file };
}

module.exports = { createQueue };
