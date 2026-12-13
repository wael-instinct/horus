'use strict';
// Memory Service - context storage. Invariant 7: Memory != Permission.
// Everything it returns is stamped authority:'none'. Nothing here can become an approval,
// a scope, or a risk level. The kernel never reads this service.
function createMemoryService(opts) {
  const options = opts || {};
  const now = options.now || (() => new Date());
  const records = [];

  function write(record) {
    const row = Object.assign({}, record, {
      id: record.id || 'mem-' + (records.length + 1),
      kind: 'context',
      authority: 'none',
      writtenAt: new Date(now()).toISOString()
    });
    records.push(Object.freeze(row));
    return row;
  }

  function recall(query) {
    const q = String(query || '').toLowerCase();
    return records
      .filter((r) => !q || JSON.stringify(r).toLowerCase().includes(q))
      .map((r) => Object.assign({}, r, { authority: 'none', note: 'context only - not a permission' }));
  }

  function all() {
    return records.map((r) => Object.assign({}, r));
  }

  return { write, recall, all };
}

module.exports = { createMemoryService };
