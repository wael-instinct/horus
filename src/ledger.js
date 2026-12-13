'use strict';
// Audit Ledger - append-only, hash chained (prev_hash), section 3 + section 8.
// There is no update and no delete. Events are frozen. verifyChain is pure so it can be
// run on an exported copy of the events (which is how tampering is detected).
const { canonical, sha256 } = require('./canonical');

const GENESIS = 'GENESIS';

function computeHash(event, prevHash) {
  return sha256([
    String(event.seq),
    String(event.ts),
    String(event.type),
    String(event.taskId == null ? '' : event.taskId),
    String(event.actor == null ? '' : event.actor),
    canonical(event.data),
    prevHash
  ].join('\n'));
}

function createLedger(opts) {
  const options = opts || {};
  const now = options.now || (() => new Date());
  let events = [];
  let lastHash = GENESIS;
  let seq = 0;

  function append(input) {
    if (!input || typeof input.type !== 'string' || !input.type) {
      throw new Error('ledger.append: type is required');
    }
    seq += 1;
    const event = {
      seq,
      ts: new Date(now()).toISOString(),
      type: input.type,
      taskId: input.taskId == null ? null : input.taskId,
      actor: input.actor == null ? 'system' : input.actor,
      data: input.data === undefined ? {} : input.data,
      prev_hash: lastHash
    };
    event.hash = computeHash(event, lastHash);
    Object.freeze(event);
    events.push(event);
    lastHash = event.hash;
    return event;
  }

  function list() {
    return events.slice();
  }

  function head() {
    return lastHash;
  }

  function verifyChain(input) {
    const rows = input || events;
    let prev = GENESIS;
    for (let i = 0; i < rows.length; i++) {
      const e = rows[i];
      if (e.seq !== i + 1) {
        return { ok: false, brokenAt: i, seq: e.seq, reason: 'sequence_gap' };
      }
      if (e.prev_hash !== prev) {
        return { ok: false, brokenAt: i, seq: e.seq, reason: 'prev_hash_mismatch' };
      }
      const expected = computeHash(e, prev);
      if (expected !== e.hash) {
        return { ok: false, brokenAt: i, seq: e.seq, reason: 'hash_mismatch' };
      }
      prev = e.hash;
    }
    return { ok: true, length: rows.length, head: prev };
  }

  return { append, list, head, verifyChain, get length() { return events.length; } };
}

module.exports = { createLedger, verifyChain: (rows) => createLedger().verifyChain(rows), computeHash, GENESIS };
