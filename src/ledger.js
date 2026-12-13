'use strict';
// Audit Ledger - append-only, hash chained (prev_hash), section 3 + section 8.
// There is no update and no delete. Events are frozen. verifyChain is pure so it can be
// run on an exported copy of the events (which is how tampering is detected).
//
// v0.3 - one chain across runs. With no journal the ledger is the in-memory chain it has always
// been. With a journal (agent/persistence.js binds it to state/ledger.jsonl) the chain is read
// from the file at construction, every append reads the head from the file under a lock and then
// appends one line, and a chain that does not verify refuses every further append. The last part
// matters more than it looks: a broken chain that keeps growing looks healthy from the tail, so
// the ledger stops instead of appending to something it cannot vouch for.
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

// Pure: every row is recomputed from its own fields and the previous hash, so an edit anywhere in
// the history - this run or an earlier one - fails at the sequence number it was made at.
function verifyEvents(rows) {
  let prev = GENESIS;
  for (let i = 0; i < rows.length; i++) {
    const e = rows[i];
    if (e.seq !== i + 1) {
      return { ok: false, brokenAt: i, seq: e.seq, reason: 'sequence_gap', length: rows.length };
    }
    if (e.prev_hash !== prev) {
      return { ok: false, brokenAt: i, seq: e.seq, reason: 'prev_hash_mismatch', length: rows.length };
    }
    const expected = computeHash(e, prev);
    if (expected !== e.hash) {
      return { ok: false, brokenAt: i, seq: e.seq, reason: 'hash_mismatch', length: rows.length };
    }
    prev = e.hash;
  }
  return { ok: true, length: rows.length, head: prev };
}

function createLedger(opts) {
  const options = opts || {};
  const now = options.now || (() => new Date());
  const journal = options.journal || null;
  let events = [];
  let lastHash = GENESIS;
  let seq = 0;
  let loadFailure = null;

  if (journal) {
    try {
      events = journal.readAll() || [];
    } catch (err) {
      events = [];
      loadFailure = {
        ok: false, brokenAt: -1, seq: 0, reason: 'unreadable',
        detail: String(err && err.message ? err.message : err)
      };
    }
    if (!loadFailure) {
      const check = verifyEvents(events);
      if (!check.ok) {
        loadFailure = check;
      } else if (events.length > 0) {
        const last = events[events.length - 1];
        seq = last.seq;
        lastHash = last.hash;
      }
    }
  }

  function append(input) {
    if (!input || typeof input.type !== 'string' || !input.type) {
      throw new Error('ledger.append: type is required');
    }
    if (loadFailure) {
      throw new Error(
        'LEDGER_CORRUPT: the persisted chain does not verify (' + loadFailure.reason +
        ' at #' + loadFailure.seq + '), so nothing is appended to it'
      );
    }
    const ts = new Date(now()).toISOString();
    const build = (seqNo, prevHash) => {
      const event = {
        seq: seqNo,
        ts,
        type: input.type,
        taskId: input.taskId == null ? null : input.taskId,
        actor: input.actor == null ? 'system' : input.actor,
        data: input.data === undefined ? {} : input.data,
        prev_hash: prevHash
      };
      event.hash = computeHash(event, prevHash);
      return event;
    };

    if (journal) {
      // The sequence number and the previous hash come from the file, read inside the journal's
      // lock, so a second process appending at the same moment lands on the next number instead
      // of on top of this one.
      const event = Object.freeze(journal.append(build));
      events.push(event);
      seq = event.seq;
      lastHash = event.hash;
      return event;
    }

    seq += 1;
    const event = build(seq, lastHash);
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
    return verifyEvents(input || events);
  }

  // The whole chain as it stands, including whatever other processes appended since this one
  // started. This is the check a person should read, because it is the one that covers every run.
  function verify() {
    if (!journal) return verifyEvents(events);
    try {
      return verifyEvents(journal.readAll());
    } catch (err) {
      return { ok: false, brokenAt: -1, seq: 0, reason: 'unreadable', detail: String(err && err.message ? err.message : err) };
    }
  }

  function allEvents() {
    return journal ? journal.readAll() : events.slice();
  }

  return {
    append, list, head, verifyChain, verify, allEvents,
    get length() { return events.length; },
    get persisted() { return Boolean(journal); },
    get file() { return journal ? journal.file : null; },
    get corruption() { return loadFailure; }
  };
}

module.exports = {
  createLedger,
  verifyChain: (rows) => createLedger().verifyChain(rows),
  verifyEvents,
  computeHash,
  GENESIS
};
