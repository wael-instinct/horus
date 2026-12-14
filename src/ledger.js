'use strict';
// Audit Ledger - append-only, hash chained (prev_hash), section 3 + section 8.
// There is no update and no delete. Events are frozen. verifyChain is pure so it can be
// run on an exported copy of the events (which is how tampering is detected).
//
// v0.4 - the append itself is checked. Before every append the ledger looks at the last event and
// recomputes its own hash from its own fields: with a journal that is one small read of the last
// line (O(1)), and it is done inside the journal's lock, so a second process cannot slip a write in
// between the check and the append. A mismatch refuses the append with TAIL_MISMATCH and locks the
// ledger (every later append throws LEDGER_LOCKED) instead of growing a chain it cannot vouch for.
// 'tail' catches an edit to the newest event; 'full' re-runs the whole verify and also catches a
// middle edit, at O(n) per append. Neither catches a deletion at the end of the file - that is what
// a checkpoint is for.
//
// v0.3 - one chain across runs. With no journal the ledger is the in-memory chain it has always
// been. With a journal (agent/persistence.js binds it to state/ledger.jsonl) the chain is read
// from the file at construction, every append reads the head from the file under a lock and then
// appends one line, and a chain that does not verify refuses every further append. The last part
// matters more than it looks: a broken chain that keeps growing looks healthy from the tail, so
// the ledger stops instead of appending to something it cannot vouch for.
const { canonical, sha256 } = require('./canonical');

const GENESIS = 'GENESIS';

// A refusal has to be readable by the caller, not parsed out of a string: the gateway has to tell
// "this event could not be recorded" (TAIL_MISMATCH, LEDGER_LOCKED, LEDGER_CORRUPT) from a bug.
class LedgerError extends Error {
  constructor(code, detail) {
    super(code + (detail ? ': ' + detail : ''));
    this.name = 'LedgerError';
    this.code = code;
    this.detail = detail || null;
  }
}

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
  // 'tail' (default) checks the last event only; 'full' re-runs verifyEvents on every append.
  const verifyOnAppend = options.verifyOnAppend === 'full' ? 'full' : 'tail';
  let locked = null;          // { code, reason, detail, at } once an append-time check has failed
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

  // Is the last event still the event that was written? With a journal this reads one line and
  // recomputes its hash; an empty file under a ledger that has events is truncation.
  function tailVerdict() {
    if (journal) {
      let last;
      try {
        last = journal.tail();
      } catch (err) {
        return { ok: false, reason: 'tail_unreadable', detail: String(err && err.message ? err.message : err) };
      }
      if (!last || !last.event) {
        if (seq > 0) return { ok: false, reason: 'tail_missing', detail: 'the file has no events but this ledger has #' + seq };
        return { ok: true };
      }
      const expected = computeHash(last.event, last.event.prev_hash);
      if (expected !== last.event.hash) {
        return {
          ok: false, reason: 'tail_hash_mismatch',
          detail: 'the last line says ' + String(last.event.hash).slice(0, 12) + ', its own fields hash to ' + expected.slice(0, 12)
        };
      }
      if (last.event.seq < seq) {
        return { ok: false, reason: 'tail_truncated', detail: 'the file ends at #' + last.event.seq + ' but this ledger has #' + seq };
      }
      return { ok: true };
    }
    if (events.length === 0) return { ok: true };
    const last = events[events.length - 1];
    const expected = computeHash(last, last.prev_hash);
    if (expected !== last.hash) {
      return { ok: false, reason: 'tail_hash_mismatch', detail: 'the last event says ' + String(last.hash).slice(0, 12) + ', its own fields hash to ' + expected.slice(0, 12) };
    }
    return { ok: true };
  }

  function fullVerdict() {
    let rows;
    try {
      rows = journal ? journal.readAll() : events;
    } catch (err) {
      return { ok: false, reason: 'tail_unreadable', detail: String(err && err.message ? err.message : err) };
    }
    const check = verifyEvents(rows);
    return check.ok ? { ok: true } : { ok: false, reason: check.reason, detail: 'broken at index ' + check.brokenAt + ' (seq ' + check.seq + ')' };
  }

  function assertAppendable() {
    if (locked) throw new LedgerError('LEDGER_LOCKED', 'refusing to append after ' + locked.reason + ': ' + (locked.detail || ''));
    const verdict = verifyOnAppend === 'full' ? fullVerdict() : tailVerdict();
    if (verdict.ok) return;
    locked = { code: 'TAIL_MISMATCH', reason: verdict.reason, detail: verdict.detail || null, at: new Date(now()).toISOString() };
    throw new LedgerError('TAIL_MISMATCH', verdict.reason + ' - ' + (verdict.detail || ''));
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
    // A spilled event keeps the time the effect happened, not the time it was finally written.
    const ts = input.ts ? new Date(input.ts).toISOString() : new Date(now()).toISOString();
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
      // of on top of this one. The tail check runs inside that same lock, on the same line.
      const event = Object.freeze(journal.append((seqNo, prevHash) => {
        assertAppendable();
        return build(seqNo, prevHash);
      }));
      events.push(event);
      seq = event.seq;
      lastHash = event.hash;
      return event;
    }

    assertAppendable();
    seq += 1;
    const event = build(seq, lastHash);
    Object.freeze(event);
    events.push(event);
    lastHash = event.hash;
    return event;
  }

  // An effect that happened but could not be appended. With a journal this writes one line beside
  // the ledger, and the next open puts it in the chain; with no file there is nowhere to put it and
  // the caller is told so.
  function spill(input) {
    if (!journal || typeof journal.spill !== 'function') return { ok: false, reason: 'this ledger has no file to spill to' };
    const at = new Date(now()).toISOString();
    try {
      return journal.spill({
        type: input.type,
        taskId: input.taskId == null ? null : input.taskId,
        actor: input.actor == null ? 'system' : input.actor,
        data: input.data === undefined ? {} : input.data,
        ts: input.ts ? new Date(input.ts).toISOString() : at,
        spilledAt: at
      });
    } catch (err) {
      return { ok: false, reason: String(err && err.message ? err.message : err) };
    }
  }

  // Put the spilled events back in the chain, in the order they happened. Runs once, at
  // construction, and only on a chain that verifies: appending to a broken chain is how a healthy
  // tail hides a broken middle.
  function reconcile() {
    if (!journal || typeof journal.readPending !== 'function') return { ok: true, appended: 0, events: [] };
    if (loadFailure) return { ok: false, appended: 0, events: [], error: 'the chain does not verify, so nothing was reconciled' };
    let pending;
    try {
      pending = journal.readPending();
    } catch (err) {
      return { ok: false, appended: 0, events: [], error: String(err && err.message ? err.message : err) };
    }
    if (!pending || pending.length === 0) return { ok: true, appended: 0, events: [] };
    const appended = [];
    try {
      for (const item of pending) {
        appended.push(append({ type: item.type, taskId: item.taskId, actor: item.actor, data: item.data, ts: item.ts }));
      }
    } catch (err) {
      return { ok: false, appended: appended.length, events: appended, error: String(err && err.message ? err.message : err) };
    }
    journal.clearPending();
    return { ok: true, appended: appended.length, events: appended };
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

  const reconciled = reconcile();

  return {
    append, list, head, verifyChain, verify, allEvents, spill, reconcile: () => reconciled,
    get reconciled() { return reconciled; },
    get pendingFile() { return journal && typeof journal.pendingFile === 'function' ? journal.pendingFile() : null; },
    get length() { return events.length; },
    get persisted() { return Boolean(journal); },
    get file() { return journal ? journal.file : null; },
    get corruption() { return loadFailure; },
    get locked() { return locked; },
    get verifyOnAppend() { return verifyOnAppend; }
  };
}

module.exports = {
  LedgerError,
  createLedger,
  verifyChain: (rows) => createLedger().verifyChain(rows),
  verifyEvents,
  computeHash,
  GENESIS
};
