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
// v0.8 - the checkpoint writes itself. checkpointEvery (default 50, 0 turns it off) writes one after
// every N appends, and close() writes one on a clean shutdown, so the interval is a property of the
// ledger rather than of whoever remembered to ask. A checkpoint write that fails does not fail the
// append - the event is already in the chain - it is returned and recorded, and the counter is left
// where it was so the next append retries.
//
// What that buys, and what it does not, in one place. An edit or a deletion in the middle of the
// chain is always caught by the links. A deletion at the end, and a rebuild of the whole chain with
// every hash recomputed, are caught only against a checkpoint or an anchor. The checkpoint sits
// beside the chain in the same store, so whoever can rebuild the chain can rewrite the checkpoint
// with it: it only helps when the checkpoint, or the last hash, is pinned somewhere that writer
// cannot reach. Nothing here signs an event on its own, and none of it is tamper proofing.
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
//
// The two numbers in a failure are different things and are easy to confuse:
//   brokenAt  a 0-based array index: where in the list the problem is
//   seq       the 1-based sequence number of the event sitting at that index
// Example: five events, the second one deleted. The list is now four long, index 1 holds the event
// that used to be third, and the answer is { ok: false, brokenAt: 1, seq: 3, reason: 'sequence_gap' }.
// A caller that wants "which event" wants seq; a caller that wants "which row of the export" wants
// brokenAt.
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
  // How often the chain checkpoints itself. A checkpoint is what makes a deleted tail or a rebuilt
  // prefix visible at all, and it can only see what it recorded: a chain that never checkpoints has
  // no answer to either. 0 turns it off, and then nothing here is written automatically.
  const requestedEvery = Number(options.checkpointEvery);
  const checkpointEvery = options.checkpointEvery === undefined ? 50
    : (Number.isFinite(requestedEvery) ? Math.max(0, Math.floor(requestedEvery)) : 50);
  let sinceCheckpoint = 0;
  const checkpointFailures = [];
  let lastCheckpoint = null;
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
      } else if (typeof journal.readCheckpoint === 'function') {
        // A checkpoint records how far the chain had got. A file that is shorter than that was
        // truncated, even when what is left verifies perfectly on its own.
        let recorded = null;
        try {
          recorded = journal.readCheckpoint();
        } catch (err) {
          recorded = null;
        }
        if (recorded && Number(recorded.length) > events.length) {
          loadFailure = {
            ok: false, brokenAt: events.length, seq: events.length, reason: 'ledger_truncated',
            detail: 'the checkpoint records ' + recorded.length + ' events, the file has ' + events.length
          };
        } else if (recorded && Number(recorded.length) > 0) {
          // Same length but a different head: the chain was rebuilt rather than truncated. The
          // events still hash to each other, so only the checkpoint can see it.
          const at = events[Number(recorded.length) - 1];
          if (!at || at.hash !== recorded.head) {
            loadFailure = {
              ok: false, brokenAt: Number(recorded.length) - 1, seq: at ? at.seq : null, reason: 'ledger_rewritten',
              detail: 'the event at the checkpointed length does not hash to the checkpointed head'
            };
          }
        }
      }
      if (!loadFailure && events.length > 0) {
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

  // One append counted, and the checkpoint written when the count reaches the interval. The count is
  // left alone when the write fails, so the next append tries again.
  function countAppend() {
    sinceCheckpoint += 1;
    if (checkpointEvery > 0 && sinceCheckpoint >= checkpointEvery) autoCheckpoint();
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
      countAppend();
      return event;
    }

    assertAppendable();
    seq += 1;
    const event = build(seq, lastHash);
    Object.freeze(event);
    events.push(event);
    lastHash = event.hash;
    countAppend();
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
    // Exactly the lines that were appended are removed, one at a time. Emptying the file at the end
    // erased an event spilled while the reconciler was working, and a failure halfway through left
    // the earlier lines pending to be appended a second time.
    const raw = typeof journal.readPendingRaw === 'function' ? journal.readPendingRaw() : null;
    const appended = [];
    try {
      for (let index = 0; index < pending.length; index += 1) {
        const item = pending[index];
        appended.push(append({ type: item.type, taskId: item.taskId, actor: item.actor, data: item.data, ts: item.ts }));
        // The line that was appended leaves the file; anything spilled in the meantime stays.
        if (raw && typeof journal.dropPending === 'function') journal.dropPending(raw[index]);
      }
    } catch (err) {
      return { ok: false, appended: appended.length, events: appended, error: String(err && err.message ? err.message : err) };
    }
    if (!raw) journal.clearPending();
    return { ok: true, appended: appended.length, events: appended };
  }

  function list() {
    return events.slice();
  }

  function head() {
    return lastHash;
  }

  // Check an exported copy of the chain (or this one). Purely the links: it cannot see a deletion
  // at the end, because a shorter chain is still a chain. Use verify() for the answer that includes
  // the checkpoint, and compare against an anchor for a chain someone else may have rewritten.
  function verifyChain(input) {
    return verifyEvents(input || events);
  }

  // The whole chain as it stands, including whatever other processes appended since this one
  // started. This is the check a person should read, because it is the one that covers every run.
  // With a checkpoint the answer also covers the two things a chain cannot see about itself: a
  // deleted tail (the file is shorter than the checkpoint) and a rewritten prefix (the event at the
  // checkpointed length no longer hashes to the checkpointed head). With no checkpoint the result
  // says anchored: false, because a chain that verifies is not a chain that is intact.
  function verify() {
    let result;
    if (!journal) {
      result = verifyEvents(events);
    } else {
      try {
        result = verifyEvents(journal.readAll());
      } catch (err) {
        result = { ok: false, brokenAt: -1, seq: 0, reason: 'unreadable', detail: String(err && err.message ? err.message : err) };
      }
    }
    if (!journal || typeof journal.readCheckpoint !== 'function') return Object.assign({}, result, { anchored: false });

    let recorded = null;
    try {
      recorded = journal.readCheckpoint();
    } catch (err) {
      return Object.assign({}, result, { anchored: false, checkpointError: String(err && err.message ? err.message : err) });
    }
    if (!recorded) return Object.assign({}, result, { anchored: false });

    const withCheckpoint = Object.assign({}, result, {
      anchored: true,
      checkpoint: { length: Number(recorded.length || 0), head: recorded.head || null, at: recorded.at || null }
    });
    if (!result.ok) return withCheckpoint;

    const expectedLength = Number(recorded.length || 0);
    if (expectedLength > result.length) {
      return Object.assign(withCheckpoint, {
        ok: false, reason: 'truncated', brokenAt: result.length, seq: result.length,
        detail: 'the checkpoint records ' + expectedLength + ' events, the chain has ' + result.length
      });
    }
    if (expectedLength > 0) {
      let rows;
      try {
        rows = journal.readAll();
      } catch (err) {
        return Object.assign(withCheckpoint, { ok: false, reason: 'unreadable' });
      }
      const anchoredEvent = rows[expectedLength - 1];
      if (!anchoredEvent || anchoredEvent.hash !== recorded.head) {
        return Object.assign(withCheckpoint, {
          ok: false, reason: 'rewritten', brokenAt: expectedLength - 1, seq: anchoredEvent ? anchoredEvent.seq : null,
          detail: 'the event at the checkpointed length does not hash to the checkpointed head'
        });
      }
    }
    return withCheckpoint;
  }

  // Record what a checkpoint attempt did. A failure is kept, with its reason, so a caller can see
  // that the chain has gone longer than the interval without a checkpoint instead of finding out
  // from a file that was never written.
  function noteCheckpoint(result) {
    const at = new Date(now()).toISOString();
    lastCheckpoint = Object.assign({ at }, result);
    if (!result.ok) {
      checkpointFailures.push({ at, reason: result.reason || 'unknown' });
      if (checkpointFailures.length > 20) checkpointFailures.shift();
    }
    return result;
  }

  // Write the checkpoint: the length and the head of a chain that verifies right now. The counter
  // resets only when the write succeeded: a failed checkpoint that reset it would push the next
  // attempt N appends away, and the gap it was supposed to bound would grow with every failure.
  function checkpoint() {
    if (!journal || typeof journal.writeCheckpoint !== 'function') return noteCheckpoint({ ok: false, reason: 'this ledger has no file to checkpoint' });
    const check = verify();
    if (!check.ok) return noteCheckpoint({ ok: false, reason: 'the chain does not verify, so it was not checkpointed', check });
    const value = { version: 1, what: 'horus-ledger-checkpoint', length: check.length, head: check.head, at: new Date(now()).toISOString() };
    let result;
    try {
      const written = journal.writeCheckpoint(value);
      result = { ok: true, length: value.length, head: value.head, at: value.at, file: written.file };
      sinceCheckpoint = 0;
    } catch (err) {
      result = { ok: false, reason: String(err && err.message ? err.message : err) };
    }
    return noteCheckpoint(result);
  }

  // The automatic one. It never throws and never stops the append that triggered it: the event is
  // already in the chain, and a checkpoint that could not be written is a fact to report, not a
  // reason to fail the write that succeeded.
  function autoCheckpoint() {
    if (checkpointEvery === 0) return null;
    try {
      return checkpoint();
    } catch (err) {
      return noteCheckpoint({ ok: false, reason: String(err && err.message ? err.message : err) });
    }
  }

  // A clean close: the last state of the chain is recorded once, whatever the counter says, so a
  // process that is shutting down does not leave its last appends outside any checkpoint.
  function close() {
    // Turned off is a setting, not a failure: it is reported as such and it is not counted against
    // the chain in the failure list.
    if (checkpointEvery === 0) return { ok: false, off: true, reason: 'checkpointing is turned off for this ledger' };
    return autoCheckpoint();
  }

  function allEvents() {
    return journal ? journal.readAll() : events.slice();
  }

  let reconciled = reconcile();

  // The journal underneath has been rotated: this drops what was loaded from it and starts again at
  // sequence 1. It is deliberately not "clear": it does not touch the file, it does not archive, and
  // it says nothing to the chain. Only the authority calls it, from the one operation that does all
  // three (see clearState in src/kernel.js).
  function reset() {
    const previous = { head: lastHash, length: events.length, seq };
    events = [];
    lastHash = GENESIS;
    seq = 0;
    locked = null;
    loadFailure = null;
    sinceCheckpoint = 0;
    lastCheckpoint = null;
    reconciled = { ok: true, kept: 0 };
    return previous;
  }

  return {
    reset,
    append, list, head, verifyChain, verify, allEvents, spill, checkpoint, close, reconcile: () => reconciled,
    checkpointStatus: () => ({ every: checkpointEvery, since: sinceCheckpoint, last: lastCheckpoint, failures: checkpointFailures.slice() }),
    get lastCheckpoint() { return lastCheckpoint; },
    get checkpointEvery() { return checkpointEvery; },
    get reconciled() { return reconciled; },
    get pendingFile() { return journal && typeof journal.pendingFile === 'function' ? journal.pendingFile() : null; },
    get checkpointFile() { return journal && typeof journal.checkpointFile === 'function' ? journal.checkpointFile() : null; },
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
