'use strict';
// A clock that cannot be walked backwards.
//
// A grant with an expiry is worth nothing if the device clock is the only witness: set the clock
// back a day and the grant is young again. This keeps the highest time it has ever seen, on disk,
// and refuses when the clock is now behind that by more than a small tolerance. The tolerance is
// for ordinary drift and for a machine that reboots with a slightly wrong time, not for a person
// moving the clock.
//
// What it does not do: it cannot stop someone who deletes the file, or who edits it. That is the
// same limit as the grants file and the ledger, and it is stated next to them. What it does stop is
// the cheap version of the attack, which is the one that matters for a demo and for an honest
// product: changing the clock to extend a grant now fails closed and says why.
const storage = require('./storage');

const DEFAULT_TOLERANCE_MS = 5 * 60 * 1000;

function createClockGuard(opts) {
  const options = opts || {};
  const file = options.file;
  const now = options.now || (() => new Date());
  const toleranceMs = Number.isFinite(options.toleranceMs) ? options.toleranceMs : DEFAULT_TOLERANCE_MS;
  if (!file) throw new Error('createClockGuard: a file is required');

  function read() {
    if (!storage.exists(file)) return { highestSeen: null };
    try {
      const parsed = JSON.parse(storage.readText(file));
      return { highestSeen: parsed && parsed.highestSeen ? String(parsed.highestSeen) : null };
    } catch (err) {
      // A file that does not parse is not "no file": it is a file somebody touched, so fail closed.
      throw new Error('CLOCK_STATE_CORRUPT: ' + file + ' is not JSON');
    }
  }

  function check() {
    const current = new Date(now());
    const currentMs = current.getTime();
    if (!Number.isFinite(currentMs)) return { ok: false, reason: 'CLOCK_INVALID', now: null, highestSeen: null };
    const state = read();
    const highestMs = state.highestSeen ? new Date(state.highestSeen).getTime() : null;

    if (highestMs !== null && Number.isFinite(highestMs) && currentMs + toleranceMs < highestMs) {
      return {
        ok: false,
        reason: 'CLOCK_WENT_BACKWARDS',
        now: current.toISOString(),
        highestSeen: state.highestSeen,
        behindByMs: highestMs - currentMs
      };
    }

    const next = highestMs !== null && highestMs > currentMs ? new Date(highestMs) : current;
    if (state.highestSeen !== next.toISOString()) {
      storage.writeTextAtomic(file, JSON.stringify({ highestSeen: next.toISOString(), updatedAt: current.toISOString() }, null, 2) + '\n');
    }
    return { ok: true, now: current.toISOString(), highestSeen: next.toISOString() };
  }

  return { check, file, read, toleranceMs };
}

module.exports = { createClockGuard, DEFAULT_TOLERANCE_MS };
