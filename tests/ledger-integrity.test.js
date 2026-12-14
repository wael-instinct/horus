'use strict';
// What the ledger does at the moment of the append, and what it does when the write itself fails.
//
// The gap this closes: a chain is verified when it is read, but the append used to trust whatever
// was on disk. Someone editing the newest event while the process was running got a chain that kept
// growing on top of a line that no longer hashed to what it said.
const a = require('./assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { createLedger, verifyChain } = require('../src/ledger');
const { createJournal } = require('../agent/persistence');

function tempWorkspace() {
  const dir = path.join(os.tmpdir(), 'horus-integrity-' + crypto.randomBytes(4).toString('hex'));
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

function openLedger(workspace, options) {
  const file = path.join(workspace, 'ledger.jsonl');
  const lock = path.join(workspace, 'ledger.lock');
  const journal = createJournal({ file, lock });
  const ledger = createLedger(Object.assign({ journal }, options || {}));
  return { ledger, journal, file, lock };
}

function readLines(file) {
  return fs.readFileSync(file, 'utf8').split('\n').filter((line) => line.trim() !== '');
}

function writeLines(file, lines) {
  fs.writeFileSync(file, lines.join('\n') + '\n');
}

function forge(line, patch) {
  const event = JSON.parse(line);
  event.data = Object.assign({}, event.data, patch);
  return JSON.stringify(event);
}

module.exports = [
  {
    // Gap e in the T5 report: "tampering with the journal file during a run is not caught at append
    // time". It is now caught, and the ledger stops rather than growing a chain it cannot vouch for.
    name: 'LEDGER - an edit to the newest event stops the next append, and the ledger stays locked',
    fn: async () => {
      const ws = tempWorkspace();
      const { ledger, file } = openLedger(ws);
      ledger.append({ type: 'one', data: { a: 1 } });
      ledger.append({ type: 'two', data: { b: 2 } });
      ledger.append({ type: 'three', data: { c: 3 } });
      a.equal(ledger.length, 3);

      const lines = readLines(file);
      lines[2] = forge(lines[2], { c: 'forged' });
      writeLines(file, lines);

      const refused = a.throws(() => ledger.append({ type: 'four', data: { d: 4 } }), 'TAIL_MISMATCH');
      a.equal(refused.code, 'TAIL_MISMATCH', 'the refusal is a typed error, not a string');
      a.equal(refused.detail.split(' - ')[0], 'tail_hash_mismatch', 'and it says the last line does not hash to itself');
      a.equal(ledger.locked.code, 'TAIL_MISMATCH', 'the ledger records that it is locked');
      a.equal(ledger.locked.reason, 'tail_hash_mismatch');
      a.equal(readLines(file).length, 3, 'nothing was appended to the damaged chain');

      const second = a.throws(() => ledger.append({ type: 'five', data: { e: 5 } }), 'LEDGER_LOCKED');
      a.equal(second.code, 'LEDGER_LOCKED', 'a locked ledger refuses every further append');
      a.equal(readLines(file).length, 3, 'still nothing was appended');
    }
  },
  {
    name: 'LEDGER - a deleted last line is caught at the next append, before anything grows on top of it',
    fn: async () => {
      const ws = tempWorkspace();
      const { ledger, file } = openLedger(ws);
      ledger.append({ type: 'one', data: {} });
      ledger.append({ type: 'two', data: {} });
      ledger.append({ type: 'three', data: {} });

      const lines = readLines(file);
      writeLines(file, lines.slice(0, 2));

      const refused = a.throws(() => ledger.append({ type: 'four', data: {} }), 'TAIL_MISMATCH');
      a.equal(refused.detail.split(' - ')[0], 'tail_truncated', 'the file ends behind this ledger, and it says so');
      a.equal(readLines(file).length, 2, 'nothing was appended');
    }
  },
  {
    // The two modes are different on purpose: 'tail' is O(1) and cannot see a middle edit, 'full'
    // re-runs the whole verify and can. This test states both halves so neither is a surprise.
    name: 'LEDGER - verifyOnAppend full catches a middle edit that the tail check cannot see',
    fn: async () => {
      const wsTail = tempWorkspace();
      const tail = openLedger(wsTail);
      tail.ledger.append({ type: 'one', data: {} });
      tail.ledger.append({ type: 'two', data: {} });
      tail.ledger.append({ type: 'three', data: {} });
      const tailLines = readLines(tail.file);
      tailLines[1] = forge(tailLines[1], { forged: true });
      writeLines(tail.file, tailLines);

      a.equal(tail.ledger.verifyOnAppend, 'tail', 'tail is the default');
      const appended = tail.ledger.append({ type: 'four', data: {} });
      a.equal(appended.seq, 4, 'the tail check cannot see a middle edit, so the append is accepted');
      const after = tail.ledger.verify();
      a.equal(after.ok, false, 'and the chain is broken where the edit was made');
      a.equal(after.brokenAt, 1);
      a.equal(after.reason, 'hash_mismatch');

      const wsFull = tempWorkspace();
      const full = openLedger(wsFull, { verifyOnAppend: 'full' });
      full.ledger.append({ type: 'one', data: {} });
      full.ledger.append({ type: 'two', data: {} });
      full.ledger.append({ type: 'three', data: {} });
      const fullLines = readLines(full.file);
      fullLines[1] = forge(fullLines[1], { forged: true });
      writeLines(full.file, fullLines);

      a.equal(full.ledger.verifyOnAppend, 'full');
      const refused = a.throws(() => full.ledger.append({ type: 'four', data: {} }), 'TAIL_MISMATCH');
      a.equal(refused.detail.split(' - ')[0], 'hash_mismatch', 'full mode reports the edit as a hash mismatch');
      a.equal(readLines(full.file).length, 3, 'nothing was appended on top of the edited chain');
    }
  },
  {
    // The tail read is a 4KB window, so a long event comes back cut in half. It must fall back to a
    // full read rather than report the healthy chain as truncated: a plan with a long body is a
    // normal event, not corruption.
    name: 'LEDGER - an event longer than the tail window does not look like corruption',
    fn: async () => {
      const ws = tempWorkspace();
      const { ledger, file } = openLedger(ws);
      const big = 'x'.repeat(6000);
      const first = ledger.append({ type: 'first', data: {} });
      const one = ledger.append({ type: 'big', data: { body: big } });
      a.equal(one.seq, 2);
      a.equal(first.seq, 1);
      a.ok(fs.statSync(file).size > 6000, 'the line really is longer than the 4KB tail window');

      const two = ledger.append({ type: 'small', data: { ok: true } });
      a.equal(two.seq, 3, 'the next append is accepted');
      a.equal(two.prev_hash, one.hash, 'and it continues from the long event');
      a.equal(ledger.locked, null, 'nothing is locked');
      a.ok(ledger.verify().ok, 'the chain verifies');
    }
  },
  {
    // The check must not fire on a healthy chain, including across a reopen and a second writer.
    name: 'LEDGER - the append check stays quiet on a healthy chain, including after a reopen',
    fn: async () => {
      const ws = tempWorkspace();
      const first = openLedger(ws);
      first.ledger.append({ type: 'one', data: {} });
      first.ledger.append({ type: 'two', data: {} });

      const second = openLedger(ws);
      a.equal(second.ledger.length, 2, 'the reopen reads the two events back');
      const three = second.ledger.append({ type: 'three', data: {} });
      a.equal(three.seq, 3);
      a.equal(three.prev_hash, second.ledger.list()[1].hash);
      a.equal(second.ledger.locked, null, 'nothing is locked');
      a.ok(second.ledger.verify().ok, 'the chain verifies');
      a.equal(verifyChain(second.ledger.list()).ok, true);
    }
  }
];
