'use strict';
// The chain checkpoints itself.
//
// A checkpoint is the only thing that can see a deleted tail or a rebuilt prefix: the links alone
// cannot, because a shorter chain is still a chain. That makes the interval a safety property, not
// a convenience. It has to fire on its own, it has to say so when it cannot write, and a failed
// write must not quietly push the next attempt a whole interval away.
const a = require('./assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { createLedger } = require('../src/ledger');
const { createJournal } = require('../agent/persistence');

function tempDir() {
  const dir = path.join(os.tmpdir(), 'horus-checkpoint-' + crypto.randomBytes(4).toString('hex'));
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

function rig(dir, options, journalOptions) {
  const journal = createJournal({ file: path.join(dir, 'ledger.jsonl'), lock: path.join(dir, 'ledger.lock') });
  const ledger = createLedger(Object.assign({ journal }, options || {}));
  return { journal, ledger, journalOptions: journalOptions || {} };
}

function checkpointOf(journal) {
  const file = journal.checkpointFile();
  if (!fs.existsSync(file)) return null;
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

// A journal whose checkpoint write fails a given number of times and then works. The chain itself
// is untouched: only the checkpoint write is made to fail.
function failingJournal(journal, times) {
  let left = times;
  let calls = 0;
  const wrapper = Object.assign({}, journal);
  wrapper.writeCheckpoint = (value) => {
    calls += 1;
    if (left > 0) {
      left -= 1;
      throw new Error('CHECKPOINT_WRITE_FAILED: the disk said no');
    }
    return journal.writeCheckpoint(value);
  };
  return { wrapper, attempts: () => calls };
}

function appendN(ledger, n) {
  for (let i = 0; i < n; i += 1) ledger.append({ type: 'probe', data: { i } });
}

module.exports = [
  {
    name: 'CHECKPOINT - one is written after exactly N appends, not before and not after',
    fn: async () => {
      const dir = tempDir();
      const { journal, ledger } = rig(dir, { checkpointEvery: 3 });
      appendN(ledger, 2);
      a.equal(checkpointOf(journal), null, 'two appends out of three: nothing written yet');
      ledger.append({ type: 'probe', data: { i: 2 } });
      const written = checkpointOf(journal);
      a.ok(written, 'the third append wrote a checkpoint');
      a.equal(written.length, 3, 'and it records the chain as it was after that append: ' + JSON.stringify(written));
      a.equal(written.head, ledger.head(), 'with the head the chain has now');
      a.equal(ledger.checkpointStatus().since, 0, 'the counter starts again');
      ledger.append({ type: 'probe', data: { i: 3 } });
      a.equal(checkpointOf(journal).length, 3, 'the fourth append is not a new interval yet');
    }
  },
  {
    name: 'CHECKPOINT - a clean close writes one whatever the counter says',
    fn: async () => {
      const dir = tempDir();
      const { journal, ledger } = rig(dir, { checkpointEvery: 50 });
      appendN(ledger, 2);
      a.equal(checkpointOf(journal), null, 'nothing yet: two appends is far from fifty');
      const closed = ledger.close();
      a.equal(closed.ok, true, 'the close checkpointed: ' + JSON.stringify(closed));
      a.equal(closed.length, 2, 'at the length the chain has');
      a.equal(checkpointOf(journal).length, 2, 'and the file says the same');
    }
  },
  {
    name: 'CHECKPOINT - 0 turns it off, for the appends and for the close',
    fn: async () => {
      const dir = tempDir();
      const { journal, ledger } = rig(dir, { checkpointEvery: 0 });
      a.equal(ledger.checkpointEvery, 0, 'the setting is kept as given');
      appendN(ledger, 10);
      a.equal(checkpointOf(journal), null, 'ten appends and no checkpoint, because it is off');
      const closed = ledger.close();
      a.equal(closed.ok, false, 'the close reports that it did not write one');
      a.equal(closed.off, true, 'and says why: it is turned off, not broken');
      a.equal(ledger.checkpointStatus().failures.length, 0, 'a setting is not a failure');
      a.equal(checkpointOf(journal), null, 'still no checkpoint file');
    }
  },
  {
    name: 'CHECKPOINT - a failed checkpoint does not block the append, and the failure is reported',
    fn: async () => {
      const dir = tempDir();
      const base = createJournal({ file: path.join(dir, 'ledger.jsonl'), lock: path.join(dir, 'ledger.lock') });
      const flaky = failingJournal(base, 1);
      const ledger = createLedger({ journal: flaky.wrapper, checkpointEvery: 2 });
      ledger.append({ type: 'probe', data: { i: 0 } });
      const second = ledger.append({ type: 'probe', data: { i: 1 } });
      a.ok(second && second.hash, 'the append that triggered the failed checkpoint still happened: ' + JSON.stringify(second));
      a.equal(ledger.length, 2, 'and it is in the chain');
      a.equal(ledger.lastCheckpoint.ok, false, 'the failure is returned: ' + JSON.stringify(ledger.lastCheckpoint));
      a.ok(/CHECKPOINT_WRITE_FAILED/.test(ledger.lastCheckpoint.reason), 'with the reason it failed');
      const status = ledger.checkpointStatus();
      a.equal(status.failures.length, 1, 'and it is recorded, not swallowed: ' + JSON.stringify(status.failures));
      a.equal(checkpointOf(base), null, 'no checkpoint file was written');
      a.equal(ledger.verify().ok, true, 'the chain itself still verifies');
    }
  },
  {
    name: 'CHECKPOINT - a failed checkpoint does not reset the counter, so the next append retries',
    fn: async () => {
      const dir = tempDir();
      const base = createJournal({ file: path.join(dir, 'ledger.jsonl'), lock: path.join(dir, 'ledger.lock') });
      const flaky = failingJournal(base, 1);
      const ledger = createLedger({ journal: flaky.wrapper, checkpointEvery: 2 });
      ledger.append({ type: 'probe', data: { i: 0 } });
      ledger.append({ type: 'probe', data: { i: 1 } });
      a.equal(ledger.checkpointStatus().since, 2, 'the failed attempt left the counter where it was: ' + JSON.stringify(ledger.checkpointStatus()));
      // The next append is the retry: it is not two more appends away.
      ledger.append({ type: 'probe', data: { i: 2 } });
      a.equal(flaky.attempts(), 2, 'the second attempt happened on the very next append');
      const written = checkpointOf(base);
      a.ok(written, 'and it succeeded: a checkpoint exists now');
      a.equal(written.length, 3, 'at the length the chain has at that moment: ' + JSON.stringify(written));
      a.equal(ledger.checkpointStatus().since, 0, 'and only now does the counter reset');
      a.equal(ledger.checkpointStatus().failures.length, 1, 'the earlier failure is still on the record');
    }
  }
];
