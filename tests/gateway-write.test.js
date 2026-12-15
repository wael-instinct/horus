'use strict';
// What the gateway does when the ledger itself cannot be written.
//
// Two different situations, and the difference matters:
//   the intent to run cannot be recorded  -> nothing runs (LEDGER_UNAVAILABLE)
//   the result cannot be recorded         -> the effect happened, and the caller is told
//                                            (EFFECT_UNRECORDED), with the event spilled beside
//                                            the ledger for the next open to append.
const a = require('./assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { createHarness, issueCapsule } = require('./harness');
const { createLedger } = require('../src/ledger');
const { createJournal } = require('../agent/persistence');

function tempWorkspace() {
  const dir = path.join(os.tmpdir(), 'horus-write-' + crypto.randomBytes(4).toString('hex'));
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

function journalFor(workspace) {
  return createJournal({ file: path.join(workspace, 'ledger.jsonl'), lock: path.join(workspace, 'ledger.lock') });
}

// Fail exactly one event type, the way a full disk would: the write throws, everything else works.
function failOn(ledger, type) {
  const real = ledger.append;
  ledger.append = (input) => {
    if (input && input.type === type) {
      const err = new Error('ENOSPC: no space left on device, write');
      err.code = 'ENOSPC';
      throw err;
    }
    return real(input);
  };
  return () => { ledger.append = real; };
}

module.exports = [
  {
    // Gap c: on a refusal path the incident write could throw out of execute(). Now the refusal
    // stands, is typed, and says the record of it failed.
    name: 'GATEWAY - a refusal whose incident cannot be written still refuses, with LEDGER_UNAVAILABLE',
    fn: async () => {
      const h = createHarness();
      const capsule = issueCapsule(h, [{ action: 'web.search', params: { query: 'q' } }]);
      const restore = failOn(h.horus.ledger, 'security.incident');
      let threw = null;
      let outcome = null;
      try {
        outcome = await h.horus.gateway.execute({ capsule, action: 'secrets.read', params: { name: 'x' }, idempotencyKey: 'k' });
      } catch (err) {
        threw = err;
      }
      restore();

      a.equal(threw, null, 'the gateway does not throw when the ledger is down');
      a.ok(outcome, 'it returns an outcome');
      a.equal(outcome.ok, false, 'the call is still refused');
      a.equal(outcome.code, 'LEDGER_UNAVAILABLE', 'and the code says why the record is missing');
      a.equal(outcome.refusedCode, 'ACTION_NOT_ALLOWED', 'the underlying refusal is not lost');
      a.equal(outcome.incidentSeq, null, 'there is no incident sequence, because there is no incident');
      a.equal(h.calls.search, 0, 'nothing ran');
    }
  },
  {
    // Gap c, the other half: when the intent cannot be recorded, the tool must not run at all.
    name: 'GATEWAY - when the intent to run cannot be recorded, the tool does not run',
    fn: async () => {
      const h = createHarness();
      const capsule = issueCapsule(h, [{ action: 'web.search', params: { query: 'q' } }]);
      const restore = failOn(h.horus.ledger, 'tool.started');
      const outcome = await h.horus.gateway.execute({ capsule, action: 'web.search', params: { query: 'q' }, idempotencyKey: 'k' });
      restore();

      a.equal(outcome.ok, false, 'the call fails');
      a.equal(outcome.code, 'LEDGER_UNAVAILABLE');
      a.equal(outcome.recorded, false);
      a.ok(/ENOSPC/.test(outcome.ledgerError), 'the ledger error is carried: ' + outcome.ledgerError);
      a.equal(h.calls.search, 0, 'the tool never ran');
      a.equal(h.horus.ledger.list().filter((e) => e.type === 'tool.started').length, 0, 'and there is no intent line either');
    }
  },
  {
    // Gap d: the tool runs, the record of it does not. The old behaviour threw out of execute() with
    // the effect already made. Now the effect is reported as unrecorded, and the event is spilled.
    name: 'GATEWAY - when the result cannot be recorded the effect is reported as EFFECT_UNRECORDED and spilled',
    fn: async () => {
      const ws = tempWorkspace();
      const journal = journalFor(ws);
      const h = createHarness({ horus: { journal } });
      const capsule = issueCapsule(h, [{ action: 'web.search', params: { query: 'q' } }]);
      const restore = failOn(h.horus.ledger, 'tool.executed');
      const outcome = await h.horus.gateway.execute({ capsule, action: 'web.search', params: { query: 'q' }, idempotencyKey: 'k' });
      restore();

      a.equal(outcome.ok, false, 'an effect nobody can record is not a success to act on');
      a.equal(outcome.code, 'EFFECT_UNRECORDED', 'but it is not a clean success either');
      a.equal(outcome.recorded, false);
      a.equal(outcome.executedCode, 'OK', 'the execution itself passed verification');
      a.equal(h.calls.search, 1, 'the tool ran exactly once');
      a.ok(outcome.result && outcome.result.data, 'the result is returned to the caller');
      a.ok(/ENOSPC/.test(outcome.ledgerError), 'the ledger error is carried: ' + outcome.ledgerError);

      const pending = h.horus.ledger.pendingFile;
      a.ok(pending && fs.existsSync(pending), 'the spill file exists: ' + pending);
      const spilled = fs.readFileSync(pending, 'utf8').split('\n').filter((line) => line.trim());
      a.equal(spilled.length, 1, 'exactly one event was spilled');
      const event = JSON.parse(spilled[0]);
      a.equal(event.type, 'tool.executed', 'and it is the one that could not be written');
      a.equal(event.data.action, 'web.search');
      a.equal(event.data.capsuleId, capsule.id);

      // The next open puts it in the chain, in order, and clears the spill file.
      const reopened = createLedger({ journal });
      a.equal(reopened.reconciled.ok, true, 'the reopen reconciled the spill');
      a.equal(reopened.reconciled.appended, 1, 'one event was appended');
      a.equal(reopened.list()[reopened.length - 1].type, 'tool.executed', 'the chain ends with the spilled event');
      a.ok(!fs.existsSync(pending) || fs.readFileSync(pending, 'utf8').trim() === '', 'the spill file is empty afterwards');
      a.ok(reopened.verify().ok, 'and the whole chain verifies');
    }
  },
  {
    // A spill that cannot be reconciled must not silently vanish either: a broken chain keeps the
    // spill file where it is rather than appending onto something it cannot vouch for.
    name: 'LEDGER - a broken chain does not reconcile the spill file',
    fn: async () => {
      const ws = tempWorkspace();
      const journal = journalFor(ws);
      const first = createLedger({ journal });
      first.append({ type: 'one', data: {} });
      first.append({ type: 'two', data: {} });
      first.spill({ type: 'tool.executed', taskId: 'task-1', data: { action: 'web.search' } });

      const file = path.join(ws, 'ledger.jsonl');
      const lines = fs.readFileSync(file, 'utf8').split('\n').filter((line) => line.trim());
      const forged = JSON.parse(lines[0]);
      forged.data = { forged: true };
      lines[0] = JSON.stringify(forged);
      fs.writeFileSync(file, lines.join('\n') + '\n');

      const reopened = createLedger({ journal });
      a.equal(reopened.reconciled.ok, false, 'the reopen refuses to reconcile onto a broken chain');
      a.equal(reopened.reconciled.appended, 0);
      a.equal(reopened.length, 2, 'nothing was appended');
      a.ok(fs.readFileSync(journal.pendingFile(), 'utf8').trim().length > 0, 'the spilled event is still there');
    }
  }
];
