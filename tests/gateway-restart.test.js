'use strict';
// What a restart must not hand back.
//
// Uses, consumed nonces and idempotency keys used to be three Maps that a fresh gateway emptied, so
// after a restart a capsule could be used maxUses times again and a replayed key could run twice.
// They are rebuilt from the chain now, and these tests build a second gateway on the same ledger to
// prove it, rather than trusting the object that already holds the counters.
const a = require('./assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { createHarness, issueCapsule } = require('./harness');
const { createExecutionGateway } = require('../src/gateway');
const { createJournal } = require('../agent/persistence');

// The temp workspace is created and remembered by tests/tmp.js, which removes it on exit.
const tempWorkspace = require('./tmp').tempWorkspace;

function journalFor(workspace) {
  return createJournal({ file: path.join(workspace, 'ledger.jsonl'), lock: path.join(workspace, 'ledger.lock') });
}

// A second gateway on the same chain and the same kernel: exactly what the next process builds.
function rebuiltGateway(h) {
  const gateway = createExecutionGateway({
    registry: h.registry,
    kernel: h.horus.kernel,
    ledger: h.horus.ledger,
    verification: h.horus.verification,
    now: h.clock
  });
  // The registry hands the ticket minter to a rebuilt gateway, exactly as it does at startup.
  h.registry.bindGateway(gateway);
  return gateway;
}

module.exports = [
  {
    name: 'GATEWAY - a capsule cannot be used again after the gateway is rebuilt from the ledger',
    fn: async () => {
      const ws = tempWorkspace();
      const h = createHarness({ horus: { journal: journalFor(ws) } });
      const capsule = issueCapsule(h, [{ action: 'web.search', params: { query: 'q' } }], { options: { maxUses: 1 } });

      const first = await h.horus.gateway.execute({ capsule, action: 'web.search', params: { query: 'q' }, idempotencyKey: 'k1' });
      a.equal(first.ok, true, 'the first use runs');
      a.equal(h.calls.search, 1);

      const rebuilt = rebuiltGateway(h);
      await rebuilt.ready;
      a.ok(rebuilt.recoveredFromLedger.capsules >= 1, 'the rebuild read the issued capsule back: ' + JSON.stringify(rebuilt.recoveredFromLedger));
      a.equal(rebuilt.usesFor(capsule.id), 1, 'and it knows the capsule has been used once');
      a.equal(rebuilt.noncesKnown(), 1, 'and the nonce of the issued capsule is remembered');

      const second = await rebuilt.execute({ capsule, action: 'web.search', params: { query: 'q' }, idempotencyKey: 'k2' });
      a.equal(second.ok, false, 'the second use is refused');
      a.equal(second.code, 'MAX_USES_EXHAUSTED', 'because the budget is already spent, not because the process forgot');
      a.equal(h.calls.search, 1, 'the tool did not run a second time');
    }
  },
  {
    name: 'GATEWAY - a repeated idempotency key does not execute again after a rebuild',
    fn: async () => {
      const ws = tempWorkspace();
      const h = createHarness({ horus: { journal: journalFor(ws) } });
      const capsule = issueCapsule(h, [{ action: 'web.search', params: { query: 'q' } }], { options: { maxUses: 5 } });

      const first = await h.horus.gateway.execute({ capsule, action: 'web.search', params: { query: 'q' }, idempotencyKey: 'same-key' });
      a.equal(first.ok, true);
      a.equal(h.calls.search, 1);

      const rebuilt = rebuiltGateway(h);
      await rebuilt.ready;
      a.ok(rebuilt.recoveredFromLedger.executed >= 1, 'the rebuild read the executed event back');

      const replay = await rebuilt.execute({ capsule, action: 'web.search', params: { query: 'q' }, idempotencyKey: 'same-key' });
      a.equal(replay.replayed, true, 'the call is recognised as a replay');
      a.equal(replay.code, 'ALREADY_EXECUTED', 'and it says the effect is in the ledger, not in memory');
      a.equal(replay.recovered, true);
      a.equal(h.calls.search, 1, 'the tool did not run again');

      const replays = (await h.horus.ledger.list()).filter((e) => e.type === 'gateway.idempotent_replay');
      a.equal(replays.length, 1, 'the replay is recorded');
      a.equal(replays[0].data.key, 'same-key');
    }
  },
  {
    // The rebuild reads three things; this pins the one that a healthy ledger must not invent. A
    // fresh chain has nothing to recover, and an empty recovery must not block anything.
    name: 'GATEWAY - a fresh chain recovers nothing and blocks nothing',
    fn: async () => {
      const h = createHarness();
      await h.horus.gateway.ready;
      a.equal(h.horus.gateway.recoveredFromLedger.capsules, 0);
      a.equal(h.horus.gateway.recoveredFromLedger.executed, 0);
      a.equal(h.horus.gateway.idempotencyKeys().length, 0);

      const capsule = issueCapsule(h, [{ action: 'web.search', params: { query: 'q' } }], { options: { maxUses: 1 } });
      const outcome = await h.horus.gateway.execute({ capsule, action: 'web.search', params: { query: 'q' }, idempotencyKey: 'fresh' });
      a.equal(outcome.ok, true, 'the first use of a fresh capsule still runs');
      a.equal(h.calls.search, 1);
    }
  }
];
