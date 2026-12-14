'use strict';
// The two acceptance criteria the brief states that the existing suite only partly asserts.
//
// T2: "modifying or deleting any past event makes verify() fail and report the first broken
// index". Editing was asserted with its sequence number; deleting was asserted only as
// ok === false, so the "first broken index" half of a deletion was exercised and not asserted.
//
// T4: "any failure denies and writes an incident event". The gateway has one refuse() helper that
// does both, and the suite spot-checks one code (ACTION_NOT_ALLOWED). A spot check cannot catch a
// path that returns a denial without going through refuse(), so this walks every code.
const a = require('./assert');
const { createHarness, issueCapsule, countIncidents } = require('./harness');

module.exports = [
  {
    name: 'LEDGER - a deletion reports the first broken index, and of two edits the earliest is the one reported',
    fn: async () => {
      const h = createHarness();
      const run = await h.horus.runTask({ authority: h.authority, agentId: 'agent-1', text: 'ابحث عن سوق الوكلاء', query: 'سوق الوكلاء' });
      a.equal(run.status, 'COMPLETED');
      const events = h.horus.ledger.list();
      a.ok(events.length >= 6, 'there is a chain long enough to break');

      // deleting the second event leaves a sequence gap at the position it used to hold
      const removed = JSON.parse(JSON.stringify(events));
      removed.splice(1, 1);
      const afterDelete = h.horus.ledger.verifyChain(removed);
      a.equal(afterDelete.ok, false, 'a deleted event fails the chain');
      a.equal(afterDelete.brokenAt, 1, 'the first broken index is the position that moved up, got ' + afterDelete.brokenAt);
      a.equal(afterDelete.seq, events[2].seq, 'and the sequence number reported is the event now sitting there');
      a.equal(afterDelete.reason, 'sequence_gap', 'a deletion reads as a gap, not as a bad hash');

      // two edits: the earlier one is the one reported, whatever order they are made in
      const twoEdits = JSON.parse(JSON.stringify(events));
      twoEdits[4].data = Object.assign({}, twoEdits[4].data, { forged: true });
      twoEdits[2].data = Object.assign({}, twoEdits[2].data, { forged: true });
      const first = h.horus.ledger.verifyChain(twoEdits);
      a.equal(first.ok, false);
      a.equal(first.brokenAt, 2, 'the earliest edit is reported, not the later one');
      a.equal(first.seq, events[2].seq);

      // and the live chain is still fine: the checks above ran on copies
      a.ok(h.horus.ledger.verify().ok, 'the real chain was never touched');
    }
  },
  {
    name: 'GATEWAY - every failure code denies the call and writes a security incident naming that code',
    fn: async () => {
      const cases = [];

      // signature
      {
        const h = createHarness();
        const capsule = issueCapsule(h, [{ action: 'web.search', params: { query: 'q' } }]);
        const broken = Object.assign({}, capsule, { signature: Buffer.alloc(64, 7).toString('base64') });
        cases.push({ name: 'SIGNATURE_INVALID', h, run: () => h.horus.gateway.execute({ capsule: broken, action: 'web.search', params: { query: 'q' }, idempotencyKey: 'k' }) });
      }
      // expiry
      {
        const h = createHarness();
        const capsule = issueCapsule(h, [{ action: 'web.search', params: { query: 'q' } }]);
        h.clock.advance(6 * 60 * 1000);
        cases.push({ name: 'CAPSULE_EXPIRED', h, run: () => h.horus.gateway.execute({ capsule, action: 'web.search', params: { query: 'q' }, idempotencyKey: 'k' }) });
      }
      // revocation, checked live at the call and not at issue time
      {
        const h = createHarness();
        const capsule = issueCapsule(h, [{ action: 'web.search', params: { query: 'q' } }]);
        h.horus.kernel.revoke(capsule.id, { authority: h.authority, taskId: 'task-1' });
        cases.push({ name: 'CAPSULE_REVOKED', h, run: () => h.horus.gateway.execute({ capsule, action: 'web.search', params: { query: 'q' }, idempotencyKey: 'k' }) });
      }
      // binding
      {
        const h = createHarness();
        const capsule = issueCapsule(h, [{ action: 'web.search', params: { query: 'q' } }]);
        cases.push({ name: 'BINDING_MISMATCH', h, run: () => h.horus.gateway.execute({ capsule, taskId: 'another-task', action: 'web.search', params: { query: 'q' }, idempotencyKey: 'k' }) });
      }
      // maxUses
      {
        const h = createHarness();
        const capsule = issueCapsule(h, [{ action: 'web.search', params: { query: 'q' } }], { options: { maxUses: 1 } });
        await h.horus.gateway.execute({ capsule, action: 'web.search', params: { query: 'q' }, idempotencyKey: 'k1' });
        cases.push({ name: 'MAX_USES_EXHAUSTED', h, run: () => h.horus.gateway.execute({ capsule, action: 'web.search', params: { query: 'q' }, idempotencyKey: 'k2' }) });
      }
      // action outside allowedActions
      {
        const h = createHarness();
        const capsule = issueCapsule(h, [{ action: 'web.search', params: { query: 'q' } }]);
        cases.push({ name: 'ACTION_NOT_ALLOWED', h, run: () => h.horus.gateway.execute({ capsule, action: 'secrets.read', params: { name: 'x' }, idempotencyKey: 'k' }) });
      }
      // scope
      {
        const h = createHarness();
        const capsule = issueCapsule(h, [{ action: 'files.write', params: { path: 'runs/a/x.txt', content: 'x' } }]);
        cases.push({ name: 'SCOPE_VIOLATION', h, run: () => h.horus.gateway.execute({ capsule, action: 'files.write', params: { path: 'runs/b/x.txt', content: 'x' }, idempotencyKey: 'k' }) });
      }

      for (const one of cases) {
        const outcome = await one.run();
        a.equal(outcome.ok, false, one.name + ' must deny');
        a.equal(outcome.code, one.name, 'expected ' + one.name + ', got ' + outcome.code);
        a.equal(countIncidents(one.h, one.name), 1, one.name + ' must write exactly one incident naming the code');
        const incident = one.h.horus.ledger.list().find((e) => e.type === 'security.incident' && e.data.incidentType === one.name);
        a.ok(incident, one.name + ' incident is in the ledger');
        a.equal(outcome.incidentSeq, incident.seq, 'the denial points at the incident it wrote');
        a.ok(incident.data.action, 'the incident says which action was refused');
      }
    }
  }
];
