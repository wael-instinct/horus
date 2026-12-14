'use strict';
// The two acceptance criteria the brief states that the existing suite only partly asserts.
//
// T2: "modifying or deleting any past event makes verify() fail and report the first broken
// index". Editing was asserted with its sequence number; deleting was asserted only as
// ok === false, so the "first broken index" half of a deletion was exercised and not asserted.
//
// T4: "any failure denies and writes an incident event". The gateway has one refuse() helper that
// does both, and the suite spot-checks one code (ACTION_NOT_ALLOWED). A spot check cannot catch a
// path that returns a denial without going through refuse(), so this walks every code the gateway
// can actually be made to reach: signature, binding, expiry, uses, revocation, agent state, action,
// scope, and parameters. NONCE_REUSED and UNKNOWN_TOOL are not walked, because reaching either one
// needs a capsule the kernel would never sign (a duplicate nonce, or an action outside the
// registry); they stay defensive branches. Removing the incident write for a code that is not in
// the walk leaves this test green, which is why the list is spelled out here.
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
    // T3: "policy returns ALLOW, DENY or NEEDS_APPROVAL with a reason". The decisions and the codes
    // were asserted all over the suite; the reason itself was produced and never asserted, so a
    // policy that answered with an empty reason would have passed every test.
    name: 'POLICY - each of the three decisions carries a code and a non-empty reason, and the reason reaches the ledger',
    fn: async () => {
      const h = createHarness();
      const { createPolicyEngine } = require('../src/policy');
      const policy = createPolicyEngine({ registry: h.registry });

      const allow = policy.evaluate({ action: 'web.search', params: { query: 'q' }, riskLevel: 'R0' });
      a.equal(allow.decision, 'ALLOW');
      a.equal(allow.code, 'POLICY_ALLOW');
      a.ok(typeof allow.reason === 'string' && allow.reason.length > 10, 'ALLOW carries a reason: ' + allow.reason);

      const needs = policy.evaluate({ action: 'email.send', params: { to: 'a@b.c', subject: 's', body: 'b' }, riskLevel: 'R3' });
      a.equal(needs.decision, 'NEEDS_APPROVAL');
      a.equal(needs.code, 'R3_GATE');
      a.ok(needs.reason.length > 10, 'NEEDS_APPROVAL carries a reason: ' + needs.reason);
      a.equal(needs.approvalKind, 'EXPLICIT');

      const denied = policy.evaluate({ action: 'not.a.tool', params: {}, riskLevel: 'R0' });
      a.equal(denied.decision, 'DENY');
      a.equal(denied.code, 'UNKNOWN_ACTION');
      a.ok(denied.reason.length > 10, 'DENY carries a reason: ' + denied.reason);

      const r4 = policy.evaluate({ action: 'payments.transfer', params: { amount: 1, to: 'x' }, riskLevel: 'R4' });
      a.equal(r4.decision, 'DENY', 'R4 is disabled in v1 and always denies');
      a.ok(r4.reason.length > 10, 'the R4 denial carries a reason: ' + r4.reason);

      // and the reason the policy gave is the one the kernel records
      await h.horus.runTask({ authority: h.authority, agentId: 'agent-1', text: 'ابحث عن سوق الوكلاء', query: 'سوق الوكلاء' });
      const assessed = h.horus.ledger.list().filter((e) => e.type === 'kernel.assessed').pop();
      const row = assessed.data.steps[0];
      a.ok(row.reason && row.reason.length > 10, 'the ledger keeps the reason, not only the code');
      a.equal(row.code, 'POLICY_ALLOW');
    }
  },
  {
    name: 'GATEWAY - every reachable failure code denies the call and writes a security incident naming that code',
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

      // agent state: a quarantined agent is refused even while its capsule is valid
      {
        const h = createHarness();
        const capsule = issueCapsule(h, [{ action: 'web.search', params: { query: 'q' } }]);
        h.horus.kernel.setAgentState('agent-1', 'QUARANTINED', { by: 'test' });
        cases.push({ name: 'AGENT_QUARANTINED', h, run: () => h.horus.gateway.execute({ capsule, action: 'web.search', params: { query: 'q' }, idempotencyKey: 'k' }) });
      }
      // parameters that do not match the tool's own shape (scope passes, the registry does not)
      {
        const h = createHarness();
        const capsule = issueCapsule(h, [{ action: 'web.search', params: { query: 'q' } }]);
        cases.push({ name: 'PARAM_INVALID', h, run: () => h.horus.gateway.execute({ capsule, action: 'web.search', params: {}, idempotencyKey: 'k' }) });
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
