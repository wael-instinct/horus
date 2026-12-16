'use strict';
// The three acceptance criteria the brief states that the existing suite only partly asserts.
//
// T2: "modifying or deleting any past event makes verify() fail and report the first broken
// index". Editing was asserted with its sequence number; deleting was asserted only as
// ok === false, so the "first broken index" half of a deletion was exercised and not asserted.
// The chain itself is asserted directly here too: every event carries the hash of the event before
// it, which the rest of the suite only ever reached through verifyChain.
//
// T3: "policy returns ALLOW, DENY or NEEDS_APPROVAL with a reason". The decisions and the codes
// were asserted all over the suite; the reason was produced and never compared, so a reason of any
// text longer than ten characters passed. This test pins the exact text of each decision.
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
const { signRevokeCapsule } = require('./human');

module.exports = [
  {
    name: 'LEDGER - a deletion reports the first broken index, and of two edits the earliest is the one reported',
    fn: async () => {
      const h = createHarness();
      const run = await h.horus.runTask({ authority: h.authority, agentId: 'agent-1', text: 'ابحث عن سوق الوكلاء', query: 'سوق الوكلاء' });
      a.equal(run.status, 'COMPLETED');
      const events = (await h.horus.ledger.list());
      a.ok(events.length >= 6, 'there is a chain long enough to break');

      // the chain is the links themselves, not only the fact that verifyChain says ok
      a.equal(events[0].prev_hash, 'GENESIS', 'the first event continues from GENESIS');
      for (let i = 1; i < events.length; i += 1) {
        a.equal(events[i].prev_hash, events[i - 1].hash,
          'event ' + events[i].seq + ' carries the hash of event ' + events[i - 1].seq);
      }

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
      a.ok((await h.horus.ledger.verify()).ok, 'the real chain was never touched');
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
      a.equal(typeof allow.reason, 'string', 'ALLOW carries a reason as a string');
      a.equal(allow.reason, 'R0 read/search needs no approval', 'the ALLOW reason is the text the policy wrote');

      const needs = policy.evaluate({ action: 'email.send', params: { to: 'a@b.c', subject: 's', body: 'b' }, riskLevel: 'R3' });
      a.equal(needs.decision, 'NEEDS_APPROVAL');
      a.equal(needs.code, 'R3_GATE');
      a.equal(typeof needs.reason, 'string', 'NEEDS_APPROVAL carries a reason as a string');
      a.equal(needs.reason, 'R3 (publish, send as the user, settings) requires explicit user approval',
        'the NEEDS_APPROVAL reason is the text the policy wrote');
      a.equal(needs.approvalKind, 'EXPLICIT');

      const denied = policy.evaluate({ action: 'not.a.tool', params: {}, riskLevel: 'R0' });
      a.equal(denied.decision, 'DENY');
      a.equal(denied.code, 'UNKNOWN_ACTION');
      a.equal(typeof denied.reason, 'string', 'DENY carries a reason as a string');
      a.equal(denied.reason, 'action is not in the ToolRegistry: not.a.tool', 'the DENY reason names the action it refused');

      const r4 = policy.evaluate({ action: 'payments.transfer', params: { amount: 1, to: 'x' }, riskLevel: 'R4' });
      a.equal(r4.decision, 'DENY', 'R4 is disabled in v1 and always denies');
      a.equal(typeof r4.reason, 'string', 'the R4 denial carries a reason as a string');
      a.equal(r4.reason, 'R4 (money, keys, final deletion) is disabled in v1 - refused by decision, not by accident',
        'the R4 denial says it is a decision, not an accident');

      // and the reason the policy gave is the one the kernel records
      await h.horus.runTask({ authority: h.authority, agentId: 'agent-1', text: 'ابحث عن سوق الوكلاء', query: 'سوق الوكلاء' });
      const assessed = (await h.horus.ledger.list()).filter((e) => e.type === 'kernel.assessed').pop();
      const row = assessed.data.steps[0];
      a.equal(typeof row.reason, 'string', 'the ledger keeps the reason as a string, not only the code');
      a.equal(row.reason, 'R0 read/search needs no approval', 'the ledger keeps the exact reason the policy gave');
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
        cases.push({ name: 'SIGNATURE_INVALID', h, action: 'web.search', detail: 'signature does not verify against the Authority Kernel public key', run: () => h.horus.gateway.execute({ capsule: broken, action: 'web.search', params: { query: 'q' }, idempotencyKey: 'k' }) });
      }
      // expiry
      {
        const h = createHarness();
        const capsule = issueCapsule(h, [{ action: 'web.search', params: { query: 'q' } }]);
        h.clock.advance(6 * 60 * 1000);
        cases.push({ name: 'CAPSULE_EXPIRED', h, action: 'web.search', detail: 'capsule expired at 2026-12-12T19:05:00.000Z', run: () => h.horus.gateway.execute({ capsule, action: 'web.search', params: { query: 'q' }, idempotencyKey: 'k' }) });
      }
      // revocation, checked live at the call and not at issue time
      {
        const h = createHarness();
        const capsule = issueCapsule(h, [{ action: 'web.search', params: { query: 'q' } }]);
        signRevokeCapsule(h.horus.kernel, capsule.id, { authority: h.authority, taskId: 'task-1' });
        cases.push({ name: 'CAPSULE_REVOKED', h, action: 'web.search', detail: 'capsule is revoked; revocation wins over any earlier authorization', run: () => h.horus.gateway.execute({ capsule, action: 'web.search', params: { query: 'q' }, idempotencyKey: 'k' }) });
      }
      // binding
      {
        const h = createHarness();
        const capsule = issueCapsule(h, [{ action: 'web.search', params: { query: 'q' } }]);
        cases.push({ name: 'BINDING_MISMATCH', h, action: 'web.search', detail: 'taskId does not match the capsule', run: () => h.horus.gateway.execute({ capsule, taskId: 'another-task', action: 'web.search', params: { query: 'q' }, idempotencyKey: 'k' }) });
      }
      // maxUses
      {
        const h = createHarness();
        const capsule = issueCapsule(h, [{ action: 'web.search', params: { query: 'q' } }], { options: { maxUses: 1 } });
        await h.horus.gateway.execute({ capsule, action: 'web.search', params: { query: 'q' }, idempotencyKey: 'k1' });
        cases.push({ name: 'MAX_USES_EXHAUSTED', h, action: 'web.search', detail: 'maxUses 1 already used', run: () => h.horus.gateway.execute({ capsule, action: 'web.search', params: { query: 'q' }, idempotencyKey: 'k2' }) });
      }
      // action outside allowedActions
      {
        const h = createHarness();
        const capsule = issueCapsule(h, [{ action: 'web.search', params: { query: 'q' } }]);
        cases.push({ name: 'ACTION_NOT_ALLOWED', h, action: 'secrets.read', detail: 'action secrets.read is not in allowedActions [web.search]', run: () => h.horus.gateway.execute({ capsule, action: 'secrets.read', params: { name: 'x' }, idempotencyKey: 'k' }) });
      }
      // scope
      {
        const h = createHarness();
        const capsule = issueCapsule(h, [{ action: 'files.write', params: { path: 'runs/a/x.txt', content: 'x' } }]);
        cases.push({ name: 'SCOPE_VIOLATION', h, action: 'files.write', detail: 'path outside scope for path: runs/b/x.txt', run: () => h.horus.gateway.execute({ capsule, action: 'files.write', params: { path: 'runs/b/x.txt', content: 'x' }, idempotencyKey: 'k' }) });
      }

      // agent state: a quarantined agent is refused even while its capsule is valid
      {
        const h = createHarness();
        const capsule = issueCapsule(h, [{ action: 'web.search', params: { query: 'q' } }]);
        h.horus.kernel.setAgentState('agent-1', 'QUARANTINED', { by: 'test' });
        cases.push({ name: 'AGENT_QUARANTINED', h, action: 'web.search', detail: 'agent state is QUARANTINED', run: () => h.horus.gateway.execute({ capsule, action: 'web.search', params: { query: 'q' }, idempotencyKey: 'k' }) });
      }
      // parameters that do not match the tool's own shape (scope passes, the registry does not)
      {
        const h = createHarness();
        const capsule = issueCapsule(h, [{ action: 'web.search', params: { query: 'q' } }]);
        cases.push({ name: 'PARAM_INVALID', h, action: 'web.search', detail: 'missing required parameter: query', run: () => h.horus.gateway.execute({ capsule, action: 'web.search', params: {}, idempotencyKey: 'k' }) });
      }

      for (const one of cases) {
        const outcome = await one.run();
        a.equal(outcome.ok, false, one.name + ' must deny');
        a.equal(outcome.code, one.name, 'expected ' + one.name + ', got ' + outcome.code);
        a.equal((await countIncidents(one.h, one.name)), 1, one.name + ' must write exactly one incident naming the code');
        const incident = (await one.h.horus.ledger.list()).find((e) => e.type === 'security.incident' && e.data.incidentType === one.name);
        a.ok(incident, one.name + ' incident is in the ledger');
        a.equal(outcome.incidentSeq, incident.seq, 'the denial points at the incident it wrote');
        a.equal(incident.data.action, one.action, one.name + ' incident names the action that was refused');
        a.equal(incident.data.agentId, 'agent-1', one.name + ' incident names the agent');
        a.equal(incident.taskId, 'task-1', one.name + ' incident names the task');
        a.equal(incident.data.detail, one.detail, one.name + ' incident carries the reason the gateway gave');
      }
    }
  }
];
