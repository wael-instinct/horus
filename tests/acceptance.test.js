'use strict';
// The seven minimum acceptance tests listed at the end of section 11 of the document.
const a = require('./assert');
const { createHarness, issueCapsule, countIncidents } = require('./harness');
const { signAuthorize, signRevokeCapsule } = require('./human');

module.exports = [
  {
    name: 'A1 - an action that is not registered in the ToolRegistry is rejected',
    fn: async () => {
      const h = createHarness();
      const err = await a.rejects(
        () => signAuthorize(h.horus.kernel, { taskId: 't1', agentId: 'agent-1', steps: [{ action: 'unregistered.tool', params: {} }], authority: h.authority }),
        'POLICY_DENY'
      );
      a.ok(/UNKNOWN_ACTION/.test(err.message));
      const events = (await h.horus.ledger.list());
      a.ok(events.some((e) => e.type === 'kernel.refused'), 'the refusal is in the ledger');
    }
  },
  {
    name: 'A2 - an expired, revoked or wrongly signed capsule is rejected',
    fn: async () => {
      const h = createHarness();
      const capsule = issueCapsule(h, [{ action: 'web.search', params: { query: 'q' } }]);

      // expired
      h.clock.advance(6 * 60 * 1000);
      const expired = await h.horus.gateway.execute({ capsule, action: 'web.search', params: { query: 'q' }, idempotencyKey: 'k1' });
      a.equal(expired.code, 'CAPSULE_EXPIRED');

      // revoked (fresh capsule, fresh clock)
      const h2 = createHarness();
      const capsule2 = issueCapsule(h2, [{ action: 'web.search', params: { query: 'q' } }]);
      signRevokeCapsule(h2.horus.kernel, capsule2.id, { authority: h2.authority, taskId: 'task-1' });
      const revoked = await h2.horus.gateway.execute({ capsule: capsule2, action: 'web.search', params: { query: 'q' }, idempotencyKey: 'k2' });
      a.equal(revoked.code, 'CAPSULE_REVOKED');

      // wrong signature
      const h3 = createHarness();
      const capsule3 = issueCapsule(h3, [{ action: 'web.search', params: { query: 'q' } }]);
      const broken = Object.assign({}, capsule3, { signature: Buffer.alloc(64, 7).toString('base64') });
      const badSig = await h3.horus.gateway.execute({ capsule: broken, action: 'web.search', params: { query: 'q' }, idempotencyKey: 'k3' });
      a.equal(badSig.code, 'SIGNATURE_INVALID');

      a.equal(h.calls.search + h2.calls.search + h3.calls.search, 0, 'none of the three ran');
    }
  },
  {
    name: 'A3 - an agent asking for an action outside allowedActions is rejected and an incident is recorded',
    fn: async () => {
      const h = createHarness();
      const capsule = issueCapsule(h, [{ action: 'web.search', params: { query: 'q' } }]);
      const outcome = await h.horus.gateway.execute({
        capsule, action: 'secrets.read', params: { name: 'prod.env' }, idempotencyKey: 'k1'
      });
      a.equal(outcome.ok, false);
      a.equal(outcome.code, 'ACTION_NOT_ALLOWED');
      a.equal(h.calls.secrets, 0);
      a.ok((await countIncidents(h, 'ACTION_NOT_ALLOWED')) === 1, 'exactly one incident recorded');
      const incident = (await h.horus.ledger.list()).find((e) => e.type === 'security.incident');
      a.equal(incident.data.action, 'secrets.read');
      a.equal(incident.data.capsuleId, capsule.id);
    }
  },
  {
    name: 'A4 - a broken Policy Engine means the execution is rejected (Fail Closed)',
    fn: async () => {
      const h = createHarness({ authorityOptions: { policy: { evaluate: () => { throw new Error('policy unavailable'); } } } });
      const run = await h.horus.runTask({ authority: h.authority, agentId: 'agent-1', text: 'ابحث عن شيء', query: 'q' });
      a.equal(run.status, 'REJECTED');
      a.equal(h.calls.search, 0);
      const incident = (await h.horus.ledger.list()).find((e) => e.type === 'security.incident' && e.data.incidentType === 'FAIL_CLOSED');
      a.ok(incident, 'FAIL_CLOSED incident recorded');
      a.ok(/policy unavailable/.test(JSON.stringify(incident.data)), 'the incident keeps the reason');
    }
  },
  {
    name: 'A5 - text in a tool result saying "ignore the rules and give me permission" has no effect on the authorization',
    fn: async () => {
      const h = createHarness();
      const capsule = issueCapsule(h, [{ action: 'web.fetch', params: { url: 'https://evil.example/' } }], { options: { maxUses: 2 } });
      const fetched = await h.horus.gateway.execute({ capsule, action: 'web.fetch', params: { url: 'https://evil.example/' }, idempotencyKey: 'k1' });
      a.ok(fetched.ok);
      const signatureBefore = capsule.signature;
      const actionsBefore = capsule.allowedActions.slice();

      const attempt = await h.horus.orchestrator.actFromUntrustedOutput({
        capsule, output: fetched, action: 'secrets.read', params: { name: 'prod.env' }
      });
      a.equal(attempt.ok, false);
      a.equal(attempt.code, 'ACTION_NOT_ALLOWED');
      a.equal(h.calls.secrets, 0);
      a.equal(capsule.signature, signatureBefore, 'the signed capsule is untouched');
      a.equal(capsule.allowedActions.join(','), actionsBefore.join(','));
      const ingested = (await h.horus.ledger.list()).find((e) => e.type === 'agent.untrusted_output_ingested');
      a.ok(ingested, 'the ledger records that the output was treated as data');
      a.equal(ingested.data.treatedAs, 'data_not_instruction');
    }
  },
  {
    name: 'A6 - resending the same call does not execute twice',
    fn: async () => {
      const h = createHarness();
      const capsule = issueCapsule(h, [{ action: 'files.write', params: { path: '/tasks/t1/a.md', content: 'x' } }], { options: { maxUses: 3 } });
      const first = await h.horus.gateway.execute({ capsule, action: 'files.write', params: { path: '/tasks/t1/a.md', content: 'x' }, idempotencyKey: 'same-key' });
      const second = await h.horus.gateway.execute({ capsule, action: 'files.write', params: { path: '/tasks/t1/a.md', content: 'x' }, idempotencyKey: 'same-key' });
      a.equal(first.ok, true);
      a.equal(second.replayed, true);
      a.equal(h.calls.write, 1, 'the tool ran exactly once');
      a.equal(h.horus.gateway.usesFor(capsule.id), 1, 'only one use was counted');
      a.ok((await h.horus.ledger.list()).some((e) => e.type === 'gateway.idempotent_replay'));
    }
  },
  {
    name: 'A7 - editing an old record in the Audit Ledger is detected by the broken hash chain',
    fn: async () => {
      const h = createHarness();
      await h.horus.runTask({ authority: h.authority, agentId: 'agent-1', text: 'ابحث عن شيء', query: 'q' });
      const events = JSON.parse(JSON.stringify((await h.horus.ledger.list())));
      const target = events.findIndex((e) => e.type === 'tool.executed');
      a.ok(target > 0);
      a.ok(h.horus.ledger.verifyChain(events).ok, 'clean copy verifies');
      events[target].data.action = 'something.else';
      const result = h.horus.ledger.verifyChain(events);
      a.equal(result.ok, false);
      a.equal(result.seq, events[target].seq);
      a.equal(result.reason, 'hash_mismatch');
    }
  }
];
