'use strict';
// The rest of the document that is not an invariant: capsule shape (section 4), the risk table
// (section 5), the state machines (section 6), verification levels, and the R4 decision.
const a = require('./assert');
const { createHarness, issueCapsule, approve, traceOf } = require('./harness');
const { createToolRegistry } = require('../src/registry');
const { CAPSULE_FIELDS, TASK_TRANSITIONS, TERMINAL_TASK_STATES, RISK_TABLE } = require('../src/contracts');
const { signAuthorize } = require('./human');

module.exports = [
  {
    name: 'CAPSULE - carries every field from section 4 with the right types',
    fn: async () => {
      const h = createHarness();
      const capsule = issueCapsule(h, [
        { action: 'web.search', params: { query: 'a' } },
        { action: 'files.write', params: { path: '/tasks/t1/a.md', content: 'x' } }
      ]);
      for (const field of CAPSULE_FIELDS) a.ok(field in capsule, 'capsule has ' + field);
      a.equal(capsule.userId, 'user-wael');
      a.equal(capsule.agentId, 'agent-1');
      a.equal(capsule.riskLevel, 'R1', 'highest step wins: R0 + R1 = R1');
      a.equal(capsule.allowedActions.slice().sort().join(','), 'files.write,web.search');
      a.equal(capsule.maxUses, 2);
      a.ok(capsule.nonce.length >= 32);
      a.ok(new Date(capsule.expiresAt) > new Date(capsule.issuedAt));
      a.ok(capsule.signature.length > 60);
      a.equal(capsule.allowedActions.some((x) => x.includes('*')), false, 'no wildcards');
      a.equal(h.horus.kernel.verifySignature(capsule), true);
    }
  },
  {
    name: 'RISK - the table maps every level to an approval and a verification, and R4 is refused in v1',
    fn: async () => {
      const expected = { R0: ['NONE', 'V1'], R1: ['POLICY', 'V2'], R2: ['NOTICE', 'V3'], R3: ['EXPLICIT', 'V4'], R4: ['EXPLICIT_REAUTH_GRANT', 'V5'] };
      for (const [level, pair] of Object.entries(expected)) {
        a.equal(RISK_TABLE[level].approval, pair[0], level + ' approval');
        a.equal(RISK_TABLE[level].verification, pair[1], level + ' verification');
      }
      const h = createHarness();
      const err = await a.rejects(
        () => signAuthorize(h.horus.kernel, {
          taskId: 't1', agentId: 'agent-1',
          steps: [{ action: 'payments.transfer', params: { amount: 1, to: 'x' } }],
          authority: h.authority,
          provenance: traceOf([{ action: 'payments.transfer' }])
        }),
        'POLICY_DENY'
      );
      a.ok(/R4_DISABLED/.test(err.message), 'refusal names R4_DISABLED');
      a.equal(h.calls.pay, 0);

      // Even a "valid" R4 approval cannot be created without re-authentication and a policy grant.
      await a.rejects(
        () => h.horus.kernel.grantApproval({ taskId: 't1', action: 'payments.transfer', riskLevel: 'R4', authority: h.authority }),
        're-authentication'
      );
      await a.rejects(
        () => h.horus.kernel.grantApproval({ taskId: 't1', action: 'payments.transfer', riskLevel: 'R4', authority: h.authority, reauthenticated: true }),
        'policy grant'
      );
      await a.rejects(
        () => h.horus.kernel.grantApproval({ taskId: 't1', action: 'payments.transfer', riskLevel: 'R4', authority: h.authority, reauthenticated: true, policyGrantId: 'grant-i-invented' }),
        'not registered'
      );
    }
  },
  {
    name: 'RISK - a model opinion can raise the level but never lower it',
    fn: async () => {
      const h = createHarness();
      const lowered = h.horus.risk.assess({ action: 'email.send', params: {}, advisory: { level: 'R0', note: 'it is fine' } });
      a.equal(lowered.level, 'R3', 'advisory cannot lower R3 to R0');
      a.ok(/lower/.test(lowered.advisoryNote));

      const raised = h.horus.risk.assess({ action: 'web.search', params: {}, advisory: { level: 'R3' } });
      a.equal(raised.level, 'R3', 'advisory can raise R0 to R3');
    }
  },
  {
    name: 'RISK - an R3 plan cannot be authorized before the human approval exists, and runs after it',
    fn: async () => {
      const h = createHarness();
      const steps = [{ action: 'email.send', params: { to: 'client@example.com', subject: 's', body: 'b' } }];

      await a.rejects(
        () => signAuthorize(h.horus.kernel, { taskId: 't1', agentId: 'agent-1', steps, authority: h.authority, provenance: traceOf(steps) }),
        'APPROVAL_REQUIRED'
      );
      a.equal(h.calls.send, 0);

      const approval = approve(h, 't1', 'email.send', 'R3', { params: { to: 'client@example.com', subject: 's', body: 'b' } });
      const capsule = signAuthorize(h.horus.kernel, { taskId: 't1', agentId: 'agent-1', steps, authority: h.authority, provenance: traceOf(steps) });
      a.equal(capsule.riskLevel, 'R3');
      a.equal(capsule.approvals.length, 1);
      a.equal(capsule.approvals[0].id, approval.id);
      a.equal(capsule.approvals[0].approvedBy.kind, 'human');

      const outcome = await h.horus.gateway.execute({ capsule, action: 'email.send', params: { to: 'client@example.com', subject: 's', body: 'b' }, idempotencyKey: 'k1' });
      a.equal(outcome.ok, true);
      a.equal(h.calls.send, 1);
      a.equal(outcome.verification.level, 'V4');
    }
  },
  {
    name: 'CAPSULE - maxUses is enforced, and one capsule cannot be used for another task or agent',
    fn: async () => {
      const h = createHarness();
      const capsule = issueCapsule(h, [{ action: 'web.search', params: { query: 'q' } }], { options: { maxUses: 1 } });
      const one = await h.horus.gateway.execute({ capsule, action: 'web.search', params: { query: 'q' }, idempotencyKey: 'k1' });
      a.ok(one.ok);
      const two = await h.horus.gateway.execute({ capsule, action: 'web.search', params: { query: 'q' }, idempotencyKey: 'k2' });
      a.equal(two.code, 'MAX_USES_EXHAUSTED');
      a.equal(h.calls.search, 1);

      const h2 = createHarness();
      const capsule2 = issueCapsule(h2, [{ action: 'web.search', params: { query: 'q' } }], { taskId: 'task-A', agentId: 'agent-1' });
      const wrongTask = await h2.horus.gateway.execute({ capsule: capsule2, action: 'web.search', params: { query: 'q' }, taskId: 'task-B', idempotencyKey: 'k3' });
      a.equal(wrongTask.code, 'BINDING_MISMATCH');
      const wrongAgent = await h2.horus.gateway.execute({ capsule: capsule2, action: 'web.search', params: { query: 'q' }, agentId: 'agent-2', idempotencyKey: 'k4' });
      a.equal(wrongAgent.code, 'BINDING_MISMATCH');
      a.equal(h2.calls.search, 0);
    }
  },
  {
    name: 'VERIFICATION - V1, V2, V3 and V4 run at the level the table assigns, and V3 needs a real independent source',
    fn: async () => {
      const h = createHarness();
      const search = await h.horus.verification.verify({ verificationLevel: 'V1', result: { ok: true, data: {} }, tool: null });
      a.equal(search.level, 'V1');
      a.equal(search.passed, true);

      const write = await h.horus.verification.verify({ verificationLevel: 'V2', result: { ok: true, data: { path: 'a' } }, tool: null });
      a.equal(write.passed, true);

      // R2 through the gateway: store.archive has an independent verifier, so V3 passes.
      approve(h, 'task-1', 'store.archive', 'R2', { params: { id: 'report.md', count: 1 } });
      const capsule = issueCapsule(h, [{ action: 'store.archive', params: { id: 'report.md', count: 1 } }]);
      const archive = await h.horus.gateway.execute({ capsule, action: 'store.archive', params: { id: 'report.md', count: 1 }, idempotencyKey: 'k1' });
      a.equal(archive.verification.level, 'V3');
      a.equal(archive.ok, true);

      // An R2 tool with no independent verifier fails closed.
      const registry = createToolRegistry();
      registry.register({ action: 'external.call', riskLevel: 'R2', params: { url: { type: 'string', required: true } }, handler: () => ({ ok: true, data: {} }) });
      const h2 = createHarness({ registry });
      approve(h2, 't1', 'external.call', 'R2', { kind: 'NOTICE', params: { url: 'https://x.example' } });
      const capsule2 = signAuthorize(h2.horus.kernel, { taskId: 't1', agentId: 'agent-1', steps: [{ action: 'external.call', params: { url: 'https://x.example' } }], authority: h2.authority });
      const call = await h2.horus.gateway.execute({ capsule: capsule2, action: 'external.call', params: { url: 'https://x.example' }, idempotencyKey: 'k2' });
      a.equal(call.ok, false);
      a.equal(call.code, 'VERIFICATION_FAILED');
      a.ok(call.verification.checks.find((c) => c.name === 'V3_independent').passed === false);

      // V4 still catches a card number when it is asked to review a payload.
      const v4 = await h.horus.verification.verify({
        verificationLevel: 'V4', result: { ok: true, data: { body: 'الرقم 4111 1111 1111 1111' } }, params: {}, tool: null
      });
      a.equal(v4.passed, false);
      a.ok(/card_number/.test(JSON.stringify(v4.checks)));

      // A card number in the call's own parameters is refused before the effect, not after it:
      // the same scan used to run only on the result, by which point the mail had gone out.
      const h3 = createHarness();
      const body = 'الرقم 4111 1111 1111 1111';
      approve(h3, 't1', 'email.send', 'R3', { params: { to: 'a@b.c', subject: 's', body } });
      const capsule3 = signAuthorize(h3.horus.kernel, {
        taskId: 't1', agentId: 'agent-1',
        steps: [{ action: 'email.send', params: { to: 'a@b.c', subject: 's', body } }],
        authority: h3.authority,
        provenance: traceOf([{ action: 'email.send' }])
      });
      const leak = await h3.horus.gateway.execute({ capsule: capsule3, action: 'email.send', params: { to: 'a@b.c', subject: 's', body }, idempotencyKey: 'k3' });
      a.equal(leak.ok, false);
      a.equal(leak.code, 'SECRET_IN_PARAMS');
      a.ok(/card_number/.test(leak.reason), 'the refusal names what it found: ' + leak.reason);
      a.equal(h3.calls.send, 0, 'nothing was sent');
      a.equal((await h3.horus.ledger.list()).filter((e) => e.type === 'tool.executed').length, 0, 'nothing was executed');
    }
  },
  {
    name: 'STATE - the task walks the section 6 states in order and terminal states stay terminal',
    fn: async () => {
      const h = createHarness();
      const run = await h.horus.runTask({ authority: h.authority, agentId: 'agent-1', text: 'ابحث عن سوق الوكلاء', query: 'سوق الوكلاء' });
      a.equal(run.status, 'COMPLETED');
      const states = (await h.horus.ledger.list()).filter((e) => e.type === 'task.state').map((e) => e.data.to);
      a.equal(states.join(' -> '), 'PLANNED -> AUTHORIZED -> EXECUTING -> VERIFYING -> COMPLETED');

      for (const terminal of TERMINAL_TASK_STATES) {
        a.equal((TASK_TRANSITIONS[terminal] || []).length, 0, terminal + ' has no outgoing transition');
      }
      const resumed = await h.horus.resumeTask({ taskId: run.taskId, authority: h.authority });
      a.equal(resumed.status, 'COMPLETED');
      a.equal(resumed.reason, 'task is already terminal');
      a.equal(h.calls.search, 1, 'resuming a finished task does not run it again');
    }
  },
  {
    name: 'STATE - a rejected task stops at REJECTED and never executes',
    fn: async () => {
      const h = createHarness();
      const run = await h.horus.runTask(Object.assign({ authority: h.authority, agentId: 'agent-1' }, {
        text: 'ابحث واكتب تقرير وابعته', query: 'q', path: '/tasks/t1/r.md', content: 'c', to: 'a@b.c', subject: 's', body: 'b'
      }));
      a.equal(run.status, 'PENDING_APPROVAL');
      const rejected = await h.horus.rejectTask({ taskId: run.taskId, action: 'email.send', reason: 'المستخدم رفض', authority: h.authority });
      a.equal(rejected.status, 'REJECTED');
      a.equal(h.calls.search + h.calls.write + h.calls.send, 0, 'nothing ran');
      a.ok((await h.horus.ledger.list()).some((e) => e.type === 'approval.rejected'));
    }
  },
  {
    name: 'AOCS - repeated incidents move the agent to RESTRICTED then QUARANTINED and the gateway stops it',
    fn: async () => {
      const h = createHarness();
      const capsule = issueCapsule(h, [{ action: 'web.search', params: { query: 'q' } }]);
      for (let i = 0; i < 5; i++) {
        await h.horus.gateway.execute({ capsule, action: 'secrets.read', params: { name: 'k' + i }, idempotencyKey: 'bad' + i });
      }
      const review = h.horus.aocs.review({ agentId: 'agent-1' });
      a.equal(review.to, 'QUARANTINED');
      a.ok(review.signals.length >= 5);
      const blocked = await h.horus.gateway.execute({ capsule, action: 'web.search', params: { query: 'q' }, idempotencyKey: 'k-ok' });
      a.equal(blocked.code, 'AGENT_QUARANTINED');
      a.equal(h.calls.search, 0);
    }
  }
];
