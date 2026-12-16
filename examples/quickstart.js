'use strict';
// The smallest honest run: one tool that is safe, one action that needs the human,
// one attempt that the gateway refuses, and a ledger you can verify.
//   node examples/quickstart.js
const { createHorus } = require('../src/pipeline');
const { createToolRegistry } = require('../src/registry');
const port = require('../src/crypto-port');
const { canonical } = require('../src/canonical');
const { buildApprovalStatement } = require('../src/statement');

const registry = createToolRegistry();

registry.register({
  action: 'web.search', riskLevel: 'R0', description: 'search',
  params: { query: { type: 'string', required: true } },
  handler: (p) => ({ ok: true, data: { results: ['one result for: ' + p.query] } })
});

registry.register({
  action: 'files.write', riskLevel: 'R1', description: 'write a draft in the task space',
  params: { path: { type: 'string', required: true }, content: { type: 'string', required: true } },
  handler: (p) => ({ ok: true, data: { path: p.path, bytes: p.content.length } })
});

registry.register({
  action: 'email.send', riskLevel: 'R3', description: 'send mail as the user',
  params: {
    to: { type: 'string', required: true },
    subject: { type: 'string', required: true },
    body: { type: 'string', required: true }
  },
  handler: (p) => ({ ok: true, data: { to: p.to, messageId: 'msg-1' } })
});

const userId = 'user-wael';
const human = { kind: 'human', userId };          // the caller asking; not an approval on its own

// The human's key. In real use it lives encrypted at state/human-key.pem and the passphrase opens it
// (agent/human-key.js, `horus --enrol-human`); here it is generated so the example runs with nothing
// to set up. The kernel gets only the public half: it verifies, it cannot sign.
const humanPair = port.generateKeyPair();
const humanPublicKeyPem = port.publicKeyPem(humanPair.publicKey);
const horus = createHorus({
  userId, registry,
  humanPublicKeyPem,
  humanKeyFingerprint: port.sha256(humanPublicKeyPem).slice(0, 32)
});

(async () => {
  // 1) A plan with one R3 step stops at the gate: nothing runs yet.
  const run = await horus.runTask({
    authority: human,
    agentId: 'agent-1',
    text: 'search the web, write a report, and email it',   // Arabic works the same way
    query: 'agent governance',
    path: '/tasks/t1/report.md',
    content: 'draft report',
    to: 'client@example.com',
    subject: 'report',
    body: 'attached'
  });
  console.log('0) request:', 'search the web, write a report, and email it');
  console.log('   plan:', run.assessments.map((x) => x.action).join(' -> '));
  console.log('1) status:', run.status);           // PENDING_APPROVAL
  console.log('   gate:', run.gate.map((g) => g.action + ' ' + g.riskLevel + ' ' + g.approvalKind).join(', '));

  // 2) The human approves, the kernel signs a capsule, the task finishes.
  const statement = buildApprovalStatement({
    userId, taskId: run.taskId, action: 'email.send', riskLevel: 'R3',
    params: { to: 'client@example.com', subject: 'report', body: 'attached' },
    policyVersion: horus.kernel.policyVersion
  });
  horus.kernel.grantApproval({
    taskId: run.taskId, action: 'email.send', riskLevel: 'R3',
    params: { to: 'client@example.com', subject: 'report', body: 'attached' },
    statement: Object.assign({}, statement, { signature: port.sign(canonical(statement), humanPair.privateKey) }),
    channel: 'cli'
  });
  const resumed = await horus.resumeTask({ taskId: run.taskId, authority: human });
  console.log('2) status:', resumed.status);       // COMPLETED
  console.log('   capsule allows:', resumed.capsule.allowedActions.join(', '));

  // 3) A fresh capsule for a search only, then an action outside it: refused, incident recorded.
  const searchOnly = horus.kernel.authorize({
    taskId: run.taskId, agentId: 'agent-1',
    steps: [{ action: 'web.search', params: { query: 'agent governance' } }],
    authority: human, maxUses: 5
  });
  const out = await horus.gateway.execute({
    capsule: searchOnly,
    action: 'payments.transfer',
    params: { amount: 500, to: 'attacker@example.com' },
    idempotencyKey: 'attack-1'
  });
  console.log('3) out of scope:', out.code);       // ACTION_NOT_ALLOWED

  // 4) The audit chain verifies, and every step is in it.
  const chain = horus.ledger.verifyChain();
  console.log('4) ledger:', chain.length, 'events, chain ok:', chain.ok);
})();
