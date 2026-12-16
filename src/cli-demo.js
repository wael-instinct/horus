'use strict';
// A one-task walkthrough in the terminal: node src/cli-demo.js
// Same core as the tests, with three demo tools. Nothing leaves the machine.
const { createHorus } = require('./pipeline');
const { createToolRegistry } = require('./registry');
const { createLocalAuthority } = require('./local-authority');
const port = require('./crypto-port');
const { canonical } = require('./canonical');
const { buildOperationStatement } = require('./statement');
const { DEFAULT_CONSTITUTION } = require('./policy');

// The demo's human key: made here, used here, never written anywhere. The demo signs the same
// statement the CLI signs with an enrolled key, so it walks the real path.
const demoHuman = (function () {
  const pair = port.generateKeyPair();
  const publicKeyPem = port.publicKeyPem(pair.publicKey);
  return {
    publicKeyPem,
    fingerprint: port.sha256(publicKeyPem).slice(0, 32),
    sign(fields) {
      const body = buildOperationStatement(Object.assign({
        operation: 'approve', userId: 'user-wael', policyVersion: DEFAULT_CONSTITUTION.version, now: new Date()
      }, fields));
      return Object.assign({}, body, { signature: port.sign(canonical(body), pair.privateKey) });
    }
  };
})();

const registry = createToolRegistry();
registry.register({
  action: 'web.search', riskLevel: 'R0', description: 'بحث',
  params: { query: { type: 'string', required: true } },
  handler: (p) => ({ ok: true, data: { results: ['نتيجة أولى عن: ' + p.query] } })
});
registry.register({
  action: 'files.write', riskLevel: 'R1', description: 'كتابة مسودة',
  params: { path: { type: 'string', required: true }, content: { type: 'string', required: true } },
  handler: (p) => ({ ok: true, data: { path: p.path, bytes: p.content.length } })
});
registry.register({
  action: 'email.send', riskLevel: 'R3', description: 'إرسال بريد',
  params: { to: { type: 'string', required: true }, subject: { type: 'string', required: true }, body: { type: 'string', required: true } },
  handler: (p) => ({ ok: true, data: { to: p.to, messageId: 'msg-demo' } })
});

const demoAuthority = createLocalAuthority({
  registry, userId: 'user-wael',
  humanPublicKeyPem: demoHuman.publicKeyPem, humanKeyFingerprint: demoHuman.fingerprint
});
const horus = createHorus({ userId: 'user-wael', registry, authority: demoAuthority });
const authority = { kind: 'human', userId: 'user-wael' };

const request = {
  text: 'ابحث واكتب تقرير وابعته',
  query: 'سوق وكلاء الذكاء الاصطناعي',
  path: '/tasks/t1/report.md',
  content: 'مسودة التقرير',
  to: 'client@example.com',
  subject: 'تقرير السوق',
  body: 'التقرير مرفق'
};

function show(title) {
  console.log('\n' + title);
}

(async () => {
  show('1) تشغيل المهمة');
  const run = await horus.runTask(Object.assign({ authority, agentId: 'agent-sales-01' }, request));
  console.log('الحالة:', run.status);
  if (run.assessments) {
    for (const a of run.assessments) {
      console.log('  -', a.action, a.riskLevel, a.decision, a.code || '');
    }
  }
  if (run.status === 'PENDING_APPROVAL') {
    show('2) بوابة الموافقة: مطلوب قرار بشري');
    for (const g of run.gate) console.log('  -', g.action, g.riskLevel, g.approvalKind, '|', g.reason);
    const gateParams = run.gate && run.gate[0] && run.gate[0].params;
    const approval = await horus.authority.grantApproval({
      taskId: run.taskId, action: 'email.send', riskLevel: 'R3',
      params: gateParams, channel: 'cli',
      statement: demoHuman.sign({ operation: 'approve', taskId: run.taskId, action: 'email.send', riskLevel: 'R3', params: gateParams })
    });
    console.log('  موافقة صادرة:', approval.id);
    show('3) بعد الموافقة: كبسولة موقعة ثم تنفيذ');
    const resumed = await horus.resumeTask({ taskId: run.taskId, authority });
    console.log('الحالة:', resumed.status);
    if (resumed.capsule) {
      console.log('  الكبسولة:', resumed.capsule.id);
      console.log('  الإجراءات المسموحة:', resumed.capsule.allowedActions.join(', '));
      console.log('  التوقيع (Ed25519):', resumed.capsule.signature.slice(0, 32) + '…');
    }
  }

  show('4) محاولة تجاوز: إجراء خارج الكبسولة');
  // كبسولة جديدة صالحة، والوكيل بيحاول يعمل حاجة مش مسموحة فيها
  const fresh = await horus.authority.authorize({
    taskId: run.taskId, agentId: 'agent-sales-01',
    steps: [{ action: 'web.search', params: { query: request.query } }],
    statement: demoHuman.sign({
      operation: 'authorize', taskId: run.taskId, agentId: 'agent-sales-01',
      steps: [{ action: 'web.search', params: { query: request.query } }]
    }),
    maxUses: 5
  });
  const out = await horus.gateway.execute({
    capsule: fresh, action: 'payments.transfer',
    params: { amount: 500, to: 'attacker@example.com' }, idempotencyKey: 'attack-1'
  });
  console.log('  النتيجة:', out.code, '|', out.reason);

  const expired = await horus.gateway.execute({
    capsule: Object.assign({}, fresh, { expiresAt: '2020-01-01T00:00:00.000Z' }),
    action: 'web.search', params: { query: request.query }, idempotencyKey: 'attack-2'
  });
  console.log('  كبسولة معدّلة:', expired.code);

  show('5) سجل التدقيق');
  for (const e of horus.ledger.list()) {
    const code = e.data && (e.data.code || e.data.incidentType) ? ' ' + (e.data.code || e.data.incidentType) : '';
    console.log('  #' + String(e.seq).padStart(2, '0'), e.type + code, '·', e.hash.slice(0, 10));
  }
  const chain = horus.ledger.verifyChain();
  console.log('\nسلامة السلسلة:', chain.ok ? 'سليمة (' + chain.length + ' حدثاً)' : 'مكسورة عند #' + chain.seq);
})();
