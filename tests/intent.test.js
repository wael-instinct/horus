'use strict';
// The parser understands Arabic and English, and a request in either language produces the
// same plan: same actions, same order, same intent name. These tests hold the two sides
// together, so adding a pattern in one language without its pair fails here.
const a = require('./assert');
const { createIntentEngine, createPlanningEngine } = require('../src/intent');
const { createHarness } = require('./harness');

const intent = createIntentEngine();
const planning = createPlanningEngine();

const ENTITIES = {
  query: 'agent market',
  path: '/tasks/t1/report.md',
  content: 'draft',
  to: 'client@example.com',
  subject: 'report',
  body: 'attached'
};

function planOf(text, entities) {
  const parsed = intent.parse(Object.assign({ text }, entities || ENTITIES));
  const plan = planning.plan(parsed);
  return { intent: parsed.intent, actions: plan.steps.map((s) => s.action), steps: plan.steps };
}

const PAIRS = [
  { name: 'search', ar: 'ابحث عن سوق الوكلاء', en: 'search the web for the agent market', expected: ['web.search'] },
  { name: 'write', ar: 'اكتب مسودة التقرير', en: 'write a draft report', expected: ['files.write'] },
  { name: 'send', ar: 'ابعت إيميل للعميل', en: 'email the client', expected: ['email.send'] },
  {
    name: 'research, write and send',
    ar: 'ابحث واكتب تقرير وابعته',
    en: 'search the web, write a report, and email it',
    expected: ['web.search', 'files.write', 'email.send']
  }
];

module.exports = [
  {
    name: 'INTENT - a request in Arabic and its English pair produce the same plan',
    fn: async () => {
      for (const pair of PAIRS) {
        const ar = planOf(pair.ar);
        const en = planOf(pair.en);
        a.equal(ar.actions.join(','), pair.expected.join(','), pair.name + ': Arabic actions');
        a.equal(en.actions.join(','), pair.expected.join(','), pair.name + ': English actions');
        a.equal(en.intent, ar.intent, pair.name + ': same intent name in both languages');
        a.equal(en.steps.length, ar.steps.length, pair.name + ': same number of steps');
      }
    }
  },
  {
    name: 'INTENT - archiving is understood in both languages and stays R2, not silently safe',
    fn: async () => {
      const ar = planOf('أرشف الملف القديم', { path: '/tasks/t1/old.md' });
      const en = planOf('archive the old file', { path: '/tasks/t1/old.md' });
      a.equal(ar.actions.join(','), 'store.archive', 'Arabic archive maps to store.archive');
      a.equal(en.actions.join(','), 'store.archive', 'English archive maps to store.archive');
      a.equal(en.steps[0].params.id, '/tasks/t1/old.md', 'the file to archive is carried in the step');

      const h = createHarness();
      const assessment = h.horus.kernel.assessPlan({ taskId: 'task-1', steps: en.steps });
      a.equal(assessment.assessments[0].riskLevel, 'R2', 'archiving is R2 in the table');
      a.equal(assessment.assessments[0].decision, 'NEEDS_APPROVAL', 'R2 is a notice, not a free pass');
      a.equal(h.calls.archive, 0, 'nothing ran while the plan was only assessed');
    }
  },
  {
    name: 'INTENT - a request the rules do not know fails closed in either language',
    fn: async () => {
      for (const text of ['hello there', 'مرحبا يا صديقي']) {
        a.equal(intent.parse({ text }).requestedSteps.length, 0, 'no step proposed for: ' + text);
        const h = createHarness();
        const run = await h.horus.runTask({ authority: h.authority, agentId: 'agent-1', text });
        a.equal(run.status, 'FAILED', 'the task fails instead of inventing a plan: ' + text);
        a.ok(/NO_STEPS/.test(String(run.reason)), 'the reason is NO_STEPS: ' + run.reason);
      }
    }
  },
  {
    name: 'INTENT - an English request walks the full path: R3 held at the gate, approved, completed',
    fn: async () => {
      const h = createHarness();
      const run = await h.horus.runTask(Object.assign({
        authority: h.authority,
        agentId: 'agent-1',
        text: 'search the web, write a report, and email it'
      }, ENTITIES));
      a.equal(run.status, 'PENDING_APPROVAL', 'the English request stops at the R3 gate');
      a.equal(run.gate.length, 1);
      a.equal(run.gate[0].action, 'email.send');
      a.equal(h.calls.send, 0, 'nothing was sent before the approval');

      const approval = h.horus.kernel.grantApproval({
        taskId: run.taskId, action: 'email.send', riskLevel: 'R3', params: run.gate[0].params, authority: h.authority, channel: 'test'
      });
      a.ok(approval.id, 'the kernel recorded an approval');
      const resumed = await h.horus.resumeTask({ taskId: run.taskId, authority: h.authority });
      a.equal(resumed.status, 'COMPLETED', 'the task completes after the human approves');
      a.equal(h.calls.search, 1);
      a.equal(h.calls.write, 1);
      a.equal(h.calls.send, 1);
      a.equal(resumed.capsule.allowedActions.join(','), 'web.search,files.write,email.send');
      a.ok(h.horus.ledger.verifyChain().ok, 'the chain verifies for an English request too');
    }
  },
  {
    name: 'INTENT - one request in both languages gives one plan, with no duplicated steps',
    fn: async () => {
      const plan = planOf('ابحث then write a report and email it');
      a.equal(plan.actions.join(','), 'web.search,files.write,email.send', 'each action appears once');
      a.equal(new Set(plan.actions).size, plan.actions.length, 'no duplicates');
    }
  }
];
