'use strict';
// Intent + Planning engines (section 3). They hold no authority: they turn a request into
// structured intent and a plan of proposed actions. Nothing here can approve or execute.
// The parser is deterministic rule matching - a stand-in for a model, not a model.

// Two rule sets, one action vocabulary. A request in Arabic or in English produces the same
// plan: same step keys, same order, same intent name. The rules are deterministic patterns,
// still a stand-in for a model, not a model. Add a pattern, add its pair in the other language,
// and tests/intent.test.js keeps the two sides honest.
const RULES_AR = [
  { intent: 'research_and_send', re: /(تقرير|بحث|تحليل).*(ابعت|أرسل|ارسل)|(ابعت|أرسل).*(تقرير)/, steps: ['search', 'write', 'send'] },
  { intent: 'research', re: /(بحث|ابحث|تحليل|راجع)/, steps: ['search'] },
  { intent: 'write_report', re: /(اكتب|مسودة|تقرير)/, steps: ['write'] },
  { intent: 'send', re: /(ابعت|أرسل|ارسل|إيميل|ايميل)/, steps: ['send'] },
  { intent: 'archive', re: /(أرشف|ارشف|أرشفة|ارشفة|أرشيف|ارشيف)/, steps: ['archive'] }
];

const RULES_EN = [
  { intent: 'research_and_send', re: /\b(report|research|analysis)\b[\s\S]*\b(send|email|mail|forward)\b|\b(send|email|mail|forward)\b[\s\S]*\b(report)\b/i, steps: ['search', 'write', 'send'] },
  { intent: 'research', re: /\b(search|research|look\s+up|find|analyse|analyze|review|investigate)\b/i, steps: ['search'] },
  { intent: 'write_report', re: /\b(write|draft|report|memo)\b/i, steps: ['write'] },
  { intent: 'send', re: /\b(send|email|e-mail|mail|forward)\b/i, steps: ['send'] },
  { intent: 'archive', re: /\b(archive|archiving|file\s+away)\b/i, steps: ['archive'] }
];

// Arabic first, then English: an Arabic request keeps exactly the order it had before English
// existed, and an English request gets the same order from its own rules.
const RULES = RULES_AR.concat(RULES_EN);

const STEP_TEMPLATES = {
  search: { action: 'web.search', paramsFrom: (i) => ({ query: i.query }) },
  write: { action: 'files.write', paramsFrom: (i) => ({ path: i.path, content: i.content }) },
  send: { action: 'email.send', paramsFrom: (i) => ({ to: i.to, subject: i.subject, body: i.body }) },
  archive: { action: 'store.archive', paramsFrom: (i) => ({ id: i.path }) }
};

function createIntentEngine() {
  function parse(request) {
    const text = String(request && request.text ? request.text : '');
    const matched = RULES.filter((r) => r.re.test(text));
    const steps = [];
    for (const rule of matched) {
      for (const key of rule.steps) if (!steps.includes(key)) steps.push(key);
    }
    return {
      intent: matched.length > 0 ? matched[0].intent : 'unknown',
      text,
      requestedSteps: steps,
      entities: {
        query: (request && request.query) || text,
        to: (request && request.to) || null,
        path: (request && request.path) || null,
        content: (request && request.content) || null,
        subject: (request && request.subject) || null,
        body: (request && request.body) || null
      },
      authority: 'none'
    };
  }
  return { parse };
}

function createPlanningEngine() {
  function plan(intent) {
    const steps = [];
    for (const key of intent.requestedSteps) {
      const template = STEP_TEMPLATES[key];
      if (!template) continue;
      const params = template.paramsFrom(intent.entities);
      for (const [name, value] of Object.entries(params)) {
        if (value === null || value === undefined) throw new Error('PLAN_INCOMPLETE: missing ' + name + ' for step ' + key);
      }
      steps.push({ action: template.action, params, origin: 'plan:' + key });
    }
    return { intent: intent.intent, steps };
  }

  // v0.2: adopt a plan an agent built. The plan is data, not authority: this keeps only the two
  // fields a step may have, rejects wildcards and non-object params, and hands the result to the
  // same kernel. Nothing here can widen what the gate will allow.
  function adopt(steps) {
    if (!Array.isArray(steps) || steps.length === 0) throw new Error('NO_STEPS: the planner produced no steps');
    const adopted = [];
    for (const step of steps) {
      if (!step || typeof step.action !== 'string' || !step.action) throw new Error('PLAN_INVALID: a step has no action');
      if (step.action.includes('*')) throw new Error('PLAN_INVALID: wildcards are not allowed in actions');
      const raw = step.params === undefined || step.params === null ? {} : step.params;
      if (typeof raw !== 'object' || Array.isArray(raw)) throw new Error('PLAN_INVALID: params must be an object for ' + step.action);
      let params;
      try {
        params = JSON.parse(JSON.stringify(raw));
      } catch (err) {
        throw new Error('PLAN_INVALID: params are not plain JSON for ' + step.action);
      }
      adopted.push({ action: step.action, params, origin: 'planner' });
    }
    return { intent: 'agent-plan', steps: adopted };
  }

  return { plan, adopt };
}

module.exports = { createIntentEngine, createPlanningEngine, RULES_AR, RULES_EN };
