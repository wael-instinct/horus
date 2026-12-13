'use strict';
// Intent + Planning engines (section 3). They hold no authority: they turn a request into
// structured intent and a plan of proposed actions. Nothing here can approve or execute.
// The parser is deterministic rule matching - a stand-in for a model, not a model.

const RULES = [
  { intent: 'research_and_send', re: /(تقرير|بحث|تحليل).*(ابعت|أرسل|ارسل)|(ابعت|أرسل).*(تقرير)/, steps: ['search', 'write', 'send'] },
  { intent: 'research', re: /(بحث|ابحث|تحليل|راجع)/, steps: ['search'] },
  { intent: 'write_report', re: /(اكتب|مسودة|تقرير)/, steps: ['write'] },
  { intent: 'send', re: /(ابعت|أرسل|ارسل|إيميل|ايميل)/, steps: ['send'] }
];

const STEP_TEMPLATES = {
  search: { action: 'web.search', paramsFrom: (i) => ({ query: i.query }) },
  write: { action: 'files.write', paramsFrom: (i) => ({ path: i.path, content: i.content }) },
  send: { action: 'email.send', paramsFrom: (i) => ({ to: i.to, subject: i.subject, body: i.body }) }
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
  return { plan };
}

module.exports = { createIntentEngine, createPlanningEngine };
