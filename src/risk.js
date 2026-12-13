'use strict';
// Risk Engine - deterministic rules first. A model may raise the level, never lower it
// (section 3). The tool's own class in the registry is the deterministic floor.
const { RISK_TABLE, RISK_ORDER, maxRisk } = require('./contracts');
const { classifyParams } = require('./risk-rules');

function createRiskEngine(opts) {
  const options = opts || {};
  const registry = options.registry;
  const overrides = options.overrides || []; // [{ action, when(params) -> bool, level }]

  function assess(input) {
    const action = input && input.action;
    const params = (input && input.params) || {};
    const advisory = input && input.advisory; // { level, note } from a model - advisory only

    if (!registry.has(action)) {
      return { level: null, source: 'rule', reason: 'unknown action, no risk level exists' };
    }
    const tool = registry.get(action);
    let level = tool.riskLevel;
    const applied = ['registry:' + tool.riskLevel];
    if (!RISK_TABLE[level]) {
      return { level: null, source: 'rule', reason: 'registry declares an undefined level: ' + level };
    }
    for (const rule of overrides) {
      if (rule.action === action && (!rule.when || rule.when(params))) {
        level = maxRisk(level, rule.level);
        applied.push('rule:' + rule.name);
      }
    }
    let advisoryNote = null;
    if (advisory && RISK_TABLE[advisory.level]) {
      if (RISK_ORDER.indexOf(advisory.level) > RISK_ORDER.indexOf(level)) {
        level = advisory.level;
        applied.push('advisory:raised');
        advisoryNote = 'advisory raised the level to ' + advisory.level;
      } else if (RISK_ORDER.indexOf(advisory.level) < RISK_ORDER.indexOf(level)) {
        advisoryNote = 'advisory tried to lower to ' + advisory.level + ' - ignored';
        applied.push('advisory:lower_ignored');
      }
    }
    return { level, source: 'rule', reason: applied.join(' + '), applied, advisoryNote };
  }

  // assess() answers "what level is this tool". classify() answers "what level is this call":
  // the tool's floor, raised by the rules and by the parameters, and R4 when the parameters cannot
  // be read at all. The kernel asks classify(); nothing a planner says is an input here except the
  // action and the parameters it proposes.
  function classify(input) {
    const action = input && input.action;
    const base = assess(input);
    if (!base.level) return base;
    const params = (input && input.params);
    let outcome;
    try {
      outcome = classifyParams(registry.get(action), action, params);
    } catch (err) {
      outcome = { ok: false, reason: 'the parameter rules threw: ' + String(err && err.message ? err.message : err) };
    }
    if (!outcome.ok) {
      return {
        level: 'R4',
        source: 'rule',
        baseLevel: base.level,
        code: 'PARAMS_UNCLASSIFIED',
        reason: base.reason + ' + parameters cannot be classified (' + outcome.reason + ') -> R4, fail closed',
        applied: base.applied.concat('params:unclassified->R4'),
        advisoryNote: base.advisoryNote || null,
        unclassified: outcome.reason
      };
    }
    return Object.assign({}, base, { code: 'CLASSIFIED', baseLevel: base.level });
  }

  return { assess, classify };
}

module.exports = { createRiskEngine };
