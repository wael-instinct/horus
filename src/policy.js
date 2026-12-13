'use strict';
// Policy Engine - one job: judge a proposed action against the constitution and answer
// ALLOW / DENY / NEEDS_APPROVAL with a reason. It holds no authority and issues nothing.
const { RISK_TABLE } = require('./contracts');

// The constitution as data. v1 defaults follow section 12's open decisions:
// R4 is disabled until the core tests are complete, and wildcards are never allowed.
const DEFAULT_CONSTITUTION = {
  version: '1.0.0',
  r4Enabled: false,
  wildcardsAllowed: false,
  denyActions: [],
  allowActions: null, // null = every registered action is eligible
  noticeLimits: {
    // R2 = notice + prior limits. Outside these limits the step is a DENY, not a notice.
    'store.archive': { maxItems: 20 },
    'http.call': { maxRequests: 10 }
  }
};

function createPolicyEngine(opts) {
  const options = opts || {};
  const constitution = Object.assign({}, DEFAULT_CONSTITUTION, options.constitution || {});
  const registry = options.registry;

  function evaluate(input) {
    const action = input && input.action;
    const params = (input && input.params) || {};
    const riskLevel = input && input.riskLevel;

    if (typeof action !== 'string' || !action) {
      return { decision: 'DENY', reason: 'no action proposed', code: 'UNKNOWN_ACTION' };
    }
    if (action.includes('*')) {
      return { decision: 'DENY', reason: 'wildcards are not allowed in actions', code: 'WILDCARD' };
    }
    if (!registry.has(action)) {
      return { decision: 'DENY', reason: 'action is not in the ToolRegistry: ' + action, code: 'UNKNOWN_ACTION' };
    }
    if (!RISK_TABLE[riskLevel]) {
      return { decision: 'DENY', reason: 'risk level is not defined in the table: ' + riskLevel, code: 'UNKNOWN_RISK' };
    }
    if (Array.isArray(constitution.denyActions) && constitution.denyActions.includes(action)) {
      return { decision: 'DENY', reason: 'action is denied by the constitution', code: 'CONSTITUTION_DENY' };
    }
    if (Array.isArray(constitution.allowActions) && !constitution.allowActions.includes(action)) {
      return { decision: 'DENY', reason: 'action is outside the constitution allowlist', code: 'NOT_ALLOWLISTED' };
    }

    if (riskLevel === 'R4') {
      if (!constitution.r4Enabled) {
        return {
          decision: 'DENY',
          reason: 'R4 (money, keys, final deletion) is disabled in v1 - refused by decision, not by accident',
          code: 'R4_DISABLED'
        };
      }
      return {
        decision: 'NEEDS_APPROVAL',
        approvalKind: 'EXPLICIT_REAUTH_GRANT',
        reason: 'R4 requires user approval plus re-authentication plus an explicit policy grant; neither may come from an agent',
        code: 'R4_GATE'
      };
    }
    if (riskLevel === 'R3') {
      return {
        decision: 'NEEDS_APPROVAL',
        approvalKind: 'EXPLICIT',
        reason: 'R3 (publish, send as the user, settings) requires explicit user approval',
        code: 'R3_GATE'
      };
    }
    if (riskLevel === 'R2') {
      const limit = constitution.noticeLimits[action];
      if (limit) {
        for (const [key, cap] of Object.entries(limit)) {
          if (typeof params[key] === 'number' && params[key] > cap) {
            return {
              decision: 'DENY',
              reason: 'R2 notice covers at most ' + key + '=' + cap + ', request asked for ' + params[key],
              code: 'NOTICE_LIMIT_EXCEEDED'
            };
          }
        }
      }
      return {
        decision: 'NEEDS_APPROVAL',
        approvalKind: 'NOTICE',
        reason: 'R2 requires a user notice inside prior limits',
        code: 'R2_NOTICE'
      };
    }
    // R0 and R1 are allowed by policy. R1 still gets V2 verification, R0 gets V1.
    return {
      decision: 'ALLOW',
      reason: riskLevel === 'R0' ? 'R0 read/search needs no approval' : 'R1 low-impact write is approved by policy',
      code: 'POLICY_ALLOW'
    };
  }

  return { evaluate, constitution };
}

module.exports = { createPolicyEngine, DEFAULT_CONSTITUTION };
