'use strict';
// Parameter classification: the other half of the risk decision.
//
// The registry says what a tool is, and that is its floor. This table says what *this call* is,
// read from the tool's own declared parameter schema and from the values themselves. Nothing here
// reads anything a model returned: a plan is data, and the level is computed from the runtime's own
// declarations, so no wording in a request can talk a send down to a read.
//
// Two outcomes, and only two:
//   { ok: true,  level }        a level at or above the tool's floor
//   { ok: false, reason }       the parameters do not read against the schema. The caller fails
//                               closed at the highest level (R4), because a call whose shape nobody
//                               can read is exactly the call nobody should wave through.
const EMAIL_RE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;

// A value against one declared parameter. Returns a reason string when it does not fit.
function valueProblem(spec, value) {
  const declared = spec || {};
  const type = declared.type || 'string';
  if (type === 'string') {
    if (typeof value !== 'string') return 'expected a string';
    if (declared.required && value.trim() === '') return 'empty string';
    if (declared.maxLength && value.length > declared.maxLength) return 'longer than ' + declared.maxLength;
    return null;
  }
  if (type === 'number') {
    if (typeof value !== 'number' || !Number.isFinite(value)) return 'expected a finite number';
    if (typeof declared.min === 'number' && value < declared.min) return 'below ' + declared.min;
    if (typeof declared.max === 'number' && value > declared.max) return 'above ' + declared.max;
    return null;
  }
  if (type === 'boolean') {
    return typeof value === 'boolean' ? null : 'expected a boolean';
  }
  // An unknown declared type cannot be checked, so the call cannot be classified.
  return 'declared type ' + String(type) + ' has no check';
}

// The shape check: the parameters must be a plain object whose keys are exactly the declared ones.
// An undeclared key is not a small thing - it is a value that would reach a handler without anyone
// having classified it, so it fails closed.
function shapeOf(tool, params) {
  if (params === null || typeof params !== 'object' || Array.isArray(params)) {
    return { ok: false, reason: 'parameters are not an object' };
  }
  const declared = (tool && tool.params) || {};
  for (const key of Object.keys(params)) {
    if (!Object.prototype.hasOwnProperty.call(declared, key)) {
      return { ok: false, reason: 'undeclared parameter: ' + key };
    }
  }
  for (const key of Object.keys(declared)) {
    const spec = declared[key] || {};
    const present = Object.prototype.hasOwnProperty.call(params, key) && params[key] !== undefined;
    if (!present) {
      if (spec.required) return { ok: false, reason: 'missing required parameter: ' + key };
      continue;
    }
    const problem = valueProblem(spec, params[key]);
    if (problem) return { ok: false, reason: key + ': ' + problem };
  }
  return { ok: true };
}

// Value rules that are not about shape: what a value of this kind means for this tool. A rule may
// raise the level; none may lower it. A rule that cannot read the value says so, and that fails
// closed like any other unclassified call.
const VALUE_RULES = {
  'email.send': function (params) {
    if (!EMAIL_RE.test(String(params.to || ''))) {
      return { ok: false, reason: 'to is not an address: ' + String(params.to || '').slice(0, 60) };
    }
    return { ok: true };
  },
  'web.search': function (params) {
    if (String(params.query || '').trim() === '') return { ok: false, reason: 'query is empty' };
    return { ok: true };
  }
};

// The one entry point. `tool` is the registry entry, `action` its id, `params` what the plan asked
// for. Returns { ok: true, level: null } when the call is classified and needs no raise.
function classifyParams(tool, action, params) {
  const shape = shapeOf(tool, params);
  if (!shape.ok) return { ok: false, reason: shape.reason };
  const rule = VALUE_RULES[action];
  if (rule) {
    const outcome = rule(params);
    if (!outcome.ok) return { ok: false, reason: outcome.reason };
  }
  return { ok: true, level: null };
}

module.exports = { classifyParams, shapeOf, valueProblem, EMAIL_RE, VALUE_RULES };
