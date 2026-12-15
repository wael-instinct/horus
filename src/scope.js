'use strict';
// One scope language, in one place. Two components check a scope: the Execution Gateway checks a
// capsule's scope before a tool runs, and the Authority Kernel checks a standing grant's scope
// before it treats a pre-authorization as covering a step. Two implementations would drift, and a
// drifting scope check is exactly how an approval quietly covers more than the human granted.
//
// Rule shapes (the same ones the capsule has always used):
//   { allow: [value, ...] }      the value (or every value in the array) must be in the list
//   { allowPrefix: 'runs/' }     a string that must start with the prefix
//   { max: number }              a number that may not exceed the maximum  <- a ceiling
//   { maxLength: number }        a string no longer than the number
//   { any: true }                any value: used where the content cannot be known in advance
//                                (the body of an email), and where the other rules carry the limit

function checkParamScope(rules, params) {
  if (!rules) return { ok: true };
  const input = params || {};
  for (const key of Object.keys(input)) {
    const rule = rules[key];
    if (!rule) return { ok: false, reason: 'parameter ' + key + ' is not covered by the scope' };
    const value = input[key];
    if (Array.isArray(rule.allow)) {
      if (Array.isArray(value)) {
        const bad = value.filter((v) => !rule.allow.includes(v));
        if (bad.length > 0) return { ok: false, reason: 'value(s) outside scope for ' + key + ': ' + bad.join(',') };
      } else if (!rule.allow.includes(value)) {
        return { ok: false, reason: 'value outside scope for ' + key + ': ' + String(value) };
      }
    }
    if (typeof rule.allowPrefix === 'string') {
      if (typeof value !== 'string' || !value.startsWith(rule.allowPrefix)) {
        return { ok: false, reason: 'path outside scope for ' + key + ': ' + String(value) };
      }
      // A prefix is a string test, and "../" walks out of the directory the prefix names. The
      // segment check is what makes the prefix mean the path it looks like it means.
      if (value.split(/[\\/]/).includes('..')) {
        return { ok: false, reason: 'path outside scope for ' + key + ': ' + String(value) + ' contains a .. segment' };
      }
    }
    if (typeof rule.max === 'number' && typeof value === 'number' && value > rule.max) {
      return { ok: false, reason: 'value above scope maximum for ' + key + ': ' + value + ' > ' + rule.max };
    }
    if (typeof rule.maxLength === 'number' && typeof value === 'string' && value.length > rule.maxLength) {
      return { ok: false, reason: 'value longer than the scope allows for ' + key };
    }
    if (rule.any === true) continue;
  }
  return { ok: true };
}

module.exports = { checkParamScope };
