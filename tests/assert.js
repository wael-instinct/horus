'use strict';
const assert = require('assert');

function ok(value, message) {
  assert.ok(value, message || 'expected a truthy value');
}
function equal(actual, expected, message) {
  assert.deepStrictEqual(actual, expected, message);
}
function notEqual(actual, expected, message) {
  assert.notDeepStrictEqual(actual, expected, message);
}
async function rejects(fn, codeOrPattern, message) {
  let threw = null;
  try {
    await fn();
  } catch (err) {
    threw = err;
  }
  assert.ok(threw, message || 'expected the call to throw');
  if (codeOrPattern) {
    const text = String(threw.code || '') + ' ' + String(threw.message || '');
    const matches = codeOrPattern instanceof RegExp ? codeOrPattern.test(text) : text.includes(codeOrPattern);
    assert.ok(matches, 'expected error to match ' + codeOrPattern + ', got: ' + text);
  }
  return threw;
}
function throws(fn, codeOrPattern, message) {
  let threw = null;
  try {
    fn();
  } catch (err) {
    threw = err;
  }
  assert.ok(threw, message || 'expected the call to throw');
  if (codeOrPattern) {
    const text = String(threw.code || '') + ' ' + String(threw.message || '');
    const matches = codeOrPattern instanceof RegExp ? codeOrPattern.test(text) : text.includes(codeOrPattern);
    assert.ok(matches, 'expected error to match ' + codeOrPattern + ', got: ' + text);
  }
  return threw;
}

module.exports = { ok, equal, notEqual, rejects, throws, deepStrictEqual: assert.deepStrictEqual };
