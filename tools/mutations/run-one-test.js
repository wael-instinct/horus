'use strict';
// Run one test file, optionally filtered by a substring of the test name, and exit non-zero if any
// selected test fails. Small on purpose: the mutation runner needs a single test, not the suite.
const path = require('path');
const ROOT = path.join(__dirname, '..', '..');
const file = process.argv[2];
const filter = process.argv[3] || '';
const tests = require(path.join(ROOT, 'tests', file));

(async () => {
  let failed = 0;
  let ran = 0;
  for (const test of tests) {
    if (filter && test.name.indexOf(filter) < 0) continue;
    ran += 1;
    try {
      await test.fn();
      console.log('PASS  ' + test.name);
    } catch (err) {
      failed += 1;
      console.log('FAIL  ' + test.name);
      console.log('      ' + String(err && err.message ? err.message : err).split('\n').join('\n      '));
    }
  }
  if (ran === 0) {
    console.log('no test matched "' + filter + '" in ' + file);
    process.exitCode = 2;
    return;
  }
  process.exitCode = failed ? 1 : 0;
})();
