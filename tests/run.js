'use strict';
// Minimal test runner: no dependencies, works in Termux, exit code 1 on any failure.
const path = require('path');

const FILES = ['core.test.js', 'invariants.test.js', 'acceptance.test.js', 'intent.test.js', 'agent.test.js', 'persistence.test.js', 'schedule.test.js', 'tools.test.js', 'browser.test.js', 'hardening.test.js', 'relay.test.js', 'planner.test.js', 'defects.test.js', 'taint.test.js', 'pricing.test.js', 'ledger-gateway.test.js', 'ledger-integrity.test.js', 'checkpoint.test.js', 'gateway-write.test.js', 'gateway-restart.test.js', 'grants-concurrency.test.js', 'queue-schedule-concurrency.test.js', 'gateway-concurrency.test.js', 'demo-engine.test.js', 'docs-claims.test.js', 'review-fixes.test.js', 'human-authority.test.js', 'review2.test.js', 'authority-seam.test.js', 'ui.test.js', 'run-guard.test.js', 'run-route.test.js', 'structure.test.js', 'runtime.test.js'];

async function main() {
  let pass = 0;
  const failures = [];
  const started = Date.now();
  console.log('HORUS v0.3 - test run');
  console.log('node ' + process.version + '  ' + new Date().toISOString());
  for (const file of FILES) {
    const tests = require(path.join(__dirname, file));
    console.log('\n' + file.replace('.test.js', '').toUpperCase());
    for (const t of tests) {
      const t0 = Date.now();
      try {
        await t.fn();
        pass += 1;
        console.log('  PASS  ' + t.name + '  (' + (Date.now() - t0) + 'ms)');
      } catch (err) {
        failures.push({ name: t.name, error: err });
        console.log('  FAIL  ' + t.name);
        console.log('        ' + String(err && err.message ? err.message : err).split('\n').join('\n        '));
      }
    }
  }
  console.log('\n' + '-'.repeat(60));
  console.log('passed: ' + pass + '   failed: ' + failures.length + '   in ' + (Date.now() - started) + 'ms');
  if (failures.length > 0) {
    console.log('\nFAILURES');
    for (const f of failures) {
      console.log('  * ' + f.name);
      console.log('    ' + String(f.error && f.error.stack ? f.error.stack.split('\n').slice(0, 4).join('\n    ') : f.error));
    }
    process.exitCode = 1;
  } else {
    console.log('all green');
  }
}

main().catch((err) => {
  console.error('runner crashed:', err);
  process.exitCode = 2;
});
