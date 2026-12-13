'use strict';
// A second process, on purpose.
//
// The persistence tests need a real restart and two real writers. A second object in the same
// process would prove nothing about a grants file or a shared chain, so this file is the process
// they start: it takes a command and a workspace, does one thing, and prints one JSON line.
//
//   node tests/fixtures/worker.js grant  <workspace> '<json spec>'
//   node tests/fixtures/worker.js grants <workspace>
//   node tests/fixtures/worker.js run    <workspace> '<json spec>'
//   node tests/fixtures/worker.js append <workspace> <count>
//   node tests/fixtures/worker.js verify <workspace>
const { createAgent } = require('../../agent/agent');
const { createScriptedApproval } = require('../../agent/approval');
const { createLedger } = require('../../src/ledger');
const { createJournal, statePaths } = require('../../agent/persistence');

const AUTHORITY = { kind: 'human', userId: 'user-wael' };
const command = process.argv[2];
const workspace = process.argv[3];
const payload = process.argv[4];

function print(value) {
  process.stdout.write(JSON.stringify(value) + '\n');
}

function buildAgent(extra) {
  return createAgent(Object.assign({
    userId: 'user-wael',
    workspace,
    out: () => {},
    approval: null,
    env: {},
    mode: 'scripted'
  }, extra || {}));
}

async function main() {
  if (command === 'grant') {
    const spec = JSON.parse(payload);
    const agent = buildAgent();
    const grant = agent.horus.kernel.grantStandingGrant({
      id: spec.id,
      capability: spec.capability,
      actions: spec.actions,
      params: spec.params || {},
      budget: spec.budget,
      expiresAt: new Date(Date.now() + (spec.days || 1) * 24 * 60 * 60 * 1000).toISOString(),
      authority: AUTHORITY
    });
    print({ grant });
    return;
  }

  if (command === 'grants') {
    const agent = buildAgent();
    print({ grants: agent.horus.kernel.listStandingGrants(), restored: agent.horus.kernel.restoredGrants });
    return;
  }

  if (command === 'run') {
    const spec = JSON.parse(payload);
    const agent = buildAgent({ approval: createScriptedApproval({ answers: ['y', 'y', 'y', 'y'] }) });
    const result = await agent.run({
      request: spec.request,
      lang: 'en',
      authority: AUTHORITY,
      unattended: Boolean(spec.capability),
      capability: spec.capability || null
    });
    print({
      status: result.status,
      runId: result.runId,
      executed: result.executed,
      persisted: agent.horus.ledger.verify()
    });
    return;
  }

  if (command === 'append') {
    const count = Number(payload);
    const paths = statePaths(workspace);
    const journal = createJournal({ file: paths.ledger, lock: paths.ledgerLock });
    const ledger = createLedger({ journal });
    for (let i = 0; i < count; i += 1) {
      ledger.append({ type: 'concurrency.probe', actor: 'worker-' + process.pid, data: { i } });
    }
    print({ length: ledger.length, corruption: ledger.corruption });
    return;
  }

  if (command === 'verify') {
    const agent = buildAgent();
    print({ chain: agent.horus.ledger.verify() });
    return;
  }

  throw new Error('unknown worker command: ' + command);
}

main().catch((err) => {
  process.stderr.write(String(err && err.stack ? err.stack : err) + '\n');
  process.exitCode = 1;
});
