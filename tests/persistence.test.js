'use strict';
// What has to survive the process, tested with real processes.
//
// Four claims, and each one is checked by starting node again rather than by building a second
// object in the same memory: a grant created today holds tomorrow; the ledger is one chain across
// runs; an edit in an earlier run is caught; and two runs at the same time do not interleave into
// a broken chain.
const a = require('./assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { spawn } = require('child_process');
const { createAgent } = require('../agent/agent');
const { createScriptedApproval } = require('../agent/approval');
const { createLedger, verifyChain } = require('../src/ledger');
const { createJournal, statePaths } = require('../agent/persistence');
const { humanKeyOptions } = require('./human');

const AUTHORITY = { kind: 'human', userId: 'user-wael' };
const EN_REQUEST = 'search for AI agent governance, write a report and email it to demo@example.com';
const ROOT = path.join(__dirname, '..');
const WORKER = path.join(__dirname, 'fixtures', 'worker.js');
const { ensureAuthority, stopAuthority } = require('./daemon-rig');

// The temp workspace is created and remembered by tests/tmp.js, which removes it on exit.
const tempWorkspace = require('./tmp').tempWorkspace;

function makeAgent(workspace, extra) {
  const lines = [];
  const agent = createAgent(Object.assign({
    userId: 'user-wael',
    workspace,
    out: (line) => lines.push(String(line)),
    approval: createScriptedApproval({ answers: ['y', 'y', 'y', 'y'] }),
    env: {},
    mode: 'scripted'
  }, humanKeyOptions(), extra || {}));
  return { agent, lines, text: () => lines.join('\n') };
}

async function runWorker(args) {
  await ensureAuthority(args[1]);
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [WORKER].concat(args), { cwd: ROOT });
    let out = '';
    let err = '';
    child.stdout.on('data', (chunk) => { out += chunk; });
    child.stderr.on('data', (chunk) => { err += chunk; });
    child.on('error', reject);
    child.on('close', (code) => {
      const line = out.split('\n').filter((row) => row.trim().startsWith('{')).pop();
      resolve({ code, out, err, json: line ? JSON.parse(line) : null });
    });
  });
}

function journalEvents(workspace) {
  const file = statePaths(workspace).ledger;
  if (!fs.existsSync(file)) return [];
  return fs.readFileSync(file, 'utf8')
    .split('\n')
    .filter((line) => line.trim())
    .map((line) => JSON.parse(line));
}

module.exports = [
  {
    name: 'PERSIST - a standing grant created in one process still holds in the next one, with its scope, conditions, budget, spent and expiry',
    fn: async () => {
      const workspace = tempWorkspace();
      const created = await runWorker(['grant', workspace, JSON.stringify({
        id: 'tomorrow-summary',
        capability: 'tomorrow-summary',
        actions: ['web.search', 'files.write', 'email.send'],
        params: { 'email.send': { to: { allow: ['demo@example.com'] }, subject: { any: true }, body: { any: true } } },
        budget: { maxUses: 5, perDay: 1 },
        days: 1
      })]);
      a.equal(created.code, 0, created.err);
      a.equal(created.json.grant.id, 'tomorrow-summary');

      // The authority goes away and comes back: nothing shared but the workspace directory, and the
      // grant has to be on disk for the new one to find it. A second client on a running authority
      // would prove nothing about the file.
      await stopAuthority(workspace);
      const reopened = await runWorker(['grants', workspace]);
      a.equal(reopened.code, 0, reopened.err);
      const grant = reopened.json.grants[0];
      a.ok(grant, 'the grant is there after the restart');
      a.equal(grant.id, 'tomorrow-summary');
      a.equal(grant.capability, 'tomorrow-summary');
      a.equal(grant.actions.join(','), 'web.search,files.write,email.send');
      a.equal(grant.budget.maxUses, 5);
      a.equal(grant.budget.perDay, 1);
      a.equal(grant.spent, 0);
      a.equal(grant.remaining, 5);
      a.equal(grant.params['email.send'].to.allow.join(','), 'demo@example.com');
      a.equal(grant.expiresAt, created.json.grant.expiresAt, 'the expiry is the one that was recorded');
      a.equal(reopened.json.restored.loaded, 1);
      a.equal(reopened.json.restored.refused.length, 0);

      // and it still covers a step: a third process runs the send under it, unattended
      const run = await runWorker(['run', workspace, JSON.stringify({ capability: 'tomorrow-summary', request: EN_REQUEST })]);
      a.equal(run.code, 0, run.err);
      a.equal(run.json.status, 'COMPLETED');
      a.equal(run.json.executed.join(','), 'web.search,files.write,email.send');

      // the spend survived too: a fourth process sees one use, four left
      const after = await runWorker(['grants', workspace]);
      a.equal(after.json.grants[0].spent, 1);
      a.equal(after.json.grants[0].remaining, 4);

      // and the chain that records all of it still verifies
      const verified = await runWorker(['verify', workspace]);
      a.equal(verified.json.chain.ok, true);
      a.ok(verified.json.chain.length > 0);
    }
  },
  {
    name: 'PERSIST - the ledger is one chain across two runs, and the second run\'s export contains the first',
    fn: async () => {
      const workspace = tempWorkspace();
      const first = await makeAgent(workspace).agent.run({ request: EN_REQUEST, lang: 'en', authority: AUTHORITY });
      a.equal(first.status, 'COMPLETED');
      const firstLength = first.chain.length;
      a.ok(firstLength > 10);

      // a different process does the second run
      const second = await runWorker(['run', workspace, JSON.stringify({ request: EN_REQUEST })]);
      a.equal(second.code, 0, second.err);
      a.equal(second.json.status, 'COMPLETED');
      a.ok(second.json.persisted.length > firstLength, 'the chain grew instead of restarting');
      a.equal(second.json.persisted.ok, true);

      const events = journalEvents(workspace);
      a.equal(events.length, second.json.persisted.length, 'one line per event, and every event is in the file');
      a.equal(events.map((e) => e.seq).join(','), events.map((e, i) => i + 1).join(','), 'the sequence runs 1..n with no restart');
      a.equal(verifyChain(events).ok, true);

      const exported = JSON.parse(fs.readFileSync(path.join(workspace, 'runs', second.json.runId, 'ledger.json'), 'utf8'));
      a.equal(exported.events.length, second.json.persisted.length, 'the export of the second run carries the first run too');
      a.equal(exported.events[0].seq, 1);
      a.equal(exported.chain.ok, true);
    }
  },
  {
    name: 'PERSIST - an edit in an earlier run is caught, and a ledger opened on a broken chain refuses every further append',
    fn: async () => {
      const workspace = tempWorkspace();
      await makeAgent(workspace).agent.run({ request: EN_REQUEST, lang: 'en', authority: AUTHORITY });
      const second = await runWorker(['run', workspace, JSON.stringify({ request: EN_REQUEST })]);
      a.equal(second.code, 0, second.err);

      const file = statePaths(workspace).ledger;
      const lines = fs.readFileSync(file, 'utf8').split('\n').filter((line) => line.trim());
      const target = 3;                                  // an event from the FIRST run
      a.ok(lines.length > target + 5);
      const forged = JSON.parse(lines[target - 1]);
      forged.data = Object.assign({}, forged.data, { forged: 'this never happened' });
      lines[target - 1] = JSON.stringify(forged);
      fs.writeFileSync(file, lines.join('\n') + '\n');

      const rows = lines.map((line) => JSON.parse(line));
      const check = verifyChain(rows);
      a.equal(check.ok, false, 'the edit is caught');
      a.equal(check.seq, target, 'at the sequence number it was made at');
      a.equal(check.reason, 'hash_mismatch');

      const journal = createJournal({ file, lock: statePaths(workspace).ledgerLock });
      const ledger = createLedger({ journal });
      a.ok(ledger.corruption, 'a ledger opened on a broken chain knows it is broken');
      a.throws(() => ledger.append({ type: 'anything', data: {} }), 'LEDGER_CORRUPT');
      a.equal(ledger.verify().ok, false);
      a.equal(ledger.list().length, rows.length, 'nothing was appended to it');
    }
  },
  {
    // The other half of the sentence above, which the name used to cover and the test did not: a
    // ledger that is already open checks its tail on append, so an edit in the middle of the chain
    // does not stop it growing. verify() is what catches that edit. This is the documented limit
    // ("a tail deletion ... " and the checkpoint section), written as a test rather than a claim.
    name: 'PERSIST - a live ledger checks its tail, so a mid-chain edit is caught by verify() and not by the next append',
    fn: async () => {
      const workspace = tempWorkspace();
      await makeAgent(workspace).agent.run({ request: EN_REQUEST, lang: 'en', authority: AUTHORITY });
      const file = statePaths(workspace).ledger;
      const journal = createJournal({ file, lock: statePaths(workspace).ledgerLock });
      const ledger = createLedger({ journal });
      a.ok(ledger.verify().ok, 'the chain verifies before the edit');

      const lines = fs.readFileSync(file, 'utf8').split('\n').filter((line) => line.trim());
      const forged = JSON.parse(lines[1]);
      forged.data = Object.assign({}, forged.data, { forged: 'this never happened' });
      lines[1] = JSON.stringify(forged);
      fs.writeFileSync(file, lines.join('\n') + '\n');

      const appended = ledger.append({ type: 'test.live_append', data: { note: 'the chain grew' } });
      a.ok(appended && appended.hash, 'the live ledger still appends: it checks its own tail, not the whole chain');
      a.equal(ledger.verify().ok, false, 'and verify() reports the edit');
      a.equal(ledger.verify().reason, 'hash_mismatch');
    }
  },
  {
    name: 'PERSIST - two processes appending at the same time do not corrupt the chain',
    fn: async () => {
      const workspace = tempWorkspace();
      const [left, right] = await Promise.all([
        await runWorker(['append', workspace, '20']),
        await runWorker(['append', workspace, '20'])
      ]);
      a.equal(left.code, 0, left.err);
      a.equal(right.code, 0, right.err);

      const events = journalEvents(workspace);
      a.equal(events.length, 40, 'every append from both processes is there, and none was lost');
      const check = verifyChain(events);
      a.equal(check.ok, true, 'the chain verifies end to end: ' + JSON.stringify(check));
      a.equal(events.map((e) => e.seq).join(','), events.map((e, i) => i + 1).join(','), 'no duplicate and no missing sequence number');
      a.equal(new Set(events.map((e) => e.hash)).size, 40, 'no two events share a hash');
      a.ok(!fs.existsSync(statePaths(workspace).ledgerLock), 'the lock was released');
    }
  }
];
