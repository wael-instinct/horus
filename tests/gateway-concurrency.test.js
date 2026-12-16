'use strict';
// Two live gateway processes on one workspace.
//
// The counters that make a capsule single-use (uses, nonces, idempotency keys) are rebuilt from the
// ledger at construction, which covers a restart. It does not cover two processes running at the
// same time: each rebuilds its own copy at boot, and nothing between them is shared afterwards. The
// question this file answers is whether both can execute the same capsule with maxUses 1, and the
// same idempotency key, at the same moment.
//
// The shape mirrors tests/grants-concurrency.test.js: the capsule is issued first, then two real
// node processes build their own gateway and wait for the parent to say go.
const a = require('./assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { spawn } = require('child_process');

const ROOT = path.join(__dirname, '..');
const WORKER = path.join(__dirname, 'fixtures', 'worker.js');
const { ensureAuthority } = require('./daemon-rig');

// The temp workspace is created and remembered by tests/tmp.js, which removes it on exit.
const tempWorkspace = require('./tmp').tempWorkspace;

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
    child.stdin.end('go\n');
  });
}

async function racer(args) {
  await ensureAuthority(args[1]);
  const child = spawn(process.execPath, [WORKER].concat(args), { cwd: ROOT });
  const state = { ready: null, result: null, stderr: '' };
  const waiting = { ready: [], result: [] };
  let buffer = '';
  child.stdout.setEncoding('utf8');
  child.stdout.on('data', (chunk) => {
    buffer += chunk;
    let cut = buffer.indexOf('\n');
    while (cut >= 0) {
      const line = buffer.slice(0, cut).trim();
      buffer = buffer.slice(cut + 1);
      cut = buffer.indexOf('\n');
      if (!line.startsWith('{')) continue;
      const message = JSON.parse(line);
      if (message.ready) {
        state.ready = message;
        waiting.ready.splice(0).forEach((fn) => fn(message));
      } else {
        state.result = message;
        waiting.result.splice(0).forEach((fn) => fn(message));
      }
    }
  });
  child.stderr.setEncoding('utf8');
  child.stderr.on('data', (chunk) => { state.stderr += chunk; });
  const exit = new Promise((resolve) => child.on('close', (code) => resolve(code)));
  return {
    ready: () => (state.ready ? Promise.resolve(state.ready) : new Promise((resolve) => waiting.ready.push(resolve))),
    result: () => (state.result ? Promise.resolve(state.result) : new Promise((resolve) => waiting.result.push(resolve))),
    go: () => { child.stdin.write('go\n'); child.stdin.end(); },
    exit,
    stderr: () => state.stderr
  };
}

async function race(argsList) {
  const workers = [];
  for (const args of argsList) workers.push(await racer(args));
  const deadline = (promise, what) => {
    let timer = null;
    const guard = new Promise((resolve, reject) => {
      timer = setTimeout(() => reject(new Error('timeout waiting for ' + what)), 20000);
    });
    return Promise.race([promise, guard]).finally(() => { if (timer) clearTimeout(timer); });
  };
  await Promise.all(workers.map((w) => deadline(w.ready(), 'ready')));
  workers.forEach((w) => w.go());
  const results = await Promise.all(workers.map((w) => deadline(w.result(), 'result')));
  await Promise.all(workers.map((w) => deadline(w.exit, 'exit')));
  return { results, stderr: workers.map((w) => w.stderr()).join('') };
}

module.exports = [
  {
    name: 'GATEWAY - two live processes cannot both execute one capsule with maxUses 1',
    fn: async () => {
      const ws = tempWorkspace();
      const issued = await runWorker(['gw-issue', ws, JSON.stringify({ maxUses: 1 })]);
      a.ok(issued.json && issued.json.capsule, 'the capsule was issued: ' + JSON.stringify(issued).slice(0, 400));
      const capsule = issued.json.capsule;

      const { results, stderr } = await race([
        ['gw-exec', ws, JSON.stringify({ capsule, key: 'k-race' })],
        ['gw-exec', ws, JSON.stringify({ capsule, key: 'k-race' })]
      ]);
      a.equal(stderr, '', 'no child wrote to stderr: ' + stderr);
      const ran = results.filter((r) => r.ok === true && r.code !== 'ALREADY_EXECUTED');
      a.equal(ran.length, 1, 'exactly one process may execute the capsule; got ' + JSON.stringify(results));
      a.equal(results.filter((r) => r.ok === false || r.code === 'ALREADY_EXECUTED').length, 1,
        'and the other is refused or told it already ran: ' + JSON.stringify(results));
      const counters = JSON.parse(fs.readFileSync(path.join(ws, 'state', 'gateway.json'), 'utf8'));
      a.equal(counters.capsules[capsule.id], 1, 'the counters file records one use: ' + JSON.stringify(counters.capsules));
    }
  },
  {
    // Different keys, one use. This is the capacity question rather than the replay question: the
    // key cannot save it, only the shared use counter can.
    name: 'GATEWAY - two live processes with different keys still spend one use between them',
    fn: async () => {
      const ws = tempWorkspace();
      const issued = await runWorker(['gw-issue', ws, JSON.stringify({ maxUses: 1, taskId: 'task-gw-2' })]);
      const capsule = issued.json.capsule;
      const { results, stderr } = await race([
        ['gw-exec', ws, JSON.stringify({ capsule, key: 'k-a' })],
        ['gw-exec', ws, JSON.stringify({ capsule, key: 'k-b' })]
      ]);
      a.equal(stderr, '', 'no child wrote to stderr: ' + stderr);
      const ran = results.filter((r) => r.ok === true);
      a.equal(ran.length, 1, 'exactly one use between two processes; got ' + JSON.stringify(results));
      a.equal(results.filter((r) => r.code === 'MAX_USES_EXHAUSTED').length, 1,
        'and the other is refused for capacity: ' + JSON.stringify(results));
    }
  },
  {
    // The file is the record, not the process: after both children are gone, the counters say one
    // use, which is what a third process would read.
    name: 'GATEWAY - the counters file is the record a third process reads',
    fn: async () => {
      const ws = tempWorkspace();
      const issued = await runWorker(['gw-issue', ws, JSON.stringify({ maxUses: 2, taskId: 'task-gw-3' })]);
      const capsule = issued.json.capsule;
      await runWorker(['gw-exec', ws, JSON.stringify({ capsule, key: 'k-1' })]);
      const counters = JSON.parse(fs.readFileSync(path.join(ws, 'state', 'gateway.json'), 'utf8'));
      a.equal(counters.capsules[capsule.id], 1, 'one use recorded: ' + JSON.stringify(counters));
      a.ok(counters.nonces[capsule.nonce] === capsule.id, 'and the nonce is bound to the capsule');
      a.ok(counters.idempotency['k-1'], 'and the key is recorded with its time');
    }
  }
];
