'use strict';
// The run route, end to end: a request typed on the page, a plan the person is shown, a passphrase
// for that stage, a child that runs the same agent code the terminal runs, and a chain that comes
// out the same as the terminal's.
//
// What these tests hold, one each:
//   * the child's token opens the statement route and nothing else, and it cannot ask for another
//     run's statements;
//   * the passphrase is in the child's arguments and environment in no form, read from the child's
//     own account of itself;
//   * a request that needs no approval still goes through assessment and authorization;
//   * the same request from the page and from the terminal leaves the same chain events in the same
//     order.
const a = require('./assert');
const fs = require('fs');
const path = require('path');
const http = require('http');
const { createAgent } = require('../agent/agent');
const { createUiServer } = require('../agent/ui-server');
const humanKey = require('../agent/human-key');
const { stopAll } = require('./daemon-rig');
const { ensureAuthority } = require('../authority/spawn');
const { createRemoteSigner } = require('../agent/remote-signer');
const { composeReport } = require('../agent/report');
const tempWorkspace = require('./tmp').tempWorkspace;

const PASS = 'correct horse battery staple';
const AUTHORITY = { kind: 'human', userId: 'user-wael' };
// A query the bundled corpus answers, so the read-only test sees search results whichever provider
// answers: the defect this guards against only showed up when a search returned something.
const READ_REQUEST = 'search the web for the approval gate and standing grants';
const WRITE_REQUEST = 'search the web for the price of a HORUS licence and email it to sara@example.com';

function request(url, options) {
  const opts = options || {};
  return new Promise((resolve, reject) => {
    const req = http.request(url, { method: opts.method || 'GET', headers: opts.headers || {} }, (res) => {
      let body = '';
      res.setEncoding('utf8');
      res.on('data', (chunk) => { body += chunk; });
      res.on('end', () => {
        let json = null;
        try { json = JSON.parse(body); } catch (err) { json = null; }
        resolve({ status: res.statusCode, body, json });
      });
    });
    req.on('error', reject);
    if (opts.body) req.write(JSON.stringify(opts.body));
    req.end();
  });
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

// A workspace with an enrolled human key and a running authority, which is what both paths need.
function rig() {
  const ws = tempWorkspace('route');
  humanKey.enrolHumanKey({ dir: path.join(ws, 'state'), passphrase: PASS });
  createAgent({
    userId: 'user-wael', workspace: ws, out: () => {}, env: {}, mode: 'scripted', approval: { ask: async () => true }
  });
  return ws;
}

async function eventsFor(ws, taskId) {
  const conn = ensureAuthority({ workspace: ws, stateDir: path.join(ws, 'state') });
  const reply = await conn.client.callOrThrow('chain', { from: 0 });
  return (reply.events || [])
    .filter((e) => e.taskId === taskId)
    .map((e) => e.type);
}

// A terminal run in a workspace of its own: the same agent code, a signer that opens the workspace's
// own human key with the passphrase, and the same request text.
async function terminalRun(ws, text, taskId) {
  const signer = async (fields) => {
    const signed = humanKey.signApproval({
      dir: path.join(ws, 'state'),
      passphrase: PASS,
      operation: fields.operation || 'approve',
      userId: 'user-wael',
      taskId: fields.taskId,
      action: fields.action,
      riskLevel: fields.riskLevel,
      params: fields.params,
      policyVersion: fields.policyVersion,
      steps: fields.steps,
      agentId: fields.agentId,
      capability: fields.capability
    });
    const body = Object.assign({}, signed.statement);
    delete body.signature;
    return { statement: body, signature: signed.signature };
  };
  const agent = createAgent({
    userId: 'user-wael', workspace: ws, out: () => {}, env: {}, mode: 'scripted',
    approval: { ask: async () => true }, signStatement: signer
  });
  return agent.run({ request: text, lang: 'en', authority: AUTHORITY, taskId: taskId || null });
}

// Drive the page's side of a run the way a person would: read the plan, type the passphrase for it,
// and keep doing that until the run ends. Every stage the server shows has to be approved before the
// child moves on, which is the property this loop is here to exercise.
async function driveRun(base, token, taskId, opts) {
  const options = opts || {};
  const approvals = [];
  const approvedSteps = new Set();
  for (let i = 0; i < 300; i += 1) {
    const state = await request(base + '/api/run?taskId=' + taskId, { headers: { 'x-horus-token': token } });
    a.equal(state.status, 200, 'the run state is readable: ' + state.body);
    if (state.json.running === false && state.json.note) return { state: state.json, approvals };
    // A gated step inside a stage is its own approval: the person sees the step with its parameters
    // and types the passphrase for it, the way the terminal prompts at the gate.
    const gate = (state.json.gates || []).find((g) => g.status === 'AWAITING_PERSON');
    if (gate && !approvedSteps.has(gate.digest)) {
      approvedSteps.add(gate.digest);
      if (options.onStep) options.onStep(gate);
      const stepApproval = await request(base + '/api/run/approve-step', {
        method: 'POST',
        headers: { 'x-horus-token': token, 'content-type': 'application/json' },
        body: { taskId, step: gate.step, passphrase: PASS }
      });
      a.equal(stepApproval.status, 200, 'the step is approved: ' + stepApproval.body);
      approvals.push({ stage: 'step', digest: gate.digest, step: gate.step });
    }
    if (state.json.status === 'AWAITING_PERSON' && state.json.shown) {
      const stage = state.json.stage;
      if (!approvals.some((x) => x.stage === stage)) {
        if (options.onPlan) options.onPlan(state.json);
        const approved = await request(base + '/api/run/approve', {
          method: 'POST',
          headers: { 'x-horus-token': token, 'content-type': 'application/json' },
          body: { taskId, stage, passphrase: PASS }
        });
        a.equal(approved.status, 200, 'the stage is approved: ' + approved.body);
        approvals.push({ stage, digest: approved.json.digest, steps: state.json.shown.steps });
      }
    }
    await sleep(100);
  }
  throw new Error('the run did not finish inside the test budget');
}

module.exports = [
  {
    name: 'RUN ROUTE - a report with sources does not claim what they say',
    fn: async () => {
      const results = [
        { title: 'Horus Music distribution pricing', url: 'https://example.org/music', snippet: 'Distribution plans for musicians.' },
        { title: 'AISO Tools', url: 'https://example.org/camera', snippet: 'US$49 per month for one security camera.' }
      ];
      const en = composeReport({ lang: 'en', request: 'search the web for the price of a HORUS licence', query: 'price of a HORUS licence', results, mode: 'scripted' });
      const ar = composeReport({ lang: 'ar', request: 'ابحث عن سعر رخصة هوروس', query: 'سعر رخصة هوروس', results, mode: 'scripted' });
      // The sources are listed, and the report says it did not summarise them.
      a.ok(en.includes('Horus Music distribution pricing'), 'the source titles are in the report');
      a.ok(/No summary was generated/.test(en), 'and it says no summary was generated: ' + en.split('## Summary')[1]);
      a.ok(!/governance|proposing from authorizing|separate proposing/i.test(en), 'no claim the sources did not make');
      a.ok(ar.includes('مفيش خلاصة اتولّدت'), 'the Arabic branch says the same: ' + ar.split('## الخلاصة')[1]);
      a.ok(!/الحوكمة والتشغيل/.test(ar), 'and makes no claim of its own');
      // With no results it still says what happened instead of inventing a summary.
      const empty = composeReport({ lang: 'en', request: 'q', query: 'q', results: [], mode: 'scripted' });
      a.ok(/returned no sources/.test(empty), 'an empty search says it returned nothing');
    }
  },
  {
    name: 'RUN ROUTE - a refused statement stops the step: the child\'s own yes cannot run a tool',
    fn: async () => {
      const ws = rig();
      // A server that refuses every statement, the way the run guard does when a step was not shown
      // to a person. The child's prompt still answers yes; nothing may run because of that.
      const stub = http.createServer((req, res) => {
        res.writeHead(409, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'RUN_STEPS_NOT_SHOWN: refused by this test' }));
      });
      await new Promise((resolve) => stub.listen(0, '127.0.0.1', resolve));
      const where = 'http://127.0.0.1:' + stub.address().port;
      const signer = createRemoteSigner({ url: where, token: 'test-run-token', runId: 'task-refused', deadlineMs: 5000, pollMs: 50 });
      const agent = createAgent({
        userId: 'user-wael', workspace: ws, out: () => {}, env: {}, mode: 'scripted',
        approval: { ask: async () => true }, signStatement: signer
      });
      try {
        const result = await agent.run({ request: WRITE_REQUEST, lang: 'en', authority: AUTHORITY, taskId: 'task-refused' });
        a.equal(result.status, 'REJECTED', 'the run is refused, not completed: ' + JSON.stringify(result.status));
        a.ok(/RUN_STEPS_NOT_SHOWN/.test(String(result.code || result.reason)), 'and it carries the refusal: ' + String(result.code || result.reason));
        const types = await eventsFor(ws, 'task-refused');
        a.ok(!types.includes('tool.executed'), 'no tool ran: ' + types.join(','));
        a.ok(!types.includes('tool.started'), 'no tool was even started: ' + types.join(','));
        const outbox = path.join(ws, 'outbox');
        const files = fs.existsSync(outbox) ? fs.readdirSync(outbox) : [];
        a.equal(files.length, 0, 'nothing reached the outbox');
      } finally {
        await new Promise((resolve) => stub.close(resolve));
        stopAll();
      }
    }
  },
  {
    name: 'RUN ROUTE - the run token opens the statement route and no other, and cannot ask for another run',
    fn: async () => {
      const ws = rig();
      let minted = 0;
      const ui = createUiServer({ workspace: ws, runToken: () => 'run-token-' + (minted += 1) });
      const listening = await ui.listen('127.0.0.1');
      const base = 'http://127.0.0.1:' + listening.port;
      try {
        const first = await request(base + '/api/run', {
          method: 'POST',
          headers: { 'x-horus-token': ui.token, 'content-type': 'application/json' },
          body: { request: READ_REQUEST, lang: 'en' }
        });
        a.equal(first.status, 200, 'the run starts: ' + first.body);
        const second = await request(base + '/api/run', {
          method: 'POST',
          headers: { 'x-horus-token': ui.token, 'content-type': 'application/json' },
          body: { request: READ_REQUEST, lang: 'en' }
        });
        a.equal(second.status, 200, 'a second run starts: ' + second.body);

        // A child that tries any other route with its own token is refused, even a read.
        for (const route of ['/api/ledger', '/api/ping', '/api/queue']) {
          const other = await request(base + route, { headers: { 'x-horus-run-token': 'run-token-1' } });
          a.equal(other.status, 401, 'the run token does not open ' + route + ': ' + other.body);
          a.ok(/BAD_TOKEN/.test(other.body), 'and it is refused as a missing page token: ' + other.body);
        }

        // The page's own token is not accepted on the statement route either: the two credentials are
        // separate, so a page token that leaks into a child still cannot claim a statement.
        const pageTokenHere = await request(base + '/api/run/statement', {
          method: 'POST',
          headers: { 'x-horus-token': ui.token, 'content-type': 'application/json' },
          body: { taskId: first.json.taskId, steps: [] }
        });
        a.equal(pageTokenHere.status, 401, 'the page token is not a run token: ' + pageTokenHere.body);
        a.ok(/RUN_TOKEN_UNKNOWN/.test(pageTokenHere.body), 'and the refusal names the reason: ' + pageTokenHere.body);

        // A child asking for another run's statements is refused, even with a valid run token.
        const crossed = await request(base + '/api/run/statement', {
          method: 'POST',
          headers: { 'x-horus-run-token': 'run-token-1', 'content-type': 'application/json' },
          body: { taskId: second.json.taskId, steps: [{ action: 'web.search', params: { query: 'x' } }] }
        });
        a.equal(crossed.status, 409, 'another run\'s statements are refused: ' + crossed.body);
        a.ok(/RUN_UNKNOWN_TASK/.test(crossed.body), 'and it says the token belongs to another task: ' + crossed.body);
      } finally {
        await ui.close();
        stopAll();
      }
    }
  },
  {
    name: 'RUN ROUTE - a read-only request still goes through assessment and authorization, and finishes',
    fn: async () => {
      // The child is the CLI's code path and searches the live web by default, which this machine does
      // not have. The corpus answers this query, so the run sees real results: that is what makes the
      // "no write nobody asked for" assertion below mean something instead of passing on an empty search.
      const previousProvider = process.env.HORUS_SEARCH_PROVIDER;
      process.env.HORUS_SEARCH_PROVIDER = 'offline';
      const ws = rig();
      const ui = createUiServer({ workspace: ws });
      const listening = await ui.listen('127.0.0.1');
      const base = 'http://127.0.0.1:' + listening.port;
      try {
        const started = await request(base + '/api/run', {
          method: 'POST',
          headers: { 'x-horus-token': ui.token, 'content-type': 'application/json' },
          body: { request: READ_REQUEST, lang: 'en' }
        });
        a.equal(started.status, 200, 'the run starts: ' + started.body);
        const done = await driveRun(base, ui.token, started.json.taskId);
        a.equal(done.approvals.length, 1, 'a read-only request asks the person once: ' + JSON.stringify(done.approvals.map((x) => x.stage)));
        a.ok(!(done.state.note.result.executed || []).includes('files.write'),
          'and it writes no file nobody asked for: ' + JSON.stringify(done.state.note.result.executed));
        // The search really answered: the corpus has this query, so the step executed and did not
        // fail. Without that, "no write" would be true only because there was nothing to write about.
        const chainTypes = await eventsFor(ws, started.json.taskId);
        a.ok(chainTypes.includes('tool.executed'), 'the search step executed: ' + chainTypes.join(','));
        a.ok(!chainTypes.includes('tool.failed'), 'and it did not fail: ' + chainTypes.join(','));
        a.equal(done.state.exitCode, 0, 'the child exited cleanly: ' + JSON.stringify(done.state.note && done.state.note.stderr));
        a.equal(done.state.note.source, 'agent', 'the results are recorded as the agent\'s note');
        a.equal(done.state.note.authority, false, 'and not as the authority\'s');
        a.ok(done.state.note.result, 'the note carries the run\'s result: ' + JSON.stringify(done.state.note.result && done.state.note.result.status));

        const types = await eventsFor(ws, started.json.taskId);
        a.ok(types.includes('plan.assessed') || types.includes('kernel.assessed') || types.some((t) => /assess/.test(t)),
          'the plan was assessed: ' + types.join(','));
        a.ok(types.some((t) => /authorized|capsule/.test(t)), 'and authorized: ' + types.join(','));
        a.ok(!types.includes('approval.granted'), 'a read-only run has no approval step: ' + types.join(','));
      } finally {
        if (previousProvider === undefined) delete process.env.HORUS_SEARCH_PROVIDER;
        else process.env.HORUS_SEARCH_PROVIDER = previousProvider;
        await ui.close();
        stopAll();
      }
    }
  },
  {
    name: 'RUN ROUTE - the passphrase is in no child argument and no child environment',
    fn: async () => {
      const ws = rig();
      const selfDump = path.join(ws, 'child-view.json');
      const previous = process.env.HORUS_RUN_SELFTEST;
      process.env.HORUS_RUN_SELFTEST = selfDump;
      const ui = createUiServer({ workspace: ws });
      const listening = await ui.listen('127.0.0.1');
      const base = 'http://127.0.0.1:' + listening.port;
      try {
        const started = await request(base + '/api/run', {
          method: 'POST',
          headers: { 'x-horus-token': ui.token, 'content-type': 'application/json' },
          body: { request: WRITE_REQUEST, lang: 'en' }
        });
        a.equal(started.status, 200, 'the run starts: ' + started.body);
        await driveRun(base, ui.token, started.json.taskId);
        a.ok(fs.existsSync(selfDump), 'the child wrote down what it can see of itself');
        const view = JSON.parse(fs.readFileSync(selfDump, 'utf8'));
        const argv = view.argv.join(' ');
        const env = JSON.stringify(view.env);
        a.ok(!argv.includes(PASS), 'the passphrase is not in the child\'s arguments: ' + argv);
        a.ok(!env.includes(PASS), 'the passphrase is not in the child\'s environment');
        // And the child really is the child of this run: it carries the run token, which is the proof
        // that this file came from the process the server started.
        a.ok(view.env.HORUS_RUN_TOKEN, 'the child holds a run token');
        a.ok(!JSON.stringify(view.env).includes(ui.token), 'and not the page token');
        // The request travels on stdin, so it is not in the process list either.
        a.ok(!argv.includes('sara@example.com'), 'the request is not in the child\'s arguments: ' + argv);
      } finally {
        if (previous === undefined) delete process.env.HORUS_RUN_SELFTEST;
        else process.env.HORUS_RUN_SELFTEST = previous;
        await ui.close();
        stopAll();
      }
    }
  },
  {
    name: 'RUN ROUTE - the page and the terminal leave the same chain events in the same order',
    fn: async () => {
      // The child is the CLI's own code path, which searches the live web by default. This machine
      // has no network, so both sides are pointed at the bundled offline corpus: the comparison is
      // about the chain the run leaves, not about which search provider answered.
      const previousProvider = process.env.HORUS_SEARCH_PROVIDER;
      process.env.HORUS_SEARCH_PROVIDER = 'offline';
      const terminalWs = rig();
      const pageWs = rig();
      // The same task id on both sides: the pipeline plans two stages under one task id when it is
      // given one, and the comparison is only meaningful if both runs are shaped the same way.
      const terminal = await terminalRun(terminalWs, WRITE_REQUEST, 'task-parity-terminal');
      a.equal(terminal.status, 'COMPLETED', 'the terminal run completed: ' + JSON.stringify(terminal.status));
      const terminalTypes = await eventsFor(terminalWs, 'task-parity-terminal');
      a.ok(terminalTypes.length > 0, 'the terminal run wrote events: ' + terminalTypes.join(','));

      const ui = createUiServer({ workspace: pageWs });
      const listening = await ui.listen('127.0.0.1');
      const base = 'http://127.0.0.1:' + listening.port;
      try {
        const started = await request(base + '/api/run', {
          method: 'POST',
          headers: { 'x-horus-token': ui.token, 'content-type': 'application/json' },
          body: { request: WRITE_REQUEST, lang: 'en' }
        });
        a.equal(started.status, 200, 'the run starts: ' + started.body);
        const done = await driveRun(base, ui.token, started.json.taskId);
        a.ok(done.approvals.length >= 2, 'a search-then-send run asks the person once per stage: ' + done.approvals.length);
        a.equal(done.state.exitCode, 0, 'the child exited cleanly: ' + JSON.stringify(done.state.note && done.state.note.stderr));
        a.ok(done.state.note.result, 'the note carries the result');
        a.equal(done.state.note.result.status, 'COMPLETED', 'the page run completed: ' + JSON.stringify(done.state.note.result.status));

        const pageTypes = await eventsFor(pageWs, started.json.taskId);
        a.equal(pageTypes.join(','), terminalTypes.join(','), 'the same events, in the same order');
      } finally {
        if (previousProvider === undefined) delete process.env.HORUS_SEARCH_PROVIDER;
        else process.env.HORUS_SEARCH_PROVIDER = previousProvider;
        await ui.close();
        stopAll();
      }
    }
  }
];
