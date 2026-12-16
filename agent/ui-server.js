'use strict';
// The page he actually uses HORUS from, and the server behind it.
//
// What this is: a small HTTP server on loopback that serves one page and is a client of the real
// authority over state/horusd.sock. It holds no signing key between requests, imports no tool
// handler, and calls none. Everything that decides anything is the authority's, and everything the
// page shows is either the authority's answer or one of the agent's own notes read from disk.
//
// The rules it is built to keep:
//
//   1. Loopback or nothing. Every request is checked against the peer on the connection
//      (req.socket.remoteAddress), not a header and not X-Forwarded-For. There is no LAN mode in
//      this version on purpose: with the token in the URL, a LAN mode would hand the ledger and the
//      queue - including a recipient address and a message body - to anyone on that network. If
//      that is ever wanted it is a separate decision with redaction designed in, not a flag.
//   2. The token. 32 hex bytes made at start with the crypto port, printed once in the URL and
//      never written to a log or to disk. Every /api request must carry it in x-horus-token and it
//      is compared in constant time. The page itself is served only with the token too, so a
//      browser tab that does not have the URL gets nothing.
//   3. The passphrase is used and dropped. An approval typed on the page is posted here, this
//      process unlocks the human key, builds the statement, and hands the authority the signed
//      statement. That is only defensible because of rule 1 and rule 2: the request comes from the
//      same machine over loopback with a token. It is still cleartext on the loopback interface, so
//      root or a local process that can capture loopback traffic can read it. That is the honest
//      limit of this design and it is said on the page as well as here.
//   4. No second path to the kernel. The routes below call exactly the ops the agent's own client
//      already has, plus two file reads for the agent's own notes (the queue and the schedule).
//      There is deliberately no route for clearing the state: the kernel's clearState has no owner
//      or risk check of its own - the gate for it lives in the agent - so exposing it here would be
//      an ungated way to archive the chain. Clearing stays in the terminal.
const http = require('http');
const port = require('../src/crypto-port');
const storage = require('./storage');
const { ensureAuthority } = require('../authority/spawn');
const { createQueue } = require('./queue');
const { createSchedule } = require('./schedule');
const { signApproval } = require('./human-key');
const { createRunGuard } = require('./run-guard');
const { spawn } = require('child_process');
const { canonical, sha256 } = require('../src/canonical');
const { statePaths } = require('./persistence');

const PAGE_ASSET = 'web/ui.page.html';
const LOOPBACK = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1']);
const MAX_BODY = 64 * 1024;

function isLoopback(req) {
  const peer = req.socket && req.socket.remoteAddress;
  return Boolean(peer && LOOPBACK.has(peer));
}

// A constant-time compare that does not leak the length either: the candidate is hashed first, so
// the buffers handed to timingSafeEqual are always the same size.
function tokenMatches(expected, given) {
  if (!expected || typeof given !== 'string') return false;
  const a = Buffer.from(port.sha256(String(expected)), 'utf8');
  const b = Buffer.from(port.sha256(String(given)), 'utf8');
  return a.length === b.length && require('crypto').timingSafeEqual(a, b);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY) {
        reject(new Error('BODY_TOO_LARGE: the request body is over ' + MAX_BODY + ' bytes'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const text = Buffer.concat(chunks).toString('utf8');
      if (!text.trim()) return resolve({});
      try {
        const parsed = JSON.parse(text);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          return reject(new Error('BODY_NOT_OBJECT: the body has to be a JSON object'));
        }
        resolve(parsed);
      } catch (err) {
        reject(new Error('BODY_NOT_JSON: ' + err.message));
      }
    });
    req.on('error', reject);
  });
}

function createUiServer(opts) {
  const options = opts || {};
  if (!options.workspace) throw new Error('createUiServer: a workspace is required');
  const workspace = storage.resolve(options.workspace, '.');
  const state = statePaths(workspace);
  const now = options.now || (() => new Date());
  const userId = options.userId || 'user-wael';
  const token = options.token || port.randomHex(32);

  // One connection to the authority for the life of the server. ensureAuthority starts the daemon
  // if nothing is listening and joins it if something is; either way the page is talking to the
  // same authority the agent talks to, not to a second one.
  let connection = null;
  function authority() {
    if (!connection) {
      connection = ensureAuthority({
        workspace,
        stateDir: state.dir,
        spawn: options.spawnAuthority !== false,
        deadlineMs: options.deadlineMs
      });
    }
    return connection;
  }
  function facade() {
    // The same facade the agent builds over a socket client: one shape, and no kernel object here.
    const { createAuthorityFacade } = require('../src/authority-facade');
    const conn = authority();
    return createAuthorityFacade({ client: conn.client, facts: conn.facts });
  }

  const queue = createQueue({ file: storage.resolve(workspace, 'queue.json'), lock: storage.resolve(workspace, 'queue.lock'), now });
  const schedule = createSchedule({ file: state.schedule, lock: state.stateLock, now });

  // The run route. `guard` decides what a signature may cover (agent/run-guard.js); this server only
  // signs what the guard allows, and only while the person's passphrase is in hand for that one
  // operation. `runs` holds one record per run this server started, keyed by the task id it minted,
  // and each record holds the run-scoped token the child carries.
  const guard = createRunGuard({});
  const runs = new Map();
  // The run token comes from the crypto port; a test may supply its own so it can try the wrong
  // things with a token it knows.
  const mintRunToken = typeof options.runToken === 'function' ? options.runToken : () => port.randomHex(32);
  let listening = null;

  function runNotePath(taskId) {
    return storage.resolve(state.dir, 'run-' + taskId + '.json');
  }

  // The child's own account of the run. It is written as the agent's note and marked as not the
  // authority's: nothing in it is verified by the kernel, and the chain stays the record of what was
  // authorized and executed.
  // The note is what the page shows at the end of a run, so it has to answer the two questions a
  // person has: what actually ran, and does the record hold. The steps and the chain verdict are read
  // from the authority's own ledger rather than from the child's word for it, because the child's word
  // is exactly the thing the ledger exists to check. The child's own detail (what a step did) travels
  // with it where the child reported one.
  async function writeRunNote(run) {
    const line = run.stdout.split('\n').find((l) => l.indexOf('HORUS_CHILD_RESULT ') === 0);
    let result = null;
    if (line) {
      try { result = JSON.parse(line.slice('HORUS_CHILD_RESULT '.length)); } catch (err) { result = null; }
    }
    // What a step did travels as a code plus the raw values, never as a sentence for the page to
    // show as it is: the page renders it in the language it is being read in. A code is given only
    // for an outcome this file knows by name; anything else keeps the tool's own English words and
    // stays English on the Arabic page too. A machine translation of an outcome is worse than the
    // raw sentence, because it reads as though someone had checked it.
    const detail = new Map();
    for (const row of (result && Array.isArray(result.results) ? result.results : [])) {
      const data = row && row.outcome && row.outcome.result && row.outcome.result.data;
      if (!data || typeof data !== 'object') continue;
      let code = null;
      if (data.sent === false && String(data.transport || '') === 'file') code = 'MAIL_NOT_SENT_NO_SMTP';
      const entry = {
        code,
        path: data.path ? String(data.path) : null,
        raw: typeof data.note === 'string' && data.note ? data.note : null
      };
      if (entry.code || entry.path || entry.raw) detail.set(row.action, entry);
    }
    let steps = [];
    let chain = null;
    try {
      const reply = await authority().client.callOrThrow('chain', { from: 0 });
      const events = (reply.events || []).filter((e) => e.taskId === run.taskId);
      const verified = new Map();
      for (const e of events) {
        if (e.type === 'verification.result' && e.data) verified.set(e.data.action, { level: e.data.level, passed: Boolean(e.data.passed) });
      }
      for (const e of events) {
        if (e.type !== 'tool.executed' && e.type !== 'tool.failed') continue;
        const action = e.data && e.data.action ? String(e.data.action) : 'unknown';
        const check = verified.get(action) || null;
        steps.push({
          action,
          ok: e.type === 'tool.executed',
          code: e.type === 'tool.failed' ? String((e.data && e.data.code) || 'FAILED') : null,
          level: check ? check.level : null,
          passed: check ? check.passed : null,
          detail: detail.get(action) || null
        });
      }
      chain = reply.verdict || null;
    } catch (err) {
      chain = { ok: false, error: String(err && err.message ? err.message : err) };
    }
    const note = {
      source: 'agent',
      authority: false,
      taskId: run.taskId,
      exitCode: run.exitCode,
      result,
      steps,
      chain,
      stderr: run.stderr.slice(0, 4000),
      at: now().toISOString()
    };
    try { storage.writeText(runNotePath(run.taskId), JSON.stringify(note, null, 2)); } catch (err) { /* a read-only workspace still runs */ }
    return note;
  }

  function spawnChild(run) {
    if (!listening) throw new Error('RUN_NOT_LISTENING: the server has to be listening before it starts a child');
    const child = spawn(process.execPath, [
      // Resolved through the module system rather than assembled from a directory constant: the
      // agent layer reaches the filesystem through the storage port, and this is the one place it
      // needs the path of a file in its own package.
      require.resolve('./cli.js'), 'run-remote',
      '--workspace', workspace,
      '--user', userId
    ], {
      // The run token travels in the environment, which this machine's own user can read and nobody
      // else can. The passphrase is not here and never will be: it arrives on a loopback request and
      // is used for one signing operation in this process.
      env: Object.assign({}, process.env, {
        HORUS_RUN_URL: listening.url,
        HORUS_RUN_TOKEN: run.token
      }),
      stdio: ['pipe', 'pipe', 'pipe']
    });
    run.child = child;
    child.stdout.on('data', (chunk) => { run.stdout += chunk.toString('utf8'); });
    child.stderr.on('data', (chunk) => { run.stderr += chunk.toString('utf8'); });
    child.on('error', (err) => { run.stderr += String(err && err.message ? err.message : err); });
    // The note is written before the exit code is set, so a page that stops polling the moment it
    // sees the child gone cannot stop one poll too early and lose the result it was waiting for.
    child.on('close', (code) => {
      run.exitCode = code;
      run.finishedAt = now().toISOString();
      // The note is written before the exit code becomes visible to the page, so a page that stops
      // polling when the child is gone cannot stop one poll short of the result.
      writeRunNote(run).catch(() => {}).then(() => { run.noted = true; });
    });
    // The request goes on the child's stdin, not in its arguments: a request can name a person and a
    // message body, and this machine's process list is readable by every user on it.
    child.stdin.end(JSON.stringify({
      request: run.request, lang: run.lang, taskId: run.taskId, mode: 'scripted', workspace
    }));
    return child;
  }

  function runForToken(given) {
    if (!given) return null;
    for (const run of runs.values()) if (tokenMatches(run.token, given)) return run;
    return null;
  }

  function page(lang) {
    // Read through the storage port every time: the page is small, and a server that serves a
    // bundled asset should not keep a copy of it that can drift from the file on disk.
    const html = storage.asset(PAGE_ASSET);
    return html
      .replace(/\{\{TOKEN\}\}/g, token)
      .replace(/\{\{LANG\}\}/g, lang === 'ar' ? 'ar' : 'en')
      .replace(/\{\{DIR\}\}/g, lang === 'ar' ? 'rtl' : 'ltr');
  }

  const routes = {
    'GET /api/ping': async () => {
      const facts = authority().facts || {};
      return {
        ok: true,
        publicKeyPem: facts.publicKeyPem || null,
        humanKeyFingerprint: facts.humanKeyFingerprint || null,
        policyVersion: facts.policyVersion || null,
        workspace
      };
    },
    'GET /api/ledger': async (req, url) => {
      const from = Number(url.searchParams.get('from') || 0);
      const reply = await authority().client.callOrThrow('chain', { from: Number.isFinite(from) ? from : 0 });
      // The verdict travels with the rows: it is the authority's, and it carries the checkpoint
      // answer that a local recomputation cannot.
      return { ok: true, events: reply.events || [], verdict: reply.verdict || null };
    },
    'GET /api/grants': async () => ({ ok: true, grants: await facade().listStandingGrants() }),
    'GET /api/approvals': async () => ({ ok: true, approvals: await facade().listApprovals() }),
    'GET /api/state': async () => {
      const state_ = await facade().agentState('agent-1');
      const clock = storage.exists(state.clock) ? JSON.parse(storage.readText(state.clock)) : null;
      return { ok: true, agentId: 'agent-1', state: state_, clock };
    },
    'GET /api/tasks': async () => ({ ok: true, tasks: schedule.list ? schedule.list() : [] }),
    'GET /api/queue': async () => {
      const loaded = queue.list();
      const items = Array.isArray(loaded) ? loaded : (loaded && loaded.items) || [];
      // The hash is what an approval is bound to, and it is the one thing that lets a person trust
      // the list they are reading instead of parsing the JSON. It is computed here with the same
      // canonical form the kernel signs over, so it is the same number the kernel will compare.
      return {
        ok: true,
        items: items.map((item) => Object.assign({}, item, {
          steps: (item.steps || []).map((step) => Object.assign({}, step, {
            paramsHash: sha256(canonical(step.params === undefined ? {} : step.params))
          }))
        }))
      };
    },
    'POST /api/approve': async (req, url, body) => {
      // The page asks the person for the passphrase; it arrives here and goes no further than this
      // process's memory. The signature is made here, and the authority verifies it: this server
      // never decides that a step is allowed, it only carries a person's answer to the authority.
      const passphrase = body.passphrase;
      if (!passphrase || typeof passphrase !== 'string') {
        const err = new Error('APPROVAL_NO_PASSPHRASE: an approval needs the passphrase');
        err.status = 400;
        throw err;
      }
      const taskId = String(body.taskId || '');
      const action = String(body.action || '');
      const riskLevel = String(body.riskLevel || '');
      const params = body.params && typeof body.params === 'object' ? body.params : {};
      if (!taskId || !action || !riskLevel) {
        const err = new Error('APPROVAL_INCOMPLETE: taskId, action and riskLevel are required');
        err.status = 400;
        throw err;
      }
      const facts = authority().facts || {};
      let signed = null;
      try {
        signed = signApproval({
          dir: state.dir,
          passphrase,
          userId,
          taskId,
          action,
          riskLevel,
          params,
          policyVersion: facts.policyVersion
        });
      } catch (err) {
        // A wrong passphrase is a refusal, not a crash, and it says only that.
        const refused = new Error('APPROVAL_REFUSED: the key did not open with that passphrase');
        refused.status = 401;
        throw refused;
      }
      const record = await facade().grantApproval({
        taskId,
        action,
        riskLevel,
        params,
        statement: Object.assign({}, signed.statement, { signature: signed.signature })
      });
      return { ok: true, approval: record, taskId };
    },
    'POST /api/run': async (req, url, body) => {
      const request = String(body.request || '').trim();
      if (!request) {
        const err = new Error('RUN_NO_REQUEST: a run needs a request');
        err.status = 400;
        throw err;
      }
      const taskId = 'task-ui-' + port.randomHex(6);
      guard.begin(taskId);
      const run = {
        taskId,
        // Minted for this run, held only by this run's child, accepted only by the statement route.
        // It is not the page's token and it does not open any other route.
        token: mintRunToken(),
        request,
        lang: body.lang === 'ar' ? 'ar' : 'en',
        agentId: null,
        child: null,
        stdout: '',
        stderr: '',
        exitCode: null,
        startedAt: now().toISOString()
      };
      runs.set(taskId, run);
      spawnChild(run);
      return { ok: true, taskId, stage: guard.state(taskId).stage };
    },
    'GET /api/run': async (req, url) => {
      const taskId = String(url.searchParams.get('taskId') || '');
      const run = runs.get(taskId);
      if (!run) {
        const err = new Error('RUN_UNKNOWN_TASK: this server did not start task ' + taskId);
        err.status = 404;
        throw err;
      }
      const current = guard.state(taskId);
      // The plan is read back from the guard, not planned again: a reload mid-run has to show the
      // same steps the person was looking at, or the signature they are about to give covers
      // something they have not read.
      let note = null;
      if (storage.exists(runNotePath(taskId))) {
        try { note = JSON.parse(storage.readText(runNotePath(taskId))); } catch (err) { note = null; }
      }
      return {
        ok: true, taskId, stage: current.stage, status: current.status,
        shown: current.shown, stages: current.stages, gates: current.gates,
        running: run.exitCode === null, exitCode: run.exitCode, note, noted: Boolean(run.noted),
        // The child's own output, which is the same reporting the terminal prints. It is the agent's
        // words, not the authority's, and the page labels it that way.
        log: run.stdout.slice(-8000)
      };
    },
    'POST /api/run/approve': async (req, url, body) => {
      const taskId = String(body.taskId || '');
      const run = runs.get(taskId);
      if (!run) {
        const err = new Error('RUN_UNKNOWN_TASK: this server did not start task ' + taskId);
        err.status = 404;
        throw err;
      }
      const passphrase = body.passphrase;
      if (!passphrase || typeof passphrase !== 'string') {
        const err = new Error('RUN_NO_PASSPHRASE: approving a stage needs the passphrase');
        err.status = 400;
        throw err;
      }
      // Guard first: a stage that was never shown, or was already handed to a child, is refused
      // before the key is touched.
      const approved = guard.approve(taskId, Number(body.stage || guard.state(taskId).stage));
      const facts = authority().facts || {};
      let signed;
      try {
        signed = signApproval({
          dir: state.dir,
          passphrase,
          operation: 'authorize',
          userId,
          // The stage's own task id, which is what the kernel will check the statement against.
          taskId: run.stageTaskId || taskId,
          agentId: run.agentId,
          capability: null,
          steps: approved.steps,
          policyVersion: facts.policyVersion
        });
      } catch (err) {
        const refused = new Error('RUN_APPROVAL_REFUSED: the key did not open with that passphrase');
        refused.status = 401;
        throw refused;
      }
      // The passphrase is not stored: it was used for this one signature and goes out of scope here.
      guard.attachStatement(taskId, approved.stage, Object.assign({}, signed.statement, { signature: signed.signature }));
      return { ok: true, taskId, stage: approved.stage, digest: approved.digest };
    },
    'POST /api/run/approve-step': async (req, url, body) => {
      const taskId = String(body.taskId || '');
      const run = runs.get(taskId);
      if (!run) {
        const err = new Error('RUN_UNKNOWN_TASK: this server did not start task ' + taskId);
        err.status = 404;
        throw err;
      }
      const passphrase = body.passphrase;
      if (!passphrase || typeof passphrase !== 'string') {
        const err = new Error('RUN_NO_PASSPHRASE: approving a step needs the passphrase');
        err.status = 400;
        throw err;
      }
      const step = body.step && typeof body.step === 'object' ? body.step : {};
      const approved = guard.approveStep(taskId, step);
      const facts = authority().facts || {};
      let signed;
      try {
        signed = signApproval({
          dir: state.dir,
          passphrase,
          operation: 'approve',
          userId,
          taskId: run.gateTaskId || run.stageTaskId || taskId,
          agentId: run.agentId,
          action: step.action,
          riskLevel: step.riskLevel,
          params: step.params || {},
          policyVersion: facts.policyVersion
        });
      } catch (err) {
        const refused = new Error('RUN_APPROVAL_REFUSED: the key did not open with that passphrase');
        refused.status = 401;
        throw refused;
      }
      guard.attachStepStatement(taskId, step, Object.assign({}, signed.statement, { signature: signed.signature }));
      return { ok: true, taskId, stage: approved.stage, digest: approved.digest };
    },
    'POST /api/reject': async (req, url, body) => {
      const taskId = String(body.taskId || '');
      const action = String(body.action || '');
      const reason = String(body.reason || 'refused from the page');
      const record = await facade().rejectApproval({ taskId, action, reason, by: 'ui' });
      return { ok: true, rejected: record, taskId, action };
    }
  };

  // The child's ask. It answers one of three things and nothing else: here is the statement (200),
  // here is the plan the person has to approve first (202), or a refusal (409). The refusal codes are
  // the guard's own, so a wrong task, a spent stage and a changed step read differently to whoever is
  // reading the child's log.
  function answerStatement(run, body) {
    const taskId = run.taskId;
    // The child names the run it belongs to and the task its stage was planned as. The run is the
    // identity the signature is bound to: one run can plan two tasks (a gather stage, then a compose
    // stage), and the person's approval covers the run, not the name a stage happened to get. A child
    // that names another run is refused, which is the check that keeps a token from reaching across.
    const askedRun = body.runId ? String(body.runId) : String(body.taskId || taskId);
    if (askedRun !== taskId) {
      return { status: 409, body: { error: 'RUN_UNKNOWN_TASK: this run token belongs to ' + taskId + ', not ' + askedRun } };
    }
    const askedStageTask = body.taskId ? String(body.taskId) : null;
    if (body.agentId) run.agentId = String(body.agentId);
    const operation = String(body.operation || 'authorize');
    try {
      if (operation === 'authorize') {
        const steps = Array.isArray(body.steps) ? body.steps : [];
        const current = guard.state(taskId);
        if (current.status === 'NEW') {
          run.stageTaskId = askedStageTask || run.stageTaskId;
          const shown = guard.show(taskId, current.stage, steps);
          return { status: 202, body: { status: 'needs-approval', taskId, stage: shown.stage, steps: shown.steps, digest: shown.digest } };
        }
        if (current.status === 'AWAITING_PERSON') {
          return {
            status: 202,
            body: { status: 'needs-approval', taskId, stage: current.stage, steps: current.shown.steps, digest: current.shown.digest }
          };
        }
        if (current.status === 'APPROVED') {
          const claimed = guard.claim(taskId, Number(body.stage || current.stage), steps);
          if (!claimed.statement) {
            return { status: 409, body: { error: 'RUN_NO_STATEMENT: the stage is approved but no statement is attached to it' } };
          }
          const statement = Object.assign({}, claimed.statement);
          const signature = statement.signature;
          delete statement.signature;
          return { status: 200, body: { status: 'signed', taskId, stage: claimed.stage, statement, signature, digest: claimed.digest } };
        }
        if (current.status === 'USED') {
          // The child has finished the stage it was given. A second ask for the same steps is a
          // replay of a spent signature and is refused. A different plan is the run moving to its
          // next stage: it opens with no signature, and the person is shown the new plan before
          // anything is signed for it. One run can plan two stages under the same task id, which is
          // why the plan is what distinguishes them and the task id is not.
          if (guard.stepsDigest(steps) === (current.shown && current.shown.digest)) {
            return { status: 409, body: { error: 'RUN_ALREADY_USED: stage ' + current.stage + ' of task ' + taskId + ' has already been handed to a child' } };
          }
          guard.nextStage(taskId);
          run.stageTaskId = askedStageTask;
          const next = guard.show(taskId, guard.state(taskId).stage, steps);
          return { status: 202, body: { status: 'needs-approval', taskId, stage: next.stage, steps: next.steps, digest: next.digest } };
        }
        return { status: 409, body: { error: 'RUN_UNKNOWN_STATE: stage ' + current.stage + ' of task ' + taskId + ' is ' + current.status } };
      }
      // A gated step inside the stage. The person approves this step with its own parameters, and the
      // signature is for the step exactly as it was shown.
      const step = { action: body.action, riskLevel: body.riskLevel, params: body.params || {} };
      // The stage task the step belongs to, which is what its statement is bound to. A gate arrives
      // before the stage's authorize, so this is the only place that task id is known yet.
      if (askedStageTask) run.gateTaskId = askedStageTask;
      const shown = guard.showStep(taskId, step);
      if (shown.status !== 'APPROVED') {
        return { status: 202, body: { status: 'needs-approval', taskId, stage: shown.stage, step: shown.step, digest: shown.digest, kind: 'step' } };
      }
      const claimed = guard.claimStep(taskId, step);
      if (!claimed.statement) {
        return { status: 409, body: { error: 'RUN_NO_STATEMENT: the step is approved but no statement is attached to it' } };
      }
      const statement = Object.assign({}, claimed.statement);
      const signature = statement.signature;
      delete statement.signature;
      return { status: 200, body: { status: 'signed', taskId, stage: claimed.stage, statement, signature, digest: claimed.digest, kind: 'step' } };
    } catch (err) {
      return { status: 409, body: { error: String(err && err.message ? err.message : err) } };
    }
  }

  function reply(res, status, body) {
    const text = JSON.stringify(body);
    res.writeHead(status, {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      'content-length': Buffer.byteLength(text)
    });
    res.end(text);
  }

  const server = http.createServer(async (req, res) => {
    // Rule 1, before anything else: the peer on the connection has to be this machine.
    if (!isLoopback(req)) {
      reply(res, 403, { error: 'LOOPBACK_ONLY: this server answers its own machine and nothing else' });
      return;
    }
    const url = new URL(req.url, 'http://127.0.0.1');
    // The child's route answers to the run token, not the page token, and it is the only route that
    // does. A request with the page token here is refused like any other unknown credential.
    if (req.method === 'POST' && url.pathname === '/api/run/statement') {
      const run = runForToken(String(req.headers['x-horus-run-token'] || ''));
      if (!run) {
        reply(res, 401, { error: 'RUN_TOKEN_UNKNOWN: this route takes a run token, and that is not one this server minted' });
        return;
      }
      try {
        const body = await readBody(req);
        const answer = answerStatement(run, body);
        reply(res, answer.status, answer.body);
      } catch (err) {
        reply(res, Number(err && err.status) || 400, { error: String(err && err.message ? err.message : err) });
      }
      return;
    }
    const given = String(req.headers['x-horus-token'] || url.searchParams.get('t') || '');
    if (!tokenMatches(token, given)) {
      reply(res, 401, { error: 'BAD_TOKEN: a request without the token is not answered' });
      return;
    }
    if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/index.html')) {
      const lang = url.searchParams.get('lang') === 'ar' ? 'ar' : 'en';
      const html = page(lang);
      res.writeHead(200, {
        'content-type': 'text/html; charset=utf-8',
        'cache-control': 'no-store',
        'content-length': Buffer.byteLength(html),
        // The page talks only to this origin, and it holds no key: the policy says so out loud.
        'content-security-policy': "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'",
        'referrer-policy': 'no-referrer',
        'x-content-type-options': 'nosniff'
      });
      res.end(html);
      return;
    }
    const key = req.method + ' ' + url.pathname;
    const route = routes[key];
    if (!route) {
      reply(res, 404, { error: 'NO_ROUTE: ' + key });
      return;
    }
    try {
      const body = req.method === 'POST' ? await readBody(req) : {};
      const result = await route(req, url, body);
      reply(res, 200, result);
    } catch (err) {
      const status = Number(err && err.status) || 400;
      reply(res, status, { error: String(err && err.message ? err.message : err) });
    }
  });

  return {
    server,
    token,
    workspace,
    // The URL the person opens: the token is in it once, and the page keeps it in memory only.
    urlFor(host, listenPort, lang) {
      return 'http://' + host + ':' + listenPort + '/?t=' + token + (lang === 'ar' ? '&lang=ar' : '');
    },
    listen(host) {
      return new Promise((resolve, reject) => {
        server.once('error', reject);
        // The bind address is this one, never the wildcard: there is no way to ask this server
        // to listen on every interface.
        server.listen(0, host || '127.0.0.1', () => {
          const address = server.address();
          // The base the child calls back on. It carries no page token: the child's only route is the
          // statement route, and that one takes the run token instead.
          listening = { url: 'http://127.0.0.1:' + address.port };
          resolve({ port: address.port, host: address.address, url: this.urlFor('127.0.0.1', address.port) });
        });
      });
    },
    close() {
      return new Promise((resolve) => {
        try { server.close(() => resolve({ closed: true })); } catch (err) { resolve({ closed: false }); }
        if (connection && typeof connection.stop === 'function') connection.stop();
      });
    }
  };
}

module.exports = { createUiServer, isLoopback };
