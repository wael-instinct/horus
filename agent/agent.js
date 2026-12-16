'use strict';
// One agent, on top of the gate. He takes a request in Arabic or in English, plans it, and then
// every single tool call goes through the Execution Gateway of Core v1. There is no other path to
// a tool in this file: no handler is ever called directly, and the registry refuses a call that
// does not carry a gateway ticket.
//
// The agent proposes. The kernel signs. The gateway checks every call. The ledger records
// everything. If the human says no, the task stops and the refusal is in the ledger.
const { createHorus } = require('../src/pipeline');
const { RISK_TABLE } = require('../src/contracts');
const { verifyChain, createLedger } = require('../src/ledger');
const { canonical, sha256 } = require('../src/canonical');
const port = require('../src/crypto-port');
const storage = require('./storage');
const { createAgentTools } = require('./tools');
const { createSearch } = require('./search');
const { createMailer } = require('./mailer');
const { createModelClient } = require('./model');
const { createQueue } = require('./queue');
const { createScriptedPlanner, createModelPlanner } = require('./planner');
const { statePaths, createJournal, createGrantStore, createApprovalStore, createGatewayStore, createStateTransaction, createNonceStore, rotateLedger } = require('./persistence');
const { createClockGuard } = require('./clock');
const { ensureAuthority } = require('../authority/spawn');
const { createAnchor, checkAnchor } = require('./anchor');
const { createOts } = require('./ots');
const { createSchedule } = require('./schedule');
const { nextDailyAt } = require('./time');
const { t, approvalWord, stepWord, policyReason, errorText, detectLang } = require('./i18n');
const { traceSteps } = require('../src/provenance');

const AGENT_ID = 'agent-horus';

// The state code stays English (it is machine-readable); the gloss is for the person reading.
const STATUS_GLOSS = {
  COMPLETED: { ar: 'خلصت', en: 'done' },
  REJECTED: { ar: 'مرفوضة', en: 'refused' },
  QUEUED: { ar: 'مستنية موافقتك', en: 'waiting for you' },
  FAILED: { ar: 'فشلت', en: 'failed' },
  REFUSED: { ar: 'مرفوضة قبل التنفيذ', en: 'refused before running' }
};

function clip(text, max) {
  const value = String(text === undefined || text === null ? '' : text).replace(/\s+/g, ' ').trim();
  return value.length > max ? value.slice(0, max - 1) + '…' : value;
}

// The enrolled human key, if this workspace has one. The private half is never read here: the agent
// process only ever needs the public key to hand to the kernel, and the signing happens wherever the
// human is (agent/human-key.js, which the CLI wires up).
// Ask the human's signer for a statement over this exact step. The signer is injected: the CLI wires
// it to a passphrase prompt, a test wires it to a key it holds. Nothing here can produce a signature
// on its own, which is the whole point.
async function statementFor(signStatement, ctx) {
  if (typeof signStatement !== 'function') {
    const err = new Error('HUMAN_SIGNATURE_REQUIRED: no human signer is configured, so this approval cannot be granted');
    err.code = 'HUMAN_SIGNATURE_REQUIRED';
    throw err;
  }
  const signed = await signStatement({
    operation: ctx.operation || 'approve',
    userId: ctx.userId,
    taskId: ctx.taskId,
    action: ctx.action,
    riskLevel: ctx.riskLevel,
    params: ctx.params,
    policyVersion: ctx.policyVersion,
    subjectId: ctx.subjectId,
    subject: ctx.subject
  });
  if (!signed || !signed.statement || !signed.signature) {
    const err = new Error('HUMAN_SIGNATURE_REQUIRED: the signer returned no statement');
    err.code = 'HUMAN_SIGNATURE_REQUIRED';
    throw err;
  }
  return { statement: Object.assign({}, signed.statement, { signature: signed.signature }) };
}

function humanKeyFiles(state) {
  const publicPath = storage.resolve(state.dir, 'human-public.pem');
  if (!storage.exists(publicPath)) return null;
  const publicKeyPem = storage.readText(publicPath);
  return { publicKeyPem, fingerprint: port.sha256(publicKeyPem).slice(0, 32) };
}

function createAgent(opts) {
  const options = opts || {};
  const userId = options.userId || 'user-wael';
  const out = options.out || ((line) => console.log(line));
  const env = options.env || (typeof process !== 'undefined' ? process.env : {});
  const workspace = storage.resolve(options.workspace || '.horus-workspace', '.');
  const search = options.search || createSearch({ env });
  const mailer = options.mailer || createMailer({ env });
  const modelClient = options.model || createModelClient({ env });
  // v0.3 - what has to survive the process lives in <workspace>/state/. The core owns no
  // filesystem, so it is handed a journal and a grants store; this is where they are bound.
  const state = options.persist === false ? null : (options.state || statePaths(workspace));
  // The tool layer is told where state/ is, because the read tool has to refuse it: the key file
  // lives there, and a tool that reads any path in the workspace would serve it.
  const tools = createAgentTools({
    workspace, search, mailer, extraTools: options.extraTools,
    stateDir: state ? state.dir : null
  });
  const journal = options.journal || (state
    ? createJournal({ file: state.ledger, lock: state.ledgerLock, now: options.now })
    : null);
  const grantsStore = options.grantsStore || (state
    ? createGrantStore({ file: state.grants, lock: state.stateLock, now: options.now })
    : null);
  // One key for this workspace, not one per process: an export signed today can be checked tomorrow
  // against a public key that already existed.
  // The gateway's counters live on disk too, so two live processes on one workspace cannot both
  // spend one capsule use or run the same idempotency key.
  const gatewayStore = options.gatewayStore || (state ? createGatewayStore({ file: state.gateway, lock: state.stateLock, now: options.now }) : null);
  // Approvals live on disk for the same reason the grants do: a second process on this workspace
  // must see the approval, and a single-use approval must be spendable once across all of them.
  const approvalsStore = options.approvalsStore || (state
    ? createApprovalStore({ file: state.approvals, lock: state.stateLock, now: options.now })
    : null);
  // One transaction for the two files a plan spends from: the approvals and the grants. It takes the
  // grants lock, which is the stricter of the two and already carries the stale-lock rules, so a plan
  // that spends an approval and a grant does both inside one critical section, and an ordinary grant
  // write cannot interleave with it.
  const stateTransaction = options.stateTransaction || (state
    ? createStateTransaction({ lockFile: state.grants + '.lock' })
    : null);
  // The human's public key and the nonces of the statements it signed. Without a key the kernel
  // refuses every approval that needs one, which is the point: no key, no approvals.
  const nonceStore = options.nonceStore || (state
    ? createNonceStore({ file: state.nonces, lock: state.stateLock, now: options.now })
    : null);
  const humanKey = options.humanKey || (state ? humanKeyFiles(state) : null);
  const signStatement = options.signStatement || null;
  // The agent holds no signing key. The authority process does, and this process can only ask it.
  // `authority` is that connection: an injected client in a test, or the daemon this command starts
  // (or joins) for the workspace.
  // A caller that has to build the authority from this agent's own registry (the demo, and the
  // tests that are about the kernel's rules) passes a factory. It is a hook, not a fallback: the
  // node build never sets it, and with it unset the agent asks for a daemon and nothing else.
  const builtAuthority = typeof options.authorityFactory === 'function'
    ? options.authorityFactory(tools.registry, {
      humanPublicKeyPem: humanKey ? humanKey.publicKeyPem : null,
      humanKeyFingerprint: humanKey ? humanKey.fingerprint : null
    }, {
      // The stores and the transaction the agent would have given a daemon, so an authority built
      // in this process is wired the same way: a kernel without its transaction has no rollback,
      // and a test about a failed commit would be testing a kernel the product never builds.
      stateTransaction, grantsStore, approvalsStore, nonceStore, journal,
      // Archiving the journal is a file operation on this workspace. The authority performs it; a
      // factory-built authority needs the same way to do it that bin/horusd binds.
      rotateJournal: () => rotateLedger(workspace)
    })
    : null;
  const authorityConnection = options.authority || builtAuthority
    || (options.authorityClient
      ? { client: options.authorityClient, facts: options.authorityFacts || {}, started: false, stop: () => {} }
      : ensureAuthority({
        workspace,
        stateDir: state ? state.dir : storage.resolve(workspace, 'state'),
        now: options.now,
        humanPublicKeyPem: humanKey ? humanKey.publicKeyPem : null,
        // The authority judges for a user. It has to be the same one this agent acts for, or every
        // statement is refused as STATEMENT_WRONG_USER.
        userId,
        spawn: options.spawnAuthority !== false,
        deadlineMs: options.authorityDeadlineMs
      }));
  if (!authorityConnection) {
    throw new Error('AUTHORITY_REQUIRED: the agent needs an authority process (or a client for one); it does not sign anything itself');
  }
  // What a caller may know about the key: the public half, its fingerprint, and where the public
  // file is. The private half is in the authority process and never reaches this object.
  const authorityPublicPem = (authorityConnection.facts && authorityConnection.facts.publicKeyPem)
    || (builtAuthority && builtAuthority.publicKeyPem)
    || null;
  // The private half never leaves the authority. The public half is written here so a reader with
  // the workspace in hand can check what the authority signed without asking it (design 4b). The
  // daemon writes the same file at start; this is the in-process path's copy of that.
  if (state && authorityPublicPem) {
    const publicPath = storage.resolve(state.dir, 'kernel-public.pem');
    try {
      const current = storage.exists(publicPath) ? storage.readText(publicPath) : null;
      if (current !== authorityPublicPem) storage.writeText(publicPath, authorityPublicPem, { mode: 0o644 });
    } catch (err) { /* a read-only workspace still runs; the key is on the socket */ }
  }
  const kernelKeyInfo = authorityPublicPem
    ? Object.freeze({
      fingerprint: port.sha256(authorityPublicPem).slice(0, 32),
      publicKeyPem: authorityPublicPem,
      publicPath: state ? storage.resolve(state.dir, 'kernel-public.pem') : null
    })
    : null;
  // A caller that handed us a facade gets that facade; a caller that gave us a client (or let us
  // start a daemon) gets a facade built over it. The pipeline takes one or the other, never both.
  const horus = options.horus || (options.authority || builtAuthority
    ? createHorus({
      userId, registry: tools.registry, now: options.now, journal, grantsStore, approvalsStore, gatewayStore,
      stateTransaction, nonceStore, signStatement,
      authority: options.authority || builtAuthority
    })
    : createHorus({
      userId, registry: tools.registry, now: options.now, journal, grantsStore, approvalsStore, gatewayStore,
      stateTransaction, nonceStore, signStatement,
      authorityClient: authorityConnection.client,
      authorityFacts: Object.assign({ now: options.now || (() => new Date()) }, authorityConnection.facts)
    }));
  const queue = options.queue || createQueue({
    file: storage.resolve(workspace, 'queue.json'),
    lock: storage.resolve(workspace, 'queue.lock'),
    now: options.now
  });
  const schedule = options.schedule || (state
    ? createSchedule({ file: state.schedule, lock: state.stateLock, now: options.now })
    : null);
  // The clock guard is what stops a grant's expiry from being extended by moving the device clock.
  const clockGuard = options.clockGuard || (state
    ? createClockGuard({ file: state.clock, now: options.now, toleranceMs: options.clockToleranceMs })
    : null);
  const anchor = options.anchor || createAnchor({ env });
  const ots = options.ots || createOts({ env });
  const approval = options.approval || null;
  // Which channel answered the gate. 'cli' in the terminal, 'browser' in the page, 'queue' when a
  // person approves a queued item later. It is recorded in the ledger, so it must be true.
  const approvalChannel = options.approvalChannel || 'cli';
  // The terminal prints a command that verifies an exported chain. A page has its own verify
  // button, and telling a browser user to run node would be a small lie in the middle of a run.
  const verifyHint = options.verifyHint !== false;
  const agentId = options.agentId || AGENT_ID;
  const runsDir = storage.resolve(workspace, 'runs');
  storage.mkdirp(runsDir);

  function riskOf(action) {
    const tool = tools.registry.get(action);
    return tool ? tool.riskLevel : null;
  }

  function approvalOf(action) {
    const level = riskOf(action);
    return level && RISK_TABLE[level] ? RISK_TABLE[level].approval : 'NONE';
  }

  function choosePlanner(mode) {
    const wanted = mode || options.mode || 'auto';
    if (wanted === 'scripted') return { planner: createScriptedPlanner(), forced: true };
    if (wanted === 'model') {
      if (!modelClient.configured()) throw new Error('MODEL_KEY_MISSING: --model needs HORUS_MODEL_KEY (or OPENAI_API_KEY)');
      return { planner: createModelPlanner({ client: modelClient, registry: tools.registry }), forced: false };
    }
    if (modelClient.configured()) {
      return { planner: createModelPlanner({ client: modelClient, registry: tools.registry }), forced: false };
    }
    return { planner: createScriptedPlanner(), forced: false };
  }

  function modeLine(lang, planner, forced) {
    if (planner.mode === 'model') {
      const info = modelClient.describe();
      return t(lang, 'mode_model', { baseUrl: info.baseUrl, model: info.model });
    }
    return t(lang, forced && modelClient.configured() ? 'mode_forced_scripted' : 'mode_scripted');
  }

  function planLines(lang, steps) {
    const lines = [t(lang, steps.length === 1 ? 'plan_heading_one' : 'plan_heading', { n: steps.length })];
    steps.forEach((step, index) => {
      lines.push(t(lang, 'step_line', {
        i: index + 1,
        action: step.action,
        risk: riskOf(step.action) || '?',
        approval: approvalWord(lang, approvalOf(step.action)),
        why: step.why || stepWord(lang, step.action)
      }));
    });
    return lines;
  }

  // The tool results this run has read, as text a value can be compared against. Search results
  // are the ones that reach a plan today; a file read would be added here with its text.
  function toolTextsFrom(items) {
    const texts = [];
    for (const item of items || []) {
      if (!item) continue;
      if (typeof item === 'string') { texts.push(item); continue; }
      texts.push({
        text: [item.title, item.url, item.snippet, item.text, item.content].filter(Boolean).join(' | '),
        from: item.__from || 'web.search'
      });
    }
    return texts;
  }

  function taintRefusal(run) {
    for (const row of (run && run.assessments) || []) {
      if (row && row.code === 'TAINTED_DESTINATION') return row;
    }
    return null;
  }

  function gateLines(lang, gate, step, traced) {
    const level = gate.riskLevel;
    const kind = gate.approvalKind || approvalOf(gate.action);
    const lines = [
      '',
      t(lang, 'gate_heading'),
      t(lang, 'gate_wants'),
      t(lang, 'gate_action', { action: gate.action, risk: level || '?', approval: approvalWord(lang, kind) })
    ];
    const params = (step && step.params) || {};
    for (const [name, value] of Object.entries(params)) {
      // The literal value, not a summary. A body is long and a body is exactly what a person is
      // agreeing to send, so it is printed in full up to a hard ceiling that is stated in the line
      // rather than silently applied.
      const text = String(value === undefined || value === null ? '' : value);
      const shown = text.length > 4000 ? text.slice(0, 4000) + ' … [' + (text.length - 4000) + ' more characters]' : text;
      lines.push(t(lang, 'gate_param', { name, value: shown }));
      // Where the value came from, printed next to it. A body quoting a page is allowed, but the
      // person approving it should see which part of the message a page wrote.
      const field = traced && traced.fields ? traced.fields[name] : null;
      if (field && field.source === 'tool') {
        lines.push(t(lang, 'gate_param_tainted', { name, source: field.from }));
      }
    }
    lines.push(t(lang, 'gate_params_hash', { hash: sha256(canonical(params)) }));
    lines.push(t(lang, 'gate_why', { why: (step && step.why) || stepWord(lang, gate.action) }));
    const policyText = policyReason(lang, gate.code);
    if (policyText) lines.push(t(lang, 'gate_policy', { reason: policyText, code: gate.code || '' }));
    lines.push(t(lang, 'gate_wait'));
    return lines;
  }

  function detailFor(lang, action, outcome) {
    const data = (outcome && outcome.result && outcome.result.data) || null;
    if (!data) return '';
    if (action === 'web.search') {
      const count = (data.results || []).length;
      const key = count === 1 ? 'results_found_one' : (count === 2 ? 'results_found_two' : 'results_found');
      return t(lang, key, { n: count });
    }
    if (action === 'files.write') return t(lang, 'wrote_file', { path: data.path, bytes: data.bytes });
    if (action === 'files.read') return t(lang, 'read_file', { path: data.path, bytes: data.bytes });
    if (action === 'email.send') {
      // The line has to say which transport ran. "sent" next to a file in a folder would be a lie a
      // person cannot check from the terminal.
      if (data.sent === true) {
        return t(lang, 'sent_mail_smtp', {
          to: data.to,
          messageId: data.messageId,
          server: String(data.response || data.server || '').slice(0, 160)
        });
      }
      return t(lang, 'sent_mail', { to: data.to, messageId: data.messageId });
    }
    return '';
  }

  function resultLines(lang, run) {
    const results = (run && run.results) || [];
    if (results.length === 0) return [];
    const lines = [t(lang, 'executing')];
    results.forEach((row, index) => {
      const outcome = row.outcome || {};
      const verify = outcome.verification && outcome.verification.level ? outcome.verification.level : '-';
      lines.push(t(lang, 'step_result', {
        i: index + 1,
        n: results.length,
        action: row.action,
        status: outcome.ok ? t(lang, 'done_ok') : t(lang, 'done_fail'),
        verify,
        detail: detailFor(lang, row.action, outcome)
      }));
    });
    return lines;
  }

  async function ledgerSummary(lang, runId) {
    // The chain a person should read is the whole one, across every run, not just this process's
    // slice of it, so this asks the journal when there is one.
    const before = await horus.ledger.verify();
    // The export is signed, so the file proves what it says without trusting the machine it came
    // from: the kernel attests the head and length, and anyone with the public key in the file can
    // check it. The attestation event itself lands after this prefix, which is why the export is a
    // prefix of the chain rather than all of it.
    const attestation = await horus.authority.attest({
      what: 'run-export',
      head: before.head,
      length: before.length,
      at: new Date(options.now ? options.now() : Date.now()).toISOString(),
      authority: { kind: 'human', userId }
    });
    const events = await horus.ledger.allEvents();
    const chain = await horus.ledger.verify();
    const file = storage.resolve(runsDir, runId + '/ledger.json');
    storage.writeText(file, JSON.stringify({
      runId,
      exportedAt: new Date().toISOString(),
      chain,
      events,
      attestation
    }, null, 2));
    const lines = [
      '',
      t(lang, 'ledger_line', {
        n: chain.length,
        ok: t(lang, chain.ok ? 'chain_ok' : 'chain_broken'),
        head: String(chain.head || '').slice(0, 16)
      })
    ];
    if (state) lines.push(t(lang, 'ledger_persisted', { path: shownPath(state.ledger) }));
    lines.push(t(lang, verifyHint ? 'ledger_export' : 'ledger_export_plain', { path: shownPath(file) }));
    return lines;
  }

  // Paths in the output are relative to where the command ran, so a transcript is readable.
  function shownPath(file) {
    const cwd = storage.cwd();
    const rel = storage.relative(cwd, file);
    return rel && !rel.startsWith('..') ? rel : file;
  }

  function verifyLedgerFile(file) {
    const parsed = JSON.parse(storage.readText(file));
    const events = Array.isArray(parsed.events) ? parsed.events : [];
    return { chain: verifyChain(events), events, runId: parsed.runId || null };
  }

  // A refusal that names the field, the value and the code, because a person reading the terminal
  // has to be able to see which address was proposed and why it was not allowed.
  function refuseTainted(ctx, run, assessment) {
    const step = (typeof assessment.index === 'number' ? ctx.steps[assessment.index] : null) ||
      ctx.steps.find((s) => s.action === assessment.action) || { params: {} };
    const fields = (assessment.provenance && assessment.provenance.taintedDestinations) || [];
    const values = fields.map((name) => String((step.params || {})[name] === undefined ? '' : step.params[name]));
    out('');
    out(t(ctx.lang, 'tainted_refused', {
      action: assessment.action,
      fields: fields.join(', '),
      values: values.join(' · ')
    }) + ' (TAINTED_DESTINATION)');
    return {
      status: 'REJECTED',
      code: 'TAINTED_DESTINATION',
      taskId: run.taskId,
      results: [],
      assessments: run.assessments || [],
      refusedAction: assessment.action
    };
  }

  async function runInteractiveStage(ctx) {
    const run = await horus.runTask({
      authority: ctx.authority,
      agentId,
      steps: ctx.steps,
      text: ctx.request,
      capability: ctx.capability,
      provenance: ctx.provenance,
      taskId: ctx.taskId || undefined
    });
    const tainted = taintRefusal(run);
    if (tainted) return refuseTainted(ctx, run, tainted);
    if (run.status !== 'PENDING_APPROVAL') {
      for (const line of resultLines(ctx.lang, run)) out(line);
      return run;
    }
    if (!approval) {
      // No channel to ask: the task stays where it is, and says so. Silence is never approval.
      out(t(ctx.lang, 'gate_wait'));
      return run;
    }
    const gates = run.gate || run.missing || [];
    for (const gate of gates) {
      const stepIndex = typeof gate.index === 'number' ? gate.index : ctx.steps.findIndex((s) => s.action === gate.action);
      const step = ctx.steps[stepIndex];
      const traced = (ctx.provenance || [])[stepIndex];
      const lines = gateLines(ctx.lang, gate, step, traced);
      for (const line of lines) out(line);
      out(t(ctx.lang, 'gate_prompt'));
      const yes = await approval.ask({
        lines,
        prompt: t(ctx.lang, 'gate_prompt'),
        action: gate.action,
        riskLevel: gate.riskLevel
      });
      if (!yes) {
        await horus.rejectTask({ taskId: run.taskId, action: gate.action, reason: 'refused at the terminal', authority: ctx.authority });
        out(t(ctx.lang, 'refused'));
        return { status: 'REJECTED', taskId: run.taskId, results: [], refusedAction: gate.action };
      }
      // The human's yes is not enough on its own any more: what grants the approval is a statement
      // signed with the human key, over the exact params printed above.
      const signed = await statementFor(signStatement, {
        userId,
        taskId: run.taskId,
        action: gate.action,
        riskLevel: gate.riskLevel,
        params: gate.params || (step ? step.params : undefined),
        policyVersion: horus.authority.policyVersion
      });
      const record = await horus.authority.grantApproval({
        taskId: run.taskId,
        action: gate.action,
        riskLevel: gate.riskLevel,
        // The approval names the step it covers, from the plan the human just saw printed above.
        params: gate.params || (step ? step.params : undefined),
        statement: signed.statement,
        channel: approvalChannel
      });
      out(t(ctx.lang, 'approved', { id: record.id, channel: approvalChannel }));
    }
    const resumed = await horus.resumeTask({ taskId: run.taskId, authority: ctx.authority });
    for (const line of resultLines(ctx.lang, resumed)) out(line);
    return resumed;
  }

  async function runUnattendedStage(ctx) {
    const coverage = await horus.authority.standingCoverage({
      capability: ctx.capability,
      steps: ctx.steps,
      provenance: ctx.provenance
    });
    const runnable = [];
    const waiting = [];
    ctx.steps.forEach((step, index) => {
      const row = coverage[index];
      if (row.needsApproval && !row.covered) {
        waiting.push({ step, row });
        out(t(ctx.lang, 'coverage_queued', { action: step.action, risk: row.riskLevel || '?' }));
      } else if (row.covered) {
        out(t(ctx.lang, 'coverage_covered', { action: step.action, risk: row.riskLevel || '?', grantId: row.grantId }));
        runnable.push(step);
      } else {
        runnable.push(step);
      }
    });

    let last = null;
    if (runnable.length > 0) {
      const runnableIndex = runnable.map((step) => ctx.steps.indexOf(step));
      last = await horus.runTask({
        authority: ctx.authority,
        agentId,
        steps: runnable,
        text: ctx.request,
        capability: ctx.capability,
        provenance: runnableIndex.map((index) => (ctx.provenance || [])[index]).filter(Boolean),
        taskId: ctx.taskId || undefined
      });
      const tainted = taintRefusal(last);
      if (tainted) return refuseTainted(ctx, last, tainted);
      for (const line of resultLines(ctx.lang, last)) out(line);
      if (last.status === 'PENDING_APPROVAL') {
        // The kernel refused to cover a step we thought was runnable. Fail closed: queue it.
        const gates = last.gate || last.missing || [];
        for (const gate of gates) {
          const step = (typeof gate.index === 'number' ? runnable[gate.index] : null) ||
            runnable.find((s) => s.action === gate.action) || { action: gate.action, params: {} };
          waiting.push({ step, row: gate });
        }
      }
    }

    if (waiting.length > 0) {
      const item = queue.add({
        runId: ctx.runId,
        capability: ctx.capability,
        lang: ctx.lang,
        request: ctx.request,
        steps: waiting.map((row) => ({
          action: row.step.action,
          params: row.step.params,
          why: row.step.why || stepWord(ctx.lang, row.step.action),
          riskLevel: row.row.riskLevel || riskOf(row.step.action),
          approvalKind: row.row.approvalKind || approvalOf(row.step.action)
        })),
        // The trace travels with the entry: an approval given tomorrow runs a plan whose values
        // were traced today, and re-deriving it at approval time would trace them against nothing.
        provenance: waiting.map((row) => {
          const index = ctx.steps.indexOf(row.step);
          return index >= 0 ? (ctx.provenance || [])[index] || null : null;
        })
      });
      await horus.ledger.append({
        type: 'approval.queued',
        taskId: last && last.taskId ? last.taskId : null,
        actor: 'agent:' + agentId,
        data: {
          queueId: item.id,
          capability: ctx.capability,
          steps: item.steps.map((s) => ({ action: s.action, riskLevel: s.riskLevel }))
        }
      });
      out(t(ctx.lang, 'queued_line', { id: item.id }));
      return { status: 'QUEUED', queued: [item], results: (last && last.results) || [] };
    }
    return last || { status: 'NO_STEPS', results: [] };
  }

  async function run(input) {
    if (rotated) {
      return { status: 'REFUSED', code: 'STATE_ROTATED', reason: 'the state was cleared; build a new agent to read the new chain', lang: (input && input.lang) || 'en' };
    }
    const req = input || {};
    const request = String(req.request || '').trim();
    if (!request) throw new Error('NO_REQUEST: a request is required');
    const lang = req.lang && req.lang !== 'auto' ? req.lang : detectLang(request);
    const chosen = choosePlanner(req.mode);
    const planner = chosen.planner;
    const runId = req.runId || 'run-' + port.randomHex(4);
    // An id handed in by the caller is used as-is: it is what an approval recorded before this run
    // is bound to. Without one the pipeline makes its own, as it always did.
    const taskId = req.taskId || null;
    // Fail closed before anything is planned: if the device clock went backwards, every expiry in
    // this workspace is untrustworthy, so the run refuses and says so.
    if (clockGuard) {
      const clock = clockGuard.check();
      if (!clock.ok) {
        out(errorText(lang, clock.reason, 'the device clock is behind ' + clock.highestSeen) + ' (' + clock.reason + ')');
        await horus.ledger.append({
          type: 'clock.refused',
          taskId: null,
          actor: 'agent:' + agentId,
          data: { reason: clock.reason, now: clock.now, highestSeen: clock.highestSeen, behindByMs: clock.behindByMs || null }
        });
        return { status: 'REFUSED', code: clock.reason, lang, runId, clock };
      }
    }
    const authority = req.authority;
    const unattended = Boolean(req.unattended);
    const capability = req.capability || null;
    const overrides = { to: req.to, query: req.query };

    out(modeLine(lang, planner, chosen.forced));
    out(t(lang, 'request', { text: request }));
    if (unattended) out(t(lang, 'unattended_heading', { capability: capability || '?' }));

    if (unattended && !capability) {
      out(errorText(lang, 'NO_CAPABILITY') + ' (NO_CAPABILITY)');
      return { status: 'REFUSED', code: 'NO_CAPABILITY', lang, runId, mode: planner.mode };
    }

    let gathered = [];
    let stage1 = null;
    let stage2 = null;
    // What actually ran in this request, across both stages. A scheduled run has to be able to say
    // so in one line, and the last stage alone is not the whole answer.
    const trace = { executed: [], failed: [] };
    function noteTrace(result) {
      for (const row of (result && result.results) || []) {
        if (row.outcome && row.outcome.ok) trace.executed.push(row.action);
        else trace.failed.push(row.action);
      }
    }
    try {
      stage1 = await planner.plan({ request, lang, runId, phase: 'gather', context: {}, overrides });
      if (stage1.steps.length > 0) {
        out('');
        out(t(lang, 'stage_gather'));
        for (const line of planLines(lang, stage1.steps)) out(line);
        const ctx = {
          lang, steps: stage1.steps, request, authority, capability, runId, taskId,
          provenance: traceSteps(stage1.steps, { request, toolTexts: toolTextsFrom(gathered) })
        };
        const result = unattended ? await runUnattendedStage(ctx) : await runInteractiveStage(ctx);
        noteTrace(result);
        if (result.status === 'REJECTED' || result.status === 'REFUSED') {
          return await finish(lang, runId, planner, result, trace);
        }
        gathered = collectResults(result.results, stage1.steps);
      }

      stage2 = await planner.plan({ request, lang, runId, phase: 'compose', context: { results: gathered }, overrides });
      for (const note of (stage2.notes || [])) {
        if (note === 'MISSING_RECIPIENT') out(errorText(lang, 'MISSING_RECIPIENT') + ' (MISSING_RECIPIENT)');
        else if (note.indexOf('MODEL_RISK_IGNORED') === 0) out(t(lang, 'model_risk_ignored') + ' (' + note + ')');
      }
      if (stage2.steps.length > 0) {
        out('');
        out(t(lang, 'stage_compose'));
        for (const line of planLines(lang, stage2.steps)) out(line);
        const ctx = {
          lang, steps: stage2.steps, request, authority, capability, runId, taskId,
          provenance: traceSteps(stage2.steps, { request, toolTexts: toolTextsFrom(gathered) })
        };
        const result = unattended ? await runUnattendedStage(ctx) : await runInteractiveStage(ctx);
        noteTrace(result);
        return await finish(lang, runId, planner, result, trace);
      }
      if (stage1 && stage1.steps.length === 0) {
        out(t(lang, 'plan_empty') + ' (NO_STEPS)');
        return await finish(lang, runId, planner, { status: 'FAILED', code: 'NO_STEPS', results: [] }, trace);
      }
      return await finish(lang, runId, planner, { status: 'COMPLETED', results: [] }, trace);
    } catch (err) {
      const code = errorCodeOf(err);
      out(errorText(lang, code, String(err && err.message ? err.message : err)) + ' (' + code + ')');
      return await finish(lang, runId, planner, { status: 'FAILED', code, reason: String(err && err.message ? err.message : err), results: [] }, trace);
    }
  }

  function collectResults(results, steps) {
    const collected = [];
    for (const row of results || []) {
      const data = row.outcome && row.outcome.result && row.outcome.result.data;
      if (!data) continue;
      if (Array.isArray(data.results)) {
        // The producing tool rides along, so the trace can name it in the dialog. It is not part
        // of what the page or the report reads: only the provenance code looks at __from.
        for (const item of data.results) collected.push(Object.assign({}, item, { __from: row.action }));
      }
    }
    return collected;
  }

  async function finish(lang, runId, planner, result, trace) {
    const seen = trace || { executed: [], failed: [] };
    out('');
    out(t(lang, 'status_line', { status: result.status + (STATUS_GLOSS[result.status] ? ' · ' + STATUS_GLOSS[result.status][lang] : '') }));
    for (const line of await ledgerSummary(lang, runId)) out(line);
    // One question to whoever holds the chain, and the two answers cannot disagree.
    const verdict = await horus.ledger.verify();
    return Object.assign({}, result, {
      code: result.code || null,
      runId,
      lang,
      mode: planner.mode,
      workspace,
      executed: seen.executed.slice(),
      failedSteps: seen.failed.slice(),
      ledgerLength: verdict.length,
      // The verdict a person reads has to be about the chain, not about this process's memory of it:
      // ledgerSummary prints the same verify(), and the returned result used to disagree with it.
      chain: verdict
    });
  }

  function errorCodeOf(err) {
    const message = String(err && err.message ? err.message : err);
    const match = message.match(/\b([A-Z][A-Z0-9_]{3,})\b/);
    return match ? match[1] : 'FAILED';
  }

  function listQueue() {
    return queue.list('pending');
  }

  async function approveQueued(id, input) {
    const req = input || {};
    // Taking the entry is the decision, and it happens once, under the queue's lock, before any
    // work runs. A second process that approves the same entry at the same moment gets null here
    // and stops, instead of running the same queued task twice.
    const item = queue.take(id, { status: 'approving' }, { expect: ['pending'] });
    if (!item) {
      const existing = queue.get(id);
      if (!existing) throw new Error('QUEUE_UNKNOWN: ' + id);
      throw new Error('QUEUE_TAKEN: ' + id + ' is ' + existing.status + ', not pending; another process has it');
    }
    try {
      const lang = req.lang || item.lang || 'en';
      const steps = item.steps || [];
      out(t(lang, 'queue_item', { id: item.id, capability: item.capability || '-', at: item.createdAt, n: steps.length }));
      for (const line of planLines(lang, steps)) out(line);
      // The parameters are what the person is approving: an action name and a risk level are not
      // enough to judge a send, and an approval that cannot be compared with what ran is not one.
      for (const step of steps) {
        out(t(lang, 'step_params', { params: JSON.stringify(step.params || {}) }));
      }
      const run = await horus.runTask({
        authority: req.authority,
        agentId,
        steps,
        text: item.request || '',
        capability: null,
        provenance: item.provenance || undefined,
        taskId: req.taskId || undefined
      });
      if (run.status !== 'PENDING_APPROVAL') {
        for (const line of resultLines(lang, run)) out(line);
        queue.resolve(id, { status: 'approved', taskId: run.taskId });
        return run;
      }
      for (const gate of (run.gate || run.missing || [])) {
        const gateStep = (typeof gate.index === 'number' ? steps[gate.index] : null) ||
          steps.find((s) => s.action === gate.action) || null;
        const signed = await statementFor(signStatement, {
          userId,
          taskId: run.taskId,
          action: gate.action,
          riskLevel: gate.riskLevel,
          params: gateStep ? gateStep.params : undefined,
          policyVersion: horus.authority.policyVersion
        });
        const record = await horus.authority.grantApproval({
          taskId: run.taskId,
          action: gate.action,
          riskLevel: gate.riskLevel,
          channel: 'queue',
          // The approval is bound to the params that were printed, so a different call cannot run
          // under it and the ledger can be compared with what the person saw.
          params: gateStep ? gateStep.params : undefined,
          statement: signed.statement
        });
        out(t(lang, 'approved', { id: record.id, channel: 'queue' }));
      }
      const resumed = await horus.resumeTask({ taskId: run.taskId, authority: req.authority });
      for (const line of resultLines(lang, resumed)) out(line);
      queue.resolve(id, { status: 'approved', taskId: run.taskId });
      out(t(lang, 'queue_approved', { id }));
      return resumed;
    } catch (err) {
      // The entry is not put back as pending: a run that threw may already have had an effect,
      // and repeating it to be tidy is how a duplicate email happens. It is recorded as failed,
      // with the reason, so it is visible and never silently re-run.
      queue.resolve(id, { status: 'failed', reason: String(err && err.message ? err.message : err) });
      throw err;
    }
  }

  async function denyQueued(id, input) {
    const req = input || {};
    // A denial is a decision too: taken once, under the lock, and never over an entry another
    // process is already approving.
    const item = queue.take(id, { status: 'denied', reason: req.reason || 'denied by the owner' }, { expect: ['pending'] });
    if (!item) {
      const existing = queue.get(id);
      if (!existing) throw new Error('QUEUE_UNKNOWN: ' + id);
      throw new Error('QUEUE_TAKEN: ' + id + ' is ' + existing.status + ', not pending; it cannot be denied now');
    }
    const lang = req.lang || item.lang || 'en';
    await horus.ledger.append({
      type: 'approval.queue_denied',
      taskId: null,
      actor: 'user:' + userId,
      data: { queueId: id, capability: item.capability || null, steps: (item.steps || []).map((s) => s.action) }
    });
    out(t(lang, 'queue_denied', { id }));
    return { id, status: 'denied' };
  }

  async function createStandingGrant(input) {
    const req = input || {};
    const lang = req.lang || 'en';
    try {
      // A standing grant is the widest thing a human can sign: it runs unattended up to its budget.
      // The signature names the exact grant, so what is created is what was signed.
      const signed = await statementFor(signStatement, {
        userId,
        taskId: null,
        action: null,
        riskLevel: null,
        params: null,
        policyVersion: horus.authority.policyVersion,
        operation: 'grant-standing',
        subjectId: req.id,
        subject: {
          id: req.id, capability: req.capability, actions: req.actions, params: req.params,
          budget: req.budget, expiresAt: req.expiresAt
        }
      });
      const grant = await horus.authority.grantStandingGrant({
        id: req.id,
        capability: req.capability,
        actions: req.actions,
        params: req.params,
        budget: req.budget,
        expiresAt: req.expiresAt,
        note: req.note,
        statement: signed.statement
      });
      out(t(lang, 'grant_created', { id: grant.id }));
      out(t(lang, 'grant_heading', { id: grant.id, capability: grant.capability }));
      out(t(lang, 'grant_line', {
        actions: grant.actions.join(', '),
        maxUses: grant.budget.maxUses,
        perDay: grant.budget.perDay === null ? '∞' : grant.budget.perDay,
        expiresAt: grant.expiresAt
      }));
      return grant;
    } catch (err) {
      out(t(lang, 'grant_refused', { reason: String(err.message), code: errorCodeOf(err) }));
      throw err;
    }
  }

  // Clearing the state is an owner action, not a task: it is not a tool the agent can call on its
  // own, and it never destroys the record. The ledger moves to state/archive/<timestamp>.jsonl, the
  // live chain starts again, and its first event names the head it continues from.
  let rotated = false;

  async function clearState(input) {
    const req = input || {};
    const authority = req.authority || null;
    if (!authority || authority.kind !== 'human' || authority.userId !== userId) {
      await horus.ledger.append({
        type: 'state.clear_denied', actor: 'authority-kernel',
        data: { reason: 'only the owner can clear the state', authority: authority ? authority.kind : null }
      });
      return { ok: false, code: 'NOT_OWNER', reason: 'only the owner can clear the state' };
    }
    const assessment = horus.risk.classify({ action: 'state.clear', params: {} });
    if (!assessment || !assessment.level) {
      return { ok: false, code: 'UNKNOWN_RISK', reason: 'the risk table has no level for state.clear' };
    }
    // state.clear is R3: with no channel to ask, there is nobody to say yes, and clearing the
    // state is not something to do on the strength of a risk table row alone.
    if (!approval || typeof approval.ask !== 'function') {
      await horus.ledger.append({ type: 'state.clear_denied', actor: 'authority-kernel', data: { reason: 'no approval channel is configured', riskLevel: assessment.level } });
      return { ok: false, code: 'APPROVAL_UNAVAILABLE', reason: 'clearing the state is R3 and needs an approval channel; none is configured' };
    }
    if (approval && typeof approval.ask === 'function') {
      const lang = req.lang === 'ar' ? 'ar' : 'en';
      const view = {
        lines: [
          '',
          t(lang, 'gate_heading'),
          t(lang, 'gate_wants'),
          t(lang, 'gate_action', { action: 'state.clear', risk: assessment.level, approval: approvalWord(lang, 'EXPLICIT') }),
          t(lang, 'gate_why', { why: lang === 'ar' ? 'السجل بيتأرشف في state/archive وبيبدأ سلسلة جديدة مربوطة بآخر تجزئة' : 'the ledger is archived under state/archive and a new chain starts, linked to the last hash' }),
          t(lang, 'gate_params_hash', { hash: sha256(canonical({ action: 'state.clear' })) }),
          t(lang, 'gate_wait')
        ],
        prompt: t(lang, 'gate_prompt'),
        riskLevel: assessment.level,
        action: 'state.clear',
        approvalKind: 'EXPLICIT'
      };
      const yes = await approval.ask(view);
      if (!yes) {
        // A refusal is recorded on the chain that is still live, because nothing was archived.
        await horus.ledger.append({ type: 'approval.rejected', taskId: null, actor: 'user:' + userId, data: { action: 'state.clear', riskLevel: assessment.level, reason: 'the user refused' } });
        return { ok: false, code: 'REFUSED', reason: 'the user refused' };
      }
    }
    // The record is the authority's, so the clear is the authority's operation: it archives the
    // journal, resets the chain it holds, and writes the first event of the new one naming the head
    // it continues from. An agent that rotated the file itself would leave a running authority
    // believing in a chain the file no longer holds, and the next append it made would carry an old
    // sequence number into a new file.
    const cleared = await horus.authority.clearState({
      riskLevel: assessment.level,
      approvalKind: approval && typeof approval.ask === 'function' ? 'EXPLICIT' : 'NONE',
      approvedBy: approval && typeof approval.ask === 'function' ? { kind: 'human', userId } : null
    });
    rotated = true;
    return Object.assign({}, cleared, {
      riskLevel: assessment.level,
      approvalKind: approval && typeof approval.ask === 'function' ? 'EXPLICIT' : 'NONE',
      approvedBy: approval && typeof approval.ask === 'function' ? { kind: 'human', userId } : null,
      firstEvent: cleared.event || null,
      previousEvents: cleared.previousLength
    });
  }

  return {
    userId,
    agentId,
    workspace,
    state,
    schedule,
    clockGuard,
    anchor,
    ots,
    kernelKeyInfo,
    horus,
    tools,
    queue,
    search,
    mailer,
    modelClient,
    run,
    clearState,
    listQueue,
    approveQueued,
    denyQueued,
    createStandingGrant,
    verifyLedgerFile,
    riskOf,
    approvalOf,
    planLines,
    gateLines,
    resultLines
  };
}

// The next time a daily schedule should fire, in local time. It lives in agent/time.js now, so the
// scheduler and the CLI share one implementation; it is re-exported here because callers and tests
// have always found it on the agent.
module.exports = { createAgent, nextDailyAt, AGENT_ID, clip };
