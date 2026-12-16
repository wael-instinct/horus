'use strict';
// The mandatory path (section 3), wired together:
// User -> Intent -> Planning -> Authority Kernel [Policy + Risk + Approval] -> Capsule (signed)
//      -> Orchestrator -> Execution Gateway [signature, expiry, revocation, scope, uses, idempotency]
//      -> Tool -> Verification -> User -> Audit Ledger at every step.
// There is no second path. If a component is missing or throws, the task does not run.
const port = require('./crypto-port');
const { createLedger } = require('./ledger');
const { createToolRegistry } = require('./registry');
const { createPolicyEngine } = require('./policy');
const { createRiskEngine } = require('./risk');
const { createAuthorityFacade } = require('./authority-facade');
const { createAuthorityLedger } = require('./authority-ledger');
const { createVerificationEngine } = require('./verification');
const { createExecutionGateway } = require('./gateway');
const { createOrchestrator } = require('./orchestrator');

const { createMemoryService } = require('./memory');
const { createIntentEngine, createPlanningEngine } = require('./intent');
const { TASK_TRANSITIONS, TERMINAL_TASK_STATES, RISK_TABLE } = require('./contracts');
const { traceSteps } = require('./provenance');

// One trace per step, and no invention. A step the caller did not trace gets null, and the kernel
// refuses it when it names a destination: a trace that nobody computed is not a clean one, it is a
// missing one, and the taint check can only refuse what it was actually told about.
function tracesFor(steps, provenance) {
  const supplied = Array.isArray(provenance) ? provenance : [];
  return (steps || []).map((step, index) => supplied[index] || null);
}

function createHorus(opts) {
  const options = opts || {};
  const now = options.now || (() => new Date());
  const userId = options.userId || 'user-wael';
  const registry = options.registry || createToolRegistry();
  // The authority is not built here. Either the caller passes a facade, or it passes a client for
  // the authority process, and that is the only path the node build has. A pipeline with neither is
  // a pipeline that would have to decide its own steps, which is the thing the seam removed.
  const authority = options.authority || (options.authorityClient
    ? createAuthorityFacade({ client: options.authorityClient, facts: options.authorityFacts })
    : null);
  if (!authority) {
    throw new Error('AUTHORITY_REQUIRED: the pipeline needs an authority - a facade, or a client for the daemon. It does not build one.');
  }
  // One chain. When the authority is in this process its ledger is the record; over the seam the
  // agent keeps its own task-state record until the ledger moves with the authority.
  // Over the seam the chain is the authority's and the agent appends and reads through the socket;
  // in this process (the demo and the kernel's own tests) it is the authority's ledger object. One
  // branch, and the demo never takes the socket side: a page has no socket to take it with.
  const ledger = options.ledger || authority.ledger || (options.authorityClient
    ? createAuthorityLedger({ client: options.authorityClient })
    : createLedger({ now, journal: options.journal || null }));
  const policy = options.policy || createPolicyEngine({ registry, constitution: options.constitution });
  const risk = options.risk || createRiskEngine({ registry, overrides: options.riskOverrides });
  const verification = options.verification || createVerificationEngine({ now });
  // The human's signer, when the host has one. The kernel is synchronous; this is where an
  // asynchronous passphrase prompt becomes a statement the kernel can verify.
  const signStatement = typeof options.signStatement === 'function' ? options.signStatement : null;
  const gateway = createExecutionGateway({ registry, authority, ledger, verification, now, store: options.gatewayStore || null });
  // The one handoff: after this the registry can no longer produce a ticket, and the gateway can.
  if (registry && typeof registry.bindGateway === 'function') registry.bindGateway(gateway);
  const orchestrator = createOrchestrator({ gateway, ledger });
  // AOCS is the authority's: it reads the chain and writes agent states. Over the seam the agent
  // asks for a review instead of running one.
  const aocs = authority.aocs;
  const memory = createMemoryService({ now });
  const intentEngine = createIntentEngine();
  const planningEngine = createPlanningEngine();

  const tasks = new Map();

  // A state change is recorded before it is announced, and the record may be a request to the
  // authority, so this is async and every caller awaits it.
  async function transition(task, next, data) {
    const allowed = TASK_TRANSITIONS[task.state] || [];
    if (!allowed.includes(next)) {
      await ledger.append({
        type: 'security.incident', taskId: task.id, actor: 'pipeline',
        data: { incidentType: 'ILLEGAL_STATE_TRANSITION', from: task.state, to: next }
      });
      throw new Error('ILLEGAL_STATE_TRANSITION: ' + task.state + ' -> ' + next);
    }
    const from = task.state;
    task.state = next;
    task.history.push({ from, to: next, at: new Date(now()).toISOString(), data: data || null });
    await ledger.append({ type: 'task.state', taskId: task.id, actor: 'pipeline', data: { from, to: next, detail: data || null } });
    return task.state;
  }

  function getTask(taskId) {
    const task = tasks.get(taskId);
    if (!task) throw new Error('unknown task: ' + taskId);
    return task;
  }

  async function runTask(input) {
    const req = input || {};
    // A caller that will record an approval before the run starts has to know the id it is
    // recording it against, so an id can be handed in. Without one it is made here, as it always
    // was: a caller that does not care never sees a difference.
    const task = {
      id: req.taskId ? String(req.taskId) : 'task-' + port.randomHex(8),
      agentId: req.agentId || 'agent-main',
      request: req.text || '',
      capability: req.capability || null,
      state: null,
      plan: null,
      capsule: null,
      results: [],
      missing: [],
      assessments: [],
      provenance: req.provenance || null,
      history: []
    };
    tasks.set(task.id, task);
    task.state = 'CREATED';
    await ledger.append({ type: 'task.created', taskId: task.id, actor: 'user:' + userId, data: { request: task.request, agentId: task.agentId, capability: task.capability } });

    let intent;
    let plan;
    try {
      if (Array.isArray(req.steps) && req.steps.length > 0) {
        // v0.2: an agent may hand the pipeline a plan it built itself. It is still only a
        // proposal: it goes through the same kernel, the same risk table and the same gate.
        plan = planningEngine.adopt(req.steps);
      } else {
        intent = intentEngine.parse({ text: req.text, to: req.to, path: req.path, content: req.content, subject: req.subject, body: req.body, query: req.query });
        plan = planningEngine.plan(intent);
      }
      if (plan.steps.length === 0) throw new Error('NO_STEPS: the request did not map to any known action');
    } catch (err) {
      await transition(task, 'FAILED', { reason: String(err.message) });
      return { status: 'FAILED', taskId: task.id, reason: String(err.message) };
    }
    task.plan = plan;
    await ledger.append({ type: 'task.planned', taskId: task.id, actor: 'planning-engine', data: { steps: plan.steps.map((s) => ({ action: s.action, params: s.params })) } });
    await transition(task, 'PLANNED');

    // Provenance travels with the plan: what each parameter came from, as the agent computed it
    // from the request and the tool results it had read. The kernel decides what that means.
    //
    // When the caller traced the plan, that trace is used and nothing is added to it. When the
    // caller supplied no plan at all, the pipeline itself built the steps by reading req.text, so
    // the pipeline is the one that can say where each value came from and computes it here from
    // that text. A plan the caller built itself with no trace stays untraced, and the kernel
    // refuses the steps that name a destination.
    const callerBuiltPlan = Array.isArray(req.steps) && req.steps.length > 0;
    let provenance = tracesFor(plan.steps, req.provenance);
    if (req.provenance === undefined && !callerBuiltPlan) {
      provenance = traceSteps(plan.steps, { request: req.text });
    }
    // What the plan was assessed with is what a resume re-assesses with: a task that waited at the
    // gate must not come back to a different answer because its trace was dropped in between.
    task.provenance = provenance;
    const assessment = await authority.assessPlan({
      taskId: task.id, steps: plan.steps, advisory: req.advisory, provenance
    });
    task.assessments = assessment.assessments;

    if (assessment.decision === 'DENY') {
      // Same event the authorize() path writes, so a plan refused at assessment and a plan refused
      // at signing leave the same trace. The code is the denying step's own code, which is how a
      // tainted destination stays distinguishable from an unknown action.
      const denied = assessment.assessments.filter((a) => a.decision === 'DENY');
      const code = denied.length > 0 && denied[0].code ? denied[0].code : 'POLICY_DENY';
      await ledger.append({
        type: 'kernel.refused', taskId: task.id, actor: 'authority-kernel',
        data: { code, denied }
      });
      await transition(task, 'REJECTED', { code });
      return {
        status: 'REJECTED', taskId: task.id, assessments: assessment.assessments,
        code, reason: 'the plan was denied before execution: ' + code
      };
    }
    // A task that carries a capability may be covered by a standing grant, and only the kernel
    // can say so. Let authorize() decide; it throws APPROVAL_REQUIRED if the grant does not cover
    // the step, and that path already lands in PENDING_APPROVAL with the missing list.
    if (assessment.decision === 'NEEDS_APPROVAL' && !task.capability) {
      await transition(task, 'PENDING_APPROVAL', { riskLevel: assessment.riskLevel });
      return {
        status: 'PENDING_APPROVAL',
        taskId: task.id,
        riskLevel: assessment.riskLevel,
        assessments: assessment.assessments,
        gate: assessment.assessments
          .filter((a) => a.decision === 'NEEDS_APPROVAL')
          // The params travel with the gate entry so whoever grants the approval can name the step
          // it covers, and the gate the human reads is the same object the approval is bound to.
          .map((a) => ({ action: a.action, index: a.index, riskLevel: a.riskLevel, approvalKind: a.approvalKind, reason: a.reason, params: a.params }))
      };
    }
    return authorizeAndRun(task, req.authority);
  }

  // `callerAuthority` is the human's authority object for this run; `authority` (the outer name) is
  // the facade. They used to share a name, and the shadowing cost a statement its policy version.
  async function authorizeAndRun(task, callerAuthority) {
    let capsule;
    try {
      // The human's signature names this plan. A run under a standing grant does not need one: the
      // signature is on the grant, and the kernel checks that (signedGrantCovers).
      let statement = null;
      if (!task.capability && typeof signStatement === 'function') {
        const signed = await signStatement({
          operation: 'authorize',
          userId,
          taskId: task.id,
          agentId: task.agentId,
          capability: null,
          steps: task.plan.steps,
          policyVersion: authority.policyVersion
        });
        if (signed && signed.statement) statement = Object.assign({}, signed.statement, { signature: signed.signature });
      }
      capsule = await authority.authorize({
        taskId: task.id,
        agentId: task.agentId,
        steps: task.plan.steps,
        authority: callerAuthority,
        statement,
        capability: task.capability,
        provenance: tracesFor(task.plan.steps, task.provenance),
        maxUses: task.plan.steps.length
      });
    } catch (err) {
      if (err.code === 'APPROVAL_REQUIRED') {
        task.missing = err.missing;
        if (task.state !== 'PENDING_APPROVAL') await transition(task, 'PENDING_APPROVAL', { missing: err.missing });
        return { status: 'PENDING_APPROVAL', taskId: task.id, missing: err.missing, assessments: task.assessments };
      }
      if (task.state === 'PLANNED' || task.state === 'PENDING_APPROVAL') await transition(task, 'REJECTED', { code: err.code || 'AUTHORIZE_FAILED', reason: String(err.message) });
      return { status: 'REJECTED', taskId: task.id, reason: String(err.message), code: err.code || 'AUTHORIZE_FAILED' };
    }
    task.capsule = capsule;
    if (task.state === 'PENDING_APPROVAL') await transition(task, 'AUTHORIZED', { capsuleId: capsule.id });
    else await transition(task, 'AUTHORIZED', { capsuleId: capsule.id });
    return executeTask(task);
  }

  async function executeTask(task) {
    await transition(task, 'EXECUTING');
    const run = await orchestrator.runPlan({ capsule: task.capsule, steps: task.plan.steps });
    task.results = run.results;
    if (!run.ok) {
      const code = run.code || 'FAILED';
      if (code === 'CAPSULE_REVOKED') {
        await transition(task, 'REVOKED', { code });
        return { status: 'REVOKED', taskId: task.id, capsule: task.capsule, results: run.results, reason: run.reason };
      }
      if (code === 'VERIFICATION_FAILED') {
        await transition(task, 'FAILED_VERIFICATION', { code });
        return { status: 'FAILED_VERIFICATION', taskId: task.id, capsule: task.capsule, results: run.results, reason: run.reason };
      }
      await transition(task, 'FAILED', { code, reason: run.reason });
      return { status: 'FAILED', taskId: task.id, capsule: task.capsule, results: run.results, code, reason: run.reason };
    }
    await transition(task, 'VERIFYING');
    const allVerified = run.results.every((r) => r.outcome.ok && r.outcome.verification && r.outcome.verification.passed);
    if (!allVerified) {
      await transition(task, 'FAILED_VERIFICATION', { code: 'VERIFICATION_FAILED' });
      return { status: 'FAILED_VERIFICATION', taskId: task.id, capsule: task.capsule, results: run.results };
    }
    await transition(task, 'COMPLETED');
    return { status: 'COMPLETED', taskId: task.id, capsule: task.capsule, results: run.results };
  }

  async function resumeTask(input) {
    const req = input || {};
    const task = getTask(req.taskId);
    if (TERMINAL_TASK_STATES.includes(task.state)) {
      return { status: task.state, taskId: task.id, reason: 'task is already terminal' };
    }
    if (task.state !== 'PENDING_APPROVAL') {
      return { status: task.state, taskId: task.id, reason: 'task is not waiting for approval' };
    }
    return authorizeAndRun(task, req.authority);
  }

  async function rejectTask(input) {
    const req = input || {};
    const task = getTask(req.taskId);
    if (TERMINAL_TASK_STATES.includes(task.state)) return { status: task.state, taskId: task.id };
    await authority.rejectApproval({ taskId: task.id, action: req.action, reason: req.reason, authority: req.authority });
    await transition(task, 'REJECTED', { reason: req.reason || 'rejected by the owner' });
    return { status: 'REJECTED', taskId: task.id };
  }

  function viewTask(taskId) {
    const t = getTask(taskId);
    return {
      id: t.id, state: t.state, agentId: t.agentId, request: t.request, capability: t.capability,
      plan: t.plan, capsule: t.capsule, assessments: t.assessments,
      results: t.results.map((r) => ({ action: r.action, ok: r.outcome.ok, code: r.outcome.code })),
      history: t.history
    };
  }

  return {
    // `kernel` is the in-process kernel when there is one (the demo and, until they are migrated,
    // the tests), and null over the seam. Nothing in the pipeline's own path uses it.
    userId, ledger, registry, policy, risk, kernel: authority.kernel, verification, gateway,
    orchestrator, aocs, memory, intentEngine, planningEngine,
    authority,
    runTask, resumeTask, rejectTask, viewTask, getTask, RISK_TABLE
  };
}

module.exports = { createHorus };
