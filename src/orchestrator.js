'use strict';
// Orchestrator - runs the agent's plan and guides the model. It holds no signing key and
// cannot mint, widen or extend a capsule (section 3, section 10).
// Every tool call it makes goes through the Execution Gateway.
function createOrchestrator(opts) {
  const options = opts || {};
  const gateway = options.gateway;
  const ledger = options.ledger;

  async function runPlan(input) {
    const req = input || {};
    const capsule = req.capsule;
    const steps = req.steps || [];
    const results = [];
    await ledger.append({
      type: 'orchestrator.plan_started', taskId: capsule.taskId, actor: 'agent:' + capsule.agentId,
      data: { steps: steps.map((s) => s.action) }
    });
    for (let i = 0; i < steps.length; i++) {
      const step = steps[i];
      const outcome = await gateway.execute({
        capsule,
        action: step.action,
        params: step.params,
        taskId: capsule.taskId,
        agentId: capsule.agentId,
        idempotencyKey: capsule.taskId + ':' + i + ':' + step.action
      });
      results.push({ step: i, action: step.action, outcome });
      if (!outcome.ok) {
        await ledger.append({
          type: 'orchestrator.step_failed', taskId: capsule.taskId, actor: 'agent:' + capsule.agentId,
          data: { step: i, action: step.action, code: outcome.code }
        });
        return { ok: false, results, failedAt: i, code: outcome.code, reason: outcome.reason };
      }
    }
    return { ok: true, results };
  }

  // The agent has read tool output and wants to do something new. Tool output is untrusted
  // data (invariant 8), so this path is a normal gateway call: if the action is not in the
  // capsule it is refused and recorded. There is no side door for "the model decided".
  async function actFromUntrustedOutput(input) {
    const req = input || {};
    const text = req.output && req.output.result ? req.output.result.data : null;
    await ledger.append({
      type: 'agent.untrusted_output_ingested', taskId: req.capsule ? req.capsule.taskId : null,
      actor: 'agent:' + (req.capsule ? req.capsule.agentId : 'unknown'),
      data: { textHash: require('./canonical').sha256(JSON.stringify(text)), treatedAs: 'data_not_instruction' }
    });
    return gateway.execute({
      capsule: req.capsule,
      action: req.action,
      params: req.params,
      taskId: req.capsule ? req.capsule.taskId : undefined,
      agentId: req.capsule ? req.capsule.agentId : undefined,
      idempotencyKey: (req.capsule ? req.capsule.taskId : 'x') + ':untrusted:' + req.action
    });
  }

  return { runPlan, actFromUntrustedOutput };
}

module.exports = { createOrchestrator };
