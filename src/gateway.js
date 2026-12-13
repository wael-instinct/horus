'use strict';
// Execution Gateway - the single point where a tool is called (section 3, section 4).
// On EVERY call it checks, in this order:
//   1. the signature is valid and was made by the Authority Kernel's key
//   2. the capsule has not expired and maxUses is not exhausted
//   3. the capsule is not revoked (live lookup, not a cached copy)
//   4. the action and its parameters are inside allowedActions and scope
//   5. an idempotency key prevents double execution
//   6. any failure refuses the call and records a security incident
const crypto = require('crypto');
const { TICKET } = require('./_gateway-token');
const { validateCapsuleShape, RISK_TABLE } = require('./contracts');
const { canonical, sha256 } = require('./canonical');

function createExecutionGateway(opts) {
  const options = opts || {};
  const registry = options.registry;
  const kernel = options.kernel;                 // used ONLY for publicKey + live isRevoked / isAgentQuarantined
  const kernelPublicKey = options.kernelPublicKey || (kernel && kernel.publicKey);
  const ledger = options.ledger;
  const verification = options.verification;
  const now = options.now || (() => new Date());

  const idempotency = new Map();   // key -> { outcome, at }
  const uses = new Map();          // capsuleId -> count
  const nonces = new Map();        // nonce -> capsuleId

  function refuse(code, detail, ctx) {
    const incident = ledger.append({
      type: 'security.incident',
      taskId: ctx && ctx.taskId ? ctx.taskId : null,
      actor: 'execution-gateway',
      data: {
        incidentType: code,
        action: ctx && ctx.action ? ctx.action : null,
        capsuleId: ctx && ctx.capsuleId ? ctx.capsuleId : null,
        agentId: ctx && ctx.agentId ? ctx.agentId : null,
        detail: detail || null
      }
    });
    ledger.append({
      type: 'gateway.refused',
      taskId: ctx && ctx.taskId ? ctx.taskId : null,
      actor: 'execution-gateway',
      data: {
        code,
        action: ctx && ctx.action ? ctx.action : null,
        capsuleId: ctx && ctx.capsuleId ? ctx.capsuleId : null,
        detail: detail || null,
        incidentSeq: incident.seq
      }
    });
    return { ok: false, code, reason: detail, incidentSeq: incident.seq, replayed: false };
  }

  function checkSignature(capsule) {
    if (!kernelPublicKey) return { ok: false, reason: 'gateway has no kernel public key' };
    const shapeErrors = validateCapsuleShape(capsule);
    if (shapeErrors.length > 0) return { ok: false, reason: 'capsule shape invalid: ' + shapeErrors.join('; ') };
    try {
      const { signature, ...body } = capsule;
      const valid = crypto.verify(
        null,
        Buffer.from(canonical(body), 'utf8'),
        kernelPublicKey,
        Buffer.from(signature, 'base64')
      );
      return valid ? { ok: true } : { ok: false, reason: 'signature does not verify against the Authority Kernel public key' };
    } catch (err) {
      return { ok: false, reason: 'signature verification threw: ' + String(err && err.message) };
    }
  }

  function checkScope(capsule, action, params) {
    const scope = capsule.scope || {};
    const rules = scope.params && scope.params[action];
    if (scope.params && !rules) {
      return { ok: false, reason: 'action ' + action + ' has no scope rules in the capsule' };
    }
    if (!rules) return { ok: true };
    const input = params || {};
    for (const key of Object.keys(input)) {
      const rule = rules[key];
      if (!rule) return { ok: false, reason: 'parameter ' + key + ' is not covered by the capsule scope' };
      const value = input[key];
      if (Array.isArray(rule.allow)) {
        if (Array.isArray(value)) {
          const bad = value.filter((v) => !rule.allow.includes(v));
          if (bad.length > 0) return { ok: false, reason: 'value(s) outside scope for ' + key + ': ' + bad.join(',') };
        } else if (!rule.allow.includes(value)) {
          return { ok: false, reason: 'value outside scope for ' + key + ': ' + String(value) };
        }
      }
      if (typeof rule.allowPrefix === 'string') {
        if (typeof value !== 'string' || !value.startsWith(rule.allowPrefix)) {
          return { ok: false, reason: 'path outside scope for ' + key + ': ' + String(value) };
        }
      }
      if (typeof rule.max === 'number' && typeof value === 'number' && value > rule.max) {
        return { ok: false, reason: 'value above scope maximum for ' + key + ': ' + value + ' > ' + rule.max };
      }
    }
    return { ok: true };
  }

  async function execute(input) {
    const req = input || {};
    const capsule = req.capsule;
    const action = req.action;
    const params = req.params === undefined ? {} : req.params;
    const ctx = {
      taskId: (capsule && capsule.taskId) || req.taskId,
      action,
      capsuleId: capsule && capsule.id,
      agentId: (capsule && capsule.agentId) || req.agentId
    };

    // 1. signature
    const sig = checkSignature(capsule);
    if (!sig.ok) return refuse('SIGNATURE_INVALID', sig.reason, ctx);

    // binding: one capsule, one task, one agent
    if (req.taskId && capsule.taskId !== req.taskId) return refuse('BINDING_MISMATCH', 'taskId does not match the capsule', ctx);
    if (req.agentId && capsule.agentId !== req.agentId) return refuse('BINDING_MISMATCH', 'agentId does not match the capsule', ctx);

    // 2. expiry and uses
    const nowMs = new Date(now()).getTime();
    const expMs = new Date(capsule.expiresAt).getTime();
    if (!Number.isFinite(expMs) || nowMs >= expMs) {
      return refuse('CAPSULE_EXPIRED', 'capsule expired at ' + capsule.expiresAt, ctx);
    }
    const used = uses.get(capsule.id) || 0;
    if (used >= capsule.maxUses) {
      return refuse('MAX_USES_EXHAUSTED', 'maxUses ' + capsule.maxUses + ' already used', ctx);
    }

    // 3. revocation - live, from the kernel, at this moment
    const revoked = typeof kernel.isRevoked === 'function' ? kernel.isRevoked(capsule.id) : true;
    if (revoked) return refuse('CAPSULE_REVOKED', 'capsule is revoked; revocation wins over any earlier authorization', ctx);
    const quarantined = typeof kernel.isAgentQuarantined === 'function' ? kernel.isAgentQuarantined(capsule.agentId) : true;
    if (quarantined) return refuse('AGENT_QUARANTINED', 'agent state is ' + kernel.agentState(capsule.agentId), ctx);

    // the same nonce must never appear on a second capsule id
    const seenNonce = nonces.get(capsule.nonce);
    if (seenNonce && seenNonce !== capsule.id) return refuse('NONCE_REUSED', 'nonce was already used by capsule ' + seenNonce, ctx);
    nonces.set(capsule.nonce, capsule.id);

    // 4. action and parameters inside the capsule
    if (!Array.isArray(capsule.allowedActions) || !capsule.allowedActions.includes(action)) {
      return refuse('ACTION_NOT_ALLOWED', 'action ' + action + ' is not in allowedActions [' + (capsule.allowedActions || []).join(', ') + ']', ctx);
    }
    const scopeCheck = checkScope(capsule, action, params);
    if (!scopeCheck.ok) return refuse('SCOPE_VIOLATION', scopeCheck.reason, ctx);

    // 5. idempotency
    const key = req.idempotencyKey || (capsule.id + ':' + action);
    if (idempotency.has(key)) {
      const prior = idempotency.get(key);
      ledger.append({
        type: 'gateway.idempotent_replay', taskId: ctx.taskId, actor: 'execution-gateway',
        data: { key, action, capsuleId: capsule.id, firstExecutedAt: prior.at }
      });
      return Object.assign({}, prior.outcome, { replayed: true, idempotencyKey: key });
    }

    // known tool and known parameters (Unknown = DENY)
    const paramCheck = registry.validateParams(action, params);
    if (!paramCheck.ok) return refuse(paramCheck.code, paramCheck.reason, ctx);

    // execute - the registry will only run with the ticket minted here
    uses.set(capsule.id, used + 1);
    const tool = registry.get(action);
    let result;
    try {
      result = await registry.execute(action, params, { token: TICKET });
    } catch (err) {
      const failure = { ok: false, code: 'TOOL_ERROR', reason: String(err && err.message ? err.message : err), replayed: false };
      idempotency.set(key, { outcome: failure, at: new Date(now()).toISOString() });
      ledger.append({ type: 'tool.failed', taskId: ctx.taskId, actor: 'execution-gateway', data: { action, error: failure.reason } });
      return failure;
    }
    ledger.append({
      type: 'tool.executed', taskId: ctx.taskId, actor: 'execution-gateway',
      data: {
        action, capsuleId: capsule.id, idempotencyKey: key,
        uses: used + 1, maxUses: capsule.maxUses,
        resultHash: sha256(JSON.stringify(result === undefined ? null : result))
      }
    });

    // verification at the level the risk table assigns. Fail Closed: a verifier that
    // throws is a failed verification, never a pass.
    let verdict;
    try {
      verdict = verification.verify({
        verificationLevel: RISK_TABLE[capsule.riskLevel] ? RISK_TABLE[capsule.riskLevel].verification : null,
        riskLevel: capsule.riskLevel, action, params, result, tool
      });
    } catch (err) {
      verdict = {
        level: null, passed: false,
        checks: [{ name: 'verification_threw', passed: false, detail: String(err && err.message ? err.message : err) }]
      };
    }
    ledger.append({
      type: 'verification.result', taskId: ctx.taskId, actor: 'verification-engine',
      data: { action, level: verdict.level, passed: verdict.passed, checks: verdict.checks }
    });

    const outcome = {
      ok: verdict.passed === true,
      code: verdict.passed ? 'OK' : 'VERIFICATION_FAILED',
      result,
      verification: verdict,
      untrusted: true,           // everything a tool returns is untrusted data
      idempotencyKey: key,
      uses: used + 1,
      maxUses: capsule.maxUses,
      replayed: false
    };
    idempotency.set(key, { outcome, at: new Date(now()).toISOString() });
    return outcome;
  }

  return {
    execute,
    idempotencyKeys: () => Array.from(idempotency.keys()),
    usesFor: (capsuleId) => uses.get(capsuleId) || 0
  };
}

module.exports = { createExecutionGateway };
