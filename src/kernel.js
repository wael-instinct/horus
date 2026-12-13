'use strict';
// Authority Kernel - the only component with the signing key and the only one that issues
// a capsule, records an approval, or revokes one. Section 3, section 4.
//
// No Self-Authorization (invariant 2): every mutating method requires authority.kind === 'human'
// and the kernel's own userId. An agent principal is refused and logged as an incident.
// No Agent Sovereignty (invariant 1): a capsule is only issued after Policy + Risk have spoken
// and every required approval exists as a record the kernel itself created.
const crypto = require('crypto');
const { generateKernelKeys } = require('./keys');
const { canonical, sha256 } = require('./canonical');
const { RISK_TABLE, maxRisk, validateCapsuleShape } = require('./contracts');

const DEFAULT_TTL_MS = 5 * 60 * 1000;

function deriveParamRule(name, value) {
  if (typeof value === 'number') return { max: value };
  if (typeof value === 'string') {
    if (/path|file|dir/i.test(name)) {
      const cut = value.lastIndexOf('/');
      return { allowPrefix: cut >= 0 ? value.slice(0, cut + 1) : value };
    }
    if (/^(to|cc|bcc|recipient|recipients|email)$/i.test(name)) return { allow: [value] };
    return { allow: [value] };
  }
  if (Array.isArray(value)) return { allow: value.slice() };
  return { allow: [value] };
}

function deriveScope(steps) {
  const params = {};
  for (const step of steps) {
    const rules = {};
    for (const [name, value] of Object.entries(step.params || {})) {
      rules[name] = deriveParamRule(name, value);
    }
    params[step.action] = rules;
  }
  return { params };
}

function createAuthorityKernel(opts) {
  const options = opts || {};
  const ledger = options.ledger;
  const registry = options.registry;
  const policy = options.policy;
  const risk = options.risk;
  const userId = options.userId || 'user-unknown';
  const now = options.now || (() => new Date());
  const ttlMs = options.ttlMs || DEFAULT_TTL_MS;

  const keys = options.keys || generateKernelKeys();
  const privateKey = keys.privateKey;      // closure only - never on the returned object
  const publicKey = keys.publicKey;

  const approvals = new Map();   // approvalId -> record (kernel-created only)
  const revocations = new Map(); // capsuleId -> { at, by, reason }
  const policyGrants = new Map();
  const agentStates = new Map();
  const issuedCapsules = new Map();

  function incident(type, data) {
    const event = ledger.append({
      type: 'security.incident',
      taskId: data.taskId || null,
      actor: 'authority-kernel',
      data: Object.assign({ incidentType: type, at: new Date(now()).toISOString() }, data)
    });
    return event;
  }

  function requireHuman(authority, intent, detail) {
    const ok = authority && authority.kind === 'human' && authority.userId === userId;
    if (!ok) {
      const claim = authority && authority.kind ? authority.kind : 'none';
      incident('NO_SELF_AUTHORIZATION', {
        taskId: (detail && detail.taskId) || null,
        attemptedBy: authority && authority.agentId ? authority.agentId : claim,
        attempted: intent,
        note: 'authority must be the human owner; agents hold no authority'
      });
      const err = new Error('NO_SELF_AUTHORIZATION: ' + intent + ' requires the human owner, got ' + claim);
      err.code = 'NO_SELF_AUTHORIZATION';
      throw err;
    }
    return true;
  }

  // ---- approvals -----------------------------------------------------------
  function grantApproval(input) {
    const req = input || {};
    requireHuman(req.authority, 'grant approval', req);
    if (!req.taskId) throw new Error('grantApproval: taskId required');
    if (!req.action) throw new Error('grantApproval: action required');
    const level = req.riskLevel;
    if (!RISK_TABLE[level]) throw new Error('grantApproval: riskLevel must be R0..R4');
    const kind = req.kind || RISK_TABLE[level].approval;
    const needsReauth = kind === 'EXPLICIT_REAUTH_GRANT';
    if (needsReauth && req.reauthenticated !== true) {
      incident('R4_REAUTH_MISSING', { taskId: req.taskId, action: req.action });
      throw new Error('R4 approval requires re-authentication by the human');
    }
    if (needsReauth && !req.policyGrantId) {
      incident('R4_POLICY_GRANT_MISSING', { taskId: req.taskId, action: req.action });
      throw new Error('R4 approval requires an explicit policy grant');
    }
    if (needsReauth && !policyGrants.has(req.policyGrantId)) {
      incident('R4_POLICY_GRANT_UNKNOWN', { taskId: req.taskId, policyGrantId: req.policyGrantId });
      throw new Error('policy grant is not registered by a human');
    }
    const approval = {
      id: 'apr-' + crypto.randomBytes(8).toString('hex'),
      taskId: req.taskId,
      action: req.action,
      riskLevel: level,
      kind,
      approvedBy: { kind: 'human', userId },
      approvedAt: new Date(now()).toISOString(),
      channel: req.channel || 'app',
      reauthenticated: req.reauthenticated === true,
      policyGrantId: req.policyGrantId || null,
      limits: req.limits || null
    };
    approvals.set(approval.id, approval);
    ledger.append({ type: 'approval.granted', taskId: req.taskId, actor: 'user:' + userId, data: approval });
    return approval;
  }

  function rejectApproval(input) {
    const req = input || {};
    requireHuman(req.authority, 'reject approval', req);
    ledger.append({
      type: 'approval.rejected',
      taskId: req.taskId,
      actor: 'user:' + userId,
      data: { action: req.action, reason: req.reason || 'rejected by the owner' }
    });
    return { taskId: req.taskId, action: req.action, rejected: true };
  }

  function registerPolicyGrant(input) {
    const req = input || {};
    requireHuman(req.authority, 'register policy grant', req);
    if (!req.id) throw new Error('registerPolicyGrant: id required');
    policyGrants.set(req.id, {
      id: req.id, scope: req.scope || null, createdBy: 'user:' + userId,
      createdAt: new Date(now()).toISOString()
    });
    ledger.append({ type: 'policy.grant_registered', taskId: null, actor: 'user:' + userId, data: { id: req.id } });
    return policyGrants.get(req.id);
  }

  function findApproval(taskId, action, riskLevel) {
    for (const approval of approvals.values()) {
      if (approval.taskId === taskId && approval.action === action && approval.riskLevel === riskLevel) {
        return approval;
      }
    }
    return null;
  }

  // ---- assessment ----------------------------------------------------------
  function assessStep(step, advisory) {
    // Unknown = DENY: an action that is not in the registry has no risk level and no scope.
    if (!registry.has(step.action)) {
      return {
        action: step.action, params: step.params, riskLevel: null,
        decision: 'DENY', code: 'UNKNOWN_ACTION',
        reason: 'action is not in the ToolRegistry: ' + String(step.action)
      };
    }
    const riskResult = risk.assess({ action: step.action, params: step.params, advisory });
    if (!riskResult.level) {
      return {
        action: step.action, params: step.params, riskLevel: null, risk: riskResult,
        decision: 'DENY', code: 'UNKNOWN_RISK', reason: riskResult.reason
      };
    }
    const policyResult = policy.evaluate({
      action: step.action, params: step.params, riskLevel: riskResult.level
    });
    return {
      action: step.action,
      params: step.params,
      riskLevel: riskResult.level,
      verification: RISK_TABLE[riskResult.level].verification,
      risk: riskResult,
      decision: policyResult.decision,
      approvalKind: policyResult.approvalKind || null,
      code: policyResult.code,
      reason: policyResult.reason
    };
  }

  // Fail Closed (invariant 6): any thrown check becomes a DENY, never an allow.
  function assessPlan(input) {
    const req = input || {};
    const steps = req.steps || [];
    if (!Array.isArray(steps) || steps.length === 0) {
      return { taskId: req.taskId, assessments: [], decision: 'DENY', reason: 'empty plan', code: 'EMPTY_PLAN' };
    }
    const assessments = [];
    for (const step of steps) {
      let a;
      try {
        a = assessStep(step, req.advisory && req.advisory[step.action]);
      } catch (err) {
        incident('FAIL_CLOSED', {
          taskId: req.taskId, action: step && step.action, stage: 'policy_or_risk',
          error: String(err && err.message ? err.message : err)
        });
        a = {
          action: step && step.action, params: step && step.params, riskLevel: null,
          decision: 'DENY', code: 'FAIL_CLOSED',
          reason: 'a check threw (' + String(err && err.message) + '), so execution is denied'
        };
      }
      assessments.push(a);
    }
    let decision = 'ALLOW';
    let riskLevel = 'R0';
    for (const a of assessments) {
      if (a.riskLevel) riskLevel = maxRisk(riskLevel, a.riskLevel);
      if (a.decision === 'DENY') decision = 'DENY';
      else if (a.decision === 'NEEDS_APPROVAL' && decision !== 'DENY') decision = 'NEEDS_APPROVAL';
    }
    ledger.append({
      type: 'kernel.assessed', taskId: req.taskId, actor: 'authority-kernel',
      data: {
        decision, riskLevel,
        steps: assessments.map((a) => ({
          action: a.action, riskLevel: a.riskLevel, decision: a.decision, code: a.code, reason: a.reason
        }))
      }
    });
    return { taskId: req.taskId, assessments, decision, riskLevel };
  }

  // ---- capsule -------------------------------------------------------------
  function sign(body) {
    return crypto.sign(null, Buffer.from(canonical(body), 'utf8'), privateKey).toString('base64');
  }

  function verifySignature(capsule) {
    const { signature, ...body } = capsule;
    return crypto.verify(null, Buffer.from(canonical(body), 'utf8'), publicKey, Buffer.from(signature, 'base64'));
  }

  function authorize(input) {
    const req = input || {};
    requireHuman(req.authority, 'issue an authorization capsule', req);
    const taskId = req.taskId;
    if (!taskId) throw new Error('authorize: taskId required');
    if (!req.agentId) throw new Error('authorize: agentId required');
    const plan = assessPlan({ taskId, steps: req.steps, advisory: req.advisory });

    if (plan.decision === 'DENY') {
      const denied = plan.assessments.filter((a) => a.decision === 'DENY');
      ledger.append({ type: 'kernel.refused', taskId, actor: 'authority-kernel', data: { code: 'PLAN_DENIED', denied } });
      const err = new Error('POLICY_DENY: ' + denied.map((d) => d.code + ' ' + d.reason).join(' | '));
      err.code = 'POLICY_DENY';
      err.assessments = plan.assessments;
      throw err;
    }

    const approvalRefs = [];
    const missing = [];
    for (const a of plan.assessments) {
      if (a.decision !== 'NEEDS_APPROVAL') continue;
      const approval = findApproval(taskId, a.action, a.riskLevel);
      if (!approval) {
        missing.push({ action: a.action, riskLevel: a.riskLevel, approvalKind: a.approvalKind, reason: a.reason });
      } else {
        approvalRefs.push({ id: approval.id, action: approval.action, riskLevel: approval.riskLevel, kind: approval.kind, approvedBy: approval.approvedBy });
      }
    }
    if (missing.length > 0) {
      ledger.append({ type: 'kernel.approval_required', taskId, actor: 'authority-kernel', data: { missing } });
      const err = new Error('APPROVAL_REQUIRED: ' + missing.map((m) => m.action + ' needs ' + m.approvalKind).join(' | '));
      err.code = 'APPROVAL_REQUIRED';
      err.missing = missing;
      err.assessments = plan.assessments;
      throw err;
    }

    const allowedActions = Array.from(new Set(req.steps.map((s) => s.action)));
    const issuedAt = new Date(now()).toISOString();
    const expiresAt = new Date(new Date(now()).getTime() + (req.ttlMs || ttlMs)).toISOString();
    const body = {
      id: 'cap-' + crypto.randomBytes(9).toString('hex'),
      taskId,
      agentId: req.agentId,
      userId,
      allowedActions,
      scope: req.scope || deriveScope(req.steps),
      riskLevel: plan.riskLevel,
      approvals: approvalRefs,
      issuedAt,
      expiresAt,
      maxUses: Number.isInteger(req.maxUses) ? req.maxUses : req.steps.length,
      nonce: crypto.randomBytes(16).toString('hex')
    };
    const capsule = Object.assign({}, body, { signature: sign(body) });
    const shapeErrors = validateCapsuleShape(capsule);
    if (shapeErrors.length > 0) throw new Error('capsule shape invalid: ' + shapeErrors.join('; '));
    issuedCapsules.set(capsule.id, capsule);
    ledger.append({
      type: 'capsule.issued', taskId, actor: 'authority-kernel',
      data: { capsule: body, signatureHash: sha256(capsule.signature) }
    });
    return capsule;
  }

  function revoke(capsuleId, input) {
    const req = input || {};
    requireHuman(req.authority || { kind: 'human', userId }, 'revoke a capsule', { taskId: req.taskId });
    if (!capsuleId) throw new Error('revoke: capsuleId required');
    const record = { capsuleId, at: new Date(now()).toISOString(), by: 'user:' + userId, reason: req.reason || 'revoked' };
    revocations.set(capsuleId, record);
    ledger.append({ type: 'capsule.revoked', taskId: req.taskId || null, actor: 'user:' + userId, data: record });
    return record;
  }

  // Live check. The gateway calls this on every tool call, never a snapshot.
  function isRevoked(capsuleId) {
    return revocations.has(capsuleId);
  }

  // ---- agent state (AOCS kill-switch, section 6/7) -------------------------
  function setAgentState(agentId, state, input) {
    const req = input || {};
    if (!['ACTIVE', 'WARNING', 'RESTRICTED', 'QUARANTINED', 'RETIRED'].includes(state)) {
      throw new Error('setAgentState: unknown state ' + state);
    }
    const current = agentStates.get(agentId) || 'ACTIVE';
    if (current === 'QUARANTINED' && state === 'ACTIVE') {
      const human = req.authority && req.authority.kind === 'human' && req.authority.userId === userId;
      if (!human) {
        incident('QUARANTINE_RELEASE_BY_AGENT', { agentId, from: current, to: state, by: req.by || 'unknown' });
        throw new Error('only the human owner may move an agent from QUARANTINED back to ACTIVE');
      }
    }
    agentStates.set(agentId, state);
    ledger.append({
      type: 'agent.state_changed', taskId: null, actor: req.by || 'aocs',
      data: { agentId, from: current, to: state, reason: req.reason || null }
    });
    return { agentId, state };
  }

  function agentState(agentId) {
    return agentStates.get(agentId) || 'ACTIVE';
  }

  function isAgentQuarantined(agentId) {
    const s = agentState(agentId);
    return s === 'QUARANTINED' || s === 'RETIRED';
  }

  return {
    userId,
    publicKey,
    publicKeyPem: keys.publicKeyPem,
    assessPlan,
    grantApproval,
    rejectApproval,
    registerPolicyGrant,
    authorize,
    revoke,
    isRevoked,
    setAgentState,
    agentState,
    isAgentQuarantined,
    verifySignature,
    // read-only views for the UI and tests
    listApprovals: () => Array.from(approvals.values()),
    getCapsule: (id) => issuedCapsules.get(id) || null,
    listRevocations: () => Array.from(revocations.values())
  };
}

module.exports = { createAuthorityKernel, deriveScope };
