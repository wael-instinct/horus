'use strict';
// Authority Kernel - the only component with the signing key and the only one that issues
// a capsule, records an approval, or revokes one. Section 3, section 4.
//
// No Self-Authorization (invariant 2), in two strengths, and the difference is worth being exact
// about:
//   - every method that records a human decision takes a statement signed with the human key
//     enrolled for this workspace (verifyStatement below), and none of them takes an authority
//     object: granting an approval at a level that needs one, registering or revoking a policy
//     grant, granting or revoking a standing grant, revoking a capsule, issuing a capsule, moving an
//     agent out of quarantine. The signature covers the operation, the task, the action, the risk
//     level, the params hash, the policy version, the subject and a nonce that is spent once, so an
//     object literal cannot stand in for a person.
//   - one statement shape serves all of them (src/statement.js). A method does not accept either
//     form, and a statement for one operation does not satisfy another.
//   - two things stay ungated on purpose: attest() mints no authority, and refusing an approval
//     takes nothing away. Both are noted where they are defined.
// What the signature closes: forgery by claim, which is what a tool result, a model plan or a queue
// entry can produce. What it does not close: code executing inside this program, which can sign with
// a key it reads or skip this check. Moving the kernel behind a process boundary is what closes
// that; docs/isolation-design.md is the design and it is not built.
// No Agent Sovereignty (invariant 1): a capsule is only issued after Policy + Risk have spoken
// and every required approval exists as a record the kernel itself created.
const port = require('./crypto-port');
const { generateKernelKeys } = require('./keys');
const { canonical, sha256 } = require('./canonical');
const { RISK_TABLE, maxRisk, validateCapsuleShape, AGENT_TRANSITIONS } = require('./contracts');
const { checkParamScope } = require('./scope');
const { DESTINATION_FIELDS } = require('./provenance');
const { DEFAULT_CONSTITUTION } = require('./policy');
const { subjectHashOf, STATEMENT_FIELDS } = require('./statement');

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
  // The constitution the kernel judged under, recorded on every approval and permit so a reader of
  // the chain can tell which rules produced the decision.
  const POLICY_VERSION = (options && options.policyVersion) || DEFAULT_CONSTITUTION.version;
  const assessmentRefs = new Map();
  const policyGrants = new Map();
  // When the host has a state transaction, the commit phase spends the approvals file and the grants
  // file under one lock and rolls both back on failure. Without one, the old behaviour stands.
  const stateTransaction = (options && options.stateTransaction) || null;
  // Signed statements: the nonce store is what makes "used once" true across a restart.
  const nonceStore = (options && options.nonceStore) || null;
  const usedNonces = new Map();
  const agentStates = new Map();
  const issuedCapsules = new Map();
  // v0.2 - standing grants: a narrow pre-authorization for one named task, with conditions,
  // a budget and an expiry. Same approval model, recorded once instead of per task.
  const standingGrants = new Map(); // grantId -> grant
  const standingUses = new Map();   // taskId + ':' + action -> synthesized approval record
  // v0.3 - a grant has to outlive the process that recorded it. The store is injected (the core
  // owns no filesystem); agent/persistence.js binds it to state/grants.json. With no store the
  // grants are the in-memory ones they have always been.
  const grantsStore = options.grantsStore || null;
  // The approvals file, when the runtime has one: a direct approval has to be visible to every
  // process on the workspace and spendable exactly once across all of them.
  const approvalsStore = options.approvalsStore || null;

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

  // The human's public key, read once at construction. Null means no human key is enrolled for this
  // workspace, and then no approval that needs one can be granted: fail closed, not "trust the object".
  const humanPublicKey = (function () {
    const pem = options && options.humanPublicKeyPem;
    if (!pem) return null;
    try {
      return port.publicKeyFromPem(pem);
    } catch (err) {
      return null;
    }
  })();
  const humanFingerprint = options && options.humanKeyFingerprint ? String(options.humanKeyFingerprint) : null;

  // A signed statement is the only thing that records a human decision, for every operation. What it
  // closes: forgery by claim. An authority object can be written by anything that can run code in
  // this process, including a tool result or a model plan; a statement cannot be produced without the
  // human's key. What it does not close: code execution inside this process, which can sign with a
  // key it reads or skip this check entirely. That is the process seam's job and it is not built.
  // One verifier for every operation. `expect` says what this call is: the operation, the subject
  // id, the subject hash the kernel computed itself, and the fields the statement has to name.
  // There is no path here that accepts an authority object instead.
  function verifyStatement(req, expect) {
    const st = req.statement;
    const refuse = (code, reason) => {
      incident(code, { taskId: expect.taskId || req.taskId || null, action: expect.action || req.action || null, operation: expect.operation, reason: reason || null });
      const err = new Error(code + ': ' + (reason || 'the statement is not acceptable'));
      err.code = code;
      throw err;
    };
    if (!st || typeof st !== 'object') {
      const claim = req.authority && req.authority.kind ? String(req.authority.kind) : 'none';
      if (claim !== 'human') {
        incident('NO_SELF_AUTHORIZATION', {
          taskId: expect.taskId || req.taskId || null, attemptedBy: claim, attempted: expect.operation,
          note: 'authority must be the human owner; agents hold no authority'
        });
      }
      refuse('HUMAN_SIGNATURE_REQUIRED', expect.operation + ' needs a statement signed by the human key, not an authority object');
    }
    if (st.v !== 1) refuse('STATEMENT_VERSION', 'unknown statement version ' + String(st.v));
    if (st.decision === 'deny') refuse('APPROVAL_DECLINED', 'the human signed a denial');
    if (st.decision !== 'approve') refuse('STATEMENT_DECISION', 'decision must be approve or deny');
    if (!humanPublicKey) refuse('HUMAN_KEY_NOT_ENROLLED', 'no human key is enrolled for this workspace, so nothing can be verified');
    if (String(st.operation) !== String(expect.operation)) {
      refuse('STATEMENT_WRONG_OPERATION', 'the statement authorises ' + String(st.operation) + ', not ' + expect.operation);
    }
    if (String(st.userId) !== String(userId)) refuse('STATEMENT_WRONG_USER', 'the statement is for ' + String(st.userId));
    const wantTask = expect.taskId === undefined || expect.taskId === null ? '' : String(expect.taskId);
    if (String(st.taskId) !== wantTask) refuse('STATEMENT_WRONG_TASK', 'the statement is for task ' + String(st.taskId));
    const wantAction = expect.action === undefined || expect.action === null ? '' : String(expect.action);
    if (String(st.action) !== wantAction) refuse('STATEMENT_WRONG_ACTION', 'the statement is for action ' + String(st.action));
    const wantLevel = expect.riskLevel === undefined || expect.riskLevel === null ? '' : String(expect.riskLevel);
    if (String(st.riskLevel) !== wantLevel) refuse('STATEMENT_WRONG_LEVEL', 'the statement is for ' + String(st.riskLevel));
    const wantSubject = expect.subjectId === undefined || expect.subjectId === null ? '' : String(expect.subjectId);
    if (String(st.subjectId) !== wantSubject) refuse('STATEMENT_WRONG_SUBJECT', 'the statement names ' + String(st.subjectId));
    if (String(st.policyVersion) !== String(POLICY_VERSION)) refuse('STATEMENT_WRONG_POLICY', 'the statement was signed under policy ' + String(st.policyVersion));
    if (String(st.paramsHash) !== String(expect.subjectHash)) refuse('STATEMENT_PARAMS_MISMATCH', 'the statement was signed for different ' + (expect.operation === 'approve' ? 'params' : 'content'));
    const nowMs = new Date(now()).getTime();
    const issuedMs = new Date(st.issuedAt).getTime();
    const expiresMs = new Date(st.expiresAt).getTime();
    if (!Number.isFinite(issuedMs) || !Number.isFinite(expiresMs)) refuse('STATEMENT_TIME_INVALID', 'issuedAt and expiresAt must be timestamps');
    if (issuedMs > nowMs + 60000) refuse('STATEMENT_NOT_YET_VALID', 'issuedAt is in the future');
    if (nowMs >= expiresMs) refuse('STATEMENT_EXPIRED', 'the statement expired at ' + st.expiresAt);
    if (!st.nonce || typeof st.nonce !== 'string' || st.nonce.length < 16) refuse('STATEMENT_NONCE_MISSING', 'a nonce is required');
    if (!st.signature) refuse('STATEMENT_UNSIGNED', 'the statement carries no signature');
    const signedBody = {};
    for (const name of STATEMENT_FIELDS) signedBody[name] = st[name];
    const good = port.verify(canonical(signedBody), humanPublicKey, String(st.signature));
    if (!good) refuse('STATEMENT_BAD_SIGNATURE', 'the signature does not verify against the enrolled human key');
    const nonceSpent = spendNonce(signedBody, expect.taskId || req.taskId || null);
    if (nonceSpent.ok !== true) {
      refuse(nonceSpent.code || 'NONCE_REFUSED', nonceSpent.reason || 'the nonce could not be spent');
    }
    return { statement: signedBody, paramsHash: signedBody.paramsHash };
  }

  // The one way in for a human operation: build what this call means, hand it to the verifier, and
  // record the fingerprint of the key that signed it.
  function requireHumanStatement(req, expect) {
    const hash = expect.subjectHash !== undefined ? expect.subjectHash : subjectHashOf(expect.operation, expect.subject || {});
    const verified = verifyStatement(req, Object.assign({}, expect, { subjectHash: hash }));
    return { statement: verified.statement, fingerprint: humanFingerprint };
  }

  function spendNonce(statement, taskId) {
    const requirement = {
      nonce: statement.nonce, now: now(), taskId, expiresAt: statement.expiresAt,
      lockHeld: Boolean(stateTransaction)
    };
    if (nonceStore && typeof nonceStore.consume === 'function') {
      const spent = nonceStore.consume(requirement);
      if (spent.ok !== true) return spent;
      return { ok: true, lockFile: spent.lockFile || null };
    }
    // No store: the kernel's own set, which is only as durable as this program. agent/agent.js binds
    // the file store, so this path is a test or a tool without a workspace.
    const nowMs = new Date(now()).getTime();
    for (const [nonce, at] of usedNonces) {
      if (nowMs - new Date(at).getTime() > 24 * 60 * 60 * 1000) usedNonces.delete(nonce);
    }
    if (usedNonces.has(statement.nonce)) return { ok: false, code: 'NONCE_REPLAYED', reason: 'this statement was already used' };
    usedNonces.set(statement.nonce, new Date(nowMs).toISOString());
    return { ok: true, lockFile: null };
  }

  function grantApproval(input) {
    const req = input || {};
    if (!req.taskId) throw new Error('grantApproval: taskId required');
    if (!req.action) throw new Error('grantApproval: action required');
    const level = req.riskLevel;
    if (!RISK_TABLE[level]) throw new Error('grantApproval: riskLevel must be R0..R4');
    const needsApproval = RISK_TABLE[level].approval !== 'NONE';
    // The kind is the risk table's, not the caller's. Taking it from the caller let an R4 approval be
    // recorded as a plain EXPLICIT one, which set needsReauth to false and skipped both the
    // re-authentication and the policy-grant conditions that R4 exists for.
    const tableKind = RISK_TABLE[level].approval;
    if (req.kind && req.kind !== tableKind) {
      incident('APPROVAL_KIND_MISMATCH', { taskId: req.taskId, action: req.action, requested: String(req.kind), required: tableKind });
      throw new Error('APPROVAL_KIND_MISMATCH: ' + level + ' requires ' + tableKind + ', not ' + String(req.kind));
    }
    const kind = tableKind;
    const needsReauth = kind === 'EXPLICIT_REAUTH_GRANT';
    if (needsReauth && req.reauthenticated !== true) {
      incident('R4_REAUTH_MISSING', { taskId: req.taskId, action: req.action });
      throw new Error('R4 approval requires re-authentication by the human');
    }
    if (needsReauth && !req.policyGrantId) {
      incident('R4_POLICY_GRANT_MISSING', { taskId: req.taskId, action: req.action });
      throw new Error('R4 approval requires an explicit policy grant');
    }
    let policyScope = null;
    if (needsReauth) {
      const checked = checkPolicyGrant(req.policyGrantId, req.action, req.taskId, req.params);
      if (!checked.ok) {
        incident('R4_POLICY_GRANT_REFUSED', {
          taskId: req.taskId, action: req.action, policyGrantId: req.policyGrantId,
          code: checked.code, reason: checked.reason || null
        });
        throw new Error(checked.code + ': ' + (checked.reason || 'the policy grant does not cover this operation'));
      }
      checked.grant.uses = (checked.grant.uses || 0) + 1;
      policyScope = { grantId: checked.grant.id, actions: checked.grant.scope.actions, checked: true };
    }
    // An approval is for the thing the person was shown, once. The hash of those params is what
    // makes "what I approved" and "what runs" comparable, and a limit the kernel does not enforce
    // is refused here rather than stored and ignored.
    // An approval that does not name the params approves whatever the caller does next with the
    // same task and action: the proof was the POC that granted an approval with no params and then
    // authorized { id: 'anything-at-all', count: 99 } under it. Every level whose table row needs an
    // approval now has to say what it covers.
    if (RISK_TABLE[level].approval !== 'NONE' && (req.params === undefined || req.params === null)) {
      incident('APPROVAL_PARAMS_REQUIRED', { taskId: req.taskId, action: req.action, riskLevel: level });
      throw new Error('APPROVAL_PARAMS_REQUIRED: a ' + level + ' approval has to name the params it covers');
    }
    // The signature comes after the level's own gates, so each refusal still means what it says.
    const verified = requireHumanStatement(req, {
      operation: 'approve', taskId: req.taskId, action: req.action, riskLevel: level,
      subject: { params: req.params }
    });
    const limits = req.limits || null;
    if (limits) {
      const unsupported = Object.keys(limits).filter((k) => k !== 'maxUses' && k !== 'expiresAt');
      if (unsupported.length > 0) {
        throw new Error('UNSUPPORTED_LIMIT: the kernel cannot enforce ' + unsupported.join(', ') + ' on an approval');
      }
    }
    const maxUses = limits && Number.isInteger(limits.maxUses) && limits.maxUses > 0 ? limits.maxUses : 1;
    const approval = {
      id: 'apr-' + port.randomHex(8),
      taskId: req.taskId,
      action: req.action,
      riskLevel: level,
      kind,
      approvedBy: { kind: 'human', userId },
      approvedAt: new Date(now()).toISOString(),
      channel: req.channel || 'app',
      reauthenticated: req.reauthenticated === true,
      policyGrantId: req.policyGrantId || null,
      policyScope,
      // What the human actually signed: the nonce that is now spent, the fingerprint of the key that
      // signed it, and the hash of the statement body, so a reader can find the signature again.
      statement: verified ? { nonce: verified.statement.nonce, paramsHash: verified.paramsHash, issuedAt: verified.statement.issuedAt, expiresAt: verified.statement.expiresAt, statementHash: sha256(canonical(verified.statement)) } : null,
      signedBy: verified ? { kind: 'human-key', fingerprint: humanFingerprint } : { kind: 'human-object', note: 'no approval was needed at this level' },
      // Batch 1(d): what a reader needs to find the rules and the evidence behind this approval.
      policyVersion: POLICY_VERSION,
      permitId: null, // set below, once the id exists
      evidence: evidenceFor(req.taskId),
      limits,
      // Null means the caller did not say which params it is approving. The kernel then cannot
      // compare, and the approval is only bound to task, action and level.
      // Computed by the kernel from the params it was given. A caller-supplied hash is ignored: the
      // approval is for the bytes the kernel saw, not for a digest the caller chose.
      paramsHash: req.params === undefined || req.params === null ? null : sha256(canonical(req.params)),
      maxUses,
      uses: 0,
      usedAt: null,
      expiresAt: req.expiresAt || (limits && limits.expiresAt) || null
    };
    approvals.set(approval.id, approval);
    approval.permitId = approval.id;
    if (approvalsStore) {
      const saved = approvalsStore.save(Object.assign({}, approval));
      if (!saved || saved.ok !== true) {
        approvals.delete(approval.id);
        throw new Error('APPROVALS_UNWRITABLE: the approval was not written to the approvals file (' +
          ((saved && saved.code) || 'unknown') + '), so it was not recorded');
      }
    }
    // A copy: the ledger freezes the event it is given, and the live approval is mutated when it is
    // spent. Writing the live object would change an event that is already in the chain.
    ledger.append({ type: 'approval.granted', taskId: req.taskId, actor: 'user:' + userId, data: Object.assign({}, approval) });
    return approval;
  }

  function rejectApproval(input) {
    const req = input || {};
    // A refusal takes nothing away from anyone, so it is not gated behind a passphrase: the human's
    // signature is used when it is there, and without one the record says the request was dropped by
    // the caller rather than signed off by a person. The object literal is never accepted either way.
    let rejectedBy = { kind: 'agent', id: (req.authority && req.authority.agentId) || (req.by ? String(req.by) : 'agent') };
    if (req.statement) {
      const verifiedReject = requireHumanStatement(req, {
        operation: 'reject', taskId: req.taskId, action: req.action,
        subject: { taskId: req.taskId, action: req.action, reason: req.reason }
      });
      rejectedBy = { kind: 'human-key', fingerprint: verifiedReject.fingerprint };
    }
    ledger.append({
      type: 'approval.rejected',
      taskId: req.taskId,
      actor: rejectedBy.kind === 'human-key' ? 'user:' + userId : 'agent:' + rejectedBy.id,
      data: {
        action: req.action,
        reason: req.reason || (rejectedBy.kind === 'human-key' ? 'rejected by the owner' : 'dropped by the caller'),
        rejectedBy
      }
    });
    return { taskId: req.taskId, action: req.action, rejected: true };
  }

  // A policy grant is a scope, not a permission slip. The shape is fixed and every field is checked
  // when it is used, so "there is a grant with this id" is never on its own a reason to approve.
  function normalisePolicyScope(scope) {
    if (!scope || typeof scope !== 'object' || Array.isArray(scope)) {
      throw new Error('POLICY_SCOPE_REQUIRED: a policy grant needs a scope object with an actions list');
    }
    const actions = Array.isArray(scope.actions) ? scope.actions.filter((a) => typeof a === 'string' && a) : [];
    if (actions.length === 0) {
      throw new Error('POLICY_SCOPE_REQUIRED: a policy grant must name the actions it covers; a blanket grant is not one');
    }
    const params = scope.params && typeof scope.params === 'object' && !Array.isArray(scope.params) ? scope.params : {};
    for (const action of actions) {
      const rules = params[action];
      if (!rules || typeof rules !== 'object' || Array.isArray(rules) || Object.keys(rules).length === 0) {
        throw new Error('POLICY_SCOPE_REQUIRED: the policy grant covers ' + action + ' and gives no parameter rules for it');
      }
    }
    if (scope.expiresAt && !Number.isFinite(new Date(scope.expiresAt).getTime())) {
      throw new Error('POLICY_SCOPE_INVALID: expiresAt must be a date');
    }
    if (scope.maxUses !== undefined && scope.maxUses !== null && !(Number.isInteger(scope.maxUses) && scope.maxUses > 0)) {
      throw new Error('POLICY_SCOPE_INVALID: maxUses must be a positive integer when given');
    }
    return {
      actions,
      params,
      taskId: scope.taskId || null,
      expiresAt: scope.expiresAt || null,
      maxUses: scope.maxUses === undefined ? null : scope.maxUses
    };
  }

  function registerPolicyGrant(input) {
    const req = input || {};
    requireHumanStatement(req, {
      operation: 'register-policy-grant', subjectId: req.id,
      subject: { id: req.id, scope: req.scope }
    });
    if (!req.id) throw new Error('registerPolicyGrant: id required');
    const scope = normalisePolicyScope(req.scope);
    policyGrants.set(req.id, {
      id: req.id, scope, createdBy: 'user:' + userId,
      createdAt: new Date(now()).toISOString(), uses: 0, revokedAt: null
    });
    ledger.append({
      type: 'policy.grant_registered', taskId: null, actor: 'user:' + userId,
      data: { id: req.id, scope: { actions: scope.actions, taskId: scope.taskId, expiresAt: scope.expiresAt, maxUses: scope.maxUses } }
    });
    return policyGrants.get(req.id);
  }

  function revokePolicyGrant(input) {
    const req = input || {};
    requireHumanStatement(req, {
      operation: 'revoke-policy-grant', subjectId: req.id,
      subject: { id: req.id, reason: req.reason }
    });
    const grant = policyGrants.get(req.id);
    if (!grant) throw new Error('revokePolicyGrant: unknown grant ' + req.id);
    grant.revokedAt = new Date(now()).toISOString();
    ledger.append({
      type: 'policy.grant_revoked', taskId: null, actor: 'user:' + userId,
      data: { id: grant.id, reason: req.reason || 'revoked by the owner' }
    });
    return { id: grant.id, revokedAt: grant.revokedAt };
  }

  // Does this grant cover this operation, right now? Owner, action, task, duration, uses and params.
  // Every answer is recorded by the caller in the approval event, so the chain says what was checked.
  function checkPolicyGrant(grantId, action, taskId, params) {
    const grant = policyGrants.get(grantId);
    if (!grant) return { ok: false, code: 'POLICY_GRANT_UNKNOWN', reason: 'the policy grant is not registered by a human' };
    if (grant.revokedAt) return { ok: false, code: 'POLICY_GRANT_REVOKED' };
    const scope = grant.scope;
    if (!scope.actions.includes(action)) return { ok: false, code: 'POLICY_GRANT_OUT_OF_SCOPE', reason: 'action ' + action + ' is not in the grant' };
    if (scope.taskId && scope.taskId !== taskId) return { ok: false, code: 'POLICY_GRANT_OUT_OF_SCOPE', reason: 'the grant is bound to task ' + scope.taskId };
    if (scope.expiresAt && new Date(now()).getTime() >= new Date(scope.expiresAt).getTime()) {
      return { ok: false, code: 'POLICY_GRANT_EXPIRED' };
    }
    if (scope.maxUses && (grant.uses || 0) >= scope.maxUses) return { ok: false, code: 'POLICY_GRANT_EXHAUSTED' };
    if (params === undefined || params === null) {
      return { ok: false, code: 'POLICY_GRANT_SCOPE_UNCHECKED', reason: 'the params were not supplied, so the grant scope cannot be checked' };
    }
    const scopeCheck = checkParamScope(scope.params[action], params);
    if (!scopeCheck.ok) return { ok: false, code: 'POLICY_GRANT_OUT_OF_SCOPE', reason: scopeCheck.reason };
    return { ok: true, grant };
  }

  // Does an approval exist for this step, without spending it? This is the precheck: a plan is
  // checked as a whole before any approval is consumed, so a plan that fails on its second step
  // does not burn the first step's approval on the way to failing.
  function peekApproval(taskId, action, riskLevel, params) {
    const paramsHash = params === undefined ? null : sha256(canonical(params));
    const requirement = {
      taskId, action, riskLevel, paramsHash,
      requiredKind: RISK_TABLE[riskLevel] ? RISK_TABLE[riskLevel].approval : null,
      now: now()
    };
    if (approvalsStore) {
      const found = approvalsStore.peek(requirement);
      return found ? Object.assign({}, found) : null;
    }
    const nowMs = new Date(now()).getTime();
    for (const approval of approvals.values()) {
      if (approval.taskId !== taskId || approval.action !== action || approval.riskLevel !== riskLevel) continue;
      // The recorded kind has to be the kind this level requires. A weaker one is not an approval
      // for this step, however it got into the map.
      if (requirement.requiredKind && approval.kind !== requirement.requiredKind) continue;
      // Spent, expired, or for a different set of params: not an approval for this step.
      if (approval.usedAt) continue;
      if (approval.expiresAt && nowMs >= new Date(approval.expiresAt).getTime()) continue;
      if (approval.paramsHash && approval.paramsHash !== paramsHash) continue;
      if ((approval.uses || 0) >= (approval.maxUses || 1)) continue;
      return Object.assign({}, approval);
    }
    return null;
  }

  // Spend one approval. With a store this is one critical section on the approvals file, so two
  // processes cannot both spend the same single-use approval.
  // The chain rows a decision rests on: the assessment that classified the plan, when there is one.
  // A reader can pull the row by seq and check its hash against the chain.
  function evidenceFor(taskId) {
    const ref = assessmentRefs.get(taskId);
    return ref ? [ref] : [];
  }

  // The gateway's check, at consumption: an approval that rests on a policy grant is only as good
  // as that grant right now. Issue-time checking alone let a capsule signed under a live grant run
  // after the owner revoked it.
  function recheckApproval(ref, action, params) {
    if (!ref) return { ok: false, code: 'APPROVAL_REF_MISSING' };
    if (!ref.policyGrantId) return { ok: true };
    const checked = checkPolicyGrant(ref.policyGrantId, action, ref.taskId, params);
    if (!checked.ok) {
      incident('POLICY_GRANT_RECHECK_REFUSED', { action, policyGrantId: ref.policyGrantId, code: checked.code || null, reason: checked.reason || null });
      return { ok: false, code: checked.code || 'POLICY_GRANT_REFUSED', reason: checked.reason || 'the policy grant no longer covers this step' };
    }
    return { ok: true };
  }

  // The two files as they were, so a failed commit can put both back. Only meaningful under the
  // transaction lock: outside it another process could have spent in between.
  function snapshotSpendState() {
    const before = { approvals: null, grants: null };
    try { if (approvalsStore) before.approvals = approvalsStore.load(); } catch (err) { before.approvals = null; }
    try { if (grantsStore) before.grants = grantsStore.load(); } catch (err) { before.grants = null; }
    return before;
  }

  function restoreSpendState(before, cause) {
    if (!before) return;
    let restored = false;
    if (before.approvals && approvalsStore && typeof approvalsStore.writeUnderLock === 'function') {
      approvalsStore.writeUnderLock(before.approvals);
      approvals.clear();
      for (const row of before.approvals) if (row && row.id) approvals.set(row.id, row);
      restored = true;
    }
    if (before.grants && grantsStore && typeof grantsStore.writeUnderLock === 'function') {
      grantsStore.writeUnderLock(before.grants);
      standingGrants.clear();
      for (const row of before.grants) if (row && row.id) standingGrants.set(row.id, row);
      standingUses.clear();
      restored = true;
    }
    if (restored) {
      ledger.append({
        type: 'kernel.spend_rolled_back', taskId: null, actor: 'authority-kernel',
        data: { reason: String(cause && cause.message ? cause.message : cause).slice(0, 300) }
      });
    }
  }

  function consumeApproval(id, opts) {
    const held = opts && opts.lockHeld === true;
    if (approvalsStore) {
      const spent = approvalsStore.consume({ id, now: now(), lockHeld: held });
      if (spent.ok !== true) return { ok: false, code: spent.code || 'APPROVAL_SPENT' };
      const local = approvals.get(id);
      if (local) {
        local.uses = spent.approval.uses;
        local.usedAt = spent.approval.usedAt;
      }
      return { ok: true, approval: Object.assign({}, spent.approval) };
    }
    const approval = approvals.get(id);
    if (!approval) return { ok: false, code: 'APPROVAL_UNKNOWN' };
    if (approval.usedAt) return { ok: false, code: 'APPROVAL_SPENT' };
    if ((approval.uses || 0) >= (approval.maxUses || 1)) return { ok: false, code: 'APPROVAL_SPENT' };
    approval.uses = (approval.uses || 0) + 1;
    if (approval.uses >= (approval.maxUses || 1)) approval.usedAt = new Date(now()).toISOString();
    return { ok: true, approval: Object.assign({}, approval) };
  }

  // The standing-grant path: it spends capacity, so it is only reached in the commit phase.
  function findStandingApproval(taskId, action, riskLevel, capability, params, opts) {
    const paramsHash = params === undefined ? null : sha256(canonical(params));
    if (!capability) return null;
    // The cached standing approval is per task, action and params. A second step with the same
    // action and different params is a different spend, and has to pass the grant's conditions.
    const key = taskId + ':' + action + ':' + (paramsHash || '');
    if (standingUses.has(key)) return standingUses.get(key);
    const usedAt = new Date(now()).toISOString();
    // Check, spend and write are one critical section. The check runs on the grants file as it is
    // right now, inside the lock, so two processes cannot both find the same use free.
    const spent = spendOne(capability, action, riskLevel, params, usedAt, taskId, opts);
    if (!spent.ok) {
      // Not covering the step is the ordinary answer: it needs the human. Anything else means the
      // capacity could not be spent safely, so it was not spent, and that is recorded.
      if (spent.code !== 'NOT_COVERED') {
        incident('GRANT_SPEND_REFUSED', {
          taskId, action, capability, code: spent.code || 'SPEND_FAILED',
          reason: spent.reason || null, lockMode: spent.lockMode || null, lockFile: spent.lockFile || null
        });
      }
      return null;
    }
    const grant = spent.grant;
    const record = {
      id: 'apr-standing-' + port.randomHex(6),
      taskId,
      action,
      riskLevel,
      kind: 'STANDING_GRANT',
      grantId: grant.id,
      capability: grant.capability,
      approvedBy: { kind: 'human', userId: grant.createdBy.userId, via: 'standing grant' },
      approvedAt: usedAt,
      channel: 'standing-grant',
      reauthenticated: false,
      policyGrantId: null,
      limits: { budget: grant.budget, uses: grant.uses.length, expiresAt: grant.expiresAt }
    };
    standingUses.set(key, record);
    ledger.append({
      type: 'approval.standing_used', taskId, actor: 'authority-kernel',
      data: {
        grantId: grant.id, capability: grant.capability, action, riskLevel,
        uses: grant.uses.length, maxUses: grant.budget.maxUses, expiresAt: grant.expiresAt,
        // How the capacity was spent: 'process' means a lock file every process shares,
        // 'single-context' means this runtime cannot see another context, 'none' means no file.
        lockMode: spent.lockMode || 'none'
      }
    });
    return record;
  }

  // Does this grant cover this step, right now? One function, used both for the read-only view and
  // for the re-check inside the spend lock, so the two can never drift apart.
  function grantCovers(grant, capability, action, riskLevel, params, nowMs, today) {
    if (!grant || !capability) return false;
    if (riskLevel === 'R4') return false;
    if (grant.capability !== capability) return false;
    if (grant.revokedAt) return false;
    if (!(new Date(grant.expiresAt).getTime() > nowMs)) return false;
    if (!Array.isArray(grant.actions) || !grant.actions.includes(action)) return false;
    const uses = Array.isArray(grant.uses) ? grant.uses : [];
    if (!grant.budget || uses.length >= grant.budget.maxUses) return false;
    if (grant.budget.perDay) {
      const usedToday = uses.filter((at) => dayKey(at) === today).length;
      if (usedToday >= grant.budget.perDay) return false;
    }
    const rules = grant.params ? grant.params[action] : null;
    if (rules) {
      const scopeCheck = checkParamScope(rules, params);
      if (!scopeCheck.ok) return false;
    }
    return true;
  }

  // One spend. With a grants file this is the store's critical section; without one the grant set
  // belongs to this process alone and the check below is the whole story.
  function spendOne(capability, action, riskLevel, params, usedAt, taskId, opts) {
    const held = opts && opts.lockHeld === true;
    const nowMs = new Date(now()).getTime();
    const today = dayKey(now());
    const covers = (grant) => grantCovers(grant, capability, action, riskLevel, params, nowMs, today);

    if (!grantsStore || typeof grantsStore.spend !== 'function') {
      const grant = Array.from(standingGrants.values()).find(covers);
      if (!grant) return { ok: false, code: 'NOT_COVERED' };
      grant.uses.push(usedAt);
      // Spend is recorded before the tool runs and before the ledger line: if the process dies in
      // between, the use is still counted and the budget errs on the side of refusing.
      persistGrants();
      return { ok: true, grant, lockMode: 'none' };
    }

    const outcome = grantsStore.spend((onFile) => {
      const fresh = (Array.isArray(onFile) ? onFile : []).find((grant) => covers(grant));
      if (!fresh) return { ok: false, code: 'NOT_COVERED', reason: 'no live grant covers this step on the file' };
      // The file is data, and it was read before this lock was taken. loadGrants checked it against
      // the chain at load; a file edited between load and spend was never checked by anything, so
      // the same check runs here, inside the critical section, before a use is written. Without it
      // the edit widens the grant and the chain never learns.
      const problem = checkLoadedGrant(fresh);
      if (problem) return { ok: false, code: 'GRANT_REFUSED', reason: 'the grant on the file is not acceptable: ' + problem };
      const chain = ledger.list();
      const recorded = chain.filter((e) => e.type === 'approval.standing_granted' && e.data && e.data.grantId === fresh.id).pop();
      if (!recorded) {
        return { ok: false, code: 'GRANT_NOT_ON_CHAIN', reason: 'the ledger has no approval.standing_granted event for ' + fresh.id };
      }
      const drift = grantDrift(fresh, recorded.data, chain);
      if (drift) return { ok: false, code: 'GRANT_DRIFT', reason: 'the grant on the file and the chain disagree: ' + drift };
      const revoked = chain.find((e) => e.type === 'approval.standing_revoked' && e.data && e.data.grantId === fresh.id);
      if (revoked && !fresh.revokedAt) {
        return { ok: false, code: 'GRANT_REVOKED', reason: 'the grant was revoked at ' + revoked.ts + ', which the file does not record' };
      }
      fresh.uses = Array.isArray(fresh.uses) ? fresh.uses : [];
      fresh.uses.push(usedAt);
      return { ok: true, grants: onFile, grant: fresh };
    }, { lockHeld: held });
    if (!outcome || outcome.ok !== true) return outcome || { ok: false, code: 'SPEND_FAILED' };
    // Keep this process's view in step with the file, so the read-only views do not lag behind.
    const memory = standingGrants.get(outcome.grant.id);
    if (memory && Array.isArray(outcome.grant.uses)) memory.uses = outcome.grant.uses.slice();
    return { ok: true, grant: outcome.grant, lockMode: outcome.lockMode, lockFile: outcome.lockFile };
  }

  // ---- standing grants (v0.2) ----------------------------------------------
  // A standing grant is the same approval the human gives at the gate, given once, in advance,
  // for one named task, with three kinds of limit:
  //   - which actions it covers: an explicit list, no wildcards, never R4
  //   - the conditions on their parameters, in the one scope language: {allow}, {allowPrefix},
  //     {max}. A ceiling is a {max} rule. A breached condition means the step is NOT covered.
  //   - a budget ({maxUses}, optional {perDay}) and an expiry date.
  // Anything outside it needs the human at the gate. Silence is never approval.
  function dayKey(date) {
    return new Date(date).toISOString().slice(0, 10);
  }

  function standingView(grant) {
    return {
      id: grant.id, capability: grant.capability, actions: grant.actions.slice(),
      params: grant.params, budget: grant.budget, expiresAt: grant.expiresAt,
      note: grant.note, createdAt: grant.createdAt, revokedAt: grant.revokedAt,
      uses: grant.uses.length, spent: grant.uses.length,
      remaining: Math.max(0, grant.budget.maxUses - grant.uses.length)
    };
  }

  // ---- the grants file (v0.3) ----------------------------------------------
  // Writing the grants file can fail - a lock held by another process, a lock lost between the
  // check and the write - and a caller that ignores that is announcing something that did not
  // happen. The result is returned so every caller can decide before it speaks.
  function persistGrants() {
    if (!grantsStore) return { ok: true, persisted: false };
    const saved = grantsStore.saveAll(Array.from(standingGrants.values()));
    if (!saved || typeof saved !== 'object') return { ok: true, persisted: true };
    return saved;
  }

  function normaliseGrant(raw) {
    const budgetIn = raw.budget || {};
    return {
      id: String(raw.id),
      capability: String(raw.capability),
      actions: raw.actions.slice(),
      params: raw.params || {},
      budget: {
        maxUses: budgetIn.maxUses,
        perDay: budgetIn.perDay === undefined ? null : budgetIn.perDay
      },
      expiresAt: new Date(raw.expiresAt).toISOString(),
      note: raw.note || null,
      createdBy: raw.createdBy || { kind: 'human', userId },
      // The signature the grant was created with travels with it: authorize() accepts a signed grant
      // in place of a per-run statement, so a loaded grant that lost its signature would stop
      // covering unattended runs (which is the safe direction, but it would be a silent one).
      signedBy: raw.signedBy && raw.signedBy.kind === 'human-key' ? { kind: 'human-key', fingerprint: raw.signedBy.fingerprint || null } : null,
      createdAt: raw.createdAt || new Date(now()).toISOString(),
      revokedAt: raw.revokedAt || null,
      uses: Array.isArray(raw.uses) ? raw.uses.slice() : []
    };
  }

  // A loaded grant is data from a file, so it is checked as strictly as a new one. Anything that
  // does not hold is refused, not repaired: a grant nobody can vouch for is not a grant.
  function checkLoadedGrant(raw) {
    if (!raw || typeof raw !== 'object') return 'not an object';
    if (typeof raw.id !== 'string' || !raw.id) return 'no id';
    if (typeof raw.capability !== 'string' || !raw.capability) return 'no capability';
    if (!Array.isArray(raw.actions) || raw.actions.length === 0) return 'no actions';
    for (const action of raw.actions) {
      if (typeof action !== 'string' || action.includes('*')) return 'action is not an explicit name';
      if (!registry.has(action)) return 'unknown action ' + action;
      if (registry.get(action).riskLevel === 'R4') return 'R4 can never be covered by a standing grant';
    }
    if (!raw.budget || !Number.isInteger(raw.budget.maxUses) || raw.budget.maxUses < 1) return 'no usable budget';
    if (raw.budget.perDay !== null && raw.budget.perDay !== undefined && (!Number.isInteger(raw.budget.perDay) || raw.budget.perDay < 1)) {
      return 'perDay is not a positive integer';
    }
    if (!raw.expiresAt || !Number.isFinite(new Date(raw.expiresAt).getTime())) return 'no expiry';
    if (raw.uses !== undefined && !Array.isArray(raw.uses)) return 'uses is not an array';
    return null;
  }

  // What the file says versus what the chain recorded for the same grant. Anything that would make
  // the grant wider than the owner made it is a refusal, not a silent load.
  function grantDrift(raw, recorded, chain) {
    const same = (left, right) => canonical(left) === canonical(right);
    if (String(raw.capability) !== String(recorded.capability)) return 'capability differs from the chain';
    if (!same(raw.actions, recorded.actions)) return 'actions differ from the chain';
    if (!same(raw.params || {}, recorded.params || {})) return 'params differ from the chain';
    if (!same(raw.budget, recorded.budget)) return 'budget differs from the chain';
    if (new Date(raw.expiresAt).getTime() !== new Date(recorded.expiresAt).getTime()) return 'expiresAt differs from the chain';
    const spentOnChain = chain
      .filter((e) => e.type === 'approval.standing_used' && e.data && e.data.grantId === raw.id)
      .reduce((max, e) => Math.max(max, Number(e.data.uses) || 0), 0);
    const usesOnFile = Array.isArray(raw.uses) ? raw.uses.length : 0;
    if (usesOnFile < spentOnChain) {
      return 'the file records ' + usesOnFile + ' uses and the chain records ' + spentOnChain + ', so the entry would refund spent capacity';
    }
    return null;
  }

  function loadGrants() {
    if (!grantsStore) return { loaded: 0, refused: [] };
    const stored = grantsStore.load() || [];
    const refused = [];
    const chain = ledger.list();
    for (const raw of stored) {
      const problem = checkLoadedGrant(raw);
      if (problem) {
        refused.push({ id: raw && raw.id, reason: problem });
        continue;
      }
      // The chain is the record of authority. A grant the chain does not know about is not loaded,
      // and neither is a grant whose file entry says something the chain does not: the file is
      // writable by anyone who can write the workspace, so an edited entry must not widen a grant,
      // move its expiry, or refund its spent uses.
      const granted = chain.filter((e) => e.type === 'approval.standing_granted' && e.data && e.data.grantId === raw.id).pop();
      if (!granted) {
        refused.push({ id: raw.id, reason: 'the ledger has no approval.standing_granted event for it' });
        continue;
      }
      const drift = grantDrift(raw, granted.data, chain);
      if (drift) {
        refused.push({ id: raw.id, reason: drift });
        continue;
      }
      const grant = normaliseGrant(raw);
      // Revocation wins, from whichever side it is recorded on.
      const revoked = chain.find((e) => e.type === 'approval.standing_revoked' && e.data && e.data.grantId === raw.id);
      if (revoked && !grant.revokedAt) grant.revokedAt = revoked.ts;
      standingGrants.set(grant.id, grant);
    }
    for (const item of refused) {
      // The refusal stands either way; the incident is the record of it. A ledger that cannot be
      // appended to (because it is already broken) must not turn a refusal into a crash at start.
      try {
        incident('STANDING_GRANT_NOT_LOADED', { taskId: null, grantId: item.id, reason: item.reason });
      } catch (err) {
        item.notRecorded = String(err && err.message ? err.message : err);
      }
    }
    return { loaded: standingGrants.size, refused };
  }

  function grantStandingGrant(input) {
    const req = input || {};
    requireHumanStatement(req, {
      operation: 'grant-standing', subjectId: req.id,
      subject: { id: req.id, capability: req.capability, actions: req.actions, params: req.params, budget: req.budget, expiresAt: req.expiresAt }
    });
    const id = String(req.id || '').trim();
    if (!id) throw new Error('grantStandingGrant: id required');
    if (standingGrants.has(id)) throw new Error('grantStandingGrant: duplicate grant id ' + id);
    const capability = String(req.capability || '').trim();
    if (!capability) throw new Error('grantStandingGrant: capability (the named task) is required');
    const actions = Array.isArray(req.actions) ? req.actions.slice() : [];
    if (actions.length === 0) throw new Error('grantStandingGrant: actions required - a grant that covers nothing is a mistake, not a default');
    for (const action of actions) {
      if (typeof action !== 'string' || !action || action.includes('*')) {
        throw new Error('grantStandingGrant: actions must be explicit action names, no wildcards');
      }
      if (!registry.has(action)) throw new Error('grantStandingGrant: unknown action ' + action);
      const level = registry.get(action).riskLevel;
      if (level === 'R4') throw new Error('grantStandingGrant: R4 (money, keys, final deletion) can never be covered by a standing grant');
      if ((level === 'R2' || level === 'R3') && !(req.params && req.params[action])) {
        throw new Error('grantStandingGrant: action ' + action + ' is ' + level + ' - a standing approval for it must declare conditions (params scope): who it may be sent to, or the ceiling on an amount');
      }
    }
    if (!req.expiresAt || !Number.isFinite(new Date(req.expiresAt).getTime())) {
      throw new Error('grantStandingGrant: expiresAt required - a standing approval with no expiry is an open door');
    }
    if (new Date(req.expiresAt).getTime() <= new Date(now()).getTime()) {
      throw new Error('grantStandingGrant: expiresAt is already in the past');
    }
    const budgetIn = req.budget || {};
    const maxUses = budgetIn.maxUses;
    if (!Number.isInteger(maxUses) || maxUses < 1) throw new Error('grantStandingGrant: budget.maxUses must be a positive integer');
    const perDay = budgetIn.perDay === undefined || budgetIn.perDay === null ? null : budgetIn.perDay;
    if (perDay !== null && (!Number.isInteger(perDay) || perDay < 1)) throw new Error('grantStandingGrant: budget.perDay must be a positive integer');
    const grant = {
      id,
      capability,
      actions,
      params: req.params || {},
      budget: { maxUses, perDay },
      expiresAt: new Date(req.expiresAt).toISOString(),
      note: req.note || null,
      createdBy: { kind: 'human', userId },
      // The signature that created it. authorize() accepts this grant in place of a per-run
      // statement, so the fingerprint has to travel with the grant.
      signedBy: { kind: 'human-key', fingerprint: humanFingerprint },
      createdAt: new Date(now()).toISOString(),
      revokedAt: null,
      uses: []
    };
    // The chain is written first, then the file, and only then does the grant exist in memory. A
    // grant that is live in memory but absent from the chain would be usable on a path that does
    // not read the file, with no record of where it came from.
    ledger.append({
      type: 'approval.standing_granted', taskId: null, actor: 'user:' + userId,
      data: {
        grantId: id, capability, actions, params: grant.params, budget: grant.budget,
        expiresAt: grant.expiresAt, note: grant.note
      }
    });
    standingGrants.set(id, grant);
    const saved = persistGrants();
    if (saved && saved.ok === false) {
      standingGrants.delete(id);
      throw new Error('GRANTS_UNWRITABLE: the grant ' + id + ' was recorded in the chain but not written to the grants file (' +
        (saved.code || 'unknown') + '), so it was not created');
    }
    return standingView(grant);
  }

  // An attestation mints no authority and grants nothing: it is the kernel saying, with its own
  // key, what the chain looked like at a moment, so somebody holding the public key can check that
  // statement later without trusting the program that made it. It is how an export or an anchor becomes
  // something a person can hand to somebody else.
  function attest(input) {
    const req = input || {};
    // The kernel says what the chain looked like. It reads the head and length itself, so the
    // signature is about the ledger and not about a number the caller passed in; a caller that
    // supplies its own has to match what the kernel sees.
    let seen = null;
    try {
      seen = typeof ledger.verify === 'function' ? ledger.verify() : null;
    } catch (err) {
      seen = null;
    }
    if (!seen || seen.ok !== true) {
      throw new Error('ATTEST_UNVERIFIED: the kernel will not attest a chain that does not verify');
    }
    if (req.head !== undefined && req.head !== null && String(req.head) !== String(seen.head)) {
      throw new Error('ATTEST_MISMATCH: the caller attested head ' + String(req.head) + ' but the ledger head is ' + String(seen.head));
    }
    if (req.length !== undefined && req.length !== null && Number(req.length) !== Number(seen.length)) {
      throw new Error('ATTEST_MISMATCH: the caller attested length ' + String(req.length) + ' but the ledger has ' + String(seen.length) + ' events');
    }
    // No human signature here, on purpose. An attestation mints no authority and grants nothing: the
    // signature on it is the kernel's own, and it says only what the kernel can see, so there is
    // nothing for a caller to forge by asking for one. Gating it behind a passphrase would have put a
    // prompt on the end of every run and taught people to type it without reading.
    const what = req.what || 'ledger-head';
    const payload = {
      what,
      head: String(seen.head || ''),
      length: Number(seen.length || 0),
      at: String(req.at || now()),
      block: req.block || null
    };
    const body = canonical(payload);
    const signature = port.sign(body, privateKey);
    const digest = port.sha256(body);
    ledger.append({
      type: 'ledger.attested',
      taskId: req.taskId || null,
      actor: 'authority-kernel',
      data: { what: payload.what, head: payload.head, length: payload.length, at: payload.at, digest, block: payload.block }
    });
    return { payload, body, digest, signature, publicKeyPem: keys.publicKeyPem };
  }

  function revokeStandingGrant(input) {
    const req = input || {};
    requireHumanStatement(req, {
      operation: 'revoke-standing', subjectId: req.id,
      subject: { id: req.id, reason: req.reason }
    });
    const grant = standingGrants.get(req.id);
    if (!grant) throw new Error('revokeStandingGrant: unknown grant ' + req.id);
    const previousRevokedAt = grant.revokedAt || null;
    grant.revokedAt = new Date(now()).toISOString();
    // A revocation takes effect in the file before it is announced in the chain: if this process
    // dies in between, the grant is still revoked on the next start, which is the safe direction.
    // But if the write fails, the opposite is true: the file is what the spend path reads, so a
    // revocation that only reached memory would be announced and not enforced. The memory is put
    // back and the caller is told.
    const saved = persistGrants();
    if (saved && saved.ok === false) {
      grant.revokedAt = previousRevokedAt;
      throw new Error('GRANTS_UNWRITABLE: the revocation of ' + grant.id + ' was not written to the grants file (' +
        (saved.code || 'unknown') + '), so it was not announced and the grant is still live');
    }
    ledger.append({
      type: 'approval.standing_revoked', taskId: null, actor: 'user:' + userId,
      data: { grantId: grant.id, capability: grant.capability, reason: req.reason || 'revoked by the owner' }
    });
    return standingView(grant);
  }

  // Does a live grant cover this step, right now? Used by the agent to decide what may run
  // unattended, and by findApproval to turn a covered step into an approval reference.
  function standingFor(capability, action, riskLevel, params) {
    const nowMs = new Date(now()).getTime();
    const today = dayKey(now());
    for (const grant of standingGrants.values()) {
      if (grantCovers(grant, capability, action, riskLevel, params, nowMs, today)) return grant;
    }
    return null;
  }

  function listStandingGrants() {
    return Array.from(standingGrants.values()).map(standingView);
  }

  // A read-only look, so the agent can show the human what will run and what will wait.
  // It never consumes budget and never appends to the ledger.
  function standingCoverage(input) {
    const req = input || {};
    const steps = req.steps || [];
    const supplied = Array.isArray(req.provenance) ? req.provenance : [];
    const rows = [];
    for (let index = 0; index < steps.length; index++) {
      const step = steps[index];
      // The same trace the authorization will use, and the same absence: a step nobody traced is
      // untraced here too, so this view and the authorization cannot disagree.
      const trace = supplied[index] || null;
      let assessed;
      try {
        assessed = assessStep(step, null, trace);
      } catch (err) {
        rows.push({
          action: step && step.action, riskLevel: null, decision: 'DENY', code: 'FAIL_CLOSED',
          approvalKind: null, needsApproval: true, covered: false, grantId: null
        });
        continue;
      }
      const needsApproval = assessed.decision === 'NEEDS_APPROVAL';
      const grant = needsApproval ? standingFor(req.capability, assessed.action, assessed.riskLevel, assessed.params) : null;
      rows.push({
        action: assessed.action,
        riskLevel: assessed.riskLevel,
        decision: assessed.decision,
        code: assessed.code,
        approvalKind: assessed.approvalKind || null,
        needsApproval,
        covered: Boolean(grant),
        grantId: grant ? grant.id : null
      });
    }
    return rows;
  }

  // ---- assessment ----------------------------------------------------------
  // A parameter value that came out of a tool result is not the same thing as one the person
  // typed, and the difference is a decision, not a display detail: a recipient, a path or a URL
  // that a page chose is refused outright. A body that quotes a page is marked and allowed,
  // because the person reading the dialog can see the mark and judge the text.
  function assessStep(step, advisory, provenance) {
    // Unknown = DENY: an action that is not in the registry has no risk level and no scope.
    if (!registry.has(step.action)) {
      return {
        action: step.action, params: step.params, riskLevel: null,
        decision: 'DENY', code: 'UNKNOWN_ACTION',
        reason: 'action is not in the ToolRegistry: ' + String(step.action)
      };
    }
    // classify() is the parameter-aware reading. A risk engine that only offers assess() is
    // still honoured, but the agent's own engine always offers classify().
    const riskInput = { action: step.action, params: step.params, advisory };
    const riskResult = typeof risk.classify === 'function' ? risk.classify(riskInput) : risk.assess(riskInput);
    if (!riskResult.level) {
      return {
        action: step.action, params: step.params, riskLevel: null, risk: riskResult,
        decision: 'DENY', code: 'UNKNOWN_RISK', reason: riskResult.reason
      };
    }
    const policyResult = policy.evaluate({
      action: step.action, params: step.params, riskLevel: riskResult.level
    });
    const destinationFields = DESTINATION_FIELDS[step.action] || [];
    if (destinationFields.length > 0 && !provenance) {
      return {
        action: step.action, params: step.params, riskLevel: riskResult.level,
        verification: RISK_TABLE[riskResult.level].verification, risk: riskResult, provenance: null,
        decision: 'DENY', approvalKind: policyResult.approvalKind || null,
        code: 'PROVENANCE_REQUIRED',
        reason: 'the plan names a destination (' + destinationFields.join(', ') + ') and no provenance trace was supplied for it'
      };
    }
    const tainted = provenance && Array.isArray(provenance.taintedDestinations) ? provenance.taintedDestinations : [];
    if (tainted.length > 0) {
      return {
        action: step.action,
        params: step.params,
        riskLevel: riskResult.level,
        verification: RISK_TABLE[riskResult.level].verification,
        risk: riskResult,
        provenance: provenance,
        decision: 'DENY',
        approvalKind: policyResult.approvalKind || null,
        code: 'TAINTED_DESTINATION',
        reason: 'the destination came from a tool result, not from the request: ' + tainted.join(', ')
      };
    }
    return {
      action: step.action,
      params: step.params,
      riskLevel: riskResult.level,
      verification: RISK_TABLE[riskResult.level].verification,
      risk: riskResult,
      provenance: provenance || null,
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
    // Provenance arrives as one trace per step, computed by the caller from the request text and the
    // tool results it has read. A step with no trace is refused when it names a destination
    // (PROVENANCE_REQUIRED): the taint check can only refuse what it is told about, so an absent
    // trace is a refusal, not a default. Nothing here fills one in.
    const provenance = Array.isArray(req.provenance) ? req.provenance : [];
    if (provenance.length > 0) {
      ledger.append({
        type: 'provenance.traced', taskId: req.taskId, actor: 'authority-kernel',
        data: {
          steps: provenance.map((row, index) => ({
            action: row && row.action !== undefined ? row.action : (steps[index] && steps[index].action),
            traced: Boolean(row),
            fields: row ? row.fields : null,
            marked: row ? row.marked : [],
            taintedDestinations: row ? row.taintedDestinations : []
          }))
        }
      });
    }
    for (let index = 0; index < steps.length; index++) {
      const step = steps[index];
      let a;
      try {
        a = assessStep(step, req.advisory && req.advisory[step.action], provenance[index]);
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
      // The position of the step in the plan. Two steps of one action are two steps, and whoever
      // grants an approval has to name the one they saw: an action name is not an address.
      a.index = index;
      assessments.push(a);
    }
    let decision = 'ALLOW';
    let riskLevel = 'R0';
    // Fail closed on the decision itself: a policy engine that returns a value this kernel does
    // not know is not saying "allow", and reading it as one would make a typo into a permission.
    const KNOWN_DECISIONS = ['ALLOW', 'NEEDS_APPROVAL', 'DENY'];
    for (const a of assessments) {
      if (!KNOWN_DECISIONS.includes(a.decision)) {
        a.reason = 'the policy returned an unknown decision (' + String(a.decision) + '), so the step is denied';
        a.code = 'UNKNOWN_DECISION';
        a.decision = 'DENY';
      }
      if (a.riskLevel) riskLevel = maxRisk(riskLevel, a.riskLevel);
      if (a.decision === 'DENY') decision = 'DENY';
      else if (a.decision === 'NEEDS_APPROVAL' && decision !== 'DENY') decision = 'NEEDS_APPROVAL';
    }
    const assessedEvent = ledger.append({
      type: 'kernel.assessed', taskId: req.taskId, actor: 'authority-kernel',
      data: {
        decision, riskLevel,
        steps: assessments.map((a) => ({
          action: a.action, riskLevel: a.riskLevel, decision: a.decision, code: a.code, reason: a.reason,
          // Whether the caller supplied a provenance trace for this step. The taint check can only
          // refuse what it is told about, so an absent trace is written down here rather than
          // passing silently as an untainted step.
          traced: Boolean(a.provenance),
          marked: a.provenance ? a.provenance.marked : [],
          taintedDestinations: a.provenance ? a.provenance.taintedDestinations : []
        }))
      }
    });
    assessmentRefs.set(req.taskId, { seq: assessedEvent.seq, hash: assessedEvent.hash, type: 'kernel.assessed' });
    return { taskId: req.taskId, assessments, decision, riskLevel };
  }

  // ---- capsule -------------------------------------------------------------
  function sign(body) {
    return port.sign(canonical(body), privateKey);
  }

  function verifySignature(capsule) {
    const { signature, ...body } = capsule;
    return port.verify(canonical(body), publicKey, signature);
  }

  // A standing grant the human signed can stand in for a per-run statement: the signature is on the
  // grant, and the grant names exactly what may run. A grant created before this rule has no
  // signature on record and does not count.
  function signedGrantCovers(capability, steps) {
    for (const grant of standingGrants.values()) {
      if (!grant || grant.capability !== capability || grant.revokedAt) continue;
      if (!grant.signedBy || grant.signedBy.kind !== 'human-key') continue;
      const actions = new Set(grant.actions || []);
      if ((steps || []).every((step) => step && actions.has(step.action))) return true;
    }
    return false;
  }

  function authorize(input) {
    const req = input || {};
    const taskId = req.taskId;
    if (!taskId) throw new Error('authorize: taskId required');
    if (!req.agentId) throw new Error('authorize: agentId required');
    const plan = assessPlan({ taskId, steps: req.steps, advisory: req.advisory, provenance: req.provenance });

    if (plan.decision === 'DENY') {
      const denied = plan.assessments.filter((a) => a.decision === 'DENY');
      ledger.append({ type: 'kernel.refused', taskId, actor: 'authority-kernel', data: { code: 'PLAN_DENIED', denied } });
      const err = new Error('POLICY_DENY: ' + denied.map((d) => d.code + ' ' + d.reason).join(' | '));
      err.code = 'POLICY_DENY';
      err.assessments = plan.assessments;
      throw err;
    }

    // Two phases. The precheck looks at every step and spends nothing; only when the whole plan can
    // be approved does the commit phase consume an approval or a standing-grant use. A plan that
    // fails on its second step used to leave the first step's approval spent.
    const approvalRefs = [];
    const missing = [];
    const ready = [];
    for (const a of plan.assessments) {
      if (a.decision !== 'NEEDS_APPROVAL') continue;
      const peeked = peekApproval(taskId, a.action, a.riskLevel, a.params);
      if (peeked) { ready.push({ assessment: a, approval: peeked }); continue; }
      const grant = req.capability ? standingFor(req.capability, a.action, a.riskLevel, a.params) : null;
      if (grant) { ready.push({ assessment: a, grant }); continue; }
      missing.push({ action: a.action, index: a.index, riskLevel: a.riskLevel, approvalKind: a.approvalKind, reason: a.reason, params: a.params });
    }
    if (missing.length > 0) {
      ledger.append({ type: 'kernel.approval_required', taskId, actor: 'authority-kernel', data: { missing } });
      const err = new Error('APPROVAL_REQUIRED: ' + missing.map((m) => m.action + ' needs ' + m.approvalKind).join(' | '));
      err.code = 'APPROVAL_REQUIRED';
      err.missing = missing;
      err.assessments = plan.assessments;
      throw err;
    }

    // A capsule is issued to a human request. The human's signature names the plan: the task, the
    // agent, the capability and the steps, hashed. For an unattended run the human signed the
    // standing grant instead, and that signed grant is what the capsule rests on; the object literal
    // that used to be enough here is gone.
    if (req.statement) {
      requireHumanStatement(req, {
        operation: 'authorize', taskId: req.taskId, subjectId: req.taskId,
        subject: { taskId: req.taskId, agentId: req.agentId, capability: req.capability || null, steps: req.steps }
      });
    } else if (!req.capability || !signedGrantCovers(req.capability, req.steps || [])) {
      const claim = req.authority && req.authority.kind ? String(req.authority.kind) : 'none';
      if (claim !== 'human') {
        incident('NO_SELF_AUTHORIZATION', {
          taskId: req.taskId || null, attemptedBy: claim, attempted: 'issue an authorization capsule',
          note: 'authority must be the human owner; agents hold no authority'
        });
      }
      incident('HUMAN_SIGNATURE_REQUIRED', { taskId: req.taskId || null, action: null, operation: 'authorize', reason: 'no statement and no signed standing grant' });
      const err = new Error('HUMAN_SIGNATURE_REQUIRED: issuing a capsule needs a statement signed by the human key, or a standing grant a human signed');
      err.code = 'HUMAN_SIGNATURE_REQUIRED';
      throw err;
    }
    // Batch 1(c): the approvals file and the grants file are spent inside one lock, and if a step
    // fails after an earlier step already spent, both files are put back as they were. Without this a
    // plan that spends an approval and then cannot spend its grant leaves the approval spent.
    const commitAndIssue = () => {
      for (const item of ready) {
        const a = item.assessment;
        if (item.approval) {
          const spent = consumeApproval(item.approval.id, { lockHeld: Boolean(stateTransaction) });
          if (spent.ok !== true) {
            // Another process spent it between the precheck and here, or it expired in between.
            incident('APPROVAL_CONSUME_REFUSED', { taskId, action: a.action, approvalId: item.approval.id, code: spent.code });
            ledger.append({ type: 'kernel.approval_required', taskId, actor: 'authority-kernel', data: { missing: [{ action: a.action, riskLevel: a.riskLevel, approvalKind: a.approvalKind, reason: spent.code }] } });
            const err = new Error('APPROVAL_REQUIRED: ' + a.action + ' needs ' + a.approvalKind + ' (' + spent.code + ')');
            err.code = 'APPROVAL_REQUIRED';
            err.missing = [{ action: a.action, index: a.index, riskLevel: a.riskLevel, approvalKind: a.approvalKind, reason: spent.code, params: a.params }];
            err.assessments = plan.assessments;
            throw err;
          }
          approvalRefs.push({
            id: spent.approval.id, action: spent.approval.action, riskLevel: spent.approval.riskLevel,
            kind: spent.approval.kind, approvedBy: spent.approval.approvedBy,
            // Carried so the gateway can re-check the grant at the moment of the effect. An R4
            // approval rests on a policy grant, and a grant revoked or exhausted after the capsule
            // was signed used to leave the capsule runnable.
            taskId: spent.approval.taskId, policyGrantId: spent.approval.policyGrantId || null
          });
          continue;
        }
        const standing = findStandingApproval(taskId, a.action, a.riskLevel, req.capability, a.params, { lockHeld: Boolean(stateTransaction) });
        if (!standing) {
          const err = new Error('APPROVAL_REQUIRED: ' + a.action + ' needs ' + a.approvalKind + ' (the grant could not be spent)');
          err.code = 'APPROVAL_REQUIRED';
          err.missing = [{ action: a.action, index: a.index, riskLevel: a.riskLevel, approvalKind: a.approvalKind, reason: 'grant spend refused', params: a.params }];
          err.assessments = plan.assessments;
          throw err;
        }
        approvalRefs.push({ id: standing.id, action: standing.action, riskLevel: standing.riskLevel, kind: standing.kind, approvedBy: standing.approvedBy });
      }

      const allowedActions = Array.from(new Set(req.steps.map((s) => s.action)));
      const issuedAt = new Date(now()).toISOString();
      const expiresAt = new Date(new Date(now()).getTime() + (req.ttlMs || ttlMs)).toISOString();
      // The capsule's riskLevel is the highest step in the plan, which is what the gate needs. The
      // verification level is per step, from that step's own table row, so an R1 write next to an R3
      // send is verified as a write (V2) instead of inheriting the send's security review (V4).
      const actionLevels = {};
      for (const row of plan.assessments) {
        if (row && row.action) actionLevels[row.action] = row.riskLevel;
      }
      const body = {
        id: 'cap-' + port.randomHex(9),
        taskId,
        agentId: req.agentId,
        userId,
        allowedActions,
        scope: req.scope || deriveScope(req.steps),
        riskLevel: plan.riskLevel,
        actionLevels,
        approvals: approvalRefs,
        issuedAt,
        expiresAt,
        maxUses: Number.isInteger(req.maxUses) ? req.maxUses : req.steps.length,
        nonce: port.randomHex(16),
        // Batch 1(d): the permit names itself, the constitution it was issued under, and the rows that
        // support it, so a ledger entry can point at a permit and a permit can point at its evidence.
        policyVersion: POLICY_VERSION,
        evidence: approvalRefs.map((ref) => ref.id).concat(evidenceFor(taskId).map((row) => 'ledger#' + row.seq))
      };
      body.permitId = body.id;
      const capsule = Object.assign({}, body, { signature: sign(body) });
      const shapeErrors = validateCapsuleShape(capsule);
      if (shapeErrors.length > 0) throw new Error('capsule shape invalid: ' + shapeErrors.join('; '));
      issuedCapsules.set(capsule.id, capsule);
      ledger.append({
        type: 'capsule.issued', taskId, actor: 'authority-kernel',
        data: {
          capsule: body, signatureHash: sha256(capsule.signature),
          permitId: capsule.permitId, policyVersion: capsule.policyVersion, evidence: capsule.evidence
        }
      });
      return capsule;
    };

    if (!stateTransaction) return commitAndIssue();
    return stateTransaction.run(() => {
      const before = snapshotSpendState();
      try {
        return commitAndIssue();
      } catch (err) {
        restoreSpendState(before, err);
        throw err;
      }
    });
  }

  // The one operation that clears the record, and it is the authority's: it archives the journal,
  // starts a new chain, and names the head it continues from. The three steps are not separable on
  // purpose - a caller that could archive without resetting, or reset without archiving, would leave
  // an authority believing in a chain the file no longer holds, which is exactly the state this
  // operation exists to make impossible.
  //
  // `rotate` is the host's, because the core owns no filesystem: it archives the journal and leaves
  // an empty one in its place, and it returns what it did.
  function clearState(input) {
    const req = input || {};
    const rotate = typeof req.rotate === 'function' ? req.rotate : (options.rotateJournal || null);
    if (typeof rotate !== 'function') {
      throw new Error('CLEAR_NO_ROTATION: the authority was not given a way to archive its journal');
    }
    if (typeof ledger.reset !== 'function') {
      throw new Error('CLEAR_UNSUPPORTED: this ledger cannot be reset');
    }
    const before = { head: ledger.head().hash, length: ledger.length };
    const rotated = rotate() || {};
    const previous = ledger.reset();
    // Everything the kernel derived from the chain that is now archived: a capsule minted before
    // the clear is not evidence for anything after it, and neither is a revocation, an approval or
    // a standing grant's spend count.
    issuedCapsules.clear();
    revocations.clear();
    approvals.clear();
    policyGrants.clear();
    standingGrants.clear();
    standingUses.clear();
    assessmentRefs.clear();
    usedNonces.clear();
    const event = ledger.append({
      type: 'state.cleared',
      taskId: null,
      actor: 'user:' + userId,
      data: {
        archivedTo: rotated.archivedTo || null,
        previousHead: previous.head || before.head,
        previousLength: previous.length,
        archivedCheckpoint: rotated.archivedCheckpoint || null,
        // What the gate that allowed this clear decided. The agent asked the person; the authority
        // records the answer on the chain it is starting, so the reason survives the clear.
        riskLevel: req.riskLevel || null,
        approvalKind: req.approvalKind || null,
        approvedBy: req.approvedBy || null
      }
    });
    return {
      ok: true,
      status: 'CLEARED',
      archivedTo: rotated.archivedTo || null,
      previousHead: previous.head || before.head,
      previousLength: previous.length,
      event: { seq: event.seq, hash: event.hash }
    };
  }

  function revoke(capsuleId, input) {
    const req = input || {};
    // No default: an absent statement is a refusal, not the owner.
    if (!capsuleId) throw new Error('revoke: capsuleId required');
    requireHumanStatement(req, {
      operation: 'revoke-capsule', taskId: req.taskId || null, subjectId: capsuleId,
      subject: { capsuleId, reason: req.reason }
    });
    const record = { capsuleId, at: new Date(now()).toISOString(), by: 'user:' + userId, reason: req.reason || 'revoked' };
    revocations.set(capsuleId, record);
    ledger.append({ type: 'capsule.revoked', taskId: req.taskId || null, actor: 'user:' + userId, data: record });
    return record;
  }

  // ---- permits (the seam) --------------------------------------------------
  // A permit is the execution-time ticket the agent process holds for one call: the capsule it
  // spends a use of, the action, the hash of the params, which use this is, and a 30 second window.
  // It is signed with the kernel key, so a registry in another process can check it without holding
  // the key, and it is single use, so a replay inside its window buys nothing.
  //
  // This is the counter the authority keeps. The gateway keeps its own use counter today
  // (state/gateway.json) and the two agree only once the gateway asks for permits instead of
  // counting for itself; until then a permit is a second opinion, not the only one.
  const permitUses = new Map(); // capsuleId -> uses already permitted
  const issuedPermits = new Map(); // permitId -> permit

  function permit(input) {
    const req = input || {};
    const capsuleId = String(req.capsuleId || '');
    const action = String(req.action || '');
    if (!capsuleId) throw new Error('PERMIT_NO_CAPSULE: a permit names the capsule it spends');
    if (!action) throw new Error('PERMIT_NO_ACTION: a permit names the action it covers');
    const capsule = issuedCapsules.get(capsuleId);
    if (!capsule) {
      incident('PERMIT_UNKNOWN_CAPSULE', { taskId: req.taskId || null, action, capsuleId });
      throw new Error('PERMIT_UNKNOWN_CAPSULE: ' + capsuleId + ' is not a capsule this authority issued');
    }
    if (revocations.has(capsuleId)) {
      incident('PERMIT_REVOKED', { taskId: capsule.taskId || null, action, capsuleId });
      throw new Error('PERMIT_REVOKED: ' + capsuleId + ' was revoked');
    }
    if (new Date(capsule.expiresAt).getTime() <= new Date(now()).getTime()) {
      throw new Error('PERMIT_EXPIRED: ' + capsuleId + ' expired at ' + capsule.expiresAt);
    }
    if (!(capsule.allowedActions || []).includes(action)) {
      incident('PERMIT_ACTION_NOT_ALLOWED', { taskId: capsule.taskId || null, action, capsuleId });
      throw new Error('PERMIT_ACTION_NOT_ALLOWED: ' + action + ' is not in ' + capsuleId);
    }
    const paramsHash = String(req.paramsHash || '');
    if (!/^[0-9a-f]{64}$/.test(paramsHash)) {
      throw new Error('PERMIT_NO_PARAMS_HASH: a permit is bound to the hash of the params it covers');
    }
    const used = permitUses.get(capsuleId) || 0;
    const maxUses = Number.isInteger(capsule.maxUses) ? capsule.maxUses : 1;
    if (used >= maxUses) {
      incident('PERMIT_EXHAUSTED', { taskId: capsule.taskId || null, action, capsuleId });
      throw new Error('PERMIT_EXHAUSTED: ' + capsuleId + ' has no uses left (' + used + '/' + maxUses + ')');
    }
    const issuedAt = new Date(now()).toISOString();
    const ttlMs = Number.isInteger(req.ttlMs) && req.ttlMs > 0 ? Math.min(req.ttlMs, 60000) : 30000;
    const body = {
      permitId: 'pmt-' + port.randomHex(9),
      capsuleId,
      action,
      paramsHash,
      useIndex: used,
      issuedAt,
      expiresAt: new Date(new Date(now()).getTime() + ttlMs).toISOString()
    };
    const signed = Object.assign({}, body, { signature: sign(body), publicKeyPem: keys.publicKeyPem });
    permitUses.set(capsuleId, used + 1);
    issuedPermits.set(signed.permitId, signed);
    ledger.append({
      type: 'permit.issued', taskId: capsule.taskId || null, actor: 'authority-kernel',
      data: { permitId: signed.permitId, capsuleId, action, paramsHash, useIndex: used, expiresAt: signed.expiresAt }
    });
    return signed;
  }

  // Read-only, and the only thing a caller learns about permits it did not mint.
  function getPermit(permitId) {
    return issuedPermits.get(String(permitId || '')) || null;
  }

  function permitsUsed(capsuleId) {
    return permitUses.get(String(capsuleId || '')) || 0;
  }

  // Live check. The gateway calls this on every tool call, never a snapshot.
  // A revocation and a quarantine are decisions, and a decision that lives only in one process's
  // memory is undone by a restart. Both are rebuilt from the chain at construction, the same way the
  // standing grants are.
  function rebuildAuthorityState() {
    let events = [];
    try {
      events = ledger.list();
    } catch (err) {
      events = [];
    }
    for (const event of events) {
      if (!event || !event.data) continue;
      if (event.type === 'capsule.revoked' && event.data.capsuleId) {
        revocations.set(event.data.capsuleId, event.data);
      }
      if (event.type === 'agent.state_changed' && event.data.agentId && event.data.to) {
        agentStates.set(event.data.agentId, event.data.to);
      }
    }
    return { revocations: revocations.size, agents: agentStates.size };
  }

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
    if (current === state) return { agentId, state };
    const releasing = current === 'QUARANTINED' && state === 'ACTIVE';
    if (releasing) {
      // Releasing a quarantine is the human's decision and nobody else's, and a decision is a
      // signature now: an object literal is not a person.
      if (!req.statement) {
        incident('QUARANTINE_RELEASE_BY_AGENT', { agentId, from: current, to: state, by: req.by || 'unknown' });
        const err = new Error('HUMAN_SIGNATURE_REQUIRED: only the human owner may move an agent from QUARANTINED back to ACTIVE');
        err.code = 'HUMAN_SIGNATURE_REQUIRED';
        throw err;
      }
      requireHumanStatement(req, {
        operation: 'set-agent-state', subjectId: agentId,
        subject: { agentId, state }
      });
    } else {
      // The table in contracts.js is the state machine. Anything outside it is refused, so a
      // quarantined agent cannot be walked down to WARNING by whoever calls this, and RETIRED is
      // the end of the line for everyone.
      const allowed = AGENT_TRANSITIONS[current] || [];
      if (!allowed.includes(state)) {
        incident('AGENT_STATE_TRANSITION_REFUSED', { agentId, from: current, to: state, by: req.by || 'unknown' });
        throw new Error('AGENT_STATE_TRANSITION_REFUSED: ' + current + ' -> ' + state + ' is not a transition' +
          (allowed.length ? ' (allowed: ' + allowed.join(', ') + ')' : ' (this state is final)'));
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

  const restored = loadGrants();
  const restoredAuthority = rebuildAuthorityState();

  return {
    userId,
    publicKey,
    // The authority's clock. A statement has to be issued inside its window against this clock, not
    // against the caller's, so a caller that builds one needs to be able to read it.
    now,
    // Read-only: the version of the constitution this kernel judges under. The agent needs it to
    // build a statement, and it is not a secret.
    policyVersion: POLICY_VERSION,
    humanKeyFingerprint: humanFingerprint,
    restoredGrants: restored,
    restoredAuthority: restoredAuthority,
    publicKeyPem: keys.publicKeyPem,
    assessPlan,
    grantApproval,
    rejectApproval,
    registerPolicyGrant,
    revokePolicyGrant,
    grantStandingGrant,
    revokeStandingGrant,
    listStandingGrants,
    standingCoverage,
    authorize,
    permit,
    getPermit,
    permitsUsed,
    revoke,
    isRevoked,
    recheckApproval,
    setAgentState,
    agentState,
    isAgentQuarantined,
    verifySignature,
    attest,
    // read-only views for the UI and tests
    listApprovals: () => Array.from(approvals.values()),
    clearState,
    getCapsule: (id) => issuedCapsules.get(id) || null,
    listRevocations: () => Array.from(revocations.values())
  };
}

module.exports = { createAuthorityKernel, deriveScope };
