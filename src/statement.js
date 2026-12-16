'use strict';
// The human statement: one shape, built in one place, verified in one place.
//
// Every kernel method that used to take `{ kind: 'human', userId }` now takes one of these instead.
// The kernel rebuilds the body from what it was handed and refuses when any field differs, so this
// file is a contract, not a convenience. There is no second format and no method that accepts both.
//
// The fields that make it work:
//   operation    what the human is authorising: an approval, a standing grant, a revocation, a
//                capsule, an attestation, an agent state, a policy grant
//   paramsHash   sha256 of the subject (src/statement.js subjectOf), so the signature is over the
//                exact bytes the operation will act on and not over a description of them
//   subjectId    the id of the thing acted on (grant id, capsule id, agent id), or null
//   nonce        single use, spent on disk when the operation is performed
//   issuedAt/expiresAt  the window, five minutes by default
const port = require('./crypto-port');
const { canonical } = require('./canonical');

const OPERATIONS = [
  'approve',
  'reject',
  'register-policy-grant',
  'revoke-policy-grant',
  'grant-standing',
  'revoke-standing',
  'attest',
  'authorize',
  'revoke-capsule',
  'set-agent-state'
];

const STATEMENT_FIELDS = [
  'v', 'operation', 'userId', 'taskId', 'action', 'riskLevel', 'paramsHash', 'subjectId',
  'policyVersion', 'nonce', 'issuedAt', 'expiresAt', 'decision'
];

function hashOf(value) {
  return port.sha256(canonical(value === undefined ? null : value));
}

// What the signature is over, per operation. The kernel calls this with what it was handed; the
// builder calls it with the same values, so the two hashes agree or the statement is refused.
function subjectOf(operation, input) {
  const o = input || {};
  switch (operation) {
    case 'approve':
      if (o.params === undefined || o.params === null) throw new Error('STATEMENT_INCOMPLETE: params are required');
      return o.params;
    case 'reject':
      return { taskId: o.taskId, action: o.action, reason: o.reason || null };
    case 'register-policy-grant':
      return { id: o.id, scope: o.scope };
    case 'revoke-policy-grant':
      return { id: o.id, reason: o.reason || null };
    case 'grant-standing':
      return {
        id: o.id, capability: o.capability, actions: o.actions, params: o.params || {},
        budget: o.budget || null, expiresAt: o.expiresAt
      };
    case 'revoke-standing':
      return { id: o.id, reason: o.reason || null };
    case 'attest':
      return { what: o.what || 'ledger-head', head: o.head, length: o.length };
    case 'authorize':
      return { taskId: o.taskId, agentId: o.agentId, capability: o.capability || null, steps: o.steps };
    case 'revoke-capsule':
      return { capsuleId: o.capsuleId, reason: o.reason || null };
    case 'set-agent-state':
      return { agentId: o.agentId, state: o.state };
    default:
      throw new Error('STATEMENT_OPERATION_UNKNOWN: ' + String(operation));
  }
}

function subjectHashOf(operation, input) {
  return hashOf(subjectOf(operation, input));
}

// Always carried. The others (taskId, action, riskLevel, subjectId) are empty when the operation
// does not name them, and an empty string is a value the signature covers.
const REQUIRED_FIELDS = ['v', 'operation', 'userId', 'paramsHash', 'policyVersion', 'nonce', 'issuedAt', 'expiresAt', 'decision'];

// The id an operation acts on, when the caller did not name one. Same rule in the kernel and in
// every builder, so a statement cannot be built that the kernel will always refuse.
function defaultSubjectId(operation, input) {
  const o = input || {};
  switch (operation) {
    case 'authorize': return o.taskId;
    case 'revoke-capsule': return o.capsuleId;
    case 'grant-standing':
    case 'revoke-standing':
    case 'register-policy-grant':
    case 'revoke-policy-grant': return o.id;
    case 'set-agent-state': return o.agentId;
    default: return null;
  }
}

function buildStatement(fields) {
  const f = fields || {};
  const missing = REQUIRED_FIELDS.filter((name) => f[name] === undefined || f[name] === null || f[name] === '');
  if (missing.length > 0) throw new Error('STATEMENT_INCOMPLETE: missing ' + missing.join(', '));
  if (!OPERATIONS.includes(f.operation)) throw new Error('STATEMENT_OPERATION_UNKNOWN: ' + String(f.operation));
  return {
    v: 1,
    operation: String(f.operation),
    userId: String(f.userId),
    // Empty is a value here: an operation that names no task says so with an empty string rather
    // than leaving the field out, so the signed body always has the same keys.
    taskId: f.taskId === undefined || f.taskId === null ? '' : String(f.taskId),
    action: f.action === undefined || f.action === null ? '' : String(f.action),
    riskLevel: f.riskLevel === undefined || f.riskLevel === null ? '' : String(f.riskLevel),
    paramsHash: String(f.paramsHash),
    subjectId: f.subjectId === undefined || f.subjectId === null ? '' : String(f.subjectId),
    policyVersion: String(f.policyVersion),
    nonce: String(f.nonce),
    issuedAt: String(f.issuedAt),
    expiresAt: String(f.expiresAt),
    decision: f.decision === 'deny' ? 'deny' : 'approve'
  };
}

function signStatement(statement, privateKey) {
  return port.sign(canonical(statement), privateKey);
}

// One builder for every operation: the caller says what it is doing and what it is doing it to, and
// the hash is computed here from the same values the kernel will hash.
function buildOperationStatement(opts) {
  const o = opts || {};
  if (!OPERATIONS.includes(o.operation)) throw new Error('STATEMENT_OPERATION_UNKNOWN: ' + String(o.operation));
  const at = o.now ? new Date(o.now) : new Date();
  const ttlMs = Number.isInteger(o.ttlMs) && o.ttlMs > 0 ? o.ttlMs : 5 * 60 * 1000;
  return buildStatement({
    v: 1,
    operation: o.operation,
    userId: o.userId,
    taskId: o.taskId,
    action: o.action,
    riskLevel: o.riskLevel,
    // The caller may hand the subject itself (the exact object the kernel will hash), or the fields
    // the subject is built from. Both go through the same hash.
    paramsHash: o.paramsHash || (o.subject !== undefined ? hashOf(o.subject) : subjectHashOf(o.operation, o)),
    subjectId: o.subjectId === undefined || o.subjectId === null ? defaultSubjectId(o.operation, o) : o.subjectId,
    policyVersion: o.policyVersion,
    nonce: o.nonce || port.randomHex(16),
    issuedAt: at.toISOString(),
    expiresAt: new Date(at.getTime() + ttlMs).toISOString(),
    decision: o.decision || 'approve'
  });
}

// The approval builder, kept as its own name because it is the common case and reads better at the
// call site.
function buildApprovalStatement(opts) {
  const o = opts || {};
  return buildOperationStatement(Object.assign({}, o, { operation: 'approve' }));
}

module.exports = {
  OPERATIONS,
  defaultSubjectId,
  REQUIRED_FIELDS,
  STATEMENT_FIELDS,
  subjectOf,
  subjectHashOf,
  buildStatement,
  buildOperationStatement,
  buildApprovalStatement,
  signStatement
};
