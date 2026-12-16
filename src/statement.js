'use strict';
// The approval statement: one shape, built in one place, so the terminal, the queue and the browser
// page cannot drift from each other and from what the kernel verifies.
//
// The kernel rebuilds this body from the params it was handed and refuses the approval when any field
// differs (src/kernel.js, verifyStatement). This file is therefore a contract, not a convenience.
const port = require('./crypto-port');
const { canonical } = require('./canonical');

// The statement the human signs. The kernel rebuilds the same body from the params it was handed and
// refuses the approval when any field differs, so this shape is a contract, not a convenience.
const STATEMENT_FIELDS = ['v', 'userId', 'taskId', 'action', 'riskLevel', 'paramsHash', 'policyVersion', 'nonce', 'issuedAt', 'expiresAt', 'decision'];

function buildStatement(fields) {
  const f = fields || {};
  const missing = STATEMENT_FIELDS.filter((name) => f[name] === undefined || f[name] === null || f[name] === '');
  if (missing.length > 0) throw new Error('STATEMENT_INCOMPLETE: missing ' + missing.join(', '));
  return {
    v: 1,
    userId: String(f.userId),
    taskId: String(f.taskId),
    action: String(f.action),
    riskLevel: String(f.riskLevel),
    paramsHash: String(f.paramsHash),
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

// The statement for one approval, built from what the agent asked for. The hash is computed here,
// from the same params object the kernel will hash, so the two either agree exactly or the approval
// is refused.
function buildApprovalStatement(opts) {
  const o = opts || {};
  if (o.params === undefined || o.params === null) throw new Error('STATEMENT_INCOMPLETE: params are required');
  const at = o.now ? new Date(o.now) : new Date();
  const ttlMs = Number.isInteger(o.ttlMs) && o.ttlMs > 0 ? o.ttlMs : 5 * 60 * 1000;
  return buildStatement({
    v: 1,
    userId: o.userId,
    taskId: o.taskId,
    action: o.action,
    riskLevel: o.riskLevel,
    paramsHash: port.sha256(canonical(o.params)),
    policyVersion: o.policyVersion,
    nonce: o.nonce || port.randomHex(16),
    issuedAt: at.toISOString(),
    expiresAt: new Date(at.getTime() + ttlMs).toISOString(),
    decision: o.decision || 'approve'
  });
}


module.exports = { STATEMENT_FIELDS, buildStatement, buildApprovalStatement };
