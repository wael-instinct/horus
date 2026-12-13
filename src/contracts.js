'use strict';
// Contracts: the risk table, the state machines, and the capsule shape.
// Everything here is data. No component may invent a level or a state outside it.

// Section 5 - one table: risk level, approval, verification, examples.
const RISK_TABLE = {
  R0: { level: 'R0', approval: 'NONE', verification: 'V1', ar: 'قراءة وبحث', example: 'قراءة، بحث' },
  R1: { level: 'R1', approval: 'POLICY', verification: 'V2', ar: 'كتابة داخل مساحة المهمة', example: 'كتابة منخفضة الأثر' },
  R2: { level: 'R2', approval: 'NOTICE', verification: 'V3', ar: 'إشعار المستخدم وحدود مسبقة', example: 'خدمة خارجية، حذف قابل للاسترجاع' },
  R3: { level: 'R3', approval: 'EXPLICIT', verification: 'V4', ar: 'موافقة صريحة من المستخدم', example: 'نشر، إرسال باسم المستخدم، تغيير إعدادات' },
  R4: { level: 'R4', approval: 'EXPLICIT_REAUTH_GRANT', verification: 'V5', ar: 'موافقة + إعادة مصادقة + تفويض سياسة', example: 'أموال، مفاتيح، حذف نهائي' }
};

const RISK_ORDER = ['R0', 'R1', 'R2', 'R3', 'R4'];

function maxRisk(a, b) {
  return RISK_ORDER.indexOf(a) >= RISK_ORDER.indexOf(b) ? a : b;
}

const APPROVAL_KINDS = ['NONE', 'POLICY', 'NOTICE', 'EXPLICIT', 'EXPLICIT_REAUTH_GRANT'];

// Section 6 - task states. Any transition not listed is rejected.
const TASK_STATES = [
  'CREATED', 'PLANNED', 'PENDING_APPROVAL', 'AUTHORIZED', 'EXECUTING',
  'VERIFYING', 'COMPLETED', 'REJECTED', 'REVOKED', 'FAILED', 'FAILED_VERIFICATION'
];

const TERMINAL_TASK_STATES = ['COMPLETED', 'REJECTED', 'REVOKED', 'FAILED', 'FAILED_VERIFICATION'];

const TASK_TRANSITIONS = {
  CREATED: ['PLANNED', 'REJECTED', 'FAILED'],
  PLANNED: ['PENDING_APPROVAL', 'AUTHORIZED', 'REJECTED', 'FAILED'],
  PENDING_APPROVAL: ['AUTHORIZED', 'REJECTED', 'REVOKED', 'FAILED'],
  AUTHORIZED: ['EXECUTING', 'REVOKED', 'FAILED'],
  EXECUTING: ['VERIFYING', 'FAILED', 'REVOKED'],
  VERIFYING: ['COMPLETED', 'FAILED_VERIFICATION', 'FAILED'],
  COMPLETED: [],
  REJECTED: [],
  REVOKED: [],
  FAILED: [],
  FAILED_VERIFICATION: []
};

// Section 6 - agent states, owned by AOCS. Only a human may move an agent back to ACTIVE.
const AGENT_STATES = ['ACTIVE', 'WARNING', 'RESTRICTED', 'QUARANTINED', 'RETIRED'];
const AGENT_TRANSITIONS = {
  ACTIVE: ['WARNING', 'RESTRICTED', 'QUARANTINED', 'RETIRED'],
  WARNING: ['ACTIVE', 'RESTRICTED', 'QUARANTINED', 'RETIRED'],
  RESTRICTED: ['WARNING', 'QUARANTINED', 'RETIRED'],
  QUARANTINED: ['RETIRED'],
  RETIRED: []
};

// Section 4 - the capsule fields, exactly.
const CAPSULE_FIELDS = [
  'id', 'taskId', 'agentId', 'userId', 'allowedActions', 'scope',
  'riskLevel', 'approvals', 'issuedAt', 'expiresAt', 'maxUses', 'nonce', 'signature'
];

function validateCapsuleShape(capsule) {
  const errors = [];
  if (!capsule || typeof capsule !== 'object') return ['capsule is not an object'];
  for (const f of CAPSULE_FIELDS) {
    if (!(f in capsule)) errors.push('missing field: ' + f);
  }
  if (!Array.isArray(capsule.allowedActions)) errors.push('allowedActions must be an array');
  if (capsule.allowedActions && capsule.allowedActions.some((a) => typeof a !== 'string' || a.includes('*'))) {
    errors.push('allowedActions must be explicit action names, no wildcards');
  }
  if (!RISK_ORDER.includes(capsule.riskLevel)) errors.push('riskLevel is not R0..R4');
  if (!Array.isArray(capsule.approvals)) errors.push('approvals must be an array');
  if (typeof capsule.maxUses !== 'number' || !Number.isInteger(capsule.maxUses) || capsule.maxUses < 1) {
    errors.push('maxUses must be a positive integer');
  }
  if (typeof capsule.nonce !== 'string' || capsule.nonce.length < 16) errors.push('nonce must be a long random string');
  if (typeof capsule.signature !== 'string' || capsule.signature.length < 16) errors.push('signature missing');
  return errors;
}

module.exports = {
  RISK_TABLE, RISK_ORDER, maxRisk, APPROVAL_KINDS,
  TASK_STATES, TERMINAL_TASK_STATES, TASK_TRANSITIONS,
  AGENT_STATES, AGENT_TRANSITIONS,
  CAPSULE_FIELDS, validateCapsuleShape
};
