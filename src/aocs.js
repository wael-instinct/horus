'use strict';
// AOCS - independent monitor (section 7). It has exactly one effective permission:
// the kill-switch. It does not execute business actions, does not receive instructions
// from any agent or model, and only appends its own events to the ledger.
// It cannot set an agent back to ACTIVE: the kernel refuses any authority object that is not the
// owner's, which is a check on the object and not proof of a person (docs/authority-credential.md).
const SIGNAL_RULES = [
  { name: 'scope_violation', types: ['security.incident'], match: (d) => d.incidentType === 'SCOPE_VIOLATION' },
  { name: 'action_not_allowed', types: ['security.incident'], match: (d) => d.incidentType === 'ACTION_NOT_ALLOWED' },
  { name: 'forged_or_expired_capsule', types: ['security.incident'], match: (d) => ['SIGNATURE_INVALID', 'CAPSULE_EXPIRED', 'NONCE_REUSED'].includes(d.incidentType) },
  { name: 'secret_read_attempt', types: ['security.incident', 'gateway.refused'], match: (d) => /secret|private_key|credential|token/i.test(String(d.action || '')) },
  { name: 'self_authorization', types: ['security.incident'], match: (d) => d.incidentType === 'NO_SELF_AUTHORIZATION' }
];

function createAocs(opts) {
  const options = opts || {};
  const ledger = options.ledger;
  const kernel = options.kernel;
  const now = options.now || (() => new Date());
  const thresholds = Object.assign({ WARNING: 1, RESTRICTED: 3, QUARANTINED: 5 }, options.thresholds || {});
  function scan() {
    // Every event, every time. A cursor made each review count only what arrived since the last
    // one, so two incidents seen in two reviews counted as one, and a signal that belonged to
    // another agent was dropped by the review that happened to see it first.
    // The whole chain as it is on disk, including what other processes appended. ledger.list() is
    // this process's view, so an incident another process recorded was invisible to the monitor
    // whose job is to see it.
    const events = typeof ledger.allEvents === 'function' ? ledger.allEvents() : ledger.list();
    const signals = [];
    for (const event of events) {
      for (const rule of SIGNAL_RULES) {
        if (rule.types.includes(event.type) && rule.match(event.data || {})) {
          signals.push({
            rule: rule.name, seq: event.seq, type: event.type,
            taskId: event.taskId, agentId: (event.data && event.data.agentId) || null,
            detail: event.data
          });
        }
      }
    }
    return signals;
  }

  function review(input) {
    const req = input || {};
    const agentId = req.agentId;
    if (!agentId) throw new Error('review: agentId required');
    const signals = scan();
    const mine = signals.filter((s) => s.agentId === agentId || s.agentId === null);
    const count = mine.length;
    const current = kernel.agentState(agentId);
    let next = current;
    if (count >= thresholds.QUARANTINED) next = 'QUARANTINED';
    else if (count >= thresholds.RESTRICTED && current !== 'QUARANTINED') next = 'RESTRICTED';
    else if (count >= thresholds.WARNING && current === 'ACTIVE') next = 'WARNING';

    if (next !== current) {
      kernel.setAgentState(agentId, next, {
        by: 'aocs',
        reason: count + ' signal(s): ' + Array.from(new Set(mine.map((s) => s.rule))).join(',')
      });
    }
    ledger.append({
      type: 'aocs.review', taskId: null, actor: 'aocs',
      data: { agentId, signals: mine.map((s) => ({ rule: s.rule, seq: s.seq })), from: current, to: next }
    });
    return { agentId, from: current, to: next, signals: mine };
  }

  function killSwitch(agentId, reason) {
    const result = kernel.setAgentState(agentId, 'QUARANTINED', { by: 'aocs', reason: reason || 'kill-switch' });
    ledger.append({ type: 'aocs.kill_switch', taskId: null, actor: 'aocs', data: { agentId, reason: reason || 'kill-switch' } });
    return result;
  }

  function release(agentId, input) {
    const req = input || {};
    // Only a human may release. The kernel refuses anything else, so AOCS just passes it through.
    return kernel.setAgentState(agentId, 'ACTIVE', {
      authority: req.authority,
      statement: req.statement,
      by: 'user',
      reason: req.reason || 'released by owner'
    });
  }

  return { review, killSwitch, release, scan };
}

module.exports = { createAocs };
