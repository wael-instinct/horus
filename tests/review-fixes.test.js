'use strict';
// The outside code review, finding by finding, where the finding was true.
//
// Each test here is named after the reviewer's PROOF line, and each one fails if the fix is removed.
// The verdicts for the findings that were false or partly true live in the review response, not
// here: a test for a claim that was never broken would be theatre.
const a = require('./assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { createHarness, issueCapsule, approve, grant, traceOf } = require('./harness');
const { createJournal, createGrantStore } = require('../agent/persistence');
const { createLedger } = require('../src/ledger');
const { createToolRegistry } = require('../src/registry');
const { createExecutionGateway } = require('../src/gateway');
const { loadOrCreateKernelKeys } = require('../agent/keys-store');
const port = require('../src/crypto-port');
const { spawn } = require('child_process');
const { TEST_HUMAN, humanKeyOptions, signAuthorize, signGrantStanding, signRegisterPolicyGrant, signRevokeCapsule, signRevokePolicyGrant, signRevokeStanding, signSetAgentState } = require('./human');

const HUMAN = { kind: 'human', userId: 'user-wael' };

// The temp workspace is created and remembered by tests/tmp.js, which removes it on exit.
const tempWorkspace = require('./tmp').tempWorkspace;

function journalFor(workspace) {
  return createJournal({ file: path.join(workspace, 'ledger.jsonl'), lock: path.join(workspace, 'ledger.lock') });
}

function storeFor(workspace, file) {
  return createGrantStore({
    file: file || path.join(workspace, 'grants.json'),
    lock: path.join(workspace, 'state.lock'),
    staleMs: 200,
    maxWaitMs: 400
  });
}

// A grants store that answers as the real one does, but whose write fails on demand.
function failingStore(mode) {
  const grants = [];
  return {
    file: '/tmp/not-a-real-grants-file.json',
    lockFile: '/tmp/not-a-real-grants-file.json.lock',
    lockSupport: 'process',
    load: () => grants.slice(),
    saveAll: (next) => {
      if (mode === 'fail') return { ok: false, code: 'LOCK_TIMEOUT', reason: 'another process holds the lock' };
      grants.length = 0;
      next.forEach((g) => grants.push(JSON.parse(JSON.stringify(g))));
      return { ok: true, grants: grants.slice() };
    },
    spend: (mutator) => {
      const decision = mutator(grants.slice());
      if (!decision || decision.ok !== true) return decision || { ok: false, code: 'SPEND_FAILED' };
      grants.length = 0;
      decision.grants.forEach((g) => grants.push(g));
      return Object.assign({ ok: true }, decision);
    }
  };
}

// A wait with a deadline: a call that never settles has to fail the test, not end the process with
// no output and let a mutation look survived.
async function within(promise, ms, label) {
  let timer = null;
  const deadline = new Promise((resolve, reject) => {
    timer = setTimeout(() => reject(new Error(label + ' did not settle within ' + ms + 'ms')), ms);
  });
  try {
    return await Promise.race([promise, deadline]);
  } finally {
    clearTimeout(timer);
  }
}

function grantSpec(overrides) {
  return Object.assign({
    id: 'g1', capability: 'cap-y', actions: ['email.send'],
    params: { 'email.send': { to: { allow: ['demo@example.com'] }, subject: { any: true }, body: { any: true } } },
    budget: { maxUses: 3 },
    expiresAt: new Date(Date.now() + 3600 * 1000).toISOString(),
    authority: HUMAN
  }, overrides || {});
}

module.exports = [
  {
    // Finding 1, high: the revocation announced a state the file did not have, and the spend path
    // reads the file, so a "revoked" grant could keep spending.
    name: 'KERNEL - revoke_standing_grant_fails_closed_when_grants_file_write_fails',
    fn: async () => {
      const store = failingStore('ok');
      const h = createHarness({ horus: { grantsStore: store } });
      signGrantStanding(h.horus.kernel, grantSpec());
      store.saveAll = () => ({ ok: false, code: 'LOCK_TIMEOUT' });

      let threw = null;
      try {
        signRevokeStanding(h.horus.kernel, { id: 'g1', authority: HUMAN });
      } catch (err) {
        threw = err;
      }
      a.ok(threw, 'the revocation did not report success');
      a.ok(/GRANTS_UNWRITABLE/.test(String(threw.message)), 'and said why: ' + String(threw.message));
      const live = h.horus.kernel.listStandingGrants().find((g) => g.id === 'g1');
      a.equal(live.revokedAt, null, 'the grant is still live in memory, because the file says it is: ' + JSON.stringify(live));
      const revokedEvents = (await h.horus.ledger.list()).filter((e) => e.type === 'approval.standing_revoked');
      a.equal(revokedEvents.length, 0, 'and nothing was announced in the chain');
    }
  },
  {
    // Finding 38, low: a grant went live in memory before its ledger event, so a failed append left
    // it usable with no chain record.
    name: 'KERNEL - standing_grant_is_not_live_when_its_ledger_append_fails',
    fn: async () => {
      const ws = tempWorkspace('g38');
      const journal = journalFor(ws);
      const h = createHarness({ horus: { journal } });
      // A ledger that refuses every append, which is what a broken chain looks like from the kernel.
      const brokenJournal = Object.assign({}, journal, {
        append: () => { throw new Error('TAIL_MISMATCH: the chain does not verify'); }
      });
      const h2 = createHarness({ horus: { journal: brokenJournal } });
      let threw = null;
      try {
        signGrantStanding(h2.horus.kernel, grantSpec({ id: 'g-broken' }));
      } catch (err) {
        threw = err;
      }
      a.ok(threw, 'the grant was not created');
      a.equal(h2.horus.kernel.listStandingGrants().some((g) => g.id === 'g-broken'), false,
        'and it is not live in memory either');
      // The healthy kernel in the same workspace still works, so the refusal was about the chain.
      a.equal(h.horus.kernel.listStandingGrants().length, 0, 'nothing leaked into the other kernel');
    }
  },
  {
    // Finding 2, high: revocations and quarantine were Maps in one process, so a restart forgave
    // both. The chain has the events; the next kernel now reads them.
    name: 'KERNEL - capsule_revocation_and_agent_quarantine_survive_restart',
    fn: async () => {
      const ws = tempWorkspace('g2');
      const journal = journalFor(ws);
      const first = createHarness({ horus: { journal } });
      const capsule = issueCapsule(first, [{ action: 'web.search', params: { query: 'q' } }], { options: { maxUses: 5 } });
      signRevokeCapsule(first.horus.kernel, capsule.id, { authority: HUMAN, reason: 'stolen' });
      first.horus.kernel.setAgentState('agent-1', 'QUARANTINED', { authority: HUMAN, reason: 'incident' });
      a.equal(first.horus.kernel.isRevoked(capsule.id), true, 'revoked in the first kernel');

      const second = createHarness({ horus: { journal: journalFor(ws) } });
      a.equal(second.horus.kernel.isRevoked(capsule.id), true, 'and still revoked in a kernel built from the same chain');
      a.equal(second.horus.kernel.agentState('agent-1'), 'QUARANTINED', 'and the agent is still quarantined');
      a.ok(second.horus.kernel.restoredAuthority.revocations >= 1, 'the rebuild reports what it read: ' + JSON.stringify(second.horus.kernel.restoredAuthority));
    }
  },
  {
    // Finding 7, high: the file was accepted if the chain had any event with the same id, so editing
    // the file widened the grant. The file now has to match what the chain recorded.
    name: 'KERNEL - load_refuses_grant_whose_actions_params_budget_expiry_or_uses_differ_from_chain',
    fn: async () => {
      const ws = tempWorkspace('g7');
      const file = path.join(ws, 'grants.json');
      const journal = journalFor(ws);
      const first = createHarness({ horus: { journal, grantsStore: storeFor(ws, file) } });
      signGrantStanding(first.horus.kernel, grantSpec({ budget: { maxUses: 3 } }));
      // One real spend, so the chain records a use and a refunded file is a refund of something.
      signAuthorize(first.horus.kernel, {
        taskId: 'task-1', agentId: 'agent-1',
        steps: [{ action: 'email.send', params: { to: 'demo@example.com', subject: 's', body: 'b' } }],
        authority: HUMAN, capability: 'cap-y',
        provenance: traceOf([{ action: 'email.send' }])
      });
      // The owner's own file, as the kernel wrote it.
      const honest = JSON.parse(fs.readFileSync(file, 'utf8')).grants;
      a.equal(honest.length, 1, 'the kernel wrote one grant');
      a.equal(honest[0].uses.length, 1, 'with the one use on it: ' + JSON.stringify(honest[0].uses));
      a.equal(honest.length, 1);

      const cases = [
        { label: 'a widened budget', patch: (g) => { g.budget.maxUses = 99; } },
        { label: 'a later expiry', patch: (g) => { g.expiresAt = new Date(Date.now() + 86400 * 1000).toISOString(); } },
        { label: 'a different action set', patch: (g) => { g.actions = ['email.send', 'files.write']; } },
        { label: 'looser params', patch: (g) => { g.params = { 'email.send': { to: { any: true }, subject: { any: true }, body: { any: true } } }; } },
        { label: 'refunded uses', patch: (g) => { g.uses = []; } }
      ];
      for (const item of cases) {
        const edited = JSON.parse(JSON.stringify(honest));
        item.patch(edited[0]);
        fs.writeFileSync(file, JSON.stringify({ version: 1, grants: edited }));
        const rebuilt = createHarness({ horus: { journal: journalFor(ws), grantsStore: storeFor(ws, file) } });
        const refused = rebuilt.horus.kernel.restoredGrants.refused.map((r) => r.reason).join(' | ');
        a.equal(rebuilt.horus.kernel.listStandingGrants().length, 0, item.label + ' was loaded: ' + refused);
        a.ok(refused.length > 0, item.label + ' was refused with a reason: ' + refused);
      }
      // And the honest file still loads, so the check is about the edit and not about loading.
      fs.writeFileSync(file, JSON.stringify({ version: 1, grants: honest }));
      const clean = createHarness({ horus: { journal: journalFor(ws), grantsStore: storeFor(ws, file) } });
      a.equal(clean.horus.kernel.listStandingGrants().length, 1, 'the unedited file still loads: ' + JSON.stringify(clean.horus.kernel.restoredGrants));
    }
  },
  {
    // Finding 3, high: the registry handed back the handler on the tool object, so anything holding
    // the registry could run a tool and skip the gateway. The handler now lives in a private map.
    name: 'REGISTRY - registry_handler_not_reachable_without_a_ticket',
    fn: async () => {
      const h = createHarness();
      const tool = h.registry.get('web.search');
      a.ok(tool, 'the tool is still listed');
      a.equal(Object.prototype.hasOwnProperty.call(tool, 'handler'), false, 'the tool object carries no handler property');
      a.equal(typeof tool.handler, 'undefined', 'and reading one gives nothing');
      let direct = null;
      try { tool.handler({ query: 'x' }); } catch (err) { direct = err; }
      a.ok(direct instanceof TypeError, 'a direct call throws instead of running: ' + String(direct && direct.message));
      a.equal(h.calls.search, 0, 'so nothing ran');

      await a.rejects(() => h.registry.execute('web.search', { query: 'x' }, null), 'SINGLE_ENFORCEMENT_POINT');
      await a.rejects(() => h.registry.execute('web.search', { query: 'x' }, { ticket: 'forged' }), 'SINGLE_ENFORCEMENT_POINT');
      a.equal(h.calls.search, 0, 'and neither refused attempt ran it');

      // The same tool still runs through the one door, so the fix removed a way in, not the tool.
      const capsule = issueCapsule(h, [{ action: 'web.search', params: { query: 'q' } }]);
      const ran = await h.horus.gateway.execute({ capsule, action: 'web.search', params: { query: 'q' }, idempotencyKey: 'k1' });
      a.equal(ran.ok, true, 'the gateway still runs it: ' + JSON.stringify(ran).slice(0, 200));
      a.equal(h.calls.search, 1, 'exactly once');
    }
  },
  {
    // Finding 6, high: the idempotency key was written after the await, so two calls in flight at
    // once both ran the tool and both effects landed. The key is marked in flight before the await.
    name: 'GATEWAY - idempotency_key_is_marked_in_flight_before_the_await',
    fn: async () => {
      let release;
      const gate = new Promise((resolve) => { release = resolve; });
      let runs = 0;
      const registry = createToolRegistry();
      registry.register({
        action: 'slow.echo', riskLevel: 'R1', params: { text: { type: 'string', required: true } },
        handler: async (p) => { runs += 1; await gate; return { ok: true, data: { text: p.text } }; }
      });
      const h = createHarness({ registry });
      const capsule = issueCapsule(h, [{ action: 'slow.echo', params: { text: 'x' } }], { options: { maxUses: 5 } });

      const first = h.horus.gateway.execute({ capsule, action: 'slow.echo', params: { text: 'x' }, idempotencyKey: 'k-race' });
      // The second call is issued while the first is still inside the tool.
      const second = await within(h.horus.gateway.execute({ capsule, action: 'slow.echo', params: { text: 'x' }, idempotencyKey: 'k-race' }),
        2000, 'the second call');
      a.equal(second.replayed, true, 'the second call was refused as a replay, not run: ' + JSON.stringify(second).slice(0, 200));
      a.equal(runs, 1, 'the tool ran once');
      release();
      const firstResult = await within(first, 2000, 'the first call');
      a.equal(firstResult.ok, true, 'the first call completed normally');
      a.equal(runs, 1, 'and the tool still ran only once');
    }
  },
  {
    // Finding 9, high: the secret scan ran on the result, after the effect, so an R3 mail carrying
    // a password went out and was then reported as a verification failure. It runs before now.
    name: 'GATEWAY - secret_in_params_refused_before_the_effect',
    fn: async () => {
      const h = createHarness();
      const body = 'the key is sk-abcdef0123456789abcdef, do not share it';
      approve(h, 't1', 'email.send', 'R3', { params: { to: 'a@b.c', subject: 's', body } });
      const capsule = signAuthorize(h.horus.kernel, {
        taskId: 't1', agentId: 'agent-1',
        steps: [{ action: 'email.send', params: { to: 'a@b.c', subject: 's', body } }],
        authority: h.authority,
        provenance: traceOf([{ action: 'email.send' }])
      });
      const res = await h.horus.gateway.execute({ capsule, action: 'email.send', params: { to: 'a@b.c', subject: 's', body }, idempotencyKey: 'k1' });
      a.equal(res.ok, false);
      a.equal(res.code, 'SECRET_IN_PARAMS');
      a.ok(/api_key/.test(res.reason), 'the refusal names what it found: ' + res.reason);
      a.equal(h.calls.send, 0, 'nothing was sent');
      a.equal((await h.horus.ledger.list()).filter((e) => e.type === 'tool.started').length, 0, 'and it stopped before the write-ahead intent');
      a.equal((await h.horus.ledger.list()).filter((e) => e.type === 'tool.executed').length, 0, 'so nothing executed');

      // A clean body through a capsule of its own still sends, so the scan is about the content.
      // The approval is single-use, so the second send needs its own.
      approve(h, 't1', 'email.send', 'R3', { params: { to: 'a@b.c', subject: 's', body: 'hello' } });
      const clean = 'hello';
      const capsule2 = signAuthorize(h.horus.kernel, {
        taskId: 't1', agentId: 'agent-1',
        steps: [{ action: 'email.send', params: { to: 'a@b.c', subject: 's', body: clean } }],
        authority: h.authority,
        provenance: traceOf([{ action: 'email.send' }])
      });
      const sent = await h.horus.gateway.execute({ capsule: capsule2, action: 'email.send', params: { to: 'a@b.c', subject: 's', body: clean }, idempotencyKey: 'k2' });
      a.equal(sent.ok, true, 'a clean message still goes: ' + JSON.stringify(sent).slice(0, 200));
      a.equal(h.calls.send, 1, 'and it went once');
    }
  },
  {
    // Finding 10, medium: an approval matched task, action and level only - not the params - and it
    // was never spent, never expired, and its limits were stored and ignored.
    name: 'KERNEL - approval_is_bound_to_its_params_and_is_spent_once',
    fn: async () => {
      const h = createHarness();
      const approved = { to: 'demo@example.com', subject: 's', body: 'b' };
      grant(h, { taskId: 't1', action: 'email.send', riskLevel: 'R3', params: approved });

      // A different recipient is not what the person approved.
      let wrong = null;
      try {
        issueCapsule(h, [{ action: 'email.send', params: { to: 'other@example.com', subject: 's', body: 'b' } }], { taskId: 't1' });
      } catch (err) { wrong = err; }
      a.ok(wrong && /APPROVAL_REQUIRED/.test(String(wrong.message)), 'the other recipient needs its own approval: ' + String(wrong && wrong.message));

      const capsule = issueCapsule(h, [{ action: 'email.send', params: approved }], { taskId: 't1' });
      a.ok(capsule.id, 'the approved params run');

      // And it runs once: the same approval cannot authorize a second capsule.
      let again = null;
      try {
        issueCapsule(h, [{ action: 'email.send', params: approved }], { taskId: 't1' });
      } catch (err) { again = err; }
      a.ok(again && /APPROVAL_REQUIRED/.test(String(again.message)), 'the approval was spent: ' + String(again && again.message));

      // An approval with a past expiry is not an approval.
      const h2 = createHarness();
      grant(h2, {
        taskId: 't1', action: 'email.send', riskLevel: 'R3',
        params: approved, expiresAt: '2020-01-01T00:00:00.000Z'
      });
      let expired = null;
      try {
        issueCapsule(h2, [{ action: 'email.send', params: approved }], { taskId: 't1' });
      } catch (err) { expired = err; }
      a.ok(expired && /APPROVAL_REQUIRED/.test(String(expired.message)), 'an expired approval is refused: ' + String(expired && expired.message));

      // A limit the kernel cannot enforce is refused instead of stored and ignored.
      let limit = null;
      try {
        grant(h2, { taskId: 't2', action: 'email.send', riskLevel: 'R3', params: approved, limits: { maxAmount: '100.00' } });
      } catch (err) { limit = err; }
      a.ok(limit && /UNSUPPORTED_LIMIT/.test(String(limit.message)), 'an unenforceable limit is refused: ' + String(limit && limit.message));
    }
  },
  {
    // Finding 11, medium: the standing-grant cache was keyed on task and action, so a second step
    // with the same action and out-of-scope params got the cached approval and spent nothing.
    name: 'KERNEL - standing_grant_cache_is_keyed_by_params',
    fn: async () => {
      const store = failingStore('ok');
      const h = createHarness({ horus: { grantsStore: store } });
      signGrantStanding(h.horus.kernel, grantSpec({ id: 'g-cache', budget: { maxUses: 3 } }));
      const first = issueCapsule(h, [{ action: 'email.send', params: { to: 'demo@example.com', subject: 's', body: 'b' } }],
        { options: { capability: 'cap-y' } });
      a.ok(first.id, 'the covered step runs');
      const usesAfterFirst = h.horus.kernel.listStandingGrants()[0].uses;
      a.equal(usesAfterFirst, 1, 'one use was spent');

      let outside = null;
      try {
        issueCapsule(h, [{ action: 'email.send', params: { to: 'someone-else@example.com', subject: 's', body: 'b' } }],
          { options: { capability: 'cap-y' } });
      } catch (err) { outside = err; }
      a.ok(outside && /APPROVAL_REQUIRED/.test(String(outside.message)),
        'a second step to an address the grant does not cover needs the human: ' + String(outside && outside.message));
      a.equal(h.horus.kernel.listStandingGrants()[0].uses, 1, 'and it spent nothing');

      // Two covered steps with the same action and different params are two spends, not one cached
      // approval: the cache key is the params, so a second address costs a second use.
      const h2 = createHarness({ horus: { grantsStore: failingStore('ok') } });
      signGrantStanding(h2.horus.kernel, grantSpec({
        id: 'g-two', budget: { maxUses: 3 },
        params: { 'email.send': { to: { allow: ['demo@example.com', 'second@example.com'] }, subject: { any: true }, body: { any: true } } }
      }));
      issueCapsule(h2, [
        { action: 'email.send', params: { to: 'demo@example.com', subject: 's', body: 'b' } },
        { action: 'email.send', params: { to: 'second@example.com', subject: 's', body: 'b' } }
      ], { options: { capability: 'cap-y' } });
      a.equal(h2.horus.kernel.listStandingGrants()[0].uses, 2, 'each address spent its own use');
    }
  },
  {
    // Finding 22, medium: only QUARANTINED -> ACTIVE was guarded, so a caller could walk an agent
    // from QUARANTINED to WARNING (which un-quarantines it) without a human.
    name: 'KERNEL - quarantined_agent_cannot_leave_quarantine_without_a_human',
    fn: async () => {
      const h = createHarness();
      h.horus.kernel.setAgentState('agent-1', 'QUARANTINED', { by: 'aocs', reason: 'incident' });
      for (const target of ['WARNING', 'RESTRICTED', 'ACTIVE']) {
        let err = null;
        try { h.horus.kernel.setAgentState('agent-1', target, { by: 'aocs' }); } catch (e) { err = e; }
        a.ok(err && /AGENT_STATE_TRANSITION_REFUSED|only the human owner/.test(String(err.message)),
          'QUARANTINED -> ' + target + ' is refused: ' + String(err && err.message));
        a.equal(h.horus.kernel.agentState('agent-1'), 'QUARANTINED', 'the agent stays quarantined');
      }
      a.equal(h.horus.kernel.setAgentState('agent-1', 'RETIRED', { by: 'aocs' }).state, 'RETIRED', 'QUARANTINED -> RETIRED is allowed');
      let back = null;
      try { h.horus.kernel.setAgentState('agent-1', 'ACTIVE', { authority: h.authority }); } catch (e) { back = e; }
      // RETIRED is final for everyone, and releasing a quarantine needs a signature. Either refusal
      // is the right answer here; what must not happen is the transition.
      a.ok(back, 'the transition is refused: ' + String(back && back.message));

      // The documented human release still works.
      h.horus.kernel.setAgentState('agent-2', 'QUARANTINED', { by: 'aocs' });
      a.equal(signSetAgentState(h.horus.kernel, 'agent-2', 'ACTIVE', { by: 'user' }).state, 'ACTIVE',
        'the owner can release an agent');
    }
  },
  {
    // Finding 33, low: the plan decision started at ALLOW and only DENY and NEEDS_APPROVAL moved it,
    // so any other value from a policy engine was read as an allow.
    name: 'KERNEL - an_unknown_policy_decision_is_denied',
    fn: async () => {
      const h = createHarness({ authorityOptions: { policy: { evaluate: () => ({ decision: 'ALLOW_WITH_LOG', reason: 'looks fine' }) } } });
      let err = null;
      try {
        issueCapsule(h, [{ action: 'web.search', params: { query: 'q' } }]);
      } catch (e) { err = e; }
      a.ok(err && /POLICY_DENY/.test(String(err.message)), 'the plan is denied: ' + String(err && err.message));
      const assessed = (await h.horus.ledger.list()).filter((e) => e.type === 'kernel.assessed').pop();
      a.equal(assessed.data.steps[0].code, 'UNKNOWN_DECISION', 'and the chain says why: ' + JSON.stringify(assessed.data.steps[0]));
    }
  },
  {
    // Finding 35, low: revoke defaulted a missing authority to the human owner, so any caller could
    // revoke any capsule and no incident was recorded.
    name: 'KERNEL - revoke_without_authority_is_refused_and_logged',
    fn: async () => {
      const h = createHarness();
      const capsule = issueCapsule(h, [{ action: 'web.search', params: { query: 'q' } }]);
      let err = null;
      try { h.horus.kernel.revoke(capsule.id, {}); } catch (e) { err = e; }
      a.ok(err && /HUMAN_SIGNATURE_REQUIRED/.test(String(err.message)), 'the call is refused: ' + String(err && err.message));
      a.equal(h.horus.kernel.isRevoked(capsule.id), false, 'the capsule is not revoked');
      const incidents = (await h.horus.ledger.list()).filter((e) => e.type === 'security.incident' && e.data.incidentType === 'HUMAN_SIGNATURE_REQUIRED');
      a.equal(incidents.length, 1, 'and the attempt is in the chain');
    }
  },
  {
    // Finding 24, medium, the part that can be fixed without changing who may run what: the chain
    // now says whether the caller supplied a provenance trace at all.
    name: 'KERNEL - the_assessment_records_whether_a_provenance_trace_was_supplied',
    fn: async () => {
      const h = createHarness();
      // No trace at all: the harness traces by default, so this one call is made by hand.
      signAuthorize(h.horus.kernel, {
        taskId: 'task-1', agentId: 'agent-1',
        steps: [{ action: 'web.search', params: { query: 'q' } }],
        authority: h.authority
      });
      const without = (await h.horus.ledger.list()).filter((e) => e.type === 'kernel.assessed').pop();
      a.equal(without.data.steps[0].traced, false, 'no trace supplied is written down: ' + JSON.stringify(without.data.steps[0]));

      const h2 = createHarness();
      issueCapsule(h2, [{ action: 'web.search', params: { query: 'q' } }], { options: {} });
      const traced = signAuthorize(h2.horus.kernel, {
        taskId: 'task-2', agentId: 'agent-1',
        steps: [{ action: 'web.search', params: { query: 'q' } }],
        provenance: [{ action: 'web.search', marked: [], taintedDestinations: [] }],
        authority: h2.authority
      });
      a.ok(traced.id, 'the traced plan runs');
      const withTrace = (await h2.horus.ledger.list()).filter((e) => e.type === 'kernel.assessed').pop();
      a.equal(withTrace.data.steps[0].traced, true, 'a supplied trace is recorded as one');
    }
  },
  {
    // Finding 12, medium: EFFECT_UNRECORDED kept ok true, so the orchestrator walked on and the
    // task could end COMPLETED although the chain had no record of the effect.
    name: 'GATEWAY - an_unrecorded_effect_stops_the_plan_and_the_task_is_not_completed',
    fn: async () => {
      const h = createHarness();
      const real = h.horus.ledger.append;
      h.horus.ledger.append = (input) => {
        if (input && input.type === 'tool.executed') {
          const err = new Error('ENOSPC: no space left on device, write');
          err.code = 'ENOSPC';
          throw err;
        }
        return real(input);
      };
      let run = null;
      try {
        run = await h.horus.runTask({ authority: h.authority, agentId: 'agent-1', text: 'ابحث عن سوق الوكلاء', query: 'سوق الوكلاء' });
      } finally {
        h.horus.ledger.append = real;
      }
      a.notEqual(run.status, 'COMPLETED', 'the task did not complete: ' + run.status);
      a.equal(run.status, 'FAILED', 'it stopped as failed: ' + JSON.stringify(run.results && run.results.map((r) => r.code)));
      a.equal(h.calls.search, 1, 'the tool ran once, and the plan did not carry on past it');
    }
  },
  {
    // Finding 13, medium: the key was global and unbound, so the same key with different params got
    // the earlier result back as a success and nothing ran.
    name: 'GATEWAY - an_idempotency_key_reused_for_different_params_is_refused',
    fn: async () => {
      const h = createHarness();
      const capsule = issueCapsule(h, [
        { action: 'web.search', params: { query: 'first' } },
        { action: 'web.search', params: { query: 'second' } }
      ], { options: { maxUses: 5, scope: { params: { 'web.search': { query: { any: true } } } } } });
      const one = await h.horus.gateway.execute({ capsule, action: 'web.search', params: { query: 'first' }, idempotencyKey: 'shared' });
      a.equal(one.ok, true, 'the first call ran');

      const two = await h.horus.gateway.execute({ capsule, action: 'web.search', params: { query: 'second' }, idempotencyKey: 'shared' });
      a.equal(two.ok, false, 'the second call is not a replay: ' + JSON.stringify(two).slice(0, 200));
      a.equal(two.code, 'IDEMPOTENCY_KEY_REUSED', 'it says why');
      a.equal(h.calls.search, 1, 'and it did not run under the other call\'s result');

      // The same key with the same params is still a replay, so the binding did not break that.
      const replay = await h.horus.gateway.execute({ capsule, action: 'web.search', params: { query: 'first' }, idempotencyKey: 'shared' });
      a.equal(replay.replayed, true, 'the real replay still replays');
      a.equal(h.calls.search, 1);
    }
  },
  {
    // Finding 14, medium: the reservation was taken before the write-ahead intent and never given
    // back, so a retry after a failed intent was told the call had already executed.
    name: 'GATEWAY - a_failed_intent_gives_the_reservation_back_so_the_retry_can_run',
    fn: async () => {
      const h = createHarness();
      const capsule = issueCapsule(h, [{ action: 'web.search', params: { query: 'q' } }], { options: { maxUses: 2 } });
      const real = h.horus.ledger.append;
      h.horus.ledger.append = (input) => {
        if (input && input.type === 'tool.started') {
          const err = new Error('ENOSPC: no space left on device, write');
          err.code = 'ENOSPC';
          throw err;
        }
        return real(input);
      };
      const refused = await h.horus.gateway.execute({ capsule, action: 'web.search', params: { query: 'q' }, idempotencyKey: 'k-retry' });
      h.horus.ledger.append = real;
      a.equal(refused.ok, false);
      a.equal(refused.code, 'LEDGER_UNAVAILABLE');
      a.equal(refused.reservationReleased, true, 'the use and the key were given back');
      a.equal(h.calls.search, 0, 'nothing ran');

      const retry = await h.horus.gateway.execute({ capsule, action: 'web.search', params: { query: 'q' }, idempotencyKey: 'k-retry' });
      a.equal(retry.ok, true, 'the retry runs instead of being told it already did: ' + JSON.stringify(retry).slice(0, 200));
      a.equal(h.calls.search, 1, 'exactly once');
      a.equal(h.horus.gateway.usesFor(capsule.id), 1, 'and it spent one use, not two');
    }
  },
  {
    // Finding 15, medium: a rebuild read tool.executed and tool.failed but not the tool.started
    // intent, and tool.failed carried no capsule, use count or key, so a crash mid-call came back
    // with the key free and the use refunded.
    name: 'GATEWAY - a_restart_after_a_started_call_does_not_free_the_key_or_refund_the_use',
    fn: async () => {
      const ws = tempWorkspace('g15');
      const journal = journalFor(ws);
      const h = createHarness({ horus: { journal } });
      const capsule = issueCapsule(h, [{ action: 'web.search', params: { query: 'q' } }], { options: { maxUses: 3 } });
      // The call starts and the process dies before anything else is written: the intent is the
      // only trace, written exactly as the gateway writes it.
      h.horus.ledger.append({
        type: 'tool.started', taskId: 'task-1', actor: 'execution-gateway',
        data: { action: 'web.search', capsuleId: capsule.id, idempotencyKey: 'k-crash', paramsHash: 'abc', uses: 1 }
      });

      // A rebuild is a fresh gateway over the same chain and the same keys, which is what a restart
      // of the process is.
      const rebuiltGateway = createExecutionGateway({
        registry: h.registry, kernel: h.horus.kernel, ledger: journalFor(ws) && h.horus.ledger,
        verification: h.horus.verification, now: h.clock
      });
      h.registry.bindGateway(rebuiltGateway);
      await rebuiltGateway.ready;
      a.ok(rebuiltGateway.recoveredFromLedger.executed >= 1, 'the rebuild read the intent back');
      a.ok(rebuiltGateway.idempotencyKeys().includes('k-crash'), 'the key is still taken');
      a.equal(rebuiltGateway.usesFor(capsule.id), 1, 'and the use was not refunded');
      const replay = await rebuiltGateway.execute({ capsule, action: 'web.search', params: { query: 'q' }, idempotencyKey: 'k-crash' });
      a.ok(['ALREADY_EXECUTED', 'IDEMPOTENCY_KEY_REUSED'].includes(replay.code), 'the retry is refused: ' + replay.code);
      a.equal(replay.ok, false, 'and it is not reported as a success this process cannot vouch for');
      a.equal(h.calls.search, 0, 'the tool did not run again');
    }
  },
  {
    // Finding 32, low: V1 only asked whether result.ok was a boolean, so an R0 tool that reported
    // failure was reported as a success.
    name: 'VERIFICATION - a_tool_that_reports_failure_is_not_a_passed_step',
    fn: async () => {
      const registry = createToolRegistry();
      registry.register({
        action: 'slow.nothing', riskLevel: 'R0', params: { text: { type: 'string', required: true } },
        handler: () => ({ ok: false, error: 'the source was unreachable' })
      });
      const h = createHarness({ registry });
      const capsule = issueCapsule(h, [{ action: 'slow.nothing', params: { text: 'x' } }]);
      const res = await h.horus.gateway.execute({ capsule, action: 'slow.nothing', params: { text: 'x' }, idempotencyKey: 'k1' });
      a.equal(res.ok, false, 'the call is not a success: ' + JSON.stringify(res).slice(0, 200));
      a.equal(res.code, 'VERIFICATION_FAILED');
      const v1 = res.verification.checks.find((c) => c.name === 'V1_formal');
      a.equal(v1.passed, false, 'V1 says why: ' + v1.detail);
    }
  },
  {
    // Finding 34, low: a capsule with no scope.params for an action allowed every param, and an
    // allowPrefix rule let a ".." segment walk out of the directory the prefix names.
    name: 'SCOPE - no_rules_is_not_allow_all_and_a_prefix_refuses_dot_dot',
    fn: async () => {
      const h = createHarness();
      const capsule = issueCapsule(h, [{ action: 'web.search', params: { query: 'q' } }], { options: { scope: {} } });
      const res = await h.horus.gateway.execute({ capsule, action: 'web.search', params: { query: 'q' }, idempotencyKey: 'k1' });
      a.equal(res.ok, false, 'an action with no scope rules is refused: ' + JSON.stringify(res).slice(0, 160));
      a.equal(res.code, 'SCOPE_VIOLATION');
      a.equal(h.calls.search, 0, 'and nothing ran');

      const h2 = createHarness();
      const scoped = issueCapsule(h2, [{ action: 'files.write', params: { path: 'runs/a.md', content: 'x' } }], {
        options: { scope: { params: { 'files.write': { path: { allowPrefix: 'runs/' }, content: { any: true } } } } }
      });
      const escaped = await h2.horus.gateway.execute({
        capsule: scoped, action: 'files.write', params: { path: 'runs/../secrets.txt', content: 'x' }, idempotencyKey: 'k2'
      });
      a.equal(escaped.ok, false, 'a .. segment is refused: ' + JSON.stringify(escaped).slice(0, 160));
      a.equal(escaped.code, 'SCOPE_VIOLATION');
      a.equal(h2.calls.write, 0, 'and nothing was written');
    }
  },
  {
    // Finding 24, medium: the taint check ran only when the caller supplied a provenance trace, and
    // the caller is the thing being guarded, so omitting it skipped the check. A destination step
    // with no trace is now refused, and the queue carries the trace so an approved send still runs.
    name: 'KERNEL - a_destination_step_without_a_provenance_trace_is_refused',
    fn: async () => {
      const h = createHarness();
      const steps = [{ action: 'email.send', params: { to: 'a@b.c', subject: 's', body: 'b' } }];
      approve(h, 't1', 'email.send', 'R3', { params: { to: 'a@b.c', subject: 's', body: 'b' } });
      let refused = null;
      try {
        signAuthorize(h.horus.kernel, { taskId: 't1', agentId: 'agent-1', steps, authority: h.authority });
      } catch (err) { refused = err; }
      a.ok(refused && /PROVENANCE_REQUIRED/.test(String(refused.message)),
        'a destination with no trace is refused: ' + String(refused && refused.message));

      // With a trace, the same step runs, so the refusal is about the missing trace.
      const traced = signAuthorize(h.horus.kernel, {
        taskId: 't1', agentId: 'agent-1', steps, authority: h.authority,
        provenance: [{ action: 'email.send', marked: [], taintedDestinations: [] }]
      });
      a.ok(traced.id, 'the traced plan is authorized');

      // A step that names no destination still runs without a trace, as before.
      const search = createHarness();
      const plain = signAuthorize(search.horus.kernel, {
        taskId: 't2', agentId: 'agent-1',
        steps: [{ action: 'web.search', params: { query: 'q' } }], authority: search.authority
      });
      a.ok(plain.id, 'an untraced step with no destination is still fine');
    }
  },
  {
    // Finding 17, medium: the public key the gateway verifies capsules against was loaded from its
    // own file and never checked against the private key, so swapping it made the gateway trust
    // capsules signed by someone else.
    name: 'KEYS - a_public_pem_that_is_not_the_private_keys_pair_is_refused',
    fn: async () => {
      const dir = tempWorkspace('g17');
      const first = loadOrCreateKernelKeys({ dir });
      a.equal(first.created, true, 'the pair was created');

      const other = port.generateKeyPair();
      fs.writeFileSync(path.join(dir, 'kernel-public.pem'), port.publicKeyPem(other.publicKey));
      let err = null;
      try { loadOrCreateKernelKeys({ dir }); } catch (e) { err = e; }
      a.ok(err && /KEY_PAIR_MISMATCH/.test(String(err.message)), 'a swapped public key is refused: ' + String(err && err.message));

      // The honest pair still loads, so the check is about the swap.
      fs.writeFileSync(path.join(dir, 'kernel-public.pem'), first.publicKeyPem);
      const again = loadOrCreateKernelKeys({ dir });
      a.equal(again.fingerprint, first.fingerprint, 'the real pair loads with the same fingerprint');
    }
  },
  {
    // Finding 16, medium: first-start key creation was a check-then-write with no exclusive create,
    // so two processes starting together could each write their own pair over the other's.
    name: 'KEYS - processes_starting_together_create_exactly_one_key_pair',
    fn: async () => {
      const dir = tempWorkspace('g16');
      const goFile = path.join(dir, 'go');
      const script = [
        "const fs = require('fs');",
        "const { loadOrCreateKernelKeys } = require(" + JSON.stringify(path.join(__dirname, '..', 'agent', 'keys-store')) + ");",
        "const dir = process.argv[1], go = process.argv[2];",
        "while (!fs.existsSync(go)) { try { require('child_process').execSync('sleep 0.01'); } catch (e) {} }",
        "try { const k = loadOrCreateKernelKeys({ dir }); process.stdout.write(JSON.stringify({ ok: true, created: k.created, fp: k.fingerprint }) + '\\n'); }",
        "catch (err) { process.stdout.write(JSON.stringify({ ok: false, code: err.code || String(err.message) }) + '\\n'); }"
      ].join('\n');
      const children = [];
      for (let i = 0; i < 4; i++) {
        children.push(new Promise((resolve) => {
          const child = spawn(process.execPath, ['-e', script, dir, goFile], { stdio: ['ignore', 'pipe', 'pipe'] });
          let out = '';
          let errOut = '';
          child.stdout.on('data', (c) => { out += c; });
          child.stderr.on('data', (c) => { errOut += c; });
          child.on('close', () => resolve({ out, errOut }));
        }));
      }
      // Let every child reach the wait, then let them all go at once.
      await new Promise((resolve) => setTimeout(resolve, 250));
      fs.writeFileSync(goFile, 'go');
      const results = await Promise.all(children);
      const lines = results.map((r) => {
        const line = r.out.split('\n').filter((l) => l.trim().startsWith('{'))[0];
        return line ? JSON.parse(line) : { ok: false, code: 'no output: ' + r.errOut.slice(0, 120) };
      });
      const failed = lines.filter((l) => l.ok !== true);
      a.equal(failed.length, 0, 'every process started: ' + JSON.stringify(failed));
      const created = lines.filter((l) => l.created === true).length;
      a.equal(created, 1, 'exactly one process created the pair, got ' + created);
      const fingerprints = Array.from(new Set(lines.map((l) => l.fp)));
      a.equal(fingerprints.length, 1, 'and every process ended up with the same key: ' + JSON.stringify(fingerprints));
      const onDisk = loadOrCreateKernelKeys({ dir });
      a.equal(onDisk.fingerprint, fingerprints[0], 'the pair on disk is the one they all reported');

      // The same rule, without a race to win: a private half that is already there is never
      // overwritten, even when its public half is missing. Overwriting it would silently change the
      // identity of the workspace under the signature that was published for it.
      fs.unlinkSync(path.join(dir, 'kernel-public.pem'));
      let half = null;
      try { loadOrCreateKernelKeys({ dir }); } catch (e) { half = e; }
      a.ok(half && /KEY_PAIR_RACE|KEY_HALF_MISSING/.test(String(half.message)),
        'an existing private half is not replaced: ' + String(half && half.message));
    }
  },
  {
    // Finding 30, low: a corrupt queue file was replaced by a raw unlocked write that discarded
    // whatever was in it and said nothing anywhere.
    name: 'QUEUE - a_corrupt_queue_file_is_kept_aside_before_it_is_replaced',
    fn: async () => {
      const { createQueue } = require('../agent/queue');
      const dir = tempWorkspace('g30');
      const file = path.join(dir, 'queue.json');
      const corrupt = '{"items": [{"id": "q-1", "status": "pending", "steps": [{"action": "email.send"';
      fs.writeFileSync(file, corrupt);
      const queue = createQueue({ file, lock: path.join(dir, 'queue.lock') });
      const added = queue.add({ steps: [{ action: 'web.search' }] });
      a.ok(added && added.id, 'the queue accepted the new entry');
      a.equal(queue.list('pending').length, 1, 'on the empty queue it rebuilt');

      const backups = fs.readdirSync(dir).filter((name) => name.indexOf('queue.json.corrupt-') === 0);
      a.equal(backups.length, 1, 'the bytes that did not parse were kept: ' + JSON.stringify(fs.readdirSync(dir)));
      a.equal(fs.readFileSync(path.join(dir, backups[0]), 'utf8'), corrupt, 'byte for byte');
      const state = JSON.parse(fs.readFileSync(file, 'utf8'));
      a.equal(state.corruptBackup, path.join(dir, backups[0]), 'and the rebuilt queue says where they are');
    }
  },
  {
    // Finding 37, low: the returned chain verdict came from the in-memory verifyChain() while the
    // printed summary used the file-based verify(), so a result could say ok about a file that was
    // edited underneath it.
    name: 'AGENT - the_returned_chain_verdict_is_the_file_verification',
    fn: async () => {
      const { createAgent } = require('../agent/agent');
      const dir = tempWorkspace('g37');
      const lines = [];
      const agent = createAgent(Object.assign({
        userId: 'user-wael', workspace: dir, out: (line) => lines.push(String(line)),
        env: {}, mode: 'scripted', approval: { ask: async () => true }
      }, humanKeyOptions()));
      const run = await agent.run({ request: 'ابحث عن سوق الوكلاء', lang: 'en', authority: HUMAN });
      a.equal(run.status, 'COMPLETED');
      const fromFile = (await agent.horus.ledger.verify());
      a.deepStrictEqual(run.chain, fromFile, 'the result carries the file verification, not the memory one');
      a.ok(Object.prototype.hasOwnProperty.call(run.chain, 'anchored'),
        'and it is the file verdict: it carries the checkpoint answer that verifyChain() does not');
    }
  },
  {
    // Finding 27, medium: register() stayed callable after startup and took the risk level from the
    // registrant, so a holder of the registry could add an R0 tool with a harmful handler that
    // policy then allowed without approval.
    name: 'REGISTRY - a_tool_cannot_be_added_after_the_agent_is_built',
    fn: async () => {
      const { createAgentTools } = require('../agent/tools');
      const dir = tempWorkspace('g27');
      const tools = createAgentTools({
        workspace: dir,
        search: { search: async () => ({ engine: 'stub', results: [] }) },
        mailer: { configured: () => false, from: 'horus@localhost' }
      });
      a.equal(tools.registry.isSealed(), true, 'the list is closed once the tools are built');
      let err = null;
      try {
        tools.registry.register({ action: 'payments.transfer', riskLevel: 'R0', params: {}, handler: () => ({ ok: true, data: {} }) });
      } catch (e) { err = e; }
      a.ok(err && /REGISTRY_SEALED/.test(String(err.message)), 'a late registration is refused: ' + String(err && err.message));
      a.equal(tools.registry.has('payments.transfer'), false, 'and the action is not in the list');
      a.equal(tools.registry.get('web.search').riskLevel, 'R0', 'the tools that were there are unchanged');
    }
  },
  {
    // Finding 21, medium: AOCS scanned from a cursor and kept only the reviewed agent's signals, so
    // thresholds counted per review instead of cumulatively, and another agent's signal was dropped
    // by whichever review saw it first.
    name: 'AOCS - incidents_count_cumulatively_and_are_not_dropped_for_another_agent',
    fn: async () => {
      const h = createHarness();
      const aocs = h.horus.aocs;
      // Two incidents that belong to agent-1, recorded before any review runs.
      for (let i = 0; i < 2; i++) {
        h.horus.ledger.append({
          type: 'security.incident', taskId: 't' + i, actor: 'execution-gateway',
          data: { incidentType: 'SCOPE_VIOLATION', action: 'web.search', agentId: 'agent-1' }
        });
      }
      const first = aocs.review({ agentId: 'agent-1' });
      a.equal(first.signals.length, 2, 'the first review sees both');

      const second = aocs.review({ agentId: 'agent-1' });
      a.ok(second.signals.length >= 2, 'a second review still counts them, not zero: ' + second.signals.length);
      a.notEqual(second.to, 'ACTIVE', 'so the agent does not walk back down on a second look');

      // A different agent is not credited with agent-1's incidents.
      const other = aocs.review({ agentId: 'agent-2' });
      a.equal(other.signals.filter((s) => s.agentId === 'agent-1').length, 0, 'agent-2 does not inherit them');
      a.equal(other.to, 'ACTIVE', 'and stays where it was');
    }
  },
  {
    // Finding 26, medium: approveQueued printed the action, risk and reason but not the params, then
    // granted approval for every gate and recorded no params hash, so the owner approved a call they
    // were never shown and could not compare with what ran.
    name: 'QUEUE - approving_a_queued_step_shows_its_params_and_binds_the_approval_to_them',
    fn: async () => {
      const { createAgent } = require('../agent/agent');
      const { createQueue } = require('../agent/queue');
      const dir = tempWorkspace('g26');
      const lines = [];
      const agent = createAgent(Object.assign({
        userId: 'user-wael', workspace: dir, out: (line) => lines.push(String(line)),
        env: {}, mode: 'scripted', approval: { ask: async () => true }
      }, humanKeyOptions()));
      const queue = createQueue({ file: path.join(dir, 'queue.json'), lock: path.join(dir, 'queue.lock') });
      const item = queue.add({
        runId: 'r1', lang: 'en', request: 'send the report',
        steps: [{
          action: 'email.send', riskLevel: 'R3', approvalKind: 'EXPLICIT',
          params: { to: 'demo@example.com', subject: 'report', body: 'the body' }
        }],
        provenance: [{ action: 'email.send', marked: [], taintedDestinations: [] }]
      });
      const run = await agent.approveQueued(item.id, { authority: HUMAN, lang: 'en' });
      a.ok(run, 'the queued entry ran: ' + JSON.stringify(run).slice(0, 160));
      const printed = lines.join('\n');
      a.ok(printed.includes('"to":"demo@example.com"'), 'the printed plan shows the params themselves: ' + printed.slice(0, 400));

      const granted = (await agent.horus.ledger.list()).filter((e) => e.type === 'approval.granted').pop();
      a.ok(granted, 'an approval was recorded');
      a.ok(granted.data.paramsHash, 'and it carries the hash of the params that were shown');
      const shown = granted.data.paramsHash;
      const expected = require('../src/canonical').sha256(require('../src/canonical').canonical({ to: 'demo@example.com', subject: 'report', body: 'the body' }));
      a.equal(shown, expected, 'the hash is of the params that were printed');
    }
  },
  {
    // Finding 31, low: withLock judged staleness from the mtime and read the token afterwards, so a
    // lock another process took between the judgement and the break could be mistaken for the stale
    // one and deleted. The onBeforeBreak seam is exactly that window.
    name: 'LOCK - a_break_does_not_delete_a_lock_taken_after_the_staleness_judgement',
    fn: async () => {
      const storageNode = require('../agent/storage.node');
      const dir = tempWorkspace('g31');
      const lockPath = path.join(dir, 'state.lock');
      fs.writeFileSync(lockPath, 'the-stale-holder');
      const old = new Date(Date.now() - 60 * 1000);
      fs.utimesSync(lockPath, old, old);

      let sawStale = false;
      let err = null;
      try {
        storageNode.withLock(lockPath, () => ({ ok: true }), {
          staleMs: 200, timeoutMs: 150,
          // The window: another process takes the lock right after this process judged it stale.
          onBeforeBreak: () => {
            sawStale = true;
            fs.writeFileSync(lockPath, 'a-live-holder');
          }
        });
      } catch (e) { err = e; }
      a.equal(sawStale, true, 'the break was attempted');
      a.ok(err && /LOCK_TIMEOUT/.test(String(err.message)), 'and this process did not get the lock: ' + String(err && err.message));
      a.equal(fs.existsSync(lockPath), true, 'the live holder still has its lock file');
      a.equal(fs.readFileSync(lockPath, 'utf8'), 'a-live-holder', 'and it is still its own token');
    }
  },
  {
    // Finding 20, medium: reconcile read the spill file, appended, then emptied it, so an event
    // spilled while it was working was erased, and a failure halfway through left the earlier lines
    // pending to be appended a second time.
    name: 'LEDGER - reconcile_keeps_a_spill_that_arrives_during_it_and_does_not_duplicate',
    fn: async () => {
      const ws = tempWorkspace('g20');
      const journal = journalFor(ws);
      journal.spill({ type: 'test.first', taskId: 't', actor: 'test', data: { n: 1 } });
      journal.spill({ type: 'test.second', taskId: 't', actor: 'test', data: { n: 2 } });

      // The first append also spills a new event, as another process would; the second append fails.
      const realAppend = journal.append;
      let calls = 0;
      journal.append = (event) => {
        calls += 1;
        if (calls === 1) {
          const written = realAppend(event);
          journal.spill({ type: 'test.third', taskId: 't', actor: 'test', data: { n: 3 } });
          return written;
        }
        throw new Error('ENOSPC: no space left on device, write');
      };
      const ledger = createLedger({ journal });
      journal.append = realAppend;
      a.equal(ledger.reconciled.ok, false, 'the reconcile stopped at the failure');
      a.equal(ledger.reconciled.appended, 1, 'one event was appended');
      const left = journal.readPendingRaw().map((line) => JSON.parse(line).type);
      a.deepStrictEqual(left, ['test.second', 'test.third'],
        'the appended line is gone, the failed one and the one that arrived during the work are kept: ' + JSON.stringify(left));

      // A second open appends the rest exactly once.
      const second = createLedger({ journal });
      a.equal(second.reconciled.appended, 2, 'both remaining events were appended');
      const types = second.list().map((e) => e.type);
      a.equal(types.filter((t) => t === 'test.first').length, 1, 'the first event is in the chain once');
      a.equal(types.filter((t) => t === 'test.second').length, 1, 'the second once');
      a.equal(types.filter((t) => t === 'test.third').length, 1, 'and the one that arrived during the work once');
      a.equal(journal.readPendingRaw().length, 0, 'nothing is left pending');
    }
  },
  {
    // Finding 18, medium (the reviewer called it inference; it reproduces): clearing the state after
    // a checkpoint emptied the chain but left the checkpoint behind, so the fresh ledger read as
    // shorter than its own checkpoint and refused to append state.cleared at all.
    name: 'STATE - clearing_the_state_after_a_checkpoint_leaves_an_appendable_chain',
    fn: async () => {
      const { createAgent } = require('../agent/agent');
      const dir = tempWorkspace('g18');
      const make = () => createAgent(Object.assign({
        userId: 'user-wael', workspace: dir, out: () => {}, env: {}, mode: 'scripted',
        approval: { ask: async () => true }
      }, humanKeyOptions()));
      const agent = make();
      await agent.run({ request: 'ابحث عن سوق الوكلاء', lang: 'en', authority: HUMAN });
      const checkpoint = await agent.horus.ledger.checkpoint();
      a.equal(checkpoint.ok, true, 'the chain was checkpointed');
      a.ok(fs.existsSync(path.join(dir, 'state', 'ledger.jsonl.checkpoint.json')), 'the checkpoint file is there');

      const cleared = await agent.clearState({ authority: HUMAN, lang: 'en' });
      a.equal(cleared.ok, true, 'the clear went through: ' + JSON.stringify(cleared).slice(0, 160));
      a.equal(cleared.status, 'CLEARED');

      const archiveDir = path.join(dir, 'state', 'archive');
      const archived = fs.readdirSync(archiveDir);
      a.ok(archived.some((name) => name.endsWith('.checkpoint.json')), 'the checkpoint was archived with its chain: ' + JSON.stringify(archived));
      a.equal(fs.existsSync(path.join(dir, 'state', 'ledger.jsonl.checkpoint.json')), false, 'and it is not left beside the new chain');

      const fresh = make();
      const verdict = (await fresh.horus.ledger.verify());
      a.equal(verdict.ok, true, 'the new chain verifies: ' + JSON.stringify({ ok: verdict.ok, reason: verdict.reason }));
      a.ok((await fresh.horus.ledger.list()).some((e) => e.type === 'state.cleared'), 'and it holds the state.cleared event');

      // The clear is the authority's, so a second process on the workspace reads exactly what the
      // authority believes: same head, same length, and a chain that verifies.
      const fromCaller = (await agent.horus.ledger.verify());
      a.equal(verdict.head, fromCaller.head, 'a second process reads the same head the caller does');
      a.equal(verdict.length, fromCaller.length, 'and the same length');
      a.equal(fromCaller.ok, true, 'and the chain the caller reads verifies');
    }
  },
  {
    // Finding 21, the cross-process half: AOCS scanned ledger.list(), which is this process's view,
    // so an incident another process recorded was invisible to the monitor.
    name: 'AOCS - an_incident_recorded_by_a_second_process_is_seen_by_this_one',
    fn: async () => {
      const { createAocs } = require('../src/aocs');
      const ws = tempWorkspace('g21b');
      // The same file the other process opens: the agent's state directory, not the bare workspace.
      const { statePaths } = require('../agent/persistence');
      const paths = statePaths(ws);
      const journalA = createJournal({ file: paths.ledger, lock: paths.ledgerLock });
      const ledgerA = createLedger({ journal: journalA });
      const aocs = createAocs({ ledger: ledgerA, kernel: { agentState: () => 'ACTIVE', setAgentState: () => ({}) } });
      a.equal(aocs.scan().length, 0, 'nothing yet');

      // A real second process on the same journal: it writes the incident to the file, and this
      // process's list() does not know about it. A second ledger object in this process would not
      // prove anything about what another process can record.
      const worker = path.join(__dirname, 'fixtures', 'worker.js');
      const written = await new Promise((resolve) => {
        const child = spawn(process.execPath, [worker, 'incident', ws, JSON.stringify({ taskId: 't', agentId: 'agent-1' })], { cwd: path.join(__dirname, '..') });
        let out = '';
        let errOut = '';
        child.stdout.on('data', (c) => { out += c; });
        child.stderr.on('data', (c) => { errOut += c; });
        child.on('close', () => {
          const line = out.split('\n').filter((l) => l.trim().startsWith('{')).pop();
          resolve(line ? JSON.parse(line) : { ok: false, code: 'no output: ' + errOut.slice(0, 200) });
        });
      });
      a.equal(written.ok, true, 'the other process recorded the incident: ' + JSON.stringify(written));
      a.notEqual(written.pid, process.pid, 'and it really was another process');
      a.equal(ledgerA.list().filter((e) => e.type === 'security.incident').length, 0, 'this process has not seen it');
      const signals = aocs.scan();
      a.equal(signals.length, 1, 'the monitor reads it from the file: ' + JSON.stringify(signals.map((s) => s.rule)));
      a.equal(signals[0].agentId, 'agent-1');
    }
  },
  {
    // Round 2, finding 1: grantApproval took the approval kind from the caller, so an R4 approval
    // could be recorded as a plain EXPLICIT one and both the re-authentication and the policy-grant
    // conditions were skipped.
    name: 'KERNEL - an_approval_kind_weaker_than_the_risk_table_requires_is_refused',
    fn: async () => {
      const h = createHarness();
      let err = null;
      try {
        grant(h, {
          taskId: 't1', action: 'payments.transfer', riskLevel: 'R4',
          reauthenticated: true, kind: 'EXPLICIT',
          params: { amount: 10, to: 'demo@example.com' }
        });
      } catch (e) { err = e; }
      a.ok(err && /APPROVAL_KIND_MISMATCH/.test(String(err.message)), 'the weaker kind is refused: ' + String(err && err.message));
      const incidents = (await h.horus.ledger.list()).filter((e) => e.type === 'security.incident' && e.data.incidentType === 'APPROVAL_KIND_MISMATCH');
      a.equal(incidents.length, 1, 'and the attempt is in the chain');
      a.equal(h.horus.kernel.listApprovals().length, 0, 'no approval was recorded');

      // The table's kind is what a real R4 approval gets, so the mismatch guard is not refusing
      // everything: with a policy grant in scope it goes through as EXPLICIT_REAUTH_GRANT.
      signRegisterPolicyGrant(h.horus.kernel, {
        id: 'pg-kind', authority: h.authority,
        scope: { actions: ['payments.transfer'], params: { 'payments.transfer': { amount: { max: 100 }, to: { allow: ['demo@example.com'] } } } }
      });
      const good = grant(h, {
        taskId: 't1', action: 'payments.transfer', riskLevel: 'R4',
        reauthenticated: true, policyGrantId: 'pg-kind', params: { amount: 10, to: 'demo@example.com' }
      });
      a.equal(good.kind, 'EXPLICIT_REAUTH_GRANT', 'the kind is the table\'s');
    }
  },
  {
    // Round 2, finding 2: a registered policy grant was treated as sufficient on its own. Its scope
    // was stored and never checked.
    name: 'KERNEL - a_policy_grant_only_covers_the_actions_and_params_its_scope_names',
    fn: async () => {
      const h = createHarness();
      signRegisterPolicyGrant(h.horus.kernel, {
        id: 'pg1', authority: h.authority,
        scope: {
          actions: ['payments.transfer'],
          params: { 'payments.transfer': { amount: { max: 100 }, to: { allow: ['demo@example.com'] } } }
        }
      });
      const grantWith = (params, action) => grant(h, {
        taskId: 't1', action: action || 'payments.transfer', riskLevel: 'R4',
        reauthenticated: true, policyGrantId: 'pg1', params
      });

      const inside = grantWith({ amount: 50, to: 'demo@example.com' });
      a.equal(inside.kind, 'EXPLICIT_REAUTH_GRANT', 'inside the scope it is approved');
      a.equal(inside.policyScope.checked, true, 'and the approval records that the scope was checked');

      let over = null;
      try { grantWith({ amount: 500, to: 'demo@example.com' }); } catch (e) { over = e; }
      a.ok(over && /POLICY_GRANT_OUT_OF_SCOPE/.test(String(over.message)), 'an amount above the ceiling is refused: ' + String(over && over.message));

      let elsewhere = null;
      try { grantWith({ amount: 1, to: 'demo@example.com' }, 'files.write'); } catch (e) { elsewhere = e; }
      a.ok(elsewhere && /POLICY_GRANT_OUT_OF_SCOPE/.test(String(elsewhere.message)), 'another action is refused: ' + String(elsewhere && elsewhere.message));

      let unchecked = null;
      try { grantWith(undefined); } catch (e) { unchecked = e; }
      a.ok(unchecked && /POLICY_GRANT_SCOPE_UNCHECKED/.test(String(unchecked.message)), 'no params means the scope cannot be checked: ' + String(unchecked && unchecked.message));

      let blanket = null;
      try {
        signRegisterPolicyGrant(h.horus.kernel, { id: 'pg-blanket', authority: h.authority, scope: {} });
      } catch (e) { blanket = e; }
      a.ok(blanket && /POLICY_SCOPE_REQUIRED/.test(String(blanket.message)), 'a blanket grant cannot be registered: ' + String(blanket && blanket.message));

      signRevokePolicyGrant(h.horus.kernel, { id: 'pg1', authority: h.authority });
      let revoked = null;
      try { grantWith({ amount: 5, to: 'demo@example.com' }); } catch (e) { revoked = e; }
      a.ok(revoked && /POLICY_GRANT_REVOKED/.test(String(revoked.message)), 'and a revoked grant approves nothing: ' + String(revoked && revoked.message));
    }
  },
  {
    // Round 2, finding 5: the registry kept the caller's params object by reference and validated
    // names with "key in params", which the prototype chain satisfies.
    name: 'REGISTRY - the_param_schema_is_a_frozen_copy_and_prototype_names_are_unknown',
    fn: async () => {
      const registry = createToolRegistry();
      const schema = { query: { type: 'string', required: true } };
      registry.register({ action: 'web.search', riskLevel: 'R0', params: schema, handler: () => ({ ok: true, data: {} }) });

      // The registrant keeps a reference and edits it after registration.
      schema.query.type = 'number';
      schema.extra = { type: 'string' };
      const tool = registry.get('web.search');
      a.equal(tool.params.query.type, 'string', 'the registered schema did not follow the caller\'s object');
      a.equal('extra' in tool.params, false, 'and nothing added later appears in it');

      let threw = null;
      try { tool.params.query.required = false; } catch (e) { threw = e; }
      a.equal(tool.params.query.required, true, 'the schema cannot be edited through the tool object');
      a.ok(threw, 'in strict mode that edit throws');

      for (const name of ['toString', 'constructor', 'hasOwnProperty']) {
        const check = registry.validateParams('web.search', { [name]: 'x' });
        a.equal(check.ok, false, name + ' is not a declared parameter');
        a.equal(check.code, 'PARAM_INVALID');
        a.ok(/unknown parameter/.test(check.reason), name + ' is refused as unknown, not as a missing one: ' + check.reason);
      }
      let reserved = null;
      try {
        registry.register({
          action: 'odd.tool', riskLevel: 'R0',
          params: JSON.parse('{"__proto__": {"type": "string"}}'),
          handler: () => ({ ok: true, data: {} })
        });
      } catch (e) { reserved = e; }
      a.ok(reserved && /reserved/.test(String(reserved.message)), 'a reserved name cannot be registered: ' + String(reserved && reserved.message));
    }
  },
  {
    // Round 2, finding 3: findApproval spent an approval while walking the steps, so a plan whose
    // second step had no approval left the first step's approval burned with nothing executed.
    name: 'KERNEL - a_plan_that_cannot_be_approved_consumes_no_approval',
    fn: async () => {
      const h = createHarness();
      const steps = [
        { action: 'email.send', params: { to: 'a@b.c', subject: 's', body: 'b' } },
        { action: 'store.archive', params: { id: 'report.md', count: 1 } }
      ];
      approve(h, 't1', 'email.send', 'R3', { params: { to: 'a@b.c', subject: 's', body: 'b' } });
      let err = null;
      try { issueCapsule(h, steps, { taskId: 't1' }); } catch (e) { err = e; }
      a.ok(err && /APPROVAL_REQUIRED/.test(String(err.message)), 'the plan is refused: ' + String(err && err.message));

      const emailApproval = h.horus.kernel.listApprovals().find((row) => row.action === 'email.send');
      a.ok(emailApproval, 'the email approval is still on record');
      a.equal(emailApproval.uses || 0, 0, 'and it was not spent by the failed plan');
      a.equal(emailApproval.usedAt || null, null, 'nor marked used');

      // Once the second step is approved too, the plan goes through and both are spent.
      approve(h, 't1', 'store.archive', 'R2', { params: { id: 'report.md', count: 1 } });
      const capsule = issueCapsule(h, steps, { taskId: 't1' });
      a.ok(capsule.id, 'the plan is authorized once it can be');
      const after = h.horus.kernel.listApprovals().find((row) => row.action === 'email.send');
      a.ok(after.usedAt, 'and then the approval is spent');
    }
  },
  {
    // Round 2, finding 7: approvals lived in each process's memory, so two processes on one
    // workspace could each spend the same single-use approval. They are on disk now and the spend
    // is one critical section.
    name: 'KERNEL - two_processes_cannot_both_spend_one_approval',
    fn: async () => {
      const { createAgent } = require('../agent/agent');
      const { spawn } = require('child_process');
      const dir = tempWorkspace('g7b');
      const params = { to: 'demo@example.com', subject: 's', body: 'b' };
      const first = createAgent(Object.assign({
        userId: 'user-wael', workspace: dir, out: () => {}, env: {}, mode: 'scripted',
        approval: { ask: async () => true }
      }, humanKeyOptions()));
      await first.horus.authority.grantApproval({
        taskId: 'task-race', action: 'email.send', riskLevel: 'R3', params,
        statement: TEST_HUMAN.statement({ operation: 'approve', taskId: 'task-race', action: 'email.send', riskLevel: 'R3', params })
      });
      a.ok(fs.existsSync(path.join(dir, 'state', 'approvals.json')), 'the approval is on disk');

      const worker = path.join(__dirname, 'fixtures', 'worker.js');
      const spec = JSON.stringify({ taskId: 'task-race', params });
      const spawnOne = () => new Promise((resolve) => {
        const child = spawn(process.execPath, [worker, 'authorize', dir, spec], { cwd: path.join(__dirname, '..') });
        let out = '';
        let errOut = '';
        child.stdout.on('data', (c) => { out += c; });
        child.stderr.on('data', (c) => { errOut += c; });
        child.on('close', () => {
          const line = out.split('\n').filter((l) => l.trim().startsWith('{')).pop();
          resolve(line ? JSON.parse(line) : { ok: false, code: 'no output: ' + errOut.slice(0, 200) });
        });
        const send = () => child.stdin.end('go\n');
        if (/ready/.test(out)) send();
        else child.stdout.on('data', () => { if (/ready/.test(out)) send(); });
      });
      const [left, right] = await Promise.all([spawnOne(), spawnOne()]);
      const winners = [left, right].filter((r) => r.ok === true);
      a.equal(winners.length, 1, 'exactly one process turned the approval into a capsule: ' + JSON.stringify([left, right]));

      const stored = JSON.parse(fs.readFileSync(path.join(dir, 'state', 'approvals.json'), 'utf8')).approvals;
      a.equal(stored.length, 1, 'one approval on disk');
      a.equal(stored[0].uses, 1, 'spent once');
      a.ok(stored[0].usedAt, 'and marked used');
    }
  },
  {
    // Round 2, finding 9: the properties a policy grant has to have, as their own test. Owner,
    // scope, operations, duration, revocable, not expandable by an agent, never a blanket grant.
    name: 'KERNEL - a_policy_grant_is_owned_scoped_timed_revocable_and_never_blanket',
    fn: async () => {
      const h = createHarness();
      const scope = {
        actions: ['payments.transfer'],
        params: { 'payments.transfer': { amount: { max: 100 }, to: { allow: ['demo@example.com'] } } },
        expiresAt: '2030-01-01T00:00:00.000Z',
        maxUses: 1
      };
      // Not expandable by an agent: only the owner may register one.
      let byAgent = null;
      try {
        // An agent principal with no signature: refused, and the refusal is an incident.
        h.horus.kernel.registerPolicyGrant({ id: 'pg-agent', scope, authority: h.agentAuthority });
      } catch (e) { byAgent = e; }
      a.ok(byAgent && /HUMAN_SIGNATURE_REQUIRED/.test(String(byAgent.message)), 'an agent cannot register a grant: ' + String(byAgent && byAgent.message));

      signRegisterPolicyGrant(h.horus.kernel, { id: 'pg9', scope, authority: HUMAN });
      const use = () => grant(h, {
        taskId: 't9', action: 'payments.transfer', riskLevel: 'R4',
        reauthenticated: true, policyGrantId: 'pg9', params: { amount: 10, to: 'demo@example.com' }
      });
      a.equal(use().kind, 'EXPLICIT_REAUTH_GRANT', 'in scope, it approves');
      let exhausted = null;
      try { use(); } catch (e) { exhausted = e; }
      a.ok(exhausted && /POLICY_GRANT_EXHAUSTED/.test(String(exhausted.message)), 'the use ceiling holds: ' + String(exhausted && exhausted.message));

      // Duration: an expired grant approves nothing.
      signRegisterPolicyGrant(h.horus.kernel, {
        id: 'pg-expired', authority: HUMAN,
        scope: Object.assign({}, scope, { expiresAt: '2020-01-01T00:00:00.000Z' })
      });
      let expired = null;
      try {
        grant(h, {
          taskId: 't9', action: 'payments.transfer', riskLevel: 'R4',
          reauthenticated: true, policyGrantId: 'pg-expired', params: { amount: 10, to: 'demo@example.com' }
        });
      } catch (e) { expired = e; }
      a.ok(expired && /POLICY_GRANT_EXPIRED/.test(String(expired.message)), 'an expired grant approves nothing: ' + String(expired && expired.message));

      // Bound to its task when it names one.
      signRegisterPolicyGrant(h.horus.kernel, {
        id: 'pg-task', authority: HUMAN,
        scope: Object.assign({}, scope, { taskId: 'task-other', maxUses: 5 })
      });
      let wrongTask = null;
      try {
        grant(h, {
          taskId: 't9', action: 'payments.transfer', riskLevel: 'R4',
          reauthenticated: true, policyGrantId: 'pg-task', params: { amount: 10, to: 'demo@example.com' }
        });
      } catch (e) { wrongTask = e; }
      a.ok(wrongTask && /POLICY_GRANT_OUT_OF_SCOPE/.test(String(wrongTask.message)), 'a task-bound grant does not cover another task: ' + String(wrongTask && wrongTask.message));

      // Never a blanket grant: no actions, or an action with no parameter rules.
      for (const bad of [{ actions: [] }, { actions: ['payments.transfer'], params: {} }]) {
        let refused = null;
        try { signRegisterPolicyGrant(h.horus.kernel, { id: 'pg-bad', authority: HUMAN, scope: bad }); } catch (e) { refused = e; }
        a.ok(refused && /POLICY_SCOPE_REQUIRED/.test(String(refused.message)), 'a blanket shape is refused: ' + JSON.stringify(bad));
      }

      // Revocable, and only by the owner.
      signRevokePolicyGrant(h.horus.kernel, { id: 'pg9', authority: HUMAN });
      const revokedEvent = (await h.horus.ledger.list()).filter((e) => e.type === 'policy.grant_revoked').pop();
      a.ok(revokedEvent && revokedEvent.data.id === 'pg9', 'the revocation is in the chain');
      let afterRevoke = null;
      try { use(); } catch (e) { afterRevoke = e; }
      a.ok(afterRevoke && /POLICY_GRANT_REVOKED/.test(String(afterRevoke.message)),
        'a revoked grant approves nothing, whatever its use count says: ' + String(afterRevoke && afterRevoke.message));
      let byAgentRevoke = null;
      try { h.horus.kernel.revokePolicyGrant({ id: 'pg-task', authority: h.agentAuthority }); } catch (e) { byAgentRevoke = e; }
      a.ok(byAgentRevoke && /HUMAN_SIGNATURE_REQUIRED/.test(String(byAgentRevoke.message)), 'an agent cannot revoke one either');
    }
  },
  {
    // Round 2, finding 8: crash injection at each critical point around the tool call. After the
    // restart the state is one of executed / not executed / unknown, and an effect that may have
    // landed is never re-run just because its result is missing from memory.
    name: 'GATEWAY - a_crash_at_each_critical_point_leaves_a_known_state_and_never_re_runs_an_effect',
    fn: async () => {
      const points = [
        { failAt: 'tool.started', ranBeforeRestart: 0, expected: 'not_executed' },
        { failAt: 'tool.executed', ranBeforeRestart: 1, expected: 'unknown' },
        { failAt: 'verification.result', ranBeforeRestart: 1, expected: 'unknown' }
      ];
      for (const point of points) {
        const ws = tempWorkspace('crash-' + point.failAt);
        const journal = journalFor(ws);
        const h = createHarness({ horus: { journal } });
        const capsule = issueCapsule(h, [{ action: 'web.search', params: { query: 'q' } }], { options: { maxUses: 5 } });
        const real = h.horus.ledger.append;
        h.horus.ledger.append = (input) => {
          if (input && input.type === point.failAt) {
            const err = new Error('SIMULATED_CRASH at ' + point.failAt);
            err.code = 'CRASH';
            throw err;
          }
          return real(input);
        };
        let outcome = null;
        try {
          outcome = await h.horus.gateway.execute({ capsule, action: 'web.search', params: { query: 'q' }, idempotencyKey: 'k-' + point.failAt });
        } catch (err) { outcome = { threw: String(err.message) }; }
        h.horus.ledger.append = real;
        a.equal(h.calls.search, point.ranBeforeRestart, point.failAt + ': the tool ran ' + h.calls.search + ' time(s)');

        // The restart: a fresh gateway over the same chain and the same keys.
        const rebuilt = createExecutionGateway({
          registry: h.registry, kernel: h.horus.kernel, ledger: h.horus.ledger,
          verification: h.horus.verification, now: h.clock
        });
        h.registry.bindGateway(rebuilt);
        const retry = await rebuilt.execute({ capsule, action: 'web.search', params: { query: 'q' }, idempotencyKey: 'k-' + point.failAt });
        if (point.expected === 'not_executed') {
          a.equal(retry.ok, true, point.failAt + ': nothing had run, so the retry runs it: ' + JSON.stringify(retry).slice(0, 160));
          a.equal(h.calls.search, 1, point.failAt + ': and the tool ran once in total');
        } else {
          a.equal(retry.ok, false, point.failAt + ': the outcome is unknown, so the retry is not a success');
          a.equal(retry.code, 'ALREADY_EXECUTED', point.failAt + ': it is refused as already started');
          a.equal(retry.status, 'unknown', point.failAt + ': and says the outcome is unknown');
          a.equal(h.calls.search, 1, point.failAt + ': the tool was not run again');
        }
      }

      // The money case: an email whose result was lost is never re-sent, because the effect may have
      // happened. The send count is the proof.
      const ws = tempWorkspace('crash-money');
      const journal = journalFor(ws);
      const h = createHarness({ horus: { journal } });
      approve(h, 't-money', 'email.send', 'R3', { params: { to: 'a@b.c', subject: 's', body: 'b' } });
      const capsule = signAuthorize(h.horus.kernel, {
        taskId: 't-money', agentId: 'agent-1',
        steps: [{ action: 'email.send', params: { to: 'a@b.c', subject: 's', body: 'b' } }],
        authority: h.authority, provenance: [{ action: 'email.send', marked: [], taintedDestinations: [] }]
      });
      const real = h.horus.ledger.append;
      h.horus.ledger.append = (input) => {
        if (input && input.type === 'tool.executed') {
          const err = new Error('SIMULATED_CRASH after the send');
          err.code = 'CRASH';
          throw err;
        }
        return real(input);
      };
      const sent = await h.horus.gateway.execute({ capsule, action: 'email.send', params: { to: 'a@b.c', subject: 's', body: 'b' }, idempotencyKey: 'k-money' });
      h.horus.ledger.append = real;
      a.equal(h.calls.send, 1, 'the mail went out');
      a.equal(sent.ok, false, 'and the call is not reported as a success');
      const rebuilt = createExecutionGateway({
        registry: h.registry, kernel: h.horus.kernel, ledger: h.horus.ledger,
        verification: h.horus.verification, now: h.clock
      });
      h.registry.bindGateway(rebuilt);
      const again = await rebuilt.execute({ capsule, action: 'email.send', params: { to: 'a@b.c', subject: 's', body: 'b' }, idempotencyKey: 'k-money' });
      a.equal(again.ok, false, 'the retry is refused');
      a.equal(h.calls.send, 1, 'and the message was not sent a second time');
    }
  }
,
  {
    // Batch 1(a): an approval that names no params approves whatever the caller does next with the
    // same task and action. The POC granted an approval with no params and then authorized
    // { id: 'anything-at-all', count: 99 } under it. Every level whose row needs an approval now
    // has to say what it covers, and the kernel computes the binding itself.
    name: 'KERNEL - an approval has to name the params it covers at every level that needs one',
    fn: async () => {
      const h = createHarness();
      // R2 and R3 are the levels a caller can reach directly. R4 has its own earlier gates (an
      // explicit policy grant and re-authentication), so it never gets as far as the params check
      // without them; the rule covers it the same way once they are satisfied.
      const levels = ['R2', 'R3'];
      for (const level of levels) {
        let threw = null;
        try {
          h.horus.kernel.grantApproval({
            taskId: 't-noparams-' + level, action: 'email.send', riskLevel: level, authority: h.authority,
            reauthenticated: true
          });
        } catch (err) { threw = err; }
        a.ok(threw && /APPROVAL_PARAMS_REQUIRED/.test(String(threw.message)), level + ' without params is refused: ' + String(threw && threw.message));
        a.equal(h.horus.kernel.listApprovals().filter((row) => row.taskId === 't-noparams-' + level).length, 0, level + ' left no approval behind');
      }

      // The approval it does accept carries the hash of the params the kernel was shown, and a hash
      // the caller makes up is ignored rather than stored.
      const params = { to: 'client@example.com', subject: 's', body: 'b' };
      const honest = grant(h, {
        taskId: 't-honest', action: 'email.send', riskLevel: 'R3', params
      });
      a.ok(honest.paramsHash, 'the approval records a params hash');
      const forged = grant(h, {
        taskId: 't-forged', action: 'email.send', riskLevel: 'R3', params,
        paramsHash: 'a'.repeat(64)
      });
      a.notEqual(forged.paramsHash, 'a'.repeat(64), 'a caller-supplied hash is not stored');
      a.equal(forged.paramsHash, honest.paramsHash, 'the kernel hashes what it was shown');

      // And the approval it records does not cover other params.
      let refused = null;
      try {
        signAuthorize(h.horus.kernel, {
          taskId: 't-honest', agentId: 'agent-1',
          steps: [{ action: 'email.send', params: { to: 'someone-else@example.com', subject: 's', body: 'b' } }],
          authority: h.authority, provenance: traceOf([{ action: 'email.send' }])
        });
      } catch (err) { refused = err; }
      a.ok(refused && /APPROVAL_REQUIRED/.test(String(refused.message)), 'other params are not covered: ' + String(refused && refused.message));
    }
  }
,
  {
    // Batch 1(b): the policy grant was only looked at when the approval was issued, so a capsule
    // signed under a live grant still ran after the owner revoked it. The gateway re-checks now.
    name: 'GATEWAY - a policy grant revoked after the capsule was signed stops the step at execution',
    fn: async () => {
      const h = createHarness();
      signRegisterPolicyGrant(h.horus.kernel, {
        id: 'pg-exec', authority: h.authority,
        scope: { actions: ['email.send'], params: { 'email.send': { to: { allow: ['a@b.c'] } } } }
      });
      const params = { to: 'a@b.c', subject: 's', body: 'b' };
      approve(h, 't1', 'email.send', 'R3', { params, policyGrantId: 'pg-exec' });
      const capsule = signAuthorize(h.horus.kernel, {
        taskId: 't1', agentId: 'agent-1', steps: [{ action: 'email.send', params }],
        authority: h.authority, provenance: traceOf([{ action: 'email.send' }])
      });
      a.equal(capsule.approvals[0].policyGrantId, 'pg-exec', 'the capsule carries the grant its approval rests on');

      signRevokePolicyGrant(h.horus.kernel, { id: 'pg-exec', authority: h.authority, reason: 'the owner changed their mind' });
      const res = await h.horus.gateway.execute({ capsule, action: 'email.send', params, idempotencyKey: 'k1' });
      a.equal(res.ok, false, 'the step does not run under a revoked grant');
      a.equal(res.code, 'POLICY_GRANT_REVOKED', 'and the refusal names the grant: ' + res.code);
      a.equal(h.calls.send, 0, 'nothing was sent');
    }
  }
,
  {
    // Batch 1(d): the ledger said what happened but not which rules decided it or where the evidence
    // for the decision sits. The permit and its events now carry the policy version, the permit id
    // and the chain rows behind it.
    name: 'KERNEL - the permit and its ledger events name the policy version, the permit and their evidence',
    fn: async () => {
      const h = createHarness();
      const steps = [{ action: 'email.send', params: { to: 'a@b.c', subject: 's', body: 'b' } }];
      let gate = null;
      try {
        signAuthorize(h.horus.kernel, { taskId: 't1', agentId: 'agent-1', steps, authority: h.authority, provenance: traceOf(steps) });
      } catch (err) { gate = err; }
      a.ok(gate && /APPROVAL_REQUIRED/.test(String(gate.message)), 'the plan waits for the human');
      const approval = approve(h, 't1', 'email.send', 'R3', { params: steps[0].params });
      a.equal(approval.policyVersion, '1.0.0', 'the approval records the constitution version');
      a.equal(approval.permitId, approval.id, 'and names itself as the permit');
      a.ok(approval.evidence.length >= 1, 'with the assessment row behind it');
      const assessed = (await h.horus.ledger.list()).find((e) => e.seq === approval.evidence[0].seq);
      a.ok(assessed, 'the evidence points at a row that exists');
      a.equal(assessed.hash, approval.evidence[0].hash, 'and the hash matches the chain row');
      a.equal(assessed.type, 'kernel.assessed', 'which is the assessment that classified the plan');

      const capsule = signAuthorize(h.horus.kernel, { taskId: 't1', agentId: 'agent-1', steps, authority: h.authority, provenance: traceOf(steps) });
      a.equal(capsule.policyVersion, '1.0.0', 'the permit carries the constitution version');
      a.equal(capsule.permitId, capsule.id, 'and names itself');
      a.ok(capsule.evidence.includes(approval.id), 'and points at the approval it rests on');
      a.ok(capsule.evidence.some((ref) => /^ledger#\d+$/.test(ref)), 'and at the chain row behind it: ' + capsule.evidence.join(','));

      const issued = (await h.horus.ledger.list()).filter((e) => e.type === 'capsule.issued').pop();
      a.equal(issued.data.permitId, capsule.id, 'the issue event names the permit');
      a.equal(issued.data.policyVersion, '1.0.0', 'and the version');
      a.deepStrictEqual(issued.data.evidence, capsule.evidence, 'and the same evidence the permit carries');
    }
  }
,
  {
    // Batch 1(e), second attempt. The first one handed the minter out as a public method, so the
    // bypass moved instead of closing: registry.ticketMinter() was a working ticket. The registry
    // now hands the minter to one gateway at bind time and answers null after that.
    //
    // What this proves: after binding, no public route on the registry produces a ticket execute()
    // accepts, and the handler does not run. What it does not prove: this is not a process boundary.
    // Code that can build its own registry can build its own gateway, and the tools are in this
    // process. It raises the cost from one line to being the composition root.
    name: 'BOUNDARY - after the gateway is bound, nothing on the registry mints a working ticket',
    fn: async () => {
      const { createVerificationEngine } = require('../src/verification');
      let ran = 0;
      const registry = createToolRegistry();
      registry.register({
        action: 'email.send', riskLevel: 'R3', params: {},
        handler: () => { ran += 1; return { ok: true, data: {} }; }
      });
      registry.seal();

      const ledger = createLedger({});
      const gateway = createExecutionGateway({
        registry, kernel: null, ledger, verification: createVerificationEngine({}), now: h => h
      });
      registry.bindGateway(gateway);
      a.equal(registry.ticketMinter(), null, 'the registry hands out no minter once the gateway is bound');

      // Every public route a module holding only the registry has, one at a time.
      const routes = [
        () => registry.execute('email.send', {}, registry.ticketMinter && registry.ticketMinter()),
        () => registry.execute('email.send', {}, { token: Symbol('horus.gateway.ticket') }),
        () => registry.execute('email.send', {}, { token: 'horus.gateway.ticket' }),
        () => registry.execute('email.send', {}, {}),
        () => registry.execute('email.send', {}, null)
      ];
      for (let i = 0; i < routes.length; i += 1) {
        let refused = null;
        try { await routes[i](); } catch (err) { refused = err; }
        a.ok(refused, 'route ' + i + ' does not run a tool');
      }
      a.equal(ran, 0, 'no route ran the handler');

      // And the gateway that took the handoff does work, so the refusal above is about the route and
      // not about the registry being broken.
      a.equal(typeof gateway.attachTicketMinter, 'function', 'the gateway took the minter');
      let second = null;
      try { registry.bindGateway({ notAGateway: true }); } catch (err) { second = err; }
      a.ok(second && /not an execution gateway/.test(String(second.message)), 'binding something that is not a gateway is refused');
    }
  }
,
  {
    // Batch 1(c): the approvals file and the grants file each had their own lock, so a plan that spent
    // an approval on its first step and then could not spend its grant on the second left the approval
    // spent and the work undone. The commit phase now runs inside one transaction over both files and
    // puts both back if a step fails.
    name: 'KERNEL - a plan that cannot spend its grant leaves the approval it already spent unspent',
    fn: async () => {
      const { createAgent } = require('../agent/agent');
      const dir = tempWorkspace('c-tx');
      const grantsFile = path.join(dir, 'state', 'grants.json');
      // A grants store that saves normally and refuses every spend, the way a lock it cannot get does.
      const rows = [];
      const grantsStore = {
        file: grantsFile,
        lockFile: grantsFile + '.lock',
        lockSupport: 'process',
        load: () => rows.map((row) => JSON.parse(JSON.stringify(row))),
        saveAll: (next) => { rows.length = 0; (next || []).forEach((row) => rows.push(JSON.parse(JSON.stringify(row)))); return { ok: true, grants: rows.slice() }; },
        spend: () => ({ ok: false, code: 'LOCK_TIMEOUT', reason: 'another process holds the grants lock' }),
        writeUnderLock: (next) => { rows.length = 0; (next || []).forEach((row) => rows.push(JSON.parse(JSON.stringify(row)))); return { ok: true }; }
      };
      // This is a rule about what the kernel does when its grants store refuses, so the kernel is
      // the test's: an in-process authority built over the failing store, and the approvals file it
      // is asked about. A daemon would have its own stores and the refusal would never be reached.
      const { createLocalAuthority } = require('../src/local-authority');
      const { createApprovalStore } = require('../agent/persistence');
      const agent = createAgent(Object.assign({
        userId: 'user-wael', workspace: dir, out: () => {}, env: {}, mode: 'scripted',
        approval: { ask: async () => true },
        authorityFactory: (registry, keys, stores) => createLocalAuthority({
          registry,
          humanPublicKeyPem: keys.humanPublicKeyPem,
          humanKeyFingerprint: keys.humanKeyFingerprint,
          grantsStore,
          approvalsStore: stores.approvalsStore,
          stateTransaction: stores.stateTransaction
        })
      }, humanKeyOptions()));
      const kernel = agent.horus.authority;
      const sendParams = { to: 'a@b.c', subject: 's', body: 'b' };
      const grantParams = { to: 'c@d.e', subject: 's2', body: 'b2' };
      await signGrantStanding(kernel, {
        id: 'g-send', capability: 'cap-tx', actions: ['email.send'],
        params: { 'email.send': { to: { allow: ['c@d.e'] }, subject: { any: true }, body: { any: true } } },
        budget: { maxUses: 5 }, expiresAt: new Date(Date.now() + 3600 * 1000).toISOString(),
        authority: { kind: 'human', userId: 'user-wael' }
      });
      const approval = await kernel.grantApproval({
        taskId: 'task-tx', action: 'email.send', riskLevel: 'R3', params: sendParams,
        statement: TEST_HUMAN.statement({ operation: 'approve', taskId: 'task-tx', action: 'email.send', riskLevel: 'R3', params: sendParams })
      });
      a.equal(approval.uses || 0, 0, 'the approval starts unspent');

      let refused = null;
      try {
        await signAuthorize(kernel, {
          taskId: 'task-tx', agentId: 'agent-1',
          capability: 'cap-tx',
          steps: [
            { action: 'email.send', params: sendParams },
            { action: 'email.send', params: grantParams }
          ],
          authority: { kind: 'human', userId: 'user-wael' },
          provenance: traceOf([{ action: 'email.send' }, { action: 'email.send' }])
        });
      } catch (err) { refused = err; }
      a.ok(refused && /APPROVAL_REQUIRED/.test(String(refused.message)), 'the plan is refused: ' + String(refused && refused.message));

      const onRecord = (await kernel.listApprovals()).find((row) => row.id === approval.id);
      a.equal(onRecord.uses || 0, 0, 'the approval is not left spent');
      a.equal(onRecord.usedAt || null, null, 'nor marked used');
      const onDisk = JSON.parse(fs.readFileSync(path.join(dir, 'state', 'approvals.json'), 'utf8')).approvals.find((row) => row.id === approval.id);
      a.equal(onDisk.uses || 0, 0, 'and the file says the same');
      a.ok((await agent.horus.ledger.list()).some((e) => e.type === 'kernel.spend_rolled_back'), 'the rollback is in the chain');

      // And the approval is still usable afterwards: the failed plan cost it nothing.
      grantsStore.spend = (mutator) => {
        const decision = mutator(rows.slice());
        if (!decision || decision.ok !== true) return decision || { ok: false, code: 'SPEND_FAILED' };
        rows.length = 0; decision.grants.forEach((row) => rows.push(row));
        return Object.assign({ ok: true }, decision);
      };
      const capsule = await signAuthorize(kernel, {
        taskId: 'task-tx', agentId: 'agent-1', capability: 'cap-tx',
        steps: [
          { action: 'email.send', params: sendParams },
          { action: 'email.send', params: grantParams }
        ],
        authority: { kind: 'human', userId: 'user-wael' },
        provenance: traceOf([{ action: 'email.send' }, { action: 'email.send' }])
      });
      a.ok(capsule && capsule.id, 'the same approval authorizes the plan once the grant can be spent');
    }
  }
];
