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
const { createHarness, issueCapsule, approve } = require('./harness');
const { createJournal, createGrantStore } = require('../agent/persistence');
const { createToolRegistry } = require('../src/registry');

const HUMAN = { kind: 'human', userId: 'user-wael' };

function tempWorkspace(tag) {
  const dir = path.join(os.tmpdir(), 'horus-review-' + (tag || 'x') + '-' + crypto.randomBytes(4).toString('hex'));
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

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
      h.horus.kernel.grantStandingGrant(grantSpec());
      store.saveAll = () => ({ ok: false, code: 'LOCK_TIMEOUT' });

      let threw = null;
      try {
        h.horus.kernel.revokeStandingGrant({ id: 'g1', authority: HUMAN });
      } catch (err) {
        threw = err;
      }
      a.ok(threw, 'the revocation did not report success');
      a.ok(/GRANTS_UNWRITABLE/.test(String(threw.message)), 'and said why: ' + String(threw.message));
      const live = h.horus.kernel.listStandingGrants().find((g) => g.id === 'g1');
      a.equal(live.revokedAt, null, 'the grant is still live in memory, because the file says it is: ' + JSON.stringify(live));
      const revokedEvents = h.horus.ledger.list().filter((e) => e.type === 'approval.standing_revoked');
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
        h2.horus.kernel.grantStandingGrant(grantSpec({ id: 'g-broken' }));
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
      first.horus.kernel.revoke(capsule.id, { authority: HUMAN, reason: 'stolen' });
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
      first.horus.kernel.grantStandingGrant(grantSpec({ budget: { maxUses: 3 } }));
      // One real spend, so the chain records a use and a refunded file is a refund of something.
      first.horus.kernel.authorize({
        taskId: 'task-1', agentId: 'agent-1',
        steps: [{ action: 'email.send', params: { to: 'demo@example.com', subject: 's', body: 'b' } }],
        authority: HUMAN, capability: 'cap-y'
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
      approve(h, 't1', 'email.send', 'R3');
      const capsule = h.horus.kernel.authorize({
        taskId: 't1', agentId: 'agent-1',
        steps: [{ action: 'email.send', params: { to: 'a@b.c', subject: 's', body } }],
        authority: h.authority
      });
      const res = await h.horus.gateway.execute({ capsule, action: 'email.send', params: { to: 'a@b.c', subject: 's', body }, idempotencyKey: 'k1' });
      a.equal(res.ok, false);
      a.equal(res.code, 'SECRET_IN_PARAMS');
      a.ok(/api_key/.test(res.reason), 'the refusal names what it found: ' + res.reason);
      a.equal(h.calls.send, 0, 'nothing was sent');
      a.equal(h.horus.ledger.list().filter((e) => e.type === 'tool.started').length, 0, 'and it stopped before the write-ahead intent');
      a.equal(h.horus.ledger.list().filter((e) => e.type === 'tool.executed').length, 0, 'so nothing executed');

      // A clean body through a capsule of its own still sends, so the scan is about the content.
      const clean = 'hello';
      const capsule2 = h.horus.kernel.authorize({
        taskId: 't1', agentId: 'agent-1',
        steps: [{ action: 'email.send', params: { to: 'a@b.c', subject: 's', body: clean } }],
        authority: h.authority
      });
      const sent = await h.horus.gateway.execute({ capsule: capsule2, action: 'email.send', params: { to: 'a@b.c', subject: 's', body: clean }, idempotencyKey: 'k2' });
      a.equal(sent.ok, true, 'a clean message still goes: ' + JSON.stringify(sent).slice(0, 200));
      a.equal(h.calls.send, 1, 'and it went once');
    }
  }
];
