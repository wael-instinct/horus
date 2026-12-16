'use strict';
// What a page signature may cover, and the three things it may not.
//
// The run route signs one stage at a time because a stage's steps depend on the stage before it.
// These tests hold the guard that stands between the person's passphrase and the child: a signature
// for a task this server did not start, for a stage already spent, or for a step set that differs
// from the one shown has to be refused, and each refusal is proven by trying it.
const a = require('./assert');
const { createRunGuard, stepsDigest } = require('../agent/run-guard');

const GATHER = [{ action: 'search', params: { query: 'prices' } }];
const SEND = [{ action: 'email.send', params: { to: 'a@example.com', subject: 's', body: 'b' } }];

function guard() {
  return createRunGuard({});
}

// The whole happy path once, so the refusals below are refused for the reason claimed and not
// because the run was never set up correctly.
function approved(taskId, steps) {
  const g = guard();
  g.begin(taskId);
  g.show(taskId, 1, steps);
  g.approve(taskId, 1);
  g.attachStatement(taskId, 1, { signed: true, taskId, stage: 1 });
  return g;
}

module.exports = [
  {
    name: 'guard: an approved stage hands its statement to the child once',
    fn: async () => {
      const g = approved('task-1', GATHER);
      const claimed = g.claim('task-1', 1, GATHER);
      a.ok(claimed.statement && claimed.statement.signed === true, 'the statement travels with the claim');
      a.equal(claimed.digest, stepsDigest(GATHER), 'the claim carries the digest of the steps shown');
      a.equal(g.state('task-1').status, 'USED', 'a taken stage is spent');
    }
  },
  {
    name: 'guard: a task id this server did not start is refused, by trying',
    fn: async () => {
      const g = approved('task-1', GATHER);
      const err = a.throws(() => g.claim('task-elsewhere', 1, GATHER), 'RUN_UNKNOWN_TASK');
      a.ok(/did not start task task-elsewhere/.test(err.message), 'the refusal names the task it does not know');
      // And the known task is untouched by the attempt.
      a.equal(g.state('task-1').status, 'APPROVED', 'a refused claim does not spend the real stage');
    }
  },
  {
    name: 'guard: a stage that has been spent cannot be taken again, by trying',
    fn: async () => {
      const g = approved('task-1', GATHER);
      g.claim('task-1', 1, GATHER);
      a.throws(() => g.claim('task-1', 1, GATHER), 'RUN_ALREADY_USED');
      // A stage number the run has not reached is a wrong stage, not a new permission.
      a.throws(() => g.claim('task-1', 2, GATHER), 'RUN_WRONG_STAGE');
    }
  },
  {
    name: 'guard: a step set that differs from the one shown is refused, field by field',
    fn: async () => {
      const g = approved('task-1', SEND);
      const changedBody = [{ action: 'email.send', params: { to: 'a@example.com', subject: 's', body: 'different' } }];
      a.throws(() => g.claim('task-1', 1, changedBody), 'RUN_STEPS_NOT_SHOWN');
      const changedRecipient = [{ action: 'email.send', params: { to: 'b@example.com', subject: 's', body: 'b' } }];
      a.throws(() => g.claim('task-1', 1, changedRecipient), 'RUN_STEPS_NOT_SHOWN');
      const extraStep = SEND.concat([{ action: 'file.write', params: { path: 'x' } }]);
      a.throws(() => g.claim('task-1', 1, extraStep), 'RUN_STEPS_NOT_SHOWN');
      const renamedAction = [{ action: 'email.bcc', params: { to: 'a@example.com', subject: 's', body: 'b' } }];
      a.throws(() => g.claim('task-1', 1, renamedAction), 'RUN_STEPS_NOT_SHOWN');
      // The stage is still there for the honest child, which is the point of refusing rather than
      // spending the signature on a mismatch.
      const claimed = g.claim('task-1', 1, SEND);
      a.ok(claimed.statement, 'the exact steps still get the statement');
    }
  },
  {
    name: 'guard: nothing is handed over before the person approves',
    fn: async () => {
      const g = guard();
      g.begin('task-1');
      g.show('task-1', 1, GATHER);
      a.throws(() => g.claim('task-1', 1, GATHER), 'RUN_NOT_APPROVED');
      // approve() itself refuses when nothing has been shown, so a page that posts straight to
      // approve without a plan cannot mint a signature for a plan nobody saw.
      const fresh = guard();
      fresh.begin('task-2');
      a.throws(() => fresh.approve('task-2', 1), 'RUN_NOT_SHOWN');
      a.throws(() => fresh.claim('task-2', 1, GATHER), 'RUN_NOT_APPROVED');
    }
  },
  {
    name: 'guard: the second stage starts with no plan and no signature',
    fn: async () => {
      const g = approved('task-1', GATHER);
      g.claim('task-1', 1, GATHER);
      const next = g.nextStage('task-1');
      a.equal(next.stage, 2, 'the run moves to stage two');
      const state = g.state('task-1');
      a.equal(state.shown, null, 'stage two has no plan until one is made');
      a.equal(state.status, 'NEW', 'stage two is not approved');
      a.throws(() => g.claim('task-1', 2, SEND), 'RUN_NOT_APPROVED');
      // Stage two's plan is a new plan, and stage one's statement cannot be reused for it.
      g.show('task-1', 2, SEND);
      g.approve('task-1', 2);
      a.throws(() => g.claim('task-1', 2, GATHER), 'RUN_STEPS_NOT_SHOWN');
      a.throws(() => g.claim('task-1', 1, GATHER), 'RUN_WRONG_STAGE');
    }
  },
  {
    name: 'guard: a re-shown stage drops the old statement',
    fn: async () => {
      const g = approved('task-1', SEND);
      // The person goes back and looks at a different plan for the same stage before any child takes
      // the signature: the old statement must not survive into the new plan.
      const replanned = [{ action: 'email.send', params: { to: 'c@example.com', subject: 's', body: 'b' } }];
      g.show('task-1', 1, replanned);
      a.equal(g.state('task-1').status, 'AWAITING_PERSON', 'the stage waits for the person again');
      a.throws(() => g.claim('task-1', 1, SEND), 'RUN_NOT_APPROVED');
      g.approve('task-1', 1);
      a.throws(() => g.claim('task-1', 1, SEND), 'RUN_STEPS_NOT_SHOWN');
      const claimed = g.claim('task-1', 1, replanned);
      a.ok(claimed.statement === null, 'the old statement did not survive the re-plan');
    }
  },
  {
    name: 'guard: a duplicate task id is refused, and a run can be forgotten',
    fn: async () => {
      const g = guard();
      g.begin('task-1');
      a.throws(() => g.begin('task-1'), 'RUN_DUPLICATE_TASK');
      a.throws(() => g.begin(''), 'RUN_NO_TASK_ID');
      a.equal(g.count(), 1, 'one run is tracked');
      a.ok(g.forget('task-1'), 'the run is dropped');
      a.throws(() => g.state('task-1'), 'RUN_UNKNOWN_TASK');
    }
  }
];
