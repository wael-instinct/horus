'use strict';
// What a signature from the page is allowed to cover.
//
// The run route signs one stage at a time, because a stage's steps are not known until the stage
// before it has returned: the compose plan depends on what the gather step found. So the guard is a
// small state machine with one rule per stage, and the three refusals the person's safety rests on:
//
//   * a task id this server did not start is refused, because a signature for a task nobody started
//     is a signature for something that arrived from elsewhere;
//   * a stage the run has already moved past is refused, because a stage's signature is spent when
//     the child takes it, and a second take is a second execution of steps the person approved once;
//   * a step set that differs in any field from the one that was shown is refused, compared on the
//     canonical hash of the steps, so the comparison is over every field and not a chosen few.
//
// The guard never signs anything. It decides whether a signature may be handed over; the caller
// holds the passphrase and does the signing, and the authority still verifies the signature. A guard
// that signed would be a second source of authority, which is the thing the whole seam removes.
const { canonical, sha256 } = require('../src/canonical');

function refusal(code, message) {
  const err = new Error(code + ': ' + message);
  err.code = code;
  return err;
}

// stepsDigest is the one number the page and the child are both held to. It is computed from the
// canonical form, which is the same form the kernel signs over, so a field added on one side and
// not the other changes this and the comparison fails closed.
function stepsDigest(steps) {
  return sha256(canonical(Array.isArray(steps) ? steps : []));
}

function createRunGuard(opts) {
  const options = opts || {};
  // Runs are in memory on purpose. A signature is for a stage that is about to execute in this
  // process's own child; after a restart nothing is waiting to execute, and a run record that
  // survived would be a signature looking for something to cover.
  const runs = new Map();
  const maxStages = Number(options.maxStages) > 0 ? Number(options.maxStages) : 8;

  function get(taskId) {
    const run = runs.get(String(taskId));
    if (!run) throw refusal('RUN_UNKNOWN_TASK', 'this server did not start task ' + String(taskId));
    return run;
  }

  function begin(taskId) {
    const id = String(taskId);
    if (!id) throw refusal('RUN_NO_TASK_ID', 'a run needs a task id');
    if (runs.has(id)) throw refusal('RUN_DUPLICATE_TASK', 'task ' + id + ' is already running here');
    const run = { taskId: id, stage: 1, status: 'NEW', shown: null, statement: null, stages: [], gates: new Map() };
    runs.set(id, run);
    return { taskId: id, stage: run.stage };
  }

  // The plan the person is about to be shown. Recorded before it is rendered, so the thing that is
  // shown and the thing a signature is checked against are the same object, not two renderings of
  // one idea.
  function show(taskId, stage, steps) {
    const run = get(taskId);
    if (Number(stage) !== run.stage) {
      throw refusal('RUN_WRONG_STAGE', 'task ' + run.taskId + ' is on stage ' + run.stage + ', not ' + Number(stage));
    }
    if (run.status === 'USED') {
      throw refusal('RUN_ALREADY_APPROVED', 'stage ' + run.stage + ' of task ' + run.taskId + ' has already been handed to a child');
    }
    const list = Array.isArray(steps) ? steps : [];
    if (list.length === 0) throw refusal('RUN_EMPTY_PLAN', 'there is no step to show, so there is nothing to approve');
    run.shown = { stage: run.stage, steps: list, digest: stepsDigest(list) };
    // A stage the person is looking at again starts a new plan: the statement for the plan they saw
    // before is dropped, because that plan is no longer the one that would run.
    run.statement = null;
    run.status = 'AWAITING_PERSON';
    return { taskId: run.taskId, stage: run.stage, steps: list, digest: run.shown.digest };
  }

  // The person said yes to the plan that was shown. This is the only place a signature may be made
  // for a stage, and it may be made once.
  function approve(taskId, stage) {
    const run = get(taskId);
    if (Number(stage) !== run.stage) {
      throw refusal('RUN_WRONG_STAGE', 'task ' + run.taskId + ' is on stage ' + run.stage + ', not ' + Number(stage));
    }
    if (run.status !== 'AWAITING_PERSON' || !run.shown) {
      throw refusal('RUN_NOT_SHOWN', 'nothing has been shown for stage ' + run.stage + ' of task ' + run.taskId);
    }
    run.status = 'APPROVED';
    return { taskId: run.taskId, stage: run.stage, steps: run.shown.steps, digest: run.shown.digest };
  }

  // The child asks for the statement it will present to the authority. It gets it only for the
  // approved stage, only with the exact steps that were shown, and only once.
  function claim(taskId, stage, steps) {
    const run = get(taskId);
    if (Number(stage) !== run.stage) {
      throw refusal('RUN_WRONG_STAGE', 'task ' + run.taskId + ' is on stage ' + run.stage + ', not ' + Number(stage));
    }
    if (run.status === 'USED') {
      throw refusal('RUN_ALREADY_USED', 'the signature for stage ' + run.stage + ' of task ' + run.taskId + ' has already been taken');
    }
    if (run.status !== 'APPROVED' || !run.shown) {
      throw refusal('RUN_NOT_APPROVED', 'stage ' + run.stage + ' of task ' + run.taskId + ' has not been approved');
    }
    const digest = stepsDigest(steps);
    if (digest !== run.shown.digest) {
      throw refusal('RUN_STEPS_NOT_SHOWN', 'the steps asked for are not the steps that were shown for stage ' + run.stage);
    }
    run.status = 'USED';
    return { taskId: run.taskId, stage: run.stage, statement: run.statement, digest };
  }

  // The caller signs after approve() and before claim(); the statement is held here for exactly that
  // window. A stage that is re-shown starts a new plan and drops the old statement, because the plan
  // the person saw is no longer the plan that would run.
  function attachStatement(taskId, stage, statement) {
    const run = get(taskId);
    if (Number(stage) !== run.stage) {
      throw refusal('RUN_WRONG_STAGE', 'task ' + run.taskId + ' is on stage ' + run.stage + ', not ' + Number(stage));
    }
    if (run.status !== 'APPROVED') {
      throw refusal('RUN_NOT_APPROVED', 'a statement can only be attached to an approved stage');
    }
    run.statement = statement;
    return { taskId: run.taskId, stage: run.stage };
  }

  // A stage finished. The next stage has no plan and no signature until the person is shown one.
  function nextStage(taskId) {
    const run = get(taskId);
    if (run.status !== 'USED') {
      throw refusal('RUN_STAGE_NOT_RUN', 'stage ' + run.stage + ' of task ' + run.taskId + ' has not been handed to a child yet');
    }
    if (run.stage >= maxStages) {
      throw refusal('RUN_TOO_MANY_STAGES', 'task ' + run.taskId + ' has reached the stage limit (' + maxStages + ')');
    }
    run.stages.push({ stage: run.stage, digest: run.shown.digest });
    run.stage += 1;
    run.status = 'NEW';
    run.shown = null;
    run.statement = null;
    // The gates are not cleared: a step approved before the stage was planned for signing is still
    // the step the person approved, and it is spent when the child takes it, not when the stage
    // number changes.
    return { taskId: run.taskId, stage: run.stage };
  }

  // A gated step is identified by its action and its parameters, because the plan a person approves
  // carries the steps and the gate carries the same step with the risk the runtime gave it. What is
  // signed is the step exactly as it was shown, and a claim that differs from it in any field is
  // refused.
  function gateKey(step) {
    const s = step || {};
    return sha256(canonical({ action: s.action, params: s.params === undefined ? {} : s.params }));
  }

  // A gated step inside an approved stage. The person sees the step with its own parameters and
  // types the passphrase for it, the same way the terminal prompts at the gate. The signature for a
  // step is kept apart from the stage's, and it is spent the first time a child takes it.
  // A gate arrives before the stage that contains it has been planned for signing: the runtime
  // assesses the step and asks the person about it first, and only then asks for the stage's
  // authorize statement. So a gate is its own approval window, bounded by the step itself: the person
  // sees this action with these parameters, and what gets signed is that step and nothing else.
  function showStep(taskId, step) {
    const run = get(taskId);
    const digest = gateKey(step);
    const existing = run.gates.get(digest);
    if (existing && existing.status === 'USED') {
      throw refusal('RUN_ALREADY_USED', 'the signature for this step has already been taken');
    }
    if (existing && existing.status === 'APPROVED') {
      return { taskId: run.taskId, stage: run.stage, step: existing.step, digest, status: 'APPROVED' };
    }
    run.gates.set(digest, { step, digest, status: 'AWAITING_PERSON', statement: null });
    return { taskId: run.taskId, stage: run.stage, step, digest, status: 'AWAITING_PERSON' };
  }

  function approveStep(taskId, step) {
    const run = get(taskId);
    const digest = gateKey(step);
    const gate = run.gates.get(digest);
    if (!gate) throw refusal('RUN_NOT_SHOWN', 'this step has not been shown for stage ' + run.stage);
    if (gate.status === 'USED') throw refusal('RUN_ALREADY_USED', 'the signature for this step has already been taken');
    gate.status = 'APPROVED';
    return { taskId: run.taskId, stage: run.stage, step: gate.step, digest };
  }

  function attachStepStatement(taskId, step, statement) {
    const run = get(taskId);
    const digest = gateKey(step);
    const gate = run.gates.get(digest);
    if (!gate) throw refusal('RUN_NOT_SHOWN', 'this step has not been shown for stage ' + run.stage);
    if (gate.status !== 'APPROVED') throw refusal('RUN_NOT_APPROVED', 'a statement can only be attached to an approved step');
    gate.statement = statement;
    return { taskId: run.taskId, stage: run.stage, digest };
  }

  function claimStep(taskId, step) {
    const run = get(taskId);
    const digest = gateKey(step);
    const gate = run.gates.get(digest);
    if (!gate) throw refusal('RUN_STEPS_NOT_SHOWN', 'the step asked for is not one this stage has shown');
    if (gate.status === 'USED') throw refusal('RUN_ALREADY_USED', 'the signature for this step has already been taken');
    if (gate.status !== 'APPROVED') throw refusal('RUN_NOT_APPROVED', 'this step has not been approved');
    if (stepsDigest([step]) !== stepsDigest([gate.step])) {
      throw refusal('RUN_STEPS_NOT_SHOWN', 'the step asked for differs from the step that was shown and approved');
    }
    gate.status = 'USED';
    return { taskId: run.taskId, stage: run.stage, statement: gate.statement, digest };
  }

  function state(taskId) {
    const run = get(taskId);
    return {
      taskId: run.taskId,
      stage: run.stage,
      status: run.status,
      // The plan is reported as the person saw it, so the page can re-render the same thing after a
      // reload without a second plan being made.
      shown: run.shown ? { stage: run.shown.stage, steps: run.shown.steps, digest: run.shown.digest } : null,
      stages: run.stages.slice(),
      gates: Array.from(run.gates.values()).map((g) => ({ digest: g.digest, status: g.status, step: g.step }))
    };
  }

  function forget(taskId) {
    return runs.delete(String(taskId));
  }

  return {
    begin, show, approve, attachStatement, claim, nextStage, state, forget, stepsDigest,
    showStep, approveStep, attachStepStatement, claimStep,
    count: () => runs.size
  };
}

module.exports = { createRunGuard, stepsDigest };
