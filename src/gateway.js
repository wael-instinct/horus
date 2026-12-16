'use strict';
// Execution Gateway - the single point where a tool is called (section 3, section 4).
// On EVERY call it checks, in this order:
//   1. the signature is valid and was made by the Authority Kernel's key
//   2. the capsule has not expired and maxUses is not exhausted
//   3. the capsule is not revoked (live lookup, not a cached copy)
//   4. the action and its parameters are inside allowedActions and scope
//   5. an idempotency key prevents double execution
//   6. any failure refuses the call and records a security incident
//
// Not every ok: false is a refusal, and only a refusal writes a security incident. TOOL_ERROR (the
// tool threw) is recorded as tool.failed, and VERIFICATION_FAILED (the result did not verify) as
// verification.result; both happened after the gate opened, so neither is a security event.
//
// v0.5 - the ledger is part of the call, not a side effect after it. The intent to run is recorded
// before the tool runs: if that line cannot be written, nothing runs (LEDGER_UNAVAILABLE). If the
// tool runs and the result cannot be recorded, the effect is real and unrecorded, and the gateway
// says so (EFFECT_UNRECORDED) instead of returning a clean success, spilling the event beside the
// ledger for the next open to append.
//
// v0.6 - the counters survive a restart. Uses, consumed nonces and idempotency keys used to be
// three Maps that a fresh gateway emptied, so a capsule could be used maxUses times again and a
// replayed key could execute twice. They are rebuilt from the ledger at construction: capsule.issued carries
// the nonce, tool.executed carries the capsule id, the use count and the idempotency key.
const port = require('./crypto-port');
// No ticket module to require: the registry hands the gateway a minter at construction.
const { validateCapsuleShape, RISK_TABLE } = require('./contracts');
const { canonical, sha256 } = require('./canonical');
const { checkParamScope } = require('./scope');
const { scanForSecrets } = require('./verification');

function createExecutionGateway(opts) {
  const options = opts || {};
  const registry = options.registry;
  // Fail closed: no minter means the gateway cannot present a valid ticket, and every execute is
  // refused at the registry rather than running without one.
  // The registry hands the minter over with bindGateway, once, at construction. Until that happens
  // this gateway cannot present a ticket, so every execute is refused rather than running unguarded.
  let mintTicket = null;
  const kernel = options.kernel;                 // kept for callers that still pass it; see authority below
  // The authority, not the kernel: over the seam this is the client, and the four live checks below
  // are questions to the other side of it. `publicKey` stays a property, because a verifier only
  // needs the public half and the signature check stays here.
  const authority = options.authority || kernel;
  const kernelPublicKey = options.kernelPublicKey || (authority && authority.publicKey);
  const ledger = options.ledger;
  const verification = options.verification;
  const now = options.now || (() => new Date());

  const store = options.store || null;  // the counters on disk, shared by every live process
  const idempotency = new Map();   // key -> { outcome, at }
  const uses = new Map();          // capsuleId -> count
  const nonces = new Map();        // nonce -> capsuleId

  // Read the three counters back out of the chain. Only the fields the gateway itself wrote are
  // trusted, and a missing field is skipped rather than guessed.
  async function rebuildFromLedger() {
    let rows = [];
    try {
      rows = typeof ledger.allEvents === 'function' ? await ledger.allEvents() : await ledger.list();
    } catch (err) {
      return { capsules: 0, executed: 0, error: String(err && err.message ? err.message : err) };
    }
    let capsules = 0;
    let executed = 0;
    for (const event of rows) {
      const data = event && event.data ? event.data : null;
      if (!data) continue;
      if (event.type === 'capsule.issued' && data.capsule && data.capsule.id && data.capsule.nonce) {
        nonces.set(data.capsule.nonce, data.capsule.id);
        capsules += 1;
      }
      // tool.started counts: the use was consumed and the key was taken before the tool ran, so a
      // process that died mid-call must not come back with both of them free.
      if (event.type === 'tool.started' || event.type === 'tool.executed' || event.type === 'tool.failed') {
        if (data.capsuleId && Number.isInteger(data.uses)) {
          const seen = uses.get(data.capsuleId) || 0;
          if (data.uses > seen) uses.set(data.capsuleId, data.uses);
        }
        if (data.idempotencyKey && !idempotency.has(data.idempotencyKey)) {
          idempotency.set(data.idempotencyKey, {
            outcome: null, at: event.ts, action: data.action || null,
            paramsHash: data.paramsHash || null, capsuleId: data.capsuleId || null, recovered: true
          });
          executed += 1;
        }
      }
    }
    return { capsules, executed, error: null };
  }

  // The chain may be a request to the authority, so the recovery is a promise every execute awaits
  // before it decides anything. A gateway that answered before its counters were rebuilt would
  // spend a use the chain already spent.
  let recovered = { capsules: 0, executed: 0, error: 'not read yet' };
  const ready = rebuildFromLedger().then((result) => { recovered = result; return result; });

  // A ledger write that can fail is not allowed to throw out of the gateway: a caller has to get a
  // decision it can act on, and a refusal has to stay a refusal even when it cannot be recorded.
  // The chain may be on the authority, where a write is a request. So this is async, and every
  // caller awaits it: a refusal is only a refusal once it has been recorded, and a caller that does
  // not wait cannot tell the two apart.
  async function safeAppend(input) {
    try {
      return { ok: true, event: await ledger.append(input) };
    } catch (err) {
      return {
        ok: false,
        code: err && err.code ? err.code : 'LEDGER_UNAVAILABLE',
        error: String(err && err.message ? err.message : err)
      };
    }
  }

  // Give back a reservation that was taken for a call that then did not run. With a store the
  // counters file is the truth; without one the in-memory maps are.
  function releaseReservation(input) {
    if (store && typeof store.release === 'function') {
      const released = store.release({ capsuleId: input.capsuleId, key: input.key });
      if (released && released.ok === true) {
        uses.set(input.capsuleId, released.uses);
        idempotency.delete(input.key);
      }
      return released || { ok: false, code: 'RELEASE_FAILED' };
    }
    idempotency.delete(input.key);
    uses.set(input.capsuleId, Math.max(0, input.used));
    return { ok: true, uses: Math.max(0, input.used) };
  }

  async function spillEvent(input) {
    if (typeof ledger.spill !== 'function') return { ok: false, reason: 'this ledger has no spill path' };
    return ledger.spill(input);
  }

  async function refuse(code, detail, ctx) {
    const incident = await safeAppend({
      type: 'security.incident',
      taskId: ctx && ctx.taskId ? ctx.taskId : null,
      actor: 'execution-gateway',
      data: {
        incidentType: code,
        action: ctx && ctx.action ? ctx.action : null,
        capsuleId: ctx && ctx.capsuleId ? ctx.capsuleId : null,
        agentId: ctx && ctx.agentId ? ctx.agentId : null,
        detail: detail || null
      }
    });
    if (!incident.ok) {
      // The refusal is still a refusal; what failed is the record of it. Say both, and never throw.
      return {
        ok: false,
        code: 'LEDGER_UNAVAILABLE',
        refusedCode: code,
        reason: 'refused (' + code + ': ' + (detail || '') + ') and the incident could not be recorded: ' + incident.error,
        incidentSeq: null,
        recorded: false,
        replayed: false
      };
    }
    const refused = await safeAppend({
      type: 'gateway.refused',
      taskId: ctx && ctx.taskId ? ctx.taskId : null,
      actor: 'execution-gateway',
      data: {
        code,
        action: ctx && ctx.action ? ctx.action : null,
        capsuleId: ctx && ctx.capsuleId ? ctx.capsuleId : null,
        detail: detail || null,
        incidentSeq: incident.event.seq
      }
    });
    // The incident is the record that matters; if the second line fails, the refusal still stands.
    return {
      ok: false, code, reason: detail, incidentSeq: incident.event.seq, recorded: refused.ok, replayed: false
    };
  }

  function checkSignature(capsule) {
    if (!kernelPublicKey) return { ok: false, reason: 'gateway has no kernel public key' };
    const shapeErrors = validateCapsuleShape(capsule);
    if (shapeErrors.length > 0) return { ok: false, reason: 'capsule shape invalid: ' + shapeErrors.join('; ') };
    try {
      const { signature, ...body } = capsule;
      const valid = port.verify(canonical(body), kernelPublicKey, signature);
      return valid ? { ok: true } : { ok: false, reason: 'signature does not verify against the Authority Kernel public key' };
    } catch (err) {
      return { ok: false, reason: 'signature verification threw: ' + String(err && err.message) };
    }
  }

  function checkScope(capsule, action, params) {
    const scope = capsule.scope || {};
    const rules = scope.params && scope.params[action];
    if (scope.params && !rules) {
      return { ok: false, reason: 'action ' + action + ' has no scope rules in the capsule' };
    }
    // No per-parameter rules at all is not "everything is allowed": a capsule that names no scope
    // for an action has not said where that action may reach.
    if (!rules) return { ok: false, reason: 'the capsule has no scope rules for ' + action };
    // The per-parameter rules live in src/scope.js, shared with the kernel's standing-grant check.
    return checkParamScope(rules, params);
  }

  async function execute(input) {
    await ready;
    const req = input || {};
    const capsule = req.capsule;
    const action = req.action;
    const params = req.params === undefined ? {} : req.params;
    const ctx = {
      taskId: (capsule && capsule.taskId) || req.taskId,
      action,
      capsuleId: capsule && capsule.id,
      agentId: (capsule && capsule.agentId) || req.agentId
    };

    // 1. signature
    const sig = checkSignature(capsule);
    if (!sig.ok) return await refuse('SIGNATURE_INVALID', sig.reason, ctx);

    // binding: one capsule, one task, one agent
    if (req.taskId && capsule.taskId !== req.taskId) return await refuse('BINDING_MISMATCH', 'taskId does not match the capsule', ctx);
    if (req.agentId && capsule.agentId !== req.agentId) return await refuse('BINDING_MISMATCH', 'agentId does not match the capsule', ctx);

    // 2. expiry and uses
    const nowMs = new Date(now()).getTime();
    const expMs = new Date(capsule.expiresAt).getTime();
    if (!Number.isFinite(expMs) || nowMs >= expMs) {
      return await refuse('CAPSULE_EXPIRED', 'capsule expired at ' + capsule.expiresAt, ctx);
    }
    const used = uses.get(capsule.id) || 0;
    if (used >= capsule.maxUses) {
      return await refuse('MAX_USES_EXHAUSTED', 'maxUses ' + capsule.maxUses + ' already used', ctx);
    }

    // 3. revocation - live, from the kernel, at this moment
    const revoked = typeof authority.isRevoked === 'function' ? await authority.isRevoked(capsule.id) : true;
    if (revoked) return await refuse('CAPSULE_REVOKED', 'capsule is revoked; revocation wins over any earlier authorization', ctx);
    const quarantined = typeof authority.isAgentQuarantined === 'function' ? await authority.isAgentQuarantined(capsule.agentId) : true;
    if (quarantined) return await refuse('AGENT_QUARANTINED', 'agent state is ' + await authority.agentState(capsule.agentId), ctx);

    // 3b. the approvals behind the capsule, checked again now. A policy grant revoked, expired or
    // exhausted after the capsule was signed used to leave the capsule fully runnable: the grant was
    // only ever looked at when the approval was issued.
    if (typeof authority.recheckApproval === 'function') {
      for (const ref of capsule.approvals || []) {
        if (ref.action !== action) continue;
        const grantCheck = await authority.recheckApproval(ref, action, params);
        if (grantCheck.ok !== true) {
          return await refuse(grantCheck.code || 'POLICY_GRANT_REFUSED', grantCheck.reason || 'the policy grant behind the approval no longer covers this step', ctx);
        }
      }
    }

    // the same nonce must never appear on a second capsule id
    const seenNonce = nonces.get(capsule.nonce);
    if (seenNonce && seenNonce !== capsule.id) return await refuse('NONCE_REUSED', 'nonce was already used by capsule ' + seenNonce, ctx);
    nonces.set(capsule.nonce, capsule.id);

    // 4. action and parameters inside the capsule
    if (!Array.isArray(capsule.allowedActions) || !capsule.allowedActions.includes(action)) {
      return await refuse('ACTION_NOT_ALLOWED', 'action ' + action + ' is not in allowedActions [' + (capsule.allowedActions || []).join(', ') + ']', ctx);
    }
    const scopeCheck = checkScope(capsule, action, params);
    if (!scopeCheck.ok) return await refuse('SCOPE_VIOLATION', scopeCheck.reason, ctx);

    // 5. idempotency
    const key = req.idempotencyKey || (capsule.id + ':' + action);
    const paramsHash = sha256(canonical(params));
    if (idempotency.has(key)) {
      const prior = idempotency.get(key);
      // A key names one call: this action, these params, this capsule. The same key for another
      // call is a mistake, and answering it with the earlier result would report an effect that
      // never happened for these params.
      const mismatch = (prior.action && prior.action !== action) ? 'action'
        : (prior.paramsHash && prior.paramsHash !== paramsHash) ? 'params'
          : (prior.capsuleId && prior.capsuleId !== capsule.id) ? 'capsule' : null;
      if (mismatch) {
        return await refuse('IDEMPOTENCY_KEY_REUSED', 'idempotency key ' + key + ' was already used for a different ' + mismatch, ctx);
      }
      const recorded = await safeAppend({
        type: 'gateway.idempotent_replay', taskId: ctx.taskId, actor: 'execution-gateway',
        data: { key, action, capsuleId: capsule.id, firstExecutedAt: prior.at }
      });
      if (!prior.outcome) {
        // Recovered from the ledger: this key started, in this process or an earlier one, and the
        // result it produced is in the chain rather than in this process's memory. That is not a
        // success to report: whether the effect landed is exactly what this process cannot say.
        return {
          ok: false, code: 'ALREADY_EXECUTED', replayed: true, recovered: true, recorded: recorded.ok,
          status: 'unknown',
          idempotencyKey: key, firstExecutedAt: prior.at,
          reason: 'this key already started; the effect, if any, is in the ledger and its result is not kept in memory'
        };
      }
      return Object.assign({}, prior.outcome, { replayed: true, idempotencyKey: key });
    }

    // known tool and known parameters (Unknown = DENY)
    const paramCheck = registry.validateParams(action, params);
    if (!paramCheck.ok) return await refuse(paramCheck.code, paramCheck.reason, ctx);

    // The authoritative reservation, immediately before the effect and after every check that
    // could refuse the call without spending anything. With a store it is one critical section on
    // the counters file, so two live processes cannot both spend the same use or run the same key;
    // without one (a page, or a ledger with no file) the in-memory maps above are all there is, and
    // the port says so.
    if (store) {
      const reserved = store.reserve({ capsuleId: capsule.id, maxUses: capsule.maxUses, nonce: capsule.nonce, key, action, paramsHash });
      if (!reserved.ok) {
        if (reserved.code === 'ALREADY_EXECUTED') {
          const prior = reserved.prior || {};
          const recorded = await safeAppend({
            type: 'gateway.idempotent_replay', taskId: ctx.taskId, actor: 'execution-gateway',
            data: { key, action, capsuleId: capsule.id, firstExecutedAt: prior.at || null }
          });
          return {
            ok: true, code: 'ALREADY_EXECUTED', replayed: true, recovered: true, recorded: recorded.ok,
            idempotencyKey: key, firstExecutedAt: prior.at || null,
            reason: 'this key already executed; the effect is in the ledger, its result is not kept in memory'
          };
        }
        return await refuse(reserved.code, reserved.reason, ctx);
      }
      uses.set(capsule.id, reserved.uses);
      nonces.set(capsule.nonce, capsule.id);
      idempotency.set(key, { outcome: null, at: reserved.at, action, paramsHash, capsuleId: capsule.id });
    } else {
      // No store: the in-memory map is all there is, and the check above happened before the await
      // below. Marking the key in flight here, before the tool is awaited, is what stops two
      // concurrent calls in one process from both running it.
      uses.set(capsule.id, used + 1);
      idempotency.set(key, { outcome: null, at: new Date(now()).toISOString(), action, paramsHash, capsuleId: capsule.id, pending: true });
    }

    // A secret in the call's own parameters is refused here, before anything runs. The same scan
    // also runs after the effect, on the result, where it can only report; this is the one that can
    // stop an R3 message carrying a password from being sent.
    const secretsInParams = scanForSecrets(params);
    if (secretsInParams.length > 0) {
      return await refuse('SECRET_IN_PARAMS', 'the call parameters contain something that looks like a secret (' +
        secretsInParams.join(', ') + '), so nothing ran', ctx);
    }

    // Write-ahead: the intent to run is in the ledger before the tool runs. If that line cannot be
    // written, nothing runs, because an effect that cannot be recorded is not allowed to happen.
    const intent = await safeAppend({
      type: 'tool.started', taskId: ctx.taskId, actor: 'execution-gateway',
      data: { action, capsuleId: capsule.id, idempotencyKey: key, paramsHash, uses: used + 1 }
    });
    if (!intent.ok) {
      // Nothing ran, so the use and the key go back: a retry has to be able to run this call
      // instead of being told it already did.
      const released = releaseReservation({ capsuleId: capsule.id, key, used });
      return {
        ok: false,
        code: 'LEDGER_UNAVAILABLE',
        reason: 'the ledger could not record the intent to run ' + action + ', so nothing ran: ' + intent.error,
        ledgerError: intent.error,
        reservationReleased: released.ok === true,
        recorded: false,
        replayed: false
      };
    }

    // execute - the registry will only run with the ticket minted here
    const tool = registry.get(action);
    let result;
    try {
      if (!mintTicket) throw new Error('SINGLE_ENFORCEMENT_POINT: this gateway has no ticket minter');
      result = await registry.execute(action, params, mintTicket());
    } catch (err) {
      const failure = { ok: false, code: 'TOOL_ERROR', reason: String(err && err.message ? err.message : err), replayed: false };
      idempotency.set(key, { outcome: failure, at: new Date(now()).toISOString(), action, paramsHash, capsuleId: capsule.id });
      const failed = await safeAppend({
        type: 'tool.failed', taskId: ctx.taskId, actor: 'execution-gateway',
        data: {
          action, error: failure.reason, startedSeq: intent.event.seq,
          capsuleId: capsule.id, idempotencyKey: key, uses: used + 1
        }
      });
      if (!failed.ok) {
        return Object.assign({}, failure, { recorded: false, ledgerError: failed.error });
      }
      return failure;
    }

    // Everything below this line happens after the effect. Each write is allowed to fail, and any
    // failure turns the outcome into EFFECT_UNRECORDED rather than a clean success.
    const executedData = {
      action, capsuleId: capsule.id, idempotencyKey: key,
      uses: used + 1, maxUses: capsule.maxUses,
      // The exact parameters that ran, hashed. The approval prompt shows the same hash, so
      // "what I approved" and "what executed" can be compared without trusting either display.
      paramsHash,
      resultHash: sha256(JSON.stringify(result === undefined ? null : result)),
      startedSeq: intent.event.seq
    };
    const done = await safeAppend({ type: 'tool.executed', taskId: ctx.taskId, actor: 'execution-gateway', data: executedData });
    const unrecorded = [];
    if (!done.ok) unrecorded.push({ what: 'tool.executed', error: done.error, event: { type: 'tool.executed', taskId: ctx.taskId, actor: 'execution-gateway', data: executedData } });

    // verification at the level the risk table assigns. Fail Closed: a verifier that
    // throws is a failed verification, never a pass.
    // A result that says it is simulated cannot carry the verification level of a real effect. The
    // message on disk is not a delivery, so the ceiling is V2: a claimed V4 next to a file in an
    // outbox is a lie a reader cannot check.
    const simulated = Boolean(result && result.data && result.data.simulated === true);
    // The step's own level, not the plan's highest: the capsule carries one level per action, and
    // falling back to the capsule level is for a capsule minted before this map existed.
    const stepLevel = capsule.actionLevels && capsule.actionLevels[action] ? capsule.actionLevels[action] : capsule.riskLevel;
    const tableLevel = RISK_TABLE[stepLevel] ? RISK_TABLE[stepLevel].verification : null;
    const verificationLevel = simulated ? (tableLevel === 'V1' ? 'V1' : 'V2') : tableLevel;
    let verdict;
    try {
      verdict = verification.verify({
        verificationLevel,
        riskLevel: capsule.riskLevel, action, params, result, tool
      });
    } catch (err) {
      verdict = {
        level: null, passed: false,
        checks: [{ name: 'verification_threw', passed: false, detail: String(err && err.message ? err.message : err) }]
      };
    }
    const verified = await safeAppend({
      type: 'verification.result', taskId: ctx.taskId, actor: 'verification-engine',
      data: { action, level: verdict.level, passed: verdict.passed, checks: verdict.checks }
    });
    if (!verified.ok) {
      unrecorded.push({
        what: 'verification.result', error: verified.error,
        event: { type: 'verification.result', taskId: ctx.taskId, actor: 'verification-engine', data: { action, level: verdict.level, passed: verdict.passed, checks: verdict.checks } }
      });
    }

    const outcome = {
      ok: verdict.passed === true,
      code: verdict.passed ? 'OK' : 'VERIFICATION_FAILED',
      status: simulated ? 'simulated' : 'executed',
      result,
      verification: verdict,
      untrusted: true,           // everything a tool returns is untrusted data
      idempotencyKey: key,
      uses: used + 1,
      maxUses: capsule.maxUses,
      replayed: false
    };
    if (unrecorded.length > 0) {
      // The effect happened. The record of it did not. Both are true, so both are in the result,
      // and the events go beside the ledger for the next open to append.
      const spilled = [];
      for (const row of unrecorded) {
        const one = await spillEvent(row.event);
        spilled.push({ what: row.what, error: row.error, spilled: one.ok === true, file: one.file || null });
      }
      const honest = Object.assign({}, outcome, {
        // The effect happened and the record of it did not. That is not a success a caller may act
        // on, and the orchestrator must not walk on to the next step as if it were.
        ok: false,
        code: 'EFFECT_UNRECORDED',
        recorded: false,
        executedCode: outcome.code,
        ledgerError: unrecorded.map((row) => row.what + ': ' + row.error).join(' | '),
        spilled,
        reason: 'the tool ran and the ledger could not record it: ' + unrecorded.map((row) => row.what).join(', ')
      });
      idempotency.set(key, { outcome: honest, at: new Date(now()).toISOString(), action, paramsHash, capsuleId: capsule.id });
      return honest;
    }

    idempotency.set(key, { outcome, at: new Date(now()).toISOString(), action, paramsHash, capsuleId: capsule.id });
    return outcome;
  }

  // Called by the registry's bindGateway. Not a public way to get a ticket: it only stores what it is
  // given, and what it is given comes from the registry's closure.
  function attachTicketMinter(fn) {
    if (typeof fn !== 'function') throw new Error('attachTicketMinter: a mint function is required');
    mintTicket = fn;
    return { ok: true };
  }

  return {
    execute,
    attachTicketMinter,
    // A getter, not a copy: the rebuild is a request to the authority, so it settles after the
    // gateway exists. `ready` is that promise, and a caller that needs the counters awaits it - the
    // execute path already does, which is why nothing is spent twice in the meantime.
    get recoveredFromLedger() { return recovered; },
    ready,
    idempotencyKeys: () => Array.from(idempotency.keys()),
    // Read-only view, for tests and for the UI: how many capsule nonces this gateway remembers.
    noncesKnown: () => nonces.size,
    usesFor: (capsuleId) => uses.get(capsuleId) || 0
  };
}

module.exports = { createExecutionGateway };
