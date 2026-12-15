'use strict';
// The mutation checks, in the repository, so a reviewer can rerun them instead of taking a table's
// word for it.
//
//   node tools/mutations/run.js            # every mutation: apply, run its test, revert
//   node tools/mutations/run.js gw1 lock2  # only the ones named
//
// A mutation is one exact string replaced in one file, so the script aborts if the pattern does not
// occur exactly once: a mutation that no longer matches the code is a check that silently stopped
// checking. Each run restores the file from a copy taken before the edit, whatever the test did.
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');

const ROOT = path.join(__dirname, '..', '..');
const ONE = path.join(__dirname, 'run-one-test.js');

const MUTATIONS = [
  { id: 'gw1', what: 'the gateway ignores the counters file',
    file: 'src/gateway.js',
    find: '    if (store) {\n      const reserved = store.reserve(',
    replace: '    if (false) {\n      const reserved = store.reserve(',
    test: 'gateway-concurrency.test.js', filter: '' },
  { id: 'gw2', what: 'the gateway reservation checks but does not write',
    file: 'agent/persistence.js',
    find: '        state.write(current);\n        return { ok: true, uses: used + 1, at };',
    replace: '        return { ok: true, uses: used + 1, at };',
    test: 'gateway-concurrency.test.js', filter: '' },
  { id: 'gw3', what: 'the gateway capacity check is skipped',
    file: 'agent/persistence.js',
    find: "        if (used >= req.maxUses) {",
    replace: "        if (false) {",
    test: 'gateway-concurrency.test.js', filter: 'different keys' },
  { id: 'lock1', what: 'the break no longer compares what it moved with what it judged',
    file: 'agent/persistence.js',
    find: '    if (expectedText !== null && movedText !== null && movedText !== expectedText) {',
    replace: '    if (false) {',
    test: 'grants-concurrency.test.js', filter: 'break cannot steal' },
  { id: 'lock2', what: 'the lock fence always says the lock is ours',
    file: 'agent/storage.node.js',
    find: '    const stillHeld = () => readToken() === token;',
    replace: '    const stillHeld = () => true;',
    test: 'queue-schedule-concurrency.test.js', filter: 'replaced' },
  { id: 'lock3', what: 'the restore after a break replaces a lock another process took',
    file: 'agent/storage.node.js',
    find: '            try { fs.linkSync(unique, lockPath); } catch (err) { /* the path is taken: leave it */ }',
    replace: '            try { fs.renameSync(unique, lockPath); } catch (err) { /* the path is taken: leave it */ }',
    test: 'queue-schedule-concurrency.test.js', filter: 'keep all five registrations' },
  { id: 'queue1', what: 'take() does not check the status',
    file: 'agent/queue.js',
    find: '      if (expect.indexOf(item.status) < 0) return { state: current, value: null };',
    replace: '      if (false) return { state: current, value: null };',
    test: 'queue-schedule-concurrency.test.js', filter: 'approve and run' },
  { id: 'queue2', what: 'the queue writes without its lock',
    file: 'agent/persistence.js',
    find: '    return storage.withLock(lockPath, (held) => {\n      const next = mutator(read());',
    replace: '    return ((fn) => fn(null))((held) => {\n      const next = mutator(read());',
    test: 'queue-schedule-concurrency.test.js', filter: '' },
  { id: 'grant1', what: 'an on-disk revocation is ignored by the merge',
    file: 'agent/persistence.js',
    find: '        const revokedAt = disk.revokedAt || g.revokedAt || null;',
    replace: '        const revokedAt = g.revokedAt || null;',
    test: 'grants-concurrency.test.js', filter: 'revocation is not lost' },
  { id: 'ckpt1', what: 'the checkpoint counter resets even when the write failed',
    file: 'src/ledger.js',
    find: "      result = { ok: false, reason: String(err && err.message ? err.message : err) };\n    }\n    return noteCheckpoint(result);",
    replace: "      result = { ok: false, reason: String(err && err.message ? err.message : err) };\n    }\n    sinceCheckpoint = 0;\n    return noteCheckpoint(result);",
    test: 'checkpoint.test.js', filter: 'does not reset the counter' },
  { id: 'ckpt2', what: 'the checkpoint failure is swallowed',
    file: 'src/ledger.js',
    find: "      checkpointFailures.push({ at, reason: result.reason || 'unknown' });",
    replace: '      void at;',
    test: 'checkpoint.test.js', filter: 'failure is reported' },
  { id: 'ckpt3', what: 'the automatic checkpoint never fires',
    file: 'src/ledger.js',
    find: '    if (checkpointEvery > 0 && sinceCheckpoint >= checkpointEvery) autoCheckpoint();',
    replace: '    if (false) autoCheckpoint();',
    test: 'checkpoint.test.js', filter: 'exactly N appends' },
  { id: 'ckpt4', what: 'the close-time checkpoint never fires',
    file: 'src/ledger.js',
    find: "    if (checkpointEvery === 0) return { ok: false, off: true, reason: 'checkpointing is turned off for this ledger' };\n    return autoCheckpoint();",
    replace: '    return { ok: true };',
    test: 'checkpoint.test.js', filter: 'clean close' },
  { id: 'ckpt5', what: '0 no longer turns checkpointing off',
    file: 'src/ledger.js',
    find: 'Number.isFinite(requestedEvery) ? Math.max(0, Math.floor(requestedEvery)) : 50',
    replace: '50',
    test: 'checkpoint.test.js', filter: '0 turns it off' },
  { id: 'rv1', what: 'a revocation announces itself even when the file write failed',
    file: 'src/kernel.js',
    find: "    if (saved && saved.ok === false) {\n      grant.revokedAt = previousRevokedAt;",
    replace: "    if (false) {\n      grant.revokedAt = previousRevokedAt;",
    test: 'review-fixes.test.js', filter: 'revoke_standing_grant_fails_closed' },
  { id: 'rv2', what: 'revocations and quarantine are not rebuilt at start',
    file: 'src/kernel.js',
    find: '  const restoredAuthority = rebuildAuthorityState();',
    replace: '  const restoredAuthority = { revocations: 0, agents: 0 };',
    test: 'review-fixes.test.js', filter: 'survive_restart' },
  { id: 'rv3', what: 'a grant edited in the file is loaded anyway',
    file: 'src/kernel.js',
    find: '      const drift = grantDrift(raw, granted.data, chain);',
    replace: '      const drift = null;',
    test: 'review-fixes.test.js', filter: 'load_refuses_grant' },
  { id: 'rv4', what: 'a grant goes live in memory before its chain record',
    file: 'src/kernel.js',
    find: '    // The chain is written first, then the file, and only then does the grant exist in memory. A\n    // grant that is live in memory but absent from the chain would be usable on a path that does\n    // not read the file, with no record of where it came from.\n    ledger.append({',
    replace: '    standingGrants.set(id, grant);\n    ledger.append({',
    test: 'review-fixes.test.js', filter: 'standing_grant_is_not_live' },
  { id: 'rv5', what: 'the registry hands the handler back on the tool object',
    file: 'src/registry.js',
    find: "      verify: typeof def.verify === 'function' ? def.verify : null,",
    replace: "      handler: def.handler,\n      verify: typeof def.verify === 'function' ? def.verify : null,",
    test: 'review-fixes.test.js', filter: 'registry_handler_not_reachable' },
  { id: 'rv6', what: 'the idempotency key is recorded after the await again',
    file: 'src/gateway.js',
    find: "      idempotency.set(key, { outcome: null, at: new Date(now()).toISOString(), action, paramsHash, capsuleId: capsule.id, pending: true });",
    replace: "      void key;",
    test: 'review-fixes.test.js', filter: 'idempotency_key_is_marked_in_flight' },
  { id: 'rv7', what: 'the secret scan runs after the effect only',
    file: 'src/gateway.js',
    find: "    const secretsInParams = scanForSecrets(params);",
    replace: "    const secretsInParams = [];",
    test: 'review-fixes.test.js', filter: 'secret_in_params_refused' },
  { id: 'rv8', what: 'a price change goes through with no approval channel',
    file: 'agent/pricing.js',
    find: "    if (!approval || typeof approval.ask !== 'function') {",
    replace: "    if (false) {",
    test: 'pricing.test.js', filter: 'no_approval_channel' },
  { id: 'rv9', what: 'an approval is not bound to the params it was granted for',
    file: 'src/kernel.js',
    find: "      if (approval.paramsHash && approval.paramsHash !== paramsHash) continue;",
    replace: "      if (false) continue;",
    test: 'review-fixes.test.js', filter: 'approval_is_bound_to_its_params' },
  { id: 'rv11', what: 'the standing-grant cache ignores the params',
    file: 'src/kernel.js',
    find: "    const key = taskId + ':' + action + ':' + (paramsHash || '');",
    replace: "    const key = taskId + ':' + action;",
    test: 'review-fixes.test.js', filter: 'standing_grant_cache_is_keyed' },
  { id: 'rv12', what: 'the agent state machine is not enforced',
    file: 'src/kernel.js',
    find: "      if (!allowed.includes(state)) {",
    replace: "      if (false) {",
    test: 'review-fixes.test.js', filter: 'quarantined_agent_cannot' },
  { id: 'rv13', what: 'an unknown policy decision is read as an allow',
    file: 'src/kernel.js',
    find: "      if (!KNOWN_DECISIONS.includes(a.decision)) {",
    replace: "      if (false) {",
    test: 'review-fixes.test.js', filter: 'unknown_policy_decision' },
  { id: 'rv14', what: 'revoke invents a human authority when none is given',
    file: 'src/kernel.js',
    find: "    requireHuman(req.authority, 'revoke a capsule', { taskId: req.taskId });",
    replace: "    requireHuman(req.authority || { kind: 'human', userId }, 'revoke a capsule', { taskId: req.taskId });",
    test: 'review-fixes.test.js', filter: 'revoke_without_authority' },
  { id: 'rv15', what: 'attest signs the head the caller passed in',
    file: 'src/kernel.js',
    find: "      head: String(seen.head || ''),",
    replace: "      head: String(req.head || ''),",
    test: 'hardening.test.js', filter: 'an export verifies' },
  { id: 'rv16', what: 'the assessment claims a provenance trace it did not get',
    file: 'src/kernel.js',
    find: "          traced: Boolean(a.provenance),",
    replace: "          traced: true,",
    test: 'review-fixes.test.js', filter: 'provenance_trace_was_supplied' },
  { id: 'rv17', what: 'an unrecorded effect is reported as a success',
    file: 'src/gateway.js',
    find: "        ok: false,\n        code: 'EFFECT_UNRECORDED',",
    replace: "        ok: true,\n        code: 'EFFECT_UNRECORDED',",
    test: 'review-fixes.test.js', filter: 'unrecorded_effect_stops' },
  { id: 'rv18', what: 'an idempotency key is accepted for a different call',
    file: 'src/gateway.js',
    find: "      if (mismatch) {",
    replace: "      if (false) {",
    test: 'review-fixes.test.js', filter: 'idempotency_key_reused_for_different_params' },
  { id: 'rv19', what: 'a failed intent keeps the reservation it took',
    file: 'src/gateway.js',
    find: "      const released = releaseReservation({ capsuleId: capsule.id, key, used });",
    replace: "      const released = { ok: true };",
    test: 'review-fixes.test.js', filter: 'failed_intent_gives_the_reservation_back' },
  { id: 'rv20', what: 'a restart refunds the use and frees the key of a started call',
    file: 'src/gateway.js',
    find: "      if (event.type === 'tool.started' || event.type === 'tool.executed' || event.type === 'tool.failed') {",
    replace: "      if (event.type === 'tool.executed' || event.type === 'tool.failed') {",
    test: 'review-fixes.test.js', filter: 'restart_after_a_started_call' },
  { id: 'rv21', what: 'clearing the state goes through with no approval channel',
    file: 'agent/agent.js',
    find: "    if (!approval || typeof approval.ask !== 'function') {\n      horus.ledger.append({ type: 'state.clear_denied'",
    replace: "    if (false) {\n      horus.ledger.append({ type: 'state.clear_denied'",
    test: 'hardening.test.js', filter: 'clearing the state without an approval channel' },
  { id: 'rv22', what: 'V1 passes a tool that reported failure',
    file: 'src/verification.js',
    find: "    const ok = shaped && result.ok === true;",
    replace: "    const ok = shaped;",
    test: 'review-fixes.test.js', filter: 'a_tool_that_reports_failure' },
  { id: 'rv23', what: 'an action with no scope rules allows every param',
    file: 'src/gateway.js',
    find: "    if (!rules) return { ok: false, reason: 'the capsule has no scope rules for ' + action };",
    replace: "    if (!rules) return { ok: true };",
    test: 'review-fixes.test.js', filter: 'no_rules_is_not_allow_all' },
  { id: 'rv24', what: 'an allowPrefix scope lets a .. segment through',
    file: 'src/scope.js',
    find: "      if (value.split(/[\\\\/]/).includes('..')) {",
    replace: "      if (false) {",
    test: 'review-fixes.test.js', filter: 'no_rules_is_not_allow_all' },
  { id: 'rv25', what: 'the kernel header goes back to claiming authority is unforgeable',
    file: 'src/kernel.js',
    find: "// plain object the caller builds",
    replace: "// signed credential only a person can produce",
    test: 'docs-claims.test.js', filter: 'the authority claim says' },
  { id: 'rv26', what: 'a destination step with no provenance trace is allowed through',
    file: 'src/kernel.js',
    find: "    if (destinationFields.length > 0 && !provenance) {",
    replace: "    if (false) {",
    test: 'review-fixes.test.js', filter: 'a_destination_step_without_a_provenance_trace' },
  { id: 'rv27', what: 'the queue does not carry the provenance trace with the entry',
    file: 'agent/agent.js',
    find: "        provenance: waiting.map((row) => {",
    replace: "        provenanceUnused: waiting.map((row) => {",
    test: 'schedule.test.js', filter: 'queues the step outside' },
  { id: 'rv28', what: 'the public key file is trusted without being checked against the private key',
    file: 'agent/keys-store.js',
    find: "      paired = port.verify(probe, publicKey, port.sign(probe, privateKey)) === true;",
    replace: "      paired = true;",
    test: 'review-fixes.test.js', filter: 'a_public_pem_that_is_not_the_private_keys_pair' },
  { id: 'rv29', what: 'first start writes the key pair without an exclusive create',
    file: 'agent/keys-store.js',
    find: "      storage.writeTextExclusive(privatePath, port.exportPrivatePem(generated.privateKey), 0o600);",
    replace: "      storage.writeTextPrivate(privatePath, port.exportPrivatePem(generated.privateKey));",
    test: 'review-fixes.test.js', filter: 'processes_starting_together_create_exactly_one' },
  { id: 'rv30', what: 'a corrupt queue file is replaced without keeping the old bytes',
    file: 'agent/queue.js',
    find: "            backup = file + '.corrupt-' + new Date(now()).toISOString().replace(/[:.]/g, '-');\n            storage.writeText(backup, storage.readText(file));",
    replace: "            backup = null;",
    test: 'review-fixes.test.js', filter: 'a_corrupt_queue_file_is_kept_aside' },
  { id: 'rv31', what: 'the returned chain verdict comes from memory instead of the file',
    file: 'agent/agent.js',
    find: "      chain: horus.ledger.verify()",
    replace: "      chain: horus.ledger.verifyChain()",
    test: 'review-fixes.test.js', filter: 'the_returned_chain_verdict' },
  { id: 'rv32', what: 'a tool can be registered after the list is closed',
    file: 'src/registry.js',
    find: "    if (sealed) {",
    replace: "    if (false) {",
    test: 'review-fixes.test.js', filter: 'a_tool_cannot_be_added_after' },
  { id: 'rv33', what: 'AOCS counts only what arrived since the last review',
    file: 'src/aocs.js',
    find: "    const events = ledger.list();\n    const signals = [];",
    replace: "    const events = ledger.list().slice(cursor);\n    cursor = ledger.list().length;\n    const signals = [];",
    test: 'review-fixes.test.js', filter: 'incidents_count_cumulatively' },
  { id: 'rv34', what: 'a queued approval is not bound to the params that were shown',
    file: 'agent/agent.js',
    find: "          params: gateStep ? gateStep.params : undefined",
    replace: "          params: undefined",
    test: 'review-fixes.test.js', filter: 'approving_a_queued_step_shows_its_params' },
  { id: 'rv35', what: 'the queued plan is printed without its parameters',
    file: 'agent/agent.js',
    find: "        out(t(lang, 'step_params', { params: JSON.stringify(step.params || {}) }));",
    replace: "        void step;",
    test: 'review-fixes.test.js', filter: 'approving_a_queued_step_shows_its_params' },
  { id: 'rv36', what: 'the break reads the lock token after judging staleness',
    file: 'agent/storage.node.js',
    find: "      const seenToken = readToken();\n      const stamp = this.mtimeMs(lockPath);",
    replace: "      const stamp = this.mtimeMs(lockPath);\n      const seenToken = readToken();",
    test: 'review-fixes.test.js', filter: 'a_break_does_not_delete_a_lock' },
  { id: 'rv37', what: 'a price change is written from the copy read before the approval',
    file: 'agent/pricing.js',
    find: "      if (fresh.version !== doc.version || fresh.prices[service] !== previous) {",
    replace: "      if (false) {",
    test: 'pricing.test.js', filter: 'a_price_that_moved_during_the_approval' },
  { id: 'rv38', what: 'a price that could not be recorded is kept anyway',
    file: 'agent/pricing.js',
    find: "        storage.writeTextAtomic(file, JSON.stringify(fresh, null, 2) + '\\n');\n        outcome = { ok: false, code: 'LEDGER_UNAVAILABLE'",
    replace: "        outcome = { ok: false, code: 'LEDGER_UNAVAILABLE'",
    test: 'pricing.test.js', filter: 'a_change_that_cannot_be_recorded' },
  { id: 'rv39', what: 'reconcile empties the spill file instead of removing what it appended',
    file: 'src/ledger.js',
    find: "        if (raw && typeof journal.dropPending === 'function') journal.dropPending(raw[index]);",
    replace: "        void index;",
    test: 'review-fixes.test.js', filter: 'reconcile_keeps_a_spill_that_arrives_during_it' },
  { id: 'rv40', what: 'the checkpoint stays beside the new chain after a rotation',
    file: 'agent/persistence.js',
    find: "    storage.writeText(archivePath + '.checkpoint.json', storage.readText(checkpointPath));\n    storage.remove(checkpointPath);",
    replace: "    storage.writeText(archivePath + '.checkpoint.json', storage.readText(checkpointPath));",
    test: 'review-fixes.test.js', filter: 'clearing_the_state_after_a_checkpoint' },
  { id: 'docs1', what: 'a false README claim comes back',
    file: 'README.md',
    find: '## What tamper-evident means, exactly',
    replace: '## What tamper-evident means, exactly\n\nThe gate and the signing key live in one process.',
    test: 'docs-claims.test.js', filter: 'no README still claims' }
];

// A test that never finishes is not a test that passed: node exits 0 when the only thing left is a
// promise that can never settle, so the verdict comes from seeing PASS, not from the exit code.
function runTest(mutation) {
  const result = spawnSync(process.execPath, [ONE, mutation.test, mutation.filter], {
    cwd: ROOT, encoding: 'utf8', timeout: 120000
  });
  const out = (result.stdout || '') + (result.stderr || '');
  return { code: result.status, out, passed: /^PASS /m.test(out), timedOut: result.signal === 'SIGTERM' };
}

const wanted = process.argv.slice(2);
const chosen = wanted.length ? MUTATIONS.filter((m) => wanted.indexOf(m.id) >= 0) : MUTATIONS;
if (chosen.length !== (wanted.length || MUTATIONS.length)) {
  console.error('unknown mutation id; known: ' + MUTATIONS.map((m) => m.id).join(' '));
  process.exit(2);
}

let survived = 0;
for (const mutation of chosen) {
  const target = path.join(ROOT, mutation.file);
  const original = fs.readFileSync(target, 'utf8');
  const occurrences = original.split(mutation.find).length - 1;
  if (occurrences !== 1) {
    console.log('ABORT  ' + mutation.id + ': the pattern occurs ' + occurrences + ' times in ' + mutation.file);
    process.exit(2);
  }
  fs.writeFileSync(target, original.replace(mutation.find, mutation.replace));
  let result;
  try {
    result = runTest(mutation);
  } finally {
    fs.writeFileSync(target, original);
  }
  const killed = result.code !== 0 || result.passed !== true;
  if (!killed) survived += 1;
  console.log((killed ? 'KILLED  ' : 'SURVIVED') + '  ' + mutation.id + ' - ' + mutation.what);
  if (killed) {
    const failLine = result.out.split('\n').filter((line) => line.indexOf('FAIL') === 0)[0] || '';
    if (failLine) console.log('          ' + failLine.trim());
    if (result.timedOut) console.log('          the test never finished (timed out after 120s)');
    if (!failLine && !result.timedOut && result.passed !== true) console.log('          the test printed no PASS');
  }
}
console.log('');
console.log(chosen.length + ' mutations, ' + (chosen.length - survived) + ' killed, ' + survived + ' survived');
if (survived > 0) process.exitCode = 1;
