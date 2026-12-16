# Gap analysis: the architecture roadmap against the code

This is the table the roadmap asks for in section 15, step 2, produced by reading the repository
at commit `f44f699` (branch `t7-followup`) and not by reading the document's own claims about what
is missing.

Classification is the document's own four, and each row uses exactly one:

- **Confirmed** — a defect proven from a code path, with the file and the behaviour.
- **Potential** — a risk that needs proof before it is called a defect.
- **Not implemented** — the function does not exist in the tree.
- **Needs verification** — the evidence is not enough to judge either way.

"Exists in part" is not one of the four, so where something exists but is weaker than the roadmap
imagines, the row is classified by its worst element and the gap is named in one clause. The
roadmap assumes several things are missing that exist; AOCS, verification, the ledger and the
gateway are all built, tested and in the table below as such.

The roadmap's phases 3 to 5 (Guardian, an expanded AOCS, Agent Trust Passport, Agent Risk
Intelligence, orchestration, productization) are not started, and starting them is a decision the
owner has not made. Nothing in this table is a plan to build them.

## 1. The eight defects the roadmap names in section 3

| Element | Where it lives now | Status in the code | Classification | Severity | The gap, in one clause | Fix | Test that holds it |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 3.1 R4 approval kind can be weakened by the caller | `src/kernel.js` `grantApproval`, `peekApproval` | The kind is the risk table's; a caller-supplied weaker kind is refused with `APPROVAL_KIND_MISMATCH` and an incident, and an approval whose kind is not the level's is not matched | Confirmed, fixed | critical when R4 is on | R4 is still disabled in v1, so the path is refused before it is reached | none needed | `KERNEL - an_approval_kind_weaker_than_the_risk_table_requires_is_refused`, mutation `r2-1` |
| 3.1 R4 dual control in practice | `src/kernel.js` | `reauthenticated` is a boolean the caller passes; there is no re-authentication mechanism behind it | Not implemented | high | "re-authenticated" is an assertion, not a proof | needs an identity provider or a passphrase prompt bound to the approval | none: R4 is refused in v1 |
| 3.2 Policy grant scope not enforced | `src/kernel.js` `registerPolicyGrant`, `checkPolicyGrant` | Scope is actions + per-action parameter rules + optional task, expiry, use ceiling; it is checked when the approval is issued and the result is in the approval event; a blanket grant cannot be registered; `revokePolicyGrant` exists | Confirmed, fixed | high | checked at issue, not again at consumption | re-check at consumption is a later step | `KERNEL - a_policy_grant_only_covers_the_actions_and_params_its_scope_names`, `KERNEL - a_policy_grant_is_owned_scoped_timed_revocable_and_never_blanket`, mutations `r2-2`, `r2-3`, `r2-8` to `r2-11` |
| 3.3 Approvals consumed before the plan is known approvable | `src/kernel.js` `authorize` | Two phases: `peekApproval` and `standingFor` spend nothing, and only a plan that can be approved in full reaches the commit phase | Confirmed, fixed | medium-high | the commit phase itself can still stop halfway if a grant spend fails on a later step | a multi-grant transaction in the grants store | `KERNEL - a_plan_that_cannot_be_approved_consumes_no_approval`, mutation `r2-6` |
| 3.4 Human authority is a plain object | `src/kernel.js` `requireHuman` | `{ kind: 'human', userId }` is checked; any code in the process can build it | Confirmed, open by decision | critical for the authority model | the claim is corrected in four places and the design is written down; the mechanism is not built | `docs/authority-credential.md` options A, B, C | docs-claims test; no mechanism test, because there is no mechanism |
| 3.5 Approval not bound to the actual params | `src/kernel.js` `grantApproval`, `peekApproval` | The hash is computed in the kernel from the params it was given, stored on the approval, compared on use; a mismatch is not an approval for that step | Confirmed, fixed | high | an approval granted without params is bound only to task, action and level | make params mandatory on grant | `KERNEL - approval_is_bound_to_its_params_and_is_spent_once`, mutation `rv9` |
| 3.6 Registry: schema not copied or deep-frozen, `in` walks the prototype | `src/registry.js` | Deep-frozen copy at registration, reserved names refused, own-property checks at validation, the list seals after startup | Confirmed, fixed | medium-high | the seal is one-way per registry instance and a caller holding the registry object before the seal could keep a reference | none pending | `REGISTRY - the_param_schema_is_a_frozen_copy_and_prototype_names_are_unknown`, `REGISTRY - a_tool_cannot_be_added_after_the_agent_is_built`, mutations `r2-4`, `r2-5`, `rv32` |
| 3.7 Approval consumption across processes | `agent/persistence.js` `createApprovalStore`, `src/kernel.js` | Approvals are on disk; `consume()` is one critical section on the file; a second process sees the approval and cannot spend it twice | Confirmed, fixed | medium-high | the grants spend and the approval spend are two separate locks, so a plan can spend one and fail the other | one transaction across both files | `KERNEL - two_processes_cannot_both_spend_one_approval`, mutation `r2-7` |
| 3.8 Failure after the external effect, before the record | `src/gateway.js`, `tests/review-fixes.test.js` | Crash injection at each point: before `tool.started` the call is not executed and the retry runs it; after `tool.started`, after the effect, or before `verification.result` the outcome is unknown, the retry is refused as `ALREADY_EXECUTED` with `status: 'unknown'`, and an email whose result was lost is not sent again | Confirmed, tested | high | there is no reconciliation against the provider for the unknown case | provider-side lookup where the provider supports it | `GATEWAY - a_crash_at_each_critical_point_leaves_a_known_state_and_never_re_runs_an_effect`, mutation `r2-12` |

## 2. The architecture the roadmap proposes in section 4

| Element | Where it lives now | Status in the code | Classification | Severity | The gap, in one clause | Fix | Test that holds it |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 4.1 Authority Kernel as the central control point | `src/kernel.js` | Issues every capsule, records every approval, revokes, attests, owns the key; ten responsibilities listed in the roadmap all land here | Exists in part | medium | the kernel and the gateway are objects in one process, so the separation is a design boundary, not a sandbox | process isolation, or a key held outside the agent's process | `INV-01` to `INV-10`, `BOUNDARY` scans in `tests/structure.test.js` |
| 4.2 Capability-based authorization | `src/kernel.js` standing grants | A grant has capability, actions, per-param scope, budget, expiry, uses and revocation, which is the roadmap's capability shape | Exists in part | medium | a capability is not issued per agent and per task; it is a standing grant the agent presents | a Capability Manager that mints per-agent, per-task capabilities | `GRANTS - ...` suite, `KERNEL - standing_grant_cache_is_keyed_by_params` |
| 4.3 Execution firewall / gateway | `src/gateway.js` | Ten checks in the roadmap's order: signature, binding, expiry, uses, revocation, quarantine, nonce, action, scope, idempotency, then the write-ahead intent | Exists in part | medium | one process: the ticket is a module-private symbol, so `require()` reaches it from anywhere in the process | process isolation | `INV-09`, `tests/structure.test.js`, and the limit is written in the packet |
| 4.4 Execution permit | the capsule, `src/kernel.js` `authorize` | Task, agent, actions, scope, risk level, approvals, issue and expiry, `maxUses`, nonce, signature | Exists in part | low | no policy-version field, and the canonical params hash is per step in the ledger rather than on the permit | add the two fields when a second policy version exists | `CAPSULE - carries every field from section 4 with the right types` |
| Side execution paths that bypass the gateway | `src/registry.js`, `agent/*.js` | The handler is unreachable without the ticket; only `gateway.js` calls `registry.execute`; the list seals at startup | Exists in part | medium | proven for project files by a text scan, not for code in the same process | isolation | `INV-09`, `STRUCTURE` scans |

## 3. The components the roadmap proposes for later phases

| Element | Where it lives now | Status in the code | Classification | Severity | The gap, in one clause | Fix | Test that holds it |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 5 Guardian, a digital immune system | nothing | No behavioural monitor exists; AOCS reacts to incident events, which is a narrower thing | Not implemented | medium | the roadmap's deviation detection, rate monitoring and rollback do not exist | design first; the owner has not approved this phase | none |
| 6 AOCS | `src/aocs.js` | Signal rules, per-agent cumulative counts, state machine ACTIVE to RETIRED, kill switch, release by the owner, every review in the chain | Exists in part | medium | it is an object in the same process, not an independent supervisor; no dashboard, no tool/network monitoring | separate process and a wider signal set | `AOCS - repeated incidents move the agent to RESTRICTED then QUARANTINED`, `AOCS - incidents_count_cumulatively...`, `AOCS - an_incident_recorded_by_another_process_is_seen` |
| 7 Agent Trust Passport | nothing | Agent state and incident history exist in the ledger; there is no passport object, no trust level, no signed agent identity | Not implemented | medium | the identity of an agent is a string in the capsule | design first | none |
| 8 Agent Risk Intelligence | `src/risk.js` | Per-action, per-parameter risk classification with a fixed table; a model opinion can raise the level but never lower it | Exists in part | medium | no behavioural analytics: no rate, volume, sequence or drift signals | build on the ledger's own events | `RISK - a model opinion can raise the level but never lower it` |
| 9 Agent orchestration | `src/pipeline.js`, `agent/planner.js` | One agent plans, gates and runs its own steps; a queued step waits for a named approval | Exists in part | medium | no sub-agents, no task delegation, no least-authority inheritance between agents | design first; the constraint (a sub-agent never inherits) is the part to keep | `SCHEDULE - ...`, `QUEUE - ...` suites |
| 10 Layer separation, Intelligence | `agent/planner.js`, `agent/model.js`, `src/intent.js` | Plans and proposes; holds no signing key and cannot issue a capsule | Exists | low | none for the boundary itself | none | `BOUNDARY - the agent side does not import the kernel, policy or risk engines` |
| 10 Layer separation, Authority | `src/kernel.js`, `src/policy.js`, `src/risk.js`, `src/scope.js` | Decides and signs | Exists | low | the human-authority half of this layer is a plain object (3.4) | see 3.4 | `INV-01`, `INV-02` |
| 10 Layer separation, Execution | `src/gateway.js`, `src/registry.js`, `agent/tools.js` | Executes only what carries a valid capsule | Exists | low | one process | see 4.3 | `INV-09`, `A1` to `A7` |
| 10 Layer separation, Verification and audit | `src/verification.js`, `src/ledger.js`, `src/provenance.js` | V1 to V5 by level, hash chain, checkpoint, anchor, spill and reconcile | Exists | low | verification is the same process as execution, so a compromised process can lie about both | isolation | `VERIFICATION - ...`, `INV-10`, `LEDGER - ...` |
| 11 Audit ledger, fields | `src/ledger.js` and the events the kernel and gateway write | Task, agent, action, capsule, params hash, result hash, uses, approvals, decisions, verification, incidents, timestamps | Exists in part | medium | no policy version on the events, no permit id on the execution events, no evidence links | add the three fields | `INV-10` |
| 11 Ledger tamper tests | `tests/ledger-integrity.test.js`, `tests/checkpoint.test.js` | Edit, deletion, reordering, concurrent writes, crash during append, restore after restart, chain verification | Exists | low | a full rebuild with no external anchor is invisible, and that is a stated limit | none pending | the `LEDGER` and `CHECKPOINT` suites |
| 12 A Authority and approval tests | `tests/invariants.test.js`, `tests/review-fixes.test.js` | Downgrade refused, expired refused, revoked refused, reuse refused, params change refused, other task refused, out of scope refused, wrong user refused | Exists | low | "approval issued by an unauthorised user" is covered for agents, not for a second human identity | none pending | the `KERNEL -` and `INV-` suites |
| 12 B Policy and capability tests | `tests/grants-concurrency.test.js`, `tests/review-fixes.test.js` | Different tool, out of scope, changed params, use ceiling, expired, revoked, sub-agent inheritance | Exists in part | medium | sub-agent authority does not exist, so that test cannot be written yet | with 9 | `GRANTS -` suite, `KERNEL - a_policy_grant_is_owned...` |
| 12 C Registry tests | `tests/review-fixes.test.js` | Prototype names, schema edited after registration, registration after seal, extra parameters | Exists | low | none | none | `REGISTRY -` tests, mutations `r2-4`, `r2-5`, `rv32` |
| 12 D Gateway tests | `tests/invariants.test.js`, `tests/gateway-*.test.js` | Tampered capsule, changed agent or task id, replayed permit, expired permit, scope escape, revocation mid-task, concurrent consumption, crash after an external effect | Exists | low | none | none | the `INV-`, `GATEWAY-` and `CAPSULE` suites |
| 12 E Isolation and recovery tests | `tests/grants-concurrency.test.js`, `tests/queue-schedule-concurrency.test.js`, `tests/gateway-concurrency.test.js`, `tests/review-fixes.test.js` | Two processes on the grants, the queue, the gateway counters and now the approvals; restart during a sensitive call; fail closed on a broken store | Exists in part | medium | no test for losing the data store entirely, none for a Guardian or verification outage, because neither is a separate service | with 5 and 6 | the concurrency suites |
| 12 F Audit and AOCS tests | `tests/ledger-integrity.test.js`, `tests/defects.test.js` | Tampering, lost events, duplicated events, interrupted recording, state rebuild, agent quarantined with tasks in flight, release after the cause is gone | Exists in part | low | "monitoring outage" is not testable while AOCS is in-process | with 6 | the `LEDGER` and `AOCS` suites |

## 4. The fifteen acceptance conditions in section 13

| # | Condition | Status | Classification | Evidence |
| --- | --- | --- | --- | --- |
| 1 | An agent cannot grant itself authority | met | — | `INV-01`, `NO_SELF_AUTHORIZATION` incidents |
| 2 | The caller cannot lower the approval requirement | met | — | `APPROVAL_KIND_MISMATCH`, mutation `r2-1` |
| 3 | An approval cannot be used outside its scope | met | — | policy-grant scope tests, `POLICY_GRANT_OUT_OF_SCOPE` |
| 4 | Every sensitive approval is bound to the exact params | met when the grant carries params | — | `approval_is_bound_to_its_params_and_is_spent_once`; a grant without params is bound to task, action and level only |
| 5 | No partial consumption of approvals | met for approvals, not for a mixed plan | — | two-phase `authorize`; a plan that spends one grant and then fails on another can still leave the first spent |
| 6 | Human authority is verified cryptographically | not met | Confirmed, open by decision | `docs/authority-credential.md` |
| 7 | Tool definitions cannot be changed after they are adopted | met | — | deep-frozen schema, seal, `REGISTRY -` tests |
| 8 | No execution path bypasses the gateway | met for project files, not for the process | Potential | `INV-09`, `tests/structure.test.js`, packet limit on `require()` |
| 9 | Every permit is limited by time, scope and operation | met | — | capsule expiry, scope, `allowedActions`, `maxUses`, nonce |
| 10 | Revocation affects later operations under a stated policy | met | — | `INV-05`, revocations rebuilt from the chain |
| 11 | Security failures lead to refusal or isolation | met | — | `INV-06`, fail-closed policy/risk/verifier tests |
| 12 | Tampering with the audit ledger is detectable | met, within the stated limits | — | `INV-10`, checkpoint tests, packet limits 1 and 2 |
| 13 | An unconfirmed external result is never blindly re-executed | met | — | crash-injection suite, `ALREADY_EXECUTED` with `status: unknown` |
| 14 | Concurrency and multi-process tests pass within the declared model | met for grants, approvals, queue, schedule and gateway counters | — | the four concurrency suites |
| 15 | There are documented tests for every risk level | met | — | `RISK - the table maps every level...`, per-level capsule and verification tests |

## 5. The five phases in section 14

| Phase | Status | Classification | Note |
| --- | --- | --- | --- |
| 1 Security stabilization | the work of the last two review rounds | — | eight of the roadmap's own section-3 items are fixed and tested; 3.4 is open by the owner's decision; the R4 dual-control mechanism is not built |
| 2 Capability and execution security | partially present | Potential | standing grants and the capsule are the capability and the permit; a Capability Manager and a policy-version field are not built |
| 3 Independent oversight | not started | Not implemented | Guardian does not exist; AOCS exists but is in-process |
| 4 Agent trust and orchestration | not started | Not implemented | no passport, no sub-agents |
| 5 Productization | not started | Not implemented | no SDK, API, console, multi-tenancy |

## What this table is not

It is not a plan to build phases 2 to 5. It is a reading of the current tree against the
document, with the four classifications kept apart: a row marked "exists in part" is one where the
code does something real and the roadmap asks for more, and the gap says what the "more" is.
