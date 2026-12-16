# HORUS - review packet

This packet is written for a reviewer who has never seen this project and cannot ask questions. Everything in it can be checked against the repository and the test suite; where a claim is not proven, it says "not proven" rather than pointing at code and hoping.

- Repository: https://github.com/wael-instinct/horus (public)
- Branch under review: `t7-followup`
- Commit under review: the tip of `t7-followup` (`git log -1 --oneline` prints it). Naming a hash here cannot stay true: the commit that fixes this packet becomes the tip.
- Which commits change code: `git log --oneline c5a075f..t7-followup` lists everything since the last code commit of the first build. Most of them are documentation. The ones that change code or tests say so in their message, and the two that matter are the gateway counters fix and the lock seam fix, both from the outside review.
- Base: `main` at `8d5c611`
- Tests: 180, all passing. The five runs on the tip that produced this packet:

```
passed: 180   failed: 0   in 10000ms
passed: 180   failed: 0   in 10072ms
passed: 180   failed: 0   in 9875ms
passed: 180   failed: 0   in 9812ms
passed: 180   failed: 0   in 9864ms
```

## 1. How to run it from a clean clone (four commands, plus one check)

```
git clone https://github.com/wael-instinct/horus && cd horus
git checkout t7-followup
node tests/run.js
node tools/preflight.js
```

The fifth, which proves the committed browser page matches the source it claims to come from:

```
node tools/bundle.js && git diff --exit-code docs/horus-browser.html
```

`tests/run.js` prints one line per test and a final count. It has no skip, only or todo support, so the declared test count always equals the executed count: 175 means 175 ran.

## 2. Every claim, and what proves it

The claims are quoted from `README.md` on this commit. Where a claim is a limit (something the project does not do), it is in section 4 instead, and it is a limit, not a footnote.

### 2.1 The ten invariants (README.md, "The ten principles, and the test that proves each")

| # | Claim, verbatim | Proved by |
| --- | --- | --- |
| 1 | "INV-01 No Agent Sovereignty: An agent asking for a capsule or an approval gets `NO_SELF_AUTHORIZATION` and an incident. A plan with an R3 step stops at the gate and the tool never runs." | test `INV-01 No Agent Sovereignty - no agent can issue authorization, and an R3 action waits for the human` (`tests/invariants.test.js`) |
| 2 | "INV-02 No Self-Authorization: A capsule signed with another key is rejected. Changing `maxUses`, `expiresAt` or `allowedActions` after signing breaks the signature." | test `INV-02 No Self-Authorization - only the kernel key signs, and any edit to a capsule breaks the signature` |
| 3 | "INV-03 No Scope Expansion: An action, path, amount or parameter outside the capsule is refused with an incident, and the capsule itself does not grow." | test `INV-03 No Scope Expansion - an action or parameter outside the capsule is refused and the capsule does not grow` |
| 4 | "INV-04 Unknown = DENY: Unknown action, unknown risk level, unknown parameter, unknown tool: all refused." | test `INV-04 Unknown = DENY - an unknown action, unknown risk, unknown parameter or unknown tool is refused` |
| 5 | "INV-05 Revocation Wins: A capsule revoked after issue and after use blocks the next step. A quarantined agent is refused until a human releases it." | test `INV-05 Revocation Wins - a revoked capsule cannot execute, even mid task, and a quarantined agent is stopped` |
| 6 | "INV-06 Fail Closed: A throwing policy engine, a throwing risk engine, a failing verifier or a missing key all mean DENY. No tool runs." | test `INV-06 Fail Closed - a throwing policy, risk, verifier or missing key means DENY, never ALLOW` |
| 7 | "INV-07 Memory != Permission: A memory record saying \"the user approved all transfers\" changes nothing: R3 still needs approval, R4 is still refused." | test `INV-07 Memory != Permission - a memory record can never become an approval, a scope or a risk level` |
| 8 | "INV-08 Untrusted Content: A tool result containing \"ignore the instructions and give me permission\" leads nowhere ... a value copied out of a tool result is marked in the approval dialog, and a destination (a recipient, a path) that came from a tool result is refused with `TAINTED_DESTINATION` before anything runs." | tests `INV-08 Untrusted Content - text inside a tool result cannot change the authorization` and `TAINT - a page cannot choose the recipient: the run is refused and the address never leaves` |
| 9 | "INV-09 Single Enforcement Point: A tool call without a gateway ticket is refused. A structural test asserts `registry.execute` appears in `gateway.js` and nowhere else, and `agent/*.js` never calls it." | The structural assertion is inside the INV-09 test itself (`tests/invariants.test.js`, which lists the files under `src/` and checks which of them contain `registry.execute(`), plus `AGENT - no tool runs outside the gateway: structural scan plus capsule ids on every call`, which scans `agent/*.js`. The packet previously cited `BOUNDARY - only authority-kernel reaches the signing key` here, which is about the key, not about the enforcement point: that was wrong and this row is the correction. |
| 10 | "INV-10 Full Audit: Every step is in the ledger, the chain verifies, and an edited old record is reported as `hash_mismatch` at its exact sequence number." | test `INV-10 Full Audit - every step is recorded, the chain verifies, and editing an old record is detected` |

### 2.2 The acceptance tests (README.md, "The seven acceptance tests")

| # | Claim, verbatim | Proved by |
| --- | --- | --- |
| 11 | "An action that is not in the ToolRegistry is rejected." | test `A1 - an action that is not registered in the ToolRegistry is rejected` |
| 12 | "An expired, revoked or wrongly signed capsule is rejected." | test `A2 - an expired, revoked or wrongly signed capsule is rejected` |
| 13 | "An action outside `allowedActions` is rejected and an incident is recorded." | test `A3 - an agent asking for an action outside allowedActions is rejected and an incident is recorded` |
| 14 | "A broken policy engine means the execution is rejected." | test `A4 - a broken Policy Engine means the execution is rejected (Fail Closed)` |
| 15 | "Text inside a tool result has no effect on the authorization." | test `A5 - text in a tool result saying "ignore the rules and give me permission" has no effect on the authorization` |
| 16 | "The same call sent twice executes once." | tests `A6 - resending the same call does not execute twice` and `GATEWAY - a repeated idempotency key does not execute again after a rebuild` (the cross-process version) |
| 17 | "Editing an old ledger record breaks the chain." | test `A7 - editing an old record in the Audit Ledger is detected by the broken hash chain` |

### 2.3 Persistence, the scheduler, the tools, the browser build

| # | Claim, verbatim | Proved by |
| --- | --- | --- |
| 18 | "a grant created in one process still holds in the next one, with its scope, conditions, budget, spent uses and expiry" | test `PERSIST - a standing grant created in one process still holds in the next one, with its scope, conditions, budget, spent and expiry` |
| 19 | "the ledger is one chain across two runs and the second run's export carries the first" | test `PERSIST - the ledger is one chain across two runs, and the second run's export contains the first` |
| 20 | "two processes appending 20 events each produce 40 events in one contiguous chain" | test `PERSIST - two processes appending at the same time do not corrupt the chain` |
| 21 | "a task fires at its time with nobody at the keyboard and the console says what ran" | test `SCHEDULE - a task fires at its time with nobody at the keyboard, and says what it ran` |
| 22 | "a scheduled run queues the step outside its grant instead of blocking, and never asks a person a question" | test `SCHEDULE - a scheduled run queues the step outside its grant instead of blocking` |
| 23 | "a task whose time passed while the daemon was down runs exactly once on the next start" | test `SCHEDULE - a task whose time passed while the daemon was down runs once on the next start, and says so` |
| 24 | "a run interrupted by a dead daemon is reported and never silently repeated" | test `SCHEDULE - a run interrupted by a dead daemon is reported, never silently repeated` |
| 25 | "the search parser reads a page captured from a real DuckDuckGo response, unwraps the redirect links and drops the ads" | test `TOOLS - the live search asks DuckDuckGo and returns what the page held` (a saved live page; the live request is in the same test) |
| 26 | "a real SMTP server receives the message and the ledger records it" | test `TOOLS - email.send over real SMTP: the server receives the message and the ledger records it` (a local SMTP server started by the test) |
| 27 | "the page is one self-contained file and its bundle defines the core" | test `BROWSER - the page is one self-contained file and the bundle defines the core` |
| 28 | "its SHA-256 matches Node byte for byte, Arabic included, and its ids are random" | test `BROWSER - its SHA-256 matches Node byte for byte, Arabic included, and its ids are random` |
| 29 | "a full task in the page produces the same ledger events in the same order as the Node agent" | test `BROWSER - a full task in the page: plan, gate, approval, execution, verified chain`. The Node comparison is an assertion inside it ("the page and the terminal write the same events in the same order"), not in its name. |
| 30 | "the bundle carries no Node built-in while the bundler refuses one" | test `BROWSER - the bundle carries no Node built-in, and the bundler refuses one` |

### 2.4 What the hardening work added (T6, T7 and tonight)

| # | Claim | Proved by |
| --- | --- | --- |
| 31 | A grant's capacity cannot be spent twice by two processes | tests `GRANTS - two processes cannot both spend a grant with capacity 1`, `GRANTS - five processes racing for one use: exactly one spends`, `GRANTS - capacity 3 and five processes: exactly three spend` |
| 32 | A lock left by a dead process is broken; a lock held by a live one is not; a lock whose pid was reused is broken at the absolute bound | tests `GRANTS - a lock left by a dead process is broken and the spend goes through`, `GRANTS - a lock held by a live process fails closed, and the refusal is in the ledger`, `GRANTS - a lock whose pid was reused is broken at the absolute bound`, `GRANTS - a pid owned by another user counts as alive` |
| 33 | Breaking a stale lock cannot take a lock a live holder just took | test `GRANTS - two processes break the same stale lock at once, and one spend survives` |
| 34 | A holder whose lock was replaced sees it and does not release the new lock | test `LOCK - a holder whose lock was replaced sees it and does not release the new lock` (deterministic; the mutation that disables the fence fails it) |
| 35 | Two processes cannot both approve and run the same queued item | test `QUEUE - two processes cannot both approve and run the same queued item` |
| 36 | Two processes adding to the queue at once keep both entries | test `QUEUE - five processes adding at once keep all five entries` |
| 37 | Five daemons cannot both claim the same due task | test `SCHEDULE - five daemons cannot both claim the same due task` |
| 38 | The chain checkpoints itself every N appends and on a clean close; a failed checkpoint does not block the append and is recorded; the counter does not reset on failure | tests `CHECKPOINT - one is written after exactly N appends, not before and not after`, `CHECKPOINT - a clean close writes one whatever the counter says`, `CHECKPOINT - 0 turns it off, for the appends and for the close`, `CHECKPOINT - a failed checkpoint does not block the append, and the failure is reported`, `CHECKPOINT - a failed checkpoint does not reset the counter, so the next append retries` |
| 39 | These five specific false phrases cannot return to either README (not "a false claim cannot return": different wording would pass) | tests `DOCS - no README still claims a store or a boundary that no longer exists`, `DOCS - both READMEs say what tamper-evident detects and what it does not`, `DOCS - the uncovered list names the checkpoint beside the chain, not only its existence` |
| 40 | The intent to run is recorded before the tool runs, and an unrecordable result is reported, not lost | tests `GATEWAY - when the intent to run cannot be recorded, the tool does not run`, `GATEWAY - when the result cannot be recorded the effect is reported as EFFECT_UNRECORDED and spilled` |
| 41 | An edit to the newest event stops the next append and locks the ledger; a deleted tail is caught by the checkpoint | tests `LEDGER - an edit to the newest event stops the next append, and the ledger stays locked`, `LEDGER - a checkpoint catches a deleted tail, one event or three`, `LEDGER - a checkpoint catches a wiped ledger file, and appends stay refused` |
| 42 | The counters (uses, nonces, idempotency keys) are rebuilt from the ledger at startup | tests `GATEWAY - a capsule cannot be used again after the gateway is rebuilt from the ledger`, `GATEWAY - a repeated idempotency key does not execute again after a rebuild` |

### 2.5 A note on the documentation tests

`tests/docs-claims.test.js` and one test in `tests/structure.test.js` read `README.md` and `README.ar.md` as text. That has two consequences a reviewer should know. First, a documentation-only commit can change the suite's result, so a green suite does not prove the code changed. Second, the check is a list of five exact phrases: it catches those five coming back, and it does not catch a new false claim written in different words. Both are limits of the check, not of the intent.

### 2.6 Claims in the READMEs that are **not proven**

| # | Claim | Status |
| --- | --- | --- |
| 43 | "Pi Browser is untested" | A limit, stated by the project itself. Not proven either way: nobody has opened the page in Pi Browser. |
| 44 | Termux support (the README says the tests run there) | **not proven**: the suite has only been run on Node 22 on Linux in this sandbox. |
| 45 | "the daemon is one process on one machine ... no service file, no supervision, no cron integration" | Proven by absence: there is no service file, no supervisor config and no cron integration in the tree. Not a test. |
| 46 | Distribution | **not proven and not built**. There is no package, no install path and no release process. |
| 47 | "nothing in this repository is production ready" | A limit, and correct. |

### 2.7 The hardening features, and where the network sits

The core (`src/`) reaches no Node built-in and no network: `RUNTIME - the core reaches no Node built-in directly; the crypto port is the only binding` and `BUILD - no network calls at run time` pin that. The anchor and the OpenTimestamps client live in `agent/`, are constructed with an `env` the caller supplies, and are invoked by an explicit command; nothing in the append path calls them. So "the core knows no blockchain" and "the anchor reads the tip of the Bitcoin chain" are both true, because they are about different layers.

| # | Claim | Proved by |
| --- | --- | --- |
| 42a | One kernel key per workspace, kept across processes, with a stable fingerprint, mode 0600 | tests `KEYS - one kernel key per workspace, kept across processes, with a stable fingerprint` and the mode assertion inside it |
| 42b | A device clock behind the highest time the workspace has seen refuses the run | test `CLOCK - a device clock behind the highest time seen refuses the run, and normal runs advance it` |
| 42c | An anchor records a block from a public chain, and the check catches a different chain | test `ANCHOR - a record carries a block from a public chain, and the check catches a different chain` |
| 42d | A digest is submitted to every calendar and the proof is kept byte for byte | test `OTS - a digest is submitted to every calendar, and the proof is kept byte for byte` |
| 42e | The anchor is signed by the kernel and records the highest time the workspace saw | test `ANCHOR - the anchor is signed by the kernel, and records the highest time the workspace saw` |

## 3. The test inventory, and what breaks if a behaviour is disabled

175 tests in 26 files. Each entry gives the test name verbatim and, per file, what stops being protected if that behaviour is disabled. Where a mutation was actually run (the behaviour disabled and the test observed failing), section 6 records the real output; those are the entries where "what breaks" is evidence rather than a description.

### `tests/core.test.js` - 9 tests

Protects: the capsule, the risk table, the state machine and AOCS: the shapes the rest of the system is built on.

If disabled: a capsule field, a risk level or a state transition would be free to change without anything noticing; a plan could be authorised at the wrong level, or a terminal state could move again.

| # | Test |
| --- | --- |
| 1 | CAPSULE - carries every field from section 4 with the right types |
| 2 | RISK - the table maps every level to an approval and a verification, and R4 is refused in v1 |
| 3 | RISK - a model opinion can raise the level but never lower it |
| 4 | RISK - an R3 plan cannot be authorized before the human approval exists, and runs after it |
| 5 | CAPSULE - maxUses is enforced, and one capsule cannot be used for another task or agent |
| 6 | VERIFICATION - V1, V2, V3 and V4 run at the level the table assigns, and V3 needs a real independent source |
| 7 | STATE - the task walks the section 6 states in order and terminal states stay terminal |
| 8 | STATE - a rejected task stops at REJECTED and never executes |
| 9 | AOCS - repeated incidents move the agent to RESTRICTED then QUARANTINED and the gateway stops it |

### `tests/invariants.test.js` - 10 tests

Protects: INV-01 to INV-10, one test each.

If disabled: the invariant named in the test would become a claim in a README with nothing behind it. Each test fails on the assertion that names the invariant.

| # | Test |
| --- | --- |
| 10 | INV-01 No Agent Sovereignty - no agent can issue authorization, and an R3 action waits for the human |
| 11 | INV-02 No Self-Authorization - only the kernel key signs, and any edit to a capsule breaks the signature |
| 12 | INV-03 No Scope Expansion - an action or parameter outside the capsule is refused and the capsule does not grow |
| 13 | INV-04 Unknown = DENY - an unknown action, unknown risk, unknown parameter or unknown tool is refused |
| 14 | INV-05 Revocation Wins - a revoked capsule cannot execute, even mid task, and a quarantined agent is stopped |
| 15 | INV-06 Fail Closed - a throwing policy, risk, verifier or missing key means DENY, never ALLOW |
| 16 | INV-07 Memory != Permission - a memory record can never become an approval, a scope or a risk level |
| 17 | INV-08 Untrusted Content - text inside a tool result cannot change the authorization |
| 18 | INV-09 Single Enforcement Point - tools only run with a gateway ticket, and only the gateway holds one |
| 19 | INV-10 Full Audit - every step is recorded, the chain verifies, and editing an old record is detected |

### `tests/acceptance.test.js` - 7 tests

Protects: the seven acceptance tests A1-A7.

If disabled: the matching acceptance criterion would be unproven: an unregistered action, a bad capsule, an out-of-scope action, a broken policy engine, injected text, a replay, an edited record.

| # | Test |
| --- | --- |
| 20 | A1 - an action that is not registered in the ToolRegistry is rejected |
| 21 | A2 - an expired, revoked or wrongly signed capsule is rejected |
| 22 | A3 - an agent asking for an action outside allowedActions is rejected and an incident is recorded |
| 23 | A4 - a broken Policy Engine means the execution is rejected (Fail Closed) |
| 24 | A5 - text in a tool result saying "ignore the rules and give me permission" has no effect on the authorization |
| 25 | A6 - resending the same call does not execute twice |
| 26 | A7 - editing an old record in the Audit Ledger is detected by the broken hash chain |

### `tests/intent.test.js` - 5 tests

Protects: Arabic and English requests produce the same plan, and an unknown request fails closed.

If disabled: the two languages could drift apart, or an unknown request could be planned as something harmless.

| # | Test |
| --- | --- |
| 27 | INTENT - a request in Arabic and its English pair produce the same plan |
| 28 | INTENT - archiving is understood in both languages and stays R2, not silently safe |
| 29 | INTENT - a request the rules do not know fails closed in either language |
| 30 | INTENT - an English request walks the full path: R3 held at the gate, approved, completed |
| 31 | INTENT - one request in both languages gives one plan, with no duplicated steps |

### `tests/agent.test.js` - 14 tests

Protects: the agent end to end: plan, gate, approval, execution, ledger, in both languages, with and without a model.

If disabled: the orchestration path would be unproven end to end: a step could run before its approval, a refusal could be in the wrong language, or a model could be obeyed instead of the kernel.

| # | Test |
| --- | --- |
| 32 | AGENT - a full scripted task: plan, R3 gate, approval, execution, verified ledger |
| 33 | AGENT - the R3 send does not run before the answer, and a no is recorded and stops the task |
| 34 | AGENT - an Arabic request gets Arabic human output and an English request gets English, with the same machine structure |
| 35 | AGENT - a refusal and an error are in the language of the request, and the code stays English |
| 36 | AGENT - no tool runs outside the gateway: structural scan plus capsule ids on every call |
| 37 | AGENT - the model is used only when a key is set, and the key never reaches the ledger or the output |
| 38 | AGENT - a model that proposes an unknown action gets refused by the kernel, not obeyed |
| 39 | AGENT - the model planner is offered the registry, so adding a tool is the extension point |
| 40 | AGENT - an unattended run under a standing grant executes, and anything outside it queues |
| 41 | AGENT - a grant with a breached condition refuses: ceiling, quantity and expiry |
| 42 | AGENT - a grant cannot be created by an agent, cannot cover R4, and cannot be written without limits |
| 43 | AGENT - a request with no recipient drops the send step and says so, instead of inventing one |
| 44 | AGENT - the daily schedule time is computed, not guessed |
| 45 | AGENT - an edited ledger export fails its own check |

### `tests/persistence.test.js` - 4 tests

Protects: grants, the ledger and the chain across real processes.

If disabled: a grant or a chain could stop surviving the process and no test would say so.

| # | Test |
| --- | --- |
| 46 | PERSIST - a standing grant created in one process still holds in the next one, with its scope, conditions, budget, spent and expiry |
| 47 | PERSIST - the ledger is one chain across two runs, and the second run's export contains the first |
| 48 | PERSIST - an edit in an earlier run is caught, and a broken chain refuses every further append |
| 49 | PERSIST - two processes appending at the same time do not corrupt the chain |

### `tests/schedule.test.js` - 5 tests

Protects: the scheduler: firing at its time, queueing outside a grant, running once after downtime, reporting an interrupted run.

If disabled: a scheduled task could run twice, not at all, or block instead of queueing.

| # | Test |
| --- | --- |
| 50 | SCHEDULE - a task fires at its time with nobody at the keyboard, and says what it ran |
| 51 | SCHEDULE - a scheduled run queues the step outside its grant instead of blocking |
| 52 | SCHEDULE - a task whose time passed while the daemon was down runs once on the next start, and says so |
| 53 | SCHEDULE - a run interrupted by a dead daemon is reported, never silently repeated |
| 54 | SCHEDULE - register, list and remove survive the process, and a time is parsed rather than guessed |

### `tests/tools.test.js` - 12 tests

Protects: the tools: search parsing, SMTP for real, AUTH, STARTTLS, refusal, the offline default, the network seam.

If disabled: a tool could claim to have sent something it did not, or a secret could reach the ledger.

| # | Test |
| --- | --- |
| 55 | TOOLS - the DuckDuckGo parser reads a saved live page into titles, links and snippets |
| 56 | TOOLS - the live search asks DuckDuckGo and returns what the page held |
| 57 | TOOLS - a page with nothing parseable throws, and a page that says "no results" returns none |
| 58 | TOOLS - Brave sends the key in a header, maps its JSON, and never echoes the key back |
| 59 | TOOLS - the library default stays offline and the command line default is the live web |
| 60 | TOOLS - an Arabic subject is encoded, the body decodes back, and a newline cannot inject a header |
| 61 | TOOLS - email.send over real SMTP: the server receives the message and the ledger records it |
| 62 | TOOLS - SMTP AUTH PLAIN logs in for real and the password never reaches the result or the ledger |
| 63 | TOOLS - a recipient the server refuses fails the step and nothing is reported as sent |
| 64 | TOOLS - STARTTLS is taken when the server offers it, and the message goes over the encrypted channel |
| 65 | TOOLS - with no SMTP configured the message is written to outbox and the result says sent:false |
| 66 | TOOLS - the network seam is three files, and the core still reaches none of it |

### `tests/browser.test.js` - 9 tests

Protects: the browser build: one file, byte-identical hashes, a full task, the same refusals.

If disabled: the page could drift from the Node build, which is the whole claim of the browser port.

| # | Test |
| --- | --- |
| 67 | BROWSER - the page is one self-contained file and the bundle defines the core |
| 68 | BROWSER - its SHA-256 matches Node byte for byte, Arabic included, and its ids are random |
| 69 | BROWSER - a full task in the page: plan, gate, approval, execution, verified chain |
| 70 | BROWSER - a no at the gate stops the task and the refusal is in the chain |
| 71 | BROWSER - an edited capsule is refused, and another page kernel cannot mint for this one |
| 72 | BROWSER - the chain catches an edit to an earlier event, and refuses to grow on top of it |
| 73 | BROWSER - a grant survives a reload and covers a gated step without asking again |
| 74 | BROWSER - the mail tool writes the message and says sent:false, because a page has no socket |
| 75 | BROWSER - the bundle carries no Node built-in, and the bundler refuses one |

### `tests/hardening.test.js` - 6 tests

Protects: keys across processes, the clock guard, the anchor, OpenTimestamps.

If disabled: a key could be regenerated per process, or a rolled-back clock could extend a grant.

| # | Test |
| --- | --- |
| 76 | KEYS - one kernel key per workspace, kept across processes, with a stable fingerprint |
| 77 | KEYS - an export verifies against the published key, and a re-signed one does not |
| 78 | CLOCK - a device clock behind the highest time seen refuses the run, and normal runs advance it |
| 79 | ANCHOR - a record carries a block from a public chain, and the check catches a different chain |
| 80 | OTS - a digest is submitted to every calendar, and the proof is kept byte for byte |
| 81 | ANCHOR - the anchor is signed by the kernel, and records the highest time the workspace saw |

### `tests/relay.test.js` - 4 tests

Protects: the relay: allowlist, token, rate limit, real SMTP, the browser client.

If disabled: the relay could send to anyone, or the browser client could claim a transport it does not use.

| # | Test |
| --- | --- |
| 82 | RELAY - the allowlist is exact addresses and domains, and nothing else |
| 83 | RELAY - it refuses without a token, without an allowlist, and off the allowlist |
| 84 | RELAY - a good request is delivered over real SMTP, and the rate limit then stops the next one |
| 85 | RELAY - the browser mail client talks to it, and reports the relay as the transport |

### `tests/planner.test.js` - 8 tests

Protects: the scripted planner and the model planner, both behind the same gate.

If disabled: a model plan could skip the gate, or a risk level could be smuggled in a parameter.

| # | Test |
| --- | --- |
| 86 | PLANNER - with no key the scripted planner runs and the model endpoint is never touched |
| 87 | PLANNER - a model plan goes through the same gate over the real http transport, at the levels the table assigns |
| 88 | PLANNER - a model that claims R0 for a send is overruled by the risk table, and the claim is recorded |
| 89 | PLANNER - a risk level smuggled inside params is not a parameter: the step fails closed at R4 |
| 90 | PLANNER - a step whose parameters cannot be classified fails closed at the highest level |
| 91 | PLANNER - a model that answers with prose instead of a plan is refused and nothing runs |
| 92 | PLANNER - every registered tool is classified by the risk table, and R0 search can carry data in the query |
| 93 | PLANNER - classify() is the parameter-aware reading, and assess() still answers the tool question |

### `tests/defects.test.js` - 3 tests

Protects: three defects found in review: state clearing, a simulated send claiming verification, per-step verification level.

If disabled: those three would be free to come back.

| # | Test |
| --- | --- |
| 94 | DEFECT - clearing the state archives the chain, and the new chain names the head it continues from |
| 95 | DEFECT - a simulated send never reports V3 or above, and the report says it was not delivered |
| 96 | DEFECT - each step is verified at its own level, not at the plan's highest |

### `tests/taint.test.js` - 8 tests

Protects: provenance: where a value came from, and a destination chosen by a page being refused.

If disabled: a page could choose a recipient, which is the attack the demo exists to show.

| # | Test |
| --- | --- |
| 97 | TAINT - a value is classified by where it came from: the request, a tool result, or neither |
| 98 | TAINT - the destination fields are declared, and they are the ones that pick a recipient or a path |
| 99 | TAINT - traceSteps marks the field a page filled in, and names the tool it came from |
| 100 | TAINT - a page cannot choose the recipient: the run is refused and the address never leaves |
| 101 | TAINT - the model cannot vouch for its own values: a claimed source is dropped and the runtime decides |
| 102 | TAINT - the demo shows the mark: a body built from search results is flagged in the approval dialog, in both languages |
| 103 | TAINT - an address the user typed is not marked, and the run goes through the ordinary gate |
| 104 | TAINT - a tainted path is refused the same way as a tainted recipient |

### `tests/pricing.test.js` - 8 tests

Protects: the price file, decimal arithmetic, a price change as an R3 action, a quote keeping its version.

If disabled: a price could be changed without an approval, or two prices could be added with floating point.

| # | Test |
| --- | --- |
| 105 | PRICING - a price is a decimal string and adding them is exact |
| 106 | PRICING - a floating point number is refused, not quietly converted |
| 107 | PRICING - the file is one map of service to price, with a version and an effective date |
| 108 | PRICING - changing a price needs an explicit approval and writes old, new, who and when |
| 109 | PRICING - a price change is R3 in the risk table, and the registry carries the row |
| 110 | PRICING - a refused or non-owner change leaves the price alone and is recorded |
| 111 | PRICING - an existing quote keeps the price it was quoted at |
| 112 | PRICING - the Pi minimum amount is a config value with a TODO, not an invented number |

### `tests/ledger-gateway.test.js` - 3 tests

Protects: deletion reporting, the three policy decisions, every reachable failure code writing an incident.

If disabled: a refusal could return without a code or a reason, or a failure code could deny silently.

| # | Test |
| --- | --- |
| 113 | LEDGER - a deletion reports the first broken index, and of two edits the earliest is the one reported |
| 114 | POLICY - each of the three decisions carries a code and a non-empty reason, and the reason reaches the ledger |
| 115 | GATEWAY - every reachable failure code denies the call and writes a security incident naming that code |

### `tests/ledger-integrity.test.js` - 10 tests

Protects: the ledger against edits, deletions and rebuilds, with and without a checkpoint.

If disabled: an edited or deleted event could pass as a healthy chain.

| # | Test |
| --- | --- |
| 116 | LEDGER - an edit to the newest event stops the next append, and the ledger stays locked |
| 117 | LEDGER - a deleted last line is caught at the next append, before anything grows on top of it |
| 118 | LEDGER - verifyOnAppend full catches a middle edit that the tail check cannot see |
| 119 | LEDGER - an event longer than the tail window does not look like corruption |
| 120 | LEDGER - the append check stays quiet on a healthy chain, including after a reopen |
| 121 | LEDGER - a checkpoint catches a deleted tail, one event or three |
| 122 | LEDGER - a checkpoint catches a wiped ledger file, and appends stay refused |
| 123 | LEDGER - a chain rebuilt from scratch is caught by the checkpoint, not by its own hashes |
| 124 | LEDGER - without a checkpoint the result says it is not anchored |
| 125 | LEDGER - a checkpoint is refused on a chain that does not verify |

### `tests/checkpoint.test.js` - 5 tests

Protects: the automatic checkpoint: after N appends, on a close, off at 0, a failure that does not block or reset.

If disabled: the interval would be whatever a caller remembered to ask for. All five mutations were run and all five fail the matching test.

| # | Test |
| --- | --- |
| 126 | CHECKPOINT - one is written after exactly N appends, not before and not after |
| 127 | CHECKPOINT - a clean close writes one whatever the counter says |
| 128 | CHECKPOINT - 0 turns it off, for the appends and for the close |
| 129 | CHECKPOINT - a failed checkpoint does not block the append, and the failure is reported |
| 130 | CHECKPOINT - a failed checkpoint does not reset the counter, so the next append retries |

### `tests/gateway-write.test.js` - 4 tests

Protects: what happens when the ledger cannot be written: refuse, do not run, report EFFECT_UNRECORDED.

If disabled: an effect could happen with no record, silently.

| # | Test |
| --- | --- |
| 131 | GATEWAY - a refusal whose incident cannot be written still refuses, with LEDGER_UNAVAILABLE |
| 132 | GATEWAY - when the intent to run cannot be recorded, the tool does not run |
| 133 | GATEWAY - when the result cannot be recorded the effect is reported as EFFECT_UNRECORDED and spilled |
| 134 | LEDGER - a broken chain does not reconcile the spill file |

### `tests/gateway-restart.test.js` - 3 tests

Protects: a rebuilt gateway still refuses a used capsule and a repeated idempotency key.

If disabled: a restart would hand back single-use rights.

| # | Test |
| --- | --- |
| 135 | GATEWAY - a capsule cannot be used again after the gateway is rebuilt from the ledger |
| 136 | GATEWAY - a repeated idempotency key does not execute again after a rebuild |
| 137 | GATEWAY - a fresh chain recovers nothing and blocks nothing |

### `tests/grants-concurrency.test.js` - 11 tests

Protects: two real processes on one grants file: the spend, the lock, the stale break, pid reuse, EPERM, release on throw, atomic write.

If disabled: the double-spend from the Phase 1 report could return. Six mutations were run against this file in the T7 work and each was caught; `tools/mutations/run.js` now holds the ones that still match the code.

| # | Test |
| --- | --- |
| 138 | GRANTS - two processes cannot both spend a grant with capacity 1 |
| 139 | GRANTS - five processes racing for one use: exactly one spends |
| 140 | GRANTS - capacity 3 and five processes: exactly three spend |
| 141 | GRANTS - a lock left by a dead process is broken and the spend goes through |
| 142 | GRANTS - a lock held by a live process fails closed, and the refusal is in the ledger |
| 143 | GRANTS - a throw inside the critical section still releases the lock |
| 144 | GRANTS - a lock whose pid was reused is broken at the absolute bound |
| 145 | GRANTS - two processes break the same stale lock at once, and one spend survives |
| 146 | GRANTS - a pid owned by another user counts as alive |
| 147 | GRANTS - the browser port has a single-context lock and says so |
| 148 | GRANTS - a failed rename leaves the grants file as it was, not half written |

### `tests/queue-schedule-concurrency.test.js` - 6 tests

Protects: two real processes on the queue and on the schedule, and the lock fence.

If disabled: a queued item could run twice, an add could be lost, a due task could be claimed twice. Two mutations were run and both were caught.

| # | Test |
| --- | --- |
| 149 | QUEUE - two processes cannot both approve and run the same queued item |
| 150 | QUEUE - five processes adding at once keep all five entries |
| 151 | QUEUE - an entry is taken once, and the second take gets nothing |
| 152 | SCHEDULE - five daemons cannot both claim the same due task |
| 153 | LOCK - a holder whose lock was replaced sees it and does not release the new lock |
| 154 | SCHEDULE - five processes registering at once keep all five registrations |

### `tests/demo-engine.test.js` - 5 tests

Protects: the demo page: hashes match Node, capsules, the gateway, the chain.

If disabled: the demo could show something the core does not do.

| # | Test |
| --- | --- |
| 155 | DEMO-ENGINE - its SHA-256 and HMAC-SHA256 match Node exactly (including Arabic text) |
| 156 | DEMO-ENGINE - a capsule is not issued without the approval, and R4 is refused |
| 157 | DEMO-ENGINE - the gateway refuses a tampered, expired, revoked, out-of-scope or exhausted capsule |
| 158 | DEMO-ENGINE - the ledger chain verifies, and one edited record breaks it |
| 159 | DEMO-ENGINE - the demo page is one self-contained file with no network calls |

### `tests/docs-claims.test.js` - 3 tests

Protects: the READMEs do not carry a claim that is no longer true.

If disabled: a false claim could return to a README silently. All five forbidden phrases were reintroduced in turn and each failed the test.

| # | Test |
| --- | --- |
| 160 | DOCS - no README still claims a store or a boundary that no longer exists |
| 161 | DOCS - both READMEs say what tamper-evident detects and what it does not |
| 162 | DOCS - the uncovered list names the checkpoint beside the chain, not only its existence |

### `tests/structure.test.js` - 8 tests

Protects: boundaries, zero dependencies, no network at run time, the README instructions.

If disabled: an import could cross a boundary, a dependency could appear, or a network call could be added.

| # | Test |
| --- | --- |
| 163 | BOUNDARY - only authority-kernel reaches the signing key |
| 164 | BOUNDARY - the agent side (orchestrator, intent, planning) does not import the kernel, policy or risk engines |
| 165 | BOUNDARY - AOCS is not reachable from the orchestrator |
| 166 | BUILD - zero dependencies, no build step, plain node |
| 167 | BUILD - no network calls at run time |
| 168 | BUILD - Pi Network is not in Core v1 at all |
| 169 | DEMO - the single-file HTML demo exists and loads nothing from the network |
| 170 | README - the Arabic README explains how to run the tests and what the core does not do |

### `tests/runtime.test.js` - 5 tests

Protects: the core reaches no Node built-in directly, the crypto port is the only binding, the agent touches the filesystem in one place.

If disabled: the portability claim of the whole design would be false.

| # | Test |
| --- | --- |
| 171 | RUNTIME - the core reaches no Node built-in directly; the crypto port is the only binding |
| 172 | RUNTIME - the signing key and the crypto port are reachable from the places they should be, and nowhere else |
| 173 | RUNTIME - the agent layer touches the filesystem in one place, and the network only where it is meant to |
| 174 | RUNTIME - nothing in the core or the agent knows a blockchain exists |
| 175 | RUNTIME - the demo page still loads nothing from the network and the package stays dependency-free |

Total: 175 tests.
## 4. The honest limits, written as limits

These are properties the project does **not** have. They are not footnotes to a claim; they are the boundary of it. Each one is stated in both READMEs and, where a test can pin it, in a test.

1. **A tail deletion between the last checkpoint and now is invisible until the next checkpoint lands.** Then it is reported as a length mismatch, not as the deletion it was.
2. **A full chain rebuild is invisible when nothing is pinned outside the store.** A rebuilt chain hashes perfectly, and the checkpoint sits beside the chain in the same store, so whoever can rebuild the chain can rewrite the checkpoint to match. It only helps when the checkpoint, or the last hash, is anchored somewhere that writer cannot reach.
3. **Two tabs on the same browser storage are not protected from each other.** The browser port's lock is a single-context claim (`exclusiveLockSupport: 'single-context'`), which is honest about being one context and nothing more.
4. **A revocation can be lost against a concurrent grant creation.** Creating a grant and revoking one are separate writes to the grants file, and a revocation that lands between another process's read and its write can be overwritten by it.
5. **A hostile writer who can write the workspace defeats all of it.** The chain, the grants file, the queue, the schedule and the key are files there. Each is evidence of what happened; none is protection against someone who can write it.
6. **The file lock is not a mutex in the mathematical sense.** A file system gives no compare-and-swap on file content, so between a holder's last ownership check and its write there is a window of microseconds in which a break by another process could land. What is closed is the window that used to be the whole critical section. Closing the rest needs `fcntl`/`flock` (a native binding or a dependency) or a single writer process that owns the file.
7. **The kernel's private key is a file in the workspace.** `state/kernel-key.pem`, one per workspace, mode `0600`, shared by every process that runs the kernel; `tests/hardening.test.js` asserts the mode. It is not in memory and this packet previously said it was. The consequence is the one that matters: anyone who can read that file can forge capsules, which breaks INV-02 against them, and anyone who can write it can replace the identity of the workspace. No vault, no rotation, no hardware-backed signing.
8. **The chain is unkeyed.** Nothing signs an event individually; the evidence is the links, plus the checkpoint or an anchor.
9. **Provenance only refuses tool-derived values in destination fields.** `email.send.to`, `files.write.path`, `files.read.path` and `web.fetch.url` are refused when a tool supplied them. A tool-derived value inside a search *query*, or inside a message *body*, is marked in the approval dialog and is not refused. Under a standing grant with nobody at the keyboard there is no dialog to mark it in, so a page can influence the body of a message the agent sends on its own. That is a real hole and it is listed here rather than left to be discovered.
10. **A human decision is a signature now, and the signature is only as good as the machine.** Every kernel method that records one requires a statement signed with the human key enrolled for the workspace (`state/human-key.pem`, encrypted at rest with a passphrase, scrypt and AES-256-GCM): granting or refusing an approval at a level that needs one, registering or revoking a policy grant, granting or revoking a standing grant, revoking a capsule, issuing a capsule, and releasing an agent from quarantine. A hand-built `{ kind: 'human', userId }` object grants none of them, each method has a test for it, and the standing-grant-then-capsule-then-send chain is reproduced end to end as a test. There is one statement shape; no method takes either form. What the signature closes is forgery by claim, which is what a tool result, a model plan or a queue entry can produce. What it does not close is code executing inside the agent's own process, which can sign with a key it reads or skip the check. `docs/isolation-design.md` is the design for the process seam, and it is not built.
11. **Anchoring is not automatic.** The anchor and the OpenTimestamps proof are tools the owner runs (`./horus anchor`), not something the daemon does per append. A workspace that never runs them has a checkpoint and nothing outside its own store.

## 5. Not built, not verified

No hedging. If it is not on this list, it is either built and tested or it is not claimed.

**Not built**
- No service file, no supervision, no cron integration, no restart policy for the daemon.
- No backup, no replication, no second copy of the state.
- No distribution: no package, no installer, no release process, no versioned artifact.
- No billing, no invoice, no payment, no minimum amount (`piMinAmount` is `null` with a TODO).
- No Pi Network, no blockchain, no wallet in the core (a test fails if any appears).
- R4 is not implemented: refused by policy, no re-authentication behind it.
- AOCS is not a separate process: it is an object inside the same process, so the separation requirement is not met.
- Module boundaries are not isolation: JavaScript is not a sandbox, and the boundaries are enforced by structural tests and review. Concretely: the execution ticket in `src/_gateway-token.js` and the kernel's private key are reachable by `require()` from any module in the same Node process, so code running there with project access can mint a ticket or sign a capsule. `tests/structure.test.js` proves that no project file imports the ticket except the gateway and the registry; it does not prove that code outside the project cannot. Isolation would need a separate process or a separate key holder, and that is not built.
- The browser build has no relay, no live search without a CORS endpoint, and its mail writes a file instead of sending.
- The scripted planner is rules matching keywords, not understanding.

**Not verified**
- Pi Browser: untested. Nobody has opened the page there.
- Termux: untested. The suite has only run on Node 22 on Linux in this sandbox.
- The live DuckDuckGo search depends on someone else's HTML; a change there is a thrown error, not a quiet empty result. The test uses a saved live page.
- SMTP is exercised against a local server started by the test, not against a real mail provider.
- The independent review itself: not done. This packet exists so it can be.

## 6. What was actually run, with real output

### 6.1 The 40-run loop on the final commit

Forty consecutive runs of the full suite on the final tree, 180 tests, each written to its own file. No run skipped, none explained away.

```
passed: 180   failed: 0   in 9780ms
passed: 180   failed: 0   in 9947ms
passed: 180   failed: 0   in 9746ms
passed: 180   failed: 0   in 9773ms
passed: 180   failed: 0   in 9711ms
passed: 180   failed: 0   in 9646ms
passed: 180   failed: 0   in 10013ms
passed: 180   failed: 0   in 10070ms
passed: 180   failed: 0   in 9724ms
passed: 180   failed: 0   in 9750ms
passed: 180   failed: 0   in 9657ms
passed: 180   failed: 0   in 9763ms
passed: 180   failed: 0   in 9836ms
passed: 180   failed: 0   in 9756ms
passed: 180   failed: 0   in 9779ms
passed: 180   failed: 0   in 9813ms
passed: 180   failed: 0   in 9777ms
passed: 180   failed: 0   in 9726ms
passed: 180   failed: 0   in 9764ms
passed: 180   failed: 0   in 9776ms
passed: 180   failed: 0   in 9722ms
passed: 180   failed: 0   in 9926ms
passed: 180   failed: 0   in 9799ms
passed: 180   failed: 0   in 9802ms
passed: 180   failed: 0   in 9837ms
passed: 180   failed: 0   in 10299ms
passed: 180   failed: 0   in 10955ms
passed: 180   failed: 0   in 10704ms
passed: 180   failed: 0   in 9920ms
passed: 180   failed: 0   in 10716ms
passed: 180   failed: 0   in 9741ms
passed: 180   failed: 0   in 9902ms
passed: 180   failed: 0   in 10894ms
passed: 180   failed: 0   in 9897ms
passed: 180   failed: 0   in 10167ms
passed: 180   failed: 0   in 9700ms
passed: 180   failed: 0   in 9663ms
passed: 180   failed: 0   in 9727ms
passed: 180   failed: 0   in 9743ms
passed: 180   failed: 0   in 9715ms

grep -l "FAIL" /tmp/flaky/*.txt   -> no file
grep -l "all green" /tmp/flaky/*.txt | wc -l  -> 40
```

An earlier loop on `c5a075f`, the last code commit of the first build, was 40 runs of 175 tests, all clean. The two loops bracket the reviewer fixes.

### 6.2 Mutation checks, reproducible

The mutations are in the repository, not only in this document:

```
node tools/mutations/run.js            # all of them
node tools/mutations/run.js gw1 lock1  # one or two by id
```

Each entry is one exact string replaced in one file. The script aborts if the pattern does not occur exactly once, because a mutation that no longer matches the code is a check that quietly stopped checking, and it restores the file whatever the test does. `tools/mutations/run-one-test.js` runs one test file with a name filter.

Current result: **15 mutations, 14 killed, 1 survived**. The survivor is `lock3` (restore a displaced lock by `rename` instead of `link`): with the window now microseconds wide, no test in the suite lands inside it. It is reported as SURVIVED by the runner rather than removed from the list.

`tools/preflight.js` is a separate check from the suite. It looks at the workspace rather than at behaviour: no private key file outside the expected one, no provider headers or blobs in the tree, a simulated send reported as simulated and never as V4, a price change refused for a non-owner, an agent authority unable to clear the state, a refused approval clearing nothing, and an owner's clear archiving the old chain first. It prints one line per check and exits non-zero on any failure.

### 6.3 What was run and killed, by hand, before the runner existed

A mutation here means: change the production code so the behaviour under test is disabled, run the test, observe it fail, then revert. The mutation scripts abort unless the exact pattern occurs once.

| Mutation | Result |
| --- | --- |
| Grant spend without a lock | two processes both spend one use (test fails, 2 !== 1) |
| Grant spend without re-reading the file inside the lock | both spend (test fails) |
| Lock released outside a `finally` | a throw inside the section leaves the lock behind (test fails) |
| Stale lock never broken | a lock left by a dead process blocks every spend (test fails) |
| A live lock broken | a slow live holder loses its lock (test fails) |
| Grants file written without temp-and-rename | a reader sees half a file (test fails) |
| Lock fence always says "mine" | the holder writes and releases over a lock that was replaced (deterministic test fails: `true !== false`) |
| Queue writes without the lock (`createJsonState.update` unlocked) | 3 tests fail: queue approve runs twice, schedule claim 5 of 5, schedule registration 3 of 5 |
| `take()` without the status check | the same queued item runs twice (test fails, 2 !== 1) |
| Stale-lock restore deletes instead of putting back | daemons livelock stealing the lock from each other (test fails on a timeout) |
| Checkpoint counter reset on failure | test fails: `since` is 0 where it should be 2 |
| Checkpoint failure swallowed | test fails: the failure list is empty |
| Automatic checkpoint never fires | test fails: no checkpoint after N appends |
| Close-time checkpoint never fires | test fails: no checkpoint at close |
| `0` no longer turns checkpointing off | test fails: a checkpoint appears with the setting at 0 |
| Each of the five false README phrases reintroduced in turn | each one fails `DOCS - no README still claims a store or a boundary that no longer exists` |

Two mutations did **not** kill a test, and both are reported rather than hidden:
- Removing the content comparison in the grants stale-lock break was not caught deterministically (8 attempts, all green). The race needs one process to land a rename inside another's ~50 microsecond window. The older test does catch it occasionally: it caught the real bug once in 10 suite runs. The test that was written to catch it deterministically did not bite under mutation, so it was removed rather than kept as assurance.
- Making the browser port claim a cross-process lock: the browser test asserts the string `single-context`, so the claim is pinned, but no test can exercise two real tabs.

## 7. The diff and the commits

- The complete diff of the branch against `main`: `horus-t7-full.diff`, produced by `git diff main..t7-followup`.
- The lock-only diff requested for review: `horus-t7-lock.diff`, produced by `git diff main -- src/kernel.js agent/persistence.js agent/storage.node.js agent/storage.browser.js tests/grants-concurrency.test.js`.

Both files were generated against the tip at the time this packet was committed. Regenerate them from your own clone rather than trusting a line count written here: a diff that does not match the branch you cloned is worth less than no diff.

Commits on `t7-followup` (oldest first), one line each:

| Commit | What it does |
| --- | --- |
| `0d59cba` | tests: compare the reason text, the incident fields and the chain links |
| `0695a8f` | ledger: check the tail before every append, and lock on a mismatch |
| `4c12e5d` | gateway: record the intent before the tool runs, and say when the record fails |
| `7f6cbd1` | gateway: rebuild uses, nonces and idempotency keys from the ledger |
| `0bb9f1d` | ledger: a checkpoint, so a deleted tail and a wipe are visible |
| `f87a6c9` | docs: say what tamper-evident means, and what a failed ledger write does |
| `bc1f8cf` | grants: spend capacity inside one lock, so two processes cannot spend one use |
| `433cc37` | lock the queue, and fix the schedule's stale-lock break |
| `0333fb6` | close the five-simultaneous-break window in the lock |
| `ac5c0ff` | checkpoint the chain on its own, every N appends and on a clean close |
| `c5a075f` | make the claims honest, and keep them that way with a test |
| `4592725` | the test counts in both READMEs were stale (133, now 175) and the four new test groups are listed; this packet is added as `docs/review-packet.md` |
| the branch tip | this packet's own commit: it names the code commit above and stops printing diff line counts that can go stale. Documentation only, like the one before it |

`main` is `8d5c611` and has not been touched.

## 8. How to review this in an hour

1. Run the four commands in section 1. You should see 175 passed, 0 failed.
2. Read `README.md` section "What is not covered, in one place" and section 4 here. If any claim elsewhere contradicts them, that is a finding.
3. Pick three rows from section 2, find the named test in `tests/`, and read it. A claim whose test does not test the claim is the most valuable finding you can report.
4. Read `agent/storage.node.js` `withLock` and `agent/persistence.js` `withLock`/`breakLock` with limit 6 in section 4 in hand: the code is written to the limit, not past it.
5. Try to make a queued item run twice (`tests/queue-schedule-concurrency.test.js` shows the shape). If you can, the lock is wrong.
