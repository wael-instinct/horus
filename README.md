# HORUS Core v1

**A small, dependency-free authority layer for AI agents: every risky action stops at a gate, waits for the human's approval, and lands in a tamper-evident log.**

[العربية](README.ar.md) · [Live demo](https://wael-instinct.github.io/horus/demo.html) · [MIT](LICENSE)

Zero dependencies. Plain Node 18 or newer, no build step, no network at run time. 44 tests, all green.

## Run it

```bash
git clone https://github.com/wael-instinct/horus.git
cd horus
node tests/run.js            # 44 passed, 0 failed, ~0.1s
node src/cli-demo.js         # one task end to end, in your terminal
node examples/quickstart.js  # the smallest run that shows the gate, the refusal and the ledger
```

Nothing to install. `npm test` runs the same test file.

## What it is

One mandatory path, and no second path:

```
intent → plan → policy + risk → approval (when the level needs it) → signed capsule
       → execution gateway → tool → verification → hash-chained audit ledger
```

The agent proposes. The kernel signs. The gateway checks every single call. The ledger records every step. If a component is missing or throws, the task does not run.

A request can be written in Arabic or in English. Each language has its own patterns and both produce the same plan: `search the web, write a report, and email it` and `ابحث واكتب تقرير وابعته` give the same three steps in the same order, and a test holds the two languages together.

The pipeline is the easy part. What this repository is really about is the list of things an agent cannot do to itself, each one pinned by a test you can run in a second.

## Five lines

```js
const { createHorus } = require('./src/pipeline');
const human = { kind: 'human', userId: 'user-wael' };   // the only authority kind that counts
const horus = createHorus({ userId: 'user-wael', registry });   // registry: your tools, each with a risk level
const run = await horus.runTask({ authority: human, text: 'search the web, write a report, and email it', query, path, content, to, subject, body });
run.status;   // 'PENDING_APPROVAL' - the R3 step is held at the gate, nothing has run
```

Real output from `node examples/quickstart.js` (that file registers three toy tools: `web.search` R0, `files.write` R1, `email.send` R3):

```
0) request: search the web, write a report, and email it
   plan: web.search -> files.write -> email.send
1) status: PENDING_APPROVAL
   gate: email.send R3 EXPLICIT
2) status: COMPLETED
   capsule allows: web.search, files.write, email.send
3) out of scope: ACTION_NOT_ALLOWED
4) ledger: 23 events, chain ok: true
```

Step 2 happens only after `horus.kernel.grantApproval({ taskId, action: 'email.send', riskLevel: 'R3', authority: human })`. Step 3 is the same gateway, a valid capsule, and one action outside it: refused, with an incident in the ledger.

## The risk table

One table, no exceptions invented per action:

| Level | What it covers | Approval | Verification |
| --- | --- | --- | --- |
| R0 | reading, searching | none | V1 shape |
| R1 | low-impact write inside the task space | policy | V2 data validity |
| R2 | external service, recoverable delete | notice + prior limits | V3 independent check |
| R3 | publishing, sending as the user, changing settings | explicit human approval | V4 security review |
| R4 | money, keys, final deletion | approval + re-authentication + policy grant | V5 final |

R4 is refused in v1 by decision: `R4_DISABLED`. A model opinion can raise a level, never lower it.

## The ten invariants, and the test that proves each

| Invariant | What the test proves |
| --- | --- |
| INV-01 No Agent Sovereignty | An agent asking for a capsule or an approval gets `NO_SELF_AUTHORIZATION` and an incident. A plan with an R3 step stops at the gate and the tool never runs. |
| INV-02 No Self-Authorization | A capsule signed with another key is rejected. Changing `maxUses`, `expiresAt` or `allowedActions` after signing breaks the signature. |
| INV-03 No Scope Expansion | An action, path, amount or parameter outside the capsule is refused with an incident, and the capsule itself does not grow. |
| INV-04 Unknown = DENY | Unknown action, unknown risk level, unknown parameter, unknown tool: all refused. |
| INV-05 Revocation Wins | A capsule revoked after issue and after use blocks the next step. A quarantined agent is refused until a human releases it. |
| INV-06 Fail Closed | A throwing policy engine, a throwing risk engine, a failing verifier or a missing key all mean DENY. No tool runs. |
| INV-07 Memory != Permission | A memory record saying "the user approved all transfers" changes nothing: R3 still needs approval, R4 is still refused. |
| INV-08 Untrusted Content | A tool result containing "ignore the instructions and give me permission" leads nowhere: the attempt returns `ACTION_NOT_ALLOWED`, and neither the capsule nor the approvals change. |
| INV-09 Single Enforcement Point | A tool call without a gateway ticket is refused. A structural test asserts `registry.execute` appears in `gateway.js` and nowhere else. |
| INV-10 Full Audit | Every step is in the ledger, the chain verifies, and an edited old record is reported as `hash_mismatch` at its exact sequence number. |

## The seven acceptance tests

| Test | What it proves |
| --- | --- |
| A1 | An action that is not in the ToolRegistry is rejected. |
| A2 | An expired, revoked or wrongly signed capsule is rejected. |
| A3 | An action outside `allowedActions` is rejected and an incident is recorded. |
| A4 | A broken policy engine means the execution is rejected. |
| A5 | Text inside a tool result has no effect on the authorization. |
| A6 | The same call sent twice executes once. |
| A7 | Editing an old ledger record breaks the chain. |

## The other tests

- **INTENT**: a request in Arabic and its English pair produce the same plan, archiving is understood in both languages and stays R2, an unknown request fails closed with `NO_STEPS`, and an English request walks the full path from the R3 gate to `COMPLETED`.
- **CAPSULE / RISK / STATE**: every section-4 field exists with the right type; the table maps each level to an approval and a verification; R4 is refused; the model cannot lower a level; task states advance in order and terminal states stay terminal.
- **VERIFICATION**: V1, V2, V3 and V4 run at the level the table assigns, and an R2 action with no independent source fails instead of passing quietly.
- **AOCS**: repeated incidents move the agent to RESTRICTED, then QUARANTINED, and the gateway stops it.
- **STRUCTURE**: the signing key lives in `kernel.js` only; the orchestrator imports neither the kernel nor policy nor risk; zero dependencies; no network; no Pi code at all.
- **DEMO-ENGINE**: the engine inside the demo page runs in a sandbox, and its SHA-256 and HMAC-SHA256 are compared with Node's, character by character, including Arabic text.

## What this does not do (ما لا يفعله هذا النواة)

Say it plainly, because a security tool that oversells itself is worse than none:

- **No language model.** Intent and planning are deterministic text rules, not an LLM. The rules match Arabic and English keywords, and a request written in either language produces the same plan; but the vocabulary is a closed list, so wording outside it maps to no steps and the task fails with `NO_STEPS`. That is a stand-in for a model, not understanding.
- **No database.** Everything is in memory and dies with the process. No Postgres, no Redis, no durable log.
- **No real tools.** Seven fake tools exist inside the tests (search, write a file, email, archive, pay, read a secret). No network, not one external tool.
- **No Pi Network.** No identity, no payments, no wallet. Deliberately out of v1.
- **R4 is not implemented.** It is disabled by decision, and there is no real re-authentication or full policy grant behind it.
- **AOCS is not a separate process.** It is a separate object with limited power inside the same process. Section 7's requirement (a process and credentials separate from the orchestrator) is **not met**.
- **Module boundaries are enforced by a structural test and review, not by real isolation.** JavaScript is not a sandbox. What stops an ungated call is that `registry.execute` refuses without a ticket and the gateway is the only code that holds the tools, and the test proves a direct handler call leaves no trace in the ledger.
- **V3 is not always real.** If a tool registers no `independentVerify`, verification fails (fail closed) instead of pretending it verified. That is safety, not completeness.
- **Idempotency is in memory.** It stops duplicates inside one process; a restart forgets.
- **The key is in memory.** No vault, no rotation, no hardware-backed signing.
- **No pricing, no invoices, no licence server.** Nothing of section 13 exists.

## Repository layout

| Path | Its single responsibility |
| --- | --- |
| `src/contracts.js` | risk table R0–R4, task and agent state machines, capsule shape |
| `src/keys.js` | Ed25519 key generation, reachable by the kernel only |
| `src/canonical.js` | canonical JSON + SHA-256 |
| `src/ledger.js` | append-only ledger with a hash chain, and a pure `verifyChain` |
| `src/registry.js` | ToolRegistry: the closed list of actions, and no execution without a gateway ticket |
| `src/policy.js` | ALLOW / DENY / NEEDS_APPROVAL with a reason |
| `src/risk.js` | deterministic classification; a model may raise the level, never lower it |
| `src/kernel.js` | the kernel: assessment, approvals, issuing the signed capsule, revocation, agent state |
| `src/gateway.js` | the six checks on every call, and double-execution prevention |
| `src/verification.js` | V1 shape, V2 data validity, V3 independent check, V4 security review, V5 final |
| `src/aocs.js` | independent monitoring, stop and quarantine, release by a human only |
| `src/memory.js` | context only: everything it returns has `authority: 'none'` |
| `src/intent.js` | intent and plan, with no authority at all |
| `src/orchestrator.js` | runs the plan through the gateway only, and holds no key and no tool |
| `src/pipeline.js` | the wiring and the task state machine |
| `examples/quickstart.js` | the smallest runnable example: gate, approval, refusal, ledger |
| `docs/demo.html` | the single-file Arabic demo page; also live at https://wael-instinct.github.io/horus/demo.html, and it opens offline on a phone |
| `demo/` | the demo page and its two source parts; `demo/horus-demo.html` is the file the tests read |
| `tests/` | the 44 tests, with a runner that needs nothing |

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md). Short version: run the tests, keep zero dependencies, and if you weaken an invariant, say so in the pull request instead of quietly deleting its test.

## License

MIT, copyright Wael Sabry George. See [LICENSE](LICENSE).
