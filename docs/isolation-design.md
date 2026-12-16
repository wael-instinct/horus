# Process isolation of the authority kernel

A design note, not a change. Nothing in `src/` or `agent/` is touched by writing it. Every claim
about the current code cites file and line at the state of branch `t8-hardening`, commit `766b200`.

Read the last section first if you only have a minute: it says what this design does not fix, and
two places where the answer is yours to make and not mine.

---

## 1. What is true today

The kernel, the gateway, the registry, the tools and the ledger all run in one node process. The
kernel holds the only signing key:

- `src/kernel.js:61` - `const privateKey = keys.privateKey; // closure only - never on the returned object`
- `src/kernel.js:993` - `function sign(body) { return port.sign(canonical(body), privateKey); }`
- the key file is `state/kernel-key.pem`, written mode `0600` (`agent/keys-store.js:27`, `agent/keys-store.js:92`)

The gateway presents an in-process symbol to run a tool:

- `src/registry.js:34` - the symbol lives in the registry closure
- `src/registry.js:136` - `execute()` refuses anything whose `token` is not that symbol
- `src/gateway.js:359-360` - a gateway that was never handed a minter cannot present a ticket, so the call fails as `TOOL_ERROR` with `ok:false` instead of running unguarded
- `src/registry.js:162` - `bindGateway()` hands the minter over once and `ticketMinter()` answers `null` afterwards

That is a speed bump, not a boundary, and the code says so. Any code in the process can build its
own registry, bind its own gateway, and run a tool (`tests/review-fixes.test.js`, the test named
`BOUNDARY - after the gateway is bound, nothing on the registry mints a working ticket`, asserts the
part that holds and the comment in `src/registry.js:144-155` states the part that does not).

Human authority is an object literal:

- `src/kernel.js:98-99` - `requireHuman` accepts `authority.kind === 'human' && authority.userId === userId`
- `src/kernel.js:118` - `grantApproval` is gated by that check and nothing else
- `agent/agent.js:354` - the terminal prompt returns a boolean
- `agent/agent.js:358-366` - the agent process then calls `grantApproval` itself

The ledger is a hash chain on disk:

- `src/ledger.js:48` - `computeHash`, `src/ledger.js:70` - `verifyEvents`
- `agent/persistence.js:28` - `statePaths`, which is where `ledger.jsonl`, `approvals.json`, `grants.json` and `gateway.json` live

So today: one process, one key, one lock file family, and every check is a check the same process
could skip if it wanted to. The review that produced this note found four ways to skip them; three
are closed, the fourth (whoever builds the registry builds a gateway) is what this document is about.

---

## 2. The seam: what moves, what stays

The principle: the authority process holds every key and every decision; the agent process holds
none, and can only ask.

| Component | Moves to the authority process | Stays in the agent process | Why |
| --- | --- | --- | --- |
| `src/kernel.js` (1251 lines) | yes | | It is the key holder and every decision it makes is a signature or a refusal. If it stays, nothing else in this document means anything. |
| `src/policy.js`, `src/risk.js`, `src/risk-rules.js`, `src/contracts.js` | yes | | The risk table is the thing being enforced (`src/contracts.js:6-14`). Left in the agent, the agent classifies its own step as R0 and the kernel agrees, because the kernel is told what the step is worth. |
| `src/ledger.js` | yes | | The chain must be appendable but not rewritable by the party being audited. The gateway keeps no chain of its own; it sends events. |
| `src/aocs.js` | yes | | It reads the chain (`src/aocs.js:28`) and calls `setAgentState` to quarantine. Both are authority-side. |
| `src/canonical.js`, `src/scope.js`, `src/provenance.js` | yes | | Needed by the kernel for signing and for parameter scope checks. The agent does not need them if it never hashes or checks anything itself. |
| `src/registry.js` + `agent/tools.js` | | yes | The tools are the work: files, mail, web search. They run where the files are. |
| `src/gateway.js` | | yes, as a client | It is the enforcement point at execution time, and it is in the agent process by definition. It loses the kernel object and keeps only a client. |
| `src/verification.js` | partly | mostly | See the note below. |
| `src/intent.js`, `src/planner.js`, `agent/queue.js`, `agent/schedule.js` | | yes | Drafting a plan and remembering a task are not authority. What the plan may *do* is decided elsewhere. |

Verification is the one honest split. `src/verification.js:40-83` runs V1 (formal shape), V2 (data
validity), V3 (independent source) and V4 (security review). V3 and V4 inspect the *result* of a
tool that ran in the agent process, so the authority process can only ever record the agent's claim
about them. What the authority can check itself it should: the secret scan over the params (today
`src/gateway.js`, SECRET_IN_PARAMS, before the effect), the capsule signature, the use count, the
ledger consistency. The rest stays with the gateway and is labelled in the chain as the gateway's
verdict, not the authority's. Writing it any other way would be a claim the code cannot keep.

---

## 3. The protocol

Transport: a unix domain socket at `state/horusd.sock`, created by the authority process, mode
`0600`. Node's built-in `net`, nothing else. On Windows this would need a named pipe; the project
does not target Windows today (README, "runs on Termux"), and if that changes it is one more
transport behind the same interface.

Framing: one frame is a 4-byte big-endian length followed by UTF-8 JSON. One request per frame, one
response per frame, both carrying the same `id` (16 random bytes, hex). A frame longer than 1 MB is
refused and the connection is closed: nothing the protocol carries is that large.

Requests, agent to authority. Nothing else is accepted; an unknown `op` is refused, not ignored.

| op | payload | answer | why it crosses |
| --- | --- | --- | --- |
| `assess` | taskId, steps, provenance | assessments, decision | classification is authority-side |
| `authorize` | taskId, agentId, steps, provenance, capability | capsule, or a refusal with the missing list | only the kernel signs capsules |
| `permit` | capsuleId, action, paramsHash | a single-use permit (section 5) | the execution-time ticket |
| `append` | event (type, taskId, data) | seq, hash | the chain is authority-side |
| `chain` | from seq | events | read-only views, AOCS output, `verify-ledger` |
| `state` | agentId | state | read |
| `revoke` | capsuleId, reason, humanCredential | ok | revocation is a human act |
| `approvals` | none | the pending list, read-only | what the human is being asked to approve |

Direction of initiation: only the agent asks. The authority never sends unsolicited messages to the
agent, because an unsolicited message the agent can ignore is not a control. The one place the
authority reaches out is to the human, and it does that on its own channel (section 4 of
`authority-option-c.md`), not through the agent.

What a caller cannot ask for, by construction:

- the private key, or a signature over bytes it chose (only `authorize` and `permit` produce
  signatures, and only over bodies the authority builds itself);
- an approval consume without params (the kernel refuses that since `b77f02f`);
- rewriting or truncating the chain (`append` takes an event, never a sequence number or a file);
- setting an agent's state to `ACTIVE` without a human credential (`src/kernel.js:1176`).

Failure behaviour, which matters more than the happy path:

- **Timeout.** Every request has a deadline: 2 s for `assess`, `permit`, `append`; 5 s for
  `authorize` and anything that can block on a human. No answer by the deadline is a refusal at the
  caller: no permit, no execution, `AUTHORITY_UNAVAILABLE`, recorded locally and reported to the
  human. Fail closed is the only acceptable default here; a gateway that executes while the
  authority is unreachable is a gateway with no authority.
- **Half-written reply.** Framing makes it detectable: a short read is discarded and the request is
  retried once with the same `id`. The authority keeps the last 256 responses keyed by `id`, so the
  retry returns the same answer instead of spending a second approval. Without that cache, a retry
  after a lost reply would double-spend, which is exactly the failure `agent/persistence.js:778`
  (the state transaction) was built to prevent inside one process.
- **Authority crash.** Permits are short-lived (section 5) and die with it. On restart the authority
  reloads its state from the same files it writes now; a permit signed before the crash cannot be
  honoured after it unless it is still within its TTL and the authority can see its nonce, so the
  nonce list is on disk, not in memory.
- **Agent crash.** The authority already has `tool.started` if the effect may have happened, which
  is what the recovery path reads today (`src/gateway.js:337`, `:388`). A crashed agent leaves
  permits to expire.

---

## 4. The key

Today the key is a file the agent process can read, because it is the same user:
`agent/keys-store.js:27` and `:92`. Moving the kernel to a second process does not change that by
itself. Two options, and the difference between them is the whole point:

**(a) A second OS user.** The authority process runs as user `horusd`, the key file is mode `0400`
owned by `horusd`, the socket is `0600` and the agent user is in no group that can read it. This
works on a normal Linux box. It does not work on Termux or on an Android device: the app is one uid,
and `proot` gives the illusion of users inside one real one. So on the phone the isolation is
against *code*, not against a person with a shell in the same uid.

**(b) The key never touches the disk.** Generated inside the authority process at start, held in
memory, gone when it exits. Then no file permission matters. The cost is real: capsules, permits and
attestations signed before a restart cannot be extended, and `attest` (`src/kernel.js:730`) becomes
"this boot" rather than "this workspace". The public key can still be persisted, so old signatures
remain verifiable; what is lost is the ability to sign new ones under the same identity.

My recommendation, and it is a recommendation, not a finding: (b) for the default, with (a) as an
option for a server install. The kernel key signs short-lived things. Its continuity across restarts
buys less than its unreadability, and (b) is the only version that is true on Termux.

---

## 5. The ticket

The in-process symbol goes away. What replaces it is a permit the authority signs, and the registry
verifies with a public key it holds:

```
permit = {
  permitId,          // random, single use
  capsuleId,         // the capsule it spends a use of
  action,
  paramsHash,        // sha256(canonical(params))
  useIndex,          // which use of the capsule this is
  issuedAt, expiresAt,   // 30 seconds
  signature          // kernel key over the canonical body
}
```

The registry checks five things before it runs a handler: the signature verifies against the
authority's public key; the permit has not expired; `action` and `paramsHash` match the call it is
about to make; `permitId` has not been seen before (a bounded set, since permits are short-lived);
`useIndex` is the next one for that capsule.

**The new bypass, named before someone finds it.** A permit is verified inside the agent process, so
a compromised agent can:

1. **Replay a permit** for the same action and params inside its 30 seconds. The seen-set closes the
   ordinary case; two threads racing the same permitId would need a lock, and the lock is in the
   same process the attacker controls. Bound, not closed.
2. **Skip the registry entirely.** The tool handlers are in the agent process
   (`agent/tools.js:233` builds the registry and registers them). Code that can call a handler does
   not need a permit. The permit makes a *plausible-looking* call expensive; it does not make a
   direct one impossible.
3. **Call `execute` with a permit it minted itself** only if it has the kernel key, which is the
   thing the isolation removes.

Point 2 is the honest limit of this whole document: authority isolation protects the *decision* and
the *record*, not the *tools*. Moving the tools out as well means every file, mail and search call
becomes an RPC to a worker, which is a different project with a different cost (every tool becomes
async across a process boundary, and the workspace files have to be owned by the worker).

---

## 6. Cost

Files:

- new: `src/authority/server.js` (~250 lines), `src/authority/client.js` (~150), `src/authority/protocol.js` (~80), `bin/horusd` (~40).
- moved, not rewritten: `src/kernel.js`, `src/policy.js`, `src/risk.js`, `src/risk-rules.js`, `src/contracts.js`, `src/ledger.js`, `src/aocs.js`, `src/canonical.js`, `src/scope.js`, `src/provenance.js` - about 2,400 lines that change their address, not their content.
- `src/pipeline.js` (250 lines) stops being the composition root and becomes the client's setup.

Call sites that become async and can now fail with `AUTHORITY_UNAVAILABLE`:

- `agent/agent.js` 5, `src/gateway.js` 4, `src/aocs.js` 4, `src/pipeline.js` 3, `src/cli-demo.js` 2, `agent/cli.js` 2, `agent/daemon.js` 1. Twenty-one sites.
- plus 137 `kernel.*` calls across 18 of the 28 test files.

Tests: `createHarness()` (`tests/harness.js:85`) builds everything synchronously, so the shape of
the suite changes, not just its assertions. My estimate, and it is an estimate: 60 to 80 of the 229
tests need touching, and about 20 of them are about the process boundary itself (the concurrency
tests that spawn `tests/fixtures/worker.js` already are). The 229 green tests do not survive
untouched; saying otherwise would be a guess dressed as a plan.

Zero dependencies: survives. `net`, `crypto`, `fs`, `child_process` are all built-ins. Nothing in
this design needs npm.

Termux and a 2 GB machine: survives. The daemon is the same code plus a socket; the memory cost is a
second node process, roughly 40-60 MB resident for this codebase (a guess: I did not measure it). A phone that runs the agent today
runs the daemon next to it.

**The browser build does not survive.** `tools/bundle.js:33-36` refuses `net` and `child_process`,
and `docs/horus-browser.html` is generated from the same sources by `node tools/bundle.js`. A page
cannot spawn a daemon. So the browser build keeps an in-process kernel, which means the codebase has
two authority modes, and a mode switch is a bypass the moment the agent can choose the mode.

That is not a detail to design around later. It is the decision in section 8.

---

## 7. What this does not fix

In one list, and each line is something I would have to be dishonest to leave out:

1. **Tools still run in the agent process.** A compromised agent can call a handler directly and
   never ask for a permit. The permit raises the cost of a plausible call, not of a direct one.
2. **A same-uid attacker on Termux or Android can still read the key** unless the key is memory-only
   (section 4b). There is no second uid on a phone.
3. **The human is still a boolean in the CLI** until option C lands. Isolating the kernel does not
   make `{kind:'human'}` a credential; it makes the check happen in a process the agent cannot
   patch, which is necessary but not sufficient.
4. **The workspace files are shared.** The agent writes the report; the authority records that it
   was allowed. Nothing here stops the agent writing a different report than the one it was
   authorized to write, if the tool is filesystem write. Scope checks reduce this to "the paths it
   was allowed to touch".
5. **The queue, the schedule and the daemon still fire unattended** on standing grants. Isolation
   changes who decides, not whether someone is watching.
6. **It does not make the audit chain tamper-proof against someone with disk access.** It makes it
   tamper-*evident* to whoever holds the head hash, which is the property it has today
   (`src/ledger.js:70`).

---

## 8. Where the decision is yours, not mine

**One: the browser build.** Keep it as a demo with an in-process kernel, or drop it. If it stays,
the repo ships two authority modes and the in-process one has to be named as a demo everywhere,
including in the page itself. I do not think that is a technical question; it is what you want the
project to be.

**Two: key persistence against key unreadability** (section 4). A key that survives restart is a
file something can read. A key that cannot be read does not survive restart. On a server the second
OS user gives you both; on the phone you cannot have both. Pick one, and the design follows.

**Three, smaller: does anything the tools do move out?** If no, the permit is a guard against a
plausible-looking call and the document should say so in the README rather than in a footnote. If
yes, that is a bigger project than this one and should be its own note.

If you want my read: build the seam, take 4(b), keep the browser page as a labelled demo, and leave
the tools where they are. That is the version that is honest about what it buys.

---

## 9. As built, stage 1: two corrections to this document

Both were found by the structural tests the moment the code existed, which is the point of having
them.

**The files are in `authority/`, not `src/authority/`.** `src/` is the runtime-agnostic core: no node
built-in, no `Buffer`, no `process`, and one socket-free zone that the runtime tests enforce. A unix
socket, `net` and `fs` are runtime, so the transport lives in a runtime layer beside `agent/`. The
test that names every file opening a socket now scans `authority/` as well, and it names three:
`agent/mailer.smtp.js`, `authority/client.js`, `authority/server.js`.

**The op table was missing `approve` and `reject`.** Section 3 lists `assess`, `authorize`, `permit`,
`append`, `chain`, `state`, `revoke`, `approvals`. With the kernel in the agent process the gate
writes the approval itself, so nothing was missing. With the kernel out of the process there is no
way to record a human's answer, and every R2+ step would be unauthorizable: the plan is assessed,
the approval can never exist, `authorize` refuses for ever. Both ops carry the statement, and the
kernel verifies it on the authority side exactly as it does in-process, so an agent that asks the
authority to approve still gets nothing without a signature.
