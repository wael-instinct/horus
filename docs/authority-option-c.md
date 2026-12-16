# Option C: human authority as a separate signing process

A design note, not a change. No code, no branch, no test edits. Every claim about the current code
cites file and line at branch `t8-hardening`, commit `766b200`.

This builds on `docs/authority-credential.md`, which named three shapes A, B and C. This note is
only C, written concretely enough to cost it, and it answers the question that note left open:
whether C is its own job or the same job as process isolation.

---

## 1. What a human approval is today

Four facts, and together they are the whole problem:

- `src/kernel.js:98-99` - the check is `authority.kind === 'human' && authority.userId === userId`.
  An object literal passes. Nothing in it is a secret, nothing is signed, and it is not bound to a
  person.
- `agent/agent.js:354` - the terminal prompt returns a boolean. It is not a credential.
- `agent/agent.js:358-366` - the agent process then calls `grantApproval` itself, with that boolean
  as its reason and its own `authority` object.
- `agent/agent.js:641-648` - the queue path does the same, with `channel: 'queue'`.

So "the human approved this" currently means "a function in the agent process returned true, and the
same process then told the kernel so". The review's proof of concept two lines built the human object
by hand and got an R3 approval. That is not a bug in a check; it is the check.

---

## 2. What C is

A key pair the human holds, and a kernel that will not record an approval without a signature it can
verify against the human's public key.

The crypto is already there and needs no dependency: `src/adapters/crypto.node.js:25-27` generates
ed25519 pairs through `crypto.generateKeyPairSync`, `:35-37` reads a public key back from PEM, and the
port already signs and verifies (`src/crypto-port.js`, `docs/runtime-port.md`). What is missing is
not cryptography. It is that nothing today asks the human to sign anything.

An approval becomes a signed statement:

```
statement = {
  v: 1,
  userId,            // who is signing
  taskId,            // which task
  action,            // which action
  riskLevel,         // the level the authority classified, not the caller's claim
  paramsHash,        // sha256(canonical(params)) as the authority computed it
  policyVersion,     // the constitution in force
  nonce,             // random, single use
  issuedAt, expiresAt,   // 5 minutes
  decision: 'approve' | 'deny'
}
signature = sign(canonical(statement), humanPrivateKey)
```

`grantApproval` accepts a statement instead of an authority object, and verifies, in this order:

1. the signature against the human public key enrolled for this workspace;
2. `expiresAt` is in the future and `issuedAt` is not in the future;
3. the nonce has not been used (a set on disk, in the same transaction as the approval record);
4. `paramsHash` equals `sha256(canonical(params))` for the params the kernel was handed;
5. `taskId`, `action` and `riskLevel` match the step being authorized;
6. `policyVersion` matches the constitution the kernel is running.

Any one of those failing is a refusal, and the refusal is an incident in the chain, as
`NO_SELF_AUTHORIZATION` is today (`src/kernel.js:102`).

---

## 3. What binds the signature to the exact params, and what stops a replay

Binding is `paramsHash` inside the signed body plus check 4 above: the kernel recomputes the hash
from the params it is about to authorize. The human signed a digest of the exact bytes; a different
call under the same approval fails the comparison. This is the same binding the kernel already does
for approvals since `b77f02f` (an approval that does not name its params is refused), so the human
signature slots into a check that exists.

Replay is stopped by three things at once, and each covers a different hole:

- **nonce, single use, stored on disk**: the second use fails check 3, including from a second
  process. It is written in the same transaction that records the approval (`agent/persistence.js:778`,
  the state transaction), so a crash cannot spend it twice.
- **expiry**: five minutes bounds how long a captured statement is worth anything. Short enough to
  matter, long enough that a person can read what they are signing.
- **taskId, action and riskLevel in the body**: a statement cannot be moved to another task or
  replayed against a different action, even inside its lifetime.

What is not stopped: a statement signed for a *different* step of the same task is a different
statement, so it cannot be reused, but nothing stops a human from signing the same params twice.

---

## 4. What the human actually does

Two flows. The terminal one is buildable now; the phone one is the same protocol with a different
signer.

**Terminal, at the machine.**

1. The agent reaches an R3 step and prints the gate, as it does today
   (`agent/agent.js:351-353`), including the six-character code the authority computed from
   `paramsHash` and the nonce.
2. The human runs `horus approve` in another terminal. It connects to the authority socket, not to
   the agent, and asks for the pending challenge.
3. The authority prints what will be signed: the action, the recipient, the subject, the body hash,
   the amount if there is one, the risk level, and the same six characters.
4. The human compares the six characters with the gate the agent printed. If they differ, the agent
   is showing something other than what it asked to sign, and the answer is no. This is the cheapest
   defence against the obvious attack and it costs one line on each screen.
5. The human types their passphrase to unlock the human key file (ed25519 PEM, mode `0600`, in a
   directory the agent does not write to). The statement is signed and handed to the authority.
6. The authority verifies, consumes the nonce, records the approval, and the waiting step continues.

**Phone, later.** The same statement, signed on the phone, delivered to the authority by whatever
channel the phone already has to that machine. The hard part is not the signature, it is delivery
and freshness: without a push channel there is nothing to sign on the phone that the authority can
trust to be recent, so the terminal flow comes first.

**The constraint that decides whether any of this is worth having:** the text the human reads must
come from the authority process, not from the agent. If the agent prints the summary and the
authority signs a hash of something else, the human is signing blind. That is why section 7 answers
"one job" rather than "two".

---

## 5. Threat model

**Stops:**

- An agent, or a tool result, or a planner output that fabricates `{kind:'human', userId}`. It has
  no human key, so it cannot produce a statement. This is the review's proof of concept, and this
  is the only thing in the list that is fully stopped.
- An approval reused for different params, a different task, or a different action (checks 4 and 5).
- An approval captured and replayed (nonce and expiry), including by a second process on the same
  workspace.

**Does not stop:**

- **A human who is tricked.** The signature is on what the display showed. If the display is honest
  and the request is malicious, the human signed a malicious thing. The six-character comparison
  narrows the gap between the two screens; it does not remove it.
- **A compromised machine.** The human key file and the passphrase are on the same box as the agent
  in the terminal flow. Code with file access and a keylogger gets both. C is a defence against
  forgery by code, not against a full compromise of the device.
- **An agent that patches the kernel.** If the verify call is in code the attacker controls, it is
  not a check. This is exactly the gap `docs/isolation-design.md` is about, and the reason for
  section 7.
- **Anything that needs no approval.** R0 and R1 steps, and everything a standing grant covers,
  never reach a human, so C changes nothing about them.
- **A dishonest authority process.** C moves trust from "any code in the process" to "the authority
  process". It does not make that process honest; it makes it a smaller thing to trust.

**Friction, per sensitive action:** one passphrase entry, roughly 10 to 20 seconds, plus a terminal
switch. Mitigations and their price: a session key unlocked for N minutes removes the passphrase
from every action and widens the blast radius to everything done in those N minutes; a hardware key
removes the keylogger risk but needs a library, and the zero-dependency rule
(`README`, and `tools/bundle.js:33-36`) rules that out today. WebAuthn in the browser build is
unavailable for the same reason.

---

## 6. Where C sits against what exists

`docs/authority-credential.md` described A (a signed session token), B (a token minted per approval)
and C (out-of-process authority). The statement in section 2 is B's shape with C's verifier: the
per-approval statement is B, and C is who checks it.

That split matters, because B alone is not worthless. B, verified inside the agent process, closes
the review's forgery against every attacker who cannot run code in that process: a poisoned tool
result, a planner that invents a step, a queue entry written by something else. Those are the
realistic attacks in a system whose inputs are web pages and model output. What B cannot survive is
an attacker with code execution in the agent process, because that attacker skips the check rather
than passing it.

---

## 7. One job or two

**One job, with a cheap first half.**

C is only meaningful if the signature is verified by something the agent cannot replace. In the
agent's own process, a caller that can build `{kind:'human'}` today can equally call the kernel's
approval path directly, or patch the verify function, and the signature check never runs. So C's
verifier is the authority process from `docs/isolation-design.md`, and the seam is the same socket:
`approve` is one more message type on it, carrying the signed statement.

What can be done first, and should be, is B: the statement format, the human key, the terminal
`horus approve` flow, the nonce store and the params binding, all verified in-process. That half is
worth building on its own because it closes the forgery that prompt injection and model output can
actually reach, and because it is the same code the authority process will call later. What must not
happen is B being described as "human authority is now enforced" while an attacker with code
execution in the process can still skip it.

If both are built, the order is: statement format and human key first (they are testable in-process
and useful immediately), then the seam, then move the verify behind the socket. The reverse order
builds a socket with nothing worth putting on it.

---

## 8. Where the decision is yours, not mine

**One: what the human key is protected by.** A passphrase on the same machine is buildable today
with no dependency and no new device. It is also the weakest part of the design against a
compromised laptop. The alternatives (a phone that signs, a hardware key) need either a delivery
channel or a library, and the library breaks the zero-dependency rule. This is a product decision
about what the owner is willing to carry, not a technical one.

**Two: session or per-action.** One passphrase per sensitive action is the honest version and it is
the one that gets abandoned in a week if it is annoying. A time-boxed session is the one that
survives and it gives up the property that the human saw each thing. I would pick per-action for R4
and a session for R3, but that is a guess about how the owner works, and it is his call.

**Three, and it decides the size of the project: is B enough for now?** If the threat the owner
cares about is an agent misled by a web page or a model, B closes it and the seam can wait. If the
threat is code running in the agent's process, nothing short of the seam is worth writing, and this
note is the second half of `docs/isolation-design.md` rather than a separate piece of work.

If you want my read: build B now, in-process, with the statement format above, and do not call it
enforced human authority until the seam lands. It is a few hundred lines, it closes the forgery that
actually reaches the system today, and it is the same code C will use.
