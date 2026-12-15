# What "human only" would have to mean

This note exists because the code, the headers and the packet all said "human only" about
authority, and the check behind that sentence is weaker than the sentence.

## What is true today

Every mutating method on the kernel calls `requireHuman(authority, intent, detail)`:

```js
const ok = authority && authority.kind === 'human' && authority.userId === userId;
```

An object with `kind: 'human'` and the workspace's `userId` passes. Nothing in it is a secret,
nothing is signed, and nothing binds it to a person. Any code running in the same process can build
that object and call the kernel with it.

What the tests actually prove:

- a caller presenting `{ kind: 'agent', agentId }` is refused and the attempt is an incident
  (`INV-01`, and the `NO_SELF_AUTHORIZATION` test in `tests/kernel-*.test.js`);
- a capsule signed by another key is refused, and editing a signed field breaks the signature
  (`INV-02`), which is about the kernel's key, not about the human;
- an R3 step without an approval record stops at the gate.

What they do not prove: that the object came from a person. In a single-process CLI that gap is
mostly academic, because whoever runs the process already owns the files. It stops being academic
in three places: a daemon that runs unattended, a browser page where the same core runs next to
other code, and any future multi-tenant host.

## What an unforgeable credential would take

Three shapes, in increasing cost. Each one closes the gap by making the human authority something
the kernel can verify rather than something the caller asserts.

### A. A signed authority token (cheapest)

The kernel holds a second key pair, separate from the capsule-signing key, and issues an
`AuthorityToken`:

```
{ kind: 'human', userId, issuedAt, expiresAt, nonce, signature }
```

`signed` by the kernel's authority key. `requireHuman` verifies the signature instead of reading
`kind`. Tokens are minted by one call the human makes at a moment a person is present: a CLI
command with a passphrase, a button in the page, or the approval dialog's own answer.

- Cost: one new key pair per workspace, one minting entry point, a TTL, and a nonce list to stop
  replay. Roughly 150 lines and about a dozen call sites.
- What it buys: code that did not receive a token cannot call the kernel, even in the same process,
  because it cannot produce a signature. It does not stop code that can read the token out of
  memory while a run is in progress; the TTL and per-action nonces are what bound that.
- What it does not buy: a person. A token is minted by whoever can run the minting command. If that
  command needs a passphrase the human holds, it is as strong as the passphrase.

### B. The token is minted per approval, not per session

The dialog that asks for the R3 yes mints the token itself, bound to the action and the params
hash, single use. The kernel never accepts an authority object that did not come from a dialog
answer.

- Cost: every approval path has to go through the dialog: CLI prompt, browser prompt, the queue's
  approval, and the daemon's unattended path (which would have no token, by design, and would have
  to rely on standing grants only).
- What it buys: "the human approved this specific thing" becomes checkable, which is the sentence
  the project actually wants to be able to say.
- What it costs: unattended work narrows to what a standing grant covers. That is arguably the
  right shape, but it is a behaviour change for anyone using `./horus daemon` today.

### C. Out-of-process authority (most expensive)

The kernel stops being a library and becomes a service that only answers on a socket with a
credential the caller does not hold, and the human's credential never enters the agent's process.

- Cost: a transport, a lifecycle, a supervisor, and every caller becomes a client. This is a
  different project shape, not a patch.
- What it buys: separation that survives a compromised agent process.

## What this pass does instead

The claim is corrected in the kernel header, the AOCS header, both READMEs and section 4 of the
review packet. Nothing in this repository now says "human only" as if it were enforced against a
forgery. Option A is the natural next step, and it is a design decision for the owner, not a fix to
be slipped into a review pass.
