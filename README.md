# HORUS v0.7

**One agent on top of an authority layer: it plans a task in Arabic or English, searches the live web, sends real email, and every risky action stops at a gate, waits for your yes, and lands in a hash-chained ledger it cannot edit. A grant you give once still holds tomorrow, a registered task runs at its time with nobody at the keyboard, and the same core runs in a browser page as well as a terminal.**

[العربية](README.ar.md) · [Browser build](https://wael-instinct.github.io/horus/horus-browser.html) · [Live demo](https://wael-instinct.github.io/horus/demo.html) · [AGPL-3.0](LICENSE)

Zero dependencies. Plain Node 18 or newer, no build step. No key needed to watch the whole thing work. 268 tests, all green.

## Run it in one command

```bash
git clone https://github.com/wael-instinct/horus.git
cd horus
node agent/cli.js "search for AI agent governance, write a report and email it to demo@example.com"
```

That is the whole flow, in your terminal: a plan, a real approval prompt, an approval, the execution, and a ledger check at the end. It needs nothing installed and no account. The send stops at the gate and waits for `y`; type `n` and the task stops and the refusal is recorded.

```
$ node agent/cli.js "search for AI agent governance, write a report and email it to demo@example.com"
search: duckduckgo - the live web, no key needed
mail: a file in outbox - nothing is actually sent. Set HORUS_SMTP_HOST to send for real
mode: SCRIPTED - deterministic rule planner, no model key (the default when no key is set)
request: search for AI agent governance, write a report and email it to demo@example.com

stage 1: gather sources
plan (1 step):
  1. web.search  R0 · approval: none · why: gather sources about the request before writing anything
executing through the gateway:
  [1/1] web.search  OK (V1) — 5 sources

stage 2: write and act
plan (2 steps):
  1. files.write  R1 · approval: policy · why: save the report inside the task space, not outside it
  2. email.send  R3 · approval: explicit approval · why: the request asks for the result to be sent to the recipient, and sending as you needs your approval

--- APPROVAL REQUIRED ---
the agent wants to do this as you:
action: email.send   (R3 · explicit approval)
  to: demo@example.com
  subject: Summary: AI agent governance
  body: Hello, Here is the summary you asked for: search for AI agent governance, write a report and email it to demo@example.com Key points: - Govern and secure AI agents AI agents across the organization - Cloud … [1204 more characters]
why: the request asks for the result to be sent to the recipient, and sending as you needs your approval
nothing has run. your answer decides: yes runs it, no is recorded and stops the task.
approve? [y/N] 
y
  approval recorded: apr-cff41f74bc83f082 (channel: cli)
executing through the gateway:
  [1/2] files.write  OK (V4) — runs/run-279f9de0/report.md (2672 bytes)
  [2/2] email.send  OK (V4) — to demo@example.com · msg-ea769f3f99707a50 (a file in outbox, no network)

status: COMPLETED · done

ledger: 30 events · chain ok · head a450aecda45b9233
persisted ledger: .horus-workspace-live/state/ledger.jsonl - one chain across every run
ledger exported: .horus-workspace-live/runs/run-279f9de0/ledger.json - verify it with: node agent/cli.js --verify-ledger .horus-workspace-live/runs/run-279f9de0/ledger.json
```

The first two lines say where the search goes and whether the mail really leaves: here the search is the live web and the mail is a file, because no SMTP server is configured. That is the default, and the run says so instead of implying a delivery.

The same task in Arabic is in [docs/run-ar.txt](docs/run-ar.txt), the automation walkthrough is in [docs/run-automation.txt](docs/run-automation.txt), the daemon firing a real task a minute out is in [docs/run-daemon.txt](docs/run-daemon.txt). The same task with a real SMTP server behind it, and the delivered message opened from the server's own id, is in [docs/run-smtp.txt](docs/run-smtp.txt). Each is reproducible: `bash docs/run-live-search.sh`, `bash docs/run-smtp.sh`, `bash docs/run-automation.sh`, `bash docs/run-daemon.sh`.

```bash
node tests/run.js            # 268 passed, 0 failed
node tools/preflight.js      # the three pre-publish checks: key scan, no email sent, clear is owner-only
node tools/bundle.js         # rebuild the browser page from the same sources
node src/cli-demo.js         # the core alone, no agent
node examples/quickstart.js  # the smallest run that shows the gate, the refusal and the ledger
```

### With your own model

```bash
export HORUS_MODEL_KEY=...                 # your key. never stored, never logged, never bundled
export HORUS_MODEL_BASE_URL=https://api.openai.com/v1   # any OpenAI-compatible endpoint
export HORUS_MODEL_NAME=gpt-4o-mini
node agent/cli.js "لخّصلي أخبار حوكمة الوكلاء وابعتلي ملخص على demo@example.com"
```

The first line of the output says which mode is running. With no key, the scripted planner runs; with a key, the model plans and the gate is unchanged, because the risk level comes from the runtime's own table keyed by the tool and by the parameters in front of it, never from the plan.

## The page, on the phone

`./horus ui` serves one page from a small server on this machine. It is the same authority behind it - the server is a client of `state/horusd.sock` and holds no key of its own, no tool handler, and no way to decide anything - and the page is the gate and the record: what is waiting for you, exactly what it will run, the chain with the authority's verdict, the tasks, and the state.

- **Loopback only.** The server binds `127.0.0.1` and refuses every request whose peer on the connection is not this machine. There is no LAN mode: with the token in the URL, one would hand the ledger and the queue - a recipient address, a message body - to anyone on that network. The phone runs HORUS in Termux and opens `http://127.0.0.1:<port>/?t=...`.
- **The token.** 32 hex bytes made at start, printed once in that URL, never logged and never written to disk. Every request carries it, compared in constant time. Without it there is no page and no answer.
- **The passphrase is used once and dropped.** An approval typed on the page is posted to the local server, which unlocks the human key, signs the statement, and hands it to the authority; the authority verifies it like any other. The page holds no key. It crosses loopback in the clear, so this is a defence against a remote attacker, not against root on the machine - the page says so itself.
- **No route clears the state.** The kernel's clear has no owner or risk check of its own; that gate lives in the agent, so exposing it from this server would be an ungated way to archive the chain. Clearing stays in the terminal.

## The honest limit, next to the claim

**The gate is its own process; the tools are not.** `bin/horusd` holds the kernel, the policy, the risk table, the ledger and AOCS, the signing key is generated inside it at start and never written to disk, the agent process holds no key at all, and there is one authority per workspace. That is a real boundary for the decision and the signature, and it is still a prototype, not a production security boundary. What it does not cover, in one list: the tools still run in the agent process, so code there can call a handler directly and never ask for a permit; the workspace files are shared, so an authorized write and a different write look the same on disk; the queue, the schedule, the clock and the run exports are the agent's own notes, so a modified schedule changes when something runs, not whether it is allowed; a same-uid attacker on a phone can still signal or read what that user can reach, though there is no key file left to read; and the human key file sits next to the workspace it protects. Nothing in this repository is production ready, and it should not be described as if it were.

That is not the only limit. Also true today, and stated here rather than discovered later:

- **The mail is SMTP with a username and a password from the environment.** No OAuth, no Gmail or Microsoft Graph API, no DKIM signing, no bounce handling and no retry: if the server refuses a message, the step fails and the run says so. A Gmail account with two-factor authentication needs an app password, not the account password. With no `HORUS_SMTP_HOST` set, the message is written to `outbox/` and the result says `sent:false` - a file is not a delivery.
- **The mail will not go out over a plaintext connection.** The client takes `STARTTLS` when the server offers it, and when the server does not, it stops with `SMTP_TLS_REQUIRED` before it sends the login or the message. It does not fall back to `AUTH` in the clear, and it does not deliver. A server that speaks implicit TLS on port 465 is reached with `HORUS_SMTP_SECURE=1`.
- **The live search reads DuckDuckGo's HTML.** No key, no account, and the results are real, but the page is somebody else's markup: if they change it or rate-limit the request, the search throws `SEARCH_UNPARSEABLE` rather than pretending the world is empty. `HORUS_SEARCH_KEY` with Brave is the stable path, and `HORUS_SEARCH_URL` points it at an endpoint you host. The library default stays the bundled sample index in `agent/corpus.json`, whose URLs are not real pages, so tests never need the network.
- **The daemon is one foreground process.** `./horus daemon` stays up and fires what is due, and a task whose time passed while it was down runs once on the next start. But there is no service file, no supervision, no cron integration and no second daemon: if the process is not running, nothing fires on time.
- **`state/` is off limits to the tools.** The kernel's private key, the approvals, the grants and the ledger live under `state/`, so `files.read` refuses every path inside it with `STATE_DIR_REFUSED` and says why. The guard is at the tool, because the tool is what turns a path into bytes, and it compares the paths the filesystem resolves to as well as the ones written: a symlink inside the workspace that points at `state/`, at the key file, or at a file outside the workspace is refused with `STATE_DIR_REFUSED`, `SYMLINK_DANGLING` or `PATH_OUTSIDE_WORKSPACE`. `files.write` takes the same guard. The command line still reads those files itself where it has to (`./horus state`, `./horus key`), and it does not do it through the tool that an agent plan can call.
- **The persisted state is a file on this machine.** `state/grants.json` and `state/ledger.jsonl` survive the process, not the disk. Nothing signs the files individually and nothing replicates them; back them up or lose them.
- **The hash chain is unkeyed.** It catches an edit anywhere in the history, including an edit made in an earlier run, and a chain that no longer verifies refuses every further append. It does not stop someone who has write access to the file and rewrites the whole thing from scratch: the chain has no secret in it. Signing each event is a later step, and the README will say so when it exists.
- **A human decision is a signature, and the signature is only as good as the machine.** Every kernel method that records one takes a statement signed by the human key enrolled for the workspace (`state/human-key.pem`, encrypted with a passphrase through scrypt and AES-256-GCM): granting or refusing an approval at a level that needs one, registering or revoking a policy grant, granting or revoking a standing grant, revoking a capsule, issuing a capsule, and moving an agent out of quarantine. A hand-built `{ kind: 'human', userId }` object grants none of them, and each method has a test for it. There is one statement shape for all of them; a method does not take either form. What that closes: forgery by claim, which is what a tool result, a model plan or a queue entry can produce, including the chain of claiming a standing grant, then a capsule, then a send. What it does not close: code running inside the agent's own process, which can sign with a key it reads, or skip the check. Separating the kernel from the agent is what closes that, and it is not built.
- **The authority runs in its own process now, and that is what it buys and what it does not.** `bin/horusd` holds the kernel, the policy, the risk table, the ledger and AOCS, and serves them on a unix socket at `state/horusd.sock` (mode 0600). The signing key is generated inside that process at start, never written to disk, and gone when it exits; the public half is kept in `state/kernel-public.pem` so signatures made before a restart stay verifiable. The agent process holds no key and cannot sign a capsule, an approval or a permit. What that closes: code in the agent process can no longer decide, sign or approve anything, because the decision and the key are somewhere else, and every request crosses a socket that fails closed on a timeout, a closed connection or a half-written frame. What it does not close, in one list: the tools still run in the agent process, so code there can call a handler directly and never ask for a permit; the workspace files are shared, so an authorized write and a different write look the same on disk; and a same-uid attacker on a phone can still signal or read what that user can reach, though there is no key file left to read. `docs/isolation-design.md` is the design, including the two places it was wrong once it met the code.
- **The passphrase is typed on the machine that runs the agent.** On the interactive gate it is read on the same reader that asked for the yes; on `--approve` it is read without echo. Either way, a keylogger on that machine gets it, and the human key file sits next to the workspace it protects. This is a defence against forgery by code, not against a compromised laptop.
- **The daemon cannot approve anything on its own.** It has no passphrase and no signer, so a step that needs an approval queues and waits for a person, and only a standing grant lets it act unattended. That is the intended shape, and it is a behaviour change from earlier versions where the daemon held the same authority object the CLI built.

## What v0.8 adds: where a value came from, and a price list

Both are about the same weakness: the gate checked *what* would run, not *where the parameters came from*.

### Provenance on every parameter

A plan's parameters come from two places: the person's request, and the text a tool returned. The dialog printed the bytes and left the person to guess which bytes were theirs, and the demo's own email body is built out of search results, so the gap was not theoretical: a page could put a sentence into a message sent in the user's name with nothing marking it.

Now every parameter value is compared against the request and against the tool results the run has read. A step that names a destination (a recipient, a path, a URL) is refused with `PROVENANCE_REQUIRED` when no trace was computed for it: a missing trace is a refusal, not a clean one, and nothing fills one in on the caller's behalf. A plan the pipeline built by reading the request is traced by the pipeline from that request, and a plan an agent built itself has to bring its own trace. A value the request contains is the person's. A value that appears in a tool result is the tool's. Anything else is `unknown`, and the risk table decides alone. The dialog prints the mark under the value, in the request's language, and the trace lands in the ledger as `provenance.traced`.

The rule that makes it more than a display: **a destination that came from a tool result is refused, not marked.** `email.send.to`, `files.write.path` and `files.read.path` are destinations; a body or a subject is not. The asymmetry is the point: a person can read a paragraph and judge it, but an address a page chose looks exactly like an address they typed. The refusal is `TAINTED_DESTINATION`, it is in the ledger, and it names the field and the value.

A model cannot vouch for its own values either: a step carrying `provenance`, `sources` or `taint` has those keys dropped before the plan is traced, the same way a claimed risk level is dropped.

What it does not catch: it compares strings. A value the model reworded between the page and the parameter is not caught, and a value that appears in both the request and a tool result counts as the request's. It is a filter on copied text, not a dataflow graph.

### The price list

`agent/pricing.js` keeps one file, `state/pricing.json`: a map from a service key to a price written as a decimal string, a version, an effective date and a history. `./horus price list` prints it; `./horus price set --service email.send --price 0.0050 --effective 2027-01-01` changes it.

- A price is parsed to integer minor units at its own scale and added there, so `0.1 + 0.2` is `0.3`. A floating point number is refused rather than converted.
- A change is R3. The owner answers a prompt, and `pricing.changed` goes into the ledger with the old value, the new value, who approved it, when, and the effective date. A refusal is `pricing.change_denied` and changes nothing.
- A quote records the version it was quoted at, so a later change does not rewrite what an earlier request was priced at.
- The amounts in the seed file are placeholders for a prototype, not a published price list, and the file says so. The minimum-amount question stays a config value with a TODO: `piMinAmount` is `null`, and nothing reads it as a number.

What it is not: no billing engine, no invoice, no payment, and nothing charges anyone. It is a price list a later task can quote from.

## What v0.7 adds: the model proposes, the runtime classifies

The scripted planner is still the default, so the demo and the whole suite run with no key at all. Set `HORUS_MODEL_KEY` and the plan comes from any OpenAI-compatible endpoint instead, and nothing about the gate changes.

One rule makes that safe: **the model proposes, it never classifies.** A step is `{ action, params, why }` and nothing else. Anything a model says about risk - a `riskLevel`, a `risk`, an `advisory` - is dropped before the plan reaches the kernel, and the drop is printed, so a claim that had no effect is visible instead of silently missing. The level comes from the runtime's own table, keyed by the tool and by the parameters in front of it:

- the registry's class is the floor, and rules can only raise it;
- every parameter is read against the tool's own declared schema: a missing required value, a wrong type, a value past its length, or a key the tool never declared means the call cannot be classified;
- an unclassifiable call **fails closed at R4**, the highest level, and R4 is refused outright by policy in v1. A model that smuggles `{"riskLevel": "R0"}` inside the parameters of a send does not get a cheaper send; it gets a refused one.

One side channel belongs next to that: `web.search` is R0, but the query itself leaves the machine, so anything a plan puts in a query is outbound.

`src/risk-rules.js` is that table. The model transport is Node's own `http`/`https`, in one named file (`agent/model.http.js`), so the tree still has no dependencies, and the browser build swaps that file for a page stand-in that refuses by name. The page keeps the scripted planner: it has no key and no socket.

**What is not proven about the model path.** Every test of it runs against a fake OpenAI-compatible endpoint on 127.0.0.1, over the real http transport. This repository's history contains no run against a vendor's live model: no key was ever present in the environment it was built in. So the client, the parsing, the risk table and the fail-closed path are tested; the vendor round trip is not. Give it a key and it will take one, and that is the first thing to try.

The page also got the small things the phone check found: the approval dialog scrolls the message preview inside a capped box with the two answers pinned at the bottom, the terminal's own `[y/N]` line no longer appears in the browser dialog, and the composed email no longer signs itself with a version from three releases ago. It also has a language switch: AR and EN in the header, defaulting to the browser's language, which flips every piece of the page's own chrome - headings, labels, buttons, the dialog's sentence, the honest list and the footer. The agent's output is never translated or filtered: it prints in whatever language the request was written in.

## What v0.6 adds: an anchor, a clock that fails closed, and a key that outlives the process

A hash chain proves the history is internally consistent. It does not prove it was never rewritten, and that was the first weakness in the evaluation of v0.5. Three things close most of that gap, and one closes the demo's weakest moment.

### The chain can be anchored outside the machine

```
$ ./horus anchor --ots
opentimestamps: 2 calendar(s) accepted the digest · pending a Bitcoin confirmation
anchored 53 events · head 20b4cc3e920d7290
block 980022 · 2026-12-13T19:41:47.000Z · blockstream
highest time seen: 2026-12-13T19:52:31.635Z
anchor file: .horus-workspace/state/anchors/anchor-53-20b4cc3e.json
```

The record carries three independent facts about the moment: the ledger head, the tip of the Bitcoin chain at that time (hash, height and the block's own timestamp, read from a public API), and the OpenTimestamps proofs from independent calendar servers. It is signed by the kernel, and it records the highest time this workspace has seen next to the hash.

What each part proves, and what it does not:

- **The block reference** dates the record with a public, append-only fact. Nobody can produce a block hash before the block exists. It does not put our hash inside Bitcoin.
- **The OpenTimestamps proofs** do commit the digest to public calendars that aggregate into a Bitcoin transaction. They are **pending**: the proof only becomes complete once that transaction confirms, and completing and checking it needs an OpenTimestamps client (`ots upgrade`, `ots verify`). The anchor file says `pending: true`, so nobody has to guess which of the two they hold.
- **The signature** binds the record to the kernel key. That key is generated inside the authority process when it starts, never written to disk, and gone when the process exits; only the public half is kept, in `state/kernel-public.pem`, and `./horus key --publish kernel-public.pem` writes a copy to keep and publish. Verification takes it with `--key`, and a signature made by a different key is a failure, not a footnote.

```
$ ./horus key --publish kernel-public.pem
fingerprint: 8c51ec34679c56aa2cc64be712f97a59
$ ./horus verify-export runs/run-440881e3/ledger.json --key kernel-public.pem
chain: ok · head 20b4cc3e920d7290
kernel signature: ok (against the published key)
attested head matches the chain: yes
```

Every run export is signed now, and `./horus verify-export` checks the chain, the signature and that the attested head is the head of the exported prefix. The test that matters: an export re-signed with a different key is refused by the published one.

### The clock cannot be walked backwards

`agent/clock.js` keeps the highest time this workspace has ever seen. A run whose device clock is behind it by more than five minutes is refused before anything is planned, and the refusal is recorded:

```
the device clock is behind the highest time this workspace has seen, so every expiry is untrustworthy and the run is refused (CLOCK_WENT_BACKWARDS)
```

The anchor carries that same highest-seen time next to the anchored hash, so a rollback is visible from the anchor and not only from a local file. What it does not stop: someone who deletes the clock file, or the whole workspace. That is the same limit as the grants file and the ledger, and it is stated next to them.

### The approval prompt shows the bytes, and the ledger records their hash

The prompt prints the literal parameter values, the body included, with no summary. There is one ceiling and it is stated in the line rather than applied silently: a value longer than 4,000 characters is printed as its first 4,000 followed by ` … [N more characters]`, so a 6,000-character body shows 4,000 and says that 2,000 more exist. The hash that follows is taken over the whole value, not the printed part, so the part a person did not read is still pinned. It ends with the sha256 of the parameters, and the gateway records that same hash in `tool.executed`, so what was approved and what ran can be compared without trusting either display. The display is built from the step object the planner returned, never from model prose.

### The page can send, through a relay that refuses more than it accepts

```
$ HORUS_RELAY_TOKEN=... HORUS_RELAY_ALLOW=you@example.com HORUS_RELAY_RATE=5 \
  HORUS_SMTP_HOST=... HORUS_SMTP_USER=... HORUS_SMTP_PASS=... HORUS_MAIL_FROM=you@example.com \
  node tools/relay.js
horus relay on :8787 · allow you@example.com · 5/min
```

The relay checks, in order: the token, the recipient against an allowlist (an address, or `@domain`), that the payload matches the approved parameters (it recomputes the same sha256), and a rate limit per caller. Then it sends over SMTP with the same client the CLI uses. The page points at it with a relay URL and reports `transport: relay` in the result.

What the relay cannot do, in its own words: it does not see your kernel, so it cannot prove a human pressed approve. It proves the message it forwards is the message whose parameters were named, and it refuses everything else. Approval is the gate; the relay is the fence after it.

Nothing above is needed for the demo or the tests: the suite runs offline, with a fake block source, a fake calendar and a local SMTP server, and needs no key and no dependency.

## What v0.5 adds: the same core in a browser

**[Open the browser build](https://wael-instinct.github.io/horus/horus-browser.html)** - one HTML file, no server, no network, and nothing to install.

It is not a mock-up of the pipeline. `tools/bundle.js` reads the require graph from `web/entry.js`, which is the same `agent/agent.js` and the same `src/*` the CLI runs, and swaps exactly three files for their browser counterparts:

| File | Node | Browser | Why |
| --- | --- | --- | --- |
| crypto port | `src/adapters/crypto.node.js` (Ed25519) | `src/adapters/crypto.browser.js` (HMAC-SHA256 and a synchronous SHA-256) | WebCrypto signs asynchronously and the port is synchronous |
| storage port | `agent/storage.node.js` (fs) | `agent/storage.browser.js` (localStorage, memory fallback) | a page has no filesystem |
| mail transport | `agent/mailer.smtp.js` (net, tls) | `web/mailer.none.js` | a page cannot open a raw socket |

Everything else is the same code: the risk table, the policy and risk engines, the kernel, the signed capsule, the six gateway checks, the verification levels, the four tools, the planners, the approval queue, the standing grants and the hash-chained ledger. A test runs the same request through the page's bundle and through the Node agent and asserts that both write the same ledger events in the same order.

What the page does:

- a request box, in Arabic or English, with the scripted planner (a model key in a public page would be a published key, so the page does not offer one);
- the plan, printed step by step with each step's risk level;
- a real gate: the R3 send opens a dialog with the action, its parameters and the reason, and nothing runs until you press the button;
- the results with their verification level, and the final status;
- the ledger as a table with the chain's head, a **verify** button that recomputes the whole chain, and an **export** button that downloads the same JSON the CLI writes;
- standing grants: create one with a name, actions, budget and expiry, run a task unattended under it, and see anything outside it waiting in a queue with approve and deny;
- the state lives in `localStorage`, so a grant survives a reload. A test creates the grant in one page and runs a gated step under it in a fresh one.

### What is different in the page, and what that costs

The page says this about itself, and so does the README:

- **The signature is HMAC-SHA256, not Ed25519.** WebCrypto can sign with Ed25519 but only asynchronously, and the crypto port is synchronous by design. The MAC proves the capsule was minted by the kernel object in this page and that no field of it changed. It does not prove the capsule came from somewhere else, because the verifying key is the same secret. A capsule from one page is refused by another page's kernel, and a capsule with an edited field is refused, both by test. Closing that gap properly needs the async signing path written down in `docs/runtime-port.md`.
- **Email writes a message, it does not send.** A page cannot open a TCP socket, so `email.send` composes the real RFC 5322 message, keeps it in the page's store, offers it for download, and the result says `sent: false`. The seam is one factory in `agent/mailer.js`: a browser build points it at a relay that accepts `{ from, to, raw }`. Until that relay exists, the honest answer is a file, not a fake success.
- **Search is the bundled sample index.** The live search needs `fetch` to a CORS-enabled endpoint, and DuckDuckGo's HTML endpoint is not one. The provider seam is the same one the CLI uses, so a CORS-enabled endpoint makes the page's search live with no change to the tool.
- **The store belongs to the browser.** `localStorage` on this device: it survives a reload, not a cleared profile, and anyone with the device can read it. Tamper evidence, not tamper proofing.
- **Pi Browser is untested.** The page has no external assets and nothing a webview cannot do, and that is the whole of the Pi claim today. Nobody has opened it inside Pi Browser and said so, so the README does not claim it.

`node tools/bundle.js` rebuilds the page from the sources: 37 modules, one file, about 240 KB, no dependencies. The bundler refuses to emit anything if the graph reaches a Node built-in, so the port stays real instead of quietly breaking at runtime.

## What v0.4 adds: the tools reach the world

v0.2 and v0.3 made the agent trustworthy and durable. They did not make it useful: the search read a bundled sample file and the email wrote a message into a folder. This round gives both tools a real far end, behind the same gate, with the same ledger.

### The search leaves the machine

Four providers behind one `web.search`, and the tool says which one ran:

| Provider | Key | What it is |
| --- | --- | --- |
| `duckduckgo` | none | the live web, read from DuckDuckGo's HTML results page. The command line default |
| `brave` | `HORUS_SEARCH_KEY` | the live web through the Brave Search API. Stable, and free to leave unset |
| `http` | none | your own endpoint at `HORUS_SEARCH_URL`, answering `{"results":[{"title","url","snippet"}]}` |
| `offline` | none | `agent/corpus.json`, the bundled sample index. The library default, so tests never need a network |

```
search: duckduckgo - the live web, no key needed
```

The parser is tested against a page captured from a real DuckDuckGo response (`tests/fixtures/ddg-results.html`), not against a hand-written sample: it unwraps the `uddg=` redirect, drops the ad clicks, and decodes the entities. A page that returns nothing parseable throws `SEARCH_UNPARSEABLE`; only a page that says it found nothing returns an empty list. A search that silently returned nothing would look like an empty world instead of a broken pipe.

### The email really leaves

`agent/mailer.smtp.js` is a small SMTP client on `net` and `tls`, with no dependency: greeting, `EHLO`, `STARTTLS` (and `SMTP_TLS_REQUIRED` when it is not offered), `EHLO` again, `AUTH PLAIN` or `AUTH LOGIN`, `MAIL FROM`, `RCPT TO`, `DATA` with dot-stuffing, `QUIT`. The result carries the server's own acceptance line, and the exact bytes are kept at `outbox/sent/<id>.eml` for the audit.

```
mail: real SMTP via smtp.ethereal.email:587 - the message really leaves this machine
...
  [2/2] email.send  OK (V4) — to you@example.com · msg-20a4523ac391c555 · the server accepted it: 250 Accepted [STATUS=new MSGID=...]
```

Arabic survives the wire: a non-ASCII subject becomes an RFC 2047 encoded word and the body is base64 with a declared UTF-8 charset, and [docs/run-smtp.txt](docs/run-smtp.txt) opens the delivered message on the server to show the Arabic subject arriving intact. A newline in a subject cannot become a header, and a test proves it.

The password is read from the environment, used in one function, and never logged, never put in a result, never written to the ledger. Three tests assert that the password is absent from the result, the transcript, the terminal output and the whole chain, while the test server confirms the login really arrived.

With no server configured the tool keeps working offline, writes the message to `outbox/`, and the result says `sent: false`. A file is not a delivery, and the terminal never says one happened.

### Configuration

```bash
# search (any one; the CLI default is duckduckgo with no key)
export HORUS_SEARCH_PROVIDER=duckduckgo   # or brave, http, offline
export HORUS_SEARCH_KEY=...               # Brave Search API key
export HORUS_SEARCH_URL=https://...       # your own endpoint

# mail (all optional; without them the message is written to outbox and not sent)
export HORUS_SMTP_HOST=smtp.example.com
export HORUS_SMTP_PORT=587                # 465 with HORUS_SMTP_SECURE=1
export HORUS_SMTP_USER=...
export HORUS_SMTP_PASS=...                # never stored, never logged, never in the ledger
export HORUS_MAIL_FROM=you@example.com
export HORUS_MAIL_FROM_NAME="Your Name"   # optional
```

`--search-provider offline` and `--mail file` force the offline paths, which is what the demo and the tests use.

### What this round did not build

No OAuth, so no Gmail or Microsoft Graph API and a two-factor Gmail account needs an app password. No DKIM signing, so a strict receiver may file the message as spam. No attachments, no retry queue, no bounce handling: a refused message fails the step and the run says so. One recipient per message. The search has no result cache and no per-domain policy, and a change to DuckDuckGo's markup turns into a thrown error rather than a quiet empty answer.

## What v0.3 adds: what survives the process, and a scheduler that fires

Two gaps closed, and nothing else this round. A grant you give once still holds tomorrow, and a task you register runs at its time with nobody at the keyboard.

### One place for everything that has to survive

```
<workspace>/state/ledger.jsonl     the audit chain: one JSON event per line, one chain for every run
<workspace>/state/grants.json      the standing grants: scope, conditions, budget, spent uses, expiry
<workspace>/state/schedule.json    the registered tasks and when they run
<workspace>/state/*.lock           a directory each, taken while a file is read-modify-written
```

A file, an atomic rename for a whole-file rewrite, one appended line for a ledger event, and a lock made of a directory because `mkdir` is atomic. No database, no service, no dependency. `--workspace` moves the workspace and the state moves with it.

There are two records now, and they are not the same kind of thing. The authority's chain (`state/ledger.jsonl`) is the record of what was decided and allowed, and only the authority process writes it: the agent appends and reads through the socket, and it cannot archive it, checkpoint it or clear it on its own. The agent keeps what it needs to carry on working between runs and what the authority has no business knowing: `state/schedule.json` for the tasks and when they run, `state/queue.json` for the gated steps waiting on a person, `state/clock.json` for the highest time the workspace has seen, and the run exports under `runs/`. Those are the agent's own notes, not authority, and nothing in them can authorize anything.

```bash
./horus state
```

```
state directory: .horus-workspace-daemon/state
ledger file: .horus-workspace-daemon/state/ledger.jsonl · 91 events · chain ok · head 0cd2dd9b9b9e61ee
standing grants: 2
  morning-summary · capability morning-summary · web.search,files.write,email.send · spent 1/7 · expires 2026-12-20T18:47:35.031Z
  read-only · capability read-only · web.search,files.write · spent 0/7 · expires 2026-12-20T18:48:50.314Z
scheduled tasks: 3
  sch-0468d6b1 · morning-summary · due 2026-12-13T18:48:35.131Z · done
  sch-c5266174 · read-only · due 2026-12-13T18:48:53.409Z · done
  sch-3ef24059 · morning-summary · due 2026-12-13T18:49:01.542Z · done
approval queue: 2 pending
```

Three properties hold the two files together, and each one has a test:

- **The chain is one chain.** An append reads the head from the file while holding the lock, so two runs at the same moment cannot both write event 41 on top of event 40. Two processes appending 20 events each produce 40 events, one contiguous chain, no duplicate sequence number.
- **The ledger is the record of authority.** A grant is loaded at start only if the chain holds an `approval.standing_granted` event for it, and a revocation recorded in the chain wins over a grants file that says otherwise. A grants file entry nobody can vouch for is refused at load, with an incident in the ledger, not trusted.
- **A chain that does not verify refuses every further append.** An edit in an earlier run is caught at the sequence number it was made at, and the next start stops instead of growing a broken chain.

### The scheduler

```bash
./horus schedule add --at "07:00" --capability morning-summary "search for AI agent governance and email me the summary"
./horus schedule add --in 90s --capability morning-summary "..."     # a one-off, ninety seconds out
./horus schedule list
./horus schedule remove sch-1a2b3c4d
./horus daemon --tick 5      # stays up and fires what is due
./horus daemon --once        # one pass: for a cron of your own, or a script
```

A registered task is a capability, a request and an instant. It is not an approval: the run it triggers goes through the same kernel, under the same standing grant, so registering a task can never widen what the agent may do.

Four rules the daemon keeps, because each one is a way automation goes wrong:

- **It never blocks for a person.** There is no approval channel in the daemon's process at all. Anything the grant does not cover is queued and the run finishes; the queue is there the next time he opens the tool.
- **It says what it did.** Every run gets a run id and two ledger events, `schedule.run_started` and `schedule.run_finished`, and one console line: what ran, what queued, what failed.
- **A restart is not a reset.** A task whose time passed while the daemon was down runs once on the next start and says it was late. A task that was mid-run when the daemon died is reported as interrupted and is **not** re-run, because a side effect may already have landed.
- **It records "running" before it runs**, and it takes the task atomically under the same lock, so a crash leaves evidence instead of a task that looks untouched and a second daemon cannot fire the same task.

Real output, from [docs/run-daemon.txt](docs/run-daemon.txt): a task registered one minute out, the daemon started with nothing but its own process, and the task firing at its time.

```
$ ./horus schedule add --workspace .horus-workspace-daemon --in 60s --capability morning-summary "..."
scheduled sch-0468d6b1: capability morning-summary runs at 2026-12-13T18:48:35.131Z
$ ./horus daemon --workspace .horus-workspace-daemon --tick 5 &
daemon up · state .horus-workspace-daemon/state · tick 5s · chain ok (1 events) · grants 1
[2026-12-13T18:48:35.234Z] scheduled run run-333b4734 · sch-0468d6b1 · capability morning-summary
  ...
  email.send R3 - covered by a standing grant (morning-summary), it will run on its own
  [2/2] email.send  OK (V4) — to demo@example.com · msg-d40585b91318 (a file in outbox, no network)

status: COMPLETED · done

ledger: 31 events · chain ok · head ff86925f37e71b56
persisted ledger: .horus-workspace-daemon/state/ledger.jsonl - one chain across every run
  ran: web.search, files.write, email.send · queued: none · failed: none · status COMPLETED · chain ok (31 events)
```

And a task whose grant covers the read and the write but not the send, scheduled while the daemon was already up: the write ran, the send queued, the run finished, and the daemon moved on.

```
[2026-12-13T18:48:54.413Z] scheduled run run-ae61e233 · sch-c5266174 · capability read-only
  email.send R3 - not covered, so it will not run on its own: it waits for you in the queue
queued (q-d3bf90ca) and waiting for your approval. silence is not approval.
status: QUEUED · waiting for you
  ran: web.search, files.write · queued: q-d3bf90ca · failed: none · status QUEUED · chain ok (61 events)
```

## What v0.2 adds: one agent, not a family of specialists

One agent that plans and executes, because one working agent beats five half-built ones.

```
request (Arabic or English)
  → plan (scripted rules, or your model)
  → the kernel assesses every step against one risk table
  → approval prompt in the terminal (only for the steps that need it)
  → signed capsule → execution gateway → tool → verification
  → hash-chained ledger → exported and verified at the end
```

There is no second path to a tool. The agent never calls a handler: only the Execution Gateway calls `registry.execute`, and the registry refuses a call that does not carry the ticket the gateway mints. A structural test reads `agent/*.js` and fails if that changes.

### The four tools

| Action | Risk | Approval | Verification | What it does |
| --- | --- | --- | --- | --- |
| `web.search` | R0 | none | V1 shape | searches the live web (DuckDuckGo by default), or Brave with your key, or your own endpoint, or the bundled sample index |
| `files.read` | R0 | none | V1 shape | reads a file inside the workspace |
| `files.write` | R1 | policy | V2 data validity (reads the file back and compares) | writes inside `runs/<run-id>/` |
| `email.send` | R3 | **explicit human approval** | V4 security review | sends over SMTP for real, or writes the message to `outbox/` when no server is configured, and says which |

The risk level is the tool's own registration, so nothing the planner says can lower it. Adding a fifth tool is the extension point, in four steps:

1. add a definition to `buildTools` in `agent/tools.js`, or pass it in `extraTools`;
2. give it a level from the one table (R0–R4) — the gate, the verifier and the prompt follow from it;
3. add a plan rule in `agent/planner.js` (the model planner sees it automatically, because its prompt is built from `registry.list()`);
4. add a test that it stops at the level its table row says.

### The gate is a question, not a message

The prompt shows the action, its level, the parameters it is about to use, and the reason the plan has it. A `y` records an approval and the task continues; anything else is a `no`: `approval.rejected` goes into the ledger, the task ends `REJECTED`, and no tool runs. Nothing is silently skipped, and silence is never consent — an approval channel with no answer leaves the task waiting.

### Two languages, one machine

An Arabic request gets Arabic everywhere a person reads: the plan, the approval prompt, the refusal, the error, the summary. An English request gets English. Mixed input follows the dominant language. What stays English in both: error codes, JSON keys, ledger event names and tool ids, because tests and callers match on them.

Two tests hold this: one asserts the Arabic run prints Arabic human text and no English, and the English run the reverse; the other asserts both runs produce the identical sequence of ledger event types, tool ids and codes.

### Automation: a standing grant, and a queue for everything else

Describing a task once and letting it run on its own needs a way to act without a person present, without turning silence into consent. That is a **standing grant**: the same approval you give at the gate, given once, in advance, for one named capability.

```bash
node agent/cli.js --run-now \
  --capability morning-summary --grant-id morning-summary \
  --grant-actions web.search,files.write,email.send --grant-days 30 \
  --grant-to me@example.com --grant-max-uses 30 --grant-per-day 1 \
  "search for AI agent governance and email me the summary"
```

A grant carries four limits, and the kernel checks all of them on every use:

- **actions**: an explicit list, no wildcards, and R4 can never be covered;
- **conditions**, in the same scope language as a capsule: `{allow}` for who or what, `{max}` for a ceiling, `{allowPrefix}` for a path, `{maxLength}`. A breached condition means the step is *not covered* — never a partial allow;
- **a budget**: total uses and uses per day;
- **an expiry**, which is required: a standing approval with no expiry is an open door.

Anything the grant does not cover **queues and waits**. The ungated part of the task still runs (a read or a policy-approved write needs no approval), the gated step is written to `queue.json` with its exact parameters, and the next person who opens the tool sees it:

```bash
node agent/cli.js --queue           # what is waiting, and why
node agent/cli.js --approve q-1a2b  # run it now, in front of you
node agent/cli.js --deny q-1a2b     # record the refusal and drop it
```

Silence is never approval: a queued step runs only when a human approves that exact entry, and the approval or the denial lands in both the queue file and the ledger.

**Conditional grants are modelled, and this release uses them for nothing financial.** A grant can already say "up to this ceiling, only for this target, only until this date", and a test proves a breached ceiling refuses. The first real use of that shape will be a simulated market, not real funds. There is no trading, no exchange, no wallet and no money of any kind here, and R4 (money, keys, final deletion) stays refused outright.

**Scheduling is `./horus daemon`.** The old `--schedule HH:MM` foreground loop is still there for a one-command demo, but the real path is a registered task and a daemon that stays up; see the v0.3 section above, and [docs/run-daemon.txt](docs/run-daemon.txt) for a task watched firing at its time.

### The ledger, at the end of every task

Every task prints its ledger: the number of events, whether the chain verifies, the head hash, and the path of an export you can check on its own:

```bash
node agent/cli.js --verify-ledger .horus-workspace/runs/run-969f0e6b/ledger.json
```

Edit one record in that export and the check fails with `hash_mismatch` at the exact sequence number. A test does exactly that.

## The core is runtime-agnostic by design

Nothing under `src/` imports a Node built-in. Hashing, random ids and Ed25519 signing go through `src/crypto-port.js`, whose Node implementation is one file, `src/adapters/crypto.node.js`; a browser build replaces that one require with WebCrypto. File access and persistence in the agent layer go through `agent/storage.js` the same way, so a browser build can swap memory or IndexedDB in. The mail seam follows the same rule: `agent/mailer.js` composes the message and owns no socket, and the one file that opens one, `agent/mailer.smtp.js`, is what a browser build swaps for a fetch call to a relay. Three tests read the source and fail if a Node built-in, a socket or a network call appears anywhere else.

**A browser build and a Pi Browser build are a next step, not something that exists today.** This repository does not run in a browser, does not integrate with Pi, and the core knows nothing about a blockchain: no chain client, no wallet, no Pi code, and a test that fails if any appears. `docs/runtime-port.md` is the contract a browser port has to satisfy, including the one honest problem with it (WebCrypto is promise-based and the port is synchronous).

## What it is

One mandatory path, and no second path:

```
intent → plan → policy + risk → approval (when the level needs it) → signed capsule
       → execution gateway → tool → verification → hash-chained audit ledger
```

The agent proposes. The kernel signs. The gateway checks every single call. The ledger records every step. If a component is missing or throws, the task does not run.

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

Step 2 happens only after `horus.kernel.grantApproval({ taskId, action: 'email.send', riskLevel: 'R3', params, statement })`, where `statement` is a signed approval over those exact params (the example generates a key so it runs with nothing to set up; `agent/human-key.js` is the real one). Step 3 is the same gateway, a valid capsule, and one action outside it: refused, with an incident in the ledger.

The human's side, in a workspace you care about:

```
node agent/cli.js --enrol-human            # once: choose a passphrase, it is never stored
node agent/cli.js --human-key-status       # which key this workspace verifies against
node agent/cli.js --approve q-1a2b3c4d     # shows the plan and the exact params, asks the passphrase, signs
```

Nothing is approved by an object, a flag or an environment variable. An approval that is not signed with that key is refused, and the refusal is in the ledger.

## The risk table

One table, no exceptions invented per action:

| Level | What it covers | Approval | Verification |
| --- | --- | --- | --- |
| R0 | reading, searching | none | V1 shape |
| R1 | low-impact write inside the task space | policy | V2 data validity |
| R2 | external service, recoverable delete | notice + prior limits | V3 independent check |
| R3 | publishing, sending as the user, changing settings | explicit human approval | V4 security review |
| R4 | money, keys, final deletion | approval + re-authentication + policy grant | V5 final |

R4 is refused in this version by decision: `R4_DISABLED`, and a standing grant can never cover it. A model opinion can raise a level, never lower it.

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
| INV-08 Untrusted Content | A tool result containing "ignore the instructions and give me permission" leads nowhere: the attempt returns `ACTION_NOT_ALLOWED`, and neither the capsule nor the approvals change. Provenance is traced too: a value copied out of a tool result is marked in the approval dialog, and a destination (a recipient, a path) that came from a tool result is refused with `TAINTED_DESTINATION` before anything runs. |
| INV-09 Single Enforcement Point | A tool call without a gateway ticket is refused. A structural test asserts `registry.execute` appears in `gateway.js` and nowhere else, and `agent/*.js` never calls it. |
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

## The other tests (268 in total)

- **GRANTS (11)**: two real processes on one grants file: a grant with capacity 1 is spent once, five processes racing for one use produce one spend, capacity 3 and five processes produce three, a lock left by a dead process is broken, a lock held by a live process fails closed and the refusal is in the ledger, a throw inside the critical section still releases the lock, a lock whose pid was reused is broken at the absolute bound, two processes breaking the same stale lock at once still produce one spend, a pid owned by another user counts as alive, the browser port says its lock is single-context, and a failed rename leaves the grants file as it was.
- **QUEUE-SCHEDULE (6)**: two processes cannot both approve and run the same queued item; five adds at once keep five entries; an entry is taken once and the second take gets nothing; five daemons cannot both claim the same due task; a holder whose lock was replaced sees it and does not release the new lock; five registrations at once keep all five.
- **CHECKPOINT (5)**: one is written after exactly N appends; a clean close writes one; 0 turns it off; a failed write does not block the append and is reported and recorded; a failed write does not reset the counter, so the next append retries.
- **DOCS (3)**: no README carries a claim that is no longer true; both READMEs say what tamper-evident detects and what it does not; the uncovered list names the checkpoint beside the chain, not only its existence.
- **PERSIST (4)**: a grant created in one process still holds in the next one, with its scope, conditions, budget, spent uses and expiry, and still covers the step it names; the ledger is one chain across two runs and the second run's export carries the first; an edit in an earlier run is caught at its sequence number and the next start refuses to append; two processes appending 20 events each produce 40 events in one contiguous chain.
- **SCHEDULE (5)**: a task fires at its time with nobody at the keyboard and the console says what ran; a scheduled run queues the step outside its grant instead of blocking, and never asks a person a question; a task whose time passed while the daemon was down runs exactly once on the next start; a run interrupted by a dead daemon is reported and never silently repeated; register, list and remove survive the process, and a time is parsed rather than guessed.
- **AGENT (14)**: a full scripted task from plan to verified ledger; a `no` that stops the task and leaves no message; Arabic output in Arabic and English in English with the identical machine structure; a refusal in the request's language with an English code; no tool outside the gateway; the model used only with a key and the key never in the ledger or the output; a model proposing an unknown action refused by the kernel; the registry as the extension point; an unattended run under a grant; a breached condition refusing (ceiling, target, expiry); a grant that an agent cannot create, cannot cover R4, and cannot be written without an expiry; a request with no recipient; the schedule time computed; an edited export failing its own check.
- **TAINT (8)**: a value is classified by where it came from, and the destination fields are declared; the trace names the field a page filled in and the tool it came from; a page cannot choose the recipient, so the run is refused with `TAINTED_DESTINATION`, the address is named in the refusal and the ledger, and `email.send` never runs; a model that claims its values came from the user is overruled; the demo's own body, built from search results, carries the mark in both languages while the send still runs; an address the user typed carries no mark; and a tainted path is refused the same way as a tainted recipient.
- **PRICING (8)**: decimal prices add exactly (`0.1 + 0.2` is `0.3`, `19.99` three times is `59.97`); a floating point number is refused rather than converted; the file is one map with a version and an effective date; a change needs an explicit approval and records old, new, who and when in both the file and the ledger; the operation is R3 and the registry carries the row; a refusal or a non-owner changes nothing and is recorded; a quote keeps the price it was quoted at after a later change; and the minimum amount is a config value with a TODO, not an invented number.
- **LEDGER / GATEWAY / POLICY (3)**: deleting an event fails the chain and reports the first broken index as a sequence gap, and of two edits the earliest is the one reported; and every gateway failure code - signature, expiry, revocation, binding, maxUses, action outside allowedActions, scope - denies the call and writes exactly one security incident naming that code, with the denial pointing at the incident it wrote; and each of the policy's three decisions carries a code and a non-empty reason, and that reason is the one the ledger keeps.
- **DEFECT (3)**: clearing the state archives the chain instead of destroying it, and the new chain's first event names the head it continues from - with a non-owner refused; a simulated send never reports V3 or above, with the report saying it was not delivered; and each step is verified at its own level, so an R1 write next to an R3 send reports V2 data validity instead of inheriting the send's security review.
- **PLANNER (8)**: a model plan completes through the gate over Node's own http transport against a fake OpenAI-compatible endpoint; a model claiming R0 for a send is overruled and the claim is printed; a riskLevel smuggled inside params fails closed at R4; missing parameters fail closed at R4; prose instead of a plan is refused and nothing runs; `classify()` itself; and a walk over every registered tool that fails on any tool the risk table cannot classify, checks that every table level is either carried by a registered tool or declared as not shipped (R2 and R4 are the declared gaps), and denies an unregistered action instead of defaulting it. The same test states the R0 side channel: web.search is R0, but the query itself leaves the machine.
- **HARDENING (6)**: one kernel key per workspace, shared by every agent that reaches that authority and stable for as long as it runs, a different workspace with a different key, and no private key file on disk at all while the public half is written for a verifier; an export verifying against the published key while a re-signed one is refused; a device clock behind the highest time seen refusing the run and recording it; an anchor carrying a real block from a public chain and a check that catches a different chain; the anchor signed by the kernel with the highest-seen time beside it; and OpenTimestamps submitting to every calendar, keeping each proof byte for byte, and failing when every calendar refuses.
- **RELAY (4)**: the allowlist is exact addresses and domains and nothing else; the relay refuses without a token, without an allowlist and off the allowlist; a good request is delivered over real SMTP and the rate limit then stops the next one; and the browser mail client reaches it and reports `transport: relay`.
- **BROWSER (9)**: the page is one self-contained file and its bundle defines the core; its SHA-256 matches Node byte for byte including Arabic, and its ids are random; a full task in the page produces the same ledger events in the same order as the Node agent; a `no` at the gate stops the task and the refusal is recorded; an edited capsule is refused and another page's kernel cannot mint for this one; an edit to an earlier event breaks the chain at its sequence number; a grant created in one page still covers a gated step after a reload, without asking the dialog again; the mail tool writes a real message and reports `sent:false`; and the bundle carries no Node built-in while the bundler refuses one.
- **TOOLS (12)**: the search parser reads a page captured from a real DuckDuckGo response, unwraps the redirect links and drops the ads; a page with nothing parseable throws instead of reporting an empty world; Brave sends the key in a header and never echoes it; the library default stays offline and the command line default is the live web; an Arabic subject is encoded as an RFC 2047 word, the body decodes back byte for byte, and a newline in a subject cannot become a header; a real SMTP server receives the message and the ledger records it; AUTH PLAIN logs in for real and the password never reaches the result, the transcript or the ledger; a refused recipient fails the step and nothing is reported as sent; STARTTLS is taken when offered, with EHLO again after the upgrade; with no server the result says `sent:false`; and the network seam is three files while the core still reaches none of it.
- **RUNTIME (5)**: the core reaches no Node built-in and the crypto port is the only binding; the signing key and the port are reachable from exactly the right files; the agent touches the filesystem in one file and the network only where it is meant to; nothing knows a blockchain exists; the package stays dependency-free.
- **INTENT**: a request in Arabic and its English pair produce the same plan, archiving is understood in both languages and stays R2, an unknown request fails closed with `NO_STEPS`, and an English request walks the full path from the R3 gate to `COMPLETED`.
- **CAPSULE / RISK / STATE**: every section-4 field exists with the right type; the table maps each level to an approval and a verification; R4 is refused; the model cannot lower a level; task states advance in order and terminal states stay terminal.
- **VERIFICATION**: V1, V2, V3 and V4 run at the level the table assigns, and an R2 action with no independent source fails instead of passing quietly.
- **AOCS**: repeated incidents move the agent to RESTRICTED, then QUARANTINED, and the gateway stops it.
- **STRUCTURE**: the signing key lives in `kernel.js` only; the orchestrator imports neither the kernel nor policy nor risk; zero dependencies; no network in the core; no Pi code at all.
- **DEMO-ENGINE**: the engine inside the demo page runs in a sandbox, and its SHA-256 and HMAC-SHA256 are compared with Node's, character by character, including Arabic text.

## What this does not do (ما لا يفعله هذا)

Say it plainly, because a security tool that oversells itself is worse than none:

- **The gate is its own process; the tools, the files and the human key are not.** This is a prototype, not a production security boundary. The three counters that make a capsule single-use are read back from the chain, so a restart does not hand them back; a standing grant's capacity is spent under a lock that works across processes; the authority holds the signing key in memory and the agent process holds none. What that leaves: the tools run in the agent process, the workspace files are shared, and a same-uid attacker on the phone can still reach whatever that user can reach.
- **The scripted planner is rules, not understanding.** It matches Arabic and English keywords; wording outside the closed vocabulary maps to no steps and the task fails with `NO_STEPS`. Set `HORUS_MODEL_KEY` for the model planner. Either way the planner is only a planner: it returns steps and the kernel decides, so a bad plan stops at the gate rather than running.
- **No database.** The state is files in `state/`, and it is the only copy: no Postgres, no Redis, no replication, no backup.
- **The mail is SMTP, not a mail provider API.** A username and password in the environment, one recipient per message, no attachments, no DKIM, no retry and no bounce handling. No OAuth, so a two-factor Gmail account needs an app password.
- **The live search depends on someone else's page.** DuckDuckGo's HTML today, and a change there is a thrown error rather than a quiet empty result. Brave with a key is the stable path.
- **The library default search is a bundled sample index.** Not a search engine, and its URLs are not real pages; the command line uses the live web and says so on its first line.
- **The daemon is one process on one machine.** No service file, no supervision, no cron integration, no second daemon: if it is down, a task runs late on the next start and not before.
- **The chain is unkeyed, and "tamper-evident" here means something precise.** See [What tamper-evident means, exactly](#what-tamper-evident-means-exactly): an edit or a deletion in the middle is always caught; a tail deletion and a full rebuild are caught only against a checkpoint or an anchor pinned outside the store, and the checkpoint itself sits beside the chain.
- **A standing grant is a file on disk.** It survives the process, not the disk, and anyone who can write the workspace can write it. The kernel refuses a grant the chain does not know about, and the chain is the same file family, so this is tamper evidence, not tamper proofing.
- **No Pi Network, no blockchain, no wallet.** Deliberately out of this version, and a test fails if any appears.
- **The gate is a per-process object; the files are what cross processes.** The grants file and the ledger are read and written under locks that work across processes, so two daemons cannot spend one use or write one sequence number twice. The signing key is not shared: each process that runs the kernel holds its own, from the same workspace key file. This is tamper evidence, not a security boundary.
- **The OpenTimestamps proof shows the ledger head existed by a given time.** It says nothing about events appended after the last anchor, and a proof stays pending until a Bitcoin block confirms it.
- **The workspace stores the highest time it has seen and refuses to run if the device clock is behind it.** Anyone who can write the workspace can lower that value, so this catches a rolled-back clock, not a hostile writer.
- **Provenance is traced by string comparison, not by a dataflow graph.** A value copied out of a tool result is marked in the dialog, and a tool-derived destination is refused, but a value the model reworded between the page and the parameter is not caught, and a value that appears in both the request and a tool result counts as the request's. It narrows the hole the demo had - a page writing into a message sent in the user's name - it does not close it.
- **R4 is not implemented.** It is disabled by decision, and there is no real re-authentication or full policy grant behind it.
- **The price list charges nobody.** It is a versioned map of decimal prices with an approval and a ledger record for each change, and a quote records the version it came from. There is no billing, no invoice, no payment and no minimum amount: `piMinAmount` is `null` with a TODO, because nobody has supplied the real value.
- **R2 and R4 exist in the table and in the core, not in this build:** the shipped agent registers no R2 tool and R4 is refused outright by policy, so its four tools cover R0, R1 and R3.
- **AOCS is not a separate process.** It is a separate object with limited power inside the same process. Section 7's requirement (a process and credentials separate from the orchestrator) is **not met**.
- **Module boundaries are enforced by structural tests and review, not by real isolation.** JavaScript is not a sandbox. What stops an ungated call is that `registry.execute` refuses without a ticket and the gateway is the only code that holds the tools, and the tests prove a direct handler call leaves no trace in the ledger.
- **V3 is not always real.** If a tool registers no `independentVerify`, verification fails (fail closed) instead of pretending it verified.
- **The rebuilt counters are only as good as the chain.** Uses, nonces and idempotency keys are read back from the ledger at startup, so a restart no longer forgets them; but a replay recovered that way returns `ALREADY_EXECUTED` rather than the original result, because the result itself is not kept anywhere.
- **A failure that is not a refusal writes no security incident, on purpose.** `TOOL_ERROR` (the tool threw) and `VERIFICATION_FAILED` (the result did not verify) return `ok: false` and are recorded as `tool.failed` and `verification.result`. Only a refusal made before execution writes `security.incident`.
- **What happens when the ledger itself cannot be written is now defined.** If the intent to run cannot be recorded, nothing runs (`LEDGER_UNAVAILABLE`, the tool is not called). If the effect happened and the record did not, the call returns `ok: true` with `code: EFFECT_UNRECORDED`, `recorded: false`, and the event is spilled to `<ledger>.pending.jsonl` for the next open to append. A full disk cannot be closed by software; what changed is that the behaviour is defined, tested, and said out loud.
- **The key is in memory.** No vault, no rotation, no hardware-backed signing.
- **One private key is committed in the tree on purpose.** `tests/fixtures/tls-key.pem` is a throwaway self-signed key, generated once so the local STARTTLS test server has a certificate to serve. It protects nothing, it authenticates nothing, it is not a credential for any service, and it is the only private key in this repository. A secret scanner will flag it, and that flag is all it is; the file says the same thing in its own first lines.
- **The browser build is a prototype of the same prototype.** Its signature is a MAC rather than Ed25519, its mail writes a file instead of sending, its search is the bundled index until a CORS endpoint is configured, and its state is one browser's `localStorage`. It proves the core ports without a rewrite; it is not a hardened build.
- **Pi Browser is untested.** The page needs nothing a webview cannot do, but nobody has opened it inside Pi Browser and said so.
- **No pricing, no invoices, no licence server.**

## What tamper-evident means, exactly

**What it detects.** An edit to any event in the middle of the chain, and a deletion of events from the middle, is always caught: every event carries the hash of the one before it, so the links after the change no longer match, and `verify()` reports the first broken index and its sequence number. An edit to the newest event is caught before the next append, and the ledger locks rather than growing on top of it.

**What it does not detect.** A deletion at the end of the chain, and a rebuild of the whole chain with every hash recomputed, are invisible to the links: a shorter chain is still a chain, and a rebuilt one hashes perfectly. Both are caught only against something held outside the chain, which in this repository means the checkpoint written beside it (`checkpointEvery`, `ledger.checkpoint()`) or an OpenTimestamps anchor of the head. And the checkpoint sits beside the chain, in the same store: whoever can rebuild the chain can rewrite the checkpoint to match it. It only helps when the checkpoint, or the last hash, is pinned somewhere that writer cannot reach. Nothing signs the events individually, and none of this is tamper proofing.

## What is not covered, in one place

- A tail deletion between the last checkpoint and now. It is invisible until the next checkpoint lands, and then it is reported as a length mismatch, not as the deletion it was.
- A full chain rebuild when no checkpoint or anchor is pinned outside the store. The rebuilt chain verifies, and the checkpoint beside it can be rewritten to match.
- Two tabs on the same browser storage. The browser port's lock is a single-context claim (`exclusiveLockSupport: 'single-context'`), so two tabs over one `localStorage` are not protected against each other.
- A revocation lost against a concurrent grant creation. Creating a grant and revoking one are separate writes to the grants file, and a revocation that lands between another process's read and its write can be overwritten by it.
- A hostile writer who can write the workspace. The chain, the grants file, the queue, the schedule and the key are files there. Each is evidence of what happened; none is protection against someone who can write it.

## Repository layout

| Path | Its single responsibility |
| --- | --- |
| `agent/cli.js` | the one command: request, flags, queue, grants, `schedule`, `daemon`, `state` |
| `horus` | the executable: `./horus ...` is `node agent/cli.js ...` |
| `agent/daemon.js` | the daemon: fires what is due, records every run, never waits for a person |
| `agent/schedule.js` | the registered tasks and their times, in a file that survives the process |
| `agent/persistence.js` | the journal, the grants store and the one state directory |
| `agent/time.js` | `--at` / `--in` parsing and the next daily occurrence |
| `agent/agent.js` | the agent: plan, gate, execute through the gateway, ledger, summary |
| `agent/planner.js` | two planners behind one interface: scripted rules and your model |
| `agent/model.js` | the OpenAI-compatible client, key from the environment, never stored |
| `agent/model.http.js` | the transport: Node's own http/https, one named file, swapped for a page stand-in in the browser build |
| `agent/tools.js` | the four tools and the extension point |
| `agent/search.js` + `agent/corpus.json` | the search transport: the live web (DuckDuckGo, Brave), your endpoint, or the offline sample index |
| `agent/mailer.js` | the mail seam: composes the RFC 5322 message, picks the transport, and holds no socket |
| `agent/mailer.smtp.js` | the SMTP client on `net` and `tls`: STARTTLS, AUTH, dot-stuffing, the server's own reply |
| `agent/text.js` | the small runtime-agnostic text helpers the search and the mail share (entities, base64) |
| `agent/storage.browser.js` | the storage port over localStorage, with a memory fallback |
| `src/adapters/crypto.browser.js` | the crypto port in a page: synchronous SHA-256, HMAC-SHA256 signatures |
| `web/entry.js` | the browser entry point: the same agent, wired to the browser adapters |
| `web/page.template.html` | the page: request, gate dialog, ledger, grants and queue |
| `tools/bundle.js` | the dependency-free bundler that writes `docs/horus-browser.html` |
| `agent/anchor.js` | anchors the head to a public chain's tip, and checks a stored anchor |
| `agent/ots.js` | submits the digest to OpenTimestamps calendars and keeps their proofs |
| `agent/clock.js` | the highest time seen, and the refusal when the clock goes backwards |
| `agent/keys-store.js` | the old on-disk keystore: the node build writes no kernel key file any more and nothing in it uses this module |
| `agent/mailer.relay.js` | the browser's mail transport: the composed message, handed to a relay |
| `tools/relay.js` | the relay: token, allowlist, parameter match, rate limit, then SMTP |
| `tools/preflight.js` | the three pre-publish checks as one command: key scan, proof the mail path sends nothing, clear called directly with no UI |
| `docs/horus-browser.html` | the browser build itself: the generated page, served by GitHub Pages |
| `agent/report.js` | the report and the email body, in the request's language |
| `agent/approval.js` | the terminal prompt, and a scripted channel for the tests |
| `agent/queue.js` | the approval queue: what waits for a human, in a JSON file |
| `agent/i18n.js` | every human-facing string, in Arabic and English |
| `agent/storage.js` / `agent/storage.node.js` | the storage seam, and its Node implementation |
| `src/crypto-port.js` / `src/adapters/crypto.node.js` | the crypto seam, and its Node implementation |
| `src/scope.js` | one scope language, shared by the capsule check and the grant check |
| `src/contracts.js` | risk table R0–R4, task and agent state machines, capsule shape |
| `src/keys.js` | Ed25519 key generation, reachable by the kernel only |
| `src/canonical.js` | canonical JSON + SHA-256 |
| `src/ledger.js` | append-only ledger with a hash chain, a pure `verifyChain`, and one chain across runs |
| `src/registry.js` | ToolRegistry: the closed list of actions, and no execution without a gateway ticket |
| `src/policy.js` | ALLOW / DENY / NEEDS_APPROVAL with a reason |
| `src/risk.js` | deterministic classification; a model may raise the level, never lower it |
| `src/risk-rules.js` | the parameter reading: the schema check and the value rules, and R4 when a call cannot be read |
| `src/kernel.js` | the kernel: assessment, approvals, standing grants, the signed capsule, revocation |
| `src/gateway.js` | the six checks on every call, and double-execution prevention |
| `src/verification.js` | V1 shape, V2 data validity, V3 independent check, V4 security review, V5 final |
| `src/provenance.js` | where a parameter value came from: the request, a tool result, or neither, and which fields are destinations |
| `agent/pricing.js` | the price list: decimal strings, versions with an effective date, and an R3 change that asks the owner |
| `src/aocs.js` | independent monitoring, stop and quarantine, release by a human only |
| `src/memory.js` | context only: everything it returns has `authority: 'none'` |
| `src/intent.js` | intent and plan, with no authority at all |
| `src/orchestrator.js` | runs the plan through the gateway only, and holds no key and no tool |
| `src/pipeline.js` | the wiring and the task state machine |
| `examples/quickstart.js` | the smallest runnable example: gate, approval, refusal, ledger |
| `docs/run-en.txt`, `docs/run-ar.txt`, `docs/run-live-search.txt`, `docs/run-smtp.txt`, `docs/run-automation.txt`, `docs/run-daemon.txt` | real console output: both languages, the live search, a real SMTP delivery opened on the server, the automation walkthrough, and the daemon firing a task |
| `docs/runtime-port.md` | what a browser port has to implement |
| `docs/demo.html` | the single-file Arabic demo page, live at https://wael-instinct.github.io/horus/demo.html |
| `tests/` | the 113 tests, with a runner that needs nothing, a real SMTP server for the mail tests, and a sandbox that runs the browser bundle |

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md). Short version: run the tests, keep zero dependencies, and if you weaken an invariant, say so in the pull request instead of quietly deleting its test.

## License

AGPL-3.0, copyright Wael Sabry George. See [LICENSE](LICENSE).

The licence changed from MIT on 2026-12-13. Commits up to and including `88318d6` were published under MIT and stay under MIT; everything from the licence commit forward is AGPL-3.0. The reason is the one AGPL exists for: this is a system that runs as a service, and anyone who runs a modified HORUS for other people has to publish their changes to it. If you want to use it in closed source, ask me for a commercial licence instead of assuming one.
