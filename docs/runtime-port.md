# The runtime port

The core is written so it can run somewhere other than Node without being rewritten. That claim is
only worth something if the seams are real and tested, so here is exactly what a port has to
implement, and what is still missing.

Three ports, one idea: a single file binds a runtime, and everything else talks to the interface.

| Port | Interface | Node implementation | Swap for |
| --- | --- | --- | --- |
| crypto | `src/crypto-port.js` | `src/adapters/crypto.node.js` | WebCrypto |
| storage | `agent/storage.js` | `agent/storage.node.js` | memory, IndexedDB |
| mail | `agent/mailer.js` (composes the message, owns no socket) | `agent/mailer.smtp.js` (net + tls) | `fetch` to a relay that accepts the same message |

## The mail contract

`createMailer` decides the transport and returns `{ configured, describe, send, from, fromName }`.
`send({ to, subject, body, messageId })` resolves to `{ sent: true, transport, server, messageId,
response, accepted, transcript, raw }` or throws with the server's own code and text.

The message itself is composed in `agent/mailer.js` and is runtime-agnostic: it uses no `Buffer`,
no `btoa` and no Node built-in, and `agent/text.js` does the UTF-8 to base64 work by hand so both
runtimes produce identical bytes. A browser port replaces only the factory line inside `send()`
with a `fetch` call to a relay, and everything above it (the tool, the gate, the ledger, the
verification) stays exactly as it is.

Note what a browser cannot do here: a browser cannot open a raw TCP socket, so a browser build
cannot speak SMTP itself. It has to hand the composed message to an HTTP relay. That is a real
difference from the Node build, and the README says so rather than implying the two are identical.

## What v0.5 actually ships

The three ports have browser implementations now, and the page at `docs/horus-browser.html` runs the
same core through them:

| Port | Browser file | What it does | What it gives up |
| --- | --- | --- | --- |
| crypto | `src/adapters/crypto.browser.js` | synchronous SHA-256 in JavaScript, `crypto.getRandomValues` for ids, HMAC-SHA256 for the capsule | the signature is a MAC, so the verifier holds the signing secret; Ed25519 needs the async path below |
| storage | `agent/storage.browser.js` | `localStorage` with a memory fallback, same contract, `withLock` is a plain call | no cross-process lock, because a page has one thread; the store belongs to one browser |
| mail | `web/mailer.none.js` | throws, so the mail tool uses its file transport and says `sent:false` | no SMTP: a page cannot open a raw socket |

`tools/bundle.js` swaps exactly those three files into the require graph and writes one HTML file. It
refuses to emit a bundle if the graph reaches a Node built-in, which is what keeps the port honest
rather than hopeful. `tests/browser.test.js` runs the emitted bundle in a sandbox and compares its
ledger events with the Node agent's for the same request.

The mail seam is the one that still has an unimplemented half: `agent/mailer.js` takes its socket
work from one factory, so a browser build points that factory at a `fetch` to a relay that accepts
`{ from, to, raw }`. That relay does not exist in this repository, and the page says so instead of
pretending a file was delivered.

## The crypto contract

Seven functions. Nothing in `src/` calls anything else for a hash, an id or a signature.

```js
sha256(text)                                  -> hex string
randomHex(bytes)                              -> hex string
generateKeyPair()                             -> { publicKey, privateKey }   // opaque handles
publicKeyPem(publicKey)                       -> string
sign(canonicalText, privateKey)               -> base64 string
verify(canonicalText, publicKey, signature)   -> boolean
```

`tests/runtime.test.js` fails if any file under `src/` imports a Node built-in other than the one
adapter, uses `Buffer` outside it, or reaches `process`.

## The storage contract

`sep, resolve, dirname, basename, isAbsolute, relative, cwd, exists, readText, writeText, mkdirp,
remove, list`.

The path helpers are pure string work and stay identical in a browser. Only the six I/O methods
change. `tests/runtime.test.js` fails if any agent file outside `agent/storage.node.js` imports
`fs`, `path` or `os`, or uses `__dirname`.

## The one honest problem with a browser port

**WebCrypto is promise-based and both ports are synchronous.** `crypto.subtle.digest` and
`crypto.subtle.sign` return promises, so a browser implementation of this contract has to choose:

1. **Ship a synchronous SHA-256 in JavaScript.** The demo page already contains one
   (`demo/engine-part.js`), and its output is compared with Node's byte for byte by a test. This
   keeps the whole core synchronous. Ed25519 would still need a synchronous implementation, which
   is the hard part, and writing your own curve arithmetic is not something to do casually.
2. **Make the signing path async.** `kernel.authorize`, `kernel.verifySignature` and the gateway's
   signature check return promises. Everything above the kernel already awaits (`runTask`,
   `resumeTask`, `gateway.execute`), so the change is contained: the kernel and its direct callers.
   The tests that call `kernel.authorize` synchronously would need an `await`, which is why this is
   a deliberate next step and not something to slip in tonight.

There is no third option where the browser signs synchronously and safely with the platform's own
crypto. Saying so is more useful than a port that pretends.

## What a browser port also has to answer

- **Randomness**: `crypto.getRandomValues` is fine for `randomHex`.
- **Key storage**: WebCrypto keys can be non-extractable, which is better than the Node version
  (where the private key is a plain object in memory). The port should keep them that way.
- **The terminal approval channel**: `agent/approval.js` uses `readline`. A browser build needs a
  third channel (a dialog, a phone approval) that answers the same `{ ask(view) }` interface.
- **The queue**: a JSON file today. IndexedDB, or the same file on a server, behind the storage port.
- **The ledger**: in memory, exported per run. A browser build that wants durability needs to store
  the export somewhere the writer cannot rewrite, or the chain proves less than it claims.

## What a port does not change

The risk table, the invariants, the capsule shape, the gateway checks, the approval model and the
ledger's hash chain. Those are the product. A port is plumbing.

No blockchain, no wallet, no Pi. The core does not know any of those exist, and a test fails if one
appears in `src/` or `agent/`.
