# Contributing to HORUS

Small repository, short rules. Read them before a pull request.

## Run the tests first

```bash
node tests/run.js
```

84 tests, no install, a few seconds. A pull request that leaves the suite red will not be merged, and a pull request that makes the suite green by deleting a test will be closed.

## The rules that do not bend

- **Zero dependencies.** Node builtins only. No dev dependencies, no build step, no transpiler. The `STRUCTURE` tests enforce this.
- **No network in the core.** The gateway and the kernel must work on a phone with no connection. The tests check for `fetch`, `http`, `https` and `net` in `src/`. The only files allowed to reach the network are `agent/model.js` (your model), `agent/search.js` (the live search), and `agent/mailer.smtp.js` (the SMTP client); `tests/runtime.test.js` and `tests/tools.test.js` pin that, and nothing in `src/` may reach one at all.
- **Keep the runtime ports.** Nothing under `src/` imports a Node built-in: hashing, ids and signing go through `src/crypto-port.js`, and the agent's files through `agent/storage.js`. If you need a new capability from the platform, add it to the port, not to the caller. See `docs/runtime-port.md`.
- **A tool is a registration, not a special case.** A new tool goes into `agent/tools.js` with a level from the one table, a plan rule in `agent/planner.js`, and a test that it stops where its row says. Never give a tool its own approval path.
- **A standing grant has limits or it does not exist.** Actions, conditions in the scope language, a budget, an expiry. Never R4. If a change lets a grant cover something without a condition, it will be rejected.
- **Human text goes through `agent/i18n.js`, in both languages.** Error codes, JSON keys, ledger event names and tool ids stay English identifiers; everything a person reads follows the request's language.
- **Do not weaken an invariant.** If you think INV-01 to INV-10 is wrong, open an issue and argue it in the open. Do not quietly relax a check, and do not delete the test that pins it.
- **Two languages, one plan.** The intent rules exist in Arabic and in English. If you add a pattern to one, add its pair to the other and let `tests/intent.test.js` prove both sides map to the same plan.
- **Unknown is DENY.** New code paths fail closed. A missing key, a throwing engine or an unregistered action is a refusal, never a default allow.
- **The signing key stays in `kernel.js`.** A structural test asserts nothing else imports `keys.js`. Keep it that way.
- **Say what it does not do.** If your change makes one of the limits in the README wrong, update the README in the same pull request. English and Arabic both.

## Style

Plain CommonJS, `'use strict'`, two-space indent, single quotes, comments that explain the reason and not the syntax. Match the file you are editing.

## Language

Issues and pull requests in English or Arabic, either is fine. Error codes stay machine-readable English identifiers (`ACTION_NOT_ALLOWED`, `NO_SELF_AUTHORIZATION`, `R4_DISABLED`) because tests and callers match on them; human-readable messages may be either language.

## Security

If you find a way to execute a tool without a gateway ticket, to widen a capsule, or to make a revoked capsule work again, do not open a public issue with the exploit. Mail the maintainer first, then we publish it together with the fix.
