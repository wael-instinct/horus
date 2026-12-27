# Pi scam check (HORUS)

Paste a link or a message you received and get a verdict before you open it. The page runs on the
HORUS core's ledger: every check and every approval is appended to the same hash chain the CLI
writes, and an edit to any line is visible.

- Live page: https://wael-instinct.github.io/pi-check/
- Built file: `docs/pi-check.html` (one file, no network, no build tool at runtime)
- Source of the published page: `https://github.com/wael-instinct/pi-check` (a copy of the built file)

## Run it

    node pi-check/corpus.js     # rebuild corpus.json from the patterns and sources
    node pi-check/run.js        # score the corpus
    node pi-check/holdout.js    # held-out set 1
    node pi-check/holdout2.js   # held-out set 2
    node pi-check/build.js      # bundle docs/pi-check.html
    node pi-check/page.test.js  # run the built page's own script in a sandbox

## How it decides

Two kinds of signal, kept apart on purpose:

- **The link.** A published scam hostname, a lookalike of an official domain, punycode, a raw IP, an
  `@` in front of the host, an official name used as a subdomain, or an installer download convict on
  their own. A shortener, an odd TLD or plain `http` only count when the message is also asking for
  something.
- **The text.** Every rule has a gate, because the words alone prove nothing: an official safety page
  and a scam both say "passphrase". A keyword counts when the text asks the reader to act, or points
  somewhere unverified, or claims to be the Pi team. A warning ("never share your passphrase"), a news
  report ("researchers found that the pages ask for 24 words") and a question ("can I restore my
  wallet with the passphrase?") ask nothing, so they stay clean.

## The corpus

`corpus.json` holds 468 cases: 352 malicious and 116 benign. Each one names the source it comes from
in `sources.js` - the Pi Safety Center, the Pi wallet-safety post, the 02-21-2025 safety notice, the
unauthorised-activities notice, PiNet.help's published scam list, Bitdefender on the Pi2Day campaign,
Bitget Academy on lookalike domains, BSCN on the December 2026 memo-link campaign, cyfar.ca on the SMS
campaign, AhnLab on the Korean reward smishing, Cryptonomist on the fake DEX links, Harry Denley on
shortened links, and Reddit reports of the wallet-validation script.

## What is not built

- **Pi login.** The page works without it. Wiring `Pi.authenticate` needs the app registered on
  Mainnet in the Pi Developer Portal with this page's URL, which is a step only the account owner can
  take. Nothing here asks for a passphrase, a password or a code.
- **The kernel capsule gate.** The page uses the core's ledger and browser crypto port. It does not
  mint capsules through the kernel: the only risky actions are local (opening a link, copying a
  report), and the full agent loop that mints capsules is not a small wrapper around this page.
