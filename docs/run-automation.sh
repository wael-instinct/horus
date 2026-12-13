#!/usr/bin/env bash
# Reproduces docs/run-automation.txt: automation under a standing grant, a step that is outside
# the grant and waits in the queue, and the human approving it afterwards.
# Run from the repository root:  bash docs/run-automation.sh
set -u
# The bundled sample index, so the transcript is reproducible without a network.
export HORUS_SEARCH_PROVIDER=offline
WS=".horus-workspace-automation"
rm -rf "$WS"
REQ="search for AI agent governance and email the summary to demo@example.com"

echo "=== 1) an unattended run under a grant that covers the read and the write, but not the send"
node agent/cli.js --workspace "$WS" --run-now \
  --capability morning-summary --grant-id morning-summary \
  --grant-actions web.search,files.write --grant-days 7 \
  --grant-to demo@example.com --grant-max-uses 7 --grant-per-day 1 \
  "$REQ"

echo
echo "=== 2) the queue, next time a person opens it"
node agent/cli.js --workspace "$WS" --queue

echo
echo "=== 3) the human approves the queued step"
QID=$(node -e "console.log(require('./$WS/queue.json').items[0].id)")
node agent/cli.js --workspace "$WS" --approve "$QID"

echo
echo "=== 4) a run under a grant that does cover the send: nothing waits"
node agent/cli.js --workspace "$WS" --run-now \
  --capability morning-summary-full --grant-id morning-summary-full \
  --grant-actions web.search,files.write,email.send --grant-days 7 \
  --grant-to demo@example.com --grant-max-uses 7 --grant-per-day 1 \
  "$REQ"

echo
echo "=== 5) the queue is empty again"
node agent/cli.js --workspace "$WS" --queue
rm -rf "$WS"
