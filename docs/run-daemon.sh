#!/usr/bin/env bash
# Reproduces docs/run-daemon.txt. Four things, in one run:
#   1. a standing grant created in one process and read back in another,
#   2. the daemon firing a task that was registered a minute out, with nobody at the keyboard,
#   3. a scheduled run that queues what its grant does not cover instead of waiting for a person,
#   4. a task whose time passed while the daemon was down, running once on the next start.
# Then the persisted ledger, verified afterwards.
# Run from the repository root:  bash docs/run-daemon.sh
set -u
# The bundled sample index, so the transcript is reproducible without a network.
export HORUS_SEARCH_PROVIDER=offline
WS=".horus-workspace-daemon"
LOG="$(mktemp)"
rm -rf "$WS"
REQ="search for AI agent governance and email the summary to demo@example.com"

echo "=== 1) a standing grant, recorded by one process"
./horus --workspace "$WS" --capability morning-summary --grant-id morning-summary \
  --grant-actions web.search,files.write,email.send --grant-days 7 \
  --grant-to demo@example.com --grant-max-uses 7 --grant-per-day 1 --scripted
echo
echo "--- and read back by another process, from the file"
./horus state --workspace "$WS"

echo
echo "=== 2) a task registered one minute out"
./horus schedule add --workspace "$WS" --in 60s --capability morning-summary "$REQ"
./horus schedule list --workspace "$WS"

echo
echo "=== 3) the daemon stays up and fires it at its time"
./horus daemon --workspace "$WS" --tick 5 > "$LOG" 2>&1 &
DAEMON=$!
echo "\$ ./horus daemon --workspace $WS --tick 5 &   # pid $DAEMON"
echo "waiting for the task's time..."
sleep 72
kill -TERM "$DAEMON"
wait "$DAEMON" 2>/dev/null
cat "$LOG"

echo
echo "=== 4) a scheduled run whose grant does not cover the send: it queues, and the daemon moves on"
./horus --workspace "$WS" --capability read-only --grant-id read-only \
  --grant-actions web.search,files.write --grant-days 7 \
  --grant-max-uses 7 --grant-per-day 1 --scripted > /dev/null
./horus daemon --workspace "$WS" --tick 2 > "$LOG" 2>&1 &
DAEMON=$!
echo "\$ ./horus daemon --workspace $WS --tick 2 &   # pid $DAEMON"
./horus schedule add --workspace "$WS" --in 3s --capability read-only "$REQ"
sleep 9
kill -TERM "$DAEMON"
wait "$DAEMON" 2>/dev/null
cat "$LOG"
echo
echo "--- and the next time a person opens it, the queue is there"
./horus --workspace "$WS" --queue

echo
echo "=== 5) a task whose time passed while the daemon was down runs once on the next start"
./horus schedule add --workspace "$WS" --in 1s --capability morning-summary "$REQ"
sleep 2
echo "--- the daemon was not running when that time passed. Now it starts:"
./horus daemon --workspace "$WS" --once
echo "--- a second start must not run it again"
./horus daemon --workspace "$WS" --once

echo
echo "=== 6) the persisted ledger, verified afterwards"
./horus state --workspace "$WS"
RUN_ID=$(ls -t "$WS/runs" | head -1)
echo
echo "\$ ./horus --workspace $WS --verify-ledger $WS/runs/$RUN_ID/ledger.json"
./horus --workspace "$WS" --verify-ledger "$WS/runs/$RUN_ID/ledger.json"
echo
echo "--- the state directory is the whole of it:"
find "$WS/state" -type f | sort
rm -f "$LOG"
