#!/usr/bin/env bash
# Reproduces docs/run-live-search.txt: the one command, with the live web behind web.search.
#
# The search leaves the machine and comes back with real pages. The email still stops at the gate,
# and with no SMTP server configured the send is written to outbox/ and the result says sent:false,
# which is the honest fallback.
#
# Run from the repository root:  bash docs/run-live-search.sh
set -u
WS=".horus-workspace-live"
rm -rf "$WS"

printf 'y\n' | node agent/cli.js --workspace "$WS" \
  "search for AI agent governance, write a report and email it to demo@example.com"

echo
echo "=== the sources the search actually returned, as they landed in the report"
sed -n '/^## Sources/,/^## Summary/p' "$WS"/runs/*/report.md

echo
echo "=== the same thing in Arabic"
printf 'y\n' | node agent/cli.js --workspace "$WS" \
  "ابحث عن حوكمة وكلاء الذكاء الاصطناعي واكتب تقرير وابعته لـ demo@example.com"

echo
echo "=== the ledger's view of the search and the send"
node -e "
const fs = require('fs');
const events = fs.readFileSync(process.argv[1] + '/state/ledger.jsonl', 'utf8').trim().split('\n').map(JSON.parse);
for (const event of events) {
  if (event.type === 'tool.executed' || event.type === 'verification.result') {
    const data = event.data;
    console.log(event.seq + '  ' + event.type.padEnd(20) + ' ' + data.action +
      (data.passed === undefined ? '' : '  verified: ' + data.passed));
  }
}
" "$WS"
rm -rf "$WS"
