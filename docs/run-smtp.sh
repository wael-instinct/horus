#!/usr/bin/env bash
# Reproduces docs/run-smtp.txt: the email really leaves the machine.
#
# A throwaway SMTP account is created on Ethereal (a mail sink built for testing: no signup, no real
# person's mailbox), the agent sends through it over STARTTLS with AUTH PLAIN, and the delivered
# message is then opened from the server's own message id to prove it arrived. The password lives in
# this shell only; the tool never logs it, never puts it in a result and never writes it to the
# ledger, and a test asserts exactly that.
#
# Run from the repository root:  bash docs/run-smtp.sh
set -u
WS=".horus-workspace-smtp"
OUT="$(mktemp)"
ACC="$(mktemp)"
rm -rf "$WS"

node -e "
fetch('https://api.nodemailer.com/user', {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ requestor: 'horus', version: '0.4.0' })
}).then((r) => r.json()).then((j) => require('fs').writeFileSync(process.argv[1], JSON.stringify(j)));
" "$ACC" || { echo "could not create a test SMTP account"; exit 1; }

field() {
  node -e "
const account = JSON.parse(require('fs').readFileSync(process.argv[1], 'utf8'));
const path = process.argv[2].split('.');
console.log(path.reduce((value, key) => value[key], account));
" "$ACC" "$1"
}

export HORUS_SMTP_HOST=$(field smtp.host)
export HORUS_SMTP_PORT=$(field smtp.port)
export HORUS_SMTP_USER=$(field user)
export HORUS_SMTP_PASS=$(field pass)
export HORUS_MAIL_FROM="$HORUS_SMTP_USER"

if [ -z "$HORUS_SMTP_HOST" ] || [ -z "$HORUS_SMTP_USER" ]; then
  echo "the test account came back without an SMTP host or user; nothing was sent"
  rm -f "$ACC"
  exit 1
fi

echo "smtp test account: $HORUS_SMTP_USER at $HORUS_SMTP_HOST:$HORUS_SMTP_PORT (Ethereal, a mail sink)"
echo

printf 'y\n' | node agent/cli.js --workspace "$WS" \
  "search for AI agent governance, write a report and email it to $HORUS_SMTP_USER" | tee "$OUT"

MSGID=$(grep -o 'MSGID=[A-Za-z0-9._=-]*' "$OUT" | head -1 | cut -d= -f2)

echo
echo "=== the message on the server, opened by the id the server itself gave back"
echo "https://ethereal.email/message/$MSGID"
node -e "
fetch('https://ethereal.email/message/' + process.argv[1]).then((r) => r.text()).then((html) => {
  const title = html.match(/<title>([^<]*)<\/title>/);
  console.log('subject as the server holds it: ' + (title ? title[1] : '(no title)'));
});
" "$MSGID"

echo
echo "=== the same thing in Arabic: the subject and the body have to survive the wire"
OUT2="$(mktemp)"
printf 'y\n' | node agent/cli.js --workspace "$WS" \
  "ابحث عن حوكمة وكلاء الذكاء الاصطناعي واكتب تقرير وابعته لـ $HORUS_SMTP_USER" | tee "$OUT2"
MSGID2=$(grep -o 'MSGID=[A-Za-z0-9._=-]*' "$OUT2" | head -1 | cut -d= -f2)
node -e "
fetch('https://ethereal.email/message/' + process.argv[1]).then((r) => r.text()).then((html) => {
  const title = html.match(/<title>([^<]*)<\/title>/);
  console.log('subject as the server holds it: ' + (title ? title[1] : '(no title)'));
  console.log('https://ethereal.email/message/' + process.argv[1]);
});
" "$MSGID2"

echo
echo "=== the exact bytes that went on the wire (the copies the tool kept for the audit)"
for file in "$WS"/outbox/sent/*.eml; do
  echo "--- $(basename "$file")"
  head -9 "$file"
done

rm -rf "$WS" "$ACC" "$OUT" "$OUT2"
