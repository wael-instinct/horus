#!/usr/bin/env node
// Pre-publish checks, as commands instead of inspection. Run: node tools/preflight.js
// Each check prints what it found; the exit code is non-zero if any of them fails.
// Nothing here is a mock: the email and clear checks build a real agent in a temp
// workspace and call the same code the CLI and the page call.
'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');

const { execFileSync } = require('child_process');

const root = path.join(__dirname, '..');
const { createAgent } = require(path.join(root, 'agent', 'agent'));
const { createScriptedApproval } = require(path.join(root, 'agent', 'approval'));

let failed = 0;
function say(line) { console.log(line); }
function check(ok, line) { say((ok ? 'ok   ' : 'FAIL ') + line); if (!ok) failed += 1; }

// ---------------------------------------------------------------- 1. no key in the published pages
// The check is about what is published, so it reads the files git tracks. A working directory
// also holds ignored state - a kernel key in .horus-workspace, an outbox, a test workspace - and
// flagging those would be a false alarm about a file nobody can clone.
function trackedFiles() {
  try {
    const listed = execFileSync('git', ['ls-files'], { cwd: root, encoding: 'utf8' });
    const files = listed.split('\n').map((line) => line.trim()).filter(Boolean);
    if (files.length > 0) return files.map((rel) => path.join(root, rel));
  } catch (err) {
    // No git here: fall back to walking, and skip the two directories that hold local state.
  }
  const out = [];
  (function walk(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.name === '.git' || entry.name === 'node_modules' || entry.name.startsWith('.horus-workspace')) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else out.push(full);
    }
  })(root);
  return out;
}

function keyCheck() {
  say('== 1. key material ==');
  const files = trackedFiles();
  const withKey = [];
  for (const file of files) {
    let text;
    try { text = fs.readFileSync(file, 'utf8'); } catch { continue; }
    if (/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(text)) withKey.push(path.relative(root, file));
  }
  say('files containing a private key header: ' + (withKey.length ? withKey.join(', ') : 'none'));
  // The one that is expected: the throwaway self-signed key the STARTTLS test server serves.
  // It is committed on purpose and the file says so in its first lines.
  const expected = 'tests/fixtures/tls-key.pem';
  const unexpected = withKey.filter((f) => f !== expected);
  check(unexpected.length === 0, 'no private key outside ' + expected);

  const pages = ['docs/horus-browser.html', 'docs/demo.html'];
  for (const page of pages) {
    const text = fs.readFileSync(path.join(root, page), 'utf8');
    const headers = (text.match(/-----BEGIN [A-Z ]*PRIVATE KEY-----/g) || []).length;
    const openai = (text.match(/sk-[A-Za-z0-9]{20,}/g) || []).length;
    const blobs = (text.match(/[A-Za-z0-9+/]{80,}={0,2}/g) || []).length;
    check(headers === 0 && openai === 0 && blobs === 0,
      page + ': private key headers ' + headers + ', sk- tokens ' + openai + ', 80+ char base64 blobs ' + blobs);
  }
}

// ---------------------------------------------------------------- 2. nothing here sends an email
async function emailCheck() {
  say('');
  say('== 2. the email path ==');
  const ws = path.join(os.tmpdir(), 'horus-preflight-mail-' + Date.now());
  const agent = createAgent({
    userId: 'user-wael', workspace: ws, out: () => {},
    approval: createScriptedApproval({ answers: ['y'] }), env: {}, mode: 'scripted'
  });
  const run = await agent.run({
    request: 'search for AI agent governance, write a report and email it to demo@example.com',
    lang: 'en', authority: { kind: 'human', userId: 'user-wael' }
  });
  const rows = (run.results || []).filter((r) => r && r.action === 'email.send');
  say('run status: ' + run.status + ' | email.send rows: ' + rows.length);
  let ok = rows.length === 1;
  for (const row of rows) {
    const outcome = row.outcome || {};
    const data = (outcome.result && outcome.result.data) || {};
    const level = (outcome.verification && outcome.verification.level) || null;
    say('  outcome.status: ' + outcome.status + ' | verification.level: ' + level +
        ' | transport: ' + data.transport + ' | sent: ' + data.sent);
    ok = ok && outcome.status === 'simulated' && data.sent === false && level !== 'V4';
  }
  const outbox = path.join(ws, 'outbox');
  say('outbox files: ' + (fs.existsSync(outbox) ? fs.readdirSync(outbox).join(', ') : 'none'));
  say('smtp env in this process: ' + (process.env.HORUS_SMTP_HOST ? 'set' : 'not set'));
  check(ok, 'a simulated send is reported as simulated, not delivered, and never as V4');
}

// ---------------------------------------------------------------- 3. clearing is owner-only, with no UI
async function clearCheck() {
  say('');
  say('== 3. clear state, called directly, no UI ==');
  const ws = path.join(os.tmpdir(), 'horus-preflight-clear-' + Date.now());
  const build = (answers) => createAgent({
    userId: 'user-wael', workspace: ws, out: () => {},
    approval: createScriptedApproval({ answers }), env: {}, mode: 'scripted'
  });

  const stranger = await build(['y']).clearState({ authority: { kind: 'human', userId: 'someone-else' } });
  say('non-owner: ' + JSON.stringify({ ok: stranger.ok, code: stranger.code }));
  check(stranger.ok === false && stranger.code === 'NOT_OWNER', 'a non-owner is refused');

  const machine = await build(['y']).clearState({ authority: { kind: 'agent', userId: 'user-wael' } });
  say('authority.kind=agent: ' + JSON.stringify({ ok: machine.ok, code: machine.code }));
  check(machine.ok === false, 'an agent authority cannot clear the state');

  const no = await build(['n']).clearState({ authority: { kind: 'human', userId: 'user-wael' } });
  say('owner, approval answered no: ' + JSON.stringify({ ok: no.ok, code: no.code }));
  check(no.ok === false && no.code === 'REFUSED', 'a refused approval clears nothing');

  const yes = await build(['y']).clearState({ authority: { kind: 'human', userId: 'user-wael' }, lang: 'en' });
  say('owner, approval answered yes: ' + JSON.stringify({ ok: yes.ok, archivedTo: yes.archivedTo, previousHead: yes.previousHead }));
  const archived = yes.archivedTo ? fs.existsSync(path.join(ws, yes.archivedTo)) : false;
  say('archive written: ' + archived);
  check(yes.ok === true && archived, 'the owner clears it, and the old chain is archived first');
}

(async () => {
  keyCheck();
  await emailCheck();
  await clearCheck();
  say('');
  say(failed === 0 ? 'preflight: all checks passed' : 'preflight: ' + failed + ' check(s) failed');
  process.exitCode = failed === 0 ? 0 : 1;
})().catch((err) => {
  console.error('preflight threw: ' + (err && err.message ? err.message : err));
  process.exitCode = 1;
});
