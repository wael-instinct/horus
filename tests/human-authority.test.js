'use strict';
// The human's signature: what it takes to grant an approval now, and the six things that have to fail.
//
// The kernel verifies an ed25519 signature over a statement whose fields it rebuilds itself. These
// tests attack that from the outside: the object literal, an expired statement, a replayed nonce, a
// statement for different params, a key that is not the enrolled one, and a passphrase that does not
// open the key file.
const fs = require('fs');
const os = require('os');
const path = require('path');
const a = require('./assert');
const port = require('../src/crypto-port');
const { canonical } = require('../src/canonical');
const { createAgent } = require('../agent/agent');
const humanKey = require('../agent/human-key');
const { createHarness, signFor } = require('./harness');

const HUMAN = { kind: 'human', userId: 'user-wael' };
const SEND = { to: 'client@example.com', subject: 'report', body: 'the body' };

function tempWorkspace(tag) {
  const dir = path.join(os.tmpdir(), 'horus-human-' + tag + '-' + port.randomHex(4));
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

// An agent on a real workspace, with a human key enrolled there and a signer that uses it. This is
// the CLI's shape: the agent holds the public key, and signing needs the passphrase.
function agentWithHuman(dir, passphrase) {
  humanKey.enrolHumanKey({ dir: path.join(dir, 'state'), passphrase });
  const signer = async (fields) => {
    const signed = humanKey.signApproval({
      dir: path.join(dir, 'state'), passphrase,
      userId: 'user-wael', taskId: fields.taskId, action: fields.action, riskLevel: fields.riskLevel,
      params: fields.params, policyVersion: fields.policyVersion
    });
    const body = Object.assign({}, signed.statement);
    delete body.signature;
    return { statement: body, signature: signed.signature };
  };
  return createAgent({
    userId: 'user-wael', workspace: dir, out: () => {}, env: {}, mode: 'scripted',
    approval: { ask: async () => true }, signStatement: signer
  });
}

module.exports = [
  {
    // The proof of concept, as a test: two lines built {kind:'human', userId} and it granted an R3
    // approval. It does not any more, and nothing is recorded.
    name: 'HUMAN - an authority object cannot grant an approval any more',
    fn: async () => {
      const h = createHarness();
      let refused = null;
      try {
        h.horus.kernel.grantApproval({ taskId: 't1', action: 'email.send', riskLevel: 'R3', authority: HUMAN, params: SEND });
      } catch (err) { refused = err; }
      a.ok(refused && /HUMAN_SIGNATURE_REQUIRED/.test(String(refused.message)), 'the object is refused: ' + String(refused && refused.message));
      a.equal(h.horus.kernel.listApprovals().length, 0, 'no approval was recorded');
      a.ok(h.horus.ledger.list().some((e) => e.type === 'security.incident' && e.data.incidentType === 'HUMAN_SIGNATURE_REQUIRED'),
        'the attempt is in the chain');

      // The same call with a real signature goes through, so the refusal is about the signature and
      // not about approvals being broken.
      const signed = h.horus.kernel.grantApproval({
        taskId: 't1', action: 'email.send', riskLevel: 'R3', params: SEND,
        statement: signFor(h, { taskId: 't1', action: 'email.send', riskLevel: 'R3', params: SEND })
      });
      a.ok(signed.id, 'a signed statement grants it');
      a.equal(signed.signedBy.kind, 'human-key', 'and the record says a key signed it');
      a.ok(signed.statement.nonce, 'with the nonce it spent');
    }
  },
  {
    name: 'HUMAN - an expired statement is refused',
    fn: async () => {
      const h = createHarness();
      const statement = signFor(h, { taskId: 't1', action: 'email.send', riskLevel: 'R3', params: SEND });
      h.clock.advance(6 * 60 * 1000);   // past the five-minute window
      let refused = null;
      try {
        h.horus.kernel.grantApproval({ taskId: 't1', action: 'email.send', riskLevel: 'R3', params: SEND, statement });
      } catch (err) { refused = err; }
      a.ok(refused && /STATEMENT_EXPIRED/.test(String(refused.message)), 'the expired statement is refused: ' + String(refused && refused.message));
      a.equal(h.horus.kernel.listApprovals().length, 0, 'and nothing was recorded');
    }
  },
  {
    // A nonce is spent once, and the file is what makes that true after a restart: the second agent
    // is a new process's worth of state on the same workspace.
    name: 'HUMAN - a replayed nonce is refused, including after a restart',
    fn: async () => {
      const dir = tempWorkspace('replay');
      const agent = agentWithHuman(dir, 'correct horse battery staple');
      const first = humanKey.signApproval({
        dir: path.join(dir, 'state'), passphrase: 'correct horse battery staple',
        userId: 'user-wael', taskId: 'task-1', action: 'email.send', riskLevel: 'R3',
        params: SEND, policyVersion: agent.horus.kernel.policyVersion
      });
      const record = agent.horus.kernel.grantApproval({
        taskId: 'task-1', action: 'email.send', riskLevel: 'R3', params: SEND,
        statement: Object.assign({}, first.statement, { signature: first.signature })
      });
      a.ok(record.id, 'the first use is granted');
      a.ok(fs.existsSync(path.join(dir, 'state', 'nonces.json')), 'the nonce is on disk');

      // A second agent on the same workspace: the state a restarted process would have.
      const reopened = createAgent({
        userId: 'user-wael', workspace: dir, out: () => {}, env: {}, mode: 'scripted', approval: { ask: async () => true }
      });
      let refused = null;
      try {
        reopened.horus.kernel.grantApproval({
          taskId: 'task-1', action: 'email.send', riskLevel: 'R3', params: SEND,
          statement: Object.assign({}, first.statement, { signature: first.signature })
        });
      } catch (err) { refused = err; }
      a.ok(refused && /NONCE_REPLAYED/.test(String(refused.message)), 'the replay is refused: ' + String(refused && refused.message));
      a.equal(reopened.horus.kernel.listApprovals().length, 1, 'still one approval');
    }
  },
  {
    name: 'HUMAN - a statement signed for different params does not cover this step',
    fn: async () => {
      const h = createHarness();
      const signedFor = signFor(h, { taskId: 't1', action: 'email.send', riskLevel: 'R3', params: SEND });
      let refused = null;
      try {
        h.horus.kernel.grantApproval({
          taskId: 't1', action: 'email.send', riskLevel: 'R3',
          params: { to: 'someone-else@example.com', subject: 'report', body: 'the body' },
          statement: signedFor
        });
      } catch (err) { refused = err; }
      a.ok(refused && /STATEMENT_PARAMS_MISMATCH/.test(String(refused.message)), 'the mismatch is refused: ' + String(refused && refused.message));
      a.equal(h.horus.kernel.listApprovals().length, 0, 'nothing was recorded');

      // The same statement is accepted for the params it was actually signed for, so the check is
      // about the bytes and not about the call.
      const ok = h.horus.kernel.grantApproval({ taskId: 't1', action: 'email.send', riskLevel: 'R3', params: SEND, statement: signedFor });
      a.ok(ok.id, 'the params it names are accepted');
    }
  },
  {
    name: 'HUMAN - a statement signed by a key that is not the enrolled one is refused',
    fn: async () => {
      const h = createHarness();
      const impostor = port.generateKeyPair();
      const body = humanKey.buildApprovalStatement({
        userId: 'user-wael', taskId: 't1', action: 'email.send', riskLevel: 'R3',
        params: SEND, policyVersion: '1.0.0', now: h.clock()
      });
      const forged = Object.assign({}, body, { signature: port.sign(canonical(body), impostor.privateKey) });
      let refused = null;
      try {
        h.horus.kernel.grantApproval({ taskId: 't1', action: 'email.send', riskLevel: 'R3', params: SEND, statement: forged });
      } catch (err) { refused = err; }
      a.ok(refused && /STATEMENT_BAD_SIGNATURE/.test(String(refused.message)), 'the other key is refused: ' + String(refused && refused.message));
      a.equal(h.horus.kernel.listApprovals().length, 0, 'and nothing was recorded');
    }
  },
  {
    // The key at rest: encrypted with the passphrase, unreadable without it, and the file is not the
    // private key sitting in the open.
    name: 'HUMAN - the key file is encrypted, and a wrong passphrase does not open it',
    fn: async () => {
      const dir = tempWorkspace('passphrase');
      const enrolled = humanKey.enrolHumanKey({ dir, passphrase: 'the owner passphrase' });
      const text = fs.readFileSync(enrolled.privatePath, 'utf8');
      a.ok(/BEGIN ENCRYPTED HUMAN KEY/.test(text), 'the file is a labelled PEM block');
      a.ok(!/PRIVATE KEY/.test(text), 'it does not contain an unencrypted private key');
      a.ok(!/BEGIN PRIVATE KEY/.test(text), 'no plain pkcs8 block either');

      let wrong = null;
      try { humanKey.loadHumanKey({ dir, passphrase: 'not the passphrase' }); } catch (err) { wrong = err; }
      a.ok(wrong && /HUMAN_KEY_WRONG_PASSPHRASE/.test(String(wrong.message)), 'a wrong passphrase is refused: ' + String(wrong && wrong.message));

      const opened = humanKey.loadHumanKey({ dir, passphrase: 'the owner passphrase' });
      a.equal(opened.publicKeyPem.trim(), enrolled.publicKeyPem.trim(), 'the right passphrase opens the key it enrolled');

      // And it signs something the kernel accepts, so the key that came out is the enrolled one.
      const signed = humanKey.signApproval({
        dir, passphrase: 'the owner passphrase',
        userId: 'user-wael', taskId: 't-pass', action: 'email.send', riskLevel: 'R3',
        params: SEND, policyVersion: '1.0.0'
      });
      const verified = port.verify(canonical(signed.statement), port.publicKeyFromPem(enrolled.publicKeyPem), signed.signature);
      a.equal(verified, true, 'the signature verifies against the enrolled public key');

      const mode = fs.statSync(enrolled.privatePath).mode & 0o777;
      a.equal(mode, 0o600, 'the key file is 0600, got ' + mode.toString(8));
    }
  },
  {
    // The whole path the CLI takes: the agent reaches the gate, asks its signer, and the approval it
    // records came from the key on disk.
    name: 'HUMAN - the agent grants the gate with the enrolled key, and the record names it',
    fn: async () => {
      const dir = tempWorkspace('gate');
      const agent = agentWithHuman(dir, 'a passphrase');
      const run = await agent.run({
        request: 'search for AI agent governance, write a report and email it to demo@example.com',
        lang: 'en', authority: HUMAN
      });
      a.equal(run.status, 'COMPLETED', 'the task completed: ' + run.status);
      const granted = agent.horus.ledger.list().filter((e) => e.type === 'approval.granted');
      a.equal(granted.length, 1, 'one approval');
      const record = agent.horus.kernel.listApprovals()[0];
      a.equal(record.signedBy.kind, 'human-key', 'signed by the human key');
      a.equal(record.signedBy.fingerprint, humanKey.fingerprintOf(humanKey.readHumanPublicPem(path.join(dir, 'state'))), 'and it names the enrolled key');
      a.ok(record.statement.statementHash, 'the statement hash is on record');
    }
  }
,
  {
    // The commands a person actually types, run the way a person runs them: enrol with a passphrase,
    // then approve a gate by typing the passphrase. The child process is the CLI, so this covers the
    // wiring (enrolment, the signer, the prompt order) that the unit tests above cannot.
    name: 'HUMAN - the CLI enrols a key and approves a gate with the passphrase',
    fn: async () => {
      const { spawnSync } = require('child_process');
      const dir = tempWorkspace('cli');
      const cli = path.join(__dirname, '..', 'agent', 'cli.js');
      const runCli = (args, input) => spawnSync(process.execPath, [cli].concat(args), {
        cwd: path.join(__dirname, '..'), input: input || '', encoding: 'utf8', timeout: 60000
      });

      const enrol = runCli(['--enrol-human', '--workspace', dir], 'a passphrase\na passphrase\n');
      a.equal(enrol.status, 0, 'enrolment exits 0: ' + (enrol.stderr || enrol.stdout).slice(0, 300));
      a.ok(/human key enrolled/.test(enrol.stdout), 'and says so: ' + enrol.stdout.slice(0, 200));
      a.ok(fs.existsSync(path.join(dir, 'state', 'human-key.pem')), 'the key file exists');

      const status = runCli(['--human-key-status', '--workspace', dir], '');
      a.ok(/human key enrolled, fingerprint/.test(status.stdout), 'the status command names the key');

      const gate = runCli(
        ['search for AI agent governance, write a report and email it to demo@example.com', '--workspace', dir, '--scripted'],
        'y\na passphrase\n'
      );
      a.equal(gate.status, 0, 'the run exits 0: ' + (gate.stderr || '').slice(0, 300));
      a.ok(/status: COMPLETED/.test(gate.stdout), 'and completes: ' + gate.stdout.slice(-400));
      a.ok(/approval recorded/.test(gate.stdout), 'with an approval recorded');

      // The same gate with a wrong passphrase signs nothing and runs nothing.
      const wrong = runCli(
        ['search for AI agent governance, write a report and email it to demo@example.com', '--workspace', dir, '--scripted'],
        'y\nthe wrong passphrase\n'
      );
      a.ok(/HUMAN_KEY_WRONG_PASSPHRASE/.test(wrong.stdout + wrong.stderr), 'the wrong passphrase is refused');
      a.ok(/status: FAILED/.test(wrong.stdout), 'and the task did not run');
    }
  }
];
